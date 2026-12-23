import { createWorker, type Page, type Worker } from 'tesseract.js';
import { detectSensitiveRegions } from './detectors';
import { applyOpaqueRedaction } from './redactor';
import type {
  EngineProcessingResult,
  OcrExtractionResult,
  OcrLineBox,
  OcrProgressUpdate,
  OcrWordBox,
  PrivacyPolicyConfig,
  RawDetectionCandidate,
  SensitiveCategory,
  SourceImagePayload,
} from './types';

let sharedWorkerPromise: Promise<Worker> | null = null;
let currentWorkerInstance: Worker | null = null;
let workerEpoch = 0;
let pendingResetPromise: Promise<void> | null = null;
let pendingResetEpoch = -1;
let activeProgressCallback: ((update: OcrProgressUpdate) => void) | null = null;
let activeProgressEpoch = -1;

async function getLocalOcrWorker(expectedEpoch: number): Promise<Worker> {
  if (expectedEpoch !== workerEpoch) {
    throw new Error('PROCESSING_CANCELLED: OCR worker was reset before initialization completed.');
  }
  if (pendingResetPromise) {
    await pendingResetPromise;
    if (expectedEpoch !== workerEpoch) {
      throw new Error('PROCESSING_CANCELLED: OCR worker was reset while waiting for prior termination.');
    }
  }
  if (!sharedWorkerPromise) {
    const createEpoch = workerEpoch;
    const promise = createWorker('eng', 1, {
      logger: (msg) => {
        if (!activeProgressCallback || activeProgressEpoch !== createEpoch) return;
        const pct = Math.round((msg.progress ?? 0) * 100);
        const statusText = msg.status || 'Processing';
        if (statusText.includes('recognizing')) {
          activeProgressCallback({
            status: 'scanning_ocr',
            stageLabel: 'Scanning text regions locally',
            progress: pct,
          });
        } else {
          activeProgressCallback({
            status: 'initializing_ocr',
            stageLabel: 'Preparing local OCR engine',
            progress: pct,
          });
        }
      },
    })
      .then((worker) => {
        if (createEpoch !== workerEpoch) {
          // Worker finished initializing after a reset/termination; immediately dispose it.
          void worker.terminate().catch(() => undefined);
          throw new Error('PROCESSING_CANCELLED: OCR worker was terminated during initialization.');
        }
        currentWorkerInstance = worker;
        return worker;
      })
      .catch((err) => {
        if (createEpoch === workerEpoch) {
          sharedWorkerPromise = null;
          currentWorkerInstance = null;
        }
        throw err;
      });
    sharedWorkerPromise = promise;
  }
  const worker = await sharedWorkerPromise;
  if (expectedEpoch !== workerEpoch) {
    throw new Error('PROCESSING_CANCELLED: OCR worker was reset while waiting for initialization.');
  }
  return worker;
}

export function getOcrWorkerEpoch(): number {
  return workerEpoch;
}

export async function terminateOcrWorkerIfEpoch(expectedEpoch: number): Promise<void> {
  if (expectedEpoch !== workerEpoch) {
    // If a reset for this exact epoch is still in flight, wait for it instead of returning early
    // or bumping workerEpoch a second time.
    if (pendingResetEpoch === expectedEpoch && pendingResetPromise) {
      await pendingResetPromise;
    }
    return;
  }
  await terminateOcrWorker();
}

export async function awaitPendingOcrReset(): Promise<void> {
  if (pendingResetPromise) {
    await pendingResetPromise;
  }
}

export async function terminateOcrWorker(): Promise<void> {
  const closingEpoch = workerEpoch;
  workerEpoch += 1;
  const workerToTerminate = currentWorkerInstance;
  const pendingPromise = sharedWorkerPromise;
  currentWorkerInstance = null;
  sharedWorkerPromise = null;
  activeProgressCallback = null;
  activeProgressEpoch = -1;

  const priorReset = pendingResetPromise;

  const resetTask = (async () => {
    if (priorReset) {
      await priorReset.catch(() => undefined);
    }
    if (workerToTerminate) {
      try {
        await workerToTerminate.terminate();
      } catch {
        // Ignore termination errors from already-stopped/hung workers
      }
      return;
    }
    if (pendingPromise) {
      // Do not deadlock if creation is hung; attach cleanup if it resolves later.
      pendingPromise
        .then((w) => w.terminate().catch(() => undefined))
        .catch(() => undefined);
    }
  })();

  pendingResetEpoch = closingEpoch;
  pendingResetPromise = resetTask;
  try {
    await resetTask;
  } finally {
    if (pendingResetPromise === resetTask) {
      pendingResetPromise = null;
      pendingResetEpoch = -1;
    }
  }
}

function drawImageToCanvas(img: HTMLImageElement): HTMLCanvasElement {
  const canvas = document.createElement('canvas');
  canvas.width = img.naturalWidth || img.width;
  canvas.height = img.naturalHeight || img.height;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Could not acquire 2D canvas context for local image processing.');
  }
  ctx.drawImage(img, 0, 0);
  return canvas;
}

export async function loadImageFileToMemory(file: File): Promise<SourceImagePayload> {
  const validMime = file.type === 'image/png' || file.type === 'image/jpeg';
  const validExt = /\.(png|jpe?g)$/i.test(file.name);
  if (!validMime && !validExt) {
    throw new Error('Unsupported file format. Only PNG and JPEG screenshots are accepted.');
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Failed to decode screenshot image in browser memory.'));
      el.src = objectUrl;
    });

    const sourceCanvas = drawImageToCanvas(img);
    const previewDataUrl = sourceCanvas.toDataURL('image/png');

    return {
      fileName: file.name,
      mimeType: file.type === 'image/jpeg' ? 'image/jpeg' : 'image/png',
      fileSizeBytes: file.size,
      width: sourceCanvas.width,
      height: sourceCanvas.height,
      isSyntheticExample: false,
      sourceCanvas,
      previewDataUrl,
    };
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export async function loadSyntheticCanvasToMemory(
  canvas: HTMLCanvasElement,
  fileName: string
): Promise<SourceImagePayload> {
  const previewDataUrl = canvas.toDataURL('image/png');
  const blob = await new Promise<Blob | null>((resolve) =>
    canvas.toBlob((b) => resolve(b), 'image/png')
  );

  return {
    fileName,
    mimeType: 'image/png',
    fileSizeBytes: blob?.size ?? 0,
    width: canvas.width,
    height: canvas.height,
    isSyntheticExample: true,
    sourceCanvas: canvas,
    previewDataUrl,
  };
}

function extractOcrLines(page: Page): {
  lines: OcrLineBox[];
  meanConfidence: number;
  totalWords: number;
} {
  const lines: OcrLineBox[] = [];
  let confSum = 0;
  let totalWords = 0;

  if (page.blocks) {
    for (const block of page.blocks) {
      for (const para of block.paragraphs) {
        for (const line of para.lines) {
          const words: OcrWordBox[] = [];
          for (const w of line.words) {
            if (!w.text || !w.text.trim()) continue;
            confSum += w.confidence;
            totalWords++;
            words.push({
              text: w.text,
              confidence: w.confidence,
              bbox: { ...w.bbox },
              symbols: (w.symbols ?? []).map((s) => ({
                text: s.text,
                confidence: s.confidence,
                bbox: { ...s.bbox },
              })),
            });
          }
          if (words.length > 0) {
            lines.push({
              text: line.text,
              confidence: line.confidence,
              bbox: { ...line.bbox },
              words,
            });
          }
        }
      }
    }
  }

  return {
    lines,
    meanConfidence: totalWords > 0 ? Math.round(confSum / totalWords) : Math.round(page.confidence || 0),
    totalWords,
  };
}

export async function runLocalOcr(
  sourceCanvas: HTMLCanvasElement,
  onProgress?: (update: OcrProgressUpdate) => void,
  options?: { signal?: AbortSignal }
): Promise<OcrExtractionResult> {
  const signal = options?.signal;
  if (signal?.aborted) {
    throw new Error('PROCESSING_CANCELLED: OCR cancelled before start.');
  }

  const startMs = performance.now();
  const runEpoch = workerEpoch;
  activeProgressCallback = onProgress
    ? (update) => {
        if (runEpoch !== workerEpoch || signal?.aborted) return;
        onProgress(update);
      }
    : null;
  activeProgressEpoch = runEpoch;

  let onAbort: (() => void) | null = null;

  try {
    onProgress?.({
      status: 'initializing_ocr',
      stageLabel: 'Preparing local OCR engine',
      progress: 5,
    });

    const worker = await getLocalOcrWorker(runEpoch);
    if (signal?.aborted || runEpoch !== workerEpoch) {
      throw new Error('PROCESSING_CANCELLED: OCR cancelled before recognition.');
    }

    onProgress?.({
      status: 'scanning_ocr',
      stageLabel: 'Scanning text regions locally',
      progress: 15,
    });

    const recognizePromise = worker.recognize(sourceCanvas, undefined, { blocks: true });
    const result = signal
      ? await new Promise<Awaited<typeof recognizePromise>>((resolve, reject) => {
          let settled = false;
          onAbort = () => {
            if (settled) return;
            settled = true;
            void terminateOcrWorkerIfEpoch(runEpoch);
            reject(new Error('PROCESSING_CANCELLED: OCR worker terminated due to cancellation.'));
          };
          if (signal.aborted) {
            onAbort();
            return;
          }
          signal.addEventListener('abort', onAbort, { once: true });
          recognizePromise.then(
            (val) => {
              if (settled) return;
              settled = true;
              resolve(val);
            },
            (err) => {
              if (settled) return;
              settled = true;
              reject(err);
            }
          );
        })
      : await recognizePromise;

    if (signal?.aborted || runEpoch !== workerEpoch) {
      throw new Error('PROCESSING_CANCELLED: OCR worker was terminated before completion.');
    }

    const extracted = extractOcrLines(result.data);

    return {
      lines: extracted.lines,
      meanConfidence: extracted.meanConfidence,
      totalWords: extracted.totalWords,
      ocrDurationMs: Math.round(performance.now() - startMs),
    };
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
    if (activeProgressEpoch === runEpoch) {
      activeProgressCallback = null;
      activeProgressEpoch = -1;
    }
  }
}

export async function evaluateAndRedactImage(
  sourcePayload: SourceImagePayload,
  ocrResult: OcrExtractionResult,
  policy: PrivacyPolicyConfig,
  itemOverrides: Record<string, boolean> = {},
  precomputedCandidates?: RawDetectionCandidate[]
): Promise<{ result: EngineProcessingResult; candidates: RawDetectionCandidate[] }> {
  const startMs = performance.now();

  const candidates =
    precomputedCandidates ??
    detectSensitiveRegions(ocrResult.lines, sourcePayload.width, sourcePayload.height);

  const renderOut = await applyOpaqueRedaction(
    sourcePayload.sourceCanvas,
    candidates,
    policy,
    itemOverrides,
    {
      totalWordsScanned: ocrResult.totalWords,
      meanConfidence: ocrResult.meanConfidence,
    }
  );

  const confirmedDetections = renderOut.detections.filter((d) => d.certainty === 'confirmed');
  const uncertainDetections = renderOut.detections.filter((d) => d.certainty === 'uncertain');
  const categoriesDetected = Array.from(
    new Set(renderOut.detections.map((d) => d.category))
  ) as SensitiveCategory[];

  const redactionDurationMs = Math.round(performance.now() - startMs);

  let status: EngineProcessingResult['status'];
  switch (renderOut.verificationStatus) {
    case 'VERIFIED':
      status = 'completed';
      break;
    case 'INSUFFICIENT_COVERAGE':
      status = 'insufficient_coverage';
      break;
    case 'REVIEW_REQUIRED':
      status = 'review_required';
      break;
    case 'FAILED':
      status = 'failed';
      break;
  }

  const result: EngineProcessingResult = {
    status,
    verificationStatus: renderOut.verificationStatus,
    verified: renderOut.verified,
    verificationNote: renderOut.verificationNote,
    errorMessage: renderOut.verified ? undefined : renderOut.verificationNote,
    imageWidth: sourcePayload.width,
    imageHeight: sourcePayload.height,
    durationMs: ocrResult.ocrDurationMs + redactionDurationMs,
    ocrDurationMs: ocrResult.ocrDurationMs,
    ocrMeanConfidence: ocrResult.meanConfidence,
    totalWordsScanned: ocrResult.totalWords,
    detections: renderOut.detections,
    confirmedDetections,
    uncertainDetections,
    redactedCount: renderOut.redactedCount,
    categoriesDetected,
    sanitizedDataUrl: renderOut.verified ? renderOut.sanitizedDataUrl : null,
    sanitizedBlob: renderOut.verified ? renderOut.sanitizedBlob : null,
  };

  return { result, candidates };
}

export async function processScreenshotLocally(
  sourcePayload: SourceImagePayload,
  policy: PrivacyPolicyConfig,
  onProgress?: (update: OcrProgressUpdate) => void,
  signal?: AbortSignal
): Promise<{
  ocrResult: OcrExtractionResult;
  candidates: RawDetectionCandidate[];
  result: EngineProcessingResult;
}> {
  const ocrResult = await runLocalOcr(sourcePayload.sourceCanvas, onProgress, { signal });

  if (signal?.aborted) {
    throw new Error('PROCESSING_CANCELLED: Processing cancelled after OCR.');
  }

  onProgress?.({
    status: 'detecting_redacting',
    stageLabel: 'Applying privacy rules & opaque masks',
    progress: 92,
  });

  const { result, candidates } = await evaluateAndRedactImage(
    sourcePayload,
    ocrResult,
    policy
  );

  const stageLabel =
    result.status === 'completed'
      ? 'Verification complete'
      : result.status === 'insufficient_coverage'
        ? 'Insufficient OCR coverage — export blocked'
        : result.status === 'review_required'
          ? 'Manual review required — export blocked'
          : 'Redaction verification failed';

  if (!signal?.aborted) {
    onProgress?.({
      status: result.status,
      stageLabel,
      progress: 100,
    });
  }

  return { ocrResult, candidates, result };
}
