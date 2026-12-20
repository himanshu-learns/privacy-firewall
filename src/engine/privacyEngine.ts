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
let activeProgressCallback: ((update: OcrProgressUpdate) => void) | null = null;

async function getLocalOcrWorker(): Promise<Worker> {
  if (!sharedWorkerPromise) {
    sharedWorkerPromise = createWorker('eng', 1, {
      logger: (msg) => {
        if (!activeProgressCallback) return;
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
    }).catch((err) => {
      sharedWorkerPromise = null;
      throw err;
    });
  }
  return sharedWorkerPromise;
}

export async function terminateOcrWorker(): Promise<void> {
  if (sharedWorkerPromise) {
    const worker = await sharedWorkerPromise;
    await worker.terminate();
    sharedWorkerPromise = null;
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
  onProgress?: (update: OcrProgressUpdate) => void
): Promise<OcrExtractionResult> {
  const startMs = performance.now();
  activeProgressCallback = onProgress ?? null;

  try {
    onProgress?.({
      status: 'initializing_ocr',
      stageLabel: 'Preparing local OCR engine',
      progress: 5,
    });

    const worker = await getLocalOcrWorker();

    onProgress?.({
      status: 'scanning_ocr',
      stageLabel: 'Scanning text regions locally',
      progress: 15,
    });

    const result = await worker.recognize(sourceCanvas, undefined, { blocks: true });
    const extracted = extractOcrLines(result.data);

    return {
      lines: extracted.lines,
      meanConfidence: extracted.meanConfidence,
      totalWords: extracted.totalWords,
      ocrDurationMs: Math.round(performance.now() - startMs),
    };
  } finally {
    activeProgressCallback = null;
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
  onProgress?: (update: OcrProgressUpdate) => void
): Promise<{
  ocrResult: OcrExtractionResult;
  candidates: RawDetectionCandidate[];
  result: EngineProcessingResult;
}> {
  const ocrResult = await runLocalOcr(sourcePayload.sourceCanvas, onProgress);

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

  onProgress?.({
    status: result.status,
    stageLabel,
    progress: 100,
  });

  return { ocrResult, candidates, result };
}
