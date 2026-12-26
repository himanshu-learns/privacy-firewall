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

/**
 * Self-hosted, version-pinned Tesseract.js runtime asset configuration (R4-1 / F-01).
 *
 * Assets staged under `public/tesseract/`:
 * - `worker.min.js` from `tesseract.js@7.0.0`
 * - `core/tesseract-core-*-lstm.wasm{,.js}` from `tesseract.js-core@7.0.0`
 * - `lang-data/eng.traineddata.gz` from `@tesseract.js-data/eng@4.0.0_best_int`
 *
 * NOTE: Self-hosting eliminates Tesseract runtime CDN requests (`cdn.jsdelivr.net`),
 * and `workerBlobURL: false` loads the worker directly from same-origin static assets.
 * Check `index.html` separately for any external font dependencies before assuming
 * full air-gapped operation.
 */
export const LOCAL_OCR_ASSET_CONFIG = Object.freeze({
  tesseractVersion: '7.0.0',
  coreVersion: '7.0.0',
  langDataVersion: '4.0.0_best_int',
  lang: 'eng',
  workerPath: '/tesseract/worker.min.js',
  corePath: '/tesseract/core',
  langPath: '/tesseract/lang-data',
  workerBlobURL: false as const,
  gzip: true as const,
  cacheMethod: 'none' as const,
});

export type OcrWorkerState =
  | 'idle'
  | 'initializing'
  | 'healthy'
  | 'resetting'
  | 'timed_out'
  | 'quarantined';

export const DEFAULT_OCR_RESET_TIMEOUT_MS = 5_000;
export const DEFAULT_OCR_INIT_TIMEOUT_MS = 30_000;

export interface OcrInitControlOptions<W> {
  signal?: AbortSignal;
  timeoutMs?: number;
  onCancelOrTimeout?: (reason: 'cancelled' | 'timed_out') => void;
  disposeLateWorker?: (worker: W) => void | Promise<void>;
}

/**
 * Pure, testable helper that races OCR worker initialization against an
 * AbortSignal and a hard timeout (R4.1-02). Late-resolving workers after
 * abort/timeout are disposed via `disposeLateWorker` and rejections are
 * swallowed so no unhandled rejections leak.
 */
export async function initializeOcrWorkerWithControl<W>(
  createFn: () => Promise<W>,
  options: OcrInitControlOptions<W> = {}
): Promise<W> {
  const signal = options.signal;
  const rawTimeout = options.timeoutMs ?? DEFAULT_OCR_INIT_TIMEOUT_MS;
  const timeoutMs =
    typeof rawTimeout === 'number' && Number.isFinite(rawTimeout) && rawTimeout > 0
      ? rawTimeout
      : DEFAULT_OCR_INIT_TIMEOUT_MS;

  if (signal?.aborted) {
    options.onCancelOrTimeout?.('cancelled');
    throw new Error('PROCESSING_CANCELLED: OCR worker initialization cancelled before start.');
  }

  let settled = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | null = null;

  const cleanup = () => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
      onAbort = null;
    }
  };

  return await new Promise<W>((resolve, reject) => {
    onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      options.onCancelOrTimeout?.('cancelled');
      reject(new Error('PROCESSING_CANCELLED: OCR worker initialization cancelled.'));
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      options.onCancelOrTimeout?.('timed_out');
      reject(
        new Error(
          `PROCESSING_TIMEOUT: OCR worker initialization timed out (${timeoutMs} ms).`
        )
      );
    }, timeoutMs);

    let initPromise: Promise<W>;
    try {
      initPromise = Promise.resolve().then(createFn);
    } catch (err) {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
      return;
    }

    initPromise.then(
      (worker) => {
        if (settled) {
          try {
            const disposal = options.disposeLateWorker?.(worker);
            if (disposal && typeof (disposal as Promise<void>).catch === 'function') {
              void (disposal as Promise<void>).catch(() => undefined);
            }
          } catch {
            // Swallow disposal errors from late-resolving workers.
          }
          return;
        }
        settled = true;
        cleanup();
        resolve(worker);
      },
      (err) => {
        if (settled) {
          // Swallow late rejections after abort/timeout to avoid unhandled rejections.
          return;
        }
        settled = true;
        cleanup();
        reject(err);
      }
    );
  });
}

export function resolveLocalOcrWorkerOptions(
  originOverride?: string
): {
  workerPath: string;
  corePath: string;
  langPath: string;
  workerBlobURL: false;
  gzip: true;
  cacheMethod: 'none';
} {
  const origin =
    originOverride ??
    (typeof window !== 'undefined' &&
    window.location &&
    typeof window.location.origin === 'string' &&
    window.location.origin !== 'null'
      ? window.location.origin.replace(/\/$/, '')
      : '');
  return {
    workerPath: `${origin}${LOCAL_OCR_ASSET_CONFIG.workerPath}`,
    corePath: `${origin}${LOCAL_OCR_ASSET_CONFIG.corePath}`,
    langPath: `${origin}${LOCAL_OCR_ASSET_CONFIG.langPath}`,
    workerBlobURL: LOCAL_OCR_ASSET_CONFIG.workerBlobURL,
    gzip: LOCAL_OCR_ASSET_CONFIG.gzip,
    cacheMethod: LOCAL_OCR_ASSET_CONFIG.cacheMethod,
  };
}

let sharedWorkerPromise: Promise<Worker> | null = null;
let currentWorkerInstance: Worker | null = null;
let workerEpoch = 0;
let workerState: OcrWorkerState = 'idle';
let quarantinedEpochCount = 0;
const activeResetsByEpoch = new Map<number, Promise<void>>();
const activeInitWaitersByEpoch = new Map<number, Set<symbol>>();
const resetInitiatedForSignal = new WeakMap<AbortSignal, boolean>();
const quarantinedEpochs = new Set<number>();
let activeProgressCallback: ((update: OcrProgressUpdate) => void) | null = null;
let activeProgressEpoch = -1;

export function getOcrWorkerState(): OcrWorkerState {
  return workerState;
}

export function getQuarantinedWorkerCount(): number {
  return quarantinedEpochCount;
}

async function awaitWithTimeout(
  promise: Promise<void>,
  timeoutMs: number
): Promise<'completed' | 'timed_out'> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise.then(
        () => 'completed' as const,
        () => 'completed' as const
      ),
      new Promise<'timed_out'>((resolve) => {
        timer = setTimeout(() => resolve('timed_out'), timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Waits for a prior worker reset promise while strictly respecting the caller's
 * AbortSignal and remaining timeout budget (R4.1-AUD-06). Cleans up both timer
 * and abort listener on every exit path.
 */
export async function awaitResetWithSignalAndTimeout(
  promise: Promise<void>,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<'completed' | 'timed_out' | 'cancelled'> {
  if (signal?.aborted) return 'cancelled';
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return 'timed_out';

  let settled = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | null = null;

  const cleanup = () => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
      onAbort = null;
    }
  };

  return await new Promise<'completed' | 'timed_out' | 'cancelled'>((resolve) => {
    const finish = (outcome: 'completed' | 'timed_out' | 'cancelled') => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(outcome);
    };

    onAbort = () => finish('cancelled');
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    timer = setTimeout(() => finish('timed_out'), timeoutMs);

    promise.then(
      () => finish('completed'),
      () => finish('completed')
    );
  });
}

/**
 * Pure, testable shared-initialization waiter coordinator (R4.1-AUD-09).
 * Prevents one caller's cancellation/timeout from terminating a shared worker
 * initialization while another caller is still actively waiting on it.
 * Calls `onLastWaiterExited` only when the waiter set becomes empty.
 */
export async function awaitSharedInitWithWaiterTracking<W>(
  waiters: Set<symbol>,
  initPromise: Promise<W>,
  options: {
    signal?: AbortSignal;
    timeoutMs?: number;
    onLastWaiterExited: (reason: 'cancelled' | 'timed_out') => void;
    disposeLateWorker?: (worker: W) => void | Promise<void>;
  }
): Promise<W> {
  const token = Symbol('ocr-init-waiter');
  waiters.add(token);
  try {
    return await initializeOcrWorkerWithControl(() => initPromise, {
      signal: options.signal,
      timeoutMs: options.timeoutMs,
      onCancelOrTimeout: (reason) => {
        waiters.delete(token);
        if (waiters.size === 0) {
          options.onLastWaiterExited(reason);
        }
      },
      disposeLateWorker: options.disposeLateWorker,
    });
  } finally {
    waiters.delete(token);
  }
}

export function hasActiveOcrWorkerOrInit(expectedEpoch?: number): boolean {
  if (expectedEpoch !== undefined && expectedEpoch !== workerEpoch) {
    return false;
  }
  return currentWorkerInstance !== null || sharedWorkerPromise !== null;
}

/**
 * Selects the prior-epoch reset promise to await before initializing a new worker (R4.2-AUD-04).
 * When the prior epoch has already been quarantined after timing out, returns `null` so
 * subsequent epochs do not repeatedly wait for the known-hung termination task.
 */
export function selectPriorResetToAwait(
  priorEpoch: number,
  resetsByEpoch: ReadonlyMap<number, Promise<void>>,
  quarantinedEpochSet: ReadonlySet<number>
): Promise<void> | null {
  if (quarantinedEpochSet.has(priorEpoch)) {
    return null;
  }
  return resetsByEpoch.get(priorEpoch) ?? null;
}

/**
 * Returns only non-quarantined pending worker reset promises (R4.2.1-AUD-05).
 * Ensures cleanup helpers skip epochs already quarantined after timing out while
 * continuing to await active resets from healthy/closing epochs.
 */
export function selectNonQuarantinedPendingResets(
  resetsByEpoch: ReadonlyMap<number, Promise<void>>,
  quarantinedEpochSet: ReadonlySet<number>
): Promise<void>[] {
  return Array.from(resetsByEpoch.entries())
    .filter(([epoch]) => !quarantinedEpochSet.has(epoch))
    .map(([, task]) => task);
}

async function getLocalOcrWorker(
  expectedEpoch: number,
  options?: { signal?: AbortSignal; initTimeoutMs?: number }
): Promise<Worker> {
  const signal = options?.signal;
  const rawInitTimeout = options?.initTimeoutMs ?? DEFAULT_OCR_INIT_TIMEOUT_MS;
  const initTimeoutMs =
    typeof rawInitTimeout === 'number' && Number.isFinite(rawInitTimeout) && rawInitTimeout > 0
      ? rawInitTimeout
      : DEFAULT_OCR_INIT_TIMEOUT_MS;
  const initStartMs = Date.now();
  const getRemainingInitMs = () => Math.max(0, initTimeoutMs - (Date.now() - initStartMs));

  if (signal?.aborted) {
    throw new Error('PROCESSING_CANCELLED: OCR worker initialization cancelled before start.');
  }
  if (expectedEpoch !== workerEpoch || quarantinedEpochs.has(expectedEpoch)) {
    throw new Error('PROCESSING_CANCELLED: OCR worker was reset before initialization completed.');
  }
  const priorReset = selectPriorResetToAwait(
    expectedEpoch - 1,
    activeResetsByEpoch,
    quarantinedEpochs
  );
  if (priorReset) {
    const remainingBeforeReset = getRemainingInitMs();
    if (remainingBeforeReset <= 0) {
      throw new Error(
        `PROCESSING_TIMEOUT: OCR worker initialization timed out (${initTimeoutMs} ms) before prior reset completed.`
      );
    }
    const waitBudget = Math.min(DEFAULT_OCR_RESET_TIMEOUT_MS, remainingBeforeReset);
    const resetWaitOutcome = await awaitResetWithSignalAndTimeout(priorReset, waitBudget, signal);
    if (resetWaitOutcome === 'cancelled' || signal?.aborted) {
      throw new Error('PROCESSING_CANCELLED: OCR worker initialization cancelled while waiting for prior termination.');
    }
    if (resetWaitOutcome === 'timed_out') {
      throw new Error(
        `PROCESSING_TIMEOUT: OCR worker initialization timed out (${initTimeoutMs} ms) while waiting for prior termination.`
      );
    }
    if (expectedEpoch !== workerEpoch || quarantinedEpochs.has(expectedEpoch)) {
      throw new Error('PROCESSING_CANCELLED: OCR worker was reset while waiting for prior termination.');
    }
  }

  const remainingAfterReset = getRemainingInitMs();
  if (remainingAfterReset <= 0) {
    throw new Error(
      `PROCESSING_TIMEOUT: OCR worker initialization timed out (${initTimeoutMs} ms).`
    );
  }

  if (!sharedWorkerPromise) {
    const createEpoch = workerEpoch;
    workerState = 'initializing';
    const localOptions = resolveLocalOcrWorkerOptions();
    const promise = createWorker(LOCAL_OCR_ASSET_CONFIG.lang, 1, {
      ...localOptions,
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
        if (createEpoch !== workerEpoch || quarantinedEpochs.has(createEpoch)) {
          // Worker finished initializing after a reset/quarantine; immediately dispose it.
          void worker.terminate().catch(() => undefined);
          throw new Error('PROCESSING_CANCELLED: OCR worker was terminated during initialization.');
        }
        currentWorkerInstance = worker;
        workerState = 'healthy';
        return worker;
      })
      .catch((err) => {
        if (createEpoch === workerEpoch) {
          sharedWorkerPromise = null;
          currentWorkerInstance = null;
          activeInitWaitersByEpoch.delete(createEpoch);
          if (!quarantinedEpochs.has(createEpoch)) {
            workerState = 'idle';
          }
        }
        throw err;
      });
    sharedWorkerPromise = promise;
  }

  const initEpoch = expectedEpoch;
  let waiters = activeInitWaitersByEpoch.get(initEpoch);
  if (!waiters) {
    waiters = new Set<symbol>();
    activeInitWaitersByEpoch.set(initEpoch, waiters);
  }

  const initPromise = sharedWorkerPromise;
  const worker = await awaitSharedInitWithWaiterTracking(waiters, initPromise, {
    signal,
    timeoutMs: getRemainingInitMs(),
    onLastWaiterExited: (reason) => {
      activeInitWaitersByEpoch.delete(initEpoch);
      void terminateOcrWorkerIfEpoch(initEpoch, {
        markTimedOut: reason === 'timed_out',
        triggerSignal: signal,
      }).catch(() => undefined);
    },
    disposeLateWorker: (lateWorker) => {
      if (initEpoch !== workerEpoch || quarantinedEpochs.has(initEpoch)) {
        return lateWorker.terminate().then(
          () => undefined,
          () => undefined
        );
      }
      return undefined;
    },
  });

  if (initEpoch !== workerEpoch || quarantinedEpochs.has(initEpoch)) {
    throw new Error('PROCESSING_CANCELLED: OCR worker was reset while waiting for initialization.');
  }
  return worker;
}

export function getOcrWorkerEpoch(): number {
  return workerEpoch;
}

export function wasWorkerResetTriggeredForSignal(signal: AbortSignal): boolean {
  return resetInitiatedForSignal.get(signal) === true;
}

export async function terminateOcrWorkerIfEpoch(
  expectedEpoch: number,
  options?: { timeoutMs?: number; markTimedOut?: boolean; triggerSignal?: AbortSignal }
): Promise<boolean> {
  if (expectedEpoch !== workerEpoch) {
    // Wait for the in-flight reset of this exact epoch ONLY if it is not already
    // quarantined (R4.2.2-AUD-NEW-02). Reuses selectPriorResetToAwait() so known-hung
    // quarantined epochs never stall cleanup while healthy resets remain awaited.
    const existingReset = selectPriorResetToAwait(
      expectedEpoch,
      activeResetsByEpoch,
      quarantinedEpochs
    );
    if (existingReset) {
      await awaitWithTimeout(existingReset, options?.timeoutMs ?? DEFAULT_OCR_RESET_TIMEOUT_MS);
    }
    return false;
  }
  const hadActiveWorker = currentWorkerInstance !== null || sharedWorkerPromise !== null;
  if (hadActiveWorker && options?.triggerSignal) {
    resetInitiatedForSignal.set(options.triggerSignal, true);
  }
  await terminateOcrWorker(options);
  return hadActiveWorker;
}

export async function awaitPendingOcrReset(timeoutMs = DEFAULT_OCR_RESET_TIMEOUT_MS): Promise<void> {
  const pending = selectNonQuarantinedPendingResets(activeResetsByEpoch, quarantinedEpochs);
  if (pending.length === 0) return;
  await awaitWithTimeout(
    Promise.allSettled(pending).then(() => undefined),
    timeoutMs
  );
}

export async function terminateOcrWorker(options?: {
  timeoutMs?: number;
  markTimedOut?: boolean;
}): Promise<void> {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_OCR_RESET_TIMEOUT_MS;
  const closingEpoch = workerEpoch;
  workerEpoch += 1;
  activeInitWaitersByEpoch.delete(closingEpoch);
  const workerToTerminate = currentWorkerInstance;
  const pendingPromise = sharedWorkerPromise;
  currentWorkerInstance = null;
  sharedWorkerPromise = null;
  activeProgressCallback = null;
  activeProgressEpoch = -1;
  workerState = options?.markTimedOut ? 'timed_out' : 'resetting';

  const priorResets = selectNonQuarantinedPendingResets(activeResetsByEpoch, quarantinedEpochs);

  const resetTask = (async () => {
    if (priorResets.length > 0) {
      await awaitWithTimeout(
        Promise.allSettled(priorResets).then(() => undefined),
        timeoutMs
      );
    }
    if (workerToTerminate) {
      try {
        await workerToTerminate.terminate();
      } catch {
        // Ignore termination errors from already-stopped/hung workers.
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

  // Track by exact epoch so concurrent terminateOcrWorker() vs terminateOcrWorkerIfEpoch()
  // calls cannot clobber each other's pending reset tracking.
  activeResetsByEpoch.set(closingEpoch, resetTask);
  void resetTask.finally(() => {
    if (activeResetsByEpoch.get(closingEpoch) === resetTask) {
      activeResetsByEpoch.delete(closingEpoch);
    }
    // Only reset global state if no newer epoch has already moved on.
    if (workerEpoch === closingEpoch + 1 && !currentWorkerInstance && !sharedWorkerPromise) {
      if (workerState === 'resetting' || workerState === 'timed_out') {
        workerState = 'idle';
      }
    }
  });

  const outcome = await awaitWithTimeout(resetTask, timeoutMs);
  if (outcome === 'timed_out') {
    quarantinedEpochs.add(closingEpoch);
    quarantinedEpochCount += 1;
    if (workerEpoch === closingEpoch + 1 && !currentWorkerInstance && !sharedWorkerPromise) {
      workerState = 'quarantined';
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
  options?: { signal?: AbortSignal; initTimeoutMs?: number }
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

    const worker = await getLocalOcrWorker(runEpoch, {
      signal,
      initTimeoutMs: options?.initTimeoutMs,
    });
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
            void terminateOcrWorkerIfEpoch(runEpoch, { triggerSignal: signal });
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
