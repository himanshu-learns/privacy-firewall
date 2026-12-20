import { detectSensitiveRegions } from '../detectors';
import { ProcessingGenerationTracker } from '../sessionGuard';
import type {
  EngineProcessingResult,
  OcrExtractionResult,
  SensitiveCategory,
  SourceImagePayload,
} from '../types';
import { sanitizeRawAccessibilityTree } from '../accessibility/accessibilityEngine';
import type { AccessibilityProcessingResult } from '../accessibility/types';
import {
  buildCombinedDetectionMetadata,
  createEmptyCombinedMetadata,
  verifyGatewayMetadataIsPrivacySafe,
} from './consistencyChecker';
import { validateObservationInput } from './observationValidator';
import type {
  AccessibilityAdapterResponse,
  AccessibilityEngineAdapter,
  CanonicalPolicySnapshot,
  ChannelVerificationSummary,
  GatewayFailureReasonCode,
  GatewayProgressUpdate,
  ResidualOcrVerificationSummary,
  SafeErrorMetadata,
  SanitizedImageOutput,
  UnifiedObservationInput,
  UnifiedObservationResult,
  VisualAdapterResponse,
  VisualEngineAdapter,
} from './types';

export const DEFAULT_GATEWAY_TIMEOUT_MS = 45_000;

/**
 * Per-session generation registry wrapping `ProcessingGenerationTracker` (Refinement 3).
 * Starting a new observation in session A invalidates older observations only in session A;
 * independent session B processes concurrently without interference.
 */
export class SessionGenerationRegistry {
  private readonly trackers = new Map<string, ProcessingGenerationTracker>();

  private getOrCreate(sessionId: string): ProcessingGenerationTracker {
    let tracker = this.trackers.get(sessionId);
    if (!tracker) {
      tracker = new ProcessingGenerationTracker();
      this.trackers.set(sessionId, tracker);
    }
    return tracker;
  }

  startGeneration(sessionId: string): number {
    return this.getOrCreate(sessionId).startGeneration();
  }

  invalidateSession(sessionId: string): number {
    return this.getOrCreate(sessionId).invalidate();
  }

  isCurrent(sessionId: string, generationId: number): boolean {
    const tracker = this.trackers.get(sessionId);
    return tracker ? tracker.isCurrent(generationId) : false;
  }

  commitResult(sessionId: string, generationId: number): boolean {
    const tracker = this.trackers.get(sessionId);
    return tracker ? tracker.commitResult(generationId) : false;
  }

  getSnapshot(sessionId: string) {
    return this.getOrCreate(sessionId).getSnapshot();
  }

  clearSession(sessionId: string): void {
    const tracker = this.trackers.get(sessionId);
    if (tracker) tracker.invalidate();
    this.trackers.delete(sessionId);
  }
}

// FIFO queue serializing local Tesseract.js worker calls across concurrent sessions
// so shared progress state in v0.1 privacyEngine.ts is never clobbered.
let ocrQueueTail: Promise<void> = Promise.resolve();

function enqueueOcrWork<T>(work: () => Promise<T>): Promise<T> {
  const next = ocrQueueTail.then(work, work);
  ocrQueueTail = next.then(
    () => undefined,
    () => undefined
  );
  return next;
}

async function decodeDataUrlToCanvas(dataUrl: string): Promise<HTMLCanvasElement> {
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('Failed to decode sanitized PNG for residual OCR check.'));
    el.src = dataUrl;
  });

  const canvas = document.createElement('canvas');
  canvas.width = img.naturalWidth || img.width;
  canvas.height = img.naturalHeight || img.height;
  const ctx = canvas.getContext('2d');
  if (!ctx || canvas.width <= 0 || canvas.height <= 0) {
    throw new Error('Could not acquire 2D canvas context for residual OCR verification.');
  }
  ctx.drawImage(img, 0, 0);
  return canvas;
}

/**
 * Default browser VisualEngineAdapter wrapping v0.1 engine functions without modifying them.
 * Dynamically imports `../privacyEngine` so Node unit tests stay free of DOM/Tesseract deps.
 */
export function createDefaultVisualEngineAdapter(): VisualEngineAdapter {
  return {
    async process(
      screenshot: SourceImagePayload,
      policySnapshot: CanonicalPolicySnapshot,
      context
    ): Promise<VisualAdapterResponse> {
      const { evaluateAndRedactImage, processScreenshotLocally } = await import('../privacyEngine');

      return enqueueOcrWork(async () => {
        const out = await processScreenshotLocally(
          screenshot,
          policySnapshot.policy,
          context.onProgress
        );

        let finalResult = out.result;
        // Apply overrides only through v0.1's evaluator; gateway independently blocks
        // any confirmed detection left unmasked.
        if (context.overrides && Object.keys(context.overrides).length > 0) {
          const overridden = await evaluateAndRedactImage(
            screenshot,
            out.ocrResult,
            policySnapshot.policy,
            context.overrides,
            out.candidates
          );
          finalResult = overridden.result;
        }

        // Explicitly drop raw ocrResult before returning to the gateway
        return {
          observationId: context.observationId,
          policyVersion: context.policyVersion,
          policyFingerprint: policySnapshot.fingerprint,
          result: finalResult,
        };
      });
    },

    async runResidualOcr(
      sanitizedImage: SanitizedImageOutput,
      onProgress
    ): Promise<OcrExtractionResult> {
      const { runLocalOcr } = await import('../privacyEngine');

      return enqueueOcrWork(async () => {
        const canvas = await decodeDataUrlToCanvas(sanitizedImage.dataUrl);
        return runLocalOcr(canvas, onProgress);
      });
    },
  };
}

/**
 * Default AccessibilityEngineAdapter wrapping v0.2 `sanitizeRawAccessibilityTree`.
 */
export function createDefaultAccessibilityEngineAdapter(): AccessibilityEngineAdapter {
  return {
    process(
      rawTree: unknown,
      policySnapshot: CanonicalPolicySnapshot,
      context
    ): AccessibilityAdapterResponse {
      const result = sanitizeRawAccessibilityTree(
        rawTree,
        policySnapshot.policy,
        context.options
      );
      return {
        observationId: context.observationId,
        policyVersion: context.policyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        result,
      };
    },
  };
}

function nowMs(): number {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now();
  }
  return Date.now();
}

function createNotRunResidualSummary(note = 'Residual OCR check was not run.'): ResidualOcrVerificationSummary {
  return {
    checked: false,
    passed: false,
    status: 'NOT_RUN',
    wordsDetectedAfterRedaction: 0,
    residualDetectionCount: 0,
    residualCategories: [],
    note,
  };
}

function summarizeVisualChannel(
  res: EngineProcessingResult,
  obsMatched: boolean,
  verMatched: boolean,
  fpMatched: boolean
): ChannelVerificationSummary {
  return {
    status: res.verificationStatus,
    verified: res.verified,
    policyFingerprintMatched: fpMatched,
    observationIdMatched: obsMatched,
    policyVersionMatched: verMatched,
    durationMs: res.durationMs,
    detectionCount: res.detections.length,
    confirmedCount: res.confirmedDetections.length,
    uncertainCount: res.uncertainDetections.length,
    redactedCount: res.redactedCount,
    categoriesDetected: [...res.categoriesDetected],
    safeNote: res.verificationNote,
  };
}

function summarizeAccessibilityChannel(
  res: AccessibilityProcessingResult,
  obsMatched: boolean,
  verMatched: boolean,
  fpMatched: boolean
): ChannelVerificationSummary {
  return {
    status: res.verificationStatus,
    verified: res.verified,
    policyFingerprintMatched: fpMatched,
    observationIdMatched: obsMatched,
    policyVersionMatched: verMatched,
    durationMs: res.durationMs,
    detectionCount: res.detections.length,
    confirmedCount: res.confirmedDetections.length,
    uncertainCount: res.uncertainDetections.length,
    redactedCount: res.redactedCount,
    categoriesDetected: [...res.categoriesDetected],
    safeNote: res.verificationNote,
    failureReasonCode: res.failureReasonCode,
  };
}

function buildBlockedUnifiedResult(params: {
  sessionId: string;
  observationId: string;
  capturedAt: string;
  policyVersion: string;
  policyFingerprint: string | null;
  policyFingerprintVerified: boolean;
  generationId: number;
  status: 'INSUFFICIENT_COVERAGE' | 'REVIEW_REQUIRED' | 'FAILED';
  startMs: number;
  error: SafeErrorMetadata;
  visualVerification?: ChannelVerificationSummary | null;
  accessibilityVerification?: ChannelVerificationSummary | null;
  residualOcrVerification?: ResidualOcrVerificationSummary;
  combinedDetectionMetadata?: UnifiedObservationResult['combinedDetectionMetadata'];
}): UnifiedObservationResult {
  return {
    sessionId: params.sessionId,
    observationId: params.observationId,
    capturedAt: params.capturedAt,
    policyVersion: params.policyVersion,
    policyFingerprint: params.policyFingerprint,
    policyFingerprintVerified: params.policyFingerprintVerified,
    generationId: params.generationId,
    verificationStatus: params.status,
    verified: false,
    exportable: false,
    sanitizedImage: null,
    sanitizedAccessibilityTree: null,
    combinedDetectionMetadata:
      params.combinedDetectionMetadata ?? createEmptyCombinedMetadata(params.error.message),
    visualVerification: params.visualVerification ?? null,
    accessibilityVerification: params.accessibilityVerification ?? null,
    residualOcrVerification:
      params.residualOcrVerification ?? createNotRunResidualSummary('Blocked before residual OCR check.'),
    processingDurationMs: Math.max(0, Math.round(nowMs() - params.startMs)),
    safeErrorMetadata: params.error,
  };
}

function evaluateResidualOcr(
  ocrResult: OcrExtractionResult,
  width: number,
  height: number
): ResidualOcrVerificationSummary {
  // Zero words remaining after redaction indicates no OCR-readable text survived.
  if (!ocrResult.lines || ocrResult.lines.length === 0 || ocrResult.totalWords === 0) {
    return {
      checked: true,
      passed: true,
      status: 'VERIFIED',
      wordsDetectedAfterRedaction: 0,
      residualDetectionCount: 0,
      residualCategories: [],
      note: 'Post-redaction OCR detected zero remaining text words. Note: verifies OCR-detectable text only (not QR codes, faces, signatures, or arbitrary visual secrets).',
    };
  }

  const residualCandidates = detectSensitiveRegions(ocrResult.lines, width, height);
  if (residualCandidates.length === 0) {
    return {
      checked: true,
      passed: true,
      status: 'VERIFIED',
      wordsDetectedAfterRedaction: ocrResult.totalWords,
      residualDetectionCount: 0,
      residualCategories: [],
      note: `Post-redaction OCR scanned ${ocrResult.totalWords} remaining non-sensitive words with zero residual sensitive detections. Note: verifies OCR-detectable text only (not QR codes, faces, signatures, or arbitrary visual secrets).`,
    };
  }

  const categories = Array.from(
    new Set(residualCandidates.map((c) => c.category))
  ) as SensitiveCategory[];
  const hasConfirmed = residualCandidates.some((c) => c.certainty === 'confirmed');

  return {
    checked: true,
    passed: false,
    status: hasConfirmed ? 'FAILED' : 'REVIEW_REQUIRED',
    wordsDetectedAfterRedaction: ocrResult.totalWords,
    residualDetectionCount: residualCandidates.length,
    residualCategories: categories,
    note: `Post-redaction OCR detected ${residualCandidates.length} residual sensitive region${residualCandidates.length === 1 ? '' : 's'} (${categories.join(', ')}). Export is blocked. (Raw OCR text withheld.)`,
  };
}

function raceWithTimeoutAndAbort<T>(
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error('PROCESSING_CANCELLED: Observation processing was cancelled.'));
    };

    if (signal?.aborted) {
      onAbort();
      return;
    }
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error(`PROCESSING_TIMEOUT: Observation exceeded timeout limit (${timeoutMs} ms).`));
    }, timeoutMs);

    promise.then(
      (val) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(val);
      },
      (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      }
    );
  });
}

function classifyControlError(
  err: unknown,
  fallbackChannel: SafeErrorMetadata['channel'],
  fallbackMessage: string
): SafeErrorMetadata {
  const msg = err instanceof Error ? err.message : fallbackMessage;
  if (msg.startsWith('PROCESSING_TIMEOUT:')) {
    return { code: 'PROCESSING_TIMEOUT', channel: 'gateway', message: 'Unified observation processing timed out; export is blocked.' };
  }
  if (msg.startsWith('PROCESSING_CANCELLED:')) {
    return { code: 'PROCESSING_CANCELLED', channel: 'gateway', message: 'Unified observation processing was cancelled; export is blocked.' };
  }
  return { code: 'UNEXPECTED_GATEWAY_ERROR', channel: fallbackChannel, message: fallbackMessage };
}

export interface UnifiedGatewayDependencies {
  sessionRegistry?: SessionGenerationRegistry;
  visualAdapter?: VisualEngineAdapter;
  accessibilityAdapter?: AccessibilityEngineAdapter;
  onProgress?: (update: GatewayProgressUpdate) => void;
}

/**
 * Atomic, fail-closed Unified Observation Gateway (Privacy Firewall v0.3).
 *
 * Coordinates Visual Privacy Engine v0.1 (plus second-pass local OCR residual verification)
 * and Accessibility Privacy Engine v0.2 under one canonical policy snapshot and fingerprint,
 * isolated per-session generation tracking, and strict all-or-nothing publication.
 *
 * Note: This prototype does NOT integrate live CUA capture and verifies OCR-detectable
 * text only (not QR codes, faces, signatures, or arbitrary visual secrets).
 */
export async function processUnifiedObservation(
  input: UnifiedObservationInput,
  deps: UnifiedGatewayDependencies = {}
): Promise<UnifiedObservationResult> {
  const startMs = nowMs();
  const registry = deps.sessionRegistry ?? new SessionGenerationRegistry();
  const visualAdapter = deps.visualAdapter ?? createDefaultVisualEngineAdapter();
  const accessibilityAdapter =
    deps.accessibilityAdapter ?? createDefaultAccessibilityEngineAdapter();
  const onProgress = deps.onProgress;

  const safeSessionId =
    typeof input?.sessionId === 'string' && input.sessionId.trim() ? input.sessionId.trim() : 'invalid-session';
  const safeObservationId =
    typeof input?.observationId === 'string' && input.observationId.trim()
      ? input.observationId.trim()
      : 'invalid-observation';
  const safeCapturedAt =
    typeof input?.capturedAt === 'string' ? input.capturedAt : '';
  const safePolicyVersion =
    typeof input?.policyVersion === 'string' ? input.policyVersion : '';

  const generationId = registry.startGeneration(safeSessionId);

  try {
    onProgress?.({ stage: 'validating', label: 'Validating observation metadata & policy snapshot' });

    const validation = validateObservationInput(input);
    if (!validation.ok) {
      onProgress?.({ stage: 'blocked', label: validation.message });
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: null,
        policyFingerprintVerified: false,
        generationId,
        status: 'FAILED',
        startMs,
        error: { code: validation.code, channel: 'gateway', message: validation.message },
      });
    }

    const { policySnapshot } = validation;
    const timeoutMs = input.timeoutMs ?? DEFAULT_GATEWAY_TIMEOUT_MS;

    onProgress?.({ stage: 'processing_channels', label: 'Running visual & accessibility privacy engines' });

    // Run both engines in parallel against the exact same immutable policy snapshot.
    const bothSettled = await raceWithTimeoutAndAbort(
      Promise.allSettled([
        visualAdapter.process(input.screenshot!, policySnapshot, {
          observationId: safeObservationId,
          policyVersion: safePolicyVersion,
          overrides: input.visualItemOverrides,
          onProgress: (u) => {
            if (!registry.isCurrent(safeSessionId, generationId)) return;
            onProgress?.({
              stage: 'processing_channels',
              label: u.stageLabel,
              visualProgress: u.progress,
            });
          },
        }),
        Promise.resolve().then(() =>
          accessibilityAdapter.process(input.accessibilityTree, policySnapshot, {
            observationId: safeObservationId,
            policyVersion: safePolicyVersion,
            options: input.accessibilityOptions,
          })
        ),
      ]),
      timeoutMs,
      input.signal
    );

    // Check session freshness immediately after async settlement (Refinement 3 & 5)
    if (!registry.isCurrent(safeSessionId, generationId)) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: false,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: 'Observation was superseded by a newer observation in the same session.',
        },
      });
    }

    const [visualSettled, a11ySettled] = bothSettled;

    if (visualSettled.status === 'rejected') {
      const errMeta = classifyControlError(
        visualSettled.reason,
        'visual',
        'Visual Privacy Engine failed unexpectedly; entire observation is blocked.'
      );
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: false,
        generationId,
        status: 'FAILED',
        startMs,
        error: errMeta,
      });
    }

    if (a11ySettled.status === 'rejected') {
      const errMeta = classifyControlError(
        a11ySettled.reason,
        'accessibility',
        'Accessibility Privacy Engine failed unexpectedly; entire observation is blocked.'
      );
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: false,
        generationId,
        status: 'FAILED',
        startMs,
        error: errMeta,
      });
    }

    const visualEnv = visualSettled.value;
    const a11yEnv = a11ySettled.value;

    const visObsMatch = visualEnv.observationId === safeObservationId;
    const a11yObsMatch = a11yEnv.observationId === safeObservationId;
    const visVerMatch = visualEnv.policyVersion === safePolicyVersion;
    const a11yVerMatch = a11yEnv.policyVersion === safePolicyVersion;
    const visFpMatch = visualEnv.policyFingerprint === policySnapshot.fingerprint;
    const a11yFpMatch = a11yEnv.policyFingerprint === policySnapshot.fingerprint;
    const policyFingerprintVerified = visFpMatch && a11yFpMatch;

    const visualVerification = summarizeVisualChannel(
      visualEnv.result,
      visObsMatch,
      visVerMatch,
      visFpMatch
    );
    const accessibilityVerification = summarizeAccessibilityChannel(
      a11yEnv.result,
      a11yObsMatch,
      a11yVerMatch,
      a11yFpMatch
    );
    const combinedDetectionMetadata = buildCombinedDetectionMetadata(
      visualEnv.result,
      a11yEnv.result
    );

    // Correlation & canonical policy fingerprint integrity checks (Refinement 2)
    if (!visObsMatch || !a11yObsMatch) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        error: {
          code: 'OBSERVATION_ID_MISMATCH',
          channel: 'gateway',
          message: 'One or more engine results did not match the active observationId.',
        },
      });
    }

    if (!visVerMatch || !a11yVerMatch) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        error: {
          code: 'POLICY_VERSION_MISMATCH',
          channel: 'gateway',
          message: 'Engine results reported mismatched policy versions; export is blocked.',
        },
      });
    }

    if (!policyFingerprintVerified) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: false,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        error: {
          code: 'POLICY_FINGERPRINT_MISMATCH',
          channel: 'gateway',
          message: 'Canonical policy fingerprint mismatch between engines; export is blocked.',
        },
      });
    }

    // Independent visual verification gate
    const visRes = visualEnv.result;
    if (
      visRes.verificationStatus !== 'VERIFIED' ||
      !visRes.verified ||
      !visRes.sanitizedBlob ||
      !visRes.sanitizedDataUrl
    ) {
      const blockedStatus =
        visRes.verificationStatus === 'INSUFFICIENT_COVERAGE' ||
        visRes.verificationStatus === 'REVIEW_REQUIRED'
          ? visRes.verificationStatus
          : 'FAILED';
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: blockedStatus,
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        error: {
          code: 'VISUAL_NOT_VERIFIED',
          channel: 'visual',
          message: `Visual Privacy Engine blocked observation (${visRes.verificationStatus}).`,
        },
      });
    }

    // Guard against v0.1 allowing itemOverrides to unmask confirmed detections
    const hasUnmaskedConfirmedVisual = visRes.detections.some(
      (d) => d.certainty === 'confirmed' && (!d.redacted || !d.verifiedMask)
    );
    if (hasUnmaskedConfirmedVisual) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        error: {
          code: 'VISUAL_UNMASKED_CONFIRMED',
          channel: 'visual',
          message: 'Confirmed visual detection remained unmasked (manual override blocked in gateway mode).',
        },
      });
    }

    // Independent accessibility verification gate
    const a11yRes = a11yEnv.result;
    if (
      a11yRes.verificationStatus !== 'VERIFIED' ||
      !a11yRes.verified ||
      !a11yRes.exportable ||
      a11yRes.sanitizedTree === null
    ) {
      const blockedStatus =
        a11yRes.verificationStatus === 'INSUFFICIENT_COVERAGE' ||
        a11yRes.verificationStatus === 'REVIEW_REQUIRED'
          ? a11yRes.verificationStatus
          : 'FAILED';
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: blockedStatus,
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        error: {
          code: a11yRes.failureReasonCode ?? 'ACCESSIBILITY_NOT_VERIFIED',
          channel: 'accessibility',
          message: `Accessibility Privacy Engine blocked observation (${a11yRes.verificationStatus}).`,
        },
      });
    }

    const sanitizedImage: SanitizedImageOutput = {
      width: visRes.imageWidth,
      height: visRes.imageHeight,
      mimeType: 'image/png',
      dataUrl: visRes.sanitizedDataUrl,
      blob: visRes.sanitizedBlob,
    };

    // Refinement 1: Post-redaction second OCR + residual sensitive text detection on sanitized PNG
    onProgress?.({ stage: 'residual_ocr_check', label: 'Running post-redaction OCR verification on sanitized PNG' });

    let residualOcrOut: OcrExtractionResult;
    try {
      residualOcrOut = await raceWithTimeoutAndAbort(
        visualAdapter.runResidualOcr(sanitizedImage, (u) => {
          if (!registry.isCurrent(safeSessionId, generationId)) return;
          onProgress?.({
            stage: 'residual_ocr_check',
            label: 'Verifying sanitized PNG for residual OCR text',
            visualProgress: u.progress,
          });
        }),
        timeoutMs,
        input.signal
      );
    } catch (err) {
      const classified = classifyControlError(
        err,
        'residual_ocr',
        'Post-redaction OCR verification failed to run; observation is blocked.'
      );
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        residualOcrVerification: createNotRunResidualSummary('Second OCR pass failed before completion.'),
        error:
          classified.code === 'UNEXPECTED_GATEWAY_ERROR'
            ? {
                code: 'VISUAL_RESIDUAL_OCR_FAILED',
                channel: 'residual_ocr',
                message: 'Post-redaction OCR verification failed; export is blocked.',
              }
            : classified,
      });
    }

    // Re-check freshness after second async OCR pass
    if (!registry.isCurrent(safeSessionId, generationId)) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: 'Observation was superseded during post-redaction OCR verification.',
        },
      });
    }

    const residualSummary = evaluateResidualOcr(
      residualOcrOut,
      sanitizedImage.width,
      sanitizedImage.height
    );

    if (!residualSummary.passed) {
      const failStatus =
        residualSummary.status === 'REVIEW_REQUIRED' ? 'REVIEW_REQUIRED' : 'FAILED';
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: failStatus,
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        residualOcrVerification: residualSummary,
        error: {
          code: 'VISUAL_RESIDUAL_TEXT_DETECTED',
          channel: 'residual_ocr',
          message: residualSummary.note,
        },
      });
    }

    // Final zero-leak metadata verification
    onProgress?.({ stage: 'consistency_check', label: 'Running final metadata zero-leak audit' });

    const metaAudit = verifyGatewayMetadataIsPrivacySafe({
      combinedDetectionMetadata,
      visualNote: visualVerification.safeNote,
      accessibilityNote: accessibilityVerification.safeNote,
      residualOcrNote: residualSummary.note,
      safeErrorMetadata: null,
    });

    if (!metaAudit.ok) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification: {
          ...visualVerification,
          safeNote: '[Withheld due to metadata privacy verification failure]',
        },
        accessibilityVerification: {
          ...accessibilityVerification,
          safeNote: '[Withheld due to metadata privacy verification failure]',
        },
        combinedDetectionMetadata: createEmptyCombinedMetadata(
          'Metadata withheld after privacy verification detected a residual sensitive pattern.'
        ),
        residualOcrVerification: {
          ...residualSummary,
          note: '[Withheld due to metadata privacy verification failure]',
        },
        error: {
          code: 'METADATA_LEAK_DETECTED',
          channel: 'consistency',
          message: metaAudit.reason,
        },
      });
    }

    // Atomic commit (Refinement 5)
    if (!registry.commitResult(safeSessionId, generationId)) {
      return buildBlockedUnifiedResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        policyFingerprintVerified: true,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: 'Observation was superseded before final commit.',
        },
      });
    }

    onProgress?.({ stage: 'completed', label: 'Unified observation verified' });

    return {
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      policyFingerprint: policySnapshot.fingerprint,
      policyFingerprintVerified: true,
      generationId,
      verificationStatus: 'VERIFIED',
      verified: true,
      exportable: true,
      sanitizedImage,
      sanitizedAccessibilityTree: a11yRes.sanitizedTree,
      combinedDetectionMetadata,
      visualVerification,
      accessibilityVerification,
      residualOcrVerification: residualSummary,
      processingDurationMs: Math.max(0, Math.round(nowMs() - startMs)),
      safeErrorMetadata: null,
    };
  } catch (err) {
    const errorMeta = classifyControlError(
      err,
      'gateway',
      'Unexpected Unified Observation Gateway error; export is blocked.'
    );
    onProgress?.({ stage: 'blocked', label: errorMeta.message });
    return buildBlockedUnifiedResult({
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      policyFingerprint: null,
      policyFingerprintVerified: false,
      generationId,
      status: 'FAILED',
      startMs,
      error: errorMeta,
    });
  }
}

export function canExportUnifiedObservation(
  result: UnifiedObservationResult | null,
  registry: SessionGenerationRegistry
): boolean {
  if (!result) return false;
  if (result.verificationStatus !== 'VERIFIED') return false;
  if (!result.verified || !result.exportable) return false;
  if (!result.policyFingerprintVerified || !result.policyFingerprint) return false;
  if (!result.residualOcrVerification.checked || !result.residualOcrVerification.passed) return false;
  if (!result.sanitizedImage || !result.sanitizedImage.blob || !result.sanitizedImage.dataUrl) return false;
  if (!result.sanitizedAccessibilityTree) return false;
  return registry.isCurrent(result.sessionId, result.generationId);
}
