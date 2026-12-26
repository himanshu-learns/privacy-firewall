import { detectSensitiveRegions } from '../detectors';
import { ProcessingGenerationTracker } from '../sessionGuard';
import type {
  BoundingBox,
  DetectionRecord,
  EngineProcessingResult,
  OcrExtractionResult,
  SensitiveCategory,
  SourceImagePayload,
  VerificationStatus,
} from '../types';
import { sanitizeRawAccessibilityTree } from '../accessibility/accessibilityEngine';
import type {
  AccessibilityFailureReasonCode,
  AccessibilityProcessingResult,
} from '../accessibility/types';
import {
  buildCombinedDetectionMetadata,
  createEmptyCombinedMetadata,
  verifyGatewayMetadataIsPrivacySafe,
} from './consistencyChecker';
import {
  byteArraysEqual,
  isSafePngDataUriFormat,
  isValidImageDimension,
  MAX_SANITIZED_PNG_BYTES,
  validateSanitizedPngDataUrlAsync,
} from './imageValidator';
import {
  FALLBACK_OBSERVATION_ID,
  FALLBACK_POLICY_VERSION,
  FALLBACK_SESSION_ID,
  isStrictPlainObject,
  sanitizeCapturedAtForOutput,
  sanitizeIdentifierForOutput,
  validateObservationInput,
  verifyCanonicalPolicySnapshot,
} from './observationValidator';
import type {
  AccessibilityAdapterResponse,
  AccessibilityEngineAdapter,
  CanonicalPolicySnapshot,
  ChannelVerificationSummary,
  GatewayFailureReasonCode,
  GatewayProgressUpdate,
  OriginalOcrCoverageStats,
  ResidualOcrVerificationSummary,
  SafeErrorMetadata,
  SanitizedImageOutput,
  UnifiedObservationInput,
  UnifiedObservationResult,
  VisualAdapterResponse,
  VisualEngineAdapter,
  WorkerResetOutcome,
} from './types';

export const DEFAULT_GATEWAY_TIMEOUT_MS = 45_000;
const GATEWAY_OCR_RESET_TIMEOUT_MS = 5_000;
export const MIN_RESIDUAL_OCR_CONFIDENCE = 45;

/**
 * Module-private unforgeable verification registries (R4.2-AUD-01).
 * Entries are ONLY added inside `finalizeUnifiedResult()` after strict asynchronous
 * PNG decompression/filter validation, Blob byte-equality verification, metadata
 * zero-leak auditing, and atomic session-generation commit inside
 * `processUnifiedObservation()`. No public minting or registration function is exported.
 */
interface VerifiedImageRecord {
  readonly width: number;
  readonly height: number;
  readonly mimeType: 'image/png';
  readonly dataUrl: string;
  readonly blob: Blob;
  readonly blobSize: number;
  readonly blobType: 'image/png';
}

interface VerifiedResultRecord {
  readonly registry: SessionGenerationRegistry;
  readonly sessionId: string;
  readonly observationId: string;
  readonly capturedAt: string;
  readonly policyVersion: string;
  readonly policyFingerprint: string;
  readonly generationId: number;
  readonly sanitizedImage: SanitizedImageOutput;
  readonly sanitizedAccessibilityTree: NonNullable<
    UnifiedObservationResult['sanitizedAccessibilityTree']
  >;
  readonly combinedDetectionMetadata: UnifiedObservationResult['combinedDetectionMetadata'];
  readonly visualVerification: UnifiedObservationResult['visualVerification'];
  readonly accessibilityVerification: UnifiedObservationResult['accessibilityVerification'];
  readonly residualOcrVerification: UnifiedObservationResult['residualOcrVerification'];
}

const verifiedSanitizedImages = new WeakMap<SanitizedImageOutput, VerifiedImageRecord>();
const verifiedUnifiedResults = new WeakMap<UnifiedObservationResult, VerifiedResultRecord>();

const MAX_SNAPSHOT_DEPTH = 64;
const MAX_SNAPSHOT_NODES = 100_000;

type SnapshotOutcome<T> = { ok: true; value: T } | { ok: false; reason: string };

/**
 * Produces a recursively cloned, deeply frozen plain-data snapshot (R4.2.1-AUD-01).
 *
 * Security invariants:
 * - Never invokes accessor properties (getters/setters); rejects them before reading.
 * - Rejects cyclic references safely without throwing or issuing a capability.
 * - Rejects unsupported mutable built-ins (Map, Set, Date, RegExp, TypedArray,
 *   ArrayBuffer, Blob, Error, functions, symbols, bigints, class instances, Array subclasses).
 * - Preserves zero shared mutable references with caller/adapter objects.
 * - Uses Object.defineProperty on fresh containers so keys like '__proto__' cannot pollute prototypes.
 */
function createImmutableJsonSnapshot<T>(value: T): SnapshotOutcome<T> {
  const activeAncestors = new WeakSet<object>();
  let visitedNodes = 0;

  function cloneValue(current: unknown, depth: number, allowUndefined: boolean): SnapshotOutcome<unknown> {
    visitedNodes += 1;
    if (visitedNodes > MAX_SNAPSHOT_NODES) {
      return { ok: false, reason: 'snapshot node limit exceeded' };
    }
    if (depth > MAX_SNAPSHOT_DEPTH) {
      return { ok: false, reason: 'snapshot nesting depth limit exceeded' };
    }

    if (current === null) {
      return { ok: true, value: null };
    }
    if (current === undefined) {
      if (allowUndefined) {
        return { ok: true, value: undefined };
      }
      return { ok: false, reason: 'unexpected undefined value in snapshot' };
    }

    const t = typeof current;
    if (t === 'boolean' || t === 'string') {
      return { ok: true, value: current };
    }
    if (t === 'number') {
      if (!Number.isFinite(current as number)) {
        return { ok: false, reason: 'non-finite number is not permitted in snapshot' };
      }
      return { ok: true, value: current };
    }
    if (t !== 'object') {
      return { ok: false, reason: `unsupported value type "${t}" in snapshot` };
    }

    const obj = current as object;
    if (activeAncestors.has(obj)) {
      return { ok: false, reason: 'cyclic reference detected in snapshot' };
    }

    activeAncestors.add(obj);
    try {
      if (Array.isArray(obj)) {
        if (Object.getPrototypeOf(obj) !== Array.prototype) {
          return { ok: false, reason: 'array subclass is not permitted in snapshot' };
        }
        if (Object.getOwnPropertySymbols(obj).length > 0) {
          return { ok: false, reason: 'symbol property on array is not permitted in snapshot' };
        }
        const ownNames = Object.getOwnPropertyNames(obj);
        if (ownNames.length !== obj.length + 1) {
          // Reject sparse arrays and unexpected extra own string properties on arrays.
          return { ok: false, reason: 'sparse array or extra array property detected in snapshot' };
        }
        const copy: unknown[] = new Array(obj.length);
        for (let i = 0; i < obj.length; i += 1) {
          const desc = Object.getOwnPropertyDescriptor(obj, i);
          if (!desc || desc.get || desc.set) {
            return { ok: false, reason: 'sparse element or accessor property on array detected' };
          }
          const clonedItem = cloneValue(desc.value, depth + 1, false);
          if (!clonedItem.ok) return clonedItem;
          copy[i] = clonedItem.value;
        }
        return { ok: true, value: Object.freeze(copy) };
      }

      if (!isStrictPlainObject(obj)) {
        return { ok: false, reason: 'unsupported non-plain object in snapshot' };
      }
      if (Object.getOwnPropertySymbols(obj).length > 0) {
        return { ok: false, reason: 'symbol property on object is not permitted in snapshot' };
      }

      const copy: Record<string, unknown> =
        Object.getPrototypeOf(obj) === null ? Object.create(null) : {};
      const keys = Object.getOwnPropertyNames(obj);
      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i];
        const desc = Object.getOwnPropertyDescriptor(obj, key);
        if (!desc || desc.get || desc.set) {
          return { ok: false, reason: 'accessor property detected in snapshot' };
        }
        const clonedField = cloneValue(desc.value, depth + 1, true);
        if (!clonedField.ok) return clonedField;
        Object.defineProperty(copy, key, {
          value: clonedField.value,
          enumerable: Boolean(desc.enumerable),
          writable: false,
          configurable: false,
        });
      }
      return { ok: true, value: Object.freeze(copy) };
    } finally {
      activeAncestors.delete(obj);
    }
  }

  const out = cloneValue(value, 0, false);
  if (!out.ok) return out;
  return { ok: true, value: out.value as T };
}

/**
 * Read-only runtime check verifying that a `SanitizedImageOutput` object was issued
 * by the authoritative gateway after strict async PNG validation, remains frozen,
 * and has not had any field swapped or altered. Cannot mint credentials.
 */
export function isGatewayVerifiedSanitizedImage(
  image: SanitizedImageOutput | null | undefined
): image is SanitizedImageOutput {
  if (!image || typeof image !== 'object') return false;
  const record = verifiedSanitizedImages.get(image);
  if (!record) return false;
  if (!Object.isFrozen(image)) return false;
  if (image.width !== record.width || image.height !== record.height) return false;
  if (image.mimeType !== 'image/png' || image.mimeType !== record.mimeType) return false;
  if (image.dataUrl !== record.dataUrl) return false;
  if (image.blob !== record.blob) return false;
  if (image.blob.size !== record.blobSize || image.blob.type !== record.blobType) return false;
  if (
    !isValidImageDimension(record.width) ||
    !isValidImageDimension(record.height) ||
    !isSafePngDataUriFormat(record.dataUrl)
  ) {
    return false;
  }
  return true;
}

/**
 * Read-only runtime check verifying that a `UnifiedObservationResult` object was
 * produced and committed by the authoritative gateway, remains deeply frozen, binds
 * cleanly to its issued `sanitizedImage` and metadata snapshots, and passes all
 * verification invariants. Cannot mint credentials.
 */
export function isGatewayVerifiedResult(
  result: UnifiedObservationResult | null | undefined
): result is UnifiedObservationResult {
  if (!result || typeof result !== 'object') return false;
  const record = verifiedUnifiedResults.get(result);
  if (!record) return false;
  if (!Object.isFrozen(result)) return false;
  if (result.sessionId !== record.sessionId) return false;
  if (result.observationId !== record.observationId) return false;
  if (result.capturedAt !== record.capturedAt) return false;
  if (result.policyVersion !== record.policyVersion) return false;
  if (result.policyFingerprint !== record.policyFingerprint) return false;
  if (!result.policyFingerprintVerified || !result.policyFingerprint) return false;
  if (result.generationId !== record.generationId) return false;
  if (result.verificationStatus !== 'VERIFIED') return false;
  if (!result.verified || !result.exportable) return false;
  if (result.sanitizedImage !== record.sanitizedImage) return false;
  if (result.sanitizedAccessibilityTree !== record.sanitizedAccessibilityTree) return false;
  if (result.combinedDetectionMetadata !== record.combinedDetectionMetadata) return false;
  if (result.visualVerification !== record.visualVerification) return false;
  if (result.accessibilityVerification !== record.accessibilityVerification) return false;
  if (result.residualOcrVerification !== record.residualOcrVerification) return false;
  if (!Object.isFrozen(result.sanitizedAccessibilityTree)) return false;
  if (!Object.isFrozen(result.combinedDetectionMetadata)) return false;
  if (!Object.isFrozen(result.residualOcrVerification)) return false;
  if (result.visualVerification !== null && !Object.isFrozen(result.visualVerification)) return false;
  if (result.accessibilityVerification !== null && !Object.isFrozen(result.accessibilityVerification)) {
    return false;
  }
  if (!result.residualOcrVerification.checked || !result.residualOcrVerification.passed) {
    return false;
  }
  return isGatewayVerifiedSanitizedImage(result.sanitizedImage);
}

const WITHHELD_NOTE = '[Withheld due to metadata privacy verification failure]';

const ALLOWED_SENSITIVE_CATEGORIES: ReadonlySet<string> = new Set<SensitiveCategory>([
  'email',
  'phone',
  'bank_account',
  'payment_card',
  'api_key',
  'ip_address',
]);

const ALLOWED_VERIFICATION_STATUSES: ReadonlySet<string> = new Set<VerificationStatus>([
  'VERIFIED',
  'INSUFFICIENT_COVERAGE',
  'REVIEW_REQUIRED',
  'FAILED',
]);

const ALLOWED_ACCESSIBILITY_FAILURE_CODES: ReadonlySet<string> = new Set<AccessibilityFailureReasonCode>([
  'INVALID_SCHEMA',
  'EMPTY_TREE',
  'NO_INSPECTABLE_FIELDS',
  'CIRCULAR_REFERENCE',
  'MAX_DEPTH_EXCEEDED',
  'MAX_NODES_EXCEEDED',
  'MAX_FIELD_LENGTH_EXCEEDED',
  'UNINSPECTABLE_UNKNOWN_FIELDS',
  'SHADOWED_ALIAS_CONFLICT',
  'INVALID_ATTRIBUTE',
  'INVALID_STATES',
  'INVALID_BOUNDS',
  'DUPLICATE_NODE_ID',
  'SENSITIVE_RELATIONSHIP_ID',
  'SENSITIVE_EXTRA_KEY',
  'SENSITIVE_STRUCTURAL_IDENTIFIER',
  'SEMANTIC_BYPASS_BLOCKED',
  'MANUAL_OVERRIDE_UNMASKED',
  'ECHOED_SHORT_SECRET',
  'UNMASKED_UNCERTAIN',
  'VERIFICATION_FAILED',
  'UNEXPECTED_ERROR',
]);

function isAllowedCategory(value: unknown): value is SensitiveCategory {
  return typeof value === 'string' && ALLOWED_SENSITIVE_CATEGORIES.has(value);
}

function isAllowedA11yFailureCode(value: unknown): value is AccessibilityFailureReasonCode {
  return typeof value === 'string' && ALLOWED_ACCESSIBILITY_FAILURE_CODES.has(value);
}

function isValidBoundingBox(box: unknown): box is BoundingBox {
  if (!box || typeof box !== 'object') return false;
  const b = box as Record<string, unknown>;
  return (
    typeof b.x0 === 'number' &&
    typeof b.y0 === 'number' &&
    typeof b.x1 === 'number' &&
    typeof b.y1 === 'number' &&
    Number.isFinite(b.x0) &&
    Number.isFinite(b.y0) &&
    Number.isFinite(b.x1) &&
    Number.isFinite(b.y1) &&
    b.x1 > b.x0 &&
    b.y1 > b.y0
  );
}

function validateVisualAdapterEnvelope(
  env: unknown
): { ok: true } | { ok: false; reason: string } {
  if (!isStrictPlainObject(env)) {
    return { ok: false, reason: 'Visual adapter response envelope was not a plain object.' };
  }
  if (
    typeof env.observationId !== 'string' ||
    typeof env.policyVersion !== 'string' ||
    typeof env.policyFingerprint !== 'string'
  ) {
    return { ok: false, reason: 'Visual adapter envelope is missing required string bindings.' };
  }
  const res = env.result;
  if (!res || typeof res !== 'object') {
    return { ok: false, reason: 'Visual adapter response is missing result payload.' };
  }
  const r = res as Record<string, unknown>;
  if (typeof r.verificationStatus !== 'string' || !ALLOWED_VERIFICATION_STATUSES.has(r.verificationStatus)) {
    return { ok: false, reason: 'Visual adapter returned an unrecognized verificationStatus.' };
  }
  if (typeof r.verified !== 'boolean') {
    return { ok: false, reason: 'Visual adapter returned a non-boolean verified flag.' };
  }
  if (!Array.isArray(r.categoriesDetected) || !r.categoriesDetected.every(isAllowedCategory)) {
    return { ok: false, reason: 'Visual adapter returned an unrecognized sensitive category.' };
  }
  if (!Array.isArray(r.detections)) {
    return { ok: false, reason: 'Visual adapter returned invalid detections metadata.' };
  }
  for (const det of r.detections) {
    if (!det || typeof det !== 'object') {
      return { ok: false, reason: 'Visual adapter returned a malformed detection entry.' };
    }
    const d = det as Record<string, unknown>;
    if (!isAllowedCategory(d.category)) {
      return { ok: false, reason: 'Visual adapter returned an unrecognized detection category.' };
    }
    if (d.certainty !== 'confirmed' && d.certainty !== 'uncertain') {
      return { ok: false, reason: 'Visual adapter returned an invalid detection certainty.' };
    }
  }
  return { ok: true };
}

function validateAccessibilityAdapterEnvelope(
  env: unknown
): { ok: true } | { ok: false; reason: string } {
  if (!isStrictPlainObject(env)) {
    return { ok: false, reason: 'Accessibility adapter response envelope was not a plain object.' };
  }
  if (
    typeof env.observationId !== 'string' ||
    typeof env.policyVersion !== 'string' ||
    typeof env.policyFingerprint !== 'string'
  ) {
    return { ok: false, reason: 'Accessibility adapter envelope is missing required string bindings.' };
  }
  const res = env.result;
  if (!res || typeof res !== 'object') {
    return { ok: false, reason: 'Accessibility adapter response is missing result payload.' };
  }
  const r = res as Record<string, unknown>;
  if (typeof r.verificationStatus !== 'string' || !ALLOWED_VERIFICATION_STATUSES.has(r.verificationStatus)) {
    return { ok: false, reason: 'Accessibility adapter returned an unrecognized verificationStatus.' };
  }
  if (typeof r.verified !== 'boolean' || typeof r.exportable !== 'boolean') {
    return { ok: false, reason: 'Accessibility adapter returned non-boolean verification flags.' };
  }
  if (r.failureReasonCode !== undefined && !isAllowedA11yFailureCode(r.failureReasonCode)) {
    return { ok: false, reason: 'Accessibility adapter returned an unrecognized failureReasonCode.' };
  }
  if (!Array.isArray(r.categoriesDetected) || !r.categoriesDetected.every(isAllowedCategory)) {
    return { ok: false, reason: 'Accessibility adapter returned an unrecognized sensitive category.' };
  }
  if (!Array.isArray(r.detections)) {
    return { ok: false, reason: 'Accessibility adapter returned invalid detections metadata.' };
  }
  for (const det of r.detections) {
    if (!det || typeof det !== 'object') {
      return { ok: false, reason: 'Accessibility adapter returned a malformed detection entry.' };
    }
    const d = det as Record<string, unknown>;
    if (!isAllowedCategory(d.category)) {
      return { ok: false, reason: 'Accessibility adapter returned an unrecognized detection category.' };
    }
    if (d.certainty !== 'confirmed' && d.certainty !== 'uncertain') {
      return { ok: false, reason: 'Accessibility adapter returned an invalid detection certainty.' };
    }
  }
  return { ok: true };
}

/**
 * Fixed gateway-authored notes keyed strictly by enumerated status values.
 * Raw channel `verificationNote` strings are NEVER forwarded directly in outputs.
 */
function getGatewayVisualSafeNote(status: VerificationStatus, reasonCode?: string): string {
  if (reasonCode === 'VISUAL_UNMASKED_CONFIRMED') {
    return 'Visual channel blocked: a confirmed sensitive region remained unmasked.';
  }
  switch (status) {
    case 'VERIFIED':
      return 'Visual channel verified: opaque masks confirmed on detected regions.';
    case 'INSUFFICIENT_COVERAGE':
      return 'Visual channel blocked: insufficient OCR coverage to verify redaction.';
    case 'REVIEW_REQUIRED':
      return 'Visual channel blocked: manual review required before export.';
    case 'FAILED':
      return 'Visual channel blocked: verification did not complete cleanly.';
  }
}

function getGatewayAccessibilitySafeNote(status: VerificationStatus, reasonCode?: string): string {
  if (status === 'VERIFIED') {
    return 'Accessibility channel verified: sensitive fields sanitized under allowlist.';
  }
  if (reasonCode === 'UNCLASSIFIED_FIELD') {
    return 'Accessibility channel blocked: unclassified field requires review.';
  }
  if (status === 'INSUFFICIENT_COVERAGE') {
    return 'Accessibility channel blocked: insufficient tree coverage for verification.';
  }
  if (status === 'REVIEW_REQUIRED') {
    return 'Accessibility channel blocked: manual review required before export.';
  }
  return 'Accessibility channel blocked: verification did not complete cleanly.';
}

/**
 * Fixed gateway-authored error messages keyed by enumerated reason codes.
 * Raw thrown errors or engine strings are never echoed to callers.
 */
function getGatewayFailureMessage(
  code: GatewayFailureReasonCode | string,
  channel: SafeErrorMetadata['channel'],
  fallback?: string
): string {
  switch (code) {
    case 'INVALID_OBSERVATION_METADATA':
      return fallback ?? 'Observation metadata validation failed; export is blocked.';
    case 'INVALID_POLICY_SNAPSHOT':
      return fallback ?? 'Privacy policy snapshot validation failed; export is blocked.';
    case 'MISSING_VISUAL_INPUT':
      return 'Screenshot image is required for unified observation verification.';
    case 'MISSING_ACCESSIBILITY_INPUT':
      return 'Accessibility tree is required for unified observation verification.';
    case 'OBSERVATION_ID_MISMATCH':
      return 'One or more engine results did not match the active observationId.';
    case 'POLICY_VERSION_MISMATCH':
      return 'Engine results reported mismatched policy versions; export is blocked.';
    case 'POLICY_FINGERPRINT_MISMATCH':
      return 'Canonical policy fingerprint verification failed; export is blocked.';
    case 'STALE_GENERATION':
      return 'Observation was superseded or invalidated before completion.';
    case 'PROCESSING_CANCELLED':
      return fallback ?? 'Observation processing was cancelled and session generation invalidated; export is blocked.';
    case 'PROCESSING_TIMEOUT':
      return fallback ?? 'Observation processing timed out and session generation was invalidated; export is blocked.';
    case 'VISUAL_NOT_VERIFIED':
      return 'Visual Privacy Engine did not verify the screenshot; entire observation is blocked.';
    case 'VISUAL_UNMASKED_CONFIRMED':
      return 'Confirmed visual detection remained unmasked (manual override blocked in gateway mode).';
    case 'VISUAL_RESIDUAL_TEXT_DETECTED':
      return fallback ?? 'Post-redaction OCR detected residual sensitive content; export is blocked.';
    case 'VISUAL_RESIDUAL_OCR_FAILED':
      return 'Post-redaction OCR verification failed; export is blocked.';
    case 'VISUAL_RESIDUAL_OCR_LOW_CONFIDENCE':
      return 'Post-redaction OCR confidence was too low to verify safe redaction; manual review required.';
    case 'VISUAL_RESIDUAL_OCR_INSUFFICIENT_COVERAGE':
      return fallback ?? 'Post-redaction OCR returned insufficient coverage to confirm redaction; export is blocked.';
    case 'INVALID_SANITIZED_IMAGE':
      return fallback ?? 'Sanitized image failed strict PNG integrity or dimension validation; export is blocked.';
    case 'ACCESSIBILITY_NOT_VERIFIED':
      return 'Accessibility Privacy Engine did not verify the tree; entire observation is blocked.';
    case 'UNINSPECTABLE_UNKNOWN_FIELDS':
      return 'Accessibility tree contains unclassified unknown fields that require manual review; observation withheld and dispatch blocked.';
    case 'METADATA_LEAK_DETECTED':
      return 'Gateway metadata privacy verification failed; channel metadata withheld and export blocked.';
    default:
      if (channel === 'visual') {
        return 'Visual Privacy Engine failed unexpectedly; entire observation is blocked.';
      }
      if (channel === 'accessibility') {
        return 'Accessibility Privacy Engine failed unexpectedly; entire observation is blocked.';
      }
      if (channel === 'residual_ocr') {
        return 'Post-redaction OCR verification failed unexpectedly; export is blocked.';
      }
      return 'Unexpected Unified Observation Gateway error; export is blocked.';
  }
}

/**
 * Per-session generation registry wrapping `ProcessingGenerationTracker` (Refinement 3).
 * Starting a new observation or invalidating a timed-out generation affects ONLY
 * that session; independent sessions run concurrently without interference.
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

  /**
   * Invalidates the session ONLY if `generationId` is still the active generation.
   * Prevents a timed-out older call from accidentally invalidating a newer observation.
   */
  invalidateSessionIfCurrent(sessionId: string, generationId: number): boolean {
    const tracker = this.trackers.get(sessionId);
    if (!tracker || !tracker.isCurrent(generationId)) return false;
    tracker.invalidate();
    return true;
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

// FIFO queue serializing local Tesseract.js worker calls across concurrent sessions.
// Unlike a naive promise chain, a slot is explicitly released on timeout/abort once
// worker termination is triggered so a hung worker can NEVER permanently block the queue.
let ocrQueueTail: Promise<void> = Promise.resolve();

function waitPromiseWithTimeout(
  promise: Promise<void>,
  timeoutMs: number
): Promise<'completed' | 'timed_out'> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    promise.then(
      () => 'completed' as const,
      () => 'completed' as const
    ),
    new Promise<'timed_out'>((resolve) => {
      timer = setTimeout(() => resolve('timed_out'), timeoutMs);
    }),
  ]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}

export async function enqueueOcrWorkWithControl<T>(
  work: (slotSignal: AbortSignal) => Promise<T>,
  options: {
    signal?: AbortSignal;
    onResetWorker?: () => Promise<void> | void;
    resetTimeoutMs?: number;
    onResetTimeout?: () => void;
  } = {}
): Promise<T> {
  const resetTimeoutMs =
    typeof options.resetTimeoutMs === 'number' &&
    Number.isFinite(options.resetTimeoutMs) &&
    options.resetTimeoutMs > 0
      ? options.resetTimeoutMs
      : GATEWAY_OCR_RESET_TIMEOUT_MS;
  const prevTail = ocrQueueTail;
  let releaseSlot!: () => void;
  let slotReleased = false;
  const slotDone = new Promise<void>((resolve) => {
    releaseSlot = () => {
      if (slotReleased) return;
      slotReleased = true;
      resolve();
    };
  });
  ocrQueueTail = slotDone;

  // Wait for previous slot OR immediate cancellation of this queued caller.
  // CRITICAL: When cancelled while waiting, B MUST hold its slot until `prevTail`
  // settles (`prevTail.then(releaseSlot, releaseSlot)`) so later job C can NEVER
  // overlap still-running predecessor job A.
  await new Promise<void>((resolve, reject) => {
    if (options.signal?.aborted) {
      prevTail.then(releaseSlot, releaseSlot);
      reject(new Error('PROCESSING_CANCELLED: Queued OCR work cancelled before start.'));
      return;
    }
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      prevTail.then(releaseSlot, releaseSlot);
      reject(new Error('PROCESSING_CANCELLED: Queued OCR work cancelled before start.'));
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    prevTail.then(
      () => {
        if (settled) return;
        settled = true;
        options.signal?.removeEventListener('abort', onAbort);
        resolve();
      },
      () => {
        if (settled) return;
        settled = true;
        options.signal?.removeEventListener('abort', onAbort);
        resolve();
      }
    );
  });

  if (options.signal?.aborted) {
    releaseSlot();
    throw new Error('PROCESSING_CANCELLED: OCR work cancelled before start.');
  }

  const slotController = new AbortController();
  type ResetState = 'none' | 'waiting' | 'completed' | 'timed_out';
  let resetState: ResetState = 'none';
  let activeResetPromise: Promise<void> | null = null;
  let resetWaitPromise: Promise<void> | null = null;
  let resetTimeoutNotified = false;
  const triggerResetOnce = (): Promise<void> | null => {
    if (!options.onResetWorker) return null;
    if (!activeResetPromise) {
      activeResetPromise = Promise.resolve()
        .then(() => options.onResetWorker!())
        .then(
          () => undefined,
          () => undefined
        );
    }
    return activeResetPromise;
  };

  // R4.1-04: Create at most ONE bounded reset wait per job so `finally` never
  // imposes a second `resetTimeoutMs` delay after `forwardAbort` already waited.
  const waitResetBoundedOnce = (resetPromise: Promise<void>): Promise<void> => {
    if (resetState === 'completed' || resetState === 'timed_out') {
      return Promise.resolve();
    }
    if (!resetWaitPromise) {
      resetState = 'waiting';
      resetWaitPromise = waitPromiseWithTimeout(resetPromise, resetTimeoutMs).then((outcome) => {
        if (outcome === 'timed_out') {
          resetState = 'timed_out';
          if (!resetTimeoutNotified) {
            resetTimeoutNotified = true;
            // R4-5 / F-05: A permanently hung reset must not deadlock the FIFO queue.
            // Quarantine notification lets the engine discard the hung instance safely.
            options.onResetTimeout?.();
          }
        } else {
          resetState = 'completed';
        }
      });
    }
    return resetWaitPromise;
  };

  const forwardAbort = () => {
    slotController.abort();
    const resetPromise = triggerResetOnce();
    if (resetPromise) {
      // Release once reset finishes OR resetTimeoutMs elapses so a hung reset cannot stall the queue.
      void waitResetBoundedOnce(resetPromise).finally(() => releaseSlot());
    } else {
      releaseSlot();
    }
  };
  options.signal?.addEventListener('abort', forwardAbort, { once: true });

  try {
    return await work(slotController.signal);
  } finally {
    options.signal?.removeEventListener('abort', forwardAbort);
    // CRITICAL (R3 + R4-5 + R4.1-04): Reuse the single memoized bounded reset wait
    // before releasing the FIFO slot (0ms extra delay if already completed or timed out).
    if (activeResetPromise) {
      await waitResetBoundedOnce(activeResetPromise);
    }
    releaseSlot();
  }
}

async function decodeDataUrlToCanvas(
  dataUrl: string,
  expectedWidth: number,
  expectedHeight: number
): Promise<HTMLCanvasElement> {
  if (!isSafePngDataUriFormat(dataUrl)) {
    throw new Error('INVALID_SANITIZED_IMAGE: Refusing to decode non-PNG data URI.');
  }

  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('Failed to decode sanitized PNG for residual OCR check.'));
    el.src = dataUrl;
  });

  const width = img.naturalWidth || img.width;
  const height = img.naturalHeight || img.height;
  if (width !== expectedWidth || height !== expectedHeight) {
    throw new Error('INVALID_SANITIZED_IMAGE: Decoded image dimensions did not match metadata.');
  }

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx || canvas.width <= 0 || canvas.height <= 0) {
    throw new Error('Could not acquire 2D canvas context for residual OCR verification.');
  }
  ctx.drawImage(img, 0, 0);
  return canvas;
}

function buildHealthCheckCanvas(): HTMLCanvasElement {
  const canvas = document.createElement('canvas');
  canvas.width = 360;
  canvas.height = 80;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Could not acquire 2D canvas context for OCR health calibration.');
  }
  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000000';
  ctx.font = 'bold 28px Arial, sans-serif';
  ctx.fillText('HEALTH CHECK 2026', 24, 50);
  return canvas;
}

/**
 * Default browser VisualEngineAdapter wrapping v0.1 engine functions without modifying them.
 * - Independently recomputes and verifies the canonical policy fingerprint before running OCR.
 * - Propagates AbortSignal and triggers controlled worker reset on cancellation/timeout.
 * - Drops all raw OCR text strings before returning to the gateway (boxes & counts only).
 */
export function createDefaultVisualEngineAdapter(): VisualEngineAdapter {
  // Maps each active run AbortSignal to the exact OCR worker epoch it started on,
  // preventing a late/cancelled run from terminating a newer session's worker or double-bumping epoch.
  const signalToEpoch = new WeakMap<AbortSignal, number>();
  const signalToSlotSignal = new WeakMap<AbortSignal, AbortSignal>();
  // Tracks coalesced reset outcome & in-flight promise per AbortSignal (R4.1-AUD-01) so
  // `forwardAbort` firing before `triggerWorkerReset()` never loses the real reset outcome.
  const signalResetState = new WeakMap<AbortSignal, WorkerResetOutcome>();
  const signalResetPromise = new WeakMap<AbortSignal, Promise<boolean>>();
  let cachedHasActiveOcrWorker: ((expectedEpoch?: number) => boolean) | null = null;
  let cachedWasResetTriggeredForSignal: ((signal: AbortSignal) => boolean) | null = null;

  const didOwnSlotTriggerReset = (signal: AbortSignal | undefined): boolean => {
    if (!signal || !cachedWasResetTriggeredForSignal) return false;
    const slotSig = signalToSlotSignal.get(signal);
    return slotSig ? cachedWasResetTriggeredForSignal(slotSig) : false;
  };

  const triggerCoalescedReset = (
    signal: AbortSignal | undefined,
    explicitEpoch: number | null,
    terminateFn: (
      expectedEpoch: number,
      opts?: { timeoutMs?: number; markTimedOut?: boolean }
    ) => Promise<boolean>
  ): Promise<boolean> => {
    if (signal) {
      const existing = signalResetPromise.get(signal);
      if (existing) return existing;
    }

    const epoch = explicitEpoch ?? (signal ? signalToEpoch.get(signal) ?? null : null);
    if (epoch === null) {
      const alreadyReset = didOwnSlotTriggerReset(signal);
      if (signal) signalResetState.set(signal, alreadyReset ? 'triggered' : 'not_triggered');
      return Promise.resolve(alreadyReset);
    }

    if (didOwnSlotTriggerReset(signal)) {
      if (signal) signalResetState.set(signal, 'triggered');
      const resolved = Promise.resolve(true);
      if (signal) signalResetPromise.set(signal, resolved);
      return resolved;
    }

    if (signal) {
      signalResetState.set(signal, 'indeterminate');
    }

    const resetPromise = Promise.resolve()
      .then(() => terminateFn(epoch, { timeoutMs: GATEWAY_OCR_RESET_TIMEOUT_MS }))
      .then(
        (triggered) => {
          const effectiveTriggered = triggered || didOwnSlotTriggerReset(signal);
          if (signal) {
            signalResetState.set(signal, effectiveTriggered ? 'triggered' : 'not_triggered');
          }
          return effectiveTriggered;
        },
        () => {
          if (signal) {
            signalResetState.set(signal, didOwnSlotTriggerReset(signal) ? 'triggered' : 'indeterminate');
          }
          return didOwnSlotTriggerReset(signal);
        }
      );

    if (signal) {
      signalResetPromise.set(signal, resetPromise);
    }
    return resetPromise;
  };

  return {
    async process(
      screenshot: SourceImagePayload,
      policySnapshot: CanonicalPolicySnapshot,
      context
    ): Promise<VisualAdapterResponse> {
      const verifiedSnap = verifyCanonicalPolicySnapshot(policySnapshot);
      if (!verifiedSnap.ok) {
        throw new Error('POLICY_FINGERPRINT_MISMATCH: Visual adapter rejected invalid policy snapshot.');
      }

      const {
        processScreenshotLocally,
        evaluateAndRedactImage,
        getOcrWorkerEpoch,
        terminateOcrWorkerIfEpoch,
        hasActiveOcrWorkerOrInit,
        wasWorkerResetTriggeredForSignal,
      } = await import('../privacyEngine');
      cachedHasActiveOcrWorker = hasActiveOcrWorkerOrInit;
      cachedWasResetTriggeredForSignal = wasWorkerResetTriggeredForSignal;

      let slotEpoch: number | null = null;

      return enqueueOcrWorkWithControl(
        async (slotSignal) => {
          slotEpoch = getOcrWorkerEpoch();
          if (context.signal) {
            signalToEpoch.set(context.signal, slotEpoch);
            signalToSlotSignal.set(context.signal, slotSignal);
          }
          try {
            const out = await processScreenshotLocally(
              screenshot,
              verifiedSnap.policy,
              context.onProgress,
              slotSignal
            );

            let finalResult = out.result;
            if (context.overrides && Object.keys(context.overrides).length > 0) {
              const overridden = await evaluateAndRedactImage(
                screenshot,
                out.ocrResult,
                verifiedSnap.policy,
                context.overrides,
                out.candidates
              );
              finalResult = overridden.result;
            }

            // Extract numeric boxes only — never forward raw OCR word/line text to gateway.
            const wordBoxes: Array<{ x0: number; y0: number; x1: number; y1: number }> = [];
            for (const line of out.ocrResult.lines) {
              for (const w of line.words) {
                wordBoxes.push({
                  x0: w.bbox.x0,
                  y0: w.bbox.y0,
                  x1: w.bbox.x1,
                  y1: w.bbox.y1,
                });
              }
            }

            return {
              observationId: context.observationId,
              policyVersion: context.policyVersion,
              policyFingerprint: verifiedSnap.fingerprint,
              result: finalResult,
              originalOcrStats: {
                totalWords: out.ocrResult.totalWords,
                meanConfidence: out.ocrResult.meanConfidence,
                wordBoxes,
              },
            };
          } finally {
            if (context.signal && !context.signal.aborted) {
              signalToEpoch.delete(context.signal);
            }
          }
        },
        {
          signal: context.signal,
          resetTimeoutMs: GATEWAY_OCR_RESET_TIMEOUT_MS,
          onResetWorker: async () => {
            if (slotEpoch === null) return;
            await triggerCoalescedReset(context.signal, slotEpoch, terminateOcrWorkerIfEpoch);
          },
        }
      );
    },

    async runResidualOcr(
      sanitizedImage: SanitizedImageOutput,
      onProgress,
      signal
    ): Promise<OcrExtractionResult> {
      const {
        runLocalOcr,
        getOcrWorkerEpoch,
        terminateOcrWorkerIfEpoch,
        hasActiveOcrWorkerOrInit,
        wasWorkerResetTriggeredForSignal,
      } = await import('../privacyEngine');
      cachedHasActiveOcrWorker = hasActiveOcrWorkerOrInit;
      cachedWasResetTriggeredForSignal = wasWorkerResetTriggeredForSignal;

      let slotEpoch: number | null = null;

      return enqueueOcrWorkWithControl(
        async (slotSignal) => {
          slotEpoch = getOcrWorkerEpoch();
          if (signal) {
            signalToEpoch.set(signal, slotEpoch);
            signalToSlotSignal.set(signal, slotSignal);
          }
          try {
            const canvas = await decodeDataUrlToCanvas(
              sanitizedImage.dataUrl,
              sanitizedImage.width,
              sanitizedImage.height
            );
            return await runLocalOcr(canvas, onProgress, { signal: slotSignal });
          } finally {
            if (signal && !signal.aborted) {
              signalToEpoch.delete(signal);
            }
          }
        },
        {
          signal,
          resetTimeoutMs: GATEWAY_OCR_RESET_TIMEOUT_MS,
          onResetWorker: async () => {
            if (slotEpoch === null) return;
            await triggerCoalescedReset(signal, slotEpoch, terminateOcrWorkerIfEpoch);
          },
        }
      );
    },

    async runOcrHealthCheck(signal): Promise<{ healthy: boolean; detectedWords: number }> {
      const {
        runLocalOcr,
        getOcrWorkerEpoch,
        terminateOcrWorkerIfEpoch,
        hasActiveOcrWorkerOrInit,
        wasWorkerResetTriggeredForSignal,
      } = await import('../privacyEngine');
      cachedHasActiveOcrWorker = hasActiveOcrWorkerOrInit;
      cachedWasResetTriggeredForSignal = wasWorkerResetTriggeredForSignal;

      let slotEpoch: number | null = null;

      return enqueueOcrWorkWithControl(
        async (slotSignal) => {
          slotEpoch = getOcrWorkerEpoch();
          if (signal) {
            signalToEpoch.set(signal, slotEpoch);
            signalToSlotSignal.set(signal, slotSignal);
          }
          try {
            const canvas = buildHealthCheckCanvas();
            const healthOcr = await runLocalOcr(canvas, undefined, { signal: slotSignal });
            const detectedText = healthOcr.lines.map((l) => l.text).join(' ').toUpperCase();
            const hasExpectedTokens =
              detectedText.includes('HEALTH') ||
              detectedText.includes('CHECK') ||
              detectedText.includes('2026');
            return {
              healthy: healthOcr.totalWords > 0 && hasExpectedTokens,
              detectedWords: healthOcr.totalWords,
            };
          } finally {
            if (signal && !signal.aborted) {
              signalToEpoch.delete(signal);
            }
          }
        },
        {
          signal,
          resetTimeoutMs: GATEWAY_OCR_RESET_TIMEOUT_MS,
          onResetWorker: async () => {
            if (slotEpoch === null) return;
            await triggerCoalescedReset(signal, slotEpoch, terminateOcrWorkerIfEpoch);
          },
        }
      );
    },

    hasActiveWorkerForSignal(signal: AbortSignal): boolean {
      const epoch = signalToEpoch.get(signal);
      if (epoch === undefined) return false;
      if (cachedHasActiveOcrWorker) {
        return cachedHasActiveOcrWorker(epoch);
      }
      return true;
    },

    getResetOutcomeForSignal(signal: AbortSignal): WorkerResetOutcome | undefined {
      if (didOwnSlotTriggerReset(signal)) {
        return 'triggered';
      }
      return signalResetState.get(signal);
    },

    async resetWorkerForSignal(signal: AbortSignal): Promise<boolean> {
      const existing = signalResetPromise.get(signal);
      if (existing) return await existing;
      const epoch = signalToEpoch.get(signal);
      if (epoch === undefined) {
        signalResetState.set(signal, 'not_triggered');
        return false;
      }
      signalToEpoch.delete(signal);
      const { terminateOcrWorkerIfEpoch } = await import('../privacyEngine');
      return await triggerCoalescedReset(signal, epoch, terminateOcrWorkerIfEpoch);
    },

    async resetWorker(): Promise<boolean> {
      const { hasActiveOcrWorkerOrInit, terminateOcrWorker } = await import('../privacyEngine');
      const hadActive = hasActiveOcrWorkerOrInit();
      await terminateOcrWorker({ timeoutMs: GATEWAY_OCR_RESET_TIMEOUT_MS });
      return hadActive;
    },
  };
}

/**
 * Default AccessibilityEngineAdapter wrapping v0.2 `sanitizeRawAccessibilityTree`.
 * Independently recomputes and verifies the canonical policy fingerprint before sanitizing.
 */
export function createDefaultAccessibilityEngineAdapter(): AccessibilityEngineAdapter {
  return {
    process(
      rawTree: unknown,
      policySnapshot: CanonicalPolicySnapshot,
      context
    ): AccessibilityAdapterResponse {
      const verifiedSnap = verifyCanonicalPolicySnapshot(policySnapshot);
      if (!verifiedSnap.ok) {
        throw new Error('POLICY_FINGERPRINT_MISMATCH: Accessibility adapter rejected invalid policy snapshot.');
      }

      const result = sanitizeRawAccessibilityTree(
        rawTree,
        verifiedSnap.policy,
        context.options
      );
      return {
        observationId: context.observationId,
        policyVersion: context.policyVersion,
        policyFingerprint: verifiedSnap.fingerprint,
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

function createNotRunResidualSummary(
  note = 'Residual OCR verification was not run.'
): ResidualOcrVerificationSummary {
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

function boxCoverageRatio(inner: BoundingBox, outer: BoundingBox, paddingPx = 4): number {
  const ox0 = outer.x0 - paddingPx;
  const oy0 = outer.y0 - paddingPx;
  const ox1 = outer.x1 + paddingPx;
  const oy1 = outer.y1 + paddingPx;

  const ix0 = Math.max(inner.x0, ox0);
  const iy0 = Math.max(inner.y0, oy0);
  const ix1 = Math.min(inner.x1, ox1);
  const iy1 = Math.min(inner.y1, oy1);

  if (ix1 <= ix0 || iy1 <= iy0) return 0;
  const innerArea = Math.max(1, (inner.x1 - inner.x0) * (inner.y1 - inner.y0));
  const interArea = (ix1 - ix0) * (iy1 - iy0);
  return interArea / innerArea;
}

function areAllOriginalWordBoxesCoveredByMasks(
  originalOcrStats: OriginalOcrCoverageStats | undefined,
  detections: ReadonlyArray<DetectionRecord>
): { known: boolean; allCovered: boolean } {
  if (!originalOcrStats) {
    return { known: false, allCovered: false };
  }
  if (
    !Number.isInteger(originalOcrStats.totalWords) ||
    originalOcrStats.totalWords <= 0 ||
    !Array.isArray(originalOcrStats.wordBoxes) ||
    originalOcrStats.wordBoxes.length !== originalOcrStats.totalWords
  ) {
    return { known: false, allCovered: false };
  }

  // Validate every original word box (finite coordinates, positive dimensions, no duplicates)
  const seenBoxKeys = new Set<string>();
  for (const wb of originalOcrStats.wordBoxes) {
    if (!isValidBoundingBox(wb)) {
      return { known: false, allCovered: false };
    }
    const key = `${wb.x0},${wb.y0},${wb.x1},${wb.y1}`;
    if (seenBoxKeys.has(key)) {
      return { known: false, allCovered: false };
    }
    seenBoxKeys.add(key);
  }

  const verifiedMaskBoxes = detections
    .filter((d) => d.redacted && d.verifiedMask && d.hasReliableBoundingBox && isValidBoundingBox(d.bbox))
    .map((d) => d.bbox);

  if (verifiedMaskBoxes.length === 0) {
    return { known: true, allCovered: false };
  }

  for (const wb of originalOcrStats.wordBoxes) {
    const covered = verifiedMaskBoxes.some((mb) => boxCoverageRatio(wb, mb, 6) >= 0.85);
    if (!covered) {
      return { known: true, allCovered: false };
    }
  }
  return { known: true, allCovered: true };
}

function summarizeVisualChannel(
  res: EngineProcessingResult,
  obsMatched: boolean,
  verMatched: boolean,
  fpMatched: boolean,
  reasonCodeOverride?: string
): ChannelVerificationSummary {
  const safeCategories = res.categoriesDetected.filter(isAllowedCategory);
  const safeStatus: VerificationStatus = ALLOWED_VERIFICATION_STATUSES.has(res.verificationStatus)
    ? res.verificationStatus
    : 'FAILED';
  return {
    status: safeStatus,
    verified: res.verified === true,
    policyFingerprintMatched: fpMatched,
    observationIdMatched: obsMatched,
    policyVersionMatched: verMatched,
    durationMs: Number.isFinite(res.durationMs) && res.durationMs >= 0 ? res.durationMs : 0,
    detectionCount: res.detections.length,
    confirmedCount: res.confirmedDetections.length,
    uncertainCount: res.uncertainDetections.length,
    redactedCount: Number.isFinite(res.redactedCount) && res.redactedCount >= 0 ? res.redactedCount : 0,
    categoriesDetected: safeCategories,
    safeNote: getGatewayVisualSafeNote(safeStatus, reasonCodeOverride),
  };
}

function summarizeAccessibilityChannel(
  res: AccessibilityProcessingResult,
  obsMatched: boolean,
  verMatched: boolean,
  fpMatched: boolean
): ChannelVerificationSummary {
  const safeCategories = res.categoriesDetected.filter(isAllowedCategory);
  const safeStatus: VerificationStatus = ALLOWED_VERIFICATION_STATUSES.has(res.verificationStatus)
    ? res.verificationStatus
    : 'FAILED';
  const safeReasonCode = isAllowedA11yFailureCode(res.failureReasonCode)
    ? res.failureReasonCode
    : undefined;
  return {
    status: safeStatus,
    verified: res.verified === true,
    policyFingerprintMatched: fpMatched,
    observationIdMatched: obsMatched,
    policyVersionMatched: verMatched,
    durationMs: Number.isFinite(res.durationMs) && res.durationMs >= 0 ? res.durationMs : 0,
    detectionCount: res.detections.length,
    confirmedCount: res.confirmedDetections.length,
    uncertainCount: res.uncertainDetections.length,
    redactedCount: Number.isFinite(res.redactedCount) && res.redactedCount >= 0 ? res.redactedCount : 0,
    categoriesDetected: safeCategories,
    safeNote: getGatewayAccessibilitySafeNote(safeStatus, safeReasonCode),
    ...(safeReasonCode ? { failureReasonCode: safeReasonCode } : {}),
  };
}

/**
 * Single centralized result builder for BOTH successful and unsuccessful gateway results.
 *
 * Guarantees:
 * - Every result passes through `verifyGatewayMetadataIsPrivacySafe()` covering
 *   identifiers, combined detection metadata, channel safeNotes, residual OCR note,
 *   safeErrorMetadata, and any inspected raw channel notes.
 * - Metadata validation failure ALWAYS discards channel metadata and returns a
 *   generic, fail-closed `METADATA_LEAK_DETECTED` result.
 * - A failed observation can NEVER be turned into a verified/exportable one.
 */
function buildSnapshotFailureResult(params: {
  sessionId: string;
  observationId: string;
  capturedAt: string;
  policyVersion: string;
  policyFingerprint: string | null;
  generationId: number;
  startMs: number;
}): UnifiedObservationResult {
  const safeCombined = createImmutableJsonSnapshot(
    createEmptyCombinedMetadata(
      'Observation blocked because result payload could not be converted to an immutable snapshot.'
    )
  );
  const safeResidual = createImmutableJsonSnapshot(
    createNotRunResidualSummary('Blocked due to invalid or mutable result payload.')
  );
  const safeErr: SafeErrorMetadata = Object.freeze({
    code: 'INVALID_OBSERVATION_METADATA',
    channel: 'gateway',
    message: getGatewayFailureMessage(
      'INVALID_OBSERVATION_METADATA',
      'gateway',
      'Result payload failed immutable plain-data snapshot verification.'
    ),
  });
  return Object.freeze({
    sessionId: params.sessionId,
    observationId: params.observationId,
    capturedAt: params.capturedAt,
    policyVersion: params.policyVersion,
    policyFingerprint: params.policyFingerprint,
    policyFingerprintVerified: false,
    generationId: params.generationId,
    verificationStatus: 'FAILED',
    verified: false,
    exportable: false,
    sanitizedImage: null,
    sanitizedAccessibilityTree: null,
    combinedDetectionMetadata: safeCombined.ok
      ? safeCombined.value
      : Object.freeze(
          createEmptyCombinedMetadata(
            'Observation blocked because result payload could not be converted to an immutable snapshot.'
          )
        ),
    visualVerification: null,
    accessibilityVerification: null,
    residualOcrVerification: safeResidual.ok
      ? safeResidual.value
      : Object.freeze(
          createNotRunResidualSummary('Blocked due to invalid or mutable result payload.')
        ),
    processingDurationMs: Math.max(0, Math.round(nowMs() - params.startMs)),
    safeErrorMetadata: safeErr,
  });
}

function finalizeUnifiedResult(params: {
  sessionId: string;
  observationId: string;
  capturedAt: string;
  policyVersion: string;
  policyFingerprint: string | null;
  policyFingerprintVerified: boolean;
  generationId: number;
  status: VerificationStatus;
  verified: boolean;
  exportable: boolean;
  startMs: number;
  sanitizedImage: SanitizedImageOutput | null;
  sanitizedAccessibilityTree: UnifiedObservationResult['sanitizedAccessibilityTree'];
  combinedDetectionMetadata: UnifiedObservationResult['combinedDetectionMetadata'];
  visualVerification: ChannelVerificationSummary | null;
  accessibilityVerification: ChannelVerificationSummary | null;
  residualOcrVerification: ResidualOcrVerificationSummary;
  safeErrorMetadata: SafeErrorMetadata | null;
  rawChannelNotesToAudit?: ReadonlyArray<string | undefined>;
  internalVerifiedImageRecord?: VerifiedImageRecord;
  issuingRegistry?: SessionGenerationRegistry;
}): UnifiedObservationResult {
  const safeSessionId = sanitizeIdentifierForOutput(
    params.sessionId,
    'sessionId',
    FALLBACK_SESSION_ID
  );
  const safeObservationId = sanitizeIdentifierForOutput(
    params.observationId,
    'observationId',
    FALLBACK_OBSERVATION_ID
  );
  const safeCapturedAt = sanitizeCapturedAtForOutput(params.capturedAt);
  const safePolicyVersion = sanitizeIdentifierForOutput(
    params.policyVersion,
    'policyVersion',
    FALLBACK_POLICY_VERSION
  );

  // Snapshot and deeply freeze all nested payloads BEFORE auditing metadata so
  // untrusted getters/accessors are never invoked and cycles or mutable built-ins
  // fail closed without issuing any capability (R4.2.1-AUD-01).
  const combinedSnap = createImmutableJsonSnapshot(params.combinedDetectionMetadata);
  const visualSnap =
    params.visualVerification !== null
      ? createImmutableJsonSnapshot(params.visualVerification)
      : ({ ok: true, value: null } as const);
  const accessibilitySnap =
    params.accessibilityVerification !== null
      ? createImmutableJsonSnapshot(params.accessibilityVerification)
      : ({ ok: true, value: null } as const);
  const residualSnap = createImmutableJsonSnapshot(params.residualOcrVerification);
  const errorSnap =
    params.safeErrorMetadata !== null
      ? createImmutableJsonSnapshot(params.safeErrorMetadata)
      : ({ ok: true, value: null } as const);
  const treeSnap =
    params.sanitizedAccessibilityTree !== null
      ? createImmutableJsonSnapshot(params.sanitizedAccessibilityTree)
      : ({ ok: true, value: null } as const);

  if (
    !combinedSnap.ok ||
    !visualSnap.ok ||
    !accessibilitySnap.ok ||
    !residualSnap.ok ||
    !errorSnap.ok ||
    !treeSnap.ok
  ) {
    return buildSnapshotFailureResult({
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      policyFingerprint: params.policyFingerprint,
      generationId: params.generationId,
      startMs: params.startMs,
    });
  }

  const frozenCombined = combinedSnap.value;
  const frozenVisual = visualSnap.value;
  const frozenAccessibility = accessibilitySnap.value;
  const frozenResidual = residualSnap.value;
  const frozenError = errorSnap.value;
  const frozenTree = treeSnap.value;

  const metaAudit = verifyGatewayMetadataIsPrivacySafe({
    sessionId: safeSessionId,
    observationId: safeObservationId,
    capturedAt: safeCapturedAt,
    policyVersion: safePolicyVersion,
    combinedDetectionMetadata: frozenCombined,
    visualNote: frozenVisual?.safeNote,
    accessibilityNote: frozenAccessibility?.safeNote,
    residualOcrNote: frozenResidual.note,
    safeErrorMetadata: frozenError,
    rawChannelNotes: params.rawChannelNotesToAudit,
  });

  if (!metaAudit.ok) {
    const withheldCombined = createImmutableJsonSnapshot(
      createEmptyCombinedMetadata(
        'Metadata withheld after privacy verification detected a residual sensitive pattern.'
      )
    );
    const withheldVisual = frozenVisual
      ? createImmutableJsonSnapshot({ ...frozenVisual, safeNote: WITHHELD_NOTE })
      : ({ ok: true, value: null } as const);
    const withheldAccessibility = frozenAccessibility
      ? createImmutableJsonSnapshot({ ...frozenAccessibility, safeNote: WITHHELD_NOTE })
      : ({ ok: true, value: null } as const);
    const withheldResidual = createImmutableJsonSnapshot({
      ...frozenResidual,
      passed: false,
      note: WITHHELD_NOTE,
    });
    const leakError: SafeErrorMetadata = Object.freeze({
      code: 'METADATA_LEAK_DETECTED',
      channel: 'consistency',
      message: getGatewayFailureMessage('METADATA_LEAK_DETECTED', 'consistency'),
    });

    return Object.freeze({
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      policyFingerprint: params.policyFingerprint,
      policyFingerprintVerified: false,
      generationId: params.generationId,
      verificationStatus: 'FAILED',
      verified: false,
      exportable: false,
      sanitizedImage: null,
      sanitizedAccessibilityTree: null,
      combinedDetectionMetadata: withheldCombined.ok
        ? withheldCombined.value
        : Object.freeze(
            createEmptyCombinedMetadata(
              'Metadata withheld after privacy verification detected a residual sensitive pattern.'
            )
          ),
      visualVerification: withheldVisual.ok ? withheldVisual.value : null,
      accessibilityVerification: withheldAccessibility.ok ? withheldAccessibility.value : null,
      residualOcrVerification: withheldResidual.ok
        ? withheldResidual.value
        : Object.freeze({ ...frozenResidual, passed: false, note: WITHHELD_NOTE }),
      processingDurationMs: Math.max(0, Math.round(nowMs() - params.startMs)),
      safeErrorMetadata: leakError,
    });
  }

  // Enforce atomic invariant: unsuccessful status, unverified image capability,
  // or missing issuing registry can NEVER carry exportable outputs or receive
  // gateway verification credentials (R4.2.1-AUD-02).
  const hasValidInternalCapability =
    params.issuingRegistry instanceof SessionGenerationRegistry &&
    params.sanitizedImage !== null &&
    params.internalVerifiedImageRecord !== undefined &&
    params.sanitizedImage.width === params.internalVerifiedImageRecord.width &&
    params.sanitizedImage.height === params.internalVerifiedImageRecord.height &&
    params.sanitizedImage.mimeType === 'image/png' &&
    params.sanitizedImage.dataUrl === params.internalVerifiedImageRecord.dataUrl &&
    params.sanitizedImage.blob === params.internalVerifiedImageRecord.blob &&
    params.sanitizedImage.blob.size === params.internalVerifiedImageRecord.blobSize &&
    params.sanitizedImage.blob.type === 'image/png';

  const canPublish =
    params.status === 'VERIFIED' &&
    params.verified === true &&
    params.exportable === true &&
    params.policyFingerprintVerified === true &&
    typeof params.policyFingerprint === 'string' &&
    params.policyFingerprint.length > 0 &&
    frozenResidual.checked === true &&
    frozenResidual.passed === true &&
    hasValidInternalCapability &&
    params.sanitizedImage !== null &&
    frozenTree !== null;

  const publishedImage = canPublish && params.sanitizedImage
    ? Object.isFrozen(params.sanitizedImage)
      ? params.sanitizedImage
      : Object.freeze(params.sanitizedImage)
    : null;
  const publishedTree = canPublish ? frozenTree : null;

  const finalResult: UnifiedObservationResult = {
    sessionId: safeSessionId,
    observationId: safeObservationId,
    capturedAt: safeCapturedAt,
    policyVersion: safePolicyVersion,
    policyFingerprint: params.policyFingerprint,
    policyFingerprintVerified: canPublish ? params.policyFingerprintVerified : false,
    generationId: params.generationId,
    verificationStatus: params.status,
    verified: canPublish,
    exportable: canPublish,
    sanitizedImage: publishedImage,
    sanitizedAccessibilityTree: publishedTree,
    combinedDetectionMetadata: frozenCombined,
    visualVerification: frozenVisual,
    accessibilityVerification: frozenAccessibility,
    residualOcrVerification: frozenResidual,
    processingDurationMs: Math.max(0, Math.round(nowMs() - params.startMs)),
    safeErrorMetadata: canPublish ? null : frozenError,
  };

  Object.freeze(finalResult);

  if (
    canPublish &&
    publishedImage &&
    publishedTree &&
    params.internalVerifiedImageRecord &&
    params.issuingRegistry instanceof SessionGenerationRegistry &&
    params.policyFingerprint
  ) {
    verifiedSanitizedImages.set(publishedImage, params.internalVerifiedImageRecord);
    verifiedUnifiedResults.set(finalResult, {
      registry: params.issuingRegistry,
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      policyFingerprint: params.policyFingerprint,
      generationId: params.generationId,
      sanitizedImage: publishedImage,
      sanitizedAccessibilityTree: publishedTree,
      combinedDetectionMetadata: frozenCombined,
      visualVerification: frozenVisual,
      accessibilityVerification: frozenAccessibility,
      residualOcrVerification: frozenResidual,
    });
  }

  return finalResult;
}

function buildBlocked(params: {
  sessionId: string;
  observationId: string;
  capturedAt: string;
  policyVersion: string;
  policyFingerprint: string | null;
  policyFingerprintVerified?: boolean;
  generationId: number;
  status: 'INSUFFICIENT_COVERAGE' | 'REVIEW_REQUIRED' | 'FAILED';
  startMs: number;
  error: SafeErrorMetadata;
  visualVerification?: ChannelVerificationSummary | null;
  accessibilityVerification?: ChannelVerificationSummary | null;
  residualOcrVerification?: ResidualOcrVerificationSummary;
  combinedDetectionMetadata?: UnifiedObservationResult['combinedDetectionMetadata'];
  rawChannelNotesToAudit?: ReadonlyArray<string | undefined>;
}): UnifiedObservationResult {
  return finalizeUnifiedResult({
    sessionId: params.sessionId,
    observationId: params.observationId,
    capturedAt: params.capturedAt,
    policyVersion: params.policyVersion,
    policyFingerprint: params.policyFingerprint,
    policyFingerprintVerified: params.policyFingerprintVerified ?? false,
    generationId: params.generationId,
    status: params.status,
    verified: false,
    exportable: false,
    startMs: params.startMs,
    sanitizedImage: null,
    sanitizedAccessibilityTree: null,
    combinedDetectionMetadata:
      params.combinedDetectionMetadata ?? createEmptyCombinedMetadata(params.error.message),
    visualVerification: params.visualVerification ?? null,
    accessibilityVerification: params.accessibilityVerification ?? null,
    residualOcrVerification:
      params.residualOcrVerification ??
      createNotRunResidualSummary('Blocked before residual OCR check.'),
    safeErrorMetadata: params.error,
    rawChannelNotesToAudit: params.rawChannelNotesToAudit,
  });
}

async function evaluateResidualOcr(params: {
  ocrResult: OcrExtractionResult;
  width: number;
  height: number;
  visualResult: EngineProcessingResult;
  originalOcrStats?: OriginalOcrCoverageStats;
  runHealthCheck?: (signal?: AbortSignal) => Promise<{ healthy: boolean; detectedWords: number }>;
  signal?: AbortSignal;
}): Promise<{
  summary: ResidualOcrVerificationSummary;
  failureCode?: GatewayFailureReasonCode;
}> {
  const { ocrResult, width, height, visualResult, originalOcrStats, runHealthCheck, signal } = params;

  // Case 1: Zero words detected after redaction — NEVER auto-verify!
  if (!ocrResult.lines || ocrResult.lines.length === 0 || ocrResult.totalWords === 0) {
    const coverage = areAllOriginalWordBoxesCoveredByMasks(originalOcrStats, visualResult.detections);
    const originalHadWords = (originalOcrStats?.totalWords ?? visualResult.totalWordsScanned ?? 0) > 0;

    if (!originalHadWords) {
      return {
        failureCode: 'VISUAL_RESIDUAL_OCR_INSUFFICIENT_COVERAGE',
        summary: {
          checked: true,
          passed: false,
          status: 'INSUFFICIENT_COVERAGE',
          wordsDetectedAfterRedaction: 0,
          residualDetectionCount: 0,
          residualCategories: [],
          allOriginalTextMasked: false,
          healthCheckPerformed: false,
          note: 'Post-redaction OCR returned zero words and original OCR had no baseline text coverage. Export is blocked.',
        },
      };
    }

    if (!coverage.known || !coverage.allCovered) {
      return {
        failureCode: 'VISUAL_RESIDUAL_OCR_INSUFFICIENT_COVERAGE',
        summary: {
          checked: true,
          passed: false,
          status: 'REVIEW_REQUIRED',
          wordsDetectedAfterRedaction: 0,
          residualDetectionCount: 0,
          residualCategories: [],
          allOriginalTextMasked: coverage.known ? coverage.allCovered : undefined,
          healthCheckPerformed: false,
          note: 'Post-redaction OCR returned zero words even though unmasked original text regions existed. Manual review required.',
        },
      };
    }

    // All original OCR words were covered by verified opaque masks — now run OCR health check!
    if (!runHealthCheck) {
      return {
        failureCode: 'VISUAL_RESIDUAL_OCR_INSUFFICIENT_COVERAGE',
        summary: {
          checked: true,
          passed: false,
          status: 'INSUFFICIENT_COVERAGE',
          wordsDetectedAfterRedaction: 0,
          residualDetectionCount: 0,
          residualCategories: [],
          allOriginalTextMasked: true,
          healthCheckPerformed: false,
          note: 'Post-redaction OCR returned zero words after full masking, but OCR health calibration check was unavailable. Export is blocked.',
        },
      };
    }

    if (signal?.aborted) {
      throw new Error('PROCESSING_CANCELLED: OCR health calibration cancelled before start.');
    }

    let healthResult: { healthy: boolean; detectedWords: number };
    try {
      healthResult = await runHealthCheck(signal);
    } catch (err) {
      if (signal?.aborted) {
        throw new Error('PROCESSING_CANCELLED: OCR health calibration aborted.');
      }
      if (
        err instanceof Error &&
        (err.message.startsWith('PROCESSING_TIMEOUT:') ||
          err.message.startsWith('PROCESSING_CANCELLED:'))
      ) {
        throw err;
      }
      return {
        failureCode: 'VISUAL_RESIDUAL_OCR_FAILED',
        summary: {
          checked: true,
          passed: false,
          status: 'FAILED',
          wordsDetectedAfterRedaction: 0,
          residualDetectionCount: 0,
          residualCategories: [],
          allOriginalTextMasked: true,
          healthCheckPerformed: true,
          healthCheckPassed: false,
          note: 'OCR health calibration check failed after zero-word residual pass. Export is blocked.',
        },
      };
    }

    if (!healthResult.healthy || healthResult.detectedWords <= 0) {
      return {
        failureCode: 'VISUAL_RESIDUAL_OCR_INSUFFICIENT_COVERAGE',
        summary: {
          checked: true,
          passed: false,
          status: 'REVIEW_REQUIRED',
          wordsDetectedAfterRedaction: 0,
          residualDetectionCount: 0,
          residualCategories: [],
          allOriginalTextMasked: true,
          healthCheckPerformed: true,
          healthCheckPassed: false,
          note: 'OCR health calibration check failed to read known synthetic text. Zero residual words cannot be trusted.',
        },
      };
    }

    return {
      summary: {
        checked: true,
        passed: true,
        status: 'VERIFIED',
        wordsDetectedAfterRedaction: 0,
        residualDetectionCount: 0,
        residualCategories: [],
        allOriginalTextMasked: true,
        healthCheckPerformed: true,
        healthCheckPassed: true,
        note: 'All original OCR text regions were covered by verified opaque masks, and local OCR health calibration passed. Note: verifies OCR-detectable text only (not QR codes, faces, or signatures).',
      },
    };
  }

  // Case 2: Words detected — run unconditional residual sensitive region detection first
  const residualCandidates = detectSensitiveRegions(ocrResult.lines, width, height);
  if (residualCandidates.length > 0) {
    const categories = Array.from(
      new Set(residualCandidates.map((c) => c.category))
    ) as SensitiveCategory[];
    const hasConfirmed = residualCandidates.some((c) => c.certainty === 'confirmed');

    return {
      failureCode: 'VISUAL_RESIDUAL_TEXT_DETECTED',
      summary: {
        checked: true,
        passed: false,
        status: hasConfirmed ? 'FAILED' : 'REVIEW_REQUIRED',
        wordsDetectedAfterRedaction: ocrResult.totalWords,
        residualDetectionCount: residualCandidates.length,
        residualCategories: categories,
        meanConfidence: ocrResult.meanConfidence,
        note: `Post-redaction OCR detected ${residualCandidates.length} residual sensitive region${residualCandidates.length === 1 ? '' : 's'} (${categories.join(', ')}). Export is blocked. (Raw OCR text withheld.)`,
      },
    };
  }

  // Case 3: Reject very low-confidence residual OCR results so unreadable remnants cannot pass silently
  if (
    typeof ocrResult.meanConfidence === 'number' &&
    ocrResult.meanConfidence < MIN_RESIDUAL_OCR_CONFIDENCE
  ) {
    return {
      failureCode: 'VISUAL_RESIDUAL_OCR_LOW_CONFIDENCE',
      summary: {
        checked: true,
        passed: false,
        status: 'REVIEW_REQUIRED',
        wordsDetectedAfterRedaction: ocrResult.totalWords,
        residualDetectionCount: 0,
        residualCategories: [],
        meanConfidence: ocrResult.meanConfidence,
        note: `Post-redaction OCR mean confidence (${ocrResult.meanConfidence}%) was below threshold (${MIN_RESIDUAL_OCR_CONFIDENCE}%). Manual review required.`,
      },
    };
  }

  // Case 4: Readable non-sensitive text remains with acceptable confidence and zero sensitive hits
  return {
    summary: {
      checked: true,
      passed: true,
      status: 'VERIFIED',
      wordsDetectedAfterRedaction: ocrResult.totalWords,
      residualDetectionCount: 0,
      residualCategories: [],
      meanConfidence: ocrResult.meanConfidence,
      note: `Post-redaction OCR scanned ${ocrResult.totalWords} remaining non-sensitive words with zero residual sensitive detections. Note: verifies OCR-detectable text only (not QR codes, faces, signatures, or arbitrary visual secrets).`,
    },
  };
}

function raceWithTimeoutAndAbort<T>(
  promise: Promise<T>,
  remainingTimeoutMs: number,
  totalTimeoutMs: number,
  externalSignal: AbortSignal | undefined,
  internalController: AbortController
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer);
      if (externalSignal) externalSignal.removeEventListener('abort', onAbort);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      internalController.abort();
      reject(new Error('PROCESSING_CANCELLED: Observation processing was cancelled.'));
    };

    if (externalSignal?.aborted) {
      onAbort();
      return;
    }

    if (remainingTimeoutMs <= 0) {
      settled = true;
      cleanup();
      internalController.abort();
      reject(
        new Error(`PROCESSING_TIMEOUT: Observation exceeded timeout limit (${totalTimeoutMs} ms).`)
      );
      return;
    }

    if (externalSignal) externalSignal.addEventListener('abort', onAbort, { once: true });

    timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      internalController.abort();
      reject(
        new Error(`PROCESSING_TIMEOUT: Observation exceeded timeout limit (${totalTimeoutMs} ms).`)
      );
    }, remainingTimeoutMs);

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
  workerResetOutcome: WorkerResetOutcome
): SafeErrorMetadata {
  const msg = err instanceof Error ? err.message : '';
  if (msg.startsWith('POLICY_FINGERPRINT_MISMATCH:')) {
    return {
      code: 'POLICY_FINGERPRINT_MISMATCH',
      channel: fallbackChannel,
      message: getGatewayFailureMessage('POLICY_FINGERPRINT_MISMATCH', fallbackChannel),
    };
  }
  if (msg.startsWith('PROCESSING_TIMEOUT:')) {
    const suffix =
      workerResetOutcome === 'triggered'
        ? 'Observation timed out; session generation invalidated and OCR worker reset triggered.'
        : workerResetOutcome === 'indeterminate'
          ? 'Observation timed out; session generation invalidated. OCR worker reset was initiated or its final outcome is indeterminate.'
          : 'Observation timed out; session generation invalidated. Underlying non-abortable task cannot commit results.';
    return {
      code: 'PROCESSING_TIMEOUT',
      channel: 'gateway',
      message: getGatewayFailureMessage('PROCESSING_TIMEOUT', 'gateway', suffix),
    };
  }
  if (msg.startsWith('PROCESSING_CANCELLED:')) {
    const suffix =
      workerResetOutcome === 'triggered'
        ? 'Observation cancelled; session generation invalidated and OCR worker reset triggered.'
        : workerResetOutcome === 'indeterminate'
          ? 'Observation cancelled; session generation invalidated. OCR worker reset was initiated or its final outcome is indeterminate.'
          : 'Observation cancelled; session generation invalidated. Underlying non-abortable task cannot commit results.';
    return {
      code: 'PROCESSING_CANCELLED',
      channel: 'gateway',
      message: getGatewayFailureMessage('PROCESSING_CANCELLED', 'gateway', suffix),
    };
  }
  return {
    code: 'UNEXPECTED_GATEWAY_ERROR',
    channel: fallbackChannel,
    message: getGatewayFailureMessage('UNEXPECTED_GATEWAY_ERROR', fallbackChannel),
  };
}

export interface UnifiedGatewayDependencies {
  sessionRegistry?: SessionGenerationRegistry;
  visualAdapter?: VisualEngineAdapter;
  accessibilityAdapter?: AccessibilityEngineAdapter;
  onProgress?: (update: GatewayProgressUpdate) => void;
}

/**
 * Atomic, fail-closed Unified Observation Gateway (Privacy Firewall v0.3 — R1 Hardened).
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

  const safeSessionId = sanitizeIdentifierForOutput(
    input?.sessionId,
    'sessionId',
    FALLBACK_SESSION_ID
  );
  const safeObservationId = sanitizeIdentifierForOutput(
    input?.observationId,
    'observationId',
    FALLBACK_OBSERVATION_ID
  );
  const safeCapturedAt = sanitizeCapturedAtForOutput(input?.capturedAt);
  const safePolicyVersion = sanitizeIdentifierForOutput(
    input?.policyVersion,
    'policyVersion',
    FALLBACK_POLICY_VERSION
  );

  const generationId = registry.startGeneration(safeSessionId);
  const runController = new AbortController();
  let workerResetOutcome: WorkerResetOutcome = 'not_triggered';

  const triggerWorkerReset = async (): Promise<WorkerResetOutcome> => {
    const settleResetResult = async (
      result: Promise<boolean | void> | boolean | void
    ): Promise<WorkerResetOutcome> => {
      if (typeof result === 'boolean') return result ? 'triggered' : 'not_triggered';
      if (result === undefined || result === null) return 'triggered';
      if (typeof (result as Promise<boolean | void>).then === 'function') {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          return await Promise.race([
            (result as Promise<boolean | void>).then(
              (val): WorkerResetOutcome => (val !== false ? 'triggered' : 'not_triggered'),
              (): WorkerResetOutcome => 'indeterminate'
            ),
            new Promise<WorkerResetOutcome>((resolve) => {
              // R4.1-AUD-04: Never report a still-settling/hung reset as confirmed triggered.
              timer = setTimeout(() => resolve('indeterminate'), 25);
            }),
          ]);
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
      }
      return 'indeterminate';
    };

    if (typeof visualAdapter.getResetOutcomeForSignal === 'function') {
      try {
        const recorded = visualAdapter.getResetOutcomeForSignal(runController.signal);
        if (recorded === 'triggered' || recorded === 'not_triggered') {
          workerResetOutcome = recorded;
          return recorded;
        }
        if (recorded === 'indeterminate' && typeof visualAdapter.resetWorkerForSignal === 'function') {
          const settled = await settleResetResult(visualAdapter.resetWorkerForSignal(runController.signal));
          workerResetOutcome = settled;
          return settled;
        }
        if (recorded === 'indeterminate') {
          workerResetOutcome = 'indeterminate';
          return 'indeterminate';
        }
      } catch {
        workerResetOutcome = 'indeterminate';
        return 'indeterminate';
      }
    }

    if (typeof visualAdapter.resetWorkerForSignal === 'function') {
      if (typeof visualAdapter.hasActiveWorkerForSignal === 'function') {
        let hasActive = false;
        try {
          hasActive = visualAdapter.hasActiveWorkerForSignal(runController.signal) === true;
        } catch {
          workerResetOutcome = 'not_triggered';
          return 'not_triggered';
        }
        if (!hasActive) {
          workerResetOutcome = 'not_triggered';
          return 'not_triggered';
        }
      }
      try {
        const result = visualAdapter.resetWorkerForSignal(runController.signal);
        const outcome = await settleResetResult(result);
        workerResetOutcome = outcome;
        return outcome;
      } catch {
        workerResetOutcome = 'not_triggered';
        return 'not_triggered';
      }
    }
    if (typeof visualAdapter.resetWorker === 'function') {
      try {
        const result = visualAdapter.resetWorker();
        const outcome = await settleResetResult(result);
        workerResetOutcome = outcome;
        return outcome;
      } catch {
        workerResetOutcome = 'not_triggered';
        return 'not_triggered';
      }
    }
    workerResetOutcome = 'not_triggered';
    return 'not_triggered';
  };

  try {
    onProgress?.({ stage: 'validating', label: 'Validating observation metadata & policy snapshot' });

    const validation = validateObservationInput(input);
    if (!validation.ok) {
      onProgress?.({ stage: 'blocked', label: validation.message });
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: null,
        generationId,
        status: 'FAILED',
        startMs,
        error: {
          code: validation.code,
          channel: 'gateway',
          message: getGatewayFailureMessage(validation.code, 'gateway', validation.message),
        },
      });
    }

    const { policySnapshot } = validation;
    const timeoutMs = input.timeoutMs ?? DEFAULT_GATEWAY_TIMEOUT_MS;
    // R4-4 / F-04: Single shared deadline enforced cumulatively across ALL stages.
    const deadlineMs = startMs + timeoutMs;
    const getRemainingMs = () => Math.max(0, Math.round(deadlineMs - nowMs()));

    onProgress?.({ stage: 'processing_channels', label: 'Running visual & accessibility privacy engines' });

    let bothSettled: [
      PromiseSettledResult<VisualAdapterResponse>,
      PromiseSettledResult<AccessibilityAdapterResponse>,
    ];

    try {
      bothSettled = await raceWithTimeoutAndAbort(
        Promise.allSettled([
          visualAdapter.process(input.screenshot!, policySnapshot, {
            observationId: safeObservationId,
            policyVersion: safePolicyVersion,
            overrides: input.visualItemOverrides,
            signal: runController.signal,
            onProgress: (u) => {
              if (!registry.isCurrent(safeSessionId, generationId) || runController.signal.aborted) {
                return;
              }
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
        getRemainingMs(),
        timeoutMs,
        input.signal,
        runController
      );
    } catch (err) {
      registry.invalidateSessionIfCurrent(safeSessionId, generationId);
      await triggerWorkerReset();
      const errMeta = classifyControlError(err, 'gateway', workerResetOutcome);
      onProgress?.({ stage: 'blocked', label: errMeta.message });
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        error: errMeta,
      });
    }

    // Check session freshness immediately after async settlement (Refinement 3 & 5)
    if (!registry.isCurrent(safeSessionId, generationId)) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: getGatewayFailureMessage('STALE_GENERATION', 'gateway'),
        },
      });
    }

    const [visualSettled, a11ySettled] = bothSettled;

    if (visualSettled.status === 'rejected') {
      const errMeta = classifyControlError(visualSettled.reason, 'visual', workerResetOutcome);
      if (errMeta.code === 'PROCESSING_TIMEOUT' || errMeta.code === 'PROCESSING_CANCELLED') {
        registry.invalidateSessionIfCurrent(safeSessionId, generationId);
      }
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        error: errMeta,
      });
    }

    if (a11ySettled.status === 'rejected') {
      const errMeta = classifyControlError(a11ySettled.reason, 'accessibility', workerResetOutcome);
      if (errMeta.code === 'PROCESSING_TIMEOUT' || errMeta.code === 'PROCESSING_CANCELLED') {
        registry.invalidateSessionIfCurrent(safeSessionId, generationId);
      }
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        error: errMeta,
      });
    }

    const visualEnv = visualSettled.value;
    const a11yEnv = a11ySettled.value;

    // Audit raw channel notes BEFORE envelope validation rejects unknown fields,
    // ensuring any sensitive string embedded in a note triggers METADATA_LEAK_DETECTED.
    const preRawNotes = [
      typeof visualEnv?.result?.verificationNote === 'string' ? visualEnv.result.verificationNote : undefined,
      typeof visualEnv?.result?.errorMessage === 'string' ? visualEnv.result.errorMessage : undefined,
      typeof a11yEnv?.result?.verificationNote === 'string' ? a11yEnv.result.verificationNote : undefined,
    ];

    const visEnvValid = validateVisualAdapterEnvelope(visualEnv);
    if (!visEnvValid.ok) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        rawChannelNotesToAudit: preRawNotes,
        error: {
          code: 'UNEXPECTED_GATEWAY_ERROR',
          channel: 'visual',
          message: 'Visual adapter returned malformed or unrecognized metadata; observation blocked.',
        },
      });
    }

    const a11yEnvValid = validateAccessibilityAdapterEnvelope(a11yEnv);
    if (!a11yEnvValid.ok) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        rawChannelNotesToAudit: preRawNotes,
        error: {
          code: 'UNEXPECTED_GATEWAY_ERROR',
          channel: 'accessibility',
          message: 'Accessibility adapter returned malformed or unrecognized metadata; observation blocked.',
        },
      });
    }

    const visObsMatch = visualEnv.observationId === safeObservationId;
    const a11yObsMatch = a11yEnv.observationId === safeObservationId;
    const visVerMatch = visualEnv.policyVersion === safePolicyVersion;
    const a11yVerMatch = a11yEnv.policyVersion === safePolicyVersion;

    // Independently verify snapshot fingerprint on gateway side too
    const gwSnapVerify = verifyCanonicalPolicySnapshot(policySnapshot);
    const visFpMatch = gwSnapVerify.ok && visualEnv.policyFingerprint === gwSnapVerify.fingerprint;
    const a11yFpMatch = gwSnapVerify.ok && a11yEnv.policyFingerprint === gwSnapVerify.fingerprint;
    const policyFingerprintVerified = visFpMatch && a11yFpMatch;

    const hasUnmaskedConfirmedVisual = visualEnv.result.detections.some(
      (d) => d.certainty === 'confirmed' && (!d.redacted || !d.verifiedMask)
    );

    const visualVerification = summarizeVisualChannel(
      visualEnv.result,
      visObsMatch,
      visVerMatch,
      visFpMatch,
      hasUnmaskedConfirmedVisual ? 'VISUAL_UNMASKED_CONFIRMED' : undefined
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

    // Audit raw channel notes on EVERY path (even though raw notes are never forwarded!)
    const rawChannelNotesToAudit = preRawNotes;

    // Correlation & canonical policy fingerprint integrity checks
    if (!visObsMatch || !a11yObsMatch) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code: 'OBSERVATION_ID_MISMATCH',
          channel: 'gateway',
          message: getGatewayFailureMessage('OBSERVATION_ID_MISMATCH', 'gateway'),
        },
      });
    }

    if (!visVerMatch || !a11yVerMatch) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code: 'POLICY_VERSION_MISMATCH',
          channel: 'gateway',
          message: getGatewayFailureMessage('POLICY_VERSION_MISMATCH', 'gateway'),
        },
      });
    }

    if (!policyFingerprintVerified) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code: 'POLICY_FINGERPRINT_MISMATCH',
          channel: 'gateway',
          message: getGatewayFailureMessage('POLICY_FINGERPRINT_MISMATCH', 'gateway'),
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
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: blockedStatus,
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code: 'VISUAL_NOT_VERIFIED',
          channel: 'visual',
          message: getGatewayFailureMessage('VISUAL_NOT_VERIFIED', 'visual'),
        },
      });
    }

    // Guard against v0.1 itemOverrides leaving confirmed detections unmasked
    if (hasUnmaskedConfirmedVisual) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code: 'VISUAL_UNMASKED_CONFIRMED',
          channel: 'visual',
          message: getGatewayFailureMessage('VISUAL_UNMASKED_CONFIRMED', 'visual'),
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
      const code = isAllowedA11yFailureCode(a11yRes.failureReasonCode)
        ? a11yRes.failureReasonCode
        : 'ACCESSIBILITY_NOT_VERIFIED';
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: blockedStatus,
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code,
          channel: 'accessibility',
          message: getGatewayFailureMessage(code, 'accessibility'),
        },
      });
    }

    // Strict R3 + R4-2 + R4-3 sanitized PNG decompression & Blob/DataURL byte-equality validation
    const blobMetaOk =
      typeof Blob !== 'undefined' &&
      visRes.sanitizedBlob instanceof Blob &&
      visRes.sanitizedBlob.size > 0 &&
      visRes.sanitizedBlob.size <= MAX_SANITIZED_PNG_BYTES &&
      (visRes.sanitizedBlob.type === '' || visRes.sanitizedBlob.type === 'image/png');

    if (!blobMetaOk) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code: 'INVALID_SANITIZED_IMAGE',
          channel: 'visual',
          message: getGatewayFailureMessage(
            'INVALID_SANITIZED_IMAGE',
            'visual',
            'Sanitized image blob was missing, oversized, or used an invalid MIME type.'
          ),
        },
      });
    }

    let pngValidation: Awaited<ReturnType<typeof validateSanitizedPngDataUrlAsync>>;
    let blobBytes: Uint8Array;
    try {
      const checked = await raceWithTimeoutAndAbort(
        Promise.all([
          validateSanitizedPngDataUrlAsync(
            visRes.sanitizedDataUrl,
            visRes.imageWidth,
            visRes.imageHeight
          ),
          visRes.sanitizedBlob.arrayBuffer().then((buf) => new Uint8Array(buf)),
        ]),
        getRemainingMs(),
        timeoutMs,
        input.signal,
        runController
      );
      pngValidation = checked[0];
      blobBytes = checked[1];
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.startsWith('PROCESSING_TIMEOUT:') || msg.startsWith('PROCESSING_CANCELLED:')) {
        registry.invalidateSessionIfCurrent(safeSessionId, generationId);
        await triggerWorkerReset();
      }
      const classified = classifyControlError(err, 'visual', workerResetOutcome);
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error:
          classified.code === 'UNEXPECTED_GATEWAY_ERROR'
            ? {
                code: 'INVALID_SANITIZED_IMAGE',
                channel: 'visual',
                message: getGatewayFailureMessage(
                  'INVALID_SANITIZED_IMAGE',
                  'visual',
                  'Sanitized image verification could not be completed.'
                ),
              }
            : classified,
      });
    }

    // R4.1-07: Immediately verify session freshness after async PNG validation completes,
    // before constructing sanitizedImage or invoking residual OCR.
    if (!registry.isCurrent(safeSessionId, generationId)) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: getGatewayFailureMessage('STALE_GENERATION', 'gateway'),
        },
      });
    }

    if (!pngValidation.ok || !byteArraysEqual(blobBytes, pngValidation.bytes)) {
      const reason = !pngValidation.ok
        ? pngValidation.reason
        : 'Sanitized image Blob bytes do not match the validated PNG data URI.';
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        error: {
          code: 'INVALID_SANITIZED_IMAGE',
          channel: 'visual',
          message: getGatewayFailureMessage('INVALID_SANITIZED_IMAGE', 'visual', reason),
        },
      });
    }

    // Derive the published Blob strictly from the validated PNG bytes (never pass through untrusted adapter Blob).
    const canonicalPngBytes = new Uint8Array(pngValidation.bytes.byteLength);
    canonicalPngBytes.set(pngValidation.bytes);
    const canonicalBlob = new Blob([canonicalPngBytes], { type: 'image/png' });
    const sanitizedImage: SanitizedImageOutput = Object.freeze({
      width: pngValidation.width,
      height: pngValidation.height,
      mimeType: 'image/png',
      dataUrl: visRes.sanitizedDataUrl,
      blob: canonicalBlob,
    });
    const internalVerifiedImageRecord: VerifiedImageRecord = Object.freeze({
      width: pngValidation.width,
      height: pngValidation.height,
      mimeType: 'image/png',
      dataUrl: visRes.sanitizedDataUrl,
      blob: canonicalBlob,
      blobSize: canonicalBlob.size,
      blobType: 'image/png',
    });

    // Post-redaction second OCR + residual sensitive text detection on sanitized PNG
    onProgress?.({ stage: 'residual_ocr_check', label: 'Running post-redaction OCR verification on sanitized PNG' });

    let residualOcrOut: OcrExtractionResult;
    try {
      residualOcrOut = await raceWithTimeoutAndAbort(
        visualAdapter.runResidualOcr(
          sanitizedImage,
          (u) => {
            if (!registry.isCurrent(safeSessionId, generationId) || runController.signal.aborted) {
              return;
            }
            onProgress?.({
              stage: 'residual_ocr_check',
              label: 'Verifying sanitized PNG for residual OCR text',
              visualProgress: u.progress,
            });
          },
          runController.signal
        ),
        getRemainingMs(),
        timeoutMs,
        input.signal,
        runController
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.startsWith('PROCESSING_TIMEOUT:') || msg.startsWith('PROCESSING_CANCELLED:')) {
        registry.invalidateSessionIfCurrent(safeSessionId, generationId);
        // R4-6 / F-06: Trigger worker reset BEFORE classifying so message accurately reflects reset state.
        await triggerWorkerReset();
      }
      const classified = classifyControlError(err, 'residual_ocr', workerResetOutcome);
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        residualOcrVerification: createNotRunResidualSummary('Second OCR pass failed before completion.'),
        error:
          classified.code === 'UNEXPECTED_GATEWAY_ERROR'
            ? {
                code: 'VISUAL_RESIDUAL_OCR_FAILED',
                channel: 'residual_ocr',
                message: getGatewayFailureMessage('VISUAL_RESIDUAL_OCR_FAILED', 'residual_ocr'),
              }
            : classified,
      });
    }

    if (!registry.isCurrent(safeSessionId, generationId)) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: getGatewayFailureMessage('STALE_GENERATION', 'gateway'),
        },
      });
    }

    let residualEval: Awaited<ReturnType<typeof evaluateResidualOcr>>;
    try {
      residualEval = await raceWithTimeoutAndAbort(
        evaluateResidualOcr({
          ocrResult: residualOcrOut,
          width: sanitizedImage.width,
          height: sanitizedImage.height,
          visualResult: visRes,
          originalOcrStats: visualEnv.originalOcrStats,
          runHealthCheck: visualAdapter.runOcrHealthCheck
            ? (sig) => visualAdapter.runOcrHealthCheck!(sig)
            : undefined,
          signal: runController.signal,
        }),
        getRemainingMs(),
        timeoutMs,
        input.signal,
        runController
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.startsWith('PROCESSING_TIMEOUT:') || msg.startsWith('PROCESSING_CANCELLED:')) {
        registry.invalidateSessionIfCurrent(safeSessionId, generationId);
        // R4-6 / F-06: Trigger worker reset BEFORE classifying so message accurately reflects reset state.
        await triggerWorkerReset();
      }
      const classified = classifyControlError(err, 'residual_ocr', workerResetOutcome);
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        residualOcrVerification: {
          checked: true,
          passed: false,
          status: 'FAILED',
          wordsDetectedAfterRedaction: 0,
          residualDetectionCount: 0,
          residualCategories: [],
          healthCheckPerformed: true,
          healthCheckPassed: false,
          note: classified.message,
        },
        error:
          classified.code === 'UNEXPECTED_GATEWAY_ERROR'
            ? {
                code: 'VISUAL_RESIDUAL_OCR_FAILED',
                channel: 'residual_ocr',
                message: getGatewayFailureMessage('VISUAL_RESIDUAL_OCR_FAILED', 'residual_ocr'),
              }
            : classified,
      });
    }

    if (!registry.isCurrent(safeSessionId, generationId)) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: getGatewayFailureMessage('STALE_GENERATION', 'gateway'),
        },
      });
    }

    if (!residualEval.summary.passed) {
      const failStatus =
        residualEval.summary.status === 'INSUFFICIENT_COVERAGE'
          ? 'INSUFFICIENT_COVERAGE'
          : residualEval.summary.status === 'REVIEW_REQUIRED'
            ? 'REVIEW_REQUIRED'
            : 'FAILED';
      const code = residualEval.failureCode ?? 'VISUAL_RESIDUAL_TEXT_DETECTED';
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: failStatus,
        startMs,
        visualVerification,
        accessibilityVerification,
        combinedDetectionMetadata,
        rawChannelNotesToAudit,
        residualOcrVerification: residualEval.summary,
        error: {
          code,
          channel: 'residual_ocr',
          message: getGatewayFailureMessage(code, 'residual_ocr', residualEval.summary.note),
        },
      });
    }

    onProgress?.({ stage: 'consistency_check', label: 'Running final metadata zero-leak audit' });

    // Pre-commit immutable snapshot check so invalid/cyclic/accessor adapter payloads
    // fail closed BEFORE advancing the committed session generation (R4.2.1-AUD-01).
    const preCommitTreeSnap = createImmutableJsonSnapshot(a11yRes.sanitizedTree);
    const preCommitCombinedSnap = createImmutableJsonSnapshot(combinedDetectionMetadata);
    const preCommitVisualSnap = createImmutableJsonSnapshot(visualVerification);
    const preCommitAccessibilitySnap = createImmutableJsonSnapshot(accessibilityVerification);
    const preCommitResidualSnap = createImmutableJsonSnapshot(residualEval.summary);

    if (
      !preCommitTreeSnap.ok ||
      !preCommitCombinedSnap.ok ||
      !preCommitVisualSnap.ok ||
      !preCommitAccessibilitySnap.ok ||
      !preCommitResidualSnap.ok
    ) {
      return buildSnapshotFailureResult({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        startMs,
      });
    }

    // Pre-commit privacy check on frozen metadata snapshots & raw channel notes BEFORE committing session generation
    const preCommitAudit = verifyGatewayMetadataIsPrivacySafe({
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      combinedDetectionMetadata: preCommitCombinedSnap.value,
      visualNote: preCommitVisualSnap.value.safeNote,
      accessibilityNote: preCommitAccessibilitySnap.value.safeNote,
      residualOcrNote: preCommitResidualSnap.value.note,
      safeErrorMetadata: null,
      rawChannelNotes: rawChannelNotesToAudit,
    });
    if (!preCommitAudit.ok) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'FAILED',
        startMs,
        visualVerification: preCommitVisualSnap.value,
        accessibilityVerification: preCommitAccessibilitySnap.value,
        combinedDetectionMetadata: preCommitCombinedSnap.value,
        residualOcrVerification: preCommitResidualSnap.value,
        rawChannelNotesToAudit,
        error: {
          code: 'METADATA_LEAK_DETECTED',
          channel: 'consistency',
          message: getGatewayFailureMessage('METADATA_LEAK_DETECTED', 'consistency'),
        },
      });
    }

    // Atomic commit (Refinement 5)
    if (!registry.commitResult(safeSessionId, generationId)) {
      return buildBlocked({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        policyVersion: safePolicyVersion,
        policyFingerprint: policySnapshot.fingerprint,
        generationId,
        status: 'REVIEW_REQUIRED',
        startMs,
        error: {
          code: 'STALE_GENERATION',
          channel: 'gateway',
          message: getGatewayFailureMessage('STALE_GENERATION', 'gateway'),
        },
      });
    }

    onProgress?.({ stage: 'completed', label: 'Unified observation verified' });

    return finalizeUnifiedResult({
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      policyFingerprint: policySnapshot.fingerprint,
      policyFingerprintVerified: true,
      generationId,
      status: 'VERIFIED',
      verified: true,
      exportable: true,
      startMs,
      sanitizedImage,
      sanitizedAccessibilityTree: preCommitTreeSnap.value,
      combinedDetectionMetadata: preCommitCombinedSnap.value,
      visualVerification: preCommitVisualSnap.value,
      accessibilityVerification: preCommitAccessibilitySnap.value,
      residualOcrVerification: preCommitResidualSnap.value,
      safeErrorMetadata: null,
      rawChannelNotesToAudit,
      internalVerifiedImageRecord,
      issuingRegistry: registry,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.startsWith('PROCESSING_TIMEOUT:') || msg.startsWith('PROCESSING_CANCELLED:')) {
      registry.invalidateSessionIfCurrent(safeSessionId, generationId);
      // R4-6 / F-06 + R4.1-AUD-05: Await worker reset BEFORE classifying without masking err.
      await triggerWorkerReset();
    }
    const errorMeta = classifyControlError(err, 'gateway', workerResetOutcome);
    onProgress?.({ stage: 'blocked', label: errorMeta.message });
    return buildBlocked({
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
      policyVersion: safePolicyVersion,
      policyFingerprint: null,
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
  if (!(registry instanceof SessionGenerationRegistry)) return false;
  if (!isGatewayVerifiedResult(result)) return false;
  const record = verifiedUnifiedResults.get(result);
  if (!record || record.registry !== registry) return false;
  if (!isGatewayVerifiedSanitizedImage(result.sanitizedImage)) return false;
  if (result.verificationStatus !== 'VERIFIED') return false;
  if (!result.verified || !result.exportable) return false;
  if (!result.policyFingerprintVerified || !result.policyFingerprint) return false;
  if (!result.residualOcrVerification.checked || !result.residualOcrVerification.passed) return false;
  if (!result.sanitizedImage || !result.sanitizedImage.blob || !result.sanitizedImage.dataUrl) return false;
  if (
    !isValidImageDimension(result.sanitizedImage.width) ||
    !isValidImageDimension(result.sanitizedImage.height) ||
    !isSafePngDataUriFormat(result.sanitizedImage.dataUrl)
  ) {
    return false;
  }
  if (!result.sanitizedAccessibilityTree) return false;
  return registry.isCurrent(result.sessionId, result.generationId);
}
