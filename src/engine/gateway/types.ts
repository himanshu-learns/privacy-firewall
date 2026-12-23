import type {
  EngineProcessingResult,
  OcrExtractionResult,
  OcrProgressUpdate,
  PrivacyPolicyConfig,
  SensitiveCategory,
  SourceImagePayload,
  VerificationStatus,
} from '../types';
import type {
  AccessibilityEngineOptions,
  AccessibilityFailureReasonCode,
  AccessibilityProcessingResult,
  NormalizedAccessibilityNode,
} from '../accessibility/types';

export type GatewayFailureReasonCode =
  | 'INVALID_OBSERVATION_METADATA'
  | 'INVALID_POLICY_SNAPSHOT'
  | 'MISSING_VISUAL_INPUT'
  | 'MISSING_ACCESSIBILITY_INPUT'
  | 'OBSERVATION_ID_MISMATCH'
  | 'POLICY_VERSION_MISMATCH'
  | 'POLICY_FINGERPRINT_MISMATCH'
  | 'STALE_GENERATION'
  | 'PROCESSING_CANCELLED'
  | 'PROCESSING_TIMEOUT'
  | 'VISUAL_NOT_VERIFIED'
  | 'VISUAL_UNMASKED_CONFIRMED'
  | 'VISUAL_RESIDUAL_TEXT_DETECTED'
  | 'VISUAL_RESIDUAL_OCR_FAILED'
  | 'VISUAL_RESIDUAL_OCR_LOW_CONFIDENCE'
  | 'VISUAL_RESIDUAL_OCR_INSUFFICIENT_COVERAGE'
  | 'INVALID_SANITIZED_IMAGE'
  | 'ACCESSIBILITY_NOT_VERIFIED'
  | 'METADATA_LEAK_DETECTED'
  | 'UNEXPECTED_GATEWAY_ERROR';

export interface CanonicalPolicySnapshot {
  readonly policy: Readonly<PrivacyPolicyConfig>;
  readonly canonicalJson: string;
  /** Deterministic SHA-256 fingerprint of normalized policy fields (format: "sha256:<hex>"). */
  readonly fingerprint: string;
}

export interface UnifiedObservationInput {
  /** Logical session/stream ID used to isolate generation invalidation between concurrent sessions. */
  sessionId: string;
  observationId: string;
  capturedAt: string;
  policyVersion: string;
  policy: PrivacyPolicyConfig;
  screenshot: SourceImagePayload | null;
  accessibilityTree: unknown;
  accessibilityOptions?: AccessibilityEngineOptions;
  /** Optional per-detection visual overrides (cannot unmask confirmed detections in gateway mode). */
  visualItemOverrides?: Record<string, boolean>;
  /** Bounded timeout in milliseconds for completing both engines + residual OCR check. */
  timeoutMs?: number;
  /** Optional abort signal to safely cancel an outdated observation. */
  signal?: AbortSignal;
}

export interface ChannelEnvelope<TResult> {
  sessionId: string;
  observationId: string;
  policyVersion: string;
  policyFingerprint: string;
  generationId: number;
  result: TResult;
}

export interface SanitizedImageOutput {
  width: number;
  height: number;
  mimeType: 'image/png';
  dataUrl: string;
  blob: Blob;
}

export interface ResidualOcrVerificationSummary {
  checked: boolean;
  passed: boolean;
  status: VerificationStatus | 'NOT_RUN';
  wordsDetectedAfterRedaction: number;
  residualDetectionCount: number;
  residualCategories: SensitiveCategory[];
  /** Non-sensitive summary note (never contains raw OCR text). */
  note: string;
  /** Whether a local OCR health/calibration check ran (required when residual word count is zero). */
  healthCheckPerformed?: boolean;
  /** Result of the local OCR health/calibration check when run. */
  healthCheckPassed?: boolean;
  /** Whether all original OCR word regions were covered by verified opaque masks. */
  allOriginalTextMasked?: boolean;
  /** Residual OCR mean confidence when words were detected. */
  meanConfidence?: number;
}

export interface ChannelVerificationSummary {
  status: VerificationStatus;
  verified: boolean;
  policyFingerprintMatched: boolean;
  observationIdMatched: boolean;
  policyVersionMatched: boolean;
  durationMs: number;
  detectionCount: number;
  confirmedCount: number;
  uncertainCount: number;
  redactedCount: number;
  categoriesDetected: SensitiveCategory[];
  safeNote: string;
  failureReasonCode?: string;
}

export interface CrossChannelConsistencySummary {
  checked: boolean;
  passed: boolean;
  sharedCategories: SensitiveCategory[];
  visualOnlyCategories: SensitiveCategory[];
  accessibilityOnlyCategories: SensitiveCategory[];
  /**
   * Exact cross-channel secret value matching is intentionally NOT performed on
   * persisted/returned engine outputs because v0.1 and v0.2 omit raw secrets.
   */
  exactValueMatchingMode: 'not_performed_privacy_boundary';
  /** Informational notes about category asymmetry and verification scope. */
  notes: string[];
}

export interface CategoryAggregate {
  visualCount: number;
  accessibilityCount: number;
  confirmed: number;
  uncertain: number;
  redacted: number;
}

export interface CombinedDetectionMetadata {
  totalDetections: number;
  confirmedCount: number;
  uncertainCount: number;
  redactedCount: number;
  categoriesDetected: SensitiveCategory[];
  perCategory: Record<SensitiveCategory, CategoryAggregate>;
  consistency: CrossChannelConsistencySummary;
}

export interface SafeErrorMetadata {
  code: GatewayFailureReasonCode | AccessibilityFailureReasonCode;
  channel: 'gateway' | 'visual' | 'accessibility' | 'residual_ocr' | 'consistency';
  /** Static or path-only explanation; never contains raw sensitive values or OCR text. */
  message: string;
}

export interface UnifiedObservationResult {
  sessionId: string;
  observationId: string;
  capturedAt: string;
  policyVersion: string;
  policyFingerprint: string | null;
  policyFingerprintVerified: boolean;
  generationId: number;
  verificationStatus: VerificationStatus;
  verified: boolean;
  exportable: boolean;
  sanitizedImage: SanitizedImageOutput | null;
  sanitizedAccessibilityTree: NormalizedAccessibilityNode | null;
  combinedDetectionMetadata: CombinedDetectionMetadata;
  visualVerification: ChannelVerificationSummary | null;
  accessibilityVerification: ChannelVerificationSummary | null;
  residualOcrVerification: ResidualOcrVerificationSummary;
  processingDurationMs: number;
  safeErrorMetadata: SafeErrorMetadata | null;
}

export interface OriginalOcrCoverageStats {
  totalWords: number;
  meanConfidence: number;
  /** Word bounding boxes only (zero OCR text strings retained). */
  wordBoxes: ReadonlyArray<{ x0: number; y0: number; x1: number; y1: number }>;
}

export interface VisualAdapterResponse {
  observationId: string;
  policyVersion: string;
  policyFingerprint: string;
  result: EngineProcessingResult;
  /** Optional non-text original OCR coverage stats for residual zero-word verification. */
  originalOcrStats?: OriginalOcrCoverageStats;
}

export interface AccessibilityAdapterResponse {
  observationId: string;
  policyVersion: string;
  policyFingerprint: string;
  result: AccessibilityProcessingResult;
}

export type WorkerResetOutcome = 'triggered' | 'not_triggered' | 'indeterminate';

/**
 * Injectable adapter for the Visual Privacy Engine (v0.1).
 * Keeps gateway orchestration pure and unit-testable without DOM/Canvas/Tesseract.
 */
export interface VisualEngineAdapter {
  process(
    screenshot: SourceImagePayload,
    policySnapshot: CanonicalPolicySnapshot,
    context: {
      observationId: string;
      policyVersion: string;
      overrides?: Record<string, boolean>;
      onProgress?: (update: OcrProgressUpdate) => void;
      signal?: AbortSignal;
    }
  ): Promise<VisualAdapterResponse>;

  /**
   * Second local OCR pass run directly on the sanitized PNG output to catch
   * OCR-detectable residual sensitive text. Must never upload image data.
   */
  runResidualOcr(
    sanitizedImage: SanitizedImageOutput,
    onProgress?: (update: OcrProgressUpdate) => void,
    signal?: AbortSignal
  ): Promise<OcrExtractionResult>;

  /**
   * Optional local OCR health/calibration probe using synthetic known text.
   * Used when residual OCR unexpectedly returns zero words to distinguish a
   * fully redacted image from a silent worker failure.
   */
  runOcrHealthCheck?(
    signal?: AbortSignal
  ): Promise<{ healthy: boolean; detectedWords: number }>;

  /**
   * Optional worker lifecycle hook invoked when a visual OCR operation times out
   * or is cancelled so the hung worker can be terminated and recreated safely.
   * Returns `false` when no active worker existed to reset.
   */
  resetWorker?(): Promise<boolean | void> | boolean | void;

  /**
   * Optional synchronous check reporting whether this adapter currently tracks
   * an active worker/initialization for the given run AbortSignal (R4.1-05).
   */
  hasActiveWorkerForSignal?(signal: AbortSignal): boolean;

  /**
   * Optional synchronous check returning the coalesced reset outcome already
   * recorded for the given run AbortSignal (R4.1-AUD-01), preventing a
   * `forwardAbort` race from misreporting an active reset as not triggered.
   */
  getResetOutcomeForSignal?(signal: AbortSignal): WorkerResetOutcome | undefined;

  /**
   * Optional epoch-scoped reset hook keyed to the specific run AbortSignal so
   * cancelling an older/stale run can never terminate a newer session's worker.
   * Returns `false` when no active epoch/worker existed for the signal.
   */
  resetWorkerForSignal?(signal: AbortSignal): Promise<boolean | void> | boolean | void;
}

/**
 * Injectable adapter for the Accessibility Privacy Engine (v0.2).
 */
export interface AccessibilityEngineAdapter {
  process(
    rawTree: unknown,
    policySnapshot: CanonicalPolicySnapshot,
    context: {
      observationId: string;
      policyVersion: string;
      options?: AccessibilityEngineOptions;
    }
  ): AccessibilityAdapterResponse | Promise<AccessibilityAdapterResponse>;
}

export interface GatewayProgressUpdate {
  stage:
    | 'validating'
    | 'processing_channels'
    | 'residual_ocr_check'
    | 'consistency_check'
    | 'completed'
    | 'blocked';
  label: string;
  visualProgress?: number;
}
