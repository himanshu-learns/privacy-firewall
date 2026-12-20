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

export interface VisualAdapterResponse {
  observationId: string;
  policyVersion: string;
  policyFingerprint: string;
  result: EngineProcessingResult;
}

export interface AccessibilityAdapterResponse {
  observationId: string;
  policyVersion: string;
  policyFingerprint: string;
  result: AccessibilityProcessingResult;
}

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
    }
  ): Promise<VisualAdapterResponse>;

  /**
   * Second local OCR pass run directly on the sanitized PNG output to catch
   * OCR-detectable residual sensitive text. Must never upload image data.
   */
  runResidualOcr(
    sanitizedImage: SanitizedImageOutput,
    onProgress?: (update: OcrProgressUpdate) => void
  ): Promise<OcrExtractionResult>;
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
