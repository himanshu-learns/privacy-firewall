import type {
  AccessibilityEngineOptions,
  NormalizedAccessibilityNode,
} from '../accessibility/types';
import type {
  ChannelVerificationSummary,
  CombinedDetectionMetadata,
  GatewayFailureReasonCode,
  GatewayProgressUpdate,
  ResidualOcrVerificationSummary,
  SafeErrorMetadata,
  SanitizedImageOutput,
  UnifiedObservationResult,
} from '../gateway/types';
import type {
  PrivacyPolicyConfig,
  SourceImagePayload,
  VerificationStatus,
} from '../types';

export type CuaAdapterConnectionState =
  | 'disconnected'
  | 'connected_synthetic'
  | 'disposed';

export type CuaFailureReasonCode =
  | GatewayFailureReasonCode
  | 'ADAPTER_DISPOSED'
  | 'SESSION_ALREADY_ACTIVE'
  | 'SESSION_NOT_ACTIVE'
  | 'SESSION_TERMINATED'
  | 'UUID_GENERATION_FAILED'
  | 'CROSS_SESSION_MISMATCH'
  | 'DUPLICATE_OBSERVATION_ID'
  | 'OBSERVATION_LIMIT_REACHED'
  | 'INVALID_CAPTURE_ENVELOPE'
  | 'INVALID_DISPATCH_CAPABILITY'
  | 'DISPATCH_REJECTED'
  | 'SINK_ERROR';

export type CuaDispatchAuthorizationStatus = 'AUTHORIZED' | 'BLOCKED';

export interface CuaSafeError {
  readonly code: CuaFailureReasonCode;
  readonly stage:
    | 'boundary'
    | 'session'
    | 'capture'
    | 'gateway'
    | 'authorization'
    | 'dispatch';
  /** Fixed privacy-safe explanation; never contains raw screenshot/OCR/tree values. */
  readonly message: string;
}

export interface CuaChannelCapture<TPayload> {
  readonly sessionId: string;
  readonly observationId: string;
  /** Logical capture timestamp identifying the same observation across channels. */
  readonly capturedAt: string;
  readonly payload: TPayload;
}

/**
 * Atomic, provider-neutral capture envelope binding one screenshot and one
 * accessibility tree to the same CUA sessionId, observationId, and capture time.
 */
export interface CuaCaptureEnvelope {
  readonly sessionId: string;
  readonly observationId: string;
  readonly capturedAt: string;
  readonly policyVersion: string;
  readonly policy: PrivacyPolicyConfig;
  readonly screenshot: CuaChannelCapture<SourceImagePayload> | null;
  readonly accessibility: CuaChannelCapture<unknown> | null;
  readonly accessibilityOptions?: AccessibilityEngineOptions;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}

/**
 * Sanitized-only payload delivered to a downstream model-dispatch sink.
 * Never carries raw screenshots, SourceImagePayload, previewDataUrl, or raw trees.
 */
export interface SanitizedModelObservation {
  readonly schemaVersion: 'v0.3-cua-sanitized-observation';
  readonly sourceMode: 'synthetic_only';
  readonly sessionId: string;
  readonly observationId: string;
  readonly capturedAt: string;
  readonly policyVersion: string;
  readonly policyFingerprint: string;
  readonly generationId: number;
  readonly verificationStatus: 'VERIFIED';
  readonly sanitizedImage: SanitizedImageOutput;
  readonly sanitizedAccessibilityTree: NormalizedAccessibilityNode;
  readonly combinedDetectionMetadata: CombinedDetectionMetadata;
  readonly visualVerification: ChannelVerificationSummary | null;
  readonly accessibilityVerification: ChannelVerificationSummary | null;
  readonly residualOcrVerification: ResidualOcrVerificationSummary;
}

export interface CuaDispatchRecord {
  readonly dispatchedAt: string;
  readonly observation: SanitizedModelObservation;
}

export interface CuaDispatchOutcome {
  readonly dispatched: boolean;
  readonly authorizationStatus: CuaDispatchAuthorizationStatus;
  readonly sessionId: string;
  readonly observationId: string;
  readonly dispatchedObservation: SanitizedModelObservation | null;
  readonly error: CuaSafeError | null;
}

/**
 * Provider-neutral synchronous in-memory sink contract for synthetic Phase 1.1
 * dispatch testing. External asynchronous model transports require a separate
 * Phase 2 transactional authorization design.
 */
export interface CuaModelDispatchSink {
  dispatch(observation: SanitizedModelObservation): void;
}

export interface CuaObservationOutcome {
  readonly syntheticOnly: true;
  readonly sessionId: string;
  readonly observationId: string;
  readonly capturedAt: string;
  readonly captureStatus: 'CAPTURED' | 'REJECTED';
  readonly gatewayStatus: VerificationStatus | 'NOT_RUN';
  readonly sanitizationStatus: 'VERIFIED' | 'WITHHELD' | 'NOT_RUN';
  readonly dispatchAuthorization: CuaDispatchAuthorizationStatus;
  readonly result: UnifiedObservationResult | null;
  readonly error: CuaSafeError | null;
  readonly processingDurationMs: number;
}

export interface CuaProcessAndDispatchOutcome {
  readonly observation: CuaObservationOutcome;
  readonly dispatch: CuaDispatchOutcome;
}

export interface CuaAuditEntry {
  readonly timestamp: string;
  readonly event:
    | 'SESSION_STARTED'
    | 'SESSION_INVALIDATED'
    | 'OBSERVATION_REJECTED'
    | 'OBSERVATION_VERIFIED'
    | 'DISPATCH_AUTHORIZED'
    | 'DISPATCH_BLOCKED'
    | 'ADAPTER_DISPOSED';
  readonly sessionId: string | null;
  readonly observationId: string | null;
  readonly reasonCode: CuaFailureReasonCode | null;
  readonly summary: string;
}

export interface CuaAdapterOptions {
  readonly onProgress?: (update: GatewayProgressUpdate) => void;
  readonly onAudit?: (entry: CuaAuditEntry) => void;
  /** Maximum distinct observationIds tracked per active session before fail-closed rejection. */
  readonly maxObservationsPerSession?: number;
}

/**
 * Provider-neutral CUA adapter contract. Implementations MUST own their
 * `SessionGenerationRegistry` privately and MUST NOT expose or accept an
 * external registry.
 */
export interface CuaAdapter {
  readonly mode: 'synthetic_only';
  getConnectionState(): CuaAdapterConnectionState;
  startSession(requestedSessionId?: string):
    | { ok: true; sessionId: string }
    | { ok: false; error: CuaSafeError };
  invalidateSession(sessionId: string): boolean;
  processObservation(envelope: CuaCaptureEnvelope): Promise<CuaObservationOutcome>;
  authorizeResult(
    result: UnifiedObservationResult | null,
    signal?: AbortSignal
  ): boolean;
  dispatchVerifiedResult(
    result: UnifiedObservationResult | null,
    sink: CuaModelDispatchSink,
    options?: { signal?: AbortSignal }
  ): CuaDispatchOutcome;
  processAndDispatch(
    envelope: CuaCaptureEnvelope,
    sink: CuaModelDispatchSink
  ): Promise<CuaProcessAndDispatchOutcome>;
  dispose(): void;
}
