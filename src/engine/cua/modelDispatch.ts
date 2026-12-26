import { isGatewayVerifiedResult, isGatewayVerifiedSanitizedImage } from '../gateway/unifiedGateway';
import type { UnifiedObservationResult } from '../gateway/types';
import type {
  CuaDispatchOutcome,
  CuaDispatchRecord,
  CuaModelDispatchSink,
  CuaSafeError,
  SanitizedModelObservation,
} from './types';

function makeDispatchError(
  code: CuaSafeError['code'],
  stage: CuaSafeError['stage'],
  message: string
): CuaSafeError {
  return Object.freeze({ code, stage, message });
}

/**
 * Constructs a deeply frozen sanitized-only payload for the model-dispatch sink.
 * Never includes raw screenshots, source canvases, preview data URLs, or original trees.
 */
function buildSanitizedModelObservation(
  result: UnifiedObservationResult
): SanitizedModelObservation | null {
  if (
    !result.policyFingerprint ||
    !result.sanitizedImage ||
    !result.sanitizedAccessibilityTree ||
    result.verificationStatus !== 'VERIFIED' ||
    !result.verified ||
    !result.exportable
  ) {
    return null;
  }

  return Object.freeze({
    schemaVersion: 'v0.3-cua-sanitized-observation',
    sourceMode: 'synthetic_only',
    sessionId: result.sessionId,
    observationId: result.observationId,
    capturedAt: result.capturedAt,
    policyVersion: result.policyVersion,
    policyFingerprint: result.policyFingerprint,
    generationId: result.generationId,
    verificationStatus: 'VERIFIED',
    sanitizedImage: result.sanitizedImage,
    sanitizedAccessibilityTree: result.sanitizedAccessibilityTree,
    combinedDetectionMetadata: result.combinedDetectionMetadata,
    visualVerification: result.visualVerification,
    accessibilityVerification: result.accessibilityVerification,
    residualOcrVerification: result.residualOcrVerification,
  });
}

/**
 * Authorizes and delivers a verified sanitized gateway result to a model-dispatch
 * sink. Enforces:
 * 1. Gateway capability & deep immutability (`isGatewayVerifiedResult`).
 * 2. Adapter-private registry identity & current generation (`isAuthorized`).
 * 3. Non-cancelled AbortSignal.
 * 4. Immediate re-authorization right before calling `sink.dispatch()`.
 */
export async function authorizeAndDispatchToModel(params: {
  result: UnifiedObservationResult | null;
  sink: CuaModelDispatchSink;
  isAuthorized: (result: UnifiedObservationResult | null, signal?: AbortSignal) => boolean;
  signal?: AbortSignal;
}): Promise<CuaDispatchOutcome> {
  const { result, sink, isAuthorized, signal } = params;
  const sessionId = result?.sessionId ?? '';
  const observationId = result?.observationId ?? '';

  if (signal?.aborted) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'PROCESSING_CANCELLED',
        'authorization',
        'Model dispatch blocked: observation processing was cancelled.'
      ),
    });
  }

  if (!result || !isGatewayVerifiedResult(result) || !isGatewayVerifiedSanitizedImage(result.sanitizedImage)) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'INVALID_DISPATCH_CAPABILITY',
        'authorization',
        'Model dispatch blocked: result lacks a valid gateway verification capability.'
      ),
    });
  }

  if (!isAuthorized(result, signal)) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'DISPATCH_REJECTED',
        'authorization',
        'Model dispatch blocked: result is not currently authorized by the adapter private registry.'
      ),
    });
  }

  const payload = buildSanitizedModelObservation(result);
  if (!payload) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'INVALID_SANITIZED_IMAGE',
        'authorization',
        'Model dispatch blocked: verified sanitized output is incomplete or invalid.'
      ),
    });
  }

  // Re-authorize immediately before passing sanitized data to the sink.
  if (signal?.aborted || !isAuthorized(result, signal)) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        signal?.aborted ? 'PROCESSING_CANCELLED' : 'DISPATCH_REJECTED',
        'dispatch',
        signal?.aborted
          ? 'Model dispatch blocked: cancelled immediately prior to sink delivery.'
          : 'Model dispatch blocked: authorization expired immediately prior to sink delivery.'
      ),
    });
  }

  try {
    await sink.dispatch(payload);
  } catch {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'SINK_ERROR',
        'dispatch',
        'Model dispatch failed safely at the synthetic sink; no raw fallback was dispatched.'
      ),
    });
  }

  return Object.freeze({
    dispatched: true,
    authorizationStatus: 'AUTHORIZED',
    sessionId: payload.sessionId,
    observationId: payload.observationId,
    dispatchedObservation: payload,
    error: null,
  });
}

/**
 * In-memory, provider-neutral synthetic model-dispatch sink.
 * Rejects unverified or non-frozen payloads and performs zero network calls.
 */
export class InMemoryModelDispatchSink implements CuaModelDispatchSink {
  private readonly records: CuaDispatchRecord[] = [];

  dispatch(observation: SanitizedModelObservation): void {
    if (
      !observation ||
      typeof observation !== 'object' ||
      !Object.isFrozen(observation) ||
      observation.schemaVersion !== 'v0.3-cua-sanitized-observation' ||
      observation.sourceMode !== 'synthetic_only' ||
      observation.verificationStatus !== 'VERIFIED' ||
      !isGatewayVerifiedSanitizedImage(observation.sanitizedImage) ||
      !observation.sanitizedAccessibilityTree ||
      !Object.isFrozen(observation.sanitizedAccessibilityTree)
    ) {
      throw new Error('DISPATCH_REJECTED: Sink accepts only gateway-verified frozen sanitized observations.');
    }

    this.records.push(
      Object.freeze({
        dispatchedAt: new Date().toISOString(),
        observation,
      })
    );
  }

  getDispatchedRecords(): ReadonlyArray<CuaDispatchRecord> {
    return Object.freeze([...this.records]);
  }

  getLatestObservation(): SanitizedModelObservation | null {
    return this.records.length > 0 ? this.records[this.records.length - 1].observation : null;
  }

  clear(): void {
    this.records.length = 0;
  }
}
