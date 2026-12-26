import {
  canExportUnifiedObservation,
  isGatewayVerifiedResult,
  isGatewayVerifiedSanitizedImage,
  SessionGenerationRegistry,
} from '../gateway/unifiedGateway';
import type { UnifiedObservationResult } from '../gateway/types';
import type {
  CuaDispatchOutcome,
  CuaDispatchRecord,
  CuaModelDispatchSink,
  CuaSafeError,
  SanitizedModelObservation,
} from './types';

interface DispatchCapabilityRecord {
  readonly sessionId: string;
  readonly observationId: string;
  readonly capturedAt: string;
  readonly policyVersion: string;
  readonly policyFingerprint: string;
  readonly generationId: number;
  readonly sanitizedImage: SanitizedModelObservation['sanitizedImage'];
  readonly sanitizedAccessibilityTree: SanitizedModelObservation['sanitizedAccessibilityTree'];
  readonly combinedDetectionMetadata: SanitizedModelObservation['combinedDetectionMetadata'];
  readonly visualVerification: SanitizedModelObservation['visualVerification'];
  readonly accessibilityVerification: SanitizedModelObservation['accessibilityVerification'];
  readonly residualOcrVerification: SanitizedModelObservation['residualOcrVerification'];
  readonly sink: InMemoryModelDispatchSink;
}

/**
 * Module-private unforgeable dispatch capability registry (CUA-AUD-01).
 * Never exported, never exposed, and zero public minting helpers exist.
 * Capabilities are single-use and revoked immediately after synchronous commit.
 */
const AUTHORIZED_DISPATCH_CAPABILITIES = new WeakMap<
  SanitizedModelObservation,
  DispatchCapabilityRecord
>();

/**
 * Module-private commit hooks bound to authentic `InMemoryModelDispatchSink`
 * instances at construction time. Prevents monkey-patched async/reentrant
 * `sink.dispatch` overrides from intercepting or delaying atomic commits.
 */
const SINK_INTERNAL_COMMITTERS = new WeakMap<
  InMemoryModelDispatchSink,
  (observation: SanitizedModelObservation) => boolean
>();

const SINK_RECORD_COUNTERS = new WeakMap<InMemoryModelDispatchSink, () => number>();

function makeDispatchError(
  code: CuaSafeError['code'],
  stage: CuaSafeError['stage'],
  message: string
): CuaSafeError {
  return Object.freeze({ code, stage, message });
}

/**
 * Recursive deep-immutability verifier. Rejects any mutable nested object or
 * array anywhere inside the observation graph (ignoring binary `Blob` objects
 * which have no mutable own properties).
 */
function isDeeplyFrozenValue(value: unknown, seen = new WeakSet<object>()): boolean {
  if (value === null || typeof value !== 'object') {
    return true;
  }
  if (typeof Blob !== 'undefined' && value instanceof Blob) {
    return true;
  }
  if (seen.has(value)) {
    return true;
  }
  seen.add(value);

  if (!Object.isFrozen(value)) {
    return false;
  }

  for (const key of Reflect.ownKeys(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc) continue;
    if (desc.get || desc.set) {
      return false;
    }
    if (!isDeeplyFrozenValue(desc.value, seen)) {
      return false;
    }
  }
  return true;
}

function verifyCapabilityAndPayloadIntegrity(
  observation: SanitizedModelObservation,
  expectedSink?: InMemoryModelDispatchSink
): boolean {
  if (!observation || typeof observation !== 'object') return false;
  const cap = AUTHORIZED_DISPATCH_CAPABILITIES.get(observation);
  if (!cap) return false;
  if (expectedSink && cap.sink !== expectedSink) return false;

  if (
    observation.schemaVersion !== 'v0.3-cua-sanitized-observation' ||
    observation.sourceMode !== 'synthetic_only' ||
    observation.verificationStatus !== 'VERIFIED' ||
    observation.sessionId !== cap.sessionId ||
    observation.observationId !== cap.observationId ||
    observation.capturedAt !== cap.capturedAt ||
    observation.policyVersion !== cap.policyVersion ||
    observation.policyFingerprint !== cap.policyFingerprint ||
    observation.generationId !== cap.generationId ||
    observation.sanitizedImage !== cap.sanitizedImage ||
    observation.sanitizedAccessibilityTree !== cap.sanitizedAccessibilityTree ||
    observation.combinedDetectionMetadata !== cap.combinedDetectionMetadata ||
    observation.visualVerification !== cap.visualVerification ||
    observation.accessibilityVerification !== cap.accessibilityVerification ||
    observation.residualOcrVerification !== cap.residualOcrVerification
  ) {
    return false;
  }

  if (!isGatewayVerifiedSanitizedImage(observation.sanitizedImage)) {
    return false;
  }

  return isDeeplyFrozenValue(observation);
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

  const payload: SanitizedModelObservation = Object.freeze({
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

  return isDeeplyFrozenValue(payload) ? payload : null;
}

/**
 * Internal-only atomic dispatch routine used exclusively by `SyntheticCuaAdapter`.
 * NOT re-exported from the public `src/engine/cua/index.ts` or `src/engine/index.ts`
 * barrels.
 *
 * Security properties:
 * - No caller-supplied `isAuthorized` boolean callback exists (CUA-AUD-02).
 * - Requires exact adapter-owned `SessionGenerationRegistry` and verifies
 *   `canExportUnifiedObservation(result, registry)` directly.
 * - Requires a genuine `InMemoryModelDispatchSink` instance and commits through its
 *   module-private synchronous hook (zero async gap between final authorization and
 *   record insertion; immune to monkey-patched async/reentrant `sink.dispatch`).
 * - Mints a single-use capability bound to the exact payload and sink in
 *   `AUTHORIZED_DISPATCH_CAPABILITIES`, then deletes it in `finally`.
 *
 * Phase 2 note: External asynchronous model transports cannot rely on a purely
 * synchronous commit and require a dedicated transactional authorization design.
 */
export function commitAuthorizedObservationToSink(params: {
  result: UnifiedObservationResult | null;
  registry: SessionGenerationRegistry;
  sink: CuaModelDispatchSink;
  isDisposed: boolean;
  isSessionActive: boolean;
  signal?: AbortSignal;
}): CuaDispatchOutcome {
  const { result, registry, sink, isDisposed, isSessionActive, signal } = params;
  const sessionId = result?.sessionId ?? '';
  const observationId = result?.observationId ?? '';

  if (isDisposed) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'ADAPTER_DISPOSED',
        'authorization',
        'Model dispatch blocked: adapter has been disposed.'
      ),
    });
  }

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

  if (!(sink instanceof InMemoryModelDispatchSink)) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'DISPATCH_REJECTED',
        'dispatch',
        'Model dispatch blocked: custom or asynchronous external sinks are not permitted in Phase 1.1.'
      ),
    });
  }

  const commitFn = SINK_INTERNAL_COMMITTERS.get(sink);
  const countFn = SINK_RECORD_COUNTERS.get(sink);
  if (!commitFn || !countFn) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'DISPATCH_REJECTED',
        'dispatch',
        'Model dispatch blocked: sink instance lacks a valid internal commit capability.'
      ),
    });
  }

  if (!(registry instanceof SessionGenerationRegistry) || !result) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'INVALID_DISPATCH_CAPABILITY',
        'authorization',
        'Model dispatch blocked: missing verified result or authoritative registry.'
      ),
    });
  }

  if (!isGatewayVerifiedResult(result) || !isGatewayVerifiedSanitizedImage(result.sanitizedImage)) {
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

  if (!isSessionActive || !canExportUnifiedObservation(result, registry)) {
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
        'Model dispatch blocked: verified sanitized output is incomplete or mutable.'
      ),
    });
  }

  // Final synchronous authorization check immediately before atomic commit (no await).
  if (
    isDisposed ||
    signal?.aborted ||
    !isSessionActive ||
    !canExportUnifiedObservation(result, registry)
  ) {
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
          ? 'Model dispatch blocked: cancelled immediately prior to sink commit.'
          : 'Model dispatch blocked: authorization expired immediately prior to sink commit.'
      ),
    });
  }

  const countBefore = countFn();
  AUTHORIZED_DISPATCH_CAPABILITIES.set(
    payload,
    Object.freeze({
      sessionId: payload.sessionId,
      observationId: payload.observationId,
      capturedAt: payload.capturedAt,
      policyVersion: payload.policyVersion,
      policyFingerprint: payload.policyFingerprint,
      generationId: payload.generationId,
      sanitizedImage: payload.sanitizedImage,
      sanitizedAccessibilityTree: payload.sanitizedAccessibilityTree,
      combinedDetectionMetadata: payload.combinedDetectionMetadata,
      visualVerification: payload.visualVerification,
      accessibilityVerification: payload.accessibilityVerification,
      residualOcrVerification: payload.residualOcrVerification,
      sink,
    })
  );

  let committed = false;
  try {
    committed = commitFn(payload);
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
  } finally {
    // Single-use capability: revoke immediately after synchronous commit attempt.
    AUTHORIZED_DISPATCH_CAPABILITIES.delete(payload);
  }

  const countAfter = countFn();
  if (!committed || countAfter !== countBefore + 1) {
    return Object.freeze({
      dispatched: false,
      authorizationStatus: 'BLOCKED',
      sessionId,
      observationId,
      dispatchedObservation: null,
      error: makeDispatchError(
        'DISPATCH_REJECTED',
        'dispatch',
        'Model dispatch blocked: sink did not commit the authorized observation.'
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
 * Rejects every payload lacking a valid, single-use, module-private capability
 * and recursive deep immutability. Performs zero network calls.
 */
export class InMemoryModelDispatchSink implements CuaModelDispatchSink {
  readonly #records: CuaDispatchRecord[] = [];

  constructor() {
    SINK_INTERNAL_COMMITTERS.set(this, (observation) => this.#commitAuthorized(observation));
    SINK_RECORD_COUNTERS.set(this, () => this.#records.length);
  }

  #commitAuthorized(observation: SanitizedModelObservation): boolean {
    if (!verifyCapabilityAndPayloadIntegrity(observation, this)) {
      return false;
    }

    this.#records.push(
      Object.freeze({
        dispatchedAt: new Date().toISOString(),
        observation,
      })
    );
    return true;
  }

  dispatch(observation: SanitizedModelObservation): void {
    if (!this.#commitAuthorized(observation)) {
      throw new Error(
        'DISPATCH_REJECTED: Sink accepts only single-use capability-authorized, deeply immutable sanitized observations.'
      );
    }
    AUTHORIZED_DISPATCH_CAPABILITIES.delete(observation);
  }

  getDispatchedRecords(): ReadonlyArray<CuaDispatchRecord> {
    return Object.freeze([...this.#records]);
  }

  getLatestObservation(): SanitizedModelObservation | null {
    return this.#records.length > 0 ? this.#records[this.#records.length - 1].observation : null;
  }

  clear(): void {
    this.#records.length = 0;
  }
}
