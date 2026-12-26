import { ACCESSIBILITY_SAMPLES } from '../accessibility/samples';
import type { AccessibilityEngineAdapter, UnifiedObservationResult, VisualEngineAdapter } from '../gateway/types';
import {
  generateOpaqueUuidV4,
  validateOpaqueUuidV4Identifier,
  validateSafeCapturedAt,
  validateSafeIdentifier,
} from '../gateway/observationValidator';
import {
  canExportUnifiedObservation,
  processUnifiedObservation,
  SessionGenerationRegistry,
} from '../gateway/unifiedGateway';
import { DEFAULT_PRIVACY_POLICY } from '../types';
import type { PrivacyPolicyConfig, SourceImagePayload } from '../types';
import { authorizeAndDispatchToModel } from './modelDispatch';
import type {
  CuaAdapter,
  CuaAdapterConnectionState,
  CuaAdapterOptions,
  CuaAuditEntry,
  CuaCaptureEnvelope,
  CuaDispatchOutcome,
  CuaModelDispatchSink,
  CuaObservationOutcome,
  CuaProcessAndDispatchOutcome,
  CuaSafeError,
} from './types';

function nowIso(): string {
  return new Date().toISOString();
}

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function makeError(
  code: CuaSafeError['code'],
  stage: CuaSafeError['stage'],
  message: string
): CuaSafeError {
  return Object.freeze({ code, stage, message });
}

function makeRejectedObservation(params: {
  sessionId: string;
  observationId: string;
  capturedAt: string;
  startMs: number;
  error: CuaSafeError;
  gatewayStatus?: CuaObservationOutcome['gatewayStatus'];
  captureStatus?: CuaObservationOutcome['captureStatus'];
  result?: UnifiedObservationResult | null;
}): CuaObservationOutcome {
  return Object.freeze({
    syntheticOnly: true,
    sessionId: params.sessionId,
    observationId: params.observationId,
    capturedAt: params.capturedAt,
    captureStatus: params.captureStatus ?? 'REJECTED',
    gatewayStatus: params.gatewayStatus ?? 'NOT_RUN',
    sanitizationStatus: params.result?.sanitizedImage ? 'WITHHELD' : 'NOT_RUN',
    dispatchAuthorization: 'BLOCKED',
    result: params.result ?? null,
    error: params.error,
    processingDurationMs: Math.max(0, Math.round(nowMs() - params.startMs)),
  });
}

export interface SyntheticCuaAdapterDeps extends CuaAdapterOptions {
  /** Optional adapter overrides for deterministic unit/scenario testing only. */
  readonly visualAdapter?: VisualEngineAdapter;
  readonly accessibilityAdapter?: AccessibilityEngineAdapter;
}

/**
 * Observation-only Synthetic CUA Adapter (Phase 1 prototype).
 *
 * Security invariants:
 * - Owns a hard-private `#registry` (`SessionGenerationRegistry`) that is never
 *   exposed or injectable by callers.
 * - Strictly requires RFC 4122 UUIDv4 `sessionId` and `observationId` via
 *   `validateOpaqueUuidV4Identifier()` at the boundary (never substitutes
 *   `obs_synth_local_*` display IDs).
 * - Enforces atomic capture: screenshot and accessibility envelopes must both be
 *   present and share the exact same `sessionId` and `observationId`.
 * - Routes every observation through the authoritative `processUnifiedObservation()`
 *   gateway and authorizes dispatch exclusively via
 *   `canExportUnifiedObservation(result, this.#registry)`.
 * - Does NOT connect to real OS apps, external CUA providers, or LLMs.
 */
export class SyntheticCuaAdapter implements CuaAdapter {
  readonly mode = 'synthetic_only' as const;

  // Hard ECMAScript private registry — never returned, never caller-injectable.
  readonly #registry = new SessionGenerationRegistry();
  readonly #activeSessions = new Set<string>();
  readonly #inFlightControllers = new Map<string, Set<AbortController>>();
  readonly #visualAdapter?: VisualEngineAdapter;
  readonly #accessibilityAdapter?: AccessibilityEngineAdapter;
  readonly #onProgress?: CuaAdapterOptions['onProgress'];
  readonly #onAudit?: CuaAdapterOptions['onAudit'];
  #disposed = false;

  constructor(deps: SyntheticCuaAdapterDeps = {}) {
    this.#visualAdapter = deps.visualAdapter;
    this.#accessibilityAdapter = deps.accessibilityAdapter;
    this.#onProgress = deps.onProgress;
    this.#onAudit = deps.onAudit;
  }

  #emitAudit(entry: Omit<CuaAuditEntry, 'timestamp'>): void {
    this.#onAudit?.(Object.freeze({ timestamp: nowIso(), ...entry }));
  }

  getConnectionState(): CuaAdapterConnectionState {
    if (this.#disposed) return 'disposed';
    return this.#activeSessions.size > 0 ? 'connected_synthetic' : 'disconnected';
  }

  getActiveSessionIds(): ReadonlyArray<string> {
    return Object.freeze(Array.from(this.#activeSessions));
  }

  startSession(
    requestedSessionId?: string
  ): { ok: true; sessionId: string } | { ok: false; error: CuaSafeError } {
    if (this.#disposed) {
      return {
        ok: false,
        error: makeError(
          'ADAPTER_DISPOSED',
          'session',
          'Synthetic CUA adapter has been disposed and cannot start new sessions.'
        ),
      };
    }

    let sessionId: string;
    if (requestedSessionId !== undefined) {
      const check = validateOpaqueUuidV4Identifier(requestedSessionId, 'sessionId');
      if (!check.ok) {
        this.#emitAudit({
          event: 'OBSERVATION_REJECTED',
          sessionId: null,
          observationId: null,
          reasonCode: 'INVALID_OBSERVATION_METADATA',
          summary: 'Rejected session start: sessionId must be a valid UUIDv4.',
        });
        return {
          ok: false,
          error: makeError('INVALID_OBSERVATION_METADATA', 'boundary', check.message),
        };
      }
      sessionId = check.value;
    } else {
      const generated = generateOpaqueUuidV4();
      if (!generated) {
        return {
          ok: false,
          error: makeError(
            'UUID_GENERATION_FAILED',
            'boundary',
            'Secure Web Crypto UUIDv4 generation is unavailable; CUA session start blocked.'
          ),
        };
      }
      sessionId = generated;
    }

    this.#activeSessions.add(sessionId);
    this.#emitAudit({
      event: 'SESSION_STARTED',
      sessionId,
      observationId: null,
      reasonCode: null,
      summary: 'Synthetic CUA session started.',
    });
    return { ok: true, sessionId };
  }

  /**
   * Generates a fresh UUIDv4 observationId strictly via Web Crypto CSPRNG.
   * Returns `null` if CSPRNG is unavailable (never falls back to `Math.random`
   * or `obs_synth_local_*` display IDs).
   */
  generateObservationId(): string | null {
    return generateOpaqueUuidV4();
  }

  invalidateSession(sessionId: string): boolean {
    const check = validateOpaqueUuidV4Identifier(sessionId, 'sessionId');
    if (!check.ok) return false;

    const controllers = this.#inFlightControllers.get(check.value);
    if (controllers) {
      for (const c of controllers) c.abort();
      controllers.clear();
      this.#inFlightControllers.delete(check.value);
    }

    this.#registry.invalidateSession(check.value);
    const existed = this.#activeSessions.delete(check.value);
    if (existed) {
      this.#emitAudit({
        event: 'SESSION_INVALIDATED',
        sessionId: check.value,
        observationId: null,
        reasonCode: 'SESSION_TERMINATED',
        summary: 'Synthetic CUA session invalidated and active generation revoked.',
      });
    }
    return existed;
  }

  #trackController(sessionId: string, controller: AbortController): void {
    let set = this.#inFlightControllers.get(sessionId);
    if (!set) {
      set = new Set();
      this.#inFlightControllers.set(sessionId, set);
    }
    set.add(controller);
  }

  #untrackController(sessionId: string, controller: AbortController): void {
    const set = this.#inFlightControllers.get(sessionId);
    if (!set) return;
    set.delete(controller);
    if (set.size === 0) {
      this.#inFlightControllers.delete(sessionId);
    }
  }

  authorizeResult(
    result: UnifiedObservationResult | null,
    signal?: AbortSignal
  ): boolean {
    if (this.#disposed || signal?.aborted || !result) return false;
    if (!this.#activeSessions.has(result.sessionId)) return false;
    const sessionCheck = validateOpaqueUuidV4Identifier(result.sessionId, 'sessionId');
    const obsCheck = validateOpaqueUuidV4Identifier(result.observationId, 'observationId');
    if (!sessionCheck.ok || !obsCheck.ok) return false;
    return canExportUnifiedObservation(result, this.#registry);
  }

  async processObservation(envelope: CuaCaptureEnvelope): Promise<CuaObservationOutcome> {
    const startMs = nowMs();

    if (this.#disposed) {
      return makeRejectedObservation({
        sessionId: '',
        observationId: '',
        capturedAt: '',
        startMs,
        error: makeError(
          'ADAPTER_DISPOSED',
          'session',
          'Synthetic CUA adapter is disposed; observation processing blocked.'
        ),
      });
    }

    if (!envelope || typeof envelope !== 'object') {
      return makeRejectedObservation({
        sessionId: '',
        observationId: '',
        capturedAt: '',
        startMs,
        error: makeError(
          'INVALID_CAPTURE_ENVELOPE',
          'capture',
          'CUA capture envelope must be a valid object.'
        ),
      });
    }

    // 1. Strict UUIDv4 boundary enforcement for both sessionId and observationId
    const sessionCheck = validateOpaqueUuidV4Identifier(envelope.sessionId, 'sessionId');
    if (!sessionCheck.ok) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: null,
        observationId: null,
        reasonCode: 'INVALID_OBSERVATION_METADATA',
        summary: 'Observation rejected: invalid UUIDv4 sessionId.',
      });
      return makeRejectedObservation({
        sessionId: '',
        observationId: '',
        capturedAt: '',
        startMs,
        error: makeError('INVALID_OBSERVATION_METADATA', 'boundary', sessionCheck.message),
      });
    }

    const obsCheck = validateOpaqueUuidV4Identifier(envelope.observationId, 'observationId');
    if (!obsCheck.ok) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: sessionCheck.value,
        observationId: null,
        reasonCode: 'INVALID_OBSERVATION_METADATA',
        summary: 'Observation rejected: invalid UUIDv4 observationId.',
      });
      return makeRejectedObservation({
        sessionId: sessionCheck.value,
        observationId: '',
        capturedAt: '',
        startMs,
        error: makeError('INVALID_OBSERVATION_METADATA', 'boundary', obsCheck.message),
      });
    }

    const safeSessionId = sessionCheck.value;
    const safeObservationId = obsCheck.value;

    // 2. Validate capture timestamp & policyVersion
    const capturedAtCheck = validateSafeCapturedAt(envelope.capturedAt);
    if (!capturedAtCheck.ok) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'INVALID_OBSERVATION_METADATA',
        summary: 'Observation rejected: invalid capturedAt timestamp.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: '',
        startMs,
        error: makeError('INVALID_OBSERVATION_METADATA', 'capture', capturedAtCheck.message),
      });
    }

    const policyVerCheck = validateSafeIdentifier(envelope.policyVersion, 'policyVersion');
    if (!policyVerCheck.ok) {
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: capturedAtCheck.value,
        startMs,
        error: makeError('INVALID_OBSERVATION_METADATA', 'capture', policyVerCheck.message),
      });
    }

    // 3. Require an active session owned by this adapter
    if (!this.#activeSessions.has(safeSessionId)) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'SESSION_NOT_ACTIVE',
        summary: 'Observation rejected: sessionId is not active on this adapter.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: capturedAtCheck.value,
        startMs,
        error: makeError(
          'SESSION_NOT_ACTIVE',
          'session',
          'Observation rejected: CUA session is not active or has been invalidated.'
        ),
      });
    }

    // 4. Atomic channel presence and cross-session identity verification
    if (!envelope.screenshot || !envelope.screenshot.payload) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'MISSING_VISUAL_INPUT',
        summary: 'Observation rejected: missing screenshot channel.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: capturedAtCheck.value,
        startMs,
        error: makeError(
          'MISSING_VISUAL_INPUT',
          'capture',
          'Atomic CUA observation rejected: screenshot channel is missing.'
        ),
      });
    }

    if (!envelope.accessibility || envelope.accessibility.payload === null || envelope.accessibility.payload === undefined) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'MISSING_ACCESSIBILITY_INPUT',
        summary: 'Observation rejected: missing accessibility channel.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: capturedAtCheck.value,
        startMs,
        error: makeError(
          'MISSING_ACCESSIBILITY_INPUT',
          'capture',
          'Atomic CUA observation rejected: accessibility tree channel is missing.'
        ),
      });
    }

    if (
      envelope.screenshot.sessionId !== safeSessionId ||
      envelope.accessibility.sessionId !== safeSessionId ||
      envelope.screenshot.observationId !== safeObservationId ||
      envelope.accessibility.observationId !== safeObservationId
    ) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'CROSS_SESSION_MISMATCH',
        summary: 'Observation rejected: channel sessionId/observationId mismatch.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: capturedAtCheck.value,
        startMs,
        error: makeError(
          'CROSS_SESSION_MISMATCH',
          'capture',
          'Atomic CUA observation rejected: screenshot and accessibility channels must match the same sessionId and observationId.'
        ),
      });
    }

    if (envelope.signal?.aborted) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'PROCESSING_CANCELLED',
        summary: 'Observation rejected: cancelled before gateway execution.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: capturedAtCheck.value,
        startMs,
        error: makeError(
          'PROCESSING_CANCELLED',
          'capture',
          'Observation cancelled before Privacy Gateway execution.'
        ),
      });
    }

    // 5. Link caller signal to an adapter-scoped controller so invalidateSession()/dispose() aborts cleanly
    const runController = new AbortController();
    const onExternalAbort = () => runController.abort();
    envelope.signal?.addEventListener('abort', onExternalAbort, { once: true });
    this.#trackController(safeSessionId, runController);

    try {
      const result = await processUnifiedObservation(
        {
          sessionId: safeSessionId,
          observationId: safeObservationId,
          capturedAt: capturedAtCheck.value,
          policyVersion: policyVerCheck.value,
          policy: envelope.policy,
          screenshot: envelope.screenshot.payload,
          accessibilityTree: envelope.accessibility.payload,
          accessibilityOptions: envelope.accessibilityOptions ?? { strictUnknownFields: true },
          timeoutMs: envelope.timeoutMs,
          signal: runController.signal,
        },
        {
          sessionRegistry: this.#registry,
          visualAdapter: this.#visualAdapter,
          accessibilityAdapter: this.#accessibilityAdapter,
          onProgress: this.#onProgress,
        }
      );

      // 6. Enforce exact private-registry capability authorization
      const authorized = this.authorizeResult(result, runController.signal);
      if (!authorized) {
        const failureCode: CuaSafeError['code'] = this.#disposed
          ? 'ADAPTER_DISPOSED'
          : !this.#activeSessions.has(safeSessionId)
            ? 'SESSION_TERMINATED'
            : runController.signal.aborted
              ? 'PROCESSING_CANCELLED'
              : (result.safeErrorMetadata?.code as CuaSafeError['code'] | undefined) ??
                (result.verificationStatus === 'REVIEW_REQUIRED'
                  ? 'ACCESSIBILITY_NOT_VERIFIED'
                  : 'DISPATCH_REJECTED');

        const failureMessage =
          this.#disposed
            ? 'Adapter was disposed before observation completed; dispatch blocked.'
            : !this.#activeSessions.has(safeSessionId)
              ? 'Session was invalidated before observation completed; dispatch blocked.'
              : runController.signal.aborted
                ? 'Observation was cancelled during processing; dispatch blocked.'
                : result.safeErrorMetadata?.message ??
                  'Gateway did not authorize sanitized output for model dispatch (fail-closed).';

        this.#emitAudit({
          event: 'OBSERVATION_REJECTED',
          sessionId: safeSessionId,
          observationId: safeObservationId,
          reasonCode: failureCode,
          summary: `Gateway blocked dispatch (${result.verificationStatus}).`,
        });

        return Object.freeze({
          syntheticOnly: true,
          sessionId: safeSessionId,
          observationId: safeObservationId,
          capturedAt: capturedAtCheck.value,
          captureStatus: 'CAPTURED',
          gatewayStatus: result.verificationStatus,
          sanitizationStatus: 'WITHHELD',
          dispatchAuthorization: 'BLOCKED',
          result,
          error: makeError(failureCode, 'gateway', failureMessage),
          processingDurationMs: Math.max(0, Math.round(nowMs() - startMs)),
        });
      }

      this.#emitAudit({
        event: 'OBSERVATION_VERIFIED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: null,
        summary: 'Observation verified by Unified Gateway and authorized for sanitized dispatch.',
      });

      return Object.freeze({
        syntheticOnly: true,
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: capturedAtCheck.value,
        captureStatus: 'CAPTURED',
        gatewayStatus: 'VERIFIED',
        sanitizationStatus: 'VERIFIED',
        dispatchAuthorization: 'AUTHORIZED',
        result,
        error: null,
        processingDurationMs: Math.max(0, Math.round(nowMs() - startMs)),
      });
    } finally {
      this.#untrackController(safeSessionId, runController);
      envelope.signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  async dispatchVerifiedResult(
    result: UnifiedObservationResult | null,
    sink: CuaModelDispatchSink,
    options?: { signal?: AbortSignal }
  ): Promise<CuaDispatchOutcome> {
    const outcome = await authorizeAndDispatchToModel({
      result,
      sink,
      isAuthorized: (r, sig) => this.authorizeResult(r, sig),
      signal: options?.signal,
    });
    this.#emitAudit({
      event: outcome.dispatched ? 'DISPATCH_AUTHORIZED' : 'DISPATCH_BLOCKED',
      sessionId: outcome.sessionId || null,
      observationId: outcome.observationId || null,
      reasonCode: outcome.error?.code ?? null,
      summary: outcome.dispatched
        ? 'Verified sanitized observation dispatched to synthetic in-memory sink.'
        : outcome.error?.message ?? 'Model dispatch blocked.',
    });
    return outcome;
  }

  async processAndDispatch(
    envelope: CuaCaptureEnvelope,
    sink: CuaModelDispatchSink
  ): Promise<CuaProcessAndDispatchOutcome> {
    const observation = await this.processObservation(envelope);
    if (observation.dispatchAuthorization !== 'AUTHORIZED' || !observation.result) {
      const dispatch: CuaDispatchOutcome = Object.freeze({
        dispatched: false,
        authorizationStatus: 'BLOCKED',
        sessionId: observation.sessionId,
        observationId: observation.observationId,
        dispatchedObservation: null,
        error:
          observation.error ??
          makeError(
            'DISPATCH_REJECTED',
            'authorization',
            'Model dispatch blocked because observation verification did not authorize output.'
          ),
      });
      return Object.freeze({ observation, dispatch });
    }

    const dispatch = await this.dispatchVerifiedResult(observation.result, sink, {
      signal: envelope.signal,
    });
    return Object.freeze({ observation, dispatch });
  }

  dispose(): void {
    if (this.#disposed) return;
    this.#disposed = true;

    for (const [, controllers] of this.#inFlightControllers) {
      for (const c of controllers) c.abort();
      controllers.clear();
    }
    this.#inFlightControllers.clear();

    for (const sessionId of this.#activeSessions) {
      this.#registry.invalidateSession(sessionId);
    }
    this.#activeSessions.clear();

    this.#emitAudit({
      event: 'ADAPTER_DISPOSED',
      sessionId: null,
      observationId: null,
      reasonCode: 'ADAPTER_DISPOSED',
      summary: 'Synthetic CUA adapter disposed and all active sessions invalidated.',
    });
  }
}

export type SyntheticCuaScenarioId =
  | 'valid_clean'
  | 'screenshot_email'
  | 'screenshot_api_key'
  | 'accessibility_sensitive'
  | 'missing_screenshot'
  | 'missing_accessibility'
  | 'malformed_uuid'
  | 'stale_observation'
  | 'cancelled_during_processing'
  | 'ocr_failure'
  | 'review_required'
  | 'cross_session_mismatch'
  | 'policy_change_during_processing';

export interface SyntheticCuaScenarioMeta {
  readonly id: SyntheticCuaScenarioId;
  readonly label: string;
  readonly expectedDispatch: boolean;
  readonly description: string;
}

export const SYNTHETIC_CUA_SCENARIOS: ReadonlyArray<SyntheticCuaScenarioMeta> = Object.freeze([
  {
    id: 'valid_clean',
    label: 'Valid Clean Observation',
    expectedDispatch: true,
    description: 'Clean synthetic screenshot and allowlisted accessibility tree — expected AUTHORIZED dispatch.',
  },
  {
    id: 'screenshot_email',
    label: 'Screenshot With Synthetic Email',
    expectedDispatch: true,
    description: 'Synthetic email canary inside screenshot OCR redacted with opaque #000000 mask before dispatch.',
  },
  {
    id: 'screenshot_api_key',
    label: 'Screenshot With Synthetic API Key',
    expectedDispatch: true,
    description: 'Synthetic API-key-like canary inside screenshot redacted and verified before dispatch.',
  },
  {
    id: 'accessibility_sensitive',
    label: 'Sensitive Accessibility Tree',
    expectedDispatch: true,
    description: 'Billing sample tree containing synthetic email, phone, password, bank account, and token values.',
  },
  {
    id: 'missing_screenshot',
    label: 'Missing Screenshot Channel',
    expectedDispatch: false,
    description: 'Omits screenshot channel to verify atomic fail-closed rejection.',
  },
  {
    id: 'missing_accessibility',
    label: 'Missing Accessibility Channel',
    expectedDispatch: false,
    description: 'Omits accessibility tree to verify atomic fail-closed rejection.',
  },
  {
    id: 'malformed_uuid',
    label: 'Malformed UUIDv4 Identifier',
    expectedDispatch: false,
    description: 'Supplies obs_synth_local_1 at CUA boundary — rejected by validateOpaqueUuidV4Identifier().',
  },
  {
    id: 'stale_observation',
    label: 'Stale Superseded Observation',
    expectedDispatch: false,
    description: 'Older observation completes after a newer observation supersedes the same session generation.',
  },
  {
    id: 'cancelled_during_processing',
    label: 'Cancelled During Processing',
    expectedDispatch: false,
    description: 'AbortSignal fires mid-flight; observation is rejected and never dispatched.',
  },
  {
    id: 'ocr_failure',
    label: 'OCR Engine Failure',
    expectedDispatch: false,
    description: 'Visual adapter reports FAILED; entire atomic observation blocked with no raw fallback.',
  },
  {
    id: 'review_required',
    label: 'REVIEW_REQUIRED Observation',
    expectedDispatch: false,
    description: 'Accessibility tree contains unclassified unknownFields triggering strict REVIEW_REQUIRED block.',
  },
  {
    id: 'cross_session_mismatch',
    label: 'Cross-Session Channel Mismatch',
    expectedDispatch: false,
    description: 'Accessibility channel carries a different UUIDv4 sessionId than the screenshot channel.',
  },
  {
    id: 'policy_change_during_processing',
    label: 'Policy Change During Processing',
    expectedDispatch: false,
    description: 'Session invalidated mid-flight due to a policy update; stale result cannot dispatch.',
  },
]);

export function buildCleanSyntheticTree() {
  return {
    schemaVersion: '1.0',
    sourceFormat: 'generic' as const,
    root: {
      id: 'win_clean',
      role: 'window',
      name: 'Synthetic Workspace — Public View',
      bounds: { x: 0, y: 0, width: 1280, height: 800 },
      children: [
        {
          id: 'txt_status',
          role: 'text',
          name: 'Dashboard Status',
          value: 'All synthetic services operational',
          bounds: { x: 48, y: 96, width: 380, height: 32 },
        },
        {
          id: 'btn_refresh',
          role: 'button',
          name: 'Refresh View',
          bounds: { x: 48, y: 148, width: 140, height: 36 },
        },
      ],
    },
  };
}

export function buildSyntheticScenarioEnvelope(params: {
  scenarioId: SyntheticCuaScenarioId;
  sessionId: string;
  observationId: string;
  otherSessionId?: string;
  screenshot: SourceImagePayload;
  policy?: PrivacyPolicyConfig;
  policyVersion?: string;
  signal?: AbortSignal;
}): CuaCaptureEnvelope {
  const {
    scenarioId,
    sessionId,
    observationId,
    otherSessionId,
    screenshot,
    policy = DEFAULT_PRIVACY_POLICY,
    policyVersion = 'policy-v0.3-cua-synth',
    signal,
  } = params;

  const billingSample = ACCESSIBILITY_SAMPLES.find((s) => s.id === 'billing_form')!.tree;
  const strictSample = ACCESSIBILITY_SAMPLES.find((s) => s.id === 'strict_review')!.tree;
  const cleanTree = buildCleanSyntheticTree();

  const resolvedObsId = scenarioId === 'malformed_uuid' ? 'obs_synth_local_1' : observationId;
  let a11ySessionId = sessionId;
  if (scenarioId === 'cross_session_mismatch') {
    const mismatchId = otherSessionId ?? generateOpaqueUuidV4();
    if (!mismatchId) {
      throw new Error('Secure Web Crypto UUIDv4 generation is unavailable for cross-session mismatch scenario.');
    }
    a11ySessionId = mismatchId;
  }

  return {
    sessionId,
    observationId: resolvedObsId,
    capturedAt: nowIso(),
    policyVersion,
    policy,
    screenshot:
      scenarioId === 'missing_screenshot'
        ? null
        : { sessionId, observationId: resolvedObsId, payload: screenshot },
    accessibility:
      scenarioId === 'missing_accessibility'
        ? null
        : {
            sessionId: a11ySessionId,
            observationId: resolvedObsId,
            payload:
              scenarioId === 'review_required'
                ? strictSample
                : scenarioId === 'accessibility_sensitive'
                  ? billingSample
                  : cleanTree,
          },
    accessibilityOptions: { strictUnknownFields: true },
    signal,
  };
}
