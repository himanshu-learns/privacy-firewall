import { ACCESSIBILITY_SAMPLES } from '../accessibility/samples';
import type {
  AccessibilityEngineAdapter,
  UnifiedObservationResult,
  VisualEngineAdapter,
} from '../gateway/types';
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
import { commitAuthorizedObservationToSink } from './modelDispatch';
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

const DEFAULT_MAX_OBSERVATIONS_PER_SESSION = 512;
const HARD_MAX_OBSERVATIONS_PER_SESSION = 4096;

const ENVELOPE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  'sessionId',
  'observationId',
  'capturedAt',
  'policyVersion',
  'policy',
  'screenshot',
  'accessibility',
  'accessibilityOptions',
  'timeoutMs',
  'signal',
]);

const CHANNEL_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  'sessionId',
  'observationId',
  'capturedAt',
  'payload',
]);

/**
 * Module-private symbol ensuring test adapter overrides can NEVER be passed
 * through the public `new SyntheticCuaAdapter(options)` constructor (CUA-AUD-06).
 */
const INTERNAL_TEST_OVERRIDE_KEY = Symbol('synthetic_cua_internal_test_override');

interface InternalAdapterOverrides {
  readonly visualAdapter?: VisualEngineAdapter;
  readonly accessibilityAdapter?: AccessibilityEngineAdapter;
}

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
  sanitizationStatus?: CuaObservationOutcome['sanitizationStatus'];
}): CuaObservationOutcome {
  return Object.freeze({
    syntheticOnly: true,
    sessionId: params.sessionId,
    observationId: params.observationId,
    capturedAt: params.capturedAt,
    captureStatus: params.captureStatus ?? 'REJECTED',
    gatewayStatus: params.gatewayStatus ?? 'NOT_RUN',
    sanitizationStatus: params.sanitizationStatus ?? 'NOT_RUN',
    dispatchAuthorization: 'BLOCKED',
    // CUA-AUD-07: Never attach stale or withheld UnifiedObservationResult payloads on blocked outcomes.
    result: null,
    error: params.error,
    processingDurationMs: Math.max(0, Math.round(nowMs() - params.startMs)),
  });
}

function validateCanonicalUuidV4(
  value: unknown,
  fieldName: 'sessionId' | 'observationId'
): { ok: true; value: string } | { ok: false; message: string } {
  const check = validateOpaqueUuidV4Identifier(value, fieldName);
  if (!check.ok) {
    return { ok: false, message: check.message };
  }
  return { ok: true, value: check.value.toLowerCase() };
}

/**
 * Reads own data properties from a plain object against a strict key allowlist
 * WITHOUT invoking getters/accessors, and rejects symbols, extra keys, or
 * non-plain prototypes (CUA-AUD-03).
 */
function readStrictPlainObjectData(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
  label: string
): { ok: true; data: Record<string, unknown> } | { ok: false; message: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return { ok: false, message: `${label} must be a plain object.` };
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    return { ok: false, message: `${label} must be a plain object without custom prototypes.` };
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    return { ok: false, message: `${label} contains disallowed symbol properties.` };
  }

  const data: Record<string, unknown> = Object.create(null);
  const names = Object.getOwnPropertyNames(value);
  for (const name of names) {
    if (!allowedKeys.has(name)) {
      return { ok: false, message: `${label} contains an unrecognized property.` };
    }
    const desc = Object.getOwnPropertyDescriptor(value, name);
    if (!desc) continue;
    if (desc.get || desc.set) {
      return { ok: false, message: `${label} must not define getter or setter accessors.` };
    }
    data[name] = desc.value;
  }

  return { ok: true, data };
}

/**
 * Rejects accessors or symbol keys on nested input records (e.g. policy or
 * accessibilityOptions) without invoking untrusted getters.
 */
function hasUnsafeDescriptorOrSymbol(value: unknown, seen = new WeakSet<object>(), depth = 0): boolean {
  if (value === null || typeof value !== 'object') return false;
  if (depth > 8) return true;
  if (seen.has(value)) return false;
  seen.add(value);

  if (Object.getOwnPropertySymbols(value).length > 0) {
    return true;
  }
  for (const name of Object.getOwnPropertyNames(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, name);
    if (!desc) continue;
    if (desc.get || desc.set) return true;
    if (hasUnsafeDescriptorOrSymbol(desc.value, seen, depth + 1)) return true;
  }
  return false;
}

function validateChannelEnvelope(
  raw: unknown,
  label: 'screenshot channel' | 'accessibility channel',
  expected: { sessionId: string; observationId: string; capturedAt: string },
  allowNullPayload: boolean
):
  | { ok: true; payload: unknown }
  | { ok: false; code: CuaSafeError['code']; message: string } {
  const strict = readStrictPlainObjectData(raw, CHANNEL_ALLOWED_KEYS, label);
  if (!strict.ok) {
    return { ok: false, code: 'INVALID_CAPTURE_ENVELOPE', message: strict.message };
  }

  const sessionCheck = validateCanonicalUuidV4(strict.data.sessionId, 'sessionId');
  if (!sessionCheck.ok) {
    return { ok: false, code: 'INVALID_OBSERVATION_METADATA', message: sessionCheck.message };
  }
  const obsCheck = validateCanonicalUuidV4(strict.data.observationId, 'observationId');
  if (!obsCheck.ok) {
    return { ok: false, code: 'INVALID_OBSERVATION_METADATA', message: obsCheck.message };
  }
  const capturedCheck = validateSafeCapturedAt(strict.data.capturedAt);
  if (!capturedCheck.ok) {
    return { ok: false, code: 'INVALID_CAPTURE_ENVELOPE', message: capturedCheck.message };
  }

  if (
    sessionCheck.value !== expected.sessionId ||
    obsCheck.value !== expected.observationId ||
    capturedCheck.value !== expected.capturedAt
  ) {
    return {
      ok: false,
      code: 'CROSS_SESSION_MISMATCH',
      message:
        'Atomic CUA observation rejected: screenshot and accessibility channels must match the same canonical sessionId, observationId, and capturedAt timestamp.',
    };
  }

  const payload = strict.data.payload;
  if (payload === undefined || (!allowNullPayload && payload === null) || payload === null) {
    return {
      ok: false,
      code:
        label === 'screenshot channel'
          ? 'MISSING_VISUAL_INPUT'
          : 'MISSING_ACCESSIBILITY_INPUT',
      message: `Atomic CUA observation rejected: ${label} payload is missing.`,
    };
  }

  return { ok: true, payload };
}

function normalizeMaxObservations(value: number | undefined): number {
  if (value === undefined) return DEFAULT_MAX_OBSERVATIONS_PER_SESSION;
  if (!Number.isInteger(value) || value < 1 || value > HARD_MAX_OBSERVATIONS_PER_SESSION) {
    return DEFAULT_MAX_OBSERVATIONS_PER_SESSION;
  }
  return value;
}

/**
 * Observation-only Synthetic CUA Adapter (Phase 1.1 hardened prototype).
 *
 * Security invariants:
 * - Owns a hard-private `#registry` (`SessionGenerationRegistry`) that is never
 *   exposed or injectable by callers.
 * - Production constructor accepts ONLY `CuaAdapterOptions` (no `visualAdapter`
 *   or `accessibilityAdapter` overrides; test overrides live strictly behind an
 *   internal module symbol and `src/engine/cua/testing.ts`).
 * - Strictly requires RFC 4122 UUIDv4 `sessionId` and `observationId`, normalized
 *   to canonical lowercase at the boundary.
 * - Rejects duplicate active `startSession()` calls with `SESSION_ALREADY_ACTIVE`.
 * - Enforces strict own-key allowlists (no extra keys, symbols, or getters) and
 *   per-channel `capturedAt` identity equality across screenshot + accessibility.
 * - Enforces bounded, fail-closed duplicate `observationId` replay rejection per
 *   active session synchronously before calling the gateway.
 * - Routes every observation through `processUnifiedObservation()` and commits
 *   only via the unforgeable single-use capability hook in `modelDispatch.ts`.
 * - Withholds `result` (`null`) whenever final authorization fails.
 * - Does NOT connect to real OS apps, external CUA providers, or LLMs.
 */
export class SyntheticCuaAdapter implements CuaAdapter {
  readonly mode = 'synthetic_only' as const;

  // Hard ECMAScript private registry — never returned, never caller-injectable.
  readonly #registry = new SessionGenerationRegistry();
  readonly #activeSessions = new Set<string>();
  readonly #seenObservations = new Map<string, Set<string>>();
  readonly #inFlightControllers = new Map<string, Set<AbortController>>();
  readonly #maxObservationsPerSession: number;
  readonly #visualAdapter?: VisualEngineAdapter;
  readonly #accessibilityAdapter?: AccessibilityEngineAdapter;
  readonly #onProgress?: CuaAdapterOptions['onProgress'];
  readonly #onAudit?: CuaAdapterOptions['onAudit'];
  #disposed = false;

  constructor(options: CuaAdapterOptions = {}) {
    // Only extract strictly allowlisted lifecycle callbacks; ignore any extra injected fields.
    const onProgress =
      options && typeof options === 'object' ? Object.getOwnPropertyDescriptor(options, 'onProgress') : undefined;
    const onAudit =
      options && typeof options === 'object' ? Object.getOwnPropertyDescriptor(options, 'onAudit') : undefined;
    const maxObs =
      options && typeof options === 'object'
        ? Object.getOwnPropertyDescriptor(options, 'maxObservationsPerSession')
        : undefined;

    this.#onProgress =
      onProgress && !onProgress.get && typeof onProgress.value === 'function'
        ? (onProgress.value as CuaAdapterOptions['onProgress'])
        : undefined;
    this.#onAudit =
      onAudit && !onAudit.get && typeof onAudit.value === 'function'
        ? (onAudit.value as CuaAdapterOptions['onAudit'])
        : undefined;
    this.#maxObservationsPerSession = normalizeMaxObservations(
      maxObs && !maxObs.get && typeof maxObs.value === 'number' ? maxObs.value : undefined
    );

    const internalOverrides =
      options && typeof options === 'object'
        ? ((options as Record<symbol, unknown>)[INTERNAL_TEST_OVERRIDE_KEY] as
            | InternalAdapterOverrides
            | undefined)
        : undefined;
    this.#visualAdapter = internalOverrides?.visualAdapter;
    this.#accessibilityAdapter = internalOverrides?.accessibilityAdapter;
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
      const check = validateCanonicalUuidV4(requestedSessionId, 'sessionId');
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
      sessionId = generated.toLowerCase();
    }

    // CUA-AUD-04: Reject duplicate startSession() on an already active session.
    if (this.#activeSessions.has(sessionId)) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId,
        observationId: null,
        reasonCode: 'SESSION_ALREADY_ACTIVE',
        summary: 'Rejected duplicate session start: sessionId is already active.',
      });
      return {
        ok: false,
        error: makeError(
          'SESSION_ALREADY_ACTIVE',
          'session',
          'Synthetic CUA sessionId is already active on this adapter.'
        ),
      };
    }

    this.#activeSessions.add(sessionId);
    this.#seenObservations.set(sessionId, new Set());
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
   * Generates a fresh canonical lowercase UUIDv4 observationId strictly via
   * Web Crypto CSPRNG. Returns `null` if CSPRNG is unavailable.
   */
  generateObservationId(): string | null {
    const id = generateOpaqueUuidV4();
    return id ? id.toLowerCase() : null;
  }

  invalidateSession(sessionId: string): boolean {
    const check = validateCanonicalUuidV4(sessionId, 'sessionId');
    if (!check.ok) return false;

    const controllers = this.#inFlightControllers.get(check.value);
    if (controllers) {
      for (const c of controllers) c.abort();
      controllers.clear();
      this.#inFlightControllers.delete(check.value);
    }

    this.#registry.invalidateSession(check.value);
    this.#seenObservations.delete(check.value);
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
    const sessionCheck = validateCanonicalUuidV4(result.sessionId, 'sessionId');
    const obsCheck = validateCanonicalUuidV4(result.observationId, 'observationId');
    if (!sessionCheck.ok || !obsCheck.ok) return false;
    if (sessionCheck.value !== result.sessionId || obsCheck.value !== result.observationId) {
      return false;
    }
    if (!this.#activeSessions.has(sessionCheck.value)) return false;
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

    // 1. Strict own-key allowlist on top-level capture envelope (no extra keys, symbols, or getters)
    const strictEnv = readStrictPlainObjectData(envelope, ENVELOPE_ALLOWED_KEYS, 'capture envelope');
    if (!strictEnv.ok) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: null,
        observationId: null,
        reasonCode: 'INVALID_CAPTURE_ENVELOPE',
        summary: 'Observation rejected: capture envelope failed strict schema validation.',
      });
      return makeRejectedObservation({
        sessionId: '',
        observationId: '',
        capturedAt: '',
        startMs,
        error: makeError('INVALID_CAPTURE_ENVELOPE', 'capture', strictEnv.message),
      });
    }

    const envData = strictEnv.data;

    // 2. Strict canonical lowercase UUIDv4 validation for sessionId and observationId
    const sessionCheck = validateCanonicalUuidV4(envData.sessionId, 'sessionId');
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

    const obsCheck = validateCanonicalUuidV4(envData.observationId, 'observationId');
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

    // 3. Validate capture timestamp, policyVersion, and nested metadata objects without invoking getters
    const capturedAtCheck = validateSafeCapturedAt(envData.capturedAt);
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
    const safeCapturedAt = capturedAtCheck.value;

    const policyVerCheck = validateSafeIdentifier(envData.policyVersion, 'policyVersion');
    if (!policyVerCheck.ok) {
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError('INVALID_OBSERVATION_METADATA', 'capture', policyVerCheck.message),
      });
    }

    if (
      hasUnsafeDescriptorOrSymbol(envData.policy) ||
      hasUnsafeDescriptorOrSymbol(envData.accessibilityOptions)
    ) {
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'INVALID_CAPTURE_ENVELOPE',
          'capture',
          'Observation rejected: policy or accessibilityOptions contain unsafe accessors or symbol keys.'
        ),
      });
    }

    const signal = envData.signal instanceof AbortSignal ? envData.signal : undefined;
    if (envData.signal !== undefined && !signal) {
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'INVALID_CAPTURE_ENVELOPE',
          'capture',
          'Observation rejected: signal must be an AbortSignal instance when provided.'
        ),
      });
    }

    if (
      envData.timeoutMs !== undefined &&
      (typeof envData.timeoutMs !== 'number' || !Number.isFinite(envData.timeoutMs) || envData.timeoutMs <= 0)
    ) {
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'INVALID_CAPTURE_ENVELOPE',
          'capture',
          'Observation rejected: timeoutMs must be a positive finite number when provided.'
        ),
      });
    }

    // 4. Require an active session owned by this adapter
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
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'SESSION_NOT_ACTIVE',
          'session',
          'Observation rejected: CUA session is not active or has been invalidated.'
        ),
      });
    }

    // 5. Strict atomic channel presence, allowlists, canonical IDs, and timestamp equality
    if (envData.screenshot === null || envData.screenshot === undefined) {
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
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'MISSING_VISUAL_INPUT',
          'capture',
          'Atomic CUA observation rejected: screenshot channel is missing.'
        ),
      });
    }

    if (envData.accessibility === null || envData.accessibility === undefined) {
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
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'MISSING_ACCESSIBILITY_INPUT',
          'capture',
          'Atomic CUA observation rejected: accessibility tree channel is missing.'
        ),
      });
    }

    const expectedChannelIdentity = {
      sessionId: safeSessionId,
      observationId: safeObservationId,
      capturedAt: safeCapturedAt,
    };

    const visChannel = validateChannelEnvelope(
      envData.screenshot,
      'screenshot channel',
      expectedChannelIdentity,
      false
    );
    if (!visChannel.ok) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: visChannel.code,
        summary: 'Observation rejected: screenshot channel failed atomic validation.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(visChannel.code, 'capture', visChannel.message),
      });
    }

    const a11yChannel = validateChannelEnvelope(
      envData.accessibility,
      'accessibility channel',
      expectedChannelIdentity,
      false
    );
    if (!a11yChannel.ok) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: a11yChannel.code,
        summary: 'Observation rejected: accessibility channel failed atomic validation.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(a11yChannel.code, 'capture', a11yChannel.message),
      });
    }

    if (signal?.aborted) {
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
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'PROCESSING_CANCELLED',
          'capture',
          'Observation cancelled before Privacy Gateway execution.'
        ),
      });
    }

    // 6. Synchronous bounded duplicate observationId protection (CUA-AUD-03)
    // Recorded synchronously before the first `await` so concurrent duplicates cannot both enter.
    let seenSet = this.#seenObservations.get(safeSessionId);
    if (!seenSet) {
      seenSet = new Set();
      this.#seenObservations.set(safeSessionId, seenSet);
    }
    if (seenSet.has(safeObservationId)) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'DUPLICATE_OBSERVATION_ID',
        summary: 'Observation rejected: duplicate observationId replayed in active session.',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'DUPLICATE_OBSERVATION_ID',
          'capture',
          'Observation rejected: observationId has already been submitted in this session.'
        ),
      });
    }
    if (seenSet.size >= this.#maxObservationsPerSession) {
      this.#emitAudit({
        event: 'OBSERVATION_REJECTED',
        sessionId: safeSessionId,
        observationId: safeObservationId,
        reasonCode: 'OBSERVATION_LIMIT_REACHED',
        summary: 'Observation rejected: session observation tracking capacity reached (fail-closed).',
      });
      return makeRejectedObservation({
        sessionId: safeSessionId,
        observationId: safeObservationId,
        capturedAt: safeCapturedAt,
        startMs,
        error: makeError(
          'OBSERVATION_LIMIT_REACHED',
          'session',
          'Observation rejected: maximum tracked observations for this session reached; start a new session.'
        ),
      });
    }
    seenSet.add(safeObservationId);

    // 7. Link caller signal to an adapter-scoped controller so invalidateSession()/dispose() aborts cleanly
    const runController = new AbortController();
    const onExternalAbort = () => runController.abort();
    signal?.addEventListener('abort', onExternalAbort, { once: true });
    this.#trackController(safeSessionId, runController);

    try {
      const result = await processUnifiedObservation(
        {
          sessionId: safeSessionId,
          observationId: safeObservationId,
          capturedAt: safeCapturedAt,
          policyVersion: policyVerCheck.value,
          policy: envData.policy as PrivacyPolicyConfig,
          screenshot: visChannel.payload as SourceImagePayload,
          accessibilityTree: a11yChannel.payload,
          accessibilityOptions:
            (envData.accessibilityOptions as CuaCaptureEnvelope['accessibilityOptions']) ?? {
              strictUnknownFields: true,
            },
          timeoutMs: envData.timeoutMs as number | undefined,
          signal: runController.signal,
        },
        {
          sessionRegistry: this.#registry,
          visualAdapter: this.#visualAdapter,
          accessibilityAdapter: this.#accessibilityAdapter,
          onProgress: this.#onProgress,
        }
      );

      // 8. Enforce exact private-registry capability authorization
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

        // CUA-AUD-07: Withhold result completely (`null`) so no stale sanitizedImage leaks out.
        return makeRejectedObservation({
          sessionId: safeSessionId,
          observationId: safeObservationId,
          capturedAt: safeCapturedAt,
          startMs,
          captureStatus: 'CAPTURED',
          gatewayStatus: result.verificationStatus,
          sanitizationStatus: 'WITHHELD',
          error: makeError(failureCode, 'gateway', failureMessage),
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
        capturedAt: safeCapturedAt,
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
      signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  dispatchVerifiedResult(
    result: UnifiedObservationResult | null,
    sink: CuaModelDispatchSink,
    options?: { signal?: AbortSignal }
  ): CuaDispatchOutcome {
    const canonicalSessionId = result
      ? validateCanonicalUuidV4(result.sessionId, 'sessionId')
      : ({ ok: false, message: '' } as const);
    const isSessionActive =
      canonicalSessionId.ok &&
      canonicalSessionId.value === result?.sessionId &&
      this.#activeSessions.has(canonicalSessionId.value);

    const outcome = commitAuthorizedObservationToSink({
      result,
      registry: this.#registry,
      sink,
      isDisposed: this.#disposed,
      isSessionActive,
      signal: options?.signal,
    });

    this.#emitAudit({
      event: outcome.dispatched ? 'DISPATCH_AUTHORIZED' : 'DISPATCH_BLOCKED',
      sessionId: outcome.sessionId || null,
      observationId: outcome.observationId || null,
      reasonCode: outcome.error?.code ?? null,
      summary: outcome.dispatched
        ? 'Verified sanitized observation committed synchronously to synthetic in-memory sink.'
        : outcome.error?.message ?? 'Model dispatch blocked.',
    });
    return outcome;
  }

  async processAndDispatch(
    envelope: CuaCaptureEnvelope,
    sink: CuaModelDispatchSink
  ): Promise<CuaProcessAndDispatchOutcome> {
    const signal =
      envelope && typeof envelope === 'object'
        ? (() => {
            const desc = Object.getOwnPropertyDescriptor(envelope, 'signal');
            return desc && !desc.get && desc.value instanceof AbortSignal ? desc.value : undefined;
          })()
        : undefined;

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

    const dispatch = this.dispatchVerifiedResult(observation.result, sink, { signal });
    // CUA-AUD-07: If final synchronous dispatch failed, withhold result from outer outcome too.
    if (!dispatch.dispatched) {
      const withheldObservation = Object.freeze({
        ...observation,
        sanitizationStatus: 'WITHHELD' as const,
        dispatchAuthorization: 'BLOCKED' as const,
        result: null,
        error: dispatch.error ?? observation.error,
      });
      return Object.freeze({ observation: withheldObservation, dispatch });
    }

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
    this.#seenObservations.clear();

    this.#emitAudit({
      event: 'ADAPTER_DISPOSED',
      sessionId: null,
      observationId: null,
      reasonCode: 'ADAPTER_DISPOSED',
      summary: 'Synthetic CUA adapter disposed and all active sessions invalidated.',
    });
  }
}

/**
 * Internal test factory seam — NOT exported from `src/engine/cua/index.ts` or
 * `src/engine/index.ts`. Only imported by `src/engine/cua/testing.ts` (CUA-AUD-06).
 */
export function __createAdapterWithInternalTestOverrides(
  options: CuaAdapterOptions,
  overrides: InternalAdapterOverrides
): SyntheticCuaAdapter {
  const internalOptions = {
    ...options,
    [INTERNAL_TEST_OVERRIDE_KEY]: overrides,
  } as CuaAdapterOptions;
  return new SyntheticCuaAdapter(internalOptions);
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
  capturedAt?: string;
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
    capturedAt = nowIso(),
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
    capturedAt,
    policyVersion,
    policy,
    screenshot:
      scenarioId === 'missing_screenshot'
        ? null
        : {
            sessionId,
            observationId: resolvedObsId,
            capturedAt,
            payload: screenshot,
          },
    accessibility:
      scenarioId === 'missing_accessibility'
        ? null
        : {
            sessionId: a11ySessionId,
            observationId: resolvedObsId,
            capturedAt,
            payload:
              scenarioId === 'review_required'
                ? strictSample
                : scenarioId === 'accessibility_sensitive'
                  ? billingSample
                  : cleanTree,
          },
    accessibilityOptions: { strictUnknownFields: true },
    timeoutMs: undefined,
    signal,
  };
}
