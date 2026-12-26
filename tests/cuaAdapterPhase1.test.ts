import assert from 'node:assert/strict';
import test from 'node:test';
import { deflateSync } from 'node:zlib';
import {
  buildSyntheticScenarioEnvelope,
  DEFAULT_PRIVACY_POLICY,
  generateOpaqueUuidV4,
  InMemoryModelDispatchSink,
  isOpaqueUuidV4,
  sanitizeRawAccessibilityTree,
  SYNTHETIC_CUA_SCENARIOS,
  SyntheticCuaAdapter,
  type AccessibilityEngineAdapter,
  type CuaAuditEntry,
  type OcrExtractionResult,
  type SourceImagePayload,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import { createSyntheticCuaAdapterForTesting } from '../src/engine/cua/testing.ts';
import { verifyGatewayMetadataIsPrivacySafe } from '../src/engine/gateway/consistencyChecker.ts';

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type: string, data: Buffer): Buffer {
  const t = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}

function makeValidPng(w = 8, h = 8): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const raw = Buffer.alloc((1 + w * 4) * h);
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const PNG = makeValidPng(8, 8);
const DATA_URL = `data:image/png;base64,${PNG.toString('base64')}`;
const BLOB = new Blob([new Uint8Array(PNG)], { type: 'image/png' });

function makeScreenshot(): SourceImagePayload {
  return {
    fileName: 'synthetic-cua.png',
    mimeType: 'image/png',
    fileSizeBytes: PNG.length,
    width: 8,
    height: 8,
    isSyntheticExample: true,
    sourceCanvas: {} as HTMLCanvasElement,
    previewDataUrl: DATA_URL,
  };
}

function makeMockOcr(text = 'Public Safe Text'): OcrExtractionResult {
  const words = text
    .split(/\s+/)
    .filter(Boolean)
    .map((w, i) => ({
      text: w,
      confidence: 96,
      bbox: { x0: 10 + i * 40, y0: 10, x1: 42 + i * 40, y1: 26 },
      symbols: [],
    }));
  return {
    lines: [{ text, confidence: 96, bbox: { x0: 10, y0: 10, x1: 240, y1: 26 }, words }],
    totalWords: words.length,
    meanConfidence: 96,
    ocrDurationMs: 2,
  };
}

function makeVisualAdapter(options?: {
  status?: 'VERIFIED' | 'REVIEW_REQUIRED' | 'FAILED';
  delayMs?: number;
  residualText?: string;
}): VisualEngineAdapter {
  const status = options?.status ?? 'VERIFIED';
  const delayMs = options?.delayMs ?? 0;
  return {
    async process(_s, snap, ctx) {
      if (delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: {
          status:
            status === 'FAILED'
              ? 'failed'
              : status === 'REVIEW_REQUIRED'
                ? 'review_required'
                : 'completed',
          verificationStatus: status,
          verified: status === 'VERIFIED',
          verificationNote: `${status}: synthetic visual check.`,
          imageWidth: 8,
          imageHeight: 8,
          durationMs: 3,
          ocrDurationMs: 2,
          ocrMeanConfidence: 96,
          totalWordsScanned: 3,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          redactedCount: 0,
          categoriesDetected: [],
          sanitizedDataUrl: status === 'VERIFIED' ? DATA_URL : null,
          sanitizedBlob: status === 'VERIFIED' ? BLOB : null,
        },
        originalOcrStats: {
          totalWords: 3,
          meanConfidence: 96,
          wordBoxes: [{ x0: 10, y0: 10, x1: 40, y1: 26 }],
        },
      };
    },
    async runResidualOcr() {
      return makeMockOcr(options?.residualText ?? 'Public Safe Text');
    },
    async runOcrHealthCheck() {
      return { healthy: true, detectedWords: 3 };
    },
  };
}

function makeA11yAdapter(): AccessibilityEngineAdapter {
  return {
    process(rawTree, snap, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: sanitizeRawAccessibilityTree(rawTree, snap.policy, ctx.options),
      };
    },
  };
}

test('CUA-1: valid UUIDv4 boundary acceptance and verified sanitized-only dispatch', async () => {
  const audits: CuaAuditEntry[] = [];
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
    onAudit: (e) => audits.push(e),
  });
  const sink = new InMemoryModelDispatchSink();

  const started = adapter.startSession();
  assert.equal(started.ok, true);
  if (!started.ok) return;
  assert.equal(isOpaqueUuidV4(started.sessionId), true);
  assert.equal(adapter.getConnectionState(), 'connected_synthetic');

  const obsId = adapter.generateObservationId();
  assert.ok(obsId && isOpaqueUuidV4(obsId));

  const env = buildSyntheticScenarioEnvelope({
    scenarioId: 'accessibility_sensitive',
    sessionId: started.sessionId,
    observationId: obsId,
    screenshot: makeScreenshot(),
  });

  const out = await adapter.processAndDispatch(env, sink);
  assert.equal(out.observation.captureStatus, 'CAPTURED');
  assert.equal(out.observation.gatewayStatus, 'VERIFIED');
  assert.equal(out.observation.sanitizationStatus, 'VERIFIED');
  assert.equal(out.observation.dispatchAuthorization, 'AUTHORIZED');
  assert.equal(out.dispatch.dispatched, true);
  assert.equal(sink.getDispatchedRecords().length, 1);

  // Canary leak check: original synthetic sensitive values MUST NOT appear in dispatched output or audit log
  const serializedDispatch = JSON.stringify(sink.getLatestObservation());
  const serializedAudit = JSON.stringify(audits);
  const canaries = [
    'alex.mercer@synthetic-example.test',
    'sk_test_SyntheticKey9876543210ABCDE',
    '849201746352',
    'x9!kP2',
    '+1 (415) 555-0194',
  ];
  for (const canary of canaries) {
    assert.equal(serializedDispatch.includes(canary), false, `Canary leaked to sink: ${canary}`);
    assert.equal(serializedAudit.includes(canary), false, `Canary leaked to audit log: ${canary}`);
  }
  assert.equal('sourceCanvas' in (sink.getLatestObservation() as object), false);
  assert.equal('previewDataUrl' in (sink.getLatestObservation() as object), false);
  assert.equal(Object.isFrozen(sink.getLatestObservation()), true);

  adapter.dispose();
});

test('CUA-2: invalid UUIDv4 identifiers (nil, v1, obs_synth_local_*, malformed) fail closed', async () => {
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();

  for (const badSessionId of [
    'obs_synth_local_1',
    '00000000-0000-0000-0000-000000000000',
    '550e8400-e29b-11d4-a716-446655440000', // v1
    'not-a-uuid',
    '',
  ]) {
    const start = adapter.startSession(badSessionId);
    assert.equal(start.ok, false);
  }

  const started = adapter.startSession();
  assert.equal(started.ok, true);
  if (!started.ok) return;

  for (const badObsId of [
    'obs_synth_local_1',
    '00000000-0000-0000-0000-000000000000',
    '550e8400-e29b-11d4-a716-446655440000',
    'bad_obs_id',
  ]) {
    const env = buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: started.sessionId,
      observationId: badObsId,
      screenshot: makeScreenshot(),
    });
    const out = await adapter.processAndDispatch(env, sink);
    assert.equal(out.observation.dispatchAuthorization, 'BLOCKED');
    assert.equal(out.observation.error?.code, 'INVALID_OBSERVATION_METADATA');
    assert.equal(out.dispatch.dispatched, false);
  }
  assert.equal(sink.getDispatchedRecords().length, 0);
  adapter.dispose();
});

test('CUA-3: generateOpaqueUuidV4() fails safely on missing, throwing, or malformed randomUUID()', () => {
  const origCrypto = globalThis.crypto;
  try {
    Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
    assert.equal(generateOpaqueUuidV4(), null);
    const adapter = new SyntheticCuaAdapter();
    assert.equal(adapter.startSession().ok, false);
    assert.equal(adapter.generateObservationId(), null);

    Object.defineProperty(globalThis, 'crypto', {
      value: { randomUUID: () => 'not-a-valid-uuid' },
      configurable: true,
    });
    assert.equal(generateOpaqueUuidV4(), null);

    Object.defineProperty(globalThis, 'crypto', {
      value: {
        randomUUID: () => {
          throw new Error('CSPRNG failure');
        },
      },
      configurable: true,
    });
    assert.equal(generateOpaqueUuidV4(), null);
  } finally {
    Object.defineProperty(globalThis, 'crypto', { value: origCrypto, configurable: true });
  }
});

test('CUA-4: atomic channel checks reject missing screenshot, missing tree, and cross-session mismatch', async () => {
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();
  const started = adapter.startSession();
  assert.equal(started.ok, true);
  if (!started.ok) return;

  for (const [scenarioId, expectedCode] of [
    ['missing_screenshot', 'MISSING_VISUAL_INPUT'],
    ['missing_accessibility', 'MISSING_ACCESSIBILITY_INPUT'],
    ['cross_session_mismatch', 'CROSS_SESSION_MISMATCH'],
  ] as const) {
    const obsId = adapter.generateObservationId()!;
    const env = buildSyntheticScenarioEnvelope({
      scenarioId,
      sessionId: started.sessionId,
      observationId: obsId,
      screenshot: makeScreenshot(),
    });
    const out = await adapter.processAndDispatch(env, sink);
    assert.equal(out.observation.dispatchAuthorization, 'BLOCKED');
    assert.equal(out.observation.error?.code, expectedCode);
    assert.equal(out.dispatch.dispatched, false);
  }
  assert.equal(sink.getDispatchedRecords().length, 0);
  adapter.dispose();
});

test('CUA-5: cross-registry replay and forged/cloned results are rejected by private registry', async () => {
  const adapterA = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const adapterB = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();

  const startA = adapterA.startSession();
  assert.equal(startA.ok, true);
  if (!startA.ok) return;
  const startB = adapterB.startSession(startA.sessionId); // Same UUIDv4 session ID, different adapter private registry!
  assert.equal(startB.ok, true);
  if (!startB.ok) return;

  const env = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: startA.sessionId,
    observationId: adapterA.generateObservationId()!,
    screenshot: makeScreenshot(),
  });
  const obsA = await adapterA.processObservation(env);
  assert.equal(obsA.dispatchAuthorization, 'AUTHORIZED');
  assert.ok(obsA.result);

  // Replay Adapter A's verified result through Adapter B -> BLOCKED
  const replayOut = await adapterB.dispatchVerifiedResult(obsA.result, sink);
  assert.equal(replayOut.dispatched, false);
  assert.equal(replayOut.authorizationStatus, 'BLOCKED');
  assert.equal(replayOut.error?.code, 'DISPATCH_REJECTED');

  // Forged shallow clone -> BLOCKED
  const forged = { ...obsA.result };
  const forgedOut = await adapterA.dispatchVerifiedResult(forged, sink);
  assert.equal(forgedOut.dispatched, false);
  assert.equal(forgedOut.error?.code, 'INVALID_DISPATCH_CAPABILITY');

  // Sink directly rejects unverified objects
  assert.throws(() => sink.dispatch(forged as never));

  assert.equal(sink.getDispatchedRecords().length, 0);
  adapterA.dispose();
  adapterB.dispose();
});

test('CUA-6: REVIEW_REQUIRED, OCR failure, residual canary leak, and raw-output non-dispatch', async () => {
  const sink = new InMemoryModelDispatchSink();

  // REVIEW_REQUIRED
  const revAdapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const revSess = revAdapter.startSession();
  assert.equal(revSess.ok, true);
  if (!revSess.ok) return;
  const revOut = await revAdapter.processAndDispatch(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'review_required',
      sessionId: revSess.sessionId,
      observationId: revAdapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    }),
    sink
  );
  assert.equal(revOut.observation.gatewayStatus, 'REVIEW_REQUIRED');
  assert.equal(revOut.dispatch.dispatched, false);
  revAdapter.dispose();

  // OCR Failure
  const failAdapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter({ status: 'FAILED' }),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const failSess = failAdapter.startSession();
  assert.equal(failSess.ok, true);
  if (!failSess.ok) return;
  const failOut = await failAdapter.processAndDispatch(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: failSess.sessionId,
      observationId: failAdapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    }),
    sink
  );
  assert.equal(failOut.observation.gatewayStatus, 'FAILED');
  assert.equal(failOut.dispatch.dispatched, false);
  failAdapter.dispose();

  // Residual OCR canary leak (email surviving on sanitized canvas)
  const leakCanary = 'leak.canary@synthetic-example.test';
  const leakAdapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter({ residualText: leakCanary }),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const leakSess = leakAdapter.startSession();
  assert.equal(leakSess.ok, true);
  if (!leakSess.ok) return;
  const leakOut = await leakAdapter.processAndDispatch(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: leakSess.sessionId,
      observationId: leakAdapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    }),
    sink
  );
  assert.equal(leakOut.dispatch.dispatched, false);
  assert.equal(JSON.stringify(leakOut).includes(leakCanary), false);
  leakAdapter.dispose();

  assert.equal(sink.getDispatchedRecords().length, 0);
});

test('CUA-7: stale observation, cancellation, policy invalidation, and adapter disposal', async () => {
  const sink = new InMemoryModelDispatchSink();
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter({ delayMs: 40 }),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sess = adapter.startSession();
  assert.equal(sess.ok, true);
  if (!sess.ok) return;

  // Stale superseded observation
  const env1 = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: sess.sessionId,
    observationId: adapter.generateObservationId()!,
    screenshot: makeScreenshot(),
  });
  const env2 = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: sess.sessionId,
    observationId: adapter.generateObservationId()!,
    screenshot: makeScreenshot(),
  });
  const p1 = adapter.processAndDispatch(env1, sink);
  await new Promise((r) => setTimeout(r, 10));
  const p2 = adapter.processAndDispatch(env2, sink);
  const [out1, out2] = await Promise.all([p1, p2]);
  assert.equal(out1.dispatch.dispatched, false);
  assert.equal(out2.dispatch.dispatched, true);

  // priorVerified IS authorized immediately after out2 succeeds
  const priorVerified = out2.observation.result!;
  assert.equal(adapter.authorizeResult(priorVerified), true);

  // Cancellation during processing (newer generation on same session)
  const ac = new AbortController();
  const cancelEnv = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: sess.sessionId,
    observationId: adapter.generateObservationId()!,
    screenshot: makeScreenshot(),
    signal: ac.signal,
  });
  const cancelPromise = adapter.processAndDispatch(cancelEnv, sink);
  setTimeout(() => ac.abort(), 10);
  const cancelOut = await cancelPromise;
  assert.equal(cancelOut.dispatch.dispatched, false);
  assert.equal(cancelOut.observation.error?.code, 'PROCESSING_CANCELLED');

  // Cancelled newer generation invalidates the prior result (fail-closed)
  assert.equal(adapter.authorizeResult(priorVerified), false);

  // Policy change / explicit session invalidation revokes a fresh verified result
  const freshObs = await adapter.processObservation(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: sess.sessionId,
      observationId: adapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    })
  );
  assert.equal(freshObs.dispatchAuthorization, 'AUTHORIZED');
  const freshVerified = freshObs.result!;
  assert.equal(adapter.authorizeResult(freshVerified), true);
  assert.equal(adapter.invalidateSession(sess.sessionId), true);
  assert.equal(adapter.authorizeResult(freshVerified), false);
  const afterInvDispatch = await adapter.dispatchVerifiedResult(freshVerified, sink);
  assert.equal(afterInvDispatch.dispatched, false);

  // Adapter disposal invalidates active sessions and blocks further calls
  const sess2 = adapter.startSession();
  assert.equal(sess2.ok, true);
  if (!sess2.ok) return;
  const okObs = await adapter.processObservation(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: sess2.sessionId,
      observationId: adapter.generateObservationId()!,
      screenshot: makeScreenshot(),
      policy: DEFAULT_PRIVACY_POLICY,
    })
  );
  assert.equal(okObs.dispatchAuthorization, 'AUTHORIZED');
  adapter.dispose();
  assert.equal(adapter.getConnectionState(), 'disposed');
  assert.equal(adapter.authorizeResult(okObs.result), false);
  assert.equal(adapter.startSession().ok, false);
  assert.equal(sink.getDispatchedRecords().length, 1); // Only out2 succeeded
});

test('CUA-8: concurrent sessions isolate cancellation and invalidation independently', async () => {
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter({ delayMs: 35 }),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();

  const s1 = adapter.startSession();
  const s2 = adapter.startSession();
  assert.equal(s1.ok && s2.ok, true);
  if (!s1.ok || !s2.ok) return;

  const ac1 = new AbortController();
  const env1 = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: s1.sessionId,
    observationId: adapter.generateObservationId()!,
    screenshot: makeScreenshot(),
    signal: ac1.signal,
  });
  const env2 = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: s2.sessionId,
    observationId: adapter.generateObservationId()!,
    screenshot: makeScreenshot(),
  });

  const p1 = adapter.processAndDispatch(env1, sink);
  const p2 = adapter.processAndDispatch(env2, sink);
  setTimeout(() => ac1.abort(), 10);

  const [o1, o2] = await Promise.all([p1, p2]);
  assert.equal(o1.dispatch.dispatched, false);
  assert.equal(o2.dispatch.dispatched, true);
  assert.equal(o2.dispatch.sessionId, s2.sessionId);

  // Invalidating session 1 does NOT invalidate session 2
  assert.equal(adapter.invalidateSession(s1.sessionId), true);
  assert.equal(adapter.authorizeResult(o2.observation.result), true);
  assert.equal(SYNTHETIC_CUA_SCENARIOS.length, 13);

  adapter.dispose();
});

test('CUA-9: high-entropy UUIDv4 IDs do not false-positive in metadata audit while secrets still fail closed', async () => {
  const highEntropyUuidSession = '24c2db7d-457f-4b4c-aec2-99b3849f0b2b';
  const highEntropyUuidObs = '135c5fc1-d106-479c-969e-ce5167773979';

  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();
  const started = adapter.startSession(highEntropyUuidSession);
  assert.equal(started.ok, true);
  if (!started.ok) return;

  const env = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: highEntropyUuidSession,
    observationId: highEntropyUuidObs,
    screenshot: makeScreenshot(),
  });
  const out = await adapter.processAndDispatch(env, sink);
  assert.equal(out.observation.gatewayStatus, 'VERIFIED');
  assert.equal(out.dispatch.dispatched, true);

  const emptyMeta = out.observation.result!.combinedDetectionMetadata;
  // Non-UUIDv4 high-entropy token or secret note MUST still be rejected
  const badSessionCheck = verifyGatewayMetadataIsPrivacySafe({
    sessionId: 'sk_test_SyntheticKey9876543210ABCDE',
    observationId: highEntropyUuidObs,
    capturedAt: new Date().toISOString(),
    policyVersion: 'policy-v0.3-cua-synth',
    combinedDetectionMetadata: emptyMeta,
    safeErrorMetadata: null,
  });
  assert.equal(badSessionCheck.ok, false);

  const badNoteCheck = verifyGatewayMetadataIsPrivacySafe({
    sessionId: highEntropyUuidSession,
    observationId: highEntropyUuidObs,
    capturedAt: new Date().toISOString(),
    policyVersion: 'policy-v0.3-cua-synth',
    combinedDetectionMetadata: emptyMeta,
    visualNote: 'leaked alex.mercer@synthetic-example.test in note',
    safeErrorMetadata: null,
  });
  assert.equal(badNoteCheck.ok, false);

  adapter.dispose();
});

