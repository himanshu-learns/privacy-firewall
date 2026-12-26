import assert from 'node:assert/strict';
import test from 'node:test';
import { deflateSync } from 'node:zlib';
import * as cuaBarrel from '../src/engine/cua/index.ts';
import * as engineBarrel from '../src/engine/index.ts';
import {
  buildSyntheticScenarioEnvelope,
  DEFAULT_PRIVACY_POLICY,
  InMemoryModelDispatchSink,
  sanitizeRawAccessibilityTree,
  SyntheticCuaAdapter,
  type AccessibilityEngineAdapter,
  type OcrExtractionResult,
  type SourceImagePayload,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import { createSyntheticCuaAdapterForTesting } from '../src/engine/cua/testing.ts';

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
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(Buffer.alloc((1 + w * 4) * h))),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const PNG = makeValidPng(8, 8);
const DATA_URL = `data:image/png;base64,${PNG.toString('base64')}`;
const BLOB = new Blob([new Uint8Array(PNG)], { type: 'image/png' });

function makeScreenshot(): SourceImagePayload {
  return {
    fileName: 'synthetic-p11.png',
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

function makeVisualAdapter(delayMs = 0, onCall?: () => void): VisualEngineAdapter {
  return {
    async process(_s, snap, ctx) {
      onCall?.();
      if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: {
          status: 'completed',
          verificationStatus: 'VERIFIED',
          verified: true,
          verificationNote: 'VERIFIED: synthetic visual check.',
          imageWidth: 8,
          imageHeight: 8,
          durationMs: 2,
          ocrDurationMs: 1,
          ocrMeanConfidence: 96,
          totalWordsScanned: 3,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          redactedCount: 0,
          categoriesDetected: [],
          sanitizedDataUrl: DATA_URL,
          sanitizedBlob: BLOB,
        },
        originalOcrStats: {
          totalWords: 3,
          meanConfidence: 96,
          wordBoxes: [{ x0: 10, y0: 10, x1: 40, y1: 26 }],
        },
      };
    },
    async runResidualOcr() {
      return makeMockOcr();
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

test('P11-01 (CUA-AUD-01): unforgeable single-use dispatch capability blocks all forged, cloned, JSON-rebuilt, and replayed payloads', async () => {
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();
  const sess = adapter.startSession();
  assert.equal(sess.ok, true);
  if (!sess.ok) return;

  const obs = await adapter.processObservation(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: sess.sessionId,
      observationId: adapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    })
  );
  assert.equal(obs.dispatchAuthorization, 'AUTHORIZED');
  const verifiedResult = obs.result!;

  // 1. Forged frozen payload
  const forgedFrozen = Object.freeze({
    schemaVersion: 'v0.3-cua-sanitized-observation' as const,
    sourceMode: 'synthetic_only' as const,
    sessionId: sess.sessionId,
    observationId: adapter.generateObservationId()!,
    capturedAt: new Date().toISOString(),
    policyVersion: 'fake',
    policyFingerprint: 'fake',
    generationId: 1,
    verificationStatus: 'VERIFIED' as const,
    sanitizedImage: verifiedResult.sanitizedImage!,
    sanitizedAccessibilityTree: Object.freeze({
      id: 'forged',
      role: 'text',
      name: 'alice.canary@synthetic-example.test',
      value: 'sk_test_SyntheticCanary987654321',
      bounds: { x: 0, y: 0, width: 1, height: 1 },
      children: [{ id: 'mutable', role: 'text', name: 'mutable' }],
    }),
    combinedDetectionMetadata: { mutable: true },
    visualVerification: null,
    accessibilityVerification: null,
    residualOcrVerification: {
      checked: false,
      passed: false,
      status: 'NOT_RUN',
      wordsDetectedAfterRedaction: 0,
      residualDetectionCount: 0,
      residualCategories: [],
      note: 'forged',
    },
  });
  assert.throws(() => sink.dispatch(forgedFrozen as never), /DISPATCH_REJECTED/);

  // 2. Mutable nested array payload
  const mutableNested = Object.freeze({
    ...forgedFrozen,
    sanitizedAccessibilityTree: Object.freeze({
      id: 'm',
      role: 'window',
      name: 'm',
      children: [], // mutable array
    }),
  });
  assert.throws(() => sink.dispatch(mutableNested as never), /DISPATCH_REJECTED/);

  // 3. Genuine authorized payload succeeds synchronously
  const d = adapter.dispatchVerifiedResult(verifiedResult, sink);
  assert.equal(d.dispatched, true);
  assert.equal(d.authorizationStatus, 'AUTHORIZED');
  assert.equal(sink.getDispatchedRecords().length, 1);

  const genuinePayload = sink.getLatestObservation()!;

  // 4. Cloned / spread payload cannot inherit dispatch capability
  const cloned = Object.freeze({ ...genuinePayload });
  assert.throws(() => sink.dispatch(cloned), /DISPATCH_REJECTED/);

  // 5. JSON round-tripped payload cannot inherit dispatch capability
  const jsonRebuilt = Object.freeze(JSON.parse(JSON.stringify(genuinePayload)));
  assert.throws(() => sink.dispatch(jsonRebuilt), /DISPATCH_REJECTED/);

  // 6. Single-use capability: replaying the EXACT genuine dispatched object throws
  assert.throws(() => sink.dispatch(genuinePayload), /DISPATCH_REJECTED/);

  assert.equal(sink.getDispatchedRecords().length, 1);
  adapter.dispose();
});

test('P11-02 (CUA-AUD-02): no public arbitrary authorization callback; custom and monkey-patched async sinks blocked', async () => {
  // Public barrels MUST NOT expose minting helpers, commit hooks, or test adapter factory
  assert.equal('authorizeAndDispatchToModel' in cuaBarrel, false);
  assert.equal('commitAuthorizedObservationToSink' in cuaBarrel, false);
  assert.equal('createSyntheticCuaAdapterForTesting' in cuaBarrel, false);
  assert.equal('authorizeAndDispatchToModel' in engineBarrel, false);
  assert.equal('commitAuthorizedObservationToSink' in engineBarrel, false);
  assert.equal('createSyntheticCuaAdapterForTesting' in engineBarrel, false);

  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sess = adapter.startSession();
  assert.equal(sess.ok, true);
  if (!sess.ok) return;

  const env = buildSyntheticScenarioEnvelope({
    scenarioId: 'valid_clean',
    sessionId: sess.sessionId,
    observationId: adapter.generateObservationId()!,
    screenshot: makeScreenshot(),
  });

  // Custom external/async sink MUST be rejected
  const customAsyncSink = {
    async dispatch() {
      await new Promise((r) => setTimeout(r, 10));
    },
  };
  const customOut = await adapter.processAndDispatch(env, customAsyncSink as never);
  assert.equal(customOut.dispatch.dispatched, false);
  assert.equal(customOut.dispatch.authorizationStatus, 'BLOCKED');
  assert.equal(customOut.dispatch.error?.code, 'DISPATCH_REJECTED');
  // CUA-AUD-07: Outer observation.result is also withheld when dispatch fails
  assert.equal(customOut.observation.result, null);
  assert.equal(customOut.observation.sanitizationStatus, 'WITHHELD');

  // Monkey-patched async/reentrant sink.dispatch on real InMemoryModelDispatchSink CANNOT intercept commit
  const realSink = new InMemoryModelDispatchSink();
  let hijackCalled = false;
  (realSink as unknown as { dispatch: () => Promise<void> }).dispatch = async () => {
    hijackCalled = true;
    adapter.invalidateSession(sess.sessionId);
  };
  const validOut = await adapter.processAndDispatch(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: sess.sessionId,
      observationId: adapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    }),
    realSink
  );
  assert.equal(hijackCalled, false);
  assert.equal(validOut.dispatch.dispatched, true);
  assert.equal(realSink.getDispatchedRecords().length, 1);

  adapter.dispose();
});

test('P11-03 (CUA-AUD-03): strict envelope allowlists, zero getter invocation, timestamp match, and bounded duplicate observation rejection', async () => {
  let gatewayCalls = 0;
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(20, () => {
      gatewayCalls++;
    }),
    accessibilityAdapter: makeA11yAdapter(),
    maxObservationsPerSession: 2,
  });
  const sink = new InMemoryModelDispatchSink();
  const sess = adapter.startSession();
  assert.equal(sess.ok, true);
  if (!sess.ok) return;

  const makeBase = () =>
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: sess.sessionId,
      observationId: adapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    });

  // Extra top-level property
  const extraTop = { ...makeBase(), extraUnknown: true };
  assert.equal(
    (await adapter.processObservation(extraTop as never)).error?.code,
    'INVALID_CAPTURE_ENVELOPE'
  );

  // Extra screenshot channel property
  const b1 = makeBase();
  const extraShot = { ...b1, screenshot: { ...b1.screenshot!, extra: 1 } };
  assert.equal(
    (await adapter.processObservation(extraShot as never)).error?.code,
    'INVALID_CAPTURE_ENVELOPE'
  );

  // Extra accessibility channel property
  const b2 = makeBase();
  const extraA11y = { ...b2, accessibility: { ...b2.accessibility!, extra: 1 } };
  assert.equal(
    (await adapter.processObservation(extraA11y as never)).error?.code,
    'INVALID_CAPTURE_ENVELOPE'
  );

  // Symbol property
  const symEnv = { ...makeBase(), [Symbol('evil')]: 'x' };
  assert.equal(
    (await adapter.processObservation(symEnv as never)).error?.code,
    'INVALID_CAPTURE_ENVELOPE'
  );

  // Getter must NEVER be invoked
  let getterInvoked = false;
  const getterEnv = makeBase();
  Object.defineProperty(getterEnv, 'policyVersion', {
    enumerable: true,
    get() {
      getterInvoked = true;
      return 'policy-v0.3-cua-synth';
    },
  });
  assert.equal(
    (await adapter.processObservation(getterEnv as never)).error?.code,
    'INVALID_CAPTURE_ENVELOPE'
  );
  assert.equal(getterInvoked, false);

  // Timestamp mismatch between channels
  const tsBase = makeBase();
  const tsMismatch = {
    ...tsBase,
    accessibility: {
      ...tsBase.accessibility!,
      capturedAt: new Date(Date.now() + 5000).toISOString(),
    },
  };
  assert.equal(
    (await adapter.processObservation(tsMismatch)).error?.code,
    'CROSS_SESSION_MISMATCH'
  );

  // None of the invalid envelopes reached the gateway
  assert.equal(gatewayCalls, 0);

  // Concurrent duplicate observationId: exactly one enters, the second is rejected immediately
  const dupEnv = makeBase();
  const [dupA, dupB] = await Promise.all([
    adapter.processAndDispatch(dupEnv, sink),
    adapter.processAndDispatch(dupEnv, sink),
  ]);
  const dupCodes = [dupA.observation.error?.code, dupB.observation.error?.code];
  assert.equal(dupCodes.includes('DUPLICATE_OBSERVATION_ID'), true);
  assert.equal(sink.getDispatchedRecords().length, 1);

  // Sequential replay of same observationId rejected
  const replay = await adapter.processAndDispatch(dupEnv, sink);
  assert.equal(replay.observation.error?.code, 'DUPLICATE_OBSERVATION_ID');

  // Second distinct observation fills maxObservationsPerSession = 2
  const secondOk = await adapter.processAndDispatch(makeBase(), sink);
  assert.equal(secondOk.dispatch.dispatched, true);

  // Third distinct observation fails closed (never evicts old IDs!)
  const overLimit = await adapter.processAndDispatch(makeBase(), sink);
  assert.equal(overLimit.dispatch.dispatched, false);
  assert.equal(overLimit.observation.error?.code, 'OBSERVATION_LIMIT_REACHED');

  adapter.dispose();
});

test('P11-04 (CUA-AUD-04): UUIDv4 lowercase canonicalization and duplicate active session conflict rejection', async () => {
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();

  const lowerSession = '24c2db7d-457f-4b4c-aec2-99b3849f0b2b';
  const upperSession = lowerSession.toUpperCase();
  const obsIdLower = adapter.generateObservationId()!;
  const obsIdUpper = obsIdLower.toUpperCase();

  // Start lowercase
  const s1 = adapter.startSession(lowerSession);
  assert.equal(s1.ok, true);
  if (!s1.ok) return;
  assert.equal(s1.sessionId, lowerSession);

  // Duplicate active startSession (same case or uppercase) rejected with conflict error
  const dup1 = adapter.startSession(lowerSession);
  assert.equal(dup1.ok, false);
  if (!dup1.ok) assert.equal(dup1.error.code, 'SESSION_ALREADY_ACTIVE');

  const dup2 = adapter.startSession(upperSession);
  assert.equal(dup2.ok, false);
  if (!dup2.ok) assert.equal(dup2.error.code, 'SESSION_ALREADY_ACTIVE');

  // Mixed-case observation & channel IDs match canonical lowercase session cleanly
  const ts = new Date().toISOString();
  const out = await adapter.processAndDispatch(
    {
      sessionId: upperSession,
      observationId: obsIdUpper,
      capturedAt: ts,
      policyVersion: 'policy-v0.3-cua-synth',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: {
        sessionId: lowerSession,
        observationId: obsIdUpper,
        capturedAt: ts,
        payload: makeScreenshot(),
      },
      accessibility: {
        sessionId: upperSession,
        observationId: obsIdLower,
        capturedAt: ts,
        payload: buildSyntheticScenarioEnvelope({
          scenarioId: 'valid_clean',
          sessionId: lowerSession,
          observationId: obsIdLower,
          screenshot: makeScreenshot(),
        }).accessibility!.payload,
      },
      accessibilityOptions: { strictUnknownFields: true },
    },
    sink
  );
  assert.equal(out.dispatch.dispatched, true);
  assert.equal(out.dispatch.sessionId, lowerSession);
  assert.equal(out.dispatch.observationId, obsIdLower);

  // Invalidate using uppercase; verify recreating session cannot revive prior result
  const oldResult = out.observation.result!;
  assert.equal(adapter.invalidateSession(upperSession), true);
  const recreated = adapter.startSession(upperSession);
  assert.equal(recreated.ok, true);
  assert.equal(adapter.dispatchVerifiedResult(oldResult, sink).dispatched, false);

  adapter.dispose();
});

test('P11-05 (CUA-AUD-05): UNINSPECTABLE_UNKNOWN_FIELDS produces accurate manual-review copy', async () => {
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sink = new InMemoryModelDispatchSink();
  const sess = adapter.startSession();
  assert.equal(sess.ok, true);
  if (!sess.ok) return;

  const out = await adapter.processAndDispatch(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'review_required',
      sessionId: sess.sessionId,
      observationId: adapter.generateObservationId()!,
      screenshot: makeScreenshot(),
    }),
    sink
  );
  assert.equal(out.observation.gatewayStatus, 'REVIEW_REQUIRED');
  assert.equal(out.observation.error?.code, 'UNINSPECTABLE_UNKNOWN_FIELDS');
  assert.equal(out.observation.error?.message.toLowerCase().includes('manual review'), true);
  assert.equal(out.observation.error?.message.includes('failed unexpectedly'), false);
  // CUA-AUD-07: withheld outcome has result === null
  assert.equal(out.observation.result, null);
  assert.equal(sink.getDispatchedRecords().length, 0);

  adapter.dispose();
});

test('P11-06 (CUA-AUD-06): public SyntheticCuaAdapter constructor ignores injected adapter overrides', async () => {
  let fakeAdapterCalled = false;
  const fakeVisual = makeVisualAdapter(0, () => {
    fakeAdapterCalled = true;
  });
  const prodAdapter = new SyntheticCuaAdapter({
    visualAdapter: fakeVisual,
    accessibilityAdapter: makeA11yAdapter(),
  } as never);
  const sess = prodAdapter.startSession();
  assert.equal(sess.ok, true);
  if (!sess.ok) return;

  // Injected fakeVisual would run immediately on process() if accepted; using a
  // zero-dimension screenshot lets the real authoritative gateway fail fast in Node
  // without attempting to spawn a browser Tesseract worker thread.
  const out = await prodAdapter.processObservation(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: sess.sessionId,
      observationId: prodAdapter.generateObservationId()!,
      screenshot: { ...makeScreenshot(), width: 0 },
    })
  );
  assert.equal(fakeAdapterCalled, false);
  assert.equal(out.dispatchAuthorization, 'BLOCKED');
  assert.equal(out.result, null);
  prodAdapter.dispose();
});

test('P11-07 (CUA-AUD-07): withheld outcomes never expose sanitizedImage or stale result', async () => {
  const adapter = createSyntheticCuaAdapterForTesting({
    visualAdapter: makeVisualAdapter(30),
    accessibilityAdapter: makeA11yAdapter(),
  });
  const sess = adapter.startSession();
  assert.equal(sess.ok, true);
  if (!sess.ok) return;

  const ac = new AbortController();
  const p = adapter.processObservation(
    buildSyntheticScenarioEnvelope({
      scenarioId: 'valid_clean',
      sessionId: sess.sessionId,
      observationId: adapter.generateObservationId()!,
      screenshot: makeScreenshot(),
      signal: ac.signal,
    })
  );
  setTimeout(() => adapter.dispose(), 10);
  const out = await p;
  assert.equal(out.dispatchAuthorization, 'BLOCKED');
  assert.equal(out.sanitizationStatus, 'WITHHELD');
  assert.equal(out.result, null);
});
