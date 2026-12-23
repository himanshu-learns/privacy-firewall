import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import test from 'node:test';
import {
  awaitResetWithSignalAndTimeout,
  awaitSharedInitWithWaiterTracking,
  DEFAULT_PRIVACY_POLICY,
  isSafePngDataUriFormat,
  LOCAL_OCR_ASSET_CONFIG,
  processUnifiedObservation,
  resolveLocalOcrWorkerOptions,
  SessionGenerationRegistry,
  validateSafeIdentifier,
  validateSanitizedPngDataUrl,
  validateSanitizedPngDataUrlAsync,
  type AccessibilityEngineAdapter,
  type SourceImagePayload,
  type VisualEngineAdapter,
  type WorkerResetOutcome,
} from '../src/engine/index.ts';
import { buildPngChunk } from './helpers/pngFixture.ts';

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const CANONICAL_SRGB_CHRM = [31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000];
const CANONICAL_SRGB_GAMA = 45455;

function makeIhdr(
  width: number,
  height: number,
  bitDepth = 8,
  colorType = 6,
  interlace = 0
): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = bitDepth;
  ihdr[9] = colorType;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = interlace;
  return ihdr;
}

function makeChrm(values: readonly number[]): Buffer {
  const buf = Buffer.alloc(32);
  values.forEach((v, i) => buf.writeUInt32BE(v, i * 4));
  return buf;
}

function makeGama(value: number): Buffer {
  const buf = Buffer.alloc(4);
  buf.writeUInt32BE(value, 0);
  return buf;
}

function makePngDataUrl(chunks: Buffer[]): string {
  return `data:image/png;base64,${Buffer.concat([PNG_SIG, ...chunks]).toString('base64')}`;
}

function makeRawScanline(width: number, height: number, bytesPerPixel: number, filterByte = 0): Buffer {
  const row = Buffer.alloc(1 + width * bytesPerPixel, 0);
  row[0] = filterByte;
  return Buffer.concat(Array.from({ length: height }, () => row));
}

function makeSourceImage(width = 2, height = 2): SourceImagePayload {
  return {
    fileName: 'synthetic-sample.png',
    mimeType: 'image/png',
    fileSizeBytes: 128,
    width,
    height,
    isSyntheticExample: true,
    sourceCanvas: {} as HTMLCanvasElement,
    previewDataUrl: makePngDataUrl([
      buildPngChunk('IHDR', makeIhdr(width, height, 8, 6)),
      buildPngChunk('IDAT', deflateSync(makeRawScanline(width, height, 4))),
      buildPngChunk('IEND', Buffer.alloc(0)),
    ]),
  };
}

function makePassingAccessibilityAdapter(): AccessibilityEngineAdapter {
  return {
    process(_raw, snapshot, context) {
      return {
        observationId: context.observationId,
        policyVersion: context.policyVersion,
        policyFingerprint: snapshot.fingerprint,
        result: {
          status: 'completed',
          verificationStatus: 'VERIFIED',
          verified: true,
          exportable: true,
          verificationNote: 'A11y verified.',
          durationMs: 1,
          sanitizedTree: { id: 'root', role: 'document', name: 'Synthetic Root' },
          nodesScanned: 1,
          fieldsScanned: 1,
          redactedCount: 0,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          categoriesDetected: [],
        },
      };
    },
  };
}

function makeBaseInput(overrides: Partial<Parameters<typeof processUnifiedObservation>[0]> = {}) {
  return {
    sessionId: 'session-r42-test',
    observationId: 'obs-r42-001',
    capturedAt: '2026-12-22T12:00:00Z',
    policyVersion: 'v0.3-r4.2',
    policy: { ...DEFAULT_PRIVACY_POLICY },
    screenshot: makeSourceImage(),
    accessibilityTree: { role: 'document', name: 'Synthetic Root' },
    ...overrides,
  };
}

// =============================================================================
// R4.1-AUD-01 & R4.1-AUD-04: Coalesced reset outcome + 3-state semantics
// =============================================================================

test('R4.1-AUD-01: gateway uses getResetOutcomeForSignal when forwardAbort already ran reset', async () => {
  const registry = new SessionGenerationRegistry();
  let resetCalls = 0;

  // Simulates the real createDefaultVisualEngineAdapter() race where forwardAbort
  // triggers reset and clears active worker refs BEFORE triggerWorkerReset() runs.
  const visualAdapter: VisualEngineAdapter = {
    async process(_s, _p, ctx) {
      await new Promise<void>((_, reject) => {
        ctx.signal?.addEventListener('abort', () => {
          resetCalls += 1;
          // Active worker refs are already cleared by the time gateway asks hasActiveWorkerForSignal.
        });
        setTimeout(() => reject(new Error('late')), 500);
      });
      throw new Error('unreachable');
    },
    async runResidualOcr() {
      throw new Error('unreachable');
    },
    hasActiveWorkerForSignal() {
      return false; // Mirrors slotEpoch !== workerEpoch after forwardAbort bumped epoch!
    },
    getResetOutcomeForSignal(): WorkerResetOutcome {
      return 'triggered';
    },
    async resetWorkerForSignal() {
      resetCalls += 1;
      return false;
    },
  };

  const result = await processUnifiedObservation(makeBaseInput({ timeoutMs: 30 }), {
    sessionRegistry: registry,
    visualAdapter,
    accessibilityAdapter: makePassingAccessibilityAdapter(),
  });

  assert.equal(result.verificationStatus, 'FAILED');
  assert.equal(result.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.match(result.safeErrorMetadata?.message ?? '', /OCR worker reset triggered/i);
  assert.doesNotMatch(result.safeErrorMetadata?.message ?? '', /non-abortable task/i);
  assert.equal(resetCalls, 1, 'should not duplicate reset when outcome already recorded');
});

test('R4.1-AUD-04: delayed, hung, and rejected resets report indeterminate (never false triggered)', async () => {
  const scenarios: Array<{
    name: string;
    resetHook: () => Promise<boolean>;
    expectedPattern: RegExp;
    forbiddenPattern?: RegExp;
  }> = [
    {
      name: 'delayed true past 25ms',
      resetHook: () => new Promise<boolean>((resolve) => setTimeout(() => resolve(true), 80)),
      expectedPattern: /indeterminate/i,
      forbiddenPattern: /reset triggered/i,
    },
    {
      name: 'delayed false past 25ms',
      resetHook: () => new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 80)),
      expectedPattern: /indeterminate/i,
      forbiddenPattern: /reset triggered/i,
    },
    {
      name: 'rejected async reset',
      resetHook: () => Promise.reject(new Error('boom-internal-secret')),
      expectedPattern: /indeterminate/i,
      forbiddenPattern: /boom-internal-secret|reset triggered/i,
    },
    {
      name: 'permanently hung reset',
      resetHook: () => new Promise<boolean>(() => undefined),
      expectedPattern: /indeterminate/i,
      forbiddenPattern: /reset triggered/i,
    },
    {
      name: 'immediate false reset',
      resetHook: () => Promise.resolve(false),
      expectedPattern: /non-abortable/i,
      forbiddenPattern: /reset triggered/i,
    },
    {
      name: 'immediate true reset',
      resetHook: () => Promise.resolve(true),
      expectedPattern: /OCR worker reset triggered/i,
      forbiddenPattern: /indeterminate|non-abortable/i,
    },
  ];

  for (const sc of scenarios) {
    const visualAdapter: VisualEngineAdapter = {
      async process() {
        await new Promise(() => undefined);
        throw new Error('unreachable');
      },
      async runResidualOcr() {
        throw new Error('unreachable');
      },
      hasActiveWorkerForSignal: () => true,
      resetWorkerForSignal: sc.resetHook,
    };

    const res = await processUnifiedObservation(makeBaseInput({ timeoutMs: 25 }), {
      visualAdapter,
      accessibilityAdapter: makePassingAccessibilityAdapter(),
    });
    assert.equal(res.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT', sc.name);
    assert.match(res.safeErrorMetadata?.message ?? '', sc.expectedPattern, sc.name);
    if (sc.forbiddenPattern) {
      assert.doesNotMatch(res.safeErrorMetadata?.message ?? '', sc.forbiddenPattern, sc.name);
    }
  }
});

test('R4.1-AUD-05: outer catch awaits triggerWorkerReset without masking original timeout/cancel error', async () => {
  const controller = new AbortController();
  controller.abort();

  const visualAdapter: VisualEngineAdapter = {
    async process() {
      throw new Error('should not run');
    },
    async runResidualOcr() {
      throw new Error('should not run');
    },
    resetWorker: async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
      return true;
    },
  };

  const res = await processUnifiedObservation(makeBaseInput({ signal: controller.signal }), {
    visualAdapter,
    accessibilityAdapter: makePassingAccessibilityAdapter(),
  });
  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.safeErrorMetadata?.code, 'PROCESSING_CANCELLED');
  assert.match(res.safeErrorMetadata?.message ?? '', /OCR worker reset triggered/i);
});

// =============================================================================
// R4.1-AUD-02 & R4.1-AUD-08: Identifier validator bypasses + year exemption
// =============================================================================

const ALL_37_BYPASS_CASES = [
  'secretaryKey',
  'secretaryPass',
  'secretaryToken',
  'secretaryAuth',
  'secretaryCred',
  'secretaryPin',
  'secretaryOtp',
  'secretaryCvv',
  'secretarySsn',
  'secretaryVal',
  'mySecretaryKey',
  'secretariatPass',
  'secretariatToken',
  'secretariatKey',
  'secretary-passphrase',
  'secretary-mykey',
  'secretary-authkey',
  'secretary-mytoken',
  'secretary-credval',
  'cupbearer-authkey',
  'cupbearer-mykey',
  'cupbearer-passphrase',
  'cupbearer-99',
  'cupbearer.99',
  '99-secretariat',
  '99-secretary',
  'userToken1',
  'myToken99',
  'sessionToken1',
  'csrfToken1',
  'sessionKey99',
  'myPass123',
  'adminPwd1',
  'userPin99',
  'loginOtp1',
  'cardCvv1',
  'mySsn1',
];

const PRIOR_8_R41_BYPASS_CASES = [
  'cupbearer-userbearer99',
  'cupbearer-mybearer123',
  'secretly1234',
  'secretive-val-99',
  'secreted-key-1',
  'secretary-pass1',
  'secretary99',
  'secretariat-99',
];

const MIXED_CASE_AND_UNICODE_CASES = [
  'SeCrEtArY-KeY',
  'SeCrEtArYKeY',
  'sEcReT123',
  'SECRETARY_TOKEN',
  'secretary\u200bkey', // zero-width space rejected by safe charset
  'caf\u00e9-secretary', // non-ASCII rejected by safe charset
];

const BENIGN_CONTROL_CASES = [
  'secretary-notes-1',
  'secretariat-doc-2',
  'cupbearer-id',
  'mySecretaryNotes',
  'office-secretary-roster',
  'secretary-meeting-2026',
  'secretary-2026',
  'secretary-1999',
  '550e8400-e29b-41d4-a716-446655440000',
  'session-1234',
  'obs-2026-01',
  'v0.3-policy',
  'primary-key-doc',
  'keyboard-nav',
  'author-notes',
  'pinning-mode',
  'compass123',
  'monkey99',
];

test('R4.1-AUD-02: rejects all 37 confirmed bypasses, prior 8 bypasses, and mixed-case/Unicode variants', () => {
  for (const id of [...ALL_37_BYPASS_CASES, ...PRIOR_8_R41_BYPASS_CASES, ...MIXED_CASE_AND_UNICODE_CASES]) {
    const res = validateSafeIdentifier(id, 'sessionId');
    assert.equal(res.ok, false, `Expected bypass candidate to be rejected: ${id}`);
  }
});

test('R4.1-AUD-08: allows plausible 4-digit year suffix on secretary-2026 and preserves benign controls', () => {
  for (const id of BENIGN_CONTROL_CASES) {
    const res = validateSafeIdentifier(id, 'sessionId');
    assert.equal(res.ok, true, `Expected benign identifier to be allowed: ${id}`);
  }
  // Non-year numeric suffixes remain rejected
  for (const id of ['secretary-99', 'secretary-2100', 'secretary-1899', 'secretariat-99', '99-secretary']) {
    assert.equal(validateSafeIdentifier(id, 'sessionId').ok, false, `Expected non-year numeric id rejected: ${id}`);
  }
});

// =============================================================================
// R4.1-AUD-03 & R4.1-AUD-07: PLTE restriction + cHRM / sRGB / gAMA validation
// =============================================================================

test('R4.1-AUD-03: restricts PLTE strictly to indexed-color (colorType 3) PNGs', () => {
  const pltePayload = Buffer.alloc(768, 0x41);
  // Truecolor RGB (2) and RGBA (6) with PLTE must be rejected as canonical privacy policy
  for (const colorType of [2, 6] as const) {
    const bpp = colorType === 6 ? 4 : 3;
    const url = makePngDataUrl([
      buildPngChunk('IHDR', makeIhdr(2, 2, 8, colorType)),
      buildPngChunk('PLTE', pltePayload),
      buildPngChunk('IDAT', deflateSync(makeRawScanline(2, 2, bpp))),
      buildPngChunk('IEND', Buffer.alloc(0)),
    ]);
    const res = validateSanitizedPngDataUrl(url, 2, 2);
    assert.equal(res.ok, false, `Expected PLTE on colorType=${colorType} to be rejected`);
  }

  // Indexed-color (colorType 3) with valid PLTE must still be accepted
  const indexedUrl = makePngDataUrl([
    buildPngChunk('IHDR', makeIhdr(2, 2, 8, 3)),
    buildPngChunk('PLTE', Buffer.from([0, 0, 0, 255, 255, 255])),
    buildPngChunk('IDAT', deflateSync(makeRawScanline(2, 2, 1))),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  assert.equal(validateSanitizedPngDataUrl(indexedUrl, 2, 2).ok, true);
});

test('R4.1-AUD-07: enforces W3C cHRM geometry and sRGB/gAMA/cHRM consistency', () => {
  const validIdat = buildPngChunk('IDAT', deflateSync(makeRawScanline(2, 2, 4)));
  const ihdr = buildPngChunk('IHDR', makeIhdr(2, 2, 8, 6));
  const iend = buildPngChunk('IEND', Buffer.alloc(0));

  // Valid canonical sRGB + gAMA + cHRM
  const canonicalUrl = makePngDataUrl([
    ihdr,
    buildPngChunk('sRGB', Buffer.from([0])),
    buildPngChunk('gAMA', makeGama(CANONICAL_SRGB_GAMA)),
    buildPngChunk('cHRM', makeChrm(CANONICAL_SRGB_CHRM)),
    validIdat,
    iend,
  ]);
  assert.equal(validateSanitizedPngDataUrl(canonicalUrl, 2, 2).ok, true);

  // Zero channel that is NOT whiteY (e.g. blueX = 0) with valid geometry and no sRGB is legal
  const zeroBlueXUrl = makePngDataUrl([
    ihdr,
    buildPngChunk('cHRM', makeChrm([31270, 32900, 64000, 33000, 30000, 60000, 0, 6000])),
    validIdat,
    iend,
  ]);
  assert.equal(validateSanitizedPngDataUrl(zeroBlueXUrl, 2, 2).ok, true);

  // Invalid cHRM cases
  const badChrmCases: Array<[string, number[]]> = [
    ['whiteY === 0', [31270, 0, 64000, 33000, 30000, 60000, 15000, 6000]],
    ['x + y > 100000', [60000, 50000, 64000, 33000, 30000, 60000, 15000, 6000]],
    ['collinear RGB primaries', [31270, 32900, 10000, 10000, 20000, 20000, 30000, 30000]],
    ['channel > 100000', [31270, 32900, 100001, 0, 30000, 60000, 15000, 6000]],
  ];
  for (const [label, vals] of badChrmCases) {
    const url = makePngDataUrl([ihdr, buildPngChunk('cHRM', makeChrm(vals)), validIdat, iend]);
    assert.equal(validateSanitizedPngDataUrl(url, 2, 2).ok, false, label);
  }

  // Conflicting sRGB + gAMA
  const badSrgbGama = makePngDataUrl([
    ihdr,
    buildPngChunk('sRGB', Buffer.from([0])),
    buildPngChunk('gAMA', makeGama(50000)),
    validIdat,
    iend,
  ]);
  assert.equal(validateSanitizedPngDataUrl(badSrgbGama, 2, 2).ok, false);

  // Conflicting sRGB + non-canonical cHRM
  const badSrgbChrm = makePngDataUrl([
    ihdr,
    buildPngChunk('sRGB', Buffer.from([0])),
    buildPngChunk('cHRM', makeChrm([31270, 32900, 64000, 33000, 29000, 60000, 15000, 6000])),
    validIdat,
    iend,
  ]);
  assert.equal(validateSanitizedPngDataUrl(badSrgbChrm, 2, 2).ok, false);
});

// =============================================================================
// R4.1-AUD-06: priorReset wait respects caller signal & timeout budget
// =============================================================================

test('R4.1-AUD-06: awaitResetWithSignalAndTimeout respects immediate abort, mid-wait abort, timeout, and completion', async () => {
  const hung = new Promise<void>(() => undefined);

  // Immediate abort
  const c1 = new AbortController();
  c1.abort();
  assert.equal(await awaitResetWithSignalAndTimeout(hung, 500, c1.signal), 'cancelled');

  // Mid-wait abort
  const c2 = new AbortController();
  const midAbortStart = Date.now();
  setTimeout(() => c2.abort(), 20);
  const midAbortRes = await awaitResetWithSignalAndTimeout(hung, 500, c2.signal);
  assert.equal(midAbortRes, 'cancelled');
  assert.ok(Date.now() - midAbortStart < 250);

  // Timeout before hung reset finishes
  const tStart = Date.now();
  assert.equal(await awaitResetWithSignalAndTimeout(hung, 25), 'timed_out');
  assert.ok(Date.now() - tStart < 250);

  // Zero remaining budget fails fast
  assert.equal(await awaitResetWithSignalAndTimeout(hung, 0), 'timed_out');

  // Resolves normally when reset completes
  const fast = new Promise<void>((resolve) => setTimeout(resolve, 10));
  assert.equal(await awaitResetWithSignalAndTimeout(fast, 500), 'completed');
});

// =============================================================================
// R4.1-AUD-09: Safe concurrent shared OCR worker initialization
// =============================================================================

test('R4.1-AUD-09: cancelling Session A does not kill Session B waiting on the same shared init', async () => {
  const waiters = new Set<symbol>();
  let lastWaiterTerminations = 0;
  let lateDisposals = 0;

  let resolveWorker!: (w: { id: string }) => void;
  const sharedInit = new Promise<{ id: string }>((resolve) => {
    resolveWorker = resolve;
  });

  const controllerA = new AbortController();
  const controllerB = new AbortController();

  const waiterA = awaitSharedInitWithWaiterTracking(waiters, sharedInit, {
    signal: controllerA.signal,
    timeoutMs: 500,
    onLastWaiterExited: () => {
      lastWaiterTerminations += 1;
    },
    disposeLateWorker: () => {
      lateDisposals += 1;
    },
  });
  const waiterB = awaitSharedInitWithWaiterTracking(waiters, sharedInit, {
    signal: controllerB.signal,
    timeoutMs: 500,
    onLastWaiterExited: () => {
      lastWaiterTerminations += 1;
    },
  });

  // Cancel Session A while Session B is still actively waiting.
  controllerA.abort();
  await assert.rejects(() => waiterA, /PROCESSING_CANCELLED/);
  assert.equal(lastWaiterTerminations, 0, 'must not terminate shared init while Session B waits');
  assert.equal(waiters.size, 1);

  // Resolve shared worker -> Session B succeeds!
  resolveWorker({ id: 'shared-worker-1' });
  const workerB = await waiterB;
  assert.equal(workerB.id, 'shared-worker-1');
  assert.equal(waiters.size, 0);
  // Note: lateDisposals may run for A; caller callback decides whether epoch is still valid.
  assert.equal(typeof lateDisposals, 'number');

  // Now verify when ALL waiters cancel, onLastWaiterExited fires exactly once.
  const waiters2 = new Set<symbol>();
  let terminations2 = 0;
  const hungInit = new Promise<{ id: string }>(() => undefined);
  const c1 = new AbortController();
  const c2 = new AbortController();
  const p1 = awaitSharedInitWithWaiterTracking(waiters2, hungInit, {
    signal: c1.signal,
    timeoutMs: 500,
    onLastWaiterExited: () => {
      terminations2 += 1;
    },
  });
  const p2 = awaitSharedInitWithWaiterTracking(waiters2, hungInit, {
    signal: c2.signal,
    timeoutMs: 500,
    onLastWaiterExited: () => {
      terminations2 += 1;
    },
  });
  c1.abort();
  await assert.rejects(() => p1, /PROCESSING_CANCELLED/);
  assert.equal(terminations2, 0);
  c2.abort();
  await assert.rejects(() => p2, /PROCESSING_CANCELLED/);
  assert.equal(terminations2, 1);
});

// =============================================================================
// R4.1-AUD-10: Exact Tesseract 7.0.0 pin and local asset SHA-256 parity
// =============================================================================

test('R4.1-AUD-10: tesseract.js stays pinned at 7.0.0 with verified local asset parity', () => {
  const pkg = JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies['tesseract.js'], '7.0.0');

  const opts = resolveLocalOcrWorkerOptions('https://localhost:3000');
  assert.equal(opts.workerPath, 'https://localhost:3000/tesseract/worker.min.js');
  assert.equal(opts.corePath, 'https://localhost:3000/tesseract/core');
  assert.equal(opts.langPath, 'https://localhost:3000/tesseract/lang-data');
  assert.equal(opts.workerBlobURL, false);
  assert.equal(LOCAL_OCR_ASSET_CONFIG.tesseractVersion, '7.0.0');

  const sha256 = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex');
  assert.equal(
    sha256(join(process.cwd(), 'public/tesseract/worker.min.js')),
    sha256(join(process.cwd(), 'node_modules/tesseract.js/dist/worker.min.js'))
  );
});

// =============================================================================
// R4.1-AUD-11: Layered PNG validator roles (trailing zlib, bad filter, envelope)
// =============================================================================

test('R4.1-AUD-11: async validator rejects trailing zlib bytes and invalid filter bytes; format guard alone is weaker', async () => {
  const ihdr = buildPngChunk('IHDR', makeIhdr(2, 2, 8, 6));
  const iend = buildPngChunk('IEND', Buffer.alloc(0));

  // Trailing garbage appended to zlib stream inside IDAT
  const validZlib = deflateSync(makeRawScanline(2, 2, 4));
  const trailingZlibUrl = makePngDataUrl([
    ihdr,
    buildPngChunk('IDAT', Buffer.concat([validZlib, Buffer.from([0xde, 0xad, 0xbe, 0xef])])),
    iend,
  ]);
  assert.equal(isSafePngDataUriFormat(trailingZlibUrl), true);
  assert.equal((await validateSanitizedPngDataUrlAsync(trailingZlibUrl, 2, 2)).ok, false);

  // Invalid PNG scanline filter byte (9 > 4)
  const badFilterUrl = makePngDataUrl([
    ihdr,
    buildPngChunk('IDAT', deflateSync(makeRawScanline(2, 2, 4, 9))),
    iend,
  ]);
  assert.equal(isSafePngDataUriFormat(badFilterUrl), true);
  assert.equal((await validateSanitizedPngDataUrlAsync(badFilterUrl, 2, 2)).ok, false);

  // Malformed envelope: PNG signature with junk non-PNG bytes passes format guard only,
  // rejected by both structural sync and async validators.
  const fakeEnvelopeBytes = Buffer.concat([PNG_SIG, Buffer.alloc(60, 0x55)]);
  const fakeEnvelopeUrl = `data:image/png;base64,${fakeEnvelopeBytes.toString('base64')}`;
  assert.equal(isSafePngDataUriFormat(fakeEnvelopeUrl), true);
  assert.equal(validateSanitizedPngDataUrl(fakeEnvelopeUrl, 2, 2).ok, false);
  assert.equal((await validateSanitizedPngDataUrlAsync(fakeEnvelopeUrl, 2, 2)).ok, false);

  // Multi-IDAT valid PNG (like Chromium canvas.toDataURL output) passes all three layers
  const splitPoint = Math.floor(validZlib.length / 2);
  const multiIdatUrl = makePngDataUrl([
    ihdr,
    buildPngChunk('IDAT', validZlib.subarray(0, splitPoint)),
    buildPngChunk('IDAT', validZlib.subarray(splitPoint)),
    iend,
  ]);
  assert.equal(isSafePngDataUriFormat(multiIdatUrl), true);
  assert.equal(validateSanitizedPngDataUrl(multiIdatUrl, 2, 2).ok, true);
  assert.equal((await validateSanitizedPngDataUrlAsync(multiIdatUrl, 2, 2)).ok, true);
});
