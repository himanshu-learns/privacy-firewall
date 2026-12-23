import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createCanonicalPolicySnapshot,
  DEFAULT_PRIVACY_POLICY,
  enqueueOcrWorkWithControl,
  processUnifiedObservation,
  validateSafeCapturedAt,
  validateSafeIdentifier,
  verifyCanonicalPolicySnapshot,
  verifyGatewayMetadataIsPrivacySafe,
  type AccessibilityEngineAdapter,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type OriginalOcrCoverageStats,
  type SourceImagePayload,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import {
  createValidTestPngBuffer,
  createValidTestPngDataUrl,
} from './helpers/pngFixture.ts';

const VALID_TEST_PNG_BUFFER = createValidTestPngBuffer(800, 600);
const VALID_TEST_PNG_DATA_URL = createValidTestPngDataUrl(800, 600);

function makeImg(): SourceImagePayload {
  return {
    fileName: 'synthetic.png',
    mimeType: 'image/png',
    fileSizeBytes: 512,
    width: 800,
    height: 600,
    isSyntheticExample: true,
    sourceCanvas: {} as HTMLCanvasElement,
    previewDataUrl: 'data:image/png;base64,AAAA',
  };
}

function makeVisResult(overrides: Partial<EngineProcessingResult> = {}): EngineProcessingResult {
  return {
    status: 'completed',
    verificationStatus: 'VERIFIED',
    verified: true,
    verificationNote: 'Visual verified.',
    imageWidth: 800,
    imageHeight: 600,
    durationMs: 10,
    ocrDurationMs: 8,
    ocrMeanConfidence: 95,
    totalWordsScanned: 5,
    detections: [
      {
        id: 'det_1',
        category: 'email',
        categoryLabel: 'Email',
        certainty: 'confirmed',
        ruleName: 'RFC Email',
        validationNote: 'ok',
        ocrConfidence: 95,
        patternConfidence: 98,
        combinedConfidence: 96,
        tokenLength: 20,
        bbox: { x0: 10, y0: 10, x1: 500, y1: 60 },
        hasReliableBoundingBox: true,
        policyEnabled: true,
        redacted: true,
        redactionStatusLabel: 'Masked',
        verifiedMask: true,
      },
    ],
    confirmedDetections: [],
    uncertainDetections: [],
    redactedCount: 1,
    categoriesDetected: ['email'],
    sanitizedBlob: new Blob([new Uint8Array(VALID_TEST_PNG_BUFFER)], { type: 'image/png' }),
    sanitizedDataUrl: VALID_TEST_PNG_DATA_URL,
    ...overrides,
  };
}

function makeResidual(words: string[] = ['Safe'], conf = 95): OcrExtractionResult {
  return {
    lines:
      words.length === 0
        ? []
        : [
            {
              text: words.join(' '),
              confidence: conf,
              bbox: { x0: 0, y0: 0, x1: 200, y1: 20 },
              words: words.map((w, i) => ({
                text: w,
                confidence: conf,
                bbox: { x0: i * 50, y0: 0, x1: i * 50 + 40, y1: 20 },
                symbols: [],
              })),
            },
          ],
    meanConfidence: words.length > 0 ? conf : 0,
    totalWords: words.length,
    ocrDurationMs: 3,
  };
}

function makeVis(opts: {
  result?: EngineProcessingResult;
  residual?: OcrExtractionResult;
  stats?: OriginalOcrCoverageStats;
  health?: () => Promise<{ healthy: boolean; detectedWords: number }>;
  extraEnvelopeProps?: Record<string, unknown>;
} = {}): VisualEngineAdapter {
  return {
    async process(_s, snap, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: opts.result ?? makeVisResult(),
        originalOcrStats: opts.stats,
        ...(opts.extraEnvelopeProps ?? {}),
      } as any;
    },
    async runResidualOcr() {
      return opts.residual ?? makeResidual();
    },
    ...(opts.health ? { runOcrHealthCheck: opts.health } : {}),
  };
}

function makeA11y(override: Partial<any> = {}): AccessibilityEngineAdapter {
  return {
    process(_t, snap, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: {
          status: 'completed',
          verificationStatus: 'VERIFIED',
          verified: true,
          exportable: true,
          verificationNote: 'A11y verified.',
          durationMs: 2,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          redactedCount: 0,
          categoriesDetected: [],
          sanitizedTree: { id: 'r', role: 'document', name: 'Safe' },
          ...override,
        } as any,
      };
    },
  };
}

function baseInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: 'local-gateway-session-1',
    observationId: 'obs_synth_r2_01',
    capturedAt: '2026-12-20T10:00:00.000Z',
    policyVersion: 'policy-v0.3-local',
    policy: { ...DEFAULT_PRIVACY_POLICY },
    screenshot: makeImg(),
    accessibilityTree: { role: 'document' },
    ...overrides,
  };
}

function assertAtomicBlocked(res: any) {
  assert.equal(res.verified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
}

// --- P1-1: capturedAt metadata leakage ---

test('R2-1. Email and arbitrary secret in capturedAt fail closed with zero echo', async () => {
  const email = 'cap.leak@redteam.example';
  const rEmail = await processUnifiedObservation(baseInput({ capturedAt: email }), {
    visualAdapter: makeVis(),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rEmail);
  assert.equal(rEmail.safeErrorMetadata?.code, 'INVALID_OBSERVATION_METADATA');
  assert.equal(rEmail.capturedAt, '');
  assert.equal(JSON.stringify(rEmail).includes(email), false);

  const novel = 'NOVEL_SECRET_CAP_9991';
  const rNovel = await processUnifiedObservation(baseInput({ capturedAt: novel }), {
    visualAdapter: makeVis(),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rNovel);
  assert.equal(rNovel.capturedAt, '');
  assert.equal(JSON.stringify(rNovel).includes(novel), false);
});

test('R2-2. Invalid date formats and calendar rollover dates are rejected while valid ISO-8601 passes', () => {
  assert.equal(validateSafeCapturedAt('2026-12-20T10:00:00.000Z').ok, true);
  assert.equal(validateSafeCapturedAt('2026-12-20T10:00:00+05:30').ok, true);
  assert.equal(validateSafeCapturedAt('2026-02-31T00:00:00Z').ok, false);
  assert.equal(validateSafeCapturedAt('Jan 1, 2026').ok, false);
  assert.equal(validateSafeCapturedAt('not-a-date').ok, false);

  // Direct consistencyChecker audit also rejects invalid capturedAt
  const audit = verifyGatewayMetadataIsPrivacySafe({
    capturedAt: 'bad@secret.example',
    combinedDetectionMetadata: {
      totalDetections: 0,
      confirmedCount: 0,
      uncertainCount: 0,
      redactedCount: 0,
      categoriesDetected: [],
      perCategory: {
        email: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
        phone: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
        bank_account: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
        payment_card: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
        api_key: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
        ip_address: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
      },
      consistency: {
        checked: false,
        passed: false,
        sharedCategories: [],
        visualOnlyCategories: [],
        accessibilityOnlyCategories: [],
        exactValueMatchingMode: 'not_performed_privacy_boundary',
        notes: [],
      },
    },
    safeErrorMetadata: null,
  });
  assert.equal(audit.ok, false);
});

// --- P1/P2-2: FIFO OCR queue cancellation overlap ---

test('R2-3. Cancelling queued job B while job A runs NEVER lets job C overlap job A', async () => {
  let active = 0;
  let maxConcurrent = 0;
  let cStartedWhileAActive = false;
  let aActive = false;
  let releaseA!: () => void;
  const order: string[] = [];

  const jobA = enqueueOcrWorkWithControl(async () => {
    active += 1;
    aActive = true;
    maxConcurrent = Math.max(maxConcurrent, active);
    order.push('A:start');
    await new Promise<void>((res) => {
      releaseA = res;
    });
    aActive = false;
    active -= 1;
    order.push('A:end');
    return 'A';
  });

  const ctrlB = new AbortController();
  const jobB = enqueueOcrWorkWithControl(async () => {
    order.push('B:should-not-run');
    return 'B';
  }, { signal: ctrlB.signal });

  const jobC = enqueueOcrWorkWithControl(async () => {
    if (aActive) cStartedWhileAActive = true;
    active += 1;
    maxConcurrent = Math.max(maxConcurrent, active);
    order.push('C:start');
    await new Promise((r) => setTimeout(r, 10));
    active -= 1;
    order.push('C:end');
    return 'C';
  });

  await new Promise((r) => setTimeout(r, 10));
  ctrlB.abort();

  await assert.rejects(jobB, /PROCESSING_CANCELLED/);
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(cStartedWhileAActive, false);
  assert.equal(maxConcurrent, 1);

  releaseA();
  const [resA, resC] = await Promise.all([jobA, jobC]);
  assert.equal(resA, 'A');
  assert.equal(resC, 'C');
  assert.equal(maxConcurrent, 1);
  assert.deepEqual(order, ['A:start', 'A:end', 'C:start', 'C:end']);
});

test('R2-4. Queue stays serialized and recovers when predecessor throws or worker resets', async () => {
  const ctrlB = new AbortController();
  const jobA = enqueueOcrWorkWithControl(async () => {
    await new Promise((r) => setTimeout(r, 20));
    throw new Error('pred boom');
  });
  const jobB = enqueueOcrWorkWithControl(async () => 'B', { signal: ctrlB.signal });
  const pA = assert.rejects(jobA, /pred boom/);
  const pB = assert.rejects(jobB, /PROCESSING_CANCELLED/);
  setTimeout(() => ctrlB.abort(), 5);
  const jobC = enqueueOcrWorkWithControl(async () => 'C-ok');

  await Promise.all([pA, pB]);
  assert.equal(await jobC, 'C-ok');

  const ctrlHung = new AbortController();
  const hung = enqueueOcrWorkWithControl(
    () => new Promise<void>(() => {}),
    {
      signal: ctrlHung.signal,
      onResetWorker: async () => {
        throw new Error('terminate error');
      },
    }
  );
  setTimeout(() => ctrlHung.abort(), 10);
  const afterHung = await enqueueOcrWorkWithControl(async () => 'recovered');
  assert.equal(afterHung, 'recovered');
  void hung;
});

// --- P2-3: Strict adapter metadata validation ---

test('R2-5. Malformed adapter failureReasonCode, category, detection category, and extra props are blocked without leaking', async () => {
  const rReason = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis(),
    accessibilityAdapter: makeA11y({
      verified: false,
      exportable: false,
      verificationStatus: 'FAILED',
      failureReasonCode: 'LEAK_CUSTOM_PW_4481',
    }),
  });
  assertAtomicBlocked(rReason);
  assert.equal(rReason.safeErrorMetadata?.code, 'UNEXPECTED_GATEWAY_ERROR');
  assert.equal(JSON.stringify(rReason).includes('LEAK_CUSTOM_PW_4481'), false);

  const rCat = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      result: makeVisResult({
        verified: false,
        verificationStatus: 'FAILED',
        sanitizedBlob: null,
        sanitizedDataUrl: null,
        categoriesDetected: ['CUSTOM_CAT_SECRET_77'] as any,
      }),
    }),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rCat);
  assert.equal(rCat.safeErrorMetadata?.code, 'UNEXPECTED_GATEWAY_ERROR');
  assert.equal(JSON.stringify(rCat).includes('CUSTOM_CAT_SECRET_77'), false);

  const rDetCat = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      result: makeVisResult({
        detections: [
          {
            ...makeVisResult().detections[0],
            category: 'BOGUS_DET_CAT_99' as any,
          },
        ],
      }),
    }),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rDetCat);
  assert.equal(JSON.stringify(rDetCat).includes('BOGUS_DET_CAT_99'), false);

  // Extra unrecognized metadata on envelope is never copied into public result
  const rExtra = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      extraEnvelopeProps: { leakedEnvelopeField: 'SHOULD_NOT_APPEAR_88' },
    }),
    accessibilityAdapter: makeA11y(),
  });
  assert.equal(rExtra.verificationStatus, 'VERIFIED');
  assert.equal(JSON.stringify(rExtra).includes('SHOULD_NOT_APPEAR_88'), false);
});

// --- P2-4: Complete residual OCR word-box coverage ---

test('R2-6. Zero-word residual OCR rejects truncated, missing, duplicate, and invalid wordBoxes', async () => {
  const healthy = async () => ({ healthy: true, detectedWords: 3 });

  // totalWords: 5 with only 1 covered box -> blocked!
  const rTrunc = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      stats: {
        totalWords: 5,
        meanConfidence: 95,
        wordBoxes: [{ x0: 20, y0: 15, x1: 80, y1: 35 }],
      },
      residual: makeResidual([]),
      health: healthy,
    }),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rTrunc);
  assert.equal(rTrunc.verificationStatus, 'REVIEW_REQUIRED');

  // totalWords: 5 with 5 distinct valid covered boxes + healthy check -> VERIFIED!
  const rFull = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      stats: {
        totalWords: 5,
        meanConfidence: 95,
        wordBoxes: [
          { x0: 20, y0: 15, x1: 80, y1: 35 },
          { x0: 90, y0: 15, x1: 150, y1: 35 },
          { x0: 160, y0: 15, x1: 220, y1: 35 },
          { x0: 230, y0: 15, x1: 290, y1: 35 },
          { x0: 300, y0: 15, x1: 360, y1: 35 },
        ],
      },
      residual: makeResidual([]),
      health: healthy,
    }),
    accessibilityAdapter: makeA11y(),
  });
  assert.equal(rFull.verificationStatus, 'VERIFIED');
  assert.equal(rFull.residualOcrVerification.allOriginalTextMasked, true);
  assert.equal(rFull.residualOcrVerification.healthCheckPassed, true);

  // Duplicate word boxes -> blocked!
  const rDup = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      stats: {
        totalWords: 2,
        meanConfidence: 95,
        wordBoxes: [
          { x0: 20, y0: 15, x1: 80, y1: 35 },
          { x0: 20, y0: 15, x1: 80, y1: 35 },
        ],
      },
      residual: makeResidual([]),
      health: healthy,
    }),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rDup);

  // Invalid coordinates (NaN / reversed box) -> blocked!
  const rInvalidBox = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      stats: {
        totalWords: 1,
        meanConfidence: 95,
        wordBoxes: [{ x0: 100, y0: 15, x1: 50, y1: 35 }],
      },
      residual: makeResidual([]),
      health: healthy,
    }),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rInvalidBox);

  // Missing boxes -> blocked!
  const rMissing = await processUnifiedObservation(baseInput(), {
    visualAdapter: makeVis({
      stats: {
        totalWords: 2,
        meanConfidence: 95,
        wordBoxes: [],
      },
      residual: makeResidual([]),
      health: healthy,
    }),
    accessibilityAdapter: makeA11y(),
  });
  assertAtomicBlocked(rMissing);
});

// --- P2-5: Separator-split identifier hardening ---

test('R2-7. Separator-split high-entropy secrets rejected while UUIDs and ordinary IDs pass', () => {
  const rejected = [
    'a1b2c3d4e5.f60718293a.4b5c6d7e8f', // dot-separated hex
    'a1b2c3d4-e5f60718-293a4b5c', // hyphen-separated hex (non-UUID)
    'Ab12Cd34Ef_Gh56Ij78Kl_Mn90Op12Qr', // underscore-separated base62
    'sk.live.1234567890abcdef', // dot-split credential prefix
  ];
  for (const val of rejected) {
    const check = validateSafeIdentifier(val, 'observationId');
    assert.equal(check.ok, false, `Expected rejected: ${val}`);
    if (!check.ok) {
      assert.equal(check.message.includes(val), false);
    }
  }

  const accepted = [
    '550e8400-e29b-41d4-a716-446655440000',
    'local-gateway-session-1',
    'obs_synth_ab12cd',
    'policy-v0.3-local',
    'stream:alpha.1',
    'session_A',
    'obs_001',
  ];
  for (const val of accepted) {
    assert.equal(validateSafeIdentifier(val, 'observationId').ok, true, `Expected accepted: ${val}`);
  }
});

// --- P2-6: Outer canonical snapshot wrapper validation ---

test('R2-8. Outer canonical snapshot wrapper rejects extra enumerable, non-enumerable, symbol, and inherited props', () => {
  const valid = createCanonicalPolicySnapshot(DEFAULT_PRIVACY_POLICY);
  assert.equal(valid.ok, true);
  if (!valid.ok) return;

  assert.equal(verifyCanonicalPolicySnapshot(valid.snapshot).ok, true);

  const extraEnum = { ...valid.snapshot, extraProp: 'nope' };
  assert.equal(verifyCanonicalPolicySnapshot(extraEnum).ok, false);

  const extraNonEnum = { ...valid.snapshot };
  Object.defineProperty(extraNonEnum, 'hidden', { value: true, enumerable: false });
  assert.equal(verifyCanonicalPolicySnapshot(extraNonEnum).ok, false);

  const withSymbol: Record<PropertyKey, unknown> = { ...valid.snapshot };
  withSymbol[Symbol('x')] = true;
  assert.equal(verifyCanonicalPolicySnapshot(withSymbol).ok, false);

  const inherited = Object.create(valid.snapshot);
  assert.equal(verifyCanonicalPolicySnapshot(inherited).ok, false);
});
