import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canExportUnifiedObservation,
  DEFAULT_PRIVACY_POLICY,
  enqueueOcrWorkWithControl,
  isSafePngDataUriFormat,
  isValidImageDimension,
  MAX_SANITIZED_IMAGE_DIMENSION,
  MAX_SANITIZED_PNG_BYTES,
  processUnifiedObservation,
  SessionGenerationRegistry,
  validateSanitizedPngDataUrl,
  validateSafeCapturedAt,
  validateSafeIdentifier,
  type AccessibilityEngineAdapter,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type OriginalOcrCoverageStats,
  type SourceImagePayload,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import {
  buildPngChunk,
  createValidTestPngBuffer,
  createValidTestPngDataUrl,
} from './helpers/pngFixture.ts';

const VALID_PNG_800X600_BUF = createValidTestPngBuffer(800, 600);
const VALID_PNG_800X600 = `data:image/png;base64,${VALID_PNG_800X600_BUF.toString('base64')}`;
const VALID_PNG_400X300 = createValidTestPngDataUrl(400, 300);

function makeImg(width = 800, height = 600): SourceImagePayload {
  return {
    fileName: 'synthetic.png',
    mimeType: 'image/png',
    fileSizeBytes: 512,
    width,
    height,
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
    sanitizedBlob: new Blob([new Uint8Array(VALID_PNG_800X600_BUF)], { type: 'image/png' }),
    sanitizedDataUrl: VALID_PNG_800X600,
    ...overrides,
  };
}

function makeResidual(words: string[] = ['Safe', 'Header'], conf = 95): OcrExtractionResult {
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
    meanConfidence: conf,
    totalWords: words.length,
    ocrDurationMs: 4,
  };
}

function makeVisAdapter(opts: {
  result?: Partial<EngineProcessingResult>;
  residual?: OcrExtractionResult;
  originalOcrStats?: OriginalOcrCoverageStats;
  healthCheck?: (signal?: AbortSignal) => Promise<{ healthy: boolean; detectedWords: number }>;
  resetWorker?: () => Promise<void> | void;
  resetWorkerForSignal?: (signal: AbortSignal) => Promise<void> | void;
  delayMs?: number;
} = {}): VisualEngineAdapter {
  return {
    async process(_s, snap, ctx) {
      if (opts.delayMs) await new Promise((r) => setTimeout(r, opts.delayMs));
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: makeVisResult(opts.result),
        ...(opts.originalOcrStats ? { originalOcrStats: opts.originalOcrStats } : {}),
      };
    },
    async runResidualOcr() {
      return opts.residual ?? makeResidual();
    },
    ...(opts.healthCheck ? { runOcrHealthCheck: opts.healthCheck } : {}),
    ...(opts.resetWorker ? { resetWorker: opts.resetWorker } : {}),
    ...(opts.resetWorkerForSignal ? { resetWorkerForSignal: opts.resetWorkerForSignal } : {}),
  };
}

function makeA11yAdapter(): AccessibilityEngineAdapter {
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
          verificationNote: 'Accessibility verified.',
          durationMs: 2,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          redactedCount: 0,
          nodesScanned: 1,
          fieldsScanned: 1,
          categoriesDetected: [],
          sanitizedTree: { id: 'root', role: 'document', name: 'Safe' },
        },
      };
    },
  };
}

function assertFailClosed(res: any, label: string, forbidden: string[] = []) {
  assert.equal(res.verified, false, `${label}: verified must be false`);
  assert.equal(res.exportable, false, `${label}: exportable must be false`);
  assert.equal(res.sanitizedImage, null, `${label}: sanitizedImage must be null`);
  assert.equal(res.sanitizedAccessibilityTree, null, `${label}: sanitizedAccessibilityTree must be null`);
  const dump = JSON.stringify(res);
  for (const s of forbidden) {
    assert.ok(!dump.includes(s), `${label}: leaked forbidden value "${s}"`);
  }
}

test('R3-1. Remote URL, blob, file, javascript, SVG, JPEG, and non-PNG data URIs are rejected', async () => {
  const attacks = [
    'https://attacker.example/exfil.png',
    'http://attacker.example/exfil.png',
    'blob:http://127.0.0.1:3000/abc-123',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
    'data:image/jpeg;base64,/9j/4AAQSkZJRg==',
    'data:image/png,raw-not-base64',
    ` ${VALID_PNG_800X600}`,
    `${VALID_PNG_800X600}\n`,
  ];

  for (const url of attacks) {
    assert.equal(isSafePngDataUriFormat(url), false, `format should reject: ${url}`);
    assert.equal(validateSanitizedPngDataUrl(url, 800, 600).ok, false, `validator should reject: ${url}`);

    const reg = new SessionGenerationRegistry();
    const res = await processUnifiedObservation(
      {
        sessionId: 'r3-url',
        observationId: 'obs-r3-url',
        capturedAt: '2026-12-22T10:00:00Z',
        policyVersion: 'v3',
        policy: DEFAULT_PRIVACY_POLICY,
        screenshot: makeImg(),
        accessibilityTree: { role: 'document' },
      },
      {
        sessionRegistry: reg,
        visualAdapter: makeVisAdapter({ result: { sanitizedDataUrl: url } }),
        accessibilityAdapter: makeA11yAdapter(),
      }
    );
    assertFailClosed(res, `url attack ${url}`, [url]);
    assert.equal(res.safeErrorMetadata?.code, 'INVALID_SANITIZED_IMAGE');
    assert.equal(canExportUnifiedObservation(res, reg), false);
  }
});

test('R3-2. Fake PNG, invalid base64, bad CRC, missing chunks, trailing bytes, and dimension mismatches fail closed', async () => {
  const realBuf = createValidTestPngBuffer(800, 600);
  const corruptCrc = Buffer.from(realBuf);
  corruptCrc[corruptCrc.length - 1] ^= 0xff; // Flip last byte of IEND CRC
  const trailingBytes = Buffer.concat([realBuf, Buffer.from([0xde, 0xad, 0xbe, 0xef])]);
  const fakeHeaderOnly = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
  const noIdatPng = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    buildPngChunk(
      'IHDR',
      Buffer.from([0, 0, 3, 0x20, 0, 0, 2, 0x58, 8, 6, 0, 0, 0]) // 800x600
    ),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);

  const invalidCases: Array<{ label: string; dataUrl: string; w: number; h: number }> = [
    { label: 'invalid base64 chars', dataUrl: 'data:image/png;base64,NOT!VALID@BASE64', w: 800, h: 600 },
    { label: 'unpadded base64', dataUrl: 'data:image/png;base64,abc', w: 800, h: 600 },
    { label: 'non-canonical padding bits', dataUrl: 'data:image/png;base64,AB==', w: 800, h: 600 },
    { label: 'fake non-PNG bytes', dataUrl: `data:image/png;base64,${Buffer.from('<html>evil</html>').toString('base64')}`, w: 800, h: 600 },
    { label: 'truncated PNG signature', dataUrl: `data:image/png;base64,${fakeHeaderOnly.toString('base64')}`, w: 800, h: 600 },
    { label: 'corrupt chunk CRC', dataUrl: `data:image/png;base64,${corruptCrc.toString('base64')}`, w: 800, h: 600 },
    { label: 'missing IDAT chunk', dataUrl: `data:image/png;base64,${noIdatPng.toString('base64')}`, w: 800, h: 600 },
    { label: 'trailing bytes after IEND', dataUrl: `data:image/png;base64,${trailingBytes.toString('base64')}`, w: 800, h: 600 },
    { label: 'dimension mismatch 400x300 vs 800x600', dataUrl: VALID_PNG_400X300, w: 800, h: 600 },
    { label: 'negative width', dataUrl: VALID_PNG_800X600, w: -800, h: 600 },
    { label: 'NaN height', dataUrl: VALID_PNG_800X600, w: 800, h: Number.NaN },
    { label: 'float width', dataUrl: VALID_PNG_800X600, w: 800.5, h: 600 },
    { label: 'oversized dimension', dataUrl: VALID_PNG_800X600, w: MAX_SANITIZED_IMAGE_DIMENSION + 1, h: 600 },
  ];

  for (const tc of invalidCases) {
    assert.equal(validateSanitizedPngDataUrl(tc.dataUrl, tc.w, tc.h).ok, false, tc.label);
    const res = await processUnifiedObservation(
      {
        sessionId: 'r3-png',
        observationId: 'obs-r3-png',
        capturedAt: '2026-12-22T10:00:00Z',
        policyVersion: 'v3',
        policy: DEFAULT_PRIVACY_POLICY,
        screenshot: makeImg(),
        accessibilityTree: { role: 'document' },
      },
      {
        visualAdapter: makeVisAdapter({
          result: { sanitizedDataUrl: tc.dataUrl, imageWidth: tc.w, imageHeight: tc.h },
        }),
        accessibilityAdapter: makeA11yAdapter(),
      }
    );
    assertFailClosed(res, tc.label);
    assert.equal(res.safeErrorMetadata?.code, 'INVALID_SANITIZED_IMAGE', tc.label);
  }

  // Also reject invalid/oversized Blob metadata
  assert.equal(isValidImageDimension(800), true);
  assert.equal(isValidImageDimension(0), false);
  const badBlobRes = await processUnifiedObservation(
    {
      sessionId: 'r3-blob',
      observationId: 'obs-r3-blob',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      visualAdapter: makeVisAdapter({
        result: { sanitizedBlob: new Blob(['x'], { type: 'text/html' }) },
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(badBlobRes, 'non-PNG blob MIME');
  assert.equal(badBlobRes.safeErrorMetadata?.code, 'INVALID_SANITIZED_IMAGE');

  // Verify oversized byte limit is strictly enforced
  const fakeHuge = 'data:image/png;base64,' + 'A'.repeat(Math.ceil((MAX_SANITIZED_PNG_BYTES + 4) / 3) * 4);
  assert.equal(validateSanitizedPngDataUrl(fakeHuge, 800, 600).ok, false);
});

test('R3-3. Cancelled OCR job waits for async worker reset before releasing FIFO slot to next job', async () => {
  let resetCompleted = false;
  let nextJobStartedDuringReset = false;
  let resetCalls = 0;

  const ctrlA = new AbortController();
  const jobA = enqueueOcrWorkWithControl(
    (sig) =>
      new Promise<string>((_resolve, reject) => {
        sig.addEventListener(
          'abort',
          () => reject(new Error('PROCESSING_CANCELLED: aborted')),
          { once: true }
        );
      }),
    {
      signal: ctrlA.signal,
      onResetWorker: async () => {
        resetCalls += 1;
        await new Promise((r) => setTimeout(r, 40));
        resetCompleted = true;
      },
    }
  );
  const pA = assert.rejects(jobA, /PROCESSING_CANCELLED/);

  const jobB = enqueueOcrWorkWithControl(async () => {
    if (!resetCompleted) nextJobStartedDuringReset = true;
    return 'B_OK';
  });

  await new Promise((r) => setTimeout(r, 10));
  ctrlA.abort();
  const [, bOut] = await Promise.all([pA, jobB]);

  assert.equal(bOut, 'B_OK');
  assert.equal(resetCalls, 1);
  assert.equal(resetCompleted, true);
  assert.equal(nextJobStartedDuringReset, false, 'next job must wait until async reset finishes');
});

test('R3-4. Signal-scoped worker reset prevents stale/cancelled run from killing a newer session worker', async () => {
  let globalResetCalls = 0;
  const signalResetCalls: AbortSignal[] = [];
  const reg = new SessionGenerationRegistry();

  const pTimeout = processUnifiedObservation(
    {
      sessionId: 'r3-sess-a',
      observationId: 'obs-r3-a',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
      timeoutMs: 25,
    },
    {
      sessionRegistry: reg,
      visualAdapter: makeVisAdapter({
        delayMs: 80,
        resetWorker: () => {
          globalResetCalls += 1;
        },
        resetWorkerForSignal: (sig) => {
          signalResetCalls.push(sig);
        },
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );

  // Concurrent independent session B must complete cleanly and stay exportable.
  const pSessB = processUnifiedObservation(
    {
      sessionId: 'r3-sess-b',
      observationId: 'obs-r3-b',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      sessionRegistry: reg,
      visualAdapter: makeVisAdapter({ delayMs: 5 }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );

  const [resA, resB] = await Promise.all([pTimeout, pSessB]);
  assertFailClosed(resA, 'timed out session A');
  assert.equal(resA.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.equal(globalResetCalls, 0, 'signal-scoped reset must be preferred over global resetWorker');
  assert.equal(signalResetCalls.length, 1);
  assert.equal(resB.verified, true);
  assert.equal(canExportUnifiedObservation(resB, reg), true);
  assert.equal(canExportUnifiedObservation(resA, reg), false);
});

test('R3-5. Zero-word OCR health-check timeout and cancellation fail closed without partial output', async () => {
  const reg = new SessionGenerationRegistry();
  const fullMaskStats: OriginalOcrCoverageStats = {
    totalWords: 1,
    meanConfidence: 95,
    wordBoxes: [{ x0: 10, y0: 10, x1: 500, y1: 60 }],
  };

  // Hung health check must time out cleanly.
  let resetFired = false;
  const timedOut = await processUnifiedObservation(
    {
      sessionId: 'r3-hc-to',
      observationId: 'obs-r3-hc-to',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
      timeoutMs: 35,
    },
    {
      sessionRegistry: reg,
      visualAdapter: makeVisAdapter({
        originalOcrStats: fullMaskStats,
        residual: makeResidual([], 0),
        healthCheck: () => new Promise(() => {}),
        resetWorkerForSignal: () => {
          resetFired = true;
        },
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(timedOut, 'health check timeout');
  assert.equal(timedOut.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.equal(timedOut.residualOcrVerification.passed, false);
  assert.equal(resetFired, true);
  assert.equal(reg.isCurrent('r3-hc-to', timedOut.generationId), false);
  assert.equal(canExportUnifiedObservation(timedOut, reg), false);

  // Cancellation during health check must also fail closed & invalidate session.
  const ctrl = new AbortController();
  const cancelledPromise = processUnifiedObservation(
    {
      sessionId: 'r3-hc-cancel',
      observationId: 'obs-r3-hc-cancel',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
      signal: ctrl.signal,
    },
    {
      sessionRegistry: reg,
      visualAdapter: makeVisAdapter({
        originalOcrStats: fullMaskStats,
        residual: makeResidual([], 0),
        healthCheck: () =>
          new Promise((resolve) => {
            setTimeout(() => resolve({ healthy: true, detectedWords: 3 }), 120);
          }),
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  setTimeout(() => ctrl.abort(), 15);
  const cancelled = await cancelledPromise;
  assertFailClosed(cancelled, 'health check cancel');
  assert.equal(cancelled.safeErrorMetadata?.code, 'PROCESSING_CANCELLED');
  assert.equal(reg.isCurrent('r3-hc-cancel', cancelled.generationId), false);
});

test('R3-6. Strict OCR confidence, coverage, malformed box, and unhealthy zero-word checks fail closed', async () => {
  const maskBox = { x0: 10, y0: 10, x1: 500, y1: 60 };

  // Low-confidence non-zero-word residual OCR
  const lowConf = await processUnifiedObservation(
    {
      sessionId: 'r3-cov',
      observationId: 'obs-r3-lowconf',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      visualAdapter: makeVisAdapter({
        residual: makeResidual(['blurry', 'text'], 22),
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(lowConf, 'low-confidence residual OCR');
  assert.equal(lowConf.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(lowConf.safeErrorMetadata?.code, 'VISUAL_RESIDUAL_OCR_LOW_CONFIDENCE');

  // Missing originalOcrStats on zero-word residual OCR
  const missingStats = await processUnifiedObservation(
    {
      sessionId: 'r3-cov',
      observationId: 'obs-r3-nostats',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      visualAdapter: makeVisAdapter({
        residual: makeResidual([], 0),
        healthCheck: async () => ({ healthy: true, detectedWords: 3 }),
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(missingStats, 'missing originalOcrStats');

  // Incomplete wordBoxes (count mismatch)
  const incompleteBoxes = await processUnifiedObservation(
    {
      sessionId: 'r3-cov',
      observationId: 'obs-r3-incomplete',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      visualAdapter: makeVisAdapter({
        originalOcrStats: { totalWords: 2, meanConfidence: 90, wordBoxes: [maskBox] },
        residual: makeResidual([], 0),
        healthCheck: async () => ({ healthy: true, detectedWords: 3 }),
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(incompleteBoxes, 'incomplete wordBoxes');

  // Invalid bounding-box dimensions (inverted x1 < x0)
  const invertedBox = await processUnifiedObservation(
    {
      sessionId: 'r3-cov',
      observationId: 'obs-r3-inverted',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      visualAdapter: makeVisAdapter({
        originalOcrStats: {
          totalWords: 1,
          meanConfidence: 90,
          wordBoxes: [{ x0: 200, y0: 10, x1: 100, y1: 60 }],
        },
        residual: makeResidual([], 0),
        healthCheck: async () => ({ healthy: true, detectedWords: 3 }),
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(invertedBox, 'inverted bbox');

  // Uncovered word box (coverage failure)
  const uncovered = await processUnifiedObservation(
    {
      sessionId: 'r3-cov',
      observationId: 'obs-r3-uncovered',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      visualAdapter: makeVisAdapter({
        originalOcrStats: {
          totalWords: 1,
          meanConfidence: 90,
          wordBoxes: [{ x0: 600, y0: 400, x1: 720, y1: 440 }],
        },
        residual: makeResidual([], 0),
        healthCheck: async () => ({ healthy: true, detectedWords: 3 }),
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(uncovered, 'uncovered word box');

  // Zero-word OCR health check returns unhealthy
  const unhealthy = await processUnifiedObservation(
    {
      sessionId: 'r3-cov',
      observationId: 'obs-r3-unhealthy',
      capturedAt: '2026-12-22T10:00:00Z',
      policyVersion: 'v3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(),
      accessibilityTree: { role: 'document' },
    },
    {
      visualAdapter: makeVisAdapter({
        originalOcrStats: { totalWords: 1, meanConfidence: 90, wordBoxes: [maskBox] },
        residual: makeResidual([], 0),
        healthCheck: async () => ({ healthy: false, detectedWords: 0 }),
      }),
      accessibilityAdapter: makeA11yAdapter(),
    }
  );
  assertFailClosed(unhealthy, 'unhealthy zero-word health check');
  assert.equal(unhealthy.residualOcrVerification.healthCheckPerformed, true);
  assert.equal(unhealthy.residualOcrVerification.healthCheckPassed, false);
});

test('R3-7. Strict ISO-8601 timestamp validation rejects 24:00:00Z and never echoes invalid timestamps', async () => {
  const invalidTimestamps = [
    '2026-12-22T24:00:00Z',
    '2026-12-22T25:10:00Z',
    '2026-12-22T12:60:00Z',
    '2026-12-22T12:00:60Z',
    '2026-13-01T10:00:00Z',
    '2026-00-10T10:00:00Z',
    '2026-02-31T10:00:00Z',
    '2026-12-22T10:00:00+24:00',
    '2026-12-22T10:00:00+05:60',
    '2026-12-22T10:00:00Z;secret@example.test',
  ];

  for (const ts of invalidTimestamps) {
    assert.equal(validateSafeCapturedAt(ts).ok, false, `should reject timestamp: ${ts}`);
    const res = await processUnifiedObservation(
      {
        sessionId: 'r3-ts',
        observationId: 'obs-r3-ts',
        capturedAt: ts,
        policyVersion: 'v3',
        policy: DEFAULT_PRIVACY_POLICY,
        screenshot: makeImg(),
        accessibilityTree: { role: 'document' },
      },
      {
        visualAdapter: makeVisAdapter(),
        accessibilityAdapter: makeA11yAdapter(),
      }
    );
    assertFailClosed(res, `invalid timestamp ${ts}`, [ts, 'secret@example.test']);
    assert.equal(res.capturedAt, '');
  }

  assert.equal(validateSafeCapturedAt('2026-12-22T23:59:59.123Z').ok, true);
  assert.equal(validateSafeCapturedAt('2026-12-22T00:00:00+05:30').ok, true);
});

test('R3-8. Strengthened sensitive identifier checks catch concatenated keywords, 20-char hex, and short high-entropy tokens', () => {
  const shouldReject = [
    'mySecret9911',
    'userPassword1',
    'apiKeyProdVal',
    'a1b2c3d4e5f60718293a4b5', // 23-char hex
    'a7K2mP9qR4xW1vN8', // 16-char 3-class high entropy with >=3 digits
    'eyJhbGciOiJIUzI1NiJ9', // JWT header prefix
    'ghr_1234567890abcdef',
    'github_pat_1234567890abcdef',
    'npm_AbCdEf1234567890',
    'hf_AbCdEf1234567890',
  ];
  for (const id of shouldReject) {
    assert.equal(validateSafeIdentifier(id, 'observationId').ok, false, `should reject: ${id}`);
  }

  const shouldAllow = [
    '550e8400-e29b-41d4-a716-446655440000',
    'local-gateway-session-1',
    'obs_synth_k92mxp',
    'policy-v0.3-local',
    'sessionAlphaBeta01',
    'prod-app-2026',
  ];
  for (const id of shouldAllow) {
    assert.equal(validateSafeIdentifier(id, 'sessionId').ok, true, `should allow: ${id}`);
  }
});
