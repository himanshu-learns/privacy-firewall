import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import test from 'node:test';
import {
  DEFAULT_PRIVACY_POLICY,
  enqueueOcrWorkWithControl,
  getOcrWorkerEpoch,
  getOcrWorkerState,
  isSafePngDataUriFormat,
  isValidImageDimension,
  LOCAL_OCR_ASSET_CONFIG,
  processUnifiedObservation,
  resolveLocalOcrWorkerOptions,
  terminateOcrWorker,
  terminateOcrWorkerIfEpoch,
  validateSafeCapturedAt,
  validateSafeIdentifier,
  validateSanitizedPngDataUrl,
  validateSanitizedPngDataUrlAsync,
  type AccessibilityEngineAdapter,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type OriginalOcrCoverageStats,
  type SourceImagePayload,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import { buildPngChunk, createValidTestPngBuffer } from './helpers/pngFixture.ts';

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const VALID_BUF_800X600 = createValidTestPngBuffer(800, 600);
const VALID_URL_800X600 = `data:image/png;base64,${VALID_BUF_800X600.toString('base64')}`;

function makeIhdr(width: number, height: number, bitDepth = 8, colorType = 6, interlace = 0): Buffer {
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

function toPngDataUrl(buf: Buffer): string {
  return `data:image/png;base64,${buf.toString('base64')}`;
}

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
    sanitizedBlob: new Blob([new Uint8Array(VALID_BUF_800X600)], { type: 'image/png' }),
    sanitizedDataUrl: VALID_URL_800X600,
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
    meanConfidence: words.length > 0 ? conf : 0,
    totalWords: words.length,
    ocrDurationMs: 5,
  };
}

function makeAdapters(opts?: {
  visualDelayMs?: number;
  residualDelayMs?: number;
  residualWords?: string[];
  originalOcrStats?: OriginalOcrCoverageStats;
  healthDelayMs?: number;
  visualResult?: Partial<EngineProcessingResult>;
  resetWorker?: () => Promise<void> | void;
  omitReset?: boolean;
}) {
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const visualAdapter: VisualEngineAdapter = {
    async process(_img, snapshot, ctx) {
      if (opts?.visualDelayMs) await sleep(opts.visualDelayMs);
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snapshot.fingerprint,
        result: makeVisResult(opts?.visualResult),
        ...(opts?.originalOcrStats ? { originalOcrStats: opts.originalOcrStats } : {}),
      };
    },
    async runResidualOcr() {
      if (opts?.residualDelayMs) await sleep(opts.residualDelayMs);
      return makeResidual(opts?.residualWords ?? ['Safe', 'Header']);
    },
    async runOcrHealthCheck() {
      if (opts?.healthDelayMs) await sleep(opts.healthDelayMs);
      return { healthy: true, detectedWords: 2 };
    },
    ...(opts?.omitReset ? {} : { resetWorker: opts?.resetWorker ?? (() => undefined) }),
  };

  const accessibilityAdapter: AccessibilityEngineAdapter = {
    process(_raw, snapshot, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snapshot.fingerprint,
        result: {
          status: 'completed',
          verificationStatus: 'VERIFIED',
          verified: true,
          exportable: true,
          verificationNote: 'A11y verified.',
          durationMs: 2,
          sanitizedTree: { id: 'root', role: 'document', name: 'Safe' },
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

  return { visualAdapter, accessibilityAdapter };
}

function makeBaseInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: 'sess-r4-check',
    observationId: 'obs-r4-001',
    capturedAt: '2026-12-22T12:00:00Z',
    policyVersion: 'policy-r4-v1',
    policy: { ...DEFAULT_PRIVACY_POLICY },
    screenshot: makeImg(),
    accessibilityTree: { role: 'document', name: 'Safe' },
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// R4-1 (F-01): Self-hosted Tesseract.js configuration & staged local assets
// ---------------------------------------------------------------------------
test('R4-1: LOCAL_OCR_ASSET_CONFIG uses pinned local paths with zero CDN URLs and staged assets exist', () => {
  assert.equal(LOCAL_OCR_ASSET_CONFIG.workerBlobURL, false);
  assert.equal(LOCAL_OCR_ASSET_CONFIG.gzip, true);
  assert.equal(LOCAL_OCR_ASSET_CONFIG.cacheMethod, 'none');
  assert.equal(LOCAL_OCR_ASSET_CONFIG.tesseractVersion, '7.0.0');
  assert.equal(LOCAL_OCR_ASSET_CONFIG.coreVersion, '7.0.0');
  assert.equal(LOCAL_OCR_ASSET_CONFIG.langDataVersion, '4.0.0_best_int');

  const resolved = resolveLocalOcrWorkerOptions('http://127.0.0.1:3000');
  assert.equal(resolved.workerPath, 'http://127.0.0.1:3000/tesseract/worker.min.js');
  assert.equal(resolved.corePath, 'http://127.0.0.1:3000/tesseract/core');
  assert.equal(resolved.langPath, 'http://127.0.0.1:3000/tesseract/lang-data');
  assert.equal(resolved.workerBlobURL, false);
  assert.equal(/cdn\.jsdelivr\.net|unpkg\.com|cdnjs|https:\/\/(?!127\.0\.0\.1)/i.test(JSON.stringify(resolved)), false);

  const root = process.cwd();
  assert.equal(existsSync(join(root, 'public/tesseract/worker.min.js')), true);
  assert.equal(existsSync(join(root, 'public/tesseract/core/tesseract-core-lstm.wasm')), true);
  assert.equal(existsSync(join(root, 'public/tesseract/core/tesseract-core-simd-lstm.wasm')), true);
  assert.equal(existsSync(join(root, 'public/tesseract/core/tesseract-core-relaxedsimd-lstm.wasm')), true);
  assert.equal(existsSync(join(root, 'public/tesseract/lang-data/eng.traineddata.gz')), true);
});

// ---------------------------------------------------------------------------
// R4-2 (F-02): PNG zlib IDAT decompression & ancillary metadata rejection
// ---------------------------------------------------------------------------
test('R4-2: rejects PNG with valid CRC but garbage non-zlib IDAT payload', async () => {
  const garbagePng = Buffer.concat([
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(4, 4)),
    buildPngChunk('IDAT', Buffer.from('not-a-valid-zlib-stream-at-all')),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  const url = toPngDataUrl(garbagePng);
  assert.equal(validateSanitizedPngDataUrl(url, 4, 4).ok, false);
  assert.equal((await validateSanitizedPngDataUrlAsync(url, 4, 4)).ok, false);
});

test('R4-2: rejects PNG with valid RFC 1950 zlib header but corrupted deflate body or wrong scanline length', async () => {
  // Valid zlib header (0x78 0x9c) with corrupt deflate body
  const corruptBody = Buffer.concat([Buffer.from([0x78, 0x9c]), Buffer.from([0xff, 0xff, 0xff, 0x00, 0x01, 0x02])]);
  const corruptPng = Buffer.concat([
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(4, 4)),
    buildPngChunk('IDAT', corruptBody),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  assert.equal((await validateSanitizedPngDataUrlAsync(toPngDataUrl(corruptPng), 4, 4)).ok, false);

  // Valid deflate stream that decompresses to fewer bytes than 4x4 RGBA requires
  const shortZlib = deflateSync(Buffer.alloc(8));
  const shortPng = Buffer.concat([
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(4, 4)),
    buildPngChunk('IDAT', shortZlib),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  const shortRes = await validateSanitizedPngDataUrlAsync(toPngDataUrl(shortPng), 4, 4);
  assert.equal(shortRes.ok, false);

  // Valid deflate stream that decompresses to MORE bytes than 4x4 RGBA permits
  const overZlib = deflateSync(Buffer.alloc((1 + 4 * 4) * 4 + 10));
  const overPng = Buffer.concat([
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(4, 4)),
    buildPngChunk('IDAT', overZlib),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  const overRes = await validateSanitizedPngDataUrlAsync(toPngDataUrl(overPng), 4, 4);
  assert.equal(overRes.ok, false);

  // Invalid PNG scanline filter byte (> 4)
  const badFilterRaw = Buffer.alloc((1 + 4 * 4) * 4);
  badFilterRaw[0] = 9;
  const badFilterPng = Buffer.concat([
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(4, 4)),
    buildPngChunk('IDAT', deflateSync(badFilterRaw)),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  const badFilterRes = await validateSanitizedPngDataUrlAsync(toPngDataUrl(badFilterPng), 4, 4);
  assert.equal(badFilterRes.ok, false);
});

test('R4-2: rejects PNG ancillary text/metadata chunks (tEXt, iTXt, zTXt, eXIf) and non-contiguous IDAT', async () => {
  const validScanlines = deflateSync(Buffer.alloc((1 + 4 * 4) * 4));
  const textChunks: Array<[string, Buffer]> = [
    ['tEXt', Buffer.from('Comment\0planted-secret-text')],
    ['iTXt', Buffer.from('Comment\0\0\0\0\0planted-secret-itxt')],
    ['zTXt', Buffer.concat([Buffer.from('Comment\0\0'), deflateSync(Buffer.from('secret'))])],
    ['eXIf', Buffer.from('Exif\0\0MM')],
  ];
  for (const [type, payload] of textChunks) {
    const png = Buffer.concat([
      PNG_SIG,
      buildPngChunk('IHDR', makeIhdr(4, 4)),
      buildPngChunk(type, payload),
      buildPngChunk('IDAT', validScanlines),
      buildPngChunk('IEND', Buffer.alloc(0)),
    ]);
    const res = await validateSanitizedPngDataUrlAsync(toPngDataUrl(png), 4, 4);
    assert.equal(res.ok, false, `Expected ${type} chunk to be rejected`);
  }

  // Non-contiguous IDAT chunks (pHYs placed between two IDAT chunks)
  const splitPoint = Math.max(2, Math.floor(validScanlines.length / 2));
  const phys = Buffer.alloc(9);
  const nonContig = Buffer.concat([
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(4, 4)),
    buildPngChunk('IDAT', validScanlines.subarray(0, splitPoint)),
    buildPngChunk('pHYs', phys),
    buildPngChunk('IDAT', validScanlines.subarray(splitPoint)),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  assert.equal((await validateSanitizedPngDataUrlAsync(toPngDataUrl(nonContig), 4, 4)).ok, false);

  // Valid PNG with safe sRGB chunk and valid zlib payload MUST pass
  const safeSrgbPng = Buffer.concat([
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(4, 4)),
    buildPngChunk('sRGB', Buffer.from([0])),
    buildPngChunk('IDAT', validScanlines),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ]);
  const okRes = await validateSanitizedPngDataUrlAsync(toPngDataUrl(safeSrgbPng), 4, 4);
  assert.equal(okRes.ok, true);
});

// ---------------------------------------------------------------------------
// R4-3 (F-03): Blob and DataURL byte equality verification
// ---------------------------------------------------------------------------
test('R4-3: rejects HTML disguised as image/png Blob and mismatched PNG Blob bytes', async () => {
  const { visualAdapter, accessibilityAdapter } = makeAdapters({
    visualResult: {
      sanitizedDataUrl: VALID_URL_800X600,
      sanitizedBlob: new Blob(['<html>fake png</html>'], { type: 'image/png' }),
    },
  });
  const fakeBlobRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter,
    accessibilityAdapter,
  });
  assert.equal(fakeBlobRes.verified, false);
  assert.equal(fakeBlobRes.exportable, false);
  assert.equal(fakeBlobRes.sanitizedImage, null);
  assert.equal(fakeBlobRes.safeErrorMetadata?.code, 'INVALID_SANITIZED_IMAGE');

  // Valid PNG of DIFFERENT dimensions/bytes paired with valid 800x600 DataURL
  const wrongPngBuf = createValidTestPngBuffer(400, 300);
  const { visualAdapter: va2, accessibilityAdapter: aa2 } = makeAdapters({
    visualResult: {
      sanitizedDataUrl: VALID_URL_800X600,
      sanitizedBlob: new Blob([new Uint8Array(wrongPngBuf)], { type: 'image/png' }),
    },
  });
  const mismatchRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: va2,
    accessibilityAdapter: aa2,
  });
  assert.equal(mismatchRes.verified, false);
  assert.equal(mismatchRes.exportable, false);
  assert.equal(mismatchRes.sanitizedImage, null);
  assert.equal(mismatchRes.safeErrorMetadata?.code, 'INVALID_SANITIZED_IMAGE');
});

test('R4-3: published sanitizedImage.blob is derived from validated bytes, not raw adapter Blob', async () => {
  const { visualAdapter, accessibilityAdapter } = makeAdapters();
  const ok = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter,
    accessibilityAdapter,
  });
  assert.equal(ok.verified, true);
  assert.ok(ok.sanitizedImage?.blob);
  const outBytes = Buffer.from(await ok.sanitizedImage!.blob.arrayBuffer());
  assert.equal(outBytes.equals(VALID_BUF_800X600), true);
  assert.equal(ok.sanitizedImage!.blob.type, 'image/png');
});

// ---------------------------------------------------------------------------
// R4-4 (F-04): Single shared cumulative timeout deadline across all stages
// ---------------------------------------------------------------------------
test('R4-4: enforces one shared deadline across visual, residual OCR, and health check stages', async () => {
  const { visualAdapter, accessibilityAdapter } = makeAdapters({
    visualDelayMs: 40,
    residualDelayMs: 40,
    healthDelayMs: 40,
  });
  const start = Date.now();
  const res = await processUnifiedObservation(makeBaseInput({ timeoutMs: 70 }), {
    visualAdapter,
    accessibilityAdapter,
  });
  const elapsed = Date.now() - start;

  assert.equal(res.verified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.ok(elapsed < 180, `Expected cumulative deadline enforcement; got ${elapsed}ms`);
});

// ---------------------------------------------------------------------------
// R4-5 (F-05): Bounded reset timeout prevents FIFO deadlock & tracks epochs
// ---------------------------------------------------------------------------
test('R4-5: permanently hung onResetWorker times out, notifies quarantine, and unblocks queued FIFO jobs', async () => {
  const ctrlA = new AbortController();
  let timedOutNotified = false;
  let cRan = false;

  const pA = enqueueOcrWorkWithControl(
    async () => new Promise<string>(() => undefined),
    {
      signal: ctrlA.signal,
      resetTimeoutMs: 40,
      onResetWorker: () => new Promise<void>(() => undefined), // hangs forever
      onResetTimeout: () => {
        timedOutNotified = true;
      },
    }
  );

  await new Promise((r) => setTimeout(r, 15));
  ctrlA.abort();

  const pB = enqueueOcrWorkWithControl(async () => {
    cRan = true;
    return 'recovered';
  });

  const bResult = await Promise.race([
    pB,
    new Promise<string>((_, rej) => setTimeout(() => rej(new Error('FIFO deadlocked')), 500)),
  ]);
  assert.equal(bResult, 'recovered');
  assert.equal(cRan, true);
  assert.equal(timedOutNotified, true);
  // Prevent unhandled rejection from forever-pending pA (wait not needed)
  void pA.catch(() => undefined);
});

test('R4-5: worker epoch isolation prevents concurrent terminateOcrWorkerIfEpoch race', async () => {
  const initialEpoch = getOcrWorkerEpoch();
  assert.equal(getOcrWorkerState(), 'idle');
  await Promise.all([
    terminateOcrWorker({ timeoutMs: 50 }),
    terminateOcrWorkerIfEpoch(initialEpoch, { timeoutMs: 50 }),
  ]);
  assert.equal(getOcrWorkerEpoch(), initialEpoch + 1);
  assert.equal(getOcrWorkerState(), 'idle');
});

// ---------------------------------------------------------------------------
// R4-6 (F-06): Timeout classification triggers reset BEFORE building message
// ---------------------------------------------------------------------------
test('R4-6: residual OCR timeout message accurately states worker reset triggered', async () => {
  let resetCalls = 0;
  const { visualAdapter, accessibilityAdapter } = makeAdapters({
    visualDelayMs: 5,
    residualDelayMs: 120,
    resetWorker: () => {
      resetCalls += 1;
    },
  });
  const res = await processUnifiedObservation(makeBaseInput({ timeoutMs: 50 }), {
    visualAdapter,
    accessibilityAdapter,
  });
  assert.equal(res.verified, false);
  assert.equal(res.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.equal(resetCalls, 1);
  assert.match(res.safeErrorMetadata!.message, /OCR worker reset triggered/i);
  assert.doesNotMatch(res.safeErrorMetadata!.message, /non-abortable task/i);
});

test('R4-6: residual health check timeout message accurately states worker reset triggered', async () => {
  let resetCalls = 0;
  const { visualAdapter, accessibilityAdapter } = makeAdapters({
    visualDelayMs: 5,
    residualDelayMs: 5,
    residualWords: [],
    originalOcrStats: {
      totalWords: 1,
      meanConfidence: 95,
      wordBoxes: [{ x0: 20, y0: 20, x1: 200, y1: 50 }],
    },
    healthDelayMs: 120,
    resetWorker: () => {
      resetCalls += 1;
    },
  });
  const res = await processUnifiedObservation(makeBaseInput({ timeoutMs: 50 }), {
    visualAdapter,
    accessibilityAdapter,
  });
  assert.equal(res.verified, false);
  assert.equal(res.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.equal(resetCalls, 1);
  assert.match(res.safeErrorMetadata!.message, /OCR worker reset triggered/i);
  assert.doesNotMatch(res.safeErrorMetadata!.message, /non-abortable task/i);
});

// ---------------------------------------------------------------------------
// R4-7 (F-07): False-positive substring fix while keeping secret detection
// ---------------------------------------------------------------------------
test('R4-7: allows benign English identifiers secretary-notes-1, secretariat-doc-2, cupbearer-id', () => {
  for (const id of ['secretary-notes-1', 'secretariat-doc-2', 'cupbearer-id', 'mySecretaryNotes']) {
    const res = validateSafeIdentifier(id, 'observationId');
    assert.equal(res.ok, true, `Expected benign identifier to pass: ${id}`);
  }
});

test('R4-7: still rejects genuine concatenated and prefixed secret identifiers', () => {
  for (const id of [
    'mySecret9911',
    'userPassword1',
    'apiKeyProdVal',
    'clientSecretVal',
    'bearerToken1',
    'myBearerToken',
    'authTokenX',
    'privateKey1',
    'bearer-abc123',
  ]) {
    const res = validateSafeIdentifier(id, 'observationId');
    assert.equal(res.ok, false, `Expected secret-like identifier to be rejected: ${id}`);
  }
});

// ---------------------------------------------------------------------------
// R4-8 (F-08): Canonical base64 & PNG signature in fast format check
// ---------------------------------------------------------------------------
test('R4-8: isSafePngDataUriFormat rejects non-canonical padding, short strings, and non-PNG magic bytes', () => {
  assert.equal(isSafePngDataUriFormat('data:image/png;base64,AB=='), false);
  assert.equal(isSafePngDataUriFormat(`data:image/png;base64,${Buffer.from('GIF89a' + 'x'.repeat(60)).toString('base64')}`), false);
  // Valid PNG signature, non-canonical trailing padding bit (flip unused bit before '==')
  const nonCanon = VALID_URL_800X600.endsWith('==')
    ? VALID_URL_800X600.slice(0, -3) + 'B=='
    : VALID_URL_800X600.slice(0, -2) + 'B=';
  if (nonCanon !== VALID_URL_800X600 && VALID_URL_800X600.includes('=')) {
    assert.equal(isSafePngDataUriFormat(nonCanon), false);
  }
  assert.equal(isSafePngDataUriFormat(VALID_URL_800X600), true);
});

// ---------------------------------------------------------------------------
// R4-9 (F-09): ComparisonViewport guards sanitizedDataUrl & dimensions
// ---------------------------------------------------------------------------
test('R4-9: ComparisonViewport guards sanitized <img> rendering with isSafePngDataUriFormat and dimension checks', () => {
  const src = readFileSync(join(process.cwd(), 'src/components/ComparisonViewport.tsx'), 'utf8');
  assert.match(src, /isSafePngDataUriFormat\(result\.sanitizedDataUrl\)/);
  assert.match(src, /isValidImageDimension\(result\.imageWidth\)/);
  assert.match(src, /isValidImageDimension\(result\.imageHeight\)/);
  assert.equal(isValidImageDimension(800), true);
  assert.equal(isValidImageDimension(0), false);
});

// ---------------------------------------------------------------------------
// R4-10 (F-10): Real-world RFC 3339 timezone offset policy (-12:00..+14:00)
// ---------------------------------------------------------------------------
test('R4-10: validateSafeCapturedAt accepts -12:00..+14:00 and rejects out-of-range offsets without echoing', () => {
  assert.equal(validateSafeCapturedAt('2026-12-22T12:00:00Z').ok, true);
  assert.equal(validateSafeCapturedAt('2026-12-22T12:00:00+14:00').ok, true);
  assert.equal(validateSafeCapturedAt('2026-12-22T12:00:00-12:00').ok, true);
  assert.equal(validateSafeCapturedAt('2026-12-22T12:00:00+05:30').ok, true);
  assert.equal(validateSafeCapturedAt('2026-12-22T12:00:00-08:00').ok, true);

  for (const bad of [
    '2026-12-22T12:00:00+23:59',
    '2026-12-22T12:00:00+14:30',
    '2026-12-22T12:00:00+15:00',
    '2026-12-22T12:00:00-13:00',
    '2026-12-22T12:00:00-23:00',
  ]) {
    const res = validateSafeCapturedAt(bad);
    assert.equal(res.ok, false, `Expected invalid offset to be rejected: ${bad}`);
    if (!res.ok) {
      assert.equal(res.message.includes(bad), false);
    }
  }
});
