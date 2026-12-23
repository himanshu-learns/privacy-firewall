import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import test from 'node:test';
import {
  DEFAULT_OCR_INIT_TIMEOUT_MS,
  DEFAULT_PRIVACY_POLICY,
  enqueueOcrWorkWithControl,
  getOcrWorkerEpoch,
  hasActiveOcrWorkerOrInit,
  initializeOcrWorkerWithControl,
  LOCAL_OCR_ASSET_CONFIG,
  processUnifiedObservation,
  resolveLocalOcrWorkerOptions,
  SessionGenerationRegistry,
  terminateOcrWorkerIfEpoch,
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
import { buildPngChunk } from './helpers/pngFixture.ts';

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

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

function bytesPerPixel(colorType: number, bitDepth: number): number {
  const channels =
    colorType === 0
      ? 1
      : colorType === 2
        ? 3
        : colorType === 3
          ? 1
          : colorType === 4
            ? 2
            : 4;
  return (channels * bitDepth) / 8;
}

function makeRawScanlines(width: number, height: number, colorType: number, bitDepth = 8): Buffer {
  const rowBytes = Math.ceil(width * bytesPerPixel(colorType, bitDepth));
  return Buffer.alloc((rowBytes + 1) * height, 0);
}

function makeAdam7Scanlines(width: number, height: number, colorType: number, bitDepth = 8): Buffer {
  const bpp = bytesPerPixel(colorType, bitDepth);
  const startX = [0, 4, 0, 2, 0, 1, 0];
  const startY = [0, 0, 4, 0, 2, 0, 1];
  const stepX = [8, 8, 4, 4, 2, 2, 1];
  const stepY = [8, 8, 8, 4, 4, 2, 2];
  let total = 0;
  for (let p = 0; p < 7; p++) {
    const pw = width > startX[p] ? Math.floor((width - startX[p] + stepX[p] - 1) / stepX[p]) : 0;
    const ph = height > startY[p] ? Math.floor((height - startY[p] + stepY[p] - 1) / stepY[p]) : 0;
    if (pw > 0 && ph > 0) {
      total += (Math.ceil(pw * bpp) + 1) * ph;
    }
  }
  return Buffer.alloc(total, 0);
}

function buildPngDataUrl(
  chunks: Array<{ type: string; data: Buffer }>,
  ihdrOpts: { width?: number; height?: number; bitDepth?: number; colorType?: number; interlace?: number } = {},
  preIdat: Array<{ type: string; data: Buffer }> = [],
  postIdat: Array<{ type: string; data: Buffer }> = []
): string {
  const width = ihdrOpts.width ?? 4;
  const height = ihdrOpts.height ?? 4;
  const bitDepth = ihdrOpts.bitDepth ?? 8;
  const colorType = ihdrOpts.colorType ?? 6;
  const interlace = ihdrOpts.interlace ?? 0;

  if (chunks.length > 0) {
    const bufs = [PNG_SIG, ...chunks.map((c) => buildPngChunk(c.type, c.data))];
    return `data:image/png;base64,${Buffer.concat(bufs).toString('base64')}`;
  }

  const raw =
    interlace === 1
      ? makeAdam7Scanlines(width, height, colorType, bitDepth)
      : makeRawScanlines(width, height, colorType, bitDepth);
  const idat = deflateSync(raw);

  const bufs: Buffer[] = [
    PNG_SIG,
    buildPngChunk('IHDR', makeIhdr(width, height, bitDepth, colorType, interlace)),
    ...preIdat.map((c) => buildPngChunk(c.type, c.data)),
    buildPngChunk('IDAT', idat),
    ...postIdat.map((c) => buildPngChunk(c.type, c.data)),
    buildPngChunk('IEND', Buffer.alloc(0)),
  ];
  return `data:image/png;base64,${Buffer.concat(bufs).toString('base64')}`;
}

function makeImg(width = 4, height = 4): SourceImagePayload {
  return {
    fileName: 'synthetic.png',
    mimeType: 'image/png',
    fileSizeBytes: 256,
    width,
    height,
    isSyntheticExample: true,
    sourceCanvas: {} as HTMLCanvasElement,
    previewDataUrl: 'data:image/png;base64,AAAA',
  };
}

function makeVisResult(width = 4, height = 4): EngineProcessingResult {
  return {
    status: 'completed',
    verificationStatus: 'VERIFIED',
    verified: true,
    verificationNote: 'Visual verified.',
    imageWidth: width,
    imageHeight: height,
    durationMs: 5,
    ocrDurationMs: 4,
    ocrMeanConfidence: 95,
    totalWordsScanned: 4,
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
        tokenLength: 18,
        bbox: { x0: 0, y0: 0, x1: width, y1: height },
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
    sanitizedDataUrl: '',
    sanitizedBlob: new Blob(),
  };
}

function makeCoverage(width = 4, height = 4): OriginalOcrCoverageStats {
  return {
    totalWords: 1,
    meanConfidence: 95,
    wordBoxes: [{ x0: 0, y0: 0, x1: width, y1: height }],
  };
}

function makeNonEmptyOcr(): OcrExtractionResult {
  return {
    lines: [
      {
        text: 'safe text only',
        confidence: 95,
        bbox: { x0: 0, y0: 0, x1: 4, y1: 4 },
        words: [
          {
            text: 'safe',
            confidence: 95,
            bbox: { x0: 0, y0: 0, x1: 2, y1: 2 },
            symbols: [],
          },
          {
            text: 'text',
            confidence: 95,
            bbox: { x0: 2, y0: 0, x1: 4, y1: 2 },
            symbols: [],
          },
        ],
      },
    ],
    meanConfidence: 95,
    totalWords: 2,
    ocrDurationMs: 2,
  };
}

const VALID_PNG_4X4_URL = buildPngDataUrl([], { width: 4, height: 4, colorType: 6, bitDepth: 8 });
const VALID_PNG_4X4_BYTES = Buffer.from(VALID_PNG_4X4_URL.slice('data:image/png;base64,'.length), 'base64');

function makeDefaultA11yAdapter(): AccessibilityEngineAdapter {
  return {
    process: (_raw, snapshot, ctx) => ({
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
    }),
  };
}

async function assertSyncAndAsyncMatch(dataUrl: string, w: number, h: number, expectedOk: boolean, label: string) {
  const syncRes = validateSanitizedPngDataUrl(dataUrl, w, h);
  const asyncRes = await validateSanitizedPngDataUrlAsync(dataUrl, w, h);
  assert.equal(syncRes.ok, expectedOk, `${label} (sync): expected ok=${expectedOk}, got ${JSON.stringify(syncRes)}`);
  assert.equal(asyncRes.ok, expectedOk, `${label} (async): expected ok=${expectedOk}, got ${JSON.stringify(asyncRes)}`);
}

// ---------------------------------------------------------------------------
// R4.1-01: Strict PNG Ancillary Chunk Validation
// ---------------------------------------------------------------------------
test('R4.1-01: rejects malformed sRGB, gAMA, cHRM, pHYs, bKGD, tRNS, duplicates, ordering, and invalid PLTE', async () => {
  // sRGB invalid length
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'sRGB', data: Buffer.from([0, 1]) }]),
    4,
    4,
    false,
    'sRGB wrong length'
  );
  // sRGB invalid intent
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'sRGB', data: Buffer.from([4]) }]),
    4,
    4,
    false,
    'sRGB invalid intent'
  );
  // duplicate sRGB
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [
      { type: 'sRGB', data: Buffer.from([0]) },
      { type: 'sRGB', data: Buffer.from([0]) },
    ]),
    4,
    4,
    false,
    'duplicate sRGB'
  );
  // sRGB after IDAT
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [], [{ type: 'sRGB', data: Buffer.from([0]) }]),
    4,
    4,
    false,
    'sRGB after IDAT'
  );

  // gAMA invalid length & zero value
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'gAMA', data: Buffer.from([0, 1]) }]),
    4,
    4,
    false,
    'gAMA wrong length'
  );
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'gAMA', data: Buffer.alloc(4, 0) }]),
    4,
    4,
    false,
    'gAMA zero value'
  );
  // duplicate gAMA
  const validGama = Buffer.alloc(4);
  validGama.writeUInt32BE(45455, 0);
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [
      { type: 'gAMA', data: validGama },
      { type: 'gAMA', data: validGama },
    ]),
    4,
    4,
    false,
    'duplicate gAMA'
  );

  // cHRM invalid length & out-of-range value
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'cHRM', data: Buffer.alloc(28, 1) }]),
    4,
    4,
    false,
    'cHRM wrong length'
  );
  const badChrm = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) badChrm.writeUInt32BE(i === 0 ? 100_001 : 30_000, i * 4);
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'cHRM', data: badChrm }]),
    4,
    4,
    false,
    'cHRM value > 100000'
  );

  // pHYs invalid unit & zero ppu
  const badPhysUnit = Buffer.alloc(9);
  badPhysUnit.writeUInt32BE(2835, 0);
  badPhysUnit.writeUInt32BE(2835, 4);
  badPhysUnit[8] = 2;
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'pHYs', data: badPhysUnit }]),
    4,
    4,
    false,
    'pHYs invalid unit'
  );
  const badPhysZero = Buffer.alloc(9);
  badPhysZero.writeUInt32BE(0, 0);
  badPhysZero.writeUInt32BE(2835, 4);
  badPhysZero[8] = 1;
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], {}, [{ type: 'pHYs', data: badPhysZero }]),
    4,
    4,
    false,
    'pHYs zero ppu'
  );

  // bKGD malformed length & out-of-range sample
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], { colorType: 6, bitDepth: 8 }, [{ type: 'bKGD', data: Buffer.alloc(2, 0) }]),
    4,
    4,
    false,
    'bKGD RGB wrong length'
  );
  const badBkgd = Buffer.alloc(6);
  badBkgd.writeUInt16BE(256, 0);
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], { colorType: 6, bitDepth: 8 }, [{ type: 'bKGD', data: badBkgd }]),
    4,
    4,
    false,
    'bKGD RGB sample > maxSample'
  );
  // bKGD indexed before PLTE
  await assertSyncAndAsyncMatch(
    buildPngDataUrl(
      [],
      { colorType: 3, bitDepth: 8 },
      [
        { type: 'bKGD', data: Buffer.from([0]) },
        { type: 'PLTE', data: Buffer.from([0, 0, 0, 255, 255, 255]) },
      ]
    ),
    4,
    4,
    false,
    'bKGD before PLTE'
  );

  // tRNS prohibited on alpha colorType 6 and 4
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], { colorType: 6, bitDepth: 8 }, [{ type: 'tRNS', data: Buffer.alloc(6, 0) }]),
    4,
    4,
    false,
    'tRNS on RGBA'
  );
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], { colorType: 4, bitDepth: 8 }, [{ type: 'tRNS', data: Buffer.alloc(2, 0) }]),
    4,
    4,
    false,
    'tRNS on gray+alpha'
  );
  // tRNS indexed exceeding PLTE entries
  await assertSyncAndAsyncMatch(
    buildPngDataUrl(
      [],
      { colorType: 3, bitDepth: 8 },
      [
        { type: 'PLTE', data: Buffer.from([0, 0, 0, 255, 255, 255]) },
        { type: 'tRNS', data: Buffer.from([255, 128, 0]) },
      ]
    ),
    4,
    4,
    false,
    'tRNS exceeds PLTE'
  );

  // PLTE prohibited on grayscale (colorType 0 and 4)
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], { colorType: 0, bitDepth: 8 }, [{ type: 'PLTE', data: Buffer.from([0, 0, 0]) }]),
    4,
    4,
    false,
    'PLTE on grayscale 0'
  );
  await assertSyncAndAsyncMatch(
    buildPngDataUrl([], { colorType: 4, bitDepth: 8 }, [{ type: 'PLTE', data: Buffer.from([0, 0, 0]) }]),
    4,
    4,
    false,
    'PLTE on grayscale+alpha 4'
  );
  // PLTE exceeding indexed bit depth (ct=3, bd=1 allows max 2 entries)
  await assertSyncAndAsyncMatch(
    buildPngDataUrl(
      [],
      { colorType: 3, bitDepth: 1 },
      [{ type: 'PLTE', data: Buffer.from([0, 0, 0, 128, 128, 128, 255, 255, 255]) }]
    ),
    4,
    4,
    false,
    'PLTE exceeds bitDepth=1 max entries'
  );
  // duplicate PLTE
  await assertSyncAndAsyncMatch(
    buildPngDataUrl(
      [],
      { colorType: 3, bitDepth: 8 },
      [
        { type: 'PLTE', data: Buffer.from([0, 0, 0]) },
        { type: 'PLTE', data: Buffer.from([255, 255, 255]) },
      ]
    ),
    4,
    4,
    false,
    'duplicate PLTE'
  );
});

test('R4.1-01: accepts valid ancillary chunks (sRGB, gAMA, cHRM, pHYs, bKGD, tRNS) and Adam7 PNGs', async () => {
  const validGama = Buffer.alloc(4);
  validGama.writeUInt32BE(45455, 0);
  const validChrm = Buffer.alloc(32);
  [31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000].forEach((v, i) =>
    validChrm.writeUInt32BE(v, i * 4)
  );
  const validPhys = Buffer.alloc(9);
  validPhys.writeUInt32BE(2835, 0);
  validPhys.writeUInt32BE(2835, 4);
  validPhys[8] = 1;
  const validBkgdRgb = Buffer.alloc(6);
  validBkgdRgb.writeUInt16BE(255, 0);
  validBkgdRgb.writeUInt16BE(255, 2);
  validBkgdRgb.writeUInt16BE(255, 4);

  const validRgbaUrl = buildPngDataUrl(
    [],
    { width: 4, height: 4, colorType: 6, bitDepth: 8 },
    [
      { type: 'sRGB', data: Buffer.from([0]) },
      { type: 'gAMA', data: validGama },
      { type: 'cHRM', data: validChrm },
      { type: 'pHYs', data: validPhys },
      { type: 'bKGD', data: validBkgdRgb },
    ]
  );
  await assertSyncAndAsyncMatch(validRgbaUrl, 4, 4, true, 'valid RGBA with ancillary chunks');

  const validIndexedUrl = buildPngDataUrl(
    [],
    { width: 4, height: 4, colorType: 3, bitDepth: 8 },
    [
      { type: 'PLTE', data: Buffer.from([0, 0, 0, 255, 255, 255]) },
      { type: 'bKGD', data: Buffer.from([1]) },
      { type: 'tRNS', data: Buffer.from([0, 255]) },
    ]
  );
  await assertSyncAndAsyncMatch(validIndexedUrl, 4, 4, true, 'valid indexed with PLTE/bKGD/tRNS');

  const validAdam7Url = buildPngDataUrl([], {
    width: 9,
    height: 9,
    colorType: 6,
    bitDepth: 8,
    interlace: 1,
  });
  await assertSyncAndAsyncMatch(validAdam7Url, 9, 9, true, 'valid Adam7 PNG');
});

// ---------------------------------------------------------------------------
// R4.1-02: Abortable and Timeout-Bounded OCR Worker Initialization
// ---------------------------------------------------------------------------
test('R4.1-02: worker init config has zero CDN URLs and defines finite default timeout', () => {
  assert.ok(DEFAULT_OCR_INIT_TIMEOUT_MS > 0 && Number.isFinite(DEFAULT_OCR_INIT_TIMEOUT_MS));
  const opts = resolveLocalOcrWorkerOptions('https://app.example.local');
  assert.equal(opts.workerPath, 'https://app.example.local/tesseract/worker.min.js');
  assert.equal(opts.corePath, 'https://app.example.local/tesseract/core');
  assert.equal(opts.langPath, 'https://app.example.local/tesseract/lang-data');
  assert.equal(opts.workerBlobURL, false);
  assert.equal(LOCAL_OCR_ASSET_CONFIG.tesseractVersion, '7.0.0');
  for (const val of Object.values(opts)) {
    if (typeof val === 'string') {
      assert.equal(val.includes('jsdelivr'), false);
      assert.equal(val.includes('unpkg'), false);
      assert.equal(val.includes('fonts.'), false);
    }
  }
});

test('R4.1-02: initializeOcrWorkerWithControl supports abort, timeout, late disposal, failure, and recovery', async () => {
  // 1. Failing init (e.g., 404 worker fetch)
  await assert.rejects(
    () =>
      initializeOcrWorkerWithControl(
        async () => {
          throw new Error('404 Not Found');
        },
        { timeoutMs: 200 }
      ),
    /404 Not Found/
  );

  // 2. Abort during hung init
  const ac = new AbortController();
  let cancelReason: string | null = null;
  let lateDisposed = false;
  let resolveHung!: (w: { id: string; terminate: () => Promise<void> }) => void;

  const hungInit = initializeOcrWorkerWithControl(
    () =>
      new Promise<{ id: string; terminate: () => Promise<void> }>((resolve) => {
        resolveHung = resolve;
      }),
    {
      signal: ac.signal,
      timeoutMs: 500,
      onCancelOrTimeout: (r) => {
        cancelReason = r;
      },
      disposeLateWorker: async (w) => {
        lateDisposed = true;
        await w.terminate();
      },
    }
  );
  setTimeout(() => ac.abort(), 20);
  await assert.rejects(() => hungInit, /PROCESSING_CANCELLED/);
  assert.equal(cancelReason, 'cancelled');

  // Late worker resolves after abort — must be disposed, never reused
  let terminateCalled = false;
  resolveHung({
    id: 'stale',
    terminate: async () => {
      terminateCalled = true;
    },
  });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(lateDisposed, true);
  assert.equal(terminateCalled, true);

  // 3. Init timeout
  let timeoutReason: string | null = null;
  const timedOutInit = initializeOcrWorkerWithControl(
    () => new Promise(() => {}),
    {
      timeoutMs: 30,
      onCancelOrTimeout: (r) => {
        timeoutReason = r;
      },
    }
  );
  await assert.rejects(() => timedOutInit, /PROCESSING_TIMEOUT/);
  assert.equal(timeoutReason, 'timed_out');

  // 4. Late rejection after timeout must not cause unhandled rejection
  let rejectLate!: (e: Error) => void;
  const lateRejectInit = initializeOcrWorkerWithControl(
    () =>
      new Promise((_, reject) => {
        rejectLate = reject;
      }),
    { timeoutMs: 25 }
  );
  await assert.rejects(() => lateRejectInit, /PROCESSING_TIMEOUT/);
  rejectLate(new Error('late boom'));
  await new Promise((r) => setTimeout(r, 10));

  // 5. Concurrent multi-session init and recovery after failure
  const [wA, wB] = await Promise.all([
    initializeOcrWorkerWithControl(async () => ({ id: 'fresh-A' }), { timeoutMs: 200 }),
    initializeOcrWorkerWithControl(async () => ({ id: 'fresh-B' }), { timeoutMs: 200 }),
  ]);
  assert.equal(wA.id, 'fresh-A');
  assert.equal(wB.id, 'fresh-B');
});

// ---------------------------------------------------------------------------
// R4.1-03: Concatenated Secret-Keyword Identifier Detection
// ---------------------------------------------------------------------------
test('R4.1-03: allows documented benign identifiers and rejects concatenated/sibling secret identifiers', () => {
  const allowed = [
    'secretary-notes-1',
    'secretariat-doc-2',
    'cupbearer-id',
    'mySecretaryNotes',
    '550e8400-e29b-41d4-a716-446655440000',
    'session-billing-v03',
    'obs_2026_alpha',
  ];
  for (const id of allowed) {
    const res = validateSafeIdentifier(id, 'sessionId');
    assert.equal(res.ok, true, `Expected benign identifier to PASS: ${id} (got ${JSON.stringify(res)})`);
  }

  const rejected = [
    'mySecret9911',
    'userPassword1',
    'apiKeyProdVal',
    'bearerToken1',
    'privateKey1',
    'cupbearer-userbearer99',
    'cupbearer-mybearer123',
    'secretly1234',
    'secretive-val-99',
    'secreted-key-1',
    'secretary-pass1',
    'secretary99',
    'secretariat-99',
    'sécure-id-1', // Unicode rejection
    'session-κey-1', // Unicode rejection
  ];
  for (const id of rejected) {
    const res = validateSafeIdentifier(id, 'sessionId');
    assert.equal(res.ok, false, `Expected sensitive/unsafe identifier to FAIL: ${id}`);
  }
});

// ---------------------------------------------------------------------------
// R4.1-04: Single Bounded Reset Wait in enqueueOcrWorkWithControl
// ---------------------------------------------------------------------------
test('R4.1-04: cancels without double resetTimeoutMs delay and recovers FIFO for hung/rejecting resets', async () => {
  // 1. Hung reset + work resolves AFTER resetTimeoutMs -> NO second resetTimeoutMs wait in finally
  const resetTimeoutMs = 50;
  let resetTimeoutCalls = 0;
  let resetCalls = 0;
  const ac = new AbortController();
  const startedAt = Date.now();

  const p1 = enqueueOcrWorkWithControl(
    async () => {
      await new Promise((r) => setTimeout(r, 110));
      return 'late-done';
    },
    {
      signal: ac.signal,
      resetTimeoutMs,
      onResetWorker: () => {
        resetCalls += 1;
        return new Promise(() => {}); // permanently hung reset
      },
      onResetTimeout: () => {
        resetTimeoutCalls += 1;
      },
    }
  );
  setTimeout(() => ac.abort(), 5);
  const res1 = await p1;
  const elapsed = Date.now() - startedAt;
  assert.equal(res1, 'late-done');
  assert.equal(resetCalls, 1);
  assert.equal(resetTimeoutCalls, 1);
  // Work itself finished around ~110ms. Without the fix, finally would wait another 50ms (~160ms+).
  assert.ok(elapsed < 145, `Expected no second reset wait in finally, elapsed=${elapsed}ms`);

  // FIFO must recover immediately for next job
  const recovered = await enqueueOcrWorkWithControl(async () => 'recovered', {
    resetTimeoutMs: 50,
  });
  assert.equal(recovered, 'recovered');

  // 2. Reset resolves BEFORE timeout -> onResetTimeout must NOT fire
  let quickTimeoutCalled = false;
  const ac2 = new AbortController();
  const p2 = enqueueOcrWorkWithControl(
    async () => {
      await new Promise((r) => setTimeout(r, 40));
      return 'ok2';
    },
    {
      signal: ac2.signal,
      resetTimeoutMs: 100,
      onResetWorker: async () => {
        await new Promise((r) => setTimeout(r, 10));
      },
      onResetTimeout: () => {
        quickTimeoutCalled = true;
      },
    }
  );
  setTimeout(() => ac2.abort(), 5);
  assert.equal(await p2, 'ok2');
  assert.equal(quickTimeoutCalled, false);

  // 3. Reset rejects -> slot releases cleanly and FIFO recovers
  const ac3 = new AbortController();
  const p3 = enqueueOcrWorkWithControl(
    async () => {
      await new Promise((r) => setTimeout(r, 20));
      return 'ok3';
    },
    {
      signal: ac3.signal,
      resetTimeoutMs: 80,
      onResetWorker: async () => {
        throw new Error('reset failed');
      },
    }
  );
  setTimeout(() => ac3.abort(), 5);
  assert.equal(await p3, 'ok3');
  assert.equal(await enqueueOcrWorkWithControl(async () => 'after-reject'), 'after-reject');
});

// ---------------------------------------------------------------------------
// R4.1-05: Truthful Worker Reset Reporting
// ---------------------------------------------------------------------------
test('R4.1-05: reports truthful reset state across active, missing, duplicate, terminated, and throwing hooks', async () => {
  const baseInput = () => ({
    sessionId: 'sess-r41-05',
    observationId: 'obs-r41-05',
    capturedAt: '2026-12-22T12:00:00.000Z',
    policyVersion: 'v0.3',
    policy: DEFAULT_PRIVACY_POLICY,
    screenshot: makeImg(4, 4),
    accessibilityTree: { role: 'document', name: 'Safe' },
    timeoutMs: 30,
  });

  // 1. Valid active epoch -> workerResetTriggered message
  const activeAdapter: VisualEngineAdapter = {
    process: () => new Promise(() => {}),
    runResidualOcr: async () => makeNonEmptyOcr(),
    hasActiveWorkerForSignal: () => true,
    resetWorkerForSignal: async () => true,
  };
  const rActive = await processUnifiedObservation(baseInput(), {
    visualAdapter: activeAdapter,
    accessibilityAdapter: makeDefaultA11yAdapter(),
  });
  assert.equal(rActive.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.match(rActive.safeErrorMetadata?.message ?? '', /worker reset triggered/i);

  // 2. Missing epoch (hasActiveWorkerForSignal returns false) -> non-abortable message
  let resetInvokedWhenMissing = false;
  const missingAdapter: VisualEngineAdapter = {
    process: () => new Promise(() => {}),
    runResidualOcr: async () => makeNonEmptyOcr(),
    hasActiveWorkerForSignal: () => false,
    resetWorkerForSignal: async () => {
      resetInvokedWhenMissing = true;
      return true;
    },
  };
  const rMissing = await processUnifiedObservation(baseInput(), {
    visualAdapter: missingAdapter,
    accessibilityAdapter: makeDefaultA11yAdapter(),
  });
  assert.equal(rMissing.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.equal(resetInvokedWhenMissing, false);
  assert.match(rMissing.safeErrorMetadata?.message ?? '', /non-abortable/i);

  // 3. Reset hook returns false (already terminated / duplicate request) -> non-abortable message
  const dupAdapter: VisualEngineAdapter = {
    process: () => new Promise(() => {}),
    runResidualOcr: async () => makeNonEmptyOcr(),
    resetWorkerForSignal: async () => false,
  };
  const rDup = await processUnifiedObservation(baseInput(), {
    visualAdapter: dupAdapter,
    accessibilityAdapter: makeDefaultA11yAdapter(),
  });
  assert.equal(rDup.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.match(rDup.safeErrorMetadata?.message ?? '', /non-abortable/i);

  // 4. Reset initiation throws synchronously -> fails closed with non-abortable message
  const throwAdapter: VisualEngineAdapter = {
    process: () => new Promise(() => {}),
    runResidualOcr: async () => makeNonEmptyOcr(),
    hasActiveWorkerForSignal: () => true,
    resetWorkerForSignal: () => {
      throw new Error('sync reset crash');
    },
  };
  const rThrow = await processUnifiedObservation(baseInput(), {
    visualAdapter: throwAdapter,
    accessibilityAdapter: makeDefaultA11yAdapter(),
  });
  assert.equal(rThrow.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.match(rThrow.safeErrorMetadata?.message ?? '', /non-abortable/i);

  // 5. Real engine idle check & duplicate terminateOcrWorkerIfEpoch return false
  const epoch = getOcrWorkerEpoch();
  assert.equal(hasActiveOcrWorkerOrInit(epoch), false);
  assert.equal(await terminateOcrWorkerIfEpoch(epoch, { timeoutMs: 25 }), false);
  assert.equal(await terminateOcrWorkerIfEpoch(epoch, { timeoutMs: 25 }), false);
});

// ---------------------------------------------------------------------------
// R4.1-06: Pinned Dependency & Zero External Fonts
// ---------------------------------------------------------------------------
test('R4.1-06: package.json and bun.lock pin tesseract.js 7.0.0 and index.html/index.css drop external fonts', () => {
  const pkg = JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies['tesseract.js'], '7.0.0');

  const bunLock = readFileSync(join(process.cwd(), 'bun.lock'), 'utf8');
  assert.equal(bunLock.includes('"tesseract.js": "7.0.0"'), true);
  assert.equal(bunLock.includes('"tesseract.js": "^7.0.0"'), false);

  const indexHtml = readFileSync(join(process.cwd(), 'index.html'), 'utf8');
  assert.equal(indexHtml.includes('fonts.googleapis.com'), false);
  assert.equal(indexHtml.includes('fonts.gstatic.com'), false);

  const indexCss = readFileSync(join(process.cwd(), 'src/index.css'), 'utf8');
  assert.equal(indexCss.includes('fonts.googleapis.com'), false);
  assert.equal(indexCss.includes('fonts.gstatic.com'), false);
  assert.equal(indexCss.includes('--font-display'), true);
  assert.equal(indexCss.includes('--font-sans'), true);
  assert.equal(indexCss.includes('--font-mono'), true);
});

// ---------------------------------------------------------------------------
// R4.1-07: Session Freshness Re-Check Immediately After PNG Validation
// ---------------------------------------------------------------------------
test('R4.1-07: skips residual OCR and blocks with STALE_GENERATION when session is replaced during/after PNG validation', async () => {
  const registry = new SessionGenerationRegistry();
  let residualOcrCalls = 0;

  // Replace session right as sanitizedBlob.arrayBuffer() resolves (inside PNG validation phase)
  const slowBlob = new Blob([VALID_PNG_4X4_BYTES], { type: 'image/png' });
  const origArrayBuffer = slowBlob.arrayBuffer.bind(slowBlob);
  slowBlob.arrayBuffer = async () => {
    const buf = await origArrayBuffer();
    registry.startGeneration('sess-r41-07');
    return buf;
  };

  const visualAdapter: VisualEngineAdapter = {
    process: async (_img, snap, ctx) => ({
      observationId: ctx.observationId,
      policyVersion: ctx.policyVersion,
      policyFingerprint: snap.fingerprint,
      result: {
        ...makeVisResult(4, 4),
        sanitizedDataUrl: VALID_PNG_4X4_URL,
        sanitizedBlob: slowBlob,
      },
      originalOcrStats: makeCoverage(4, 4),
    }),
    runResidualOcr: async () => {
      residualOcrCalls += 1;
      return makeNonEmptyOcr();
    },
  };

  const result = await processUnifiedObservation(
    {
      sessionId: 'sess-r41-07',
      observationId: 'obs-r41-07',
      capturedAt: '2026-12-22T12:00:00.000Z',
      policyVersion: 'v0.3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(4, 4),
      accessibilityTree: { role: 'document', name: 'Safe' },
    },
    {
      sessionRegistry: registry,
      visualAdapter,
      accessibilityAdapter: makeDefaultA11yAdapter(),
    }
  );

  assert.equal(result.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(result.verified, false);
  assert.equal(result.exportable, false);
  assert.equal(result.sanitizedImage, null);
  assert.equal(result.sanitizedAccessibilityTree, null);
  assert.equal(result.safeErrorMetadata?.code, 'STALE_GENERATION');
  assert.equal(residualOcrCalls, 0, 'Residual OCR must NOT run after session became stale during PNG validation');
});

test('R4.1-07: blocks stale generation before residual OCR return and before final commit', async () => {
  // Case A: replaced during residual OCR
  const regA = new SessionGenerationRegistry();
  const visA: VisualEngineAdapter = {
    process: async (_img, snap, ctx) => ({
      observationId: ctx.observationId,
      policyVersion: ctx.policyVersion,
      policyFingerprint: snap.fingerprint,
      result: {
        ...makeVisResult(4, 4),
        sanitizedDataUrl: VALID_PNG_4X4_URL,
        sanitizedBlob: new Blob([VALID_PNG_4X4_BYTES], { type: 'image/png' }),
      },
      originalOcrStats: makeCoverage(4, 4),
    }),
    runResidualOcr: async () => {
      regA.startGeneration('sess-r41-07a');
      return makeNonEmptyOcr();
    },
  };
  const resA = await processUnifiedObservation(
    {
      sessionId: 'sess-r41-07a',
      observationId: 'obs-r41-07a',
      capturedAt: '2026-12-22T12:00:00.000Z',
      policyVersion: 'v0.3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(4, 4),
      accessibilityTree: { role: 'document', name: 'Safe' },
    },
    { sessionRegistry: regA, visualAdapter: visA, accessibilityAdapter: makeDefaultA11yAdapter() }
  );
  assert.equal(resA.safeErrorMetadata?.code, 'STALE_GENERATION');
  assert.equal(resA.sanitizedImage, null);

  // Case B: replaced during residual health check (before final commit)
  const regB = new SessionGenerationRegistry();
  const visB: VisualEngineAdapter = {
    process: async (_img, snap, ctx) => ({
      observationId: ctx.observationId,
      policyVersion: ctx.policyVersion,
      policyFingerprint: snap.fingerprint,
      result: {
        ...makeVisResult(4, 4),
        sanitizedDataUrl: VALID_PNG_4X4_URL,
        sanitizedBlob: new Blob([VALID_PNG_4X4_BYTES], { type: 'image/png' }),
      },
      originalOcrStats: makeCoverage(4, 4),
    }),
    runResidualOcr: async () => ({
      lines: [],
      meanConfidence: 0,
      totalWords: 0,
      ocrDurationMs: 2,
    }),
    runOcrHealthCheck: async () => {
      regB.startGeneration('sess-r41-07b');
      return { healthy: true, detectedWords: 3 };
    },
  };
  const resB = await processUnifiedObservation(
    {
      sessionId: 'sess-r41-07b',
      observationId: 'obs-r41-07b',
      capturedAt: '2026-12-22T12:00:00.000Z',
      policyVersion: 'v0.3',
      policy: DEFAULT_PRIVACY_POLICY,
      screenshot: makeImg(4, 4),
      accessibilityTree: { role: 'document', name: 'Safe' },
    },
    { sessionRegistry: regB, visualAdapter: visB, accessibilityAdapter: makeDefaultA11yAdapter() }
  );
  assert.equal(resB.safeErrorMetadata?.code, 'STALE_GENERATION');
  assert.equal(resB.exportable, false);
  assert.equal(resB.sanitizedImage, null);
});
