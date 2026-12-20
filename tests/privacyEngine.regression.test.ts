import assert from 'node:assert/strict';
import test from 'node:test';
import zlib from 'node:zlib';
import {
  applyOpaqueRedaction,
  canExportSanitizedResult,
  DEFAULT_PRIVACY_POLICY,
  detectSensitiveRegions,
  evaluateAndRedactImage,
  getRedactedRegionsVisualState,
  getVerificationStatusCopy,
  hasConfirmedBankingContext,
  MIN_OCR_MEAN_CONFIDENCE,
  ProcessingGenerationTracker,
  resolveVerificationStatus,
  stripStatusPrefix,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type OcrPipelineStatus,
  type PrivacyPolicyConfig,
  type RawDetectionCandidate,
  type SourceImagePayload,
} from '../src/engine/index.ts';

// ---------------------------------------------------------------------------
// Minimal in-memory RGBA Canvas + real PNG encoder/decoder for Node.js tests
// ---------------------------------------------------------------------------

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      const mask = -(crc & 1);
      crc = (crc >>> 1) ^ (0xedb88320 & mask);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodeRgbaToPng(width: number, height: number, pixels: Uint8ClampedArray): Buffer {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type None
    const srcStart = y * stride;
    Buffer.from(pixels.buffer, pixels.byteOffset + srcStart, stride).copy(
      raw,
      rowStart + 1
    );
  }
  const idat = zlib.deflateSync(raw);
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function decodePngToRgba(png: Buffer): {
  width: number;
  height: number;
  pixels: Uint8Array;
} {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  assert.ok(png.subarray(0, 8).equals(signature), 'Invalid PNG signature');

  let offset = 8;
  let width = 0;
  let height = 0;
  const idatParts: Buffer[] = [];

  while (offset < png.length) {
    const len = png.readUInt32BE(offset);
    const type = png.subarray(offset + 4, offset + 8).toString('ascii');
    const data = png.subarray(offset + 8, offset + 8 + len);
    offset += 12 + len;

    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      assert.equal(data[8], 8, 'Expected 8-bit PNG');
      assert.equal(data[9], 6, 'Expected RGBA PNG');
    } else if (type === 'IDAT') {
      idatParts.push(data);
    } else if (type === 'IEND') {
      break;
    }
  }

  const inflated = zlib.inflateSync(Buffer.concat(idatParts));
  const stride = width * 4;
  const pixels = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    const filter = inflated[y * (stride + 1)];
    assert.equal(filter, 0, 'Expected PNG filter 0');
    const srcStart = y * (stride + 1) + 1;
    inflated.copy(pixels, y * stride, srcStart, srcStart + stride);
  }
  return { width, height, pixels };
}

interface FakeCanvasOptions {
  failToBlob?: boolean;
  failDrawImage?: boolean;
  ignoreFillRect?: boolean;
}

class FakeCanvas {
  width = 0;
  height = 0;
  pixels: Uint8ClampedArray = new Uint8ClampedArray(0);
  private readonly options: FakeCanvasOptions;

  constructor(options: FakeCanvasOptions = {}) {
    this.options = options;
  }

  private ensureBuffer() {
    const needed = Math.max(0, this.width * this.height * 4);
    if (this.pixels.length !== needed) {
      this.pixels = new Uint8ClampedArray(needed);
    }
  }

  getContext(kind: string) {
    if (kind !== '2d') return null;
    const canvas = this;
    const ctx = {
      fillStyle: '#000000',
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      save() {},
      restore() {},
      drawImage(src: FakeCanvas, dx: number, dy: number) {
        if (canvas.options.failDrawImage) {
          throw new Error('Simulated canvas drawImage failure');
        }
        canvas.ensureBuffer();
        for (let y = 0; y < src.height; y++) {
          for (let x = 0; x < src.width; x++) {
            const tx = x + dx;
            const ty = y + dy;
            if (tx < 0 || ty < 0 || tx >= canvas.width || ty >= canvas.height) continue;
            const sIdx = (y * src.width + x) * 4;
            const dIdx = (ty * canvas.width + tx) * 4;
            canvas.pixels[dIdx] = src.pixels[sIdx];
            canvas.pixels[dIdx + 1] = src.pixels[sIdx + 1];
            canvas.pixels[dIdx + 2] = src.pixels[sIdx + 2];
            canvas.pixels[dIdx + 3] = src.pixels[sIdx + 3];
          }
        }
      },
      fillRect(x: number, y: number, w: number, h: number) {
        if (canvas.options.ignoreFillRect) return;
        canvas.ensureBuffer();
        const hex = String(ctx.fillStyle).replace('#', '');
        const r = parseInt(hex.slice(0, 2), 16) || 0;
        const g = parseInt(hex.slice(2, 4), 16) || 0;
        const b = parseInt(hex.slice(4, 6), 16) || 0;
        const a = Math.round(ctx.globalAlpha * 255);
        for (let py = y; py < y + h; py++) {
          for (let px = x; px < x + w; px++) {
            if (px < 0 || py < 0 || px >= canvas.width || py >= canvas.height) continue;
            const idx = (py * canvas.width + px) * 4;
            canvas.pixels[idx] = r;
            canvas.pixels[idx + 1] = g;
            canvas.pixels[idx + 2] = b;
            canvas.pixels[idx + 3] = a;
          }
        }
      },
      getImageData(x: number, y: number, w: number, h: number) {
        canvas.ensureBuffer();
        const data = new Uint8ClampedArray(w * h * 4);
        for (let py = 0; py < h; py++) {
          for (let px = 0; px < w; px++) {
            const sx = x + px;
            const sy = y + py;
            if (sx < 0 || sy < 0 || sx >= canvas.width || sy >= canvas.height) continue;
            const sIdx = (sy * canvas.width + sx) * 4;
            const dIdx = (py * w + px) * 4;
            data[dIdx] = canvas.pixels[sIdx];
            data[dIdx + 1] = canvas.pixels[sIdx + 1];
            data[dIdx + 2] = canvas.pixels[sIdx + 2];
            data[dIdx + 3] = canvas.pixels[sIdx + 3];
          }
        }
        return { data };
      },
    };
    return ctx;
  }

  toBlob(cb: (blob: Blob | null) => void, mimeType?: string) {
    if (this.options.failToBlob) {
      cb(null);
      return;
    }
    this.ensureBuffer();
    const png = encodeRgbaToPng(this.width, this.height, this.pixels);
    cb(new Blob([new Uint8Array(png)], { type: mimeType ?? 'image/png' }));
  }

  toDataURL(mimeType?: string) {
    this.ensureBuffer();
    const png = encodeRgbaToPng(this.width, this.height, this.pixels);
    return `data:${mimeType ?? 'image/png'};base64,${png.toString('base64')}`;
  }
}

let nextCanvasOptions: FakeCanvasOptions = {};

function installFakeDocument(options: FakeCanvasOptions = {}) {
  nextCanvasOptions = options;
  (globalThis as unknown as { document: unknown }).document = {
    createElement(tag: string) {
      if (tag === 'canvas') {
        const opts = nextCanvasOptions;
        nextCanvasOptions = {};
        return new FakeCanvas(opts);
      }
      throw new Error(`Unsupported element tag in test harness: ${tag}`);
    },
  };
}

function createFilledSourceCanvas(width: number, height: number): FakeCanvas {
  const c = new FakeCanvas();
  c.width = width;
  c.height = height;
  const ctx = c.getContext('2d')!;
  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(0, 0, width, height);
  return c;
}

function makeWord(text: string, x0: number, y0: number, x1: number, y1: number, confidence = 95) {
  return { text, confidence, bbox: { x0, y0, x1, y1 }, symbols: [] };
}

function makeSourcePayload(width = 400, height = 200): SourceImagePayload {
  const canvas = createFilledSourceCanvas(width, height);
  return {
    fileName: 'synthetic-test.png',
    mimeType: 'image/png',
    fileSizeBytes: 1024,
    width,
    height,
    isSyntheticExample: true,
    sourceCanvas: canvas as unknown as HTMLCanvasElement,
    previewDataUrl: canvas.toDataURL('image/png'),
  };
}

function makeOcrResultWithEmailAndUncertainNumber(confidence = 95): OcrExtractionResult {
  return {
    lines: [
      {
        text: 'alex.mercer@synthetic-example.test',
        confidence,
        bbox: { x0: 20, y0: 20, x1: 320, y1: 45 },
        words: [makeWord('alex.mercer@synthetic-example.test', 20, 20, 320, 45, confidence)],
      },
      {
        text: '904827163549',
        confidence,
        bbox: { x0: 20, y0: 80, x1: 180, y1: 105 },
        words: [makeWord('904827163549', 20, 80, 180, 105, confidence)],
      },
    ],
    meanConfidence: confidence,
    totalWords: 2,
    ocrDurationMs: 12,
  };
}

// Mirrors the App.tsx state machine using the exact production guard classes/functions
class EngineSessionHarness {
  tracker = new ProcessingGenerationTracker();
  pipelineStatus: OcrPipelineStatus = 'idle';
  result: EngineProcessingResult | null = null;
  resultGenerationId: number | null = null;
  policy: PrivacyPolicyConfig = { ...DEFAULT_PRIVACY_POLICY };

  get isProcessing() {
    return (
      this.pipelineStatus === 'loading_image' ||
      this.pipelineStatus === 'initializing_ocr' ||
      this.pipelineStatus === 'scanning_ocr' ||
      this.pipelineStatus === 'detecting_redacting'
    );
  }

  get canExport() {
    return canExportSanitizedResult({
      isProcessing: this.isProcessing,
      pipelineStatus: this.pipelineStatus,
      result: this.result,
      activeGenerationId: this.tracker.getSnapshot().activeGenerationId,
      resultGenerationId: this.resultGenerationId,
    });
  }

  startJob(): number {
    const gen = this.tracker.startGeneration();
    this.result = null;
    this.resultGenerationId = null;
    this.pipelineStatus = 'scanning_ocr';
    return gen;
  }

  finishJob(gen: number, res: EngineProcessingResult): boolean {
    if (!this.tracker.isCurrent(gen)) return false;
    this.result = res;
    this.pipelineStatus = res.status;
    if (res.status === 'completed' && res.verificationStatus === 'VERIFIED' && res.verified) {
      this.tracker.commitResult(gen);
      this.resultGenerationId = gen;
    } else {
      this.resultGenerationId = null;
    }
    return true;
  }

  failJob(gen: number): boolean {
    if (!this.tracker.isCurrent(gen)) return false;
    this.result = null;
    this.resultGenerationId = null;
    this.pipelineStatus = 'failed';
    return true;
  }

  togglePolicy(key: keyof PrivacyPolicyConfig): number {
    this.policy = { ...this.policy, [key]: !this.policy[key] };
    return this.startJob();
  }
}

function getPixel(pixels: Uint8Array, width: number, x: number, y: number) {
  const idx = (y * width + x) * 4;
  return [pixels[idx], pixels[idx + 1], pixels[idx + 2], pixels[idx + 3]];
}

// ---------------------------------------------------------------------------
// Regression Tests (Scenarios 1–8)
// ---------------------------------------------------------------------------

test('1. Successful processing followed by failed reprocessing invalidates stale export', async () => {
  installFakeDocument();
  const session = new EngineSessionHarness();
  const payload = makeSourcePayload();
  const ocr = makeOcrResultWithEmailAndUncertainNumber(94);

  const gen1 = session.startJob();
  assert.equal(session.canExport, false, 'Export must be blocked while processing');

  const firstRun = await evaluateAndRedactImage(payload, ocr, session.policy);
  assert.equal(firstRun.result.verificationStatus, 'VERIFIED');
  session.finishJob(gen1, firstRun.result);
  assert.equal(session.canExport, true, 'Export should be enabled after verified run');

  // Start reprocessing -> previous result must be invalidated immediately
  const gen2 = session.startJob();
  assert.equal(session.result, null, 'Previous result must be cleared immediately');
  assert.equal(session.canExport, false, 'Export must be disabled during reprocessing');

  // Reprocessing fails (simulated canvas encoding failure)
  installFakeDocument({ failToBlob: true });
  const failedRun = await evaluateAndRedactImage(payload, ocr, session.policy);
  assert.equal(failedRun.result.verificationStatus, 'FAILED');
  assert.equal(failedRun.result.sanitizedBlob, null);
  session.finishJob(gen2, failedRun.result);

  assert.equal(session.canExport, false, 'Export must stay blocked after failed reprocessing');
});

test('2. Policy change followed by processing failure blocks export', async () => {
  installFakeDocument();
  const session = new EngineSessionHarness();
  const payload = makeSourcePayload();
  const ocr = makeOcrResultWithEmailAndUncertainNumber(95);

  const gen1 = session.startJob();
  const run1 = await evaluateAndRedactImage(payload, ocr, session.policy);
  session.finishJob(gen1, run1.result);
  assert.equal(session.canExport, true);

  // User toggles a privacy rule -> immediately invalidates prior result
  const gen2 = session.togglePolicy('protectEmails');
  assert.equal(session.result, null);
  assert.equal(session.canExport, false);

  // Exception occurs during policy re-evaluation
  session.failJob(gen2);
  assert.equal(session.pipelineStatus, 'failed');
  assert.equal(session.canExport, false, 'Stale pre-toggle result must never be exportable');
});

test('3. Zero-word OCR result returns INSUFFICIENT_COVERAGE and blocks export', async () => {
  installFakeDocument();
  const payload = makeSourcePayload();
  const emptyOcr: OcrExtractionResult = {
    lines: [],
    meanConfidence: 0,
    totalWords: 0,
    ocrDurationMs: 10,
  };

  const { result } = await evaluateAndRedactImage(payload, emptyOcr, DEFAULT_PRIVACY_POLICY);
  assert.equal(result.verificationStatus, 'INSUFFICIENT_COVERAGE');
  assert.equal(result.status, 'insufficient_coverage');
  assert.equal(result.verified, false);
  assert.equal(result.sanitizedBlob, null);
  assert.equal(result.sanitizedDataUrl, null);

  const session = new EngineSessionHarness();
  const gen = session.startJob();
  session.finishJob(gen, result);
  assert.equal(session.canExport, false);
});

test('4. Low-confidence OCR result returns REVIEW_REQUIRED and blocks export', async () => {
  installFakeDocument();
  const payload = makeSourcePayload();
  const lowConfidence = MIN_OCR_MEAN_CONFIDENCE - 15;
  const ocr = makeOcrResultWithEmailAndUncertainNumber(lowConfidence);

  const { result } = await evaluateAndRedactImage(payload, ocr, DEFAULT_PRIVACY_POLICY);
  assert.equal(result.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(result.status, 'review_required');
  assert.equal(result.verified, false);
  assert.equal(result.sanitizedBlob, null);
  assert.equal(result.sanitizedDataUrl, null);

  const session = new EngineSessionHarness();
  const gen = session.startJob();
  session.finishJob(gen, result);
  assert.equal(session.canExport, false);
});

test('5. Two concurrent processing requests completing out of order keep only the latest result', async () => {
  installFakeDocument();
  const session = new EngineSessionHarness();
  const payload = makeSourcePayload();
  const ocr = makeOcrResultWithEmailAndUncertainNumber(95);

  // Request 1 starts first (older, slower)
  const genOld = session.startJob();
  // Request 2 starts second (newer, faster)
  const genNew = session.togglePolicy('protectIpAddresses');

  const newRun = await evaluateAndRedactImage(payload, ocr, session.policy);
  const oldRun = await evaluateAndRedactImage(payload, ocr, DEFAULT_PRIVACY_POLICY);

  // Newer completes first
  const acceptedNew = session.finishJob(genNew, newRun.result);
  assert.equal(acceptedNew, true);
  assert.equal(session.canExport, true);
  assert.equal(session.resultGenerationId, genNew);

  // Older completes later and MUST be ignored
  const acceptedOld = session.finishJob(genOld, oldRun.result);
  assert.equal(acceptedOld, false, 'Older async completion must be rejected');
  assert.equal(session.resultGenerationId, genNew, 'Latest result generation must remain active');
  assert.equal(session.result, newRun.result);

  // Even if older request threw an error later, it must NOT overwrite newer success
  const acceptedOldErr = session.failJob(genOld);
  assert.equal(acceptedOldErr, false);
  assert.equal(session.canExport, true);
});

test('6. Uncertain detection without a reliable bounding box blocks export with REVIEW_REQUIRED', async () => {
  installFakeDocument();
  const payload = makeSourcePayload(400, 200);

  // Part A: detector must NOT silently drop a candidate with degenerate/missing bbox
  const degenerateOcr: OcrExtractionResult = {
    lines: [
      {
        text: '904827163549',
        confidence: 95,
        bbox: { x0: 0, y0: 0, x1: 0, y1: 0 },
        words: [makeWord('904827163549', 0, 0, 0, 0, 95)],
      },
    ],
    meanConfidence: 95,
    totalWords: 1,
    ocrDurationMs: 5,
  };

  const candidates = detectSensitiveRegions(degenerateOcr.lines, 400, 200);
  assert.equal(candidates.length, 1, 'Candidate with unreliable box must not be dropped');
  assert.equal(candidates[0].certainty, 'uncertain');
  assert.equal(candidates[0].hasReliableBoundingBox, false);

  const { result } = await evaluateAndRedactImage(
    payload,
    degenerateOcr,
    DEFAULT_PRIVACY_POLICY,
    {},
    candidates
  );
  assert.equal(result.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(result.verified, false);
  assert.equal(result.sanitizedBlob, null);
  assert.equal(result.detections[0].redacted, false);
  assert.match(result.detections[0].redactionStatusLabel, /Review Required/i);

  // Part B: direct redactor check with explicit unreliable candidate flag
  const directCandidate: RawDetectionCandidate = {
    id: 'det_unreliable',
    category: 'bank_account',
    categoryLabel: 'Bank Account',
    certainty: 'uncertain',
    ruleName: 'Unverified Long Numeric Sequence',
    validationNote: 'Missing box test',
    ocrConfidence: 90,
    patternConfidence: 52,
    combinedConfidence: 65,
    tokenLength: 12,
    bbox: { x0: 10, y0: 10, x1: 100, y1: 30 },
    hasReliableBoundingBox: false,
  };
  const directOut = await applyOpaqueRedaction(
    payload.sourceCanvas,
    [directCandidate],
    DEFAULT_PRIVACY_POLICY,
    {},
    { totalWordsScanned: 1, meanConfidence: 95 }
  );
  assert.equal(directOut.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(directOut.verified, false);
  assert.equal(directOut.sanitizedBlob, null);
});

test('7. Export is blocked after processing failure (drawImage error, mask failure, and thrown error)', async () => {
  const payload = makeSourcePayload();
  const ocr = makeOcrResultWithEmailAndUncertainNumber(95);

  // drawImage throws
  installFakeDocument({ failDrawImage: true });
  const drawFail = await evaluateAndRedactImage(payload, ocr, DEFAULT_PRIVACY_POLICY);
  assert.equal(drawFail.result.verificationStatus, 'FAILED');
  assert.equal(drawFail.result.verified, false);
  assert.equal(drawFail.result.sanitizedBlob, null);
  assert.equal(
    canExportSanitizedResult({
      isProcessing: false,
      pipelineStatus: 'completed',
      result: drawFail.result,
      activeGenerationId: 1,
      resultGenerationId: 1,
    }),
    false
  );

  // fillRect silently fails to paint opaque black pixels -> pixel verifier must catch & block
  installFakeDocument({ ignoreFillRect: true });
  const maskFail = await evaluateAndRedactImage(payload, ocr, DEFAULT_PRIVACY_POLICY);
  assert.equal(maskFail.result.verificationStatus, 'FAILED');
  assert.equal(maskFail.result.verified, false);
  assert.equal(maskFail.result.sanitizedBlob, null);
});

test('8. Exported PNG contains verified opaque black masks for confirmed and uncertain detections without leaking values', async () => {
  installFakeDocument();
  const payload = makeSourcePayload(400, 200);
  const ocr = makeOcrResultWithEmailAndUncertainNumber(95);

  // Mark sensitive pixels inside the target boxes as bright red before redaction
  const srcCtx = (payload.sourceCanvas as unknown as FakeCanvas).getContext('2d')!;
  srcCtx.fillStyle = '#DC2626';
  srcCtx.fillRect(20, 20, 300, 25); // email
  srcCtx.fillRect(20, 80, 160, 25); // uncertain 12-digit number

  const { result } = await evaluateAndRedactImage(payload, ocr, DEFAULT_PRIVACY_POLICY);
  assert.equal(result.verificationStatus, 'VERIFIED');
  assert.equal(result.verified, true);
  assert.equal(result.redactedCount, 2, 'Both confirmed email and uncertain number must be redacted by default');
  assert.ok(result.sanitizedBlob, 'Expected sanitized PNG blob');

  // Ensure no raw sensitive values leaked into detection metadata
  const serializedDetections = JSON.stringify(result.detections);
  assert.equal(serializedDetections.includes('alex.mercer'), false);
  assert.equal(serializedDetections.includes('904827163549'), false);

  // Decode the exported PNG bytes directly and verify opaque black (0, 0, 0, 255) pixels
  const pngBytes = Buffer.from(await result.sanitizedBlob!.arrayBuffer());
  const decoded = decodePngToRgba(pngBytes);
  assert.equal(decoded.width, 400);
  assert.equal(decoded.height, 200);

  // Inside email mask
  assert.deepEqual(getPixel(decoded.pixels, decoded.width, 100, 32), [0, 0, 0, 255]);
  // Inside uncertain number mask (default-protected)
  assert.deepEqual(getPixel(decoded.pixels, decoded.width, 80, 92), [0, 0, 0, 255]);
  // Outside masks -> original white background preserved
  assert.deepEqual(getPixel(decoded.pixels, decoded.width, 380, 180), [255, 255, 255, 255]);
});

function lineFromTokens(tokens: string[], y0: number) {
  let x = 20;
  const words = tokens.map((text) => {
    const w = makeWord(text, x, y0, x + text.length * 10, y0 + 22, 95);
    x += text.length * 10 + 10;
    return w;
  });
  return {
    text: tokens.join(' '),
    confidence: 95,
    bbox: { x0: 20, y0, x1: x, y1: y0 + 22 },
    words,
  };
}

test('9. Negative banking context phrases do not promote numbers to confirmed bank accounts', () => {
  const negativePhrases = [
    ['Reference', 'Sequence', '(Non-Bank)', '904827163549'],
    ['Reference', 'Nonbank', '904827163549'],
    ['Not', 'a', 'bank', 'account', '904827163549'],
    ['Non-banking', 'reference', '904827163549'],
  ];

  for (let i = 0; i < negativePhrases.length; i++) {
    const lineText = negativePhrases[i].join(' ');
    assert.equal(
      hasConfirmedBankingContext(lineText.toLowerCase()),
      false,
      `Expected no confirmed banking context for "${lineText}"`
    );

    const detected = detectSensitiveRegions([lineFromTokens(negativePhrases[i], 20 + i * 40)], 1000, 400);
    assert.equal(detected.length, 1, `Candidate must remain detected for "${lineText}"`);
    assert.equal(
      detected[0].certainty,
      'uncertain',
      `Expected uncertain certainty for "${lineText}"`
    );
    assert.equal(detected[0].ruleName, 'Unverified Long Numeric Sequence');
  }
});

test('10. Legitimate bank accounts and strong financial identifiers remain confirmed', () => {
  const lines = [
    lineFromTokens(['Settlement', 'Bank', 'Account:', '849201746352'], 20),
    lineFromTokens(['IBAN:', 'DE89', '3704', '0044', '0532', '0130', '00', '(Non-Bank)', 'note'], 60),
    lineFromTokens(['4111', '1111', '1111', '1111', '(Non-Bank)'], 100),
  ];

  const detected = detectSensitiveRegions(lines, 1200, 400);
  assert.equal(detected.length, 3);

  assert.equal(detected[0].category, 'bank_account');
  assert.equal(detected[0].certainty, 'confirmed');
  assert.equal(detected[0].ruleName, 'Contextual Bank / Routing Identifier');

  assert.equal(detected[1].category, 'bank_account');
  assert.equal(detected[1].certainty, 'confirmed');
  assert.equal(detected[1].ruleName, 'IBAN ISO 13616 Mod-97');

  assert.equal(detected[2].category, 'payment_card');
  assert.equal(detected[2].certainty, 'confirmed');
  assert.equal(detected[2].ruleName, 'Payment Card Luhn Checksum');
});

test('11. Processing status messages are distinct for all four states and strip duplicate prefixes', () => {
  assert.equal(
    getVerificationStatusCopy('FAILED').headline,
    'Processing could not be completed.'
  );
  assert.equal(
    getVerificationStatusCopy('INSUFFICIENT_COVERAGE').headline,
    'The screenshot could not be sufficiently analyzed. Export is blocked.'
  );
  assert.equal(
    getVerificationStatusCopy('REVIEW_REQUIRED').headline,
    'Some detections or conditions require manual review. Export is blocked.'
  );
  assert.equal(
    getVerificationStatusCopy('VERIFIED').headline,
    'Privacy verification completed successfully.'
  );

  // Duplicate prefixes stripped cleanly
  assert.equal(
    stripStatusPrefix('Processing failed: FAILED: Sanitized PNG encoding failed verification; export is blocked.'),
    'Sanitized PNG encoding failed verification; export is blocked.'
  );
  assert.equal(
    stripStatusPrefix('INSUFFICIENT_COVERAGE: Zero OCR words detected.'),
    'Zero OCR words detected.'
  );
  assert.equal(
    stripStatusPrefix('REVIEW_REQUIRED: Export blocked due to low OCR confidence.'),
    'Export blocked due to low OCR confidence.'
  );
  assert.equal(
    resolveVerificationStatus('failed', null),
    'FAILED'
  );
});

test('12. Unverified Redacted Regions KPI never uses green success styling', async () => {
  installFakeDocument();
  const payload = makeSourcePayload();

  // Idle / unverified
  const idleState = getRedactedRegionsVisualState('idle', null);
  assert.notEqual(idleState.tone, 'success');
  assert.equal(idleState.valueClass.includes('#22C55E'), false);

  // Insufficient coverage (zero words)
  const emptyOcr: OcrExtractionResult = { lines: [], meanConfidence: 0, totalWords: 0, ocrDurationMs: 5 };
  const emptyRun = await evaluateAndRedactImage(payload, emptyOcr, DEFAULT_PRIVACY_POLICY);
  const insufficientState = getRedactedRegionsVisualState('insufficient_coverage', emptyRun.result);
  assert.equal(insufficientState.tone, 'warning');
  assert.equal(insufficientState.valueClass.includes('#22C55E'), false);

  // Review required (low confidence)
  const lowOcr = makeOcrResultWithEmailAndUncertainNumber(MIN_OCR_MEAN_CONFIDENCE - 20);
  const lowRun = await evaluateAndRedactImage(payload, lowOcr, DEFAULT_PRIVACY_POLICY);
  const reviewState = getRedactedRegionsVisualState('review_required', lowRun.result);
  assert.equal(reviewState.tone, 'warning');
  assert.equal(reviewState.valueClass.includes('#22C55E'), false);

  // Failed
  const failedState = getRedactedRegionsVisualState('failed', null);
  assert.equal(failedState.tone, 'error');
  assert.equal(failedState.valueClass.includes('#22C55E'), false);

  // Verified completed result MUST use green success styling
  const okOcr = makeOcrResultWithEmailAndUncertainNumber(95);
  const okRun = await evaluateAndRedactImage(payload, okOcr, DEFAULT_PRIVACY_POLICY);
  const verifiedState = getRedactedRegionsVisualState('completed', okRun.result);
  assert.equal(verifiedState.tone, 'success');
  assert.equal(verifiedState.valueClass.includes('#22C55E'), true);
});

