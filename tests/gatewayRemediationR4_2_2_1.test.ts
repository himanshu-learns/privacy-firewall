import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { deflateSync } from 'node:zlib';
import {
  canExportUnifiedObservation,
  DEFAULT_PRIVACY_POLICY,
  getOcrWorkerEpoch,
  isOpaqueUuidV4,
  processUnifiedObservation,
  sanitizeRawAccessibilityTree,
  selectNonQuarantinedPendingResets,
  selectPriorResetToAwait,
  SessionGenerationRegistry,
  terminateOcrWorkerIfEpoch,
  type AccessibilityEngineAdapter,
  type OcrExtractionResult,
  type UnifiedObservationInput,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import {
  getSanitizedOutputCaption,
  isVerifiedTupleMatch,
  resolveBoundAsyncVerificationState,
  type BoundAsyncVerificationRecord,
  type VerifiedImageTuple,
} from '../src/components/ComparisonViewport.tsx';
import {
  buildLocalExportFilename,
  canRenderUnifiedObservationPreview,
  makeLocalDisplayObservationId,
} from '../src/components/UnifiedGatewayWorkspace.tsx';

const PNG_SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildChunk(type: string, data: Buffer): Buffer {
  const t = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}

function makeValidPng(w = 4, h = 4): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const raw = Buffer.alloc((1 + w * 4) * h);
  return Buffer.concat([
    PNG_SIG,
    buildChunk('IHDR', ihdr),
    buildChunk('IDAT', deflateSync(raw)),
    buildChunk('IEND', Buffer.alloc(0)),
  ]);
}

function toDataUrl(b: Buffer): string {
  return `data:image/png;base64,${b.toString('base64')}`;
}

function toBlob(b: Buffer): Blob {
  return new Blob([new Uint8Array(b)], { type: 'image/png' });
}

function makeMockOcr(text = 'Safe Label'): OcrExtractionResult {
  const words = text
    .split(/\s+/)
    .filter(Boolean)
    .map((w, i) => ({
      text: w,
      confidence: 95,
      bbox: { x0: 10 + i * 50, y0: 10, x1: 50 + i * 50, y1: 30 },
      symbols: [],
    }));
  return {
    lines: [{ text, confidence: 95, bbox: { x0: 10, y0: 10, x1: 200, y1: 30 }, words }],
    totalWords: words.length,
    meanConfidence: 95,
    ocrDurationMs: 4,
  };
}

function makeVisualAdapter(statusOverride?: 'VERIFIED' | 'REVIEW_REQUIRED' | 'FAILED'): VisualEngineAdapter {
  const buf = makeValidPng(4, 4);
  const dataUrl = toDataUrl(buf);
  const blob = toBlob(buf);
  const status = statusOverride ?? 'VERIFIED';
  return {
    async process(_s, snap, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: {
          status: status === 'FAILED' ? 'failed' : 'completed',
          verificationStatus: status,
          verified: status === 'VERIFIED',
          verificationNote: `${status}: synthetic check.`,
          imageWidth: 4,
          imageHeight: 4,
          durationMs: 4,
          ocrDurationMs: 2,
          ocrMeanConfidence: 95,
          totalWordsScanned: 2,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          redactedCount: 0,
          categoriesDetected: [],
          sanitizedDataUrl: status === 'VERIFIED' ? dataUrl : null,
          sanitizedBlob: status === 'VERIFIED' ? blob : null,
        },
        originalOcrStats: {
          totalWords: 2,
          meanConfidence: 95,
          wordBoxes: [{ x0: 10, y0: 10, x1: 50, y1: 30 }],
        },
      };
    },
    async runResidualOcr() {
      return makeMockOcr('Clean Canvas');
    },
    async runOcrHealthCheck() {
      return { healthy: true, detectedWords: 2 };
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
        result: sanitizeRawAccessibilityTree(rawTree, snap.policy),
      };
    },
  };
}

function makeInput(sessionId = 'sess-r4221'): UnifiedObservationInput {
  return {
    sessionId,
    observationId: 'obs-r4221-001',
    capturedAt: '2026-12-26T00:50:00Z',
    policyVersion: 'v0.3',
    policy: { ...DEFAULT_PRIVACY_POLICY },
    screenshot: {
      fileName: 'synth.png',
      mimeType: 'image/png',
      fileSizeBytes: 100,
      width: 4,
      height: 4,
      isSyntheticExample: true,
      sourceCanvas: {} as HTMLCanvasElement,
      previewDataUrl: toDataUrl(makeValidPng(4, 4)),
    },
    accessibilityTree: {
      schemaVersion: '1.0',
      root: {
        id: 'w1',
        role: 'window',
        name: 'Synthetic Window',
        children: [{ id: 'c1', role: 'text', name: 'Safe' }],
      },
    },
  };
}

// ---------------------------------------------------------------------------
// 1. R4.2.2-AUD-NEW-01 — ComparisonViewport tuple-bound verification state
// ---------------------------------------------------------------------------

test('R4.2.2.1 (NEW-01): tuple-bound verification prevents stale verified frame on direct replacement', () => {
  const blobA = toBlob(makeValidPng(4, 4));
  const blobB = toBlob(makeValidPng(4, 4));
  const blobC = toBlob(makeValidPng(8, 8));
  const urlA = toDataUrl(makeValidPng(4, 4));
  const urlB = `${urlA.slice(0, -4)}AAAA`; // distinct dataUrl, same dims
  const urlC = toDataUrl(makeValidPng(8, 8));

  const tupleA: VerifiedImageTuple = { dataUrl: urlA, blob: blobA, width: 4, height: 4 };
  const recordA: BoundAsyncVerificationRecord = { status: 'verified', tuple: tupleA };

  // Matching tuple stays verified
  assert.equal(isVerifiedTupleMatch(tupleA, recordA.tuple), true);
  assert.equal(resolveBoundAsyncVerificationState(tupleA, recordA), 'verified');

  // Same dimensions, different dataUrl -> immediately 'pending' (NOT 'verified')
  const tupleDiffUrl: VerifiedImageTuple = { dataUrl: urlB, blob: blobA, width: 4, height: 4 };
  assert.equal(resolveBoundAsyncVerificationState(tupleDiffUrl, recordA), 'pending');
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: true,
      redactedCount: 2,
      isProcessing: false,
      asyncVerificationState: resolveBoundAsyncVerificationState(tupleDiffUrl, recordA),
    }),
    'Verifying…'
  );

  // Same dataUrl, different Blob instance -> immediately 'pending'
  const tupleDiffBlob: VerifiedImageTuple = { dataUrl: urlA, blob: blobB, width: 4, height: 4 };
  assert.equal(resolveBoundAsyncVerificationState(tupleDiffBlob, recordA), 'pending');

  // Different dimensions -> immediately 'pending'
  const tupleDiffDims: VerifiedImageTuple = { dataUrl: urlA, blob: blobA, width: 8, height: 8 };
  assert.equal(resolveBoundAsyncVerificationState(tupleDiffDims, recordA), 'pending');

  // Rapid A -> B -> C transitions: C never inherits A's verified or B's failed state
  const recordBFailed: BoundAsyncVerificationRecord = { status: 'failed', tuple: tupleDiffUrl };
  assert.equal(resolveBoundAsyncVerificationState(tupleDiffUrl, recordBFailed), 'failed');
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: true,
      redactedCount: 2,
      isProcessing: false,
      asyncVerificationState: resolveBoundAsyncVerificationState(tupleDiffUrl, recordBFailed),
    }),
    'Unverified'
  );

  const tupleC: VerifiedImageTuple = { dataUrl: urlC, blob: blobC, width: 8, height: 8 };
  assert.equal(resolveBoundAsyncVerificationState(tupleC, recordBFailed), 'pending');
  assert.equal(resolveBoundAsyncVerificationState(tupleC, recordA), 'pending');

  // Null current tuple resolves to 'idle' even if previous record was 'verified'
  assert.equal(resolveBoundAsyncVerificationState(null, recordA), 'idle');

  // Confirm source wiring keeps cancellation and tuple-bound state in useEffect
  const viewportSrc = readFileSync(
    join(process.cwd(), 'src/components/ComparisonViewport.tsx'),
    'utf8'
  );
  assert.match(viewportSrc, /resolveBoundAsyncVerificationState\(\s*currentTuple,\s*verificationRecord\s*\)/);
  assert.match(viewportSrc, /if \(cancelled\) return;/);
  assert.match(viewportSrc, /isSanitizedAsyncVerified\s*&&\s*result\?\.sanitizedDataUrl/);
});

// ---------------------------------------------------------------------------
// 2. R4.2.2-AUD-NEW-02 — terminateOcrWorkerIfEpoch skips quarantined epochs
// ---------------------------------------------------------------------------

test('R4.2.2.1 (NEW-02): terminateOcrWorkerIfEpoch reuses selectPriorResetToAwait and skips quarantined epochs', async () => {
  const hung = new Promise<void>(() => {});
  let resolveDelayed!: () => void;
  const delayed = new Promise<void>((resolve) => {
    resolveDelayed = resolve;
  });

  // Quarantined pending reset is skipped immediately
  const resets = new Map<number, Promise<void>>([
    [1, hung],
    [2, delayed],
  ]);
  const quarantined = new Set<number>([1]);
  assert.equal(selectPriorResetToAwait(1, resets, quarantined), null);
  assert.equal(selectPriorResetToAwait(2, resets, quarantined), delayed);
  assert.deepEqual(selectNonQuarantinedPendingResets(resets, quarantined), [delayed]);

  // Late completion after quarantine does not remove epoch from quarantine set
  resolveDelayed();
  await delayed;
  assert.equal(quarantined.has(1), true);
  assert.equal(selectPriorResetToAwait(1, resets, quarantined), null);

  // Calling terminateOcrWorkerIfEpoch for a stale epoch returns false without throwing
  const currentEpoch = getOcrWorkerEpoch();
  const initiated = await terminateOcrWorkerIfEpoch(currentEpoch - 1, { timeoutMs: 25 });
  assert.equal(initiated, false);

  // Verify source wiring inside terminateOcrWorkerIfEpoch
  const engineSrc = readFileSync(
    join(process.cwd(), 'src/engine/privacyEngine.ts'),
    'utf8'
  );
  assert.match(
    engineSrc,
    /export async function terminateOcrWorkerIfEpoch[\s\S]{0,600}selectPriorResetToAwait\(\s*expectedEpoch,\s*activeResetsByEpoch,\s*quarantinedEpochs\s*\)/
  );
});

// ---------------------------------------------------------------------------
// 3. R4.2.2-AUD-NEW-03 — UnifiedGatewayWorkspace preview & export share gate
// ---------------------------------------------------------------------------

test('R4.2.2.1 (NEW-03): preview and export share exact canExportUnifiedObservation freshness & registry checks', async () => {
  const regA = new SessionGenerationRegistry();
  const regB = new SessionGenerationRegistry();

  const verified = await processUnifiedObservation(makeInput('sess-prev-1'), {
    visualAdapter: makeVisualAdapter('VERIFIED'),
    accessibilityAdapter: makeA11yAdapter(),
    sessionRegistry: regA,
  });

  // Current verified result renders and exports
  assert.equal(canExportUnifiedObservation(verified, regA), true);
  assert.equal(canRenderUnifiedObservationPreview(verified, regA, false), true);
  assert.equal(canRenderUnifiedObservationPreview(verified, regA, true), false);

  // Different registry with matching sessionId/generationId does NOT render or export
  const genB = regB.startGeneration(verified.sessionId);
  regB.commitResult(verified.sessionId, genB);
  assert.equal(canExportUnifiedObservation(verified, regB), false);
  assert.equal(canRenderUnifiedObservationPreview(verified, regB, false), false);

  // Review-required and failed results never render or export
  const reviewReg = new SessionGenerationRegistry();
  const reviewRes = await processUnifiedObservation(makeInput('sess-rev'), {
    visualAdapter: makeVisualAdapter('REVIEW_REQUIRED'),
    accessibilityAdapter: makeA11yAdapter(),
    sessionRegistry: reviewReg,
  });
  assert.equal(reviewRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(canRenderUnifiedObservationPreview(reviewRes, reviewReg, false), false);
  assert.equal(canExportUnifiedObservation(reviewRes, reviewReg), false);

  const failReg = new SessionGenerationRegistry();
  const failRes = await processUnifiedObservation(makeInput('sess-fail'), {
    visualAdapter: makeVisualAdapter('FAILED'),
    accessibilityAdapter: makeA11yAdapter(),
    sessionRegistry: failReg,
  });
  assert.equal(failRes.verificationStatus, 'FAILED');
  assert.equal(canRenderUnifiedObservationPreview(failRes, failReg, false), false);
  assert.equal(canExportUnifiedObservation(failRes, failReg), false);

  // Newer generation immediately invalidates old preview and export
  regA.startGeneration(verified.sessionId);
  assert.equal(canRenderUnifiedObservationPreview(verified, regA, false), false);
  assert.equal(canExportUnifiedObservation(verified, regA), false);

  // Invalidated session immediately withholds preview and export
  regA.invalidateSession(verified.sessionId);
  assert.equal(canRenderUnifiedObservationPreview(verified, regA, false), false);
  assert.equal(canExportUnifiedObservation(verified, regA), false);
});

// ---------------------------------------------------------------------------
// 4. Observation ID & export filename helpers (zero Math.random())
// ---------------------------------------------------------------------------

test('R4.2.2.1: display observation ID and export filename use Web Crypto UUIDv4 with zero Math.random()', () => {
  const obsId = makeLocalDisplayObservationId();
  assert.equal(isOpaqueUuidV4(obsId), true);
  assert.match(buildLocalExportFilename(), /^sanitized-observation-[0-9a-f]{8}\.json$/i);

  // When Web Crypto is unavailable, fail safely without Math.random()
  const origCrypto = globalThis.crypto;
  Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
  try {
    const fallback1 = makeLocalDisplayObservationId();
    const fallback2 = makeLocalDisplayObservationId();
    assert.match(fallback1, /^obs_synth_local_\d+$/);
    assert.notEqual(fallback1, fallback2);
    assert.equal(buildLocalExportFilename(), 'sanitized-observation.json');
  } finally {
    Object.defineProperty(globalThis, 'crypto', { value: origCrypto, configurable: true });
  }

  // Confirm executable code in UnifiedGatewayWorkspace.tsx has no Math.random() calls
  const gwUiSrc = readFileSync(
    join(process.cwd(), 'src/components/UnifiedGatewayWorkspace.tsx'),
    'utf8'
  );
  const gwUiNoComments = gwUiSrc
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/.*$/gm, '');
  assert.equal(/Math\.random\s*\(/.test(gwUiNoComments), false);
});
