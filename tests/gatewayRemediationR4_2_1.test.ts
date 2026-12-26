import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { deflateSync } from 'node:zlib';
import * as engineExports from '../src/engine/index.ts';
import {
  canExportSanitizedResult,
  canExportSanitizedResultAsync,
  canExportUnifiedObservation,
  DEFAULT_PRIVACY_POLICY,
  isGatewayVerifiedResult,
  isGatewayVerifiedSanitizedImage,
  processUnifiedObservation,
  sanitizeRawAccessibilityTree,
  selectPriorResetToAwait,
  SessionGenerationRegistry,
  validateSafeIdentifier,
  validateSanitizedPngDataUrlAsync,
  type AccessibilityEngineAdapter,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type UnifiedObservationInput,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import * as gatewayExports from '../src/engine/gateway/index.ts';

// ---------------------------------------------------------------------------
// PNG test fixtures
// ---------------------------------------------------------------------------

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

function makeIhdr(width: number, height: number, bitDepth = 8, colorType = 6): Buffer {
  const b = Buffer.alloc(13);
  b.writeUInt32BE(width, 0);
  b.writeUInt32BE(height, 4);
  b[8] = bitDepth;
  b[9] = colorType;
  return b;
}

function makeRawScanlines(width: number, height: number, filterByte = 0): Buffer {
  const rowLen = 1 + width * 4;
  const out = Buffer.alloc(rowLen * height);
  for (let y = 0; y < height; y++) {
    out[y * rowLen] = filterByte;
  }
  return out;
}

function makeValidPngBuffer(width = 4, height = 4): Buffer {
  const ihdr = buildChunk('IHDR', makeIhdr(width, height));
  const idat = buildChunk('IDAT', deflateSync(makeRawScanlines(width, height, 0)));
  const iend = buildChunk('IEND', Buffer.alloc(0));
  return Buffer.concat([PNG_SIG, ihdr, idat, iend]);
}

function toDataUrl(buf: Buffer): string {
  return `data:image/png;base64,${buf.toString('base64')}`;
}

function toPngBlob(buf: Buffer): Blob {
  return new Blob([new Uint8Array(buf)], { type: 'image/png' });
}

function makeMockOcr(text = 'Safe Label'): OcrExtractionResult {
  const words = text
    .split(/\s+/)
    .filter(Boolean)
    .map((w, i) => ({
      text: w,
      confidence: 95,
      bbox: { x0: 10 + i * 60, y0: 10, x1: 60 + i * 60, y1: 30 },
      symbols: [],
    }));
  return {
    lines: [
      {
        text,
        confidence: 95,
        bbox: { x0: 10, y0: 10, x1: 200, y1: 30 },
        words,
      },
    ],
    totalWords: words.length,
    meanConfidence: 95,
    ocrDurationMs: 12,
  };
}

function makeEngineResult(
  dataUrl: string,
  blob: Blob | null,
  width = 4,
  height = 4
): EngineProcessingResult {
  return {
    status: 'completed',
    verificationStatus: 'VERIFIED',
    verified: true,
    verificationNote: 'VERIFIED: Synthetic verification complete.',
    imageWidth: width,
    imageHeight: height,
    durationMs: 15,
    ocrDurationMs: 10,
    ocrMeanConfidence: 95,
    totalWordsScanned: 2,
    detections: [],
    confirmedDetections: [],
    uncertainDetections: [],
    redactedCount: 0,
    categoriesDetected: [],
    sanitizedDataUrl: dataUrl,
    sanitizedBlob: blob,
  };
}

function makeVisualAdapter(overrides?: {
  dataUrl?: string;
  blob?: Blob;
  width?: number;
  height?: number;
}): VisualEngineAdapter {
  const w = overrides?.width ?? 4;
  const h = overrides?.height ?? 4;
  const pngBytes = makeValidPngBuffer(w, h);
  const dataUrl = overrides?.dataUrl ?? toDataUrl(pngBytes);
  const blob = overrides?.blob ?? toPngBlob(pngBytes);

  return {
    async process(_screenshot, snapshot, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snapshot.fingerprint,
        result: makeEngineResult(dataUrl, blob, w, h),
        originalOcrStats: {
          totalWords: 2,
          meanConfidence: 95,
          wordBoxes: [{ x0: 10, y0: 10, x1: 60, y1: 30 }],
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

function makeAccessibilityAdapter(): AccessibilityEngineAdapter {
  return {
    process(rawTree, snapshot, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snapshot.fingerprint,
        result: sanitizeRawAccessibilityTree(rawTree, snapshot.policy),
      };
    },
  };
}

function makeValidInput(): UnifiedObservationInput {
  return {
    sessionId: 'sess-r421-test',
    observationId: 'obs-r421-001',
    capturedAt: '2026-12-23T08:00:00Z',
    policyVersion: 'v0.3',
    policy: { ...DEFAULT_PRIVACY_POLICY },
    screenshot: {
      fileName: 'synthetic.png',
      mimeType: 'image/png',
      fileSizeBytes: 120,
      width: 4,
      height: 4,
      isSyntheticExample: true,
      sourceCanvas: {} as HTMLCanvasElement,
      previewDataUrl: toDataUrl(makeValidPngBuffer(4, 4)),
    },
    accessibilityTree: {
      schemaVersion: '1.0',
      root: {
        id: 'win_1',
        role: 'window',
        name: 'Synthetic Form',
        children: [{ id: 'lbl_1', role: 'text', name: 'Status', value: 'Ready' }],
      },
    },
  };
}

// =============================================================================
// R4.2-AUD-01: Unforgeable Verification Capability & Unified Export/Render Checks
// =============================================================================

test('R4.2-AUD-01: no public credential-minting API is exported from engine or gateway barrels', () => {
  const forbiddenNames = [
    'mintVerification',
    'registerVerified',
    'markVerified',
    'issueVerified',
    'createVerifiedCapability',
    'grantVerification',
  ];
  const allExportNames = new Set([...Object.keys(engineExports), ...Object.keys(gatewayExports)]);
  for (const name of allExportNames) {
    for (const forbidden of forbiddenNames) {
      assert.equal(
        name.toLowerCase().includes(forbidden.toLowerCase()),
        false,
        `Unexpected public minting export: ${name}`
      );
    }
  }
});

test('R4.2-AUD-01: genuine gateway result is frozen, verified by WeakMap capability, and blocks cloning/mutation/swapping/stale sessions', async () => {
  const registry = new SessionGenerationRegistry();
  const res = await processUnifiedObservation(makeValidInput(), {
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeAccessibilityAdapter(),
    sessionRegistry: registry,
  });

  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(res.verified, true);
  assert.equal(res.exportable, true);
  assert.ok(res.sanitizedImage);
  assert.equal(Object.isFrozen(res), true);
  assert.equal(Object.isFrozen(res.sanitizedImage), true);

  assert.equal(isGatewayVerifiedResult(res), true);
  assert.equal(isGatewayVerifiedSanitizedImage(res.sanitizedImage), true);
  assert.equal(canExportUnifiedObservation(res, registry), true);

  // Attempting to mutate frozen result or image throws in strict mode
  assert.throws(() => {
    (res as { verified: boolean }).verified = false;
  }, TypeError);
  assert.throws(() => {
    (res.sanitizedImage as { dataUrl: string }).dataUrl = 'https://evil.example/x.png';
  }, TypeError);

  // Cloned result or cloned image must NEVER pass capability checks
  const clonedResult = { ...res };
  const clonedImage = { ...res.sanitizedImage };
  assert.equal(isGatewayVerifiedResult(clonedResult), false);
  assert.equal(isGatewayVerifiedSanitizedImage(clonedImage), false);
  assert.equal(canExportUnifiedObservation(clonedResult, registry), false);

  // Forged object with valid PNG bytes still fails capability check
  const pngBytes = makeValidPngBuffer(4, 4);
  const forgedImage = Object.freeze({
    width: 4,
    height: 4,
    mimeType: 'image/png' as const,
    dataUrl: toDataUrl(pngBytes),
    blob: toPngBlob(pngBytes),
  });
  assert.equal(isGatewayVerifiedSanitizedImage(forgedImage), false);

  // Swapping sanitizedImage on a cloned result fails
  const swappedResult = Object.freeze({ ...res, sanitizedImage: forgedImage });
  assert.equal(isGatewayVerifiedResult(swappedResult), false);
  assert.equal(canExportUnifiedObservation(swappedResult, registry), false);

  // Stale session invalidates export even though capability itself was validly issued
  registry.startGeneration('sess-r421-test');
  assert.equal(canExportUnifiedObservation(res, registry), false);
});

test('R4.2-AUD-01: gateway and sessionGuard reject forged envelopes, trailing zlib bytes, single zero byte, bad filter, truncated IDAT, wrong dims, and Blob mismatch', async () => {
  const ihdr = buildChunk('IHDR', makeIhdr(4, 4));
  const iend = buildChunk('IEND', Buffer.alloc(0));
  const validZlib = deflateSync(makeRawScanlines(4, 4, 0));

  const cases: Array<{ label: string; buf: Buffer; w?: number; h?: number }> = [
    {
      label: 'forged fake PNG envelope',
      buf: Buffer.concat([PNG_SIG, Buffer.alloc(64, 0x42)]),
    },
    {
      label: 'trailing zlib garbage bytes',
      buf: Buffer.concat([
        PNG_SIG,
        ihdr,
        buildChunk('IDAT', Buffer.concat([validZlib, Buffer.from([0xde, 0xad, 0xbe, 0xef])])),
        iend,
      ]),
    },
    {
      label: 'single trailing zero byte in zlib stream',
      buf: Buffer.concat([
        PNG_SIG,
        ihdr,
        buildChunk('IDAT', Buffer.concat([validZlib, Buffer.from([0x00])])),
        iend,
      ]),
    },
    {
      label: 'invalid scanline filter byte',
      buf: Buffer.concat([
        PNG_SIG,
        ihdr,
        buildChunk('IDAT', deflateSync(makeRawScanlines(4, 4, 9))),
        iend,
      ]),
    },
    {
      label: 'truncated IDAT stream',
      buf: Buffer.concat([
        PNG_SIG,
        ihdr,
        buildChunk('IDAT', validZlib.subarray(0, Math.max(1, validZlib.length - 4))),
        iend,
      ]),
    },
    {
      label: 'wrong expected dimensions',
      buf: makeValidPngBuffer(4, 4),
      w: 8,
      h: 8,
    },
  ];

  for (const tc of cases) {
    const dataUrl = toDataUrl(tc.buf);
    const blob = toPngBlob(tc.buf);
    const w = tc.w ?? 4;
    const h = tc.h ?? 4;

    // Direct async validator rejects
    assert.equal((await validateSanitizedPngDataUrlAsync(dataUrl, w, h)).ok, false, tc.label);

    // Authoritative gateway rejects and never mints verification capability
    const registry = new SessionGenerationRegistry();
    const res = await processUnifiedObservation(makeValidInput(), {
      visualAdapter: makeVisualAdapter({ dataUrl, blob, width: w, height: h }),
      accessibilityAdapter: makeAccessibilityAdapter(),
      sessionRegistry: registry,
    });
    assert.equal(res.verified, false, `gateway must reject ${tc.label}`);
    assert.equal(res.exportable, false, `gateway must block export for ${tc.label}`);
    assert.equal(res.sanitizedImage, null, `gateway must withhold image for ${tc.label}`);
    assert.equal(isGatewayVerifiedResult(res), false, `no capability for ${tc.label}`);
    assert.equal(canExportUnifiedObservation(res, registry), false, tc.label);

    // Standalone v0.1 async export guard rejects
    const engineRes = makeEngineResult(dataUrl, blob, w, h);
    assert.equal(
      await canExportSanitizedResultAsync({
        isProcessing: false,
        pipelineStatus: 'completed',
        result: engineRes,
        activeGenerationId: 1,
        resultGenerationId: 1,
      }),
      false,
      `canExportSanitizedResultAsync must reject ${tc.label}`
    );
  }

  // Blob/DataURL byte mismatch
  const validBufA = makeValidPngBuffer(4, 4);
  const validBufB = Buffer.concat([
    PNG_SIG,
    buildChunk('IHDR', makeIhdr(4, 4)),
    buildChunk('IDAT', deflateSync(makeRawScanlines(4, 4, 1))),
    iend,
  ]);
  const mismatchEngineRes = makeEngineResult(toDataUrl(validBufA), toPngBlob(validBufB), 4, 4);
  assert.equal(
    canExportSanitizedResult({
      isProcessing: false,
      pipelineStatus: 'completed',
      result: mismatchEngineRes,
      activeGenerationId: 1,
      resultGenerationId: 1,
    }),
    true,
    'sync check validates envelope only'
  );
  assert.equal(
    await canExportSanitizedResultAsync({
      isProcessing: false,
      pipelineStatus: 'completed',
      result: mismatchEngineRes,
      activeGenerationId: 1,
      resultGenerationId: 1,
    }),
    false,
    'async export check must reject Blob/DataURL byte mismatch'
  );

  // Genuine matching PNG passes async export check
  const matchingEngineRes = makeEngineResult(toDataUrl(validBufA), toPngBlob(validBufA), 4, 4);
  assert.equal(
    await canExportSanitizedResultAsync({
      isProcessing: false,
      pipelineStatus: 'completed',
      result: matchingEngineRes,
      activeGenerationId: 1,
      resultGenerationId: 1,
    }),
    true
  );
});

test('R4.2-AUD-01: downstream UI components enforce unified capability and async PNG validation', () => {
  const gatewayUi = readFileSync(
    join(process.cwd(), 'src/components/UnifiedGatewayWorkspace.tsx'),
    'utf8'
  );
  assert.match(gatewayUi, /canRenderUnifiedObservationPreview\(result,\s*registryRef\.current,\s*isProcessing\)/);
  assert.match(gatewayUi, /canExportUnifiedObservation\(result,\s*registry\)/);
  assert.doesNotMatch(gatewayUi, /isSafePngDataUriFormat\(/);

  const viewportUi = readFileSync(
    join(process.cwd(), 'src/components/ComparisonViewport.tsx'),
    'utf8'
  );
  assert.match(viewportUi, /validateSanitizedPngDataUrlAsync\(/);
  assert.match(viewportUi, /byteArraysEqual\(/);
  assert.match(viewportUi, /isSanitizedAsyncVerified/);

  const appUi = readFileSync(join(process.cwd(), 'src/App.tsx'), 'utf8');
  assert.match(appUi, /canExportSanitizedResultAsync\(/);
  assert.match(appUi, /isExportAsyncVerified/);
});

// =============================================================================
// R4.2-AUD-04: Skip Already-Quarantined Prior Reset Wait
// =============================================================================

test('R4.2-AUD-04: selectPriorResetToAwait skips quarantined epochs and preserves bounded wait for non-quarantined resets', async () => {
  const neverResolves = new Promise<void>(() => undefined);
  let resolveSlow!: () => void;
  const slowReset = new Promise<void>((resolve) => {
    resolveSlow = resolve;
  });

  // Scenario 1: quarantined prior epoch reset must be skipped
  const resets1 = new Map<number, Promise<void>>([[0, neverResolves]]);
  const quarantined1 = new Set<number>([0]);
  assert.equal(selectPriorResetToAwait(0, resets1, quarantined1), null);

  // Scenario 2: non-quarantined prior epoch reset must still be awaited
  const resets2 = new Map<number, Promise<void>>([[0, slowReset]]);
  const quarantined2 = new Set<number>();
  assert.equal(selectPriorResetToAwait(0, resets2, quarantined2), slowReset);

  // Scenario 3: missing prior reset returns null
  assert.equal(selectPriorResetToAwait(5, resets2, quarantined2), null);

  // Scenario 4: mixed epochs (0 quarantined hung, 1 active non-quarantined)
  const resets4 = new Map<number, Promise<void>>([
    [0, neverResolves],
    [1, slowReset],
  ]);
  const quarantined4 = new Set<number>([0]);
  assert.equal(selectPriorResetToAwait(0, resets4, quarantined4), null);
  assert.equal(selectPriorResetToAwait(1, resets4, quarantined4), slowReset);

  // Release slowReset cleanly
  resolveSlow();
  await slowReset;

  // Scenario 5: verify production wiring in privacyEngine.ts
  const privacyEngineSrc = readFileSync(
    join(process.cwd(), 'src/engine/privacyEngine.ts'),
    'utf8'
  );
  assert.match(
    privacyEngineSrc,
    /selectPriorResetToAwait\(\s*expectedEpoch - 1,\s*activeResetsByEpoch,\s*quarantinedEpochs\s*\)/
  );
  assert.match(privacyEngineSrc, /\.filter\(\(\[epoch\]\) => !quarantinedEpochSet\.has\(epoch\)\)/);
  assert.match(
    privacyEngineSrc,
    /selectNonQuarantinedPendingResets\(activeResetsByEpoch,\s*quarantinedEpochs\)/
  );

  // Scenario 6: epoch isolation via SessionGenerationRegistry stays intact
  const registry = new SessionGenerationRegistry();
  const g1 = registry.startGeneration('sess-iso');
  const g2 = registry.startGeneration('sess-iso');
  assert.equal(registry.isCurrent('sess-iso', g1), false);
  assert.equal(registry.isCurrent('sess-iso', g2), true);
});

// =============================================================================
// R4.2-AUD-02 & R4.2-AUD-03: Identifier Secret Detector Precision & Recall
// =============================================================================

test('R4.2-AUD-02: rejects all 23 newly confirmed missed credential identifier patterns', () => {
  const missed = [
    'userToken',
    'myToken',
    'sessionToken',
    'csrfToken',
    'sessionKey',
    'userKey',
    'myPass',
    'adminPwd',
    'userPin',
    'loginOtp',
    'cardCvv',
    'mySsn',
    'dbCreds',
    'apiAuth',
    'clientAuth',
    'accessKey',
    'authKey',
    'userPassphrase',
    'my_pass_123',
    'my_tok_99',
    'user_key_99',
    'apiAuth1',
    'sessionAuth99',
  ];

  for (const id of missed) {
    assert.equal(
      validateSafeIdentifier(id, 'observationId').ok,
      false,
      `Expected sensitive identifier to be rejected: ${id}`
    );
  }
});

test('R4.2-AUD-03: fixes schema key and year-suffixed report false positives while preserving year policy and bypass rejections', () => {
  const allowed = [
    'primaryKey1',
    'foreignKey2',
    'cacheKey1',
    'sortKey2',
    'secretary-annual-report-2026',
    'secretary-2026',
    'secretary-1999',
    'secretary-meeting-2026',
    'secretary-notes-1',
    'secretariat-doc-2',
    'cupbearer-id',
    'mySecretaryNotes',
    'office-secretary-roster',
    'compass123',
    'monkey99',
    'local-gateway-session-1',
    'user-profile-1',
    'my-document-2',
    'obs-001',
  ];

  for (const id of allowed) {
    assert.equal(
      validateSafeIdentifier(id, 'observationId').ok,
      true,
      `Expected benign identifier to be allowed: ${id}`
    );
  }

  const stillRejected = [
    'secretary-2026-99',
    'secretary-annual-2026-99',
    'secretary-99',
    'secretary-2100',
    'secretary-1899',
    'primaryKeySecret1',
    'userPrimaryKey1',
    'aB1cD2eF3gH4iJ5kL6mN-2026',
  ];

  for (const id of stillRejected) {
    assert.equal(
      validateSafeIdentifier(id, 'observationId').ok,
      false,
      `Expected identifier to remain rejected: ${id}`
    );
  }
});
