import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { deflateSync } from 'node:zlib';
import * as engineExports from '../src/engine/index.ts';
import {
  canExportUnifiedObservation,
  DEFAULT_PRIVACY_POLICY,
  generateOpaqueUuidV4,
  isGatewayVerifiedResult,
  isOpaqueUuidV4,
  OPAQUE_UUID_V4_REGEX,
  processUnifiedObservation,
  sanitizeRawAccessibilityTree,
  selectNonQuarantinedPendingResets,
  SessionGenerationRegistry,
  validateOpaqueUuidV4Identifier,
  validateSafeIdentifier,
  type AccessibilityEngineAdapter,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type UnifiedObservationInput,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import * as gatewayExports from '../src/engine/gateway/index.ts';
import { getSanitizedOutputCaption } from '../src/components/ComparisonViewport.tsx';

// ---------------------------------------------------------------------------
// Synthetic PNG & adapter fixtures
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
  height = 4,
  verificationNote = 'VERIFIED: Synthetic verification complete.'
): EngineProcessingResult {
  return {
    status: 'completed',
    verificationStatus: 'VERIFIED',
    verified: true,
    verificationNote,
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
  verificationNote?: string;
}): VisualEngineAdapter {
  const w = 4;
  const h = 4;
  const pngBytes = makeValidPngBuffer(w, h);
  const dataUrl = toDataUrl(pngBytes);
  const blob = toPngBlob(pngBytes);

  return {
    async process(_screenshot, snapshot, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snapshot.fingerprint,
        result: makeEngineResult(dataUrl, blob, w, h, overrides?.verificationNote),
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

function makeAccessibilityAdapter(
  mutateTree?: (tree: NonNullable<ReturnType<typeof sanitizeRawAccessibilityTree>['sanitizedTree']>) => unknown
): AccessibilityEngineAdapter {
  return {
    process(rawTree, snapshot, ctx) {
      const base = sanitizeRawAccessibilityTree(rawTree, snapshot.policy);
      if (mutateTree && base.sanitizedTree) {
        const replacement = mutateTree(base.sanitizedTree);
        if (replacement !== undefined) {
          return {
            observationId: ctx.observationId,
            policyVersion: ctx.policyVersion,
            policyFingerprint: snapshot.fingerprint,
            result: {
              ...base,
              sanitizedTree: replacement as typeof base.sanitizedTree,
            },
          };
        }
      }
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snapshot.fingerprint,
        result: base,
      };
    },
  };
}

function makeValidInput(overrides?: Partial<UnifiedObservationInput>): UnifiedObservationInput {
  return {
    sessionId: 'sess-r422-test',
    observationId: 'obs-r422-001',
    capturedAt: '2026-12-26T00:00:00Z',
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
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// 1. R4.2.1-AUD-01 — Deep immutability & snapshot integrity
// ---------------------------------------------------------------------------

test('R4.2.2 (AUD-01): verified results and all nested payloads are deeply frozen', async () => {
  const registry = new SessionGenerationRegistry();
  const result = await processUnifiedObservation(makeValidInput(), {
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeAccessibilityAdapter(),
    sessionRegistry: registry,
  });

  assert.equal(result.verificationStatus, 'VERIFIED');
  assert.equal(isGatewayVerifiedResult(result), true);
  assert.equal(canExportUnifiedObservation(result, registry), true);
  assert.ok(result.sanitizedAccessibilityTree);
  assert.ok(result.sanitizedAccessibilityTree.children);
  const firstChild = result.sanitizedAccessibilityTree.children[0];
  assert.ok(firstChild);

  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.sanitizedImage), true);
  assert.equal(Object.isFrozen(result.sanitizedAccessibilityTree), true);
  assert.equal(Object.isFrozen(result.sanitizedAccessibilityTree.children), true);
  assert.equal(Object.isFrozen(firstChild), true);
  assert.equal(Object.isFrozen(result.combinedDetectionMetadata), true);
  assert.equal(Object.isFrozen(result.combinedDetectionMetadata.consistency), true);
  assert.equal(Object.isFrozen(result.combinedDetectionMetadata.consistency.notes), true);
  assert.equal(Object.isFrozen(result.residualOcrVerification), true);
  assert.equal(Object.isFrozen(result.visualVerification), true);
  assert.equal(Object.isFrozen(result.accessibilityVerification), true);

  // Mutation attempts must throw TypeError in strict mode and leave values intact.
  assert.throws(() => {
    (result.sanitizedAccessibilityTree as { name: string }).name = 'TAMPERED';
  }, TypeError);
  assert.throws(() => {
    (firstChild as { name: string }).name = 'TAMPERED';
  }, TypeError);
  assert.throws(() => {
    (result.sanitizedAccessibilityTree!.children as unknown[]).push({ id: 'evil' });
  }, TypeError);
  assert.throws(() => {
    result.combinedDetectionMetadata.consistency.notes.push('INJECTED_NOTE');
  }, TypeError);
  assert.throws(() => {
    (result.visualVerification as { safeNote: string }).safeNote = 'TAMPERED';
  }, TypeError);
  assert.throws(() => {
    (result.accessibilityVerification as { safeNote: string }).safeNote = 'TAMPERED';
  }, TypeError);
  assert.throws(() => {
    (result.residualOcrVerification as { passed: boolean }).passed = false;
  }, TypeError);

  assert.equal(result.sanitizedAccessibilityTree.name, 'Synthetic Form');
  assert.equal(result.residualOcrVerification.passed, true);
  assert.equal(canExportUnifiedObservation(result, registry), true);
});

test('R4.2.2 (AUD-01): adapter retaining nested reference cannot mutate published result', async () => {
  const registry = new SessionGenerationRegistry();
  let retainedNode: { name: string } | null = null;
  let retainedChildren: unknown[] | null = null;

  const adapter = makeAccessibilityAdapter((tree) => {
    const child = { id: 'held_1', role: 'text', name: 'Original Label', children: [] };
    const children = [child];
    retainedNode = child;
    retainedChildren = children;
    return { ...tree, children };
  });

  const result = await processUnifiedObservation(makeValidInput(), {
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: adapter,
    sessionRegistry: registry,
  });

  assert.equal(result.verificationStatus, 'VERIFIED');
  assert.ok(retainedNode && retainedChildren);
  assert.ok(result.sanitizedAccessibilityTree?.children);
  (retainedNode as { name: string }).name = 'alice@example.com';
  (retainedChildren as unknown[]).push({ id: 'injected', role: 'text', name: 'SECRET' });

  assert.equal(result.sanitizedAccessibilityTree.children.length, 1);
  assert.equal(result.sanitizedAccessibilityTree.children[0].name, 'Original Label');
  assert.equal(canExportUnifiedObservation(result, registry), true);
});

test('R4.2.2 (AUD-01): cyclic payload fails closed without issuing capability', async () => {
  const registry = new SessionGenerationRegistry();
  const adapter = makeAccessibilityAdapter((tree) => {
    const cyclic: Record<string, unknown> = { ...tree, children: [] };
    cyclic.self = cyclic;
    return cyclic;
  });

  const result = await processUnifiedObservation(makeValidInput(), {
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: adapter,
    sessionRegistry: registry,
  });

  assert.equal(result.verificationStatus, 'FAILED');
  assert.equal(result.verified, false);
  assert.equal(result.exportable, false);
  assert.equal(result.sanitizedImage, null);
  assert.equal(result.sanitizedAccessibilityTree, null);
  assert.equal(isGatewayVerifiedResult(result), false);
  assert.equal(canExportUnifiedObservation(result, registry), false);
  assert.equal(Object.isFrozen(result), true);
});

test('R4.2.2 (AUD-01): getter/accessor property is rejected without ever being invoked', async () => {
  const registry = new SessionGenerationRegistry();
  let getterInvoked = false;

  const adapter = makeAccessibilityAdapter((tree) => {
    const withGetter: Record<string, unknown> = { ...tree };
    Object.defineProperty(withGetter, 'name', {
      enumerable: true,
      configurable: true,
      get() {
        getterInvoked = true;
        return 'SHOULD_NEVER_BE_READ';
      },
    });
    return withGetter;
  });

  const result = await processUnifiedObservation(makeValidInput(), {
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: adapter,
    sessionRegistry: registry,
  });

  assert.equal(getterInvoked, false, 'Untrusted getter must never be invoked');
  assert.equal(result.verificationStatus, 'FAILED');
  assert.equal(result.verified, false);
  assert.equal(result.exportable, false);
  assert.equal(isGatewayVerifiedResult(result), false);
  assert.equal(canExportUnifiedObservation(result, registry), false);
});

test('R4.2.2 (AUD-01): unsupported mutable built-ins fail closed without capability', async () => {
  class CustomBox {
    value = 'mutable';
  }
  const payloads: Array<[string, unknown]> = [
    ['Map', new Map([['k', 'v']])],
    ['Set', new Set(['v'])],
    ['Uint8Array', new Uint8Array([1, 2, 3])],
    ['Date', new Date('2026-01-01T00:00:00Z')],
    ['class instance', new CustomBox()],
    ['function', () => 'evil'],
  ];

  for (const [label, extra] of payloads) {
    const registry = new SessionGenerationRegistry();
    const adapter = makeAccessibilityAdapter((tree) => ({
      ...tree,
      extra,
    }));

    const result = await processUnifiedObservation(makeValidInput(), {
      visualAdapter: makeVisualAdapter(),
      accessibilityAdapter: adapter,
      sessionRegistry: registry,
    });

    assert.equal(result.verificationStatus, 'FAILED', `${label} must fail closed`);
    assert.equal(result.verified, false, `${label} must not be verified`);
    assert.equal(result.exportable, false, `${label} must not be exportable`);
    assert.equal(isGatewayVerifiedResult(result), false, `${label} must not receive capability`);
    assert.equal(canExportUnifiedObservation(result, registry), false, `${label} must not export`);
  }
});

// ---------------------------------------------------------------------------
// 2. R4.2.1-AUD-02 — Capability bound to issuing SessionGenerationRegistry
// ---------------------------------------------------------------------------

test('R4.2.2 (AUD-02): cross-registry replay is rejected even with matching sessionId and generationId', async () => {
  const regA = new SessionGenerationRegistry();
  const regB = new SessionGenerationRegistry();

  const input = makeValidInput({ sessionId: 'sess-shared-id' });
  const result = await processUnifiedObservation(input, {
    visualAdapter: makeVisualAdapter(),
    accessibilityAdapter: makeAccessibilityAdapter(),
    sessionRegistry: regA,
  });

  assert.equal(result.verificationStatus, 'VERIFIED');
  assert.equal(canExportUnifiedObservation(result, regA), true);

  // Advance regB to the exact same sessionId & generationId
  const genB = regB.startGeneration(result.sessionId);
  assert.equal(genB, result.generationId);
  assert.equal(regB.commitResult(result.sessionId, genB), true);
  assert.equal(regB.isCurrent(result.sessionId, result.generationId), true);

  // Cross-registry replay MUST be rejected
  assert.equal(canExportUnifiedObservation(result, regB), false);

  // Cloned/forged result MUST be rejected even against regA
  const forged = Object.freeze({ ...result });
  assert.equal(isGatewayVerifiedResult(forged), false);
  assert.equal(canExportUnifiedObservation(forged, regA), false);

  // Invalidating regA rejects export on regA
  regA.invalidateSession(result.sessionId);
  assert.equal(canExportUnifiedObservation(result, regA), false);

  // Ensure no minting/binding helper is exported publicly
  for (const mod of [engineExports, gatewayExports]) {
    const keys = Object.keys(mod);
    for (const k of keys) {
      assert.equal(/mint|registerVerified|bindRegistry/i.test(k), false, `Forbidden export: ${k}`);
    }
  }
});

// ---------------------------------------------------------------------------
// 3. R4.2.1-AUD-07 — metaAudit failure frozen & canonicalBytes removed
// ---------------------------------------------------------------------------

test('R4.2.2 (AUD-07): metaAudit failure is deeply frozen and never receives a capability', async () => {
  const registry = new SessionGenerationRegistry();
  const result = await processUnifiedObservation(makeValidInput(), {
    visualAdapter: makeVisualAdapter({
      verificationNote: 'Contact synthetic.user@example.com for details',
    }),
    accessibilityAdapter: makeAccessibilityAdapter(),
    sessionRegistry: registry,
  });

  assert.equal(result.verificationStatus, 'FAILED');
  assert.equal(result.verified, false);
  assert.equal(result.exportable, false);
  assert.equal(result.safeErrorMetadata?.code, 'METADATA_LEAK_DETECTED');
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.safeErrorMetadata), true);
  assert.equal(Object.isFrozen(result.combinedDetectionMetadata), true);
  assert.equal(Object.isFrozen(result.residualOcrVerification), true);
  assert.equal(isGatewayVerifiedResult(result), false);
  assert.equal(canExportUnifiedObservation(result, registry), false);

  // Verify unused canonicalBytes / canonicalRecordBytes were removed from unifiedGateway.ts
  const gatewaySrc = readFileSync(
    join(process.cwd(), 'src/engine/gateway/unifiedGateway.ts'),
    'utf8'
  );
  assert.equal(gatewaySrc.includes('canonicalBytes'), false);
  assert.equal(gatewaySrc.includes('canonicalRecordBytes'), false);
});

// ---------------------------------------------------------------------------
// 4. Future CUA boundary UUIDv4 helper (without altering existing synthetic IDs)
// ---------------------------------------------------------------------------

test('R4.2.2: UUIDv4 opaque identifier helpers validate strictly without changing synthetic ID rules', () => {
  const validV4 = '550e8400-e29b-41d4-a716-446655440000';
  const generated = generateOpaqueUuidV4();
  assert.ok(generated !== null);
  assert.equal(isOpaqueUuidV4(generated), true);
  assert.equal(OPAQUE_UUID_V4_REGEX.test(generated), true);

  assert.equal(isOpaqueUuidV4(validV4), true);
  assert.equal(validateOpaqueUuidV4Identifier(validV4, 'sessionId').ok, true);
  assert.equal(validateOpaqueUuidV4Identifier(generated, 'observationId').ok, true);

  // Reject v1, v3, v5, invalid variant, and arbitrary non-UUID strings
  const invalidIds = [
    '550e8400-e29b-11d4-a716-446655440000', // v1
    '550e8400-e29b-31d4-a716-446655440000', // v3
    '550e8400-e29b-51d4-a716-446655440000', // v5
    '550e8400-e29b-41d4-7716-446655440000', // invalid RFC 4122 variant nibble
    'sess-demo-001',
    'alice@example.com',
    '',
    null,
    12345,
  ];
  for (const id of invalidIds) {
    assert.equal(isOpaqueUuidV4(id), false, `Expected UUIDv4 rejection for ${String(id)}`);
    assert.equal(validateOpaqueUuidV4Identifier(id, 'sessionId').ok, false);
  }

  // Existing synthetic demo identifiers continue to work with validateSafeIdentifier
  assert.equal(validateSafeIdentifier('sess-demo-001', 'sessionId').ok, true);
  assert.equal(validateSafeIdentifier('secretary-annual-report-2026', 'observationId').ok, true);
});

// ---------------------------------------------------------------------------
// 5. R4.2.1-AUD-05 — Quarantined reset filtering in awaitPendingOcrReset()
// ---------------------------------------------------------------------------

test('R4.2.2 (AUD-05): selectNonQuarantinedPendingResets skips quarantined epochs and keeps active resets', async () => {
  const hungQuarantined = new Promise<void>(() => {
    // intentionally never resolves
  });
  let activeResolved = false;
  const healthyReset = Promise.resolve().then(() => {
    activeResolved = true;
  });

  const resets = new Map<number, Promise<void>>([
    [1, hungQuarantined],
    [2, healthyReset],
  ]);
  const quarantined = new Set<number>([1]);

  const selected = selectNonQuarantinedPendingResets(resets, quarantined);
  assert.equal(selected.length, 1);
  assert.equal(selected[0], healthyReset);
  await Promise.allSettled(selected);
  assert.equal(activeResolved, true);

  // Confirm privacyEngine.ts uses the helper inside awaitPendingOcrReset()
  const engineSrc = readFileSync(
    join(process.cwd(), 'src/engine/privacyEngine.ts'),
    'utf8'
  );
  assert.match(
    engineSrc,
    /awaitPendingOcrReset[\s\S]{0,200}selectNonQuarantinedPendingResets\(activeResetsByEpoch,\s*quarantinedEpochs\)/
  );
});

// ---------------------------------------------------------------------------
// 6. R4.2.1-AUD-06 — ComparisonViewport caption consistency
// ---------------------------------------------------------------------------

test('R4.2.2 (AUD-06): ComparisonViewport caption shows verified masks only after async verification succeeds', () => {
  // Pending async verification must NOT claim masks are verified
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: true,
      redactedCount: 3,
      isProcessing: false,
      asyncVerificationState: 'pending',
    }),
    'Verifying…'
  );

  // Failed async verification must NOT claim masks are verified
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: true,
      redactedCount: 3,
      isProcessing: false,
      asyncVerificationState: 'failed',
    }),
    'Unverified'
  );

  // Idle with unverified result
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: false,
      redactedCount: 0,
      isProcessing: false,
      asyncVerificationState: 'idle',
    }),
    'Unverified'
  );

  // Processing state
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: false,
      redactedCount: 0,
      isProcessing: true,
      asyncVerificationState: 'idle',
    }),
    'Scanning…'
  );

  // Verified state (singular and plural)
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: true,
      redactedCount: 1,
      isProcessing: false,
      asyncVerificationState: 'verified',
    }),
    '1 mask verified'
  );
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: true,
      redactedCount: 4,
      isProcessing: false,
      asyncVerificationState: 'verified',
    }),
    '4 masks verified'
  );

  // Even if asyncVerificationState somehow says 'verified', resultVerified=false fails closed
  assert.equal(
    getSanitizedOutputCaption({
      resultVerified: false,
      redactedCount: 4,
      isProcessing: false,
      asyncVerificationState: 'verified',
    }),
    'Unverified'
  );

  // Confirm source renders <img> only behind isSanitizedAsyncVerified and caption via helper
  const viewportSrc = readFileSync(
    join(process.cwd(), 'src/components/ComparisonViewport.tsx'),
    'utf8'
  );
  assert.match(viewportSrc, /getSanitizedOutputCaption\(/);
  assert.match(viewportSrc, /isSanitizedAsyncVerified\s*&&\s*result\?\.sanitizedDataUrl/);
});
