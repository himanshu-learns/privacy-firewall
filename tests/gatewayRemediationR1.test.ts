import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canExportUnifiedObservation,
  createCanonicalPolicySnapshot,
  createDefaultAccessibilityEngineAdapter,
  DEFAULT_PRIVACY_POLICY,
  enqueueOcrWorkWithControl,
  processUnifiedObservation,
  SessionGenerationRegistry,
  validateSafeIdentifier,
  verifyCanonicalPolicySnapshot,
  type AccessibilityEngineAdapter,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type OriginalOcrCoverageStats,
  type PrivacyPolicyConfig,
  type SourceImagePayload,
  type UnifiedObservationInput,
  type VisualEngineAdapter,
} from '../src/engine/index.ts';
import {
  createValidTestPngBuffer,
  createValidTestPngDataUrl,
} from './helpers/pngFixture.ts';

const VALID_TEST_PNG_BUFFER = createValidTestPngBuffer(800, 600);
const VALID_TEST_PNG_DATA_URL = createValidTestPngDataUrl(800, 600);

function makeFakeScreenshot(width = 800, height = 600): SourceImagePayload {
  return {
    fileName: 'synthetic.png',
    mimeType: 'image/png',
    fileSizeBytes: 1024,
    width,
    height,
    isSyntheticExample: true,
    sourceCanvas: {} as HTMLCanvasElement,
    previewDataUrl: 'data:image/png;base64,AAAA',
  };
}

function makeVerifiedVisualResult(
  overrides: Partial<EngineProcessingResult> = {}
): EngineProcessingResult {
  return {
    status: 'completed',
    verificationStatus: 'VERIFIED',
    verified: true,
    verificationNote: 'Synthetic visual engine pass.',
    imageWidth: 800,
    imageHeight: 600,
    durationMs: 12,
    ocrDurationMs: 10,
    ocrMeanConfidence: 95,
    totalWordsScanned: 4,
    detections: [
      {
        id: 'det_vis_1',
        category: 'email',
        categoryLabel: 'Email Address',
        certainty: 'confirmed',
        ruleName: 'RFC Email Pattern',
        validationNote: 'Format verified',
        ocrConfidence: 95,
        patternConfidence: 98,
        combinedConfidence: 96,
        tokenLength: 24,
        bbox: { x0: 10, y0: 10, x1: 200, y1: 40 },
        hasReliableBoundingBox: true,
        policyEnabled: true,
        redacted: true,
        redactionStatusLabel: 'Redacted (Opaque Mask)',
        verifiedMask: true,
      },
    ],
    confirmedDetections: [],
    uncertainDetections: [],
    redactedCount: 1,
    categoriesDetected: ['email'],
    sanitizedDataUrl: VALID_TEST_PNG_DATA_URL,
    sanitizedBlob: new Blob([new Uint8Array(VALID_TEST_PNG_BUFFER)], { type: 'image/png' }),
    ...overrides,
  };
}

function makeResidualOcr(
  words: string[] = ['Safe', 'Header'],
  meanConfidence = 95
): OcrExtractionResult {
  return {
    lines:
      words.length === 0
        ? []
        : [
            {
              text: words.join(' '),
              confidence: meanConfidence,
              bbox: { x0: 0, y0: 0, x1: 300, y1: 25 },
              words: words.map((w, i) => ({
                text: w,
                confidence: meanConfidence,
                bbox: { x0: i * 60, y0: 0, x1: i * 60 + 50, y1: 25 },
                symbols: [],
              })),
            },
          ],
    meanConfidence: words.length > 0 ? meanConfidence : 0,
    totalWords: words.length,
    ocrDurationMs: 8,
  };
}

function makeValidTree() {
  return {
    schemaVersion: '1.0',
    root: {
      id: 'win_1',
      role: 'window',
      name: 'Workspace',
      children: [{ id: 'txt_1', role: 'textbox', name: 'Email', value: 'safe@example.com' }],
    },
  };
}

function makeBaseInput(overrides: Partial<UnifiedObservationInput> = {}): UnifiedObservationInput {
  return {
    sessionId: 'local-session-1',
    observationId: 'obs_synth_001',
    capturedAt: '2026-12-20T10:00:00.000Z',
    policyVersion: 'policy-v0.3-local',
    policy: { ...DEFAULT_PRIVACY_POLICY },
    screenshot: makeFakeScreenshot(),
    accessibilityTree: makeValidTree(),
    ...overrides,
  };
}

function makeMockVisual(opts: {
  result?: EngineProcessingResult;
  residualOcr?: OcrExtractionResult;
  originalOcrStats?: OriginalOcrCoverageStats;
  healthCheck?: (sig?: AbortSignal) => Promise<{ healthy: boolean; detectedWords: number }>;
  processImpl?: VisualEngineAdapter['process'];
  resetWorker?: () => Promise<void> | void;
  observationIdOverride?: string;
  policyFingerprintOverride?: string;
} = {}): VisualEngineAdapter {
  return {
    process:
      opts.processImpl ??
      (async (_s, snap, ctx) => ({
        observationId: opts.observationIdOverride ?? ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: opts.policyFingerprintOverride ?? snap.fingerprint,
        result: opts.result ?? makeVerifiedVisualResult(),
        originalOcrStats: opts.originalOcrStats,
      })),
    async runResidualOcr() {
      return opts.residualOcr ?? makeResidualOcr();
    },
    ...(opts.healthCheck ? { runOcrHealthCheck: opts.healthCheck } : {}),
    ...(opts.resetWorker ? { resetWorker: opts.resetWorker } : {}),
  };
}

function assertAtomicBlocked(res: Awaited<ReturnType<typeof processUnifiedObservation>>) {
  assert.equal(res.verified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
}

// --- P1-1: Blocked-result metadata leakage ---

test('R1-1. Sensitive visual safeNote in VISUAL_NOT_VERIFIED is blocked and never leaked', async () => {
  const secret = 'blocked.visual@secret-test.example';
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      result: makeVerifiedVisualResult({
        status: 'failed',
        verificationStatus: 'FAILED',
        verified: false,
        sanitizedBlob: null,
        sanitizedDataUrl: null,
        verificationNote: `Failure near ${secret}`,
      }),
    }),
  });

  assertAtomicBlocked(res);
  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.safeErrorMetadata?.code, 'METADATA_LEAK_DETECTED');
  assert.equal(JSON.stringify(res).includes(secret), false);
});

test('R1-2. Sensitive accessibility safeNote in UNCLASSIFIED_FIELD is blocked and never leaked', async () => {
  const secret = 'blocked.a11y@secret-test.example';
  const leakyA11y: AccessibilityEngineAdapter = {
    process(_tree, snap, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: {
          status: 'review_required',
          verificationStatus: 'REVIEW_REQUIRED',
          verified: false,
          exportable: false,
          verificationNote: `Unclassified near ${secret}`,
          failureReasonCode: 'UNCLASSIFIED_FIELD',
          durationMs: 2,
          nodesInspected: 1,
          nodesRedacted: 0,
          fieldsInspected: 1,
          fieldsRedacted: 0,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          redactedCount: 0,
          categoriesDetected: [],
          sanitizedTree: null,
          warnings: [],
          auditMeta: { policyApplied: snap.policy, strictUnknownFields: true },
        } as any,
      };
    },
  };

  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual(),
    accessibilityAdapter: leakyA11y,
  });

  assertAtomicBlocked(res);
  assert.equal(res.safeErrorMetadata?.code, 'METADATA_LEAK_DETECTED');
  assert.equal(JSON.stringify(res).includes(secret), false);
});

test('R1-3. Sensitive note in OBSERVATION_ID_MISMATCH is blocked and never leaked', async () => {
  const secret = 'mismatch.leak@secret-test.example';
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      observationIdOverride: 'obs_WRONG_123',
      result: makeVerifiedVisualResult({
        verificationNote: `Mismatch debug ${secret}`,
      }),
    }),
  });

  assertAtomicBlocked(res);
  assert.equal(res.safeErrorMetadata?.code, 'METADATA_LEAK_DETECTED');
  assert.equal(JSON.stringify(res).includes(secret), false);
});

test('R1-4. Arbitrary non-sensitive channel notes are NOT forwarded verbatim on blocked or verified paths', async () => {
  const customVisNote = 'CUSTOM_INTERNAL_VISUAL_TEXT_XYZ';
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      result: makeVerifiedVisualResult({
        status: 'failed',
        verificationStatus: 'FAILED',
        verified: false,
        sanitizedBlob: null,
        sanitizedDataUrl: null,
        verificationNote: customVisNote,
      }),
    }),
  });

  assertAtomicBlocked(res);
  assert.equal(res.safeErrorMetadata?.code, 'VISUAL_NOT_VERIFIED');
  assert.equal(res.visualVerification?.safeNote.includes(customVisNote), false);
  assert.equal(JSON.stringify(res).includes(customVisNote), false);

  const okRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      result: makeVerifiedVisualResult({ verificationNote: customVisNote }),
    }),
  });
  assert.equal(okRes.verificationStatus, 'VERIFIED');
  assert.equal(okRes.visualVerification?.safeNote.includes(customVisNote), false);
});

test('R1-5. Metadata leak in verified path still triggers METADATA_LEAK_DETECTED', async () => {
  const secret = 'verified.note.leak@secret-test.example';
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      result: makeVerifiedVisualResult({
        verificationNote: `Verified near ${secret}`,
      }),
    }),
  });

  assertAtomicBlocked(res);
  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.safeErrorMetadata?.code, 'METADATA_LEAK_DETECTED');
  assert.equal(JSON.stringify(res).includes(secret), false);
});

// --- P1-2: Identifier validation ---

test('R1-6. Sensitive sessionId, observationId, and policyVersion are rejected without echoing', async () => {
  const badSession = 'alice@secret-corp.example';
  const badObs = 'sk_test_1234567890abcdef';
  const badVer = 'token=ghp_1234567890abcdefghijklmnopqrstuvwx';

  const rSess = await processUnifiedObservation(makeBaseInput({ sessionId: badSession }));
  assertAtomicBlocked(rSess);
  assert.equal(rSess.safeErrorMetadata?.code, 'INVALID_OBSERVATION_METADATA');
  assert.equal(JSON.stringify(rSess).includes(badSession), false);

  const rObs = await processUnifiedObservation(makeBaseInput({ observationId: badObs }));
  assertAtomicBlocked(rObs);
  assert.equal(rObs.safeErrorMetadata?.code, 'INVALID_OBSERVATION_METADATA');
  assert.equal(JSON.stringify(rObs).includes(badObs), false);

  const rVer = await processUnifiedObservation(makeBaseInput({ policyVersion: badVer }));
  assertAtomicBlocked(rVer);
  assert.equal(rVer.safeErrorMetadata?.code, 'INVALID_OBSERVATION_METADATA');
  assert.equal(JSON.stringify(rVer).includes(badVer), false);

  const rTraversal = await processUnifiedObservation(makeBaseInput({ observationId: 'obs..secret' }));
  assertAtomicBlocked(rTraversal);
  assert.equal(rTraversal.safeErrorMetadata?.code, 'INVALID_OBSERVATION_METADATA');

  const rTooLong = await processUnifiedObservation(makeBaseInput({ sessionId: 'a'.repeat(129) }));
  assertAtomicBlocked(rTooLong);
  assert.equal(rTooLong.safeErrorMetadata?.code, 'INVALID_OBSERVATION_METADATA');
});

test('R1-7. Safe UUIDs and ordinary internal identifiers remain accepted', () => {
  const validIds = [
    '550e8400-e29b-41d4-a716-446655440000',
    'local-gateway-session-1',
    'obs_synth_ab12cd',
    'policy-v0.3-local',
    'stream:alpha.1',
  ];
  for (const id of validIds) {
    assert.equal(validateSafeIdentifier(id, 'observationId').ok, true, `Expected ${id} valid`);
  }
  assert.equal(validateSafeIdentifier('obs-password-123', 'observationId').ok, false);
  assert.equal(validateSafeIdentifier('9f86d081884c7d659a2feaa0c55ad015', 'observationId').ok, false);
});

// --- P2-3: Policy object hardening ---

test('R1-8. Hardened policy validation rejects prototype inheritance, missing own props, getters, symbols, and invalid types', () => {
  const inherited = Object.create(DEFAULT_PRIVACY_POLICY);
  assert.equal(createCanonicalPolicySnapshot(inherited).ok, false);

  const missingOwn = { ...DEFAULT_PRIVACY_POLICY } as Partial<PrivacyPolicyConfig>;
  delete missingOwn.protectEmails;
  assert.equal(createCanonicalPolicySnapshot(missingOwn).ok, false);

  const withGetter: Record<string, unknown> = { ...DEFAULT_PRIVACY_POLICY };
  Object.defineProperty(withGetter, 'protectEmails', {
    enumerable: true,
    get() {
      return true;
    },
  });
  assert.equal(createCanonicalPolicySnapshot(withGetter).ok, false);

  const withNonEnum: Record<string, unknown> = { ...DEFAULT_PRIVACY_POLICY };
  Object.defineProperty(withNonEnum, 'hiddenBypass', {
    value: true,
    enumerable: false,
  });
  assert.equal(createCanonicalPolicySnapshot(withNonEnum).ok, false);

  const withSymbol: Record<PropertyKey, unknown> = { ...DEFAULT_PRIVACY_POLICY };
  withSymbol[Symbol('sneaky')] = true;
  assert.equal(createCanonicalPolicySnapshot(withSymbol).ok, false);

  const badBool = { ...DEFAULT_PRIVACY_POLICY, protectPhones: 'true' };
  assert.equal(createCanonicalPolicySnapshot(badBool).ok, false);

  // Valid null-prototype object with all 6 own boolean data props passes
  const nullProto = Object.assign(Object.create(null), DEFAULT_PRIVACY_POLICY);
  const okSnap = createCanonicalPolicySnapshot(nullProto);
  assert.equal(okSnap.ok, true);
  if (okSnap.ok) {
    assert.equal(Object.isFrozen(okSnap.snapshot), true);
    assert.equal(Object.isFrozen(okSnap.snapshot.policy), true);
  }
});

// --- P2-4: Timeout, cancellation, worker reset & queue recovery ---

test('R1-9. Timeout during OCR invalidates generation, resets worker, and blocks late completion', async () => {
  const registry = new SessionGenerationRegistry();
  let resetCalls = 0;
  let signalAborted = false;
  let lateFinished = false;

  const res = await processUnifiedObservation(makeBaseInput({ timeoutMs: 30 }), {
    sessionRegistry: registry,
    visualAdapter: makeMockVisual({
      resetWorker: () => {
        resetCalls += 1;
      },
      processImpl: async (_s, snap, ctx) => {
        ctx.signal?.addEventListener('abort', () => {
          signalAborted = true;
        });
        await new Promise((r) => setTimeout(r, 100));
        lateFinished = true;
        return {
          observationId: ctx.observationId,
          policyVersion: ctx.policyVersion,
          policyFingerprint: snap.fingerprint,
          result: makeVerifiedVisualResult(),
        };
      },
    }),
  });

  assertAtomicBlocked(res);
  assert.equal(res.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.equal(signalAborted, true);
  assert.ok(resetCalls >= 1);
  assert.equal(registry.isCurrent('local-session-1', res.generationId), false);
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(lateFinished, true);
  assert.equal(registry.getSnapshot('local-session-1').resultGenerationId, null);
  assert.equal(canExportUnifiedObservation(res, registry), false);
});

test('R1-10. Timeout during accessibility processing invalidates session generation atomically', async () => {
  const registry = new SessionGenerationRegistry();
  const res = await processUnifiedObservation(makeBaseInput({ timeoutMs: 25 }), {
    sessionRegistry: registry,
    visualAdapter: makeMockVisual(),
    accessibilityAdapter: {
      async process(_tree, snap, ctx) {
        await new Promise((r) => setTimeout(r, 120));
        return {
          observationId: ctx.observationId,
          policyVersion: ctx.policyVersion,
          policyFingerprint: snap.fingerprint,
          result: {
            verificationStatus: 'VERIFIED',
            verified: true,
            exportable: true,
            sanitizedTree: { id: 'r', role: 'document' },
          } as any,
        };
      },
    },
  });

  assertAtomicBlocked(res);
  assert.equal(res.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');
  assert.equal(registry.isCurrent('local-session-1', res.generationId), false);
});

test('R1-11. Cancellation during OCR resets worker without disturbing an independent session', async () => {
  const registry = new SessionGenerationRegistry();
  const controller = new AbortController();
  let resetCalls = 0;

  const cancelledPromise = processUnifiedObservation(
    makeBaseInput({ sessionId: 'session_cancel', observationId: 'obs_c1', signal: controller.signal }),
    {
      sessionRegistry: registry,
      visualAdapter: makeMockVisual({
        resetWorker: () => {
          resetCalls += 1;
        },
        processImpl: async (_s, snap, ctx) => {
          await new Promise((r) => setTimeout(r, 80));
          return {
            observationId: ctx.observationId,
            policyVersion: ctx.policyVersion,
            policyFingerprint: snap.fingerprint,
            result: makeVerifiedVisualResult(),
          };
        },
      }),
    }
  );

  const otherPromise = processUnifiedObservation(
    makeBaseInput({ sessionId: 'session_other', observationId: 'obs_o1' }),
    { sessionRegistry: registry, visualAdapter: makeMockVisual() }
  );

  setTimeout(() => controller.abort(), 10);

  const [cancelledRes, otherRes] = await Promise.all([cancelledPromise, otherPromise]);
  assertAtomicBlocked(cancelledRes);
  assert.equal(cancelledRes.safeErrorMetadata?.code, 'PROCESSING_CANCELLED');
  assert.ok(resetCalls >= 1);
  assert.equal(registry.isCurrent('session_cancel', cancelledRes.generationId), false);

  assert.equal(otherRes.verificationStatus, 'VERIFIED');
  assert.equal(canExportUnifiedObservation(otherRes, registry), true);
});

test('R1-12. FIFO OCR queue recovers immediately after a hung worker is aborted and reset', async () => {
  let resetTriggered = false;
  const hungController = new AbortController();

  const hungJob = enqueueOcrWorkWithControl(
    () => new Promise<string>(() => {
      // intentionally never settles (simulates hung WASM worker)
    }),
    {
      signal: hungController.signal,
      onResetWorker: async () => {
        resetTriggered = true;
      },
    }
  );

  // Trigger abort so queue slot releases after reset
  setTimeout(() => hungController.abort(), 15);

  const nextJob = enqueueOcrWorkWithControl(async () => 'recovered-ok');

  // hungJob promise itself doesn't race here; we assert nextJob completes promptly
  const result = await nextJob;
  assert.equal(resetTriggered, true);
  assert.equal(result, 'recovered-ok');
  // Keep reference to avoid unhandled rejection warnings
  void hungJob;
});

// --- P2-5: Zero-word residual OCR verification ---

test('R1-13. Zero residual words after full opaque mask coverage passes ONLY when OCR health check succeeds', async () => {
  const fullMaskStats: OriginalOcrCoverageStats = {
    totalWords: 1,
    meanConfidence: 95,
    wordBoxes: [{ x0: 20, y0: 15, x1: 180, y1: 35 }],
  };

  // Passing health check -> VERIFIED
  const okRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      originalOcrStats: fullMaskStats,
      residualOcr: makeResidualOcr([]),
      healthCheck: async () => ({ healthy: true, detectedWords: 3 }),
    }),
  });
  assert.equal(okRes.verificationStatus, 'VERIFIED');
  assert.equal(okRes.residualOcrVerification.healthCheckPerformed, true);
  assert.equal(okRes.residualOcrVerification.healthCheckPassed, true);
  assert.equal(okRes.residualOcrVerification.allOriginalTextMasked, true);

  // Simulated worker failure during health check -> REVIEW_REQUIRED (blocked!)
  const unhealthyRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      originalOcrStats: fullMaskStats,
      residualOcr: makeResidualOcr([]),
      healthCheck: async () => ({ healthy: false, detectedWords: 0 }),
    }),
  });
  assertAtomicBlocked(unhealthyRes);
  assert.equal(unhealthyRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(unhealthyRes.residualOcrVerification.healthCheckPassed, false);

  // Missing health check -> INSUFFICIENT_COVERAGE (blocked!)
  const noHealthRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      originalOcrStats: fullMaskStats,
      residualOcr: makeResidualOcr([]),
    }),
  });
  assertAtomicBlocked(noHealthRes);
  assert.equal(noHealthRes.verificationStatus, 'INSUFFICIENT_COVERAGE');
});

test('R1-14. Zero residual words when unmasked original text existed triggers REVIEW_REQUIRED', async () => {
  const partialMaskStats: OriginalOcrCoverageStats = {
    totalWords: 2,
    meanConfidence: 95,
    wordBoxes: [
      { x0: 20, y0: 15, x1: 180, y1: 35 }, // masked
      { x0: 300, y0: 200, x1: 420, y1: 230 }, // NOT masked (visible header)
    ],
  };

  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      originalOcrStats: partialMaskStats,
      residualOcr: makeResidualOcr([]),
      healthCheck: async () => ({ healthy: true, detectedWords: 3 }),
    }),
  });

  assertAtomicBlocked(res);
  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.residualOcrVerification.allOriginalTextMasked, false);
});

test('R1-15. Residual sensitive email, residual API token, and low-confidence residual OCR all block', async () => {
  const emailRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      residualOcr: makeResidualOcr(['Contact', 'leak@example.test']),
    }),
  });
  assertAtomicBlocked(emailRes);
  assert.equal(emailRes.safeErrorMetadata?.code, 'VISUAL_RESIDUAL_TEXT_DETECTED');
  assert.equal(JSON.stringify(emailRes).includes('leak@example.test'), false);

  const token = 'sk_test_9876543210ABCDEFGHJKLMNP';
  const tokenRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      residualOcr: makeResidualOcr(['Key:', token]),
    }),
  });
  assertAtomicBlocked(tokenRes);
  assert.equal(tokenRes.safeErrorMetadata?.code, 'VISUAL_RESIDUAL_TEXT_DETECTED');
  assert.equal(JSON.stringify(tokenRes).includes(token), false);

  const lowConfRes = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      residualOcr: makeResidualOcr(['Blurry', 'Text'], 22),
    }),
  });
  assertAtomicBlocked(lowConfRes);
  assert.equal(lowConfRes.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(lowConfRes.safeErrorMetadata?.code, 'VISUAL_RESIDUAL_OCR_LOW_CONFIDENCE');
});

// --- P2-6: Independent adapter policy fingerprint verification ---

test('R1-16. Default accessibility adapter independently rejects tampered policy snapshots', () => {
  const valid = createCanonicalPolicySnapshot(DEFAULT_PRIVACY_POLICY);
  assert.equal(valid.ok, true);
  if (!valid.ok) return;

  const tamperedSnapshot = {
    ...valid.snapshot,
    fingerprint: 'sha256:' + '0'.repeat(64),
  };

  assert.equal(verifyCanonicalPolicySnapshot(tamperedSnapshot).ok, false);

  const adapter = createDefaultAccessibilityEngineAdapter();
  assert.throws(
    () =>
      adapter.process(makeValidTree(), tamperedSnapshot, {
        observationId: 'obs_1',
        policyVersion: 'v1',
      }),
    /POLICY_FINGERPRINT_MISMATCH/
  );
});

test('R1-17. Deliberately substituted adapter fingerprint is rejected atomically by gateway', async () => {
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisual({
      policyFingerprintOverride: 'sha256:' + 'f'.repeat(64),
    }),
  });

  assertAtomicBlocked(res);
  assert.equal(res.policyFingerprintVerified, false);
  assert.equal(res.safeErrorMetadata?.code, 'POLICY_FINGERPRINT_MISMATCH');
});
