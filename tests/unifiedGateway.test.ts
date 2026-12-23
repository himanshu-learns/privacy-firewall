import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canExportUnifiedObservation,
  createCanonicalPolicySnapshot,
  DEFAULT_PRIVACY_POLICY,
  processUnifiedObservation,
  SessionGenerationRegistry,
  type AccessibilityEngineAdapter,
  type EngineProcessingResult,
  type OcrExtractionResult,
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
    verificationNote: 'VERIFIED: 1 opaque black mask confirmed across 12 scanned words.',
    imageWidth: 800,
    imageHeight: 600,
    durationMs: 25,
    ocrDurationMs: 20,
    ocrMeanConfidence: 94,
    totalWordsScanned: 12,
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
        bbox: { x0: 10, y0: 10, x1: 200, y1: 30 },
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

function makeCleanResidualOcr(words: string[] = ['Safe', 'Header']): OcrExtractionResult {
  return {
    lines:
      words.length === 0
        ? []
        : [
            {
              text: words.join(' '),
              confidence: 95,
              bbox: { x0: 0, y0: 0, x1: 200, y1: 20 },
              words: words.map((w, i) => ({
                text: w,
                confidence: 95,
                bbox: { x0: i * 50, y0: 0, x1: i * 50 + 40, y1: 20 },
                symbols: [],
              })),
            },
          ],
    meanConfidence: words.length > 0 ? 95 : 0,
    totalWords: words.length,
    ocrDurationMs: 12,
  };
}

function makeValidTree(email = 'alex.mercer@synthetic-example.test') {
  return {
    schemaVersion: '1.0',
    root: {
      id: 'win_1',
      role: 'window',
      name: 'Workspace',
      children: [
        { id: 'txt_email', role: 'textbox', name: 'Email', value: email },
      ],
    },
  };
}

function makeBaseInput(overrides: Partial<UnifiedObservationInput> = {}): UnifiedObservationInput {
  return {
    sessionId: 'session_A',
    observationId: 'obs_001',
    capturedAt: '2026-12-20T09:00:00.000Z',
    policyVersion: 'v0.3-test',
    policy: { ...DEFAULT_PRIVACY_POLICY },
    screenshot: makeFakeScreenshot(),
    accessibilityTree: makeValidTree(),
    ...overrides,
  };
}

function makeMockVisualAdapter(
  opts: {
    result?: EngineProcessingResult;
    residualOcr?: OcrExtractionResult;
    observationIdOverride?: string;
    policyVersionOverride?: string;
    policyFingerprintOverride?: string;
    delayMs?: number;
    throwError?: Error;
    residualThrowError?: Error;
  } = {}
): VisualEngineAdapter {
  return {
    async process(_screenshot, snapshot, ctx) {
      if (opts.delayMs) await new Promise((r) => setTimeout(r, opts.delayMs));
      if (opts.throwError) throw opts.throwError;
      return {
        observationId: opts.observationIdOverride ?? ctx.observationId,
        policyVersion: opts.policyVersionOverride ?? ctx.policyVersion,
        policyFingerprint: opts.policyFingerprintOverride ?? snapshot.fingerprint,
        result: opts.result ?? makeVerifiedVisualResult(),
      };
    },
    async runResidualOcr() {
      if (opts.residualThrowError) throw opts.residualThrowError;
      return opts.residualOcr ?? makeCleanResidualOcr();
    },
  };
}

test('G1. Both channels verify under canonical policy fingerprint and allow export', async () => {
  const registry = new SessionGenerationRegistry();
  const res = await processUnifiedObservation(makeBaseInput(), {
    sessionRegistry: registry,
    visualAdapter: makeMockVisualAdapter(),
  });

  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(res.verified, true);
  assert.equal(res.exportable, true);
  assert.equal(res.policyFingerprintVerified, true);
  assert.ok(res.policyFingerprint?.startsWith('sha256:'));
  assert.equal(res.residualOcrVerification.checked, true);
  assert.equal(res.residualOcrVerification.passed, true);
  assert.ok(res.sanitizedImage);
  assert.ok(res.sanitizedAccessibilityTree);
  assert.equal(canExportUnifiedObservation(res, registry), true);
  assert.equal(JSON.stringify(res).includes('alex.mercer@synthetic-example.test'), false);
});

test('G2. Visual engine FAILED blocks entire observation atomically (no partial output)', async () => {
  const registry = new SessionGenerationRegistry();
  const res = await processUnifiedObservation(makeBaseInput(), {
    sessionRegistry: registry,
    visualAdapter: makeMockVisualAdapter({
      result: makeVerifiedVisualResult({
        status: 'failed',
        verificationStatus: 'FAILED',
        verified: false,
        sanitizedBlob: null,
        sanitizedDataUrl: null,
        verificationNote: 'Mask verification failed.',
      }),
    }),
  });

  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.verified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
  assert.equal(res.safeErrorMetadata?.code, 'VISUAL_NOT_VERIFIED');
  assert.equal(canExportUnifiedObservation(res, registry), false);
});

test('G3. Visual INSUFFICIENT_COVERAGE blocks entire observation', async () => {
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({
      result: makeVerifiedVisualResult({
        status: 'insufficient_coverage',
        verificationStatus: 'INSUFFICIENT_COVERAGE',
        verified: false,
        sanitizedBlob: null,
        sanitizedDataUrl: null,
        verificationNote: 'Zero OCR words detected.',
      }),
    }),
  });

  assert.equal(res.verificationStatus, 'INSUFFICIENT_COVERAGE');
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
});

test('G4. Accessibility REVIEW_REQUIRED blocks entire observation atomically', async () => {
  const res = await processUnifiedObservation(
    makeBaseInput({
      accessibilityTree: {
        schemaVersion: '1.0',
        root: { id: 'r', role: 'textbox', value: 'ok', unknownFields: { rawBlob: { a: 1 } } },
      },
    }),
    { visualAdapter: makeMockVisualAdapter() }
  );

  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.verified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
  assert.equal(res.safeErrorMetadata?.channel, 'accessibility');
});

test('G5. Residual confirmed email found by second OCR pass blocks observation without leaking text', async () => {
  const leakedEmail = 'residual.leak@synthetic-example.test';
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({
      residualOcr: makeCleanResidualOcr(['Contact', leakedEmail]),
    }),
  });

  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.verified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
  assert.equal(res.residualOcrVerification.checked, true);
  assert.equal(res.residualOcrVerification.passed, false);
  assert.equal(res.safeErrorMetadata?.code, 'VISUAL_RESIDUAL_TEXT_DETECTED');
  assert.equal(JSON.stringify(res).includes(leakedEmail), false);
});

test('G6. Residual uncertain numeric text in second OCR pass triggers REVIEW_REQUIRED', async () => {
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({
      residualOcr: makeCleanResidualOcr(['Ref', '904827163549']),
    }),
  });

  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
  assert.equal(res.safeErrorMetadata?.code, 'VISUAL_RESIDUAL_TEXT_DETECTED');
  assert.equal(JSON.stringify(res).includes('904827163549'), false);
});

test('G7. Canonical policy fingerprint mismatch is rejected even when policyVersion string matches', async () => {
  const snapA = createCanonicalPolicySnapshot(DEFAULT_PRIVACY_POLICY);
  const snapB = createCanonicalPolicySnapshot({ ...DEFAULT_PRIVACY_POLICY, protectEmails: false });
  assert.equal(snapA.ok && snapB.ok, true);
  if (snapA.ok && snapB.ok) {
    assert.notEqual(snapA.snapshot.fingerprint, snapB.snapshot.fingerprint);
  }

  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({
      policyFingerprintOverride: snapB.ok ? snapB.snapshot.fingerprint : 'sha256:bad',
    }),
  });

  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.policyFingerprintVerified, false);
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
  assert.equal(res.safeErrorMetadata?.code, 'POLICY_FINGERPRINT_MISMATCH');
});

test('G8. Mismatched observationId and policyVersion are rejected atomically', async () => {
  const obsMismatch = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({ observationIdOverride: 'obs_WRONG' }),
  });
  assert.equal(obsMismatch.safeErrorMetadata?.code, 'OBSERVATION_ID_MISMATCH');
  assert.equal(obsMismatch.exportable, false);

  const verMismatch = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({ policyVersionOverride: 'v0.1-old' }),
  });
  assert.equal(verMismatch.safeErrorMetadata?.code, 'POLICY_VERSION_MISMATCH');
  assert.equal(verMismatch.exportable, false);
});

test('G9. Same-session out-of-order async completion rejects stale observation', async () => {
  const registry = new SessionGenerationRegistry();
  const slowOlder = processUnifiedObservation(
    makeBaseInput({ sessionId: 'sess_1', observationId: 'obs_old' }),
    { sessionRegistry: registry, visualAdapter: makeMockVisualAdapter({ delayMs: 80 }) }
  );
  await new Promise((r) => setTimeout(r, 10));
  const fastNewer = processUnifiedObservation(
    makeBaseInput({ sessionId: 'sess_1', observationId: 'obs_new' }),
    { sessionRegistry: registry, visualAdapter: makeMockVisualAdapter({ delayMs: 5 }) }
  );

  const [resOld, resNew] = await Promise.all([slowOlder, fastNewer]);
  assert.equal(resNew.verificationStatus, 'VERIFIED');
  assert.equal(resNew.exportable, true);
  assert.equal(canExportUnifiedObservation(resNew, registry), true);

  assert.equal(resOld.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(resOld.safeErrorMetadata?.code, 'STALE_GENERATION');
  assert.equal(resOld.sanitizedImage, null);
  assert.equal(resOld.sanitizedAccessibilityTree, null);
  assert.equal(canExportUnifiedObservation(resOld, registry), false);
});

test('G10. Independent concurrent sessions do NOT cancel or invalidate one another', async () => {
  const registry = new SessionGenerationRegistry();
  const pA = processUnifiedObservation(
    makeBaseInput({ sessionId: 'session_A', observationId: 'obs_A' }),
    { sessionRegistry: registry, visualAdapter: makeMockVisualAdapter({ delayMs: 60 }) }
  );
  const pB = processUnifiedObservation(
    makeBaseInput({ sessionId: 'session_B', observationId: 'obs_B' }),
    { sessionRegistry: registry, visualAdapter: makeMockVisualAdapter({ delayMs: 10 }) }
  );

  const [resA, resB] = await Promise.all([pA, pB]);
  assert.equal(resA.verificationStatus, 'VERIFIED');
  assert.equal(resB.verificationStatus, 'VERIFIED');
  assert.equal(canExportUnifiedObservation(resA, registry), true);
  assert.equal(canExportUnifiedObservation(resB, registry), true);
});

test('G11. Adapter exceptions, bounded timeout, and abort signal fail closed', async () => {
  const thrown = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({ throwError: new Error('WASM boom') }),
  });
  assert.equal(thrown.verificationStatus, 'FAILED');
  assert.equal(thrown.exportable, false);
  assert.equal(thrown.sanitizedImage, null);
  assert.equal(thrown.sanitizedAccessibilityTree, null);

  const residualFail = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({ residualThrowError: new Error('OCR2 fail') }),
  });
  assert.equal(residualFail.verificationStatus, 'FAILED');
  assert.equal(residualFail.safeErrorMetadata?.code, 'VISUAL_RESIDUAL_OCR_FAILED');

  const timedOut = await processUnifiedObservation(makeBaseInput({ timeoutMs: 20 }), {
    visualAdapter: makeMockVisualAdapter({ delayMs: 120 }),
  });
  assert.equal(timedOut.verificationStatus, 'FAILED');
  assert.equal(timedOut.safeErrorMetadata?.code, 'PROCESSING_TIMEOUT');

  const controller = new AbortController();
  controller.abort();
  const aborted = await processUnifiedObservation(makeBaseInput({ signal: controller.signal }), {
    visualAdapter: makeMockVisualAdapter({ delayMs: 50 }),
  });
  assert.equal(aborted.verificationStatus, 'FAILED');
  assert.equal(aborted.safeErrorMetadata?.code, 'PROCESSING_CANCELLED');
});

test('G12. Cross-channel metadata leak triggers METADATA_LEAK_DETECTED', async () => {
  const badNoteSecret = 'leak.in.note@synthetic-example.test';
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({
      result: makeVerifiedVisualResult({
        verificationNote: `Bad note containing ${badNoteSecret}`,
      }),
    }),
  });

  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.safeErrorMetadata?.code, 'METADATA_LEAK_DETECTED');
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
  assert.equal(JSON.stringify(res).includes(badNoteSecret), false);
});

test('G13. Missing inputs, invalid metadata, and malformed policy objects fail closed', async () => {
  const noImg = await processUnifiedObservation(makeBaseInput({ screenshot: null }));
  assert.equal(noImg.safeErrorMetadata?.code, 'MISSING_VISUAL_INPUT');
  assert.equal(noImg.exportable, false);

  const noTree = await processUnifiedObservation(makeBaseInput({ accessibilityTree: null }));
  assert.equal(noTree.safeErrorMetadata?.code, 'MISSING_ACCESSIBILITY_INPUT');
  assert.equal(noTree.exportable, false);

  const badTime = await processUnifiedObservation(makeBaseInput({ capturedAt: 'not-a-date' }));
  assert.equal(badTime.safeErrorMetadata?.code, 'INVALID_OBSERVATION_METADATA');

  const extraPolicy = await processUnifiedObservation(
    makeBaseInput({
      policy: { ...DEFAULT_PRIVACY_POLICY, secretToggle: true } as unknown as typeof DEFAULT_PRIVACY_POLICY,
    })
  );
  assert.equal(extraPolicy.safeErrorMetadata?.code, 'INVALID_POLICY_SNAPSHOT');
});

test('G14. Manual visual override leaving a confirmed detection unmasked is blocked', async () => {
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter({
      result: makeVerifiedVisualResult({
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
            bbox: { x0: 10, y0: 10, x1: 200, y1: 30 },
            hasReliableBoundingBox: true,
            policyEnabled: true,
            redacted: false,
            redactionStatusLabel: 'Kept Unmasked (Manual Override)',
            verifiedMask: false,
          },
        ],
        redactedCount: 0,
      }),
    }),
  });

  assert.equal(res.verificationStatus, 'REVIEW_REQUIRED');
  assert.equal(res.safeErrorMetadata?.code, 'VISUAL_UNMASKED_CONFIRMED');
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
});

test('G15. Category asymmetry (visual-only, accessibility-only, shared) stays informational', async () => {
  const res = await processUnifiedObservation(
    makeBaseInput({
      accessibilityTree: {
        schemaVersion: '1.0',
        root: {
          id: 'win_asym',
          role: 'window',
          children: [
            { id: 'txt_e', role: 'textbox', value: 'alex.mercer@synthetic-example.test' },
            { id: 'txt_k', role: 'textbox', value: 'sk_test_SyntheticKey9876543210ABCDE' },
          ],
        },
      },
    }),
    {
      visualAdapter: makeMockVisualAdapter({
        result: makeVerifiedVisualResult({
          detections: [
            {
              id: 'v1',
              category: 'email',
              categoryLabel: 'Email Address',
              certainty: 'confirmed',
              ruleName: 'Email',
              validationNote: 'ok',
              ocrConfidence: 95,
              patternConfidence: 98,
              combinedConfidence: 96,
              tokenLength: 24,
              bbox: { x0: 0, y0: 0, x1: 100, y1: 20 },
              hasReliableBoundingBox: true,
              policyEnabled: true,
              redacted: true,
              redactionStatusLabel: 'Redacted',
              verifiedMask: true,
            },
            {
              id: 'v2',
              category: 'payment_card',
              categoryLabel: 'Payment Card',
              certainty: 'confirmed',
              ruleName: 'Luhn',
              validationNote: 'ok',
              ocrConfidence: 95,
              patternConfidence: 98,
              combinedConfidence: 96,
              tokenLength: 16,
              bbox: { x0: 0, y0: 40, x1: 100, y1: 60 },
              hasReliableBoundingBox: true,
              policyEnabled: true,
              redacted: true,
              redactionStatusLabel: 'Redacted',
              verifiedMask: true,
            },
          ],
          categoriesDetected: ['email', 'payment_card'],
          redactedCount: 2,
        }),
      }),
    }
  );

  assert.equal(res.verificationStatus, 'VERIFIED');
  assert.equal(res.combinedDetectionMetadata.consistency.passed, true);
  assert.deepEqual(res.combinedDetectionMetadata.consistency.sharedCategories, ['email']);
  assert.deepEqual(res.combinedDetectionMetadata.consistency.visualOnlyCategories, ['payment_card']);
  assert.deepEqual(res.combinedDetectionMetadata.consistency.accessibilityOnlyCategories, ['api_key']);
  assert.equal(
    res.combinedDetectionMetadata.consistency.exactValueMatchingMode,
    'not_performed_privacy_boundary'
  );
  assert.equal(JSON.stringify(res).includes('alex.mercer@synthetic-example.test'), false);
  assert.equal(JSON.stringify(res).includes('sk_test_SyntheticKey9876543210ABCDE'), false);
});

test('G16. Accessibility adapter throwing unexpected exception fails closed atomically', async () => {
  const brokenA11y: AccessibilityEngineAdapter = {
    process() {
      throw new Error('Unexpected adapter crash');
    },
  };
  const res = await processUnifiedObservation(makeBaseInput(), {
    visualAdapter: makeMockVisualAdapter(),
    accessibilityAdapter: brokenA11y,
  });

  assert.equal(res.verificationStatus, 'FAILED');
  assert.equal(res.exportable, false);
  assert.equal(res.sanitizedImage, null);
  assert.equal(res.sanitizedAccessibilityTree, null);
  assert.equal(res.safeErrorMetadata?.channel, 'accessibility');
});
