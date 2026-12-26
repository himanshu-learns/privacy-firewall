import { detectSensitiveTextSpans } from '../detectors';
import type { EngineProcessingResult, SensitiveCategory } from '../types';
import type { AccessibilityProcessingResult } from '../accessibility/types';
import {
  hasPercentEncodedSensitiveContent,
  inspectUrlSensitiveSpans,
  looksLikeUrl,
} from '../accessibility/urlDetector';
import {
  FALLBACK_OBSERVATION_ID,
  FALLBACK_POLICY_VERSION,
  FALLBACK_SESSION_ID,
  isOpaqueUuidV4,
  validateSafeCapturedAt,
  validateSafeIdentifier,
} from './observationValidator';
import type {
  CategoryAggregate,
  CombinedDetectionMetadata,
  CrossChannelConsistencySummary,
  SafeErrorMetadata,
} from './types';

const ALL_CATEGORIES: readonly SensitiveCategory[] = [
  'email',
  'phone',
  'bank_account',
  'payment_card',
  'api_key',
  'ip_address',
];

export function createEmptyPerCategory(): Record<SensitiveCategory, CategoryAggregate> {
  return {
    email: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
    phone: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
    bank_account: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
    payment_card: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
    api_key: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
    ip_address: { visualCount: 0, accessibilityCount: 0, confirmed: 0, uncertain: 0, redacted: 0 },
  };
}

export function createEmptyCombinedMetadata(note?: string): CombinedDetectionMetadata {
  return {
    totalDetections: 0,
    confirmedCount: 0,
    uncertainCount: 0,
    redactedCount: 0,
    categoriesDetected: [],
    perCategory: createEmptyPerCategory(),
    consistency: {
      checked: false,
      passed: false,
      sharedCategories: [],
      visualOnlyCategories: [],
      accessibilityOnlyCategories: [],
      exactValueMatchingMode: 'not_performed_privacy_boundary',
      notes: note ? [note] : [],
    },
  };
}

/**
 * Privacy-safe cross-channel consistency aggregator.
 *
 * Security boundary (Refinement 4):
 * - Compares category presence, counts, and certainty WITHOUT storing raw secrets,
 *   OCR snippets, or persistent hashes.
 * - Category asymmetry is informational only because visual OCR and accessibility
 *   trees legitimately expose different representations (e.g., masked password dots vs
 *   semantic inputType="password", or canvas-rendered cards absent from accessibility).
 * - Exact cross-channel value matching is intentionally omitted from persisted engine
 *   outputs so neither v0.1 nor v0.2 weakens its zero-value metadata boundary.
 * - JavaScript does not provide guaranteed secure memory zeroization.
 */
export function buildCombinedDetectionMetadata(
  visualResult: EngineProcessingResult | null,
  accessibilityResult: AccessibilityProcessingResult | null
): CombinedDetectionMetadata {
  const perCategory = createEmptyPerCategory();
  const visualCategories = new Set<SensitiveCategory>();
  const a11yCategories = new Set<SensitiveCategory>();

  let totalDetections = 0;
  let confirmedCount = 0;
  let uncertainCount = 0;
  let redactedCount = 0;

  if (visualResult) {
    for (const det of visualResult.detections) {
      totalDetections += 1;
      perCategory[det.category].visualCount += 1;
      visualCategories.add(det.category);
      if (det.certainty === 'confirmed') {
        confirmedCount += 1;
        perCategory[det.category].confirmed += 1;
      } else {
        uncertainCount += 1;
        perCategory[det.category].uncertain += 1;
      }
      if (det.redacted && det.verifiedMask) {
        redactedCount += 1;
        perCategory[det.category].redacted += 1;
      }
    }
  }

  if (accessibilityResult) {
    for (const det of accessibilityResult.detections) {
      totalDetections += 1;
      perCategory[det.category].accessibilityCount += 1;
      a11yCategories.add(det.category);
      if (det.certainty === 'confirmed') {
        confirmedCount += 1;
        perCategory[det.category].confirmed += 1;
      } else {
        uncertainCount += 1;
        perCategory[det.category].uncertain += 1;
      }
      if (det.redacted && det.verifiedRedaction) {
        redactedCount += 1;
        perCategory[det.category].redacted += 1;
      }
    }
  }

  const sharedCategories: SensitiveCategory[] = [];
  const visualOnlyCategories: SensitiveCategory[] = [];
  const accessibilityOnlyCategories: SensitiveCategory[] = [];
  const categoriesDetected: SensitiveCategory[] = [];

  for (const cat of ALL_CATEGORIES) {
    const inVis = visualCategories.has(cat);
    const inA11y = a11yCategories.has(cat);
    if (inVis && inA11y) {
      sharedCategories.push(cat);
      categoriesDetected.push(cat);
    } else if (inVis) {
      visualOnlyCategories.push(cat);
      categoriesDetected.push(cat);
    } else if (inA11y) {
      accessibilityOnlyCategories.push(cat);
      categoriesDetected.push(cat);
    }
  }

  const checked = Boolean(visualResult && accessibilityResult);
  const notes: string[] = [];

  if (checked) {
    if (visualOnlyCategories.length > 0) {
      notes.push(
        `Informational: categories detected only in visual OCR channel (${visualOnlyCategories.join(', ')}).`
      );
    }
    if (accessibilityOnlyCategories.length > 0) {
      notes.push(
        `Informational: categories detected only in accessibility channel (${accessibilityOnlyCategories.join(', ')}).`
      );
    }
    if (sharedCategories.length > 0) {
      notes.push(
        `Categories observed in both channels (${sharedCategories.join(', ')}); exact cross-channel value matching is omitted to preserve zero-value metadata boundaries.`
      );
    }
    if (categoriesDetected.length === 0) {
      notes.push('Both channels passed independent verification with zero sensitive categories detected.');
    }
  }

  const consistency: CrossChannelConsistencySummary = {
    checked,
    passed: checked,
    sharedCategories,
    visualOnlyCategories,
    accessibilityOnlyCategories,
    exactValueMatchingMode: 'not_performed_privacy_boundary',
    notes,
  };

  return {
    totalDetections,
    confirmedCount,
    uncertainCount,
    redactedCount,
    categoriesDetected,
    perCategory,
    consistency,
  };
}

/**
 * Final zero-leak check across serialized gateway metadata, identifiers,
 * channel notes, and safe error records.
 * Returns { ok: true } only when zero sensitive text or URL patterns appear.
 */
export function verifyGatewayMetadataIsPrivacySafe(payload: {
  sessionId?: string;
  observationId?: string;
  capturedAt?: string;
  policyVersion?: string;
  combinedDetectionMetadata: CombinedDetectionMetadata;
  visualNote?: string;
  accessibilityNote?: string;
  residualOcrNote?: string;
  safeErrorMetadata: SafeErrorMetadata | null;
  rawChannelNotes?: ReadonlyArray<string | undefined>;
}): { ok: true } | { ok: false; reason: string } {
  const safePlaceholders = new Set([
    FALLBACK_SESSION_ID,
    FALLBACK_OBSERVATION_ID,
    FALLBACK_POLICY_VERSION,
  ]);

  if (payload.sessionId !== undefined && !safePlaceholders.has(payload.sessionId)) {
    const check = validateSafeIdentifier(payload.sessionId, 'sessionId');
    if (!check.ok) {
      return {
        ok: false,
        reason: 'Gateway metadata verification rejected an unsafe sessionId identifier.',
      };
    }
  }
  if (payload.observationId !== undefined && !safePlaceholders.has(payload.observationId)) {
    const check = validateSafeIdentifier(payload.observationId, 'observationId');
    if (!check.ok) {
      return {
        ok: false,
        reason: 'Gateway metadata verification rejected an unsafe observationId identifier.',
      };
    }
  }
  if (payload.capturedAt !== undefined && payload.capturedAt !== '') {
    const check = validateSafeCapturedAt(payload.capturedAt);
    if (!check.ok) {
      return {
        ok: false,
        reason: 'Gateway metadata verification rejected an invalid capturedAt timestamp.',
      };
    }
  }
  if (payload.policyVersion !== undefined && !safePlaceholders.has(payload.policyVersion)) {
    const check = validateSafeIdentifier(payload.policyVersion, 'policyVersion');
    if (!check.ok) {
      return {
        ok: false,
        reason: 'Gateway metadata verification rejected an unsafe policyVersion identifier.',
      };
    }
  }

  // Strictly validated RFC 4122 UUIDv4 identifiers are opaque 36-char hex+hyphen IDs
  // with zero free-form text or URL syntax; exclude them from serialized span scanning
  // so random UUIDv4 entropy (>= 3.6 bits) does not false-positive as an API key,
  // matching validateSafeIdentifier()'s existing UUID exemption. All non-UUIDv4 values
  // and all metadata/note/policy fields remain fully scanned.
  const serialized = JSON.stringify({
    sessionId:
      payload.sessionId !== undefined && isOpaqueUuidV4(payload.sessionId)
        ? undefined
        : payload.sessionId,
    observationId:
      payload.observationId !== undefined && isOpaqueUuidV4(payload.observationId)
        ? undefined
        : payload.observationId,
    capturedAt: payload.capturedAt,
    policyVersion: payload.policyVersion,
    combinedDetectionMetadata: payload.combinedDetectionMetadata,
    visualNote: payload.visualNote,
    accessibilityNote: payload.accessibilityNote,
    residualOcrNote: payload.residualOcrNote,
    safeErrorMetadata: payload.safeErrorMetadata,
    rawChannelNotes: payload.rawChannelNotes,
  });

  const urlCheck = inspectUrlSensitiveSpans(serialized, looksLikeUrl(serialized));
  if (urlCheck.findings.length > 0) {
    return {
      ok: false,
      reason: 'Gateway metadata verification detected a residual URL secret pattern.',
    };
  }
  if (hasPercentEncodedSensitiveContent(serialized)) {
    return {
      ok: false,
      reason: 'Gateway metadata verification detected percent-encoded sensitive data.',
    };
  }

  const textSpans = detectSensitiveTextSpans(serialized, { contextHint: '' });
  if (textSpans.length > 0) {
    return {
      ok: false,
      reason: 'Gateway metadata verification detected a residual sensitive text pattern.',
    };
  }

  return { ok: true };
}
