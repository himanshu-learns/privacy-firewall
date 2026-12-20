import { isValidBoundingBox } from './detectors';
import type {
  DetectionRecord,
  PrivacyPolicyConfig,
  RawDetectionCandidate,
  SensitiveCategory,
  VerificationStatus,
} from './types';

export const MIN_OCR_WORDS_FOR_VERIFICATION = 1;
export const MIN_OCR_MEAN_CONFIDENCE = 60;

export function isCategoryProtected(
  category: SensitiveCategory,
  policy: PrivacyPolicyConfig
): boolean {
  switch (category) {
    case 'email':
      return policy.protectEmails;
    case 'phone':
      return policy.protectPhones;
    case 'bank_account':
    case 'payment_card':
      return policy.protectFinancial;
    case 'api_key':
      return policy.protectApiKeys;
    case 'ip_address':
      return policy.protectIpAddresses;
  }
}

export interface OcrCoverageSummary {
  totalWordsScanned: number;
  meanConfidence: number;
}

export interface RedactionRenderOutput {
  detections: DetectionRecord[];
  redactedCount: number;
  verificationStatus: VerificationStatus;
  verified: boolean;
  verificationNote: string;
  sanitizedCanvas: HTMLCanvasElement;
  sanitizedDataUrl: string | null;
  sanitizedBlob: Blob | null;
}

function verifyOpaqueBlackBox(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  width: number,
  height: number
): boolean {
  if (width <= 0 || height <= 0) return false;
  const imgData = ctx.getImageData(x, y, width, height).data;
  if (!imgData || imgData.length !== width * height * 4) return false;
  // Check every pixel in the masked rectangle is solid opaque black (0, 0, 0, 255)
  for (let i = 0; i < imgData.length; i += 4) {
    if (
      imgData[i] !== 0 ||
      imgData[i + 1] !== 0 ||
      imgData[i + 2] !== 0 ||
      imgData[i + 3] !== 255
    ) {
      return false;
    }
  }
  return true;
}

export async function applyOpaqueRedaction(
  sourceCanvas: HTMLCanvasElement,
  candidates: RawDetectionCandidate[],
  policy: PrivacyPolicyConfig,
  itemOverrides: Record<string, boolean> = {},
  ocrCoverage?: OcrCoverageSummary
): Promise<RedactionRenderOutput> {
  const width = sourceCanvas.width;
  const height = sourceCanvas.height;

  const outCanvas = document.createElement('canvas');
  outCanvas.width = width;
  outCanvas.height = height;

  const ctx = outCanvas.getContext('2d', { willReadFrequently: true });
  if (!ctx || width <= 0 || height <= 0) {
    return {
      detections: [],
      redactedCount: 0,
      verificationStatus: 'FAILED',
      verified: false,
      verificationNote: 'Canvas rendering context unavailable or invalid image dimensions.',
      sanitizedCanvas: outCanvas,
      sanitizedDataUrl: null,
      sanitizedBlob: null,
    };
  }

  // Never mark zero-word OCR results as verified
  if (!ocrCoverage || ocrCoverage.totalWordsScanned < MIN_OCR_WORDS_FOR_VERIFICATION) {
    const blockedRecords: DetectionRecord[] = candidates.map((cand) => ({
      ...cand,
      policyEnabled: isCategoryProtected(cand.category, policy),
      redacted: false,
      redactionStatusLabel: 'Review Required (Insufficient OCR)',
      verifiedMask: false,
    }));

    return {
      detections: blockedRecords,
      redactedCount: 0,
      verificationStatus: 'INSUFFICIENT_COVERAGE',
      verified: false,
      verificationNote:
        'INSUFFICIENT_COVERAGE: Zero OCR words detected. Export is blocked because screenshot text coverage could not be verified.',
      sanitizedCanvas: outCanvas,
      sanitizedDataUrl: null,
      sanitizedBlob: null,
    };
  }

  const lowConfidenceOcr =
    !Number.isFinite(ocrCoverage.meanConfidence) ||
    ocrCoverage.meanConfidence < MIN_OCR_MEAN_CONFIDENCE;

  try {
    // Copy original pixels
    ctx.drawImage(sourceCanvas, 0, 0);
  } catch {
    return {
      detections: [],
      redactedCount: 0,
      verificationStatus: 'FAILED',
      verified: false,
      verificationNote: 'Failed to copy source pixels into local redaction canvas.',
      sanitizedCanvas: outCanvas,
      sanitizedDataUrl: null,
      sanitizedBlob: null,
    };
  }

  const records: DetectionRecord[] = [];
  let allMasksVerified = true;
  let reviewRequired = lowConfidenceOcr;
  let unreliableCount = 0;
  let unmaskedUncertainCount = 0;
  let redactedCount = 0;

  for (const cand of candidates) {
    const policyEnabled = isCategoryProtected(cand.category, policy);
    const hasOverride = Object.prototype.hasOwnProperty.call(itemOverrides, cand.id);
    const hasReliableBox =
      cand.hasReliableBoundingBox !== false &&
      isValidBoundingBox(cand.bbox, width, height);

    let shouldRedact = false;
    let statusLabel = '';

    if (hasOverride) {
      const requestedRedact = itemOverrides[cand.id];
      if (requestedRedact && !hasReliableBox) {
        shouldRedact = false;
        reviewRequired = true;
        unreliableCount++;
        statusLabel = 'Review Required (Unreliable Box)';
      } else {
        shouldRedact = requestedRedact;
        statusLabel = shouldRedact
          ? 'Redacted (Manual Override)'
          : 'Kept Unmasked (Manual Override)';
      }
    } else if (!policyEnabled) {
      shouldRedact = false;
      statusLabel = 'Skipped (Policy Disabled)';
    } else if (!hasReliableBox) {
      // Never silently ignore potentially sensitive detections when reliable masking is impossible
      shouldRedact = false;
      reviewRequired = true;
      unreliableCount++;
      statusLabel = 'Review Required (Unreliable Box)';
    } else if (cand.certainty === 'confirmed') {
      shouldRedact = true;
      statusLabel = 'Redacted (Opaque Mask)';
    } else if (policy.redactUncertain) {
      shouldRedact = true;
      statusLabel = 'Redacted (Uncertain Auto-Mask)';
    } else {
      shouldRedact = false;
      reviewRequired = true;
      unmaskedUncertainCount++;
      statusLabel = 'Review Required (Unmasked Uncertain)';
    }

    let verifiedMask = false;
    if (shouldRedact) {
      const rx = Math.max(0, Math.floor(cand.bbox.x0));
      const ry = Math.max(0, Math.floor(cand.bbox.y0));
      const rw = Math.min(width - rx, Math.ceil(cand.bbox.x1 - rx));
      const rh = Math.min(height - ry, Math.ceil(cand.bbox.y1 - ry));

      if (rw > 0 && rh > 0) {
        try {
          ctx.save();
          ctx.globalAlpha = 1;
          ctx.globalCompositeOperation = 'source-over';
          ctx.fillStyle = '#000000';
          ctx.fillRect(rx, ry, rw, rh);
          ctx.restore();
          verifiedMask = verifyOpaqueBlackBox(ctx, rx, ry, rw, rh);
        } catch {
          verifiedMask = false;
        }
        if (!verifiedMask) {
          allMasksVerified = false;
          statusLabel = 'Mask Verification Failed';
        } else {
          redactedCount++;
        }
      } else {
        allMasksVerified = false;
        reviewRequired = true;
        unreliableCount++;
        statusLabel = 'Review Required (Unreliable Box)';
      }
    }

    records.push({
      ...cand,
      hasReliableBoundingBox: hasReliableBox,
      policyEnabled,
      redacted: shouldRedact,
      redactionStatusLabel: statusLabel,
      verifiedMask,
    });
  }

  if (!allMasksVerified) {
    return {
      detections: records,
      redactedCount,
      verificationStatus: 'FAILED',
      verified: false,
      verificationNote:
        'FAILED: One or more opaque black redaction masks failed pixel verification; PNG export is blocked.',
      sanitizedCanvas: outCanvas,
      sanitizedDataUrl: null,
      sanitizedBlob: null,
    };
  }

  if (reviewRequired) {
    const reasons: string[] = [];
    if (lowConfidenceOcr) {
      reasons.push(
        `low OCR confidence (${Math.round(ocrCoverage.meanConfidence)}% < ${MIN_OCR_MEAN_CONFIDENCE}%)`
      );
    }
    if (unreliableCount > 0) {
      reasons.push(
        `${unreliableCount} detection${unreliableCount === 1 ? '' : 's'} without a reliable bounding box`
      );
    }
    if (unmaskedUncertainCount > 0) {
      reasons.push(
        `${unmaskedUncertainCount} unmasked uncertain detection${unmaskedUncertainCount === 1 ? '' : 's'}`
      );
    }

    return {
      detections: records,
      redactedCount,
      verificationStatus: 'REVIEW_REQUIRED',
      verified: false,
      verificationNote: `REVIEW_REQUIRED: Export blocked due to ${reasons.join('; ')}.`,
      sanitizedCanvas: outCanvas,
      sanitizedDataUrl: null,
      sanitizedBlob: null,
    };
  }

  let sanitizedBlob: Blob | null = null;
  let sanitizedDataUrl: string | null = null;
  try {
    sanitizedBlob = await new Promise<Blob | null>((resolve) => {
      outCanvas.toBlob((blob) => resolve(blob), 'image/png');
    });
    sanitizedDataUrl = sanitizedBlob ? outCanvas.toDataURL('image/png') : null;
  } catch {
    sanitizedBlob = null;
    sanitizedDataUrl = null;
  }

  const dimensionOk = outCanvas.width === width && outCanvas.height === height && width > 0;
  const verified = Boolean(dimensionOk && sanitizedBlob && sanitizedDataUrl);

  if (!verified) {
    return {
      detections: records,
      redactedCount,
      verificationStatus: 'FAILED',
      verified: false,
      verificationNote:
        'FAILED: Sanitized PNG encoding failed verification; export is blocked.',
      sanitizedCanvas: outCanvas,
      sanitizedDataUrl: null,
      sanitizedBlob: null,
    };
  }

  const verificationNote =
    redactedCount > 0
      ? `VERIFIED: ${redactedCount} opaque black mask${redactedCount === 1 ? '' : 's'} confirmed across ${ocrCoverage.totalWordsScanned} scanned words.`
      : `VERIFIED: ${ocrCoverage.totalWordsScanned} words scanned at ${Math.round(ocrCoverage.meanConfidence)}% confidence (0 regions required masking under current policy).`;

  return {
    detections: records,
    redactedCount,
    verificationStatus: 'VERIFIED',
    verified: true,
    verificationNote,
    sanitizedCanvas: outCanvas,
    sanitizedDataUrl,
    sanitizedBlob,
  };
}
