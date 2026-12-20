import type {
  EngineProcessingResult,
  OcrPipelineStatus,
  VerificationStatus,
} from './types';

export type StatusTone = 'success' | 'warning' | 'error' | 'neutral';

export interface VerificationStatusCopy {
  status: VerificationStatus;
  label: string;
  headline: string;
  tone: Exclude<StatusTone, 'neutral'>;
}

const VERIFICATION_STATUS_COPY: Record<VerificationStatus, VerificationStatusCopy> = {
  VERIFIED: {
    status: 'VERIFIED',
    label: 'Verified',
    headline: 'Privacy verification completed successfully.',
    tone: 'success',
  },
  INSUFFICIENT_COVERAGE: {
    status: 'INSUFFICIENT_COVERAGE',
    label: 'Insufficient Coverage',
    headline: 'The screenshot could not be sufficiently analyzed. Export is blocked.',
    tone: 'warning',
  },
  REVIEW_REQUIRED: {
    status: 'REVIEW_REQUIRED',
    label: 'Review Required',
    headline: 'Some detections or conditions require manual review. Export is blocked.',
    tone: 'warning',
  },
  FAILED: {
    status: 'FAILED',
    label: 'Failed',
    headline: 'Processing could not be completed.',
    tone: 'error',
  },
};

export function getVerificationStatusCopy(
  status: VerificationStatus
): VerificationStatusCopy {
  return VERIFICATION_STATUS_COPY[status];
}

export function resolveVerificationStatus(
  pipelineStatus: OcrPipelineStatus,
  result: EngineProcessingResult | null
): VerificationStatus | null {
  if (result) {
    return result.verificationStatus;
  }
  switch (pipelineStatus) {
    case 'completed':
      return 'VERIFIED';
    case 'insufficient_coverage':
      return 'INSUFFICIENT_COVERAGE';
    case 'review_required':
      return 'REVIEW_REQUIRED';
    case 'failed':
      return 'FAILED';
    default:
      return null;
  }
}

export function stripStatusPrefix(message: string | null | undefined): string {
  if (!message) return '';
  return message
    .replace(
      /^(?:(?:processing failed|failed|insufficient_coverage|review_required|verified)\s*:\s*)+/i,
      ''
    )
    .trim();
}

export interface RedactedKpiVisualState {
  tone: StatusTone;
  valueClass: string;
  caption: string;
}

export function getRedactedRegionsVisualState(
  pipelineStatus: OcrPipelineStatus,
  result: EngineProcessingResult | null
): RedactedKpiVisualState {
  if (
    pipelineStatus === 'completed' &&
    result !== null &&
    result.status === 'completed' &&
    result.verificationStatus === 'VERIFIED' &&
    result.verified
  ) {
    return {
      tone: 'success',
      valueClass: 'text-[#22C55E]',
      caption: 'Opaque #000000 verified',
    };
  }

  if (pipelineStatus === 'failed' || result?.verificationStatus === 'FAILED') {
    return {
      tone: 'error',
      valueClass: 'text-[#EF4444]',
      caption: 'Verification failed',
    };
  }

  if (
    pipelineStatus === 'review_required' ||
    result?.verificationStatus === 'REVIEW_REQUIRED'
  ) {
    return {
      tone: 'warning',
      valueClass: 'text-[#F59E0B]',
      caption: 'Manual review required',
    };
  }

  if (
    pipelineStatus === 'insufficient_coverage' ||
    result?.verificationStatus === 'INSUFFICIENT_COVERAGE'
  ) {
    return {
      tone: 'warning',
      valueClass: 'text-[#F59E0B]',
      caption: 'Insufficient OCR coverage',
    };
  }

  return {
    tone: 'neutral',
    valueClass: 'text-[#CBD5E1]',
    caption: 'Awaiting verification',
  };
}
