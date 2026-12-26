import React, { useEffect, useState } from 'react';
import { AlertTriangle, Eye, EyeOff, Lock, ScanLine } from 'lucide-react';
import {
  byteArraysEqual,
  getVerificationStatusCopy,
  isSafePngDataUriFormat,
  isValidImageDimension,
  resolveVerificationStatus,
  stripStatusPrefix,
  validateSanitizedPngDataUrlAsync,
  type EngineProcessingResult,
  type OcrPipelineStatus,
  type OcrProgressUpdate,
  type SourceImagePayload,
} from '../engine';

type PreviewLayoutMode = 'side_by_side' | 'original' | 'sanitized';

export type SanitizedAsyncVerificationState = 'idle' | 'pending' | 'verified' | 'failed';

export interface VerifiedImageTuple {
  readonly dataUrl: string;
  readonly blob: Blob;
  readonly width: number;
  readonly height: number;
}

export interface BoundAsyncVerificationRecord {
  readonly status: SanitizedAsyncVerificationState;
  readonly tuple: VerifiedImageTuple | null;
}

/**
 * Requires strict identity/value equality across dataUrl, Blob reference, width,
 * and height so a previous async verification can never authorize a new image
 * (R4.2.2-AUD-NEW-01).
 */
export function isVerifiedTupleMatch(
  current: VerifiedImageTuple | null,
  verified: VerifiedImageTuple | null
): boolean {
  if (!current || !verified) return false;
  return (
    current.dataUrl === verified.dataUrl &&
    current.blob === verified.blob &&
    current.width === verified.width &&
    current.height === verified.height
  );
}

/**
 * Synchronously resolves the effective async verification state during render.
 * If the current result tuple differs from the recorded tuple, immediately returns
 * `'pending'` (never the stale `'verified'` state from the prior result).
 */
export function resolveBoundAsyncVerificationState(
  current: VerifiedImageTuple | null,
  record: BoundAsyncVerificationRecord
): SanitizedAsyncVerificationState {
  if (!current) return 'idle';
  if (isVerifiedTupleMatch(current, record.tuple)) {
    return record.status;
  }
  return 'pending';
}

/**
 * Pure presentation helper ensuring the sanitized output caption never reports
 * verified masks while async PNG/Blob verification is pending or has failed (R4.2.1-AUD-06).
 */
export function getSanitizedOutputCaption(params: {
  resultVerified: boolean;
  redactedCount: number;
  isProcessing: boolean;
  asyncVerificationState: SanitizedAsyncVerificationState;
}): string {
  const { resultVerified, redactedCount, isProcessing, asyncVerificationState } = params;
  if (resultVerified && asyncVerificationState === 'verified') {
    return `${redactedCount} mask${redactedCount === 1 ? '' : 's'} verified`;
  }
  if (resultVerified && asyncVerificationState === 'pending') {
    return 'Verifying…';
  }
  if (isProcessing) {
    return 'Scanning…';
  }
  return 'Unverified';
}

interface ComparisonViewportProps {
  sourceImage: SourceImagePayload | null;
  result: EngineProcessingResult | null;
  pipelineStatus: OcrPipelineStatus;
  isProcessing: boolean;
  progress: OcrProgressUpdate | null;
  pipelineError: string | null;
}

export const ComparisonViewport: React.FC<ComparisonViewportProps> = ({
  sourceImage,
  result,
  pipelineStatus,
  isProcessing,
  progress,
  pipelineError,
}) => {
  const [layoutMode, setLayoutMode] = useState<PreviewLayoutMode>('side_by_side');
  const [showOverlayBoxes, setShowOverlayBoxes] = useState(false);
  const [verificationRecord, setVerificationRecord] = useState<BoundAsyncVerificationRecord>({
    status: 'idle',
    tuple: null,
  });

  const currentTuple: VerifiedImageTuple | null =
    result?.sanitizedDataUrl &&
    result.sanitizedBlob &&
    result.sanitizedBlob.type === 'image/png' &&
    result.verified &&
    result.verificationStatus === 'VERIFIED' &&
    isValidImageDimension(result.imageWidth) &&
    isValidImageDimension(result.imageHeight) &&
    isSafePngDataUriFormat(result.sanitizedDataUrl)
      ? {
          dataUrl: result.sanitizedDataUrl,
          blob: result.sanitizedBlob,
          width: result.imageWidth,
          height: result.imageHeight,
        }
      : null;

  const asyncVerificationState = resolveBoundAsyncVerificationState(
    currentTuple,
    verificationRecord
  );
  const isSanitizedAsyncVerified = asyncVerificationState === 'verified';

  const currentDataUrl = currentTuple?.dataUrl ?? null;
  const currentBlob = currentTuple?.blob ?? null;
  const currentWidth = currentTuple?.width ?? null;
  const currentHeight = currentTuple?.height ?? null;

  useEffect(() => {
    let cancelled = false;

    if (
      currentDataUrl === null ||
      currentBlob === null ||
      currentWidth === null ||
      currentHeight === null
    ) {
      setVerificationRecord({ status: 'idle', tuple: null });
      return () => {
        cancelled = true;
      };
    }

    const tuple: VerifiedImageTuple = {
      dataUrl: currentDataUrl,
      blob: currentBlob,
      width: currentWidth,
      height: currentHeight,
    };
    setVerificationRecord({ status: 'pending', tuple });

    void Promise.all([
      validateSanitizedPngDataUrlAsync(tuple.dataUrl, tuple.width, tuple.height),
      tuple.blob.arrayBuffer(),
    ])
      .then(([validation, blobBuffer]) => {
        if (cancelled) return;
        const bytesMatch = validation.ok && byteArraysEqual(new Uint8Array(blobBuffer), validation.bytes);
        setVerificationRecord({
          status: bytesMatch ? 'verified' : 'failed',
          tuple,
        });
      })
      .catch(() => {
        if (!cancelled) {
          setVerificationRecord({ status: 'failed', tuple });
        }
      });

    return () => {
      cancelled = true;
    };
  }, [currentDataUrl, currentBlob, currentWidth, currentHeight]);

  const showOriginal = layoutMode === 'side_by_side' || layoutMode === 'original';
  const showSanitized = layoutMode === 'side_by_side' || layoutMode === 'sanitized';

  const resolvedVerificationStatus = resolveVerificationStatus(pipelineStatus, result);
  const statusCopy = resolvedVerificationStatus
    ? getVerificationStatusCopy(resolvedVerificationStatus)
    : null;
  const cleanedDetail = stripStatusPrefix(pipelineError ?? result?.verificationNote);
  const showAlert = Boolean(
    pipelineError ||
      (resolvedVerificationStatus && resolvedVerificationStatus !== 'VERIFIED')
  );
  const isWarningAlert =
    resolvedVerificationStatus === 'INSUFFICIENT_COVERAGE' ||
    resolvedVerificationStatus === 'REVIEW_REQUIRED';

  return (
    <section
      aria-labelledby="comparison-viewport-heading"
      className="bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#1E2936]">
        <div className="min-w-0">
          <h2
            id="comparison-viewport-heading"
            className="text-sm font-semibold text-[#E6EDF3]"
          >
            Original vs. Sanitized Comparison
          </h2>
          <p className="text-xs text-[#8B98A9] mt-0.5">
            {statusCopy
              ? statusCopy.headline
              : 'Opaque solid #000000 rectangular masks replace verified sensitive bounding boxes.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {sourceImage && result && result.detections.length > 0 && (
            <button
              type="button"
              onClick={() => setShowOverlayBoxes((prev) => !prev)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-xs font-medium text-[#CBD5E1] transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
            >
              {showOverlayBoxes ? (
                <EyeOff className="w-3.5 h-3.5" />
              ) : (
                <Eye className="w-3.5 h-3.5" />
              )}
              <span>{showOverlayBoxes ? 'Hide Boxes' : 'Show Boxes'}</span>
            </button>
          )}

          <div
            role="group"
            aria-label="Comparison layout mode"
            className="inline-flex items-center p-1 rounded-md bg-[#0B1016] border border-[#1E2936]"
          >
            {(
              [
                { id: 'side_by_side', label: 'Side-by-Side' },
                { id: 'original', label: 'Original' },
                { id: 'sanitized', label: 'Sanitized' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setLayoutMode(tab.id)}
                className={`px-3 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E] ${
                  layoutMode === tab.id
                    ? 'bg-[#1A2432] text-[#E6EDF3]'
                    : 'text-[#8B98A9] hover:text-[#E6EDF3]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {isProcessing && progress && (
        <div className="px-5 py-3 bg-[#0D1219] border-b border-[#1E2936]">
          <div className="flex items-center justify-between gap-4 text-xs mb-1.5">
            <span className="flex items-center gap-2 text-[#E6EDF3] font-medium">
              <ScanLine className="w-3.5 h-3.5 text-[#22C55E]" />
              <span>{progress.stageLabel}</span>
            </span>
            <span className="font-mono tabular-nums text-[#8B98A9]">
              {progress.progress}%
            </span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-[#1A2330] overflow-hidden">
            <div
              className="h-full bg-[#16A34A] transition-all duration-150"
              style={{ width: `${Math.max(4, Math.min(100, progress.progress))}%` }}
            />
          </div>
        </div>
      )}

      {showAlert && (
        <div
          role="alert"
          className={`mx-5 mt-5 px-4 py-3 rounded-md flex items-start gap-2.5 text-xs border ${
            isWarningAlert
              ? 'bg-[#D97706]/10 border-[#D97706]/40 text-[#FCD34D]'
              : 'bg-[#DC2626]/10 border-[#DC2626]/40 text-[#FCA5A5]'
          }`}
        >
          <AlertTriangle
            className={`w-4 h-4 shrink-0 mt-0.5 ${
              isWarningAlert ? 'text-[#F59E0B]' : 'text-[#EF4444]'
            }`}
          />
          <div className="space-y-0.5">
            <div className="font-semibold">
              {statusCopy ? statusCopy.headline : 'Processing could not be completed.'}
            </div>
            {cleanedDetail && cleanedDetail !== statusCopy?.headline && (
              <div className={isWarningAlert ? 'text-[#FDE68A]/90' : 'text-[#FECACA]/90'}>
                {cleanedDetail}
              </div>
            )}
          </div>
        </div>
      )}

      {!sourceImage ? (
        <div className="p-12 text-center space-y-2">
          <p className="text-sm font-medium text-[#CBD5E1]">
            No screenshot loaded yet
          </p>
          <p className="text-xs text-[#8B98A9] max-w-md mx-auto leading-relaxed">
            Drop a synthetic PNG/JPEG screenshot above or load a synthetic example to
            run local Tesseract.js OCR, sensitive pattern detection, and opaque black
            masking.
          </p>
        </div>
      ) : (
        <div
          className={`p-5 grid gap-5 ${
            layoutMode === 'side_by_side' ? 'grid-cols-1 xl:grid-cols-2' : 'grid-cols-1'
          }`}
        >
          {showOriginal && (
            <div className="space-y-2.5 min-w-0">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-medium text-[#CBD5E1]">
                  Original Screenshot (Local Memory Only)
                </span>
                <span className="font-mono tabular-nums text-[#8B98A9]">
                  {sourceImage.width} × {sourceImage.height}
                </span>
              </div>

              <div className="relative rounded-md border border-[#1E2936] bg-[#070A0E] overflow-hidden">
                <img
                  src={sourceImage.previewDataUrl}
                  alt="Original synthetic screenshot in local browser memory"
                  className="w-full h-auto block"
                />

                {showOverlayBoxes && result && (
                  <svg
                    viewBox={`0 0 ${sourceImage.width} ${sourceImage.height}`}
                    className="absolute inset-0 w-full h-full pointer-events-none"
                    aria-hidden="true"
                  >
                    {result.detections
                      .filter((det) => det.hasReliableBoundingBox)
                      .map((det) => {
                        const stroke =
                          det.certainty === 'confirmed'
                            ? det.redacted
                              ? '#22C55E'
                              : '#64748B'
                            : '#F59E0B';
                        return (
                          <rect
                            key={det.id}
                            x={det.bbox.x0}
                            y={det.bbox.y0}
                            width={Math.max(1, det.bbox.x1 - det.bbox.x0)}
                            height={Math.max(1, det.bbox.y1 - det.bbox.y0)}
                            fill="none"
                            stroke={stroke}
                            strokeWidth={2}
                            strokeDasharray={det.certainty === 'uncertain' ? '5 4' : undefined}
                          />
                        );
                      })}
                  </svg>
                )}
              </div>
            </div>
          )}

          {showSanitized && (
            <div className="space-y-2.5 min-w-0">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-medium text-[#E6EDF3]">
                  Sanitized Output (Safe for Agent Sharing)
                </span>
                <span className="font-mono tabular-nums text-[#8B98A9]">
                  {getSanitizedOutputCaption({
                    resultVerified: Boolean(result?.verified),
                    redactedCount: result?.redactedCount ?? 0,
                    isProcessing,
                    asyncVerificationState,
                  })}
                </span>
              </div>

              <div className="relative rounded-md border border-[#1E2936] bg-[#070A0E] overflow-hidden">
                {isSanitizedAsyncVerified && result?.sanitizedDataUrl ? (
                  <img
                    src={result.sanitizedDataUrl}
                    alt="Sanitized screenshot with opaque black redaction masks"
                    className="w-full h-auto block"
                  />
                ) : (
                  <div className="aspect-[16/10] flex flex-col items-center justify-center p-8 text-center gap-2">
                    <Lock className="w-5 h-5 text-[#64748B]" />
                    <p className="text-xs font-medium text-[#CBD5E1]">
                      {asyncVerificationState === 'pending'
                        ? 'Verifying sanitized PNG integrity…'
                        : isProcessing
                          ? 'Running local OCR and generating opaque masks…'
                          : 'Sanitized output unavailable until processing and verification succeed.'}
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
