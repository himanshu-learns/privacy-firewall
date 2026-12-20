import React, { useState } from 'react';
import { CheckCircle2, HelpCircle, ShieldOff } from 'lucide-react';
import {
  CATEGORY_LABELS,
  getRedactedRegionsVisualState,
  type DetectionRecord,
  type EngineProcessingResult,
  type OcrPipelineStatus,
} from '../engine';

interface PrivacyDashboardPanelProps {
  result: EngineProcessingResult | null;
  pipelineStatus: OcrPipelineStatus;
  onToggleItemRedaction: (detectionId: string, nextRedacted: boolean) => void;
}

type DetectionFilter = 'all' | 'confirmed' | 'uncertain';

function formatPipelineStatus(status: OcrPipelineStatus): string {
  switch (status) {
    case 'idle':
      return 'Idle';
    case 'loading_image':
      return 'Loading Image';
    case 'initializing_ocr':
      return 'Initializing OCR';
    case 'scanning_ocr':
      return 'Scanning OCR';
    case 'detecting_redacting':
      return 'Redacting';
    case 'completed':
      return 'Completed';
    case 'insufficient_coverage':
      return 'Insufficient Coverage';
    case 'review_required':
      return 'Review Required';
    case 'failed':
      return 'Failed';
  }
}

export const PrivacyDashboardPanel: React.FC<PrivacyDashboardPanelProps> = ({
  result,
  pipelineStatus,
  onToggleItemRedaction,
}) => {
  const [filter, setFilter] = useState<DetectionFilter>('all');

  const totalDetections = result?.detections.length ?? 0;
  const confirmedList = result?.confirmedDetections ?? [];
  const uncertainList = result?.uncertainDetections ?? [];
  const redactedCount = result?.redactedCount ?? 0;
  const redactedVisualState = getRedactedRegionsVisualState(pipelineStatus, result);
  const categoriesCount = result?.categoriesDetected.length ?? 0;
  const durationLabel = result ? `${result.durationMs.toLocaleString()} ms` : '—';

  const meanDetectionConfidence =
    result && result.detections.length > 0
      ? `${Math.round(
          result.detections.reduce((sum, d) => sum + d.combinedConfidence, 0) /
            result.detections.length
        )}%`
      : result
        ? `${result.ocrMeanConfidence}% OCR`
        : '—';

  const renderDetectionTable = (
    title: string,
    subtitle: string,
    items: DetectionRecord[],
    isUncertainSection: boolean
  ) => {
    if (items.length === 0) return null;

    return (
      <div className="border-t border-[#1E2936]">
        <div className="px-5 py-3 bg-[#0D1219]/70 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold text-[#E6EDF3]">{title}</h3>
            <p className="text-xs text-[#8B98A9] mt-0.5">{subtitle}</p>
          </div>
          <span className="text-xs font-mono tabular-nums text-[#8B98A9]">
            {items.length} item{items.length === 1 ? '' : 's'}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-y border-[#1E2936] text-[11px] font-medium text-[#8B98A9] bg-[#0B1016]">
                <th className="py-2.5 pl-5 pr-3 whitespace-nowrap">Category</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Certainty</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Validation Rule</th>
                <th className="py-2.5 px-3 whitespace-nowrap text-right">Confidence</th>
                <th className="py-2.5 px-3 whitespace-nowrap text-right">Region (px)</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Redaction Status</th>
                <th className="py-2.5 pl-3 pr-5 whitespace-nowrap text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2936] text-xs">
              {items.map((det) => {
                const width = Math.max(1, det.bbox.x1 - det.bbox.x0);
                const height = Math.max(1, det.bbox.y1 - det.bbox.y0);

                return (
                  <tr key={det.id} className="hover:bg-[#141B24]/70 transition-colors">
                    <td className="py-3 pl-5 pr-3 whitespace-nowrap font-medium text-[#E6EDF3]">
                      <div>{det.categoryLabel}</div>
                      <div className="text-[11px] font-mono text-[#64748B] font-normal">
                        {det.id} · {det.tokenLength} chars
                      </div>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      {isUncertainSection ? (
                        <span className="inline-flex items-center gap-1.5 text-[#F59E0B] font-medium">
                          <HelpCircle className="w-3.5 h-3.5 shrink-0" />
                          <span>Uncertain</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-[#22C55E] font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          <span>Confirmed</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 max-w-xs">
                      <div className="text-[#CBD5E1] font-medium truncate">
                        {det.ruleName}
                      </div>
                      <div className="text-[11px] text-[#8B98A9] truncate">
                        {det.validationNote}
                      </div>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap text-right font-mono tabular-nums">
                      <div className="text-[#E6EDF3]">{det.combinedConfidence}%</div>
                      <div className="text-[11px] text-[#64748B]">
                        OCR {det.ocrConfidence}%
                      </div>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap text-right font-mono tabular-nums text-[#8B98A9]">
                      {det.hasReliableBoundingBox ? (
                        <>
                          <div>
                            {det.bbox.x0}, {det.bbox.y0}
                          </div>
                          <div className="text-[11px] text-[#64748B]">
                            {width} × {height}
                          </div>
                        </>
                      ) : (
                        <div className="text-[11px] text-[#F59E0B]">
                          Unreliable box
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      {det.redacted ? (
                        <span className="text-[#22C55E] font-medium">
                          {det.redactionStatusLabel}
                        </span>
                      ) : !det.hasReliableBoundingBox ? (
                        <span className="inline-flex items-center gap-1 text-[#F59E0B] font-medium">
                          <HelpCircle className="w-3.5 h-3.5 shrink-0" />
                          <span>{det.redactionStatusLabel}</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-[#8B98A9]">
                          <ShieldOff className="w-3.5 h-3.5 shrink-0" />
                          <span>{det.redactionStatusLabel}</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 pl-3 pr-5 whitespace-nowrap text-right">
                      <button
                        type="button"
                        disabled={!det.hasReliableBoundingBox && !det.redacted}
                        title={
                          !det.hasReliableBoundingBox && !det.redacted
                            ? 'Reliable OCR bounding box unavailable for automatic masking'
                            : undefined
                        }
                        onClick={() => onToggleItemRedaction(det.id, !det.redacted)}
                        className="px-2.5 py-1 rounded border border-[#283546] bg-[#161E29] hover:bg-[#1E2936] disabled:opacity-40 disabled:cursor-not-allowed text-[11px] font-medium text-[#E6EDF3] transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
                      >
                        {det.redacted ? 'Unmask' : 'Mask Region'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    );
  };

  return (
    <section
      aria-labelledby="privacy-dashboard-heading"
      className="bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#1E2936]">
        <div>
          <h2
            id="privacy-dashboard-heading"
            className="text-sm font-semibold text-[#E6EDF3]"
          >
            Privacy Dashboard & Detection Inspector
          </h2>
          <p className="text-xs text-[#8B98A9] mt-0.5">
            Original sensitive values are never stored, logged, or rendered in this panel.
          </p>
        </div>

        <div
          role="group"
          aria-label="Detection certainty filter"
          className="inline-flex items-center p-1 rounded-md bg-[#0B1016] border border-[#1E2936]"
        >
          {(
            [
              { id: 'all', label: `All (${totalDetections})` },
              { id: 'confirmed', label: `Confirmed (${confirmedList.length})` },
              { id: 'uncertain', label: `Uncertain (${uncertainList.length})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`px-3 py-1 rounded text-xs font-medium tabular-nums transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E] ${
                filter === tab.id
                  ? 'bg-[#1A2432] text-[#E6EDF3]'
                  : 'text-[#8B98A9] hover:text-[#E6EDF3]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* 6-metric flat KPI strip separated by hairline borders */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-y md:divide-y-0 md:divide-x divide-[#1E2936] bg-[#0D1219]">
        <div className="p-4">
          <div className="text-xs text-[#8B98A9]">Total Detections</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-[#E6EDF3] mt-1">
            {totalDetections}
          </div>
          <div className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
            {confirmedList.length} confirmed · {uncertainList.length} uncertain
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#8B98A9]">Categories Detected</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-[#E6EDF3] mt-1">
            {categoriesCount}
          </div>
          <div className="text-[11px] text-[#64748B] truncate mt-0.5">
            {result && result.categoriesDetected.length > 0
              ? result.categoriesDetected.map((c) => CATEGORY_LABELS[c]).join(', ')
              : 'None'}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#8B98A9]">Redacted Regions</div>
          <div
            className={`text-xl font-semibold font-mono tabular-nums mt-1 ${redactedVisualState.valueClass}`}
          >
            {redactedCount}
          </div>
          <div className="text-[11px] text-[#64748B] mt-0.5">
            {redactedVisualState.caption}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#8B98A9]">OCR Status</div>
          <div
            className={`text-base font-semibold mt-1.5 ${
              pipelineStatus === 'completed'
                ? 'text-[#22C55E]'
                : pipelineStatus === 'failed'
                  ? 'text-[#EF4444]'
                  : pipelineStatus === 'insufficient_coverage' ||
                      pipelineStatus === 'review_required'
                    ? 'text-[#F59E0B]'
                    : 'text-[#E6EDF3]'
            }`}
          >
            {formatPipelineStatus(pipelineStatus)}
          </div>
          <div className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
            {result ? `${result.totalWordsScanned} words scanned` : 'Local worker ready'}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#8B98A9]">Processing Duration</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-[#E6EDF3] mt-1">
            {durationLabel}
          </div>
          <div className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
            {result ? `OCR ${result.ocrDurationMs} ms` : 'Browser CPU/WASM'}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#8B98A9]">Detection Confidence</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-[#E6EDF3] mt-1">
            {meanDetectionConfidence}
          </div>
          <div className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
            {result ? `OCR mean ${result.ocrMeanConfidence}%` : 'OCR + rule weighted'}
          </div>
        </div>
      </div>

      {!result ? (
        <div className="px-5 py-8 border-t border-[#1E2936] text-center text-xs text-[#8B98A9]">
          Load a screenshot or synthetic example to inspect detection rules, confidence
          scores, and redaction states.
        </div>
      ) : totalDetections === 0 ? (
        <div className="px-5 py-8 border-t border-[#1E2936] text-center text-xs text-[#8B98A9]">
          No sensitive patterns matched in the scanned text regions ({result.totalWordsScanned}{' '}
          words scanned).
        </div>
      ) : (
        <>
          {(filter === 'all' || filter === 'confirmed') &&
            renderDetectionTable(
              'Confirmed Sensitive Detections',
              'Validated with format, checksum, or explicit credential context and redacted when rule is enabled.',
              confirmedList,
              false
            )}

          {(filter === 'all' || filter === 'uncertain') &&
            renderDetectionTable(
              'Uncertain Detections (Separated for Review)',
              'Ambiguous long numeric sequences or unlabeled high-entropy tokens not automatically treated as confirmed secrets.',
              uncertainList,
              true
            )}
        </>
      )}
    </section>
  );
};
