import React, { useCallback, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileJson,
  Play,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import {
  DEFAULT_PRIVACY_POLICY,
  getVerificationStatusCopy,
  ProcessingGenerationTracker,
  stripStatusPrefix,
  type PrivacyPolicyConfig,
} from '../engine';
import {
  ACCESSIBILITY_SAMPLES,
  sanitizeRawAccessibilityTree,
  type AccessibilityProcessingResult,
  type AccessibilitySampleMeta,
} from '../engine/accessibility';
import { PrivacySettingsPanel } from './PrivacySettingsPanel';

/**
 * Accessibility Privacy Engine workspace (v0.2 local prototype).
 * Matches the existing Privacy Firewall visual design system without modifying
 * the Visual Privacy Engine UI. Processes only local JSON inside browser memory.
 */
export const AccessibilityWorkspace: React.FC = () => {
  const [policy, setPolicy] = useState<PrivacyPolicyConfig>(DEFAULT_PRIVACY_POLICY);
  const [rawJson, setRawJson] = useState<string>('');
  const [inputLabel, setInputLabel] = useState<string>('No tree loaded');
  const [inputError, setInputError] = useState<string | null>(null);
  const [result, setResult] = useState<AccessibilityProcessingResult | null>(null);
  const [resultGenId, setResultGenId] = useState<number | null>(null);

  const trackerRef = useRef<ProcessingGenerationTracker>(new ProcessingGenerationTracker());

  const runSanitization = useCallback(
    (jsonText: string, activePolicy: PrivacyPolicyConfig, generationId: number) => {
      if (!trackerRef.current.isCurrent(generationId)) return;

      let parsed: unknown;
      try {
        parsed = JSON.parse(jsonText);
      } catch {
        setInputError('Invalid JSON syntax. Fix the accessibility tree JSON and re-run.');
        setResult(null);
        setResultGenId(null);
        return;
      }

      setInputError(null);
      const output = sanitizeRawAccessibilityTree(parsed, activePolicy, {
        strictUnknownFields: true,
      });

      if (!trackerRef.current.isCurrent(generationId)) return;
      setResult(output);

      if (output.verified && output.exportable && output.sanitizedTree !== null) {
        trackerRef.current.commitResult(generationId);
        setResultGenId(generationId);
      } else {
        setResultGenId(null);
      }
    },
    []
  );

  const handleLoadSample = useCallback(
    (sampleId: AccessibilitySampleMeta['id']) => {
      const sample = ACCESSIBILITY_SAMPLES.find((s) => s.id === sampleId);
      if (!sample) return;
      const gen = trackerRef.current.startGeneration();
      setResult(null);
      setResultGenId(null);
      setInputError(null);
      const serialized = JSON.stringify(sample.tree, null, 2);
      setRawJson(serialized);
      setInputLabel(`Synthetic: ${sample.label}`);
      runSanitization(serialized, policy, gen);
    },
    [policy, runSanitization]
  );

  const handleJsonChange = useCallback((value: string) => {
    trackerRef.current.invalidate();
    setResult(null);
    setResultGenId(null);
    setInputError(null);
    setRawJson(value);
    setInputLabel(value.trim() ? 'Custom JSON (unverified edit)' : 'No tree loaded');
  }, []);

  const handleRun = useCallback(() => {
    if (!rawJson.trim()) {
      setInputError('Load a synthetic sample or paste an accessibility tree JSON first.');
      return;
    }
    const gen = trackerRef.current.startGeneration();
    setResult(null);
    setResultGenId(null);
    runSanitization(rawJson, policy, gen);
  }, [policy, rawJson, runSanitization]);

  const handleTogglePolicy = useCallback(
    (key: keyof PrivacyPolicyConfig) => {
      const gen = trackerRef.current.startGeneration();
      setResult(null);
      setResultGenId(null);
      const nextPolicy = { ...policy, [key]: !policy[key] };
      setPolicy(nextPolicy);
      if (rawJson.trim()) {
        runSanitization(rawJson, nextPolicy, gen);
      }
    },
    [policy, rawJson, runSanitization]
  );

  const handleClear = useCallback(() => {
    trackerRef.current.invalidate();
    setRawJson('');
    setInputLabel('No tree loaded');
    setInputError(null);
    setResult(null);
    setResultGenId(null);
  }, []);

  const snapshot = trackerRef.current.getSnapshot();
  const canExport =
    result !== null &&
    result.verificationStatus === 'VERIFIED' &&
    result.verified &&
    result.exportable &&
    result.sanitizedTree !== null &&
    resultGenId !== null &&
    resultGenId === snapshot.activeGenerationId;

  const handleExportJson = useCallback(() => {
    const liveSnapshot = trackerRef.current.getSnapshot();
    if (
      !result ||
      result.verificationStatus !== 'VERIFIED' ||
      !result.verified ||
      !result.exportable ||
      result.sanitizedTree === null ||
      resultGenId === null ||
      resultGenId !== liveSnapshot.activeGenerationId
    ) {
      return;
    }
    const blob = new Blob([JSON.stringify(result.sanitizedTree, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'accessibility-tree-sanitized.json';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }, [result, resultGenId]);

  const statusCopy = result ? getVerificationStatusCopy(result.verificationStatus) : null;
  const kpiRedactedClass = !result
    ? 'text-[#CBD5E1]'
    : result.verificationStatus === 'VERIFIED' && result.verified
      ? 'text-[#22C55E]'
      : result.verificationStatus === 'FAILED'
        ? 'text-[#EF4444]'
        : 'text-[#F59E0B]';

  const kpiRedactedCaption = !result
    ? 'Awaiting verification'
    : result.verificationStatus === 'VERIFIED' && result.verified
      ? 'Post-redaction verified'
      : result.verificationStatus === 'FAILED'
        ? 'Verification failed'
        : result.verificationStatus === 'REVIEW_REQUIRED'
          ? 'Manual review required'
          : 'Insufficient coverage';

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#1E2936] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FileJson className="w-4 h-4 text-[#22C55E]" />
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                Accessibility Tree Input (JSON)
              </h2>
            </div>
            <span className="text-xs text-[#8B98A9] font-mono truncate max-w-[220px]">
              {inputLabel}
            </span>
          </div>

          <div className="p-5 space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              {ACCESSIBILITY_SAMPLES.map((sample) => (
                <button
                  key={sample.id}
                  type="button"
                  onClick={() => handleLoadSample(sample.id)}
                  className="px-3 py-1.5 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-xs font-medium text-[#E6EDF3] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
                >
                  {sample.label}
                </button>
              ))}
            </div>

            <textarea
              value={rawJson}
              onChange={(e) => handleJsonChange(e.target.value)}
              spellCheck={false}
              rows={11}
              aria-label="Synthetic accessibility tree JSON input"
              placeholder='Paste a normalized or agent-style accessibility tree JSON payload, or select a synthetic example above.'
              className="w-full rounded-md bg-[#090D12] border border-[#1E2936] p-3 text-xs font-mono text-[#CBD5E1] placeholder-[#64748B] focus:outline-none focus:ring-2 focus:ring-[#22C55E]/60"
            />

            {inputError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-[#DC2626]/40 bg-[#DC2626]/10 px-3 py-2 text-xs text-[#FCA5A5]"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-[#EF4444]" />
                <span>{inputError}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleRun}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] text-white text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Sanitize & Verify</span>
                </button>
                <button
                  type="button"
                  onClick={handleClear}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-xs font-medium text-[#CBD5E1] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Clear</span>
                </button>
              </div>

              <button
                type="button"
                disabled={!canExport}
                onClick={handleExportJson}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] disabled:bg-[#161E29] disabled:text-[#64748B] disabled:border disabled:border-[#1E2936] disabled:cursor-not-allowed text-white text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Sanitized JSON</span>
              </button>
            </div>
          </div>
        </div>

        <div className="lg:col-span-5">
          <PrivacySettingsPanel
            policy={policy}
            onTogglePolicy={handleTogglePolicy}
            disabled={false}
          />
        </div>
      </div>

      {/* Status Alert & Output View */}
      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1E2936] flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[#E6EDF3]">
              Sanitized Accessibility Output
            </h2>
            <p className="text-xs text-[#8B98A9] mt-0.5">
              {statusCopy
                ? statusCopy.headline
                : 'Load or paste a synthetic accessibility tree to run local inspection and verification.'}
            </p>
          </div>
          <span className="text-xs font-mono text-[#64748B]">
            Schema v1.0 · Local Only · No CUA Bridge
          </span>
        </div>

        <div className="p-5 space-y-4">
          {result && statusCopy && !result.verified && (
            <div
              role="alert"
              className={`flex items-start gap-2.5 rounded-md border px-3.5 py-2.5 text-xs ${
                statusCopy.tone === 'warning'
                  ? 'border-[#D97706]/40 bg-[#D97706]/10 text-[#FCD34D]'
                  : 'border-[#DC2626]/40 bg-[#DC2626]/10 text-[#FCA5A5]'
              }`}
            >
              {statusCopy.tone === 'warning' ? (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F59E0B]" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-[#EF4444]" />
              )}
              <div className="space-y-0.5">
                <div className="font-semibold">{statusCopy.headline}</div>
                <div className="opacity-90">
                  {stripStatusPrefix(result.errorMessage ?? result.verificationNote)}
                </div>
              </div>
            </div>
          )}

          {result && statusCopy && result.verified && (
            <div className="flex items-start gap-2.5 rounded-md border border-[#16A34A]/40 bg-[#16A34A]/10 px-3.5 py-2.5 text-xs text-[#86EFAC]">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-[#22C55E]" />
              <div className="space-y-0.5">
                <div className="font-semibold">{statusCopy.headline}</div>
                <div className="opacity-90">{result.verificationNote}</div>
              </div>
            </div>
          )}

          <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 overflow-auto max-h-[360px]">
            {result?.sanitizedTree ? (
              <pre className="text-xs font-mono text-[#CBD5E1] whitespace-pre-wrap break-words">
                {JSON.stringify(result.sanitizedTree, null, 2)}
              </pre>
            ) : (
              <div className="py-10 text-center text-xs text-[#64748B]">
                {result && !result.verified
                  ? 'Sanitized tree withheld (fail-closed). Export is blocked until verification succeeds.'
                  : 'No verified sanitized tree available yet.'}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* KPI Summary & Privacy-Safe Detection Metadata Table */}
      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden">
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 divide-x divide-[#1E2936] border-b border-[#1E2936]">
          <div className="p-4">
            <div className="text-xs text-[#8B98A9]">Total Detections</div>
            <div className="text-xl font-semibold font-mono tabular-nums text-[#E6EDF3] mt-1">
              {result ? result.detections.length : '—'}
            </div>
            <div className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
              {result
                ? `${result.confirmedDetections.length} confirmed · ${result.uncertainDetections.length} uncertain`
                : 'Metadata only (no values)'}
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-[#8B98A9]">Redacted Items</div>
            <div
              className={`text-xl font-semibold font-mono tabular-nums mt-1 ${kpiRedactedClass}`}
            >
              {result ? result.redactedCount : '—'}
            </div>
            <div className="text-[11px] text-[#64748B] mt-0.5">{kpiRedactedCaption}</div>
          </div>

          <div className="p-4">
            <div className="text-xs text-[#8B98A9]">Nodes Scanned</div>
            <div className="text-xl font-semibold font-mono tabular-nums text-[#E6EDF3] mt-1">
              {result ? result.nodesScanned : '—'}
            </div>
            <div className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
              {result ? `${result.fieldsScanned} fields checked` : 'Strict allowlist'}
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-[#8B98A9]">Duration</div>
            <div className="text-xl font-semibold font-mono tabular-nums text-[#E6EDF3] mt-1">
              {result ? `${result.durationMs} ms` : '—'}
            </div>
            <div className="text-[11px] text-[#64748B] font-mono tabular-nums mt-0.5">
              Local CPU execution
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1E2936] bg-[#0D1219] text-[#8B98A9]">
                <th className="py-2.5 px-4 font-medium">Category</th>
                <th className="py-2.5 px-4 font-medium">Certainty</th>
                <th className="py-2.5 px-4 font-medium">Node / Field</th>
                <th className="py-2.5 px-4 font-medium">Rule & Context</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2936]">
              {result && result.detections.length > 0 ? (
                result.detections.map((det) => (
                  <tr key={det.id} className="hover:bg-[#141B24]/60">
                    <td className="py-2.5 px-4">
                      <div className="font-medium text-[#E6EDF3]">{det.categoryLabel}</div>
                      <div className="text-[11px] font-mono text-[#64748B]">
                        {det.id}
                        {det.tokenLength !== null ? ` · ${det.tokenLength} chars` : ' · length hidden'}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 font-mono">
                      <span
                        className={
                          det.certainty === 'confirmed'
                            ? 'text-[#CBD5E1]'
                            : 'text-[#F59E0B]'
                        }
                      >
                        {det.certainty === 'confirmed' ? 'Confirmed' : 'Uncertain'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-[#CBD5E1]">
                      <div>
                        {det.isNodeIdRedacted || det.fieldName === 'id'
                          ? `${det.nodePath} (ID redacted)`
                          : det.nodeId}
                      </div>
                      <div className="text-[#64748B]">
                        {det.extraKeyRedacted ? 'attributes.extra[redacted_key]' : det.fieldName}
                      </div>
                    </td>
                    <td className="py-2.5 px-4">
                      <div className="text-[#E6EDF3]">{det.ruleName}</div>
                      <div className="text-[11px] text-[#64748B]">
                        {det.validationNote}
                        {det.contextSource && det.contextSource !== 'self'
                          ? ` · via ${det.contextSource}`
                          : ''}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-[#CBD5E1]">
                      {det.redactionStatusLabel}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center text-[#64748B]">
                    {result
                      ? 'No sensitive detections recorded.'
                      : 'Detection metadata (without raw sensitive values) will appear after running verification.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <footer className="pt-2 pb-4 border-t border-[#1E2936] flex flex-wrap items-center justify-between gap-2 text-xs text-[#64748B]">
        <span>
          Privacy Firewall · Accessibility Privacy Engine v0.2 (Local Browser Execution)
        </span>
        <span>
          Scope: synthetic normalized/agent JSON trees only — live CUA or OS accessibility
          tree capture is not implemented.
        </span>
      </footer>
    </div>
  );
};
