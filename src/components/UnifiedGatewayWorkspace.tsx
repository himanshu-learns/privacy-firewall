import React, { useCallback, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileJson,
  Image as ImageIcon,
  Layers,
  Play,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import {
  canExportUnifiedObservation,
  createCanonicalPolicySnapshot,
  DEFAULT_PRIVACY_POLICY,
  generateOpaqueUuidV4,
  getVerificationStatusCopy,
  loadImageFileToMemory,
  loadSyntheticCanvasToMemory,
  processUnifiedObservation,
  SessionGenerationRegistry,
  validateSafeIdentifier,
  type GatewayProgressUpdate,
  type PrivacyPolicyConfig,
  type SourceImagePayload,
  type UnifiedObservationResult,
} from '../engine';
import { ACCESSIBILITY_SAMPLES } from '../engine/accessibility';
import { generateSyntheticScreenshot, SYNTHETIC_SAMPLES } from '../engine/syntheticSamples';
import { PrivacySettingsPanel } from './PrivacySettingsPanel';

const DEFAULT_SESSION_ID = 'local-gateway-session-1';
let localSyntheticDisplayCounter = 0;

/**
 * Generates a synthetic UI display observation ID using Web Crypto UUIDv4 when
 * available. If CSPRNG is unavailable, returns a clearly marked monotonic local
 * display ID (never `Math.random()`). Future live CUA adapters must validate
 * externally supplied UUIDv4 `sessionId` and `observationId` via
 * `validateOpaqueUuidV4Identifier()` before calling `processUnifiedObservation()`.
 */
export function makeLocalDisplayObservationId(): string {
  const uuid = generateOpaqueUuidV4();
  if (uuid) {
    return uuid;
  }
  localSyntheticDisplayCounter += 1;
  return `obs_synth_local_${localSyntheticDisplayCounter}`;
}

/**
 * Builds an opaque download filename strictly via Web Crypto UUIDv4 when
 * available, without falling back to `Math.random()` or caller-supplied IDs.
 */
export function buildLocalExportFilename(): string {
  const uuid = generateOpaqueUuidV4();
  return uuid
    ? `sanitized-observation-${uuid.slice(0, 8)}.json`
    : 'sanitized-observation.json';
}

/**
 * Unified preview/export authorization helper (R4.2.2-AUD-NEW-03).
 * Preview rendering and export share the exact same authoritative gateway
 * capability, deep immutability, registry identity, and generation freshness check.
 */
export function canRenderUnifiedObservationPreview(
  result: UnifiedObservationResult | null,
  registry: SessionGenerationRegistry,
  isProcessing: boolean
): boolean {
  return !isProcessing && canExportUnifiedObservation(result, registry);
}

function makeObservationId(): string {
  return makeLocalDisplayObservationId();
}

export const UnifiedGatewayWorkspace: React.FC = () => {
  const [policy, setPolicy] = useState<PrivacyPolicyConfig>(DEFAULT_PRIVACY_POLICY);
  const [policyVersion, setPolicyVersion] = useState<string>('policy-v0.3-local');
  const [observationId, setObservationId] = useState<string>(() => makeObservationId());

  const [sourceImage, setSourceImage] = useState<SourceImagePayload | null>(null);
  const [rawJson, setRawJson] = useState<string>('');
  const [inputError, setInputError] = useState<string | null>(null);

  const [isProcessing, setIsProcessing] = useState<boolean>(false);
  const [progress, setProgress] = useState<GatewayProgressUpdate | null>(null);
  const [result, setResult] = useState<UnifiedObservationResult | null>(null);

  const registryRef = useRef<SessionGenerationRegistry>(new SessionGenerationRegistry());
  const abortRef = useRef<AbortController | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const invalidateCurrent = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    registryRef.current.invalidateSession(DEFAULT_SESSION_ID);
    setResult(null);
    setIsProcessing(false);
    setProgress(null);
  }, []);

  const handleLoadSyntheticImage = useCallback(async () => {
    invalidateCurrent();
    setInputError(null);
    try {
      const meta = SYNTHETIC_SAMPLES[0];
      const canvas = generateSyntheticScreenshot(meta.id);
      const payload = await loadSyntheticCanvasToMemory(canvas, meta.fileName);
      setSourceImage(payload);
    } catch {
      setInputError('Failed to generate synthetic screenshot in browser memory.');
    }
  }, [invalidateCurrent]);

  const handleFileChange = useCallback(
    async (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      e.target.value = '';
      if (!file) return;
      invalidateCurrent();
      setInputError(null);
      try {
        const payload = await loadImageFileToMemory(file);
        setSourceImage(payload);
      } catch (err) {
        setInputError(err instanceof Error ? err.message : 'Unable to load image file.');
      }
    },
    [invalidateCurrent]
  );

  const handleLoadSyntheticTree = useCallback(
    (sampleId: 'billing_form' | 'strict_review') => {
      invalidateCurrent();
      setInputError(null);
      const sample = ACCESSIBILITY_SAMPLES.find((s) => s.id === sampleId);
      if (!sample) return;
      setRawJson(JSON.stringify(sample.tree, null, 2));
    },
    [invalidateCurrent]
  );

  const handleTogglePolicy = useCallback(
    (key: keyof PrivacyPolicyConfig) => {
      invalidateCurrent();
      setPolicy((prev) => ({ ...prev, [key]: !prev[key] }));
    },
    [invalidateCurrent]
  );

  const handleJsonChange = useCallback(
    (val: string) => {
      invalidateCurrent();
      setInputError(null);
      setRawJson(val);
    },
    [invalidateCurrent]
  );

  const handleClear = useCallback(() => {
    invalidateCurrent();
    setSourceImage(null);
    setRawJson('');
    setInputError(null);
    setObservationId(makeObservationId());
  }, [invalidateCurrent]);

  const handleRunGateway = useCallback(async () => {
    invalidateCurrent();
    setInputError(null);

    if (!sourceImage) {
      setInputError('Load a synthetic screenshot or upload a PNG/JPEG first.');
      return;
    }
    if (!rawJson.trim()) {
      setInputError('Load a synthetic accessibility JSON sample or paste JSON first.');
      return;
    }

    let parsedTree: unknown;
    try {
      parsedTree = JSON.parse(rawJson);
    } catch {
      setInputError('Invalid accessibility JSON syntax. Fix JSON before running gateway.');
      return;
    }

    const activeObsId = observationId.trim() || makeObservationId();
    const obsCheck = validateSafeIdentifier(activeObsId, 'observationId');
    if (!obsCheck.ok) {
      setInputError(obsCheck.message);
      return;
    }

    const activePolicyVersion = policyVersion.trim() || 'policy-v0.3-local';
    const verCheck = validateSafeIdentifier(activePolicyVersion, 'policyVersion');
    if (!verCheck.ok) {
      setInputError(verCheck.message);
      return;
    }

    if (!observationId.trim()) setObservationId(obsCheck.value);

    const controller = new AbortController();
    abortRef.current = controller;
    setIsProcessing(true);

    const output = await processUnifiedObservation(
      {
        sessionId: DEFAULT_SESSION_ID,
        observationId: obsCheck.value,
        capturedAt: new Date().toISOString(),
        policyVersion: verCheck.value,
        policy,
        screenshot: sourceImage,
        accessibilityTree: parsedTree,
        accessibilityOptions: { strictUnknownFields: true },
        signal: controller.signal,
      },
      {
        sessionRegistry: registryRef.current,
        onProgress: (u) => {
          if (abortRef.current === controller) {
            setProgress(u);
          }
        },
      }
    );

    if (abortRef.current !== controller) return;
    abortRef.current = null;
    setIsProcessing(false);

    const isStale = output.safeErrorMetadata?.code === 'STALE_GENERATION';
    if (
      !isStale &&
      (registryRef.current.isCurrent(DEFAULT_SESSION_ID, output.generationId) ||
        !output.verified)
    ) {
      setResult(output);
    }
  }, [invalidateCurrent, observationId, policy, policyVersion, rawJson, sourceImage]);

  const canExport = !isProcessing && canExportUnifiedObservation(result, registryRef.current);

  const handleExportObservation = useCallback(() => {
    if (!result || !canExportUnifiedObservation(result, registryRef.current)) return;

    const exportBundle = {
      schemaVersion: 'v0.3-unified-observation',
      sessionId: result.sessionId,
      observationId: result.observationId,
      capturedAt: result.capturedAt,
      policyVersion: result.policyVersion,
      policyFingerprint: result.policyFingerprint,
      verificationStatus: result.verificationStatus,
      verified: result.verified,
      exportable: result.exportable,
      residualOcrVerification: result.residualOcrVerification,
      combinedDetectionMetadata: result.combinedDetectionMetadata,
      visualVerification: result.visualVerification,
      accessibilityVerification: result.accessibilityVerification,
      sanitizedImage: result.sanitizedImage
        ? {
            width: result.sanitizedImage.width,
            height: result.sanitizedImage.height,
            mimeType: result.sanitizedImage.mimeType,
            dataUrl: result.sanitizedImage.dataUrl,
          }
        : null,
      sanitizedAccessibilityTree: result.sanitizedAccessibilityTree,
    };

    const blob = new Blob([JSON.stringify(exportBundle, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    // Never derive download filename from caller-provided observationId or Math.random()
    link.download = buildLocalExportFilename();
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }, [result]);

  const activePolicySnap = createCanonicalPolicySnapshot(policy);
  const currentFingerprint = activePolicySnap.ok ? activePolicySnap.snapshot.fingerprint : null;
  const statusCopy = result ? getVerificationStatusCopy(result.verificationStatus) : null;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#1E2936] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-[#22C55E]" />
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                Unified Observation Inputs (Synthetic Local)
              </h2>
            </div>
            <span className="text-xs font-mono text-[#8B98A9]">
              Atomic Fail-Closed · No CUA Bridge
            </span>
          </div>

          <div className="p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-[#8B98A9]">Observation ID</span>
                <input
                  type="text"
                  value={observationId}
                  onChange={(e) => {
                    invalidateCurrent();
                    setObservationId(e.target.value);
                  }}
                  className="w-full rounded-md bg-[#090D12] border border-[#1E2936] px-3 py-1.5 text-xs font-mono text-[#E6EDF3] focus:outline-none focus:ring-2 focus:ring-[#22C55E]/60"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-[#8B98A9]">Policy Version</span>
                <input
                  type="text"
                  value={policyVersion}
                  onChange={(e) => {
                    invalidateCurrent();
                    setPolicyVersion(e.target.value);
                  }}
                  className="w-full rounded-md bg-[#090D12] border border-[#1E2936] px-3 py-1.5 text-xs font-mono text-[#E6EDF3] focus:outline-none focus:ring-2 focus:ring-[#22C55E]/60"
                />
              </label>
            </div>

            {/* Screenshot Input */}
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-medium text-[#E6EDF3]">
                  <ImageIcon className="w-3.5 h-3.5 text-[#22C55E]" />
                  <span>Screenshot Input</span>
                </div>
                <span className="text-[11px] font-mono text-[#8B98A9]">
                  {sourceImage
                    ? `${sourceImage.fileName} (${sourceImage.width}×${sourceImage.height})`
                    : 'No image loaded'}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleLoadSyntheticImage()}
                  className="px-3 py-1.5 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-xs font-medium text-[#E6EDF3] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
                >
                  Load Synthetic Screenshot
                </button>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-3 py-1.5 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-xs font-medium text-[#CBD5E1] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
                >
                  Upload PNG/JPEG
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg"
                  onChange={(e) => void handleFileChange(e)}
                  className="hidden"
                />
              </div>
            </div>

            {/* Accessibility JSON Input */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-medium text-[#E6EDF3]">
                  <FileJson className="w-3.5 h-3.5 text-[#22C55E]" />
                  <span>Accessibility Tree JSON</span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleLoadSyntheticTree('billing_form')}
                    className="px-2.5 py-1 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-[11px] font-medium text-[#E6EDF3]"
                  >
                    Billing Sample
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLoadSyntheticTree('strict_review')}
                    className="px-2.5 py-1 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-[11px] font-medium text-[#CBD5E1]"
                  >
                    Unclassified Fail-Closed
                  </button>
                </div>
              </div>
              <textarea
                value={rawJson}
                onChange={(e) => handleJsonChange(e.target.value)}
                rows={7}
                spellCheck={false}
                aria-label="Unified gateway accessibility tree JSON input"
                placeholder="Load a synthetic accessibility tree sample or paste JSON payload."
                className="w-full rounded-md bg-[#090D12] border border-[#1E2936] p-3 text-xs font-mono text-[#CBD5E1] placeholder-[#64748B] focus:outline-none focus:ring-2 focus:ring-[#22C55E]/60"
              />
            </div>

            {inputError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-[#DC2626]/40 bg-[#DC2626]/10 px-3 py-2 text-xs text-[#FCA5A5]"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-[#EF4444]" />
                <span>{inputError}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={isProcessing}
                  onClick={() => void handleRunGateway()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] disabled:opacity-50 text-white text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{isProcessing ? 'Verifying Both Channels…' : 'Verify Observation'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleClear}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] text-xs font-medium text-[#CBD5E1]"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Clear</span>
                </button>
              </div>

              <button
                type="button"
                disabled={!canExport}
                onClick={handleExportObservation}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] disabled:bg-[#161E29] disabled:text-[#64748B] disabled:border disabled:border-[#1E2936] disabled:cursor-not-allowed text-white text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Sanitized Observation</span>
              </button>
            </div>

            {isProcessing && progress && (
              <div className="text-xs font-mono text-[#8B98A9]">
                Stage: {progress.label}
                {typeof progress.visualProgress === 'number' ? ` (${progress.visualProgress}%)` : ''}
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-5 space-y-4">
          <PrivacySettingsPanel
            policy={policy}
            onTogglePolicy={handleTogglePolicy}
            disabled={isProcessing}
          />

          <div className="bg-[#10161E] border border-[#1E2936] rounded-lg p-4 space-y-2 text-xs">
            <div className="font-semibold text-[#E6EDF3]">Canonical Policy Fingerprint</div>
            <div className="font-mono text-[11px] text-[#8B98A9] break-all">
              {currentFingerprint ?? 'Invalid policy'}
            </div>
            <div className="text-[11px] text-[#64748B]">
              {result
                ? result.policyFingerprintVerified
                  ? 'Verified identical across visual and accessibility channels.'
                  : 'Policy fingerprint mismatch or verification blocked.'
                : 'Frozen snapshot will be hashed and checked on both engines.'}
            </div>
          </div>
        </div>
      </div>

      {/* Unified Verification Status & Channel Summaries */}
      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1E2936] flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[#E6EDF3]">
              Unified Observation Status
            </h2>
            <p className="text-xs text-[#8B98A9] mt-0.5">
              {result
                ? `Observation ${result.observationId} · Policy ${result.policyVersion} · ${result.processingDurationMs} ms`
                : 'Load both a screenshot and an accessibility JSON tree to run atomic verification.'}
            </p>
          </div>
          <span className="text-xs font-mono text-[#64748B]">
            {result ? result.verificationStatus : 'IDLE'}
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
                  {result.safeErrorMetadata?.message ?? 'Observation blocked (fail-closed).'}
                </div>
              </div>
            </div>
          )}

          {result && statusCopy && result.verified && (
            <div className="flex items-start gap-2.5 rounded-md border border-[#16A34A]/40 bg-[#16A34A]/10 px-3.5 py-2.5 text-xs text-[#86EFAC]">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-[#22C55E]" />
              <div className="space-y-0.5">
                <div className="font-semibold">{statusCopy.headline}</div>
                <div className="opacity-90">
                  Both channels and post-redaction OCR check passed with verified canonical policy fingerprint.
                </div>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3.5 space-y-1.5">
              <div className="font-semibold text-[#E6EDF3]">Visual Engine (v0.1)</div>
              <div className="font-mono text-[11px] text-[#8B98A9]">
                Status: {result?.visualVerification?.status ?? '—'}
              </div>
              <div className="font-mono text-[11px] text-[#CBD5E1]">
                Detections: {result?.visualVerification?.detectionCount ?? '—'} · Redacted:{' '}
                {result?.visualVerification?.redactedCount ?? '—'}
              </div>
              <div className="text-[11px] text-[#64748B]">
                {result?.visualVerification?.safeNote ?? 'Awaiting verification'}
              </div>
            </div>

            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3.5 space-y-1.5">
              <div className="font-semibold text-[#E6EDF3]">Accessibility Engine (v0.2)</div>
              <div className="font-mono text-[11px] text-[#8B98A9]">
                Status: {result?.accessibilityVerification?.status ?? '—'}
              </div>
              <div className="font-mono text-[11px] text-[#CBD5E1]">
                Detections: {result?.accessibilityVerification?.detectionCount ?? '—'} · Redacted:{' '}
                {result?.accessibilityVerification?.redactedCount ?? '—'}
              </div>
              <div className="text-[11px] text-[#64748B]">
                {result?.accessibilityVerification?.safeNote ?? 'Awaiting verification'}
              </div>
            </div>

            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3.5 space-y-1.5">
              <div className="font-semibold text-[#E6EDF3]">Post-Redaction OCR Check</div>
              <div className="font-mono text-[11px] text-[#8B98A9]">
                Status: {result?.residualOcrVerification.status ?? '—'}
              </div>
              <div className="font-mono text-[11px] text-[#CBD5E1]">
                Words left: {result?.residualOcrVerification.wordsDetectedAfterRedaction ?? '—'} · Residual:{' '}
                {result?.residualOcrVerification.residualDetectionCount ?? '—'}
              </div>
              <div className="text-[11px] text-[#64748B]">
                {result?.residualOcrVerification.note ??
                  'Verifies OCR-detectable text only (not QR codes, faces, or signatures).'}
              </div>
            </div>
          </div>

          {/* Combined Detection KPIs & Cross-Channel Diagnostics */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3">
              <div className="text-[#8B98A9]">Combined Detections</div>
              <div className="text-lg font-semibold font-mono tabular-nums text-[#E6EDF3] mt-0.5">
                {result ? result.combinedDetectionMetadata.totalDetections : '—'}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3">
              <div className="text-[#8B98A9]">Confirmed</div>
              <div className="text-lg font-semibold font-mono tabular-nums text-[#E6EDF3] mt-0.5">
                {result ? result.combinedDetectionMetadata.confirmedCount : '—'}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3">
              <div className="text-[#8B98A9]">Uncertain</div>
              <div className="text-lg font-semibold font-mono tabular-nums text-[#F59E0B] mt-0.5">
                {result ? result.combinedDetectionMetadata.uncertainCount : '—'}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3">
              <div className="text-[#8B98A9]">Verified Redacted</div>
              <div
                className={`text-lg font-semibold font-mono tabular-nums mt-0.5 ${
                  result?.verified ? 'text-[#22C55E]' : 'text-[#CBD5E1]'
                }`}
              >
                {result ? result.combinedDetectionMetadata.redactedCount : '—'}
              </div>
            </div>
          </div>

          {result && result.combinedDetectionMetadata.consistency.notes.length > 0 && (
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3.5 space-y-1 text-xs">
              <div className="font-semibold text-[#E6EDF3]">Cross-Channel Diagnostics</div>
              {result.combinedDetectionMetadata.consistency.notes.map((note, idx) => (
                <div key={idx} className="text-[#8B98A9]">
                  {note}
                </div>
              ))}
            </div>
          )}

          {result &&
            canRenderUnifiedObservationPreview(result, registryRef.current, isProcessing) &&
            result.sanitizedImage &&
            result.sanitizedAccessibilityTree && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-1">
              <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-2">
                <div className="text-xs font-medium text-[#E6EDF3]">Sanitized Screenshot</div>
                <img
                  src={result.sanitizedImage.dataUrl}
                  alt="Sanitized observation screenshot preview"
                  className="w-full rounded border border-[#1E2936] object-contain max-h-[280px]"
                />
              </div>
              <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-2">
                <div className="text-xs font-medium text-[#E6EDF3]">Sanitized Accessibility Tree</div>
                <pre className="text-[11px] font-mono text-[#CBD5E1] whitespace-pre-wrap break-words max-h-[280px] overflow-auto">
                  {JSON.stringify(result.sanitizedAccessibilityTree, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>

      <footer className="pt-2 pb-4 border-t border-[#1E2936] flex flex-wrap items-center justify-between gap-2 text-xs text-[#64748B]">
        <span>
          Privacy Firewall · Unified Observation Gateway v0.3 (Local Browser Execution)
        </span>
        <span>
          Scope: synthetic local observations only — no CUA integration; residual OCR verifies text only (not QR codes, faces, or signatures).
        </span>
      </footer>
    </div>
  );
};
