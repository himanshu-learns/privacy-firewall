import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, Download, Menu, RotateCcw } from 'lucide-react';
import {
  canExportSanitizedResult,
  canExportSanitizedResultAsync,
  DEFAULT_PRIVACY_POLICY,
  evaluateAndRedactImage,
  loadImageFileToMemory,
  loadSyntheticCanvasToMemory,
  ProcessingGenerationTracker,
  processScreenshotLocally,
  type EngineProcessingResult,
  type OcrExtractionResult,
  type OcrPipelineStatus,
  type OcrProgressUpdate,
  type PrivacyPolicyConfig,
  type RawDetectionCandidate,
  type SourceImagePayload,
} from './engine';
import {
  generateSyntheticScreenshot,
  SYNTHETIC_SAMPLES,
  type SyntheticSampleMeta,
} from './engine/syntheticSamples';
import { AccessibilityWorkspace } from './components/AccessibilityWorkspace';
import { UnifiedGatewayWorkspace } from './components/UnifiedGatewayWorkspace';
import { SyntheticCuaWorkspace } from './components/SyntheticCuaWorkspace';
import { ComingSoonSection } from './components/ComingSoonSection';
import { ComparisonViewport } from './components/ComparisonViewport';
import { PrivacyDashboardPanel } from './components/PrivacyDashboardPanel';
import { PrivacySettingsPanel } from './components/PrivacySettingsPanel';
import { ScreenshotInputZone } from './components/ScreenshotInputZone';
import { NAV_ITEMS, SidebarNav, type NavSectionId } from './components/SidebarNav';

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSectionId>('engine');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [policy, setPolicy] = useState<PrivacyPolicyConfig>(DEFAULT_PRIVACY_POLICY);
  const [itemOverrides, setItemOverrides] = useState<Record<string, boolean>>({});

  const [sourceImage, setSourceImage] = useState<SourceImagePayload | null>(null);
  const [ocrResult, setOcrResult] = useState<OcrExtractionResult | null>(null);
  const [candidates, setCandidates] = useState<RawDetectionCandidate[] | null>(null);
  const [result, setResult] = useState<EngineProcessingResult | null>(null);
  const [resultGenerationId, setResultGenerationId] = useState<number | null>(null);

  const [pipelineStatus, setPipelineStatus] = useState<OcrPipelineStatus>('idle');
  const [progress, setProgress] = useState<OcrProgressUpdate | null>(null);
  const [inputError, setInputError] = useState<string | null>(null);
  const [pipelineError, setPipelineError] = useState<string | null>(null);

  const generationTrackerRef = useRef<ProcessingGenerationTracker>(
    new ProcessingGenerationTracker()
  );

  const isProcessing =
    pipelineStatus === 'loading_image' ||
    pipelineStatus === 'initializing_ocr' ||
    pipelineStatus === 'scanning_ocr' ||
    pipelineStatus === 'detecting_redacting';

  const invalidateSanitizedResult = useCallback(() => {
    setResult(null);
    setResultGenerationId(null);
    setPipelineError(null);
  }, []);

  const runEngineOnPayload = useCallback(
    async (
      payload: SourceImagePayload,
      activePolicy: PrivacyPolicyConfig,
      generationId: number
    ) => {
      if (!generationTrackerRef.current.isCurrent(generationId)) return;

      setOcrResult(null);
      setCandidates(null);
      setResult(null);
      setResultGenerationId(null);
      setItemOverrides({});
      setPipelineError(null);
      setPipelineStatus('initializing_ocr');
      setProgress({
        status: 'initializing_ocr',
        stageLabel: 'Preparing local OCR engine',
        progress: 5,
      });

      try {
        const output = await processScreenshotLocally(payload, activePolicy, (update) => {
          if (!generationTrackerRef.current.isCurrent(generationId)) return;
          setPipelineStatus(update.status);
          setProgress(update);
        });

        if (!generationTrackerRef.current.isCurrent(generationId)) return;

        setOcrResult(output.ocrResult);
        setCandidates(output.candidates);
        setResult(output.result);
        setPipelineStatus(output.result.status);

        if (
          output.result.status === 'completed' &&
          output.result.verificationStatus === 'VERIFIED' &&
          output.result.verified
        ) {
          generationTrackerRef.current.commitResult(generationId);
          setResultGenerationId(generationId);
          setPipelineError(null);
        } else {
          setResultGenerationId(null);
          setPipelineError(
            output.result.errorMessage ?? output.result.verificationNote
          );
        }
      } catch (err) {
        if (!generationTrackerRef.current.isCurrent(generationId)) return;
        const message =
          err instanceof Error
            ? err.message
            : 'Local OCR processing failed unexpectedly.';
        setPipelineStatus('failed');
        setPipelineError(message);
        setResult(null);
        setResultGenerationId(null);
      }
    },
    []
  );

  const handleFileSelected = useCallback(
    async (file: File) => {
      const generationId = generationTrackerRef.current.startGeneration();
      setSourceImage(null);
      setOcrResult(null);
      setCandidates(null);
      setItemOverrides({});
      invalidateSanitizedResult();
      setInputError(null);
      setPipelineStatus('loading_image');

      try {
        const payload = await loadImageFileToMemory(file);
        if (!generationTrackerRef.current.isCurrent(generationId)) return;
        setSourceImage(payload);
        await runEngineOnPayload(payload, policy, generationId);
      } catch (err) {
        if (!generationTrackerRef.current.isCurrent(generationId)) return;
        const message =
          err instanceof Error ? err.message : 'Unable to load image file.';
        setInputError(message);
        setResult(null);
        setResultGenerationId(null);
        setPipelineStatus('idle');
      }
    },
    [invalidateSanitizedResult, policy, runEngineOnPayload]
  );

  const handleLoadSynthetic = useCallback(
    async (sampleId: SyntheticSampleMeta['id']) => {
      const generationId = generationTrackerRef.current.startGeneration();
      setSourceImage(null);
      setOcrResult(null);
      setCandidates(null);
      setItemOverrides({});
      invalidateSanitizedResult();
      setInputError(null);
      setPipelineStatus('loading_image');

      try {
        const meta =
          SYNTHETIC_SAMPLES.find((s) => s.id === sampleId) ?? SYNTHETIC_SAMPLES[0];
        const canvas = generateSyntheticScreenshot(sampleId);
        const payload = await loadSyntheticCanvasToMemory(canvas, meta.fileName);
        if (!generationTrackerRef.current.isCurrent(generationId)) return;
        setSourceImage(payload);
        await runEngineOnPayload(payload, policy, generationId);
      } catch (err) {
        if (!generationTrackerRef.current.isCurrent(generationId)) return;
        const message =
          err instanceof Error
            ? err.message
            : 'Failed to generate synthetic screenshot.';
        setInputError(message);
        setResult(null);
        setResultGenerationId(null);
        setPipelineStatus('idle');
      }
    },
    [invalidateSanitizedResult, policy, runEngineOnPayload]
  );

  const handleClearImage = useCallback(() => {
    generationTrackerRef.current.invalidate();
    setSourceImage(null);
    setOcrResult(null);
    setCandidates(null);
    setResult(null);
    setResultGenerationId(null);
    setItemOverrides({});
    setPipelineStatus('idle');
    setProgress(null);
    setInputError(null);
    setPipelineError(null);
  }, []);

  const reevaluateRedactions = useCallback(
    async (
      nextPolicy: PrivacyPolicyConfig,
      nextOverrides: Record<string, boolean>,
      generationId: number
    ) => {
      if (!sourceImage || !ocrResult || !candidates) return;
      if (!generationTrackerRef.current.isCurrent(generationId)) return;

      setPipelineStatus('detecting_redacting');
      setProgress({
        status: 'detecting_redacting',
        stageLabel: 'Re-applying privacy rules & verifying opaque masks',
        progress: 92,
      });

      try {
        const { result: updated } = await evaluateAndRedactImage(
          sourceImage,
          ocrResult,
          nextPolicy,
          nextOverrides,
          candidates
        );
        if (!generationTrackerRef.current.isCurrent(generationId)) return;

        setResult(updated);
        setPipelineStatus(updated.status);
        setProgress({
          status: updated.status,
          stageLabel:
            updated.status === 'completed'
              ? 'Verification complete'
              : updated.verificationNote,
          progress: 100,
        });

        if (
          updated.status === 'completed' &&
          updated.verificationStatus === 'VERIFIED' &&
          updated.verified
        ) {
          generationTrackerRef.current.commitResult(generationId);
          setResultGenerationId(generationId);
          setPipelineError(null);
        } else {
          setResultGenerationId(null);
          setPipelineError(updated.errorMessage ?? updated.verificationNote);
        }
      } catch (err) {
        if (!generationTrackerRef.current.isCurrent(generationId)) return;
        const message =
          err instanceof Error ? err.message : 'Failed to update redaction masks.';
        setResult(null);
        setResultGenerationId(null);
        setPipelineStatus('failed');
        setPipelineError(message);
      }
    },
    [candidates, ocrResult, sourceImage]
  );

  const handleTogglePolicy = useCallback(
    (key: keyof PrivacyPolicyConfig) => {
      const generationId = generationTrackerRef.current.startGeneration();
      invalidateSanitizedResult();

      const nextPolicy = {
        ...policy,
        [key]: !policy[key],
      };
      setPolicy(nextPolicy);

      if (sourceImage && ocrResult && candidates) {
        void reevaluateRedactions(nextPolicy, itemOverrides, generationId);
      } else {
        setPipelineStatus('idle');
      }
    },
    [
      candidates,
      invalidateSanitizedResult,
      itemOverrides,
      ocrResult,
      policy,
      reevaluateRedactions,
      sourceImage,
    ]
  );

  const handleToggleItemRedaction = useCallback(
    (detectionId: string, nextRedacted: boolean) => {
      const generationId = generationTrackerRef.current.startGeneration();
      invalidateSanitizedResult();

      const nextOverrides = {
        ...itemOverrides,
        [detectionId]: nextRedacted,
      };
      setItemOverrides(nextOverrides);

      if (sourceImage && ocrResult && candidates) {
        void reevaluateRedactions(policy, nextOverrides, generationId);
      } else {
        setPipelineStatus('idle');
      }
    },
    [
      candidates,
      invalidateSanitizedResult,
      itemOverrides,
      ocrResult,
      policy,
      reevaluateRedactions,
      sourceImage,
    ]
  );

  const handleRescan = useCallback(() => {
    if (!sourceImage || isProcessing) return;
    const generationId = generationTrackerRef.current.startGeneration();
    invalidateSanitizedResult();
    void runEngineOnPayload(sourceImage, policy, generationId);
  }, [invalidateSanitizedResult, isProcessing, policy, runEngineOnPayload, sourceImage]);

  const snapshot = generationTrackerRef.current.getSnapshot();
  const canExportSync = canExportSanitizedResult({
    isProcessing,
    pipelineStatus,
    result,
    activeGenerationId: snapshot.activeGenerationId,
    resultGenerationId,
  });

  const [isExportAsyncVerified, setIsExportAsyncVerified] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setIsExportAsyncVerified(false);
    if (!canExportSync) {
      return () => {
        cancelled = true;
      };
    }

    const activeGen = generationTrackerRef.current.getSnapshot().activeGenerationId;
    void canExportSanitizedResultAsync({
      isProcessing,
      pipelineStatus,
      result,
      activeGenerationId: activeGen,
      resultGenerationId,
    })
      .then((ok) => {
        if (!cancelled) setIsExportAsyncVerified(ok);
      })
      .catch(() => {
        if (!cancelled) setIsExportAsyncVerified(false);
      });

    return () => {
      cancelled = true;
    };
  }, [canExportSync, isProcessing, pipelineStatus, result, resultGenerationId]);

  const canExport = canExportSync && isExportAsyncVerified;

  const handleExportPng = useCallback(() => {
    const startSnapshot = generationTrackerRef.current.getSnapshot();
    const targetResult = result;
    const targetGenerationId = resultGenerationId;
    const targetFileName = sourceImage?.fileName;
    if (!targetResult?.sanitizedBlob) return;

    void (async () => {
      const stillEligible = await canExportSanitizedResultAsync({
        isProcessing,
        pipelineStatus,
        result: targetResult,
        activeGenerationId: startSnapshot.activeGenerationId,
        resultGenerationId: targetGenerationId,
      });
      if (!stillEligible || !targetResult.sanitizedBlob) return;

      // Re-verify generation freshness after async PNG validation completes.
      const postSnapshot = generationTrackerRef.current.getSnapshot();
      if (
        postSnapshot.activeGenerationId !== startSnapshot.activeGenerationId ||
        targetGenerationId === null ||
        postSnapshot.activeGenerationId !== targetGenerationId
      ) {
        return;
      }

      const url = URL.createObjectURL(targetResult.sanitizedBlob);
      const link = document.createElement('a');
      const baseName = targetFileName
        ? targetFileName.replace(/\.(png|jpe?g)$/i, '')
        : 'screenshot';
      link.href = url;
      link.download = `${baseName}-sanitized.png`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    })();
  }, [isProcessing, pipelineStatus, result, resultGenerationId, sourceImage]);

  const currentNavLabel =
    NAV_ITEMS.find((n) => n.id === activeSection)?.label ?? 'Visual Privacy Engine';

  return (
    <div className="min-h-screen flex bg-[#090D12] text-[#E6EDF3]">
      <SidebarNav
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on left, primary action on right */}
        <header className="sticky top-0 z-30 h-16 bg-[#090D12]/95 backdrop-blur border-b border-[#1E2936] px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 rounded-md bg-[#10161E] border border-[#1E2936] text-[#CBD5E1] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-[#8B98A9] whitespace-nowrap hidden sm:inline">
                Privacy Firewall
              </span>
              <span className="text-[#475569] hidden sm:inline" aria-hidden="true">
                /
              </span>
              <h1 className="font-display font-semibold text-[#E6EDF3] truncate">
                {currentNavLabel}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {activeSection === 'engine' ? (
              <button
                type="button"
                disabled={!canExport}
                onClick={handleExportPng}
                title={
                  canExport
                    ? 'Download verified sanitized PNG'
                    : 'Export is available only after OCR and redaction verification succeed'
                }
                className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] disabled:bg-[#161E29] disabled:text-[#64748B] disabled:border disabled:border-[#1E2936] disabled:cursor-not-allowed text-white text-xs font-medium transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Sanitized PNG</span>
              </button>
            ) : activeSection === 'accessibility' ? (
              <span className="text-xs font-mono text-[#8B98A9] whitespace-nowrap">
                Local JSON Prototype
              </span>
            ) : activeSection === 'gateway' ? (
              <span className="text-xs font-mono text-[#8B98A9] whitespace-nowrap">
                Unified v0.3 Prototype
              </span>
            ) : activeSection === 'cua' ? (
              <span className="text-xs font-mono text-[#F59E0B] whitespace-nowrap">
                Synthetic CUA Prototype
              </span>
            ) : (
              <button
                type="button"
                onClick={() => setActiveSection('engine')}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] text-white text-xs font-medium transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
              >
                <span>Open Engine</span>
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto space-y-6">
          {/* Synthetic Data & Prototype Warning Banner */}
          <div
            role="note"
            className="flex flex-wrap items-start justify-between gap-3 px-4 py-3 rounded-lg bg-[#10161E] border border-[#1E2936] text-xs text-[#CBD5E1]"
          >
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                <span className="font-semibold text-[#E6EDF3]">
                  Prototype v0.2 — Synthetic Test Data Only:
                </span>{' '}
                All OCR, opaque black masking, and accessibility tree sanitization run
                locally inside your browser without server uploads or external AI calls.
                This technical prototype does not guarantee complete privacy.
              </p>
            </div>
            {activeSection === 'engine' && sourceImage && (
              <button
                type="button"
                disabled={isProcessing}
                onClick={handleRescan}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] disabled:opacity-50 text-xs font-medium text-[#E6EDF3] transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22C55E]"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Re-run OCR</span>
              </button>
            )}
          </div>

          {activeSection === 'engine' ? (
            <>
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                <div className="lg:col-span-7">
                  <ScreenshotInputZone
                    sourceImage={sourceImage}
                    isProcessing={isProcessing}
                    inputError={inputError}
                    onFileSelected={handleFileSelected}
                    onLoadSynthetic={handleLoadSynthetic}
                    onClearImage={handleClearImage}
                  />
                </div>

                <div className="lg:col-span-5">
                  <PrivacySettingsPanel
                    policy={policy}
                    onTogglePolicy={handleTogglePolicy}
                    disabled={isProcessing}
                  />
                </div>
              </div>

              <ComparisonViewport
                sourceImage={sourceImage}
                result={result}
                pipelineStatus={pipelineStatus}
                isProcessing={isProcessing}
                progress={progress}
                pipelineError={pipelineError}
              />

              <PrivacyDashboardPanel
                result={result}
                pipelineStatus={pipelineStatus}
                onToggleItemRedaction={handleToggleItemRedaction}
              />

              <footer className="pt-2 pb-4 border-t border-[#1E2936] flex flex-wrap items-center justify-between gap-2 text-xs text-[#64748B]">
                <span>
                  Privacy Firewall · Visual Privacy Engine v0.1 (Local Browser Execution)
                </span>
                <span>
                  Scope: static PNG/JPEG screenshots only — CUA bridge, live capture,
                  and accessibility tree sanitization are not active in v0.1.
                </span>
              </footer>
            </>
          ) : activeSection === 'accessibility' ? (
            <AccessibilityWorkspace />
          ) : activeSection === 'gateway' ? (
            <UnifiedGatewayWorkspace />
          ) : activeSection === 'cua' ? (
            <SyntheticCuaWorkspace />
          ) : (
            <ComingSoonSection
              section={activeSection}
              onNavigateToEngine={() => setActiveSection('engine')}
            />
          )}
        </main>
      </div>
    </div>
  );
}
