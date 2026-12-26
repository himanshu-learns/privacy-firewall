import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  buildSyntheticScenarioEnvelope,
  DEFAULT_PRIVACY_POLICY,
  InMemoryModelDispatchSink,
  loadSyntheticCanvasToMemory,
  SYNTHETIC_CUA_SCENARIOS,
  SyntheticCuaAdapter,
  type CuaAdapterConnectionState,
  type CuaAuditEntry,
  type CuaProcessAndDispatchOutcome,
  type GatewayProgressUpdate,
  type SyntheticCuaScenarioId,
  type VisualEngineAdapter,
} from '../engine';
import { createSyntheticCuaAdapterForTesting } from '../engine/cua/testing';

const MAX_AUDIT_ENTRIES = 25;

function renderScenarioCanvas(scenarioId: SyntheticCuaScenarioId): HTMLCanvasElement {
  const canvas = document.createElement('canvas');
  canvas.width = 960;
  canvas.height = 540;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Could not acquire 2D canvas context for synthetic CUA scenario.');
  }

  ctx.fillStyle = '#F8FAFC';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  ctx.fillStyle = '#0F172A';
  ctx.fillRect(0, 0, canvas.width, 56);
  ctx.fillStyle = '#E2E8F0';
  ctx.font = '600 18px Arial, sans-serif';
  ctx.fillText('SYNTHETIC CUA VIEWPORT — OBSERVATION ONLY', 32, 35);

  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(32, 88, canvas.width - 64, canvas.height - 120);
  ctx.strokeStyle = '#CBD5E1';
  ctx.lineWidth = 2;
  ctx.strokeRect(32, 88, canvas.width - 64, canvas.height - 120);

  ctx.fillStyle = '#0F172A';
  ctx.font = '700 24px Arial, sans-serif';
  ctx.fillText('Synthetic Workspace Status', 64, 146);

  ctx.fillStyle = '#334155';
  ctx.font = '400 20px Arial, sans-serif';
  ctx.fillText('Environment: Local Browser Sandbox (No Real OS Capture)', 64, 198);
  ctx.fillText('Service Status: Operational — Synthetic Data Only', 64, 240);

  if (scenarioId === 'screenshot_email') {
    ctx.fillStyle = '#0F172A';
    ctx.font = '600 20px Arial, sans-serif';
    ctx.fillText('Contact: alex.mercer@synthetic-example.test', 64, 308);
  } else if (scenarioId === 'screenshot_api_key') {
    ctx.fillStyle = '#0F172A';
    ctx.font = '600 20px Arial, sans-serif';
    ctx.fillText('API_KEY: sk_test_SyntheticKey9876543210ABCDE', 64, 308);
  } else {
    ctx.fillStyle = '#475569';
    ctx.font = '400 20px Arial, sans-serif';
    ctx.fillText('Public View: No sensitive fields rendered in this frame.', 64, 308);
  }

  return canvas;
}

function makeFailingVisualAdapter(): VisualEngineAdapter {
  return {
    async process(_s, snap, ctx) {
      return {
        observationId: ctx.observationId,
        policyVersion: ctx.policyVersion,
        policyFingerprint: snap.fingerprint,
        result: {
          status: 'failed',
          verificationStatus: 'FAILED',
          verified: false,
          verificationNote: 'FAILED: Simulated OCR engine failure.',
          imageWidth: 960,
          imageHeight: 540,
          durationMs: 12,
          ocrDurationMs: 10,
          ocrMeanConfidence: 0,
          totalWordsScanned: 0,
          detections: [],
          confirmedDetections: [],
          uncertainDetections: [],
          redactedCount: 0,
          categoriesDetected: [],
          sanitizedDataUrl: null,
          sanitizedBlob: null,
        },
      };
    },
    async runResidualOcr() {
      throw new Error('VISUAL_RESIDUAL_OCR_FAILED: Simulated OCR failure.');
    },
  };
}

export const SyntheticCuaWorkspace: React.FC = () => {
  const [selectedScenario, setSelectedScenario] =
    useState<SyntheticCuaScenarioId>('valid_clean');
  const [connectionState, setConnectionState] =
    useState<CuaAdapterConnectionState>('disconnected');
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [observationId, setObservationId] = useState<string | null>(null);
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [progress, setProgress] = useState<GatewayProgressUpdate | null>(null);
  const [outcome, setOutcome] = useState<CuaProcessAndDispatchOutcome | null>(null);
  const [auditEntries, setAuditEntries] = useState<CuaAuditEntry[]>([]);
  const [dispatchCount, setDispatchCount] = useState<number>(0);

  const adapterRef = useRef<SyntheticCuaAdapter | null>(null);
  const sinkRef = useRef<InMemoryModelDispatchSink>(new InMemoryModelDispatchSink());

  const appendAudit = useCallback((entry: CuaAuditEntry) => {
    setAuditEntries((prev) => [entry, ...prev].slice(0, MAX_AUDIT_ENTRIES));
  }, []);

  const ensureAdapter = useCallback(() => {
    if (!adapterRef.current || adapterRef.current.getConnectionState() === 'disposed') {
      const created = new SyntheticCuaAdapter({
        onAudit: appendAudit,
        onProgress: (u) => setProgress(u),
      });
      adapterRef.current = created;
      setConnectionState(created.getConnectionState());
      setSessionId(null);
      setObservationId(null);
    }
    return adapterRef.current;
  }, [appendAudit]);

  useEffect(() => {
    const adapter = ensureAdapter();
    setConnectionState(adapter.getConnectionState());
    return () => {
      adapterRef.current?.dispose();
      adapterRef.current = null;
    };
  }, [ensureAdapter]);

  const handleStartSession = useCallback(() => {
    const adapter = ensureAdapter();
    const res = adapter.startSession();
    setConnectionState(adapter.getConnectionState());
    if (res.ok) {
      setSessionId(res.sessionId);
      setObservationId(null);
      setOutcome(null);
    }
  }, [ensureAdapter]);

  const handleInvalidateSession = useCallback(() => {
    const adapter = adapterRef.current;
    if (!adapter || !sessionId) return;
    adapter.invalidateSession(sessionId);
    setConnectionState(adapter.getConnectionState());
    setSessionId(null);
    setOutcome(null);
    setIsRunning(false);
    setProgress(null);
  }, [sessionId]);

  const handleDisposeAdapter = useCallback(() => {
    adapterRef.current?.dispose();
    setConnectionState('disposed');
    setSessionId(null);
    setObservationId(null);
    setOutcome(null);
    setIsRunning(false);
    setProgress(null);
  }, []);

  const handleResetWorkspace = useCallback(() => {
    adapterRef.current?.dispose();
    adapterRef.current = null;
    sinkRef.current.clear();
    setDispatchCount(0);
    setAuditEntries([]);
    setOutcome(null);
    setProgress(null);
    setIsRunning(false);
    const next = ensureAdapter();
    setConnectionState(next.getConnectionState());
  }, [ensureAdapter]);

  const handleRunScenario = useCallback(async () => {
    if (isRunning) return;
    setIsRunning(true);
    setProgress(null);
    setOutcome(null);

    try {
      const adapter = ensureAdapter();
      let activeSession = sessionId;
      if (!activeSession || adapter.getConnectionState() === 'disconnected') {
        const started = adapter.startSession();
        setConnectionState(adapter.getConnectionState());
        if (!started.ok) {
          setOutcome({
            observation: {
              syntheticOnly: true,
              sessionId: '',
              observationId: '',
              capturedAt: '',
              captureStatus: 'REJECTED',
              gatewayStatus: 'NOT_RUN',
              sanitizationStatus: 'NOT_RUN',
              dispatchAuthorization: 'BLOCKED',
              result: null,
              error: started.error,
              processingDurationMs: 0,
            },
            dispatch: {
              dispatched: false,
              authorizationStatus: 'BLOCKED',
              sessionId: '',
              observationId: '',
              dispatchedObservation: null,
              error: started.error,
            },
          });
          return;
        }
        activeSession = started.sessionId;
        setSessionId(activeSession);
      }

      const generatedObsId = adapter.generateObservationId();
      if (!generatedObsId) {
        return;
      }
      setObservationId(
        selectedScenario === 'malformed_uuid' ? 'obs_synth_local_1' : generatedObsId
      );

      const canvas = renderScenarioCanvas(selectedScenario);
      const screenshot = await loadSyntheticCanvasToMemory(
        canvas,
        `synthetic-cua-${selectedScenario}.png`
      );

      const abortController = new AbortController();
      const envelope = buildSyntheticScenarioEnvelope({
        scenarioId: selectedScenario,
        sessionId: activeSession,
        observationId: generatedObsId,
        screenshot,
        policy: DEFAULT_PRIVACY_POLICY,
        signal: abortController.signal,
      });

      if (selectedScenario === 'ocr_failure') {
        const failAdapter = createSyntheticCuaAdapterForTesting({
          visualAdapter: makeFailingVisualAdapter(),
          onAudit: appendAudit,
          onProgress: (u) => setProgress(u),
        });
        const startedFail = failAdapter.startSession(activeSession);
        if (startedFail.ok) {
          const res = await failAdapter.processAndDispatch(envelope, sinkRef.current);
          setOutcome(res);
          setDispatchCount(sinkRef.current.getDispatchedRecords().length);
        }
        failAdapter.dispose();
        return;
      }

      if (selectedScenario === 'cancelled_during_processing') {
        const promise = adapter.processAndDispatch(envelope, sinkRef.current);
        setTimeout(() => abortController.abort(), 30);
        const res = await promise;
        setOutcome(res);
        setDispatchCount(sinkRef.current.getDispatchedRecords().length);
        return;
      }

      if (selectedScenario === 'policy_change_during_processing') {
        const promise = adapter.processAndDispatch(envelope, sinkRef.current);
        setTimeout(() => {
          adapter.invalidateSession(activeSession!);
          setConnectionState(adapter.getConnectionState());
          setSessionId(null);
        }, 30);
        const res = await promise;
        setOutcome(res);
        setDispatchCount(sinkRef.current.getDispatchedRecords().length);
        return;
      }

      if (selectedScenario === 'stale_observation') {
        const firstPromise = adapter.processAndDispatch(envelope, sinkRef.current);
        const newerObsId = adapter.generateObservationId();
        if (newerObsId) {
          const newerEnvelope = buildSyntheticScenarioEnvelope({
            scenarioId: 'valid_clean',
            sessionId: activeSession,
            observationId: newerObsId,
            screenshot,
            policy: DEFAULT_PRIVACY_POLICY,
          });
          setTimeout(() => {
            void adapter.processObservation(newerEnvelope);
          }, 25);
        }
        const res = await firstPromise;
        setOutcome(res);
        setDispatchCount(sinkRef.current.getDispatchedRecords().length);
        return;
      }

      const res = await adapter.processAndDispatch(envelope, sinkRef.current);
      setOutcome(res);
      setDispatchCount(sinkRef.current.getDispatchedRecords().length);
      setConnectionState(adapter.getConnectionState());
    } finally {
      setIsRunning(false);
    }
  }, [appendAudit, ensureAdapter, isRunning, selectedScenario, sessionId]);

  const activeMeta =
    SYNTHETIC_CUA_SCENARIOS.find((s) => s.id === selectedScenario) ??
    SYNTHETIC_CUA_SCENARIOS[0];
  const obs = outcome?.observation ?? null;
  const disp = outcome?.dispatch ?? null;
  const dispatchedPayload = disp?.dispatchedObservation ?? null;

  return (
    <div className="space-y-6">
      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1E2936] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-[#22C55E]" />
            <h2 className="text-sm font-semibold text-[#E6EDF3]">
              Synthetic CUA Integration Prototype (Observation-Only)
            </h2>
          </div>
          <span className="text-xs font-mono text-[#F59E0B]">
            SYNTHETIC DATA ONLY · NO REAL OS / LLM
          </span>
        </div>

        <div className="p-5 space-y-5">
          {/* Status KPI Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-1">
              <div className="text-[#8B98A9]">CUA Connection State</div>
              <div className="font-mono font-semibold text-[#E6EDF3]">
                {connectionState}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-1">
              <div className="text-[#8B98A9]">Captured Observation Status</div>
              <div className="font-mono font-semibold text-[#E6EDF3]">
                {obs ? obs.captureStatus : 'IDLE'}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-1">
              <div className="text-[#8B98A9]">Privacy Gateway Status</div>
              <div
                className={`font-mono font-semibold ${
                  obs?.gatewayStatus === 'VERIFIED'
                    ? 'text-[#22C55E]'
                    : obs && obs.gatewayStatus !== 'NOT_RUN'
                      ? 'text-[#EF4444]'
                      : 'text-[#E6EDF3]'
                }`}
              >
                {obs ? obs.gatewayStatus : 'IDLE'}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-1">
              <div className="text-[#8B98A9]">Model-Dispatch Authorization</div>
              <div
                className={`font-mono font-semibold ${
                  disp?.authorizationStatus === 'AUTHORIZED'
                    ? 'text-[#22C55E]'
                    : disp?.authorizationStatus === 'BLOCKED'
                      ? 'text-[#EF4444]'
                      : 'text-[#8B98A9]'
                }`}
              >
                {disp ? disp.authorizationStatus : 'NOT_DISPATCHED'}
              </div>
            </div>
          </div>

          {/* Identifiers & Sanitization Status */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-1">
              <div className="text-[#8B98A9]">Session ID (UUIDv4)</div>
              <div className="font-mono text-[11px] text-[#CBD5E1] break-all">
                {sessionId ?? 'None active'}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-1">
              <div className="text-[#8B98A9]">Observation ID (UUIDv4)</div>
              <div className="font-mono text-[11px] text-[#CBD5E1] break-all">
                {observationId ?? '—'}
              </div>
            </div>
            <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-1">
              <div className="text-[#8B98A9]">Sanitization Status</div>
              <div className="font-mono text-[11px] text-[#CBD5E1]">
                {obs ? obs.sanitizationStatus : 'NOT_RUN'} · Sink dispatches: {dispatchCount}
              </div>
            </div>
          </div>

          {/* Controls */}
          <div className="flex flex-col lg:flex-row gap-4 lg:items-end">
            <label className="flex-1 block space-y-1.5 text-xs">
              <span className="font-medium text-[#CBD5E1]">Synthetic Scenario</span>
              <select
                value={selectedScenario}
                onChange={(e) =>
                  setSelectedScenario(e.target.value as SyntheticCuaScenarioId)
                }
                disabled={isRunning}
                aria-label="Synthetic CUA scenario selector"
                className="w-full rounded-md bg-[#090D12] border border-[#1E2936] px-3 py-2 text-xs text-[#E6EDF3] focus:outline-none focus:ring-2 focus:ring-[#22C55E]/60"
              >
                {SYNTHETIC_CUA_SCENARIOS.map((sc) => (
                  <option key={sc.id} value={sc.id}>
                    {sc.label} ({sc.expectedDispatch ? 'Expect AUTHORIZED' : 'Expect BLOCKED'})
                  </option>
                ))}
              </select>
              <span className="block text-[11px] text-[#64748B]">
                {activeMeta.description}
              </span>
            </label>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={isRunning}
                onClick={handleStartSession}
                className="px-3 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] disabled:opacity-50 text-xs font-medium text-[#E6EDF3]"
              >
                New Session
              </button>
              <button
                type="button"
                disabled={isRunning}
                onClick={() => void handleRunScenario()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-[#16A34A] hover:bg-[#15803D] disabled:opacity-50 text-white text-xs font-medium"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{isRunning ? 'Processing…' : 'Capture & Verify'}</span>
              </button>
              <button
                type="button"
                disabled={isRunning || !sessionId}
                onClick={handleInvalidateSession}
                className="px-3 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] disabled:opacity-40 text-xs font-medium text-[#CBD5E1]"
              >
                Invalidate Session
              </button>
              <button
                type="button"
                disabled={isRunning || connectionState === 'disposed'}
                onClick={handleDisposeAdapter}
                className="inline-flex items-center gap-1 px-3 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] disabled:opacity-40 text-xs font-medium text-[#FCA5A5]"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Dispose</span>
              </button>
              <button
                type="button"
                disabled={isRunning}
                onClick={handleResetWorkspace}
                className="inline-flex items-center gap-1 px-3 py-2 rounded-md bg-[#161E29] hover:bg-[#1E2936] border border-[#283546] disabled:opacity-40 text-xs font-medium text-[#CBD5E1]"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset</span>
              </button>
            </div>
          </div>

          {isRunning && progress && (
            <div className="text-xs font-mono text-[#8B98A9]">
              Stage: {progress.label}
              {typeof progress.visualProgress === 'number' ? ` (${progress.visualProgress}%)` : ''}
            </div>
          )}

          {/* Fail-closed / Review Required / Authorized banner */}
          {outcome && disp && disp.authorizationStatus === 'BLOCKED' && obs?.gatewayStatus === 'REVIEW_REQUIRED' && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-md border border-[#D97706]/40 bg-[#D97706]/10 px-3.5 py-2.5 text-xs text-[#FCD34D]"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F59E0B]" />
              <div className="space-y-0.5">
                <div className="font-semibold">
                  Manual Review Required (Withheld) — {disp.error?.code ?? 'UNINSPECTABLE_UNKNOWN_FIELDS'}
                </div>
                <div className="opacity-90">
                  {disp.error?.message ?? 'Observation requires manual review before it can be dispatched.'}
                </div>
              </div>
            </div>
          )}

          {outcome && disp && disp.authorizationStatus === 'BLOCKED' && obs?.gatewayStatus !== 'REVIEW_REQUIRED' && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-md border border-[#DC2626]/40 bg-[#DC2626]/10 px-3.5 py-2.5 text-xs text-[#FCA5A5]"
            >
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-[#EF4444]" />
              <div className="space-y-0.5">
                <div className="font-semibold">
                  {obs?.gatewayStatus === 'FAILED' ? 'Processing Failed (Fail-Closed)' : 'Dispatch Blocked (Fail-Closed)'} — {disp.error?.code ?? 'DISPATCH_REJECTED'}
                </div>
                <div className="opacity-90">
                  {disp.error?.message ?? 'Observation was blocked before reaching the model-dispatch sink.'}
                </div>
              </div>
            </div>
          )}

          {outcome && disp && disp.authorizationStatus === 'AUTHORIZED' && dispatchedPayload && (
            <div className="flex items-start gap-2.5 rounded-md border border-[#16A34A]/40 bg-[#16A34A]/10 px-3.5 py-2.5 text-xs text-[#86EFAC]">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-[#22C55E]" />
              <div className="space-y-0.5">
                <div className="font-semibold">
                  Sanitized Observation Dispatched to In-Memory Synthetic Sink
                </div>
                <div className="opacity-90">
                  Verified under private adapter registry with policy fingerprint{' '}
                  <span className="font-mono">{dispatchedPayload.policyFingerprint.slice(0, 23)}…</span>
                </div>
              </div>
            </div>
          )}

          {/* Dispatched Sanitized Output ONLY (never renders raw screenshot or raw tree) */}
          {dispatchedPayload && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-medium text-[#E6EDF3]">
                  <ShieldCheck className="w-3.5 h-3.5 text-[#22C55E]" />
                  <span>Dispatched Sanitized Screenshot (Synthetic)</span>
                </div>
                <img
                  src={dispatchedPayload.sanitizedImage.dataUrl}
                  alt="Sanitized synthetic CUA screenshot dispatched to in-memory sink"
                  className="w-full rounded border border-[#1E2936] object-contain max-h-[260px]"
                />
              </div>
              <div className="rounded-md bg-[#090D12] border border-[#1E2936] p-3 space-y-2">
                <div className="text-xs font-medium text-[#E6EDF3]">
                  Dispatched Sanitized Accessibility Tree (Synthetic)
                </div>
                <pre className="text-[11px] font-mono text-[#CBD5E1] whitespace-pre-wrap break-words max-h-[260px] overflow-auto">
                  {JSON.stringify(dispatchedPayload.sanitizedAccessibilityTree, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Privacy-Safe Event Log */}
      <div className="bg-[#10161E] border border-[#1E2936] rounded-lg overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1E2936] flex items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-[#E6EDF3]">
            Privacy-Safe CUA Adapter Event Log (No Raw Values)
          </h3>
          <span className="text-[11px] font-mono text-[#64748B]">
            {auditEntries.length} events
          </span>
        </div>
        <div className="divide-y divide-[#1E2936] max-h-[240px] overflow-auto">
          {auditEntries.length === 0 ? (
            <div className="px-5 py-6 text-center text-xs text-[#64748B]">
              Start a synthetic session or run a scenario to record privacy-safe adapter events.
            </div>
          ) : (
            auditEntries.map((entry, idx) => (
              <div key={`${entry.timestamp}-${idx}`} className="px-5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2">
                <div className="space-y-0.5 min-w-0">
                  <div className="font-mono text-[11px] text-[#E6EDF3]">
                    {entry.event}
                    {entry.reasonCode ? ` · ${entry.reasonCode}` : ''}
                  </div>
                  <div className="text-[11px] text-[#8B98A9]">{entry.summary}</div>
                </div>
                <div className="font-mono text-[10px] text-[#64748B] shrink-0">
                  {entry.timestamp.slice(11, 23)}
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-[#D97706]/30 bg-[#D97706]/5 px-4 py-3 text-xs text-[#FCD34D]">
        <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F59E0B]" />
        <span>
          Phase 1 Prototype Notice: Observation-only synthetic CUA integration. Does not capture
          real operating-system windows, call external CUA providers, or transmit data to any LLM.
        </span>
      </div>
    </div>
  );
};
