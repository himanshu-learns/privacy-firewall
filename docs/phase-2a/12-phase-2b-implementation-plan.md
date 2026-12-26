# 12 — Phase 2B Implementation Plan (Staged & Gated)

| Field | Value |
|---|---|
| Spec ID | `PF2A-12` |
| Version | `0.4.0-draft.1` |
| Status | **Plan Draft — NOT Approved to Begin Implementation** |
| Selected Provider | **NONE** (`OPEN-2A-02` — do not select without evidence and separate decision) |

---

## 1. Preconditions Before Stage 1 Can Begin

Before writing **any** Phase 2B production code, the following gates MUST pass:

1. **Gate G0 — Phase 2A Architecture Approval:** All docs `01`–`12` approved; `OPEN-2A-01` (deployment/IPC topology), `OPEN-2A-04` (ticket TTL/clock scope), `OPEN-2A-05` (ticket construction), and `OPEN-2A-08` (log retention) explicitly resolved.
2. **Gate G1 — Pre-2B Baseline Hygiene (v0.3.x patch):**
   - Remediate `P11-AUD-01`: Exclude `src/engine/cua/testing.ts` and `__createAdapterWithInternalTestOverrides` from production `dist/` bundles (verify via bundle scan).
   - Remediate `P11-AUD-05`: Make invalid `maxObservationsPerSession` values fail closed instead of defaulting silently to `512`.
   - Address `OPEN-2A-10`: Establish version-controlled repository provenance and signed/reproducible baseline builds (`.git` absent in current workspace).
   - Re-run full v0.3 test suite, `tsc --noEmit`, `vite build`, and live CDP check.

---

## 2. Six-Stage Implementation Plan (`PF2A-PLAN-01`)

```mermaid
flowchart LR
    G0["Gate G0/G1<br/>Design + Hygiene"] --> S1["Stage 1<br/>Ingress & Broker Protocol"]
    S1 --> S2["Stage 2<br/>Process Isolation & IPC"]
    S2 --> G2["Gate G2<br/>Provider Selection"]
    G2 --> S3["Stage 3<br/>Provider Observation Adapter"]
    S3 --> S4["Stage 4<br/>Atomic Capture Correlation"]
    S4 --> G4["Gate G4<br/>Model Vendor Assessment"]
    G4 --> S5["Stage 5<br/>Model Egress Integration"]
    S5 --> S6["Stage 6<br/>Independent Integration Audit"]
```

### Stage 1 — Provider-Independent Ingress & Broker Protocol
- **Objective:** Implement the provider-neutral `Phase2CaptureEnvelope` validator, `CanonicalSanitizedArtifact` serializer/verifier, structured safe-log allowlist writer, and Broker-owned Dispatch Ticket state machine **wrapping** unchanged v0.3 `processUnifiedObservation()`.
- **Key Deliverables:**
  - Strict own-key/no-getter/size-bounded ingress validator (reusing `observationValidator.ts` and `imageValidator.ts` limits).
  - `CanonicalSanitizedArtifact` builder (`PNG bytes + SHA-256 + dims + JSON tree`; zero `Blob`/`WeakMap`).
  - Dispatch Ticket manager (Option A opaque state recommended per `OPEN-2A-05`) with monotonic TTL, atomic single-use redemption, and session-scoped revocation.
  - Safe structured logger enforcing `09-logging-and-data-retention.md` allowlist.
  - Controlled session rotation protocol (`OBSERVATION_LIMIT_REACHED → TERMINATED → new UUIDv4`).
  - Decision on `OPEN-2A-09` (optional direct `Uint8Array` input helper inside `imageValidator.ts`).
- **Dependencies:** Gate G0, Gate G1.
- **Exit Gate (G3.1):** Unit tests pass for `PF2A-TEST-02`–`07`, `09`, `10`, `13`, `14`, `18` using synthetic in-process harnesses. **Zero external network calls.**

### Stage 2 — Process Isolation & Authenticated IPC
- **Objective:** Split Broker (`TB3`), mock Provider Connector (`TB2`), mock Egress (`TB5`), and UI (`TB8`) into isolated OS processes / containers using the IPC transport selected under `OPEN-2A-01`.
- **Key Deliverables:**
  - Length-prefixed binary IPC framing (`<= 26 MiB` pre-allocation cap).
  - Peer identity authentication (Unix `SO_PEERCRED`/`LOCAL_PEERCRED`, Windows DACL/SID, or mTLS 1.3).
  - Strict per-channel RPC allowlists.
  - OS/container firewall rules blocking external egress from `TB2` and `TB3` and restricting `TB5`.
- **Dependencies:** Stage 1 complete (G3.1 passed).
- **Exit Gate (G3.2):** Process-boundary tests pass for `PF2A-TEST-11`, `12`, `13`, `14` (cross-process concurrent races + unauthorized peer rejection + firewall drop proof). Still **synthetic providers and mock external endpoint only**.

### Stage 3 — Provider-Specific Observation Adapter *(Requires Gate G2)*
- **Objective:** Implement a Connector translating the formally selected CUA provider's native screenshot + accessibility outputs into `Phase2CaptureEnvelope`.
- **Prerequisite (`Gate G2` — Provider Selection Decision):**
  - Evidence-based evaluation comparing candidate providers on: dual-channel availability, accessibility tree fidelity, frame/sequence identifiers, capture latency/jitter, cancellation support, sandboxing compatibility, and data-handling terms.
  - **Do NOT select or hardcode a provider prior to Gate G2 approval.**
- **Key Deliverables:**
  - Provider-specific Connector isolated inside `TB2` (zero model credentials, zero egress route).
  - Normalization to `NormalizedAccessibilityNode` schema `'1.0'` and raw PNG encoding.
  - Bounded memory/timeout enforcement and crash-safe failure handling.
- **Dependencies:** Stage 2 (G3.2) + Gate G2 provider selection record.
- **Exit Gate (G3.3):** Provider simulation & canary tests verify zero raw bypass, clean failure on provider crash, and `PF2A-TEST-04`, `05`, `06`, `08` (synthetic test targets inside an isolated VM/container only).

### Stage 4 — Atomic Capture Correlation & Skew Calibration
- **Objective:** Calibrate and enforce real-world `captureId`, `providerFrameId`, and `maxCaptureSkewMs` (`OPEN-2A-03`) based on measured latency/jitter of the selected provider under idle and loaded conditions.
- **Key Deliverables:**
  - Empirical capture-latency benchmark report (p50/p95/p99 skew under synthetic load).
  - Configured `maxCaptureSkewMs` and optional opaque window-stability verification.
  - Fault-injection tests simulating delayed A11y capture, app switches mid-capture, and stale-frame reuse attempts.
- **Dependencies:** Stage 3 (G3.3).
- **Exit Gate (G3.4):** `PF2A-TEST-08` passes with documented, evidence-backed skew ceiling; ambiguous pairings fail closed 100% of the time.

### Stage 5 — Model Egress Integration (`Phase 2C` Boundary) *(Requires Gate G4)*
- **Objective:** Replace the mock Egress target with the approved external AI model endpoint inside `TB5` under strict vendor controls.
- **Prerequisite (`Gate G4` — Model Vendor Privacy & Security Assessment):**
  - Signed vendor assessment covering: data retention, zero-training terms, subprocessors, regional residency, TLS 1.3 support, idempotency support, and incident deletion SLA (`OPEN-2A-06`).
  - Finalized numeric response parsing bounds (`OPEN-2A-07`).
- **Key Deliverables:**
  - Destination allowlist config, secret-store credential custody, TLS 1.3 enforcement, redirects disabled.
  - Atomic pre-send ticket redemption, truthful cancellation/uncertainty handling (`PF2A-EGR-06`), strict retry rules.
  - Bounded untrusted response parser (`08-model-egress-and-response.md`).
- **Dependencies:** Stage 4 (G3.4) + Gate G4.
- **Exit Gate (G3.5):** `PF2A-TEST-15`, `16`, `17`, `18` pass against staging/sandbox endpoint using **synthetic observations only**; packet/proxy inspection confirms zero raw canary leakage.

### Stage 6 — Independent Integration Security Audit
- **Objective:** Fresh, adversarial, read-only audit across the complete `TB1 → TB2 → TB3 → TB5 → TB6` pipeline prior to any controlled pilot decision.
- **Key Deliverables:**
  - Independent verification of every `PF2A-TEST-*` row (excluding Phase 2D action rows).
  - Supply-chain / SBOM / pinned-asset audit (`tesseract.js`, worker integrity, npm lockfile, production bundle scan).
  - Live end-to-end canary testing, concurrency races, firewall bypass probes, and log inspection.
  - Formal audit report with updated residual risk acceptance.
- **Dependencies:** Stage 5 (G3.5).
- **Exit Gate (G3.6):** Zero open Critical/High/Medium findings; explicit owner sign-off required before any pilot with real non-production data. Action execution (`Phase 2D`) remains **disabled** pending separate Gate G5.

---

## 3. Dependency & Non-Selection Notice

- **No provider selected:** This plan intentionally names no specific OS capture tool, RPA framework, browser automation vendor, or LLM provider. Any future selection requires documented evidence against `05-cua-provider-contract.md` and `08-model-egress-and-response.md`.
- **No automatic progression:** Completing documentation (Phase 2A) does **not** authorize starting Stage 1, connecting external APIs, or executing computer actions.
