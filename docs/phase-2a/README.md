# Privacy Firewall v0.4 — Phase 2A Formal Architecture Specifications

| Field | Value |
|---|---|
| Document Set | Privacy Firewall v0.4 — Phase 2A |
| Specification Version | `0.4.0-draft.1` |
| Status | **Architecture Draft — Not Approved for Implementation** |
| Reference Baseline | Privacy Firewall v0.3 Phase 1.1 (Synthetic CUA Dispatch) |
| Scope | Documentation only; architecture, contracts, threat model, and acceptance criteria |
| Readiness Status | Ready for architecture review; **NOT** production readiness or Phase 2B implementation approval |

---

## 1. Purpose and Strict Scope Notice

This directory contains the formal **Phase 2A** security architecture specifications for **Privacy Firewall v0.4**. It defines how a future real Computer-Use Agent (CUA) provider, an isolated Privacy Enforcement Broker, a dedicated Model Egress Service, and a separately governed Action Authorization subsystem must interact without creating an alternate route for raw observations to reach an AI model.

**What this specification IS:**
- A provider-neutral security architecture and threat model anchored to the existing **v0.3 Phase 1.1** codebase.
- A traceable set of requirement IDs (`PF2A-*`), architecture decisions (`ADR-2A-*`), unresolved design decisions (`OPEN-2A-*`), and acceptance criteria for formal review.

**What this specification IS NOT:**
- Approval to begin Phase 2B implementation.
- Selection of a real CUA provider, OS capture backend, or external LLM vendor.
- Authorization to connect real OS applications, live user data, external model APIs, or computer-action execution.
- A claim of production readiness, complete privacy protection, or complete PII detection.

No source code, test files, configurations, dependencies, or lockfiles were modified to produce this document set.

---

## 2. Canonical Glossary (Shared Across All Specs)

Terms are defined once here and used consistently across documents `01`–`12`.

| Term | Definition |
|---|---|
| **CUA Provider** | An external, untrusted software component or runtime that captures screenshots and accessibility trees from a target desktop/browser environment. |
| **Provider Connector** | A narrowly scoped, limited-trust adapter process/module translating provider-specific observation streams into the provider-neutral Capture Ingress contract. |
| **Capture Ingress Boundary** | The broker-side validation gate receiving untrusted observation envelopes, applying strict schemas, own-key allowlists, bounds, and canonical copying. |
| **Privacy Enforcement Broker** | The trusted security boundary that owns `SessionGenerationRegistry`, policy snapshots, replay state, dispatch tickets, and invokes the authoritative `processUnifiedObservation()` gateway. |
| **Authoritative Gateway** | The existing `processUnifiedObservation()` pipeline in `src/engine/gateway/unifiedGateway.ts` (visual engine + accessibility engine + residual OCR verification + metadata zero-leak check). |
| **Canonical Sanitized Payload** | Cross-process sanitized artifact consisting of raw PNG bytes, SHA-256 digest, image dimensions, strictly validated JSON accessibility tree, and non-sensitive verification metadata. Excludes `Blob` and `WeakMap` references. |
| **Dispatch Ticket** | A broker-issued, cryptographically unguessable, short-lived, single-use, destination-bound authorization token required for Model Egress transport admission. |
| **Model Egress Service** | A dedicated outbound enforcement process holding approved model destination allowlists, TLS configuration, and provider credentials; the sole component permitted to transmit observations externally. |
| **Action Authorization Subsystem** | A separate, future (`Phase 2D`), default-deny security service that independently evaluates, approves, and enforces computer actions proposed by an AI model. |
| **Monotonic Clock** | A host-local non-decreasing elapsed-time source (`performance.now()`, `process.hrtime.bigint()`, or OS equivalent) used strictly inside the **same host/process domain** for TTL, timeout, and duration checks. |
| **Wall-Clock Timestamp** | An RFC 3339 / ISO-8601 UTC string (`capturedAt`, `issuedAt`, `dispatchedAt`) used for correlation, logging, and audit records — never as sole authorization or TTL proof. |
| **Fail-Closed** | Any invalid, missing, stale, ambiguous, cancelled, errored, or unverified input results in rejection/withholding and `BLOCKED` dispatch with zero fallback to raw data. |

---

## 3. Summary of Mandatory Architecture Decisions

| Decision ID | Topic | Decision | Status |
|---|---|---|---|
| `ADR-2A-01` | Reuse Authoritative Gateway | Reuse v0.3 `processUnifiedObservation()` and existing gateway primitives unchanged; surround them with new process/IPC/egress boundaries. | Decided (Baseline) |
| `ADR-2A-02` | Dual-Channel Policy | Both screenshot and accessibility channels are **mandatory by default**. Zero automatic single-channel fallback. | Decided |
| `ADR-2A-03` | Canonical Cross-Process Payload | Cross-process transport uses raw canonical PNG bytes + SHA-256 digest + dimensions + validated JSON accessibility tree. Never transport `Blob` or `WeakMap` authority over IPC. | Decided |
| `ADR-2A-04` | Broker-Owned Dispatch Tickets | Broker owns ticket issuance, binding, expiry, atomic single-use consumption, and revocation. Ticket binds `sessionId`, `observationId`, `captureId`, `generationId`, `policyFingerprint`, `payloadSha256`, `destinationId`, and `expiresAt`. | Decided |
| `ADR-2A-05` | Time Domains | Wall-clock RFC 3339 timestamps are correlation/audit metadata only. Broker-controlled monotonic elapsed time enforces TTL, skew elapsed checks, and timeouts within a single host domain. | Decided |
| `ADR-2A-06` | Bounded Replay & Session Rotation | Preserve fail-closed bounded replay tracking (`OBSERVATION_LIMIT_REACHED`). Never silently evict replay history. Rotate by explicitly invalidating the old session and starting a new session. | Decided |
| `ADR-2A-07` | Process Isolation Boundary | Do not rely on TypeScript types, module barrels, or same-realm `WeakMap`s across trust boundaries. Require authenticated OS process/service isolation and restricted IPC schemas. | Decided |
| `ADR-2A-08` | Model Response Untrusted | Treat model responses as untrusted input with hard byte, depth, array, string, parse-time, and execution-time bounds. | Decided |
| `ADR-2A-09` | Action Authorization Separation | Observation verification never authorizes computer actions. Action execution is isolated in a separate default-deny subsystem (`Phase 2D`). | Decided |
| `ADR-2A-10` | Pre-2B Remediation Gate | Remediate `P11-AUD-01` (production bundle test-helper exclusion) and `P11-AUD-05` (fail-closed `maxObservationsPerSession` validation) before any real-provider work. | Decided |

---

## 4. Specification Index

| # | File | Primary Contents | Requirement Prefix |
|---|---|---|---|
| 01 | [`01-baseline-and-decisions.md`](./01-baseline-and-decisions.md) | Existing v0.3 Phase 1.1 baseline, reusable primitives, limits, open findings, ADRs, deferred decisions, compatibility constraints | `PF2A-BASE-*` |
| 02 | [`02-system-architecture.md`](./02-system-architecture.md) | End-to-end component responsibilities, data flows, Mermaid diagrams, lifecycle state machine | `PF2A-ARCH-*` |
| 03 | [`03-trust-boundaries.md`](./03-trust-boundaries.md) | TCB, TB0–TB7 trust boundaries, OS process vs. distributed mTLS comparison, why browser SPA cannot isolate `fetch()` | `PF2A-TB-*` |
| 04 | [`04-threat-model.md`](./04-threat-model.md) | Assets, adversaries, assumptions, attack surfaces, abuse cases, threats, mitigations, residual risks | `PF2A-TM-*` |
| 05 | [`05-cua-provider-contract.md`](./05-cua-provider-contract.md) | Provider-neutral CUA interface, session/capture lifecycle, dual-channel schemas, UUIDv4, cancellation, failures | `PF2A-PROV-*` |
| 06 | [`06-capture-identity-and-time.md`](./06-capture-identity-and-time.md) | Identity hierarchy (`sessionId`, `observationId`, `captureId`, provider frame ID, `generationId`, policy fields), clock domains, skew, replay rotation | `PF2A-TIME-*` |
| 07 | [`07-ipc-and-dispatch-ticket.md`](./07-ipc-and-dispatch-ticket.md) | Canonical cross-process artifact, dispatch ticket fields/lifecycle, opaque vs. MAC vs. signed trade-offs, key ownership, atomic consumption | `PF2A-IPC-*` |
| 08 | [`08-model-egress-and-response.md`](./08-model-egress-and-response.md) | Destination allowlists, TLS, egress admission, cancellation/uncertainty, retries/idempotency, strict response bounds | `PF2A-EGR-*` |
| 09 | [`09-logging-and-data-retention.md`](./09-logging-and-data-retention.md) | Explicit allowlist/prohibit list, redaction, retention, deletion, incident investigation rules | `PF2A-LOG-*` |
| 10 | [`10-action-authorization.md`](./10-action-authorization.md) | Separate Phase 2D action proposal schema, default-deny policy, manual approvals, session bounds, emergency pause | `PF2A-ACT-*` |
| 11 | [`11-security-acceptance-matrix.md`](./11-security-acceptance-matrix.md) | Traceable requirement-to-test matrix covering unit, integration, browser, process-boundary, transport, and audit evidence | `PF2A-TEST-*` |
| 12 | [`12-phase-2b-implementation-plan.md`](./12-phase-2b-implementation-plan.md) | Six-stage Phase 2B plan, prerequisites, dependencies, approval gates, non-selection of provider | `PF2A-PLAN-*` |

---

## 5. Dependencies and Phase Approval Gates

Progression between phases requires explicit written approval and independent security verification. No stage advances automatically.

| Gate | Entry Criteria | Required Artifacts & Evidence | Approver Role |
|---|---|---|---|
| **Gate G0 — Phase 2A Architecture Approval** | All documents `01`–`12` complete; `OPEN-2A-*` items assigned owners or deferred explicitly. | Signed architecture review; resolved `OPEN-2A-01` (deployment topology) and `OPEN-2A-05` (ticket construction). | Principal Security Architect + Project Owner |
| **Gate G1 — Pre-2B Baseline Hygiene** | `P11-AUD-01` and `P11-AUD-05` remediated in v0.3.x; regression tests pass; `dist/` verified free of test override factories. | Test log, build bundle inspection report, updated baseline checksum. | Security Engineer + Independent Reviewer |
| **Gate G2 — Provider Selection Record** | Evidence-based evaluation of candidate CUA providers against `05-cua-provider-contract.md` and `06-capture-identity-and-time.md`. | Provider capability matrix, frame-correlation evidence, data-handling terms. | Architecture Review Board |
| **Gate G3 — Phase 2B Stage Gates (1–6)** | Defined stage-by-stage in `12-phase-2b-implementation-plan.md`. | Automated test evidence, process-boundary tests, independent read-only audit per stage. | Independent Security Auditor |
| **Gate G4 — Model Vendor Assessment (Phase 2C)** | Data-retention, training-opt-out, subprocessor, TLS, and regional residency review completed for target external model API. | Vendor privacy & security assessment signed off. | Security & Privacy Owner |
| **Gate G5 — Action Execution Gate (Phase 2D)** | Separate Phase 2D design review and adversarial audit of `10-action-authorization.md` implementation. | Action-boundary audit report with zero Critical/High findings. | Independent Security Auditor + Project Owner |

---

## 6. Document Governance

- **Requirement status labels used across specs:**
  - `[IMPLEMENTED v0.3]` — Present and audited in the existing v0.3 Phase 1.1 synthetic prototype.
  - `[PROPOSED Phase 2]` — Target architecture requirement; **not yet implemented**.
  - `[FUTURE Phase 2D]` — Deferred to the independent action-authorization subsystem.
  - `[OPEN]` — Unresolved decision tracked in `01-baseline-and-decisions.md` Section 6.
- **No silent contract drift:** Any modification to existing v0.3 gateway types, error codes, or verification invariants requires an explicit versioned ADR update before implementation.
