# 04 — Threat Model & Abuse Case Register

| Field | Value |
|---|---|
| Spec ID | `PF2A-04` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Scope | Observation pipeline, IPC/dispatch boundaries, model egress, logging, dependencies, host assumptions |

---

## 1. Protected Assets

| Asset ID | Asset | Sensitivity | Consequence of Compromise |
|---|---|---|---|
| `AST-01` | Raw screenshots (pixels, OS overlays, notifications, tabs) | **Critical** | Uncontrolled disclosure of PII, credentials, financial data, confidential business content. |
| `AST-02` | Raw accessibility trees (labels, values, URLs, hidden/password fields) | **Critical** | Structured exfiltration of secrets even when visually occluded or scrolled out of view. |
| `AST-03` | OCR extracted text & intermediate unredacted buffers | **Critical** | Equivalent to raw screenshot disclosure. |
| `AST-04` | Privacy policy configuration & canonical fingerprints | **High** | Weakening or downgrading redaction rules without detection. |
| `AST-05` | `SessionGenerationRegistry` & dispatch ticket secret/state | **Critical** | Forging authorization to send unverified, stale, or revoked observations to external models. |
| `AST-06` | External model API credentials & TLS keys | **Critical** | Unauthorized external model calls, billing abuse, impersonation, or raw-data bypass. |
| `AST-07` | Safe audit logs & incident records | **Medium–High** | Secondary leakage of sensitive content into log storage, SIEM, or telemetry. |
| `AST-08` | Action execution capability (`Phase 2D`) | **Critical** | Unauthorized clicks, typing, credential entry, file modification, or lateral movement. |

---

## 2. Adversaries

| Adversary ID | Profile | Capabilities |
|---|---|---|
| `ADV-01` | **Malicious or Compromised CUA Provider** | Controls screenshot bytes, A11y tree structure, provider frame IDs, timestamps, timing, error responses; may attempt oversized/malformed/replayed payloads or direct network egress. |
| `ADV-02` | **Hostile On-Screen Content (Indirect Prompt Injection)** | Controls text/images/DOM rendered inside observed apps/websites to inject instructions targeting the AI model or trigger OCR/parser edge cases. |
| `ADV-03` | **Compromised Dependency / Supply-Chain Attacker** | Executes code within a package installed in UI, Connector, Broker, or Egress build pipelines; attempts prototype pollution, `fetch()` bypass, or secret theft. |
| `ADV-04` | **Network / Man-in-the-Middle Attacker** | Observes, injects, replays, or modifies traffic between services or toward external model APIs (unless prevented by local IPC / TLS 1.3 / mTLS). |
| `ADV-05` | **Compromised or Misbehaving External AI Model** | Returns malformed/gigantic payloads, prompt-engineered action proposals, or attempts to extract unauthorized actions from sanitized observations. |
| `ADV-06` | **Local Unprivileged User / Process** | Attempts to connect to IPC sockets/pipes, read logs, inspect temporary files, or replay captured messages. |
| `ADV-07` | **Privileged Host Attacker (Root/Kernel)** | Full memory, disk, network, and debugger control. **Outside software-only mitigation scope** (documented as residual risk). |

---

## 3. Trust Assumptions

1. `processUnifiedObservation()` and its underlying detectors/redactors operate faithfully inside an uncompromised Broker process (`TB3`).
2. Host OS kernel enforces process isolation, IPC peer credentials, and network firewall rules (`TB0`).
3. Cryptographic primitives (`crypto.randomUUID`, CSPRNG, SHA-256, TLS 1.3 AEAD, HMAC/Ed25519 if selected) are correctly implemented by the runtime.
4. External model vendors are **not** assumed to forget transmitted data; data minimization occurs *before* egress.

---

## 4. Attack Surfaces

- **AS-01:** Provider-to-Connector native OS/browser capture interface.
- **AS-02:** Connector-to-Broker IPC ingress (`CaptureEnvelope`, PNG bytes, A11y JSON, metadata).
- **AS-03:** Visual OCR engine, PNG decoder/decompressor, and accessibility parser (DoS, parser confusion, decompression bombs).
- **AS-04:** Broker-to-Egress IPC channel and ticket redemption endpoint (replay, race conditions, forging, cross-destination redirection).
- **AS-05:** Model Egress outbound TLS client and vendor API response parser.
- **AS-06:** Audit logs, crash dumps, error messages, and UI client state.
- **AS-07:** Build pipeline, `node_modules`, Tesseract worker assets, and test harnesses (`P11-AUD-01`).
- **AS-08:** Future Model-to-Action execution interface (`Phase 2D`).

---

## 5. Comprehensive Threat & Mitigation Register

| Threat ID | Threat | Primary Adversary | Potential Impact | Required Mitigations | Status |
|---|---|---|---|---|---|
| `TM-01` | **Raw observation bypass** | `ADV-01`, `ADV-03`, `ADV-06` | Unredacted screenshot/A11y reaches external AI model directly. | Single Model Egress Service holding credentials; Broker zero external egress; Provider blocked from model endpoints; OS firewall/NetworkPolicy enforcement; zero UI egress route. | `[PROPOSED Phase 2]` (`ADR-2A-01`, `ADR-2A-07`) |
| `TM-02` | **Malicious CUA provider** | `ADV-01` | Forged metadata, parser exploitation, spoofed capture claims, resource exhaustion. | Untrusted provider classification; strict schema/allowlist/no-getter checks; hard PNG/node/depth/size limits; fresh canonical copies; process isolation. | `[IMPLEMENTED v0.3]` (in-process) / `[PROPOSED Phase 2]` (IPC) |
| `TM-03` | **Forged / unauthorized observation** | `ADV-01`, `ADV-03`, `ADV-06` | Unverified or mutated object submitted directly to Egress sink. | Broker-owned single-use dispatch ticket bound to all 8 fields incl. `payloadSha256` & `destinationId`; atomic ticket redemption; deep freeze; `canExportUnifiedObservation()`. | `[IMPLEMENTED v0.3]` (`WeakMap`) / `[PROPOSED Phase 2]` (ticket) |
| `TM-04` | **Screenshot / accessibility mismatch** | `ADV-01` | Redaction context mismatches image (e.g., stale tree hides fresh secret or leaks across apps). | Mandatory dual-channel policy (`ADR-2A-02`); `captureId` + `sessionId` + `observationId` binding; provider frame ID correlation; measured max timestamp skew window; fail closed with `CROSS_SESSION_MISMATCH`. | `[IMPLEMENTED v0.3]` (exact timestamp) / `[PROPOSED Phase 2]` (skew + `captureId`) |
| `TM-05` | **Observation / ticket replay** | `ADV-01`, `ADV-04`, `ADV-06` | Previously approved sensitive observation or consumed ticket re-sent later. | CSPRNG UUIDv4 IDs; bounded fail-closed replay set (`OBSERVATION_LIMIT_REACHED`, zero silent eviction); monotonic `generationId`; single-use atomic ticket consumption; explicit session rotation. | `[IMPLEMENTED v0.3]` (replay set) / `[PROPOSED Phase 2]` (tickets) |
| `TM-06` | **Prompt injection in observed content** | `ADV-02` | Adversarial text in screenshot/A11y manipulates model reasoning or proposes harmful actions. | Treat all observed content as untrusted data (role separation in model payload); model output strictly parsed & untrusted; zero automatic action execution. | `[PROPOSED Phase 2]` / `[FUTURE Phase 2D]` |
| `TM-07` | **Session invalidation failure** | `ADV-01`, `ADV-03` | Old observation exported or dispatched after logout, window switch, policy change, or timeout. | `SessionGenerationRegistry` invalidation cancels in-flight `AbortSignal`s, clears active session, and atomically revokes all unconsumed dispatch tickets for that session. | `[IMPLEMENTED v0.3]` (registry) / `[PROPOSED Phase 2]` (ticket revocation) |
| `TM-08` | **Dispatch race conditions (TOCTOU)** | `ADV-01`, `ADV-03`, `ADV-04` | Ticket invalidated/policy changed between verification and network write; concurrent double-spend of one ticket. | Atomic compare-and-consume redemption immediately before Egress write admission; single-writer Broker state/transaction; explicit pre-write abort check & uncertainty semantics (`08-model-egress-and-response.md`). | `[IMPLEMENTED v0.3]` (sync memory) / `[PROPOSED Phase 2]` (async egress) |
| `TM-09` | **Compromised external model** | `ADV-05` | Malformed/bomb response DoS, malicious tool/action proposal, phishing text. | Hard response bounds (bytes, depth, arrays, strings, parse/exec time); strict schema validation; separate Phase 2D default-deny Action Authorization with manual approvals. | `[PROPOSED Phase 2]` / `[FUTURE Phase 2D]` |
| `TM-10` | **Logging & telemetry leakage** | `ADV-03`, `ADV-06` | Raw OCR, window titles, URLs, secrets, or unredacted stack traces written to disk/SIEM. | Explicit structured logging allowlist; `verifyGatewayMetadataIsPrivacySafe()`; forbid raw exceptions/payloads; static safe error codes/messages; log retention/deletion controls. | `[IMPLEMENTED v0.3]` (gateway notes) / `[PROPOSED Phase 2]` (broker/egress logs) |
| `TM-11` | **Dependency / supply-chain compromise** | `ADV-03` | Backdoor inside npm package, OCR worker asset, or leaked test helper in production bundle. | Lockfile pinning & hash integrity verification (`bun.lock`, Tesseract worker byte check); minimal Broker/Egress deps; `P11-AUD-01` test-helper exclusion; SBOM & review. | Partially `[IMPLEMENTED v0.3]` (pinned `tesseract.js` 7.0.0) / `[PROPOSED Phase 2]` |
| `TM-12` | **Malformed / bomb inputs (DoS & parser bypass)** | `ADV-01` | Decompression bomb PNG, deeply nested JSON, getter side effects, prototype pollution. | `imageValidator.ts` hard caps (24 MiB / 16,384 px / 40M px / 160 MiB decompressed); `MAX_SNAPSHOT_DEPTH=64`; `MAX_SNAPSHOT_NODES=100,000`; strict own-key allowlists; no-getter parsing. | `[IMPLEMENTED v0.3]` (gateway) / `[PROPOSED Phase 2]` (IPC framing) |
| `TM-13` | **Policy downgrade / mutation** | `ADV-01`, `ADV-03` | Result authorized under weaker or outdated privacy policy. | `createCanonicalPolicySnapshot()` + `verifyCanonicalPolicySnapshot()` SHA-256 fingerprint binding; ticket bound to `policyFingerprint`; policy change triggers invalidation. | `[IMPLEMENTED v0.3]` (gateway) / `[PROPOSED Phase 2]` (ticket) |
| `TM-14` | **Host / OS runtime compromise** | `ADV-07` | Attacker reads Broker memory, extracts API key, intercepts raw capture before Firewall. | Documented TCB assumption; least-privilege accounts/containers; minimal attack surface; no claim of immunity to root/kernel compromise. | **Residual Risk** (out of software scope) |

---

## 6. Key Abuse Cases

1. **AC-01 — Direct Model Upload:** A compromised Provider Connector attempts `fetch("https://model-api/...")` with raw PNG bytes. *Defense:* No credentials + firewall blocks egress from `TB2`; Egress (`TB5`) rejects requests lacking a valid Broker ticket.
2. **AC-02 — Dual-Channel Swap Attack:** Provider pairs a clean screenshot (`frame 42`) with a sensitive accessibility tree (`frame 41`) reusing `frame 42`'s IDs. *Defense:* Capture validator verifies trusted connector-bound `captureId`, frame ID correlation, and skew window; **residual risk:** a fully malicious provider that lies about what it captured cannot always be detected cryptographically by the Broker alone.
3. **AC-03 — Ticket Replay & Destination Redirect:** Local attacker intercepts a valid ticket for destination `model-a` and replays it twice or submits it to `model-b`. *Defense:* Second redemption fails (`TICKET_ALREADY_CONSUMED`); wrong destination fails (`DESTINATION_NOT_ALLOWED`).
4. **AC-04 — Capacity Exhaustion Replay Eviction:** Provider sends 513+ rapid observations expecting the Broker to evict observation #1 so it can replay #1. *Defense:* Broker fails closed at `512` (`OBSERVATION_LIMIT_REACHED`) with zero eviction; requires explicit session invalidation + rotation.
5. **AC-05 — Post-Invalidation Racing Send:** User hits Emergency Pause / switches app while Egress is awaiting ticket redemption. *Defense:* Broker serializes revocation and redemption atomically; if revocation commits first, Egress receives `DENY` and transmits zero bytes. If bytes already started transmitting, Egress records **uncertain transmission** rather than claiming non-delivery.
6. **AC-06 — Hidden Secret in `unknownFields` or PNG Metadata:** Provider hides an API key in a PNG `tEXt`/`eXIf` chunk or custom A11y field. *Defense:* `imageValidator.ts` rejects ancillary metadata chunks; A11y engine flags `unknownFields` as `REVIEW_REQUIRED` / withheld.
7. **AC-07 — Production Test-Override Injection:** Attacker imports `createSyntheticCuaAdapterForTesting()` in production to substitute a no-op visual adapter. *Defense:* `P11-AUD-01` remediation excludes `testing.ts` and `__createAdapterWithInternalTestOverrides` from production builds.

---

## 7. Residual Risks & Explicit Non-Guarantees

Even with every Phase 2 control implemented, the following residual risks **remain**:

1. **OCR false negatives:** Stylized, blurred, skewed, rotated, low-contrast, handwritten, or tiny text may survive redaction.
2. **Non-text visual secrets:** QR codes, barcodes, faces, signatures, floor plans, charts, and medical imagery are not detected by text OCR.
3. **Short opaque identifiers:** Short secrets lacking prefixes/context (e.g., 6-char OTP without nearby label) cannot be reliably distinguished from benign strings.
4. **Semantic / contextual confidentiality:** Non-PII confidential business text (e.g., unreleased strategy prose, source code logic) is not universally caught by pattern/heuristic detectors.
5. **Malicious provider lying at capture time:** A provider controlling OS capture can fabricate a false correlation between two frames; software inside `TB3` cannot independently re-photograph the physical monitor.
6. **External vendor data retention:** Once sanitized observations reach `TB6`, retention/deletion depends on vendor contracts and compliance — never guarantee zero retention solely through client controls.
7. **Memory zeroization limits:** Garbage-collected JS runtimes and OS IPC buffers cannot guarantee cryptographic erasure of raw bytes in RAM.
8. **Host/kernel compromise:** Root/SYSTEM/hypervisor compromise defeats all application-level controls.
