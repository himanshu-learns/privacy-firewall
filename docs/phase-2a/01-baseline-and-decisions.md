# 01 — Baseline, Limits, Findings, and Architecture Decisions

| Field | Value |
|---|---|
| Spec ID | `PF2A-01` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Baseline Codebase | Privacy Firewall v0.3 Phase 1.1 (Synthetic CUA Dispatch) |

---

## 1. Existing v0.3 Phase 1.1 Security Baseline `[IMPLEMENTED v0.3]`

The existing v0.3 Phase 1.1 codebase provides a **same-realm, synthetic-data-only** reference implementation of the unified privacy pipeline. Its verified capabilities and strict boundaries are summarized below.

### 1.1 Reusable Gateway & Validation Primitives

Phase 2 **SHALL** reuse the following authoritative primitives unchanged (`PF2A-BASE-01`), wrapping them in new process/IPC/egress trust boundaries rather than duplicating or rewriting privacy logic:

| Primitive | Current Module | Existing Security Guarantee `[IMPLEMENTED v0.3]` |
|---|---|---|
| `processUnifiedObservation()` | `src/engine/gateway/unifiedGateway.ts` | Single authoritative dual-channel orchestration pipeline (validation, visual redaction, accessibility sanitization, residual OCR verification, cross-channel metadata aggregation, zero-leak metadata check, immutable deep snapshot, `WeakMap` capability registration, atomic generation commit). |
| `SessionGenerationRegistry` | `src/engine/gateway/unifiedGateway.ts` | Per-session monotonic generation tracking and explicit session invalidation ensuring superseded or cancelled observations cannot be exported. |
| `canExportUnifiedObservation()` | `src/engine/gateway/unifiedGateway.ts` | Verifies module-private `WeakMap` gateway capability, exact `SessionGenerationRegistry` ownership, deep immutability, verified status, and PNG image capability integrity. |
| `generateOpaqueUuidV4()` | `src/engine/gateway/observationValidator.ts` | Generates RFC 4122 UUIDv4 strictly via Web Crypto CSPRNG (`globalThis.crypto.randomUUID`). Returns `null` on failure or invalid output; never falls back to `Math.random`. |
| `validateOpaqueUuidV4Identifier()` | `src/engine/gateway/observationValidator.ts` | Enforces strict RFC 4122 UUIDv4 syntax (`OPAQUE_UUID_V4_REGEX`) for `sessionId` and `observationId` at the CUA boundary. |
| `createCanonicalPolicySnapshot()` | `src/engine/gateway/observationValidator.ts` | Rejects extra keys, symbols, inherited properties, and accessors on `PrivacyPolicyConfig`; produces a frozen canonical JSON string and deterministic `sha256:<hex>` fingerprint. |
| `verifyCanonicalPolicySnapshot()` | `src/engine/gateway/observationValidator.ts` | Independently recomputes canonical JSON and SHA-256 fingerprint from the policy object itself; rejects tampered snapshots or accessor properties. |
| `verifyGatewayMetadataIsPrivacySafe()` | `src/engine/gateway/consistencyChecker.ts` | Final zero-leak scan across serialized identifiers, timestamps, policy versions, channel notes, combined metadata, and safe error records. Strictly validated RFC 4122 UUIDv4 `sessionId`/`observationId` values are exempted from high-entropy span scanning; all other fields remain scanned. |
| `validateSanitizedPngDataUrl()` / `validateSanitizedPngDataUrlAsync()` | `src/engine/gateway/imageValidator.ts` | Strict pure-TypeScript PNG validator: canonical base64 data URI check, magic signature, chunk bounds, IEEE 802.3 CRC-32 per chunk, `IHDR` exact dimension match, safe chunk allowlist (rejects `tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`, unknown ancillary chunks), `PLTE` restricted to indexed color (`colorType === 3`), `cHRM`/`sRGB`/`gAMA` checks, contiguous `IDAT`, RFC 1950 zlib header check, terminating `IEND` with zero trailing bytes, and bounded async `DecompressionStream('deflate')` verifying scanline filter bytes (`0..4`). |

### 1.2 Verified Existing Image and Pipeline Limits `[IMPLEMENTED v0.3]`

These exact constants exist in the v0.3 Phase 1.1 implementation and **MUST** remain enforced as hard upper bounds (`PF2A-BASE-02`):

| Limit | Exact Constant | Value | Module |
|---|---|---|---|
| Maximum sanitized PNG byte size | `MAX_SANITIZED_PNG_BYTES` | **24 MiB** (`25,165,824` bytes) | `src/engine/gateway/imageValidator.ts` |
| Maximum sanitized PNG data URI length | `MAX_SANITIZED_PNG_DATA_URL_LENGTH` | **32 MiB** (`33,554,432` chars) | `src/engine/gateway/imageValidator.ts` |
| Maximum image dimension (width or height) | `MAX_SANITIZED_IMAGE_DIMENSION` | **16,384 px** | `src/engine/gateway/imageValidator.ts` |
| Maximum image pixel count | `MAX_SANITIZED_IMAGE_PIXELS` | **40,000,000 pixels** | `src/engine/gateway/imageValidator.ts` |
| Maximum decompressed PNG scanline data | `MAX_DECOMPRESSED_PNG_BYTES` | **160 MiB** (`167,772,160` bytes) | `src/engine/gateway/imageValidator.ts` |
| Default gateway processing timeout | `DEFAULT_GATEWAY_TIMEOUT_MS` | **45,000 ms** | `src/engine/gateway/unifiedGateway.ts` |
| Minimum residual OCR confidence | `MIN_RESIDUAL_OCR_CONFIDENCE` | **45** | `src/engine/gateway/unifiedGateway.ts` |
| Snapshot recursion depth cap | `MAX_SNAPSHOT_DEPTH` | **64** | `src/engine/gateway/unifiedGateway.ts` |
| Snapshot node count cap | `MAX_SNAPSHOT_NODES` | **100,000** | `src/engine/gateway/unifiedGateway.ts` |
| Safe identifier max length | `SAFE_IDENTIFIER_MAX_LENGTH` | **128 chars** | `src/engine/gateway/observationValidator.ts` |
| Default replay tracking cap per session | `DEFAULT_MAX_OBSERVATIONS_PER_SESSION` | **512** | `src/engine/cua/syntheticCuaAdapter.ts` |
| Hard replay tracking cap per session | `HARD_MAX_OBSERVATIONS_PER_SESSION` | **4,096** | `src/engine/cua/syntheticCuaAdapter.ts` |

> **Scope note:** No additional guarantees are claimed beyond these verified checks. Residual OCR detects OCR-readable text only; it does not detect QR codes, barcodes, faces, handwritten signatures, or arbitrary non-textual visual secrets.

### 1.3 Existing Phase 1.1 Hardening Properties `[IMPLEMENTED v0.3]`

- Strict own-property allowlists on `CuaCaptureEnvelope` and `CuaChannelCapture` without invoking getters/setters; rejects symbols and non-plain prototypes.
- Canonical lowercase RFC 4122 UUIDv4 enforcement on `sessionId` and `observationId`.
- Duplicate active `startSession()` rejected with `SESSION_ALREADY_ACTIVE`.
- Bounded per-session replay tracking (`#seenObservations`) failing closed with `OBSERVATION_LIMIT_REACHED` (no eviction).
- Single-use module-private `WeakMap` dispatch capabilities (`AUTHORIZED_DISPATCH_CAPABILITIES`) revoked synchronously in `finally`.
- Recursive `isDeeplyFrozenValue()` check prior to `InMemoryModelDispatchSink` commit.
- `result: null` withheld on rejected/blocked outcomes (`CUA-AUD-07`).

---

## 2. Outstanding Phase 1.1 Audit Findings (`PF2A-BASE-03`)

The independent read-only Phase 1.1 security audit reported zero Critical, High, or Medium findings, and identified the following open items relevant to Phase 2 readiness.

| ID | Severity | Finding | Required Handling Before Production-Oriented Provider Integration |
|---|---|---|---|
| `P11-AUD-01` | **Low** | `src/engine/cua/testing.ts` is imported by `src/components/SyntheticCuaWorkspace.tsx`, causing `createSyntheticCuaAdapterForTesting`, `__createAdapterWithInternalTestOverrides`, and `makeFailingVisualAdapter` to be bundled into `dist/`. Barrel omission does **not** exclude code from Vite production builds. | **MANDATORY pre-2B remediation (Gate G1).** Gate synthetic UI failure harnesses behind an explicit build-time flag (e.g., dev/demo-only mode) and configure Vite/Rollup aliasing or separate test entrypoints so `testing.ts` and `__createAdapterWithInternalTestOverrides` are provably absent from production build artifacts. Verify via post-build bundle scan. |
| `P11-AUD-02` | **Info** | `commitAuthorizedObservationToSink()` (`src/engine/cua/modelDispatch.ts`) and `__createAdapterWithInternalTestOverrides()` (`src/engine/cua/syntheticCuaAdapter.ts`) remain exported at module level and are directly importable via deep paths bypassing `index.ts` barrels. | Keep `commitAuthorizedObservationToSink()` scoped to the synthetic in-memory reference harness (never exposed over IPC). Remove `__createAdapterWithInternalTestOverrides()` from any production Broker build artifact together with `P11-AUD-01`. In Phase 2, cross-process isolation supersedes module-path hiding as the real security boundary. |
| `P11-AUD-05` | **Info** | `normalizeMaxObservations()` in `src/engine/cua/syntheticCuaAdapter.ts` silently falls back to `512` when passed invalid values (`0`, negative, non-integer, `NaN`, or `> 4096`) instead of failing closed. | **MANDATORY pre-2B remediation (Gate G1).** Reject invalid `maxObservationsPerSession` configuration explicitly (throw/fail initialization with a structured error) so misconfigured deployments cannot silently revert to an unintended replay bound. |

Other informational Phase 1.1 notes recorded for completeness (outside Phase 2A architecture scope):
- `P11-AUD-03`: Same-realm JavaScript prototype/Proxy/extensible-`Blob` mutation limits — structurally addressed in Phase 2 by OS/service process isolation (`03-trust-boundaries.md`).
- `P11-AUD-04`: `SyntheticCuaWorkspace.tsx` renders `STALE_GENERATION` under the `"Manual Review Required (Withheld)"` heading — UI copy polish item for a future UI pass.
- `P11-AUD-06`: `.git` metadata absent in current workspace; provenance/commit attestation must be established in a version-controlled repository prior to Phase 2B.
- `P11-AUD-07`: Prior R4.2.2.1 `ComparisonViewport.tsx` header subtitle wording note.

---

## 3. Formal Architecture Decisions (`ADR-2A-*`)

- **`ADR-2A-01` — Reuse `processUnifiedObservation()` unchanged:** Phase 2 introduces new ingress, isolation, IPC, ticket, and egress layers *around* the existing authoritative gateway. No provider-specific sanitizer or parallel redaction path is permitted.
- **`ADR-2A-02` — Mandatory dual-channel policy:** Both `screenshot` and `accessibility` channels **MUST** be present and verified for every observation. Automatic single-channel fallback is prohibited. A hypothetical degraded single-channel mode requires a separate threat model, explicit opt-in flag, visible UI indicator, and distinct policy version — it is **excluded** from Phase 2's initial baseline.
- **`ADR-2A-03` — Canonical cross-process sanitized payload:** Cross-process artifacts contain raw canonical PNG bytes, SHA-256 digest, width/height, validated JSON accessibility tree, and non-sensitive verification metadata. `Blob` objects, `data:` URI duplicates, and in-process `WeakMap` references **MUST NOT** cross an IPC boundary (`07-ipc-and-dispatch-ticket.md`).
- **`ADR-2A-04` — Broker-owned dispatch tickets:** Only the Privacy Enforcement Broker mints, stores/signs, validates, atomically consumes (single-use), and revokes dispatch tickets bound to `{ sessionId, observationId, captureId, generationId, policyFingerprint, payloadSha256, destinationId, expiresAt }`. A SHA-256 digest alone is integrity verification, **not** authentication or authorization (`07-ipc-and-dispatch-ticket.md`).
- **`ADR-2A-05` — Separated clock domains:** Provider wall-clock RFC 3339 timestamps are untrusted correlation metadata only. TTL, timeout, and duration checks **MUST** use a broker-side monotonic clock within a single host domain; monotonic readings from different hosts MUST never be compared (`06-capture-identity-and-time.md`).
- **`ADR-2A-06` — Fail-closed bounded replay with controlled session rotation:** At `maxObservationsPerSession`, reject new observations with `OBSERVATION_LIMIT_REACHED`. Never silently evict older `observationId` values. Rotate cleanly by invalidating the old session and revoking all outstanding tickets/generations before starting a new session (`06-capture-identity-and-time.md`).
- **`ADR-2A-07` — Process isolation over same-realm JS checks:** TypeScript interfaces, module barrels, and same-realm `WeakMap`s are defense-in-depth inside a single trusted process, **not** a cross-process security boundary (`03-trust-boundaries.md`).
- **`ADR-2A-08` — Untrusted model responses:** Model outputs are subject to strict byte, JSON depth, array length, string length, parse-time, and execution-time bounds, and schema validation (`08-model-egress-and-response.md`).
- **`ADR-2A-09` — Separate action authorization (`Phase 2D`):** Sanitized observation verification grants zero permission to click, type, navigate, or modify files (`10-action-authorization.md`).
- **`ADR-2A-10` — Pre-2B hygiene gate:** `P11-AUD-01` and `P11-AUD-05` must be resolved and independently verified before Gate G1 passes.

---

## 4. Compatibility Constraints (`PF2A-BASE-04`)

1. **Preserve existing v0.3 error & status semantics:** Existing `VerificationStatus` (`VERIFIED`, `REVIEW_REQUIRED`, `FAILED`), `GatewayFailureReasonCode`, and `CuaFailureReasonCode` values **MUST** remain stable. New Phase 2 transport states map explicitly onto existing codes (`02-system-architecture.md` Section 5).
2. **Preserve `PrivacyPolicyConfig` schema:** Existing 6 boolean fields (`protectEmails`, `protectPhones`, `protectFinancial`, `protectApiKeys`, `protectIpAddresses`, `redactUncertain`) produce deterministic `sha256:<hex>` fingerprints. Future policy expansions require a new versioned policy schema and explicit `policyVersion` bump.
3. **Preserve `NormalizedAccessibilityNode` schema:** Schema version `'1.0'` remains the canonical internal representation. Provider-specific accessibility formats (e.g., UIA, AX, AT-SPI, CDP AX) must be normalized strictly at the Provider Connector / Capture Ingress boundary before reaching `processUnifiedObservation()`.
4. **Pure-data serialization compatibility:** Notice that v0.3 `SanitizedImageOutput` carries *both* `dataUrl` and `blob` in memory. Phase 2 IPC introduces a separate cross-process wire representation (`CanonicalSanitizedArtifact`) without altering the in-memory `SanitizedImageOutput` contract used by existing UI components.
5. **No external runtime leakage in v0.3 demo:** The existing browser prototype (`src/engine/*`) remains 100% synthetic/local with zero network egress during Phase 2A.

---

## 5. Deferred Decisions (Explicitly Out of Scope for Phase 2A Initial Baseline)

- **Single-channel degraded mode** (screenshot-only or accessibility-only CUA capture).
- **Non-text visual secret detection** (QR codes, barcodes, faces, signatures, biometric media).
- **Action execution implementation** (`Phase 2D` — architecture only in `10-action-authorization.md`).
- **Multi-tenant / fleet control plane** and centralized enterprise policy distribution.
- **Hardware-backed attestation / TEEs** (e.g., SGX/SEV/TPM remote attestation) against host OS compromise.
- **Automatic PII-leak post-hoc rollback** once bytes have left the Model Egress boundary (physically impossible).

---

## 6. Open Unresolved Design Decisions (`OPEN-2A-*`)

These items **MUST** be explicitly resolved prior to exiting Gate G0 (or the named later gate).

| ID | Question | Options Under Consideration | Required Before |
|---|---|---|---|
| `OPEN-2A-01` | Target deployment topology for Phase 2B? | (a) Local OS processes over Unix domain sockets (macOS/Linux); (b) Windows named pipes; (c) Containerized/remote services over mTLS. | Gate G0 |
| `OPEN-2A-02` | Which specific CUA provider(s) will be evaluated for Phase 2B? | Unselected — requires evidence-based evaluation against `05-cua-provider-contract.md`. | Gate G2 |
| `OPEN-2A-03` | Exact provider-specific maximum cross-channel timestamp skew window? | Must be derived from measured provider capture latency (`06-capture-identity-and-time.md`). No arbitrary default assumed. | Gate G2 / Stage 4 |
| `OPEN-2A-04` | Exact dispatch ticket TTL and clock-sync tolerance (if multi-host)? | Single-host: monotonic TTL (e.g., candidate 5–15 s). Multi-host: requires explicit distributed clock & revocation model. | Gate G0 |
| `OPEN-2A-05` | Dispatch ticket implementation: opaque broker state vs. HMAC vs. asymmetric signature? | Trade-offs documented in `07-ipc-and-dispatch-ticket.md` Section 4. Opaque broker-side state recommended for single-host v1. | Gate G0 |
| `OPEN-2A-06` | Exact model egress destination allowlist, vendor retention/training terms, and auth mechanism? | Vendor unselected; requires vendor assessment. | Gate G4 |
| `OPEN-2A-07` | Concrete numeric limits for model response parsing bounds (beyond placeholder architectural ceilings)? | Finalize per selected model protocol in `08-model-egress-and-response.md` Section 7. | Gate G4 |
| `OPEN-2A-08` | Audit log retention duration and encrypted storage backend? | Must align with legal/organizational requirements (`09-logging-and-data-retention.md`). | Gate G0 |
| `OPEN-2A-09` | Should `src/engine/gateway/imageValidator.ts` accept raw `Uint8Array` PNG directly (avoiding base64 round-trip inside the Broker) while preserving `validateSanitizedPngDataUrlAsync()` compatibility? | Candidate Phase 2B optimization — requires separate ADR if touching `imageValidator.ts`. | Stage 1 |
| `OPEN-2A-10` | Provenance and repository integrity process (`.git` absent in current workspace)? | Establish version control, signed commits/releases, and reproducible build checksums before Phase 2B. | Gate G1 |
