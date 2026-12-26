# 06 — Capture Identity, Time Domains, and Replay Rotation

| Field | Value |
|---|---|
| Spec ID | `PF2A-06` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Implementation Status | `[PROPOSED Phase 2]` extending `[IMPLEMENTED v0.3]` UUIDv4 + `SessionGenerationRegistry` + replay cap |

---

## 1. Identity Hierarchy (`PF2A-TIME-01`)

Every observation is bound to a strict set of orthogonal identifiers. Each identifier has one clear purpose and trust classification:

| Identifier | Format | Minted By | Trust Role | Authorizes Dispatch? |
|---|---|---|---|---|
| `sessionId` | Canonical lowercase RFC 4122 UUIDv4 | Broker (`generateOpaqueUuidV4()`) | Scopes one continuous CUA session, replay table, active generation state, and revocation domain. | Scopes revocation (not alone) |
| `observationId` | Canonical lowercase RFC 4122 UUIDv4 | Broker or validated at ingress (unique within `sessionId`) | Uniquely identifies one submitted observation for replay prevention and correlation. | Bound in ticket (not alone) |
| `captureId` | Canonical lowercase RFC 4122 UUIDv4 | Connector / Broker ingress `[PROPOSED Phase 2]` | Atomically pairs **one screenshot capture** and **one accessibility tree capture** belonging to the same observation. | Bound in ticket (not alone) |
| `providerFrameId` | Safe identifier string (max 128 chars) `[PROPOSED Phase 2]` | CUA Provider | **Untrusted correlation metadata** (e.g., native OS frame/snapshot sequence number if the provider supports one). Never exempt from PII/credential heuristics. | **NO** |
| `generationId` | Strictly monotonic positive integer | Broker `SessionGenerationRegistry` `[IMPLEMENTED v0.3]` | Detects superseded/stale async runs within a `sessionId`; only the current committed generation is exportable. | Bound in ticket |
| `policyVersion` | Safe identifier string (max 128 chars) | Policy store / caller | Human-readable version label of the policy schema/ruleset. | Informational + match check |
| `policyFingerprint` | `sha256:<64 hex chars>` | Broker (`createCanonicalPolicySnapshot()`) `[IMPLEMENTED v0.3]` | Deterministic digest of canonicalized `PrivacyPolicyConfig` booleans. Recomputed independently — never trusted from caller. | Bound in ticket |

### Key Binding Rules
- `sessionId`, `observationId`, and `captureId` MUST be distinct, randomly generated CSPRNG UUIDv4 values (never reused across purposes or derived from sensitive text).
- Uppercase hex variants are normalized to canonical lowercase at Capture Ingress before equality, map lookup, or replay checks (`[IMPLEMENTED v0.3]` for `sessionId`/`observationId`, `[PROPOSED Phase 2]` for `captureId`).

---

## 2. Separation of Clock Domains (`PF2A-TIME-02`, `ADR-2A-05`)

Two strictly separated time representations are mandatory:

| Time Domain | Example Source | Format | Permitted Uses | Prohibited Uses |
|---|---|---|---|---|
| **Wall-Clock Timestamps** | System UTC clock (`new Date().toISOString()`) | Strict RFC 3339 / ISO-8601 (`validateSafeCapturedAt()`, offsets `-12:00`..`+14:00`) | Audit logging, incident correlation, user-visible timestamps, provider-reported capture metadata. | **MUST NOT** be used as sole TTL/expiration proof, authorization check, or timeout enforcement (vulnerable to NTP jumps, manual clock skew, and spoofed provider timestamps). |
| **Broker Monotonic Timestamps** | `performance.now()` / `process.hrtime.bigint()` / OS `CLOCK_MONOTONIC` inside `TB3` | Opaque numeric/bigint host-local elapsed units | Dispatch ticket TTL, processing timeout (`DEFAULT_GATEWAY_TIMEOUT_MS`), elapsed duration metrics, skew elapsed measurements *within the same host*. | **MUST NOT** be serialized across hosts and compared against a different machine's monotonic clock domain. |

### Multi-Host Clock Rule (`OPEN-2A-04`)
If the topology selected under `OPEN-2A-01` places Broker (`TB3`) and Model Egress (`TB5`) on **different hosts**:
- Each host maintains its **own** monotonic clock domain only.
- **Broker alone** validates ticket TTL against the Broker's monotonic clock at the moment of atomic ticket redemption (`07-ipc-and-dispatch-ticket.md`).
- Egress MUST NOT compute `brokerMonotonicExpiresAt - egressMonotonicNow()`.
- Wall-clock `expiresAt` (UTC RFC 3339) may be included in the ticket record purely as a coarse secondary audit bound and display value.

---

## 3. Provider Frame Correlation & Timestamp Skew (`PF2A-TIME-03`)

In the v0.3 Phase 1.1 synthetic prototype, both channels carry **exact identical `capturedAt` strings**. Real OS/browser CUA providers typically capture screenshot pixels and the accessibility tree sequentially (not in a single atomic hardware syscall).

Phase 2 therefore separates exact synthetic equality from configurable, provider-specific correlation rules:

1. **Primary correlation (preferred when provider supports it):** Common `providerFrameId` emitted by the provider's native capture transaction, plus identical Connector-assigned `captureId`.
2. **Temporal correlation (mandatory secondary check):**
   - Connector records `ingressMonotonicMs` (on the same host when Connector and Broker share a host) or records both `screenshot.capturedAt` and `accessibility.capturedAt` in UTC RFC 3339.
   - Absolute delta `|screenshotTime - accessibilityTime|` **MUST** be `<= maxCaptureSkewMs`.
   - `maxCaptureSkewMs` is a **provider-specific configuration parameter** (`OPEN-2A-03`), **NOT** a hardcoded universal guess — it must be calibrated from empirical measurements of the selected provider under realistic CPU load and recorded in the provider selection record (**Gate G2**).
   - If the absolute delta exceeds `maxCaptureSkewMs`, or if either timestamp is invalid/future-dated beyond the provider clock tolerance, reject with `CAPTURE_SKEW_EXCEEDED` (mapped to `CROSS_SESSION_MISMATCH` / `BLOCKED`).
3. **Window/focus stability check (recommended where supported):** If the selected provider exposes a non-sensitive opaque window-handle hash or change counter, verify it did not change between screenshot capture and A11y capture. (Never log raw window titles.)
4. **Ambiguous correlation = fail closed:** If a capture cannot be unambiguously paired, withhold both channels — never pair the latest screenshot with an older cached accessibility tree.

---

## 4. Bounded Replay Tracking & Safe Session Rotation (`PF2A-TIME-04`, `ADR-2A-06`)

### 4.1 Fail-Closed Replay Bound `[IMPLEMENTED v0.3]`
- Each active session maintains a bounded replay set of seen canonical lowercase `observationId` values (`#seenObservations`).
- Defaults from v0.3 Phase 1.1:
  - `DEFAULT_MAX_OBSERVATIONS_PER_SESSION = 512`
  - `HARD_MAX_OBSERVATIONS_PER_SESSION = 4,096`
- **Pre-2B Fix (`P11-AUD-05`):** Invalid configuration values (`0`, negative, non-integer, `NaN`, or `> 4,096`) MUST fail closed at initialization rather than silently defaulting to `512`.
- **No silent eviction:** LRU, FIFO, or ring-buffer eviction of older `observationId`s inside an active session is **strictly prohibited** because it re-opens replay attacks for evicted observations.
- **At capacity:** The Broker immediately rejects additional observations on that session with `OBSERVATION_LIMIT_REACHED` (`dispatchAuthorization: 'BLOCKED'`, `result: null`).

### 4.2 Controlled Session Rotation Procedure `[PROPOSED Phase 2]`
Long-running real CUA sessions naturally exceed 512–4,096 observations. Rotation must preserve strict non-revival guarantees:

```mermaid
sequenceDiagram
    participant Broker as Privacy Broker
    participant Reg as SessionGenerationRegistry
    participant Tkt as Dispatch Ticket Store
    participant Conn as Provider Connector

    Note over Broker: Session S1 hits maxObservationsPerSession (e.g., 512)
    Broker->>Broker: Reject observation N+1 with OBSERVATION_LIMIT_REACHED (fail closed)
    Broker->>Conn: Signal SESSION_ROTATION_REQUIRED (safe metadata only)
    Broker->>Broker: Abort all in-flight AbortControllers for S1
    Broker->>Reg: invalidateSession(S1)
    Broker->>Tkt: Revoke ALL unconsumed tickets bound to S1
    Broker->>Broker: Mark S1 as TERMINATED (prevent reuse / revival)
    Broker->>Broker: Clear S1's #seenObservations ONLY after S1 is permanently TERMINATED
    Broker->>Broker: Generate new CSPRNG UUIDv4 S2 (generateOpaqueUuidV4())
    Broker->>Reg: Register fresh active session S2 (generationId resets under S2)
    Broker-->>Conn: Session S2 active (zero carry-over of S1 observations or tickets)
```

### 4.3 Non-Revival Guarantees
1. Once `S1` is invalidated/rotated, **no** observation, `generationId`, or dispatch ticket from `S1` may ever be accepted again — even if `S2` later observes identical screen content.
2. **A terminated `sessionId` cannot be restarted:** Re-calling `startSession(S1)` MUST fail closed with `SESSION_TERMINATED` (Broker maintains a bounded terminated-session tombstone check or relies strictly on Broker-minted fresh CSPRNG UUIDv4s and forbids caller-chosen session IDs in Phase 2).
3. In-flight observations from `S1` finishing asynchronously after rotation fail the `SessionGenerationRegistry` and active-session checks and cannot mint dispatch tickets.
4. Starting a new session while an older session is marked active under the same single-session slot MUST explicitly invalidate the previous session and revoke its outstanding authorizations before activating the new session (or reject with `SESSION_ALREADY_ACTIVE` if explicit invalidation was not requested).
