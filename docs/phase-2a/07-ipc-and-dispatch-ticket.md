# 07 — IPC Protocol, Canonical Artifact, and Dispatch Ticket Specification

| Field | Value |
|---|---|
| Spec ID | `PF2A-07` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Implementation Status | `[PROPOSED Phase 2]` (replaces same-realm `WeakMap` across process boundaries) |

---

## 1. Fundamental Cross-Process Rule (`PF2A-IPC-01`, `ADR-2A-03`)

In-process JavaScript constructs — `Blob` instances, `WeakMap` capabilities (`AUTHORIZED_DISPATCH_CAPABILITIES`, `verifiedUnifiedResults`), `Object.freeze()` identities, and `#private` fields — **cannot cross an IPC or network boundary** and MUST NOT be serialized as authorization proofs.

Every cross-process boundary requires:
1. Authenticated IPC peer identity (`03-trust-boundaries.md` `PF2A-TB-05`).
2. Framed message encoding with hard length prefix checked *before* allocation/parsing.
3. Strict allowlisted schemas with zero unknown keys and zero executable types.
4. Broker-owned cryptographic/stateful **Dispatch Tickets** for model-egress authorization.

---

## 2. Canonical Cross-Process Sanitized Artifact (`PF2A-IPC-02`)

When `processUnifiedObservation()` commits a `VERIFIED` result, the Broker builds **one** canonical wire representation for `TB3 → TB5` transfer:

```ts
// Conceptual wire contract (not yet implemented in src/)
interface CanonicalSanitizedArtifact {
  readonly schemaVersion: 'v0.4-canonical-sanitized-artifact';
  readonly sessionId: string;           // Canonical lowercase RFC 4122 UUIDv4
  readonly observationId: string;       // Canonical lowercase RFC 4122 UUIDv4
  readonly captureId: string;           // Canonical lowercase RFC 4122 UUIDv4
  readonly generationId: number;        // Positive monotonic integer from SessionGenerationRegistry
  readonly capturedAt: string;          // Wall-clock RFC 3339 correlation metadata
  readonly policyVersion: string;
  readonly policyFingerprint: string;   // "sha256:<64 hex chars>"
  readonly verificationStatus: 'VERIFIED';

  // Single canonical visual representation (NO Blob, NO duplicate base64 dataUrl)
  readonly sanitizedPng: {
    readonly mimeType: 'image/png';
    readonly width: number;             // 1..16_384
    readonly height: number;            // 1..16_384
    readonly byteLength: number;        // 1..25,165,824 (24 MiB)
    readonly sha256: string;            // Lowercase 64-hex SHA-256 of canonical pngBytes
    readonly bytes: Uint8Array;         // Raw PNG bytes (or binary IPC frame attachment)
  };

  // Strictly validated JSON-serializable tree (depth <= 64, nodes <= 100,000)
  readonly sanitizedAccessibilityTree: NormalizedAccessibilityNode;

  // Non-sensitive verification metadata only (passed verifyGatewayMetadataIsPrivacySafe)
  readonly combinedDetectionMetadata: CombinedDetectionMetadata;
  readonly visualVerification: ChannelVerificationSummary;
  readonly accessibilityVerification: ChannelVerificationSummary;
  readonly residualOcrVerification: ResidualOcrVerificationSummary;

  // Whole-artifact canonical digest computed over deterministic serialization
  // (includes metadata + tree JSON + sanitizedPng.sha256)
  readonly payloadSha256: string;       // Lowercase 64-hex SHA-256
}
```

### Integrity vs. Authorization Distinction (`PF2A-IPC-03`)
- **IMPORTANT:** A SHA-256 digest (`sanitizedPng.sha256` or `payloadSha256`) provides **content integrity binding only**. It is **NOT** authentication and **NOT** authorization — any attacker who possesses raw bytes can compute their SHA-256 hash.
- Authorization derives **solely** from presenting a valid, unconsumed, unexpired, Broker-issued **Dispatch Ticket** bound to that exact `payloadSha256` and redeeming it atomically with the Broker.

---

## 3. Dispatch Ticket Specification (`PF2A-IPC-04`, `ADR-2A-04`)

### 3.1 Required Bound Fields
Every Dispatch Ticket **MUST** be immutably bound to all 8 security-relevant attributes:

| Field | Purpose |
|---|---|
| `sessionId` | Ties ticket to active session; invalidated instantly on session rotation/logout/pause. |
| `observationId` | Ties ticket to exact verified observation. |
| `captureId` | Ties ticket to exact atomic dual-channel capture pair. |
| `generationId` | Ties ticket to exact committed `SessionGenerationRegistry` generation. |
| `policyFingerprint` | Prevents dispatch if active privacy policy changed after verification. |
| `payloadSha256` | Prevents substituting, modifying, or appending bytes to the sanitized artifact. |
| `destinationId` | Canonical allowlist ID of exactly **one** approved model egress destination (prevents redirection to another endpoint/vendor). |
| `expiresAt` | Short-lived expiration instant (enforced via Broker monotonic clock; wall-clock RFC 3339 recorded for audit only). |

Additional internal ticket fields:
- `ticketId`: Cryptographically unguessable identifier (≥ 256 bits entropy via CSPRNG, e.g., 32 random bytes base64url-encoded).
- `state`: `'ISSUED' | 'CONSUMED' | 'REVOKED' | 'EXPIRED'`.
- `issuedAtMonotonic`: Broker-local monotonic timestamp (never exported outside Broker).
- `expiresAtMonotonic`: `issuedAtMonotonic + ttlMs` (never compared against another host's monotonic clock).
- `issuedAtUtc` / `expiresAtUtc`: RFC 3339 audit strings.

### 3.2 Mandatory Ticket Properties
1. **Cryptographically unguessable:** Minted exclusively by Broker CSPRNG (≥ 256 bits entropy).
2. **Short-lived:** Candidate TTL pending `OPEN-2A-04` (e.g., 5–15 seconds for interactive local dispatch; bounded strictly).
3. **Single-use & atomically consumed:** State transition `ISSUED → CONSUMED` executes as one indivisible atomic operation inside the Broker (zero TOCTOU window). Second redemption attempt returns `TICKET_ALREADY_CONSUMED`.
4. **Destination-bound:** Egress must pass its target `destinationId` during redemption; mismatch fails with `DESTINATION_NOT_ALLOWED`.
5. **Payload- & policy-bound:** Egress recomputes `payloadSha256` over the received `CanonicalSanitizedArtifact` (including recomputing `sanitizedPng.sha256` over the actual bytes to be transmitted) and submits both `payloadSha256` and `policyFingerprint` during redemption. Any mismatch fails closed.
6. **Revoked on session invalidation:** `invalidateSession(S1)`, `dispose()`, policy change, or Emergency Pause immediately transitions all `ISSUED` tickets for `S1` to `REVOKED`.
7. **Least exposure:** Ticket is transmitted exclusively from Broker (`TB3`) to Model Egress (`TB5`) — never sent to Provider (`TB1`/`TB2`), UI (`TB8`), External Model (`TB6`), or audit logs.

---

## 4. Ticket Construction Trade-Offs (`OPEN-2A-05`)

Selection is required before **Gate G0**. Because single-use atomic consumption and instant revocation **already require** server-side state at the Broker, the comparison focuses on defense-in-depth and key management:

| Construction | Confidentiality / Key Ownership | Instant Revocation & Single-Use | Multi-Host Scalability | Complexity & Risks |
|---|---|---|---|---|
| **Option A: Opaque Broker-Side State *(Recommended for v1)*** | Random 256-bit `ticketId` maps to an in-Broker record. Zero signing key to leak or rotate. | **Native** — single atomic lookup-and-flip `ISSUED → CONSUMED` in Broker memory/DB. | Requires RPC to Broker at admission (already needed for instant revocation). | Lowest risk; minimal surface; no JWT/alg-confusion pitfalls. Must enforce bounded ticket table size. |
| **Option B: Opaque Token + HMAC-SHA256 Tag** | Broker holds symmetric HMAC key (never shared with Egress). Token embeds `ticketId` + HMAC over all 8 bound fields. | Still requires Broker-side state table for single-use & revocation. | Same Broker RPC requirement. | Adds defense-in-depth against DB/table tampering, but introduces symmetric key storage & rotation overhead. |
| **Option C: Asymmetric Signed Ticket (Ed25519)** | Broker holds private signing key; Egress verifies public key offline before calling Broker. | Still requires Broker-side state table for single-use & revocation. | Allows offline pre-check at Egress (reject obviously bogus/expired tickets before hitting Broker), reducing DoS load. | Highest complexity (PKI/key rotation, algorithm allowlist enforcement). Never treat offline signature validity alone as admission — **Broker redemption remains mandatory**. |

**Provisional Recommendation (`OPEN-2A-05`):** Start with **Option A (Opaque Broker-Side State)** for single-host Phase 2B simplicity and zero key-management surface. Consider adding Option C only if remote Egress nodes need offline pre-filtering prior to Broker redemption.

---

## 5. Atomic Redemption Protocol & Key / Replay Hygiene

```mermaid
sequenceDiagram
    participant Broker as Privacy Broker (TB3)
    participant Egress as Model Egress (TB5)

    Broker->>Egress: Send CanonicalSanitizedArtifact + opaque ticketId (IPC #2)
    Note over Egress: Re-validate schema, size limits, PNG magic/bounds<br/>Recompute sha256(pngBytes) and payloadSha256<br/>Confirm destinationId is in local allowlist
    Egress->>Broker: RedeemTicket(ticketId, destinationId, payloadSha256, policyFingerprint) (IPC #3)
    Note over Broker: ATOMIC CRITICAL SECTION:<br/>1. Lookup ticketId<br/>2. Require state === 'ISSUED'<br/>3. Require brokerMonotonicNow <= expiresAtMonotonic<br/>4. Require session active & not terminated<br/>5. Require generationId === current generation<br/>6. Require policyFingerprint === active snapshot<br/>7. Require payloadSha256 exact constant-time match<br/>8. Require destinationId exact match<br/>9. Set state = 'CONSUMED'
    alt Any check fails
        Broker-->>Egress: DENY (safe reason code)
        Note over Egress: Abort; zero bytes sent to External Model
    else All 9 checks pass
        Broker-->>Egress: ADMIT (single-use consumed)
        Note over Egress: Proceed to TLS write (08-model-egress-and-response.md)
    end
```

### Additional Replay & Expiry Controls
1. **Bounded ticket table:** Mirror replay-tracking discipline — cap active/recent ticket records (e.g., matching `maxObservationsPerSession`); fail closed when saturated rather than silently dropping revocation entries.
2. **Constant-time comparison:** Compare `ticketId` (if HMAC/token-based) and `payloadSha256` using `crypto.timingSafeEqual` (or equivalent constant-time byte comparison).
3. **Broker crash / restart behavior:** If using in-memory ticket state, a Broker restart automatically invalidates **all** unconsumed tickets and forces fresh session establishment — **fail-closed by construction**. If persisted in a store, persist `state` transitions transactionally (`UPDATE ... WHERE state = 'ISSUED'`).
4. **Monotonic expiration enforcement:** Expiration checks always execute inside the Broker comparing `brokerMonotonicNow <= ticket.expiresAtMonotonic`. A ticket sent across a network delay fails redemption automatically if `ttlMs` elapsed on the Broker's clock — even if the remote Egress host clock is behind.

---

## 6. IPC Message Framing & Anti-DoS Requirements (`PF2A-IPC-05`)

1. **Length-prefixed binary framing:** e.g., 4-byte unsigned big-endian length header + message type ID + payload bytes (separate binary PNG attachment segment avoids base64 33% bloat and large JSON strings).
2. **Pre-allocation size limits:** Reject any frame exceeding `26 MiB` total (24 MiB PNG + 2 MiB JSON metadata/tree headroom) **before** allocating decode buffers.
3. **Strict per-channel RPC allowlist:**
   - Provider Connector (`TB2`) may call **only** `StartSession` (if permitted), `SubmitObservation`, `CancelObservation`, `InvalidateSession`.
   - Model Egress (`TB5`) may call **only** `RedeemTicket`, `ReportTransportOutcome`.
   - UI Client (`TB8`) may call **only** `GetSafeStatus`, `SetPause`, `SubmitManualApproval` (`Phase 2D`), `RotateSession`.
4. **No generic reflection/eval APIs:** Reject any RPC claiming to "register a verified object" or "override policy fingerprint."
