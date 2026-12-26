# 08 — Model Egress and Untrusted Response Validation

| Field | Value |
|---|---|
| Spec ID | `PF2A-08` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Implementation Status | `[PROPOSED Phase 2C]` (Phase 1.1 has synchronous `InMemoryModelDispatchSink` only) |
| Selected Model Vendor | **NONE** (`OPEN-2A-06` — vendor assessment required before Gate G4) |

---

## 1. Outbound Egress Role (`PF2A-EGR-01`)

Unlike the v0.3 Phase 1.1 synchronous in-memory sink (`InMemoryModelDispatchSink`), real network transmission to an external AI model is **asynchronous and irreversible once bytes leave the socket**.

The **Model Egress Service (`TB5`)** is the **sole** process permitted to:
- Hold external AI model API credentials or client TLS keys.
- Open outbound TCP/TLS connections to approved external model endpoints.
- Construct outbound HTTP/API requests containing sanitized observations.

---

## 2. Approved Destinations & Network Controls (`PF2A-EGR-02`)

1. **Static configuration allowlist:** Each approved model destination is defined in signed/read-only Egress configuration with:
   - `destinationId` (canonical safe ID, bound into Dispatch Ticket).
   - Exact scheme (`https://` only), exact hostname (no wildcards), exact port (`443`), and exact API path prefix.
   - Allowed HTTP methods (`POST` only).
2. **No dynamic URLs or redirects:**
   - Never accept target URLs, headers, or credentials from the Provider (`TB1`/`TB2`), UI (`TB8`), or model response (`TB6`).
   - Disable automatic HTTP redirects (`redirect: 'error'` / manual reject) so a 30x cannot pivot traffic off-allowlist.
3. **DNS & IP safety:** Guard against SSRF / loopback / link-local / private RFC 1918 resolution for external destinations (unless explicitly configured for an isolated local-model endpoint in a separate profile).
4. **Defense-in-depth OS firewall:** Host/container egress rules restrict `TB5` strictly to allowlisted destination IPs/ports and `TB3` IPC.

---

## 3. TLS & Provider Authentication (`PF2A-EGR-03`)

- **TLS 1.3 minimum** (TLS 1.2 permitted only if strictly required by a vetted vendor API, with modern AEAD ciphers only; zero plaintext HTTP, zero weak ciphers, zero `rejectUnauthorized: false`).
- Standard OS/vetted CA trust store validation with hostname verification; optional certificate pinning where vendor rotation procedures support it.
- **Provider credentials:** Stored exclusively inside `TB5` via OS secret store / KMS / protected secret mount — never in environment dumps, UI bundles, Broker memory, logs, or source code.

---

## 4. Request Size Limits & Outbound Payload Construction (`PF2A-EGR-04`)

Before calling `RedeemTicket`, Egress constructs a fresh, immutable outbound payload from `CanonicalSanitizedArtifact` **only**:
- **Zero raw fields permitted:** Outbound builder uses a strict field allowlist — raw screenshots, `previewDataUrl`, original accessibility trees, OCR text dumps, `ticketId`, `providerFrameId`, and internal IPC paths are **never** serialized into the external request.
- **Size limits:**
  - PNG image bytes: `<= 24 MiB` (`MAX_SANITIZED_PNG_BYTES`).
  - Serialized accessibility tree JSON: hard Egress cap (must match/tighten vendor limit; recommended `<= 1 MiB`–`2 MiB` candidate cap pending `OPEN-2A-06`).
  - Total outbound HTTP request body: hard cap enforced prior to socket write (e.g., `<= 34 MiB` base64-encoded envelope when a vendor requires JSON+base64, or `<= 26 MiB` multipart binary).
- **Prompt/data separation:** Wrap sanitized observation metadata and accessibility text explicitly as **untrusted data** (never concatenated into privileged system instructions) to mitigate indirect prompt injection (`TM-06`).

---

## 5. Transport Admission, Cancellation & Transmission Uncertainty (`PF2A-EGR-05`)

Every outbound dispatch follows this exact sequence:

1. Validate `CanonicalSanitizedArtifact` schema, byte caps, PNG magic/dimensions, and recompute `sanitizedPng.sha256` and `payloadSha256`.
2. Confirm `destinationId` exists in local approved allowlist.
3. Verify local `AbortSignal` is not already aborted and Egress is not paused.
4. Generate unique `dispatchRequestId` (CSPRNG UUIDv4 via `generateOpaqueUuidV4()`).
5. **Atomic admission gate:** Call Broker `RedeemTicket(ticketId, destinationId, payloadSha256, policyFingerprint)`.
   - If `DENY` → stop immediately, record `DISPATCH_REJECTED`, send **zero bytes**.
   - If `ADMIT` → ticket is permanently `CONSUMED` in Broker.
6. Check `AbortSignal` / pause one final time immediately before initiating TLS write.
7. Initiate TLS request write with bounded connect/write/response timeouts.
8. Record privacy-safe transport outcome (`SENT`, `FAILED_PRE_SEND`, `FAILED_UNCERTAIN`, `FAILED_RESPONSE_INVALID`).

### Cancellation & Uncertainty Semantics

| State | Cancellation Behavior | What the System May Report |
|---|---|---|
| Before `RedeemTicket` | Block dispatch; ticket revoked or expires. | **Not sent** (0 bytes transmitted). |
| Ticket `ADMIT`ted, before TLS write starts | Abort local request; ticket remains `CONSUMED` (never reused). | **Not sent — ticket consumed without egress.** |
| TLS request write initiated | Abort socket / HTTP/2 stream where supported. | **Transmission uncertain** — external provider *may* have received part or all of the payload. |
| Request write completed / ACK received | Cannot recall or guarantee deletion at external provider. | **Sent** — subject to external vendor retention policy. |
| Response received | Discard response if cancelled; validate strictly if active. | **Response received / discarded** per lifecycle state. |

**Hard Truthfulness Rule (`PF2A-EGR-06`):** Privacy Firewall **MUST NEVER** claim that an external AI model did not receive data once socket transmission may have started.

---

## 6. Retry Restrictions & Idempotency (`PF2A-EGR-07`)

- **Default: zero automatic retries** after `TRANSPORT_ADMIT` unless **all** of the following hold:
  1. Failure is proven strictly pre-send (e.g., DNS failure or TCP connect refused before sending application bytes), **OR** the vendor natively supports cryptographic/header-based idempotency keys (`Idempotency-Key: <dispatchRequestId>`).
  2. Active session is still valid, unpaused, and policy fingerprint is unchanged.
  3. Broker approves a **fresh** or explicitly scoped retry authorization (never silently reusing a `CONSUMED` ticket across arbitrary destinations).
- **Never retry** on `4xx` authorization/policy/schema errors, `5xx` where upstream processing may have occurred without idempotency, or TLS verification failures.
- **No failover to an unapproved vendor:** Never fall back to a secondary model endpoint unless explicitly bound to a separate approved `destinationId` and fresh ticket.

---

## 7. Untrusted Model Response Validation Bounds (`PF2A-EGR-08`, `ADR-2A-08`)

Every response from `TB6` is **untrusted attacker-controllable input** (`ADV-05`). Egress parses and validates responses inside strict hard limits before forwarding anything downstream.

*(Exact numeric values below are **architectural placeholder ceilings** pending finalization per selected vendor API under `OPEN-2A-07` before Gate G4.)*

| Bound Dimension | Placeholder Ceiling (`[PROPOSED]` — verify at `OPEN-2A-07`) | Enforcement Mechanism |
|---|---|---|
| **Response body bytes** | `<= 2 MiB` (`2,097,152` bytes) | Streaming byte counter; abort & destroy socket immediately when exceeded (do **not** trust `Content-Length` alone). |
| **JSON nesting depth** | `<= 32` levels | Depth-tracking parser / iterative validator prior to domain logic. |
| **Array entries** | `<= 1,000` entries per array (`<= 5,000` total) | Bounded traversal counter; reject excess items fail-closed. |
| **String length** | `<= 65,536` chars per string | Per-string UTF-16/UTF-8 cap; reject control chars where disallowed. |
| **Parse time** | `<= 500 ms` | Isolated parse worker / timer watchdog; abort on overrun. |
| **Execution / validation time** | `<= 1,000 ms` (total post-receive processing) | Monotonic watchdog; zero catastrophic-backtracking regexes permitted. |
| **HTTP header size / count** | Standard strict HTTP caps (`<= 32 KiB` headers, `<= 100` headers) | Runtime HTTP parser hardening. |

### Response Security Rules
1. **Strict content-type check:** Require `application/json` (or exact vetted protocol MIME type). Reject HTML, SVG, scripts, or unexpected binary blobs.
2. **Strict schema allowlist:** Reject unknown top-level/nested keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), and accessor traps.
3. **No direct execution:** Parsed text is marked `untrustedModelOutput`. Any tool call or action proposal extracted from the response is passed **only** as an unprivileged proposal to the separate `Phase 2D` Action Authorization Subsystem (`10-action-authorization.md`) — **never executed automatically**.
4. **No raw HTML rendering:** UI displays validated plain text or safely escaped structured output only (never `dangerouslySetInnerHTML`).
5. **Do not leak raw response bodies into logs:** Log only safe metadata (byte count, parse status, schema validation reason code, latency).
