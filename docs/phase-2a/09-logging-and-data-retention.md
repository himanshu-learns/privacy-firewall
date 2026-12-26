# 09 — Privacy-Safe Logging and Data Retention Policy

| Field | Value |
|---|---|
| Spec ID | `PF2A-09` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Implementation Status | `[PROPOSED Phase 2]` (extends v0.3 `CuaAuditEntry` & `verifyGatewayMetadataIsPrivacySafe()`) |

---

## 1. Logging Architecture Principle (`PF2A-LOG-01`)

Logs exist for security auditing, operational diagnostics, and incident investigation — **never** as a secondary store of user data.

All Broker (`TB3`), Model Egress (`TB5`), and future Action Broker (`TB7`) logs **MUST** use a **strict schema allowlist**. Default-deny applies to every field: if a field is not explicitly listed in Section 2, it MUST NOT be emitted.

---

## 2. Explicit Broker & Egress Logging Allowlist (`PF2A-LOG-02`)

Only the following structured metadata categories are permitted:

| Field | Type / Format | Component | Notes |
|---|---|---|---|
| `schemaVersion` | Fixed string (e.g., `'v0.4-safe-audit-log'`) | All | Log record format version. |
| `eventTimeUtc` | Strict RFC 3339 UTC timestamp | All | Wall-clock audit timestamp. |
| `component` | Enum: `'ingress' \| 'broker' \| 'gateway' \| 'ticket' \| 'egress' \| 'action'` | All | Originating subsystem. |
| `event` | Closed enum (e.g., `SESSION_STARTED`, `SESSION_INVALIDATED`, `SESSION_ROTATED`, `OBSERVATION_REJECTED`, `OBSERVATION_VERIFIED`, `TICKET_ISSUED`, `TICKET_CONSUMED`, `TICKET_REVOKED`, `EGRESS_ADMITTED`, `EGRESS_SENT`, `EGRESS_FAILED`, `EGRESS_UNCERTAIN`, `RESPONSE_REJECTED`, `PAUSE_ENABLED`, `PAUSE_DISABLED`) | All | Fixed vocabulary only. |
| `sessionId` | Canonical lowercase UUIDv4 or `null` | All | Opaque correlation ID (CSPRNG). |
| `observationId` | Canonical lowercase UUIDv4 or `null` | All | Opaque correlation ID (CSPRNG). |
| `captureId` | Canonical lowercase UUIDv4 or `null` | Broker / Egress | Opaque correlation ID (CSPRNG). |
| `dispatchRequestId` | Canonical lowercase UUIDv4 or `null` | Egress | Unique request ID / idempotency ID. |
| `generationId` | Non-negative integer or `null` | Broker | Monotonic generation within `sessionId`. |
| `policyVersion` | Safe identifier (max 128 chars) | Broker / Egress | Version label only. |
| `policyFingerprint` | `sha256:<64 hex>` or `null` | Broker / Egress | Canonical policy digest. |
| `payloadSha256` | `<64 hex>` or `null` | Broker / Egress | Canonical artifact digest (integrity reference only). |
| `destinationId` | Approved allowlist ID or `null` | Egress | **Allowlist ID only** (never full URL with query params). |
| `status` | Closed enum (`VERIFIED`, `REVIEW_REQUIRED`, `FAILED`, `BLOCKED`, `ADMITTED`, `SENT`, `UNCERTAIN`) | All | Processing/transport status code. |
| `reasonCode` | Closed enum (`GatewayFailureReasonCode` / `CuaFailureReasonCode` / Phase 2 code) or `null` | All | Machine-readable failure reason. |
| `counts` | Non-negative integers (e.g., `detectionCount`, `confirmedCount`, `uncertainCount`, `redactedCount`, `residualWordCount`, `pngByteLength`, `responseByteLength`, `a11yNodeCount`) | Broker / Egress | Aggregate counts only. |
| `categoriesDetected` | Array of closed `SensitiveCategory` enum values | Broker | Category names only (e.g., `EMAIL`, `API_KEY`) — **never matched values**. |
| `httpStatusCode` | Integer (`100..599`) or `null` | Egress | External HTTP status code only. |
| `durationMs` | Non-negative integer | All | Elapsed duration from monotonic clock. |
| `summary` | Fixed static message template (checked by `verifyGatewayMetadataIsPrivacySafe()`) | All | **No** interpolated user/provider/exception strings. |

---

## 3. Strictly Prohibited Log Content (`PF2A-LOG-03`)

The following data **MUST NEVER** appear in application logs, audit logs, crash reports, analytics, metrics labels, console output, or UI error banners:

1. **Window titles** or OS application tab/document names.
2. **URLs** (raw browser URLs, query parameters, fragments, or accessibility `url` attributes — may contain tokens, emails, IDs, or private paths).
3. **Raw OCR text** or residual OCR text fragments (even 1–2 words or masked previews).
4. **Screenshot bytes**, base64 PNG strings, `data:` URLs, or pixel hashes of sensitive cropped sub-regions.
5. **Original accessibility tree values** (`name`, `value`, `description`, `placeholder`, `unknownFields` keys/values).
6. **Raw exception messages or stack traces** from untrusted inputs, OCR workers, JSON parsers, or HTTP libraries (which frequently echo input fragments or headers).
7. **API credentials**, bearer tokens, cookies, TLS private keys, signing keys, or **raw `ticketId` values**.
8. **Unredacted model request or response payloads** (including rejected malformed responses).
9. **Provider-originated free-form `providerFrameId` strings** unless strictly validated as safe opaque non-sensitive syntax (never log unvalidated strings).

---

## 4. Redaction & Safe Serialization Pipeline (`PF2A-LOG-04`)

1. All log writers accept **only** typed allowlisted record builders (no `console.log(err)` or `logger.info({ ...obj })`).
2. Before emitting any record, validate string fields using `verifyGatewayMetadataIsPrivacySafe()` (reused from `src/engine/gateway/consistencyChecker.ts`) and reject/substitute static safe placeholders on violation.
3. Uncaught internal exceptions are mapped at the boundary to a fixed error code (`UNEXPECTED_GATEWAY_ERROR` / `SINK_ERROR`) and static message.
4. No temporary screenshot/OCR files written to `/tmp` or disk during normal operation; all visual processing stays in memory (with explicit OS core-dump disabling recommended in `TB3`/`TB5`).

---

## 5. Data Retention, Deletion & Minimization Rules (`PF2A-LOG-05`)

| Data Class | Storage Location | Retention Rule | Deletion / Minimization |
|---|---|---|---|
| **Raw screenshots & raw A11y trees** | Volatile RAM inside `TB2`/`TB3` only | **Transient** (duration of single observation processing) | Release references immediately after `processUnifiedObservation()` returns/cancels; never persist to disk or logs. *(Note: JS GC cannot guarantee cryptographic RAM zeroization — documented residual risk.)* |
| **OCR text & intermediate bounding boxes** | Volatile RAM inside `TB3` only | **Transient** | Discard raw word strings immediately after masking/verification; retain only non-text bbox coverage stats and counts during the single run. |
| **Sanitized PNG & JSON tree** | Volatile RAM inside `TB3`/`TB5` (and UI preview if user-initiated) | **Transient** (cleared on send completion, cancel, session invalidation, or rotation) | Do not cache persistently across sessions unless a user explicitly exports a verified local artifact. |
| **Dispatch ticket records** | Volatile Broker RAM (or encrypted short-lived store) | Active until `CONSUMED`/`REVOKED`/`EXPIRED` + short bounded anti-replay audit window | Purged strictly on safe session rotation (only after session is permanently `TERMINATED`). |
| **Structured safe audit logs** | Protected local encrypted file / approved SIEM (ACL owner-only `0600`) | **TBD under `OPEN-2A-08`** (candidate: 30–90 days local rolling ring with size cap) | Automated age/size rotation and cryptographic wipe or deletion per policy. |
| **External model vendor retention** | Vendor infrastructure (`TB6`) | **Outside Privacy Firewall direct control** | Governed by **Gate G4** vendor DPA/retention/training-opt-out assessment (`OPEN-2A-06`). |

---

## 6. Incident Investigation Rules (`PF2A-LOG-06`)

1. **Correlate without leaking:** Incidents are reconstructed using `sessionId`, `observationId`, `captureId`, `dispatchRequestId`, `policyFingerprint`, `payloadSha256`, `reasonCode`, `status`, and `durationMs`.
2. **Never enable "raw debug logging" in production:** Any diagnostic mode that captures raw frames/trees is **prohibited** in production builds. Reproduce bugs offline using **synthetic data only** in isolated test environments.
3. **Suspected exposure protocol:**
   - Immediately trigger Emergency Pause and `invalidateSession()` (revokes unconsumed tickets).
   - Preserve safe audit logs for the affected `sessionId` / `dispatchRequestId`.
   - Identify whether affected observations reached `SENDING` or `SENT` (distinguishing `FAILED_PRE_SEND` vs. `FAILED_UNCERTAIN` vs. `SENT`).
   - Treat `FAILED_UNCERTAIN` and `SENT` as potentially received by `TB6`; engage vendor deletion/incident contacts where applicable.
   - Rotate credentials if compromise of `TB5` or `AST-06` is suspected.
