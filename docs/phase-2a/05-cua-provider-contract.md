# 05 — CUA Provider Interface Contract

| Field | Value |
|---|---|
| Spec ID | `PF2A-05` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Implementation Status | `[PROPOSED Phase 2]` (generalizes v0.3 `CuaAdapter` in `src/engine/cua/types.ts`) |
| Selected Provider | **NONE** (`OPEN-2A-02` — do not assume capabilities of an unselected provider) |

---

## 1. Purpose and Neutrality Rule (`PF2A-PROV-01`)

This specification defines a **provider-neutral** interface between a future CUA Provider Connector (`TB2`) and the Privacy Enforcement Broker (`TB3`).

- **No assumed provider capabilities:** This contract MUST NOT assume a specific OS (macOS/Windows/Linux), accessibility API (AX/UIA/AT-SPI/CDP), hardware screenshot API, or native atomic frame lock until a provider is formally selected at **Gate G2**.
- **Observation-only:** This interface covers observation ingress only. Computer-action execution belongs strictly to `Phase 2D` (`10-action-authorization.md`).
- **Dual-channel mandatory (`ADR-2A-02`):** Every valid capture envelope **MUST** contain both a `screenshot` channel and an `accessibility` channel. No automatic single-channel fallback is permitted.

---

## 2. Session Lifecycle (`PF2A-PROV-02`)

```
DISCONNECTED  --connect-->  CONNECTED  --startSession-->  SESSION_ACTIVE
                                 ^                              |
                                 |---- invalidate / rotate -----|
SESSION_ACTIVE --dispose--> DISPOSED (terminal; no reuse)
```

| Operation | Caller | Semantics & Security Rules |
|---|---|---|
| `connect()` | Connector | Establishes authenticated IPC to Broker (`03-trust-boundaries.md`). Rejects on peer-auth failure. Reports provider capability declaration (metadata only, **untrusted** — Broker validates against approved limits). |
| `startSession()` | Broker-driven (or Connector request approved by Broker) | Generates canonical lowercase RFC 4122 UUIDv4 `sessionId` strictly via `generateOpaqueUuidV4()` (Web Crypto / OS CSPRNG; fail closed with `UUID_GENERATION_FAILED` if unavailable). Rejects duplicate active session with `SESSION_ALREADY_ACTIVE`. |
| `submitObservation(envelope)` | Connector → Broker Ingress | Submits one dual-channel capture envelope bound to the active `sessionId`. Returns **safe status only** (never returns raw credentials, Broker registry refs, or dispatch tickets to the provider). |
| `cancelObservation(sessionId, observationId)` | Connector / UI / Broker | Triggers `AbortController` cancellation for an in-flight observation. Safe if already completed; never falls back to raw dispatch. |
| `invalidateSession(sessionId, reason)` | Broker / UI / Connector | Cancels all in-flight operations, calls `SessionGenerationRegistry.invalidateSession()`, clears replay table only *after* terminating the session permanently, and revokes all unconsumed dispatch tickets (`06-capture-identity-and-time.md`). |
| `dispose()` | Host / Broker | Terminal teardown. Aborts all active sessions, closes IPC, clears in-memory references. Subsequent calls fail with `ADAPTER_DISPOSED`. |

---

## 3. Capture Envelope Contract (`PF2A-PROV-03`)

Every envelope crossing IPC into Capture Ingress **MUST** be a strict plain-data message validated against an explicit own-property allowlist (zero unknown keys, zero symbol keys, zero getters/setters, zero custom prototypes):

```ts
// Conceptual Phase 2 wire contract (not yet implemented in src/)
interface Phase2CaptureEnvelope {
  readonly schemaVersion: 'v0.4-cua-capture-envelope';
  readonly sessionId: string;           // Canonical lowercase RFC 4122 UUIDv4
  readonly observationId: string;       // Canonical lowercase RFC 4122 UUIDv4 (unique per session)
  readonly captureId: string;           // Canonical lowercase RFC 4122 UUIDv4 (binds both channels)
  readonly providerFrameId?: string;    // Optional untrusted correlation metadata only (max 128 chars, safe ID syntax)
  readonly capturedAt: string;          // Provider wall-clock RFC 3339 UTC timestamp (correlation metadata only)
  readonly policyVersion: string;       // Expected policy version label (safe identifier)
  readonly policy: PrivacyPolicyConfig; // Strict 6-boolean plain object (independently fingerprinted by Broker)
  readonly screenshot: Phase2ScreenshotChannel;       // Mandatory — null rejected (ADR-2A-02)
  readonly accessibility: Phase2AccessibilityChannel; // Mandatory — null rejected (ADR-2A-02)
  readonly timeoutMs?: number;          // Bounded; cannot exceed Broker-configured maximum
}
```

> **Note:** In v0.3 Phase 1.1 (`src/engine/cua/types.ts`), `CuaCaptureEnvelope` does not yet include `captureId` or `providerFrameId`, and uses exact `capturedAt` equality. Adding `captureId` and skew-window handling is a `[PROPOSED Phase 2]` Stage 4 change (`12-phase-2b-implementation-plan.md`).

### 3.1 Strict Validation Rules
1. **Both channels mandatory:** Missing or `null` `screenshot` → `MISSING_VISUAL_INPUT`; missing or `null` `accessibility` → `MISSING_ACCESSIBILITY_INPUT`.
2. **No extra fields:** Unrecognized properties on the envelope or either channel fail closed with `INVALID_CAPTURE_ENVELOPE` / `IPC_SCHEMA_VIOLATION`.
3. **Canonical copy at ingress:** Ingress deserializes into fresh internal objects with `Object.create(null)` or validated class instances; provider-owned buffers are never retained after validation.
4. **No provider-chosen authority:** Even if the provider supplies a `providerFrameId`, `capturedAt`, or `policy`, the Broker treats them strictly as untrusted inputs and independently computes `policyFingerprint` via `createCanonicalPolicySnapshot()`.

---

## 4. Screenshot Channel Representation (`PF2A-PROV-04`)

```ts
interface Phase2ScreenshotChannel {
  readonly sessionId: string;       // Must equal envelope.sessionId
  readonly observationId: string;   // Must equal envelope.observationId
  readonly captureId: string;       // Must equal envelope.captureId
  readonly providerFrameId?: string;
  readonly capturedAt: string;      // RFC 3339 wall-clock timestamp of screenshot capture
  readonly payload: {
    readonly mimeType: 'image/png'; // Initial Phase 2 strict format (no SVG/JPEG/URL/path)
    readonly width: number;         // Integer, 1..16_384
    readonly height: number;        // Integer, 1..16_384
    readonly pngBytes: Uint8Array;  // Raw canonical PNG bytes, 1..24 MiB
  };
}
```

**Hard Image Bounds (reused from `src/engine/gateway/imageValidator.ts`):**
- Max encoded PNG bytes: **24 MiB** (`MAX_SANITIZED_PNG_BYTES`).
- Max dimension: **16,384 px** (`MAX_SANITIZED_IMAGE_DIMENSION`).
- Max pixel count: **40,000,000 pixels** (`MAX_SANITIZED_IMAGE_PIXELS`).
- Max decompressed scanlines: **160 MiB** (`MAX_DECOMPRESSED_PNG_BYTES`).
- Forbidden chunks/formats: No external URLs, file paths, `SVG`, `JPEG`, `tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`, or unknown ancillary chunks.

*(Note: Whether the Broker accepts raw `Uint8Array` directly in `imageValidator.ts` without base64 conversion is tracked as `OPEN-2A-09`.)*

---

## 5. Accessibility Channel Representation (`PF2A-PROV-05`)

```ts
interface Phase2AccessibilityChannel {
  readonly sessionId: string;       // Must equal envelope.sessionId
  readonly observationId: string;   // Must equal envelope.observationId
  readonly captureId: string;       // Must equal envelope.captureId
  readonly providerFrameId?: string;
  readonly capturedAt: string;      // RFC 3339 wall-clock timestamp of A11y capture
  readonly payload: {
    readonly schemaVersion: '1.0';  // Matches AccessibilityTreeInput in src/engine/accessibility/types.ts
    readonly sourceFormat?: string; // Safe identifier (e.g., provider format label, non-sensitive)
    readonly root: unknown;         // Validated & sanitized by Accessibility Privacy Engine
  };
}
```

- **Strict normalization boundary:** Platform-specific tree structures are converted to schema `'1.0'` (`NormalizedAccessibilityNode`) inside the Connector, then **re-validated strictly** by the Broker's Accessibility Privacy Engine (`[IMPLEMENTED v0.3]`).
- **Unknown fields fail closed:** Any unrecognized/uninspectable field triggers `REVIEW_REQUIRED` (`ACCESSIBILITY_NOT_VERIFIED` / `UNINSPECTABLE_UNKNOWN_FIELDS`) and withholds the entire observation.
- **Structural bounds:** Snapshot depth `<= 64` (`MAX_SNAPSHOT_DEPTH`) and total nodes `<= 100,000` (`MAX_SNAPSHOT_NODES`).

---

## 6. UUIDv4 Requirements (`PF2A-PROV-06`)

1. `sessionId`, `observationId`, and `captureId` **MUST** match strict RFC 4122 UUIDv4 (`OPAQUE_UUID_V4_REGEX` in `src/engine/gateway/observationValidator.ts`) and be normalized to **canonical lowercase** at ingress before any map lookup, equality check, replay check, or gateway call.
2. Internally minted IDs **MUST** originate from CSPRNG (`generateOpaqueUuidV4()` — never `Math.random()`, counters, timestamps, window titles, or user emails).
3. If CSPRNG fails or returns a non-UUIDv4 string, the system **MUST** fail closed with `UUID_GENERATION_FAILED`.
4. Provider-originated IDs (if any) are treated strictly as untrusted correlation strings (`providerFrameId`) validated via `validateSafeIdentifier()` (max 128 chars, never exempt from PII/credential heuristics).

---

## 7. Atomic Observation, Cancellation, and Failure Requirements (`PF2A-PROV-07`)

1. **Atomic pairing:** Both channels must share identical canonical `sessionId`, `observationId`, and `captureId`. If `providerFrameId` is supplied on either channel, both must match exactly. Timestamp skew must fall within the measured provider-specific window (`06-capture-identity-and-time.md`).
2. **Cancellation:** Providers must accept cancellation signals when the user pauses, closes the app, rotates sessions, or exceeds `DEFAULT_GATEWAY_TIMEOUT_MS` (`45,000 ms`). Cancelled captures MUST be discarded without invoking dispatch.
3. **Provider failure handling:** If screenshot capture fails, A11y capture fails, IPC drops, or the provider crashes:
   - Never reuse a stale frame from the previous observation to fill the missing channel.
   - Never emit raw partial data to Egress or logs.
   - Emit a privacy-safe failure event (`CuaSafeError` / structured audit record with reason code only).
   - Transition the session safely (invalidate if provider state integrity is uncertain).
4. **No silent capability degradation:** If a candidate provider cannot supply an accessibility tree, cannot correlate captures, or cannot bound payload size, it **fails Gate G2** and must not be integrated under this baseline contract.
