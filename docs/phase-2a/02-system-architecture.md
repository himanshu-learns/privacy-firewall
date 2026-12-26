# 02 — System Architecture Specification

| Field | Value |
|---|---|
| Spec ID | `PF2A-02` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Implementation Status | `[PROPOSED Phase 2]` surrounding `[IMPLEMENTED v0.3]` gateway core |

---

## 1. Architectural Overview

Privacy Firewall v0.4 enforces a **single, non-bypassable observation privacy boundary** between an untrusted Computer-Use Agent (CUA) provider and an untrusted external AI model. Computer-action execution is decoupled into a separate default-deny subsystem (`Phase 2D`).

### 1.1 High-Level Component & Data Flow Diagram

```mermaid
flowchart TB
    subgraph Z1["Zone 1: Untrusted Capture Plane"]
        PROV["CUA Provider<br/>(Untrusted OS/Browser Capture)"]
        CONN["Provider Connector<br/>(Limited Trust, Protocol Translation)"]
        PROV -->|"Raw screenshot + raw A11y tree<br/>(untrusted)"| CONN
    end

    subgraph Z2["Zone 2: Privacy Enforcement Broker (Trusted Security Boundary)"]
        ING["Capture Ingress Boundary<br/>(Schema, Allowlist, Size, UUIDv4, No-Getter)"]
        VAL["Identity & Atomic Capture Validator<br/>(sessionId, observationId, captureId, Skew, Replay)"]
        REG["SessionGenerationRegistry<br/>+ Policy Snapshot Store<br/>+ Replay Tracker"]

        subgraph GW["Authoritative Unified Gateway [IMPLEMENTED v0.3]"]
            PE["Policy Engine<br/>(create/verifyCanonicalPolicySnapshot)"]
            VE["Visual Privacy Engine<br/>(OCR + Redaction + PNG Validator)"]
            AE["Accessibility Privacy Engine<br/>(Schema + Redaction + Review)"]
            OCR["Residual OCR Verification<br/>(Health Check + Re-OCR)"]
            UG["processUnifiedObservation()<br/>(Consistency + Zero-Leak + Deep Freeze)"]
            PE --> VE
            PE --> AE
            VE --> OCR
            OCR --> UG
            AE --> UG
        end

        ART["Canonical Sanitized Payload Builder<br/>(PNG bytes + SHA-256 + dims + JSON tree)"]
        TKT["Dispatch Authorization Manager<br/>(Short-lived, Single-use Tickets)"]

        ING --> VAL
        VAL <--> REG
        VAL --> UG
        REG <--> UG
        UG -->|"VERIFIED only"| ART
        ART --> TKT
        REG -.->|"Invalidation revokes"| TKT
    end

    subgraph Z3["Zone 3: Model Egress Boundary (Trusted Outbound Gate)"]
        EGR["Model Egress Service<br/>(Destination Allowlist, TLS, Admission Check)"]
        RSP["Response Validation Parser<br/>(Byte/Depth/Array/Time Bounds)"]
    end

    subgraph Z4["Zone 4: External Recipient (Untrusted)"]
        MOD["External AI Model<br/>(Untrusted)"]
    end

    subgraph Z5["Zone 5: Control & Display"]
        UI["UI Client<br/>(Status, Safe Summaries, Manual Approvals)"]
        LOG["Structured Safe Audit Log<br/>(Allowlisted Metadata Only)"]
    end

    subgraph Z6["Zone 6: Action Authorization [FUTURE Phase 2D]"]
        AP["Action Proposal Parser"]
        APE["Action Policy Engine<br/>(Default Deny)"]
        AAB["Action Authorization Broker"]
        EXE["Isolated CUA Action Executor"]
        AP --> APE --> AAB --> EXE
    end

    CONN -->|"Authenticated IPC<br/>(Dual-Channel Envelope)"| ING
    TKT -->|"Canonical Sanitized Payload<br/>+ Dispatch Ticket"| EGR
    EGR -->|"TLS + Destination Allowlist<br/>(Sanitized Payload Only)"| MOD
    MOD -->|"Untrusted Model Response"| RSP
    RSP -.->|"Candidate Text / Action Proposal"| AP
    UI <-->|"Safe Status / Approvals / Pause"| TKT
    UI <-->|"Explicit Human Approval"| AAB
    REG --> LOG
    EGR --> LOG
    AAB --> LOG
```

**Hard Architectural Invariant (`PF2A-ARCH-01`):** No direct data path or network route may exist between Zone 1 (`CUA Provider` / `Provider Connector`) and Zone 4 (`External AI Model`), or between Zone 5 (`UI Client`) and Zone 4 for raw observation payloads.

---

## 2. Component Responsibilities and Restrictions

| Component | Status | Responsibilities | Hard Restrictions |
|---|---|---|---|
| **CUA Provider** | `[PROPOSED Phase 2]` | Executes platform capture (screenshot + accessibility tree) inside target host environment. | Untrusted. No access to Broker memory, policy config, credentials, tickets, or model egress network. |
| **Provider Connector** | `[PROPOSED Phase 2]` | Translates provider-native capture formats into the provider-neutral `CuaCaptureEnvelope`; attaches provider correlation frame IDs; forwards strictly over authenticated IPC to Capture Ingress. | Cannot mint `sessionId`/`observationId` authority, bypass `Capture Ingress`, alter policy, issue dispatch tickets, or reach the model directly. |
| **Capture Ingress Boundary** | `[PROPOSED Phase 2]` | Enforces message framing limits, strict own-property allowlists (no getters/symbols/extra keys), payload size limits, canonical deep copying of untrusted input, dual-channel presence check. | Must reject malformed or oversized payloads before allocating heavy OCR/decompression resources. No pass-through of raw provider references. |
| **Identity & Atomic Capture Validator** | `[PROPOSED Phase 2]` | Validates canonical lowercase RFC 4122 UUIDv4 IDs (`sessionId`, `observationId`, `captureId`), checks active session status, verifies dual-channel frame/time correlation, enforces bounded replay tracking. | Fails closed on `OBSERVATION_LIMIT_REACHED`, `CROSS_SESSION_MISMATCH`, or `DUPLICATE_OBSERVATION_ID`. Never evicts replay history. |
| **Privacy Enforcement Broker** | `[PROPOSED Phase 2]` | Owns `SessionGenerationRegistry`, authoritative policy snapshots, replay table, cancellation controllers, and dispatch ticket lifecycle. Executes `processUnifiedObservation()`. | Never exposes raw registries, signing keys, or generic "mark-as-sanitized" APIs over IPC. |
| **Visual Privacy Engine** | `[IMPLEMENTED v0.3]` | Local OCR extraction, sensitive text detection, opaque masking, and strict PNG validation (`imageValidator.ts` limits). | Never uploads raw image data externally. |
| **Accessibility Privacy Engine** | `[IMPLEMENTED v0.3]` | Validates and sanitizes `NormalizedAccessibilityNode` schema v1.0, masks/redacts sensitive fields, flags unknown fields for manual review. | Unknown/uninspectable fields fail closed (`REVIEW_REQUIRED` / withheld). |
| **Policy Engine** | `[IMPLEMENTED v0.3]` | Produces and independently verifies canonical frozen `PrivacyPolicyConfig` snapshots and `sha256:<hex>` fingerprints. | Provider/UI cannot inject unvalidated policy mutations into an in-flight observation. |
| **Residual OCR Verification** | `[IMPLEMENTED v0.3]` | Runs secondary local OCR over sanitized PNG bytes plus local OCR health/calibration probe when zero residual words appear. | Reports coverage limitations; cannot claim non-text secret detection. |
| **Unified Gateway** (`processUnifiedObservation`) | `[IMPLEMENTED v0.3]` | Single commit point requiring both channels `VERIFIED`, passing residual OCR, passing `verifyGatewayMetadataIsPrivacySafe()`, deep immutable snapshotting, and atomic generation commit. | Never falls back to raw observations on error, timeout, cancel, or review requirement. |
| **Canonical Sanitized Payload Builder** | `[PROPOSED Phase 2]` | Converts a gateway-verified result into the wire-safe `CanonicalSanitizedArtifact` (raw PNG bytes, SHA-256 digest, width/height, validated JSON accessibility tree, non-sensitive metadata). | Drops `Blob`, duplicate base64 `dataUrl` (on binary IPC), and all raw inputs. |
| **Dispatch Authorization Manager** | `[PROPOSED Phase 2]` | Issues, stores/verifies, atomically consumes (single-use), expires (monotonic TTL), and revokes dispatch tickets bound to `{ sessionId, observationId, captureId, generationId, policyFingerprint, payloadSha256, destinationId, expiresAt }`. | Cannot authorize a ticket for a superseded generation, revoked session, mismatched digest, or unapproved destination. |
| **Model Egress Service** | `[PROPOSED Phase 2]` | Enforces destination allowlist, TLS verification, provider credentials, request byte caps, atomic ticket consumption/admission check with Broker immediately before sending, cancellation, bounded retries, and safe error mapping. | Only component holding model API credentials. Must never accept raw observations or bypass ticket verification. |
| **Response Validation Parser** | `[PROPOSED Phase 2]` | Enforces strict byte, nesting depth, array length, string length, parse-time, and execution-time bounds on untrusted model responses. | Output is treated strictly as untrusted data; cannot trigger actions automatically. |
| **UI Client** | `[PROPOSED Phase 2]` (synthetic UI `[IMPLEMENTED v0.3]`) | Displays privacy-safe summaries, verification status, residual caveats, manual approvals, and emergency pause controls. | Must not hold raw model API credentials or provide a direct browser route to send raw observations to the model. |
| **Action Authorization Subsystem** | `[FUTURE Phase 2D]` | Independently parses, schema-validates, policy-evaluates (default-deny), approves, bounds, logs, and executes computer actions. | Completely isolated from observation verification (`10-action-authorization.md`). |

---

## 3. Observation Processing Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant Prov as CUA Provider (Untrusted)
    participant Conn as Provider Connector
    participant Broker as Privacy Enforcement Broker
    participant GW as processUnifiedObservation() [v0.3]
    participant Egress as Model Egress Service
    participant Model as External AI Model

    Prov->>Conn: Dual-channel capture (screenshot + A11y tree + frame metadata)
    Conn->>Broker: Authenticated IPC: CaptureEnvelope (both channels)
    Broker->>Broker: Strict schema, allowlist, size, UUIDv4, captureId, replay check
    alt Validation fails
        Broker-->>Conn: REJECTED (safe code, zero raw payload)
    else Valid dual-channel capture
        Broker->>GW: Canonical internal observation + policy snapshot + AbortSignal
        GW->>GW: Visual engine + A11y engine + Residual OCR + Metadata zero-leak + Deep freeze
        alt Not VERIFIED (FAILED / REVIEW_REQUIRED / CANCELLED / STALE)
            GW-->>Broker: Withheld (result=null / blocked)
            Broker-->>Conn: WITHHELD / BLOCKED (safe reason code)
        else VERIFIED & generation current
            GW-->>Broker: Verified immutable result
            Broker->>Broker: Build CanonicalSanitizedArtifact (PNG bytes + SHA-256 + dims + JSON tree)
            Broker->>Broker: Mint single-use Dispatch Ticket (monotonic TTL, destination-bound)
            Broker->>Egress: Submit CanonicalSanitizedArtifact + Dispatch Ticket
            Egress->>Broker: Atomic ticket redeem/revalidate (session, gen, policy, digest, dest, TTL)
            alt Ticket rejected / expired / revoked / already consumed
                Broker-->>Egress: DENY
                Egress-->>Broker: TRANSPORT_ADMIT=false (DISPATCH_REJECTED)
            else Ticket atomically consumed (ADMITTED)
                Broker-->>Egress: ADMIT (ticket marked CONSUMED)
                Egress->>Model: TLS POST (sanitized payload only, no raw fields)
                Model-->>Egress: Untrusted model response
                Egress->>Egress: Strict bounded response parse & schema validation
                Egress-->>Broker: Transport outcome + validated response summary
            end
        end
    end
```

---

## 4. End-to-End Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> RECEIVED
    RECEIVED --> IDENTITY_VALIDATED: Strict schema + allowlist + UUIDv4 OK
    RECEIVED --> INVALID_INPUT: Schema / size / getter / prototype / UUID error

    IDENTITY_VALIDATED --> CAPTURE_VALIDATED: Dual-channel + captureId + skew + replay OK
    IDENTITY_VALIDATED --> CROSS_SESSION_MISMATCH: Channel ID / captureId / skew mismatch
    IDENTITY_VALIDATED --> DISPATCH_REJECTED: Duplicate observationId / OBSERVATION_LIMIT_REACHED

    CAPTURE_VALIDATED --> SANITIZING: Generation started in SessionGenerationRegistry
    SANITIZING --> VISUAL_AND_A11Y_VERIFIED: Both channels + residual OCR + zero-leak OK
    SANITIZING --> REVIEW_REQUIRED: Uncertain / unknown A11y fields / low OCR confidence
    SANITIZING --> SANITIZATION_FAILED: Visual / A11y / PNG / metadata error
    SANITIZING --> OCR_FAILED: Residual OCR failure / health check fail
    SANITIZING --> CANCELLED: AbortSignal / timeout / session invalidated

    VISUAL_AND_A11Y_VERIFIED --> GATEWAY_COMMITTED: Deep freeze + atomic generation commit
    GATEWAY_COMMITTED --> DISPATCH_READY: CanonicalSanitizedArtifact + Dispatch Ticket minted
    GATEWAY_COMMITTED --> POLICY_CHANGED: Policy fingerprint mismatch at commit
    GATEWAY_COMMITTED --> SESSION_INVALIDATED: Session rotated or invalidated

    DISPATCH_READY --> TRANSPORT_ADMITTED: Atomic single-use ticket redeemed at Egress
    DISPATCH_READY --> DISPATCH_REJECTED: Expired / revoked / wrong dest / digest mismatch
    DISPATCH_READY --> CANCELLED: Pre-admission abort

    TRANSPORT_ADMITTED --> SENDING: TLS request write initiated
    SENDING --> SENT: Provider response / ACK received
    SENDING --> TRANSPORT_FAILED: Network / TLS / HTTP error (uncertainty logged)

    INVALID_INPUT --> [*]
    CROSS_SESSION_MISMATCH --> [*]
    REVIEW_REQUIRED --> [*]
    SANITIZATION_FAILED --> [*]
    OCR_FAILED --> [*]
    POLICY_CHANGED --> [*]
    SESSION_INVALIDATED --> [*]
    CANCELLED --> [*]
    DISPATCH_REJECTED --> [*]
    TRANSPORT_FAILED --> [*]
    SENT --> [*]
```

---

## 5. Mapping Between Phase 2 Lifecycle States and Existing v0.3 Codes (`PF2A-ARCH-02`)

Existing v0.3 codes are **preserved unchanged**. Phase 2 transport states map explicitly as follows:

| Phase 2 Lifecycle State | Existing v0.3 Code(s) (`gateway/types.ts` / `cua/types.ts`) | New Phase 2 Code(s) `[PROPOSED Phase 2]` | Dispatch Outcome |
|---|---|---|---|
| `INVALID_INPUT` | `INVALID_CAPTURE_ENVELOPE`, `INVALID_OBSERVATION_METADATA`, `INVALID_POLICY_SNAPSHOT`, `MISSING_VISUAL_INPUT`, `MISSING_ACCESSIBILITY_INPUT` | `PAYLOAD_SIZE_EXCEEDED`, `IPC_SCHEMA_VIOLATION` | `BLOCKED` |
| `CROSS_SESSION_MISMATCH` | `CROSS_SESSION_MISMATCH`, `OBSERVATION_ID_MISMATCH` | `CAPTURE_ID_MISMATCH`, `CAPTURE_SKEW_EXCEEDED` | `BLOCKED` |
| `REVIEW_REQUIRED` | `ACCESSIBILITY_NOT_VERIFIED` (`UNINSPECTABLE_UNKNOWN_FIELDS`), `VISUAL_RESIDUAL_OCR_LOW_CONFIDENCE`, `VISUAL_RESIDUAL_OCR_INSUFFICIENT_COVERAGE` | *(none)* | `BLOCKED` |
| `SANITIZATION_FAILED` | `VISUAL_NOT_VERIFIED`, `VISUAL_UNMASKED_CONFIRMED`, `INVALID_SANITIZED_IMAGE`, `METADATA_LEAK_DETECTED`, `UNEXPECTED_GATEWAY_ERROR` | `ARTIFACT_DIGEST_MISMATCH` | `BLOCKED` |
| `OCR_FAILED` | `VISUAL_RESIDUAL_OCR_FAILED`, `VISUAL_RESIDUAL_TEXT_DETECTED` | *(none)* | `BLOCKED` |
| `POLICY_CHANGED` | `POLICY_VERSION_MISMATCH`, `POLICY_FINGERPRINT_MISMATCH` | `TICKET_POLICY_MISMATCH` | `BLOCKED` |
| `SESSION_INVALIDATED` | `SESSION_NOT_ACTIVE`, `SESSION_TERMINATED`, `STALE_GENERATION`, `ADAPTER_DISPOSED` | `TICKET_REVOKED` | `BLOCKED` |
| `CANCELLED` | `PROCESSING_CANCELLED`, `PROCESSING_TIMEOUT` | `EGRESS_ABORTED_PRE_ADMISSION` | `BLOCKED` |
| `DISPATCH_REJECTED` | `DUPLICATE_OBSERVATION_ID`, `OBSERVATION_LIMIT_REACHED`, `DISPATCH_REJECTED`, `INVALID_DISPATCH_CAPABILITY` | `TICKET_EXPIRED`, `TICKET_ALREADY_CONSUMED`, `DESTINATION_NOT_ALLOWED` | `BLOCKED` |
| `TRANSPORT_FAILED` | `SINK_ERROR` (synthetic only) | `EGRESS_TLS_FAILED`, `EGRESS_HTTP_ERROR`, `EGRESS_TIMEOUT_UNCERTAIN`, `RESPONSE_VALIDATION_FAILED` | `BLOCKED` / `UNCERTAIN` |
