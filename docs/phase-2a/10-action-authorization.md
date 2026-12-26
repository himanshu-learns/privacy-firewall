# 10 — Action Authorization Subsystem (Phase 2D — Design Only)

| Field | Value |
|---|---|
| Spec ID | `PF2A-10` |
| Version | `0.4.0-draft.1` |
| Status | **Design Only — NOT Included in Phase 2B / NOT Implemented** |
| Security Principle | `ADR-2A-09` — Observation verification grants **ZERO** permission to execute computer actions |

---

## 1. Purpose and Strict Separation (`PF2A-ACT-01`)

A `VERIFIED` sanitized observation means **only** that Privacy Firewall verified the outbound observation channels before dispatch to an AI model. It **MUST NEVER** authorize:
- Mouse clicks, drags, scrolls, or window focus changes.
- Keyboard typing, hotkeys, or clipboard reads/writes.
- Navigation to URLs or launching/killing processes.
- Filesystem reads, writes, or deletions.
- Credential autofill or privileged OS API calls.

The Action Authorization Subsystem operates as a **completely separate subsystem (`TB7`)** with its own policy engine, its own authorization tokens, its own IPC boundary, and its own isolated executor process.

---

## 2. Architecture Flow (`[FUTURE Phase 2D]`)

```mermaid
flowchart LR
    MOD["External AI Model (TB6)<br/>Untrusted"] -->|"Untrusted Response"| RSP["Response Validation Parser (TB5)<br/>Strict Byte/Depth/Time Bounds"]
    RSP -->|"Candidate Text / Proposal Only"| APP["Action Proposal Parser (TB7)<br/>Strict Schema Allowlist"]
    APP --> APE["Action Policy Engine (TB7)<br/>DEFAULT DENY"]
    APE -->|"DENY"| DENY["Reject + Safe Audit Log"]
    APE -->|"REQUIRE_APPROVAL"| UI["Human Approval UI (TB8)<br/>Displays Exact Scope & Target"]
    APE -->|"ALLOW_WITH_LIMITS<br/>(narrow pre-approved only)"| AAB["Action Authorization Broker (TB7)<br/>Single-Use, Short-Lived, Session-Bound Token"]
    UI -->|"Explicit Approve / Deny"| AAB
    AAB -->|"Auth IPC + Action Token"| EXE["Isolated CUA Action Executor (TB7)<br/>Rate-Limited, Scoped, Kill-Switch"]
    AAB --> ALOG["Safe Action Audit Log"]
    EXE --> ALOG
```

---

## 3. Action Proposal Schema (`PF2A-ACT-02`)

Every model-proposed action is parsed strictly as untrusted data against a closed allowlist schema (no arbitrary shell commands, scripts, eval strings, or free-form API calls):

```ts
// Conceptual Phase 2D schema (design only — NOT implemented)
interface ActionProposal {
  readonly schemaVersion: 'v0.4-action-proposal';
  readonly proposalId: string;           // Broker-assigned canonical lowercase UUIDv4
  readonly sessionId: string;            // Bound to active CUA session
  readonly sourceObservationId: string;  // Observation context (informational only; NOT authority)
  readonly actionType:                   // Closed enum; unknown types denied immediately
    | 'CLICK'
    | 'DOUBLE_CLICK'
    | 'TYPE_TEXT'
    | 'KEY_PRESS'
    | 'SCROLL'
    | 'WAIT';
  readonly target: {
    readonly appScopeId: string;         // Approved application/window scope identifier
    readonly domainScopeId?: string;     // Approved domain allowlist ID (for browser actions)
    readonly coordinates?: { readonly x: number; readonly y: number }; // Bounded integer viewport coords
  };
  readonly parameters: {
    // Action-specific strict allowlist (e.g., bounded text length, allowed key enum)
    readonly maxLength?: number;
    readonly textRef?: string;           // Never auto-inject passwords/secrets
  };
  readonly proposedAtUtc: string;
}
```

- Unknown `actionType`, extra properties, accessor traps, symbols, out-of-bounds coordinates, or unapproved `appScopeId` / `domainScopeId` **MUST** fail closed (`DENY`).

---

## 4. Default-Deny Policy Engine (`PF2A-ACT-03`)

Every proposal evaluates to exactly one verdict:

| Verdict | Meaning |
|---|---|
| **`DENY` *(Default)*** | Action blocked immediately; logged safely; zero executor call. |
| **`MANUAL_APPROVAL`** | Held pending explicit, affirmative human confirmation showing the exact action type, target app/domain scope, and risk summary. Timeouts default to `DENY` (never auto-approve). |
| **`ALLOW_WITH_LIMITS`** | Permitted **only** for explicitly pre-configured, low-risk, reversible actions inside a narrow allowlisted app/domain/rate budget. |

### Mandatory Policy Dimensions
1. **Allowed action types:** e.g., read-only navigation/scroll vs. typing/submitting forms.
2. **Restricted application/window scope:** Action executes only when the foreground target matches the authorized `appScopeId` (re-checked immediately before execution to prevent focus-stealing races).
3. **Allowed domains:** Browser actions restricted to exact allowlisted origins (no wildcards, no file://, no internal admin panels).
4. **Restricted filesystem access:** Filesystem writes, deletions, uploads, and downloads are **denied by default** and require explicit separate approval/controls.
5. **Rate & blast-radius limits:** Max actions per minute, max consecutive failed actions, max text length per input event.
6. **Secret/sensitive field protection:** Block automated typing/submission into password, payment, or OTP/MFA controls unless explicitly approved step-by-step.

---

## 5. Authorization Tokens, Expiration, Replay & Session Binding (`PF2A-ACT-04`)

1. **Separate credentials & tokens:** Observation dispatch tickets (`07-ipc-and-dispatch-ticket.md`) MUST NOT be accepted by the Action Executor. Action Authorization Brokers mint distinct **Action Authorization Tokens** bound to `{ proposalId, sessionId, appScopeId, actionHash, expiresAtMonotonic }`.
2. **Short-lived & single-use:** Each approved action executes at most once; duplicate/replayed action tokens fail closed.
3. **Session-bound & revoked on invalidation:** Logout, session rotation, policy change, app switch, or Emergency Pause immediately revokes all pending approvals and unexecuted action tokens.
4. **No chained privilege:** One approved click does not authorize subsequent typing, form submission, or navigation.

---

## 6. Emergency Pause / Kill Switch (`PF2A-ACT-05`)

- A dedicated, OS-accessible emergency pause/disable control (e.g., global hotkey + UI button) bypasses the AI model entirely.
- Triggering Emergency Pause **MUST**:
  1. Immediately halt new action execution inside the isolated Executor process.
  2. Revoke all pending `MANUAL_APPROVAL` prompts and unconsumed action tokens.
  3. Invalidate the active session in `SessionGenerationRegistry` and revoke unconsumed observation dispatch tickets.
  4. Require explicit manual user re-enablement — **never** auto-resume on timeout or model request.

---

## 7. Action Audit Records (`PF2A-ACT-06`)

Apply the same privacy-safe allowlist rules from `09-logging-and-data-retention.md`:
- **Permitted:** `eventTimeUtc`, `event`, `sessionId`, `proposalId`, `sourceObservationId`, `actionType`, `appScopeId`, `domainScopeId`, `verdict` (`DENY`/`MANUAL_APPROVAL`/`ALLOW_WITH_LIMITS`), `approverType` (`HUMAN`/`POLICY`), `outcome`, `reasonCode`, `durationMs`.
- **Prohibited:** Typed text content (may contain passwords/messages), raw URLs/queries, window titles, screenshots, raw model prompts/responses, or raw exceptions.

---

## 8. Executor Isolation (`PF2A-ACT-07`)

- Action Executor (`TB7`) runs in a **separate OS process** with minimal privileges scoped to authorized target applications/windows.
- It accepts commands **exclusively** from the Action Authorization Broker (`TB7`) over authenticated IPC — never directly from the AI Model (`TB6`), Model Egress (`TB5`), Provider Connector (`TB2`), or UI (`TB8`).
- Executor verifies target foreground window identity immediately prior to synthesizing OS input; mismatch aborts execution fail-closed.
