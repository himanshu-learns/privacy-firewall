# 03 — Trust Boundaries and Process Isolation

| Field | Value |
|---|---|
| Spec ID | `PF2A-03` |
| Version | `0.4.0-draft.1` |
| Status | Architecture Draft — Documentation Only |
| Implementation Status | `[PROPOSED Phase 2]` (v0.3 Phase 1.1 is single-realm in-process) |

---

## 1. Trust Boundary Matrix (`PF2A-TB-01`)

| Boundary | Component / Zone | Trust Level | Key Security Assumption | Failure / Compromise Impact |
|---|---|---|---|---|
| **TB0** | Host OS, Kernel, Hardware, Runtime (Node/OS/Browser Engine) | **Trusted Computing Base (TCB)** | Enforces process memory separation, IPC peer credentials, filesystem/key ACLs, CSPRNG, monotonic clock, and outbound firewall rules. | Total bypass of application-level privacy controls (out of scope for pure software defense). |
| **TB1** | CUA Provider | **Untrusted** | None. May send malformed, oversized, spoofed, mismatched, replayed, or adversarial payloads. | Can falsify observations or DoS its own capture channel; **must not** bypass Broker or reach Model Egress directly. |
| **TB2** | Provider Connector Process | **Limited Trust** | Translates provider formats to `CuaCaptureEnvelope`. Cannot be trusted to enforce privacy policy or verify sanitization. | Treated as potentially compromised by provider input; restricted to Broker Capture Ingress IPC endpoint only. |
| **TB3** | Privacy Enforcement Broker Process | **Trusted Security Boundary** | Runs audited gateway code (`processUnifiedObservation()`), owns `SessionGenerationRegistry`, policy snapshots, replay state, and dispatch ticket secret/state. | Compromise defeats redaction and authorization; minimal dependency surface and hardened runtime required. |
| **TB4** | Canonical Sanitized Artifact Interface (IPC) | **Verified Only After Validation** | Carried over authenticated IPC; Egress verifies schema, size, PNG digest, and redeems Broker-owned dispatch ticket atomically. | Tampered payload or stale/forged ticket must be rejected fail-closed at Egress. |
| **TB5** | Model Egress Service Process | **Trusted Outbound Gate** | Sole holder of approved destination allowlist, TLS config, and external model API credentials. Enforces atomic ticket redemption before transmission. | Compromise could leak sanitized observations or send unauthorized requests to allowlisted/external destinations. |
| **TB6** | External AI Model / Vendor API | **Untrusted External Recipient** | May retain transmitted sanitized data per vendor policy; may emit prompt-injected, malformed, or malicious action proposals. | Cannot receive raw observations if TB3/TB5 hold; outputs cannot trigger actions directly. |
| **TB7** | Action Authorization & Execution Subsystem `[FUTURE Phase 2D]` | **Privileged, Separately Controlled** | Default-deny policy, separate credentials/IPC from observation path, explicit human approvals for sensitive actions. | Observation verification grants zero authority across TB7. |
| **TB8** | UI Client Process | **Limited Trust (Display/Approval)** | Displays safe summaries only; never receives model API credentials or raw observation egress route. | Compromised UI must not silently export raw captures to external hosts. |

---

## 2. Process Topology & Isolation Architecture (`PF2A-TB-02`)

```mermaid
flowchart LR
    subgraph OS["Host TCB (TB0) — Process Separation + Egress Firewall"]
        P["Provider / Connector Process<br/>(TB1/TB2)<br/>Network: No Model API Route"]
        B["Privacy Broker Process<br/>(TB3)<br/>Network: Loopback/IPC Only<br/>(Zero External Egress)"]
        E["Model Egress Process<br/>(TB5)<br/>Network: Allowlisted TLS Model APIs Only"]
        U["UI Client Process<br/>(TB8)<br/>Network: Local IPC Only"]
        A["Action Broker / Executor<br/>(TB7 - Future Phase 2D)"]
    end
    M["External AI Model API<br/>(TB6)"]

    P -->|"Auth IPC #1: CaptureEnvelope"| B
    B -->|"Auth IPC #2: SanitizedArtifact + Ticket"| E
    E -->|"Auth IPC #3: Atomic Ticket Redeem"| B
    E -->|"TLS 1.3 (Allowlist)"| M
    U <-->|"Auth IPC #4: Safe Status / Pause / Approvals"| B
    B -.->|"Untrusted Parsed Proposal (Phase 2D)"| A
```

### Mandatory Isolation Rules
1. **Least-privilege OS accounts / containers:** Each process runs under a distinct UID/SID or container security context so one process cannot read another process's memory, `/proc` environment, IPC socket, or key material.
2. **Broker has ZERO external network access:** The Privacy Enforcement Broker (`TB3`) performs OCR and sanitization locally using bundled assets and must be blocked from external network egress at the OS/container firewall level.
3. **Provider has NO model-API network path:** `TB1`/`TB2` must not possess model API keys, TLS client certs for `TB6`, or firewall permission to contact model endpoints.
4. **No shared mutable memory:** Cross-process payloads are serialized and parsed defensively into fresh canonical structures (`07-ipc-and-dispatch-ticket.md`).
5. **No test helpers in production Broker builds:** `P11-AUD-01` remediation guarantees test override factories (`__createAdapterWithInternalTestOverrides`, `testing.ts`) are absent from Broker/Egress builds.

---

## 3. Why Same-Realm Browser SPA Isolation Is Insufficient (`PF2A-TB-03`)

The v0.3 Phase 1.1 implementation runs as a single-origin browser SPA. Its `WeakMap` capabilities, `#private` class fields, `Object.freeze()` snapshots, and restricted `index.ts` barrels provide strong **accidental-misuse and API-boundary defense** within cooperative code, **but they are NOT a hard security boundary** against a malicious dependency, compromised provider adapter, or XSS payload in the same JS realm:

1. **Direct network bypass (`fetch` / `XMLHttpRequest` / `WebSocket` / `navigator.sendBeacon`):** Any script running in the same origin can invoke global `fetch()` directly with raw canvas pixels, `File`/`Blob` handles, or DOM text — completely bypassing `processUnifiedObservation()`, `SessionGenerationRegistry`, and `InMemoryModelDispatchSink`.
2. **No independent credential custody:** Any secret or model API token reachable by browser JS is readable by every same-origin script.
3. **Prototype & global hijacking:** Same-realm code can monkey-patch `Object.freeze`, `WeakMap.prototype.get`, `crypto.randomUUID`, `Blob.prototype.arrayBuffer`, or `InMemoryModelDispatchSink.prototype` before or during execution (`P11-AUD-03`).
4. **Shared DOM & memory access:** A compromised UI plugin or third-party script can scrape rendered canvases, `<img>` data URLs, React state, or accessibility trees directly from the browser heap.
5. **CSP is necessary but insufficient:** Even a strict `connect-src` CSP allows egress to the approved model endpoint if configured in the browser, meaning a malicious same-origin script could post *raw* screenshots directly to the allowlisted model URL.

Therefore, real Phase 2 provider integration **requires** moving the Broker (`TB3`) and Model Egress (`TB5`) into isolated OS processes or separate authenticated services outside the browser/provider execution realm (`ADR-2A-07`).

---

## 4. IPC / Transport Mechanism Comparison (`PF2A-TB-04`)

Selection of one primary option is tracked as **`OPEN-2A-01`** (required before Gate G0).

| Criterion | Separate OS Processes + Unix Domain Sockets (Linux/macOS) | Windows Named Pipes | Distributed Authenticated Services + mTLS |
|---|---|---|---|
| **Primary Fit** | Local desktop CUA agent on Linux/macOS | Local desktop CUA agent on Windows | Server/containerized or multi-host deployments |
| **Peer Identity Authentication** | OS kernel-enforced `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS) UID/GID/PID check + socket file mode `0600` in private dir `0700` | Windows DACL/SID security descriptor, `PIPE_REJECT_REMOTE_CLIENTS`, impersonation/token SID check (`GetNamedPipeClientProcessId`) | Mutual TLS 1.3 with short-lived per-service X.509 client certs (e.g., SPIFFE/SPIRE or private CA) |
| **Confidentiality / Integrity** | Kernel memory copy; no network stack exposure | Kernel pipe buffer; block remote SMB clients explicitly | TLS 1.3 AEAD encryption + certificate pinning/CA verification |
| **Monotonic Clock Sharing** | Same host kernel monotonic clock (`CLOCK_MONOTONIC`) — **valid** for Broker TTL checks | Same host monotonic counter (`QueryPerformanceCounter` / `GetTickCount64`) — **valid** for Broker TTL checks | **Separate host clocks — MUST NOT compare monotonic values across hosts.** Broker must validate TTL strictly on its own clock. |
| **Network Isolation Enforcement** | Strong via OS firewall / namespaces / seccomp / macOS Sandbox | Strong via Windows Firewall / AppContainer / Restricted Token | Strong via Kubernetes NetworkPolicy / VPC Security Groups / service mesh |
| **Replay / Spoof Resistance** | Kernel-authenticated local peer + Broker single-use ticket | Kernel-authenticated local peer + Broker single-use ticket | mTLS identity + Broker single-use ticket + nonce/anti-replay |
| **Operational Complexity** | Low–Moderate (no PKI required locally) | Low–Moderate (platform-specific Win32 ACL handling) | High (CA rotation, cert revocation, clock skew, network failures) |
| **Key Risk / Pitfall** | World-writable `/tmp` socket path, symlink races, missing peer-UID verification | Default permissive pipe DACL allowing cross-user access; remote pipe access if flag omitted | Split-brain ticket state, network partition during redemption, cross-host clock drift |

**Architectural Requirement (`PF2A-TB-05`):** Whichever IPC transport is chosen under `OPEN-2A-01`, **every** IPC channel MUST enforce:
1. Authenticated peer identity (reject anonymous or unexpected UID/SID/cert CN/SAN).
2. Explicit message length prefix and hard maximum frame size before JSON/binary decoding.
3. Strict message-type allowlist per channel (e.g., Provider Connector cannot invoke ticket-redemption RPC; UI cannot invoke capture-ingress RPC).
4. Zero trust in caller-claimed role strings inside the message body.

---

## 5. Trusted Computing Base (TCB) & Host Compromise Limitations

Privacy Firewall relies on the following **explicit TCB assumptions**:
- The host OS kernel enforces process isolation, filesystem/pipe ACLs, memory protection, and egress firewall rules faithfully.
- The Broker and Model Egress binaries/bundles are loaded from verified, integrity-checked locations and are not tampered with at runtime.
- `globalThis.crypto` / OS CSPRNG provides cryptographically strong entropy.

**Explicit Non-Guarantees (Host Compromise):**
- A root/SYSTEM/administrator attacker, malicious kernel module, debugger attached to `TB3`/`TB5`, or compromised VM hypervisor can inspect raw screenshots, extract model API keys, forge tickets, or bypass Privacy Firewall completely.
- Ordinary JavaScript/TypeScript runtimes cannot guarantee secure zeroization of sensitive strings or buffers in garbage-collected memory (`Buffer`/`Uint8Array` overwrite reduces exposure window but does not eliminate copies in JS engines, IPC buffers, or swap).
