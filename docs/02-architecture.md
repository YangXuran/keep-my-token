# `keep-my-token` (`kpt`) Architecture Design

This document describes the architecture of `keep-my-token` (`kpt`): a cross-platform (Linux / macOS / Windows) zero-leak credential manager featuring dual-tier execution isolation, pre-authenticated shared SSH sessions, dual-layer Login Quirk Skills, memory-only vault unlock, and tamper-proof HMAC in-chat approvals.

---

## 1. High-Level Architecture

`kpt` ships as a **single static Go binary** (`CGO_ENABLED=0`) with strict separation between the plaintext discovery catalog, encrypted secret storage, and reusable Quirk Skill playbooks:

```mermaid
flowchart LR
    Agent["Any Global AI Agent<br/>(CLI / Skill / MCP)"] -->|"1. kpt search / info"| Catalog[("Catalog & Quirk Store<br/>(~/.kpt/catalog.yaml + quirks/)")]
    Agent -->|"2. Execute by Security Tier"| CLI["kpt CLI (Go Single Binary)"]

    CLI -->|"Standard Tier (env)"| Mode1["Env Runner<br/>kpt run -i X -- cmd"]
    CLI -->|"High Tier (session)"| Mode2["Pre-Authenticated Session<br/>kpt session open -i Y"]

    Mode1 -->|"Fetch secret"| Vault[("Cross-Platform Vault<br/>OS Keyring / Memory-Unlocked AES-256-GCM")]
    Mode2 -->|"One-Time IPC Ticket"| Vault

    Mode1 -->|"Child Env + Stream Scrubbing"| Out1["Redacted stdout / stderr"]
    Mode2 -->|"Out-of-Band Login + Memory Wipe"| Mux["Shared Session Backend<br/>Linux/macOS: tmux<br/>Windows/Minimal: Builtin Daemon"]
    Mux -->|"Session Handle + Quirk Notes"| Agent
```

---

## 2. Dual-Tier Execution Isolation

### 2.1 Standard Tier (`tier: standard`, `mode: env`)
Used for API tokens and routine service credentials:
- **Invocation**: `kpt run -i <id> -- <command> [args...]`
- **Protections**:
  1. **Process-scoped injection**: Secrets are injected only into the child process `env` (never exported to the parent shell or passed via CLI arguments).
  2. **Blocked dump commands**: Rejects `env`, `printenv`, `set`, `export` by default, and enforces optional per-credential `allowed_bins`.
  3. **Chunk-boundary streaming redaction**: Wraps child `stdout` and `stderr` in a sliding-window stream scrubber that redacts raw, trimmed, Base64, and URL-encoded forms of injected secrets even when split across write chunks.

### 2.2 High-Security Tier (`tier: high`, `mode: session`)
Used for SSH passwords, private keys, and interactive bastion hosts. Refuses env export entirely.

#### Ticketed Zero-Leak Auth Handoff
To avoid leaking passwords in `ps aux` or `tmux` history (unlike `sshpass`), `kpt` uses an ephemeral loopback **Ticket Broker**:

```mermaid
sequenceDiagram
    participant Agent as "AI Agent"
    participant KPT as "kpt CLI (Ticket Broker)"
    participant Driver as "kpt _auth-driver (inside tmux / daemon)"
    participant Remote as "Target SSH / Bastion"

    Agent->>KPT: 1. kpt session open --id prod-bastion
    KPT->>KPT: Mint single-use 32-byte IPC ticket
    KPT->>Driver: 2. Spawn tmux window or detached daemon with --ticket only
    Driver->>KPT: 3. Redeem ticket once over 127.0.0.1 -> receive recipe & secrets
    Driver->>Remote: 4. Complete SSH auth + Quirk expect/send login steps
    Note over Driver: 5. Wipe secrets from RAM -> clear tmux history
    KPT-->>Agent: 6. Return session handle + Quirk Skill notes
    Agent->>Driver: 7. Run commands via kpt session exec / read
```

- **Human-in-the-Loop Observation**: When running on the `tmux` backend (dedicated socket `tmux -L kpt`), humans can attach live via `kpt session attach --id <id>` at any time to observe or take over the terminal.
- **Cross-Platform Parity**: On Windows or minimal Linux hosts without `tmux`, `kpt` automatically falls back to its built-in background SSH session daemon exposing the exact same `kpt session exec / read / list / close` interface.

---

## 3. Storage Security & Offline Malware Defense

| Platform | Default Backend | Offline Scan Resistance |
| :--- | :--- | :--- |
| **macOS** | macOS Keychain (`os-keyring`) | Protected by OS Keychain ACLs |
| **Windows** | Windows Credential Manager (`wincred`) | Protected by OS DPAPI |
| **Linux / Headless / `KPT_VAULT_BACKEND=file`** | `AES-256-GCM + Argon2id` (`~/.kpt/vault.enc`) | **Zero `.vault.key` on disk by default** |

In file mode, `kpt` requires **`kpt unlock --ttl 12h`** to hold the master passphrase strictly inside a detached `_key-agent` process in RAM (transferred once over an anonymous stdin pipe). All vault encrypt/decrypt operations execute inside `_key-agent` so the master key never touches disk or leaves RAM. Running `kpt lock` or letting TTL expire wipes memory immediately.

---

## 4. Dual-Layer Quirk Skill System (`~/.kpt/quirks/`)

```text
~/.kpt/
├── catalog.yaml            # Non-sensitive credential metadata
├── profiles.yaml           # Static RBAC profiles
├── leases.json             # Active approval leases & anti-replay cache
├── vault.enc               # Encrypted secret vault (file backend)
└── quirks/                 # Safe to version-control / sync (never holds secrets)
    ├── prod-bastion.yaml   # Machine-executable SSH/bastion login recipe
    └── prod-bastion.md     # Agent-facing Markdown environment pitfall guide
```

- **Login Recipe (`.yaml`)**: Supports `prefer_keyboard_interactive`, `legacy_kex_algorithms`, regex-based `login_steps` (`expect` / `send` with `{{secret:slot}}` placeholders), and `post_login_init` commands.
- **Agent Quirk Notes (`.md`)**: Automatically printed on `kpt info` and `kpt session open`. Agents can record newly discovered environment quirks via `kpt quirk note <id> "..."`, which runs through the secret redactor before writing to disk.

---

## 5. Tamper-Proof In-Chat Approval (HMAC-SHA256)

Credentials marked `require_approval: true` require an active lease before `kpt run`, `kpt session open`, or `kpt session exec` will proceed:

1. **Cryptographic Binding**:
   $$\text{code} = \text{Truncate}_{6}(\text{HMAC-SHA256}(K_{\text{master}}, \lfloor t / 30 \rfloor \mathbin{\|} \text{"|"} \mathbin{\|} \text{cred\_id} \mathbin{\|} \text{"|"} \mathbin{\|} \text{grant}))$$
   Tokens take the form `<grant>-<6digits>` (e.g., `15m-482913` or `1x-519042`).
2. **Security Guarantees**:
   - **No TTL spoofing**: Altering `15m` to `2h` invalidates the HMAC signature.
   - **No target bait-and-switch**: Using a token signed for `dev-db` on `prod-db` fails verification.
   - **Single-use anti-replay**: Each consumed `(step, cred_id, grant, code)` tuple is recorded and rejected if replayed.
3. **Offline iPhone PWA Signer**:
   - Embedded directly in the `kpt` binary (`internal/approval/web/signer.html`) with a pure-JS `HMAC-SHA256` implementation matching Go byte-for-byte. Works offline in iPhone Safari after **Add to Home Screen** with no native iOS app required.
