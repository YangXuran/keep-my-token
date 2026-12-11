# keep-my-token (`kpt`)

A cross-platform, **zero-leak credential manager for global AI agents** (Linux / macOS / Windows, single static Go binary).

Keep raw API tokens, SSH passwords, and private keys **out of LLM context windows** while allowing any agent to discover credentials, execute authorized work, share pre-authenticated terminal sessions with humans, and record environment quirks.

## Key Features

1. **Dual-Tier Execution Isolation**:
   - **Standard Tier (`standard` / `env`)**: `kpt run -i <id> -- <cmd>` injects secrets exclusively into the child process environment, blocks env-dumping utilities (`env`, `printenv`), and applies chunk-boundary streaming redaction across `stdout`/`stderr` (raw, Base64, and URL-encoded forms).
   - **High-Security Tier (`high` / `session`)**: Designed for SSH passwords, private keys, and bastion hosts. Refuses env export; authenticates out-of-band via a one-time loopback IPC ticket, wipes secrets from memory, and hands over a **shared `tmux` session** (`kpt session attach` for live human observation/takeover) or a **built-in cross-platform session daemon** (seamless fallback on Windows and minimal Linux hosts without `tmux`).
2. **Tamper-Proof In-Chat Approvals (HMAC-SHA256 + Offline iPhone PWA)**:
   - Approval tokens cryptographically bind `30s_time_step | cred_id | grant` (e.g. `15m`, `1h`, or single-use `1x`) using HMAC-SHA256. Agents cannot stretch lease duration, swap target credentials, or replay a consumed token.
   - Embeds a standalone single-file offline iPhone PWA signer (pure-JS HMAC-SHA256, zero external dependencies). Run `kpt approval serve-signer` to open in iPhone Safari and **Add to Home Screen**.
3. **Offline Malware Resistance (Memory-Only Vault Unlock)**:
   - Uses OS native keyrings by default (macOS Keychain / Windows Credential Manager / Linux Secret Service).
   - In encrypted file mode (`KPT_VAULT_BACKEND=file` or headless Linux), `kpt` **never writes a `.vault.key` file to disk by default**. Run `kpt unlock --ttl 12h` once to hold the master passphrase strictly in RAM; run `kpt lock` (or let TTL expire) to wipe it immediately.
4. **Metadata / Secret Separation & Static RBAC Profiles**:
   - Plaintext metadata catalog (`~/.kpt/catalog.yaml`) enables fast agent discovery via `kpt search` / `kpt info` without exposing secret values.
   - Static RBAC profiles (`default`, `standard-only`, `readonly`, `ops`) govern which tiers/tags each agent profile may access (`KPT_PROFILE` or `--profile`).
5. **Dual-Layer Login Quirk Skill System**:
   - `~/.kpt/quirks/<id>.yaml`: Structured SSH login playbooks (legacy KEX/ciphers, keyboard-interactive auth, bastion `expect/send` menus, post-login init commands).
   - `~/.kpt/quirks/<id>.md`: Agent-facing Markdown pitfall notes automatically surfaced by `kpt info` and `kpt session open`, with auto-redacted note recording via `kpt quirk note`.

## Documentation & Roadmap

- [Problem Survey & Threat Model](docs/01-survey.md)
- [Architecture Design](docs/02-architecture.md)
- [TODO & Roadmap](TODO.md)
- [Global Agent Skill Template](skills/keep-my-token/SKILL.md)

## Quick Start

```bash
# Build local binary
make build

# Cross-compile static binaries for macOS / Linux / Windows
make build-all

# Install global Agent Skill (~/.agents/skills/keep-my-token/SKILL.md)
make install-skill
```

### 1. Standard-Tier Credentials (`env` mode)
```bash
./kpt add github-read --service github --tier standard --env-var GITHUB_TOKEN --tags "git,readonly" --desc "GitHub read-only API"
./kpt search github
./kpt run -i github-read -- curl -s -H "Authorization: Bearer \$GITHUB_TOKEN" https://api.github.com/user
```

### 2. High-Security SSH Credentials (`session` mode)
```bash
./kpt add prod-bastion --service ssh --tier high --tags "prod,ssh" --host 10.0.1.50:2222 --user ops --desc "Production bastion"
# Optional: store secondary secret slot (e.g. sudo password or key passphrase)
./kpt add prod-bastion --slot sudo_pass

# Open pre-authenticated shared session (uses tmux on Linux/macOS if available, builtin daemon otherwise)
./kpt session open --id prod-bastion
./kpt session exec --id prod-bastion "uptime && df -h"
# Humans can attach live to watch or take over (tmux backend)
./kpt session attach --id prod-bastion
./kpt session close --id prod-bastion
```

### 3. Tamper-Proof In-Chat Approvals & Offline iPhone PWA
```bash
# Initialize master approval HMAC key (64-char Hex, shown once)
./kpt approval init

# Serve embedded offline PWA over LAN -> open in iPhone Safari -> Add to Home Screen
./kpt approval serve-signer
# Or export standalone HTML: ./kpt approval export-signer -o kpt-signer.html

# Require human approval on sensitive credentials
./kpt add prod-db --tier high --require-approval --host 10.0.1.60 --user ops

# Agent receives APPROVAL_REQUIRED, asks human in chat for token (e.g. 15m-482913 or 1x-482913), then unlocks:
./kpt session open --id prod-db --approval 15m-482913
```

### 4. Memory-Only Vault Unlock (File Backend)
```bash
# Unlock encrypted file vault strictly in RAM (zero keyfile on disk)
./kpt unlock --ttl 12h

# Inspect backend and verify "Disk Keyfile: NONE"
./kpt vault status

# Wipe key from memory immediately
./kpt lock
```

### 5. Export and Import Credentials

```bash
# Source machine: export all credentials from the active backend
./kpt export credentials.kpt

# Or export selected credentials (repeat --id for each one)
./kpt export selected.kpt --id github-read --id prod-bastion

# Destination machine: restore into an unlocked file vault
export KPT_VAULT_BACKEND=file
./kpt unlock
./kpt import credentials.kpt
```

Use `KPT_VAULT_BACKEND=keyring` to select the native keyring on either machine.
When switching backends on the same machine, set `KPT_HOME` to a new directory
on the destination side so the source catalog does not conflict with the import.
The native keyring's credential namespace is shared across `KPT_HOME` directories
for the OS user.

The archive encrypts credential metadata, secret slots, and linked SSH recipes
and notes. It has its own passphrase, which `kpt` prompts for without echoing.
For automation, `--pass-stdin` reads it from standard input. Import merges into
the target and rejects conflicting credential IDs, secret keys, or quirk files.

The active profile applies to both commands. Credentials marked as requiring
human approval also need an active approval lease to export. During migration,
copy any custom `profiles.yaml` separately before importing and set up approval
signing on the destination. The archive carries each credential's approval
setting. Approval signing keys, active leases, and live sessions stay local.
