# TODO & Roadmap

## Phase 1: MVP (Completed)
- [x] Cross-platform metadata catalog (`~/.kmt/catalog.yaml`) with fuzzy search (`kmt search` / `kmt info`)
- [x] Static RBAC agent profiles (`default`, `standard-only`, `readonly`, `ops`)
- [x] Cross-platform secret storage: OS keyring (macOS Keychain / Windows Credential Manager / Linux Secret Service) + headless `AES-256-GCM + Argon2id` file fallback
- [x] Memory-only master key unlock (`kmt unlock` / `kmt lock` / `kmt vault status`): zero `.vault.key` on disk to prevent offline malware scanning, with configurable auto-lock TTL
- [x] Standard-tier `kmt run` env injection with blocked-command policy and chunk-boundary streaming secret redaction (raw / Base64 / URL-encoded)
- [x] High-security `kmt session` broker with one-time loopback IPC ticket handoff, pure-Go SSH driver, `tmux` shared session backend, and cross-platform builtin daemon fallback
- [x] Dual-layer Quirk Skill system (`~/.kmt/quirks/<id>.yaml` login recipes + `~/.kmt/quirks/<id>.md` auto-redacted agent notes)
- [x] Tamper-proof HMAC-SHA256 chat approval (`timeStep|cred_id|grant`) with time/use-limited leases (`15m`, `1x`, etc.), replay protection, and embedded single-file offline iPhone PWA signer
- [x] Global Agent Skill (`skills/keep-my-token/SKILL.md`) and 5-target static cross-compilation (`darwin/linux/windows`)

## Phase 2: Enhanced Security & Agent Integrations
- [ ] **MCP Server (`kmt mcp`)**: Expose `search_credentials`, `run_with_credential`, `session_open/exec/read/close`, `approval_grant`, and `quirk_note` directly over Model Context Protocol (`stdio`)
- [ ] **Brokered HTTP Request Mode (`kmt http`)**: Out-of-band HTTP request execution with strict `allowed_hosts` domain pinning so API keys never even enter child process memory
- [ ] **Strict SSH `known_hosts` Verification**: Verify host keys against `~/.ssh/known_hosts` by default, with explicit opt-in `insecure_ignore_host_key: true` per quirk recipe
- [ ] **Structured Audit Log (`~/.kmt/audit.jsonl`)**: Record timestamp, profile, credential ID, mode, approval lease ID, and exit status (never raw secrets) for every invocation

## Phase 3: Quirk Ecosystem & Multi-Host Workflows
- [ ] **SSH Jump Host (`ProxyJump`) & Local Port Forwarding**: Native multi-hop bastion support in `quirk/*.yaml` recipes
- [ ] **Interactive `kmt session attach` for Builtin Backend**: Raw TTY WebSocket/TCP bridge so Windows / non-tmux users can also interactively attach to builtin sessions
- [ ] **QR Code Terminal Output for `kmt approval init`**: Render scannable ASCII QR code in terminal to import master key into iPhone PWA signer without manual copy-paste
- [ ] **Out-of-Band Approval Webhook (Optional)**: Push approval challenge notifications to Feishu / Telegram / Slack / desktop notifications
- [ ] **CI/CD & Homebrew Tap**: GitHub Actions release workflow building signed binaries for macOS / Linux / Windows + `brew install` formula
