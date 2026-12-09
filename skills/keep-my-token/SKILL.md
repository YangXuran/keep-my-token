---
name: keep-my-token
description: Use `kmt` CLI to discover and use credentials without exposing raw tokens or SSH passwords into LLM context. Supports standard-tier env injection (`kmt run`), high-security pre-authenticated shared sessions (`kmt session`), and login/environment Quirk notes (`kmt quirk`).
---

# keep-my-token (`kmt`) Agent Usage Guide

When you need an API token, service credential, or SSH access to a remote host, **NEVER** ask the user to paste raw secrets into chat and **NEVER** try to read `~/.kmt/vault.enc` or print injected env vars.

## 1. Discover Credentials
Search by keyword, service name, or tag:
```bash
kmt search <keyword>
kmt info <id>
```
Always check `kmt info <id>` first to see its `tier`/`mode` and any recorded **Quirk Skill Notes**.

## 2. Standard-Tier Credentials (`mode: env`)
Wrap the command that needs the token with `kmt run`:
```bash
kmt run --id <id> -- <command> [args...]
# Multiple credentials:
kmt run -i <id1> -i <id2> -- python script.py
```
- The secret is injected only into the child process environment.
- Output is automatically redacted if anything accidentally echoes the secret.
- Do NOT run `env` / `printenv` inside `kmt run`.

## 3. High-Security Credentials (`mode: session`, e.g. SSH / Bastion)
Open a pre-authenticated shared session (uses `tmux` on Linux/macOS when available, or cross-platform builtin session on Windows/minimal hosts):
```bash
kmt session open --id <id>
kmt session exec --id <id> "uname -a && ls -la"
kmt session read --id <id> --lines 100
kmt session close --id <id>
```
- Authentication (including bastion menus and `login_steps` quirks) happens out-of-band; you never see passwords or private keys.
- Humans can attach live to a `tmux` session at any time via `kmt session attach --id <id>`.

## 4. Handling `APPROVAL_REQUIRED` (In-Chat HMAC Approval)
If a credential returns `APPROVAL_REQUIRED`:
1. Ask the human in chat for a signed approval token for that exact `cred_id` (e.g. `15m-XXXXXX` or `1x-XXXXXX`), explaining what you plan to do.
2. When the human replies with the token, pass it directly via `--approval <token>` on your retry command, or activate the lease first:
```bash
kmt approval grant --id <id> --token <grant-code>
```
- The token is cryptographically bound to both `cred_id` and lease duration/uses, and is single-use. Never modify the token string the human gives you.

## 5. Record Environment & Login Quirks
If you discover a non-obvious gotcha on a host or service (e.g., missing `jq`, custom paths, special shell init, bastion idle timeout), save it for future agents (never include raw secrets; `kmt` also auto-redacts):
```bash
kmt quirk note <id> "No jq installed; use python3 -m json.tool. Logs live in /data/logs."
```
