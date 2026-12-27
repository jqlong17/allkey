---
name: allkey
description: AI-blind secret, API key, SSH, VPN, and dev credential manager (CLI & MCP). Use whenever a task needs API keys, cloud tokens, deployment credentials, new-machine environment setup, or migrating plaintext secrets from Apple Notes or local notes—without ever asking the user to paste plaintext secrets or passwords into chat.
---

# `allkey` — AI-Blind Secret & Credential Workflow

`allkey` stores API keys, cloud tokens, SSH keys, WireGuard configs, proxy subscriptions, and Apple `.p8` files in a single standard `age`-encrypted vault (`vault.age`). It is built so AI agents can **use** credentials and **organize** messy notes while **never seeing a single character of plaintext**.

## Hard Rules (Always Enforce)

1. **Never ask the user to paste plaintext API keys, tokens, private keys, or their master passphrase into chat.**
2. **Never print, echo, `cat`, Base64-encode, Hex-encode, or exfiltrate secret values** inside `allkey run` or any shell command.
3. **Never invoke `allkey exec`, `allkey copy`, `allkey reveal`, or `allkey ui`** — those commands are strictly for trusted human local terminals (and non-TTY calls intentionally fail closed with `tty_required`). AI agents must **always** use `allkey run` (with real-time output redaction).
4. **Never write raw secrets into repository files, logs, or unencrypted `.env` files.**
5. **Never attempt to bypass interactive terminal confirmation** when restoring local config files (`allkey apply`).
6. Leave `allkey recovery` to the human in their own trusted terminal. Never capture a recovery code or run recovery through an agent-controlled terminal.
7. **When the vault is locked (`vault_locked`), never collect the master passphrase in chat or via argv/stdin/env.** Either start the bounded local interactive unlock flow below or ask the user to run it in their own local terminal.

---

## 1. Check Available Credentials First (Zero Plaintext)

Whenever a task requires an API key, cloud token, or deployment credential, inspect vault metadata first instead of asking the user:

- **Via MCP (preferred if connected)**: call `allkey_list` (optionally with `preset` and/or `query`), `allkey_presets`, or `allkey_scan`.
- **Via CLI**:
  ```bash
  allkey list --json
  allkey list --preset cloudflare --json
  allkey list -q "billing@example.com" --json
  allkey show <ENTRY_NAME> --json
  allkey presets --json
  allkey scan --json
  ```

### If the vault is locked or a key is missing

- **Vault locked (`vault_locked`)**: MCP tools never prompt by themselves. When a local interactive path is available, proactively initiate the device/desktop authorization instead of stopping at `vault_locked`; the OS dialog is the user's approval boundary.
  1. **Local terminal with an enrolled device** (`allkey device status --json` reports `enrolled`): run `allkey unlock --device --ttl 900`. Complete Mac verification or Windows Hello; on success the session is shared with MCP, so retry `allkey list --json` / `allkey_list`. If not enrolled, ask the user to run `allkey unlock` (and optionally `allkey device enroll`) in their own local terminal.
  2. **Local desktop but no usable TTY for device unlock**: open the native authorization dialog with a harmless command, e.g. `allkey run --prompt gui -k <KNOWN_ENTRY> -- true` (Windows: `cmd /c exit 0`). Use `--prompt gui` to request a desktop dialog even on a PTY without device enrollment. Ask the user to select 15-minute sharing only if they want MCP access. On Linux, GNOME offers a checkbox and Qt or GTK 2 offers a separate button before the password prompt. Without sharing, approval covers only that `run` child and MCP stays locked. If no entry name is known, ask the user for an existing entry name first. Never invent one or use `--all` merely to unlock.
  3. **SSH, CI, headless, or no desktop prompt available**: surface `vault_locked` and ask the user to run `allkey unlock --device` (or `allkey unlock`) in their own local terminal, then retry.
  - Start this flow at most once per request. Respect cancellation and the 60-second timeout, never loop or auto-retry. `allkey set` / `allkey set-file` authorize only that single command; they do **not** create a session for MCP.
- **Key missing**: ask the user to store it directly in their own terminal using hidden input:
  ```bash
  allkey set <KEY_NAME> --preset <preset> --account "<user>" --url "<https://...>" --note "<short description>"
  # Or store non-sensitive account/URL info without a secret:
  allkey set <ENTRY_NAME> --no-secret --account "<user>" --url "<https://...>" --note "<short description>"
  # Or for multi-line private keys / config files:
  allkey set-file <ENTRY_NAME> --file <path> --target "<restore_path>" --preset <preset>
  ```
  Once they confirm it is stored, re-run `allkey list --json` / `allkey_list` and continue.

- **If the human wants to inspect, copy, or visually manage secrets themselves**: guide them to run `allkey ui` (human-only local `127.0.0.1` web console, starts locked by default, with zero-plaintext browsing, 30s clipboard auto-clear, and re-auth reveal), `allkey copy <NAME>`, or `allkey reveal <NAME>` in their own local interactive terminal, or `allkey exec` for trusted human-run interactive apps/daemons. Never launch or call `ui`, `copy`, `reveal`, or `exec` from an AI agent.

---

## 2. Blind Command Execution (`allkey run`)

Execute commands that need credentials by injecting secrets strictly in memory via `allkey run`. `allkey` passes the selected entries as environment variables to the child process and scrubs `stdout`/`stderr` in real time (plaintext, Base64, URL-encoded, and Hex variants become `[REDACTED:<NAME>]`).

```bash
# Inject specific keys by name
allkey run -k CLOUDFLARE_API_TOKEN -k CLOUDFLARE_ACCOUNT_ID -- npx wrangler deploy

# Inject all keys in a preset (proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev)
allkey run --preset ai -- python scripts/evaluate.py

# Combine multiple keys or presets
allkey run -k GITHUB_TOKEN --preset pkg -- npm publish
```

For a user-approved local desktop workflow, `allkey run --prompt auto` prefers Mac verification or Windows Hello for an enrolled vault after expiry. Otherwise it uses hidden terminal input or a desktop passphrase dialog for piped calls; `--prompt gui` forces the native dialog even with a TTY (useful when an agent needs to open the interactive unlock window described above). SSH requires an interactive terminal. Never request the master passphrase in chat or consume piped stdin. Allow 60 seconds for approval. Respect cancellation and timeout without automatic retries.

Leave device enrollment, revocation and the sharing choice to the user. Desktop approval covers one run by default. Sharing gives other calls by that OS user access to the entire vault for 15 minutes. `allkey lock` clears the session. `allkey device revoke` removes the binding.

Use `--non-interactive` for unattended launchers, including those with a PTY. It overrides prompt configuration. On `vault_locked`, follow the locked-vault flow in §1: initiate the local interactive unlock once when a local desktop or terminal is available; otherwise surface `vault_locked` and ask the user to unlock locally. Expiry does not invalidate an already running child's environment. Native MCP tools never open an allkey prompt themselves; a CLI `allkey unlock` or a shared `allkey run` authorization supplies their session. See the [authorization guide](./AUTHORIZATION.md#english).

> Run only trusted tools/scripts under `allkey run`. Do not run `env`, `printenv`, `echo $SECRET`, or inspection commands on injected secrets.

---

## 3. Three-Step Blind Notes Migration (Apple Notes / Local Notes)

When the user wants to organize or migrate plaintext keys from Apple Notes (macOS) or a local notes directory/file/clipboard into `allkey`, **never read raw note files directly**. Always use the 3-step blind workflow:

### Step 1 — List candidate notes (titles & candidate counts only)

- **MCP**: `allkey_notes_list` (optional `folder` or `dir`)
- **CLI**:
  ```bash
  allkey notes list --json
  # Cross-platform local directory alternative:
  allkey notes list --dir /path/to/notes --json
  ```

### Step 2 — Mask real secrets locally into `__SECRET_N__`

- **MCP**: `allkey_notes_mask` (`title`, `id`, `folder`, `dir`, `file`, or `clipboard: true`)
- **CLI**:
  ```bash
  allkey notes mask --title "keys" --json
  # Other supported sources: --id <ID> | --file <path> | --clipboard | --stdin
  ```

This extracts real secrets locally in `< 2ms`, encrypts them into a 15-minute `age` session file, and returns only a masked skeleton containing `__SECRET_1__`, `__SECRET_2__`, ... while preserving human context and normal URLs.

### Step 3 — Classify and commit locally

Read the masked skeleton, infer clean semantic `UPPER_SNAKE_CASE` names, appropriate presets (`ai`, `cloudflare`, `github`, `email`, `vpn`, `proxy`, `ssh`, `pkg`, `apple-dev`, `custom`), and concise human notes (never include secret values). Omit non-secret placeholders to skip them.

- **MCP**: `allkey_notes_commit` with `session_id` and `mapping`
- **CLI**:
  ```bash
  allkey notes commit --session <session_id> --mapping '[
    {"placeholder":"__SECRET_1__","name":"APP_DEEPSEEK_API_KEY","preset":"ai","note":"DeepSeek API key for app"},
    {"placeholder":"__SECRET_2__","name":"BLOG_CLOUDFLARE_API_TOKEN","preset":"cloudflare","note":"Cloudflare deploy token"}
  ]' --json
  ```

`allkey` re-hydrates the real secrets locally in memory, encrypts them into `vault.age` (triggering cloud Auto-Sync if configured), and securely deletes the temporary session file.

---

## 4. New Machine Environment Setup (`allkey cloud` + `allkey apply`)

When helping a user bootstrap a new macOS, Linux, or Windows machine:

1. Guide them to pull their encrypted vault and unlock it in their own terminal:
   ```bash
   allkey cloud icloud    # or: allkey cloud github / webdav / dir
   allkey unlock
   ```
2. Preview what will be restored safely (read-only):
   ```bash
   allkey apply all --dry-run --json
   ```
3. **Guide the user to run `allkey apply` in their own interactive terminal**:
   ```bash
   allkey apply all
   # Or a single preset:
   allkey apply ssh
   ```
   `allkey apply` intentionally enforces real-TTY human confirmation (`y`) and creates `.bak` backups with strict Unix permissions (`0600` / `0700`) so background agents can never silently dump secrets to disk.

---

## Available Zero-Plaintext MCP Tools (`allkey mcp`)

| Tool | Purpose (Strictly 0 Plaintext Output) |
| --- | --- |
| `allkey_list` | List vault entry metadata (`name`, `kind`, `has_secret`, `preset`, `account`, `url`, `note`, `updated_at`; supports `preset` & `query`) |
| `allkey_scan` | Inventory local credential paths and permissions without reading file contents |
| `allkey_presets` | Query the 8 built-in presets and standard environment variable templates |
| `allkey_notes_list` | List unlocked Apple Notes or local directory metadata with candidate secret counts |
| `allkey_notes_mask` | Locally replace secrets with `__SECRET_N__` placeholders in a 15-min encrypted session |
| `allkey_notes_commit` | Re-hydrate mapped placeholders locally into `vault.age` and wipe the temp session |
