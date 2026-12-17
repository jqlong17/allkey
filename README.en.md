<p align="center">
  <img src="./assets/banner.jpg" alt="allkey — One-Stop AI-Blind Secret, VPN & Dev Credential CLI" width="100%" />
</p>

# allkey

<p align="center">
  <a href="./README.md">简体中文</a> | <strong>English</strong>
</p>

> **`allkey` — One-Stop AI-Blind Secret, VPN & Dev Credential CLI for macOS, Linux, and Windows.**  
> **Remember only 1 master passphrase.** Encrypt all API tokens and multi-line private config files (SSH / WireGuard / Clash subscriptions / Apple `.p8`) in a single standard **`age`** vault. **AI agents can run tools with your credentials without ever seeing plaintext**, and setting up a brand-new machine takes **10 seconds**.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](https://github.com/jqlong17/allkey/releases)
[![Encryption](https://img.shields.io/badge/Crypto-age%20(scrypt%20%2B%20ChaCha20--Poly1305)-10b981.svg)](https://age-encryption.org/)

---

## Still Storing Plaintext API Keys in Apple Notes? AI-Native Blind Migration + Cloud Sync (`v0.4.0`)

Real-world Apple Notes are messy and conversational: a single note named `key` might mix multi-line copy banners, console URLs, 4 different project-specific DeepSeek keys with colloquial notes, Tailscale tokens with expiry reminders, Zhipu `<hex>.<alnum>` keys, and unrelated web bookmarks.

Rigid regexes cannot invent accurate semantic names for 4 distinct project keys, yet sending raw notes to a cloud LLM would leak every secret. **`v0.4.0` introduces the AI-Native 3-step blind migration protocol (`allkey notes` CLI + native MCP tools):**

```
Local Secret Extraction (0 plaintext on disk)  ──▶  AI Semantic Naming & Triage  ──▶  Local Re-hydration & Auto-Sync
            allkey notes mask                         Sees only __SECRET_N__ + context          allkey notes commit
```

```bash
# Step 1) List unlocked Apple Notes (macOS JXA via osascript; use --dir on Linux/Windows) — strictly ZERO body output
allkey notes list --json
# -> [{ "id": "...", "title": "key", "folder": "Notes", "modified_at": "...", "candidate_count": 8 }]

# Step 2) Extract & mask secrets locally into __SECRET_1__, __SECRET_2__, ...
# Preserves ordinary URLs & human notes verbatim; encrypts the real map into ~/.cache/allkey/notes-mask-<id>.age (0600, 15m TTL)
allkey notes mask --title "key" --json
# Also supports --id <ID>, --file <path>, --clipboard, or --stdin

# Step 3) Host AI reads the masked skeleton, names each secret, skips unrelated bookmarks, and commits locally
# Decrypts session in memory -> writes real secrets into vault.age (triggers cloud Auto-Sync) -> securely wipes session .age file
allkey notes commit --session <session_id> --mapping '[
  {"placeholder":"__SECRET_1__","name":"POBBOT_CF_API_TOKEN","preset":"cloudflare","note":"pobbot API token"},
  {"placeholder":"__SECRET_3__","name":"DEEPSEEK_NOTTA_API_KEY","preset":"ai","note":"deepseek notta macOS"},
  {"placeholder":"__SECRET_4__","name":"DEEPSEEK_PAPERPOCKET_API_KEY","preset":"ai","note":"DeepSeek paperpocket"}
]' --json
```

> With `allkey mcp` connected, simply ask Claude Code / Antigravity / Codex: *"Migrate my Apple Note titled `key` into allkey"* — it chains `allkey_notes_list` → `allkey_notes_mask` → `allkey_notes_commit` automatically with **zero plaintext ever reaching the LLM**.

Prefer 100% offline migration without any AI? `v0.3.0`'s clipboard parser and zero-knowledge cloud sync work side by side:

```bash
# 1) Parse messy notes 100% locally & offline -> masked preview -> encrypt into vault.age (auto-clears clipboard!)
allkey paste --clipboard

# 2) Enable zero-knowledge end-to-end encrypted cloud sync with Auto-Sync (only age ciphertext ever leaves your device):
allkey cloud icloud                                                                # Native macOS iCloud Drive
# Or cross-platform private GitHub repo (<owner>/allkey-vault, strictly --private): allkey cloud github
# Or WebDAV (Jianguoyun / Nextcloud / Alist / Synology, zero C deps):
#   allkey cloud webdav --url https://dav.jianguoyun.com/dav/allkey/vault.age --user you@example.com
# Or any synced folder (OneDrive / Dropbox / Syncthing): allkey cloud dir ~/OneDrive/allkey

# 3) On a new computer, pull your encrypted vault.age and unlock everything with 1 master passphrase:
allkey cloud pull && allkey unlock
```

- **High-recall local Token Masker**: Detects `sk-`, `cfut_`, `re_`, `tskey-`, `ghp_`/`gho_`/`github_pat_`, `AIza`, `AKIA`, `hf_`, `npm_`, `pypi-`, `xox[baprs]-`, Zhipu `<24+hex>.<10+alnum>`, JWTs (`eyJ...`), and generic high-entropy secrets (length ≥ 16, Shannon entropy ≥ 3.25). Preserves ordinary URLs and file paths intact as AI context, masking only high-entropy URL query values (e.g. `?token=<secret>`).
- **Zero-knowledge cloud Auto-Sync**: Once configured, every `set`, `set-file`, `import`, `paste`, `notes commit`, or `rm` automatically pushes the updated encrypted `vault.age` to the cloud. When offline, local saves always succeed and print a gentle reminder to run `allkey cloud push` later.

---

## Why `allkey`?

Developers in the AI coding era face three recurring credential headaches:

1. **Pasting plaintext secrets into AI chats**: Asking Antigravity, Claude Code, or Codex to deploy Cloudflare Workers, call LLM APIs, or publish packages risks leaking raw tokens into conversation context or error stack traces.
2. **Scattered plaintext files everywhere**: `.env` files, SSH keys, WireGuard `.conf` tunnels, Clash subscriptions, `.npmrc`, and App Store Connect `.p8` keys end up scattered across disks and notes.
3. **Painful new-machine bootstrapping**: Every time you switch to a new Mac, Linux HomeLab server, or Windows workstation, reconfiguring proxy subscriptions, VPNs, SSH, GitHub, Cloudflare, and LLM keys eats half a day.

`allkey` solves all three in a **single zero-C-dependency pure Rust binary**:
- **Zero homegrown crypto + offline recovery**: Built 100% on the official Rust `age` crate (`scrypt` + `ChaCha20-Poly1305`) + `zeroize` memory scrubbing. Your entire vault is a single standard `~/.allkey/vault.age` file — decryptable anytime with upstream `age -d`. Run `allkey recovery` to generate a high-entropy offline recovery code (`AK-XXXX-...`) and `.recovery.age` emergency backup so you are never locked out.
- **AI-blind execution + anti-encoding sliding-window redactor (`v0.2.0`)**: `allkey run` decrypts required keys in memory, injects them into child env vars, and streams `stdout`/`stderr` through a **bounded 4KB sliding window** (cross-chunk boundary safe + `\r` progress-bar friendly), redacting plaintext, Standard Base64 (including `echo $KEY | base64`), URL-safe Base64, URL-encoded, and lower/upper Hex variants into `[REDACTED:<NAME>]`.
- **Real-TTY human confirmation guard on `apply` (`v0.2.0`)**: Non-`--dry-run` `allkey apply` requires a real interactive terminal (`stdin` & `stderr` TTY) and explicit `y`/`yes` human confirmation before writing credentials to disk, blocking rogue background AI agent subprocesses with `tty_confirmation_required` (`--yes` is only permitted in controlled CI when `ALLKEY_PASSPHRASE` is explicitly set).
- **Protocol-level AI-blind MCP server (`v0.4.0`)**: `allkey mcp` exposes only `allkey_list`, `allkey_scan`, `allkey_presets`, and the 3 blind-migration tools (`allkey_notes_list`, `allkey_notes_mask`, `allkey_notes_commit`), refusing any plaintext secret retrieval at the protocol layer.
- **Zero-disk OS / kernel-memory session caching (`v0.2.0`)**: `allkey init` auto-unlocks by default (`--no-unlock` to skip). `unlock` delegates to macOS `/usr/bin/security -i -X <hex>` Keychain (immune to quotes/backslashes/newlines), Windows PowerShell DPAPI, Linux `secret-tool`, or **Linux kernel-memory `keyctl`** (`keyctl padd ... @u` + `keyctl timeout` kernel auto-expiry, zero disk writes). Base64 disk fallback is disabled by default (opt-in via `--allow-file-cache` with a prominent warning) and legacy `session-*.json` caches are scrubbed automatically on `unlock`/`lock`.

---

## 8 Built-in AI-Era Presets

In addition to arbitrary custom secrets, `allkey` natively understands 8 high-frequency developer workflows (`scan`, `import`, and `apply`):

| # | Preset | Domain | Managed Credentials | What `allkey apply` Does |
| --- | --- | --- | --- | --- |
| 1 | `proxy` | **Proxy / Clash & Mihomo** | `CLASH_SUB_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, Mihomo `config.yaml` | Fetches subscription safely (`tun.enable: false` default) into `~/.config/mihomo/config.yaml` (`0600`) and writes `proxy.env` |
| 2 | `vpn` | **Home VPN & Mesh** | Multi-line WireGuard `.conf` files, `TS_AUTHKEY` (Tailscale) | Exports `.conf` (`0600`) for `wg-quick` or GUI clients; runs `tailscale up --authkey` without shell history |
| 3 | `ssh` | **SSH Keys & Config** | `~/.ssh/id_ed25519`, `.pub`, `~/.ssh/config` | Restores keys with `.bak` backups, enforcing `~/.ssh` (`0700`) and private keys (`0600`) |
| 4 | `ai` | **LLM & Agent CLIs** | `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `SILICONFLOW_API_KEY`, `DASHSCOPE_API_KEY`, `MOONSHOT_API_KEY` | Writes `~/.config/allkey/ai.env` (`0600`), or use zero-disk `allkey run --preset ai -- <cmd>` |
| 5 | `github` | **Git & `gh` CLI** | `GITHUB_TOKEN`, `GITHUB_USERNAME` | Updates `~/.git-credentials` (`0600`), sets `credential.helper store`, and pipes token into `gh auth login --with-token` via stdin |
| 6 | `cloudflare` | **Workers & Tunnel** | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_TUNNEL_TOKEN` | Writes `~/.config/cloudflare/env` (`0600`) or use `allkey run --preset cloudflare -- npx wrangler deploy` |
| 7 | `email` | **Email & Bot Webhooks** | `RESEND_API_KEY`, `SMTP_*`, Feishu / WeCom / Telegram webhooks | Writes `~/.config/allkey/email.env` (`0600`) or inject on demand with `allkey run` |
| 8 | `pkg` & `apple-dev` | **Packages & App Store** | `NPM_TOKEN`, `PYPI_TOKEN`, `HF_TOKEN`; `ASC_KEY_ID`, `ASC_ISSUER_ID`, multi-line `.p8` key files | Restores `~/.npmrc`, `~/.pypirc`, Hugging Face token, and `~/.appstoreconnect/private_keys/*.p8` (`0600`) |

---

## Installation

### Prebuilt Single Binaries (Recommended)

Download from [GitHub Releases](https://github.com/jqlong17/allkey/releases) (zero runtime dependencies):
- **Linux x86_64**: `allkey-linux-x86_64.tar.gz`
- **macOS Apple Silicon (ARM64)**: `allkey-macos-arm64.tar.gz`
- **Windows x86_64**: `allkey-windows-x86_64.zip`

```bash
tar -xzf allkey-macos-arm64.tar.gz
sudo mv allkey-macos-arm64 /usr/local/bin/allkey
allkey --version
```

### Build from Source

```bash
git clone https://github.com/jqlong17/allkey.git
cd allkey
cargo build --release --locked
sudo cp target/release/allkey /usr/local/bin/allkey
```

---

## 30-Second Quickstart

```bash
# 1. Initialize an age-encrypted vault (~/.allkey/vault.age; auto-unlocks by default!)
allkey init

# 2. Export an offline emergency recovery backup (recovery code is printed once, never saved to disk)
allkey recovery

# 3. Zero-leak scan of existing local credentials (never reads secret contents)
allkey scan --json

# 4. Import existing configs into the encrypted vault
allkey import ssh
allkey import github
allkey import npm
allkey import wireguard --file ~/.config/wireguard/wg-home.conf

# 5. Store secrets via hidden prompt or --stdin (no plaintext CLI args allowed)
allkey set OPENAI_API_KEY --preset ai --note "OpenAI / Codex primary"
allkey set CLOUDFLARE_API_TOKEN --preset cloudflare --note "Workers deploy"
allkey set-file ASC_P8_MAIN \
  --file ~/Downloads/AuthKey_EXAMPLE123.p8 \
  --target "~/.appstoreconnect/private_keys/AuthKey_EXAMPLE123.p8" \
  --preset apple-dev

# 6. AI-blind execution with real-time anti-encoding stdout/stderr redaction
allkey list --json
allkey run --preset cloudflare -- npx wrangler deploy

# 7. Sync encrypted vault.age across machines & bootstrap a new computer in 10s
allkey sync --dir ~/Sync/allkey
# On the new machine (interactive TTY confirmation required):
allkey unlock
allkey apply all --dry-run --json
allkey apply all
```

---

## CLI Reference (All Management/Query Commands Support `--json`)

- `allkey init [--vault <path>] [--force] [--no-unlock] [--ttl <secs>] [--json]`
- `allkey unlock [--ttl <secs>] [--allow-file-cache] [--json]` / `allkey lock [--json]`
- `allkey recovery [--out <path>] [--json]` — generate offline high-entropy recovery code (`AK-XXXX-...`) & export `<vault>.recovery.age`
- `allkey scan [--json]` — zero-leak local credential inventory
- `allkey set <NAME> [--preset <p>] [--note "<text>"] [--stdin] [--json]`
- `allkey set-file <NAME> --file <path> [--target <path>] [--preset <p>] [--mode <octal>] [--json]`
- `allkey import <ssh|github|npm|pypi|wireguard|apple-dev|proxy|notes> [--file <path>] [--clipboard] [--dry-run] [--yes] [--json]`
- `allkey paste [--clipboard] [--clear-clipboard] [--stdin] [--file <path>] [--dry-run] [--yes] [--json]` — shortcut for `allkey import notes` (offline Apple Notes migration with masked preview & clipboard auto-clear)
- `allkey notes list [--folder <name>] [--dir <path>] [--json]` — list unlocked Apple Notes (macOS JXA) or local notes folder with candidate counts (zero plaintext)
- `allkey notes mask [--title <title> | --id <id> | --file <path> | --clipboard | --stdin] [--json]` — locally extract secrets into `__SECRET_N__` placeholders and store the encrypted mapping in a 15-minute `0600` `.age` session file
- `allkey notes commit --session <id> (--mapping <json> | --mapping-file <path>) [--json]` — re-hydrate real secrets locally into `vault.age` (triggering cloud Auto-Sync) and securely destroy the temporary session file
- `allkey cloud <icloud|github|webdav|dir|push|pull|status|off> [--json]` — zero-knowledge encrypted cloud sync (iCloud Drive, strictly private GitHub repo, WebDAV, synced folder) with Auto-Sync
- `allkey list [--preset <p>] [--json]` — AI-safe metadata catalog (zero plaintext)
- `allkey presets [--json]`
- `allkey rm <NAME> [--json]`
- `allkey run [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]`
- `allkey apply [<preset>|all] [--dry-run] [--yes] [--json]`
- `allkey sync [--dir <path> | --git <repo> | --ssh <user@host:path>] [--json]`
- `allkey mcp` — native stdio JSON-RPC 2.0 MCP server (`allkey_list`, `allkey_scan`, `allkey_presets`, `allkey_notes_list`, `allkey_notes_mask`, `allkey_notes_commit` only)

---

## Native MCP Integration

Add to your AI coding host (Antigravity / Claude Code / Codex / Cursor):

```json
{
  "mcpServers": {
    "allkey": {
      "command": "allkey",
      "args": ["mcp"]
    }
  }
}
```

---

## Security Architecture & Honest Threat Model

### What `allkey` Protects Against
- **Encryption at rest & during sync + offline recovery**: Only a single standard `age` (`scrypt` + `ChaCha20-Poly1305`) ciphertext file ever touches disk or sync folders (Syncthing / iCloud / private Git / SSH). No lock-in: `age -d` recovers standard JSON anytime, and `allkey recovery` creates an offline emergency `.recovery.age` backup.
- **Accidental AI, encoding bypass, & rogue disk-dump leakage**: `list`, `scan`, and `mcp` never emit secret values; `set` refuses CLI value flags (protecting shell history and `ps`); `run` streams through a bounded 4KB sliding window that redacts plaintext, Standard/URL-safe Base64 (including `echo $KEY | base64`), URL-encoded, and lower/upper Hex variants; `apply` enforces real-TTY human confirmation to block rogue AI subprocesses from dumping credentials to disk.
- **Zero-disk session caching**: macOS Keychain uses `security -i -X <hex>`, Windows uses DPAPI, and Linux prefers `secret-tool` or kernel-memory `keyctl` (`keyctl timeout`). Base64 file caching is disabled by default and legacy session caches are scrubbed automatically.
- **Clobbering & loose permissions**: `apply` and `sync` always save `.bak.<timestamp>` before overwriting and enforce `0600` (and `0700` on `~/.ssh`) on Unix.

### What `allkey` Does NOT Protect Against
- **Compromised OS / root / same-UID malware**: While unlocked, processes running under the same user account may access the OS keychain / kernel `@u` keyring or inspect child process environments. Run `allkey lock` when stepping away on shared hosts.
- **Malicious child processes using custom obfuscation or direct network exfiltration**: Real-time redaction blocks plaintext plus common Base64 / URL / Hex encoding bypasses, but cannot stop a *malicious* binary from applying custom ciphers or sending env vars directly over the network. Only run trusted tools under `allkey run`.
- **Weak master passphrases**: `scrypt` slows brute-force attacks, but short dictionary passwords remain vulnerable. Use a strong multi-word passphrase and store an offline `allkey recovery` code safely.
- **Headless Linux without `keyutils`**: On minimal Linux servers lacking both `secret-tool` and `keyctl`, install `keyutils` (`sudo apt install keyutils`) for zero-disk kernel-memory caching. Disk fallback is off by default and requires explicit opt-in via `allkey unlock --allow-file-cache`.

---

## Golden Pairing: Guard Your Git Pushes with [`safepush`](https://github.com/jqlong17/safepush)

- **`allkey`** eliminates plaintext sprawl at the source via a single `age`-encrypted vault and real-time redacted `allkey run`.
- **[`safepush`](https://github.com/jqlong17/safepush)** guards the outbound GitHub gate globally across every existing and brand-new repo (`safepush init --global`), catching 45+ secret formats, local paths/real IPs/personal domains/emails, accidental `.env`/`.p8` commits, and JPEG EXIF GPS tags in milliseconds — and guides you straight to `allkey set <KEY_NAME>` whenever a secret is blocked.
- Pair with [`bot2bot`](https://github.com/jqlong17/bot2bot) for multi-machine AI CLI teaming with zero plaintext leaks.

---

## License

MIT © 2026 Ruska R
