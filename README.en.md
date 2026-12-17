<p align="center">
  <img src="./assets/banner.jpg" alt="allkey — One-Stop AI-Blind Secret, VPN & Dev Credential CLI" width="100%" />
</p>

<h1 align="center">allkey</h1>

<p align="center">
  <a href="./README.md">简体中文</a> | <strong>English</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Made%20with-Rust-orange.svg" alt="Made with Rust" /></a>
  <a href="https://github.com/jqlong17/allkey/releases"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg" alt="Platforms" /></a>
  <a href="https://age-encryption.org/"><img src="https://img.shields.io/badge/Crypto-age%20(scrypt%20%2B%20ChaCha20--Poly1305)-10b981.svg" alt="Crypto: age" /></a>
</p>

> **One-Stop AI-Blind Secret, VPN & Dev Credential CLI for macOS, Linux, and Windows (Single Pure-Rust Binary, Zero C Deps).**  
> **Remember only 1 master passphrase.** Store every API token and multi-line private config (proxy subscriptions, WireGuard `.conf`, SSH keys, LLM keys, Apple `.p8`) in a single standard **`age`** vault. **AI coding agents can run tools and organize your Apple Notes without ever seeing a single byte of plaintext**, and bootstrapping a brand-new computer takes **10 seconds**.

---

## 4 Core Pillars at a Glance

1. **AI-Blind Execution & Real-Time Redaction (`allkey run` & Native `MCP`)**: AI agents only see a metadata catalog (zero plaintext); `allkey run` injects secrets in memory and scrubs plaintext plus Base64 / URL / Hex variants from `stdout`/`stderr` into `[REDACTED]` in real time.
2. **Blind Apple Notes Migration (`allkey notes` / `allkey paste`)**: Locally extracts real secrets in `< 2ms` using 4 sieves + Shannon entropy into `__SECRET_N__` placeholders → AI reads only the fill-in-the-blank context to name & classify them → local Rust re-hydrates real values directly into your encrypted vault.
3. **Zero-Knowledge Multi-Device Cloud Sync (`allkey cloud`)**: Only a single standard `age` ciphertext file (`vault.age`) ever leaves your machine — one-click setup for **iCloud Drive, Private GitHub Repo, WebDAV (Jianguoyun / Nextcloud / Synology), or any synced folder**, with automatic silent push (**Auto-Sync**).
4. **10-Second New-Machine Bootstrap (`allkey scan` / `import` / `apply`)**: 8 built-in developer presets restore your entire working environment with strict `0600`/`0700` permissions, automatic `.bak` backups, and real-TTY human confirmation to block rogue background AI disk dumps.

<p align="center">
  <img src="./assets/allkey-overview.jpg" alt="allkey 4 Core Pillars & Security Architecture Overview" width="100%" />
</p>

---

## 30-Second Quickstart

### 1. Install the Single Binary

Download a prebuilt single binary from [GitHub Releases](https://github.com/jqlong17/allkey/releases) (zero runtime dependencies):

- **macOS Apple Silicon (ARM64)**: `allkey-macos-arm64.tar.gz`
- **Linux x86_64**: `allkey-linux-x86_64.tar.gz`
- **Windows x86_64**: `allkey-windows-x86_64.zip`

```bash
# macOS / Linux example (or build from source: cargo build --release --locked)
tar -xzf allkey-macos-arm64.tar.gz
sudo mv allkey-macos-arm64 /usr/local/bin/allkey
allkey --version
```

### 2. Four Commands to Go Live

```bash
# 1) Initialize your encrypted vault (auto-unlocks by default — no separate `unlock` needed)
allkey init

# 2) Store secrets via hidden prompt or --stdin (plaintext CLI value flags are forbidden)
allkey set DEEPSEEK_API_KEY --preset ai --note "Primary reasoning LLM"
allkey set CLOUDFLARE_API_TOKEN --preset cloudflare --note "Workers deployment"

# 3) Let AI run commands blindly (in-memory env injection + real-time stdout/stderr redaction)
allkey run --preset cloudflare -- npx wrangler deploy

# 4) Enable zero-knowledge cloud Auto-Sync (iCloud / private GitHub / WebDAV / synced folder)
allkey cloud icloud
```

---

## Pillar 1: AI-Blind Execution & Real-Time Redaction (`allkey run` & Native `MCP`)

Want **Claude Code, Antigravity, Codex, or Cursor** to deploy Cloudflare Workers, publish packages, or run scripts without pasting raw API keys into chat—or risking error stack traces leaking env vars into LLM context?

`allkey` strictly separates **catalog visibility** from **runtime execution**:

- **Metadata-only catalog (0 plaintext)**: `allkey list --json` and `allkey mcp` expose only key names, types, presets, and human notes—never raw secret values.
- **In-memory injection, zero disk files**: `allkey run` decrypts requested secrets in memory and injects them directly into child process environment variables without ever creating temporary `.env` files.
- **Bounded 4KB sliding-window redactor**: Child `stdout` and `stderr` stream through a bounded **4KB sliding window** (safe across chunk boundaries, `\r` progress-bar friendly, constant memory). Any secret of length ≥ 6 is scrubbed into `[REDACTED:<NAME>]` across all common representations:
  - Raw plaintext
  - Standard Base64 (including trailing-newline `echo $KEY | base64` output)
  - URL-safe Base64
  - URL-encoded (`%XX`)
  - Lowercase and uppercase Hex

```bash
# 1) AI inspects available credentials (names, presets & notes only — zero plaintext)
allkey list --json

# 2) AI deploys Cloudflare Workers blindly; even if wrangler dumps the token on error, it is redacted
allkey run --preset cloudflare -- npx wrangler deploy

# 3) Combine an entire preset with extra individual keys
allkey run --preset ai -k RESEND_API_KEY -- python3 scripts/daily_report.py
# Even if the script prints DEEPSEEK_API_KEY or its Base64 form,
# both terminal and AI context see only: [REDACTED:DEEPSEEK_API_KEY]
```

### Native MCP Integration (Plug & Play)

Add to your AI coding host (Claude Code / Antigravity / Codex / Cursor):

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

At the protocol layer, `allkey mcp` exposes **only 6 zero-plaintext tools** and rejects any attempt to fetch raw secret values:

| MCP Tool | Purpose (Strictly 0 Plaintext Output) |
| --- | --- |
| `allkey_list` | List vault metadata catalog (name, kind, preset, note; requires local `allkey unlock`) |
| `allkey_scan` | Zero-leak inventory of local credential paths and file permissions |
| `allkey_presets` | Query the 8 built-in credential presets and standard key templates |
| `allkey_notes_list` | List unlocked Apple Notes (or local directory) titles & candidate counts with zero body output |
| `allkey_notes_mask` | Locally mask secrets into `__SECRET_N__` placeholders and store an encrypted 15-min session |
| `allkey_notes_commit` | Re-hydrate real secrets locally into `vault.age` using AI's semantic mapping, then wipe the session |

---

## Pillar 2: Blind Apple Notes Migration — Why You Can 100% Trust AI to Organize Your Keys

For many developers, the real password manager is a chaotic Apple Note named `key`—packed with copy prompts, dashboard URLs, multiple project-specific DeepSeek keys (e.g., `reader-app DeepSeek`, `health-bot DeepSeek`), Tailscale tokens with expiry notes, prefix-free Zhipu keys, and unrelated web bookmarks.

- **Rigid regex alone** cannot invent meaningful names for four different DeepSeek keys or distinguish a real secret from an ordinary note;
- **Pasting the raw note to a cloud LLM** leaks every single credential you own.

`allkey notes` solves this with a 3-step **Local Core Extraction → AI Semantic Naming → Local Re-hydration** protocol—**not a single byte of real secret plaintext ever leaves your computer**.

### How Zero-Plaintext Core Extraction Works (3-Stage Comparison)

| Stage | What Exists (AI ONLY Ever Sees Row 2!) |
| --- | --- |
| **1. Original Note**<br>(Stays strictly in local RAM) | `DeepSeek for reader-app: sk-••••••9f8a`<br>`Cloudflare for blog deploy: cfut_••••••7k2m`<br>`Zhipu for health-bot: 8f9e••••3210.aBcD••••`<br>`Apple refund portal: https://reportaproblem.apple.com/` |
| **2. Fill-in-the-Blank Skeleton Sent to AI**<br>(`allkey notes mask` output) | `DeepSeek for reader-app: __SECRET_1__`<br>`Cloudflare for blog deploy: __SECRET_2__`<br>`Zhipu for health-bot: __SECRET_3__`<br>`Apple refund portal: https://reportaproblem.apple.com/` |
| **3. Local Re-hydration & Encryption**<br>(`allkey notes commit`) | AI reads the context, assigns semantic names/presets, and skips ordinary bookmarks; local Rust swaps `__SECRET_1__`–`3` back in memory, encrypts them into `vault.age`, and triggers cloud Auto-Sync! |

### How Local Rust Extracts Real Secrets in `< 2ms` Completely Offline (4 Sieves)

When `allkey notes mask` runs, local Rust code passes the note through **4 offline sieves in under 2 milliseconds**:

1. **Sieve 1 · Context Whitelist**: Preserves all human descriptions, ordinary URLs (`https://...` — masking only high-entropy query values like `?token=<random>`), file paths, emails, domains, dates, and version strings so the AI retains 100% of your context.
2. **Sieve 2 · Known Prefix Match**: Instantly catches mainstream formats including `sk-`, `sk_live_`, `cfut_` / `cfat_`, `re_`, `tskey-`, `ghp_` / `gho_` / `github_pat_`, `AIza`, `AKIA`, `hf_`, `npm_`, `pypi-`, `xox[baprs]-`, and Telegram bot tokens.
3. **Sieve 3 · Compound Structure Match**: Recognizes prefix-less structured tokens such as Zhipu GLM dot-compound keys (`<24+hex>.<10+alnum>`) and JWTs (`eyJ...`).
4. **Sieve 4 · Shannon Entropy Safety Net**: Computes the mathematical randomness (**Shannon entropy ≥ 3.25**) for any string of length ≥ 16. Human words and ordinary IDs have low entropy, whereas machine-generated keys have high entropy—catching obscure, prefix-free tokens from any vendor automatically.

Extracted real secrets are encrypted locally with your unlocked master passphrase into `~/.cache/allkey/notes-mask-<session_id>.age` (`0600`, 15-minute TTL) and **immediately wiped** once `commit` finishes.

### 3-Step CLI Workflow (or One-Sentence Automation via MCP)

```bash
# Step 1) List unlocked Apple Notes with candidate counts — zero plaintext (use --dir on Linux/Windows)
allkey notes list --json
# -> [{ "id": "...", "title": "key", "folder": "Notes", "modified_at": "...", "candidate_count": 6 }]

# Step 2) Extract secrets locally into __SECRET_N__ placeholders (also supports --id / --file / --clipboard / --stdin)
allkey notes mask --title "key" --json

# Step 3) Commit AI's semantic mapping locally into vault.age (auto-syncs to cloud & wipes temp session)
allkey notes commit --session <session_id> --mapping '[
  {"placeholder":"__SECRET_1__","name":"READER_APP_DEEPSEEK_API_KEY","preset":"ai","note":"DeepSeek for reader-app"},
  {"placeholder":"__SECRET_2__","name":"BLOG_CF_API_TOKEN","preset":"cloudflare","note":"Cloudflare for blog deploy"},
  {"placeholder":"__SECRET_3__","name":"HEALTH_BOT_ZHIPU_API_KEY","preset":"ai","note":"Zhipu GLM for health-bot"}
]' --json
```

> **One-Sentence MCP Mode**: With `allkey mcp` connected, simply tell Claude Code / Antigravity / Codex: *"Migrate my Apple Note titled `key` into allkey"* — it chains `allkey_notes_list` → `allkey_notes_mask` → `allkey_notes_commit` automatically with **zero plaintext ever touching the LLM**.

> **Prefer 100% Offline Without AI?** Run `allkey paste --clipboard` to parse your clipboard locally, preview masked entries, save into `vault.age`, and **automatically clear the clipboard**.

---

## Pillar 3: Zero-Knowledge End-to-End Encrypted Cloud Sync (`allkey cloud`)

Worried about storing credentials in the cloud? With `allkey`, **the cloud is strictly a blind ciphertext locker**:

- **Single `age` Ciphertext Vault**: Regardless of backend, the only artifact that ever leaves your device is one standard `age`-encrypted file (`vault.age`, `scrypt` + `ChaCha20-Poly1305`). Apple, GitHub, WebDAV providers, or anyone who obtains the file sees only random encrypted bytes—decryption is mathematically impossible without your master passphrase.
- **Zero Vendor Lock-In**: Even without `allkey`, upstream `age -d vault.age` decrypts your entire vault into standard JSON at any time.

### 4 Sync Backends & One-Click Setup

| Backend | Best For | One-Click Enable Command |
| --- | --- | --- |
| **iCloud Drive** | **Effortless Apple ecosystem sync**: stores `vault.age` directly in native macOS iCloud Drive | `allkey cloud icloud` |
| **Private GitHub Repo** | **Zero-config macOS / Linux / Windows sync**: reuses `gh` auth and creates a strictly `--private` repo (`<you>/allkey-vault`) | `allkey cloud github` |
| **WebDAV** | **Self-hosted NAS & China-friendly sync**: pure Rust (zero C deps) for Jianguoyun, Nextcloud, Alist, or Synology; app password stored in OS keychain | `allkey cloud webdav --url https://dav.jianguoyun.com/dav/allkey/vault.age --user you@example.com` |
| **Synced Folder** | **Reuse existing cloud drives**: bind OneDrive, Dropbox, Syncthing, or any local synced directory | `allkey cloud dir ~/OneDrive/allkey` |

### Automatic Silent Auto-Sync + 2-Command New-Machine Pull

Once configured, **Auto-Sync is enabled by default**: every `set`, `set-file`, `import`, `paste`, `notes commit`, or `rm` automatically pushes the updated ciphertext to the cloud. When offline, local saves always succeed and print a gentle reminder to run `allkey cloud push` once back online.

```bash
# Check status, push manually, or disable cloud sync (clears stored WebDAV password while keeping local vault.age)
allkey cloud status --json
allkey cloud push
allkey cloud off

# On a brand-new machine (macOS / Linux / Windows): pull & unlock everything in 2 commands
allkey cloud pull && allkey unlock
```

> Need peer-to-peer manual sync instead? `allkey sync` also supports `--dir`, `--git`, and `--ssh user@home.example.com:/srv/allkey/vault.age` (always saving `.bak` before overwriting).

---

## Pillar 4: 10-Second New-Machine Bootstrap — 8 Built-in Developer Presets (`scan` / `import` / `apply`)

Beyond arbitrary custom keys, `allkey` natively understands 8 high-frequency developer credential domains for zero-leak `scan`, one-click `import`, and safe `apply`:

| # | Preset | Domain | Managed Credentials | What `allkey apply` Does |
| --- | --- | --- | --- | --- |
| 1 | `proxy` | **Proxy / Clash & Mihomo** | `CLASH_SUB_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, Mihomo `config.yaml` | Fetches subscription safely (`tun.enable: false` default) into `~/.config/mihomo/config.yaml` (`0600`) and `proxy.env` |
| 2 | `vpn` | **Home VPN & Mesh** | Multi-line WireGuard `.conf` files, `TS_AUTHKEY` (Tailscale) | Exports `.conf` (`0600`) for `wg-quick` or GUI clients; runs `tailscale up --authkey` without shell history |
| 3 | `ssh` | **SSH Keys & Config** | `~/.ssh/id_ed25519`, `.pub`, `~/.ssh/config` | Restores keys with `.bak` backups, enforcing `~/.ssh` (`0700`) and private keys (`0600`) |
| 4 | `ai` | **LLM & Agent CLIs** | `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `SILICONFLOW_API_KEY`, `DASHSCOPE_API_KEY`, `MOONSHOT_API_KEY` | Writes `~/.config/allkey/ai.env` (`0600`), or prefer zero-disk `allkey run --preset ai -- <cmd>` |
| 5 | `github` | **Git & `gh` CLI** | `GITHUB_TOKEN`, `GITHUB_USERNAME` | Writes `~/.git-credentials` (`0600`), enables `credential.helper store`, and pipes token via stdin to `gh auth login` |
| 6 | `cloudflare` | **Workers & Tunnel** | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_TUNNEL_TOKEN` | Writes `~/.config/cloudflare/env` (`0600`), or run `allkey run --preset cloudflare -- npx wrangler deploy` |
| 7 | `email` | **Email & Bot Webhooks** | `RESEND_API_KEY`, `SMTP_*`, Feishu / WeCom / Telegram webhooks | Writes `~/.config/allkey/email.env` (`0600`), or inject on demand via `allkey run` |
| 8 | `pkg` & `apple-dev` | **Packages & App Store** | `NPM_TOKEN`, `PYPI_TOKEN`, `HF_TOKEN`; `ASC_KEY_ID`, `ASC_ISSUER_ID`, multi-line `.p8` key files | Restores `~/.npmrc`, `~/.pypirc`, Hugging Face token, and `~/.appstoreconnect/private_keys/*.p8` (`0600`) |

### Old Machine Import → New Machine 10-Second Restore

```bash
# [Old Machine] Zero-leak inventory + import existing configs and multi-line private files
allkey scan --json
allkey import ssh
allkey import github
allkey import npm
allkey import wireguard --file ~/.config/wireguard/wg-home.conf
allkey set-file ASC_P8_MAIN \
  --file ~/Downloads/AuthKey_EXAMPLE123.p8 \
  --target "~/.appstoreconnect/private_keys/AuthKey_EXAMPLE123.p8" \
  --preset apple-dev \
  --note "App Store Connect API private key"

# [New Machine] Dry-run preview first, then confirm in a real terminal to apply
allkey apply all --dry-run --json
allkey apply all
```

> **Real-TTY Human Confirmation Guard**: Any non-`--dry-run` `allkey apply` requires a real interactive terminal (`stdin` & `stderr` TTY) and explicit `y`/`yes` human confirmation before writing credentials to disk—blocking rogue background AI agent subprocesses with `tty_confirmation_required` (`--yes` is only permitted in unattended CI when `ALLKEY_PASSPHRASE` is explicitly set).

---

## CLI Reference (All Management & Query Commands Support `--json`)

| Command | Description |
| --- | --- |
| `allkey init [--vault <path>] [--force] [--no-unlock] [--ttl <secs>] [--json]` | Initialize a standard `.age` vault (auto-unlocks by default) |
| `allkey unlock [--ttl <secs>] [--allow-file-cache] [--json]` | Verify passphrase and cache in OS-native / Linux kernel `keyctl` memory keyring (8h TTL, no disk writes) |
| `allkey lock [--json]` | Immediately clear active unlock session and scrub legacy caches |
| `allkey recovery [--out <path>] [--json]` | Generate a high-entropy offline recovery code (`AK-XXXX-...`, never saved to disk) & export `<vault>.recovery.age` |
| `allkey scan [--json]` | Zero-leak inventory of local credential paths and permissions (never reads contents) |
| `allkey set <NAME> [--preset <p>] [--note "<text>"] [--stdin] [--json]` | Store a key-value secret via hidden prompt or `--stdin` (plaintext CLI args forbidden) |
| `allkey set-file <NAME> --file <path> [--target <path>] [--preset <p>] [--mode <octal>] [--json]` | Encrypt and store a multi-line config or private key file |
| `allkey import <ssh\|github\|npm\|pypi\|wireguard\|apple-dev\|proxy\|notes> [--file <path>] [--clipboard] [--dry-run] [--yes] [--json]` | Import existing local configs or offline-parse plaintext notes |
| `allkey paste [--clipboard] [--clear-clipboard] [--stdin] [--file <path>] [--dry-run] [--yes] [--json]` | Offline Apple Notes / clipboard migration shortcut (masked preview + clipboard auto-clear) |
| `allkey notes list [--folder <name>] [--dir <path>] [--json]` | Blind Migration Step 1: list unlocked Apple Notes or local folder with candidate counts (zero plaintext) |
| `allkey notes mask [--title <title> \| --id <id> \| --file <path> \| --clipboard \| --stdin] [--json]` | Blind Migration Step 2: 4-sieve local masking into `__SECRET_N__` + 15-min encrypted `.age` session |
| `allkey notes commit --session <id> (--mapping <json> \| --mapping-file <path>) [--json]` | Blind Migration Step 3: re-hydrate real values locally into `vault.age` (Auto-Sync) & destroy temp session |
| `allkey cloud <icloud\|github\|webdav\|dir\|push\|pull\|status\|off> [--json]` | Zero-knowledge encrypted cloud sync + Auto-Sync |
| `allkey list [--preset <p>] [--json]` | AI-safe metadata catalog (zero plaintext) |
| `allkey presets [--json]` | Show the 8 built-in credential presets & key templates |
| `allkey rm <NAME> [--json]` | Remove an entry from the vault |
| `allkey run [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]` | AI-blind execution: in-memory env injection + 4KB sliding-window anti-encoding redaction |
| `allkey apply [<preset>\|all] [--dry-run] [--yes] [--json]` | Restore credentials for the current OS (real-TTY confirmation, `.bak` backups, `0600`/`0700`) |
| `allkey sync [--dir <path> \| --git <repo> \| --ssh <user@host:path>] [--json]` | Peer-to-peer bidirectional sync for encrypted `vault.age` |
| `allkey mcp` | Start native stdio JSON-RPC 2.0 MCP server (6 zero-plaintext tools) |

---

## Security Architecture, Offline Recovery & Honest Threat Model

Trustworthy security tools must be transparent about **both what they protect against and where their boundaries lie**.

### Core Cryptographic Design & Offline Emergency Recovery (`allkey recovery`)

- **Standard cryptography, zero homegrown crypto**: Built 100% on the official Rust `age` crate (`scrypt` + `ChaCha20-Poly1305`) plus `zeroize` memory scrubbing. Decrypt anytime with upstream `age -d ~/.allkey/vault.age`—zero lock-in.
- **Offline emergency recovery**: Run `allkey recovery` to print a high-entropy, human-readable recovery code (`AK-XXXX-...`, displayed once and never written to disk) and export a standard `<vault>.recovery.age` emergency backup. Write the code down offline to eliminate master-passphrase lockout risk.
- **Zero-disk OS / kernel-memory session caching**: `unlock` delegates to macOS Keychain (piped via `/usr/bin/security -i -X <hex>`, immune to quotes/newlines), Windows PowerShell DPAPI, Linux `secret-tool`, or **Linux kernel-memory `keyctl`** (`keyctl padd ... @u` + `keyctl timeout` kernel auto-expiry, zero disk writes). Disk cache fallback is disabled by default (opt-in only via `--allow-file-cache` with a prominent warning).

### Honest Threat Model

| What `allkey` Protects Against | What `allkey` Does NOT Protect Against |
| --- | --- |
| **At-rest & cloud storage leaks**: Only a single standard `age` ciphertext file touches disk or cloud storage; useless without your master passphrase | **Compromised OS / root / same-UID malware**: While unlocked, same-user malware could access the OS keychain / kernel `@u` keyring or `/proc/<pid>/environ`; run `allkey lock` when stepping away on shared hosts |
| **AI context, encoding bypass & rogue disk-dump leaks**: `list`/`scan`/`mcp` emit zero plaintext; `set` forbids CLI args; `run` redacts plaintext + Base64/URL/Hex variants; `apply` requires real-TTY human confirmation | **Malicious child binaries exfiltrating directly**: Real-time redaction stops accidental logging and common encoding bypasses, not a *malicious* binary applying custom ciphers or phoning home over the network; run only trusted tools under `allkey run` |
| **Clobbering & loose file permissions**: Saves `.bak.<timestamp>` before overwriting any file and enforces `0600` (`0700` on `~/.ssh`) on Unix | **Weak master passphrases**: `scrypt` slows offline cracking, but short dictionary passwords remain vulnerable; use a strong multi-word passphrase and store an `allkey recovery` code offline |
| **Headless Linux zero-disk caching**: Install `keyutils` (`sudo apt install keyutils`) for kernel-memory `keyctl` caching on minimal servers | **Minimal Linux lacking both `secret-tool` and `keyutils`**: Refuses insecure disk fallback by default unless you install `keyutils` or explicitly opt in with `--allow-file-cache` |

---

## Golden Pairing: A Complete Zero-Leak Pure-Rust AI Toolchain

- **`allkey`** guards **credential intake & daily AI-blind usage**: consolidates every token, SSH key, WireGuard `.conf`, and Apple `.p8` into one standard `age` vault so AI can work and migrate notes without ever seeing plaintext.
- **[`safepush`](https://github.com/jqlong17/safepush)** guards **the outbound GitHub gate globally**: one-time `safepush init --global` installs a global Git hook across every existing and brand-new repo, catching 45+ secret formats, local paths/real IPs/personal domains & emails, accidental `.env`/`.p8` commits, and photo GPS EXIF in milliseconds—guiding you straight to `allkey set <KEY_NAME>` whenever a secret is blocked.
- **[`bot2bot`](https://github.com/jqlong17/bot2bot)** enables **multi-machine AI CLI teaming**: combine all three for a complete, zero-leak pure-Rust AI productivity stack.

---

## License

MIT © 2026 Ruska R
