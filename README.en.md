<p align="center">
  <img src="./assets/banner.jpg" alt="allkey — Put passwords scattered across devices and notes into one encrypted box AI can never read" width="100%" />
</p>

<h1 align="center">allkey</h1>

<p align="center">
  <a href="./README.md">简体中文</a> | <strong>English</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Made%20with-Rust-orange.svg" alt="Made with Rust" /></a>
  <a href="https://github.com/jqlong17/allkey/releases"><img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-brightgreen.svg" alt="Platforms" /></a>
  <a href="https://age-encryption.org/"><img src="https://img.shields.io/badge/Encryption-Standard%20age-10b981.svg" alt="Encryption: Standard age" /></a>
</p>

> **Put passwords and API keys scattered across your devices and notes into one encrypted box that syncs everywhere—and that AI can never read in plaintext.**  
> Remember just **1 master password**. Move to a new Mac, Windows, or Linux machine in seconds, and let AI deploy code or organize your messy Apple Notes without ever seeing a single real character of your secrets.

<p align="center">
  <img src="./assets/allkey-why.jpg" alt="Why allkey: Multi-device sync, proven open encryption with 1 password, AI works for you without reading real secrets" width="100%" />
</p>

---

## Why `allkey`?

If you switch between multiple computers and use AI assistants every day, these three headaches will feel instantly familiar:

- **Pain Point 1: Keys scattered everywhere, painful machine switches**  
  AI API keys sit in Apple Notes, SSH keys and proxy configs live on your old laptop, and deployment tokens hide in old chat threads. Switching between Mac, Windows, and Linux means hunting and copy-pasting all over again.
- **Pain Point 2: Worried about security, but tired of complex tools**  
  Dropping plaintext files in cloud storage feels unsafe, while setting up complicated key pairs or proprietary cloud vaults feels heavy—and risks locking you into a vendor.
- **Pain Point 3: Want AI to do the work, without pasting real secrets into chat**  
  Letting AI deploy your site, run scripts, or tidy up a messy note full of API keys is awesome—except pasting raw tokens into a chat box (or having error logs print them) exposes your accounts immediately.

### 3 Plain-English Answers from `allkey`

1. **One box for all your devices — move once, stay synced everywhere**: Gather every password, API key, SSH key, VPN config, and proxy subscription scattered across notes and machines into one encrypted box. Sync automatically via iCloud Drive, a private GitHub repo, WebDAV (Jianguoyun / Nextcloud / NAS), or your existing cloud drive across Mac, Windows, and Linux.
2. **Proven open encryption — remember only 1 master password**: No homegrown crypto. Under the hood, `allkey` uses the mature open-source **`age`** encryption standard designed by a former Google security lead. No key-pair gymnastics—just **1 master password** in your head. Only encrypted ciphertext ever touches the cloud, and nobody else can open it.
3. **AI does the work, never sees the real password**: Stop pasting raw tokens into AI chat! AI can run your deployments and even organize a chaotic Apple Note in 5 seconds, while real secrets stay strictly on your machine and outputs are automatically masked—**the LLM never sees a single character of plaintext**.

---

## 30-Second Quickstart

### Step 1: Download the Single Binary (Zero Dependencies)

Grab the prebuilt package for your OS from [GitHub Releases](https://github.com/jqlong17/allkey/releases):

- **macOS (Apple Silicon)**: `allkey-macos-arm64.tar.gz`
- **Linux (x86_64)**: `allkey-linux-x86_64.tar.gz`
- **Linux (ARM64)**: `allkey-linux-arm64.tar.gz`
- **Windows (x86_64)**: `allkey-windows-x86_64.zip`

```bash
# macOS / Linux example (or via Homebrew: `brew tap jqlong17/tap && brew install allkey`, or build from source: `cargo build --release --locked`)
tar -xzf allkey-macos-arm64.tar.gz
sudo mv allkey-macos-arm64 /usr/local/bin/allkey
allkey --version

# Self-update anytime (auto-detects Homebrew Cellar -> `brew upgrade`, Cargo -> `cargo install` hint, or standalone binary -> SHA-256 verified GitHub Release atomic swap)
allkey update --check
allkey update
```

### Step 2: Four Commands to Try Everything

```bash
# 1) Create your encrypted box with the 1 master password you'll remember (auto-unlocks right away)
allkey init

# 2) Store your first keys (typed invisibly in your terminal — never saved in shell history)
allkey set DEEPSEEK_API_KEY --preset ai --note "Primary reasoning model"
allkey set CLOUDFLARE_API_TOKEN --preset cloudflare --note "Website deployment"

#    Or let AI blindly organize an Apple Note full of keys (secrets are masked locally first)
allkey notes mask --title "key"

# 3) Let AI use a key blindly (injected in memory, masked in output — zero plaintext to AI)
allkey run --preset cloudflare -- npx wrangler deploy

# 4) Turn on encrypted cloud sync (iCloud, private GitHub repo, WebDAV, or any synced folder)
allkey cloud icloud
```

---

## Multi-Device Cloud Sync (`allkey cloud`)

### Why Is Putting Your Vault on iCloud, GitHub, or WebDAV Still Safe?

A totally fair question: *"If my vault sits in cloud storage, what if the provider peeks or gets breached?"*

With `allkey`, **the cloud only ever holds a locked steel box** (a single encrypted file, `vault.age`):

- Everything leaving your computer is already scrambled into encrypted ciphertext—no plaintext ever gets uploaded.
- The only key is the **1 master password** in your head. Apple, GitHub, Jianguoyun, or anyone who grabs `vault.age` cannot open it without your passphrase.
- Because it uses the open-source `age` standard, you are never locked into `allkey` or any cloud vendor. Even years from now, the standard free `age` tool can unlock your box with your master password.

### 4 Popular Cloud Options — One Command to Enable

Pick whichever cloud you already use:

| Sync Option | Best For | One-Line Enable Command |
| --- | --- | --- |
| **iCloud Drive** | **Effortless for Apple users**: stores your encrypted box natively in macOS iCloud Drive | `allkey cloud icloud` |
| **Private GitHub Repo** | **Seamless across Mac / Win / Linux**: automatically creates a private repo visible only to you (`<you>/allkey-vault`) | `allkey cloud github` |
| **Jianguoyun / WebDAV** | **Direct China access & self-hosted NAS**: works with Jianguoyun, Synology, Nextcloud, and Alist; app password stored safely in OS keychain | `allkey cloud webdav --url https://dav.jianguoyun.com/dav/allkey/vault.age --user you@example.com` |
| **Synced Cloud Folder** | **Reuse existing cloud drives**: bind OneDrive, Dropbox, Syncthing, or any local synced folder | `allkey cloud dir ~/OneDrive/allkey` |

### Automatic Sync After Every Edit + 2-Line New-Computer Restore

Once enabled, **Auto-Sync is on by default**: every time you add, edit, import, migrate, or remove a key, your updated encrypted box is quietly pushed to the cloud. Offline? Your local save still succeeds cleanly—just run `allkey cloud push` once you're back online.

```bash
# Check sync status, push manually, or turn cloud sync off (keeps your local vault intact)
allkey cloud status
allkey cloud push
allkey cloud off

# On a brand-new Mac / Windows / Linux machine — 2 lines to bring everything over:
allkey cloud icloud          # or your backend: allkey cloud github / webdav / dir
allkey unlock                # enter your master password — every key is ready

# On an already-linked second computer, pull latest updates just as easily:
allkey cloud pull && allkey unlock
```

> Prefer direct peer-to-peer manual sync? `allkey sync` also supports `--dir`, `--git`, and `--ssh user@home.example.com:/srv/allkey/vault.age` (always saving a backup before overwriting).

---

## Letting AI Tidy Up Plaintext Notes — Why It Truly Can't See Your Passwords

For many people, their real "password manager" is one giant messy Apple Note packed with API keys, project remarks, expiry reminders, and random bookmarks. Organizing it by hand is tedious, yet pasting it straight into an AI chat is completely out of the question.

`allkey` turns it into a **fill-in-the-blank worksheet**: your computer pulls the real passwords out locally and replaces them with numbered blanks first. AI only reads the blanks and your human notes to suggest clean names and categories—then your computer fills the real secrets back in locally and locks them into the box.

### 3-Row Comparison: What AI Actually Sees

| Step | On Your Computer vs. What AI Sees |
| --- | --- |
| **1. Original Note**<br>(Never leaves your machine) | `DeepSeek for reader-app: sk-••••••9f8a`<br>`Cloudflare for blog deploy: cfut_••••••7k2m`<br>`Zhipu for health-bot: 8f9e••••3210.aBcD••••`<br>`Apple refund portal: https://reportaproblem.apple.com/` |
| **2. Fill-in-the-Blank Sent to AI**<br>(Real secrets replaced with placeholders) | `DeepSeek for reader-app: __SECRET_1__`<br>`Cloudflare for blog deploy: __SECRET_2__`<br>`Zhipu for health-bot: __SECRET_3__`<br>`Apple refund portal: https://reportaproblem.apple.com/` |
| **3. Local Fill-Back & Lock**<br>(AI returns names only; local box encrypts) | AI understands your context, names and categorizes each entry, and skips ordinary bookmarks. Your computer swaps `__SECRET_1__`–`3` back locally, encrypts them into `vault.age`, and syncs to the cloud! |

### How Does the Local Program Spot Real Keys Without Going Online?

When you run `allkey notes mask`, the local program scans your note **completely offline in under 2 milliseconds** in 4 simple passes:

1. **Protects your human notes and normal links**: Descriptions, regular websites, emails, and dates stay untouched so AI fully understands what each key is for.
2. **Spots well-known vendor prefixes**: Instantly recognizes common formats like `sk-`, `ghp_`, `cfut_`, and `tskey-` and pulls them out.
3. **Spots structured multi-part tokens**: Recognizes prefix-free formats like dot-separated Zhipu keys or standard long auth tokens.
4. **Catches random machine-generated strings locally**: Human words follow predictable patterns while computer-generated keys look mathematically random—a fast offline check masks any remaining oddball key into `__SECRET_N__`. The real values stay encrypted in a temporary local file and are immediately destroyed once saved into your vault.

### 3-Step Notes Migration

```bash
# Step 1: List unlocked Apple Notes (shows title and candidate count only — never note body; use --dir on Win/Linux)
allkey notes list

# Step 2: Mask secrets locally into __SECRET_N__ blanks (also supports --file / --clipboard / --stdin)
allkey notes mask --title "key"

# Step 3: Commit AI's naming suggestions locally into vault.age (auto-syncs to cloud)
allkey notes commit --session <session_id> --mapping '[
  {"placeholder":"__SECRET_1__","name":"READER_APP_DEEPSEEK_API_KEY","preset":"ai","note":"DeepSeek for reader-app"},
  {"placeholder":"__SECRET_2__","name":"BLOG_CF_API_TOKEN","preset":"cloudflare","note":"Cloudflare for blog deploy"},
  {"placeholder":"__SECRET_3__","name":"HEALTH_BOT_ZHIPU_API_KEY","preset":"ai","note":"Zhipu GLM for health-bot"}
]'
```

> **One-Sentence Hands-Free Mode**: Once connected to Claude Code, Antigravity, Codex, or Cursor (see Developer Reference below), just ask: *"Migrate my Apple Note titled `key` into allkey"*—AI runs all 3 steps automatically while seeing **zero plaintext**.

> **Prefer 100% Offline Without AI?** Copy your note and run `allkey paste --clipboard` to parse locally, preview masked entries, save to your vault, and **automatically clear your clipboard**.

---

## One-Click Setup for 8 Everyday Scenarios

Beyond arbitrary custom keys, `allkey` understands 8 common credential setups out of the box—collect them once on your old computer, and restore them in seconds on a new one:

| # | Preset | Covers | What `allkey apply` Restores on a New Machine |
| --- | --- | --- | --- |
| 1 | `proxy` | **Proxy / Subscriptions** | Clash / Mihomo subscription URL, `HTTP_PROXY`, `HTTPS_PROXY`, `config.yaml` | Safely fetches subscription config and writes proxy environment settings |
| 2 | `vpn` | **WireGuard / Home VPN** | Multi-line WireGuard `.conf` files, Tailscale auth key | Exports `.conf` for WireGuard clients or runs Tailscale login cleanly |
| 3 | `ssh` | **SSH Keys & Config** | `id_ed25519`, `.pub`, `~/.ssh/config` | Restores keys with strict permissions and backs up existing files first |
| 4 | `ai` | **LLM & AI API Keys** | OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter, SiliconFlow, DashScope, Moonshot | Writes local env file, or run zero-disk via `allkey run --preset ai` |
| 5 | `github` | **GitHub & `gh` CLI** | `GITHUB_TOKEN`, `GITHUB_USERNAME` | Configures Git credentials and logs `gh` CLI in automatically |
| 6 | `cloudflare` | **Cloudflare Deploy** | `CLOUDFLARE_API_TOKEN`, Account ID, Tunnel Token | Sets up env file, or run `allkey run --preset cloudflare -- npx wrangler deploy` |
| 7 | `email` | **Email & Bot Alerts** | Resend, SMTP, Feishu / WeCom / Telegram bot webhooks | Writes local email config or injects on demand for scripts |
| 8 | `pkg` & `apple-dev` | **Packages & Apple `.p8`** | npm / PyPI / Hugging Face tokens; App Store Connect multi-line `.p8` keys | Restores package registry configs and Apple `.p8` private key files |

### Collect on Old Machine → Restore on New Machine in 10 Seconds

```bash
# [Old Machine] Inventory existing files safely (paths only, never reads contents) and import
allkey scan
allkey import ssh
allkey import github
allkey import npm
allkey import wireguard --file ~/.config/wireguard/wg-home.conf
allkey set-file ASC_P8_MAIN \
  --file ~/Downloads/AuthKey_EXAMPLE123.p8 \
  --target "~/.appstoreconnect/private_keys/AuthKey_EXAMPLE123.p8" \
  --preset apple-dev \
  --note "App Store Connect API private key"

# [New Machine] Preview what will be written first, then confirm to restore
allkey apply all --dry-run
allkey apply all
```

> Before touching any file on disk, `allkey apply` always creates a `.bak` backup of existing files and asks a real human to type `y` in the terminal—so background scripts or AI agents can never silently dump secrets onto your hard drive.

---

## Teach Your AI to Use `allkey` Automatically (1-Click Skill + MCP Setup)

In two quick steps, your AI assistant will automatically follow the zero-plaintext rule—checking your vault catalog first instead of asking for raw keys, running commands blindly via `allkey run`, and migrating Apple Notes in 3 blind steps:

### Step 1: Install the Open-Source [`SKILL.md`](./SKILL.md)

Run the one-liner for your AI coding tool:

```bash
# Antigravity (global)
mkdir -p ~/.gemini/config/skills/allkey && curl -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/SKILL.md -o ~/.gemini/config/skills/allkey/SKILL.md

# Claude Code (global)
mkdir -p ~/.claude/skills/allkey && curl -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/SKILL.md -o ~/.claude/skills/allkey/SKILL.md

# Codex (global)
mkdir -p ~/.codex/skills/allkey && curl -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/SKILL.md -o ~/.codex/skills/allkey/SKILL.md
```

### Step 2: Add 5 Lines of JSON to Your MCP Config

Add this snippet to your Antigravity, Claude Code, Codex, or Cursor MCP config to expose the 6 zero-plaintext tools (`allkey_list`, `allkey_scan`, `allkey_presets`, `allkey_notes_list`, `allkey_notes_mask`, `allkey_notes_commit`):

```json
{
  "mcpServers": {
    "allkey": { "command": "allkey", "args": ["mcp"] }
  }
}
```

---

## Security Architecture, Threat Model & Developer Reference

Everything above gets you up and running in plain English. For security-minded developers, here are the cryptographic internals, anti-exfiltration mechanisms, MCP integration, emergency recovery, and honest threat model.

### 1. Cryptographic Core & Zero-Disk Session Caching

- **Standard Cryptography, Zero Homegrown Crypto**: Built 100% on the official Rust `age` crate (`scrypt` KDF + `ChaCha20-Poly1305` AEAD) with `zeroize` memory scrubbing. At any time, upstream `age -d ~/.allkey/vault.age` decrypts your vault into standard JSON with zero lock-in.
- **Zero-Disk Unlock Sessions**: `allkey unlock` caches your verified passphrase in OS-native secure storage—macOS Keychain (piped via `/usr/bin/security -i -X <hex>`, immune to quotes/newlines), Windows PowerShell DPAPI, Linux `secret-tool`, or **Linux kernel-memory `keyctl`** (`keyctl padd ... @u` + `keyctl timeout`, default 8-hour TTL, zero disk writes). File-cache fallback is disabled by default (requires explicit `--allow-file-cache` with a warning).
- **Strict Permissions & Real-TTY Guard**: Written files enforce `0600` (`0700` for `~/.ssh`) on Unix. Any non-`--dry-run` `allkey apply` verifies a real interactive terminal (`stdin` & `stderr` TTY) and requires explicit human `y` confirmation, blocking rogue background AI subprocesses with `tty_confirmation_required` (`--yes` is only allowed in controlled CI when `ALLKEY_PASSPHRASE` is explicitly set).

### 2. Real-Time Anti-Encoding Redaction (`allkey run`) & Native `MCP`

#### Unlocking after a session expires

`run` checks existing credentials first. By default it requests a hidden master passphrase only when both stdin and stderr are terminals. For desktop IDEs, agents and stdio launchers, opt in per command or add `"prompt": "auto"` to your existing `~/.allkey/config.json`.

```bash
allkey run --prompt auto -k GITHUB_TOKEN -- gh repo list
```

| `--prompt` | Behavior when locked |
|---|---|
| `tty` (default) | Ask once only if stdin and stderr are terminals |
| `auto` | Use the terminal when interactive, otherwise try a local desktop. SSH without an interactive terminal fails even with X11 forwarding |
| `gui` | Require a local desktop. Refuse SSH and headless sessions |
| `never` | Skip prompts for unattended jobs |

`--non-interactive` takes precedence over `--prompt`, which overrides the config. When `CI` is set, both `auto` and `gui` skip prompts. The native `allkey mcp` server stays non-interactive. The terminal confirmation rules for `apply` are unchanged.

macOS and Windows use native password fields. Linux requires a local graphical session and `pinentry-qt`, `pinentry-gnome3` or `pinentry-gtk-2` in `/usr/bin`. On Linux choose the scope first, then enter your master passphrase. Only approve commands you initiated. The dialog shows the program name and a summary of requested credentials. It omits command arguments. By default, authorization covers one run. Explicitly unlocking for **8 hours** lets other calls by the same user access this vault. Only a verified passphrase can enter the OS credential cache. File fallback stays disabled.

Concurrent requests for the same vault share one dialog. Waiters recheck the cache and cannot reuse a one-time approval. Allow for a 60-second desktop prompt and queue timeout in your launcher's startup budget. If no prompt is available, `run` returns `vault_locked`. Cancellation and timeout return `prompt_cancelled` and `prompt_timeout`. On failure, allkey reports the error on stderr and leaves the child command unexecuted. You can run `allkey unlock` in a separate terminal and retry.

#### Child process and redaction

- **In-Memory Injection + 4KB Bounded Sliding-Window Redactor**: `allkey run` injects secrets directly into child environment variables (no `.env` files on disk) and streams `stdout`/`stderr` through a bounded **4KB sliding window** (chunk-boundary safe, `\r` progress-bar friendly, constant memory). Any secret of length ≥ 6 is scrubbed to `[REDACTED:<NAME>]` across all common encodings:
  - Raw plaintext
  - Standard Base64 (including trailing-newline `echo $KEY | base64`)
  - URL-safe Base64
  - URL-encoded (`%XX`)
  - Lowercase and uppercase Hex
- **Local 4-Sieve Notes Extractor Internals**: `allkey notes mask` runs offline in `< 2ms`: context whitelist → known vendor prefixes → compound token structures (e.g., Zhipu dot-compound keys, JWTs) → **Shannon entropy safety net (≥ 3.25 for length ≥ 16)**. Real secrets are encrypted with your unlocked passphrase into `~/.cache/allkey/notes-mask-<session_id>.age` (`0600`, 15-minute TTL) and immediately wiped upon `commit`.
- **Native `MCP` Server (stdio JSON-RPC 2.0)**: Add to Claude Code, Antigravity, Codex, or Cursor:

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

Only **6 zero-plaintext tools** are exposed at the protocol layer; any request for raw secret values is rejected:

| MCP Tool | Purpose (Strictly 0 Plaintext Output) |
| --- | --- |
| `allkey_list` | List vault metadata catalog (name / kind / `has_secret` / preset / account / url / note; supports `preset` and `query` filters; requires local `allkey unlock`) |
| `allkey_scan` | Zero-leak inventory of local credential paths and permissions |
| `allkey_presets` | Query the 8 built-in presets and standard key templates |
| `allkey_notes_list` | List unlocked Apple Notes (or local directory) titles and candidate counts with zero body output |
| `allkey_notes_mask` | Mask secrets locally into `__SECRET_N__` placeholders with a 15-min encrypted `.age` session |
| `allkey_notes_commit` | Re-hydrate real secrets locally into `vault.age` using AI's mapping, then wipe the temp session |

> Hard security boundary: `allkey copy`, `allkey reveal`, `allkey exec`, `allkey show`, and `allkey ui` are **never exposed** to the native MCP server.

#### Human-Only `allkey ui` Local Web Console, `allkey copy` / `allkey reveal`, `allkey exec`, and Metadata Entries

- **Human-only local web console (`allkey ui [--no-open] [--idle-timeout 600]`)**: An embedded single-file local browser UI for human credential management (zero external fonts/CDNs, zero background daemons). Binds strictly to `127.0.0.1` on an OS-assigned ephemeral port, enforces a 3-stream local TTY (blocking pipes, SSH, and CI), always starts locked by default (never silently reusing CLI unlock caches), redeems a one-time URL fragment token into dual per-session `Path`-isolated `HttpOnly; SameSite=Strict` Cookie + `X-Allkey-Token` authentication (actively clearing the cookie on shutdown), enforces per-request CSP nonces and strict `Host`/`Origin`/`Sec-Fetch-Site` checks against DNS rebinding and CSRF. Listing and search stay strictly zero-plaintext; Copy Secret writes directly to the OS clipboard with 30s verified auto-clear; Reveal Secret requires fresh master-passphrase re-authentication with 15s auto-hide (clearing immediately on tab switch); idle timeout or Exit wipes process memory and stops the server. **AI agents must NEVER launch or invoke `allkey ui`.**

- **Human-only secret retrieval (`allkey copy` / `allkey reveal`)**: Strictly enforces a three-stream local TTY (`stdin`, `stdout`, and `stderr` must all be terminals) and mandatory fresh master-passphrase re-authentication (strictly ignores `ALLKEY_PASSPHRASE` and cached sessions, never writes/refreshes sessions; prompt goes to `stderr` so `copy` emits strictly zero `stdout`). `allkey copy <NAME> [--ttl 30]` copies a KV secret to the OS clipboard (refusing remote SSH sessions so secrets are never written to a remote desktop clipboard) and spawns a detached auto-clear timer (`1..=300` seconds) verified via salted SHA-256 so newer user clipboard contents are never clobbered. `allkey reveal <NAME>` prints a prominent warning to `stderr` and displays the plaintext once on `stdout` (permitted in interactive SSH terminals). Non-TTY, piped, or AI subprocess calls are rejected with `tty_required`.
- **Direct unredacted execution (`allkey exec`)**: Shares `-k` / `--preset` / `--all` / `--prompt` / `--non-interactive` selectors with `allkey run`, drops unselected vault secrets and strips `ALLKEY_PASSPHRASE` before launch, and inherits stdio directly with NO redaction (in-place `exec` PID replacement on Unix; direct child spawn+wait on Windows). **Non-TTY anti-escalation guard**: in any non-TTY/piped environment without `ALLKEY_PASSPHRASE`, `exec` **never reuses unlocked session caches**—failing closed with `tty_required` unless the human explicitly passes `--prompt gui` on a local desktop for fresh interactive approval. Intended **only for trusted human interactive apps and long-running daemons**—AI agents must **never** invoke `allkey exec`, `allkey copy`, or `allkey reveal`, and must continue using `allkey run`.
- **Non-sensitive metadata entries (`--account` / `--url` / `--no-secret` / `allkey show` / `allkey list -q`)**: Attach `--account` and `--url` (rejecting embedded `scheme://user:pass@host` credentials) to any entry, or store passwordless info entries with `--no-secret` (which refuses to overwrite existing secrets or files). Inspect safely with `allkey show <NAME>` and search with `allkey list -q <TEXT>` (zero plaintext). When syncing `account`/`url` fields across multiple machines, upgrade all writing clients to the latest version (older `v0.5.1` clients can read safely, but writing from `v0.5.1` drops unknown fields; starting from this release, unknown future fields are preserved automatically across writes).

### 3. Never Get Locked Out: Offline Emergency Recovery (`allkey recovery`)

Worried about forgetting your single master password? Run once:

```bash
allkey recovery
```

This prints a high-entropy, human-readable offline recovery code (`AK-XXXX-...`, shown once and never saved to disk) and exports a standard `age` emergency backup `<vault>.recovery.age`. Write the code down in a physical notebook or offline safe so you can always recover your vault.

### 4. Honest Threat Model: What It Protects vs. What It Doesn't

Trustworthy security tools must be upfront about both their strengths and their boundaries:

| What `allkey` Protects Against | What `allkey` Does NOT Protect Against |
| --- | --- |
| **At-rest & cloud storage leaks**: Only a single standard `age` ciphertext file touches disk or cloud storage; useless without your master passphrase | **Compromised OS / root / same-UID malware**: While unlocked, same-user malware could access the OS keychain / kernel `@u` keyring or `/proc/<pid>/environ`; run `allkey lock` when stepping away on shared machines |
| **AI context leaks, encoding bypasses & rogue disk dumps**: `list`/`scan`/`mcp` emit zero plaintext; `set` forbids CLI args; `run` scrubs plaintext + Base64/URL/Hex variants; `apply` enforces real-TTY human confirmation | **Malicious child binaries exfiltrating directly**: Real-time redaction prevents accidental logging and common encoding bypasses, not a *malicious* binary applying custom ciphers or phoning home; run only trusted tools under `allkey run` |
| **Clobbering & loose permissions**: Saves `.bak.<timestamp>` before overwriting and enforces `0600` (`0700` on `~/.ssh`) on Unix | **Weak master passphrases**: `scrypt` slows brute force dramatically, but trivial passwords like `123456` remain vulnerable; use 4–5 random words and store an `allkey recovery` code offline |
| **Headless Linux zero-disk caching**: Install `keyutils` (`sudo apt install keyutils`) for kernel-memory `keyctl` caching on minimal servers | **Minimal Linux lacking both `secret-tool` and `keyutils`**: Refuses insecure disk fallback by default unless you install `keyutils` or explicitly opt in with `--allow-file-cache` |

### 5. Complete CLI Reference (All Management & Query Commands Support `--json`)

| Command | Description |
| --- | --- |
| `allkey init [--vault <path>] [--force] [--no-unlock] [--ttl <secs>] [--json]` | Initialize a standard `.age` vault (auto-unlocks by default) |
| `allkey unlock [--ttl <secs>] [--allow-file-cache] [--json]` | Verify passphrase and cache in OS-native / Linux kernel `keyctl` memory keyring (8h TTL) |
| `allkey lock [--json]` | Clear active unlock session and scrub legacy caches immediately |
| `allkey recovery [--out <path>] [--json]` | Generate offline recovery code (`AK-XXXX-...`) & export `<vault>.recovery.age` |
| `allkey scan [--json]` | Zero-leak inventory of local credential paths & permissions (never reads contents) |
| `allkey set <NAME> [--account <text>] [--url <url>] [--preset <p>] [--note "<text>"] [--stdin \| --no-secret] [--json]` | Store a secret via hidden prompt or `--stdin`, or store non-sensitive metadata with `--no-secret` (forbids CLI plaintext secrets and embedded URL passwords) |
| `allkey set-file <NAME> --file <path> [--target <path>] [--preset <p>] [--mode <octal>] [--json]` | Encrypt and store a multi-line config or private key file |
| `allkey import <ssh\|github\|npm\|pypi\|wireguard\|apple-dev\|proxy\|notes> [--file <path>] [--clipboard] [--dry-run] [--yes] [--json]` | Import existing local configs or offline-parse plaintext notes |
| `allkey paste [--clipboard] [--clear-clipboard] [--stdin] [--file <path>] [--dry-run] [--yes] [--json]` | Offline clipboard migration shortcut (masked preview + clipboard auto-clear) |
| `allkey notes list [--folder <name>] [--dir <path>] [--json]` | Blind Migration Step 1: list unlocked Apple Notes or local folder (zero plaintext) |
| `allkey notes mask [--title <title> \| --id <id> \| --file <path> \| --clipboard \| --stdin] [--json]` | Blind Migration Step 2: 4-sieve local masking into `__SECRET_N__` placeholders |
| `allkey notes commit --session <id> (--mapping <json> \| --mapping-file <path>) [--json]` | Blind Migration Step 3: re-hydrate real secrets locally into `vault.age` (Auto-Sync) & wipe temp session |
| `allkey cloud <icloud\|github\|webdav\|dir\|push\|pull\|status\|off> [--json]` | Zero-knowledge encrypted cloud sync + Auto-Sync |
| `allkey list [--preset <p>] [-q/--query <text>] [--json]` | AI-safe metadata catalog with preset/query filtering (`kv`/`info`/`file`, account, url, note; zero plaintext) |
| `allkey show <NAME> [--json]` | AI-safe single-entry metadata view (account, url, note, secret status; zero plaintext) |
| `allkey presets [--json]` | Show the 8 built-in credential presets & key templates |
| `allkey rm <NAME> [--json]` | Remove an entry from the vault |
| `allkey copy <NAME> [--ttl <1..300>]` | Human-only: strict 3-stream TTY + forced re-auth; copies KV secret to OS clipboard with verified auto-clear (default 30s, no `--json`) |
| `allkey reveal <NAME>` | Human-only: strict 3-stream TTY + forced re-auth; warns and displays KV plaintext once on local terminal (no `--json`) |
| `allkey run [--prompt <mode>] [--non-interactive] [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]` | AI-blind execution: in-memory env injection + 4KB sliding-window redaction |
| `allkey exec [--prompt <mode>] [--non-interactive] [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]` | Human-only direct unredacted execution (Unix `exec` / Windows direct child); never reuses unlocked sessions over non-TTY pipes (requires `ALLKEY_PASSPHRASE` or local `--prompt gui` approval); NEVER for AI agents |
| `allkey apply [<preset>\|all] [--dry-run] [--yes] [--json]` | Restore credentials for the current OS (real-TTY confirmation, `.bak` backup, `0600`/`0700`) |
| `allkey sync [--dir <path> \| --git <repo> \| --ssh <user@host:path>] [--json]` | Peer-to-peer bidirectional sync for encrypted `vault.age` |
| `allkey update [--check] [--version <tag>] [--method <auto\|homebrew\|direct>] [--force] [--json]` | Dual-channel updater: delegates Homebrew Cellar installs to `brew upgrade`, guides Cargo installs, and atomically updates standalone binaries with mandatory `SHA256SUMS.txt` verification |
| `allkey ui [--no-open] [--idle-timeout <30..3600>]` | Human-only: launch an embedded `127.0.0.1` ephemeral-port local web console (strict 3-stream TTY, zero-plaintext list, 30s auto-clear clipboard copy, re-auth reveal, idle auto-wipe & exit; NEVER for AI agents) |
| `allkey mcp` | Start native stdio JSON-RPC 2.0 MCP server (6 zero-plaintext tools) |

---

## Sister Tools: A Complete Zero-Leak Pure-Rust AI Stack

- **`allkey`** guards **credential intake & daily AI-blind usage**: consolidates every password, API key, SSH key, WireGuard `.conf`, and Apple `.p8` into one standard `age` vault so AI can work and tidy up notes without ever seeing plaintext.
- **[`safepush`](https://github.com/jqlong17/safepush)** guards **the outbound GitHub gate globally**: one-time `safepush init --global` installs a global Git hook across all existing and new repos, catching 45+ secret formats, local paths / real IPs / personal domains & emails, accidental `.env` / `.p8` commits, and photo GPS EXIF in milliseconds—guiding you straight to `allkey set <KEY_NAME>` whenever a secret is blocked.
- **[`bot2bot`](https://github.com/jqlong17/bot2bot)** enables **multi-machine AI CLI teaming**: combine all three for a complete, zero-leak pure-Rust AI productivity foundation.

---

## License

MIT © 2026 Ruska R
