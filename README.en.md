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

## Why `allkey`?

Developers in the AI coding era face three recurring credential headaches:

1. **Pasting plaintext secrets into AI chats**: Asking Antigravity, Claude Code, or Codex to deploy Cloudflare Workers, call LLM APIs, or publish packages risks leaking raw tokens into conversation context or error stack traces.
2. **Scattered plaintext files everywhere**: `.env` files, SSH keys, WireGuard `.conf` tunnels, Clash subscriptions, `.npmrc`, and App Store Connect `.p8` keys end up scattered across disks and notes.
3. **Painful new-machine bootstrapping**: Every time you switch to a new Mac, Linux HomeLab server, or Windows workstation, reconfiguring proxy subscriptions, VPNs, SSH, GitHub, Cloudflare, and LLM keys eats half a day.

`allkey` solves all three in a **single zero-C-dependency pure Rust binary**:
- **Zero homegrown crypto**: Built 100% on the official Rust `age` crate (`scrypt` + `ChaCha20-Poly1305`) + `zeroize` memory scrubbing. Your entire vault is a single standard `~/.allkey/vault.age` file — decryptable anytime with the upstream `age -d` CLI.
- **AI-blind execution + real-time redaction**: `allkey run` decrypts required keys in memory, injects them into child process env vars, and filters both `stdout` and `stderr` in real time — replacing any injected secret (length ≥ 6) with `[REDACTED:<NAME>]`.
- **Protocol-level metadata-only MCP server**: `allkey mcp` exposes only `allkey_list`, `allkey_scan`, and `allkey_presets`, refusing any plaintext secret retrieval at the protocol layer.
- **OS-native session caching (no OpenSSL/libdbus C headers)**: `allkey unlock` delegates to macOS `/usr/bin/security` (Keychain via stdin), Windows PowerShell DPAPI (CurrentUser scope), or Linux `secret-tool` (falling back safely to a `0600` TTL-expiring session file on headless servers).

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
# 1. Initialize an age-encrypted vault (~/.allkey/vault.age by default)
allkey init

# 2. Unlock into OS-native credential cache
allkey unlock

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

# 6. AI-blind execution with real-time stdout/stderr redaction
allkey list --json
allkey run --preset cloudflare -- npx wrangler deploy

# 7. Sync encrypted vault.age across machines & bootstrap a new computer in 10s
allkey sync --dir ~/Sync/allkey
# On the new machine:
allkey unlock
allkey apply all --dry-run --json
allkey apply all
```

---

## CLI Reference (All Management/Query Commands Support `--json`)

- `allkey init [--vault <path>] [--force] [--json]`
- `allkey unlock [--ttl <secs>] [--json]` / `allkey lock [--json]`
- `allkey scan [--json]` — zero-leak local credential inventory
- `allkey set <NAME> [--preset <p>] [--note "<text>"] [--stdin] [--json]`
- `allkey set-file <NAME> --file <path> [--target <path>] [--preset <p>] [--mode <octal>] [--json]`
- `allkey import <ssh|github|npm|pypi|wireguard|apple-dev|proxy> [--file <path>] [--json]`
- `allkey list [--preset <p>] [--json]` — AI-safe metadata catalog (zero plaintext)
- `allkey presets [--json]`
- `allkey rm <NAME> [--json]`
- `allkey run [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]`
- `allkey apply [<preset>|all] [--dry-run] [--json]`
- `allkey sync [--dir <path> | --git <repo> | --ssh <user@host:path>] [--json]`
- `allkey mcp` — native stdio JSON-RPC 2.0 MCP server (`allkey_list`, `allkey_scan`, `allkey_presets` only)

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
- **Encryption at rest & during sync**: Only a single standard `age` (`scrypt` + `ChaCha20-Poly1305`) ciphertext file ever touches disk or sync folders (Syncthing / iCloud / private Git / SSH). No lock-in: `age -d ~/.allkey/vault.age` recovers standard JSON anytime.
- **Accidental AI & log leakage**: `list`, `scan`, and `mcp` never emit secret values; `set` refuses CLI value flags (protecting shell history and `ps`); `run` replaces any injected secret (≥ 6 chars) appearing in `stdout` or `stderr` with `[REDACTED:<NAME>]`.
- **Clobbering & loose permissions**: `apply` and `sync` always save `.bak.<timestamp>` before overwriting and enforce `0600` (and `0700` on `~/.ssh`) on Unix.

### What `allkey` Does NOT Protect Against
- **Compromised OS / root / same-UID malware**: While unlocked, processes running under the same user account may access the OS keychain/session cache or inspect child process environments. Run `allkey lock` when stepping away on shared hosts.
- **Malicious child processes**: Real-time stdout/stderr redaction prevents accidental leaks in logs and stack traces, but cannot stop a *malicious* child binary from encoding secrets (e.g. Base64) or exfiltrating them over the network. Only run trusted tools under `allkey run`.
- **Weak master passphrases**: `scrypt` slows brute-force attacks, but short dictionary passwords remain vulnerable. Use a strong multi-word passphrase.
- **Headless Linux fallback**: When `secret-tool` (libsecret) is unavailable, `allkey unlock` falls back to `~/.cache/allkey/session-*.json` (`0600` + TTL expiration). On sensitive servers, prefer short `--ttl` values and run `allkey lock` after work.

---

## Golden Pairing: Guard Your Git Pushes with [`safepush`](https://github.com/jqlong17/safepush)

- **`allkey`** eliminates plaintext sprawl at the source via a single `age`-encrypted vault and real-time redacted `allkey run`.
- **[`safepush`](https://github.com/jqlong17/safepush)** guards the outbound GitHub gate globally across every existing and brand-new repo (`safepush init --global`), catching 45+ secret formats, local paths/real IPs/personal domains/emails, accidental `.env`/`.p8` commits, and JPEG EXIF GPS tags in milliseconds — and guides you straight to `allkey set <KEY_NAME>` whenever a secret is blocked.
- Pair with [`bot2bot`](https://github.com/jqlong17/bot2bot) for multi-machine AI CLI teaming with zero plaintext leaks.

---

## License

MIT © 2026 Ruska R
