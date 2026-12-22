# AGENTS.md — AI Collaboration Guide for `allkey`

`allkey` is a single-binary Rust CLI and native stdio MCP server for AI-blind, `age`-encrypted credential management across macOS, Linux, and Windows.

> For **using** `allkey` as an AI assistant (zero-plaintext credential lookup, `allkey run`, 3-step blind Apple Notes migration, and new-machine setup), follow [SKILL.md](./SKILL.md).

## Non-Negotiable Security Invariants

Any code, docs, or tooling change in this repository **must preserve** these core guarantees:

1. **Zero plaintext exposure to AI**: `list`, `scan`, `presets`, `notes list`, `notes mask`, `notes commit`, and all `allkey mcp` tools must never return raw secret values or private file contents.
2. **No CLI plaintext arguments**: `allkey set` must only read secrets from hidden TTY prompts or `--stdin` (never positional/flag values that leak into shell history or `ps`).
3. **Standard cryptography only**: Vault encryption uses upstream Rust `age` (`scrypt` + `ChaCha20-Poly1305`) with `zeroize` memory scrubbing. Never introduce custom encryption schemes.
4. **Zero-disk unlock by default**: `allkey unlock` uses OS-native secure storage (macOS Keychain, Windows DPAPI, Linux `secret-tool`, or Linux kernel `keyctl`). File-cache fallback stays disabled unless `--allow-file-cache` is explicitly passed.
5. **Bounded real-time redaction**: `allkey run` injects secrets in memory and scrubs `stdout`/`stderr` through a bounded 4KB sliding window covering plaintext, standard/URL-safe Base64, URL-encoded, and lower/upper Hex forms.
6. **Real-TTY guard on disk restore**: Non-`--dry-run` `allkey apply` requires an interactive TTY and explicit human `y` confirmation, creates `.bak` backups before overwriting, and enforces `0600`/`0700` permissions on Unix.

## Repository Map

- `src/cli.rs` — Clap CLI definition and subcommand dispatch (`--json` supported across management/query commands).
- `src/vault.rs` — Standard `age` vault load/save, entry validation, and offline recovery bundle generation.
- `src/session.rs` — OS-native and Linux kernel `keyctl` passphrase session caching.
- `src/run.rs` — In-memory env injection and 4KB bounded sliding-window redactor.
- `src/mcp.rs` — Native stdio JSON-RPC 2.0 MCP server exposing the 6 zero-plaintext tools.
- `src/notes_blind.rs` — 4-sieve offline extractor and 3-step blind Apple Notes migration (`list` → `mask` → `commit`).
- `src/notes.rs` & `src/import.rs` — Offline clipboard/file notes parser (`paste`) and local config importers.
- `src/cloud.rs` & `src/sync.rs` — Zero-knowledge cloud sync (iCloud, private GitHub repo, WebDAV, synced dir) and P2P sync.
- `src/update.rs` — Dual-channel updater (Homebrew Cellar delegation, Cargo detection, and SHA-256 verified direct GitHub Release atomic self-update).
- `src/apply.rs`, `src/presets.rs`, `src/scan.rs` — 8 built-in presets, zero-leak local scan, and OS-aware restoration.
- `SKILL.md` — Universal Agent Skill instructions for Claude Code, Antigravity, Codex, and Cursor.
- `server.json` & `glama.json` — Standard MCP Registry and Glama directory metadata.
- `packaging/homebrew/allkey.rb` & `scripts/render-homebrew-formula.sh` — Homebrew Formula template and CI renderer for GitHub Releases binaries.

## Verification Checklist

Before committing or opening a pull request:

```bash
# Run full unit & integration test suite
cargo test --locked

# Verify crate packaging excludes large README assets
cargo package --list --allow-dirty

# Scan outbound diff for accidental secrets or local paths (if safepush is installed)
safepush scan --range origin/main..HEAD
```

Keep commits focused, avoid adding unnecessary dependencies, and never commit real credentials, local absolute paths, personal emails, or `.age` vault files.
