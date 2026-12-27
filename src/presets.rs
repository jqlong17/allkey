use crate::error::{AppError, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PresetSpec {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub kv_keys: &'static [&'static str],
    pub file_examples: &'static [&'static str],
    pub apply_behavior: &'static str,
}

pub const PRESETS: &[PresetSpec] = &[
    PresetSpec {
        id: "proxy",
        category: "1. Proxy & Clash/Mihomo",
        title: "Proxy / Subscription (Clash & Mihomo)",
        summary: "Manage Clash/Mihomo subscription URLs, config YAML, and HTTP/HTTPS proxy settings.",
        kv_keys: &[
            "CLASH_SUB_URL",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
        ],
        file_examples: &["~/.config/mihomo/config.yaml"],
        apply_behavior: "Fetches CLASH_SUB_URL (safe default: tun.enable=false) into ~/.config/mihomo/config.yaml (0600) and writes ~/.config/allkey/proxy.env.",
    },
    PresetSpec {
        id: "vpn",
        category: "2. VPN & Mesh (WireGuard + Tailscale)",
        title: "WireGuard & Tailscale",
        summary: "Store multi-line WireGuard .conf tunnels and Tailscale reusable auth keys.",
        kv_keys: &["TS_AUTHKEY"],
        file_examples: &["~/.config/wireguard/wg-home.conf", "/etc/wireguard/wg0.conf"],
        apply_behavior: "Exports WireGuard .conf files (0600) for the current OS and runs `tailscale up --authkey` without shell history when Tailscale is installed.",
    },
    PresetSpec {
        id: "ssh",
        category: "3. SSH Keys & Config",
        title: "SSH Passwordless Login",
        summary: "Encrypt and restore ~/.ssh/id_ed25519, .pub keys, and ~/.ssh/config safely.",
        kv_keys: &[],
        file_examples: &["~/.ssh/id_ed25519", "~/.ssh/id_ed25519.pub", "~/.ssh/config"],
        apply_behavior: "Restores SSH keys and config with backup-before-overwrite, locking ~/.ssh (0700) and private keys (0600).",
    },
    PresetSpec {
        id: "ai",
        category: "4. AI LLMs & Agent CLIs",
        title: "AI Models & Coding Agents",
        summary: "Standard keys for Codex, Claude Code, Gemini, DeepSeek, OpenRouter, SiliconFlow, DashScope, and Moonshot.",
        kv_keys: &[
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENROUTER_API_KEY",
            "SILICONFLOW_API_KEY",
            "DASHSCOPE_API_KEY",
            "MOONSHOT_API_KEY",
        ],
        file_examples: &[],
        apply_behavior: "Writes ~/.config/allkey/ai.env (0600); recommended to use `allkey run --preset ai -- <cmd>` for zero-disk AI-blind execution.",
    },
    PresetSpec {
        id: "github",
        category: "5. GitHub & gh CLI",
        title: "GitHub Git Push/Pull + gh CLI",
        summary: "Manage GitHub PAT tokens for git credential store and `gh` CLI authentication.",
        kv_keys: &["GITHUB_TOKEN", "GITHUB_USERNAME"],
        file_examples: &[],
        apply_behavior: "Updates ~/.git-credentials (0600), sets `git config --global credential.helper store`, and pipes token into `gh auth login --with-token` if installed.",
    },
    PresetSpec {
        id: "cloudflare",
        category: "6. Cloudflare Workers & Tunnel",
        title: "Cloudflare Workers / Wrangler / Tunnel",
        summary: "Manage Cloudflare API token, Account ID, and Tunnel tokens for zero-leak deploys.",
        kv_keys: &[
            "CLOUDFLARE_API_TOKEN",
            "CLOUDFLARE_ACCOUNT_ID",
            "CLOUDFLARE_TUNNEL_TOKEN",
        ],
        file_examples: &[],
        apply_behavior: "Writes ~/.config/cloudflare/env (0600) or use `allkey run --preset cloudflare -- npx wrangler deploy`.",
    },
    PresetSpec {
        id: "email",
        category: "7. Email & Bot Webhooks",
        title: "SMTP / Resend / Bot Notifications",
        summary: "Manage Resend API keys, SMTP credentials, and Feishu/WeCom/Telegram Bot webhooks.",
        kv_keys: &[
            "RESEND_API_KEY",
            "SMTP_HOST",
            "SMTP_PORT",
            "SMTP_USER",
            "SMTP_PASS",
            "FEISHU_WEBHOOK_URL",
            "WECOM_WEBHOOK_URL",
            "TELEGRAM_BOT_TOKEN",
            "TELEGRAM_CHAT_ID",
        ],
        file_examples: &[],
        apply_behavior: "Writes ~/.config/allkey/email.env (0600) or inject on-demand via `allkey run --preset email -- <cmd>`.",
    },
    PresetSpec {
        id: "pkg",
        category: "8a. Package Registries",
        title: "npm / PyPI / Hugging Face Publishing",
        summary: "Manage package registry tokens for npm, PyPI, and Hugging Face.",
        kv_keys: &["NPM_TOKEN", "PYPI_TOKEN", "HF_TOKEN"],
        file_examples: &["~/.npmrc", "~/.pypirc", "~/.cache/huggingface/token"],
        apply_behavior: "Safely restores ~/.npmrc (0600), ~/.pypirc (0600), and ~/.cache/huggingface/token (0600) with backups.",
    },
    PresetSpec {
        id: "apple-dev",
        category: "8b. Apple Indie Dev & App Store Connect",
        title: "Apple Developer & App Store Connect (.p8)",
        summary: "Manage ASC_KEY_ID, ASC_ISSUER_ID, and multi-line App Store Connect .p8 private key files.",
        kv_keys: &["ASC_KEY_ID", "ASC_ISSUER_ID"],
        file_examples: &["~/.appstoreconnect/private_keys/AuthKey_EXAMPLE.p8"],
        apply_behavior: "Restores .p8 private key files (0600) and writes ~/.config/allkey/apple-dev.env (0600).",
    },
];

pub fn find_preset(id: &str) -> Option<&'static PresetSpec> {
    let lower = id.to_ascii_lowercase();
    PRESETS.iter().find(|p| p.id == lower)
}

pub fn infer_preset_for_key(name: &str) -> Option<&'static str> {
    let upper = name.to_ascii_uppercase();
    for spec in PRESETS {
        if spec.kv_keys.iter().any(|k| *k == upper) {
            return Some(spec.id);
        }
    }
    if upper.starts_with("SSH_") {
        return Some("ssh");
    }
    if upper.starts_with("WG_") || upper.contains("WIREGUARD") || upper.starts_with("TS_") {
        return Some("vpn");
    }
    if upper.starts_with("CLASH_") || upper.contains("PROXY") || upper.contains("MIHOMO") {
        return Some("proxy");
    }
    if upper.starts_with("ASC_") || upper.contains("APPLE") || upper.ends_with("_P8") {
        return Some("apple-dev");
    }
    if upper.starts_with("CLOUDFLARE_") || upper.starts_with("CF_") {
        return Some("cloudflare");
    }
    if upper.starts_with("GITHUB_") || upper.starts_with("GH_") {
        return Some("github");
    }
    None
}

/// Resolve an explicit `--preset` argument (case-insensitive, allowing built-in presets or `custom`)
/// or infer a default preset from the entry name when omitted.
pub fn resolve_preset_arg(explicit: Option<&str>, entry_name: &str) -> Result<Option<String>> {
    if let Some(p) = explicit {
        let lower = p.to_ascii_lowercase();
        if lower == "custom" || find_preset(&lower).is_some() {
            return Ok(Some(lower));
        }
        return Err(AppError::invalid_input(format!(
            "Unknown preset '{p}'. Valid presets: proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev, custom"
        )));
    }
    Ok(infer_preset_for_key(entry_name).map(|s| s.to_string()))
}
