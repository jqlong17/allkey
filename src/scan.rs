use crate::error::Result;
use crate::paths::{current_os_name, home_dir};
use crate::presets::PRESETS;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct ScanItem {
    pub preset: String,
    pub category: String,
    pub source_type: String, // "file" | "env"
    pub location: String,
    pub status: String, // "found" | "empty" | "permission_denied"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unix_mode: Option<String>,
    pub import_hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub os: String,
    pub zero_leak_guarantee: bool,
    pub found_count: usize,
    pub items: Vec<ScanItem>,
}

/// Zero-leak credential inventory scanner.
/// NEVER reads file contents or environment variable values; inspects only metadata & existence.
pub fn scan_local_credentials() -> Result<ScanReport> {
    let home = home_dir()?;
    let mut items = Vec::new();

    // 1. Proxy (Clash / Mihomo / Clash Verge)
    let proxy_candidates = [
        home.join(".config/mihomo/config.yaml"),
        home.join(".config/clash/config.yaml"),
        home.join(".config/clash-verge/config.yaml"),
        home.join("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/config.yaml"),
    ];
    for p in &proxy_candidates {
        if let Some(item) = inspect_file(
            "proxy",
            "Proxy / Clash / Mihomo",
            p,
            "allkey import proxy --file <path>  # or: allkey set CLASH_SUB_URL --preset proxy",
        ) {
            items.push(item);
        }
    }

    // 2. VPN (WireGuard + Tailscale)
    scan_dir_extension(
        &home.join(".config/wireguard"),
        "conf",
        "vpn",
        "WireGuard Tunnel",
        "allkey import wireguard --file <path>",
        &mut items,
    );
    scan_dir_extension(
        &home.join("wireguard-configs"),
        "conf",
        "vpn",
        "WireGuard Tunnel",
        "allkey import wireguard --file <path>",
        &mut items,
    );
    #[cfg(unix)]
    {
        let etc_wg = Path::new("/etc/wireguard");
        if etc_wg.exists() {
            match fs::read_dir(etc_wg) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("conf") {
                            if let Some(item) = inspect_file(
                                "vpn",
                                "WireGuard Tunnel (/etc/wireguard)",
                                &p,
                                "allkey import wireguard --file <path>",
                            ) {
                                items.push(item);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    items.push(ScanItem {
                        preset: "vpn".to_string(),
                        category: "WireGuard Tunnel (/etc/wireguard)".to_string(),
                        source_type: "file".to_string(),
                        location: "/etc/wireguard".to_string(),
                        status: "permission_denied".to_string(),
                        size_bytes: None,
                        unix_mode: None,
                        import_hint: "sudo cat /etc/wireguard/<name>.conf | allkey set-file ...".to_string(),
                    });
                }
                Err(_) => {}
            }
        }
    }

    // 3. SSH
    let ssh_candidates = [
        ("SSH Private Key (ed25519)", home.join(".ssh/id_ed25519")),
        ("SSH Public Key (ed25519)", home.join(".ssh/id_ed25519.pub")),
        ("SSH Private Key (rsa)", home.join(".ssh/id_rsa")),
        ("SSH Config", home.join(".ssh/config")),
    ];
    for (cat, p) in &ssh_candidates {
        if let Some(item) = inspect_file("ssh", cat, p, "allkey import ssh") {
            items.push(item);
        }
    }

    // 4. GitHub
    let github_candidates = [
        ("Git Credentials Store", home.join(".git-credentials")),
        ("GitHub CLI (gh) Hosts", home.join(".config/gh/hosts.yml")),
    ];
    for (cat, p) in &github_candidates {
        if let Some(item) = inspect_file("github", cat, p, "allkey import github") {
            items.push(item);
        }
    }

    // 5. Cloudflare / Wrangler
    let cf_candidates = [
        ("Cloudflare Env File", home.join(".config/cloudflare/env")),
        ("Wrangler OAuth Config", home.join(".config/.wrangler/config/default.toml")),
        ("Wrangler Legacy Config", home.join(".wrangler/config/default.toml")),
    ];
    for (cat, p) in &cf_candidates {
        if let Some(item) = inspect_file(
            "cloudflare",
            cat,
            p,
            "allkey set CLOUDFLARE_API_TOKEN --preset cloudflare",
        ) {
            items.push(item);
        }
    }

    // 6. Package registries (npm / PyPI / Hugging Face)
    if let Some(item) = inspect_file("pkg", "npm Credentials", &home.join(".npmrc"), "allkey import npm") {
        items.push(item);
    }
    if let Some(item) = inspect_file("pkg", "PyPI Credentials", &home.join(".pypirc"), "allkey import pypi") {
        items.push(item);
    }
    if let Some(item) = inspect_file(
        "pkg",
        "Hugging Face Token",
        &home.join(".cache/huggingface/token"),
        "allkey set HF_TOKEN --preset pkg",
    ) {
        items.push(item);
    }

    // 7. Apple Developer (.p8)
    scan_dir_extension(
        &home.join(".appstoreconnect/private_keys"),
        "p8",
        "apple-dev",
        "App Store Connect .p8 Key",
        "allkey import apple-dev --file <path>",
        &mut items,
    );
    scan_dir_extension(
        &home.join(".private_keys"),
        "p8",
        "apple-dev",
        "App Store Connect .p8 Key",
        "allkey import apple-dev --file <path>",
        &mut items,
    );

    // 8. Environment variable presence (checks ONLY existence, NEVER reads value!)
    for spec in PRESETS {
        for key in spec.kv_keys {
            if std::env::var_os(key).is_some() {
                items.push(ScanItem {
                    preset: spec.id.to_string(),
                    category: spec.title.to_string(),
                    source_type: "env".to_string(),
                    location: format!("env:{key}"),
                    status: "found".to_string(),
                    size_bytes: None,
                    unix_mode: None,
                    import_hint: format!("allkey set {key} --preset {}", spec.id),
                });
            }
        }
    }

    let found_count = items.iter().filter(|i| i.status == "found").count();
    Ok(ScanReport {
        os: current_os_name().to_string(),
        zero_leak_guarantee: true,
        found_count,
        items,
    })
}

fn scan_dir_extension(
    dir: &Path,
    ext: &str,
    preset: &str,
    category: &str,
    hint: &str,
    out: &mut Vec<ScanItem>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case(ext))
                .unwrap_or(false)
        })
        .collect();
    paths.sort();
    for p in paths {
        if let Some(item) = inspect_file(preset, category, &p, hint) {
            out.push(item);
        }
    }
}

fn inspect_file(preset: &str, category: &str, path: &Path, hint: &str) -> Option<ScanItem> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return None,
    };
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    let status = if size == 0 { "empty" } else { "found" };

    #[cfg(unix)]
    let unix_mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(format!("{:04o}", meta.permissions().mode() & 0o777))
    };
    #[cfg(not(unix))]
    let unix_mode: Option<String> = None;

    Some(ScanItem {
        preset: preset.to_string(),
        category: category.to_string(),
        source_type: "file".to_string(),
        location: path.display().to_string(),
        status: status.to_string(),
        size_bytes: Some(size),
        unix_mode,
        import_hint: hint.replace("<path>", &path.display().to_string()),
    })
}
