use crate::error::{AppError, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const DEFAULT_RELEASE_API_BASE: &str = "https://api.github.com/repos/jqlong17/allkey";
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
pub const MAX_METADATA_BYTES: u64 = 1_048_576; // 1 MiB for Release JSON / SHA256SUMS.txt
pub const MAX_ARCHIVE_BYTES: u64 = 104_857_600; // 100 MiB for release archives

const ALLOWED_GITHUB_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateMethod {
    /// Automatically detect installation channel (Homebrew / Cargo / Direct standalone binary)
    Auto,
    /// Delegate update to Homebrew (`brew upgrade`)
    Homebrew,
    /// Download verified release binary directly from GitHub Releases
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallChannel {
    Homebrew,
    Cargo,
    Direct,
}

impl InstallChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallChannel::Homebrew => "homebrew",
            InstallChannel::Cargo => "cargo",
            InstallChannel::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub channel: InstallChannel,
    pub executable_path: PathBuf,
    pub canonical_path: PathBuf,
    pub homebrew_prefix: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub check: bool,
    pub version: Option<String>,
    pub method: UpdateMethod,
    pub force: bool,
    pub quiet_subprocess: bool,
}

/// Injectable runtime environment for `run_update_with_runtime`.
///
/// Production builds always construct this via `UpdateRuntime::production()` and never read
/// test-override environment variables (`api_base`, `brew_bin`, `target_bin`, `current_version`).
#[derive(Debug, Clone)]
pub struct UpdateRuntime {
    pub api_base: String,
    pub allow_loopback_http: bool,
    pub executable_path: PathBuf,
    pub canonical_path: PathBuf,
    pub current_version: SemVer,
    pub cargo_home: Option<PathBuf>,
    pub brew_bin_override: Option<PathBuf>,
    pub clear_proxy_env: bool,
}

impl UpdateRuntime {
    pub fn production() -> Result<Self> {
        let exe = env::current_exe()
            .map_err(|e| AppError::io("Failed determining current allkey executable path", e))?;
        let canonical = fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
        let current_version = SemVer::parse(env!("CARGO_PKG_VERSION"))?;
        Ok(Self {
            api_base: DEFAULT_RELEASE_API_BASE.to_string(),
            allow_loopback_http: false,
            executable_path: exe,
            canonical_path: canonical,
            current_version,
            cargo_home: resolve_cargo_home(),
            brew_bin_override: None,
            clear_proxy_env: false,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateReport {
    pub status: String,
    pub channel: InstallChannel,
    pub method_used: String,
    pub current_version: String,
    pub latest_version: String,
    pub target_tag: String,
    pub executable_path: String,
    pub canonical_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_hint: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    TarGz,
    Zip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformAsset {
    pub archive_name: &'static str,
    pub inner_binary: &'static str,
    pub archive_kind: ArchiveKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let without_build = stripped.split('+').next().unwrap_or(stripped);
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => {
                if p.is_empty()
                    || !p
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-')
                {
                    return Err(AppError::invalid_input(format!(
                        "Invalid prerelease in version '{raw}'"
                    )));
                }
                (c, Some(p.to_string()))
            }
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major_s = parts
            .next()
            .ok_or_else(|| AppError::invalid_input(format!("Invalid version '{raw}'")))?;
        let minor_s = parts
            .next()
            .ok_or_else(|| AppError::invalid_input(format!("Invalid version '{raw}'")))?;
        let patch_s = parts
            .next()
            .ok_or_else(|| AppError::invalid_input(format!("Invalid version '{raw}'")))?;
        if parts.next().is_some() {
            return Err(AppError::invalid_input(format!(
                "Invalid version '{raw}': expected MAJOR.MINOR.PATCH"
            )));
        }
        let major = major_s
            .parse::<u64>()
            .map_err(|_| AppError::invalid_input(format!("Invalid major version in '{raw}'")))?;
        let minor = minor_s
            .parse::<u64>()
            .map_err(|_| AppError::invalid_input(format!("Invalid minor version in '{raw}'")))?;
        let patch = patch_s
            .parse::<u64>()
            .map_err(|_| AppError::invalid_input(format!("Invalid patch version in '{raw}'")))?;
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    pub fn canonical_string(&self) -> String {
        match &self.pre {
            Some(p) => format!("{}.{}.{}-{p}", self.major, self.minor, self.patch),
            None => format!("{}.{}.{}", self.major, self.minor, self.patch),
        }
    }

    pub fn tag_string(&self) -> String {
        format!("v{}", self.canonical_string())
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut a_parts = a.split('.');
    let mut b_parts = b.split('.');
    loop {
        match (a_parts.next(), b_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ai), Some(bi)) => {
                let ord = match (ai.parse::<u64>(), bi.parse::<u64>()) {
                    (Ok(an), Ok(bn)) => an.cmp(&bn),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => ai.cmp(bi),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
}

/// Map `(std::env::consts::OS, std::env::consts::ARCH)` to the GitHub Release asset metadata.
pub fn platform_asset_for(os: &str, arch: &str) -> Result<PlatformAsset> {
    match (os, arch) {
        ("macos", "aarch64") => Ok(PlatformAsset {
            archive_name: "allkey-macos-arm64.tar.gz",
            inner_binary: "allkey-macos-arm64",
            archive_kind: ArchiveKind::TarGz,
        }),
        ("linux", "x86_64") => Ok(PlatformAsset {
            archive_name: "allkey-linux-x86_64.tar.gz",
            inner_binary: "allkey-linux-x86_64",
            archive_kind: ArchiveKind::TarGz,
        }),
        ("linux", "aarch64") => Ok(PlatformAsset {
            archive_name: "allkey-linux-arm64.tar.gz",
            inner_binary: "allkey-linux-arm64",
            archive_kind: ArchiveKind::TarGz,
        }),
        ("windows", "x86_64") => Ok(PlatformAsset {
            archive_name: "allkey-windows-x86_64.zip",
            inner_binary: "allkey-windows-x86_64.exe",
            archive_kind: ArchiveKind::Zip,
        }),
        _ => Err(AppError::new(
            "unsupported_platform",
            format!(
                "No prebuilt release binary is published for {os}/{arch}. \
                 Update from source with `cargo install allkey --locked`."
            ),
        )),
    }
}

/// Detect whether `canonical_path` resides inside a Homebrew Cellar (`<prefix>/Cellar/allkey/...`)
/// and return the `<prefix>` if matched.
pub fn detect_homebrew_prefix(canonical_path: &Path) -> Option<PathBuf> {
    let comps: Vec<Component<'_>> = canonical_path.components().collect();
    for idx in 0..comps.len() {
        let is_cellar = matches!(
            comps[idx],
            Component::Normal(s) if s.to_str() == Some("Cellar")
        );
        if !is_cellar {
            continue;
        }
        let next_is_allkey = comps.get(idx + 1).is_some_and(|c| {
            matches!(c, Component::Normal(s) if s.to_str() == Some("allkey"))
        });
        if next_is_allkey && idx > 0 {
            let mut prefix = PathBuf::new();
            for c in &comps[..idx] {
                prefix.push(c.as_os_str());
            }
            return Some(prefix);
        }
    }
    None
}

/// Detect whether an executable path lives inside Cargo's `bin` directory (`$CARGO_HOME/bin` or `~/.cargo/bin`).
pub fn is_cargo_bin_path(exe_path: &Path, canonical_path: &Path, cargo_home: Option<&Path>) -> bool {
    let Some(cargo_dir) = cargo_home else {
        return false;
    };
    let cargo_bin = cargo_dir.join("bin");
    let canonical_cargo_bin = fs::canonicalize(&cargo_bin).unwrap_or_else(|_| cargo_bin.clone());
    [exe_path, canonical_path].iter().any(|p| {
        p.parent()
            .is_some_and(|parent| parent == cargo_bin || parent == canonical_cargo_bin)
    })
}

fn resolve_cargo_home() -> Option<PathBuf> {
    if let Ok(val) = env::var("CARGO_HOME") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir().map(|h| h.join(".cargo"))
}

pub fn detect_install_channel(
    exe_path: &Path,
    canonical_path: &Path,
    cargo_home: Option<&Path>,
) -> ChannelInfo {
    if let Some(prefix) = detect_homebrew_prefix(canonical_path) {
        return ChannelInfo {
            channel: InstallChannel::Homebrew,
            executable_path: exe_path.to_path_buf(),
            canonical_path: canonical_path.to_path_buf(),
            homebrew_prefix: Some(prefix),
        };
    }

    if is_cargo_bin_path(exe_path, canonical_path, cargo_home) {
        return ChannelInfo {
            channel: InstallChannel::Cargo,
            executable_path: exe_path.to_path_buf(),
            canonical_path: canonical_path.to_path_buf(),
            homebrew_prefix: None,
        };
    }

    ChannelInfo {
        channel: InstallChannel::Direct,
        executable_path: exe_path.to_path_buf(),
        canonical_path: canonical_path.to_path_buf(),
        homebrew_prefix: None,
    }
}

/// Parse a standard `SHA256SUMS.txt` file (`<64-hex>  <filename>`) and return the expected lowercase hex digest.
pub fn parse_sha256sums(contents: &str, asset_name: &str) -> Result<String> {
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file_part) = parts.next() else {
            continue;
        };
        let cleaned = file_part
            .trim_start_matches('*')
            .trim_start_matches("./");
        let file_base = Path::new(cleaned)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cleaned);
        if file_base == asset_name {
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(AppError::new(
                    "checksum_invalid",
                    format!("Malformed SHA-256 entry for {asset_name} in {SHA256SUMS_ASSET_NAME}"),
                ));
            }
            return Ok(hash.to_ascii_lowercase());
        }
    }
    Err(AppError::new(
        "checksum_missing",
        format!("Asset '{asset_name}' not found in {SHA256SUMS_ASSET_NAME}"),
    ))
}

/// Compute SHA-256 lowercase hex digest of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)
        .map_err(|e| AppError::io(&format!("Failed opening {} for hashing", path.display()), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            AppError::io(&format!("Failed reading {} for hashing", path.display()), e)
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn curl_bin() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "curl.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "curl"
    }
}

fn extract_url_authority<'a>(url: &'a str, scheme_prefix: &str) -> Option<&'a str> {
    let rest = url.strip_prefix(scheme_prefix)?;
    let end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(authority)
}

fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.starts_with('[') {
        return None;
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty()
                || port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some((host, Some(port)))
        }
        None => Some((authority, None)),
    }
}

/// Validate an update URL.
///
/// In production (`allow_loopback_http == false`), requires `https://` with no userinfo and pins
/// the host to official GitHub Release domains (`api.github.com`, `github.com`,
/// `objects.githubusercontent.com`, `release-assets.githubusercontent.com`).
pub fn validate_update_url(url: &str, allow_loopback_http: bool) -> Result<()> {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
    {
        return Err(AppError::invalid_input(format!(
            "Invalid update URL: {url}"
        )));
    }

    if let Some(authority) = extract_url_authority(url, "https://") {
        if let Some((host, port)) = split_host_port(authority) {
            let port_ok = port.is_none() || port == Some(443);
            let host_lower = host.to_ascii_lowercase();
            if port_ok && ALLOWED_GITHUB_HOSTS.contains(&host_lower.as_str()) {
                return Ok(());
            }
        }
        return Err(AppError::invalid_input(format!(
            "Refusing update URL outside allowed GitHub Release hosts: {url}"
        )));
    }

    if allow_loopback_http {
        if let Some(authority) = extract_url_authority(url, "http://") {
            if let Some((host, _port)) = split_host_port(authority) {
                let host_lower = host.to_ascii_lowercase();
                if host_lower == "127.0.0.1" || host_lower == "localhost" {
                    return Ok(());
                }
            }
        }
    }

    Err(AppError::invalid_input(format!(
        "Refusing insecure or disallowed update URL: {url}"
    )))
}

fn resolve_github_token() -> Option<Zeroizing<String>> {
    for var in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !trimmed.chars().any(|c| c.is_ascii_control()) {
                return Some(Zeroizing::new(trimmed.to_string()));
            }
        }
    }
    None
}

fn curl_escape(raw: &str) -> Zeroizing<String> {
    Zeroizing::new(raw.replace('\\', "\\\\").replace('"', "\\\""))
}

fn apply_proxy_policy(cmd: &mut Command, clear_proxy_env: bool) {
    if clear_proxy_env {
        cmd.env("NO_PROXY", "127.0.0.1,localhost");
        for k in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            cmd.env_remove(k);
        }
    }
}

fn http_get_text(
    url: &str,
    runtime: &UpdateRuntime,
    send_github_headers: bool,
) -> Result<String> {
    validate_update_url(url, runtime.allow_loopback_http)?;
    let token = if send_github_headers && !runtime.allow_loopback_http {
        resolve_github_token()
    } else {
        None
    };

    let max_size_str = MAX_METADATA_BYTES.to_string();
    let mut cmd = Command::new(curl_bin());
    cmd.args([
        "-q",
        "-sS",
        "-L",
        "--max-redirs",
        "5",
        "-H",
        "User-Agent: allkey-cli",
        "--max-time",
        "30",
        "--max-filesize",
        &max_size_str,
        "-w",
        "\n%{http_code}\n%{url_effective}",
    ]);
    if !runtime.allow_loopback_http {
        cmd.args(["--proto", "=https", "--proto-redir", "=https"]);
    }
    if send_github_headers {
        cmd.args([
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "X-GitHub-Api-Version: 2022-11-28",
        ]);
    }
    apply_proxy_policy(&mut cmd, runtime.clear_proxy_env);
    if token.is_some() {
        cmd.args(["-K", "-"]).stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking curl for update check: {e}")))?;

    if let Some(tok) = token {
        if let Some(mut stdin) = child.stdin.take() {
            let escaped = curl_escape(&tok);
            let cfg_line = Zeroizing::new(format!("header = \"Authorization: Bearer {}\"\n", escaped.as_str()));
            stdin
                .write_all(cfg_line.as_bytes())
                .map_err(|e| AppError::io("Failed sending auth header to curl", e))?;
        }
    }

    // Read stdout with a hard cap so chunked responses on older curl (< 8.4) cannot buffer unbounded memory.
    let mut stdout_buf = Vec::new();
    let read_cap = MAX_METADATA_BYTES + 2048;
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(read_cap + 1)
            .read_to_end(&mut stdout_buf)
            .map_err(|e| AppError::io("Failed reading curl stdout", e))?;
    }
    let mut stderr_buf = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        stderr
            .take(64 * 1024)
            .read_to_end(&mut stderr_buf)
            .map_err(|e| AppError::io("Failed reading curl stderr", e))?;
    }
    if stdout_buf.len() as u64 > read_cap {
        let _ = child.kill();
        let _ = child.wait();
        return Err(AppError::command(format!(
            "Response from {url} exceeded maximum allowed metadata size ({MAX_METADATA_BYTES} bytes)"
        )));
    }
    let status_exit = child
        .wait()
        .map_err(|e| AppError::command(format!("Failed waiting for curl: {e}")))?;
    if !status_exit.success() {
        let stderr = String::from_utf8_lossy(&stderr_buf);
        return Err(AppError::command(format!(
            "Failed fetching {url}: {}",
            stderr.trim()
        )));
    }
    let raw = String::from_utf8_lossy(&stdout_buf);
    let (body_and_code, effective_url) = raw.rsplit_once('\n').unwrap_or(("", ""));
    let (body, status_str) = body_and_code.rsplit_once('\n').unwrap_or(("", body_and_code.trim()));
    validate_update_url(effective_url.trim(), runtime.allow_loopback_http)?;
    let status: u16 = status_str.trim().parse().unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(AppError::command(format!(
            "HTTP {status} when fetching {url}: {}",
            body.trim()
        )));
    }
    if body.len() as u64 > MAX_METADATA_BYTES {
        return Err(AppError::command(format!(
            "Response from {url} exceeded maximum allowed metadata size ({MAX_METADATA_BYTES} bytes)"
        )));
    }
    Ok(body.to_string())
}

fn http_download_file(url: &str, dest: &Path, runtime: &UpdateRuntime) -> Result<()> {
    validate_update_url(url, runtime.allow_loopback_http)?;
    let max_size_str = MAX_ARCHIVE_BYTES.to_string();
    let mut cmd = Command::new(curl_bin());
    cmd.args([
        "-q",
        "-fsSL",
        "--max-redirs",
        "5",
        "-H",
        "User-Agent: allkey-cli",
        "--max-time",
        "120",
        "--max-filesize",
        &max_size_str,
        "-w",
        "%{url_effective}",
        "-o",
    ]);
    cmd.arg(dest);
    if !runtime.allow_loopback_http {
        cmd.args(["--proto", "=https", "--proto-redir", "=https"]);
    }
    apply_proxy_policy(&mut cmd, runtime.clear_proxy_env);
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking curl to download release: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::command(format!(
            "Failed downloading {url}: {}",
            stderr.trim()
        )));
    }
    let effective_url = String::from_utf8_lossy(&out.stdout);
    if let Err(e) = validate_update_url(effective_url.trim(), runtime.allow_loopback_http) {
        let _ = fs::remove_file(dest);
        return Err(e);
    }
    let meta = fs::symlink_metadata(dest).map_err(|e| {
        AppError::io(
            &format!("Failed inspecting downloaded archive {}", dest.display()),
            e,
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(AppError::new(
            "unsafe_archive",
            format!("Downloaded path {} is not a regular file", dest.display()),
        ));
    }
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(AppError::command(format!(
            "Downloaded archive exceeded maximum allowed size ({MAX_ARCHIVE_BYTES} bytes)"
        )));
    }
    Ok(())
}

fn fetch_release(
    requested_version: Option<&SemVer>,
    runtime: &UpdateRuntime,
) -> Result<GithubRelease> {
    let base = runtime.api_base.trim_end_matches('/');
    let url = match requested_version {
        Some(ver) => format!("{base}/releases/tags/{}", ver.tag_string()),
        None => format!("{base}/releases/latest"),
    };
    let body = http_get_text(&url, runtime, true)?;
    let release: GithubRelease = serde_json::from_str(&body).map_err(|e| {
        AppError::command(format!("Failed parsing GitHub Release metadata JSON: {e}"))
    })?;
    if release.tag_name.trim().is_empty() {
        return Err(AppError::command(
            "GitHub Release response is missing tag_name",
        ));
    }
    Ok(release)
}

fn unique_nonce(attempt: u32) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(attempt.to_le_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..16].to_string()
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let base = env::temp_dir();
        for attempt in 0..32u32 {
            let dir = base.join(format!("{prefix}-{}-{}", std::process::id(), unique_nonce(attempt)));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Ok(Self { path: dir }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(AppError::io(
                        &format!("Failed creating temp dir {}", dir.display()),
                        e,
                    ));
                }
            }
        }
        Err(AppError::io(
            "Failed creating unique temporary directory after multiple attempts",
            io::Error::new(io::ErrorKind::AlreadyExists, "temp dir name collision"),
        ))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_new_private_file(path: &Path, unix_mode: u32) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(unix_mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        let _ = unix_mode;
    }
    opts.open(path)
}

fn open_regular_file_nofollow(path: &Path) -> Result<File> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AppError::io(&format!("Failed inspecting file {}", path.display()), e)
    })?;
    if !meta.file_type().is_file() {
        return Err(AppError::new(
            "unsafe_archive",
            format!(
                "Refusing non-regular file (symlink/directory/special) at {}",
                path.display()
            ),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|e| AppError::io(&format!("Failed opening {}", path.display()), e))
}

#[cfg(windows)]
fn extract_windows_zip(archive_path: &Path, binary: &str, extract_dir: &Path) -> Result<()> {
    let file = open_regular_file_nofollow(archive_path)?;
    let invalid_zip = |e| AppError::new("unsafe_archive", format!("Invalid release ZIP: {e}"));
    let mut archive = zip::ZipArchive::new(io::BufReader::new(file)).map_err(invalid_zip)?;
    archive.validate_header_consistency().map_err(invalid_zip)?;

    // Only the platform's fixed root-level filename may be written to disk.
    let entry = archive.by_name(binary).map_err(|e| match e {
        zip::result::ZipError::FileNotFound => {
            AppError::not_found(format!("Release ZIP is missing '{binary}'"))
        }
        _ => invalid_zip(e),
    })?;
    let size = entry.size();
    if !entry.is_file() || size == 0 || size > MAX_ARCHIVE_BYTES {
        return Err(AppError::new(
            "unsafe_archive",
            format!("Invalid file type or size for '{binary}' in release ZIP"),
        ));
    }
    let mut out = create_new_private_file(&extract_dir.join(binary), 0o700)
        .map_err(|e| AppError::io("Failed creating extracted binary", e))?;
    // Read through EOF for the CRC check, bounding output even if the size is wrong.
    let copied = io::copy(&mut entry.take(size + 1), &mut out)
        .map_err(|e| AppError::io("Failed extracting release ZIP", e))?;
    if copied != size {
        return Err(AppError::new("unsafe_archive", "ZIP entry size mismatch"));
    }
    Ok(())
}

fn extract_archive(
    archive_path: &Path,
    platform: &PlatformAsset,
    extract_dir: &Path,
) -> Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(extract_dir).map_err(|e| {
        AppError::io(
            &format!("Failed creating extract directory {}", extract_dir.display()),
            e,
        )
    })?;
    match platform.archive_kind {
        ArchiveKind::TarGz => {
            let out = Command::new("tar")
                .args(["-xzf"])
                .arg(archive_path)
                .arg("-C")
                .arg(extract_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| AppError::command(format!("Failed invoking tar: {e}")))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(AppError::command(format!(
                    "Failed extracting {}: {}",
                    archive_path.display(),
                    stderr.trim()
                )));
            }
            Ok(())
        }
        ArchiveKind::Zip => {
            #[cfg(windows)]
            {
                extract_windows_zip(archive_path, platform.inner_binary, extract_dir)
            }
            #[cfg(not(windows))]
            {
                let out = Command::new("unzip")
                    .args(["-oq"])
                    .arg(archive_path)
                    .arg("-d")
                    .arg(extract_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output()
                    .map_err(|e| AppError::command(format!("Failed invoking unzip: {e}")))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(AppError::command(format!(
                        "Failed extracting {}: {}",
                        archive_path.display(),
                        stderr.trim()
                    )));
                }
                Ok(())
            }
        }
    }
}

fn query_binary_version(bin_path: &Path) -> Option<String> {
    let out = Command::new(bin_path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    let mut parts = trimmed.split_whitespace();
    let first = parts.next()?;
    let second = parts.next()?;
    if first != "allkey" || parts.next().is_some() {
        return None;
    }
    SemVer::parse(second)
        .ok()
        .map(|v| v.canonical_string())
}

fn verify_candidate_binary(candidate: &Path, expected_version: &SemVer) -> Result<()> {
    let expected = expected_version.canonical_string();
    let reported = query_binary_version(candidate);
    if reported.as_deref() != Some(expected.as_str()) {
        return Err(AppError::command(format!(
            "Downloaded binary failed --version smoke check: expected 'allkey {expected}', got '{}'",
            reported.as_deref().unwrap_or("<invalid or failed>")
        )));
    }
    Ok(())
}

fn stage_and_replace_binary(
    extracted_bin: &Path,
    target_bin: &Path,
    expected: &SemVer,
) -> Result<()> {
    let parent = target_bin.parent().ok_or_else(|| {
        AppError::io(
            "Cannot determine parent directory of target executable",
            io::Error::new(io::ErrorKind::NotFound, "missing parent directory"),
        )
    })?;
    let file_name = target_bin
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("allkey");

    let mut src = open_regular_file_nofollow(extracted_bin)?;

    let mut staging_pair: Option<(PathBuf, File)> = None;
    let staging_suffix = if cfg!(windows) { ".tmp.exe" } else { ".tmp" };
    for attempt in 0..32u32 {
        let candidate = parent.join(format!(
            ".{file_name}.update-{}-{}{staging_suffix}",
            std::process::id(),
            unique_nonce(attempt)
        ));
        match create_new_private_file(&candidate, 0o700) {
            Ok(f) => {
                staging_pair = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(AppError::new(
                    "permission_denied",
                    format!(
                        "Permission denied writing to {}. Re-run with elevated permissions (e.g. sudo) \
                         or move allkey into a user-writable directory such as ~/.local/bin.",
                        parent.display()
                    ),
                ));
            }
            Err(e) => {
                return Err(AppError::io(
                    &format!("Failed staging new binary at {}", candidate.display()),
                    e,
                ));
            }
        }
    }
    let (staging_path, mut dst) = staging_pair.ok_or_else(|| {
        AppError::io(
            "Failed creating unique staging file after multiple attempts",
            io::Error::new(io::ErrorKind::AlreadyExists, "staging file collision"),
        )
    })?;

    let mut staging_guard = TempFileGuard::new(staging_path.clone());

    io::copy(&mut src, &mut dst).map_err(|e| {
        AppError::io(
            &format!("Failed writing staged binary {}", staging_path.display()),
            e,
        )
    })?;
    dst.sync_all().map_err(|e| {
        AppError::io(
            &format!("Failed flushing staged binary {}", staging_path.display()),
            e,
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dst.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| {
                AppError::io(
                    &format!(
                        "Failed setting 0755 permissions on {}",
                        staging_path.display()
                    ),
                    e,
                )
            })?;
    }
    drop(dst);
    drop(src);

    verify_candidate_binary(&staging_path, expected)?;

    #[cfg(windows)]
    {
        let backup_path = parent.join(format!("{file_name}.old"));
        let _ = fs::remove_file(&backup_path);
        fs::rename(target_bin, &backup_path).map_err(|e| {
            AppError::io(
                &format!(
                    "Failed moving current executable {} aside",
                    target_bin.display()
                ),
                e,
            )
        })?;
        if let Err(e) = fs::rename(&staging_path, target_bin) {
            let _ = fs::rename(&backup_path, target_bin);
            return Err(AppError::io(
                &format!("Failed replacing executable {}", target_bin.display()),
                e,
            ));
        }
        staging_guard.disarm();
        let _ = fs::remove_file(&backup_path);
    }

    #[cfg(not(windows))]
    {
        fs::rename(&staging_path, target_bin).map_err(|e| {
            AppError::io(
                &format!("Failed atomically replacing {}", target_bin.display()),
                e,
            )
        })?;
        staging_guard.disarm();
    }

    Ok(())
}

fn check_target_dir_writable(target_bin: &Path) -> Result<()> {
    let parent = target_bin.parent().ok_or_else(|| {
        AppError::io(
            "Cannot determine parent directory of executable",
            io::Error::new(io::ErrorKind::NotFound, "missing parent directory"),
        )
    })?;
    for attempt in 0..32u32 {
        let probe = parent.join(format!(
            ".allkey-write-probe-{}-{}",
            std::process::id(),
            unique_nonce(attempt)
        ));
        match create_new_private_file(&probe, 0o600) {
            Ok(f) => {
                drop(f);
                let _ = fs::remove_file(&probe);
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(AppError::new(
                    "permission_denied",
                    format!(
                        "Cannot write to {} (permission denied). Re-run with elevated permissions (e.g. sudo) \
                         or move allkey into a user-writable directory such as ~/.local/bin.",
                        parent.display()
                    ),
                ));
            }
            Err(e) => {
                return Err(AppError::io(
                    &format!("Cannot write to target directory {}", parent.display()),
                    e,
                ));
            }
        }
    }
    Err(AppError::io(
        "Failed creating write probe in target directory after multiple attempts",
        io::Error::new(io::ErrorKind::AlreadyExists, "write probe collision"),
    ))
}

fn resolve_brew_binary(
    homebrew_prefix: Option<&Path>,
    brew_override: Option<&Path>,
) -> PathBuf {
    if let Some(override_bin) = brew_override {
        return override_bin.to_path_buf();
    }
    if let Some(prefix) = homebrew_prefix {
        let candidate = prefix.join("bin").join("brew");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("brew")
}

fn detect_homebrew_formula(brew_bin: &Path) -> String {
    let out = Command::new(brew_bin)
        .args(["list", "--full-name", "--formula"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    if let Ok(out) = out {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let name = line.trim();
                if name == "allkey" || name.ends_with("/allkey") {
                    return name.to_string();
                }
            }
        }
    }
    "allkey".to_string()
}

fn update_via_homebrew(
    info: &ChannelInfo,
    current_ver: &SemVer,
    latest_ver: &SemVer,
    latest_tag: &str,
    runtime: &UpdateRuntime,
    opts: &UpdateOptions,
) -> Result<UpdateReport> {
    if opts.version.is_some() {
        return Err(AppError::invalid_input(
            "Homebrew updates always follow the latest formula version; omit `--version` to run \
             `brew upgrade`, or install a standalone binary to pin a specific GitHub Release tag.",
        ));
    }

    let brew_bin = resolve_brew_binary(
        info.homebrew_prefix.as_deref(),
        runtime.brew_bin_override.as_deref(),
    );
    let formula = detect_homebrew_formula(&brew_bin);
    let brew_action = if opts.force { "reinstall" } else { "upgrade" };
    let hint = format!("brew {brew_action} {formula}");

    let needs_update = opts.force || current_ver < latest_ver;
    if !needs_update {
        return Ok(UpdateReport {
            status: "up_to_date".to_string(),
            channel: info.channel,
            method_used: "homebrew".to_string(),
            current_version: current_ver.canonical_string(),
            latest_version: latest_ver.canonical_string(),
            target_tag: latest_tag.to_string(),
            executable_path: info.executable_path.display().to_string(),
            canonical_path: info.canonical_path.display().to_string(),
            asset_name: None,
            sha256: None,
            command_hint: Some(hint),
            message: format!(
                "allkey {} is already up to date (installed via Homebrew).",
                current_ver.canonical_string()
            ),
        });
    }

    if opts.check {
        return Ok(UpdateReport {
            status: "update_available".to_string(),
            channel: info.channel,
            method_used: "homebrew".to_string(),
            current_version: current_ver.canonical_string(),
            latest_version: latest_ver.canonical_string(),
            target_tag: latest_tag.to_string(),
            executable_path: info.executable_path.display().to_string(),
            canonical_path: info.canonical_path.display().to_string(),
            asset_name: None,
            sha256: None,
            command_hint: Some(hint.clone()),
            message: format!(
                "Update available via Homebrew: {} -> {} (run `allkey update` or `{hint}`).",
                current_ver.canonical_string(),
                latest_ver.canonical_string()
            ),
        });
    }

    let mut cmd = Command::new(&brew_bin);
    cmd.args([brew_action, &formula]);
    cmd.stdin(Stdio::null());
    if opts.quiet_subprocess {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    } else {
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    }

    let out = cmd.output().map_err(|e| {
        AppError::command(format!(
            "Failed invoking Homebrew ({}): {e}",
            brew_bin.display()
        ))
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = if stderr.trim().is_empty() {
            format!("exit status {}", out.status)
        } else {
            stderr.trim().to_string()
        };
        return Err(AppError::command(format!(
            "Homebrew update (`{hint}`) failed: {detail}"
        )));
    }

    let installed_after = query_binary_version(&info.executable_path)
        .unwrap_or_else(|| latest_ver.canonical_string());
    let tap_lagging = SemVer::parse(&installed_after)
        .ok()
        .is_some_and(|v| v < *latest_ver);

    let message = if tap_lagging {
        format!(
            "Ran `{hint}`, but installed version is still {installed_after} while GitHub Release is {}. \
             The Homebrew tap formula may still be propagating; retry shortly.",
            latest_ver.canonical_string()
        )
    } else {
        format!(
            "Updated allkey via Homebrew ({hint}): {} -> {installed_after}. \
             Restart any running MCP hosts to load the new binary.",
            current_ver.canonical_string()
        )
    };

    Ok(UpdateReport {
        status: if tap_lagging {
            "homebrew_tap_pending".to_string()
        } else {
            "updated".to_string()
        },
        channel: info.channel,
        method_used: "homebrew".to_string(),
        current_version: current_ver.canonical_string(),
        latest_version: latest_ver.canonical_string(),
        target_tag: latest_tag.to_string(),
        executable_path: info.executable_path.display().to_string(),
        canonical_path: info.canonical_path.display().to_string(),
        asset_name: None,
        sha256: None,
        command_hint: Some(hint),
        message,
    })
}

fn update_via_direct(
    info: &ChannelInfo,
    current_ver: &SemVer,
    release: &GithubRelease,
    target_ver: &SemVer,
    runtime: &UpdateRuntime,
    opts: &UpdateOptions,
) -> Result<UpdateReport> {
    let platform = platform_asset_for(env::consts::OS, env::consts::ARCH)?;
    let needs_update = opts.force
        || current_ver < target_ver
        || (opts.version.is_some() && current_ver != target_ver);

    if !needs_update {
        return Ok(UpdateReport {
            status: "up_to_date".to_string(),
            channel: info.channel,
            method_used: "direct".to_string(),
            current_version: current_ver.canonical_string(),
            latest_version: target_ver.canonical_string(),
            target_tag: release.tag_name.clone(),
            executable_path: info.executable_path.display().to_string(),
            canonical_path: info.canonical_path.display().to_string(),
            asset_name: Some(platform.archive_name.to_string()),
            sha256: None,
            command_hint: None,
            message: format!(
                "allkey {} is already up to date.",
                current_ver.canonical_string()
            ),
        });
    }

    if opts.check {
        return Ok(UpdateReport {
            status: "update_available".to_string(),
            channel: info.channel,
            method_used: "direct".to_string(),
            current_version: current_ver.canonical_string(),
            latest_version: target_ver.canonical_string(),
            target_tag: release.tag_name.clone(),
            executable_path: info.executable_path.display().to_string(),
            canonical_path: info.canonical_path.display().to_string(),
            asset_name: Some(platform.archive_name.to_string()),
            sha256: None,
            command_hint: Some("allkey update".to_string()),
            message: format!(
                "Update available: {} -> {} ({}). Run `allkey update` to install.",
                current_ver.canonical_string(),
                target_ver.canonical_string(),
                platform.archive_name
            ),
        });
    }

    // Unconditionally refuse to overwrite a Homebrew Cellar binary directly.
    if info.channel == InstallChannel::Homebrew {
        return Err(AppError::invalid_input(
            "Refusing to overwrite a Homebrew Cellar binary directly (this corrupts Homebrew metadata). \
             Run `allkey update` (auto/homebrew) or `brew upgrade allkey` instead.",
        ));
    }

    let archive_asset = release
        .assets
        .iter()
        .find(|a| a.name == platform.archive_name)
        .ok_or_else(|| {
            AppError::not_found(format!(
                "Release {} does not contain asset '{}'",
                release.tag_name, platform.archive_name
            ))
        })?;
    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name == SHA256SUMS_ASSET_NAME)
        .ok_or_else(|| {
            AppError::new(
                "checksum_missing",
                format!(
                    "Release {} is missing {}; refusing unverified binary download.",
                    release.tag_name, SHA256SUMS_ASSET_NAME
                ),
            )
        })?;

    // Check target directory writability before downloading anything.
    let target_bin = &info.canonical_path;
    check_target_dir_writable(target_bin)?;

    // Fetch and parse SHA256SUMS.txt
    let sums_text = http_get_text(&sums_asset.browser_download_url, runtime, false)?;
    let expected_sha256 = parse_sha256sums(&sums_text, platform.archive_name)?;

    // Download archive into private temp dir and verify SHA-256
    let work_dir = TempDirGuard::create("allkey-update")?;
    let archive_path = work_dir.path.join(platform.archive_name);
    http_download_file(&archive_asset.browser_download_url, &archive_path, runtime)?;

    let actual_sha256 = compute_file_sha256(&archive_path)?;
    if actual_sha256 != expected_sha256 {
        return Err(AppError::new(
            "checksum_mismatch",
            format!(
                "SHA-256 verification failed for {}: expected {}, got {}",
                platform.archive_name, expected_sha256, actual_sha256
            ),
        ));
    }

    // Extract archive, verify the extracted target is a regular file (not a symlink), and swap atomically
    let extract_dir = work_dir.path.join("extracted");
    extract_archive(&archive_path, &platform, &extract_dir)?;
    let extracted_bin = extract_dir.join(platform.inner_binary);
    let extracted_meta = fs::symlink_metadata(&extracted_bin).map_err(|_| {
        AppError::not_found(format!(
            "Extracted archive {} did not contain expected binary '{}'",
            platform.archive_name, platform.inner_binary
        ))
    })?;
    if !extracted_meta.file_type().is_file() {
        return Err(AppError::new(
            "unsafe_archive",
            format!(
                "Extracted entry '{}' in {} is not a regular file",
                platform.inner_binary, platform.archive_name
            ),
        ));
    }

    stage_and_replace_binary(&extracted_bin, target_bin, target_ver)?;

    Ok(UpdateReport {
        status: "updated".to_string(),
        channel: info.channel,
        method_used: "direct".to_string(),
        current_version: current_ver.canonical_string(),
        latest_version: target_ver.canonical_string(),
        target_tag: release.tag_name.clone(),
        executable_path: info.executable_path.display().to_string(),
        canonical_path: info.canonical_path.display().to_string(),
        asset_name: Some(platform.archive_name.to_string()),
        sha256: Some(actual_sha256),
        command_hint: None,
        message: format!(
            "Updated allkey {} -> {} at {} (SHA-256 verified). \
             Restart any running MCP hosts to load the new binary.",
            current_ver.canonical_string(),
            target_ver.canonical_string(),
            target_bin.display()
        ),
    })
}

pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport> {
    let runtime = UpdateRuntime::production()?;
    run_update_with_runtime(opts, &runtime)
}

pub fn run_update_with_runtime(
    opts: &UpdateOptions,
    runtime: &UpdateRuntime,
) -> Result<UpdateReport> {
    let info = detect_install_channel(
        &runtime.executable_path,
        &runtime.canonical_path,
        runtime.cargo_home.as_deref(),
    );
    let current_ver = &runtime.current_version;
    let requested_ver = match opts.version.as_deref() {
        Some(raw) => Some(SemVer::parse(raw)?),
        None => None,
    };

    let effective_homebrew = opts.method == UpdateMethod::Homebrew
        || (opts.method == UpdateMethod::Auto && info.channel == InstallChannel::Homebrew);
    if effective_homebrew && requested_ver.is_some() {
        return Err(AppError::invalid_input(
            "Homebrew updates always follow the latest formula version; omit `--version` to run \
             `brew upgrade`, or install a standalone binary to pin a specific GitHub Release tag.",
        ));
    }
    if opts.method == UpdateMethod::Direct && !opts.check && info.channel == InstallChannel::Homebrew
    {
        return Err(AppError::invalid_input(
            "Refusing to overwrite a Homebrew Cellar binary directly (this corrupts Homebrew metadata). \
             Run `allkey update` (auto/homebrew) or `brew upgrade allkey` instead.",
        ));
    }

    let release = fetch_release(requested_ver.as_ref(), runtime)?;
    let target_ver = SemVer::parse(&release.tag_name)?;

    match opts.method {
        UpdateMethod::Homebrew => {
            update_via_homebrew(&info, current_ver, &target_ver, &release.tag_name, runtime, opts)
        }
        UpdateMethod::Direct => {
            update_via_direct(&info, current_ver, &release, &target_ver, runtime, opts)
        }
        UpdateMethod::Auto => match info.channel {
            InstallChannel::Homebrew => update_via_homebrew(
                &info,
                current_ver,
                &target_ver,
                &release.tag_name,
                runtime,
                opts,
            ),
            InstallChannel::Cargo => {
                let needs_update = opts.force
                    || *current_ver < target_ver
                    || (opts.version.is_some() && *current_ver != target_ver);
                let hint = "cargo install allkey --locked".to_string();
                let (status, message) = if !needs_update {
                    (
                        "up_to_date".to_string(),
                        format!(
                            "allkey {} is already up to date (installed via Cargo).",
                            current_ver.canonical_string()
                        ),
                    )
                } else if opts.check {
                    (
                        "update_available".to_string(),
                        format!(
                            "Update available: {} -> {} (installed via Cargo). Run `{hint}` to update, \
                             or pass `--method direct` to install the prebuilt binary.",
                            current_ver.canonical_string(),
                            target_ver.canonical_string()
                        ),
                    )
                } else {
                    (
                        "delegated_cargo".to_string(),
                        format!(
                            "allkey appears to be installed via Cargo ({}). Run `{hint}` to update, \
                             or pass `allkey update --method direct` to replace it with the prebuilt GitHub Release binary.",
                            info.canonical_path.display()
                        ),
                    )
                };
                Ok(UpdateReport {
                    status,
                    channel: info.channel,
                    method_used: "cargo".to_string(),
                    current_version: current_ver.canonical_string(),
                    latest_version: target_ver.canonical_string(),
                    target_tag: release.tag_name,
                    executable_path: info.executable_path.display().to_string(),
                    canonical_path: info.canonical_path.display().to_string(),
                    asset_name: None,
                    sha256: None,
                    command_hint: Some(hint),
                    message,
                })
            }
            InstallChannel::Direct => {
                update_via_direct(&info, current_ver, &release, &target_ver, runtime, opts)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_parse_and_ordering() {
        let v040 = SemVer::parse("0.4.0").unwrap();
        let v041 = SemVer::parse("v0.4.1").unwrap();
        let v050_rc1 = SemVer::parse("v0.5.0-rc.1").unwrap();
        let v050_rc2 = SemVer::parse("v0.5.0-rc.2").unwrap();
        let v050_rc10 = SemVer::parse("v0.5.0-rc.10").unwrap();
        let v050 = SemVer::parse("0.5.0").unwrap();
        let v0100 = SemVer::parse("v0.10.0").unwrap();

        assert!(v040 < v041);
        assert!(v041 < v050_rc1);
        assert!(v050_rc1 < v050_rc2);
        assert!(v050_rc2 < v050_rc10);
        assert!(v050_rc10 < v050);
        assert!(v050 < v0100);
        assert_eq!(v050.tag_string(), "v0.5.0");
        assert_eq!(v050.canonical_string(), "0.5.0");

        assert!(SemVer::parse("not-a-version").is_err());
        assert!(SemVer::parse("../etc/passwd").is_err());
        assert!(SemVer::parse("0.5").is_err());
    }

    #[test]
    fn test_validate_update_url_host_pinning() {
        // Allowed official GitHub Release hosts
        assert!(validate_update_url("https://api.github.com/repos/jqlong17/allkey/releases/latest", false).is_ok());
        assert!(validate_update_url("https://github.com/jqlong17/allkey/releases/download/v0.6.0/SHA256SUMS.txt", false).is_ok());
        assert!(validate_update_url("https://objects.githubusercontent.com/github-production-release-asset/foo", false).is_ok());
        assert!(validate_update_url("https://release-assets.githubusercontent.com/github-production-release-asset/foo", false).is_ok());
        assert!(validate_update_url("https://API.GITHUB.COM:443/repos/jqlong17/allkey/releases/latest", false).is_ok());

        // Rejected untrusted hosts, schemes, ports, and userinfo tricks
        assert!(validate_update_url("https://evil.example.com/releases/latest", false).is_err());
        assert!(validate_update_url("https://api.github.com.evil.com/releases/latest", false).is_err());
        assert!(validate_update_url("https://api.github.com@evil.com/releases/latest", false).is_err());
        assert!(validate_update_url("https://api.github.com:8443/releases/latest", false).is_err());
        assert!(validate_update_url("http://api.github.com/repos/jqlong17/allkey/releases/latest", false).is_err());
        assert!(validate_update_url("http://127.0.0.1:8080/releases/latest", false).is_err());
        assert!(validate_update_url("file:///etc/passwd", false).is_err());

        // Loopback HTTP allowed only when explicitly opted in by test runtime
        assert!(validate_update_url("http://127.0.0.1:8080/releases/latest", true).is_ok());
        assert!(validate_update_url("http://localhost:8080/releases/latest", true).is_ok());
        assert!(validate_update_url("http://evil.example.com/releases/latest", true).is_err());
    }

    #[test]
    fn test_detect_install_channel_matrix() {
        let cargo_home = PathBuf::from("/Users/dev/.cargo");

        // macOS Apple Silicon Homebrew
        let info = detect_install_channel(
            Path::new("/opt/homebrew/bin/allkey"),
            Path::new("/opt/homebrew/Cellar/allkey/0.5.0/bin/allkey"),
            Some(&cargo_home),
        );
        assert_eq!(info.channel, InstallChannel::Homebrew);
        assert_eq!(info.homebrew_prefix, Some(PathBuf::from("/opt/homebrew")));

        // Linuxbrew
        let info = detect_install_channel(
            Path::new("/home/linuxbrew/.linuxbrew/bin/allkey"),
            Path::new("/home/linuxbrew/.linuxbrew/Cellar/allkey/0.5.0/bin/allkey"),
            Some(&cargo_home),
        );
        assert_eq!(info.channel, InstallChannel::Homebrew);
        assert_eq!(
            info.homebrew_prefix,
            Some(PathBuf::from("/home/linuxbrew/.linuxbrew"))
        );

        // Cargo install
        let info = detect_install_channel(
            Path::new("/Users/dev/.cargo/bin/allkey"),
            Path::new("/Users/dev/.cargo/bin/allkey"),
            Some(&cargo_home),
        );
        assert_eq!(info.channel, InstallChannel::Cargo);
        assert_eq!(info.homebrew_prefix, None);

        // Direct standalone binary
        let info = detect_install_channel(
            Path::new("/Users/dev/.local/bin/allkey"),
            Path::new("/Users/dev/.local/bin/allkey"),
            Some(&cargo_home),
        );
        assert_eq!(info.channel, InstallChannel::Direct);
        assert_eq!(info.homebrew_prefix, None);
    }

    #[test]
    fn test_parse_sha256sums_valid_and_invalid() {
        let hash_mac = "a".repeat(64);
        let hash_lin = "b".repeat(64);
        let sums = format!(
            "# checksums\n{hash_mac}  allkey-macos-arm64.tar.gz\n{hash_lin} *./allkey-linux-arm64.tar.gz\n"
        );

        assert_eq!(
            parse_sha256sums(&sums, "allkey-macos-arm64.tar.gz").unwrap(),
            hash_mac
        );
        assert_eq!(
            parse_sha256sums(&sums, "allkey-linux-arm64.tar.gz").unwrap(),
            hash_lin
        );
        assert_eq!(
            parse_sha256sums(&sums, "allkey-windows-x86_64.zip")
                .unwrap_err()
                .code,
            "checksum_missing"
        );

        let bad = "not-a-hex-hash  allkey-macos-arm64.tar.gz\n";
        assert_eq!(
            parse_sha256sums(bad, "allkey-macos-arm64.tar.gz")
                .unwrap_err()
                .code,
            "checksum_invalid"
        );
    }

    #[test]
    fn test_platform_asset_mapping() {
        assert_eq!(
            platform_asset_for("macos", "aarch64").unwrap().archive_name,
            "allkey-macos-arm64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("linux", "x86_64").unwrap().archive_name,
            "allkey-linux-x86_64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("linux", "aarch64").unwrap().archive_name,
            "allkey-linux-arm64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("windows", "x86_64")
                .unwrap()
                .archive_name,
            "allkey-windows-x86_64.zip"
        );
        assert_eq!(
            platform_asset_for("freebsd", "x86_64").unwrap_err().code,
            "unsupported_platform"
        );
    }
}
