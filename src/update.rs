use crate::error::{AppError, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const DEFAULT_RELEASE_API_BASE: &str = "https://api.github.com/repos/jqlong17/allkey";
pub const SHA256SUMS_ASSET_NAME: &str = "SHA256SUMS.txt";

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
        // Handle optional binary marker '*' or leading './'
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

fn is_loopback_http(url: &str) -> bool {
    url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://127.0.0.1/")
        || url.starts_with("http://localhost:")
        || url.starts_with("http://localhost/")
}

fn validate_update_url(url: &str, allow_loopback_http: bool) -> Result<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if allow_loopback_http && is_loopback_http(url) {
        return Ok(());
    }
    Err(AppError::invalid_input(format!(
        "Refusing insecure non-HTTPS update URL: {url}"
    )))
}

fn resolve_github_token() -> Option<Zeroizing<String>> {
    for var in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !trimmed.contains('\n') && !trimmed.contains('\r') {
                return Some(Zeroizing::new(trimmed.to_string()));
            }
        }
    }
    None
}

fn curl_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn http_get_text(url: &str, allow_loopback_http: bool, send_github_headers: bool) -> Result<String> {
    validate_update_url(url, allow_loopback_http)?;
    let token = if send_github_headers {
        resolve_github_token()
    } else {
        None
    };

    let mut cmd = Command::new(curl_bin());
    cmd.args([
        "-sS",
        "-L",
        "-H",
        "User-Agent: allkey-cli",
        "--max-time",
        "30",
        "-w",
        "\n%{http_code}",
    ]);
    if !allow_loopback_http {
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
            let cfg_line = Zeroizing::new(format!(
                "header = \"Authorization: Bearer {}\"\n",
                curl_escape(&tok)
            ));
            stdin
                .write_all(cfg_line.as_bytes())
                .map_err(|e| AppError::io("Failed sending auth header to curl", e))?;
        }
    }

    let out = child
        .wait_with_output()
        .map_err(|e| AppError::command(format!("Failed waiting for curl: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::command(format!(
            "Failed fetching {url}: {}",
            stderr.trim()
        )));
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let (body, status_str) = raw.rsplit_once('\n').unwrap_or(("", raw.trim()));
    let status: u16 = status_str.trim().parse().unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(AppError::command(format!(
            "HTTP {status} when fetching {url}: {}",
            body.trim()
        )));
    }
    Ok(body.to_string())
}

fn http_download_file(url: &str, dest: &Path, allow_loopback_http: bool) -> Result<()> {
    validate_update_url(url, allow_loopback_http)?;
    let mut cmd = Command::new(curl_bin());
    cmd.args([
        "-fsSL",
        "-H",
        "User-Agent: allkey-cli",
        "--max-time",
        "120",
        "-o",
    ]);
    cmd.arg(dest);
    if !allow_loopback_http {
        cmd.args(["--proto", "=https", "--proto-redir", "=https"]);
    }
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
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
    Ok(())
}

fn fetch_release(
    api_base: &str,
    requested_version: Option<&SemVer>,
    allow_loopback_http: bool,
) -> Result<GithubRelease> {
    let base = api_base.trim_end_matches('/');
    let url = match requested_version {
        Some(ver) => format!("{base}/releases/tags/{}", ver.tag_string()),
        None => format!("{base}/releases/latest"),
    };
    let body = http_get_text(&url, allow_loopback_http, true)?;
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

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)
            .map_err(|e| AppError::io(&format!("Failed creating temp dir {}", dir.display()), e))?;
        Ok(Self { path: dir })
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

fn extract_archive(archive_path: &Path, kind: ArchiveKind, extract_dir: &Path) -> Result<()> {
    fs::create_dir_all(extract_dir).map_err(|e| {
        AppError::io(
            &format!("Failed creating extract directory {}", extract_dir.display()),
            e,
        )
    })?;
    match kind {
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
            #[cfg(target_os = "windows")]
            {
                let script = format!(
                    "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                    archive_path.display().to_string().replace('\'', "''"),
                    extract_dir.display().to_string().replace('\'', "''"),
                );
                let out = Command::new("powershell")
                    .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output()
                    .map_err(|e| {
                        AppError::command(format!("Failed invoking PowerShell Expand-Archive: {e}"))
                    })?;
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
            #[cfg(not(target_os = "windows"))]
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

fn verify_candidate_binary(candidate: &Path, expected_version: &SemVer) -> Result<()> {
    let out = Command::new(candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            AppError::command(format!(
                "Downloaded binary failed smoke test ({}): {e}",
                candidate.display()
            ))
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::command(format!(
            "Downloaded binary exited with status {} during --version check: {}",
            out.status,
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = expected_version.canonical_string();
    if !stdout.contains(&expected) {
        return Err(AppError::command(format!(
            "Downloaded binary reported '{}' instead of expected version '{expected}'",
            stdout.trim()
        )));
    }
    Ok(())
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
    let last_token = text.split_whitespace().last()?.trim();
    SemVer::parse(last_token)
        .ok()
        .map(|v| v.canonical_string())
}

fn stage_and_replace_binary(extracted_bin: &Path, target_bin: &Path, expected: &SemVer) -> Result<()> {
    let parent = target_bin.parent().ok_or_else(|| {
        AppError::io(
            "Cannot determine parent directory of target executable",
            std::io::Error::new(std::io::ErrorKind::NotFound, "missing parent directory"),
        )
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = target_bin
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("allkey");
    let staging_path = parent.join(format!(".{file_name}.update-{}-{nanos}.tmp", std::process::id()));

    fs::copy(extracted_bin, &staging_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            AppError::new(
                "permission_denied",
                format!(
                    "Permission denied writing to {}. Re-run with elevated permissions (e.g. sudo) \
                     or move allkey into a user-writable directory such as ~/.local/bin.",
                    parent.display()
                ),
            )
        } else {
            AppError::io(
                &format!("Failed staging new binary at {}", staging_path.display()),
                e,
            )
        }
    })?;

    let mut staging_guard = TempFileGuard::new(staging_path.clone());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o755)).map_err(|e| {
            AppError::io(
                &format!("Failed setting 0755 permissions on {}", staging_path.display()),
                e,
            )
        })?;
    }

    verify_candidate_binary(&staging_path, expected)?;

    #[cfg(windows)]
    {
        let backup_path = parent.join(format!("{file_name}.old"));
        let _ = fs::remove_file(&backup_path);
        fs::rename(target_bin, &backup_path).map_err(|e| {
            AppError::io(
                &format!("Failed moving current executable {} aside", target_bin.display()),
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
            std::io::Error::new(std::io::ErrorKind::NotFound, "missing parent directory"),
        )
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = parent.join(format!(".allkey-write-probe-{}-{nanos}", std::process::id()));
    match File::create(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(AppError::new(
            "permission_denied",
            format!(
                "Cannot write to {} (permission denied). Re-run with elevated permissions (e.g. sudo) \
                 or move allkey into a user-writable directory such as ~/.local/bin.",
                parent.display()
            ),
        )),
        Err(e) => Err(AppError::io(
            &format!("Cannot write to target directory {}", parent.display()),
            e,
        )),
    }
}

fn resolve_brew_binary(homebrew_prefix: Option<&Path>) -> Result<PathBuf> {
    if let Ok(override_bin) = env::var("ALLKEY_UPDATE_BREW_BIN") {
        let trimmed = override_bin.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Some(prefix) = homebrew_prefix {
        let candidate = prefix.join("bin").join("brew");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Ok(PathBuf::from("brew"))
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
    opts: &UpdateOptions,
) -> Result<UpdateReport> {
    if opts.version.is_some() {
        return Err(AppError::invalid_input(
            "Homebrew updates always follow the latest formula version; omit `--version` to run \
             `brew upgrade`, or install a standalone binary to pin a specific GitHub Release tag.",
        ));
    }

    let brew_bin = resolve_brew_binary(info.homebrew_prefix.as_deref())?;
    let formula = detect_homebrew_formula(&brew_bin);
    let hint = format!("brew upgrade {formula}");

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
    if opts.force {
        cmd.args(["reinstall", &formula]);
    } else {
        cmd.args(["upgrade", &formula]);
    }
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
    allow_loopback_http: bool,
    opts: &UpdateOptions,
) -> Result<UpdateReport> {
    let platform = platform_asset_for(env::consts::OS, env::consts::ARCH)?;
    let needs_update = opts.force || current_ver < target_ver || opts.version.is_some() && current_ver != target_ver;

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

    // Refuse overwriting a Homebrew Cellar binary directly unless user really insists via --method direct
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
    let sums_text = http_get_text(&sums_asset.browser_download_url, allow_loopback_http, false)?;
    let expected_sha256 = parse_sha256sums(&sums_text, platform.archive_name)?;

    // Download archive into temp dir and verify SHA-256
    let work_dir = TempDirGuard::create("allkey-update")?;
    let archive_path = work_dir.path.join(platform.archive_name);
    http_download_file(
        &archive_asset.browser_download_url,
        &archive_path,
        allow_loopback_http,
    )?;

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

    // Extract archive and atomically replace binary after smoke test
    let extract_dir = work_dir.path.join("extracted");
    extract_archive(&archive_path, platform.archive_kind, &extract_dir)?;
    let extracted_bin = extract_dir.join(platform.inner_binary);
    if !extracted_bin.is_file() {
        return Err(AppError::not_found(format!(
            "Extracted archive {} did not contain expected binary '{}'",
            platform.archive_name, platform.inner_binary
        )));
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

fn resolve_target_executable() -> Result<(PathBuf, PathBuf)> {
    if let Ok(override_exe) = env::var("ALLKEY_UPDATE_TARGET_BIN") {
        let trimmed = override_exe.trim();
        if !trimmed.is_empty() {
            let exe = PathBuf::from(trimmed);
            let canonical = fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
            return Ok((exe, canonical));
        }
    }
    let exe = env::current_exe()
        .map_err(|e| AppError::io("Failed determining current allkey executable path", e))?;
    let canonical = fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
    Ok((exe, canonical))
}

fn resolve_current_version() -> Result<SemVer> {
    if let Ok(override_ver) = env::var("ALLKEY_UPDATE_CURRENT_VERSION") {
        let trimmed = override_ver.trim();
        if !trimmed.is_empty() {
            return SemVer::parse(trimmed);
        }
    }
    SemVer::parse(env!("CARGO_PKG_VERSION"))
}

fn resolve_api_base() -> (String, bool) {
    if let Ok(override_base) = env::var("ALLKEY_UPDATE_API_BASE") {
        let trimmed = override_base.trim();
        if !trimmed.is_empty() {
            let allow_loopback = is_loopback_http(trimmed);
            return (trimmed.to_string(), allow_loopback);
        }
    }
    (DEFAULT_RELEASE_API_BASE.to_string(), false)
}

pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport> {
    let (exe_path, canonical_path) = resolve_target_executable()?;
    let cargo_home = resolve_cargo_home();
    let info = detect_install_channel(&exe_path, &canonical_path, cargo_home.as_deref());
    let current_ver = resolve_current_version()?;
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

    let (api_base, allow_loopback_http) = resolve_api_base();
    let release = fetch_release(&api_base, requested_ver.as_ref(), allow_loopback_http)?;
    let target_ver = SemVer::parse(&release.tag_name)?;

    match opts.method {
        UpdateMethod::Homebrew => {
            update_via_homebrew(&info, &current_ver, &target_ver, &release.tag_name, opts)
        }
        UpdateMethod::Direct => update_via_direct(
            &info,
            &current_ver,
            &release,
            &target_ver,
            allow_loopback_http,
            opts,
        ),
        UpdateMethod::Auto => match info.channel {
            InstallChannel::Homebrew => {
                update_via_homebrew(&info, &current_ver, &target_ver, &release.tag_name, opts)
            }
            InstallChannel::Cargo => {
                let needs_update = opts.force
                    || current_ver < target_ver
                    || (opts.version.is_some() && current_ver != target_ver);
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
            InstallChannel::Direct => update_via_direct(
                &info,
                &current_ver,
                &release,
                &target_ver,
                allow_loopback_http,
                opts,
            ),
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
