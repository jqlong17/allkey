use allkey::update::{
    platform_asset_for, run_update_with_runtime, InstallChannel, PlatformAsset, SemVer,
    UpdateMethod, UpdateOptions, UpdateRuntime, DEFAULT_RELEASE_API_BASE,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

// A concurrent fork can inherit a staged executable's write handle until exec,
// causing a Linux version check in another test to fail with ETXTBSY.
#[cfg(target_os = "linux")]
fn isolate_update_processes() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|err| err.into_inner())
}

struct MockHttpServer {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start(routes: HashMap<String, (u16, String, Vec<u8>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let routes = Arc::new(routes);
        let routes_bg = Arc::clone(&routes);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        if let Some((status, content_type, body)) = routes_bg.get(path) {
                            let reason = match status {
                                200 => "OK",
                                404 => "Not Found",
                                _ => "Error",
                            };
                            let header = format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(body);
                        } else {
                            let body = b"{\"message\":\"not found\"}";
                            let header = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(body);
                        }
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://127.0.0.1:{port}"),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn test_runtime(
    api_base: &str,
    exe_path: &Path,
    current_version: &str,
    cargo_home: Option<PathBuf>,
    brew_override: Option<PathBuf>,
) -> UpdateRuntime {
    let canonical = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    UpdateRuntime {
        api_base: api_base.to_string(),
        allow_loopback_http: true,
        executable_path: exe_path.to_path_buf(),
        canonical_path: canonical,
        current_version: SemVer::parse(current_version).unwrap(),
        cargo_home,
        brew_bin_override: brew_override,
        clear_proxy_env: true,
    }
}

fn default_opts() -> UpdateOptions {
    UpdateOptions {
        check: false,
        version: None,
        method: UpdateMethod::Auto,
        force: false,
        quiet_subprocess: true,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

#[test]
fn test_production_runtime_ignores_test_env_overrides() {
    let rt = UpdateRuntime::production().unwrap();
    assert_eq!(rt.api_base, DEFAULT_RELEASE_API_BASE);
    assert!(!rt.allow_loopback_http);
    assert!(rt.brew_bin_override.is_none());
    assert!(!rt.clear_proxy_env);
}

#[test]
fn test_update_check_and_cargo_channel_delegation() {
    #[cfg(target_os = "linux")]
    let _guard = isolate_update_processes();
    let tmp = TempDir::new().unwrap();
    let cargo_home = tmp.path().join("cargo-home");
    let cargo_bin = cargo_home.join("bin");
    fs::create_dir_all(&cargo_bin).unwrap();
    let fake_bin = cargo_bin.join(if cfg!(windows) { "allkey.exe" } else { "allkey" });
    fs::write(&fake_bin, b"stub").unwrap();

    let release_json = json!({
        "tag_name": "v0.9.0",
        "assets": []
    });
    let mut routes = HashMap::new();
    routes.insert(
        "/releases/latest".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::to_vec(&release_json).unwrap(),
        ),
    );
    let server = MockHttpServer::start(routes);

    // 1. `--check` detects Cargo channel and reports update available
    let rt = test_runtime(
        &server.base_url,
        &fake_bin,
        "0.5.0",
        Some(cargo_home.clone()),
        None,
    );
    let mut opts = default_opts();
    opts.check = true;
    let report = run_update_with_runtime(&opts, &rt).unwrap();
    assert_eq!(report.status, "update_available");
    assert_eq!(report.channel, InstallChannel::Cargo);
    assert_eq!(report.method_used, "cargo");
    assert_eq!(report.latest_version, "0.9.0");
    assert_eq!(
        report.command_hint.as_deref(),
        Some("cargo install allkey --locked")
    );

    // 2. Without `--method direct`, Cargo channel does not overwrite the binary
    let report = run_update_with_runtime(&default_opts(), &rt).unwrap();
    assert_eq!(report.status, "delegated_cargo");
    assert_eq!(fs::read(&fake_bin).unwrap(), b"stub");

    // 3. Already up-to-date
    let rt_latest = test_runtime(
        &server.base_url,
        &fake_bin,
        "0.9.0",
        Some(cargo_home),
        None,
    );
    let report = run_update_with_runtime(&default_opts(), &rt_latest).unwrap();
    assert_eq!(report.status, "up_to_date");
}

#[test]
fn test_update_direct_rejects_missing_and_mismatched_sha256() {
    #[cfg(target_os = "linux")]
    let _guard = isolate_update_processes();
    let Ok(platform) = platform_asset_for(std::env::consts::OS, std::env::consts::ARCH) else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let target_bin = tmp.path().join("allkey-target");
    fs::write(&target_bin, b"original-binary").unwrap();

    // Case A: Release missing SHA256SUMS.txt
    let mut routes = HashMap::new();
    routes.insert(
        "/releases/latest".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::to_vec(&json!({
                "tag_name": "v0.9.0",
                "assets": [
                    {
                        "name": platform.archive_name,
                        "browser_download_url": "http://127.0.0.1:9/unused"
                    }
                ]
            }))
            .unwrap(),
        ),
    );
    let server = MockHttpServer::start(routes);

    let rt = test_runtime(&server.base_url, &target_bin, "0.5.0", None, None);
    let err = run_update_with_runtime(&default_opts(), &rt).unwrap_err();
    assert_eq!(err.code, "checksum_missing");
    assert_eq!(fs::read(&target_bin).unwrap(), b"original-binary");

    // Case B: SHA-256 mismatch
    let payload = b"corrupted-archive-bytes".to_vec();
    let wrong_hash = "0".repeat(64);
    let sums = format!("{wrong_hash}  {}\n", platform.archive_name);

    let mut routes2 = HashMap::new();
    routes2.insert(
        format!("/download/{}", platform.archive_name),
        (200, "application/octet-stream".to_string(), payload),
    );
    routes2.insert(
        "/download/SHA256SUMS.txt".to_string(),
        (200, "text/plain".to_string(), sums.into_bytes()),
    );
    let server_assets = MockHttpServer::start(routes2);
    let mut routes_api = HashMap::new();
    routes_api.insert(
        "/releases/latest".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::to_vec(&json!({
                "tag_name": "v0.9.0",
                "assets": [
                    {
                        "name": platform.archive_name,
                        "browser_download_url": format!("{}/download/{}", server_assets.base_url, platform.archive_name)
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": format!("{}/download/SHA256SUMS.txt", server_assets.base_url)
                    }
                ]
            }))
            .unwrap(),
        ),
    );
    let server_api = MockHttpServer::start(routes_api);

    let rt2 = test_runtime(&server_api.base_url, &target_bin, "0.5.0", None, None);
    let err = run_update_with_runtime(&default_opts(), &rt2).unwrap_err();
    assert_eq!(err.code, "checksum_mismatch");
    assert_eq!(fs::read(&target_bin).unwrap(), b"original-binary");
}

#[cfg(unix)]
#[test]
fn test_update_direct_e2e_tarball_verify_smoke_and_atomic_swap() {
    use std::os::unix::fs::PermissionsExt;

    #[cfg(target_os = "linux")]
    let _guard = isolate_update_processes();
    let Ok(platform) = platform_asset_for(std::env::consts::OS, std::env::consts::ARCH) else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let install_dir = tmp.path().join("bin");
    fs::create_dir_all(&install_dir).unwrap();
    let target_bin = install_dir.join("allkey");
    fs::write(&target_bin, "#!/bin/sh\necho \"allkey 0.5.0\"\n").unwrap();
    fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // Build a real .tar.gz containing the mock upgraded executable
    let stage_dir = tmp.path().join("stage");
    fs::create_dir_all(&stage_dir).unwrap();
    let new_bin = stage_dir.join(platform.inner_binary);
    fs::write(&new_bin, "#!/bin/sh\necho \"allkey 0.9.0\"\n").unwrap();
    fs::set_permissions(&new_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let archive_path = tmp.path().join(platform.archive_name);
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(&stage_dir)
        .arg(platform.inner_binary)
        .status()
        .unwrap();
    assert!(tar_status.success());

    let archive_bytes = fs::read(&archive_path).unwrap();
    let (api_server, _assets, expected_hash) = serve_release(&platform, "0.9.0", archive_bytes);
    let rt = test_runtime(&api_server.base_url, &target_bin, "0.5.0", None, None);
    let mut opts = default_opts();
    opts.version = Some("0.9.0".to_string());
    let report = run_update_with_runtime(&opts, &rt).unwrap();
    assert_eq!(report.status, "updated");
    assert_eq!(report.channel, InstallChannel::Direct);
    assert_eq!(report.method_used, "direct");
    assert_eq!(report.latest_version, "0.9.0");
    assert_eq!(report.sha256.as_deref(), Some(expected_hash.as_str()));

    let ver_out = Command::new(&target_bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        "allkey 0.9.0"
    );
}

fn serve_release(
    platform: &PlatformAsset,
    version: &str,
    archive_bytes: Vec<u8>,
) -> (MockHttpServer, MockHttpServer, String) {
    let expected_hash = sha256_hex(&archive_bytes);
    let sums_body = format!("{expected_hash}  {}\n", platform.archive_name);

    let mut asset_routes = HashMap::new();
    asset_routes.insert(
        format!("/files/{}", platform.archive_name),
        (200, "application/octet-stream".to_string(), archive_bytes),
    );
    asset_routes.insert(
        "/files/SHA256SUMS.txt".to_string(),
        (200, "text/plain".to_string(), sums_body.into_bytes()),
    );
    let asset_server = MockHttpServer::start(asset_routes);

    let mut api_routes = HashMap::new();
    api_routes.insert(
        format!("/releases/tags/v{version}"),
        (
            200,
            "application/json".to_string(),
            serde_json::to_vec(&json!({
                "tag_name": format!("v{version}"),
                "assets": [
                    {
                        "name": platform.archive_name,
                        "browser_download_url": format!("{}/files/{}", asset_server.base_url, platform.archive_name)
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": format!("{}/files/SHA256SUMS.txt", asset_server.base_url)
                    }
                ]
            }))
            .unwrap(),
        ),
    );
    (
        MockHttpServer::start(api_routes),
        asset_server,
        expected_hash,
    )
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod windows {
    use super::*;
    use allkey::error::Result;
    use std::io::Cursor;
    use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

    const VERSION: &str = env!("CARGO_PKG_VERSION");

    fn zip_file(name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file(name, options).unwrap();
        zip.write_all(bytes).unwrap();
        zip.finish().unwrap().into_inner()
    }

    fn update_from_zip(platform: &PlatformAsset, target: &Path, archive: Vec<u8>) -> Result<()> {
        let (api, _assets, hash) = serve_release(platform, VERSION, archive);
        let rt = test_runtime(&api.base_url, target, "0.0.0", None, None);
        let opts = UpdateOptions {
            method: UpdateMethod::Direct,
            version: Some(VERSION.to_string()),
            ..default_opts()
        };
        let report = run_update_with_runtime(&opts, &rt)?;
        assert_eq!(report.status, "updated");
        assert_eq!(report.sha256.as_deref(), Some(hash.as_str()));
        Ok(())
    }

    #[test]
    fn direct_zip_without_powershell() {
        // Isolate PATH from parallel tests. Keep system curl.exe available for loopback HTTP.
        if std::env::var_os("ALLKEY_TEST_NO_POWERSHELL").is_none() {
            let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", thread::current().name().unwrap()])
                .env("ALLKEY_TEST_NO_POWERSHELL", "1")
                .env("PATH", system)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }

        let platform = platform_asset_for("windows", "x86_64").unwrap();
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("allkey.exe");
        fs::write(&target, b"original").unwrap();
        let binary = fs::read(env!("CARGO_BIN_EXE_allkey")).unwrap();
        let archive = zip_file(platform.inner_binary, &binary);
        update_from_zip(&platform, &target, archive).unwrap();
        assert!(fs::read(&target).unwrap() == binary);
        let output = Command::new(&target).arg("--version").output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            format!("allkey {VERSION}")
        );
    }

    #[test]
    fn direct_zip_rejects_invalid_entries_before_replacement() {
        let platform = platform_asset_for("windows", "x86_64").unwrap();
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("allkey.exe");
        fs::write(&target, b"original").unwrap();
        let name = platform.inner_binary;
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.add_symlink(name, "other.exe", SimpleFileOptions::default())
            .unwrap();
        let symlink = zip.finish().unwrap().into_inner();

        for (archive, code) in [
            (b"invalid ZIP".to_vec(), "unsafe_archive"),
            (zip_file(&format!("nested/{name}"), b"stub"), "not_found"),
            (zip_file(name, b""), "unsafe_archive"),
            (symlink, "unsafe_archive"),
        ] {
            let err = update_from_zip(&platform, &target, archive).unwrap_err();
            assert_eq!(err.code, code, "{err}");
            assert_eq!(fs::read(&target).unwrap(), b"original");
        }
    }
}

#[cfg(unix)]
#[test]
fn test_update_direct_rejects_symlink_in_archive_and_substring_version_spoof() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[cfg(target_os = "linux")]
    let _guard = isolate_update_processes();
    let Ok(platform) = platform_asset_for(std::env::consts::OS, std::env::consts::ARCH) else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let install_dir = tmp.path().join("bin");
    fs::create_dir_all(&install_dir).unwrap();
    let target_bin = install_dir.join("allkey");
    let orig_body = "#!/bin/sh\necho \"allkey 0.5.0\"\n";
    fs::write(&target_bin, orig_body).unwrap();
    fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // Case 1: Archive whose inner binary entry is a symlink
    let sym_stage = tmp.path().join("sym-stage");
    fs::create_dir_all(&sym_stage).unwrap();
    symlink("/bin/sh", sym_stage.join(platform.inner_binary)).unwrap();
    let sym_archive = tmp.path().join("sym.tar.gz");
    assert!(Command::new("tar")
        .args(["-czf"])
        .arg(&sym_archive)
        .arg("-C")
        .arg(&sym_stage)
        .arg(platform.inner_binary)
        .status()
        .unwrap()
        .success());
    let sym_bytes = fs::read(&sym_archive).unwrap();
    let sym_hash = sha256_hex(&sym_bytes);

    // Case 2: The reported 10.9.1 contains the expected 0.9.1 as a substring.
    let spoof_stage = tmp.path().join("spoof-stage");
    fs::create_dir_all(&spoof_stage).unwrap();
    let spoof_bin = spoof_stage.join(platform.inner_binary);
    fs::write(&spoof_bin, "#!/bin/sh\necho \"allkey 10.9.1\"\n").unwrap();
    fs::set_permissions(&spoof_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let spoof_archive = tmp.path().join("spoof.tar.gz");
    assert!(Command::new("tar")
        .args(["-czf"])
        .arg(&spoof_archive)
        .arg("-C")
        .arg(&spoof_stage)
        .arg(platform.inner_binary)
        .status()
        .unwrap()
        .success());
    let spoof_bytes = fs::read(&spoof_archive).unwrap();
    let spoof_hash = sha256_hex(&spoof_bytes);

    let mut asset_routes = HashMap::new();
    asset_routes.insert(
        "/sym.tar.gz".to_string(),
        (200, "application/gzip".to_string(), sym_bytes),
    );
    asset_routes.insert(
        "/sym.sums".to_string(),
        (
            200,
            "text/plain".to_string(),
            format!("{sym_hash}  {}\n", platform.archive_name).into_bytes(),
        ),
    );
    asset_routes.insert(
        "/spoof.tar.gz".to_string(),
        (200, "application/gzip".to_string(), spoof_bytes),
    );
    asset_routes.insert(
        "/spoof.sums".to_string(),
        (
            200,
            "text/plain".to_string(),
            format!("{spoof_hash}  {}\n", platform.archive_name).into_bytes(),
        ),
    );
    let asset_server = MockHttpServer::start(asset_routes);

    let mut api_routes = HashMap::new();
    api_routes.insert(
        "/releases/tags/v0.9.0".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::to_vec(&json!({
                "tag_name": "v0.9.0",
                "assets": [
                    { "name": platform.archive_name, "browser_download_url": format!("{}/sym.tar.gz", asset_server.base_url) },
                    { "name": "SHA256SUMS.txt", "browser_download_url": format!("{}/sym.sums", asset_server.base_url) }
                ]
            }))
            .unwrap(),
        ),
    );
    api_routes.insert(
        "/releases/tags/v0.9.1".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::to_vec(&json!({
                "tag_name": "v0.9.1",
                "assets": [
                    { "name": platform.archive_name, "browser_download_url": format!("{}/spoof.tar.gz", asset_server.base_url) },
                    { "name": "SHA256SUMS.txt", "browser_download_url": format!("{}/spoof.sums", asset_server.base_url) }
                ]
            }))
            .unwrap(),
        ),
    );
    let api_server = MockHttpServer::start(api_routes);

    let rt = test_runtime(&api_server.base_url, &target_bin, "0.5.0", None, None);

    let mut opts_sym = default_opts();
    opts_sym.version = Some("0.9.0".to_string());
    let err = run_update_with_runtime(&opts_sym, &rt).unwrap_err();
    assert_eq!(err.code, "unsafe_archive");
    assert_eq!(fs::read_to_string(&target_bin).unwrap(), orig_body);

    let mut opts_spoof = default_opts();
    opts_spoof.version = Some("0.9.1".to_string());
    let err = run_update_with_runtime(&opts_spoof, &rt).unwrap_err();
    assert_eq!(err.code, "command_error");
    assert!(err.message.contains("got '10.9.1'"), "msg: {}", err.message);
    assert_eq!(fs::read_to_string(&target_bin).unwrap(), orig_body);
}

#[cfg(unix)]
#[test]
fn test_update_homebrew_channel_delegates_and_guards_cellar() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[cfg(target_os = "linux")]
    let _guard = isolate_update_processes();
    let tmp = TempDir::new().unwrap();
    let prefix = tmp.path().join("opt/homebrew");
    let cellar_v05 = prefix.join("Cellar/allkey/0.5.0/bin");
    let cellar_v09 = prefix.join("Cellar/allkey/0.9.0/bin");
    let bin_dir = prefix.join("bin");
    fs::create_dir_all(&cellar_v05).unwrap();
    fs::create_dir_all(&cellar_v09).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let v05_bin = cellar_v05.join("allkey");
    let v09_bin = cellar_v09.join("allkey");
    fs::write(&v05_bin, "#!/bin/sh\necho \"allkey 0.5.0\"\n").unwrap();
    fs::write(&v09_bin, "#!/bin/sh\necho \"allkey 0.9.0\"\n").unwrap();
    fs::set_permissions(&v05_bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&v09_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let brew_symlink = bin_dir.join("allkey");
    symlink(&v05_bin, &brew_symlink).unwrap();

    let brew_log = tmp.path().join("brew.log");
    let mock_brew = bin_dir.join("brew");
    let brew_script = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{}\"\n\
         if [ \"$1\" = \"list\" ]; then\n\
           echo \"jqlong17/tap/allkey\"\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"upgrade\" ]; then\n\
           ln -sfn \"{}\" \"{}\"\n\
           exit 0\n\
         fi\n\
         exit 1\n",
        brew_log.display(),
        v09_bin.display(),
        brew_symlink.display()
    );
    fs::write(&mock_brew, brew_script).unwrap();
    fs::set_permissions(&mock_brew, fs::Permissions::from_mode(0o755)).unwrap();

    let mut routes = HashMap::new();
    routes.insert(
        "/releases/latest".to_string(),
        (
            200,
            "application/json".to_string(),
            serde_json::to_vec(&json!({
                "tag_name": "v0.9.0",
                "assets": []
            }))
            .unwrap(),
        ),
    );
    let server = MockHttpServer::start(routes);

    let rt = test_runtime(&server.base_url, &brew_symlink, "0.5.0", None, None);

    // 1. `--method direct` must refuse to overwrite Homebrew Cellar binary
    let mut opts_direct = default_opts();
    opts_direct.method = UpdateMethod::Direct;
    let err = run_update_with_runtime(&opts_direct, &rt).unwrap_err();
    assert_eq!(err.code, "invalid_input");
    assert!(err.message.contains("Homebrew Cellar"));

    // 2. `--version` with Homebrew must fail cleanly before any network call
    let mut opts_pin = default_opts();
    opts_pin.version = Some("0.9.0".to_string());
    let err = run_update_with_runtime(&opts_pin, &rt).unwrap_err();
    assert_eq!(err.code, "invalid_input");

    // 3. Auto update detects Homebrew Cellar and delegates to `brew upgrade jqlong17/tap/allkey`
    let report = run_update_with_runtime(&default_opts(), &rt).unwrap();
    assert_eq!(report.status, "updated");
    assert_eq!(report.channel, InstallChannel::Homebrew);
    assert_eq!(report.method_used, "homebrew");
    assert_eq!(
        report.command_hint.as_deref(),
        Some("brew upgrade jqlong17/tap/allkey")
    );

    let log_text = fs::read_to_string(&brew_log).unwrap();
    assert!(
        log_text.contains("upgrade jqlong17/tap/allkey"),
        "brew log: {log_text}"
    );
}
