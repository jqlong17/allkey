use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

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

fn allkey_update_cmd(api_base: &str, target_bin: &Path, current_version: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_allkey"));
    cmd.env("ALLKEY_UPDATE_API_BASE", api_base)
        .env("ALLKEY_UPDATE_TARGET_BIN", target_bin)
        .env("ALLKEY_UPDATE_CURRENT_VERSION", current_version)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_TOKEN");
    cmd
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

#[test]
fn test_update_check_and_cargo_channel_delegation() {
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
    let out = allkey_update_cmd(&server.base_url, &fake_bin, "0.5.0")
        .env("CARGO_HOME", &cargo_home)
        .args(["update", "--check", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "update --check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "update_available");
    assert_eq!(report["channel"], "cargo");
    assert_eq!(report["method_used"], "cargo");
    assert_eq!(report["latest_version"], "0.9.0");
    assert_eq!(report["command_hint"], "cargo install allkey --locked");

    // 2. Without `--method direct`, Cargo channel does not overwrite the binary
    let out = allkey_update_cmd(&server.base_url, &fake_bin, "0.5.0")
        .env("CARGO_HOME", &cargo_home)
        .args(["update", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "delegated_cargo");
    assert_eq!(fs::read(&fake_bin).unwrap(), b"stub");

    // 3. Already up-to-date
    let out = allkey_update_cmd(&server.base_url, &fake_bin, "0.9.0")
        .env("CARGO_HOME", &cargo_home)
        .args(["update", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "up_to_date");
}

#[test]
fn test_update_direct_rejects_missing_and_mismatched_sha256() {
    let Ok(platform) = allkey::update::platform_asset_for(std::env::consts::OS, std::env::consts::ARCH)
    else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let target_bin = tmp.path().join("allkey-target");
    fs::write(&target_bin, b"original-binary").unwrap();

    // Case A: Release missing SHA256SUMS.txt
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _ = listener;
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

    let out = allkey_update_cmd(&server.base_url, &target_bin, "0.5.0")
        .args(["update", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err_text = String::from_utf8_lossy(&out.stderr);
    assert!(err_text.contains("checksum_missing"), "stderr: {err_text}");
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
    // Start a server first to know its port, then serve release metadata pointing to it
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

    let out = allkey_update_cmd(&server_api.base_url, &target_bin, "0.5.0")
        .args(["update", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err_text = String::from_utf8_lossy(&out.stderr);
    assert!(err_text.contains("checksum_mismatch"), "stderr: {err_text}");
    assert_eq!(fs::read(&target_bin).unwrap(), b"original-binary");
}

#[cfg(unix)]
#[test]
fn test_update_direct_e2e_tarball_verify_smoke_and_atomic_swap() {
    use std::os::unix::fs::PermissionsExt;

    let Ok(platform) = allkey::update::platform_asset_for(std::env::consts::OS, std::env::consts::ARCH)
    else {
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
    let expected_hash = sha256_hex(&archive_bytes);
    let sums_body = format!("{expected_hash}  {}\n", platform.archive_name);

    let mut asset_routes = HashMap::new();
    asset_routes.insert(
        format!("/files/{}", platform.archive_name),
        (200, "application/gzip".to_string(), archive_bytes),
    );
    asset_routes.insert(
        "/files/SHA256SUMS.txt".to_string(),
        (200, "text/plain".to_string(), sums_body.into_bytes()),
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
    let api_server = MockHttpServer::start(api_routes);

    // Run real update pinned to v0.9.0
    let out = allkey_update_cmd(&api_server.base_url, &target_bin, "0.5.0")
        .args(["update", "--version", "0.9.0", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "direct update failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "updated");
    assert_eq!(report["channel"], "direct");
    assert_eq!(report["method_used"], "direct");
    assert_eq!(report["latest_version"], "0.9.0");
    assert_eq!(report["sha256"], expected_hash);

    // Confirm replaced executable runs and reports 0.9.0
    let ver_out = Command::new(&target_bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        "allkey 0.9.0"
    );
}

#[cfg(unix)]
#[test]
fn test_update_homebrew_channel_delegates_and_guards_cellar() {
    use std::os::unix::fs::{symlink, PermissionsExt};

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

    // Mock brew binary that answers `list --full-name --formula` and switches symlink on `upgrade`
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

    // 1. `--method direct` must refuse to overwrite Homebrew Cellar binary
    let out = allkey_update_cmd(&server.base_url, &brew_symlink, "0.5.0")
        .args(["update", "--method", "direct", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Homebrew Cellar"));

    // 2. `--version` with Homebrew must fail cleanly
    let out = allkey_update_cmd(&server.base_url, &brew_symlink, "0.5.0")
        .args(["update", "--version", "0.9.0", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_input"));

    // 3. Auto update detects Homebrew Cellar and delegates to `brew upgrade jqlong17/tap/allkey`
    let out = allkey_update_cmd(&server.base_url, &brew_symlink, "0.5.0")
        .args(["update", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "homebrew update failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "updated");
    assert_eq!(report["channel"], "homebrew");
    assert_eq!(report["method_used"], "homebrew");
    assert_eq!(report["command_hint"], "brew upgrade jqlong17/tap/allkey");

    let log_text = fs::read_to_string(&brew_log).unwrap();
    assert!(
        log_text.contains("upgrade jqlong17/tap/allkey"),
        "brew log: {log_text}"
    );
}
