use allkey::clipboard::{clear_if_matches_with, ClipboardBackend};
use allkey::error::Result;
use allkey::mcp::handle_mcp_request;
use allkey::ui::{start_ui_server, BrowserLauncher, UiConfig, UiRuntime, UiServerHandle};
use allkey::vault::{load_vault, save_vault, VaultData, VaultEntry};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Default)]
struct MockClipboard {
    content: Mutex<Option<String>>,
}

impl MockClipboard {
    fn current(&self) -> Option<String> {
        self.content.lock().unwrap().clone()
    }
}

impl ClipboardBackend for MockClipboard {
    fn write_text(&self, text: &str) -> Result<()> {
        *self.content.lock().unwrap() = Some(text.to_string());
        Ok(())
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>> {
        Ok(self.content.lock().unwrap().clone().map(Zeroizing::new))
    }

    fn clear(&self) -> Result<()> {
        *self.content.lock().unwrap() = None;
        Ok(())
    }
}

#[derive(Default)]
struct MockBrowser {
    opened: Mutex<Vec<String>>,
}

impl BrowserLauncher for MockBrowser {
    fn open_url(&self, url: &str) -> Result<()> {
        self.opened.lock().unwrap().push(url.to_string());
        Ok(())
    }
}

type ClearRecord = (u64, String, String);

struct TestHarness {
    _dir: tempfile::TempDir,
    vault_path: PathBuf,
    passphrase: String,
    handle: UiServerHandle,
    clipboard: Arc<MockClipboard>,
    clear_calls: Arc<Mutex<Vec<ClearRecord>>>,
}

fn setup_harness_with_timeout(idle_timeout_secs: u64, read_timeout: Option<Duration>) -> TestHarness {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("vault.age");
    let passphrase = "ui-test-master-pass-2026".to_string();

    let mut vault = VaultData::new();
    vault.extra.insert(
        "future_vault_flag".to_string(),
        json!({"opaque": "vault-extra-keep-me"}),
    );

    let mut kv_entry = VaultEntry::new_kv_with_meta(
        Some("sk-top-secret-value-987654321".to_string()),
        Some("ai".to_string()),
        Some("dev@example.com".to_string()),
        Some("https://platform.example.com".to_string()),
        Some("Primary AI key".to_string()),
    );
    kv_entry.extra.insert(
        "future_entry_opaque".to_string(),
        json!("hidden-extra-needle-xyz"),
    );
    vault.entries.insert("OPENAI_API_KEY".to_string(), kv_entry);

    vault.entries.insert(
        "PORTAL_INFO".to_string(),
        VaultEntry::new_kv_with_meta(
            None,
            Some("custom".to_string()),
            Some("admin@portal.example".to_string()),
            Some("https://portal.example.org".to_string()),
            Some("Metadata only entry".to_string()),
        ),
    );

    vault.entries.insert(
        "SSH_PRIVATE_KEY".to_string(),
        VaultEntry::new_file(
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-BINARY-CONTENT\n",
            Some("id_ed25519".to_string()),
            Some("~/.ssh/id_ed25519".to_string()),
            Some(0o600),
            Some("ssh".to_string()),
            Some("Work SSH key".to_string()),
        ),
    );

    save_vault(&vault_path, &mut vault, &passphrase).unwrap();

    let clipboard = Arc::new(MockClipboard::default());
    let browser = Arc::new(MockBrowser::default());
    let clear_calls: Arc<Mutex<Vec<ClearRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let clear_calls_clone = Arc::clone(&clear_calls);

    let runtime = UiRuntime {
        clipboard: Arc::clone(&clipboard) as Arc<dyn ClipboardBackend + Send + Sync>,
        browser,
        spawn_clipboard_clear: Arc::new(move |ttl, nonce, digest| {
            clear_calls_clone
                .lock()
                .unwrap()
                .push((ttl, nonce.to_string(), digest.to_string()));
            Ok(())
        }),
    };

    let handle = start_ui_server(
        UiConfig {
            vault_path: vault_path.clone(),
            idle_timeout_secs,
            probe_existing_session: false,
            initial_passphrase: None,
            read_timeout,
        },
        runtime,
    )
    .unwrap();

    TestHarness {
        _dir: dir,
        vault_path,
        passphrase,
        handle,
        clipboard,
        clear_calls,
    }
}

fn setup_harness(idle_timeout_secs: u64) -> TestHarness {
    setup_harness_with_timeout(idle_timeout_secs, None)
}

struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawHttpResponse {
    fn header(&self, name_lower: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name_lower))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("Invalid JSON ({e}): {}", self.body))
    }
}

fn read_response_bytes(stream: &mut TcpStream) -> Vec<u8> {
    let mut resp_bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => resp_bytes.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) && !resp_bytes.is_empty() =>
            {
                break;
            }
            Err(e) => panic!("Failed reading HTTP response ({} bytes read): {e}", resp_bytes.len()),
        }
    }
    resp_bytes
}

fn send_raw_http(port: u16, raw: &[u8]) -> RawHttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    if let Err(e) = stream.write_all(raw) {
        if !matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionAborted
        ) {
            panic!("Failed writing HTTP request: {e}");
        }
    }
    let _ = stream.flush();

    let resp_bytes = read_response_bytes(&mut stream);
    let resp_str = String::from_utf8(resp_bytes).unwrap();
    let (head, body) = resp_str
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("Malformed HTTP response: {resp_str}"));

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    RawHttpResponse {
        status,
        headers,
        body: body.to_string(),
    }
}

fn api_call(
    handle: &UiServerHandle,
    method: &str,
    subpath: &str,
    cookie: Option<&str>,
    token: Option<&str>,
    body: Option<&Value>,
) -> RawHttpResponse {
    let port = handle.port();
    let full_path = format!("{}{}", handle.api_prefix(), subpath);
    let body_str = body
        .map(|v| serde_json::to_string(v).unwrap())
        .unwrap_or_default();
    let mut raw = format!(
        "{method} {full_path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Origin: http://127.0.0.1:{port}\r\n\
         Sec-Fetch-Site: same-origin\r\n"
    );
    if let Some(c) = cookie {
        raw.push_str(&format!("Cookie: allkey_sid={c}\r\n"));
    }
    if let Some(t) = token {
        raw.push_str(&format!("X-Allkey-Token: {t}\r\n"));
    }
    if body.is_some() || matches!(method, "POST" | "PUT" | "DELETE") {
        raw.push_str("Content-Type: application/json\r\n");
        raw.push_str(&format!("Content-Length: {}\r\n", body_str.len()));
    }
    raw.push_str("\r\n");
    raw.push_str(&body_str);
    send_raw_http(port, raw.as_bytes())
}

fn bootstrap_session(harness: &TestHarness) -> (String, String, Value) {
    let prefix = harness.handle.api_prefix();
    let resp = api_call(
        &harness.handle,
        "POST",
        "/bootstrap",
        None,
        None,
        Some(&json!({"token": harness.handle.bootstrap_token()})),
    );
    assert_eq!(resp.status, 200, "bootstrap failed: {}", resp.body);
    let set_cookie = resp
        .header("set-cookie")
        .expect("bootstrap must emit Set-Cookie");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(
        set_cookie.contains(&format!("Path={prefix}")),
        "Cookie Path must be isolated to per-session prefix '{prefix}', got: {set_cookie}"
    );
    assert!(
        !set_cookie.contains("Path=/;"),
        "Cookie must never use global Path=/"
    );

    let sid = set_cookie
        .strip_prefix("allkey_sid=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let data = resp.json();
    let api_token = data["api_token"].as_str().unwrap().to_string();
    assert_eq!(sid.len(), 64);
    assert_eq!(api_token.len(), 64);
    (sid, api_token, data)
}

#[test]
fn test_ui_http_security_matrix_and_bootstrap_lifecycle() {
    let harness = setup_harness(60);
    let port = harness.handle.port();
    let prefix = harness.handle.api_prefix().to_string();
    assert!(prefix.starts_with("/api/s-"));

    // 1. GET / emits unique CSP nonce per request, injects api_prefix, zero unsafe-inline, zero CORS, zero innerHTML
    let r1 = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\n\r\n")
            .as_bytes(),
    );
    let r2 = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);
    let csp1 = r1.header("content-security-policy").unwrap();
    let csp2 = r2.header("content-security-policy").unwrap();
    assert_ne!(csp1, csp2, "CSP nonce must be regenerated per GET / request");
    assert!(!csp1.contains("unsafe-inline"));
    assert!(csp1.contains("frame-ancestors 'none'"));
    assert_eq!(r1.header("x-frame-options"), Some("DENY"));
    assert_eq!(r1.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(r1.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(r1.header("cache-control"), Some("no-store"));
    assert_eq!(r1.header("connection"), Some("close"));
    assert!(!r1.body.contains("__ALLKEY_CSP_NONCE__"));
    assert!(!r1.body.contains("__ALLKEY_API_PREFIX__"));
    assert!(r1.body.contains(&prefix));
    assert!(!r1.body.contains("innerHTML"));
    assert!(!r1.body.contains("outerHTML"));
    assert!(!r1.body.contains("insertAdjacentHTML"));
    for (k, _) in &r1.headers {
        assert!(
            !k.to_ascii_lowercase().starts_with("access-control-allow"),
            "CORS header must never be emitted: {k}"
        );
    }

    // Old unprefixed /api/bootstrap must return 404 (not reachable without per-session prefix)
    let old_boot = send_raw_http(
        port,
        format!(
            "POST /api/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n\
             Content-Type: application/json\r\nContent-Length: 12\r\n\r\n{{\"token\":\"\"}}"
        )
        .as_bytes(),
    );
    assert_eq!(old_boot.status, 404);

    // 2. DNS Rebinding (wrong Host / localhost) -> 403
    let rebind = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: attacker.evil:{port}\r\n\r\n").as_bytes(),
    );
    assert_eq!(rebind.status, 403);
    assert_eq!(rebind.json()["error"], "forbidden_host");

    let localhost_alias = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
    );
    assert_eq!(localhost_alias.status, 403);

    // 3. OPTIONS preflight -> 405 with zero CORS headers
    let opt = send_raw_http(
        port,
        format!(
            "OPTIONS {prefix}/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.com\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(opt.status, 405);
    for (k, _) in &opt.headers {
        assert!(!k.to_ascii_lowercase().starts_with("access-control-allow"));
    }

    // 4. Transfer-Encoding -> 501; Duplicate Host / Content-Length -> 400
    let te = send_raw_http(
        port,
        format!(
            "POST {prefix}/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(te.status, 501);

    let dup_host = send_raw_http(
        port,
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(dup_host.status, 400);

    let dup_cl = send_raw_http(
        port,
        format!(
            "POST {prefix}/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(dup_cl.status, 400);

    // 5. Oversized headers -> 431; Oversized body -> 413
    let huge_hdr = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: {}\r\n\r\n",
        "x".repeat(17 * 1024)
    );
    assert_eq!(send_raw_http(port, huge_hdr.as_bytes()).status, 431);

    let huge_body = format!(
        "POST {prefix}/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        65 * 1024
    );
    assert_eq!(send_raw_http(port, huge_body.as_bytes()).status, 413);

    // 6. Bootstrap once -> succeeds; replaying bootstrap_token -> 401
    let (sid, api_token, boot_data) = bootstrap_session(&harness);
    assert_eq!(boot_data["locked"], true);
    assert_eq!(boot_data["vault_name"], "vault.age");

    let replay = api_call(
        &harness.handle,
        "POST",
        "/bootstrap",
        None,
        None,
        Some(&json!({"token": harness.handle.bootstrap_token()})),
    );
    assert_eq!(replay.status, 401);
    assert_eq!(replay.json()["error"], "invalid_bootstrap_token");

    // 7. Page refresh (`token: ""` with valid HttpOnly cookie) -> re-issues same api_token
    let refresh = api_call(
        &harness.handle,
        "POST",
        "/bootstrap",
        Some(&sid),
        None,
        Some(&json!({"token": ""})),
    );
    assert_eq!(refresh.status, 200);
    assert_eq!(refresh.json()["api_token"], api_token);

    // Invalid cookie on refresh -> 401 + Set-Cookie Max-Age=0
    let bad_refresh = api_call(
        &harness.handle,
        "POST",
        "/bootstrap",
        Some("bad-cookie"),
        None,
        Some(&json!({"token": ""})),
    );
    assert_eq!(bad_refresh.status, 401);
    assert!(bad_refresh
        .header("set-cookie")
        .unwrap_or("")
        .contains("Max-Age=0"));

    // 8. CSRF & Dual-Auth enforcement
    let no_origin = send_raw_http(
        port,
        format!(
            "POST {prefix}/lock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Cookie: allkey_sid={sid}\r\nX-Allkey-Token: {api_token}\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(no_origin.status, 403);
    assert_eq!(no_origin.json()["error"], "forbidden_origin");

    let bad_origin = send_raw_http(
        port,
        format!(
            "POST {prefix}/lock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://evil.example\r\nCookie: allkey_sid={sid}\r\n\
             X-Allkey-Token: {api_token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(bad_origin.status, 403);

    let cross_site = send_raw_http(
        port,
        format!(
            "GET {prefix}/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Sec-Fetch-Site: cross-site\r\nCookie: allkey_sid={sid}\r\nX-Allkey-Token: {api_token}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(cross_site.status, 403);
    assert_eq!(cross_site.json()["error"], "forbidden_fetch_site");

    // Non-JSON Content-Type -> 415; missing Content-Type on empty POST -> 415
    let form_ct = send_raw_http(
        port,
        format!(
            "POST {prefix}/lock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\nCookie: allkey_sid={sid}\r\n\
             X-Allkey-Token: {api_token}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: 3\r\n\r\na=1"
        )
        .as_bytes(),
    );
    assert_eq!(form_ct.status, 415);

    let empty_no_ct = send_raw_http(
        port,
        format!(
            "POST {prefix}/lock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\nCookie: allkey_sid={sid}\r\n\
             X-Allkey-Token: {api_token}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(empty_no_ct.status, 415);

    // Missing Cookie -> 401 with Max-Age=0; missing X-Allkey-Token -> 401
    let no_cookie = api_call(&harness.handle, "GET", "/status", None, Some(&api_token), None);
    assert_eq!(no_cookie.status, 401);
    assert!(no_cookie
        .header("set-cookie")
        .unwrap_or("")
        .contains("Max-Age=0"));

    assert_eq!(
        api_call(&harness.handle, "GET", "/status", Some(&sid), None, None).status,
        401
    );
    assert_eq!(
        api_call(
            &harness.handle,
            "GET",
            "/status",
            Some(&sid),
            Some(&api_token),
            None
        )
        .status,
        200
    );
}

#[test]
fn test_ui_zero_plaintext_crud_copy_reveal_rate_limit_and_extra_preservation() {
    let harness = setup_harness(60);
    let (sid, tok, _) = bootstrap_session(&harness);

    // Locked vault returns 423 on BOTH /entries AND /reveal-secret (QA-P2 global Fail-Closed)
    let locked_resp = api_call(&harness.handle, "GET", "/entries", Some(&sid), Some(&tok), None);
    assert_eq!(locked_resp.status, 423);
    assert_eq!(locked_resp.json()["error"], "vault_locked");

    let locked_reveal = api_call(
        &harness.handle,
        "POST",
        "/entries/OPENAI_API_KEY/reveal-secret",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": harness.passphrase})),
    );
    assert_eq!(
        locked_reveal.status, 423,
        "reveal-secret must return 423 vault_locked while session is locked"
    );
    assert_eq!(locked_reveal.json()["error"], "vault_locked");

    // Wrong unlock password -> 401; correct unlock -> 200
    let bad_unlock = api_call(
        &harness.handle,
        "POST",
        "/unlock",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": "wrong-password"})),
    );
    assert_eq!(bad_unlock.status, 401);

    let ok_unlock = api_call(
        &harness.handle,
        "POST",
        "/unlock",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": harness.passphrase})),
    );
    assert_eq!(ok_unlock.status, 200);
    assert_eq!(ok_unlock.json()["locked"], false);

    // 1. GET /entries is strictly zero-plaintext and never exposes/searches `extra`
    let list_resp = api_call(&harness.handle, "GET", "/entries", Some(&sid), Some(&tok), None);
    assert_eq!(list_resp.status, 200);
    assert!(!list_resp.body.contains("sk-top-secret-value-987654321"));
    assert!(!list_resp.body.contains("SECRET-BINARY-CONTENT"));
    assert!(!list_resp.body.contains("future_entry_opaque"));
    assert!(!list_resp.body.contains("hidden-extra-needle-xyz"));
    assert!(!list_resp.body.contains("future_vault_flag"));

    let list_json = list_resp.json();
    assert_eq!(list_json["zero_plaintext"], true);
    assert_eq!(list_json["counts"]["all"], 3);
    assert_eq!(list_json["counts"]["kv"], 1);
    assert_eq!(list_json["counts"]["info"], 1);
    assert_eq!(list_json["counts"]["file"], 1);
    assert_eq!(list_json["preset_counts"]["ai"], 1);

    // Searching for unknown `extra` content must return 0 matches
    let search_extra = api_call(
        &harness.handle,
        "GET",
        "/entries?q=hidden-extra-needle",
        Some(&sid),
        Some(&tok),
        None,
    );
    assert_eq!(search_extra.status, 200);
    assert_eq!(search_extra.json()["total"], 0);

    // 2. POST /copy-secret writes exact secret to mock clipboard, zero plaintext in HTTP response
    let copy_resp = api_call(
        &harness.handle,
        "POST",
        "/entries/OPENAI_API_KEY/copy-secret",
        Some(&sid),
        Some(&tok),
        Some(&json!({"ttl_secs": 45})),
    );
    assert_eq!(copy_resp.status, 200);
    assert!(!copy_resp.body.contains("sk-top-secret-value-987654321"));
    let copy_json = copy_resp.json();
    assert_eq!(copy_json["copied"], true);
    assert_eq!(copy_json["ttl_secs"], 45);
    assert_eq!(copy_json["auto_clear_scheduled"], true);
    assert_eq!(
        harness.clipboard.current().as_deref(),
        Some("sk-top-secret-value-987654321")
    );

    let (ttl, nonce, digest) = harness.clear_calls.lock().unwrap().pop().unwrap();
    assert_eq!(ttl, 45);
    assert!(clear_if_matches_with(&*harness.clipboard, &nonce, &digest).unwrap());
    assert!(harness.clipboard.current().is_none());

    // Copy rejected on File and metadata-only entries
    assert_eq!(
        api_call(
            &harness.handle,
            "POST",
            "/entries/SSH_PRIVATE_KEY/copy-secret",
            Some(&sid),
            Some(&tok),
            Some(&json!({}))
        )
        .status,
        400
    );
    assert_eq!(
        api_call(
            &harness.handle,
            "POST",
            "/entries/PORTAL_INFO/copy-secret",
            Some(&sid),
            Some(&tok),
            Some(&json!({}))
        )
        .status,
        400
    );

    // 3. POST /reveal-secret requires fresh passphrase re-verification + rate limit cooldown
    let reveal_ok = api_call(
        &harness.handle,
        "POST",
        "/entries/OPENAI_API_KEY/reveal-secret",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": harness.passphrase})),
    );
    assert_eq!(reveal_ok.status, 200);
    assert_eq!(reveal_ok.json()["secret"], "sk-top-secret-value-987654321");
    assert_eq!(reveal_ok.json()["auto_hide_secs"], 15);

    assert_eq!(
        api_call(
            &harness.handle,
            "POST",
            "/entries/SSH_PRIVATE_KEY/reveal-secret",
            Some(&sid),
            Some(&tok),
            Some(&json!({"passphrase": harness.passphrase}))
        )
        .status,
        400
    );
    assert_eq!(
        api_call(
            &harness.handle,
            "POST",
            "/entries/PORTAL_INFO/reveal-secret",
            Some(&sid),
            Some(&tok),
            Some(&json!({"passphrase": harness.passphrase}))
        )
        .status,
        400
    );

    // 4. CRUD: POST (kv + no_secret + duplicate 409)
    let create_kv = api_call(
        &harness.handle,
        "POST",
        "/entries",
        Some(&sid),
        Some(&tok),
        Some(&json!({
            "name": "NEW_CF_TOKEN",
            "preset": "cloudflare",
            "account": "ops@example.com",
            "url": "https://dash.cloudflare.com",
            "note": "Workers deploy",
            "secret": "cf-secret-token-abc"
        })),
    );
    assert_eq!(create_kv.status, 201);
    assert!(!create_kv.body.contains("cf-secret-token-abc"));

    let dup = api_call(
        &harness.handle,
        "POST",
        "/entries",
        Some(&sid),
        Some(&tok),
        Some(&json!({
            "name": "NEW_CF_TOKEN",
            "secret": "another"
        })),
    );
    assert_eq!(dup.status, 409);
    assert_eq!(dup.json()["error"], "entry_exists");

    let create_info = api_call(
        &harness.handle,
        "POST",
        "/entries",
        Some(&sid),
        Some(&tok),
        Some(&json!({
            "name": "APPLE_DEV_PORTAL",
            "preset": "apple-dev",
            "account": "indie@example.com",
            "url": "https://developer.apple.com",
            "no_secret": true
        })),
    );
    assert_eq!(create_info.status, 201);
    assert_eq!(create_info.json()["entry"]["display_type"], "info");

    // 5. PUT preserves `created_at`, `extra` (vault & entry), and unmodified `value`, enforces optimistic lock
    let before_vault = load_vault(&harness.vault_path, &harness.passphrase).unwrap();
    let orig_created = before_vault.entries["OPENAI_API_KEY"].created_at.clone();
    let orig_updated = before_vault.entries["OPENAI_API_KEY"].updated_at.clone();
    drop(before_vault);

    let conflict = api_call(
        &harness.handle,
        "PUT",
        "/entries/OPENAI_API_KEY",
        Some(&sid),
        Some(&tok),
        Some(&json!({
            "note": "Stale edit",
            "expected_updated_at": "1999-01-01T00:00:00Z"
        })),
    );
    assert_eq!(conflict.status, 409);
    assert_eq!(conflict.json()["error"], "conflict");

    let empty_sec = api_call(
        &harness.handle,
        "PUT",
        "/entries/OPENAI_API_KEY",
        Some(&sid),
        Some(&tok),
        Some(&json!({"secret": ""})),
    );
    assert_eq!(empty_sec.status, 400);

    let file_sec = api_call(
        &harness.handle,
        "PUT",
        "/entries/SSH_PRIVATE_KEY",
        Some(&sid),
        Some(&tok),
        Some(&json!({"secret": "nope"})),
    );
    assert_eq!(file_sec.status, 400);

    let put_ok = api_call(
        &harness.handle,
        "PUT",
        "/entries/OPENAI_API_KEY",
        Some(&sid),
        Some(&tok),
        Some(&json!({
            "note": "Updated note via UI",
            "expected_updated_at": orig_updated
        })),
    );
    assert_eq!(put_ok.status, 200);
    assert_eq!(put_ok.json()["entry"]["note"], "Updated note via UI");

    let after_vault = load_vault(&harness.vault_path, &harness.passphrase).unwrap();
    assert_eq!(
        after_vault.extra["future_vault_flag"]["opaque"],
        "vault-extra-keep-me"
    );
    let updated_entry = &after_vault.entries["OPENAI_API_KEY"];
    assert_eq!(updated_entry.created_at, orig_created);
    assert_eq!(
        updated_entry.value.as_deref(),
        Some("sk-top-secret-value-987654321")
    );
    assert_eq!(
        updated_entry.extra["future_entry_opaque"],
        "hidden-extra-needle-xyz"
    );
    drop(after_vault);

    // 6. DELETE rejects mismatched confirm_name, succeeds on exact match
    let bad_del = api_call(
        &harness.handle,
        "DELETE",
        "/entries/APPLE_DEV_PORTAL",
        Some(&sid),
        Some(&tok),
        Some(&json!({"confirm_name": "WRONG_NAME"})),
    );
    assert_eq!(bad_del.status, 400);
    assert_eq!(bad_del.json()["error"], "confirm_name_mismatch");

    let ok_del = api_call(
        &harness.handle,
        "DELETE",
        "/entries/APPLE_DEV_PORTAL",
        Some(&sid),
        Some(&tok),
        Some(&json!({"confirm_name": "APPLE_DEV_PORTAL"})),
    );
    assert_eq!(ok_del.status, 200);

    // 7. 5 consecutive wrong passphrase attempts on reveal-secret trigger 429 cooldown
    for i in 1..=4 {
        let fail = api_call(
            &harness.handle,
            "POST",
            "/entries/OPENAI_API_KEY/reveal-secret",
            Some(&sid),
            Some(&tok),
            Some(&json!({"passphrase": format!("wrong-{i}")})),
        );
        assert_eq!(fail.status, 401, "attempt {i} should return 401");
    }
    let fifth = api_call(
        &harness.handle,
        "POST",
        "/entries/OPENAI_API_KEY/reveal-secret",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": "wrong-5"})),
    );
    assert_eq!(fifth.status, 429);
    assert_eq!(fifth.json()["error"], "rate_limited");

    let during_cooldown = api_call(
        &harness.handle,
        "POST",
        "/entries/OPENAI_API_KEY/reveal-secret",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": harness.passphrase})),
    );
    assert_eq!(during_cooldown.status, 429);

    // 8. POST /lock immediately clears in-memory passphrase AND summary cache
    let lock_resp = api_call(
        &harness.handle,
        "POST",
        "/lock",
        Some(&sid),
        Some(&tok),
        Some(&json!({})),
    );
    assert_eq!(lock_resp.status, 200);
    assert!(harness.handle.is_locked());
    assert!(!harness.handle.has_summary_cache());
    assert_eq!(
        api_call(&harness.handle, "GET", "/entries", Some(&sid), Some(&tok), None).status,
        423
    );

    // 9. POST /shutdown stops server cleanly and clears browser Cookie via Max-Age=0
    let shutdown_resp = api_call(
        &harness.handle,
        "POST",
        "/shutdown",
        Some(&sid),
        Some(&tok),
        Some(&json!({})),
    );
    assert_eq!(shutdown_resp.status, 200);
    let clear_cookie = shutdown_resp
        .header("set-cookie")
        .expect("shutdown must clear browser cookie");
    assert!(clear_cookie.contains("Max-Age=0"));
    assert!(clear_cookie.contains(harness.handle.api_prefix()));
    std::thread::sleep(Duration::from_millis(80));
    assert!(!harness.handle.is_running());
}

#[test]
fn test_ui_summary_cache_fast_reads_external_invalidation_and_lock_wipe() {
    let harness = setup_harness(60);
    let (sid, tok, _) = bootstrap_session(&harness);

    assert!(!harness.handle.has_summary_cache());
    let unlock = api_call(
        &harness.handle,
        "POST",
        "/unlock",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": harness.passphrase})),
    );
    assert_eq!(unlock.status, 200);
    assert!(
        harness.handle.has_summary_cache(),
        "unlock should warm zero-plaintext summary cache"
    );

    // Cached search must avoid re-running age scrypt (completes in milliseconds)
    let started = Instant::now();
    let fast_resp = api_call(
        &harness.handle,
        "GET",
        "/entries?q=openai",
        Some(&sid),
        Some(&tok),
        None,
    );
    let elapsed = started.elapsed();
    assert_eq!(fast_resp.status, 200);
    assert_eq!(fast_resp.json()["total"], 1);
    assert!(
        elapsed < Duration::from_millis(250),
        "cached summary query took too long ({elapsed:?}); expected instant in-memory hit"
    );

    // Simulate external CLI write modifying vault.age on disk
    let mut external_vault = load_vault(&harness.vault_path, &harness.passphrase).unwrap();
    external_vault.entries.insert(
        "EXTERNAL_CLI_KEY".to_string(),
        VaultEntry::new_kv(
            "sk-added-outside-ui".to_string(),
            Some("github".to_string()),
            Some("Added by external CLI".to_string()),
        ),
    );
    save_vault(&harness.vault_path, &mut external_vault, &harness.passphrase).unwrap();
    drop(external_vault);

    // Next GET /entries must detect vault file change and return the newly added entry (zero plaintext)
    let refreshed = api_call(
        &harness.handle,
        "GET",
        "/entries?q=EXTERNAL_CLI_KEY",
        Some(&sid),
        Some(&tok),
        None,
    );
    assert_eq!(refreshed.status, 200);
    assert!(!refreshed.body.contains("sk-added-outside-ui"));
    assert_eq!(refreshed.json()["total"], 1);
    assert_eq!(refreshed.json()["entries"][0]["name"], "EXTERNAL_CLI_KEY");

    // Lock clears summary cache immediately
    let lock = api_call(
        &harness.handle,
        "POST",
        "/lock",
        Some(&sid),
        Some(&tok),
        Some(&json!({})),
    );
    assert_eq!(lock.status, 200);
    assert!(!harness.handle.has_summary_cache());
}

#[test]
fn test_ui_slowloris_enforces_total_read_deadline() {
    let harness = setup_harness_with_timeout(60, Some(Duration::from_millis(600)));
    let port = harness.handle.port();

    let mut writer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    writer.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut reader = writer.try_clone().unwrap();
    reader.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_reader = Arc::clone(&done);
    let reader_handle = std::thread::spawn(move || {
        let mut resp_bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    resp_bytes.extend_from_slice(&chunk[..n]);
                    if resp_bytes.windows(19).any(|w| w == b"408 Request Timeout") {
                        done_reader.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        done_reader.store(true, std::sync::atomic::Ordering::SeqCst);
        resp_bytes
    });

    // Drip 1 byte every 120ms across the 600ms total deadline (would never expire a per-read idle timeout)
    let partial = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nX-Slow: ";
    let started = Instant::now();
    for &byte in partial.iter().take(12) {
        if done.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        if writer.write_all(&[byte]).is_err() {
            break;
        }
        let _ = writer.flush();
        std::thread::sleep(Duration::from_millis(120));
    }
    let _ = writer.shutdown(std::net::Shutdown::Write);

    let resp_bytes = reader_handle.join().unwrap();
    let elapsed = started.elapsed();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.contains("408 Request Timeout"),
        "expected 408 Request Timeout on Slowloris drip, got: {resp_str}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "Slowloris connection was not cut off promptly ({elapsed:?})"
    );
}

#[test]
fn test_ui_idle_timeout_auto_exits_and_wipes_memory() {
    let harness = setup_harness(2);
    let (sid, tok, _) = bootstrap_session(&harness);

    let unlock = api_call(
        &harness.handle,
        "POST",
        "/unlock",
        Some(&sid),
        Some(&tok),
        Some(&json!({"passphrase": harness.passphrase})),
    );
    assert_eq!(unlock.status, 200);
    assert!(!harness.handle.is_locked());
    assert!(harness.handle.has_summary_cache());

    std::thread::sleep(Duration::from_millis(2300));
    assert!(!harness.handle.is_running(), "server must exit after idle timeout");
    assert!(
        harness.handle.is_locked(),
        "in-memory passphrase must be wiped on idle exit"
    );
    assert!(
        !harness.handle.has_summary_cache(),
        "summary cache must be cleared on idle exit"
    );
}

#[test]
fn test_cli_ui_rejects_non_tty_and_mcp_never_exposes_ui() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("vault.age");
    let mut vault = VaultData::new();
    save_vault(&vault_path, &mut vault, "cli-test-pass").unwrap();

    let bin = env!("CARGO_BIN_EXE_allkey");
    let out = Command::new(bin)
        .args(["--vault", vault_path.to_str().unwrap(), "ui", "--no-open"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("tty_required"),
        "expected tty_required in stderr, got: {stderr}"
    );

    let list_res = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
        &vault_path,
    )
    .unwrap();
    let tools = list_res["result"]["tools"].as_array().unwrap();
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            !name.contains("ui"),
            "MCP must never register UI tools, found: {name}"
        );
    }

    let call_res = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"allkey_ui","arguments":{}}}"#,
        &vault_path,
    )
    .unwrap();
    assert!(
        call_res.get("error").is_some(),
        "MCP tools/call for allkey_ui must return JSON-RPC error: {call_res}"
    );
}
