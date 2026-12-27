use crate::clipboard::{
    constant_time_eq, generate_clipboard_nonce_hex, salted_clipboard_digest,
    validate_clipboard_ttl, ClipboardBackend, DEFAULT_CLIPBOARD_TTL_SECS,
};
use crate::cloud::maybe_auto_sync;
use crate::error::{AppError, Result};
use crate::presets::{resolve_preset_arg, PRESETS};
use crate::ui::http::{
    clear_session_cookie_header, generate_api_prefix, generate_csp_nonce_hex_32,
    generate_token_hex_64, HttpRequest, HttpResponse,
};
use crate::vault::{
    is_forbidden_metadata_char, load_vault, save_vault, validate_entry_name,
    validate_metadata_field, validate_url_field, EntryKind, EntrySummary, VaultData, VaultEntry,
};
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use zeroize::{Zeroize, Zeroizing};

pub const BOOTSTRAP_TTL: Duration = Duration::from_secs(60);
pub const AUTH_MAX_FAILURES: u32 = 5;
pub const AUTH_COOLDOWN: Duration = Duration::from_secs(5);
pub const REVEAL_AUTO_HIDE_SECS: u64 = 15;

const INDEX_HTML: &str = include_str!("index.html");
const CSP_NONCE_PLACEHOLDER: &str = "__ALLKEY_CSP_NONCE__";
const API_PREFIX_PLACEHOLDER: &str = "__ALLKEY_API_PREFIX__";

pub type SpawnClearFn = Arc<dyn Fn(u64, &str, &str) -> Result<()> + Send + Sync>;

/// Flattened AI-safe/zero-plaintext UI entry summary (never includes `value`, `content_b64`, or `extra`).
#[derive(Debug, Clone, Serialize)]
pub struct UiEntrySummary {
    #[serde(flatten)]
    pub summary: EntrySummary,
    pub display_type: &'static str,
}

impl From<EntrySummary> for UiEntrySummary {
    fn from(summary: EntrySummary) -> Self {
        let display_type = summary.display_type();
        Self {
            summary,
            display_type,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultFileStamp {
    file_len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

impl VaultFileStamp {
    fn read(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        #[cfg(unix)]
        let ino = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        Some(Self {
            file_len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            ino,
        })
    }
}

/// Strictly zero-plaintext summary cache keyed by vault file metadata `(len, modified, ino)`.
/// NEVER holds `VaultData`, `value`, `content_b64`, or `extra`.
/// Cleared immediately on `/lock`, `/shutdown`, and `wipe_and_shutdown`.
struct SummaryCache {
    stamp: VaultFileStamp,
    summaries: Vec<UiEntrySummary>,
}

pub struct UiSessionInner {
    pub passphrase: Option<Zeroizing<String>>,
    pub bootstrap_token: Option<Zeroizing<String>>,
    pub bootstrap_created_at: Instant,
    pub cookie_token: Zeroizing<String>,
    pub api_token: Zeroizing<String>,
    pub auth_failures: u32,
    pub auth_cooldown_until: Option<Instant>,
    pub last_activity: Instant,
}

impl UiSessionInner {
    pub fn wipe_secrets(&mut self) {
        let _ = self.passphrase.take();
        let _ = self.bootstrap_token.take();
        self.cookie_token.zeroize();
        self.api_token.zeroize();
    }
}

impl Drop for UiSessionInner {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

pub struct UiState {
    pub vault_path: PathBuf,
    pub vault_name: String,
    pub api_prefix: String,
    pub api_session_seg: String,
    pub idle_timeout_secs: u64,
    /// Global lock ordering: `vault_io_lock` -> `inner` -> `summary_cache` (never reversed).
    pub vault_io_lock: Mutex<()>,
    pub inner: Mutex<UiSessionInner>,
    summary_cache: Mutex<Option<SummaryCache>>,
    pub shutdown: Arc<AtomicBool>,
    pub clipboard: Arc<dyn ClipboardBackend + Send + Sync>,
    pub spawn_clipboard_clear: SpawnClearFn,
}

impl UiState {
    pub fn new(
        vault_path: PathBuf,
        idle_timeout_secs: u64,
        initial_passphrase: Option<Zeroizing<String>>,
        clipboard: Arc<dyn ClipboardBackend + Send + Sync>,
        spawn_clipboard_clear: SpawnClearFn,
    ) -> (Self, Zeroizing<String>) {
        let vault_name = vault_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("vault.age")
            .to_string();

        let api_prefix = generate_api_prefix();
        let api_session_seg = api_prefix
            .strip_prefix("/api/")
            .unwrap_or("s-invalid")
            .to_string();

        let bootstrap_token = generate_token_hex_64("bootstrap");
        let bootstrap_copy = Zeroizing::new((*bootstrap_token).clone());
        let cookie_token = generate_token_hex_64("cookie");
        let api_token = generate_token_hex_64("api");
        let now = Instant::now();

        let state = Self {
            vault_path,
            vault_name,
            api_prefix,
            api_session_seg,
            idle_timeout_secs,
            vault_io_lock: Mutex::new(()),
            inner: Mutex::new(UiSessionInner {
                passphrase: initial_passphrase,
                bootstrap_token: Some(bootstrap_token),
                bootstrap_created_at: now,
                cookie_token,
                api_token,
                auth_failures: 0,
                auth_cooldown_until: None,
                last_activity: now,
            }),
            summary_cache: Mutex::new(None),
            shutdown: Arc::new(AtomicBool::new(false)),
            clipboard,
            spawn_clipboard_clear,
        };
        (state, bootstrap_copy)
    }

    pub fn wipe_and_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Ok(mut inner) = self.inner.lock() {
            inner.wipe_secrets();
        }
        self.clear_summary_cache();
    }

    pub fn clear_summary_cache(&self) {
        if let Ok(mut cache) = self.summary_cache.lock() {
            *cache = None;
        }
    }

    pub fn has_summary_cache(&self) -> bool {
        self.summary_cache
            .lock()
            .map(|c| c.is_some())
            .unwrap_or(false)
    }

    fn update_summary_cache_from_vault(&self, vault: &VaultData) {
        if self.shutdown.load(Ordering::SeqCst) || self.is_locked() {
            self.clear_summary_cache();
            return;
        }
        let Some(stamp) = VaultFileStamp::read(&self.vault_path) else {
            self.clear_summary_cache();
            return;
        };
        let summaries: Vec<UiEntrySummary> = vault
            .entries
            .iter()
            .map(|(name, entry)| UiEntrySummary::from(entry.summary(name)))
            .collect();
        if let Ok(mut cache) = self.summary_cache.lock() {
            if !self.shutdown.load(Ordering::SeqCst) && !self.is_locked() {
                *cache = Some(SummaryCache { stamp, summaries });
            } else {
                *cache = None;
            }
        }
    }

    pub fn is_idle_expired(&self) -> bool {
        if let Ok(inner) = self.inner.lock() {
            inner.last_activity.elapsed() >= Duration::from_secs(self.idle_timeout_secs)
        } else {
            true
        }
    }

    pub fn is_locked(&self) -> bool {
        self.inner
            .lock()
            .map(|inner| inner.passphrase.is_none())
            .unwrap_or(true)
    }

    pub fn auth_tokens(&self) -> (Zeroizing<String>, Zeroizing<String>) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (
            Zeroizing::new((*inner.cookie_token).clone()),
            Zeroizing::new((*inner.api_token).clone()),
        )
    }

    fn touch_activity(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.last_activity = Instant::now();
        }
    }

    fn get_unlocked_passphrase(&self) -> std::result::Result<Zeroizing<String>, HttpResponse> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match inner.passphrase.as_ref() {
            Some(pw) => Ok(Zeroizing::new((**pw).clone())),
            None => Err(HttpResponse::error(
                423,
                "vault_locked",
                "Vault is locked. Unlock with your master passphrase first.",
            )),
        }
    }

    fn check_auth_cooldown(&self) -> std::result::Result<(), HttpResponse> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = inner.auth_cooldown_until {
            let now = Instant::now();
            if now < until {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return Err(HttpResponse::json(
                    429,
                    &json!({
                        "error": "rate_limited",
                        "message": format!("Too many failed passphrase attempts. Please wait {remaining}s before trying again."),
                        "retry_after_secs": remaining
                    }),
                ));
            }
            inner.auth_cooldown_until = None;
            inner.auth_failures = 0;
        }
        Ok(())
    }

    fn record_auth_failure(&self) -> HttpResponse {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.auth_failures = inner.auth_failures.saturating_add(1);
        if inner.auth_failures >= AUTH_MAX_FAILURES {
            inner.auth_cooldown_until = Some(Instant::now() + AUTH_COOLDOWN);
            let secs = AUTH_COOLDOWN.as_secs();
            HttpResponse::json(
                429,
                &json!({
                    "error": "rate_limited",
                    "message": format!("Too many failed passphrase attempts. Please wait {secs}s before trying again."),
                    "retry_after_secs": secs
                }),
            )
        } else {
            HttpResponse::error(
                401,
                "invalid_passphrase",
                "Incorrect master passphrase. Please try again.",
            )
        }
    }

    fn reset_auth_failures(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.auth_failures = 0;
            inner.auth_cooldown_until = None;
        }
    }
}

/// Dispatch a security-validated HTTP request to either the HTML shell or one of the 12
/// session-prefixed `<api_prefix>/*` endpoints.
pub fn dispatch_request(req: &HttpRequest, state: &UiState) -> HttpResponse {
    if state.shutdown.load(Ordering::SeqCst) {
        return HttpResponse::error(
            503,
            "service_unavailable",
            "Local UI session is shutting down.",
        );
    }

    if req.path == "/" {
        return match req.method.as_str() {
            "GET" => {
                let nonce = generate_csp_nonce_hex_32();
                let rendered = INDEX_HTML
                    .replace(CSP_NONCE_PLACEHOLDER, &nonce)
                    .replace(API_PREFIX_PLACEHOLDER, &state.api_prefix);
                HttpResponse::html_with_csp_nonce(rendered, &nonce)
            }
            _ => HttpResponse::error(405, "method_not_allowed", "Method not allowed."),
        };
    }

    let segs: Vec<&str> = req.path_segments.iter().map(String::as_str).collect();
    if segs.len() >= 2 && segs[0] == "api" && segs[1] == state.api_session_seg {
        return match (req.method.as_str(), &segs[2..]) {
            ("POST", ["bootstrap"]) => handle_bootstrap(req, state),
            ("GET", ["status"]) => handle_status(state),
            ("POST", ["unlock"]) => handle_unlock(req, state),
            ("POST", ["lock"]) => handle_lock(state),
            ("POST", ["heartbeat"]) => handle_heartbeat(state),
            ("POST", ["shutdown"]) => handle_shutdown(state),
            ("GET", ["entries"]) => handle_list_entries(req, state),
            ("POST", ["entries"]) => handle_create_entry(req, state),
            ("PUT", ["entries", name]) => handle_update_entry(req, state, name),
            ("DELETE", ["entries", name]) => handle_delete_entry(req, state, name),
            ("POST", ["entries", name, "copy-secret"]) => handle_copy_secret(req, state, name),
            ("POST", ["entries", name, "reveal-secret"]) => handle_reveal_secret(req, state, name),
            _ => HttpResponse::error(404, "not_found", "API endpoint not found."),
        };
    }

    HttpResponse::error(404, "not_found", "Resource not found.")
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(
    req: &HttpRequest,
) -> std::result::Result<T, HttpResponse> {
    serde_json::from_slice(&req.body).map_err(|_| {
        HttpResponse::error(400, "invalid_json", "Request body must be valid JSON.")
    })
}

fn presets_catalog_json() -> Vec<Value> {
    let mut items: Vec<Value> = PRESETS
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "category": p.category,
                "title": p.title,
                "summary": p.summary
            })
        })
        .collect();
    items.push(json!({
        "id": "custom",
        "category": "Custom",
        "title": "Custom / Other",
        "summary": "Custom credentials, accounts, and websites."
    }));
    items
}

#[derive(Deserialize)]
struct BootstrapRequest {
    #[serde(default)]
    token: String,
}

#[derive(Serialize)]
struct BootstrapResponse<'a> {
    api_token: &'a str,
    locked: bool,
    vault_name: &'a str,
    idle_timeout_secs: u64,
    version: &'static str,
    presets: Vec<Value>,
}

fn handle_bootstrap(req: &HttpRequest, state: &UiState) -> HttpResponse {
    let mut body: BootstrapRequest = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let provided = Zeroizing::new(std::mem::take(&mut body.token));

    let mut inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    if state.shutdown.load(Ordering::SeqCst) {
        return HttpResponse::error(
            503,
            "service_unavailable",
            "Local UI session is shutting down.",
        );
    }

    let set_cookie: Zeroizing<String> = if provided.is_empty() {
        // Page refresh path: verify existing HttpOnly session cookie
        let cookie_ok = !inner.cookie_token.is_empty()
            && req
                .cookie("allkey_sid")
                .as_deref()
                .map(|c| constant_time_eq(c.as_bytes(), inner.cookie_token.as_bytes()))
                .unwrap_or(false);
        if !cookie_ok {
            return HttpResponse::error(
                401,
                "unauthorized",
                "Session missing or expired. Re-open from `allkey ui`.",
            )
            .with_header("Set-Cookie", clear_session_cookie_header(&state.api_prefix));
        }
        Zeroizing::new(format!(
            "allkey_sid={}; HttpOnly; SameSite=Strict; Path={}",
            *inner.cookie_token, state.api_prefix
        ))
    } else {
        // First-time launch path: verify and consume one-time bootstrap_token within 60s
        if inner.bootstrap_created_at.elapsed() > BOOTSTRAP_TTL {
            let _ = inner.bootstrap_token.take();
            return HttpResponse::error(
                401,
                "bootstrap_expired",
                "Launch token expired (60s). Please restart `allkey ui` from your terminal.",
            );
        }
        let matches = inner
            .bootstrap_token
            .as_ref()
            .map(|expected| constant_time_eq(provided.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if !matches {
            return HttpResponse::error(
                401,
                "invalid_bootstrap_token",
                "Invalid or already used launch token.",
            );
        }
        // Consume immediately (one-time use, zeroized on drop)
        let _ = inner.bootstrap_token.take();
        Zeroizing::new(format!(
            "allkey_sid={}; HttpOnly; SameSite=Strict; Path={}",
            *inner.cookie_token, state.api_prefix
        ))
    };

    inner.last_activity = Instant::now();
    let api_token = Zeroizing::new((*inner.api_token).clone());
    let locked = inner.passphrase.is_none();
    drop(inner);

    let payload = BootstrapResponse {
        api_token: &api_token,
        locked,
        vault_name: &state.vault_name,
        idle_timeout_secs: state.idle_timeout_secs,
        version: env!("CARGO_PKG_VERSION"),
        presets: presets_catalog_json(),
    };
    HttpResponse::json_serialized(200, &payload).with_header("Set-Cookie", set_cookie.to_string())
}

fn handle_status(state: &UiState) -> HttpResponse {
    state.touch_activity();
    HttpResponse::json_ok(&json!({
        "locked": state.is_locked(),
        "vault_name": state.vault_name,
        "idle_timeout_secs": state.idle_timeout_secs,
        "version": env!("CARGO_PKG_VERSION")
    }))
}

#[derive(Deserialize)]
struct PassphraseRequest {
    passphrase: String,
}

fn handle_unlock(req: &HttpRequest, state: &UiState) -> HttpResponse {
    state.touch_activity();

    let mut body: PassphraseRequest = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let passphrase = Zeroizing::new(std::mem::take(&mut body.passphrase));
    if passphrase.is_empty() {
        return HttpResponse::error(400, "invalid_input", "Passphrase cannot be empty.");
    }

    // Serialize cooldown check + scrypt verification + failure counter update under `vault_io_lock`
    // to eliminate concurrent TOCTOU bypass of the 5-failure rate limit.
    let _io_guard = state.vault_io_lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(resp) = state.check_auth_cooldown() {
        return resp;
    }

    match load_vault(&state.vault_path, &passphrase) {
        Ok(vault) => {
            {
                let mut inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                if state.shutdown.load(Ordering::SeqCst) {
                    drop(vault);
                    drop(passphrase);
                    return HttpResponse::error(
                        503,
                        "service_unavailable",
                        "Local UI session is shutting down.",
                    );
                }
                inner.passphrase = Some(passphrase);
                inner.auth_failures = 0;
                inner.auth_cooldown_until = None;
                inner.last_activity = Instant::now();
            }
            // Warm the strictly zero-plaintext summary cache while vault is already decrypted
            state.update_summary_cache_from_vault(&vault);
            drop(vault);
            HttpResponse::json_ok(&json!({
                "locked": false,
                "vault_name": state.vault_name
            }))
        }
        Err(err) if err.code == "auth_error" => state.record_auth_failure(),
        Err(err) => map_app_error(err),
    }
}

fn handle_lock(state: &UiState) -> HttpResponse {
    {
        let mut inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let _ = inner.passphrase.take();
        inner.last_activity = Instant::now();
    }
    state.clear_summary_cache();
    HttpResponse::json_ok(&json!({
        "locked": true
    }))
}

fn handle_heartbeat(state: &UiState) -> HttpResponse {
    state.touch_activity();
    HttpResponse::json_ok(&json!({
        "ok": true,
        "locked": state.is_locked(),
        "idle_timeout_secs": state.idle_timeout_secs
    }))
}

fn handle_shutdown(state: &UiState) -> HttpResponse {
    state.wipe_and_shutdown();
    HttpResponse::json_ok(&json!({
        "status": "shutting_down"
    }))
    .with_header("Set-Cookie", clear_session_cookie_header(&state.api_prefix))
}

fn matches_summary_query(item: &UiEntrySummary, query_lower: &str) -> bool {
    let s = &item.summary;
    s.name.to_lowercase().contains(query_lower)
        || s.preset
            .as_deref()
            .map(|v| v.to_lowercase().contains(query_lower))
            .unwrap_or(false)
        || s.account
            .as_deref()
            .map(|v| v.to_lowercase().contains(query_lower))
            .unwrap_or(false)
        || s.url
            .as_deref()
            .map(|v| v.to_lowercase().contains(query_lower))
            .unwrap_or(false)
        || s.note
            .as_deref()
            .map(|v| v.to_lowercase().contains(query_lower))
            .unwrap_or(false)
}

fn handle_list_entries(req: &HttpRequest, state: &UiState) -> HttpResponse {
    state.touch_activity();
    let passphrase = match state.get_unlocked_passphrase() {
        Ok(pw) => pw,
        Err(resp) => return resp,
    };

    let preset_filter = req
        .query
        .get("preset")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let kind_filter = req
        .query
        .get("kind")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("all");
    if !matches!(kind_filter, "all" | "kv" | "info" | "file") {
        return HttpResponse::error(
            400,
            "invalid_input",
            "Invalid kind filter. Use all, kv, info, or file.",
        );
    }
    let query_lower = req
        .query
        .get("q")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    let all_summaries: Vec<UiEntrySummary> = {
        let _io_guard = state.vault_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let current_stamp = VaultFileStamp::read(&state.vault_path);

        let cached_hit = {
            let cache_guard = state.summary_cache.lock().unwrap_or_else(|e| e.into_inner());
            match (cache_guard.as_ref(), current_stamp.as_ref()) {
                (Some(cached), Some(stamp)) if &cached.stamp == stamp => {
                    Some(cached.summaries.clone())
                }
                _ => None,
            }
        };

        if let Some(hit) = cached_hit {
            hit
        } else {
            let vault = match load_vault(&state.vault_path, &passphrase) {
                Ok(v) => v,
                Err(err) => return map_app_error(err),
            };
            let built: Vec<UiEntrySummary> = vault
                .entries
                .iter()
                .map(|(name, entry)| UiEntrySummary::from(entry.summary(name)))
                .collect();
            state.update_summary_cache_from_vault(&vault);
            // Immediately drop and zeroize decrypted vault in memory
            drop(vault);
            built
        }
    };
    drop(passphrase);

    let mut count_kv: usize = 0;
    let mut count_info: usize = 0;
    let mut count_file: usize = 0;
    let mut preset_counts: BTreeMap<String, usize> = BTreeMap::new();

    for item in &all_summaries {
        match item.display_type {
            "kv" => count_kv += 1,
            "info" => count_info += 1,
            "file" => count_file += 1,
            _ => {}
        }
        if let Some(p) = item.summary.preset.as_deref() {
            *preset_counts.entry(p.to_ascii_lowercase()).or_insert(0) += 1;
        }
    }
    let total_all = all_summaries.len();

    let entries: Vec<UiEntrySummary> = all_summaries
        .into_iter()
        .filter(|item| match preset_filter {
            Some(filter) => item
                .summary
                .preset
                .as_deref()
                .map(|p| p.eq_ignore_ascii_case(filter))
                .unwrap_or(false),
            None => true,
        })
        .filter(|item| kind_filter == "all" || item.display_type == kind_filter)
        .filter(|item| match query_lower.as_deref() {
            Some(q) => matches_summary_query(item, q),
            None => true,
        })
        .collect();

    HttpResponse::json_ok(&json!({
        "zero_plaintext": true,
        "total": entries.len(),
        "counts": {
            "all": total_all,
            "kv": count_kv,
            "info": count_info,
            "file": count_file
        },
        "preset_counts": preset_counts,
        "entries": entries
    }))
}

#[derive(Deserialize)]
struct CreateEntryRequest {
    name: String,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    no_secret: bool,
    #[serde(default)]
    secret: Option<String>,
}

fn clean_optional_metadata(field: &str, raw: Option<String>, is_url: bool) -> Result<Option<String>> {
    match raw {
        None => Ok(None),
        Some(v) => {
            if v.chars().any(is_forbidden_metadata_char) {
                return Err(AppError::invalid_input(format!(
                    "Metadata field '{field}' must not contain control, escape, line-separator, or BiDi characters"
                )));
            }
            if v.trim().is_empty() {
                return Ok(None);
            }
            let cleaned = if is_url {
                validate_url_field(&v)?
            } else {
                validate_metadata_field(field, &v)?
            };
            Ok(Some(cleaned))
        }
    }
}

fn handle_create_entry(req: &HttpRequest, state: &UiState) -> HttpResponse {
    state.touch_activity();
    let passphrase = match state.get_unlocked_passphrase() {
        Ok(pw) => pw,
        Err(resp) => return resp,
    };

    let mut body: CreateEntryRequest = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let secret_opt = body.secret.take().map(Zeroizing::new);

    if let Err(err) = validate_entry_name(&body.name) {
        return map_app_error(err);
    }
    let account = match clean_optional_metadata("account", body.account, false) {
        Ok(v) => v,
        Err(err) => return map_app_error(err),
    };
    let url = match clean_optional_metadata("url", body.url, true) {
        Ok(v) => v,
        Err(err) => return map_app_error(err),
    };
    let note = match clean_optional_metadata("note", body.note, false) {
        Ok(v) => v,
        Err(err) => return map_app_error(err),
    };
    let explicit_preset = body
        .preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let preset_resolved = match resolve_preset_arg(explicit_preset, &body.name) {
        Ok(v) => v,
        Err(err) => return map_app_error(err),
    };

    let value_opt = if body.no_secret {
        if secret_opt.as_ref().is_some_and(|s| !s.is_empty()) {
            return HttpResponse::error(
                400,
                "invalid_input",
                "Cannot provide a secret value when no_secret is true.",
            );
        }
        if account.is_none() && url.is_none() && note.is_none() {
            return HttpResponse::error(
                400,
                "invalid_input",
                "Metadata-only entries require at least one of account, url, or note.",
            );
        }
        None
    } else {
        match secret_opt {
            Some(s) if !s.is_empty() => Some(s.to_string()),
            _ => {
                return HttpResponse::error(
                    400,
                    "invalid_input",
                    "Secret value cannot be empty (or enable no_secret for metadata-only entries).",
                );
            }
        }
    };

    let (summary, cloud_sync) = {
        let _io_guard = state.vault_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        state.clear_summary_cache();
        let mut vault = match load_vault(&state.vault_path, &passphrase) {
            Ok(v) => v,
            Err(err) => return map_app_error(err),
        };
        if vault.entries.contains_key(&body.name) {
            drop(vault);
            return HttpResponse::error(
                409,
                "entry_exists",
                format!("Entry '{}' already exists.", body.name),
            );
        }

        let entry =
            VaultEntry::new_kv_with_meta(value_opt, preset_resolved, account, url, note);
        let ui_summary = UiEntrySummary::from(entry.summary(&body.name));
        vault.entries.insert(body.name.clone(), entry);

        if let Err(err) = save_vault(&state.vault_path, &mut vault, &passphrase) {
            drop(vault);
            return map_app_error(err);
        }
        state.update_summary_cache_from_vault(&vault);
        drop(vault);
        let cs = maybe_auto_sync(&state.vault_path);
        (ui_summary, cs)
    };
    drop(passphrase);

    HttpResponse::json(
        201,
        &json!({
            "status": "created",
            "entry": summary,
            "cloud_sync": cloud_sync
        }),
    )
}

#[derive(Debug, Default)]
enum PatchString {
    #[default]
    Absent,
    Null,
    Value(String),
}

fn deserialize_patch_string<'de, D>(deserializer: D) -> std::result::Result<PatchString, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<String>::deserialize(deserializer)? {
        None => Ok(PatchString::Null),
        Some(v) => Ok(PatchString::Value(v)),
    }
}

#[derive(Deserialize)]
struct UpdateEntryRequest {
    #[serde(default, deserialize_with = "deserialize_patch_string")]
    preset: PatchString,
    #[serde(default, deserialize_with = "deserialize_patch_string")]
    account: PatchString,
    #[serde(default, deserialize_with = "deserialize_patch_string")]
    url: PatchString,
    #[serde(default, deserialize_with = "deserialize_patch_string")]
    note: PatchString,
    #[serde(default, deserialize_with = "deserialize_patch_string")]
    secret: PatchString,
    #[serde(default)]
    expected_updated_at: Option<String>,
}

fn handle_update_entry(req: &HttpRequest, state: &UiState, name: &str) -> HttpResponse {
    state.touch_activity();
    let passphrase = match state.get_unlocked_passphrase() {
        Ok(pw) => pw,
        Err(resp) => return resp,
    };
    if let Err(err) = validate_entry_name(name) {
        return map_app_error(err);
    }

    let mut body: UpdateEntryRequest = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let secret_patch = match std::mem::take(&mut body.secret) {
        PatchString::Absent | PatchString::Null => None,
        PatchString::Value(s) => Some(Zeroizing::new(s)),
    };
    if let Some(ref s) = secret_patch {
        if s.is_empty() {
            return HttpResponse::error(
                400,
                "invalid_input",
                "Secret value cannot be empty. Omit the secret field to keep the existing secret.",
            );
        }
    }

    let preset_patch: Option<Option<String>> = match body.preset {
        PatchString::Absent => None,
        PatchString::Null => Some(None),
        PatchString::Value(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Some(None)
            } else {
                match resolve_preset_arg(Some(trimmed), name) {
                    Ok(v) => Some(v),
                    Err(err) => return map_app_error(err),
                }
            }
        }
    };

    let account_patch: Option<Option<String>> = match body.account {
        PatchString::Absent => None,
        PatchString::Null => Some(None),
        PatchString::Value(raw) => match clean_optional_metadata("account", Some(raw), false) {
            Ok(v) => Some(v),
            Err(err) => return map_app_error(err),
        },
    };

    let url_patch: Option<Option<String>> = match body.url {
        PatchString::Absent => None,
        PatchString::Null => Some(None),
        PatchString::Value(raw) => match clean_optional_metadata("url", Some(raw), true) {
            Ok(v) => Some(v),
            Err(err) => return map_app_error(err),
        },
    };

    let note_patch: Option<Option<String>> = match body.note {
        PatchString::Absent => None,
        PatchString::Null => Some(None),
        PatchString::Value(raw) => match clean_optional_metadata("note", Some(raw), false) {
            Ok(v) => Some(v),
            Err(err) => return map_app_error(err),
        },
    };

    let (summary, cloud_sync) = {
        let _io_guard = state.vault_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        state.clear_summary_cache();
        let mut vault = match load_vault(&state.vault_path, &passphrase) {
            Ok(v) => v,
            Err(err) => return map_app_error(err),
        };

        let entry = match vault.entries.get_mut(name) {
            Some(e) => e,
            None => {
                drop(vault);
                return HttpResponse::error(
                    404,
                    "not_found",
                    format!("Entry '{name}' not found in vault."),
                );
            }
        };

        if let Some(ref expected) = body.expected_updated_at {
            if expected != &entry.updated_at {
                drop(vault);
                return HttpResponse::error(
                    409,
                    "conflict",
                    "Entry was modified elsewhere. Refresh and retry your edit.",
                );
            }
        }

        if entry.kind == EntryKind::File && secret_patch.is_some() {
            drop(vault);
            return HttpResponse::error(
                400,
                "invalid_input",
                "Cannot modify secret value of a file entry in the web UI.",
            );
        }

        let next_account = account_patch.unwrap_or_else(|| entry.account.clone());
        let next_url = url_patch.unwrap_or_else(|| entry.url.clone());
        let next_note = note_patch.unwrap_or_else(|| entry.note.clone());
        let has_next_secret = entry.value.is_some() || secret_patch.is_some();

        if entry.kind == EntryKind::Kv
            && !has_next_secret
            && next_account.is_none()
            && next_url.is_none()
            && next_note.is_none()
        {
            drop(vault);
            return HttpResponse::error(
                400,
                "invalid_input",
                "Metadata-only entry must retain at least one of account, url, or note.",
            );
        }

        // In-place update: preserves `created_at`, `extra`, `content_b64`, `filename`, `target_path`, `mode`,
        // and unmodified `value`.
        if let Some(p) = preset_patch {
            entry.preset = p;
        }
        entry.account = next_account;
        entry.url = next_url;
        entry.note = next_note;
        if let Some(new_secret) = secret_patch {
            if let Some(ref mut old) = entry.value {
                old.zeroize();
            }
            entry.value = Some(new_secret.to_string());
        }
        entry.updated_at = Utc::now().to_rfc3339();

        let ui_summary = UiEntrySummary::from(entry.summary(name));
        if let Err(err) = save_vault(&state.vault_path, &mut vault, &passphrase) {
            drop(vault);
            return map_app_error(err);
        }
        state.update_summary_cache_from_vault(&vault);
        drop(vault);
        let cs = maybe_auto_sync(&state.vault_path);
        (ui_summary, cs)
    };
    drop(passphrase);

    HttpResponse::json_ok(&json!({
        "status": "updated",
        "entry": summary,
        "cloud_sync": cloud_sync
    }))
}

#[derive(Deserialize)]
struct DeleteEntryRequest {
    confirm_name: String,
}

fn handle_delete_entry(req: &HttpRequest, state: &UiState, name: &str) -> HttpResponse {
    state.touch_activity();
    let passphrase = match state.get_unlocked_passphrase() {
        Ok(pw) => pw,
        Err(resp) => return resp,
    };
    if let Err(err) = validate_entry_name(name) {
        return map_app_error(err);
    }

    let body: DeleteEntryRequest = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if body.confirm_name != name {
        return HttpResponse::error(
            400,
            "confirm_name_mismatch",
            "Confirmation name must exactly match the entry name.",
        );
    }

    let cloud_sync = {
        let _io_guard = state.vault_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        state.clear_summary_cache();
        let mut vault = match load_vault(&state.vault_path, &passphrase) {
            Ok(v) => v,
            Err(err) => return map_app_error(err),
        };
        if vault.entries.remove(name).is_none() {
            drop(vault);
            return HttpResponse::error(
                404,
                "not_found",
                format!("Entry '{name}' not found in vault."),
            );
        }
        if let Err(err) = save_vault(&state.vault_path, &mut vault, &passphrase) {
            drop(vault);
            return map_app_error(err);
        }
        state.update_summary_cache_from_vault(&vault);
        drop(vault);
        maybe_auto_sync(&state.vault_path)
    };
    drop(passphrase);

    HttpResponse::json_ok(&json!({
        "status": "deleted",
        "name": name,
        "cloud_sync": cloud_sync
    }))
}

#[derive(Deserialize, Default)]
struct CopySecretRequest {
    #[serde(default)]
    ttl_secs: Option<u64>,
}

fn handle_copy_secret(req: &HttpRequest, state: &UiState, name: &str) -> HttpResponse {
    state.touch_activity();
    let passphrase = match state.get_unlocked_passphrase() {
        Ok(pw) => pw,
        Err(resp) => return resp,
    };
    if let Err(err) = validate_entry_name(name) {
        return map_app_error(err);
    }

    let body: CopySecretRequest = if req.body.is_empty() {
        CopySecretRequest::default()
    } else {
        match parse_json_body(req) {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    };
    let ttl_secs = body.ttl_secs.unwrap_or(DEFAULT_CLIPBOARD_TTL_SECS);
    if let Err(err) = validate_clipboard_ttl(ttl_secs) {
        return map_app_error(err);
    }

    let secret = {
        let _io_guard = state.vault_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let vault = match load_vault(&state.vault_path, &passphrase) {
            Ok(v) => v,
            Err(err) => return map_app_error(err),
        };
        let extracted = extract_kv_secret(&vault, name);
        drop(vault);
        extracted
    };
    drop(passphrase);

    let secret = match secret {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let nonce = generate_clipboard_nonce_hex();
    let digest = salted_clipboard_digest(&nonce, &secret);
    if let Err(err) = state.clipboard.write_text(&secret) {
        drop(secret);
        return HttpResponse::error(
            500,
            "clipboard_error",
            format!("Failed writing secret to local clipboard: {}", err.message),
        );
    }
    drop(secret);

    let (auto_clear_scheduled, warning) =
        match (state.spawn_clipboard_clear)(ttl_secs, &nonce, &digest) {
            Ok(()) => (true, Value::Null),
            Err(err) => (
                false,
                Value::String(format!(
                    "Failed to schedule automatic clipboard clearing: {}",
                    err.message
                )),
            ),
        };

    // Zero plaintext returned over HTTP!
    HttpResponse::json_ok(&json!({
        "copied": true,
        "name": name,
        "ttl_secs": ttl_secs,
        "auto_clear_scheduled": auto_clear_scheduled,
        "warning": warning
    }))
}

#[derive(Serialize)]
struct RevealSecretResponse<'a> {
    name: &'a str,
    secret: &'a str,
    auto_hide_secs: u64,
}

fn handle_reveal_secret(req: &HttpRequest, state: &UiState, name: &str) -> HttpResponse {
    state.touch_activity();
    // Global Fail-Closed state machine: refuse reveal while vault session is locked.
    if state.is_locked() {
        return HttpResponse::error(
            423,
            "vault_locked",
            "Vault is locked. Unlock with your master passphrase first.",
        );
    }
    if let Err(err) = validate_entry_name(name) {
        return map_app_error(err);
    }

    let mut body: PassphraseRequest = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let passphrase = Zeroizing::new(std::mem::take(&mut body.passphrase));
    if passphrase.is_empty() {
        return HttpResponse::error(400, "invalid_input", "Passphrase cannot be empty.");
    }

    // Serialize cooldown check + fresh scrypt re-verification + counter update under `vault_io_lock`
    // (strictly ignores in-memory unlocked passphrase!).
    let _io_guard = state.vault_io_lock.lock().unwrap_or_else(|e| e.into_inner());
    if state.is_locked() {
        return HttpResponse::error(
            423,
            "vault_locked",
            "Vault is locked. Unlock with your master passphrase first.",
        );
    }
    if let Err(resp) = state.check_auth_cooldown() {
        return resp;
    }

    let load_res = match load_vault(&state.vault_path, &passphrase) {
        Ok(vault) => {
            let extracted = extract_kv_secret(&vault, name);
            drop(vault);
            Ok(extracted)
        }
        Err(err) => Err(err),
    };
    drop(passphrase);

    match load_res {
        Ok(Ok(secret)) => {
            state.reset_auth_failures();
            let payload = RevealSecretResponse {
                name,
                secret: &secret,
                auto_hide_secs: REVEAL_AUTO_HIDE_SECS,
            };
            HttpResponse::json_serialized(200, &payload)
        }
        Ok(Err(resp)) => {
            state.reset_auth_failures();
            resp
        }
        Err(err) if err.code == "auth_error" => state.record_auth_failure(),
        Err(err) => map_app_error(err),
    }
}

fn extract_kv_secret(
    vault: &VaultData,
    name: &str,
) -> std::result::Result<Zeroizing<String>, HttpResponse> {
    match vault.entries.get(name) {
        None => Err(HttpResponse::error(
            404,
            "not_found",
            format!("Entry '{name}' not found in vault."),
        )),
        Some(entry) if entry.kind == EntryKind::File => Err(HttpResponse::error(
            400,
            "invalid_input",
            "Encrypted file entries cannot be copied or revealed in the web UI. Use `allkey apply` in your terminal.",
        )),
        Some(entry) => match entry.value.as_ref() {
            Some(val) => Ok(Zeroizing::new(val.clone())),
            None => Err(HttpResponse::error(
                400,
                "invalid_input",
                "This is a metadata-only entry with no secret value.",
            )),
        },
    }
}

fn map_app_error(err: AppError) -> HttpResponse {
    match err.code {
        "invalid_input" => HttpResponse::error(400, "invalid_input", err.message),
        "auth_error" => HttpResponse::error(401, "invalid_passphrase", "Authentication failed."),
        "not_found" => {
            // Never leak local filesystem paths in HTTP responses.
            if err.message.starts_with("Vault not found") {
                HttpResponse::error(404, "not_found", "Vault file not found.")
            } else {
                HttpResponse::error(404, "not_found", err.message)
            }
        }
        _ => HttpResponse::error(500, "internal_error", "Operation failed safely."),
    }
}
