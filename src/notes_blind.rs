use crate::clipboard::{ClipboardBackend, SystemClipboard};
use crate::cloud::{maybe_auto_sync, AutoSyncOutcome};
use crate::error::{AppError, Result};
use crate::notes::{read_clipboard_text_with, read_notes_from_file, read_notes_from_stdin};
use crate::paths::{atomic_write_secure, cache_dir, ensure_dir_secure, expand_tilde_path};
use crate::presets::{find_preset, infer_preset_for_key};
use crate::session::resolve_passphrase;
use crate::vault::{
    decrypt_bytes_age, encrypt_bytes_age, is_forbidden_metadata_char, load_vault, save_vault,
    validate_entry_name, EntrySummary, VaultEntry, MAX_METADATA_FIELD_CHARS,
};
use age::secrecy::ExposeSecret;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration as StdDuration, SystemTime};
use zeroize::{Zeroize, Zeroizing};

pub const MASK_SESSION_TTL_SECS: i64 = 15 * 60; // 15 minutes
const MASK_SESSION_VERSION: u32 = 1;
const MASK_FILE_PREFIX: &str = "notes-mask-";
const MASK_FILE_SUFFIX: &str = ".age";

/// Strictly zero-plaintext note metadata returned by `allkey notes list` / `allkey_notes_list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteListItem {
    pub id: String,
    pub title: String,
    pub folder: String,
    pub modified_at: String,
    pub candidate_count: usize,
}

/// Strictly zero-plaintext skeleton returned by `allkey notes mask` / `allkey_notes_mask`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteMaskReport {
    pub session_id: String,
    pub secret_count: usize,
    pub masked_text: String,
    pub source: String,
    pub expires_at: String,
    pub zero_plaintext: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// Semantic mapping item supplied by the host AI to `allkey notes commit` / `allkey_notes_commit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteCommitMapping {
    pub placeholder: String,
    pub name: String,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Strictly zero-plaintext report returned by `allkey notes commit` / `allkey_notes_commit`.
#[derive(Debug, Clone, Serialize)]
pub struct NoteCommitReport {
    pub status: String,
    pub session_id: String,
    pub imported_count: usize,
    pub skipped_count: usize,
    pub session_destroyed: bool,
    pub zero_plaintext: bool,
    pub entries: Vec<EntrySummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_sync: Option<AutoSyncOutcome>,
}

/// Source selector for `allkey notes mask`.
#[derive(Debug, Clone, Default)]
pub struct NoteMaskSource {
    pub title: Option<String>,
    pub id: Option<String>,
    pub folder: Option<String>,
    pub dir: Option<PathBuf>,
    pub file: Option<PathBuf>,
    pub clipboard: bool,
    pub stdin: bool,
}

/// In-memory output of the local Token Masker. Secret values are zeroized on drop.
#[derive(Debug, Clone)]
pub struct MaskResult {
    pub masked_text: String,
    pub secrets: BTreeMap<String, String>,
}

impl Drop for MaskResult {
    fn drop(&mut self) {
        for v in self.secrets.values_mut() {
            v.zeroize();
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct MaskSessionPayload {
    version: u32,
    session_id: String,
    created_at: String,
    expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note_title: Option<String>,
    secrets: BTreeMap<String, String>,
}

impl Drop for MaskSessionPayload {
    fn drop(&mut self) {
        for v in self.secrets.values_mut() {
            v.zeroize();
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawNoteRecord {
    id: String,
    title: String,
    #[serde(default)]
    folder: String,
    #[serde(default)]
    modified_at: String,
    #[serde(default)]
    body_html: String,
}

impl Drop for RawNoteRecord {
    fn drop(&mut self) {
        self.body_html.zeroize();
    }
}

struct LoadedNote {
    source: String,
    note_id: Option<String>,
    note_title: Option<String>,
    folder: Option<String>,
    content: Zeroizing<String>,
}

// ---------------------------------------------------------------------------
// 1. HTML-to-Plaintext Converter (Apple Notes body() -> clean UTF-8 lines)
// ---------------------------------------------------------------------------

/// Heuristic check to distinguish Apple Notes HTML bodies from plain text notes.
pub fn looks_like_html(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("<div")
        || lower.contains("</div>")
        || lower.contains("<p>")
        || lower.contains("<p ")
        || lower.contains("</p>")
        || lower.contains("<br")
        || lower.contains("<html")
        || lower.contains("<body")
        || lower.contains("<span")
        || lower.contains("<li")
        || lower.contains("<a ")
        || lower.contains("<h1")
        || lower.contains("<h2")
        || lower.contains("<h3")
        || lower.contains("<b")
        || lower.contains("&nbsp;")
}

/// Normalize either HTML (from Apple Notes or exported `.html`) or plain text into clean lines.
pub fn normalize_note_content(raw: &str) -> String {
    if looks_like_html(raw) {
        html_to_plaintext(raw)
    } else {
        raw.replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\u{00A0}', " ")
    }
}

/// Convert Apple Notes HTML (`<div>`, `<p>`, `<br>`, entities) into clean plain text in memory.
pub fn html_to_plaintext(html: &str) -> String {
    let normalized = html.replace("\r\n", "\n").replace('\r', "\n");
    let bytes = normalized.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut skip_until_tag: Option<&'static str> = None;

    while i < len {
        if let Some(close_tag) = skip_until_tag {
            if bytes[i] == b'<' {
                if let Some(end_rel) = normalized[i..].find('>') {
                    let tag_inner = normalized[i + 1..i + end_rel].trim().to_ascii_lowercase();
                    if tag_inner.starts_with(close_tag) {
                        skip_until_tag = None;
                    }
                    i += end_rel + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'<' {
            if let Some(end_rel) = normalized[i..].find('>') {
                let raw_tag = normalized[i + 1..i + end_rel].trim();
                let lower_tag = raw_tag.to_ascii_lowercase();
                let is_closing = lower_tag.starts_with('/');
                let name = lower_tag
                    .trim_start_matches('/')
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");

                match name {
                    "script" if !is_closing => {
                        skip_until_tag = Some("/script");
                    }
                    "style" if !is_closing => {
                        skip_until_tag = Some("/style");
                    }
                    "br" => {
                        out.push('\n');
                    }
                    "div" | "p" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                    | "blockquote" | "pre" | "hr"
                        if !out.is_empty() && !out.ends_with('\n') =>
                    {
                        out.push('\n');
                    }
                    _ => {}
                }

                i += end_rel + 1;
                continue;
            }
        }

        if bytes[i] == b'&' {
            if let Some((decoded, consumed)) = decode_html_entity(&normalized[i..]) {
                if decoded == '\u{00A0}' {
                    out.push(' ');
                } else {
                    out.push(decoded);
                }
                i += consumed;
                continue;
            }
        }

        let ch = normalized[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if ch == '\n' {
            // Ignore raw HTML source newlines right after a block break so `</div>\n<div>`
            // does not inject artificial blank lines.
            if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                out.push(' ');
            }
        } else if ch == '\u{00A0}' {
            out.push(' ');
        } else {
            out.push(ch);
        }
        i += ch_len;
    }

    // Trim trailing spaces per line while preserving blank lines and indentation context.
    let lines: Vec<&str> = out.split('\n').map(|l| l.trim_end()).collect();
    lines.join("\n").trim().to_string()
}

fn decode_html_entity(slice: &str) -> Option<(char, usize)> {
    let semi = slice.find(';')?;
    if semi == 0 || semi > 12 {
        return None;
    }
    let body = &slice[1..semi];
    let ch = match body {
        "nbsp" => ' ',
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ if body.starts_with("#x") || body.starts_with("#X") => {
            let code = u32::from_str_radix(&body[2..], 16).ok()?;
            char::from_u32(code)?
        }
        _ if body.starts_with('#') => {
            let code = body[1..].parse::<u32>().ok()?;
            char::from_u32(code)?
        }
        _ => return None,
    };
    Some((ch, semi + 1))
}

// ---------------------------------------------------------------------------
// 2. High-Recall Local Token Masker (Zero Plaintext -> __SECRET_N__ Skeleton)
// ---------------------------------------------------------------------------

/// Compute Shannon entropy (bits per character) of an ASCII token string.
pub fn shannon_entropy(s: &str) -> f64 {
    let len = s.chars().count();
    if len == 0 {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    let total = len as f64;
    let mut entropy = 0.0;
    for count in counts.values() {
        let p = (*count as f64) / total;
        entropy -= p * p.log2();
    }
    entropy
}

struct MaskState {
    next_index: usize,
    value_to_placeholder: HashMap<String, String>,
    secrets: BTreeMap<String, String>,
}

impl MaskState {
    fn new() -> Self {
        Self {
            next_index: 1,
            value_to_placeholder: HashMap::new(),
            secrets: BTreeMap::new(),
        }
    }

    fn register(&mut self, secret: &str) -> String {
        if let Some(existing) = self.value_to_placeholder.get(secret) {
            return existing.clone();
        }
        let placeholder = format!("__SECRET_{}__", self.next_index);
        self.next_index += 1;
        self.value_to_placeholder
            .insert(secret.to_string(), placeholder.clone());
        self.secrets.insert(placeholder.clone(), secret.to_string());
        placeholder
    }
}

/// Mask suspected secrets locally in memory while preserving ordinary URLs,
/// file paths, Chinese descriptions, and document layout 100% intact.
pub fn mask_note_text(text: &str) -> MaskResult {
    let mut state = MaskState::new();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let len = text.len();

    while i < len {
        let rest = &text[i..];

        // 1. Preserve URLs (`http://` / `https://`) while masking ONLY high-entropy query param values.
        if rest.starts_with("https://") || rest.starts_with("http://") {
            let url_len = scan_url_len(rest);
            let url_slice = &rest[..url_len];
            let masked_url = mask_url_query_secrets(url_slice, &mut state);
            out.push_str(&masked_url);
            i += url_len;
            continue;
        }

        let ch = rest.chars().next().unwrap();
        if is_ascii_run_char(ch) {
            let run_len = scan_ascii_run_len(rest);
            let run = &rest[..run_len];
            process_ascii_run(run, &mut out, &mut state);
            i += run_len;
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    MaskResult {
        masked_text: out,
        secrets: state.secrets,
    }
}

/// Count how many distinct secret candidates exist in plain text.
pub fn count_secret_candidates(text: &str) -> usize {
    let res = mask_note_text(text);
    res.secrets.len()
}

fn is_ascii_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '_' | '-' | '.' | '+' | '/' | '=' | ':' | '~' | '@' | '\\'
        )
}

fn scan_ascii_run_len(s: &str) -> usize {
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        if is_ascii_run_char(ch) {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    end
}

fn scan_url_len(s: &str) -> usize {
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch.is_ascii_graphic()
            && !matches!(
                ch,
                '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
            )
        {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    // Trim trailing sentence dot if present (`https://example.com/.` -> keep `.` outside)
    while end > 0 {
        let last = s.as_bytes()[end - 1];
        if matches!(last, b'.' | b'!' | b':') {
            end -= 1;
        } else {
            break;
        }
    }
    end
}

/// Keep ordinary URLs completely untouched; ONLY mask query parameter values
/// that match our secret rules (e.g. `?token=<high-entropy-secret>`).
fn mask_url_query_secrets(url: &str, state: &mut MaskState) -> String {
    let Some(q_idx) = url.find('?') else {
        return url.to_string();
    };
    let prefix = &url[..=q_idx]; // includes '?'
    let after_q = &url[q_idx + 1..];
    let (query_part, fragment_part) = match after_q.find('#') {
        Some(h) => (&after_q[..h], &after_q[h..]),
        None => (after_q, ""),
    };

    let mut rebuilt = String::with_capacity(url.len());
    rebuilt.push_str(prefix);

    for (idx, pair) in query_part.split('&').enumerate() {
        if idx > 0 {
            rebuilt.push('&');
        }
        if let Some((k, v)) = pair.split_once('=') {
            rebuilt.push_str(k);
            rebuilt.push('=');
            if is_url_query_secret_value(v) {
                let placeholder = state.register(v);
                rebuilt.push_str(&placeholder);
            } else {
                rebuilt.push_str(v);
            }
        } else {
            rebuilt.push_str(pair);
        }
    }

    rebuilt.push_str(fragment_part);
    rebuilt
}

fn is_url_query_secret_value(val: &str) -> bool {
    if val.len() < 16 || is_placeholder_token(val) {
        return false;
    }
    is_known_prefix_secret(val)
        || is_dot_compound_or_jwt(val)
        || is_generic_high_entropy_secret(val)
}

fn process_ascii_run(run: &str, out: &mut String, state: &mut MaskState) {
    if run.is_empty() {
        return;
    }

    // Preserve Windows/Unix file paths verbatim.
    if looks_like_file_path(run) {
        out.push_str(run);
        return;
    }

    // Preserve Telegram bot tokens (`<7..12 digits>:<25+ token chars>`) as a single secret.
    let (lead, core, trail) = split_edge_punct(run);
    if is_telegram_bot_token(core) {
        out.push_str(lead);
        let ph = state.register(core);
        out.push_str(&ph);
        out.push_str(trail);
        return;
    }

    // Handle `KEY=VALUE` assignment (ignoring trailing Base64 padding `=` or `==`).
    if let Some(eq_idx) = find_assignment_equals(run) {
        let lhs = &run[..=eq_idx];
        let rhs = &run[eq_idx + 1..];
        out.push_str(lhs);
        process_ascii_run(rhs, out, state);
        return;
    }

    // Handle `label:VALUE` (e.g. `key:sk-...`, `token:cfut_...`).
    if let Some(colon_idx) = run.find(':') {
        let lhs = &run[..=colon_idx];
        let rhs = &run[colon_idx + 1..];
        out.push_str(lhs);
        process_ascii_run(rhs, out, state);
        return;
    }

    // Evaluate the trimmed core token.
    out.push_str(lead);
    if is_secret_token(core) {
        let ph = state.register(core);
        out.push_str(&ph);
    } else {
        out.push_str(core);
    }
    out.push_str(trail);
}

fn split_edge_punct(s: &str) -> (&str, &str, &str) {
    let mut start = 0usize;
    let mut end = s.len();
    let bytes = s.as_bytes();
    while start < end && matches!(bytes[start], b'.' | b':' | b'=') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b'.' | b':') {
        end -= 1;
    }
    (&s[..start], &s[start..end], &s[end..])
}

/// Find an assignment `=` inside `run` (NOT trailing Base64 padding `=` / `==`).
fn find_assignment_equals(run: &str) -> Option<usize> {
    let idx = run.find('=')?;
    // If `=` is only trailing padding (1-2 '=' at the very end of the token), do not split.
    let rest = &run[idx..];
    if (rest == "=" || rest == "==") && idx >= 12 {
        return None;
    }
    if idx == 0 {
        return None;
    }
    Some(idx)
}

/// Master predicate combining Rules (a), (b), and (c).
pub fn is_secret_token(tok: &str) -> bool {
    if tok.len() < 12 || !tok.is_ascii() || is_placeholder_token(tok) {
        return false;
    }
    if looks_like_file_path(tok) || looks_like_email(tok) || looks_like_domain(tok) {
        return false;
    }
    if is_known_prefix_secret(tok) {
        return true;
    }
    if is_dot_compound_or_jwt(tok) {
        return true;
    }
    is_generic_high_entropy_secret(tok)
}

fn is_placeholder_token(tok: &str) -> bool {
    tok.starts_with("__SECRET_") && tok.ends_with("__")
}

/// Rule (a): Mainstream prefixed keys & tokens.
pub fn is_known_prefix_secret(tok: &str) -> bool {
    let is_token_body = |s: &str, min_len: usize| -> bool {
        s.len() >= min_len
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };

    if let Some(rest) = tok.strip_prefix("sk-") {
        return is_token_body(rest, 16);
    }
    if let Some(rest) = tok
        .strip_prefix("sk_live_")
        .or_else(|| tok.strip_prefix("sk_test_"))
        .or_else(|| tok.strip_prefix("rk_live_"))
    {
        return is_token_body(rest, 16);
    }
    if let Some(rest) = tok
        .strip_prefix("cfut_")
        .or_else(|| tok.strip_prefix("cfat_"))
    {
        return is_token_body(rest, 16);
    }
    if let Some(rest) = tok.strip_prefix("re_") {
        return is_token_body(rest, 16);
    }
    if let Some(rest) = tok.strip_prefix("tskey-") {
        return is_token_body(rest, 16);
    }
    if let Some(rest) = tok
        .strip_prefix("ghp_")
        .or_else(|| tok.strip_prefix("gho_"))
        .or_else(|| tok.strip_prefix("ghu_"))
        .or_else(|| tok.strip_prefix("ghs_"))
        .or_else(|| tok.strip_prefix("ghr_"))
        .or_else(|| tok.strip_prefix("github_pat_"))
    {
        return is_token_body(rest, 16);
    }
    if let Some(rest) = tok.strip_prefix("AIza") {
        return is_token_body(rest, 20);
    }
    if let Some(rest) = tok
        .strip_prefix("AKIA")
        .or_else(|| tok.strip_prefix("ASIA"))
    {
        return rest.len() == 16
            && rest
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    }
    if let Some(rest) = tok
        .strip_prefix("hf_")
        .or_else(|| tok.strip_prefix("npm_"))
        .or_else(|| tok.strip_prefix("pypi-"))
        .or_else(|| tok.strip_prefix("gsk_"))
        .or_else(|| tok.strip_prefix("xai-"))
        .or_else(|| tok.strip_prefix("sbp_"))
        .or_else(|| tok.strip_prefix("whsec_"))
    {
        return is_token_body(rest, 16);
    }
    if tok.len() >= 15 && tok.starts_with("xox") {
        let b = tok.as_bytes();
        if matches!(b[3], b'b' | b'a' | b'p' | b'r' | b's') && b[4] == b'-' {
            return is_token_body(&tok[5..], 10);
        }
    }
    is_telegram_bot_token(tok)
}

fn is_telegram_bot_token(tok: &str) -> bool {
    let Some((id, secret)) = tok.split_once(':') else {
        return false;
    };
    (7..=12).contains(&id.len())
        && id.chars().all(|c| c.is_ascii_digit())
        && secret.len() >= 25
        && secret
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Rule (b): Zhipu GLM `<24+ hex>.<10+ alnum>` dot-compound keys and JWTs `eyJ...`.
pub fn is_dot_compound_or_jwt(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() == 2 {
        let (left, right) = (parts[0], parts[1]);
        if left.len() >= 24
            && left.chars().all(|c| c.is_ascii_hexdigit())
            && right.len() >= 10
            && right.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return true;
        }
    } else if parts.len() == 3 && parts[0].starts_with("eyJ") && parts[0].len() >= 4 {
        let valid_b64url = |p: &str| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        };
        if valid_b64url(parts[0]) && valid_b64url(parts[1]) && valid_b64url(parts[2]) {
            return true;
        }
    }
    false
}

/// Rule (c): Generic high-entropy secret string (non-URL, non-path, len >= 16,
/// letters + digits (or mixed-case + symbols), Shannon entropy >= 3.25).
pub fn is_generic_high_entropy_secret(tok: &str) -> bool {
    if tok.len() < 16 || !tok.is_ascii() {
        return false;
    }
    if tok.starts_with("http://") || tok.starts_with("https://") {
        return false;
    }
    if looks_like_file_path(tok)
        || looks_like_email(tok)
        || looks_like_domain(tok)
        || looks_like_iso_date_or_version(tok)
    {
        return false;
    }

    let has_upper = tok.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = tok.chars().any(|c| c.is_ascii_lowercase());
    let has_alpha = has_upper || has_lower;
    let has_digit = tok.chars().any(|c| c.is_ascii_digit());
    let has_symbol = tok
        .chars()
        .any(|c| matches!(c, '_' | '-' | '+' | '/' | '=' | '.'));

    if !has_alpha {
        return false;
    }

    // Avoid false positives on ALL_CAPS_ENV_VAR or plain-lowercase-slug-names without digits.
    let qualifies_charset =
        (has_alpha && has_digit) || (has_upper && has_lower && has_symbol);
    if !qualifies_charset {
        return false;
    }

    // Avoid false positives on env var names like `OPENAI_API_KEY_V2` (all uppercase + `_` + short digit).
    if has_upper && !has_lower && tok.contains('_') {
        let digit_count = tok.chars().filter(|c| c.is_ascii_digit()).count();
        if digit_count <= 2 {
            return false;
        }
    }

    shannon_entropy(tok) >= 3.25
}

fn looks_like_file_path(tok: &str) -> bool {
    if tok.starts_with('/')
        || tok.starts_with("~/")
        || tok.starts_with("./")
        || tok.starts_with("../")
        || tok.starts_with("~\\")
    {
        return true;
    }
    // Windows drive path e.g. `C:\Users\...`
    let bytes = tok.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return true;
    }
    if tok.contains('\\') {
        return true;
    }
    if tok.contains('/') {
        let lower = tok.to_ascii_lowercase();
        const EXTENSIONS: &[&str] = &[
            ".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".rs", ".py", ".js", ".ts", ".go",
            ".sh", ".conf", ".cfg", ".env", ".html", ".htm", ".css", ".xml", ".csv", ".log",
            ".age", ".p8", ".pem", ".pub", ".key", ".png", ".jpg", ".jpeg", ".pdf", ".zip",
            ".tar", ".gz",
        ];
        if EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
            return true;
        }
        // Multi-segment lowercase path like `admin/settings/keys`
        let segs: Vec<&str> = tok.split('/').collect();
        if segs.len() >= 2
            && segs.iter().all(|s| {
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
            })
        {
            return true;
        }
    }
    false
}

fn looks_like_email(tok: &str) -> bool {
    if let Some((local, domain)) = tok.split_once('@') {
        return !local.is_empty() && domain.contains('.') && !domain.contains('@');
    }
    false
}

fn looks_like_domain(tok: &str) -> bool {
    if !tok.contains('.') || tok.contains('/') || tok.contains('_') {
        return false;
    }
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let tld = parts.last().unwrap().to_ascii_lowercase();
    const TLDS: &[&str] = &[
        "com", "org", "net", "io", "dev", "ai", "app", "cn", "co", "gov", "edu", "me", "xyz",
        "cloud", "gg", "sh", "so", "to", "uk", "jp", "de", "fr", "info", "biz", "tv", "cc",
    ];
    if !TLDS.contains(&tld.as_str()) {
        return false;
    }
    // All labels must look like hostname labels (no mixed-case random blobs)
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 24
            && p.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

fn looks_like_iso_date_or_version(tok: &str) -> bool {
    let b = tok.as_bytes();
    // YYYY-MM-DD...
    if b.len() >= 10
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[4] == b'-'
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[7] == b'-'
        && b[8..10].iter().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    // Semver-like `v1.2.3-beta.1`
    if (tok.starts_with('v') || tok.starts_with('V'))
        && tok[1..]
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c.is_ascii_lowercase())
        && tok.contains('.')
    {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// 3. Notes Discovery (macOS Apple Notes via JXA, or cross-platform --dir)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
const JXA_LIST_NOTES_SCRIPT: &str = r#"
ObjC.import('Foundation');
function envVar(k) {
  try {
    var v = $.NSProcessInfo.processInfo.environment.objectForKey(k);
    var s = v ? ObjC.unwrap(v) : "";
    return typeof s === "string" ? s : "";
  } catch (e) { return ""; }
}
var folderFilter = envVar("ALLKEY_NOTES_FOLDER");
var idFilter = envVar("ALLKEY_NOTES_ID");
var titleFilter = envVar("ALLKEY_NOTES_TITLE").trim().toLowerCase();
var app = Application("Notes");
var accounts = app.accounts();
var out = [];
var seen = {};
for (var a = 0; a < accounts.length; a++) {
  var folders = [];
  try { folders = accounts[a].folders(); } catch (e) { continue; }
  for (var f = 0; f < folders.length; f++) {
    var folder = folders[f];
    var fname = "";
    try { fname = String(folder.name() || ""); } catch (e) { continue; }
    if (!folderFilter && (fname === "Recently Deleted" || fname === "最近删除")) {
      continue;
    }
    if (folderFilter && fname.toLowerCase() !== folderFilter.toLowerCase()) {
      continue;
    }
    var ids = [], names = [], mods = [], locked = [];
    try {
      ids = folder.notes.id();
      names = folder.notes.name();
      mods = folder.notes.modificationDate();
      locked = folder.notes.passwordProtected();
    } catch (e) { continue; }
    var bodies = null;
    if (!idFilter && !titleFilter) {
      try { bodies = folder.notes.body(); } catch (e) { bodies = null; }
    }
    var noteRefs = null;
    for (var i = 0; i < ids.length; i++) {
      if (locked[i]) continue;
      var nid = String(ids[i] || "");
      if (!nid || seen[nid]) continue;
      var ntitle = String(names[i] || "");
      if (idFilter && nid !== idFilter) continue;
      if (titleFilter && ntitle.trim().toLowerCase().indexOf(titleFilter) === -1) continue;
      seen[nid] = true;
      var bodyHtml = "";
      if (bodies) {
        bodyHtml = String(bodies[i] || "");
      } else {
        if (noteRefs === null) {
          try { noteRefs = folder.notes(); } catch (e) { noteRefs = []; }
        }
        if (noteRefs[i]) {
          try { bodyHtml = String(noteRefs[i].body() || ""); } catch (e) { bodyHtml = ""; }
        }
      }
      var modStr = "";
      try { modStr = mods[i] ? new Date(mods[i]).toISOString() : ""; } catch (e) {}
      out.push({
        id: nid,
        title: ntitle,
        folder: fname,
        modified_at: modStr,
        body_html: bodyHtml
      });
    }
  }
}
JSON.stringify(out);
"#;

#[cfg(target_os = "macos")]
fn fetch_macos_notes(
    folder: Option<&str>,
    id_filter: Option<&str>,
    title_filter: Option<&str>,
) -> Result<Vec<RawNoteRecord>> {
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("/usr/bin/osascript");
    cmd.args(["-l", "JavaScript"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(f) = folder {
        cmd.env("ALLKEY_NOTES_FOLDER", f);
    } else {
        cmd.env_remove("ALLKEY_NOTES_FOLDER");
    }
    if let Some(id) = id_filter {
        cmd.env("ALLKEY_NOTES_ID", id);
    } else {
        cmd.env_remove("ALLKEY_NOTES_ID");
    }
    if let Some(t) = title_filter {
        cmd.env("ALLKEY_NOTES_TITLE", t);
    } else {
        cmd.env_remove("ALLKEY_NOTES_TITLE");
    }

    let mut child = cmd.spawn().map_err(|e| {
        AppError::command(format!(
            "Failed invoking /usr/bin/osascript to access Apple Notes: {e}"
        ))
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(JXA_LIST_NOTES_SCRIPT.as_bytes())
            .map_err(|e| AppError::io("Failed sending JXA script to osascript", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::command(format!("Failed waiting for osascript: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::command(format!(
            "Apple Notes JXA access failed (grant Terminal Automation permission for Notes in System Settings -> Privacy & Security -> Automation): {}",
            stderr.trim()
        )));
    }
    let stdout = Zeroizing::new(
        String::from_utf8(out.stdout)
            .map_err(|_| AppError::command("osascript returned non-UTF-8 output"))?,
    );
    let records: Vec<RawNoteRecord> = serde_json::from_str(stdout.trim()).map_err(|e| {
        AppError::command(format!("Failed parsing Apple Notes JSON from osascript: {e}"))
    })?;
    Ok(records)
}

fn fetch_notes_from_dir(root: &Path, folder_filter: Option<&str>) -> Result<Vec<RawNoteRecord>> {
    let expanded = expand_tilde_path(root)?;
    if !expanded.is_dir() {
        return Err(AppError::not_found(format!(
            "Notes directory not found: {}",
            expanded.display()
        )));
    }
    let mut records = Vec::new();
    collect_dir_notes(&expanded, &expanded, 0, folder_filter, &mut records)?;
    Ok(records)
}

fn collect_dir_notes(
    root: &Path,
    current: &Path,
    depth: usize,
    folder_filter: Option<&str>,
    out: &mut Vec<RawNoteRecord>,
) -> Result<()> {
    if depth > 4 {
        return Ok(());
    }
    let entries = fs::read_dir(current)
        .map_err(|e| AppError::io(&format!("Failed reading directory {}", current.display()), e))?;

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_dir_notes(root, &path, depth + 1, folder_filter, out)?;
        } else if path.is_file() {
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(ext.as_str(), "txt" | "md" | "html" | "htm" | "note") {
                continue;
            }
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let id = rel.to_string_lossy().replace('\\', "/");
            let folder = rel
                .parent()
                .and_then(|p| {
                    let s = p.to_string_lossy().replace('\\', "/");
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                })
                .unwrap_or_else(|| {
                    root.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "Notes".to_string())
                });
            if let Some(ff) = folder_filter {
                if !folder.eq_ignore_ascii_case(ff) {
                    continue;
                }
            }
            let title = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| fname.clone());
            let modified_at = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
                .unwrap_or_default();
            let body = fs::read_to_string(&path).unwrap_or_default();
            out.push(RawNoteRecord {
                id,
                title,
                folder,
                modified_at,
                body_html: body,
            });
        }
    }
    Ok(())
}

fn fetch_all_notes(
    folder: Option<&str>,
    dir: Option<&Path>,
    id_filter: Option<&str>,
    title_filter: Option<&str>,
) -> Result<Vec<RawNoteRecord>> {
    if let Some(d) = dir {
        return fetch_notes_from_dir(d, folder);
    }

    if let Ok(test_json_path) = std::env::var("ALLKEY_TEST_NOTES_JSON") {
        if !test_json_path.trim().is_empty() {
            let raw = Zeroizing::new(fs::read_to_string(&test_json_path).map_err(|e| {
                AppError::io(
                    &format!("Failed reading ALLKEY_TEST_NOTES_JSON {test_json_path}"),
                    e,
                )
            })?);
            let mut records: Vec<RawNoteRecord> = serde_json::from_str(&raw)
                .map_err(|e| AppError::invalid_input(format!("Invalid test notes JSON: {e}")))?;
            if let Some(ff) = folder {
                records.retain(|r| r.folder.eq_ignore_ascii_case(ff));
            }
            return Ok(records);
        }
    }

    #[cfg(target_os = "macos")]
    {
        fetch_macos_notes(folder, id_filter, title_filter)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (folder, id_filter, title_filter);
        Err(AppError::new(
            "unsupported_os",
            "Native Apple Notes listing via `osascript` is only available on macOS. \
             On Linux/Windows, pass `--dir <notes_folder>` to list local note files, \
             or run `allkey notes mask --file <path>` / `--clipboard` / `--stdin` directly.",
        ))
    }
}

/// List unlocked notes metadata + suspected secret candidate counts. Strictly ZERO plaintext body!
pub fn list_notes(folder: Option<&str>, dir: Option<&Path>) -> Result<Vec<NoteListItem>> {
    let records = fetch_all_notes(folder, dir, None, None)?;
    let mut items = Vec::with_capacity(records.len());
    for rec in &records {
        let plain = Zeroizing::new(normalize_note_content(&rec.body_html));
        let candidate_count = count_secret_candidates(&plain);
        items.push(NoteListItem {
            id: rec.id.clone(),
            title: rec.title.clone(),
            folder: rec.folder.clone(),
            modified_at: rec.modified_at.clone(),
            candidate_count,
        });
    }
    // Most recently modified first, deterministic tie-break on title/id
    items.sort_by(|a, b| {
        b.modified_at
            .cmp(&a.modified_at)
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(items)
}

fn load_note_for_mask(
    source: &NoteMaskSource,
    clipboard: &dyn ClipboardBackend,
) -> Result<LoadedNote> {
    if let Some(file_path) = source.file.as_deref() {
        let expanded = expand_tilde_path(file_path)?;
        if !expanded.is_file() {
            return Err(AppError::not_found(format!(
                "Notes file not found: {}",
                expanded.display()
            )));
        }
        let raw = read_notes_from_file(&expanded)?;
        let title = expanded
            .file_stem()
            .map(|s| s.to_string_lossy().to_string());
        return Ok(LoadedNote {
            source: format!("file:{}", expanded.display()),
            note_id: None,
            note_title: title,
            folder: None,
            content: raw,
        });
    }

    if source.clipboard {
        let raw = read_clipboard_text_with(clipboard)?;
        return Ok(LoadedNote {
            source: "clipboard".to_string(),
            note_id: None,
            note_title: None,
            folder: None,
            content: raw,
        });
    }

    if source.stdin {
        let raw = read_notes_from_stdin()?;
        return Ok(LoadedNote {
            source: "stdin".to_string(),
            note_id: None,
            note_title: None,
            folder: None,
            content: raw,
        });
    }

    if source.id.is_none() && source.title.is_none() {
        return Err(AppError::invalid_input(
            "Specify one input source: --title <TITLE>, --id <NOTE_ID>, --file <PATH>, --clipboard, or --stdin",
        ));
    }

    let records = fetch_all_notes(
        source.folder.as_deref(),
        source.dir.as_deref(),
        source.id.as_deref(),
        source.title.as_deref(),
    )?;
    let selected = if let Some(target_id) = source.id.as_deref() {
        records
            .into_iter()
            .find(|r| r.id == target_id)
            .ok_or_else(|| AppError::not_found(format!("Note with id '{target_id}' not found")))?
    } else if let Some(target_title) = source.title.as_deref() {
        let target_lower = target_title.trim().to_ascii_lowercase();
        let mut exact: Vec<RawNoteRecord> = Vec::new();
        let mut partial: Vec<RawNoteRecord> = Vec::new();
        for rec in records {
            let t_lower = rec.title.trim().to_ascii_lowercase();
            if t_lower == target_lower {
                exact.push(rec);
            } else if t_lower.contains(&target_lower) {
                partial.push(rec);
            }
        }
        let mut candidates = if !exact.is_empty() { exact } else { partial };
        if candidates.is_empty() {
            return Err(AppError::not_found(format!(
                "No unlocked note matching title '{target_title}' was found"
            )));
        }
        // Pick the most recently modified matching note
        candidates.sort_by(|a, b| b.modified_at.cmp(&a.modified_at));
        candidates.into_iter().next().unwrap()
    } else {
        unreachable!()
    };

    let src_label = if source.dir.is_some() {
        format!("dir:{}", selected.id)
    } else {
        "apple-notes".to_string()
    };
    let body = Zeroizing::new(selected.body_html.clone());
    Ok(LoadedNote {
        source: src_label,
        note_id: Some(selected.id.clone()),
        note_title: Some(selected.title.clone()),
        folder: if selected.folder.is_empty() {
            None
        } else {
            Some(selected.folder.clone())
        },
        content: body,
    })
}

// ---------------------------------------------------------------------------
// 4. Encrypted Local Mask Session Storage (~/.cache/allkey/notes-mask-<id>.age)
// ---------------------------------------------------------------------------

fn generate_session_id() -> String {
    let identity = age::x25519::Identity::generate();
    let raw_secret = identity.to_string();
    let mut hasher = Sha256::new();
    hasher.update(b"allkey-notes-mask-session-v1:");
    hasher.update(raw_secret.expose_secret().as_bytes());
    let now_nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0).to_le_bytes();
    hasher.update(now_nanos);
    let digest = hasher.finalize();
    hex::encode(&digest[..12])
}

pub fn validate_session_id(session_id: &str) -> Result<()> {
    if session_id.len() < 8
        || session_id.len() > 64
        || !session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::invalid_input(
            "Invalid session_id format (expected 8-64 ASCII alphanumeric/'-'/'_' chars)",
        ));
    }
    Ok(())
}

pub fn mask_session_file_path(session_id: &str) -> Result<PathBuf> {
    validate_session_id(session_id)?;
    Ok(cache_dir()?.join(format!("{MASK_FILE_PREFIX}{session_id}{MASK_FILE_SUFFIX}")))
}

/// Securely overwrite file bytes with zeroes and remove it from disk.
pub fn secure_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if let Ok(meta) = fs::metadata(path) {
        let size = meta.len() as usize;
        if size > 0 {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; size.min(1024 * 1024)];
                let mut remaining = size;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if f.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = f.sync_all();
            }
        }
    }
    fs::remove_file(path)
        .map_err(|e| AppError::io(&format!("Failed deleting {}", path.display()), e))
}

/// Opportunistically purge expired `notes-mask-*.age` files older than 15 minutes.
pub fn cleanup_expired_mask_sessions() {
    let Ok(dir) = cache_dir() else {
        return;
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let ttl = StdDuration::from_secs(MASK_SESSION_TTL_SECS as u64);
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(MASK_FILE_PREFIX) || !name.ends_with(MASK_FILE_SUFFIX) {
            continue;
        }
        if let Ok(meta) = fs::metadata(&path) {
            if let Ok(modified) = meta.modified() {
                if let Ok(elapsed) = now.duration_since(modified) {
                    if elapsed > ttl {
                        let _ = secure_delete_file(&path);
                    }
                }
            }
        }
    }
}

/// Step 2 of the blind migration protocol:
/// Read note locally -> extract & mask secrets -> encrypt mapping with unlocked master passphrase
/// into `~/.cache/allkey/notes-mask-<session_id>.age` (0600, 15m TTL) -> return zero-plaintext skeleton.
pub fn mask_note_and_create_session(
    vault_path: &Path,
    source: &NoteMaskSource,
    allow_prompt: bool,
) -> Result<NoteMaskReport> {
    mask_note_and_create_session_with(vault_path, source, allow_prompt, &SystemClipboard)
}

pub fn mask_note_and_create_session_with(
    vault_path: &Path,
    source: &NoteMaskSource,
    allow_prompt: bool,
    clipboard: &dyn ClipboardBackend,
) -> Result<NoteMaskReport> {
    cleanup_expired_mask_sessions();

    // Ensure we have the unlocked passphrase before touching disk.
    let passphrase = if allow_prompt {
        crate::prompt::resolve_interactive_passphrase(vault_path, "notes mask", source.stdin)?
    } else {
        resolve_passphrase(vault_path, false)?
    };
    let loaded = load_note_for_mask(source, clipboard)?;
    let plain = Zeroizing::new(normalize_note_content(&loaded.content));
    let masked = mask_note_text(&plain);

    let session_id = generate_session_id();
    let now = Utc::now();
    let expires = now + Duration::seconds(MASK_SESSION_TTL_SECS);

    let payload = MaskSessionPayload {
        version: MASK_SESSION_VERSION,
        session_id: session_id.clone(),
        created_at: now.to_rfc3339(),
        expires_at: expires.to_rfc3339(),
        source: Some(loaded.source.clone()),
        note_id: loaded.note_id.clone(),
        note_title: loaded.note_title.clone(),
        secrets: masked.secrets.clone(),
    };

    let plaintext_json = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|e| AppError::crypto(format!("Failed serializing mask session: {e}")))?,
    );
    let ciphertext = encrypt_bytes_age(&plaintext_json, &passphrase)?;

    let dir = cache_dir()?;
    ensure_dir_secure(&dir)?;
    let session_path = mask_session_file_path(&session_id)?;
    atomic_write_secure(&session_path, &ciphertext, 0o600)?;

    Ok(NoteMaskReport {
        session_id,
        secret_count: masked.secrets.len(),
        masked_text: masked.masked_text.clone(),
        source: loaded.source,
        expires_at: expires.to_rfc3339(),
        zero_plaintext: true,
        note_id: loaded.note_id,
        note_title: loaded.note_title,
        folder: loaded.folder,
    })
}

/// Parse AI-supplied mapping JSON (supports `[...]` or `{"mapping": [...]}`).
pub fn parse_mapping_json(raw: &str) -> Result<Vec<NoteCommitMapping>> {
    let val: serde_json::Value = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::invalid_input(format!("Invalid mapping JSON: {e}")))?;
    if val.is_array() {
        serde_json::from_value(val)
            .map_err(|e| AppError::invalid_input(format!("Invalid mapping array items: {e}")))
    } else if let Some(arr) = val.get("mapping").or_else(|| val.get("items")) {
        serde_json::from_value(arr.clone())
            .map_err(|e| AppError::invalid_input(format!("Invalid mapping array items: {e}")))
    } else {
        Err(AppError::invalid_input(
            "Expected a JSON array of mapping objects: [{\"placeholder\":\"__SECRET_1__\",\"name\":\"...\",\"preset\":\"...\",\"note\":\"...\"}]",
        ))
    }
}

/// Step 3 of the blind migration protocol:
/// Decrypt `notes-mask-<session_id>.age` in memory -> resolve AI semantic mapping ->
/// encrypt real secrets into `vault.age` (triggering cloud Auto-Sync) ->
/// securely erase `notes-mask-<session_id>.age` -> return metadata-only report.
pub fn commit_note_session(
    vault_path: &Path,
    session_id: &str,
    mappings: &[NoteCommitMapping],
    allow_prompt: bool,
) -> Result<NoteCommitReport> {
    cleanup_expired_mask_sessions();
    let session_path = mask_session_file_path(session_id)?;

    if !session_path.is_file() {
        return Err(AppError::not_found(format!(
            "Mask session '{}' not found or already destroyed/expired. Run `allkey notes mask` again.",
            session_id
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(&session_path)
            .map_err(|e| AppError::io("Failed reading mask session metadata", e))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AppError::auth(format!(
                "Refusing to read mask session {} with insecure permissions {:o} (expected 0600)",
                session_path.display(),
                mode
            )));
        }
    }

    let passphrase = if allow_prompt {
        crate::prompt::resolve_interactive_passphrase(vault_path, "notes commit", false)?
    } else {
        resolve_passphrase(vault_path, false)?
    };
    let ciphertext = fs::read(&session_path).map_err(|e| {
        AppError::io(
            &format!("Failed reading mask session {}", session_path.display()),
            e,
        )
    })?;
    let decrypted = decrypt_bytes_age(&ciphertext, &passphrase).map_err(|e| {
        if e.code == "auth_error" {
            AppError::auth(
                "Failed to decrypt mask session: passphrase does not match the one used during `allkey notes mask`",
            )
        } else {
            e
        }
    })?;

    let session: MaskSessionPayload = serde_json::from_slice(&decrypted)
        .map_err(|e| AppError::crypto(format!("Corrupted mask session payload: {e}")))?;

    // Enforce 15-minute expiration strictly
    if let Ok(exp) = DateTime::parse_from_rfc3339(&session.expires_at) {
        if Utc::now() > exp.with_timezone(&Utc) {
            let _ = secure_delete_file(&session_path);
            return Err(AppError::new(
                "session_expired",
                "Mask session has expired (15-minute TTL). Re-run `allkey notes mask`.",
            ));
        }
    }

    // Validate all mapping items before mutating vault.age
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut used_placeholders: HashSet<String> = HashSet::new();
    struct ResolvedItem {
        name: String,
        preset: Option<String>,
        note: Option<String>,
        secret_value: String,
    }
    let mut resolved: Vec<ResolvedItem> = Vec::with_capacity(mappings.len());

    for item in mappings {
        let name = item.name.trim();
        validate_entry_name(name)?;
        if !seen_names.insert(name.to_string()) {
            return Err(AppError::invalid_input(format!(
                "Duplicate target entry name '{}' in commit mapping",
                name
            )));
        }

        let placeholder = item.placeholder.trim();
        let Some(real_secret) = session.secrets.get(placeholder) else {
            return Err(AppError::invalid_input(format!(
                "Placeholder '{}' does not exist in mask session '{}'",
                placeholder, session_id
            )));
        };
        used_placeholders.insert(placeholder.to_string());

        let preset_resolved = resolve_commit_preset(item.preset.as_deref(), name)?;
        let sanitized_note = item.note.as_deref().and_then(|n| {
            let cleaned: String = n
                .replace(real_secret, "")
                .chars()
                .filter(|c| !is_forbidden_metadata_char(*c))
                .take(MAX_METADATA_FIELD_CHARS)
                .collect();
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });

        resolved.push(ResolvedItem {
            name: name.to_string(),
            preset: preset_resolved,
            note: sanitized_note,
            secret_value: real_secret.clone(),
        });
    }

    let skipped_count = session
        .secrets
        .keys()
        .filter(|k| !used_placeholders.contains(*k))
        .count();

    let mut summaries = Vec::with_capacity(resolved.len());
    let mut cloud_sync: Option<AutoSyncOutcome> = None;

    if !resolved.is_empty() {
        let mut vault = load_vault(vault_path, &passphrase)?;
        for mut item in resolved {
            let secret_val = std::mem::take(&mut item.secret_value);
            let entry = VaultEntry::new_kv(secret_val, item.preset.clone(), item.note.clone());
            summaries.push(entry.summary(&item.name));
            vault.entries.insert(item.name, entry);
        }
        save_vault(vault_path, &mut vault, &passphrase)?;
        cloud_sync = maybe_auto_sync(vault_path);
    }

    // Securely destroy temporary mask session file immediately upon commit
    secure_delete_file(&session_path)?;

    Ok(NoteCommitReport {
        status: "committed".to_string(),
        session_id: session_id.to_string(),
        imported_count: summaries.len(),
        skipped_count,
        session_destroyed: !session_path.exists(),
        zero_plaintext: true,
        entries: summaries,
        cloud_sync,
    })
}

fn resolve_commit_preset(explicit: Option<&str>, entry_name: &str) -> Result<Option<String>> {
    if let Some(p) = explicit {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            return Ok(infer_preset_for_key(entry_name).map(|s| s.to_string()));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower == "custom" || find_preset(&lower).is_some() {
            return Ok(Some(lower));
        }
        return Err(AppError::invalid_input(format!(
            "Unknown preset '{p}' for entry '{entry_name}'. Valid presets: proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev, custom"
        )));
    }
    Ok(infer_preset_for_key(entry_name).map(|s| s.to_string()))
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn join(a: &str, b: &str) -> String {
        format!("{a}{b}")
    }

    #[test]
    fn test_html_to_plaintext_decodes_blocks_and_entities() {
        let html = "<div><b>key</b></div>\n<div><br></div>\n<div>复制下方&nbsp;Token &amp; 保存 &lt;ok&gt;</div>\n<p>https://resend.com/api-keys?new=true</p>\n<div>苹果的退款 <a href=\"https://reportaproblem.apple.com/\">https://reportaproblem.apple.com/</a></div>";
        let plain = html_to_plaintext(html);
        assert_eq!(
            plain,
            "key\n\n复制下方 Token & 保存 <ok>\nhttps://resend.com/api-keys?new=true\n苹果的退款 https://reportaproblem.apple.com/"
        );
    }

    #[test]
    fn test_mask_preserves_normal_urls_and_masks_only_secret_query_param() {
        let fake_sub_token = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW";
        let input = format!(
            "普通链接 https://reportaproblem.apple.com/\n\
             控制台 https://console.tailscale.com/admin/settings/keys\n\
             发信 https://resend.com/api-keys?new=true\n\
             订阅 https://sub.example.com/api/v1/subscribe?token={fake_sub_token}&flag=clash#main\n\
             本地路径 /Users/demo/notes/2026-12-17.md"
        );
        let res = mask_note_text(&input);
        assert_eq!(res.secrets.len(), 1);
        assert_eq!(res.secrets["__SECRET_1__"], fake_sub_token);
        assert!(res
            .masked_text
            .contains("https://reportaproblem.apple.com/"));
        assert!(res
            .masked_text
            .contains("https://console.tailscale.com/admin/settings/keys"));
        assert!(res
            .masked_text
            .contains("https://resend.com/api-keys?new=true"));
        assert!(res
            .masked_text
            .contains("https://sub.example.com/api/v1/subscribe?token=__SECRET_1__&flag=clash#main"));
        assert!(res
            .masked_text
            .contains("/Users/demo/notes/2026-12-17.md"));
        assert!(!res.masked_text.contains(fake_sub_token));
    }

    #[test]
    fn test_mask_messy_real_world_apple_note_all_8_cases() {
        // Construct fake test tokens dynamically to avoid triggering secret scanners
        let k_cf = join("cfut_", "9xK2mP7qL4nV8wR3jT6yB1cD5fG0hJ");
        let k_resend = join("re_", "8aB3cD5eF7gH9iJ1kL3mN5oP7qR9sT");
        let k_ds_notta = join("sk-", "1111aaaa2222bbbb3333cccc4444dddd");
        let k_ds_paper = join("sk-", "2222bbbb3333cccc4444dddd5555eeee");
        let k_ds_sugar = join("sk-", "3333cccc4444dddd5555eeee6666ffff");
        let k_ds_onto = join("sk-", "4444dddd5555eeee6666ffff7777aaaa");
        let k_ts = join("tskey-auth-", "k9X2pL8mN4qR7vB1-aBcDeFgHiJkLmNoPqR");
        let k_zhipu = join("0123456789abcdef0123456789abcdef", ".AbCdEfGh12345678");
        let k_generic = "Zp9kL2mN7qR4vW8xB1cD6fG3hJ5tY0";

        let html_note = format!(
            "<div><b>key</b></div>\
             <div>Cloudflare pobbot token</div>\
             <div>请复制下方令牌，关闭页面后将不再显示：</div>\
             <div>{k_cf}</div>\
             <div><br></div>\
             <div>https://resend.com/api-keys?new=true</div>\
             <div>{k_resend}</div>\
             <div><br></div>\
             <div>deepseek notta Mac os的 api key：{k_ds_notta}</div>\
             <div>DeepSeek paperpocket key 是 {k_ds_paper}</div>\
             <div>血糖助手，deepseek的key：{k_ds_sugar}</div>\
             <div>deepseek 的本体 onto的 key : {k_ds_onto}</div>\
             <div><br></div>\
             <div>苹果的退款 https://reportaproblem.apple.com/</div>\
             <div><br></div>\
             <div>tailscale 的 token，90天过期，11月21日注册</div>\
             <div>https://console.tailscale.com/admin/settings/keys</div>\
             <div>{k_ts}</div>\
             <div><br></div>\
             <div>智谱大模型：{k_zhipu}</div>\
             <div>内部服务高熵令牌={k_generic}</div>"
        );

        let plain = normalize_note_content(&html_note);
        let res = mask_note_text(&plain);

        let all_real = [
            &k_cf,
            &k_resend,
            &k_ds_notta,
            &k_ds_paper,
            &k_ds_sugar,
            &k_ds_onto,
            &k_ts,
            &k_zhipu,
            &k_generic.to_string(),
        ];

        assert_eq!(res.secrets.len(), 9, "secrets found: {:?}", res.secrets.keys().collect::<Vec<_>>());
        for real in &all_real {
            assert!(
                !res.masked_text.contains(real.as_str()),
                "masked_text leaked real secret!"
            );
        }

        // Ordinary URLs and Chinese context must be 100% preserved
        assert!(res.masked_text.contains("https://resend.com/api-keys?new=true"));
        assert!(res.masked_text.contains("苹果的退款 https://reportaproblem.apple.com/"));
        assert!(res.masked_text.contains("https://console.tailscale.com/admin/settings/keys"));
        assert!(res.masked_text.contains("deepseek notta Mac os的 api key：__SECRET_3__"));
        assert!(res.masked_text.contains("DeepSeek paperpocket key 是 __SECRET_4__"));
        assert!(res.masked_text.contains("血糖助手，deepseek的key：__SECRET_5__"));
        assert!(res.masked_text.contains("deepseek 的本体 onto的 key : __SECRET_6__"));
        assert!(res.masked_text.contains("tailscale 的 token，90天过期，11月21日注册"));
        assert!(res.masked_text.contains("智谱大模型：__SECRET_8__"));
        assert!(res.masked_text.contains("内部服务高熵令牌=__SECRET_9__"));
    }

    #[test]
    fn test_mask_jwt_and_prefixed_keys() {
        let jwt = join(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        );
        let gh = join("ghp_", "9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT");
        let aws = join("AKIA", "9X8Y7Z6W5V4U3T2S");
        let hf = join("hf_", "aBcDeFgHiJkLmNoPqRsTuVwXyZ1234");
        let slack = join("xoxb-", "1234567890-abcdef1234567890");
        let text = format!(
            "JWT: {jwt}\nGH: {gh}\nAWS: {aws}\nHF: {hf}\nSLACK: {slack}\nENV: CLOUDFLARE_API_TOKEN\nDATE: 2026-12-17T14:55:11Z"
        );
        let res = mask_note_text(&text);
        assert_eq!(res.secrets.len(), 5);
        assert!(res.masked_text.contains("CLOUDFLARE_API_TOKEN"));
        assert!(res.masked_text.contains("2026-12-17T14:55:11Z"));
        for s in [&jwt, &gh, &aws, &hf, &slack] {
            assert!(!res.masked_text.contains(s.as_str()));
        }
    }
}
