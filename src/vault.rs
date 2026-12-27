use crate::error::{AppError, Result};
use crate::paths::{atomic_write_secure, ensure_dir_secure};
use age::secrecy::{ExposeSecret, SecretString};
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const VAULT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Kv,
    File,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryKind::Kv => "kv",
            EntryKind::File => "file",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub kind: EntryKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    pub created_at: String,
    pub updated_at: String,
    /// Preserves unknown future-version fields on round-trip writes.
    /// NEVER exposed in `EntrySummary`, `list`, `show`, `mcp`, or `query` search.
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

fn zeroize_json_value(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(arr) => {
            for item in arr {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                zeroize_json_value(val);
            }
        }
        _ => {}
    }
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        if let Some(ref mut v) = self.value {
            v.zeroize();
        }
        if let Some(ref mut c) = self.content_b64 {
            c.zeroize();
        }
        for val in self.extra.values_mut() {
            zeroize_json_value(val);
        }
        self.extra.clear();
    }
}

impl VaultEntry {
    pub fn new_kv(value: String, preset: Option<String>, note: Option<String>) -> Self {
        Self::new_kv_with_meta(Some(value), preset, None, None, note)
    }

    pub fn new_kv_with_meta(
        value: Option<String>,
        preset: Option<String>,
        account: Option<String>,
        url: Option<String>,
        note: Option<String>,
    ) -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            kind: EntryKind::Kv,
            preset,
            account,
            url,
            note,
            value,
            content_b64: None,
            filename: None,
            target_path: None,
            mode: None,
            created_at: now.clone(),
            updated_at: now,
            extra: BTreeMap::new(),
        }
    }

    pub fn new_file(
        raw_bytes: &[u8],
        filename: Option<String>,
        target_path: Option<String>,
        mode: Option<u32>,
        preset: Option<String>,
        note: Option<String>,
    ) -> Self {
        let now = Utc::now().to_rfc3339();
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
        Self {
            kind: EntryKind::File,
            preset,
            account: None,
            url: None,
            note,
            value: None,
            content_b64: Some(encoded),
            filename,
            target_path,
            mode,
            created_at: now.clone(),
            updated_at: now,
            extra: BTreeMap::new(),
        }
    }

    pub fn has_secret(&self) -> bool {
        self.value.is_some() || self.content_b64.is_some()
    }

    pub fn decode_file_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let b64 = self
            .content_b64
            .as_deref()
            .ok_or_else(|| AppError::invalid_input("Entry is not a file entry"))?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| AppError::crypto(format!("Invalid base64 file payload: {e}")))?;
        Ok(Zeroizing::new(decoded))
    }

    pub fn summary(&self, name: &str) -> EntrySummary {
        EntrySummary {
            name: name.to_string(),
            kind: self.kind,
            has_secret: self.has_secret(),
            preset: self.preset.clone(),
            account: self.account.clone(),
            url: self.url.clone(),
            note: self.note.clone(),
            filename: self.filename.clone(),
            target_path: self.target_path.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

/// Strictly AI-safe metadata representation — structurally excludes secret values and file contents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrySummary {
    pub name: String,
    pub kind: EntryKind,
    #[serde(default)]
    pub has_secret: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    pub updated_at: String,
}

impl EntrySummary {
    /// Human-readable entry type distinguishing secret KV (`kv`), metadata-only (`info`), and `file`.
    pub fn display_type(&self) -> &'static str {
        match self.kind {
            EntryKind::File => "file",
            EntryKind::Kv if self.has_secret => "kv",
            EntryKind::Kv => "info",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub version: u32,
    pub updated_at: String,
    pub entries: BTreeMap<String, VaultEntry>,
    /// Preserves unknown future-version top-level vault fields on round-trip writes.
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Drop for VaultData {
    fn drop(&mut self) {
        for val in self.extra.values_mut() {
            zeroize_json_value(val);
        }
        self.extra.clear();
    }
}

impl Default for VaultData {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultData {
    pub fn new() -> Self {
        Self {
            version: VAULT_SCHEMA_VERSION,
            updated_at: Utc::now().to_rfc3339(),
            entries: BTreeMap::new(),
            extra: BTreeMap::new(),
        }
    }

    pub fn touch(&mut self) {
        self.updated_at = Utc::now().to_rfc3339();
    }

    pub fn summaries(&self, preset_filter: Option<&str>) -> Vec<EntrySummary> {
        self.summaries_filtered(preset_filter, None)
    }

    pub fn summaries_filtered(
        &self,
        preset_filter: Option<&str>,
        query: Option<&str>,
    ) -> Vec<EntrySummary> {
        let normalized_query = query
            .map(|q| q.trim())
            .filter(|q| !q.is_empty())
            .map(|q| q.to_lowercase());

        self.entries
            .iter()
            .filter(|(_, entry)| match preset_filter {
                Some(filter) => entry
                    .preset
                    .as_deref()
                    .map(|p| p.eq_ignore_ascii_case(filter))
                    .unwrap_or(false),
                None => true,
            })
            .filter(|(name, entry)| match normalized_query.as_deref() {
                Some(q) => {
                    name.to_lowercase().contains(q)
                        || entry
                            .preset
                            .as_deref()
                            .map(|v| v.to_lowercase().contains(q))
                            .unwrap_or(false)
                        || entry
                            .account
                            .as_deref()
                            .map(|v| v.to_lowercase().contains(q))
                            .unwrap_or(false)
                        || entry
                            .url
                            .as_deref()
                            .map(|v| v.to_lowercase().contains(q))
                            .unwrap_or(false)
                        || entry
                            .note
                            .as_deref()
                            .map(|v| v.to_lowercase().contains(q))
                            .unwrap_or(false)
                }
                None => true,
            })
            .map(|(name, entry)| entry.summary(name))
            .collect()
    }
}

/// Encrypt raw bytes using official `age` Passphrase mode (scrypt + ChaCha20-Poly1305).
pub fn encrypt_bytes_age(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(AppError::invalid_input("Passphrase cannot be empty"));
    }
    let encryptor =
        age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
    let mut encrypted = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .map_err(|e| AppError::crypto(format!("Failed to initialize age encryptor: {e}")))?;
    writer
        .write_all(plaintext)
        .map_err(|e| AppError::crypto(format!("Failed to encrypt payload: {e}")))?;
    writer
        .finish()
        .map_err(|e| AppError::crypto(format!("Failed to finalize age ciphertext: {e}")))?;
    Ok(encrypted)
}

/// Decrypt an `age` Passphrase ciphertext into zeroizing plaintext bytes.
pub fn decrypt_bytes_age(ciphertext: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
    if passphrase.is_empty() {
        return Err(AppError::auth("Passphrase cannot be empty"));
    }
    let decryptor = age::Decryptor::new(ciphertext)
        .map_err(|e| AppError::crypto(format!("Invalid age ciphertext: {e}")))?;
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| AppError::auth("Failed to decrypt age payload: wrong passphrase or corrupted file"))?;

    let mut decrypted = Zeroizing::new(Vec::new());
    reader
        .read_to_end(&mut decrypted)
        .map_err(|e| AppError::auth(format!("Failed reading decrypted stream: {e}")))?;
    Ok(decrypted)
}

/// Encrypt vault data using official `age` Passphrase mode (scrypt + ChaCha20-Poly1305).
/// Output is a standard `.age` file decryptable by the official `age -d` CLI.
pub fn encrypt_vault(vault: &VaultData, passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(AppError::invalid_input("Passphrase cannot be empty"));
    }
    let plaintext = Zeroizing::new(
        serde_json::to_vec_pretty(vault)
            .map_err(|e| AppError::crypto(format!("Failed to serialize vault: {e}")))?,
    );
    encrypt_bytes_age(&plaintext, passphrase)
}

/// Decrypt an `.age` vault file using the user passphrase.
pub fn decrypt_vault(ciphertext: &[u8], passphrase: &str) -> Result<VaultData> {
    let decrypted = decrypt_bytes_age(ciphertext, passphrase).map_err(|e| {
        if e.code == "auth_error" {
            AppError::auth("Failed to decrypt vault: wrong passphrase or corrupted file")
        } else {
            e
        }
    })?;
    let vault: VaultData = serde_json::from_slice(&decrypted)
        .map_err(|e| AppError::crypto(format!("Vault JSON format is invalid: {e}")))?;
    Ok(vault)
}

pub fn load_vault(path: &Path, passphrase: &str) -> Result<VaultData> {
    if !path.exists() {
        return Err(AppError::not_found(format!(
            "Vault not found at {}. Run `allkey init` first.",
            path.display()
        )));
    }
    let bytes = fs::read(path)
        .map_err(|e| AppError::io(&format!("Failed reading vault {}", path.display()), e))?;
    decrypt_vault(&bytes, passphrase)
}

pub fn save_vault(path: &Path, vault: &mut VaultData, passphrase: &str) -> Result<()> {
    vault.touch();
    if let Some(parent) = path.parent() {
        ensure_dir_secure(parent)?;
    }
    let ciphertext = encrypt_vault(vault, passphrase)?;
    atomic_write_secure(path, &ciphertext, 0o600)
}

pub fn validate_entry_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(AppError::invalid_input("Entry name cannot be empty"));
    }
    if name.len() > 128 {
        return Err(AppError::invalid_input("Entry name is too long (max 128 chars)"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(AppError::invalid_input(
            "Entry name may only contain ASCII letters, digits, '_', '-', or '.'",
        ));
    }
    Ok(())
}

pub const MAX_METADATA_FIELD_CHARS: usize = 2048;

/// Returns true for ASCII/Unicode control characters, Unicode line/paragraph separators,
/// and BiDi override/isolate spoofing characters that must never appear in metadata or terminal UI.
pub fn is_forbidden_metadata_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Defense-in-depth terminal sanitizer for human-formatted views (`allkey list`, `allkey show`)
/// so historical vault entries containing control or BiDi characters cannot spoof terminal output.
pub fn sanitize_terminal_display(s: &str) -> String {
    s.chars()
        .map(|c| if is_forbidden_metadata_char(c) { '?' } else { c })
        .collect()
}

/// Validate a non-sensitive metadata field (`account`, `url`, `note`):
/// trims whitespace, enforces length <= 2048 chars, requires non-empty content,
/// and rejects control, ANSI/CSI, line-separator, and BiDi spoofing characters.
pub fn validate_metadata_field(field: &str, val: &str) -> Result<String> {
    if val.chars().any(is_forbidden_metadata_char) {
        return Err(AppError::invalid_input(format!(
            "Metadata field '{field}' must not contain control, escape, line-separator, or BiDi characters"
        )));
    }
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(AppError::invalid_input(format!(
            "Metadata field '{field}' cannot be empty"
        )));
    }
    if trimmed.chars().count() > MAX_METADATA_FIELD_CHARS {
        return Err(AppError::invalid_input(format!(
            "Metadata field '{field}' is too long (max {MAX_METADATA_FIELD_CHARS} characters)"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a `--url` metadata field.
/// Applies `validate_metadata_field` and rejects URLs containing embedded passwords (`scheme://user:pass@host`)
/// so plaintext secrets are never accidentally stored in AI-visible metadata.
pub fn validate_url_field(val: &str) -> Result<String> {
    let cleaned = validate_metadata_field("url", val)?;

    let authority = if let Some((_, rest)) = cleaned.split_once("://") {
        Some(rest.split(['/', '?', '#']).next().unwrap_or(""))
    } else {
        cleaned
            .strip_prefix("//")
            .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or(""))
    };

    if let Some(auth) = authority {
        if let Some((userinfo, _host)) = auth.rsplit_once('@') {
            if userinfo.contains(':') {
                return Err(AppError::invalid_input(
                    "URL must not contain embedded passwords (`user:pass@host`). Store secrets in the encrypted value field instead of `--url`.",
                ));
            }
        }
    } else {
        let head = cleaned.split(['/', '?', '#']).next().unwrap_or("");
        if let Some((before_at, _host)) = head.rsplit_once('@') {
            if let Some((prefix, rest)) = before_at.split_once(':') {
                if !prefix.eq_ignore_ascii_case("mailto") || rest.contains(':') {
                    return Err(AppError::invalid_input(
                        "URL must not contain embedded passwords (`user:pass@host`). Store secrets in the encrypted value field instead of `--url`.",
                    ));
                }
            }
        }
    }

    Ok(cleaned)
}

const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Generate a high-entropy (120-bit CSPRNG) human-readable offline recovery code:
/// `AK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (unambiguous 32-char alphabet, excluding 0/O/1/I).
pub fn generate_recovery_code() -> Zeroizing<String> {
    let identity = age::x25519::Identity::generate();
    let raw_secret = identity.to_string();
    let mut hasher = Sha256::new();
    hasher.update(b"allkey-recovery-v1:");
    hasher.update(raw_secret.expose_secret().as_bytes());
    let mut digest = Zeroizing::new(hasher.finalize().to_vec());

    let mut code = String::with_capacity(32);
    code.push_str("AK");
    for group in 0..6 {
        code.push('-');
        for j in 0..4 {
            let idx = (digest[group * 4 + j] & 0x1F) as usize;
            code.push(RECOVERY_ALPHABET[idx] as char);
        }
    }
    digest.zeroize();
    Zeroizing::new(code)
}

/// Derive the default recovery backup path (`<vault>.recovery.age`, stripping trailing `.age` if present).
pub fn default_recovery_path(vault_path: &Path) -> PathBuf {
    let raw = vault_path.to_string_lossy();
    if let Some(stem) = raw.strip_suffix(".age") {
        PathBuf::from(format!("{stem}.recovery.age"))
    } else {
        PathBuf::from(format!("{raw}.recovery.age"))
    }
}

/// Encrypt a snapshot of the vault with a freshly generated high-entropy recovery code
/// and write it atomically with `0600` permissions. The recovery code is NEVER written to disk.
pub fn create_recovery_backup(vault: &VaultData, out_path: &Path) -> Result<Zeroizing<String>> {
    let recovery_code = generate_recovery_code();
    if let Some(parent) = out_path.parent() {
        ensure_dir_secure(parent)?;
    }
    let ciphertext = encrypt_vault(vault, &recovery_code)?;
    atomic_write_secure(out_path, &ciphertext, 0o600)?;
    Ok(recovery_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recovery_code_format_and_uniqueness() {
        let c1 = generate_recovery_code();
        let c2 = generate_recovery_code();
        assert_ne!(&*c1, &*c2);
        for c in [&*c1, &*c2] {
            assert!(c.starts_with("AK-"), "code must start with AK-: {c}");
            let parts: Vec<&str> = c.split('-').collect();
            assert_eq!(parts.len(), 7, "expected AK + 6 groups of 4: {c}");
            assert_eq!(parts[0], "AK");
            for grp in &parts[1..] {
                assert_eq!(grp.len(), 4);
                assert!(grp.bytes().all(|b| RECOVERY_ALPHABET.contains(&b)));
                assert!(!grp.contains('0') && !grp.contains('O') && !grp.contains('1') && !grp.contains('I'));
            }
        }
    }

    #[test]
    fn test_default_recovery_path_derivation() {
        assert_eq!(
            default_recovery_path(Path::new("/tmp/vault.age")),
            PathBuf::from("/tmp/vault.recovery.age")
        );
        assert_eq!(
            default_recovery_path(Path::new("/tmp/custom_vault")),
            PathBuf::from("/tmp/custom_vault.recovery.age")
        );
    }

    #[test]
    fn test_metadata_and_url_validation() {
        assert_eq!(
            validate_metadata_field("account", "  alice@example.com  ").unwrap(),
            "alice@example.com"
        );
        assert!(validate_metadata_field("account", "   ").is_err());
        assert!(validate_metadata_field("account", "alice\nbob").is_err());
        assert!(validate_metadata_field("note", "line1\rline2").is_err());
        assert!(validate_metadata_field("note", "null\0byte").is_err());
        // ANSI escapes, C1 CSI, Unicode line/paragraph separators, BiDi spoofing, and overlong strings
        assert!(validate_metadata_field("note", "\x1b[31mred\x1b[0m").is_err());
        assert!(validate_metadata_field("note", "\u{009b}2Jclear").is_err());
        assert!(validate_metadata_field("note", "line1\u{2028}line2").is_err());
        assert!(validate_metadata_field("note", "line1\u{2029}line2").is_err());
        assert!(validate_metadata_field("note", "safe\u{202e}spoof").is_err());
        assert!(validate_metadata_field("note", "safe\u{2066}isolate\u{2069}").is_err());
        let overlong = "a".repeat(MAX_METADATA_FIELD_CHARS + 1);
        assert!(validate_metadata_field("note", &overlong).is_err());
        let max_ok = "a".repeat(MAX_METADATA_FIELD_CHARS);
        assert_eq!(validate_metadata_field("note", &max_ok).unwrap().len(), MAX_METADATA_FIELD_CHARS);
        assert_eq!(sanitize_terminal_display("ok\x1b[31m\u{202e}end"), "ok?[31m?end");

        // Valid URLs (including `@` in path/query, ssh username, and mailto)
        assert_eq!(
            validate_url_field("https://console.cloudflare.com/login").unwrap(),
            "https://console.cloudflare.com/login"
        );
        assert_eq!(
            validate_url_field("https://example.com/@profile?email=a:b@c.com").unwrap(),
            "https://example.com/@profile?email=a:b@c.com"
        );
        assert_eq!(
            validate_url_field("ssh://ubuntu@10.0.0.1").unwrap(),
            "ssh://ubuntu@10.0.0.1"
        );
        assert_eq!(
            validate_url_field("mailto:alice@example.com").unwrap(),
            "mailto:alice@example.com"
        );

        // Embedded password URLs (including `mailto:a:b@example.com` bypass) must be rejected
        for bad in [
            "https://user:pass@example.com/admin",
            "postgresql://admin:s3cr3t@db.internal:5432/prod",
            "http://user:p@ss@example.com/login",
            "https://:secret@example.com",
            "//user:pass@example.com/path",
            "admin:secret@10.0.0.1/panel",
            "mailto:a:b@example.com",
            "MAILTO:alice:hunter2@example.com",
            "https://example.com\nInjected",
        ] {
            let err = validate_url_field(bad).unwrap_err();
            assert_eq!(err.code, "invalid_input", "expected invalid_input for {bad}");
        }
    }

    #[test]
    fn test_summaries_filtered_and_backward_compat_deserialization() {
        // v0.5.1 vault JSON without `account` or `url` fields must deserialize cleanly
        let legacy_json = r#"{
            "version": 1,
            "updated_at": "2026-01-01T00:00:00Z",
            "entries": {
                "LEGACY_KEY": {
                    "kind": "kv",
                    "preset": "ai",
                    "note": "old note",
                    "value": "sk-legacy-123456",
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z"
                }
            }
        }"#;
        let mut vault: VaultData = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(vault.entries["LEGACY_KEY"].account, None);
        assert_eq!(vault.entries["LEGACY_KEY"].url, None);
        assert!(vault.entries["LEGACY_KEY"].has_secret());

        vault.entries.insert(
            "APPLE_ID_MAIN".to_string(),
            VaultEntry::new_kv_with_meta(
                None,
                Some("apple-dev".into()),
                Some("dev@example.com".into()),
                Some("https://appstoreconnect.apple.com".into()),
                Some("Main App Store Connect account".into()),
            ),
        );

        let all = vault.summaries_filtered(None, None);
        assert_eq!(all.len(), 2);

        let by_account = vault.summaries_filtered(None, Some("DEV@EXAMPLE.COM"));
        assert_eq!(by_account.len(), 1);
        assert_eq!(by_account[0].name, "APPLE_ID_MAIN");
        assert!(!by_account[0].has_secret);
        assert_eq!(by_account[0].display_type(), "info");

        let by_url = vault.summaries_filtered(None, Some("appstoreconnect"));
        assert_eq!(by_url.len(), 1);
        assert_eq!(by_url[0].name, "APPLE_ID_MAIN");

        let by_preset_and_query = vault.summaries_filtered(Some("ai"), Some("old NOTE"));
        assert_eq!(by_preset_and_query.len(), 1);
        assert_eq!(by_preset_and_query[0].name, "LEGACY_KEY");
        assert!(by_preset_and_query[0].has_secret);
        assert_eq!(by_preset_and_query[0].display_type(), "kv");
    }

    #[test]
    fn test_forward_compatible_unknown_fields_preserved_and_never_exposed_or_searched() {
        let future_json = r#"{
            "version": 1,
            "updated_at": "2026-06-01T00:00:00Z",
            "future_vault_meta": {"v": 2, "tags": ["beta"]},
            "entries": {
                "FUTURE_ENTRY": {
                    "kind": "kv",
                    "preset": "ai",
                    "note": "visible note",
                    "value": "sk-future-123456",
                    "future_entry_field": "keep-me-opaque-secret",
                    "created_at": "2026-06-01T00:00:00Z",
                    "updated_at": "2026-06-01T00:00:00Z"
                }
            }
        }"#;
        let vault: VaultData = serde_json::from_str(future_json).unwrap();
        assert_eq!(vault.extra["future_vault_meta"]["v"], 2);
        assert_eq!(
            vault.entries["FUTURE_ENTRY"].extra["future_entry_field"],
            "keep-me-opaque-secret"
        );

        // Re-serialize and confirm unknown fields round-trip intact
        let roundtrip: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&vault).unwrap()).unwrap();
        assert_eq!(roundtrip["future_vault_meta"]["v"], 2);
        assert_eq!(
            roundtrip["entries"]["FUTURE_ENTRY"]["future_entry_field"],
            "keep-me-opaque-secret"
        );

        // `EntrySummary` and `summaries_filtered` MUST NOT expose or search `extra`
        let summary_json =
            serde_json::to_string(&vault.entries["FUTURE_ENTRY"].summary("FUTURE_ENTRY")).unwrap();
        assert!(!summary_json.contains("future_entry_field"));
        assert!(!summary_json.contains("keep-me-opaque-secret"));
        assert!(
            vault
                .summaries_filtered(None, Some("keep-me-opaque"))
                .is_empty(),
            "query search must never inspect unknown future `extra` fields"
        );

        // `AllkeyConfig` also preserves unknown future fields
        let cfg_json = r#"{"prompt":"auto","future_device_binding":{"enabled":true}}"#;
        let cfg: crate::paths::AllkeyConfig = serde_json::from_str(cfg_json).unwrap();
        assert_eq!(cfg.extra["future_device_binding"]["enabled"], true);
        let cfg_rt: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert_eq!(cfg_rt["future_device_binding"]["enabled"], true);
    }
}
