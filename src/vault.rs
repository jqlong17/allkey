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
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        if let Some(ref mut v) = self.value {
            v.zeroize();
        }
        if let Some(ref mut c) = self.content_b64 {
            c.zeroize();
        }
    }
}

impl VaultEntry {
    pub fn new_kv(value: String, preset: Option<String>, note: Option<String>) -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            kind: EntryKind::Kv,
            preset,
            note,
            value: Some(value),
            content_b64: None,
            filename: None,
            target_path: None,
            mode: None,
            created_at: now.clone(),
            updated_at: now,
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
            note,
            value: None,
            content_b64: Some(encoded),
            filename,
            target_path,
            mode,
            created_at: now.clone(),
            updated_at: now,
        }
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
            preset: self.preset.clone(),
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub version: u32,
    pub updated_at: String,
    pub entries: BTreeMap<String, VaultEntry>,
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
        }
    }

    pub fn touch(&mut self) {
        self.updated_at = Utc::now().to_rfc3339();
    }

    pub fn summaries(&self, preset_filter: Option<&str>) -> Vec<EntrySummary> {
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
}
