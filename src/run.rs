use crate::error::{AppError, Result};
use crate::vault::{EntryKind, VaultData};
use base64::Engine;
use std::borrow::Borrow;
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use zeroize::{Zeroize, Zeroizing};

pub const MIN_REDACT_LEN: usize = 6;
pub const STREAM_CHUNK_SIZE: usize = 4096;

#[derive(Debug, Clone)]
pub struct RedactionRule {
    pub name: String,
    pub secret: Vec<u8>,
    pub replacement: Vec<u8>,
}

impl Drop for RedactionRule {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct Redactor {
    rules: Vec<RedactionRule>,
    buckets: [Vec<usize>; 256],
    max_secret_len: usize,
    has_line_break_rule: bool,
}

fn percent_encode(bytes: &[u8], uppercase: bool) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if uppercase {
            out.push_str(&format!("%{:02X}", b));
        } else {
            out.push_str(&format!("%{:02x}", b));
        }
    }
    out
}

fn collect_encoded_variants(val: &str) -> Vec<String> {
    let mut variants = Vec::with_capacity(10);
    // 1. Raw plaintext
    variants.push(val.to_string());

    // 2. Standard Base64 (both raw and trailing-LF to block `echo $KEY | base64`)
    let with_lf = format!("{val}\n");
    variants.push(base64::engine::general_purpose::STANDARD.encode(val.as_bytes()));
    variants.push(base64::engine::general_purpose::STANDARD.encode(with_lf.as_bytes()));
    variants.push(base64::engine::general_purpose::STANDARD_NO_PAD.encode(val.as_bytes()));

    // 3. URL-safe Base64 without `=` padding (raw and trailing-LF)
    variants.push(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(val.as_bytes()));
    variants.push(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(with_lf.as_bytes()));

    // 4. URL-encoded (RFC 3986 percent-encoding, uppercase and lowercase) when different from plaintext
    let url_upper = percent_encode(val.as_bytes(), true);
    if url_upper != val {
        variants.push(url_upper.clone());
    }
    let url_lower = percent_encode(val.as_bytes(), false);
    if url_lower != val && url_lower != url_upper {
        variants.push(url_lower);
    }

    // 5. Lowercase and uppercase Hex encodings
    variants.push(hex::encode(val.as_bytes()));
    variants.push(hex::encode_upper(val.as_bytes()));

    variants
}

impl Redactor {
    pub fn from_env_map<S: AsRef<str>>(secrets: &BTreeMap<String, S>) -> Self {
        // Process longer raw secrets first so shared patterns prefer the most specific key name.
        let mut entries: Vec<(&String, &str)> = secrets
            .iter()
            .map(|(k, v)| (k, v.as_ref()))
            .filter(|(_, val)| val.len() >= MIN_REDACT_LEN)
            .collect();
        entries.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));

        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut rules: Vec<RedactionRule> = Vec::new();

        for (name, val) in entries {
            let replacement = format!("[REDACTED:{name}]").into_bytes();
            for variant in collect_encoded_variants(val) {
                let bytes = variant.into_bytes();
                if bytes.len() >= MIN_REDACT_LEN && seen.insert(bytes.clone()) {
                    rules.push(RedactionRule {
                        name: name.clone(),
                        secret: bytes,
                        replacement: replacement.clone(),
                    });
                }
            }
        }

        // Longest patterns first so shorter substrings do not interfere with longer matches.
        rules.sort_by(|a, b| b.secret.len().cmp(&a.secret.len()).then(a.name.cmp(&b.name)));

        let mut buckets: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
        let mut max_secret_len = 0usize;
        let mut has_line_break_rule = false;

        for (idx, rule) in rules.iter().enumerate() {
            if let Some(&first) = rule.secret.first() {
                buckets[first as usize].push(idx);
            }
            if rule.secret.len() > max_secret_len {
                max_secret_len = rule.secret.len();
            }
            if rule.secret.iter().any(|&b| b == b'\n' || b == b'\r') {
                has_line_break_rule = true;
            }
        }

        Self {
            rules,
            buckets,
            max_secret_len,
            has_line_break_rule,
        }
    }

    pub fn max_secret_len(&self) -> usize {
        self.max_secret_len
    }

    pub fn has_line_break_rule(&self) -> bool {
        self.has_line_break_rule
    }

    /// Redact matches starting strictly before `safe_start_limit` in `buf`, appending output to `out`.
    /// Returns the exact number of bytes consumed from the front of `buf`.
    pub fn redact_prefix(&self, buf: &[u8], safe_start_limit: usize, out: &mut Vec<u8>) -> usize {
        let limit = safe_start_limit.min(buf.len());
        if self.rules.is_empty() || limit == 0 {
            out.extend_from_slice(&buf[..limit]);
            return limit;
        }

        let mut pos = 0usize;
        let mut i = 0usize;
        while i < limit {
            let bucket = &self.buckets[buf[i] as usize];
            if !bucket.is_empty() {
                let tail = &buf[i..];
                let mut matched: Option<&RedactionRule> = None;
                for &rule_idx in bucket {
                    let rule = &self.rules[rule_idx];
                    if tail.starts_with(&rule.secret) {
                        matched = Some(rule);
                        break;
                    }
                }
                if let Some(rule) = matched {
                    if i > pos {
                        out.extend_from_slice(&buf[pos..i]);
                    }
                    out.extend_from_slice(&rule.replacement);
                    i += rule.secret.len();
                    pos = i;
                    continue;
                }
            }
            i += 1;
        }

        if limit > pos {
            out.extend_from_slice(&buf[pos..limit]);
            limit
        } else {
            pos
        }
    }

    pub fn redact_str(&self, input: &str) -> String {
        if self.rules.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let bytes = self.redact_bytes(input.as_bytes());
        String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }

    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if self.rules.is_empty() || input.is_empty() {
            return input.to_vec();
        }
        let mut out = Vec::with_capacity(input.len());
        self.redact_prefix(input, input.len(), &mut out);
        out
    }
}

/// Collect KV entries matching `-k`, `--preset`, or `--all` from the decrypted vault.
/// All returned secret values are wrapped in `Zeroizing<String>` so early error paths
/// and scope exits automatically scrub plaintext memory.
pub fn select_secrets(
    vault: &VaultData,
    keys: &[String],
    presets: &[String],
    all: bool,
) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let mut selected = BTreeMap::new();

    if all {
        for (name, entry) in &vault.entries {
            if entry.kind == EntryKind::Kv {
                if let Some(val) = &entry.value {
                    selected.insert(name.clone(), Zeroizing::new(val.clone()));
                }
            }
        }
        return Ok(selected);
    }

    for preset in presets {
        for (name, entry) in &vault.entries {
            if entry.kind == EntryKind::Kv
                && entry
                    .preset
                    .as_deref()
                    .map(|p| p.eq_ignore_ascii_case(preset))
                    .unwrap_or(false)
            {
                if let Some(val) = &entry.value {
                    selected.insert(name.clone(), Zeroizing::new(val.clone()));
                }
            }
        }
    }

    for key in keys {
        let entry = vault.entries.get(key).ok_or_else(|| {
            AppError::not_found(format!("Secret key '{key}' not found in vault"))
        })?;
        if entry.kind != EntryKind::Kv {
            return Err(AppError::invalid_input(format!(
                "Entry '{key}' is a file entry, not an environment variable key-value secret"
            )));
        }
        let val = entry.value.as_ref().ok_or_else(|| {
            AppError::invalid_input(format!(
                "Entry '{key}' is a metadata-only entry with no secret value"
            ))
        })?;
        selected.insert(key.clone(), Zeroizing::new(val.clone()));
    }

    Ok(selected)
}

/// Execute a command with selected secrets injected into child env vars,
/// while streaming & redacting stdout and stderr in real time.
///
/// Accepts `V: Borrow<VaultData>` so CLI callers can transfer ownership and immediately
/// drop + zeroize all unselected secrets BEFORE spawning the child process.
pub fn run_with_redaction<V: Borrow<VaultData>>(
    vault: V,
    keys: &[String],
    presets: &[String],
    all: bool,
    command: &[String],
) -> Result<i32> {
    if command.is_empty() {
        return Err(AppError::invalid_input(
            "Missing command. Usage: allkey run --preset ai -- <COMMAND> [ARGS...]",
        ));
    }

    let env_secrets = select_secrets(vault.borrow(), keys, presets, all)?;
    // Immediately drop decrypted vault so unselected secrets leave memory before spawning the child.
    drop(vault);

    let redactor = Arc::new(Redactor::from_env_map(&env_secrets));

    let mut cmd = Command::new(&command[0]);
    cmd.env_remove("ALLKEY_PASSPHRASE");
    if command.len() > 1 {
        cmd.args(&command[1..]);
    }
    for (k, v) in &env_secrets {
        cmd.env(k, v.as_str());
    }
    // Immediately drop and zeroize local Zeroizing map now that Command holds its env copy.
    drop(env_secrets);

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        AppError::command(format!("Failed to spawn '{}': {e}", command[0]))
    })?;
    // Release parent Command environment copy immediately after spawn.
    drop(cmd);

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let redactor_out = Arc::clone(&redactor);
    let out_handle = thread::spawn(move || {
        if let Some(reader) = child_stdout {
            let _ = stream_redact(reader, io::stdout(), &redactor_out);
        }
    });

    let redactor_err = Arc::clone(&redactor);
    let err_handle = thread::spawn(move || {
        if let Some(reader) = child_stderr {
            let _ = stream_redact(reader, io::stderr(), &redactor_err);
        }
    });

    let status = child
        .wait()
        .map_err(|e| AppError::command(format!("Failed waiting for child process: {e}")))?;

    let _ = out_handle.join();
    let _ = err_handle.join();

    Ok(status.code().unwrap_or(1))
}

/// Execute a trusted command directly with selected secrets injected into env and
/// NO stdout/stderr redaction pipes (`stdin/stdout/stderr` inherited directly).
///
/// - On Unix, replaces the current process via `CommandExt::exec()` (same PID, zero wrapper process).
/// - On Windows, spawns directly with inherited stdio, immediately drops `Command`, and waits for exit code.
///
/// Always drops `vault` and removes `ALLKEY_PASSPHRASE` before launching the target program.
pub fn exec_direct<V: Borrow<VaultData>>(
    vault: V,
    keys: &[String],
    presets: &[String],
    all: bool,
    command: &[String],
) -> Result<i32> {
    if command.is_empty() {
        return Err(AppError::invalid_input(
            "Missing command. Usage: allkey exec --preset ai -- <COMMAND> [ARGS...]",
        ));
    }

    let env_secrets = select_secrets(vault.borrow(), keys, presets, all)?;
    // Immediately drop decrypted vault so unselected secrets leave memory before exec/spawn.
    drop(vault);

    let mut cmd = Command::new(&command[0]);
    cmd.env_remove("ALLKEY_PASSPHRASE");
    if command.len() > 1 {
        cmd.args(&command[1..]);
    }
    for (k, v) in &env_secrets {
        cmd.env(k, v.as_str());
    }
    drop(env_secrets);

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        Err(AppError::command(format!(
            "Failed to exec '{}': {err}",
            command[0]
        )))
    }

    #[cfg(not(unix))]
    {
        let mut child = cmd.spawn().map_err(|e| {
            AppError::command(format!("Failed to spawn '{}': {e}", command[0]))
        })?;
        drop(cmd);
        let status = child
            .wait()
            .map_err(|e| AppError::command(format!("Failed waiting for child process: {e}")))?;
        Ok(status.code().unwrap_or(1))
    }
}

/// Bounded sliding-window streaming redactor:
/// - Reads fixed 4KB chunks to prevent unbounded memory growth on newline-less output.
/// - Preserves `max_secret_len - 1` tail bytes across chunk boundaries so split secrets never escape.
/// - Flushes immediately upon `\n` or `\r` (supporting interactive logs & terminal progress bars).
pub fn stream_redact<R: Read, W: Write>(
    reader: R,
    writer: W,
    redactor: &Redactor,
) -> io::Result<()> {
    stream_redact_with_chunk_size(reader, writer, redactor, STREAM_CHUNK_SIZE)
}

pub fn stream_redact_with_chunk_size<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    redactor: &Redactor,
    chunk_size: usize,
) -> io::Result<()> {
    let chunk_size = chunk_size.max(1);
    let keep_tail = redactor.max_secret_len().saturating_sub(1);
    let mut read_buf = vec![0u8; chunk_size];
    let mut pending: Vec<u8> = Vec::with_capacity(chunk_size + keep_tail);
    let mut out: Vec<u8> = Vec::with_capacity(chunk_size + 256);

    loop {
        let n = reader.read(&mut read_buf)?;
        if n == 0 {
            if !pending.is_empty() {
                out.clear();
                let consumed = redactor.redact_prefix(&pending, pending.len(), &mut out);
                pending.drain(..consumed);
                if !out.is_empty() {
                    writer.write_all(&out)?;
                    writer.flush()?;
                }
            }
            break;
        }

        pending.extend_from_slice(&read_buf[..n]);

        let delim_safe = if !redactor.has_line_break_rule() {
            pending
                .iter()
                .rposition(|&b| b == b'\n' || b == b'\r')
                .map(|pos| pos + 1)
                .unwrap_or(0)
        } else {
            0
        };
        let window_safe = pending.len().saturating_sub(keep_tail);
        let safe_limit = delim_safe.max(window_safe);

        if safe_limit > 0 {
            out.clear();
            let consumed = redactor.redact_prefix(&pending, safe_limit, &mut out);
            pending.drain(..consumed);
            if !out.is_empty() {
                writer.write_all(&out)?;
                writer.flush()?;
            }
        }
    }

    read_buf.zeroize();
    pending.zeroize();
    out.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[cfg(unix)]
    #[test]
    fn owned_vault_is_dropped_before_the_child_starts() {
        struct TrackedVault(VaultData, std::path::PathBuf);
        impl std::borrow::Borrow<VaultData> for TrackedVault {
            fn borrow(&self) -> &VaultData {
                &self.0
            }
        }
        impl Drop for TrackedVault {
            fn drop(&mut self) {
                std::fs::write(&self.1, b"").unwrap();
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("dropped");
        let command = [
            "/bin/test".into(),
            "-f".into(),
            marker.display().to_string(),
        ];
        let vault = TrackedVault(VaultData::new(), marker);
        assert_eq!(
            run_with_redaction(vault, &[], &[], true, &command).unwrap(),
            0
        );
    }

    #[test]
    fn test_encoded_variant_redaction() {
        let mut map = BTreeMap::new();
        let secret = "sk-abc+123/456=789_xyz";
        map.insert("MY_SECRET".to_string(), secret.to_string());
        let redactor = Redactor::from_env_map(&map);

        let b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let b64_lf = base64::engine::general_purpose::STANDARD.encode(format!("{secret}\n").as_bytes());
        let url_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.as_bytes());
        let url_enc = percent_encode(secret.as_bytes(), true);
        let hex_low = hex::encode(secret.as_bytes());
        let hex_up = hex::encode_upper(secret.as_bytes());

        for encoded in [secret, &b64, &b64_lf, &url_b64, &url_enc, &hex_low, &hex_up] {
            let line = format!("leak={encoded}!");
            let redacted = redactor.redact_str(&line);
            assert_eq!(redacted, "leak=[REDACTED:MY_SECRET]!", "failed for variant: {encoded}");
        }
    }

    #[test]
    fn test_stream_redact_cross_chunk_and_progress_bar() {
        let mut map = BTreeMap::new();
        let secret = "super_secret_chunk_boundary_key";
        map.insert("CHUNK_KEY".to_string(), secret.to_string());
        let redactor = Redactor::from_env_map(&map);

        let b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let input = format!(
            "Progress 10%\rProgress 50% {secret}\rDone {b64} end"
        );

        // Force tiny chunk sizes (1, 3, 7, 13 bytes) to split secrets across many chunk boundaries.
        for chunk_sz in [1, 3, 7, 13, 64] {
            let mut output = Vec::new();
            stream_redact_with_chunk_size(
                Cursor::new(input.as_bytes()),
                &mut output,
                &redactor,
                chunk_sz,
            )
            .unwrap();
            let text = String::from_utf8(output).unwrap();
            assert_eq!(
                text,
                "Progress 10%\rProgress 50% [REDACTED:CHUNK_KEY]\rDone [REDACTED:CHUNK_KEY] end",
                "failed for chunk_size={chunk_sz}"
            );
        }
    }

    #[test]
    fn test_stream_redact_long_newline_less_output_and_substring_priority() {
        let mut map = BTreeMap::new();
        map.insert("SHORT_KEY".to_string(), "abcdef".to_string());
        map.insert("LONG_KEY".to_string(), "abcdef123456".to_string());
        let redactor = Redactor::from_env_map(&map);

        // Construct > 10KB output with ZERO newlines and a LONG_KEY straddling the 4096 boundary.
        let mut input = "A".repeat(4092);
        input.push_str("abcdef123456"); // straddles 4092..4104
        input.push_str(&"B".repeat(4096));
        input.push_str("abcdef");
        input.push_str("C".repeat(100).as_str());

        let mut output = Vec::new();
        stream_redact_with_chunk_size(
            Cursor::new(input.as_bytes()),
            &mut output,
            &redactor,
            64,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("abcdef"));
        assert!(text.contains("[REDACTED:LONG_KEY]"));
        assert!(text.contains("[REDACTED:SHORT_KEY]"));
    }

    #[test]
    fn test_select_secrets_skips_metadata_only_for_all_and_preset_but_rejects_explicit_key() {
        use crate::vault::VaultEntry;

        let mut vault = VaultData::new();
        vault.entries.insert(
            "REAL_API_KEY".to_string(),
            VaultEntry::new_kv("sk-real-value-123".to_string(), Some("ai".into()), None),
        );
        vault.entries.insert(
            "AI_DASHBOARD_INFO".to_string(),
            VaultEntry::new_kv_with_meta(
                None,
                Some("ai".into()),
                Some("dev@example.com".into()),
                Some("https://platform.example.com".into()),
                Some("console login info".into()),
            ),
        );

        let all_selected = select_secrets(&vault, &[], &[], true).unwrap();
        assert_eq!(all_selected.len(), 1);
        assert!(all_selected.contains_key("REAL_API_KEY"));

        let preset_selected = select_secrets(&vault, &[], &["ai".to_string()], false).unwrap();
        assert_eq!(preset_selected.len(), 1);
        assert!(preset_selected.contains_key("REAL_API_KEY"));

        let err = select_secrets(&vault, &["AI_DASHBOARD_INFO".to_string()], &[], false)
            .unwrap_err();
        assert_eq!(err.code, "invalid_input");
    }

    #[test]
    fn test_vault_is_dropped_before_child_launch_in_run_and_exec() {
        use crate::vault::VaultEntry;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct TrackedVault {
            inner: VaultData,
            dropped: Arc<AtomicBool>,
            marker: Option<std::path::PathBuf>,
        }

        impl Borrow<VaultData> for TrackedVault {
            fn borrow(&self) -> &VaultData {
                &self.inner
            }
        }

        impl Drop for TrackedVault {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
                if let Some(ref p) = self.marker {
                    let _ = std::fs::write(p, b"dropped");
                }
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("vault-dropped.flag");

        let mut data = VaultData::new();
        data.entries.insert(
            "TEST_KEY".to_string(),
            VaultEntry::new_kv("secret-value-123456".to_string(), Some("ai".into()), None),
        );

        // 1. Prove `run_with_redaction` drops vault BEFORE child runs
        let dropped_run = Arc::new(AtomicBool::new(false));
        let tracked = TrackedVault {
            inner: data.clone(),
            dropped: Arc::clone(&dropped_run),
            marker: Some(marker.clone()),
        };
        #[cfg(unix)]
        let check_cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("test -f '{}'", marker.display()),
        ];
        #[cfg(windows)]
        let check_cmd = vec![
            "powershell.exe".to_string(),
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            format!("if (Test-Path '{}') {{ exit 0 }} else {{ exit 1 }}", marker.display()),
        ];
        let code = run_with_redaction(tracked, &["TEST_KEY".into()], &[], false, &check_cmd)
            .unwrap();
        assert_eq!(code, 0, "marker file must already exist when child starts");
        assert!(dropped_run.load(Ordering::SeqCst));

        // 2. Prove `exec_direct` drops vault BEFORE invoking exec/spawn (even when binary is missing)
        let dropped_exec = Arc::new(AtomicBool::new(false));
        let tracked_exec = TrackedVault {
            inner: data,
            dropped: Arc::clone(&dropped_exec),
            marker: None,
        };
        let err = exec_direct(
            tracked_exec,
            &["TEST_KEY".into()],
            &[],
            false,
            &["/nonexistent-allkey-exec-probe-binary".to_string()],
        )
        .unwrap_err();
        assert_eq!(err.code, "command_error");
        assert!(
            dropped_exec.load(Ordering::SeqCst),
            "vault must be dropped before exec/spawn attempt"
        );
    }
}
