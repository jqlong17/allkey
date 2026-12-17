use crate::error::{AppError, Result};
use crate::vault::{EntryKind, VaultData};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use zeroize::Zeroize;

pub const MIN_REDACT_LEN: usize = 6;

#[derive(Debug, Clone)]
pub struct RedactionRule {
    pub name: String,
    pub secret: String,
    pub replacement: String,
}

impl Drop for RedactionRule {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct Redactor {
    rules: Vec<RedactionRule>,
}

impl Redactor {
    pub fn from_env_map(secrets: &BTreeMap<String, String>) -> Self {
        let mut rules: Vec<RedactionRule> = secrets
            .iter()
            .filter(|(_, val)| val.len() >= MIN_REDACT_LEN)
            .map(|(name, val)| RedactionRule {
                name: name.clone(),
                secret: val.clone(),
                replacement: format!("[REDACTED:{name}]"),
            })
            .collect();
        // Longest secrets first so shorter substrings do not interfere with longer matches.
        rules.sort_by(|a, b| b.secret.len().cmp(&a.secret.len()).then(a.name.cmp(&b.name)));
        Self { rules }
    }

    pub fn redact_str(&self, input: &str) -> String {
        if self.rules.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut current = input.to_string();
        for rule in &self.rules {
            if current.contains(&rule.secret) {
                current = current.replace(&rule.secret, &rule.replacement);
            }
        }
        current
    }

    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if self.rules.is_empty() || input.is_empty() {
            return input.to_vec();
        }
        let lossy = String::from_utf8_lossy(input);
        let redacted = self.redact_str(&lossy);
        redacted.into_bytes()
    }
}

/// Collect KV entries matching `-k`, `--preset`, or `--all` from the decrypted vault.
pub fn select_secrets(
    vault: &VaultData,
    keys: &[String],
    presets: &[String],
    all: bool,
) -> Result<BTreeMap<String, String>> {
    let mut selected = BTreeMap::new();

    if all {
        for (name, entry) in &vault.entries {
            if entry.kind == EntryKind::Kv {
                if let Some(val) = &entry.value {
                    selected.insert(name.clone(), val.clone());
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
                    selected.insert(name.clone(), val.clone());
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
        if let Some(val) = &entry.value {
            selected.insert(key.clone(), val.clone());
        }
    }

    Ok(selected)
}

/// Execute a command with selected secrets injected into child env vars,
/// while streaming & redacting stdout and stderr in real time.
pub fn run_with_redaction(
    vault: &VaultData,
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

    let mut env_secrets = select_secrets(vault, keys, presets, all)?;
    let redactor = Arc::new(Redactor::from_env_map(&env_secrets));

    let mut cmd = Command::new(&command[0]);
    if command.len() > 1 {
        cmd.args(&command[1..]);
    }
    for (k, v) in &env_secrets {
        cmd.env(k, v);
    }
    // Zeroize local map values now that Command holds them
    for v in env_secrets.values_mut() {
        v.zeroize();
    }
    env_secrets.clear();

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        AppError::command(format!("Failed to spawn '{}': {e}", command[0]))
    })?;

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

fn stream_redact<R: Read, W: Write>(reader: R, mut writer: W, redactor: &Redactor) -> io::Result<()> {
    let mut buf_reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = buf_reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        let redacted = redactor.redact_bytes(&line);
        writer.write_all(&redacted)?;
        writer.flush()?;
    }
    Ok(())
}
