use crate::error::{AppError, Result};
use crate::presets::infer_preset_for_key;
use crate::vault::{validate_entry_name, EntryKind, VaultData, VaultEntry};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::{Zeroize, Zeroizing};

/// Internal parsed candidate (holds plaintext in memory until encrypted; zeroized on drop).
#[derive(Debug, Clone)]
pub struct ParsedNoteSecret {
    pub name: String,
    pub preset: Option<String>,
    pub note: Option<String>,
    pub value: String,
    pub line_number: usize,
}

impl Drop for ParsedNoteSecret {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Strictly masked preview item — NEVER contains full plaintext secret.
#[derive(Debug, Clone, Serialize)]
pub struct MaskedNoteItem {
    pub name: String,
    pub preset: String,
    pub masked_value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub line_number: usize,
}

impl ParsedNoteSecret {
    pub fn to_masked(&self) -> MaskedNoteItem {
        MaskedNoteItem {
            name: self.name.clone(),
            preset: self
                .preset
                .clone()
                .unwrap_or_else(|| "custom".to_string()),
            masked_value: mask_secret(&self.value),
            note: self.note.clone(),
            line_number: self.line_number,
        }
    }
}

/// Produce a safe, zero-leak masked display string (e.g. `sk-p****...****9a`).
pub fn mask_secret(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    let len = chars.len();
    if len <= 6 {
        return "******".to_string();
    }
    if len < 12 {
        let prefix: String = chars[..2].iter().collect();
        let suffix: String = chars[len - 2..].iter().collect();
        return format!("{prefix}****{suffix}");
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[len - 2..].iter().collect();
    format!("{prefix}****...****{suffix}")
}

/// 100% pure local offline smart parser for messy Apple Notes / scratchpads.
/// Never performs network requests or external LLM calls.
pub fn parse_notes_text(raw: &str, existing_vault: Option<&VaultData>) -> Vec<ParsedNoteSecret> {
    struct RawHit {
        base_name: String,
        preset: Option<String>,
        note: Option<String>,
        value: String,
        line_number: usize,
    }

    let mut hits: Vec<RawHit> = Vec::new();
    let mut seen_values: HashSet<String> = HashSet::new();
    let mut pending_label: Option<String> = None;
    let mut pending_is_strong_heading = false;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            // Allow a markdown heading naming a specific provider to survive a single blank line;
            // clear ordinary context lines so unrelated sections do not bleed across paragraphs.
            if pending_is_strong_heading {
                pending_is_strong_heading = false;
            } else {
                pending_label = None;
            }
            continue;
        }

        if is_divider_line(trimmed) {
            pending_label = None;
            pending_is_strong_heading = false;
            continue;
        }

        let cleaned = strip_list_prefix(trimmed);
        if cleaned.is_empty() {
            continue;
        }

        // Strategy 1: Explicit `export KEY=VALUE` or `KEY=VALUE`
        if let Some((key, val, inline_note)) = try_parse_env_assignment(cleaned) {
            if !seen_values.contains(&val) {
                seen_values.insert(val.clone());
                let preset = infer_preset_extended(&key, &val, inline_note.as_deref());
                let note = combine_notes(pending_label.as_deref(), inline_note.as_deref(), &val);
                hits.push(RawHit {
                    base_name: key,
                    preset,
                    note,
                    value: val,
                    line_number: line_no,
                });
            }
            pending_label = None;
            pending_is_strong_heading = false;
            continue;
        }

        // Strategy 2: Label + separator (`:` / `：` / `=`) + value
        if let Some((label, val, extra_note)) = try_parse_label_separator(cleaned) {
            if !seen_values.contains(&val) {
                seen_values.insert(val.clone());
                let ctx = merge_context(pending_label.as_deref(), &label, extra_note.as_deref());
                let (base_name, preset) = infer_name_and_preset(&val, &ctx, Some(&label));
                let note = sanitize_note(&ctx, &val);
                hits.push(RawHit {
                    base_name,
                    preset,
                    note,
                    value: val,
                    line_number: line_no,
                });
            }
            pending_label = None;
            pending_is_strong_heading = false;
            continue;
        }

        // Strategy 3: Space-separated `<label> <token>` (e.g. `cloudflare部署 cfut_zzz`, `gemini AIzaSy...`)
        if let Some((label, val)) = try_parse_space_separated(cleaned) {
            if !seen_values.contains(&val) {
                seen_values.insert(val.clone());
                let ctx = merge_context(pending_label.as_deref(), &label, None);
                let (base_name, preset) = infer_name_and_preset(&val, &ctx, Some(&label));
                let note = sanitize_note(&ctx, &val);
                hits.push(RawHit {
                    base_name,
                    preset,
                    note,
                    value: val,
                    line_number: line_no,
                });
            }
            pending_label = None;
            pending_is_strong_heading = false;
            continue;
        }

        // Strategy 4: Standalone token on its own line (optionally described by previous heading line)
        let candidate_token = strip_token_wrappers(cleaned);
        if is_standalone_token_candidate(candidate_token, pending_label.as_deref()) {
            let val = candidate_token.to_string();
            if !seen_values.contains(&val) {
                seen_values.insert(val.clone());
                let ctx = pending_label.clone().unwrap_or_default();
                let (base_name, preset) = infer_name_and_preset(&val, &ctx, pending_label.as_deref());
                let note = sanitize_note(&ctx, &val);
                hits.push(RawHit {
                    base_name,
                    preset,
                    note,
                    value: val,
                    line_number: line_no,
                });
            }
            pending_label = None;
            pending_is_strong_heading = false;
            continue;
        }

        // Otherwise treat this line as a heading / context label for the following line.
        let is_md_heading = trimmed.starts_with('#');
        let heading = clean_heading_text(cleaned);
        if !heading.is_empty() && heading.chars().count() <= 80 {
            pending_is_strong_heading = is_md_heading && has_service_hint(&heading);
            pending_label = Some(heading);
        } else {
            pending_label = None;
            pending_is_strong_heading = false;
        }
    }

    // Resolve final unique names (auto-numbering duplicates: OPENAI_API_KEY, OPENAI_API_KEY_2, ...)
    let mut used_names: HashSet<String> = HashSet::new();
    let mut existing_value_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut existing_occupied: BTreeMap<String, String> = BTreeMap::new();

    if let Some(vault) = existing_vault {
        for (k, entry) in &vault.entries {
            if entry.kind == EntryKind::Kv {
                if let Some(v) = entry.value.as_ref() {
                    existing_value_to_name
                        .entry(v.clone())
                        .or_insert_with(|| k.clone());
                    existing_occupied.insert(k.clone(), v.clone());
                }
            } else {
                existing_occupied.insert(k.clone(), String::new());
            }
        }
    }

    let mut out = Vec::with_capacity(hits.len());
    for hit in hits {
        let base = sanitize_valid_key_name(&hit.base_name);

        // Idempotent reuse if exact same secret already exists in vault
        let final_name = if let Some(prev_name) = existing_value_to_name.get(&hit.value) {
            if !used_names.contains(prev_name) {
                prev_name.clone()
            } else {
                allocate_unique_name(&base, &hit.value, &used_names, &existing_occupied)
            }
        } else {
            allocate_unique_name(&base, &hit.value, &used_names, &existing_occupied)
        };

        used_names.insert(final_name.clone());
        out.push(ParsedNoteSecret {
            name: final_name,
            preset: hit.preset,
            note: hit.note,
            value: hit.value,
            line_number: hit.line_number,
        });
    }

    out
}

fn allocate_unique_name(
    base: &str,
    value: &str,
    used_in_batch: &HashSet<String>,
    existing_occupied: &BTreeMap<String, String>,
) -> String {
    let is_available = |candidate: &str| -> bool {
        if used_in_batch.contains(candidate) {
            return false;
        }
        if let Some(existing_val) = existing_occupied.get(candidate) {
            if existing_val != value {
                return false;
            }
        }
        true
    };

    if is_available(base) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{base}_{n}");
        if is_available(&cand) {
            return cand;
        }
        n += 1;
    }
}

pub fn apply_parsed_notes_to_vault(vault: &mut VaultData, items: &[ParsedNoteSecret]) {
    for item in items {
        let entry = VaultEntry::new_kv(item.value.clone(), item.preset.clone(), item.note.clone());
        vault.entries.insert(item.name.clone(), entry);
    }
}

// ---------------------------------------------------------------------------
// Input Sources (Clipboard, File, Stdin, Interactive TTY Multi-line)
// ---------------------------------------------------------------------------

pub fn read_clipboard_text() -> Result<Zeroizing<String>> {
    if let Ok(test_file) = std::env::var("ALLKEY_TEST_CLIPBOARD_FILE") {
        if !test_file.trim().is_empty() {
            let content = fs::read_to_string(&test_file).map_err(|e| {
                AppError::io(&format!("Failed reading test clipboard file {test_file}"), e)
            })?;
            return Ok(Zeroizing::new(content));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("pbpaste")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| AppError::command(format!("Failed invoking pbpaste: {e}")))?;
        if !out.status.success() {
            return Err(AppError::command("pbpaste failed to read macOS clipboard"));
        }
        let s = String::from_utf8(out.stdout)
            .map_err(|_| AppError::invalid_input("Clipboard does not contain valid UTF-8 text"))?;
        return Ok(Zeroizing::new(s));
    }

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-Clipboard -Raw",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| AppError::command(format!("Failed invoking PowerShell Get-Clipboard: {e}")))?;
        if !out.status.success() {
            return Err(AppError::command("PowerShell Get-Clipboard failed"));
        }
        let s = String::from_utf8(out.stdout)
            .map_err(|_| AppError::invalid_input("Clipboard does not contain valid UTF-8 text"))?;
        return Ok(Zeroizing::new(s));
    }

    #[cfg(target_os = "linux")]
    {
        let candidates: &[(&str, &[&str])] = if std::env::var("WAYLAND_DISPLAY").is_ok() {
            &[
                ("wl-paste", &["--no-newline"]),
                ("xclip", &["-o", "-selection", "clipboard"]),
                ("xsel", &["--clipboard", "--output"]),
            ]
        } else {
            &[
                ("xclip", &["-o", "-selection", "clipboard"]),
                ("xsel", &["--clipboard", "--output"]),
                ("wl-paste", &["--no-newline"]),
            ]
        };

        for (bin, args) in candidates {
            if let Ok(out) = Command::new(bin).args(*args).stdin(Stdio::null()).output() {
                if out.status.success() {
                    let s = String::from_utf8(out.stdout).map_err(|_| {
                        AppError::invalid_input("Clipboard does not contain valid UTF-8 text")
                    })?;
                    return Ok(Zeroizing::new(s));
                }
            }
        }
        Err(AppError::command(
            "Unable to read Linux clipboard. Install `wl-clipboard` (Wayland) or `xclip`/`xsel` (X11), or pipe via `--stdin` / `--file`.",
        ))
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Err(AppError::command(
            "Clipboard reading is not supported on this OS; use --stdin or --file instead.",
        ))
    }
}

pub fn clear_clipboard() -> Result<()> {
    if let Ok(test_file) = std::env::var("ALLKEY_TEST_CLIPBOARD_FILE") {
        if !test_file.trim().is_empty() {
            fs::write(&test_file, b"").map_err(|e| {
                AppError::io(&format!("Failed clearing test clipboard file {test_file}"), e)
            })?;
            return Ok(());
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| AppError::command(format!("Failed invoking pbcopy: {e}")))?;
        drop(child.stdin.take());
        let status = child
            .wait()
            .map_err(|e| AppError::command(format!("Failed waiting on pbcopy: {e}")))?;
        if status.success() {
            return Ok(());
        }
        return Err(AppError::command("pbcopy failed to clear clipboard"));
    }

    #[cfg(target_os = "windows")]
    {
        let status = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Set-Clipboard -Value ''",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| AppError::command(format!("Failed clearing Windows clipboard: {e}")))?;
        if status.success() {
            return Ok(());
        }
        return Err(AppError::command("Set-Clipboard failed"));
    }

    #[cfg(target_os = "linux")]
    {
        if std::env::var("WAYLAND_DISPLAY").is_ok() {
            if let Ok(status) = Command::new("wl-copy")
                .arg("--clear")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                if status.success() {
                    return Ok(());
                }
            }
        }
        for (bin, args) in [
            ("xclip", &["-i", "-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--clear"][..]),
            ("wl-copy", &["--clear"][..]),
        ] {
            if let Ok(mut child) = Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                drop(child.stdin.take());
                if let Ok(status) = child.wait() {
                    if status.success() {
                        return Ok(());
                    }
                }
            }
        }
        Err(AppError::command("Unable to clear Linux clipboard"))
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(())
    }
}

pub fn read_notes_from_stdin() -> Result<Zeroizing<String>> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| AppError::io("Failed reading notes from stdin", e))?;
    Ok(Zeroizing::new(buf))
}

pub fn read_notes_interactive_tty() -> Result<Zeroizing<String>> {
    let mut stderr = io::stderr();
    writeln!(
        stderr,
        "Paste your notes below (100% local offline parsing; press Ctrl+D or enter two blank lines to finish):"
    )
    .map_err(|e| AppError::io("Failed writing prompt", e))?;
    stderr.flush().ok();

    let stdin = io::stdin();
    let mut lines = Vec::new();
    let mut empty_streak = 0usize;
    let mut saw_content = false;

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| AppError::io("Failed reading interactive notes", e))?;
        if line.trim().is_empty() {
            if saw_content {
                empty_streak += 1;
                if empty_streak >= 2 {
                    break;
                }
            }
            lines.push(line);
        } else {
            saw_content = true;
            empty_streak = 0;
            lines.push(line);
        }
    }
    Ok(Zeroizing::new(lines.join("\n")))
}

pub fn read_notes_from_file(path: &Path) -> Result<Zeroizing<String>> {
    let raw = fs::read_to_string(path)
        .map_err(|e| AppError::io(&format!("Failed reading notes file {}", path.display()), e))?;
    Ok(Zeroizing::new(raw))
}

/// Confirm importing parsed secrets on an interactive terminal (`[Y/n]`, default Yes).
pub fn confirm_notes_import_interactive(count: usize) -> Result<bool> {
    let mut stderr = io::stderr();
    write!(
        stderr,
        "Encrypt and import {count} secret(s) into vault.age? [Y/n]: "
    )
    .map_err(|e| AppError::io("Failed writing confirmation prompt", e))?;
    stderr.flush().ok();

    let mut answer = String::new();
    if io::stdin().is_terminal() {
        io::stdin()
            .lock()
            .read_line(&mut answer)
            .map_err(|e| AppError::io("Failed reading confirmation", e))?;
    } else {
        #[cfg(unix)]
        {
            let tty = fs::File::open("/dev/tty").map_err(|_| {
                AppError::new(
                    "confirmation_required",
                    "Non-interactive input detected. Re-run with `--yes` to import or `--dry-run` to preview.",
                )
            })?;
            let mut reader = io::BufReader::new(tty);
            reader
                .read_line(&mut answer)
                .map_err(|e| AppError::io("Failed reading confirmation from /dev/tty", e))?;
        }
        #[cfg(not(unix))]
        {
            return Err(AppError::new(
                "confirmation_required",
                "Non-interactive input detected. Re-run with `--yes` to import or `--dry-run` to preview.",
            ));
        }
    }

    let ans = answer.trim().to_ascii_lowercase();
    Ok(ans.is_empty() || ans == "y" || ans == "yes")
}

pub fn print_masked_preview_table(items: &[MaskedNoteItem]) {
    println!(
        "{:<24} {:<11} {:<20} {}",
        "NAME", "PRESET", "MASKED", "NOTE"
    );
    println!("{}", "-".repeat(78));
    for item in items {
        println!(
            "{:<24} {:<11} {:<20} {}",
            item.name,
            item.preset,
            item.masked_value,
            item.note.as_deref().unwrap_or("")
        );
    }
}

// ---------------------------------------------------------------------------
// Parsing Helpers (Zero Regex, Pure Rust, 100% Offline)
// ---------------------------------------------------------------------------

fn is_divider_line(line: &str) -> bool {
    line.len() >= 3
        && line
            .chars()
            .all(|c| matches!(c, '-' | '=' | '*' | '_' | '—' | '─' | '~' | ' '))
}

fn strip_list_prefix(line: &str) -> &str {
    let mut s = line.trim();
    // Strip markdown checkboxes or bullets
    for prefix in ["- [ ] ", "- [x] ", "- [X] ", "- ", "* ", "• ", "· ", "> "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_start();
            break;
        }
    }
    // Strip numbered lists like `1. ` or `2) ` or `1、`
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() && i < 3 {
        i += 1;
    }
    if i > 0 && i < bytes.len() {
        let rest = &s[i..];
        if let Some(after) = rest
            .strip_prefix(". ")
            .or_else(|| rest.strip_prefix(") "))
            .or_else(|| rest.strip_prefix("、"))
            .or_else(|| rest.strip_prefix("．"))
        {
            s = after.trim_start();
        }
    }
    s
}

fn clean_heading_text(line: &str) -> String {
    let s = line
        .trim()
        .trim_start_matches('#')
        .trim()
        .trim_matches(|c| matches!(c, '【' | '】' | '[' | ']' | '*' | ':' | '：' | ' '));
    s.to_string()
}

fn strip_token_wrappers(token: &str) -> &str {
    let mut s = token.trim();
    loop {
        let prev = s;
        s = s.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';' | '，' | '。' | '；'));
        if s.starts_with('(') && s.ends_with(')') && s.len() > 2 {
            s = &s[1..s.len() - 1];
        }
        if s.starts_with('[') && s.ends_with(']') && s.len() > 2 {
            s = &s[1..s.len() - 1];
        }
        if s == prev {
            break;
        }
    }
    s
}

fn try_parse_env_assignment(line: &str) -> Option<(String, String, Option<String>)> {
    let rest = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
    let (lhs, rhs) = rest.split_once('=')?;
    let key = lhs.trim();
    if !is_env_var_name(key) {
        return None;
    }
    let (val, comment) = extract_assignment_value(rhs.trim())?;
    if val.len() < 4 || is_placeholder_value(&val) {
        return None;
    }
    Some((key.to_string(), val, comment))
}

fn is_env_var_name(s: &str) -> bool {
    if s.len() < 3 || s.len() > 96 {
        return false;
    }
    let mut has_upper = false;
    for (idx, c) in s.chars().enumerate() {
        if idx == 0 && !c.is_ascii_uppercase() {
            return false;
        }
        if c.is_ascii_uppercase() {
            has_upper = true;
        } else if !c.is_ascii_digit() && c != '_' {
            return false;
        }
    }
    has_upper && (s.contains('_') || matches!(s, "OPENAI" | "ANTHROPIC" | "GEMINI" | "DEEPSEEK" | "GITHUB" | "RESEND" | "CLOUDFLARE"))
}

fn extract_assignment_value(rhs: &str) -> Option<(String, Option<String>)> {
    if rhs.is_empty() {
        return None;
    }
    for quote in ['"', '\'', '`'] {
        if let Some(after_open) = rhs.strip_prefix(quote) {
            if let Some(end_idx) = after_open.find(quote) {
                let val = after_open[..end_idx].trim().to_string();
                let tail = after_open[end_idx + quote.len_utf8()..].trim();
                let comment = tail
                    .strip_prefix('#')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty());
                return if val.is_empty() { None } else { Some((val, comment)) };
            }
        }
    }
    // Unquoted value: split off optional trailing ` # comment`
    if let Some((v, c)) = rhs.split_once(" #") {
        let val = strip_token_wrappers(v.trim()).to_string();
        let comment = Some(c.trim().to_string()).filter(|s| !s.is_empty());
        return if val.is_empty() { None } else { Some((val, comment)) };
    }
    let val = strip_token_wrappers(rhs).to_string();
    if val.is_empty() || val.contains(char::is_whitespace) {
        return None;
    }
    Some((val, None))
}

fn find_label_separator(line: &str) -> Option<(usize, usize)> {
    // Do not split if the line itself starts with a URL or a Telegram bot token
    if line.starts_with("http://") || line.starts_with("https://") || is_telegram_bot_token(line) {
        return None;
    }
    for (idx, ch) in line.char_indices() {
        match ch {
            '：' | '=' => return Some((idx, ch.len_utf8())),
            ':' => {
                // Skip `http://` or `https://`
                if line[idx..].starts_with("://") {
                    continue;
                }
                // Skip Telegram bot token `<digits>:<token>` if preceding token is purely digits
                let before = line[..idx].trim_end();
                let last_word = before.rsplit(char::is_whitespace).next().unwrap_or("");
                if last_word.len() >= 7 && last_word.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                return Some((idx, 1));
            }
            _ => {}
        }
    }
    None
}

fn try_parse_label_separator(line: &str) -> Option<(String, String, Option<String>)> {
    let (sep_idx, sep_len) = find_label_separator(line)?;
    let label = line[..sep_idx].trim();
    let rhs = line[sep_idx + sep_len..].trim();
    if label.is_empty() || rhs.is_empty() {
        return None;
    }

    // Try extracting the token from rhs (rhs might be `"sk-..." (备注)` or just `sk-...`)
    let (val, extra_note) = extract_rhs_secret_token(rhs, label)?;
    if is_placeholder_value(&val) {
        return None;
    }
    Some((label.to_string(), val, extra_note))
}

fn extract_rhs_secret_token(rhs: &str, label: &str) -> Option<(String, Option<String>)> {
    // Quoted rhs first
    if let Some((v, c)) = extract_assignment_value(rhs) {
        if looks_like_known_secret(&v) || (has_credential_or_service_hint(label) && looks_like_generic_secret(&v, label)) {
            return Some((v, c));
        }
    }

    // Split whitespace tokens and look for a strong secret token first
    let parts: Vec<&str> = rhs.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }

    for (i, part) in parts.iter().enumerate() {
        let cleaned = strip_token_wrappers(part);
        if looks_like_known_secret(cleaned) {
            let extra = parts
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, p)| *p)
                .collect::<Vec<_>>()
                .join(" ");
            let extra_opt = if extra.is_empty() { None } else { Some(extra) };
            return Some((cleaned.to_string(), extra_opt));
        }
    }

    // Otherwise check first token if label strongly indicates a secret/URL/credential
    let first = strip_token_wrappers(parts[0]);
    if has_credential_or_service_hint(label) && looks_like_generic_secret(first, label) {
        let extra = parts[1..].join(" ");
        let extra_opt = if extra.is_empty() { None } else { Some(extra) };
        return Some((first.to_string(), extra_opt));
    }

    None
}

fn try_parse_space_separated(line: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }

    // Look for a strong known secret token in the line
    for (i, part) in parts.iter().enumerate() {
        let cleaned = strip_token_wrappers(part);
        if looks_like_known_secret(cleaned) && !is_placeholder_value(cleaned) {
            let label = parts
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, p)| *p)
                .collect::<Vec<_>>()
                .join(" ");
            if !label.is_empty() {
                return Some((label, cleaned.to_string()));
            }
        }
    }

    // Also allow `<label> <url>` if label mentions clash/订阅/webhook/proxy
    if let Some((last, rest)) = parts.split_last() {
        let cleaned = strip_token_wrappers(last);
        let label = rest.join(" ");
        if (cleaned.starts_with("https://") || cleaned.starts_with("http://"))
            && has_url_secret_hint(&label)
            && !is_placeholder_value(cleaned)
        {
            return Some((label, cleaned.to_string()));
        }
    }

    None
}

fn is_standalone_token_candidate(token: &str, pending_label: Option<&str>) -> bool {
    if token.is_empty() || token.contains(char::is_whitespace) || is_placeholder_value(token) {
        return false;
    }
    if looks_like_known_secret(token) {
        return true;
    }
    if let Some(label) = pending_label {
        if has_credential_or_service_hint(label) && looks_like_generic_secret(token, label) {
            // Avoid mistaking a second English word heading for a secret unless it has digits/symbols or URL
            let has_digit = token.chars().any(|c| c.is_ascii_digit());
            let is_url = token.starts_with("https://") || token.starts_with("http://");
            if is_url || (token.len() >= 12 && has_digit) {
                return true;
            }
        }
    }
    false
}

/// Strong pattern matcher for recognizable API keys, tokens, and bot webhooks (zero regex).
pub fn looks_like_known_secret(tok: &str) -> bool {
    if tok.len() < 12 || !tok.is_ascii() || tok.contains(char::is_whitespace) {
        return false;
    }
    if tok.starts_with("sk-ant-")
        || tok.starts_with("sk-proj-")
        || tok.starts_with("sk-or-")
        || tok.starts_with("sk-svcacct-")
        || (tok.starts_with("sk-") && tok.len() >= 16)
        || (tok.starts_with("sk_live_") && tok.len() >= 16)
        || (tok.starts_with("rk_live_") && tok.len() >= 16)
        || (tok.starts_with("AIzaSy") && tok.len() >= 20)
        || (tok.starts_with("ghp_") && tok.len() >= 16)
        || (tok.starts_with("gho_") && tok.len() >= 16)
        || (tok.starts_with("ghu_") && tok.len() >= 16)
        || (tok.starts_with("ghs_") && tok.len() >= 16)
        || (tok.starts_with("github_pat_") && tok.len() >= 20)
        || (tok.starts_with("cfut_") && tok.len() >= 14)
        || (tok.starts_with("cfat_") && tok.len() >= 14)
        || (tok.starts_with("re_") && tok.len() >= 14 && tok[3..].chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        || (tok.starts_with("npm_") && tok.len() >= 16)
        || (tok.starts_with("pypi-") && tok.len() >= 16)
        || (tok.starts_with("hf_") && tok.len() >= 16)
        || (tok.starts_with("tskey-") && tok.len() >= 16)
        || (tok.starts_with("gsk_") && tok.len() >= 16)
        || (tok.starts_with("xai-") && tok.len() >= 16)
        || tok.starts_with("https://open.feishu.cn/open-apis/bot/")
        || tok.starts_with("https://qyapi.weixin.qq.com/cgi-bin/webhook/")
    {
        return true;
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

fn looks_like_generic_secret(tok: &str, label: &str) -> bool {
    if tok.len() < 8 || !tok.is_ascii() || tok.contains(char::is_whitespace) {
        return false;
    }
    if tok.starts_with("https://") || tok.starts_with("http://") {
        return has_url_secret_hint(label) || tok.contains("token") || tok.contains("key=") || tok.contains("hook");
    }
    // Reject obvious non-secret English words
    let lower = tok.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "none" | "null" | "todo" | "tbd" | "expired" | "pending" | "disabled" | "enabled" | "true" | "false"
    ) {
        return false;
    }
    // Must contain only valid token characters
    tok.chars()
        .all(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>' | '"' | '\''))
}

fn is_placeholder_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.contains("your_")
        || lower.contains("your-")
        || lower.contains("xxxx")
        || lower == "xxx"
        || lower.ends_with("-xxx")
        || lower.ends_with("_xxx")
        || lower == "..."
        || (val.starts_with('<') && val.ends_with('>'))
}

fn has_url_secret_hint(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    lower.contains("clash")
        || lower.contains("mihomo")
        || lower.contains("sub")
        || lower.contains("proxy")
        || lower.contains("webhook")
        || lower.contains("feishu")
        || lower.contains("wecom")
        || label.contains("订阅")
        || label.contains("机场")
        || label.contains("代理")
        || label.contains("飞书")
        || label.contains("企微")
}

fn has_service_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let ascii_hints = [
        "openai", "chatgpt", "codex", "anthropic", "claude", "gemini", "deepseek",
        "openrouter", "silicon", "dashscope", "qwen", "moonshot", "kimi", "zhipu",
        "minimax", "groq", "xai", "grok", "github", "cloudflare", "wrangler",
        "resend", "smtp", "feishu", "wecom", "telegram", "npm", "pypi", "hugging",
        "tailscale", "clash", "mihomo", "proxy", "stripe", "vercel", "supabase",
        "apple", "asc",
    ];
    if ascii_hints.iter().any(|h| lower.contains(h)) {
        return true;
    }
    let zh_hints = [
        "深度求索", "硅基", "通义", "千问", "月之暗面", "智谱", "飞书", "企微",
        "发信", "订阅", "机场", "代理", "部署",
    ];
    zh_hints.iter().any(|h| text.contains(h))
}

fn has_credential_or_service_hint(text: &str) -> bool {
    if has_service_hint(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    let cred_ascii = ["key", "token", "secret", "pass", "pwd", "auth", "webhook", "account", "issuer"];
    if cred_ascii.iter().any(|h| lower.contains(h)) {
        return true;
    }
    let cred_zh = ["密钥", "令牌", "密码", "账号", "接口"];
    cred_zh.iter().any(|h| text.contains(h))
}

fn infer_preset_extended(key: &str, val: &str, ctx: Option<&str>) -> Option<String> {
    if let Some(p) = infer_preset_for_key(key) {
        return Some(p.to_string());
    }
    let upper = key.to_ascii_uppercase();
    if upper.contains("OPENAI")
        || upper.contains("ANTHROPIC")
        || upper.contains("CLAUDE")
        || upper.contains("GEMINI")
        || upper.contains("DEEPSEEK")
        || upper.contains("OPENROUTER")
        || upper.contains("SILICONFLOW")
        || upper.contains("DASHSCOPE")
        || upper.contains("MOONSHOT")
        || upper.contains("GROQ")
        || upper.contains("XAI")
        || upper.contains("ZHIPU")
        || upper.contains("MINIMAX")
    {
        return Some("ai".to_string());
    }
    if upper.contains("RESEND")
        || upper.contains("SMTP")
        || upper.contains("FEISHU")
        || upper.contains("WECOM")
        || upper.contains("TELEGRAM")
    {
        return Some("email".to_string());
    }
    if upper.contains("NPM") || upper.contains("PYPI") || upper.starts_with("HF_") {
        return Some("pkg".to_string());
    }
    let (_, from_tok) = infer_name_and_preset(val, ctx.unwrap_or(""), None);
    from_tok
}

fn infer_name_and_preset(
    val: &str,
    ctx: &str,
    direct_label: Option<&str>,
) -> (String, Option<String>) {
    // 1. Unambiguous token prefixes
    if val.starts_with("sk-ant-") {
        return ("ANTHROPIC_API_KEY".to_string(), Some("ai".to_string()));
    }
    if val.starts_with("sk-or-") {
        return ("OPENROUTER_API_KEY".to_string(), Some("ai".to_string()));
    }
    if val.starts_with("sk-proj-") || val.starts_with("sk-svcacct-") {
        return ("OPENAI_API_KEY".to_string(), Some("ai".to_string()));
    }
    if val.starts_with("AIzaSy") {
        return ("GEMINI_API_KEY".to_string(), Some("ai".to_string()));
    }
    if val.starts_with("ghp_")
        || val.starts_with("gho_")
        || val.starts_with("ghu_")
        || val.starts_with("ghs_")
        || val.starts_with("github_pat_")
    {
        return ("GITHUB_TOKEN".to_string(), Some("github".to_string()));
    }
    if val.starts_with("cfut_") || val.starts_with("cfat_") {
        return ("CLOUDFLARE_API_TOKEN".to_string(), Some("cloudflare".to_string()));
    }
    if val.starts_with("re_") && val.len() >= 14 {
        return ("RESEND_API_KEY".to_string(), Some("email".to_string()));
    }
    if val.starts_with("npm_") {
        return ("NPM_TOKEN".to_string(), Some("pkg".to_string()));
    }
    if val.starts_with("pypi-") {
        return ("PYPI_TOKEN".to_string(), Some("pkg".to_string()));
    }
    if val.starts_with("hf_") {
        return ("HF_TOKEN".to_string(), Some("pkg".to_string()));
    }
    if val.starts_with("tskey-") {
        return ("TS_AUTHKEY".to_string(), Some("vpn".to_string()));
    }
    if val.starts_with("gsk_") {
        return ("GROQ_API_KEY".to_string(), Some("ai".to_string()));
    }
    if val.starts_with("xai-") {
        return ("XAI_API_KEY".to_string(), Some("ai".to_string()));
    }
    if val.starts_with("https://open.feishu.cn/open-apis/bot/") {
        return ("FEISHU_WEBHOOK_URL".to_string(), Some("email".to_string()));
    }
    if val.starts_with("https://qyapi.weixin.qq.com/cgi-bin/webhook/") {
        return ("WECOM_WEBHOOK_URL".to_string(), Some("email".to_string()));
    }
    if is_telegram_bot_token(val) {
        return ("TELEGRAM_BOT_TOKEN".to_string(), Some("email".to_string()));
    }

    let lower = ctx.to_ascii_lowercase();

    // 2. Context-disambiguated services (including generic `sk-...`)
    if lower.contains("deepseek") || ctx.contains("深度求索") {
        return ("DEEPSEEK_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("silicon") || ctx.contains("硅基") {
        return ("SILICONFLOW_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("dashscope")
        || lower.contains("qwen")
        || ctx.contains("通义")
        || ctx.contains("千问")
        || ctx.contains("阿里")
    {
        return ("DASHSCOPE_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("moonshot") || lower.contains("kimi") || ctx.contains("月之暗面") {
        return ("MOONSHOT_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("anthropic") || lower.contains("claude") {
        return ("ANTHROPIC_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("openrouter") {
        return ("OPENROUTER_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("gemini") {
        return ("GEMINI_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("zhipu") || lower.contains("glm") || ctx.contains("智谱") {
        return ("ZHIPU_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("minimax") {
        return ("MINIMAX_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("openai") || lower.contains("chatgpt") || lower.contains("codex") {
        return ("OPENAI_API_KEY".to_string(), Some("ai".to_string()));
    }
    if val.starts_with("sk-") {
        return ("OPENAI_API_KEY".to_string(), Some("ai".to_string()));
    }
    if lower.contains("cloudflare") || lower.contains("wrangler") || lower.starts_with("cf") {
        if lower.contains("account") || ctx.contains("账号") {
            return ("CLOUDFLARE_ACCOUNT_ID".to_string(), Some("cloudflare".to_string()));
        }
        if lower.contains("tunnel") || ctx.contains("隧道") {
            return ("CLOUDFLARE_TUNNEL_TOKEN".to_string(), Some("cloudflare".to_string()));
        }
        return ("CLOUDFLARE_API_TOKEN".to_string(), Some("cloudflare".to_string()));
    }
    if lower.contains("github") || lower.starts_with("gh ") || lower == "gh" {
        return ("GITHUB_TOKEN".to_string(), Some("github".to_string()));
    }
    if lower.contains("resend") {
        return ("RESEND_API_KEY".to_string(), Some("email".to_string()));
    }
    if lower.contains("feishu") || ctx.contains("飞书") {
        return ("FEISHU_WEBHOOK_URL".to_string(), Some("email".to_string()));
    }
    if lower.contains("wecom") || ctx.contains("企微") || ctx.contains("企业微信") {
        return ("WECOM_WEBHOOK_URL".to_string(), Some("email".to_string()));
    }
    if lower.contains("telegram") || lower.contains("tg") {
        return ("TELEGRAM_BOT_TOKEN".to_string(), Some("email".to_string()));
    }
    if lower.contains("smtp") {
        if lower.contains("pass") || lower.contains("pwd") || ctx.contains("密码") {
            return ("SMTP_PASS".to_string(), Some("email".to_string()));
        }
        if lower.contains("user") || ctx.contains("用户") {
            return ("SMTP_USER".to_string(), Some("email".to_string()));
        }
        return ("SMTP_HOST".to_string(), Some("email".to_string()));
    }
    if lower.contains("npm") {
        return ("NPM_TOKEN".to_string(), Some("pkg".to_string()));
    }
    if lower.contains("pypi") {
        return ("PYPI_TOKEN".to_string(), Some("pkg".to_string()));
    }
    if lower.contains("hugging") || lower == "hf" || lower.contains("hf ") {
        return ("HF_TOKEN".to_string(), Some("pkg".to_string()));
    }
    if lower.contains("tailscale") {
        return ("TS_AUTHKEY".to_string(), Some("vpn".to_string()));
    }
    if lower.contains("clash")
        || lower.contains("mihomo")
        || ctx.contains("机场")
        || ctx.contains("订阅")
    {
        return ("CLASH_SUB_URL".to_string(), Some("proxy".to_string()));
    }
    if lower.contains("proxy") || ctx.contains("代理") {
        return ("HTTPS_PROXY".to_string(), Some("proxy".to_string()));
    }
    if lower.contains("asc") || lower.contains("app store") {
        if lower.contains("issuer") {
            return ("ASC_ISSUER_ID".to_string(), Some("apple-dev".to_string()));
        }
        return ("ASC_KEY_ID".to_string(), Some("apple-dev".to_string()));
    }

    // 3. Fallback: derive ASCII uppercase key name from direct label if possible
    if let Some(lbl) = direct_label {
        let derived = derive_key_from_label(lbl);
        if !derived.is_empty() {
            let preset = infer_preset_for_key(&derived).map(|s| s.to_string());
            return (derived, preset);
        }
    }

    ("NOTE_API_KEY".to_string(), None)
}

fn derive_key_from_label(label: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.len() < 2 {
        return String::new();
    }
    if trimmed.ends_with("_KEY") || trimmed.ends_with("_TOKEN") || trimmed.ends_with("_URL") || trimmed.ends_with("_ID") || trimmed.ends_with("_SECRET") || trimmed.ends_with("_PASS") {
        trimmed
    } else {
        format!("{trimmed}_KEY")
    }
}

fn sanitize_valid_key_name(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    while s.contains("__") {
        s = s.replace("__", "_");
    }
    s = s.trim_matches('_').to_string();
    if s.is_empty() || validate_entry_name(&s).is_err() {
        "NOTE_SECRET".to_string()
    } else {
        s
    }
}

fn merge_context(pending: Option<&str>, label: &str, extra: Option<&str>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if let Some(p) = pending {
        let pt = p.trim();
        if !pt.is_empty() && !label.to_ascii_lowercase().contains(&pt.to_ascii_lowercase()) {
            parts.push(pt);
        }
    }
    let lt = label.trim();
    if !lt.is_empty() {
        parts.push(lt);
    }
    if let Some(e) = extra {
        let et = e.trim().trim_start_matches('#').trim();
        if !et.is_empty() {
            parts.push(et);
        }
    }
    parts.join(" | ")
}

fn combine_notes(pending: Option<&str>, inline: Option<&str>, secret_val: &str) -> Option<String> {
    let merged = merge_context(pending, inline.unwrap_or(""), None);
    sanitize_note(&merged, secret_val)
}

/// Ensure the saved `note` NEVER contains the secret value itself.
fn sanitize_note(ctx: &str, secret_val: &str) -> Option<String> {
    let cleaned = if !secret_val.is_empty() {
        ctx.replace(secret_val, "")
    } else {
        ctx.to_string()
    };
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim_matches(|c| matches!(c, '|' | ':' | '：' | '=' | '-' | ' '));
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tok(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }

    #[test]
    fn test_mask_secret_never_leaks_full_value() {
        let s = tok("sk-proj-", "FAKE_DemoValue_2026_9a");
        let m = mask_secret(&s);
        assert_eq!(m, "sk-p****...****9a");
        assert!(!m.contains("DemoValue"));
        assert_eq!(mask_secret("123456"), "******");
        assert_eq!(mask_secret("abcdef1234"), "ab****34");
    }

    #[test]
    fn test_parse_realistic_apple_notes_mixed_formats() {
        let k_openai_1 = tok("sk-proj-", "FAKE_OpenAI_Primary_1111aa");
        let k_openai_2 = tok("sk-proj-", "FAKE_OpenAI_Backup_2222bb");
        let k_deepseek = tok("sk-", "FAKE_DeepSeek_Company_3333cc");
        let k_silicon = tok("sk-", "FAKE_SiliconFlow_Demo_4444dd");
        let k_cf = tok("cfut_", "FAKE_Cloudflare_Deploy_5555ee");
        let k_gh = tok("ghp_", "FAKE_GitHub_Personal_6666ff");
        let k_resend = tok("re_", "FAKE_Resend_Mailer_7777gg");
        let k_gemini = tok("AIzaSy", "FAKE_Gemini_Studio_8888hh999");
        let k_anthropic = tok("sk-ant-", "FAKE_Anthropic_Claude_9999ii");

        let note = format!(
            "\
# 我的常用 API 钥匙合集

openai: {k_openai_1}
export OPENAI_API_KEY=\"{k_openai_2}\" # 备用账号

公司 DeepSeek
{k_deepseek}

# 硅基流动
{k_silicon}

cloudflare部署 {k_cf}
github token: {k_gh}
resend发信={k_resend}
gemini {k_gemini}
anthropic {k_anthropic}

普通提醒：周五记得给云服务器续费，这行不是密钥。
"
        );

        let parsed = parse_notes_text(&note, None);
        assert_eq!(parsed.len(), 9, "expected 9 parsed secrets, got: {:?}", parsed.iter().map(|p| (&p.name, &p.preset, &p.note)).collect::<Vec<_>>());

        let by_name: BTreeMap<&str, &ParsedNoteSecret> =
            parsed.iter().map(|p| (p.name.as_str(), p)).collect();

        assert_eq!(by_name["OPENAI_API_KEY"].value, k_openai_1);
        assert_eq!(by_name["OPENAI_API_KEY"].preset.as_deref(), Some("ai"));

        assert_eq!(by_name["OPENAI_API_KEY_2"].value, k_openai_2);
        assert_eq!(by_name["OPENAI_API_KEY_2"].note.as_deref(), Some("备用账号"));

        assert_eq!(by_name["DEEPSEEK_API_KEY"].value, k_deepseek);
        assert_eq!(by_name["DEEPSEEK_API_KEY"].preset.as_deref(), Some("ai"));
        assert!(by_name["DEEPSEEK_API_KEY"].note.as_deref().unwrap().contains("公司 DeepSeek"));

        assert_eq!(by_name["SILICONFLOW_API_KEY"].value, k_silicon);
        assert_eq!(by_name["SILICONFLOW_API_KEY"].preset.as_deref(), Some("ai"));
        assert!(by_name["SILICONFLOW_API_KEY"].note.as_deref().unwrap().contains("硅基流动"));

        assert_eq!(by_name["CLOUDFLARE_API_TOKEN"].value, k_cf);
        assert_eq!(by_name["CLOUDFLARE_API_TOKEN"].preset.as_deref(), Some("cloudflare"));
        assert!(by_name["CLOUDFLARE_API_TOKEN"].note.as_deref().unwrap().contains("cloudflare部署"));

        assert_eq!(by_name["GITHUB_TOKEN"].value, k_gh);
        assert_eq!(by_name["GITHUB_TOKEN"].preset.as_deref(), Some("github"));

        assert_eq!(by_name["RESEND_API_KEY"].value, k_resend);
        assert_eq!(by_name["RESEND_API_KEY"].preset.as_deref(), Some("email"));
        assert!(by_name["RESEND_API_KEY"].note.as_deref().unwrap().contains("resend发信"));

        assert_eq!(by_name["GEMINI_API_KEY"].value, k_gemini);
        assert_eq!(by_name["GEMINI_API_KEY"].preset.as_deref(), Some("ai"));

        assert_eq!(by_name["ANTHROPIC_API_KEY"].value, k_anthropic);
        assert_eq!(by_name["ANTHROPIC_API_KEY"].preset.as_deref(), Some("ai"));

        // Verify zero plaintext in masked preview AND in notes
        for item in &parsed {
            let masked = item.to_masked();
            assert!(!masked.masked_value.contains(&item.value));
            if let Some(n) = &item.note {
                assert!(!n.contains(&item.value), "note leaked secret value!");
            }
        }
    }
}
