use crate::error::Result;
use crate::notes_blind::{
    commit_note_session, list_notes, mask_note_and_create_session, NoteCommitMapping,
    NoteMaskSource,
};
use crate::presets::PRESETS;
use crate::scan::scan_local_credentials;
use crate::session::resolve_passphrase;
use crate::vault::load_vault;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the native MCP stdio JSON-RPC 2.0 server.
/// Security invariant: ONLY AI-blind metadata & blind-migration tools (`allkey_list`, `allkey_scan`,
/// `allkey_presets`, `allkey_notes_list`, `allkey_notes_mask`, `allkey_notes_commit`) are registered;
/// any request for secret plaintext is rejected at the protocol layer.
pub fn run_mcp_stdio(vault_path: &Path) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(response) = handle_mcp_request(trimmed, vault_path) {
            let serialized = serde_json::to_string(&response).unwrap_or_else(|_| {
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Serialization error"}}"#.to_string()
            });
            let _ = writeln!(out, "{serialized}");
            let _ = out.flush();
        }
    }
    Ok(())
}

/// Pure function to process one JSON-RPC 2.0 request line; returns `None` for notifications.
pub fn handle_mcp_request(raw_json: &str, vault_path: &Path) -> Option<Value> {
    let req: Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": format!("Parse error: {e}")
                }
            }));
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    // Notifications (no id) require no response
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let id_val = id.unwrap_or(Value::Null);
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "allkey",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "AI-blind metadata-only secret catalog & blind Apple Notes migration server. Plaintext secret retrieval is disabled by protocol design; use `allkey_notes_list` -> `allkey_notes_mask` -> `allkey_notes_commit` for zero-leak notes migration and `allkey run` to execute commands."
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "tools": [
                    {
                        "name": "allkey_list",
                        "description": "List vault entry metadata (name, kind, has_secret, preset, account, url, note, updated_at). Never returns secret values or file contents.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "preset": {
                                    "type": "string",
                                    "description": "Optional preset filter (proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev)"
                                },
                                "query": {
                                    "type": "string",
                                    "description": "Optional case-insensitive substring filter across name, preset, account, url, and note"
                                }
                            },
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "allkey_scan",
                        "description": "Zero-leak local credential inventory. Reports discovered credential categories and paths without reading or exposing secret contents.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "allkey_presets",
                        "description": "List built-in AI-era credential presets and their standard key templates.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "allkey_notes_list",
                        "description": "List unlocked Apple Notes (macOS) or local notes directory metadata with suspected secret candidate counts. Strictly zero plaintext body output.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "folder": {
                                    "type": "string",
                                    "description": "Optional folder name filter"
                                },
                                "dir": {
                                    "type": "string",
                                    "description": "Optional local notes directory path (cross-platform alternative to macOS Apple Notes)"
                                }
                            },
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "allkey_notes_mask",
                        "description": "Locally extract and mask suspected secrets from a note into __SECRET_N__ placeholders, encrypting the real mapping into a 15-minute age session file. Returns only the masked skeleton with preserved URLs and context (zero plaintext).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "title": {
                                    "type": "string",
                                    "description": "Unlocked note title to read (from Apple Notes on macOS or local dir)"
                                },
                                "id": {
                                    "type": "string",
                                    "description": "Exact note ID returned by allkey_notes_list"
                                },
                                "folder": {
                                    "type": "string",
                                    "description": "Optional folder filter when matching by title"
                                },
                                "dir": {
                                    "type": "string",
                                    "description": "Optional local notes directory path when resolving title or id"
                                },
                                "file": {
                                    "type": "string",
                                    "description": "Local text/markdown/HTML file path to mask"
                                },
                                "clipboard": {
                                    "type": "boolean",
                                    "description": "Read note content from system clipboard"
                                }
                            },
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "allkey_notes_commit",
                        "description": "Decrypt the local mask session in memory, restore each mapped __SECRET_N__ placeholder to its real secret and encrypt into vault.age (triggering cloud Auto-Sync), then securely destroy the temporary session file. Returns entry metadata only (zero plaintext).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "session_id": {
                                    "type": "string",
                                    "description": "Session ID returned by allkey_notes_mask"
                                },
                                "mapping": {
                                    "type": "array",
                                    "description": "Semantic mapping of placeholders to vault entries; omitted placeholders are skipped",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "placeholder": {
                                                "type": "string",
                                                "description": "Placeholder token such as __SECRET_1__"
                                            },
                                            "name": {
                                                "type": "string",
                                                "description": "Semantic vault entry name (ASCII letters/digits/_/-/.), e.g. DEEPSEEK_NOTTA_API_KEY"
                                            },
                                            "preset": {
                                                "type": "string",
                                                "description": "Optional preset (proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev, custom)"
                                            },
                                            "note": {
                                                "type": "string",
                                                "description": "Optional human-readable usage note (never include secret value)"
                                            }
                                        },
                                        "required": ["placeholder", "name"],
                                        "additionalProperties": false
                                    }
                                }
                            },
                            "required": ["session_id", "mapping"],
                            "additionalProperties": false
                        }
                    }
                ]
            }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            Some(dispatch_tool_call(id_val, tool_name, &args, vault_path))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        })),
    }
}

fn dispatch_tool_call(id: Value, tool_name: &str, args: &Value, vault_path: &Path) -> Value {
    match tool_name {
        "allkey_presets" => {
            let payload = json!({
                "presets": PRESETS,
                "ai_blind_policy": "Use `allkey run --preset <preset> -- <command>` to inject secrets without exposing plaintext."
            });
            tool_success(id, payload)
        }
        "allkey_scan" => match scan_local_credentials() {
            Ok(report) => tool_success(id, serde_json::to_value(report).unwrap_or_default()),
            Err(e) => tool_error(id, e.code, &e.message),
        },
        "allkey_list" => {
            let preset_filter = args.get("preset").and_then(|v| v.as_str());
            let query_filter = args.get("query").and_then(|v| v.as_str());
            match resolve_passphrase(vault_path, false) {
                Ok(pass) => match load_vault(vault_path, &pass) {
                    Ok(vault) => {
                        let summaries = vault.summaries_filtered(preset_filter, query_filter);
                        let payload = json!({
                            "vault": vault_path.display().to_string(),
                            "count": summaries.len(),
                            "zero_plaintext": true,
                            "entries": summaries
                        });
                        tool_success(id, payload)
                    }
                    Err(e) => tool_error(id, e.code, &e.message),
                },
                Err(e) => tool_error(id, e.code, &e.message),
            }
        }
        "allkey_notes_list" => {
            let folder = args.get("folder").and_then(|v| v.as_str());
            let dir = args.get("dir").and_then(|v| v.as_str()).map(PathBuf::from);
            match list_notes(folder, dir.as_deref()) {
                Ok(items) => {
                    let payload = json!({
                        "count": items.len(),
                        "zero_plaintext": true,
                        "notes": items
                    });
                    tool_success(id, payload)
                }
                Err(e) => tool_error(id, e.code, &e.message),
            }
        }
        "allkey_notes_mask" => {
            let source = NoteMaskSource {
                title: args.get("title").and_then(|v| v.as_str()).map(|s| s.to_string()),
                id: args.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                folder: args.get("folder").and_then(|v| v.as_str()).map(|s| s.to_string()),
                dir: args.get("dir").and_then(|v| v.as_str()).map(PathBuf::from),
                file: args.get("file").and_then(|v| v.as_str()).map(PathBuf::from),
                clipboard: args.get("clipboard").and_then(|v| v.as_bool()).unwrap_or(false),
                stdin: false,
            };
            match mask_note_and_create_session(vault_path, &source, false) {
                Ok(report) => tool_success(id, serde_json::to_value(report).unwrap_or_default()),
                Err(e) => tool_error(id, e.code, &e.message),
            }
        }
        "allkey_notes_commit" => {
            let session_id = args
                .get("session_id")
                .or_else(|| args.get("session"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if session_id.trim().is_empty() {
                return tool_error(id, "invalid_input", "Missing required argument 'session_id'");
            }
            let Some(mapping_val) = args.get("mapping") else {
                return tool_error(id, "invalid_input", "Missing required argument 'mapping'");
            };
            let mappings: Vec<NoteCommitMapping> = match serde_json::from_value(mapping_val.clone()) {
                Ok(m) => m,
                Err(e) => {
                    return tool_error(
                        id,
                        "invalid_input",
                        &format!("Invalid 'mapping' array: {e}"),
                    );
                }
            };
            match commit_note_session(vault_path, session_id, &mappings, false) {
                Ok(report) => tool_success(id, serde_json::to_value(report).unwrap_or_default()),
                Err(e) => tool_error(id, e.code, &e.message),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!(
                    "Policy refusal: tool '{}' is not permitted. allkey MCP only exposes AI-blind tools (allkey_list, allkey_scan, allkey_presets, allkey_notes_list, allkey_notes_mask, allkey_notes_commit) and never returns secret plaintext.",
                    tool_name
                )
            }
        }),
    }
}

fn tool_success(id: Value, structured: Value) -> Value {
    let text = serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_string());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": text
                }
            ],
            "structuredContent": structured,
            "isError": false
        }
    })
}

fn tool_error(id: Value, code: &str, message: &str) -> Value {
    let structured = json!({
        "error": code,
        "message": message
    });
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": serde_json::to_string_pretty(&structured).unwrap_or_default()
                }
            ],
            "structuredContent": structured,
            "isError": true
        }
    })
}
