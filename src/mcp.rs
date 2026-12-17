use crate::error::Result;
use crate::presets::PRESETS;
use crate::scan::scan_local_credentials;
use crate::session::resolve_passphrase;
use crate::vault::load_vault;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the native MCP stdio JSON-RPC 2.0 server.
/// Security invariant: ONLY metadata tools (`allkey_list`, `allkey_scan`, `allkey_presets`)
/// are registered; any request for secret plaintext is rejected at the protocol layer.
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
                "instructions": "AI-blind metadata-only secret catalog. Plaintext secret retrieval is disabled by protocol design; execute commands via `allkey run` instead."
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
                        "description": "List vault entry metadata (name, kind, preset, note, updated_at). Never returns secret values or file contents.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "preset": {
                                    "type": "string",
                                    "description": "Optional preset filter (proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev)"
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
            match resolve_passphrase(vault_path, false) {
                Ok(pass) => match load_vault(vault_path, &pass) {
                    Ok(vault) => {
                        let summaries = vault.summaries(preset_filter);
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
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!(
                    "Policy refusal: tool '{}' is not permitted. allkey MCP only exposes metadata tools (allkey_list, allkey_scan, allkey_presets) and never returns secret plaintext.",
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
