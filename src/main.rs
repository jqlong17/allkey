use allkey::cli::{execute, Cli};
use clap::Parser;
use serde_json::json;
use std::process::ExitCode;

fn main() -> ExitCode {
    let wants_json = std::env::args().any(|a| a == "--json");
    let cli = Cli::parse();

    match execute(cli) {
        Ok(code) => ExitCode::from((code & 0xFF) as u8),
        Err(err) => {
            if wants_json {
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "error": err.code,
                        "message": err.message
                    }))
                    .unwrap_or_else(|_| format!("{{\"error\":\"{}\"}}", err.code))
                );
            } else {
                eprintln!("error [{}]: {}", err.code, err.message);
            }
            ExitCode::from(1)
        }
    }
}
