//! Herramienta de terminal. Los comandos se implementan en la fase 4 del plan de migración.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let version = env!("CARGO_PKG_VERSION");
    match std::env::args().nth(1).as_deref() {
        Some("--version" | "-V") => {
            println!("quantcrypt {version}");
            std::process::ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "quantcrypt {version}: la herramienta de terminal todavía no está implementada."
            );
            std::process::ExitCode::from(2)
        }
    }
}
