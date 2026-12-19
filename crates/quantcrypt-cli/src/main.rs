//! Herramienta de terminal de QuantCrypt-RS. Capa fina sobre la biblioteca `quantcrypt`:
//! aquí solo hay argumentos, preguntas, mensajes y códigos de salida.
#![forbid(unsafe_code)]

mod args;
mod commands;
mod failure;
mod ui;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = args::Cli::parse();
    let json = cli.json;
    match commands::run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            failure.report(json);
            ExitCode::from(failure.code())
        }
    }
}
