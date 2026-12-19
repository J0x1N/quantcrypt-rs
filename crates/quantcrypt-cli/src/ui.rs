//! Interacción con la terminal: passphrases, progreso y Ctrl-C.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::failure::{Failure, Kind, Result};

pub fn print_json(value: &serde_json::Value) {
    // Si quien nos llama cerró la salida, no hay a quién avisar.
    let _ = writeln!(io::stdout(), "{value}");
}

fn passphrase_from_file(path: &Path) -> Result<Zeroizing<String>> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(|e| Failure::new(Kind::Error, e.to_string()).at(path))?,
    );
    let line = text.lines().next().unwrap_or_default();
    Ok(Zeroizing::new(line.to_owned()))
}

fn ask(prompt: &str, flag: &str) -> Result<Zeroizing<String>> {
    if !io::stderr().is_terminal() {
        return Err(Failure::new(
            Kind::Passphrase,
            "no hay terminal en la que pedir la passphrase",
        )
        .hint(format!("Pásala en un archivo con {flag}.")));
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| {
            Failure::new(
                Kind::Passphrase,
                format!("no se pudo leer la passphrase: {e}"),
            )
        })
}

/// La passphrase de una clave que ya existe.
pub fn existing_passphrase(file: Option<&Path>, key: &Path) -> Result<Zeroizing<String>> {
    match file {
        Some(path) => passphrase_from_file(path),
        None => ask(
            &format!("Passphrase de {}: ", key.display()),
            "--passphrase-file",
        ),
    }
}

/// Una passphrase nueva. Si se pregunta por terminal, se pide dos veces.
pub fn new_passphrase(file: Option<&Path>, flag: &str) -> Result<Zeroizing<String>> {
    let passphrase = match file {
        Some(path) => passphrase_from_file(path)?,
        None => {
            let first = ask("Passphrase nueva: ", flag)?;
            if first.chars().count() >= quantcrypt::MIN_PASSPHRASE_CHARS
                && *first != *ask("Repítela: ", flag)?
            {
                return Err(Failure::new(
                    Kind::Passphrase,
                    "las passphrases no coinciden",
                ));
            }
            first
        }
    };
    if passphrase.chars().count() < quantcrypt::MIN_PASSPHRASE_CHARS {
        return Err(Failure::from(quantcrypt::Error::WeakPassphrase {
            min: quantcrypt::MIN_PASSPHRASE_CHARS,
        }));
    }
    Ok(passphrase)
}

/// Convierte el primer Ctrl-C en una cancelación ordenada, que borra los temporales.
/// Un segundo Ctrl-C termina el proceso sin esperar.
///
/// Se instala justo antes de empezar a procesar datos, no antes: mientras se pregunta una
/// passphrase, Ctrl-C debe hacer lo de siempre.
pub fn cancel_on_ctrl_c() -> Arc<AtomicBool> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    // Si no se puede instalar, Ctrl-C conserva su comportamiento por defecto.
    let _ = ctrlc::set_handler(move || {
        if flag.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
    });
    cancelled
}

/// Línea de progreso en stderr. No escribe nada si stderr no es una terminal.
pub struct Meter {
    enabled: bool,
    cancelled: Arc<AtomicBool>,
    last: Option<Instant>,
}

impl Meter {
    pub fn new(quiet: bool, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            enabled: !quiet && io::stderr().is_terminal(),
            cancelled,
            last: None,
        }
    }

    pub fn update(&mut self, label: &str, done: u64, total: Option<u64>) -> ControlFlow<()> {
        if self.cancelled.load(Ordering::SeqCst) {
            return ControlFlow::Break(());
        }
        let due = self
            .last
            .is_none_or(|at| at.elapsed() >= Duration::from_millis(100));
        if self.enabled && due {
            self.last = Some(Instant::now());
            let mib = done >> 20;
            match total {
                Some(total) if total > 0 => {
                    let percent = (done.min(total) as u128 * 100 / total as u128) as u64;
                    eprint!("\r\x1b[K{label}  {percent:3} %  {mib} MiB");
                }
                _ => eprint!("\r\x1b[K{label}  {mib} MiB"),
            }
        }
        ControlFlow::Continue(())
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        if self.enabled && self.last.is_some() {
            eprint!("\r\x1b[K");
        }
    }
}
