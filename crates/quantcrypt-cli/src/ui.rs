//! Interacción con la terminal: passphrases, progreso y Ctrl-C.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::failure::{Failure, Kind, Result};

pub fn print_json(value: &serde_json::Value) {
    // Si quien nos llama cerró la salida, no hay a quién avisar.
    let _ = writeln!(io::stdout(), "{value}");
}

/// Máximo que se lee de un `--passphrase-file`: sobra para cualquier passphrase y evita que
/// un archivo enorme, o un dispositivo sin fin, consuma memoria.
const MAX_PASSPHRASE_FILE: u64 = 4096;

/// `--quiet`: sin avisos. Lo fija `main` una vez, antes de hacer nada.
static QUIET: AtomicBool = AtomicBool::new(false);

pub fn set_quiet(quiet: bool) {
    QUIET.store(quiet, Ordering::Relaxed);
}

/// Texto del aviso si un archivo con una passphrase puede leerlo alguien más que su dueño.
/// `mode` son los bits de permisos de Unix; solo cuenta lo que se da a grupo y a otros.
#[cfg_attr(not(unix), allow(dead_code))]
fn exposure_warning(mode: u32, path: &Path) -> Option<String> {
    (mode & 0o077 != 0).then(|| {
        format!(
            "Aviso: {} puede leerlo alguien más que tú (permisos {:03o}). \
             Restríngelo con: chmod 600 {}",
            shown(path),
            mode & 0o777,
            shown(path)
        )
    })
}

/// Avisa, en Unix, si un archivo con un secreto en claro (una passphrase o una clave sin
/// cifrar) está abierto a otros usuarios. No impide seguir: el archivo ya está leído y la
/// decisión es de quien lo usa. En otros sistemas no se comprueba.
fn warn_if_exposed(metadata: io::Result<fs::Metadata>, path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if QUIET.load(Ordering::Relaxed) {
            return;
        }
        // Una tubería o un dispositivo (`<(…)`, /dev/stdin) no es un archivo en disco.
        let Ok(metadata) = metadata else {
            return;
        };
        if !metadata.is_file() {
            return;
        }
        if let Some(text) = exposure_warning(metadata.permissions().mode(), path) {
            eprintln!("{}", plain(&text));
        }
    }
    #[cfg(not(unix))]
    let _ = (metadata, path);
}

/// El mismo aviso para una clave secreta sin cifrar, que ya se ha leído. No vuelve a
/// abrirla.
pub fn warn_if_secret_exposed(path: &Path) {
    warn_if_exposed(fs::metadata(path), path);
}

fn passphrase_from_file(path: &Path) -> Result<Zeroizing<String>> {
    let fail = |message: String| Failure::new(Kind::Error, message).at(path);
    let file = fs::File::open(path).map_err(|e| fail(e.to_string()))?;
    warn_if_exposed(file.metadata(), path);
    // Capacidad exacta: sin reasignaciones que dejen copias sin borrar.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_FILE as usize + 1));
    file.take(MAX_PASSPHRASE_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(e.to_string()))?;
    if bytes.len() as u64 > MAX_PASSPHRASE_FILE {
        return Err(fail(format!(
            "es demasiado grande para ser una passphrase (máximo {MAX_PASSPHRASE_FILE} bytes)"
        )));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| fail("no es texto UTF-8".into()))?;
    // Algunos editores de Windows, y PowerShell 5, anteponen una marca de orden de bytes al
    // guardar en UTF-8. No forma parte de la passphrase: si contara, la que se teclea en la
    // terminal no abriría la clave.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Ok(Zeroizing::new(
        text.lines().next().unwrap_or_default().to_owned(),
    ))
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
            &format!("Passphrase de {}: ", shown(key)),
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

/// Plazo que se da a la cancelación ordenada antes de forzar la salida.
const CANCEL_GRACE: Duration = Duration::from_secs(2);

/// Termina el proceso borrando antes los archivos de salida a medio escribir.
fn abort_now() -> ! {
    quantcrypt::remove_unfinished_outputs();
    std::process::exit(130)
}

/// Convierte Ctrl-C, SIGTERM y SIGHUP (el cierre de la ventana en Windows) en una
/// cancelación ordenada, que borra los temporales.
///
/// Si la cancelación ordenada no termina en unos segundos —por ejemplo, porque el proceso
/// está esperando datos de una entrada que no llega—, o si llega una segunda señal, se
/// borran los temporales y se sale con el código 130. SIGKILL y los cortes de corriente no
/// se pueden interceptar.
///
/// Se instala justo antes de empezar a procesar datos, no antes: mientras se pregunta una
/// passphrase, Ctrl-C debe hacer lo de siempre.
pub fn cancel_on_ctrl_c() -> Arc<AtomicBool> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    // Si no se puede instalar, las señales conservan su comportamiento por defecto.
    let _ = ctrlc::set_handler(move || {
        if flag.swap(true, Ordering::SeqCst) {
            abort_now();
        }
        thread::spawn(|| {
            thread::sleep(CANCEL_GRACE);
            abort_now();
        });
    });
    cancelled
}

/// Escapa los caracteres de control y de dirección de texto. Un nombre de archivo es un dato
/// ajeno: sin esto, uno con secuencias de escape puede mover el cursor, borrar la pantalla o
/// cambiar el título de la ventana al aparecer en un mensaje.
fn escape(text: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let bidi = matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if (c.is_control() && !(keep_newlines && c == '\n')) || bidi {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Una ruta lista para mostrarla en un mensaje.
pub fn shown(path: &Path) -> String {
    escape(&path.to_string_lossy(), false)
}

/// Un mensaje lista para mostrarlo en la terminal. Conserva los saltos de línea propios.
pub fn plain(text: &str) -> String {
    escape(text, true)
}

/// Lectura de la entrada estándar que se puede cancelar.
///
/// Un `read` bloqueado no vuelve aunque llegue una señal. Aquí lee otro hilo, y quien llama
/// espera con plazo y mira el indicador de cancelación: Ctrl-C con la entrada en silencio
/// termina al momento, y limpiando, en vez de esperar a que lleguen más datos.
pub struct Stdin {
    /// Bloques leídos, con cuántos bytes son válidos. Un bloque vacío es el final.
    chunks: Receiver<io::Result<(Buffer, usize)>>,
    /// Bloques ya consumidos, que el hilo lector reutiliza en vez de reservar otros.
    spent: Sender<Buffer>,
    current: Option<(Buffer, usize)>,
    position: usize,
    cancelled: Arc<AtomicBool>,
}

type Buffer = Zeroizing<Vec<u8>>;

const STDIN_CHUNK: usize = 256 * 1024;

impl Stdin {
    pub fn new(cancelled: Arc<AtomicBool>) -> Self {
        let (sender, chunks) = sync_channel(4);
        let (spent, spare) = channel::<Buffer>();
        thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            loop {
                let mut chunk = spare
                    .try_recv()
                    .unwrap_or_else(|_| Zeroizing::new(vec![0u8; STDIN_CHUNK]));
                let result = match stdin.read(&mut chunk) {
                    Ok(n) => Ok((chunk, n)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => Err(e),
                };
                let finished = !matches!(&result, Ok((_, n)) if *n > 0);
                // Si quien lee ya no está, se termina.
                if sender.send(result).is_err() || finished {
                    return;
                }
            }
        });
        Self {
            chunks,
            spent,
            current: None,
            position: 0,
            cancelled,
        }
    }
}

impl Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some((chunk, len)) = &self.current {
                if self.position < *len {
                    let n = buf.len().min(len - self.position);
                    buf[..n].copy_from_slice(&chunk[self.position..self.position + n]);
                    self.position += n;
                    return Ok(n);
                }
                if let Some((chunk, _)) = self.current.take() {
                    // El hilo lector puede haber terminado ya: no importa.
                    let _ = self.spent.send(chunk);
                }
            }
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::other("operación cancelada"));
            }
            match self.chunks.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok((_, 0))) => return Ok(0),
                Ok(Ok(chunk)) => {
                    self.current = Some(chunk);
                    self.position = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
            }
        }
    }
}

/// Línea de progreso en stderr. No escribe nada si stderr no es una terminal.
pub struct Meter {
    enabled: bool,
    cancelled: Arc<AtomicBool>,
    last: Option<Instant>,
    /// Longitud de lo último que se dibujó, para borrarlo sin secuencias ANSI.
    width: usize,
}

impl Meter {
    pub fn new(quiet: bool, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            enabled: !quiet && io::stderr().is_terminal(),
            cancelled,
            last: None,
            width: 0,
        }
    }

    /// El texto con que se redibuja la línea: `\r`, la línea y espacios que tapan lo que
    /// quedara de la anterior. No usa `\x1b[K`: las consolas de Windows antiguas no
    /// interpretan secuencias ANSI.
    fn frame(&mut self, line: &str) -> String {
        let width = line.chars().count();
        let pad = self.width.saturating_sub(width);
        self.width = width;
        format!("\r{line}{:pad$}", "")
    }

    fn draw(&mut self, line: &str) {
        eprint!("{}", self.frame(line));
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
                    self.draw(&format!("{label}  {percent:3} %  {mib} MiB"));
                }
                _ => self.draw(&format!("{label}  {mib} MiB")),
            }
        }
        ControlFlow::Continue(())
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        if self.enabled && self.last.is_some() {
            eprint!("\r{:width$}\r", "", width = self.width);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_modes_open_to_group_or_others_get_a_warning() {
        let path = Path::new("pass.txt");
        for mode in [0o600, 0o400, 0o100600, 0o700] {
            assert!(exposure_warning(mode, path).is_none(), "{mode:o}");
        }
        for mode in [0o644, 0o640, 0o604, 0o660, 0o666, 0o100644] {
            let text = exposure_warning(mode, path).unwrap();
            assert!(
                text.contains("chmod 600") && text.contains("pass.txt"),
                "{text}"
            );
            assert!(text.contains(&format!("{:03o}", mode & 0o777)), "{text}");
        }
    }

    #[test]
    fn terminal_control_sequences_are_escaped() {
        let hostile = "a\u{1b}]0;titulo\u{7}b\u{1b}[2Jc\rd\u{9b}e\u{202e}f\u{7f}";
        for text in [shown(Path::new(hostile)), plain(hostile)] {
            assert!(
                !text.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{text:?}"
            );
            assert!(text.contains("\\u{1b}") && text.contains("\\u{202e}"));
        }
        // Las letras, los acentos y el resto de Unicode se dejan como están.
        assert_eq!(shown(Path::new("año/ñandú 日本.age")), "año/ñandú 日本.age");
    }

    #[test]
    fn only_messages_keep_their_own_line_breaks() {
        assert_eq!(plain("uno\ndos"), "uno\ndos");
        assert_eq!(shown(Path::new("uno\ndos")), "uno\\u{a}dos");
    }

    #[test]
    fn the_progress_line_redraws_without_ansi_sequences() {
        let mut meter = Meter::new(false, Arc::new(AtomicBool::new(false)));
        let long = meter.frame("Cifrando  100 %  1024 MiB");
        let short = meter.frame("Cifrando    5 %  51 MiB");
        assert!(long.starts_with('\r') && short.starts_with('\r'));
        assert!(!long.contains('\u{1b}') && !short.contains('\u{1b}'));
        // La línea corta tapa a la larga con espacios.
        assert_eq!(short.chars().count(), 1 + long.chars().count() - 1);
        assert!(short.ends_with(' '));
    }
}
