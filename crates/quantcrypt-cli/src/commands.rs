//! Implementación de cada comando.

use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use quantcrypt::legacy;
use quantcrypt::sign::{self, Signature, SignatureAlgorithm, SigningKey, VerifyingKey};
use quantcrypt::{
    Decryptor, Encryptor, Error, Identity, Inspection, KeyFile, Overwrite, ProtectionParams,
    Recipient, SecretKey,
};
use serde_json::json;
use zeroize::Zeroizing;

use crate::args::*;
use crate::failure::{Failure, Kind, Result};
use crate::ui::{self, Meter, print_json};

struct Output {
    json: bool,
    quiet: bool,
}

impl Output {
    /// Informa de una operación terminada. El texto va a stderr: stdout se reserva para datos.
    fn done(&self, text: impl FnOnce() -> String, json: impl FnOnce() -> serde_json::Value) {
        if self.json {
            let mut value = json();
            value["ok"] = json!(true);
            print_json(&value);
        } else if !self.quiet {
            eprintln!("{}", ui::plain(&text()));
        }
    }
}

pub fn run(cli: Cli) -> Result<()> {
    let out = Output {
        json: cli.json,
        quiet: cli.quiet,
    };
    match cli.command {
        Command::Keygen(args) => keygen(args, &out),
        Command::Key(args) => key(args, &out),
        Command::Encrypt(args) => encrypt(args, &out),
        Command::Decrypt(args) => decrypt(args, &out),
        Command::Sign(args) => sign_file(args, &out),
        Command::Verify(args) => verify(args, &out),
        Command::Migrate(args) => migrate(args, &out),
        Command::Inspect(args) => inspect(args, &out),
    }
}

/// De dónde se lee o a dónde se escribe.
enum Place {
    File(PathBuf),
    Standard,
}

impl Place {
    fn input(path: Option<PathBuf>) -> Self {
        match path {
            Some(path) if path.as_os_str() != "-" => Self::File(path),
            _ => Self::Standard,
        }
    }

    fn output(path: PathBuf) -> Self {
        if path.as_os_str() == "-" {
            Self::Standard
        } else {
            Self::File(path)
        }
    }
}

fn overwrite(force: bool) -> Overwrite {
    if force {
        Overwrite::Allow
    } else {
        Overwrite::Deny
    }
}

fn io_failure(error: io::Error) -> Failure {
    Failure::new(Kind::Error, error.to_string())
}

fn open(path: &Path) -> Result<File> {
    let file = File::open(path).map_err(|e| io_failure(e).at(path))?;
    if file
        .metadata()
        .map_err(|e| io_failure(e).at(path))?
        .is_dir()
    {
        return Err(Failure::new(Kind::Error, "es un directorio").at(path));
    }
    Ok(file)
}

/// Comprueba, antes de preguntar nada, que la entrada existe y se puede leer.
///
/// Solo abre archivos normales. Abrir y cerrar una tubería con nombre dejaría sin lector a
/// quien escribe en ella, y la apertura que de verdad la lee esperaría para siempre.
fn check_input(path: &Path) -> Result<()> {
    let metadata = fs::metadata(path).map_err(|e| io_failure(e).at(path))?;
    if metadata.is_file() || metadata.is_dir() {
        open(path)?;
    }
    Ok(())
}

fn reader(input: &Place) -> Result<Box<dyn Read>> {
    Ok(match input {
        Place::File(path) => Box::new(open(path)?),
        Place::Standard => Box::new(io::stdin()),
    })
}

/// `--force` permite reemplazar la salida, pero nunca una clave que se está usando.
fn protect<'a>(output: &Path, keys: impl IntoIterator<Item = &'a PathBuf>) -> Result<()> {
    for key in keys {
        if same_regular_file(output, key) {
            return Err(Failure::usage(
                "la salida es uno de los archivos de clave de esta operación",
            )
            .at(output));
        }
    }
    Ok(())
}

/// `true` si las dos rutas son el mismo archivo normal. Solo se abren archivos normales:
/// abrir una tubería con nombre para compararla bloquearía o consumiría su contenido.
fn same_regular_file(a: &Path, b: &Path) -> bool {
    let regular = |path: &Path| fs::metadata(path).is_ok_and(|m| m.is_file());
    regular(a) && regular(b) && same_file::is_same_file(a, b).unwrap_or(false)
}

/// Sobra para el máximo de destinatarios por archivo (64, de unos 2 KB cada uno) con sus
/// comentarios.
const MAX_RECIPIENTS_FILE: u64 = 256 * 1024;

fn read_recipients_file(path: &Path) -> Result<Zeroizing<String>> {
    // `Zeroizing` porque pasar aquí una clave secreta por error es fácil.
    let mut text = Zeroizing::new(String::new());
    open(path)?
        .take(MAX_RECIPIENTS_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => {
                Failure::new(Kind::Error, "no es un archivo de texto").at(path)
            }
            _ => io_failure(e).at(path),
        })?;
    if text.len() as u64 > MAX_RECIPIENTS_FILE {
        return Err(Failure::new(
            Kind::Error,
            "es demasiado grande para ser un archivo de destinatarios",
        )
        .at(path));
    }
    Ok(text)
}

fn recipients(args: &Recipients) -> Result<Vec<Recipient>> {
    let mut all = Vec::new();
    for text in &args.recipients {
        all.push(Recipient::parse(text)?);
    }
    for path in &args.recipients_files {
        let text = read_recipients_file(path)?;
        all.extend(Recipient::parse_file(&text).map_err(|e| Failure::from(e).at(path))?);
    }
    if all.is_empty() {
        return Err(Failure::usage("falta el destinatario")
            .hint("Indica a quién cifrar con -r age1pq1... o con -R clave.pub"));
    }
    Ok(all)
}

/// Abre un archivo de clave secreta, pidiendo la passphrase solo si hace falta.
fn unlock(path: &Path, passphrase_file: Option<&Path>) -> Result<SecretKey> {
    let file = KeyFile::read(path).map_err(|e| Failure::from(e).at(path))?;
    unlock_parsed(&file, path, passphrase_file)
}

fn unlock_parsed(file: &KeyFile, path: &Path, passphrase_file: Option<&Path>) -> Result<SecretKey> {
    let passphrase = if file.is_protected() {
        Some(ui::existing_passphrase(passphrase_file, path)?)
    } else {
        ui::warn_if_secret_exposed(path);
        None
    };
    file.open(passphrase.as_deref().map(String::as_str))
        .map_err(|e| Failure::from(e).at(path))
}

/// El archivo al que lleva `path` si es un enlace simbólico, para reescribir ese archivo y no
/// sustituir el enlace. No usa `canonicalize`, que en Windows devuelve rutas `\\?\`.
fn follow_links(path: &Path) -> Result<PathBuf> {
    let mut current = path.to_owned();
    for _ in 0..32 {
        let metadata =
            fs::symlink_metadata(&current).map_err(|e| Failure::from(Error::Io(e)).at(path))?;
        if !metadata.is_symlink() {
            return Ok(current);
        }
        let target = fs::read_link(&current).map_err(|e| Failure::from(Error::Io(e)).at(path))?;
        // Un destino relativo lo es respecto a la carpeta del enlace; uno absoluto la sustituye.
        current = current.parent().unwrap_or(Path::new("")).join(target);
    }
    Err(Failure::new(Kind::Error, "demasiados enlaces simbólicos").at(path))
}

/// Cuántos nombres tiene el archivo además de `path`. Reemplazarlo de forma atómica solo
/// cambia ese: los demás siguen apuntando al contenido anterior.
#[cfg(unix)]
fn other_hard_links(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).map_or(0, |m| m.nlink().saturating_sub(1))
}

/// La biblioteca estándar no da el número de enlaces en este sistema.
#[cfg(not(unix))]
fn other_hard_links(_path: &Path) -> u64 {
    0
}

fn public_path(secret: &Path) -> PathBuf {
    let mut name = secret.as_os_str().to_owned();
    name.push(".pub");
    name.into()
}

/// Las órdenes que escriben claves no admiten `-`: en las demás significa la salida
/// estándar, y aquí dejaría una clave secreta en un archivo llamado `-`.
fn must_be_a_file(output: &Path, command: &str) -> Result<()> {
    if output.as_os_str() == "-" {
        return Err(Failure::usage(format!(
            "{command} escribe siempre en un archivo"
        )));
    }
    Ok(())
}

fn keygen(args: Keygen, out: &Output) -> Result<()> {
    must_be_a_file(&args.output, "keygen")?;
    let public = public_path(&args.output);
    // Se comprueba antes de preguntar nada. No hay --force: reemplazar una clave secreta
    // puede dejar archivos sin forma de abrirse.
    for path in [&args.output, &public] {
        if fs::symlink_metadata(path).is_ok() {
            return Err(Failure::new(
                Kind::OutputExists,
                "ya existe, y keygen nunca reemplaza claves",
            )
            .at(path));
        }
    }
    let passphrase = if args.no_passphrase {
        None
    } else {
        Some(ui::new_passphrase(
            args.passphrase_file.as_deref(),
            "--passphrase-file, o usa --no-passphrase",
        )?)
    };
    let key = match args.sign {
        None => SecretKey::Encryption(Identity::generate()),
        Some(level) => SecretKey::Signing(SigningKey::generate(match level {
            Level::MlDsa44 => SignatureAlgorithm::MlDsa44,
            Level::MlDsa65 => SignatureAlgorithm::MlDsa65,
            Level::MlDsa87 => SignatureAlgorithm::MlDsa87,
        })?),
    };
    key.write_key_file(
        &args.output,
        passphrase.as_deref().map(String::as_str),
        ProtectionParams::default(),
        Overwrite::Deny,
    )
    .map_err(|e| Failure::from(e).at(&args.output))?;
    quantcrypt::write_public_file(&public, &key.public_file_text(), Overwrite::Deny).map_err(
        |e| {
            Failure::from(e)
                .at(&public)
                .hint("La clave secreta sí se ha guardado. Puedes obtener la pública con: quantcrypt key show")
        },
    )?;
    out.done(
        || {
            let mut text = format!(
                "Clave {} creada\n  id:      {}\n  secreta: {}\n  pública: {}",
                key.algorithm(),
                key.key_id(),
                ui::shown(&args.output),
                ui::shown(&public)
            );
            if passphrase.is_none() {
                text.push_str("\nAviso: la clave secreta está guardada sin cifrar.");
            }
            text.push_str("\nHaz una copia de la clave secreta: sin ella no hay forma de recuperar lo cifrado.");
            text
        },
        || {
            json!({
                "algorithm": key.algorithm(),
                "key_id": key.key_id(),
                "secret_key": args.output.display().to_string(),
                "public_key": public.display().to_string(),
                "protected": passphrase.is_some(),
            })
        },
    );
    Ok(())
}

fn key(command: KeyCommand, out: &Output) -> Result<()> {
    match command {
        KeyCommand::Show {
            key: path,
            passphrase_file,
        } => {
            // Se abre de verdad: la clave pública del archivo no es de fiar hasta entonces.
            let file = KeyFile::read(&path).map_err(|e| Failure::from(e).at(&path))?;
            let key = unlock_parsed(&file, &path, passphrase_file.as_deref())?;
            let public = key.public_file_text();
            if out.json {
                print_json(&json!({
                    "ok": true,
                    "algorithm": key.algorithm(),
                    "key_id": key.key_id(),
                    "protected": file.is_protected(),
                    "public_key": public,
                }));
            } else {
                if !out.quiet {
                    eprintln!(
                        "algoritmo: {}\nid:        {}",
                        key.algorithm(),
                        key.key_id()
                    );
                }
                // La clave pública va a stdout, para poder redirigirla a un .pub.
                io::stdout()
                    .write_all(public.as_bytes())
                    .map_err(io_failure)?;
            }
        }
        KeyCommand::Passwd {
            key: path,
            passphrase_file,
            new_passphrase_file,
            no_passphrase,
        } => {
            let key = unlock(&path, passphrase_file.as_deref())?;
            let new = if no_passphrase {
                None
            } else {
                Some(ui::new_passphrase(
                    new_passphrase_file.as_deref(),
                    "--new-passphrase-file, o usa --no-passphrase",
                )?)
            };
            let target = follow_links(&path)?;
            let others = other_hard_links(&target);
            key.write_key_file(
                &target,
                new.as_deref().map(String::as_str),
                ProtectionParams::default(),
                Overwrite::Allow,
            )
            .map_err(|e| Failure::from(e).at(&path))?;
            if others > 0 && !out.quiet {
                eprintln!(
                    "Aviso: {} tenía {others} nombre(s) más (enlaces duros). Siguen conteniendo \
                     la versión anterior, con la protección anterior: bórralos.",
                    ui::shown(&target)
                );
            }
            out.done(
                || match new {
                    Some(_) => "Passphrase actualizada.".into(),
                    None => "La clave ha quedado guardada sin cifrar.".into(),
                },
                || {
                    json!({
                        "key_id": key.key_id(),
                        "protected": new.is_some(),
                        "other_hard_links": others,
                    })
                },
            );
        }
        KeyCommand::Export {
            key: path,
            output,
            passphrase_file,
        } => {
            must_be_a_file(&output, "key export")?;
            if fs::symlink_metadata(&output).is_ok() {
                return Err(Failure::new(Kind::OutputExists, "ya existe").at(&output));
            }
            let SecretKey::Encryption(identity) = unlock(&path, passphrase_file.as_deref())? else {
                return Err(Failure::from(Error::WrongKeyType {
                    expected: "cifrado",
                    found: "firma",
                })
                .at(&path));
            };
            let secret = identity.expose_secret();
            // Sin `format!`: crearía copias del secreto que nadie borraría.
            let mut text = Zeroizing::new(String::with_capacity(secret.len() + 160));
            text.push_str("# public key: ");
            text.push_str(&identity.recipient().to_string());
            text.push('\n');
            text.push_str(&secret);
            text.push('\n');
            quantcrypt::write_secret_file(&output, &text, Overwrite::Deny)
                .map_err(|e| Failure::from(e).at(&output))?;
            out.done(
                || {
                    format!(
                        "Clave exportada SIN CIFRAR a {}\nBórrala cuando ya no la necesites.",
                        ui::shown(&output)
                    )
                },
                || json!({ "output": output.display().to_string() }),
            );
        }
    }
    Ok(())
}

fn no_json_with_stdout(out: &Output) -> Result<()> {
    if out.json {
        return Err(
            Failure::usage("--json no se puede combinar con datos en la salida estándar")
                .hint("Indica un archivo de salida con -o."),
        );
    }
    Ok(())
}

fn encrypt(args: Encrypt, out: &Output) -> Result<()> {
    let input = Place::input(args.input);
    let output = match (args.output, &input) {
        (Some(path), _) => Place::output(path),
        (None, Place::Standard) => Place::Standard,
        (None, Place::File(path)) => {
            let mut name = path.as_os_str().to_owned();
            name.push(".age");
            Place::File(name.into())
        }
    };
    let to = recipients(&args.to)?;
    let count = to.len();
    let mut encryptor = Encryptor::new(to);
    if let Some(threads) = args.threads {
        encryptor = encryptor.threads(threads);
    }

    match output {
        Place::Standard => {
            no_json_with_stdout(out)?;
            if io::stdout().is_terminal() {
                return Err(Failure::usage("no escribo datos cifrados en la terminal")
                    .hint("Indica un archivo con -o, o redirige la salida."));
            }
            encryptor.encrypt(reader(&input)?, io::stdout())?;
        }
        Place::File(output) => {
            protect(&output, &args.to.recipients_files)?;
            if let Place::File(path) = &input {
                check_input(path)?;
            }
            let cancelled = ui::cancel_on_ctrl_c();
            let mut meter = Meter::new(out.quiet || out.json, cancelled.clone());
            let bytes = match &input {
                Place::File(path) => encryptor
                    .encrypt_file(path, &output, overwrite(args.force), |p| {
                        meter.update("Cifrando", p.done, p.total)
                    })
                    .map_err(|e| interrupted(&cancelled, e).at(&output))?,
                Place::Standard => encryptor
                    .encrypt_reader_to_file(
                        ui::Stdin::new(cancelled.clone()),
                        &output,
                        overwrite(args.force),
                        |p| meter.update("Cifrando", p.done, p.total),
                    )
                    .map_err(|e| interrupted(&cancelled, e).at(&output))?,
            };
            drop(meter);
            out.done(
                || format!("Cifrado: {}", ui::shown(&output)),
                || {
                    json!({
                        "output": output.display().to_string(),
                        "bytes": bytes,
                        "recipients": count,
                    })
                },
            );
        }
    }
    Ok(())
}

/// Un error de la operación; si se pidió cancelarla, es la cancelación (código 130) aunque
/// la causa inmediata sea una lectura interrumpida.
fn interrupted(cancelled: &std::sync::atomic::AtomicBool, error: Error) -> Failure {
    if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
        Failure::from(Error::Cancelled)
    } else {
        Failure::from(error)
    }
}

/// Carga las claves de descifrado de un archivo, sea de QuantCrypt-RS o de age.
fn identities(path: &Path, passphrase_file: Option<&Path>) -> Result<Vec<Identity>> {
    let text = quantcrypt::read_secret_text(path).map_err(|e| Failure::from(e).at(path))?;
    if !KeyFile::recognizes(&text) {
        let keys = Identity::parse_file(&text).map_err(|e| Failure::from(e).at(path))?;
        ui::warn_if_secret_exposed(path);
        return Ok(keys);
    }
    let file = KeyFile::parse(&text).map_err(|e| Failure::from(e).at(path))?;
    if file.algorithm() != quantcrypt::ENCRYPTION_ALGORITHM {
        return Err(Failure::from(Error::WrongKeyType {
            expected: "cifrado",
            found: "firma",
        })
        .at(path));
    }
    match unlock_parsed(&file, path, passphrase_file)? {
        SecretKey::Encryption(identity) => Ok(vec![identity]),
        SecretKey::Signing(_) => unreachable!("el algoritmo ya se ha comprobado"),
    }
}

/// Convierte un error de descifrado en un mensaje con la pista adecuada a lo que se abrió.
fn explain_decryption_error(input: &Place, error: Error) -> Failure {
    let not_age = matches!(error, Error::NotAgeFile);
    let failure = Failure::from(error);
    match input {
        // Solo un archivo normal se puede volver a leer: una tubería ya está consumida.
        Place::File(path) if not_age && path.is_file() => match quantcrypt::inspect(path) {
            Ok(Inspection::LegacyEncrypted) => failure.at(path).hint(
                "Parece un archivo de QuantCrypt 1.x. Conviértelo primero con: quantcrypt migrate",
            ),
            Ok(Inspection::ArmoredAge) => failure
                .at(path)
                .hint("Es un archivo age con armadura ASCII, que esta versión no lee."),
            _ => failure.at(path),
        },
        Place::File(path) => failure.at(path),
        Place::Standard => failure,
    }
}

/// `decrypt --check`: descifra y autentica todo el archivo, pero descarta el resultado. No crea
/// ningún archivo, así que no deja plaintext en el disco.
fn check_decryption(
    input: &Place,
    identity_files: &[PathBuf],
    passphrase_file: Option<&Path>,
    threads: Option<std::num::NonZeroUsize>,
    out: &Output,
) -> Result<()> {
    if let Place::File(path) = input {
        check_input(path)?;
    }
    let mut keys = Vec::new();
    for path in identity_files {
        keys.extend(identities(path, passphrase_file)?);
    }
    let mut decryptor = Decryptor::new(keys);
    if let Some(threads) = threads {
        decryptor = decryptor.threads(threads);
    }
    let cancelled = ui::cancel_on_ctrl_c();
    let bytes = match input {
        Place::File(path) => decryptor.decrypt(open(path)?, io::sink()),
        Place::Standard => decryptor.decrypt(ui::Stdin::new(cancelled.clone()), io::sink()),
    }
    .map_err(|e| {
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            Failure::from(Error::Cancelled)
        } else {
            explain_decryption_error(input, e)
        }
    })?;
    out.done(
        || match input {
            Place::File(path) => format!(
                "Correcto: {} se puede descifrar ({bytes} bytes)",
                ui::shown(path)
            ),
            Place::Standard => format!("Correcto: se puede descifrar ({bytes} bytes)"),
        },
        || json!({ "verified": true, "bytes": bytes }),
    );
    Ok(())
}

fn decrypt(args: Decrypt, out: &Output) -> Result<()> {
    let input = Place::input(args.input);
    if args.check {
        return check_decryption(
            &input,
            &args.identities,
            args.passphrase_file.as_deref(),
            args.threads,
            out,
        );
    }
    let output = match (args.output, &input) {
        (Some(path), _) => Place::output(path),
        (None, Place::Standard) => Place::Standard,
        (None, Place::File(path)) => match path.extension() {
            Some(ext) if ext == "age" => Place::File(path.with_extension("")),
            _ => {
                return Err(
                    Failure::usage("no sé qué nombre darle al archivo descifrado")
                        .hint("La entrada no termina en .age: indica la salida con -o."),
                );
            }
        },
    };
    if matches!(output, Place::Standard) {
        no_json_with_stdout(out)?;
    }
    // Lo que se pueda comprobar sin la clave, se comprueba antes de pedir la passphrase.
    if let Place::File(path) = &input {
        check_input(path)?;
    }
    if let Place::File(path) = &output {
        protect(path, &args.identities)?;
        if !args.force && fs::symlink_metadata(path).is_ok() {
            return Err(Failure::from(Error::OutputExists).at(path));
        }
    }
    let mut keys = Vec::new();
    for path in &args.identities {
        keys.extend(identities(path, args.passphrase_file.as_deref())?);
    }
    let mut decryptor = Decryptor::new(keys);
    if let Some(threads) = args.threads {
        decryptor = decryptor.threads(threads);
    }

    let explain = |error: Error| explain_decryption_error(&input, error);

    match output {
        Place::Standard => {
            decryptor
                .decrypt(reader(&input)?, io::stdout())
                .map_err(|e| {
                    let incomplete = matches!(e, Error::DecryptionFailed);
                    let failure = explain(e);
                    if incomplete {
                        failure.hint(
                            "Lo que se haya escrito en la salida está incompleto: descártalo.",
                        )
                    } else {
                        failure
                    }
                })?;
        }
        Place::File(output) => {
            let cancelled = ui::cancel_on_ctrl_c();
            let mut meter = Meter::new(out.quiet || out.json, cancelled.clone());
            let progress = |p: quantcrypt::Progress| meter.update("Descifrando", p.done, p.total);
            let result = match &input {
                Place::File(path) => {
                    decryptor.decrypt_file(path, &output, overwrite(args.force), progress)
                }
                Place::Standard => decryptor.decrypt_reader_to_file(
                    ui::Stdin::new(cancelled.clone()),
                    &output,
                    overwrite(args.force),
                    progress,
                ),
            };
            drop(meter);
            let bytes = result.map_err(|e| match e {
                _ if cancelled.load(std::sync::atomic::Ordering::SeqCst) => {
                    Failure::from(Error::Cancelled)
                }
                Error::OutputExists | Error::OutputIsInput | Error::OutputNotAFile => {
                    Failure::from(e).at(&output)
                }
                other => explain(other),
            })?;
            out.done(
                || format!("Descifrado: {}", ui::shown(&output)),
                || json!({ "output": output.display().to_string(), "bytes": bytes }),
            );
        }
    }
    Ok(())
}

fn sign_file(args: Sign, out: &Output) -> Result<()> {
    let input = Place::input(args.input);
    let output = match (args.output, &input) {
        (Some(path), _) => Place::output(path),
        (None, Place::File(path)) => Place::File(signature_path(path)),
        (None, Place::Standard) => {
            return Err(Failure::usage(
                "al firmar la entrada estándar hay que indicar -o",
            ));
        }
    };
    if matches!(output, Place::Standard) {
        no_json_with_stdout(out)?;
    }
    let source = reader(&input)?;
    if let Place::File(path) = &output {
        let mut inputs = vec![args.key.clone()];
        if let Place::File(input) = &input {
            inputs.push(input.clone());
        }
        for other in &inputs {
            if same_regular_file(path, other) {
                return Err(Failure::usage(
                    "la firma no puede escribirse sobre el archivo firmado ni sobre la clave",
                )
                .at(path));
            }
        }
        if !args.force && fs::symlink_metadata(path).is_ok() {
            return Err(Failure::from(Error::OutputExists).at(path));
        }
    }
    let SecretKey::Signing(key) = unlock(&args.key, args.passphrase_file.as_deref())? else {
        return Err(Failure::from(Error::WrongKeyType {
            expected: "firma",
            found: "cifrado",
        })
        .at(&args.key));
    };
    let signature = key.sign(source)?;
    match output {
        Place::Standard => io::stdout()
            .write_all(signature.to_text().as_bytes())
            .map_err(io_failure)?,
        Place::File(path) => {
            quantcrypt::write_public_file(&path, &signature.to_text(), overwrite(args.force))
                .map_err(|e| Failure::from(e).at(&path))?;
            out.done(
                || {
                    format!(
                        "Firma: {}  ({}, clave {})",
                        ui::shown(&path),
                        signature.algorithm(),
                        signature.key_id()
                    )
                },
                || {
                    json!({
                        "output": path.display().to_string(),
                        "algorithm": signature.algorithm().name(),
                        "key_id": signature.key_id(),
                    })
                },
            );
        }
    }
    Ok(())
}

fn signature_path(input: &Path) -> PathBuf {
    let mut name = input.as_os_str().to_owned();
    name.push(".qsig");
    name.into()
}

fn read_limited(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open(path)?
        .take(sign::MAX_TEXT_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_failure(e).at(path))?;
    if bytes.len() > sign::MAX_TEXT_LEN {
        return Err(Failure::new(
            Kind::Error,
            "es demasiado grande para ser una firma o una clave pública",
        )
        .at(path));
    }
    Ok(bytes)
}

fn verify(args: Verify, out: &Output) -> Result<()> {
    let input = Place::input(args.input);
    let signature_path = match (&args.signature, &input, args.legacy) {
        (Some(path), _, _) => path.clone(),
        (None, Place::File(path), false) => signature_path(path),
        _ => return Err(Failure::usage("indica el archivo de firma con -s")),
    };
    let key_bytes = read_limited(&args.public_key)?;
    let signature_bytes = read_limited(&signature_path)?;
    let key_text = String::from_utf8_lossy(&key_bytes);

    if args.legacy {
        let key = legacy::ArmoredKey::parse(&key_text)
            .map_err(|e| Failure::new(Kind::Error, e.to_string()).at(&args.public_key))?;
        let algorithm = sign::verify_legacy(&key, reader(&input)?, &signature_bytes)?;
        out.done(
            || format!("Firma válida (formato antiguo de QuantCrypt 1.x, {algorithm})"),
            || json!({ "valid": true, "algorithm": algorithm.name(), "legacy": true }),
        );
        return Ok(());
    }

    let key = VerifyingKey::parse(&key_text).map_err(|e| {
        let failure = Failure::from(e).at(&args.public_key);
        if legacy::ArmoredKey::parse(&key_text).is_ok() {
            failure.hint(
                "Es una clave de QuantCrypt 1.x. Para verificar firmas antiguas, añade --legacy.",
            )
        } else {
            failure
        }
    })?;
    let signature = Signature::parse(&String::from_utf8_lossy(&signature_bytes))
        .map_err(|e| Failure::from(e).at(&signature_path))?;
    key.verify(reader(&input)?, &signature)?;
    out.done(
        || format!("Firma válida ({}, clave {})", key.algorithm(), key.key_id()),
        || {
            json!({
                "valid": true,
                "algorithm": key.algorithm().name(),
                "key_id": key.key_id(),
                "legacy": false,
            })
        },
    );
    Ok(())
}

fn old_decryptor(args: &Migrate) -> Result<legacy::Decryptor> {
    let mut decryptor = if let Some(path) = &args.old_key {
        let text = quantcrypt::read_secret_text(path).map_err(|e| Failure::from(e).at(path))?;
        let key = legacy::SecretKey::from_armored(&text)
            .map_err(|e| Failure::new(Kind::Error, e.to_string()).at(path))?;
        // QuantCrypt 1.x no restringía los permisos de las claves que guardaba.
        ui::warn_if_secret_exposed(path);
        legacy::Decryptor::with_secret_key(key)
    } else {
        let path = args
            .old_symmetric_key
            .as_ref()
            .expect("clap exige una de las dos claves");
        let mut bytes = Zeroizing::new(Vec::with_capacity(65));
        open(path)?
            .take(65)
            .read_to_end(&mut bytes)
            .map_err(|e| io_failure(e).at(path))?;
        let key = legacy::SymmetricKey::from_slice(&bytes).ok_or_else(|| {
            Failure::new(Kind::Error, "la clave simétrica debe medir 64 bytes").at(path)
        })?;
        ui::warn_if_secret_exposed(path);
        legacy::Decryptor::with_symmetric_key(key)
    };
    if let Some(hex) = &args.context {
        decryptor = decryptor.context(parse_hex(hex)?);
    }
    if let Some(size) = args.chunk_size {
        decryptor = decryptor.chunk_size(legacy::ChunkSize::Exact(size));
    }
    if let Some(spec) = &args.kdf {
        let numbers: Vec<u32> = spec
            .split(',')
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| Failure::usage("--kdf espera cuatro números separados por comas"))?;
        let [memory_kib, iterations, parallelism, salt_len] = numbers[..] else {
            return Err(Failure::usage(
                "--kdf espera cuatro números separados por comas",
            ));
        };
        decryptor = decryptor.kdf_params(legacy::KdfParams {
            memory_kib,
            iterations,
            parallelism,
            salt_len: salt_len as usize,
        });
    }
    Ok(decryptor)
}

fn parse_hex(text: &str) -> Result<Vec<u8>> {
    let invalid = || Failure::usage("--context espera bytes en hexadecimal");
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| invalid()))
        .collect()
}

fn migrate(args: Migrate, out: &Output) -> Result<()> {
    let to = recipients(&args.to)?;
    let output = match &args.output {
        Some(path) if path.as_os_str() == "-" => {
            return Err(Failure::usage("migrate escribe siempre en un archivo"));
        }
        Some(path) => path.clone(),
        None => match args.input.extension() {
            Some(ext) if ext == "kptn" => args.input.with_extension("age"),
            _ => {
                let mut name = args.input.as_os_str().to_owned();
                name.push(".age");
                name.into()
            }
        },
    };
    check_input(&args.input)?;
    let keys = args.old_key.iter().chain(&args.old_symmetric_key);
    protect(&output, keys.chain(&args.to.recipients_files))?;
    let decryptor = old_decryptor(&args)?;
    let mut encryptor = Encryptor::new(to);
    if let Some(threads) = args.threads {
        encryptor = encryptor.threads(threads);
    }

    let mut meter = Meter::new(out.quiet || out.json, ui::cancel_on_ctrl_c());
    let result = encryptor.migrate_file(
        &decryptor,
        &args.input,
        &output,
        overwrite(args.force),
        |p| {
            let label = match p.phase {
                legacy::Phase::DerivingKey => "Derivando la clave",
                legacy::Phase::Verifying => "Comprobando",
                legacy::Phase::Decrypting => "Convirtiendo",
            };
            meter.update(label, p.done, (p.total > 0).then_some(p.total))
        },
    );
    drop(meter);
    let metadata = result.map_err(|e| match e {
        Error::OutputExists | Error::OutputIsInput | Error::OutputNotAFile => {
            Failure::from(e).at(&output)
        }
        Error::DecryptionFailed => Failure::from(e).at(&args.input).hint(
            "Si la clave es la correcta, puede que se cifrara con opciones no estándar: \
             prueba --kdf, --context o --chunk-size.",
        ),
        other => Failure::from(other).at(&args.input),
    })?;
    let name = metadata
        .original_name
        .as_ref()
        .and_then(|n| n.safe_file_name().map(str::to_owned));
    out.done(
        || {
            let mut text = format!("Convertido: {}", ui::shown(&output));
            if let Some(name) = &name {
                text.push_str(&format!("\n  nombre del archivo original: {name}"));
            }
            text.push_str(&format!(
                "\n{} no se ha borrado. Antes de borrarlo, comprueba el nuevo con: \
                 quantcrypt decrypt --check -i <tu clave secreta> {}",
                ui::shown(&args.input),
                ui::shown(&output)
            ));
            text
        },
        || {
            json!({
                "output": output.display().to_string(),
                "bytes": metadata.plaintext_len,
                "original_name": name,
            })
        },
    );
    Ok(())
}

fn inspect(args: Inspect, out: &Output) -> Result<()> {
    let found = quantcrypt::inspect(&args.file).map_err(|e| Failure::from(e).at(&args.file))?;
    let id = |id: &Option<String>| id.clone().unwrap_or_else(|| "desconocido".into());
    let (text, value) = match &found {
        Inspection::Encrypted {
            post_quantum,
            other,
            header_len,
        } => {
            let mut text = format!(
                "Archivo cifrado age v1\n  destinatarios poscuánticos (mlkem768x25519): {post_quantum}\n  cabecera: {header_len} bytes"
            );
            if !other.is_empty() {
                text.push_str(&format!(
                    "\n  otras entradas: {}\n  (age añade una entrada de relleno de tipo aleatorio; es normal)",
                    other.join(", ")
                ));
            }
            (text, json!({ "kind": "age", "post_quantum_recipients": post_quantum, "other_stanzas": other, "header_bytes": header_len }))
        }
        Inspection::ArmoredAge => (
            "Archivo cifrado age con armadura ASCII (esta versión no lo descifra)".into(),
            json!({ "kind": "age-armored" }),
        ),
        Inspection::SecretKey {
            algorithm,
            key_id,
            protected,
        } => (
            format!(
                "Clave secreta de QuantCrypt-RS\n  algoritmo: {algorithm}\n  id: {}\n  passphrase: {}",
                id(key_id),
                if *protected { "sí" } else { "no" }
            ),
            json!({ "kind": "secret-key", "algorithm": algorithm, "key_id": key_id, "protected": protected }),
        ),
        Inspection::AgeIdentity => (
            "Clave secreta en formato age, sin cifrar".into(),
            json!({ "kind": "age-identity" }),
        ),
        Inspection::Recipient { key_id } => (
            format!("Clave pública de cifrado (mlkem768x25519)\n  id: {key_id}"),
            json!({ "kind": "recipient", "key_id": key_id }),
        ),
        Inspection::VerifyingKey { algorithm, key_id } => (
            format!("Clave pública de firma ({algorithm})\n  id: {key_id}"),
            json!({ "kind": "verifying-key", "algorithm": algorithm, "key_id": key_id }),
        ),
        Inspection::Signature { algorithm, key_id } => (
            format!("Firma de QuantCrypt-RS (sin verificar)\n  algoritmo: {algorithm}\n  dice ser de la clave: {key_id}"),
            json!({ "kind": "signature", "algorithm": algorithm, "key_id": key_id }),
        ),
        Inspection::LegacyEncrypted => (
            "Parece un archivo cifrado con QuantCrypt 1.x (.kptn)\n  Se convierte al formato nuevo con: quantcrypt migrate".into(),
            json!({ "kind": "legacy-encrypted" }),
        ),
        Inspection::LegacyKey { algorithm, kind } => (
            format!("Clave de QuantCrypt 1.x (.qc)\n  algoritmo: {algorithm:?}\n  tipo: {}",
                if *kind == legacy::KeyKind::Secret { "secreta" } else { "pública" }),
            json!({ "kind": "legacy-key", "algorithm": format!("{algorithm:?}"),
                "secret": *kind == legacy::KeyKind::Secret }),
        ),
        _ => ("Formato no reconocido".into(), json!({ "kind": "unknown" })),
    };
    if out.json {
        let mut value = value;
        value["ok"] = json!(true);
        print_json(&value);
    } else {
        println!("{text}");
    }
    Ok(())
}
