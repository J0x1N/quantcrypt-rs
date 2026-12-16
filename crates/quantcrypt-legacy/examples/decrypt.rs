//! Descifra un archivo v1. Ejemplo de uso de la API, y lo que ejecutan la prueba
//! diferencial y los benchmarks. No es la herramienta de terminal (eso es la fase 4).
//!
//! ```text
//! decrypt <entrada> <salida> --secret-key <clave.qc> [--kdf KIB,PASADAS,CARRILES,SALT]
//! decrypt <entrada> <salida> --symmetric-key <64-bytes-en-crudo>
//!         [--context <hex>] [--chunk-size <bytes>]
//! ```

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use quantcrypt_legacy::{ChunkSize, Decryptor, KdfParams, Overwrite, SecretKey, SymmetricKey};

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let input = PathBuf::from(args.next().ok_or("falta la entrada")?);
    let output = PathBuf::from(args.next().ok_or("falta la salida")?);

    let mut decryptor = None;
    let mut context = None;
    let mut chunk_size = ChunkSize::Auto;
    let mut kdf = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("falta el valor de una opción")?;
        let text = || value.to_str().ok_or("opción no válida");
        match flag.to_str() {
            Some("--secret-key") => {
                let armored = std::fs::read_to_string(&value)?;
                decryptor = Some(Decryptor::with_secret_key(SecretKey::from_armored(
                    &armored,
                )?));
            }
            Some("--symmetric-key") => {
                let bytes: [u8; 64] = std::fs::read(&value)?
                    .try_into()
                    .map_err(|_| "la clave simétrica debe medir 64 bytes")?;
                decryptor = Some(Decryptor::with_symmetric_key(SymmetricKey::new(bytes)));
            }
            Some("--context") => context = Some(hex(text()?)?),
            Some("--chunk-size") => chunk_size = ChunkSize::Exact(text()?.parse()?),
            Some("--kdf") => {
                let v: Vec<u32> = text()?
                    .split(',')
                    .map(str::parse)
                    .collect::<Result<_, _>>()?;
                let [memory_kib, iterations, parallelism, salt_len] = v[..]
                    .try_into()
                    .map_err(|_| "--kdf necesita cuatro números")?;
                kdf = Some(KdfParams {
                    memory_kib,
                    iterations,
                    parallelism,
                    salt_len: salt_len as usize,
                });
            }
            _ => return Err("opción desconocida".into()),
        }
    }

    let mut decryptor = decryptor.ok_or("falta --secret-key o --symmetric-key")?;
    if let Some(context) = context {
        decryptor = decryptor.context(context);
    }
    if let Some(params) = kdf {
        decryptor = decryptor.kdf_params(params);
    }
    decryptor
        .chunk_size(chunk_size)
        .decrypt_file(&input, &output, Overwrite::Deny)?;
    Ok(())
}

fn hex(s: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err("hexadecimal no válido".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
