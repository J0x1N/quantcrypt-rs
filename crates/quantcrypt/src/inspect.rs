//! Identificación de archivos sin descifrarlos ni necesitar ninguna clave.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use crate::keyfile::KeyFile;
use crate::sign::{Signature, VerifyingKey};
use crate::{ENCRYPTION_ALGORITHM, Error, Recipient, header};

/// Qué es un archivo, según su contenido. **Nada de esto está autenticado.**
#[derive(Debug)]
#[non_exhaustive]
pub enum Inspection {
    /// Un archivo age v1 binario.
    Encrypted {
        /// Número de destinatarios poscuánticos (`mlkem768x25519`).
        post_quantum: usize,
        /// Tipos del resto de entradas de la cabecera. age añade a propósito una entrada
        /// de relleno de tipo aleatorio, así que esto no está vacío en archivos normales.
        other: Vec<String>,
        /// Tamaño de la cabecera en bytes.
        header_len: usize,
    },
    /// Un archivo age con armadura ASCII.
    ArmoredAge,
    /// Una clave secreta de QuantCrypt-RS.
    SecretKey {
        /// Algoritmo declarado.
        algorithm: String,
        /// Identificador de la clave pública declarada.
        key_id: Option<String>,
        /// Si está protegida con passphrase.
        protected: bool,
    },
    /// Una clave secreta en el formato de texto de age.
    AgeIdentity,
    /// Una clave pública de cifrado.
    Recipient {
        /// Identificador de la clave.
        key_id: String,
    },
    /// Una clave pública de firma.
    VerifyingKey {
        /// Algoritmo.
        algorithm: String,
        /// Identificador de la clave.
        key_id: String,
    },
    /// Una firma de archivo.
    Signature {
        /// Algoritmo declarado.
        algorithm: String,
        /// Identificador de la clave que dice haberla hecho.
        key_id: String,
    },
    /// Probablemente un archivo cifrado con QuantCrypt 1.x.
    #[cfg(feature = "legacy")]
    LegacyEncrypted,
    /// Una clave `.qc` de QuantCrypt 1.x.
    #[cfg(feature = "legacy")]
    LegacyKey {
        /// Algoritmo declarado.
        algorithm: quantcrypt_legacy::Algorithm,
        /// Pública o secreta.
        kind: quantcrypt_legacy::KeyKind,
    },
    /// Ninguna de las anteriores.
    Unknown,
}

/// Lo que se lee del principio de un archivo para reconocer los formatos de texto.
const TEXT_LIMIT: u64 = 64 * 1024;

/// Identifica el archivo que hay en `path`. Lee como mucho unos cientos de KiB.
pub fn inspect(path: &Path) -> Result<Inspection, Error> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();

    match header::read_raw(&mut BufReader::new(&mut file)) {
        Ok(raw) => return Ok(describe_age(&raw)),
        Err(Error::DecryptionFailed) => return Err(Error::DecryptionFailed),
        Err(Error::NotAgeFile) => {}
        Err(other) => return Err(other),
    }

    file.seek(SeekFrom::Start(0))?;
    let mut head = zeroize::Zeroizing::new(Vec::new());
    (&mut file).take(TEXT_LIMIT).read_to_end(&mut head)?;
    // Un archivo cifrado puede ser de cualquier tamaño: basta con cómo empieza.
    if head.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
        return Ok(Inspection::ArmoredAge);
    }
    if let Ok(text) = std::str::from_utf8(&head)
        && size <= TEXT_LIMIT
        && let Some(found) = describe_text(text)
    {
        return Ok(found);
    }

    #[cfg(feature = "legacy")]
    if looks_like_kptn(&head, size) {
        return Ok(Inspection::LegacyEncrypted);
    }
    Ok(Inspection::Unknown)
}

fn describe_age(raw: &[u8]) -> Inspection {
    let mut post_quantum = 0;
    let mut other = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let Some(rest) = line.strip_prefix(b"-> ") else {
            continue;
        };
        let tag = rest.split(|&b| b == b' ').next().unwrap_or_default();
        if tag == ENCRYPTION_ALGORITHM.as_bytes() {
            post_quantum += 1;
        } else {
            // El tipo lo escribe quien hizo el archivo: se escapa antes de mostrarlo.
            other.push(tag.escape_ascii().to_string());
        }
    }
    Inspection::Encrypted {
        post_quantum,
        other,
        header_len: raw.len(),
    }
}

fn describe_text(text: &str) -> Option<Inspection> {
    if KeyFile::recognizes(text) {
        let key = KeyFile::parse(text).ok()?;
        return Some(Inspection::SecretKey {
            algorithm: key.algorithm().to_owned(),
            key_id: key.key_id(),
            protected: key.is_protected(),
        });
    }
    if let Ok(signature) = Signature::parse(text) {
        return Some(Inspection::Signature {
            algorithm: signature.algorithm().to_string(),
            key_id: signature.key_id().to_owned(),
        });
    }
    if let Ok(key) = VerifyingKey::parse(text) {
        return Some(Inspection::VerifyingKey {
            algorithm: key.algorithm().to_string(),
            key_id: key.key_id(),
        });
    }
    let first = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    if first.starts_with("AGE-SECRET-KEY-") {
        return Some(Inspection::AgeIdentity);
    }
    if let Ok(recipient) = Recipient::parse(first) {
        return Some(Inspection::Recipient {
            key_id: recipient.key_id(),
        });
    }
    #[cfg(feature = "legacy")]
    if let Ok(key) = quantcrypt_legacy::ArmoredKey::parse(text) {
        return Some(Inspection::LegacyKey {
            algorithm: key.algorithm(),
            kind: key.kind(),
        });
    }
    None
}

/// Un `.kptn` empieza con dos números de diez cifras: longitud de cabecera y tamaño de bloque.
#[cfg(feature = "legacy")]
fn looks_like_kptn(head: &[u8], size: u64) -> bool {
    size >= 180 && head.len() >= 20 && head[..20].iter().all(u8::is_ascii_digit)
}
