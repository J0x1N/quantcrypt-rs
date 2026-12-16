//! Lector de archivos `.kptn` y claves `.qc` creados con QuantCrypt 1.x (Python).
//!
//! Este crate **solo lee**. No existe, ni está previsto, un modo de escritura de v1.
//!
//! Garantías de la API:
//!
//! - No se entrega ningún dato descifrado antes de haber autenticado el archivo completo.
//! - [`Decryptor::decrypt_file`] escribe en un temporal y solo lo mueve a su destino si
//!   todo ha ido bien. Si falla o se cancela, el destino queda como estaba.
//! - Nunca se sobrescribe un archivo existente salvo con [`Overwrite::Allow`], y nunca
//!   el propio archivo de entrada.
//! - Todo problema con el contenido o con la clave produce el mismo error,
//!   [`Error::DecryptionFailed`].
//! - Ninguna ruta se deriva del contenido del archivo. Ver [`UntrustedName`].
//!
//! ```no_run
//! use quantcrypt_legacy::{Decryptor, Overwrite, SecretKey};
//! use std::path::Path;
//!
//! let armored = std::fs::read_to_string("clave.qc")?;
//! let decryptor = Decryptor::with_secret_key(SecretKey::from_armored(&armored)?);
//! decryptor.decrypt_file(Path::new("informe.kptn"), Path::new("informe.pdf"), Overwrite::Deny)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod decrypt;
mod eax;
mod error;
mod format;
mod kdf;
mod kem;
mod keys;
mod name;

pub use decrypt::{Decryptor, Metadata, Overwrite, Phase, Progress};
pub use error::{Error, KeyError};
pub use format::ChunkSize;
pub use kdf::KdfParams;
pub use keys::{Algorithm, ArmoredKey, KeyKind, SecretKey, SymmetricKey};
pub use name::UntrustedName;
