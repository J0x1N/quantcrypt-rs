//! Cifrado poscuántico de archivos.
//!
//! - **Cifrado**: formato [age](https://age-encryption.org) v1 con destinatarios híbridos
//!   ML-KEM-768 + X25519. Los archivos son intercambiables con otras implementaciones de age.
//! - **Firmas**: ML-DSA 44/65/87 (FIPS 204), en [`sign`].
//! - **QuantCrypt 1.x**: lectura de archivos `.kptn`, claves `.qc` y firmas ML-DSA antiguas,
//!   y migración al formato nuevo. Tras la *feature* `legacy`.
//!
//! La biblioteca no imprime, no pregunta nada y no termina el proceso.
//!
//! ```
//! use quantcrypt::{Decryptor, Encryptor, Identity};
//!
//! let identity = Identity::generate();
//!
//! let mut sealed = Vec::new();
//! Encryptor::new(vec![identity.recipient()]).encrypt(&b"hola"[..], &mut sealed)?;
//!
//! let mut opened = Vec::new();
//! Decryptor::new(vec![identity]).decrypt(&sealed[..], &mut opened)?;
//! assert_eq!(opened, b"hola");
//! # Ok::<(), quantcrypt::Error>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod engine;
mod error;
mod header;
mod inspect;
mod kdf;
mod keyfile;
mod keys;
mod output;
mod private_file;
pub mod sign;
mod stream;

/// Solo para los tests de fuzzing y de comparación; no es parte de la API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::stream::differential::*;
}

pub use engine::{Decryptor, Encryptor, MAX_THREADS, Progress};
pub use error::Error;
pub use inspect::{Inspection, inspect};
pub use keyfile::{
    KeyFile, MIN_PASSPHRASE_CHARS, ProtectionParams, SecretKey, read_secret_text,
    write_public_file, write_secret_file,
};
pub use keys::{ENCRYPTION_ALGORITHM, Identity, Recipient};
pub use output::{Overwrite, remove_unfinished_outputs};
pub use private_file::FileProtection;

/// Lectura de archivos `.kptn` y claves `.qc` creados con QuantCrypt 1.x.
#[cfg(feature = "legacy")]
pub use quantcrypt_legacy as legacy;

/// Identificador corto de una clave pública: 128 bits de SHA3-256, en hexadecimal.
fn key_id(algorithm: &str, public_key: &[u8]) -> String {
    use sha3::{Digest, Sha3_256};
    let digest = Sha3_256::new()
        .chain_update(b"quantcrypt-rs/key-id/v1\n")
        .chain_update(algorithm.as_bytes())
        .chain_update(b"\n")
        .chain_update(public_key)
        .finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}
