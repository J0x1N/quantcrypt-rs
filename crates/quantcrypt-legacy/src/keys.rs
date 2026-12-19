//! Claves `.qc`: base64 entre líneas `-----BEGIN … KEY-----` / `-----END … KEY-----`.

use std::fmt;

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::{KeyError, kem};

/// Algoritmos que QuantCrypt 1.x podía escribir en una clave `.qc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    /// ML-KEM-512 (FIPS 203).
    MlKem512,
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
    /// Falcon-512, ronda 3. Se reconoce la clave, pero no hay operaciones.
    Falcon512,
    /// Falcon-1024, ronda 3. Se reconoce la clave, pero no hay operaciones.
    Falcon1024,
    /// SPHINCS+-SHAKE-256f-simple, ronda 3. Se reconoce la clave, pero no hay operaciones.
    FastSphincs,
    /// SPHINCS+-SHAKE-256s-simple, ronda 3. Se reconoce la clave, pero no hay operaciones.
    SmallSphincs,
}

impl Algorithm {
    fn from_armor_name(name: &str) -> Option<Self> {
        Some(match name {
            "MLKEM512" => Self::MlKem512,
            "MLKEM768" => Self::MlKem768,
            "MLKEM1024" => Self::MlKem1024,
            "MLDSA44" => Self::MlDsa44,
            "MLDSA65" => Self::MlDsa65,
            "MLDSA87" => Self::MlDsa87,
            "FALCON512" => Self::Falcon512,
            "FALCON1024" => Self::Falcon1024,
            "FASTSPHINCS" => Self::FastSphincs,
            "SMALLSPHINCS" => Self::SmallSphincs,
            _ => return None,
        })
    }

    /// Longitud en bytes de una clave de este algoritmo.
    pub fn key_len(self, kind: KeyKind) -> usize {
        let (public, secret) = match self {
            Self::MlKem512 => (800, 1632),
            Self::MlKem768 => (1184, 2400),
            Self::MlKem1024 => (1568, 3168),
            Self::MlDsa44 => (1312, 2560),
            Self::MlDsa65 => (1952, 4032),
            Self::MlDsa87 => (2592, 4896),
            Self::Falcon512 => (897, 1281),
            Self::Falcon1024 => (1793, 2305),
            Self::FastSphincs | Self::SmallSphincs => (64, 128),
        };
        match kind {
            KeyKind::Public => public,
            KeyKind::Secret => secret,
        }
    }

    pub(crate) fn kem_ciphertext_len(self) -> Option<usize> {
        match self {
            Self::MlKem512 => Some(768),
            Self::MlKem768 => Some(1088),
            Self::MlKem1024 => Some(1568),
            _ => None,
        }
    }
}

/// Tipo de clave declarado en la cabecera.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// Clave pública.
    Public,
    /// Clave secreta.
    Secret,
}

/// Una clave `.qc` ya decodificada. Los bytes se borran de memoria al soltarla.
pub struct ArmoredKey {
    algorithm: Algorithm,
    kind: KeyKind,
    bytes: Zeroizing<Vec<u8>>,
}

impl ArmoredKey {
    /// Decodifica el contenido de un archivo `.qc` y comprueba su longitud.
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        let text = text.trim_ascii();
        let rest = text
            .strip_prefix("-----BEGIN ")
            .ok_or(KeyError::Malformed)?;
        let (label, rest) = rest.split_once(" KEY-----").ok_or(KeyError::Malformed)?;
        let rest = rest
            .strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix('\n'))
            .ok_or(KeyError::Malformed)?;
        let body = rest
            .strip_suffix(" KEY-----")
            .and_then(|r| r.strip_suffix(label))
            .and_then(|r| r.strip_suffix("-----END "))
            .and_then(|r| r.strip_suffix('\n'))
            .ok_or(KeyError::Malformed)?;

        let (name, kind) = label.split_once(' ').ok_or(KeyError::Malformed)?;
        let kind = match kind {
            "PUBLIC" => KeyKind::Public,
            "SECRET" => KeyKind::Secret,
            _ => return Err(KeyError::Malformed),
        };
        let algorithm = Algorithm::from_armor_name(name).ok_or(KeyError::UnknownAlgorithm)?;

        let expected = algorithm.key_len(kind);
        let mut encoded = Zeroizing::new(String::with_capacity(expected.div_ceil(3) * 4));
        for c in body.chars() {
            if c.is_ascii_whitespace() {
                continue;
            }
            if encoded.len() == expected.div_ceil(3) * 4 {
                return Err(KeyError::WrongLength);
            }
            if !c.is_ascii() {
                return Err(KeyError::Malformed);
            }
            encoded.push(c);
        }
        let mut bytes = Zeroizing::new(vec![0u8; expected.div_ceil(3) * 3]);
        let len = Base64::decode(encoded.as_bytes(), &mut bytes)
            .map_err(|e| match e {
                base64ct::Error::InvalidLength => KeyError::WrongLength,
                base64ct::Error::InvalidEncoding => KeyError::Malformed,
            })?
            .len();
        if len != expected {
            return Err(KeyError::WrongLength);
        }
        bytes.truncate(len);
        Ok(Self {
            algorithm,
            kind,
            bytes,
        })
    }

    /// Algoritmo declarado en la cabecera.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Si es una clave pública o secreta.
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// Bytes de la clave, en la codificación de PQClean.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for ArmoredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArmoredKey")
            .field("algorithm", &self.algorithm)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Clave secreta ML-KEM con la que descifrar archivos v1.
pub struct SecretKey {
    algorithm: Algorithm,
    pub(crate) kem: Box<dyn kem::Kem + Send + Sync>,
}

impl SecretKey {
    /// Carga una clave secreta ML-KEM desde el contenido de un archivo `.qc`.
    pub fn from_armored(text: &str) -> Result<Self, KeyError> {
        let key = ArmoredKey::parse(text)?;
        if key.kind != KeyKind::Secret || key.algorithm.kem_ciphertext_len().is_none() {
            return Err(KeyError::NotAKemSecretKey);
        }
        let kem = kem::load(key.algorithm, &key.bytes).ok_or(KeyError::Invalid)?;
        Ok(Self {
            algorithm: key.algorithm,
            kem,
        })
    }

    /// Algoritmo de la clave.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Clave simétrica de 64 bytes, como la que recibía `KryptonFile`.
pub struct SymmetricKey(pub(crate) Zeroizing<[u8; 64]>);

impl SymmetricKey {
    /// Crea la clave a partir de sus 64 bytes.
    pub fn new(bytes: [u8; 64]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Crea la clave a partir de una porción de 64 bytes, sin dejar copias intermedias sin
    /// borrar. `None` si no mide 64 bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let mut key = Zeroizing::new([0u8; 64]);
        if bytes.len() != key.len() {
            return None;
        }
        key.copy_from_slice(bytes);
        Some(Self(key))
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymmetricKey(…)")
    }
}
