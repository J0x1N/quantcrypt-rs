//! Claves de cifrado: identidades y destinatarios híbridos ML-KEM-768 + X25519.

use std::fmt;
use std::str::FromStr;

use age_core::secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::Error;

/// Nombre del algoritmo de cifrado, tal como aparece en la cabecera age.
pub const ENCRYPTION_ALGORITHM: &str = "mlkem768x25519";

/// Clave secreta de descifrado (ML-KEM-768 + X25519).
pub struct Identity(age::pq::Identity);

impl Identity {
    /// Genera una clave nueva con el generador aleatorio del sistema.
    pub fn generate() -> Self {
        Self(age::pq::Identity::generate())
    }

    /// Interpreta una línea `AGE-SECRET-KEY-PQ-1…`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.starts_with("AGE-SECRET-KEY-1") {
            return Err(Error::InvalidSecretKey(
                "es una clave age clásica (X25519), que no es poscuántica",
            ));
        }
        age::pq::Identity::from_str(text)
            .map(Self)
            .map_err(|_| Error::InvalidSecretKey("se esperaba AGE-SECRET-KEY-PQ-1…"))
    }

    /// Interpreta un archivo de identidades de age: una clave por línea, con líneas en
    /// blanco y comentarios `#`. Es lo que escribe `age-keygen -pq`.
    pub fn parse_file(text: &str) -> Result<Vec<Self>, Error> {
        let keys: Vec<Self> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(Self::parse)
            .collect::<Result<_, _>>()?;
        if keys.is_empty() {
            return Err(Error::InvalidSecretKey(
                "el archivo no contiene ninguna clave",
            ));
        }
        Ok(keys)
    }

    /// El destinatario (clave pública) que corresponde a esta clave.
    pub fn recipient(&self) -> Recipient {
        Recipient(self.0.to_public())
    }

    /// La clave en formato `AGE-SECRET-KEY-PQ-1…`. **Es el secreto en claro.**
    pub fn expose_secret(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.to_string().expose_secret().to_owned())
    }

    pub(crate) fn as_age(&self) -> &dyn age::Identity {
        &self.0
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(…)")
    }
}

/// Clave pública de cifrado: a quién se cifra un archivo.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient(age::pq::Recipient);

impl Recipient {
    /// Interpreta un destinatario `age1pq1…`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        match age::pq::Recipient::from_str(text) {
            Ok(recipient) => Ok(Self(recipient)),
            Err(_) if text.starts_with("age1") && !text.starts_with("age1pq1") => {
                Err(Error::InvalidRecipient(
                    "es un destinatario age clásico, que no es poscuántico (se esperaba age1pq1…)",
                ))
            }
            Err(_) => Err(Error::InvalidRecipient("se esperaba age1pq1…")),
        }
    }

    /// Interpreta un archivo de destinatarios de age: uno por línea, con líneas en blanco
    /// y comentarios `#`.
    pub fn parse_file(text: &str) -> Result<Vec<Self>, Error> {
        let keys: Vec<Self> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(Self::parse)
            .collect::<Result<_, _>>()?;
        if keys.is_empty() {
            return Err(Error::NoRecipients);
        }
        Ok(keys)
    }

    /// Identificador corto para comparar claves a simple vista.
    pub fn key_id(&self) -> String {
        crate::key_id(ENCRYPTION_ALGORITHM, self.to_string().as_bytes())
    }

    pub(crate) fn as_age(&self) -> &dyn age::Recipient {
        &self.0
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Recipient({})", self.key_id())
    }
}
