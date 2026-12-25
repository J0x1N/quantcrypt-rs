use std::io;

/// Errores de la biblioteca.
///
/// Los mensajes no contienen nunca material de claves, passphrases ni datos descifrados.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// La entrada no empieza como un archivo age v1 binario.
    #[error("no es un archivo age")]
    NotAgeFile,

    /// El archivo parece bien formado, pero ninguna de las claves dadas lo abre.
    #[error("ninguna de las claves indicadas puede descifrar este archivo")]
    NoMatchingKey,

    /// El archivo está dañado, truncado o ha sido modificado.
    #[error("no se pudo descifrar: el archivo está dañado, incompleto o ha sido modificado")]
    DecryptionFailed,

    /// No se ha indicado ningún destinatario.
    #[error("hace falta al menos un destinatario")]
    NoRecipients,

    /// Se han indicado más destinatarios de los admitidos.
    #[error("demasiados destinatarios: el máximo es {max}")]
    TooManyRecipients {
        /// Número máximo de destinatarios.
        max: usize,
    },

    /// El texto no es un destinatario poscuántico válido.
    #[error("destinatario no válido: {0}")]
    InvalidRecipient(&'static str),

    /// El texto no es una clave secreta válida.
    #[error("clave secreta no válida: {0}")]
    InvalidSecretKey(&'static str),

    /// El texto no es una clave pública de firma válida.
    #[error("clave pública no válida: {0}")]
    InvalidPublicKey(&'static str),

    /// La clave es de otro tipo (de firma donde se esperaba de cifrado, o al revés).
    #[error("esta clave es de {found}, y aquí hace falta una de {expected}")]
    WrongKeyType {
        /// Uso que se necesitaba.
        expected: &'static str,
        /// Uso de la clave recibida.
        found: &'static str,
    },

    /// La clave está protegida y no se ha dado passphrase.
    #[error("la clave está protegida con passphrase")]
    PassphraseRequired,

    /// La passphrase no abre la clave.
    #[error("passphrase incorrecta, o el archivo de clave está dañado")]
    WrongPassphrase,

    /// La passphrase nueva no cumple el mínimo.
    #[error("la passphrase debe tener al menos {min} caracteres")]
    WeakPassphrase {
        /// Longitud mínima, en caracteres.
        min: usize,
    },

    /// El archivo de firma no tiene la estructura esperada.
    #[error("archivo de firma no válido: {0}")]
    InvalidSignatureFile(&'static str),

    /// La firma la hizo otra clave.
    #[error("la firma es de la clave {signature}, no de la clave {key}")]
    SignerMismatch {
        /// Identificador de clave que declara la firma.
        signature: String,
        /// Identificador de la clave pública con la que se quería verificar.
        key: String,
    },

    /// La firma no corresponde a estos datos y esta clave.
    #[error("la firma NO es válida")]
    BadSignature,

    /// El archivo de salida ya existe y no se ha permitido sobrescribirlo.
    #[error("el archivo de salida ya existe")]
    OutputExists,

    /// La salida y la entrada son el mismo archivo.
    #[error("la salida es el propio archivo de entrada")]
    OutputIsInput,

    /// La ruta de salida existe y no es un archivo normal.
    #[error("la ruta de salida existe y no es un archivo normal")]
    OutputNotAFile,

    /// El sistema no pudo restringir al usuario actual un archivo de clave sin cifrar.
    #[error("no se han podido restringir los permisos de la clave sin cifrar al usuario actual")]
    PrivateKeyPermissions,

    /// Quien llama canceló la operación.
    #[error("operación cancelada")]
    Cancelled,

    /// Error al leer un archivo de QuantCrypt 1.x.
    #[cfg(feature = "legacy")]
    #[error(transparent)]
    Legacy(quantcrypt_legacy::Error),

    /// Error de entrada o salida.
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[cfg(feature = "legacy")]
impl From<quantcrypt_legacy::Error> for Error {
    fn from(error: quantcrypt_legacy::Error) -> Self {
        use quantcrypt_legacy::Error as L;
        match error {
            L::DecryptionFailed => Self::DecryptionFailed,
            L::OutputExists => Self::OutputExists,
            L::OutputIsInput => Self::OutputIsInput,
            L::OutputNotAFile => Self::OutputNotAFile,
            L::Cancelled => Self::Cancelled,
            L::Io(e) => Self::Io(e),
            other => Self::Legacy(other),
        }
    }
}
