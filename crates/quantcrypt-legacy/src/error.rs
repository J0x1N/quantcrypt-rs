use std::io;

/// Errores al descifrar.
///
/// Los mensajes no contienen nunca material de claves ni datos del archivo.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// La clave no es la correcta, o el archivo está dañado, manipulado o no es un `.kptn`.
    ///
    /// Es deliberadamente un único caso: no se distingue la causa.
    #[error("no se pudo descifrar: la clave no es correcta o el archivo está dañado")]
    DecryptionFailed,
    /// El archivo de salida ya existe y no se ha permitido sobrescribirlo.
    #[error("el archivo de salida ya existe")]
    OutputExists,
    /// La salida y la entrada son el mismo archivo.
    #[error("el archivo de salida es el mismo que el de entrada")]
    OutputIsInput,
    /// La salida existe y no es un archivo normal (un directorio, un dispositivo...).
    #[error("el destino existe y no es un archivo normal")]
    OutputNotAFile,
    /// Quien llama canceló la operación desde el callback de progreso.
    #[error("operación cancelada")]
    Cancelled,
    /// Los parámetros de Argon2 indicados por quien llama no son válidos.
    #[error("parámetros de Argon2 no válidos")]
    InvalidKdfParams,
    /// El tamaño de bloque indicado por quien llama no es uno de los que admite v1.
    #[error("tamaño de bloque no admitido por el formato v1")]
    InvalidChunkSize,
    /// Error del sistema de archivos.
    #[error("error de entrada/salida: {0}")]
    Io(#[from] io::Error),
}

/// Errores al leer una clave `.qc`.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// El texto no tiene la estructura de una clave `.qc`.
    #[error("el texto no es una clave .qc válida")]
    Malformed,
    /// La cabecera nombra un algoritmo que QuantCrypt 1.x no tenía.
    #[error("algoritmo desconocido en la cabecera de la clave")]
    UnknownAlgorithm,
    /// La longitud no corresponde al algoritmo y tipo de clave declarados.
    #[error("la longitud de la clave no corresponde a su algoritmo")]
    WrongLength,
    /// Se esperaba una clave secreta ML-KEM.
    #[error("se necesita una clave secreta ML-KEM")]
    NotAKemSecretKey,
    /// La clave tiene la longitud correcta pero no supera la validación del algoritmo.
    #[error("la clave no supera la validación del algoritmo")]
    Invalid,
}
