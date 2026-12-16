//! Cifrado poscuántico de archivos.
//!
//! Estado: en desarrollo. De momento solo está implementada la lectura del formato
//! de QuantCrypt 1.x, disponible en [`legacy`]. El cifrado nuevo (sobre `age`, con
//! destinatarios ML-KEM-768 + X25519) llega en la fase 2 del plan de migración.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Lectura de archivos `.kptn` y claves `.qc` creados con QuantCrypt 1.x.
#[cfg(feature = "legacy")]
pub use quantcrypt_legacy as legacy;
