//! Errores de la herramienta y su código de salida.

use std::path::Path;

use quantcrypt::Error;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Error,
    Usage,
    Decryption,
    Signature,
    OutputExists,
    Passphrase,
    Cancelled,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Self::Error => 1,
            Self::Usage => 2,
            Self::Decryption => 3,
            Self::Signature => 4,
            Self::OutputExists => 5,
            Self::Passphrase => 6,
            Self::Cancelled => 130,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Usage => "usage",
            Self::Decryption => "decryption_failed",
            Self::Signature => "invalid_signature",
            Self::OutputExists => "output_exists",
            Self::Passphrase => "passphrase",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug)]
pub struct Failure {
    kind: Kind,
    message: String,
    hint: Option<String>,
}

pub type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: None,
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(Kind::Usage, message)
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Antepone la ruta a la que se refiere el error.
    pub fn at(mut self, path: &Path) -> Self {
        self.message = format!("{}: {}", crate::ui::shown(path), self.message);
        self
    }

    pub fn code(&self) -> u8 {
        self.kind.code()
    }

    pub fn report(&self, json: bool) {
        if json {
            let mut error = json!({ "code": self.kind.name(), "message": self.message });
            if let Some(hint) = &self.hint {
                error["hint"] = json!(hint);
            }
            crate::ui::print_json(&json!({ "ok": false, "error": error }));
        } else {
            // Los mensajes pueden llevar texto que viene de un archivo: se escapa lo que
            // la terminal interpretaría.
            eprintln!(
                "error: {}",
                crate::ui::plain(&self.message).replace('\n', " ")
            );
            if let Some(hint) = &self.hint {
                eprintln!("  {}", crate::ui::plain(hint));
            }
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::NotAgeFile | Error::NoMatchingKey | Error::DecryptionFailed => Kind::Decryption,
            Error::BadSignature | Error::SignerMismatch { .. } => Kind::Signature,
            Error::OutputExists => Kind::OutputExists,
            Error::PassphraseRequired | Error::WrongPassphrase => Kind::Passphrase,
            Error::Cancelled => Kind::Cancelled,
            Error::NoRecipients | Error::TooManyRecipients { .. } | Error::InvalidRecipient(_) => {
                Kind::Usage
            }
            _ => Kind::Error,
        };
        let failure = Self::new(kind, error.to_string());
        if matches!(error, Error::OutputExists) {
            failure.hint("Usa --force para reemplazarlo, o elige otra ruta con -o.")
        } else {
            failure
        }
    }
}
