use std::fmt;

/// Nombre de archivo guardado en la cabecera por quien cifró.
///
/// Es un dato elegido por otra persona. No implementa `AsRef<Path>` a propósito:
/// para proponerlo como nombre de salida hay que pasar por [`Self::safe_file_name`].
#[derive(Clone, PartialEq, Eq)]
pub struct UntrustedName(Vec<u8>);

impl UntrustedName {
    pub(crate) fn new(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Los bytes tal como venían en el archivo.
    pub fn raw(&self) -> &[u8] {
        &self.0
    }

    /// El nombre, solo si es un nombre de archivo simple y válido en macOS, Linux y Windows.
    ///
    /// Devuelve `None` si contiene separadores, componentes especiales, caracteres de
    /// control, de dirección de texto o de salto de línea, o si es un nombre reservado.
    pub fn safe_file_name(&self) -> Option<&str> {
        let name = std::str::from_utf8(&self.0).ok()?;
        if name.is_empty() || name.len() > 255 || name == "." || name == ".." {
            return None;
        }
        if name.ends_with(['.', ' ']) || name.starts_with(' ') {
            return None;
        }
        let forbidden = |c: char| {
            c.is_control()
                || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        };
        if name.contains(forbidden) {
            return None;
        }
        let stem = name
            .split('.')
            .next()?
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let numbered = |prefix: &str| {
            stem.strip_prefix(prefix).is_some_and(|n| {
                matches!(
                    n,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        };
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || numbered("COM")
            || numbered("LPT")
        {
            return None;
        }
        Some(name)
    }
}

impl fmt::Debug for UntrustedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UntrustedName(\"{}\")", self.0.escape_ascii())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn safe(s: &str) -> bool {
        UntrustedName::new(s.as_bytes()).safe_file_name().is_some()
    }

    #[test]
    fn accepts_ordinary_names() {
        for name in [
            "informe.pdf",
            "informe año 2026 — final.txt",
            ".env",
            "a",
            "日本語.txt",
            "console.log",
            "com10",
            // El unidor de ancho cero forma parte de muchos emoji.
            "familia \u{1f468}\u{200d}\u{1f469}.jpg",
        ] {
            assert!(safe(name), "{name}");
        }
    }

    #[test]
    fn rejects_anything_that_is_not_a_plain_name() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "/abs",
            "C:x",
            "nul",
            "NUL.txt",
            "com1",
            "lpt9.dat",
            "a\0b",
            "a\nb",
            "punto.",
            "espacio ",
            " inicio",
            "factura\u{202e}fdp.exe",
            "q?.txt",
            "a\u{61c}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "COM0",
            "lpt0.txt",
        ] {
            assert!(!safe(name), "{name:?}");
        }
        assert!(!safe(&"a".repeat(256)));
        assert!(UntrustedName::new(&[0xff, 0xfe]).safe_file_name().is_none());
    }
}
