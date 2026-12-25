//! Estructura del contenedor `.kptn` y reglas de tamaño de bloque.

use crate::Error;

pub(crate) const PREFIX_LEN: usize = 180;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// Cómo se determina el tamaño de bloque de un archivo v1.
///
/// QuantCrypt lo elegía según el tamaño del archivo ([`ChunkSize::Auto`]) salvo que la
/// aplicación fijara otro ([`ChunkSize::Exact`]).
///
/// Hay un caso menos evidente: una instancia de `KryptonFile` reutilizada para varios
/// archivos conserva el tamaño que eligió para el primero. Esos archivos se abren con
/// [`ChunkSize::Exact`]; el valor está escrito en los bytes 10 a 19 (contando desde 0)
/// del `.kptn`. El tamaño declarado no va autenticado, así que no se acepta por sí solo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChunkSize {
    /// El que QuantCrypt elige solo según el tamaño del archivo. Es el caso de `qclib`.
    #[default]
    Auto,
    /// Un tamaño concreto en bytes, para archivos cifrados con `chunk_size` manual.
    /// Valores admitidos: 1, 2, 4, …, 256 KiB y 1, 2, …, 10 MiB.
    Exact(u32),
}

impl ChunkSize {
    pub(crate) fn validate(self) -> Result<(), Error> {
        match self {
            Self::Auto => Ok(()),
            Self::Exact(n) if is_valid_chunk_size(u64::from(n)) => Ok(()),
            Self::Exact(_) => Err(Error::InvalidChunkSize),
        }
    }

    /// ¿Es `declared` un valor aceptable para un ciphertext de `ciphertext_len` bytes?
    ///
    /// Solo depende de datos públicos: se decide antes de descifrar nada.
    pub(crate) fn accepts(self, declared: u64, ciphertext_len: u64) -> bool {
        match self {
            Self::Exact(n) => {
                declared == u64::from(n) && ciphertext_len.is_multiple_of(declared + 1)
            }
            Self::Auto => auto_accepts(declared, ciphertext_len),
        }
    }
}

fn is_valid_chunk_size(n: u64) -> bool {
    let kib = n.is_multiple_of(KIB) && n <= 256 * KIB && (n / KIB).is_power_of_two();
    let mib = n.is_multiple_of(MIB) && (1..=10).contains(&(n / MIB));
    kib || mib
}

/// Intervalos `(tamaño de bloque, mínimo, máximo)` de longitudes de plaintext, ambos incluidos.
fn auto_table() -> impl Iterator<Item = (u64, u64, u64)> {
    let small = [
        (KIB, 0, 4 * KIB),
        (4 * KIB, 4 * KIB + 1, 16 * KIB),
        (16 * KIB, 16 * KIB + 1, 64 * KIB),
        (64 * KIB, 64 * KIB + 1, 256 * KIB),
        (256 * KIB, 256 * KIB + 1, MIB),
    ];
    let large = (1..=10u64).map(|n| {
        let min = if n == 1 {
            MIB + 1
        } else {
            (n - 1) * 100 * MIB + 1
        };
        let max = if n == 10 { u64::MAX } else { n * 100 * MIB };
        (n * MIB, min, max)
    });
    small.into_iter().chain(large)
}

fn auto_accepts(declared: u64, ciphertext_len: u64) -> bool {
    let Some((_, min, max)) = auto_table().find(|&(size, _, _)| size == declared) else {
        return false;
    };
    if ciphertext_len == 0 {
        return min == 0;
    }
    if !ciphertext_len.is_multiple_of(declared + 1) {
        return false;
    }
    // Con `blocks` bloques, el plaintext mide entre (blocks-1)*size+1 y blocks*size.
    let blocks = ciphertext_len / (declared + 1);
    let shortest = (blocks - 1) * declared + 1;
    let longest = blocks * declared;
    shortest.max(min) <= longest.min(max)
}

/// Campos del prefijo fijo de 180 bytes.
pub(crate) struct Prefix {
    pub header_len: u64,
    pub chunk_size: u64,
    pub wrapped: [u8; 96],
    pub salt: [u8; 64],
}

impl Prefix {
    pub fn parse(bytes: &[u8; PREFIX_LEN]) -> Option<Self> {
        Some(Self {
            header_len: decimal(&bytes[..10])?,
            chunk_size: decimal(&bytes[10..20])?,
            wrapped: bytes[20..116].try_into().ok()?,
            salt: bytes[116..].try_into().ok()?,
        })
    }
}

/// Entero decimal ASCII estricto: solo dígitos, sin signos ni espacios.
fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || digits.len() > 10 {
        return None;
    }
    digits.iter().try_fold(0u64, |acc, &b| {
        b.is_ascii_digit().then(|| acc * 10 + u64::from(b - b'0'))
    })
}

/// Cabecera que escriben `KryptonKEM` y `qclib`: nombre, salt de Argon2 y ciphertext del KEM.
pub(crate) struct KemHeader<'a> {
    pub name: &'a [u8],
    pub salt: &'a [u8],
    pub kem_ciphertext: &'a [u8],
}

impl<'a> KemHeader<'a> {
    pub fn parse(header: &'a [u8], salt_len: usize, kem_ciphertext_len: usize) -> Option<Self> {
        let (len_field, rest) = header.split_at_checked(4)?;
        let name_len = usize::try_from(decimal(len_field)?).ok()?;
        let (name, rest) = rest.split_at_checked(name_len)?;
        let (salt, kem_ciphertext) = rest.split_at_checked(salt_len)?;
        (kem_ciphertext.len() == kem_ciphertext_len).then_some(Self {
            name,
            salt,
            kem_ciphertext,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Transcripción directa de la regla, para contrastar la tabla de intervalos.
    fn reference(len: u64) -> u64 {
        match len {
            0..=4096 => KIB,
            4097..=16384 => 4 * KIB,
            16385..=65536 => 16 * KIB,
            65537..=262144 => 64 * KIB,
            262145..=1048576 => 256 * KIB,
            _ => (1..=10).find(|n| len <= n * 100 * MIB).unwrap_or(10) * MIB,
        }
    }

    fn ciphertext_len(plaintext_len: u64, chunk: u64) -> u64 {
        plaintext_len.div_ceil(chunk) * (chunk + 1)
    }

    fn all_sizes() -> Vec<u64> {
        let mut v: Vec<u64> = (0..=8).map(|i| KIB << i).collect();
        v.extend((1..=10).map(|n| n * MIB));
        v
    }

    #[test]
    fn table_matches_rule_at_every_boundary() {
        for (size, min, max) in auto_table() {
            assert_eq!(reference(min), size);
            if max != u64::MAX {
                assert_eq!(reference(max), size);
                assert_ne!(reference(max + 1), size);
            }
        }
    }

    #[test]
    fn automatic_size_is_accepted_and_is_the_only_one() {
        let mut lengths: Vec<u64> = (0..=70_000).collect();
        for (_, min, max) in auto_table() {
            for edge in [min, max.min(3000 * MIB)] {
                lengths.extend(edge.saturating_sub(3)..=edge + 3);
            }
        }
        lengths.extend((1..5000u64).map(|i| i * 7919 * 131));
        for len in lengths {
            let real = reference(len);
            let ct = ciphertext_len(len, real);
            for candidate in all_sizes() {
                assert_eq!(
                    ChunkSize::Auto.accepts(candidate, ct),
                    candidate == real,
                    "len={len} real={real} candidate={candidate}"
                );
            }
        }
    }

    #[test]
    fn exact_requires_the_callers_value() {
        let size = ChunkSize::Exact(2048);
        assert!(size.accepts(2048, 5 * 2049));
        assert!(!size.accepts(2048, 5 * 2049 + 1));
        assert!(!size.accepts(1024, 5 * 1025));
    }

    #[test]
    fn only_v1_sizes_are_valid() {
        for n in all_sizes() {
            assert!(ChunkSize::Exact(n as u32).validate().is_ok());
        }
        for n in [0, 1, 1023, 1025, 3 * 1024, 512 * 1024, 11 << 20, u32::MAX] {
            assert!(ChunkSize::Exact(n).validate().is_err(), "{n}");
        }
    }

    #[test]
    fn decimal_is_strict() {
        assert_eq!(decimal(b"0000001024"), Some(1024));
        for bad in [
            &b"+000001024"[..],
            b" 000001024",
            b"00000_1024",
            b"-000000001",
            b"",
        ] {
            assert_eq!(decimal(bad), None);
        }
    }

    #[test]
    fn kem_header_bounds() {
        let mut header = b"0003abc".to_vec();
        header.extend([1; 32]);
        header.extend([2; 768]);
        let parsed = KemHeader::parse(&header, 32, 768).unwrap();
        assert_eq!(parsed.name, b"abc");
        assert!(KemHeader::parse(&header, 32, 1088).is_none());
        assert!(KemHeader::parse(&header[..20], 32, 768).is_none());
        assert!(KemHeader::parse(b"9999", 32, 768).is_none());
        assert!(KemHeader::parse(b"", 32, 768).is_none());
    }
}
