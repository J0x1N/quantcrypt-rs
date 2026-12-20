//! KMAC256 (NIST SP 800-185), la derivación de subclaves de v1 y Argon2id.

use cshake::CShake256;
use cshake::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

const RATE: usize = 136;
pub(crate) const KEY_LEN: usize = 64;

fn left_encode(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take(7).take_while(|&&b| b == 0).count();
    let mut out = vec![(8 - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

fn right_encode(value: u64) -> Vec<u8> {
    let mut out = left_encode(value);
    out.rotate_left(1);
    out
}

fn kmac256(key: &[u8], data: &[&[u8]], custom: &[u8], out: &mut [u8]) {
    let mut prefix = Zeroizing::new(Vec::with_capacity(key.len() + 2 * RATE));
    prefix.extend_from_slice(&left_encode(RATE as u64));
    prefix.extend_from_slice(&left_encode(key.len() as u64 * 8));
    prefix.extend_from_slice(key);
    let padded = prefix.len().next_multiple_of(RATE);
    prefix.resize(padded, 0);

    let mut h = CShake256::new_with_function_name(b"KMAC", custom);
    h.update(&prefix);
    for part in data {
        h.update(part);
    }
    h.update(&right_encode(out.len() as u64 * 8));
    h.finalize_xof().read(out);
}

/// `SHA3-512(context ‖ "krypton")`
pub(crate) fn context_digest(context: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    Digest::update(&mut h, context);
    Digest::update(&mut h, b"krypton");
    h.finalize().into()
}

/// Las tres subclaves de un archivo v1. Se borran al soltarlas.
pub(crate) struct Subkeys {
    pub mask: Zeroizing<[u8; KEY_LEN]>,
    pub data: Zeroizing<[u8; KEY_LEN]>,
    pub wrap: Zeroizing<[u8; KEY_LEN]>,
}

/// KKDF de v1: extract + expand con KMAC256. El contador es un `u16` little-endian.
pub(crate) fn subkeys(master: &[u8; KEY_LEN], salt: &[u8], context: &[u8]) -> Subkeys {
    let mut prk = Zeroizing::new([0u8; KEY_LEN]);
    kmac256(master, &[salt], b"", prk.as_mut());

    let mut keys = [[0u8; KEY_LEN]; 3];
    let mut previous: &[u8] = &[];
    for (i, key) in keys.iter_mut().enumerate() {
        let counter = (i as u16 + 1).to_le_bytes();
        kmac256(prk.as_ref(), &[previous, &counter], context, key);
        previous = key;
    }
    let out = Subkeys {
        mask: Zeroizing::new(keys[0]),
        data: Zeroizing::new(keys[1]),
        wrap: Zeroizing::new(keys[2]),
    };
    keys.zeroize();
    out
}

/// Parámetros de Argon2id con los que se cifró un archivo de clave pública.
///
/// v1 no los guarda en el archivo. [`Default`] devuelve los de `qclib` y de `KryptonKEM`
/// sin configurar, que es lo correcto salvo que la aplicación original los cambiara.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memoria en KiB.
    pub memory_kib: u32,
    /// Número de pasadas.
    pub iterations: u32,
    /// Número de carriles.
    pub parallelism: u32,
    /// Longitud del salt guardado en la cabecera, en bytes.
    pub salt_len: usize,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 1024 * 1024,
            iterations: 1,
            parallelism: 8,
            salt_len: 32,
        }
    }
}

impl KdfParams {
    pub(crate) fn validate(&self) -> Result<argon2::Params, Error> {
        if !(16..=64).contains(&self.salt_len) {
            return Err(Error::InvalidKdfParams);
        }
        argon2::Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|_| Error::InvalidKdfParams)
    }
}

/// Argon2id v1.3 con una memoria de trabajo que se borra antes de liberarla.
///
/// `Argon2::hash_password_into` reserva la matriz por su cuenta y la libera sin borrarla
/// (el crate solo borra el hash inicial), y con los parámetros de v1 son 1 GiB derivados del
/// secreto.
pub(crate) fn argon2id(
    params: argon2::Params,
    secret: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let blocks = params.block_count();
    let mut memory = Workspace(Vec::new());
    memory
        .0
        .try_reserve_exact(blocks)
        .map_err(|_| Error::InvalidKdfParams)?;
    memory.0.resize(blocks, argon2::Block::new());
    argon2id_in(params, secret, salt, &mut memory.0)
}

/// Como [`argon2id`], sobre una memoria que aporta quien llama. La deja a cero al salir.
pub(crate) fn argon2id_in(
    params: argon2::Params,
    secret: &[u8],
    salt: &[u8],
    memory: &mut [argon2::Block],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let result = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into_with_memory(secret, salt, out.as_mut(), &mut *memory);
    wipe(memory);
    result.map_err(|_| Error::InvalidKdfParams)?;
    Ok(out)
}

/// Memoria de trabajo de Argon2: se pone a cero al soltarla, también si hay un pánico.
struct Workspace(Vec<argon2::Block>);

impl Drop for Workspace {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(memory: &mut [argon2::Block]) {
    for block in memory {
        block.zeroize();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Valor intermedio generado con la implementación original.
    pub(crate) fn vector(name: &str) -> Vec<u8> {
        let table = include_str!("../../../tests/fixtures/v1/vectors.tsv");
        let line = table
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('\t'))
            .unwrap();
        hex(line)
    }

    #[test]
    fn integer_encodings() {
        assert_eq!(left_encode(0), [1, 0]);
        assert_eq!(left_encode(136), [1, 136]);
        assert_eq!(left_encode(512), [2, 2, 0]);
        assert_eq!(right_encode(0), [0, 1]);
        assert_eq!(right_encode(512), [2, 0, 2]);
    }

    // NIST SP 800-185, KMAC256 sample #4.
    #[test]
    fn kmac256_nist_sample() {
        let key: Vec<u8> = (0x40..=0x5f).collect();
        let mut out = [0u8; 64];
        kmac256(&key, &[&[0, 1, 2, 3]], b"My Tagged Application", &mut out);
        assert_eq!(
            out.to_vec(),
            hex(
                "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7\
                 f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
            )
        );
    }

    #[test]
    fn context_digest_matches_original() {
        assert_eq!(
            context_digest(&vector("context")).to_vec(),
            vector("context_digest")
        );
    }

    #[test]
    fn subkeys_match_original() {
        let keys = subkeys(
            &vector("master").try_into().unwrap(),
            &vector("salt"),
            &vector("context_digest"),
        );
        assert_eq!(keys.mask.to_vec(), vector("k1"));
        assert_eq!(keys.data.to_vec(), vector("k2"));
        assert_eq!(keys.wrap.to_vec(), vector("k3"));
    }

    #[test]
    fn cshake_mask_matches_original() {
        let mut h = CShake256::new_with_function_name(b"", &vector("context_digest"));
        h.update(&vector("k1"));
        let mut out = vec![0u8; 512];
        h.finalize_xof().read(&mut out);
        assert_eq!(out, vector("mask"));
    }

    #[test]
    fn default_params_are_those_of_qclib() {
        let p = KdfParams::default();
        assert_eq!(
            (p.memory_kib, p.iterations, p.parallelism, p.salt_len),
            (1 << 20, 1, 8, 32)
        );
    }
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    fn params() -> argon2::Params {
        argon2::Params::new(64, 2, 1, Some(KEY_LEN)).unwrap()
    }

    fn is_zero(memory: &[argon2::Block]) -> bool {
        memory
            .iter()
            .all(|block| block.as_ref().iter().all(|&word| word == 0))
    }

    #[test]
    fn derives_the_same_key_as_the_plain_api() {
        let mut expected = [0u8; KEY_LEN];
        argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params(),
        )
        .hash_password_into(b"un secreto", b"sal de dieciseis!", &mut expected)
        .unwrap();
        let key = argon2id(params(), b"un secreto", b"sal de dieciseis!").unwrap();
        assert_eq!(*key, expected);
    }

    #[test]
    fn the_working_memory_ends_up_zeroed() {
        let mut memory = vec![argon2::Block::new(); params().block_count()];
        argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params(),
        )
        .hash_password_into_with_memory(
            b"un secreto",
            b"sal de dieciseis!",
            &mut [0u8; KEY_LEN],
            &mut memory[..],
        )
        .unwrap();
        assert!(
            !is_zero(&memory),
            "el crate ya no deja la matriz sin borrar"
        );

        let mut memory = vec![argon2::Block::new(); params().block_count()];
        argon2id_in(params(), b"un secreto", b"sal de dieciseis!", &mut memory).unwrap();
        assert!(is_zero(&memory));
    }

    #[test]
    fn the_working_memory_is_zeroed_when_the_derivation_fails() {
        let mut memory = vec![argon2::Block::new(); params().block_count()];
        memory[3].as_mut()[0] = 7;
        assert!(argon2id_in(params(), b"x", b"corta", &mut memory).is_err());
        assert!(is_zero(&memory));
    }
}
