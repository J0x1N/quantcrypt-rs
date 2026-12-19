//! Argon2id con una memoria de trabajo que se borra.
//!
//! `argon2::Argon2::hash_password_into` reserva la matriz de bloques por su cuenta y la
//! libera sin borrarla (el crate solo borra el hash inicial). Esa matriz es el estado
//! interno de la derivación de la clave: de su último bloque sale la clave. Aquí la reserva
//! este código, para poder ponerla a cero antes de devolverla al sistema.

use std::io;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// Memoria de trabajo de Argon2. Se pone a cero al soltarla, también si hay un pánico.
struct Workspace(Vec<Block>);

impl Workspace {
    fn new(blocks: usize) -> Result<Self, Error> {
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| io::Error::other("memoria insuficiente para derivar la clave"))?;
        memory.resize(blocks, Block::new());
        Ok(Self(memory))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Pone a cero cada bloque, con escrituras que el compilador no puede eliminar.
fn wipe(memory: &mut [Block]) {
    for block in memory {
        block.zeroize();
    }
}

/// Deriva una clave de 32 bytes con Argon2id v1.3 y borra la memoria de trabajo.
pub(crate) fn argon2id(
    params: Params,
    secret: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut workspace = Workspace::new(params.block_count())?;
    argon2id_in(params, secret, salt, &mut workspace.0)
}

/// Como [`argon2id`], sobre una memoria que aporta quien llama. La deja a cero al salir,
/// con éxito o con error.
pub(crate) fn argon2id_in(
    params: Params,
    secret: &[u8],
    salt: &[u8],
    memory: &mut [Block],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0u8; 32]);
    let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(secret, salt, key.as_mut(), &mut *memory);
    wipe(memory);
    result.map_err(|_| io::Error::other("no se pudo derivar la clave"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> Params {
        Params::new(64, 2, 1, Some(32)).unwrap()
    }

    fn is_zero(memory: &[Block]) -> bool {
        memory
            .iter()
            .all(|block| block.as_ref().iter().all(|&word| word == 0))
    }

    #[test]
    fn derives_the_same_key_as_the_plain_api() {
        let mut expected = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params())
            .hash_password_into(b"una passphrase", b"sal de dieciseis!", &mut expected)
            .unwrap();
        let key = argon2id(params(), b"una passphrase", b"sal de dieciseis!").unwrap();
        assert_eq!(*key, expected);
    }

    #[test]
    fn the_working_memory_ends_up_zeroed() {
        // El supuesto de partida: el crate deja la matriz llena de datos derivados de la
        // passphrase. Si algún día la borra él, este test lo dirá y sobrará la nuestra.
        let mut memory = vec![Block::new(); params().block_count()];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params())
            .hash_password_into_with_memory(
                b"una passphrase",
                b"sal de dieciseis!",
                &mut [0u8; 32],
                &mut memory[..],
            )
            .unwrap();
        assert!(
            !is_zero(&memory),
            "el crate ya no deja la matriz sin borrar"
        );

        let mut memory = vec![Block::new(); params().block_count()];
        argon2id_in(
            params(),
            b"una passphrase",
            b"sal de dieciseis!",
            &mut memory,
        )
        .unwrap();
        assert!(is_zero(&memory));
    }

    #[test]
    fn the_working_memory_is_zeroed_when_the_derivation_fails() {
        // Una sal demasiado corta falla antes de llenar la matriz; aun así queda a cero.
        let mut memory = vec![Block::new(); params().block_count()];
        memory[3].as_mut()[0] = 7;
        assert!(argon2id_in(params(), b"x", b"corta", &mut memory).is_err());
        assert!(is_zero(&memory));
    }
}
