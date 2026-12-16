//! El lector de `.kptn` con clave simétrica no debe entrar en pánico con ninguna entrada.
#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use quantcrypt_legacy::{ChunkSize, Decryptor, SymmetricKey};

fuzz_target!(|data: &[u8]| {
    let text = include_str!("../../tests/fixtures/v1/keys/symmetric.hex").trim();
    let key: [u8; 64] =
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap());
    for mode in [ChunkSize::Auto, ChunkSize::Exact(1024)] {
        let _ = Decryptor::with_symmetric_key(SymmetricKey::new(key))
            .chunk_size(mode)
            .decrypt_to_vec(Cursor::new(data));
    }
});
