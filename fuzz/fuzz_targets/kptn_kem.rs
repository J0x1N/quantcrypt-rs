//! El lector de `.kptn` con clave ML-KEM no debe entrar en pánico con ninguna entrada.
//! Argon2 se configura al mínimo para que el fuzzer no se pase el tiempo derivando claves.
#![no_main]

use std::io::Cursor;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use quantcrypt_legacy::{Decryptor, KdfParams, SecretKey};

fuzz_target!(|data: &[u8]| {
    static DECRYPTOR: OnceLock<Decryptor> = OnceLock::new();
    let decryptor = DECRYPTOR.get_or_init(|| {
        let armored = include_str!("../../tests/fixtures/v1/keys/mlkem768.sec.qc");
        Decryptor::with_secret_key(SecretKey::from_armored(armored).unwrap()).kdf_params(
            KdfParams {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
                salt_len: 32,
            },
        )
    });
    let _ = decryptor.decrypt_to_vec(Cursor::new(data));
});
