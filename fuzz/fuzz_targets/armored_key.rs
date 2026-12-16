//! El parser de claves `.qc` no debe entrar en pánico con ninguna entrada.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quantcrypt_legacy::{ArmoredKey, SecretKey};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = ArmoredKey::parse(text);
        let _ = SecretKey::from_armored(text);
    }
});
