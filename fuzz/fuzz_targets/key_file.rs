//! Leer un archivo de clave arbitrario no debe entrar en pánico.
//!
//! Solo se abren las claves sin passphrase: con passphrase, casi todo el tiempo se iría
//! en Argon2.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quantcrypt::{Identity, KeyFile, Recipient};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = Identity::parse_file(text);
    let _ = Recipient::parse_file(text);
    if let Ok(file) = KeyFile::parse(text) {
        let _ = file.key_id();
        if !file.is_protected() {
            let _ = file.open(None);
        }
    }
});
