//! Leer firmas y claves de verificación arbitrarias no debe entrar en pánico.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quantcrypt::sign::{Signature, VerifyingKey};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(signature) = Signature::parse(text) {
        assert!(Signature::parse(&signature.to_text()).is_ok());
    }
    if let Ok(key) = VerifyingKey::parse(text) {
        assert!(VerifyingKey::parse(&key.to_text()).is_ok());
    }
});
