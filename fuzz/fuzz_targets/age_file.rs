//! Descifrar un archivo age arbitrario no debe entrar en pánico ni colgarse.
//!
//! Las semillas son archivos válidos para esta clave, así que el fuzzer llega más allá de
//! la cabecera, hasta la capa STREAM.
#![no_main]

use std::num::NonZeroUsize;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantcrypt::{Decryptor, Identity};

static DECRYPTOR: LazyLock<Decryptor> = LazyLock::new(|| {
    let keys = Identity::parse_file(include_str!("../../tests/fixtures/age/identity.txt"));
    Decryptor::new(keys.expect("la clave de prueba es válida")).threads(NonZeroUsize::MIN)
});

fuzz_target!(|data: &[u8]| {
    let _ = DECRYPTOR.decrypt(data, std::io::sink());
});
