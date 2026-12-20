//! Payloads bien autenticados pero mal estructurados: la capa STREAM propia y el crate
//! `age` tienen que dar el mismo veredicto.
//!
//! Con la clave se construyen payloads que ninguna alteración al azar consigue: bloques
//! finales vacíos, marcas de último bloque que faltan o sobran, bloques cortos en medio y
//! contadores que saltan.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantcrypt::fuzzing::Sample;

static SAMPLE: LazyLock<Sample> = LazyLock::new(|| Sample::new(b"semilla"));

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let threads = 1 + usize::from(head[0] % 4);
    let records = (usize::from(head[1]) % 24 * 3).min(rest.len() / 3 * 3);
    let (specs, body) = rest.split_at(records);
    let payload = SAMPLE.craft(specs, body);
    SAMPLE.assert_same_open(&payload, threads);
});
