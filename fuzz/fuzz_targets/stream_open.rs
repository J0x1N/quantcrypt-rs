//! Descifrar con la capa STREAM propia acepta y rechaza lo mismo que el crate `age`.
//!
//! Se parte de un payload válido hecho por `age` y se le aplican las alteraciones que
//! describe la entrada (cambiar un bit, truncar, duplicar, quitar o intercambiar bloques,
//! añadir datos…). Un payload alterado al azar casi nunca pasa la autenticación, pero las
//! alteraciones de estructura son las que más hacen fallar a una implementación propia.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quantcrypt::fuzzing::{Sample, fill, mutate, plaintext_length};

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<6>() else {
        return;
    };
    let threads = 1 + usize::from(head[0] % 4);
    let len = plaintext_length(u32::from_le_bytes(head[1..5].try_into().unwrap()));
    let operations = (usize::from(head[5]) % 4 * 9).min(rest.len() / 9 * 9);
    let (operations, pattern) = rest.split_at(operations);

    let plaintext = fill(pattern, len);
    let sample = Sample::new(&plaintext);
    let mut payload = sample.payload.clone();
    mutate(&mut payload, operations);
    sample.assert_same_open(&payload, threads);
});
