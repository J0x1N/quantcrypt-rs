//! Cifrar con la capa STREAM propia da, byte a byte, lo mismo que el crate `age`.
//!
//! La entrada fija el número de hilos, una longitud (que cae sobre los bordes de bloque y
//! de lote) y el texto con que se rellena. Si difiere, el objetivo falla.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quantcrypt::fuzzing::{Sample, fill, plaintext_length};

fuzz_target!(|data: &[u8]| {
    let Some((head, pattern)) = data.split_first_chunk::<5>() else {
        return;
    };
    let threads = 1 + usize::from(head[0] % 4);
    let len = plaintext_length(u32::from_le_bytes(head[1..5].try_into().unwrap()));
    let plaintext = fill(pattern, len);
    let sample = Sample::new(&plaintext);
    sample.assert_same_seal(&plaintext, threads);
});
