//! Comparación de la capa STREAM propia con la del crate `age`.
//!
//! `age` es el oráculo: para cualquier payload, esta implementación tiene que aceptar y
//! rechazar lo mismo, y producir los mismos bytes. Lo usan los tests de `cargo test` y los
//! objetivos de fuzzing (tras la *feature* `fuzzing`), así que no depende de nada de ellos.
//!
//! La cabecera de `age` se reutiliza tal cual y solo cambia el payload: eso permite pasar a
//! `age` payloads arbitrarios, incluidos los corruptos, con la misma clave.

use std::io::{self, Read, Write};
use std::iter;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};

use super::{
    CHUNK, PLAIN_BATCH, PayloadKey, SEALED_CHUNK, TAG, copy, decrypt, encrypt, nonce, payload_key,
};
use crate::header::Spy;

/// Un archivo age cifrado por el crate `age`, con su clave de payload ya extraída.
pub struct Sample {
    identity: age::pq::Identity,
    /// Cabecera, MAC y nonce de 16 bytes: todo lo que hay antes del payload.
    header: Vec<u8>,
    key: PayloadKey,
    /// El payload tal como lo escribió `age`.
    pub payload: Vec<u8>,
}

/// Qué hace una implementación con un payload: lo que entregó y si lo dio por bueno.
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Plaintext entregado antes de terminar o de fallar.
    pub plaintext: Vec<u8>,
    /// `true` si el payload se aceptó entero.
    pub accepted: bool,
}

impl Sample {
    /// Cifra `plaintext` con el crate `age`.
    pub fn new(plaintext: &[u8]) -> Self {
        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public();
        let encryptor =
            age::Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient))
                .expect("hay un destinatario");
        let mut file = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut file)
            .expect("escribir en memoria");
        writer.write_all(plaintext).expect("escribir en memoria");
        writer.finish().expect("escribir en memoria");

        let mac = file
            .windows(5)
            .position(|w| w == b"\n--- ")
            .expect("la cabecera tiene MAC")
            + 1;
        let end = mac
            + file[mac..]
                .iter()
                .position(|&b| b == b'\n')
                .expect("fin del MAC")
            + 1;
        let nonce: [u8; 16] = file[end..end + 16]
            .try_into()
            .expect("el nonce son 16 bytes");
        let spy = Spy::new(&identity);
        age::Decryptor::new_buffered(&file[..end + 16])
            .expect("cabecera válida")
            .decrypt(iter::once(&spy as &dyn age::Identity))
            .expect("la clave es la del archivo");
        let file_key = spy.into_file_key().expect("se desenvolvió la file key");
        Self {
            identity,
            header: file[..end + 16].to_vec(),
            key: payload_key(&*file_key, &nonce),
            payload: file[end + 16..].to_vec(),
        }
    }

    /// Cifra `plaintext` con esta implementación y la clave de este archivo.
    pub fn seal(&self, plaintext: &[u8], threads: usize) -> Vec<u8> {
        let mut out = Vec::new();
        encrypt(
            &self.key,
            threads_of(threads),
            &mut out,
            &mut |_| ControlFlow::Continue(()),
            |sink| copy(&mut &plaintext[..], sink),
        )
        .expect("escribir en memoria");
        out
    }

    /// Lo que hace esta implementación con `payload`.
    pub fn open(&self, payload: &[u8], threads: usize) -> Outcome {
        let mut plaintext = Vec::new();
        let result = decrypt(
            &self.key,
            threads_of(threads),
            &mut &payload[..],
            &mut plaintext,
            &mut |_| ControlFlow::Continue(()),
        );
        Outcome {
            plaintext,
            accepted: result.is_ok(),
        }
    }

    /// Lo que hace el crate `age` con `payload`.
    pub fn open_with_age(&self, payload: &[u8]) -> Outcome {
        let mut file = self.header.clone();
        file.extend_from_slice(payload);
        let mut reader = age::Decryptor::new_buffered(&file[..])
            .expect("la cabecera no cambia")
            .decrypt(iter::once(&self.identity as &dyn age::Identity))
            .expect("la clave es la del archivo");
        let mut plaintext = Vec::new();
        let mut buffer = vec![0u8; CHUNK];
        let accepted = loop {
            match reader.read(&mut buffer) {
                Ok(0) => break true,
                Ok(n) => plaintext.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break false,
            }
        };
        Outcome {
            plaintext,
            accepted,
        }
    }

    /// Un payload bien autenticado pero mal estructurado, que ninguna alteración al azar
    /// consigue (hace falta la clave): bloques finales vacíos, marcas de último bloque que
    /// faltan o sobran, bloques cortos en medio, contadores que saltan.
    ///
    /// Cada registro de `specs` son 3 bytes: longitud, marca y salto de contador. El texto
    /// de los bloques sale de repetir `body`.
    pub fn craft(&self, specs: &[u8], body: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(&(*self.key).into());
        let mut payload = Vec::new();
        let mut counter = 0u64;
        for spec in specs.as_chunks::<3>().0 {
            let len = match spec[0] % 6 {
                0 => 0,
                1 => CHUNK,
                2 => CHUNK - 1,
                3 => 1,
                4 => CHUNK + 1,
                _ => usize::from(spec[2]) * 251 % CHUNK,
            };
            let mut data = fill(body, len);
            let tag = cipher
                .encrypt_inout_detached(
                    &nonce(counter, spec[1] & 1 == 1),
                    &[],
                    (&mut data[..]).into(),
                )
                .expect("cifrar en memoria");
            payload.extend_from_slice(&data);
            payload.extend_from_slice(&tag);
            counter += 1 + u64::from(spec[1] >> 1 & 1);
        }
        payload
    }

    /// Comprueba que cifrar con esta implementación el plaintext con que se creó la muestra
    /// da, byte a byte, el payload que escribió `age`, y que `age` lo lee.
    ///
    /// # Panics
    /// Si las dos implementaciones difieren.
    pub fn assert_same_seal(&self, plaintext: &[u8], threads: usize) {
        let ours = self.seal(plaintext, threads);
        assert!(
            ours == self.payload,
            "el payload difiere del de age ({} bytes, {threads} hilos)",
            plaintext.len()
        );
    }

    /// Comprueba que los dos aceptan o rechazan `payload` por igual.
    ///
    /// Si lo aceptan, el plaintext tiene que ser idéntico. Si lo rechazan, esta
    /// implementación puede haber entregado menos que `age` (trabaja por lotes de bloques y
    /// descarta el lote que falla), pero nunca más ni otra cosa.
    ///
    /// # Panics
    /// Si las dos implementaciones difieren.
    pub fn assert_same_open(&self, payload: &[u8], threads: usize) {
        let ours = self.open(payload, threads);
        let theirs = self.open_with_age(payload);
        assert_eq!(
            ours.accepted,
            theirs.accepted,
            "discrepan en aceptar el payload ({} bytes, {threads} hilos)",
            payload.len()
        );
        if ours.accepted {
            assert_eq!(ours.plaintext, theirs.plaintext, "plaintext distinto");
        } else {
            assert!(
                theirs.plaintext.starts_with(&ours.plaintext),
                "esta implementación entregó plaintext que age no entrega"
            );
            assert_eq!(
                ours.plaintext.len() % PLAIN_BATCH,
                0,
                "la salida no es por lotes"
            );
        }
    }
}

fn threads_of(threads: usize) -> NonZeroUsize {
    NonZeroUsize::new(threads.max(1)).expect("al menos uno")
}

/// Longitud de plaintext derivada de un número: cae sobre los bordes de bloque y de lote.
pub fn plaintext_length(spec: u32) -> usize {
    const EDGES: [usize; 9] = [
        0,
        1,
        CHUNK,
        2 * CHUNK,
        PLAIN_BATCH - CHUNK,
        PLAIN_BATCH,
        PLAIN_BATCH + CHUNK,
        2 * PLAIN_BATCH,
        3 * PLAIN_BATCH,
    ];
    let edge = EDGES[(spec >> 8) as usize % EDGES.len()];
    match spec as u8 % 4 {
        // Justo en el borde, uno antes, uno después, o un valor cualquiera cercano.
        0 => edge,
        1 => edge.saturating_sub(1),
        2 => edge + 1,
        _ => edge + (spec >> 16) as usize % CHUNK,
    }
}

/// Rellena `len` bytes repitiendo `pattern` (o ceros, si está vacío).
pub fn fill(pattern: &[u8], len: usize) -> Vec<u8> {
    if pattern.is_empty() {
        return vec![0; len];
    }
    pattern.iter().copied().cycle().take(len).collect()
}

/// Aplica a un payload las alteraciones que describe `ops`, en registros de 9 bytes:
/// tipo, y dos números de 32 bits.
pub fn mutate(payload: &mut Vec<u8>, ops: &[u8]) {
    for record in ops.as_chunks::<9>().0 {
        let p = u32::from_le_bytes(record[1..5].try_into().expect("4 bytes")) as usize;
        let q = u32::from_le_bytes(record[5..9].try_into().expect("4 bytes")) as usize;
        let chunks = payload.len().div_ceil(SEALED_CHUNK).max(1);
        let chunk = |i: usize| {
            let from = (i % chunks) * SEALED_CHUNK;
            from.min(payload.len())..(from + SEALED_CHUNK).min(payload.len())
        };
        match record[0] % 8 {
            0 if !payload.is_empty() => {
                let at = p % payload.len();
                payload[at] ^= 1 << (q % 8);
            }
            1 => payload.truncate(p % (payload.len() + 1)),
            2 => {
                let range = chunk(p);
                let copy = payload[range.clone()].to_vec();
                payload.splice(range.end..range.end, copy);
            }
            3 => {
                let range = chunk(p);
                payload.drain(range);
            }
            4 => {
                let (a, b) = (chunk(p), chunk(q));
                if a.len() == b.len() && a != b {
                    let first = payload[a.clone()].to_vec();
                    let second = payload[b.clone()].to_vec();
                    payload[a].copy_from_slice(&second);
                    payload[b].copy_from_slice(&first);
                }
            }
            5 => payload.extend((0..q % 64).map(|i| (i + p) as u8)),
            6 => {
                let at = chunk(p).start;
                payload.splice(at..at, (0..TAG).map(|i| (i ^ q) as u8));
            }
            7 => {
                // Un corte justo en la frontera de un bloque, o un byte antes o después.
                let boundary = (p % chunks) * SEALED_CHUNK;
                let at = [boundary.saturating_sub(1), boundary, boundary + 1][q % 3];
                payload.truncate(at.min(payload.len()));
            }
            _ => {}
        }
    }
}

/// Un generador pseudoaleatorio mínimo y determinista (xorshift64*), para los tests.
pub struct Rng(pub u64);

impl Rng {
    /// Siguiente número.
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
}
