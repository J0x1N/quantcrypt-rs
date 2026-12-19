//! La capa STREAM de age v1, repartida entre varios núcleos.
//!
//! Especificación: <https://c2sp.org/age#payload>. El payload es una secuencia de bloques
//! de 64 KiB cifrados con ChaCha20-Poly1305, con nonce `contador (11 bytes BE) ‖ último`.
//! Cada bloque es independiente de los demás, así que se reparten en lotes entre hilos y
//! un hilo escritor los emite en orden. El resultado es byte a byte el mismo que produce
//! la implementación secuencial.
//!
//! La cabecera, los destinatarios y su MAC no se tocan aquí: los gestiona el crate `age`.

use std::io::{self, Read, Write};
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;

#[cfg(any(test, feature = "fuzzing"))]
pub mod differential;

pub(crate) const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const SEALED_CHUNK: usize = CHUNK + TAG;

/// Bloques por lote. Es la unidad de reparto entre hilos.
const BATCH_CHUNKS: usize = 8;
const PLAIN_BATCH: usize = BATCH_CHUNKS * CHUNK;
const SEALED_BATCH: usize = BATCH_CHUNKS * SEALED_CHUNK;

pub(crate) type PayloadKey = Zeroizing<[u8; 32]>;
pub(crate) type ProgressFn<'a> = &'a mut dyn FnMut(u64) -> ControlFlow<()>;

/// Hilos de cifrado por defecto. A partir de cuatro manda el disco.
pub(crate) fn default_threads() -> NonZeroUsize {
    let available = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    NonZeroUsize::new(available.min(4)).unwrap_or(NonZeroUsize::MIN)
}

pub(crate) fn payload_key(file_key: &[u8], nonce: &[u8; 16]) -> PayloadKey {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(nonce), file_key)
        .expand(b"payload", key.as_mut())
        .expect("32 bytes es una longitud válida para HKDF-SHA256");
    key
}

fn nonce(counter: u64, last: bool) -> chacha20poly1305::Nonce {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(last);
    nonce.into()
}

/// Memoria de un lote. Se cifra y se descifra sobre sí misma, y vuelve al productor una vez
/// escrita: el consumo lo fija el número de lotes en vuelo, no el tamaño del archivo.
type Buffer = Zeroizing<Vec<u8>>;

fn new_buffer() -> Buffer {
    // Cabe un lote cifrado y el byte de más que se lee para detectar el final.
    Zeroizing::new(Vec::with_capacity(SEALED_BATCH + 1))
}

struct Batch {
    first_chunk: u64,
    last: bool,
    data: Buffer,
}

type Output = Result<Buffer, Error>;

fn seal(cipher: &ChaCha20Poly1305, batch: Batch) -> Output {
    let Batch {
        first_chunk,
        last,
        mut data,
    } = batch;
    let plain_len = data.len();
    let chunks = plain_len.div_ceil(CHUNK).max(1);
    data.resize(plain_len + chunks * TAG, 0);
    // De atrás hacia delante: cada bloque se desplaza para dejar sitio a los tags
    // anteriores sin pisar ninguno que aún no se haya cifrado.
    for index in (0..chunks).rev() {
        let from = index * CHUNK;
        let len = plain_len.min(from + CHUNK) - from;
        let at = index * SEALED_CHUNK;
        data.copy_within(from..from + len, at);
        let tag = cipher
            .encrypt_inout_detached(
                &nonce(first_chunk + index as u64, last && index + 1 == chunks),
                &[],
                (&mut data[at..at + len]).into(),
            )
            .map_err(|_| io::Error::other("fallo interno al cifrar"))?;
        data[at + len..at + len + TAG].copy_from_slice(&tag);
    }
    Ok(data)
}

fn open(cipher: &ChaCha20Poly1305, batch: Batch) -> Output {
    let Batch {
        first_chunk,
        last,
        mut data,
    } = batch;
    // Siempre hay al menos un bloque, aunque el plaintext esté vacío.
    if data.is_empty() {
        return Err(Error::DecryptionFailed);
    }
    let sealed_len = data.len();
    let chunks = sealed_len.div_ceil(SEALED_CHUNK);
    let mut plain_len = 0;
    for index in 0..chunks {
        let at = index * SEALED_CHUNK;
        let counter = first_chunk + index as u64;
        let body_len = (sealed_len - at)
            .min(SEALED_CHUNK)
            .checked_sub(TAG)
            .ok_or(Error::DecryptionFailed)?;
        // Solo un archivo vacío puede terminar en un bloque vacío.
        if body_len == 0 && counter != 0 {
            return Err(Error::DecryptionFailed);
        }
        let mut tag = [0u8; TAG];
        tag.copy_from_slice(&data[at + body_len..at + body_len + TAG]);
        cipher
            .decrypt_inout_detached(
                &nonce(counter, last && index + 1 == chunks),
                &[],
                (&mut data[at..at + body_len]).into(),
                &tag.into(),
            )
            .map_err(|_| Error::DecryptionFailed)?;
        data.copy_within(at..at + body_len, plain_len);
        plain_len += body_len;
    }
    data.truncate(plain_len);
    Ok(data)
}

/// Entrada de la tubería: reparte lotes entre los trabajadores, por turnos.
struct Dispatcher {
    workers: Vec<SyncSender<Batch>>,
    /// Buffers que el escritor ya ha vaciado.
    spare: Receiver<Buffer>,
    next: usize,
    next_chunk: u64,
}

impl Dispatcher {
    fn buffer(&self) -> Buffer {
        let mut buffer = self.spare.try_recv().unwrap_or_else(|_| new_buffer());
        buffer.clear();
        buffer
    }

    fn send(&mut self, data: Buffer, last: bool) -> Result<(), Error> {
        let batch = Batch {
            first_chunk: self.next_chunk,
            last,
            data,
        };
        self.workers[self.next]
            .send(batch)
            .map_err(|_| Error::Io(io::Error::other("la operación se interrumpió")))?;
        self.next = (self.next + 1) % self.workers.len();
        self.next_chunk += BATCH_CHUNKS as u64;
        Ok(())
    }
}

/// Levanta los trabajadores y el escritor, y ejecuta `produce` en el hilo actual.
///
/// Si algo falla, se devuelve el primer error en orden de archivo: nunca se escribe nada
/// posterior a un bloque que no se haya podido procesar.
fn pipeline<W, T>(
    key: &PayloadKey,
    threads: NonZeroUsize,
    output: &mut W,
    work: fn(&ChaCha20Poly1305, Batch) -> Output,
    produce: impl FnOnce(&mut Dispatcher) -> Result<T, Error>,
) -> Result<T, Error>
where
    W: Write + Send + ?Sized,
{
    let cipher = ChaCha20Poly1305::new(&(**key).into());
    thread::scope(|scope| {
        let mut senders = Vec::new();
        let mut receivers: Vec<Receiver<Output>> = Vec::new();
        for _ in 0..threads.get() {
            let (batch_tx, batch_rx) = mpsc::sync_channel::<Batch>(1);
            let (done_tx, done_rx) = mpsc::sync_channel::<Output>(1);
            let cipher = &cipher;
            scope.spawn(move || {
                for batch in batch_rx {
                    if done_tx.send(work(cipher, batch)).is_err() {
                        return;
                    }
                }
            });
            senders.push(batch_tx);
            receivers.push(done_rx);
        }

        let (recycle, spare) = mpsc::channel::<Buffer>();
        let writer = scope.spawn(move || -> Result<(), Error> {
            // Los lotes se repartieron por turnos, así que se recogen igual. El primer
            // canal cerrado marca el final.
            for receiver in (0..receivers.len()).cycle() {
                match receivers[receiver].recv() {
                    Ok(result) => {
                        let buffer = result?;
                        output.write_all(&buffer)?;
                        // Falla solo si el productor ya ha terminado.
                        let _ = recycle.send(buffer);
                    }
                    Err(_) => break,
                }
            }
            output.flush()?;
            Ok(())
        });

        let mut dispatcher = Dispatcher {
            workers: senders,
            spare,
            next: 0,
            next_chunk: 0,
        };
        let produced = produce(&mut dispatcher);
        drop(dispatcher);
        let written = writer
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        // Un error del escritor o de un trabajador es la causa; el del productor, en ese
        // caso, solo dice que la tubería se cerró.
        written?;
        produced
    })
}

/// Destino en el que se escribe el plaintext a cifrar.
pub(crate) struct Sink<'a, 'p> {
    dispatcher: &'a mut Dispatcher,
    pending: Buffer,
    total: u64,
    progress: ProgressFn<'p>,
    /// Error propio, para no perder su tipo al cruzar `io::Write`.
    failure: Option<Error>,
}

impl Sink<'_, '_> {
    fn push(&mut self, mut data: &[u8]) -> Result<(), Error> {
        while !data.is_empty() {
            // Un lote lleno solo se envía cuando se sabe que no es el último.
            if self.pending.len() == PLAIN_BATCH {
                let next = self.dispatcher.buffer();
                let full = std::mem::replace(&mut self.pending, next);
                self.dispatcher.send(full, false)?;
                if (self.progress)(self.total).is_break() {
                    return Err(Error::Cancelled);
                }
            }
            let n = data.len().min(PLAIN_BATCH - self.pending.len());
            self.pending.extend_from_slice(&data[..n]);
            self.total += n as u64;
            data = &data[n..];
        }
        Ok(())
    }
}

impl Write for Sink<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.failure.is_some() {
            return Err(io::Error::other("la operación se interrumpió"));
        }
        match self.push(buf) {
            Ok(()) => Ok(buf.len()),
            Err(error) => {
                self.failure = Some(error);
                Err(io::Error::other("la operación se interrumpió"))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Cifra en `output` todo lo que `fill` escriba en el [`Sink`].
///
/// El bloque final solo se emite si `fill` termina bien: si falla o se cancela, lo escrito
/// es un payload incompleto que ningún lector aceptará.
pub(crate) fn encrypt<W, T>(
    key: &PayloadKey,
    threads: NonZeroUsize,
    output: &mut W,
    progress: ProgressFn<'_>,
    fill: impl FnOnce(&mut Sink<'_, '_>) -> Result<T, Error>,
) -> Result<(T, u64), Error>
where
    W: Write + Send + ?Sized,
{
    pipeline(key, threads, output, seal, |dispatcher| {
        let mut sink = Sink {
            pending: dispatcher.buffer(),
            dispatcher,
            total: 0,
            progress,
            failure: None,
        };
        let filled = fill(&mut sink);
        if let Some(error) = sink.failure.take() {
            return Err(error);
        }
        let value = filled?;
        let last = std::mem::take(&mut sink.pending);
        sink.dispatcher.send(last, true)?;
        Ok((value, sink.total))
    })
}

/// Copia `input` entero en `output` a través de un buffer que se borra al terminar.
pub(crate) fn copy(input: &mut (impl Read + ?Sized), output: &mut impl Write) -> Result<(), Error> {
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        match input.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => output.write_all(&buf[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

fn read_full(input: &mut (impl Read + ?Sized), buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Descifra en `output` el payload que queda por leer en `input`.
///
/// Solo se escriben bloques ya autenticados y en orden. Que el archivo esté completo no se
/// sabe hasta el final: quien llama debe descartar la salida si esto devuelve un error.
pub(crate) fn decrypt<W>(
    key: &PayloadKey,
    threads: NonZeroUsize,
    input: &mut (impl Read + ?Sized),
    output: &mut W,
    progress: ProgressFn<'_>,
) -> Result<u64, Error>
where
    W: Write + Send + ?Sized,
{
    pipeline(key, threads, output, open, |dispatcher| {
        let mut plaintext = 0u64;
        // Se lee un byte más que un lote: es la única forma de saber si es el último.
        let mut carry: Option<u8> = None;
        loop {
            let mut data = dispatcher.buffer();
            data.resize(SEALED_BATCH + 1, 0);
            let mut filled = 0;
            if let Some(byte) = carry.take() {
                data[0] = byte;
                filled = 1;
            }
            filled += read_full(input, &mut data[filled..])?;
            let last = filled <= SEALED_BATCH;
            if last {
                data.truncate(filled);
            } else {
                carry = Some(data[SEALED_BATCH]);
                data.truncate(SEALED_BATCH);
            }
            let chunks = data.len().div_ceil(SEALED_CHUNK);
            plaintext += data.len().saturating_sub(chunks * TAG) as u64;
            dispatcher.send(data, last)?;
            if progress(plaintext).is_break() {
                return Err(Error::Cancelled);
            }
            if last {
                return Ok(plaintext);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::iter;

    /// Cifra con el crate `age` y devuelve (file key, archivo completo).
    fn reference(plaintext: &[u8]) -> (age::pq::Identity, Vec<u8>) {
        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public();
        let encryptor =
            age::Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient)).unwrap();
        let mut file = Vec::new();
        let mut writer = encryptor.wrap_output(&mut file).unwrap();
        writer.write_all(plaintext).unwrap();
        writer.finish().unwrap();
        (identity, file)
    }

    /// Separa un archivo age en (clave de payload, payload).
    fn split(identity: &age::pq::Identity, file: &[u8]) -> (PayloadKey, Vec<u8>) {
        let mac = file.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
        let end = mac + file[mac..].iter().position(|&b| b == b'\n').unwrap() + 1;
        let nonce: [u8; 16] = file[end..end + 16].try_into().unwrap();
        let spy = crate::header::Spy::new(identity);
        age::Decryptor::new_buffered(&file[..end + 16])
            .unwrap()
            .decrypt(iter::once(&spy as &dyn age::Identity))
            .unwrap();
        let file_key = spy.into_file_key().unwrap();
        (payload_key(&*file_key, &nonce), file[end + 16..].to_vec())
    }

    fn seal_all(key: &PayloadKey, threads: usize, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encrypt(
            key,
            NonZeroUsize::new(threads).unwrap(),
            &mut out,
            &mut |_| ControlFlow::Continue(()),
            |sink| copy(&mut &plaintext[..], sink),
        )
        .unwrap();
        out
    }

    fn open_all(key: &PayloadKey, threads: usize, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        decrypt(
            key,
            NonZeroUsize::new(threads).unwrap(),
            &mut &payload[..],
            &mut out,
            &mut |_| ControlFlow::Continue(()),
        )?;
        Ok(out)
    }

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Longitudes alrededor de todos los bordes: bloque, lote y varios lotes.
    fn interesting_lengths() -> Vec<usize> {
        let mut lengths = vec![0, 1, 2, 1000];
        for edge in [
            CHUNK,
            2 * CHUNK,
            PLAIN_BATCH - CHUNK,
            PLAIN_BATCH,
            PLAIN_BATCH + CHUNK,
            2 * PLAIN_BATCH,
            5 * PLAIN_BATCH,
        ] {
            lengths.extend([edge - 1, edge, edge + 1]);
        }
        lengths
    }

    #[test]
    fn output_is_byte_for_byte_what_the_age_crate_produces() {
        for len in interesting_lengths() {
            let plaintext = sample(len);
            let (identity, file) = reference(&plaintext);
            let (key, payload) = split(&identity, &file);
            for threads in [1, 3] {
                assert_eq!(seal_all(&key, threads, &plaintext), payload, "len={len}");
            }
        }
    }

    #[test]
    fn opens_what_the_age_crate_produces() {
        for len in interesting_lengths() {
            let plaintext = sample(len);
            let (identity, file) = reference(&plaintext);
            let (key, payload) = split(&identity, &file);
            for threads in [1, 4] {
                assert_eq!(open_all(&key, threads, &payload).unwrap(), plaintext);
            }
        }
    }

    #[test]
    fn truncation_at_every_chunk_boundary_is_rejected() {
        let key = Zeroizing::new([9u8; 32]);
        let payload = seal_all(&key, 2, &sample(2 * PLAIN_BATCH + 3 * CHUNK + 5));
        let mut cut = 0;
        while cut < payload.len() {
            for at in [cut.saturating_sub(1), cut, cut + 1, cut + TAG] {
                if at < payload.len() {
                    assert!(open_all(&key, 3, &payload[..at]).is_err(), "corte en {at}");
                }
            }
            cut += SEALED_CHUNK;
        }
    }

    #[test]
    fn reordered_duplicated_and_dropped_chunks_are_rejected() {
        let key = Zeroizing::new([9u8; 32]);
        let payload = seal_all(&key, 2, &sample(3 * PLAIN_BATCH + 17));
        let chunks: Vec<&[u8]> = payload.chunks(SEALED_CHUNK).collect();
        let n = chunks.len();
        let check = |order: Vec<usize>| {
            let bytes: Vec<u8> = order.iter().flat_map(|&i| chunks[i].to_vec()).collect();
            assert!(open_all(&key, 3, &bytes).is_err(), "{order:?}");
        };
        for i in 0..n - 1 {
            let mut swapped: Vec<usize> = (0..n).collect();
            swapped.swap(i, i + 1);
            check(swapped);
            let mut duplicated: Vec<usize> = (0..n).collect();
            duplicated.insert(i, i);
            check(duplicated);
            let mut dropped: Vec<usize> = (0..n).collect();
            dropped.remove(i);
            check(dropped);
        }
    }

    #[test]
    fn trailing_data_and_empty_final_chunk_are_rejected() {
        let key = Zeroizing::new([9u8; 32]);
        for len in [0, 10, CHUNK, PLAIN_BATCH] {
            let mut payload = seal_all(&key, 2, &sample(len));
            payload.push(0);
            assert!(open_all(&key, 2, &payload).is_err());
        }
        assert!(open_all(&key, 2, &[]).is_err());

        // Un bloque completo no final seguido de un bloque final vacío: autentica, pero
        // no es una codificación válida.
        let cipher = ChaCha20Poly1305::new(&(*key).into());
        let mut payload = sample(CHUNK);
        let tag = cipher
            .encrypt_inout_detached(&nonce(0, false), &[], (&mut payload[..]).into())
            .unwrap();
        payload.extend_from_slice(&tag);
        let tag = cipher
            .encrypt_inout_detached(&nonce(1, true), &[], (&mut [][..]).into())
            .unwrap();
        payload.extend_from_slice(&tag);
        assert!(open_all(&key, 2, &payload).is_err());
    }

    #[test]
    fn nothing_after_a_bad_chunk_is_written() {
        let key = Zeroizing::new([9u8; 32]);
        let plaintext = sample(6 * PLAIN_BATCH);
        let mut payload = seal_all(&key, 2, &plaintext);
        payload[2 * SEALED_BATCH + 100] ^= 1;
        let mut out = Vec::new();
        let result = decrypt(
            &key,
            NonZeroUsize::new(4).unwrap(),
            &mut &payload[..],
            &mut out,
            &mut |_| ControlFlow::Continue(()),
        );
        assert!(matches!(result, Err(Error::DecryptionFailed)));
        assert_eq!(out, plaintext[..2 * PLAIN_BATCH]);
    }

    /// Vectores oficiales de age (C2SP/CCTV). Con `QUANTCRYPT_STREAM_VECTORS` se puede
    /// apuntar a una carpeta con el juego completo, que no cabe en el repositorio.
    #[test]
    fn official_age_stream_vectors() {
        let dir = std::env::var_os("QUANTCRYPT_STREAM_VECTORS").map_or_else(
            || {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../tests/fixtures/age-stream")
            },
            std::path::PathBuf::from,
        );
        let mut checked = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name == "README.md" || name.starts_with('.') {
                continue;
            }
            let raw = std::fs::read(&path).unwrap();
            let mut parts = raw.splitn(4, |&b| b == b'\n');
            let mut line = || std::str::from_utf8(parts.next().unwrap()).unwrap();
            let (expect, key_hex, digest) = (line(), line(), line());
            let file = parts.next().unwrap();
            let file_key: Vec<u8> = (0..key_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16).unwrap())
                .collect();

            let mut rest = file;
            crate::header::read_raw(&mut rest).unwrap_or_else(|e| panic!("{name}: {e}"));
            let result = match rest.split_first_chunk::<16>() {
                Some((nonce, payload)) => open_all(&payload_key(&file_key, nonce), 3, payload),
                None => Err(Error::DecryptionFailed),
            };
            match (expect, result) {
                ("ok", Ok(plaintext)) => {
                    let actual: String = <Sha256 as sha2::Digest>::digest(&plaintext)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    assert_eq!(actual, digest, "{name}");
                }
                ("fail", Err(_)) => {}
                (expect, result) => panic!("{name}: se esperaba {expect}, salió {result:?}"),
            }
            checked += 1;
        }
        assert!(checked >= 15, "solo se han comprobado {checked} vectores");
    }

    #[test]
    fn a_failing_writer_is_reported_and_does_not_hang() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::StorageFull, "lleno"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let key = Zeroizing::new([9u8; 32]);
        let plaintext = sample(20 * PLAIN_BATCH);
        let result = encrypt(
            &key,
            NonZeroUsize::new(3).unwrap(),
            &mut Full,
            &mut |_| ControlFlow::Continue(()),
            |sink| copy(&mut &plaintext[..], sink),
        );
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::StorageFull));
    }

    #[test]
    fn a_cancelled_encryption_has_no_valid_final_chunk() {
        let key = Zeroizing::new([9u8; 32]);
        let plaintext = sample(10 * PLAIN_BATCH);
        let mut out = Vec::new();
        let result = encrypt(
            &key,
            NonZeroUsize::new(2).unwrap(),
            &mut out,
            &mut |done| {
                if done >= 4 * PLAIN_BATCH as u64 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
            |sink| copy(&mut &plaintext[..], sink),
        );
        assert!(matches!(result, Err(Error::Cancelled)));
        assert!(!out.is_empty());
        assert!(open_all(&key, 2, &out).is_err());
    }
}

/// Comparación sistemática con el crate `age`: cifrar, descifrar y rechazar lo mismo.
#[cfg(test)]
mod differential_tests {
    use super::differential::{Rng, Sample, fill, mutate, plaintext_length};

    #[test]
    fn sealing_is_identical_to_age_for_random_lengths_and_thread_counts() {
        let mut rng = Rng(0x5eed_0001);
        for _ in 0..120 {
            let len = plaintext_length(rng.next_u64() as u32);
            let pattern = 1 + rng.next_u64() as usize % 97;
            let plaintext = fill(&rng.bytes(pattern), len);
            let sample = Sample::new(&plaintext);
            let threads = 1 + rng.next_u64() as usize % 4;
            sample.assert_same_seal(&plaintext, threads);
            // Y lo que cifra esta implementación lo acepta age.
            let ours = sample.seal(&plaintext, threads);
            let theirs = sample.open_with_age(&ours);
            assert!(theirs.accepted && theirs.plaintext == plaintext);
        }
    }

    #[test]
    fn opening_agrees_with_age_on_valid_and_corrupted_payloads() {
        let mut rng = Rng(0x5eed_0002);
        for _ in 0..200 {
            let len = plaintext_length(rng.next_u64() as u32);
            let pattern = 1 + rng.next_u64() as usize % 97;
            let plaintext = fill(&rng.bytes(pattern), len);
            let sample = Sample::new(&plaintext);
            let threads = 1 + rng.next_u64() as usize % 4;
            // Sin alterar, tiene que aceptarse y devolver el original.
            let clean = sample.open(&sample.payload, threads);
            assert!(clean.accepted && clean.plaintext == plaintext);
            sample.assert_same_open(&sample.payload, threads);
            // Con entre una y tres alteraciones, tienen que coincidir en lo que hacen.
            let mut payload = sample.payload.clone();
            let count = 1 + rng.next_u64() as usize % 3;
            let ops = rng.bytes(9 * count);
            mutate(&mut payload, &ops);
            sample.assert_same_open(&payload, threads);
        }
    }

    #[test]
    fn the_comparison_notices_a_difference() {
        // Comprobación de que el comparador no acepta todo: dos payloads distintos con la
        // misma clave no se confunden.
        let sample = Sample::new(b"hola");
        let other = Sample::new(b"adios");
        let outcome = sample.open(&other.payload, 1);
        assert!(
            !outcome.accepted,
            "otro archivo no debe abrirse con esta clave"
        );
    }
}

#[cfg(test)]
mod structure_tests {
    use super::differential::{Rng, Sample};

    /// Registros de `craft`: (longitud, marca de último, salto). Longitudes: 0 vacío,
    /// 1 bloque completo, 2 uno menos, 3 un byte, 4 uno más.
    const FULL: [u8; 3] = [1, 0, 0];
    const FULL_LAST: [u8; 3] = [1, 1, 0];
    const EMPTY_LAST: [u8; 3] = [0, 1, 0];
    const EMPTY: [u8; 3] = [0, 0, 0];
    const ONE_BYTE_LAST: [u8; 3] = [3, 1, 0];
    const SHORT: [u8; 3] = [2, 0, 0];
    const OVERSIZE_LAST: [u8; 3] = [4, 1, 0];
    const SKIP: [u8; 3] = [1, 2, 0];

    fn specs(records: &[[u8; 3]]) -> Vec<u8> {
        records.concat()
    }

    #[test]
    fn well_authenticated_but_malformed_structures_get_the_same_verdict_as_age() {
        let sample = Sample::new(b"x");
        let cases: Vec<(&str, Vec<u8>, bool)> = vec![
            ("un bloque final completo", specs(&[FULL_LAST]), true),
            (
                "bloques completos y final de un byte",
                specs(&[FULL, FULL, ONE_BYTE_LAST]),
                true,
            ),
            (
                "solo un bloque final vacío (archivo vacío)",
                specs(&[EMPTY_LAST]),
                true,
            ),
            (
                "bloque final vacío tras bloques completos",
                specs(&[FULL, EMPTY_LAST]),
                false,
            ),
            (
                "bloque final vacío tras un bloque completo con marca",
                specs(&[FULL_LAST, EMPTY_LAST]),
                false,
            ),
            (
                "sin marca de último en el último bloque",
                specs(&[FULL, FULL]),
                false,
            ),
            (
                "sin marca en un bloque de un byte",
                specs(&[FULL, [3, 0, 0]]),
                false,
            ),
            (
                "marca de último en un bloque intermedio",
                specs(&[FULL_LAST, FULL_LAST]),
                false,
            ),
            (
                "bloque corto en medio",
                specs(&[FULL, SHORT, FULL_LAST]),
                false,
            ),
            ("dos bloques vacíos", specs(&[EMPTY, EMPTY_LAST]), false),
            (
                "bloque más grande que el máximo",
                specs(&[OVERSIZE_LAST]),
                false,
            ),
            ("contador que salta", specs(&[FULL, SKIP, FULL_LAST]), false),
            ("nada", Vec::new(), false),
        ];
        for (name, records, expected) in cases {
            let payload = sample.craft(&records, b"datos de prueba");
            for threads in [1, 3] {
                sample.assert_same_open(&payload, threads);
                assert_eq!(sample.open(&payload, threads).accepted, expected, "{name}");
            }
        }
    }

    #[test]
    fn the_same_malformed_structures_at_every_position_within_a_batch() {
        // El bloque raro puede caer en cualquier posición de un lote y en el siguiente.
        let sample = Sample::new(b"x");
        for position in 0..18 {
            for odd in [EMPTY_LAST, EMPTY, SHORT, OVERSIZE_LAST, SKIP] {
                for length in [position + 1, position + 2] {
                    let mut records: Vec<[u8; 3]> = vec![FULL; length];
                    records[position] = odd;
                    *records.last_mut().unwrap() = if length == position + 1 {
                        odd
                    } else {
                        FULL_LAST
                    };
                    let payload = sample.craft(&records.concat(), b"abc");
                    for threads in [1, 2, 4] {
                        sample.assert_same_open(&payload, threads);
                    }
                }
            }
        }
    }

    #[test]
    fn random_structures_get_the_same_verdict_as_age() {
        let sample = Sample::new(b"x");
        let mut rng = Rng(0x5eed_0003);
        for _ in 0..300 {
            let count = 1 + rng.next_u64() as usize % 20;
            let mut records = Vec::new();
            for _ in 0..count {
                // Mayoría de bloques completos, para atravesar lotes enteros.
                let kind = if rng.next_u64().is_multiple_of(4) {
                    rng.next_u64() as u8
                } else {
                    1
                };
                records.extend([
                    kind,
                    rng.next_u64() as u8 & 0b01 & (rng.next_u64() as u8),
                    0,
                ]);
            }
            let last = records.len() - 3;
            if !rng.next_u64().is_multiple_of(4) {
                records[last + 1] |= 1;
            }
            let payload = sample.craft(&records, &rng.bytes(7));
            sample.assert_same_open(&payload, 1 + rng.next_u64() as usize % 4);
        }
    }

    #[test]
    fn counters_beyond_one_byte_agree_with_age() {
        // Más de 256 bloques: el contador ocupa más de un byte del nonce.
        let plaintext = vec![0x5au8; 300 * 65_536 + 5];
        let sample = Sample::new(&plaintext);
        for threads in [1, 4] {
            sample.assert_same_seal(&plaintext, threads);
            sample.assert_same_open(&sample.payload, threads);
            assert!(sample.open(&sample.payload, threads).accepted);
        }
    }
}
