//! Descifrado en dos pasadas: primero se autentica el archivo entero y después se descifra.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::mpsc;
use std::thread;

use cshake::CShake256;
use cshake::digest::{ExtendableOutput, Update, XofReader};
use ctr::cipher::StreamCipher;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::eax::{Eax, Tag, unwrap_nonce_and_tag};
use crate::format::{ChunkSize, KemHeader, PREFIX_LEN, Prefix};
use crate::kdf::{self, KdfParams};
use crate::{Error, SecretKey, SymmetricKey, UntrustedName};

/// Unidad de lectura. Cada segmento se vuelve a autenticar antes de descifrarse.
const SEGMENT: usize = 1 << 20;

/// Límite para la cabecera de aplicación de un archivo simétrico.
const MAX_HEADER_LEN: u64 = 16 << 20;

/// Qué hacer si el archivo de salida ya existe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Overwrite {
    /// Fallar con [`Error::OutputExists`].
    #[default]
    Deny,
    /// Reemplazarlo, de forma atómica y solo si el descifrado termina bien.
    Allow,
}

/// Etapa en la que está una operación.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Derivando la clave. Con los parámetros por defecto incluye Argon2id de 1 GiB.
    DerivingKey,
    /// Primera pasada: autenticando el archivo.
    Verifying,
    /// Segunda pasada: descifrando.
    Decrypting,
}

/// Avance de una operación, para barras de progreso.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Etapa actual.
    pub phase: Phase,
    /// Bytes procesados en esta etapa.
    pub done: u64,
    /// Bytes totales de esta etapa. Cero en [`Phase::DerivingKey`].
    pub total: u64,
}

/// Lo que se sabe de un archivo una vez descifrado. Todo ello está autenticado.
#[derive(Debug)]
#[non_exhaustive]
pub struct Metadata {
    /// Cabecera del archivo, tal cual.
    pub header: Vec<u8>,
    /// Nombre original, en archivos cifrados con clave pública.
    pub original_name: Option<UntrustedName>,
    /// Longitud del plaintext en bytes.
    pub plaintext_len: u64,
}

enum Unlock {
    Symmetric(SymmetricKey),
    Kem { key: SecretKey, kdf: KdfParams },
}

/// Descifrador de archivos `.kptn`.
pub struct Decryptor {
    unlock: Unlock,
    context: Vec<u8>,
    chunk_size: ChunkSize,
}

impl std::fmt::Debug for Decryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decryptor")
            .field("chunk_size", &self.chunk_size)
            .finish_non_exhaustive()
    }
}

type ProgressFn<'a> = &'a mut dyn FnMut(Progress) -> ControlFlow<()>;

fn report(progress: ProgressFn<'_>, phase: Phase, done: u64, total: u64) -> Result<(), Error> {
    match progress(Progress { phase, done, total }) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(()) => Err(Error::Cancelled),
    }
}

/// Un final de archivo inesperado significa archivo truncado; el resto son errores de E/S.
fn read_exact(input: &mut impl Read, buf: &mut [u8]) -> Result<(), Error> {
    input.read_exact(buf).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::DecryptionFailed,
        _ => Error::Io(e),
    })
}

impl Decryptor {
    /// Descifrador para archivos hechos con `qclib encrypt` o con `KryptonKEM`.
    pub fn with_secret_key(key: SecretKey) -> Self {
        Self {
            unlock: Unlock::Kem {
                key,
                kdf: KdfParams::default(),
            },
            context: b"quantcrypt".to_vec(),
            chunk_size: ChunkSize::Auto,
        }
    }

    /// Descifrador para archivos hechos con `KryptonFile` y una clave de 64 bytes.
    pub fn with_symmetric_key(key: SymmetricKey) -> Self {
        Self {
            unlock: Unlock::Symmetric(key),
            context: Vec::new(),
            chunk_size: ChunkSize::Auto,
        }
    }

    /// Usa un `context` distinto del que QuantCrypt ponía por defecto.
    #[must_use]
    pub fn context(mut self, context: impl Into<Vec<u8>>) -> Self {
        self.context = context.into();
        self
    }

    /// Indica cómo se eligió el tamaño de bloque. Por defecto, [`ChunkSize::Auto`].
    #[must_use]
    pub fn chunk_size(mut self, chunk_size: ChunkSize) -> Self {
        self.chunk_size = chunk_size;
        self
    }

    /// Usa unos parámetros de Argon2id distintos de los de por defecto.
    /// No tiene efecto con una clave simétrica.
    #[must_use]
    pub fn kdf_params(mut self, params: KdfParams) -> Self {
        if let Unlock::Kem { kdf, .. } = &mut self.unlock {
            *kdf = params;
        }
        self
    }

    /// Descifra `input` en `output`.
    ///
    /// La salida se escribe en un temporal junto al destino y se renombra al final.
    pub fn decrypt_file(
        &self,
        input: &Path,
        output: &Path,
        overwrite: Overwrite,
    ) -> Result<Metadata, Error> {
        self.decrypt_file_with_progress(input, output, overwrite, |_| ControlFlow::Continue(()))
    }

    /// Como [`Self::decrypt_file`], avisando del avance. Devolver
    /// [`ControlFlow::Break`] desde `progress` cancela la operación.
    pub fn decrypt_file_with_progress(
        &self,
        input: &Path,
        output: &Path,
        overwrite: Overwrite,
        mut progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<Metadata, Error> {
        let mut source = File::open(input)?;
        check_destination(input, output, overwrite)?;

        let session = self.authenticate(&mut source, &mut progress)?;

        let directory = match output.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        // Se borra solo al soltarse, así que cualquier `?` a partir de aquí no deja rastro.
        let temporary = tempfile::Builder::new()
            .prefix(".quantcrypt-")
            .suffix(".partial")
            .tempfile_in(directory)?;
        let mut writer = BufWriter::with_capacity(SEGMENT, temporary);
        let metadata = session.decrypt_into(&mut source, &mut writer, &mut progress)?;
        let temporary = writer.into_inner().map_err(|e| e.into_error())?;
        temporary.as_file().sync_all()?;

        // El destino puede haber cambiado mientras se trabajaba.
        check_destination(input, output, overwrite)?;
        match overwrite {
            Overwrite::Allow => {
                temporary.persist(output).map_err(|e| e.error)?;
            }
            Overwrite::Deny => {
                temporary.persist_noclobber(output).map_err(|e| {
                    if e.error.kind() == io::ErrorKind::AlreadyExists {
                        Error::OutputExists
                    } else {
                        Error::Io(e.error)
                    }
                })?;
            }
        }
        // Sin esto, tras un corte de corriente puede no aparecer el archivo aunque su
        // contenido ya esté escrito. Es un esfuerzo: el archivo ya está en su sitio.
        #[cfg(unix)]
        let _ = File::open(directory).and_then(|d| d.sync_all());
        Ok(metadata)
    }

    /// Descifra `input` hacia `output`, sin pasar por ningún archivo intermedio.
    ///
    /// No se escribe nada hasta haber autenticado el archivo completo. Si devuelve un
    /// error después de eso (por ejemplo, porque la entrada cambió a mitad), lo que ya se
    /// haya escrito está incompleto y quien llama debe descartarlo.
    pub fn decrypt_to_writer(
        &self,
        mut input: impl Read + Seek,
        output: &mut impl Write,
        mut progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<Metadata, Error> {
        let session = self.authenticate(&mut input, &mut progress)?;
        session.decrypt_into(&mut input, output, &mut progress)
    }

    /// Descifra en memoria. Pensado para archivos pequeños.
    pub fn decrypt_to_vec(
        &self,
        mut input: impl Read + Seek,
    ) -> Result<(Zeroizing<Vec<u8>>, Metadata), Error> {
        let mut progress = |_| ControlFlow::Continue(());
        let session = self.authenticate(&mut input, &mut progress)?;
        let capacity = usize::try_from(session.ciphertext_len).map_err(|_| {
            Error::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "archivo demasiado grande",
            ))
        })?;
        let mut out = Zeroizing::new(Vec::new());
        out.try_reserve_exact(capacity)
            .map_err(|e| Error::Io(io::Error::new(io::ErrorKind::OutOfMemory, e)))?;
        let metadata = session.decrypt_into(&mut input, &mut *out, &mut progress)?;
        Ok((out, metadata))
    }

    /// Valida la estructura, deriva las claves y autentica todo el ciphertext.
    /// No descifra ningún byte de datos.
    fn authenticate(
        &self,
        input: &mut (impl Read + Seek),
        progress: ProgressFn<'_>,
    ) -> Result<Session, Error> {
        self.chunk_size.validate()?;
        let kdf_params = match &self.unlock {
            Unlock::Kem { kdf, .. } => Some(kdf.validate()?),
            Unlock::Symmetric(_) => None,
        };

        let file_len = input.seek(SeekFrom::End(0))?;
        input.seek(SeekFrom::Start(0))?;
        let mut raw = [0u8; PREFIX_LEN];
        read_exact(input, &mut raw)?;
        let prefix = Prefix::parse(&raw).ok_or(Error::DecryptionFailed)?;

        let available = file_len
            .checked_sub(PREFIX_LEN as u64)
            .ok_or(Error::DecryptionFailed)?;
        if prefix.header_len > available.min(MAX_HEADER_LEN) {
            return Err(Error::DecryptionFailed);
        }
        let ciphertext_len = available - prefix.header_len;
        if !self.chunk_size.accepts(prefix.chunk_size, ciphertext_len) {
            return Err(Error::DecryptionFailed);
        }

        let mut header = vec![0u8; prefix.header_len as usize];
        read_exact(input, &mut header)?;

        // La estructura se comprueba antes de derivar nada: Argon2 es caro.
        let (master, original_name) = match &self.unlock {
            Unlock::Symmetric(key) => (key.0.clone(), None),
            Unlock::Kem { key, kdf } => {
                let ct_len = key
                    .algorithm()
                    .kem_ciphertext_len()
                    .ok_or(Error::DecryptionFailed)?;
                let parsed = KemHeader::parse(&header, kdf.salt_len, ct_len)
                    .ok_or(Error::DecryptionFailed)?;
                report(progress, Phase::DerivingKey, 0, 0)?;
                let shared = key
                    .kem
                    .decapsulate(parsed.kem_ciphertext)
                    .ok_or(Error::DecryptionFailed)?;
                let params = kdf_params.ok_or(Error::InvalidKdfParams)?;
                let master = kdf::argon2id(params, shared.as_slice(), parsed.salt)?;
                (master, Some(UntrustedName::new(parsed.name)))
            }
        };

        let context = kdf::context_digest(&self.context);
        let keys = kdf::subkeys(&master, &prefix.salt, &context);
        let (nonce, tag) = unwrap_nonce_and_tag(&keys.wrap, &context, &prefix.wrapped)
            .ok_or(Error::DecryptionFailed)?;
        let mut data_key = Zeroizing::new([0u8; 32]);
        data_key.copy_from_slice(&keys.data[..32]);
        let eax = Eax::new(data_key, nonce.as_slice(), &header, tag);

        let mut mac = eax.ciphertext_mac();
        let mut checkpoints = Vec::new();
        let mut buf = vec![0u8; SEGMENT];
        let mut done = 0u64;
        report(progress, Phase::Verifying, 0, ciphertext_len)?;
        while done < ciphertext_len {
            let n = segment_len(ciphertext_len - done);
            read_exact(input, &mut buf[..n])?;
            mac.update(&buf[..n]);
            checkpoints.push(mac.current());
            done += n as u64;
            report(progress, Phase::Verifying, done, ciphertext_len)?;
        }
        if !eax.tag_matches(&mac) {
            return Err(Error::DecryptionFailed);
        }

        let mut mask = CShake256::new_with_function_name(b"", &context);
        mask.update(keys.mask.as_slice());
        Ok(Session {
            eax,
            mask: mask.finalize_xof(),
            checkpoints,
            ciphertext_offset: PREFIX_LEN as u64 + prefix.header_len,
            ciphertext_len,
            chunk_size: prefix.chunk_size as usize,
            header,
            original_name,
        })
    }
}

fn segment_len(remaining: u64) -> usize {
    remaining.min(SEGMENT as u64) as usize
}

fn check_destination(input: &Path, output: &Path, overwrite: Overwrite) -> Result<(), Error> {
    let found = match fs::symlink_metadata(output) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::Io(e)),
        Ok(found) => found,
    };
    // Comparar exige abrir ambas rutas, y abrir una tubería con nombre bloquea: solo se
    // abren archivos normales. Un enlace roto no lo es.
    let regular = |path: &Path| fs::metadata(path).is_ok_and(|m| m.is_file());
    if regular(input) && regular(output) && same_file::is_same_file(input, output).unwrap_or(false)
    {
        Err(Error::OutputIsInput)
    } else if overwrite == Overwrite::Deny {
        Err(Error::OutputExists)
    } else if !found.is_file() && !found.is_symlink() {
        // Reemplazar un dispositivo o una tubería lo convertiría en un archivo normal.
        Err(Error::OutputNotAFile)
    } else {
        Ok(())
    }
}

/// Un archivo ya autenticado, listo para la segunda pasada.
struct Session {
    eax: Eax,
    mask: cshake::CShake256Reader,
    /// Valor del MAC al final de cada segmento en la primera pasada.
    checkpoints: Vec<Tag>,
    ciphertext_offset: u64,
    ciphertext_len: u64,
    chunk_size: usize,
    header: Vec<u8>,
    original_name: Option<UntrustedName>,
}

impl Session {
    fn decrypt_into(
        self,
        input: &mut (impl Read + Seek),
        output: &mut impl Write,
        progress: ProgressFn<'_>,
    ) -> Result<Metadata, Error> {
        input.seek(SeekFrom::Start(self.ciphertext_offset))?;
        let total = self.ciphertext_len;
        let eax = &self.eax;
        let checkpoints = &self.checkpoints;
        let chunk_size = self.chunk_size;
        let mut keystream = self.mask;

        // La máscara cSHAKE256 es lo más caro y no depende de los datos: se calcula en
        // otro hilo, con un par de segmentos de adelanto.
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(2);
        let (spare_tx, spare_rx) = mpsc::channel::<Zeroizing<Vec<u8>>>();
        let plaintext_len = thread::scope(|scope| {
            scope.spawn(move || {
                let mut remaining = total;
                while remaining > 0 {
                    let n = segment_len(remaining);
                    let mut mask = spare_rx
                        .try_recv()
                        .unwrap_or_else(|_| Zeroizing::new(vec![0u8; SEGMENT]));
                    keystream.read(&mut mask[..n]);
                    if ready_tx.send(mask).is_err() {
                        return;
                    }
                    remaining -= n as u64;
                }
            });

            // El receptor vive dentro de esta closure: si se sale antes de tiempo, se
            // suelta y el otro hilo termina en su siguiente envío.
            let mut consume = move || -> Result<u64, Error> {
                let mut mac = eax.ciphertext_mac();
                let mut ctr = eax.ctr();
                let mut unpadder = Unpadder::new(chunk_size, total);
                let mut buf = Zeroizing::new(vec![0u8; SEGMENT]);
                let mut done = 0u64;
                report(progress, Phase::Decrypting, 0, total)?;
                for checkpoint in checkpoints {
                    let n = segment_len(total - done);
                    let data = &mut buf[..n];
                    read_exact(input, data)?;
                    // El archivo podría haber cambiado desde la primera pasada.
                    mac.update(data);
                    if !bool::from(mac.current().ct_eq(checkpoint)) {
                        return Err(Error::DecryptionFailed);
                    }
                    ctr.apply_keystream(data);
                    let mask = ready_rx
                        .recv()
                        .map_err(|_| Error::Io(io::Error::other("fallo interno al descifrar")))?;
                    for (byte, m) in data.iter_mut().zip(mask.iter()) {
                        *byte ^= m;
                    }
                    let _ = spare_tx.send(mask);
                    unpadder.push(data, output)?;
                    done += n as u64;
                    report(progress, Phase::Decrypting, done, total)?;
                }
                let plaintext_len = unpadder.finish(output)?;
                output.flush()?;
                Ok(plaintext_len)
            };
            consume()
        })?;

        Ok(Metadata {
            header: self.header,
            original_name: self.original_name,
            plaintext_len,
        })
    }
}

/// Quita el relleno ISO/IEC 7816-4 de cada bloque de `chunk_size + 1` bytes.
///
/// Todos los bloques menos el último están llenos, así que se emiten según llegan.
/// El último se retiene hasta el final para localizar dónde acaban los datos.
struct Unpadder {
    chunk_size: usize,
    /// Bytes que faltan hasta que empiece el último bloque.
    before_last: u64,
    offset: usize,
    last: Zeroizing<Vec<u8>>,
    written: u64,
}

impl Unpadder {
    fn new(chunk_size: usize, ciphertext_len: u64) -> Self {
        Self {
            chunk_size,
            before_last: ciphertext_len.saturating_sub(chunk_size as u64 + 1),
            offset: 0,
            last: Zeroizing::new(Vec::with_capacity(
                (chunk_size + 1).min(usize::try_from(ciphertext_len).unwrap_or(usize::MAX)),
            )),
            written: 0,
        }
    }

    fn push(&mut self, mut data: &[u8], output: &mut impl Write) -> Result<(), Error> {
        while !data.is_empty() {
            if self.before_last == 0 {
                self.last.extend_from_slice(data);
                return Ok(());
            }
            let in_block = self.chunk_size - self.offset;
            if in_block == 0 {
                if data[0] != 0x80 {
                    return Err(Error::DecryptionFailed);
                }
                data = &data[1..];
                self.before_last -= 1;
                self.offset = 0;
            } else {
                let n = in_block.min(data.len());
                output.write_all(&data[..n])?;
                self.written += n as u64;
                data = &data[n..];
                self.before_last -= n as u64;
                self.offset += n;
            }
        }
        Ok(())
    }

    fn finish(self, output: &mut impl Write) -> Result<u64, Error> {
        if self.last.is_empty() {
            return Ok(0);
        }
        if self.last.len() != self.chunk_size + 1 {
            return Err(Error::DecryptionFailed);
        }
        let end = self
            .last
            .iter()
            .rposition(|&b| b != 0)
            .filter(|&i| i > 0 && self.last[i] == 0x80)
            .ok_or(Error::DecryptionFailed)?;
        output.write_all(&self.last[..end])?;
        Ok(self.written + end as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pad(data: &[u8], chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for block in data.chunks(chunk) {
            let start = out.len();
            out.extend_from_slice(block);
            out.push(0x80);
            out.resize(start + chunk + 1, 0);
        }
        out
    }

    fn unpad(padded: &[u8], chunk: usize, piece: usize) -> Result<Vec<u8>, Error> {
        let mut u = Unpadder::new(chunk, padded.len() as u64);
        let mut out = Vec::new();
        for part in padded.chunks(piece) {
            u.push(part, &mut out)?;
        }
        let len = u.finish(&mut out)?;
        assert_eq!(len, out.len() as u64);
        Ok(out)
    }

    #[test]
    fn unpads_any_length_split_at_any_boundary() {
        for len in 0..200 {
            let data: Vec<u8> = (0..len).map(|i| [0x00, 0x80, 0x41][i % 3]).collect();
            for chunk in [1, 7, 16, 64] {
                for piece in [1, 5, 17, 4096] {
                    assert_eq!(unpad(&pad(&data, chunk), chunk, piece).unwrap(), data);
                }
            }
        }
    }

    #[test]
    fn rejects_malformed_padding() {
        for bad in [
            vec![1, 2, 3, 4, 0x81],
            vec![0, 0, 0, 0, 0],
            vec![0x80, 0, 0, 0, 0],
            vec![1, 2, 3, 4, 5],
            vec![1, 2, 3, 4, 0x00, 1, 0x80, 0, 0, 0],
        ] {
            assert!(
                matches!(unpad(&bad, 4, 3), Err(Error::DecryptionFailed)),
                "{bad:?}"
            );
        }
    }
}
