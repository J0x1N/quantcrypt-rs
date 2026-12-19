//! Cifrado y descifrado en el formato nuevo.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::path::Path;

use crate::output::AtomicFile;
use crate::{Error, Identity, Overwrite, Recipient, header, stream};

/// Máximo de hilos de cifrado o descifrado. Más no acelera (manda el disco) y solo gasta memoria.
pub const MAX_THREADS: NonZeroUsize = NonZeroUsize::new(32).unwrap();

/// Avance de una operación, para barras de progreso.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Progress {
    /// Bytes de plaintext procesados.
    pub done: u64,
    /// Bytes de plaintext totales, si se conocen de antemano.
    pub total: Option<u64>,
}

fn silent(_: Progress) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

/// Cifra archivos para uno o varios destinatarios.
#[derive(Debug)]
pub struct Encryptor {
    recipients: Vec<Recipient>,
    threads: NonZeroUsize,
}

impl Encryptor {
    /// Cifrador para estos destinatarios. Cualquiera de ellos podrá descifrar.
    pub fn new(recipients: Vec<Recipient>) -> Self {
        Self {
            recipients,
            threads: stream::default_threads(),
        }
    }

    /// Número de hilos de cifrado. Por defecto, los núcleos disponibles hasta un máximo de 4.
    /// Cada hilo añade en torno a 1,5 MiB de memoria; se limita a [`MAX_THREADS`].
    #[must_use]
    pub fn threads(mut self, threads: NonZeroUsize) -> Self {
        self.threads = threads.min(MAX_THREADS);
        self
    }

    /// Cifra todo lo que se lea de `input` y lo escribe en `output`. Devuelve los bytes
    /// de plaintext procesados.
    ///
    /// Si devuelve un error, lo escrito en `output` está incompleto. Ningún lector de age
    /// lo aceptará como un archivo válido.
    pub fn encrypt(&self, input: impl Read, output: impl Write + Send) -> Result<u64, Error> {
        self.encrypt_with_progress(input, output, None, silent)
    }

    /// Como [`Self::encrypt`], avisando del avance. Devolver [`ControlFlow::Break`] desde
    /// `progress` cancela la operación.
    pub fn encrypt_with_progress(
        &self,
        mut input: impl Read,
        mut output: impl Write + Send,
        total: Option<u64>,
        mut progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<u64, Error> {
        let key = header::write(&self.recipients, &mut output)?;
        let mut report = |done| progress(Progress { done, total });
        let ((), written) =
            stream::encrypt(&key, self.threads, &mut output, &mut report, |sink| {
                stream::copy(&mut input, sink)
            })?;
        Ok(written)
    }

    /// Cifra el archivo `input` en `output`, que no aparece hasta estar completo.
    pub fn encrypt_file(
        &self,
        input: &Path,
        output: &Path,
        overwrite: Overwrite,
        progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<u64, Error> {
        let source = File::open(input)?;
        let metadata = source.metadata()?;
        let total = metadata.is_file().then_some(metadata.len());
        let mut destination = AtomicFile::create(output, &[input], overwrite)?;
        let written = self.encrypt_with_progress(source, destination.file(), total, progress)?;
        destination.commit()?;
        Ok(written)
    }

    /// Como [`Self::encrypt_file`], leyendo de cualquier fuente (por ejemplo, stdin).
    pub fn encrypt_reader_to_file(
        &self,
        input: impl Read,
        output: &Path,
        overwrite: Overwrite,
        progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<u64, Error> {
        let mut destination = AtomicFile::create(output, &[], overwrite)?;
        let written = self.encrypt_with_progress(input, destination.file(), None, progress)?;
        destination.commit()?;
        Ok(written)
    }

    /// Convierte un archivo `.kptn` de QuantCrypt 1.x al formato nuevo.
    ///
    /// El plaintext pasa del lector al cifrador en memoria: no se escribe en disco. El
    /// archivo de origen no se modifica ni se borra, y `output` no aparece hasta que la
    /// conversión ha terminado bien. Devuelve los metadatos del archivo antiguo.
    #[cfg(feature = "legacy")]
    pub fn migrate_file(
        &self,
        decryptor: &quantcrypt_legacy::Decryptor,
        input: &Path,
        output: &Path,
        overwrite: Overwrite,
        mut progress: impl FnMut(quantcrypt_legacy::Progress) -> ControlFlow<()>,
    ) -> Result<quantcrypt_legacy::Metadata, Error> {
        let source = File::open(input)?;
        let mut destination = AtomicFile::create(output, &[input], overwrite)?;
        let mut file = destination.file();
        let key = header::write(&self.recipients, &mut file)?;
        let (metadata, _) = stream::encrypt(
            &key,
            self.threads,
            file,
            &mut |_| ControlFlow::Continue(()),
            |sink| Ok(decryptor.decrypt_to_writer(source, sink, &mut progress)?),
        )?;
        destination.commit()?;
        Ok(metadata)
    }
}

/// Descifra archivos con una o varias claves secretas.
#[derive(Debug)]
pub struct Decryptor {
    identities: Vec<Identity>,
    threads: NonZeroUsize,
}

impl Decryptor {
    /// Descifrador que probará estas claves.
    pub fn new(identities: Vec<Identity>) -> Self {
        Self {
            identities,
            threads: stream::default_threads(),
        }
    }

    /// Número de hilos de descifrado. Por defecto, los núcleos disponibles hasta un máximo de 4.
    /// Cada hilo añade en torno a 1,5 MiB de memoria; se limita a [`MAX_THREADS`].
    #[must_use]
    pub fn threads(mut self, threads: NonZeroUsize) -> Self {
        self.threads = threads.min(MAX_THREADS);
        self
    }

    /// Descifra `input` hacia `output`. Devuelve los bytes de plaintext.
    ///
    /// A `output` solo llegan bloques ya autenticados, en orden. Pero que el archivo esté
    /// **completo** solo se sabe al final: si esto devuelve un error, quien llama debe
    /// descartar lo recibido. Para archivos en disco, [`Self::decrypt_file`] lo hace solo.
    pub fn decrypt(&self, input: impl Read, output: impl Write + Send) -> Result<u64, Error> {
        self.decrypt_with_progress(input, output, silent)
    }

    /// Como [`Self::decrypt`], avisando del avance. Devolver [`ControlFlow::Break`] desde
    /// `progress` cancela la operación.
    pub fn decrypt_with_progress(
        &self,
        input: impl Read,
        mut output: impl Write + Send,
        mut progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<u64, Error> {
        let mut input = BufReader::with_capacity(stream::CHUNK, input);
        let key = header::read(&self.identities, &mut input)?;
        let mut report = |done| progress(Progress { done, total: None });
        stream::decrypt(&key, self.threads, &mut input, &mut output, &mut report)
    }

    /// Como [`Self::decrypt_file`], leyendo de cualquier fuente (por ejemplo, stdin).
    pub fn decrypt_reader_to_file(
        &self,
        input: impl Read,
        output: &Path,
        overwrite: Overwrite,
        progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<u64, Error> {
        let mut destination = AtomicFile::create(output, &[], overwrite)?;
        let written = self.decrypt_with_progress(input, destination.file(), progress)?;
        destination.commit()?;
        Ok(written)
    }

    /// Descifra el archivo `input` en `output`, que no aparece hasta que el archivo entero
    /// se ha descifrado y autenticado.
    pub fn decrypt_file(
        &self,
        input: &Path,
        output: &Path,
        overwrite: Overwrite,
        progress: impl FnMut(Progress) -> ControlFlow<()>,
    ) -> Result<u64, Error> {
        let source = File::open(input)?;
        let mut destination = AtomicFile::create(output, &[input], overwrite)?;
        let written = self.decrypt_with_progress(source, destination.file(), progress)?;
        destination.commit()?;
        Ok(written)
    }
}
