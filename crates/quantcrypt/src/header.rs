//! Cabecera age. La construye, la parsea y la autentica el crate `age`; aquí solo se
//! acota lo que se le entrega y se captura la *file key*, que hace falta para derivar
//! la clave del payload.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{self, BufRead, Read, Write};
use std::iter;

use age_core::format::{FileKey, Stanza};
use age_core::secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::stream::{self, PayloadKey};
use crate::{Error, Identity, Recipient};

/// Máximo de destinatarios por archivo.
pub(crate) const MAX_RECIPIENTS: usize = 64;

// El parser de `age` no impone ningún límite y su coste crece con el cuadrado del número
// de líneas. Un destinatario poscuántico ocupa unos 1.600 bytes en dos líneas.
const MAX_HEADER_BYTES: usize = 128 * 1024;
const MAX_HEADER_LINES: usize = 1024;

const MAGIC: &[u8] = b"age-encryption.org/v1\n";

type Key = Zeroizing<[u8; 16]>;

fn capture(file_key: &FileKey) -> Key {
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(file_key.expose_secret());
    key
}

/// Destinatario que anota la file key que `age` le pide envolver.
struct Tap<'a> {
    inner: &'a dyn age::Recipient,
    seen: RefCell<Option<Key>>,
}

impl age::Recipient for Tap<'_> {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        *self.seen.borrow_mut() = Some(capture(file_key));
        self.inner.wrap_file_key(file_key)
    }
}

/// Identidad que anota la file key que consigue desenvolver.
pub(crate) struct Spy<'a> {
    inner: &'a dyn age::Identity,
    seen: RefCell<Option<Key>>,
}

impl<'a> Spy<'a> {
    pub(crate) fn new(inner: &'a dyn age::Identity) -> Self {
        Self {
            inner,
            seen: RefCell::new(None),
        }
    }

    pub(crate) fn into_file_key(self) -> Option<Key> {
        self.seen.into_inner()
    }

    fn note(
        &self,
        result: Option<Result<FileKey, age::DecryptError>>,
    ) -> Option<Result<FileKey, age::DecryptError>> {
        if let Some(Ok(file_key)) = &result {
            *self.seen.borrow_mut() = Some(capture(file_key));
        }
        result
    }
}

impl age::Identity for Spy<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.note(self.inner.unwrap_stanza(stanza))
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
        self.note(self.inner.unwrap_stanzas(stanzas))
    }
}

/// Escribe cabecera y nonce en `output` y devuelve la clave del payload.
pub(crate) fn write(
    recipients: &[Recipient],
    output: &mut (impl Write + ?Sized),
) -> Result<PayloadKey, Error> {
    let (first, rest) = recipients.split_first().ok_or(Error::NoRecipients)?;
    if recipients.len() > MAX_RECIPIENTS {
        return Err(Error::TooManyRecipients {
            max: MAX_RECIPIENTS,
        });
    }
    let tap = Tap {
        inner: first.as_age(),
        seen: RefCell::new(None),
    };
    let all = iter::once(&tap as &dyn age::Recipient).chain(rest.iter().map(Recipient::as_age));
    let encryptor = age::Encryptor::with_recipients(all)
        .map_err(|_| Error::InvalidRecipient("no se pudo cifrar para este destinatario"))?;

    // `wrap_output` escribe la cabecera y el nonce. El escritor STREAM que devuelve se
    // descarta sin usarlo: del payload se encarga `stream`.
    let mut head = Vec::new();
    drop(encryptor.wrap_output(&mut head)?);
    let nonce: [u8; 16] = head
        .len()
        .checked_sub(16)
        .and_then(|at| head[at..].try_into().ok())
        .ok_or_else(|| io::Error::other("cabecera age inesperada"))?;
    let file_key = tap
        .seen
        .into_inner()
        .ok_or_else(|| io::Error::other("age no entregó la file key"))?;
    output.write_all(&head)?;
    Ok(stream::payload_key(&*file_key, &nonce))
}

/// Lee de `input` exactamente la cabecera, sin pasarse de los límites.
pub(crate) fn read_raw(input: &mut (impl BufRead + ?Sized)) -> Result<Vec<u8>, Error> {
    let mut header = Vec::new();
    (&mut *input)
        .take(MAGIC.len() as u64)
        .read_to_end(&mut header)?;
    if header != MAGIC {
        return Err(Error::NotAgeFile);
    }
    for _ in 0..MAX_HEADER_LINES {
        let start = header.len();
        let room = (MAX_HEADER_BYTES - start) as u64;
        (&mut *input).take(room).read_until(b'\n', &mut header)?;
        if header.len() == start || header.last() != Some(&b'\n') {
            return Err(Error::DecryptionFailed);
        }
        if header[start..].starts_with(b"--- ") {
            return Ok(header);
        }
    }
    Err(Error::DecryptionFailed)
}

/// Lee cabecera y nonce, comprueba el MAC con alguna de las identidades y devuelve la
/// clave del payload.
pub(crate) fn read(
    identities: &[Identity],
    input: &mut (impl BufRead + ?Sized),
) -> Result<PayloadKey, Error> {
    let mut head = read_raw(input)?;
    let mut nonce = [0u8; 16];
    input.read_exact(&mut nonce).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::DecryptionFailed,
        _ => Error::Io(e),
    })?;
    head.extend_from_slice(&nonce);

    let spies: Vec<Spy<'_>> = identities.iter().map(|i| Spy::new(i.as_age())).collect();
    let decryptor = age::Decryptor::new_buffered(&head[..]).map_err(|_| Error::DecryptionFailed)?;
    // `decrypt` desenvuelve la file key y verifica con ella el MAC de la cabecera.
    decryptor
        .decrypt(spies.iter().map(|s| s as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::NoMatchingKeys => Error::NoMatchingKey,
            _ => Error::DecryptionFailed,
        })?;
    // `age` se queda con la primera identidad que desenvuelve algo.
    let file_key = spies
        .into_iter()
        .find_map(Spy::into_file_key)
        .ok_or(Error::DecryptionFailed)?;
    Ok(stream::payload_key(&*file_key, &nonce))
}

/// El contrato con `age` en el que se apoya [`write`]: `wrap_output` escribe la cabecera
/// completa seguida de los 16 bytes del nonce, y nada más. Si una versión nueva de `age`
/// cambia eso, estos tests fallan con un mensaje que lo dice, en lugar de producir archivos
/// que nadie pueda abrir o, peor, un nonce equivocado.
#[cfg(test)]
mod tests {
    use super::*;

    fn written(recipients: &[Recipient]) -> (Vec<u8>, PayloadKey) {
        let mut out = Vec::new();
        let key =
            write(recipients, &mut out).expect("age ya no escribe la cabecera como esperamos");
        (out, key)
    }

    #[test]
    fn age_writes_the_header_and_exactly_sixteen_bytes_of_nonce() {
        for count in [1usize, 2, 5] {
            let identities: Vec<Identity> = (0..count).map(|_| Identity::generate()).collect();
            let recipients: Vec<Recipient> = identities.iter().map(Identity::recipient).collect();
            let (bytes, key) = written(&recipients);

            let mut input = &bytes[..];
            let header = read_raw(&mut input).expect("la cabecera no termina en `--- <mac>`");
            assert!(header.starts_with(MAGIC));
            assert_eq!(
                input.len(),
                16,
                "tras la cabecera deben quedar exactamente 16 bytes (el nonce), no {}: \
                 `age` ha cambiado lo que escribe `wrap_output`",
                input.len()
            );

            // Cualquiera de los destinatarios llega a la misma clave del payload.
            for identity in &identities {
                let opened = read(std::slice::from_ref(identity), &mut &bytes[..]).unwrap();
                assert_eq!(*opened, *key);
            }
        }
    }

    /// Descifra la cabecera con `age` directamente para obtener la file key.
    fn capture_from(identity: &Identity, bytes: &[u8]) -> [u8; 16] {
        let decryptor = age::Decryptor::new_buffered(bytes).unwrap();
        let spy = Spy::new(identity.as_age());
        decryptor
            .decrypt(iter::once(&spy as &dyn age::Identity))
            .unwrap();
        *spy.into_file_key().expect("age no entregó la file key")
    }

    #[test]
    fn the_payload_key_matches_the_one_age_would_derive_from_the_same_file() {
        let identity = Identity::generate();
        let (bytes, key) = written(&[identity.recipient()]);
        let file_key = capture_from(&identity, &bytes);
        let nonce: [u8; 16] = bytes[bytes.len() - 16..].try_into().unwrap();
        assert_eq!(*stream::payload_key(&file_key, &nonce), *key);
    }
}
