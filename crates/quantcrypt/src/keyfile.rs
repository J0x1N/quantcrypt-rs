//! Archivos de clave secreta, protegidos con passphrase.
//!
//! ```text
//! quantcrypt-secret-key/v1
//! algorithm: mlkem768x25519
//! public: age1pq1…
//! protection: argon2id m=32768 t=3 p=1
//! salt: <base64, 16 bytes>
//! nonce: <base64, 24 bytes>
//! secret: <base64>
//! ```
//!
//! `secret` es la clave cifrada con XChaCha20-Poly1305, bajo una clave derivada de la
//! passphrase con Argon2id. Todo lo anterior a la línea `secret` va autenticado como AAD.
//! Sin passphrase, `protection: none` y no hay `salt` ni `nonce`.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use base64ct::{Base64, Encoding};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use zeroize::Zeroizing;

use crate::output::AtomicFile;
use crate::sign::{SignatureAlgorithm, SigningKey};
use crate::{ENCRYPTION_ALGORITHM, Error, FileProtection, Identity, Overwrite, Recipient};

const MAGIC: &str = "quantcrypt-secret-key/v1";
const MAX_LEN: u64 = 64 * 1024;

/// Longitud mínima de una passphrase nueva, en caracteres.
pub const MIN_PASSPHRASE_CHARS: usize = 8;

/// Coste de Argon2id con el que se protege una clave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectionParams {
    /// Memoria en KiB.
    pub memory_kib: u32,
    /// Número de pasadas.
    pub iterations: u32,
    /// Número de carriles.
    pub parallelism: u32,
}

impl Default for ProtectionParams {
    /// 32 MiB y tres pasadas: por encima del mínimo que recomienda OWASP para Argon2id
    /// (19 MiB, dos pasadas) y por debajo de los 50 MiB que nos marcamos por operación.
    fn default() -> Self {
        Self {
            memory_kib: 32 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

/// Techos de los parámetros de Argon2 que se aceptan al leer un archivo de clave.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_ITERATIONS: u32 = 8;
const MAX_PARALLELISM: u32 = 4;

impl ProtectionParams {
    // Los parámetros se leen del archivo antes de poder autenticarlo, así que se acotan:
    // por abajo para no aceptar una protección simbólica, por arriba para que un archivo
    // ajeno no pueda pedir memoria o tiempo sin límite. Los techos son holgados para una clave
    // personal (por defecto, 32 MiB, 3 pasadas, 1 carril) y limitan lo que un archivo ajeno
    // puede costar antes de comprobar la passphrase a unos 256 MiB y unos segundos.
    fn is_acceptable(self) -> bool {
        (19 * 1024..=MAX_MEMORY_KIB).contains(&self.memory_kib)
            && (1..=MAX_ITERATIONS).contains(&self.iterations)
            && (1..=MAX_PARALLELISM).contains(&self.parallelism)
    }

    fn derive(self, passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        if !self.is_acceptable() {
            return Err(Error::InvalidSecretKey(
                "parámetros de protección fuera de rango",
            ));
        }
        let params =
            argon2::Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
                .map_err(|_| Error::InvalidSecretKey("parámetros de protección fuera de rango"))?;
        crate::kdf::argon2id(params, passphrase.as_bytes(), salt)
    }
}

/// Una clave secreta de cualquiera de los dos tipos.
#[derive(Debug)]
pub enum SecretKey {
    /// Para descifrar archivos.
    Encryption(Identity),
    /// Para firmar archivos.
    Signing(SigningKey),
}

impl SecretKey {
    /// Nombre del algoritmo.
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Encryption(_) => ENCRYPTION_ALGORITHM,
            Self::Signing(key) => key.algorithm().name(),
        }
    }

    /// Identificador de la clave pública correspondiente.
    pub fn key_id(&self) -> String {
        match self {
            Self::Encryption(key) => key.recipient().key_id(),
            Self::Signing(key) => key.verifying_key().key_id(),
        }
    }

    /// El contenido del archivo de clave pública que acompaña a esta clave.
    pub fn public_file_text(&self) -> String {
        match self {
            Self::Encryption(key) => format!("{}\n", key.recipient()),
            Self::Signing(key) => key.verifying_key().to_text(),
        }
    }

    fn public_field(&self) -> String {
        match self {
            Self::Encryption(key) => key.recipient().to_string(),
            Self::Signing(key) => key.verifying_key().to_base64(),
        }
    }

    fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Encryption(key) => Zeroizing::new(key.expose_secret().as_bytes().to_vec()),
            Self::Signing(key) => Zeroizing::new(key.seed().to_vec()),
        }
    }

    /// Serializa la clave como archivo. Con `passphrase`, cifrada; sin ella, en claro.
    pub fn to_key_file(
        &self,
        passphrase: Option<&str>,
        params: ProtectionParams,
    ) -> Result<Zeroizing<String>, Error> {
        let mut text = Zeroizing::new(format!(
            "{MAGIC}\nalgorithm: {}\npublic: {}\n",
            self.algorithm(),
            self.public_field()
        ));
        let secret = self.secret_bytes();
        let Some(passphrase) = passphrase else {
            text.push_str("protection: none\n");
            let encoded = Zeroizing::new(Base64::encode_string(&secret));
            // Sin `format!`: crearía una copia del secreto que nadie borraría.
            text.push_str("secret: ");
            text.push_str(&encoded);
            text.push('\n');
            return Ok(text);
        };
        if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(Error::WeakPassphrase {
                min: MIN_PASSPHRASE_CHARS,
            });
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
        getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
        text.push_str(&format!(
            "protection: argon2id m={} t={} p={}\nsalt: {}\nnonce: {}\n",
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Base64::encode_string(&salt),
            Base64::encode_string(&nonce),
        ));
        let key = params.derive(passphrase, &salt)?;
        let sealed = XChaCha20Poly1305::new(&(*key).into())
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &secret,
                    aad: text.as_bytes(),
                },
            )
            .map_err(|_| io::Error::other("no se pudo cifrar la clave"))?;
        let line = format!("secret: {}\n", Base64::encode_string(&sealed));
        text.push_str(&line);
        Ok(text)
    }

    /// Serializa y guarda la clave de forma atómica. Sin passphrase, requiere que los
    /// permisos se puedan restringir al usuario actual antes de escribir.
    pub fn write_key_file(
        &self,
        path: &Path,
        passphrase: Option<&str>,
        params: ProtectionParams,
        overwrite: Overwrite,
    ) -> Result<FileProtection, Error> {
        let text = self.to_key_file(passphrase, params)?;
        write_key_text(path, &text, overwrite, passphrase.is_some())
    }
}

enum Protection {
    None,
    Argon2id {
        params: ProtectionParams,
        salt: [u8; 16],
        nonce: [u8; 24],
    },
}

/// Un archivo de clave secreta leído pero todavía no abierto.
///
/// Algoritmo y clave pública se pueden consultar sin passphrase, pero **no están
/// autenticados** hasta que [`Self::open`] termina bien.
pub struct KeyFile {
    algorithm: String,
    public: String,
    protection: Protection,
    aad: String,
    secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyFile")
            .field("algorithm", &self.algorithm)
            .field("protected", &self.is_protected())
            .finish_non_exhaustive()
    }
}

fn invalid(what: &'static str) -> Error {
    Error::InvalidSecretKey(what)
}

impl KeyFile {
    /// `true` si `text` empieza como un archivo de clave secreta de QuantCrypt-RS.
    pub fn recognizes(text: &str) -> bool {
        text.starts_with(MAGIC)
    }

    /// Interpreta el contenido de un archivo de clave secreta.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() as u64 > MAX_LEN {
            return Err(invalid("el archivo es demasiado grande"));
        }
        let mut rest = text;
        let mut line = || -> Result<&str, Error> {
            let (line, tail) = rest.split_once('\n').ok_or(invalid("está incompleto"))?;
            rest = tail;
            Ok(line.strip_suffix('\r').unwrap_or(line))
        };
        fn value<'a>(line: &'a str, name: &str) -> Result<&'a str, Error> {
            line.strip_prefix(name)
                .and_then(|l| l.strip_prefix(": "))
                .ok_or(invalid("falta un campo o está fuera de orden"))
        }

        if line()? != MAGIC {
            return Err(invalid("no es una clave secreta de QuantCrypt-RS"));
        }
        let algorithm = value(line()?, "algorithm")?.to_owned();
        if algorithm != ENCRYPTION_ALGORITHM && algorithm.parse::<SignatureAlgorithm>().is_err() {
            return Err(invalid("algoritmo desconocido"));
        }
        let public = value(line()?, "public")?.to_owned();
        let protection_text = value(line()?, "protection")?;
        let mut aad = format!(
            "{MAGIC}\nalgorithm: {algorithm}\npublic: {public}\nprotection: {protection_text}\n"
        );
        let protection = if protection_text == "none" {
            Protection::None
        } else {
            let params = parse_params(protection_text).ok_or(invalid("protección desconocida"))?;
            if !params.is_acceptable() {
                return Err(invalid("parámetros de protección fuera de rango"));
            }
            let salt_text = value(line()?, "salt")?;
            let nonce_text = value(line()?, "nonce")?;
            aad.push_str(&format!("salt: {salt_text}\nnonce: {nonce_text}\n"));
            Protection::Argon2id {
                params,
                salt: decode_array(salt_text).ok_or(invalid("salt mal codificado"))?,
                nonce: decode_array(nonce_text).ok_or(invalid("nonce mal codificado"))?,
            }
        };
        let encoded = value(line()?, "secret")?;
        let mut secret = Zeroizing::new(vec![0u8; encoded.len()]);
        let len = Base64::decode(encoded, &mut secret)
            .map_err(|_| invalid("secreto mal codificado"))?
            .len();
        secret.truncate(len);
        if !rest.trim().is_empty() {
            return Err(invalid("sobran datos al final"));
        }
        Ok(Self {
            algorithm,
            public,
            protection,
            aad,
            secret,
        })
    }

    /// Lee e interpreta un archivo de clave secreta.
    pub fn read(path: &Path) -> Result<Self, Error> {
        Self::parse(&read_secret_text(path)?)
    }

    /// Algoritmo declarado.
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Identificador de la clave pública declarada.
    pub fn key_id(&self) -> Option<String> {
        if self.algorithm == ENCRYPTION_ALGORITHM {
            return Some(Recipient::parse(&self.public).ok()?.key_id());
        }
        let bytes = Base64::decode_vec(&self.public).ok()?;
        Some(crate::key_id(&self.algorithm, &bytes))
    }

    /// `true` si hace falta una passphrase para abrirla.
    pub fn is_protected(&self) -> bool {
        !matches!(self.protection, Protection::None)
    }

    /// Obtiene la clave secreta. `passphrase` se ignora si el archivo no está protegido.
    pub fn open(&self, passphrase: Option<&str>) -> Result<SecretKey, Error> {
        let secret = match &self.protection {
            Protection::None => self.secret.clone(),
            Protection::Argon2id {
                params,
                salt,
                nonce,
            } => {
                let passphrase = passphrase.ok_or(Error::PassphraseRequired)?;
                let key = params.derive(passphrase, salt)?;
                let opened = XChaCha20Poly1305::new(&(*key).into())
                    .decrypt(
                        &(*nonce).into(),
                        Payload {
                            msg: &self.secret,
                            aad: self.aad.as_bytes(),
                        },
                    )
                    .map_err(|_| Error::WrongPassphrase)?;
                Zeroizing::new(opened)
            }
        };
        let key = if self.algorithm == ENCRYPTION_ALGORITHM {
            let text = std::str::from_utf8(&secret).map_err(|_| invalid("secreto mal formado"))?;
            SecretKey::Encryption(Identity::parse(text)?)
        } else {
            let algorithm: SignatureAlgorithm = self
                .algorithm
                .parse()
                .map_err(|()| invalid("algoritmo desconocido"))?;
            let mut seed = Zeroizing::new([0u8; 32]);
            if secret.len() != seed.len() {
                return Err(invalid("la semilla no mide 32 bytes"));
            }
            seed.copy_from_slice(&secret);
            SecretKey::Signing(SigningKey::from_seed(algorithm, seed)?)
        };
        if key.public_field() != self.public {
            return Err(invalid(
                "la clave pública declarada no corresponde a la secreta",
            ));
        }
        Ok(key)
    }
}

fn parse_params(text: &str) -> Option<ProtectionParams> {
    let rest = text.strip_prefix("argon2id m=")?;
    let (m, rest) = rest.split_once(" t=")?;
    let (t, p) = rest.split_once(" p=")?;
    let number = |s: &str| -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    Some(ProtectionParams {
        memory_kib: number(m)?,
        iterations: number(t)?,
        parallelism: number(p)?,
    })
}

fn decode_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    Base64::decode_vec(text).ok()?.try_into().ok()
}

/// Lee un archivo de texto que puede contener secretos, con un tope de tamaño.
pub fn read_secret_text(path: &Path) -> Result<Zeroizing<String>, Error> {
    let file = fs::File::open(path)?;
    let mut text = Zeroizing::new(String::with_capacity(8 * 1024));
    file.take(MAX_LEN + 1)
        .read_to_string(&mut text)
        .map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => invalid("no es un archivo de texto"),
            _ => Error::Io(e),
        })?;
    if text.len() as u64 > MAX_LEN {
        return Err(invalid("el archivo es demasiado grande"));
    }
    Ok(text)
}

/// Escribe `text` en `path` de forma atómica, legible solo por el usuario actual.
///
/// En Unix el archivo se crea con modo 0600. En Windows se restringe la ACL al usuario
/// actual antes de escribir. Si la restricción falla, devuelve [`Error::PrivateKeyPermissions`].
pub fn write_secret_file(
    path: &Path,
    text: &str,
    overwrite: Overwrite,
) -> Result<FileProtection, Error> {
    write_key_text(path, text, overwrite, false)
}

fn write_key_text(
    path: &Path,
    text: &str,
    overwrite: Overwrite,
    encrypted: bool,
) -> Result<FileProtection, Error> {
    let mut file = AtomicFile::create(path, &[], overwrite)?;
    let protection = file.restrict_to_owner();
    if protection == FileProtection::Inherited && !encrypted {
        return Err(Error::PrivateKeyPermissions);
    }
    file.file().write_all(text.as_bytes())?;
    file.commit()?;
    Ok(protection)
}

/// Escribe `text` en `path` de forma atómica, con permisos de archivo público.
pub fn write_public_file(path: &Path, text: &str, overwrite: Overwrite) -> Result<(), Error> {
    let mut file = AtomicFile::create(path, &[], overwrite)?;
    file.file().write_all(text.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    file.commit()
}
