//! Firmas digitales ML-DSA (FIPS 204) de archivos.
//!
//! Se firma, con el contexto [`CONTEXT`], el mensaje
//! `"quantcrypt-signature/v1\n" ‖ algoritmo ‖ "\n" ‖ key-id ‖ "\n" ‖ SHA3-512(archivo)`.
//! El archivo se recorre en streaming.

use std::fmt;
use std::io::{self, Read};
use std::str::FromStr;
use std::thread;

use base64ct::{Base64, Encoding};
use getrandom::SysRng;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, KeyExport, MlDsa44, MlDsa65,
    MlDsa87, MlDsaParams, Seed,
};
use sha3::{Digest, Sha3_512};
use zeroize::Zeroizing;

use crate::Error;

/// Contexto de FIPS 204 con el que se hacen todas las firmas de archivo.
pub const CONTEXT: &[u8] = b"quantcrypt-rs/file-signature/v1";

const SIGNATURE_MAGIC: &str = "quantcrypt-signature/v1";
const PUBLIC_KEY_MAGIC: &str = "quantcrypt-public-key/v1";

/// Tamaño máximo razonable de un archivo de firma o de clave pública.
pub const MAX_TEXT_LEN: usize = 16 * 1024;

/// Nivel de ML-DSA.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// ML-DSA-44, categoría de seguridad 2.
    MlDsa44,
    /// ML-DSA-65, categoría de seguridad 3. El recomendado.
    #[default]
    MlDsa65,
    /// ML-DSA-87, categoría de seguridad 5.
    MlDsa87,
}

impl SignatureAlgorithm {
    /// Nombre usado en archivos de clave y de firma.
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

impl FromStr for SignatureAlgorithm {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|a| a.name() == s)
            .ok_or(())
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// La semilla como la pide `ml-dsa`, sin copiarla: una copia por valor dejaría otra ocurrencia
/// del secreto en la pila que nadie borraría.
fn as_seed(seed: &[u8; 32]) -> &Seed {
    <&Seed>::try_from(&seed[..]).expect("la semilla mide 32 bytes")
}

/// Ejecuta `f` con una pila holgada: ML-DSA-87 usa bastante más de lo que garantizan
/// algunos hilos principales (1 MiB en Windows).
fn with_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Result<T, Error> {
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .stack_size(16 << 20)
            .spawn_scoped(scope, f)?;
        Ok(worker
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}

fn sha3_512(mut input: impl Read) -> Result<[u8; 64], Error> {
    let mut hasher = Sha3_512::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match input.read(&mut buf) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

fn message(algorithm: SignatureAlgorithm, key_id: &str, digest: &[u8; 64]) -> Vec<u8> {
    let mut message = format!("{SIGNATURE_MAGIC}\n{algorithm}\n{key_id}\n").into_bytes();
    message.extend_from_slice(digest);
    message
}

/// Clave secreta de firma. Se guarda como la semilla de 32 bytes de FIPS 204.
pub struct SigningKey {
    algorithm: SignatureAlgorithm,
    seed: Zeroizing<[u8; 32]>,
    public: VerifyingKey,
}

impl SigningKey {
    /// Genera una clave nueva con el generador aleatorio del sistema.
    pub fn generate(algorithm: SignatureAlgorithm) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| io::Error::other(e.to_string()))?;
        Self::from_seed(algorithm, seed)
    }

    pub(crate) fn from_seed(
        algorithm: SignatureAlgorithm,
        seed: Zeroizing<[u8; 32]>,
    ) -> Result<Self, Error> {
        fn public<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
            let seed = as_seed(seed);
            let key = ml_dsa::SigningKey::<P>::from_seed(seed);
            ml_dsa::Keypair::verifying_key(&key).to_bytes().to_vec()
        }
        let bytes = with_stack(|| match algorithm {
            SignatureAlgorithm::MlDsa44 => public::<MlDsa44>(&seed),
            SignatureAlgorithm::MlDsa65 => public::<MlDsa65>(&seed),
            SignatureAlgorithm::MlDsa87 => public::<MlDsa87>(&seed),
        })?;
        Ok(Self {
            algorithm,
            seed,
            public: VerifyingKey { algorithm, bytes },
        })
    }

    pub(crate) fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Algoritmo de la clave.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// La clave pública correspondiente.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.public
    }

    /// Firma todo lo que se lea de `input`.
    ///
    /// Se usa la variante aleatorizada (*hedged*) de FIPS 204, así que dos firmas del
    /// mismo archivo son distintas.
    pub fn sign(&self, input: impl Read) -> Result<Signature, Error> {
        fn run<P: MlDsaParams>(seed: &[u8; 32], message: &[u8]) -> Option<Vec<u8>> {
            let seed = as_seed(seed);
            let key = ExpandedSigningKey::<P>::from_seed(seed);
            let signature = key.sign_randomized(message, CONTEXT, &mut SysRng).ok()?;
            Some(signature.encode().to_vec())
        }
        let digest = sha3_512(input)?;
        let key_id = self.public.key_id();
        let message = message(self.algorithm, &key_id, &digest);
        let bytes = with_stack(|| match self.algorithm {
            SignatureAlgorithm::MlDsa44 => run::<MlDsa44>(&self.seed, &message),
            SignatureAlgorithm::MlDsa65 => run::<MlDsa65>(&self.seed, &message),
            SignatureAlgorithm::MlDsa87 => run::<MlDsa87>(&self.seed, &message),
        })?
        .ok_or_else(|| io::Error::other("no se pudo generar la firma"))?;
        Ok(Signature {
            algorithm: self.algorithm,
            key_id,
            bytes,
        })
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// `true` si `signature` es una firma ML-DSA válida de `message` con el contexto dado.
pub(crate) fn verify_raw(
    algorithm: SignatureAlgorithm,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    fn run<P: MlDsaParams>(public_key: &[u8], message: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(public_key) = EncodedVerifyingKey::<P>::try_from(public_key) else {
            return false;
        };
        let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
            return false;
        };
        let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
            return false;
        };
        ml_dsa::VerifyingKey::<P>::decode(&public_key).verify_with_context(message, ctx, &sig)
    }
    with_stack(|| match algorithm {
        SignatureAlgorithm::MlDsa44 => run::<MlDsa44>(public_key, message, context, signature),
        SignatureAlgorithm::MlDsa65 => run::<MlDsa65>(public_key, message, context, signature),
        SignatureAlgorithm::MlDsa87 => run::<MlDsa87>(public_key, message, context, signature),
    })
}

/// Clave pública de firma.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    algorithm: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl VerifyingKey {
    /// Algoritmo de la clave.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Identificador corto para comparar claves a simple vista.
    pub fn key_id(&self) -> String {
        crate::key_id(self.algorithm.name(), &self.bytes)
    }

    pub(crate) fn to_base64(&self) -> String {
        Base64::encode_string(&self.bytes)
    }

    /// El contenido de un archivo de clave pública de firma.
    pub fn to_text(&self) -> String {
        format!(
            "{PUBLIC_KEY_MAGIC}\nalgorithm: {}\nkey: {}\n",
            self.algorithm,
            self.to_base64()
        )
    }

    /// Interpreta el contenido de un archivo de clave pública de firma.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let invalid = Error::InvalidPublicKey;
        if text.len() > MAX_TEXT_LEN {
            return Err(invalid("es demasiado grande"));
        }
        let mut lines = text.lines();
        if lines.next() != Some(PUBLIC_KEY_MAGIC) {
            return Err(invalid("no es una clave pública de firma de QuantCrypt-RS"));
        }
        let algorithm: SignatureAlgorithm = field(lines.next(), "algorithm")
            .and_then(|v| v.parse().ok())
            .ok_or(invalid("algoritmo desconocido"))?;
        let bytes = field(lines.next(), "key")
            .and_then(|v| Base64::decode_vec(v).ok())
            .filter(|b| b.len() == algorithm.public_key_len())
            .ok_or(invalid("la clave está mal codificada"))?;
        if lines.any(|line| !line.is_empty()) {
            return Err(invalid("sobran datos al final"));
        }
        Ok(Self { algorithm, bytes })
    }

    /// Comprueba que `signature` es una firma de esta clave sobre lo que se lea de `input`.
    pub fn verify(&self, input: impl Read, signature: &Signature) -> Result<(), Error> {
        let key_id = self.key_id();
        if signature.key_id != key_id {
            return Err(Error::SignerMismatch {
                signature: signature.key_id.clone(),
                key: key_id,
            });
        }
        if signature.algorithm != self.algorithm {
            return Err(Error::BadSignature);
        }
        let digest = sha3_512(input)?;
        let message = message(self.algorithm, &key_id, &digest);
        if verify_raw(
            self.algorithm,
            &self.bytes,
            &message,
            CONTEXT,
            &signature.bytes,
        )? {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({} {})", self.algorithm, self.key_id())
    }
}

/// Una firma de archivo, con el algoritmo y el identificador de la clave que la hizo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    algorithm: SignatureAlgorithm,
    key_id: String,
    bytes: Vec<u8>,
}

impl Signature {
    /// Algoritmo que declara la firma.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Identificador de la clave que dice haberla hecho. No prueba nada hasta verificar.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// El contenido de un archivo de firma.
    pub fn to_text(&self) -> String {
        format!(
            "{SIGNATURE_MAGIC}\nalgorithm: {}\nkey-id: {}\nsignature: {}\n",
            self.algorithm,
            self.key_id,
            Base64::encode_string(&self.bytes)
        )
    }

    /// Interpreta el contenido de un archivo de firma.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let invalid = Error::InvalidSignatureFile;
        if text.len() > MAX_TEXT_LEN {
            return Err(invalid("es demasiado grande"));
        }
        let mut lines = text.lines();
        if lines.next() != Some(SIGNATURE_MAGIC) {
            return Err(invalid("no es una firma de QuantCrypt-RS"));
        }
        let algorithm: SignatureAlgorithm = field(lines.next(), "algorithm")
            .and_then(|v| v.parse().ok())
            .ok_or(invalid("algoritmo desconocido"))?;
        let key_id = field(lines.next(), "key-id")
            .filter(|id| {
                id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .ok_or(invalid("identificador de clave mal formado"))?
            .to_owned();
        let bytes = field(lines.next(), "signature")
            .and_then(|v| Base64::decode_vec(v).ok())
            .filter(|b| b.len() == algorithm.signature_len())
            .ok_or(invalid("la firma está mal codificada"))?;
        if lines.any(|line| !line.is_empty()) {
            return Err(invalid("sobran datos al final"));
        }
        Ok(Self {
            algorithm,
            key_id,
            bytes,
        })
    }
}

fn field<'a>(line: Option<&'a str>, name: &str) -> Option<&'a str> {
    line?.strip_prefix(name)?.strip_prefix(": ")
}

/// Verifica una firma hecha con QuantCrypt 1.x (`qclib sign`) y una clave pública `.qc`.
///
/// Es una función aparte, y no un caso más de [`VerifyingKey::verify`], para que aceptar
/// el formato antiguo sea siempre una decisión explícita de quien llama.
#[cfg(feature = "legacy")]
pub fn verify_legacy(
    public_key: &quantcrypt_legacy::ArmoredKey,
    input: impl Read,
    signature: &[u8],
) -> Result<SignatureAlgorithm, Error> {
    use quantcrypt_legacy::{Algorithm, KeyKind};
    if public_key.kind() != KeyKind::Public {
        return Err(Error::InvalidPublicKey(
            "es una clave secreta; para verificar hace falta la pública",
        ));
    }
    let algorithm = match public_key.algorithm() {
        Algorithm::MlDsa44 => SignatureAlgorithm::MlDsa44,
        Algorithm::MlDsa65 => SignatureAlgorithm::MlDsa65,
        Algorithm::MlDsa87 => SignatureAlgorithm::MlDsa87,
        _ => {
            return Err(Error::InvalidPublicKey(
                "de QuantCrypt 1.x solo se verifican firmas ML-DSA",
            ));
        }
    };
    let digest = sha3_512(input)?;
    if verify_raw(
        algorithm,
        public_key.expose_bytes(),
        &digest,
        b"",
        signature,
    )? {
        Ok(algorithm)
    } else {
        Err(Error::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::Sha3_256;
    use std::path::PathBuf;

    fn rows(name: &str) -> Vec<Vec<String>> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/acvp")
            .join(name);
        let text = std::fs::read_to_string(path).unwrap();
        text.lines()
            .map(|l| l.split('\t').map(str::to_owned).collect())
            .collect()
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn nist_acvp_key_generation() {
        let rows = rows("keygen.tsv");
        assert_eq!(rows.len(), 75);
        for row in rows {
            let algorithm: SignatureAlgorithm = row[1].parse().unwrap();
            let seed = Zeroizing::new(hex(&row[3]).try_into().unwrap());
            let key = SigningKey::from_seed(algorithm, seed).unwrap();
            let digest = Sha3_256::digest(&key.public.bytes);
            assert_eq!(digest.as_slice(), hex(&row[4]), "tcId {}", row[2]);
        }
    }

    #[test]
    fn nist_acvp_deterministic_signing() {
        #[allow(deprecated)] // ACVP da las claves en formato expandido.
        fn run<P: MlDsaParams>(sk: &[u8], message: &[u8], context: &[u8]) -> Vec<u8> {
            let sk = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(sk).unwrap();
            let key = ExpandedSigningKey::<P>::from_expanded(&sk);
            let signature = key.sign_deterministic(message, context).unwrap();
            signature.encode().to_vec()
        }
        let rows = rows("siggen.tsv");
        assert_eq!(rows.len(), 15);
        for row in rows {
            let (sk, message, context) = (hex(&row[3]), hex(&row[4]), hex(&row[5]));
            let signature = with_stack(|| match row[1].parse().unwrap() {
                SignatureAlgorithm::MlDsa44 => run::<MlDsa44>(&sk, &message, &context),
                SignatureAlgorithm::MlDsa65 => run::<MlDsa65>(&sk, &message, &context),
                SignatureAlgorithm::MlDsa87 => run::<MlDsa87>(&sk, &message, &context),
            })
            .unwrap();
            let digest = Sha3_256::digest(&signature);
            assert_eq!(digest.as_slice(), hex(&row[6]), "tcId {}", row[2]);
        }
    }

    #[test]
    fn nist_acvp_verification() {
        let rows = rows("sigver.tsv");
        assert_eq!(rows.len(), 45);
        for row in rows {
            let valid = verify_raw(
                row[1].parse().unwrap(),
                &hex(&row[4]),
                &hex(&row[5]),
                &hex(&row[6]),
                &hex(&row[7]),
            )
            .unwrap();
            assert_eq!(valid, row[3] == "pass", "{} tcId {}", row[1], row[2]);
        }
    }
}
