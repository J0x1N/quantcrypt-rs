//! Acceso al corpus congelado de `tests/fixtures/v1`.
#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;

use quantcrypt_legacy::{ChunkSize, Decryptor, KdfParams, SecretKey, SymmetricKey};
use sha2::{Digest, Sha256};

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/v1")
}

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn symmetric_key() -> SymmetricKey {
    let text = fs::read_to_string(root().join("keys/symmetric.hex")).unwrap();
    SymmetricKey::new(hex(text.trim()).try_into().unwrap())
}

pub fn armored(name: &str) -> String {
    fs::read_to_string(root().join("keys").join(name)).unwrap()
}

pub struct Case {
    pub label: String,
    pub kem: Option<String>,
    pub context: Vec<u8>,
    pub chunk_size: ChunkSize,
    pub kdf: Option<KdfParams>,
    pub header_or_name: Vec<u8>,
    pub plaintext_len: u64,
    pub plaintext_sha256: Vec<u8>,
}

impl Case {
    pub fn path(&self) -> PathBuf {
        root().join("files").join(format!("{}.kptn", self.label))
    }

    pub fn decryptor(&self) -> Decryptor {
        let decryptor = match &self.kem {
            Some(kem) => {
                let key = SecretKey::from_armored(&armored(&format!("{kem}.sec.qc"))).unwrap();
                let d = Decryptor::with_secret_key(key);
                match self.kdf {
                    Some(params) => d.kdf_params(params),
                    None => d,
                }
            }
            None => Decryptor::with_symmetric_key(symmetric_key()),
        };
        decryptor
            .context(self.context.clone())
            .chunk_size(self.chunk_size)
    }
}

pub fn manifest() -> Vec<Case> {
    let table = fs::read_to_string(root().join("manifest.tsv")).unwrap();
    table
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 9, "fila mal formada: {line}");
            Case {
                label: f[0].into(),
                kem: (f[1] == "kem").then(|| f[2].into()),
                context: hex(f[3]),
                chunk_size: match f[4] {
                    "auto" => ChunkSize::Auto,
                    n => ChunkSize::Exact(n.parse().unwrap()),
                },
                kdf: match f[5] {
                    "-" | "default" => None,
                    spec => {
                        let v: Vec<u32> = spec.split(',').map(|x| x.parse().unwrap()).collect();
                        Some(KdfParams {
                            memory_kib: v[0],
                            iterations: v[1],
                            parallelism: v[2],
                            salt_len: v[3] as usize,
                        })
                    }
                },
                header_or_name: hex(f[6]),
                plaintext_len: f[7].parse().unwrap(),
                plaintext_sha256: hex(f[8]),
            }
        })
        .collect()
}

pub fn case(label: &str) -> Case {
    manifest().into_iter().find(|c| c.label == label).unwrap()
}
