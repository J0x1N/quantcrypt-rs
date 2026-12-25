//! Identificación de archivos sin claves.

use std::fs;

use quantcrypt::sign::{SignatureAlgorithm, SigningKey};
use quantcrypt::{Encryptor, Error, Identity, Inspection, ProtectionParams, SecretKey, inspect};

fn look(contents: impl AsRef<[u8]>) -> Result<Inspection, Error> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x");
    fs::write(&path, contents).unwrap();
    inspect(&path)
}

#[test]
fn encrypted_file() {
    let recipients = vec![
        Identity::generate().recipient(),
        Identity::generate().recipient(),
    ];
    let mut sealed = Vec::new();
    Encryptor::new(recipients)
        .encrypt(&b"hola"[..], &mut sealed)
        .unwrap();
    assert!(matches!(
        look(&sealed).unwrap(),
        Inspection::Encrypted {
            post_quantum: 2,
            ..
        }
    ));
}

#[test]
fn broken_header() {
    assert!(matches!(
        look("age-encryption.org/v1\n-> mlkem768x25519"),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn keys_and_signatures() {
    let identity = Identity::generate();
    let id = identity.recipient().key_id();
    assert!(matches!(
        look(format!("{}\n", identity.recipient())).unwrap(),
        Inspection::Recipient { key_id } if key_id == id
    ));
    assert!(matches!(
        look(identity.expose_secret().as_bytes()).unwrap(),
        Inspection::AgeIdentity
    ));
    let file = SecretKey::Encryption(identity)
        .to_key_file(None, ProtectionParams::default())
        .unwrap();
    assert!(matches!(
        look(file.as_bytes()).unwrap(),
        Inspection::SecretKey { protected: false, key_id: Some(k), .. } if k == id
    ));

    let signer = SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap();
    assert!(matches!(
        look(signer.verifying_key().to_text()).unwrap(),
        Inspection::VerifyingKey { algorithm, .. } if algorithm == "ml-dsa-87"
    ));
    assert!(matches!(
        look(signer.sign(&b""[..]).unwrap().to_text()).unwrap(),
        Inspection::Signature { algorithm, .. } if algorithm == "ml-dsa-87"
    ));
}

#[test]
fn armored_and_unknown() {
    assert!(matches!(
        look("-----BEGIN AGE ENCRYPTED FILE-----\n").unwrap(),
        Inspection::ArmoredAge
    ));
    assert!(matches!(
        look("una nota cualquiera").unwrap(),
        Inspection::Unknown
    ));
    assert!(matches!(look([]).unwrap(), Inspection::Unknown));
    assert!(matches!(
        look(vec![0xff; 100_000]).unwrap(),
        Inspection::Unknown
    ));
}

#[cfg(feature = "legacy")]
#[test]
fn legacy_files() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/v1");
    let file = fs::read_dir(root.join("files"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert!(matches!(
        inspect(&file.path()).unwrap(),
        Inspection::LegacyEncrypted
    ));
    assert!(matches!(
        inspect(&root.join("keys/mlkem768.pub.qc")).unwrap(),
        Inspection::LegacyKey { .. }
    ));
}

#[test]
fn an_armored_file_is_recognized_whatever_its_size() {
    for lines in [1, 4000] {
        let armored = format!(
            "-----BEGIN AGE ENCRYPTED FILE-----\n{}-----END AGE ENCRYPTED FILE-----\n",
            format!("{}\n", "A".repeat(64)).repeat(lines)
        );
        assert!(matches!(look(&armored).unwrap(), Inspection::ArmoredAge));
    }
}
