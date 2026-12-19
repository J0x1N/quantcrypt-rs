//! Firmas ML-DSA: formato nuevo y verificación de firmas hechas con QuantCrypt 1.x.

use std::fs;
use std::path::PathBuf;

use quantcrypt::Error;
use quantcrypt::sign::{Signature, SignatureAlgorithm, SigningKey, VerifyingKey};

const ALL: [SignatureAlgorithm; 3] = [
    SignatureAlgorithm::MlDsa44,
    SignatureAlgorithm::MlDsa65,
    SignatureAlgorithm::MlDsa87,
];

#[test]
fn roundtrip_at_every_level() {
    let message = b"un archivo cualquiera";
    for algorithm in ALL {
        let key = SigningKey::generate(algorithm).unwrap();
        let signature = key.sign(&message[..]).unwrap();
        let public = VerifyingKey::parse(&key.verifying_key().to_text()).unwrap();
        let signature = Signature::parse(&signature.to_text()).unwrap();
        public.verify(&message[..], &signature).unwrap();
    }
}

#[test]
fn signing_is_randomized() {
    let key = SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap();
    assert_ne!(key.sign(&b"a"[..]).unwrap(), key.sign(&b"a"[..]).unwrap());
}

#[test]
fn any_change_to_the_data_is_detected() {
    let key = SigningKey::generate(SignatureAlgorithm::MlDsa44).unwrap();
    let data = vec![3u8; 400];
    let signature = key.sign(&data[..]).unwrap();
    for at in 0..data.len() {
        let mut changed = data.clone();
        changed[at] ^= 1;
        assert!(matches!(
            key.verifying_key().verify(&changed[..], &signature),
            Err(Error::BadSignature)
        ));
    }
    for changed in [&data[..399], &[&data[..], &[0][..]].concat()[..], &[][..]] {
        assert!(key.verifying_key().verify(changed, &signature).is_err());
    }
}

#[test]
fn another_key_is_reported_as_a_different_signer() {
    let signer = SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap();
    let other = SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap();
    let signature = signer.sign(&b"a"[..]).unwrap();
    assert!(matches!(
        other.verifying_key().verify(&b"a"[..], &signature),
        Err(Error::SignerMismatch { .. })
    ));
}

#[test]
fn rewriting_the_key_id_does_not_transfer_a_signature() {
    let signer = SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap();
    let other = SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap();
    let text = signer.sign(&b"a"[..]).unwrap().to_text().replace(
        &signer.verifying_key().key_id(),
        &other.verifying_key().key_id(),
    );
    let forged = Signature::parse(&text).unwrap();
    assert!(matches!(
        other.verifying_key().verify(&b"a"[..], &forged),
        Err(Error::BadSignature)
    ));
}

#[test]
fn malformed_signature_files_are_rejected() {
    let key = SigningKey::generate(SignatureAlgorithm::MlDsa44).unwrap();
    let good = key.sign(&b"a"[..]).unwrap().to_text();
    let cases = [
        String::new(),
        "quantcrypt-signature/v1\n".into(),
        good.replace("/v1", "/v2"),
        good.replace("ml-dsa-44", "ml-dsa-99"),
        good.replace("ml-dsa-44", "ml-dsa-65"),
        good.replace("key-id: ", "key-id: zz"),
        good.replace("signature: ", "signature: !"),
        format!("{good}algo más\n"),
        "x".repeat(100_000),
    ];
    for text in cases {
        assert!(
            matches!(Signature::parse(&text), Err(Error::InvalidSignatureFile(_))),
            "{:?}",
            &text[..text.len().min(120)]
        );
    }
}

#[test]
fn malformed_public_key_files_are_rejected() {
    let good = SigningKey::generate(SignatureAlgorithm::MlDsa44)
        .unwrap()
        .verifying_key()
        .to_text();
    for text in [
        String::new(),
        good.replace("/v1", "/v9"),
        good.replace("ml-dsa-44", "ml-dsa-87"),
        good.replace("key: ", "key: AAAA"),
        format!("{good}extra\n"),
    ] {
        assert!(matches!(
            VerifyingKey::parse(&text),
            Err(Error::InvalidPublicKey(_))
        ));
    }
}

#[test]
fn debug_output_contains_no_seed() {
    let key = SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap();
    let text = format!("{key:?}");
    assert_eq!(text, "SigningKey { algorithm: MlDsa65, .. }");
}

#[cfg(feature = "legacy")]
mod legacy {
    use super::*;
    use quantcrypt::legacy::ArmoredKey;
    use quantcrypt::sign::verify_legacy;

    fn fixture(path: &str) -> Vec<u8> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/v1");
        fs::read(root.join(path)).unwrap()
    }

    fn key(name: &str) -> ArmoredKey {
        let text = String::from_utf8(fixture(&format!("keys/{name}"))).unwrap();
        ArmoredKey::parse(&text).unwrap()
    }

    fn cases() -> [(ArmoredKey, Vec<u8>, SignatureAlgorithm); 3] {
        ALL.map(|algorithm| {
            let short = algorithm.name().replace("ml-dsa-", "mldsa");
            (
                key(&format!("{short}.pub.qc")),
                fixture(&format!("signatures/{short}.sig")),
                algorithm,
            )
        })
    }

    #[test]
    fn signatures_made_by_the_original_verify() {
        let message = fixture("signatures/message.bin");
        for (key, signature, algorithm) in cases() {
            assert_eq!(
                verify_legacy(&key, &message[..], &signature).unwrap(),
                algorithm
            );
        }
    }

    #[test]
    fn a_modified_message_or_signature_does_not() {
        let message = fixture("signatures/message.bin");
        for (key, mut signature, _) in cases() {
            assert!(verify_legacy(&key, &b"otro mensaje"[..], &signature).is_err());
            signature[10] ^= 1;
            assert!(verify_legacy(&key, &message[..], &signature).is_err());
        }
    }

    #[test]
    fn a_secret_key_is_not_accepted_for_verifying() {
        assert!(matches!(
            verify_legacy(&key("mldsa65.sec.qc"), &b""[..], &[]),
            Err(Error::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn an_encryption_key_is_not_accepted_for_verifying() {
        assert!(matches!(
            verify_legacy(&key("mlkem768.pub.qc"), &b""[..], &[]),
            Err(Error::InvalidPublicKey(_))
        ));
    }
}
