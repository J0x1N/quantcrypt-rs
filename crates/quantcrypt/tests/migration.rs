//! Migración de `.kptn` al formato nuevo, sobre el corpus generado con el original.
#![cfg(feature = "legacy")]

#[path = "../../quantcrypt-legacy/tests/common/mod.rs"]
mod common;

use std::fs;
use std::ops::ControlFlow;

use quantcrypt::{Decryptor, Encryptor, Error, Identity, Inspection, Overwrite, inspect};

#[test]
fn every_file_in_the_corpus_migrates_without_changing_a_byte() {
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity::generate();
    let encryptor = Encryptor::new(vec![identity.recipient()]);
    let decryptor = Decryptor::new(vec![identity]);
    let cases = common::manifest();
    assert_eq!(cases.len(), 34);
    for case in cases {
        let original = fs::read(case.path()).unwrap();
        let migrated = dir.path().join("m.age");
        let opened = dir.path().join("m.out");
        let metadata = encryptor
            .migrate_file(
                &case.decryptor(),
                &case.path(),
                &migrated,
                Overwrite::Deny,
                |_| ControlFlow::Continue(()),
            )
            .unwrap_or_else(|e| panic!("{}: {e}", case.label));
        assert_eq!(metadata.plaintext_len, case.plaintext_len, "{}", case.label);
        assert_eq!(
            fs::read(case.path()).unwrap(),
            original,
            "el origen no se toca"
        );
        assert!(matches!(
            inspect(&migrated).unwrap(),
            Inspection::Encrypted {
                post_quantum: 1,
                ..
            }
        ));

        decryptor
            .decrypt_file(&migrated, &opened, Overwrite::Deny, |_| {
                ControlFlow::Continue(())
            })
            .unwrap();
        let plaintext = fs::read(&opened).unwrap();
        assert_eq!(
            common::sha256(&plaintext),
            case.plaintext_sha256,
            "{}",
            case.label
        );
        fs::remove_file(&migrated).unwrap();
        fs::remove_file(&opened).unwrap();
    }
}

#[test]
fn a_damaged_source_produces_no_output() {
    let case = common::manifest()
        .into_iter()
        .find(|c| c.kem.is_none() && c.plaintext_len > 1000)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("roto.kptn");
    let mut bytes = fs::read(case.path()).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&input, &bytes).unwrap();
    let result = Encryptor::new(vec![Identity::generate().recipient()]).migrate_file(
        &case.decryptor(),
        &input,
        &dir.path().join("roto.age"),
        Overwrite::Deny,
        |_| ControlFlow::Continue(()),
    );
    assert!(matches!(result, Err(Error::DecryptionFailed)));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn the_source_cannot_be_the_destination() {
    let case = common::manifest()
        .into_iter()
        .find(|c| c.kem.is_none())
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("unico.kptn");
    fs::copy(case.path(), &input).unwrap();
    let before = fs::read(&input).unwrap();
    let result = Encryptor::new(vec![Identity::generate().recipient()]).migrate_file(
        &case.decryptor(),
        &input,
        &input,
        Overwrite::Allow,
        |_| ControlFlow::Continue(()),
    );
    assert!(matches!(result, Err(Error::OutputIsInput)));
    assert_eq!(fs::read(&input).unwrap(), before);
}
