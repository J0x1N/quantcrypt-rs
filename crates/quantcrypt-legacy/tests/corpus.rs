//! Compatibilidad: todo archivo generado con QuantCrypt 1.0.1 se descifra byte a byte.

mod common;

use quantcrypt_legacy::Overwrite;

fn check(case: &common::Case) {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let metadata = case
        .decryptor()
        .decrypt_file(&case.path(), &out, Overwrite::Deny)
        .unwrap_or_else(|e| panic!("{}: {e}", case.label));
    let plaintext = std::fs::read(&out).unwrap();

    assert_eq!(plaintext.len() as u64, case.plaintext_len, "{}", case.label);
    assert_eq!(metadata.plaintext_len, case.plaintext_len, "{}", case.label);
    assert_eq!(
        common::sha256(&plaintext),
        case.plaintext_sha256,
        "{}",
        case.label
    );
    if case.kem.is_some() {
        let name = metadata
            .original_name
            .expect("los archivos KEM llevan nombre");
        assert_eq!(name.raw(), case.header_or_name, "{}", case.label);
    } else {
        assert_eq!(metadata.header, case.header_or_name, "{}", case.label);
        assert!(metadata.original_name.is_none());
    }
}

#[test]
fn symmetric_files() {
    let cases: Vec<_> = common::manifest()
        .into_iter()
        .filter(|c| c.kem.is_none())
        .collect();
    assert_eq!(cases.len(), 25);
    cases.iter().for_each(check);
}

#[test]
fn public_key_files_with_custom_kdf() {
    let cases: Vec<_> = common::manifest()
        .into_iter()
        .filter(|c| c.kem.is_some() && c.kdf.is_some())
        .collect();
    assert_eq!(cases.len(), 4);
    cases.iter().for_each(check);
}

/// Parámetros por defecto de `qclib`: Argon2id con 1 GiB. Van en serie a propósito.
#[test]
fn public_key_files_with_default_kdf() {
    let cases: Vec<_> = common::manifest()
        .into_iter()
        .filter(|c| c.kem.is_some() && c.kdf.is_none())
        .collect();
    assert_eq!(cases.len(), 5);
    cases.iter().for_each(check);
}

#[test]
fn in_memory_api_gives_the_same_bytes() {
    for label in [
        "auto-0",
        "auto-65537",
        "context-header-70000",
        "mlkem768-kdf32-300000",
    ] {
        let case = common::case(label);
        let file = std::fs::File::open(case.path()).unwrap();
        let (plaintext, _) = case.decryptor().decrypt_to_vec(file).unwrap();
        assert_eq!(common::sha256(&plaintext), case.plaintext_sha256, "{label}");
    }
}
