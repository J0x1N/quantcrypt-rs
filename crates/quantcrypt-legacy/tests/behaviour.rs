//! Garantías de la API: errores, atomicidad de la salida, cancelación y manejo de secretos.

mod common;

use std::fs;
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::path::Path;

use quantcrypt_legacy::{
    Algorithm, ArmoredKey, ChunkSize, Decryptor, Error, KdfParams, KeyError, KeyKind, Overwrite,
    Phase, SecretKey, SymmetricKey,
};

fn symmetric() -> Decryptor {
    Decryptor::with_symmetric_key(common::symmetric_key())
}

fn bytes_of(label: &str) -> Vec<u8> {
    fs::read(common::case(label).path()).unwrap()
}

fn assert_rejected(decryptor: &Decryptor, bytes: &[u8], what: &str) {
    let result = decryptor.decrypt_to_vec(Cursor::new(bytes));
    assert!(
        matches!(result, Err(Error::DecryptionFailed)),
        "{what}: {result:?}"
    );
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

// --- integridad ------------------------------------------------------------------------------

#[test]
fn every_single_byte_modification_is_rejected() {
    let original = bytes_of("auto-1023");
    let decryptor = symmetric();
    assert!(decryptor.decrypt_to_vec(Cursor::new(&original)).is_ok());
    let mut bytes = original.clone();
    for i in 0..bytes.len() {
        for mask in [0x01, 0x07, 0x80, 0xff] {
            bytes[i] ^= mask;
            assert_rejected(&decryptor, &bytes, &format!("offset {i}, xor {mask:#04x}"));
            bytes[i] = original[i];
        }
    }
}

#[test]
fn every_truncation_is_rejected() {
    let original = bytes_of("manual-1k-5000");
    let decryptor = symmetric().chunk_size(ChunkSize::Exact(1024));
    for len in 0..original.len() {
        assert_rejected(&decryptor, &original[..len], &format!("truncado a {len}"));
    }
}

#[test]
fn appended_data_is_rejected() {
    for extra in [1, 16, 1025] {
        let mut bytes = bytes_of("auto-2048");
        bytes.extend(vec![0u8; extra]);
        assert_rejected(&symmetric(), &bytes, &format!("{extra} bytes añadidos"));
    }
}

#[test]
fn reordered_blocks_are_rejected() {
    let mut bytes = bytes_of("manual-1k-5000");
    let (a, b) = bytes[180..180 + 2050].split_at_mut(1025);
    a.swap_with_slice(b);
    assert_rejected(
        &symmetric().chunk_size(ChunkSize::Exact(1024)),
        &bytes,
        "bloques permutados",
    );
}

// --- clave y opciones ------------------------------------------------------------------------

#[test]
fn wrong_symmetric_key() {
    let decryptor = Decryptor::with_symmetric_key(SymmetricKey::new([42; 64]));
    assert_rejected(&decryptor, &bytes_of("auto-4096"), "clave incorrecta");
}

#[test]
fn wrong_context() {
    assert_rejected(&symmetric(), &bytes_of("context-5000"), "sin contexto");
    assert_rejected(
        &symmetric().context(*b"otro"),
        &bytes_of("context-5000"),
        "otro contexto",
    );
}

#[test]
fn manual_chunk_size_must_be_stated_by_the_caller() {
    let bytes = bytes_of("manual-2k-10000");
    assert_rejected(&symmetric(), &bytes, "automático");
    assert_rejected(
        &symmetric().chunk_size(ChunkSize::Exact(4096)),
        &bytes,
        "tamaño equivocado",
    );
    assert!(
        symmetric()
            .chunk_size(ChunkSize::Exact(2048))
            .decrypt_to_vec(Cursor::new(&bytes))
            .is_ok()
    );
}

#[test]
fn chunk_size_outside_v1_is_a_caller_error() {
    let result = symmetric()
        .chunk_size(ChunkSize::Exact(1000))
        .decrypt_to_vec(Cursor::new(bytes_of("auto-1")));
    assert!(matches!(result, Err(Error::InvalidChunkSize)));
}

#[test]
fn wrong_kdf_params() {
    let case = common::case("mlkem768-kdf32-1");
    let mut params = case.kdf.unwrap();
    params.iterations += 1;
    let decryptor = case.decryptor().kdf_params(params);
    assert_rejected(
        &decryptor,
        &fs::read(case.path()).unwrap(),
        "otra pasada de Argon2",
    );
}

#[test]
fn invalid_kdf_params_are_a_caller_error() {
    let case = common::case("mlkem768-kdf32-1");
    let params = KdfParams {
        parallelism: 0,
        ..case.kdf.unwrap()
    };
    let result = case
        .decryptor()
        .kdf_params(params)
        .decrypt_to_vec(Cursor::new(Vec::new()));
    assert!(matches!(result, Err(Error::InvalidKdfParams)));
}

#[test]
fn wrong_secret_key_of_the_same_algorithm() {
    // Se cambia el valor `z` de rechazo implícito y parte de la clave PKE: sigue siendo cargable.
    let case = common::case("mlkem768-kdf32-1");
    let text = common::armored("mlkem768.sec.qc");
    let body_start = text.find('\n').unwrap() + 1;
    let mut chars: Vec<u8> = text.into_bytes();
    let c = &mut chars[body_start + 8];
    *c = if *c == b'A' { b'B' } else { b'A' };
    let key = SecretKey::from_armored(std::str::from_utf8(&chars).unwrap()).unwrap();
    let decryptor = Decryptor::with_secret_key(key).kdf_params(case.kdf.unwrap());
    assert_rejected(
        &decryptor,
        &fs::read(case.path()).unwrap(),
        "clave secreta distinta",
    );
}

#[test]
fn secret_key_of_another_algorithm() {
    let case = common::case("mlkem768-kdf32-1");
    let key = SecretKey::from_armored(&common::armored("mlkem1024.sec.qc")).unwrap();
    let decryptor = Decryptor::with_secret_key(key).kdf_params(case.kdf.unwrap());
    assert_rejected(
        &decryptor,
        &fs::read(case.path()).unwrap(),
        "clave 1024 para archivo 768",
    );
}

// --- salida ----------------------------------------------------------------------------------

#[test]
fn an_existing_output_is_not_touched() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    fs::write(&out, b"ya estaba").unwrap();
    let result = symmetric().decrypt_file(&common::case("auto-4096").path(), &out, Overwrite::Deny);
    assert!(matches!(result, Err(Error::OutputExists)));
    assert_eq!(fs::read(&out).unwrap(), b"ya estaba");
    assert_eq!(entries(dir.path()), ["out"]);
}

#[test]
fn overwrite_allow_replaces_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    fs::write(&out, b"ya estaba").unwrap();
    let case = common::case("auto-4096");
    symmetric()
        .decrypt_file(&case.path(), &out, Overwrite::Allow)
        .unwrap();
    assert_eq!(
        common::sha256(&fs::read(&out).unwrap()),
        case.plaintext_sha256
    );
    assert_eq!(entries(dir.path()), ["out"]);
}

#[test]
fn a_failed_decryption_leaves_the_previous_output_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("dañado.kptn");
    let mut bytes = bytes_of("auto-65537");
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&input, &bytes).unwrap();
    let out = dir.path().join("out");
    fs::write(&out, b"ya estaba").unwrap();

    let result = symmetric().decrypt_file(&input, &out, Overwrite::Allow);
    assert!(matches!(result, Err(Error::DecryptionFailed)));
    assert_eq!(fs::read(&out).unwrap(), b"ya estaba");
    assert_eq!(entries(dir.path()), ["dañado.kptn", "out"]);
}

#[test]
fn output_cannot_be_the_input() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("a.kptn");
    let bytes = bytes_of("auto-4096");
    fs::write(&input, &bytes).unwrap();
    for overwrite in [Overwrite::Deny, Overwrite::Allow] {
        let result = symmetric().decrypt_file(&input, &input, overwrite);
        assert!(matches!(result, Err(Error::OutputIsInput)));
    }
    assert_eq!(fs::read(&input).unwrap(), bytes);
}

#[test]
fn output_cannot_be_a_hard_link_to_the_input() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("a.kptn");
    let link = dir.path().join("b");
    fs::write(&input, bytes_of("auto-4096")).unwrap();
    fs::hard_link(&input, &link).unwrap();
    let result = symmetric().decrypt_file(&input, &link, Overwrite::Allow);
    assert!(matches!(result, Err(Error::OutputIsInput)));
}

#[cfg(unix)]
#[test]
fn a_destination_that_is_not_a_regular_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let input = common::case("auto-1023").path();
    let directory = dir.path().join("carpeta");
    fs::create_dir(&directory).unwrap();
    let pipe = dir.path().join("tubo");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    for output in [&directory, &pipe] {
        let denied = symmetric().decrypt_file(&input, output, Overwrite::Deny);
        assert!(matches!(denied, Err(Error::OutputExists)), "{denied:?}");
        let allowed = symmetric().decrypt_file(&input, output, Overwrite::Allow);
        assert!(matches!(allowed, Err(Error::OutputNotAFile)), "{allowed:?}");
    }
    assert!(!fs::symlink_metadata(&pipe).unwrap().is_file());
    assert_eq!(entries(dir.path()), ["carpeta", "tubo"]);
}

#[cfg(unix)]
#[test]
fn a_dangling_symlink_counts_as_an_existing_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    std::os::unix::fs::symlink(dir.path().join("no-existe"), &out).unwrap();
    let result = symmetric().decrypt_file(&common::case("auto-4096").path(), &out, Overwrite::Deny);
    assert!(matches!(result, Err(Error::OutputExists)));
    assert!(!dir.path().join("no-existe").exists());
}

#[cfg(unix)]
#[test]
fn output_is_readable_only_by_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    symmetric()
        .decrypt_file(&common::case("auto-4096").path(), &out, Overwrite::Deny)
        .unwrap();
    assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o077, 0);
}

#[test]
fn the_stored_name_is_never_used_as_a_path() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("elegido-por-mi");
    let case = common::case("mlkem768-default-unicode");
    let metadata = case
        .decryptor()
        .decrypt_file(&case.path(), &out, Overwrite::Deny)
        .unwrap();
    assert_eq!(entries(dir.path()), ["elegido-por-mi"]);
    assert_eq!(
        metadata.original_name.unwrap().safe_file_name(),
        Some("informe año 2026 — final.txt")
    );
}

// --- progreso y cancelación ------------------------------------------------------------------

#[test]
fn progress_goes_through_both_passes_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let mut seen = Vec::new();
    symmetric()
        .decrypt_file_with_progress(
            &common::case("auto-1048577").path(),
            &dir.path().join("out"),
            Overwrite::Deny,
            |p| {
                seen.push(p);
                ControlFlow::Continue(())
            },
        )
        .unwrap();
    let split = seen
        .iter()
        .position(|p| p.phase == Phase::Decrypting)
        .unwrap();
    assert!(seen[..split].iter().all(|p| p.phase == Phase::Verifying));
    assert!(seen[split..].iter().all(|p| p.phase == Phase::Decrypting));
    assert_eq!(seen[split - 1].done, seen[split - 1].total);
    assert_eq!(seen.last().unwrap().done, seen.last().unwrap().total);
}

#[test]
fn cancelling_at_any_point_leaves_nothing_behind() {
    let path = common::case("auto-1048577").path();
    for cancel_at in 0.. {
        let dir = tempfile::tempdir().unwrap();
        let mut calls = 0;
        let result = symmetric().decrypt_file_with_progress(
            &path,
            &dir.path().join("out"),
            Overwrite::Deny,
            |_| {
                calls += 1;
                if calls > cancel_at {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        match result {
            Ok(_) => {
                assert!(cancel_at >= 4, "debería haber varios puntos de cancelación");
                break;
            }
            Err(Error::Cancelled) => assert!(entries(dir.path()).is_empty()),
            Err(e) => panic!("{e}"),
        }
    }
}

#[test]
fn a_file_modified_between_the_two_passes_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("a.kptn");
    let bytes = bytes_of("auto-1048577");
    fs::write(&input, &bytes).unwrap();

    let mut modified = false;
    let result = symmetric().decrypt_file_with_progress(
        &input,
        &dir.path().join("out"),
        Overwrite::Deny,
        |p| {
            if p.phase == Phase::Decrypting && !modified {
                let mut file = fs::OpenOptions::new().write(true).open(&input).unwrap();
                file.seek(SeekFrom::End(-1)).unwrap();
                file.write_all(&[bytes[bytes.len() - 1] ^ 1]).unwrap();
                modified = true;
            }
            ControlFlow::Continue(())
        },
    );
    assert!(modified);
    assert!(matches!(result, Err(Error::DecryptionFailed)));
    assert_eq!(entries(dir.path()), ["a.kptn"]);
}

// --- claves ----------------------------------------------------------------------------------

#[test]
fn parses_every_key_in_the_corpus() {
    let expected = [
        ("mlkem512", Algorithm::MlKem512),
        ("mlkem768", Algorithm::MlKem768),
        ("mlkem1024", Algorithm::MlKem1024),
        ("mldsa44", Algorithm::MlDsa44),
        ("mldsa65", Algorithm::MlDsa65),
        ("mldsa87", Algorithm::MlDsa87),
    ];
    for (name, algorithm) in expected {
        for (suffix, kind) in [("pub", KeyKind::Public), ("sec", KeyKind::Secret)] {
            let key = ArmoredKey::parse(&common::armored(&format!("{name}.{suffix}.qc"))).unwrap();
            assert_eq!((key.algorithm(), key.kind()), (algorithm, kind));
            assert_eq!(key.expose_bytes().len(), algorithm.key_len(kind));
        }
    }
}

#[test]
fn keys_tolerate_crlf_and_a_trailing_newline() {
    let text = common::armored("mlkem512.sec.qc");
    assert!(SecretKey::from_armored(&format!("{text}\n")).is_ok());
    assert!(SecretKey::from_armored(&text.replace('\n', "\r\n")).is_ok());
}

#[test]
fn bad_keys_are_rejected() {
    let good = common::armored("mlkem512.sec.qc");
    let err = |s: &str| SecretKey::from_armored(s).unwrap_err();
    assert_eq!(err(""), KeyError::Malformed);
    assert_eq!(err("hola"), KeyError::Malformed);
    assert_eq!(
        err(&good.replace("END MLKEM512", "END MLKEM768")),
        KeyError::Malformed
    );
    assert_eq!(
        err(&good.replace("MLKEM512", "RSA2048")),
        KeyError::UnknownAlgorithm
    );
    assert_eq!(
        err(&good.replace("MLKEM512", "MLKEM768")),
        KeyError::WrongLength
    );
    assert_eq!(
        err(&common::armored("mlkem512.pub.qc")),
        KeyError::NotAKemSecretKey
    );
    assert_eq!(
        err(&common::armored("mldsa44.sec.qc")),
        KeyError::NotAKemSecretKey
    );

    // Longitud correcta pero contenido que no supera la comprobación de FIPS 203.
    let zeros = format!(
        "-----BEGIN MLKEM512 SECRET KEY-----\n{}\n-----END MLKEM512 SECRET KEY-----",
        "A".repeat(2176)
    );
    assert_eq!(err(&zeros), KeyError::Invalid);
}

#[test]
fn debug_output_contains_no_key_material() {
    let text = common::armored("mlkem768.sec.qc");
    let armored = format!("{:?}", ArmoredKey::parse(&text).unwrap());
    assert_eq!(
        armored,
        "ArmoredKey { algorithm: MlKem768, kind: Secret, .. }"
    );
    let secret = format!("{:?}", SecretKey::from_armored(&text).unwrap());
    assert_eq!(secret, "SecretKey { algorithm: MlKem768, .. }");
    assert_eq!(
        format!("{:?}", SymmetricKey::new([7; 64])),
        "SymmetricKey(…)"
    );
    assert_eq!(
        format!("{:?}", symmetric()),
        "Decryptor { chunk_size: Auto, .. }"
    );
}
