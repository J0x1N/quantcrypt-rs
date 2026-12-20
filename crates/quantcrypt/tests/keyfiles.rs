//! Archivos de clave secreta: protección con passphrase y validación de lo que se lee.

use std::fs;

use quantcrypt::sign::{SignatureAlgorithm, SigningKey};
use quantcrypt::{
    Error, Identity, KeyFile, Overwrite, ProtectionParams, SecretKey, write_secret_file,
};

const PASS: &str = "correcta caballo batería";

/// El mínimo que se acepta, para que los tests no tarden.
fn fast() -> ProtectionParams {
    ProtectionParams {
        memory_kib: 19 * 1024,
        iterations: 1,
        parallelism: 1,
    }
}

fn keys() -> Vec<SecretKey> {
    vec![
        SecretKey::Encryption(Identity::generate()),
        SecretKey::Signing(SigningKey::generate(SignatureAlgorithm::MlDsa44).unwrap()),
        SecretKey::Signing(SigningKey::generate(SignatureAlgorithm::MlDsa65).unwrap()),
        SecretKey::Signing(SigningKey::generate(SignatureAlgorithm::MlDsa87).unwrap()),
    ]
}

#[test]
fn protected_roundtrip_for_every_key_type() {
    for key in keys() {
        let text = key.to_key_file(Some(PASS), fast()).unwrap();
        let file = KeyFile::parse(&text).unwrap();
        assert!(file.is_protected());
        assert_eq!(file.algorithm(), key.algorithm());
        assert_eq!(file.key_id(), Some(key.key_id()));
        let opened = file.open(Some(PASS)).unwrap();
        assert_eq!(opened.public_file_text(), key.public_file_text());
    }
}

#[test]
fn unprotected_roundtrip_for_every_key_type() {
    for key in keys() {
        let text = key.to_key_file(None, fast()).unwrap();
        let file = KeyFile::parse(&text).unwrap();
        assert!(!file.is_protected());
        assert_eq!(file.open(None).unwrap().key_id(), key.key_id());
    }
}

#[test]
fn the_default_protection_works() {
    let key = SecretKey::Encryption(Identity::generate());
    let text = key
        .to_key_file(Some(PASS), ProtectionParams::default())
        .unwrap();
    assert!(text.contains("protection: argon2id m=32768 t=3 p=1\n"));
    KeyFile::parse(&text).unwrap().open(Some(PASS)).unwrap();
}

#[test]
fn a_protected_file_does_not_contain_the_secret() {
    let identity = Identity::generate();
    let secret = identity.expose_secret();
    let text = SecretKey::Encryption(identity)
        .to_key_file(Some(PASS), fast())
        .unwrap();
    assert!(!text.contains(secret.as_str()));
    assert!(!text.contains("AGE-SECRET-KEY"));
    assert!(!text.contains(PASS));
}

#[test]
fn salt_and_nonce_are_fresh_every_time() {
    let key = SecretKey::Encryption(Identity::generate());
    assert_ne!(
        *key.to_key_file(Some(PASS), fast()).unwrap(),
        *key.to_key_file(Some(PASS), fast()).unwrap()
    );
}

#[test]
fn wrong_or_missing_passphrase() {
    let key = SecretKey::Encryption(Identity::generate());
    let file = KeyFile::parse(&key.to_key_file(Some(PASS), fast()).unwrap()).unwrap();
    assert!(matches!(
        file.open(Some("otra cosa distinta")),
        Err(Error::WrongPassphrase)
    ));
    assert!(matches!(file.open(None), Err(Error::PassphraseRequired)));
}

#[test]
fn short_passphrases_are_refused() {
    let key = SecretKey::Encryption(Identity::generate());
    assert!(matches!(
        key.to_key_file(Some("1234567"), fast()),
        Err(Error::WeakPassphrase { min: 8 })
    ));
}

#[test]
fn every_part_of_the_header_is_authenticated() {
    let key = SecretKey::Encryption(Identity::generate());
    let other = Identity::generate().recipient().to_string();
    let text = key.to_key_file(Some(PASS), fast()).unwrap();
    let public = key.public_file_text();
    let line = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(name))
            .unwrap()
            .to_owned()
    };
    let zeros16 = "salt: AAAAAAAAAAAAAAAAAAAAAA==";
    let zeros24 = "nonce: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for changed in [
        text.replace(public.trim(), &other),
        text.replace("t=1", "t=2"),
        text.replace("mlkem768x25519", "ml-dsa-65"),
        text.replace(&line("salt:"), zeros16),
        text.replace(&line("nonce:"), zeros24),
    ] {
        assert_ne!(changed, *text);
        let result = KeyFile::parse(&changed).and_then(|f| f.open(Some(PASS)));
        assert!(matches!(result, Err(Error::WrongPassphrase)), "{result:?}");
    }
}

#[test]
fn an_unprotected_file_with_someone_elses_public_key_is_refused() {
    let key = SecretKey::Encryption(Identity::generate());
    let other = Identity::generate().recipient().to_string();
    let text = key
        .to_key_file(None, fast())
        .unwrap()
        .replace(key.public_file_text().trim(), &other);
    assert!(matches!(
        KeyFile::parse(&text).unwrap().open(None),
        Err(Error::InvalidSecretKey(_))
    ));
}

#[test]
fn unreasonable_costs_are_refused_before_doing_any_work() {
    let key = SecretKey::Encryption(Identity::generate());
    let text = key.to_key_file(Some(PASS), fast()).unwrap();
    for params in [
        "m=4294967295 t=1 p=1",
        "m=1048577 t=1 p=1",
        "m=1048576 t=16 p=16",
        "m=262145 t=1 p=1",
        "m=19456 t=9 p=1",
        "m=19456 t=1 p=5",
        "m=19456 t=4000000 p=1",
        "m=19456 t=1 p=999",
        "m=8 t=1 p=1",
        "m=19456 t=0 p=1",
        "m=-1 t=1 p=1",
    ] {
        let changed = text.replace("m=19456 t=1 p=1", params);
        assert!(
            matches!(KeyFile::parse(&changed), Err(Error::InvalidSecretKey(_))),
            "{params}"
        );
    }
}

#[test]
fn the_ceilings_themselves_are_accepted_when_reading() {
    let key = SecretKey::Encryption(Identity::generate());
    let text = key.to_key_file(Some(PASS), fast()).unwrap();
    // Solo se interpreta el archivo: no se llega a derivar nada.
    let at_the_limit = text.replace("m=19456 t=1 p=1", "m=262144 t=8 p=4");
    assert!(KeyFile::parse(&at_the_limit).is_ok());
}

#[test]
fn malformed_files_are_refused() {
    let key = SecretKey::Encryption(Identity::generate());
    let good = key.to_key_file(Some(PASS), fast()).unwrap();
    let without_last_line = good[..good.trim_end().rfind('\n').unwrap() + 1].to_owned();
    for text in [
        String::new(),
        "quantcrypt-secret-key/v1\n".to_owned(),
        good.replace("/v1", "/v7"),
        good.replace("mlkem768x25519", "rot13"),
        good.replace("argon2id", "md5"),
        good.replace("secret: ", "secret: !!"),
        without_last_line,
        format!("{}basura\n", *good),
    ] {
        assert!(matches!(
            KeyFile::parse(&text),
            Err(Error::InvalidSecretKey(_))
        ));
    }
}

#[test]
fn crlf_files_still_open() {
    let key = SecretKey::Encryption(Identity::generate());
    let text = key
        .to_key_file(Some(PASS), fast())
        .unwrap()
        .replace('\n', "\r\n");
    KeyFile::parse(&text).unwrap().open(Some(PASS)).unwrap();
}

#[test]
fn debug_output_contains_no_key_material() {
    let identity = Identity::generate();
    let secret = identity.expose_secret();
    let key = SecretKey::Encryption(identity);
    let file = KeyFile::parse(&key.to_key_file(None, fast()).unwrap()).unwrap();
    let text = format!("{key:?} {file:?}");
    assert!(!text.contains(&secret[20..40]), "{text}");
}

#[cfg(unix)]
#[test]
fn file_permissions() {
    use quantcrypt::write_public_file;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (secret, public) = (dir.path().join("k.key"), dir.path().join("k.key.pub"));
    write_secret_file(&secret, "secreto", Overwrite::Deny).unwrap();
    write_public_file(&public, "publico", Overwrite::Deny).unwrap();
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&secret), 0o600);
    assert_eq!(mode(&public), 0o644);

    // Sustituir un archivo que era legible por todos no hereda sus permisos.
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    write_secret_file(&secret, "otro", Overwrite::Allow).unwrap();
    assert_eq!(mode(&secret), 0o600);
}

#[cfg(unix)]
#[test]
fn a_secret_file_reports_that_it_is_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let protection = write_secret_file(&dir.path().join("k"), "x", Overwrite::Deny).unwrap();
    assert_eq!(protection, quantcrypt::FileProtection::OwnerOnly);
}

/// Pide a `icacls` la ACL de un archivo, tal como la verá el sistema.
#[cfg(windows)]
fn acl_of(path: &std::path::Path) -> String {
    let root = std::env::var("SystemRoot").unwrap();
    let out = std::process::Command::new(format!("{root}\\System32\\icacls.exe"))
        .current_dir(path.parent().unwrap())
        .arg(path.file_name().unwrap())
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[cfg(windows)]
fn acl_entries<'a>(acl: &'a str, path: &std::path::Path) -> Vec<&'a str> {
    let name = path.file_name().unwrap().to_string_lossy();
    acl.lines()
        .map(|l| l.trim().trim_start_matches(name.as_ref()).trim())
        .filter(|l| l.contains(":("))
        .collect()
}

/// Ninguna entrada que no sea el usuario actual, y ninguna heredada.
#[cfg(windows)]
fn assert_owner_only(path: &std::path::Path) {
    let acl = acl_of(path);
    let entries = acl_entries(&acl, path);
    assert_eq!(entries.len(), 1, "{acl}");
    let entry = entries[0];
    assert!(entry.ends_with(":(F)"), "{acl}");
    for forbidden in [
        "Everyone",
        "Todos",
        "BUILTIN\\Users",
        "Authenticated Users",
        "NT AUTHORITY\\SYSTEM",
        "BUILTIN\\Administrators",
        "(I)",
    ] {
        assert!(!acl.contains(forbidden), "{forbidden}: {acl}");
    }
    let user = std::env::var("USERNAME").unwrap();
    assert!(entry.contains(&user), "{user}: {acl}");
}

#[cfg(windows)]
#[test]
fn on_windows_secret_files_are_restricted_to_the_current_user() {
    use quantcrypt::{FileProtection, write_public_file};
    let dir = tempfile::tempdir().unwrap();
    let (secret, public) = (dir.path().join("k.key"), dir.path().join("k.key.pub"));
    let protection = write_secret_file(&secret, "secreto", Overwrite::Deny).unwrap();
    assert_eq!(protection, FileProtection::OwnerOnly);
    write_public_file(&public, "publico", Overwrite::Deny).unwrap();

    assert_owner_only(&secret);
    // El archivo público conserva la DACL normal de un archivo nuevo de la carpeta.
    let ordinary = dir.path().join("normal");
    fs::write(&ordinary, "normal").unwrap();
    assert_eq!(
        acl_entries(&acl_of(&public), &public),
        acl_entries(&acl_of(&ordinary), &ordinary)
    );
    // Y el dueño lo sigue leyendo.
    assert_eq!(fs::read_to_string(&secret).unwrap(), "secreto");

    // Sustituir uno que se había abierto a todos no hereda esa ACL.
    let root = std::env::var("SystemRoot").unwrap();
    let status = std::process::Command::new(format!("{root}\\System32\\icacls.exe"))
        .arg(&secret)
        .args(["/grant", "*S-1-1-0:(R)"])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(acl_entries(&acl_of(&secret), &secret).len(), 2);
    write_secret_file(&secret, "otro", Overwrite::Allow).unwrap();
    assert_owner_only(&secret);
    assert_eq!(fs::read_to_string(&secret).unwrap(), "otro");
}

#[test]
fn an_existing_key_file_is_not_replaced_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k.key");
    write_secret_file(&path, "la de siempre", Overwrite::Deny).unwrap();
    assert!(matches!(
        write_secret_file(&path, "otra", Overwrite::Deny),
        Err(Error::OutputExists)
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), "la de siempre");
}
