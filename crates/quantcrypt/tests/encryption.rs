//! Cifrado y descifrado en el formato nuevo: ida y vuelta, integridad y escritura en disco.

use std::fs;
use std::io::{Read, Write};
use std::iter;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::path::Path;

use proptest::prelude::*;
use quantcrypt::{Decryptor, Encryptor, Error, Identity, Overwrite, Recipient};

fn go_on(_: quantcrypt::Progress) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn seal(identity: &Identity, plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    Encryptor::new(vec![identity.recipient()])
        .encrypt(plaintext, &mut out)
        .unwrap();
    out
}

fn open(identity: &Identity, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    let identity = Identity::parse(&identity.expose_secret()).unwrap();
    let mut out = Vec::new();
    Decryptor::new(vec![identity]).decrypt(ciphertext, &mut out)?;
    Ok(out)
}

fn clone(identity: &Identity) -> Identity {
    Identity::parse(&identity.expose_secret()).unwrap()
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Entrega los datos en trozos pequeños, como haría una tubería.
struct Dribble<'a> {
    data: &'a [u8],
    step: usize,
}

impl Read for Dribble<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.len().min(buf.len()).min(self.step);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn roundtrip_of_any_size_thread_count_and_read_pattern(
        len in prop_oneof![0usize..2048, 60_000usize..70_000, 0usize..1_700_000],
        seed in any::<u8>(),
        threads in 1usize..6,
        step in prop_oneof![1000usize..5000, 60_000usize..600_000],
    ) {
        let plaintext: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31) ^ seed).collect();
        let threads = NonZeroUsize::new(threads).unwrap();
        let identity = Identity::generate();

        let mut sealed = Vec::new();
        let written = Encryptor::new(vec![identity.recipient()])
            .threads(threads)
            .encrypt(Dribble { data: &plaintext, step }, &mut sealed)
            .unwrap();
        prop_assert_eq!(written, len as u64);

        let mut opened = Vec::new();
        let read = Decryptor::new(vec![identity])
            .threads(threads)
            .decrypt(Dribble { data: &sealed, step }, &mut opened)
            .unwrap();
        prop_assert_eq!(read, len as u64);
        prop_assert_eq!(opened, plaintext);
    }
}

#[test]
fn the_age_crate_reads_our_files() {
    let identity = age::pq::Identity::generate();
    let plaintext = sample(700_001);
    let recipient = Recipient::parse(&identity.to_public().to_string()).unwrap();
    let mut sealed = Vec::new();
    Encryptor::new(vec![recipient])
        .encrypt(&plaintext[..], &mut sealed)
        .unwrap();

    let mut opened = Vec::new();
    age::Decryptor::new(&sealed[..])
        .unwrap()
        .decrypt(iter::once(&identity as &dyn age::Identity))
        .unwrap()
        .read_to_end(&mut opened)
        .unwrap();
    assert_eq!(opened, plaintext);
}

#[test]
fn we_read_files_from_the_age_crate() {
    let identity = Identity::generate();
    let recipient: age::pq::Recipient = identity.recipient().to_string().parse().unwrap();
    let plaintext = sample(700_001);
    let mut sealed = Vec::new();
    let mut writer = age::Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient))
        .unwrap()
        .wrap_output(&mut sealed)
        .unwrap();
    writer.write_all(&plaintext).unwrap();
    writer.finish().unwrap();
    assert_eq!(open(&identity, &sealed).unwrap(), plaintext);
}

#[test]
fn every_recipient_can_decrypt() {
    let people: Vec<Identity> = (0..5).map(|_| Identity::generate()).collect();
    let mut sealed = Vec::new();
    Encryptor::new(people.iter().map(Identity::recipient).collect())
        .encrypt(&b"para todos"[..], &mut sealed)
        .unwrap();
    for person in &people {
        assert_eq!(open(person, &sealed).unwrap(), b"para todos");
    }
    assert!(matches!(
        open(&Identity::generate(), &sealed),
        Err(Error::NoMatchingKey)
    ));
}

#[test]
fn any_of_several_keys_is_enough() {
    let owner = Identity::generate();
    let sealed = seal(&owner, b"hola");
    let keys = vec![Identity::generate(), Identity::generate(), owner];
    let mut opened = Vec::new();
    Decryptor::new(keys)
        .decrypt(&sealed[..], &mut opened)
        .unwrap();
    assert_eq!(opened, b"hola");
}

#[test]
fn recipient_count_limits() {
    let mut out = Vec::new();
    assert!(matches!(
        Encryptor::new(vec![]).encrypt(&b""[..], &mut out),
        Err(Error::NoRecipients)
    ));
    let one = Identity::generate().recipient();
    assert!(matches!(
        Encryptor::new(vec![one.clone(); 65]).encrypt(&b""[..], &mut out),
        Err(Error::TooManyRecipients { max: 64 })
    ));
    assert!(
        out.is_empty(),
        "no se escribe nada si los destinatarios no valen"
    );

    Encryptor::new(vec![one; 64])
        .encrypt(&b""[..], &mut out)
        .unwrap();
}

#[test]
fn classic_age_keys_are_refused() {
    let error = Recipient::parse("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
        .unwrap_err();
    assert!(error.to_string().contains("no es poscuántico"), "{error}");
    let error = Identity::parse(
        "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX",
    )
    .unwrap_err();
    assert!(error.to_string().contains("no es poscuántica"), "{error}");
}

// --- integridad ------------------------------------------------------------------------------

#[test]
fn every_single_byte_modification_is_rejected() {
    let identity = Identity::generate();
    let sealed = seal(&identity, &sample(300));
    for at in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[at] ^= 0x01;
        assert!(open(&identity, &changed).is_err(), "byte {at}");
    }
}

#[test]
fn every_truncation_is_rejected() {
    let identity = Identity::generate();
    let sealed = seal(&identity, &sample(300));
    for len in 0..sealed.len() {
        assert!(open(&identity, &sealed[..len]).is_err(), "longitud {len}");
    }
}

#[test]
fn appended_data_is_rejected() {
    let identity = Identity::generate();
    for len in [0, 300, 65_536] {
        let mut sealed = seal(&identity, &sample(len));
        sealed.push(0);
        assert!(open(&identity, &sealed).is_err());
    }
}

#[test]
fn something_that_is_not_age_is_reported_as_such() {
    let identity = Identity::generate();
    for data in [&b""[..], b"hola", b"age-encryption.org/v2\n", &[0u8; 4096]] {
        assert!(matches!(open(&identity, data), Err(Error::NotAgeFile)));
    }
}

#[test]
fn an_endless_header_is_cut_short() {
    /// Cabecera que no termina nunca. Cuenta cuánto se ha leído de ella.
    struct Endless {
        line: &'static [u8],
        position: usize,
        served: std::rc::Rc<std::cell::Cell<usize>>,
    }
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let magic = b"age-encryption.org/v1\n";
            for slot in buf.iter_mut() {
                *slot = match self.position.checked_sub(magic.len()) {
                    None => magic[self.position],
                    Some(at) => self.line[at % self.line.len()],
                };
                self.position += 1;
            }
            self.served.set(self.served.get() + buf.len());
            Ok(buf.len())
        }
    }
    // Muchas líneas cortas, muchas líneas largas y una sola línea infinita.
    for line in [
        &b"-> x\n\n"[..],
        b"-> x AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAA\n",
        b"A",
    ] {
        let served = std::rc::Rc::new(std::cell::Cell::new(0));
        let input = Endless {
            line,
            position: 0,
            served: served.clone(),
        };
        let result = Decryptor::new(vec![Identity::generate()]).decrypt(input, std::io::sink());
        assert!(matches!(result, Err(Error::DecryptionFailed)));
        assert!(served.get() < 512 * 1024, "leídos {} bytes", served.get());
    }
}

// --- archivos --------------------------------------------------------------------------------

#[test]
fn file_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let (plain, sealed, opened) = (
        dir.path().join("a"),
        dir.path().join("a.age"),
        dir.path().join("b"),
    );
    fs::write(&plain, sample(1_200_000)).unwrap();
    let identity = Identity::generate();
    Encryptor::new(vec![identity.recipient()])
        .encrypt_file(&plain, &sealed, Overwrite::Deny, go_on)
        .unwrap();
    Decryptor::new(vec![identity])
        .decrypt_file(&sealed, &opened, Overwrite::Deny, go_on)
        .unwrap();
    assert_eq!(fs::read(&opened).unwrap(), sample(1_200_000));
    assert_eq!(entries(dir.path()), ["a", "a.age", "b"]);
}

#[test]
fn a_damaged_file_leaves_no_output_behind() {
    let identity = Identity::generate();
    let sealed = seal(&identity, &sample(1_500_000));
    let len = sealed.len();
    let damaged: Vec<Vec<u8>> = [
        // Daño en la cabecera, en el primer bloque, en medio y en el último byte.
        Some((30, None)),
        Some((len - 1_400_000, None)),
        Some((len / 2, None)),
        Some((len - 1, None)),
        Some((0, Some(len - 1))),
        Some((0, Some(len - 500_000))),
    ]
    .into_iter()
    .flatten()
    .map(|(at, truncate)| {
        let mut bytes = sealed.clone();
        match truncate {
            Some(to) => bytes.truncate(to),
            None => bytes[at] ^= 1,
        }
        bytes
    })
    .collect();

    for bytes in damaged {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("in.age");
        fs::write(&input, &bytes).unwrap();
        let result = Decryptor::new(vec![clone(&identity)]).decrypt_file(
            &input,
            &dir.path().join("out"),
            Overwrite::Deny,
            go_on,
        );
        assert!(result.is_err());
        assert_eq!(entries(dir.path()), ["in.age"]);
    }
}

#[test]
fn a_failed_decryption_leaves_the_previous_output_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity::generate();
    let mut sealed = seal(&identity, &sample(900_000));
    *sealed.last_mut().unwrap() ^= 1;
    let (input, output) = (dir.path().join("in.age"), dir.path().join("out"));
    fs::write(&input, &sealed).unwrap();
    fs::write(&output, b"lo que habia").unwrap();
    let result =
        Decryptor::new(vec![identity]).decrypt_file(&input, &output, Overwrite::Allow, go_on);
    assert!(matches!(result, Err(Error::DecryptionFailed)));
    assert_eq!(fs::read(&output).unwrap(), b"lo que habia");
}

#[test]
fn existing_output_needs_explicit_permission() {
    let dir = tempfile::tempdir().unwrap();
    let (input, output) = (dir.path().join("a"), dir.path().join("a.age"));
    fs::write(&input, b"nuevo").unwrap();
    fs::write(&output, b"ocupado").unwrap();
    let identity = Identity::generate();
    let encryptor = Encryptor::new(vec![identity.recipient()]);
    assert!(matches!(
        encryptor.encrypt_file(&input, &output, Overwrite::Deny, go_on),
        Err(Error::OutputExists)
    ));
    assert_eq!(fs::read(&output).unwrap(), b"ocupado");
    encryptor
        .encrypt_file(&input, &output, Overwrite::Allow, go_on)
        .unwrap();
    assert_eq!(
        open(&identity, &fs::read(&output).unwrap()).unwrap(),
        b"nuevo"
    );
}

#[test]
fn output_cannot_be_the_input_even_through_a_hard_link() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("a");
    let link = dir.path().join("enlace");
    fs::write(&input, b"unico").unwrap();
    fs::hard_link(&input, &link).unwrap();
    let encryptor = Encryptor::new(vec![Identity::generate().recipient()]);
    for output in [&input, &link] {
        for overwrite in [Overwrite::Deny, Overwrite::Allow] {
            assert!(matches!(
                encryptor.encrypt_file(&input, output, overwrite, go_on),
                Err(Error::OutputIsInput)
            ));
        }
    }
    assert_eq!(fs::read(&input).unwrap(), b"unico");
}

#[test]
fn a_directory_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("a");
    let output = dir.path().join("carpeta");
    fs::write(&input, b"x").unwrap();
    fs::create_dir(&output).unwrap();
    let encryptor = Encryptor::new(vec![Identity::generate().recipient()]);
    assert!(matches!(
        encryptor.encrypt_file(&input, &output, Overwrite::Allow, go_on),
        Err(Error::OutputNotAFile)
    ));
    assert!(output.is_dir());
}

#[cfg(unix)]
#[test]
fn outputs_are_readable_only_by_their_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (input, sealed, opened) = (
        dir.path().join("a"),
        dir.path().join("a.age"),
        dir.path().join("b"),
    );
    fs::write(&input, b"x").unwrap();
    let identity = Identity::generate();
    Encryptor::new(vec![identity.recipient()])
        .encrypt_file(&input, &sealed, Overwrite::Deny, go_on)
        .unwrap();
    Decryptor::new(vec![identity])
        .decrypt_file(&sealed, &opened, Overwrite::Deny, go_on)
        .unwrap();
    for path in [sealed, opened] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn cancelling_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("a");
    fs::write(&input, sample(5_000_000)).unwrap();
    let identity = Identity::generate();
    let encryptor = Encryptor::new(vec![identity.recipient()]);
    let stop_midway = |p: quantcrypt::Progress| {
        if p.done > 2_000_000 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    assert!(matches!(
        encryptor.encrypt_file(
            &input,
            &dir.path().join("a.age"),
            Overwrite::Deny,
            stop_midway
        ),
        Err(Error::Cancelled)
    ));
    assert_eq!(entries(dir.path()), ["a"]);

    let sealed = dir.path().join("ok.age");
    encryptor
        .encrypt_file(&input, &sealed, Overwrite::Deny, go_on)
        .unwrap();
    assert!(matches!(
        Decryptor::new(vec![identity]).decrypt_file(
            &sealed,
            &dir.path().join("b"),
            Overwrite::Deny,
            stop_midway
        ),
        Err(Error::Cancelled)
    ));
    assert_eq!(entries(dir.path()), ["a", "ok.age"]);
}

/// Archivos congelados, escritos por age de Go: ver `tests/fixtures/age/README.md`.
#[test]
fn reads_files_written_by_the_reference_implementation() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/age");
    let text = std::fs::read_to_string(dir.join("identity.txt")).unwrap();
    let decryptor = quantcrypt::Decryptor::new(quantcrypt::Identity::parse_file(&text).unwrap());
    for len in [0usize, 1, 65536, 65537] {
        let file = std::fs::read(dir.join(format!("{len}.age"))).unwrap();
        let mut plaintext = Vec::new();
        decryptor.decrypt(&file[..], &mut plaintext).unwrap();
        let expected: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        assert_eq!(plaintext, expected, "{len} bytes");
    }
}

#[test]
fn an_absurd_thread_count_is_clamped_instead_of_spawning_that_many_threads() {
    let identity = Identity::generate();
    let plaintext = sample(300_000);
    let huge = NonZeroUsize::new(usize::MAX).unwrap();
    assert!(quantcrypt::MAX_THREADS.get() <= 64);

    let mut sealed = Vec::new();
    Encryptor::new(vec![identity.recipient()])
        .threads(huge)
        .encrypt(&plaintext[..], &mut sealed)
        .unwrap();
    let mut opened = Vec::new();
    Decryptor::new(vec![identity])
        .threads(huge)
        .decrypt(&sealed[..], &mut opened)
        .unwrap();
    assert_eq!(opened, plaintext);
}
