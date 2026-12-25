//! Tests de integración del binario `quantcrypt`: cada comando y sus casos de error.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

const PASS: &str = "una frase larga de prueba";

struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let sandbox = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        sandbox.write("pass.txt", format!("{PASS}\n"));
        sandbox.write("wrong.txt", "esta no es la passphrase\n");
        sandbox
    }

    /// Un directorio con una clave de cifrado `ana.key` sin passphrase, que es más rápida.
    fn with_key() -> Self {
        let sandbox = Self::new();
        sandbox.ok(&["keygen", "-o", "ana.key", "--no-passphrase"]);
        sandbox
    }

    fn with_signing_key() -> Self {
        let sandbox = Self::new();
        sandbox.ok(&["keygen", "--sign", "-o", "firma.key", "--no-passphrase"]);
        sandbox
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        fs::write(self.path(name), contents).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.path(name)).unwrap()
    }

    fn exists(&self, name: &str) -> bool {
        self.path(name).exists()
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_quantcrypt"));
        command.current_dir(self.dir.path()).args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).stdin(Stdio::null()).output().unwrap()
    }

    fn pipe(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let input = input.to_vec();
        // En otro hilo: si no, con datos grandes los dos procesos se esperan mutuamente.
        let feeder = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let output = child.wait_with_output().unwrap();
        feeder.join().unwrap();
        output
    }

    #[track_caller]
    fn ok(&self, args: &[&str]) -> Output {
        let output = self.run(args);
        assert_code(&output, 0);
        output
    }

    #[track_caller]
    fn fails(&self, code: i32, args: &[&str]) -> String {
        let output = self.run(args);
        assert_code(&output, code);
        String::from_utf8(output.stderr).unwrap()
    }

    #[track_caller]
    fn json(&self, code: i32, args: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let output = self.run(&all);
        assert_code(&output, code);
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

#[track_caller]
fn assert_code(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

// --- general ---------------------------------------------------------------------------------

#[test]
fn version_and_help() {
    let s = Sandbox::new();
    let version = s.ok(&["--version"]);
    assert!(
        String::from_utf8(version.stdout)
            .unwrap()
            .starts_with("quantcrypt ")
    );
    let help = String::from_utf8(s.ok(&["--help"]).stdout).unwrap();
    for command in [
        "keygen", "encrypt", "decrypt", "sign", "verify", "migrate", "inspect",
    ] {
        assert!(help.contains(command), "{command}");
    }
    assert!(help.contains("Códigos de salida"));
}

#[test]
fn bad_arguments_exit_with_2() {
    let s = Sandbox::new();
    s.fails(2, &[]);
    s.fails(2, &["inventado"]);
    s.fails(2, &["keygen"]);
    s.fails(2, &["decrypt", "algo.age"]);
}

// --- keygen ----------------------------------------------------------------------------------

#[test]
fn keygen_creates_a_protected_pair() {
    let s = Sandbox::new();
    s.ok(&["keygen", "-o", "ana.key", "--passphrase-file", "pass.txt"]);
    let secret = String::from_utf8(s.read("ana.key")).unwrap();
    assert!(secret.contains("protection: argon2id"));
    assert!(!secret.contains("AGE-SECRET-KEY"));
    assert!(s.read("ana.key.pub").starts_with(b"age1pq1"));
}

#[cfg(windows)]
#[test]
fn a_missing_acl_tool_blocks_cleartext_key_writes() {
    let s = Sandbox::new();
    let run_without_acl = |args: &[&str]| {
        s.command(args)
            .env("SystemRoot", s.path("missing"))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let output = run_without_acl(&["keygen", "-o", "clear.key", "--no-passphrase"]);
    assert_code(&output, 1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("restringir los permisos"));
    assert_eq!(s.files(), ["pass.txt", "wrong.txt"]);

    assert_code(
        &run_without_acl(&["keygen", "-o", "ana.key", "--passphrase-file", "pass.txt"]),
        0,
    );
    let original = s.read("ana.key");
    let files = s.files();
    assert_code(
        &run_without_acl(&[
            "key",
            "passwd",
            "ana.key",
            "--passphrase-file",
            "pass.txt",
            "--no-passphrase",
        ]),
        1,
    );
    assert_eq!(s.read("ana.key"), original);
    assert_code(
        &run_without_acl(&[
            "key",
            "export",
            "ana.key",
            "--passphrase-file",
            "pass.txt",
            "-o",
            "ana.txt",
        ]),
        1,
    );
    assert_eq!(s.files(), files);
}

#[test]
fn keygen_for_signing_at_every_level() {
    let s = Sandbox::new();
    for (flag, name) in [
        ("--sign", "ml-dsa-65"),
        ("--sign=ml-dsa-44", "ml-dsa-44"),
        ("--sign=ml-dsa-87", "ml-dsa-87"),
    ] {
        let value = s.json(0, &["keygen", flag, "-o", name, "--no-passphrase"]);
        assert_eq!(value["algorithm"], name);
        assert!(s.exists(&format!("{name}.pub")));
    }
}

#[test]
fn keygen_accepts_options_in_any_order() {
    let s = Sandbox::new();
    s.ok(&["keygen", "--no-passphrase", "--output", "a.key"]);
    s.ok(&["keygen", "-o", "b.key", "--no-passphrase"]);
    assert!(s.exists("a.key") && s.exists("b.key"));
}

#[test]
fn keygen_never_replaces_a_key() {
    let s = Sandbox::with_key();
    let before = s.read("ana.key");
    s.fails(5, &["keygen", "-o", "ana.key", "--no-passphrase"]);
    assert_eq!(s.read("ana.key"), before);

    s.write("luis.key.pub", "ocupado");
    s.fails(5, &["keygen", "-o", "luis.key", "--no-passphrase"]);
    assert!(!s.exists("luis.key"));
}

#[test]
fn keygen_without_a_terminal_needs_a_passphrase_source() {
    let s = Sandbox::new();
    let message = s.fails(6, &["keygen", "-o", "ana.key"]);
    assert!(message.contains("--passphrase-file"), "{message}");
    assert!(!s.exists("ana.key"));
}

#[test]
fn keygen_refuses_a_short_passphrase() {
    let s = Sandbox::new();
    s.write("corta.txt", "1234\n");
    s.fails(
        1,
        &["keygen", "-o", "ana.key", "--passphrase-file", "corta.txt"],
    );
    assert!(!s.exists("ana.key"));
}

#[cfg(unix)]
#[test]
fn keygen_writes_the_secret_key_as_0600() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::with_key();
    let mode = fs::metadata(s.path("ana.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

// --- key -------------------------------------------------------------------------------------

#[test]
fn key_show_prints_the_public_key() {
    let s = Sandbox::with_key();
    let shown = s.ok(&["key", "show", "ana.key"]);
    assert_eq!(shown.stdout, s.read("ana.key.pub"));
}

#[test]
fn key_show_with_a_wrong_passphrase() {
    let s = Sandbox::new();
    s.ok(&["keygen", "-o", "ana.key", "--passphrase-file", "pass.txt"]);
    let value = s.json(
        6,
        &["key", "show", "ana.key", "--passphrase-file", "wrong.txt"],
    );
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "passphrase");
}

#[test]
fn key_passwd_changes_the_passphrase_and_keeps_the_key() {
    let s = Sandbox::new();
    s.ok(&["keygen", "-o", "ana.key", "--passphrase-file", "pass.txt"]);
    s.write("nueva.txt", "otra frase diferente\n");
    s.ok(&[
        "key",
        "passwd",
        "ana.key",
        "--passphrase-file",
        "pass.txt",
        "--new-passphrase-file",
        "nueva.txt",
    ]);
    s.fails(
        6,
        &["key", "show", "ana.key", "--passphrase-file", "pass.txt"],
    );
    let shown = s.ok(&["key", "show", "ana.key", "--passphrase-file", "nueva.txt"]);
    assert_eq!(shown.stdout, s.read("ana.key.pub"));
}

#[test]
fn key_passwd_can_add_and_remove_protection() {
    let s = Sandbox::with_key();
    s.ok(&[
        "key",
        "passwd",
        "ana.key",
        "--new-passphrase-file",
        "pass.txt",
    ]);
    assert_eq!(s.json(0, &["inspect", "ana.key"])["protected"], true);
    s.ok(&[
        "key",
        "passwd",
        "ana.key",
        "--passphrase-file",
        "pass.txt",
        "--no-passphrase",
    ]);
    assert_eq!(s.json(0, &["inspect", "ana.key"])["protected"], false);
}

#[test]
fn key_passwd_with_a_wrong_passphrase_changes_nothing() {
    let s = Sandbox::new();
    s.ok(&["keygen", "-o", "ana.key", "--passphrase-file", "pass.txt"]);
    let before = s.read("ana.key");
    s.fails(
        6,
        &[
            "key",
            "passwd",
            "ana.key",
            "--passphrase-file",
            "wrong.txt",
            "--no-passphrase",
        ],
    );
    assert_eq!(s.read("ana.key"), before);
}

#[test]
fn key_export_gives_a_usable_age_identity() {
    let s = Sandbox::with_key();
    s.write("doc", "hola");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub"]);
    s.ok(&["key", "export", "ana.key", "-o", "ana.txt"]);
    assert!(
        String::from_utf8(s.read("ana.txt"))
            .unwrap()
            .contains("\nAGE-SECRET-KEY-PQ-1")
    );
    s.ok(&["decrypt", "doc.age", "-i", "ana.txt", "-o", "doc2"]);
    assert_eq!(s.read("doc2"), b"hola");
}

#[test]
fn key_export_never_replaces_a_file() {
    let s = Sandbox::with_key();
    s.write("ocupado", "algo");
    s.fails(5, &["key", "export", "ana.key", "-o", "ocupado"]);
    assert_eq!(s.read("ocupado"), b"algo");
}

#[test]
fn key_export_refuses_a_signing_key() {
    let s = Sandbox::with_signing_key();
    s.fails(1, &["key", "export", "firma.key", "-o", "x.txt"]);
    assert!(!s.exists("x.txt"));
}

// --- encrypt / decrypt -----------------------------------------------------------------------

#[test]
fn roundtrip_with_default_file_names() {
    let s = Sandbox::with_key();
    s.write("foto.jpg", sample(1_300_000));
    s.ok(&["encrypt", "foto.jpg", "-R", "ana.key.pub"]);
    fs::remove_file(s.path("foto.jpg")).unwrap();
    s.ok(&["decrypt", "foto.jpg.age", "-i", "ana.key"]);
    assert_eq!(s.read("foto.jpg"), sample(1_300_000));
}

#[test]
fn roundtrip_with_a_protected_key() {
    let s = Sandbox::new();
    s.ok(&["keygen", "-o", "ana.key", "--passphrase-file", "pass.txt"]);
    s.write("doc", "secreto");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub", "-o", "doc.age"]);
    s.ok(&[
        "decrypt",
        "doc.age",
        "-i",
        "ana.key",
        "--passphrase-file",
        "pass.txt",
        "-o",
        "out",
    ]);
    assert_eq!(s.read("out"), b"secreto");
}

#[test]
fn empty_file() {
    let s = Sandbox::with_key();
    s.write("vacio", "");
    s.ok(&["encrypt", "vacio", "-R", "ana.key.pub"]);
    s.ok(&["decrypt", "vacio.age", "-i", "ana.key", "-o", "out"]);
    assert_eq!(s.read("out"), b"");
}

#[test]
fn several_recipients_given_both_ways() {
    let s = Sandbox::with_key();
    s.ok(&["keygen", "-o", "luis.key", "--no-passphrase"]);
    let luis = String::from_utf8(s.read("luis.key.pub")).unwrap();
    s.write("doc", "para los dos");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub", "-r", luis.trim()]);
    for who in ["ana.key", "luis.key"] {
        let out = s.ok(&["decrypt", "doc.age", "-i", who, "-o", "-"]);
        assert_eq!(out.stdout, b"para los dos");
    }
}

#[test]
fn stdin_to_stdout() {
    let s = Sandbox::with_key();
    let data = sample(2_500_000);
    let sealed = s.pipe(&["encrypt", "-R", "ana.key.pub"], &data);
    assert_code(&sealed, 0);
    assert!(sealed.stdout.starts_with(b"age-encryption.org/v1\n"));
    let opened = s.pipe(&["decrypt", "-i", "ana.key"], &sealed.stdout);
    assert_code(&opened, 0);
    assert_eq!(opened.stdout, data);
}

#[test]
fn stdin_to_file_and_file_to_stdout() {
    let s = Sandbox::with_key();
    assert_code(
        &s.pipe(
            &["encrypt", "-R", "ana.key.pub", "-o", "x.age"],
            b"por tuberia",
        ),
        0,
    );
    let out = s.ok(&["decrypt", "x.age", "-i", "ana.key", "-o", "-"]);
    assert_eq!(out.stdout, b"por tuberia");
}

#[test]
fn damaged_stdin_to_file_leaves_nothing() {
    let s = Sandbox::with_key();
    let mut sealed = s
        .pipe(&["encrypt", "-R", "ana.key.pub"], &sample(900_000))
        .stdout;
    sealed.truncate(sealed.len() - 7);
    let before = s.files();
    assert_code(
        &s.pipe(&["decrypt", "-i", "ana.key", "-o", "out"], &sealed),
        3,
    );
    assert_eq!(s.files(), before);
}

#[test]
fn damaged_stream_to_stdout_warns() {
    let s = Sandbox::with_key();
    let mut sealed = s
        .pipe(&["encrypt", "-R", "ana.key.pub"], &sample(900_000))
        .stdout;
    *sealed.last_mut().unwrap() ^= 1;
    let out = s.pipe(&["decrypt", "-i", "ana.key"], &sealed);
    assert_code(&out, 3);
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("descártalo")
    );
}

#[test]
fn damaged_file_leaves_no_output() {
    let s = Sandbox::with_key();
    s.write("doc", sample(900_000));
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub"]);
    let mut bytes = s.read("doc.age");
    *bytes.last_mut().unwrap() ^= 1;
    s.write("doc.age", &bytes);
    let before = s.files();
    s.fails(3, &["decrypt", "doc.age", "-i", "ana.key", "-o", "out"]);
    assert_eq!(s.files(), before);
}

#[test]
fn damaged_file_with_force_keeps_the_previous_output() {
    let s = Sandbox::with_key();
    s.write("doc", sample(900_000));
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub"]);
    let mut bytes = s.read("doc.age");
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    s.write("doc.age", &bytes);
    s.write("out", "lo que habia");
    s.fails(
        3,
        &[
            "decrypt", "doc.age", "-i", "ana.key", "-o", "out", "--force",
        ],
    );
    assert_eq!(s.read("out"), b"lo que habia");
}

#[test]
fn wrong_key() {
    let s = Sandbox::with_key();
    s.ok(&["keygen", "-o", "otro.key", "--no-passphrase"]);
    s.write("doc", "x");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub"]);
    let value = s.json(3, &["decrypt", "doc.age", "-i", "otro.key", "-o", "out"]);
    assert_eq!(value["error"]["code"], "decryption_failed");
    assert!(!s.exists("out"));
}

#[test]
fn several_identities_are_tried() {
    let s = Sandbox::with_key();
    s.ok(&["keygen", "-o", "otro.key", "--no-passphrase"]);
    s.write("doc", "x");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub"]);
    s.ok(&[
        "decrypt", "doc.age", "-i", "otro.key", "-i", "ana.key", "-o", "out",
    ]);
}

#[test]
fn existing_output() {
    let s = Sandbox::with_key();
    s.write("doc", "nuevo");
    s.write("doc.age", "ocupado");
    let message = s.fails(5, &["encrypt", "doc", "-R", "ana.key.pub"]);
    assert!(message.contains("--force"));
    assert_eq!(s.read("doc.age"), b"ocupado");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub", "--force"]);
    assert!(s.read("doc.age").starts_with(b"age-encryption.org/"));
}

#[test]
fn output_equal_to_input() {
    let s = Sandbox::with_key();
    s.write("doc", "unico");
    s.fails(
        1,
        &[
            "encrypt",
            "doc",
            "-R",
            "ana.key.pub",
            "-o",
            "doc",
            "--force",
        ],
    );
    assert_eq!(s.read("doc"), b"unico");
}

#[test]
fn force_does_not_allow_overwriting_the_key_in_use() {
    let s = Sandbox::with_key();
    s.write("doc", "x");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub"]);
    let secret = s.read("ana.key");
    s.fails(
        2,
        &[
            "decrypt", "doc.age", "-i", "ana.key", "-o", "ana.key", "--force",
        ],
    );
    assert_eq!(s.read("ana.key"), secret);
    let public = s.read("ana.key.pub");
    s.fails(
        2,
        &[
            "encrypt",
            "doc",
            "-R",
            "ana.key.pub",
            "-o",
            "ana.key.pub",
            "--force",
        ],
    );
    assert_eq!(s.read("ana.key.pub"), public);
}

#[test]
fn encrypt_needs_a_recipient() {
    let s = Sandbox::new();
    s.write("doc", "x");
    s.fails(2, &["encrypt", "doc"]);
    assert!(!s.exists("doc.age"));
}

#[test]
fn classic_age_recipients_are_refused() {
    let s = Sandbox::new();
    s.write("doc", "x");
    let message = s.fails(
        2,
        &[
            "encrypt",
            "doc",
            "-r",
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
        ],
    );
    assert!(message.contains("no es poscuántico"), "{message}");
}

#[test]
fn missing_input() {
    let s = Sandbox::with_key();
    let message = s.fails(1, &["encrypt", "no-existe", "-R", "ana.key.pub"]);
    assert!(message.contains("no-existe"));
}

#[test]
fn decrypt_cannot_guess_a_name_without_the_suffix() {
    let s = Sandbox::with_key();
    s.write("cifrado.bin", "x");
    s.fails(2, &["decrypt", "cifrado.bin", "-i", "ana.key"]);
}

#[test]
fn decrypt_with_a_signing_key() {
    let s = Sandbox::with_signing_key();
    s.write("x.age", "x");
    let message = s.fails(1, &["decrypt", "x.age", "-i", "firma.key"]);
    assert!(message.contains("firma"), "{message}");
}

#[test]
fn json_is_refused_when_data_goes_to_stdout() {
    let s = Sandbox::with_key();
    let value = s.json(2, &["encrypt", "-R", "ana.key.pub"]);
    assert_eq!(value["error"]["code"], "usage");
}

#[test]
fn json_on_success() {
    let s = Sandbox::with_key();
    s.write("doc", sample(1000));
    let value = s.json(0, &["encrypt", "doc", "-R", "ana.key.pub"]);
    assert_eq!(value["ok"], true);
    assert_eq!(value["output"], "doc.age");
    assert_eq!(value["bytes"], 1000);
    assert_eq!(value["recipients"], 1);
}

#[test]
fn quiet_prints_nothing() {
    let s = Sandbox::with_key();
    s.write("doc", "x");
    let out = s.ok(&["--quiet", "encrypt", "doc", "-R", "ana.key.pub"]);
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn ctrl_c_cancels_and_leaves_nothing_behind() {
    use std::time::Duration;
    let s = Sandbox::with_key();
    let before = s.files();
    let mut child = s
        .command(&["encrypt", "-R", "ana.key.pub", "-o", "grande.age"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&sample(3_000_000)).unwrap();

    // Se espera a que exista el temporal: a partir de ahí el proceso está cifrando.
    for _ in 0..200 {
        if s.files().iter().any(|f| f.ends_with(".partial")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(s.files().iter().any(|f| f.ends_with(".partial")));
    let sent = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    std::thread::sleep(Duration::from_millis(300));

    // La cancelación se atiende entre lotes, así que hay que darle algo más que leer.
    let _ = stdin.write_all(&sample(3_000_000));
    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(130));
    assert_eq!(s.files(), before);
}

/// Lanza `args` con la entrada estándar abierta pero sin más datos, espera a que el proceso
/// tenga un archivo de salida a medias y le envía `signals`. Devuelve el código de salida.
#[cfg(unix)]
fn interrupt_while_waiting_for_input(
    s: &Sandbox,
    args: &[&str],
    first_part: &[u8],
    signals: &[&str],
) -> (Option<i32>, std::time::Duration) {
    use std::time::{Duration, Instant};
    let mut child = s
        .command(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(first_part).unwrap();
    // Se espera a que exista el temporal y tenga contenido: el proceso está a medias.
    let started = Instant::now();
    loop {
        let partial = s
            .files()
            .into_iter()
            .find(|f| f.starts_with(".quantcrypt-") && f.ends_with(".partial"));
        if let Some(name) = partial
            && fs::metadata(s.path(&name)).map_or(0, |m| m.len()) > 0
        {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "sin temporal");
        std::thread::sleep(Duration::from_millis(20));
    }
    let first_signal = Instant::now();
    for signal in signals {
        let sent = Command::new("kill")
            .args([&format!("-{signal}"), &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        std::thread::sleep(Duration::from_millis(100));
    }
    // La entrada sigue abierta: no hay forma de que el proceso termine sin atender la señal.
    let deadline = Instant::now() + Duration::from_secs(8);
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("el proceso no terminó tras {signals:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let elapsed = first_signal.elapsed();
    drop(stdin);
    (code, elapsed)
}

#[cfg(unix)]
fn interrupted_run_leaves_nothing_behind(signals: &[&str], decrypt: bool) {
    let s = Sandbox::with_key();
    s.write("grande", sample(4_000_000));
    s.ok(&["encrypt", "grande", "-R", "ana.key.pub", "-o", "grande.age"]);
    let sealed = s.read("grande.age");
    let before = s.files();
    let (code, elapsed) = if decrypt {
        interrupt_while_waiting_for_input(
            &s,
            &["decrypt", "-i", "ana.key", "-o", "salida"],
            &sealed[..3_000_000],
            signals,
        )
    } else {
        interrupt_while_waiting_for_input(
            &s,
            &["encrypt", "-R", "ana.key.pub", "-o", "salida.age"],
            &sample(3_000_000),
            signals,
        )
    };
    assert_eq!(code, Some(130), "{signals:?}");
    assert_eq!(s.files(), before, "{signals:?}");
    // Con la entrada en silencio, la cancelación llega por la lectura, no por el plazo de
    // dos segundos que fuerza la salida si algo no responde.
    assert!(
        elapsed < std::time::Duration::from_millis(1800),
        "{signals:?}: tardó {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn every_termination_signal_removes_the_unfinished_output() {
    for decrypt in [false, true] {
        for signal in ["INT", "TERM", "HUP"] {
            interrupted_run_leaves_nothing_behind(&[signal], decrypt);
        }
    }
}

#[cfg(unix)]
#[test]
fn a_second_signal_removes_the_unfinished_output_immediately() {
    for decrypt in [false, true] {
        interrupted_run_leaves_nothing_behind(&["INT", "INT"], decrypt);
        interrupted_run_leaves_nothing_behind(&["TERM", "INT"], decrypt);
    }
}

#[cfg(unix)]
#[test]
fn an_interrupted_replacement_keeps_the_previous_file() {
    let s = Sandbox::with_key();
    s.write("grande", sample(4_000_000));
    s.ok(&["encrypt", "grande", "-R", "ana.key.pub", "-o", "grande.age"]);
    let sealed = s.read("grande.age");
    s.write("salida", "contenido anterior");
    let (code, _) = interrupt_while_waiting_for_input(
        &s,
        &["decrypt", "-i", "ana.key", "-o", "salida", "--force"],
        &sealed[..3_000_000],
        &["TERM"],
    );
    assert_eq!(code, Some(130));
    assert_eq!(s.read("salida"), b"contenido anterior");
    assert!(!s.files().iter().any(|f| f.starts_with(".quantcrypt-")));
}

// --- nombres de archivo ajenos, passphrases y límites --------------------------------------

#[cfg(unix)]
#[test]
fn control_characters_in_file_names_never_reach_the_terminal_unescaped() {
    use std::os::unix::ffi::OsStrExt;
    let s = Sandbox::with_key();
    let name = std::ffi::OsStr::from_bytes(b"raro\x1b]0;TITULO\x07\x1b[2J\rfin.age");
    fs::write(s.path("x").with_file_name(name), b"no es age").unwrap();
    let out = s
        .command(&["decrypt", "-i", "ana.key"])
        .arg(name)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("raro"), "{text}");
    for byte in text.bytes() {
        assert!(
            byte == b'\n' || !byte.is_ascii_control(),
            "byte de control {byte:#x} en {text:?}"
        );
    }
    assert!(text.contains("\\u{1b}"), "{text}");

    // También cuando el nombre sale en un mensaje de éxito.
    let out = s
        .command(&["encrypt", "-R", "ana.key.pub", "-o", "ok.age"])
        .arg(name)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    for byte in out.stderr {
        assert!(byte == b'\n' || !byte.is_ascii_control());
    }
}

#[test]
fn an_oversized_or_binary_passphrase_file_is_refused() {
    let s = Sandbox::new();
    s.write("enorme.txt", vec![b'a'; 5_000_000]);
    let message = s.fails(
        1,
        &["keygen", "-o", "k.key", "--passphrase-file", "enorme.txt"],
    );
    assert!(message.contains("demasiado grande"), "{message}");
    s.write("binario.txt", [0xff, 0xfe, 0x00, 0x80]);
    let message = s.fails(
        1,
        &["keygen", "-o", "k.key", "--passphrase-file", "binario.txt"],
    );
    assert!(message.contains("UTF-8"), "{message}");
    assert!(!s.exists("k.key"));
    // Una passphrase larga, pero razonable, sirve.
    s.write("larga.txt", format!("{}\n", "a".repeat(4000)));
    s.ok(&["keygen", "-o", "k.key", "--passphrase-file", "larga.txt"]);
    s.ok(&["key", "show", "k.key", "--passphrase-file", "larga.txt"]);
}

#[test]
fn decrypt_check_verifies_without_writing_anything() {
    let s = Sandbox::with_key();
    let data = sample(300_000);
    s.write("doc", &data);
    s.ok(&["encrypt", "-R", "ana.key.pub", "doc"]);
    let before = s.files();

    let output = s.ok(&["decrypt", "--check", "-i", "ana.key", "doc.age"]);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Correcto"));
    assert_eq!(s.files(), before, "no debe crear nada, ni temporales");
    let json = s.json(0, &["decrypt", "--check", "-i", "ana.key", "doc.age"]);
    assert_eq!(json["verified"], true);
    assert_eq!(json["bytes"], 300_000);

    // También desde la entrada estándar, y con un nombre que no acaba en .age.
    let sealed = fs::read(s.path("doc.age")).unwrap();
    let output = s.pipe(&["decrypt", "--check", "-i", "ana.key"], &sealed);
    assert_code(&output, 0);
    s.write("raro.bin", &sealed);
    s.ok(&["decrypt", "--check", "-i", "ana.key", "raro.bin"]);

    // Un byte cambiado en cualquier parte del payload se detecta, igual que al descifrar.
    let mut damaged = sealed.clone();
    let at = damaged.len() - 40_000;
    damaged[at] ^= 1;
    s.write("danado.age", &damaged);
    s.fails(3, &["decrypt", "--check", "-i", "ana.key", "danado.age"]);
    // Y una clave que no es la del archivo.
    s.ok(&["keygen", "-o", "otra.key", "--no-passphrase"]);
    s.fails(3, &["decrypt", "--check", "-i", "otra.key", "doc.age"]);
    assert!(!s.exists("doc") || fs::read(s.path("doc")).unwrap() == data);
    assert!(!s.exists("danado"));

    // No se combina con una salida.
    s.fails(
        2,
        &["decrypt", "--check", "-o", "x", "-i", "ana.key", "doc.age"],
    );
    s.fails(2, &["decrypt", "--check", "-f", "-i", "ana.key", "doc.age"]);
    assert!(!s.exists("x"));
}

#[cfg(unix)]
#[test]
fn a_passphrase_file_open_to_other_users_gets_a_warning() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new();
    s.write("pass.txt", "correcta caballo batería\n");
    let chmod = |mode| {
        fs::set_permissions(s.path("pass.txt"), fs::Permissions::from_mode(mode)).unwrap();
    };
    let args = |n: &'static str| ["keygen", "-o", n, "--passphrase-file", "pass.txt"];

    chmod(0o644);
    let output = s.run(&args("a.key"));
    assert_code(&output, 0);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("pass.txt") && stderr.contains("644"),
        "{stderr}"
    );
    assert!(stderr.contains("chmod 600"), "{stderr}");
    // El aviso no se mezcla con los datos de la salida estándar.
    assert!(!String::from_utf8_lossy(&output.stdout).contains("chmod"));

    // También al abrir una clave que ya existe.
    let output = s.run(&["key", "show", "a.key", "--passphrase-file", "pass.txt"]);
    assert_code(&output, 0);
    assert!(String::from_utf8_lossy(&output.stderr).contains("chmod 600"));

    // Con el modo correcto, o con --quiet, no hay aviso. El resto de la salida no cambia.
    chmod(0o600);
    let output = s.run(&args("b.key"));
    assert_code(&output, 0);
    assert!(
        !String::from_utf8(output.stderr)
            .unwrap()
            .contains("Restríngelo")
    );
    chmod(0o666);
    let mut quiet = vec!["--quiet"];
    quiet.extend(args("c.key"));
    let output = s.run(&quiet);
    assert_code(&output, 0);
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Con --json, el aviso va a stderr y stdout sigue siendo JSON válido.
    let mut json = vec!["--json"];
    json.extend(args("d.key"));
    let output = s.run(&json);
    assert_code(&output, 0);
    assert!(String::from_utf8_lossy(&output.stderr).contains("chmod 600"));
    serde_json::from_slice::<Value>(&output.stdout).unwrap();
}

#[test]
fn the_thread_count_is_bounded() {
    let s = Sandbox::with_key();
    s.write("doc", sample(100_000));
    for bad in ["0", "33", "1000000", "-1", "muchos"] {
        s.fails(
            2,
            &["encrypt", "doc", "-R", "ana.key.pub", "--threads", bad],
        );
    }
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub", "--threads", "32"]);
    s.ok(&[
        "decrypt",
        "doc.age",
        "-i",
        "ana.key",
        "-o",
        "doc2",
        "--threads",
        "32",
    ]);
    assert_eq!(s.read("doc2"), sample(100_000));
}

// --- sign / verify ---------------------------------------------------------------------------

#[test]
fn sign_and_verify_with_default_names() {
    let s = Sandbox::with_signing_key();
    s.write("contrato.pdf", sample(700_000));
    s.ok(&["sign", "contrato.pdf", "-k", "firma.key"]);
    let value = s.json(0, &["verify", "contrato.pdf", "-p", "firma.key.pub"]);
    assert_eq!(value["valid"], true);
    assert_eq!(value["algorithm"], "ml-dsa-65");
    assert_eq!(value["legacy"], false);
}

#[test]
fn sign_with_a_protected_key() {
    let s = Sandbox::new();
    s.ok(&[
        "keygen",
        "--sign",
        "-o",
        "f.key",
        "--passphrase-file",
        "pass.txt",
    ]);
    s.write("doc", "x");
    s.fails(6, &["sign", "doc", "-k", "f.key"]);
    s.fails(
        6,
        &[
            "sign",
            "doc",
            "-k",
            "f.key",
            "--passphrase-file",
            "wrong.txt",
        ],
    );
    assert!(!s.exists("doc.qsig"));
    s.ok(&[
        "sign",
        "doc",
        "-k",
        "f.key",
        "--passphrase-file",
        "pass.txt",
    ]);
}

#[test]
fn a_modified_file_fails_verification() {
    let s = Sandbox::with_signing_key();
    s.write("doc", "original");
    s.ok(&["sign", "doc", "-k", "firma.key"]);
    s.write("doc", "origina1");
    let value = s.json(4, &["verify", "doc", "-p", "firma.key.pub"]);
    assert_eq!(value["error"]["code"], "invalid_signature");
}

#[test]
fn a_signature_from_another_key_fails_verification() {
    let s = Sandbox::with_signing_key();
    s.ok(&["keygen", "--sign", "-o", "otra.key", "--no-passphrase"]);
    s.write("doc", "x");
    s.ok(&["sign", "doc", "-k", "otra.key"]);
    s.fails(4, &["verify", "doc", "-p", "firma.key.pub"]);
}

#[test]
fn sign_stdin() {
    let s = Sandbox::with_signing_key();
    assert_code(
        &s.pipe(&["sign", "-k", "firma.key", "-o", "s.qsig"], b"datos"),
        0,
    );
    assert_code(
        &s.pipe(&["verify", "-p", "firma.key.pub", "-s", "s.qsig"], b"datos"),
        0,
    );
    assert_code(
        &s.pipe(&["verify", "-p", "firma.key.pub", "-s", "s.qsig"], b"Datos"),
        4,
    );
}

#[test]
fn sign_stdin_needs_an_output() {
    let s = Sandbox::with_signing_key();
    s.fails(2, &["sign", "-k", "firma.key"]);
}

#[test]
fn a_signature_is_never_written_over_the_signed_file_or_the_key() {
    let s = Sandbox::with_signing_key();
    s.write("doc", "valioso");
    s.fails(
        2,
        &["sign", "doc", "-k", "firma.key", "-o", "doc", "--force"],
    );
    assert_eq!(s.read("doc"), b"valioso");
    let secret = s.read("firma.key");
    s.fails(
        2,
        &[
            "sign",
            "doc",
            "-k",
            "firma.key",
            "-o",
            "firma.key",
            "--force",
        ],
    );
    assert_eq!(s.read("firma.key"), secret);
}

#[test]
fn an_existing_signature_is_not_replaced() {
    let s = Sandbox::with_signing_key();
    s.write("doc", "x");
    s.write("doc.qsig", "ocupado");
    s.fails(5, &["sign", "doc", "-k", "firma.key"]);
    assert_eq!(s.read("doc.qsig"), b"ocupado");
}

#[test]
fn sign_with_an_encryption_key() {
    let s = Sandbox::with_key();
    s.write("doc", "x");
    s.fails(1, &["sign", "doc", "-k", "ana.key"]);
}

#[test]
fn verify_with_a_garbage_signature_file() {
    let s = Sandbox::with_signing_key();
    s.write("doc", "x");
    s.write("doc.qsig", "esto no es una firma");
    s.fails(1, &["verify", "doc", "-p", "firma.key.pub"]);
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/v1")
}

#[test]
fn verify_a_signature_made_by_quantcrypt_1() {
    let s = Sandbox::new();
    let v1 = fixtures();
    for level in ["44", "65", "87"] {
        let message = v1.join("signatures/message.bin");
        let signature = v1.join(format!("signatures/mldsa{level}.sig"));
        let key = v1.join(format!("keys/mldsa{level}.pub.qc"));
        let value = s.json(
            0,
            &[
                "verify",
                message.to_str().unwrap(),
                "-p",
                key.to_str().unwrap(),
                "-s",
                signature.to_str().unwrap(),
                "--legacy",
            ],
        );
        assert_eq!(value["legacy"], true);
        assert_eq!(value["algorithm"], format!("ml-dsa-{level}"));
    }
}

#[test]
fn an_old_signature_is_only_accepted_when_asked_for() {
    let s = Sandbox::new();
    let v1 = fixtures();
    let message = v1.join("signatures/message.bin");
    let signature = v1.join("signatures/mldsa65.sig");
    let key = v1.join("keys/mldsa65.pub.qc");
    let stderr = s.fails(
        1,
        &[
            "verify",
            message.to_str().unwrap(),
            "-p",
            key.to_str().unwrap(),
            "-s",
            signature.to_str().unwrap(),
        ],
    );
    assert!(stderr.contains("--legacy"), "{stderr}");
}

#[test]
fn a_wrong_old_signature() {
    let s = Sandbox::new();
    let v1 = fixtures();
    s.write("otro", "no es el mensaje firmado");
    let signature = v1.join("signatures/mldsa65.sig");
    let key = v1.join("keys/mldsa65.pub.qc");
    s.fails(
        4,
        &[
            "verify",
            "otro",
            "--legacy",
            "-p",
            key.to_str().unwrap(),
            "-s",
            signature.to_str().unwrap(),
        ],
    );
}

// --- migrate ---------------------------------------------------------------------------------

/// Una fila del manifiesto del corpus v1.
struct Case {
    label: String,
    kem: Option<String>,
    context: String,
    chunk: String,
    kdf: String,
    plaintext_len: u64,
}

fn corpus() -> Vec<Case> {
    let table = fs::read_to_string(fixtures().join("manifest.tsv")).unwrap();
    table
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            Case {
                label: f[0].into(),
                kem: (f[1] == "kem").then(|| f[2].into()),
                context: f[3].into(),
                chunk: f[4].into(),
                kdf: f[5].into(),
                plaintext_len: f[7].parse().unwrap(),
            }
        })
        .collect()
}

/// Copia un caso del corpus al sandbox y devuelve los argumentos con los que se descifra.
fn stage(s: &Sandbox, case: &Case) -> Vec<String> {
    let v1 = fixtures();
    fs::copy(
        v1.join(format!("files/{}.kptn", case.label)),
        s.path("viejo.kptn"),
    )
    .unwrap();
    let mut args: Vec<String> = ["migrate", "viejo.kptn", "-R", "ana.key.pub"]
        .map(String::from)
        .into();
    match &case.kem {
        Some(kem) => {
            fs::copy(v1.join(format!("keys/{kem}.sec.qc")), s.path("vieja.qc")).unwrap();
            args.extend(["--old-key".into(), "vieja.qc".into()]);
            if case.kdf != "default" && case.kdf != "-" {
                args.extend(["--kdf".into(), case.kdf.clone()]);
            }
        }
        None => {
            let hex = fs::read_to_string(v1.join("keys/symmetric.hex")).unwrap();
            let hex = hex.trim();
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            s.write("vieja.bin", bytes);
            args.extend(["--old-symmetric-key".into(), "vieja.bin".into()]);
        }
    }
    let default_context = if case.kem.is_some() {
        "7175616e746372797074"
    } else {
        ""
    };
    if case.context != default_context {
        args.extend(["--context".into(), case.context.clone()]);
    }
    if case.chunk != "auto" {
        args.extend(["--chunk-size".into(), case.chunk.clone()]);
    }
    args
}

fn refs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

fn symmetric_case() -> Case {
    corpus()
        .into_iter()
        .find(|c| {
            c.kem.is_none() && c.context.is_empty() && c.chunk == "auto" && c.plaintext_len > 1000
        })
        .unwrap()
}

#[test]
fn migrate_a_symmetric_file() {
    let s = Sandbox::with_key();
    let case = symmetric_case();
    let args = stage(&s, &case);
    let source = s.read("viejo.kptn");
    s.ok(&refs(&args));
    assert_eq!(s.read("viejo.kptn"), source, "el origen no se toca");
    s.ok(&["decrypt", "viejo.age", "-i", "ana.key", "-o", "plano"]);
    assert_eq!(s.read("plano").len() as u64, case.plaintext_len);
}

#[test]
fn migrate_a_public_key_file() {
    let s = Sandbox::with_key();
    let case = corpus()
        .into_iter()
        .find(|c| c.kem.is_some() && c.kdf != "default" && c.kdf != "-")
        .unwrap();
    let args = stage(&s, &case);
    let value = { s.json(0, &refs(&args)) };
    assert_eq!(value["bytes"], case.plaintext_len);
    s.ok(&["decrypt", "viejo.age", "-i", "ana.key", "-o", "plano"]);
    assert_eq!(s.read("plano").len() as u64, case.plaintext_len);
}

#[test]
fn migrate_with_custom_context_and_chunk_size() {
    for wanted in [
        |c: &Case| c.kem.is_none() && !c.context.is_empty(),
        |c: &Case| c.kem.is_none() && c.chunk != "auto",
    ] {
        let s = Sandbox::with_key();
        let case = corpus().into_iter().find(wanted).unwrap();
        let args = stage(&s, &case);
        s.ok(&refs(&args));
    }
}

#[test]
fn migrate_with_the_wrong_key_leaves_nothing() {
    let s = Sandbox::with_key();
    let args = stage(&s, &symmetric_case());
    s.write("vieja.bin", [7u8; 64]);
    let before = s.files();
    let message = s.fails(3, &refs(&args));
    assert!(message.contains("--context"), "{message}");
    assert_eq!(s.files(), before);
}

#[test]
fn migrate_does_not_replace_an_existing_file() {
    let s = Sandbox::with_key();
    let args = stage(&s, &symmetric_case());
    s.write("viejo.age", "ocupado");
    s.fails(5, &refs(&args));
    assert_eq!(s.read("viejo.age"), b"ocupado");
}

#[test]
fn migrate_cannot_write_over_its_source() {
    let s = Sandbox::with_key();
    let mut args = stage(&s, &symmetric_case());
    args.extend(["-o", "viejo.kptn", "--force"].map(String::from));
    let source = s.read("viejo.kptn");
    s.fails(1, &refs(&args));
    assert_eq!(s.read("viejo.kptn"), source);
}

#[test]
fn migrate_needs_an_old_key() {
    let s = Sandbox::with_key();
    s.write("viejo.kptn", "x");
    s.fails(2, &["migrate", "viejo.kptn", "-R", "ana.key.pub"]);
}

#[test]
fn decrypting_an_old_file_suggests_migrate() {
    let s = Sandbox::with_key();
    stage(&s, &symmetric_case());
    let message = s.fails(3, &["decrypt", "viejo.kptn", "-i", "ana.key", "-o", "out"]);
    assert!(message.contains("quantcrypt migrate"), "{message}");
}

// --- inspect ---------------------------------------------------------------------------------

#[test]
fn inspect_each_kind_of_file() {
    let s = Sandbox::with_key();
    s.ok(&["keygen", "--sign", "-o", "firma.key", "--no-passphrase"]);
    s.write("doc", "x");
    s.ok(&["encrypt", "doc", "-R", "ana.key.pub"]);
    s.ok(&["sign", "doc", "-k", "firma.key"]);
    s.ok(&["key", "export", "ana.key", "-o", "ana.txt"]);
    stage(&s, &symmetric_case());
    fs::copy(
        fixtures().join("keys/mlkem768.pub.qc"),
        s.path("vieja.pub.qc"),
    )
    .unwrap();
    for (file, kind) in [
        ("doc.age", "age"),
        ("ana.key", "secret-key"),
        ("ana.key.pub", "recipient"),
        ("ana.txt", "age-identity"),
        ("firma.key.pub", "verifying-key"),
        ("doc.qsig", "signature"),
        ("viejo.kptn", "legacy-encrypted"),
        ("vieja.pub.qc", "legacy-key"),
        ("doc", "unknown"),
    ] {
        assert_eq!(s.json(0, &["inspect", file])["kind"], kind, "{file}");
    }
}

#[test]
fn inspect_never_prints_secrets() {
    let s = Sandbox::with_key();
    s.ok(&["key", "export", "ana.key", "-o", "ana.txt"]);
    let text = String::from_utf8(s.read("ana.txt")).unwrap();
    let secret = text.lines().last().unwrap();
    for args in [
        &["inspect", "ana.txt"][..],
        &["--json", "inspect", "ana.txt"],
    ] {
        let out = s.ok(args);
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&secret[20..50]));
    }
}

#[test]
fn inspect_a_missing_file() {
    let s = Sandbox::new();
    s.fails(1, &["inspect", "no-esta"]);
}

// --- tuberías con nombre ---------------------------------------------------------------------

#[cfg(unix)]
fn mkfifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

/// Como [`Sandbox::run`], pero un proceso que se queda esperando es un fallo, no un test que
/// no termina nunca.
#[cfg(unix)]
#[track_caller]
fn finishes(s: &Sandbox, args: &[&str]) -> Output {
    let mut child = s
        .command(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("se queda esperando: {args:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

/// Una tubería con nombre a la que se escribe `contents` una sola vez.
#[cfg(unix)]
fn fed_fifo(s: &Sandbox, name: &str, contents: Vec<u8>) {
    let path = s.path(name);
    mkfifo(&path);
    // No se espera al hilo: si nadie llegara a leer, el test ya habrá fallado.
    std::thread::spawn(move || {
        let _ = fs::write(path, contents);
    });
}

// Con una clave protegida, entre las comprobaciones previas y la lectura pasa tiempo de sobra
// para que quien escribe haya terminado: abrir la entrada dos veces no volvería.
#[cfg(unix)]
#[test]
fn a_named_pipe_is_read_only_once() {
    let s = Sandbox::new();
    s.ok(&["keygen", "-o", "ana.key", "--passphrase-file", "pass.txt"]);
    s.write("plano", b"hola\n");
    let pass = ["--passphrase-file", "pass.txt"];

    fed_fifo(&s, "entrada", b"hola\n".to_vec());
    let output = finishes(
        &s,
        &["encrypt", "entrada", "-R", "ana.key.pub", "-o", "p.age"],
    );
    assert_code(&output, 0);
    let sealed = s.read("p.age");

    fed_fifo(&s, "t1", sealed.clone());
    let args = ["decrypt", "t1", "-i", "ana.key", "-o", "salida"];
    assert_code(&finishes(&s, &[&args[..], &pass[..]].concat()), 0);
    assert_eq!(s.read("salida"), b"hola\n");

    fed_fifo(&s, "t2", sealed.clone());
    let args = ["decrypt", "t2", "-i", "ana.key", "--check"];
    assert_code(&finishes(&s, &[&args[..], &pass[..]].concat()), 0);

    fed_fifo(&s, "t3", sealed);
    let args = ["decrypt", "t3", "-i", "ana.key", "-o", "-"];
    let output = finishes(&s, &[&args[..], &pass[..]].concat());
    assert_code(&output, 0);
    assert_eq!(output.stdout, b"hola\n");

    // Lo que no es age se rechaza sin volver a abrir la tubería para identificarlo.
    fed_fifo(&s, "t4", b"esto no es age\n".to_vec());
    let args = ["decrypt", "t4", "-i", "ana.key", "-o", "nada"];
    assert_code(&finishes(&s, &[&args[..], &pass[..]].concat()), 3);
    assert!(!s.exists("nada"));
}

// Comprobar si la salida es la entrada no puede abrir una tubería que nadie alimenta.
#[cfg(unix)]
#[test]
fn a_named_pipe_as_output_is_refused_without_waiting() {
    let s = Sandbox::with_key();
    s.write("plano", b"hola\n");
    s.ok(&["encrypt", "plano", "-R", "ana.key.pub"]);
    s.ok(&["keygen", "--sign", "-o", "firma.key", "--no-passphrase"]);
    mkfifo(&s.path("tubo"));
    let commands: [&[&str]; 3] = [
        &["encrypt", "plano", "-R", "ana.key.pub", "-o", "tubo"],
        &["decrypt", "plano.age", "-i", "ana.key", "-o", "tubo"],
        &["sign", "plano", "-k", "firma.key", "-o", "tubo"],
    ];
    for args in commands {
        assert_code(&finishes(&s, args), 5);
        let forced = [args, &["--force"][..]].concat();
        assert_code(&finishes(&s, &forced), 1);
    }
    assert!(!fs::symlink_metadata(s.path("tubo")).unwrap().is_file());
}

// --- límites de archivos de entrada ----------------------------------------------------------

#[test]
fn a_recipients_file_can_hold_the_maximum_number_of_recipients() {
    let s = Sandbox::with_key();
    s.write("plano", b"hola\n");
    let line = String::from_utf8(s.read("ana.key.pub")).unwrap();
    s.write("max.pub", format!("# equipo\n{}", line.repeat(64)));
    s.ok(&["encrypt", "plano", "-R", "max.pub", "-o", "p.age"]);
    s.ok(&["decrypt", "p.age", "-i", "ana.key", "--check"]);

    s.write("demasiados.pub", line.repeat(65));
    let error = s.fails(
        2,
        &["encrypt", "plano", "-R", "demasiados.pub", "-o", "q.age"],
    );
    assert!(error.contains("64"), "{error}");

    s.write("enorme.pub", "#\n".repeat(200_000));
    let error = s.fails(1, &["encrypt", "plano", "-R", "enorme.pub", "-o", "q.age"]);
    assert!(error.contains("destinatarios"), "{error}");
    assert!(!s.exists("q.age"));
}

#[test]
fn commands_that_write_keys_do_not_take_a_dash() {
    let s = Sandbox::with_key();
    let before = s.files();
    s.fails(2, &["keygen", "-o", "-", "--no-passphrase"]);
    s.fails(2, &["key", "export", "ana.key", "-o", "-"]);
    assert_eq!(s.files(), before);
}

#[test]
fn a_byte_order_mark_is_not_part_of_the_passphrase() {
    let s = Sandbox::new();
    s.write("marca.txt", format!("\u{feff}{PASS}\r\n"));
    s.ok(&["keygen", "-o", "ana.key", "--passphrase-file", "marca.txt"]);
    s.ok(&["key", "show", "ana.key", "--passphrase-file", "pass.txt"]);
    s.ok(&["key", "show", "ana.key", "--passphrase-file", "marca.txt"]);
}

#[cfg(unix)]
#[test]
fn an_unprotected_key_open_to_other_users_gets_a_warning() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::with_key();
    s.write("plano", b"hola\n");
    s.ok(&["encrypt", "plano", "-R", "ana.key.pub"]);
    let check = ["decrypt", "plano.age", "-i", "ana.key", "--check"];

    let quiet_run = s.ok(&check);
    assert!(!String::from_utf8_lossy(&quiet_run.stderr).contains("chmod"));

    fs::set_permissions(s.path("ana.key"), fs::Permissions::from_mode(0o644)).unwrap();
    let warned = s.ok(&check);
    assert!(String::from_utf8_lossy(&warned.stderr).contains("chmod 600"));
    let silent = s.ok(&[
        "--quiet",
        "decrypt",
        "plano.age",
        "-i",
        "ana.key",
        "--check",
    ]);
    assert!(silent.stderr.is_empty());
}
