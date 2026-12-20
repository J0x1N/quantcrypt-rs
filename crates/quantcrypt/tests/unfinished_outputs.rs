//! `remove_unfinished_outputs` borra los temporales de este proceso.
//!
//! Va en su propio archivo porque actúa sobre todo el proceso: si compartiera binario con
//! otros tests, borraría los temporales de los que se ejecutan a la vez.

use std::fs;
use std::ops::ControlFlow;

use quantcrypt::{Encryptor, Identity, Overwrite};

// Un solo test: dos en paralelo se borrarían los temporales entre sí.
#[test]
fn removing_unfinished_outputs_deletes_only_what_is_unfinished() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("datos");
    fs::write(&input, vec![7u8; 3_000_000]).unwrap();
    let output = dir.path().join("datos.age");
    let identity = Identity::generate();

    let mut calls = 0;
    let result = Encryptor::new(vec![identity.recipient()]).encrypt_file(
        &input,
        &output,
        Overwrite::Deny,
        |_| {
            calls += 1;
            if calls == 1 {
                // Aquí el temporal ya existe y tiene contenido.
                let names: Vec<_> = fs::read_dir(dir.path())
                    .unwrap()
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect();
                assert!(names.iter().any(|n| n.starts_with(".quantcrypt-")));
                quantcrypt::remove_unfinished_outputs();
                // En Windows, un archivo borrado que sigue abierto aparece en el directorio
                // hasta que se cierra: la comprobación definitiva es la del final.
                #[cfg(unix)]
                assert!(!fs::read_dir(dir.path()).unwrap().any(|e| {
                    e.unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".quantcrypt-")
                }));
            }
            ControlFlow::Continue(())
        },
    );

    // Quien llama a la función va a terminar el proceso; si en cambio la operación sigue,
    // no debe presentar como terminado un archivo que ya no existe.
    assert!(result.is_err());
    assert!(!output.exists());
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(leftovers, ["datos"]);

    // Un archivo terminado ya no es un temporal.
    fs::write(&input, b"hola").unwrap();
    Encryptor::new(vec![identity.recipient()])
        .encrypt_file(&input, &output, Overwrite::Deny, |_| {
            ControlFlow::Continue(())
        })
        .unwrap();
    quantcrypt::remove_unfinished_outputs();
    assert!(output.exists(), "un archivo terminado no es un temporal");
}
