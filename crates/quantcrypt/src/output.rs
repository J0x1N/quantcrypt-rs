//! Escritura atómica: se escribe en un temporal junto al destino y se renombra al final.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use tempfile::NamedTempFile;

use crate::Error;

/// Qué hacer si el archivo de salida ya existe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Overwrite {
    /// Fallar con [`Error::OutputExists`].
    #[default]
    Deny,
    /// Reemplazarlo, de forma atómica y solo si la operación termina bien.
    Allow,
}

/// Temporales que existen ahora mismo. Permite borrarlos desde un manejador de señales,
/// que no ejecuta los destructores de los hilos que están escribiendo.
static PENDING: Mutex<Vec<(u64, PathBuf)>> = Mutex::new(Vec::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn pending() -> std::sync::MutexGuard<'static, Vec<(u64, PathBuf)>> {
    // Un pánico con el cerrojo tomado no invalida una lista de rutas.
    PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Borra todos los archivos de salida a medio escribir de este proceso.
///
/// Está pensada para un manejador de señales (SIGTERM, SIGHUP, un segundo Ctrl-C) que va a
/// terminar el proceso sin que los hilos de trabajo puedan limpiar. Sin esta llamada, esos
/// temporales —que pueden contener plaintext ya descifrado— se quedarían en el disco.
///
/// No puede cubrir SIGKILL, un corte de corriente ni un fallo del sistema: en esos casos
/// quedan archivos `.quantcrypt-*.partial` que hay que borrar a mano.
pub fn remove_unfinished_outputs() {
    for (_, path) in pending().drain(..) {
        // Es el último recurso: si no se puede borrar, no hay nada más que hacer.
        let _ = fs::remove_file(path);
    }
}

/// Anotación en [`PENDING`], que se retira al terminar o soltar el archivo.
struct Registration(u64);

impl Registration {
    fn new(path: &Path) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        pending().push((id, path.to_owned()));
        Self(id)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        pending().retain(|(id, _)| *id != self.0);
    }
}

/// Un archivo de salida que no existe en su destino hasta que se llama a [`Self::commit`].
/// Si se suelta antes, el temporal se borra.
pub(crate) struct AtomicFile {
    temporary: NamedTempFile,
    destination: PathBuf,
    inputs: Vec<PathBuf>,
    overwrite: Overwrite,
    /// Va el último: se retira de la lista cuando el temporal ya se ha borrado o renombrado.
    _registration: Registration,
}

impl AtomicFile {
    pub(crate) fn create(
        destination: &Path,
        inputs: &[&Path],
        overwrite: Overwrite,
    ) -> Result<Self, Error> {
        check(destination, inputs.iter().copied(), overwrite)?;
        let temporary = tempfile::Builder::new()
            .prefix(".quantcrypt-")
            .suffix(".partial")
            .tempfile_in(parent(destination))?;
        let registration = Registration::new(temporary.path());
        Ok(Self {
            temporary,
            destination: destination.to_owned(),
            inputs: inputs.iter().map(|p| p.to_path_buf()).collect(),
            overwrite,
            _registration: registration,
        })
    }

    /// Deja el temporal accesible solo para el usuario actual. Debe llamarse antes de escribir
    /// nada: el renombrado final conserva los permisos.
    pub(crate) fn restrict_to_owner(&self) -> crate::FileProtection {
        crate::private_file::restrict_to_owner(self.temporary.path())
    }

    pub(crate) fn file(&mut self) -> &mut File {
        self.temporary.as_file_mut()
    }

    pub(crate) fn commit(self) -> Result<(), Error> {
        self.temporary.as_file().sync_all()?;
        // El destino puede haber cambiado mientras se trabajaba.
        check(
            &self.destination,
            self.inputs.iter().map(PathBuf::as_path),
            self.overwrite,
        )?;
        match self.overwrite {
            Overwrite::Allow => {
                self.temporary
                    .persist(&self.destination)
                    .map_err(|e| e.error)?;
            }
            Overwrite::Deny => {
                self.temporary
                    .persist_noclobber(&self.destination)
                    .map_err(|e| {
                        if e.error.kind() == io::ErrorKind::AlreadyExists {
                            Error::OutputExists
                        } else {
                            Error::Io(e.error)
                        }
                    })?;
            }
        }
        // Hasta que el directorio no está en disco, tras un corte de corriente puede no
        // aparecer el archivo aunque su contenido ya esté escrito.
        sync_directory(parent(&self.destination));
        Ok(())
    }
}

/// Pide al sistema que escriba en disco la entrada de directorio recién creada o renombrada.
///
/// Es un esfuerzo: si el sistema de archivos no lo admite (algunos de red), el archivo ya
/// está en su sitio y no hay nada útil que hacer con el error. En Windows no hay forma de
/// hacerlo sin `unsafe`: allí el renombrado es atómico, pero su persistencia tras un corte
/// de corriente depende del sistema.
#[cfg(unix)]
pub(crate) fn sync_directory(directory: &Path) -> bool {
    File::open(directory).and_then(|d| d.sync_all()).is_ok()
}

#[cfg(not(unix))]
pub(crate) fn sync_directory(_directory: &Path) -> bool {
    false
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn check<'a>(
    destination: &Path,
    inputs: impl Iterator<Item = &'a Path>,
    overwrite: Overwrite,
) -> Result<(), Error> {
    let found = match fs::symlink_metadata(destination) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::Io(e)),
        Ok(found) => found,
    };
    for input in inputs {
        if same_regular_file(input, destination) {
            return Err(Error::OutputIsInput);
        }
    }
    if overwrite == Overwrite::Deny {
        return Err(Error::OutputExists);
    }
    if !found.is_file() && !found.is_symlink() {
        return Err(Error::OutputNotAFile);
    }
    Ok(())
}

/// `true` si las dos rutas son el mismo archivo normal.
///
/// Comparar exige abrir ambas, y abrir una tubería con nombre bloquea hasta que alguien
/// escriba en ella: por eso solo se abren archivos normales. Un enlace roto no lo es.
fn same_regular_file(a: &Path, b: &Path) -> bool {
    let regular = |path: &Path| fs::metadata(path).is_ok_and(|m| m.is_file());
    regular(a) && regular(b) && same_file::is_same_file(a, b).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_directory_is_synced_after_a_commit_and_the_helper_reports_failure() {
        let dir = tempfile::tempdir().unwrap();
        assert!(sync_directory(dir.path()));
        assert!(!sync_directory(&dir.path().join("no existe")));

        // Con un destino relativo, el directorio es el actual.
        assert_eq!(parent(Path::new("salida.age")), Path::new("."));
        assert!(sync_directory(Path::new(".")));

        let destination = dir.path().join("salida");
        let mut file = AtomicFile::create(&destination, &[], Overwrite::Deny).unwrap();
        io::Write::write_all(file.file(), b"datos").unwrap();
        file.commit().unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"datos");
    }

    #[test]
    fn a_failing_directory_sync_never_turns_a_finished_write_into_an_error() {
        // En plataformas sin sincronización de directorio `sync_directory` devuelve
        // `false`; el resultado de `commit` no depende de ello.
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("salida");
        let mut file = AtomicFile::create(&destination, &[], Overwrite::Deny).unwrap();
        io::Write::write_all(file.file(), b"x").unwrap();
        assert!(file.commit().is_ok());
    }
}
