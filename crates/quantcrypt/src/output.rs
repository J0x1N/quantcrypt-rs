//! Escritura atómica: se escribe en un temporal junto al destino y se renombra al final.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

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

/// Un archivo de salida que no existe en su destino hasta que se llama a [`Self::commit`].
/// Si se suelta antes, el temporal se borra.
pub(crate) struct AtomicFile {
    temporary: NamedTempFile,
    destination: PathBuf,
    inputs: Vec<PathBuf>,
    overwrite: Overwrite,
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
        Ok(Self {
            temporary,
            destination: destination.to_owned(),
            inputs: inputs.iter().map(|p| p.to_path_buf()).collect(),
            overwrite,
        })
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
        Ok(())
    }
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
        // Un enlace roto no es la entrada; `is_same_file` fallaría al resolverlo.
        if same_file::is_same_file(input, destination).unwrap_or(false) {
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
