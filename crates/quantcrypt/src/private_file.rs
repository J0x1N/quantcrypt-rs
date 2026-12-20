//! Permisos de los archivos con secretos: legibles solo por quien los crea.
//!
//! - **Unix**: los temporales de [`crate::output`] se crean con modo 0600 y el renombrado lo
//!   conserva. No hace falta nada más.
//! - **Windows**: un archivo nuevo hereda la ACL de su carpeta, que casi siempre incluye a
//!   otros grupos (`Users`, `Authenticated Users`). Aquí se sustituye por una ACL con una sola
//!   entrada, el usuario actual, usando las herramientas del propio sistema (`icacls.exe` y
//!   `whoami.exe`, desde `%SystemRoot%\System32`). No requiere `unsafe` ni dependencias.
//!
//! Si no se puede aplicar, el archivo se guarda igualmente y el resultado es
//! [`FileProtection::Inherited`], para que el llamante lo avise. No hacerlo fallar es
//! deliberado: una clave que no se puede guardar es peor que una guardada con los permisos de
//! su carpeta, que es el comportamiento anterior y está documentado.

use std::ffi::OsString;
use std::path::Path;

/// Con qué permisos ha quedado un archivo con secretos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileProtection {
    /// Solo el usuario actual puede leerlo.
    OwnerOnly,
    /// Hereda los permisos de su carpeta: pueden poder leerlo otros usuarios.
    Inherited,
}

/// Restringe `path` al usuario actual, si el sistema operativo lo permite.
pub(crate) fn restrict_to_owner(path: &Path) -> FileProtection {
    #[cfg(unix)]
    {
        let _ = path;
        FileProtection::OwnerOnly
    }
    #[cfg(windows)]
    {
        match windows::restrict(path) {
            Ok(()) => FileProtection::OwnerOnly,
            Err(_) => FileProtection::Inherited,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        FileProtection::Inherited
    }
}

/// ¿Tiene `text` la forma de un SID de Windows (`S-1-5-21-…`)? Solo dígitos y guiones, para
/// poder pasarlo a `icacls` sin que se interprete como otra cosa.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn is_sid(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let all_numbers = rest.len() <= 200
        && parts.all(|part| {
            !part.is_empty() && part.len() <= 20 && part.bytes().all(|b| b.is_ascii_digit())
        });
    // `S-1-<autoridad>` y al menos un subautoridad.
    all_numbers && rest.contains('-')
}

/// Extrae el SID de la salida de `whoami /user /fo csv /nh`, que tiene la forma
/// `"DOMINIO\usuario","S-1-5-21-…"`. Rechaza cualquier otra cosa.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn sid_from_whoami(output: &str) -> Option<String> {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    let last = line.rsplit(',').next()?.trim();
    let sid = last.strip_prefix('"')?.strip_suffix('"')?;
    is_sid(sid).then(|| sid.to_owned())
}

/// Argumentos de `icacls` para dejar `path` con una sola entrada: `sid` con control total, sin
/// herencia. El `*` delante del SID indica que es un SID y no un nombre.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn icacls_args(path: &Path, sid: &str) -> Vec<OsString> {
    debug_assert!(is_sid(sid));
    vec![
        path.as_os_str().to_owned(),
        "/inheritance:r".into(),
        "/grant:r".into(),
        format!("*{sid}:(F)").into(),
    ]
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    use super::{icacls_args, sid_from_whoami};

    fn system_tool(name: &str) -> io::Result<PathBuf> {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("windir"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SystemRoot no definido"))?;
        Ok(PathBuf::from(root).join("System32").join(name))
    }

    /// El SID no cambia durante la ejecución: se consulta una vez.
    fn current_sid() -> Result<&'static str, io::Error> {
        static SID: OnceLock<Option<String>> = OnceLock::new();
        SID.get_or_init(|| {
            let output = Command::new(system_tool("whoami.exe").ok()?)
                .args(["/user", "/fo", "csv", "/nh"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            sid_from_whoami(&String::from_utf8_lossy(&output.stdout))
        })
        .as_deref()
        .ok_or_else(|| io::Error::other("no se pudo obtener el SID del usuario"))
    }

    pub(super) fn restrict(path: &Path) -> io::Result<()> {
        let sid = current_sid()?;
        // `icacls` interpreta lo que empieza por `/` como opción: se le da siempre una ruta
        // absoluta con letra de unidad o `\\servidor\recurso`.
        let path = std::path::absolute(path)?;
        let status = Command::new(system_tool("icacls.exe")?)
            .args(icacls_args(&path, sid))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("icacls ha fallado"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_well_formed_sids_are_accepted() {
        assert!(is_sid("S-1-5-21-1004336348-1177238915-682003330-512"));
        assert!(is_sid("S-1-5-18"));
        for bad in [
            "",
            "S-1-5",
            "S-1-",
            "S-2-5-18",
            "s-1-5-18",
            "S-1-5-18-",
            "S-1-5--18",
            "S-1-5-1a",
            "S-1-5-18 ",
            "S-1-5-18:(F)",
            "S-1-5-18\" /T",
            "*S-1-5-18",
            "Everyone",
        ] {
            assert!(!is_sid(bad), "{bad:?}");
        }
        assert!(!is_sid(&format!("S-1-5-{}", "9".repeat(300))));
    }

    #[test]
    fn the_sid_is_read_from_the_whoami_csv() {
        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(
            sid_from_whoami(&format!("\"PC\\ana\",\"{sid}\"\r\n")).as_deref(),
            Some(sid)
        );
        // Un nombre con coma no engaña: se lee el último campo.
        assert_eq!(
            sid_from_whoami(&format!("\"PC\\a,b\",\"{sid}\"\n")).as_deref(),
            Some(sid)
        );
        for bad in [
            "",
            "\n",
            "ERROR: no se puede",
            "\"PC\\ana\",\"Everyone\"",
            "\"PC\\ana\",S-1-5-21-1-2-3-1001",
            "\"PC\\ana\",\"S-1-5-21-1-2-3-1001\" /grant Everyone:F",
        ] {
            assert_eq!(sid_from_whoami(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn icacls_gets_exactly_one_grant_and_no_inheritance() {
        let args = icacls_args(Path::new("C:\\claves\\k"), "S-1-5-21-1-2-3-1001");
        let args: Vec<_> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "C:\\claves\\k",
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-21-1-2-3-1001:(F)"
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn on_unix_the_creation_mode_is_enough() {
        assert_eq!(restrict_to_owner(Path::new("x")), FileProtection::OwnerOnly);
    }
}
