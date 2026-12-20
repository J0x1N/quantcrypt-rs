//! Permisos de los archivos con secretos: legibles solo por quien los crea.
//!
//! - **Unix**: los temporales de [`crate::output`] se crean con modo 0600 y el renombrado lo
//!   conserva. No hace falta nada más.
//! - **Windows**: se sustituye la DACL del temporal por una protegida de la herencia y con
//!   una sola entrada para el usuario actual. Windows PowerShell aplica y verifica la DACL.
//!
//! Si la DACL no se puede aplicar, solo se permite guardar claves cifradas con passphrase.

use std::path::Path;

/// Con qué permisos ha quedado un archivo con secretos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileProtection {
    /// Solo el usuario actual puede leerlo.
    OwnerOnly,
    /// La restricción no se pudo aplicar. Otros usuarios podrían leer el archivo cifrado.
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

#[cfg(windows)]
mod windows {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    // D:P protege la DACL de la herencia. La única entrada concede control total al SID
    // del usuario. Se reemplaza la DACL entera porque una concesión nueva no borra las
    // entradas explícitas que un archivo recién creado puede traer.
    const RESTRICT_DACL: &str = r"
$ErrorActionPreference = 'Stop'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$access = [System.Security.AccessControl.AccessControlSections]::Access
$file = [System.IO.FileInfo]::new($env:QUANTCRYPT_ACL_PATH)
$dacl = [System.Security.AccessControl.FileSecurity]::new()
$dacl.SetSecurityDescriptorSddlForm(('D:P(A;;FA;;;' + $sid.Value + ')'), $access)
$file.SetAccessControl($dacl)

$applied = $file.GetAccessControl($access)
$descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new(
    $applied.GetSecurityDescriptorSddlForm($access))
$entries = $descriptor.DiscretionaryAcl
if (!$applied.AreAccessRulesProtected -or $null -eq $entries -or $entries.Count -ne 1) {
    exit 1
}
$entry = $entries[0]
if ($entry.AceType -ne [System.Security.AccessControl.AceType]::AccessAllowed -or
    $entry.AceFlags -ne [System.Security.AccessControl.AceFlags]::None -or
    $entry.SecurityIdentifier.Value -ne $sid.Value -or
    $entry.AccessMask -ne [int][System.Security.AccessControl.FileSystemRights]::FullControl) {
    exit 1
}
exit 0
";

    pub(super) fn restrict(path: &Path) -> io::Result<()> {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("windir"))
            .map(PathBuf::from)
            .filter(|root| root.is_absolute())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SystemRoot no definido"))?;
        let powershell = root
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        // La ruta se pasa como dato, fuera del código que interpreta PowerShell.
        let status = Command::new(powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                RESTRICT_DACL,
            ])
            .env("QUANTCRYPT_ACL_PATH", std::path::absolute(path)?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("no se pudo aplicar o verificar la DACL"))
        }
    }

    #[cfg(test)]
    #[test]
    fn restriction_replaces_existing_explicit_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("clave [prueba] '1'");
        std::fs::File::create(&path).unwrap();
        let icacls = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("icacls.exe");
        let grant = Command::new(icacls)
            .arg(&path)
            .args(["/grant", "*S-1-1-0:(R)"])
            .output()
            .unwrap();
        assert!(grant.status.success(), "{grant:?}");

        restrict(&path).unwrap();
    }
}

#[cfg(all(unix, test))]
#[test]
fn on_unix_the_creation_mode_is_enough() {
    assert_eq!(restrict_to_owner(Path::new("x")), FileProtection::OwnerOnly);
}
