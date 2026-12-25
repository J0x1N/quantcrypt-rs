# 08 · Guía de uso

Cómo cifrar, descifrar, firmar y migrar archivos con la herramienta `quantcrypt`, qué hay dentro de cada archivo que escribe y qué no hace.

> [!WARNING]
> Versión beta sin auditoría criptográfica externa (pendiente). No la uses todavía como única protección de datos importantes.

## Instalación

**Binarios.** Cada release de GitHub trae un `.tar.gz` para Linux x86-64 (glibc 2.34 o posterior), macOS arm64 y Windows x86-64 (necesita el redistribuible de Visual C++). No están firmados ni notarizados: macOS y Windows avisarán. Comprueba antes su origen y su contenido, como se explica en [Verificar un binario descargado](#verificar-un-binario-descargado). En macOS, un archivo bajado con el navegador queda en cuarentena; tras verificarlo, `xattr -d com.apple.quarantine quantcrypt` lo libera.

**Desde el código.** Hace falta [Rust](https://rustup.rs) 1.89 o posterior.

```bash
cargo install --locked --path crates/quantcrypt-cli
```

Los dos caminos instalan el binario `quantcrypt`. `quantcrypt <comando> --help` describe cada comando.

## Claves

```bash
quantcrypt keygen -o ana.key                  # para cifrar (ML-KEM-768 + X25519)
quantcrypt keygen -o ana-firma.key --sign     # para firmar (ML-DSA-65)
quantcrypt keygen -o ci.key --sign=ml-dsa-87   # para firmar, otro nivel
```

Cada `keygen` crea la clave secreta y, al lado, la pública con `.pub`. En Unix la secreta tiene permisos `0600`. En Windows se restringe la ACL a tu usuario antes de escribir. Si la restricción falla, solo se permite guardar una clave cifrada con passphrase. `keygen` nunca sobrescribe una clave existente. `keygen` y `key export` escriben siempre en un archivo: no admiten `-`.

La clave secreta se cifra con una passphrase, que se pide por terminal. En scripts se pasa con `--passphrase-file ARCHIVO` (primera línea del archivo, de hasta 4 KiB; una marca de orden de bytes inicial se ignora). `--no-passphrase` la guarda en claro y hay que pedirlo expresamente. En Unix, si ese archivo lo puede leer alguien más que tú (permisos distintos de `0600`), el programa lo avisa en stderr, igual que con una clave secreta sin cifrar (también las de age y las `.qc`); `--quiet` lo silencia. No existe forma de pasar una passphrase como argumento: quedaría en el historial y en la lista de procesos.

```bash
quantcrypt key show ana.key                   # tipo, identificador, clave pública
quantcrypt key passwd ana.key                 # cambiar, poner o quitar la passphrase
quantcrypt key export ana.key -o ana-age.txt  # sacarla en formato age, SIN cifrar
```

`key passwd` reemplaza el archivo de forma atómica; si la ruta es un enlace simbólico, reescribe el archivo al que apunta. Cualquier otra copia conserva la versión anterior, con su protección anterior: también los enlaces duros, de los que avisa en Unix (en Windows no los detecta).

**Sin la clave secreta, o sin su passphrase, lo cifrado no se puede recuperar.** Guarda una copia.

## Cifrar y descifrar

```bash
quantcrypt encrypt -R ana.key.pub informe.pdf             # → informe.pdf.age
quantcrypt decrypt -i ana.key informe.pdf.age             # → informe.pdf
quantcrypt decrypt -i ana.key informe.pdf.age -o otro.pdf
quantcrypt decrypt --check -i ana.key informe.pdf.age     # solo comprueba, no escribe nada
```

- `-R` lee destinatarios de un archivo; `-r age1pq1…` los toma del argumento. Ambos se pueden repetir, hasta 64 destinatarios: cualquiera de ellos podrá descifrar. Cada archivo de destinatarios puede medir hasta 256 KiB.
- `-i` se puede repetir: se prueban todas las claves dadas.
- `--check` descifra y autentica todo el archivo, pero descarta el resultado: no crea ningún archivo, ni temporal, así que sirve para comprobar una copia de seguridad o un archivo migrado sin dejar el contenido en el disco. No se combina con `-o` ni con `--force`.
- Si el archivo de salida existe, el comando se detiene. `--force` lo reemplaza.
- La entrada y la salida no pueden ser el mismo archivo, ni con `--force`.
- La salida se escribe en un temporal y solo aparece con su nombre cuando está completa. Si falla la autenticación, se llena el disco o pulsas Ctrl-C, no queda nada a medias y lo que hubiera antes sigue intacto.
  Lo mismo ocurre con SIGTERM y SIGHUP (cerrar la terminal): se borra el temporal y el código de salida es 130. Si la entrada estándar está en silencio, la cancelación llega igualmente. Un segundo Ctrl-C, o una cancelación que no termine en un par de segundos (por ejemplo, con una entrada que no es la estándar y se queda esperando), borra el temporal y sale sin esperar.
- Lo que ningún programa puede interceptar: `kill -9`, un corte de corriente o un fallo del sistema. En esos casos puede quedar en el directorio de destino un archivo oculto `.quantcrypt-*.partial`; al descifrar puede contener datos ya descifrados, así que bórralo.

Con `-` se usan la entrada y la salida estándar:

```bash
tar c proyecto | quantcrypt encrypt -R ana.key.pub -o proyecto.tar.age
quantcrypt decrypt -i ana.key proyecto.tar.age -o - | tar t
```

Al descifrar hacia la salida estándar no hay temporal que descartar: solo se emiten bloques autenticados, pero si el archivo está truncado o dañado más adelante, el programa receptor ya habrá recibido el principio. **Comprueba el código de salida** (en un *pipe*, con `set -o pipefail`), o descifra a un archivo.

## Firmar y verificar

```bash
quantcrypt sign -k ana-firma.key informe.pdf                  # → informe.pdf.qsig
quantcrypt verify -p ana-firma.key.pub informe.pdf            # busca informe.pdf.qsig
quantcrypt verify -p ana-firma.key.pub informe.pdf -s otra.qsig
```

Firmar y cifrar son independientes, con claves distintas. Un archivo age no dice quién lo cifró —cualquiera que tenga tu clave pública puede cifrarte algo—; si eso importa, pide además una firma.

Las firmas ML-DSA hechas con QuantCrypt 1.x se comprueban con `--legacy` y la clave pública `.qc` original:

```bash
quantcrypt verify --legacy -p clave-publica.qc -s informe.sig informe.pdf
```

## Migrar archivos de QuantCrypt 1.x

`migrate` descifra un `.kptn` y lo vuelve a cifrar en formato age en una sola operación, sin dejar el contenido en claro en el disco.

```bash
# Archivo hecho con ML-KEM (KryptonKEM)
quantcrypt migrate --old-key mlkem-secreta.qc -R ana.key.pub informe.kptn   # → informe.age

# Archivo hecho con clave simétrica (KryptonFile)
quantcrypt migrate --old-symmetric-key clave.bin -R ana.key.pub informe.kptn -o informe.pdf.age
```

El `.kptn` no se modifica ni se borra. Antes de borrarlo tú, comprueba el archivo nuevo con `quantcrypt decrypt --check -i <tu clave> informe.age`: descifra y autentica todo sin escribir nada.

Si al cifrarlo se usaron opciones distintas de las de por defecto, hay que repetirlas: `--context`, `--chunk-size` y `--kdf`. Están explicadas en [06 · Compatibilidad](06-compatibilidad.md).

El archivo nuevo no guarda el nombre original que llevaban algunos `.kptn` en su cabecera. El nombre de salida lo eliges tú.

## Saber qué es un archivo

```bash
quantcrypt inspect informe.pdf.age
```

Reconoce archivos age, claves y firmas de QuantCrypt-RS, y archivos y claves de QuantCrypt 1.x. No pide ninguna clave ni descifra nada, así que lo que muestra **no está autenticado**.

## Uso desde scripts

`--json` escribe el resultado, o el error, como un objeto JSON en la salida estándar, con `"ok": true` o `"ok": false` y `error.code`. No se puede combinar con `-o -`. `--quiet` quita progreso y avisos. Sin un terminal, la herramienta nunca se queda esperando una passphrase: falla con código 6.

| Código | Significado |
|---:|---|
| 0 | Todo bien |
| 1 | Error de archivos, permisos, disco u otro |
| 2 | Argumentos incorrectos |
| 3 | No se pudo descifrar: clave equivocada, archivo dañado o no es un archivo age |
| 4 | La firma no es válida, o es de otra clave |
| 5 | El archivo de salida ya existe |
| 6 | Passphrase incorrecta o no disponible |
| 130 | Cancelado con Ctrl-C |

## Usar la biblioteca

Todo lo que hace la herramienta está en el crate `quantcrypt`:

```rust
use std::ops::ControlFlow::Continue;
use std::path::Path;

use quantcrypt::{Decryptor, Encryptor, Identity, Overwrite};

fn main() -> Result<(), quantcrypt::Error> {
    let identity = Identity::generate();
    let (original, cifrado, copia) =
        (Path::new("informe.pdf"), Path::new("informe.pdf.age"), Path::new("copia.pdf"));

    // El último argumento recibe el progreso; devolver `Break` cancela la operación.
    Encryptor::new(vec![identity.recipient()])
        .encrypt_file(original, cifrado, Overwrite::Deny, |_| Continue(()))?;

    Decryptor::new(vec![identity])
        .decrypt_file(cifrado, copia, Overwrite::Deny, |_| Continue(()))?;
    Ok(())
}
```

`cargo doc -p quantcrypt --open` abre la documentación de la API.

## Formatos

### Archivos cifrados

[age v1](https://c2sp.org/age), binario, con destinatarios `mlkem768x25519` (X-Wing: ML-KEM-768 y X25519 combinados; hay que romper los dos). No hay ninguna extensión propia: un archivo cifrado aquí se abre con `age` 1.3 o posterior, y al revés.

```bash
# De QuantCrypt-RS a age
quantcrypt key export ana.key -o ana-age.txt
age -d -i ana-age.txt informe.pdf.age > informe.pdf

# De age a QuantCrypt-RS
age-keygen -pq -o luis.txt
age -r "$(age-keygen -y luis.txt)" -o nota.age nota.txt
quantcrypt decrypt -i luis.txt nota.age
```

### Clave pública de cifrado

La cadena `age1pq1…` de age, en una línea.

### Clave secreta

Texto, igual para claves de cifrado y de firma:

```text
quantcrypt-secret-key/v1
algorithm: mlkem768x25519
public: age1pq1…
protection: argon2id m=32768 t=3 p=1
salt: <base64, 16 bytes>
nonce: <base64, 24 bytes>
secret: <base64>
```

`secret` está cifrado con XChaCha20-Poly1305, con una clave derivada de la passphrase con Argon2id (32 MiB, 3 pasadas). Todas las líneas anteriores van autenticadas. Sin passphrase, `protection: none` y no hay `salt` ni `nonce`. Al leer se rechazan parámetros por debajo de 19 MiB o por encima de 256 MiB, 8 pasadas o 4 carriles, antes de gastar nada en derivar.

### Clave pública de firma

```text
quantcrypt-public-key/v1
algorithm: ml-dsa-65
key: <base64, clave pública de FIPS 204>
```

### Firma

```text
quantcrypt-signature/v1
algorithm: ml-dsa-65
key-id: <32 caracteres hexadecimales>
signature: <base64, firma de FIPS 204>
```

Es ML-DSA puro (FIPS 204), aleatorizado, con contexto `quantcrypt-rs/file-signature/v1`, sobre este mensaje:

```text
"quantcrypt-signature/v1\n" ‖ algoritmo ‖ "\n" ‖ key-id ‖ "\n" ‖ SHA3-512(archivo)
```

El `key-id` son los primeros 16 bytes, en hexadecimal, de SHA3-256 sobre el algoritmo y la clave pública. La firma cubre el contenido del archivo, no su nombre ni sus fechas.

## Verificar un binario descargado

Cada release trae un archivo por sistema (`quantcrypt-Linux-X64.tar.gz`, `quantcrypt-macOS-ARM64.tar.gz`, `quantcrypt-Windows-X64.tar.gz`). Dentro hay:

- `quantcrypt` (o `quantcrypt.exe`) y `LICENSE`.
- `THIRD-PARTY-LICENSES.txt`: licencia de cada dependencia incluida en el binario.
- `sbom.cdx.json`: lista exacta de componentes (CycloneDX 1.5) con versión, licencia y SHA-256 del paquete.
- `SHA256SUMS`: suma SHA-256 de todo lo anterior.

Dos comprobaciones, que se complementan:

```bash
# 1. Procedencia: la atestación de GitHub liga el archivo al commit y al flujo que lo construyó.
gh attestation verify quantcrypt-Linux-X64.tar.gz --repo J0x1N/quantcrypt-rs

# 2. Contenido: descomprime y comprueba las sumas incluidas.
mkdir quantcrypt && tar -xzf quantcrypt-Linux-X64.tar.gz -C quantcrypt && cd quantcrypt
sha256sum -c SHA256SUMS        # en macOS: shasum -a 256 -c SHA256SUMS
```

La atestación cubre también cada archivo de dentro (`gh attestation verify quantcrypt --repo …`). Las sumas del release se publican además en sus notas. Todo se genera con `python3 scripts/release_assets.py <directorio>`, que se puede ejecutar en local, y `--verify <directorio>` comprueba un `SHA256SUMS`.

## Límites conocidos

- **Sin auditoría externa.** Además, `ml-dsa`, el soporte poscuántico del crate `age` y varias de sus dependencias son recientes.
- **Solo claves poscuánticas.** No se cifra para claves age clásicas (`age1…` sin `pq`), claves SSH ni plugins.
- **No se lee el formato age con armadura** (`-----BEGIN AGE ENCRYPTED FILE-----`), ni archivos cifrados solo con passphrase (`age -p`).
- **Un archivo age no autentica a quien lo envía.** Para eso están las firmas.
- **No se ocultan el tamaño ni el número de destinatarios.** El tamaño del archivo cifrado revela el del original.
- **Hasta 64 destinatarios** y 128 KiB de cabecera.
- **Windows.** `keygen`, `key passwd` y `key export` devuelven un error antes de escribir una clave en claro si Windows PowerShell no puede aplicar y verificar la DACL del usuario actual. En ese caso una clave cifrada con passphrase puede guardarse con los permisos de la carpeta. Los avisos por una passphrase o una clave sin cifrar en un archivo demasiado abierto, y por enlaces duros en `key passwd`, no existen en Windows. Allí tampoco se puede garantizar que un renombrado sobreviva a un corte de corriente (en Unix se sincroniza además el directorio), y cerrar la ventana de la consola puede terminar el proceso antes de que se borre un temporal.
- **`--threads` admite de 1 a 32**, y cada hilo añade en torno a 1,5 MiB. **La memoria crece con `--threads`.** Con el valor por defecto (hasta 4), descifrar con una clave protegida usa unos 47 MiB; con 8 hilos, unos 53 MiB.
