# 05 · Bibliotecas Rust para sustituir las dependencias

Versiones, fechas y advisories consultados en crates.io y [OSV/RustSec](https://osv.dev) el **16-12-2026**. Se han inspeccionado además las fuentes publicadas de `eax`, `ml-kem`, `ml-dsa`, `cshake`, `fn-dsa` y `age` para los puntos de compatibilidad. **Actualización tras las fases 0 a 4:** todo lo que no es GUI está integrado. `quantcrypt-legacy` usa `ml-kem`, `aes`, `ctr`, `cmac`, `aes-siv`, `cshake`, `sha3` y `argon2`, validados contra el original. `quantcrypt` usa `age` 0.13 (cabecera y destinatarios; la capa STREAM es propia, en paralelo, validada contra `age` de Go y los vectores oficiales de C2SP), `chacha20poly1305` 0.11, `hkdf` 0.13, `sha2` 0.11 y `ml-dsa` 0.1.3 (validado con vectores de NIST ACVP). La CLI usa `clap`, `rpassword`, `ctrlc` y `serde_json`. Versiones exactas en `Cargo.lock`.

## 1. Recomendación

| Necesidad | Hoy en Python | Recomendado en Rust | Versión | Licencia |
|---|---|---|---|---|
| Formato nuevo de archivo cifrado, híbrido poscuántico | Krypton + KryptonKEM | [`age`](https://crates.io/crates/age) (destinatarios `pq`, X-Wing) | 0.13.0 | MIT / Apache-2.0 |
| ML-KEM (incl. claves antiguas) | PQClean + CFFI | [`ml-kem`](https://crates.io/crates/ml-kem) | 0.3.8 | MIT / Apache-2.0 |
| ML-DSA | PQClean + CFFI | [`ml-dsa`](https://crates.io/crates/ml-dsa) | 0.1.3 | MIT / Apache-2.0 |
| SLH-DSA (firmas nuevas basadas en hash) | PQClean, ronda 3 | [`slh-dsa`](https://crates.io/crates/slh-dsa) | 0.2.0 | MIT / Apache-2.0 |
| AES (lector v1) | pycryptodomex | [`aes`](https://crates.io/crates/aes) + [`ctr`](https://crates.io/crates/ctr) + [`cmac`](https://crates.io/crates/cmac) | 0.9.4 / 0.10.1 / 0.8.0 | MIT / Apache-2.0 |
| AES-SIV (lector v1) | pycryptodomex | [`aes-siv`](https://crates.io/crates/aes-siv) | 0.8.0 | MIT / Apache-2.0 |
| SHA3-512, cSHAKE256, KMAC256 (lector v1) | pycryptodomex | [`sha3`](https://crates.io/crates/sha3) + [`cshake`](https://crates.io/crates/cshake); KMAC encima de `cshake` | 0.12.0 / 0.2.1 | MIT / Apache-2.0 |
| Argon2id (lector v1 y passphrases) | argon2-cffi | [`argon2`](https://crates.io/crates/argon2) | 0.6.0 | MIT / Apache-2.0 |
| Aleatoriedad del sistema | `secrets` | [`getrandom`](https://crates.io/crates/getrandom) | 0.4.4 | MIT / Apache-2.0 |
| Borrado de secretos en memoria | *(no existe)* | [`zeroize`](https://crates.io/crates/zeroize) + [`secrecy`](https://crates.io/crates/secrecy) | 1.9.2 / 0.10.3 | MIT / Apache-2.0 |
| Comparaciones en tiempo constante | pycryptodomex | [`subtle`](https://crates.io/crates/subtle) | 2.6.1 | BSD-3-Clause |
| Base64 de claves, armor | `base64` + regex | [`base64ct`](https://crates.io/crates/base64ct) + [`pem-rfc7468`](https://crates.io/crates/pem-rfc7468) | 1.8.3 / 1.0.0 | MIT / Apache-2.0 |
| Escritura atómica | *(no existe)* | [`tempfile`](https://crates.io/crates/tempfile) | 3.27.0 | MIT / Apache-2.0 |
| Errores | excepciones | [`thiserror`](https://crates.io/crates/thiserror) | 2.0.21 | MIT / Apache-2.0 |
| Argumentos de CLI | typer | [`clap`](https://crates.io/crates/clap) | 4.6.10 | MIT / Apache-2.0 |
| Barras de progreso | rich | [`indicatif`](https://crates.io/crates/indicatif) | 0.18.6 | MIT |
| Lectura de passphrase | — | [`rpassword`](https://crates.io/crates/rpassword) | 7.5.5 | Apache-2.0 |
| Fortaleza de contraseñas | zxcvbn | [`zxcvbn`](https://crates.io/crates/zxcvbn) | 3.1.2 | MIT |
| Validación de entradas | pydantic | Tipos propios (newtypes) | — | — |
| Estructuras de parámetros | dotmap | `struct` | — | — |
| Compilar PQClean | setuptools, requests, pyyaml, cffi | Nada: Cargo | — | — |

Desarrollo y CI: [`proptest`](https://crates.io/crates/proptest) 1.12.0, [`criterion`](https://crates.io/crates/criterion) 0.8.2, [`cargo-fuzz`](https://crates.io/crates/cargo-fuzz) 0.13.2, [`cargo-deny`](https://crates.io/crates/cargo-deny) 0.22.3.

## 2. Decisiones que necesitan explicación

### ML-KEM: `ml-kem`

| Opción | A favor | En contra |
|---|---|---|
| **`ml-kem` 0.3.8** (RustCrypto) | Rust puro, sin advisories registrados, mismo ecosistema que el resto. **Importa claves privadas expandidas** (`from_expanded`), que es el formato de las claves `.qc` actuales | Versión 0.x; la importación expandida está marcada como *legacy* |
| `aws-lc-rs` 1.20.0 | Muy usado, camino hacia FIPS | Arrastra AWS-LC (C): builds cruzados y móviles más pesados |
| `libcrux-ml-kem` 0.0.13 | Partes verificadas formalmente | 0.0.x, API inestable; 1 advisory histórico |
| `fips203` 0.5.0 | Rust puro, sin advisories registrados | Menor adopción |

`aws-lc-rs` es el plan B si en algún momento hace falta certificación FIPS.

### ML-DSA: `ml-dsa`

| Opción | A favor | En contra |
|---|---|---|
| **`ml-dsa` 0.1.3** (RustCrypto) | Rust puro, coherente con `ml-kem`; admite claves expandidas | 4 advisories históricos, entre ellos un canal lateral de tiempo (RUSTSEC-2025-0144), ninguno abierto en 0.1.3. `from_expanded` está deprecado y puede entrar en pánico con entradas inválidas: hay que validar antes |
| `fips204` 0.5.1 | Rust puro, alternativa directa | 1 advisory (RUSTSEC-2026-0682, del 13-12-2026) |
| `libcrux-ml-dsa` 0.0.13 | Partes verificadas formalmente | 8 advisories históricos, varios en verificación de firmas |

Ninguna es incuestionable. Por eso ML-DSA debe ir detrás de un *trait* propio, para poder cambiar de crate sin tocar la API, y pasar los vectores de NIST ACVP en CI.

### Formato nuevo: `age` en lugar de inventar uno

`age` 0.13.0 incluye destinatarios híbridos **ML-KEM-768 + X25519 (X-Wing)**. Adoptarlo aporta:

- un formato con especificación pública, cifrado por bloques autenticados y cabecera autenticada: no hay que diseñar ni mantener un formato propio;
- hibridación con criptografía clásica, que el original no tiene: si se rompiera ML-KEM, los archivos seguirían protegidos por X25519;
- que los archivos se puedan abrir con otras implementaciones de age, sin depender de este proyecto;
- no tener que diseñar ni defender un protocolo propio.

Límites: es ML-KEM-**768** (categoría 3 de NIST), no 1024 como pide CNSA 2.0, y la API del crate sigue siendo 0.x. Se aprobó así (D1); ver [07-plan-de-migracion.md](07-plan-de-migracion.md#2-decisiones).

## 3. Trampas detectadas

1. **El crate `eax` no sirve para leer archivos `.kptn`.** Su nonce está fijado al tamaño de bloque (`type NonceSize = Cipher::BlockSize`, 16 bytes) y Krypton usa nonces de 64 bytes. Hay que componer EAX con `cmac` + `ctr`; son pocas líneas y la construcción ya está validada (ver [06-compatibilidad.md](06-compatibilidad.md)).
2. **`slh-dsa` no verifica las firmas SPHINCS+ existentes.** El advisory RUSTSEC-2026-0160 recomienda migrar de `pqcrypto-sphincsplus` a `slh-dsa`; para firmas nuevas es correcto, para las ya emitidas no. Mismos tamaños, algoritmo distinto.
3. **`fn-dsa` no es Falcon.** Su propio README avisa de que implementa una aproximación al futuro FIPS 206 y de que no mantendrá compatibilidad hasta la 1.0. No debe usarse ni para firmas antiguas ni, todavía, para nuevas.
4. **Los bindings `pqcrypto-*` están descartados.** `pqcrypto-falcon` y `pqcrypto-sphincsplus` están sin mantenimiento, y `pqcrypto-falcon` tiene además una lectura fuera de límites abierta (RUSTSEC-2026-0651, 6-12-2026).
5. **No hay un crate `kmac` de RustCrypto.** `tiny-keccak` lo trae pero no publica desde 2020. KMAC256 son unas decenas de líneas sobre `cshake`, con vectores de prueba oficiales en NIST SP 800-185.

## 4. Para la aplicación gráfica (fase final)

| Opción | A favor | En contra |
|---|---|---|
| **Tauri 2** (2.13.1) | Instaladores para macOS, Windows y Linux, actualizador, camino a móvil. UI web, núcleo Rust | Hay que blindar la frontera webview ↔ Rust: las claves no deben cruzarla |
| `eframe` / egui (0.38.1) | Todo en Rust, un solo binario, superficie de ataque pequeña | Aspecto menos nativo, accesibilidad más limitada |
| `iced` (0.14.0) | Todo en Rust, arquitectura limpia | API todavía cambiante |
| `slint` (1.19.1) | UI declarativa madura | Licencia GPL-3.0 / royalty-free / comercial |

Recomendación provisional: **Tauri 2**. No hace falta decidirlo hasta llegar a esa fase; lo único que condiciona desde ahora es que la biblioteca exponga progreso y cancelación.
