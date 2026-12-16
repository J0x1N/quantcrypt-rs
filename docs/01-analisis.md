# 01 · Análisis del proyecto original

Proyecto analizado: [aabmets/quantcrypt](https://github.com/aabmets/quantcrypt) **1.0.1**, commit `4f75977`, licencia MIT.

## 1. Qué es

Una librería Python + CLI (`qclib`) que ofrece:

| Funcionalidad | API Python | CLI |
|---|---|---|
| Encapsulación de claves (ML-KEM 512/768/1024) | `quantcrypt.kem` | `qclib keygen` |
| Firmas (ML-DSA 44/65/87, Falcon 512/1024, SPHINCS+ 256f/256s) | `quantcrypt.dss` | `qclib keygen`, `sign`, `verify` |
| Cifrado simétrico por flujo («Krypton») | `cipher.Krypton` | — |
| Cifrado de archivos con clave simétrica | `cipher.KryptonFile` | — |
| Cifrado de archivos con clave pública poscuántica | `cipher.KryptonKEM` | `qclib encrypt`, `decrypt` |
| Firma de archivos | `BaseDSS.sign_file` / `verify_file` | `qclib sign`, `verify` |
| Hash de contraseñas y derivación de claves (Argon2id) | `kdf.Argon2.Hash`, `kdf.Argon2.Key` | — |
| KDF basada en KMAC256 | `kdf.KKDF` | — |
| Armor de claves en texto (estilo PEM) | `armor()` / `dearmor()` | implícito |
| Compilación / poda de binarios de PQClean | `quantcrypt.compiler` | `qclib compile`, `remove` |

Todo el código propio ocupa unas 4.300 líneas de Python (sin tests). La criptografía poscuántica **no está implementada en este repositorio**: es código C de [PQClean](https://github.com/PQClean/PQClean) (commit `448c71a`, marzo de 2025) compilado con CFFI. La simétrica viene de pycryptodomex y Argon2 de argon2-cffi.

## 2. Arquitectura

```
quantcrypt/
├── kem.py  dss.py  cipher.py  kdf.py  utils.py  errors.py  compiler.py   ← API pública (solo reexporta)
└── internal/
    ├── pqa/            wrappers CFFI sobre los .so de PQClean
    │   ├── common.py       carga de binarios, selección de variante, armor
    │   ├── base_kem.py     keygen / encaps / decaps
    │   └── base_dss.py     keygen / sign / verify / sign_file / verify_file
    ├── cipher/
    │   ├── krypton.py      cifrador por flujo (cSHAKE256 + AES-256-EAX + AES-SIV)
    │   ├── krypton_file.py formato de archivo .kptn
    │   └── krypton_kem.py  ML-KEM + Argon2id + KryptonFile
    ├── kdf/            Argon2id y KKDF (KMAC256)
    ├── cli/            Typer + Rich
    ├── compiler.py     compila PQClean con CFFI + setuptools
    ├── pqclean.py      descarga PQClean de GitHub y lee sus META.yml
    ├── chunksize.py    tamaño de bloque según tamaño de archivo
    └── bin/            extensiones .so / .pyd compiladas
```

Capas, de abajo arriba:

```
 CLI (qclib)
     │
 KryptonKEM ──────────── ML-KEM (PQClean, C)
     │        └───────── Argon2id (argon2-cffi, C)
 KryptonFile             formato .kptn, E/S por bloques
     │
 Krypton ─────────────── cSHAKE256, AES-256-EAX, AES-256-SIV (pycryptodomex)
     └── KKDF ────────── KMAC256 (pycryptodomex)
```

La separación por capas es buena y se puede conservar en Rust. Lo que no debería trasladarse es la maquinaria de compilación en tiempo de ejecución (`compiler.py`, `pqclean.py`, comandos `compile` y `remove`): en Rust ese problema lo resuelven Cargo y las *features*.

## 3. Algoritmos criptográficos

### 3.1 Poscuánticos

Tamaños en bytes. Implementación: PQClean, variante `clean` (en macOS es la única que se compila).

| Algoritmo | Tipo | Clave pública | Clave secreta | Ciphertext / firma | Estado del estándar |
|---|---|---:|---:|---:|---|
| ML-KEM-512 | KEM | 800 | 1.632 | 768 | FIPS 203 |
| ML-KEM-768 | KEM | 1.184 | 2.400 | 1.088 | FIPS 203 |
| ML-KEM-1024 | KEM | 1.568 | 3.168 | 1.568 | FIPS 203 |
| ML-DSA-44 | Firma | 1.312 | 2.560 | 2.420 | FIPS 204 |
| ML-DSA-65 | Firma | 1.952 | 4.032 | 3.309 | FIPS 204 |
| ML-DSA-87 | Firma | 2.592 | 4.896 | 4.627 | FIPS 204 |
| Falcon-512 | Firma | 897 | 1.281 | variable, ≤ 752 | Ronda 3. FN-DSA (FIPS 206) será distinto |
| Falcon-1024 | Firma | 1.793 | 2.305 | variable, ≤ 1.462 | Ronda 3. Ídem |
| SPHINCS+-SHAKE-256f-simple | Firma | 64 | 128 | 49.856 | Ronda 3. **No es** SLH-DSA (FIPS 205) |
| SPHINCS+-SHAKE-256s-simple | Firma | 64 | 128 | 29.792 | Ronda 3. **No es** SLH-DSA (FIPS 205) |

La última columna es importante para la migración; se desarrolla en [06-compatibilidad.md](06-compatibilidad.md).

### 3.2 Simétricos: el cifrador Krypton

Krypton es una **construcción propia** del autor a partir de primitivas estándar. No es un esquema estandarizado.

```
cifrar(clave_64B, cabecera, plaintext):
    salt   ← 64 bytes aleatorios
    nonce  ← 64 bytes aleatorios
    ctx    ← SHA3-512(context ‖ "krypton")
    k1,k2,k3 ← KKDF(clave, salt, ctx)                  # KMAC256, 3 claves de 64 B

    por cada bloque de ≤ chunk_size bytes:
        p  ← pad_ISO7816(bloque, chunk_size + 1)
        m  ← cSHAKE256(k1, custom=ctx).read(len(p))    # flujo continuo
        c  ← AES-256-EAX(k2[:32], nonce, aad=cabecera).encrypt(p ⊕ m)

    tag  ← tag EAX de todo el ciphertext
    vdp  ← AES-256-SIV(k3, aad=ctx).encrypt(nonce ‖ tag) ‖ salt   # 160 bytes
```

Observaciones de diseño relevantes para la migración:

- Hay **un único tag para todo el archivo**, así que un lector necesita recorrerlo entero para autenticarlo.
- La capa cSHAKE256 es un segundo cifrado de flujo encima de AES-CTR. Cuesta ~17 % del tiempo en Python y es secuencial.

### 3.3 KDF

| Uso | Algoritmo | Parámetros por defecto |
|---|---|---|
| `KryptonKEM` (secreto de 32 B → clave de 64 B) | Argon2id v19 | m = 1 GiB, t = 1, p = 8 |
| `Argon2.Hash` (contraseñas) | Argon2id v19 | m = 2 GiB, t = 1, p = 8 |
| `Argon2.Key` (contraseña → clave) | Argon2id v19 | m = 8 GiB, t = 4, p = 8 |
| Subclaves de Krypton | KKDF: extract + expand estilo HKDF con KMAC256 | salida de 64 B por clave |

En `KryptonKEM` se aplica un KDF *memory-hard* a un secreto que ya tiene 256 bits de entropía. Argon2 existe para frenar ataques de diccionario contra contraseñas; aquí no aporta seguridad y es el responsable del ~1 GiB de RAM en cada cifrado (ver [03-benchmarks.md](03-benchmarks.md)).

## 4. Dependencias

Versiones de `uv.lock` frente a lo publicado en PyPI el 16-12-2026.

| Paquete | Para qué se usa | Lockfile | Última | Licencia | Sustituto en Rust |
|---|---|---|---|---|---|
| pycryptodomex | AES, SHA3, cSHAKE, KMAC | 3.21.0 | 3.24.2 | BSD / dominio público | crates de RustCrypto |
| argon2-cffi | Argon2id | 23.1.0 | 25.1.0 | MIT | `argon2` |
| pydantic | Validación de argumentos en runtime | 2.10.6 | 2.14.4 | MIT | El sistema de tipos |
| typer | CLI | 0.15.2 | 0.29.3 | MIT | `clap` |
| rich | Salida en terminal | 13.9.4 | 15.0.0 | MIT | `indicatif` |
| dotmap | Diccionarios con acceso por atributo | 1.3.30 | 1.3.30 (abr. 2022) | MIT | `struct` |
| zxcvbn | Fortaleza de contraseñas | 4.5.0 | 4.5.0 | MIT | `zxcvbn` |
| orjson | **Nada: no se importa en ningún archivo** | 3.10.15 | 3.13.0 | — | Eliminar |
| types-zxcvbn | **Solo stubs de tipos**, declarado como dependencia de runtime | 4.5.0.20250223 | 4.5.0.20261204 | Apache-2.0 | Eliminar |
| cffi *(extra `compiler`)* | Bindings a PQClean | 1.17.1 | 2.1.1 | MIT-0 | No hace falta |
| setuptools *(extra)* | Compilar extensiones | 76.0.0 | 84.2.1 | MIT | No hace falta |
| requests *(extra)* | Descargar PQClean | 2.32.3 | 2.34.2 | Apache-2.0 | No hace falta |
| pyyaml *(extra)* | Leer `META.yml` de PQClean | 6.0.2 | 6.0.5 | MIT | No hace falta |

`cffi` figura como extra, pero `internal/pqa/*.py` lo importa en tiempo de ejecución; en la práctica es necesario para usar cualquier KEM o firma.

## 5. Licencias

Todo lo que interviene es permisivo. **No hay copyleft fuerte ni nada que impida publicar QuantCrypt-RS bajo MIT o MIT/Apache-2.0.**

| Componente | Licencia | Obligación si se redistribuye |
|---|---|---|
| QuantCrypt (código Python) | MIT, © 2024 Mattias Aabmets | Conservar aviso de copyright y licencia en lo que derive de él |
| PQClean ML-KEM, ML-DSA (`clean`, `avx2`) | Dominio público / CC0 | Ninguna |
| PQClean ML-KEM, ML-DSA (`aarch64`) | MIT o CC0, por archivo | Conservar avisos en los archivos MIT |
| PQClean Falcon (`clean`, `avx2`) | MIT | Conservar aviso |
| PQClean Falcon (`aarch64`) | Apache-2.0 | Conservar aviso y licencia; indicar cambios |
| PQClean SPHINCS+ | CC0 1.0 | Ninguna |
| PQClean `common/` | Mezcla: dominio público (Keccak, SHA-2), MIT (AES de BearSSL, `randombytes`) | Conservar avisos MIT |
| Dependencias Python de runtime | MIT, BSD, Apache-2.0 (orjson 3.13 añade MPL-2.0, pero no se usa) | No se redistribuyen en la versión Rust |

Matices para la versión Rust:

- CC0 excluye expresamente la concesión de patentes. Es irrelevante si se usan implementaciones en Rust bajo MIT/Apache-2.0, como se propone.
- Si más adelante la GUI usa **Slint**, su licencia es GPL-3.0, *royalty-free* con condiciones o comercial. Tauri y egui no tienen ese problema.
- Conviene pasar `cargo deny check licenses` en CI desde el primer día.

Esto es un inventario técnico, no asesoramiento legal.

## 6. Estado del ecosistema upstream

Comprobado en GitHub el 16-12-2026:

- **`aabmets/quantcrypt` está archivado** (solo lectura). No se esperan nuevas versiones.
- **`PQClean/PQClean` está archivado** ([issue #604](https://github.com/PQClean/PQClean/issues/604)). No habrá parches para el código C poscuántico que usa.
- RustSec marca `pqcrypto-falcon` y `pqcrypto-sphincsplus` (los bindings Rust a PQClean) como sin mantenimiento por ese motivo.

Consecuencia: la migración no debe consistir en envolver PQClean desde Rust. Hay que pasar a implementaciones mantenidas.
