# 07 · Plan de migración

## 1. Enfoque

No es una traducción línea a línea: el original usa un formato propio y depende de dos proyectos archivados. El plan es:

- **Formato nuevo** para todo lo que se cifre de ahora en adelante, sobre un estándar existente.
- **Lector seguro de v1** para no dejar atrás ningún archivo ni clave ML-KEM.
- **Biblioteca primero**; CLI y GUI son capas finas sobre ella.

Orden de prioridades cuando choquen: **seguridad > mantenibilidad > rendimiento**. El rendimiento sale en gran parte gratis de las decisiones de formato.

## 2. Decisiones

Aprobadas el 16-12-2026.

| # | Decisión | Resultado | Alternativa descartada |
|---|---|---|---|
| D1 | Formato de los archivos nuevos | **age con destinatarios poscuánticos** (ML-KEM-768 + X25519) | Formato propio con ML-KEM-1024 + AEAD STREAM |
| D2 | Escribir `.kptn` | **No. Solo leer y migrar** | Modo de escritura v1 para convivir con despliegues Python |
| D3 | Falcon y SPHINCS+ ronda 3 | **Fuera de la 1.0** | Verificación de solo lectura vendorizando el C de PQClean |

## 3. Estructura

Workspace de Cargo:

```
quantcrypt-rs/
├── crates/
│   ├── quantcrypt/          biblioteca pública: claves, cifrar, descifrar, firmar, verificar
│   ├── quantcrypt-legacy/   lector de .kptn y claves .qc v1. Aislado, tras una feature
│   └── quantcrypt-cli/      binario `quantcrypt`
├── apps/
│   └── desktop/             GUI (fase 6)
├── fuzz/                    objetivos de cargo-fuzz para todos los parsers
├── tests/fixtures/v1/       corpus generado con el original
├── benchmarks/              el arnés actual + equivalentes en Rust
├── docs/
└── original/                referencia, solo lectura
```

Reglas transversales:

- `#![forbid(unsafe_code)]` en los crates propios.
- Toda operación sobre archivos es en streaming, con escritura atómica, progreso y cancelación (la GUI los necesitará).
- Secretos en tipos propios con `zeroize` y `Debug` redactado.
- La biblioteca no imprime, no pregunta y no termina el proceso.
- Los algoritmos van detrás de *traits* propios; ningún tipo de un crate 0.x aparece en la API pública.

## 4. Roadmap

| Fase | Estado |
|---|---|
| 0 · Cimientos | ✅ Implementada. Pendiente: primera ejecución de la CI en GitHub |
| 1 · Lector v1 | ✅ Terminada |
| 2 · Cifrado nuevo | ⬜ Siguiente |
| 3 · Firmas | ⬜ |
| 4 · CLI | ⬜ |
| 5 · Endurecimiento y release 1.0 | ⬜ |
| 6 · Aplicación gráfica | ⬜ |

El tamaño es relativo entre fases (S, M, L). Cada fase termina en algo comprobable y no se pasa a la siguiente sin su criterio de salida.

### Fase 0 · Cimientos — S ✅
- Workspace, CI para macOS, Linux y Windows, `clippy`, `cargo-deny`.
- Generar y congelar `tests/fixtures/v1/` con el original.
- Prueba de integración mínima de los crates elegidos.

**Criterio de salida y resultado:**
- Los crates hacen lo que se esperaba de ellos, incluidos `ml-kem` con claves expandidas y `age` con claves poscuánticas. No hubo que cambiar ninguno.
- `fmt`, `clippy -D warnings`, tests y `cargo deny check` pasan en local (macOS arm64).
- **Pendiente:** ver la CI en verde en los tres sistemas. Los workflows están escritos y no se han ejecutado todavía en GitHub; Linux, Windows y el MSRV (1.89) están por comprobar.

### Fase 1 · Lector v1 — M ✅
- KMAC256, KKDF, EAX con nonce de 64 bytes, parser de `.kptn` y de claves `.qc`.
- Descifrado en dos pasadas con escritura atómica, progreso y cancelación. Ver [06-compatibilidad.md § 4](06-compatibilidad.md#4-el-lector-de-quantcrypt-rs).
- Fuzzing de ambos parsers.

**Criterio de salida y resultado:**
- Descifra el 100 % del corpus byte a byte: **34/34**, más de 2.000 archivos en pruebas diferenciales en vivo.
- Las garantías de integridad y de escritura segura están cubiertas por tests.
- 1 GiB en ≤ 4 s en el M1 de referencia: **2,7 s** (3,1 s con ML-KEM). Ver [03-benchmarks.md](03-benchmarks.md#resultados-en-rust-fase-1).

### Fase 2 · Cifrado nuevo — M
- Generación de claves; claves privadas protegidas con passphrase (Argon2id) y permisos `0600`.
- Cifrar y descifrar en streaming con el formato de D1. Uno o varios destinatarios.
- `migrate`: v1 → formato nuevo.

**Sale cuando:**
- roundtrip verificado con *property tests* sobre tamaños arbitrarios;
- cualquier bit alterado, truncamiento o reordenación hace fallar el descifrado y no deja salida en disco;
- si D1 = age: interoperabilidad en ambos sentidos con otra implementación de age;
- 1 GiB en **≤ 2 s** y RAM pico **< 50 MiB** en el M1 de referencia (hoy: 12 s y ~1,2 GiB).

### Fase 3 · Firmas — S
- ML-DSA 44/65/87 para firmar y verificar. SLH-DSA opcional tras una feature.
- Archivo de firma autodescriptivo: versión, algoritmo, identificador de clave.
- Verificación de firmas ML-DSA v1, marcadas como *legacy* en la salida.

**Sale cuando:** pasan los vectores de NIST ACVP y las firmas del corpus v1.

### Fase 4 · CLI — S/M
- `keygen`, `encrypt`, `decrypt`, `sign`, `verify`, `migrate`, `inspect`.
- Valores por defecto seguros para los archivos de salida; códigos de salida documentados; `--json` para scripts.
- `stdin`/`stdout` para usarse en tuberías.

**Sale cuando:** hay tests de integración del binario para cada comando, incluidos sus casos de error, en los tres sistemas.

### Fase 5 · Endurecimiento y release 1.0 — M
- Campañas largas de fuzzing; revisión de canales laterales en lo que sea código propio.
- Modelo de amenazas y especificación públicos; `SECURITY.md`.
- Benchmarks comparativos publicados con el mismo arnés.
- Binarios firmados para macOS, Linux y Windows; Homebrew.
- **Revisión externa** antes de recomendarlo para datos reales, sobre todo del lector v1 y de la gestión de claves.

**Sale cuando:** no quedan hallazgos altos o críticos abiertos.

### Fase 6 · Aplicación gráfica — L
- Tauri 2 sobre `quantcrypt`, sin lógica criptográfica en la UI.
- Arrastrar para cifrar y descifrar, gestión de claves y destinatarios, progreso y cancelación, asistente de migración de `.kptn`.
- Las claves privadas y las passphrases no cruzan al webview más de lo imprescindible.

**Sale cuando:** instaladores funcionando en los tres sistemas y una ronda de pruebas con usuarios no técnicos.

## 5. Qué se conserva, qué cambia, qué se elimina

| Original | QuantCrypt-RS |
|---|---|
| ML-KEM 512/768/1024 | Se conserva (lectura v1); el formato nuevo depende de D1 |
| ML-DSA 44/65/87 | Se conserva |
| Falcon, SPHINCS+ ronda 3 | Fuera de la 1.0 (D3) |
| Cifrador Krypton | Solo lectura |
| Argon2 sobre el secreto del KEM | Solo lectura v1; se sustituye por HKDF |
| Argon2 para contraseñas | Se conserva, para proteger claves privadas |
| `Argon2.Hash` (hash de contraseñas para servicios online) | Se elimina: no es parte de una herramienta de cifrado de archivos |
| `KKDF` como API pública | Interno de `quantcrypt-legacy` |
| `qclib compile`, `qclib remove` | Se eliminan: lo resuelven Cargo y las features |

## 6. Riesgos

| Riesgo | Probabilidad | Mitigación |
|---|---|---|
| Un crate poscuántico 0.x tiene un fallo o rompe su API | Alta (ya ha habido advisories en 2025 y 2026) | Traits propios, versiones fijadas, `cargo-deny` en CI, vectores ACVP |
| Deja de poder generarse material de prueba v1 | Media | Congelar el corpus en la fase 0 |
| Alguna variante de uso de v1 no está cubierta por la especificación | Media | La validación ha cubierto los valores por defecto; ampliar el corpus con contextos, cabeceras y tamaños de bloque manuales |
| Canales laterales en implementaciones en Rust puro | Media | Preferir implementaciones que se declaran de tiempo constante, hibridar con X25519, revisión externa |
| FIPS 206 (Falcon) sale distinto de lo previsto | Alta | No adoptar FN-DSA hasta que exista estándar y crate estable |
| Crecimiento del alcance hacia la GUI antes de tiempo | Media | La fase 6 no empieza hasta que haya 1.0 de biblioteca y CLI |

## 7. Siguiente paso concreto

Fase 2, empezando por generar claves y hacer el roundtrip cifrar/descifrar con `age` en streaming, con pruebas de interoperabilidad contra otra implementación de age desde el principio.
