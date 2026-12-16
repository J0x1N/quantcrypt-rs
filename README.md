# QuantCrypt-RS

Migración a Rust de [QuantCrypt](https://github.com/aabmets/quantcrypt), la librería de cifrado poscuántico de archivos escrita en Python por [Mattias Aabmets](https://github.com/aabmets).

El objetivo es una biblioteca en Rust, una herramienta de terminal y, después, una aplicación gráfica multiplataforma.

> [!WARNING]
> Proyecto en desarrollo y sin auditar. No lo uses todavía como única protección de datos importantes.

## Qué hay hecho

| | Estado |
|---|---|
| Leer archivos `.kptn` de QuantCrypt 1.x (clave simétrica y ML-KEM 512/768/1024) | ✅ |
| Leer claves `.qc` de QuantCrypt 1.x | ✅ |
| Cifrar archivos nuevos en formato [age](https://age-encryption.org) con claves poscuánticas | ⬜ Fase 2 |
| Firmas ML-DSA | ⬜ Fase 3 |
| Herramienta de terminal | ⬜ Fase 4 |
| Aplicación gráfica | ⬜ Fase 6 |

No se escribirán archivos `.kptn`, y Falcon y SPHINCS+ (ronda 3) quedan fuera de la primera versión. El roadmap completo está en [docs/07-plan-de-migracion.md](docs/07-plan-de-migracion.md).

## Descifrar un archivo de QuantCrypt 1.x

Hace falta [Rust](https://rustup.rs) 1.89 o posterior.

```bash
cargo run --release -p quantcrypt-legacy --example decrypt -- \
    informe.kptn informe.pdf --secret-key mi-clave-secreta.qc
```

Para clave simétrica, contextos, tamaños de bloque o parámetros de Argon2 personalizados, ver [docs/06-compatibilidad.md](docs/06-compatibilidad.md).

## Rendimiento

Descifrar 1 GiB en un Apple M1, mismos archivos:

| | QuantCrypt 1.0.1 (Python) | QuantCrypt-RS |
|---|---:|---:|
| Clave simétrica | 12,3 s · 129 MiB de RAM | **2,7 s · 18 MiB de RAM** |
| ML-KEM-1024 | 12,4 s · 1.153 MiB de RAM | **3,1 s · 1.043 MiB de RAM** |

Metodología, tamaños menores y cómo reproducirlo: [docs/03-benchmarks.md](docs/03-benchmarks.md).

## Estructura

```
crates/quantcrypt          biblioteca pública (en construcción)
crates/quantcrypt-legacy   lector de .kptn y claves .qc v1
crates/quantcrypt-cli      herramienta de terminal (en construcción)
fuzz/                      objetivos de cargo-fuzz
tests/                     corpus de compatibilidad y prueba diferencial
benchmarks/                mediciones reproducibles
docs/                      análisis, compatibilidad y roadmap
original/                  QuantCrypt 1.0.1 sin modificar, como referencia
```

## Desarrollo

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Origen y atribución

Este repositorio es un fork de [aabmets/quantcrypt](https://github.com/aabmets/quantcrypt) y conserva su historial completo. El proyecto original se encuentra sin modificar en [`original/`](original/), con su propio README y su licencia.

El formato `.kptn`, la construcción Krypton y el formato de claves `.qc` son obra de Mattias Aabmets.

## Licencia

MIT. El aviso de copyright del proyecto original se conserva en [LICENSE](LICENSE).
