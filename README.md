# QuantCrypt-RS

Migración a Rust de [QuantCrypt](https://github.com/aabmets/quantcrypt), la librería de cifrado poscuántico de archivos escrita en Python por [Mattias Aabmets](https://github.com/aabmets).

El objetivo es una biblioteca en Rust, una herramienta de terminal y, después, una aplicación gráfica multiplataforma.

> [!WARNING]
> Proyecto en desarrollo y sin auditar. No lo uses todavía como única protección de datos importantes.

## Qué hay hecho

| | Estado |
|---|---|
| Cifrar archivos en formato [age](https://age-encryption.org) con claves poscuánticas (ML-KEM-768 + X25519) | ✅ |
| Firmar y verificar con ML-DSA | ✅ |
| Herramienta de terminal `quantcrypt` | ✅ |
| Leer y migrar archivos `.kptn` y claves `.qc` de QuantCrypt 1.x | ✅ |
| Auditoría externa y versión 1.0 | ⬜ Fase 5 |
| Aplicación gráfica | ⬜ Fase 6 |

No se escriben archivos `.kptn`, y Falcon y SPHINCS+ (ronda 3) quedan fuera de la primera versión. El roadmap completo está en [docs/07-plan-de-migracion.md](docs/07-plan-de-migracion.md).

## Empezar

Hace falta [Rust](https://rustup.rs) 1.89 o posterior.

```bash
cargo install --locked --path crates/quantcrypt-cli

quantcrypt keygen -o mi.key                          # crea mi.key y mi.key.pub
quantcrypt encrypt -R mi.key.pub informe.pdf         # → informe.pdf.age
quantcrypt decrypt -i mi.key informe.pdf.age -o copia.pdf

# Un archivo de QuantCrypt 1.x
quantcrypt migrate --old-key clave-antigua.qc -R mi.key.pub informe.kptn
```

Firmas, claves, scripts, formatos y límites conocidos: [docs/08-uso.md](docs/08-uso.md).

## Rendimiento

1 GiB en un Apple M1:

| | QuantCrypt 1.0.1 (Python, ML-KEM-1024) | QuantCrypt-RS |
|---|---:|---:|
| Cifrar | 12,4 s · 1.177 MiB de RAM | **0,57 s · 15 MiB de RAM** |
| Descifrar | 12,4 s · 1.153 MiB de RAM | **0,49 s · 14 MiB de RAM** |
| Descifrar, con la clave protegida por passphrase | — | **0,65 s · 47 MiB de RAM** |

Metodología, qué parte se debe a Rust y qué parte al formato, y cómo reproducirlo: [docs/03-benchmarks.md](docs/03-benchmarks.md).

## Estructura

```
crates/quantcrypt          biblioteca pública
crates/quantcrypt-legacy   lector de .kptn y claves .qc v1
crates/quantcrypt-cli      herramienta de terminal
fuzz/                      objetivos de cargo-fuzz
tests/                     corpus de compatibilidad, vectores de prueba e interoperabilidad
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
