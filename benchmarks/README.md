# Benchmarks

Miden tiempo, CPU y RAM de cifrar y descifrar archivos con QuantCrypt 1.0.1 (el proyecto de `../original/`) y con QuantCrypt-RS, tanto el lector de `.kptn` como el formato nuevo.

## Uso

Requisitos: [uv](https://docs.astral.sh/uv/), un compilador de C, Internet para la primera ejecución y ~3,5 GiB de disco libres. Probado en macOS 27 arm64; los scripts están pensados para macOS y Linux (usan `resource`, así que no corren en Windows).

```bash
./setup.sh            # instala el original en .work/ (aislado, ~45 s). Solo la primera vez
./run.sh              # 1 MiB, 100 MiB y 1 GiB, ambos modos (~3-4 min en un Apple M1)
./run.sh --quick      # comprobación rápida del arnés (~5 s)
./run.sh --sizes 100 --modes symmetric --reps 10

uv run --python 3.13 --with pycryptodomex==3.21.0 --with cryptography profile_primitives.py

# Python frente a Rust, sobre los mismos archivos (~3 min; --quick para probar el arnés)
cargo build --release --locked -p quantcrypt-legacy --example decrypt
.work/src/.venv/bin/python bench_rust.py

# Formato nuevo frente a Python, separando lenguaje, formato y paralelismo (~12 min, ~7 GiB)
cargo build --release --locked -p quantcrypt-cli
cargo build --release --locked -p quantcrypt-legacy --example decrypt --example v1_cost
.work/src/.venv/bin/python bench_age.py
```

## Contenido

| Archivo | Qué es |
|---|---|
| `setup.sh` | Copia `../original/` a `.work/src`, instala con `uv sync --frozen` y compila PQClean. No escribe en `original/` |
| `run.sh` | Ejecuta `bench.py` con ese entorno |
| `bench.py` | El benchmark. Un proceso por medición; verifica cada roundtrip por SHA-256 |
| `bench_rust.py` | Descifrado en Python y en Rust, alternados sobre los mismos archivos; verifica cada salida por SHA-256 |
| `bench_age.py` | Formato nuevo frente a Python y frente a v1 en Rust, con el desglose de dónde sale cada mejora |
| `../tests/budget.py` | Comprueba el objetivo de memoria (< 50 MiB con 1 GiB) y, si se pide, un tiempo máximo; lo ejecuta también la CI |
| `profile_primitives.py` | Desglose del coste por primitiva, y referencia con OpenSSL |
| `results/` | Una carpeta por ejecución, con `summary.md` y `raw.json` (este último guarda también el commit, si el árbol tenía cambios, el compilador, el SHA-256 de cada binario y si el equipo iba con batería) |
| `.work/` | Entorno virtual y temporales. Ignorado por git; se puede borrar |

## Resultados de referencia

- Original: [`results/python-1.0.1_apple-m1/summary.md`](results/python-1.0.1_apple-m1/summary.md)
- Lector de `.kptn`, Python frente a Rust: [`results/rust-0.1.0_apple-m1/summary.md`](results/rust-0.1.0_apple-m1/summary.md)
- Formato nuevo: [`results/age-0.1.0_apple-m1/summary.md`](results/age-0.1.0_apple-m1/summary.md)
- Formato nuevo, repetido tras la fase de endurecimiento: [`results/age-0.1.0_apple-m1-correcciones2/summary.md`](results/age-0.1.0_apple-m1-correcciones2/summary.md) (y una primera repetición con el Mac en uso, en `results/age-0.1.0_apple-m1-correcciones/`). Los tiempos de pared no son comparables con los de la referencia: ver las notas `NOTA.md` de cada carpeta y `docs/03-benchmarks.md`

La interpretación está en [`../docs/03-benchmarks.md`](../docs/03-benchmarks.md).

Los tiempos solo son comparables entre ejecuciones en la misma máquina, conectada a corriente y sin otra carga.
