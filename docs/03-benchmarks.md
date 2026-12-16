# 03 · Benchmarks

Las primeras secciones miden el original en Python. Los resultados del lector en Rust están en [Resultados en Rust](#resultados-en-rust-fase-1).

## El original

QuantCrypt 1.0.1 en un Apple M1 (8 núcleos, 16 GB), macOS 27.2.1, Python 3.13.15, conectado a corriente, 16-12-2026.

Datos completos: [summary.md](../benchmarks/results/python-1.0.1_apple-m1/summary.md) · [raw.json](../benchmarks/results/python-1.0.1_apple-m1/raw.json)

## Metodología

- Dos modos: **simétrico** (`KryptonFile`, clave de 64 bytes) y **KEM** (`KryptonKEM` con ML-KEM-1024 y parámetros por defecto, que es lo que ejecuta `qclib`).
- Cada medición en un **proceso nuevo**, para que el pico de RAM sea el de esa operación.
- Se cronometra la llamada a la librería. El arranque de Python y los imports quedan fuera (import: ~110 ms; RAM base: ~63 MiB).
- 10 repeticiones a 1 MiB, 5 a 100 MiB, 3 a 1 GiB. Se muestra la mediana (RAM: el máximo).
- Cada archivo descifrado se compara por SHA-256 con el original.
- Entrada pseudoaleatoria con semilla fija. Caché de disco caliente.

## Resultados

| Tamaño | Operación | Modo | Tiempo | MiB/s | CPU | RAM pico |
|---:|---|---|---:|---:|---:|---:|
| 1 MiB | Cifrar | Simétrico | 0,013 s | 75 | 99 % | 65 MiB |
| 1 MiB | Descifrar | Simétrico | 0,013 s | 76 | 100 % | 65 MiB |
| 1 MiB | Cifrar | KEM | 0,174 s | 5,7 | 552 % | **1.089 MiB** |
| 1 MiB | Descifrar | KEM | 0,176 s | 5,7 | 542 % | **1.089 MiB** |
| 100 MiB | Cifrar | Simétrico | 1,15 s | 87 | 98 % | 73 MiB |
| 100 MiB | Descifrar | Simétrico | 1,19 s | 84 | 97 % | 73 MiB |
| 100 MiB | Cifrar | KEM | 1,32 s | 76 | 158 % | **1.098 MiB** |
| 100 MiB | Descifrar | KEM | 1,31 s | 76 | 159 % | **1.096 MiB** |
| 1 GiB | Cifrar | Simétrico | 11,99 s | 85 | 99 % | 153 MiB |
| 1 GiB | Descifrar | Simétrico | 11,94 s | 86 | 99 % | 129 MiB |
| 1 GiB | Cifrar | KEM | 12,25 s | 84 | 105 % | **1.177 MiB** |
| 1 GiB | Descifrar | KEM | 12,17 s | 84 | 105 % | **1.153 MiB** |

CPU = (user + sys) / tiempo real. Por encima de 100 % hay varios núcleos trabajando.

## Lectura

1. **El rendimiento tiene un techo de ~85 MiB/s en un solo núcleo**, cifrando o descifrando. A partir de 100 MiB escala linealmente.
2. **El coste de la parte poscuántica es despreciable.** La diferencia entre KEM y simétrico es un fijo de ~160 ms, y es Argon2, no ML-KEM.
3. **En archivos pequeños manda Argon2**: el 93 % del tiempo de cifrar 1 MiB, y multiplica la RAM por 17. Cifrar 1.000 archivos pequeños reservaría y llenaría 1 GiB de memoria 1.000 veces.
4. **La RAM no depende apenas del tamaño del archivo** (streaming por bloques de hasta 10 MiB). La excepción es `decrypt_to_memory`, que no se mide aquí y además concatena `bytes` en bucle.
5. **La dispersión es baja**: menos de ±5 % respecto a la mediana, salvo un atípico de 0,243 s en descifrado KEM de 1 MiB.

## Dónde se va el tiempo

Mismas primitivas, aisladas, sobre 100 MiB en la misma máquina (mediana de 5):

| Etapa | pycryptodome (lo que usa hoy) | Nativo (OpenSSL) | Diferencia |
|---|---:|---:|---:|
| cSHAKE256 / SHAKE256 (máscara) | 513 MiB/s | 636 MiB/s | 1,2× |
| AES-256-CTR | 230 MiB/s | 7.778 MiB/s | **34×** |
| AES-256-CMAC | 214 MiB/s | 1.071 MiB/s | **5×** |
| AES-256-EAX (CTR + OMAC) | 111 MiB/s | — | |
| XOR de la máscara | 11.567 MiB/s | — | irrelevante |
| *Referencia:* AES-256-GCM | — | 6.088 MiB/s | |
| *Referencia:* ChaCha20-Poly1305 | — | 1.696 MiB/s | |

De los ~1,15 s que tarda cifrar 100 MiB, unos 0,90 s (**~80 %**) son AES-EAX y unos 0,20 s (**~17 %**) son cSHAKE256. Python en sí, pydantic y la E/S son marginales.

## Resultados en Rust (fase 1)

Descifrado de los mismos archivos `.kptn`, mismo M1, ambas implementaciones alternadas en la misma sesión. Datos completos: [summary.md](../benchmarks/results/rust-0.1.0_apple-m1/summary.md) · [raw.json](../benchmarks/results/rust-0.1.0_apple-m1/raw.json)

| Tamaño | Modo | Python | Rust | Mejora | RAM Python | RAM Rust |
|---:|---|---:|---:|---:|---:|---:|
| 1 MiB | Simétrico | 0,014 s | 0,012 s | 1,1× | 65 MiB | **6 MiB** |
| 1 MiB | KEM | 0,177 s | 0,209 s | 0,8× | 1.089 MiB | 1.031 MiB |
| 100 MiB | Simétrico | 1,17 s | 0,27 s | **4,3×** | 73 MiB | **9 MiB** |
| 100 MiB | KEM | 1,34 s | 0,47 s | **2,8×** | 1.095 MiB | 1.035 MiB |
| 1 GiB | Simétrico | 12,26 s | 2,71 s | **4,5×** | 129 MiB | **18 MiB** |
| 1 GiB | KEM | 12,44 s | 3,10 s | **4,0×** | 1.153 MiB | 1.043 MiB |

Medianas de 10, 5 y 3 procesos según el tamaño. Python se cronometra alrededor de la llamada a la librería, sin intérprete ni imports y sin `fsync`; Rust, como proceso completo y con `fsync`. Las diferencias de método van en contra de Rust.

Cómo leerlo:

- **El objetivo de la fase 1 (1 GiB en ≤ 4 s) se cumple.** El lector hace dos pasadas sobre el archivo (autenticar y descifrar) y calcula la máscara cSHAKE256 en un hilo aparte.
- **Sin Argon2, la RAM deja de ser un problema**: menos de 20 MiB para 1 GiB.
- **Con clave pública la RAM no baja**, porque el formato v1 obliga a ejecutar el Argon2id de 1 GiB con el que se cifró. Eso solo lo resuelve el formato nuevo (fase 2).
- **En archivos pequeños con clave pública no hay mejora** (unos 30 ms más lento): casi todo el tiempo es ese Argon2, y la implementación en C de argon2-cffi es algo más rápida que el crate `argon2`.
- El cifrado no se compara: QuantCrypt-RS no escribe `.kptn`.

## Reproducir

```bash
./benchmarks/setup.sh                # una vez
./benchmarks/run.sh                  # ~3–4 min en un M1; necesita ~3,5 GiB libres
./benchmarks/run.sh --quick          # prueba del arnés, ~5 s

# desglose por primitivas (~15 s)
uv run --python 3.13 --with pycryptodomex==3.21.0 --with cryptography benchmarks/profile_primitives.py
```

Cada ejecución guarda `raw.json` y `summary.md` en `benchmarks/results/<fecha>/`.

Comparación con Rust (~3 min en un M1):

```bash
cargo build --release --locked -p quantcrypt-legacy --example decrypt
benchmarks/.work/src/.venv/bin/python benchmarks/bench_rust.py
```
