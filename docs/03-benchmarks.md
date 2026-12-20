# 03 · Benchmarks

Las primeras secciones miden el original en Python. Después vienen el [lector de `.kptn` en Rust](#resultados-en-rust-fase-1) (fase 1) y el [formato nuevo](#resultados-con-el-formato-nuevo-fases-2-a-4) (fases 2 a 4), que es la comparación completa.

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

## Resultados con el formato nuevo (fases 2 a 4)

age v1 con claves X-Wing (ML-KEM-768 + X25519), mismo M1, todas las variantes alternadas sobre los mismos archivos en una sola sesión. Datos completos: [summary.md](../benchmarks/results/age-0.1.0_apple-m1/summary.md) · [raw.json](../benchmarks/results/age-0.1.0_apple-m1/raw.json)

### El objetivo

| 1 GiB, configuración por defecto | Tiempo (mediana) | Peor de 7 | RAM pico | Objetivo |
|---|---:|---:|---:|---|
| Cifrar | **0,57 s** | 0,88 s | **15 MiB** | < 2 s y < 50 MiB ✅ |
| Descifrar, clave sin passphrase | **0,49 s** | 0,77 s | **14 MiB** | < 2 s y < 50 MiB ✅ |
| Descifrar, clave con passphrase | **0,65 s** | 1,34 s | **47 MiB** | < 2 s y < 50 MiB ✅ |

Tiempos de proceso completo, incluidos el arranque, el `fsync` final y, en la última fila, el Argon2id que abre la clave (32 MiB, 3 pasadas).

### Frente a QuantCrypt Python

| Tamaño | Operación | Python, simétrico | Python, ML-KEM-1024 | QuantCrypt-RS | Mejora |
|---:|---|---:|---:|---:|---:|
| 1 MiB | Cifrar | 0,013 s · 65 MiB | 0,169 s · 1.089 MiB | 0,011 s · 8 MiB | 1,2× / 15× |
| 1 MiB | Descifrar | 0,013 s · 65 MiB | 0,171 s · 1.089 MiB | 0,010 s · 8 MiB | 1,3× / 17× |
| 100 MiB | Cifrar | 1,14 s · 72 MiB | 1,29 s · 1.096 MiB | 0,095 s · 15 MiB | 12× / 14× |
| 100 MiB | Descifrar | 1,15 s · 70 MiB | 1,31 s · 1.094 MiB | 0,091 s · 14 MiB | 13× / 14× |
| 1 GiB | Cifrar | 12,07 s · 153 MiB | 12,42 s · 1.177 MiB | 0,57 s · 15 MiB | **21× / 22×** |
| 1 GiB | Descifrar | 12,63 s · 129 MiB | 12,45 s · 1.153 MiB | 0,49 s · 14 MiB | **26× / 25×** |

La columna de mejora compara con cada modo de Python, en ese orden. El que equivale a lo que hace QuantCrypt-RS (cifrar para una clave pública) es ML-KEM.

### Qué se debe a Rust y qué al formato

Cambiar de lenguaje, cambiar de formato y paralelizar son tres cosas distintas. Se han medido por separado, sobre 1 GiB:

| Paso | Cifrar | Descifrar |
|---|---:|---:|
| Python, `.kptn` | 12,06 s | 12,63 s |
| **1. Rust**, mismo algoritmo | 1,55 s — **7,8×** | 2,60 s — **4,9×** |
| **2. Formato age**, Rust, 1 hilo | 1,61 s — **1,0×** | 1,58 s — **1,6×** |
| **3. Varios núcleos**, Rust, age, 4 hilos | 0,57 s — **2,9×** | 0,49 s — **3,2×** |
| **Total** | **21×** | **26×** |

- **La mayor parte es Rust.** Las mismas primitivas (AES-256-EAX y cSHAKE256) pasan a usar las instrucciones AES del procesador.
- **El formato nuevo casi no acelera el cifrado por sí solo.** ChaCha20-Poly1305 en un hilo tarda lo mismo que v1 en dos (v1 calcula su máscara en un hilo auxiliar). Sí gasta un tercio menos de CPU: 1,80 s frente a 2,68 s.
- **En descifrado el formato aporta 1,6×**, porque v1 obliga a leer el archivo dos veces (autenticar y luego descifrar) y age autentica bloque a bloque en una sola pasada.
- **Paralelizar da otro 3×**, y también es mérito del formato: los bloques de age son independientes. El CMAC de v1 es secuencial y no se puede repartir.
- **Lo que más aporta el formato no es tiempo, es RAM con clave pública**: de 1.153 MiB a 14 MiB, porque desaparece el Argon2id de 1 GiB que v1 ejecutaba en cada archivo.

### Repetido tras la fase de endurecimiento

Se repitió la medición con el código de la fase de endurecimiento (limpieza de temporales ante señales, borrado de la memoria de trabajo de Argon2, comparación con `age`, límites de entrada). Datos: [primera repetición](../benchmarks/results/age-0.1.0_apple-m1-correcciones/summary.md) (Mac en uso, no comparable) y [segunda](../benchmarks/results/age-0.1.0_apple-m1-correcciones2/summary.md) (carga media ≈ 2, equipo no en reposo).

| 1 GiB, configuración por defecto | Referencia | Segunda repetición | RAM pico |
|---|---:|---:|---:|
| Cifrar | 0,57 s | 0,58 s | 15 MiB |
| Descifrar, clave sin passphrase | 0,49 s | 0,66 s | 14 MiB |
| Descifrar, clave con passphrase | 0,65 s | 0,78 s | 47 MiB |

Los tiempos de descifrado salieron más altos que en la referencia. **No es del código**: el mismo día, el binario anterior a los cambios tardó igual o más (mediana de 25 repeticiones alternadas sobre el mismo archivo: 1,10 s el anterior y 0,80 s el nuevo, con mínimos de 0,57 y 0,61 s), y el tiempo de CPU es idéntico (±3 %). El equipo estaba en uso y con el disco al 89 %. El objetivo (< 2 s y < 50 MiB) se cumple igualmente.

Comparación directa, binario anterior frente a nuevo, alternados sobre un archivo de 1 GiB (15 repeticiones):

| 1 GiB | CPU anterior | CPU nuevo | RAM anterior | RAM nuevo |
|---|---:|---:|---:|---:|
| Cifrar | 2,27 s | 2,28 s | 14,8 MiB | 14,8 MiB |
| Descifrar, clave sin passphrase | 2,31 s | 2,29 s | 14,5 MiB | 14,3 MiB |
| Descifrar, clave con passphrase | 2,31 s | 2,34 s | 46,8 MiB | 46,7 MiB |

Costes medibles de los cambios:
- Borrar la memoria de trabajo de Argon2: unos 3 ms con los 32 MiB de las claves nuevas y unos 0,1 s con el 1 GiB que usa `migrate` para abrir un `.kptn` cifrado con clave pública (0,21 s → 0,31 s en un archivo pequeño).
- Leer la entrada estándar por un hilo aparte, para que se pueda cancelar: +3 % de CPU y +1,5 MiB de RAM con 1 GiB por una tubería; el tiempo de pared no cambia. No afecta a la lectura de archivos.
- **Cada hilo de `--threads` añade en torno a 1,5 MiB** (cifrar 1 GiB: 10 MiB con 1 hilo, 15 con 4 y 59 con 32). Con 8 hilos y una clave protegida se superan los 50 MiB (≈ 53 MiB); por eso el valor por defecto es 4 y el máximo, 32.

### Método

- 7 repeticiones por variante en Rust a 100 MiB y 1 GiB, 3 o 5 en Python, 10 a 1 MiB.
- Python se cronometra alrededor de la llamada a la librería, sin intérprete ni imports y sin `fsync`; Rust, como proceso completo y con `fsync`. Las diferencias de método van en contra de Rust.
- El paso 1 en descifrado es el lector real sobre el mismo `.kptn`. En cifrado no existe ese programa, porque QuantCrypt-RS no escribe `.kptn`: se mide [`v1_cost`](../crates/quantcrypt-legacy/examples/v1_cost.rs), que hace el mismo trabajo por byte sin producir un archivo válido. No incluye cabecera ni relleno, que a este tamaño son despreciables.
- Caché de disco caliente. Con discos lentos o de red, manda el disco y la ventaja de paralelizar se reduce.
- En archivos pequeños con clave protegida, manda abrir la clave: 1 MiB tarda 0,051 s, de los que unos 40 ms son Argon2id.

## Reproducir

```bash
./benchmarks/setup.sh                # una vez
./benchmarks/run.sh                  # solo el original: ~3–4 min en un M1, ~3,5 GiB libres
./benchmarks/run.sh --quick          # prueba del arnés, ~5 s

# desglose por primitivas (~15 s)
uv run --python 3.13 --with pycryptodomex==3.21.0 --with cryptography benchmarks/profile_primitives.py

# formato nuevo frente a Python, con el desglose (~12 min en un M1, ~7 GiB libres)
cargo build --release --locked -p quantcrypt-cli
cargo build --release --locked -p quantcrypt-legacy --example decrypt --example v1_cost
benchmarks/.work/src/.venv/bin/python benchmarks/bench_age.py

# solo el lector de .kptn frente a Python (~3 min)
benchmarks/.work/src/.venv/bin/python benchmarks/bench_rust.py
```

Cada ejecución guarda `raw.json` y `summary.md` en `benchmarks/results/<fecha>/`. En un portátil, lanza los largos con `caffeinate -i` delante: si el equipo se duerme, los tiempos no valen.
