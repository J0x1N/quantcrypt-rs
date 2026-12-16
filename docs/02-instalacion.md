# 02 · Instalación y verificación del original

**Resultado: el proyecto original se instala, compila y funciona.** Pasa sus 123 tests y los 10 algoritmos funcionan de punta a punta desde el CLI.

## Entorno

| | |
|---|---|
| Máquina | Apple M1, 8 núcleos, 16 GB RAM |
| Sistema | macOS 27.2.1, arm64 |
| Python | 3.13.15, gestionado por uv (no toca el Python del sistema) |
| Dependencias | Las exactas de `uv.lock` (`uv sync --frozen`) |
| PQClean | Commit `448c71a`, el que fija el propio proyecto |

## Reproducir

Requisitos: [uv](https://docs.astral.sh/uv/), un compilador de C (en macOS, Xcode Command Line Tools) e Internet. Desde la raíz del repositorio:

```bash
./benchmarks/setup.sh                 # ~45 s en el M1
cd benchmarks/.work/src
source .venv/bin/activate
pytest                                # suite del proyecto original
qclib --help
```

El script copia `original/` a `benchmarks/.work/src` y trabaja allí. Se hace así por dos motivos: la compilación escribe binarios y fuentes de PQClean dentro del árbol del proyecto, y el compilador de QuantCrypt parchea `setuptools` in situ. `original/` queda intacto.

## Verificaciones realizadas

### Compilación
Los 10 algoritmos compilan en variante `clean` en unos 35–40 s, sin cambios en el código. En macOS el propio proyecto excluye las variantes optimizadas (`ExcludedCombinations` en `constants.py`).

### Tests del proyecto

```
123 passed in 44.46s
Required test coverage of 90.0% reached. Total coverage: 99.90%
```

### Prueba de punta a punta con el CLI

Además de los tests (que usan parámetros de Argon2 reducidos), se ejecutó `qclib` con la configuración por defecto sobre un archivo aleatorio de 3 MB:

| Algoritmo | Operaciones | Resultado |
|---|---|---|
| ML-KEM-512 / 768 / 1024 | keygen → encrypt → decrypt | OK, salida idéntica byte a byte |
| ML-DSA-44 / 65 / 87 | keygen → sign → verify | OK (firmas de 2.420 / 3.309 / 4.627 B) |
| Falcon-512 / 1024 | keygen → sign → verify | OK (firmas de 657 / 1.265 B) |
| SPHINCS+ 256f / 256s | keygen → sign → verify | OK (firmas de 49.856 / 29.792 B) |

## Avisos para quien lo use

- En `keygen`, **las opciones van antes del algoritmo**. por ejemplo, `qclib keygen -N MLKEM768`.
- El original se instala aquí como referencia para pruebas y benchmarks. Trabajar siempre sobre copias de los archivos.
- Cada `encrypt` / `decrypt` con clave pública reserva ~1,1 GB de RAM por el Argon2 por defecto, con independencia del tamaño del archivo.
