# Descifrado de `.kptn`: Python 1.0.1 frente a Rust

- Fecha: 2026-12-16T20:41:11+01:00
- Máquina: Apple M1, 8 núcleos, 16.0 GiB RAM
- Sistema: macOS 27.2.1 (arm64), Python 3.13.15, rustc 1.100.1 (20ddd0171 2026-11-25)

Mediana de N procesos independientes por implementación, alternadas sobre el mismo archivo. Todas las salidas coinciden en SHA-256 con el plaintext.

Python se mide alrededor de la llamada a la librería (sin intérprete ni imports, sin fsync). Rust se mide como proceso completo (con arranque y con fsync).

| Modo | Tamaño | N | Python (s) | Rust (s) | Rust mín–máx (s) | Mejora | Python RAM pico (MiB) | Rust RAM pico (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| symmetric | 1 MiB | 10 | 0.014 | 0.012 | 0.010–0.013 | 1.1× | 65 | 6 |
| kem | 1 MiB | 10 | 0.177 | 0.209 | 0.204–0.268 | 0.8× | 1089 | 1031 |
| symmetric | 100 MiB | 5 | 1.169 | 0.269 | 0.256–0.290 | 4.3× | 73 | 9 |
| kem | 100 MiB | 5 | 1.336 | 0.469 | 0.462–0.477 | 2.8× | 1095 | 1035 |
| symmetric | 1 GiB | 3 | 12.263 | 2.709 | 2.697–2.727 | 4.5× | 129 | 18 |
| kem | 1 GiB | 3 | 12.436 | 3.104 | 2.920–3.583 | 4.0× | 1153 | 1043 |

## CPU

| Modo | Tamaño | Python user+sys (s) | Rust user+sys (s) |
|---|---:|---:|---:|
| symmetric | 1 MiB | 0.01 | 0.01 |
| kem | 1 MiB | 0.98 | 0.91 |
| symmetric | 100 MiB | 1.16 | 0.38 |
| kem | 100 MiB | 2.11 | 1.27 |
| symmetric | 1 GiB | 12.08 | 3.89 |
| kem | 1 GiB | 13.03 | 4.85 |
