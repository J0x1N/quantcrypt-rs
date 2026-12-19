# Formato nuevo (age poscuántico) frente a QuantCrypt 1.0.1

- Fecha: 2026-12-19T20:58:56+01:00
- Máquina: Apple M1, 8 núcleos, 16.0 GiB RAM
- Sistema: macOS 27.2.1 (arm64), Python 3.13.15, rustc 1.100.1 (20ddd0171 2026-11-25)

Mediana de N procesos independientes, con las variantes alternadas sobre el mismo archivo. Todo descifrado coincide en SHA-256 con el plaintext. Python se mide alrededor de la llamada a la librería (sin imports ni fsync) y Rust como proceso completo (con arranque y con fsync). El método y las variantes están descritos en `benchmarks/bench_age.py`.

## Cifrado

| Tamaño | Variante | N | Tiempo (s) | Mín–máx (s) | CPU user+sys (s) | RAM pico (MiB) | Frente a py-v1 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 MiB | py-v1 | 10 | 0.014 | 0.013–0.015 | 0.01 | 65 | 1.0× |
| 1 MiB | rs-v1 | 10 | 0.011 | 0.009–0.012 | 0.00 | 4 | 1.3× |
| 1 MiB | rs-age-1 | 10 | 0.015 | 0.013–0.016 | 0.01 | 8 | 0.9× |
| 1 MiB | rs-age | 10 | 0.014 | 0.013–0.015 | 0.01 | 8 | 1.0× |
| 1 MiB | py-kem | 10 | 0.180 | 0.173–0.184 | 0.98 | 1089 | 0.1× |
| 100 MiB | py-v1 | 5 | 1.185 | 1.169–1.201 | 1.16 | 73 | 1.0× |
| 100 MiB | rs-v1 | 7 | 0.172 | 0.165–0.193 | 0.27 | 7 | 6.9× |
| 100 MiB | rs-age-1 | 7 | 0.176 | 0.171–0.202 | 0.19 | 10 | 6.7× |
| 100 MiB | rs-age | 7 | 0.075 | 0.071–0.077 | 0.23 | 15 | 15.8× |
| 100 MiB | py-kem | 5 | 1.335 | 1.334–1.380 | 2.14 | 1097 | 0.9× |
| 1 GiB | py-v1 | 3 | 12.294 | 12.245–12.433 | 12.04 | 153 | 1.0× |
| 1 GiB | rs-v1 | 7 | 1.619 | 1.603–1.695 | 2.73 | 7 | 7.6× |
| 1 GiB | rs-age-1 | 7 | 1.648 | 1.623–1.694 | 1.87 | 10 | 7.5× |
| 1 GiB | rs-age | 7 | 0.581 | 0.573–0.641 | 2.23 | 15 | 21.2× |
| 1 GiB | py-kem | 3 | 12.474 | 12.461–12.517 | 13.03 | 1178 | 1.0× |

## Descifrado

| Tamaño | Variante | N | Tiempo (s) | Mín–máx (s) | CPU user+sys (s) | RAM pico (MiB) | Frente a py-v1 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 MiB | py-v1 | 10 | 0.014 | 0.013–0.015 | 0.01 | 65 | 1.0× |
| 1 MiB | rs-v1 | 10 | 0.012 | 0.011–0.013 | 0.01 | 6 | 1.1× |
| 1 MiB | rs-age-1 | 10 | 0.014 | 0.013–0.016 | 0.01 | 8 | 1.0× |
| 1 MiB | rs-age | 10 | 0.015 | 0.014–0.027 | 0.01 | 8 | 0.9× |
| 1 MiB | rs-age-pass | 10 | 0.060 | 0.059–0.071 | 0.05 | 41 | 0.2× |
| 1 MiB | py-kem | 10 | 0.178 | 0.170–0.234 | 0.99 | 1089 | 0.1× |
| 100 MiB | py-v1 | 5 | 1.181 | 1.173–1.243 | 1.16 | 72 | 1.0× |
| 100 MiB | rs-v1 | 7 | 0.299 | 0.275–0.319 | 0.38 | 9 | 4.0× |
| 100 MiB | rs-age-1 | 7 | 0.174 | 0.171–0.200 | 0.18 | 10 | 6.8× |
| 100 MiB | rs-age | 7 | 0.073 | 0.071–0.084 | 0.22 | 14 | 16.3× |
| 100 MiB | rs-age-pass | 7 | 0.121 | 0.116–0.128 | 0.27 | 47 | 9.8× |
| 100 MiB | py-kem | 5 | 1.329 | 1.325–1.389 | 2.13 | 1093 | 0.9× |
| 1 GiB | py-v1 | 3 | 12.572 | 12.533–12.575 | 12.11 | 129 | 1.0× |
| 1 GiB | rs-v1 | 7 | 2.833 | 2.801–2.888 | 3.92 | 18 | 4.4× |
| 1 GiB | rs-age-1 | 7 | 1.665 | 1.645–2.019 | 1.90 | 10 | 7.5× |
| 1 GiB | rs-age | 7 | 0.660 | 0.610–0.689 | 2.30 | 14 | 19.0× |
| 1 GiB | rs-age-pass | 7 | 0.776 | 0.639–1.535 | 2.33 | 47 | 16.2× |
| 1 GiB | py-kem | 3 | 12.760 | 12.729–12.835 | 13.11 | 1153 | 1.0× |

## De dónde sale la mejora (1 GiB)

| Paso | Cifrado | Descifrado |
|---|---:|---:|
| Cambiar Python por Rust, mismo algoritmo | 12.29 s → 1.62 s (7.6×) | 12.57 s → 2.83 s (4.4×) |
| Cambiar .kptn por age, 1 hilo | 1.62 s → 1.65 s (1.0×) | 2.83 s → 1.67 s (1.7×) |
| Repartir entre núcleos | 1.65 s → 0.58 s (2.8×) | 1.67 s → 0.66 s (2.5×) |
| **Total** | 12.29 s → 0.58 s (21.2×) | 12.57 s → 0.66 s (19.0×) |
