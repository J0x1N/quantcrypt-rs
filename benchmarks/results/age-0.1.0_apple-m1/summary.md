# Formato nuevo (age poscuántico) frente a QuantCrypt 1.0.1

- Fecha: 2026-12-16T21:59:20+01:00
- Máquina: Apple M1, 8 núcleos, 16.0 GiB RAM
- Sistema: macOS 27.2.1 (arm64), Python 3.13.15, rustc 1.100.1 (20ddd0171 2026-11-25)

Mediana de N procesos independientes, con las variantes alternadas sobre el mismo archivo. Todo descifrado coincide en SHA-256 con el plaintext. Python se mide alrededor de la llamada a la librería (sin imports ni fsync) y Rust como proceso completo (con arranque y con fsync). El método y las variantes están descritos en `benchmarks/bench_age.py`.

## Cifrado

| Tamaño | Variante | N | Tiempo (s) | Mín–máx (s) | CPU user+sys (s) | RAM pico (MiB) | Frente a py-v1 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 MiB | py-v1 | 10 | 0.013 | 0.013–0.014 | 0.01 | 65 | 1.0× |
| 1 MiB | rs-v1 | 10 | 0.011 | 0.010–0.012 | 0.00 | 4 | 1.2× |
| 1 MiB | rs-age-1 | 10 | 0.011 | 0.010–0.012 | 0.01 | 8 | 1.2× |
| 1 MiB | rs-age | 10 | 0.011 | 0.010–0.011 | 0.01 | 8 | 1.2× |
| 1 MiB | py-kem | 10 | 0.169 | 0.163–0.261 | 0.97 | 1089 | 0.1× |
| 100 MiB | py-v1 | 5 | 1.135 | 1.134–1.142 | 1.13 | 72 | 1.0× |
| 100 MiB | rs-v1 | 7 | 0.174 | 0.165–0.182 | 0.27 | 7 | 6.5× |
| 100 MiB | rs-age-1 | 7 | 0.177 | 0.173–0.199 | 0.18 | 10 | 6.4× |
| 100 MiB | rs-age | 7 | 0.095 | 0.087–0.118 | 0.22 | 15 | 12.0× |
| 100 MiB | py-kem | 5 | 1.294 | 1.291–1.337 | 2.09 | 1096 | 0.9× |
| 1 GiB | py-v1 | 3 | 12.065 | 11.881–12.114 | 11.76 | 153 | 1.0× |
| 1 GiB | rs-v1 | 7 | 1.552 | 1.518–1.633 | 2.68 | 7 | 7.8× |
| 1 GiB | rs-age-1 | 7 | 1.614 | 1.589–2.869 | 1.80 | 10 | 7.5× |
| 1 GiB | rs-age | 7 | 0.566 | 0.553–0.881 | 2.17 | 15 | 21.3× |
| 1 GiB | py-kem | 3 | 12.417 | 12.232–12.443 | 12.76 | 1177 | 1.0× |

## Descifrado

| Tamaño | Variante | N | Tiempo (s) | Mín–máx (s) | CPU user+sys (s) | RAM pico (MiB) | Frente a py-v1 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 MiB | py-v1 | 10 | 0.013 | 0.013–0.014 | 0.01 | 65 | 1.0× |
| 1 MiB | rs-v1 | 10 | 0.012 | 0.011–0.013 | 0.01 | 6 | 1.1× |
| 1 MiB | rs-age-1 | 10 | 0.011 | 0.010–0.014 | 0.01 | 8 | 1.2× |
| 1 MiB | rs-age | 10 | 0.010 | 0.009–0.011 | 0.01 | 8 | 1.3× |
| 1 MiB | rs-age-pass | 10 | 0.051 | 0.051–0.053 | 0.05 | 41 | 0.3× |
| 1 MiB | py-kem | 10 | 0.171 | 0.168–0.212 | 0.97 | 1089 | 0.1× |
| 100 MiB | py-v1 | 5 | 1.145 | 1.134–1.187 | 1.14 | 70 | 1.0× |
| 100 MiB | rs-v1 | 7 | 0.268 | 0.262–0.279 | 0.37 | 9 | 4.3× |
| 100 MiB | rs-age-1 | 7 | 0.169 | 0.168–0.177 | 0.18 | 10 | 6.8× |
| 100 MiB | rs-age | 7 | 0.091 | 0.088–0.096 | 0.22 | 14 | 12.6× |
| 100 MiB | rs-age-pass | 7 | 0.128 | 0.125–0.139 | 0.26 | 47 | 8.9× |
| 100 MiB | py-kem | 5 | 1.308 | 1.294–1.344 | 2.08 | 1094 | 0.9× |
| 1 GiB | py-v1 | 3 | 12.629 | 12.411–12.754 | 11.86 | 129 | 1.0× |
| 1 GiB | rs-v1 | 7 | 2.598 | 2.529–2.818 | 3.80 | 18 | 4.9× |
| 1 GiB | rs-age-1 | 7 | 1.582 | 1.552–2.253 | 1.85 | 10 | 8.0× |
| 1 GiB | rs-age | 7 | 0.494 | 0.479–0.768 | 2.19 | 14 | 25.6× |
| 1 GiB | rs-age-pass | 7 | 0.654 | 0.521–1.342 | 2.25 | 47 | 19.3× |
| 1 GiB | py-kem | 3 | 12.446 | 12.315–12.891 | 12.83 | 1153 | 1.0× |

## De dónde sale la mejora (1 GiB)

| Paso | Cifrado | Descifrado |
|---|---:|---:|
| Cambiar Python por Rust, mismo algoritmo | 12.06 s → 1.55 s (7.8×) | 12.63 s → 2.60 s (4.9×) |
| Cambiar .kptn por age, 1 hilo | 1.55 s → 1.61 s (1.0×) | 2.60 s → 1.58 s (1.6×) |
| Repartir entre núcleos | 1.61 s → 0.57 s (2.9×) | 1.58 s → 0.49 s (3.2×) |
| **Total** | 12.06 s → 0.57 s (21.3×) | 12.63 s → 0.49 s (25.6×) |
