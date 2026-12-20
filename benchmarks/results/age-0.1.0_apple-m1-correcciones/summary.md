# Formato nuevo (age poscuántico) frente a QuantCrypt 1.0.1

- Fecha: 2026-12-19T19:34:23+01:00
- Máquina: Apple M1, 8 núcleos, 16.0 GiB RAM
- Sistema: macOS 27.2.1 (arm64), Python 3.13.15, rustc 1.100.1 (20ddd0171 2026-11-25)

Mediana de N procesos independientes, con las variantes alternadas sobre el mismo archivo. Todo descifrado coincide en SHA-256 con el plaintext. Python se mide alrededor de la llamada a la librería (sin imports ni fsync) y Rust como proceso completo (con arranque y con fsync). El método y las variantes están descritos en `benchmarks/bench_age.py`.

## Cifrado

| Tamaño | Variante | N | Tiempo (s) | Mín–máx (s) | CPU user+sys (s) | RAM pico (MiB) | Frente a py-v1 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 MiB | py-v1 | 10 | 0.013 | 0.013–0.015 | 0.01 | 65 | 1.0× |
| 1 MiB | rs-v1 | 10 | 0.010 | 0.008–0.011 | 0.00 | 4 | 1.3× |
| 1 MiB | rs-age-1 | 10 | 0.011 | 0.010–0.012 | 0.01 | 8 | 1.2× |
| 1 MiB | rs-age | 10 | 0.011 | 0.009–0.011 | 0.01 | 8 | 1.2× |
| 1 MiB | py-kem | 10 | 0.188 | 0.177–0.672 | 0.95 | 1089 | 0.1× |
| 100 MiB | py-v1 | 5 | 1.446 | 1.257–1.646 | 1.33 | 78 | 1.0× |
| 100 MiB | rs-v1 | 7 | 0.190 | 0.174–0.355 | 0.30 | 7 | 7.6× |
| 100 MiB | rs-age-1 | 7 | 0.179 | 0.170–0.246 | 0.20 | 10 | 8.1× |
| 100 MiB | rs-age | 7 | 0.092 | 0.066–0.146 | 0.26 | 15 | 15.8× |
| 100 MiB | py-kem | 5 | 1.742 | 1.380–2.649 | 2.34 | 1100 | 0.8× |
| 1 GiB | py-v1 | 3 | 13.182 | 12.253–13.227 | 12.43 | 153 | 1.0× |
| 1 GiB | rs-v1 | 7 | 1.611 | 1.556–1.821 | 2.71 | 7 | 8.2× |
| 1 GiB | rs-age-1 | 7 | 1.593 | 1.565–1.696 | 1.84 | 10 | 8.3× |
| 1 GiB | rs-age | 7 | 0.545 | 0.538–0.620 | 2.21 | 15 | 24.2× |
| 1 GiB | py-kem | 3 | 12.643 | 12.371–13.585 | 13.15 | 1178 | 1.0× |

## Descifrado

| Tamaño | Variante | N | Tiempo (s) | Mín–máx (s) | CPU user+sys (s) | RAM pico (MiB) | Frente a py-v1 |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 MiB | py-v1 | 10 | 0.014 | 0.013–0.023 | 0.01 | 65 | 1.0× |
| 1 MiB | rs-v1 | 10 | 0.013 | 0.011–0.040 | 0.01 | 6 | 1.1× |
| 1 MiB | rs-age-1 | 10 | 0.011 | 0.010–0.022 | 0.01 | 8 | 1.3× |
| 1 MiB | rs-age | 10 | 0.011 | 0.010–0.018 | 0.01 | 8 | 1.4× |
| 1 MiB | rs-age-pass | 10 | 0.066 | 0.056–0.179 | 0.06 | 41 | 0.2× |
| 1 MiB | py-kem | 10 | 0.294 | 0.194–0.820 | 1.09 | 1090 | 0.0× |
| 100 MiB | py-v1 | 5 | 1.306 | 1.272–1.499 | 1.24 | 75 | 1.0× |
| 100 MiB | rs-v1 | 7 | 0.310 | 0.281–0.367 | 0.41 | 9 | 4.2× |
| 100 MiB | rs-age-1 | 7 | 0.186 | 0.167–0.197 | 0.20 | 10 | 7.0× |
| 100 MiB | rs-age | 7 | 0.077 | 0.071–0.106 | 0.24 | 14 | 16.9× |
| 100 MiB | rs-age-pass | 7 | 0.116 | 0.112–0.144 | 0.28 | 47 | 11.2× |
| 100 MiB | py-kem | 5 | 1.586 | 1.551–1.719 | 2.32 | 1095 | 0.8× |
| 1 GiB | py-v1 | 3 | 12.386 | 12.302–12.864 | 11.92 | 129 | 1.0× |
| 1 GiB | rs-v1 | 7 | 2.757 | 2.671–2.818 | 3.84 | 18 | 4.5× |
| 1 GiB | rs-age-1 | 7 | 1.610 | 1.570–2.019 | 1.85 | 10 | 7.7× |
| 1 GiB | rs-age | 7 | 0.685 | 0.553–1.118 | 2.23 | 14 | 18.1× |
| 1 GiB | rs-age-pass | 7 | 0.949 | 0.620–3.021 | 2.27 | 47 | 13.1× |
| 1 GiB | py-kem | 3 | 12.930 | 12.611–13.045 | 12.84 | 1153 | 1.0× |

## De dónde sale la mejora (1 GiB)

| Paso | Cifrado | Descifrado |
|---|---:|---:|
| Cambiar Python por Rust, mismo algoritmo | 13.18 s → 1.61 s (8.2×) | 12.39 s → 2.76 s (4.5×) |
| Cambiar .kptn por age, 1 hilo | 1.61 s → 1.59 s (1.0×) | 2.76 s → 1.61 s (1.7×) |
| Repartir entre núcleos | 1.59 s → 0.54 s (2.9×) | 1.61 s → 0.69 s (2.3×) |
| **Total** | 13.18 s → 0.54 s (24.2×) | 12.39 s → 0.69 s (18.1×) |
