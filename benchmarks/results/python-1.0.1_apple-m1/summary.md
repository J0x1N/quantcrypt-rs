# Resultados del benchmark: QuantCrypt 1.0.1 (Python)

- Fecha: 2026-12-16T20:03:57+01:00
- Máquina: Apple M1, 8 núcleos, 16.0 GiB RAM
- Sistema: macOS 27.2.1 (arm64), Python 3.13.15
- Paquetes: quantcrypt 1.0.1, pycryptodomex 3.21.0, argon2-cffi 23.1.0, pydantic 2.10.6, cffi 1.17.1

Valores: mediana de N procesos independientes. «CPU» es (user+sys)/tiempo real; más de 100 % indica varios núcleos. «RAM pico» es el máximo de `ru_maxrss` entre las N ejecuciones.

| Modo | Operación | Tamaño | N | Tiempo (s) | Mín–máx (s) | MiB/s | CPU user (s) | CPU sys (s) | CPU | RAM pico (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| symmetric | cifrar | 1 MiB | 10 | 0.013 | 0.013–0.014 | 75.0 | 0.01 | 0.00 | 99 % | 65 |
| symmetric | descifrar | 1 MiB | 10 | 0.013 | 0.013–0.014 | 75.6 | 0.01 | 0.00 | 100 % | 65 |
| kem | cifrar | 1 MiB | 10 | 0.174 | 0.169–0.180 | 5.7 | 0.83 | 0.13 | 552 % | 1089 |
| kem | descifrar | 1 MiB | 10 | 0.176 | 0.170–0.243 | 5.7 | 0.83 | 0.13 | 542 % | 1089 |
| symmetric | cifrar | 100 MiB | 5 | 1.147 | 1.135–1.153 | 87.1 | 1.10 | 0.03 | 98 % | 73 |
| symmetric | descifrar | 100 MiB | 5 | 1.188 | 1.133–1.224 | 84.2 | 1.10 | 0.03 | 97 % | 73 |
| kem | cifrar | 100 MiB | 5 | 1.316 | 1.293–1.351 | 76.0 | 1.92 | 0.15 | 158 % | 1098 |
| kem | descifrar | 100 MiB | 5 | 1.313 | 1.293–1.328 | 76.2 | 1.92 | 0.15 | 159 % | 1096 |
| symmetric | cifrar | 1 GiB | 3 | 11.985 | 11.948–12.047 | 85.4 | 11.45 | 0.35 | 99 % | 153 |
| symmetric | descifrar | 1 GiB | 3 | 11.936 | 11.933–11.993 | 85.8 | 11.46 | 0.35 | 99 % | 129 |
| kem | cifrar | 1 GiB | 3 | 12.249 | 12.097–12.270 | 83.6 | 12.39 | 0.46 | 105 % | 1177 |
| kem | descifrar | 1 GiB | 3 | 12.166 | 12.166–12.180 | 84.2 | 12.30 | 0.45 | 105 % | 1153 |

Coste fijo por proceso, fuera de los tiempos anteriores: import de `quantcrypt` 108 ms (mediana), RAM tras los imports 63 MiB (mediana).
