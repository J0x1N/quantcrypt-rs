# Vectores de ML-DSA

Subconjunto de los vectores oficiales de NIST para FIPS 204, tomados de
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
(commit `c719d09ba78c`, ficheros `internalProjection.json`).

Se conservan los grupos de la interfaz externa en modo *pure*, que es la que usa QuantCrypt-RS:

- `keygen.tsv`: semilla y SHA3-256 de la clave pública esperada. Los 75 casos.
- `siggen.tsv`: firma determinista; clave, mensaje, contexto y SHA3-256 de la firma esperada. 5 casos por nivel.
- `sigver.tsv`: verificación, con casos que deben aceptarse y que deben rechazarse. Los 45 casos.
