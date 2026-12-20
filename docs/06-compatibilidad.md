# 06 · Compatibilidad con los archivos, claves y firmas originales

## 1. Respuesta corta

| ¿QuantCrypt-RS podrá…? | Viabilidad |
|---|---|
| Descifrar archivos `.kptn` existentes | ✅ Sí. **Verificado** byte a byte |
| Usar claves ML-KEM `.qc` existentes | ✅ Sí. **Verificado** |
| Verificar firmas ML-DSA 44/65/87 existentes | ✅ Sí. **Verificado** |
| Verificar firmas SPHINCS+ existentes | ⚠️ No con `slh-dsa`. **Verificado que son incompatibles.** Requeriría una implementación de la ronda 3 |
| Verificar firmas Falcon existentes | ⚠️ No con `fn-dsa` (según su documentación; no probado). Requeriría Falcon ronda 3 |
| Escribir archivos `.kptn` nuevos | No. QuantCrypt-RS solo lee v1; lo nuevo se cifrará en formato `age` |

## 2. Cómo se ha comprobado

1. Se generaron 12 archivos `.kptn` con QuantCrypt 1.0.1 sin modificar y parámetros por defecto: los tres niveles de ML-KEM, y tamaños de 0 B, 1 B, 1.000 B, 4.096 B, 5.000 B, 70 KB, 300 KB y 1,5 MB.
2. Se escribió un descifrador desechable a partir de la especificación de la sección 3, **sin usar QuantCrypt, PQClean ni pycryptodome**: Keccak/cSHAKE/KMAC a mano, AES-CTR, CMAC, AES-SIV y Argon2id de `cryptography` (pyca), y ML-KEM de `kyber-py` (una implementación independiente de FIPS 203).
3. **Los 12 archivos se descifraron idénticos byte a byte** con las claves `.qc` originales.
4. En sentido inverso: un secreto encapsulado por `kyber-py` contra una clave pública de QuantCrypt fue decapsulado correctamente por QuantCrypt.
5. Las firmas ML-DSA-44, 65 y 87 generadas por `qclib sign` fueron verificadas por `dilithium-py` (FIPS 204 independiente, contexto vacío).
6. Las firmas SPHINCS+ 256f y 256s generadas por `qclib sign` fueron **rechazadas** por `slh-dsa` (FIPS 205), tanto en modo *pure* como en la interfaz sin prefijo de contexto. Como control, esa misma librería verifica sus propias firmas.

## 3. Especificación del formato v1

El original no documenta su formato. Esta es la especificación deducida del código y validada con el procedimiento anterior.

### 3.1 Contenedor `.kptn`

| Offset | Longitud | Contenido |
|---:|---:|---|
| 0 | 10 | `H`: longitud de la cabecera, decimal ASCII con ceros a la izquierda |
| 10 | 10 | `CS`: tamaño de bloque de plaintext, decimal ASCII |
| 20 | 80 | `AES-SIV.ciphertext(nonce ‖ tag_eax)` |
| 100 | 16 | Tag (V) de AES-SIV. pycryptodome lo coloca *después* del ciphertext; RFC 5297, antes |
| 116 | 64 | `salt` de Krypton |
| 180 | `H` | Cabecera (AAD de EAX) |
| 180 + `H` | resto | Ciphertext: N bloques de exactamente `CS + 1` bytes. N = 0 si el archivo estaba vacío |

### 3.2 Cabecera escrita por `KryptonKEM` y por `qclib`

| Longitud | Contenido |
|---:|---|
| 4 | `L`: longitud del nombre, decimal ASCII |
| `L` | Nombre del archivo original, UTF-8 |
| 32 | Salt de Argon2, en crudo |
| 768 / 1088 / 1568 | Ciphertext de ML-KEM-512 / 768 / 1024 |

La cabecera no indica qué KEM se usó: se deduce de la clave secreta.

### 3.3 Derivación de claves

```
ss      = ML-KEM.Decaps(sk, kem_ct)                              # 32 bytes
master  = Argon2id(password=ss, salt=salt_argon, v=19,
                   m=1048576 KiB, t=1, p=8, len=64)              # solo KryptonKEM

ctx     = SHA3-512(context ‖ "krypton")
          # context = "quantcrypt" por defecto en KryptonKEM y vacío por defecto en KryptonFile

prk     = KMAC256(K=master, X=salt_krypton, L=512 bits, S="")
T1      = KMAC256(K=prk, X=      u16le(1), L=512 bits, S=ctx)
T2      = KMAC256(K=prk, X= T1 ‖ u16le(2), L=512 bits, S=ctx)
T3      = KMAC256(K=prk, X= T2 ‖ u16le(3), L=512 bits, S=ctx)
k1, k2, k3 = T1, T2, T3
```

Con `KryptonFile` no hay Argon2: `master` es directamente la clave de 64 bytes del usuario.

### 3.4 Descifrado

```
nonce ‖ tag = AES-256-SIV.Open(key=k3, ad=[ctx], V=file[100:116], C=file[20:100])
              # nonce: 64 bytes, tag: 16 bytes

K   = k2[:32]
N   = OMAC_K(0, nonce)                  # OMAC_K(t, X) = CMAC_K( [t]_128 ‖ X )
ok  = tag == N ⊕ OMAC_K(1, cabecera) ⊕ OMAC_K(2, ciphertext)

obf    = AES-256-CTR(key=K, counter_inicial=N, ciphertext)   # contador de 128 bits, big-endian
padded = obf ⊕ cSHAKE256(X=k1, N="", S=ctx)[:len(obf)]       # un único flujo para todo el archivo

plaintext = concat( unpad_ISO7816_4(b) for b in bloques_de(padded, CS + 1) )
```

### 3.5 Tamaño de bloque automático

| Tamaño del plaintext | `CS` |
|---|---|
| ≤ 4 KiB | 1 KiB |
| ≤ 16 KiB | 4 KiB |
| ≤ 64 KiB | 16 KiB |
| ≤ 256 KiB | 64 KiB |
| ≤ 1 MiB | 256 KiB |
| ≤ *n* × 100 MiB, con *n* = 1…10 | *n* MiB (el menor *n* que cumpla) |
| > 1.000 MiB | 10 MiB |

El usuario puede forzar otro valor entre los permitidos: 1, 2, 4, …, 256 KiB o 1…10 MiB.

### 3.6 Claves y firmas

- **Claves (`.qc`)**: base64 estándar en líneas de 64 caracteres entre `-----BEGIN {ALG} {PUBLIC|SECRET} KEY-----` y `-----END …-----`, sin salto de línea final. `ALG` es `MLKEM512`, `MLKEM768`, `MLKEM1024`, `MLDSA44`, `MLDSA65`, `MLDSA87`, `FALCON512`, `FALCON1024`, `FASTSPHINCS` o `SMALLSPHINCS`.
- **Codificación interna**: la de PQClean. Para ML-KEM y ML-DSA, la clave secreta está en formato **expandido** (no la semilla de 32/64 bytes que prefieren las librerías nuevas).
- **Firmas (`.sig`)**: bytes crudos, sin envoltorio ni identificador de algoritmo. El mensaje firmado es `SHA3-512(archivo)`; en ML-DSA, con contexto vacío.

## 4. El lector de QuantCrypt-RS

Implementado en [`crates/quantcrypt-legacy`](../crates/quantcrypt-legacy/) (fase 1). Garantías:

- autentica el archivo completo antes de entregar ningún dato;
- devuelve un único error para cualquier problema con el contenido o con la clave;
- escribe en un temporal y solo lo mueve a su destino si todo ha ido bien;
- no sobrescribe archivos salvo que se pida expresamente;
- la ruta de salida la elige siempre quien llama.

### Cómo se ha validado

| Prueba | Resultado |
|---|---|
| Corpus congelado en `tests/fixtures/v1/` (34 archivos: simétricos y los tres ML-KEM, tamaños límite, contextos, cabeceras, bloques manuales, Argon2 por defecto y personalizado) | 34/34 idénticos. Corre en `cargo test` |
| Prueba diferencial en vivo, `tests/differential.py` (cifra Python, descifra Rust, parámetros al azar) | 2.000/2.000 idénticos |
| La misma, con un archivo por cada tramo de bloque automático de 2 a 10 MiB (100–900 MiB) | 9/9 idénticos |
| Tests de integridad, atomicidad, cancelación y manejo de claves | Corren en `cargo test` |
| Fuzzing (`fuzz/`): contenedor con clave simétrica, contenedor con clave ML-KEM y parser de claves `.qc`, 3 min cada uno | ~11,4 millones de entradas, ningún fallo |
| Capa STREAM propia frente al crate `age`: cifrado byte a byte idéntico, mismo veredicto sobre payloads alterados y sobre payloads bien autenticados pero mal estructurados (bloques finales vacíos, marcas de último bloque que faltan o sobran, contadores que saltan). Tests con generador determinista y tres objetivos de fuzzing (`stream_seal`, `stream_open`, `stream_structure`), algo más de 1 h cada uno en paralelo | ~571.000 ejecuciones, ninguna discrepancia |

### Cómo recuperar o migrar un archivo antiguo

Con la herramienta `quantcrypt` ([instalación y guía completa](08-uso.md)):

```bash
# 1. Una clave nueva, si no tienes
quantcrypt keygen -o mi.key

# 2a. Archivo hecho con qclib o con KryptonKEM
quantcrypt migrate --old-key mi-clave-secreta.qc -R mi.key.pub informe.kptn

# 2b. Archivo hecho con KryptonFile y una clave de 64 bytes
quantcrypt migrate --old-symmetric-key clave.bin -R mi.key.pub informe.kptn
```

El resultado es `informe.age`. El `.kptn` no se modifica ni se borra, y el contenido en claro no llega a escribirse en el disco.

Los 34 archivos del corpus, migrados y vueltos a descifrar, son idénticos byte a byte a los originales (corre en `cargo test`).

Para descifrar un `.kptn` sin migrarlo sigue estando el ejemplo del crate:

```bash
cargo run --release -p quantcrypt-legacy --example decrypt -- \
    informe.kptn informe.pdf --secret-key mi-clave-secreta.qc
```

## 5. Casos que necesitan información externa

Los archivos producidos por `qclib` usan los valores por defecto y no necesitan nada de esto. Los producidos con la API de Python pueden requerir que quien descifra indique:

- **Parámetros de Argon2** personalizados en `KryptonKEM`, incluida la longitud del salt: `--kdf KIB,PASADAS,CARRILES,SALT`.
- **`context`** personalizado en `KryptonKEM` o `KryptonFile`: `--context <hex>`.
- **Tamaño de bloque** distinto del automático (por ejemplo, fijado a mano, o heredado al reutilizar una misma instancia de `KryptonFile` para varios archivos): `--chunk-size <bytes>`. El lector no acepta por defecto un tamaño que no sea el automático.

Las cabeceras personalizadas de `KryptonFile` se leen sin opciones adicionales; su significado es de la aplicación.

## 6. Estrategia recomendada

- **Leer v1, no escribirlo.** Comando de descifrado compatible y un `migrate` que descifra v1 y vuelve a cifrar en el formato nuevo.
- Aislar todo lo de v1 en su propio crate, detrás de una *feature*, para poder retirarlo algún día.
- **Firmas**: soportar ML-DSA. Dejar Falcon y SPHINCS+ ronda 3 fuera de la primera versión y decidir después si hay usuarios que lo necesiten.
- **Congelar ya un corpus de archivos de prueba** generado con el original. QuantCrypt y PQClean están archivados; dentro de unos años puede no ser trivial volver a compilarlos.
