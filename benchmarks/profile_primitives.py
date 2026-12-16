#!/usr/bin/env python3
"""
Desglosa el coste del cifrado Krypton por etapas, con las mismas llamadas a pycryptodome
que hace QuantCrypt 1.0.1, y lo compara con implementaciones nativas de las mismas
primitivas (OpenSSL, vía `hashlib` y `cryptography`) en la misma máquina.

Las cifras nativas son una referencia de lo alcanzable, NO un benchmark de Rust.

Uso:  uv run --python 3.13 --with pycryptodomex==3.21.0 --with cryptography profile_primitives.py
"""
import hashlib
import os
import statistics
import time

from Cryptodome.Cipher import AES
from Cryptodome.Hash import CMAC as PCMAC, cSHAKE256
from Cryptodome.Util.strxor import strxor
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.cmac import CMAC

N = 100 * 1024 ** 2
REPS = 5
data = os.urandom(N)
key = os.urandom(32)


def bench(label, fn):
    times = []
    for _ in range(REPS):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    t = statistics.median(times)
    print(f"| {label:42} | {t:6.3f} | {100 / t:7.0f} |", flush=True)


def native_cmac():
    c = CMAC(algorithms.AES(key))
    c.update(data)
    c.finalize()


print(f"100 MiB, mediana de {REPS} repeticiones, un proceso\n")
print(f"| {'Etapa':42} | {'s':>6} | {'MiB/s':>7} |")
print(f"|{'-' * 44}|{'-' * 7}:|{'-' * 8}:|")
bench("pycryptodome: cSHAKE256 (máscara)", lambda: cSHAKE256.new(data=key, custom=b"x").read(N))
bench("pycryptodome: strxor", lambda: strxor(data, data))
bench("pycryptodome: AES-256-CTR", lambda: AES.new(key, AES.MODE_CTR, nonce=b"12345678").encrypt(data))
bench("pycryptodome: AES-256-CMAC", lambda: PCMAC.new(key, data, ciphermod=AES).digest())
bench("pycryptodome: AES-256-EAX (CTR + OMAC)", lambda: AES.new(key, AES.MODE_EAX, nonce=b"n" * 64).encrypt(data))
bench("nativo: SHAKE256 (OpenSSL)", lambda: hashlib.shake_256(key).digest(N))
bench("nativo: AES-256-CTR (OpenSSL)", lambda: Cipher(algorithms.AES(key), modes.CTR(b"\0" * 16)).encryptor().update(data))
bench("nativo: AES-256-CMAC (OpenSSL)", native_cmac)
bench("nativo: AES-256-GCM (OpenSSL)", lambda: AESGCM(key).encrypt(b"\0" * 12, data, None))
bench("nativo: ChaCha20-Poly1305 (OpenSSL)", lambda: ChaCha20Poly1305(key).encrypt(b"\0" * 12, data, None))
