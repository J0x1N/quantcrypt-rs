#!/usr/bin/env python3
"""
Genera el corpus de compatibilidad v1 con QuantCrypt 1.0.1 (Python), sin modificar.

El corpus está CONGELADO: se versiona y los tests de Rust se ejecutan contra él.
El cifrado es aleatorizado, así que volver a ejecutar este script produce otros
archivos; solo debe hacerse de forma deliberada, con --force.

Uso, desde la raíz del repositorio:
    ./benchmarks/setup.sh
    benchmarks/.work/src/.venv/bin/python tests/fixtures/v1/generate.py [--force]

Las claves que contiene el corpus son de prueba y públicas. No usarlas para nada más.
"""
import hashlib
import random
import shutil
import sys
import tempfile
from pathlib import Path

from Cryptodome.Cipher import AES
from Cryptodome.Hash import SHA3_512, cSHAKE256
from quantcrypt import dss, kem
from quantcrypt.cipher import ChunkSize, KryptonFile, KryptonKEM
from quantcrypt.kdf import KKDF, KDFParams, MemCost

OUT = Path(__file__).resolve().parent
KIB, MIB = 1024, 1024 ** 2
DIRS = ("files", "keys", "signatures")
TABLES = ("manifest.tsv", "vectors.tsv", "signatures.tsv")

if (OUT / "manifest.tsv").exists():
    if "--force" not in sys.argv:
        sys.exit("El corpus ya existe y está congelado. Usa --force solo si quieres regenerarlo entero.")
for d in DIRS:
    shutil.rmtree(OUT / d, ignore_errors=True)
for d in DIRS:
    (OUT / d).mkdir()


def plaintext(name: str, size: int) -> bytes:
    return random.Random(f"quantcrypt-rs/v1/{name}").randbytes(size)


def cs_object(size: int):
    return ChunkSize.MB(size // MIB) if size >= MIB else ChunkSize.KB(size // KIB)


SYM_KEY = hashlib.sha512(b"quantcrypt-rs test key, not secret").digest()
(OUT / "keys" / "symmetric.hex").write_text(SYM_KEY.hex() + "\n", newline="\n")

KEMS = {"mlkem512": kem.MLKEM_512, "mlkem768": kem.MLKEM_768, "mlkem1024": kem.MLKEM_1024}
kem_keys = {}
for name, cls in KEMS.items():
    algo = cls()
    pk, sk = algo.keygen()
    (OUT / "keys" / f"{name}.pub.qc").write_text(algo.armor(pk), newline="\n")
    (OUT / "keys" / f"{name}.sec.qc").write_text(algo.armor(sk), newline="\n")
    kem_keys[name] = pk

rows = []
tmp = Path(tempfile.mkdtemp())


def add_symmetric(label, size, *, chunk=None, context=b"", header=b""):
    data = plaintext(label, size)
    src = tmp / "plain"
    src.write_bytes(data)
    dst = OUT / "files" / f"{label}.kptn"
    kf = KryptonFile(SYM_KEY, context=context, chunk_size=cs_object(chunk) if chunk else None)
    kf.encrypt(src, dst, header=header)
    assert kf.decrypt_to_memory(dst).plaintext == data
    rows.append([label, "symmetric", "-", context.hex(), str(chunk or "auto"), "-",
                 header.hex(), str(size), hashlib.sha256(data).hexdigest()])


def add_kem(label, kem_name, size, *, filename=None, context=None, kdf=None):
    data = plaintext(label, size)
    src = tmp / (filename or f"{label}.bin")
    src.write_bytes(data)
    dst = OUT / "files" / f"{label}.kptn"
    params = None
    if kdf:
        mib, t, p, salt_len = kdf
        params = KDFParams(memory_cost=MemCost.MB(mib), parallelism=p, time_cost=t,
                           hash_len=64, salt_len=salt_len)
    kwargs = {"kdf_params": params} if params else {}
    if context is not None:
        kwargs["context"] = context
    kk = KryptonKEM(KEMS[kem_name], **kwargs)
    kk.encrypt(kem_keys[kem_name], src, dst)
    sk = KEMS[kem_name]().dearmor((OUT / "keys" / f"{kem_name}.sec.qc").read_text())
    assert kk.decrypt_to_memory(sk, dst) == data
    ctx = b"quantcrypt" if context is None else context
    kdf_col = "default" if not kdf else f"{kdf[0] * KIB},{kdf[1]},{kdf[2]},{kdf[3]}"
    rows.append([label, "kem", kem_name, ctx.hex(), "auto", kdf_col,
                 src.name.encode().hex(), str(size), hashlib.sha256(data).hexdigest()])


# Tamaño automático: vacío, mínimos, múltiplos exactos y ambos lados de cada cambio de tramo.
for size in (0, 1, 1023, 1024, 1025, 2048, 4095, 4096, 4097, 16384, 16385,
             65536, 65537, 262144, 262145, MIB, MIB + 1):
    add_symmetric(f"auto-{size}", size)

# Tamaño de bloque elegido por el usuario.
add_symmetric("manual-1k-5000", 5000, chunk=KIB)
add_symmetric("manual-2k-10000", 10000, chunk=2 * KIB)
add_symmetric("manual-4k-12288", 12288, chunk=4 * KIB)
add_symmetric("manual-256k-3000", 3000, chunk=256 * KIB)
add_symmetric("manual-1m-5000", 5000, chunk=MIB)

# Contexto y cabecera de aplicación.
add_symmetric("context-5000", 5000, context="contexto de prueba".encode())
add_symmetric("header-5000", 5000, header="cabecera de la aplicación".encode())
add_symmetric("context-header-70000", 70000, context=b"\x00\xff binario", header=bytes(range(256)))

# Clave pública, parámetros por defecto (Argon2id de 1 GiB): lo que produce `qclib`.
for kem_name in KEMS:
    add_kem(f"{kem_name}-default-5000", kem_name, 5000)
add_kem("mlkem768-default-0", "mlkem768", 0)
add_kem("mlkem768-default-unicode", "mlkem768", 70000, filename="informe año 2026 — final.txt")

# Clave pública, parámetros personalizados (rápidos de comprobar).
add_kem("mlkem768-kdf32-1", "mlkem768", 1, kdf=(32, 1, 1, 32))
add_kem("mlkem768-kdf32-300000", "mlkem768", 300000, kdf=(32, 2, 4, 32))
add_kem("mlkem1024-kdf64-4097", "mlkem1024", 4097, kdf=(64, 1, 2, 32))
add_kem("mlkem512-kdf32-context", "mlkem512", 20000, kdf=(32, 1, 1, 32), context=b"otra app")

header = ["label", "kind", "kem", "context_hex", "chunk_size", "kdf", "header_or_name_hex",
          "plaintext_len", "plaintext_sha256"]
(OUT / "manifest.tsv").write_text(
    "".join("\t".join(r) + "\n" for r in [header, *rows]), newline="\n")

# Vectores intermedios, para poder localizar una divergencia en la pieza que falla.
vec = []
master = hashlib.sha512(b"vector master").digest()
salt = hashlib.sha512(b"vector salt").digest()
ctx = SHA3_512.new(b"quantcrypt" + b"krypton").digest()
k1, k2, k3 = KKDF(master=master, context=ctx, salt=salt, key_len=64, num_keys=3)
nonce = hashlib.sha512(b"vector nonce").digest()
aad = b"vector header"
body = plaintext("vector-body", 1000)
eax = AES.new(k2[:32], AES.MODE_EAX, nonce=nonce)
eax.update(aad)
ct = eax.encrypt(body)
siv = AES.new(k3, AES.MODE_SIV, nonce=ctx)
siv_ct, siv_tag = siv.encrypt_and_digest(nonce + eax.digest())
for k, v in [
    ("master", master), ("salt", salt), ("context", b"quantcrypt"), ("context_digest", ctx),
    ("k1", k1), ("k2", k2), ("k3", k3),
    ("mask", cSHAKE256.new(data=k1, custom=ctx).read(512)),
    ("nonce", nonce), ("aad", aad), ("eax_plaintext", body), ("eax_ciphertext", ct),
    ("eax_tag", eax.digest()), ("siv_ciphertext", siv_ct), ("siv_tag", siv_tag),
]:
    vec.append(f"{k}\t{v.hex()}\n")
(OUT / "vectors.tsv").write_text("".join(vec), newline="\n")

# Firmas ML-DSA (se verificarán en la fase 3; se congelan ya).
message = plaintext("signed-message", 10000)
(OUT / "signatures" / "message.bin").write_bytes(message)
srows = ["algorithm\tpublic_key\tsecret_key\tmessage\tsignature\n"]
for name, cls in {"mldsa44": dss.MLDSA_44, "mldsa65": dss.MLDSA_65, "mldsa87": dss.MLDSA_87}.items():
    algo = cls()
    pk, sk = algo.keygen()
    (OUT / "keys" / f"{name}.pub.qc").write_text(algo.armor(pk), newline="\n")
    (OUT / "keys" / f"{name}.sec.qc").write_text(algo.armor(sk), newline="\n")
    signed = algo.sign_file(sk, OUT / "signatures" / "message.bin")
    assert algo.verify_file(pk, OUT / "signatures" / "message.bin", signed.signature)
    (OUT / "signatures" / f"{name}.sig").write_bytes(signed.signature)
    srows.append(f"{name}\t{name}.pub.qc\t{name}.sec.qc\tmessage.bin\t{name}.sig\n")
(OUT / "signatures.tsv").write_text("".join(srows), newline="\n")

shutil.rmtree(tmp)
total = sum(f.stat().st_size for f in OUT.rglob("*") if f.is_file())
print(f"{len(rows)} archivos cifrados, 3 firmas, {total / MIB:.1f} MiB en {OUT}")
