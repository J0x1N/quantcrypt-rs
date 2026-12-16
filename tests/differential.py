#!/usr/bin/env python3
"""
Prueba diferencial: QuantCrypt 1.0.1 (Python) cifra, quantcrypt-legacy (Rust) descifra.

Genera archivos aleatorios (tamaño, clave, contexto, cabecera, tamaño de bloque, nivel de
ML-KEM y parámetros de Argon2) y comprueba que la salida de Rust es idéntica al plaintext.
No se ejecuta en CI: necesita el proyecto original instalado.

Uso, desde la raíz del repositorio:
    ./benchmarks/setup.sh
    cargo build --release --locked -p quantcrypt-legacy --example decrypt
    benchmarks/.work/src/.venv/bin/python tests/differential.py [--cases 500] [--seed 1] [--large]

--large añade un archivo por cada tramo de tamaño de bloque de 2 a 10 MiB (hasta ~1 GiB
por archivo, de uno en uno; necesita ~3,5 GiB libres).
"""
import argparse
import hashlib
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from quantcrypt import kem
from quantcrypt.cipher import ChunkSize, KryptonFile, KryptonKEM
from quantcrypt.kdf import KDFParams, MemCost

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "release" / "examples" / "decrypt"
KIB, MIB = 1024, 1024 ** 2
KEMS = [kem.MLKEM_512, kem.MLKEM_768, kem.MLKEM_1024]
MANUAL = [KIB << i for i in range(9)] + [n * MIB for n in range(1, 11)]

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--cases", type=int, default=500)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--large", action="store_true")
args = ap.parse_args()
if not BINARY.exists():
    sys.exit(f"No existe {BINARY}. Compílalo primero (ver --help).")

rng = random.Random(args.seed)
failures: list[str] = []
done = 0


def random_size() -> int:
    if rng.random() < 0.2:  # cerca de un borde interesante
        edge = rng.choice([0, KIB, 4 * KIB, 16 * KIB, 64 * KIB, 256 * KIB, MIB])
        return max(0, edge + rng.randint(-2, 2))
    return int(2 ** rng.uniform(0, 21.5))


def write_random(path: Path, size: int) -> str:
    digest = hashlib.sha256()
    with path.open("wb") as f:
        left = size
        while left:
            block = rng.randbytes(min(left, 8 * MIB))
            digest.update(block)
            f.write(block)
            left -= len(block)
    return digest.hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def symmetric_case(tmp: Path, size: int, *, plain_options: bool = False) -> None:
    key = rng.randbytes(64)
    context = b"" if plain_options or rng.random() < 0.6 else rng.randbytes(rng.randint(1, 80))
    header = b"" if plain_options or rng.random() < 0.6 else rng.randbytes(rng.randint(1, 500))
    chunk = None if plain_options or rng.random() < 0.7 else rng.choice(MANUAL)
    plain, enc = tmp / "plain", tmp / "file.kptn"
    expected = write_random(plain, size)
    cs = None
    if chunk:
        cs = ChunkSize.MB(chunk // MIB) if chunk >= MIB else ChunkSize.KB(chunk // KIB)
    KryptonFile(key, context=context, chunk_size=cs).encrypt(plain, enc, header=header)
    plain.unlink()
    (tmp / "key").write_bytes(key)
    cmd = ["--symmetric-key", str(tmp / "key"), "--context", context.hex()]
    if chunk:
        cmd += ["--chunk-size", str(chunk)]
    check(tmp, enc, expected, cmd, f"simétrico size={size} chunk={chunk or 'auto'}")


def kem_case(tmp: Path, size: int, *, default_kdf: bool) -> None:
    cls = rng.choice(KEMS)
    algo = cls()
    pk, sk = algo.keygen()
    plain, enc = tmp / "plain", tmp / "file.kptn"
    expected = write_random(plain, size)
    cmd = []
    kwargs = {}
    if not default_kdf:
        t, p = rng.randint(1, 2), rng.choice([1, 2, 4, 8])
        kwargs["kdf_params"] = KDFParams(memory_cost=MemCost.MB(32), parallelism=p,
                                         time_cost=t, hash_len=64, salt_len=32)
        cmd += ["--kdf", f"{32 * KIB},{t},{p},32"]
    KryptonKEM(cls, **kwargs).encrypt(pk, plain, enc)
    plain.unlink()
    (tmp / "key.qc").write_text(algo.armor(sk))
    cmd += ["--secret-key", str(tmp / "key.qc")]
    check(tmp, enc, expected, cmd, f"{algo.armor_name()} size={size} kdf={'default' if default_kdf else 'custom'}")


def check(tmp: Path, enc: Path, expected: str, cmd: list[str], label: str) -> None:
    global done
    out = tmp / "out"
    out.unlink(missing_ok=True)
    proc = subprocess.run([str(BINARY), str(enc), str(out), *cmd], capture_output=True, text=True)
    if proc.returncode != 0:
        failures.append(f"{label}: {proc.stderr.strip()}")
    elif file_digest(out) != expected:
        failures.append(f"{label}: la salida no coincide")
    out.unlink(missing_ok=True)
    enc.unlink()
    done += 1


start = time.time()
with tempfile.TemporaryDirectory(dir=ROOT / "target") as d:
    tmp = Path(d)
    for i in range(args.cases):
        roll = i % 50
        if roll == 49:
            kem_case(tmp, random_size(), default_kdf=True)
        elif roll % 5 == 4:
            kem_case(tmp, random_size(), default_kdf=False)
        else:
            symmetric_case(tmp, random_size())
        if done % 100 == 0:
            print(f"  {done}/{args.cases}", flush=True)
    if args.large:
        for n in range(1, 10):
            size = n * 100 * MIB + 1
            print(f"  grande: {size / MIB:.0f} MiB (bloque de {n + 1} MiB)", flush=True)
            symmetric_case(tmp, size, plain_options=True)

for failure in failures:
    print("FALLO ", failure)
print(f"{done - len(failures)}/{done} archivos idénticos ({time.time() - start:.0f} s, seed={args.seed})")
sys.exit(1 if failures else 0)
