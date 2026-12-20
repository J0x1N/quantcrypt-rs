#!/usr/bin/env python3
"""
Comprueba los objetivos de rendimiento de la configuración de referencia con un archivo de
1 GiB: memoria máxima por debajo de 50 MiB y, opcionalmente, tiempo de pared por debajo de
un límite. Verifica además que el descifrado devuelve el mismo SHA-256.

    python3 tests/budget.py [--binary RUTA] [--size-mib 1024] [--max-rss-mib 50] [--max-seconds S]

La memoria se lee con wait4 del hijo (ru_maxrss: bytes en macOS, KiB en Linux). El
tiempo depende de la máquina, así que en CI solo se exige si se pasa --max-seconds.
Salida: código 0 si se cumple todo, 1 si no.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIB = 1 << 20


def make_input(path: Path, size: int) -> None:
    # Datos pseudoaleatorios deterministas y rápidos de generar, no comprimibles.
    block = hashlib.shake_256(b"quantcrypt-budget").digest(MIB)
    with open(path, "wb") as f:
        left = size
        while left:
            n = min(left, MIB)
            f.write(block[:n])
            left -= n


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(MIB):
            h.update(chunk)
    return h.hexdigest()


def measure(argv: list[str]) -> tuple[float, float]:
    """Ejecuta argv y devuelve (segundos, MiB de pico) de ese hijo."""
    t0 = time.perf_counter()
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL)
    _, status, usage = os.wait4(proc.pid, 0)  # rusage de este hijo, no del acumulado
    elapsed = time.perf_counter() - t0
    proc.returncode = 0  # ya recogido por wait4
    if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
        raise SystemExit(f"{argv[1]} terminó con estado {status}")
    unit = 1 if sys.platform == "darwin" else 1024
    return elapsed, usage.ru_maxrss * unit / MIB


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", type=Path, default=ROOT / "target" / "release" / "quantcrypt")
    ap.add_argument("--size-mib", type=int, default=1024)
    ap.add_argument("--max-rss-mib", type=float, default=50.0)
    ap.add_argument("--max-seconds", type=float, default=None)
    args = ap.parse_args()

    ok = True
    with tempfile.TemporaryDirectory(prefix="qc-budget-") as tmp:
        d = Path(tmp)
        plain, enc, dec = d / "plain.bin", d / "plain.bin.age", d / "plain.out"
        key = d / "k"
        env = dict(os.environ)
        subprocess.run([str(args.binary), "keygen", "-q", "-o", str(key), "--no-passphrase"],
                       check=True, env=env)
        # El caso más exigente en memoria: la clave protegida añade la matriz de Argon2 (32 MiB).
        pass_file, locked = d / "pass.txt", d / "locked"
        pass_file.write_text("passphrase solo para medir memoria\n")
        pass_file.chmod(0o600)
        subprocess.run([str(args.binary), "keygen", "-q", "-o", str(locked),
                        "--passphrase-file", str(pass_file)], check=True, env=env)
        make_input(plain, args.size_mib * MIB)
        want = sha256(plain)
        steps = [
            ("cifrar", [str(args.binary), "encrypt", "-q", "-R", f"{key}.pub", "-o", str(enc), str(plain)]),
            ("descifrar", [str(args.binary), "decrypt", "-q", "-i", str(key), "-o", str(dec), str(enc)]),
        ]
        # Cifrado para la clave protegida y descifrado con ella.
        enc2, dec2 = d / "plain.locked.age", d / "plain.locked.out"
        steps += [
            ("cifrar (clave protegida)", [str(args.binary), "encrypt", "-q", "-R", f"{locked}.pub", "-o", str(enc2), str(plain)]),
            ("descifrar (clave protegida)", [str(args.binary), "decrypt", "-q", "-i", str(locked), "--passphrase-file", str(pass_file), "-o", str(dec2), str(enc2)]),
        ]
        for name, argv in steps:
            secs, rss = measure(argv)
            good_rss = rss < args.max_rss_mib
            good_time = args.max_seconds is None or secs < args.max_seconds
            print(f"{name:27s} {args.size_mib} MiB: {secs:6.2f} s, pico {rss:5.1f} MiB "
                  f"({'ok' if good_rss and good_time else 'FALLA'})")
            ok &= good_rss and good_time
        if sha256(dec) != want or sha256(dec2) != want:
            print("el descifrado no devuelve el archivo original")
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
