#!/usr/bin/env python3
"""
Prueba de interoperabilidad en vivo con la implementación de age en Go.

Para una serie de tamaños (incluidos todos los bordes de bloque) comprueba:
  - age cifra  -> quantcrypt descifra, con una clave hecha por `age-keygen -pq`
  - quantcrypt cifra -> age descifra, con esa misma clave
  - age cifra  -> quantcrypt descifra, con una clave hecha por `quantcrypt keygen`
  - quantcrypt cifra -> age descifra, con esa clave pasada por `quantcrypt key export`

No se ejecuta en CI. Necesita age >= 1.3 (https://github.com/FiloSottile/age/releases).

Uso, desde la raíz del repositorio:
    cargo build --release --locked -p quantcrypt-cli
    python3 tests/interop.py /ruta/a/la/carpeta/con/age-y-age-keygen
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QC = ROOT / "target" / "release" / "quantcrypt"
if len(sys.argv) != 2:
    sys.exit(__doc__)
AGE = Path(sys.argv[1]).resolve() / "age"
KEYGEN = AGE.with_name("age-keygen")
for tool in (QC, AGE, KEYGEN):
    if not tool.exists():
        sys.exit(f"No existe {tool}")

CHUNK = 64 * 1024
BATCH = 8 * CHUNK
SIZES = sorted({
    0, 1, 1000,
    *(edge + d for edge in (CHUNK, 2 * CHUNK, BATCH, BATCH + CHUNK, 2 * BATCH, 5 * BATCH) for d in (-1, 0, 1)),
    20 * 1024 * 1024 + 12345,
})


def run(*args):
    proc = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"Ha fallado: {' '.join(map(str, args))}\n{proc.stderr}")


checks = 0
with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    run(KEYGEN, "-pq", "-o", d / "go.key")
    run(KEYGEN, "-y", "-o", d / "go.pub", d / "go.key")
    run(QC, "keygen", "--no-passphrase", "-o", d / "rs.key")
    run(QC, "key", "export", d / "rs.key", "-o", d / "rs-exported.key")
    keys = {
        "clave de age-keygen": (d / "go.pub", d / "go.key", d / "go.key"),
        "clave de quantcrypt": (d / "rs.key.pub", d / "rs.key", d / "rs-exported.key"),
    }
    for label, (public, ours, theirs) in keys.items():
        for size in SIZES:
            data = os.urandom(size)
            (d / "plain").write_bytes(data)

            run(AGE, "-R", public, "-o", d / "from-go.age", d / "plain")
            run(QC, "decrypt", d / "from-go.age", "-i", ours, "-o", d / "out", "--force")
            if (d / "out").read_bytes() != data:
                sys.exit(f"age -> quantcrypt, {label}, {size} bytes: la salida no coincide")

            run(QC, "encrypt", d / "plain", "-R", public, "-o", d / "from-rs.age", "--force")
            run(AGE, "-d", "-i", theirs, "-o", d / "out2", d / "from-rs.age")
            if (d / "out2").read_bytes() != data:
                sys.exit(f"quantcrypt -> age, {label}, {size} bytes: la salida no coincide")
            checks += 2
        print(f"  {label}: {len(SIZES)} tamaños, en ambos sentidos")

version = subprocess.check_output([str(AGE), "--version"], text=True).strip()
print(f"{checks}/{checks} archivos idénticos (age {version})")
