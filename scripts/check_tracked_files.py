#!/usr/bin/env python3
"""
Comprueba que el repositorio no rastrea nada que deba quedarse fuera:

  - archivos bajo `private/` (material de trabajo local, solo en el equipo de quien lo usa);
  - claves secretas de age (`AGE-SECRET-KEY-1…`) en claro, fuera de `tests/fixtures/`.

Se ejecuta sobre lo que Git rastrea (`git ls-files`), así que `.gitignore` no puede saltárselo
con `git add -f`. Sale con 1 si encuentra algo.

    python3 scripts/check_tracked_files.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Claves de prueba públicas a propósito.
ALLOWED_PREFIXES = ("tests/fixtures/",)
# Una clave clásica de ejemplo (de la especificación de age) que el test usa para comprobar
# que se rechazan las claves que no son poscuánticas.
ALLOWED_FILES = {"crates/quantcrypt/tests/encryption.rs"}
# Una clave de verdad (bech32 largo), no el prefijo que el código y los tests mencionan.
SECRET_KEY = re.compile(rb"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Za-z]{50,}")


def main() -> int:
    tracked = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
    ).stdout.decode("utf-8").split("\0")
    problems = []
    for name in filter(None, tracked):
        if name.startswith("private/") or name == "private":
            problems.append(f"{name}: no debe estar bajo control de versiones")
            continue
        if name in ALLOWED_FILES or name.startswith(ALLOWED_PREFIXES):
            continue
        path = ROOT / name
        if not path.is_file() or path.is_symlink():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if SECRET_KEY.search(data):
            problems.append(f"{name}: contiene una clave secreta de age")
    for p in problems:
        print(p, file=sys.stderr)
    if not problems:
        print(f"{len(tracked) - 1} archivos rastreados, sin problemas")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
