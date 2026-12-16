#!/usr/bin/env bash
# Crea en benchmarks/.work un entorno aislado con QuantCrypt instalado desde ../original.
# Trabaja sobre una copia: no escribe nada dentro de original/.
# Requisitos: uv, un compilador de C y conexión a Internet (Python 3.13, dependencias y PQClean).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
original="$here/../original"
work="$here/.work"

command -v uv >/dev/null || { echo "Falta uv: https://docs.astral.sh/uv/" >&2; exit 1; }
[ -f "$original/pyproject.toml" ] || { echo "No encuentro $original/pyproject.toml" >&2; exit 1; }

rm -rf "$work/src"
mkdir -p "$work/src"
( cd "$original" && tar --exclude .git -cf - . ) | ( cd "$work/src" && tar -xf - )

export UV_PYTHON_INSTALL_DIR="$work/python"
export UV_CACHE_DIR="$work/uv-cache"
# El compilador de QuantCrypt parchea setuptools in situ; que no toque ficheros compartidos.
export UV_LINK_MODE=copy

cd "$work/src"
uv sync --frozen --group develop --python 3.13 --managed-python
.venv/bin/python scripts/build.py --compile
.venv/bin/python -c 'from quantcrypt.kem import MLKEM_1024; MLKEM_1024().keygen(); print("Entorno listo.")'
