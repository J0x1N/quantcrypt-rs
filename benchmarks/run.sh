#!/usr/bin/env bash
# Ejecuta bench.py con el entorno creado por setup.sh. Acepta los mismos argumentos que bench.py.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
py="$here/.work/src/.venv/bin/python"
[ -x "$py" ] || { echo "Ejecuta primero: $here/setup.sh" >&2; exit 1; }
exec "$py" "$here/bench.py" "$@"
