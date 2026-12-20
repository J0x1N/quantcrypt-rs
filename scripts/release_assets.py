#!/usr/bin/env python3
"""
Genera los documentos que acompañan a un binario distribuido:

  THIRD-PARTY-LICENSES.txt   licencia y texto de cada dependencia que acaba en el binario
  sbom.cdx.json              lista de componentes en CycloneDX 1.5 (nombre, versión, licencia,
                             SHA-256 del paquete según Cargo.lock)
  SHA256SUMS                 SHA-256 de todos los archivos del directorio (formato de sha256sum),
                             incluidos el binario y la licencia si ya están ahí

Las dependencias salen de `cargo metadata --locked`: lo que alcanza `quantcrypt-cli` por
dependencias normales o de compilación. Las de test no se incluyen. El resultado es el mismo
en todos los sistemas (se incluyen las dependencias de cualquier plataforma).

    python3 scripts/release_assets.py DIRECTORIO_DE_SALIDA
    python3 scripts/release_assets.py --verify DIRECTORIO     # comprueba un SHA256SUMS existente

Solo usa la biblioteca estándar de Python 3.9 o superior.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROOT_PACKAGE = "quantcrypt-cli"
LICENSE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)([-_.].*)?$", re.IGNORECASE)
LICENSES = ROOT / "licenses"
# Alternativas permisivas y avisos revisados para las versiones cuyo paquete no trae el texto.
SUPPLEMENTAL_LICENSES = {
    ("age", "0.13.0"): ("age.MIT",),
    ("age-core", "0.13.0"): ("age.MIT",),
    ("block2", "0.6.2"): ("objc2.LICENSE.md", "MIT.txt"),
    ("cookie-factory", "0.3.3"): ("cookie-factory.MIT",),
    ("dispatch2", "0.3.1"): ("objc2.LICENSE.md", "MIT.txt"),
    ("fluent-langneg", "0.13.1"): ("fluent-langneg.MIT",),
    ("intl_pluralrules", "7.0.2"): ("intl_pluralrules.MIT",),
    ("io_tee", "0.1.1"): ("Apache-2.0.txt",),
    ("objc2", "0.6.5"): ("objc2.LICENSE.md", "MIT.txt"),
    ("objc2-encode", "4.1.0"): ("objc2.LICENSE.md", "MIT.txt"),
}


def metadata() -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def built_for_the_binary() -> set[tuple[str, str]]:
    """(nombre, versión) de lo que de verdad compila `quantcrypt-cli`, para cualquier sistema.

    `cargo metadata` resuelve las características de todo el espacio de trabajo a la vez
    (incluidas las que piden los tests), así que su grafo puede traer paquetes que el binario
    no usa. `cargo tree` mira solo el paquete pedido."""
    out = subprocess.run(
        ["cargo", "tree", "--locked", "-p", ROOT_PACKAGE, "--target", "all",
         "-e", "normal,build", "--prefix", "none", "--format", "{p}"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout
    found = set()
    for line in out.splitlines():
        match = re.match(r"(\S+) v(\S+)", line)
        if match:
            found.add((match.group(1), match.group(2)))
    return found


def shipped_ids(meta: dict) -> list[str]:
    """Identificadores de los paquetes alcanzables desde el binario, sin dependencias de test."""
    built = built_for_the_binary()
    by_id = {p["id"]: (p["name"], p["version"]) for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    start = next(p["id"] for p in meta["packages"] if p["name"] == ROOT_PACKAGE)
    seen, stack = set(), [start]
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        for dep in nodes[pid]["deps"]:
            kinds = {k["kind"] for k in dep["dep_kinds"]}
            if kinds - {"dev"}:  # normal (None) o build
                stack.append(dep["pkg"])
    return sorted(pid for pid in seen if by_id[pid] in built)


def lock_checksums() -> dict[tuple[str, str], str]:
    """(nombre, versión) -> SHA-256 del paquete, leído de Cargo.lock."""
    sums: dict[tuple[str, str], str] = {}
    name = version = None
    for line in (ROOT / "Cargo.lock").read_text(encoding="utf-8").splitlines():
        if line.startswith("[[package]]"):
            name = version = None
        elif line.startswith('name = "'):
            name = line.split('"')[1]
        elif line.startswith('version = "'):
            version = line.split('"')[1]
        elif line.startswith('checksum = "') and name and version:
            sums[(name, version)] = line.split('"')[1]
    return sums


def spdx(expr: str | None) -> str | None:
    if not expr:
        return None
    return re.sub(r"\s*/\s*", " OR ", expr.strip())


def license_files(pkg: dict) -> list[Path]:
    base = Path(pkg["manifest_path"]).parent
    files = [p for p in sorted(base.iterdir()) if p.is_file() and LICENSE_FILE.match(p.name)]
    explicit = pkg.get("license_file")
    if explicit and (base / explicit).is_file() and (base / explicit) not in files:
        files.append(base / explicit)
    key = (pkg["name"], pkg["version"])
    if files:
        return files
    if key == ("r-efi", "7.2.0"):
        # AUTHORS contiene el texto MIT y los avisos de copyright del paquete.
        return [base / "AUTHORS"]
    return [LICENSES / name for name in SUPPLEMENTAL_LICENSES.get(key, ())]


def write_lf(path: Path, text: str) -> None:
    r"""Escribe con saltos de línea `\n` en todos los sistemas. `write_text` en Windows los
    convierte en `\r\n`, y un SHA256SUMS así no lo acepta `sha256sum -c`."""
    path.write_bytes(text.encode("utf-8"))


def verify(directory: Path) -> int:
    """Comprueba SHA256SUMS como lo haría `sha256sum -c`: líneas `hash␠␠nombre` terminadas en
    `\\n` (un `\\r` sobrante falla), cada archivo presente y sin archivos de más."""
    raw = (directory / "SHA256SUMS").read_bytes()
    if b"\r" in raw:
        print("SHA256SUMS contiene retornos de carro", file=sys.stderr)
        return 1
    listed, bad = set(), 0
    for line in raw.decode("utf-8").splitlines():
        digest, sep, name = line.partition("  ")
        target = directory / name
        if not sep or len(digest) != 64 or "/" in name or not target.is_file():
            print(f"línea no válida: {line!r}", file=sys.stderr)
            bad += 1
        elif hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            print(f"{name}: la suma no coincide", file=sys.stderr)
            bad += 1
        listed.add(name)
    extra = {f.name for f in directory.iterdir() if f.is_file()} - listed - {"SHA256SUMS"}
    for name in sorted(extra):
        print(f"{name}: no está en SHA256SUMS", file=sys.stderr)
    if bad or extra:
        return 1
    print(f"{len(listed)} archivos comprobados")
    return 0


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--verify":
        return verify(Path(sys.argv[2]))
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)

    meta = metadata()
    by_id = {p["id"]: p for p in meta["packages"]}
    ids = shipped_ids(meta)
    sums = lock_checksums()
    root = by_id[next(i for i in ids if by_id[i]["name"] == ROOT_PACKAGE)]
    members = set(meta["workspace_members"])

    components, texts, missing = [], [], []
    for pid in ids:
        pkg = by_id[pid]
        if pid in members:
            continue
        key = (pkg["name"], pkg["version"])
        comp = {
            "type": "library",
            "bom-ref": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
        }
        if key in sums:
            comp["hashes"] = [{"alg": "SHA-256", "content": sums[key]}]
        lic = spdx(pkg.get("license"))
        if lic:
            comp["licenses"] = [{"expression": lic}]
        components.append(comp)

        files = license_files(pkg)
        if not files or any(not f.is_file() for f in files):
            missing.append(f"{pkg['name']} {pkg['version']}")
            continue
        header = f"{pkg['name']} {pkg['version']}  ({lic or pkg.get('license_file') or 'sin licencia declarada'})"
        body = "\n\n".join(
            f"--- {f.name} ---\n{f.read_text(encoding='utf-8', errors='replace').strip()}" for f in files
        )
        texts.append(f"{'=' * 78}\n{header}\n{'=' * 78}\n{body}\n")

    if missing:
        print("Falta el texto de licencia:", ", ".join(missing), file=sys.stderr)
        return 1

    members_text = "\n".join(sorted(by_id[m]["name"] for m in members))
    intro = (
        f"Licencias de las dependencias incluidas en {ROOT_PACKAGE} {root['version']}.\n"
        f"El propio proyecto se distribuye con el archivo LICENSE.\n"
        f"Paquetes del proyecto (no listados aquí): {members_text.replace(chr(10), ', ')}.\n\n"
    )
    write_lf(out / "THIRD-PARTY-LICENSES.txt", intro + "\n".join(texts))

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        # Determinista: el mismo Cargo.lock da el mismo documento.
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"quantcrypt-rs/{root['version']}/" + "".join(sorted(c['bom-ref'] for c in components)))),
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"pkg:cargo/{root['name']}@{root['version']}",
                "name": root["name"],
                "version": root["version"],
                "licenses": [{"expression": spdx(root.get("license")) or "NOASSERTION"}],
            },
            "tools": [{"name": "scripts/release_assets.py"}],
        },
        "components": components,
    }
    write_lf(out / "sbom.cdx.json", json.dumps(sbom, indent=2) + "\n")

    sums_lines = []
    for f in sorted(out.iterdir()):
        if f.is_file() and f.name != "SHA256SUMS":
            sums_lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}")
    write_lf(out / "SHA256SUMS", "\n".join(sums_lines) + "\n")

    print(f"{len(components)} dependencias en {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
