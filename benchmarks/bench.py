#!/usr/bin/env python3
"""
Benchmark de cifrado y descifrado de archivos con QuantCrypt 1.0.1 (Python).

Cada medición se ejecuta en un proceso nuevo, de modo que el pico de RAM
(ru_maxrss) corresponde a esa operación y no arrastra el de las anteriores.
El tiempo y la CPU se miden alrededor de la llamada a la librería: no incluyen
el arranque del intérprete ni los imports, que se miden aparte.

Modos:
  symmetric  KryptonFile.encrypt / KryptonFile.decrypt_to_file (clave de 64 bytes)
  kem        KryptonKEM(MLKEM_1024).encrypt / .decrypt_to_file, con los parámetros
             por defecto (incluye Argon2id de 1 GiB). Es lo que ejecuta `qclib`.

Uso:  ./run.sh [--sizes 1,100,1024] [--modes symmetric,kem] [--quick]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import resource
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
MIB = 1024 ** 2
DEFAULT_REPS = {1: 10, 100: 5, 1024: 3}
# ru_maxrss está en bytes en macOS y en KiB en Linux
RSS_UNIT = 1 if sys.platform == "darwin" else 1024


def peak_rss_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * RSS_UNIT / MIB


# --------------------------------------------------------------------- worker

def worker(op: str, mode: str, src: str, dst: str, keydir: str) -> None:
    t_import = time.perf_counter()
    from quantcrypt.cipher import KryptonFile, KryptonKEM
    from quantcrypt.kem import MLKEM_1024
    t_import = time.perf_counter() - t_import

    keys = Path(keydir)
    if mode == "symmetric":
        kf = KryptonFile((keys / "symmetric.key").read_bytes())
        if op == "encrypt":
            call = lambda: kf.encrypt(src, dst)
        else:
            call = lambda: kf.decrypt_to_file(src, dst)
    else:
        kk = KryptonKEM(MLKEM_1024)
        if op == "encrypt":
            pk = (keys / "mlkem1024.pk").read_bytes()
            call = lambda: kk.encrypt(pk, src, dst)
        else:
            sk = (keys / "mlkem1024.sk").read_bytes()
            call = lambda: kk.decrypt_to_file(sk, src, dst)

    baseline = peak_rss_mib()
    r0 = resource.getrusage(resource.RUSAGE_SELF)
    t0 = time.perf_counter()
    call()
    wall = time.perf_counter() - t0
    r1 = resource.getrusage(resource.RUSAGE_SELF)

    user = r1.ru_utime - r0.ru_utime
    system = r1.ru_stime - r0.ru_stime
    print(json.dumps({
        "wall_s": wall,
        "cpu_user_s": user,
        "cpu_sys_s": system,
        "cpu_pct": 100 * (user + system) / wall,
        "rss_baseline_mib": baseline,
        "rss_peak_mib": peak_rss_mib(),
        "import_s": t_import,
    }))


def make_keys(keydir: str) -> None:
    from quantcrypt.kem import MLKEM_1024
    keys = Path(keydir)
    pk, sk = MLKEM_1024().keygen()
    (keys / "mlkem1024.pk").write_bytes(pk)
    (keys / "mlkem1024.sk").write_bytes(sk)
    (keys / "symmetric.key").write_bytes(os.urandom(64))


# --------------------------------------------------------------- orquestador

def run_worker(*args: object) -> dict:
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--worker", *map(str, args)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        sys.exit(f"El worker {args} ha fallado:\n{proc.stderr}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def make_input(path: Path, size: int) -> None:
    """Datos pseudoaleatorios deterministas: mismo contenido en cada máquina."""
    rng = random.Random(f"quantcrypt-bench-{size}")
    with path.open("wb") as f:
        left = size
        while left:
            n = min(left, 4 * MIB)
            f.write(rng.randbytes(n))
            left -= n


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(4 * MIB):
            h.update(block)
    return h.hexdigest()


def environment() -> dict:
    cpu = platform.processor()
    ram = None
    try:
        if sys.platform == "darwin":
            out = lambda k: subprocess.check_output(["sysctl", "-n", k], text=True).strip()
            cpu, ram = out("machdep.cpu.brand_string"), int(out("hw.memsize")) / 1024 ** 3
        elif sys.platform.startswith("linux"):
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
            ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
    except (OSError, subprocess.SubprocessError):
        pass
    v = importlib.metadata.version
    return {
        "date": datetime.now().astimezone().isoformat(timespec="seconds"),
        "cpu": cpu,
        "cores": os.cpu_count(),
        "ram_gib": round(ram, 1) if ram else None,
        "os": f"macOS {platform.mac_ver()[0]}" if sys.platform == "darwin" else f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "python": platform.python_version(),
        "packages": {p: v(p) for p in ("quantcrypt", "pycryptodomex", "argon2-cffi", "pydantic", "cffi")},
    }


def summarize(env: dict, runs: list[dict]) -> str:
    lines = [
        "# Resultados del benchmark: QuantCrypt 1.0.1 (Python)",
        "",
        f"- Fecha: {env['date']}",
        f"- Máquina: {env['cpu']}, {env['cores']} núcleos, {env['ram_gib']} GiB RAM",
        f"- Sistema: {env['os']} ({env['arch']}), Python {env['python']}",
        "- Paquetes: " + ", ".join(f"{k} {x}" for k, x in env["packages"].items()),
        "",
        "Valores: mediana de N procesos independientes. «CPU» es (user+sys)/tiempo real; "
        "más de 100 % indica varios núcleos. «RAM pico» es el máximo de `ru_maxrss` entre las N ejecuciones.",
        "",
        "| Modo | Operación | Tamaño | N | Tiempo (s) | Mín–máx (s) | MiB/s | CPU user (s) | CPU sys (s) | CPU | RAM pico (MiB) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    groups: dict[tuple, list[dict]] = {}
    for r in runs:
        groups.setdefault((r["mode"], r["op"], r["size_mib"]), []).append(r)
    for (mode, op, size), rs in groups.items():
        med = lambda k: statistics.median(x[k] for x in rs)
        walls = [x["wall_s"] for x in rs]
        label = {1: "1 MiB", 100: "100 MiB", 1024: "1 GiB"}.get(size, f"{size} MiB")
        lines.append(
            f"| {mode} | {'cifrar' if op == 'encrypt' else 'descifrar'} | {label} | {len(rs)} "
            f"| {med('wall_s'):.3f} | {min(walls):.3f}–{max(walls):.3f} | {size / med('wall_s'):.1f} "
            f"| {med('cpu_user_s'):.2f} | {med('cpu_sys_s'):.2f} | {med('cpu_pct'):.0f} % "
            f"| {max(x['rss_peak_mib'] for x in rs):.0f} |"
        )
    imports = statistics.median(r["import_s"] for r in runs)
    base = statistics.median(r["rss_baseline_mib"] for r in runs)
    lines += [
        "",
        f"Coste fijo por proceso, fuera de los tiempos anteriores: import de `quantcrypt` "
        f"{imports * 1000:.0f} ms (mediana), RAM tras los imports {base:.0f} MiB (mediana).",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", default="1,100,1024", help="tamaños en MiB, separados por comas")
    ap.add_argument("--modes", default="symmetric,kem", help="symmetric, kem o ambos")
    ap.add_argument("--reps", type=int, help="fuerza el número de repeticiones para todos los tamaños")
    ap.add_argument("--quick", action="store_true", help="solo 1 MiB, 2 repeticiones (prueba del arnés)")
    ap.add_argument("--out", type=Path, help="directorio de resultados (por defecto results/<fecha>)")
    args = ap.parse_args()

    sizes = [1] if args.quick else [int(s) for s in args.sizes.split(",")]
    reps_override = 2 if args.quick else args.reps
    modes = args.modes.split(",")
    if bad := set(modes) - {"symmetric", "kem"}:
        ap.error(f"modos desconocidos: {', '.join(bad)}")

    work = HERE / ".work" / "data"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    need = 3.3 * max(sizes) * MIB
    if shutil.disk_usage(work).free < need:
        sys.exit(f"Hacen falta ~{need / 1024 ** 3:.1f} GiB libres en disco.")

    env = environment()
    out = args.out or HERE / "results" / datetime.now().strftime("%Y-%m-%d_%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    runs: list[dict] = []
    try:
        subprocess.run([sys.executable, __file__, "--make-keys", str(work)], check=True)
        for size in sizes:
            plain, enc, dec = work / "plain.bin", work / "cipher.kptn", work / "plain.out"
            make_input(plain, size * MIB)
            digest = sha256(plain)
            reps = reps_override or DEFAULT_REPS.get(size, 3)
            for mode in modes:
                for i in range(reps):
                    for op, src, dst in (("encrypt", plain, enc), ("decrypt", enc, dec)):
                        dst.unlink(missing_ok=True)
                        r = run_worker(op, mode, src, dst, work)
                        runs.append({"mode": mode, "op": op, "size_mib": size, "rep": i + 1, **r})
                        print(f"{size:5} MiB  {mode:9}  {op}  {i + 1}/{reps}  "
                              f"{r['wall_s']:8.2f} s  {r['rss_peak_mib']:6.0f} MiB", flush=True)
                    if sha256(dec) != digest:
                        sys.exit(f"ERROR: el roundtrip {mode} {size} MiB no devuelve el archivo original")
            for p in (plain, enc, dec):
                p.unlink()
            (out / "raw.json").write_text(json.dumps({"environment": env, "runs": runs}, indent=2))
            (out / "summary.md").write_text(summarize(env, runs))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(f"\nResultados en {out}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(*sys.argv[2:])
    elif sys.argv[1:2] == ["--make-keys"]:
        make_keys(sys.argv[2])
    else:
        main()
