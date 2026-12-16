#!/usr/bin/env python3
"""
Benchmark de descifrado de archivos `.kptn`: QuantCrypt 1.0.1 (Python) frente a
quantcrypt-legacy (Rust), sobre los mismos archivos y en la misma sesión.

Para cada tamaño y modo se cifra un archivo con el original y después se descifra
N veces con cada implementación, alternándolas para que la temperatura de la máquina
y la caché de disco afecten a las dos por igual. Toda salida se compara por SHA-256.

Qué se mide, siempre en un proceso nuevo por medición:
  python  tiempo y CPU alrededor de la llamada a la librería (igual que bench.py).
          No incluye el arranque del intérprete ni los imports. No hace fsync.
  rust    tiempo y CPU del proceso completo, de exec a exit, con getrusage del hijo.
          Incluye el arranque, las dos pasadas (autenticar y descifrar) y el fsync.
Las diferencias de método van en contra de Rust.

Uso, desde la raíz del repositorio:
    ./benchmarks/setup.sh
    cargo build --release --locked -p quantcrypt-legacy --example decrypt
    benchmarks/.work/src/.venv/bin/python benchmarks/bench_rust.py [--quick]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import bench
from bench import DEFAULT_REPS, HERE, MIB, RSS_UNIT, make_input, run_worker, sha256

ROOT = HERE.parent
BINARY = ROOT / "target" / "release" / "examples" / "decrypt"


def encrypt(mode: str, plain: Path, out: Path, work: Path) -> None:
    from quantcrypt.cipher import KryptonFile, KryptonKEM
    from quantcrypt.kem import MLKEM_1024
    if mode == "symmetric":
        KryptonFile((work / "symmetric.key").read_bytes()).encrypt(plain, out)
    else:
        KryptonKEM(MLKEM_1024).encrypt((work / "mlkem1024.pk").read_bytes(), plain, out)


def run_rust(mode: str, src: Path, dst: Path, work: Path) -> dict:
    if mode == "symmetric":
        key = ["--symmetric-key", str(work / "symmetric.key")]
    else:
        key = ["--secret-key", str(work / "mlkem1024.sec.qc")]
    argv = [str(BINARY), str(src), str(dst), *key]
    with open(os.devnull, "wb") as null:
        t0 = time.perf_counter()
        pid = os.posix_spawn(argv[0], argv, os.environ,
                             file_actions=[(os.POSIX_SPAWN_DUP2, null.fileno(), 1)])
        _, status, usage = os.wait4(pid, 0)
        wall = time.perf_counter() - t0
    if os.waitstatus_to_exitcode(status) != 0:
        sys.exit(f"ERROR: {' '.join(argv)} ha fallado")
    return {
        "wall_s": wall,
        "cpu_user_s": usage.ru_utime,
        "cpu_sys_s": usage.ru_stime,
        "cpu_pct": 100 * (usage.ru_utime + usage.ru_stime) / wall,
        "rss_peak_mib": usage.ru_maxrss * RSS_UNIT / MIB,
    }


def environment() -> dict:
    env = bench.environment()
    env["rustc"] = subprocess.check_output(["rustc", "--version"], text=True).strip()
    return env


def summarize(env: dict, runs: list[dict]) -> str:
    lines = [
        "# Descifrado de `.kptn`: Python 1.0.1 frente a Rust",
        "",
        f"- Fecha: {env['date']}",
        f"- Máquina: {env['cpu']}, {env['cores']} núcleos, {env['ram_gib']} GiB RAM",
        f"- Sistema: {env['os']} ({env['arch']}), Python {env['python']}, {env['rustc']}",
        "",
        "Mediana de N procesos independientes por implementación, alternadas sobre el mismo archivo. "
        "Todas las salidas coinciden en SHA-256 con el plaintext.",
        "",
        "Python se mide alrededor de la llamada a la librería (sin intérprete ni imports, sin fsync). "
        "Rust se mide como proceso completo (con arranque y con fsync).",
        "",
        "| Modo | Tamaño | N | Python (s) | Rust (s) | Rust mín–máx (s) | Mejora | Python RAM pico (MiB) | Rust RAM pico (MiB) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    groups: dict[tuple, dict[str, list[dict]]] = {}
    for r in runs:
        groups.setdefault((r["mode"], r["size_mib"]), {}).setdefault(r["impl"], []).append(r)
    for (mode, size), impls in groups.items():
        py, rs = impls["python"], impls["rust"]
        med = lambda xs, k: statistics.median(x[k] for x in xs)
        walls = [x["wall_s"] for x in rs]
        label = {1: "1 MiB", 100: "100 MiB", 1024: "1 GiB"}.get(size, f"{size} MiB")
        lines.append(
            f"| {mode} | {label} | {len(rs)} | {med(py, 'wall_s'):.3f} | {med(rs, 'wall_s'):.3f} "
            f"| {min(walls):.3f}–{max(walls):.3f} | {med(py, 'wall_s') / med(rs, 'wall_s'):.1f}× "
            f"| {max(x['rss_peak_mib'] for x in py):.0f} | {max(x['rss_peak_mib'] for x in rs):.0f} |"
        )
    lines += [
        "",
        "## CPU",
        "",
        "| Modo | Tamaño | Python user+sys (s) | Rust user+sys (s) |",
        "|---|---:|---:|---:|",
    ]
    for (mode, size), impls in groups.items():
        cpu = lambda xs: statistics.median(x["cpu_user_s"] + x["cpu_sys_s"] for x in xs)
        label = {1: "1 MiB", 100: "100 MiB", 1024: "1 GiB"}.get(size, f"{size} MiB")
        lines.append(f"| {mode} | {label} | {cpu(impls['python']):.2f} | {cpu(impls['rust']):.2f} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", default="1,100,1024", help="tamaños en MiB, separados por comas")
    ap.add_argument("--modes", default="symmetric,kem", help="symmetric, kem o ambos")
    ap.add_argument("--quick", action="store_true", help="solo 1 MiB, 2 repeticiones (prueba del arnés)")
    ap.add_argument("--out", type=Path, help="directorio de resultados (por defecto results/rust-<fecha>)")
    args = ap.parse_args()
    if not BINARY.exists():
        sys.exit(f"No existe {BINARY}. Compílalo primero (ver --help).")

    sizes = [1] if args.quick else [int(s) for s in args.sizes.split(",")]
    modes = args.modes.split(",")
    work = HERE / ".work" / "data-rust"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    need = 3.3 * max(sizes) * MIB
    if shutil.disk_usage(work).free < need:
        sys.exit(f"Hacen falta ~{need / 1024 ** 3:.1f} GiB libres en disco.")

    env = environment()
    out = args.out or HERE / "results" / datetime.now().strftime("rust-%Y-%m-%d_%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    runs: list[dict] = []
    try:
        bench.make_keys(str(work))
        from quantcrypt.kem import MLKEM_1024
        armored = MLKEM_1024().armor((work / "mlkem1024.sk").read_bytes())
        (work / "mlkem1024.sec.qc").write_text(armored)

        for size in sizes:
            plain, enc, dec = work / "plain.bin", work / "cipher.kptn", work / "plain.out"
            make_input(plain, size * MIB)
            digest = sha256(plain)
            reps = 2 if args.quick else DEFAULT_REPS.get(size, 3)
            for mode in modes:
                encrypt(mode, plain, enc, work)
                for i in range(reps):
                    for impl in ("python", "rust"):
                        dec.unlink(missing_ok=True)
                        if impl == "python":
                            r = run_worker("decrypt", mode, enc, dec, work)
                        else:
                            r = run_rust(mode, enc, dec, work)
                        if sha256(dec) != digest:
                            sys.exit(f"ERROR: {impl} {mode} {size} MiB no devuelve el archivo original")
                        runs.append({"impl": impl, "mode": mode, "size_mib": size, "rep": i + 1, **r})
                        print(f"{size:5} MiB  {mode:9}  {impl:6}  {i + 1}/{reps}  "
                              f"{r['wall_s']:8.2f} s  {r['rss_peak_mib']:6.0f} MiB", flush=True)
            for p in (plain, enc, dec):
                p.unlink()
            (out / "raw.json").write_text(json.dumps({"environment": env, "runs": runs}, indent=2))
            (out / "summary.md").write_text(summarize(env, runs))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(f"\nResultados en {out}")


if __name__ == "__main__":
    main()
