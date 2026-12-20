#!/usr/bin/env python3
"""
Benchmark del formato nuevo (age poscuántico) frente a QuantCrypt 1.0.1 (Python),
separando de dónde sale cada mejora.

Sobre el mismo archivo y en la misma sesión se miden, alternadas:

  py-v1     QuantCrypt 1.0.1, formato .kptn, clave simétrica          punto de partida
  rs-v1     Rust, mismo algoritmo que py-v1                           + cambiar de lenguaje
  rs-age-1  Rust, age con X-Wing, 1 hilo                              + cambiar de formato
  rs-age    Rust, age con X-Wing, hilos por defecto                   + paralelizar

En descifrado, rs-v1 es el lector real (quantcrypt-legacy) sobre el mismo .kptn. En cifrado
no existe, porque este proyecto no escribe .kptn: se usa el ejemplo v1_cost, que hace el
mismo trabajo por byte sin producir un archivo válido.

Además, como referencia:

  py-kem      QuantCrypt 1.0.1 con ML-KEM-1024, su modo de clave pública
  rs-age-pass como rs-age, con la clave secreta protegida por passphrase (solo descifrar).
              Es la configuración por defecto de la CLI e incluye Argon2id.

Qué se mide, siempre en un proceso nuevo por medición:
  py-*  tiempo alrededor de la llamada a la librería. Sin intérprete, imports ni fsync.
  rs-*  proceso completo, de exec a exit. Con arranque y con fsync.
Las diferencias de método van en contra de Rust. Todo descifrado se compara por SHA-256.

Uso, desde la raíz del repositorio:
    ./benchmarks/setup.sh
    cargo build --release --locked -p quantcrypt-cli
    cargo build --release --locked -p quantcrypt-legacy --example decrypt --example v1_cost
    benchmarks/.work/src/.venv/bin/python benchmarks/bench_age.py [--quick]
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
from bench import HERE, MIB, RSS_UNIT, make_input, run_worker, sha256

ROOT = HERE.parent
RELEASE = ROOT / "target" / "release"
CLI = RELEASE / "quantcrypt"
V1_DECRYPT = RELEASE / "examples" / "decrypt"
V1_COST = RELEASE / "examples" / "v1_cost"

PASSPHRASE = "passphrase solo para el benchmark"
PYTHON_REPS = {1: 10, 100: 5, 1024: 3}
RUST_REPS = {1: 10, 100: 7, 1024: 7}

ENCRYPT = ["py-v1", "rs-v1", "rs-age-1", "rs-age", "py-kem"]
DECRYPT = ["py-v1", "rs-v1", "rs-age-1", "rs-age", "rs-age-pass", "py-kem"]
PY_MODE = {"py-v1": "symmetric", "py-kem": "kem"}


def run_process(argv: list[object]) -> dict:
    argv = [str(a) for a in argv]
    with open(os.devnull, "wb") as null:
        actions = [(os.POSIX_SPAWN_DUP2, null.fileno(), fd) for fd in (1, 2)]
        t0 = time.perf_counter()
        pid = os.posix_spawn(argv[0], argv, os.environ, file_actions=actions)
        _, status, usage = os.wait4(pid, 0)
        wall = time.perf_counter() - t0
    if os.waitstatus_to_exitcode(status) != 0:
        sys.exit(f"ERROR: {' '.join(argv)} ha fallado")
    return {
        "wall_s": wall,
        "cpu_user_s": usage.ru_utime,
        "cpu_sys_s": usage.ru_stime,
        "rss_peak_mib": usage.ru_maxrss * RSS_UNIT / MIB,
    }


def make_keys(work: Path) -> None:
    bench.make_keys(str(work))
    from quantcrypt.kem import MLKEM_1024
    armored = MLKEM_1024().armor((work / "mlkem1024.sk").read_bytes())
    (work / "mlkem1024.sec.qc").write_text(armored)
    (work / "passphrase").write_text(PASSPHRASE + "\n")
    quiet = {"check": True, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    subprocess.run([CLI, "keygen", "-o", work / "age.key", "--no-passphrase"], **quiet)
    subprocess.run([CLI, "keygen", "-o", work / "age-pass.key",
                    "--passphrase-file", work / "passphrase"], **quiet)


def encrypt(variant: str, plain: Path, out: Path, work: Path) -> dict:
    if variant in PY_MODE:
        return run_worker("encrypt", PY_MODE[variant], plain, out, work)
    if variant == "rs-v1":
        return run_process([V1_COST, plain, out])
    threads = ["--threads", "1"] if variant == "rs-age-1" else []
    return run_process([CLI, "encrypt", "-R", work / "age.key.pub", "-o", out, *threads, plain])


def decrypt(variant: str, src: Path, out: Path, work: Path) -> dict:
    if variant in PY_MODE:
        return run_worker("decrypt", PY_MODE[variant], src, out, work)
    if variant == "rs-v1":
        return run_process([V1_DECRYPT, src, out, "--symmetric-key", work / "symmetric.key"])
    if variant == "rs-age-pass":
        key = ["-i", work / "age-pass.key", "--passphrase-file", work / "passphrase"]
    else:
        key = ["-i", work / "age.key"]
    threads = ["--threads", "1"] if variant == "rs-age-1" else []
    return run_process([CLI, "decrypt", *key, "-o", out, *threads, src])


def ciphertexts(plain: Path, work: Path) -> dict[str, Path]:
    """Un archivo cifrado por formato, para medir el descifrado."""
    from quantcrypt.cipher import KryptonFile, KryptonKEM
    from quantcrypt.kem import MLKEM_1024
    sym, kem, age, age_pass = (work / n for n in ("v1.kptn", "kem.kptn", "new.age", "pass.age"))
    KryptonFile((work / "symmetric.key").read_bytes()).encrypt(plain, sym)
    KryptonKEM(MLKEM_1024).encrypt((work / "mlkem1024.pk").read_bytes(), plain, kem)
    for out, key in ((age, "age.key.pub"), (age_pass, "age-pass.key.pub")):
        run_process([CLI, "encrypt", "-R", work / key, "-o", out, plain])
    return {"py-v1": sym, "rs-v1": sym, "py-kem": kem,
            "rs-age-1": age, "rs-age": age, "rs-age-pass": age_pass}


def label(size: int) -> str:
    return {1: "1 MiB", 100: "100 MiB", 1024: "1 GiB"}.get(size, f"{size} MiB")


def summarize(env: dict, runs: list[dict]) -> str:
    def select(op: str, size: int, variant: str) -> list[dict]:
        return [r for r in runs if (r["op"], r["size_mib"], r["variant"]) == (op, size, variant)]

    def median(rs: list[dict]) -> float:
        return statistics.median(r["wall_s"] for r in rs)

    sizes = sorted({r["size_mib"] for r in runs})
    lines = [
        "# Formato nuevo (age poscuántico) frente a QuantCrypt 1.0.1",
        "",
        f"- Fecha: {env['date']}",
        f"- Máquina: {env['cpu']}, {env['cores']} núcleos, {env['ram_gib']} GiB RAM",
        *([f"- Compilación: commit {env['build']['commit'][:10]}"
           f"{' (con cambios sin confirmar)' if env['build']['tree_dirty'] else ''}, "
           f"{env['build']['rustc']}, alimentación: {env['build']['power'] or 'desconocida'}"]
          if env.get("build", {}).get("commit") else []),
        f"- Sistema: {env['os']} ({env['arch']}), Python {env['python']}, {env['rustc']}",
        "",
        "Mediana de N procesos independientes, con las variantes alternadas sobre el mismo archivo. "
        "Todo descifrado coincide en SHA-256 con el plaintext. Python se mide alrededor de la llamada "
        "a la librería (sin imports ni fsync) y Rust como proceso completo (con arranque y con fsync). "
        "El método y las variantes están descritos en `benchmarks/bench_age.py`.",
    ]
    for op, title, variants in (("encrypt", "Cifrado", ENCRYPT), ("decrypt", "Descifrado", DECRYPT)):
        lines += [
            "", f"## {title}", "",
            "| Tamaño | Variante | N | Tiempo (s) | Mín–máx (s) | CPU user+sys (s) | RAM pico (MiB) | Frente a py-v1 |",
            "|---:|---|---:|---:|---:|---:|---:|---:|",
        ]
        for size in sizes:
            base = select(op, size, "py-v1")
            for variant in variants:
                rs = select(op, size, variant)
                if not rs:
                    continue
                walls = [r["wall_s"] for r in rs]
                cpu = statistics.median(r["cpu_user_s"] + r["cpu_sys_s"] for r in rs)
                speedup = f"{median(base) / median(rs):.1f}×" if base else "—"
                lines.append(
                    f"| {label(size)} | {variant} | {len(rs)} | {median(rs):.3f} | {min(walls):.3f}–{max(walls):.3f} "
                    f"| {cpu:.2f} | {max(r['rss_peak_mib'] for r in rs):.0f} | {speedup} |")
    big = max(sizes)
    lines += [
        "", f"## De dónde sale la mejora ({label(big)})", "",
        "| Paso | Cifrado | Descifrado |",
        "|---|---:|---:|",
    ]
    steps = [("Cambiar Python por Rust, mismo algoritmo", "py-v1", "rs-v1"),
             ("Cambiar .kptn por age, 1 hilo", "rs-v1", "rs-age-1"),
             ("Repartir entre núcleos", "rs-age-1", "rs-age"),
             ("**Total**", "py-v1", "rs-age")]
    for text, before, after in steps:
        cells = []
        for op in ("encrypt", "decrypt"):
            b, a = select(op, big, before), select(op, big, after)
            cells.append(f"{median(b):.2f} s → {median(a):.2f} s ({median(b) / median(a):.1f}×)" if a and b else "—")
        lines.append(f"| {text} | {cells[0]} | {cells[1]} |")
    return "\n".join(lines) + "\n"


def build_info() -> dict:
    """Qué se ha medido exactamente: commit, si el árbol tenía cambios, compilador, hash de
    cada binario y si el equipo estaba con batería. Sin rutas ni datos del usuario."""
    def run(*argv: str) -> str | None:
        try:
            return subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                                  check=True, timeout=20).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    status = run("git", "status", "--porcelain")
    power = None
    if sys.platform == "darwin":
        first = (run("pmset", "-g", "ps") or "").splitlines()[:1]
        power = first[0].replace("Now drawing from ", "").strip("'") if first else None
    return {
        "commit": run("git", "rev-parse", "HEAD"),
        "tree_dirty": None if status is None else bool(status),
        "rustc": run("rustc", "--version"),
        "binaries_sha256": {b.name: sha256(b) for b in (CLI, V1_DECRYPT, V1_COST) if b.exists()},
        "power": power,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", default="1,100,1024", help="tamaños en MiB, separados por comas")
    ap.add_argument("--quick", action="store_true", help="solo 1 MiB, 2 repeticiones (prueba del arnés)")
    ap.add_argument("--out", type=Path, help="directorio de resultados (por defecto results/age-<fecha>)")
    args = ap.parse_args()
    for binary in (CLI, V1_DECRYPT, V1_COST):
        if not binary.exists():
            sys.exit(f"No existe {binary}. Compílalo primero (ver --help).")
        # macOS verifica la firma de un binario nuevo la primera vez que se ejecuta.
        subprocess.run([binary, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sizes = [1] if args.quick else [int(s) for s in args.sizes.split(",")]
    work = HERE / ".work" / "data-age"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    need = 6.5 * max(sizes) * MIB
    if shutil.disk_usage(work).free < need:
        sys.exit(f"Hacen falta ~{need / 1024 ** 3:.1f} GiB libres en disco.")

    env = bench.environment()
    env["build"] = build_info()
    env["rustc"] = subprocess.check_output(["rustc", "--version"], text=True).strip()
    out = args.out or HERE / "results" / datetime.now().strftime("age-%Y-%m-%d_%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    runs: list[dict] = []
    try:
        make_keys(work)
        for size in sizes:
            plain, result, check = work / "plain.bin", work / "result", work / "check"
            make_input(plain, size * MIB)
            digest = sha256(plain)
            py_reps = 2 if args.quick else PYTHON_REPS.get(size, 3)
            rs_reps = 2 if args.quick else RUST_REPS.get(size, 5)

            def record(op: str, variant: str, rep: int, r: dict) -> None:
                runs.append({"op": op, "variant": variant, "size_mib": size, "rep": rep, **r})
                print(f"{size:5} MiB  {op}  {variant:11}  {rep:2}  "
                      f"{r['wall_s']:8.3f} s  {r['rss_peak_mib']:6.0f} MiB", flush=True)

            for rep in range(1, max(py_reps, rs_reps) + 1):
                for variant in ENCRYPT:
                    if rep > (py_reps if variant in PY_MODE else rs_reps):
                        continue
                    result.unlink(missing_ok=True)
                    record("encrypt", variant, rep, encrypt(variant, plain, result, work))
                    if variant == "rs-age" and rep == 1:
                        check.unlink(missing_ok=True)
                        decrypt("rs-age", result, check, work)
                        if sha256(check) != digest:
                            sys.exit("ERROR: lo cifrado no se descifra al archivo original")
                        check.unlink()
            result.unlink(missing_ok=True)

            sources = ciphertexts(plain, work)
            for rep in range(1, max(py_reps, rs_reps) + 1):
                for variant in DECRYPT:
                    if rep > (py_reps if variant in PY_MODE else rs_reps):
                        continue
                    result.unlink(missing_ok=True)
                    r = decrypt(variant, sources[variant], result, work)
                    if sha256(result) != digest:
                        sys.exit(f"ERROR: {variant} {size} MiB no devuelve el archivo original")
                    record("decrypt", variant, rep, r)
            for p in {plain, result, *sources.values()}:
                p.unlink(missing_ok=True)
            (out / "raw.json").write_text(json.dumps({"environment": env, "runs": runs}, indent=2))
            (out / "summary.md").write_text(summarize(env, runs))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(f"\nResultados en {out}")


if __name__ == "__main__":
    main()
