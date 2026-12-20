#!/usr/bin/env python3
"""Banco de imposibles/07 (fsseal): lo que cuesta sellar una línea con la llave que avanza (con fsync del fichero y
del estado, como en producción), verificarla y que la reciba el testigo, frente al sello de hoy (logchain.append) y
frente al ritmo de Arx (el señuelo expuesto a internet: 1.485 líneas de incidentes en seis días; en un ataque,
decenas por minuto). Uso:  python3 lab/imposibles/fsseal_bench.py [N]"""
import os
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
N = int(ARGS[0]) if ARGS else 2000
if "--full" in sys.argv and sys.platform == "darwin":
    # en macOS fsync no vacía la caché del disco; F_FULLFSYNC sí (lo más parecido al fsync de ext4 en un VPS)
    import fcntl
    os.fsync = lambda fd: fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
ENTRY = {"kind": "incident", "sev": "high", "new": True, "title": "ssh brute force from 203.0.113.7",
         "detail": "x" * 300, "fp_key": "ssh_bruteforce|203.0.113.7"}


def stats(samples):
    s = sorted(samples)
    return {"media_ms": statistics.mean(s) * 1e3, "p50_ms": s[len(s) // 2] * 1e3, "p99_ms": s[int(len(s) * .99)] * 1e3,
            "por_s": len(s) / sum(s)}


def bench_fsseal(fsync):
    from arx.modules import fsseal
    d = tempfile.mkdtemp()
    s, seed = fsseal.Sealer.create("bench", path=os.path.join(d, "fs.state"))
    if not fsync:
        s.path = None
    log = fsseal.Log(os.path.join(d, "log"), s, fsync=fsync)
    t, out = time.time(), []
    for i in range(N):
        a = time.perf_counter()
        log.append(dict(ENTRY, n=i), t + i)
        out.append(time.perf_counter() - a)
    return out, log, seed


def bench_logchain():
    d = tempfile.mkdtemp()
    os.environ["ARX_STATE_DIR"] = d
    from arx.modules import logchain
    path = logchain.Path(d) / "incidents.jsonl"
    out = []
    for i in range(N):
        a = time.perf_counter()
        logchain.append(path, dict(ENTRY, n=i))
        out.append(time.perf_counter() - a)
    return out


def main():
    from arx.modules import fsseal
    rows = {}
    rows["fsseal, sellar (fsync fichero + estado)"], log, seed = bench_fsseal(True)
    rows["fsseal, sellar (sin fsync)"], _l, _s = bench_fsseal(False)
    try:
        rows["logchain de hoy, append (fsync)"] = bench_logchain()
    except Exception as e:  # noqa: BLE001
        print("logchain no se pudo medir:", e)
    lines = [ln for f in log.files() for ln in f]
    anchor = fsseal.Frontier.from_seed(seed)
    a = time.perf_counter()
    got = fsseal.verify(log.files(), anchor=anchor, now=time.time() + N)
    v = time.perf_counter() - a
    w = fsseal.Witness(anchor.dumps(), "bench")
    wt = []
    for ln in lines:
        a = time.perf_counter()
        w.receive(ln)
        wt.append(time.perf_counter() - a)
    rows["testigo, recibir y verificar una línea"] = wt
    far = []
    for i in range(500):
        a = time.perf_counter()
        anchor.derive((1 << 39) + i * 104729)
        far.append(time.perf_counter() - a)
    rows["derivar la llave de una línea suelta (n ≈ 2^39)"] = far
    print(f"N = {N} líneas · {sys.platform} · verificar todo con el ancla: {v * 1e3:.0f} ms "
          f"({v / max(1, len(lines)) * 1e6:.0f} µs por línea; ok={got['ok']})")
    print(f"{'qué':52s} {'media':>9s} {'p50':>9s} {'p99':>9s} {'por s':>10s}")
    for k, smp in rows.items():
        st = stats(smp)
        print(f"{k:52s} {st['media_ms']:8.3f}ms {st['p50_ms']:8.3f}ms {st['p99_ms']:8.3f}ms {st['por_s']:10.0f}")
    real = 1485 / (6 * 86400)
    cap = stats(rows["fsseal, sellar (fsync fichero + estado)"])["por_s"]
    print(f"ritmo de Arx: {real:.4f} líneas/s de media (señuelo), un ataque ~1/s: el sello aguanta {cap:.0f}/s, "
          f"{cap / 1:.0f} veces un ataque y {cap / real:.0f} veces la media")


if __name__ == "__main__":
    main()
