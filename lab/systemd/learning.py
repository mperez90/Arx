"""Lo que el guardián sabe de los servicios de este host, leído de su estado (lo usan systemd-lab y protect-host-lab).
    learning.py services    0 si aprende de al menos un servicio de los que corren ahora (su cgroup existe y tiene procesos)
    learning.py swept       0 si el servicio arx acabó un barrido desde que arrancó (sus hallazgos, escritos después)
    learning.py tree        0 si ni `arx doctor` ni el registro dicen que el árbol de cgroups no se puede leer"""
import json
import os
import re
import subprocess
import sys
import time

STATE = "/var/lib/arx"
CGROUPS = "/sys/fs/cgroup"


def services() -> int:
    try:
        with open(f"{STATE}/profiles.json", encoding="utf-8") as f:
            subjects = json.load(f).get("subjects") or {}
    except (OSError, ValueError):
        return 1        # aún no ha acabado su primer barrido
    running = []
    for path in subjects:
        try:
            with open(f"{CGROUPS}/{path}/cgroup.procs") as f:
                if path.endswith(".service") and f.read().strip():
                    running.append(path)
        except OSError:
            continue
    if running:
        print(f"      {len(running)} servicios: {', '.join(sorted(running)[:4])}")
    return 0 if running else 1


def swept() -> int:
    out = subprocess.run(["systemctl", "show", "arx", "-p", "ActiveEnterTimestampMonotonic", "--value"],
                         capture_output=True, text=True).stdout.strip()
    since = time.time() - time.clock_gettime(time.CLOCK_MONOTONIC) + int(out or 0) / 1e6
    try:
        return 0 if int(out or 0) and os.stat(f"{STATE}/findings.json").st_mtime > since else 1
    except OSError:
        return 1


def tree() -> int:
    out = subprocess.run(["arx", "doctor", "--json"], capture_output=True, text=True).stdout
    checks = json.loads(out[out.index("{"):])["checks"]
    bad = [c for c in checks if re.search(r"cgroup tree|árbol de cgroups", json.dumps(c, ensure_ascii=False))]
    with open(f"{STATE}/incidents.jsonl", encoding="utf-8", errors="replace") as f:
        bad += [line[:300] for line in f if "self_tamper|cgtree" in line or "cannot open the cgroup tree" in line
                or "no puede abrir el árbol de cgroups" in line]
    for b in bad[:5]:
        print("     ", b)
    return 1 if bad or not checks else 0


if __name__ == "__main__":
    os.environ.setdefault("ARX_LANG", "en")
    sys.exit({"services": services, "swept": swept, "tree": tree}[sys.argv[1]]())
