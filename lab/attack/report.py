#!/usr/bin/env python3
"""La tabla de cobertura ATT&CK (docs/attack-coverage.md) a partir de los resultados de lab/attack-lab.sh.

  python3 lab/attack/report.py lab/attack/results/*.json > docs/attack-coverage.md

El documento público lista solo lo que Arx detecta: una fila por prueba de Atomic Red Team que Arx detectó en todas
las máquinas donde se pudo ejecutar, y una columna por VM y contexto. Lo que no se pudo ejecutar en ninguna (FreeBSD,
requisitos, ficheros de Atomic) se lista aparte.

La versión completa, con todo lo que se ejecutó y su resultado, se escribe solo fuera del repositorio:

  python3 lab/attack/report.py --full RUTA [--by-design LISTA] lab/attack/results/*.json

LISTA es un fichero con un nombre de prueba de Atomic por línea, las que se marcan aparte en la versión completa.
"""
from __future__ import annotations

import json
import sys
from collections import OrderedDict
from pathlib import Path

VM_NAMES = {"arx-victim": "Ubuntu 24.04", "arx-deb13": "Debian 13", "arx-rocky9": "Rocky Linux 9"}
SYMBOL = {"detected": "✅", "other": "🟡", "missed": "—", "failed": "n/a", "skipped": "n/a"}
SEEN = ("detected", "other")
NOT_RUN = ("skipped", "failed", None)
REPO = Path(__file__).resolve().parents[2]

VARIANT_NOTE = ("¹ Measured with a command in front of Atomic's default payload (`echo arxlab-atomic >/dev/null # …`), "
                "which on its own is a shell comment; the lab restores the file afterwards.")

HEADER = [
    "- **service**: the test runs as a transient systemd service as root, which is what a compromised service "
    "or a web shell does: Arx's threat model.",
    "- **session**: the test runs as root from an SSH session, as an administrator would.", ""]


def load(paths: list[str]) -> list[tuple[str, dict]]:
    runs = []
    for p in paths:
        d = json.load(open(p))
        stem = p.rsplit("/", 1)[-1].removesuffix(".json")
        vm, _, ctx = stem.partition(".")
        name = VM_NAMES.get(vm, vm) + (f" ({ctx})" if ctx and ctx != "service" else "")
        runs.append((name, d))
    return runs


def by_test(runs: list[tuple[str, dict]]) -> OrderedDict:
    tests: OrderedDict = OrderedDict()
    for name, d in runs:
        for r in d["rows"]:
            key = (r["technique"], r.get("name") or "?")
            tests.setdefault(key, {})[name] = r
    return tests


def intro(commit: str | None) -> list[str]:
    return ["# ATT&CK coverage, measured", "",
            f"Measured with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) at commit `{commit}`, "
            "running each Linux test's own command, against Arx in protect mode (`--enforce`), in virtual machines. "
            "Reproduce with `lab/attack-lab.sh`.", "", *HEADER]


def not_runnable(runs, tests) -> list[str]:
    skipped = [(t, n) for (t, n), by in tests.items() if all(by.get(x, {}).get("result") in NOT_RUN for x, _ in runs)]
    if not skipped:
        return []
    return ["", f"Not runnable in any of these machines ({len(skipped)}): "
            + "; ".join(f"{t} {n}" for t, n in skipped[:60]) + ("…" if len(skipped) > 60 else "") + "."]


def cell(r: dict) -> tuple[str, bool]:
    sym = SYMBOL.get(r.get("result"), "")
    if r.get("result") == "detected" and r.get("seconds") is not None:
        sym += f" {r['seconds']:.0f} s"
    if r.get("variant"):
        return sym + " ¹", True
    return sym, False


def public(runs, tests) -> list[str]:
    """Solo lo detectado: una prueba entra si Arx la vio en todas las máquinas donde se ejecutó."""
    names = [n for n, _ in runs]
    rows, variants = [], False
    counts = {n: {"detected": 0, "other": 0} for n in names}
    for (tech, test), by_run in tests.items():
        ran = [n for n in names if (by_run.get(n) or {}).get("result") not in NOT_RUN]
        if not ran or any(by_run[n]["result"] not in SEEN for n in ran):
            continue
        cells = []
        for n in names:
            r = by_run.get(n) or {}
            sym, v = cell(r)
            variants |= v
            if r.get("result") in SEEN:
                counts[n][r["result"]] += 1
            cells.append(sym)
        rows.append(f"| {tech} | {test.replace('|', '/')} | " + " | ".join(cells) + " |")
    out = ["Each row is an Atomic test Arx detected in every machine where it could run.", "",
           "✅ detected with this technique · 🟡 detected, named as another technique · n/a not runnable here "
           "(another OS, prerequisites, Atomic's own files)", "", "## Summary", "",
           "| Run | Detected | ✅ | 🟡 |", "|---|---|---|---|"]
    for n in names:
        c = counts[n]
        out.append(f"| {n} | {c['detected'] + c['other']} | {c['detected']} | {c['other']} |")
    out += ["", "## Every test", "", "| Technique | Atomic test | " + " | ".join(names) + " |",
            "|---|---|" + "---|" * len(names), *rows]
    if variants:
        out += ["", VARIANT_NOTE]
    return out


def full(runs, tests, by_design: frozenset) -> list[str]:
    """Todo lo ejecutado, con su resultado. Solo para fuera del repositorio."""
    out = ["✅ detected with this technique · 🟡 detected, named as another technique · — nothing · ○ on the "
           "--by-design list · n/a not runnable here (another OS, prerequisites, Atomic's own files)", "", "## Summary", "",
           "| Run | Ran | ✅ | 🟡 | — | ○ | n/a |", "|---|---|---|---|---|---|---|"]
    for name, d in runs:
        c = {k: sum(1 for r in d["rows"] if r["result"] == k and not (k == "missed" and r.get("name") in by_design))
             for k in SYMBOL}
        design = sum(1 for r in d["rows"] if r.get("name") in by_design and r["result"] == "missed")
        ran = c["detected"] + c["other"] + c["missed"] + design
        out.append(f"| {name} | {ran} | {c['detected']} | {c['other']} | {c['missed']} | {design} | "
                   f"{c['failed'] + c['skipped']} |")
    out += ["", "## Every test", "", "| Technique | Atomic test | " + " | ".join(n for n, _ in runs) + " |",
            "|---|---|" + "---|" * len(runs)]
    variants = False
    for (tech, test), by_run in tests.items():
        if all(by_run.get(n, {}).get("result") in NOT_RUN for n, _ in runs):
            continue
        cells = []
        for n, _ in runs:
            r = by_run.get(n) or {}
            sym, v = cell(r)
            variants |= v
            if test in by_design and r.get("result") == "missed":
                sym = "○" + (" ¹" if v else "")
            cells.append(sym)
        out.append(f"| {tech} | {test.replace('|', '/')} | " + " | ".join(cells) + " |")
    if variants:
        out += ["", VARIANT_NOTE]
    return out


def main(argv: list[str]) -> int:
    full_path = design_path = None
    paths = []
    it = iter(argv)
    for a in it:
        if a == "--full":
            full_path = next(it, None)
        elif a == "--by-design":
            design_path = next(it, None)
        else:
            paths.append(a)
    if "--full" in argv and not full_path or "--by-design" in argv and not design_path:
        print("usage: report.py [--full PATH [--by-design LIST]] results/*.json", file=sys.stderr)
        return 2
    runs = load(paths)
    if not runs:
        print("no results", file=sys.stderr)
        return 1
    tests = by_test(runs)
    commit = runs[0][1].get("commit")
    if full_path:
        target = Path(full_path).resolve()
        if target == REPO or REPO in target.parents:
            print(f"the full report goes outside the repository, not to {target}", file=sys.stderr)
            return 2
        names = frozenset()
        if design_path:
            names = frozenset(l.strip() for l in open(design_path) if l.strip() and not l.startswith("#"))
        target.write_text("\n".join(intro(commit) + full(runs, tests, names) + not_runnable(runs, tests)) + "\n")
        return 0
    print("\n".join(intro(commit) + public(runs, tests) + not_runnable(runs, tests)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
