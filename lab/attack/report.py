#!/usr/bin/env python3
"""La tabla de cobertura ATT&CK (docs/attack-coverage.md) a partir de los resultados de lab/attack-lab.sh.

  python3 lab/attack/report.py lab/attack/results/*.json > docs/attack-coverage.md

Una fila por prueba de Atomic Red Team y una columna por VM y contexto. Lo que no se pudo ejecutar aquí (FreeBSD,
requisitos, ficheros de Atomic) se cuenta aparte, nunca como detectado ni como fallo de Arx.
"""
from __future__ import annotations

import json
import sys
from collections import OrderedDict

SYMBOL = {"detected": "✅", "other": "🟡", "missed": "—", "failed": "n/a", "skipped": "n/a"}


def main(paths: list[str]) -> int:
    runs = []
    for p in paths:
        d = json.load(open(p))
        name = p.rsplit("/", 1)[-1].removesuffix(".json")
        runs.append((name, d))
    if not runs:
        print("no results", file=sys.stderr)
        return 1
    commit = runs[0][1].get("commit")
    tests: OrderedDict = OrderedDict()
    for name, d in runs:
        for r in d["rows"]:
            key = (r["technique"], r.get("name") or "?")
            tests.setdefault(key, {})[name] = r
    out = ["# ATT&CK coverage, measured", "",
           f"Measured with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) at commit `{commit}`, "
           "running each Linux test's own command, against Arx in protect mode (`--enforce`), in virtual machines. "
           "Reproduce with `lab/attack-lab.sh`.", "",
           "- **service**: the test runs as a transient systemd service as root, which is what a compromised service "
           "or a web shell does: Arx's threat model.",
           "- **session**: the test runs as root from an SSH session, as an administrator would. Arx does not treat "
           "its operator as an attacker, so execution and discovery done by hand from a session are not alerted on "
           "by design.", "",
           "✅ detected with this technique · 🟡 detected, named as another technique · — nothing · n/a not runnable "
           "here (another OS, prerequisites, Atomic's own files)", "", "## Summary", "",
           "| Run | Ran | ✅ | 🟡 | — | n/a |", "|---|---|---|---|---|---|"]
    for name, d in runs:
        c = {k: sum(1 for r in d["rows"] if r["result"] == k) for k in SYMBOL}
        ran = c["detected"] + c["other"] + c["missed"]
        out.append(f"| {name} | {ran} | {c['detected']} | {c['other']} | {c['missed']} | "
                   f"{c['failed'] + c['skipped']} |")
    out += ["", "## Every test", "", "| Technique | Atomic test | " + " | ".join(n for n, _ in runs) + " |",
            "|---|---|" + "---|" * len(runs)]
    variants = False
    for (tech, test), by_run in tests.items():
        if all(by_run.get(n, {}).get("result") in ("skipped", "failed", None) for n, _ in runs):
            continue
        cells = []
        for n, _ in runs:
            r = by_run.get(n) or {}
            sym = SYMBOL.get(r.get("result"), "")
            if r.get("result") == "detected" and r.get("seconds") is not None:
                sym += f" {r['seconds']:.0f} s"
            if r.get("variant"):
                sym += " ¹"
                variants = True
            cells.append(sym)
        out.append(f"| {tech} | {test.replace('|', '/')} | " + " | ".join(cells) + " |")
    if variants:
        out += ["", "¹ Atomic's default payload for this test is a shell comment (`# Atomic Red Team was here`) appended "
                "to a start-up file. A comment never runs, and Arx compares configuration by what it does, so it does "
                "not alert on it, by design. The cell shows the same test with a command in front of the comment "
                "(`echo arxlab-atomic >/dev/null # …`); the lab restores the file afterwards."]
    skipped = [(t, n) for (t, n), by in tests.items()
               if all(by.get(x, {}).get("result") in ("skipped", "failed", None) for x, _ in runs)]
    if skipped:
        out += ["", f"Not runnable in any of these machines ({len(skipped)}): "
                + "; ".join(f"{t} {n}" for t, n in skipped[:60]) + ("…" if len(skipped) > 60 else "") + "."]
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
