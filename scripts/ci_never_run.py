#!/usr/bin/env python3
"""Una prueba que no corre en ningún trabajo de la CI es un fallo, no un salto.

Cada trabajo que pasa pruebas deja un fichero con lo que corrió y lo que se saltó (scripts/run_tests.py, ARX_TESTS_RAN).
Aquí se juntan todos y se comparan con las listas de .github/skips: lo que está en una lista, o se saltó en algún
trabajo, tiene que haber corrido en otro. Si no, sale con 1 y dice cuáles, con el porqué de la lista.

Los núcleos (kernels.yml) no corren en todas las ramas: con `--kernels skipped`, lo que la lista dice que corre allí no
cuenta; con cualquier otro valor tiene que haber corrido de verdad.

Un informe que falta no se da por bueno: cada trabajo falla si no deja el suyo, y los que `--expect` nombra tienen que estar.

Uso:  python3 scripts/ci_never_run.py DIRECTORIO [--kernels RESULTADO] [--lists .github/skips] [--expect FICHERO…]
"""
from __future__ import annotations

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IN_KERNELS = "kernels.yml"


def read_reports(directory: str) -> tuple[set[str], set[str], int]:
    """(lo que corrió, lo que se saltó, cuántos ficheros) de todos los que haya debajo."""
    ran, skipped, files = set(), set(), 0
    for base, _dirs, names in os.walk(directory):
        for name in sorted(names):
            files += 1
            with open(os.path.join(base, name), encoding="utf-8") as f:
                for line in f.read().split("\n"):
                    what, _, ident = line.partition(" ")
                    if what == "ran" and ident:
                        ran.add(ident)
                    elif what == "skip" and ident:
                        skipped.add(ident)
                    elif line:
                        raise ValueError(f"{name}: {line[:80]!r}")
    return ran, skipped, files


def read_lists(directory: str) -> dict[str, list[str]]:
    """{prueba: [porqués]} de todas las listas."""
    out: dict[str, list[str]] = {}
    for name in sorted(os.listdir(directory)):
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            for line in f.read().split("\n"):
                ident, _, why = line.partition("#")
                if ident.strip():
                    out.setdefault(ident.strip(), []).append(why.strip())
    return out


def never_run(ran: set[str], skipped: set[str], lists: dict[str, list[str]], kernels: str) -> list[str]:
    classes = {i.rsplit(".", 1)[0] for i in ran}
    out = []
    for ident in sorted(skipped | set(lists)):
        cls, _, name = ident.rpartition(".")
        if ident in ran or (name == "setUpClass" and cls in classes):
            continue
        if kernels == "skipped" and any(IN_KERNELS in why for why in lists.get(ident, ())):
            continue
        out.append(ident)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("reports")
    ap.add_argument("--kernels", default="success")
    ap.add_argument("--lists", default=os.path.join(ROOT, ".github", "skips"))
    ap.add_argument("--expect", nargs="*", default=[], metavar="FILE", help="reports that have to be there")
    args = ap.parse_args(argv)
    absent = [f for f in args.expect if not os.path.isfile(os.path.join(args.reports, f))]
    if absent:
        print(f"✗ faltan informes: {', '.join(absent)}", file=sys.stderr)
        return 1
    ran, skipped, files = read_reports(args.reports)
    if not ran:
        print(f"✗ ningún trabajo dice qué pruebas corrió ({files} ficheros en {args.reports})", file=sys.stderr)
        return 1
    lists = read_lists(args.lists)
    missing = never_run(ran, skipped, lists, args.kernels)
    print(f"▸ {files} informes: {len(ran)} pruebas corrieron en algún trabajo; {len(skipped)} se saltaron en alguno")
    for ident in missing:
        print(f"    {ident}  # {'; '.join(lists.get(ident, ['no está en ninguna lista']))}", file=sys.stderr)
    if missing:
        print(f"✗ {len(missing)} pruebas no corren en ningún trabajo", file=sys.stderr)
        return 1
    print("✓ todas las pruebas corren en algún trabajo")
    return 0


if __name__ == "__main__":
    sys.exit(main())
