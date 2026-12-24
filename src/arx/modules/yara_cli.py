"""Arx · yara_cli — `arx yara …`: tus reglas YARA para `arx scan`.

  arx yara import reglas.yar|carpeta     valida y guarda (lo que el motor no entiende se rechaza y se dice por qué)
  arx yara list                          las reglas y en qué fichero están
  arx yara rm <fichero>                  quitar un fichero de reglas
"""
from __future__ import annotations

import argparse
import os

from arx import runcmd
from arx.i18n import tr
from arx.redact import printable


def register(sub) -> None:
    p = sub.add_parser("yara", help=tr("your YARA rules for arx scan"))
    s = p.add_subparsers(dest="yara_cmd")
    pi = s.add_parser("import", help=tr("validate and add YARA rules (a file or a folder)"))
    pi.add_argument("path")
    s.add_parser("list", help=tr("the imported rules"))
    pr = s.add_parser("rm", help=tr("remove a rules file"))
    pr.add_argument("name")


def run(args: argparse.Namespace) -> int:
    from arx.modules import yara
    cmd = getattr(args, "yara_cmd", None) or "list"
    if cmd in ("import", "rm"):   # rc14: cambiar las reglas, con una cuenta con «configure»
        from arx import accounts
        if accounts.exist() and accounts.authorize("configure", f"yara {cmd}") is None:
            return 1
    if cmd == "import":
        results = yara.import_path(args.path)
        if not results:
            print(tr("No .yar rules found in {p}.", p=printable(args.path)))
            return 1
        for f, why, n in results:
            print(tr("  ✓ {f}: {n} rule(s)", f=printable(f), n=n) if why is None
                  else tr("  ✗ {f}: {why}", f=printable(f), why=printable(why)))
            inc = _includes_of(f) if why is None else []
            if inc:   # remate 2: el programa yara corre sin ver otros ficheros: lo incluido va dentro del guardado
                print(tr("    its include files were copied inside it (arx scan does not read them from disk): {list}",
                         list=printable(", ".join(inc[:5]) + (" …" if len(inc) > 5 else ""))))
        extra = tr(" The yara program is installed: arx scan uses it.") if runcmd.tool("yara") else ""
        print(tr("{ok} file(s) imported, {bad} rejected.", ok=sum(1 for r in results if r[1] is None),
                 bad=sum(1 for r in results if r[1] is not None)) + extra)
        return 0 if any(r[1] is None for r in results) else 1
    if cmd == "rm":
        ok = yara.remove(args.name)
        print(tr("✓ removed.") if ok else tr("No rules file called {n}.", n=printable(args.name)))
        return 0 if ok else 1
    fs = yara.files()
    if not fs:
        print(tr("No YARA rules. Import some with:  arx yara import <file|folder>"))
        return 0
    for f in fs:
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read()
            names = [r.name for r in yara.parse(text)]
            if yara.includes(text):   # guardado por una versión de antes: sus include no están dentro
                names.append(tr("(uses include: import it again)"))
        except (OSError, yara.YaraError) as e:
            names = [f"({e})"]
        print(f"  {printable(os.path.basename(f))}: {printable(', '.join(names))}")
    return 0


def _includes_of(path: str) -> list[str]:
    from arx.modules import yara
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
            return yara.includes(fh.read(yara.MAX_RULES_BYTES))
    except OSError:
        return []
