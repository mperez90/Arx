"""Arx · sigma_cli — `arx sigma …`.

  arx sigma import regla.yml|carpeta     valida y copia (lo que no se entiende se rechaza y se dice por qué)
  arx sigma list                         las reglas importadas
  arx sigma rm <id>                      quitar una (pide tu palabra: es dejar de vigilar)
  arx sigma test regla.yml evento.json   ¿casa esa regla con ese evento? (campos de Sigma: Image, CommandLine…)
"""
from __future__ import annotations

import argparse
import json

from arx.i18n import tr
from arx.redact import printable


def register(sub) -> None:
    p = sub.add_parser("sigma", help=tr("import Sigma rules (process_creation): they warn, they never act"))
    s = p.add_subparsers(dest="sigma_cmd")
    pi = s.add_parser("import", help=tr("validate and add Sigma rules (a file or a folder)"))
    pi.add_argument("path")
    s.add_parser("list", help=tr("the imported rules"))
    pr = s.add_parser("rm", help=tr("remove a rule (asks for your word)"))
    pr.add_argument("id")
    pt = s.add_parser("test", help=tr("does a rule match an event? (JSON with Image, CommandLine…)"))
    pt.add_argument("rule")
    pt.add_argument("event")


def run(args: argparse.Namespace) -> int:
    cmd = getattr(args, "sigma_cmd", None) or "list"
    return {"import": _import, "list": _list, "rm": _rm, "test": _test}[cmd](args)


def _import(args) -> int:
    from arx.modules import response, sigma
    results = sigma.import_path(args.path)
    if not results:
        print(tr("No .yml rules found in {p}.", p=printable(args.path)))
        return 1
    ok = 0
    for f, why in results:
        if why is None:
            ok += 1
            print(tr("  ✓ {f}", f=printable(f)))
        else:
            print(tr("  ✗ {f}: {why}", f=printable(f), why=printable(why)))
    if ok:
        response.record({"kind": "sigma_imported", "sev": "info", "detail": tr("{n} Sigma rule(s) imported", n=ok)})
    print(tr("{ok} imported, {bad} rejected. The guard uses them from its next sweep.", ok=ok, bad=len(results) - ok))
    return 0 if ok else 1


def _list(_args) -> int:
    from arx.modules import sigma
    rules = sigma.load_rules()
    if not rules:
        print(tr("No Sigma rules. Import some with:  arx sigma import <file|folder>"))
        return 0
    for r in rules:
        techs = ",".join(r.techniques)
        print(f"  {printable(r.id)[:36]:<36} [{r.level}] {printable(r.title)}" + (f"  ({techs})" if techs else ""))
    return 0


def _rm(args) -> int:
    from arx import config
    from arx.modules import response, sigma
    from arx.modules.witness_cli import _word
    if not any(r.id == args.id or r.source == args.id for r in sigma.load_rules()):
        print(tr("No rule with id {id}.", id=printable(args.id)))
        return 1
    if not _word(config.load_config(), action=f"sigma rm {args.id}"):
        return 1
    ok = sigma.remove(args.id)
    if ok:
        response.record({"kind": "sigma_removed", "sev": "info", "detail": tr("Sigma rule {id} removed", id=args.id)})
    print(tr("✓ removed.") if ok else tr("Could not remove it."))
    return 0 if ok else 1


def _test(args) -> int:
    from arx.modules import sigma
    try:
        with open(args.rule, encoding="utf-8", newline="\n") as f:
            rule = sigma.Rule(sigma.load_yaml(f.read()), args.rule)
        with open(args.event, encoding="utf-8", newline="\n") as f:
            event = json.load(f)
    except (OSError, ValueError) as e:
        print(tr("✗ {e}", e=printable(str(e))))
        return 1
    hit = rule.matches(event if isinstance(event, dict) else {})
    print(tr("✓ it matches: {title}", title=printable(rule.title)) if hit else tr("✗ it does not match"))
    return 0 if hit else 1
