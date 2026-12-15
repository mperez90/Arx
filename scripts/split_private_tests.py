#!/usr/bin/env python3
"""Pasa al repositorio privado de pruebas lo que una lista clasifica como privado. Idempotente.

La lista no vive en este repositorio (se pasa con --list). Una línea por ruta:

    privado  tests/test_x.py          # motivo
    publico  tests/test_y.py          # motivo
    privado  lab/algo/                 # un directorio entero (acaba en «/»)
    privado  tests/test_z.py::Clase   # solo esa clase: va a tests/test_z_priv.py del repositorio privado
    publico  tests/test_z.py::Otra    # y las que se quedan: en un fichero partido, todas sus clases van listadas

Lo privado se copia con la misma ruta en el directorio privado (--private, por defecto ../arx-pruebas) y se quita de
aquí. Las clases se sacan de su fichero con todo lo que no es una clase de pruebas (importaciones, ayudas, fijaciones
del módulo), y en los dos ficheros se quitan las importaciones que dejan de usarse. Antes de tocar nada se comprueba:
  · que cada fichero de tests/, lab/ y tools/network-worker/test/, y cada clase de pruebas de un fichero partido por
    clases, esté en la lista (una prueba nueva sin clasificar para el script: --allow-unlisted la deja pública);
  · que nada público importe un módulo que pasa a privado, ni un lab público cargue uno privado;
  · que una clase que se mueve no dependa de otra clase de pruebas que se queda.
Volver a ejecutarlo no cambia nada: lo ya movido se reconoce (igual en los dos sitios: se quita la copia pública;
distinto: se para y lo dice).

Uso:  python3 scripts/split_private_tests.py --list LISTA [--private DIR] [--dry-run] [--allow-unlisted]
"""
from __future__ import annotations

import argparse
import ast
import filecmp
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPES = ("tests", "lab", "tools/network-worker/test")
MARKER = "tests/PRIVATE_TESTS.md"
SKIP = {"__pycache__", ".DS_Store", ".pytest_cache", ".ruff_cache"}
STATES = {"privado": "private", "private": "private", "publico": "public", "público": "public", "public": "public"}

MARKER_TEXT = """\
# Private tests

Part of Arx's test suite lives in a private repository with the same layout as this one (tests/, lab/, ...).
They are regression tests that are kept out of the public tree for the same reason security fixes are disclosed
only once users can update. The CI of this repository runs them on its own pushes and on every release tag, and
`scripts/run_tests.py` includes them when they are checked out next to this repository (../arx-pruebas or
ARX_PRIVATE_TESTS).

Contributors run the public suite: `python3 scripts/run_tests.py`.
"""

PRIVATE_README = """\
# Arx · pruebas privadas

Pruebas y labs de Arx que no van en el repositorio público. Misma forma que él (tests/, lab/,
tools/network-worker/test/): cada fichero va en la ruta que tendría allí.

- Local: clonar junto a Arx como ../arx-pruebas (o ARX_PRIVATE_TESTS=<dir>); `python3 scripts/run_tests.py` en Arx
  corre la suite pública y esta juntas, con las mismas fijaciones (tests/_system_fake.py y las demás son públicas).
- CI de Arx: la descarga con una llave de despliegue de solo lectura (secreto ARX_PRIVATE_TESTS_KEY) en sus propios
  push y workflow_dispatch; nunca en pull_request.
- Nada de aquí se copia al repositorio público. Lo que se mueve desde allí lo hace scripts/split_private_tests.py.
"""


class Fail(Exception):
    pass


# ---------------------------------------------------------------------------------------------------------- la lista

def parse_list(path: str) -> list[tuple[str, str, str | None]]:
    """[(estado, ruta, clase o None)]"""
    out = []
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2 or parts[0].lower() not in STATES:
                raise Fail(f"{path}:{n}: se esperaba «privado|publico ruta[::Clase]»: {raw.strip()}")
            state, target = STATES[parts[0].lower()], parts[1]
            rel, _, cls = target.partition("::")
            if os.path.isabs(rel) or ".." in rel.split("/") or not rel.startswith(tuple(s + "/" for s in SCOPES)):
                raise Fail(f"{path}:{n}: ruta fuera de {', '.join(SCOPES)}: {rel}")
            if cls and (not rel.endswith(".py") or not cls.isidentifier()):
                raise Fail(f"{path}:{n}: «::Clase» solo para una clase de un .py: {target}")
            out.append((state, rel, cls or None))
    return out


def walk(base: str, rel: str) -> list[str]:
    """Ficheros (rutas relativas a base) bajo base/rel."""
    found = []
    top = os.path.join(base, rel)
    if os.path.isfile(top):
        return [rel]
    for d, dirs, files in os.walk(top):
        dirs[:] = sorted(x for x in dirs if x not in SKIP)
        for f in sorted(files):
            if f not in SKIP:
                found.append(os.path.relpath(os.path.join(d, f), base).replace(os.sep, "/"))
    return found


def covering(entries, rel):
    """La entrada (estado, ruta) que cubre rel: la exacta, o el directorio más largo que la contiene."""
    best = None
    for state, path, cls in entries:
        if cls:
            continue
        if path == rel or (path.endswith("/") and rel.startswith(path)):
            if best is None or len(path) > len(best[1]):
                best = (state, path)
    return best


# ----------------------------------------------------------------------------------------------- clases de pruebas

def test_classes(tree: ast.Module) -> dict[str, ast.ClassDef]:
    """Las clases con pruebas (suyas o heredadas de otra clase del módulo). Una clase sin ninguna (un Base con su
    setUp) es una ayuda: se queda en los dos ficheros, como las funciones del módulo."""
    with_tests: set[str] = set()
    out = {}
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        own = any(isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and b.name.startswith("test")
                  for b in node.body)
        if own or any(ast.unparse(b) in with_tests for b in node.bases):
            with_tests.add(node.name)
            out[node.name] = node
    return out


def _span(node: ast.AST, lines: list[str]) -> tuple[int, int]:
    """[inicio, fin) en índices de línea: con sus decoradores, los comentarios pegados encima y las líneas en blanco
    que la siguen (así quitarla deja la separación de antes entre lo que queda)."""
    start = min([d.lineno for d in getattr(node, "decorator_list", [])] + [node.lineno]) - 1
    while start > 0 and lines[start - 1].lstrip().startswith("#"):
        start -= 1
    end = node.end_lineno
    while end < len(lines) and not lines[end].strip():
        end += 1
    return start, end


def _drop(src: str, nodes: list[ast.AST]) -> str:
    lines = src.splitlines(keepends=True)
    spans = sorted((_span(n, lines) for n in nodes), reverse=True)
    for s, e in spans:
        del lines[s:e]
    return "".join(lines)


_NOQA = re.compile(r"#\s*noqa(?::\s*([A-Z0-9, ]+))?", re.I)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _local_imports(fn: ast.AST) -> set[str]:
    """Los nombres que una función importa en su propio cuerpo (sin entrar en funciones o clases anidadas)."""
    out, todo = set(), list(ast.iter_child_nodes(fn))
    while todo:
        n = todo.pop()
        if isinstance(n, (*_SCOPES, ast.ClassDef)):
            continue
        if isinstance(n, ast.Import):
            out |= {a.asname or a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            out |= {a.asname or a.name for a in n.names}
        todo.extend(ast.iter_child_nodes(n))
    return out


def _module_uses(tree: ast.Module) -> set[str]:
    """Los nombres que se leen del módulo: un nombre que una función importa ella misma no cuenta."""
    used: set[str] = set()

    def visit(node, shadow):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _SCOPES):
                visit(child, shadow | _local_imports(child))
            elif isinstance(child, ast.Name):
                if child.id not in shadow:
                    used.add(child.id)
            else:
                visit(child, shadow)
    visit(tree, frozenset())
    return used


def _keeps_f401(seg: str) -> bool:
    m = _NOQA.search(seg)
    return bool(m) and (not m.group(1) or "F401" in m.group(1).upper())


def prune_imports(src: str) -> str:
    """Quita de las importaciones de primer nivel los nombres que ya no se usan (no las que llevan noqa de F401)."""
    tree = ast.parse(src)
    used = _module_uses(tree)
    lines = src.splitlines(keepends=True)
    edits = []
    for node in tree.body:
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        seg = "".join(lines[node.lineno - 1:node.end_lineno])
        if _keeps_f401(seg) or (isinstance(node, ast.ImportFrom) and node.module == "__future__"):
            continue
        keep = []
        for a in node.names:
            bound = a.asname or (a.name.split(".")[0] if isinstance(node, ast.Import) else a.name)
            if a.name == "*" or bound in used:
                keep.append(a)
        if len(keep) == len(node.names):
            continue
        if not keep:
            new = ""
        else:
            names = ", ".join(a.name + (f" as {a.asname}" if a.asname else "") for a in keep)
            m = _NOQA.search(seg)
            tail = f"  {m.group(0)}" if m else ""
            new = (f"import {names}{tail}\n" if isinstance(node, ast.Import)
                   else f"from {'.' * node.level}{node.module or ''} import {names}{tail}\n")
        edits.append((node.lineno - 1, node.end_lineno, new))
    for s, e, new in sorted(edits, reverse=True):
        lines[s:e] = [new] if new else []
    return "".join(lines)


def split_classes(src: str, move: list[str]) -> tuple[str, str]:
    """(lo que queda público, el módulo privado nuevo) al sacar las clases `move` de `src`."""
    tree = ast.parse(src)
    classes = test_classes(tree)
    missing = [c for c in move if c not in classes]
    if missing:
        raise Fail(f"no son clases de pruebas de este fichero: {missing}")
    stay = [n for name, n in classes.items() if name not in move]
    moving = [classes[c] for c in move]
    # una clase que se mueve no puede apoyarse en otra clase de pruebas que se queda (y al revés)
    stay_names = {n.name for n in stay}
    for n in moving:
        dep = stay_names & {x.id for x in ast.walk(n) if isinstance(x, ast.Name)}
        if dep:
            raise Fail(f"la clase {n.name} usa {sorted(dep)}, que se queda pública: muévela también")
    for n in stay:
        dep = set(move) & {x.id for x in ast.walk(n) if isinstance(x, ast.Name)}
        if dep:
            raise Fail(f"la clase {n.name}, pública, usa {sorted(dep)}, que pasa a privada")
    public = prune_imports(_drop(src, moving))
    private = prune_imports(_drop(src, stay))
    return public, private


def append_classes(priv_src: str, pub_src: str, move: list[str]) -> tuple[str, str]:
    """Clases nuevas para un módulo privado que ya existe: se añaden antes de su `if __name__ == "__main__"`."""
    tree = ast.parse(pub_src)
    classes = test_classes(tree)
    lines = pub_src.splitlines(keepends=True)
    blocks = []
    for c in move:
        s, e = _span(classes[c], lines)
        blocks.append("".join(lines[s:e]).rstrip("\n") + "\n\n\n")
    ptree = ast.parse(priv_src)
    plines = priv_src.splitlines(keepends=True)
    main = next((n for n in ptree.body if isinstance(n, ast.If) and "__main__" in ast.unparse(n.test)), None)
    at = main.lineno - 1 if main else len(plines)
    plines[at:at] = blocks
    public = prune_imports(_drop(pub_src, [classes[c] for c in move]))
    return public, "".join(plines)


def class_source(src: str, name: str) -> str | None:
    tree = ast.parse(src)
    node = test_classes(tree).get(name)
    if node is None:
        return None
    lines = src.splitlines(keepends=True)
    return "".join(lines[node.lineno - 1:node.end_lineno])


# ----------------------------------------------------------------------------------------------------- el plan

def _imports(src: str) -> set[str]:
    out = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
            out.add(n.module.split(".")[0])
    return out


def plan(entries, root: str, priv: str, allow_unlisted: bool):
    moves, drops, notes = [], [], []          # (rel) a copiar y quitar · (rel) ya copiado: solo quitar
    for scope in SCOPES:
        for rel in walk(root, scope) if os.path.isdir(os.path.join(root, scope)) else []:
            if rel == MARKER:
                continue
            cov = covering(entries, rel)
            if cov is None:
                if not allow_unlisted:
                    raise Fail(f"sin clasificar en la lista: {rel} (añádelo como privado o publico)")
                notes.append(f"sin clasificar, se queda público: {rel}")
            elif cov[0] == "private":
                dst = os.path.join(priv, rel)
                if os.path.exists(dst):
                    if not filecmp.cmp(os.path.join(root, rel), dst, shallow=False):
                        raise Fail(f"{rel} está en los dos sitios y es distinto: decide cuál vale")
                    drops.append(rel)
                else:
                    moves.append(rel)
    for state, path, cls in entries:
        if state != "private" or cls:
            continue
        if not os.path.exists(os.path.join(root, path.rstrip("/"))) and \
                not os.path.exists(os.path.join(priv, path.rstrip("/"))):
            raise Fail(f"{path} no está ni aquí ni en el directorio privado")
    # clases: un fichero partido por clases tiene que tener todas sus clases de pruebas en la lista
    splits, listed = {}, {}
    for state, path, cls in entries:
        if cls:
            listed.setdefault(path, set()).add(cls)
            if state == "private":
                splits.setdefault(path, []).append(cls)
    for path, names in sorted(listed.items()):
        cov = covering(entries, path)
        if cov and cov[0] == "private":
            raise Fail(f"{path} es privado entero y además tiene clases listadas")
        src_path = os.path.join(root, path)
        here = set(test_classes(ast.parse(_read(src_path)))) if os.path.exists(src_path) else set()
        for c in sorted(here - names):
            if not allow_unlisted:
                raise Fail(f"sin clasificar en la lista: {path}::{c} (añádela como privado o publico)")
            notes.append(f"sin clasificar, se queda pública: {path}::{c}")
    class_ops = []
    for path, names in sorted(splits.items()):
        src_path = os.path.join(root, path)
        target = path[:-3] + "_priv.py"
        tgt_path = os.path.join(priv, target)
        pub_src = _read(src_path) if os.path.exists(src_path) else ""
        priv_src = _read(tgt_path) if os.path.exists(tgt_path) else None
        move, already = [], []
        for c in names:
            here = class_source(pub_src, c) if pub_src else None
            there = class_source(priv_src, c) if priv_src else None
            if here is not None and there is not None:
                if here != there:
                    raise Fail(f"{path}::{c} está en los dos sitios y es distinta")
                already.append(c)          # quedó a medias: solo falta quitarla de aquí
            elif here is not None:
                move.append(c)
            elif there is None:
                raise Fail(f"{path}::{c} no está ni aquí ni en {target}")
        if move or already:
            # los textos nuevos se calculan ya: un error aquí no deja nada a medias
            new_pub, new_priv = pub_src, None
            if move:
                if priv_src is not None:
                    new_pub, new_priv = append_classes(priv_src, pub_src, move)
                else:
                    new_pub, new_priv = split_classes(pub_src, move)
            if already:
                classes = test_classes(ast.parse(new_pub))
                new_pub = prune_imports(_drop(new_pub, [classes[c] for c in already]))
            class_ops.append((path, target, move, already, new_pub, new_priv))
    # dependencias: nada público importa lo que pasa a privado
    private_mods = {os.path.splitext(os.path.basename(r))[0] for r in moves + drops
                    if r.startswith("tests/") and r.endswith(".py")}
    private_mods |= {os.path.splitext(os.path.basename(op[1]))[0] for op in class_ops}
    leaving = set(moves + drops)
    for rel in walk(root, "tests") if os.path.isdir(os.path.join(root, "tests")) else []:
        if rel.endswith(".py") and rel not in leaving:
            bad = _imports(_read(os.path.join(root, rel))) & private_mods
            if bad:
                raise Fail(f"{rel} (público) importa {sorted(bad)}, que pasa a privado")
    # un lab público no puede cargar ni lanzar uno privado; nombrarlo en un comentario solo se avisa
    private_labs = sorted(r for r in leaving if r.startswith("lab/"))
    for rel in walk(root, "lab") if os.path.isdir(os.path.join(root, "lab")) else []:
        if rel in leaving or not rel.endswith((".sh", ".py", ".mjs")):
            continue
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            code = [ln for ln in f if not ln.lstrip().startswith(("#", "//"))]
        for p in private_labs:
            names = {re.escape(p), re.escape(os.path.relpath(p, os.path.dirname(rel)).replace(os.sep, "/"))}
            # la ruta tal cual, o relativa a este fichero tras $VAR/, ${VAR}/ o $(dirname …)/
            ref = r"(?<![\w./-])(?:\$\{?\w+\}?/|\$\([^)]*\)/)?(?:" + "|".join(names) + r")(?![\w.-])"
            use = r"(?:\bsource|^\s*\.|\bbash|\bsh|\bpython3?|\bexec|\bnode)\s+[\"']?" + ref
            if any(re.search(use, ln) for ln in code):
                raise Fail(f"{rel} (público) carga o lanza {p}, que pasa a privado")
            if any(re.search(ref, ln) for ln in code):
                notes.append(f"aviso: {rel} (público) nombra {p}, que pasa a privado")
    return moves, drops, class_ops, notes


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def _write(path: str, text: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp-split"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _prune_dirs(root: str, rel: str):
    d = os.path.dirname(os.path.join(root, rel))
    while d != root and os.path.isdir(d) and not [x for x in os.listdir(d) if x not in SKIP]:
        shutil.rmtree(d)
        d = os.path.dirname(d)


def apply(root: str, priv: str, moves, drops, class_ops):
    for rel in moves:                                  # primero copiar (y comprobar), después quitar
        dst = os.path.join(priv, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(os.path.join(root, rel), dst)
        if not filecmp.cmp(os.path.join(root, rel), dst, shallow=False):
            raise Fail(f"la copia de {rel} no es igual")
    for path, target, _move, _already, new_pub, new_priv in class_ops:
        if new_priv is not None:                       # el privado antes: si algo se corta, se repite sin perder nada
            _write(os.path.join(priv, target), new_priv)
        _write(os.path.join(root, path), new_pub)
    for rel in moves + drops:
        os.remove(os.path.join(root, rel))
        _prune_dirs(root, rel)
    if moves or drops or class_ops:
        if not os.path.exists(os.path.join(root, MARKER)):
            _write(os.path.join(root, MARKER), MARKER_TEXT)
    if not os.path.exists(os.path.join(priv, "README.md")):
        _write(os.path.join(priv, "README.md"), PRIVATE_README)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--list", required=True, help="la lista de clasificación (no vive en este repositorio)")
    ap.add_argument("--private", default=os.path.join(os.path.dirname(ROOT), "arx-pruebas"),
                    help="el directorio del repositorio privado (por defecto ../arx-pruebas)")
    ap.add_argument("--root", default=ROOT, help=argparse.SUPPRESS)
    ap.add_argument("--dry-run", action="store_true", help="solo dice lo que haría")
    ap.add_argument("--allow-unlisted", action="store_true", help="lo no clasificado se queda público")
    a = ap.parse_args(argv)
    root, priv = os.path.abspath(a.root), os.path.abspath(a.private)
    try:
        if os.path.commonpath([root, priv]) == root:
            raise Fail("el directorio privado no puede estar dentro de este repositorio")
        entries = parse_list(a.list)
        moves, drops, class_ops, notes = plan(entries, root, priv, a.allow_unlisted)
    except Fail as e:
        print(f"✗ {e}", file=sys.stderr)
        return 2
    for n in notes:
        print(f"· {n}")
    for rel in moves:
        print(f"{'movería' if a.dry_run else 'movido'}: {rel}")
    for rel in drops:
        print(f"{'quitaría' if a.dry_run else 'quitado'} (ya estaba en el privado): {rel}")
    for path, target, move, already, _, _ in class_ops:
        for c in move:
            print(f"{'movería' if a.dry_run else 'movida'}: {path}::{c} → {target}")
        for c in already:
            print(f"{'quitaría' if a.dry_run else 'quitada'} (ya estaba en {target}): {path}::{c}")
    if not (moves or drops or class_ops):
        print("nada que mover: ya está partido")
    if a.dry_run or not (moves or drops or class_ops):
        return 0
    try:
        apply(root, priv, moves, drops, class_ops)
    except Fail as e:
        print(f"✗ {e}", file=sys.stderr)
        return 2
    print(f"listo: {len(moves) + len(drops)} ficheros y {sum(len(op[2]) + len(op[3]) for op in class_ops)} clases "
          f"en {priv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
