"""Arx · pyimports: qué módulos pide un fichero de Python, leyendo su código sin ejecutarlo.

Python busca primero en el directorio del guion. De lo que hay ahí, es parte del guion lo que él importa (o importa otro de
los que importa), y lo que se llama como un módulo de la biblioteca estándar o de un paquete instalado, que se carga en su
lugar. Lo demás no lo es: en /usr/bin hay ficheros de muchos paquetes que ningún guion importa. Si el guion decide al correr
qué importa (importlib, exec…), o no se deja leer, no se sabe: cuenta todo lo que hay. Lo usa fsworker._modules, en su
proceso aparte.
"""
from __future__ import annotations

import ast
import warnings
from typing import NamedTuple

# partes de importlib que no cargan un módulo por su nombre; los puntos de entrada que da `metadata` son otra cosa
_DATA = frozenset(("metadata", "resources", "abc"))
_ENTRY = frozenset(("importlib_metadata", "pkg_resources"))
# módulos con los que se carga código por un nombre que solo se sabe al correr
_LOADERS = frozenset(("runpy", "imp", "zipimport", "pkgutil", "builtins", "__builtin__", "ctypes", "cffi", "site"))
_CALLS = frozenset(("__import__", "exec", "eval", "execfile", "__builtins__", "__loader__"))


class Wanted(NamedTuple):
    names: frozenset          # el primer tramo de cada módulo que importa
    dynamic: bool             # importa también por un nombre que no está escrito
    entry: bool               # carga puntos de entrada: lo que digan los metadatos (*.dist-info) que Python encuentre


def wanted(source: bytes) -> Wanted | None:
    """Lo que pide ese código; None si no se puede analizar."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
        return _walk(tree)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _walk(tree: ast.AST) -> Wanted:
    names, dynamic, entry, whole = set(), False, False, set()
    for node in ast.walk(tree):
        mods: list[list[str]] = []
        if isinstance(node, ast.Import):
            mods = [a.name.split(".") for a in node.names]
            dynamic |= any(a.name == "importlib" and a.asname for a in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            head = node.module.split(".")
            mods = [head + [a.name] for a in node.names]
            dynamic |= head == ["sys"] and any(a.name in ("path", "*") for a in node.names)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == "importlib":
                whole.add(id(node.value))
                dynamic |= node.attr not in _DATA
            dynamic |= node.value.id == "sys" and node.attr == "path"      # busca también en otro sitio
        elif isinstance(node, ast.Name):
            dynamic |= node.id in _CALLS or (node.id == "importlib" and id(node) not in whole)
        for m in mods:
            names.add(m[0])
            dynamic |= m[0] in _LOADERS or (m[0] == "importlib" and len(m) > 1 and m[1] not in _DATA)
            entry |= m[0] in _ENTRY or m[:2] == ["importlib", "metadata"]
    return Wanted(frozenset(names), bool(dynamic), bool(entry))
