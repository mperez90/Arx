"""Arx · pycache: ¿el bytecode que Python guardó de un fichero es el que sale de su código?

Python carga `__pycache__/x.cpython-313.pyc` en lugar de `x.py` si la cabecera casa con la fecha y el tamaño de la fuente,
sin comparar lo de dentro. Aquí se compila la fuente y se comparan los dos, campo a campo: los números, las constantes, los
nombres, las tablas y lo que ocupa la pila; solo no cuenta la ruta con la que se compiló. El bytecode ajeno se lee como
datos (`marshal.loads` no es para lo que otro escribió). Solo se puede con el de este mismo Python.
"""
from __future__ import annotations

import importlib.util
import marshal
import re
import struct
import sys
import warnings

_REF = 0x80
_TEXT = {"t": 4, "u": 4, "A": 4, "a": 4, "z": 1, "Z": 1}          # cómo dice cada texto lo que mide
_PLAIN = {"N": None, "F": False, "T": True, ".": ..., "S": StopIteration}
# lo que lleva un objeto de código: cuántos números delante, y detrás «o» un objeto, «n» un número, «-» la ruta
_CODE = (5, "ooooo-oonoo") if sys.version_info >= (3, 11) else (6, "oooooo-ono")
_SET_MAX = 10_000        # lo más que se recorre para ordenar un conjunto


def _size(value, left: int) -> int:
    """Lo que queda de `left` tras contar cada parte de `value` (una compartida, cada vez que sale)."""
    left -= 1
    if left < 0:
        raise ValueError("too many")
    for x in value if isinstance(value, tuple) else ():
        left = _size(x, left)
    return left


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at, self.refs = data, 0, []

    def take(self, n: int) -> bytes:
        got = self.data[self.at:self.at + n]
        if n < 0 or len(got) != n:
            raise ValueError("cut")
        self.at += n
        return got

    def number(self, size: int = 4) -> int:
        return int.from_bytes(self.take(size), "little", signed=size > 1)

    def items(self, n: int) -> tuple:
        return tuple(self.value() for _ in range(n))

    def value(self):
        kind = self.take(1)[0]
        slot = len(self.refs) if kind & _REF else None
        if slot is not None:
            self.refs.append(None)
        got = self.body(chr(kind & ~_REF))
        if slot is not None:
            self.refs[slot] = got
        return got

    def body(self, kind: str):
        if kind in _PLAIN:
            return kind, _PLAIN[kind]
        if kind in _TEXT:
            return "u", self.take(self.number(_TEXT[kind]))
        if kind == "s":
            return "s", self.take(self.number())
        if kind == "i":
            return "i", self.number()
        if kind == "l":
            n = self.number()
            return "l", n, self.take(2 * abs(n))
        if kind in ("g", "y"):
            return kind, self.take(8 if kind == "g" else 16)
        if kind in ("(", ")", "["):
            return "[" if kind == "[" else "(", self.items(self.number(1 if kind == ")" else 4))
        if kind in ("<", ">"):
            got = self.items(self.number())
            _size(got, _SET_MAX)
            return kind, tuple(sorted(got, key=repr))      # el orden de un conjunto cambia de una vez a otra
        if kind == ":":
            return kind, self.items(3)
        if kind == "r":
            return self.refs[self.number()]
        if kind == "c":
            lead, rest = _CODE
            out = [self.number() for _ in range(lead)]
            for what in rest:
                got = self.number() if what == "n" else self.value()
                if what != "-":
                    out.append(got)
            return kind, tuple(out)
        raise ValueError(kind)


def compiled_from(source: bytes, cache: bytes, name: str) -> bool:
    """¿`cache` (un .pyc entero, que se llama `name`) es lo que sale de compilar `source` con este Python? False también si
    no se puede saber."""
    if cache[:4] != importlib.util.MAGIC_NUMBER:
        return False
    level = re.search(r"\.opt-([12])\.pyc$", name)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            code = compile(source, "x", "exec", dont_inherit=True, optimize=int(level[1]) if level else 0)
        return _Reader(marshal.dumps(code)).value() == _Reader(cache[16:]).value()
    except (SyntaxError, ValueError, IndexError, TypeError, RecursionError, MemoryError, OverflowError, struct.error):
        return False
