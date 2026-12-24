"""Arx · pycache: qué bytecode es el que Python guardó de un fichero, y si sale de su fuente.

Python carga `__pycache__/x.cpython-313.pyc` en lugar de `x.py` si la cabecera casa con la fecha y el tamaño de la fuente,
sin comparar lo de dentro. Aquí se compila la fuente y se comparan los dos por su resumen: los números, las constantes, los
nombres, las tablas y lo que ocupa la pila. No cuentan la ruta con la que se compiló, lo que se guarda por referencia ni el
orden de un conjunto, que cambian de una vez a otra. El bytecode ajeno se lee como datos (`marshal.loads` no es para lo que
otro escribió) y de cada parte solo se guarda su resumen: lo que cuesta va con lo que mide el fichero, y uno con más partes
que MOST no se lee.
"""
from __future__ import annotations

import hashlib
import importlib.util
import marshal
import re
import warnings

HEAD = 16                # la cabecera: la versión, y la fecha y el tamaño de la fuente
MOST = 1 << 17           # las partes que se leen: el módulo más grande de la biblioteca estándar no llega a la mitad
_REF = 0x80
_UTF8 = "tu"
_LATIN = {"A": 4, "a": 4, "z": 1, "Z": 1}                         # cómo dice cada uno lo que mide
_ONE = "NFT.S"                                                    # los que Python nunca guarda para referirse a ellos
_FIXED = {"i": 4, "g": 8, "y": 16}
_ERRORS = (SyntaxError, ValueError, IndexError, RecursionError, MemoryError, OverflowError)
# lo que lleva un objeto de código, según la versión (el número con el que empieza el .pyc): cuántos números delante, y
# detrás «o» un objeto, «n» un número y «-» la ruta. De 3.8 a 3.10, y de 3.11 a 3.15 (la 3.16 empieza en el 3700)
_CODE = ((3400, 3450, 6, "oooooo-ono"), (3450, 3700, 5, "ooooo-oonoo"))


class _Reader:
    """Lee un objeto de marshal, como Python, y da el resumen de lo que es."""

    def __init__(self, data: bytes, magic: bytes):
        self.data, self.at, self.refs, self.left = data, 0, [], MOST
        self.paths: set = set()            # con qué ruta dice cada función que se compiló
        n = int.from_bytes(magic[:2], "little")
        self.code = next(((lead, rest) for first, end, lead, rest in _CODE if first <= n < end), None)

    def take(self, n: int) -> bytes:
        got = self.data[self.at:self.at + n]
        if len(got) != n:              # tampoco si dice medir menos de cero
            raise ValueError("cut")
        self.at += n
        return got

    def number(self, size: int = 4) -> int:
        return int.from_bytes(self.take(size), "little", signed=size > 1)

    def some(self, n: int):
        if n < 0:
            raise ValueError("cut")
        return (self.value() for _ in range(n))

    def value(self) -> bytes:
        first = self.take(1)[0]
        kind = chr(first & ~_REF)
        self.left -= 1
        if self.left < 0:
            raise ValueError("too much")
        if kind in _ONE:
            return _leaf(kind, b"")
        if kind == "r":
            n = self.number()
            got = self.refs[n] if n >= 0 else None
            if got is None:
                raise ValueError("not there yet")
            return got
        slot = len(self.refs)
        if first & _REF:
            self.refs.append(None)         # su sitio, antes que los de lo que lleva dentro
        got = self.body(kind)
        if first & _REF:
            self.refs[slot] = got
        return got

    def body(self, kind: str) -> bytes:
        if kind in _UTF8:
            return _leaf("u", self.take(self.number()))
        if kind in _LATIN:
            return _leaf("u", self.take(self.number(_LATIN[kind])).decode("latin-1").encode())
        if kind in _FIXED:
            return _leaf(kind, self.take(_FIXED[kind]))
        if kind == "s":
            return _leaf(kind, self.take(self.number()))
        if kind == "l":
            n = self.number()
            return _leaf("l-" if n < 0 else "l", self.take(2 * abs(n)))
        if kind in ("(", ")", "["):
            return _node("[" if kind == "[" else "(", self.some(self.number(1 if kind == ")" else 4)))
        if kind in ("<", ">"):
            return _node(kind, sorted(self.some(self.number())))
        if kind == ":":
            return _node(kind, self.some(3))
        if kind == "c" and self.code:
            lead, rest = self.code
            every = [(what, _leaf("n", self.take(4)) if what == "n" else self.value()) for what in "n" * lead + rest]
            self.paths.update(part for what, part in every if what == "-")
            return _node(kind, (part for what, part in every if what != "-"))
        raise ValueError(kind)


def _leaf(kind: str, data: bytes) -> bytes:
    return hashlib.sha256(kind.encode() + b"=" + data).digest()


def _node(kind: str, parts) -> bytes:
    """El resumen de varios resúmenes: todos miden lo mismo, y el orden cuenta."""
    h = hashlib.sha256(kind.encode() + b":")
    for part in parts:
        h.update(part)
    return h.digest()


def known(cache: bytes) -> bool:
    """¿Es de una versión de Python de la que se sabe qué lleva cada parte? De otra no se puede decir nada."""
    return _Reader(b"", cache).code is not None


def digest(cache: bytes) -> str | None:
    """El resumen de lo que hay en un .pyc, el mismo cada vez que Python lo escribe de la misma fuente. None si no es
    bytecode de una versión que se conozca, o no lo escribió Python: todo lo de una fuente dice la misma ruta."""
    reader = _Reader(cache[HEAD:], cache)
    try:
        got = reader.value()
    except _ERRORS:
        return None
    return _leaf(cache[:4].hex(), got).hex() if len(reader.paths) < 2 else None


def level(name: str) -> int:
    """Con qué optimización se compiló, por su nombre."""
    got = re.search(r"\.opt-([12])\.pyc$", name)
    return int(got[1]) if got else 0


def compiled_from(source: bytes, cache: bytes, name: str, mark: str | None = None, by=None) -> bool | None:
    """¿`cache` (un .pyc entero, que se llama `name`) es lo que sale de compilar `source`? `mark`: su resumen, si ya se
    tiene. `by`: quien compila con su versión (`magic` y `compile`), si no es la de este Python. None: no se puede saber (es
    de otro Python que no está, o de uno que no se conoce); no es un sí."""
    ours = cache[:4] == importlib.util.MAGIC_NUMBER
    if not known(cache) or not (ours or by is not None and cache[:4] == by.magic):
        return None
    got = mark or digest(cache)
    if got is None:
        return False
    try:
        if ours:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                code = marshal.dumps(compile(source, "x", "exec", dont_inherit=True, optimize=level(name)))
        else:
            code = by.compile(source, level(name))
        return code is not None and got == digest(cache[:HEAD] + code)
    except _ERRORS:
        return False
