"""Arx · fsname — los nombres del sistema de ficheros son bytes.

Un nombre de fichero (o un directorio, un cgroup, el ejecutable de un proceso) puede no ser UTF-8: Python lo da como
`str` con sustitutos (os.fsdecode, surrogateescape: el byte 0xFF es U+DCFF). Ese `str` vuelve a abrir la ruta tal cual,
pero `.encode()` lanza UnicodeEncodeError y, enseñado tal cual, no se puede escribir en ningún sitio que pida UTF-8.

  · `fsbytes(p)`: los bytes de la ruta (para una llamada al sistema, un hash, un mapa del núcleo). Los mismos que
    `.encode()` para un nombre UTF-8: un hash de antes sigue valiendo.
  · `shown(p)`: el nombre para enseñarlo (un aviso, la terminal, el chat, un informe): legible y sin ambigüedad. Cada
    byte que no es UTF-8 sale como «\\xNN», cada carácter que no se imprime (un salto de línea, un ESC) como su escape, y
    la barra invertida como «\\\\»: dos nombres distintos nunca se enseñan igual, y lo enseñado no parte una línea.
  · `same(a, b)`: ¿la misma ruta? Por sus bytes (una del estado en JSON y otra del disco).
  · `text_out(s)`: un texto cualquiera (que puede llevar un nombre dentro) que tiene que poder escribirse en UTF-8: los
    sustitutos salen como «\\xNN». Para los bordes (el chat, un correo, syslog); la ruta, mejor con `shown`.
Recorrer un árbol, en arx.fswalk.
"""
from __future__ import annotations

import os

_SURR_LO, _SURR_HI = 0xDC80, 0xDCFF


def fsbytes(p) -> bytes:
    """Los bytes de una ruta (str con sustitutos, bytes o PathLike)."""
    if isinstance(p, (bytes, bytearray)):
        return bytes(p)
    return os.fsencode(p)


def _escape(ch: str) -> str:
    o = ord(ch)
    if _SURR_LO <= o <= _SURR_HI:
        return f"\\x{o - 0xDC00:02x}"
    if ch == "\\":
        return "\\\\"
    if ch.isprintable():
        return ch
    if 0xD800 <= o <= 0xDFFF or 0x80 <= o <= 0xFF:
        # un sustituto que no viene de un byte, y los no imprimibles de U+0080 a U+00FF (U+00A0, U+00AD…): «\u00NN»,
        # que «\xNN» es solo de un byte suelto
        return f"\\u{o:04x}"
    return ch.encode("unicode_escape").decode("ascii")


def shown(p) -> str:
    """El nombre para enseñarlo: legible y sin ambigüedad (ver arriba)."""
    if isinstance(p, (bytes, bytearray)):
        text = bytes(p).decode("utf-8", "surrogateescape")
    else:
        text = os.fspath(p) if not isinstance(p, str) else p
        if isinstance(text, bytes):
            text = text.decode("utf-8", "surrogateescape")
    if text.isprintable() and "\\" not in text:
        return text
    return "".join(_escape(c) for c in text)


def same(a, b) -> bool:
    """¿La misma ruta? Por sus bytes."""
    try:
        return fsbytes(a) == fsbytes(b)
    except (TypeError, ValueError):
        return False


def text_out(s) -> str:
    """Un texto que va a salir en UTF-8 (el chat, un correo, syslog): los sustitutos de un nombre, como «\\xNN»; lo
    demás, igual."""
    s = str(s)
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        return "".join(_escape(c) if 0xD800 <= ord(c) <= 0xDFFF else c for c in s)

