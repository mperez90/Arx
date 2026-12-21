"""Arx · textio — cortar en líneas lo que escribe otro, solo por «\\n» (revisión de detección, N1).

`str.splitlines()` corta también en U+2028, U+2029, U+0085, \\x0b, \\x0c, \\x1c-\\x1e y en un «\\r» suelto, y abrir un
fichero en modo texto (o leer la salida de un programa con `text=True`) convierte cada «\\r» suelto en «\\n». Un log,
la salida de un programa o un fichero de /proc (el nombre de un cgroup, el de un proceso) pueden llevar cualquiera de
ellos dentro de UNA línea: con eso, quien los escribe parte su línea en dos y la segunda empieza donde él quiere (una
cabecera de Samba en la columna 0, una línea «0::/system.slice/…» de un cgroup). Lo que Arx lee de fuera se corta aquí,
como lo cortan quienes lo escriben: solo en «\\n» (y sin el «\\r» de un «\\r\\n»).
"""
from __future__ import annotations


def textlines(text, keepends: bool = False) -> list:
    """Como `text.splitlines(keepends)`, para str o bytes, pero solo en «\\n»: el resto de separadores y un «\\r» suelto
    se quedan dentro de su línea."""
    if isinstance(text, (bytes, bytearray)):
        nl, cr = b"\n", b"\r"
    else:
        nl, cr = "\n", "\r"
    if keepends:
        parts = text.split(nl)
        out = [p + nl for p in parts[:-1]]
        if parts[-1]:
            out.append(parts[-1])
        return out
    parts = text.split(nl)
    if not parts[-1]:
        parts.pop()
    if cr in text:
        parts = [p[:-1] if p.endswith(cr) else p for p in parts]
    return parts


def textread(path, encoding: str | None = None, errors: str | None = None) -> str:
    """`Path(path).read_text(encoding, errors)` sin convertir un «\\r» suelto en «\\n» (lo que hace el modo texto al leer)."""
    with open(path, encoding=encoding, errors=errors, newline="\n") as f:
        return f.read()
