"""Arx · fswalk — recorrer un árbol de carpetas que puede haber hecho cualquiera (0.1.2).

Sin recursión (os.walk la usa antes de Python 3.12) y sin guardar las entradas: lo hondo y lo ancho de un árbol lo pone
quien lo hace. Solo biblioteca estándar: lo usa el gate.
"""
from __future__ import annotations

import collections
import os


def walk(top: str, limit: int):
    """(carpeta, None) por cada una de `top` hacia abajo (como mucho `limit`), por niveles y sin seguir enlaces, y (carpeta,
    entrada) por lo demás que tiene."""
    pending, n = collections.deque([top]), 0
    while pending:
        d = pending.popleft()
        try:
            with os.scandir(d) as it:
                n += 1
                yield d, None
                for e in it:
                    try:
                        inside = e.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    if not inside:
                        yield d, e
                    elif n + len(pending) < limit:
                        pending.append(e.path)
        except OSError:
            continue
