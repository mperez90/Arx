"""Arx · statelock: leer, cambiar y escribir un fichero de estado que escribe más de un proceso, bajo su cerrojo.

`@serialized("nombre")` pone la función entera dentro de `config.locked("nombre")`: lo que lee lo vuelve a leer ya con
el cerrojo, y nadie escribe entre su lectura y su escritura. El nombre es el del fichero en `statefile.STATE_FILES`
(`lock=`), el mismo en todos los procesos que lo escriben. `config` se importa al llamar (los módulos que lo importan
tarde siguen igual).
"""
from __future__ import annotations

import functools


def serialized(name: str, soft: bool = False, timeout: float | None = None):
    def wrap(fn):
        @functools.wraps(fn)
        def inner(*args, **kwargs):
            from arx import config
            with config.locked(name, timeout=timeout, soft=soft):
                return fn(*args, **kwargs)
        inner.__arx_lock__ = name
        return inner
    return wrap
