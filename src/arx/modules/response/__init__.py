"""Arx · response — motor de respuesta por niveles (revisión 0.1.2, 05-B R4: un paquete).

El código vive en los submódulos del paquete; este módulo es la fachada: `arx.modules.response` sigue dando cada nombre
de siempre (funciones, constantes, estado en memoria), así que quien lo usa no cambia. Lo que se ASIGNA a un nombre de
la fachada (una prueba que sustituye `response._is_linux_root`) se asigna también en el submódulo que lo tiene, que
es donde lo busca el código al llamarlo: sin eso, la sustitución quedaría en la fachada y el código seguiría usando el
original. El código del paquete nunca asigna nombres de la fachada; entre submódulos se nombran por su módulo.

Todos los submódulos se cargan al importar el paquete (el vigía del DNS y el gate cargan lo que van a usar antes de
empezar), en el orden de `_PARTS`.
"""
import importlib
import sys
import types

from arx.modules.response import _base, _core, accounts_lock, confinement, freezer, identity, intents, netmem, nft, quarantine, vault

_PARTS = (_base, vault, quarantine, accounts_lock, freezer, confinement, nft, netmem, intents, identity, _core)

if "_HOLDERS" in globals():   # importlib.reload(response): los submódulos también vuelven a cargarse
    _PARTS = tuple(importlib.reload(m) for m in _PARTS)

_HOLDERS: dict = {}           # nombre → submódulos que lo tienen
for _m in _PARTS:
    for _n, _v in vars(_m).items():
        if _n.startswith("__") and _n.endswith("__") or _n == "annotations":
            continue
        _HOLDERS.setdefault(_n, []).append(_m)
        globals()[_n] = _v
del _m, _n, _v


class _Facade(types.ModuleType):
    def __setattr__(self, name, value):
        for m in _HOLDERS.get(name, ()):
            setattr(m, name, value)
        super().__setattr__(name, value)

    def __delattr__(self, name):
        for m in _HOLDERS.get(name, ()):
            if name in vars(m):
                delattr(m, name)
        super().__delattr__(name)


sys.modules[__name__].__class__ = _Facade
