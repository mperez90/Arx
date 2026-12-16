"""Lo que el código de Arx escribe bajo el directorio de estado y el de configuración mientras corren unas pruebas
(revisión 0.1.2, 05-B R2a). Un gancho de auditoría (sys.addaudithook) anota cada fichero o directorio que se crea, se
abre para escribir, se renombra o se enlaza bajo ARX_STATE_DIR o ARX_CONFIG_DIR (los de ese momento: cada prueba pone
los suyos), con el primer componente de la ruta y los módulos de Arx que había en la pila. Lo que escribe una prueba
por su cuenta (sus fijaciones), aunque sea con config.write_json, no cuenta: solo lo que escribe el código de Arx.

    python3 tests/_statefile_audit.py SALIDA.json test_modulo [test_modulo …]

SALIDA.json: {"state:findings.json": ["config", "response"], …}. Si un directorio está dentro del otro, cuenta el más
hondo; si los dos son el mismo, la clave es «config+state:…». El gancho no se puede quitar: por eso va en un proceso
aparte (lo lanza tests/test_0112_refactors_statefile.py).
"""
import atexit
import functools
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.normpath(os.path.join(HERE, "..", "src"))
ARX = os.path.join(SRC, "arx") + os.sep
GENERIC = {"config", "statefile"}   # los que escriben por cuenta de otro: solo con ellos, la prueba es quien escribe
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

_seen: dict[str, set] = {}
_busy = [False]
_bases: dict[str, tuple] = {}


@functools.lru_cache(maxsize=None)
def _norm(filename: str) -> str:
    """Las pruebas cargan arx desde tests/../src: la misma ruta, escrita de otra forma."""
    return os.path.normpath(os.path.abspath(filename))


def module_of(filename: str) -> str:
    rel = filename[len(ARX):].removesuffix(".py").replace(os.sep, "/")
    rel = rel.removeprefix("modules/").removesuffix("/__init__")
    if rel == "response" or rel.startswith("response/"):
        return "response"
    return rel.replace("/", ".")


def _writer_modules(frame) -> list | None:
    """Los módulos de Arx en la pila hasta la primera prueba; None si quien escribe es la prueba (o nadie de Arx)."""
    mods = []
    while frame is not None:
        fn = _norm(frame.f_code.co_filename)
        if fn.startswith(HERE + os.sep):
            break
        if fn.startswith(ARX):
            mods.append(module_of(fn))
        frame = frame.f_back
    if not any(m not in GENERIC for m in mods):
        return None
    return mods


def _base(var: str):
    v = os.environ.get(var)
    if not v:
        return ()
    b = _bases.get(v)
    if b is None:
        b = _bases[v] = tuple({os.path.abspath(v), os.path.realpath(v)})
    return b


def _note(path) -> None:
    if isinstance(path, int) or path is None:
        return
    try:
        p = os.path.abspath(os.fsdecode(path))
    except (TypeError, ValueError):
        return
    hits = {}
    for where, var in (("config", "ARX_CONFIG_DIR"), ("state", "ARX_STATE_DIR")):
        inside = [b for b in _base(var) if p.startswith(b + os.sep)]
        if inside:
            hits[where] = max(inside, key=len)
    if not hits:
        return
    deepest = max(len(b) for b in hits.values())
    wheres = sorted(w for w, b in hits.items() if len(b) == deepest)
    mods = _writer_modules(sys._getframe(2))
    if mods is not None:
        b = hits[wheres[0]]
        first = p[len(b) + 1:].split(os.sep, 1)[0]
        _seen.setdefault(f"{'+'.join(wheres)}:{first}", set()).update(mods)


def _hook(event: str, args) -> None:
    if _busy[0]:
        return
    if event == "open":
        path, mode, flags = args
        writes = (isinstance(mode, str) and any(c in mode for c in "wax+")) or \
            (mode is None and isinstance(flags, int) and flags & WRITE_FLAGS)
        if not writes:
            return
        targets = (path,)
    elif event in ("os.rename", "os.replace", "os.link", "os.symlink"):
        targets = (args[1],)
    elif event == "os.mkdir":
        targets = (args[0],)
    else:
        return
    _busy[0] = True
    try:
        for t in targets:
            _note(t)
    finally:
        _busy[0] = False


def _dump(out: str) -> None:
    _busy[0] = True
    with open(out, "w", encoding="utf-8") as f:
        json.dump({k: sorted(v) for k, v in sorted(_seen.items())}, f, indent=0)


def main(argv: list) -> int:
    out, mods = argv[0], argv[1:]
    sys.path[:0] = [HERE, SRC]
    os.environ.setdefault("ARX_LANG", "es")
    atexit.register(_dump, out)
    sys.addaudithook(_hook)
    suite = unittest.defaultTestLoader.loadTestsFromNames(mods)
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
