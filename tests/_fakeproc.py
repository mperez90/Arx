"""Pruebas con pids inventados (4242, 5150, 7001…): lo que el producto lee de /proc/<pid>/… para ellos no puede salir
del proceso que tenga ese pid en la máquina que corre la suite. En la CI, a veces era uno de verdad (un python con el
PATH de hostedtoolcache, un servicio del runner) y la prueba fallaba de vez en cuando.

`isolated` (decorador de clase) o `isolate(self)` (en setUp): mientras dura la prueba, /proc/<pid> de cualquier pid que
no sea este proceso, uno de sus hilos, uno de sus descendientes o el 1 no existe (ENOENT), como en macOS o con el pid
libre. Lo que una prueba quiera ver de un pid fingido lo sigue poniendo con sus dobles (que van por encima de esto).
Lo encontró un barrido de la suite que apunta cada acceso a /proc/<n> (DevelopDocs, revisión de tmpleak, tmpleak3).

Lo que esto no puede ocultar es el propio proceso: en un contenedor (test-el) los pids empiezan en 1 y, a mitad de la
suite, la prueba misma puede ser el 7000 que otra inventa. Entonces el producto la trata como lo que es, Arx (no se para
a sí mismo), y la prueba ve otra cosa de la que espera (release 4faf0432, rocky9: `KeyError: 'stopped'`). Si uno de los
pids que escribe la prueba es este proceso o uno de sus hilos, la prueba corre en otro proceso, que tiene otro pid, y
aquí cuenta lo que dio allí: ni se salta ni depende de en qué pid tocó correr.
"""
import ast
import builtins
import errno
import functools
import inspect
import io
import json
import os
import pathlib  # noqa: F401 - antes que los dobles: en 3.10 se queda con el os.stat que haya al importarse
import re
import subprocess
import sys
import textwrap
import unittest
from unittest import mock

_PROC = re.compile(r"^/proc/(\d+)(?:/|$)")
_REAL = {name: getattr(os, name) for name in ("open", "stat", "lstat", "readlink", "listdir", "scandir", "access")}
_REAL_PID = os.getpid


def _pid_of(path) -> int | None:
    if isinstance(path, int):
        return None
    try:
        p = os.fsdecode(path)
    except TypeError:
        return None
    m = _PROC.match(p)
    return int(m.group(1)) if m else None


def _ppid(pid: int) -> int | None:
    try:
        fd = _REAL["open"](f"/proc/{pid}/stat", os.O_RDONLY)
    except OSError:
        return None
    try:
        raw = os.read(fd, 4096).decode("ascii", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        return int(raw.rsplit(")", 1)[1].split()[1])
    except (IndexError, ValueError):
        return None


def _ours(pid: int) -> bool:
    """¿Es de verdad de esta prueba? Este proceso, uno de sus hilos, un descendiente suyo (lo que la prueba lanzó), o
    el 1 (siempre init: lo que de él se lea es de la máquina, no de otro proceso que reutilice un pid)."""
    me = _REAL_PID()   # el de verdad: una prueba que finge ser otro pid (os.getpid) no hace visible a nadie de fuera
    if pid in (me, 1):
        return True
    try:
        _REAL["stat"](f"/proc/self/task/{pid}")
        return True
    except OSError:
        pass
    cur = pid
    for _ in range(64):
        parent = _ppid(cur)
        if parent is None or parent <= 1:
            return False
        if parent == me:
            return True
        cur = parent
    return False


def _gone(path) -> bool:
    pid = _pid_of(path)
    return pid is not None and not _ours(pid)


def _deny(path):
    raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), os.fsdecode(path))


def _wrap(name, real):
    def w(*a, **k):   # la ruta, como la reciba (posicional, por nombre o sin ella: os.listdir() es «.»)
        path = a[0] if a else k.get("file", k.get("path"))
        if path is not None and _gone(path):
            if name == "access":
                return False
            _deny(path)
        return real(*a, **k)
    return w


def _own_ids() -> set[int]:
    """Este proceso y sus hilos (en Linux, cada hilo tiene su número en el mismo espacio que los pids)."""
    ids = {os.getpid()}
    try:
        ids |= {int(t) for t in _REAL["listdir"]("/proc/self/task") if t.isdigit()}
    except OSError:
        pass
    return ids


def _written_ints(test) -> set[int]:
    """Los enteros que escriben la prueba y los setUp de su clase y de las de base, también por el nombre de una constante
    de su módulo: entre ellos, sus pids inventados."""
    out: set[int] = set()
    for fn in (getattr(test, getattr(test, "_testMethodName", ""), None),
               *(c.__dict__["setUp"] for c in type(test).__mro__ if "setUp" in c.__dict__)):
        try:
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        except (OSError, TypeError, SyntaxError):
            continue
        names = getattr(inspect.unwrap(fn), "__globals__", {})
        for n in ast.walk(tree):
            v = n.value if isinstance(n, ast.Constant) else names.get(n.id) if isinstance(n, ast.Name) else None
            if type(v) is int and v > 1:
                out.add(v)
    return out


def collision(test) -> set[int]:
    """Los pids inventados de la prueba que son, en esta ejecución, el propio proceso o uno de sus hilos."""
    return _own_ids() & _written_ints(test)


ELSEWHERE = "ARX_PRUEBA_EN_OTRO_PROCESO"   # cuántas veces se ha pasado ya la prueba a otro proceso
ELSEWHERE_MAX = 5
_ONE_TEST = """
import json, sys, unittest
sys.path[:] = json.loads(sys.argv[1])
r = unittest.TestResult()
unittest.defaultTestLoader.loadTestsFromName(sys.argv[2]).run(r)
bad = [e for _t, e in r.errors + r.failures] + [f"unexpected success: {t}" for t in r.unexpectedSuccesses]
sys.stdout.write("\\n" + json.dumps({"ran": r.testsRun, "bad": bad, "skipped": [w for _t, w in r.skipped]}) + "\\n")
"""


def _in_another_process(test) -> None:
    """La prueba, sola, en otro proceso: si falla allí, falla aquí con lo mismo; si se salta, se salta con su motivo; y
    si pasa, aquí ya no corre nada más de ella (ni su setUp, ni ella, ni su tearDown)."""
    turn = int(os.environ.get(ELSEWHERE) or 0) + 1
    if turn > ELSEWHERE_MAX:
        test.fail(f"{ELSEWHERE_MAX} procesos seguidos con un pid de los que inventa la prueba")
    name = f"{type(test).__module__}.{type(test).__qualname__}.{test._testMethodName}"
    got = subprocess.run([sys.executable, "-c", _ONE_TEST, json.dumps(sys.path), name], capture_output=True, text=True,
                         env={**os.environ, ELSEWHERE: str(turn)}, timeout=600)
    try:
        r = json.loads(got.stdout.splitlines()[-1])
    except (IndexError, ValueError):
        test.fail(f"en otro proceso no acabó ({got.returncode}):\n{got.stdout[-2000:]}\n{got.stderr[-4000:]}")
    if r["bad"]:
        test.fail("en otro proceso:\n" + "\n".join(r["bad"]))
    if r["skipped"]:
        raise unittest.SkipTest(r["skipped"][0])
    if r["ran"] != 1:
        test.fail(f"en otro proceso corrieron {r['ran']} pruebas, no una")
    test._callTestMethod = lambda method: None
    test.tearDown = lambda: None


def isolate(test) -> bool:
    """Para esta prueba (se quita sola al acabar). Envuelve lo que haya en ese momento: otros dobles se apilan. True si
    la prueba ya corrió en otro proceso (aquí no queda nada que hacer)."""
    if getattr(test, "_fakeproc_on", False):
        return False
    if collision(test):
        _in_another_process(test)
        return True
    test._fakeproc_on = True
    opener = _wrap("open", builtins.open)
    patches = [mock.patch.object(builtins, "open", opener), mock.patch.object(io, "open", opener)]
    patches += [mock.patch.object(os, name, _wrap(name, getattr(os, name))) for name in _REAL]
    for p in patches:
        p.start()
        test.addCleanup(p.stop)
    test.addCleanup(setattr, test, "_fakeproc_on", False)
    return False


def isolated(cls):
    """Decorador de clase: isolate() antes de su setUp, del de sus clases de base y del de las que hereden de ella. El de
    una que hereda sigue tras `super().setUp()`: si la prueba ya corrió en otro proceso, aquí no puede empezar ninguno."""
    orig = cls.setUp

    @functools.wraps(orig)
    def setUp(self, *a, **k):              # quien lo llama por su cuenta, sin pasar por run()
        if not isolate(self):
            orig(self, *a, **k)
    cls.setUp = setUp
    call = cls._callSetUp

    def _callSetUp(self):
        if not isolate(self):
            call(self)
    cls._callSetUp = _callSetUp
    return cls
