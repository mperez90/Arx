#!/usr/bin/env python3
"""La suite de Arx con un directorio temporal propio, que se borra al terminar, y que falla si las pruebas dejan algo
en él (una prueba que crea un temporal lo borra ella: addCleanup(shutil.rmtree, d, True) o TemporaryDirectory).

Por qué un lanzador y no un gancho dentro de unittest: `tempfile` fija su directorio la primera vez que se usa, y las
pruebas lanzan procesos hijos (`python -m arx.cli …`) y crean temporales al importarse. Solo un TMPDIR puesto ANTES de
arrancar el intérprete lo cubre todo; y el `finally` de aquí lo borra aunque la suite falle o se interrumpa. El
directorio por ejecución se crea DENTRO del temporal del sistema (no en una ruta fija: en macOS un fichero nuevo hereda
el grupo de su directorio, y /private/tmp es del grupo 0).

Además, dentro de la ejecución, lo que una prueba cambie de ARX_STATE_DIR / ARX_CONFIG_DIR / ARX_WITNESS_DIR /
ARX_RUN_DIR se deshace al acabar ella: si no, la prueba siguiente que no se aísla hereda un directorio que la anterior
ya borró y Arx lo vuelve a crear (así quedaban directorios huérfanos). Las que no se aíslan escriben en uno de esta
ejecución, que también se borra.

Pruebas privadas. Parte de la suite vive en un repositorio privado con la misma forma que este (tests/, lab/,
tools/…). Si está (ARX_PRIVATE_TESTS, o si no un directorio hermano ../arx-pruebas), la ejecución las incluye: se
monta en el temporal de la ejecución un árbol con este repositorio (enlaces) y lo privado encima (copias), y las
pruebas se cargan desde ahí; el directorio de trabajo sigue siendo este repositorio. Cada prueba ve las rutas de
siempre (`dirname(__file__)/../src`, las fijaciones de tests/, los datos), el mismo sys.path y las mismas fijaciones;
nada se escribe en este repositorio y el árbol se borra con el temporal. Si no está, corre la suite pública sola y lo
dice.

Salida sellada (la CI, cuyos registros son públicos): con ARX_PRIVATE_LOG=<fichero>, la suite pública corre como
siempre y lo privado va en una ejecución aparte con TODA su salida (la de unittest, la de las pruebas y la de sus
procesos hijos) a ese fichero. Por la terminal solo sale «pruebas privadas: N, OK» o «N, k fallos», y la cuenta
pública + privada contra la suite entera. Lo privado es lo que la suite entera tiene y la pública no (también las
variantes que una prueba pública genera de clases privadas). En este modo se admiten -v, -f y -k.

Uso:  python3 scripts/run_tests.py [opciones de unittest, p. ej. -v; varios -p: los ficheros de cualquiera de ellos]
      ARX_TESTS_KEEP_TMP=1 deja el directorio para mirar qué quedó.
      ARX_PRIVATE_TESTS=<dir>        las privadas de ese directorio (si no tiene tests/, falla)
      ARX_PRIVATE_TESTS=off          solo la suite pública, aunque exista ../arx-pruebas
      ARX_PRIVATE_TESTS_REQUIRED=1   falla si no hay pruebas privadas (lo usa la CI donde son obligatorias)
      ARX_PRIVATE_LOG=<fichero>      lo privado, aparte y con su salida sellada en ese fichero (la CI)
      ARX_TESTS_SKIPS=<lista>        falla (código 5) si se salta alguna prueba pública que no está en esa lista
                                     (una por línea: «módulo.Clase.prueba  # porqué»); lo de la lista que ya corre
                                     se dice para quitarlo
      ARX_TESTS_RAN=<fichero>        añade ahí qué pruebas públicas corrieron y cuáles se saltaron
      ARX_TESTS_JOBS=<n>             reparte los módulos en n procesos a la vez, cada uno con su temporal (un módulo
                                     entero va siempre a uno solo); con -p o -k, y con lo privado en el mismo árbol,
                                     un proceso como siempre
"""
from __future__ import annotations

import atexit
import collections
import contextlib
import faulthandler
import fnmatch
import functools
import gc
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV_DIRS = ("ARX_STATE_DIR", "ARX_CONFIG_DIR", "ARX_WITNESS_DIR", "ARX_RUN_DIR")
DEFAULT = "arx-default"   # lo que usan las pruebas que no se aíslan (no cuenta como resto)
TREE = "arx-tree"         # el árbol público + privado de esta ejecución (tampoco cuenta como resto)
PRIVATE_ENV = "ARX_PRIVATE_TESTS"
SEALED_ENV = "ARX_PRIVATE_LOG"
PRIVATE_SIBLING = "arx-pruebas"
SKIPS_ENV = "ARX_TESTS_SKIPS"
SKIPS_GREW = 5
RAN_ENV = "ARX_TESTS_RAN"          # un fichero: ahí se añade qué pruebas públicas corrieron de verdad y cuáles se saltaron
JOBS_ENV = "ARX_TESTS_JOBS"
SHARD_ENV = "ARX_TESTS_SHARD"      # «k/n», lo pone este lanzador a cada proceso: qué parte corre
OFF = ("off", "none", "0", "no")
# lo que nunca se lleva al árbol: cachés de compilación (se rehacen en el temporal) y lo del sistema
SKIP = {"__pycache__", ".pytest_cache", ".ruff_cache", ".DS_Store"}
# de la raíz del repositorio privado solo se superponen las rutas que también son de este (el resto es suyo)
PRIVATE_TOP_SKIP = {".git", ".github", ".gitignore", "README.md"}


# Cada entrada que aparece en el temporal de la ejecución, con la prueba durante la que apareció (o tras cuál, si fue
# entre dos: un hilo o un proceso que llega tarde). Al acabar, cada resto se dice con la suya (_say_leftovers): el
# nombre (tmpXXXXXXXX) no dice de quién es, y así un resto que solo sale en otra máquina (la CI) se encuentra a la primera.
_APPEARED: dict[str, str] = {}

# Y quién creó lo último dentro de cada una. Durante qué prueba apareció no basta: un hilo que otra prueba dejó vivo
# crea en el temporal de la que esté corriendo (o lo vuelve a crear cuando esta ya lo borró), y la que se nombraba no
# tenía la culpa. Lo apunta un gancho de auditoría: solo os.mkdir y las aperturas que crean, dentro de este temporal.
_CREATED: dict[str, tuple] = {}   # entrada → (lo creado, hilo, prueba en la que nació el hilo, prueba en curso, pila)
_CREATED_MAX = 4096               # a partir de aquí se olvidan las de lo que ya no está
_NOW = {"test": "antes de la primera prueba"}
_STDLIB = os.path.dirname(os.path.abspath(os.__file__))


def _trace(base: str) -> None:
    """Empieza a apuntar quién crea dentro de `base` (una vez por proceso: un gancho de auditoría no se quita)."""
    prefixes = tuple({os.path.join(p, "") for p in (os.path.abspath(base), os.path.realpath(base))})

    def hook(event, args):
        if event == "open":
            if not (isinstance(args[2], int) and args[2] & os.O_CREAT):
                return
        elif event != "os.mkdir":
            return
        try:
            path = os.fsdecode(args[0])
        except TypeError:
            return                # un descriptor
        for p in prefixes:
            if path.startswith(p):
                break
        else:
            return
        name, _, inside = path[len(p):].partition(os.sep)
        frames, f = [], sys._getframe(1)
        while f is not None and len(frames) < 6:
            if not f.f_code.co_filename.startswith((_STDLIB, "<")):
                frames.append((f.f_code.co_filename, f.f_lineno, f.f_code.co_name))
            f = f.f_back
        th = threading.current_thread()
        born = None if th is threading.main_thread() else getattr(th, "_born_in", "?")
        _CREATED[name] = (inside.rstrip(os.sep), th.name, born, _NOW["test"], frames)
    sys.addaudithook(hook)

    # en qué prueba nace cada hilo: aquí y no en el gancho (Python 3.10 no audita el arranque de un hilo)
    real_start = threading.Thread.start

    @functools.wraps(real_start)
    def start(self, *a, **k):
        self._born_in = _NOW["test"]
        return real_start(self, *a, **k)
    threading.Thread.start = start


def _who_created(name: str) -> str:
    hit = _CREATED.get(name)
    if hit is None:
        return "nada en ella lo creó este proceso (¿un proceso hijo?)" if _CREATED else ""
    inside, thread, born, test, frames = hit
    who = f"el hilo {thread} (nacido en: {born})" if born is not None else "el hilo principal"
    where = " < ".join(f"{os.path.basename(f)}:{n} {fn}" for f, n, fn in frames)
    return f"lo último creado: {inside or 'ella misma'}, por {who}, en: {test} [{where}]"


def _temp_entries(base: str | None = None) -> set:
    try:
        return {n for n in os.listdir(base or tempfile.gettempdir()) if n not in (DEFAULT, TREE)}
    except OSError:
        return set()


# Los descriptores que cada módulo de pruebas deja abiertos al terminar. Uno olvidado no se nota hasta que la suite entera
# corre en un solo proceso con el tope de siempre (1024): entonces falla otra prueba, que no tiene la culpa.
_FDS: dict[str, int] = {}
_FDS_WHAT: dict[str, list] = {}
_FDS_NOW: dict = {"module": None, "had": None}
FDS_MAX = 16               # los que un módulo puede dejar (cachés de módulo que duran lo que el proceso); más, falla


def _open_fds() -> dict[int, str]:
    out = {}
    for d in ("/proc/self/fd", "/dev/fd"):
        try:
            for n in os.listdir(d):
                fd = int(n)
                try:
                    os.fstat(fd)          # el del propio listado ya no está
                    out[fd] = os.readlink(f"{d}/{n}") if d.startswith("/proc") else ""
                except OSError:
                    continue
            return out
        except OSError:
            continue
    return out


# Un módulo que deja el proceso «sin volcado» (PR_SET_DUMPABLE 0) le quita a un usuario normal su propio /proc/self/fd, y
# falla otra prueba, muy lejos. Se devuelve a como estaba y se dice quién fue.
_DUMP: dict = {"had": None, "left": []}


def _dumpable() -> int | None:
    if not sys.platform.startswith("linux"):
        return None
    import ctypes
    return ctypes.CDLL(None).prctl(3, 0, 0, 0, 0)      # PR_GET_DUMPABLE


def _check_dumpable(module: str | None) -> None:
    now = _dumpable()
    if _DUMP["had"] is None:
        _DUMP["had"] = now
    elif module is not None and now != _DUMP["had"]:
        import ctypes
        _DUMP["left"].append(module)
        ctypes.CDLL(None).prctl(4, _DUMP["had"], 0, 0, 0)


RETIRED_MAX = 1            # raíces de cgroup2 que un proceso retira: la primera, al conseguir la copia propia


def _close_caches() -> int:
    """Lo que Arx deja abierto a propósito mientras vive su proceso: los ficheros donde anota el gate, los trabajadores de
    fsworker en reposo, la tabla de montajes que vigila fusefence, la base de paquetes de rpmdb, su propio /proc
    (procsys), su copia del árbol de cgroup2, su conexión con systemd, lo que oye de la red del núcleo (boxnet) y el
    timbre de quien escucha los nombres (dnsowner). En las pruebas cada módulo es un Arx distinto:
    se cierran al acabar el módulo, y quien los necesite después los abre otra vez. Da cuántas raíces de cgroup2 retiró
    de más: se cierran igual, pero en un Arx de verdad seguirían abiertas, y cuentan como dejadas."""
    over = 0
    if (gate := sys.modules.get("arx.modules.gate")) is not None:
        with gate._event_fds_lock:
            while gate._event_fds:
                with contextlib.suppress(OSError):
                    os.close(gate._event_fds.popitem()[1][0])
    if (fsworker := sys.modules.get("arx.modules.fsworker")) is not None:
        fsworker._close_idle()
    if (fusefence := sys.modules.get("arx.modules.fusefence")) is not None:
        with fusefence._wlock:
            if (fd := fusefence._watch["fd"]) is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
                fusefence._watch.update(fd=None, poll=None)
    if (rpmdb := sys.modules.get("arx.modules.rpmdb")) is not None and isinstance(base := rpmdb._db[0], rpmdb.Db):
        with base._lock:
            base._close()                 # la vuelve a abrir quien la consulte
    if (procsys := sys.modules.get("arx.modules.procsys")) is not None:
        with procsys._mine_lock:
            own, procsys._mine[0] = procsys._mine[0], None
        if isinstance(own, procsys.ProcSys) and own.pid == os.getpid():
            own.close()
    roots = []
    if (cgroupfs := sys.modules.get("arx.cgroupfs")) is not None:
        roots.append(cgroupfs._own_rw["root"])
        cgroupfs._own_rw["root"] = None
    if (selfprotect := sys.modules.get("arx.modules.selfprotect")) is not None:
        retired = selfprotect._cgroot.pop("retired", [])
        over = max(0, len(retired) - RETIRED_MAX)
        roots += [selfprotect._cgroot.get("root"), *retired]
        selfprotect._cgroot["root"] = None
        while selfprotect._cgother:
            roots.append(selfprotect._cgother.popitem()[1][0])
    for r in roots:
        if cgroupfs is not None and isinstance(r, cgroupfs.Root):   # una de mentira de la prueba no es de Arx
            r.close()
    if (sdbus := sys.modules.get("arx.sdbus")) is not None and sdbus._live["pid"] == os.getpid():
        sdbus.forget_connection()
    if (boxnet := sys.modules.get("arx.modules.boxnet")) is not None:
        boxnet.reset()
    if (dnsowner := sys.modules.get("arx.modules.dnsowner")) is not None:
        while dnsowner._bell:
            with contextlib.suppress(OSError):
                os.close(dnsowner._bell.pop())
    return over


def _count_fds(module: str | None) -> None:
    """Al pasar de un módulo de pruebas a otro (None: al acabar uno, ya con su tearDown): los que el anterior dejó. Lo que
    abra el setUpModule o el setUpClass del siguiente es del siguiente."""
    if module == _FDS_NOW["module"]:
        return
    _check_dumpable(_FDS_NOW["module"])
    if _FDS_NOW["module"] is not None:
        over = _close_caches()
        gc.collect()                      # lo que solo sujeta un ciclo no se ha quedado
        gc.freeze()                       # lo que queda vivo no se vuelve a recorrer: sin esto, cada cambio de módulo
        now = _open_fds()                 # recorre todo lo cargado hasta ahí (segundos por módulo al final de la suite)
        if (left := max(0, len(now) - len(_FDS_NOW["had"])) + over) > 0:
            _FDS[_FDS_NOW["module"]] = left
            new = collections.Counter(re.sub(r"\d+", "N", v) for k, v in now.items() if v and k not in _FDS_NOW["had"])
            _FDS_WHAT[_FDS_NOW["module"]] = [v if n == 1 else f"{v} ×{n}" for v, n in new.most_common(8)] + (
                [f"raíces de cgroup2 retiradas ×{over}"] if over else [])
        _FDS_NOW["had"] = now
    elif _FDS_NOW["had"] is None:
        _FDS_NOW["had"] = _open_fds()
    _FDS_NOW["module"] = module


def _module_ends(suite, result, _end=unittest.TestSuite._handleModuleTearDown) -> None:
    _end(suite, result)
    _count_fds(None)


unittest.TestSuite._handleModuleTearDown = _module_ends


def _say_fds() -> bool:
    """Dice los módulos que dejaron descriptores abiertos, de más a menos, y los que dejaron el proceso sin
    volcado; False si alguno pasa de FDS_MAX o hay de estos últimos."""
    _count_fds(None)
    worst = sorted(_FDS.items(), key=lambda x: -x[1])
    for module, n in [x for x in worst if x[1] > 1][:20]:
        what = "; ".join(_FDS_WHAT.get(module) or [])
        print(f"{'✗' if n > FDS_MAX else '▸'} {module} deja {n} descriptores abiertos" + (f": {what}" if what else ""),
              file=sys.stderr, flush=True)
    for module in _DUMP["left"]:
        print(f"✗ {module} deja el proceso sin volcado (PR_SET_DUMPABLE 0): que simule gate._no_core_dumps",
              file=sys.stderr, flush=True)
    return (not worst or worst[0][1] <= FDS_MAX) and not _DUMP["left"]


HANG_S = 900               # sin que empiece otra prueba (ninguna dura tanto): el proceso dice dónde está y sale con 1
_HANG: dict = {"after": None}     # solo en los procesos de este lanzador (_inner…), no en quien importe el módulo


def _watch_hang() -> None:
    """Rearma el plazo: cubre la prueba, lo que haya hasta la siguiente (setUpClass, tearDownModule) y la salida."""
    if _HANG["after"]:
        faulthandler.dump_traceback_later(_HANG["after"], exit=True, file=sys.__stderr__)


class _EnvResult(unittest.TextTestResult):
    base: str | None = None   # el temporal que se mira (None: el de esta ejecución)

    def startTest(self, test):
        _count_fds(type(test).__module__)
        self._env = {k: os.environ.get(k) for k in ENV_DIRS}
        now = _temp_entries(self.base)
        prev = getattr(self, "_prev", None)
        for n in now - getattr(self, "_after", now):
            _APPEARED[n] = f"tras {prev}" if prev else "antes de la primera prueba"
        self._before = now
        _NOW["test"] = test.id()
        _watch_hang()
        self.__dict__.setdefault("started", set()).add(test.id())
        super().startTest(test)

    def stopTest(self, test):
        super().stopTest(test)
        for k, v in getattr(self, "_env", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._after = _temp_entries(self.base)
        for n in self._after - getattr(self, "_before", self._after):
            _APPEARED[n] = test.id()
        self._prev = test.id()
        _watch_hang()
        _NOW["test"] = f"tras {self._prev}"
        if len(_CREATED) > _CREATED_MAX:
            for n in set(_CREATED) - self._after:
                _CREATED.pop(n, None)


def _say_leftovers(base: str | None = None) -> list[str]:
    """Lo que queda en el temporal al acabar, cada entrada con la prueba durante la que apareció y quién creó lo último
    en ella (lo que tiene dentro lo dice el lanzador de fuera). Devuelve las líneas."""
    lines = []
    for n in sorted(_temp_entries(base)):
        who = _who_created(n)
        lines.append(f"▸ en el temporal queda {n}: apareció durante "
                     f"{_APPEARED.get(n, 'ninguna prueba (al importar o al salir)')}" + (f"; {who}" if who else ""))
    for line in lines:
        print(line, file=sys.stderr, flush=True)
    return lines


def file_patterns(argv: list[str]) -> tuple[list[str], list[str]]:
    """(los -p, lo demás). unittest se queda solo con el último -p; aquí valen todos: los ficheros de cualquiera de ellos."""
    wanted, rest, it = [], [], iter(argv)
    for a in it:
        if a in ("-p", "--pattern"):
            wanted.append(next(it, ""))
        elif a.startswith("--pattern="):
            wanted.append(a.partition("=")[2])
        elif a.startswith("-p"):
            wanted.append(a[2:])
        else:
            rest.append(a)
    return wanted, rest


class _Files(unittest.TestLoader):
    def __init__(self, wanted: list[str], shard: str = ""):
        super().__init__()
        self.wanted, self.shard = wanted, shard

    def _match_path(self, path, full_path, pattern):
        return any(fnmatch.fnmatch(path, p) for p in self.wanted or [pattern])

    def discover(self, *a, **k):
        suite = super().discover(*a, **k)
        return unittest.TestSuite(shard_of(list(_tests(suite)), self.shard)) if self.shard else suite


def shard_of(tests: list, shard: str) -> list:
    """De todas las pruebas, las del reparto `shard` («k/n»; vacío, todas): cada módulo, entero, al proceso que lleva
    menos pruebas en ese momento, empezando por el que más tiene. El mismo reparto en los n procesos."""
    if not shard:
        return tests
    k, n = (int(x) for x in shard.split("/"))
    if not 1 <= k <= n:
        raise ValueError(shard)
    size = collections.Counter(type(t).__module__ for t in tests)
    load, mine = [0] * n, set()
    for module, many in sorted(size.items(), key=lambda x: (-x[1], x[0])):
        i = load.index(min(load))
        load[i] += many
        if i == k - 1:
            mine.add(module)
    return [t for t in tests if type(t).__module__ in mine]


def _inner(argv: list[str]) -> int:
    # lo primero que se registra sale lo último: después de lo que las pruebas borran al salir (sus atexit)
    atexit.register(_say_leftovers)
    _trace(tempfile.gettempdir())
    _HANG["after"] = HANG_S
    start, public = "tests", True
    shard = os.environ.pop(SHARD_ENV, "")       # las pruebas que lanzan este mismo lanzador no lo heredan
    ran = os.environ.pop(RAN_ENV, None)
    if argv[:1] == ["--start"]:
        start, argv, public = argv[1], argv[2:], False
    runner = unittest.TextTestRunner(resultclass=_EnvResult, verbosity=2 if "-v" in argv else 1)
    wanted, argv = file_patterns([a for a in argv if a != "-v"])
    prog = unittest.main(module=None, argv=["run_tests", "discover", "-s", start, *argv],
                         testRunner=runner, testLoader=_Files(wanted, shard), exit=False)
    if public:
        note_ran(prog.result, ran)
    if not _say_fds() or not prog.result.wasSuccessful():
        return 1
    # con lo privado dentro, sus saltos no son de ninguna lista pública
    return check_skips(prog.result) if public else 0


def _skipped(result) -> dict[str, str]:
    """{prueba: porqué} de lo que se saltó."""
    skipped = {}
    for test, why in result.skipped:
        ident = test.id()
        held = re.fullmatch(r"(\w+) \(([\w.]+)\)", ident)      # un setUpClass que se saltó: «setUpClass (m.C)»
        ident = f"{held.group(2)}.{held.group(1)}" if held else ident.split(" ", 1)[0]   # una subprueba, por la suya
        skipped.setdefault(ident, why)
    return skipped


def note_ran(result, path: str | None) -> None:
    """En `path`, una línea por prueba: «ran id» o «skip id». Con todos los trabajos de la CI juntos se sabe si alguna no
    corre en ninguno (scripts/ci_never_run.py)."""
    if not path:
        return
    skipped = set(_skipped(result))
    lines = [f"ran {i}\n" for i in sorted(set(getattr(result, "started", ())) - skipped)] \
        + [f"skip {i}\n" for i in sorted(skipped)]
    with open(path, "ab", buffering=0) as f:       # los procesos de ARX_TESTS_JOBS añaden al mismo, cada uno de una vez
        f.write("".join(lines).encode())


def allowed_skips(path: str) -> dict[str, str]:
    """{prueba: porqué} de una lista de lo que se salta a sabiendas: una por línea, «módulo.Clase.prueba  # porqué»."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            ident, _, why = line.partition("#")
            if ident.strip():
                out[ident.strip()] = why.strip()
    return out


def check_skips(result, path: str | None = None) -> int:
    """Con ARX_TESTS_SKIPS (o `path`): 0 si todo lo que se saltó está en esa lista; si no, SKIPS_GREW y cuáles. Lo de la
    lista que corrió de verdad (empezó y no se saltó) se dice, para quitarlo de ella."""
    path = path if path is not None else os.environ.get(SKIPS_ENV, "").strip()
    if not path:
        return 0
    try:
        allowed = allowed_skips(path)
    except OSError as e:
        print(f"✗ {SKIPS_ENV}={path}: no se puede leer ({e})", file=sys.stderr)
        return SKIPS_GREW
    skipped = _skipped(result)
    new = sorted(set(skipped) - set(allowed))
    ran = sorted(set(getattr(result, "started", ())) & set(allowed) - set(skipped))
    if ran:
        print(f"▸ {len(ran)} de {path} ya corren aquí; quítalas de la lista: " + ", ".join(ran[:20]), file=sys.stderr)
    if new:
        print(f"✗ {len(new)} prueba(s) se saltan sin estar en {path}. Si es a sabiendas, añádelas con su porqué:",
              file=sys.stderr)
        for ident in new:
            print(f"    {ident}  # {skipped[ident]}", file=sys.stderr)
        return SKIPS_GREW
    print(f"▸ saltadas: {len(skipped)}, todas en {path}", file=sys.stderr)
    return 0


def _tests(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from _tests(t)
        else:
            yield t


def _sealed_args(argv: list[str]) -> tuple[list[str], bool, bool]:
    """(-k, -v, -f) de la línea de órdenes; con la salida sellada no se admite otra cosa."""
    patterns, verbose, failfast, it = [], False, False, iter(argv)
    for a in it:
        if a == "-v":
            verbose = True
        elif a in ("-f", "--failfast"):
            failfast = True
        elif a == "-k":
            patterns.append(next(it, ""))
        elif a.startswith("-k"):
            patterns.append(a[2:])
        else:
            raise ValueError(a)
    return patterns, verbose, failfast


def _load(start: str, patterns: list[str]) -> list:
    loader = unittest.TestLoader()
    if patterns:
        loader.testNamePatterns = [p if "*" in p else f"*{p}*" for p in patterns]
    return list(_tests(loader.discover(start, top_level_dir=start)))


def _inner_public(argv: list[str]) -> int:
    """La suite pública, a la vista como siempre; antes de correr, deja la lista de lo que cargó (argv[0])."""
    ids_out, argv = argv[0], argv[1:]
    ran = os.environ.pop(RAN_ENV, None)
    shard = os.environ.pop(SHARD_ENV, "")
    atexit.register(_say_leftovers)   # el último en salir (ver _inner)
    _trace(tempfile.gettempdir())
    _HANG["after"] = HANG_S
    patterns, verbose, failfast = _sealed_args(argv)
    tests = _load(os.path.abspath("tests"), patterns)
    if shard in ("", "1/" + shard.partition("/")[2]):       # todos cargan lo mismo: lo dice el primero
        with open(ids_out, "w", encoding="utf-8") as f:
            json.dump(sorted(t.id() for t in tests), f)
    runner = unittest.TextTestRunner(resultclass=_EnvResult, verbosity=2 if verbose else 1, failfast=failfast)
    result = runner.run(unittest.TestSuite(shard_of(tests, shard)))
    note_ran(result, ran)
    return check_skips(result) if _say_fds() and result.wasSuccessful() else 1


def _inner_private(argv: list[str]) -> int:
    """Lo que la suite entera (el árbol, argv[0]) tiene y la pública (argv[1]) no; el resumen, en argv[2]."""
    start, ids_in, summary, argv = argv[0], argv[1], argv[2], argv[3:]
    os.environ.pop(RAN_ENV, None)
    atexit.register(_say_leftovers)   # con nombres de pruebas privadas: esta salida entera va al registro sellado
    _trace(tempfile.gettempdir())
    _HANG["after"] = HANG_S
    patterns, _verbose, failfast = _sealed_args(argv)
    every = _load(start, patterns)
    with open(ids_in, encoding="utf-8") as f:
        public = set(json.load(f))
    ids = {t.id() for t in every}
    private = [t for t in every if t.id() not in public]
    runner = unittest.TextTestRunner(resultclass=_EnvResult, verbosity=2, failfast=failfast)
    result = runner.run(unittest.TestSuite(private))
    with open(summary, "w", encoding="utf-8") as f:
        json.dump({"total": len(every), "private": len(private), "ran": result.testsRun,
                   "missing_public": len(public - ids), "failures": len(result.failures) + len(result.errors)
                   + len(result.unexpectedSuccesses), "skipped": len(result.skipped),
                   "ok": result.wasSuccessful()}, f)
    return 0 if result.wasSuccessful() else 1


def private_dir(environ=os.environ, root: str = ROOT) -> tuple[str | None, bool]:
    """(directorio privado, pedido a mano). None si se apagó con ARX_PRIVATE_TESTS=off."""
    v = environ.get(PRIVATE_ENV, "").strip()
    if v.lower() in OFF:
        return None, True
    if v:
        return os.path.abspath(v), True
    return os.path.join(os.path.dirname(root), PRIVATE_SIBLING), False


class Conflict(Exception):
    pass


def _merge(dst: str, pub: str | None, priv: str | None, top: bool = False) -> int:
    """dst = pub con priv encima: lo público por enlace simbólico, lo privado por copia (así un `__file__` resuelto
    con realpath sigue dentro del árbol). Un directorio en los dos se mezcla; un fichero en los dos es un error (la
    misma ruta no puede ser pública y privada a la vez). Devuelve cuántos ficheros privados se copiaron."""
    os.makedirs(dst, exist_ok=True)
    pub_names = set(os.listdir(pub)) if pub else set()
    priv_names = set(os.listdir(priv)) if priv else set()
    if top:
        priv_names -= PRIVATE_TOP_SKIP
        priv_names = {n for n in priv_names if not n.startswith(".")}
    copied = 0
    for name in sorted((pub_names | priv_names) - SKIP):
        target = os.path.join(dst, name)
        p = os.path.join(pub, name) if name in pub_names else None
        q = os.path.join(priv, name) if name in priv_names else None
        if p and q:
            if not (os.path.isdir(p) and os.path.isdir(q)):
                raise Conflict(q)
            copied += _merge(target, p, q)
        elif p:
            os.symlink(p, target)
        elif os.path.isdir(q) and not os.path.islink(q):
            copied += _merge(target, None, q)
        else:
            shutil.copy2(q, target, follow_symlinks=True)
            copied += 1
    return copied


def build_tree(dst: str, priv: str, root: str = ROOT) -> int:
    """El árbol de la ejecución con las pruebas privadas: `root` entero (enlaces) y `priv` encima (copias)."""
    return _merge(dst, root, priv, top=True)


def _left(base: str, skip: tuple) -> list[str]:
    """Lo que la suite dejó en su temporal, cada entrada con lo que tiene dentro: el nombre (tmpXXXXXXXX) no dice de
    quién es, y lo de dentro (state/obstime.json…) sí."""
    out = []
    for name in sorted(os.listdir(base)):
        if name in skip:
            continue
        path, inside = os.path.join(base, name), []
        for top, dirs, files in os.walk(path):
            dirs.sort()
            rel = os.path.relpath(top, path)
            inside += [n if rel == "." else os.path.join(rel, n) for n in sorted(files) + [d + "/" for d in dirs]]
            if len(inside) > 8:
                break
        out.append(f"{name} ({', '.join(inside[:8])}{', …' if len(inside) > 8 else ''})" if inside else name)
    return out


def _base() -> str:
    """El temporal de toda la suite. Como root (en una máquina desechable), otras cuentas también pasan por él: hay
    pruebas que corren algo como otra cuenta."""
    # en macOS el temporal del usuario ya mide 49 y el nombre de un socket no pasa de 104: ahí, en /tmp
    base = tempfile.mkdtemp(prefix="arx-tests-", dir="/tmp" if sys.platform == "darwin" else None)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chmod(base, 0o711)
    return base


def _base_env(base: str) -> dict:
    default = os.path.join(base, DEFAULT)
    inherited = {k: v for k, v in os.environ.items() if k not in (JOBS_ENV, SHARD_ENV)}
    return {**inherited, "TMPDIR": base, "TEMP": base, "TMP": base,
            "ARX_STATE_DIR": os.path.join(default, "state"), "ARX_CONFIG_DIR": os.path.join(default, "config")}


def jobs(argv: list[str], environ=os.environ) -> int:
    """En cuántos procesos se reparte la suite pública: ARX_TESTS_JOBS, y uno si se pidió solo una parte (-p, -k…)."""
    v = environ.get(JOBS_ENV, "").strip()
    if not v or [a for a in argv if a != "-v"]:
        return 1
    if not v.isdigit() or not 1 <= int(v) <= 32:
        raise ValueError(f"{JOBS_ENV}={v}")
    return int(v)


def _run_public(cmd: list[str], n: int, bases: list[str]) -> int:
    """`cmd` (este lanzador con --inner…) en n procesos, cada uno con su parte y su temporal (se añade a `bases`: lo
    borra quien llama). La salida del primero, a la vista; la de los demás, entera y seguida cuando acaban todos (y si
    esto se interrumpe, el final de cada una). Devuelve el primer código que no sea 0."""
    outs, procs, rcs = [], [], []
    try:
        for k in range(1, n + 1):
            base = _base()
            bases.append(base)
            env = _base_env(base)
            if n > 1:
                env[SHARD_ENV] = f"{k}/{n}"
            # con nombre: un fichero ya borrado en la salida de error de cada proceso no es lo normal, y hay pruebas que
            # miran qué ficheros sin nombre tiene abiertos un proceso
            out = tempfile.NamedTemporaryFile("w+", encoding="utf-8", errors="replace", prefix="arx-tests-out-") \
                if k > 1 else None
            outs.append(out)
            procs.append(subprocess.Popen([sys.executable, os.path.abspath(__file__), *cmd], cwd=ROOT, env=env,
                                          stdout=out, stderr=subprocess.STDOUT if out else None))
        rcs = [p.wait() for p in procs]
        for k, (out, rc) in enumerate(zip(outs, rcs), 1):
            if out:
                out.seek(0)
                print(f"\n▸ parte {k} de {n} (código {rc})", file=sys.stderr, flush=True)
                shutil.copyfileobj(out.file, sys.stderr)
                sys.stderr.flush()
    except BaseException:
        for k, (out, p) in enumerate(zip(outs, procs), 1):
            if p.poll() is None:
                p.terminate()
            if out:
                out.seek(0)
                print(f"\n▸ parte {k} de {n}, sin acabar:", *out.read().splitlines()[-40:], sep="\n", file=sys.stderr,
                      flush=True)
        for p in procs:
            p.wait()
        raise
    finally:
        for out in outs:
            if out:
                out.close()
    rc = next((c for c in rcs if c), 0)
    for base in bases[-n:]:
        left = _left(base, (DEFAULT, TREE))
        if left:
            print(f"\n✗ la suite dejó {len(left)} entrada(s) en el temporal ({base}); cada prueba debe borrar lo "
                  f"suyo. Las primeras, con lo que tienen dentro: {left[:15]}", file=sys.stderr)
            rc = rc or 3
    return rc


def _sealed(argv: list[str], priv: str, log: str) -> int:
    """La pública a la vista y lo privado aparte, con su salida en `log`. Por la terminal, solo cifras."""
    try:
        _sealed_args(argv)
    except ValueError as e:
        print(f"✗ con {SEALED_ENV} solo se admiten -v, -f y -k (no {e})", file=sys.stderr)
        return 2
    keep = bool(os.environ.get("ARX_TESTS_KEEP_TMP"))
    ctl = tempfile.mkdtemp(prefix="arx-tests-ctl-")
    ids, summary = os.path.join(ctl, "public.json"), os.path.join(ctl, "private.json")
    bases = []
    os.makedirs(os.path.dirname(os.path.abspath(log)), exist_ok=True)
    try:
        # 1. la pública, como siempre
        print("▸ suite pública (lo privado va aparte, con la salida sellada)", file=sys.stderr, flush=True)
        rc = _run_public(["--inner-public", ids, *argv], jobs(argv), bases)
        try:
            with open(ids, encoding="utf-8") as f:
                npub = len(json.load(f))
        except (OSError, ValueError):
            print("✗ la suite pública no llegó a decir qué cargó: lo privado no corre", file=sys.stderr)
            return rc or 2
        # 2. lo privado: toda su salida al fichero sellado
        base = _base()
        bases.append(base)
        tree = os.path.join(base, TREE)
        with open(log, "a", encoding="utf-8") as out:
            try:
                build_tree(tree, priv)
            except Conflict as e:
                out.write(f"la misma ruta es pública y privada: {e}\n")
                print("✗ pruebas privadas: la misma ruta está en las dos partes (el detalle, en el registro sellado)",
                      file=sys.stderr)
                return 2
            out.flush()
            r2 = subprocess.run([sys.executable, os.path.abspath(__file__), "--inner-private",
                                 os.path.join(tree, "tests"), ids, summary, *argv],
                                cwd=ROOT, env=_base_env(base), stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT)
            left = sorted(n for n in os.listdir(base) if n not in (DEFAULT, TREE))
            if left:
                out.write(f"\nla parte privada dejó en el temporal: {left[:50]}\n")
        try:
            with open(summary, encoding="utf-8") as f:
                s = json.load(f)
        except (OSError, ValueError):
            print(f"✗ pruebas privadas: no terminaron (código {r2.returncode})", file=sys.stderr)
            return rc or r2.returncode or 2
        bad = s["failures"]
        line = f"pruebas privadas: {s['ran']}, " + ("OK" if s["ok"] else f"{bad} fallos")
        if s["skipped"]:
            line += f" ({s['skipped']} saltadas)"
        print(("✓ " if s["ok"] else "✗ ") + line, file=sys.stderr, flush=True)
        if left:
            print(f"✗ pruebas privadas: dejaron {len(left)} entrada(s) en el temporal", file=sys.stderr)
            rc = rc or 3
        if s["missing_public"] or npub + s["private"] != s["total"] or s["ran"] != s["private"]:
            print(f"✗ pública {npub} + privada {s['private']} ≠ suite entera {s['total']}", file=sys.stderr)
            return rc or 4
        print(f"▸ pública {npub} + privada {s['private']} = suite entera {s['total']}", file=sys.stderr)
        return rc or r2.returncode
    finally:
        shutil.rmtree(ctl, ignore_errors=True)
        if not keep:
            for b in bases:
                shutil.rmtree(b, ignore_errors=True)


def main(argv: list[str]) -> int:
    if argv[:1] == ["--inner"]:
        return _inner(argv[1:])
    if argv[:1] == ["--inner-public"]:
        return _inner_public(argv[1:])
    if argv[:1] == ["--inner-private"]:
        return _inner_private(argv[1:])
    priv, explicit = private_dir()
    has_priv = bool(priv) and os.path.isdir(os.path.join(priv, "tests"))
    if priv and explicit and not has_priv:
        print(f"✗ {PRIVATE_ENV}={priv}: no hay un directorio tests/ ahí", file=sys.stderr)
        return 2
    if not has_priv and os.environ.get("ARX_PRIVATE_TESTS_REQUIRED", "").strip() not in ("", *OFF):
        print(f"✗ faltan las pruebas privadas ({PRIVATE_ENV} o ../{PRIVATE_SIBLING}) y aquí son obligatorias",
              file=sys.stderr)
        return 2
    log = os.environ.get(SEALED_ENV, "").strip()
    try:
        many = jobs(argv)
    except ValueError as e:
        print(f"✗ {e}: un número de procesos, de 1 a 32", file=sys.stderr)
        return 2
    if has_priv and log:
        return _sealed(argv, priv, log)
    keep = bool(os.environ.get("ARX_TESTS_KEEP_TMP"))
    bases = []
    try:
        if not has_priv and many > 1:
            why = "apagadas" if explicit else f"no hay {priv}"
            print(f"▸ suite pública sola (pruebas privadas: {why}), en {many} procesos", file=sys.stderr, flush=True)
            return _run_public(["--inner", *argv], many, bases)
        base = _base()
        bases.append(base)
        env = _base_env(base)
        start = []
        if has_priv:
            # las pruebas, desde el árbol; el directorio de trabajo, el de siempre (el repositorio)
            tree = os.path.join(base, TREE)
            start = ["--start", os.path.join(tree, "tests")]
            try:
                n = build_tree(tree, priv)
            except Conflict as e:
                print(f"✗ la misma ruta es pública y privada: {e}", file=sys.stderr)
                return 2
            print(f"▸ suite pública + privada ({n} ficheros privados de {priv})", file=sys.stderr, flush=True)
        else:
            why = "apagadas" if explicit else f"no hay {priv}"
            print(f"▸ suite pública sola (pruebas privadas: {why})", file=sys.stderr, flush=True)
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "--inner", *start, *argv], cwd=ROOT, env=env)
        left = _left(base, (DEFAULT, TREE))
        if left:
            print(f"\n✗ la suite dejó {len(left)} entrada(s) en el temporal ({base}); cada prueba debe borrar lo "
                  f"suyo. Las primeras, con lo que tienen dentro: {left[:15]}", file=sys.stderr)
            return r.returncode or 3
        return r.returncode
    finally:
        if not keep:
            for b in bases:
                shutil.rmtree(b, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
