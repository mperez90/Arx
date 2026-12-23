"""El entorno por defecto de las pruebas de este proceso, y la vigilancia de ~/.arx.

Este módulo es el primero que importa `unittest discover` (los carga por orden de nombre): lo que hace al importarse
vale para todas las pruebas que vienen detrás, también con `python3 -m unittest discover -s tests` pelado.

  · Si ARX_STATE_DIR y ARX_CONFIG_DIR no están puestas, las pone en un temporal propio de este proceso, que se borra
    al salir. Sin ellas, una prueba que no se aísla resolvía el estado en ~/.arx/state y la configuración en ~/.arx
    (los de desarrollo de quien corre la suite) y escribía allí. Con scripts/run_tests.py ya vienen puestas (el
    directorio por defecto de la ejecución) y aquí no se toca nada.
  · Un gancho de auditoría apunta toda escritura de este proceso en ~/.arx (y ~/.arx_history): abrir para escribir,
    crear, renombrar, borrar o cambiar permisos o fechas, con la prueba que la hizo. test_zzz_home_intacto.py, el
    último que se carga, falla si hay alguna. ~/.arx no se toca ni se borra desde aquí.

Lo de las pruebas que ponen su propio estado sigue igual: mock.patch.dict(os.environ, {…}) con start() y
addCleanup(stop) (lo vigila test_0112_env_limpio.py).
"""
import atexit
import os
import shutil
import sys
import tempfile
import unittest

HOME_ARX = os.path.join(os.path.expanduser("~"), ".arx")     # ~/.arx, ~/.arx/state y ~/.arx_history
WRITES: list = []          # (evento, ruta, dónde) de cada escritura de este proceso en ~/.arx
_DEFAULTS: dict = {}       # lo que este módulo puso (para su propia prueba)


def _default_env() -> None:
    base = None
    for key, sub in (("ARX_STATE_DIR", "state"), ("ARX_CONFIG_DIR", "config")):
        if os.environ.get(key):
            continue
        if base is None:
            base = tempfile.mkdtemp(prefix="arx-proc-")
            atexit.register(shutil.rmtree, base, True)
        path = os.path.join(base, sub)
        os.makedirs(path, exist_ok=True)
        os.environ[key] = path
        _DEFAULTS[key] = path


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
_EVENTS = {"os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.link", "os.symlink", "os.truncate", "os.chmod",
           "os.chown", "os.utime", "shutil.rmtree", "shutil.copyfile", "shutil.copytree", "shutil.move"}


def _paths(event: str, args) -> list:
    if event in ("os.rename", "os.link", "os.symlink", "shutil.copyfile", "shutil.copytree", "shutil.move"):
        return [a for a in args[:2]]
    return [args[0]] if args else []


def _under_home_arx(p) -> str | None:
    try:
        s = os.fsdecode(os.fspath(p))
    except TypeError:
        return None          # un descriptor de fichero
    if not s:
        return None
    s = os.path.abspath(s)
    return s if s == HOME_ARX or s.startswith(HOME_ARX + os.sep) or s.startswith(HOME_ARX + "_") else None


def _where() -> str:
    f = sys._getframe(1)
    here = os.path.dirname(os.path.abspath(__file__))
    while f is not None:
        name = f.f_code.co_filename
        if os.path.dirname(os.path.abspath(name)) == here and os.path.basename(name).startswith("test"):
            return f"{os.path.basename(name)}:{f.f_lineno} ({f.f_code.co_name})"
        f = f.f_back
    return "?"


def _hook(event: str, args) -> None:
    if event == "open":
        path, mode, flags = (list(args) + [None, None, 0])[:3]
        writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or \
            (isinstance(flags, int) and flags & _WRITE_FLAGS)
        if not writing:
            return
        hit = _under_home_arx(path)
        if hit:
            WRITES.append((event, hit, _where()))
        return
    if event in _EVENTS:
        for p in _paths(event, args):
            hit = _under_home_arx(p)
            if hit:
                WRITES.append((event, hit, _where()))


_default_env()
if not getattr(sys, "_arx_home_hook", False):     # una vez por proceso (el gancho no se puede quitar)
    sys.addaudithook(_hook)
    sys._arx_home_hook = True


class TheDefaultEnvironment(unittest.TestCase):
    def test_the_state_and_the_configuration_are_never_under_home(self):
        for key in ("ARX_STATE_DIR", "ARX_CONFIG_DIR"):
            value = os.environ.get(key) or ""
            self.assertTrue(value, key)
            self.assertIsNone(_under_home_arx(value), (key, value))

    def test_the_hook_sees_a_write_under_home_arx_without_making_it(self):
        """Lo que vería: un open para escribir en ~/.arx, sin abrirlo de verdad (el evento se lanza a mano)."""
        n = len(WRITES)
        sys.audit("open", os.path.join(HOME_ARX, "state", "nunca-se-crea"), "w", 0)
        self.assertEqual(len(WRITES), n + 1)
        WRITES.pop()
        sys.audit("open", os.path.join(HOME_ARX, "state", "x"), "r", 0)       # leer no cuenta
        self.assertEqual(len(WRITES), n)


if __name__ == "__main__":
    unittest.main()
