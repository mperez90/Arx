"""Lo común de las pruebas del núcleo (tests/test_core_*.py): rutas, idioma, el registro del sistema de la máquina
que corre la suite fuera de las pruebas, y estado aislado por prueba. Cada fichero lo importa antes que nada de arx."""
import atexit
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import shutil
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from pidfd_shim import legacy_signals, strict  # noqa: E402,F401
from _system_fake import host_network, system_binaries  # noqa: E402,F401

PRO = "e03995ef-5765-4fd7-abb9-2350f275aed8"

from arx.modules import sensors as _sensors  # noqa: E402

_REAL_JOURNAL = _sensors._journal_sshd_lines
_no_journal = mock.patch.object(_sensors, "_journal_sshd_lines", lambda: None)

import _debian_host  # noqa: E402
import _settled  # noqa: E402,F401


def setUpModule():
    # el journal del host que corre los tests no es parte de ninguna prueba
    _no_journal.start()
    _debian_host.setUpModule()  # ni su base de rpm (W9: la suite corre también en runners RHEL)


def tearDownModule():
    _no_journal.stop()
    _debian_host.tearDownModule()


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    from arx.modules import baseline, profile, response, sweepcache
    profile._reset_cadence()  # lo que se hace «de vez en cuando» (B78/A#4) no pasa de una prueba a otra
    baseline._who_cache.clear()  # ni la salida de `who` de otra prueba
    response._tracking.update(ok_until=0.0, epoch=0)
    sweepcache.end_sweep()
    return d


def _no_installed_gate(test):
    """El Arx instalado en este equipo no cuenta: su gate no avala los secretos de la prueba (como en _cuentas_fake)."""
    from arx.modules import gate
    p = mock.patch.object(gate, "UNIT_PATH", os.path.join(os.environ["ARX_STATE_DIR"], "arx-gate.service"))
    p.start()
    (test.addClassCleanup if isinstance(test, type) else test.addCleanup)(p.stop)


def _undo_service_switches(test):
    """`guard.run(once=False)` arranca el servicio y cambia el proceso entero: escrituras que degradan en vez de lanzar,
    ventanas de autenticación a disco cada minuto, el turno del intérprete a 1 ms. En la suite, eso pasaba a las
    pruebas siguientes; se deshace al acabar la que lo llamó."""
    from arx import config
    from arx.modules import guard
    saved = (config._degrade[0], _sensors._win_defer[0], sys.getswitchinterval(), guard._gate_admins_bg[0],
             guard._protect_cfg[0])

    def undo():
        config._degrade[0], _sensors._win_defer[0], _, guard._gate_admins_bg[0], guard._protect_cfg[0] = saved
        sys.setswitchinterval(saved[2])
    test.addCleanup(undo)


def _vaccine_tool():
    import importlib.util
    path = os.path.join(os.path.dirname(__file__), "..", "scripts", "vaccine_tool.py")
    spec = importlib.util.spec_from_file_location("vaccine_tool", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def config_read(path):
    from arx import config
    return config.read_json(path, {}) or {}


def pathlib_path(p):
    from pathlib import Path
    return Path(p)
