"""0.1.2 · cadena (revisión S-H3): la decisión del permiso de bajada/desinstalación no espera al aviso.

`upgrade_permit.check` avisaba ANTES de devolver el «negado» (3), con un presupuesto de 20 s para el aviso; dpkg-guard
y los scripts del paquete le dan un tope de 20 s (05-A10). Con un webhook que acepta la conexión y no contesta, el tope
se agotaba, el 124 era «no estorba» y quedaba instalada una versión anterior sin permiso (lo probó la revisión). Ahora
el CLI `--check` decide, apunta y devuelve; el aviso sale aparte, en un proceso desacoplado que no retiene nada de quien
llama. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from arx.modules import upgrade_permit as up  # noqa: E402


class Silent:
    """Un webhook que acepta la conexión y no contesta nunca: lo que puede provocar quien retiene el tráfico saliente."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(c)

    def close(self):
        for c in self.conns:
            c.close()
        self.sock.close()


class DecisionBeforeNotice(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = os.path.join(self.tmp, "c")
        self.state = os.path.join(self.tmp, "s")
        os.makedirs(self.cfg, mode=0o700)
        os.makedirs(self.state, mode=0o700)
        self.hook = Silent()
        self.addCleanup(self.hook.close)
        with open(os.path.join(self.cfg, "config.json"), "w") as f:   # servidor gobernado con cuentas
            json.dump({"accounts_since": 1797000000,
                       "notify": {"webhook_url": f"http://127.0.0.1:{self.hook.port}/hook"}}, f)

    def test_the_cli_check_refuses_at_once_even_if_the_notice_hangs(self):
        env = {**os.environ, "ARX_CONFIG_DIR": self.cfg, "ARX_STATE_DIR": self.state, "ARX_LANG": "es",
               "PYTHONPATH": os.path.join(ROOT, "src")}
        code = ("import sys; from arx import cli; cli._is_root = lambda: True; "
                "sys.exit(cli.main(['authorize-upgrade', '--check', 'upgrade', '--to', '0.0.1']))")
        # el aviso desacoplado sigue vivo después de la prueba y escribe en su directorio de estado: se le reconoce por
        # una marca en la línea de órdenes y se espera a que acabe antes de borrar nada (se ejecuta antes del rmtree)
        marker = "arx-test-notice-" + os.path.basename(self.tmp)
        self.addCleanup(self._wait_for_the_notice, marker)
        start = time.monotonic()
        r = subprocess.run([sys.executable, "-c", code, marker], capture_output=True, text=True, env=env,
                           timeout=120)
        took = time.monotonic() - start
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)          # negado
        self.assertLess(took, 10, "la decisión no puede esperar al aviso (el tope del paquete es 20 s)")
        deadline = time.monotonic() + 90   # en un host cargado, arrancar otro intérprete tarda
        while not self.hook.conns and time.monotonic() < deadline:   # el aviso sale igual, aparte
            time.sleep(0.2)
        self.assertTrue(self.hook.conns, "el aviso del intento tiene que salir")

    def _wait_for_the_notice(self, marker):
        """El webhook se cierra (el aviso deja de esperar su respuesta) y se espera a que su proceso salga."""
        self.hook.close()
        if not shutil.which("pgrep"):
            time.sleep(3)
            return
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if subprocess.run(["pgrep", "-f", marker], capture_output=True).returncode != 0:
                return
            time.sleep(0.2)

    def test_in_process_callers_keep_the_notice_in_line(self):
        """Quien llama a check() en su propio proceso (el guardián, las pruebas) sigue recibiendo el aviso en línea."""
        sent = []
        with mock.patch.object(up, "_notify", lambda text: sent.append(text)), \
                mock.patch.object(up, "_record", lambda *a, **k: None), \
                mock.patch("arx.accounts.exist", lambda: True), \
                mock.patch.object(up, "__version__", "0.1.2"):
            self.assertFalse(up.check("upgrade", "0.0.1")[0])
        self.assertEqual(len(sent), 1)


if __name__ == "__main__":
    unittest.main()
