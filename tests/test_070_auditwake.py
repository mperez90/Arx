"""W12: lo urgente que auditd escribe (SUID/SGID, ptrace, lecturas negadas) adelanta el barrido.

Medido con Atomic Red Team: un `chmod u+s` desde un servicio tardaba 16-20 s en verse (esperaba al barrido)."""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arx.modules import auditwake  # noqa: E402

PRIVBIT = ('type=SYSCALL msg=audit(1765200000.123:42): arch=c000003e syscall=90 success=yes exit=0 a0=7ffd a1=9ed '
           'pid=4242 uid=0 comm="chmod" exe="/usr/bin/chmod" key="arx_privbit"\n')
NOISE = 'type=SYSCALL msg=audit(1765200000.200:43): syscall=59 success=yes comm="cron" key="other_tool"\n'


class Check(unittest.TestCase):
    """La lectura de lo nuevo, sin inotify (vale en cualquier sistema)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "audit.log")
        with open(self.path, "w") as f:
            f.write(PRIVBIT)   # lo de antes de arrancar no es nuevo
        self.woken = []
        self.w = auditwake._Watcher(self.woken.append, self.path)
        self.w._sync(to_end=True)

    def write(self, text: str):
        with open(self.path, "a") as f:
            f.write(text)

    def test_lo_anterior_al_arranque_no_despierta(self):
        self.assertFalse(self.w.check())
        self.assertEqual(self.woken, [])

    def test_otra_clave_no_despierta(self):
        self.write(NOISE * 50)
        self.assertFalse(self.w.check())

    def test_una_clave_urgente_despierta_con_audit(self):
        self.write(NOISE + PRIVBIT)
        self.assertTrue(self.w.check())
        self.assertEqual(self.woken, ["audit"])
        self.assertFalse(self.w.check(), "lo ya leído no vuelve a despertar")

    def test_ptrace_y_lecturas_negadas_tambien(self):
        for key in ("arx_ptrace", "arx_denied"):
            self.write(NOISE.replace("other_tool", key))
            self.assertTrue(self.w.check(), key)

    def test_la_linea_a_medias_espera(self):
        self.write(PRIVBIT[:60])
        self.assertFalse(self.w.check())
        self.write(PRIVBIT[60:])
        self.assertTrue(self.w.check())

    def test_rotado_se_lee_el_nuevo_desde_el_principio(self):
        os.rename(self.path, self.path + ".1")
        with open(self.path, "w") as f:
            f.write(PRIVBIT)
        self.assertTrue(self.w.check())

    def test_truncado(self):
        with open(self.path, "w") as f:   # más corto que lo leído: se vuelve a leer desde el principio
            f.write('type=SYSCALL key="arx_ptrace"\n')
        self.assertTrue(self.w.check())

    def test_mucho_de_golpe_mira_lo_ultimo(self):
        self.write(NOISE * (auditwake.READ_MAX // len(NOISE) + 100) + PRIVBIT)
        self.assertTrue(self.w.check())

    def test_sin_registro_no_falla(self):
        os.unlink(self.path)
        self.assertFalse(self.w.check())


@unittest.skipUnless(sys.platform.startswith("linux"), "inotify")
class Live(unittest.TestCase):
    """El hilo de verdad: inotify sobre el directorio del registro."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "audit.log")
        open(self.path, "w").close()
        self.ev = threading.Event()
        auditwake.stop()
        self.assertTrue(auditwake.start(lambda why: self.ev.set(), path=self.path))

    def tearDown(self):
        auditwake.stop()

    def test_despierta_en_menos_de_un_segundo_y_medio(self):
        t0 = time.monotonic()
        with open(self.path, "a") as f:
            f.write(PRIVBIT)
        self.assertTrue(self.ev.wait(3))
        self.assertLess(time.monotonic() - t0, 1.5)
        self.assertEqual(auditwake.status()["mode"], "on")

    def test_ruido_no_despierta(self):
        with open(self.path, "a") as f:
            f.write(NOISE * 20)
        self.assertFalse(self.ev.wait(1.5))

    def test_sobrevive_a_la_rotacion(self):
        os.rename(self.path, self.path + ".1")
        time.sleep(0.2)
        with open(self.path, "w") as f:
            f.write(PRIVBIT)
        self.assertTrue(self.ev.wait(3))

    def test_sin_directorio_no_arranca(self):
        auditwake.stop()
        self.assertFalse(auditwake.start(lambda why: None, path="/nonexistent/arx/audit.log"))
        self.assertEqual(auditwake.status()["mode"], "off")


if __name__ == "__main__":
    unittest.main()
