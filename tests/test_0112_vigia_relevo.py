"""0.1.2 · bajada: el relevo del vigía del DNS (un vigía que negó su parada no deja la unidad incoherente).

Si el vigía niega su parada (sin el aval del gate) queda vivo en su cgroup con la unidad «failed»: systemd no puede
matarlo (lo guarda el núcleo). Desde el prerm que falló, o desde el guardián al verlo, reset-failed y start: la instancia
nueva no encuentra libre el cerrojo y pide el relevo; el viejo comprueba que quien lo pide es el vigía de Arx que systemd
tiene ahora por la unidad, suelta el grupo con lo visto guardado, y se va cuando el nuevo dice que escucha. Si el nuevo
se corta antes de escuchar, el viejo vuelve a escuchar; si llegó a escuchar sin decirlo, el que sobra es el viejo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import dnsearly, selfprotect  # noqa: E402


class _Pair(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arxho")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addr = os.path.join(self.d, "s")      # en el Mac no hay sockets abstractos: uno con ruta, igual
        self.arx = True
        p = mock.patch.object(dnsearly, "is_dns_watch", lambda pid, main=False: self.arx)
        p.start()
        self.addCleanup(p.stop)
        self.old = dnsearly.Handover(self.addr)
        self.assertTrue(self.old.lock())
        self.addCleanup(self.old.close)
        self.events = []

    def old_gives(self, rebind_ok=True):
        """El viejo, en otro hilo: espera a que le pidan el relevo y lo da."""
        out = {}

        def run():
            self.assertTrue(self.old.asked.wait(5))
            out["left"] = self.old.give(lambda: self.events.append("released"),
                                        lambda: self.events.append("rebound") or rebind_ok)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, out


class TheLock(_Pair):
    def test_one_holds_it_and_a_second_does_not(self):
        other = dnsearly.Handover(self.addr)
        self.assertFalse(other.lock())
        self.old.close()
        os.unlink(self.addr)                      # una ruta queda; el abstracto se va solo con el proceso
        self.assertTrue(other.lock())
        other.close()


class TheHandover(_Pair):
    def test_the_new_one_listens_and_the_old_one_leaves(self):
        t, out = self.old_gives()
        new = dnsearly.Handover(self.addr)
        took = new.take()
        self.assertIsNotNone(took)
        self.assertEqual(self.events, ["released"])        # el grupo, suelto antes de que el nuevo escuche
        took.sendall(b"bound\n")
        took.close()
        t.join(5)
        self.assertTrue(out["left"])
        self.assertNotIn("rebound", self.events)

    def test_a_cut_before_the_new_one_listens_brings_the_old_one_back(self):
        t, out = self.old_gives()
        took = dnsearly.Handover(self.addr).take()
        took.close()                                       # el nuevo muere sin llegar a escuchar
        t.join(5)
        self.assertFalse(out["left"])
        self.assertEqual(self.events, ["released", "rebound"])
        self.assertFalse(self.old.asked.is_set())          # y puede volver a darlo

    def test_a_cut_after_the_new_one_listens_without_saying_so(self):
        t, out = self.old_gives(rebind_ok=False)           # el grupo ya es del nuevo: el viejo no lo recupera
        took = dnsearly.Handover(self.addr).take()
        took.close()
        t.join(5)
        self.assertTrue(out["left"])                       # el que sobra es el viejo

    def test_the_old_one_gives_it_only_to_arxs_dns_watch(self):
        with mock.patch.object(dnsearly, "is_dns_watch", lambda pid, main=False: not main):
            self.assertIsNone(dnsearly.Handover(self.addr).take())
        self.assertFalse(self.old.asked.is_set())
        self.assertEqual(len(self.old.refused), 1)

    def test_the_new_one_asks_only_arxs_dns_watch(self):
        self.arx = False
        new = dnsearly.Handover(self.addr)
        self.assertIsNone(new.take())
        self.assertEqual(len(new.refused), 1)
        self.assertFalse(self.old.asked.is_set())


class WhoIsTheDNSWatch(unittest.TestCase):
    def test_arxs_program_in_its_unit_and_the_one_systemd_started(self):
        cg = "/system.slice/arx-dnsearly.service"
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: ["python3", "arx.pyz", "service", "dns-watch"]), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cg), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: cg), \
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: 42):
            self.assertTrue(dnsearly.is_dns_watch(42, main=True))
            self.assertTrue(dnsearly.is_dns_watch(7))
            self.assertFalse(dnsearly.is_dns_watch(7, main=True))
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: ["python3", "arx.pyz", "guard"]):
            self.assertFalse(dnsearly.is_dns_watch(42))
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: ["python3", "arx.pyz", "service", "dns-watch"]), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/user.slice/x.scope"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: cg):
            self.assertFalse(dnsearly.is_dns_watch(42))


class TheGuardianHealsAFailedUnitWithItsProcessAlive(unittest.TestCase):
    def heal(self, state, members):
        runs = []
        dnsearly._healed["at"] = float("-inf")
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": state}), \
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit: members):
            done = dnsearly.heal_failed(now=1000.0, run=lambda args, **kw: runs.append(args))
        return done, runs

    def test_failed_with_its_process_alive(self):
        done, runs = self.heal("failed", [1484])
        self.assertTrue(done)
        self.assertEqual(runs, [["systemctl", "reset-failed", dnsearly.UNIT],
                                ["systemctl", "start", "--no-block", dnsearly.UNIT]])

    def test_nothing_otherwise(self):
        self.assertEqual(self.heal("failed", []), (False, []))
        self.assertEqual(self.heal("active", [1484]), (False, []))

    def test_at_most_once_a_minute(self):
        self.heal("failed", [1484])
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "failed"}), \
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit: [1484]):
            self.assertFalse(dnsearly.heal_failed(now=1030.0, run=lambda *a, **k: None))


if __name__ == "__main__":
    unittest.main()
