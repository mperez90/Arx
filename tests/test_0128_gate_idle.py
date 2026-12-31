"""rc12 · el gate en reposo: cada 2 s, solo lo que puede haber cambiado.

Perfil exacto por tramo (arx profile --gate, d13 y r9, 20 min, tras los primeros recortes): 0,17-0,19 % de un núcleo,
casi todo en el repaso de cada 2 s: la lista de procesos de Arx recorriendo sus cgroups con os.walk (0,7-0,9 ms), los
ids de sus programas escritos aunque no cambien (0,3 ms), el repaso del freno sin nada frenado (0,6 ms) y un socket
nuevo para cada latido de systemd."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, gate, modguard, selfprotect  # noqa: E402


def _cg(root, rel, procs=(), descendants=None):
    d = os.path.join(root, rel)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "cgroup.procs"), "w") as f:
        f.write("".join(f"{p}\n" for p in procs))
    if descendants is not None:
        with open(os.path.join(d, "cgroup.stat"), "w") as f:
            f.write(f"nr_descendants {descendants}\nnr_dying_descendants 0\n")
    for name in ("cgroup.kill", "cgroup.freeze", "cgroup.threads"):
        open(os.path.join(d, name), "w").close()
    return d


class ArxProcs(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_a_unit_without_children_is_one_read_not_a_walk(self):
        _cg(self.root, "arx.service", (10, 11), descendants=0)
        with mock.patch.object(selfprotect.os, "walk", side_effect=AssertionError("os.walk")), \
                mock.patch.object(selfprotect.os, "scandir", side_effect=AssertionError("scandir")):
            self.assertEqual(sorted(selfprotect._cgroup_members("arx.service", self.root)), [10, 11])

    def test_children_are_still_found(self):
        _cg(self.root, "arx.service", (10,), descendants=2)
        _cg(self.root, "arx.service/helper", (20,), descendants=1)
        _cg(self.root, "arx.service/helper/inner", (30,), descendants=0)
        self.assertEqual(sorted(selfprotect._cgroup_members("arx.service", self.root)), [10, 20, 30])

    def test_without_cgroup_stat_it_walks_like_before(self):
        _cg(self.root, "arx.service", (10,))
        _cg(self.root, "arx.service/x", (40,))
        self.assertEqual(sorted(selfprotect._cgroup_members("arx.service", self.root)), [10, 40])


class PublishedIds(unittest.TestCase):
    def setUp(self):
        self.writes = []
        for obj, name, new in ((selfprotect.config, "write_json", lambda path, data, **k: self.writes.append(data)),
                               (bpflsm, "loaded", set())):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        selfprotect._published.update(ids=None, at=0.0, before=None)

    def test_the_same_ids_are_not_written_every_two_seconds(self):
        for t in range(10):
            selfprotect._publish_ids({5, 6}, now=1000.0 + 2 * t)
        self.assertEqual(len(self.writes), 1)
        selfprotect._publish_ids({5, 6, 7}, now=1030.0)               # otro programa: al momento
        self.assertEqual(self.writes[-1]["ids"], [5, 6, 7])
        selfprotect._publish_ids({5, 6, 7}, now=1030.0 + selfprotect.PUBLISH_EVERY_S + 1)   # y al minuto, igual
        self.assertEqual(len(self.writes), 3)


class ModuleState(unittest.TestCase):
    def test_the_kernel_state_is_written_when_it_changes_or_every_half_minute(self):
        mg = modguard.ModGuard.__new__(modguard.ModGuard)
        mg.state_fd, mg.unlock_until_ns, mg.windows = 3, 0, {}
        calls = []
        with mock.patch.object(modguard.b, "map_update", lambda *a: calls.append(a)):
            for t in range(10):
                mg.set(True, 77, 0, now=1000.0 + 2 * t)
            self.assertEqual(len(calls), 1)
            mg.set(True, 77, 5_000_000_000, now=1020.0)              # tu palabra abre la ventana: al momento
            self.assertEqual(len(calls), 2)
            mg.set(True, 77, 5_000_000_000, now=1020.0 + modguard.STATE_EVERY_S + 1)
            self.assertEqual(len(calls), 3)


class BrakeAtRest(unittest.TestCase):
    def test_nothing_frozen_nothing_to_poll_but_once_a_minute(self):
        g = gate.Gate.__new__(gate.Gate)
        g.brake = mock.Mock(frozen={}, frozen_cg={})
        g.gate_stopped = set()
        polls = []
        with mock.patch.object(gate.Gate, "_brake_poll", lambda self: polls.append(1)):
            for t in range(10):
                g.brake_poll(now=1000.0 + 2 * t)
            self.assertEqual(len(polls), 1)
            g.brake_poll(now=1000.0 + gate.BRAKE_IDLE_S + 1)
            self.assertEqual(len(polls), 2)
            g.brake.frozen = {123: {"start": 1}}                    # algo frenado: cada vez
            g.brake_poll(now=1000.0 + gate.BRAKE_IDLE_S + 2)
            g.brake_poll(now=1000.0 + gate.BRAKE_IDLE_S + 4)
            self.assertEqual(len(polls), 4)

    def test_a_thaw_request_is_always_polled(self):
        g = gate.Gate.__new__(gate.Gate)
        g.brake = mock.Mock(frozen={}, frozen_cg={})
        g.gate_stopped = set()
        polls = []
        with mock.patch.object(gate.Gate, "_brake_poll", lambda self: polls.append(1)):
            g.brake_poll(now=1000.0)
            g.brake_poll(now=1002.0, force=True)                     # el fichero de peticiones cambió
        self.assertEqual(len(polls), 2)


class WatchdogPing(unittest.TestCase):
    def test_one_socket_for_every_ping(self):
        made = []
        real = gate.socket.socket if hasattr(gate, "socket") else None

        class Fake:
            def __init__(self, *a):
                made.append(self)

            def connect(self, addr):
                pass

            def send(self, data):
                return len(data)

            def sendall(self, data):
                pass

            def close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *e):
                return False
        import socket
        gate._notify_sock[0] = None
        with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": "/run/systemd/notify"}), \
                mock.patch.object(socket, "socket", Fake):
            for _ in range(5):
                gate._sd_notify("WATCHDOG=1")
        gate._notify_sock[0] = None
        self.assertEqual(len(made), 1)
        del real

class ControlFiles(unittest.TestCase):
    """Con la autoprotección puesta (el señuelo), cada 2 s otro os.walk para los inodos de los ficheros de control de
    los cgroups de Arx. Esos inodos no cambian mientras el cgroup exista: se reutilizan mientras cada unidad siga siendo
    el mismo cgroup (su inodo) y sin cgroups dentro, y como mucho CGFILES_EVERY_S."""
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for name in ("cgroup.kill", "cgroup.freeze"):
            open(os.path.join(self.root, name), "w").close()
        _cg(self.root, "arx.service", (10,), descendants=0)
        _cg(self.root, "arx-gate.service", (11,), descendants=0)
        selfprotect._cgfiles_cache.update(key=None, at=0.0, value=None)

    def test_the_same_cgroups_are_not_walked_again(self):
        first = selfprotect.arx_cgfiles(self.root, now=1000.0)
        self.assertTrue(first)
        with mock.patch.object(selfprotect, "_arx_cgfiles", side_effect=AssertionError("walk")):   # cgvista
            for t in range(1, 10):
                self.assertEqual(selfprotect.arx_cgfiles(self.root, now=1000.0 + 2 * t), first)

    def test_a_restarted_unit_is_walked_again(self):
        first = selfprotect.arx_cgfiles(self.root, now=1000.0)
        # el guardián reiniciado: otro cgroup (en cgroupfs su inodo es el id del cgroup y no se reutiliza; aquí el
        # nuevo se crea antes de borrar el viejo para que tampoco lo reutilice ext4 o tmpfs)
        _cg(self.root, "arx.service.new", (12,), descendants=0)
        shutil.rmtree(os.path.join(self.root, "arx.service"))
        os.rename(os.path.join(self.root, "arx.service.new"), os.path.join(self.root, "arx.service"))
        again = selfprotect.arx_cgfiles(self.root, now=1002.0)
        self.assertNotEqual(set(again), set(first))

    def test_and_at_most_a_minute(self):
        selfprotect.arx_cgfiles(self.root, now=1000.0)
        walks = []
        real = selfprotect._arx_cgfiles
        with mock.patch.object(selfprotect, "_arx_cgfiles", lambda *a, **k: walks.append(1) or real(*a, **k)):
            selfprotect.arx_cgfiles(self.root, now=1000.0 + selfprotect.CGFILES_EVERY_S + 1)
        self.assertTrue(walks)

class ExposedUnits(unittest.TestCase):
    """exfil pregunta cada minuto qué servicios escuchan hacia fuera: el dueño de cada oyente se buscaba recorriendo los
    descriptores de todos los procesos (13 ms por llamada en d13). Los mismos sockets (sus inodos) tienen el mismo
    dueño: se reutiliza mientras no cambien, y como mucho EXPOSED_EVERY_S."""
    def setUp(self):
        from arx.modules import noexec, portwatch, provenance, recon
        self.n, self.pw = noexec, portwatch
        noexec._exposed_cache.update(key=None, at=0.0, value=None)
        self.listeners = {("0.0.0.0", 80, 1001): 0}
        self.owners = []
        for obj, name, value in ((portwatch, "listening", lambda: dict(self.listeners)),
                                 (portwatch, "_owner", lambda inode: self.owners.append(inode) or {"pid": 500}),
                                 (provenance, "unit_of", lambda pid: ("system.slice", "nginx.service")),
                                 (recon, "_classify_exposure", lambda local: "public")):
            q = mock.patch.object(obj, name, value)
            q.start()
            self.addCleanup(q.stop)

    def test_the_same_listeners_are_not_looked_up_again(self):
        self.assertEqual(self.n.exposed_units(now=1000.0), {"nginx.service": [80]})
        for t in range(1, 5):
            self.assertEqual(self.n.exposed_units(now=1000.0 + 60 * t), {"nginx.service": [80]})
        self.assertEqual(self.owners, [1001])

    def test_a_new_listener_is_looked_up(self):
        self.n.exposed_units(now=1000.0)
        self.listeners[("0.0.0.0", 8080, 1002)] = 0
        self.n.exposed_units(now=1060.0)
        self.assertIn(1002, self.owners)

    def test_and_at_most_every_few_minutes(self):
        self.n.exposed_units(now=1000.0)
        self.n.exposed_units(now=1000.0 + self.n.EXPOSED_EVERY_S + 1)
        self.assertEqual(self.owners, [1001, 1001])


if __name__ == "__main__":
    unittest.main()
