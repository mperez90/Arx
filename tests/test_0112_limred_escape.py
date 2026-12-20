"""0.1.2 · lim-red, L2-12 (coordinado con L1-9): el escape que entra en TODOS los espacios del host, sale de su cgroup y
hace doble fork ya no comparte nada con el contenedor... salvo de quién nació.

El huérfano de un doble fork lo adopta el init del HOST (find_new_reaper no cruza niveles de espacio de pids: el
subreaper del shim no lo recoge). Pero el núcleo avisa de cada fork con su padre (el conector de procesos que Arx ya
escucha, born.py), y el contenedor de nacimiento se hereda en ese mismo aviso: sin leer /proc, sin carrera aunque el
intermedio muera al microsegundo."""
import os
import shutil
import struct
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import born, ctrescape  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

HOST_PID, HOST_MNT = "pid:[4026531836]", "mnt:[4026531840]"


def _cn(what: int, a: int, b: int, c: int = 0, d: int = 0, ns: int = 0) -> bytes:
    body = struct.pack("=I", born.CN_IDX_PROC) + b"\0" * 16 + struct.pack("=IIQ", what, 0, ns) + \
        struct.pack("=IIII", a, b, c, d)
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


def fork(parent: int, child: int, ns: int = 0) -> bytes:
    return _cn(born.PROC_EVENT_FORK, parent, parent, child, child, ns)


def born_ns(pid: int) -> int:
    """El instante del aviso de fork que casa con el inicio que el árbol de prueba da a ese pid (100 + pid ticks)."""
    return (100 + pid) * 1_000_000_000 // born.CLK_TCK


def exit_(pid: int) -> bytes:
    return _cn(born.PROC_EVENT_EXIT, pid, pid)


class Tree:
    def __init__(self, test):
        self.root = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.root, True)
        ctrescape._host.clear()
        test.addCleanup(ctrescape._host.clear)

    def add(self, pid, exe, pidns=HOST_PID, mntns=HOST_MNT, cgroup="0::/system.slice/x.service"):
        d = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(d, "ns"))
        os.symlink(pidns, os.path.join(d, "ns", "pid"))
        os.symlink(mntns, os.path.join(d, "ns", "mnt"))
        os.symlink(exe, os.path.join(d, "exe"))
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {100 + pid} 0 0\n")
        with open(os.path.join(d, "cgroup"), "w") as f:
            f.write(cgroup + "\n")


BOX = "0123456789abcdef" * 4
CTR_CG = f"0::/system.slice/docker-{BOX}.scope"


@_fakeproc.isolated
class BirthLineage(unittest.TestCase):
    def setUp(self):
        born._alive.clear()
        self.addCleanup(born._alive.clear)
        self.t = Tree(self)
        self.t.add(1, "/usr/lib/systemd/systemd")

    def _escape(self):
        born.mark_box(700, BOX)                       # nsenter, visto hacer exec dentro del contenedor
        born.feed(fork(700, 701))                     # su hijo en el pid del host (nsenter forks)
        born.feed(fork(701, 702))                     # el nieto del doble fork
        born.feed(exit_(701))                         # el intermedio muere al instante
        born.feed(exit_(700))
        self.t.add(702, "/tmp/.x/payload")            # adoptado por el init del host, fuera del cgroup

    def test_the_double_forked_orphan_keeps_its_birth_container(self):
        self._escape()
        self.assertEqual(born.box_of(702), BOX)
        got = ctrescape.lineage_escapes(self.t.root)
        self.assertEqual([(o["pid"], o["escaped"], o["drift"]) for o in got], [(702, "lineage_born", True)])

    def test_the_sweep_reports_it_as_a_critical_escape(self):
        self._escape()
        found, _learn = ctrescape.sweep(False, {}, proc=self.t.root, procs=[], peers={}, moved=[])
        esc = [f for f in found if f["kind"] == "container_escape"]
        self.assertEqual(len(esc), 1, found)
        self.assertEqual((esc[0]["sev"], esc[0]["target"]["escaped"], esc[0]["target"]["pids"]),
                         ("crit", "lineage_born", [702]))

    def test_inside_its_namespaces_it_is_just_a_container_process(self):
        born.mark_box(800, BOX)
        born.feed(fork(800, 801))
        self.t.add(801, "/usr/bin/node", pidns="pid:[4026532300]", mntns="mnt:[4026532301]", cgroup=CTR_CG)
        self.assertEqual(ctrescape.lineage_escapes(self.t.root), [])

    def test_a_driver_that_enters_the_host_mounts_from_its_cgroup_is_high_not_frozen(self):
        born.mark_box(900, BOX)
        born.feed(fork(900, 901))
        self.t.add(901, "/usr/bin/mount", cgroup=CTR_CG)   # nsenter -t 1 -m de un CSI, sigue en su cgroup
        (o,) = ctrescape.lineage_escapes(self.t.root)
        self.assertFalse(o["drift"])

    def test_host_processes_have_no_birth_container(self):
        born.feed(fork(1, 1000))
        self.t.add(1000, "/usr/sbin/cron")
        self.assertEqual(ctrescape.lineage_escapes(self.t.root), [])

    def test_a_reused_pid_does_not_inherit_it(self):
        born.mark_box(1100, BOX)
        born.feed(exit_(1100))
        born.feed(fork(1, 1100))   # el número se reutiliza en el host
        self.assertIsNone(born.box_of(1100))


class IdentityAndFallback(unittest.TestCase):
    """Revisión #12: la marca va con su proceso (pid e inicio), sobrevive a avisos perdidos, se siembra desde el barrido,
    es solo el respaldo del linaje del núcleo (L1-9) y los candidatos se cuentan una vez por (pid, inicio)."""

    def setUp(self):
        born._alive.clear()
        self.addCleanup(born._alive.clear)
        self.t = Tree(self)
        self.t.add(1, "/usr/lib/systemd/systemd")
        for name, value in (("PROC", self.t.root), ("_boot_offset_ns", lambda: 0)):
            old = getattr(born, name)
            setattr(born, name, value)
            self.addCleanup(setattr, born, name, old)
        ctrescape._kernel_lineage.update(at=-1e9, on=False)
        self.addCleanup(ctrescape._kernel_lineage.update, at=-1e9, on=False)
        ctrescape._events.clear()
        self.addCleanup(ctrescape._events.clear)

    def _escape(self, parent=1200, child=1202):
        self.t.add(parent, "/usr/bin/nsenter", pidns="pid:[4026532300]", mntns="mnt:[4026532301]", cgroup=CTR_CG)
        born.mark_box(parent, BOX)   # inicio leído de su /proc: 100 + pid
        born.feed(fork(parent, child, born_ns(child)))
        self.t.add(child, "/tmp/.x/payload")

    def test_a_mark_is_for_that_process_only(self):
        born.mark_box(1250, BOX, start=7)   # otro proceso que tuvo el número 1250
        self.t.add(1250, "/usr/sbin/cron")   # el de hoy empezó en 1350
        self.assertEqual(ctrescape.lineage_escapes(self.t.root), [])

    def test_lost_kernel_events_keep_marks_that_can_be_checked(self):
        self._escape()
        born.lost()
        self.assertEqual([o["pid"] for o in ctrescape.lineage_escapes(self.t.root)], [1202])
        # y la de un número que se reutilizó mientras se perdían los avisos, no
        self._escape(1300, 1302)
        born.lost()
        shutil.rmtree(os.path.join(self.t.root, "1302"))
        self.t.add(1302, "/usr/sbin/cron")
        with open(os.path.join(self.t.root, "1302", "stat"), "w") as f:
            f.write("1302 (cron) S 1 1302 1302 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 99999 0 0\n")
        self.assertEqual([o["pid"] for o in ctrescape.lineage_escapes(self.t.root)], [1202])
        self.assertIsNone(born.box_of(1302))
        self.assertEqual(born.candidates(exists=lambda pid: False), {})   # lo por comprobar no es «escondido»

    def test_a_stale_parent_is_checked_before_its_children_inherit(self):
        self.t.add(1400, "/bin/sh", cgroup=CTR_CG)
        born.mark_box(1400, BOX)
        born.lost()
        with open(os.path.join(self.t.root, "1400", "stat"), "w") as f:   # el número es ya de otro
            f.write("1400 (sh) S 1 1400 1400 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 88888 0 0\n")
        born.feed(fork(1400, 1401, born_ns(1401)))
        self.assertIsNone(born.box_of(1401))

    def test_the_sweep_seeds_what_is_in_a_container_today(self):
        # un exec que el tope por segundo no miró: el barrido lo siembra y sus hijos heredan
        self.t.add(1500, "/bin/sh", pidns="pid:[4026532300]", mntns="mnt:[4026532301]", cgroup=CTR_CG)
        procs = [{"pid": 1500, "exe": "/bin/sh", "box": {"id": BOX}, "image": "x", "start": 1600, "drift": False}]
        ctrescape.sweep(False, {}, proc=self.t.root, procs=procs, peers={}, moved=[])
        self.assertEqual(born.box_of(1500), BOX)
        born.feed(fork(1500, 1501, born_ns(1501)))
        self.t.add(1501, "/tmp/.x/payload")
        found, _ = ctrescape.sweep(False, {}, proc=self.t.root, procs=procs, peers={}, moved=[])
        self.assertEqual([f["target"]["pids"] for f in found if f["kind"] == "container_escape"], [[1501]])

    def test_with_the_kernel_lineage_this_one_steps_aside(self):
        self._escape()
        ctrescape._kernel_lineage.update(at=1e18, on=True)
        found, _ = ctrescape.sweep(False, {}, proc=self.t.root, procs=[], peers={}, moved=[])
        self.assertEqual([f for f in found if f["kind"] == "container_escape"], [])

    def test_one_process_seen_twice_is_one_candidate(self):
        self._escape()
        # el mismo proceso, ya apuntado por otra vía con otro nombre de contenedor (el del linaje del núcleo)
        ctrescape._events.append({"pid": 1202, "exe": "/tmp/.x/payload", "box": {"id": "cgroup-4242"},
                                  "escaped": "lineage_born", "tool": False, "start": 1302, "at": 0})
        found, _ = ctrescape.sweep(False, {}, proc=self.t.root, procs=[], peers={}, moved=[])
        esc = [f for f in found if f["kind"] == "container_escape"]
        self.assertEqual(len(esc), 1, found)
        self.assertEqual((esc[0]["sev"], esc[0]["target"]["container"]["id"]), ("crit", BOX))


if __name__ == "__main__":
    unittest.main()
