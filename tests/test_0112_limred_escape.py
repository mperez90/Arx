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

HOST_PID, HOST_MNT = "pid:[4026531836]", "mnt:[4026531840]"


def _cn(what: int, a: int, b: int, c: int = 0, d: int = 0) -> bytes:
    body = struct.pack("=I", born.CN_IDX_PROC) + b"\0" * 16 + struct.pack("=IIQ", what, 0, 0) + \
        struct.pack("=IIII", a, b, c, d)
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


def fork(parent: int, child: int) -> bytes:
    return _cn(born.PROC_EVENT_FORK, parent, parent, child, child)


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
        self.assertEqual([(o["pid"], o["escaped"], o["drift"]) for o in got], [(702, "lineage", True)])

    def test_the_sweep_reports_it_as_a_critical_escape(self):
        self._escape()
        found, _learn = ctrescape.sweep(False, {}, proc=self.t.root, procs=[], peers={}, moved=[])
        esc = [f for f in found if f["kind"] == "container_escape"]
        self.assertEqual(len(esc), 1, found)
        self.assertEqual((esc[0]["sev"], esc[0]["target"]["escaped"], esc[0]["target"]["pids"]),
                         ("crit", "lineage", [702]))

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


if __name__ == "__main__":
    unittest.main()
