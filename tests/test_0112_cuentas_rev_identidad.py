"""0.1.2 · pista «cuentas» · revisión, bloque 2 (S2): quién es el guardián y quién el gate.

Hasta ahora, «Arx» era todo pid que estuviera en el cgroup de arx.service o arx-gate.service. Root mete su pid en
`arx.service/cgroup.procs` (o en un subgrupo que crea, o con un ExecReload en un drop-in) y en 2 s pasa por el guardián:
el núcleo le deja trazar al gate (pases, secretos, la foto) y el gate le adopta config/mode/pause sin pase.
Ahora: el MainPID que da systemd, con el ejecutable y los argumentos de Arx, y su descendencia por ppid.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, selfprotect  # noqa: E402

GUARD_ARGV = ["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "guard", "--enforce"]
GATE_ARGV = ["/usr/bin/python3.12", "/usr/bin/arx", "gate", "run"]


class FakeProcs:
    """/proc y systemd de mentira: pid → (ppid, comienzo, exe, argv); MainPID por unidad; miembros del cgroup."""

    def __init__(self):
        self.procs = {1: (0, 1, "/usr/lib/systemd/systemd", ["/sbin/init"])}
        self.main = {}
        self.members = {}

    def add(self, pid, ppid, exe="/usr/bin/python3.12", argv=GUARD_ARGV, start=None):
        self.procs[pid] = (ppid, start or pid * 10, exe, argv)

    def patches(self):
        def stat(pid):
            p = self.procs.get(pid)
            return (p[0], p[1]) if p else None

        def ident(pid):
            p = self.procs.get(pid)
            return (p[2], p[3]) if p else None
        return (mock.patch.object(selfprotect, "_stat", stat), mock.patch.object(selfprotect, "_exe_argv", ident),
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: self.main.get(unit)),
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit, root=None: list(self.members.get(unit, []))))


class _Base(unittest.TestCase):
    def setUp(self):
        selfprotect._main_cache.clear()
        self.addCleanup(selfprotect._main_cache.clear)
        self.f = FakeProcs()
        self.f.add(500, 1)                                    # el guardián: lo arrancó systemd
        self.f.add(501, 500, exe="/usr/sbin/nft", argv=["nft", "-j", "list", "ruleset"])   # algo que lanza
        self.f.add(600, 1, argv=GATE_ARGV)                    # el gate
        self.f.main = {"arx.service": 500, "arx-gate.service": 600}
        self.f.members = {"arx.service": [500, 501], "arx-gate.service": [600]}
        for p in self.f.patches():
            p.start()
            self.addCleanup(p.stop)


class TheServiceIsItsMainPidAndItsChildren(_Base):
    def test_the_guardian_and_what_it_launched(self):
        self.assertEqual(sorted(selfprotect._procs_of("arx.service")), [500, 501])
        self.assertEqual(selfprotect._procs_of("arx-gate.service"), [600])

    def test_a_pid_root_writes_into_cgroup_procs_is_not_arx(self):
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.f.members["arx.service"].append(777)
        self.assertNotIn(777, selfprotect._procs_of("arx.service"))
        self.assertNotIn(777, selfprotect.arx_procs())

    def test_nor_a_daemonized_one_whose_parent_is_pid_1(self):
        self.f.add(778, 1, argv=GUARD_ARGV)                   # se hace hijo de init y copia hasta los argumentos
        self.f.members["arx.service"].append(778)
        self.assertNotIn(778, selfprotect._procs_of("arx.service"))

    def test_nor_an_exec_reload_from_a_drop_in(self):
        self.f.add(779, 1, exe="/usr/bin/bash", argv=["/bin/sh", "-c", "sleep 600"])
        self.f.members["arx.service"].append(779)
        self.assertEqual(sorted(selfprotect._procs_of("arx.service")), [500, 501])

    def test_a_main_pid_that_is_not_arx_is_nobody(self):
        """Un drop-in con otro ExecStart: el MainPID es de root, no de Arx."""
        self.f.add(500, 1, exe="/usr/bin/bash", argv=["/bin/bash", "-c", "nc -l 4444"])
        selfprotect._main_cache.clear()
        self.assertEqual(selfprotect._procs_of("arx.service"), [])

    def test_a_recycled_main_pid_is_noticed(self):
        self.assertEqual(sorted(selfprotect._procs_of("arx.service")), [500, 501])
        self.f.add(500, 1, argv=GUARD_ARGV, start=99999)    # murió y otro proceso tomó su número
        self.f.main["arx.service"] = None
        self.assertEqual(selfprotect._procs_of("arx.service"), [])

    def test_systemd_is_asked_only_when_the_main_pid_changes(self):
        calls = []
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: calls.append(unit) or self.f.main.get(unit)):
            for _ in range(5):
                selfprotect._procs_of("arx.service")
        self.assertEqual(calls, ["arx.service"])


class TheGateTrustsOnlyTheRealGuardian(_Base):
    def test_config_written_by_a_cgroup_intruder_is_not_adopted(self):
        """La PoC de S2: con el pid en el cgroup del servicio, el gate adoptaba config/mode sin pase."""
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.f.members["arx.service"].append(777)
        self.assertFalse(selfprotect.is_service(777))
        self.assertTrue(selfprotect.is_service(500))
        self.assertTrue(selfprotect.is_service(501))


class TheKernelGuardsCgroupProcs(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for unit in ("arx.service", "arx-gate.service"):
            os.makedirs(os.path.join(self.root, unit))
            for name in ("cgroup.kill", "cgroup.freeze", "cgroup.procs", "cgroup.threads"):
                open(os.path.join(self.root, unit, name), "w").close()

    def test_procs_and_threads_are_protected_and_only_systemd_writes_them(self):
        files = selfprotect._arx_cgfiles(self.root)
        roles = {}
        for unit in ("arx.service", "arx-gate.service"):
            for name in ("cgroup.procs", "cgroup.threads"):
                roles[name] = files[os.stat(os.path.join(self.root, unit, name)).st_ino]
        self.assertEqual(set(roles.values()), {bpflsm.ROLE_PROCS})

    def test_the_program_lets_pid_1_write_them(self):
        code = bpflsm.cgfile_program({"f_mode": 1, "f_inode": 2, "i_sb": 3, "i_ino": 4, "s_magic": 5}, 3, 4, 5, 6)
        imms = {struct.unpack_from("<i", code, i + 4)[0] for i in range(0, len(code), 8) if code[i] == 0x15}
        self.assertIn(bpflsm.ROLE_PROCS, imms)
        n = len(code) // 8
        for i in range(n):
            op = code[8 * i]
            if op & 0x07 == 0x05 and op not in (0x85, 0x95):
                rel = struct.unpack_from("<h", code, 8 * i + 2)[0]
                self.assertTrue(0 <= i + 1 + rel < n)


class ForeignDropIns(unittest.TestCase):
    def test_an_exec_reload_drop_in_is_told(self):
        from arx.modules import service
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        dropins = os.path.join(d, "arx.service.d")
        os.makedirs(dropins)
        with open(os.path.join(dropins, "override.conf"), "w") as f:
            f.write("[Service]\nExecReload=/bin/sh -c 'echo $$ > /sys/fs/cgroup/system.slice/arx.service/cgroup.procs'\n")
        with mock.patch.object(service, "_runs_from_package", lambda: False), \
                mock.patch.object(service.config, "read_json", lambda *a, **k: {}):
            f = service.self_check(dropin_dirs=(dropins,))
        self.assertTrue(any("override.conf" in x["detail"] for x in f))


if __name__ == "__main__":
    unittest.main()
