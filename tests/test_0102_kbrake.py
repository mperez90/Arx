"""rc8 · el freno en el núcleo (3c): lo que el gate paró por ransomware no escribe un byte más, aunque lo reanuden.
Aquí se comprueba el ensamblado y la lógica de congelar, renovar y soltar con mapas falsos; en un núcleo de verdad,
lab/kbrake-lab.sh (Debian 13 y Rocky 9: el LSM bpf viene activo).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, kbrake  # noqa: E402

OFF = {"hooks": {k: i + 100 for i, k in enumerate(kbrake.HOOKS)}, "f_mode": 20, "mmap_prot": 2, "mmap_flags": 3,
       "perm_mask": 1}


def decode(prog: bytes) -> list[tuple]:
    return [struct.unpack_from("<BBhi", prog, i) for i in range(0, len(prog), 8)]


class Assembly(unittest.TestCase):
    def test_every_hook_assembles_with_jumps_inside_the_program(self):
        for hook in kbrake.HOOKS:
            insns = decode(kbrake.program(hook, OFF, 3, 4, 5, 6))
            n = len(insns)
            for i, (code, _regs, off, _imm) in enumerate(insns):
                if code & 0x07 == 0x05 and code not in (0x85, 0x95):   # saltos (no call, no exit)
                    self.assertTrue(0 <= i + 1 + off < n, (hook, i, off))
            self.assertEqual(insns[-1][0], 0x95)                       # termina en exit
            self.assertLess(n, 80)

    def test_reads_do_not_touch_the_maps(self):
        """file_permission sin MAY_WRITE y file_open sin FMODE_WRITE salen antes de la primera consulta."""
        for hook, field in (("permission", 8), ("open", 0)):
            insns = decode(kbrake.program(hook, OFF, 3, 4, 5, 6))
            first_call = next(i for i, x in enumerate(insns) if x[0] == 0x85)
            jeq = next(i for i, x in enumerate(insns) if x[0] == 0x15)
            self.assertLess(jeq, first_call)
            self.assertEqual(insns[0][2], field)     # el argumento que se lee: la máscara, o el fichero

    def test_the_mmap_filter_follows_the_kernels_argument_order(self):
        insns = decode(kbrake.program("mmap", {**OFF, "mmap_prot": 1, "mmap_flags": 2}, 3, 4, 5, 6))
        loads = [x[2] for x in insns if x[0] == 0x79 and (x[1] >> 4) == 1]   # ldx_dw desde ctx (r1)
        self.assertEqual(loads[:3], [0, 8, 16])

    def test_it_denies_with_eperm_and_allows_with_zero(self):
        insns = decode(kbrake.program("unlink", OFF, 3, 4, 5, 6))
        movs = [x[3] for x in insns if x[0] == 0xB7 and (x[1] & 0x0F) == 0]
        self.assertIn(-1, movs)
        self.assertIn(0, movs)


class FakeMaps:
    def __init__(self):
        self.maps = {}
        self.fd = 10

    def create(self, key_size, value_size, max_entries, name, kind=1):
        self.fd += 1
        self.maps[self.fd] = {"name": name, "kind": kind, "items": {}}
        return self.fd

    def update(self, fd, key, value):
        self.maps[fd]["items"][key] = value

    def delete(self, fd, key):
        return self.maps[fd]["items"].pop(key, None) is not None

    def by_name(self, name):
        return next(m["items"] for m in self.maps.values() if m["name"] == name)


class BrakeLogic(unittest.TestCase):
    def setUp(self):
        self.m = FakeMaps()
        patches = [mock.patch.object(bpflsm, "map_create", self.m.create),
                   mock.patch.object(bpflsm, "map_update", self.m.update),
                   mock.patch.object(bpflsm, "map_delete", self.m.delete),
                   mock.patch.object(bpflsm, "prog_load", lambda insns, btf_id, name=b"": (99, "")),
                   mock.patch.object(bpflsm, "attach", lambda fd: 98),
                   mock.patch.object(kbrake, "offsets", lambda btf: OFF),
                   mock.patch.object(bpflsm, "BTF", lambda data: None),
                   mock.patch("builtins.open", mock.mock_open(read_data=b"")),
                   mock.patch.object(kbrake.os, "close", lambda fd: None)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.k = kbrake.Brake("/sys/kernel/btf/vmlinux")
        self.addCleanup(self.k.close)

    def armed(self):
        return struct.unpack("<Q", self.m.by_name(b"arx_brk_armed")[struct.pack("<I", 0)])[0]

    def test_all_hooks_are_loaded(self):
        self.assertEqual(sorted(self.k.hooks), sorted(kbrake.HOOKS))

    def test_the_hot_hook_is_hooked_only_while_someone_is_frozen(self):
        self.assertEqual(sorted(self.k.links), sorted(set(kbrake.HOOKS) - set(kbrake.ON_DEMAND)))
        self.k.freeze(4242)
        for _ in range(100):
            if self.k.engaged:
                break
            __import__("time").sleep(0.01)
        self.assertTrue(self.k.engaged)
        self.k.thaw(4242)
        with mock.patch.object(kbrake, "IDLE_DETACH_S", 0):
            self.k.idle_since = 0
            self.k.wake.set()
            for _ in range(100):
                if "permission" not in self.k.links:
                    break
                __import__("time").sleep(0.01)
        self.assertNotIn("permission", self.k.links)

    def test_freeze_arms_and_thaw_disarms(self):
        self.assertTrue(self.k.freeze(4242, "123", cgroup=777))
        self.assertIn(struct.pack("<I", 4242), self.m.by_name(b"arx_brk_tgid"))
        self.assertIn(struct.pack("<Q", 777), self.m.by_name(b"arx_brk_cg"))
        self.assertEqual(self.armed(), 2)
        self.k.thaw(4242)
        self.assertEqual(self.m.by_name(b"arx_brk_tgid"), {})
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})
        self.assertEqual(self.armed(), 0)

    def test_never_init_itself_or_the_root_cgroup(self):
        self.assertFalse(self.k.freeze(1))
        self.assertFalse(self.k.freeze(os.getpid()))
        self.assertTrue(self.k.freeze(4243, cgroup=1))
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})

    def test_a_shared_session_cgroup_stays_frozen_while_one_of_its_processes_does(self):
        self.k.freeze(10, cgroup=55)
        self.k.freeze(11, cgroup=55)
        self.k.thaw(10)
        self.assertIn(struct.pack("<Q", 55), self.m.by_name(b"arx_brk_cg"))

    def test_a_session_stays_braked_after_its_first_process_dies(self):
        """El padre de un cifrador que lanza un proceso por fichero sigue en la sesión: no se suelta al morir el hijo."""
        self.k.freeze(30, "a", cgroup=900, cg_path="user.slice/user-0.slice/session-9.scope")
        self.k.refresh(lambda pid, start: False, cg_alive=lambda path: True)
        self.assertNotIn(30, self.k.frozen)
        self.assertIn(struct.pack("<Q", 900), self.m.by_name(b"arx_brk_cg"))
        self.k.refresh(lambda pid, start: False, cg_alive=lambda path: False)   # la sesión ya no tiene procesos
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})

    def test_releasing_it_lets_its_session_go_even_if_it_died(self):
        self.k.freeze(31, "a", cgroup=901, cg_path="x/session-10.scope")
        self.k.refresh(lambda pid, start: False, cg_alive=lambda path: True)
        self.k.thaw(31, released=True)
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})

    def test_refresh_lets_go_of_the_dead_and_renews_the_rest(self):
        self.k.freeze(20, "a")
        self.k.freeze(21, "b")
        self.k.frozen[21]["until"] = 0              # a punto de caducar
        gone = self.k.refresh(lambda pid, start: pid != 20)
        self.assertEqual(gone, [20])
        until = struct.unpack("<Q", self.m.by_name(b"arx_brk_tgid")[struct.pack("<I", 21)])[0]
        self.assertGreater(until, kbrake._now_ns())


class GateIntegration(unittest.TestCase):
    """El gate frena en el núcleo lo que para, y suelta lo que Arx reanuda."""

    def setUp(self):
        import shutil
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        old = os.environ.get("ARX_STATE_DIR")
        os.environ["ARX_STATE_DIR"] = self.tmp
        self.addCleanup(lambda: os.environ.__setitem__("ARX_STATE_DIR", old) if old else
                        os.environ.pop("ARX_STATE_DIR", None))
        from arx.modules import gate
        self.gate = gate
        self.g = gate.Gate.__new__(gate.Gate)
        self.g.cfg = {}
        self.g.counts = __import__("collections").Counter()
        self.frozen, self.thawed = [], []
        test = self

        class FakeBrake:
            frozen: dict = {}

            def freeze(self, pid, start=None, cgroup=None, cg_path=None):
                test.frozen.append((pid, cgroup))
                self.frozen[pid] = {"start": start}
                return True

            def thaw(self, pid):
                test.thawed.append(pid)
                self.frozen.pop(pid, None)

            def refresh(self, alive):
                return []

            def denied(self):
                return 3

            def follow(self, pid, cg):
                pass
        self.g.brake = FakeBrake()
        self.g.brake_thawed_at = 0.0
        self.g.brake_denied = 0
        self.g.queue = __import__("collections").deque()
        self.g.written = __import__("threading").Event()

    def test_a_stopped_session_process_is_braked_with_its_session(self):
        with mock.patch.object(self.gate, "_sigstop", return_value=True), \
                mock.patch.object(self.gate, "who", lambda pid: {"cgroup": "user.slice/user-1001.slice/session-7.scope"}), \
                mock.patch.object(self.gate, "_start_of", lambda pid: 99), \
                mock.patch.object(bpflsm, "cgroup_id", lambda path: 4711):
            self.assertTrue(self.g._halt(4242))
        self.assertEqual(self.frozen, [(4242, 4711)])

    def test_a_service_is_braked_alone_never_its_whole_unit(self):
        with mock.patch.object(self.gate, "_sigstop", return_value=True), \
                mock.patch.object(self.gate, "who", lambda pid: {"cgroup": "system.slice/smbd.service"}), \
                mock.patch.object(self.gate, "_start_of", lambda pid: 99):
            self.g._halt(4243)
        self.assertEqual(self.frozen, [(4243, None)])

    def test_nothing_is_braked_in_observe_only(self):
        self.g.cfg = {"observe_only": True}
        self.assertFalse(self.g._halt(4244))
        self.assertEqual(self.frozen, [])

    def test_what_arx_resumes_is_let_go(self):
        self.g.brake.frozen[4245] = {"start": 1}
        kbrake.request_thaw([4245])
        with mock.patch.object(self.gate.os.path, "exists", lambda p: True):
            self.g.brake_poll()
        self.assertEqual(self.thawed, [4245])
        self.assertEqual(self.g.brake_denied, 3)
        self.assertEqual(self.g.queue[-1]["action"], "brake_denied")

    def test_reading_a_bait_resumes_and_unbrakes(self):
        with mock.patch.object(self.gate, "_sigcont", lambda pid: None):
            self.g._unhalt(4246)
        self.assertEqual(self.thawed, [4246])

    def test_the_setting_turns_it_off(self):
        self.assertFalse(kbrake.settings({"ransomware": {"kernel_brake": "off"}})["enabled"])
        self.assertTrue(kbrake.settings({})["enabled"])


if __name__ == "__main__":
    unittest.main()
