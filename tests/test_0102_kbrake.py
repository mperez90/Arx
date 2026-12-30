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
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

OFF = {"hooks": {k: i + 100 for i, k in enumerate(kbrake.HOOKS)}, "f_mode": 20, "mmap_prot": 2, "mmap_flags": 3,
       "perm_mask": 1, "arg": {"permission": 0, "open": 0, "ftruncate": 0, "mmap": 0, "unlink": 1, "rename": 1,
                               "truncate": 0},
       "f_inode": 32, "i_mode": 0, "d_inode": 48, "p_dentry": 8, "real_parent": 1400, "tgid": 1300,
       "start_boottime": 1600, "group_leader": 1700}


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
            self.assertLess(n, 120)

    def test_reads_and_non_regular_files_do_not_touch_the_maps(self):
        """file_permission sin MAY_WRITE, file_open sin FMODE_WRITE y lo que no es un fichero regular (un pipe, un
        socket, un terminal) salen antes de la primera consulta a un mapa."""
        for hook in kbrake.HOOKS:
            insns = decode(kbrake.program(hook, OFF, 3, 4, 5, 6))
            first_call = next(i for i, x in enumerate(insns) if x[0] == 0x85)
            mode = [i for i, x in enumerate(insns) if x[0] == 0x15 and x[3] == kbrake.S_IFREG]   # jeq S_IFREG
            self.assertTrue(mode and mode[0] < first_call, hook)
            self.assertTrue(any(x[0] == 0x69 for x in insns[:first_call]), hook)              # ldx_h i_mode

    def test_the_mmap_filter_follows_the_kernels_argument_order(self):
        insns = decode(kbrake.program("mmap", {**OFF, "mmap_prot": 1, "mmap_flags": 2}, 3, 4, 5, 6))
        loads = [x[2] for x in insns if x[0] == 0x79 and (x[1] >> 4) == 6]   # ldx_dw desde ctx (r6)
        self.assertEqual(loads[:3], [0, 8, 16])

    def test_the_children_of_a_braked_process_are_braked_only_if_born_after(self):
        insns = decode(kbrake.program("permission", OFF, 3, 4, 5, 6))
        self.assertIn(kbrake.HELPER_CURRENT_TASK_BTF, [x[3] for x in insns if x[0] == 0x85])
        loads = [x[2] for x in insns if x[0] == 0x79]
        self.assertIn(OFF["real_parent"], loads)
        self.assertEqual(loads.count(OFF["start_boottime"]), 2)      # hijos y cgroup: nacidos después del freno
        self.assertIn(bpflsm.HELPER_UID_GID, [x[3] for x in insns if x[0] == 0x85])   # el cgroup, solo su cuenta

    def test_birth_is_the_process_not_the_thread(self):
        insns = decode(kbrake.program("permission", OFF, 3, 4, 5, 6))
        loads = [x[2] for x in insns if x[0] == 0x79]
        self.assertEqual(loads.count(OFF["group_leader"]), 2)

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

    def items(self, fd, key_size, value_size, limit=4096):
        return dict(self.maps[fd]["items"])


class BrakeLogic(unittest.TestCase):
    def setUp(self):
        self.m = FakeMaps()
        patches = [mock.patch.object(bpflsm, "map_create", self.m.create),
                   mock.patch.object(bpflsm, "map_update", self.m.update),
                   mock.patch.object(bpflsm, "map_delete", self.m.delete),
                   mock.patch.object(bpflsm, "map_items", self.m.items),
                   mock.patch.object(bpflsm, "prog_load", lambda insns, btf_id, name=b"": (99, "")),
                   mock.patch.object(bpflsm, "attach", lambda fd: 98),
                   mock.patch.object(kbrake, "offsets", lambda btf: OFF),
                   mock.patch.object(bpflsm, "BTF", lambda data: None),
                   mock.patch("builtins.open", mock.mock_open(read_data=b"")),
                   # solo los descriptores de mentira (mapas 11+, programa 99, enlace 98): cerrar uno de verdad
                   # (0.1.2: el fsync del directorio tras escribir estado abre uno) no se puede tragar
                   mock.patch.object(kbrake.os, "close", self._fake_close)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.k = kbrake.Brake("/sys/kernel/btf/vmlinux")
        self.addCleanup(self.k.close)

    _real_close = staticmethod(os.close)

    def _fake_close(self, fd):
        if fd in self.m.maps or fd in (98, 99):
            return None
        return self._real_close(fd)

    def armed(self):
        return struct.unpack("<Q", self.m.by_name(b"arx_brk_armed")[struct.pack("<I", 0)])[0]

    def test_what_the_gate_before_stopped_goes_on_until_its_time(self):
        now, sec = 100 * 10 ** 9, 10 ** 9
        old, groups = self.m.create(4, 16, 9, b"old"), self.m.create(8, 24, 9, b"oldcg")
        for pid, until, since in ((501, 160, 90), (502, 99, 50), (503, 160, 90), (504, 160, 90)):
            self.m.update(old, struct.pack("<I", pid), struct.pack("<QQ", until * sec, since * sec))
        self.m.update(groups, struct.pack("<Q", 71), struct.pack("<QQI4x", 150 * sec, 90 * sec, 33))
        self.m.update(groups, struct.pack("<Q", 72), struct.pack("<QQI4x", 80 * sec, 60 * sec, 33))
        ticks = {501: 4000, 502: 4000, 503: 9500}      # 503: otro con su pid; 504 ya no está
        with mock.patch.object(kbrake, "_now_ns", lambda: now), mock.patch.object(kbrake, "_ticks", ticks.get), \
                mock.patch.object(kbrake, "_cgroup_of", lambda pid: (None, 0)):
            self.assertEqual(self.k.inherit(old, groups, parent=lambda pid: 0), 2)
        self.assertEqual(self.m.maps[self.k.tgid_fd]["items"],
                         {struct.pack("<I", 501): struct.pack("<QQ", 160 * sec, 90 * sec)})      # su plazo, sin renovar
        self.assertEqual(list(self.m.maps[self.k.cg_fd]["items"]), [struct.pack("<Q", 71)])
        self.assertGreaterEqual(self.armed(), 1)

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
        self.assertTrue(self.k.freeze(4242, "123", cgroup=777, anchor=4241, uid=1001))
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
        self.assertTrue(self.k.freeze(4243, cgroup=1, anchor=4242, uid=1001))
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})

    def test_without_a_launcher_only_the_process_is_braked(self):
        self.k.freeze(10, cgroup=55)            # su padre es una shell o sshd: la sesión de la persona sigue escribiendo
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})

    def test_the_cgroup_stays_braked_while_its_launcher_lives(self):
        """El padre de un cifrador que lanza un proceso por fichero sigue vivo: el cgroup sigue frenado aunque muera el
        hijo; cuando el lanzador muere, se suelta (la sesión de la persona vuelve a escribir)."""
        self.k.freeze(30, "a", cgroup=900, cg_path="user.slice/user-0.slice/session-9.scope", anchor=29, uid=0)
        self.k.refresh(lambda pid, start: False, cg_alive=lambda path: True, pid_alive=lambda p: p == 29)
        self.assertNotIn(30, self.k.frozen)
        self.assertIn(struct.pack("<Q", 900), self.m.by_name(b"arx_brk_cg"))
        self.k.refresh(lambda pid, start: False, cg_alive=lambda path: True, pid_alive=lambda p: False)
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})

    def test_releasing_it_lets_its_cgroup_go(self):
        self.k.freeze(31, "a", cgroup=901, cg_path="x/session-10.scope", anchor=29, uid=1001)
        self.k.thaw(31, released=True)
        self.assertEqual(self.m.by_name(b"arx_brk_cg"), {})

    def test_the_armed_count_changes_only_when_it_changes(self):
        """Sin cambios, refresh no toca el contador ni reinicia la cuenta para soltar el gancho caliente."""
        self.k.freeze(40)
        self.k.thaw(40)
        t = self.k.idle_since
        self.k.refresh(lambda pid, start: True)
        self.assertEqual(self.k.idle_since, t)

    def test_freezing_again_keeps_the_first_since(self):
        """El lanzador frenado otra vez (otro cebo): sus hijos de desde la primera vez siguen frenados."""
        self.k.freeze(50)
        first = self.k.frozen[50]["since"]
        self.k.freeze(50)
        self.assertEqual(self.k.frozen[50]["since"], first)
        until, since = struct.unpack("<QQ", self.m.by_name(b"arx_brk_tgid")[struct.pack("<I", 50)])
        self.assertEqual(since, first)

    def test_the_cgroup_value_carries_since_and_uid(self):
        self.k.freeze(60, cgroup=901, cg_path="user.slice/user-1001.slice/session-3.scope", anchor=59, uid=1001)
        until, since, uid = struct.unpack("<QQI4x", self.m.by_name(b"arx_brk_cg")[struct.pack("<Q", 901)])
        self.assertEqual((since, uid), (self.k.frozen[60]["since"], 1001))

    def test_denials_are_counted_per_writer(self):
        self.m.update(self.k.hits_fd, struct.pack("<I", 4242), struct.pack("<Q", 7))
        self.assertEqual(self.k.denied(), {4242: 7})
        self.assertEqual(self.k.denied(), {})

    def test_refresh_lets_go_of_the_dead_and_renews_the_rest(self):
        self.k.freeze(20, "a")
        self.k.freeze(21, "b")
        self.k.frozen[21]["until"] = 0              # a punto de caducar
        gone = self.k.refresh(lambda pid, start: pid != 20)
        self.assertEqual(gone, [20])
        until = struct.unpack("<QQ", self.m.by_name(b"arx_brk_tgid")[struct.pack("<I", 21)])[0]
        self.assertGreater(until, kbrake._now_ns())


@_fakeproc.isolated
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

            def freeze(self, pid, start=None, cgroup=None, cg_path=None, anchor=None, uid=None, root=None):
                test.frozen.append((pid, cgroup))
                self.frozen[pid] = {"start": start}
                return True

            frozen_cg: dict = {}

            def thaw(self, pid):
                test.thawed.append(pid)
                self.frozen.pop(pid, None)

            def refresh(self, alive):
                return []

            def denied(self):
                return {4245: 3}

            def follow(self, pid, cg, path=None):
                pass
        self.g.brake = FakeBrake()
        self.g.brake_thawed_at = 0.0
        self.g.brake_denied = 0
        self.g.queue = __import__("collections").deque()
        self.g.written = __import__("threading").Event()

    def test_a_launcher_that_is_not_a_shell_brakes_its_session(self):
        with mock.patch.object(self.gate, "_sigstop", return_value=True), \
                mock.patch.object(self.gate, "_real_uid", lambda pid: 1001), \
                mock.patch.object(self.gate, "who", lambda pid: {"cgroup": "user.slice/user-1001.slice/session-7.scope"}), \
                mock.patch.object(self.gate, "_start_of", lambda pid: 99), \
                mock.patch.object(self.gate, "_ppid", lambda pid: 4241), \
                mock.patch.object(self.gate, "_comm", lambda pid: "python3"), \
                mock.patch.object(bpflsm, "cgroup_id", lambda path: 4711):
            self.assertTrue(self.g._halt(4242))
        self.assertEqual(self.frozen, [(4242, 4711)])

    def test_never_the_session_of_another_account(self):
        """Código de la cuenta 1001 corriendo en la sesión de root (un `su`): su sesión no se frena."""
        with mock.patch.object(self.gate, "_sigstop", return_value=True), \
                mock.patch.object(self.gate, "_real_uid", lambda pid: 1001), \
                mock.patch.object(self.gate, "who", lambda pid: {"cgroup": "user.slice/user-0.slice/session-5.scope"}), \
                mock.patch.object(self.gate, "_start_of", lambda pid: 99), \
                mock.patch.object(self.gate, "_ppid", lambda pid: 4241), \
                mock.patch.object(self.gate, "_comm", lambda pid: "python3"):
            self.g._halt(4242)
        self.assertEqual(self.frozen, [(4242, None)])

    def test_a_process_launched_from_a_shell_is_braked_alone(self):
        with mock.patch.object(self.gate, "_sigstop", return_value=True), \
                mock.patch.object(self.gate, "who", lambda pid: {"cgroup": "user.slice/user-1001.slice/session-7.scope"}), \
                mock.patch.object(self.gate, "_start_of", lambda pid: 99), \
                mock.patch.object(self.gate, "_ppid", lambda pid: 4241), \
                mock.patch.object(self.gate, "_comm", lambda pid: "bash"):
            self.g._halt(4242)
        self.assertEqual(self.frozen, [(4242, None)])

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

    def test_what_arx_resumes_is_let_go_and_confirmed(self):
        self.g.brake.frozen[4245] = {"start": 1}
        __import__("arx.config", fromlist=["x"]).write_json(kbrake.frozen_path(), [4245])
        self.assertFalse(kbrake.request_thaw([4245], wait_s=0))   # frenado: sin confirmar aún
        self.assertTrue(kbrake.request_thaw([999], wait_s=0))     # no está frenado: no hay que esperar
        with mock.patch.object(self.gate.os.path, "exists", lambda p: True), \
                mock.patch.object(self.gate, "_descendants", lambda roots: []), \
                mock.patch.object(self.gate, "_proc_state", lambda pid: "S"):
            self.g.brake_poll()
        self.assertIn(4245, self.thawed)
        req = kbrake.pending_thaws(set())
        self.assertTrue(req and set(e["id"] for e in req) <= set(__import__("arx.config", fromlist=["x"]).read_json(
            kbrake.acked_path(), [])))
        self.assertEqual(self.g.brake_denied, 3)

    def test_an_alert_only_for_a_braked_process_someone_resumed(self):
        self.g.brake.frozen[4245] = {"start": 1}
        self.g.gate_stopped = {4245}
        for state, alerted in (("T", False), ("R", True)):
            self.g.queue.clear()
            with mock.patch.object(self.gate.os.path, "exists", lambda p: True), \
                    mock.patch.object(self.gate, "_descendants", lambda roots: []), \
                    mock.patch.object(self.gate, "_proc_state", lambda pid, s=state: s):
                self.g.brake_poll()
            self.assertEqual(any(e.get("action") == "brake_denied" for e in self.g.queue), alerted, state)

    def test_reading_a_bait_resumes_and_unbrakes(self):
        with mock.patch.object(self.gate, "_sigcont", lambda pid, birth=None: None):
            self.g._unhalt(4246)
        self.assertEqual(self.thawed, [4246])

    def test_born_after_rounds_in_favour_of_braking(self):
        tick = 10**9 // self.gate._CLK_TCK
        with mock.patch.object(self.gate, "_start_of", lambda pid: 1000):
            self.assertTrue(self.gate._born_after(1, 1000 * tick + tick // 2))   # en el mismo tick: frenar
            self.assertFalse(self.gate._born_after(1, 1002 * tick))

    def test_the_launcher_is_stopped_only_in_a_session_never_a_service(self):
        calls = []
        self.g._stop_spawner = lambda pid, uids, cg, skip_shells=False: calls.append(cg) or None
        for cg, expect in (("user.slice/user-1001.slice/session-4.scope", 1), ("system.slice/smbd.service", 0)):
            calls.clear()
            rec_cg = cg
            with mock.patch.object(self.gate, "who", lambda pid, c=rec_cg: {"cgroup": c}), \
                    mock.patch.object(self.gate, "open_intent", lambda pid: "write"), \
                    mock.patch.object(self.gate, "_halt", create=True), \
                    mock.patch.object(self.gate, "_bait_tampered", lambda efd, pid: None), \
                    mock.patch.object(self.gate, "_fd_path", lambda efd: "/srv/x/.!b.docx"), \
                    mock.patch.object(self.gate, "_start_of", lambda pid: 1), \
                    mock.patch("builtins.open", mock.mock_open(read_data="Uid:\t1001\t1001\t1001\t1001\n")), \
                    mock.patch.object(self.gate.os, "readlink", lambda p: "/usr/bin/python3"):
                self.g._halt = lambda pid: True
                self.g._respond = lambda efd, allow: None
                self.g.pending_since = 0.0
                self.g.counts = __import__("collections").Counter()
                self.g.handle_canary(3, 4242)
            self.assertEqual(len(calls), expect, cg)

    def test_the_setting_turns_it_off(self):
        self.assertFalse(kbrake.settings({"ransomware": {"kernel_brake": "off"}})["enabled"])
        self.assertTrue(kbrake.settings({})["enabled"])


class OutboundSweepServes(unittest.TestCase):
    """Solo un servicio de systemd con más de 10 min que escucha hace de una cuenta un servidor; un `nc -l` del bot (en
    su sesión o lanzado por cron) no la rebaja."""

    def proc(self, cgroup: str, age_s: int, listening: bool):
        import shutil
        import tempfile
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        uid = os.getuid()
        os.makedirs(f"{root}/net")
        line = f"   0: 00000000:7A69 00000000:0000 0A 00000000:00000000 00:00000000 00000000 {uid} 0 4242 1\n"
        with open(f"{root}/net/tcp", "w") as f:
            f.write("  sl  local_address ...\n" + (line if listening else ""))
        open(f"{root}/net/tcp6", "w").close()
        tick = os.sysconf("SC_CLK_TCK")
        with open(f"{root}/uptime", "w") as f:
            f.write("100000.0 1.0\n")
        os.makedirs(f"{root}/77/fd")
        with open(f"{root}/77/cgroup", "w") as f:
            f.write(f"0::/{cgroup}\n")
        start = int((100000 - age_s) * tick)
        with open(f"{root}/77/stat", "w") as f:
            f.write("77 (x) S " + " ".join(["0"] * 18) + f" {start} 0\n")
        os.symlink("socket:[4242]", f"{root}/77/fd/3")
        return root

    def test_a_long_running_service_listening_is_a_server(self):
        from arx.modules import netnew
        self.assertTrue(netnew._serves(os.getuid(), proc=self.proc("system.slice/gitea.service", 3600, True)))

    def test_a_listener_from_cron_or_just_opened_is_not(self):
        from arx.modules import netnew
        self.assertFalse(netnew._serves(os.getuid(), proc=self.proc("system.slice/cron.service", 3600, True)))
        self.assertFalse(netnew._serves(os.getuid(), proc=self.proc("system.slice/gitea.service", 30, True)))
        self.assertFalse(netnew._serves(os.getuid(), proc=self.proc("user.slice/user-1000.slice/session-2.scope",
                                                                    3600, True)))

    def test_a_container_process_makes_it_one(self):
        from arx.modules import netnew
        self.assertTrue(netnew._serves(os.getuid(), proc=self.proc("system.slice/docker-abc.scope", 5, False)))


class OutboundSweep(unittest.TestCase):
    """rc9: una cuenta que abre conexiones nuevas a muchas máquinas o puertos está explorando desde dentro."""

    def setUp(self):
        from arx.modules import netnew
        self.n = netnew
        self.saved = (dict(netnew._recent), dict(netnew._swept))
        netnew._recent.clear()
        netnew._first.clear()
        netnew._swept.clear()
        self.addCleanup(lambda: (netnew._recent.clear(), netnew._recent.update(self.saved[0]),
                                 netnew._swept.clear(), netnew._swept.update(self.saved[1])))

    def pw(self, shell):
        import types
        return mock.patch("pwd.getpwuid", lambda uid: types.SimpleNamespace(pw_name="test", pw_shell=shell))

    def test_many_machines_in_two_minutes_is_a_sweep(self):
        for i in range(20):
            self.n.remember(1013, f"10.20.0.{i}", 22, now=1000.0 + i)
        with self.pw("/bin/bash"), mock.patch.object(self.n, "_serves", lambda uid: False):
            out = self.n.sweeps(now=1030.0)
            self.assertEqual(len(out), 1)
            self.assertEqual((out[0]["kind"], out[0]["target"]["user"], out[0]["sev"]), ("outbound_sweep", "test", "high"))
            self.assertEqual(self.n.sweeps(now=1031.0), [])           # una vez por ventana

    def test_a_service_without_a_shell_or_root_is_never_reported(self):
        for i in range(20):
            self.n.remember(110, f"10.0.0.{i}", 9100, now=1000.0)
            self.n.remember(0, f"10.0.1.{i}", 443, now=1000.0)
        with self.pw("/usr/sbin/nologin"):
            self.assertEqual(self.n.sweeps(now=1010.0), [])

    def test_from_a_server_or_to_the_internet_it_is_only_weak(self):
        """Una aplicación que abre las URL que le da alguien de fuera (webhooks) no contiene a su cuenta."""
        for i in range(20):
            self.n.remember(1013, f"203.0.113.{i}", 22 + i, now=1000.0)
        with self.pw("/bin/bash"), mock.patch.object(self.n, "_serves", lambda uid: False):
            self.assertEqual(self.n.sweeps(now=1010.0)[0]["sev"], "med")
        self.n._swept.clear()
        for i in range(20):
            self.n.remember(1014, f"10.0.0.{i}", 22, now=1000.0)
        with self.pw("/bin/bash"), mock.patch.object(self.n, "_serves", lambda uid: True):
            self.assertEqual([f["sev"] for f in self.n.sweeps(now=1010.0) if f["target"]["uid"] == 1014], ["med"])

    def test_a_few_destinations_are_normal(self):
        for i in range(5):
            self.n.remember(1013, f"203.0.113.{i}", 443, now=1000.0)
        with self.pw("/bin/bash"):
            self.assertEqual(self.n.sweeps(now=1010.0), [])


if __name__ == "__main__":
    unittest.main()
