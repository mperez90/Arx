"""0.0.9.1 · cada congelación, suspensión y muerte de `response` (y el congelado de `execwatch`) pasa por `procsig`: un pidfd
abierto ANTES de comprobar la identidad. Aquí, sitio por sitio: a quién se señala (con qué identidad), que una suspensión y
una muerte seguidas comparten descriptor, y que nada llega por `os.kill`.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"
from unittest import mock  # noqa: E402
# Que ninguna prueba de este módulo abra un pidfd de verdad sobre un pid inventado, solo mientras corren sus
# pruebas (setUpModule y tearDownModule): unittest importa todos los módulos antes de correr ninguno, y lo puesto
# aquí al importar se quedaba para las pruebas de los demás
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_PIDFD": "0"})

import re
import signal
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import procsig  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

REAL_BIRTH_OF = procsig.birth_of   # el de verdad, para la prueba que lee la tabla real de /proc

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")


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
    return d


class FakeProc:
    def __init__(self, world, pid, identity):
        self.world, self.pid, self.identity, self.closed, self.mode, self.reason = world, pid, identity, False, "pidfd", ""

    def send(self, sig):
        self.world.sent.append((self.pid, sig))
        return True

    def close(self):
        self.closed = True


class World:
    """Un `procsig.acquire` que apunta a quién se abre y con qué identidad, y qué señales salen por cada descriptor.

    También el nacimiento que /proc diría de cada pid (`births`; sin entrada, ilegible): los pids de estas pruebas son
    inventados, pero en el host que las corre pueden estar vivos. En el runner de la CI el 5151 era un proceso de verdad
    y su nacimiento real se colaba en lo que se señalaba y en el revert (intermitencia de ReverseShellOwner)."""

    def __init__(self, alive=()):
        self.alive, self.opened, self.sent, self.handles, self.births = set(alive), [], [], [], {}

    def birth_of(self, pid):
        return self.births.get(pid)

    def acquire(self, pid, birth=None, exe=None, uid=None):
        if self.alive and pid not in self.alive:
            return None
        identity = {k: v for k, v in (("birth", birth), ("exe", exe), ("uid", uid)) if v is not None}
        self.opened.append((pid, identity))
        h = FakeProc(self, pid, identity)
        self.handles.append(h)
        return h


class SiteCase(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx.modules import execwatch, response
        self.r, self.x = response, execwatch
        self.w = World()
        self.os_kill = []
        for obj, name, value in ((procsig, "acquire", self.w.acquire), (procsig, "birth_of", self.w.birth_of),
                                 (os, "kill", lambda pid, sig: self.os_kill.append((pid, sig)))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.assertEqual(self.os_kill, [], "una señal salió por os.kill y no por el pidfd")
        self.assertTrue(all(h.closed for h in self.w.handles), "un pidfd se quedó abierto")


class SuspendAndResume(SiteCase):

    def test_sigcont_of_a_block_goes_by_birth_when_it_has_one_and_by_executable_when_it_does_not(self):
        revert = {"tool": "sigstop", "exe": "/tmp/miner", "pids": [4242, 4343], "births": {"4242": 777}}
        out = self.r._apply_revert(revert)
        self.assertEqual(self.w.opened, [(4242, {"birth": 777}), (4343, {"exe": "/tmp/miner"})])
        self.assertEqual(self.w.sent, [(4242, signal.SIGCONT), (4343, signal.SIGCONT)])
        self.assertTrue(out.startswith("SIGCONT a 2 proceso"), out)

    def test_a_process_that_is_no_longer_the_one_gets_nothing_and_is_not_counted(self):
        self.w.alive = {4343}
        out = self.r._apply_revert({"tool": "sigstop", "exe": "/tmp/miner", "pids": [4242, 4343]})
        self.assertEqual(self.w.sent, [(4343, signal.SIGCONT)])
        self.assertTrue(out.startswith("SIGCONT a 1 proceso"), out)  # solo cuenta lo que recibió la señal

    def test_releasing_a_confinement_resumes_each_member_with_its_own_program(self):
        revert = {"tool": "confine", "exe": "/usr/bin/shell", "units": [], "scopes": [], "frozen_cgroups": [],
                  "stopped": [11, 12], "stopped_exes": {"12": "/usr/bin/child"}}
        with mock.patch.object(self.r, "_release_ssh_instances", lambda t: []), \
                mock.patch.object(self.r, "_unpin_ssh_live", lambda: None):
            out = self.r._release_confinement(revert)
        self.assertEqual(self.w.opened, [(11, {"exe": "/usr/bin/shell"}), (12, {"exe": "/usr/bin/child"})])
        self.assertEqual(self.w.sent, [(11, signal.SIGCONT), (12, signal.SIGCONT)])
        self.assertIn("pid 11", out)

    def test_a_malformed_stopped_list_signals_nobody(self):
        for bad in (1, 0, "7", None):
            with mock.patch.object(self.r, "_release_ssh_instances", lambda t: []):
                self.r._release_confinement({"tool": "confine", "exe": "/x/y", "units": [], "scopes": [],
                                             "stopped": [bad], "frozen_cgroups": []})
        self.assertEqual(self.w.sent, [])


class ContainAProcess(SiteCase):

    def common(self):
        for obj, name, value in ((self.r, "_cgroup_of", lambda pid: "system.slice/app.service"),
                                 (self.r, "_can_confine", lambda: False),
                                 (self.r, "register_block", lambda *a, **k: None),
                                 (self.x, "same_process", lambda pid, exe, start: True),
                                 (self.x, "freeze_family", lambda pid: [])):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_suspension_of_a_process_is_by_its_birth_even_if_it_changed_program(self):
        self.common()
        target = {"pid": 4242, "start": 900, "exe": "/usr/bin/new"}
        status, revert = self.r._contain_process(target, {"kind": "unexpected_exec", "detail": "x"})
        self.assertEqual(self.w.opened, [(4242, {"birth": 900})])
        self.assertEqual(self.w.sent, [(4242, signal.SIGSTOP)])
        self.assertEqual(revert["stopped"], [4242])

    def test_a_process_that_died_or_was_replaced_is_reported_not_contained(self):
        self.common()
        self.w.alive = {1}
        status, revert = self.r._contain_process({"pid": 4242, "start": 900, "exe": "/usr/bin/new"},
                                                 {"kind": "unexpected_exec", "detail": "x"})
        self.assertIsNone(revert)
        self.assertEqual(self.w.sent, [])

    def test_with_signs_of_harm_it_is_stopped_first_and_then_the_scope_is_frozen(self):
        self.common()
        target = {"pid": 4242, "start": 900, "exe": "/usr/bin/new"}
        self.r._contain_process(target, {"kind": "unexpected_exec", "detail": "x", "harm": ["miner"]})
        self.assertEqual(self.w.opened, [(4242, {"birth": 900})])
        self.assertEqual(self.w.sent, [(4242, signal.SIGSTOP)])  # una vez: lo que ya estaba parado no se vuelve a parar


class WholeAccountAndSessions(SiteCase):

    def test_stop_then_kill_use_the_same_descriptor_of_each_process(self):
        procs = [{"pid": 5001, "cmd": "bash", "birth": 111}, {"pid": 5002, "cmd": "sleep", "birth": 222}]
        with mock.patch.object(self.r, "_account_processes", side_effect=[procs, [], []]), \
                mock.patch.object(self.r.time, "sleep", lambda s: None):
            closed, alive = self.r._close_sessions(1001)
        self.assertEqual(self.w.opened, [(5001, {"birth": 111}), (5002, {"birth": 222})])  # uno por proceso: STOP y KILL lo comparten
        self.assertEqual(self.w.sent, [(5001, signal.SIGSTOP), (5002, signal.SIGSTOP),
                                       (5001, signal.SIGKILL), (5002, signal.SIGKILL)])
        self.assertEqual([p["pid"] for p in closed], [5001, 5002])

    def test_a_process_that_vanished_while_enumerating_is_not_signalled(self):
        procs = [{"pid": 5001, "cmd": "x", "birth": None}, {"pid": 5002, "cmd": "y", "birth": 222}]
        with mock.patch.object(self.r, "_account_processes", side_effect=[procs, [], []]), \
                mock.patch.object(self.r.time, "sleep", lambda s: None):
            self.r._close_sessions(1001)
        self.assertEqual([pid for pid, _ in self.w.opened], [5002])

    def test_a_process_that_was_replaced_before_it_could_be_opened_gets_nothing(self):
        self.w.alive = {5002}
        procs = [{"pid": 5001, "cmd": "x", "birth": 111}, {"pid": 5002, "cmd": "y", "birth": 222}]
        with mock.patch.object(self.r, "_account_processes", side_effect=[procs, [], []]), \
                mock.patch.object(self.r.time, "sleep", lambda s: None):
            self.r._close_sessions(1001)
        self.assertEqual({pid for pid, _ in self.w.sent}, {5002})

    def test_uids_below_one_thousand_are_never_touched(self):
        self.assertEqual(self.r._close_sessions(0), ([], []))
        self.assertEqual(self.w.opened, [])

    def test_the_arx_process_and_its_parent_are_spared(self):
        procs = [{"pid": os.getpid(), "cmd": "arx", "birth": 1}, {"pid": os.getppid(), "cmd": "sh", "birth": 2}]
        with mock.patch.object(self.r, "_account_processes", side_effect=[procs, [], []]), \
                mock.patch.object(self.r.time, "sleep", lambda s: None):
            self.r._close_sessions(1001)
        self.assertEqual(self.w.opened, [])

    def test_one_ssh_session_is_closed_with_the_births_of_the_pass_that_built_the_tree(self):
        def tree(roots, births=None):
            if births is not None:
                births.update({4100: 41, 4101: 42, 4102: 43})
            return {4100, 4101, 4102}
        import types
        with mock.patch("pwd.getpwnam", lambda n: types.SimpleNamespace(pw_uid=1001)), \
                mock.patch.object(self.r, "_ssh_session_pids", side_effect=[{4100}, set(), set()]), \
                mock.patch.object(self.r, "_tree", tree), mock.patch.object(self.r, "_proc_title", lambda pid: "x"), \
                mock.patch.object(self.r, "_pid_alive", lambda pid: False), \
                mock.patch.object(self.r.time, "sleep", lambda s: None):
            closed, alive = self.r._close_ssh_session("ana", "198.51.100.9")
        self.assertEqual(self.w.opened, [(4100, {"birth": 41}), (4101, {"birth": 42}), (4102, {"birth": 43})])
        self.assertEqual(self.w.sent[:3], [(4100, signal.SIGSTOP), (4101, signal.SIGSTOP), (4102, signal.SIGSTOP)])
        self.assertEqual(self.w.sent[3:], [(4100, signal.SIGKILL), (4101, signal.SIGKILL), (4102, signal.SIGKILL)])
        self.assertEqual(alive, [])

    def test_a_process_not_in_the_table_of_its_pass_is_not_signalled(self):
        """El árbol lo armó una pasada por /proc: lo que no estaba en ella ya no existía."""
        def tree(roots, births=None):
            births.update({4101: 42})
            return {4100, 4101}
        import types
        with mock.patch("pwd.getpwnam", lambda n: types.SimpleNamespace(pw_uid=1001)), \
                mock.patch.object(self.r, "_ssh_session_pids", side_effect=[{4100}, set(), set()]), \
                mock.patch.object(self.r, "_tree", tree), mock.patch.object(self.r, "_proc_title", lambda pid: "x"), \
                mock.patch.object(self.r, "_pid_alive", lambda pid: False), \
                mock.patch.object(self.r.time, "sleep", lambda s: None):
            self.r._close_ssh_session("ana", "198.51.100.9")
        self.assertEqual([pid for pid, _ in self.w.opened], [4101])


class TheTableOfProcesses(SiteCase):

    def test_the_births_come_from_the_same_pass_that_builds_the_tree(self):
        table = {1: (0, 10), 4100: (1, 41), 4101: (4100, 42), 4102: (4101, 43), 9000: (1, 90)}
        births = {}
        with mock.patch.object(self.r, "_proc_stat_map", lambda: table):
            tree = self.r._tree({4100}, births)
        self.assertEqual(tree, {4100, 4101, 4102})
        self.assertEqual(births, {pid: b for pid, (_, b) in table.items()})
        with mock.patch.object(self.r, "_proc_stat_map", lambda: table):
            self.assertEqual(self.r._tree({4100}), {4100, 4101, 4102})  # sin tabla de nacimientos: como antes

    @unittest.skipUnless(sys.platform == "linux", "lee /proc")
    def test_the_real_table_has_this_process_with_its_parent_and_birth(self):
        table = self.r._proc_stat_map()
        self.assertEqual(table[os.getpid()], (os.getppid(), REAL_BIRTH_OF(os.getpid())))
        self.assertEqual({pid: ppid for pid, (ppid, _) in table.items()}[os.getpid()], os.getppid())
        self.assertEqual(self.r._ppid_map()[os.getpid()], os.getppid())

    def test_the_account_processes_carry_the_birth_read_before_anything_else(self):
        import io
        files = {"/proc/4001/loginuid": io.StringIO("1001\n"), "/proc/4001/cmdline": io.BytesIO(b"bash\0-l\0")}
        real_open = open

        def fake_open(path, *a, **k):
            if path in files:
                return files[path]
            return real_open(path, *a, **k)
        with mock.patch.object(self.r.os, "listdir", lambda p: ["4001", "abc"]), \
                mock.patch.object(self.r, "_proc_uid", lambda pid: 1001), mock.patch.object(self.r, "_is_zombie", lambda pid: False), \
                mock.patch.object(procsig, "birth_of", lambda pid: 4242), mock.patch("builtins.open", fake_open):
            procs = self.r._account_processes(1001)
        self.assertEqual(procs, [{"pid": 4001, "cmd": "bash -l", "birth": 4242}])


def pids_with_births(table):
    """Un `_pids_for_exe` que, además de los pids, deja los nacimientos que leyó al enumerar."""
    def fake(exe, births=None):
        if births is not None:
            births.update({pid: b for pid, b in table.items() if b is not None})
        return list(table)
    return fake


@_fakeproc.isolated
class TheEnumerationAnchorsTheBirth(SiteCase):
    """Quien enumera por ejecutable (un intérprete: python, sh, nc, que otro proceso puede heredar) se queda con el nacimiento
    leído EN LA MISMA pasada, para que el respaldo sin pidfd no señale a otro programa igual que ocupó el número."""

    def fake_proc(self, procs, births_after=None):
        names = [str(p) for p in procs]
        reads = {}

        def birth_of(pid):
            reads[pid] = reads.get(pid, 0) + 1
            if births_after and pid in births_after and reads[pid] > 1:
                return births_after[pid]
            return procs[pid][1] if pid in procs else None
        return (mock.patch.object(self.r.os, "listdir", lambda p: names + ["self", "cpuinfo"]),
                mock.patch.object(self.r.os, "readlink", lambda p: procs[int(p.split("/")[2])][0]),
                mock.patch.object(procsig, "birth_of", birth_of))

    def test_the_births_come_with_the_pids_of_the_same_pass(self):
        procs = {4242: ("/usr/bin/python3 (deleted)", 11), 4343: ("/usr/bin/python3", 22), 5000: ("/usr/bin/sh", 33)}
        births = {}
        with self.fake_proc(procs)[0], self.fake_proc(procs)[1], self.fake_proc(procs)[2]:
            self.assertEqual(self.r._pids_for_exe("/usr/bin/python3", births), [4242, 4343])
        self.assertEqual(births, {4242: 11, 4343: 22})

    def test_without_asking_for_the_births_the_answer_is_the_same_list_as_always(self):
        procs = {4242: ("/usr/bin/python3", 11)}
        with self.fake_proc(procs)[0], self.fake_proc(procs)[1], self.fake_proc(procs)[2]:
            self.assertEqual(self.r._pids_for_exe("/usr/bin/python3"), [4242])

    def test_a_process_that_changed_while_it_was_read_is_not_in_the_list(self):
        """El nacimiento antes y después de leer su ejecutable no coincide: el número cambió de dueño a mitad."""
        procs = {4242: ("/usr/bin/python3", 11), 4343: ("/usr/bin/python3", 22)}
        births = {}
        mocks = self.fake_proc(procs, births_after={4242: 99})
        with mocks[0], mocks[1], mocks[2]:
            self.assertEqual(self.r._pids_for_exe("/usr/bin/python3", births), [4343])
        self.assertEqual(births, {4343: 22})

    def test_a_process_whose_birth_cannot_be_read_is_not_in_the_list(self):
        procs = {4242: ("/usr/bin/python3", None)}
        births = {}
        with self.fake_proc(procs)[0], self.fake_proc(procs)[1], self.fake_proc(procs)[2]:
            self.assertEqual(self.r._pids_for_exe("/usr/bin/python3", births), [])


@_fakeproc.isolated
class KillAndNewcomers(SiteCase):

    def test_killing_a_process_that_came_back_is_by_pidfd_and_its_executable(self):
        with mock.patch.object(self.r, "_pids_for_exe", pids_with_births({7001: 11, 7002: 22})), \
                mock.patch.object(self.r, "quarantine_file", lambda *a, **k: "/q/miner"):
            out = self.r._kill_and_quarantine({"target": {"exe": "/tmp/miner"}})
        self.assertEqual(self.w.opened, [(7001, {"exe": "/tmp/miner", "birth": 11}),
                                         (7002, {"exe": "/tmp/miner", "birth": 22})])
        self.assertEqual(self.w.sent, [(7001, signal.SIGSTOP), (7002, signal.SIGSTOP),
                                       (7001, signal.SIGKILL), (7002, signal.SIGKILL)])   # todos parados, y después
        self.assertIn("2", out)

    def test_a_pid_that_is_no_longer_that_program_is_not_counted_as_killed(self):
        self.w.alive = {7002}
        with mock.patch.object(self.r, "_pids_for_exe", pids_with_births({7001: 11, 7002: 22})), \
                mock.patch.object(self.r, "quarantine_file", lambda *a, **k: "/q/miner"):
            out = self.r._kill_and_quarantine({"target": {"exe": "/tmp/miner"}})
        self.assertEqual(self.w.sent, [(7002, signal.SIGSTOP), (7002, signal.SIGKILL)])
        self.assertIn("1", out.split("·")[0])

    def test_new_processes_of_a_contained_program_are_stopped_by_pidfd(self):
        blk = {"fp": "f", "detail": "d", "revert": {"tool": "sigstop", "exe": "/tmp/miner", "pids": [4242]}}
        with mock.patch.object(self.r, "_is_linux_root", lambda: True), \
                mock.patch.object(self.r, "_pids_for_exe", pids_with_births({4242: 41, 4343: 43})), \
                mock.patch.object(self.r, "_load_blocks", lambda: [blk]), mock.patch.object(self.r, "_save_blocks", lambda b: None), \
                mock.patch.object(self.r, "record", lambda e: None):
            self.assertEqual(self.r._extend_containment(blk), 1)
        self.assertEqual(self.w.opened, [(4343, {"exe": "/tmp/miner", "birth": 43})])
        self.assertEqual(self.w.sent, [(4343, signal.SIGSTOP)])
        self.assertEqual(blk["revert"]["births"], {"4343": 43})        # y su SIGCONT, por nacimiento

    def test_a_process_that_cannot_be_confined_is_held_by_pidfd_until_you_decide(self):
        blk = {"fp": "f", "detail": "d", "revert": {"tool": "confine", "exe": "/tmp/miner", "units": [], "scopes": [],
                                                    "stopped": []}}
        with mock.patch.object(self.r, "_is_linux_root", lambda: True), \
                mock.patch.object(self.r, "_pids_for_exe", pids_with_births({4343: 43})), \
                mock.patch.object(self.r, "_already_confined", lambda pid, revert: False), \
                mock.patch.object(self.r, "_confine_pid", lambda pid: None), \
                mock.patch.object(self.r, "_load_blocks", lambda: [blk]), mock.patch.object(self.r, "_save_blocks", lambda b: None), \
                mock.patch.object(self.r, "record", lambda e: None):
            self.assertEqual(self.r._extend_containment(blk), 1)
        self.assertEqual(self.w.opened, [(4343, {"exe": "/tmp/miner", "birth": 43})])
        self.assertEqual(blk["revert"]["stopped"], [4343])


@_fakeproc.isolated
class SuspendByProgram(SiteCase):

    def common(self):
        for obj, name, value in ((self.r, "_is_linux_root", lambda: True),
                                 (self.r, "register_block", lambda *a, **k: None),
                                 (self.r, "_pids_for_exe", pids_with_births({4242: 41, 4343: 43}))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_a_program_that_must_be_suspended_is_stopped_by_pidfd_and_executable(self):
        self.common()
        status, revert = self.r._execute_tier1({"kind": "processes", "sev": "high", "detail": "x",
                                                "target": {"exe": "/tmp/miner"}})
        self.assertEqual(self.w.opened, [(4242, {"exe": "/tmp/miner", "birth": 41}),
                                         (4343, {"exe": "/tmp/miner", "birth": 43})])
        self.assertEqual(self.w.sent, [(4242, signal.SIGSTOP), (4343, signal.SIGSTOP)])
        self.assertEqual(revert, {"tool": "sigstop", "exe": "/tmp/miner", "pids": [4242, 4343],
                                  "births": {"4242": 41, "4343": 43}})   # el SIGCONT del vencimiento, por nacimiento

    def test_a_program_whose_processes_were_replaced_meanwhile_is_not_suspended(self):
        self.common()
        self.w.alive = {1}
        status, revert = self.r._execute_tier1({"kind": "processes", "sev": "high", "detail": "x",
                                                "target": {"exe": "/tmp/miner"}})
        self.assertIsNone(revert)
        self.assertEqual(self.w.sent, [])


@_fakeproc.isolated
class ReverseShellOwner(SiteCase):

    def setUp(self):
        super().setUp()

        class R:
            returncode, stderr, stdout = 0, "", ""
        self.calls = []
        for obj, name, value in ((self.r, "_is_linux_root", lambda: True), (self.r, "ssh_ports", lambda: {22}),
                                 (runcmd, "tool", lambda c: f"/usr/bin/{c}"),
                                 (self.r.subprocess, "run", lambda argv, **kw: self.calls.append(argv) or R()),
                                 (self.r.recon, "local_ips", lambda: {"127.0.0.1"}),
                                 (self.r.recon, "collect_connections", lambda: []),
                                 # de quién es un pid inventado o si aquí se puede congelar lo diría el host real (un
                                 # 4242 vivo, correr como root): lo que se suspende no puede depender de eso
                                 (self.r, "_proc_uid", lambda pid: None), (self.r, "_can_freeze", lambda: False)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        from _system_fake import host_network   # 0.1.2: la red del runner (su DNS puede ser 10.0.0.2), fuera
        host_network(self, own=("127.0.0.1",))
        # 0.1.2 · lim-red (CI): el pid 5151 del caso no debe existir en el runner; cuando existía, se leía su nacimiento
        # real y las dos pruebas fallaban según la máquina
        orig = self.x._stat
        p = mock.patch.object(self.x, "_stat", lambda pid: None if pid == 5151 else orig(pid))
        p.start()
        self.addCleanup(p.stop)

    def finding(self, births=None):
        target = {"ip": "10.0.0.2", "port": 4444, "exe": "/bin/bash", "pids": [4242, 5151]}
        if births:
            target["births"] = births
        return {"kind": "reverse_shell", "sev": "crit", "detail": "shell", "target": target,
                "fp_key": "reverse_shell|/bin/bash|10.0.0.2:4444"}

    def test_the_owner_is_suspended_by_its_birth_when_known_and_by_its_program_when_not(self):
        self.r.handle(self.finding({"4242": 777}), enforce=True, cfg={})
        self.assertEqual(self.w.opened, [(4242, {"birth": 777}), (5151, {"exe": "/bin/bash"})])
        self.assertEqual(self.w.sent, [(4242, signal.SIGSTOP), (5151, signal.SIGSTOP)])
        sig = [b["revert"] for b in self.r._load_blocks() if b["revert"].get("tool") == "sigstop"]
        self.assertEqual(sig, [{"tool": "sigstop", "exe": "/bin/bash", "pids": [4242, 5151], "pid_only": True, "births": {"4242": 777}}])

    def test_an_owner_known_only_by_its_program_is_anchored_to_the_birth_read_now(self):
        """03-H10: sin nacimiento en el hallazgo, el de ahora (si se lee) va con el ejecutable y queda en el revert: el
        SIGCONT o la retención de después son para ESE proceso. Es lo que pasaba en la CI con un 5151 vivo de verdad."""
        self.w.births = {5151: 38919}
        self.r.handle(self.finding({"4242": 777}), enforce=True, cfg={})
        self.assertEqual(self.w.opened, [(4242, {"birth": 777}), (5151, {"exe": "/bin/bash", "birth": 38919})])
        sig = [b["revert"] for b in self.r._load_blocks() if b["revert"].get("tool") == "sigstop"]
        self.assertEqual(sig, [{"tool": "sigstop", "exe": "/bin/bash", "pids": [4242, 5151], "pid_only": True,
                                "births": {"4242": 777, "5151": 38919}}])

    def test_an_owner_that_is_no_longer_the_one_is_not_in_the_revert(self):
        self.w.alive = {5151}
        self.r.handle(self.finding({"4242": 777}), enforce=True, cfg={})
        sig = [b["revert"] for b in self.r._load_blocks() if b["revert"].get("tool") == "sigstop"]
        self.assertEqual(sig, [{"tool": "sigstop", "exe": "/bin/bash", "pids": [5151], "pid_only": True}])
        self.assertEqual(self.w.sent, [(5151, signal.SIGSTOP)])


class ExecWatchFreezes(SiteCase):

    def test_the_hot_freeze_is_by_birth(self):
        ev = {"pid": 4242, "start": 900, "exe": "/usr/bin/new"}
        with mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                mock.patch.object(self.x, "freeze_family", lambda pid: []), \
                mock.patch.object(self.x.os, "getpid", lambda: 1):
            self.assertTrue(self.x._freeze(ev))
        self.assertEqual(self.w.opened, [(4242, {"birth": 900})])
        self.assertEqual(self.w.sent, [(4242, signal.SIGSTOP)])

    def test_the_hot_freeze_of_a_replaced_process_is_not_done(self):
        self.w.alive = {1}
        ev = {"pid": 4242, "start": 900, "exe": "/usr/bin/new"}
        with mock.patch.object(self.x, "same_process", lambda pid, exe, start: True), \
                mock.patch.object(self.x.os, "getpid", lambda: 1):
            self.assertFalse(self.x._freeze(ev))

    def test_freezing_what_it_already_started_uses_each_ones_birth(self):
        families = iter([[501, 502], []])
        stats = {501: (4242, 5010), 502: (4242, 5020)}
        with mock.patch.object(self.x, "descendants", lambda pid, _until=None: next(families)), \
                mock.patch.object(self.x, "_stat", lambda pid: stats.get(pid)), \
                mock.patch.object(self.x.os, "readlink", lambda p: "/usr/bin/sleep"):
            out = self.x.freeze_family(4242)
        self.assertEqual(self.w.opened, [(501, {"birth": 5010}), (502, {"birth": 5020})])
        self.assertEqual([m["pid"] for m in out], [501, 502])

    def test_a_child_that_cannot_be_frozen_is_not_in_the_family(self):
        families = iter([[501, 502], []])
        self.w.alive = {502}
        stats = {501: (4242, 5010), 502: (4242, 5020)}
        with mock.patch.object(self.x, "descendants", lambda pid, _until=None: next(families)), \
                mock.patch.object(self.x, "_stat", lambda pid: stats.get(pid)), \
                mock.patch.object(self.x.os, "readlink", lambda p: "/usr/bin/sleep"):
            out = self.x.freeze_family(4242)
        self.assertEqual([m["pid"] for m in out], [502])


class FallbackIsSaidOnce(unittest.TestCase):

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.r._pidfd_noted[0] = False
        self.addCleanup(self.r._pidfd_noted.__setitem__, 0, False)
        self.records = []
        for obj, name, value in ((self.r, "record", lambda e: self.records.append(e)), (sys, "platform", "linux")):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def proc(self, mode="kill", reason="the kernel has no pidfd_open (it needs Linux 5.3)"):
        return mock.Mock(mode=mode, reason=reason)

    def test_a_kernel_without_pidfd_is_recorded_once(self):
        self.r._note_fallback(self.proc())
        self.r._note_fallback(self.proc())
        self.assertEqual([e["kind"] for e in self.records], ["pidfd_fallback"])
        self.assertIn("5.3", self.records[0]["detail"])

    def test_pidfd_working_is_not_news(self):
        self.r._note_fallback(self.proc(mode="pidfd", reason=""))
        self.assertEqual(self.records, [])

    def test_the_operator_choosing_the_fallback_is_not_a_finding(self):
        self.r._note_fallback(self.proc(reason="ARX_PIDFD=0"))
        self.assertEqual(self.records, [])

    def test_a_system_that_is_not_linux_is_not_a_finding(self):
        with mock.patch.object(sys, "platform", "darwin"):
            self.r._note_fallback(self.proc())
        self.assertEqual(self.records, [])

    def test_a_failure_to_record_does_not_stop_the_signal(self):
        with mock.patch.object(self.r, "record", side_effect=OSError("disco lleno")):
            self.r._note_fallback(self.proc())  # no propaga


class NothingGoesByOsKill(unittest.TestCase):
    """La regresión barata: ni response ni execwatch vuelven a señalar por número de pid."""

    def test_no_signal_leaves_by_os_kill_in_the_modules_that_contain_processes(self):
        import glob
        response = sorted(os.path.relpath(p, os.path.join(SRC, "modules"))
                          for p in glob.glob(os.path.join(SRC, "modules", "response", "*.py")))   # 05-B R4: un paquete
        self.assertTrue(response)
        for name in (*response, "execwatch.py", "execfanwatch.py", "profile.py", "guard.py", "sandbox.py", "proposals.py"):
            path = os.path.join(SRC, "modules", name)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertIsNone(re.search(r"\bos\.kill\(", text), f"{name} señala por os.kill")
            self.assertIsNone(re.search(r"\bos\.killpg\(", text), f"{name} señala por os.killpg")


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


if __name__ == "__main__":
    unittest.main()
