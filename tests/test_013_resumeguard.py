"""0.1.3 · resumeguard: lo que Arx tiene parado sigue parado hasta que Arx lo suelta.

Los programas, ejecutados paso a paso; quién entra y quién sale de lo retenido; y, en Linux como root con un núcleo que lo
admite, con procesos de verdad.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import errno  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from collections import Counter  # noqa: E402
from unittest import mock  # noqa: E402

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"),
                os.path.dirname(os.path.abspath(__file__))]

from test_0112_gaterelay import ByteVM  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import bpflsm, bpfring, gate, kbrake, resumeguard  # noqa: E402

OFF = {"tgid": 0x18, "group_leader": 0x20, "birth": 0x28}
CTX, TASK, LEAD, CRED = 0x1000, 0x2000, 0x3000, 0x4000
PID, BIRTH, ME = 700, 4321, 900


class VM(ByteVM):
    """Con el ringbuf: lo que sale por él, en `out`."""

    def helper(self, n, r):
        if n != bpfring.HELPER_RINGBUF_OUTPUT:
            return super().helper(n, r)
        self.out = [*getattr(self, "out", ()), bytes(self.mem.get(r[2] + i, 0) for i in range(r[3]))]
        return 0


class TheProgramsDecide(unittest.TestCase):
    def vm(self, held=True, birth=BIRTH, by=ME):
        maps = {"held": 3, "ring": 4, "lost": 5}
        tables = {"held": {struct.pack("<I", PID): resumeguard.VALUE.pack(BIRTH, 0, 0, 0, 0)} if held else {}}
        vm = VM(maps, tables, {"held": 4, "ring": 4, "lost": 4}, by)
        vm.put(TASK + OFF["tgid"], 4, PID)
        vm.put(TASK + OFF["group_leader"], 8, LEAD)
        vm.put(LEAD + OFF["birth"], 8, birth * bpflsm.NSEC_PER_TICK + 7)
        return vm

    def signal(self, vm, sig, kind="kill"):
        for i, v in enumerate((TASK, CRED, sig, 0)):
            vm.put(CTX + 8 * i, 8, v)
        return vm.run(resumeguard.deny_program(kind, OFF, 3), CTX)

    def trace(self, vm, mode):
        vm.put(CTX, 8, TASK)
        vm.put(CTX + 8, 8, mode)
        return vm.run(resumeguard.deny_program("trace", OFF, 3), CTX)

    def test_resuming_what_is_held_is_denied(self):
        for kind in ("kill", "sigio"):
            self.assertEqual(self.signal(self.vm(), resumeguard.SIGCONT, kind), "deny")

    def test_every_other_signal_arrives(self):
        for sig in (0, 9, 15, 19, 20):
            self.assertEqual(self.signal(self.vm(), sig), "allow", sig)

    def test_what_is_not_held_is_resumed(self):
        self.assertEqual(self.signal(self.vm(held=False), resumeguard.SIGCONT), "allow")

    def test_the_same_number_in_another_process_is_not_held(self):
        self.assertEqual(self.signal(self.vm(birth=BIRTH + 1), resumeguard.SIGCONT), "allow")

    def test_attaching_to_it_is_denied_and_reading_proc_is_not(self):
        attach, read, fs, real = 2, 1, 8, 0x10
        self.assertEqual(self.trace(self.vm(), attach | real), "deny")
        for mode in (read | fs, attach | fs, read | real):
            self.assertEqual(self.trace(self.vm(), mode), "allow", hex(mode))

    def test_who_tried_is_written_down_the_first_process_apart(self):
        for by, want in ((ME, (BIRTH, 1, ME, 0, 0)), (1, (BIRTH, 0, 0, 0, 1))):
            vm = self.vm(by=by)
            self.assertEqual(self.signal(vm, resumeguard.SIGCONT), "deny")
            at = 0x900000                                       # la primera entrada que devolvió el mapa
            self.assertEqual((vm.get(at, 8), vm.get(at + 8, 8), vm.get(at + 16, 4), vm.get(at + 20, 4), vm.get(at + 24, 8)), want)

    def test_a_delivered_resume_is_told(self):
        for sig, held, out in ((18, True, [struct.pack("<IIQ", bpfring.KIND_RESUMED, PID, BIRTH)]), (18, False, []), (19, True, [])):
            vm = self.vm(held=held)
            for i, v in enumerate((sig, 0, TASK)):
                vm.put(CTX + 8 * i, 8, v)
            self.assertEqual(vm.run(resumeguard.told_program(OFF, 3, 4, 5), CTX), "allow")
            self.assertEqual(getattr(vm, "out", []), out)


class FakeStill:
    def __init__(self, _told=None):
        self.marks, self.tried, self.closed = {}, {}, False
        self.lsm, self.missing, self.told, self.fds, self.links = True, [], None, [], {}

    def mark(self, pid, birth):
        self.marks[pid] = birth

    def unmark(self, pid):
        self.marks.pop(pid, None)

    def denied(self):
        return {p: v for p, v in self.tried.items() if p in self.marks}

    def close(self):
        self.closed = True


class OwnState(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name, "ARX_CONFIG_DIR": tmp.name})
        p.start()
        self.addCleanup(p.stop)
        self.births, self.states, self.blocks, self.said, self.sent = {}, {}, [], [], []
        p = mock.patch("arx.modules.procsig.send", side_effect=self.send)
        p.start()
        self.addCleanup(p.stop)

    def send(self, pid, sig, birth=None, exe=None, uid=None):
        if birth is not None and self.births.get(pid) != birth:
            return False
        self.sent.append((pid, int(sig)))
        self.states[pid] = "T" if sig == signal.SIGSTOP else "S"
        return True

    def process(self, pid, birth=BIRTH, state="T"):
        self.births[pid], self.states[pid] = birth, state

    def held(self):
        return resumeguard.Held(FakeStill, self.said.append, self.births.get, lambda p: self.states.get(p, ""),
                                blocks=lambda: self.blocks, start=False)

    def block(self, pid, birth=BIRTH, **more):
        return {"applied_t": time.time() - 5, "revert": {"tool": "sigstop", "pids": [pid], "exe": "/opt/x",
                                                          "births": {str(pid): birth} if birth else {}}, **more}


class WhatIsHeld(OwnState):
    def test_what_the_gate_stops_at_once(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        self.assertEqual(h.still.marks, {PID: BIRTH})
        h.round()
        self.assertEqual(config.read_json(kbrake.still_path(), None), [PID])

    def test_what_the_blocks_keep_stopped(self):
        self.process(PID)
        self.process(PID + 1)
        self.blocks = [self.block(PID), {"applied_t": time.time(), "revert": {
            "tool": "confine", "stopped": [PID + 1], "births": {str(PID + 1): BIRTH}}}]
        h = self.held()
        h.round()
        self.assertEqual(h.still.marks, {PID: BIRTH, PID + 1: BIRTH})

    def test_what_a_person_stopped_is_not_touched(self):
        self.process(PID)
        h = self.held()
        h.round()
        self.assertEqual((h.still.marks, self.sent), ({}, []))

    def test_another_process_with_the_number_is_not_held(self):
        self.process(PID, BIRTH + 9)
        self.blocks = [self.block(PID)]
        h = self.held()
        h.round()
        self.assertEqual(h.still.marks, {})

    def test_what_ran_when_the_gate_started_is_left_until_it_stops(self):
        self.process(PID, state="S")
        self.blocks = [self.block(PID)]
        h = self.held()
        h.round()
        for _ in range(3):
            h.round()
            self.assertEqual((h.still.marks, self.sent, h.pending), ({}, [], True))
        h.look()                                             # cambió otro bloqueo: este sigue igual
        h.round()
        self.assertEqual((h.still.marks, self.sent), ({}, []))
        self.states[PID] = "T"
        h.round()
        self.assertEqual((h.still.marks, self.sent, h.pending), ({PID: BIRTH}, [], False))

    def test_a_later_block_stops_what_ran_when_the_gate_started(self):
        self.process(PID, state="S")
        self.blocks = [self.block(PID)]
        h = self.held()
        h.round()
        self.blocks = [self.block(PID, applied_t=time.time())]
        h.look()
        h.round()
        self.assertEqual((h.still.marks, self.states[PID]), ({PID: BIRTH}, "T"))

    def test_a_block_that_waits_for_a_person_stops_nothing_more(self):
        other = PID + 1
        self.process(PID)
        self.process(other, state="S")
        block = self.block(PID)
        block["revert"].update(pids=[PID, other], births={str(PID): BIRTH, str(other): BIRTH})
        self.blocks = [block]
        h = self.held()
        h.round()
        self.blocks = [{**block, "held_at": time.time()}]
        h.look()
        h.round()
        self.assertEqual((h.still.marks, self.sent, self.states[other]), ({PID: BIRTH}, [], "S"))

    def test_a_round_that_fails_is_made_again(self):
        for what in ("mark", "publish"):
            with self.subTest(what=what):
                self.process(PID)
                self.blocks = [self.block(PID)]
                h = self.held()
                with mock.patch.object(h.still if what == "mark" else h, what, side_effect=OSError(28, "ENOSPC")), \
                        self.assertRaises(OSError):
                    h.round()
                self.assertTrue(h.pending)
                h.round()
                self.assertEqual((h.still.marks, h.pending), ({PID: BIRTH}, False))

    def test_without_its_birth_what_runs_is_not_waited_for(self):
        self.process(PID, state="S")
        self.blocks = [self.block(PID, birth=None)]
        h = self.held()
        with mock.patch.object(resumeguard, "_exe", lambda pid: "/opt/x"):
            h.round()
        self.assertEqual((h.still.marks, self.sent, h.pending), ({}, [], False))

    def test_the_blocks_are_read_once_while_something_is_waited_for(self):
        self.process(PID, state="S")
        self.blocks = [self.block(PID)]
        h = self.held()
        read = mock.Mock(side_effect=[OSError(5, "EIO"), self.blocks])
        h.blocks = read
        with self.assertRaises(OSError):
            h.round()
        for _ in range(4):
            h.round()
        self.assertEqual(read.call_count, 2)

    def test_when_the_block_goes_it_is_no_longer_held(self):
        self.process(PID)
        self.blocks = [self.block(PID)]
        h = self.held()
        h.round()
        self.blocks = []
        h.look()
        h.round()
        self.assertEqual((h.still.marks, config.read_json(kbrake.still_path(), None)), ({}, []))

    def test_when_it_ends_it_leaves(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        self.births.clear()
        h.round()
        self.assertEqual(h.still.marks, {})

    def test_what_nobody_picks_up_is_held_for_a_while(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        h.held[PID]["since"] -= resumeguard.ALONE_S + 1
        h.round()
        self.assertEqual((h.still.marks, self.sent), ({}, []))

    def test_at_rest_no_round_is_made(self):
        h = resumeguard.Held(FakeStill, self.said.append, self.births.get, self.states.get, blocks=lambda: [])
        self.addCleanup(h.close)
        end = time.monotonic() + 5
        while h.blocks_changed and time.monotonic() < end:
            time.sleep(0.01)
        with mock.patch.object(h, "round") as r, mock.patch.object(resumeguard, "ROUND_S", 0.02):
            time.sleep(0.3)
        self.assertEqual(r.call_count, 0)


class WhenTheBlocksChange(OwnState):
    def test_also_when_only_the_copy_in_run_does(self):
        from arx.modules import gate
        with tempfile.TemporaryDirectory() as run, mock.patch.dict(os.environ, {"ARX_RUN_DIR": run}), \
                mock.patch.object(gate, "_blocks_stamp", [None]):
            from arx import config
            from arx.modules.response import blocking
            path = blocking.BLOCKS_FILE.path()
            seen = [gate._blocks_changed(), gate._blocks_changed()]
            with open(path, "w", encoding="utf-8") as f:
                f.write("[]")
            seen += [gate._blocks_changed(), gate._blocks_changed()]
            copy = config._run_file(str(path))
            os.makedirs(copy.parent, mode=0o700)
            with open(copy, "w", encoding="utf-8") as f:
                f.write("[1]")
            seen += [gate._blocks_changed(), gate._blocks_changed()]
            os.unlink(copy)
            seen += [gate._blocks_changed(), gate._blocks_changed()]
        self.assertEqual(seen, [True, False] * 4)


class LettingGo(OwnState):
    def test_who_asks_gets_it_resumed_and_confirmed(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        h.round()
        g = type("G", (), {"brake": None, "still": h, "counts": Counter(), "_thaw_asked": gate.Gate._thaw_asked})()
        done = []
        t = threading.Thread(target=lambda: done.append(kbrake.request_thaw([PID], {str(PID): BIRTH})))
        t.start()
        end = time.monotonic() + 5
        with mock.patch.object(gate, "_start_of", self.births.get):
            while t.is_alive() and time.monotonic() < end:
                gate.Gate.brake_poll(g, force=True)
                time.sleep(0.02)
        t.join(5)
        self.assertEqual((done, h.still.marks, self.sent), ([True], {}, [(PID, signal.SIGCONT)]))

    def test_the_block_still_written_does_not_take_it_again(self):
        self.process(PID)
        self.blocks = [self.block(PID)]
        h = self.held()
        h.round()
        resumeguard.thaw(h, PID, BIRTH, time.time())
        h.look()
        h.round()
        self.assertEqual((h.still.marks, self.states[PID]), ({}, "S"))

    def test_stopped_again_after_that_it_is_held_again(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        resumeguard.thaw(h, PID, BIRTH, time.time() - 60)
        self.states[PID] = "T"
        self.blocks = [self.block(PID)]
        h.look()
        h.round()
        self.assertEqual(h.still.marks, {PID: BIRTH})

    def test_another_process_is_not_let_go(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        resumeguard.thaw(h, PID, BIRTH + 1)
        self.assertEqual((h.still.marks, self.sent), ({PID: BIRTH}, []))


class WhatIsSaid(OwnState):
    def test_a_denied_attempt_is_told_once(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        h.still.tried[PID] = (2, 555, 1000, 0)
        h.round()
        h.round()
        self.assertEqual([(e["action"], e["n"], e["pids"], e["by"], e["uid"]) for e in self.said],
                         [("resume_denied", 2, [PID], 555, 1000)])

    def test_a_service_being_stopped_ends_at_once(self):
        for by, manager in ((0, False), (555, True)):
            for ending in (True, False):
                with self.subTest(manager=manager, ending=ending):
                    self.said.clear()
                    self.sent.clear()
                    self.process(PID)
                    h = self.held()
                    h.took(PID, BIRTH)
                    h.still.tried[PID] = (1, by, 1000, 0) if manager else (0, 0, 0, 1)
                    with mock.patch.object(resumeguard, "_ending", lambda pid: ending), \
                            mock.patch.object(resumeguard, "_session_manager", lambda pid: pid == 555):
                        h.round()
                    self.assertEqual(self.sent, [(PID, signal.SIGKILL)] if ending else [])
                    self.assertEqual([e["action"] for e in self.said], ["resume_denied"] if manager and not ending else [])

    def test_somebody_else_does_not_end_it(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        h.still.tried[PID] = (1, 555, 1000, 0)
        with mock.patch.object(resumeguard, "_ending", lambda pid: True), \
                mock.patch.object(resumeguard, "_session_manager", lambda pid: False):
            h.round()
        self.assertEqual((self.sent, [e["action"] for e in self.said]), ([], ["resume_denied"]))

    def test_what_the_kernel_resumes_is_stopped_again_and_told(self):
        self.process(PID)
        h = self.held()
        h.took(PID, BIRTH)
        h.round()
        for _ in range(resumeguard.AGAIN_SAID):
            self.states[PID] = "S"
            h.resumed(PID, BIRTH)
            self.assertEqual(self.states[PID], "T")
        h.round()
        h.round()
        self.assertEqual([(e["action"], e["n"], e["pids"]) for e in self.said],
                         [("resume_again", resumeguard.AGAIN_SAID, [PID])])

    def test_the_findings_say_who_and_what_to_do(self):
        at = time.time()
        got = gate.findings([{"at": at, "action": "resume_denied", "n": 2, "pids": [PID], "by": 5, "uid": 0},
                                {"at": at, "action": "resume_again", "n": 3, "pids": [PID]}])
        self.assertEqual([f["kind"] for f in got], ["self_tamper"] * 2)
        for f in got:
            self.assertIn(str(PID), f["detail"])
            self.assertIn("sudo arx undo", f["why"])


def _real() -> bool:
    if not sys.platform.startswith("linux") or resumeguard.possible() is not None:
        return False
    with open(bpflsm.BTF_PATH, "rb") as f:
        return resumeguard.offsets(bpflsm.BTF(f.read())) is not None


@unittest.skipUnless(sys.platform.startswith("linux") and _real(), "Linux, root y un núcleo con BTF")
class WithRealProcesses(unittest.TestCase):
    """Con el núcleo de verdad: por el LSM si está activo, o por las funciones security_*."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name, "ARX_CONFIG_DIR": tmp.name})
        p.start()
        self.addCleanup(p.stop)
        self.said = []
        self.addCleanup(bpfring.close)           # el anillo de avisos es de todo el proceso: después de quien escribe en él
        self.h = resumeguard.Held(resumeguard.Still, self.said.append, gate._start_of, gate._proc_state, blocks=lambda: [])
        self.addCleanup(self.h.close)

    def child(self, code="", uid=None):
        kw = {"user": uid, "group": uid, "extra_groups": []} if uid else {}
        p = subprocess.Popen([sys.executable, "-c", code + "import time\nprint('ya', flush=True)\nwhile True: time.sleep(0.01)"], stdout=subprocess.PIPE, **kw)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        p.stdout.readline()
        return p

    def stop(self, p):
        os.kill(p.pid, signal.SIGSTOP)
        self.wait(p, "T")
        self.h.took(p.pid, gate._start_of(p.pid))

    def wait(self, p, *states, s=5.0):
        end = time.monotonic() + s
        while gate._proc_state(p.pid) not in states and time.monotonic() < end:
            time.sleep(0.005)
        self.assertIn(gate._proc_state(p.pid), states)

    def test_nobody_resumes_it_and_it_can_be_ended(self):
        p = self.child(uid=65534)
        self.stop(p)
        with self.assertRaises(PermissionError):
            os.kill(p.pid, signal.SIGCONT)
        got = subprocess.run([sys.executable, "-c", f"import os; os.kill({p.pid}, 18)"], user=65534, group=65534,
                             extra_groups=[], capture_output=True, text=True)
        self.assertIn("PermissionError", got.stderr)
        self.assertEqual(gate._proc_state(p.pid), "T")
        self.assertEqual(self.h.still.denied()[p.pid][0], 2)
        self.assertEqual(self.h.still.denied()[p.pid][2], 65534)
        p.send_signal(signal.SIGKILL)
        self.assertEqual(p.wait(5), -9)

    def test_nobody_attaches_to_it(self):
        p = self.child()
        self.stop(p)
        libc = ctypes.CDLL(None, use_errno=True)
        libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        self.assertEqual((libc.ptrace(16, p.pid, None, None), ctypes.get_errno()), (-1, errno.EPERM))
        self.assertTrue(os.readlink(f"/proc/{p.pid}/exe"))

    def test_its_own_timer_does_not_keep_it_running(self):
        p = self.child("import ctypes\nclass E(ctypes.Structure): _fields_=[('v',ctypes.c_void_p),('sig',ctypes.c_int),"
                       "('how',ctypes.c_int),('pad',ctypes.c_char*48)]\nc=ctypes.CDLL(None)\nt=ctypes.c_void_p()\n"
                       "e=E(sig=18,how=0)\nassert c.timer_create(1,ctypes.byref(e),ctypes.byref(t))==0\n"
                       "b=(ctypes.c_long*4)(0,100000000,0,100000000)\nassert c.timer_settime(t,0,b,None)==0\n")
        self.stop(p)
        end = time.monotonic() + 8
        while time.monotonic() < end and not any(e["action"] == "resume_again" for e in self.said):
            time.sleep(0.05)
        self.assertIn("resume_again", [e["action"] for e in self.said])
        ran = sum(gate._proc_state(p.pid) not in ("T", "t") for _ in range(400) if not time.sleep(0.002))
        self.assertLess(ran, 40)

    @unittest.skipUnless(shutil.which("systemd-run") and os.path.isdir("/run/systemd/system"), "hace falta systemd")
    def test_its_service_stops_at_once(self):
        for sig in ("SIGTERM", "SIGUSR1", "SIGRTMIN+3"):
            with self.subTest(sig=sig):
                unit = f"arx-resumeguard-{os.getpid()}-{sig.lower().replace('+', '-')}.service"
                subprocess.run(["systemd-run", "-q", "--unit", unit, "-p", "TimeoutStopSec=60", "-p", f"KillSignal={sig}",
                                "sleep", "300"], check=True)
                self.addCleanup(subprocess.run, ["systemctl", "kill", "-s", "KILL", unit], check=False, stderr=subprocess.DEVNULL)
                self.addCleanup(subprocess.run, ["systemctl", "reset-failed", unit], check=False, stderr=subprocess.DEVNULL)
                pid = int(subprocess.run(["systemctl", "show", unit, "-P", "MainPID"], capture_output=True, text=True).stdout)
                os.kill(pid, signal.SIGSTOP)
                self.wait(mock.Mock(pid=pid), "T")
                self.h.took(pid, gate._start_of(pid))
                at = time.monotonic()
                subprocess.run(["systemctl", "stop", unit], check=True, timeout=90)
                self.assertLess(time.monotonic() - at, 15)
                self.assertEqual(self.said, [])

    def test_arx_lets_it_go(self):
        p = self.child()
        self.stop(p)
        resumeguard.thaw(self.h, p.pid, gate._start_of(p.pid), time.time())
        self.wait(p, "S", "R")
        os.kill(p.pid, signal.SIGCONT)

    def test_what_a_person_stopped_is_resumed_as_always(self):
        p = self.child()
        os.kill(p.pid, signal.SIGSTOP)
        self.wait(p, "T")
        os.kill(p.pid, signal.SIGCONT)
        self.wait(p, "S", "R")


if __name__ == "__main__":
    unittest.main()
