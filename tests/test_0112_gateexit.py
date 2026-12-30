"""0.1.2 · gateexit: cómo acabó el gate anterior, según el diario de systemd, y el aviso si fue por una señal.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _bpfvm import CTX, TASK, VM, HashMap  # noqa: E402

from arx import accounts, runcmd  # noqa: E402
from arx.modules import bpflsm, gateexit, selfprotect  # noqa: E402

T = 1_000_000.0             # el gate anterior arrancó en T; el de ahora, en T + 100


def exited(at, code="killed", status="9"):
    return {"__REALTIME_TIMESTAMP": str(int(at * 1e6)), "MESSAGE_ID": gateexit.EXITED, "EXIT_CODE": code, "EXIT_STATUS": status}


def failed(at, result):
    return {"__REALTIME_TIMESTAMP": str(int(at * 1e6)), "MESSAGE_ID": gateexit.FAILED, "UNIT_RESULT": result}


class Journal(unittest.TestCase):
    def setUp(self):
        gateexit._tries.clear()
        self.addCleanup(gateexit._tries.clear)
        self.addCleanup(accounts._forget_gate)          # el estado con cuentas que se le da a gate_restart_findings
        self.lines, self.argv = [], None

        def run(argv, **kw):
            self.argv = argv
            if isinstance(self.lines, Exception):
                raise self.lines
            return types.SimpleNamespace(stdout="\n".join(x if isinstance(x, str) else json.dumps(x) for x in self.lines))
        self.sent: list = []
        for p in (mock.patch.object(runcmd, "run", run), mock.patch.object(runcmd, "tool", lambda n: "/usr/bin/" + n),
                  mock.patch.object(bpflsm, "last_killed", lambda: self.sent)):
            p.start()
            self.addCleanup(p.stop)

    def last(self):
        return gateexit.last_exit(T, T + 100)

    def test_only_what_systemd_wrote_about_the_gate(self):
        self.last()
        for word in ("_PID=1", "UNIT=arx-gate.service", f"--since=@{int(T)}"):
            self.assertIn(word, self.argv)

    def test_the_last_one_between_the_two_gates(self):
        self.lines = [exited(T - 50, status="6"), "basura", "[]", exited(T + 10, "exited", "0"), exited(T + 90),
                      failed(T + 90, "signal"), exited(T + 300, status="15")]
        self.assertEqual(self.last(), {"code": "killed", "status": 9, "result": "signal"})
        self.lines = [failed(T + 1, "signal"), exited(T + 5, status="x"), {"MESSAGE_ID": gateexit.EXITED}]
        self.assertIsNone(self.last())
        self.lines = [exited(T - 1.5), exited(T + 101.5, status="11")]        # los relojes no se leen a la vez
        self.assertEqual(self.last()["status"], 11)

    def test_without_a_journal(self):
        self.lines = OSError("no")
        self.assertIsNone(self.last())
        self.lines = [exited(T + 1)]
        with mock.patch.object(runcmd, "tool", lambda n: None):
            self.assertIsNone(self.last())

    def test_what_is_told(self):
        for code, status, result, name in (("killed", 9, "signal", "SIGKILL"), ("dumped", 11, "core-dump", "SIGSEGV"),
                                           ("killed", 29, None, "SIGIO"), ("killed", 99, "signal", "99")):
            self.lines = [exited(T + 90, code, str(status))] + ([failed(T + 90, result)] if result else [])
            f = gateexit.finding(T + 100, T)
            self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "crit"))
            self.assertIn(f"la señal {name}" if status != 29 else "la señal SIG", f["detail"])
        for code, status, result in (("exited", 1, "exit-code"), ("killed", 6, "watchdog"), ("dumped", 6, "watchdog"),
                                     ("killed", 9, "oom-kill"), ("killed", 9, "timeout")):
            self.lines = [exited(T + 90, code, str(status)), failed(T + 90, result)]
            self.assertIsNone(gateexit.finding(T + 100, T), result)

    def test_who_tried_before(self):
        self.lines = [exited(T + 90)]
        with mock.patch.object(gateexit.time, "time", lambda: T + 200):
            self.assertNotIn("impidió", gateexit.finding(T + 100, T)["detail"])
            for at, pid in ((T + 95, 7), (T + 95, 7), (T + 90, 8), (T - 701, 9)):
                gateexit.note({"at": at, "sender": pid, "comm": "sh", "exe": "/bin/sh"})
            gateexit.note({"at": T + 95, "sender": 0})
            detail = gateexit.finding(T + 100, T)["detail"]
        self.assertIn("sh (pid 7, /bin/sh); sh (pid 8, /bin/sh)", detail)
        self.assertNotIn("pid 9", detail)
        self.assertNotIn("pid 0", detail)

    def test_who_sent_it(self):
        self.lines = [exited(T + 90)]
        base = {"sig": 9, "sender": 812, "uid": 0, "gate": 77, "at": T + 90, "comm": "bash"}
        for by, sev, says in (("arx", "crit", "La mandó bash (pid 812, uid 0), un proceso del propio Arx"),
                              ("account", "high", "La mandó bash (pid 812, uid 0), con la ventana"),
                              ("systemd", "crit", "La mandó systemd: journalctl -b _PID=1 dice para qué")):
            self.sent = [{**base, "sig": 15, "comm": "otro"}, {**base, "by": by}]
            f = gateexit.finding(T + 100, T)
            self.assertEqual(f["sev"], sev)
            self.assertIn(says, f["detail"])
        for other in ({"sig": 6}, {"at": T - 3}, {"at": T + 103}):       # otra señal, o de otro gate
            self.sent = [{**base, "by": "account", **other}]
            f = gateexit.finding(T + 100, T)
            self.assertEqual((f["sev"], "La mandó" in f["detail"]), ("crit", False), other)
        with mock.patch.object(bpflsm, "last_killed", side_effect=OSError("no")):
            self.assertEqual(gateexit.finding(T + 100, T)["sev"], "crit")

    def test_a_plain_stop_says_nothing(self):
        self.lines = [exited(T + 90, status=15)]
        base = {"sig": 15, "sender": 1, "uid": 0, "gate": 77, "at": T + 90, "comm": "systemd"}
        for self.sent in ([], [{**base, "by": "systemd"}]):
            self.assertIsNone(gateexit.finding(T + 100, T))
        self.sent = [{**base, "sender": 812, "comm": "bash", "by": "account"}]
        self.assertIn("SIGTERM", gateexit.finding(T + 100, T)["detail"])

    def test_the_guardians_alert(self):
        with mock.patch.dict(selfprotect._gate_seen, {"started": T, "accounts": "a", "tainted": False, "down": False},
                             clear=True), mock.patch.object(selfprotect, "_save_seen", lambda: None), \
                mock.patch.object(selfprotect, "_tell_distrust", lambda st: None):
            self.lines = [exited(T + 90)]
            got = selfprotect.gate_restart_findings({"started": T + 100, "accounts": "a"})
            self.assertEqual([(f["sev"], f["fp_key"]) for f in got], [("crit", f"self_tamper|gate_signal|{T + 100}")])
            self.lines = []
            got = selfprotect.gate_restart_findings({"started": T + 200, "accounts": "a"})
            self.assertEqual([(f["sev"], f["fp_key"]) for f in got], [("high", f"self_tamper|gate_restart|{T + 200}")])

    def test_a_gate_that_gives_way(self):
        """El relevo de una actualización y el gate que estrena autoprotección se explican solos; lo demás, no."""
        old, new = ["a" * 64, "1"], ["b" * 64, "2"]

        def says(before, now, lines=(), mine=new):
            self.lines = list(lines)
            with mock.patch.dict(selfprotect._gate_seen, {"started": T, "accounts": "a", "tainted": False, "down": False,
                                                          "mine": mine, **before}, clear=True), \
                    mock.patch.object(selfprotect, "_save_seen", lambda: None), \
                    mock.patch.object(selfprotect, "_tell_distrust", lambda st: None):
                return [(f["sev"], f["fp_key"].split("|")[1]) for f in selfprotect.gate_restart_findings(
                    {"started": T + 100, "accounts": "a", **now})]

        relieved, restarted = [("info", "gate_relieved")], [("high", "gate_restart")]
        on = {"loaded": True}
        self.assertEqual(says({"program": old, **on}, {"program": new, **on}), relieved)
        self.assertEqual(says({"program": None, **on}, {"program": new, **on}), relieved)     # no lo decía
        self.assertEqual(says({"program": new, **on}, {"program": new, **on}), restarted)     # el mismo: no es un relevo
        self.assertEqual(says({"program": new, **on}, {"program": old, **on}), restarted)
        self.assertEqual(says({"program": old, **on}, {"program": ["c" * 64, "2"], **on}), restarted)
        self.assertEqual(says({"program": None, **on}, {"program": None, **on}, mine=None), restarted)
        self.assertEqual(says({"program": new, "loaded": False}, {"program": new, **on}), relieved)
        self.assertEqual(says({"program": new, "loaded": False}, {"program": new, "loaded": False}), restarted)
        self.assertEqual(says({"program": new, "loaded": None}, {"program": new, **on}), restarted)
        self.assertEqual(says({"program": old, **on}, {"program": new, **on}, [exited(T + 90)]), [("crit", "gate_signal")])
        self.assertEqual(says({"program": old, **on}, {"program": new, "accounts": "b", **on})[0][0], "crit")

    def test_one_that_stopped_within_the_window_of_an_account(self):
        me, clock = ["a" * 64, "1"], [1000.0]
        seen = {"started": T, "accounts": "a", "tainted": False, "down": False, "mine": me, "program": me, "loaded": True}

        def says(**now):
            return [(f["sev"], *f["fp_key"].split("|")[1:]) for f in selfprotect.gate_restart_findings(
                {"started": T + 100, "accounts": "a", "program": me, "loaded": True, **now})]
        within, restarted = [("info", "gate_relieved", str(T + 100))], [("high", "gate_restart", str(T + 100))]
        for script in (
                [({"window_left": T}, within), ({"window_left": T}, [])],
                [({"window_left": 0.0}, restarted), ({"window_left": 0.0}, [])],
                [({"window_left": T - 50}, restarted)],                                 # lo dijo otro, no el que se paró
                [({"window_left": T, "program": ["b" * 64, "1"]}, restarted)],            # vuelve con otro programa
                [({}, restarted)],                                                        # un gate que no lo dice
                [({"window_left": None}, []), ({"window_left": None}, []), ({"window_left": T}, within), ({"window_left": T}, [])],
                [({"window_left": None}, []), ({"window_left": 0.0}, restarted)],
                [({"window_left": None}, []), (1000, None), ({"window_left": None}, restarted), ({"window_left": None}, [])],
                [({"window_left": None}, []), ({"started": T + 200, "window_left": 0.0},   # otra vez, antes de saberse
                                               [*restarted, ("high", "gate_restart", str(T + 200))])]):
            self.lines = []
            with mock.patch.dict(selfprotect._gate_seen, seen, clear=True), \
                    mock.patch.object(selfprotect, "_save_seen", lambda: None), \
                    mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]), \
                    mock.patch.object(selfprotect, "_tell_distrust", lambda st: None):
                for now, want in script:
                    if want is None:
                        clock[0] += now
                    else:
                        self.assertEqual(says(**now), want, script)

    def test_a_return_still_to_be_told_outlives_the_guardian(self):
        me, answer = ["a" * 64, "1"], {}

        def says(**now):
            answer.clear()
            answer.update({"started": T + 100, "accounts": "a", "program": me, "loaded": True, **now})
            return [(f["sev"], f["fp_key"].split("|")[1]) for f in selfprotect.gate_restart_findings(dict(answer))]
        for now, want in (({"window_left": T}, ("info", "gate_relieved")), ({"window_left": 0.0}, ("high", "gate_restart")),
                          ({"started": T + 200, "window_left": T + 100}, ("high", "gate_restart"))):
            self.lines = []
            with mock.patch.dict(selfprotect._gate_seen, {"started": T, "accounts": "a", "tainted": False, "down": False,
                                                          "mine": me, "program": me, "loaded": True}, clear=True), \
                    mock.patch.object(selfprotect, "_program_id", lambda: me), \
                    mock.patch.object(selfprotect, "_boot_id", lambda: "b"), \
                    mock.patch.object(selfprotect, "_tell_distrust", lambda st: None):
                selfprotect._save_seen()
                self.assertEqual(says(window_left=None), [])
                selfprotect._gate_seen.clear()                      # otro guardián, sin haberlo contado el de antes
                self.assertEqual(says(window_left=None), [])
                selfprotect._gate_seen.clear()
                self.assertEqual(says(**now), [want], now)
                self.assertEqual(says(**now), [])
                selfprotect._gate_seen.clear()                      # y una vez contado, contado está
                self.assertEqual(says(**now), [], now)

    def test_what_the_kernel_stopped_is_kept(self):
        base = {"action": "self_denied", "at": T, "comm": "sh", "exe": None, "uid": 0, "n": 1}
        selfprotect.findings([{**base, "sender": 7, "sig": 9, "target": 5}, {**base, "sender": 8, "sig": 242, "target": 1 << 32},
                              {**base, "sender": 9, "sig": 237, "target": 3, "noted": True}])
        self.assertEqual([t[2] for t in gateexit._tries], [7, 8])


WHO, TRIES, KNOBS, KILLED, OCCUPIED = 3, 4, 5, 6, 7
NOW = 5 * 10 ** 12
GATE, RELAY, GUARDIAN, SHELL = 700, 600, 500, 900
P = 0x200000


class WhatReachesTheGate(unittest.TestCase):
    """sec_kill_program: qué señales le llegan de fuera al gate registrado, y lo que queda apuntado de cada una."""
    OFF = {"tgid": 0x10, "group_leader": 0x18, "start": 0x28}

    def ask(self, pid, sig, target=GATE, start=50, until=0, vacant=False, without=()):
        roles = {(GATE, bpflsm.ROLE_GATE): 50, (RELAY, bpflsm.ROLE_RELAY): 50, (GUARDIAN, bpflsm.ROLE_GUARD): 50}
        maps = {"who": WHO, "tries": TRIES, "knobs": KNOBS, "killed": KILLED, "occupied": OCCUPIED}
        self.vm = vm = VM({
            WHO: HashMap(16, 4, {bpflsm.who_key(p, r, t): b"\1\0\0\0" for (p, r), t in roles.items()}),
            OCCUPIED: HashMap(4, 4, {} if vacant else {bytes(4): b"\7\0\0\0"}), TRIES: HashMap(4, 48),
            KNOBS: HashMap(4, 16, {struct.pack("<I", bpflsm.KNOB_SYSRQ): struct.pack("<IIQ", 1, 0, until)}),
            KILLED: HashMap(4, bpflsm.KILLED.size)}, pid=pid, now=NOW, comm=b"tarea", uid=33)
        vm.put(CTX, struct.pack("<QQI", P, 0, sig) + b"\xEE" * 4)          # un int: sus 32 bits
        for at, tgid, ticks in ((P, target, start), (TASK, pid, 50)):
            vm.put(at + 0x10, struct.pack("<I", tgid))
            vm.put(at + 0x18, struct.pack("<Q", at))
            vm.put(at + 0x28, struct.pack("<Q", ticks * bpflsm.NSEC_PER_TICK))
        return vm.run(bpflsm.sec_kill_program(self.OFF, {k: v for k, v in maps.items() if k not in without}))

    def note(self):
        with mock.patch.object(bpflsm.time, "monotonic_ns", lambda: NOW + 7 * 10 ** 9), \
                mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 5 * 10 ** 9), \
                mock.patch.object(bpflsm.time, "time", lambda: T):
            return bpflsm.killed_note(self.vm.maps[KILLED].items.get(bytes(4)))

    def denied(self):
        return [struct.unpack_from("<QQQ", v) for v in self.vm.items(TRIES).values()]

    def test_from_outside_none(self):
        for sig in (9, 19, 15, 2, 1, 6, 11, 64):
            self.assertEqual(self.ask(SHELL, sig), -errno.EPERM, sig)
            self.assertEqual((self.denied(), self.note()), ([(1, sig, GATE)], None))
            self.assertEqual(self.ask(SHELL, sig, until=NOW), -errno.EPERM, "la ventana ya acabó")

    def test_who_may_and_what_is_noted(self):
        for pid, until, by in ((1, 0, "systemd"), (SHELL, NOW + 1, "account"), (GUARDIAN, 0, "arx"), (RELAY, 0, "arx")):
            for sig in (9, 6, 15):
                self.assertEqual(self.ask(pid, sig, until=until), 0, (pid, sig))
                self.assertEqual(self.denied(), [])
                self.assertEqual(self.note(), {"sig": sig, "sender": pid, "uid": 33, "gate": GATE, "at": T - 2, "by": by,
                                               "comm": "tarea"})

    def test_the_harmless_ones_are_not_noted(self):
        for sig in bpflsm.HARMLESS_SIGNALS:
            for pid in (SHELL, 1):
                self.assertEqual((self.ask(pid, sig), self.note(), self.denied()), (0, None, []))

    def test_what_is_not_about_the_gate(self):
        for kw in ({"target": 4444}, {"start": 51}, {"vacant": True}):       # otro; otro con su número; sin nadie registrado
            self.assertEqual((self.ask(SHELL, 9, **kw), self.note(), self.denied()), (0, None, []), kw)
        self.assertEqual((self.ask(GATE, 6), self.note()), (0, None))        # él mismo

    def test_the_relay_goes_by_its_own_rule(self):
        for pid, sig, want in ((SHELL, 9, -errno.EPERM), (1, 9, -errno.EPERM), (SHELL, 15, 0), (SHELL, 2, 0), (SHELL, 17, 0),
                               (GATE, 9, 0), (RELAY, 9, 0)):
            self.assertEqual(self.ask(pid, sig, target=RELAY, until=NOW + 1), want, (pid, sig))
            self.assertIsNone(self.note())

    def test_a_set_without_those_maps(self):
        for without in (("killed",), ("knobs", "killed")):
            self.assertEqual(self.ask(1, 9, without=without), 0)
            self.assertEqual(self.ask(SHELL, 9, without=without), -errno.EPERM)
            self.assertEqual(self.vm.maps[KILLED].items, {})
        self.assertEqual(self.ask(SHELL, 9, until=NOW + 1, without=("killed",)), 0)
        self.assertEqual(self.ask(SHELL, 9, until=NOW + 1, without=("knobs",)), -errno.EPERM)


class ReadingIt(unittest.TestCase):
    RAW = bpflsm.KILLED.pack(9, 1, 0, GATE, 1, 1, 0, b"systemd")

    def guard(self, **fds):
        return bpflsm.SecretGuard(None, fds, {}, True)

    def test_the_one_of_that_gate(self):
        with mock.patch.object(bpflsm, "_elem", lambda cmd, fd, key, value: self.RAW):
            got = self.guard(killed=9).killed_by(GATE)
            self.assertEqual([got[k] for k in ("sig", "sender", "uid", "comm", "by")], [9, 1, 0, "systemd", "systemd"])
            self.assertIsNone(self.guard(killed=9).killed_by(GATE + 1))
            self.assertIsNone(self.guard().killed_by(GATE), "un conjunto de antes")

    def test_nothing_noted(self):
        for raw in (OSError(errno.ENOENT, "x"), bytes(bpflsm.KILLED.size)):
            with mock.patch.object(bpflsm, "_elem", side_effect=[raw]):
                self.assertIsNone(self.guard(killed=9).killed_by(GATE))
        self.assertIsNone(bpflsm.killed_note(b"corto"))
        self.assertIsNone(bpflsm.killed_note(bytes(bpflsm.KILLED.size)))

    def test_where_it_is_kept(self):
        self.assertEqual(set(bpflsm.SEC_MAP_SPECS), set(bpflsm.SEC_MAPS) | set(bpflsm.SEC_OPTIONAL))
        self.assertEqual(bpflsm.SEC_MAP_SPECS["killed"][:3], (4, bpflsm.KILLED.size, 1))

    def test_those_of_every_pinned_set(self):
        closed = []

        def get(path, flags=0):
            self.assertEqual(flags, bpflsm.BPF_F_RDONLY)
            if "arx-sec-1" in path:
                raise OSError(errno.ENOENT, "x")
            return {"arx-sec-2": 2, "arx-sec-3": 3}[path.split("/")[-2]]
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: [f"/b/arx-sec-{i}" for i in (1, 2, 3)]), \
                mock.patch.object(bpflsm, "obj_get", get), \
                mock.patch.object(bpflsm, "map_items", lambda fd, k, v, n: {bytes(4): self.RAW} if fd == 2 else {}), \
                mock.patch.object(bpflsm.os, "close", closed.append):
            self.assertEqual([k["gate"] for k in bpflsm.last_killed()], [GATE])
        self.assertEqual(closed, [2, 3])


if __name__ == "__main__":
    unittest.main()
