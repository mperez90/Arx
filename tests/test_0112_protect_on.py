"""0.1.2 · `arx protect on` dice lo que es verdad: con la protección ya puesta en el núcleo, ✓; si lo que falta es que
el gate tome los secretos de los códigos (para abrir una ventana con una cuenta), eso va en una línea aparte, con el
tiempo que lleva, y no es un fallo. El gate que arranca esperando esos secretos lo dice al momento: el guardián
despierta con ello y se los pasa sin esperar a su barrido.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts  # noqa: E402
from arx.modules import bpflsm, gate, selfprotect  # noqa: E402
from test_0112_cuentas_totp_gate import _Held  # noqa: E402

# la secuencia grabada en cf4-d13 (g-a-p): el gate se va, vuelve con la protección en el núcleo y espera los secretos
RESTARTING = {}
IN_KERNEL_WAITING = {"loaded": True, "why": None, "why_code": None, "totp_wait": True, "totp_wait_why": "kernel",
                     "accounts": "965073c8ce60e181"}
READY = {**IN_KERNEL_WAITING, "totp_wait": False, "totp_wait_why": None}


class _Replay(unittest.TestCase):
    def run_in_force(self, states, timeout=0.3, guard=True, lsm=True, adopted=None):
        seq = list(states)
        self.handed = []

        def ask(req, timeout=None, **k):
            if req.get("op") == "adopt_accounts":
                self.handed.append(req)
                if adopted is not None:
                    seq[:] = [adopted]
                return {"ok": adopted is not None}
            return seq.pop(0) if len(seq) > 1 else seq[0]
        with mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(selfprotect, "guard_running", lambda: guard), \
                mock.patch.object(bpflsm, "available", lambda: (lsm, "")), \
                mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "gate_fix", lambda: "sudo systemctl start arx-gate"), \
                mock.patch("builtins.print"):
            return selfprotect._protect_in_force(timeout=timeout, sleep=lambda s: None)


class Replay(_Replay):
    def test_in_the_kernel_and_still_taking_the_secrets_is_not_a_failure(self):
        got = self.run_in_force([RESTARTING, IN_KERNEL_WAITING])
        self.assertIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("kernel", got)
        self.assertNotIn("⚠", got)

    def test_once_the_secrets_are_there_nothing_is_said(self):
        self.assertIsNone(self.run_in_force([RESTARTING, IN_KERNEL_WAITING, READY]))

    def test_not_in_the_kernel_is_still_a_failure(self):
        got = self.run_in_force([RESTARTING, {**IN_KERNEL_WAITING, "loaded": False, "why": "x", "why_code": "error"}])
        self.assertNotIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("⚠", got)

    def test_the_command_says_done_and_the_window_apart(self):
        out = []
        with mock.patch.object(selfprotect, "_protect_in_force",
                               lambda *a, **k: selfprotect.InForceButNoWindowYet("  ventana: aún no (kernel, 61 s)")), \
                mock.patch.object(selfprotect.runcmd, "run", lambda argv, **kw: mock.Mock(returncode=0, stdout="")), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {p: "yes" for p in props}), \
                mock.patch.object(selfprotect, "write_dropin", lambda: True), \
                mock.patch.object(selfprotect.config, "load_config_disk", lambda: {}, create=True), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                mock.patch.object(selfprotect.config, "write_json", lambda *a, **k: None), \
                mock.patch.object(selfprotect.config, "save_config", lambda *a, **k: None), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            rc = selfprotect.run(mock.Mock(protect_cmd="on", minutes=5))
        self.assertEqual(rc, 0)
        self.assertTrue(any(line.startswith("✓") for line in out), out)
        self.assertEqual(out[-1], "  ventana: aún no (kernel, 61 s)")


class WhatTheRestartedGuardianFinds(unittest.TestCase):
    """El guardián que reinicia `protect on` arranca con la protección puesta: sus drop-ins ya están cuando los busca."""

    def turn_on(self, reread_by_someone=False):
        done, state = [], {"files": False, "in_force": False}

        def put():
            state["files"] = True
            done.append("files")
            return True

        def write():
            put()
            state["in_force"] = True
            done.append("reload")
            return True

        def remove():
            state.update(files=False, in_force=False)
            done.append("removed")
            return True

        def run(argv, **kw):
            if argv[:2] != ["systemctl", "try-restart"]:
                return mock.Mock(returncode=0, stdout="")
            if reread_by_someone and state["files"] and "removed" not in done:
                state["in_force"] = True
            rc = 1 if state["in_force"] else 0
            done.append((argv[2], rc, state["files"]))
            return mock.Mock(returncode=rc, stdout="")
        with mock.patch.object(selfprotect, "_put_dropins", put), \
                mock.patch.object(selfprotect, "write_dropin", write), \
                mock.patch.object(selfprotect, "remove_dropin", remove), \
                mock.patch.object(selfprotect, "stop_refused", lambda units=None: (state["in_force"], [])), \
                mock.patch.object(selfprotect, "_wait_gate_set", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_wait_guard_registered", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "_protect_in_force", lambda *a, **k: None), \
                mock.patch.object(selfprotect.runcmd, "run", run), \
                mock.patch.object(selfprotect.config, "load_config_disk", lambda: {}, create=True), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                mock.patch.object(selfprotect.config, "save_config", lambda *a, **k: None), \
                mock.patch("builtins.print"):
            rc = selfprotect.run(mock.Mock(protect_cmd="on", minutes=5))
        self.assertEqual(rc, 0)
        self.assertEqual(state, {"files": True, "in_force": True})
        return done

    def test_the_files_are_there_before_it_restarts(self):
        self.assertEqual(self.turn_on(), ["files", ("arx.service", 0, True), ("arx-gate.service", 0, True), "files",
                                          "reload"])

    def test_if_systemd_already_read_them_the_restart_still_happens(self):
        done = self.turn_on(reread_by_someone=True)
        self.assertEqual([d for d in done if isinstance(d, tuple)],
                         [("arx.service", 1, True), ("arx.service", 0, False), ("arx-gate.service", 0, True)])


class RenewedWhileStillOff(unittest.TestCase):
    """Lo que arrancó con la autoprotección puesta y sigue en marcha después de apagarla se reinicia antes de volver a
    encenderla; lo demás se reinicia como siempre, ya encendida."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.done, self.said, self.disk = [], [], {"protect": {"enabled": False}, "n": 1}
        self.procs = {"arx.service": [4001, 700], "arx-gate.service": [4002, 701]}
        self.hangs, self.comes_back = set(), True
        for target, name, value in (
                (selfprotect.config, "run_dir", lambda: Path(self.dir.name)),
                (selfprotect.config, "load_config_disk", lambda: json.loads(json.dumps(self.disk))),
                (selfprotect.config, "load_config", lambda: dict(self.disk)),
                (selfprotect.config, "save_config", self.save),
                (selfprotect, "_stat", lambda pid: next(((1, b) for p, b in self.procs.values() if p == pid), None)),
                (selfprotect, "_systemd_main", lambda unit: self.procs[unit][0]),
                (selfprotect.runcmd, "run", self.run_cmd),
                (selfprotect, "_put_dropins", lambda: True),
                (selfprotect, "write_dropin", lambda: self.done.append("reload") or True),
                (selfprotect, "stop_refused", lambda units=None: (True, []) if units is None else (False, [])),
                (selfprotect, "_wait_gate_set", lambda *a, **k: True),
                (selfprotect, "_wait_guard_registered", lambda *a, **k: True),
                (selfprotect, "_protect_in_force", lambda *a, **k: None),
                (selfprotect.time, "sleep", lambda s: None),
                (selfprotect, "RENEW_WAIT_S", 0.2)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self._renew = selfprotect._renew_while_off
        p = mock.patch.object(selfprotect, "_renew_while_off", lambda: self._renew(0.2, lambda s: None))
        p.start()
        self.addCleanup(p.stop)

    def save(self, cfg, *a, **k):
        self.disk = cfg
        self.done.append("on" if cfg["protect"]["enabled"] else "off")

    def started(self, unit, protected):
        """Como en su proceso, al poner su manejador de SIGTERM."""
        with mock.patch.object(selfprotect.os, "getpid", lambda: self.procs[unit][0]):
            selfprotect._note_start(unit, protected)

    def run_cmd(self, argv, **kw):
        if argv[:2] != ["systemctl", "try-restart"]:
            return mock.Mock(returncode=0, stdout="")
        unit = argv[2]
        self.done.append(unit)
        if unit in self.hangs:
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        self.procs[unit] = [self.procs[unit][0] + 10, self.procs[unit][1] + 10]
        if self.comes_back:
            self.started(unit, self.disk["protect"]["enabled"])
        return mock.Mock(returncode=0, stdout="")

    def turn_on(self):
        with mock.patch("builtins.print", lambda *a, **k: self.said.append(" ".join(map(str, a)))):
            return selfprotect.run(mock.Mock(protect_cmd="on", minutes=5))

    def test_what_started_protected_is_renewed_before_it_is_on(self):
        for unit in self.procs:
            self.started(unit, True)
        self.assertEqual(self.turn_on(), 0)
        self.assertEqual(self.done, ["arx.service", "arx-gate.service", "on", "arx.service", "arx-gate.service",
                                     "reload"])
        self.assertTrue(all(selfprotect._started_protected(u) for u in self.procs))

    def test_only_the_one_that_did(self):
        self.started("arx.service", False)
        self.started("arx-gate.service", True)
        self.assertEqual(self.turn_on(), 0)
        self.assertEqual(self.done, ["arx-gate.service", "on", "arx.service", "arx-gate.service", "reload"])

    def test_the_one_that_started_again_by_itself_meanwhile_is_not_restarted_again(self):
        run_cmd = self.run_cmd

        def and_the_gate(argv, **kw):
            out = run_cmd(argv, **kw)
            if argv[-1] == "arx.service" and argv[1] == "try-restart":
                self.procs["arx-gate.service"] = [self.procs["arx-gate.service"][0] + 10, 799]
                self.started("arx-gate.service", True)
            return out
        with mock.patch.object(selfprotect.runcmd, "run", and_the_gate):
            self.assertEqual(self.turn_on(), 0)
        self.assertEqual(self.done, ["on", "arx.service", "reload"])

    def test_without_a_note_or_with_one_of_another_process_as_always(self):
        for note in (False, True):
            with self.subTest(note=note):
                self.done, self.disk = [], {"protect": {"enabled": False}}
                if note:
                    for unit in self.procs:
                        self.started(unit, True)
                    self.procs = {u: [p, b + 1] for u, (p, b) in self.procs.items()}
                self.assertEqual(self.turn_on(), 0)
                self.assertEqual(self.done, ["on", "arx.service", "arx-gate.service", "reload"])

    def test_what_changed_in_the_file_meanwhile_is_kept(self):
        self.started("arx.service", True)
        run_cmd = self.run_cmd

        def changed(argv, **kw):
            self.disk = {**self.disk, "n": 2}
            return run_cmd(argv, **kw)
        with mock.patch.object(selfprotect.runcmd, "run", changed):
            self.assertEqual(self.turn_on(), 0)
        self.assertEqual(self.disk["n"], 2)

    def test_it_stays_off_if_they_cannot_be_renewed(self):
        for how in ("hangs", "never back"):
            with self.subTest(how=how):
                self.done, self.said = [], []
                self.hangs, self.comes_back = ({"arx.service"} if how == "hangs" else set()), how == "hangs"
                self.started("arx.service", True)
                self.assertEqual(self.turn_on(), 1)
                self.assertEqual(self.done, ["arx.service"])
                self.assertFalse(self.disk["protect"]["enabled"])
                self.assertIn("arx.service", self.said[0])
                self.assertIn("sigue apagada", self.said[-1])

    def test_refused_by_a_dropin_put_back_late_it_goes_on_without_it(self):
        self.started("arx.service", True)
        held, run_cmd = [True], self.run_cmd

        def refuses(argv, **kw):
            if argv[:2] == ["systemctl", "try-restart"] and held[0]:
                self.done.append("refused")
                return mock.Mock(returncode=1, stdout="")
            return run_cmd(argv, **kw)
        with mock.patch.object(selfprotect.runcmd, "run", refuses), \
                mock.patch.object(selfprotect, "stop_refused", lambda units=None: (held[0] or units is None, [])), \
                mock.patch.object(selfprotect, "remove_dropin", lambda: held.__setitem__(0, False) or True):
            self.assertEqual(self.turn_on(), 0, self.said)
        self.assertEqual(self.done[:3], ["refused", "arx.service", "on"])

    def test_not_restarted_for_another_reason_is_said_at_once(self):
        self.started("arx.service", True)
        with mock.patch.object(selfprotect.runcmd, "run", lambda argv, **kw: mock.Mock(returncode=1, stdout="")), \
                mock.patch.object(selfprotect, "RENEW_WAIT_S", 3600):
            self.assertEqual(self.turn_on(), 1)
        self.assertIn("systemd no reinició arx.service", self.said[0])
        self.assertFalse(self.disk["protect"]["enabled"])

    def test_on_but_a_restart_did_not_finish_is_not_a_done(self):
        self.hangs = {"arx-gate.service"}
        self.assertEqual(self.turn_on(), 1)
        self.assertTrue(self.disk["protect"]["enabled"])
        self.assertIn("arx-gate.service", self.said[0])
        self.assertFalse([x for x in self.said if x.startswith("✓")])

    def test_already_on_nothing_is_restarted(self):
        self.disk["protect"]["enabled"] = True
        self.started("arx.service", True)
        self.assertEqual(self.turn_on(), 0)
        self.assertEqual(self.done, ["on", "reload"])

    def test_the_stop_handler_leaves_the_note(self):
        with mock.patch.object(selfprotect.os, "getpid", lambda: 4001), \
                mock.patch.object(selfprotect, "_POLICIES", []), mock.patch.object(selfprotect.signal, "signal"):
            for enabled in (True, False):
                with self.subTest(enabled=enabled):
                    pol = selfprotect.StopPolicy({"protect": {"enabled": enabled}}, unit="arx.service")
                    pol.install()
                    self.addCleanup(pol.close)
                    self.assertIs(selfprotect._started_protected("arx.service"), enabled)


class WhatIsMissingIsSaidForWhatItIs(_Replay):
    def test_the_gate_without_the_accounts_is_not_said_as_the_secrets(self):
        got = self.run_in_force([RESTARTING, {**READY, "accounts": None}])
        self.assertIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("no tiene las cuentas", got)
        self.assertNotIn("secretos", got)

    def test_the_advice_is_one_that_works_with_the_protection_on(self):
        """Con la protección puesta, `systemctl restart arx-gate` se niega y una ventana necesita un código que el gate
        sin cuentas no puede comprobar: lo que sirve es terminar arx setup o reiniciar el equipo."""
        got = self.run_in_force([RESTARTING, {**READY, "accounts": None}])
        self.assertNotIn("systemctl", got)
        self.assertNotIn("unlock", got)
        self.assertIn("arx setup", got)
        self.assertIn("reinicia el equipo", got)

    def test_a_new_gate_is_handed_the_accounts_now(self):
        """El gate de una instalación nueva (sin palabra ni cuentas) toma las primeras que aparecen: protect on se las
        entrega, una vez, y el ✓ sale cuando las tiene."""
        got = self.run_in_force([RESTARTING, {**READY, "accounts": None}], adopted=READY)
        self.assertIsNone(got)
        self.assertEqual(self.handed, [{"op": "adopt_accounts", "word": ""}])

    def test_handed_once_even_if_it_does_not_take_them(self):
        self.run_in_force([RESTARTING, {**READY, "accounts": None}], timeout=0.5)
        self.assertEqual(len(self.handed), 1)

    def test_a_gate_that_protects_with_the_word_is_not_handed_anything(self):
        got = self.run_in_force([RESTARTING, {**READY, "accounts": None, "word": True}])
        self.assertEqual(self.handed, [])
        self.assertIn("no tiene las cuentas", got)

    def test_the_secrets_are_said_as_the_secrets(self):
        got = self.run_in_force([RESTARTING, IN_KERNEL_WAITING])
        self.assertIn("secretos", got)


class WithoutTheGuardian(_Replay):
    def test_it_says_that_the_guard_is_not_running(self):
        got = self.run_in_force([RESTARTING, IN_KERNEL_WAITING], guard=False)
        self.assertIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("arx service install", got)

    def test_status_and_doctor_say_it_too(self):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "guard_running", return_value=False), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None, **k: {**IN_KERNEL_WAITING,
                                                                                         "secrets": "waiting"}):
            got = doctor.check_gate_secrets({})
        self.assertEqual(got["status"] if "status" in got else got.get("level"), doctor.FAIL)
        self.assertIn("arx service install", str(got))


class WithoutTheBpfLsm(_Replay):
    def test_the_gate_running_and_holding_the_accounts_is_a_check_mark(self):
        """Sin LSM bpf no hay nada que cargar en el núcleo: con el gate en marcha, no apagado y con sus cuentas, ✓."""
        st = {"loaded": False, "why": "no bpf", "why_code": None, "totp_wait": False, "accounts": "x"}
        self.assertIsNone(self.run_in_force([RESTARTING, st], lsm=False))

    def test_the_secrets_still_being_taken_is_a_check_mark_with_its_note(self):
        """Sin LSM bpf, con las cuentas ya dentro y el gate tomando aún los secretos: puesta (✓) y la nota aparte."""
        st = {"loaded": False, "why": "no bpf", "why_code": None, "totp_wait": True, "totp_wait_why": "kernel",
              "accounts": "x"}
        got = self.run_in_force([RESTARTING, st], lsm=False)
        self.assertIsInstance(got, selfprotect.InForceButNoWindowYet)
        self.assertIn("aún está tomando", got)

    def test_off_in_the_gate_is_not_a_check_mark(self):
        st = {"loaded": False, "why": "off", "why_code": "off", "totp_wait": False, "accounts": "x"}
        self.assertIsNotNone(self.run_in_force([RESTARTING, st], lsm=False))


class IsTheGuardianRunning(unittest.TestCase):
    def test_what_systemd_says(self):
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: None):
            self.assertFalse(selfprotect.guard_running())
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: 4242):
            self.assertTrue(selfprotect.guard_running())

    def test_it_asks_about_the_guardian(self):
        asked = []
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: asked.append(unit) or 1):
            selfprotect.guard_running()
        self.assertEqual(asked, ["arx.service"])

    def test_without_an_answer_nobody_is_accused(self):
        def broken(unit):
            raise RuntimeError("bus")
        with mock.patch.object(selfprotect, "_systemd_main", broken):
            self.assertTrue(selfprotect.guard_running())


class DoctorSaysWhoIsMissing(unittest.TestCase):
    def _check(self, guard):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "guard_running", return_value=guard), \
                mock.patch.object(selfprotect, "guard_fix", lambda: "ORDEN-GUARDIAN"), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None, **k: {**IN_KERNEL_WAITING,
                                                                                         "secrets": "waiting"}):
            return doctor.check_gate_secrets({})

    def test_with_the_guardian_stopped_it_fails_and_gives_its_order(self):
        from arx.modules import doctor
        got = self._check(False)
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("ORDEN-GUARDIAN", str(got))

    def test_with_the_guardian_running_it_is_a_wait(self):
        from arx.modules import doctor
        got = self._check(True)
        self.assertEqual(got["status"], doctor.WARN)
        self.assertNotIn("ORDEN-GUARDIAN", str(got))


class TheGateSaysItWhenItStarts(_Held):
    def test_a_gate_that_cannot_read_the_secrets_says_so_at_once(self):
        """El gate que arranca sin poder leer los secretos lo apunta antes de nada: es lo que despierta al guardián."""
        self.held_and_scrubbed()

        def unreadable(*a, **k):
            raise selfprotect.TotpUnreadable("EPERM")
        with mock.patch.object(selfprotect, "load_totp", unreadable):
            self.start()
        waits = [e for e in self.k.events if e.get("action") == "secrets_wait"]
        self.assertEqual(len(waits), 1)
        self.assertEqual(waits[0]["why"], self.k.totp_wait_why)
        self.assertIn(b'"action": "secrets_wait"', gate.WAKE_ACTIONS)

    def test_a_gate_that_reads_them_does_not(self):
        self.held_and_scrubbed()
        self.start()
        self.assertFalse([e for e in self.k.events if e.get("action") == "secrets_wait"])


class TheOrderThatStartsTheGuardian(unittest.TestCase):
    def _fix(self, show):
        with mock.patch.object(selfprotect, "_systemd_show", show):
            return selfprotect.guard_fix()

    def test_installed_and_stopped_it_is_started(self):
        self.assertEqual(self._fix(lambda unit, props: {"LoadState": "loaded"}), "sudo systemctl start arx")

    def test_without_its_unit_the_service_is_installed(self):
        self.assertEqual(self._fix(lambda unit, props: {"LoadState": "not-found"}), "sudo arx service install")
        self.assertEqual(self._fix(lambda unit, props: {}), "sudo arx service install")

    def test_it_asks_about_the_guardian_unit(self):
        asked = []
        self._fix(lambda unit, props: asked.append(unit) or {})
        self.assertEqual(asked, ["arx.service"])

    def test_not_being_able_to_ask_still_gives_an_order(self):
        def broken(unit, props):
            raise OSError("bus")
        self.assertEqual(self._fix(broken), "sudo arx service install")

    def test_the_messages_carry_it(self):
        with mock.patch.object(selfprotect, "guard_fix", lambda: "ORDEN-GUARDIAN"):
            got = _Replay.run_in_force(self, [RESTARTING, IN_KERNEL_WAITING], guard=False)
        self.assertIn("ORDEN-GUARDIAN", got)


class TheGuardianIsWokenAtOnce(unittest.TestCase):
    def test_waiting_for_the_secrets_wakes_the_guardian(self):
        self.assertIn(b'"action": "secrets_wait"', gate.WAKE_ACTIONS)


if __name__ == "__main__":
    unittest.main()
