"""El servicio se vuelve a instalar en un servidor que conserva sus cuentas: el gate va primero, se pregunta una cuenta y
lo que Arx pone queda apuntado y con sus drop-ins."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx import accounts, cli  # noqa: E402
from arx.modules import custodyboot, dnsearly, gate, integrity, selfprotect, service, setup, tpmlock  # noqa: E402


class _Host(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d, self.calls, self.placed = d.name, [], []
        for target, name, new in (
                (service, "_systemd_available", lambda: True), (service, "_is_root", lambda: True),
                (service, "install_writers", lambda: []), (service, "UNIT_PATH", os.path.join(self.d, "arx.service")),
                (gate, "UNIT_PATH", os.path.join(self.d, "arx-gate.service")),
                (dnsearly, "UNIT_PATH", os.path.join(self.d, "arx-dnsearly.service")),
                (tpmlock, "UNIT_PATH", os.path.join(self.d, "arx-tpm-lock.service")),
                (custodyboot, "UNIT_PATH", os.path.join(self.d, "arx-early-custody.service")),
                (service, "systemctl", self._systemctl), (service, "place_units", self._place),
                (accounts, "governed", lambda: True), (accounts, "governs_mark", lambda: True),
                (accounts, "start_installed_gate", lambda *a: self.calls.append(("gate",)) or True)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def _systemctl(self, *args, **kw):
        self.calls.append(args)
        rc = 3 if args[:1] == ("is-active",) and not getattr(self, "active", False) else 0
        return subprocess.CompletedProcess(args, rc, stdout="", stderr="")

    def _place(self, texts):
        self.placed.append(dict(texts))
        for p, text in texts.items():
            with open(p, "w") as f:
                f.write(text)
        return list(texts), []


class TheGateGoesFirst(_Host):
    def test_its_unit_is_placed_and_it_starts(self):
        self.assertTrue(service.gate_first("/usr/bin/arx"))
        self.assertEqual(self.placed, [{gate.UNIT_PATH: gate.unit_text("/usr/bin/arx")}])
        self.assertEqual(self.calls, [("daemon-reload",), ("gate",)])

    def test_with_its_unit_there_it_only_starts(self):
        open(gate.UNIT_PATH, "w").close()
        self.assertTrue(service.gate_first())
        self.assertEqual((self.placed, self.calls), ([], [("gate",)]))

    def test_nothing_is_done_where_it_is_not_needed(self):
        open(service.UNIT_PATH, "w").close()
        self.assertFalse(service.gate_first())            # el servicio ya está
        os.unlink(service.UNIT_PATH)
        for target, name, new in ((accounts, "governs_mark", lambda: False), (service, "_is_root", lambda: False),
                                  (service, "_systemd_available", lambda: False),
                                  (service, "install_writers", lambda: ["maria"])):
            with self.subTest(name), mock.patch.object(target, name, new):
                self.assertFalse(service.gate_first())
        self.assertEqual((self.placed, self.calls), ([], []))

    def test_a_unit_that_cannot_be_written_leaves_it_to_the_installation(self):
        with mock.patch.object(service, "place_units", lambda texts: ([], [(gate.UNIT_PATH, "EROFS")])):
            self.assertFalse(service.gate_first())
        self.assertEqual(self.calls, [])

    def test_a_gate_that_does_not_start_does_not_stop_the_installation(self):
        for end in (lambda *a: False, mock.Mock(side_effect=subprocess.TimeoutExpired("systemctl", 60)),
                    mock.Mock(side_effect=OSError("x"))):
            out = io.StringIO()
            with mock.patch.object(accounts, "start_installed_gate", end), contextlib.redirect_stdout(out):
                self.assertFalse(service.gate_first())
            self.assertIn("journalctl -u arx-gate", out.getvalue())       # y se dice


class NewAccountsOnANewServer(_Host):
    def test_the_service_is_installed_as_always(self):
        """Cuentas recién creadas (arx setup) y el gate sin haber gobernado nunca: ni se arranca ni se pregunta."""
        done = []
        args = types.SimpleNamespace(saction="install", exec_path=None, enforce=True)
        with mock.patch.object(accounts, "governs_mark", lambda: False), \
                mock.patch.object(cli.os.path, "exists", lambda p: False), \
                mock.patch.object(cli, "_account_ok", mock.Mock(side_effect=AssertionError("asked"))), \
                mock.patch.object(service, "run", lambda *a, **kw: done.append(a) or 0):
            self.assertEqual(cli.cmd_service(args), 0)
        self.assertEqual((len(done), self.placed, self.calls), (1, [], []))


class AnAccountIsAsked(_Host):
    def install(self, first, ok, enforce=True):
        asked, done = [], []
        args = types.SimpleNamespace(saction="install", exec_path=None, enforce=enforce)
        with mock.patch.object(service, "gate_first", lambda exe=None: first), \
                mock.patch.object(cli, "_account_ok", lambda *a: asked.append(a) or ok), \
                mock.patch.object(cli.os.path, "exists", lambda p: False), \
                mock.patch.object(service, "run", lambda *a, **kw: done.append(a) or 0), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            r = cli.cmd_service(args), len(asked), len(done)
        self.said = out.getvalue()
        return r

    def test_once_the_gate_answers(self):
        self.assertEqual(self.install(True, True), (0, 1, 1))
        self.assertEqual(self.said, "")
        self.assertEqual(self.install(True, False), (1, 1, 0))
        self.assertIn("sudo arx service install --enforce\n", self.said)   # el gate se queda en marcha: se dice, con la misma orden
        self.assertEqual(self.install(True, False, enforce=False), (1, 1, 0))
        self.assertIn("sudo arx service install\n", self.said)

    def test_and_not_without_it(self):
        self.assertEqual(self.install(False, False), (0, 0, 1))

    def test_setup_brings_the_gate_up_before_asking(self):
        order = []
        with mock.patch.object(service, "gate_first", lambda *a: order.append("gate") or True), \
                mock.patch.object(accounts, "exist", lambda: True), mock.patch.object(setup, "_ANSWERS", None), \
                mock.patch.object(setup, "_ask", lambda *a, **kw: "es"), \
                mock.patch.object(accounts, "authorize_creds", lambda *a: order.append("account")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(setup.run(), 1)
        self.assertEqual(order, ["gate", "account"])


class WhatItPutsIsNoted(_Host):
    def test_a_unit_already_there_and_not_noted_is_noted(self):
        for noted, times in (({}, 1), ({gate.UNIT_PATH: "0" * 64}, 0)):
            self.placed, sealed = [], []
            with open(gate.UNIT_PATH, "w") as f:
                f.write(gate.unit_text("/usr/bin/arx"))
            with self.subTest(noted=bool(noted)), mock.patch.object(integrity, "own_artifacts", lambda n=noted: n), \
                    mock.patch.object(service, "_seal_extra", lambda paths, add: sealed.append((list(paths), add))), \
                    mock.patch.object(tpmlock, "install_unit", lambda *a: None), \
                    mock.patch.object(custodyboot, "install_unit", lambda *a: None):
                gate.install_unit("/usr/bin/arx")
            self.assertEqual(sealed, [([gate.UNIT_PATH], True)] * times)

    def install(self, active, enabled):
        self.active, self.calls = active, []
        note = self.calls.append
        with mock.patch.object(service, "_prereqs_ok", lambda: True), \
                mock.patch.object(service, "ensure_needrestart", lambda: False), \
                mock.patch.object(service, "_say_tpm_users", lambda: None), \
                mock.patch.object(service, "_install_gate", lambda *a, **kw: None), \
                mock.patch.object(service, "_persist_audit_rules", lambda: None), \
                mock.patch.object(service, "_install_dnsearly", lambda exe: note("dns")), \
                mock.patch.object(service, "restart_order", lambda: service.RESTART_ORDER), \
                mock.patch.object(service, "place_units", lambda texts: (list(texts), [])), \
                mock.patch.object(selfprotect, "settings", lambda cfg=None: {"enabled": enabled}), \
                mock.patch.object(selfprotect, "write_dropin", lambda: note("dropin") or True), \
                mock.patch.object(selfprotect, "dropin_after_install", lambda: note("settled")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(service.install("/usr/bin/arx"), 0)
        keep = ("dns", "dropin", ("enable", "--now", "arx-gate"), "settled", ("enable", "--now", "arx"))
        return [c for c in self.calls if c in keep]

    def test_the_protection_left_on_has_its_dropins_before_the_guardian_starts(self):
        g, a = ("enable", "--now", "arx-gate"), ("enable", "--now", "arx")
        self.assertEqual(self.install(False, True), ["dns", "dropin", g, "settled", a])
        self.assertEqual(self.install(False, False), ["dns", g, a])
        self.assertEqual(self.install(True, True), ["dns", g, a])     # en marcha los mantiene el guardián


if __name__ == "__main__":
    unittest.main()
