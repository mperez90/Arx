"""0.1.2 · los primeros diez minutos: `arx block <ip>` desde la terminal, y cómo acaba `arx setup` (qué toca después y,
si falta, la primera llave del superadmin).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "en"

import argparse  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from arx import accounts, cli, config  # noqa: E402
from arx.i18n import set_lang  # noqa: E402
from arx.modules import response, service, setup  # noqa: E402
from arx.modules.response import identity  # noqa: E402

KEY = "a-long-enough-phrase-2026"


class _Host(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        set_lang("en")
        self.addCleanup(set_lang, "es")
        for box in accounts._MEM.values():
            box.clear()

    def patch(self, target, name, value):
        p = mock.patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)

    def said(self, fn, *a):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = fn(*a)
        return rc, out.getvalue()


class BlockFromTheTerminal(_Host):
    IP = "203.0.113.9"

    def run_block(self, *argv):
        return self.said(cli.cmd_block, cli.build_parser().parse_args(["block", *argv]))

    def test_it_blocks_like_the_button_and_says_how_to_lift_it(self):
        self.patch(cli, "_is_root", lambda: True)
        seen = []
        self.patch(response, "block_source", lambda ip, by: seen.append((ip, by)) or (True, f"{ip} blocked 60 min"))
        self.patch(accounts, "authorize", lambda *a, **k: self.fail("blocking hardens: it asks no account"))
        rc, out = self.run_block(self.IP)
        self.assertEqual((rc, seen), (0, [(self.IP, "terminal")]))
        self.assertIn(f"arx unblock {self.IP}", out)

    def test_what_is_never_blocked_stays_so_and_the_exit_code_says_it(self):
        self.patch(cli, "_is_root", lambda: True)
        self.patch(identity._base, "_is_linux_root", lambda: True)
        self.patch(identity.tier1, "_execute_tier1", lambda *a, **k: self.fail("nothing is cut"))
        config.save_config({"out_of_bounds": self.IP})
        for ip in (self.IP, "127.0.0.1", "169.254.169.254", "not-an-ip", "203.0.113.0/24"):
            with self.subTest(ip=ip):
                rc, out = self.run_block(ip)
                self.assertEqual(rc, 1)
                self.assertIn("⚠", out)
                self.assertNotIn("arx unblock", out)

    def test_without_root_it_says_so_and_touches_nothing(self):
        self.patch(cli, "_is_root", lambda: False)
        self.patch(response, "block_source", lambda *a, **k: self.fail("nothing is touched"))
        rc, out = self.run_block(self.IP)
        self.assertEqual(rc, 1)
        self.assertIn("sudo arx block", out)

    def test_an_argument_never_writes_to_the_terminal_as_is(self):
        self.patch(cli, "_is_root", lambda: True)
        rc, out = self.run_block("\x1b[31m1.2.3.4")
        self.assertEqual(rc, 1)
        self.assertNotIn("\x1b", out)


class HowSetupEnds(_Host):
    def superadmin(self, require_key=True):
        ok, why, _secret, _seed = accounts.init_superadmin("ana", "Ana", KEY, by="setup", require_key_if_new=require_key)
        self.assertTrue(ok, why)

    def test_the_next_step_never_starts_a_second_guard(self):
        for guarding, can_start, want, never in ((True, True, "already guards", "arx recon"),
                                                 (False, True, "arx service install", "arx recon"),
                                                 (False, False, "arx recon", "service install")):
            with self.subTest(guarding=guarding, can_start=can_start):
                self.patch(service, "guarding", lambda g=guarding: g)
                text = setup._next_step(can_start)
                self.assertIn(want, text)
                self.assertNotIn(never, text)

    def test_the_first_key_is_the_last_line_only_while_it_is_missing(self):
        _, out = self.said(setup._first_key_left)
        self.assertEqual(out, "")   # sin cuentas, nada
        self.superadmin()
        _, out = self.said(setup._first_key_left)
        self.assertIn("ana", out)
        self.assertIn("sudo arx account key add", out)
        d = accounts.load()
        d["accounts"]["ana"]["keys"] = [{"id": "k1", "type": "ssh-ed25519", "blob": "AAAA", "fp": "SHA256:x"}]
        self.patch(accounts, "load", lambda: d)
        _, out = self.said(setup._first_key_left)
        self.assertEqual(out, "")

    def test_nothing_is_asked_when_keys_are_not_required(self):
        self.superadmin(require_key=False)
        _, out = self.said(setup._first_key_left)
        self.assertEqual(out, "")


class WhatTheDocsTellYouToRunExists(unittest.TestCase):
    """Cada `sudo arx <orden>` de los manuales, el README y las notas es una orden de la CLI."""

    def test_every_command_in_the_docs_is_a_command(self):
        sub = next(a for a in cli.build_parser()._actions if isinstance(a, argparse._SubParsersAction))
        for name in ("docs/manual.md", "docs/manual.es.md", "README.md", "docs/release-v0.1.2.md"):
            with self.subTest(doc=name):
                with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                    used = set(re.findall(r"sudo arx ([a-z][a-z-]+)", f.read()))
                self.assertGreater(len(used), 3)
                self.assertEqual(used - set(sub.choices), set())


class TheOrderThatRestartsArx(unittest.TestCase):
    """Con la autoprotección en el núcleo, systemctl solo no para el servicio: el consejo trae la orden que sí vale."""

    def order(self, **st):
        from arx.modules import selfprotect
        with mock.patch.object(selfprotect, "status", lambda cfg: {"kernel": False, "unlocked_until": 0, **st}):
            return service.restart_order()

    def test_protected_it_opens_the_window_first(self):
        self.assertEqual(self.order(kernel=True), "sudo arx protect unlock && sudo systemctl restart arx")

    def test_without_it_or_with_the_window_open_it_just_restarts(self):
        self.assertEqual(self.order(), "sudo systemctl restart arx")
        self.assertEqual(self.order(kernel=True, unlocked_until=1.0), "sudo systemctl restart arx")

    def test_not_knowing_never_breaks_the_advice(self):
        from arx.modules import selfprotect
        with mock.patch.object(selfprotect, "status", mock.Mock(side_effect=OSError("gate"))):
            self.assertEqual(service.restart_order(), "sudo systemctl restart arx")

    def test_no_advice_writes_the_bare_order(self):
        """Quien aconseje reiniciar el guardián lo pide a restart_order: una orden suelta se negaría."""
        import glob
        bare = re.compile(r"systemctl restart arx(?![-\w])")
        found = []
        for path in glob.glob(os.path.join(ROOT, "src", "arx", "**", "*.py"), recursive=True):
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if bare.search(line) and "protect unlock" not in line and "restart_order" not in line:
                        found.append(f"{os.path.basename(path)}:{n}")
        self.assertEqual(sorted(x.split(":")[0] for x in found), ["config_cli.py", "locale_es.py", "service.py"], found)


if __name__ == "__main__":
    unittest.main()
