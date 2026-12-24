"""0.1.2 · la base de lo que una orden escribe, quinta revisión (X1-X3 y las observaciones): el aval y el anuncio llevan
solo lo que el gate compara, así que lo que no decide no cambia nada de lo que viaja; los nombres que la orden manda
para un aviso son cortos y pocos; el cuerpo es ASCII y su memoria se estima bien; el gate no lee un fichero vigilado
más grande de lo que Arx escribe (avisa y sigue con su foto); «busy» llega antes que el plazo de la orden; y escribir
la configuración no espera el cerrojo indefinidamente.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import tracemalloc  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402
from test_0112_cuentas_base4 import _Raw  # noqa: E402

GRACE = selfprotect.WATCH_GRACE_S + 1
NEW = "una clave nueva y bien larga"


def by_hand(fn):
    """accounts.json editado a mano, sin Arx."""
    p = accounts._path()
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d))


class X1WhatDoesNotDecideDoesNotTravel(_Gate):
    SMALL = [[] for _ in range(720000)]      # unos 2 MiB de valores pequeños

    def rejected_and_rebuilt(self, where):
        """Lo que no cabe en lo que Arx lee lo rechazan igual el gate (aviso crítico) y la orden (que lo deja donde está y
        dice cómo volver); `arx protect revert` lo rehace desde la foto del gate (guardando antes una copia) y las
        órdenes vuelven a valer."""
        self.start()
        self.watch()
        by_hand(where)
        self.watch()
        self.watch(after=GRACE)
        told = [e for e in self.tampered() if e.get("file") == "accounts" and e.get("too_large")]
        self.assertTrue(told)
        self.assertEqual([f["sev"] for f in selfprotect.findings(told)], ["crit"] * len(told))
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        ok, why = accounts.passwd("mperez", NEW)
        self.assertFalse(ok)
        self.assertIn("arx protect revert", why)
        self.assertTrue(accounts._path().exists())                                  # se queda donde está
        self.now += 30
        creds = self.login("mperez", KEY, "configure", "protect revert", creds=True)
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), mock.patch("sys.stdout", out):
            rc = selfprotect.revert_cmd(ask=lambda prompt: "s")
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual(sorted(config.read_strict(accounts._path())["accounts"]), sorted(self.k.accts["accounts"]))
        self.assertTrue(list(config.config_dir().glob("accounts.json.corrupt-*")))   # la copia de lo que había
        self.now += 30
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        self.assertTrue(accounts.passwd("mperez", NEW)[0])
        self.assertTrue(accounts.verify_pw(NEW, self.k.accts["accounts"]["mperez"]["pw"]))

    def test_two_mebibytes_of_small_values_in_the_file(self):
        self.rejected_and_rebuilt(lambda d: d.update(x=self.SMALL))

    def test_two_mebibytes_in_a_field_of_an_account(self):
        self.rejected_and_rebuilt(lambda d: d["accounts"]["luis"].update(x=self.SMALL))

    def test_twenty_mebibytes_in_the_file(self):
        self.rejected_and_rebuilt(lambda d: d.update(x="x" * (20 << 20)))

    def test_what_fits_and_does_not_decide_neither_travels_nor_stops_anything(self):
        self.start()
        self.watch()
        by_hand(lambda d: d.update(x=["y" * 100] * 2000))
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        sent, real = [], accounts._ask_gate

        def ask(req, timeout=20.0):
            sent.append(len(json.dumps(req)))
            return real(req, timeout)
        with mock.patch.object(accounts, "_ask_gate", ask):
            self.assertTrue(accounts.passwd("mperez", NEW)[0])
        self.assertLess(max(sent), 64 * 1024)
        self.assertTrue(accounts.verify_pw(NEW, self.k.accts["accounts"]["mperez"]["pw"]))

    def test_the_announcement_carries_only_what_is_compared(self):
        self.start()
        by_hand(lambda d: d["accounts"]["luis"].update(x="x" * (1 << 20)))
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        sent, real = [], accounts._ask_gate

        def ask(req, timeout=20.0):
            if req.get("op") == "wrote":
                sent.append(req)
            return real(req, timeout)
        with mock.patch.object(accounts, "_ask_gate", ask):
            self.assertTrue(accounts.passwd("mperez", NEW)[0])
        self.assertTrue(sent)
        self.assertNotIn("x", sent[-1]["content"]["accounts"]["accounts"]["luis"])
        self.assertLess(len(json.dumps(sent[-1])), 64 * 1024)

    def test_each_refusal_says_its_own_reason(self):
        said = {why: accounts._gate_refusal({"ok": False, "why": why}) for why in ("big", "body", "busy", "grant")}
        self.assertEqual(len(set(said.values())), 4)
        self.assertTrue(all("no contestó" not in t for t in said.values()))
        self.assertIn("no contestó", accounts._gate_refusal(None))


class X2TheNamesOfAnAlertAreShortAndFew(_Gate):
    def test_a_long_name_written_meanwhile_does_not_stop_the_command(self):
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        real = accounts.hash_pw

        def rewritten(pw, n=None):                                # entre la lectura de la orden y su aval
            by_hand(lambda d: d["accounts"].update({"z" * 20000: {"role": "subadmin"}}))
            return real(pw, n)
        with mock.patch.object(accounts, "hash_pw", rewritten):
            self.assertTrue(accounts.passwd("mperez", NEW)[0])
        told = [e for e in self.tampered() if e.get("under_lock")]
        self.assertEqual([e.get("what") for e in told], [["?"]])  # anotado, con el nombre reducido a «?»

    def test_the_names_the_command_sends_are_cut_and_capped(self):
        read = {"accounts": {}}
        now = json.dumps({"accounts": {("n%d" % i) + "y" * 100: {"role": "admin"} for i in range(40)}}).encode()
        names = accounts._differ("accounts", read, now)
        self.assertLessEqual(len(names), accounts.DIFFER_MAX)
        self.assertTrue(all(len(n) <= 60 for n in names))

    def test_the_gate_keeps_only_what_can_be_a_name(self):
        self.assertEqual(selfprotect._names(["luis", "x" * 100, "a b", 5, "luis", "0a1b2c3d"]), ["luis", "?", "0a1b2c3d"])
        self.assertEqual(len(selfprotect._names([f"n{i}" for i in range(40)])), 12)


class X3TheBodyIsAscii(_Raw):
    def test_a_body_that_is_not_ascii_is_refused(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        body = '{"accounts": {}, "x": "é"}'.encode()
        head = {"op": "base", "file": "accounts", "grant": accounts._GATE["grant"], "body": len(body)}
        lines, _ = self.raw(json.dumps(head).encode() + b"\n", body, pid=self.pid)
        self.assertIn({"send": True}, lines)
        self.assertEqual(lines[-1].get("why"), "body")

    def test_the_estimate_covers_text_that_is_not_ascii(self):
        raw = b'"' + b"a" * (4 << 20) + "\U0001f600".encode() + b'"'
        tracemalloc.start()
        selfprotect.loads_request(raw.decode("utf-8"))
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertGreaterEqual(selfprotect._body_mib(raw), (peak + len(raw)) / (1 << 20))


class TheGateDoesNotReadAWatchedFileLargerThanArxWrites(_Gate):
    def test_a_padded_configuration_is_an_alert_without_reading_it(self):
        self.start()
        self.watch()
        before = self.k.files["config"]
        path = config.config_path()
        d = json.loads(path.read_text())
        d["x"] = "x" * int(5.3 * (1 << 20))
        path.write_text(json.dumps(d))
        seen, real = [], selfprotect.loads_request

        def loads(text):
            seen.append(len(text))
            return real(text)
        with mock.patch.object(selfprotect, "loads_request", loads):
            self.watch()
            self.watch(after=GRACE)
            self.assertFalse(self.ask({"op": "attest", "file": "config"})["same"])
        self.assertLessEqual(max(seen or [0]), selfprotect.WATCH_CAPS["config.json"])
        told = [e for e in self.tampered() if e.get("file") == "config"]
        self.assertEqual(len(told), 1)
        self.assertGreater(told[0]["too_large"], 5 << 20)
        f = selfprotect.findings(told)[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("MiB", f["detail"])
        self.assertEqual(self.k.files["config"], before)            # sigue con su foto

    def test_a_padded_device_list_never_counts_as_hardening(self):
        self.start()
        self.watch()
        (config.config_dir() / "remote.json").write_text(json.dumps({"devices": {}, "x": [[]] * 300000}))
        self.watch()
        self.watch(after=GRACE)
        self.assertTrue([e for e in self.tampered() if e.get("file") == "remote" and e.get("too_large")])
        self.assertNotIn("too_large", self.k.files.get("remote") or {})


class TheObservations(_Gate):
    def test_busy_comes_before_the_command_gives_up(self):
        self.assertLess(selfprotect.BODY_SLOT_WAIT_S, 5.0)
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        self.assertTrue(self.k.bodies.acquire(timeout=1))
        try:
            t = time.monotonic()
            with self.assertRaises(accounts.BaseRefused) as ctx:
                accounts.passwd("mperez", NEW)
            took = time.monotonic() - t
        finally:
            self.k.bodies.release()
        self.assertIn("otra orden", str(ctx.exception))
        self.assertLess(took, 5.0)

    def test_writing_the_configuration_does_not_wait_long_for_the_lock(self):
        got, release = threading.Event(), threading.Event()

        def holder():
            with config.locked("config"):
                got.set()
                release.wait(10)
        t = threading.Thread(target=holder, daemon=True)
        t.start()
        self.assertTrue(got.wait(5))
        try:
            with mock.patch.object(config, "WRITE_LOCK_WAIT_S", 0.3):
                start = time.monotonic()
                config.save_config({**config.load_config_disk(), "lang": "es"})
                took = time.monotonic() - start
        finally:
            release.set()
            t.join(5)
        self.assertLess(took, 3.0)
        self.assertEqual(config.load_config().get("lang"), "es")


if __name__ == "__main__":
    unittest.main()
