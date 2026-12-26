"""v0.1.0 · W0 · `arx undo`: un solo sitio para deshacer lo que Arx hizo por su cuenta.

Hasta ahora cada acción se deshacía con su comando (`unblock`, `unlock`, `accept`, `restore`), y soltar un
confinamiento obligaba a `arx accept`, que además lo enseña a la base. `response.undoable()` lista todo lo vigente,
`response.undo(ref)` deshace una acción por su id, IP o cuenta sin enseñar nada, y deja la decisión anotada: si vuelve,
se observa y se avisa. Es la función que usarán el botón «Revertir» del operador IA y la consola.
Corre con:  python -m unittest discover -s tests
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cli, config  # noqa: E402
from arx.modules import response as r  # noqa: E402

NOW = datetime(2026, 12, 7, 18, 0, tzinfo=timezone.utc)


def iso(dt):
    return dt.isoformat(timespec="seconds")


class Undo(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        self.recorded = []
        for name, value in (("_is_linux_root", lambda: False), ("record", lambda e: self.recorded.append(e))):
            p = mock.patch.object(r, name, value)
            p.start()
            self.addCleanup(p.stop)
        r._save_blocks([
            {"fp": "aaaa111111", "detail": "escaneo desde 203.0.113.9", "applied_at": iso(NOW),
             "expires_at": iso(NOW + timedelta(minutes=40)), "revert": {"tool": "nft_ip", "ip": "203.0.113.9"}},
            {"fp": "bbbb222222", "detail": "/tmp/x sin red", "applied_at": iso(NOW),
             "revert": {"tool": "confine", "exe": "/tmp/x", "units": [], "scopes": []}},
            {"fp": "cccc333333", "detail": "acceso nuevo de mallory", "applied_at": iso(NOW),
             "revert": {"tool": "usermod", "user": "mallory", "uid": 1003}},
            {"fp": "dddd444444", "detail": "bloqueo ya caducado", "applied_at": iso(NOW - timedelta(hours=2)),
             "expires_at": iso(NOW - timedelta(hours=1)), "revert": {"tool": "nft_ip", "ip": "198.51.100.1"}},
        ])

    def test_everything_in_force_is_listed_and_nothing_expired(self):
        with mock.patch.object(r, "list_quarantine", lambda: [{"id": "q-123", "origin": "/etc/shadow", "at": iso(NOW)}]):
            items = {i["id"]: i["kind"] for i in r.undoable(NOW)}
        self.assertEqual(items, {"aaaa111111": "block", "bbbb222222": "confinement", "cccc333333": "account",
                                 "q-123": "quarantine"})

    def test_a_block_is_undone_by_its_ip(self):
        ok, _msg = r.undo("203.0.113.9", NOW)
        self.assertTrue(ok)
        self.assertNotIn("aaaa111111", [b["fp"] for b in r._load_blocks()])

    def test_a_confinement_is_released_without_teaching_it(self):
        ok, _msg = r.undo("bbbb", NOW)
        self.assertTrue(ok)
        self.assertNotIn("bbbb222222", [b["fp"] for b in r._load_blocks()])
        self.assertIn("bbbb222222", r._read_cleared())  # si vuelve: se observa y se avisa, no se vuelve a confinar solo
        self.assertEqual(self.recorded[-1]["kind"], "confinement_lifted")

    def test_an_account_is_unlocked_by_name(self):
        with mock.patch.object(r, "unlock_account", lambda user: f"usermod -U {user}") as _:
            ok, msg = r.undo("mallory", NOW)
        self.assertTrue(ok)
        self.assertIn("mallory", msg)

    def test_a_quarantined_file_goes_back(self):
        with mock.patch.object(r, "list_quarantine", lambda: [{"id": "q-123", "origin": "/etc/shadow", "at": iso(NOW)}]), \
                mock.patch.object(r, "restore_quarantined", lambda qid, **_kw: "restaurado a /etc/shadow"):
            ok, _msg = r.undo("q-123", NOW)
        self.assertTrue(ok)

    def test_ambiguity_and_nothing_are_refused(self):
        r._save_blocks(r._load_blocks() + [{"fp": "aaaa999999", "detail": "otro", "applied_at": iso(NOW),
                                              "expires_at": iso(NOW + timedelta(minutes=10)),
                                              "revert": {"tool": "nft_ip", "ip": "203.0.113.10"}}])
        self.assertFalse(r.undo("aaaa", NOW)[0])
        self.assertFalse(r.undo("zzzz", NOW)[0])
        self.assertFalse(r.undo("", NOW)[0])


class OneFindingSeveralActions(unittest.TestCase):
    """B85: una reverse shell contenida son dos acciones con la misma huella (el canal C2 y la suspensión). `undo` y
    `unblock` decían «varias coinciden» y no había forma de deshacerla."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        for name, value in (("_is_linux_root", lambda: False), ("record", lambda e: None)):
            p = mock.patch.object(r, name, value)
            p.start()
            self.addCleanup(p.stop)
        exp = iso(NOW + timedelta(minutes=40))
        r._save_blocks([
            {"fp": "eeee555555", "detail": "shell → 203.0.113.5:4444", "applied_at": iso(NOW), "expires_at": exp,
             "revert": {"tool": "nft_c2", "ip": "203.0.113.5", "port": 4444}},
            {"fp": "eeee555555", "detail": "shell → 203.0.113.5:4444", "applied_at": iso(NOW), "expires_at": exp,
             "revert": {"tool": "sigstop", "exe": "/bin/sh", "pids": [4242]}},
            {"fp": "ffff666666", "detail": "otro", "applied_at": iso(NOW), "expires_at": exp,
             "revert": {"tool": "nft_ip", "ip": "198.51.100.7"}},
        ])

    def test_listed_once_with_its_actions(self):
        items = [i for i in r.undoable(NOW) if i["id"] == "eeee555555"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["actions"], 2)
        self.assertEqual(items[0]["ip"], "203.0.113.5")

    def test_undo_lifts_all_of_them(self):
        ok, _msg = r.undo("eeee555555", NOW)
        self.assertTrue(ok)
        self.assertEqual([b["fp"] for b in r._load_blocks()], ["ffff666666"])

    def test_unblock_by_its_id_too(self):
        self.assertTrue(r.unblock("eeee", NOW)[0])
        self.assertEqual([b["fp"] for b in r._load_blocks()], ["ffff666666"])

    def test_two_different_findings_are_still_ambiguous(self):
        r._save_blocks(r._load_blocks() + [{"fp": "eeee777777", "detail": "x", "applied_at": iso(NOW),
                                              "expires_at": iso(NOW + timedelta(minutes=5)),
                                              "revert": {"tool": "nft_ip", "ip": "192.0.2.1"}}])
        self.assertFalse(r.unblock("eeee", NOW)[0])

    def test_the_same_ip_blocked_by_two_findings_is_undone_by_id(self):
        r._save_blocks(r._load_blocks() + [{"fp": "abab121212", "detail": "fuerza bruta", "applied_at": iso(NOW),
                                              "expires_at": iso(NOW + timedelta(minutes=30)),
                                              "revert": {"tool": "nft_ip", "ip": "198.51.100.7"}}])
        ok, msg = r.undo("ffff666666", NOW)
        self.assertTrue(ok, msg)
        self.assertEqual(sorted(b["fp"] for b in r._load_blocks()), ["abab121212", "eeee555555", "eeee555555"])

    def test_an_invalid_revert_stays_in_force_and_is_said(self):
        with mock.patch.object(r, "_is_linux_root", lambda: True), \
                mock.patch.object(r, "_apply_revert", lambda rv: None if rv.get("tool") == "sigstop" else "nft"):
            ok, msg = r.unblock("eeee555555", NOW)
        self.assertTrue(ok)
        self.assertIn("1 acción(es) no se pudieron revertir", msg)
        self.assertEqual([b["revert"]["tool"] for b in r._load_blocks() if b["fp"] == "eeee555555"], ["sigstop"])


class UndoCommand(unittest.TestCase):
    """Deshacer es aflojar: sin la palabra no se deshace nada."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        config.save_config({"auth_word": config.hash_word("la-palabra-buena")})
        self.calls = []
        p = mock.patch.object(r, "undo", lambda ref, now=None: (self.calls.append(ref), (True, "hecho"))[1])
        p.start()
        self.addCleanup(p.stop)

    def run_cmd(self, ref, word):
        out = io.StringIO()
        with mock.patch("arx.config.read_word", lambda prompt="": word), redirect_stdout(out):
            rc = cli.cmd_undo(argparse.Namespace(ref=ref))
        return rc, out.getvalue()

    def test_a_wrong_word_undoes_nothing(self):
        rc, out = self.run_cmd("aaaa", "otra")
        self.assertEqual(rc, 1)
        self.assertEqual(self.calls, [])
        self.assertIn("No se hizo nada", out)   # rc14: el mensaje es de accounts.authorize

    def test_the_right_word_undoes(self):
        rc, _out = self.run_cmd("aaaa", "la-palabra-buena")
        self.assertEqual(rc, 0)
        self.assertEqual(self.calls, ["aaaa"])

    def test_the_command_is_registered(self):
        args = cli.build_parser().parse_args(["undo", "203.0.113.9"])
        self.assertEqual(args.ref, "203.0.113.9")


if __name__ == "__main__":
    unittest.main()


class LiftVersusRestore(unittest.TestCase):
    """Lab de red (u24, 0.1.0 fase 5): el operador soltó el C2 de una reverse shell y, un segundo después, el barrido
    del guardián (que había leído el registro antes) lo volvió a poner con un aviso alto falso de «firewall vaciado».
    Y un `nft delete` que falla ya no se da por levantado."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.block = {"fp": "e1075a64df", "detail": "reverse shell", "revert": {"tool": "nft_c2", "ip": "203.0.113.4",
                                                                               "port": 4444},
                      "applied_at": iso(NOW), "expires_at": iso(NOW + timedelta(minutes=50))}

    def test_a_block_lifted_meanwhile_is_not_put_back(self):
        added = []
        loads = iter([[self.block], []])           # la primera lectura (sin cerrojo) lo ve; dentro del cerrojo, ya no

        def fake_run(argv, **k):
            if argv[:3] == ["nft", "add", "element"]:
                added.append(argv)
            return mock.Mock(returncode=1 if argv[:3] == ["nft", "get", "element"] else 0, stderr="", stdout="")
        with mock.patch.object(r, "_is_linux_root", lambda: True), mock.patch.object(r, "_nft_available", lambda: True), \
                mock.patch.object(r, "_nft_setup", lambda: True), \
                mock.patch.object(r, "_load_blocks", lambda: next(loads, [])), \
                mock.patch.object(r.subprocess, "run", fake_run):
            got = r.restore_kernel_blocks(now=NOW)
        self.assertEqual(added, [])
        self.assertIsNone(got)                      # ni repuesto ni aviso de firewall vaciado

    def test_a_failed_delete_is_not_reported_as_lifted(self):
        with mock.patch.object(r.subprocess, "run", lambda argv, **k: mock.Mock(
                returncode=1, stderr="Error: Could not process rule: Device or resource busy")):
            self.assertIsNone(r._apply_revert(self.block["revert"]))
        with mock.patch.object(r.subprocess, "run", lambda argv, **k: mock.Mock(
                returncode=1, stderr="Error: Could not process rule: No such file or directory")):
            self.assertIn("delete element", r._apply_revert(self.block["revert"]))   # ya no estaba: deshecho
