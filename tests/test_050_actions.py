"""v0.1.0 · fase 5 · W1: E6 (excepciones aprendidas) y E7 (botones de un solo uso, aflojar con código).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, notify, obstime, totp  # noqa: E402
from arx.ai import decisions, fingerprint  # noqa: E402
from arx.modules import actions, gate, response, telegram  # noqa: E402

# ahora: lo aprendido se marca también con el reloj observado (obstime), que mide desde el de verdad; con una fecha
# fija, a los LEARNED_TTL_DAYS de ella todo lo aprendido en la prueba ya estaría caducado
NOW = datetime.now(timezone.utc).replace(second=0, microsecond=0)


class _State(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        for p in (mock.patch.object(response, "_is_linux_root", lambda: False),
                  mock.patch.object(fingerprint, "content_hash", lambda path=None, pids=(): "h1")):
            p.start()
            self.addCleanup(p.stop)


def exec_finding(exe="/usr/bin/backup-tool", sev="med"):
    return {"kind": "unexpected_exec", "sev": sev, "detail": f"{exe} ran from backup.service",
            "fp_key": f"unexpected_exec|{exe}", "target": {"exe": exe, "unit": "backup.service", "pid": 77}}


# ── E6 ───────────────────────────────────────────────────────────────────────
class Learnable(_State):
    def test_what_can_and_cannot_be_learned(self):
        self.assertIsNone(decisions.learnable({"kind": "unexpected_exec", "exe": "/usr/bin/x", "exe_sha256": "h"}))
        self.assertIn("nunca es normal", decisions.learnable({"kind": "reverse_shell", "exe_sha256": "h"}))
        self.assertIn("estrecha", decisions.learnable({"kind": "unexpected_exec", "exe": "/usr/bin/x",
                                                       "unit": "a.service"}))   # nombres y rutas: nada más
        self.assertIn("/tmp/x", decisions.learnable({"kind": "unexpected_exec", "exe": "/tmp/x", "exe_sha256": "h"}))
        self.assertIsNone(decisions.learnable({"kind": "login_users", "user": "ana", "origin": "203.0.113.7"}))

    def test_learn_expire_severity_and_forget(self):
        parts = {"kind": "unexpected_exec", "exe": "/usr/bin/x", "exe_sha256": "h"}
        ok, why = decisions.learn("b1", parts, "telegram", detail="x", sev="med", now=NOW)
        self.assertTrue(ok, why)
        self.assertIsNotNone(decisions.learned("b1", "med", now=NOW + timedelta(days=89)))
        self.assertIsNone(decisions.learned("b1", "med", now=NOW + timedelta(days=91)))   # caduca
        self.assertIsNone(decisions.learned("b1", "crit", now=NOW))                        # más grave: caso nuevo
        self.assertIsNotNone(decisions.learned("b1", "low", now=NOW))
        self.assertEqual([r["bfp"] for r in decisions.learned_list(now=NOW)], ["b1"])
        self.assertEqual(decisions.learned_list(now=NOW)[0]["anchors"], ["exe_sha256"])
        self.assertTrue(decisions.unlearn("b1"))
        self.assertFalse(decisions.unlearn("b1"))
        self.assertEqual(decisions.learn("b2", {"kind": "canary", "path_sha256": "h"}, "x")[0], False)

    def test_handle_respects_a_learned_exception(self):
        f = exec_finding()
        beh = fingerprint.behavior(f)
        self.assertTrue(decisions.learn(beh["fp"], beh["parts"], "telegram", sev="med")[0])
        with mock.patch.object(response, "record", lambda e: None):
            o = response.handle(exec_finding(), enforce=True, cfg={})
        self.assertEqual(o["tier"], 0)
        self.assertTrue(o["learned"])
        self.assertNotIn("pending_id", o)
        self.assertIn("arx ai learned --forget", o["status"])
        other = exec_finding(exe="/usr/bin/other-tool")             # otro binario: otra huella, como siempre
        with mock.patch.object(response, "record", lambda e: None):
            o2 = response.handle(other, enforce=True, cfg={})
        self.assertNotIn("learned", o2)

    def test_learned_add_uses_the_fingerprint_seen_live(self):
        """Hallazgo 6 de la revisión: `arx ai learned add <fp>` rehacía la huella desde el registro, ya sin el hash
        del proceso vivo; la excepción aprendida no casaba nunca con el siguiente aviso."""
        import io
        from arx.ai import cli as ai_cli
        lines = []
        with mock.patch.object(response, "record", lines.append):
            o = response.handle(exec_finding(), enforce=False, cfg={})
        inc = lines[-1]
        self.assertEqual(inc["bfp_parts"]["exe_sha256"], "h1")
        path = response._incidents_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        import json
        path.write_text(json.dumps(inc) + "\n")
        out = io.StringIO()
        with mock.patch.object(fingerprint, "content_hash", lambda path=None, pids=(): None), \
                mock.patch.object(ai_cli, "_word", lambda cfg, *a, **k: True), mock.patch("sys.stdout", out):
            rc = ai_cli.learned_cmd({}, "add", o["fp"], None)          # el proceso ya no vive: sin hash ahora
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIsNotNone(decisions.learned(inc["bfp"], "med"))
        with mock.patch.object(response, "record", lambda e: None):
            o2 = response.handle(exec_finding(), enforce=True, cfg={})   # vuelve, con el mismo binario
        self.assertTrue(o2.get("learned"))
        tampered = dict(inc, bfp_parts={**inc["bfp_parts"], "kind": "reverse_shell"})
        path.write_text(json.dumps(tampered) + "\n")                  # partes que no son de ese incidente: se rehacen
        self.assertNotEqual(ai_cli._finding_of(o["fp"]).get("bfp_parts", {}).get("kind"), "reverse_shell")

    def test_never_learn_kinds_are_not_suppressed_even_if_written_by_hand(self):
        f = {"kind": "reverse_shell", "sev": "crit", "detail": "shell", "fp_key": "rs|x",
             "target": {"exe": "/usr/bin/python3", "ip": "203.0.113.5", "port": 4444}}
        beh = fingerprint.behavior(f)
        data = decisions._load()
        data["learned"][beh["fp"]] = {"at": NOW.isoformat(), "expires": (NOW + timedelta(days=90)).isoformat(),
                                      "sev": "crit"}
        config.write_json(decisions._path(), data)                 # alguien lo escribió a mano en el estado
        self.assertIsNone(response._learned_exception(f))


# ── E7: ofertas, testigos y ejecución ────────────────────────────────────────
class Offers(_State):
    def test_offers_by_situation(self):
        f = {"kind": "auth_bruteforce", "sev": "high", "detail": "brute force", "target": {"ip": "203.0.113.9"},
             "bfp": "bb"}
        got = [o["action"] for o in actions.offers(f, {"fp": "abc123", "tier": 2, "pending_id": "abc123",
                                                       "reversible": True})]
        self.assertEqual(got, ["authorize", "normal", "block", "keep"])
        got = [o["action"] for o in actions.offers(f, {"fp": "abc123", "tier": 1, "revert": {"tool": "nft"}})]
        self.assertEqual(got[0], "undo")
        self.assertNotIn("block", got)                               # ya está bloqueado: deshacer, no bloquear
        lo = dict(f, target={"ip": "127.0.0.1"})
        self.assertNotIn("block", [o["action"] for o in actions.offers(lo, {"fp": "x"})])  # el propio host: no
        acc = {"kind": "listen_ports", "sev": "med", "set": "listen_ports", "item": "tcp 9000", "target": {}}
        self.assertEqual([o["action"] for o in actions.offers(acc, {"fp": "p1"})], ["normal"])
        rs = {"kind": "reverse_shell", "sev": "crit", "target": {"exe": "/usr/bin/python3", "ip": "203.0.113.5"}}
        self.assertNotIn("normal", [o["action"] for o in actions.offers(rs, {"fp": "r1"})])

    def test_code_rules(self):
        self.assertTrue(actions.needs_code({"action": "undo"}))
        self.assertTrue(actions.needs_code({"action": "normal"}))
        self.assertTrue(actions.needs_code({"action": "authorize", "reversible": False, "kind": "listen_ports"}))
        self.assertFalse(actions.needs_code({"action": "authorize", "reversible": True, "kind": "listen_ports"}))
        self.assertFalse(actions.needs_code({"action": "authorize", "reversible": True, "kind": "suid_new"}))
        # revisión de seguridad de la fase 5: restaurar desde el vault devolvía a authorized_keys la llave retirada
        # con un toque; bloquear una cuenta o congelar también pueden dejarte fuera. Con código.
        for kind in ("integrity", "login_users", "uid0_account", "executables", "ransomware", None):
            self.assertTrue(actions.needs_code({"action": "authorize", "reversible": True, "kind": kind}), kind)
        self.assertFalse(actions.needs_code({"action": "block"}))
        self.assertFalse(actions.needs_code({"action": "keep"}))

    def test_single_use_and_expiry(self):
        t = actions.issue({"action": "keep", "ref": "fp1", "detail": "d"}, now=1000.0)
        self.assertLessEqual(len("a:" + t), 64)
        self.assertIsNotNone(actions.peek(t, now=1000.0))
        self.assertIsNone(actions.peek(t, now=1000.0 + actions.TOKEN_TTL_S + 1))
        with mock.patch.object(response, "record", lambda e: None):
            self.assertTrue(actions.execute(t, "test", now=1001.0)[0])
            ok, msg = actions.execute(t, "test", now=1002.0)
        self.assertFalse(ok)
        self.assertIn("caducó o ya se usó", msg)
        self.assertIsNone(actions.peek("guess", now=1000.0))

    def test_loosening_without_code_is_refused_and_not_spent(self):
        t = actions.issue({"action": "undo", "ref": "fp1", "detail": "d"}, now=1000.0)
        ok, msg = actions.execute(t, "test", now=1001.0)
        self.assertFalse(ok)
        self.assertIn("código", msg)
        self.assertIsNotNone(actions.peek(t, now=1001.0))         # sigue valiendo para cuando llegue el código
        with mock.patch.object(response, "undo", lambda ref: (True, f"deshecho {ref}")), \
                mock.patch.object(response, "record", lambda e: None):
            self.assertEqual(actions.execute(t, "test", code_ok=True, now=1002.0), (True, "deshecho fp1"))

    def test_execute_each_action(self):
        recs = []
        with mock.patch.object(response, "record", recs.append), \
                mock.patch.object(response, "block_source", lambda ip, by: (True, f"bloqueada {ip} por {by}")), \
                mock.patch.object(response, "authorize_pending",
                                  lambda pid: {"detail": "cron", "executed": "restaurado"}):
            t = actions.issue({"action": "block", "ref": "203.0.113.9"})
            self.assertEqual(actions.execute(t, "telegram"), (True, "bloqueada 203.0.113.9 por telegram"))
            t = actions.issue({"action": "authorize", "ref": "abc", "reversible": True, "kind": "integrity"})
            self.assertEqual(actions.execute(t, "telegram")[0], False)             # sin código, nada
            ok, msg = actions.execute(t, "telegram", code_ok=True)
            self.assertTrue(ok)
            self.assertIn("restaurado", msg)
            f = exec_finding()
            beh = fingerprint.behavior(f)
            t = actions.issue({"action": "normal", "ref": "fp", "bfp": beh["fp"], "parts": beh["parts"],
                               "detail": "x", "sev": "med"})
            ok, msg = actions.execute(t, "telegram", code_ok=True)
            self.assertTrue(ok, msg)
            self.assertIsNotNone(decisions.learned(beh["fp"]))
        self.assertTrue(all(r["kind"] == "operator_action" and r["by"] == "telegram" for r in recs))


# ── E7 en Telegram ───────────────────────────────────────────────────────────
class TelegramButtons(_State):
    CHAT = 4242

    def setUp(self):
        super().setUp()
        self.secret = totp.new_secret()
        config.save_secrets({"telegram_bot_token": "T", "telegram_totp": self.secret})
        self.cfg = {"notify": {"telegram_chat_id": str(self.CHAT), "telegram_interactive": True}}
        config.save_config(self.cfg)
        unit = mock.patch.object(gate, "UNIT_PATH", os.path.join(os.environ["ARX_STATE_DIR"], "arx-gate.service"))
        unit.start()                                        # el Arx instalado en este equipo no cuenta
        self.addCleanup(unit.stop)
        self.now = 1_800_000_000.0
        self.sent, self.updates = [], []

    def code(self):
        return totp._code(base64.b32decode(self.secret), int(self.now // 30))

    def post(self, url, payload, timeout=15):
        if url.endswith("/getUpdates"):
            out, self.updates = self.updates, []
            return {"ok": True, "result": out}
        self.sent.append((url.rsplit("/", 1)[-1], payload))
        return {"ok": True}

    def press(self, token, chat=None, uid=1):
        self.updates.append({"update_id": uid, "callback_query": {
            "id": "cq1", "from": {"id": chat or self.CHAT}, "data": "a:" + token,
            "message": {"message_id": 9, "chat": {"id": chat or self.CHAT, "type": "private"}}}})

    def say(self, text, uid=2):
        self.updates.append({"update_id": uid, "message": {"chat": {"id": self.CHAT, "type": "private"}, "text": text}})

    def replies(self):
        return [p["text"] for m, p in self.sent if m == "sendMessage"]

    def test_alert_carries_buttons_only_when_the_bot_listens(self):
        offers = [{"action": "keep", "ref": "fp1", "fp": "fp1", "detail": "d"},
                  {"action": "undo", "ref": "fp1", "fp": "fp1", "detail": "d"}]
        kb = notify.keyboard(offers, self.cfg)
        self.assertEqual([b["text"] for b in kb["inline_keyboard"][0]], ["👍 Bien hecho", "↩ Deshacer"])
        self.assertTrue(all(b["callback_data"].startswith("a:") for b in kb["inline_keyboard"][0]))
        self.assertIsNone(notify.keyboard(offers, {"notify": {"telegram_chat_id": "1"}}))   # sin modo interactivo
        bodies = []
        notify.send("aviso", self.cfg, post=lambda url, body: bodies.append(body) or {}, actions=offers)
        self.assertIn("reply_markup", bodies[0])

    def test_the_alert_never_depends_on_the_buttons(self):
        """Hallazgo 7 de la revisión: un fallo al preparar los botones o un 400 de Telegram por el teclado perdía
        el aviso entero."""
        import urllib.error
        offers = [{"action": "keep", "ref": "fp1", "fp": "fp1", "detail": "d"}]
        bodies = []
        with mock.patch.object(actions, "issue", side_effect=RuntimeError("estado ilegible")):
            r = notify.send("aviso", self.cfg, post=lambda url, body: bodies.append(body) or {}, actions=offers)
        self.assertEqual(r["telegram"], "ok")
        self.assertNotIn("reply_markup", bodies[0])

        bodies.clear()

        def picky(url, body):
            bodies.append(body)
            if "reply_markup" in body:
                raise urllib.error.HTTPError(url, 400, "Bad Request: BUTTON_DATA_INVALID", None, None)
            return {}
        r = notify.send("aviso", self.cfg, post=picky, actions=offers)
        self.assertEqual(r["telegram"], "ok")
        self.assertEqual(["reply_markup" in b for b in bodies], [True, False])
        self.assertIn("aviso", bodies[-1]["text"])

        def bad_chat(url, body):
            raise urllib.error.HTTPError(url, 400, "Bad Request: chat not found", None, None)
        r = notify.send("aviso", self.cfg, post=bad_chat)                # sin botones: un 400 es un 400
        self.assertTrue(r["telegram"].startswith("error"))

    def test_hardening_button_runs_at_once_and_removes_the_buttons(self):
        t = actions.issue({"action": "keep", "ref": "fp1", "detail": "d"}, now=self.now)
        self.press(t)
        telegram.poll_once(self.cfg, post=self.post, now=self.now)
        methods = [m for m, _p in self.sent]
        self.assertIn("answerCallbackQuery", methods)
        self.assertIn("editMessageReplyMarkup", methods)
        self.assertIn("Anotado", self.replies()[-1])

    def test_loosening_button_waits_for_the_code(self):
        t = actions.issue({"action": "undo", "ref": "fp1", "detail": "bloqueo de 203.0.113.9"}, now=self.now)
        self.press(t)
        telegram.poll_once(self.cfg, post=self.post, now=self.now)
        self.assertIn("código de 6 dígitos", self.replies()[-1])
        with mock.patch.object(response, "undo", lambda ref: (True, "deshecho")):
            self.say("000000" if self.code() != "000000" else "111111")
            telegram.poll_once(self.cfg, post=self.post, now=self.now)
            self.assertIn("No se ha hecho nada", self.replies()[-1])       # código malo: nada
            self.say(self.code(), uid=3)
            telegram.poll_once(self.cfg, post=self.post, now=self.now)
        self.assertEqual(self.replies()[-1], "deshecho")
        self.assertIsNone(actions.peek(t, now=self.now))                  # gastado

    def test_a_code_after_the_wait_does_nothing(self):
        t = actions.issue({"action": "undo", "ref": "fp1", "detail": "d"}, now=self.now)
        self.press(t)
        telegram.poll_once(self.cfg, post=self.post, now=self.now)
        later, real = telegram.AWAIT_CODE_S + 31, obstime._readings
        self.now += later
        with mock.patch.object(response, "undo", lambda ref: (True, "deshecho")) as _u, \
                mock.patch.object(obstime, "_readings", lambda: (lambda r: (r[0] + later, r[1] + later, r[2]))(real())):
            self.say(self.code())
            telegram.poll_once(self.cfg, post=self.post, now=self.now)
        self.assertNotEqual(self.replies()[-1], "deshecho")

    def test_other_chats_are_ignored(self):
        t = actions.issue({"action": "keep", "ref": "fp1", "detail": "d"}, now=self.now)
        self.press(t, chat=999)
        telegram.poll_once(self.cfg, post=self.post, now=self.now)
        self.assertEqual(self.sent, [])
        self.assertIsNotNone(actions.peek(t, now=self.now))

    def test_used_button_says_so(self):
        t = actions.issue({"action": "keep", "ref": "fp1", "detail": "d"}, now=self.now)
        self.press(t)
        self.press(t, uid=2)
        telegram.poll_once(self.cfg, post=self.post, now=self.now)
        self.assertIn("caducó o ya se usó", self.replies()[-1])


if __name__ == "__main__":
    unittest.main()
