"""rc13 · `arx config` (toda la configuración por consola) y `arx remote` (administrar desde otra terminal por SSH).

Pedidos de Mauricio (12-dic):
- que todo lo que hace Arx y toda su configuración se pueda hacer por consola (la auditoría HZ#5/HZ#6 encontró una
  docena de claves que solo se cambiaban editando el JSON);
- un canal muy seguro para administrar desde fuera de la red lo que no es destructivo, con lo importante solo desde
  un equipo conocido dentro de la red y, si se puede, lo delicado desde fuera de forma segura.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import config_cli, remote, response  # noqa: E402


def ed25519(seed=b"\x01"):
    t = b"ssh-ed25519"
    blob = len(t).to_bytes(4, "big") + t + (32).to_bytes(4, "big") + seed * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode() + " ana@portatil"


def sk_key(seed=b"\x02"):
    t = b"sk-ssh-ed25519@openssh.com"
    blob = len(t).to_bytes(4, "big") + t + (32).to_bytes(4, "big") + seed * 32 + (4).to_bytes(4, "big") + b"ssh:"
    return "sk-ssh-ed25519@openssh.com " + base64.b64encode(blob).decode() + " ana@yubikey"


def rsa(bits):
    t = b"ssh-rsa"
    e = b"\x01\x00\x01"
    n = b"\x00" + b"\xff" * (bits // 8)
    blob = b"".join(len(x).to_bytes(4, "big") + x for x in (t, e, n))
    return "ssh-rsa " + base64.b64encode(blob).decode()


class _Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        self.records, self.sent = [], []
        for p in (mock.patch.object(response, "record", lambda e: self.records.append(e)),
                  mock.patch.object(remote, "_notify", lambda text, cfg, offers=None: self.sent.append((text, offers)))):
            p.start()
            self.addCleanup(p.stop)


class Config(_Base):
    def test_values_are_typed_and_bounded(self):
        s = config_cli._schema()
        self.assertIs(config_cli.parse(s["observe_only"], "no"), False)
        self.assertEqual(config_cli.parse(s["ai.pending_after_h"], "12"), 12.0)
        self.assertEqual(config_cli.parse(s["flood.allow"], "10.0.0.0/8, 192.168.1.7"),
                         ["10.0.0.0/8", "192.168.1.7/32"])
        for key, raw in (("ai.pending", "maybe"), ("ai.pending_after_h", "500"), ("flood.allow", "nope"),
                         ("ransomware.roots", "data"), ("observe_only", "quizá")):
            with self.assertRaises(ValueError, msg=key):
                config_cli.parse(s[key], raw)

    def test_the_keys_the_audit_found_only_in_json_are_all_here(self):
        s = config_cli._schema()
        for key in ("flood.new_per_s", "flood.allow", "ransomware.kernel_brake", "ransomware.burst", "ransomware.canary_max_dirs",
                    "autonomy.decide_after_s", "autonomy.mode", "recovery.copies_max_gb", "ports.bind_trace",
                    "observe_only", "ai.soft_budget_usd", "llm_daily_budget", "crowdsec.poll_s",
                    "ai.max_actions_per_hour", "llm_min_interval_s", "llm_lock_min_confidence"):
            self.assertIn(key, s)
            self.assertTrue(s[key]["doc"])

    def test_loosening_asks_for_the_word_and_hardening_does_not(self):
        asked = []
        ok, _ = config_cli.change("observe_only", "false", word_ok=lambda: asked.append(1) or True)
        self.assertTrue(ok)
        self.assertEqual(asked, [], "observe_only=false solo endurece")
        ok, _ = config_cli.change("observe_only", "true", word_ok=lambda: asked.append(1) or False)
        self.assertFalse(ok)
        self.assertEqual(asked, [1])
        self.assertIs(config.load_config().get("observe_only"), False)
        ok, _ = config_cli.change("recovery.copies_max_gb", "50", word_ok=lambda: True)
        self.assertTrue(ok)
        self.assertEqual(config.load_config()["recovery"]["copies_max_gb"], 50.0)
        self.assertEqual(self.records[-1]["kind"], "config_changed")
        self.assertEqual((self.records[-1]["key"], self.records[-1]["new"]), ("recovery.copies_max_gb", 50.0))
        ok, _ = config_cli.change("recovery.copies_max_gb", None, word_ok=lambda: True)
        self.assertNotIn("copies_max_gb", config.load_config().get("recovery", {}))

    def test_what_has_its_own_command_is_not_changed_here(self):
        ok, msg = config_cli.change("ai.level", "3", word_ok=lambda: True)
        self.assertFalse(ok)
        self.assertIn("arx ai level", msg)
        ok, msg = config_cli.change("providers.kimi", "x", word_ok=lambda: True)
        self.assertFalse(ok)
        ok, msg = config_cli.change("no.such.key", "1", word_ok=lambda: True)
        self.assertFalse(ok)
        self.assertIn("arx config keys", msg)


class Keys(_Base):
    def test_keys_are_parsed_and_checked(self):
        k = remote.parse_key(ed25519())
        self.assertEqual(k["type"], "ssh-ed25519")
        self.assertTrue(k["fp"].startswith("SHA256:"))
        with self.assertRaises(ValueError):
            remote.parse_key("ssh-dss AAAA")
        with self.assertRaises(ValueError):
            remote.parse_key("ssh-ed25519 !!!notbase64")
        with self.assertRaises(ValueError):   # el blob dice otro tipo
            remote.parse_key("ssh-ed25519 " + ed25519().split()[1].replace("A", "B", 1))
        with self.assertRaises(ValueError):
            remote.parse_key(rsa(2048))
        self.assertEqual(remote.parse_key(rsa(4096))["type"], "ssh-rsa")

    def test_authorized_keys_restricts_and_forces_the_gateway(self):
        ok, a = remote.add_device("portatil", ed25519(), trusted=True)
        self.assertTrue(ok, a)
        ok, b = remote.add_device("yubikey", sk_key(), breakglass=True)
        self.assertTrue(ok, b)
        text = remote.render_keys(remote.load(), "/usr/bin/arx")
        line_a = next(x for x in text.splitlines() if x.endswith(f"arx-remote:{a}"))
        line_b = next(x for x in text.splitlines() if x.endswith(f"arx-remote:{b}"))
        self.assertTrue(line_a.startswith(f'restrict,pty,command="sudo -n /usr/bin/arx remote serve --device {a}" '))
        self.assertNotIn("verify-required", line_a)
        self.assertIn("verify-required", line_b, "rompecristales: PIN de la llave física")
        self.assertNotIn("ana@", text, "el comentario del equipo no va al fichero")

    def test_breakglass_needs_a_hardware_key_and_a_key_is_enrolled_once(self):
        ok, msg = remote.add_device("portatil", ed25519(), breakglass=True)
        self.assertFalse(ok)
        self.assertIn("FIDO2", msg)
        self.assertTrue(remote.add_device("portatil", ed25519())[0])
        self.assertFalse(remote.add_device("otro", ed25519())[0])


IP_JSON = json.dumps([
    {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
    {"ifname": "eth0", "addr_info": [{"local": "203.0.113.10", "prefixlen": 32},
                                     {"local": "2001:db8::10", "prefixlen": 64},
                                     {"local": "fe80::1", "prefixlen": 64}]},
    {"ifname": "ens10", "addr_info": [{"local": "10.20.0.2", "prefixlen": 16}]},
    {"ifname": "tailscale0", "addr_info": [{"local": "100.101.102.103", "prefixlen": 32}]},
])


class Network(_Base):
    def test_inside_is_the_servers_private_and_vpn_networks_plus_config(self):
        run = lambda argv, **kw: SimpleNamespace(stdout=IP_JSON)   # noqa: E731
        nets = remote.local_nets({"remote": {"local_nets": ["198.51.100.0/24", "nonsense"]}}, run=run)
        self.assertTrue(remote.inside("10.20.5.9", nets))
        self.assertTrue(remote.inside("198.51.100.77", nets))
        self.assertTrue(remote.inside("100.101.102.103", nets))
        self.assertFalse(remote.inside("203.0.113.10", nets), "la IP pública del servidor no hace «dentro» a internet")
        self.assertFalse(remote.inside("2001:db8::99", nets))
        self.assertFalse(remote.inside("8.8.8.8", nets))
        self.assertFalse(remote.inside("garbage", nets))


class Classify(_Base):
    def test_read_operate_sensitive_and_everything_else_refused(self):
        c = remote.classify
        for argv in (["status"], ["ai", "pending"], ["ai", "pending", "show", "abcd1234"], ["metrics", "--days", "7"],
                     ["config", "get", "ai.pending"], ["blocks"], ["explain", "abc123"], ["ai", "history", "-n", "5"]):
            self.assertEqual(c(argv)[0], remote.READ, argv)
        for argv in (["blocks", "keep", "intrusion:test"], ["ai", "pending", "run"], ["ai", "shadow", "on"],
                     ["protect", "lock"], ["notify"], ["remote", "cancel", "ab12cd34"]):
            self.assertEqual(c(argv)[0], remote.OPERATE, argv)
        for argv in (["unlock", "test"], ["blocks", "lift", "intrusion:test"], ["accept", "b9bbdd"],
                     ["authorize", "b9bbdd"], ["config", "set", "observe_only", "true"], ["ai", "shadow", "off"],
                     ["ai", "level", "high=3"], ["protect", "unlock", "--minutes", "5"], ["unblock", "1.2.3.4"]):
            self.assertEqual(c(argv)[0], remote.SENSITIVE, argv)
        for argv in (["setup"], ["shell"], ["guard"], ["service", "uninstall"], ["remote", "add", "x", "--key", "k"],
                     ["ai", "key", "set", "kimi"], ["status;", "rm", "-rf", "/"], ["metrics", "--days", "$(id)"],
                     ["remote", "serve", "--device", "x"], ["status", "a" * 300], ["status\x00"], []):
            self.assertIsNone(c(argv)[0], argv)

    def test_the_ai_pending_undo_level_depends_on_whether_it_loosens(self):
        with mock.patch("arx.ai.pendings.needs_code", lambda rid, opt=None: rid == "loosen"):
            self.assertEqual(remote.classify(["ai", "pending", "undo", "loosen"])[0], remote.SENSITIVE)
            self.assertEqual(remote.classify(["ai", "pending", "undo", "harden"])[0], remote.OPERATE)


class Decide(_Base):
    def test_sensitive_only_from_a_trusted_device_inside_or_with_breakglass(self):
        d = remote.decide
        plain, trusted, glass = {}, {"trusted": True}, {"trusted": True, "breakglass": True}
        self.assertEqual(d(plain, remote.READ, "status", False)[0], "run")
        self.assertEqual(d(plain, remote.OPERATE, "blocks keep", False)[0], "run")
        self.assertEqual(d(plain, remote.SENSITIVE, "unlock", True)[0], "deny")
        self.assertEqual(d(trusted, remote.SENSITIVE, "unlock", False)[0], "deny")
        self.assertEqual(d(trusted, remote.SENSITIVE, "unlock", True)[0], "run")
        self.assertEqual(d(glass, remote.SENSITIVE, "unlock", False)[0], "schedule")
        self.assertEqual(d(glass, remote.SENSITIVE, "config set", False)[0], "deny",
                         "desde fuera, el rompecristales solo cubre lo que se deshace")
        self.assertEqual(d(glass, remote.SENSITIVE, "config set", True)[0], "run")


class Handle(_Base):
    DEV = {"name": "portatil", "trusted": True}
    NETS = [__import__("ipaddress").ip_network("10.20.0.0/16")]

    def setUp(self):
        super().setUp()
        self.ran = []
        for p in (mock.patch.object(remote, "_run_cli", lambda argv, word: self.ran.append((argv, word)) or 0),):
            p.start()
            self.addCleanup(p.stop)

    def _h(self, argv, origin="10.20.0.9", dev=None, code="123456", word="palabra", code_ok=None, word_ok=True,
           cfg=None):
        stdin = io.StringIO(word + "\n")
        with mock.patch.object(remote, "_code_ok", lambda c: code_ok), \
                mock.patch.object(config, "verify_word", lambda w, stored: word_ok and w == "palabra"):
            return remote.handle(argv, dev or self.DEV, "d1", origin, cfg or {"auth_word": {"hash": "x"}}, code,
                                 self.NETS, stdin, now=1000.0)

    def test_read_runs_without_code(self):
        with mock.patch.object(remote, "_code_ok", lambda c: self.fail("no code for reading")):
            self.assertEqual(remote.handle(["status"], self.DEV, "d1", "8.8.8.8", {}, None, self.NETS,
                                           io.StringIO("")), 0)
        self.assertEqual(self.ran[-1], (["status"], None))
        self.assertTrue(self.records[-1]["allowed"])
        self.assertFalse(self.sent, "leer no avisa")

    def test_operate_needs_a_valid_code_and_is_announced(self):
        self.assertEqual(self._h(["blocks", "keep", "g"], origin="8.8.8.8", code_ok="Código incorrecto"), 2)
        self.assertEqual(self.ran, [])
        self.assertEqual(self._h(["blocks", "keep", "g"], origin="8.8.8.8"), 0)
        self.assertEqual(self.ran[-1], (["blocks", "keep", "g"], None))
        self.assertIn("fuera de la red", self.sent[-1][0])

    def test_sensitive_needs_code_and_word_and_passes_the_word_to_the_command(self):
        self.assertEqual(self._h(["unlock", "test"], word="otra"), 2)
        self.assertEqual(self.ran, [])
        self.assertEqual(self.records[-1]["sev"], "high")
        self.assertEqual(self._h(["unlock", "test"]), 0)
        self.assertEqual(self.ran[-1], (["unlock", "test"], "palabra"))

    def test_three_wrong_words_disable_the_device_and_every_one_is_announced(self):
        ok, did = remote.add_device("portatil", ed25519(), trusted=True)
        dev = remote.load()["devices"][did]
        for i in range(3):
            stdin = io.StringIO("otra\n")
            with mock.patch.object(remote, "_code_ok", lambda c: None), \
                    mock.patch.object(config, "verify_word", lambda w, stored: False):
                remote.handle(["unlock", "test"], dev, did, "10.20.0.9", {"auth_word": {"hash": "x"}}, "123456",
                              self.NETS, stdin, now=1000.0 + i)
        self.assertEqual(len([t for t, _ in self.sent if "palabra de autorización incorrecta" in t]), 3)
        self.assertIn("arx remote enable", self.sent[-1][0])
        self.assertTrue(remote.load()["devices"][did]["disabled"])
        self.assertEqual(remote.serve(did, env={"SSH_CONNECTION": "10.20.0.9 1 2 22",
                                                "SSH_ORIGINAL_COMMAND": "status"}, stdin=io.StringIO("")), 2)
        self.assertTrue(remote.enable_device(did))
        self.assertFalse(remote.load()["devices"][did].get("disabled"))

    def test_sensitive_from_outside_is_refused_without_breakglass(self):
        self.assertEqual(self._h(["unlock", "test"], origin="8.8.8.8"), 2)
        self.assertEqual(self.ran, [])
        self.assertFalse(self.records[-1]["allowed"])

    def test_breakglass_schedules_announces_and_can_be_cancelled(self):
        glass = {"name": "yubikey", "trusted": True, "breakglass": True}
        self.assertEqual(self._h(["unlock", "test"], origin="8.8.8.8", dev=glass), 0)
        self.assertEqual(self.ran, [], "no se ejecuta en el acto")
        q = remote._load_queue()
        self.assertEqual((q[0]["state"], q[0]["argv"]), ("scheduled", ["unlock", "test"]))
        self.assertEqual(q[0]["execute_at"], 1000.0 + 15 * 60)
        self.assertIn("FUERA de la red", self.sent[-1][0])
        self.assertEqual(self.sent[-1][1][0]["action"], "remote_cancel")
        done = []
        with mock.patch.object(remote, "_execute", lambda argv: done.append(argv) or (True, "ok")):
            self.assertEqual(remote.run_due({}, now=1000.0 + 60), [], "aún no vence")
            ok, _ = remote.cancel(q[0]["id"], by="telegram")
            self.assertTrue(ok)
            self.assertEqual(remote.run_due({}, now=1000.0 + 3600), [])
        self.assertEqual(done, [])

    def test_breakglass_runs_when_it_comes_due(self):
        glass = {"name": "yubikey", "trusted": True, "breakglass": True}
        self._h(["blocks", "lift", "intrusion:test"], origin="8.8.8.8", dev=glass, cfg={
            "auth_word": {"hash": "x"}, "remote": {"breakglass_delay_min": 5}})
        remote._save({"devices": {"d1": glass}})
        done = []
        with mock.patch.object(remote, "_execute", lambda argv: done.append(argv) or (True, "levantado")):
            out = remote.run_due({}, now=1000.0 + 5 * 60)
        self.assertEqual(done, [["blocks", "lift", "intrusion:test"]])
        self.assertTrue(out[0]["ok"])
        self.assertEqual(remote._load_queue()[0]["state"], "done")
        self.assertEqual(remote.run_due({}, now=1000.0 + 9999), [], "una sola vez")

    def test_breakglass_does_not_run_if_the_device_went_away_meanwhile(self):
        """Revisión rc14 (pista D, B8): lo programado corría aunque en esos 15 min quitaras el equipo o la cuenta."""
        glass = {"name": "yubikey", "trusted": True, "breakglass": True}
        self._h(["unlock", "test"], origin="8.8.8.8", dev=glass)
        remote._save({"devices": {}})
        with mock.patch.object(remote, "_execute", side_effect=AssertionError("no debe ejecutarse")):
            out = remote.run_due({}, now=1000.0 + 16 * 60)
        self.assertFalse(out[0]["ok"])
        self.assertIn("no se ejecutó", out[0]["result"])


class Serve(_Base):
    def test_unknown_device_and_command_parsing(self):
        self.assertEqual(remote.serve("nadie", env={"SSH_CONNECTION": "8.8.8.8 1 2.2.2.2 22"},
                                      stdin=io.StringIO("")), 2)
        self.assertEqual(self.records[-1]["sev"], "high")
        ok, did = remote.add_device("portatil", ed25519(), trusted=True)
        seen = []
        with mock.patch.object(remote, "handle", lambda argv, dev, d, origin, cfg, code, nets, stdin: seen.append(
                (argv, origin, code)) or 0), mock.patch.object(remote, "local_nets", lambda cfg: []):
            remote.serve(did, env={"SSH_CONNECTION": "198.51.100.4 5555 2.2.2.2 22",
                                   "SSH_ORIGINAL_COMMAND": "--code 123456 arx unlock 'test'"}, stdin=io.StringIO(""))
        self.assertEqual(seen, [(["unlock", "test"], "198.51.100.4", "123456")])


if __name__ == "__main__":
    unittest.main()
