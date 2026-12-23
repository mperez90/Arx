"""v0.1.0 · fase 5 · W6: la puntuación de endurecimiento y las propuestas sysctl que Arx aplica y deshace.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import hardening, response  # noqa: E402

UFW = """table ip filter {
\tchain ufw-user-input {
\t}
\tchain INPUT {
\t\ttype filter hook input priority filter; policy drop;
\t\tcounter jump ufw-before-input
\t}
}
table inet arx {
\tchain input {
\t\ttype filter hook input priority filter - 5; policy accept;
\t}
}
"""
FIREWALLD = """table inet firewalld {
\tchain filter_INPUT {
\t\ttype filter hook input priority filter + 10; policy accept;
\t\tct state { established, related } accept
\t\tjump filter_INPUT_ZONES
\t\treject with icmpx admin-prohibited
\t}
}
"""
ONLY_ARX = """table inet arx {
\tchain input {
\t\ttype filter hook input priority filter - 5; policy drop;
\t\tdrop
\t}
}
"""
OPEN = """table inet filter {
\tchain input {
\t\ttype filter hook input priority filter; policy accept;
\t\ttcp dport 22 accept
\t}
}
"""


class Firewall(unittest.TestCase):
    def test_default_deny_detection(self):
        self.assertTrue(hardening.firewall_default_deny(UFW))
        self.assertTrue(hardening.firewall_default_deny(FIREWALLD))
        self.assertFalse(hardening.firewall_default_deny(ONLY_ARX))    # la tabla de Arx no es tu cortafuegos
        self.assertFalse(hardening.firewall_default_deny(OPEN))
        self.assertFalse(hardening.firewall_default_deny(""))
        self.assertIsNone(hardening.firewall_default_deny(None))       # sin nft o sin permiso: no se sabe


class Ssh(unittest.TestCase):
    def test_items(self):
        good = {"passwordauthentication": "no", "kbdinteractiveauthentication": "no",
                "permitrootlogin": "without-password", "kexalgorithms": "curve25519-sha256,sntrup761x25519-sha512",
                "ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", "macs": "hmac-sha2-256-etm@openssh.com"}
        self.assertEqual([i["got"] for i in hardening._ssh(good)], [1.0, 1.0, 1.0])
        bad = dict(good, passwordauthentication="yes", permitrootlogin="yes", ciphers="aes128-cbc,aes256-ctr")
        self.assertEqual([i["got"] for i in hardening._ssh(bad)], [0.0, 0.0, 0.0])
        kbd = dict(good, kbdinteractiveauthentication="yes")         # contraseñas por la puerta de atrás
        self.assertEqual(hardening._ssh(kbd)[0]["got"], 0.0)
        self.assertIsNone(hardening._ssh(None)[0]["got"])


class Score(unittest.TestCase):
    def test_weights_fractions_and_not_applicable(self):
        items = [hardening._item("a", 10, True, "A", ""), hardening._item("b", 10, False, "B", "", fix="do b"),
                 hardening._item("c", 4, 0.5, "C", ""), hardening._item("d", 50, None, "D", "")]
        sc = hardening.score(items)
        self.assertEqual(sc["score"], round(100 * 12 / 24))
        self.assertEqual([i["id"] for i in sc["todo"]], ["b", "c"])     # lo que más sube, primero
        self.assertEqual(sc["todo"][0]["gain"], round(100 * 10 / 24))
        self.assertEqual(sc["checked"], 3)
        self.assertIsNone(hardening.score([hardening._item("x", 5, None, "X", "")])["score"])

    def test_comparisons(self):
        self.assertTrue(hardening._good("2", "1", ">="))
        self.assertFalse(hardening._good("0", "1", ">="))
        self.assertTrue(hardening._good("0", "0", "=="))
        self.assertIsNone(hardening._good(None, "1", ">="))
        self.assertIsNone(hardening._good("x", "1", ">="))


class SysctlProposals(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.proc = Path(self.tmp) / "proc"
        for key in hardening.SYSCTLS:
            p = self.proc.joinpath(*key.split("."))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(hardening.SYSCTLS[key][0] + "\n")              # todo bien
        (Path(self.tmp) / "etc").mkdir()
        self.dropin = str(Path(self.tmp) / "etc" / "90-arx-hardening.conf")
        self.recs = []
        for p in (mock.patch.object(hardening, "PROC_SYS", str(self.proc)),
                  mock.patch.object(hardening, "SYSCTL_DROPIN", self.dropin),
                  mock.patch.object(response, "record", self.recs.append)):
            p.start()
            self.addCleanup(p.stop)

    def set(self, key, value):
        self.proc.joinpath(*key.split(".")).write_text(value + "\n")

    def test_only_what_is_weak_is_proposed(self):
        self.assertEqual(hardening.sysctl_proposals(), [])
        self.set("kernel.yama.ptrace_scope", "0")
        self.assertEqual([p["id"] for p in hardening.sysctl_proposals()], ["sysctl:kernel.yama.ptrace_scope"])

    def test_apply_persists_and_revert_restores(self):
        self.set("kernel.yama.ptrace_scope", "0")
        msg = hardening.apply_sysctl("sysctl:kernel.yama.ptrace_scope")
        self.assertIn("arx proposals revert", msg)
        self.assertEqual(hardening.sysctl("kernel.yama.ptrace_scope"), "1")
        self.assertIn("kernel.yama.ptrace_scope = 1", Path(self.dropin).read_text())
        self.assertEqual(hardening.sysctl_applied(), ["sysctl:kernel.yama.ptrace_scope"])
        self.assertEqual(hardening.sysctl_proposals(), [])
        msg = hardening.revert_sysctl("sysctl:kernel.yama.ptrace_scope")
        self.assertIn("0", msg)
        self.assertEqual(hardening.sysctl("kernel.yama.ptrace_scope"), "0")
        self.assertFalse(os.path.exists(self.dropin))                 # sin nada aplicado, sin fichero
        self.assertEqual([r["kind"] for r in self.recs], ["proposal_applied", "proposal_reverted"])

    def test_unknown_or_missing(self):
        self.assertIn("no conozco", hardening.apply_sysctl("sysctl:kernel.whatever"))
        self.proc.joinpath(*"kernel.dmesg_restrict".split(".")).unlink()
        self.assertIn("no tiene", hardening.apply_sysctl("sysctl:kernel.dmesg_restrict"))
        self.assertIn("no está aplicada", hardening.revert_sysctl("sysctl:kernel.kptr_restrict"))

    def test_two_applied_share_the_dropin(self):
        self.set("kernel.kptr_restrict", "0")
        self.set("kernel.dmesg_restrict", "0")
        hardening.apply_sysctl("sysctl:kernel.kptr_restrict")
        hardening.apply_sysctl("sysctl:kernel.dmesg_restrict")
        text = Path(self.dropin).read_text()
        self.assertIn("kernel.kptr_restrict = 1", text)
        self.assertIn("kernel.dmesg_restrict = 1", text)
        hardening.revert_sysctl("sysctl:kernel.kptr_restrict")
        text = Path(self.dropin).read_text()
        self.assertNotIn("kptr_restrict", text)
        self.assertIn("kernel.dmesg_restrict = 1", text)


class WouldHaveBlocked(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")

    def test_counts_only_what_would_have_acted_today(self):
        from datetime import datetime, timedelta, timezone
        from arx import config
        now = datetime.now(timezone.utc)
        rows = [{"at": now.isoformat(), "kind": "incident", "would_act": True, "detail": "reverse shell"},
                {"at": now.isoformat(), "kind": "incident", "finding_kind": "gate_would_deny", "detail": "gate"},
                {"at": now.isoformat(), "kind": "incident", "tier": 0, "detail": "just logged"},
                {"at": (now - timedelta(days=2)).isoformat(), "kind": "incident", "would_act": True, "detail": "old"}]
        import json
        config.state_dir().mkdir(parents=True, exist_ok=True)
        response._incidents_path().write_text("".join(json.dumps(r) + "\n" for r in rows) + "not json\n")
        w = hardening.would_have_blocked(24)
        self.assertEqual((w["contain"], w["gate"]), (1, 1))
        self.assertEqual(w["examples"], ["reverse shell", "gate"])
        text = hardening.would_have_blocked_text()
        self.assertIn("habría contenido 1", text)
        self.assertIn("arx service install --enforce", text)

    def test_handle_marks_what_it_would_have_done(self):
        f = {"kind": "auth_bruteforce", "sev": "high", "detail": "fuerza bruta", "target": {"ip": "203.0.113.9"}}
        with mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(response, "_is_linux_root", lambda: False):
            o = response.handle(f, enforce=False, cfg={})
        self.assertTrue(o.get("would_act"))


class Mounts(unittest.TestCase):
    def test_noexec_or_gate(self):
        mounts = "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
        with mock.patch.object(hardening, "_read", lambda p: mounts if p == "/proc/mounts" else None):
            got = {i["id"]: i["got"] for i in hardening._mounts(False)}
            self.assertEqual(got, {"noexec:/tmp": 1.0, "noexec:/dev/shm": 0.0})
            got = {i["id"]: i["got"] for i in hardening._mounts(True)}   # el gate en prevención lo cubre
            self.assertEqual(got, {"noexec:/tmp": 1.0, "noexec:/dev/shm": 1.0})


if __name__ == "__main__":
    unittest.main()
