"""0.1.2 · pista «cuentas» · 01-H1: el segundo factor de la autoprotección no resistía a root.

PoC C de la auditoría: root lee /etc/arx/secrets.json, calcula el código TOTP del superadmin y solo le falta la clave
(romper un scrypt fuera de línea). Con una LLAVE dada de alta en la cuenta, lo crítico pide una firma sobre un desafío
y el servidor solo guarda la mitad pública: con la clave y el secreto TOTP, root sigue sin poder.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import base64  # noqa: E402
import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, accounts_cli, config, ed25519, sshsig, throttle, totp  # noqa: E402

KEY = "una frase larga de verdad"
MKEY = "otra frase distinta y larga"
T0 = 1_800_000_000.0
SK = "sk-ssh-ed25519@openssh.com"


def code_for(secret, t=None):
    t = time.time() if t is None else t
    return totp._code(base64.b32decode(secret), int(t // totp.STEP_S))


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


class TestKey:
    """Una llave ed25519 de prueba (de fichero o «FIDO2») que firma como `ssh-keygen -Y sign`. El formato de las firmas
    lo valida tests/test_0112_cuentas_firmas.py contra OpenSSH."""

    def __init__(self, tag: str, hardware: bool = False):
        self.secret = hashlib.sha256(f"arx test key {tag}, not a secret".encode()).digest()
        self.type = SK if hardware else "ssh-ed25519"
        self.blob = _s(self.type.encode()) + _s(ed25519.public_key(self.secret)) + (_s(b"ssh:") if hardware else b"")
        self.line = f"{self.type} {base64.b64encode(self.blob).decode()} {tag}"
        self.hardware, self.counter = hardware, 0

    def sign(self, text, namespace: str = "arx", flags: int = sshsig.FLAG_UP) -> str:
        message = text if isinstance(text, bytes) else text.encode()
        data = sshsig.signed_data(namespace, "sha512", message)
        if self.hardware:
            self.counter += 1
            tail = bytes([flags]) + struct.pack(">I", self.counter)
            raw = ed25519.sign(self.secret, hashlib.sha256(b"ssh:").digest() + tail + hashlib.sha256(data).digest())
            sig_blob = _s(self.type.encode()) + _s(raw) + tail
        else:
            sig_blob = _s(self.type.encode()) + _s(ed25519.sign(self.secret, data))
        full = (sshsig.MAGIC + struct.pack(">I", 1) + _s(self.blob) + _s(namespace.encode()) + _s(b"")
                + _s(b"sha512") + _s(sig_blob))
        b64 = base64.b64encode(full).decode()
        return "\n".join([sshsig.BEGIN, *(b64[i:i + 70] for i in range(0, len(b64), 70)), sshsig.END])


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10   # rápido en las pruebas
        self.records, self.sent = [], []
        for p in (mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(accounts, "_notify", lambda text: self.sent.append(text)),
                  mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": ""})):
            p.start()
            self.addCleanup(p.stop)

    def superadmin(self, name="mperez"):
        ok, why, secret, seed = accounts.init_superadmin(name, "Mauricio Pérez", KEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret, T0 - 3600), T0 - 3600))
        return secret, seed

    def member(self, actor, name, role, perms=()):
        ok, code = accounts.invite(actor, name, name, role, list(perms))
        self.assertTrue(ok, code)
        ok, why, secret, seed = accounts.enroll(name, code, MKEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret, T0 - 3600), T0 - 3600))
        return secret, seed

    def keyed(self, name="mperez", tag="portatil", hardware=False, pin=False):
        k = TestKey(tag, hardware)
        ok, kid = accounts.key_add(name, k.line, tag, pin)
        self.assertTrue(ok, kid)
        return k

    def account(self, name="mperez"):
        return accounts.load()["accounts"][name]


class EnrollingKeys(_Base):
    def test_the_four_kinds_from_real_pub_lines(self):
        import json
        with open(os.path.join(os.path.dirname(__file__), "vectors", "sshsig.json"), encoding="utf-8") as f:
            vec = json.load(f)
        self.superadmin()
        for kind in ("ed25519", "ecdsa", "sk_ed25519", "sk_ecdsa"):
            ok, kid = accounts.key_add("mperez", vec[kind]["pub"], kind)
            self.assertTrue(ok, kid)
        keys = accounts.keys_of(self.account())
        self.assertEqual(len(keys), 4)
        self.assertTrue(all(k["fp"].startswith("SHA256:") and len(k["id"]) == 8 for k in keys))
        self.assertEqual(self.records.count("account_key_added"), 4)
        self.assertTrue(any("llave" in t for t in self.sent), "dar de alta una llave se avisa por todos los canales")

    def test_only_the_public_half_is_stored(self):
        self.superadmin()
        k = self.keyed()
        raw = (config.config_dir() / "accounts.json").read_bytes() + (config.config_dir() / "secrets.json").read_bytes()
        self.assertNotIn(k.secret.hex().encode(), raw)
        self.assertIn(base64.b64encode(k.blob), raw)

    def test_what_is_refused(self):
        self.superadmin()
        self.member("mperez", "ana", "admin")
        k = self.keyed()
        self.assertFalse(accounts.key_add("ana", k.line)[0], "una llave es de UNA cuenta")
        self.assertFalse(accounts.key_add("mperez", k.line)[0], "la misma llave dos veces")
        self.assertFalse(accounts.key_add("mperez", "ssh-rsa AAAAB3NzaC1yc2E= x")[0])
        self.assertFalse(accounts.key_add("mperez", "no es una llave")[0])
        self.assertFalse(accounts.key_add("nadie", TestKey("z").line)[0])
        self.assertFalse(accounts.key_add("mperez", TestKey("fichero").line, pin=True)[0],
                         "el PIN solo lo puede exigir una llave de hardware")
        for i in range(accounts.KEYS_MAX - 1):
            self.assertTrue(accounts.key_add("mperez", TestKey(f"k{i}").line)[0])
        self.assertFalse(accounts.key_add("mperez", TestKey("una más").line)[0])

    def test_removing_the_last_key_is_told_loudly(self):
        self.superadmin()
        k1, k2 = self.keyed(tag="a"), self.keyed(tag="b")
        self.sent.clear()
        self.assertTrue(accounts.key_remove("mperez", accounts.key_id(base64.b64encode(k1.blob).decode()))[0])
        self.assertNotIn("no resiste", " ".join(self.sent))
        self.assertTrue(accounts.key_remove("mperez", accounts.key_id(base64.b64encode(k2.blob).decode()))[0])
        self.assertIn("no resiste a root", " ".join(self.sent))
        self.assertFalse(accounts.key_remove("mperez", "00000000")[0])
        self.assertFalse(accounts.needs_key(self.account(), "maintain"))


class RootWithTheTotpSecretAndTheKey(_Base):
    """PoC C: root tiene el secreto TOTP (está en secrets.json) y la clave (la rompió fuera de línea)."""

    def stolen_code(self, name, t):
        secret = config.load_secrets()["accounts_totp"][name]      # lo que root lee del disco
        return code_for(secret, t)

    def test_with_a_key_enrolled_the_computed_code_opens_nothing_critical(self):
        self.superadmin()
        self.keyed()
        for i, perm in enumerate(accounts.CRITICAL):
            t = T0 + 60 * i
            self.assertIsNotNone(accounts.authenticate("mperez", KEY, self.stolen_code("mperez", t), now=t, perm=perm),
                                 perm)

    def test_without_a_key_it_still_does_and_arx_says_so(self):
        """La migración no rompe a nadie: una cuenta sin llave sigue entrando con clave + código. Arx lo avisa."""
        self.superadmin()
        self.assertIsNone(accounts.authenticate("mperez", KEY, self.stolen_code("mperez", T0), now=T0, perm="maintain"))
        self.assertEqual(accounts.keyless(), ["mperez"])
        self.assertIn("llave", accounts.key_warning() or "")
        self.keyed()
        self.assertEqual(accounts.keyless(), [])
        self.assertIsNone(accounts.key_warning())

    def test_what_is_not_critical_keeps_the_code(self):
        secret, _ = self.superadmin()
        self.keyed()
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0), now=T0, perm="decide"))
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0 + 60), now=T0 + 60, perm="operate"))


class Signing(_Base):
    def setUp(self):
        super().setUp()
        self.secret, _ = self.superadmin()
        self.k = self.keyed()

    def ch(self, perm="maintain", action="protect unlock", now=T0, name="mperez"):
        return accounts.challenge(name, perm, action, now)

    def test_the_key_and_a_signature_open_what_is_critical(self):
        for i, perm in enumerate(accounts.CRITICAL):
            c = self.ch(perm, now=T0 + i)
            self.assertIsNone(accounts.authenticate("mperez", KEY, None, now=T0 + i, sig=self.k.sign(c["text"]),
                                                    challenge=c, perm=perm), perm)

    def test_the_challenge_says_what_it_is_for(self):
        c = self.ch("configure", "config set ai.level 3")
        for part in ("arx-auth-v1", "account=mperez", "perm=configure", "action=config-set-ai.level-3", "nonce=", "exp="):
            self.assertIn(part, c["text"])
        self.assertNotRegex(c["text"], r"['\"\\$`\n]")      # se copia entre comillas simples en cualquier shell
        self.assertNotEqual(c["nonce"], self.ch()["nonce"])

    def test_a_signature_without_the_right_key_is_refused_with_the_same_message(self):
        c = self.ch()
        wrong_pw = accounts.authenticate("mperez", "no es la clave", None, now=T0, sig=self.k.sign(c["text"]),
                                         challenge=c, perm="maintain")
        c2 = self.ch(now=T0 + 1)
        wrong_sig = accounts.authenticate("mperez", KEY, None, now=T0 + 1, sig=TestKey("otra").sign(c2["text"]),
                                          challenge=c2, perm="maintain")
        self.assertIsNotNone(wrong_pw)
        self.assertEqual(wrong_pw, wrong_sig)

    def test_a_challenge_is_good_once(self):
        c = self.ch()
        sig = self.k.sign(c["text"])
        self.assertIsNone(accounts.authenticate("mperez", KEY, None, now=T0, sig=sig, challenge=c, perm="maintain"))
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 5, sig=sig, challenge=c,
                                                   perm="maintain"), "la misma firma, copiada de la pantalla")

    def test_late_or_for_something_else(self):
        c = self.ch()
        sig = self.k.sign(c["text"])
        late = T0 + accounts.CHALLENGE_TTL_S + 1
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=late, sig=sig, challenge=c, perm="maintain"))
        c = self.ch("maintain", now=T0 + 10)
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 10, sig=self.k.sign(c["text"]),
                                                   challenge=c, perm="configure"), "firmó «maintain», no «configure»")
        c = self.ch(now=T0 + 20)
        other = dict(c, text=c["text"].replace("protect-unlock", "account-remove"))
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 20, sig=self.k.sign(c["text"]),
                                                   challenge=other, perm="maintain"), "otro texto que el firmado")
        c = self.ch(now=T0 + 30)
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 30,
                                                   sig=self.k.sign(c["text"], namespace="git"), challenge=c,
                                                   perm="maintain"), "una firma hecha para git")
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 40, sig=None, challenge=None,
                                                   perm="maintain"), "sin firma, nada")

    def test_the_key_of_another_account_does_not_sign_for_this_one(self):
        self.member("mperez", "ana", "admin")
        ana_key = self.keyed("ana", "de ana")
        c = self.ch()
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0, sig=ana_key.sign(c["text"]),
                                                   challenge=c, perm="maintain"))
        c = self.ch(name="ana", now=T0 + 1)
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 1, sig=self.k.sign(c["text"]),
                                                   challenge=c, perm="maintain"), "un desafío emitido para ana")

    def test_echo_adds_a_newline_and_it_still_verifies(self):
        c = self.ch()
        self.assertIsNone(accounts.authenticate("mperez", KEY, None, now=T0, sig=self.k.sign(c["text"] + "\n"),
                                                challenge=c, perm="maintain"))
        c = self.ch(now=T0 + 1)
        self.assertIsNone(accounts.authenticate("mperez", KEY, None, now=T0 + 1, sig=self.k.sign(c["text"] + "\r\n"),
                                                challenge=c, perm="maintain"))

    def test_bad_signatures_back_off_like_bad_codes(self):
        for i in range(throttle.FREE + 1):
            c = self.ch(now=T0 + i)
            accounts.authenticate("mperez", KEY, None, now=T0 + i, sig="basura", challenge=c, perm="maintain")
        c = self.ch(now=T0 + 10)
        self.assertIn("espera", accounts.authenticate("mperez", KEY, None, now=T0 + 10, sig=self.k.sign(c["text"]),
                                                      challenge=c, perm="maintain"))
        c = self.ch(now=T0 + 60)
        self.assertIsNone(accounts.authenticate("mperez", KEY, None, now=T0 + 60, sig=self.k.sign(c["text"]),
                                                challenge=c, perm="maintain"))


class HardwareKeys(_Base):
    def test_touch_always_and_the_pin_when_enrolled_with_it(self):
        self.superadmin()
        hw = self.keyed(tag="yubikey", hardware=True, pin=True)
        c = accounts.challenge("mperez", "maintain", "protect unlock", T0)
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0, sig=hw.sign(c["text"]), challenge=c,
                                                   perm="maintain"), "tocó la llave pero sin PIN")
        c = accounts.challenge("mperez", "maintain", "protect unlock", T0 + 1)
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 1, sig=hw.sign(c["text"], flags=0),
                                                   challenge=c, perm="maintain"), "ni la tocó")
        c = accounts.challenge("mperez", "maintain", "protect unlock", T0 + 2)
        both = sshsig.FLAG_UP | sshsig.FLAG_UV
        self.assertIsNone(accounts.authenticate("mperez", KEY, None, now=T0 + 2, sig=hw.sign(c["text"], flags=both),
                                                challenge=c, perm="maintain"))


class AtTheTerminal(_Base):
    """`accounts.authorize` como lo ve la persona: cuenta, clave y, para lo crítico de una cuenta con llave, el desafío."""

    def setUp(self):
        super().setUp()
        self.secret, _ = self.superadmin()
        self.k = self.keyed()
        self.out = io.StringIO()
        p = mock.patch.object(accounts, "_now", lambda: T0)
        p.start()
        self.addCleanup(p.stop)

    def typed(self, key):
        """Las respuestas de la terminal: la cuenta, y la firma del desafío que Arx acaba de imprimir."""
        def ask(prompt):
            if "cuenta" in prompt.lower():
                return "mperez"
            if "código" in prompt.lower():
                return code_for(self.secret, T0)
            if not hasattr(ask, "lines"):
                shown = self.out.getvalue()
                text = shown.split("printf %s '", 1)[1].split("'", 1)[0]
                ask.lines = key.sign(text).split("\n")
            return ask.lines.pop(0) if ask.lines else ""
        return ask

    def test_what_is_critical_asks_for_the_signature(self):
        with contextlib.redirect_stdout(self.out):
            who = accounts.authorize("configure", "config set ai.level 3", ask=self.typed(self.k),
                                     ask_secret=lambda p: KEY)
        self.assertEqual(who, "mperez")
        shown = self.out.getvalue()
        self.assertIn("ssh-keygen -Y sign -n arx", shown)
        self.assertIn("action=config-set-ai.level-3", shown)
        self.assertNotIn(KEY, shown)

    def test_the_wrong_key_does_not_pass(self):
        with contextlib.redirect_stdout(self.out):
            who = accounts.authorize("maintain", "pause", ask=self.typed(TestKey("otra")), ask_secret=lambda p: KEY)
        self.assertIsNone(who)

    def test_what_only_loosens_a_block_still_asks_for_the_code(self):
        with contextlib.redirect_stdout(self.out):
            who = accounts.authorize("decide", "unblock 203.0.113.9", ask=self.typed(self.k), ask_secret=lambda p: KEY)
        self.assertEqual(who, "mperez")
        self.assertNotIn("ssh-keygen", self.out.getvalue())

    def test_the_ssh_agent_signs_if_it_holds_the_key(self):
        """0.1.2 (revisión S7): solo con una llave FIDO2 (cada firma pide tocarla); con una de software, se pega."""
        asked = []
        hw = self.keyed(tag="fido", hardware=True)

        def agent_sign(path, blob, message, namespace="arx", timeout=60.0):
            asked.append(path)
            return hw.sign(message)
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/agente.sock"}), \
                mock.patch.object(sshsig, "agent_keys", lambda path, timeout=5.0: [b"otra", hw.blob]), \
                mock.patch.object(sshsig, "agent_sign", agent_sign), contextlib.redirect_stdout(self.out):
            who = accounts.authorize("maintain", "protect unlock", ask=lambda p: "mperez", ask_secret=lambda p: KEY)
        self.assertEqual((who, asked), ("mperez", ["/tmp/agente.sock"]))
        self.assertNotIn("ssh-keygen", self.out.getvalue(), "con el agente no hay nada que pegar")

    def test_an_agent_without_the_key_falls_back_to_pasting(self):
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/agente.sock"}), \
                mock.patch.object(sshsig, "agent_keys", lambda path, timeout=5.0: [b"otra"]), \
                contextlib.redirect_stdout(self.out):
            who = accounts.authorize("maintain", "protect unlock", ask=self.typed(self.k), ask_secret=lambda p: KEY)
        self.assertEqual(who, "mperez")
        self.assertIn("ssh-keygen", self.out.getvalue())


class KeyCommand(_Base):
    """`arx account key add`: la llave nueva se da de alta solo si quien la añade demuestra que la tiene."""

    def setUp(self):
        super().setUp()
        self.secret, _ = self.superadmin()
        self.out = io.StringIO()

    def run_add(self, line, signer, **kw):
        args = argparse.Namespace(action="add", id=None, key=line, key_file=None, label="portátil", pin=False, **kw)
        lines = []

        def ask(prompt):
            if not lines:
                text = self.out.getvalue().split("printf %s '", 1)[1].split("'", 1)[0]
                lines.extend(signer.sign(text).split("\n"))
            return lines.pop(0)
        with mock.patch.object(accounts_cli, "_ask", ask), contextlib.redirect_stdout(self.out):
            return accounts_cli._key_cmd(args, "mperez")

    def test_with_the_proof_it_is_enrolled(self):
        k = TestKey("nueva")
        ok, msg = self.run_add(k.line, k)
        self.assertTrue(ok, msg)
        self.assertEqual(len(accounts.keys_of(self.account())), 1)
        self.assertIn("firma", msg)

    def test_someone_elses_public_key_is_not_enrolled(self):
        k = TestKey("la de otro")
        ok, _msg = self.run_add(k.line, TestKey("la mía"))
        self.assertFalse(ok)
        self.assertEqual(accounts.keys_of(self.account()), [])

    def test_listing_needs_nothing_and_shows_only_public_data(self):
        k = self.keyed()
        with contextlib.redirect_stdout(self.out):
            rc = accounts_cli.run(argparse.Namespace(account_cmd="key", action="list"))
        self.assertEqual(rc, 0)
        self.assertIn(sshsig.fingerprint(k.blob), self.out.getvalue())


class Recovering(_Base):
    def test_the_seed_gets_you_back_in_without_the_lost_key(self):
        _secret, seed = self.superadmin()
        self.keyed()
        ok, why, secret, _new = accounts.recover("mperez", " ".join(seed), "una clave nueva y bien larga")
        self.assertTrue(ok, why)
        self.assertEqual(accounts.keys_of(self.account()), [])
        self.assertIn("sudo arx account key add", " ".join(self.sent))
        self.assertIsNone(accounts.authenticate("mperez", "una clave nueva y bien larga", code_for(secret),
                                                perm="maintain"))


if __name__ == "__main__":
    unittest.main()
