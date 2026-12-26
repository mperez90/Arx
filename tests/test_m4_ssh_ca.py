"""M4 (v0.0.9.1) · las CA de certificados SSH como grupo de integridad (`ssh_ca`), y el emisor de las líneas de sshd.

Un certificado entra por una CA que `sshd_config` declara (`TrustedUserCAKeys`) y los principales que le permite
(`AuthorizedPrincipalsFile`). Si Arx rebaja un acceso con certificado por su CA, esa CA tiene que estar sellada y
vigilada como el `authorized_keys`: una CA añadida después es crit. Y las líneas `Accepted …` del journal, de las que
sale la identidad, solo valen si las escribió el binario de sshd (`_EXE`, que pone el kernel), no un `/tmp/sshd`.
Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import base64
import hashlib
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
import _settled  # noqa: E402


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    i18n.set_lang("es")
    return d


def pubkey(seed: str, opts: str = "") -> tuple[str, str]:
    k = b"ssh-ed25519"
    blob = len(k).to_bytes(4, "big") + k + (32).to_bytes(4, "big") + hashlib.sha256(seed.encode()).digest()
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"{opts + ' ' if opts else ''}ssh-ed25519 {base64.b64encode(blob).decode()} {seed}", fp


class _Sshd(unittest.TestCase):
    """Un /etc/ssh de mentira, y `sshd -T` como una función que se cuenta."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import integrity
        self.i = integrity
        self.ssh = os.path.join(self.d, "etc", "ssh")
        os.makedirs(os.path.join(self.ssh, "sshd_config.d"))
        self.conf = os.path.join(self.ssh, "sshd_config")
        self.effective = ""        # lo que imprimiría `sshd -T`; None = no se puede ejecutar
        self.t_calls = 0
        self.homes = [("root", os.path.join(self.d, "root")), ("ana", os.path.join(self.d, "home", "ana"))]

        def fake_t():
            self.t_calls += 1
            return self.effective

        for target, name, value in ((integrity, "SSHD_CONFIG", self.conf), (integrity, "SSHD_DIR", self.ssh),
                                    (integrity, "_sshd_T", fake_t),
                                    (integrity, "_account_homes", lambda: list(self.homes))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        integrity.clear_ssh_ca_cache()
        self.addCleanup(integrity.clear_ssh_ca_cache)

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path


class CaFilesFromSshd(_Sshd):

    def test_the_trusted_ca_file_comes_from_sshd_dash_T(self):
        self.write(self.conf, "# nada\n")
        self.effective = "port 22\ntrustedusercakeys /etc/ssh/ca.pub\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_ca_settings()["trusted"], ["/etc/ssh/ca.pub"])
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/ca.pub"])

    def test_none_means_no_ca(self):
        self.write(self.conf, "")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_ca_files(), [])

    def test_the_principals_file_is_expanded_for_each_account(self):
        self.write(self.conf, "")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile %h/.ssh/authorized_principals\n"
        home = {u: h for u, h in self.homes}
        self.assertEqual(self.i.ssh_ca_files(),
                         sorted(os.path.join(h, ".ssh", "authorized_principals") for h in home.values()))

    def test_a_principals_pattern_with_the_user_name(self):
        self.write(self.conf, "")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile /etc/ssh/principals/%u\n"
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/principals/ana", "/etc/ssh/principals/root"])

    def test_a_relative_principals_path_hangs_from_the_account(self):
        self.write(self.conf, "")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile .ssh/authorized_principals\n"
        self.assertEqual(self.i.ssh_ca_files(),
                         sorted(os.path.join(h, ".ssh", "authorized_principals") for _, h in self.homes))

    def test_a_double_percent_is_a_literal_percent(self):
        self.write(self.conf, "")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile /etc/ssh/p%%/%u\n"
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/p%/ana", "/etc/ssh/p%/root"])

    def test_a_relative_ca_path_is_taken_from_etc_ssh(self):
        self.write(self.conf, "")
        self.effective = "trustedusercakeys ca.pub\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_ca_files(), [os.path.join(self.ssh, "ca.pub")])

    def test_the_groups_always_have_ssh_ca(self):
        self.write(self.conf, "")
        self.effective = ""
        self.assertEqual(self.i.groups()["ssh_ca"], [])
        self.assertIn("ssh_ca", self.i.GROUP_NAMES)

    def test_a_base_sealed_before_ssh_ca_does_not_know_it(self):
        self.assertIn("ssh_ca", self.i.ADDED_AFTER_PER_FILE)
        self.assertNotIn("ssh_ca", self.i.known_groups({}))  # una base de rc3, sin lista
        self.assertNotIn("ssh_ca", self.i.known_groups({"integrity_groups": ["cron"]}))
        self.assertIn("ssh_ca", self.i.known_groups({"integrity_groups": ["cron", "ssh_ca"]}))


class CaFilesCache(_Sshd):

    def test_sshd_is_asked_once_while_the_configuration_does_not_change(self):
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        self.write(self.conf, "Port 22\n")
        self.effective = "trustedusercakeys /etc/ssh/ca.pub\nauthorizedprincipalsfile none\n"
        for _ in range(5):
            self.i.ssh_ca_files()
        self.assertEqual(self.t_calls, 1)

    def test_a_change_in_sshd_config_asks_again(self):
        self.write(self.conf, "Port 22\n")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_ca_files(), [])
        self.write(self.conf, "Port 22\nTrustedUserCAKeys /etc/ssh/ca.pub\n")
        self.effective = "trustedusercakeys /etc/ssh/ca.pub\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/ca.pub"])
        self.assertEqual(self.t_calls, 2)

    def test_a_change_in_a_dropin_asks_again(self):
        self.write(self.conf, "Include sshd_config.d/*.conf\n")  # relativo: se resuelve bajo /etc/ssh
        self.write(os.path.join(self.ssh, "sshd_config.d", "10-ca.conf"), "Port 22\n")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile none\n"
        self.i.ssh_ca_files()
        self.write(os.path.join(self.ssh, "sshd_config.d", "10-ca.conf"), "TrustedUserCAKeys /etc/ssh/evil.pub\n")
        self.effective = "trustedusercakeys /etc/ssh/evil.pub\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/evil.pub"])

    def test_a_new_dropin_asks_again(self):
        self.write(self.conf, "Include sshd_config.d/*.conf\n")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile none\n"
        self.i.ssh_ca_files()
        self.write(os.path.join(self.ssh, "sshd_config.d", "99-new.conf"), "TrustedUserCAKeys /etc/ssh/new.pub\n")
        self.effective = "trustedusercakeys /etc/ssh/new.pub\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/new.pub"])

    def test_the_account_expansion_is_not_cached(self):  # una cuenta nueva trae su fichero de principales
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        self.write(self.conf, "")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile /etc/ssh/principals/%u\n"
        self.assertEqual(len(self.i.ssh_ca_files()), 2)
        self.homes.append(("bob", os.path.join(self.d, "home", "bob")))
        self.assertEqual(len(self.i.ssh_ca_files()), 3)
        self.assertEqual(self.t_calls, 1)


class CaFilesWithoutSshdT(_Sshd):
    """Sin poder ejecutar `sshd -T` (no está, no hay /run/sshd, un error), se lee la configuración como sshd."""

    def test_the_fallback_reads_the_config_and_its_includes(self):
        self.write(self.conf, "Include sshd_config.d/*.conf\nPort 22\n")
        self.write(os.path.join(self.ssh, "sshd_config.d", "50-ca.conf"),
                   "TrustedUserCAKeys /etc/ssh/ca.pub\nAuthorizedPrincipalsFile /etc/ssh/principals/%u\n")
        self.effective = None
        self.assertEqual(self.i.ssh_ca_files(),
                         ["/etc/ssh/ca.pub", "/etc/ssh/principals/ana", "/etc/ssh/principals/root"])

    def test_the_first_value_wins_as_in_sshd(self):
        self.write(self.conf, "TrustedUserCAKeys /etc/ssh/first.pub\nTrustedUserCAKeys /etc/ssh/second.pub\n")
        self.effective = None
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/first.pub"])

    def test_a_match_block_is_conditional_and_is_not_read(self):
        self.write(self.conf, "Port 22\nMatch User bob\n    TrustedUserCAKeys /etc/ssh/bob.pub\n")
        self.effective = None
        self.assertEqual(self.i.ssh_ca_files(), [])

    def test_keywords_are_case_insensitive_and_may_use_an_equals_sign(self):
        self.write(self.conf, "trustedUSERcakeys=/etc/ssh/ca.pub\n# TrustedUserCAKeys /etc/ssh/no.pub\n")
        self.effective = None
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/ca.pub"])

    def test_no_sshd_config_at_all_is_fine(self):
        self.effective = None
        self.assertEqual(self.i.ssh_ca_files(), [])

    def test_an_include_loop_ends(self):
        self.write(self.conf, "Include sshd_config\nTrustedUserCAKeys /etc/ssh/ca.pub\n")
        self.effective = None
        self.assertEqual(self.i.ssh_ca_files(), ["/etc/ssh/ca.pub"])


class SshdTRuns(unittest.TestCase):
    """`sshd -T` de verdad (el subproceso), con un fallo de cualquier tipo = None."""

    def setUp(self):
        _isolate(self)
        from arx.modules import integrity
        self.i = integrity

    def test_it_returns_the_text_on_success(self):
        out = types.SimpleNamespace(returncode=0, stdout="port 22\n", stderr="")
        with mock.patch("arx.runcmd.tool", lambda n: "/usr/sbin/sshd"), \
                mock.patch("subprocess.run", return_value=out) as run:
            self.assertEqual(self.i._sshd_T(), "port 22\n")
        self.assertEqual(run.call_args.args[0], ["/usr/sbin/sshd", "-T"])
        self.assertLessEqual(run.call_args.kwargs["timeout"], 15)

    def test_a_failure_is_none(self):
        bad = types.SimpleNamespace(returncode=255, stdout="", stderr="Missing privilege separation directory")
        with mock.patch("arx.runcmd.tool", lambda n: "/usr/sbin/sshd"), mock.patch("subprocess.run", return_value=bad):
            self.assertIsNone(self.i._sshd_T())
        with mock.patch("arx.runcmd.tool", lambda n: "/usr/sbin/sshd"), mock.patch("subprocess.run", side_effect=OSError):
            self.assertIsNone(self.i._sshd_T())
        with mock.patch("arx.runcmd.tool", lambda n: None), mock.patch("os.path.exists", lambda p: False):
            self.assertIsNone(self.i._sshd_T())


class CaChangesAreCrit(_Sshd):

    def state(self, text, path=None):
        path = self.write(path or os.path.join(self.ssh, "ca.pub"), text)
        return path, self.i.state(path, "ssh_ca")

    def test_a_new_ca_in_a_sealed_file_is_crit(self):
        ca1, _ = pubkey("ca1")
        ca2, _ = pubkey("ca2")
        path, sealed = self.state(ca1 + "\n")
        _, now = self.state(ca1 + "\n" + ca2 + "\n", path)
        (f,) = self.i.drift({path: sealed}, {path: now})[0]
        self.assertEqual(f["sev"], "crit")

    def test_a_ca_file_that_appears_is_crit(self):
        ca1, _ = pubkey("ca1")
        path = os.path.join(self.ssh, "ca.pub")
        self.write(path, ca1 + "\n")
        (f,) = self.i.drift({}, {path: self.i.state(path, "ssh_ca")})[0]
        self.assertEqual(f["sev"], "crit")

    def test_a_ca_removed_is_low(self):
        ca1, _ = pubkey("ca1")
        ca2, _ = pubkey("ca2")
        path, sealed = self.state(ca1 + "\n" + ca2 + "\n")
        _, now = self.state(ca1 + "\n", path)
        (f,) = self.i.drift({path: sealed}, {path: now})[0]
        self.assertEqual(f["sev"], "low")

    def test_a_principal_added_is_high(self):
        path = os.path.join(self.d, "home", "ana", ".ssh", "authorized_principals")
        self.write(path, "ana\n")
        sealed = self.i.state(path, "ssh_ca")
        self.write(path, "ana\nroot\n")
        (f,) = self.i.drift({path: sealed}, {path: self.i.state(path, "ssh_ca")})[0]
        self.assertEqual(f["sev"], "high")

    def test_a_comment_or_blank_line_is_not_a_change(self):
        ca1, _ = pubkey("ca1")
        path, sealed = self.state(ca1 + "\n")
        _, now = self.state("# la CA de la empresa\n\n" + ca1 + "\n", path)
        self.assertEqual(self.i.drift({path: sealed}, {path: now})[0], [])


class KnownCertificateAuthorities(_Sshd):
    """`ssh_identities`: una CA sellada en `ssh_ca` (y que sshd sigue usando) hace conocido el certificado."""

    def setUp(self):
        super().setUp()
        self.home = os.path.join(self.d, "home", "ana")
        os.makedirs(os.path.join(self.home, ".ssh"))
        p = mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_dir=self.home, pw_uid=1000)
                       if u == "ana" else (_ for _ in ()).throw(KeyError(u)))
        p.start()
        self.addCleanup(p.stop)
        self.ca_path = os.path.join(self.ssh, "ca.pub")
        self.ca, self.ca_fp = pubkey("company-ca")
        self.write(self.conf, "TrustedUserCAKeys %s\n" % self.ca_path)
        self.effective = "trustedusercakeys %s\nauthorizedprincipalsfile none\n" % self.ca_path
        self.write(self.ca_path, self.ca + "\n")
        self.sealed = {self.ca_path: self.i.state(self.ca_path, "ssh_ca")}

    def test_a_ca_sealed_in_ssh_ca_is_known(self):
        self.assertEqual(self.i.ssh_identities("ana", self.sealed), (set(), {self.ca_fp}))

    def test_a_ca_added_after_sealing_is_not_known(self):
        new, new_fp = pubkey("evil-ca")
        self.write(self.ca_path, self.ca + "\n" + new + "\n")
        self.assertEqual(self.i.ssh_identities("ana", self.sealed)[1], {self.ca_fp})

    def test_a_ca_removed_since_sealing_is_not_known(self):
        self.write(self.ca_path, "")
        self.assertEqual(self.i.ssh_identities("ana", self.sealed), (set(), set()))

    def test_a_sealed_file_sshd_no_longer_uses_is_not_known(self):
        self.write(self.conf, "Port 22\n")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.i.ssh_identities("ana", self.sealed), (set(), set()))

    def test_the_principals_file_gives_no_ca(self):
        principals = os.path.join(self.home, ".ssh", "authorized_principals")
        self.write(principals, "ana\n")
        sealed = {**self.sealed, principals: self.i.state(principals, "ssh_ca")}
        self.assertEqual(self.i.ssh_identities("ana", sealed), (set(), {self.ca_fp}))

    def test_a_cert_authority_line_still_counts(self):
        other, other_fp = pubkey("other-ca", opts="cert-authority")
        ak = os.path.join(self.home, ".ssh", "authorized_keys")
        self.write(ak, other + "\n")
        sealed = {**self.sealed, ak: self.i.state(ak, "authorized_keys_users")}
        self.assertEqual(self.i.ssh_identities("ana", sealed)[1], {self.ca_fp, other_fp})


class ARemovedCaNeverStaysLow(_Sshd):
    """El caso que no debe abrirse: un certificado de una CA que ya NO está en el fichero (borrada, vaciada, sustituida
    por un enlace, o su línea `cert-authority` retirada) vuelve a ser high, como una clave retirada. De extremo a
    extremo: el acceso aceptado del log, la base sellada y el hallazgo que sale."""

    ORIGIN = "203.0.113.7"

    def setUp(self):
        super().setUp()
        from arx.modules import guard, sensors
        self.g, self.s = guard, sensors
        self.home = os.path.join(self.d, "home", "ana")
        os.makedirs(os.path.join(self.home, ".ssh"))
        self.ca_path = os.path.join(self.ssh, "ca.pub")
        self.ca, self.ca_fp = pubkey("company-ca")
        self.write(self.ca_path, self.ca + "\n")
        self.write(self.conf, "TrustedUserCAKeys %s\n" % self.ca_path)
        self.effective = "trustedusercakeys %s\nauthorizedprincipalsfile none\n" % self.ca_path
        self.cert_line = ("sshd[1]: Accepted publickey for ana from %s port 22 ssh2: ED25519-CERT SHA256:certfp "
                          "ID ana-laptop (serial 0) CA ED25519 %s" % (self.ORIGIN, self.ca_fp))
        self.homes = [("root", os.path.join(self.d, "root")), ("ana", self.home)]
        for p in (mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_dir=self.home, pw_uid=1000)
                             if u == "ana" else (_ for _ in ()).throw(KeyError(u))),
                  mock.patch.object(self.s, "login_session", lambda user, origin: None)):
            p.start()
            self.addCleanup(p.stop)
        self.base = {"sets": {"login_users": {"ana": 1}}, "integrity_files": {
            self.ca_path: self.i.state(self.ca_path, "ssh_ca")}}

    def rate(self):
        access = self.s.parse_accepted(self.cert_line)
        self.assertEqual(access["cert"]["ca_fingerprint"], self.ca_fp)
        (f,) = self.g._new_logins_only([self.s.login_finding(f"ana@{self.ORIGIN}", access=access)], self.base)
        return f

    def test_with_the_ca_in_place_it_is_low(self):  # el control: sin esto, los demás no prueban nada
        self.assertEqual((self.rate()["kind"], self.rate()["sev"]), ("login_known", "low"))

    def test_a_deleted_ca_file_is_high(self):
        os.remove(self.ca_path)
        f = self.rate()
        self.assertEqual((f["kind"], f["sev"]), ("login_users", "high"))

    def test_an_emptied_ca_file_is_high(self):
        self.write(self.ca_path, "")
        self.assertEqual(self.rate()["sev"], "high")

    def test_the_ca_line_removed_among_others_is_high(self):
        other, _ = pubkey("other-ca")
        self.write(self.ca_path, other + "\n")
        self.assertEqual(self.rate()["sev"], "high")

    def test_a_ca_file_replaced_by_a_link_is_high(self):
        os.remove(self.ca_path)
        target = self.write(os.path.join(self.d, "elsewhere.pub"), self.ca + "\n")
        os.symlink(target, self.ca_path)
        self.assertEqual(self.rate()["sev"], "high")

    def test_sshd_repointed_to_another_file_with_the_same_ca_is_high(self):
        moved = self.write(os.path.join(self.ssh, "moved.pub"), self.ca + "\n")
        self.write(self.conf, "TrustedUserCAKeys %s\n" % moved)
        self.effective = "trustedusercakeys %s\nauthorizedprincipalsfile none\n" % moved
        self.assertEqual(self.rate()["sev"], "high")

    def test_sshd_no_longer_trusting_any_ca_is_high(self):
        self.write(self.conf, "Port 22\n")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile none\n"
        self.assertEqual(self.rate()["sev"], "high")

    def test_a_removed_cert_authority_line_is_high(self):
        self.write(self.conf, "Port 22\n")
        self.effective = "trustedusercakeys none\nauthorizedprincipalsfile none\n"
        ca, _ = pubkey("company-ca", opts="cert-authority")  # la misma CA, ahora como línea de authorized_keys
        ak = os.path.join(self.home, ".ssh", "authorized_keys")
        self.write(ak, ca + "\n")
        self.base["integrity_files"] = {ak: self.i.state(ak, "authorized_keys_users")}
        self.assertEqual(self.rate()["kind"], "login_known")
        self.write(ak, "")
        self.assertEqual(self.rate()["sev"], "high")
        os.remove(ak)
        self.assertEqual(self.rate()["sev"], "high")

    def test_the_ca_back_in_the_file_is_low_again(self):  # lo que ahora es lo mismo que lo sellado, es lo sellado
        self.write(self.ca_path, "")
        self.assertEqual(self.rate()["sev"], "high")
        self.write(self.ca_path, self.ca + "\n")
        self.assertEqual(self.rate()["sev"], "low")


class AnUpgradeAdoptsTheCaFiles(unittest.TestCase):
    """Al actualizar a una versión que vigila `ssh_ca`, la CA que ya estaba no es un hallazgo crit: se adopta y se dice."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import baseline, guard, integrity, response
        self.b, self.g, self.i, self.r = baseline, guard, integrity, response
        self.ca = os.path.join(self.d, "ca.pub")
        open(self.ca, "w").write(pubkey("company-ca")[0] + "\n")
        self.layout = {"ssh_ca": [self.ca]}
        for target, name, value in ((integrity, "groups", lambda: self.layout),
                                    (baseline, "adopt_integrity_files", lambda *a, **k: None),
                                    (baseline, "mark_integrity_pending", lambda g: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_existing_ca_is_adopted_with_a_med_notice_not_a_crit(self):
        base = {"integrity": {"x": "y"}, "integrity_files": {},
                "meta": {"integrity_groups": [g for g in self.i.GROUP_NAMES if g != "ssh_ca"]}}
        findings = self.g._integrity_drift(base, False)
        self.assertEqual([(f["kind"], f["sev"]) for f in findings], [("integrity_watch_added", "med")])
        self.assertIn(self.ca, base["integrity_files"])
        self.assertIn("ssh_ca", base["meta"]["integrity_groups"])

    def test_a_ca_that_appears_when_the_group_was_already_known_is_crit(self):
        base = {"integrity": {"x": "y"}, "integrity_files": {},
                "meta": {"integrity_groups": list(self.i.GROUP_NAMES)}}
        findings = self.g._integrity_drift(base, False)
        self.assertEqual([f["sev"] for f in findings], ["crit"])


class SshdExecutables(unittest.TestCase):
    """Qué binarios escriben de verdad las líneas de sshd: los del paquete y los compilados dentro de sshd."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import sensors
        self.s = sensors
        self.bin = os.path.join(self.d, "usr", "sbin")
        self.lib = os.path.join(self.d, "usr", "lib", "openssh")
        os.makedirs(self.bin)
        os.makedirs(self.lib)
        self.sshd = self._exe(os.path.join(self.bin, "sshd"))
        self.session = self._exe(os.path.join(self.lib, "sshd-session"))
        self.auth = self._exe(os.path.join(self.lib, "sshd-auth"))
        self.listing = os.path.join(self.d, "openssh-server.list")
        self.fixed = ()
        for target, name, value in ((self.s, "DPKG_SSHD_LIST", self.listing), (self.s, "SSHD_EXE_CANDIDATES", ()),
                                    (self.s, "SSHD_BINARY", self.sshd)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.s.clear_sshd_exes_cache()
        self.addCleanup(self.s.clear_sshd_exes_cache)

    def _exe(self, path, content=b"\x7fELF"):
        with open(path, "wb") as f:
            f.write(content)
        os.chmod(path, 0o755)
        return path

    def _list(self, *paths):
        with open(self.listing, "w") as f:
            f.write("/.\n/usr\n" + "\n".join(paths) + "\n/usr/share/doc/openssh-server/README\n")

    def test_the_package_list_gives_the_three_binaries(self):
        self._list(self.sshd, self.session, self.auth)
        exes = self.s.sshd_exes()
        self.assertTrue({self.sshd, self.session, self.auth} <= set(exes))

    def test_only_files_that_exist_and_have_those_names_count(self):
        self._list(self.sshd, os.path.join(self.lib, "not-there"), os.path.join(self.bin, "ssh-keygen"))
        live = {os.path.realpath(p) for p in self.s.sshd_exes() if not p.endswith(" (deleted)")}
        self.assertEqual(live, {os.path.realpath(self.sshd)})

    def test_the_path_compiled_into_sshd_is_found_without_a_package_list(self):
        self._exe(self.sshd, b"\x7fELF.....%s\x00..." % self.session.encode())
        self.assertIn(self.session, self.s.sshd_exes())

    def test_a_file_that_is_only_named_sshd_is_not_an_executable(self):
        """El `.list` del paquete también trae /etc/pam.d/sshd (visto en un host real): no es un binario y no puede
        ser un `_EXE`."""
        pam = os.path.join(self.d, "etc", "pam.d", "sshd")
        os.makedirs(os.path.dirname(pam))
        open(pam, "w").write("auth required pam_unix.so\n")
        os.chmod(pam, 0o644)
        self._list(pam, self.sshd)
        live = {os.path.realpath(p) for p in self.s.sshd_exes() if not p.endswith(" (deleted)")}
        self.assertEqual(live, {os.path.realpath(self.sshd)})

    def test_a_deleted_binary_still_counts(self):  # sshd actualizado y aún sin reiniciar: /proc/pid/exe dice «(deleted)»
        self._list(self.sshd, self.session)
        self.assertIn(self.session + " (deleted)", self.s.sshd_exes())

    def test_known_paths_of_other_systems_count_when_they_exist(self):
        alt = self._exe(os.path.join(self.bin, "sshd-session"))
        with mock.patch.object(self.s, "SSHD_EXE_CANDIDATES", (alt,)):
            self.s.clear_sshd_exes_cache()
            self.assertIn(alt, self.s.sshd_exes())

    def test_a_split_sshd_whose_session_binary_cannot_be_found_gives_no_filter(self):
        """Mejor un emisor sin fijar que ciego a todos los accesos: un sshd que habla de `sshd-session` y cuyo binario
        no aparece en ningún sitio conocido no se puede fijar."""
        self._exe(self.sshd, b"\x7fELF.....sshd-session.....")
        self.assertIsNone(self.s.sshd_exes_filter())

    def test_a_classic_sshd_is_filtered_by_its_own_path(self):
        self._list(self.sshd)
        self.assertIn(self.sshd, self.s.sshd_exes_filter())

    def test_no_sshd_at_all_gives_no_filter(self):
        os.remove(self.sshd)
        self.assertIsNone(self.s.sshd_exes_filter())

    def test_the_result_is_cached_until_the_files_change(self):
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        self._list(self.sshd)
        with mock.patch.object(self.s, "_discover_sshd_exes", wraps=self.s._discover_sshd_exes) as disc:
            for _ in range(4):
                self.s.sshd_exes()
            self.assertEqual(disc.call_count, 1)
            self._list(self.sshd, self.session)
            self.s.sshd_exes()
            self.assertEqual(disc.call_count, 2)


class JournalOnlyTrustsSshdItself(unittest.TestCase):

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import authlogs, sensors
        self.s = sensors
        self.others = (*sensors.SMBD_EXES, *authlogs.WRITER)
        self.calls = []
        out = types.SimpleNamespace(returncode=0, stdout="-- cursor: s=1\n", stderr="")

        def run(args, **kw):
            self.calls.append(list(args))
            return out

        socket = os.path.join(self.d, "journal-socket")
        open(socket, "w").close()
        for p in (mock.patch("arx.runcmd.tool", lambda n: "/usr/bin/" + n),
                  mock.patch.object(self.s, "JOURNAL_SOCKET", socket),
                  mock.patch("subprocess.run", run),
                  mock.patch.object(self.s, "sshd_exes_filter", lambda: ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"])):
            p.start()
            self.addCleanup(p.stop)

    def test_the_journal_query_pins_the_executable(self):
        # ensayo 0.0.9.1: el lector endurecido (dev/0.0.9) consulta por `_COMM` y `-o json`, y fija el ejecutable
        # POR ENTRADA en `_sshd_entries` (no metiendo `_EXE=` en la consulta). El filtrado por `_EXE` lo cubren
        # las JournalSourceTests de test_core_logs. RQ: estas 2 pruebas de la pista I reflejan el lector anterior.
        self.s._journal_sshd_lines()                  # la primera: fija el cursor
        self.s._journal_sshd_lines()                  # la segunda: lee
        for argv in self.calls:
            self.assertIn("_COMM=sshd", argv)
            # el emisor de sshd se fija por entrada, no en la consulta (campo rc3: Samba va en su propio grupo, por _EXE; igual los servicios de authlogs)
            self.assertTrue(all(not a.startswith("_EXE=") or a[5:] in self.others for a in argv))

    def test_without_a_filter_it_is_what_it_was(self):
        with mock.patch.object(self.s, "sshd_exes_filter", lambda: None):
            self.s._journal_sshd_lines()
        self.assertTrue(all(not a.startswith("_EXE=") or a[5:] in self.others for argv in self.calls for a in argv))
        self.assertTrue(any("_COMM=sshd" in argv for argv in self.calls))

    def test_the_history_that_teaches_the_baseline_is_filtered_the_same_way(self):
        # ensayo 0.0.9.1: el aprendizaje usa el MISMO camino de journal endurecido (`-o json` + `_COMM`, emisor por
        # entrada), nunca el fichero (HZ#M4-1 de Q, cdb94f1). RQ: alineada con el lector de dev/0.0.9.
        with mock.patch.object(self.s, "AUTH_LOGS", [os.path.join(self.d, "no-hay")]), \
                mock.patch.object(self.s.recon, "_run", lambda argv, **k: self.calls.append(argv) or ""):
            self.s.accepted_logins()
        (argv,) = self.calls
        self.assertIn("_COMM=sshd", argv)
        self.assertIn("json", argv)
        self.assertTrue(all(not a.startswith("_EXE=") for a in argv))


if __name__ == "__main__":
    unittest.main()
