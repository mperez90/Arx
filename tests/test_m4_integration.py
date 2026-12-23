"""M4 (v0.0.9.1) · identidad del administrador por su clave SSH — la parte de integración (pista I).

Las pruebas de Q (`test_m4_identity.py`) fijan el análisis de la línea y la severidad pura. Estas fijan el resto:
de dónde salen las claves conocidas (el `authorized_keys` SELLADO de esa cuenta, que además siga ahí), cómo se
decide la severidad de un acceso nuevo sin perder nunca un acceso peor, que el Tier 2 y el modelo sigan igual para
los casos high, y el `ses`/`auid` del acceso (gancho de M2). Corre con: python -m unittest discover -s tests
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

ORIGIN = "203.0.113.7"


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


def _blob(kind: str, seed: str) -> bytes:
    k, body = kind.encode(), hashlib.sha256(seed.encode()).digest()
    return len(k).to_bytes(4, "big") + k + len(body).to_bytes(4, "big") + body


def pubkey(seed: str, kind: str = "ssh-ed25519", comment: str = "x", opts: str = "") -> tuple[str, str]:
    """(línea de authorized_keys, huella SHA256 como la imprime sshd) de una clave de usar y tirar."""
    blob = _blob(kind, seed)
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    line = f"{opts + ' ' if opts else ''}{kind} {base64.b64encode(blob).decode()} {comment}"
    return line, fp


def accepted(user: str, origin: str, fp: str, key_type: str = "ED25519", pid: int = 1753) -> str:
    return (f"Nov 15 10:00:00 host sshd[{pid}]: Accepted publickey for {user} from {origin} "
            f"port 40000 ssh2: {key_type} {fp}")


class ParseEdgeCases(unittest.TestCase):
    """Lo que las líneas reales de Q no cubren: el journal sin prefijo, IPv6, inyección dentro del ID del certificado."""

    def setUp(self):
        from arx.modules import sensors
        self.s = sensors

    def test_the_journal_line_has_no_prefix(self):  # journalctl -o cat: solo el mensaje
        a = self.s.parse_accepted("Accepted publickey for root from 127.0.0.1 port 51562 ssh2: ED25519 SHA256:abcDEF123")
        self.assertEqual((a["user"], a["origin"], a["fingerprint"]), ("root", "127.0.0.1", "SHA256:abcDEF123"))

    def test_trailing_newline_and_carriage_return_are_fine(self):
        line = "sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2: RSA SHA256:abc/+De\r\n"
        self.assertEqual(self.s.parse_accepted(line)["key_type"], "RSA")

    def test_ipv6_origin(self):
        a = self.s.parse_accepted("sshd[1]: Accepted publickey for root from 2001:db8::1 port 22 ssh2: ED25519 SHA256:abc")
        self.assertEqual(a["origin"], "2001:db8::1")

    def test_a_prefix_that_is_not_the_sshd_tag_does_not_parse(self):
        full = "Accepted publickey for root from 1.2.3.4 port 22 ssh2: ED25519 SHA256:abc"
        for prefix in ("pwned ", "Nov 15 10:00:00 host sudo[1]: ", "Nov 15 10:00:00 host logger: "):
            self.assertIsNone(self.s.parse_accepted(prefix + full), prefix)
        for tag in ("sshd[12]: ", "sshd-session[12]: ", "sshd-auth[12]: "):
            self.assertIsNotNone(self.s.parse_accepted("Nov 15 10:00:00 host " + tag + full), tag)

    def test_text_after_the_fingerprint_does_not_parse(self):
        self.assertIsNone(self.s.parse_accepted(
            "sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2: ED25519 SHA256:abc and more"))

    def test_the_real_ca_is_the_last_one_even_if_the_cert_id_imitates_one(self):
        line = ("sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2: ED25519-CERT SHA256:certfp "
                "ID evil (serial 1) CA ED25519 SHA256:FAKEKNOWN (serial 0) CA ED25519 SHA256:realca")
        a = self.s.parse_accepted(line)
        self.assertEqual(a["cert"]["ca_fingerprint"], "SHA256:realca")
        self.assertEqual(a["cert"]["serial"], 0)
        self.assertEqual(a["cert"]["id"], "evil (serial 1) CA ED25519 SHA256:FAKEKNOWN")

    def test_the_cert_id_is_printable_and_short(self):
        line = ("sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2: ED25519-CERT SHA256:c "
                "ID " + "a\x1b[31m" + "b" * 300 + " (serial 0) CA ED25519 SHA256:ca")
        cid = self.s.parse_accepted(line)["cert"]["id"]
        self.assertTrue(cid.isprintable())
        self.assertLessEqual(len(cid), 64)

    def test_methods_without_a_key_have_no_fingerprint_and_are_high(self):
        for m in ("gssapi-with-mic", "hostbased", "none"):
            a = self.s.parse_accepted(f"sshd[1]: Accepted {m} for root from 1.2.3.4 port 22 ssh2")
            self.assertEqual((a["method"], a["fingerprint"]), (m, None), m)
            self.assertEqual(self.s.access_severity(a, {"SHA256:abc"}, {"SHA256:abc"}), "high")

    def test_an_old_md5_fingerprint_is_not_recognized_so_it_is_not_parsed(self):
        self.assertIsNone(self.s.parse_accepted(
            "sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2: RSA aa:bb:cc:dd:ee:ff:00:11"))

    def test_a_certificate_whose_own_fingerprint_is_known_but_whose_ca_is_not_is_judged_by_its_key(self):
        a = self.s.parse_accepted("sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2: ED25519-CERT "
                                  "SHA256:cert ID i (serial 0) CA ED25519 SHA256:ca")
        self.assertEqual(self.s.access_severity(a, known_keys={"SHA256:cert"}, known_cas=set()), "high")
        self.assertEqual(self.s.access_severity(a, known_keys=set(), known_cas={"SHA256:ca"}), "low")

    def test_publickey_without_any_key_text_is_not_an_identity(self):
        self.assertIsNone(self.s.parse_accepted("sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2"))


class SealedIdentities(unittest.TestCase):
    """Las claves y CA que el `authorized_keys` SELLADO de una cuenta autoriza, y que siguen autorizando."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import integrity
        self.i = integrity
        self.home = os.path.join(self.d, "home", "ana")
        os.makedirs(os.path.join(self.home, ".ssh"))
        p = mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_dir=self.home, pw_uid=1000)
                       if u == "ana" else (_ for _ in ()).throw(KeyError(u)))
        p.start()
        self.addCleanup(p.stop)

    def path(self, name="authorized_keys"):
        return os.path.join(self.home, ".ssh", name)

    def write(self, lines, name="authorized_keys"):
        with open(self.path(name), "w") as f:
            f.write("\n".join(lines) + "\n")

    def seal(self):
        return {p: self.i.state(p, "authorized_keys_users")
                for p in (self.path(), self.path("authorized_keys2")) if os.path.exists(p)}

    def test_the_sealed_keys_are_known(self):
        (a, fa), (b, fb) = pubkey("a"), pubkey("b", "ssh-rsa")
        self.write([a, b])
        keys, cas = self.i.ssh_identities("ana", self.seal())
        self.assertEqual((keys, cas), ({fa, fb}, set()))

    def test_a_key_added_after_sealing_is_not_known(self):
        (a, fa), (n, _) = pubkey("a"), pubkey("new")
        self.write([a])
        sealed = self.seal()
        self.write([a, n])
        self.assertEqual(self.i.ssh_identities("ana", sealed)[0], {fa})

    def test_a_key_removed_since_sealing_is_not_known(self):  # si aun así entra, no vino por este fichero: high
        (a, fa), (b, _) = pubkey("a"), pubkey("b")
        self.write([a, b])
        sealed = self.seal()
        self.write([a])
        self.assertEqual(self.i.ssh_identities("ana", sealed)[0], {fa})

    def test_authorized_keys2_counts_too(self):
        (a, fa), (b, fb) = pubkey("a"), pubkey("b")
        self.write([a])
        self.write([b], "authorized_keys2")
        self.assertEqual(self.i.ssh_identities("ana", self.seal())[0], {fa, fb})

    def test_cert_authority_lines_are_cas_not_keys(self):
        (a, fa), (ca, fca) = pubkey("a"), pubkey("ca", opts="cert-authority")
        self.write([a, ca])
        self.assertEqual(self.i.ssh_identities("ana", self.seal()), ({fa}, {fca}))

    def test_a_quoted_option_that_only_mentions_cert_authority_is_not_one(self):
        k, fk = pubkey("k", opts='command="echo cert-authority,restrict"')
        self.write([k])
        self.assertEqual(self.i.ssh_identities("ana", self.seal()), ({fk}, set()))

    def test_no_sealed_file_means_nothing_is_known(self):
        self.write([pubkey("a")[0]])
        self.assertEqual(self.i.ssh_identities("ana", {}), (set(), set()))

    def test_another_accounts_keys_do_not_count(self):
        self.write([pubkey("a")[0]])
        sealed = self.seal()
        sealed["/home/bob/.ssh/authorized_keys"] = dict(next(iter(sealed.values())))
        self.assertEqual(self.i.ssh_identities("bob", sealed), (set(), set()))
        self.assertEqual(self.i.ssh_identities("ghost", sealed), (set(), set()))

    def test_a_file_that_is_no_longer_readable_knows_nothing(self):
        self.write([pubkey("a")[0]])
        sealed = self.seal()
        os.remove(self.path())
        os.symlink("/etc/passwd", self.path())  # sustituido por un enlace
        self.assertEqual(self.i.ssh_identities("ana", sealed), (set(), set()))

    def test_a_sealed_state_of_another_kind_of_file_knows_nothing(self):
        self.write([pubkey("a")[0]])
        sealed = self.seal()
        for s in sealed.values():
            s["g"] = "cron"
        self.assertEqual(self.i.ssh_identities("ana", sealed), (set(), set()))

    def test_a_sealed_state_that_could_not_be_understood_knows_nothing(self):
        self.write([pubkey("a")[0]])
        sealed = self.seal()
        for s in sealed.values():
            s["ok"], s["canon"] = False, None
        self.assertEqual(self.i.ssh_identities("ana", sealed), (set(), set()))


class _Base:
    """Una base sellada con el `authorized_keys` de `ana` (una clave de siempre) y un `login_users` aprendido."""

    stub_session = True  # sin logind real: la búsqueda de la sesión se prueba aparte

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import guard, integrity, response, sensors
        self.g, self.i, self.r, self.s = guard, integrity, response, sensors
        self.home = os.path.join(self.d, "home", "ana")
        os.makedirs(os.path.join(self.home, ".ssh"))
        self.keyline, self.fp = pubkey("ana-laptop")
        ak = os.path.join(self.home, ".ssh", "authorized_keys")
        open(ak, "w").write(self.keyline + "\n")
        self.ak = ak
        self.base = {"sets": {"login_users": {"ana": 1}},
                     "integrity_files": {ak: self.i.state(ak, "authorized_keys_users")}}
        patches = [mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_dir=self.home, pw_uid=1000)
                              if u == "ana" else (_ for _ in ()).throw(KeyError(u)))]
        if self.stub_session:
            patches.append(mock.patch.object(self.s, "login_session", lambda user, origin: None))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def auth(self, line, user="ana", origin=ORIGIN):
        """El hallazgo que sensors saca de una línea aceptada del log."""
        return self.s.login_finding(f"{user}@{origin}", access=self.s.parse_accepted(line) or {})

    def who(self, user="ana", origin=ORIGIN):
        return self.s.login_finding(f"{user}@{origin}")

    def rate(self, *findings):
        return self.g._new_logins_only(list(findings), self.base)


class RatingNewOrigins(_Base, unittest.TestCase):

    def test_the_sealed_key_from_a_new_origin_is_low_and_has_no_tier_2(self):
        (f,) = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))
        self.assertEqual((f["sev"], f["kind"], f["item"]), ("low", "login_known", f"ana@{ORIGIN}"))
        self.assertEqual(self.r.classify(f)["tier"], 0)
        acc = f["target"]["access"]
        self.assertEqual((acc["method"], acc["fingerprint"], acc["known"]), ("publickey", self.fp, True))
        self.assertIn(self.fp, f["detail"])
        self.assertIn(ORIGIN, f["detail"])
        self.assertEqual(f["target"]["user"], f"ana@{ORIGIN}")

    def test_the_low_finding_is_a_finding_of_its_own(self):
        low = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0]
        high = self.rate(self.auth("Nov 15 10:00:00 host sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))[0]
        self.assertNotEqual(self.r.fingerprint(low), self.r.fingerprint(high))
        self.assertEqual(high["kind"], "login_users")

    def test_it_can_still_be_accepted_as_a_known_origin(self):
        low = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0]
        self.assertEqual((low["set"], low["item"]), ("login_users", f"ana@{ORIGIN}"))

    def test_a_key_added_after_sealing_is_high(self):
        new, fnew = pubkey("intruder")
        open(self.ak, "a").write(new + "\n")
        (f,) = self.rate(self.auth(accepted("ana", ORIGIN, fnew)))
        self.assertEqual((f["sev"], f["kind"]), ("high", "login_users"))
        self.assertEqual(self.r.classify(f)["tier"], 2)
        self.assertFalse(f["target"]["access"]["known"])
        self.assertEqual(f["target"]["access"]["fingerprint"], fnew)

    def test_a_key_removed_after_sealing_but_used_anyway_is_high(self):
        open(self.ak, "w").write("")
        (f,) = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))
        self.assertEqual((f["sev"], f["kind"]), ("high", "login_users"))

    def test_the_key_of_another_account_is_high(self):
        (f,) = self.rate(self.auth(accepted("bob", ORIGIN, self.fp), user="bob"))
        self.assertEqual(f["sev"], "high")

    def test_a_password_is_high(self):
        (f,) = self.rate(self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))
        self.assertEqual((f["sev"], f["kind"], f["target"]["access"]["method"]), ("high", "login_users", "password"))
        self.assertEqual(f["target"]["access"]["known"], False)

    def test_a_line_that_cannot_be_read_is_high(self):  # nunca se rebaja sin prueba
        (f,) = self.rate(self.auth("sshd[2]: Accepted publickey for ana from %s port 4 ssh2: RSA aa:bb:cc" % ORIGIN))
        self.assertEqual((f["sev"], f["kind"]), ("high", "login_users"))
        self.assertNotIn("access", f["target"])

    def test_no_line_at_all_is_high(self):  # `who` lo ve, el log no se ha leído y nunca se vio antes
        (f,) = self.rate(self.who())
        self.assertEqual((f["sev"], f["kind"]), ("high", "login_users"))

    def test_the_known_key_and_the_same_session_seen_by_who_is_one_low_finding(self):
        out = self.rate(self.who(), self.auth(accepted("ana", ORIGIN, self.fp)))
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("login_known", "low")])

    def test_one_worse_access_makes_the_whole_origin_high(self):
        out = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)),
                        self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("login_users", "high")])

    def test_two_known_accesses_stay_low(self):
        out = self.rate(self.auth(accepted("ana", ORIGIN, self.fp, pid=1)),
                        self.auth(accepted("ana", ORIGIN, self.fp, pid=2)))
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("login_known", "low")])

    def test_a_known_ca_certificate_is_low_an_unknown_one_high(self):
        ca, fca = pubkey("the-ca", opts="cert-authority")
        open(self.ak, "a").write(ca + "\n")
        self.base["integrity_files"] = {self.ak: self.i.state(self.ak, "authorized_keys_users")}
        line = lambda ca_fp: ("sshd[1]: Accepted publickey for ana from %s port 22 ssh2: ED25519-CERT SHA256:c "
                              "ID admin (serial 0) CA ED25519 %s" % (ORIGIN, ca_fp))
        (low,) = self.rate(self.auth(line(fca)))
        self.assertEqual((low["kind"], low["target"]["access"]["cert"]["id"]), ("login_known", "admin"))
        (high,) = self.rate(self.auth(line("SHA256:SomeOtherCA")))
        self.assertEqual(high["kind"], "login_users")

    def test_a_known_origin_is_still_not_a_finding(self):
        self.base["sets"]["login_users"][f"ana@{ORIGIN}"] = 1
        self.assertEqual(self.rate(self.auth(accepted("ana", ORIGIN, self.fp))), [])

    def test_an_old_baseline_without_the_set_does_not_flood(self):
        self.base["sets"] = {}
        self.assertEqual(self.rate(self.auth(accepted("ana", ORIGIN, self.fp))), [])

    def test_the_other_findings_pass_through_untouched(self):
        other = {"sev": "crit", "kind": "suid_new", "detail": "x"}
        self.assertEqual(self.rate(other, self.auth(accepted("ana", ORIGIN, self.fp)))[0], other)

    def test_the_detail_of_a_high_login_says_how_it_came_in(self):
        (f,) = self.rate(self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))
        self.assertIn(f"ana@{ORIGIN}", f["detail"])
        self.assertIn("contraseña", f["detail"])


class RatingAcrossSweeps(_Base, unittest.TestCase):
    """La severidad se decide por acceso, y un acceso peor que uno ya visto del mismo origen no se pierde."""

    def handle(self, finding):
        return self.r.handle(finding, enforce=False, cfg={})

    def test_a_password_after_a_known_key_from_the_same_origin_is_new_and_pending(self):
        low = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0]
        self.assertTrue(self.handle(low)["new"])
        high = self.rate(self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))[0]
        out = self.handle(high)
        self.assertTrue(out["new"])
        self.assertEqual(out["tier"], 2)
        self.assertTrue(out.get("pending_id"))

    def test_the_same_known_key_again_is_not_new(self):
        low = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0]
        self.assertTrue(self.handle(low)["new"])
        again = self.rate(self.auth(accepted("ana", ORIGIN, self.fp, pid=9)))[0]
        self.assertFalse(self.handle(again)["new"])

    def test_who_seeing_the_session_of_a_low_login_stays_low_and_is_not_new(self):
        self.handle(self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0])
        (f,) = self.rate(self.who())  # barridos después: el log ya se leyó, `who` ve la sesión
        self.assertEqual((f["kind"], f["sev"]), ("login_known", "low"))
        self.assertFalse(self.handle(f)["new"])

    def test_who_seeing_the_session_of_a_high_login_stays_high(self):
        self.handle(self.rate(self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))[0])
        (f,) = self.rate(self.who())
        self.assertEqual((f["kind"], f["sev"]), ("login_users", "high"))
        self.assertFalse(self.handle(f)["new"])

    def test_who_on_an_item_already_seen_as_high_does_not_look_anything_up(self):
        self.handle(self.rate(self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))[0])
        with mock.patch.object(self.s, "login_session") as look, \
                mock.patch.object(self.i, "ssh_identities") as ids:
            self.rate(self.who())
        look.assert_not_called()
        ids.assert_not_called()

    def test_who_after_both_a_low_and_a_high_is_high(self):
        self.handle(self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0])
        self.handle(self.rate(self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))[0])
        self.assertEqual(self.rate(self.who())[0]["kind"], "login_users")

    def test_the_low_finding_is_recorded_without_tier_2_or_pending(self):
        out = self.handle(self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0])
        self.assertEqual((out["tier"], out["sev"], out["finding_kind"]), (0, "low", "login_known"))
        self.assertFalse(self.r.list_pending())
        self.assertEqual(self.r.load_findings()[out["fp"]]["item"], f"ana@{ORIGIN}")

    def test_a_low_login_does_not_make_the_users_processes_look_flagged(self):
        from arx.modules import provenance
        self.handle(self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0])
        flagged = {str(e.get("item", "")).partition("@")[0] for e in self.r.load_findings().values()
                   if e.get("kind") == "login_users" and not e.get("human_cleared")}
        self.assertNotIn("ana", flagged)
        self.assertTrue(hasattr(provenance, "enrich"))


class ModelAndAlertsStayAsTheyWere(_Base, unittest.TestCase):

    def test_a_known_key_login_is_not_sent_to_the_model_nor_alerted(self):
        from arx import notify
        low = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0]
        out = self.r.handle(low, enforce=False, cfg={})
        layer = self.g.SlowLayer({"llm_daily_budget": 10}, self.base)
        with mock.patch.object(self.g, "_assess_with_engine") as assess, \
                mock.patch.object(notify, "send") as send, \
                mock.patch.object(self.g.engine.Engine, "providers_in_order", lambda self_: ["x"]):
            layer.feed([low], [out])
        assess.assert_not_called()
        send.assert_not_called()

    def test_the_model_cannot_act_on_a_known_key_login(self):
        low = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0]
        out = self.r.handle(low, enforce=True, cfg={})
        verdict = {"id": out["fp"], "verdict": "threat", "confidence": 100, "reason": "x"}
        with mock.patch.object(self.r, "contain_identity") as contain:
            self.assertEqual(self.r.apply_verdicts([(low, out)], [verdict], enforce=True, cfg={}), [])
        contain.assert_not_called()

    def test_the_dossier_carries_method_fingerprint_and_whether_it_is_known(self):
        new, fnew = pubkey("intruder")
        open(self.ak, "a").write(new + "\n")
        high = self.rate(self.auth(accepted("ana", ORIGIN, fnew)))[0]
        out = self.r.handle(high, enforce=False, cfg={})
        with mock.patch.object(self.r, "has_live_session", lambda *a: False):
            facts = self.g.build_dossier([(high, out)], {"meta": {}, "sets": {}})["new_findings"][0]["facts"]
        self.assertEqual((facts["method"], facts["fingerprint"], facts["key_known"]), ("publickey", fnew, False))
        self.assertNotIn(new.split()[1], str(facts))  # la huella, nunca la clave

    def test_a_password_login_dossier_says_password_without_a_fingerprint(self):
        high = self.rate(self.auth("sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN))[0]
        out = self.r.handle(high, enforce=False, cfg={})
        with mock.patch.object(self.r, "has_live_session", lambda *a: False):
            facts = self.g.build_dossier([(high, out)], {"meta": {}, "sets": {}})["new_findings"][0]["facts"]
        self.assertEqual((facts["method"], facts["fingerprint"], facts["key_known"]), ("password", None, False))

    def test_root_and_the_last_admin_keep_their_tier_2_plan_when_high(self):
        high = self.rate(self.auth("sshd[2]: Accepted password for root from %s port 4 ssh2" % ORIGIN, user="root"))[0]
        self.assertEqual((high["kind"], self.r.classify(high)["tier"]), ("login_users", 2))
        with mock.patch.object(self.r, "_session_only_reason", lambda user: "root" if user == "root" else None):
            plan = self.r.classify(high)  # B75: solo el origen y esa sesión, como siempre
        self.assertEqual(plan["tier"], 2)
        self.assertIn("origen", plan["action"])

    def test_a_login_known_finding_is_not_proposed_for_acceptance_by_repetition(self):
        from arx.modules import proposals
        low = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0]
        for _ in range(proposals.MIN_SEEN + 1):
            self.r.handle(low, enforce=False, cfg={})
        st = self.r.load_findings()
        for e in st.values():
            e["first_seen"] = "2020-01-01T00:00:00+00:00"
            e["days"] = proposals.MIN_DAYS   # H5: días distintos, no barridos
        self.r._save_findings(st)
        self.assertEqual([p for p in proposals._repeat_proposals() if p["kind"] == "normalize"], [])
        # y la misma entrada, siendo de otro tipo, sí se propondría: la exclusión es lo que la calla
        st = self.r.load_findings()
        for e in st.values():
            e["kind"] = "executables"
        self.r._save_findings(st)
        self.assertEqual(len([p for p in proposals._repeat_proposals() if p["kind"] == "normalize"]), 1)


class SessionOfALogin(_Base, unittest.TestCase):
    """`ses`/`auid` del acceso: logind (la sesión de ese usuario desde ese origen) comprobado contra el kernel."""

    stub_session = False

    def setUp(self):
        super().setUp()
        self.logind = os.path.join(self.d, "sessions")
        self.proc = os.path.join(self.d, "proc")
        os.makedirs(self.logind)
        os.makedirs(self.proc)
        for p in (mock.patch.object(self.s, "LOGIND_DIR", self.logind), mock.patch.object(self.s, "PROC_DIR", self.proc)):
            p.start()
            self.addCleanup(p.stop)

    def session(self, sid="12", user="ana", uid="1000", origin=ORIGIN, service="sshd", leader=4100,
                proc_ses=None, proc_auid=None):
        with open(os.path.join(self.logind, sid), "w") as f:
            f.write(f"UID={uid}\nUSER={user}\nACTIVE=1\nREMOTE=1\nREMOTE_HOST={origin}\nSERVICE={service}\n"
                    f"TYPE=tty\nLEADER={leader}\nSCOPE=session-{sid}.scope\n")
        if proc_ses is not False:
            os.makedirs(os.path.join(self.proc, str(leader)), exist_ok=True)
            open(os.path.join(self.proc, str(leader), "sessionid"), "w").write(f"{proc_ses or sid}\n")
            open(os.path.join(self.proc, str(leader), "loginuid"), "w").write(f"{proc_auid or uid}\n")

    def test_one_matching_session_gives_auid_and_ses(self):
        self.session()
        self.assertEqual(self.s.login_session("ana", ORIGIN), {"auid": "1000", "ses": "12"})

    def test_nothing_when_there_is_no_such_session(self):
        self.assertIsNone(self.s.login_session("ana", ORIGIN))

    def test_two_sessions_of_the_same_user_and_origin_are_ambiguous(self):
        self.session("12", leader=4100)
        self.session("13", leader=4200)
        self.assertIsNone(self.s.login_session("ana", ORIGIN))

    def test_other_users_origins_services_and_session_ids_are_ignored(self):
        self.session("20", user="bob", uid="1001")
        self.session("21", origin="198.51.100.9", leader=4101)
        self.session("22", service="login", leader=4102)
        self.session("c3", leader=4103)  # id de logind sin auditoría: no es un `ses`
        self.assertIsNone(self.s.login_session("ana", ORIGIN))

    def test_the_kernel_must_agree(self):
        self.session("12", proc_ses="99")
        self.assertIsNone(self.s.login_session("ana", ORIGIN))
        self.session("12", proc_auid="0")
        self.assertIsNone(self.s.login_session("ana", ORIGIN))

    def test_a_leader_that_already_exited_gives_nothing(self):
        self.session("12", proc_ses=False)
        self.assertIsNone(self.s.login_session("ana", ORIGIN))

    def test_an_unset_loginuid_is_not_a_session(self):
        self.session("12", proc_auid="4294967295")
        self.assertIsNone(self.s.login_session("ana", ORIGIN))

    def test_a_missing_logind_directory_is_fine(self):
        with mock.patch.object(self.s, "LOGIND_DIR", os.path.join(self.d, "nope")):
            self.assertIsNone(self.s.login_session("ana", ORIGIN))

    def test_the_rated_finding_carries_them_high_or_low(self):
        self.session()
        (low,) = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))
        self.assertEqual((low["target"]["auid"], low["target"]["ses"]), ("1000", "12"))
        pw = "sshd[2]: Accepted password for ana from %s port 4 ssh2" % ORIGIN
        (high,) = self.rate(self.auth(pw))
        self.assertEqual((high["target"]["auid"], high["target"]["ses"]), ("1000", "12"))

    def test_without_a_reliable_session_the_finding_has_neither(self):
        (low,) = self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))
        self.assertNotIn("ses", low["target"])
        self.assertNotIn("auid", low["target"])

    def test_who_alone_on_a_known_item_does_not_look_the_session_up_again(self):
        self.session()
        self.r.handle(self.rate(self.auth(accepted("ana", ORIGIN, self.fp)))[0], enforce=False, cfg={})
        with mock.patch.object(self.s, "login_session") as look:
            self.rate(self.who())
        look.assert_not_called()


class AuthLogFindingsCarryTheirAccess(unittest.TestCase):

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import sensors
        self.s = sensors
        self.log = os.path.join(self.d, "auth.log")
        open(self.log, "w").write("inicio\n")
        p = mock.patch.object(sensors, "AUTH_LOGS", [self.log])
        p.start()
        self.addCleanup(p.stop)
        q = mock.patch.object(sensors, "_journal_sshd_lines", lambda: None)
        q.start()
        self.addCleanup(q.stop)

    def test_the_finding_from_the_log_carries_the_parsed_access(self):
        self.s.read_auth_log()
        with open(self.log, "a") as f:
            f.write(accepted("ana", ORIGIN, "SHA256:abc") + "\n")
        (f,) = [e for e in self.s.read_auth_log() if e["kind"] == "login_users"]
        self.assertEqual(f["access"]["fingerprint"], "SHA256:abc")
        self.assertEqual(f["item"], f"ana@{ORIGIN}")
        self.assertEqual(f["sev"], "high")  # el sensor no rebaja: lo decide el guardián con la base

    def test_an_unreadable_line_still_makes_a_finding_with_an_empty_access(self):
        self.s.read_auth_log()
        with open(self.log, "a") as f:
            f.write("sshd[9]: Accepted publickey for ana from %s port 5 ssh2: RSA aa:bb\n" % ORIGIN)
        (f,) = [e for e in self.s.read_auth_log() if e["kind"] == "login_users"]
        self.assertEqual(f["access"], {})

    def test_a_line_that_hides_a_second_accepted_inside_the_first_is_not_an_identity(self):
        self.s.read_auth_log()
        forged = ("sshd[1]: Accepted password for bob from 198.51.100.1 port 1 ssh2 sshd[2]: "
                  + accepted("ana", ORIGIN, "SHA256:abc"))
        with open(self.log, "a") as f:
            f.write(forged + "\n")
        (f,) = [e for e in self.s.read_auth_log() if e["kind"] == "login_users"]
        self.assertEqual((f["item"], f["access"]), ("bob@198.51.100.1", {}))

    def test_a_finding_without_access_is_what_who_produces(self):
        self.assertNotIn("access", self.s.login_finding("ana@1.2.3.4"))


if __name__ == "__main__":
    unittest.main()
