"""0.1.3 · Where a person logs in from, by any service, never goes out in clear with `ai.anonymize`: one function decides
it for the model and for the channels, every finding of an access tells it, and what is not known yet is hidden."""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

from arx import config, engine, kinds, memo  # noqa: E402
from arx.ai import privacy  # noqa: E402
from arx.modules import authsvc, guard, profile, response, sensors, trust, users  # noqa: E402

ANON = {"ai": {"anonymize": True}}
HERE, NET, OTHER = "203.0.113.7", "203.0.113.0/24", "198.51.100.77"


class Base(unittest.TestCase):
    """What is read from the host is empty, and each test says what is not."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.journal, self.recent = {}, []
        self.has_journal = True
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}),
                  mock.patch.object(privacy, "_origins", memo.Memo(600.0, retry=0.0)),
                  mock.patch.object(privacy, "_recent", memo.Memo(0.0, retry=0.0)),
                  mock.patch.object(privacy, "_warming", None),
                  mock.patch.object(privacy, "_country", return_value=""),
                  mock.patch.object(privacy, "_own_ips", return_value={"192.0.2.1"}),
                  mock.patch.object(users, "journal_logins", lambda *a: self.journal),
                  mock.patch.object(users, "wtmp_logins", lambda *a: {}),
                  mock.patch.object(sensors, "journald", lambda: self.has_journal),
                  mock.patch.object(sensors, "accepted_logins", lambda *a, **k: self.recent)):
            p.start()
            self.addCleanup(p.stop)
        privacy._seen.clear()
        self.addCleanup(privacy._seen.clear)

    def said(self, text):
        """(to the channels, to the model)."""
        return privacy.for_channel(text, ANON), privacy.Anonymizer(True).text(text)

    def hidden(self, what, text=None):
        for out in self.said(text or f"visto {what}."):
            self.assertNotIn(what, out)

    def clear(self, what):
        for out in self.said(f"visto {what}."):
            self.assertIn(what, out)


class AnyService(Base):
    def test_the_networks_each_account_logged_in_from(self):
        config.write_json(authsvc._origins_path(), {"imap|ana@example.com": {NET: 1, "2001:db8:7::/64": 1},
                                                    "@smb_ok": {"192.0.2.0/24": 1}, "@meta": {"198.51.100.0/24": 1}})
        for what in (NET, HERE, "203.0.113.0/25", "2001:db8:7::9", "2001:db8:7::/64", "192.0.2.44"):
            self.hidden(what)
        self.clear(OTHER)
        self.clear("0.0.0.0/0")

    def test_a_single_address_hides_the_network_it_is_in(self):
        privacy.note_login(f"ana@{HERE}")
        self.hidden(HERE)
        self.hidden(NET)
        self.clear("198.51.100.0/24")

    def test_the_address_of_the_server_is_nobodys(self):
        config.write_json(authsvc._origins_path(), {"imap|ana": {"192.0.2.0/24": 1}})
        self.assertIn("192.0.2.1", privacy.for_channel("escucha en 192.0.2.1", ANON))

    def test_the_model_answer_is_put_back(self):
        privacy.note_login(f"imap|ana@example.com@{NET}")
        an = privacy.Anonymizer(True)
        out = an.text(f"ana desde {NET}")
        self.assertNotIn("203.0.113", out)
        self.assertEqual(an.restore(out), f"ana desde {NET}")


class NotKnown(Base):
    def test_a_journal_that_does_not_answer_hides_every_public_address_and_is_asked_again(self):
        self.journal = None
        self.hidden(HERE)
        self.hidden(OTHER)
        self.clear("0.0.0.0/0")
        self.journal = {"ana": [{"t": 1.0, "origin": HERE}]}
        self.hidden(HERE)
        self.clear(OTHER)

    def test_the_logins_of_the_last_minutes_too(self):
        with mock.patch.object(sensors, "accepted_logins", side_effect=OSError("timeout")):
            self.hidden(OTHER)
        self.clear(OTHER)

    def test_a_server_without_a_journal_is_known(self):
        self.journal, self.has_journal = None, False
        self.clear(OTHER)

    def test_read_when_the_guardian_starts_and_nobody_waits(self):
        go = threading.Event()
        self.addCleanup(go.set)

        def slow(*a):
            go.wait(20)
            return {"ana": [{"t": 1.0, "origin": HERE}]}
        with mock.patch.object(users, "journal_logins", slow):
            privacy.warm({})
            self.assertIsNone(privacy._warming)      # without anonymize nobody needs them
            privacy.warm(ANON)
            self.assertIsNone(privacy.login_origins())
            self.hidden(OTHER)                       # meanwhile, as unknown
            go.set()
            privacy._warming.join(20)
            self.hidden(HERE)
            self.clear(OTHER)

    def test_the_guardian_does_it(self):
        with open(guard.__file__, encoding="utf-8") as f:
            run = next(n for n in ast.parse(f.read()).body if isinstance(n, ast.FunctionDef) and n.name == "run")
        self.assertIn("privacy.warm", {ast.unparse(n.func) for n in ast.walk(run) if isinstance(n, ast.Call)})


# they carry an account and an address, or a login in their name, and the address is not where a person logged in from:
# who only tried, or where a program connects to
NOT_AN_ACCESS = {"auth_bruteforce", "incident", "attack_tool", "webshell_invoked", "egress_volume", "imds_access",
                 "c2_command", "beacon", "c2_contact", "data_out"}


def _access_like():
    """{kind: where} of every finding made in the code that looks like an access."""
    out = {}
    for root, _, files in os.walk(os.path.join(SRC, "arx")):
        for name in (n for n in files if n.endswith(".py")):
            with open(os.path.join(root, name), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for n in (n for n in ast.walk(tree) if isinstance(n, ast.Dict)):
                d = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
                if "kind" not in d or not ({"target", "set"} & set(d)):
                    continue
                found = {c.value for c in ast.walk(d["kind"]) if isinstance(c, ast.Constant)} & set(kinds.FINDING_KINDS)
                keys = {k.value for x in ast.walk(d.get("target", ast.Constant(0))) if isinstance(x, ast.Dict)
                        for k in x.keys if isinstance(k, ast.Constant)}
                of_set = d["set"].value if isinstance(d.get("set"), ast.Constant) else ""
                who_and_where = keys & {"user", "account"} and keys & {"ip", "ips", "origin", "net"}
                for kind in found:
                    if "login" in kind or "login" in str(of_set) or who_and_where:
                        out.setdefault(kind, f"{name}:{n.lineno}")
    return out


class EveryAccessGoesThroughIt(Base):
    def test_every_kind_that_looks_like_an_access_carries_the_tag(self):
        seen = _access_like()
        self.assertLessEqual({"login_users", "login_known", "service_login_new", "credential_guessed"}, set(seen))
        missing = {k: at for k, at in seen.items() if k not in kinds.tagged("login") and k not in NOT_AN_ACCESS}
        self.assertEqual(missing, {}, "a finding of an access: tag it «login» in kinds.py, or say here why it is not one")

    def test_whatever_its_kind_its_origin_is_hidden_from_the_moment_it_is_seen(self):
        for kind in sorted(kinds.tagged("login")):
            for f in ({"item": f"imap|ana@example.com@{NET}", "target": {}},
                      {"item": "ana", "target": {"user": "ana", "ip": HERE}},
                      {"item": "ana", "target": {"user": "ana", "origin": HERE, "net": NET}}):
                with self.subTest(kind=kind, f=f):
                    privacy._seen.clear()
                    privacy.note_finding({"kind": kind, **f})
                    self.hidden(HERE)
                    self.hidden(NET)

    def test_the_guardian_tells_it_before_deciding_anything(self):
        f = {"kind": "service_login_new", "sev": "med", "set": "service_logins", "item": f"imap|ana@example.com@{NET}",
             "detail": "x", "target": {}}
        with mock.patch.object(response.decide, "_handle", side_effect=lambda *a: self.said(f"desde {HERE}")):
            for out in response.decide.handle(f):
                self.assertNotIn("203.0.113", out)

    def test_what_the_guardian_asks_the_model(self):
        f = {"kind": "service_login_new", "sev": "med", "set": "service_logins", "item": f"imap|ana@example.com@{NET}",
             "detail": f"ana entra desde {HERE}", "why": "", "target": {}}
        for anon in (privacy.Anonymizer(True), privacy.Anonymizer(False)):
            with mock.patch.object(guard, "build_dossier", return_value={"new_findings": [{"detail": f["detail"]}]}):
                out = guard._request_for_model([(f, {})], {}, "?", "n", anon)
            self.assertEqual(HERE in out, not anon.enabled)

    def test_who_only_tried_is_not_a_person(self):
        privacy.note_finding({"kind": "auth_bruteforce", "item": OTHER, "target": {"user": "ana", "ip": OTHER}})
        self.clear(OTHER)

    def test_what_the_guardian_already_had_written_down(self):
        with mock.patch.object(response, "load_findings", return_value={
                "a": {"kind": "service_login_new", "item": f"imap|ana@{NET}"}, "b": {"kind": "port_scan", "ip": OTHER}}):
            self.hidden(HERE)
            self.clear(OTHER)


class TheQuestionsOfTheProfiles(Base):
    DEST, FREE = f"tcp|{NET}|443", "tcp|198.51.100.0/24|443"

    def test_the_destinations_go_through_the_anonymizer(self):
        privacy.note_login(f"imap|ana@{HERE}")
        sent = []

        class Eng:
            def __init__(self, cfg):
                pass

            def providers_in_order(self):
                return ["x"]

            def ask(self, messages, system=None):
                sent.append(messages[0]["content"])
                data = json.loads(next(x for x in sent[0].splitlines() if x.startswith("{")))
                return "DOCCHECK: " + json.dumps([{"dest": o["dest"], "verdict": "suspicious", "reason": o["dest"]}
                                                  for o in data["observed"]]), "x"
        with mock.patch.object(engine, "Engine", Eng), mock.patch.object(guard, "_budget_left", return_value=5), \
                mock.patch.object(guard, "_spend_budget"), \
                mock.patch.object(profile, "_package_docs", return_value=f"see {HERE}"):
            got = profile._doc_ask({"dest": {self.DEST: {"n": 3}, self.FREE: {"n": 1}}, "package": "app",
                                    "unit": "app.service"}, ANON)
        self.assertNotIn("203.0.113", sent[0])
        self.assertIn("198.51.100.0/24", sent[0])
        self.assertEqual(set(got), {self.DEST, self.FREE})      # the answer, of the real destinations
        self.assertEqual(got[self.DEST], ("suspicious", self.DEST))

    def test_the_review_of_a_package_too(self):
        privacy.note_login(f"imap|ana@{HERE}")
        sent = []

        def ask(messages, system=None):
            sent.append(json.dumps(messages))
            return 'FINAL: {"concerns": []}', "x"
        with mock.patch.object(trust, "package_facts", return_value={"package": "app", "version": "1", "arch": "amd64",
                                                                     "source": "app", "source_version": "1"}):
            trust.investigate("app", f"connects to {HERE}", ANON, ask=ask)
        self.assertTrue(sent)
        self.assertNotIn(HERE, "".join(sent))


if __name__ == "__main__":
    unittest.main()
