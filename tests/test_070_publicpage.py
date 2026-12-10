"""D1: lo que Arx hizo en un servidor, en público. Solo números y vocabulario fijo (ni una IP, cuenta o ruta); el JSON
de otro servidor (el señuelo, que puede estar en manos de un atacante) se valida entero antes de pintarlo; y la página
no lleva JavaScript, ni style= sueltos, y su CSP firma exactamente su CSS."""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import copy  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import publicpage  # noqa: E402

NOW = datetime(2026, 12, 9, 17, 42, tzinfo=timezone.utc)
EVENTS = [
    {"at": "2026-12-08T03:00:00+00:00", "kind": "incident", "new": True, "sev": "high", "finding_kind": "auth_bruteforce",
     "detail": "203.0.113.7 tried 40 passwords for root", "revert": {"tool": "nft", "ip": "203.0.113.7"}},
    {"at": "2026-12-08T03:05:00+00:00", "kind": "incident", "new": True, "sev": "high", "finding_kind": "auth_bruteforce",
     "detail": "203.0.113.7 again", "revert": {"tool": "nft", "ip": "203.0.113.7"}},
    {"at": "2026-12-09T09:00:00+00:00", "kind": "incident", "new": True, "sev": "crit", "finding_kind": "intrusion",
     "detail": "intrusion confirmed on account contabilidad from 198.51.100.9", "revert": {"tool": "nft",
                                                                                         "ip": "198.51.100.9"}},
    {"at": "2026-12-09T09:00:01+00:00", "kind": "identity_contained", "sev": "crit",
     "detail": "intrusion confirmed on account contabilidad"},
    {"at": "2026-12-09T09:01:00+00:00", "kind": "incident", "new": True, "sev": "low", "finding_kind": "executables",
     "detail": "new in executables: /tmp/.x/<script>"},
    {"at": "2026-12-09T09:02:00+00:00", "kind": "incident", "new": False, "sev": "high", "finding_kind": "executables",
     "detail": "already known"},
    {"at": "2026-10-01T00:00:00+00:00", "kind": "incident", "new": True, "sev": "crit", "finding_kind": "intrusion",
     "detail": "fuera de la ventana"},
]


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        old = os.environ.get("ARX_STATE_DIR")
        os.environ["ARX_STATE_DIR"] = self.d
        self.addCleanup(lambda: os.environ.__setitem__("ARX_STATE_DIR", old) if old is not None
                        else os.environ.pop("ARX_STATE_DIR", None))
        with open(os.path.join(self.d, "incidents.jsonl"), "w") as f:
            for e in EVENTS:
                f.write(json.dumps(e) + "\n")

    def summary(self):
        return publicpage.summary(30, now=NOW)


class Summary(Base):
    def test_counts_by_day_and_severity(self):
        s = self.summary()
        self.assertEqual(s["schema"], "arx.public/1")
        self.assertEqual(s["totals"], {"incidents": 4, "high": 2, "crit": 1, "blocked_sources": 2,
                                       "accounts_contained": 1, "automatic_actions": 3})
        self.assertEqual([r["date"] for r in s["per_day"]], ["2026-12-08", "2026-12-09"])
        self.assertEqual(s["per_day"][1]["contained"], 1)
        self.assertEqual(s["sev"], {"low": 1, "med": 0, "high": 2, "crit": 1})
        self.assertEqual(s["generated"], "2026-12-09T17:00Z")   # la hora, no el segundo

    def test_nothing_an_attacker_or_the_host_wrote_leaves(self):
        text = json.dumps(self.summary())
        for leak in ("203.0.113.7", "198.51.100.9", "contabilidad", "/tmp", "<script>", "root"):
            self.assertNotIn(leak, text)

    def test_the_longest_window_still_validates(self):
        from datetime import timedelta
        with open(os.path.join(self.d, "incidents.jsonl"), "a") as f:
            for i in range(0, 420, 7):
                t = (NOW - timedelta(days=i)).isoformat()
                f.write(json.dumps({"at": t, "kind": "incident", "new": True, "sev": "low"}) + "\n")
        s = publicpage.summary(publicpage.MAX_DAYS, now=NOW)
        self.assertLessEqual(len(s["per_day"]), publicpage.MAX_DAYS)
        self.assertLessEqual(s["days"], publicpage.MAX_DAYS)
        publicpage.validate(s)

    def test_arx_own_notices_are_not_attacks(self):
        """Señuelo, 10-dic: la página contaba como ataques la entrada diaria del recolector (una llave que la base ya
        confía), la vigilancia ampliada y las actualizaciones en comprobación."""
        before = self.summary()["totals"]["incidents"]
        with open(os.path.join(self.d, "incidents.jsonl"), "a") as f:
            for fk, sev in (("login_known", "low"), ("integrity_watch_added", "med"), ("update_check", "med")):
                f.write(json.dumps({"at": "2026-12-09T10:00:00+00:00", "kind": "incident", "new": True, "sev": sev,
                                    "finding_kind": fk}) + "\n")
        s = self.summary()
        self.assertEqual(s["totals"]["incidents"], before)
        self.assertNotIn("login_known", s["kinds"])
        self.assertNotIn("T1078", s["techniques"])   # la entrada legítima no es «Valid Accounts» abusadas
        # una actualización que no se pudo verificar sí cuenta: es una alerta que pide a alguien
        with open(os.path.join(self.d, "incidents.jsonl"), "a") as f:
            f.write(json.dumps({"at": "2026-12-09T11:00:00+00:00", "kind": "incident", "new": True, "sev": "crit",
                                "finding_kind": "update_check"}) + "\n")
        self.assertEqual(self.summary()["totals"]["incidents"], before + 1)

    def test_techniques_only_when_a_finding_proves_them(self):
        from arx.modules import attack
        s = self.summary()
        for tid in s["techniques"]:
            self.assertRegex(tid, r"^T\d{4}(\.\d{3})?$")
            self.assertIn(tid, attack.NAMES)
        self.assertNotIn("executables", [t for t in s["techniques"]])   # un ejecutable nuevo no dice qué técnica es


class Validation(Base):
    def test_its_own_summary_passes(self):
        s = self.summary()
        self.assertEqual(publicpage.validate(s)["totals"], s["totals"])

    def test_anything_out_of_the_schema_is_refused_whole(self):
        good = self.summary()
        good["techniques"] = {"T1110.001": 2}
        bad = []
        for path, value in ((("schema",), "arx.public/2"), (("version",), "<b>1</b>"), (("generated",), "ayer"),
                            (("days",), -1), (("days",), True), (("totals", "incidents"), "4"),
                            (("totals", "incidents"), -1), (("totals", "incidents"), 10 ** 9),
                            (("totals", "high"), True), (("sev", "evil"), 1),
                            (("techniques", "<script>alert(1)</script>"), 1), (("techniques", "T1110.001"), 1.5),
                            (("kinds", "Auth Brute"), 1), (("per_day",), [{"date": "2026-13-40"}]),
                            (("per_day",), [{"date": "2026-12-08"}, {"date": "2026-12-08"}]),
                            (("per_day",), "x"), (("per_day",), [{"date": "2026-12-08", "incidents": "<img>"}])):
            obj = copy.deepcopy(good)
            node = obj
            for k in path[:-1]:
                node = node[k]
            node[path[-1]] = value
            try:
                publicpage.validate(obj)
            except ValueError:
                continue
            bad.append(path)
        self.assertEqual(bad, [])

    def test_unknown_fields_are_dropped_not_drawn(self):
        obj = self.summary()
        obj["note"] = "<script>alert(1)</script>"
        obj["totals"]["extra"] = 5
        out = publicpage.validate(obj)
        self.assertNotIn("note", out)
        self.assertNotIn("extra", out["totals"])


class Page(Base):
    def page(self, title=""):
        return publicpage.render(publicpage.validate(self.summary()), title)

    def test_no_script_no_inline_style_and_the_csp_signs_its_css(self):
        page = self.page()
        self.assertNotIn("<script", page.lower())
        self.assertIsNone(re.search(r"\sstyle\s*=", page, re.I))
        self.assertNotRegex(page, r"\son[a-z]+\s*=")
        css = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
        self.assertIn("default-src &#x27;none&#x27;", csp)
        self.assertIn(f"sha256-{digest}", csp)
        for w in re.findall(r"class='bar (w\d+)'", page):   # cada ancho de barra tiene su clase en el CSS firmado
            self.assertIn(f".{w}{{", css)

    def test_numbers_and_names_are_there(self):
        page = self.page("HTV-FS01 · señuelo")
        self.assertIn("HTV-FS01 · señuelo", page)
        self.assertIn("orígenes atacantes bloqueados", page)
        self.assertIn("2026-12-09", page)

    def test_the_title_is_escaped_too(self):
        page = self.page('<img src=x onerror="alert(1)">')
        self.assertNotIn("<img", page)
        self.assertIn("&lt;img", page)


class Cli(Base):
    def test_from_another_server_bad_input_writes_nothing(self):
        src = os.path.join(self.d, "recibido.json")
        out = os.path.join(self.d, "index.html")
        obj = self.summary()
        obj["techniques"] = {"<script>": 1}
        with open(src, "w") as f:
            json.dump(obj, f)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = publicpage.run_cli(30, out, src, "")
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(out))
        self.assertIn("No publicado", buf.getvalue())
        with open(src, "w") as f:
            f.write("{no es json")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(publicpage.run_cli(30, out, src, ""), 1)

    def test_from_another_server_good_input_is_drawn(self):
        src = os.path.join(self.d, "recibido.json")
        out = os.path.join(self.d, "index.html")
        with open(src, "w") as f:
            json.dump(self.summary(), f)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(publicpage.run_cli(30, out, src, "Señuelo"), 0)
        with open(out) as f:
            self.assertIn("Señuelo", f.read())
        self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o644")

    def test_arx_metrics_public_is_wired(self):
        from arx import cli
        args = cli.build_parser().parse_args(["metrics", "--public", "--days", "30"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.cmd_metrics(args)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["schema"], "arx.public/1")


if __name__ == "__main__":
    unittest.main()
