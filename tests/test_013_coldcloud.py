"""0.1.3 (A19) · La copia del disco en el proveedor: lo que se crea, lo que cuesta y que siempre se borra."""
import os
import sys
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from arx import config  # noqa: E402
from arx.modules import coldaudit, coldcloud  # noqa: E402
from arx.modules.isolate import IsolateError  # noqa: E402

AID = "a1" * 16
RATE = {"price_hourly": {"gross": "0.0100"}, "price_monthly": {"gross": "6"}}


class Provider:
    """El proveedor, con lo que hay creado y con lo que se quiera que falle: fail[(método, trozo de ruta)] = [errores…]."""

    def __init__(self):
        self.have = {k: {} for k in ("servers", "ssh_keys", "firewalls", "images")}
        self.calls, self.fail, self.n = [], {}, 100
        self.have["servers"][42] = {
            "id": 42, "name": "web1", "status": "running", "primary_disk_size": 40, "labels": {},
            "server_type": {"architecture": "x86", "disk": 40}, "datacenter": {"location": {"name": "fsn1"}}}

    def __call__(self, method, path, body=None):
        path, _, query = path.partition("?")
        q = dict(urllib.parse.parse_qsl(query))
        self.calls.append((method, path, body))
        for (m, part), errs in self.fail.items():
            if m == method and part in path and errs:
                e = errs.pop(0)
                if e == "creado":                            # se creó, pero la respuesta no llegó
                    self.answer(method, path, body, q)
                    e = "timed out"
                if e:
                    raise IsolateError(e)
        return self.answer(method, path, body, q)

    def answer(self, method, path, body, q):
        parts = path.strip("/").split("/")
        act = {"id": 1, "status": "running"}
        if parts[0] == "actions":
            return {"action": {**act, "status": "success"}}
        if parts[0] == "pricing":
            return {"pricing": {"currency": "EUR", "image": {"price_per_gb_month": {"gross": "0.0143"}}}}
        if parts[0] == "server_types":
            return {"server_types": [
                {"name": n, "architecture": a, "disk": d, "prices": [{"location": "fsn1", **RATE, "price_hourly": {"gross": p}}]}
                for n, a, d, p in (("cx11", "x86", 20, "0.005"), ("cx22", "x86", 40, "0.01"), ("cx32", "x86", 80, "0.02"),
                                   ("cax11", "arm", 40, "0.001"))]}
        rows = self.have[parts[0]]
        if len(parts) == 4:
            row = rows[int(parts[1])]
            if parts[3] == "create_image":
                return {"image": self.new("images", {**body, "status": "available", "disk_size": 40, "architecture": "x86"}),
                        "action": act}
            if parts[3] == "enable_rescue":
                row["rescue_enabled"] = True
            if parts[3] == "poweron":
                row["status"] = "running"
            if parts[3] == "set_rules":
                row["rules"] = body["rules"]
            return {"action": act}
        one = {"ssh_keys": "ssh_key"}.get(parts[0], parts[0][:-1])
        if method == "POST":
            extra = {"status": "off", "public_net": {"ipv4": {"ip": "203.0.113.9"}}} if one == "server" else {}
            return {one: self.new(parts[0], {**body, **extra}), "action": act if one == "server" else None}
        if len(parts) == 1:
            _, _, want = q.get("label_selector", "").partition("==")
            return {parts[0]: [r for r in rows.values() if r["labels"].get(coldcloud.LABEL) == want]}
        if int(parts[1]) not in rows:
            raise IsolateError("HTTP 404: not_found")
        if method == "DELETE":
            del rows[int(parts[1])]
            return {"action": act} if one == "server" else {}
        return {one: rows[int(parts[1])]}

    def new(self, many, row):
        self.n += 1
        self.have[many][self.n] = {"id": self.n, **row}
        return self.have[many][self.n]

    def left(self):
        return {k: sorted(v) for k, v in self.have.items() if set(v) - {42}}


class Cloud(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.base, self.api, self.slept, self.said = Path(d.name), Provider(), [], ["", '{"body": "x", "tag": "y"}']
        for p in (mock.patch.object(coldcloud, "_keypair", return_value="ssh-ed25519 AAAA"),
                  mock.patch("arx.modules.coldsource.program", return_value=b"pyz")):
            p.start()
            self.addCleanup(p.stop)

    def ssh(self, keydir, ip, what, body, limit):
        self.entered = (keydir.exists(), ip, what, body)
        return self.said.pop(0) if len(self.said) > 1 else self.said[0]

    def cloud(self):
        return coldcloud.Cloud(self.base, AID, 42, ["198.51.100.7/32"], self.api, self.slept.append, self.ssh)

    def whole(self, verdict="clean"):
        c, err = self.cloud(), None
        try:
            c.take()
            c.look()
        except coldaudit.AuditError as e:
            verdict, err = "failed", str(e)
        return c.done(verdict), err

    def test_the_whole_cycle(self):
        c = self.cloud()
        c.take()
        self.assertEqual(self.api.left(), {"images": [101]})
        self.assertEqual(c.look(), {"body": "x", "tag": "y"})
        self.assertEqual((self.entered[0], self.entered[1], self.entered[3]), (True, "203.0.113.9", b"pyz"))
        self.assertIn("ARX_LANG=es ", self.entered[2])
        made = next(b for m, p, b in self.api.calls if (m, p) == ("POST", "/servers"))
        self.assertEqual((made["start_after_create"], made["server_type"], made["location"]), (False, "cx22", "fsn1"))
        wall = next(b for m, p, b in self.api.calls if (m, p) == ("POST", "/firewalls"))
        self.assertEqual({(r["direction"], r["port"]) for r in wall["rules"]}, {("in", "22"), ("out", "22")})
        self.assertEqual({ip for r in wall["rules"] for ip in r.get("source_ips") or r["destination_ips"]}, {"198.51.100.7/32"})
        order = [p.rsplit("/", 1)[-1] for m, p, _b in self.api.calls if m == "POST"]
        self.assertEqual(order, ["create_image", "ssh_keys", "firewalls", "servers", "enable_rescue", "poweron"])
        self.assertEqual(c.done("clean"), "")
        self.assertEqual((self.api.left(), list(coldaudit.folder(self.base, AID).glob("*"))), ({}, []))
        self.assertIn(42, self.api.have["servers"])

    def test_the_snapshot_is_kept_only_if_there_is_something_in_it(self):
        for verdict, left in (("lies", 1), ("review", 1), ("incomplete", 0), ("failed", 0)):
            self.api = Provider()
            with coldaudit.edit(self.base, AID) as st:
                st.clear()
            text, _err = self.whole(verdict)
            self.assertEqual((sum(map(len, self.api.left().values())), "101" in text), (left, bool(left)), verdict)
            self.assertFalse(coldcloud._journal(self.base, AID).exists())

    def test_one_snapshot_is_kept_for_each_server_and_its_cost_told(self):
        kept = lambda: sorted(self.api.have["images"])  # noqa: E731
        text, _err = self.whole("review")
        first = kept()
        self.assertIn("0.57 EUR", text)
        self.whole("review")
        self.assertEqual((len(kept()), kept() == first), (1, False))     # el nuevo sustituye al anterior
        second = kept()
        text, _err = self.whole("clean")
        self.assertEqual(kept(), second)
        self.assertIn(str(second[0]), text)                              # sigue guardado, y se dice lo que cuesta
        self.assertIn("0.57 EUR", text)
        self.whole("lies")
        third = kept()
        self.whole("review")
        self.assertEqual(kept(), third)                                  # el de entonces no lo sustituye uno que ya no lo muestra
        self.api.have["images"].clear()
        self.assertEqual(self.whole("clean")[0], "")
        self.assertNotIn("image", coldaudit.load(self.base, AID))

    def test_a_snapshot_the_owner_protects_stays(self):
        self.whole("review")
        [n] = self.api.have["images"]
        self.api.have["images"][n]["protection"] = {"delete": True}
        text, _err = self.whole("review")
        self.assertEqual((n in self.api.have["images"], len(self.api.have["images"]), str(n) in text), (True, 2, True))

    def test_whatever_fails_nothing_is_left(self):
        whole = Provider()
        self.api = whole
        self.whole()
        steps = [(m, p) for m, p, _b in whole.calls if m == "POST"]
        self.assertEqual(len(steps), 6)
        for m, p in steps:
            for e in ("HTTP 403: resource_limit_exceeded", "HTTP 500: boom", "timed out", "creado"):
                with self.subTest(step=p, error=e):
                    self.api, self.said = Provider(), ["{}"]
                    self.api.fail = {(m, p): [e]}
                    _text, err = self.whole()
                    self.assertTrue(err)
                    self.assertEqual(self.api.left(), {})
                    j = coldcloud._journal(self.base, AID)
                    if j.exists():                          # sin respuesta: se vigila un rato lo que pudiera aparecer
                        self.assertFalse(e.startswith("HTTP 4"))
                        self.api.new("images", {"labels": {coldcloud.LABEL: config.read_json(j, {})["run"]}})
                        with self.assertRaises(coldaudit.AuditError):
                            self.cloud().take()
                        self.assertEqual(self.api.left(), {})
                        config.write_json(j, {**config.read_json(j, {}), "asked": time.time() - 1000})
                        coldcloud.collect(self.base, self.api, self.slept.append)
                    self.assertFalse(j.exists())

    def test_the_provider_asks_to_wait(self):
        self.api.fail = {("POST", "/firewalls"): ["HTTP 429: rate_limit_exceeded"] * 2, ("GET", "/images"): ["HTTP 502: x"]}
        self.assertEqual(self.whole(), ("", None))
        self.assertEqual(len(self.api.left()), 0)
        self.assertIn(20.0, self.slept)

    def test_without_room_the_next_size(self):
        real = self.api.answer

        def answer(method, path, body, q):
            if (method, path) == ("POST", "/servers") and body["server_type"] == "cx22":
                raise IsolateError("HTTP 412: resource_unavailable")
            return real(method, path, body, q)
        self.api.answer = answer
        self.assertEqual(self.whole(), ("", None))
        self.assertEqual([b["server_type"] for m, p, b in self.api.calls if (m, p) == ("POST", "/servers")], ["cx22", "cx32"])

    def test_what_could_not_be_deleted_is_tried_again(self):
        self.api.fail = {("DELETE", "/firewalls"): ["HTTP 503: x"] * 50}
        text, _err = self.whole()
        self.assertIn("firewall", text)
        self.assertEqual(list(self.api.left()), ["firewalls"])
        self.assertEqual(coldcloud.collect(self.base, self.api), [(AID, [])])      # aún no hace falta decirlo
        j = coldcloud._journal(self.base, AID)
        config.write_json(j, {**config.read_json(j, {}), "at": time.time() - 7200})
        [(_aid, left)] = coldcloud.collect(self.base, self.api)
        self.assertEqual(len(left), 1)
        self.api.fail = {}
        self.assertEqual(coldcloud.collect(self.base, self.api), [(AID, [])])
        self.assertEqual((self.api.left(), coldcloud.collect(self.base, self.api)), ({}, []))

    def test_cut_halfway_it_is_collected_and_a_running_one_is_not(self):
        c = self.cloud()
        c.take()
        import threading
        ready, go = threading.Event(), threading.Event()

        def running():
            with config.locked(f"audit-run-{AID[:32]}", timeout=1, where=self.base):
                ready.set()
                go.wait(10)
        t = threading.Thread(target=running)
        t.start()
        ready.wait(10)
        self.assertEqual(coldcloud.collect(self.base, self.api), [])
        go.set()
        t.join()
        self.assertTrue(self.api.left())
        self.api.have["ssh_keys"][7] = {"id": 7, "labels": {"arx-audit": "de-otro"}}     # lo que no es suyo no se toca
        coldcloud.collect(self.base, self.api)
        self.assertEqual(self.api.left(), {"ssh_keys": [7]})

    def test_the_disk_that_started_does_not_count(self):
        self.said = ["arx:not-rescue"]
        text, err = self.whole()
        self.assertTrue(err)
        self.assertEqual(self.api.left(), {})

    def test_it_is_not_started_without_the_rescue(self):
        with mock.patch.object(self.api, "answer", side_effect=lambda m, p, b, q, real=self.api.answer:
                               {"action": {"id": 1}} if p.endswith("enable_rescue") else real(m, p, b, q)):
            _text, err = self.whole()
        self.assertTrue(err)
        self.assertFalse([p for _m, p, _b in self.api.calls if p.endswith("poweron")])

    def test_a_rescue_without_python(self):
        self.said = ["arx:no-python", "arx:ready", '{"body": "x", "tag": "y"}']
        rules = []
        real = self.api.answer
        self.api.answer = lambda m, p, b, q: (rules.append(len(b["rules"])) if p.endswith("set_rules") else None) or real(m, p, b, q)
        self.assertEqual(self.whole(), ("", None))
        self.assertEqual(rules, [6, 2])                       # la salida se abre y se vuelve a cerrar

    def test_nobody_answers(self):
        self.said = [""]
        _text, err = self.whole()
        self.assertIn("SSH", err)
        self.assertEqual(self.api.left(), {})

    def test_the_price_is_told_without_creating_anything(self):
        text = coldcloud.estimate(self.base, 42, request=self.api)
        # el más caro de los que se intentan (cx32), las horas que puede durar y un día de snapshot
        most = 0.02 * coldcloud.HOURS + 0.0143 * 40 / 30 + 0.01
        self.assertGreaterEqual(coldcloud.HOURS * 3600, coldcloud.READ_S)
        for told in (f"{most:.2f} EUR", "cx32", "0.57 EUR"):
            self.assertIn(told, text)
        self.assertGreater(len(coldcloud.estimate(self.base, 42, True, True, request=self.api).split("\n")), len(text.split("\n")))
        self.assertFalse([m for m, _p, _b in self.api.calls if m != "GET"])
        self.api.have["servers"][42]["primary_disk_size"] = 900
        with self.assertRaises(coldaudit.AuditError):
            coldcloud.estimate(self.base, 42, request=self.api)

    def test_the_restart(self):
        coldcloud.restart(self.base, 42, request=self.api)
        coldcloud.restart(self.base, 42, hard=True, request=self.api)
        self.assertEqual([p.rsplit("/", 1)[-1] for m, p, _b in self.api.calls if m == "POST"], ["reboot", "reset"])

    def test_without_a_token_nothing_is_asked(self):
        with self.assertRaises(coldaudit.AuditError):
            coldcloud.Cloud(self.base, AID, 42, [])


if __name__ == "__main__":
    unittest.main()
