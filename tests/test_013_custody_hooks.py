"""0.1.3: files in custody, through the gate and the commands as they are: with nothing in custody `protect off`, `gate off`,
removing Arx and going back a version ask for what they always did; with something in custody, also for two signatures."""
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import _fakeproc
from _cuentas_fake import AKEY, CLI, KEY, _Gate
from test_013_custody import FakeBook, FakeBus

from arx import accounts, config
from arx.modules import config_cli, custody, gate_cli, selfprotect
from arx.modules import upgrade_permit as up

SES = {CLI: (1001, 1), 5101: (1002, 2), 5102: (1003, 3)}


class _Custody(_Gate):
    def setUp(self):
        super().setUp()
        run = os.path.join(self.tmp, "run")
        os.makedirs(run)
        self.folder = os.path.join(self.tmp, "motor")
        os.makedirs(self.folder)
        for p in (mock.patch.dict(custody._known, at=float("-inf"), roots=[], own=None),
                  mock.patch.object(selfprotect, "SOCK", os.path.join(run, "gate.sock")),
                  mock.patch.object(selfprotect, "_session_of", lambda pid, *_a: SES.get(pid)),
                  mock.patch.object(custody, "_refused", lambda _p: None),
                  mock.patch.object(custody.Desk, "_run", lambda _self: None)):
            p.start()
            self.addCleanup(p.stop)
        config.save_config({**config.load_config_disk(), "gate": {"mode": "prevent"}})

    def start(self):
        super().start()
        self.book = FakeBook()
        self.k.desk = custody.Desk(self.k, make_book=lambda _k: self.book, bus=FakeBus())
        self.k.desk.look()
        return self.k

    def close_it(self):
        """A folder in custody, and three days later."""
        st = os.stat(self.folder)
        with self.k.desk.lock:
            self.k.desk.st()["roots"] = [{"id": 1, "path": self.folder, "dev": st.st_dev, "ino": st.st_ino, "dir": True,
                                          "roles": ["subadmin"], "accounts": [], "by": "ana", "at": list(self.k._seen_now())}]
        self.now += custody.MATURE_S + 60

    def off(self, who="ana", key=AKEY):
        """`arx protect off`, as the command does it."""
        self.assertIsNotNone(creds := self.login(who, key, "configure", "protect off", creds=True))
        r = self.ask({"op": "unlock", "minutes": 10, **creds.gate})
        if not r.get("ok"):
            return r
        cfg = config.load_config_disk()
        cfg.setdefault("protect", {})["enabled"] = False
        ok, why = config_cli.official_save(cfg, "protect off", asked=True)
        return {"ok": ok, "why": why}

    def gate_off(self, who="ana", key=AKEY):
        self.assertIsNotNone(self.login(who, key, "configure", "gate off", creds=True))
        return gate_cli._off_waits()

    def permit(self, what="remove", to=None, who="ana", key=AKEY):
        act = "authorize-upgrade --remove" if what == "remove" else f"authorize-upgrade --to {to}"
        self.assertIsNotNone(creds := self.login(who, key, "configure", act, creds=True))
        return up.issue(what, to, creds)

    def two_sign(self, kind):
        """The superadmin and a custodian, each from a session of their own."""
        r = [x for x in self.k.desk.st()["reqs"] if x["kind"] == kind and x["state"] == "waiting"][-1]
        for who, key, pid in (("mperez", KEY, 5101), ("luis", self.lkey, 5102)):
            with mock.patch.object(self, "pid", pid):
                creds = self.login(who, key, "accounts", custody.sign_action(r["id"], r["sha"], True), creds=True)
                self.assertIsNotNone(creds, who)
                got = self.ask({"op": "custody_sign", "id": r["id"], "yes": True, "sha": r["sha"], **creds.gate})
            self.assertTrue(got.get("ok"), got)
        return r

    def on(self):
        d = config.load_config_disk()
        return d["protect"].get("enabled") is not False, d["gate"]["mode"], \
            self.k.files["config"]["protect"].get("enabled") is not False, self.k.files["config"]["gate"]["mode"]


@_fakeproc.isolated
class SinCustodia(_Custody):
    def test_protect_off(self):
        self.start()
        self.assertTrue(self.off()["ok"])
        self.assertEqual(self.on(), (False, "prevent", False, "prevent"))
        self.assertTrue(self.k.off_vouched())

    def test_gate_off(self):
        self.start()
        self.assertEqual(self.gate_off(), "")
        self.assertEqual(self.on(), (True, "off", True, "off"))

    def test_quitar_y_bajar(self):
        self.start()
        self.assertTrue(self.permit()[0])
        self.assertTrue(self.permit("downgrade", "0.1.0")[0])

    def test_ni_estado_ni_avisos_nuevos(self):
        self.start()
        self.off()
        self.k.desk.tick()
        self.assertFalse({"roots", "reqs", "rooms", "readers"} & set(self.k.auth.get("custody") or {}))
        self.assertEqual([a for a in self.events() if a.startswith("custody_")], [])
        self.assertEqual(self.book.log, [])
        self.assertIsNone(self.k.desk._thread)


@_fakeproc.isolated
class ConCustodia(_Custody):
    def setUp(self):
        super().setUp()
        from _cuentas_fake import LKEY
        self.lkey = LKEY
        with contextlib.redirect_stdout(io.StringIO()):
            accounts.set_custodian("mperez", "luis", True)
        self.start()
        self.close_it()

    def test_protect_off_espera_a_dos_firmas(self):
        r = self.off()
        self.assertEqual((r["ok"], r["why"]), (False, "custody"))
        self.assertIn(r["id"], custody.hold_text(r))
        self.assertEqual(self.k.unlocked_until, 0.0)                # nothing was opened meanwhile
        self.assertEqual(self.on(), (True, "prevent", True, "prevent"))
        again = self.off()
        self.assertEqual(again["id"], r["id"])                      # the same request, not one more
        self.two_sign("protect-off")
        self.assertTrue(self.off()["ok"])
        self.assertEqual(self.on(), (False, "prevent", False, "prevent"))
        self.assertTrue(self.k.desk.active())                       # and the files stay closed

    def test_escrito_sin_pasar_por_la_ventana(self):
        """The same configuration, announced without opening the window first: it is not taken either."""
        self.login("ana", AKEY, "configure", "protect off", creds=True)
        cfg = config.load_config_disk()
        cfg.setdefault("protect", {})["enabled"] = False
        ok, why = config_cli.official_save(cfg, "protect off", asked=True)
        self.assertFalse(ok)
        self.assertIn("arx custody approve", why)
        self.assertEqual(self.on()[2:], (True, "prevent"))

    def test_gate_off(self):
        why = self.gate_off()
        self.assertIn("arx custody approve", why)
        self.assertEqual(self.on(), (True, "prevent", True, "prevent"))
        self.two_sign("gate-off")
        self.assertEqual(self.gate_off(), "")
        self.assertEqual(self.on(), (True, "off", True, "off"))
        with contextlib.redirect_stdout(io.StringIO()):
            self.login("ana", AKEY, "configure", "gate on", creds=True)
            gate_cli._set(mode="prevent")
        self.assertIn("arx custody approve", self.gate_off())       # what was signed served once

    def test_quitar_y_bajar(self):
        for what, to, kind in (("remove", None, "uninstall"), ("downgrade", "0.1.0", "downgrade")):
            with self.subTest(what):
                ok, why = self.permit(what, to)
                self.assertFalse(ok)
                self.assertIn("arx custody approve", why)
                self.assertNotIn(what, {k for k, v in self.k.permits.items() if v})
                self.two_sign(kind)
                self.assertTrue(self.permit(what, to)[0])
                self.assertFalse(self.permit(what, to)[0])          # once

    def test_bajar_a_otra_version_no_es_lo_firmado(self):
        self.permit("downgrade", "0.1.0")
        self.two_sign("downgrade")
        self.assertFalse(self.permit("downgrade", "0.0.9")[0])

    def test_lo_demas_de_la_configuracion_sigue_igual(self):
        self.login("ana", AKEY, "configure", "gate set", creds=True)
        with mock.patch.object(custody.Desk, "need", side_effect=AssertionError):
            self.k._custody_off(self.k.files["config"], {**self.k.files["config"], "lang": "en"}, None, CLI)

    def test_el_estado_guardado(self):
        body = self.k._auth_body()
        self.assertEqual([r["path"] for r in custody.from_disk(body["custody"], True)["roots"]], [self.folder])


@_fakeproc.isolated
class Custodio(_Custody):
    def test_solo_el_superadmin(self):
        self.start()
        self.login("ana", AKEY, "accounts", "account custodian")
        self.assertFalse(accounts.set_custodian("ana", "luis", True)[0])
        self.assertFalse(accounts.set_custodian("mperez", "mperez", True)[0])
        self.assertFalse(accounts.set_custodian("mperez", "nadie", True)[0])

    def test_el_gate_lo_adopta_solo_del_superadmin(self):
        self.start()
        self.login("ana", AKEY, "accounts", "account custodian")
        d = accounts.load()
        d["accounts"]["luis"]["custodian"] = True
        with contextlib.suppress(accounts.BaseRefused):
            accounts._save(d)
        self.assertFalse(self.k.accts["accounts"]["luis"].get("custodian"))

    def test_la_marca_y_quitarla(self):
        self.start()
        self.login("mperez", KEY, "accounts", "account custodian")
        ok, msg = accounts.set_custodian("mperez", "luis", True)
        self.assertTrue(ok, msg)
        self.assertTrue(self.k.accts["accounts"]["luis"]["custodian"])
        self.assertIn("account_custodian", self.records)
        self.assertEqual(self.k.accts["accounts"]["luis"]["role"], "subadmin")
        self.login("mperez", KEY, "accounts", "account custodian")
        self.assertTrue(accounts.set_custodian("mperez", "luis", False)[0])
        self.assertNotIn("custodian", accounts.load()["accounts"]["luis"])
        self.assertFalse(self.k.accts["accounts"]["luis"].get("custodian"))


if __name__ == "__main__":
    unittest.main()
