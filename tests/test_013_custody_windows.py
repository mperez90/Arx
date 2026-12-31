"""With files in custody: the windows of self-protection take two signatures, and what reads below the files (the disk they
are on, the swap, the kernel's memory) is what there was, or what is accepted inside one of those windows."""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx import accounts, config, i18n, launch  # noqa: E402
from arx.modules import coreguard, custody, custody_cli, custodyready, kshield, selfprotect  # noqa: E402

try:
    from tests.test_013_custody import PID, Base
except ImportError:
    from test_013_custody import PID, Base


class Windows(Base):
    """The windows of the gate, with a desk that has something in custody."""

    def setUp(self):
        super().setUp()
        self.ok(self.add())
        k = self.gate = object.__new__(selfprotect.Keeper)
        k.__dict__.update(desk=self.desk, windows=[], events=[], auth=self.k.auth, state_lock=self.k.state_lock,
                          lock=threading.RLock(),
                          _event=self.k._event, _grant=lambda tok, pid, use=None: self.k.grants.get(tok),
                          _persist_auth=lambda now=False: None, _sync_modules=lambda: None, word=None,
                          _window_opened=lambda _req, _pid: {"session": None}, unlocked_until=0.0, mod_unlocked_until=0.0,
                          _unlock_until=self.opened)
        self.windows = []

    def opened(self, until, _pid, what, account=None):
        self.windows.append((round((until - time.time()) / 60), what, account))
        return {"ok": True, "until": until}

    def open(self, who="ana", op="protect unlock", **req):
        self.k.grants["w"] = {"account": who, "perm": "maintain", "op": accounts._slug(op), "full": True}
        return self.gate._unlock_account({**req, "grant": "w"}, PID[who])

    def two(self, r):
        self.assertEqual((r["ok"], r["why"], r["signs"]), (False, "custody", 0))
        self.ok(self.sign("sara", r["id"]))
        self.assertEqual(self.ok(self.sign("cus", r["id"]))["state"], "approved")
        return r["id"]

    def test_la_de_cambios(self):
        self.two(self.open(minutes=5))
        self.assertEqual(self.windows, [])
        self.assertEqual(self.open(minutes=6)["why"], "custody")      # not the one that was signed
        self.assertTrue(self.open(minutes=5)["ok"])
        self.assertEqual(self.windows, [(5, "unlock", "ana")])
        self.assertEqual(self.open(minutes=5)["why"], "custody")      # those signatures are used

    def test_la_de_modulos(self):
        self.two(self.open(op="protect modules unlock", scope="modules", minutes=10))
        self.assertEqual(self.gate.mod_unlocked_until, 0.0)
        self.assertTrue(self.open(op="protect modules unlock", scope="modules", minutes=10)["ok"])
        self.assertGreater(self.gate.mod_unlocked_until, time.time())

    def test_apagar_el_guardian_de_modulos(self):
        guard = {"op": "protect modules guard", "scope": "modules", "minutes": 2}
        rid = self.two(self.open(**guard))
        self.assertEqual(self.k.auth["custody"]["reqs"][-1]["kind"], "modules-off")
        self.assertTrue(self.open(**guard)["ok"])
        left = next(r for r in self.k.auth["custody"]["reqs"] if r["id"] == rid)
        self.assertEqual(left["state"], "approved")                   # it is used when the configuration changes
        on = {"modules": {"guard": "enforce"}}
        off, held = self.gate._custody_off(on, {"modules": {"guard": "off"}}, {"account": "ana"}, PID["ana"])
        self.assertEqual((off, held), ([("modules.guard", "modules-off")], {}))

    def test_apagar_la_proteccion_lleva_la_suya(self):
        self.two(self.open(op="protect off"))
        self.assertEqual([r["kind"] for r in self.k.auth["custody"]["reqs"]][-1], "protect-off")
        self.assertTrue(self.open(op="protect off")["ok"])

    def test_los_topes_de_una_unidad(self):
        unit = next(iter(selfprotect.LIMITS_UNITS.values()))
        req = {"op": "unit_limits", "unit": unit, "set": {}, "grant": "w"}
        self.k.grants["w"] = {"account": "ana", "perm": "configure", "full": True,
                              "op": accounts._slug(selfprotect.limits_action(unit, {}))}
        with mock.patch.object(selfprotect, "limits_in_use_why", lambda *_a: None):
            self.two(self.gate._unit_limits(req, PID["ana"]))
            self.assertNotIn("unit_limits", self.k.auth)              # nothing is kept before the signatures
            self.assertTrue(self.gate._unit_limits(req, PID["ana"])["ok"])
        self.assertEqual(len(self.windows), 1)

    def test_con_la_palabra_no_se_abre(self):
        self.gate.word = config.hash_word("palabra")
        for r in (self.gate._unlock("palabra", 5, PID["ana"]), self.gate._unlock_modules("palabra", 5, PID["ana"])):
            self.assertEqual((r["ok"], r["why"], r["detail"]), (False, "custody", "account"))
        self.assertEqual((self.windows, self.gate.mod_unlocked_until), ([], 0.0))

    def test_sin_nada_en_custodia_no_pide_nada(self):
        self.k.auth.clear()
        self.assertTrue(self.open(minutes=5)["ok"])
        self.assertTrue(self.open(op="protect modules unlock", scope="modules")["ok"])

    def test_lo_que_dice_la_orden(self):
        rid = self.open(minutes=5)["id"]
        req = next(r for r in self.k.auth["custody"]["reqs"] if r["id"] == rid)
        self.assertIn("5 min", custody.what_text(req["kind"], req["detail"]))
        self.assertIn(rid, custody.hold_text({"id": rid}))


class Before(Base):
    """What has to be closed before the first folder goes in."""

    def test_con_una_ventana_abierta(self):
        for name in ("unlocked_until", "mod_unlocked_until"):
            with mock.patch.object(self.k, name, time.time() + 60, create=True):
                self.assertFalse(self.add()["ok"], name)
        self.ok(self.add())

    def test_sin_el_guardian_de_modulos(self):
        self.k.cfg = {"modules": {"guard": "observe"}}
        self.assertFalse(self.add()["ok"])
        self.k.cfg = {}
        self.ok(self.add())


class Deep(Base):
    """What was accepted to read the kernel's memory or a raw disk."""

    A, B = "/usr/sbin/uno", "/opt/dos"

    def setUp(self):
        super().setUp()
        self.k.shield_learned = {self.A: kshield.X_DISK, self.B: kshield.X_RUNTIME}
        self.ok(self.add())
        self.desk._keep_deep()

    def holds(self, window=False):
        return self.desk.learned(self.k.shield_learned, window)

    def test_lo_de_antes_vale_y_lo_nuevo_no(self):
        self.assertEqual(self.holds(), self.k.shield_learned)
        self.k.shield_learned = {self.A: kshield.X_DISK | kshield.X_KCORE, self.B: kshield.X_RUNTIME | kshield.X_DISK}
        self.assertEqual(self.holds(), {self.A: kshield.X_DISK, self.B: kshield.X_RUNTIME})
        for _ in range(2):
            self.desk._keep_deep()
        said = self.k.said("left_out")
        self.assertEqual(sorted(e["program"] for e in said), sorted((self.A, self.B)))
        found = [f for e in said for f in custody.findings(e)] if hasattr(custody, "findings") else None
        if found is not None:
            self.assertEqual({f["kind"] for f in found}, {"custody_alert"})

    def test_con_una_ventana_firmada(self):
        self.k.shield_learned = {self.B: kshield.X_DISK}
        self.assertEqual(self.holds(window=True), self.k.shield_learned)
        self.k.unlocked_until = time.time() + 60
        self.desk._keep_deep()
        self.k.unlocked_until = 0.0
        self.assertEqual(self.holds(), self.k.shield_learned)
        self.assertEqual(self.k.said("left_out"), [])

    def test_al_terminar_la_custodia_vuelve_todo(self):
        self.k._shield_refresh = mock.Mock()
        self.k.shield_learned = {self.B: kshield.X_DISK}
        self.desk._keep_deep()
        self.assertEqual(self.holds(), {self.B: 0})
        self.k.auth["custody"]["roots"] = []
        self.desk._keep_deep()
        self.k._shield_refresh.assert_called_once_with()
        self.assertEqual(self.holds(), self.k.shield_learned)
        self.assertNotIn("deep", self.k.auth["custody"])

    def test_sin_noticias_del_guardian(self):
        self.k.auth["custody"].pop("deep")
        self.k.shield_learned = None
        self.desk._keep_deep()
        self.assertNotIn("deep", self.k.auth["custody"])

    def test_los_bits(self):
        self.assertEqual(custody.DEEP, kshield.X_BPFREAD | kshield.X_KCORE | kshield.X_SWAP | kshield.X_DEVMEM | kshield.X_DISK)

    def test_el_disco_de_la_carpeta(self):
        self.assertEqual(self.desk.places(), [self.path])
        self.k.auth["custody"]["roots"][0]["path"] = self.path + "/a.c"
        self.assertEqual(self.desk.places(), [self.path])
        self.k.auth["custody"]["roots"][0]["path"] = self.dir + "/nada"
        self.assertEqual(self.desk.places(), [])


class Week(unittest.TestCase):
    """The first week of the core guard."""

    def test_en_custodia_no_deja_pasar(self):
        c = coreguard.CoreGuard()
        with mock.patch.object(c, "left", lambda: 5):
            self.assertEqual(c.lenient(), 5)
            c.strict = True
            self.assertEqual(c.lenient(), 0)


class Ready(unittest.TestCase):
    """The start of the services that read a folder in custody."""

    UNIT = "copia.service"

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = os.path.realpath(t.name)
        self.own, self.answer, self.reloads = {}, {"ok": True, "readers": [{"unit": self.UNIT}]}, []
        from arx.modules import integrity
        for p in (mock.patch.object(custodyready, "DIR", self.dir),
                  mock.patch.object(selfprotect, "SOCK", os.path.join(self.dir, "gate.sock")),
                  mock.patch.object(selfprotect, "ask_gate", lambda _r, **_k: self.answer),
                  mock.patch.object(selfprotect, "_daemon_reload", lambda: self.reloads.append(1) or True),
                  mock.patch.object(integrity, "own_artifacts", lambda: dict(self.own)),
                  mock.patch.object(integrity, "place_own", self.place),
                  mock.patch.object(integrity, "retire_own", lambda p: self.own.pop(p, None))):
            p.start()
            self.addCleanup(p.stop)
        self.path = custodyready.path_of(self.UNIT)

    def place(self, path, text):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        self.own[path] = "x"

    def hint(self):
        with open(os.path.join(self.dir, custody.HINT), "w", encoding="utf-8"):
            pass

    def test_sin_custodia_no_hace_nada(self):
        self.assertEqual((custodyready.keep(), self.reloads, os.path.exists(self.path)), ([], [], False))

    def test_lo_pone_una_vez_y_lo_quita(self):
        self.hint()
        self.assertEqual((custodyready.keep(), custodyready.keep(), self.reloads), ([], [], [1]))
        with open(self.path, encoding="utf-8") as f:
            body = f.read()
        self.assertIn("ExecCondition=-+", body)
        self.assertTrue(body.endswith(" custody __ready -- %n\n"))
        self.assertTrue(custodyready.is_own(self.path, body) and custodyready.is_own(self.path, body.encode()))
        self.assertFalse(custodyready.is_own(self.path, body + "ExecStartPre=/bin/true\n"))
        self.assertFalse(custodyready.is_own("/tmp/" + custodyready.NAME, body))
        self.answer = None                                   # the gate does not answer: as it was
        self.assertEqual((custodyready.keep(), os.path.exists(self.path)), ([], True))
        self.answer = {"ok": True, "readers": []}
        self.assertEqual((custodyready.keep(), self.reloads), ([], [1, 1]))
        self.assertFalse(os.path.exists(os.path.dirname(self.path)))

    def test_con_un_gate_que_firma_la_orden_se_lo_deja_al_guardian(self):
        import contextlib
        import io
        from arx.modules import custody_cli
        self.hint()
        for gate, put in (True, False), (False, True), (True, True):
            out = io.StringIO()
            with mock.patch("arx.stateseal.governs", return_value=gate), contextlib.redirect_stdout(out):
                custody_cli._starts()
            self.assertEqual((os.path.exists(self.path), bool(out.getvalue())), (put, not put))

    def test_quitar_arx(self):
        self.hint()
        custodyready.keep()
        self.assertEqual(custodyready.release_all(), [])
        self.assertFalse(os.path.exists(self.path))

    def waits(self, answers, closed=True):
        said, slept = iter(answers), []
        with mock.patch.object(custodyready, "ask", lambda _u: next(said)), \
                mock.patch.object(custodyready, "closed", lambda: closed), \
                mock.patch.object(custodyready, "_most", lambda _u: 5.0), \
                mock.patch.object(custodyready.time, "monotonic", lambda: float(len(slept))), \
                mock.patch.object(custodyready.time, "sleep", slept.append):
            self.assertEqual(custodyready.ready(self.UNIT), 0)
        return len(slept)

    def test_espera_lo_justo(self):
        yes = {"ok": True, "armed": True, "active": True}
        no = {"ok": True, "armed": False, "active": True}
        self.assertEqual(self.waits([yes]), 0)
        self.assertEqual(self.waits([None, no, yes]), 2)
        self.assertEqual(self.waits([{"ok": True, "armed": False, "active": False}]), 0)
        self.assertEqual(self.waits([{"ok": False, "why": "unit"}]), 0)
        self.assertEqual(self.waits([None], closed=False), 0)
        self.assertEqual(self.waits([no] * 9), 5)            # and then the service starts anyway

    def test_pregunta_al_gate(self):
        path = os.path.join(self.dir, "s")
        self.assertIsNone(custodyready.ask(self.UNIT, path))
        said = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(path)
            srv.listen(4)

            def serve(replies):
                for reply in replies:
                    c, _ = srv.accept()
                    with c:
                        said.append(c.recv(4096))
                        for part in reply:
                            c.sendall(part)
            replies = [(b'{"ok": true, ', b'"armed": true}\n'), (b"[1]\n",), (b"no\n",), ()]
            t = threading.Thread(target=serve, args=(replies,), daemon=True)
            t.start()
            with mock.patch.object(custodyready.struct, "unpack", lambda *_a: (1, 0, 0)), \
                    mock.patch.object(custodyready.socket.socket, "getsockopt", lambda *_a: b""):
                got = [custodyready.ask(self.UNIT, path) for _ in replies]
            t.join(10)
            self.assertEqual(got, [{"ok": True, "armed": True}, None, None, None])
            self.assertEqual(json.loads(said[0]), {"op": "custody_ready", "unit": self.UNIT})
            with mock.patch.object(custodyready.struct, "unpack", lambda *_a: (1, 501, 0)), \
                    mock.patch.object(custodyready.socket.socket, "getsockopt", lambda *_a: b""):
                self.assertIsNone(custodyready.ask(self.UNIT, path))      # who answers is not root

    def test_el_mismo_socket_y_la_misma_orden(self):
        self.assertEqual(custodyready.GATE_SOCK, os.path.join(selfprotect.SOCK_DIR, "gate.sock"))
        self.assertIn(" " + " ".join([*launch.CUSTODY_READY, "%n"]) + "\n", custodyready.text())


class Start(Base):
    """The gate notes the control group of a service before it opens anything."""

    def setUp(self):
        super().setUp()
        self.ok(self.add())
        self.bus.prints["copia.service"] = "h"
        self.k.auth["custody"]["readers"] = [{"unit": "copia.service", "root": self.k.auth["custody"]["roots"][0]["id"],
                                              "print": "h"}]
        self.desk.tick()

    def ready(self, unit):
        return self.desk.answer("custody_ready", {"unit": unit}, 1)

    def test_queda_anotado_antes_de_contestar(self):
        self.assertTrue(self.desk.armed)
        self.bus.units["copia.service"] = {"ActiveState": "activating", "ControlGroup": "/system.slice/copia.service"}
        r = self.ok(self.ready("copia.service"))
        self.assertEqual((r["active"], r["armed"], r["reader"]), (True, True, True))
        self.assertIn(self.bus.cgid("/system.slice/copia.service"), set(self.book.readers))

    def test_una_unidad_que_no_lo_es(self):
        self.no(self.ready("../x"), "unit")
        self.assertFalse(self.ok(self.ready("otra.service"))["reader"])

    def test_otra_definicion_deja_de_leer(self):
        self.bus.prints["copia.service"] = "otra"
        self.bus.units["copia.service"] = {"ActiveState": "activating", "ControlGroup": "/system.slice/copia.service"}
        self.ok(self.ready("copia.service"))
        self.assertTrue(self.k.auth["custody"]["readers"][0]["changed"])
        self.assertNotIn(self.bus.cgid("/system.slice/copia.service"), set(self.book.readers))

    def test_otro_arranque_otro_grupo(self):
        cg = "/system.slice/copia.service"
        self.bus.units["copia.service"] = {"ActiveState": "activating", "ControlGroup": cg}
        with mock.patch.object(self.bus, "cgid", lambda _cg: 5001):
            self.ok(self.ready("copia.service"))
            self.assertIn(5001, set(self.book.readers))
        with mock.patch.object(self.bus, "cgid", lambda _cg: 5002):
            self.ok(self.ready("copia.service"))
        self.assertIn(5002, set(self.book.readers))
        self.assertNotIn(5001, set(self.book.readers))

    def test_sin_respuesta_de_systemd_queda_como_estaba(self):
        with mock.patch.object(self.bus, "show", lambda *_a: None):
            self.assertTrue(self.ok(self.ready("copia.service"))["reader"])

    def test_donde_se_crea_su_grupo(self):
        self.assertEqual(custody._slice_path("a-b-c.slice"), "/a.slice/a-b.slice/a-b-c.slice")
        for odd in ("", "x.service", "-.slice", "a/b.slice"):
            self.assertEqual(custody._slice_path(odd), "", odd)
        self.desk._slices["copia.service"] = "copias-noche.slice"
        there = {"/sys/fs/cgroup/copias.slice"}
        with mock.patch.object(selfprotect, "_cg_isdir", lambda p: p in there):
            self.assertEqual(self.desk._watched(), {"/sys/fs/cgroup/copias.slice"})
            there.clear()
            self.assertEqual(self.desk._watched(), {"/sys/fs/cgroup"})


class Cli(unittest.TestCase):
    def test_lo_que_se_repite(self):
        for kind in custody.WINDOWED:
            for lang in ("es", "en"):
                with mock.patch.object(i18n, "_lang", lang, create=True):
                    self.assertTrue(custody.what_text(kind, {"minutes": 3, "to": "0.1.2"}), kind)

    def test_la_orden_de_la_unidad(self):
        with mock.patch.object(custodyready, "ready", return_value=0) as ready, \
                mock.patch.object(os, "geteuid", lambda: 0):
            self.assertEqual(custody_cli.run(types.SimpleNamespace(custody_cmd="__ready", unit="copia.service")), 0)
        ready.assert_called_once_with("copia.service")

    def test_el_motivo_se_mira_antes_de_pedir_la_llave(self):
        asked = mock.Mock(return_value=None)
        for reason, times in (("corto", 0), ("x" * 201, 0), ("cierre del trimestre", 1)):
            with self.subTest(reason=reason[:20]), mock.patch.object(custody_cli, "_pass", asked), \
                    mock.patch("builtins.print"):
                asked.reset_mock()
                self.assertEqual(custody_cli._release(types.SimpleNamespace(path="/srv/p/a", reason=reason, no_wait=True)), 1)
                self.assertEqual(asked.call_count, times)


if __name__ == "__main__":
    unittest.main()
