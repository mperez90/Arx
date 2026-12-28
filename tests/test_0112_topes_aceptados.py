"""0.1.2 · los topes que acepta una cuenta (arx protect limits), comprobación por comprobación.

  · solo las propiedades de la lista cerrada, y cada una con su forma;
  · el pase tiene que ser completo, de «configure» y de esos topes exactos; lo aceptado se guarda al momento;
  · solo de un estado que se comprueba se toman;
  · su drop-in es de Arx solo con lo que aceptó el gate: lo ven así el guardián al barrer y el sello de las unidades;
  · el guardián mantiene sus propios topes con lo aceptado;
  · sin respuesta del gate, el guardián juzga con lo último que le dijo; sin nada recordado, el drop-in de topes con la
    forma de Arx y que vale para su unidad se juzga cuando el gate conteste;
  · el hilo de topes del gate quita los topes puestos al slice de Arx y solo actúa dentro de su unidad;
  · la orden espera a que systemd los aplique antes de cerrar la ventana."""
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config  # noqa: E402
from arx.modules import gate, selfprotect, service  # noqa: E402

CLI = 4194304 + 500   # mayor que cualquier pid de Linux: ningún proceso de la máquina puede tenerlo
GATE = "arx-gate.service"
GUARD = "arx.service"


class _Env(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "c")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        os.makedirs(os.path.join(self.d, "c"))

    def dropin(self, unit, text):
        d = os.path.join(self.d, "etc", f"{unit}.d")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, selfprotect.LIMITS_DROPIN_NAME)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def at(self, unit):
        return os.path.join(self.d, "etc", f"{unit}.d", selfprotect.LIMITS_DROPIN_NAME)


class OnlyTheListedProperties(unittest.TestCase):

    def test_a_property_outside_the_list_is_refused_whatever_its_value(self):
        for props in ({"CPUQuota": "infinity"}, {"CPUWeight": "100"}, {"Nice": "5"},
                      {"MemoryMax": "1G", "IOWeight": "infinity"}):
            why = selfprotect.limits_why(props, GATE)
            self.assertTrue(why, props)
            self.assertTrue(why.startswith("unknown"), (props, why))
        self.assertEqual(selfprotect.clean_unit_limits({GATE: {"CPUQuota": "infinity"}}), {})

    def test_each_listed_property_with_its_form(self):
        self.assertIsNone(selfprotect.limits_why({"MemoryHigh": "infinity", "MemoryMax": "1G",
                                                  "MemorySwapMax": "0", "TasksMax": "200"}, GATE))


class TheGrantForTheLimits(_Env):

    def keeper(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        k.accts = {"accounts": {"ana": {"status": "active"}}}
        return k

    def grant(self, k, action, perm="configure", full=True):
        k.grants["t"] = {"account": "ana", "perm": perm, "op": accounts._slug(action), "full": full, "pid": CLI,
                         "exp": time.time() + 60, "spent": False}

    def test_a_partial_grant_does_not_count(self):
        k = self.keeper()
        props = {"MemoryMax": "768M"}
        self.grant(k, selfprotect.limits_action(GATE, props), full=False)
        with mock.patch.object(k, "_persist_auth", lambda now=False: self.fail("no se guarda nada")):
            r = k._unit_limits({"unit": GATE, "set": props, "grant": "t"}, CLI)
        self.assertEqual(r, {"ok": False, "why": "grant"})
        self.assertFalse(k.auth.get("unit_limits"))
        self.assertIn("self_auth_refused", [e["action"] for e in k.events])

    def test_never_below_what_the_unit_uses_now(self):
        k = self.keeper()
        props = {"MemoryMax": "512M"}                                   # por encima del suelo del gate
        self.grant(k, selfprotect.limits_action(GATE, props))
        cg = os.path.join(self.d, "cg")
        os.makedirs(os.path.join(cg, GATE))
        with open(os.path.join(cg, GATE, "memory.current"), "w", encoding="ascii") as f:
            f.write(str(600 << 20))                                     # ocupa 600M ahora
        with mock.patch.object(selfprotect, "CGROUP", cg), \
                mock.patch.object(k, "_persist_auth", lambda now=False: self.fail("no se guarda nada")):
            r = k._unit_limits({"unit": GATE, "set": props, "grant": "t"}, CLI)
        self.assertEqual(r, {"ok": False, "why": "in use"})
        self.assertFalse(k.auth.get("unit_limits"))
        self.assertFalse(k.grants["t"]["spent"])                         # el pase sigue sin gastar
        with open(os.path.join(cg, GATE, "memory.current"), "w", encoding="ascii") as f:
            f.write(str(300 << 20))
        with mock.patch.object(selfprotect, "CGROUP", cg), \
                mock.patch.object(k, "_persist_auth", lambda now=False: True):
            self.assertTrue(k._unit_limits({"unit": GATE, "set": props, "grant": "t"}, CLI).get("ok"))

    def test_what_is_accepted_is_kept_at_once(self):
        k = self.keeper()
        props = {"MemoryMax": "768M"}
        self.grant(k, selfprotect.limits_action(GATE, props))
        calls = []
        with mock.patch.object(k, "_persist_auth",
                               lambda now=False: calls.append((now, dict(k.auth.get("unit_limits") or {}))) or True):
            r = k._unit_limits({"unit": GATE, "set": props, "grant": "t"}, CLI)
        self.assertTrue(r.get("ok"))
        self.assertEqual(calls, [(True, {GATE: props})])     # al momento, ya con los topes dentro


class FromAStateThatIsChecked(_Env):

    def load(self, verdict):
        from arx import accounts as acc
        path = config.state_dir() / acc.GATE_STATE
        path.write_text('{"unit_limits": {"arx-gate.service": {"MemoryMax": "768M"}}}', encoding="utf-8")
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        k.auth.pop("unit_limits", None)
        with mock.patch.object(selfprotect, "_open_state",
                               lambda d: (verdict, {"unit_limits": {GATE: {"MemoryMax": "768M"}}})):
            k._load_auth()
        return k

    def test_a_good_state_brings_them(self):
        self.assertEqual(self.load("plain").auth.get("unit_limits"), {GATE: {"MemoryMax": "768M"}})

    def test_a_state_that_cannot_be_checked_does_not(self):
        for verdict in ("forged", "gone", "previous", "reinstalled", "rolled_back", "key_lost", "unavailable"):
            with self.subTest(verdict=verdict):
                self.assertFalse(self.load(verdict).auth.get("unit_limits"))


class TheirDropInIsArxsOnlyIfAccepted(_Env):

    def foreign(self, accepted):
        with mock.patch.object(selfprotect, "dropin_limits", self.at), \
                mock.patch.object(selfprotect, "_dropin_dirs", lambda unit: [os.path.dirname(self.at(unit))]), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit, acc=None, **kw: ([], [])):
            return selfprotect.foreign_dropins(GATE, accepted)

    def test_not_accepted_it_is_foreign(self):
        props = {"MemoryMax": "768M"}
        path = self.dropin(GATE, selfprotect.limits_text(props))
        self.assertEqual(self.foreign({}), [path])
        self.assertEqual(self.foreign({GUARD: props}), [path])          # lo aceptado para otra unidad
        self.assertEqual(self.foreign({GATE: {"MemoryMax": "1G"}}), [path])   # otros topes
        self.assertEqual(self.foreign({GATE: props}), [])

    def test_the_units_seal_sees_it_the_same_way(self):
        props = {"MemoryMax": "768M"}
        path = self.dropin(GATE, selfprotect.limits_text(props))
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"unit_limits": {GATE: props}}):
            self.assertTrue(service._own_dropin(path))
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"unit_limits": {}}):
            self.assertFalse(service._own_dropin(path))
        with open(path, "a", encoding="utf-8") as f:
            f.write("MemoryHigh=8M\n")
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"unit_limits": {GATE: props}}):
            self.assertFalse(service._own_dropin(path))


class TheGuardKeepsWhatWasAccepted(_Env):

    def sweep(self, st):
        kept = []
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "_identity_units", lambda: (GATE, GUARD)), \
                mock.patch.object(selfprotect, "dropin_limits", self.at), \
                mock.patch.object(selfprotect, "_dropin_dirs", lambda unit: [os.path.dirname(self.at(unit))]), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit, acc=None, **kw: ([], [])), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **k: []), \
                mock.patch.object(selfprotect, "_keep_unit_files", lambda: ([], [])), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(gate, "keep_own_limits", lambda limits, *a, **k: kept.append(limits) or []):
            out = selfprotect.keep_units({"protect": {"enabled": True}}, st)
        return out, kept

    def test_its_own_limits_and_the_drop_in_as_accepted(self):
        props = {"MemoryMax": "768M"}
        path = self.dropin(GUARD, selfprotect.limits_text(props))
        out, kept = self.sweep({"unit_limits": {GUARD: props}})
        self.assertEqual(out, [])
        self.assertTrue(os.path.exists(path))
        self.assertEqual(kept[0]["memory.max"], 768 << 20)

    def test_without_them_the_drop_in_goes_and_its_unit_declares(self):
        path = self.dropin(GUARD, selfprotect.limits_text({"MemoryMax": "768M"}))
        out, kept = self.sweep({})
        self.assertFalse(os.path.exists(path))
        self.assertEqual([f["fp_key"].split("|")[1] for f in out], ["unit_dropins"])
        self.assertEqual(kept[0]["memory.max"], service.GUARD_LIMITS["memory.max"])


class WithoutAnAnswerFromTheGate(_Env):
    """Un barrido que coincide con un reinicio del gate (no corre, o lleva GATE_QUIET_SWEEPS barridos callado)."""

    def setUp(self):
        super().setUp()
        old = selfprotect._accepted_seen["limits"]
        selfprotect._accepted_seen["limits"] = None          # el guardián recién arrancado: nada recordado
        self.addCleanup(selfprotect._accepted_seen.__setitem__, "limits", old)

    def sweep(self, st, wait=False):
        kept = []
        with mock.patch.object(selfprotect, "_in_guard_unit", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: st), \
                mock.patch.object(selfprotect, "_identity_units", lambda: (GATE, GUARD)), \
                mock.patch.object(selfprotect, "dropin_limits", self.at), \
                mock.patch.object(selfprotect, "_dropin_dirs", lambda unit: [os.path.dirname(self.at(unit))]), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit, acc=None, **kw: ([], [])), \
                mock.patch.object(selfprotect, "keep_slices", lambda *a, **k: []), \
                mock.patch.object(selfprotect, "_keep_unit_files", lambda: ([], [])), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: True), \
                mock.patch.object(gate, "keep_own_limits", lambda limits, *a, **k: kept.append(limits) or []):
            out = selfprotect.keep_units({"protect": {"enabled": True}}, st, wait=wait)
        return out, kept

    def test_it_judges_with_what_the_gate_said_last(self):
        props = {"MemoryMax": "768M"}
        path = self.dropin(GUARD, selfprotect.limits_text(props))
        out, kept = self.sweep({"ok": True, "unit_limits": {GUARD: props}})
        self.assertEqual(out, [])
        out, kept = self.sweep(None)                                   # el gate se está reiniciando
        self.assertEqual(out, [])
        self.assertTrue(os.path.exists(path))
        self.assertEqual(kept[0]["memory.max"], 768 << 20)

    def test_what_the_gate_said_last_still_counts_against_another_drop_in(self):
        self.sweep({"ok": True, "unit_limits": {}})                    # el gate dijo: nada aceptado
        path = self.dropin(GUARD, selfprotect.limits_text({"MemoryMax": "768M"}))
        out, kept = self.sweep(None)
        self.assertFalse(os.path.exists(path))
        self.assertEqual([(f["sev"], f["fp_key"].split("|")[1]) for f in out], [("crit", "unit_dropins")])
        self.assertIn("sin respuesta del gate", out[0]["detail"])
        self.assertEqual(kept[0]["memory.max"], service.GUARD_LIMITS["memory.max"])

    def test_with_nothing_remembered_one_in_arxs_form_waits_for_the_gate(self):
        props = {"MemoryMax": "768M"}
        path = self.dropin(GUARD, selfprotect.limits_text(props))
        out, kept = self.sweep(None)
        self.assertEqual(out, [])
        self.assertTrue(os.path.exists(path))
        self.assertEqual(kept[0]["memory.max"], 768 << 20)             # ni rebaja con él los topes del guardián
        # el gate vuelve y no lo aceptó: entonces se dice y se quita
        out, kept = self.sweep({"ok": True})
        self.assertFalse(os.path.exists(path))
        self.assertEqual([(f["sev"], f["fp_key"].split("|")[1]) for f in out], [("crit", "unit_dropins")])
        self.assertNotIn("sin respuesta del gate", out[0]["detail"])

    def test_with_nothing_remembered_one_that_is_not_in_arxs_form_goes(self):
        for text in (selfprotect.limits_text({"MemoryMax": "8M"}),                          # por debajo del suelo
                     selfprotect.limits_text({"MemoryMax": "768M"}) + "ExecStartPre=/bin/true\n",   # algo más
                     "[Service]\nMemoryMax=768M\n",                                       # otra forma
                     selfprotect.limits_text({"CPUQuota": "1%"})):
            with self.subTest(text=text):
                path = self.dropin(GUARD, text)
                out, kept = self.sweep(None)
                self.assertFalse(os.path.exists(path))
                self.assertEqual([f["fp_key"].split("|")[1] for f in out], ["unit_dropins"])
                self.assertEqual(kept[0]["memory.max"], service.GUARD_LIMITS["memory.max"])

    def test_a_refusal_from_the_gate_is_not_an_answer(self):
        self.sweep({"ok": True, "unit_limits": {GUARD: {"MemoryMax": "768M"}}})
        self.assertEqual(selfprotect.accepted_limits({"ok": False, "why": "stuck"}), {GUARD: {"MemoryMax": "768M"}})
        self.assertEqual(selfprotect.accepted_limits(None), {GUARD: {"MemoryMax": "768M"}})

    def test_the_units_seal_waits_for_the_gate_too(self):
        props = {"MemoryMax": "768M"}
        path = self.dropin(GATE, selfprotect.limits_text(props))
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None):
            self.assertTrue(service._own_dropin(path))                 # nada recordado: se juzga cuando conteste
            selfprotect._accepted_seen["limits"] = {}
            self.assertFalse(service._own_dropin(path))                # el gate dijo: nada aceptado
            selfprotect._accepted_seen["limits"] = {GATE: props}
            self.assertTrue(service._own_dropin(path))
        selfprotect._accepted_seen["limits"] = None
        with open(path, "a", encoding="utf-8") as f:
            f.write("MemoryHigh=8M\n")
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None):
            self.assertFalse(service._own_dropin(path))


class TheGatesLimitsThread(_Env):

    def files(self, names, value=b"1048576"):
        held = object.__new__(gate.HeldSliceLimits)
        held.fds = {}
        for name in names:
            path = os.path.join(self.d, name)
            with open(path, "wb") as f:
                f.write(value)
            fd = os.open(path, os.O_RDWR)
            self.addCleanup(os.close, fd)
            held.fds[("arx.slice", name)] = fd
        return held

    def read(self, name):
        with open(os.path.join(self.d, name), "rb") as f:
            return f.read().strip()

    def test_a_limit_on_arxs_slice_is_taken_off(self):
        held = self.files(("memory.high", "memory.max"))
        wrote = []
        with mock.patch.object(gate.os, "pwrite", lambda fd, data, off: wrote.append(data) or len(data)):
            out = held.keep()
        self.assertEqual(sorted(out), ["arx.slice/memory.high=1048576", "arx.slice/memory.max=1048576"])
        self.assertEqual(wrote, [b"max", b"max"])

    def keeper(self):
        return SimpleNamespace(cfg={"protect": {"enabled": True}}, unlocked_until=0.0, auth={},
                               lock=threading.Lock(), events=[])

    def test_outside_its_unit_it_does_nothing(self):
        kept = []
        held = SimpleNamespace(in_unit=False, keep=lambda: self.fail("fuera de su unidad no repone"),
                               refresh=lambda: None)
        with mock.patch.object(gate, "keep_own_limits", lambda *a, **k: kept.append(a) or ["x"]):
            self.assertEqual(gate._keep_limits(self.keeper(), held), [])
        self.assertEqual(kept, [])

    def test_inside_its_unit_it_keeps_them(self):
        kept = []
        held = SimpleNamespace(in_unit=True, keep=lambda: [], refresh=lambda: None)
        with mock.patch.object(gate, "keep_own_limits", lambda *a, **k: kept.append(a) or []):
            gate._keep_limits(self.keeper(), held)
        self.assertEqual(len(kept), 1)


class TheCommandWaitsForSystemd(_Env):

    def test_the_window_closes_after_systemd_applied_them(self):
        order, out = [], []

        def relay(req, **k):
            order.append(req["op"])
            return {"ok": True, "opened": True} if req["op"] == "unit_limits" else {}
        from arx.modules import safepath
        args = SimpleNamespace(unit="arx-gate", limits=["MemoryMax=768M"], default=False)
        with mock.patch.object(selfprotect, "ask_relaying", relay), \
                mock.patch.object(accounts, "governed", lambda: True), \
                mock.patch.object(accounts, "authorize_creds", lambda *a, **k: SimpleNamespace(gate={})), \
                mock.patch.object(selfprotect, "dropin_limits", self.at), \
                mock.patch.object(safepath, "replace_file", lambda path, data, mode: "ok"), \
                mock.patch.object(selfprotect, "_daemon_reload", lambda: order.append("reload") or True), \
                mock.patch.object(selfprotect, "_wait_limits",
                                  lambda unit, props, **k: order.append(("wait", unit, dict(props))) or False), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            self.assertEqual(selfprotect.limits_cmd(args), 0)
        self.assertEqual(order, ["status", "unit_limits", "reload", ("wait", GATE, {"MemoryMax": "768M"}), "lock"])
        self.assertTrue(any("no los aplicó con la ventana abierta" in line for line in out), out)


if __name__ == "__main__":
    unittest.main()
