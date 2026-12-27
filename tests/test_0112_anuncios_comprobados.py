"""0.1.2 · lo que Arx anuncia es lo que comprobó: `systemctl stop` se niega cuando systemd lo tiene en vigor (no porque
exista el fichero), el guardián de módulos dice lo que el núcleo tiene en su mapa, el freno del núcleo está listo cuando
el núcleo deja enganchar cada gancho, y «intactos» son los señuelos que se miraron.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import canaries, gate, kbrake, modguard, selfprotect, vitals  # noqa: E402


def _show(values):
    """_systemd_show falso: {unidad: valor de RefuseManualStop} (sin la unidad, no contesta)."""
    asked = []

    def show(unit, props):
        asked.append(unit)
        return {"RefuseManualStop": values[unit]} if unit in values else {}
    return show, asked


class StopRefusedIsWhatSystemdHas(unittest.TestCase):
    UNITS = ["arx.service", "arx-gate.service"]

    def _ask(self, values, units=None):
        show, asked = _show(values)
        with mock.patch.object(selfprotect, "_systemd_show", show):
            return selfprotect.stop_refused(self.UNITS if units is None else units), asked

    def test_yes_in_every_unit(self):
        got, asked = self._ask({"arx.service": "yes", "arx-gate.service": "yes"})
        self.assertEqual(got, (True, []))
        self.assertEqual(asked, self.UNITS)

    def test_one_that_says_no_is_named(self):
        got, _ = self._ask({"arx.service": "yes", "arx-gate.service": "no"})
        self.assertEqual(got, (False, ["arx-gate.service"]))

    def test_no_wins_over_not_knowing(self):
        got, _ = self._ask({"arx.service": "no"})
        self.assertEqual(got, (False, ["arx.service"]))

    def test_without_an_answer_it_is_not_known(self):
        got, _ = self._ask({"arx.service": "yes"})
        self.assertEqual(got, (None, ["arx-gate.service"]))

    def test_an_error_asking_is_not_known_and_counted(self):
        def broken(unit, props):
            raise RuntimeError("bus")
        seen = []
        with mock.patch.object(selfprotect, "_systemd_show", broken), \
                mock.patch.object(vitals, "swallowed", lambda where, e: seen.append(where)):
            self.assertEqual(selfprotect.stop_refused(["arx.service"]), (None, ["arx.service"]))
        self.assertEqual(seen, ["selfprotect.stop_refused"])

    def test_by_default_the_units_of_the_drop_ins_that_apply(self):
        wanted = {selfprotect.DROPIN: "x", selfprotect.DROPIN_GATE: "y"}
        show, asked = _show({"arx.service": "yes", "arx-gate.service": "yes"})
        with mock.patch.object(selfprotect, "_dropins_wanted", lambda: wanted), \
                mock.patch.object(selfprotect, "_systemd_show", show):
            self.assertEqual(selfprotect.stop_refused(), (True, []))
        self.assertEqual(sorted(asked), ["arx-gate.service", "arx.service"])


class TheStatusLine(unittest.TestCase):
    def test_refused_only_when_systemd_has_it(self):
        self.assertEqual(selfprotect._stop_text({"stop_refused": True, "dropin": True}), "se niega (drop-in)")
        self.assertNotIn("se niega", selfprotect._stop_text({"stop_refused": False, "dropin": True}))
        self.assertNotIn("se niega", selfprotect._stop_text({"stop_refused": None, "dropin": True}))

    def test_each_case_says_what_it_is(self):
        self.assertIn("no tiene en vigor", selfprotect._stop_text({"stop_refused": False, "dropin": True}))
        self.assertIn("no contestó", selfprotect._stop_text({"stop_refused": None, "dropin": True}))
        self.assertEqual(selfprotect._stop_text({"stop_refused": False, "dropin": False}), "permitido")

    def test_the_status_asks_systemd(self):
        show, asked = _show({"arx.service": "no"})
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {}), \
                mock.patch.object(selfprotect, "_systemd_show", show), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: p == selfprotect.DROPIN or False):
            st = selfprotect.status({})
        self.assertIs(st["dropin"], True)
        self.assertIs(st["stop_refused"], False)
        self.assertEqual(asked, ["arx.service"])


class ProtectOnSaysItWhenSystemdHasIt(unittest.TestCase):
    def setUp(self):
        import shutil
        import tempfile
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": self.d, "ARX_STATE_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        config.write_json(config.config_path(), {"protect": {"enabled": True}})

    def _on(self, refused):
        out, checked = [], []
        with mock.patch.object(selfprotect.runcmd, "run", lambda argv, **kw: mock.Mock(returncode=0, stdout="")), \
                mock.patch.object(selfprotect, "write_dropin", lambda: True), \
                mock.patch.object(selfprotect, "stop_refused", lambda *a, **k: refused), \
                mock.patch.object(selfprotect, "_protect_in_force", lambda *a, **k: checked.append(1)), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            rc = selfprotect.run(SimpleNamespace(protect_cmd="on", minutes=5))
        return rc, out, checked

    def test_with_it_in_force_it_goes_on(self):
        rc, out, checked = self._on((True, []))
        self.assertEqual((rc, checked), (0, [1]))
        self.assertTrue(out[-1].startswith("✓"))

    def test_a_unit_without_it_is_not_a_check_mark(self):
        rc, out, checked = self._on((False, ["arx-gate.service"]))
        self.assertEqual((rc, checked), (1, []))
        self.assertFalse(any(x.startswith("✓") for x in out))
        self.assertIn("arx-gate.service", out[-1])
        self.assertIn("systemctl cat arx-gate.service", out[-1])

    def test_without_an_answer_it_is_not_a_check_mark(self):
        rc, out, checked = self._on((None, ["arx.service"]))
        self.assertEqual((rc, checked), (1, []))
        self.assertIn("RefuseManualStop", out[-1])


class _MG:
    """ModGuard sin núcleo: lo que su mapa de estado contesta."""

    def __init__(self, raw, bpf_hook=True):
        self.raw, self.bpf_hook, self.state_fd = raw, bpf_hook, 7


def _state(enforce, flags):
    return struct.pack("<QQQQQ", 0, int(enforce), 5, flags, 0)


class TheModuleGuardIsWhatTheKernelHas(unittest.TestCase):
    def _read(self, raw):
        def elem(cmd, fd, key, val):
            if isinstance(raw, Exception):
                raise raw
            self.assertEqual(len(val), modguard.STATE_VALUE, "el núcleo escribe el valor entero en ese búfer")
            return raw
        with mock.patch.object(modguard.b, "_elem", elem):
            return modguard.ModGuard.enforced_in_kernel(_MG(raw))

    def test_it_is_read_from_its_map(self):
        self.assertIs(self._read(_state(1, modguard.BPF_F_ENFORCE)), True)
        self.assertIs(self._read(_state(0, 0)), False)
        self.assertIs(self._read(_state(1, 0)), False)
        self.assertIsNone(self._read(OSError("bpf")))
        self.assertIsNone(self._read(b"\0" * 8))

    def _loaded(self, enforce, bpf_hook=True):
        mg = SimpleNamespace(bpf_hook=bpf_hook, enforced_in_kernel=lambda: enforce)
        return selfprotect._modguard_loaded_text(mg)

    def test_the_gate_line_says_what_is_in_the_kernel(self):
        self.assertIn("ningún código en el kernel", self._loaded(True))
        self.assertIn("nadie se lleva los programas de Arx", self._loaded(True))
        self.assertNotIn("nadie se lleva", self._loaded(True, bpf_hook=False))
        self.assertNotIn("ningún código", self._loaded(False))
        self.assertIn("observar", self._loaded(False))
        self.assertIn("no se pudo leer", self._loaded(None))

    def test_the_gate_says_it_once_the_kernel_has_it(self):
        """El anuncio sale tras ponerlo (set/protect), no al cargarlo; y si ponerlo falla, no sale."""
        out = []
        k = SimpleNamespace(_mg_told=False, mod_unlocked_until=0.0, mg_why=None, cfg={}, mg_mode=None, sg=None,
                            _sync_kdump=lambda mode, kexec: None, _kdump_free=lambda: False,
                            retry={"modguard": mock.Mock(ready=lambda: True)})
        mg = mock.Mock(bpf_hook=True, prog_ids=[], enforced_in_kernel=lambda: True)
        mg.set.side_effect = OSError("bpf")
        k.mg = mg
        k._arx_fds = lambda: []
        k._mine = lambda ids=None: set()
        k._guardian_objects = None
        k._announce = lambda text: print(text)
        for other in ("_sync_memlock", "_core_window", "_sync_kdump", "_kdump_free", "_units_ready"):
            setattr(k, other, lambda *a, **kw: None)
        with mock.patch("builtins.print", lambda *a, **kw: out.append(" ".join(map(str, a)))), \
                mock.patch.object(selfprotect, "_publish_ids", lambda ids: None), \
                mock.patch.object(modguard, "user_slice_id", lambda: 3):
            selfprotect.Keeper._sync_modules_locked(k, ids=set())
            self.assertEqual(out, [])
            self.assertFalse(k._mg_told)
            mg.set.side_effect = None
            selfprotect.Keeper._sync_modules_locked(k, ids=set())
            selfprotect.Keeper._sync_modules_locked(k, ids=set())
        self.assertEqual(len(out), 1)
        self.assertIn("ningún código en el kernel", out[0])

    def test_the_status_line(self):
        s = {"guard": "enforce"}
        on = {"guard": True, "guard_why": None, "ids_guarded": True}
        self.assertIn("impedir: ningún código", selfprotect._modguard_status_text({**on, "enforce": True}, s))
        self.assertIn("no se pueden tomar", selfprotect._modguard_status_text({**on, "enforce": True}, s))
        self.assertNotIn("tomar", selfprotect._modguard_status_text({**on, "ids_guarded": False, "enforce": True}, s))
        got = selfprotect._modguard_status_text({**on, "enforce": False}, s)
        self.assertNotIn("ningún código", got)
        self.assertIn("aún no lo ha aplicado", got)
        self.assertNotIn("aún no", selfprotect._modguard_status_text({**on, "enforce": False}, {"guard": "observe"}))
        self.assertIn("no dijo", selfprotect._modguard_status_text({**on, "enforce": None}, s))
        self.assertIn("motivo-x", selfprotect._modguard_status_text({"guard": False, "guard_why": "motivo-x"}, s))

    def test_the_check_mark_waits_for_the_kernel(self):
        replies = iter([{"modguard_enforce": False}, {"modguard_enforce": None}, {"modguard_enforce": True}])
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: next(replies)):
            self.assertTrue(selfprotect.modguard_enforced(timeout=60, sleep=lambda s: None))
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"modguard_enforce": False}):
            self.assertFalse(selfprotect.modguard_enforced(timeout=0, sleep=lambda s: None))

    def _guard_enforce(self, applied):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        out = []
        with mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": d, "ARX_STATE_DIR": d}), \
                mock.patch.object(selfprotect, "modguard_enforced", lambda *a, **k: applied), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            rc = selfprotect.modules_cmd({}, SimpleNamespace(action="guard", value="enforce"))
            saved = config.load_config_disk() if hasattr(config, "load_config_disk") else config.load_config()
        self.assertEqual(saved["modules"]["guard"], "enforce")
        return rc, out

    def test_saved_is_not_said_as_applied(self):
        self.assertEqual(self._guard_enforce(True), (0, ["✓ Guardián de módulos: impedir."]))
        rc, out = self._guard_enforce(False)
        self.assertEqual(rc, 1)
        self.assertFalse(any(x.startswith("✓") for x in out))
        self.assertIn("aún no lo ha puesto en el kernel", out[-1])


class TheBrakeIsReadyWhenTheKernelTakesEachHook(unittest.TestCase):
    def _brake(self, links, hooks=("permission", "open", "unlink", "rename")):
        br = kbrake.Brake.__new__(kbrake.Brake)
        br.links = dict(links)
        br.hooks = list(hooks)
        br.progs = list(range(10, 10 + len(hooks)))
        return br

    def test_every_hook_taken(self):
        closed = []
        br = self._brake({"open": 1, "unlink": 2, "rename": 3})
        with mock.patch.object(kbrake.b, "attach", lambda fd: 99), \
                mock.patch.object(kbrake.os, "close", lambda fd: closed.append(fd)):
            self.assertIsNone(br.check())
        self.assertEqual(closed, [99])                       # el de las escrituras se suelta: se engancha al frenar
        self.assertNotIn("permission", br.links)

    def test_a_hook_the_kernel_does_not_take(self):
        def refuse(fd):
            raise kbrake.b.BpfError(1, "no")
        br = self._brake({"open": 1, "unlink": 2, "rename": 3})
        with mock.patch.object(kbrake.b, "attach", refuse):
            self.assertIn("permission", br.check())

    def test_a_required_hook_that_is_not_hooked(self):
        br = self._brake({"open": 1, "unlink": 2})
        with mock.patch.object(kbrake.b, "attach", lambda fd: 99), mock.patch.object(kbrake.os, "close"):
            self.assertIn("rename", br.check())

    def _sync(self, why):
        out = []
        built = []

        class FakeBrake:
            def __init__(self):
                built.append(self)
                self.closed = False

            def check(self):
                return why

            def close(self):
                self.closed = True
        g = SimpleNamespace(cfg={}, root=None, brake=None, brake_why=None, _brake_sig=None, _brake_busy=False,
                            _creating=lambda: mock.MagicMock(), _announce=lambda text: print(text))
        with mock.patch.object(kbrake, "Brake", FakeBrake), mock.patch.object(kbrake, "available", lambda: (True, "")), \
                mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            gate.Gate.brake_sync(g)
            t0 = time.monotonic()
            while g._brake_busy and time.monotonic() - t0 < 5:
                time.sleep(0.01)
            for t in threading.enumerate():
                if t.name == "arx-kbrake-load":
                    t.join(5)
        return g, out, built

    def test_ready_only_after_the_check(self):
        g, out, built = self._sync(None)
        self.assertIs(g.brake, built[0])
        self.assertIn("freno", out[-1])
        self.assertTrue(out[-1].startswith("▸"))

    def test_a_failed_check_is_not_ready(self):
        g, out, built = self._sync("permission: no")
        self.assertIsNone(g.brake)
        self.assertTrue(built[0].closed)
        self.assertIn("permission: no", g.brake_why)
        self.assertTrue(out[-1].startswith("⚠"))


class IntactIsWhatWasLookedAt(unittest.TestCase):
    def test_none_planted_is_not_a_check_mark(self):
        got = canaries._intact_lines([])
        self.assertFalse(got[0].startswith("✓"))
        self.assertIn("arx canaries plant", got[0])

    def test_all_looked_at(self):
        self.assertEqual(canaries._intact_lines([{"path": "/a"}, {"path": "/b"}]), ["✓ Todos los señuelos intactos."])

    def test_some_could_not_be_looked_at(self):
        got = canaries._intact_lines([{"path": "/a"}, {"path": "", "sealed": True}, {"path": "", "locked": True}])
        self.assertEqual(got[0], "✓ 1 de 3 señuelos intactos.")
        self.assertTrue(any("guardián" in x for x in got[1:]))
        self.assertTrue(any("llave" in x and "⚠" in x for x in got[1:]))

    def test_none_looked_at_is_not_a_check_mark(self):
        got = canaries._intact_lines([{"path": "", "locked": True}])
        self.assertFalse(got[0].startswith("✓"))

    def test_the_command_uses_it(self):
        with mock.patch.object(canaries, "check", lambda persist=True: []), \
                mock.patch.object(canaries, "_load", lambda: {"canaries": []}):
            rc, out = canaries.run_op("check")
        self.assertEqual(rc, 0)
        self.assertFalse(out[0].startswith("✓"))

    def test_an_unreadable_echo_state_is_counted(self):
        from arx.modules import canaryecho
        seen = []

        def broken():
            raise ValueError("estado")
        with mock.patch.object(canaries, "_check_local", lambda persist=True: []), \
                mock.patch.object(canaries.config, "locked", lambda *a, **k: mock.MagicMock()), \
                mock.patch.object(canaryecho, "findings", broken), \
                mock.patch.object(vitals, "swallowed", lambda where, e: seen.append(where)):
            self.assertEqual(canaries.check(False), [])
        self.assertEqual(seen, ["canaries.check"])


if __name__ == "__main__":
    unittest.main()
