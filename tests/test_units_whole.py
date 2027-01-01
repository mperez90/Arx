"""Las unidades de systemd de Arx, siempre enteras: se escriben de golpe y ya en el disco, la que no cabe deja la que había (y se dice), y
la que aparece vacía o a medias la vuelve a escribir Arx, esté en marcha, arrancando o caído.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import custodyboot, dnsearly, gate, guard, integrity, response, safepath, selfprotect, service, tpmlock  # noqa: E402

EXE = "/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz"
MAIN = {"UNIT_PATH": "arx.service", "EARLY_UNIT_PATH": "arx-firewall.service", "DOWN_UNIT_PATH": "arx-down.service",
        "REVIVE_UNIT_PATH": "arx-revive.service", "REVIVE_TIMER_PATH": "arx-revive.timer",
        "SCRUB_UNIT_PATH": "arx-codes-scrub.service", "TXWATCH_UNIT_PATH": "arx-txwatch.service",
        "TXWATCH_TIMER_PATH": "arx-txwatch.timer",
        "SLICE_PATH": "arx.slice", "MAINTENANCE_SLICE_PATH": "arx-maintenance.slice", "AUTO_SERVICE_PATH": "arx-learn.service",
        "AUTO_TIMER_PATH": "arx-learn.timer"}


def sha(data) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


class Units(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.u = os.path.join(self.dir, "system")
        for d in (self.u, os.path.join(self.dir, "state")):
            os.makedirs(d)
        self.ctl, self.out = [], io.StringIO()
        env = {f"ARX_{k}_DIR": os.path.join(self.dir, k.lower()) for k in ("STATE", "CONFIG", "RUN")}
        for p in (mock.patch.dict(os.environ, env), redirect_stdout(self.out),
                  *(mock.patch.object(service, k, os.path.join(self.u, v)) for k, v in MAIN.items()),
                  mock.patch.object(gate, "UNIT_PATH", os.path.join(self.u, "arx-gate.service")),
                  mock.patch.object(dnsearly, "UNIT_PATH", os.path.join(self.u, "arx-dnsearly.service")),
                  mock.patch.object(tpmlock, "UNIT_PATH", os.path.join(self.u, "arx-tpm-lock.service")),
                  mock.patch.object(custodyboot, "UNIT_PATH", os.path.join(self.u, custodyboot.UNIT)),
                  mock.patch.object(service, "_systemd_available", lambda: True), mock.patch.object(service, "_is_root", lambda: True),
                  mock.patch.object(service, "_default_exec", lambda: EXE),
                  mock.patch.object(service, "systemctl", self.systemctl)):
            p.__enter__()
            self.addCleanup(p.__exit__, None, None, None)
        self.addCleanup(config._note_written)
        self.enforce = True
        self.texts = {**service._slice_texts(), **service._unit_texts(EXE, True)}
        self.assertEqual(service.place_units(self.texts), (list(self.texts), []))

    def systemctl(self, *a, **kw):
        self.ctl.append(a)
        return mock.Mock(returncode=0, stdout="")

    def read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def cut(self, path, n=0):
        raw = self.read(path)[:n]
        with open(path, "wb") as f:
            f.write(raw)

    def seals(self):
        return config.read_json(config.state_dir() / "self.json")

    def full(self, only=None, err=errno.ENOSPC):
        """No cabe nada nuevo entre las unidades (o solo la que se diga)."""
        real = safepath.put

        def put(path, *a, **kw):
            if path.startswith(self.u) and only in (None, path):
                raise OSError(err, os.strerror(err), path)
            return real(path, *a, **kw)
        return mock.patch.object(safepath, "put", put)


class Placed(Units):
    def test_they_are_sealed_as_they_are_on_the_disk(self):
        self.assertEqual(self.seals(), {p: sha(t) for p, t in self.texts.items()})
        self.assertFalse((config.state_dir() / service.NEXT_SEALS).exists())
        self.assertEqual({os.stat(p).st_mode & 0o777 for p in self.texts}, {0o644})

    def test_the_one_that_does_not_fit_stays_as_it_was_and_the_others_are_placed(self):
        down = service.DOWN_UNIT_PATH
        with self.full(only=down):
            done, failed = service.place_units({p: t + "# otra\n" for p, t in self.texts.items()})
        self.assertEqual(([p for p, _e in failed], len(done)), ([down], len(self.texts) - 1))
        self.assertEqual(self.read(down).decode(), self.texts[down])
        self.assertEqual(self.seals()[down], sha(self.texts[down]))
        self.assertEqual(self.seals()[service.UNIT_PATH], sha(self.texts[service.UNIT_PATH] + "# otra\n"))
        service.say_not_written(failed)
        self.assertIn(f"no se pudo escribir {down} (No space left on device)", self.out.getvalue())

    def test_a_cut_between_the_unit_and_its_seal_leaves_it_as_arx_s(self):
        real, new = config.write_json, {service.UNIT_PATH: self.texts[service.UNIT_PATH] + "# otra\n"}

        def write(path, *a, **kw):
            if path.name == "self.json":
                raise OSError(errno.ENOSPC, "")
            return real(path, *a, **kw)
        with mock.patch.object(config, "write_json", write):
            done, failed = service.place_units(new)
        self.assertEqual((done, [p for p, _e in failed]), ([service.UNIT_PATH], [str(config.state_dir() / "self.json")]))
        self.assertEqual(service.sealed_units()[service.UNIT_PATH], sha(new[service.UNIT_PATH]))
        self.assertEqual([f for f in service.self_check(dropin_dirs=()) if service.UNIT_PATH in f["detail"]], [])
        self.assertEqual(service.place_units(new), ([service.UNIT_PATH], []))
        self.assertEqual(self.seals()[service.UNIT_PATH], sha(new[service.UNIT_PATH]))

    def test_what_was_about_to_be_written_and_was_not_is_not_a_seal(self):
        config.write_json(config.state_dir() / service.NEXT_SEALS, {service.UNIT_PATH: sha("otra cosa")})
        self.assertEqual(service.sealed_units(), self.seals())

    def test_nothing_is_written_if_it_cannot_be_noted_first(self):
        with mock.patch.object(config, "write_json", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            done, failed = service.place_units({service.UNIT_PATH: "x\n"})
        self.assertEqual((done, len(failed)), ([], 1))
        self.assertEqual(self.read(service.UNIT_PATH).decode(), self.texts[service.UNIT_PATH])


class Orders(Units):
    def test_install_says_so_ends_with_an_error_and_restarts_nothing(self):
        with self.full(), mock.patch.object(service, "install_writers", lambda: []), mock.patch.object(service, "_prereqs_ok", lambda: True):
            self.assertEqual(service.install(EXE, enforce=False), 1)
        self.assertIn(f"no se pudo escribir {service.UNIT_PATH}", self.out.getvalue())
        self.assertEqual({p: self.read(p).decode() for p in self.texts}, self.texts)
        self.assertFalse([c for c in self.ctl if c[0] in ("restart", "enable", "daemon-reload", "start")])

    def test_an_update_says_so_and_ends_with_an_error(self):
        old = self.texts[service.UNIT_PATH].replace("CPUWeight=1000\n", "")
        with open(service.UNIT_PATH, "w") as f:
            f.write(old)
        config.write_json(config.state_dir() / "self.json", {**self.seals(), service.UNIT_PATH: sha(old)})
        run = mock.patch.object(service.runcmd, "run", lambda *a, **k: mock.Mock(returncode=0))
        quiet = mock.patch.multiple(service, _persist_audit_rules=lambda: None)
        p = mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": True})
        p.start()
        self.addCleanup(p.stop)
        with run, quiet, mock.patch.object(selfprotect, "write_dropin", lambda: True):
            with self.full():
                self.assertEqual(service.refresh_maintenance(), 1)
            self.assertEqual(self.read(service.UNIT_PATH).decode(), old)
            self.assertIn("no se pudo escribir", self.out.getvalue())
            self.assertEqual(service.refresh_maintenance(), 0)
            self.assertEqual(self.read(service.UNIT_PATH).decode(), self.texts[service.UNIT_PATH])
        with run, quiet, mock.patch.object(selfprotect, "write_dropin", lambda: False):
            self.assertEqual(service.refresh_maintenance(), 1)

    def test_an_update_writes_again_the_empty_ones(self):
        for p in (service.UNIT_PATH, service.DOWN_UNIT_PATH):
            self.cut(p)
        guard_mode = mock.patch.object(guard, "mode_seen", lambda: True)
        with guard_mode:
            texts = service._units_to_refresh(service.sealed_units())
        self.assertEqual(texts, {p: self.texts[p] for p in (service.UNIT_PATH, service.DOWN_UNIT_PATH)})

    def update(self):
        quiet = mock.patch.multiple(service, _persist_audit_rules=lambda: None)
        with mock.patch.object(service.runcmd, "run", lambda *a, **k: mock.Mock(returncode=0)), quiet, \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": False}):
            self.ctl.clear()
            return service.refresh_maintenance()

    def test_an_update_brings_the_units_that_are_new_in_it(self):
        new = (service.TXWATCH_UNIT_PATH, service.TXWATCH_TIMER_PATH, service.SCRUB_UNIT_PATH)
        for p in new:
            os.unlink(p)
        config.write_json(config.state_dir() / "self.json", {p: s for p, s in self.seals().items() if p not in new})
        self.assertEqual(self.update(), 0)
        self.assertEqual({p: self.read(p).decode() for p in new}, {p: self.texts[p] for p in new})
        self.assertEqual({p: self.seals()[p] for p in new}, {p: sha(self.texts[p]) for p in new})
        self.assertIn(("enable", "--now", "arx-txwatch.timer"), self.ctl)
        self.assertEqual([c for c in self.ctl if c[0] == "enable" and c[-1] != "arx-txwatch.timer"], [])
        self.assertEqual(service.self_check(dropin_dirs=()), [])
        self.assertEqual(self.update(), 0)
        self.assertEqual(self.ctl, [])           # la siguiente ya no trae nada nuevo

    def without_the_new(self, sealed=False):
        new = (service.TXWATCH_UNIT_PATH, service.TXWATCH_TIMER_PATH, service.SCRUB_UNIT_PATH)
        for p in new:
            os.unlink(p)
        if not sealed:
            config.write_json(config.state_dir() / "self.json", {p: s for p, s in self.seals().items() if p not in new})
        return new

    ENABLE = ("enable", "--now", "arx-txwatch.timer")

    def test_a_new_unit_ends_up_enabled_wherever_the_update_was_cut(self):
        real = config.write_json

        def cut_at(name):
            def write(path, *a, **k):
                if path.name == name:
                    raise KeyboardInterrupt
                return real(path, *a, **k)
            return mock.patch.object(config, "write_json", write)
        for cut in (cut_at(service.UNITS_OWED), cut_at(service.NEXT_SEALS), cut_at("self.json"),
                    mock.patch.object(service, "enable_owed", side_effect=KeyboardInterrupt)):
            with self.subTest(str(cut)):
                self.without_the_new()
                with cut, self.assertRaises(KeyboardInterrupt):
                    self.update()
                self.assertEqual(self.update(), 0)
                self.assertIn(self.ENABLE, self.ctl)
                self.assertEqual(service.self_check(dropin_dirs=()), [])
                self.assertEqual((self.update(), self.ctl), (0, []))

    def test_what_systemd_did_not_enable_is_enabled_later_by_the_guard(self):
        self.without_the_new()
        with mock.patch.object(service, "systemctl", lambda *a, **k: mock.Mock(returncode=1)):
            self.assertEqual(self.update(), 1)                   # la orden lo dice
            self.assertEqual(service.mended_findings(), [])
        self.assertEqual(service.mended_findings(), [])
        self.assertIn(self.ENABLE, self.ctl)
        self.ctl.clear()
        service.mended_findings()
        self.assertEqual(self.ctl, [])

    def test_the_guard_writes_what_the_update_did_not_get_to_write(self):
        new = self.without_the_new()
        with mock.patch.object(service, "place_units", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.update()
        self.ctl.clear()
        with self.full():
            self.assertEqual(service.mended_findings(), [])
        self.assertEqual(self.ctl, [])                           # sin nada nuevo en su sitio, systemd no lee nada
        self.assertEqual(service.mended_findings(), [])
        self.assertTrue(all(os.path.exists(p) for p in new))
        self.assertIn(self.ENABLE, self.ctl)
        self.assertEqual(service.self_check(dropin_dirs=()), [])
        self.ctl.clear()
        service.mended_findings()
        self.assertEqual(self.ctl, [])

    def test_what_a_downgrade_took_out_comes_back_with_the_update(self):
        new = self.without_the_new(sealed=True)
        with open(os.path.join(os.path.dirname(__file__), "..", "packaging", "pkg-stop.sh"), encoding="utf-8", newline="\n") as f:
            sh = f.read().replace("/var/lib/arx", str(config.state_dir())).replace("/etc/systemd/system", self.u)
        before = self.seals()
        subprocess.run(["sh", "-c", sh + "\narx_unseal_units"], check=True)
        gone = {p: s for p, s in before.items() if p in new}
        self.assertEqual({**self.seals(), **gone}, before)
        self.assertEqual([p for p in new if p in self.seals()], [])
        self.assertEqual(oct(os.stat(config.state_dir() / "self.json").st_mode & 0o777), "0o600")
        self.assertEqual(self.update(), 0)
        self.assertTrue(all(os.path.exists(p) for p in new))
        self.assertIn(self.ENABLE, self.ctl)
        self.assertEqual(service.self_check(dropin_dirs=()), [])

    def test_an_update_does_not_put_back_one_that_someone_took_away(self):
        os.unlink(service.TXWATCH_TIMER_PATH)
        self.assertEqual(self.update(), 0)
        self.assertFalse(os.path.exists(service.TXWATCH_TIMER_PATH))
        self.assertTrue([f for f in service.self_check(dropin_dirs=()) if service.TXWATCH_TIMER_PATH in f["detail"]])

    EARLY = ("arx-tpm-lock.service", "arx-early-custody.service")

    def without_the_early_read(self):
        early = (tpmlock.UNIT_PATH, custodyboot.UNIT_PATH)
        for path in early:
            os.unlink(path)
        config.write_json(config.state_dir() / "self.json", {p: s for p, s in self.seals().items() if p not in early})

    def whole(self):
        for path in (tpmlock.UNIT_PATH, custodyboot.UNIT_PATH):
            self.assertEqual(self.read(path).decode(), self.texts[path])
            self.assertEqual(self.seals()[path], sha(self.texts[path]))
        for unit in self.EARLY:
            self.assertTrue(any(c[0] == "enable" and unit in c for c in self.ctl), (unit, self.ctl))
        self.assertFalse(os.path.exists(config.state_dir() / service.UNITS_OWED))

    def test_an_update_brings_the_early_read_of_the_gate_enabled(self):
        self.without_the_early_read()
        self.assertEqual(self.update(), 0)
        self.whole()
        self.assertEqual((self.update(), self.ctl), (0, []))
        real = config.write_json

        def write(path, *a, **k):
            if path.name == "self.json":
                raise KeyboardInterrupt
            return real(path, *a, **k)
        self.without_the_early_read()
        with mock.patch.object(config, "write_json", write), self.assertRaises(KeyboardInterrupt):
            self.update()
        self.assertEqual(self.update(), 0)
        self.whole()

    def test_without_the_gate_there_is_no_early_read_to_bring(self):
        self.without_the_early_read()
        os.unlink(gate.UNIT_PATH)
        self.assertNotIn(tpmlock.UNIT_PATH, service._units_to_refresh(self.seals()))
        self.ctl.clear()
        service.mended_findings()
        self.assertFalse(os.path.exists(tpmlock.UNIT_PATH))
        self.assertEqual(self.ctl, [])

    def test_turning_the_gate_on_writes_nothing_that_is_already_the_update_s(self):
        self.without_the_early_read()
        integrity.register_own(gate.UNIT_PATH, self.read(gate.UNIT_PATH).decode())     # como la deja quien la puso
        self.ctl.clear()
        before = self.seals()
        with mock.patch.object(service, "place_units", side_effect=AssertionError):
            self.assertTrue(gate.install_unit(EXE))
        self.assertEqual((self.seals(), self.ctl), (before, []))
        self.assertEqual(service.mended_findings(), [])       # la pone el guardián, sin que nadie haga nada
        self.whole()
        self.ctl.clear()
        service.mended_findings()
        self.assertEqual(self.ctl, [])

    def test_the_guard_does_not_put_back_the_early_read_that_someone_took_away(self):
        os.unlink(tpmlock.UNIT_PATH)
        service.mended_findings()
        self.assertFalse(os.path.exists(tpmlock.UNIT_PATH))
        self.assertTrue([f for f in service.self_check(dropin_dirs=()) if tpmlock.UNIT_PATH in f["detail"]])

    def test_the_first_time_the_gate_brings_its_early_read(self):
        self.without_the_early_read()
        os.unlink(gate.UNIT_PATH)
        self.ctl.clear()
        self.assertTrue(gate.install_unit(EXE))
        self.whole()

    def test_the_gate_and_the_dns_watch_say_so_too(self):
        for mod in (gate, dnsearly, tpmlock, custodyboot):
            with self.full(), mock.patch.object(service, "_seal_extra") as seal:
                self.assertFalse(mod.install_unit("/usr/bin/otro"))
            self.assertFalse(seal.called)
            self.assertEqual(self.read(mod.UNIT_PATH).decode(), self.texts[mod.UNIT_PATH])
            self.assertIn(f"no se pudo escribir {mod.UNIT_PATH}", self.out.getvalue())


class Mended(Units):
    def test_empty_or_cut_short_is_written_again_and_told(self):
        for path in self.texts:
            for n in (0, 1, len(self.texts[path]) // 2, len(self.texts[path]) - 1):
                with self.subTest(unit=os.path.basename(path), left=n), mock.patch.object(guard, "mode_seen", lambda: True):
                    self.cut(path, n)
                    self.ctl.clear()
                    found = service.mended_findings()
                    self.assertEqual(self.read(path).decode(), self.texts[path])
                    self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_tamper", "high")])
                    self.assertIn(path, found[0]["detail"])
                    self.assertEqual(self.ctl, [("daemon-reload",)])
                    self.assertEqual(service.mended_findings(), [])

    def test_the_guard_comes_back_with_the_mode_it_had(self):
        for mode in (True, False):
            for n in (0, 40):
                self.cut(service.UNIT_PATH, n)
                with mock.patch.object(guard, "mode_seen", lambda mode=mode: mode):
                    self.assertEqual(service.mend_units(), [service.UNIT_PATH])
                self.assertEqual("guard --enforce" in self.read(service.UNIT_PATH).decode(), mode)
        self.cut(service.UNIT_PATH, self.texts[service.UNIT_PATH].index(" guard --enforce") + len(" guard"))   # no dice el modo
        with mock.patch.object(guard, "mode_seen", lambda: True):
            self.assertEqual(service.mend_units(), [service.UNIT_PATH])
        self.assertIn("guard --enforce", self.read(service.UNIT_PATH).decode())
        self.cut(service.UNIT_PATH)      # sin haber corrido nunca: el que se pidió al instalar
        config.write_json(service._pending_path(), {"enforce": True})
        with mock.patch.object(guard, "mode_seen", lambda: None):
            service.mend_units()
        self.assertIn("guard --enforce", self.read(service.UNIT_PATH).decode())
        service._pending_path().unlink()
        for left, mode in ((" guard", False), (" guard --enforce\n", True)):      # ni eso: el que se lea en lo que queda
            self.cut(service.UNIT_PATH, self.texts[service.UNIT_PATH].index(" guard --enforce") + len(left))
            with mock.patch.object(guard, "mode_seen", lambda: None):
                self.assertEqual(service.mend_units(), [service.UNIT_PATH])
            self.assertEqual("guard --enforce" in self.read(service.UNIT_PATH).decode(), mode)
            self.assertEqual(service.place_units(self.texts)[1], [])

    def test_how_arx_is_started_is_read_from_a_unit_of_its_own(self):
        with open(gate.UNIT_PATH, "w") as f:
            f.write(self.texts[gate.UNIT_PATH].replace(EXE, "/opt/otro"))
        self.cut(service.UNIT_PATH)
        with mock.patch.object(service, "_default_exec", lambda: "/opt/desde/aqui"), mock.patch.object(guard, "mode_seen", lambda: True):
            self.assertEqual(service.mend_units(), [service.UNIT_PATH])
        self.assertEqual(self.read(service.UNIT_PATH).decode(), self.texts[service.UNIT_PATH])

    def test_all_of_them_at_once(self):
        for path in self.texts:
            self.cut(path)
        with mock.patch.object(guard, "mode_seen", lambda: True):
            self.assertEqual(sorted(service.mend_units()), sorted(self.texts))
        self.assertEqual({p: self.read(p).decode() for p in self.texts}, self.texts)

    def test_what_is_something_else_is_not_touched(self):
        for path in self.texts:
            other = self.texts[path].replace("[Unit]", "[Unit]\n# del administrador", 1)[:200]
            with self.subTest(unit=os.path.basename(path)):
                with open(path, "w") as f:
                    f.write(other)
                self.assertEqual(service.mend_units(), [])
                self.assertEqual(self.read(path).decode(), other)
                with open(path, "w") as f:
                    f.write(self.texts[path])
        os.unlink(service.DOWN_UNIT_PATH)        # quitada: no está cortada (lo dice self_check)
        self.assertEqual(service.mend_units(), [])
        self.assertFalse(os.path.exists(service.DOWN_UNIT_PATH))

    def test_the_others_are_mended_even_if_the_guard_s_is_something_else(self):
        for exec_start in ("/bin/true", "/opt/otro guard --enforce"):
            other = f"[Service]\nExecStart={exec_start}\n".encode()
            with open(service.UNIT_PATH, "wb") as f:
                f.write(other)
            self.cut(gate.UNIT_PATH)
            self.assertEqual(gate._main_exec(), EXE)      # lo que dice una unidad que Arx no selló no cuenta
            self.assertEqual(service.mend_units(), [gate.UNIT_PATH])
            self.assertEqual(self.read(gate.UNIT_PATH).decode(), self.texts[gate.UNIT_PATH])
            self.assertEqual(self.read(service.UNIT_PATH), other)
            self.assertEqual(list(service._units_to_refresh(service.sealed_units())), [])

    def test_what_arx_did_not_seal_is_not_touched(self):
        sealed = self.seals()
        sealed.pop(service.DOWN_UNIT_PATH)
        config.write_json(config.state_dir() / "self.json", sealed)
        self.cut(service.DOWN_UNIT_PATH)
        self.assertEqual(service.mend_units(), [])
        config.write_json(config.state_dir() / "self.json", {})
        self.cut(service.UNIT_PATH)
        self.assertEqual(service.mend_units(), [])

    def test_if_it_still_does_not_fit_it_is_said_and_tried_again(self):
        self.cut(service.DOWN_UNIT_PATH)
        with self.full():
            self.assertEqual(service.mend_units(), [])
        self.assertIn("no se pudo escribir", self.out.getvalue())
        self.assertEqual(self.ctl, [])
        self.assertEqual(service.mend_units(), [service.DOWN_UNIT_PATH])

    def test_the_guard_looks_at_them_before_it_enables_anything(self):
        """`systemctl unmask` borra una unidad vacía: primero se escribe."""
        self.cut(gate.UNIT_PATH)
        seen = []
        with mock.patch.object(selfprotect, "_keep_unit_files", lambda: seen.append(self.read(gate.UNIT_PATH)) or ([], [])), \
                mock.patch.multiple(selfprotect, keep_slices=lambda *a, **k: [], settings=lambda cfg: {"enabled": True},
                                    _in_guard_unit=lambda: True, foreign_dropins=lambda *a, **k: []), \
                mock.patch.object(gate, "keep_own_limits", lambda *a, **k: []):
            out = selfprotect.keep_units({}, st={})
        self.assertEqual([s.decode() for s in seen], [self.texts[gate.UNIT_PATH]])
        self.assertEqual(len([f for f in out if gate.UNIT_PATH in f["detail"]]), 1)


class AtBoot(Units):
    def wanted(self):
        d = os.path.join(self.u, "multi-user.target.wants")
        os.makedirs(d)
        os.symlink("../arx.service", os.path.join(d, "arx.service"))

    def boot(self):
        self.ctl.clear()
        with mock.patch.object(response, "boot_restore", lambda: "ok"), mock.patch.object(guard, "mode_seen", lambda: True), \
                mock.patch.object(selfprotect, "mounts_to_come", lambda paths: self.away):
            self.assertEqual(service.run("restore"), 0)

    def setUp(self):
        super().setUp()
        self.away = []

    def test_an_enabled_guard_is_started(self):
        self.wanted()
        self.cut(service.UNIT_PATH)
        self.boot()
        self.assertEqual(self.ctl, [("daemon-reload",), ("start", "--no-block", "arx.service")])
        self.boot()
        self.assertEqual(self.ctl, [])        # entera: no hay nada que hacer

    def test_a_disabled_one_is_only_written(self):
        self.cut(service.UNIT_PATH)
        self.boot()
        self.assertEqual(self.ctl, [("daemon-reload",)])

    def test_another_unit_does_not_start_the_guard(self):
        self.wanted()
        self.cut(service.DOWN_UNIT_PATH)
        self.boot()
        self.assertEqual(self.ctl, [("daemon-reload",)])

    def test_without_this_boot_s_state_nothing_is_touched(self):
        self.wanted()
        self.cut(service.UNIT_PATH)
        self.away = ["/var"]
        self.boot()
        self.assertEqual((self.ctl, self.read(service.UNIT_PATH)), ([], b""))

    def test_a_failure_here_never_stops_the_restore(self):
        with mock.patch.object(service, "mend_units", side_effect=RuntimeError):
            self.boot()

    def test_the_timer_that_brings_it_back_mends_it_first(self):
        text = self.texts[service.REVIVE_UNIT_PATH]
        self.assertIn(f"ExecStartPre=-{EXE} service mend\n", text)
        self.assertLess(text.index("service mend"), text.index("start arx.service"))
        self.cut(service.UNIT_PATH)
        with mock.patch.object(guard, "mode_seen", lambda: True):
            self.assertEqual(service.run("mend"), 0)
        self.assertEqual(self.read(service.UNIT_PATH).decode(), self.texts[service.UNIT_PATH])


if __name__ == "__main__":
    unittest.main()
