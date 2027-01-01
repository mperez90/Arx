"""0.1.2 · alta12: quitar Arx y todo lo que guarda (`sudo arx uninstall`, y `apt purge arx` por el gancho de dpkg).

· El contador de Arx en el TPM se borra (NV_UndefineSpace); el que se cree después nace por encima del que hubo.
· En orden: el permiso, el registro sellado cerrado y avisado, los servicios parados, el estado borrado, los conjuntos
  fijados quitados y el contador, lo último. Un corte en cualquier paso deja lo de después sin hacer, y una instalación
  nueva no empieza libre mientras quede el contador.
· Hecho entero, lo siguiente es una instalación nueva: el alta sin las 12 palabras y el gate, una primera vez.
· El gancho de dpkg lo hace en un purge de Arx, y no en un remove ni en el purge de otro paquete.
Corre con:  python3 scripts/run_tests.py -k alta12_retirada
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, tpmseal  # noqa: E402
from arx.modules import selfprotect, service, uninstall  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402
from test_0112_cuentas_purga_tpm import Bpffs, _WithTPM  # noqa: E402
import _nohost  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class TheCounterComesOff(_WithTPM):
    def test_removed_it_is_gone_and_the_next_one_is_born_above_it(self):
        self.sealed(times=4)
        self.assertTrue(tpmseal.nv_remove())
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertFalse(tpmseal.nv_remove())                          # ya no estaba
        self.assertEqual(self.counter.ensure(), 5)

    def test_without_a_tpm_there_is_none_to_remove(self):
        with mock.patch.object(tpmseal, "available", lambda: False):
            self.assertIsNone(tpmseal.nv_remove())

    def test_a_tpm_that_does_not_remove_it_says_so_and_keeps_it(self):
        self.sealed()
        real = self.tpm.xfer
        self.tpm.xfer = lambda cmd: (0x9A2, b"") if cmd[6:10] == (0x122).to_bytes(4, "big") else real(cmd)
        with self.assertRaises(tpmseal.TPMError):
            tpmseal.nv_remove()
        self.assertEqual(tpmseal._nv_seen(), 3)


def _permit(live=True):
    return {"what": "remove", "to": None, "by": "mperez", "until": time.time() + (600 if live else -1),
            "used_at": None, "gate": True}


class Uninstalling(_WithTPM, _Gate):
    """Con el gate de verdad (el del arnés), el TPM y bpffs falsos; parar los servicios es parar ese gate."""

    SET = "/sys/fs/bpf/arx-sec-1"

    def setUp(self):
        super().setUp()
        _nohost.own_root(self)
        self.fs = Bpffs(self)
        tpmseal._keys.clear()
        self.addCleanup(tpmseal._keys.clear)
        self.notified = []
        for p in (mock.patch.object(uninstall.os, "geteuid", lambda: 0),
                  mock.patch.object(service, "uninstall", self._services_stop),
                  mock.patch("arx.notify.send", lambda text, cfg=None, **kw: self.notified.append(text) or {}),
                  mock.patch.object(uninstall, "GATE_GONE_WAIT_S", 0.5),
                  mock.patch.dict(selfprotect._at_start, {"sets": False})):
            p.start()
            self.addCleanup(p.stop)
        self.start()
        self.k.sec = self.fs.make(self.SET, gate=self.k._me())
        self.assertEqual(tpmseal._nv_seen(), 1)                       # el contador de esta instalación

    def _services_stop(self):
        if self.k is not None:
            self.k.close()
            self.k = None
        return 0

    def run_it(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = uninstall.run()
        return rc, out.getvalue()

    def fresh(self):
        """Lo que ve una instalación nueva en este servidor."""
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        return accounts.governed_traces(scope="install")

    def test_it_goes_in_this_order(self):
        done = []
        with mock.patch.multiple(uninstall, **{"_" + n: (lambda n: lambda ctx: done.append(n))(n)
                                               for n in uninstall.STEPS}):
            rc, _ = self.run_it()
        self.assertEqual((rc, done), (0, ["permit", "close_log", "stop", "state", "sets", "counter"]))

    def test_without_the_permit_nothing_is_done(self):
        later = []
        with mock.patch.multiple(uninstall, **{"_" + n: (lambda n: lambda ctx: later.append(n))(n)
                                               for n in uninstall.STEPS[1:]}):
            rc, out = self.run_it()
        self.assertEqual((rc, later), (uninstall.DENIED, []))
        self.assertIn("authorize-upgrade --remove", out)
        self.assertEqual(tpmseal._nv_seen(), 1)

    def test_done_whole_what_comes_next_is_a_new_installation(self):
        self.k.permits["remove"] = _permit()
        self.fs.make("/sys/fs/bpf/arx-sec-7").vacate((1, 0, 1))            # uno que nadie sujeta
        rc, out = self.run_it()
        self.assertEqual(rc, 0, out)
        self.assertIn("sudo apt purge arx", out)
        self.assertEqual(self.notified[0].count("desinstalado por mperez"), 1, self.notified)
        for d in (os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"]):
            self.assertFalse(os.path.exists(d), d)
        self.assertEqual((self.fs.sets, self.tpm.nv), ({}, {}))
        self.assertEqual(self.fresh(), [])                                   # el alta, sin las 12 palabras
        k = selfprotect.Keeper(selfprotect.gate_config())                    # y el gate, una primera vez
        self.assertEqual(k.auth_seal, "empty")
        said = [(e["action"], e.get("counter")) for e in k.events if e["action"].startswith("self_state_")]
        self.assertEqual(said, [("self_state_sealed", tpmseal._nv_seen())])     # anotado al registro encadenado
        self.assertEqual(k.auth.get("first_counter"), tpmseal._nv_seen())
        self.assertGreater(k.auth["first_counter"], 1)

    def test_it_closes_the_sealed_log_before_anything_goes(self):
        self.k.permits["remove"] = _permit()
        seen = []
        real = uninstall._stop

        def stop(ctx):
            from arx.modules import logchain, response
            seen.extend(r.get("by") for r in logchain.records(response._incidents_path(), ("arx_uninstalled",)))
            return real(ctx)
        with mock.patch.object(uninstall, "_stop", stop):
            self.assertEqual(self.run_it()[0], 0)
        self.assertEqual(seen, ["mperez"])

    def test_a_cut_in_the_middle_of_the_files_lands_on_the_strict_side(self):
        """Lo de /etc/arx ya borrado y lo de /var/lib/arx aún no: el gate que vuelve no lo da por una primera vez."""
        self.k.permits["remove"] = _permit()
        real, n = uninstall.fswalk.rmtree, []

        def second_fails(path, **kw):
            n.append(path)
            return len(n) != 2 and real(path, **kw)
        rmdir = os.rmdir

        def its_reason(path, *a, **kw):
            if n[1:2] == [path]:
                raise OSError(5, "Input/output error")
            return rmdir(path, *a, **kw)
        with mock.patch.object(uninstall.fswalk, "rmtree", second_fails), mock.patch.object(os, "rmdir", its_reason):
            rc, out = self.run_it()
        self.assertEqual(rc, 1, out)
        self.assertNotEqual(self.fresh(), [])
        k = selfprotect.Keeper(selfprotect.gate_config())
        self.assertNotEqual(k.auth_seal, "empty")
        self.assertIsNone(k.auth.get("first_counter"))

    def test_without_a_tpm_a_cut_after_any_file_deleted_leaves_a_trace(self):
        """Sin contador del TPM que lo diga: un corte tras cada fichero borrado deja siempre una huella (la marca del
        borrado a medias, lo último), y el alta no empieza libre."""
        self._services_stop()
        self.fs.sets.clear()                                                # sin conjuntos: solo los ficheros dicen
        with open(os.path.join(os.environ["ARX_STATE_DIR"], "baseline.json"), "w") as f:
            f.write("{}")                                                   # algo que no es huella
        ctx = {"dirs": uninstall._dirs(), "by": "mperez"}
        real = os.unlink
        with mock.patch.object(tpmseal, "available", lambda: False):
            for k in range(1, 40):
                n = [0]

                def cut_at(path, *a, k=k, **kw):
                    n[0] += 1
                    if n[0] == k:
                        raise OSError(5, "Input/output error")
                    return real(path, *a, **kw)
                with mock.patch.object(uninstall.os, "unlink", cut_at):
                    why = uninstall._state(ctx)
                if why is None:
                    break
                self.assertNotEqual(accounts.governed_traces(scope="install"), [], k)
            self.assertIsNone(why)
            self.assertEqual(self.fresh(), [])
        self.assertGreater(k, 3)

    def test_repeated_after_a_cut_nothing_is_left(self):
        """Cortado a mitad del borrado, `sudo arx uninstall` otra vez lo acaba: ni la marca queda."""
        self.k.permits["remove"] = _permit()
        real, n = os.unlink, [0]

        def third_fails(path, *a, **kw):
            n[0] += 1
            if n[0] == 3:
                raise OSError(5, "Input/output error")
            return real(path, *a, **kw)
        with mock.patch.object(uninstall.os, "unlink", third_fails):
            rc, out = self.run_it()
        self.assertEqual(rc, 1, out)
        self.assertTrue(os.path.exists(os.path.join(os.environ["ARX_STATE_DIR"], uninstall.UNFINISHED_MARK)))
        self.assertIn("uninstall_unfinished", accounts.governed_traces(scope="install"))
        rc, out = self.run_it()                                              # otra vez: ya sin cuentas, sin permiso
        self.assertEqual(rc, 0, out)
        self.assertIn("según lo apuntado", self.notified[-1])
        self.assertIn("la terminó ahora uid", self.notified[-1])            # y quién la terminó
        for d in (os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"]):
            self.assertFalse(os.path.exists(d), d)
        self.assertEqual((self.fs.sets, self.tpm.nv), ({}, {}))
        self.assertEqual(self.fresh(), [])

    def test_the_mark_goes_last_also_when_the_state_is_reached_through_a_link(self):
        """El directorio de estado por un enlace (en macOS, /var es /private/var): la marca se borra la última igual."""
        self._services_stop()
        self.fs.sets.clear()
        real = os.environ["ARX_STATE_DIR"]
        link = real + "-enlace"
        os.symlink(real, link)
        self.addCleanup(os.unlink, link)
        for i in range(5):
            with open(os.path.join(real, f"cosa{i}.json"), "w") as f:
                f.write("{}")                                               # lo que no es huella, que va primero
        os.symlink(os.path.join(real, uninstall.UNFINISHED_MARK), os.path.join(real, "otra"))   # un enlace a ella, no es ella
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": link}), \
                mock.patch.object(tpmseal, "available", lambda: False):
            ctx = {"dirs": uninstall._dirs(), "by": "mperez"}
            real_unlink = os.unlink
            for k in range(1, 60):
                n = [0]

                def cut_at(path, *a, k=k, **kw):
                    n[0] += 1
                    if n[0] == k:
                        raise OSError(5, "Input/output error")
                    return real_unlink(path, *a, **kw)
                with mock.patch.object(uninstall.os, "unlink", cut_at):
                    why = uninstall._state(ctx)
                if why is None:
                    break
                self.assertTrue(os.path.exists(os.path.join(link, uninstall.UNFINISHED_MARK)), k)
        self.assertIsNone(why)
        self.assertFalse(os.path.lexists(os.path.join(real, "otra")))

    def test_without_accounts_no_permit_is_asked_and_root_is_who_did_it(self):
        self._services_stop()
        os.unlink(config.config_dir() / "accounts.json")
        cfg = config.load_config_disk()
        cfg.pop("accounts_since", None)
        config.save_config(cfg)
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        with mock.patch.object(accounts, "governed", lambda: False), \
                mock.patch("arx.modules.upgrade_permit.permitted", lambda what, *a, **k: {}):
            rc, out = self.run_it()
        self.assertEqual(rc, 0, out)
        self.assertIn("desinstalado por root", self.notified[0])

    def test_as_a_normal_user_it_does_nothing(self):
        with mock.patch.object(uninstall.os, "geteuid", lambda: 1000):
            rc, out = self.run_it()
        self.assertEqual(rc, 1)
        self.assertIn("sudo arx uninstall", out)
        self.assertEqual(tpmseal._nv_seen(), 1)


def _cut_at(at):
    def test(self):
        """Un corte en ese paso: lo de después, sin hacer; el contador sigue y una instalación nueva no empieza libre."""
        self.k.permits["remove"] = _permit()
        later = []
        after = uninstall.STEPS[uninstall.STEPS.index(at) + 1:]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(uninstall, "_" + at, lambda ctx: "corte"))
            for n in after:
                stack.enter_context(mock.patch.object(uninstall, "_" + n, (lambda n: lambda ctx: later.append(n))(n)))
            rc, out = self.run_it()
        self.assertEqual((rc, later), (1, []))
        self.assertIn("12 palabras", out)
        self.assertTrue(tpmseal._nv_seen())                                  # el contador, ahí
        self.assertNotEqual(self.fresh(), [])                                # el alta pide las 12 palabras
    test.__name__ = f"test_a_cut_at_{at}_leaves_the_rest_undone_and_no_free_installation"
    return test


for _at in uninstall.STEPS[1:]:
    setattr(Uninstalling, f"test_a_cut_at_{_at}_leaves_the_rest_undone_and_no_free_installation", _cut_at(_at))


class TheServiceLeavesNothingOfArx(unittest.TestCase):
    """`arx service uninstall` (el prerm del paquete, también en un purge): las reglas de auditd de Arx cargadas en el
    núcleo, sus directorios de drop-ins vacíos (también el del gate), ninguna unidad suya «failed» y sus slices
    vacías paradas."""

    def setUp(self):
        from _core_fixture import _isolate
        _isolate(self)
        self.calls, self.rmdirs = [], []
        self.root = _nohost.own_root(self)
        from arx.modules import auditnl, kshield, maintenance, profile, ransomcanary, response, sensors
        stubs = [mock.patch.object(service, "_systemd_available", lambda: True),
                 mock.patch.object(service, "_is_root", lambda: True),
                 mock.patch.object(service, "systemctl", self._systemctl),
                 mock.patch.object(service, "_seal_extra", lambda paths, add: None),
                 mock.patch.object(service, "_gate_holds_removal", lambda: False),
                 mock.patch.object(service, "PLANNED_STOP", os.path.join(os.environ["ARX_STATE_DIR"], "stop")),
                 mock.patch.object(service.os, "rmdir", lambda d, *a, real=os.rmdir, **k: self.rmdirs.append(d)
                                   if str(d).startswith(self.root) else real(d, *a, **k)),
                 mock.patch.object(selfprotect, "settings", lambda cfg=None: {"enabled": False}),
                 mock.patch.object(selfprotect, "remove_dropin", lambda: None),
                 mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: None),
                 mock.patch.object(selfprotect, "release_relay", lambda wait=0.0: None),
                 mock.patch.object(auditnl, "restore_held", lambda: 0),
                 mock.patch.object(kshield, "PinStore", mock.Mock()),
                 mock.patch.object(maintenance, "stop_all", lambda: None),
                 mock.patch.object(ransomcanary, "remove_all", lambda: 0),
                 mock.patch.object(profile, "release_all", lambda: None),
                 mock.patch.object(response, "release_all_confinements", lambda: 0),
                 mock.patch.object(service.runcmd, "tool", lambda name: None),
                 mock.patch.object(sensors, "remove_loaded_rules", lambda: self.calls.append(("rules",)) or 0),
                 mock.patch.object(sensors, "remove_audit_rules_file", lambda: self.calls.append(("rules_file",)))]
        for p in stubs:
            p.start()
            self.addCleanup(p.stop)
        from _stopped import stopped_for
        stopped_for(self)      # systemd contesta al show: sus unidades, paradas y sin nadie en su cgroup
        self.cg = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.cg, True)
        p = mock.patch.object(service, "CGROUP_FS", self.cg)
        p.start()
        self.addCleanup(p.stop)
        self.populated = {"arx.slice": "0", "arx.slice/arx-maintenance.slice": "0", "arxconfine.slice": "1"}
        for cg, v in self.populated.items():
            os.makedirs(os.path.join(self.cg, cg))
            with open(os.path.join(self.cg, cg, "cgroup.events"), "w") as f:
                f.write(f"populated {v}\nfrozen 0\n")

    def _systemctl(self, *args, **kw):
        self.calls.append(args)
        out = ""
        if args[:3] == ("show", "-p", "ControlGroup"):
            out = {"arx.slice": "/arx.slice", "arx-maintenance.slice": "/arx.slice/arx-maintenance.slice",
                   "arxconfine.slice": "/arxconfine.slice"}.get(args[-1], "")
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")

    def run_it(self):
        with redirect_stdout(io.StringIO()):
            return service.uninstall()

    def test_nor_its_proxy_its_slice_limits_or_its_learn_timer(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        proxy = os.path.join(d, "arx.service.d", "60-arx-proxy.conf")
        sl = os.path.join(d, "arx.slice")
        limits = os.path.join(sl + ".d", "60-arx-limits.conf")
        timer = os.path.join(d, "arx-learn.timer")
        for p in (proxy, limits, timer):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").close()
        with mock.patch.object(service, "PROXY_DROPIN", proxy), mock.patch.object(service, "SLICE_PATH", sl), \
                mock.patch.object(service, "AUTO_TIMER_PATH", timer):
            self.assertEqual(self.run_it(), 0)
        self.assertFalse(os.path.exists(proxy))
        self.assertFalse(os.path.exists(limits))
        self.assertFalse(os.path.exists(timer))
        self.assertIn(("disable", "--now", "arx-learn.timer"), self.calls)   # no apunta a un programa que ya no está

    def test_what_arx_notes_of_itself_is_forgotten_with_the_gate_still_there(self):
        """El gate firma lo que Arx apunta de sí mismo: todo lo que la retirada olvida va antes de pararlo."""
        from arx import stateseal
        from arx.modules import custodyboot, gate, ransomcanary, tpmlock
        seen = []

        def note(what):
            seen.append((what, stateseal._st["removing"], ("disable", "--now", "arx-gate") in self.calls))
        with mock.patch.object(service, "_seal_extra", lambda paths, add: [note(p) for p in paths]), \
                mock.patch.object(service, "remove_auto_timer", lambda left: note("timer")), \
                mock.patch.object(ransomcanary, "remove_all", lambda: note("canaries") or 0):
            self.assertEqual(self.run_it(), 0)
        self.assertEqual({w for w, *_ in seen},
                         {service.DNSEARLY_UNIT_PATH, gate.UNIT_PATH, tpmlock.UNIT_PATH, custodyboot.UNIT_PATH, "timer",
                          "canaries"})
        self.assertEqual({s[1:] for s in seen}, {(True, False)})
        self.assertIn(("disable", "--now", "arx-gate"), self.calls)
        self.assertFalse(stateseal._st["removing"])                 # y solo mientras dura

    def test_what_goes_once_the_gate_has_stopped_is_forgotten_before(self):
        """Su regla de auditd y sus drop-ins de vigilancia y de confinamiento se quitan con el gate ya parado: dejan de
        estar apuntados antes. Lo que se queda en el servidor sigue apuntado."""
        from arx.modules import custodyready, integrity, sensors
        goes = {str(sensors.ARX_AUDIT_RULES), "/etc/systemd/system/a.service.d/90-arx-profile.conf",
                "/etc/systemd/system/b.service.d/90-arx-confine.conf",
                "/etc/systemd/system/b.service.d/90-arx-nftset.conf"}
        stays = {"/etc/sysctl.d/90-arx-hardening.conf", "/etc/ssh/sshd_config.d/90-arx.conf"}
        stop, forgotten, custody, removed = ("disable", "--now", "arx-gate"), set(), [], []
        with mock.patch.object(integrity, "own_artifacts", lambda: dict.fromkeys(goes | stays, "0" * 64)), \
                mock.patch.object(custodyready, "release_all", lambda: custody.append(stop in self.calls) or []), \
                mock.patch.object(service, "_seal_extra",
                                  lambda paths, add: forgotten.update((p, stop in self.calls) for p in paths)), \
                mock.patch.object(service, "_taken", lambda p, left, rmdir=False: rmdir or removed.append(str(p))):
            self.assertEqual(self.run_it(), 0)
        self.assertLessEqual(goes - {str(sensors.ARX_AUDIT_RULES)}, set(removed))    # aunque su estado no los nombre
        self.assertFalse(stays & set(removed))
        self.assertEqual({(p, b) for p, b in forgotten if p in goes | stays}, {(p, False) for p in goes})
        self.assertEqual(custody, [False])
        self.assertIn(stop, self.calls)

    def test_nothing_of_arx_is_left(self):
        from arx.modules import gate
        self.assertEqual(self.run_it(), 0)
        verbs = [c[0] for c in self.calls]
        self.assertLess(verbs.index("rules"), verbs.index("rules_file"))       # las claves, del fichero aún
        self.assertIn(gate.UNIT_PATH + ".d", self.rmdirs)
        for d in service.DROPIN_DIRS:
            self.assertIn(d, self.rmdirs)
        reset = [c for c in self.calls if c[0] == "reset-failed"]
        self.assertEqual(len(reset), 1)
        self.assertIn("arx-dnsearly.service", reset[0])
        self.assertIn("arx-gate.service", reset[0])
        self.assertLess(verbs.index("daemon-reload"), verbs.index("reset-failed"))
        stopped = [c[1] for c in self.calls if c[0] == "stop"]
        # la que tiene procesos, no; antes, la unidad que avisa de una parada (se repite hasta entregar el aviso)
        self.assertEqual(stopped, ["arx-down.service", "arx-maintenance.slice", "arx.slice"])

    def _places(self):
        run = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, run, True)
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": run})
        p.start()
        self.addCleanup(p.stop)
        path = os.path.join(run, config.PLACES_FILE)
        with open(path, "w") as f:
            f.write("{}")
        return path

    def test_what_the_gate_left_of_its_directories_goes_with_it(self):
        from arx.modules import bpflsm
        path = self._places()
        with mock.patch.object(bpflsm, "anchor_entries", lambda root=None: []):
            self.run_it()
        self.assertFalse(os.path.exists(path))

    def test_it_stays_while_the_kernel_answers_for_it_or_does_not_say(self):
        from arx.modules import bpflsm
        path = self._places()
        for anchors in (None, [{"kind": bpflsm.ANCHOR_PLACES}]):
            with mock.patch.object(bpflsm, "anchor_entries", lambda root=None, a=anchors: a):
                self.run_it()
            self.assertTrue(os.path.exists(path), anchors)

    def test_it_stays_with_a_gate_that_did_not_stop(self):
        from arx.modules import bpflsm
        path = self._places()
        with mock.patch.object(bpflsm, "anchor_entries", lambda root=None: []), \
                mock.patch.object(selfprotect, "unit_gone", lambda unit, *a, **k: False):
            self.run_it()
        self.assertTrue(os.path.exists(path))

    def test_while_the_gate_holds_the_removal_its_unit_and_slices_stay(self):
        from arx.modules import gate
        with mock.patch.object(service, "_gate_holds_removal", lambda: True), \
                mock.patch.object(service, "_in_package_script", lambda: False):
            self.run_it()
        self.assertNotIn(gate.UNIT_PATH + ".d", self.rmdirs)
        self.assertNotIn("arx-gate.service", [x for c in self.calls if c[0] == "reset-failed" for x in c])
        self.assertEqual([c for c in self.calls if c[0] == "stop"], [("stop", "arx-down.service")])


class OnlyArxsAuditRulesGo(unittest.TestCase):
    def setUp(self):
        from _core_fixture import _isolate
        _isolate(self)
        from arx.modules import auditnl, sensors
        self.auditnl, self.sensors = auditnl, sensors
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.file = os.path.join(self.dir, "50-arx.rules")
        with open(self.file, "w") as f:
            f.write("-c\n-w /etc/passwd -p wa -k arx_ident\n-w /etc/x -p wa -k arx_old_key\n-w /y -k otro_programa\n")
        p = mock.patch.object(sensors, "ARX_AUDIT_RULES", self.file)
        p.start()
        self.addCleanup(p.stop)
        self.rules = [{"key": k, "raw": k.encode()} for k in ("arx_ident", "arx_cfg", "arx_old_key", "otro_programa",
                                                              "arx-lltrial", "auditd_propia")]
        self.deleted = []

    def test_every_key_of_arx_and_none_other(self):
        with mock.patch.object(self.auditnl, "list_rules", lambda: self.rules), \
                mock.patch.object(self.auditnl, "rule", lambda add, raw: self.deleted.append((add, raw)) or True):
            n = self.sensors.remove_loaded_rules()
        self.assertEqual(n, 4)
        self.assertEqual(sorted(r for _a, r in self.deleted),
                         sorted([b"arx_ident", b"arx_cfg", b"arx_old_key", b"arx-lltrial"]))
        self.assertTrue(all(a is False for a, _r in self.deleted))

    def test_without_the_audit_netlink_auditctl_by_key(self):
        ran = []
        with mock.patch.object(self.auditnl, "list_rules", lambda: None), \
                mock.patch.object(self.sensors.runcmd, "tool", lambda name: "/sbin/auditctl" if name == "auditctl"
                                  else None), \
                mock.patch.object(self.sensors.runcmd, "run",
                                  lambda argv, **kw: ran.append(argv) or subprocess.CompletedProcess(argv, 0)):
            self.sensors.remove_loaded_rules()
        keys = [a[3] for a in ran]
        self.assertTrue(all(a[:3] == ["/sbin/auditctl", "-D", "-k"] for a in ran))
        self.assertIn("arx_old_key", keys)
        self.assertNotIn("otro_programa", keys)


class SetupSaysItOnce(unittest.TestCase):
    """El gate que empezó como una instalación nueva en un TPM con contadores de antes: arx setup lo dice al crear la
    primera cuenta (se lo pide al gate, que lo da una vez)."""

    def setUp(self):
        from _core_fixture import _isolate
        _isolate(self)

    def run_setup(self, counter):
        import json
        from arx.modules import setup
        asked = []

        def gate(req, **kw):
            asked.append(req.get("op"))
            return {"ok": True, "counter": counter} if req.get("op") == "first_counter" else None
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "respuestas.json")
        with open(path, "w") as f:
            json.dump({"lang": "es", "admin_name": "mperez", "admin_key": "una frase larga de verdad",
                       "telemetry": False, "require_key": False}, f)
        os.chmod(path, 0o600)
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(sys, "stdin", io.StringIO("")), \
                mock.patch.object(selfprotect, "ask_gate", gate):
            rc = setup.run(answers=path)
        self.assertEqual(rc, 0, out.getvalue())
        return out.getvalue(), asked

    def test_with_earlier_counters_it_says_so(self):
        out, asked = self.run_setup(6)
        self.assertEqual(out.count("ya recordaba contadores de antes"), 1, out)
        self.assertIn("first_counter", asked)

    def test_on_a_tpm_without_them_it_says_nothing(self):
        out, _ = self.run_setup(None)
        self.assertNotIn("recordaba contadores", out)


GUARD_STUB = """#!/bin/sh
echo "$@" >> "$ARX_CALLS"
[ "$FAKE_ARX" = deny ] && exit 3
exit 0
"""


@unittest.skipUnless(sys.platform.startswith("linux") and os.path.exists("/bin/bash") and shutil.which("timeout"),
                     "dpkg-guard lee /proc (Linux)")
class TheDpkgHookOnAPurge(unittest.TestCase):
    """El gancho de dpkg con DPKG_HOOK_ACTION=purge: el padre «dpkg» es un bash con ese argv[0] y los argumentos de
    verdad; /usr/bin/arx, un guion que apunta cómo lo llamaron."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        arx = os.path.join(self.d, "arx")
        with open(arx, "w") as f:
            f.write(GUARD_STUB)
        os.chmod(arx, 0o755)
        self.calls = os.path.join(self.d, "calls")
        self.guard = os.path.join(self.d, "dpkg-guard")
        with open(os.path.join(ROOT, "packaging", "dpkg-guard"), newline="\n") as f:
            text = f.read()
        with open(self.guard, "w") as f:
            f.write(text.replace("/usr/bin/arx", arx))

    def dpkg(self, action, *args, mode="ok"):
        env = {**os.environ, "FAKE_ARX": mode, "DPKG_HOOK_ACTION": action, "ARX_CALLS": self.calls}
        r = subprocess.run(["/usr/bin/dpkg", "-c", f"sh {self.guard}; echo GUARD=$?", *args],
                           executable="/bin/bash", capture_output=True, text=True, env=env, timeout=60)
        try:
            with open(self.calls) as f:
                calls = f.read().splitlines()
        except FileNotFoundError:
            calls = []
        return r, calls

    def test_a_purge_of_arx_runs_arx_uninstall_first(self):
        for pkg in ("arx", "arx:all"):
            with self.subTest(pkg=pkg):
                if os.path.exists(self.calls):
                    os.unlink(self.calls)
                r, calls = self.dpkg("purge", "--purge", pkg)
                self.assertIn("GUARD=0", r.stdout, r.stderr)
                self.assertEqual(calls, ["uninstall --package"])

    def test_refused_it_stops_dpkg(self):
        r, _ = self.dpkg("purge", "--purge", "arx", mode="deny")
        self.assertIn("GUARD=1", r.stdout, r.stderr)

    def test_a_remove_or_the_purge_of_another_package_does_not(self):
        for action, args in (("remove", ("--remove", "arx")), ("purge", ("--purge", "arx-tools", "nginx"))):
            with self.subTest(action=action):
                r, calls = self.dpkg(action, *args)
                self.assertIn("GUARD=0", r.stdout, r.stderr)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
