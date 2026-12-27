"""0.1.2 · una bajada con permiso cuyo gestor de paquetes muere a medias (corte 1 de c7v-d13: kill -9 de dpkg y apt tras
«Stopped arx.service»).

El gate la da por muerta cuando el gestor al que quedó atado el permiso (pid y nacimiento) ya no vive, nadie tiene la base
de dpkg o de rpm y nadie instala Arx, durante TX_DEAD_S: el permiso se da por gastado, los secretos de los códigos que
devolvió vuelven a ser suyos (el guardián los quita de secrets.json al volver), las marcas de la parada planeada fuera y
lo que paró la transacción vuelve a arrancar, dicho una vez. Si el guardián no queda en marcha (el código a medias), un
crítico con la orden exacta. Lo mismo con rpm y dnf.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx import config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from arx.modules.response import policy  # noqa: E402
from test_0112_bajada_vuelta import BORN, MANAGER, _RoundTrip  # noqa: E402


class TheMarkOfThePermittedReturnSurvivesAnotherRestart(_RoundTrip):
    """Punto 4 (cut1fix2): el gate que llega toma el disco por la marca de la bajada con permiso y la da por gastada al
    sellar; si vuelve a arrancar antes de que el guardián lo vea (el paquete lo reinicia otra vez), el guardián
    comparaba con las cuentas de antes de la bajada sin la marca que lo explica: un crítico falso."""

    def test_the_guardian_sees_the_return_after_two_starts_of_the_gate(self):
        from test_0112_bajada_vuelta import _carla_from_0111
        self.go_down()
        before = self.k.started
        self.by_hand(_carla_from_0111)
        selfprotect._gate_seen.update(started=None, accounts=None)
        self.start()                                          # el gate que llega: toma el disco y la marca
        self.k.started = before + 5
        self.k.close()
        self.start()                                          # y otra vez, antes de que el guardián lo vea
        self.k.started = before + 9
        f = self.sweep()
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("info", "self_accounts")], f)

    def test_it_lasts_what_the_gate_has_seen_pass_whatever_the_wall_clock_says(self):
        from arx import obstime
        self.go_down()
        self.start()
        ret = self.k.sealed["returned"]
        self.assertTrue(self.k._return_alive(ret))
        with mock.patch.object(selfprotect.time, "time", return_value=1e12):
            self.assertTrue(self.k._return_alive(ret))
        epoch, seen = self.k._seen_now()
        with mock.patch.object(obstime.Own, "now", lambda _s: (epoch, seen + selfprotect.RETURNED_TTL_S + 5)):
            self.assertFalse(self.k._return_alive(ret))
            self.assertNotIn("returned", self.k._sealed_memory())
        for bad in (None, {}, {"until": 1e12}, {"until": ["otra", seen + 10]}, {"until": [epoch, seen + 1e9]}):
            self.assertFalse(self.k._return_alive(bad), bad)

    def test_once_seen_another_change_of_accounts_is_not_that_return(self):
        from test_0112_bajada_vuelta import _carla_from_0111
        self.go_down()
        with self.as_guardian():
            self.assertEqual([x["sev"] for x in self.come_back(_carla_from_0111)], ["info"])
        self.assertNotIn("returned", self.k.sealed, "vista: el gate deja de decirla")
        before = self.k.started
        self.k.close()
        self.by_hand(lambda d: d["accounts"].pop("carla", None))           # root, sin cuenta, y reinicia el gate
        self.start()
        self.k.started = before + 7
        f = [(x["sev"], x["kind"]) for x in self.sweep()]
        self.assertNotIn(("info", "self_accounts"), f, "ya no es la vuelta con permiso")
        self.assertTrue([k for sev, k in f if k == "self_tamper" and sev in ("high", "crit")], f)


# La bajada con permiso (arx_leave_for_downgrade y arx_finish_downgrade), cortada en cada paso: qué queda en marcha y
# qué en el disco, y quién lo devuelve. (paso, el gate vivo, el guardián, el vigía, las marcas)
CUTS = (
    ("tras la comprobación del permiso", True, "active", "active", ()),
    ("tras las marcas, antes de parar el guardián", True, "active", "active", ("planned", "upgrade")),
    ("tras parar el guardián (corte 1 del lab)", True, "inactive", "active", ("planned", "upgrade")),
    ("tras parar el vigía", True, "inactive", "inactive", ("planned", "upgrade")),
    ("tras quitar la parada planeada", True, "inactive", "inactive", ("upgrade",)),
    ("tras parar el gate (corte 2 del lab)", False, "inactive", "inactive", ("upgrade",)),
    ("tras quitar los drop-ins y releer systemd", False, "inactive", "inactive", ("upgrade",)),
    ("tras deshabilitar el vigía", False, "inactive", "inactive", ("upgrade",)),
    ("a medio desempaquetar la anterior", False, "inactive", "inactive", ("upgrade",)),
)


class CutAtEveryStep(_RoundTrip):
    """Cada corte: con el gate vivo lo devuelve él (_package_tx_check); sin él, arx-txwatch (revive_tx). Al final, lo
    habilitado en marcha y ninguna marca."""

    def test_every_step(self):
        from arx.modules import dnsearly, service
        for step, gate_alive, guard, watch, marks in CUTS:
            with self.subTest(step=step):
                run = tempfile.mkdtemp(prefix="arx-cut-")
                self.addCleanup(__import__("shutil").rmtree, run, True)
                paths = {"planned": os.path.join(run, "planned-stop"), "upgrade": os.path.join(run, "upgrade")}
                for m in marks:
                    open(paths[m], "w").close()
                units = {"arx-gate.service": "active" if gate_alive else "inactive", "arx.service": guard,
                         "arx-dnsearly.service": watch}

                def started(us, mode=None):
                    for u in us:
                        units[u] = "active"
                    return list(us)

                class R:
                    def __init__(self, rc):
                        self.returncode = rc

                def run_(argv, **k):
                    if argv[1] == "start":
                        started([argv[-1]])
                    return R(0)
                common = (mock.patch.object(selfprotect, "PLANNED_STOP", paths["planned"]),
                          mock.patch.object(selfprotect, "UPGRADE_ACTIVE", paths["upgrade"]),
                          mock.patch.object(selfprotect, "arx_managers", lambda proc="/proc": []),
                          mock.patch.object(selfprotect, "package_db_busy", lambda *a, **k: False),
                          mock.patch.object(selfprotect, "_systemd_show",
                                            lambda unit, props: {"ActiveState": units.get(unit, "inactive")}),
                          mock.patch.object(dnsearly, "present", lambda: True),
                          mock.patch.object(dnsearly, "installed", lambda ask=True: True))
                import contextlib
                with contextlib.ExitStack() as stack:
                    for p in common:
                        stack.enter_context(p)
                    if gate_alive:
                        self.start()
                        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "labadmin",
                                                       "until": time.time() + 600, "used_at": time.time(),
                                                       "used_tick": BORN + 1,
                                                       "used_by": {"via": "/usr/bin/apt-get", "via_pid": MANAGER,
                                                                   "via_born": BORN}}
                        stack.enter_context(mock.patch.object(selfprotect.Keeper, "_start_units",
                                                              staticmethod(started)))
                        stack.enter_context(mock.patch.object(selfprotect, "_stat", lambda pid: None))   # muerto
                        self.k._package_tx_check(now=1.0)
                        self.k._package_tx_check(now=1.0 + selfprotect.TX_DEAD_S)
                        self.k.close()
                    else:
                        stack.enter_context(mock.patch.object(service.runcmd, "run", run_))
                        service.revive_tx()
                self.assertEqual(sorted(u for u, st in units.items() if st != "active"), [], step)
                self.assertEqual([m for m in paths.values() if os.path.exists(m)], [], step)


class TheDatabaseOfThePackageManager(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-locks-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.lock = os.path.join(self.d, "lock-frontend")
        open(self.lock, "w").close()
        st = os.stat(self.lock)
        self.dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"

    def locks(self, text):
        path = os.path.join(self.d, "locks")
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_held_or_not(self):
        held = self.locks(f"1: POSIX  ADVISORY  WRITE 4029 {self.dev} 0 EOF\n")
        self.assertTrue(selfprotect.package_db_busy((self.lock,), held))
        other = self.locks("1: POSIX  ADVISORY  WRITE 4029 fd:00:999999 0 EOF\n2: FLOCK ADVISORY WRITE 1 08:01:12 0 EOF\n")
        self.assertFalse(selfprotect.package_db_busy((self.lock,), other))
        waiting = self.locks(f"1: POSIX  ADVISORY  WRITE 4029 fd:00:1 0 EOF\n1: -> POSIX ADVISORY WRITE 5000 {self.dev} 0 "
                             "EOF\n")
        self.assertTrue(selfprotect.package_db_busy((self.lock,), waiting))

    def test_without_its_files_nobody_has_it_and_without_proc_locks_somebody_may(self):
        self.assertFalse(selfprotect.package_db_busy((os.path.join(self.d, "no"),), self.locks("")))
        self.assertTrue(selfprotect.package_db_busy((self.lock,), os.path.join(self.d, "sin-proc-locks")))


class TheFileSystemWithSeveralDevices(unittest.TestCase):
    """En btrfs stat da el dispositivo del subvolumen y /proc/locks el del sistema de ficheros."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-locks3-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.lock = os.path.join(self.d, "lock-frontend")
        open(self.lock, "w").close()
        self.ino = os.stat(self.lock).st_ino
        self.locks = os.path.join(self.d, "locks")
        with open(self.locks, "w") as f:
            f.write(f"1: POSIX  ADVISORY  WRITE 4029 00:1f:{self.ino} 0 EOF\n"
                    f"2: FLOCK  ADVISORY  WRITE 4030 00:1f:{self.ino} 0 EOF\n")
        real = os.stat

        def stat(path, *a, **kw):
            st = real(path, *a, **kw)
            if path != self.lock:
                return st
            return mock.Mock(wraps=st, st_dev=os.makedev(0, 0x23), st_ino=self.ino)
        for target, name, value in ((os, "stat", stat),
                                    (config, "mount_at", lambda p, *a, **k: ({"dev": os.makedev(0, 0x1f)}, str(p)))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_lock_is_found_by_the_device_of_the_file_system(self):
        self.assertTrue(selfprotect.package_db_busy((self.lock,), self.locks))
        with mock.patch.object(policy, "_real_pkg_manager", lambda pid: pid == 4029):
            self.assertTrue(policy._package_manager_running((self.lock,), self.locks))
        with mock.patch.object(policy, "_real_pkg_manager", lambda pid: False):
            self.assertFalse(policy._package_manager_running((self.lock,), self.locks))

    def test_another_file_system_is_not_it(self):
        with mock.patch.object(config, "mount_at", lambda p, *a, **k: ({"dev": os.makedev(0, 0x44)}, str(p))), \
                mock.patch.object(selfprotect, "_true_manager", lambda proc, pid, idents=None: False):
            self.assertFalse(selfprotect.package_db_busy((self.lock,), self.locks))

    def test_a_block_device_is_not_asked_about_its_mount(self):
        with mock.patch.object(config, "mount_at", side_effect=AssertionError("no hace falta")):
            dev = os.makedev(8, 1)
            self.assertEqual(config.lock_devs(dev, self.lock), {dev})

    @unittest.skipUnless(os.path.exists("/proc/locks"), "necesita /proc/locks (Linux)")
    def test_the_holder_of_a_real_lock(self):
        import fcntl
        with open(self.lock) as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertEqual((config._holder(f.fileno()) or {}).get("pid"), str(os.getpid()))


class TheGateSeesTheTransactionDie(_RoundTrip):
    def setUp(self):
        super().setUp()
        self.run = tempfile.mkdtemp(prefix="arx-run-")
        self.addCleanup(__import__("shutil").rmtree, self.run, True)
        self.planned, self.active_mark = os.path.join(self.run, "planned-stop"), os.path.join(self.run, "upgrade")
        for path in (self.planned, self.active_mark):
            open(path, "w").close()
        self.units = {"arx.service": "inactive", "arx-dnsearly.service": "active"}
        self.started = []
        self.busy = False
        self.manager = None
        self.others = []
        self.lockfiles = {"/var/lib/dpkg/lock-frontend": (1, 11), "/var/lib/dpkg/lock": (1, 12)}
        for p in (mock.patch.object(selfprotect, "PLANNED_STOP", self.planned),
                  mock.patch.object(selfprotect, "UPGRADE_ACTIVE", self.active_mark),
                  mock.patch.object(selfprotect, "package_db_busy", lambda *a, **k: self.busy),
                  mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: self.manager),
                  mock.patch.object(selfprotect, "arx_managers", lambda proc="/proc": [self.manager] if self.manager
                                    else list(self.others)),
                  mock.patch.object(selfprotect, "lock_ids", lambda locks=None: dict(self.lockfiles)),
                  mock.patch.object(selfprotect, "_systemd_show",
                                    lambda unit, props: {"ActiveState": self.units.get(unit, "inactive")}),
                  mock.patch.object(selfprotect.Keeper, "_start_units",
                                    staticmethod(lambda units, mode: self.started.extend(units) or list(units)))):
            p.start()
            self.addCleanup(p.stop)

    def downgrade_used(self, totp_back=False):
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "labadmin",
                                       "until": time.time() + 600, "used_at": None, "gate": True,
                                       **({"totp_back": True, "totp_names": ["labadmin"]} if totp_back else {})}
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
        by = self.k.permits["downgrade"]["used_by"]
        self.assertEqual((by["via_pid"], by["via_born"]), (MANAGER, BORN))

    def check(self, at):
        with mock.patch.object(selfprotect, "_stat", self.stat):
            self.k._package_tx_check(now=at)

    def said(self, *actions):
        return [e for e in self.k.events if e["action"] in actions]

    def test_dpkg_killed_after_stopping_the_guardian(self):
        self.downgrade_used(totp_back=True)
        self.assertTrue(self.k._totp_handed_back())
        self.check(100.0)
        self.assertIn("downgrade", self.k.permits, "con dpkg vivo, sigue")
        self.alive = False                                   # kill -9
        self.check(101.0)
        self.assertIn("downgrade", self.k.permits, "un instante no basta: apt lanza dpkg varias veces")
        self.check(101.0 + selfprotect.TX_DEAD_S)
        self.assertNotIn("downgrade", self.k.permits, "el permiso, gastado")
        self.assertFalse(self.k._totp_handed_back(), "los secretos vuelven a ser del gate: el guardián los quita")
        self.assertFalse(os.path.exists(self.planned) or os.path.exists(self.active_mark))
        self.assertEqual(self.started, ["arx.service", "arx-codes-scrub.service"],
                         "lo que estaba parado, y la unidad que saca de secrets.json lo devuelto")
        self.assertEqual(self.said("self_package_tx_dead"), [], "aún no: el guardián que vuelve no lo leería")
        self.units["arx.service"] = "active"
        with mock.patch.object(selfprotect, "package_half_installed", lambda status=None: True), \
                mock.patch.object(selfprotect, "repair_command", lambda version=None: "ORDEN"):
            self.check(101.0 + selfprotect.TX_DEAD_S + selfprotect.REVIVE_SAY_S + 1)
        self.assertEqual(len(self.said("self_package_tx_dead")), 1)
        half = self.said("self_package_half")
        self.assertEqual([e["cmd"] for e in half], ["ORDEN"], "dpkg a medio instalar: la salida, dicha")
        self.assertEqual(selfprotect.findings(half)[0]["sev"], "high")
        self.check(300.0)
        self.assertEqual(len(self.said("self_package_tx_dead")), 1, "dicho una vez")

    def test_the_guardian_that_does_not_start_is_said_in_critical_with_the_command(self):
        self.downgrade_used()
        self.alive = False
        self.check(10.0)
        self.check(10.0 + selfprotect.TX_DEAD_S)
        self.units["arx.service"] = "failed"                 # el código del disco, a medias
        with mock.patch.object(selfprotect, "repair_command", lambda version=None: "ORDEN"):
            self.check(10.0 + selfprotect.TX_DEAD_S + selfprotect.REVIVE_CHECK_S + 1)
            self.check(10.0 + selfprotect.TX_DEAD_S + selfprotect.REVIVE_CHECK_S + 50)
        broken = self.said("self_package_tx_broken")
        self.assertEqual([(e["state"], e["cmd"]) for e in broken], [("failed", "ORDEN")])
        found = selfprotect.findings(broken)
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("crit", "self_tamper")])
        self.assertIn("ORDEN", found[0]["why"])
        dead = selfprotect.findings(self.said("self_package_tx_dead"))
        self.assertEqual([f["sev"] for f in dead], ["high"], "también dicha, aunque el guardián no volviera")

    def test_the_guardian_back_says_nothing_more(self):
        self.downgrade_used()
        self.alive = False
        self.check(10.0)
        self.check(10.0 + selfprotect.TX_DEAD_S)
        self.units["arx.service"] = "active"
        self.check(10.0 + selfprotect.TX_DEAD_S + selfprotect.REVIVE_CHECK_S + 1)
        self.assertEqual(self.said("self_package_tx_broken"), [])

    def test_not_while_another_one_holds_the_database_or_installs_arx(self):
        self.downgrade_used()
        self.alive = False
        for busy, manager in ((True, None), (False, 4321)):
            self.busy, self.manager = busy, manager
            self.check(10.0)
            self.check(10.0 + selfprotect.TX_DEAD_S * 3)
            self.assertIn("downgrade", self.k.permits, (busy, manager))
        self.assertEqual(self.started, [])

    def test_not_while_any_real_manager_installs_arx_even_in_two_chains(self):
        """Revisión de c4fffe0b: el dpkg huérfano de apt sigue, y otro `dpkg -s arx` parado hace dos cadenas: «no hay
        uno único» no es «no hay ninguno»."""
        self.downgrade_used()
        self.alive = False
        self.others = [4001, 5000]
        self.check(10.0)
        self.check(10.0 + selfprotect.TX_DEAD_S * 3)
        self.assertIn("downgrade", self.k.permits)

    def test_lock_files_replaced_in_the_middle_are_said_and_it_is_not_taken_for_dead(self):
        self.downgrade_used()
        self.check(5.0)                                      # vivo: lo que hay, apuntado
        self.lockfiles["/var/lib/dpkg/lock"] = (1, 99)       # quitado y vuelto a crear
        self.alive = False
        for t in (10.0, 10.0 + selfprotect.TX_DEAD_S * 2, 10.0 + selfprotect.TX_DEAD_S * 4):
            self.check(t)
        self.assertIn("downgrade", self.k.permits)
        said = self.said("self_package_locks_replaced")
        self.assertEqual([e["files"] for e in said], [["/var/lib/dpkg/lock"]], "una vez")
        self.assertEqual(selfprotect.findings(said)[0]["sev"], "high")

    def test_with_rpm_too(self):
        """dnf muerto a mitad: el permiso atado a dnf (su pid y nacimiento), lo mismo; la orden, la de dnf."""
        self.downgrade_used()
        self.k.permits["downgrade"]["used_by"]["via"] = "/usr/bin/dnf"
        self.alive = False
        self.check(10.0)
        self.check(10.0 + selfprotect.TX_DEAD_S)
        self.assertNotIn("downgrade", self.k.permits)
        with mock.patch.object(selfprotect.os.path, "exists", lambda path: False):
            cmd = selfprotect.repair_command("0.1.2rc8")
        self.assertEqual(cmd, "sudo arx authorize-upgrade --to 0.1.2rc8 && sudo dnf reinstall -y arx-0.1.2~rc8")

    def test_the_deb_command_uses_the_package_in_apts_cache(self):
        with mock.patch.object(selfprotect.os.path, "exists", lambda path: path == "/var/lib/dpkg/status"), \
                mock.patch("glob.glob", lambda pat: ["/var/cache/apt/archives/arx_0.1.2~rc8_all.deb"]):
            self.assertEqual(selfprotect.repair_command("0.1.2rc8"),
                             "sudo arx authorize-upgrade --to 0.1.2rc8 && sudo dpkg -i "
                             "/var/cache/apt/archives/arx_0.1.2~rc8_all.deb")
        with mock.patch.object(selfprotect.os.path, "exists", lambda path: path == "/var/lib/dpkg/status"), \
                mock.patch("glob.glob", lambda pat: []):
            self.assertIn("apt-get download arx=0.1.2~rc8 && sudo dpkg -i arx_0.1.2~rc8_*.deb",
                          selfprotect.repair_command("0.1.2rc8"))

    def test_a_hand_back_that_lapsed_unused_is_taken_out_of_secrets(self):
        """Corte 1, falta 3: un permiso de bajada nuevo devuelve los secretos a secrets.json; si caduca sin bajar, salen."""
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "labadmin", "until": time.time() - 1,
                                       "used_at": None, "gate": True, "totp_back": True, "totp_names": ["labadmin"]}
        self.check(5.0)
        self.assertNotIn("downgrade", self.k.permits)
        self.assertEqual(self.started, ["arx-codes-scrub.service"])

    def test_the_planned_stop_left_by_a_transaction_that_ended_well_goes(self):
        self.start()
        self.units["arx.service"] = "active"
        self.manager = 4321                                   # aún instalando: se queda
        self.check(5.0)
        self.assertTrue(os.path.exists(self.planned))
        self.manager = None
        self.check(6.0)
        self.assertFalse(os.path.exists(self.planned))


class ALockHeldByARealManagerCountsEvenWithAnotherInode(unittest.TestCase):
    def test_by_the_pid_of_its_holder(self):
        d = tempfile.mkdtemp(prefix="arx-locks2-")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        lock = os.path.join(d, "lock")
        open(lock, "w").close()
        locks = os.path.join(d, "locks")
        with open(locks, "w") as f:
            f.write("1: POSIX  ADVISORY  WRITE 4001 fd:00:424242 0 EOF\n")     # el inodo del fichero de antes
        with mock.patch.object(selfprotect, "_true_manager", lambda proc, pid, idents=None: pid == 4001), \
                mock.patch("arx.modules.upgrade_permit._manager_idents", lambda: set()):
            self.assertTrue(selfprotect.package_db_busy((lock,), locks))
        with mock.patch.object(selfprotect, "_true_manager", lambda proc, pid, idents=None: False), \
                mock.patch("arx.modules.upgrade_permit._manager_idents", lambda: set()):
            self.assertFalse(selfprotect.package_db_busy((lock,), locks))


class DpkgLeavesItHalfInstalled(unittest.TestCase):
    def test_by_its_status(self):
        d = tempfile.mkdtemp(prefix="arx-dpkg-")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        path = os.path.join(d, "status")
        for st, half in (("install reinstreq half-installed", True), ("install ok installed", False)):
            with open(path, "w") as f:
                f.write(f"Package: bash\nStatus: install ok installed\n\nPackage: arx\nStatus: {st}\nVersion: 0.1.2\n")
            self.assertEqual(selfprotect.package_half_installed(path), half, st)


class ArxReviveBringsItBack(unittest.TestCase):
    """Corte 2: la transacción muere tras parar el gate; nadie queda para darla por muerta. arx-revive lo ve por sus
    marcas sin gestor ni base ocupada, y el vigía del DNS habilitado y parado vuelve también."""

    def test_the_marks_of_a_dead_transaction(self):
        from arx.modules import service
        d = tempfile.mkdtemp(prefix="arx-revive-")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        planned, active = os.path.join(d, "planned-stop"), os.path.join(d, "upgrade")
        for path in (planned, active):
            open(path, "w").close()
        with mock.patch.object(selfprotect, "PLANNED_STOP", planned), \
                mock.patch.object(selfprotect, "UPGRADE_ACTIVE", active), \
                mock.patch.object(selfprotect, "arx_managers", lambda proc="/proc": [4001]):
            self.assertFalse(service.dead_package_marks(), "un gestor sigue")
        with mock.patch.object(selfprotect, "PLANNED_STOP", planned), \
                mock.patch.object(selfprotect, "UPGRADE_ACTIVE", active), \
                mock.patch.object(selfprotect, "arx_managers", lambda proc="/proc": []), \
                mock.patch.object(selfprotect, "package_db_busy", lambda *a, **k: False), \
                mock.patch.object(selfprotect, "window_stop_due", lambda *a, **k: False):
            self.assertEqual(service.revive_due(run=lambda argv: 1), 0)
        self.assertFalse(os.path.exists(planned) or os.path.exists(active))

    def test_the_dns_watch_enabled_and_down(self):
        from arx.modules import dnsearly, service

        def run(argv):
            return {"is-failed": 1, "is-enabled": 0, "is-active": 3}[argv[1]]
        with mock.patch.object(dnsearly, "present", lambda: True), \
                mock.patch.object(service, "dead_package_marks", lambda: False), \
                mock.patch.object(selfprotect, "window_stop_due", lambda *a, **k: False):
            self.assertEqual(service.revive_due(run=run), 0)
        self.assertIn("ExecStart=-/usr/bin/arx service revive-dns", service.revive_unit_text("/usr/bin/arx"))


class DoctorAndStatusSayTheWayOut(unittest.TestCase):
    def test_doctor(self):
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "package_half_installed", lambda status=None: True), \
                mock.patch.object(selfprotect, "repair_command", lambda version=None: "ORDEN"):
            got = doctor.check_package({})
        self.assertEqual((got["status"], got["fix"]), (doctor.FAIL, "ORDEN"))
        with mock.patch.object(selfprotect, "package_half_installed", lambda status=None: False):
            self.assertEqual(doctor.check_package({})["status"], doctor.OK)
        with mock.patch.object(selfprotect, "package_half_installed", lambda status=None: True), \
                mock.patch.object(selfprotect, "repair_command", lambda version=None: "ORDEN"):
            got = doctor.check_version({})
        self.assertEqual((got["status"], got["fix"]), (doctor.FAIL, "ORDEN"), "en la línea de la versión")


class TheTransactionWatch(unittest.TestCase):
    """Corte 2: quien mira no cuelga de nada que la transacción pare, y systemd solo lo lanza con una marca suya."""

    def test_its_units(self):
        from arx.modules import service
        unit, timer = service.txwatch_unit_text("/usr/bin/arx"), service.txwatch_timer_text()
        self.assertIn("ConditionPathExists=|/run/arx/planned-stop\n", unit)
        self.assertIn("ConditionPathExists=|/run/arx/package-upgrade-active\n", unit)
        self.assertIn("ExecStart=/usr/bin/arx service revive-tx\n", unit)
        for text in (unit, timer):
            self.assertNotIn("PartOf=", text)
            self.assertNotIn("BindsTo=", text)
        self.assertIn("OnBootSec=1min\n", timer)
        self.assertIn("OnUnitInactiveSec=1min\n", timer)
        for path in (service.TXWATCH_UNIT_PATH, service.TXWATCH_TIMER_PATH):
            self.assertIn(path, service._units())

    def test_it_starts_what_is_enabled_whether_failed_or_inactive(self):
        from arx.modules import dnsearly, service
        ran = []

        class R:
            def __init__(self, rc):
                self.returncode = rc
        enabled = {"arx-gate.service", "arx.service", "arx-dnsearly.service"}
        with mock.patch.object(service, "dead_package_marks", lambda: True), \
                mock.patch.object(dnsearly, "present", lambda: True), \
                mock.patch.object(service.runcmd, "run",
                                  lambda argv, **k: ran.append(argv[1:]) or R(0 if argv[1] != "is-enabled"
                                                                              or argv[-1] in enabled else 1)):
            self.assertEqual(service.revive_tx(), 0)
        self.assertEqual([a for a in ran if a[0] == "start"],
                         [["start", "--no-block", u] for u in ("arx-gate.service", "arx.service", "arx-dnsearly.service")])
        ran.clear()
        with mock.patch.object(service, "dead_package_marks", lambda: False), \
                mock.patch.object(service.runcmd, "run", lambda argv, **k: ran.append(argv) or R(0)):
            self.assertEqual(service.revive_tx(), 0)
        self.assertEqual(ran, [], "sin transacción muerta, nada")


class TheCodesDoNotStayReadable(unittest.TestCase):
    """El gate no escribe /etc/arx: lo devuelto sale de secrets.json en arx-codes-scrub.service, que arranca él."""

    def test_its_unit_writes_only_etc_arx_and_runs_only_that(self):
        from arx.modules import service
        text = service.scrub_unit_text("/usr/bin/arx")
        self.assertIn("ExecStart=/usr/bin/arx service scrub-codes\n", text)
        self.assertEqual([ln for ln in text.splitlines() if ln.startswith("Exec")],
                         ["ExecStart=/usr/bin/arx service scrub-codes"])
        self.assertIn("ReadWritePaths=/etc/arx\n", text)
        self.assertIn("ProtectSystem=strict\n", text)
        self.assertIn("CapabilityBoundingSet=\n", text)
        self.assertIn(service.SCRUB_UNIT_PATH, service._units(), "se instala, se sella y se quita con las demás")
        self.assertIn(service.SCRUB_UNIT_PATH, service._unit_texts("/usr/bin/arx", False))
        self.assertEqual(os.path.basename(service.SCRUB_UNIT_PATH), service.SCRUB_UNIT)

    def test_it_takes_out_what_the_gate_holds(self):
        from arx import config
        from arx.modules import service
        d = tempfile.mkdtemp(prefix="arx-scrub-")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        with mock.patch.object(config, "config_dir", lambda: __import__("pathlib").Path(d)), \
                mock.patch.object(config, "state_dir", lambda: __import__("pathlib").Path(d)):
            config.save_secrets({"accounts_totp": {"labadmin": "JBSWY3DP", "otra": "NOESDEL"}, "keep": 1})
            held = selfprotect.totp_prints({"labadmin": "JBSWY3DP"})
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"ok": True, "totp_held": held}):
                self.assertEqual(service.scrub_codes(), 0)
            self.assertEqual(config.load_secrets(), {"accounts_totp": {"otra": "NOESDEL"}, "keep": 1})
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None):    # sin gate: nada
                self.assertEqual(service.scrub_codes(), 0)
            self.assertEqual(config.load_secrets()["accounts_totp"], {"otra": "NOESDEL"})


from test_0112_bajada_paquete import _Down  # noqa: E402


class AStopRefusedAtOnceIsTriedAgain(_Down):
    """a1de566 (0.1.1.1 → rc9): un scope de mantenimiento con BindsTo=arx.service tenía un «start» en cola y systemd
    rechazó al instante la transacción con Conflicts=arx.service; `|| true` y la unidad seguía: «did not stop»."""
    UNIT = "arx.service"
    SYSTEMD_RUN = _Down.SYSTEMD_RUN.replace(
        'echo "systemd-run $*" >> "$FAKE/calls"\n',
        'echo "systemd-run $*" >> "$FAKE/calls"\n'
        'n=$(cat "$FAKE/busy.n" 2>/dev/null || echo 0)\n'
        'if [ "$n" -gt 0 ]; then echo $((n - 1)) > "$FAKE/busy.n"; echo destructive >&2; exit 1; fi\n', 1)

    def test_twice_destructive_and_then_it_stops(self):
        from _pkg_scripts import inline
        self.put("busy.n", "2")
        self.alive_in_cgroup(self.UNIT)
        r, calls = self.run_script(inline("@ARX_PKG_STOP@\n") + f'arx_stop_unit {self.UNIT}; echo "rc=$?"\n')
        self.assertTrue(r.stdout.strip().endswith("rc=0"), r.stdout + r.stderr)
        self.assertEqual(len([c for c in calls if c.startswith("systemd-run")]), 3)


if __name__ == "__main__":
    unittest.main()
