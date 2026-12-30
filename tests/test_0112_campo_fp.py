"""0.1.2rc3 en campo: cuatro avisos falsos al actualizar desde 0.1.1.1, arreglados de raíz.

- B109: un servicio que se encierra en un chroot del propio host (dhcpcd y su separación de privilegios) no es un
  contenedor que escapó; lo que sí sale de un contenedor se sigue viendo.
- B110: en un host rpm, la autocomprobación de los ficheros de Arx usa `rpm -V` en el slice de mantenimiento.
- B111a: un reinicio corto del gate (needrestart, systemd) no es un gate parado; uno que sigue callado, sí.
- B111b: ningún recorrido de Arx abre los ficheros que el núcleo guarda para el gate.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

_TMP = ""
_ENV = ("ARX_CONFIG_DIR", "ARX_STATE_DIR")
_saved: dict = {}


def setUpModule():
    """El estado y la configuración de estas pruebas, solo mientras corren (las demás no heredan un directorio borrado)."""
    global _TMP
    _TMP = tempfile.mkdtemp(prefix="arx-campofp-")
    for k in _ENV:
        _saved[k] = os.environ.get(k)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(_TMP, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(_TMP, "state")


def tearDownModule():
    for k in _ENV:
        if _saved.get(k) is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = _saved[k]
    shutil.rmtree(_TMP, ignore_errors=True)


# ── B109 ───────────────────────────────────────────────────────────────────────────────────────────────────────────
@_fakeproc.isolated
class B109_AChrootOfTheHostIsNotAnEscape(unittest.TestCase):
    HOST_PID, HOST_MNT = "pid:[4026531836]", "mnt:[4026531841]"

    def setUp(self):
        from arx.modules import ctrescape
        self.c = ctrescape
        self.d = tempfile.mkdtemp(dir=_TMP)
        self.proc = os.path.join(self.d, "proc")
        self.hostroot = os.path.join(self.d, "hostroot")
        self.jail = os.path.join(self.d, "jail")
        self.cgfs = os.path.join(self.d, "cgroup")
        for p in (self.hostroot, self.jail, os.path.join(self.cgfs, "system.slice", "networking.service"),
                  os.path.join(self.cgfs, "system.slice", "other.service")):
            os.makedirs(p)
        st = os.stat(self.hostroot)
        self.host = {"pid": self.HOST_PID, "mnt": self.HOST_MNT, "root": (st.st_dev, st.st_ino)}
        self.marked = os.stat(os.path.join(self.cgfs, "system.slice", "networking.service")).st_ino
        from arx.modules import born
        for p in (mock.patch.object(ctrescape, "CGROUP_FS", self.cgfs),
                  mock.patch.object(ctrescape, "cgroup_path_of", return_value=None),
                  mock.patch.dict(born._state, {"since": None, "lost": 0, "events": 0}),   # born sin escuchar
                  mock.patch.dict(born._alive, clear=True)):
            p.start()
            self.addCleanup(p.stop)

    def proc_entry(self, pid=745, pidns=HOST_PID, mnt=HOST_MNT, root=None, cgroup="system.slice/networking.service",
                   exe="/usr/sbin/dhcpcd", v1=False, start=1485):
        base = os.path.join(self.proc, str(pid))
        os.makedirs(os.path.join(base, "ns"))
        os.symlink(pidns, os.path.join(base, "ns", "pid"))
        os.symlink(mnt, os.path.join(base, "ns", "mnt"))
        os.symlink(root or self.jail, os.path.join(base, "root"))
        os.symlink(exe, os.path.join(base, "exe"))
        with open(os.path.join(base, "cgroup"), "w") as f:
            f.write(f"1:name=systemd:/{cgroup}\n2:cpu,cpuacct:/{cgroup}\n" if v1 else f"0::/{cgroup}\n")
        with open(os.path.join(base, "stat"), "w") as f:      # el campo 22, su inicio en ticks
            f.write(f"{pid} (x) S " + " ".join(["0"] * 18) + f" {start} 0 0\n")
        return pid

    def candidates(self, pid, cgroup=None):
        mark = {"pid": pid, "cgroup": self.marked if cgroup is None else cgroup, "birth_ns": 1}
        return self.c.lineage_candidates([mark], proc=self.proc, host=self.host)

    def test_a_service_in_its_own_chroot_is_not_reported(self):
        """dhcpcd en Debian 13: raíz /usr/lib/dhcpcd, el espacio de montaje y el de pids del host, su cgroup."""
        self.assertEqual(self.candidates(self.proc_entry()), [])

    def test_with_the_hosts_root_it_is_outside(self):
        (ev,) = self.candidates(self.proc_entry(root=self.hostroot, exe="/usr/bin/bash"))
        self.assertEqual((ev["pid"], ev["escaped"], ev["host_shell"]), (745, "lineage", True))

    def test_from_a_containers_pid_namespace_it_is_outside(self):
        """El espacio de pids de un contenedor no se deja nunca: en el de montaje del host, salió (aunque se encierre)."""
        (ev,) = self.candidates(self.proc_entry(pidns="pid:[4026532999]"))
        self.assertEqual(ev["escaped"], "lineage")

    def test_out_of_the_cgroup_where_the_kernel_marked_it_it_is_outside(self):
        (ev,) = self.candidates(self.proc_entry(cgroup="system.slice/other.service"))
        self.assertEqual(ev["escaped"], "lineage")

    def test_a_container_removed_after_its_process_left_is_still_seen(self):
        """El cgroup donde el núcleo lo marcó ya no existe (el contenedor se borró): su cgroup no se identifica, y aun
        así está fuera de él."""
        (ev,) = self.candidates(self.proc_entry(cgroup="system.slice/other.service"), cgroup=987654321)
        self.assertEqual((ev["escaped"], ev["box"]["id"]), ("lineage", "cgroup-987654321"))

    def test_born_in_a_container_it_is_never_exempt(self):
        from arx.modules import born
        with mock.patch.object(born, "birth_box", return_value="c" * 64):
            (ev,) = self.candidates(self.proc_entry())
        self.assertEqual(ev["escaped"], "lineage")

    def test_hostpid_setns_and_chroot_without_exec_out_of_its_cgroup(self):
        """Revisión B1: con cgroup v1 o una marca sembrada sin cgroup (1 o 0), un proceso de un contenedor con hostPID
        que entra en el montaje del host y hace chroot a un directorio suyo, sin ejecutar nada, y sale de su cgroup:
        Arx lo vio nacer en el contenedor, así que cuenta."""
        from arx.modules import born
        pid = self.proc_entry(cgroup="system.slice/other.service", exe="/usr/local/bin/helper")
        with mock.patch.object(born, "birth_box", return_value="c" * 64):
            for marked in (1, 0):
                (ev,) = self.candidates(pid, cgroup=marked)
                self.assertEqual(ev["escaped"], "lineage", marked)

    def born_watching(self, pid, start, since_before_s=10.0, lost_after=False):
        """born escuchando desde `since_before_s` antes de que naciera ESE proceso, con su aviso de fork."""
        from arx.modules import born
        saved = (dict(born._state), dict(born._alive))
        self.addCleanup(lambda: (born._state.clear(), born._state.update(saved[0]), born._alive.clear(),
                                 born._alive.update(saved[1])))
        birth = start / born.CLK_TCK - born._boot_offset_ns() / 1e9
        born._state["since"] = birth - since_before_s
        born._alive[pid] = {"at": birth + 0.002, "parent": 1, "exec": None}
        if lost_after:
            born.lost(now=birth + 5.0)

    def test_v1_with_born_without_the_birth_it_is_told_for_what_it_is(self):
        """cgroup v1 puro (la marca trae 1, o 0 si se sembró sin cgroup) y Arx no escuchaba cuando nació: no se exime.
        El aviso dice que corre en un chroot del host, su jaula y su cgroup, y se acepta en un paso (solo ese programa
        en esa jaula y ese cgroup)."""
        pid = self.proc_entry(v1=True)
        for marked in (1, 0):
            (ev,) = self.candidates(pid, cgroup=marked)
            self.assertEqual((ev["escaped"], ev["chroot"], ev["box"]["cgroup"]),
                             ("lineage_chroot", self.jail, "system.slice/networking.service"))
        item = f"chroot|system.slice/networking.service|{self.jail}|/usr/sbin/dhcpcd"
        self.assertEqual(ev["image"], item)
        mark = [{"pid": pid, "cgroup": 1, "birth_ns": 1}]
        with mock.patch.object(self.c, "host_ns", return_value=self.host):
            found, _ = self.c.sweep(False, {}, self.proc, procs=[], peers=lambda: b"", moved=[], lineage=mark)
            (f,) = [f for f in found if f["kind"] == "container_escape"]
            self.assertEqual((f["sev"], f["item"], f["set"]), ("high", item, "container_escape"))
            for what in ("chroot del host", self.jail, "cgroup system.slice/networking.service", "/usr/sbin/dhcpcd"):
                self.assertIn(what, f["detail"])
            self.assertIn("arx accept", f["why"])
            self.assertNotIn("None", f["detail"])
            accepted, _ = self.c.sweep(False, {"container_escape": {item: 1}}, self.proc, procs=[],
                                       peers=lambda: b"", moved=[], lineage=mark)
        self.assertEqual([f for f in accepted if f["kind"] == "container_escape"], [])

    def test_v1_with_born_watching_since_before_its_birth_it_is_exempt(self):
        pid = self.proc_entry(v1=True)
        self.born_watching(pid, 1485)
        for marked in (1, 0):
            self.assertEqual(self.candidates(pid, cgroup=marked), [])

    def test_born_counts_only_complete_and_from_before(self):
        from arx.modules import born
        pid = self.proc_entry(v1=True)
        self.born_watching(pid, 1485, since_before_s=-5.0)          # empezó a escuchar después de que naciera
        self.assertFalse(born.watched_birth(pid, 1485))
        self.assertEqual(self.candidates(pid, cgroup=1)[0]["escaped"], "lineage_chroot")

    def test_born_after_a_loss_of_events_does_not_count(self):
        from arx.modules import born
        pid = self.proc_entry(v1=True)
        self.born_watching(pid, 1485, lost_after=True)               # el núcleo tiró avisos después de nacer
        self.assertFalse(born.watched_birth(pid, 1485))
        self.assertEqual(self.candidates(pid, cgroup=1)[0]["escaped"], "lineage_chroot")

    def test_born_without_its_fork_or_for_another_process_does_not_count(self):
        from arx.modules import born
        self.born_watching(745, 1485)
        born._alive[745]["parent"] = None                             # visto solo por su exec
        self.assertFalse(born.watched_birth(745, 1485))
        born._alive[745]["parent"] = 1
        self.assertTrue(born.watched_birth(745, 1485))
        self.assertFalse(born.watched_birth(745, None))
        self.assertFalse(born.watched_birth(745, 1485 + born.CLK_TCK * 60))   # otro proceso con ese número
        born._alive.pop(745)
        self.assertFalse(born.watched_birth(745, 1485))

    def test_a_cgroup_with_processes_in_another_mount_namespace_is_a_containers(self):
        """Un runtime que identify no reconoce, con hostPID: el proceso entró en el montaje del host y sigue en su
        cgroup, pero los demás del contenedor siguen en el suyo."""
        pid = self.proc_entry()
        other = os.path.join(self.proc, "800", "ns")
        os.makedirs(other)
        os.symlink("mnt:[4026532555]", os.path.join(other, "mnt"))
        with open(os.path.join(self.cgfs, "system.slice", "networking.service", "cgroup.procs"), "w") as f:
            f.write(f"800\n{pid}\n")
        (ev,) = self.candidates(pid)
        self.assertEqual(ev["escaped"], "lineage")

    def test_its_own_mount_namespace_is_not_an_escape(self):
        self.assertEqual(self.candidates(self.proc_entry(mnt="mnt:[4026532001]")), [])

    def test_the_alert_names_what_the_kernel_knows(self):
        """Sin runtime que reclame el cgroup, el aviso dice lo que vio el núcleo (un contenedor o un chroot) y su
        cgroup, nunca «None:cgroup-N»."""
        pid = self.proc_entry(pidns="pid:[4026532999]", exe="/usr/bin/bash")
        mark = [{"pid": pid, "cgroup": self.marked, "birth_ns": 1}]
        with mock.patch.object(self.c, "cgroup_path_of", return_value="system.slice/networking.service"), \
                mock.patch.object(self.c, "host_ns", return_value=self.host):
            found, _ = self.c.sweep(False, {}, self.proc, procs=[], peers=lambda: b"", moved=[], lineage=mark)
        (f,) = [f for f in found if f["kind"] == "container_escape"]
        self.assertIn("chroot (cgroup system.slice/networking.service)", f["detail"])
        self.assertNotIn("None", f["detail"])

    def test_a_cgroup_no_runtime_claims_is_named_by_its_path(self):
        box = {"id": "cgroup-2397", "cgroup": "system.slice/networking.service"}
        self.assertEqual(self.c._image({"box": box}), "system.slice/networking.service")
        self.assertEqual(self.c._image({"box": {"id": "cgroup-2397", "cgroup": None}}), "cgroup-2397")
        self.assertEqual(self.c._image({"box": {"runtime": "docker", "id": "c" * 64}}), "docker:" + "c" * 12)


# ── B110 ───────────────────────────────────────────────────────────────────────────────────────────────────────────
class _R:
    def __init__(self, stdout="", returncode=0):
        self.stdout, self.returncode, self.stderr = stdout, returncode, ""


class B110_TheSelfCheckUsesTheHostsPackageTool(unittest.TestCase):
    def setUp(self):
        from arx.modules import maintenance, pkgdb, provenance, service
        self.s, self.m = service, maintenance
        self.runs = []
        for p in (mock.patch.object(service, "_runs_from_package", return_value=True),
                  mock.patch.object(provenance, "verify_package_why", return_value=(None, "unreadable")),
                  mock.patch.object(pkgdb, "backend", return_value="rpm"),
                  mock.patch.object(maintenance, "_in_arx_service", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def check(self, out="", rc=0, exc=None):
        def run(argv, **kw):
            self.runs.append(list(argv))
            self.kw = kw
            if exc is not None:
                raise exc
            return _R(out, rc)
        with mock.patch.object(self.m, "run", run):
            return self.s.self_check(dropin_dirs=())

    def test_it_runs_rpm_verify_in_the_maintenance_slice(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.runs, [["rpm", "-V", "--nodeps", "--noscripts", "arx"]])
        self.assertTrue(self.m._is_heavy(self.runs[0]))
        self.assertEqual((self.kw["env"]["LC_ALL"], self.kw["env"]["LANG"]), ("C", "C"))   # rpm traduce «missing»

    def test_an_rpm_host_with_a_bdb_or_ndb_database_says_rpm(self):
        from arx.modules import pkgdb, rpmdb
        d = tempfile.mkdtemp(dir=_TMP)
        with mock.patch.object(pkgdb, "backend", return_value="none"), mock.patch.object(rpmdb, "DB_DIRS", (d,)):
            self.assertEqual(self.s.host_pkg_kind(), "dpkg")          # sin ninguna base: lo de siempre
            for name in ("Packages", "Packages.db"):
                with open(os.path.join(d, name), "wb"):
                    pass
                self.assertEqual(self.s.host_pkg_kind(), "rpm", name)
                os.unlink(os.path.join(d, name))
            with open(os.path.join(d, "Packages"), "wb"):
                pass
            (f,) = self.check(exc=self.m.MaintenanceUnavailable("no scope"))
        self.assertEqual(self.runs[0][:2], ["rpm", "-V"])
        self.assertNotIn("dpkg", f["detail"] + f["why"])

    def test_config_files_and_dates_are_not_changes(self):
        out = "S.5....T.  c /etc/arx/arx.conf\n.......T.    /usr/lib/arx/arx.pyz\nmissing   g /var/lib/arx/x\n"
        self.assertEqual(self.check(out, rc=1), [])

    def test_a_changed_or_missing_file_is_tampering(self):
        (f,) = self.check("S.5....T.    /usr/lib/arx/arx.pyz\nmissing     /usr/bin/arx\n", rc=1)
        self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "crit"))
        self.assertIn("/usr/lib/arx/arx.pyz", f["detail"])
        self.assertIn("/usr/bin/arx", f["fp_key"])

    def test_a_changed_link_target_is_tampering(self):
        (f,) = self.check("....L....    /usr/bin/arx\n", rc=1)
        self.assertEqual(f["kind"], "self_tamper")

    def test_what_rpm_could_not_read_proves_nothing(self):
        for out, rc in (("..?......    /usr/lib/arx/arx.pyz\n", 1), ("....?....    /usr/bin/arx\n", 1),
                        ("?????????  c /etc/arx/arx.conf\n", 1),
                        ("missing     /usr/lib/arx/arx.pyz (Permission denied)\n", 1),
                        ("package arx is not installed\n", 1), ("falta     /usr/bin/arx\n", 1), ("", 2)):
            (f,) = self.check(out, rc)
            self.assertEqual((f["kind"], f["sev"]), ("self_check_unavailable", "high"), out)
            self.assertIn("rpm -V", f["detail"])
            self.assertNotIn("dpkg", f["detail"])
            self.assertEqual(f["fp_key"], "self_check_unavailable|rpm")

    def test_without_the_slice_it_says_rpm(self):
        (f,) = self.check(exc=self.m.MaintenanceUnavailable("could not create the scope"))
        self.assertIn("rpm -V", f["detail"])
        self.assertIn("slice", f["detail"])
        self.assertNotIn("dpkg", f["detail"] + f["why"])

    def test_a_dpkg_host_keeps_dpkg_verify(self):
        from arx.modules import pkgdb
        with mock.patch.object(pkgdb, "backend", return_value="dpkg"):
            self.assertEqual(self.check(), [])
        self.assertEqual(self.runs, [["dpkg", "--verify", "arx"]])

    def test_a_file_another_package_replaced_is_not_a_change(self):
        self.assertEqual(self.check("S.5....T.    /usr/bin/arx (replaced)\n", rc=1), [])

    def test_the_parser(self):
        self.assertEqual(self.s.rpm_verify_changes(""), [])
        self.assertEqual(self.s.rpm_verify_changes("S.5....T.    /usr/share/doc/a b.txt\n"), ["/usr/share/doc/a b.txt"])
        self.assertIsNone(self.s.rpm_verify_changes("error: rpmdb open failed\n"))


class M1_AnUnverifiedHeaderOrManifestIsNeverClean(unittest.TestCase):
    """Root escribe la base de paquetes: una cabecera sin firma comprobada o un md5sums que no es el sellado no prueban
    nada, y `rpm -V` o `dpkg --verify` leerían eso mismo. Solo si la base no se puede leer se recurre a ellos."""

    def setUp(self):
        from arx.modules import maintenance, pkgdb, service
        self.s, self.m, self.pkgdb = service, maintenance, pkgdb
        self.runs = []
        for p in (mock.patch.object(service, "_runs_from_package", return_value=True),
                  mock.patch.object(maintenance, "_in_arx_service", return_value=True),
                  mock.patch.object(maintenance, "run", lambda argv, **kw: self.runs.append(argv) or _R())):
            p.start()
            self.addCleanup(p.stop)

    def self_check(self, backend, why):
        from arx.modules import provenance
        with mock.patch.object(self.pkgdb, "backend", return_value=backend), \
                mock.patch.object(provenance, "verify_package_why", return_value=(None, why)):
            return self.s.self_check(dropin_dirs=())

    def test_an_rpm_header_without_a_verified_signature(self):
        (f,) = self.self_check("rpm", "unverified")
        self.assertEqual((f["kind"], f["sev"]), ("self_check_unavailable", "high"))
        self.assertIn("firma", f["detail"])
        self.assertEqual((f["fp_key"], f["fix"]), ("self_check_unavailable|unverified|rpm", "sudo dnf reinstall arx"))
        self.assertEqual(self.runs, [], "rpm -V leería la misma cabecera")

    def test_a_dpkg_manifest_that_is_not_the_sealed_one(self):
        (f,) = self.self_check("dpkg", "unverified")
        self.assertIn("arx.md5sums", f["detail"])
        self.assertEqual(f["fp_key"], "self_check_unavailable|unverified|dpkg")
        self.assertEqual(self.runs, [], "dpkg --verify leería el mismo manifiesto")

    def test_an_unreadable_database_falls_back_to_the_tool(self):
        self.assertEqual(self.self_check("rpm", "unreadable"), [])
        self.assertEqual(self.runs[0][:2], ["rpm", "-V"])

    def test_rpmtrust_says_why(self):
        from arx.modules import rpmdb, rpmtrust

        class _Db:
            def __init__(self, heads):
                self.heads = heads

            def headers_of(self, name):
                return self.heads

        with mock.patch.object(rpmdb, "db", return_value=_Db([object()])), \
                mock.patch.object(rpmtrust, "header_verified", return_value=None):
            self.assertEqual(rpmtrust.verify_package_why("arx"), (None, "unverified"))
        with mock.patch.object(rpmdb, "db", side_effect=rpmdb.NoAnswer("busy")):
            self.assertEqual(rpmtrust.verify_package_why("arx"), (None, "unreadable"))
        with mock.patch.object(rpmdb, "db", return_value=_Db([])):
            self.assertEqual(rpmtrust.verify_package_why("arx"), (None, "unreadable"))

    def test_provenance_says_why_on_dpkg(self):
        import hashlib

        from arx.modules import pkgseal, provenance
        d = tempfile.mkdtemp(dir=_TMP)
        root, info = os.path.join(d, "root"), os.path.join(d, "info")
        os.makedirs(os.path.join(root, "usr", "bin"))
        os.makedirs(info)
        with open(os.path.join(root, "usr", "bin", "arx"), "wb") as f:
            f.write(b"arx")
        with open(os.path.join(info, "arx.md5sums"), "w") as f:
            f.write(f"{hashlib.md5(b'arx').hexdigest()}  usr/bin/arx\n")
        with mock.patch.object(self.pkgdb, "backend", return_value="dpkg"), \
                mock.patch.object(provenance, "PKG_ROOT", root), mock.patch.object(provenance, "DPKG_INFO", info):
            with mock.patch.object(pkgseal, "manifest_ok", return_value=False):
                self.assertEqual(provenance.verify_package_why("arx"), (None, "unverified"))
                self.assertIsNone(provenance.verify_package("arx"))
            with mock.patch.object(pkgseal, "manifest_ok", return_value=True):
                self.assertEqual(provenance.verify_package_why("arx"), (([], []), None))
        with mock.patch.object(self.pkgdb, "backend", return_value="dpkg"), \
                mock.patch.object(provenance, "DPKG_INFO", os.path.join(d, "none")):
            self.assertEqual(provenance.verify_package_why("arx"), (None, "unreadable"))

    def test_doctor_proposes_the_hosts_package_tool(self):
        from arx.modules import doctor
        tamper = [{"kind": "self_tamper", "detail": "x"}]
        with mock.patch.object(self.s, "self_check", return_value=tamper):
            with mock.patch.object(self.s, "host_pkg_kind", return_value="rpm"):
                self.assertIn("dnf reinstall", str(doctor.check_self({})))
            with mock.patch.object(self.s, "host_pkg_kind", return_value="dpkg"):
                self.assertIn("apt install --reinstall", str(doctor.check_self({})))
        unverified = [{"kind": "self_check_unavailable", "detail": "x", "fix": "sudo dnf reinstall arx"}]
        with mock.patch.object(self.s, "self_check", return_value=unverified):
            self.assertIn("sudo dnf reinstall arx", str(doctor.check_self({})))


# ── B111a ──────────────────────────────────────────────────────────────────────────────────────────────────────────
class B111a_AShortGateRestartIsNotAStoppedGate(unittest.TestCase):
    def setUp(self):
        from arx import accounts
        from arx.modules import bpflsm, guard, selfprotect
        self.sp = selfprotect
        self.woken = []
        selfprotect._gate_seen.clear()
        selfprotect._gate_seen.update(started=1000.0, accounts="a1", tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.clear)
        self.addCleanup(accounts._forget_gate)      # un gate que contesta queda «visto»: las demás empiezan sin él
        for p in (mock.patch.object(accounts, "governs_mark", return_value=True),
                  mock.patch.object(selfprotect, "_totp_ident", return_value=(64768, 1234)),
                  mock.patch.object(bpflsm, "secret_sets", return_value=[]),
                  mock.patch.object(guard, "_wake_in", lambda reason, delay: self.woken.append((reason, delay)))):
            p.start()
            self.addCleanup(p.stop)

    def test_the_first_silence_waits_and_asks_for_an_early_sweep(self):
        self.assertEqual(self.sp.gate_restart_findings(None), [])
        self.assertFalse(self.sp._gate_seen.get("down"))
        ((reason, delay),) = self.woken
        self.assertEqual(reason, "gate_silent")
        self.assertGreater(delay, self.sp.GATE_SILENT_GRACE_S - 5)
        self.assertLessEqual(delay, self.sp.GATE_SILENT_GRACE_S + 1)

    def test_the_grace_covers_a_normal_restart(self):
        # el del watchdog: WatchdogSec=10 + parar (TimeoutStopSec=15s) + RestartSec=500ms + arrancar (READY en
        # READY_LIMIT_S: uno que murió después de READY no espera nada)
        from arx.modules import gate
        unit = gate.unit_text("/usr/bin/arx")
        for line in ("WatchdogSec=10s", "TimeoutStopSec=15s", "RestartSec=500ms"):
            self.assertIn(line, unit)
        self.assertGreater(self.sp.GATE_SILENT_GRACE_S, 10 + 15 + 0.5 + gate.READY_LIMIT_S)

    def test_a_gate_that_systemd_is_starting_has_a_longer_grace(self):
        """En un equipo muy cargado el arranque tarda más: mientras systemd lo esté arrancando, y no sin fin."""
        from arx.modules import gate
        sp, state = self.sp, ["activating"]
        self.assertGreater(sp.GATE_STARTING_GRACE_S, 10 + 15 + 0.5 + gate.READY_LIMIT_S + gate.READY_BUSY_MAX_S)
        with mock.patch.object(sp, "_systemd_show", lambda unit, props: {"ActiveState": state[0]}):
            self.assertFalse(sp._gate_silent_too_long(now=1000.0))
            self.assertFalse(sp._gate_silent_too_long(now=1000.0 + sp.GATE_SILENT_GRACE_S + 1))
            self.assertLessEqual(self.woken[-1][1], 11.0)
            self.assertTrue(sp._gate_silent_too_long(now=1000.0 + sp.GATE_STARTING_GRACE_S))
            state[0] = "inactive"
            self.assertTrue(sp._gate_silent_too_long(now=1000.0 + sp.GATE_SILENT_GRACE_S + 1))

    def test_a_gate_back_within_the_grace_gives_no_down_alert(self):
        self.assertEqual(self.sp.gate_restart_findings(None), [])
        self.sp.gate_restart_findings({"started": 1009.0, "accounts": "a1"})
        self.assertNotIn("silent_since", self.sp._gate_seen)
        self.assertFalse(self.sp._gate_seen.get("down"))

    def test_a_gate_still_silent_after_the_grace_is_critical(self):
        self.assertEqual(self.sp.gate_restart_findings(None), [])
        self.sp._gate_seen["silent_since"] = time.monotonic() - self.sp.GATE_SILENT_GRACE_S - 1
        (f,) = self.sp.gate_restart_findings(None)
        self.assertEqual((f["sev"], f["kind"]), ("crit", "self_tamper"))
        self.assertIn("gate-totp.json", f["detail"])
        self.assertEqual(self.sp.gate_restart_findings(None), [])      # una vez

    def test_without_the_secrets_file_the_alert_is_high_after_the_grace(self):
        with mock.patch.object(self.sp, "_totp_ident", return_value=None):
            self.assertEqual(self.sp.gate_restart_findings(None), [])
            self.sp._gate_seen["silent_since"] = time.monotonic() - self.sp.GATE_SILENT_GRACE_S - 1
            (f,) = self.sp.gate_restart_findings(None)
        self.assertEqual((f["sev"], f["kind"]), ("high", "self_tamper"))

    def test_each_silence_counts_from_its_start(self):
        self.sp._gate_silent_too_long(now=100.0)
        self.assertFalse(self.sp._gate_silent_too_long(now=100.0 + self.sp.GATE_SILENT_GRACE_S - 1))
        self.assertTrue(self.sp._gate_silent_too_long(now=100.0 + self.sp.GATE_SILENT_GRACE_S))


# ── B111b ──────────────────────────────────────────────────────────────────────────────────────────────────────────
class B111b_ArxDoesNotOpenWhatTheKernelGuardsForTheGate(unittest.TestCase):
    def setUp(self):
        from arx import config
        from arx.modules import fsworker
        self.state = str(config.state_dir())
        os.makedirs(self.state, exist_ok=True)
        self.files = {}
        for name in ("gate-totp.json", "tpm-auth.key", "gate-totp.json.locked-arx-sec-7", "pkgseal.json"):
            path = os.path.join(self.state, name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, b'{"x": 1}' * 100)
            os.close(fd)
            os.chmod(path, 0o600)
            self.files[name] = path
            self.addCleanup(os.unlink, path)
        p = mock.patch.object(fsworker, "INPROC", True)
        p.start()
        self.addCleanup(p.stop)

    def guarded(self, path):
        from arx import statefile
        st = os.lstat(path)
        return statefile.kernel_guarded(st.st_dev, st.st_ino, st.st_mode, st.st_uid)

    def test_the_registry_marks_them(self):
        from arx import statefile
        self.assertEqual(sorted(e.name for e in statefile._ENTRIES if e.kernel_guarded),
                         ["gate-totp.json", "gate-totp.json.locked-{}", "logchain.key", "logchain.sign", "logchain.tree", "node.key",
                          "node.x25519", "tpm-auth.key", "tpm-half.check", "tpm-half.json", "witness.key"])   # 0.1.2 (gatesign): las llaves, del gate
        for name in ("gate-totp.json", "tpm-auth.key", "gate-totp.json.locked-arx-sec-7"):
            self.assertTrue(self.guarded(self.files[name]), name)
        self.assertFalse(self.guarded(self.files["pkgseal.json"]))
        self.assertTrue(statefile._guarded_name(".gate-totp.json.4242.tmp"))
        self.assertFalse(statefile._guarded_name("gate-totp.key"))

    def test_the_worker_does_not_open_them(self):
        """El fsworker del guardián (las huellas de un hallazgo, el operador IA, el análisis estático)."""
        from arx.modules import fsworker
        for name in ("gate-totp.json", "tpm-auth.key"):
            self.assertIsNone(fsworker.file_hash(self.files[name]), name)
            self.assertIsNone(fsworker.read(self.files[name], 64), name)
            self.assertIsNone(fsworker.sample(self.files[name], 16, 16), name)
            self.assertIsNotNone(fsworker.stat(self.files[name]), name)      # su stat no lo abre
        self.assertIsNotNone(fsworker.file_hash(self.files["pkgseal.json"]))

    def test_nor_through_a_link_or_another_name(self):
        from arx.modules import fsworker
        link = os.path.join(_TMP, "look-here")
        os.symlink(self.files["gate-totp.json"], link)
        self.addCleanup(os.unlink, link)
        self.assertIsNone(fsworker.file_hash(link))
        hard = os.path.join(self.state, "copy.json")
        os.link(self.files["gate-totp.json"], hard)
        self.addCleanup(os.unlink, hard)
        self.assertIsNone(fsworker.file_hash(hard))

    def test_the_ai_file_fact_and_the_fingerprint_do_not_read_them(self):
        import re

        from arx.ai import fingerprint, tools
        path = self.files["gate-totp.json"]
        never = mock.patch.object(tools, "_SENSITIVE", re.compile(r"(?!)"))   # el directorio temporal no cuenta
        never.start()
        self.addCleanup(never.stop)
        with mock.patch.object(fingerprint, "content_hash", side_effect=AssertionError("ni su huella")):
            ((name, value, _src),) = tools.file({"path": path}, {})
        self.assertEqual(name, f"file[{path}]")
        self.assertIn("gate", value)
        facts = [v for _n, v, _s in tools.file({"path": self.files["pkgseal.json"]}, {})]
        self.assertFalse(any("Arx's own secrets" in str(v) for v in facts))
        self.assertIsNone(fingerprint.content_hash(path))
        parts = fingerprint.parts_of({"kind": "self_tamper", "target": {"path": path}})
        self.assertNotIn("path_sha256", parts)

    def test_the_ransomware_judge_does_not_sample_them(self):
        from arx.modules import ransomware
        with mock.patch.object(ransomware.os, "open", side_effect=AssertionError("no debía abrirlo")):
            self.assertIsNone(ransomware.looks_encrypted(self.files["gate-totp.json"]))
            self.assertIsNone(ransomware.destroyed_system(self.files["tpm-auth.key"]))

    def test_only_the_names_arx_writes(self):
        """Revisión B5: un enlace duro con un nombre parecido no saca a otro fichero de las huellas."""
        from arx import statefile
        from arx.modules import bpflsm
        # el fichero que el núcleo cierra para un conjunto lleva su nombre: aquí y en bpflsm se admiten los mismos
        pre = bpflsm.PIN_PREFIX
        for name, ok in ((f"{pre}7", True), (f"{pre}12", True), (bpflsm.RC1_SET_NAME, True), ("", False), (pre, False),
                         (f"{bpflsm.RC1_SET_NAME}2", False), (f"{pre}7x", False), (f"{pre}7\n", False),
                         (f"{pre}\u0667", False), (f"x{pre}7", False), ("7", False)):
            with self.subTest(name):
                self.assertEqual((bpflsm.set_name_ok(name), statefile._guarded_name(f"gate-totp.json.locked-{name}")), (ok, ok))
        for name in (".gate-totp.json.x", "gate-totp.json.bak", ".tpm-auth.key", "gate-totp.json.locked-7"):
            self.assertFalse(statefile._guarded_name(name), name)
            alias = os.path.join(self.state, name)
            os.link(self.files["pkgseal.json"], alias)
            self.addCleanup(os.unlink, alias)
        self.assertFalse(self.guarded(self.files["pkgseal.json"]))
        for name in (".gate-totp.json.4242.tmp", ".gate-totp.json.4242.old", ".tpm-auth.key.9.tmp",
                     ".gate-totp.json.4242.0a1b2c3d.tmp"):
            self.assertTrue(statefile._guarded_name(name), name)

    def test_a_file_with_other_permissions_is_not_one_of_them(self):
        path = self.files["gate-totp.json"]
        os.chmod(path, 0o644)
        self.assertFalse(self.guarded(path))


if __name__ == "__main__":
    unittest.main()
