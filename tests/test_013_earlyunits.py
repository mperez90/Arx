"""Las unidades que arrancan por primera vez pronto en el arranque: cuáles se explican solas (arx.modules.earlyunits)."""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import sdbus  # noqa: E402
from arx.modules import earlyunits, pkgdb, provenance, service  # noqa: E402

LIB = "/usr/lib/systemd/system/"
GEN = "/run/systemd/generator/"
ETC = "/etc/systemd/system/"
CRYPT = "/usr/bin/systemd-cryptsetup"


class _Host(unittest.TestCase):
    def setUp(self):
        self.files, self.loaded = {}, {}
        self.packaged = {CRYPT, "/usr/lib/systemd/systemd-makefs", "/usr/lib/systemd/systemd-growfs"}
        self.sbin = tempfile.TemporaryDirectory()
        self.addCleanup(self.sbin.cleanup)
        for p in (mock.patch.object(earlyunits, "HELPERS", (self.sbin.name,)),
                  mock.patch.object(earlyunits, "_bytes", lambda path, limit: self.files.get(path)),
                  mock.patch.object(earlyunits, "_packaged_now", lambda path: path in self.packaged),
                  mock.patch.object(sdbus, "show_many", lambda units, props: {u: self.loaded.get(u, {}) for u in units}),
                  mock.patch.object(service, "sealed_units", lambda: {})):
            p.start()
            self.addCleanup(p.stop)

    def unit(self, name, path, text="", drops=(), packaged=False, **props):
        self.files[path] = text.encode()
        self.loaded[name] = {"FragmentPath": path, "DropInPaths": " ".join(drops), **props}
        if packaged:
            self.packaged.add(path)
        return name

    def helper(self, name, packaged):
        path = os.path.join(self.sbin.name, name)
        with open(path, "w", encoding="utf-8"):
            pass
        if packaged:
            self.packaged.add(path)

    def ok(self, *names):
        self.assertEqual(earlyunits.explained(names), set(names))

    def no(self, *names):
        self.assertEqual(earlyunits.explained(names), set())


class ServicesOfAPackage(_Host):
    def test_the_check_of_a_new_disk(self):
        self.ok(self.unit("systemd-fsck@dev-sdb1.service", LIB + "systemd-fsck@.service", "[Service]\nExecStart=/x\n", packaged=True))

    def test_a_service_of_no_package_or_changed(self):
        self.no(self.unit("nueva.service", ETC + "nueva.service", "[Service]\nExecStart=/usr/bin/true\n"))
        self.no(self.unit("otra.service", LIB + "otra.service", "[Service]\nExecStart=/usr/bin/true\n"))

    def test_an_added_file_that_changes_what_runs(self):
        name = self.unit("p.service", LIB + "p.service", packaged=True, drops=[ETC + "p.service.d/a.conf"])
        self.no(name)                                                   # no se puede leer
        for text, fine in (("[Unit]\nAfter=x.service\n", True), ("[Service]\nTimeoutStartSec=5\n", True),
                           ("[Service]\nExecStartPre=/x\n", False), ("[Service]\nEnvironment=A=b\n", False),
                           ("[Service]\n  BindPaths=/a:/b\n", False), ("[Service]\nExecSearchPath=/x\n", False),
                           ("[Service]\nUMask=022\rExecStart=/x\n", False)):
            with self.subTest(text=text):
                self.files[ETC + "p.service.d/a.conf"] = text.encode()
                (self.ok if fine else self.no)(name)
        self.packaged.add(ETC + "p.service.d/a.conf")
        self.ok(name)

    def test_what_gives_a_console_or_covers_the_system_is_told_every_time(self):
        for name in ("debug-shell.service", "emergency.service", "systemd-sysext.service", "systemd-confext.service"):
            self.no(self.unit(name, LIB + name, packaged=True))

    def test_a_socket(self):
        self.ok(self.unit("p.socket", LIB + "p.socket", packaged=True))
        self.no(self.unit("q.socket", ETC + "q.socket", "[Socket]\nListenStream=/run/q\n"))


class ServicesWrittenByAGenerator(_Host):
    def crypt(self, extra="", program=CRYPT, folder=GEN):
        return self.unit("systemd-cryptsetup@datos.service", folder + "systemd-cryptsetup@datos.service",
                         "[Unit]\nSourcePath=/etc/crypttab\n[Service]\nType=oneshot\nTimeoutSec=infinity\n"
                         f"ExecStart={program} attach 'datos' '/dev/sdb1' '-' ''\nExecStop=-{program} detach 'datos'\n" + extra)

    def test_with_programs_of_systemd(self):
        self.ok(self.crypt())
        self.ok(self.crypt("ExecStartPost=/usr/lib/systemd/systemd-makefs ext4 /dev/mapper/datos\n"))

    def test_with_what_systemd_itself_writes_in_them(self):
        self.ok(self.crypt("ImportCredential=cryptsetup.*\n"))
        self.ok(self.crypt("ImportCredential=fsck.*\n[Unit]\nBindsTo=dev-sdb1.device\nAfter=dev-sdb1.device\n"))
        for line in ("ImportCredential=*", "ImportCredential=cryptsetup.*:x", "LoadCredential=cryptsetup.*:/x", "BindPaths=/a:/b",
                     "BindReadOnlyPaths=/a:/b", "BindsToX=/a"):
            with self.subTest(line=line):
                self.no(self.crypt(line + "\n"))

    def test_an_added_file_that_ties_it_to_a_device(self):
        name = self.unit("p.service", LIB + "p.service", packaged=True, drops=[ETC + "p.service.d/a.conf"])
        self.files[ETC + "p.service.d/a.conf"] = b"[Unit]\nBindsTo=dev-sdb1.device\n"
        self.ok(name)

    def test_with_anything_else(self):
        self.no(self.crypt("ExecStartPost=/usr/bin/sh -c x\n"))
        self.no(self.crypt("Environment=A=b\n"))
        self.no(self.crypt("ExecStart=\nExecStart=/usr/bin/sh\n"))
        self.no(self.crypt("ExecStartPost=/usr/lib/systemd/systemd-makefs a \\\n b\n"))
        self.no(self.crypt(folder=ETC))
        self.no(self.crypt(program="/opt/systemd-cryptsetup"))
        self.packaged.discard(CRYPT)
        self.no(self.crypt())


class VolumeGroups(_Host):
    """La unidad que la regla de udev de lvm2 lanza por cada grupo de volúmenes."""
    RULE = ('ENV{LVM_VG_NAME_COMPLETE}=="?*", RUN+="/usr/bin/systemd-run --no-block --property DefaultDependencies=no '
            '--unit lvm-activate-$env{LVM_VG_NAME_COMPLETE} /usr/sbin/lvm vgchange -aay --autoactivation event '
            '$env{LVM_VG_NAME_COMPLETE}"\n')

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.d = {n: os.path.join(self.dir.name, n) for n in ("lib", "etc", "sbin", "online")}
        for path in self.d.values():
            os.mkdir(path)
        for p in (mock.patch.object(earlyunits, "LVM_RULES", (self.d["lib"],)),
                  mock.patch.object(earlyunits, "LVM_OVER", (self.d["etc"],)),
                  mock.patch.object(earlyunits, "LVM_SEEN", (self.d["online"],)),
                  mock.patch.object(earlyunits, "_SBIN", (self.d["sbin"] + "/",))):
            p.start()
            self.addCleanup(p.stop)
        self.lvm = self.put("sbin", "lvm")
        self.rule = self.put("lib", "69-dm-lvm.rules", self.RULE)
        self.packaged |= {self.lvm, self.rule}
        self.put("online", "datos")

    def put(self, where, name, text=""):
        path = os.path.join(self.d[where], name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        self.files[path] = text.encode()
        return path

    def test_the_group_of_a_new_disk(self):
        self.ok("lvm-activate-datos.service")
        self.put("online", "vg-1")
        self.ok("lvm-activate-vg-1.service", "lvm-activate-vg\\x2d1.service")

    def test_a_group_that_is_not_there(self):
        for name in ("lvm-activate-otro.service", "lvm-activate-.service", "lvm-activate-...service",
                     "lvm-activate-..\\x2fonline.service", "lvm-activate-datos.socket", "x-lvm-activate-datos.service"):
            with self.subTest(name=name):
                self.no(name)

    def test_without_the_program_or_the_rule_of_the_package(self):
        for path in (self.lvm, self.rule):
            with self.subTest(path=os.path.basename(path)):
                self.packaged.discard(path)
                self.no("lvm-activate-datos.service")
                self.packaged.add(path)
        self.ok("lvm-activate-datos.service")
        self.files[self.rule] = ("#" + self.RULE).encode()
        self.no("lvm-activate-datos.service")

    def test_a_copy_of_the_rule_in_its_place(self):
        self.put("etc", "69-dm-lvm.rules", "# la mía\n" + self.RULE)
        self.ok("lvm-activate-datos.service")
        self.put("etc", "69-dm-lvm.rules", self.RULE.replace("vgchange", "otra"))
        self.no("lvm-activate-datos.service")

    def test_one_that_is_still_loaded(self):
        name, where = "lvm-activate-datos.service", "/run/systemd/transient/lvm-activate-datos.service"
        text = f'[Unit]\nDefaultDependencies=no\n[Service]\nExecStart="{self.lvm}" "vgchange" "-aay" "--autoactivation" "event" "datos"\n'
        self.ok(self.unit(name, where, text))
        self.no(self.unit(name, where, text, drops=[ETC + "x.conf"]))
        self.no(self.unit(name, where, text + "Environment=A=b\n"))
        self.no(self.unit(name, where, text + "ExecStartPost=/usr/bin/true\n"))
        self.no(self.unit(name, where, text.replace('"datos"', '"otro"')))
        self.ok(self.unit(name, where, text.replace("[Service]\n", "[Service]\nExecStart=\n")))       # como lo escribe systemd
        self.no(self.unit(name, where, text.replace("[Service]\n", "[Service]\nExecStart=\nExecStart=/x\n")))
        self.no(self.unit(name, ETC + name, text))


class Mounts(_Host):
    def disk(self, name="srv-datos.mount", where="/srv/datos", kind="ext4", folder=GEN, extra="", live=None, **more):
        return self.unit(name, folder + name, f"[Mount]\nWhat=/dev/sdb1\nWhere={where}\nType={kind}\n{extra}",
                         Where=where, Type=live or kind, **more)

    def test_a_new_disk_and_a_new_snap(self):
        self.ok(self.disk(), self.disk("snap-core22-1700.mount", "/snap/core22/1700", "squashfs", ETC, "Options=nodev,ro\n"),
                self.unit("dev-sdb2.swap", GEN + "dev-sdb2.swap", "[Swap]\nWhat=/dev/sdb2\n"))

    def test_over_the_programs_of_the_system(self):
        for where in ("/usr", "/usr/lib/systemd", "/etc", "/lib", "/run/systemd", "/var/lib/arx", "/srv/../usr/lib", ""):
            with self.subTest(where=where):
                self.no(self.disk(where=where))

    def test_the_helper_of_its_type(self):
        self.helper("mount.nfs", True)
        self.helper("mount.raro", False)
        self.ok(self.disk(kind="nfs"))
        self.no(self.disk(kind="raro"))
        self.no(self.disk(kind="raro.x"))
        self.no(self.disk(kind="ext4", live="raro"))
        self.no(self.disk(kind="auto"))                  # sin saber de qué tipo: todos han de ser de un paquete
        self.ok(self.disk(kind="auto", live="ext4"))

    def test_with_something_that_changes_what_runs(self):
        self.no(self.disk(extra="Environment=A=b\n"))
        name = self.disk(drops=[ETC + "srv-datos.mount.d/a.conf"])
        self.files[ETC + "srv-datos.mount.d/a.conf"] = b"[Mount]\nEnvironmentFile=/x\n"
        self.no(name)

    def test_without_its_file(self):
        self.no("srv-otro.mount")

    def test_of_the_initrd(self):
        self.disk()
        self.ok("sysroot-srv-datos.mount")
        self.no("sysroot-otro.mount")
        self.disk("-.mount", "/")
        self.ok("sysroot.mount")


class NothingToAsk(_Host):
    def test_systemd_does_not_answer(self):
        name = self.unit("p.service", LIB + "p.service", packaged=True)
        with mock.patch.object(sdbus, "show_many", lambda units, props: None):
            self.no(name)
        self.ok(name)

    def test_one_that_cannot_be_looked_at_does_not_stop_the_others(self):
        self.ok(self.unit("p.service", LIB + "p.service", packaged=True))
        self.unit("q.service", LIB + "q.service")
        real = earlyunits._explained

        def look(unit, got, seen):
            if unit == "q.service":
                raise RuntimeError("x")
            return real(unit, got, seen)
        with mock.patch.object(earlyunits, "_explained", look):
            self.assertEqual(earlyunits.explained(["p.service", "q.service"]), {"p.service"})

    def test_an_arx_unit_as_arx_wrote_it(self):
        name = self.unit("arx-nueva.service", ETC + "arx-nueva.service", "[Service]\nExecStart=/x\n")
        with mock.patch.object(service, "_sha", lambda p: "abc"):
            self.no(name)
            with mock.patch.object(service, "sealed_units", lambda: {ETC + name: "abc"}):
                self.ok(name)
            with mock.patch.object(service, "sealed_units", lambda: {ETC + name: "def"}):
                self.no(name)


class AsThePackageInstalledIt(unittest.TestCase):
    """El dueño y el resumen que da el paquete, sin lanzar procesos."""

    def test_only_a_proven_yes(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(os.path.realpath(d), "p.service")
            with open(path, "wb") as f:
                f.write(b"[Unit]\n")
            good = {("md5", hashlib.md5(b"[Unit]\n", usedforsecurity=False).hexdigest())}

            def silent(p):
                raise pkgdb.NoAnswer("x")
            for owner, want, answer in ((lambda p: "pkg", good, True), (lambda p: "pkg", {("md5", "0" * 32)}, False),
                                        (lambda p: "pkg", None, False), (lambda p: None, good, False), (silent, good, False)):
                with self.subTest(want=want, answer=answer), mock.patch.object(pkgdb, "owner", owner), \
                        mock.patch.object(pkgdb, "backend", lambda: "dpkg"), \
                        mock.patch.object(provenance, "expected_digests", lambda p, k, w=want: w):
                    self.assertIs(earlyunits._packaged_now(path), answer)

    def test_a_pipe_in_its_place_does_not_stop_the_gate(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkfifo(os.path.join(d, "p"))
            self.assertIsNone(earlyunits._read(os.path.join(d, "p")))
            self.assertIsNone(earlyunits._read(d))


if __name__ == "__main__":
    unittest.main()
