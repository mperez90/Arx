"""0.1.3 (B57) · lo que se dice de un contenedor y de quien lo ejecuta: la huella de un aviso, la zona de retención, los
runtimes de cada motor y lo que se lee una vez por barrido.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.ai import fingerprint  # noqa: E402
from arx.modules import baseline, containers, kshield, procid, sensors, sweepcache  # noqa: E402
from arx.modules.response import confinement, freezer  # noqa: E402

SLEEP = "/usr/bin/sleep"
UNIT = f"""# This is a transient unit file, created programmatically via the systemd API. Do not edit.
[Unit]
Description=Arx holding area: held processes (stopping it ends them)

[Service]
Slice=arxconfine.slice
Delegate=yes
RemainAfterExit=yes
SuccessExitStatus=1 2 3
ExecStart=
ExecStart="{SLEEP}" "infinity"
"""


class Case(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def patch(self, *a, **k):
        p = mock.patch.object(*a, **k)
        self.addCleanup(p.stop)
        return p.start()

    def file(self, path, text="x", mode=0o644):
        path = os.path.join(self.d, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.chmod(path, mode)
        return path


class OneDecisionForEachContainer(Case):
    def fp(self, name=None, **target):
        f = {"kind": "executables", "item": "/usr/bin/x", "target": {"exe": "/usr/bin/x", **target}}
        return fingerprint.parts_of({**f, "container": {"name": name}} if name else f)

    def test_the_same_program_in_two_containers(self):
        self.patch(fingerprint, "content_hash", lambda path, pids=(): f"h:{path}")
        self.assertNotEqual(self.fp("web1"), self.fp("web2"))
        self.assertEqual(self.fp("web1"), self.fp("web1"))
        self.assertEqual(self.fp("web1")["exe_sha256"], "h:None")       # la ruta es la de dentro, no la del servidor

    def test_what_is_not_in_a_container_keeps_its_own(self):
        self.patch(fingerprint, "content_hash", lambda path, pids=(): f"h:{path}")
        self.assertEqual(self.fp(), {"kind": "executables", "exe": "/usr/bin/x", "exe_sha256": "h:/usr/bin/x"})
        port = {"kind": "listen_ports", "item": "tcp/80", "target": {"exe": "/usr/bin/x"}}
        self.assertEqual(fingerprint.parts_of(port), fingerprint.parts_of({**port, "container": {"name": "web1"}}))


class TheHoldingAreaIsNotANewService(Case):
    def setUp(self):
        super().setUp()
        self.patch(freezer, "_cgfs", lambda: f"{self.d}/cg")
        self.patch(freezer, "_TRANSIENT_DIR", f"{self.d}/transient")
        self.patch(freezer, "_HOLD_DIRS", (f"{self.d}/etc", f"{self.d}/lib"))
        self.patch(freezer, "_hold_uid", lambda st: 0)
        self.patch(confinement, "_confine_root", lambda: "arxconfine.slice/")
        self.patch(freezer.runcmd, "tool", lambda name: SLEEP)
        self.file("cg/arxconfine.slice/arxhold.service/cgroup.procs", "")

    def new(self):
        got = baseline.compare({"sets": {"services": {}}, "gauges": {}},
                               {"sets": {"services": {"arxhold.service"}}, "gauges": {}})
        return [a["item"] for a in got]

    def test_the_one_arx_made(self):
        self.file("transient/arxhold.service", UNIT)
        self.assertEqual(self.new(), [])

    def test_another_with_its_name_is(self):
        self.assertEqual(self.new(), ["arxhold.service"])               # sin unidad transitoria
        for text in (UNIT.replace("infinity", "60"), UNIT.replace(SLEEP, "/opt/x"), UNIT + "ExecStartPost=/opt/x\n",
                     UNIT + f"ExecStart={SLEEP} infinity\n", UNIT + "Environment=A=1\n"):
            self.file("transient/arxhold.service", text)
            self.assertEqual(self.new(), ["arxhold.service"], text)
        self.file("transient/arxhold.service", UNIT, 0o666)
        self.assertEqual(self.new(), ["arxhold.service"])
        self.file("transient/arxhold.service", UNIT)
        for extra in ("etc/arxhold.service", "lib/arxhold.service.d/x.conf", "transient/arxhold.service.d/x.conf"):
            path = self.file(extra)
            self.assertEqual(self.new(), ["arxhold.service"], extra)
            shutil.rmtree(os.path.dirname(path)) if path.endswith(".conf") else os.unlink(path)
        self.assertEqual(self.new(), [])
        shutil.rmtree(f"{self.d}/cg")
        self.assertEqual(self.new(), ["arxhold.service"])


class RuntimesOfEachEngine(Case):
    def setUp(self):
        super().setUp()
        self.patch(kshield, "RUNTIME_GLOBS", (f"{self.d}/sys/{{n}}",))
        self.patch(kshield, "RUNTIME_CONFIGS", ())
        self.patch(kshield, "LXD_SNAP", f"{self.d}/none")

    def test_the_ones_of_an_account_do_not_leave_out_the_systems(self):
        runc = self.file("sys/runc")
        comms = {}
        for n in range(40):
            self.file(f"home/{n}/runc")
            os.makedirs(f"{self.d}/proc/{n}")
            os.symlink(f"{self.d}/home/{n}/crio", f"{self.d}/proc/{n}/exe")
            comms[str(n)] = "crio"
        real = os.stat

        def owned(path, *a, **k):
            st = real(path, *a, **k)
            return os.stat_result((*st[:4], 0 if path == runc else 1000, *st[5:]))
        with mock.patch.object(kshield.os, "stat", owned):
            got = kshield.runtime_paths(f"{self.d}/proc", comms)
        self.assertEqual((got[0], len(got)), (runc, 33))

    def exempt(self, verified):
        crun = self.file("sys/crun")
        with mock.patch.object(procid, "trusted_file", lambda p: None), \
                mock.patch.object(kshield, "find_tools", lambda names: []), \
                mock.patch.object(kshield.unitpowers, "interpreters", dict), \
                mock.patch.object(kshield, "verified_files", lambda paths: frozenset({crun} & set(paths) if verified else ())):
            return crun, kshield.exempt_sets(comms={})[0]

    def test_one_in_a_loose_directory_counts_if_its_package_proves_it(self):
        crun, got = self.exempt(True)
        self.assertEqual(got, {crun: kshield.X_RUNTIME})
        self.assertEqual(self.exempt(False)[1], {})


class OncePerSweep(Case):
    def setUp(self):
        super().setUp()
        sweepcache.begin_sweep()
        self.addCleanup(sweepcache.end_sweep)

    def test_the_runtimes_of_the_host(self):
        crun = self.file("crun")
        paths = self.patch(kshield, "runtime_paths", mock.Mock(return_value=[crun]))
        self.patch(kshield, "find_tools", lambda names: [])
        for pid in ("1", "2", "3"):
            os.makedirs(f"{self.d}/proc/{pid}")
            os.symlink(crun, f"{self.d}/proc/{pid}/exe")
        self.assertEqual([kshield.sealed_runtime(f"{self.d}/proc", p) for p in (1, 2, 3)], [crun] * 3)
        self.assertEqual(paths.call_count, 1)

    def test_the_names_of_the_pods(self):
        uids = [f"1234abcd-12ab-34cd-56ef-12345678900{n}" for n in range(3)]
        for uid in uids:
            os.makedirs(f"{self.d}/logs/web_shop-6d4cf56db6-x8k2q_{uid}")
        listed = self.patch(containers.os, "listdir", mock.Mock(side_effect=os.listdir))
        for uid in uids:
            self.assertEqual(containers.pod_of(f"kubepods/burstable/pod{uid}", f"{self.d}/logs"), "web/shop")
        self.assertEqual(listed.call_count, 1)

    def test_the_label_of_a_process(self):
        box = {"runtime": "lxc", "id": "web1", "cgroup": "lxc.payload.web1"}
        self.patch(sensors, "_proc_cgroup", lambda pid: "0::/lxc.payload.web1")
        verify = self.patch(containers, "verify", mock.Mock(return_value=box))
        self.patch(containers, "labelled", lambda b: {"name": "web1"})
        first = sensors._box_label(7)
        first["name"] = "otro"
        self.assertEqual(sensors._box_label(7), {"name": "web1"})
        self.assertEqual(verify.call_count, 1)

    def test_what_runs_in_the_system_containers(self):
        from arx.modules import procsig
        listed = self.patch(containers.os, "listdir", mock.Mock(return_value=["7", "8", "9", "self"]))
        self.patch(containers, "_cgroup", lambda pid: "0::/lxc.payload.web1" if pid != 9 else "0::/system.slice/a.service")
        self.patch(containers, "instance", lambda name: None)
        self.patch(containers, "verify", lambda pid, box: box)
        self.patch(procsig, "birth_of", lambda pid: pid * 10)
        self.patch(procsig, "exe_of", lambda pid: "/sbin/init" if pid == 7 else "/usr/bin/x")
        self.assertEqual([p[:2] for p in containers.in_systems("/usr/bin/x")], [(8, 80)])
        self.assertEqual([p[:2] for p in containers.in_systems("/sbin/init")], [(7, 70)])
        self.assertEqual(containers.in_systems("/opt/y"), [])
        self.assertEqual(listed.call_count, 1)


if __name__ == "__main__":
    unittest.main()
