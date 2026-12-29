"""v0.1.0 · W2 · contenedores de verdad.

Revisión del código (2026-12-07): la atribución solo conocía Docker y solo para puertos; la contención podía SACAR un
proceso de su contenedor (scope arxconfine-…): lo liberaba de los límites del contenedor y rompía el runtime; buscar
«los procesos de /usr/bin/x» mezclaba host y contenedores con la misma ruta (otro fichero); y el canal de una reverse
shell en un contenedor bridge no se cortaba (sin regla en FORWARD, en test_core_actuators).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import containers, response  # noqa: E402

H = "c" * 64


class Identify(unittest.TestCase):
    def test_every_common_runtime_is_recognised(self):
        cases = {
            f"0::/system.slice/docker-{H}.scope": "docker",
            f"0::/docker/{H}": "docker",
            f"0::/machine.slice/libpod-{H}.scope/container": "podman",
            f"0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{H}.scope": "podman",
            f"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podab12cd34_ef56.slice/cri-containerd-{H}.scope": "containerd",
            f"0::/kubepods/burstable/podab12cd34-ef56-7890/{H}": "kubepods",
            f"0::/system.slice/crio-{H}.scope": "crio",
            f"0::/system.slice/crun-{H}.scope/container": "crio",      # un pod de CRI-O sin cgroup propio
            f"0::/system.slice/nerdctl-{H}.scope": "nerdctl",
            "0::/lxc.payload.web01/system.slice/nginx.service": "lxc",
            "0::/machine.slice/machine-buildbox.scope": "nspawn",
        }
        for cg, runtime in cases.items():
            box = containers.identify(cg)
            self.assertIsNotNone(box, cg)
            self.assertEqual(box["runtime"], runtime, cg)

    def test_the_container_path_is_the_one_to_freeze(self):
        box = containers.identify(f"0::/machine.slice/libpod-{H}.scope/container")
        self.assertEqual(box["cgroup"], f"machine.slice/libpod-{H}.scope")

    def test_what_is_not_a_container(self):
        for cg in ("0::/system.slice/nginx.service", f"0::/machine.slice/libpod-conmon-{H}.scope",
                   f"0::/system.slice/crio-conmon-{H}.scope", "0::/system.slice/crun-tienda.scope", "0::/machine.slice/machine-qemu\\x2d1\\x2dvm.scope",
                   "0::/user.slice/user-1000.slice/session-3.scope", ""):
            self.assertIsNone(containers.identify(cg), cg)


    def test_a_scope_of_runc_is_cri_os_only_if_it_has_it(self):
        cg = f"0::/system.slice/runc-{H}.scope"
        with mock.patch.object(containers, "stored", lambda box: None):
            self.assertIsNone(containers.identify(cg))
        with mock.patch.object(containers, "stored", lambda box: {"id": box["id"]} if box["runtime"] == "crio" else None):
            self.assertEqual(containers.identify(cg)["runtime"], "crio")


class RelativeToArx(unittest.TestCase):
    """Lab systemd (CI, 2026-12-07): Arx corre DENTRO de un contenedor con cgroupns=host y veía sus propios procesos
    «en un contenedor»: dejó de suspender el dropper de /tmp. Su propio contenedor es su host."""

    OWN = f"system.slice/docker-{H}.scope"

    def setUp(self):
        p = mock.patch.object(containers, "_own", [self.OWN])
        p.start()
        self.addCleanup(p.stop)

    def test_its_own_container_and_its_services_are_the_host(self):
        self.assertIsNone(containers.identify(f"0::/{self.OWN}"))
        self.assertIsNone(containers.identify(f"0::/{self.OWN}/system.slice/dropper1.service"))

    def test_a_container_nested_inside_it_is_still_a_container(self):
        inner = "a" * 64
        box = containers.identify(f"0::/{self.OWN}/system.slice/docker-{inner}.scope")
        self.assertEqual(box["id"], inner)
        self.assertEqual(box["cgroup"], f"{self.OWN}/system.slice/docker-{inner}.scope")

    def test_a_sibling_container_on_the_host_is_still_a_container(self):
        other = "b" * 64
        self.assertEqual(containers.identify(f"0::/system.slice/docker-{other}.scope")["id"], other)

    def test_on_the_host_nothing_changes(self):
        with mock.patch.object(containers, "_own", [""]):
            self.assertEqual(containers.identify(f"0::/{self.OWN}")["id"], H)


class ANewProgramInsideASystemContainer(unittest.TestCase):
    """Incus: lo que corre dentro de un contenedor de sistema se aprende con lo del host; el aviso dice en cuál."""

    host: tuple = ()

    def judge(self, exe):
        from arx.modules import containers, provenance, response, sensors
        box = {"runtime": "lxc", "id": "web1", "cgroup": "lxc.payload.web1"}
        self.inside = ((4242, 77, exe),)
        with mock.patch.object(response, "_pids_for_exe", lambda e, births=None: []), \
                mock.patch.object(containers, "in_systems", lambda e: [(4242, 77, box)]), \
                mock.patch.dict(sensors._drift_seen, {key: None for key in (*self.inside, *self.host)}, clear=True), \
                mock.patch.object(sensors, "_in_system", set(self.inside)), \
                mock.patch.object(containers, "instance", lambda name: {"image": "debian/trixie"}), \
                mock.patch.object(provenance, "_exe", lambda pid: exe), \
                mock.patch.object(provenance, "_exists", lambda path: False), \
                mock.patch.object(provenance, "_ppid", lambda pid: None), \
                mock.patch.object(provenance, "_from_web_server", lambda pid: False), \
                mock.patch("arx.modules.procsig.birth_of", lambda pid: 77):
            return provenance.enrich({"kind": "executables", "sev": "low", "detail": f"nuevo: {exe}", "why": "w",
                                      "target": {"exe": exe}})

    def test_one_of_the_host_that_already_left_is_the_hosts(self):
        self.host = ((99, 12, "/sbin/openrc"),)
        f = self.judge("/sbin/openrc")
        self.assertNotIn("container", f)
        self.assertNotIn("web1", f["detail"])

    def test_it_is_named_and_left_running(self):
        from arx.modules.response import policy
        f = self.judge("/sbin/openrc")
        self.assertEqual((f["sev"], f["harm"], f["container"]["name"]), ("med", [], "web1"))
        self.assertIn("contenedor web1 (debian/trixie)", f["detail"])
        self.assertEqual(policy.classify(f)["tier"], 0)

    def test_with_signs_of_harm_its_processes_are_the_target(self):
        from arx.modules.response import policy
        f = self.judge("/tmp/xmrig")
        self.assertEqual((f["sev"], len(f["harm"])), ("high", 1))     # el directorio temporal, no «su fichero no está»
        self.assertEqual((f["target"]["pids"], f["target"]["births"]), ([4242], {"4242": 77}))
        self.assertGreaterEqual(policy.classify(f)["tier"], 1)


class NeverPullAProcessOutOfItsContainer(unittest.TestCase):
    def setUp(self):
        self.boxes = {4242: {"runtime": "docker", "id": H, "cgroup": "x"}}
        p = mock.patch.object(containers, "of_process", lambda pid: self.boxes.get(pid))
        p.start()
        self.addCleanup(p.stop)
        self.calls = []
        p = mock.patch.object(response.subprocess, "run", lambda *a, **k: self.calls.append(a))
        p.start()
        self.addCleanup(p.stop)

    def test_no_scope_is_created_for_a_container_process_or_its_family(self):
        self.assertIsNone(response._adopt_into_scope(4242))
        self.assertIsNone(response._adopt_into_scope(100, also=[4242]))
        self.assertEqual(self.calls, [])

    def test_no_unit_confinement_either(self):
        self.assertIsNone(response._confine_pid(4242))
        self.assertEqual(self.calls, [])

    def test_a_host_finding_never_matches_a_container_process_with_the_same_path(self):
        links = {"/proc/100/exe": "/usr/local/bin/app", "/proc/4242/exe": "/usr/local/bin/app"}
        with mock.patch.object(response.os, "listdir", lambda p: ["100", "4242", "self"]), \
                mock.patch.object(response.os, "readlink", lambda p: links[p]):
            self.assertEqual(response._pids_for_exe("/usr/local/bin/app"), [100])


if __name__ == "__main__":
    unittest.main()
