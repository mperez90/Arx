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
                   f"0::/system.slice/crio-conmon-{H}.scope", "0::/machine.slice/machine-qemu\\x2d1\\x2dvm.scope",
                   "0::/user.slice/user-1000.slice/session-3.scope", ""):
            self.assertIsNone(containers.identify(cg), cg)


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
