"""0.0.9.1: un puerto que Docker publica para un contenedor es un despliegue, no un programa que abre un puerto.

Laboratorio de campo (2026-11-30, cinco runners): `compose up` (8082) y `docker run -p 9090:80` salían como high y,
con --enforce, se habrían bloqueado. Ahora se atribuyen a su contenedor y se avisa como medio, sin bloquear. La
atribución exige las dos mitades (proceso de Docker + contenedor en el estado de dockerd); si falta una, nada cambia.
"""
import json
import os

os.environ["ARX_LANG"] = "es"

import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.modules import containers, provenance, response  # noqa: E402

CID = "a" * 64
OTHER = "b" * 64


class ContainerAttributionTests(unittest.TestCase):
    def setUp(self):
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.proc, self.docker = os.path.join(self.d, "proc"), os.path.join(self.d, "containers")
        os.makedirs(self.docker)
        for name, value in (("PROC_ROOT", self.proc), ("DOCKER_ROOT", self.docker)):
            p = mock.patch.object(containers, name, value)
            p.start()
            self.addCleanup(p.stop)
        containers._cache.clear()
        self._container(CID, "/web", "nginx:alpine", "172.17.0.2")
        self._proc(100, "0::/system.slice/docker.service\n", ["/usr/bin/dockerd", "-H", "fd://"], ppid=1)

    def _container(self, cid, name, image, ip, host=False, privileged=False):
        os.makedirs(os.path.join(self.docker, cid), exist_ok=True)
        with open(os.path.join(self.docker, cid, "config.v2.json"), "w") as f:
            json.dump({"Name": name, "Config": {"Image": image},
                       "HostConfig": {"NetworkMode": "host" if host else "bridge", "Privileged": privileged},
                       "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "" if host else ip}}}}, f)

    def _proc(self, pid, cgroup, argv, ppid):
        p = os.path.join(self.proc, str(pid))
        os.makedirs(p, exist_ok=True)
        open(os.path.join(p, "cgroup"), "w").write(cgroup)
        open(os.path.join(p, "cmdline"), "w").write("\0".join(argv) + "\0")
        open(os.path.join(p, "stat"), "w").write(f"{pid} ({os.path.basename(argv[0])}) S {ppid} 1 1 0 -1\n")

    def _proxy(self, pid, ip="172.17.0.2", parent=100):
        self._proc(pid, "0::/system.slice/docker.service\n",
                   ["/usr/bin/docker-proxy", "-proto", "tcp", "-host-ip", "0.0.0.0", "-host-port", "9090",
                    "-container-ip", ip, "-container-port", "80", "-use-listen-fd"], ppid=parent)

    def test_a_docker_proxy_of_dockerd_is_attributed_to_its_container(self):
        self._proxy(200)
        c = containers.of_pid(200)
        self.assertEqual((c["name"], c["image"], c["via"]), ("web", "nginx:alpine", "docker-proxy"))
        self.assertEqual(containers.describe(c), "web (nginx:alpine)")

    def test_a_process_inside_a_host_network_container_is_attributed_by_its_cgroup(self):
        self._container(OTHER, "/hostnet", "python:3.12-alpine", "", host=True)
        self._proc(300, f"0::/system.slice/docker-{OTHER}.scope\n", ["python", "-m", "http.server"], ppid=250)
        c = containers.of_pid(300)
        self.assertEqual((c["name"], c["host_network"], c["via"]), ("hostnet", True, "cgroup"))

    def test_a_docker_proxy_not_started_by_dockerd_proves_nothing(self):
        self._proc(150, "0::/user.slice/session-3.scope\n", ["/bin/bash"], ppid=1)
        self._proxy(201, parent=150)  # alguien lanzó un binario llamado docker-proxy a mano
        self.assertIsNone(containers.of_pid(201))

    def test_a_container_ip_dockerd_does_not_know_proves_nothing(self):
        self._proxy(202, ip="172.17.0.99")
        self.assertIsNone(containers.of_pid(202))

    def test_an_ordinary_listener_is_not_a_container(self):
        self._proc(400, "0::/system.slice/nginx.service\n", ["/usr/sbin/nginx"], ppid=1)
        self.assertIsNone(containers.of_pid(400))

    def test_mixed_listeners_are_not_attributed_by_halves(self):
        self._proxy(200)
        self._proc(400, "0::/system.slice/nginx.service\n", ["/usr/sbin/nginx"], ppid=1)
        self.assertIsNone(containers.of_pids([200, 400]))
        self._proxy(203)  # IPv4 e IPv6 del mismo contenedor: dos docker-proxy, un contenedor
        self.assertEqual(containers.of_pids([200, 203])["name"], "web")

    def test_hostile_names_are_printable_and_bounded(self):
        self._container(OTHER, "/x\x1b[2J\nfake line" + "y" * 200, "img\n", "172.17.0.3")
        self._proxy(204, ip="172.17.0.3")
        c = containers.of_pid(204)
        self.assertNotIn("\n", c["name"] + c["image"])
        self.assertNotIn("\x1b", c["name"])
        self.assertLessEqual(len(c["name"]), 64)

    def test_a_huge_or_broken_config_is_not_read(self):
        with open(os.path.join(self.docker, CID, "config.v2.json"), "w") as f:
            f.write("{broken")
        self._proxy(205)
        self.assertIsNone(containers.of_pid(205))

    def test_the_port_finding_is_medium_alert_only_and_names_the_container(self):
        self._proxy(200)
        f = {"kind": "listen_ports", "sev": "high", "set": "listen_ports", "item": "tcp 9090 all",
             "fp_key": "listen_ports|nuevo en listen_ports: tcp 9090 all",
             "detail": "new in listen_ports: tcp 9090 all", "why": "not in the listen_ports baseline",
             "target": {"proto": "tcp", "port": 9090, "exposed": "all"}}
        with mock.patch.object(provenance, "_listener_pids", lambda proto, port, exposed=None: [200]):
            e = provenance.enrich(f)
        self.assertEqual(e["sev"], "med")
        self.assertIn("container web (nginx:alpine)", e["detail"])
        self.assertIn("alerted, not blocked", e["why"])
        self.assertEqual(response.classify(e)["tier"], 0)  # sin bloqueo, ni con --enforce
        self.assertEqual(response.fingerprint(e), response.fingerprint(f))  # la misma amenaza para el registro

    def test_without_attribution_a_new_port_stays_as_before(self):
        self._proc(400, "0::/system.slice/nginx.service\n", ["/usr/sbin/nginx"], ppid=1)
        f = {"kind": "listen_ports", "sev": "high", "detail": "new in listen_ports: tcp 4444 all",
             "target": {"proto": "tcp", "port": 4444, "exposed": "all"}}
        with mock.patch.object(provenance, "_listener_pids", lambda proto, port, exposed=None: [400]), \
                mock.patch.object(provenance, "verify_process",
                                  lambda pid: {"verified": False, "reason": "not from any package"}):
            e = provenance.enrich(f)
        self.assertEqual(e["sev"], "high")
        self.assertNotIn("container", e)
        self.assertEqual(response.classify(e)["tier"], 1)


if __name__ == "__main__":
    unittest.main()
