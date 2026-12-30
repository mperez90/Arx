"""0.0.9.1: un oyente TCP que abre y cierra entre dos barridos ya no pasa sin verse.

El vigía pregunta al núcleo (sock_diag) cada 2 s por lo que escucha; lo nuevo y desconocido se apunta con su dueño en
ese momento. En el barrido, lo que ya cerró se avisa con lo apuntado: alto (y bloqueado con --enforce), medio si era
de un contenedor, sin bloqueo si era un programa de un paquete arrancado por su servicio.
"""
import os

os.environ["ARX_LANG"] = "es"

import socket
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.modules import guard, portwatch, response  # noqa: E402


class PollTests(unittest.TestCase):
    def setUp(self):
        portwatch.take()
        portwatch.set_known(["tcp 22 all"])
        self.now = {("0.0.0.0", 22, 100): 0}
        self.udp = {}
        p = mock.patch.object(portwatch, "listening", lambda: dict(self.now))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(portwatch, "listening_udp", lambda: dict(self.udp))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(portwatch, "_owner",
                              lambda inode: {"pid": 4242, "exe": "/usr/bin/python3.12", "cgroup": "/user.slice/x"})
        p.start()
        self.addCleanup(p.stop)

    def test_the_first_pass_only_takes_the_picture(self):
        self.assertEqual(portwatch.poll(None), self.now)
        self.assertEqual(portwatch.take(), [])

    def test_a_new_unknown_listener_is_noted_with_its_owner_and_wakes_the_guard(self):
        prev = portwatch.poll(None)
        self.now[("0.0.0.0", 4444, 200)] = 1000
        woken = []
        portwatch.poll(prev, woken.append, now=5.0)
        rec = portwatch.take()
        self.assertEqual([(r["item"], r["pid"], r["uid"]) for r in rec], [("tcp 4444 all", 4242, 1000)])
        self.assertEqual(woken, ["port"])
        self.assertEqual(portwatch.take(), [])  # se entrega una vez

    def test_a_known_port_reopening_is_not_noted(self):
        prev = portwatch.poll(None)
        del self.now[("0.0.0.0", 22, 100)]
        self.now[("::", 22, 101)] = 0  # sshd reiniciado: otro inodo, el mismo puerto conocido
        portwatch.poll(prev)
        self.assertEqual(portwatch.take(), [])

    def test_loopback_and_one_interface_keep_their_exposure(self):
        self.assertEqual(portwatch.item("127.0.0.1", 5432), "tcp 5432 local")
        self.assertEqual(portwatch.item("::1", 5432), "tcp 5432 local")
        self.assertEqual(portwatch.item("::", 80), "tcp 80 all")
        self.assertEqual(portwatch.item("10.0.0.5", 80), "tcp 80 iface")

    def test_the_queue_is_bounded(self):
        prev = portwatch.poll(None)
        for i in range(portwatch.PENDING_MAX + 20):
            self.now[("0.0.0.0", 10000 + i, 300 + i)] = 0
        portwatch.poll(prev)
        self.assertEqual(len(portwatch.take()), portwatch.PENDING_MAX)


class ClosedListenerTests(unittest.TestCase):
    def setUp(self):
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")

    def _rec(self, **kw):
        return {"at": 1.0, "item": "tcp 4444 all", "host": "0.0.0.0", "port": 4444, "uid": 1000,
                "pid": 4242, "exe": "/usr/bin/python3.12", "cgroup": "/user.slice/user-1000.slice/session-3.scope",
                **kw}

    def test_a_bind_shell_that_closed_is_high_named_and_blockable(self):
        f = guard._closed_listeners([self._rec(exe="/tmp/x")], set())
        self.assertEqual(len(f), 1)
        f = f[0]
        self.assertEqual((f["sev"], f["kind"], f["item"]), ("high", "listen_ports", "tcp 4444 all"))
        self.assertIn("closed before the sweep, by /tmp/x (pid 4242, uid 1000)", f["detail"])
        self.assertEqual(f["fp_key"], "listen_ports|nuevo en listen_ports: tcp 4444 all")  # la huella de siempre
        self.assertEqual(response.classify(f)["tier"], 1)  # con --enforce, que no vuelva a abrirse

    def test_a_server_someone_starts_and_stops_is_told_once_a_day(self):
        """Quien desarrolla arranca y para el suyo cada poco: medio, sin bloquear y con una sola huella por puerto y día."""
        now = time.time() // 86400 * 86400 + 3600
        with mock.patch.object(guard.time, "time", lambda: now):
            a, b, other = (guard._closed_listeners([self._rec(**kw)], set())[0] for kw in ({}, {"pid": 4300}, {"port": 5173}))
        self.assertEqual((a["sev"], response.classify(a)["tier"]), ("med", 0))
        self.assertEqual(a["fp_key"], b["fp_key"])
        self.assertNotEqual(a["fp_key"], other["fp_key"])
        with mock.patch.object(guard.time, "time", lambda: now + 86400):
            self.assertNotEqual(guard._closed_listeners([self._rec()], set())[0]["fp_key"], a["fp_key"])

    def test_which_programs_are_that(self):
        unit = "/system.slice/web.service"
        for exe, cgroup, pkg, whole, sev in (
                ("/usr/bin/python3.12", unit, "python3.12", True, "med"), ("/usr/bin/python3.12", unit, "python3.12", False, "high"),
                ("/usr/bin/python3.12", unit, "python3.12", None, "high"), ("/opt/x", unit, None, None, "high"),
                ("/usr/bin/python3.12 (deleted)", "/user.slice/user-1000.slice/session-3.scope", None, None, "high"),
                ("/dev/shm/x", "/user.slice/user-1000.slice/session-3.scope", None, None, "high"),
                ("", "/user.slice/user-1000.slice/session-3.scope", None, None, "high")):
            with mock.patch.object(guard.provenance, "package_of", lambda p, pkg=pkg: pkg), \
                    mock.patch.object(guard.provenance, "intact", lambda p, k=None, whole=whole: whole):
                self.assertEqual(guard._usual_program(exe, cgroup), sev == "med", (exe, cgroup, whole))

    def test_a_program_that_is_not_the_file_of_its_path(self):
        """Lo que se sabe de la ruta no se dice de un proceso que corre otro fichero."""
        with mock.patch.object(guard.provenance, "package_of", lambda p: "python3.12"), \
                mock.patch.object(guard.provenance, "intact", lambda p, k=None: True):
            for cgroup in ("/user.slice/user-1000.slice/session-3.scope", "/system.slice/web.service"):
                f = guard._closed_listeners([self._rec(cgroup=cgroup, other=True)], set())[0]
                self.assertEqual((f["sev"], f["provenance"]["verified"]), ("high", False), cgroup)
        with mock.patch("arx.modules.exeid.another", lambda pid, path, proc: True), \
                mock.patch("arx.modules.containers.of_pid", lambda pid: None):
            self.assertTrue(portwatch._process(4242)["other"])
        with mock.patch("arx.modules.exeid.another", lambda pid, path, proc: False), \
                mock.patch("arx.modules.containers.of_pid", lambda pid: None):
            self.assertNotIn("other", portwatch._process(4242))

    def test_what_is_still_open_goes_the_usual_way(self):
        self.assertEqual(guard._closed_listeners([self._rec()], {"tcp 4444 all"}), [])

    def test_the_same_port_twice_is_one_finding(self):
        self.assertEqual(len(guard._closed_listeners([self._rec(), self._rec(pid=4243)], set())), 1)

    def test_a_container_port_is_medium_and_not_blocked(self):
        box = {"id": "a" * 12, "name": "job", "image": "alpine:3.20", "via": "docker-proxy"}
        f = guard._closed_listeners([self._rec(container=box)], set())[0]
        self.assertEqual(f["sev"], "med")
        self.assertIn("container job (alpine:3.20)", f["detail"])
        self.assertEqual(response.classify(f)["tier"], 0)

    def test_a_packaged_program_of_its_service_is_alerted_not_blocked(self):
        rec = self._rec(exe="/usr/bin/certbot", cgroup="/system.slice/certbot.service", uid=0)
        with mock.patch.object(guard.provenance, "package_of", lambda p: "certbot"):
            f = guard._closed_listeners([rec], set())[0]
        self.assertTrue(f["provenance"]["verified"])
        self.assertEqual(response.classify(f)["tier"], 0)

    def test_the_same_program_from_a_login_session_is_not_trusted(self):
        rec = self._rec(exe="/usr/bin/certbot")  # paquete, pero desde una sesión: no su servicio
        with mock.patch.object(guard.provenance, "package_of", lambda p: "certbot"):
            f = guard._closed_listeners([rec], set())[0]
        self.assertFalse(f["provenance"]["verified"])

    def test_enrichment_keeps_what_the_watcher_saw(self):
        f = guard._closed_listeners([self._rec()], set())[0]
        with mock.patch.object(guard.provenance, "_listener_pids", lambda proto, port, exposed=None: []):
            e = guard.provenance.enrich(f)
        self.assertEqual(e["provenance"]["reason"], "it closed before it could be checked")

    def test_hostile_exe_names_are_printable(self):
        f = guard._closed_listeners([self._rec(exe="/tmp/x\nfake line\x1b[2J")], set())[0]
        self.assertNotIn("\n", f["detail"])
        self.assertNotIn("\x1b", f["detail"])


class StartTests(unittest.TestCase):
    def test_without_root_it_does_not_start(self):
        portwatch._state.update(mode="off", error=None)
        with mock.patch.object(portwatch.os, "geteuid", lambda: 1000):
            self.assertFalse(portwatch.start(lambda r: None))
        self.assertEqual(portwatch.status()["mode"], "unavailable")

    def test_it_stops_when_asked(self):
        portwatch._state.update(mode="off", error=None)
        with mock.patch.object(portwatch.os, "geteuid", lambda: 0), \
                mock.patch.object(portwatch, "listening", lambda: {}), \
                mock.patch.object(portwatch, "PORTWATCH_S", 0.01):
            self.assertTrue(portwatch.start(lambda r: None))
            portwatch.stop()
            for _ in range(200):
                if portwatch.status()["mode"] == "off":
                    break
                import time
                time.sleep(0.01)
        self.assertEqual(portwatch.status()["mode"], "off")


class UdpTests(PollTests):
    """W4 (0.1.0): también los oyentes UDP, sin el ruido de los clientes."""

    def test_a_new_udp_listener_is_noted(self):
        prev = portwatch.poll(None)
        self.udp = {("udp", "0.0.0.0", 4444, 300): 33}
        portwatch.poll(prev)
        self.assertEqual([r["item"] for r in portwatch.take()], ["udp 4444 all"])

    def test_clients_are_not_listeners(self):
        prev = portwatch.poll(None)
        self.udp = {("udp", "0.0.0.0", 68, 301): 0, ("udp", "0.0.0.0", 546, 302): 0,
                    ("udp", "0.0.0.0", 45123, 303): 1000}  # DHCP y un puerto efímero de un cliente DNS
        with mock.patch("arx.modules.baseline._ephemeral_range", lambda: (32768, 60999)):
            portwatch.poll(prev)
        self.assertEqual(portwatch.take(), [])

    def test_a_known_udp_service_is_not_noted(self):
        portwatch.set_known(["tcp 22 all", portwatch.udp_item("127.0.0.53", 53)])  # lo que la base aprendió
        prev = portwatch.poll(None)
        self.udp = {("udp", "127.0.0.53", 53, 304): 101}
        portwatch.poll(prev)
        self.assertEqual(portwatch.take(), [])


@unittest.skipUnless(hasattr(socket, "AF_NETLINK"), "sock_diag es de Linux")
class RealKernelTests(unittest.TestCase):
    def test_the_kernel_lists_a_socket_we_open_and_forgets_it_when_closed(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        try:
            now = portwatch.listening()
        except OSError:
            self.skipTest("sock_diag no disponible en este núcleo")
        mine = [k for k in now if k[1] == port]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0][0], "127.0.0.1")
        self.assertEqual(portwatch._owner(mine[0][2]).get("pid"), os.getpid())
        s.close()
        self.assertFalse([k for k in portwatch.listening() if k[1] == port])


if __name__ == "__main__":
    unittest.main()
