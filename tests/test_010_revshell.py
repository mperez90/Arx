"""v0.1.0 · W3 · reverse shells de cualquier intérprete, por comportamiento y no por nombre.

El README de la 0.0.9.2 lo admitía: «Reverse shells written in Python, Perl or PHP aren't caught yet»; el detector
solo miraba si el programa se llamaba bash, sh, nc o socat. Ahora también cuenta:
  · «stdio»: dos o más de fd 0/1/2 son el mismo socket saliente;
  · «pty»: el dueño del socket retiene /dev/ptmx y un hijo suyo usa /dev/pts (pty.spawn, socat …pty).
La gravedad sale del contexto: crit si lo lanzó un servicio, un servidor de red o está en un contenedor; high en una
sesión interactiva. Lo entrante (inetd, sshd@) y lo que solo tiene un descriptor en el socket no cuenta.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import execwatch, recon, sensors  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

C2 = "203.0.113.5"


def row(pid, exe, inode, local_port=51234, ip=C2, port=4444, state="ESTABLISHED"):
    return {"pid": pid, "exe": exe, "inode": inode, "local_port": local_port, "remote_ip": ip, "remote_port": port,
            "state": state}


class Behaviour(unittest.TestCase):
    def setUp(self):
        self.cgroups = {}
        self.parents = {}
        self.names = {}
        for target, name, value in (
                (recon, "local_ips", lambda: {"127.0.0.1", "10.0.0.2"}),
                (sensors, "_proc_cgroup", lambda pid: self.cgroups.get(pid, "")),
                (sensors, "_proc_ppid", lambda pid: self.parents.get(pid)),
                (sensors, "_proc_exe_name", lambda pid: self.names.get(pid, "")),
                (execwatch, "_stat", lambda pid: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def detect(self, rows, scan, listen=frozenset({22, 80})):
        return sensors.detect_reverse_shell(owners=rows, listen_ports=set(listen), scan=scan)

    def test_a_python_shell_in_a_service_is_critical(self):
        self.cgroups[300] = "system.slice/app.service"
        ev = self.detect([row(300, "/usr/bin/python3.12", "777")],
                         {"stdio": {300: {0: "777", 1: "777", 2: "777"}}, "ptmx": set(), "pts": set()})
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]["kind"], ev[0]["sev"], ev[0]["target"]["rule"]), ("reverse_shell", "crit", "stdio"))
        self.assertIn("app.service", ev[0]["detail"])
        self.assertEqual(ev[0]["target"]["pids"], [300])

    def test_a_perl_shell_in_an_interactive_session_is_high(self):
        self.cgroups[301] = "user.slice/user-1000.slice/session-4.scope"
        ev = self.detect([row(301, "/usr/bin/perl", "778")],
                         {"stdio": {301: {0: "778", 1: "778"}}, "ptmx": set(), "pts": set()})
        self.assertEqual(ev[0]["sev"], "high")

    def test_a_php_webshell_child_is_critical_whoever_its_cgroup(self):
        self.parents.update({302: 250, 250: 1})
        self.names[250] = "php-fpm8.3"
        ev = self.detect([row(302, "/usr/bin/php8.3", "779")],
                         {"stdio": {302: {0: "779", 1: "779", 2: "779"}}, "ptmx": set(), "pts": set()})
        self.assertEqual(ev[0]["sev"], "crit")
        self.assertIn("php-fpm8.3", ev[0]["detail"])

    def test_a_pty_relay_in_a_container_is_critical(self):
        self.cgroups[303] = "system.slice/docker-" + "a" * 64 + ".scope"
        self.parents[304] = 303
        ev = self.detect([row(303, "/usr/bin/python3", "780")],
                         {"stdio": {}, "ptmx": {303}, "pts": {304}})
        self.assertEqual((ev[0]["sev"], ev[0]["target"]["rule"]), ("crit", "pty"))
        self.assertIn("contenedor", ev[0]["detail"])

    def test_a_packaged_remote_session_agent_is_not_a_reverse_shell(self):
        # revisión de fase 1: AWS Session Manager hace exactamente un relé de terminal sobre una conexión saliente
        from arx.modules import provenance
        self.parents[311] = 310
        scan = {"stdio": {}, "ptmx": {310}, "pts": {311}}
        exe = "/usr/bin/ssm-session-worker"
        with mock.patch.object(provenance, "package_of", lambda p: "amazon-ssm-agent" if p == exe else None):
            self.assertEqual(self.detect([row(310, exe, "790")], scan), [])
            fake = self.detect([row(310, "/tmp/ssm-session-worker", "790")], scan)  # el nombre solo no basta
        self.assertEqual([f["target"]["rule"] for f in fake], ["pty"])
        self.assertEqual((fake[0]["set"], fake[0]["item"]), ("remote_agents", "/tmp/ssm-session-worker"))

    def test_an_accepted_relay_is_not_reported_again(self):
        self.parents[313] = 312
        sensors.set_known_agents({"/opt/remote/agent"})
        self.addCleanup(sensors.set_known_agents, ())
        self.assertEqual(self.detect([row(312, "/opt/remote/agent", "791")],
                                     {"stdio": {}, "ptmx": {312}, "pts": {313}}), [])

    def test_an_inbound_connection_to_a_listener_is_not_a_reverse_shell(self):
        ev = self.detect([row(305, "/usr/sbin/sshd", "781", local_port=22)],
                         {"stdio": {305: {0: "781", 1: "781", 2: "781"}}, "ptmx": set(), "pts": set()})
        self.assertEqual(ev, [])

    def test_one_descriptor_on_a_socket_is_not_enough(self):
        ev = self.detect([row(306, "/usr/bin/node", "782")],
                         {"stdio": {306: {2: "782"}}, "ptmx": set(), "pts": set()})
        self.assertEqual(ev, [])

    def test_a_pty_holder_without_a_child_on_a_terminal_is_not_enough(self):
        ev = self.detect([row(307, "/usr/bin/tmux", "783")], {"stdio": {}, "ptmx": {307}, "pts": {999}})
        self.assertEqual(ev, [])

    def test_loopback_and_own_addresses_never_count(self):
        scan = {"stdio": {308: {0: "784", 1: "784"}}, "ptmx": set(), "pts": set()}
        self.assertEqual(self.detect([row(308, "/usr/bin/python3", "784", ip="127.0.0.1")], scan), [])
        self.assertEqual(self.detect([row(308, "/usr/bin/python3", "784", ip="10.0.0.2")], scan), [])

    def test_a_bash_by_name_and_by_behaviour_is_one_alert(self):
        ev = self.detect([row(309, "/usr/bin/bash", "785")],
                         {"stdio": {309: {0: "785", 1: "785", 2: "785"}}, "ptmx": set(), "pts": set()})
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["sev"], "crit")


class ScanRecordsStdio(unittest.TestCase):
    """El recorrido de /proc que ya resolvía el dueño de cada socket anota ahora fd 0/1/2 y los pseudo-terminales."""

    def test_the_scan_keeps_stdio_ptmx_and_pts(self):
        links = {"/proc/40/exe": "/usr/bin/python3", "/proc/40/fd/0": "socket:[900]", "/proc/40/fd/1": "socket:[900]",
                 "/proc/40/fd/5": "/dev/ptmx", "/proc/41/exe": "/usr/bin/bash", "/proc/41/fd/0": "/dev/pts/3"}
        dirs = {"/proc": ["40", "41", "self"], "/proc/40/fd": ["0", "1", "5"], "/proc/41/fd": ["0"]}
        with mock.patch.object(recon.os, "listdir", lambda p: dirs[p]), \
                mock.patch.object(recon.os, "readlink", lambda p: links[p]):
            owners = recon._socket_inode_owners()
        scan = recon.last_socket_scan()
        self.assertEqual(owners["900"], [(40, "/usr/bin/python3")])
        self.assertEqual(scan["stdio"][40], {0: "900", 1: "900"})
        self.assertEqual(scan["ptmx"], {40})
        self.assertEqual(scan["pts"], {41})


@_fakeproc.isolated
class ResponseProtection(unittest.TestCase):
    """Que se llame python3 no hace intocable a una shell remota; el propio Arx se reconoce por su identidad."""

    def setUp(self):
        from arx.modules import response
        self.r = response
        self.cg = {}
        p = mock.patch.object(response, "_cgroup_of", lambda pid: self.cg.get(pid))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(response, "_never_block_ips", lambda: set())
        p.start()
        self.addCleanup(p.stop)

    def finding(self, exe, pids):
        return {"kind": "reverse_shell", "sev": "crit", "detail": "x",
                "target": {"ip": C2, "port": 4444, "exe": exe, "pids": pids}}

    def test_an_attacker_python_named_python3_is_contained(self):
        self.cg[4242] = "system.slice/app.service"
        self.assertIsNone(self.r.protected_reason(self.finding("/usr/bin/python3", [4242]), {}))

    def test_arx_itself_is_never_touched(self):
        self.assertIsNotNone(self.r.protected_reason(self.finding("/usr/bin/python3", [os.getpid()]), {}))
        from arx.modules import selfprotect
        self.cg[4243] = "system.slice/arx.service"
        self.cg[4244] = "arx.slice/arx-maintenance.slice/run-r1.scope"  # la ruta real (labs de mantenimiento)
        self.cg[4245] = "system.slice/arx.service"
        with mock.patch.object(selfprotect, "is_arx", lambda pid: pid in (4243, 4244)), \
                mock.patch.object(selfprotect, "maybe_arx", lambda pid: False):
            self.assertIsNotNone(self.r.protected_reason(self.finding("/usr/bin/python3.12", [4243]), {}))
            self.assertIsNotNone(self.r.protected_reason(self.finding("/usr/bin/apt-get", [4244]), {}))
            self.assertIsNone(self.r.protected_reason(self.finding("/usr/bin/python3.12", [4245]), {}))

    def test_critical_daemons_stay_protected_by_name(self):
        # 0.1.2, 03-H1: por su identidad (el sshd del sistema, como en un servidor; sin depender del equipo que corre
        # la prueba: un contenedor de la CI no trae openssh-server); el mismo nombre desde /tmp, no
        from _system_fake import system_binaries
        system_binaries(self)
        self.assertIsNotNone(self.r.protected_reason(self.finding("/usr/sbin/sshd", [4245]), {}))
        self.assertIsNone(self.r.protected_reason(self.finding("/tmp/.x/sshd", [4246]), {}))


class WebshellInterpreters(unittest.TestCase):
    """W3: un servidor nativo que lanza directamente un intérprete (sin pasar por sh) es un webshell."""

    def ev(self, child, parent, user="www-data"):
        return {"exe": f"/usr/bin/{child}", "parent_exe": f"/usr/sbin/{parent}", "parent_user": user}

    def test_php_fpm_launching_python_or_perl_directly(self):
        self.assertTrue(execwatch.webshell(self.ev("python3.12", "php-fpm8.3")))
        self.assertTrue(execwatch.webshell(self.ev("perl", "mariadbd")))
        self.assertFalse(execwatch.webshell(self.ev("perl", "apache2")))  # CGI legítimo: lo cubre el aprendizaje
        self.assertTrue(execwatch.webshell(self.ev("node", "nginx")))

    def test_shells_and_downloaders_as_before(self):
        self.assertTrue(execwatch.webshell(self.ev("sh", "php-fpm8.3")))
        self.assertTrue(execwatch.webshell(self.ev("curl", "nginx")))

    def test_an_application_running_its_own_interpreter_is_normal(self):
        self.assertFalse(execwatch.webshell(self.ev("python3.12", "python3.12")))  # gunicorn, celery
        self.assertFalse(execwatch.webshell(self.ev("node", "node")))
        self.assertFalse(execwatch.webshell(self.ev("php8.3", "php-fpm8.3")))  # colas de trabajo de la propia app

    def test_not_the_service_user_not_a_webshell(self):
        self.assertFalse(execwatch.webshell(self.ev("python3.12", "nginx", user="root")))


if __name__ == "__main__":
    unittest.main()
