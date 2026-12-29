"""v0.1.0 · fase 3 · W5: el gate (bloqueo previo de lo que servicios y contenedores ejecutan desde sitios escribibles).
Corre con:  python -m unittest discover -s tests
La parte del kernel (fanotify de permiso) la prueba lab/gate-lab.sh como root; aquí, la decisión y todo lo demás.
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import filewatch, gate, guard, response, selfprotect, service  # noqa: E402
import _nohost  # noqa: E402

SVC = "0::/system.slice/apache2.service\n"
CTR = "0::/system.slice/docker-" + "a" * 64 + ".scope\n"
SESSION = "0::/user.slice/user-1000.slice/session-3.scope\n"


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        (self.d / "s").mkdir()
        (self.d / "c").mkdir()
        self.cg = {}
        p = mock.patch.object(gate, "_read", lambda path, limit=8192: self.cg.get(path, ""))
        p.start()
        self.addCleanup(p.stop)

    def as_pid(self, pid, cgroup):
        self.cg[f"/proc/{pid}/cgroup"] = cgroup


class Who(Base):
    def test_services_containers_and_sessions(self):
        self.as_pid(1, SVC)
        self.as_pid(2, CTR)
        self.as_pid(3, SESSION)
        self.assertEqual(gate.who(1), {"kind": "service", "unit": "apache2.service",
                                       "cgroup": "system.slice/apache2.service"})
        self.assertEqual(gate.who(2)["kind"], "container")
        self.assertEqual(gate.who(3)["kind"], "session")
        self.assertEqual(gate.who(4)["kind"], "unknown")        # su cgroup no se pudo leer
        self.assertEqual(gate.who(0)["kind"], "other")          # fuera de lo que este sistema ve


class Decide(Base):
    def setUp(self):
        super().setUp()
        self.as_pid(10, SVC)
        self.as_pid(11, SESSION)
        self.cg["/proc/11/status"] = "Name:\tbash\nUid:\t1000\t1000\t1000\t1000\n"
        self.as_pid(12, CTR)
        self.zone = {"kind": "tmpfs", "name": "/dev/shm"}

    def test_a_service_running_from_a_writable_place_would_be_denied(self):
        deny, why, w = gate.decide("/dev/shm/x", 10, self.zone, gate.Policy({}))
        self.assertTrue(deny)
        self.assertIn("apache2.service", why)

    def test_your_sessions_are_never_in_the_way(self):
        self.assertFalse(gate.decide("/dev/shm/x", 11, self.zone, gate.Policy({}))[0])

    def test_a_container_app_running_from_a_writable_place_too(self):
        self.assertTrue(gate.decide("/tmp/x", 12, {"kind": "dir", "name": "/tmp"}, gate.Policy({}))[0])

    def test_what_you_allowed_runs(self):
        pol = gate.Policy({"gate": {"allow": [{"unit": "apache2.service", "path": "/dev/shm/*/helper"}]}})
        self.assertFalse(gate.decide("/dev/shm/abc123de/helper", 10, self.zone, pol)[0])
        self.assertTrue(gate.decide("/dev/shm/abc123de/other", 10, self.zone, pol)[0])
        other = gate.Policy({"gate": {"allow": [{"unit": "nginx.service", "path": "/dev/shm/*"}]}})
        self.assertTrue(gate.decide("/dev/shm/x", 10, self.zone, other)[0])   # la regla es de otro servicio

    def test_a_known_malicious_hash_is_denied_for_anyone(self):
        f = self.d / "evil"
        f.write_bytes(b"\x7fELF malo")
        import hashlib
        h = hashlib.sha256(f.read_bytes()).hexdigest()
        pol = gate.Policy({"gate": {"deny_sha256": [h]}})
        fd = os.open(f, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertTrue(gate.decide(str(f), 11, self.zone, pol, fd)[0])       # también desde una sesión

    def test_an_allow_by_hash_needs_the_exact_file(self):
        f = self.d / "tool"
        f.write_bytes(b"herramienta")
        import hashlib
        h = hashlib.sha256(b"herramienta").hexdigest()
        pol = gate.Policy({"gate": {"allow": [{"path": "/dev/shm/*", "sha256": h}]}})
        fd = os.open(f, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertFalse(gate.decide("/dev/shm/tool", 10, self.zone, pol, fd)[0])
        f.write_bytes(b"cambiada")
        fd2 = os.open(f, os.O_RDONLY)
        self.addCleanup(os.close, fd2)
        self.assertTrue(gate.decide("/dev/shm/tool", 10, self.zone, pol, fd2)[0])

    def test_immutable_container_only_denies_what_the_image_did_not_bring(self):
        zone = {"kind": "container", "merged": "/m", "upper": "/u", "image": "sha256:img"}
        with mock.patch.object(gate, "_in_upper", lambda upper, rel: rel == "/tmp/xmrig"):
            self.assertTrue(gate.decide("/m/tmp/xmrig", 12, zone, gate.Policy({}))[0])
            self.assertFalse(gate.decide("/m/usr/bin/python3", 12, zone, gate.Policy({}))[0])

    def test_what_is_not_known_is_not_decided(self):
        with self.assertRaises(gate.Unknown):
            gate.decide("/dev/shm/x", 999, self.zone, gate.Policy({}))


class Zones(unittest.TestCase):
    MOUNTINFO = (
        "22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
        "23 22 0:21 / /run rw,nosuid - tmpfs tmpfs rw,mode=755\n"
        "24 22 0:22 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n"
        "25 23 0:23 / /run/lock rw - tmpfs tmpfs rw\n"
        "26 23 0:30 / /run/user/1000 rw - tmpfs tmpfs rw\n"
        "27 22 0:24 / /tmp rw - tmpfs tmpfs rw\n"
        "28 22 0:24 /x /srv/x rw - tmpfs tmpfs rw\n"          # el mismo superbloque por otro montaje
        "29 22 0:25 / /dev rw - devtmpfs udev rw\n"
    )

    def test_only_writable_tmpfs_never_run_or_dev(self):
        names = [z["name"] for z in gate.tmpfs_zones(self.MOUNTINFO)]
        self.assertEqual(names, ["/dev/shm", "/run/lock", "/run/user/1000", "/tmp"])

    def test_root_dirs_only_when_not_their_own_tmpfs(self):
        zones = gate.tmpfs_zones(self.MOUNTINFO)
        with mock.patch.object(gate.os.path, "isdir", lambda p: True):
            self.assertEqual(gate.root_dirs(zones), ["/var/tmp"])
            self.assertEqual(gate.root_dirs([]), ["/tmp", "/var/tmp"])

    def test_shapes_hide_random_directories_never_the_file(self):
        self.assertEqual(gate.shape("/tmp/systemd-private-3f9a1c2b7e-apache2.service-Ab3dE1/tmp/x"),
                         "/tmp/*/tmp/x")
        self.assertEqual(gate.shape("/tmp/tmpk2j3h4g5/helper"), "/tmp/*/helper")
        self.assertEqual(gate.shape("/dev/shm/kworker"), "/dev/shm/kworker")
        # revisión de la fase 3: un mktemp de fichero quedaba en «/tmp/*», que lo permitía todo
        self.assertEqual(gate.shape("/tmp/tmp.aB3dE5fG7h"), "/tmp/tmp.aB3dE5fG7h")

    def test_a_star_never_crosses_a_slash(self):
        self.assertTrue(gate.path_matches("/tmp/abc/helper", "/tmp/*/helper"))
        self.assertFalse(gate.path_matches("/tmp/x/evil", "/tmp/*"))
        self.assertFalse(gate.path_matches("/tmp/a/b/helper", "/tmp/*/helper"))


class Loop(unittest.TestCase):
    """El camino de la respuesta, sin kernel: el grupo es un par de tuberías."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        with mock.patch.object(gate, "_libc", lambda: None):
            self.g = gate.Gate({}, mode="prevent")
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        self.g.fd, self.read_end = w, r
        self.f = open(__file__, "rb")
        self.addCleanup(self.f.close)
        p = mock.patch.object(gate, "_fd_path", lambda efd: "/dev/shm/x")
        p.start()
        self.addCleanup(p.stop)

    def responses(self):
        import struct
        data = os.read(self.read_end, 4096)
        return [struct.unpack_from("=iI", data, i)[1] for i in range(0, len(data), 8)]

    def test_deny_in_prevent_and_allow_in_observe(self):
        with mock.patch.object(gate, "decide", lambda *a, **k: (True, "x", {"kind": "service"})):
            self.g.handle(self.f.fileno(), 1)
            self.g.mode = "observe"
            self.g.handle(self.f.fileno(), 1)
        self.assertEqual(self.responses(), [gate.FAN_DENY, gate.FAN_ALLOW])
        self.assertEqual([e["action"] for e in self.g.queue], ["denied", "would_deny"])

    def test_an_error_denies_and_observing_it_allows(self):
        def boom(*a, **k):
            raise RuntimeError("x")
        with mock.patch.object(gate, "decide", boom), mock.patch.object(gate, "_gone", lambda pid: False):
            self.g.handle(self.f.fileno(), 1)
            self.g.mode = "observe"
            self.g.handle(self.f.fileno(), 1)
        self.assertEqual(self.responses(), [gate.FAN_DENY, gate.FAN_ALLOW])
        self.assertEqual([e["action"] for e in self.g.queue], ["denied", "would_deny"])

    def test_a_decision_past_its_budget_is_the_same_decision(self):
        """Con la máquina cargada, o la primera (que carga los textos): se contesta lo decidido, y queda apuntado."""
        clock = [0.0]

        def slow(*a, **k):
            clock[0] += gate.STALL_S - 0.1
            return True, "x", {"kind": "service", "unit": "a.service"}
        with mock.patch.object(gate, "decide", slow), mock.patch.object(gate.time, "monotonic", lambda: clock[0]):
            self.g.handle(self.f.fileno(), 1)
        self.assertEqual((self.responses(), self.g.counts["late"]), ([gate.FAN_DENY], 1))
        self.assertEqual([e["action"] for e in self.g.queue], ["denied"])

    def exec_as(self, who, path):
        with mock.patch.object(gate, "_fd_path", lambda efd: path), \
                mock.patch.object(gate, "decide", lambda *a, **k: (True, "x", dict(who))), \
                mock.patch.object(gate, "_uid", lambda pid: 0), mock.patch.object(gate.actorkey, "loginuid", lambda pid: None):
            self.g.handle(self.f.fileno(), 1)

    def test_an_attacker_repeating_his_exec_never_turns_the_gate_off(self):
        """/security-review de la fase 3: 21 reintentos del mismo exec apagaban el gate y el 21.º corría."""
        for _ in range(gate.AVALANCHE * 3):
            self.exec_as({"kind": "service", "unit": "nginx.service"}, "/tmp/x")
        for i in range(gate.AVALANCHE * 2):     # ni con nombres distintos desde el mismo servicio
            self.exec_as({"kind": "service", "unit": "nginx.service"}, f"/tmp/x{i}")
        self.assertTrue(all(x == gate.FAN_DENY for x in self.responses()))
        self.assertEqual(self.g.mode, "prevent")

    def test_a_known_malicious_hash_never_relaxes(self):
        for i in range(gate.AVALANCHE * 2):
            self.exec_as({"kind": "service", "unit": f"s{i}.service", "rule": "hash"}, f"/tmp/m{i}")
        self.assertTrue(all(x == gate.FAN_DENY for x in self.responses()))
        self.assertEqual(self.g.mode, "prevent")


class SensitiveFiles(Base):
    """El gate captura quién abre shadow, sudoers y llaves (con la apertura retenida lo justo) y SIEMPRE permite."""

    def test_identity_only_for_services(self):
        self.as_pid(20, SVC)
        self.as_pid(21, SESSION)
        self.cg["/proc/20/stat"] = "20 (cat) S 1 20 20 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0"
        with mock.patch.object(gate.os, "readlink", lambda p: "/usr/bin/cat"), \
                mock.patch.object(gate.os, "stat", lambda p: type("S", (), {"st_uid": 33})()):
            rec = gate.file_identity(20)
        self.assertEqual((rec["unit"], rec["start"], rec["uid"], rec["exe"]),
                         ("system.slice/apache2.service", 4242, 33, "/usr/bin/cat"))
        self.assertIsNone(gate.file_identity(21))

    def test_a_sensitive_open_is_always_allowed_even_if_identity_fails(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="off")
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        g.fd = w
        with mock.patch.object(gate, "_fd_path", lambda efd: "/etc/shadow"), \
                mock.patch.object(gate, "file_identity", side_effect=RuntimeError("x")):
            g.handle_file(5, 1)
        import struct
        self.assertEqual(struct.unpack("=iI", os.read(r, 8))[1], gate.FAN_ALLOW)
        self.assertEqual(list(g.files), [])

    def test_off_means_no_exec_zones_but_files_still_watched(self):
        with mock.patch.object(gate, "_libc", lambda: None):
            g = gate.Gate({}, mode="off")
        self.assertEqual(g.mark_zones(), 0)
        self.assertTrue(gate.settings({})["files"])


class Findings(Base):
    def write_events(self, *evs):
        gate._append_events(list(evs))

    def test_the_guard_turns_decisions_into_findings_once_per_habit(self):
        ev = {"at": time.time(), "path": "/tmp/abc12345/x", "pid": 5, "action": "denied",
              "who": {"kind": "service", "unit": "apache2.service"}, "why": "w"}
        self.write_events(ev, {**ev, "path": "/tmp/zzz99999/x"},
                          {**ev, "action": "would_deny", "who": {"kind": "service", "unit": "cron.service"}})
        fs = gate.findings()
        kinds = sorted((f["kind"], f["sev"]) for f in fs)
        self.assertEqual(kinds, [("gate_denied", "high"), ("gate_would_deny", "low")])
        denied = next(f for f in fs if f["kind"] == "gate_denied")
        self.assertEqual(denied["target"]["count"], 2)
        self.assertEqual(gate.findings(), [])                   # el cursor avanzó
        self.write_events({"at": time.time(), "action": "break_open", "units": ["a.service"], "until": time.time() + 60})
        self.assertEqual(gate.findings()[0]["kind"], "gate_avalanche")

    def test_findings_are_alerts_not_actions(self):
        for kind in ("gate_denied", "gate_would_deny", "gate_avalanche"):
            self.assertEqual(response.classify({"kind": kind, "sev": "high"})["tier"], 0)

    def test_a_rotated_file_starts_over(self):
        self.write_events({"at": 1, "action": "denied", "path": "/tmp/a", "who": {"unit": "a.service"}})
        gate.findings()
        os.replace(gate.events_path(), str(gate.events_path()) + ".1")
        self.write_events({"at": 2, "action": "denied", "path": "/tmp/b", "who": {"unit": "b.service"}})
        self.assertEqual(len(gate.findings()), 1)


class Health(Base):
    def test_a_host_where_the_gate_cannot_run_gets_no_alarm(self):
        """Revisión de la fase 3: un LXC sin privilegios recibía un «arx-gate no está en marcha» alto para siempre."""
        word, ahead = {"mode": "unavailable"}, [0.0]
        mono = time.monotonic
        for p in (mock.patch.object(filewatch, "gate_word", lambda: word["mode"]), mock.patch.dict(gate._quiet, since=None, ran=False),
                  mock.patch.object(gate, "time", mock.Mock(wraps=time, monotonic=lambda: mono() + ahead[0]))):
            p.start()
            self.addCleanup(p.stop)

        def quiet(s):
            ahead[0] += s
            return [f["kind"] for f in gate.health_findings()]
        word["mode"] = None
        self.assertEqual(gate.health_findings(), [])                 # sin instalar
        config.write_json(config.state_dir() / "self.json", {gate.UNIT_PATH: "x"})
        self.assertEqual((quiet(0), quiet(3600)), ([], []))          # nunca arrancó: tampoco
        word["mode"] = "unavailable"                                 # no puede vigilar aperturas aquí, y lo dice
        self.assertEqual((quiet(0), quiet(3600)), ([], []))
        word["mode"] = None                                          # y si deja de contestar, sí, pasado un reinicio
        self.assertEqual((quiet(0), quiet(60), quiet(20), quiet(3600)), ([], [], ["sensor_loss"], ["sensor_loss"]))
        word["mode"] = "full"                                        # contesta: el próximo silencio cuenta desde cero
        self.assertEqual(quiet(0), [])
        word["mode"] = None
        self.assertEqual((quiet(0), quiet(80)), ([], ["sensor_loss"]))
        config.write_json(config.state_dir() / "self.json", {})      # y al desinstalarlo, calla
        self.assertEqual(quiet(3600), [])

    def test_a_guard_that_starts_with_the_gate_stopped_says_so_too(self):
        """El guardián recién arrancado no ha visto al gate: lo dice el registro encadenado, o el propio estado del gate."""
        config.write_json(config.state_dir() / "self.json", {gate.UNIT_PATH: "x"})
        for chain, st, want in ((True, {}, 1), (True, {"unavailable": {"at": 1}, "at": time.time() + 9e6}, 1), (False, {"ran": True}, 1),
                                (False, {}, 0)):
            config.write_json(gate._state_path(), st)
            with mock.patch.object(filewatch, "gate_word", lambda: None), \
                    mock.patch.object(selfprotect, "_chain_says_sealed", lambda chain=chain: chain), \
                    mock.patch.dict(gate._quiet, since=None, ran=False):
                self.assertEqual(gate.health_findings(), [])
                gate._quiet["since"] -= selfprotect.GATE_SILENT_GRACE_S
                self.assertEqual(len(gate.health_findings()), want, (chain, st))


class Modes(Base):
    def test_prevent_only_with_the_guard_acting(self):
        config.save_config({"gate": {"mode": "prevent"}})
        with mock.patch.object(guard, "mode_seen", lambda: False):
            self.assertEqual(gate.effective_mode(), "observe")
        with mock.patch.object(guard, "mode_seen", lambda: True):
            self.assertEqual(gate.effective_mode(), "prevent")
            config.write_json(gate._state_path(), {"avalanche": {"at": 1, "count": 30}})    # de una versión anterior
            self.assertEqual(gate.effective_mode(), "prevent")

    def test_off_by_default(self):
        self.assertEqual(gate.effective_mode(), "off")


class Cli(Base):
    def run_cli(self, *argv, word="palabra"):
        from arx import cli
        with mock.patch("arx.config.read_word", lambda prompt="": word), mock.patch.object(gate, "install_unit",
                                                                                   lambda *a: False), \
                mock.patch.object(gate, "systemctl", lambda *a: True), mock.patch("sys.stdout"):
            return cli.main(["gate", *argv])

    def setUp(self):
        super().setUp()
        config.save_config({"auth_word": config.hash_word("palabra")})

    def test_on_observes_and_prevent_waits_for_the_days(self):
        self.assertEqual(self.run_cli("on"), 0)
        self.assertEqual(gate.settings()["mode"], "observe")
        with mock.patch.object(guard, "mode_seen", lambda: True):
            self.assertEqual(self.run_cli("prevent"), 1)           # recién empezado
            self.assertEqual(self.run_cli("prevent", "--force", word="mala"), 1)
            self.assertEqual(gate.settings()["mode"], "observe")
            self.assertEqual(self.run_cli("prevent", "--force"), 0)
        self.assertEqual(gate.settings()["mode"], "prevent")

    def test_prevent_never_without_the_guard_acting(self):
        self.run_cli("on")
        with mock.patch.object(guard, "mode_seen", lambda: False):
            self.assertEqual(self.run_cli("prevent", "--force"), 1)

    def test_loosening_asks_for_the_word(self):
        self.run_cli("on")
        self.assertEqual(self.run_cli("off", word="mala"), 1)
        self.assertEqual(gate.settings()["mode"], "observe")
        self.assertEqual(self.run_cli("allow", "/tmp/*/helper", "--unit", "x.service", word="mala"), 1)
        self.assertEqual(self.run_cli("allow", "/tmp/*/helper", "--unit", "x.service"), 0)
        self.assertEqual(gate.settings()["allow"], [{"path": "/tmp/*/helper", "unit": "x.service"}])

    def test_learned_habits_can_be_allowed_at_once(self):
        gate._append_events([{"at": time.time(), "action": "would_deny", "path": "/tmp/tmpab12cd34/build",
                              "who": {"kind": "service", "unit": "ci.service"}},
                             {"at": time.time(), "action": "would_deny", "path": "/tmp/x",     # de un contenedor
                              "who": {"kind": "container", "container": "abc"}}])
        self.assertEqual(self.run_cli("allow", "--learned"), 0)
        # la del contenedor no: sin unidad, valdría para todos los servicios
        self.assertEqual(gate.settings()["allow"], [{"unit": "ci.service", "path": "/tmp/*/build"}])

    def test_off_keeps_the_process_for_the_sensitive_files(self):
        self.run_cli("on")
        calls = []
        from arx import cli
        with mock.patch("arx.config.read_word", lambda prompt="": "palabra"), \
                mock.patch.object(gate, "systemctl", lambda *a: calls.append(a) or True), mock.patch("sys.stdout"):
            cli.main(["gate", "off"])
        self.assertEqual(calls, [("restart", "arx-gate.service")])     # nunca stop ni disable

    def test_immutable_and_deny_hash(self):
        self.assertEqual(self.run_cli("immutable", "sha256:img"), 0)
        self.assertEqual(gate.settings()["immutable"], ["sha256:img"])
        self.assertEqual(self.run_cli("deny-hash", "ab" * 32), 0)
        self.assertEqual(gate.settings()["deny_sha256"], {"ab" * 32})
        self.assertEqual(self.run_cli("deny-hash", "nope"), 1)


class Unit(unittest.TestCase):
    def test_the_unit_never_caps_cpu_and_fails_open(self):
        u = gate.unit_text("/usr/bin/arx")
        self.assertNotIn("CPUQuota", u)
        self.assertIn("WatchdogSec=10s", u)
        self.assertIn("Restart=on-failure", u)
        self.assertIn("OOMScoreAdjust=-1000", u)
        self.assertIn("ExecStart=/usr/bin/arx gate run", u)

    def test_uninstalling_arx_takes_the_gate_with_it(self):
        """Revisión de la fase 3: arx service uninstall dejaba arx-gate corriendo y habilitado."""
        _nohost.own_root(self)
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        calls = []
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = d
        from _stopped import units_stopped

        from arx.modules import maintenance, profile
        with mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(d, "planned")), \
                mock.patch.object(service.subprocess, "run", lambda argv, **k: calls.append(argv)), \
                mock.patch.object(maintenance, "stop_all", lambda: None), \
                mock.patch.object(profile, "release_all", lambda: None), \
                mock.patch.object(response, "release_all_confinements", lambda: 0), \
                units_stopped(), \
                mock.patch.object(runcmd, "tool", lambda c: None), mock.patch("sys.stdout"):
            service.uninstall()
        self.assertIn(["systemctl", "disable", "--now", "arx-gate"], calls)

    def test_the_upgrade_refreshes_the_gate_unit_too(self):
        self.assertIn("gate.UNIT_PATH: gate.unit_text(exec_start)", Path(service.__file__).read_text())


if __name__ == "__main__":
    unittest.main()
