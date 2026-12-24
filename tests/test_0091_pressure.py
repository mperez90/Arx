"""0.0.9.1: un Arx que pierde eventos, o un host saturado, se dicen; y el origen de una inundación se frena.

Laboratorio de saturación (field-stress 47105042460): una tormenta de exec de un usuario sin privilegios llevaba a Arx a
su techo y le hacía descartar decenas de miles de avisos de exec. En u24 y d13, 27 h de uso normal: cero pérdidas.
Segunda vuelta (47355193534): el aviso nombraba a Arx y no a la tormenta (se comparaba con una medición de minutos
antes), el freno general ya estaba agotado por otras acciones, y el hilo de fanotify se comía el techo de CPU leyendo
/proc de exec que luego descartaba.
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.modules import execfanwatch, execwatch, pressure, response, selfprotect  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

INTRUDER = "user.slice/user-1001.slice"
SESSION = INTRUDER + "/session-3.scope"


class CheckTests(unittest.TestCase):
    def setUp(self):
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        pressure.reset()
        self.addCleanup(pressure.reset)
        self.psi = {"cpu": 1.0, "memory": 0.0, "io": 0.0}
        self.cpu = [(INTRUDER, 295.0), ("system.slice/arx.service", 48.0)]
        self.probes = []

        def measure(kinds=("cpu",), window=None):
            self.probes.append(tuple(kinds))
            rows = {"cpu": self.cpu, "io": [("system.slice/docker-" + "c" * 64 + ".scope", 210.0)],
                    "memory": [(INTRUDER, 14500.0)]}
            return {k: rows[k] for k in kinds}
        self.execs = {}  # exec por segundo de cada origen (lo cuenta el hilo de fanotify)
        self.t = 0
        for name, value in (("psi", lambda: dict(self.psi)), ("measure", measure),
                            ("_exec_counts", lambda: {u: int(r * 30) for u, r in self.execs.items()}),
                            ("describe", lambda cg: cg.rsplit("/", 1)[-1]), ("is_admin", lambda uid: uid < 1000)):
            p = mock.patch.object(pressure, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.c = {"netlink_lost": 0, "exec_overflow": 0, "exec_dropped": 0, "file_overflow": 0}

    def sweep(self, t, **delta):
        for k, v in delta.items():
            self.c[k] += v
        return pressure.check(dict(self.c), now=t)

    def test_normal_use_says_nothing_and_measures_nothing(self):
        for t in range(0, 600, 30):
            self.assertEqual(self.sweep(t), [])
        self.assertEqual(self.probes, [])  # nada que decir: ni una lectura de cgroups

    def test_lost_events_are_high_once_per_episode_and_name_the_users_whole_slice(self):
        self.sweep(0)
        self.execs = {INTRUDER: 3000.0, "system.slice/cron.service": 2.0}
        f = self.sweep(30, netlink_lost=7, exec_dropped=5000)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("sensor_loss", "high")])
        self.assertIn("netlink_lost 7", f[0]["detail"])
        self.assertIn("user-1001.slice 295.0 %", f[0]["detail"])
        self.assertIn("starting the most programs: user-1001.slice 3000/s", f[0]["detail"])
        self.assertEqual(f[0]["target"]["cgroup"], INTRUDER)  # el usuario entero, no Arx
        self.assertEqual(self.sweep(60, netlink_lost=3), [])  # el mismo episodio
        self.assertEqual(self.sweep(400), [])  # calma...
        g = self.sweep(430, exec_overflow=1)  # ...y otro episodio, con otra huella
        self.assertEqual(len(g), 1)
        self.assertNotEqual(g[0]["fp_key"], f[0]["fp_key"])

    def test_a_source_that_appears_later_in_the_episode_gets_its_own_alert(self):
        self.execs = {"system.slice/nginx.service": 900.0}  # al principio, un servicio: nadie a quien frenar
        self.sweep(0)
        f = self.sweep(30, netlink_lost=2)
        self.assertIsNone(f[0]["target"]["cgroup"])
        self.execs = {INTRUDER: 3000.0, "system.slice/nginx.service": 900.0}
        self.assertEqual(self.sweep(60, netlink_lost=2), [])  # aún no toca volver a medir
        g = self.sweep(30 + pressure.REPROBE_S, netlink_lost=2)
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["target"]["cgroup"], INTRUDER)
        self.assertIn("still losing events", g[0]["detail"])
        self.assertEqual(self.sweep(30 + 2 * pressure.REPROBE_S, netlink_lost=2), [])  # ya nombrado

    def test_who_burns_cpu_without_starting_programs_is_never_the_source(self):
        """Tercera vuelta del laboratorio: con la tormenta ya frenada, se frenaron contenedores que solo calculaban."""
        box = "system.slice/docker-" + "d" * 64 + ".scope"
        self.cpu = [(box, 390.0), (INTRUDER, 19.0)]
        self.execs = {INTRUDER: 400.0, box: 0.5}
        self.sweep(0)
        self.assertEqual(self.sweep(30, netlink_lost=1)[0]["target"]["cgroup"], INTRUDER)
        pressure.reset()
        self.execs = {box: 0.5, "system.slice/cron.service": 0.2}
        self.sweep(0)
        self.assertIsNone(self.sweep(30, netlink_lost=1)[0]["target"]["cgroup"])

    def test_a_few_programs_or_no_majority_is_no_flood(self):
        self.execs = {INTRUDER: pressure.EXEC_FLOOD_RATE - 1}
        self.sweep(0)
        self.assertIsNone(self.sweep(30, netlink_lost=1)[0]["target"]["cgroup"])
        pressure.reset()
        self.execs = {INTRUDER: 400.0, "user.slice/user-1003.slice": 300.0, "user.slice/user-1004.slice": 300.0}
        self.sweep(0)
        self.assertIsNone(self.sweep(30, netlink_lost=1)[0]["target"]["cgroup"])

    def test_a_file_watch_overflow_names_no_one_to_slow_down(self):
        self.execs = {INTRUDER: 3000.0}
        self.sweep(0)
        f = self.sweep(30, file_overflow=1)
        self.assertEqual(f[0]["kind"], "sensor_loss")
        self.assertIsNone(f[0]["target"]["cgroup"])

    def test_a_few_dropped_exec_snapshots_are_not_a_loss(self):
        self.sweep(0)
        self.assertEqual(self.sweep(30, exec_dropped=pressure.DROPPED_MIN - 1), [])
        self.assertEqual(len(self.sweep(60, exec_dropped=pressure.DROPPED_MIN)), 1)

    def test_a_watcher_restart_resetting_its_counters_is_not_a_loss(self):
        self.sweep(0, netlink_lost=10)
        self.c["netlink_lost"] = 0
        self.assertEqual(self.sweep(30), [])

    def test_sustained_saturation_is_medium_once_and_names_who_uses_each_resource(self):
        self.sweep(0)
        self.psi.update(cpu=92.0, io=45.0)
        self.assertEqual(self.sweep(30), [])  # un barrido: puede ser un pico
        f = self.sweep(60)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("saturation", "med")])
        self.assertIn("cpu 92 %", f[0]["detail"])
        self.assertIn("using the CPU: user-1001.slice 295.0 %", f[0]["detail"])
        self.assertIn("using the disk: docker-" + "c" * 64 + ".scope 210.0 MB/s", f[0]["detail"])
        self.assertNotIn("memory", f[0]["detail"])
        self.assertEqual(self.sweep(90), [])
        self.assertEqual(self.probes, [("cpu", "io")])  # una medición, la del aviso

    def test_memory_pressure_names_who_holds_the_memory(self):
        self.psi["memory"] = 25.0
        self.sweep(0)
        f = self.sweep(30)
        self.assertIn("using the memory: user-1001.slice 14500.0 MB", f[0]["detail"])


class ThrottleableTests(unittest.TestCase):
    def test_unprivileged_users_containers_and_transient_scopes_yes(self):
        with mock.patch.object(pressure, "is_admin", lambda uid: uid < 1000):
            for cg in (INTRUDER, SESSION, INTRUDER + "/user@1001.service", "machine.slice/x.scope",
                       "system.slice/docker-" + "a" * 64 + ".scope", "system.slice/run-r1234.scope"):
                self.assertTrue(pressure.throttleable(cg), cg)

    def test_services_arx_root_and_admins_never(self):
        with mock.patch.object(pressure, "is_admin", lambda uid: uid in (0, 1000)):
            for cg in ("system.slice/nginx.service", "system.slice/arx.service",
                       "system.slice/arx-maintenance.slice/x.scope", "init.scope", "", "/user.slice/x.scope",
                       "user.slice/../system.slice/sshd.service", "user.slice/user-0.slice/session-1.scope",
                       "user.slice/user-1000.slice"):
                self.assertFalse(pressure.throttleable(cg), cg)

    def test_a_scope_is_a_scope_whatever_its_name(self):
        """Lo de mantenimiento de Arx corre en arx.slice; en system.slice, un ámbito pasajero lo es se llame como se llame."""
        with mock.patch.object(pressure, "is_admin", lambda uid: uid in (0, 1000)):
            self.assertFalse(pressure.throttleable("arx.slice/arx-maintenance.slice/arx-maint-1-2-3.scope"))
            self.assertTrue(pressure.throttleable("system.slice/arx-maint-7.scope"))

    def test_root_is_an_admin(self):
        self.assertTrue(pressure.is_admin(0))

    def test_a_user_is_attributed_as_a_whole(self):
        self.assertEqual(pressure.unit_of(SESSION), INTRUDER)
        self.assertEqual(pressure.unit_of(INTRUDER + "/user@1001.service/app.slice/x.scope"), INTRUDER)
        self.assertEqual(pressure.unit_of("system.slice/docker-x.scope/init"), "system.slice/docker-x.scope")
        self.assertEqual(pressure.unit_of("init.scope"), "init.scope")


class ThrottleTests(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "s"), os.path.join(d, "c")
        self.runs = []

        class R:
            returncode, stderr = 0, ""
        for target, name, value in ((response.subprocess, "run", lambda argv, **k: self.runs.append(argv) or R()),
                                    (pressure, "is_admin", lambda uid: uid < 1000)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _cpu_max(self, text):
        """El cpu.max de la fuente, como lo da la copia del árbol de cgroups (selfprotect)."""
        def read(path, *a, **k):
            self.assertTrue(path.startswith(selfprotect.CGROUP_ROOT + "/") and path.endswith("/cpu.max"), path)
            return text
        return mock.patch.object(selfprotect, "_cg_text", read)

    def _finding(self, cg):
        return {"kind": "sensor_loss", "sev": "high", "fp_key": f"sensor_loss|1|{cg}", "detail": "x",
                "target": {"cgroup": cg}}

    def test_the_source_of_a_flood_gets_a_reversible_cpu_quota_on_the_whole_user(self):
        with self._cpu_max("max 100000\n"):
            status, revert = response._throttle(SESSION, self._finding(SESSION))
        self.assertEqual(self.runs, [["systemctl", "set-property", "--runtime", "user-1001.slice", "CPUQuota=20%"]])
        self.assertEqual(revert, {"tool": "cpuquota", "unit": "user-1001.slice", "cgroup": INTRUDER})
        self.assertIn("limited to 20%", status)
        self.assertEqual(response._revert_argv(revert),
                         ["systemctl", "set-property", "--runtime", "user-1001.slice", "CPUQuota="])
        blocks = response._load_blocks()
        self.assertEqual(len(blocks), 1)
        self.assertIsNotNone(blocks[0]["expires_at"])  # caduca sola

    def test_a_system_service_is_never_slowed_down(self):
        status, revert = response._throttle("system.slice/nginx.service", self._finding("system.slice/nginx.service"))
        self.assertIsNone(revert)
        self.assertEqual(self.runs, [])
        self.assertIn("never slowed down automatically", status)

    def test_an_administrator_is_never_slowed_down(self):
        cg = "user.slice/user-0.slice/session-1.scope"
        status, revert = response._throttle(cg, self._finding(cg))
        self.assertIsNone(revert)
        self.assertEqual(self.runs, [])
        self.assertIn("administrator or root", status)

    def test_a_container_with_its_own_limit_is_not_touched(self):
        cg = "system.slice/docker-" + "b" * 64 + ".scope"
        with self._cpu_max("50000 100000\n"):
            status, revert = response._throttle(cg, self._finding(cg))
        self.assertIsNone(revert)
        self.assertEqual(self.runs, [])

    def test_a_tampered_revert_is_not_run(self):
        self.assertIsNone(response._revert_argv({"tool": "cpuquota", "unit": "x; reboot"}))

    def test_the_plan_is_tier_1_and_saturation_only_alerts(self):
        self.assertEqual(response.classify({"kind": "sensor_loss"})["tier"], 1)
        self.assertEqual(response.classify({"kind": "saturation"})["tier"], 0)

    def test_an_exhausted_general_brake_does_not_leave_arx_blind(self):
        """Cinco acciones baratas (un oyente, un fichero) agotan el freno general; frenar la inundación sigue."""
        for _ in range(response.MAX_TIER1_PER_HOUR + response.CRIT_RESERVE):
            response._note_action()
        self.assertTrue(response.breaker_tripped(sev="crit"))
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                self._cpu_max("max 100000\n"):
            out = response.handle(self._finding(INTRUDER), enforce=True)
        self.assertIn("limited to 20%", out["status"])
        self.assertEqual(len(response.recent_actions(budget="throttle")), 1)
        self.assertEqual(len(response.recent_actions()), response.MAX_TIER1_PER_HOUR + response.CRIT_RESERVE)

    def test_slowing_down_has_its_own_hourly_limit(self):
        for _ in range(response.MAX_THROTTLES_PER_HOUR):
            response._note_action(budget="throttle")
        with mock.patch.object(response, "_is_linux_root", lambda: True):
            out = response.handle(self._finding(INTRUDER), enforce=True)
        self.assertIn("automatic slow-downs", out["status"])
        self.assertEqual(self.runs, [])


class MeasureTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for target, name, value in ((pressure, "CGROUP_ROOT", self.d), (pressure, "_sleep", self._tick)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.on_tick = None

    def _tick(self, s):
        if self.on_tick:
            self.on_tick()

    def cg(self, rel, usec=None, io=None, mem=None):
        os.makedirs(os.path.join(self.d, rel), exist_ok=True)
        if usec is not None:
            with open(os.path.join(self.d, rel, "cpu.stat"), "w") as f:
                f.write(f"usage_usec {usec}\nuser_usec 0\n")
        if io is not None:
            with open(os.path.join(self.d, rel, "io.stat"), "w") as f:
                f.write(f"8:0 rbytes={io} wbytes={io} rios=1 wios=1\n")
        if mem is not None:
            with open(os.path.join(self.d, rel, "memory.current"), "w") as f:
                f.write(f"{mem}\n")

    def test_leaves_are_measured_now_and_grouped_by_user(self):
        self.cg("system.slice", 999999)  # un padre: no cuenta, lo cuentan sus hijos
        self.cg("system.slice/arx.service", 1000)
        self.cg("system.slice/nginx.service", 1000)
        self.cg(SESSION, 1000)
        self.cg(INTRUDER + "/run-r1.scope", 1000)
        clock = [100.0]

        def burn():
            clock[0] += 1.0
            self.cg(SESSION, 1000 + 1_500_000)                 # 1,5 s de CPU en 1 s
            self.cg(INTRUDER + "/run-r1.scope", 1000 + 1_400_000)
            self.cg("system.slice/arx.service", 1000 + 480_000)
            self.cg("system.slice/docker-new.scope", 9_000_000)  # nació dentro de la ventana: no cuenta
        self.on_tick = burn
        with mock.patch.object(pressure.time, "monotonic", lambda: clock[0]):
            top = pressure.measure(("cpu",))["cpu"]
        self.assertEqual(top[0], (INTRUDER, 290.0))
        self.assertEqual(top[1], ("system.slice/arx.service", 48.0))
        self.assertNotIn("system.slice", [c for c, _ in top])
        self.assertNotIn("system.slice/docker-new.scope", [c for c, _ in top])

    def test_disk_is_a_rate_and_memory_a_level(self):
        self.cg("system.slice/backup.service", io=0, mem=2_000_000_000)
        clock = [0.0]

        def write():
            clock[0] += 2.0
            self.cg("system.slice/backup.service", io=100_000_000)  # 200 MB (leído + escrito) en 2 s
        self.on_tick = write
        with mock.patch.object(pressure.time, "monotonic", lambda: clock[0]):
            out = pressure.measure(("io", "memory"))
        self.assertEqual(out["io"], [("system.slice/backup.service", 100.0)])
        self.assertEqual(out["memory"], [("system.slice/backup.service", 2000.0)])


class NetlinkBufferTests(unittest.TestCase):
    def test_root_gets_the_whole_buffer_past_rmem_max(self):
        calls = []

        class Sock:
            def setsockopt(self, level, opt, value):
                calls.append(opt)
                if opt == execwatch.SO_RCVBUFFORCE:
                    return None
                raise AssertionError("SO_RCVBUF no hace falta si FORCE funcionó")

            def getsockopt(self, level, opt):
                return 2 * execwatch.NETLINK_RCVBUF
        self.assertEqual(execwatch._grow_buffer(Sock()), 2 * execwatch.NETLINK_RCVBUF)
        self.assertEqual(calls, [execwatch.SO_RCVBUFFORCE])

    def test_without_privilege_it_falls_back_to_the_normal_buffer(self):
        calls = []

        class Sock:
            def setsockopt(self, level, opt, value):
                calls.append(opt)
                if opt == execwatch.SO_RCVBUFFORCE:
                    raise PermissionError

            def getsockopt(self, level, opt):
                return 425984
        self.assertEqual(execwatch._grow_buffer(Sock()), 425984)
        self.assertEqual(calls, [execwatch.SO_RCVBUFFORCE, socket.SO_RCVBUF])


class FanotifyStormTests(unittest.TestCase):
    def setUp(self):
        execfanwatch._snapshots.clear()
        execfanwatch._by_pid.clear()
        self.addCleanup(execfanwatch._snapshots.clear)
        self.addCleanup(execfanwatch._by_pid.clear)

    def test_an_exec_outside_a_service_costs_one_read(self):
        reads = []

        def read(path, limit=4096):
            reads.append(path)
            return "0::/user.slice/user-1001.slice/session-3.scope\n"
        with mock.patch.object(execfanwatch, "_read", read), \
                mock.patch.object(execfanwatch.os, "readlink", side_effect=AssertionError("no hace falta")):
            self.assertIsNone(execfanwatch._snapshot(5, 4242, ""))
        self.assertEqual(reads, ["/proc/4242/cgroup"])

    def test_a_service_exec_is_still_captured_whole(self):
        files = {"/proc/77/cgroup": "0::/system.slice/nginx.service\n",
                 "/proc/77/stat": "77 (sh) R 70 " + " ".join(["0"] * 17) + " 5555 0 0\n"}
        with mock.patch.object(execfanwatch, "_read", lambda path, limit=4096: files.get(path, "")), \
                mock.patch.object(execfanwatch.os, "readlink",
                                  lambda p: "/usr/bin/dash" if p.startswith("/proc/self/fd/") else "/usr/sbin/nginx"), \
                mock.patch.object(execfanwatch, "_uid", lambda pid: 33):
            ev = execfanwatch._snapshot(5, 77, "")
        self.assertEqual((ev["exe"], ev["unit"], ev["ppid"], ev["start"], ev["parent_exe"]),
                         ("/usr/bin/dash", "system.slice/nginx.service", 70, 5555, "/usr/sbin/nginx"))

    def test_the_final_program_of_a_short_chain_keeps_the_identity_of_its_process(self):
        """ephemeral-exec-lab (Debian 13, 0.0.9.1): script → `exec` del programa final, que termina y se recoge antes
        de que este hilo lea su aviso. Sin /proc se perdía sin contarse; su exec anterior (el mismo proceso, un instante
        antes) dice de qué servicio era. El ejecutable, el del aviso. Sin exec anterior reciente, nada, como antes."""
        execfanwatch._identities.clear()
        self.addCleanup(execfanwatch._identities.clear)
        files = {"/proc/77/cgroup": "0::/system.slice/web.service\n",
                 "/proc/77/stat": "77 (sh) R 70 " + " ".join(["0"] * 17) + " 5555 0 0\n"}
        fd_exe = {"now": "/tmp/script.sh"}
        with mock.patch.object(execfanwatch, "_read", lambda path, limit=4096: files.get(path, "")), \
                mock.patch.object(execfanwatch.os, "readlink",
                                  lambda p: fd_exe["now"] if p.startswith("/proc/self/fd/") else "/usr/sbin/web"), \
                mock.patch.object(execfanwatch, "_uid", lambda pid: 33), \
                mock.patch.dict(execfanwatch._state, {"inherited": 0, "vanished": 0}):
            first = execfanwatch._snapshot(5, 77, "")
            files.clear()  # el proceso terminó y se recogió
            fd_exe["now"] = "/tmp/.x/payload"
            final = execfanwatch._snapshot(6, 77, "")
            self.assertEqual((final["exe"], final["unit"], final["start"], final["ppid"], final["parent_exe"]),
                             ("/tmp/.x/payload", first["unit"], 5555, 70, "/usr/sbin/web"))
            self.assertTrue(final["inherited"])
            self.assertIsNone(execfanwatch._snapshot(7, 78, ""))  # otro proceso, sin exec anterior: nada
            self.assertIsNone(execfanwatch._snapshot(8, 77, "machine.slice"))  # otra raíz: nada
            execfanwatch._identities[77] = (time.monotonic() - execfanwatch.IDENTITY_TTL_S - 1,
                                            execfanwatch._identities[77][1])
            self.assertIsNone(execfanwatch._snapshot(9, 77, ""))  # pasado el plazo, el pid podría ser otro
            self.assertEqual((execfanwatch._state["inherited"], execfanwatch._state["vanished"]), (1, 3))

    def test_claiming_one_pid_does_not_walk_every_snapshot(self):
        for pid in range(1, execfanwatch.MAX_SNAPSHOTS):
            execfanwatch._store({"pid": pid, "start": pid, "exe": "/bin/true", "_captured_ns": 1, "_root": ""})
        execfanwatch._store({"pid": 99999, "start": 7, "exe": "/tmp/x", "_captured_ns": 1, "_root": ""})
        t0 = time.perf_counter()
        for _ in range(2000):
            execfanwatch.has_pending(99999, "")
            execfanwatch.has_pending(123456, "")
        self.assertLess(time.perf_counter() - t0, 0.2)  # antes: 4000 recorridos de 4096 snapshots
        ev, later = execfanwatch.claim(99999, "", None)
        self.assertEqual(ev["exe"], "/tmp/x")
        self.assertNotIn(99999, execfanwatch._by_pid)
        self.assertEqual(len(execfanwatch._snapshots), execfanwatch.MAX_SNAPSHOTS - 1)

    def test_the_bound_and_the_expiry_keep_the_index_in_step(self):
        for pid in range(execfanwatch.MAX_SNAPSHOTS + 10):
            execfanwatch._store({"pid": pid, "start": 1, "exe": "/bin/true", "_captured_ns": 1, "_root": ""})
        self.assertEqual(len(execfanwatch._snapshots), execfanwatch.MAX_SNAPSHOTS)
        self.assertNotIn(0, execfanwatch._by_pid)  # el más viejo salió de los dos
        later = time.monotonic_ns() + (execfanwatch.SNAPSHOT_TTL_S + 1) * 1_000_000_000
        with mock.patch.object(execfanwatch.time, "monotonic_ns", lambda: later):
            with execfanwatch._lock:
                execfanwatch._prune_locked()
        self.assertEqual(len(execfanwatch._snapshots), 0)
        self.assertEqual(execfanwatch._by_pid, {})


@_fakeproc.isolated
class NetlinkReaderTests(unittest.TestCase):
    """El lector de netlink no duerme: dormir 30 ms por cada exec breve que no es de un servicio lo dejaba en unos
    30 exec/s y netlink desbordaba (perfil de la segunda vuelta: el hilo, 99 % del tiempo en esa espera)."""

    def setUp(self):
        execfanwatch._snapshots.clear()
        execfanwatch._by_pid.clear()
        execfanwatch._rejected.clear()
        for undo in (execfanwatch._snapshots.clear, execfanwatch._by_pid.clear, execfanwatch._rejected.clear):
            self.addCleanup(undo)
        for target, name, value in ((execwatch, "describe", lambda pid, root="": None),
                                    (execwatch.time, "sleep", mock.Mock(side_effect=AssertionError("dormir")))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_a_finished_exec_without_its_notice_is_left_pending_not_slept_on(self):
        self.assertIs(execwatch.handle_pid(4242, "", lambda: False, 1, wait=False), execwatch.PENDING)

    def test_one_that_fanotify_already_read_and_is_not_a_service_is_dropped_without_reading_proc(self):
        execfanwatch._rejected[4242] = time.monotonic()
        with mock.patch.object(execwatch, "describe", side_effect=AssertionError("ya se leyó en fanotify")):
            self.assertIsNone(execwatch.handle_pid(4242, "", lambda: False, 1, wait=False))
        self.assertNotIn(4242, execfanwatch._rejected)  # se consume

    def test_an_old_rejection_may_be_another_process_and_is_not_trusted(self):
        execfanwatch._rejected[4242] = time.monotonic() - execfanwatch.REJECTED_TTL_S - 1
        seen = []
        with mock.patch.object(execwatch, "describe", lambda pid, root="": seen.append(pid)):
            self.assertIs(execwatch.handle_pid(4242, "", lambda: False, 1, wait=False), execwatch.PENDING)
        self.assertEqual(seen, [4242])  # se mira /proc como siempre

    def test_a_late_notice_still_becomes_forensic_evidence_and_the_rest_expire(self):
        import collections
        pending = collections.deque([(4242, 100.0), (4343, 100.0)])
        execfanwatch._store({"pid": 4242, "start": 7, "exe": "/tmp/.x/beacon", "unit": "system.slice/web.service",
                             "ppid": 1, "uid": 33, "parent_uid": 33, "parent_exe": "/usr/sbin/nginx",
                             "_captured_ns": 1, "_root": ""})
        before = len(execwatch._events)
        execwatch.retry_pending(pending, "", lambda: True, now=100.01)
        self.assertEqual([p for p, _ in pending], [4343])  # el otro sigue esperando, aún en plazo
        ev = execwatch._events[-1]
        self.assertEqual((ev["exe"], ev["partial"], ev["gone"]), ("/tmp/.x/beacon", True, True))
        self.assertEqual(len(execwatch._events), before + 1)
        execwatch._events.pop()
        execwatch.retry_pending(pending, "", lambda: True, now=100.0 + execwatch.ASYNC_WAIT_STEPS * execwatch.ASYNC_WAIT_S)
        self.assertEqual(len(pending), 0)  # fuera de plazo: perdido, como antes

    def test_the_reader_keeps_reading_and_retries_when_the_socket_is_quiet(self):
        import struct

        class Stop(BaseException):
            pass

        def msg(what, tgid):
            body = struct.pack("=IIIIHH", 1, 1, 0, 0, 24, 0) + struct.pack("=IIQ", what, 0, 5) + \
                struct.pack("=II", tgid, tgid)
            return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body
        timeouts, retries = [], []

        class Sock:
            calls = 0

            def settimeout(self, t):
                timeouts.append(t)

            def recv(self, n):
                Sock.calls += 1
                if Sock.calls == 1:
                    return msg(2, 4242) + msg(2, 4343)  # dos exec que ya terminaron, sin aviso aún
                if Sock.calls == 2:
                    raise TimeoutError
                raise Stop
        execfanwatch._rejected[4343] = time.monotonic()  # el segundo, fanotify ya lo leyó: no es de un servicio
        with mock.patch.object(execwatch, "retry_pending", lambda pending, root, enforce: retries.append(
                [p for p, _ in pending])), mock.patch.object(execwatch, "_observe", lambda what, pid: None):
            with self.assertRaises(Stop):
                execwatch._listen(Sock(), "", lambda: False)
        # 0.1.2 (04-A2): sin pendientes ya no bloquea sin fin: despierta cada IDLE_BEAT_S para dejar su latido
        self.assertEqual(timeouts[:2], [execwatch.IDLE_BEAT_S, execwatch.ASYNC_WAIT_S])
        self.assertEqual(retries[0], [4242])

    def test_fanotify_counts_who_starts_programs_and_marks_what_is_not_a_service(self):
        execfanwatch.take_exec_counts()
        with mock.patch.object(execfanwatch, "_read", lambda path, limit=4096: "0::/" + SESSION + "\n"):
            for pid in (1, 2, 3):
                self.assertIsNone(execfanwatch._snapshot(5, pid, ""))
        self.assertEqual(execfanwatch.take_exec_counts(), {INTRUDER: 3})
        self.assertEqual(execfanwatch.take_exec_counts(), {})
        self.assertTrue(execfanwatch.rejected(2))
        self.assertFalse(execfanwatch.rejected(2))


if __name__ == "__main__":
    unittest.main()
