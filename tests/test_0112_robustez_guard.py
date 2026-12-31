"""0.1.2 · robustez · el guardián no queda ciego en silencio: disco lleno (04-A1), hilos de sensores (04-A2), detectores
y barridos que fallan (04-A3), ráfagas de despertares (04-M4), quién administra fuera del barrido (04-M6) y las bajas
B1, B2 y B9.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _fulldisk import FullDisk  # noqa: E402

from arx import config  # noqa: E402
from arx.modules import (dnswatch, execwatch, guard, logchain, netnew, portwatch, response, sensors,  # noqa: E402
                         vitals)


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.state = os.environ["ARX_STATE_DIR"]
        vitals.reset()
        self.addCleanup(vitals.reset)
        logchain._queue.clear()
        logchain._queue_dropped[0] = 0
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        config.degrade_when_unwritable(False)   # como la CLI, salvo donde la prueba lo pida
        self.addCleanup(config.degrade_when_unwritable, False)

    def incidents(self):
        try:
            with open(response._incidents_path(), "rb") as f:
                return [json.loads(x) for x in f.read().splitlines()]
        except FileNotFoundError:
            return []


# ── A3: detectores y barridos ────────────────────────────────────────────────
class Detectors(Base):
    def test_a_detector_that_keeps_failing_is_said_once_and_its_return_is_noted(self):
        """Antes: «⚠ x failed» en el journal en cada barrido, para siempre, y el latido diciendo que todo iba bien."""
        broken = {"on": True}

        def detect_things():
            if broken["on"]:
                raise ValueError("roto")
            return ["ok"]
        for _ in range(2):
            self.assertEqual(guard._quietly(detect_things, []), [])
        self.assertEqual(vitals.take_findings(), [])                    # dos fallos: aún nada
        guard._quietly(detect_things, [])
        got = vitals.take_findings()
        self.assertEqual([f["kind"] for f in got], ["detector_failed"])
        self.assertEqual(got[0]["sev"], "high")
        self.assertIn("detect_things", got[0]["detail"])
        for _ in range(5):
            guard._quietly(detect_things, [])
        self.assertEqual(vitals.take_findings(), [])                    # una vez por episodio
        st = vitals.detectors_status()["test_0112_robustez_guard.detect_things"]
        self.assertEqual((st["failing"], st["in_a_row"], st["alerted"]), (vitals.DETECTOR_WINDOW, 8, True))   # G-N3
        broken["on"] = False
        with mock.patch.object(vitals, "DETECTOR_OK_S", 0):    # revisión G4: el episodio se cierra con histéresis
            self.assertEqual(guard._quietly(detect_things, []), ["ok"])
            self.assertEqual(vitals.take_records(), [])                    # un éxito no basta
            for _ in range(vitals.DETECTOR_OK_AFTER - 1):
                guard._quietly(detect_things, [])
        self.assertEqual([r["kind"] for r in vitals.take_records()], ["detector_recovered"])
        broken["on"] = True
        for _ in range(3):
            guard._quietly(detect_things, [])
        again = vitals.take_findings()
        self.assertEqual(len(again), 1)
        self.assertNotEqual(again[0]["fp_key"], got[0]["fp_key"])      # otro episodio, otro aviso

    def test_a_lambda_is_named_by_what_it_calls(self):
        self.assertEqual(guard._detector_name(lambda: sensors.detect_miners(known=())), "sensors.detect_miners")
        self.assertEqual(guard._detector_name(lambda: guard._integrity_drift({}, False)), "guard._integrity_drift")
        self.assertEqual(guard._detector_name(response.restore_kernel_blocks), "response.restore_kernel_blocks")

    def test_one_whose_events_can_be_read_again_is_named_by_what_it_runs(self):
        from arx.modules import gatebreak
        swept = eval("lambda cfg: lambda: _or_again(lambda: profile.sweep(cfg=cfg), filewatch)", vars(guard).copy())
        self.assertEqual(guard._detector_name(swept({})), "profile.sweep")
        names = []
        with mock.patch.object(guard, "_quietly", lambda fn, default: names.append(guard._detector_name(fn)) or []), \
                mock.patch.object(gatebreak, "answer"):
            guard._gate_findings()
        self.assertEqual(names, ["gate.read_events", "gate.findings", "gate.health_findings", "ftguard.local_findings"])

    def test_a_full_disk_is_not_a_broken_detector(self):
        def writes():
            raise OSError(errno.ENOSPC, "No space left on device")
        for _ in range(5):
            guard._quietly(writes, None)
        self.assertEqual(vitals.take_findings(), [])                    # eso lo dice disk_full

    def test_three_failed_sweeps_in_a_row_go_straight_to_the_channels(self):
        """Antes: si sweep() fallaba siempre, no había note_sweep → watchdog de systemd a los 15 min → reinicio → mismo
        fallo, ~25 min a ciegas sin un solo aviso."""
        sent = []
        cfg = {"telegram": {"token": "x", "chat_id": "1"}}
        with mock.patch.object(guard.notify, "channels", return_value=["telegram"]), \
                mock.patch.object(guard.notify, "send", lambda text, c=None, **k: sent.append(text)):
            for _ in range(2):
                guard._sweep_failed(RuntimeError("roto"), cfg)
            self.assertEqual(sent, [])
            guard._sweep_failed(RuntimeError("roto"), cfg)
            guard._sweep_failed(RuntimeError("roto"), cfg)
            self.assertEqual(len(sent), 1)
            self.assertIn("3", sent[0])
            guard._sweep_ok(cfg)
            self.assertEqual(len(sent), 2)
        kinds = [e["kind"] for e in self.incidents()]
        self.assertEqual(kinds, ["sweep_failed", "sweep_recovered"])
        self.assertEqual(self.incidents()[1]["failures"], 4)

    def test_metrics_count_the_failed_sweeps(self):
        from arx.modules import metrics
        guard._sweep_failed(RuntimeError("x"), {})
        guard._sweep_ok({})
        self.assertEqual(metrics.compute(days=7)["sweep_failures"], 1)


class SweepKeepsLooking(Base):
    def _sweep(self, drift, **more):
        calls = []
        stubs = {(guard, "_detectors_010"): lambda base, snap, sets: [],
                 (guard, "_integrity_drift"): drift,
                 (guard.sensors, "detect_uid0_accounts"): lambda **k: [],
                 (guard.sensors, "collect_events"): lambda: calls.append("sensors") or [
                     {"sev": "high", "kind": "auth_bruteforce", "detail": "x", "fp_key": "bf|203.0.113.9"}],
                 (guard.response, "restore_kernel_blocks"): lambda: None,
                 (guard.response, "ensure_nft_tracking"): lambda: True,
                 (guard.baseline, "snapshot"): lambda: {}, (guard.baseline, "compare"): lambda b, s: [],
                 (guard.canaries, "check"): lambda: [], (guard.vaccines, "findings"): lambda **k: [],
                 (guard.profile, "sweep"): lambda **k: [],
                 (guard.response, "handle"): lambda f, **k: {"new": False, "tier": 0, "sev": f.get("sev")},
                 (guard.response, "settle_state"): lambda present, scopes: calls.append(("settle", set(scopes))) or 0,
                 **more}
        ps = [mock.patch.object(o, n, v) for (o, n), v in stubs.items()]
        ps.append(mock.patch.object(guard, "_self_checked", [time.monotonic()]))
        for p in ps:
            p.start()
        try:
            findings, _ = guard.sweep({}, full=True)
        finally:
            for p in ps:
                p.stop()
        return calls, findings

    def test_a_failure_in_the_integrity_part_does_not_blind_the_sensors(self):
        """04-A1: `_integrity_drift` abortaba el barrido ANTES de collect_events: con el disco lleno, tampoco se veía la
        fuerza bruta. Y lo que no se pudo mirar no se da por «ido»."""
        def drift(*a, **k):
            raise OSError(errno.ENOSPC, "No space left on device")
        calls, findings = self._sweep(drift)
        self.assertIn("sensors", calls)
        self.assertTrue(any(f["kind"] == "auth_bruteforce" for f in findings))
        self.assertFalse([c for c in calls if isinstance(c, tuple) and "files" in c[1]])

    def test_a_working_integrity_part_still_settles_files(self):
        calls, _ = self._sweep(lambda *a, **k: [])
        self.assertTrue([c for c in calls if isinstance(c, tuple) and "files" in c[1]])

    def test_health_findings_reach_the_sweep(self):
        vitals._queue({"sev": "high", "kind": "sensor_down", "item": "dns", "detail": "x", "fp_key": "sensor_down|dns|1"})
        _, findings = self._sweep(lambda *a, **k: [])
        self.assertTrue(any(f["kind"] == "sensor_down" for f in findings))
        self.assertTrue(guard.learning_keeps({"kind": "sensor_down", "sev": "high"}))


# ── A1: disco lleno ──────────────────────────────────────────────────────────
class OneConfigReadPerSweep(Base):
    def test_the_due_checks_use_the_config_the_sweep_already_read(self):
        """04-B3: la configuración se lee una vez por vuelta; las preguntas de cada vuelta usan esa lectura."""
        from arx.ai import hunter, pendings
        seen, cfg = [], {"providers": [{"name": "x"}]}
        with mock.patch.object(config, "load_config", mock.Mock(side_effect=AssertionError("otra lectura"))), \
                mock.patch.object(hunter, "due", lambda c: seen.append(c) or False), \
                mock.patch.object(pendings, "due", lambda c: seen.append(c) or False), \
                mock.patch.object(pendings, "apply_queued", lambda c, enforce: seen.append(c)):
            guard._hunt_due(cfg)
            guard._pending_due(cfg)
            guard._pending_apply(cfg, False)
        self.assertEqual(seen, [cfg, cfg, cfg])
        src = open(guard.__file__, encoding="utf-8", newline="\n").read()
        for call in ("_hunt_due(cfg_now)", "_pending_due(cfg_now)", "_pending_apply(cfg_now, enforce)",
                     "telemetry.due(cfg=cfg_now)"):
            self.assertIn(call, src)


class DiskFull(Base):
    def test_disk_full_is_said_once_per_episode_and_the_queue_is_written_on_return(self):
        config.degrade_when_unwritable(True)
        response.record({"kind": "incident", "sev": "low", "detail": "antes"})
        with FullDisk(self.state, free=0):
            self.assertFalse(config.write_json(config.state_dir() / "x.json", {"a": 1}, soft=True))
            response.record({"kind": "block_expired", "sev": "info", "detail": "203.0.113.5"})
            guard._vitals_tick()
            got = vitals.take_findings()
            self.assertEqual([f["kind"] for f in got], ["disk_full"])
            self.assertIn("ENOSPC", got[0]["detail"])
            guard._vitals_tick()
            self.assertEqual(vitals.take_findings(), [])               # el mismo episodio: no se repite
            self.assertTrue(vitals.status()["disk"]["full"])
        self.assertTrue(config.write_json(config.state_dir() / "x.json", {"a": 1}))   # vuelve el sitio
        with mock.patch.object(vitals, "DISK_CLOSE_S", 0):   # G-N4: sin la espera de unos minutos
            guard._vitals_tick()
        rows = self.incidents()
        self.assertEqual([r["kind"] for r in rows], ["incident", "block_expired", "disk_recovered"])
        self.assertTrue(rows[1].get("late"))
        self.assertTrue(logchain.verify(response._incidents_path())["ok"])

    def test_low_space_is_warned_before_it_runs_out(self):
        class V:
            f_bavail, f_frsize, f_blocks, f_favail, f_files = 10, 4096, 1000000, 100000, 200000
        with mock.patch.object(vitals.os, "statvfs", return_value=V()):
            vitals.check_disk(self.state)
            vitals.check_disk(self.state)
        got = vitals.take_findings()
        self.assertEqual([f["kind"] for f in got], ["disk_low"])
        self.assertEqual(got[0]["sev"], "med")


# ── A2: hilos de sensores ────────────────────────────────────────────────────
class SensorWatchdog(Base):
    def test_a_dead_sensor_is_restarted_and_the_second_failure_is_sensor_down(self):
        state = {"alive": False, "restarts": 0}

        def restart():
            state["restarts"] += 1
            state["alive"] = True
            return True
        vitals.register_sensor("dns", lambda: {"alive": state["alive"]}, restart, label="DNS")
        vitals.check_sensors(now=100.0)
        self.assertEqual(state["restarts"], 1)
        self.assertEqual(vitals.take_findings(), [])                   # el primero: se relanza y se anota
        self.assertEqual([r["kind"] for r in vitals.take_records()], ["sensor_restarted"])
        state["alive"] = False
        vitals.check_sensors(now=130.0)                                 # en espera: no se relanza en bucle
        self.assertEqual(state["restarts"], 1)
        vitals.check_sensors(now=170.0)
        self.assertEqual(state["restarts"], 2)
        got = vitals.take_findings()
        self.assertEqual([f["kind"] for f in got], ["sensor_down"])
        self.assertEqual(vitals.sensors_status()["dns"]["state"], "restarted")

    def test_a_live_but_silent_thread_counts_as_stuck(self):
        restarted = []
        vitals.register_sensor("ports", lambda: {"alive": True, "idle_s": 500.0, "stale_s": 120.0},
                               lambda: restarted.append(1) or True)
        vitals.check_sensors(now=10.0)
        self.assertEqual(restarted, [1])

    def test_portwatch_survives_a_passing_error(self):
        """04-A2: un ENOBUFS de sock_diag terminaba el hilo para siempre: bind shells invisibles hasta reiniciar."""
        calls = {"n": 0}

        def listening():
            calls["n"] += 1
            if calls["n"] in (2, 3):
                raise OSError(errno.ENOBUFS, "No buffer space available")
            return {}
        with mock.patch.object(portwatch, "listening", listening), \
                mock.patch.object(portwatch, "listening_udp", lambda: {}), \
                mock.patch.object(portwatch, "PORTWATCH_S", 0.01), \
                mock.patch.object(portwatch.os, "geteuid", return_value=0, create=True):
            portwatch._state.update(mode="off", error=None)
            self.addCleanup(portwatch.stop)
            self.assertTrue(portwatch.start(lambda r: None))
            end = time.monotonic() + 5
            while calls["n"] < 6 and time.monotonic() < end:
                time.sleep(0.02)
            self.assertGreaterEqual(calls["n"], 6)
            self.assertTrue(portwatch.health()["alive"])
            self.assertEqual(portwatch.status()["errors"], 2)
            portwatch.stop()

    def _hot_loop_check(self, listen, module, args, sub_attr="_subscribe"):
        """Un socket que falla siempre: antes, `continue` en seco al 100 % de un núcleo. Ahora espera con retroceso y
        rehace la suscripción."""
        recvs, sleeps, made = [], [], []

        class Broken:
            def recv(self, n):
                recvs.append(1)
                if len(recvs) >= 10:
                    module._gen[0] += 1      # que el bucle termine
                raise OSError(errno.EBADF, "Bad file descriptor")

            def settimeout(self, t):
                pass

            def close(self):
                pass
        with mock.patch.object(module, sub_attr, lambda: made.append(1) or Broken()), \
                mock.patch.object(module.time, "sleep", lambda s: sleeps.append(s)):
            gen = module._gen[0]
            listen(Broken(), *args, gen)
        self.assertEqual(len(recvs), 10)
        self.assertEqual(len(sleeps), 10)                                # nunca sin pausa
        self.assertGreater(sleeps[-1], sleeps[0])                       # retroceso
        self.assertEqual(len(made), 3)                                  # al tercero seguido, un socket nuevo

    def test_dnswatch_backs_off_and_resubscribes(self):
        self._hot_loop_check(dnswatch._listen, dnswatch, ())

    def test_execwatch_backs_off_and_resubscribes(self):
        self._hot_loop_check(execwatch._listen, execwatch, ("/", lambda: False))

    def test_netnew_backs_off_and_resubscribes(self):
        netnew._stop.clear()
        self._hot_loop_check(netnew._listen, netnew, (None,))

    def test_enobufs_is_counted_without_a_pause(self):
        sleeps = []
        n = {"i": 0}

        class Full:
            def recv(self, size):
                n["i"] += 1
                if n["i"] >= 5:
                    dnswatch._gen[0] += 1
                raise OSError(errno.ENOBUFS, "No buffer space available")

            def settimeout(self, t):
                pass

            def close(self):
                pass
        lost = dnswatch._state.get("lost") or 0
        with mock.patch.object(dnswatch.time, "sleep", lambda s: sleeps.append(s)):
            dnswatch._listen(Full(), dnswatch._gen[0])
        self.assertEqual(sleeps, [])
        self.assertEqual(dnswatch._state["lost"], lost + 5)


class JournalFollowerHealth(Base):
    def setUp(self):
        super().setUp()
        sensors._follow.update(proc=None, thread=None, on=False, last_at=None, last_ts=None, probed=0.0,
                               paused_at=None, error=None, lines=[], lost=0, started=0.0, started_wall=None)
        self.addCleanup(sensors._follow.update, proc=None, thread=None, on=False)

    class Proc:
        def __init__(self, alive=True):
            self.alive = alive

        def poll(self):
            return None if self.alive else 0

    def test_a_dead_reader_with_journalctl_alive_is_down(self):
        """04-A2: el hilo lector muerto con `journalctl -f` vivo dejaba `_follow_drain` devolviendo [] para siempre."""
        dead = threading.Thread(target=lambda: None)
        dead.start()
        dead.join()
        sensors._follow.update(proc=self.Proc(), thread=dead, on=True, started=time.monotonic())
        h = sensors.follow_health()
        self.assertFalse(h["alive"])

    def test_a_quiet_follower_asks_the_journal_once_and_sees_it_is_stuck(self):
        alive = threading.Thread(target=time.sleep, args=(2,), daemon=True)
        alive.start()
        now, wall = 10_000.0, 1_700_000_000.0
        sensors._follow.update(proc=self.Proc(), thread=alive, on=True, started=now - 2000, last_at=now - 1000,
                               last_ts=wall - 1000, probed=0.0)
        with mock.patch.object(sensors, "_journal_newest_ts", return_value=wall - 300) as probe:
            self.assertFalse(sensors.follow_health(now=now, wall=wall)["alive"])
            sensors.follow_health(now=now + 10, wall=wall + 10)
        self.assertEqual(probe.call_count, 1)                          # una consulta cada FOLLOW_PROBE_S, no más
        sensors._follow["probed"] = 0.0
        with mock.patch.object(sensors, "_journal_newest_ts", return_value=wall - 1000):
            self.assertTrue(sensors.follow_health(now=now, wall=wall)["alive"])   # silencio de verdad

    def test_the_queue_keeps_only_what_is_needed(self):
        """04-B7: 20.000 líneas JSON enteras del journal eran ~20 MB en cola."""
        line = json.dumps({"__CURSOR": "s=1;i=9", "MESSAGE": "Failed password for root from 1.2.3.4 port 5 ssh2",
                           "_EXE": "/usr/sbin/sshd", "_COMM": "sshd", "__REALTIME_TIMESTAMP": "1700000000000000",
                           "_SYSTEMD_UNIT": "ssh.service", "_BOOT_ID": "x" * 32, "_MACHINE_ID": "y" * 32,
                           "_CMDLINE": "sshd: root [priv]", "SYSLOG_IDENTIFIER": "sshd", "_PID": "123"})
        sensors._follow["lock"] = sensors._follow.get("lock") or threading.Lock()

        class P:
            stdout = iter([line + "\n"] * 3)
        sensors._follow_reader(P())
        self.assertEqual(len(sensors._follow["lines"]), 3)
        # campo rc3: y la unidad y la cuenta (vouched: el «Accepted» del sshd de root en su unidad)
        self.assertEqual(set(sensors._follow["lines"][0]), {"MESSAGE", "_EXE", "_COMM", "__REALTIME_TIMESTAMP",
                                                            "_SYSTEMD_UNIT", "_PID"})
        self.assertEqual(sensors._follow["cursor"], "s=1;i=9")


# ── M4: ráfagas de despertares ───────────────────────────────────────────────
class WakeBursts(Base):
    def setUp(self):
        super().setUp()
        for name in ("_wake_last", "_deferred"):
            getattr(guard, name).clear()
        guard._sweep_costs.clear()
        with guard._woken_lock:
            guard._woken.clear()
        self.addCleanup(guard._sweep_costs.clear)
        self.addCleanup(guard._deferred.clear)
        self.addCleanup(guard._wake_last.clear)

    def test_a_burst_of_execs_waits_for_its_gap_but_is_not_lost(self):
        """04-M4: `exec` no tenía pausa (un barrido completo cada 2 s). Lo que llega dentro de la pausa se aplaza a su
        final (antes, con pausa, esperaba al intervalo entero)."""
        with mock.patch.dict(guard.WAKE_GAP_S, {"exec": 0.3}), mock.patch.object(guard, "MIN_GAP_S", 0.0), \
                mock.patch.object(guard.burst, "next_deadline", return_value=None):
            guard._wakeup("exec")
            self.assertEqual(guard._wait(5, time.monotonic()), ["exec"])
            t = time.monotonic()
            guard._wakeup("exec")                                       # dentro de la pausa
            got = guard._wait(5, time.monotonic())
            took = time.monotonic() - t
        self.assertEqual(got, ["exec"])
        self.assertLess(took, 2.0)                                      # no los 5 s del intervalo
        self.assertGreaterEqual(took, 0.2)                              # pero sí su pausa

    def test_over_budget_the_early_sweeps_go_light(self):
        with mock.patch.object(guard.events, "check", lambda h: (True, [])), \
                mock.patch.object(guard.burst, "due", return_value=False):
            recent = time.monotonic()
            self.assertTrue(guard._needs_full(["exec"], recent))
            guard._note_sweep_cost(guard.WAKE_CPU_BUDGET_S + 0.5, ["exec"])
            self.assertFalse(guard._needs_full(["exec"], recent))
            self.assertTrue(guard._needs_full(["integrity:/etc/sudoers.d/x"], recent))   # un cambio: entero igual
            self.assertTrue(guard._needs_full(["exec"], recent - 10_000))                  # el respaldo también

    def test_the_budget_counts_only_the_last_minute(self):
        guard._note_sweep_cost(10.0, ["exec"], now=time.monotonic() - 120)
        self.assertFalse(guard._over_budget())


# ── M6: quién administra, fuera del barrido ──────────────────────────────────
class GateAdmins(Base):
    def test_sudoers_answers_before_running_sudo(self):
        import pwd
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "sudoers"), "w") as f:
            f.write("Defaults env_reset\nroot ALL=(ALL) ALL\n%devops ALL=(ALL) NOPASSWD: ALL\n"
                    "User_Alias OPS = ana, luis\nOPS ALL=(ALL) ALL\n")
        me = pwd.getpwuid(os.getuid())
        guard._sudoers_cache.update(sig=None, names=frozenset())
        with mock.patch.object(guard, "_SUDOERS", (os.path.join(d, "sudoers"),)):
            names = guard._sudoers_names()
            self.assertTrue({"root", "%devops", "ana", "luis", "OPS"} <= names)
            with mock.patch.object(guard, "_sudoers_names", return_value=frozenset({me.pw_name})), \
                    mock.patch.object(guard.subprocess, "run", side_effect=AssertionError("sin sudo -l")):
                self.assertTrue(guard._is_admin_uid(os.getuid()))

    def test_sudo_runs_are_capped(self):
        guard._sudo_runs.clear()
        self.addCleanup(guard._sudo_runs.clear)

        class R:
            returncode, stdout = 1, "User x is not allowed to run sudo"
        with mock.patch.object(guard.runcmd, "tool", return_value="/usr/bin/sudo"), \
                mock.patch.object(guard.subprocess, "run", return_value=R()) as run, \
                mock.patch.object(guard, "GATE_SUDO_PER_HOUR", 3):
            got = [guard._sudo_says_admin("x", now=100.0) for _ in range(5)]
        self.assertEqual(got, [False, False, False, None, None])        # sin cupo: «no se sabe» (→ administra)
        self.assertEqual(run.call_count, 3)

    def test_in_the_service_the_sweep_does_not_wait_for_it(self):
        """04-M6: con sssd caído, `sudo -l` por cada uid con sesión (5 s cada uno) paraba el barrido."""
        started, release = threading.Event(), threading.Event()

        def slow(now=None):
            started.set()
            release.wait(5)
            return True
        with mock.patch.object(guard, "_gate_admins_bg", [True]), \
                mock.patch.object(guard, "_gate_admins_compute", slow), \
                mock.patch("arx.modules.gate.settings", return_value={"mode": "observe"}):
            t = time.monotonic()
            self.assertFalse(guard._gate_admins({"gate": {"mode": "observe"}}))
            self.assertLess(time.monotonic() - t, 0.5)
            self.assertTrue(started.wait(2))
            guard._gate_admins({"gate": {"mode": "observe"}})           # ya trabajando: se apunta otra vuelta
            self.assertTrue(guard._gate_admins_worker["again"])
            release.set()
        end = time.monotonic() + 5
        while guard._gate_admins_worker["thread"] is not None and time.monotonic() < end:
            time.sleep(0.02)
        self.assertIsNone(guard._gate_admins_worker["thread"])


# ── doctor y status ──────────────────────────────────────────────────────────
class DoctorAndStatus(Base):
    def _check(self, v):
        from arx.modules import doctor
        config.write_json(config.state_dir() / "watch.json", {"vitals": v, "at": "2026-12-13T00:00:00+00:00"})
        return doctor.check_vitals({})

    def test_healthy(self):
        c = self._check({"sensors": {"dns": {"state": "ok"}}, "detectors": {}, "sweep": {"failing": 0},
                         "disk": {"free": 5 << 30, "low": False, "full": False}, "log_queue": {"waiting": 0}})
        self.assertEqual(c["status"], "ok")
        self.assertIn("1", c["detail"])

    def test_a_sensor_down_or_a_failing_detector_is_a_failure(self):
        c = self._check({"sensors": {"dns": {"state": "down", "error": "EBADF"}}, "detectors": {},
                         "sweep": {"failing": 0}, "disk": {}})
        self.assertEqual(c["status"], "fail")
        self.assertIn("dns", c["detail"])
        c = self._check({"sensors": {}, "detectors": {"sensors.detect_miners": {"failing": 4, "error": "KeyError"}},
                         "sweep": {"failing": 0}, "disk": {}})
        self.assertEqual(c["status"], "fail")

    def test_a_restart_or_little_disk_is_a_warning_and_a_full_disk_says_what_to_do(self):
        c = self._check({"sensors": {"ports": {"state": "restarted", "restarts": 1}}, "detectors": {},
                         "sweep": {"failing": 0}, "disk": {"low": True, "free": 100 << 20}})
        self.assertEqual(c["status"], "warn")
        c = self._check({"sensors": {}, "detectors": {}, "sweep": {"failing": 0},
                         "disk": {"full": True, "full_since": "2026-12-13T00:00:00+00:00"}})
        self.assertEqual(c["status"], "fail")
        self.assertIn("/var/lib/arx", c["fix"])

    def test_without_a_report_it_is_a_warning(self):
        from arx.modules import doctor
        self.assertEqual(doctor.check_vitals({})["status"], "warn")


# ── bajas ────────────────────────────────────────────────────────────────────
class Low(Base):
    def test_b1_reported_is_bounded(self):
        r = guard._Recent(3)
        r.update([1, 2, 3, 4])
        self.assertEqual(len(r), 3)
        self.assertNotIn(1, r)
        r.update([2])
        r.update([5])
        self.assertIn(2, r)                                              # lo reciente se queda
        self.assertNotIn(3, r)

    def test_b2_the_baseline_is_parsed_only_when_it_changed(self):
        from arx.modules import baseline
        b = baseline.new_baseline()
        baseline.save(b)
        past = time.time() - 10
        os.utime(baseline._baseline_path(), (past, past))
        guard._base_seen.update(sig=None, at=0.0)
        loads = []
        real = baseline.load
        with mock.patch.object(baseline, "load", lambda: loads.append(1) or real()), \
                mock.patch.object(guard.statsig, "settled", return_value=True):
            first = guard._reload_base(None)
            again = guard._reload_base(first)
            self.assertIs(again, first)
            self.assertEqual(len(loads), 1)
            b["meta"]["samples"] = 7
            baseline.save(b)
            third = guard._reload_base(first)
        self.assertEqual(len(loads), 2)
        self.assertEqual(third["meta"]["samples"], 7)


if __name__ == "__main__":
    unittest.main()
