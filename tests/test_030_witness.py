"""v0.1.0 · fase 3 · W8: el testigo externo (latido firmado, registro por cursor, avisos de silencio y de cadena).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from _nohost import no_installed_arx  # noqa: E402
from arx import config, consensus  # noqa: E402
from arx.modules import logchain, response, service, witness  # noqa: E402
from arx.modules import witness_cli as wcli  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

URL = "https://testigo.example:8445"
PIN = "ab" * 32


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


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
        os.environ["ARX_WITNESS_DIR"] = str(self.d / "w")
        for x in ("s", "c"):
            (self.d / x).mkdir()
        self.addCleanup(os.environ.pop, "ARX_WITNESS_DIR", None)
        self.clock = Clock(time.time())
        self.alerts = []
        self.w = ws.Witness(self.d / "w", notify_fn=self.alerts.append, now_fn=self.clock, quiet=True)
        no_installed_arx(self)
        patcher = mock.patch.object(witness, "post", self.route)
        patcher.start()
        self.addCleanup(patcher.stop)
        witness._guard.update(last_sweep=time.time(), sweeps=1, interval=30, enforce=True)

    def route(self, url, pin, path, obj, timeout=10):
        """El transporte, sin red: lo que el testigo contestaría."""
        obj = json.loads(json.dumps(obj))
        status, out = (self.w.pair(obj, "192.0.2.1") if path == "/v1/pair" else self.w.beat(obj))
        return {**out, "_status": status, "ok": out.get("ok", status == 200)}

    def record(self, detail, sev="low", kind="incident"):
        response.record({"kind": kind, "sev": sev, "detail": detail})

    def pair(self):
        self.record("antes del testigo")
        code = ws.new_code(self.d / "w")
        r = witness.pair(URL, PIN, code, name="casa")
        self.assertTrue(r["ok"], r)
        return r["agent"]

    def texts(self):
        return " | ".join(self.alerts)


class Pairing(Base):
    def test_pair_registers_the_key_and_the_anchor(self):
        aid = self.pair()
        a = self.w.agents[aid]
        self.assertEqual(a["pub"], witness.public_hex())
        self.assertEqual(a["chain"]["id"], logchain.head()["id"])
        self.assertEqual(config.load_config()["witness"]["targets"][0]["pin"], PIN)

    def test_a_code_works_once_and_expires(self):
        code = ws.new_code(self.d / "w")
        self.assertTrue(witness.pair(URL, PIN, code)["ok"])
        self.assertFalse(witness.pair(URL, PIN, code)["ok"])
        late = ws.new_code(self.d / "w", now=time.time() - ws.PAIR_TTL_S - 1)
        self.assertFalse(witness.pair(URL, PIN, late)["ok"])

    def test_too_many_wrong_codes_are_slowed_down(self):
        for _ in range(ws.PAIR_FAILS):
            self.w.pair({"code": "X", "pub": "aa" * 32, "host": "h", "anchor": {}}, "203.0.113.9")
        status, _ = self.w.pair({"code": ws.new_code(self.d / "w"), "pub": "aa" * 32, "host": "h", "anchor": {}},
                                "203.0.113.9")
        self.assertEqual(status, 429)

    def test_pairing_needs_the_private_key_not_just_the_public_one(self):
        """/security-review de la fase 3: con un código válido y la pública de otro servidor se suplantaba su registro."""
        aid = self.pair()
        victim = dict(self.w.agents[aid])
        status, _ = self.w.pair({"code": ws.new_code(self.d / "w"), "pub": victim["pub"], "host": "impostor",
                                 "anchor": {}, "proof": "00" * 64}, "198.51.100.7")
        self.assertEqual(status, 403)
        self.assertEqual(self.w.agents[aid], victim)              # su registro, tal cual estaba
        self.assertNotEqual(self.w.agents[aid]["host"], "impostor")

    def test_the_cli_never_drops_privileges_when_not_root(self):
        self.assertFalse(ws.drop_privileges(self.d / "w"))

    def test_a_bad_pin_is_refused_before_anything_is_sent(self):
        self.assertFalse(witness.pair(URL, "zz", "code")["ok"])


class Beats(Base):
    def test_beats_ship_the_log_and_the_copy_verifies(self):
        aid = self.pair()
        for i in range(5):
            self.record(f"cosa {i}")
        witness.beat_once()
        a = self.w.agents[aid]
        self.assertEqual(a["chain"]["seq"], logchain.head()["seq"])
        rep = self.w.verify_copy(aid)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertGreaterEqual(rep["mac_ok"], 5)
        st = witness.status()["targets"][0]
        self.assertIsNone(st.get("last_error"))
        self.assertEqual(st["seq"], logchain.head()["seq"])

    def test_nothing_is_sent_twice(self):
        aid = self.pair()
        self.record("una")
        witness.beat_once()
        witness.beat_once()
        self.assertEqual(self.w.agents[aid]["copy_lines"], 2)   # «una» y el aviso de emparejado

    def test_a_replayed_beat_is_refused(self):
        aid = self.pair()
        sealed = witness._sealed(witness.build(), witness.secret())
        self.assertEqual(self.w.beat(sealed)[0], 200)
        self.assertEqual(self.w.beat(sealed)[0], 409)
        self.assertIn("repetido", self.texts())
        self.assertTrue(aid)

    def test_a_beat_signed_by_another_key_is_refused_and_reported(self):
        aid = self.pair()
        forged = {"agent": aid, "sealed": consensus.seal({"v": 1, "type": "beat", "agent": aid, "hseq": 999},
                                                         os.urandom(32))}
        self.assertEqual(self.w.beat(forged)[0], 403)
        self.assertIn("firma", self.texts())

    def test_unknown_agents_are_refused(self):
        self.assertEqual(self.w.beat({"agent": "00" * 16, "sealed": {}})[0], 404)


class Silence(Base):
    def test_silence_alerts_once_and_the_return_is_told(self):
        aid = self.pair()
        witness.beat_once()
        self.clock.t += 60
        self.assertEqual(self.w.check_silence(), 0)
        self.clock.t += 200                                    # 0.1.3: un corte corto no es noticia
        self.assertEqual(self.w.check_silence(), 0)
        self.clock.t += ws.MIN_SILENT_S
        self.assertEqual(self.w.check_silence(), 1)
        self.assertEqual(self.w.check_silence(), 0)            # un silencio, un aviso
        self.assertIn("CALLADO", self.texts())
        self.clock.t += 600
        witness.beat_once()
        self.assertIn("ha vuelto", self.texts())
        self.assertEqual(self.w.agents[aid]["status"], "ok")

    def test_an_unannounced_stop_is_critical_at_once(self):
        self.pair()
        witness.beat_once()
        for i in range(witness.MAX_BATCH_LINES + 5):      # lo que quede del registro sale en varios lotes
            self.record(f"línea {i}")
        witness.final("signal (killed 9)")
        self.assertIn("SE PARÓ", self.texts())
        self.assertEqual(self.texts().count("SE PARÓ"), 1)  # una parada, un aviso

    def test_after_a_stop_and_a_return_the_next_silence_is_alerted_at_once(self):
        """VMs locales 2026-12-08: tras «Arx se paró» y su vuelta, un SIGSTOP no se avisaba en una hora."""
        self.pair()
        witness.beat_once()
        witness.final("success (killed TERM)")
        witness.beat_once()                                   # vuelve
        self.clock.t += ws.MIN_SILENT_S + 1
        self.assertEqual(self.w.check_silence(), 1)

    def test_an_upgrade_is_not_an_uninstall(self):
        self.pair()
        witness.beat_once()
        witness.final("upgrade")
        self.assertNotIn("desinstaló", self.texts())
        self.clock.t += 300
        self.assertEqual(self.w.check_silence(), 0)
        self.clock.t += max(ws.UPGRADE_GRACE_S, ws.MIN_SILENT_S)
        self.assertEqual(self.w.check_silence(), 1)

    def test_a_restart_or_a_shutdown_is_expected(self):
        aid = self.pair()
        witness.beat_once()
        witness.final("restart")
        self.assertNotIn("SE PARÓ", self.texts())
        self.clock.t += 150
        self.assertEqual(self.w.check_silence(), 0)            # dentro del margen del reinicio
        witness.final("shutdown")
        self.clock.t += ws.REBOOT_GRACE_S - 60
        self.assertEqual(self.w.check_silence(), 0)
        self.clock.t += 120
        self.assertEqual(self.w.check_silence(), 1)            # no volvió del reinicio
        self.assertIn("no volvió", self.texts())
        self.assertTrue(aid)

    def test_a_reboot_without_notice_is_reported(self):
        aid = self.pair()
        with mock.patch.object(witness, "_boot_id", lambda: "un-arranque"):
            witness.beat_once()
        with mock.patch.object(witness, "_boot_id", lambda: "otro-arranque"):
            witness.beat_once()
        self.assertIn("sin aviso", self.texts())
        self.assertTrue(aid)

    def test_a_stuck_guard_is_reported_although_the_process_answers(self):
        self.pair()
        witness._guard.update(last_sweep=time.time() - witness.STALL_S - 5)
        witness.beat_once()
        self.assertIn("no barre", self.texts())

    def test_a_lost_sensor_and_observe_only_are_reported(self):
        self.pair()
        with mock.patch("arx.modules.sensors.available", lambda: {"auditd": True}):
            witness.beat_once()
        witness._guard.update(enforce=False)
        with mock.patch("arx.modules.sensors.available", lambda: {"auditd": False}):
            witness.beat_once()
        self.assertIn("auditd", self.texts())
        self.assertIn("solo observar", self.texts())


class Sources(Base):
    """Revisión de la fase 3: un latido de la CLI (otro pid) no es «Arx se reinició sin avisar»."""

    def test_a_cli_beat_is_not_a_restart(self):
        self.pair()
        witness.beat_once()
        witness.set_source("cli")
        self.addCleanup(witness.set_source, "service")
        with mock.patch.object(witness, "_started", lambda: 1.0), mock.patch.object(witness.os, "getpid", lambda: 4):
            witness.beat_once()
        witness.set_source("service")
        witness.beat_once()
        self.assertNotIn("sin avisar", self.texts())

    def test_each_source_keeps_its_own_sequence(self):
        aid = self.pair()
        a = witness._sealed(witness.build(), witness.secret())                  # servicio, n
        witness.set_source("cli")
        self.addCleanup(witness.set_source, "service")
        b = witness._sealed(witness.build(), witness.secret())                  # CLI, firmado después
        self.assertEqual(self.w.beat(b)[0], 200)                                # llega antes
        self.assertEqual(self.w.beat(a)[0], 200)                                # y el del servicio no es «viejo»
        self.assertNotIn("repetido", self.texts())
        self.assertTrue(aid)


class Pause(Base):
    def test_a_pause_is_announced_and_its_stop_is_not_critical(self):
        self.pair()
        witness.set_pause(1800, "actualizar el kernel")
        witness.beat_once()
        self.assertIn("pausa declarada", self.texts())
        self.assertIn("actualizar el kernel", self.texts())
        witness.final("pause")
        self.assertNotIn("SE PARÓ", self.texts())
        self.clock.t += 1700
        self.assertEqual(self.w.check_silence(), 0)
        self.clock.t += 400
        self.assertEqual(self.w.check_silence(), 1)

    def test_the_witness_caps_a_pause_too(self):
        """Un root con la llave del latido no puede declarar una pausa eterna (ni NaN) ante el testigo."""
        now = 1_000_000.0
        self.assertEqual(ws._pause_until({"until": now + 10 * 86400}, now), now + 86400)
        self.assertEqual(ws._pause_until({"until": float("inf")}, now), now)
        self.assertEqual(ws._pause_until({"until": "nan"}, now), now)

    def test_a_pause_is_never_longer_than_a_day(self):
        p = witness.set_pause(10 * 86400, "x")
        self.assertLessEqual(p["until"] - p["since"], witness.MAX_PAUSE_S)

    def test_durations(self):
        self.assertEqual(wcli.parse_duration("30m"), 1800)
        self.assertEqual(wcli.parse_duration("2h"), 7200)
        self.assertEqual(wcli.parse_duration("45"), 2700)
        self.assertIsNone(wcli.parse_duration("mañana"))


class ChainAtTheWitness(Base):
    def test_a_cut_log_is_noted_by_arx_and_reaches_the_witness(self):
        self.pair()
        for i in range(4):
            self.record(f"cosa {i}")
        witness.beat_once()
        path = response._incidents_path()
        rows = path.read_bytes().splitlines()
        path.write_bytes(b"\n".join(rows[:-2]) + b"\n")
        logchain.tick()                                         # el hilo del latido lo comprueba cada minuto
        witness.beat_once()
        self.assertIn("recortado", self.texts())

    def test_a_rolled_back_log_is_reported(self):
        aid = self.pair()
        for i in range(3):
            self.record(f"cosa {i}")
        witness.beat_once()
        beat = witness.build()
        beat["chain"] = dict(beat["chain"], seq=0)
        self.w.beat(witness._sealed(beat, witness.secret()))
        self.assertIn("ATRÁS", self.texts())
        self.assertTrue(aid)

    def test_a_gap_asks_for_the_missing_lines(self):
        self.pair()
        self.record("a")
        witness.beat_once()
        target = witness._target_state(URL)
        for i in range(3):
            self.record(f"b{i}")
        # el cursor salta una línea (como si se hubiera perdido un lote): el testigo pide desde la que falta
        lines, off, _seq, _w = witness.read_batch(response._incidents_path(), target["offset"])
        witness._update_target(URL, offset=off - len(lines[-1].encode()) - 1, seq=target["seq"] + 2)
        witness.beat_once()
        a = next(iter(self.w.agents.values()))
        self.assertEqual(a["chain"]["seq"], logchain.head()["seq"])
        self.assertTrue(self.w.verify_copy(a["id"])["ok"])

    def test_lines_cut_before_they_left_are_reported_as_missing_not_looped_on(self):
        aid = self.pair()
        self.record("enviada")
        witness.beat_once()
        for i in range(3):
            self.record(f"no enviada {i}")
        path = response._incidents_path()
        rows = path.read_bytes().splitlines()
        path.write_bytes(b"\n".join(rows[:-3]) + b"\n")     # se recortan antes de salir
        logchain.tick()
        witness.beat_once()
        witness.beat_once()
        a = self.w.agents[aid]
        self.assertEqual(a["chain"]["seq"], logchain.head()["seq"])   # siguió: no se quedó pidiendo para siempre
        self.assertIn("faltan líneas", self.texts())
        self.assertIn("recortado", self.texts())

    def test_forged_lines_do_not_pass_the_witness(self):
        aid = self.pair()
        self.record("verdad")
        witness.beat_once()
        st = logchain._load_state()
        body = {"at": "x", "kind": "incident", "detail": "mentira"}
        body["logchain"] = {"seq": st["seq"] + 1, "ep": 0, "prev": st["head"]}
        body["logchain"]["mac"] = "00" * 32                    # sin la llave
        beat = witness.build(entries=[json.dumps(body)])
        self.w.beat(witness._sealed(beat, witness.secret()))
        self.assertIn("no cuadra", self.texts())
        self.assertTrue(aid)

    def test_a_restarted_chain_is_reported_and_followed(self):
        aid = self.pair()
        self.record("a")
        witness.beat_once()
        os.unlink(logchain._state_path())                      # alguien borra el estado de la cadena
        self.record("b")
        witness.beat_once()
        self.assertIn("EMPEZÓ DE NUEVO", self.texts())
        self.record("c")
        witness.beat_once()
        self.assertEqual(self.w.agents[aid]["chain"]["id"], logchain.head()["id"])


class LocalSide(Base):
    def test_watchdog_only_while_the_guard_sweeps(self):
        hb = witness.Heartbeater({})
        sent = []
        with mock.patch.dict(os.environ, {"WATCHDOG_USEC": "900000000"}), \
                mock.patch.object(witness, "_sd_notify", sent.append), \
                mock.patch.object(witness, "beat_once", lambda *a, **k: {}):
            hb.tick()
            witness._guard.update(last_sweep=time.time() - witness.WATCHDOG_STALE_S - 1)
            hb.tick()
        self.assertEqual(sent, ["WATCHDOG=1"])

    def test_a_heartbeater_whose_dirs_changed_stops_instead_of_beating_for_someone_else(self):
        """CI 2026-12-08: un hilo de latido de otra prueba latía con la configuración de la siguiente."""
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        hb = witness.Heartbeater({})
        os.environ["ARX_STATE_DIR"] = str(self.d / "otro")
        sent = []
        with mock.patch.object(witness, "beat_once", lambda *a, **k: sent.append(1)):
            hb.tick()
        self.assertEqual(sent, [])
        self.assertTrue(hb.stop.is_set())

    def test_fleet_goes_out_of_the_sweep(self):
        hb = witness.Heartbeater({})
        sent = []
        from arx.modules import fleet
        witness.fleet_findings([{"kind": "x", "detail": "y"}])
        with mock.patch.object(fleet, "enabled", lambda: True), \
                mock.patch.object(fleet, "heartbeat", lambda s: sent.append("hb")), \
                mock.patch.object(fleet, "status_summary", lambda: {}), \
                mock.patch.object(fleet, "report", lambda ev: sent.append(len(ev))):
            hb._fleet()
        self.assertEqual(sent, ["hb", 1])

    def test_the_stop_hook_sends_the_reason(self):
        seen = []
        with mock.patch.object(witness, "enabled", lambda cfg=None: True), \
                mock.patch.object(witness, "final", seen.append), \
                mock.patch.object(service, "_restart_job", lambda: True):
            service.stopped(env={}, notify_send=lambda t: {})
        with mock.patch.object(witness, "enabled", lambda cfg=None: True), \
                mock.patch.object(witness, "final", seen.append), \
                mock.patch.object(service, "_restart_job", lambda: False), \
                mock.patch.object(service.subprocess, "run",
                                  lambda *a, **k: subprocess.CompletedProcess(a, 0, "running\n", "")):
            service.stopped(env={"SERVICE_RESULT": "signal", "EXIT_CODE": "killed", "EXIT_STATUS": "KILL"},
                            notify_send=lambda t: {})
        self.assertEqual(seen[0], "restart")
        self.assertIn("signal", seen[1])

    def test_a_pause_softens_but_never_silences_the_local_alert(self):
        sent = []
        witness.set_pause(600, "mantenimiento")
        with mock.patch.object(witness, "final", lambda why: None):
            service.stopped(env={}, notify_send=lambda t: sent.append(t) or {"telegram": "ok"})
        self.assertEqual(len(sent), 1)
        self.assertIn("pausa", sent[0])

    def test_the_unit_has_a_watchdog(self):
        unit = service.unit_text("/usr/bin/arx")
        self.assertIn("WatchdogSec=15min", unit)
        self.assertIn("NotifyAccess=main", unit)


@unittest.skipUnless(shutil.which("openssl"), "sin openssl")
class RealTLS(unittest.TestCase):
    """Un testigo de verdad en 127.0.0.1 con su certificado: el pin decide, nada más."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        for x in ("s", "c"):
            (self.d / x).mkdir()
        no_installed_arx(self)
        self.base = self.d / "w"
        self.pin = ws.ensure_cert(self.base)
        self.w = ws.Witness(self.base, notify_fn=lambda t: None, quiet=True)
        self.srv = ws.Server(("127.0.0.1", 0), ws.make_context(self.base), self.w)
        t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t.start()
        self.srv.daemon_threads = False   # al cerrar espera a sus peticiones: ninguna escribe con la carpeta borrada
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = f"https://127.0.0.1:{self.srv.server_address[1]}"

    def test_pair_and_beat_over_tls(self):
        response.record({"kind": "incident", "sev": "high", "detail": "algo"})
        r = witness.pair(self.url, self.pin, ws.new_code(self.base))
        self.assertTrue(r["ok"], r)
        res = witness.beat_once()
        self.assertIsNone(res[self.url].get("last_error"))
        self.assertEqual(self.w.agents[r["agent"]]["chain"]["seq"], logchain.head()["seq"])

    def test_another_certificate_is_refused(self):
        with self.assertRaises(witness.PinError):
            witness.post(self.url, "00" * 32, "/v1/beat", {})

    def test_a_silent_slow_client_does_not_block_the_others(self):
        import socket
        slow = socket.create_connection(("127.0.0.1", self.srv.server_address[1]))
        self.addCleanup(slow.close)
        t0 = time.time()
        r = witness.post(self.url, self.pin, "/v1/beat", {"agent": "00" * 16, "sealed": {}})
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(r["_status"], 404)


class NotifySocket(unittest.TestCase):
    def test_children_never_inherit_the_service_notify_socket(self):
        import subprocess
        saved = dict(witness._notify_env)
        self.addCleanup(lambda: (witness._notify_env.clear(), witness._notify_env.update(saved)))
        with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": "@/org/test", "WATCHDOG_USEC": "900000000"}):
            witness.keep_notify_private()
            self.assertNotIn("NOTIFY_SOCKET", os.environ)
            out = subprocess.run([sys.executable, "-c", "import os; print(os.environ.get('NOTIFY_SOCKET'))"],
                                 capture_output=True, text=True).stdout.strip()
            self.assertEqual(out, "None")                               # un hijo no lo ve
            self.assertEqual(witness._notify_var("WATCHDOG_USEC"), "900000000")   # el guardián, sí


if __name__ == "__main__":
    unittest.main()
