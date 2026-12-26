"""0.1.2 · pista «estado» · 04-M7 y la revisión independiente (B, A, C, R, 7c): los plazos de seguridad van por TIEMPO
OBSERVADO (CLOCK_BOOTTIME acumulado entre arranques, `arx.obstime`); los campos de pared se reanclan a él en cada
vuelta. Ningún salto de la pared (grande, troceado, la primera sincronización de NTP tras arrancar con el reloj mal, un
RTC en hora local, dos procesos a la vez) vence de golpe un bloqueo, lo alarga, vacía o atasca el freno, ni completa
una sucesión de emergencia o alarga una excepción aprendida. Lo único simulado: los relojes del kernel (la pared,
CLOCK_BOOTTIME y el boot_id) y si NTP sincronizó.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import textwrap  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from arx import obstime  # noqa: E402
from arx.modules import recon, response  # noqa: E402


class Clock:
    """Los tres relojes del kernel: la pared, CLOCK_BOOTTIME y el boot_id."""

    def __init__(self, wall=None, boot=1000.0, boot_id="arranque-1"):
        self.wall, self.boot, self.boot_id = (time.time() if wall is None else wall), boot, boot_id

    def __call__(self):
        return self.wall, self.boot, self.boot_id

    def tick(self, s):      # pasa el tiempo de verdad
        self.wall += s
        self.boot += s

    def jump(self, s):      # solo la pared (NTP, date -s, una VM restaurada)
        self.wall += s

    def reboot(self, wall, boot=5.0, boot_id="arranque-2"):
        self.wall, self.boot, self.boot_id = wall, boot, boot_id

    @property
    def dt(self):
        return datetime.fromtimestamp(self.wall, timezone.utc)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state"), ("ARX_RUN_DIR", "run")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        os.makedirs(os.environ["ARX_STATE_DIR"])
        obstime.reset_cache()
        self.addCleanup(obstime.reset_cache)
        self.clock = Clock(time.time() // 86400 * 86400 + 43200)   # a mediodía: una hora más sigue siendo el mismo día
        self.synced = True
        self.reverted = []
        for obj, name, value in ((obstime, "_readings", self.clock), (obstime, "synced", lambda: self.synced),
                                 (response, "_is_linux_root", lambda: True),
                                 (response, "_apply_revert", lambda rv: self.reverted.append(rv) or "ok")):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def block(self, ip, minutes):
        response.register_block({"kind": "auth_bruteforce", "fp_key": f"b|{ip}", "detail": ip},
                                {"tool": "nft_ip", "ip": ip}, ttl_min=minutes, now=self.clock.dt)

    def loop(self, secs=30):
        """Una vuelta del guardián: pasa el tiempo y reancla."""
        self.clock.tick(secs)
        return response.note_clock()

    def expired_ips(self):
        return [b["revert"]["ip"] for b in response.expire_blocks(self.clock.dt)]


class Jumps(Base):
    def test_a_forward_jump_does_not_expire_every_block_at_once(self):
        self.block("198.51.100.1", 60)
        self.block("198.51.100.2", 360)
        response.note_clock()
        self.clock.jump(2 * 86400)
        self.assertAlmostEqual(self.loop(), 2 * 86400, -1)
        self.assertEqual(self.expired_ips(), [])
        self.assertEqual(self.reverted, [])
        for _ in range(121):   # una hora de verdad después
            self.loop()
        self.assertEqual(self.expired_ips(), ["198.51.100.1"])

    def test_a_backward_jump_does_not_make_a_block_last_longer(self):
        self.block("198.51.100.3", 60)
        response.note_clock()
        self.clock.jump(-86400)
        for _ in range(121):
            self.loop()
        self.assertEqual(self.expired_ips(), ["198.51.100.3"])

    def test_chopped_jumps_are_absorbed_and_said(self):
        """Revisión A: 20 pasos de 250 s (cada uno por debajo del umbral) no se detectaban y los bloqueos vencían."""
        for i in range(10):
            self.block(f"198.51.100.{10 + i}", 60)
        response.note_clock()
        said = []
        with mock.patch.object(response, "record", lambda e: said.append(e)):
            for _ in range(20):
                self.clock.jump(250)
                self.loop()
        self.assertEqual(self.expired_ips(), [])
        self.assertGreaterEqual(len([e for e in said if e["kind"] == "clock_jump"]), 1)

    def test_the_first_ntp_sync_after_a_boot_without_rtc_does_not_move_what_came_before(self):
        """Revisión B: arranca con la pared 200 días atrás (sin RTC); NTP sincroniza. Antes, el «salto» desplazaba todos
        los plazos: un bloqueo de 60 min de antes del reinicio vencía en julio de 2027 y el freno quedaba disparado."""
        real = self.clock.wall
        self.block("198.51.100.20", 60)                         # con la hora buena, antes del reinicio
        for k in range(response.MAX_TIER1_PER_HOUR):            # el freno, lleno por un ataque
            # H3 (campo de rc3): el techo total es el de lo local; un bloqueo /32 verificado va en su cupo propio
            response._note_action(now=self.clock.dt, finding={"kind": "unexpected_exec",
                                                              "target": {"unit": f"u{k}.service"}})
        response.note_clock()
        self.clock.tick(60)
        response.note_clock()
        self.clock.reboot(wall=real - 200 * 86400)              # sin RTC: la fecha de compilación
        self.synced = False
        response.note_clock()
        self.clock.tick(30)
        self.clock.jump(real + 90 - self.clock.wall)            # NTP: la hora buena otra vez
        self.synced = True
        response.note_clock()
        exp = response._parse_dt(response._load_blocks()[0]["expires_at"])
        self.assertLess(abs((exp - self.clock.dt).total_seconds() - 59 * 60), 120, exp)   # le quedaba ~59 min
        self.assertTrue(response.breaker_tripped(self.clock.dt, "high", None))
        for _ in range(121):
            self.loop()
        self.assertFalse(response.breaker_tripped(self.clock.dt, "high", None))     # una hora de verdad, no 200 días

    def test_an_rtc_in_local_time_corrected_by_ntp_does_not_shorten_a_block(self):
        """Revisión B2: el RTC en hora local (UTC+3) leído como UTC: arranca 3 h adelantado y NTP lo corrige."""
        real = self.clock.wall
        self.block("198.51.100.21", 20 * 60)
        response.note_clock()
        self.clock.tick(60)
        response.note_clock()
        self.clock.reboot(wall=real + 60 + 3 * 3600)
        self.synced = False
        response.note_clock()
        self.clock.tick(30)
        self.clock.jump(-3 * 3600)
        self.synced = True
        response.note_clock()
        left = (response._parse_dt(response._load_blocks()[0]["expires_at"]) - self.clock.dt).total_seconds()
        self.assertGreater(left, 20 * 3600 - 300)

    def test_a_block_from_before_this_mechanism_is_anchored_only_with_a_synced_clock(self):
        self.block("198.51.100.22", 60)
        blocks = response._load_blocks()
        blocks[0].pop("exp_o")
        response._save_blocks(blocks)
        self.synced = False
        response.note_clock()
        self.assertNotIn("exp_o", response._load_blocks()[0])
        self.synced = True
        response.note_clock()
        self.assertIn("exp_o", response._load_blocks()[0])

    def test_the_brake_is_neither_emptied_nor_stuck_by_a_jump(self):
        f = {"kind": "port_scan", "target": {"ip": "198.51.100.10"}}
        for _ in range(response.CLASS_LIMIT["scan"]):   # H3: los escaneos, en su cupo propio
            response._note_action(self.clock.dt, finding={"kind": "port_scan", "target": {"ip": "198.51.100.9"}})
        response.note_clock()
        self.clock.jump(3 * 3600)
        self.loop(5)
        self.assertTrue(response.breaker_tripped(self.clock.dt, "high", f))
        self.clock.jump(-3 * 3600)
        for _ in range(121):
            self.loop()
        self.assertFalse(response.breaker_tripped(self.clock.dt, "high", f))

    def test_the_recidivism_memory_moves_with_the_clock(self):
        response._strike("198.51.100.11", self.clock.dt)
        response.note_clock()
        self.clock.jump(40 * 86400)
        self.loop()
        self.assertEqual(response.repeat_ttl("198.51.100.11", self.clock.dt), 360)

    def test_what_was_seen_is_not_pruned_by_a_jump(self):
        f = {"sev": "med", "kind": "port_scan", "target": {"ip": "198.51.100.12"}, "detail": "x", "fp_key": "ps|12"}
        response.handle(f, cfg={}, now=self.clock.dt)
        response.note_clock()
        self.clock.jump(40 * 86400)
        self.loop()
        response._pruned_at[0] = -response.PRUNE_EVERY_S
        response.settle_state(set(), set(), now=self.clock.dt)
        self.assertIn(response.fingerprint(f), response.load_findings())

    def test_a_finding_seen_again_keeps_the_time_it_was_last_seen(self):
        """Las vistas de un hallazgo conocido se apuntan juntas: con su hora va su tiempo observado, y reanclar no la mueve."""
        from arx.modules.response import findings_store
        f = {"sev": "med", "kind": "listen_ports", "detail": "d", "why": "w", "target": {"port": 1}, "set": "listen_ports", "item": "tcp:1"}
        response.handle(f, enforce=False, cfg={}, now=self.clock.dt)
        self.loop(3600)
        with mock.patch.object(findings_store, "SEEN_FLUSH_S", 10 ** 9):
            response.handle(f, enforce=False, cfg={}, now=self.clock.dt)
        self.assertTrue(findings_store._pending_seen)
        response.flush_seen()
        seen = response.load_findings()[response.fingerprint(f)]["last_seen"]
        self.assertEqual(datetime.fromisoformat(seen).timestamp(), int(self.clock.wall))
        self.loop()
        self.assertEqual(response.load_findings()[response.fingerprint(f)]["last_seen"], seen)

    def test_two_processes_reanchoring_at_once_move_it_once(self):
        """Revisión C: dos procesos con note_clock a la vez desplazaban dos veces. Ahora va bajo el cerrojo y es
        idempotente (calcula desde la marca, no suma diferencias)."""
        self.block("198.51.100.13", 60)
        response.note_clock()
        state = os.environ["ARX_STATE_DIR"]
        go = os.path.join(self.tmp, "go")
        boot_now = self.clock.boot + 30
        wall_now = self.clock.wall + 3600 + 30
        code = textwrap.dedent(f"""
            import os, sys, time
            from arx import obstime
            from arx.modules import response
            obstime._readings = lambda: ({wall_now!r}, {boot_now!r}, {self.clock.boot_id!r})
            obstime.synced = lambda: True
            while not os.path.exists({go!r}): time.sleep(0.0005)
            response.note_clock()
        """)
        env = {**os.environ, "PYTHONPATH": os.path.abspath(SRC), "ARX_STATE_DIR": state}
        ps = [subprocess.Popen([sys.executable, "-c", code], env=env) for _ in range(2)]
        time.sleep(0.4)
        open(go, "w").close()
        for p in ps:
            self.assertEqual(p.wait(timeout=60), 0)
        self.clock.wall, self.clock.boot = wall_now, boot_now
        left = (response._parse_dt(response._load_blocks()[0]["expires_at"]) - self.clock.dt).total_seconds()
        self.assertLess(abs(left - (60 * 60 - 30)), 5)

    def test_drift_and_a_new_boot_say_nothing(self):
        self.block("198.51.100.4", 60)
        said = []
        with mock.patch.object(response, "record", lambda e: said.append(e)):
            response.note_clock()
            self.clock.tick(3600)
            self.clock.jump(2)
            response.note_clock()
            self.clock.reboot(wall=self.clock.wall + 600)
            response.note_clock()
        self.assertEqual([e for e in said if e["kind"] == "clock_jump"], [])


class SecurityDeadlinesElsewhere(Base):
    """Revisión R: el salto solo movía los plazos de response; un salto de 72 h completaba una sucesión de emergencia
    sin veto, y uno hacia atrás alargaba una excepción aprendida."""

    def test_an_emergency_succession_needs_72_observed_hours(self):
        from arx import accounts
        d = accounts.load()
        d.setdefault("accounts", {})
        d["accounts"].update({"jefe": {"role": "superadmin", "status": "active"},
                              "ana": {"role": "admin", "status": "active"},
                              "luis": {"role": "admin", "status": "active"}})
        with mock.patch.object(accounts, "_notify", lambda *a, **k: None), \
                mock.patch.object(accounts, "_record", lambda *a, **k: None):
            accounts._save(d)
            t0 = self.clock.wall
            accounts.claim("ana", now=t0)
            accounts.claim("luis", now=t0)
            self.clock.tick(3600)
            self.clock.jump(72 * 3600)                                       # el reloj salta 72 h
            self.assertIsNone(accounts.process_claims(now=self.clock.wall))
            self.clock.tick(71 * 3600 + 60)                                  # y pasan de verdad
            self.assertEqual(accounts.process_claims(now=self.clock.wall), "ana")

    def test_a_learned_exception_is_not_extended_by_a_backward_jump(self):
        from arx.ai import decisions
        parts = {"kind": "listen_ports", "exe": "/usr/sbin/x", "port": 8080}
        with mock.patch.object(decisions, "learnable", lambda parts: None):
            ok, why = decisions.learn("bfp-x", parts, "tú", now=self.clock.dt)
        self.assertTrue(ok, why)
        self.clock.tick(decisions.LEARNED_TTL_DAYS * 86400 + 60)
        self.clock.jump(-30 * 86400)                                         # el reloj vuelve atrás un mes
        self.assertIsNone(decisions.learned("bfp-x", now=self.clock.dt))


class ProcessMemoryIsMonotonic(Base):
    def test_two_sightings_seconds_apart_across_a_wall_jump_are_not_a_long_peer(self):
        response._inbound.clear()
        self.addCleanup(response._inbound.clear)
        conns = [{"remote_ip": "198.51.100.80", "local_port": 443, "state": "ESTABLISHED"}]
        wall = [time.time()]
        with mock.patch.object(recon, "collect_ports", lambda: [{"proto": "tcp", "local": "0.0.0.0:443"}]), \
                mock.patch.object(recon, "collect_connections", lambda: list(conns)), \
                mock.patch.object(response.time, "time", lambda: wall[0]):
            response.note_inbound_peers()
            wall[0] += 3 * 3600
            response.note_inbound_peers()
            self.assertFalse(response._handshaked_before("198.51.100.80"))


if __name__ == "__main__":
    unittest.main()
