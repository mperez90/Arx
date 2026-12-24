"""v0.1.1.1 · actualización de seguridad: B104, B105 y B106 (servidor de pruebas, 2026-12-13).

B104: el plazo nativo de nftables vencía unos segundos antes que el de Arx y un barrido en ese hueco daba el bloqueo
por borrado («el firewall se vació», alto, falso). Ahora el kernel va un minuto por detrás, lo que está a punto de
caducar no cuenta como «falta», la marca de una inundación la gobierna el kernel, y «la tabla seguía en pie» no se
llama reinicio.
B105: la fuerza bruta lenta (lo que pasó y la regla, en sus clases).
B106: Kimi suspendida por saldo 36 h con el doctor en verde. El motor apunta lo que el proveedor contestó de verdad;
el doctor, `arx status` y `arx ai status` lo dicen; el guardián avisa una vez al caer y otra al volver.
Corre con:  python -m unittest discover -s tests
"""
import shutil  # noqa: E402
import atexit  # noqa: E402
import io
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
import urllib.error  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import response, sensors  # noqa: E402

IP = "203.0.113.7"
T0 = 1_800_000_000.0   # un instante cualquiera, en el minuto 0 de una hora


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    response._tracking.update(ok_until=0.0, epoch=0)
    response._kernel_verified.update(gen=None, sig=None, at=0.0, epoch=None)
    return d


# ── B104 ──────────────────────────────────────────────────────────────────────
class NativeTimeoutTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)

    def test_the_kernel_runs_one_minute_behind_arx(self):
        self.assertEqual(response._native_timeout(60), " timeout 61m")
        self.assertEqual(response._native_timeout(response.SLOW_TTL_MIN), f" timeout {response.SLOW_TTL_MIN + 1}m")
        # 0.1.2, 03-H5: sin plazo para Arx, el largo que renueva; nunca un elemento sin timeout en el kernel
        self.assertEqual(response._native_timeout(None), f" timeout {response.LONG_NATIVE_MIN}m")

    def test_every_element_arx_puts_in_a_set_carries_the_margin(self):
        calls = []

        def run(argv, **kw):
            calls.append(" ".join(argv))

            class R:
                returncode, stdout, stderr = 0, "", ""
            return R()
        with mock.patch.object(response.subprocess, "run", run), mock.patch.object(response, "_nft_has", lambda *a: False):
            response._nft_put("block_ipv4", IP, 60)
        self.assertIn(f"nft add element inet arx block_ipv4 {{ {IP} timeout 61m }}", calls)


class KernelCheckTests(unittest.TestCase):
    """`restore_kernel_blocks` con la caducidad nativa a la vista."""

    def setUp(self):
        _isolate(self)
        self.calls, self.present, self.create_table = [], False, False
        test = self

        def run(argv, **kw):
            test.calls.append(" ".join(argv))

            class R:
                stdout, stderr = "", ""
                returncode = (0 if test.present else 1) if argv[:2] == ["nft", "get"] else 0
            return R()

        def setup():
            if test.create_table:
                response._tracking["epoch"] += 1
            return True
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "_nft_setup", setup),
                                 (response.subprocess, "run", run),
                                 (runcmd, "tool", lambda c: f"/usr/sbin/{c}")):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def _added(self):
        return [c for c in self.calls if c.startswith("nft add element")]

    def test_a_block_about_to_expire_is_neither_missing_nor_put_back(self):
        """El caso del señuelo: 60 min de bloqueo, el barrido cae en el último segundo."""
        response.register_block({"detail": "scan"}, {"tool": "nft_ip", "ip": IP}, ttl_min=60, now=self.now)
        reset = response.restore_kernel_blocks(now=self.now + timedelta(minutes=59, seconds=58))
        self.assertIsNone(reset)
        self.assertEqual(self._added(), [])

    def test_the_grace_is_two_minutes(self):
        response.register_block({"detail": "scan"}, {"tool": "nft_ip", "ip": IP}, ttl_min=60, now=self.now)
        self.assertIsNone(response.restore_kernel_blocks(now=self.now + timedelta(minutes=58, seconds=30)))
        reset = response.restore_kernel_blocks(now=self.now + timedelta(minutes=57))
        self.assertIsNotNone(reset)
        self.assertEqual(len(self._added()), 1)
        self.assertIn("timeout 5m", self._added()[0])   # 3 min que quedan, redondeados arriba, más el margen

    def test_a_flood_mark_is_the_kernels_to_drop(self):
        """Cae FLAG_MIN después de que PARE la inundación: que ya no esté significa que paró, no que se vació nada."""
        response.register_block({"detail": "flood"}, {"tool": "nft_flood", "ip": IP, "set": "flood_r"}, now=self.now)
        self.assertIsNone(response.restore_kernel_blocks(now=self.now + timedelta(minutes=15)))
        self.assertEqual(self._added(), [])

    def test_missing_with_the_table_up_is_not_called_a_reboot(self):
        response.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": IP}, ttl_min=60, now=self.now)
        self.present = True
        self.assertIsNone(response.restore_kernel_blocks(now=self.now + timedelta(minutes=1)))   # todo en su sitio
        self.present = False
        reset = response.restore_kernel_blocks(now=self.now + timedelta(minutes=2))
        self.assertEqual(reset["kind"], "firewall_reset")
        self.assertIn("tabla de Arx en pie", reset["detail"])
        self.assertIn("1 de 1", reset["detail"])
        self.assertNotIn("reinicio o flush", reset["detail"])

    def test_a_recreated_table_is_a_reboot_or_a_flush(self):
        response.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": IP}, ttl_min=60, now=self.now)
        self.present = True
        response.restore_kernel_blocks(now=self.now + timedelta(minutes=1))
        self.present, self.create_table = False, True
        reset = response.restore_kernel_blocks(now=self.now + timedelta(minutes=2))
        self.assertIn("reinicio o flush", reset["detail"])

    def test_a_table_recreated_while_nothing_was_blocked_is_not_a_reboot_later(self):
        """Revisión de corrección: sin bloqueos activos la época no se sincronizaba; un flush de entonces convertía en
        «reinicio» el borrado de un solo elemento horas después."""
        self.assertIsNone(response.restore_kernel_blocks(now=self.now))            # nada que reponer: época 0 vista
        response._tracking["epoch"] += 1                                             # ensure_nft_tracking recreó la tabla
        self.assertIsNone(response.restore_kernel_blocks(now=self.now + timedelta(minutes=1)))   # sigue sin bloqueos
        response.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": IP}, ttl_min=60, now=self.now + timedelta(minutes=2))
        reset = response.restore_kernel_blocks(now=self.now + timedelta(minutes=3))
        self.assertIn("tabla de Arx en pie", reset["detail"])

    def test_the_first_look_after_a_start_with_blocks_missing_is_a_reboot(self):
        response.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": IP}, ttl_min=60, now=self.now)
        reset = response.restore_kernel_blocks(now=self.now + timedelta(minutes=2))
        self.assertIn("reinicio o flush", reset["detail"])
        self.assertIn("timeout 60m", self._added()[0])   # 58 min + 1 de redondeo + 1 de margen


# ── B105 ──────────────────────────────────────────────────────────────────────
class SlowBruteForceTests(unittest.TestCase):
    """B105: tres atacantes probaban 2-3 contraseñas cada 45-90 min durante un día (85, 48 y 15 fallos) y nunca
    llegaron a 6 en 10 min. La memoria de 24 h por IP cuenta credenciales, conexiones sin entrar y nombres de cuenta
    inexistentes; el bloqueo dura más que su cadencia; desde una dirección por la que alguien entra, solo aviso."""

    def setUp(self):
        _isolate(self)
        self.lines = []
        for p in (mock.patch.object(sensors, "_journal_sshd_lines", lambda: self._take()),
                  mock.patch.object(sensors, "_tail_new", lambda path, key: ([], False)),
                  mock.patch.object(sensors, "_log_vanished", lambda path: None),
                  mock.patch.object(sensors, "AUTH_LOGS", []),
                  mock.patch.object(sensors, "local_auth_findings", lambda now=None: [])):
            p.start()
            self.addCleanup(p.stop)
        self.port = 40000

    def _take(self):
        out, self.lines = self.lines, []
        return out

    def _connection(self, user: str, tries: int, invalid: bool, ip: str = IP) -> None:
        """Lo que sshd escribe por una conexión que prueba `tries` contraseñas y no entra."""
        self.port += 1
        inv = "invalid user " if invalid else ""
        if invalid:
            self.lines.append(f"Invalid user {user} from {ip} port {self.port}")
        for _ in range(tries):
            self.lines.append(f"Failed password for {inv}{user} from {ip} port {self.port} ssh2")
        self.lines.append(f"Connection closed by {'invalid' if invalid else 'authenticating'} user {user} {ip} "
                          f"port {self.port} [preauth]")

    def _read(self, now: float) -> list[dict]:
        return [e for e in sensors.read_auth_log(now=now) if e.get("kind") == "auth_bruteforce"]

    def test_the_decoy_attacker_is_caught_by_its_invented_account_names(self):
        """2.57.121.112: 3 contraseñas por conexión, una conexión cada 45 min, 17 usuarios que no existen."""
        users = ["admin", "oracle", "test", "ubuntu", "postgres"]
        found, at = [], []
        for i, u in enumerate(users):
            self._connection(u, 3, invalid=True)
            got = self._read(T0 + i * 45 * 60)
            found += got
            at += [i] * len(got)
        self.assertEqual(at, [3])   # al cuarto nombre inventado; el quinto, 45 min después, no repite el aviso
        f = found[0]
        self.assertTrue(f["target"]["slow"])
        self.assertEqual(f["fp_key"], f"auth_bruteforce|lenta|{IP}")
        self.assertEqual(f["sev"], "high")
        self.assertIn("nombres de cuenta que no existen aquí", f["detail"])
        self.assertIn("fuerza bruta lenta", f["detail"])
        self.assertIn(f"arx unblock {IP}", f["why"])
        self.assertEqual(f["target"]["invalid_users"], ["admin", "oracle", "test", "ubuntu"])
        self.assertNotIn("known", f["target"])

    def test_it_never_looks_like_a_burst(self):
        """Ninguna de esas conexiones llega a 6 fallos en 10 min: la ventana corta no dice nada."""
        for i, u in enumerate(["admin", "oracle"]):
            self._connection(u, 3, invalid=True)
            self.assertEqual(self._read(T0 + i * 45 * 60), [])

    def test_too_many_connections_without_logging_in(self):
        """Un origen real: siempre `admin`, que aquí no existe pero es un solo nombre; 16 conexiones en un día."""
        found, at = [], []
        for i in range(10):
            self._connection("admin", 2, invalid=True)
            got = self._read(T0 + i * 70 * 60)
            found += got
            at += [i] * len(got)
        self.assertEqual(at, [7, 8, 9])   # a la octava conexión; y mientras siga, un aviso por hora
        self.assertIn("conexiones que acabaron sin entrar", found[0]["detail"])
        self.assertNotIn("credenciales rechazadas en 24 h", found[0]["detail"])   # 16 fallos: aún no
        self.assertEqual(found[0]["target"]["conns"], sensors.SLOW_CONNS)

    def test_too_many_rejected_credentials(self):
        """Un nombre que existe (root), tres contraseñas por conexión (MaxAuthTries), una conexión cada 15 min: a la
        séptima van 21 credenciales y solo 7 conexiones."""
        found, at = [], []
        for i in range(8):
            self._connection("root", 3, invalid=False)
            got = self._read(T0 + i * 15 * 60)
            found += got
            at += [i] * len(got)
        self.assertEqual(at, [6])
        self.assertIn("credenciales rechazadas en 24 h", found[0]["detail"])
        self.assertNotIn("conexiones que acabaron sin entrar", found[0]["detail"])
        self.assertEqual((found[0]["target"]["fails"], found[0]["target"]["conns"]), (21, 7))
        self.assertEqual((found[0]["target"]["user"], found[0]["target"]["invalid_users"]), ("root", []))

    def test_one_notice_per_hour_at_most_while_it_goes_on(self):
        for i, u in enumerate(["admin", "oracle", "test", "guest"]):
            self._connection(u, 3, invalid=True)
            got = self._read(T0 + i * 20 * 60)                  # avisa a los 60 min (cuarto nombre)
            self.assertEqual(len(got), 1 if i == 3 else 0, u)
        self._connection("backup", 3, invalid=True)
        self.assertEqual(self._read(T0 + 85 * 60), [])          # dentro de la hora: ya avisado
        self._connection("ftp", 3, invalid=True)
        again = self._read(T0 + 125 * 60)                       # pasada la hora y sigue: otra vez
        self.assertEqual(len(again), 1)
        self.assertEqual(again[0]["target"]["invalid_users"], ["admin", "backup", "ftp", "guest", "oracle", "test"])

    def test_a_burst_in_the_same_batch_is_told_once(self):
        """Seis nombres inventados de golpe: la ráfaga avisa y bloquea; lo lento no repite el mismo origen."""
        for u in ("a", "b", "c", "d", "e", "f"):
            self._connection(u, 1, invalid=True)
        found = self._read(T0)
        self.assertEqual(len(found), 1)
        self.assertNotIn("slow", found[0]["target"])

    def _attack_after_login(self, login_line: str, baseline_logins: set, t0: float = T0) -> dict:
        with mock.patch.object(sensors, "_baseline_logins", lambda: baseline_logins):
            self.lines.append(login_line)
            self._read(t0)
            found = []
            for i, u in enumerate(["admin", "oracle", "test", "guest"]):
                self._connection(u, 3, invalid=True)
                found += self._read(t0 + (i + 1) * 30 * 60)
        self.assertEqual(len(found), 1)
        return found[0]

    def test_someone_the_sealed_baseline_knows_marks_it_known(self):
        f = self._attack_after_login(
            f"Accepted publickey for mperez from {IP} port 39000 ssh2: ED25519 SHA256:abcdefghijklmnopq", {f"mperez@{IP}"})
        self.assertTrue(f["target"]["known"])
        self.assertIn("alguien entró desde esta dirección", f["why"])

    def test_an_intruders_own_login_does_not_make_it_known(self):
        """El bot del señuelo entró con una contraseña débil: ese acceso no le gana el aviso sin bloqueo (revisión)."""
        f = self._attack_after_login(f"Accepted password for test from {IP} port 39000 ssh2", set())
        self.assertNotIn("known", f["target"])

    def test_nor_its_keyboard_interactive_login(self):
        # aparte: repetir el ataque con la misma hora de antes sería la pared atrás, que no calla los avisos (C2-3)
        f = self._attack_after_login(f"Accepted keyboard-interactive/pam for test from {IP} port 39000 ssh2", set())
        self.assertNotIn("known", f["target"])

    def test_a_key_login_marks_it_known_even_from_a_new_place(self):
        """Una oficina nueva entra con llave desde el primer día: sus errores de nombre quedan en aviso. Una llave no
        se adivina; una llave plantada ya es, por sí sola, un hallazgo de autorized_keys (límite aceptado)."""
        f = self._attack_after_login(
            f"Accepted publickey for mperez from {IP} port 39001 ssh2: ED25519 SHA256:abcdefghijklmnopqrstuvwx", set())
        self.assertTrue(f["target"]["known"])

    def test_a_known_login_refreshes_the_memory_so_it_is_not_forgotten(self):
        with mock.patch.object(sensors, "_baseline_logins", lambda: {f"mperez@{IP}"}):
            self.lines.append(f"Accepted publickey for mperez from {IP} port 39000 ssh2: ED25519 SHA256:abcdefghijklmnopq")
            self._read(T0)
            self._connection("admin", 1, invalid=True)
            self._read(T0 + 3600)
            self.lines.append(f"Accepted publickey for mperez from {IP} port 39002 ssh2: ED25519 SHA256:abcdefghijklmnopq")
            self._read(T0 + 20 * 3600)
            self._read(T0 + 25 * 3600)
        slow = config.read_json(sensors._window_path("auth_slow"), {})
        self.assertIn(IP, slow)
        self.assertEqual(slow[IP]["ok"], T0 + 20 * 3600)

    def test_the_memory_forgets_what_is_older_than_a_day(self):
        self._connection("admin", 3, invalid=True)
        self._read(T0)
        self._connection("oracle", 3, invalid=True)
        self._read(T0 + 25 * 3600)
        self._connection("test", 3, invalid=True)
        self.assertEqual(self._read(T0 + 25 * 3600 + 1200), [])   # «admin» ya no cuenta: solo dos nombres en 24 h
        slow = config.read_json(sensors._window_path("auth_slow"), {})
        self.assertEqual(sorted(slow[IP]["invalid"]), ["oracle", "test"])

    def test_the_memory_is_bounded(self):
        for i in range(sensors.SLOW_MAX_IPS + 50):
            self.lines.append(f"Failed password for root from 198.51.{i // 256}.{i % 256} port 5 ssh2")
        self._read(T0)
        slow = config.read_json(sensors._window_path("auth_slow"), {})
        self.assertLessEqual(len(slow), sensors.SLOW_MAX_IPS)

    def test_a_botnet_of_single_tries_cannot_flush_the_patient_attacker_nor_the_admin(self):
        """Revisión de seguridad: con 4.096 direcciones de un intento, el desalojo por recencia vaciaba la memoria."""
        with mock.patch.object(sensors, "_baseline_logins", lambda: {"mperez@203.0.113.9"}):
            self.lines.append("Accepted publickey for mperez from 203.0.113.9 port 39000 ssh2: ED25519 SHA256:abcdefghijk")
            self._read(T0)
        for i, u in enumerate(["admin", "oracle", "test"]):
            self._connection(u, 3, invalid=True)
            self._read(T0 + (i + 1) * 30 * 60)
        for i in range(sensors.SLOW_MAX_IPS + 200):   # la botnet, después y más reciente que el paciente
            self.lines.append(f"Failed password for root from 198.51.{(i // 256) % 256}.{i % 256} port {6000 + i % 50000} ssh2")
        self._read(T0 + 130 * 60)
        slow = config.read_json(sensors._window_path("auth_slow"), {})
        self.assertIn(IP, slow)
        self.assertIn("203.0.113.9", slow)
        self._connection("guest", 3, invalid=True)
        found = self._read(T0 + 165 * 60)
        self.assertEqual([f["target"]["ip"] for f in found if f["target"].get("slow")], [IP])

    def test_the_most_tried_user_is_reported_not_the_latest(self):
        found = []
        for i, batch in enumerate((("admin", "admin", "admin"), ("oracle",), ("test",), ("guest",))):
            for u in batch:
                self._connection(u, 1, invalid=True)
            found += [f for f in self._read(T0 + i * 1200) if f["target"].get("slow")]
        self.assertEqual(found[0]["target"]["user"], "admin")
        self.assertLessEqual(max(len(u) for u in found[0]["target"]["invalid_users"]), sensors.SLOW_NAME_LEN)

    def test_names_are_bounded_in_number_and_length(self):
        for i in range(20):
            self._connection("x" * 90 + str(i), 1, invalid=True)
        self._read(T0)
        slow = config.read_json(sensors._window_path("auth_slow"), {})
        self.assertLessEqual(len(slow[IP]["invalid"]), sensors.SLOW_NAMES_MAX)
        self.assertTrue(all(len(u) <= sensors.SLOW_NAME_LEN for u in slow[IP]["invalid"]))

    def test_the_fast_detector_is_untouched(self):
        for _ in range(6):
            self.lines.append(f"Failed password for root from {IP} port 5 ssh2")
        found = self._read(T0)
        self.assertEqual(len(found), 1)
        self.assertNotIn("slow", found[0]["target"])
        self.assertIn("6 fallos de autenticación", found[0]["detail"])


    def _login_with_keys(self, bad_keys: int, user: str = "mperez") -> None:
        """Un agente con varias llaves: sshd rechaza las primeras y acepta la buena, en la misma conexión."""
        self.port += 1
        for i in range(bad_keys):
            self.lines.append(f"Failed publickey for {user} from {IP} port {self.port} ssh2: RSA SHA256:bad{i}bad{i}bad{i}")
        self.lines.append(f"Accepted publickey for {user} from {IP} port {self.port} ssh2: ED25519 SHA256:goodgoodgoodgood")

    def test_rejected_keys_of_a_connection_that_logs_in_do_not_count(self):
        """Revisión: con cuatro llaves en el agente, tres entradas en diez minutos bloqueaban al administrador (rápido) y
        ocho al día pasaban por «conexiones que acabaron sin entrar» (lento)."""
        with mock.patch.object(sensors, "_baseline_logins", lambda: set()):
            for i in range(3):
                self._login_with_keys(3)
                self.assertEqual(self._read(T0 + i * 120), [])      # 9 llaves rechazadas en 6 min: nada
            for i in range(10):
                self._login_with_keys(3)
                self.assertEqual(self._read(T0 + 3600 + i * 1800), [])   # 13 entradas al día: nada
        slow = config.read_json(sensors._window_path("auth_slow"), {})
        fails, conns, _span = sensors._slow_totals(slow[IP])
        self.assertEqual((fails, conns), (0, 0))
        self.assertTrue(slow[IP].get("ok"))

    def test_rejected_keys_whose_login_lands_in_the_next_batch_wait_one_batch(self):
        """Revisión de corrección: sshd escribe el «Accepted» 1-2 s después de las llaves rechazadas; si el lote se
        cierra entre medias, la ráfaga disparaba igual."""
        with mock.patch.object(sensors, "_baseline_logins", lambda: set()):
            for _ in range(3):   # tres entradas con cuatro llaves: 9 rechazadas, los «Accepted» aún no escritos
                self.port += 1
                for i in range(3):
                    self.lines.append(f"Failed publickey for mperez from {IP} port {self.port} ssh2: RSA SHA256:bad{i}bad{i}")
            ports = [self.port - 2, self.port - 1, self.port]
            self.assertEqual(self._read(T0), [])                 # 9 ≥ 6, pero espera un lote
            for p in ports:
                self.lines.append(f"Accepted publickey for mperez from {IP} port {p} ssh2: ED25519 SHA256:goodgoodgood")
            self.assertEqual(self._read(T0 + 30), [])            # entraron: descontadas
            win = config.read_json(sensors._window_path("auth"), {})
            self.assertEqual(win[IP]["fails"], 0)

    def test_the_wait_is_one_batch_only(self):
        for _ in range(3):
            self.port += 1
            for i in range(3):
                self.lines.append(f"Failed publickey for root from {IP} port {self.port} ssh2: RSA SHA256:bad{i}bad{i}")
        self.assertEqual(self._read(T0), [])
        found = self._read(T0 + 30)                               # nadie entró: la ráfaga se avisa en el lote siguiente
        self.assertEqual(len(found), 1)
        self.assertNotIn("slow", found[0]["target"])

    def test_a_rejected_key_of_a_connection_that_never_logs_in_still_counts(self):
        for i in range(8):
            self.port += 1
            self.lines.append(f"Failed publickey for root from {IP} port {self.port} ssh2: RSA SHA256:badbadbadbad")
            self.lines.append(f"Connection closed by authenticating user root {IP} port {self.port} [preauth]")
            got = self._read(T0 + i * 1800)
        self.assertEqual(len(got), 1)
        self.assertIn("conexiones que acabaron sin entrar", got[0]["detail"])


class SlowResponseTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.now = datetime.now(timezone.utc)

    def _finding(self, **target):
        return {"sev": "high", "kind": "auth_bruteforce", "detail": "lenta", "fp_key": f"auth_bruteforce|lenta|{IP}",
                "target": {"ip": IP, "user": "admin", "slow": True, **target}}

    def test_the_first_block_of_a_slow_source_outlasts_its_cadence(self):
        seen = []
        with mock.patch.object(response, "_execute_tier1", lambda f, cfg, ttl_min=None: (seen.append(ttl_min), None)[1]
                               and None or ("ok", {"tool": "nft_ip", "ip": IP})), \
                mock.patch.object(response, "_net_offender", lambda *a: None):
            response._net_block(self._finding(), {}, self.now, response.DEFAULT_TTL_MIN)
        self.assertEqual(seen, [response.SLOW_TTL_MIN])

    def test_the_slow_ladder_starts_one_step_up(self):
        """6 h, 24 h, 7 días: cada vuelta le cuesta más (revisión: con la escalera normal, la segunda repetía 6 h)."""
        self.assertEqual(response.slow_ttl(IP, self.now), 360)
        response._strike(IP, self.now)
        self.assertEqual(response.slow_ttl(IP, self.now), 1440)
        response._strike(IP, self.now)
        self.assertEqual(response.slow_ttl(IP, self.now), 10080)
        response._strike(IP, self.now)
        self.assertEqual(response.slow_ttl(IP, self.now), 10080)

    def test_a_repeat_offender_keeps_the_longer_of_the_two(self):
        seen = []
        with mock.patch.object(response, "_execute_tier1", lambda f, cfg, ttl_min=None: (seen.append(ttl_min), None)[1]
                               and None or ("ok", {"tool": "nft_ip", "ip": IP})), \
                mock.patch.object(response, "_net_offender", lambda *a: None):
            response._net_block(self._finding(), {}, self.now, 1440)
        self.assertEqual(seen, [1440])

    def test_a_burst_keeps_its_hour(self):
        seen = []
        f = self._finding()
        del f["target"]["slow"]
        with mock.patch.object(response, "_execute_tier1", lambda f, cfg, ttl_min=None: (seen.append(ttl_min), None)[1]
                               and None or ("ok", {"tool": "nft_ip", "ip": IP})), \
                mock.patch.object(response, "_net_offender", lambda *a: None):
            response._net_block(f, {}, self.now, response.DEFAULT_TTL_MIN)
        self.assertEqual(seen, [response.DEFAULT_TTL_MIN])

    def test_a_known_origin_is_alert_only(self):
        # A1 (revisión de la pista de respuesta): solo lo automático del sensor (volume) y contra las cuentas que ese
        # origen usa de verdad: el par de la base sellada o la cuenta que entró con llave
        with mock.patch.object(response, "_never_block_ips", lambda: set()), \
                mock.patch.object(response, "_baseline_pairs", lambda: {IP: {"admin"}}):
            reason = response.protected_reason(self._finding(volume=True, users=["admin"]), {})
        self.assertIn("alguien que este servidor conoce entra desde esa IP", reason)
        with mock.patch.object(response, "_never_block_ips", lambda: set()), \
                mock.patch.object(response, "_baseline_pairs", lambda: {}):
            self.assertIn("revisa esa máquina", response.protected_reason(
                self._finding(volume=True, users=["admin"], known=True, key_users=["admin"]), {}))
            self.assertIsNone(response.protected_reason(self._finding(volume=True), {}))

    def test_a_live_session_of_the_attacker_is_not_a_known_origin(self):
        """`_known_origins` incluye las sesiones vivas (ssh-peers): un intruso con una credencial débil tiene una.
        Para el lento solo cuenta la base sellada (revisión de seguridad)."""
        with mock.patch.object(response, "_never_block_ips", lambda: set()), \
                mock.patch.object(response, "_known_origins", lambda: {IP}), \
                mock.patch.object(response, "_baseline_origins", lambda: set()):
            self.assertIsNone(response.protected_reason(self._finding(), {}))

    def test_a_burst_from_a_known_origin_is_still_blocked(self):
        f = self._finding()
        del f["target"]["slow"]
        with mock.patch.object(response, "_never_block_ips", lambda: set()), \
                mock.patch.object(response, "_known_origins", lambda: {IP}):
            self.assertIsNone(response.protected_reason(f, {}))


# ── B106 ──────────────────────────────────────────────────────────────────────
def _http(code: int, body: str = "") -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://api.example/v1", code, "x", {}, io.BytesIO(body.encode()))


class HealthTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx.ai import health
        self.h = health
        self.cfg = {"providers": {"kimi": "kimi-k3.1-pro"}, "fallback_order": ["kimi"]}
        os.environ["ARX_KIMI_API_KEY"] = "x"
        self.addCleanup(os.environ.pop, "ARX_KIMI_API_KEY", None)

    def test_the_decoy_error_is_a_billing_problem(self):
        cls, code, text = self.h.classify(_http(429, '{"error":{"message":"Your account org-aaaaaaaaaaaaaaaa '
                                                        '<ak-zzzzzzzzzzzz> is suspended due to insufficient balance",'
                                                        '"type":"rate_limit_reached_error"}}'))
        self.assertEqual((cls, code), ("billing", 429))
        # el mensaje, no el JSON entero; sin el id de la organización ni el de la clave (lab de campo, f-u24)
        self.assertEqual(text, "Your account [id] <[id]> is suspended due to insufficient balance")
        self.assertEqual(self.h.classify(_http(400, '{"type":"error","error":{"type":"invalid_request_error",'
                                                    '"message":"Your credit balance is too low"}}'))[2],
                         "Your credit balance is too low")

    def test_a_retired_model_or_a_rejected_parameter_is_not_hidden_as_format(self):
        """Revisión de corrección: un 404 permanente (modelo retirado) o un 400 en los dos formatos dejaba la IA parada
        con el doctor en verde, exactamente el punto ciego de B106."""
        from arx.modules import doctor
        self.assertEqual(self.h.classify(_http(404, "model not found"))[0], "http")
        for i in range(self.h.FORMAT_STREAK - 1):
            self.h.note_error("kimi", "m", _http(400, "Unsupported parameter: response_format"), now=T0 + i)
        self.assertFalse(self.h.provider_state("kimi")["failing"])
        self.h.note_error("kimi", "m", _http(400, "Unsupported parameter: response_format"), now=T0 + 5)
        st = self.h.provider_state("kimi")
        self.assertEqual((st["failing"], st["class"], st["code"]), (True, "format", 400))
        self.assertIsNotNone(self.h.down(self.cfg))
        c = doctor.check_model({"cfg": self.cfg, "opts": {}})
        self.assertEqual(c["status"], "fail")
        self.assertIn("rechaza todas las peticiones", c["detail"])
        self.assertIn("--model", c["fix"])
        self.h.note_ok("kimi", "m", now=T0 + 10)
        self.assertFalse(self.h.provider_state("kimi")["failing"])
        self.h.note_error("kimi", "m", _http(400, "x"), now=T0 + 11)   # la racha empieza de cero tras una buena
        self.assertFalse(self.h.provider_state("kimi")["failing"])

    def test_since_is_the_first_failure_after_the_last_good_answer_whatever_the_class(self):
        self.h.note_error("kimi", "m", _http(429, "slow down"), now=T0)
        self.h.note_error("kimi", "m", _http(503), now=T0 + 300)
        self.h.note_error("kimi", "m", _http(429, "slow down"), now=T0 + 600)
        self.assertEqual(self.h.provider_state("kimi")["since"], T0)

    def test_the_classes(self):
        self.assertEqual(self.h.classify(_http(429, "slow down"))[0], "rate")
        self.assertEqual(self.h.classify(_http(401, "bad key"))[0], "key")
        self.assertEqual(self.h.classify(_http(402, ""))[0], "billing")
        self.assertEqual(self.h.classify(_http(400, "Your credit balance is too low"))[0], "billing")
        self.assertEqual(self.h.classify(_http(503, ""))[0], "server")
        self.assertEqual(self.h.classify(urllib.error.URLError("dns"))[0], "network")
        self.assertEqual(self.h.classify(TimeoutError())[0], "network")
        self.assertEqual(self.h.classify(ValueError("not json"))[0], "format")

    def test_a_rejected_request_format_is_not_a_provider_down(self):
        """El motor reintenta un 400/404/415/422 con otro formato: no es el proveedor el que falla, aunque el texto
        hable de «quota» o «payment» (revisión de seguridad)."""
        for code, body in ((400, "Unsupported parameter: tool_choice"), (400, "payment of the quota param is invalid"),
                           (422, "response_format unknown"), (415, "")):
            self.assertEqual(self.h.classify(_http(code, body))[0], "format", (code, body))
        self.h.note_error("kimi", "m", _http(400, "Unsupported parameter"), now=T0)
        self.assertFalse(self.h.provider_state("kimi")["failing"])

    def test_control_bytes_from_the_provider_never_reach_the_terminal_or_the_log(self):
        cls, _code, text = self.h.classify(_http(429, "\x1b[2J\x1b[31mPWNED\x07 insufficient balance"))
        self.assertEqual(cls, "billing")
        self.assertTrue(text.isprintable(), text)
        self.assertNotIn("\x1b", text)
        big = _http(503, "x" * 300000)
        self.assertLessEqual(len(self.h.classify(big)[2]), self.h.DETAIL_MAX)

    def test_a_secret_in_the_error_text_never_lands_on_disk(self):
        from arx import redact
        with mock.patch.object(redact, "known_secrets", lambda: ["sk-SECRET-123"]):
            self.h.note_error("kimi", "m", _http(401, "key sk-SECRET-123 rejected"), now=T0)
        self.assertNotIn("sk-SECRET-123", json.dumps(self.h.load()))

    def test_the_engine_records_what_the_provider_answered(self):
        from arx import engine
        os.environ["ARX_KIMI_API_KEY"] = "x"
        self.addCleanup(os.environ.pop, "ARX_KIMI_API_KEY", None)
        down = {"on": True}

        def post(url, headers, payload):
            if down["on"]:
                raise _http(429, "account suspended due to insufficient balance")
            return {"choices": [{"message": {"content": "ok"}}], "usage": {}}
        eng = engine.Engine(self.cfg, post=post)
        with self.assertRaises(engine.ProviderError):
            eng.ask([{"role": "user", "content": "hi"}])
        st = self.h.provider_state("kimi")
        self.assertTrue(st["failing"])
        self.assertEqual((st["class"], st["code"], st["fails"]), ("billing", 429, 1))
        self.assertIsNotNone(self.h.down(self.cfg))
        down["on"] = False
        eng.ask([{"role": "user", "content": "hi"}])
        st = self.h.provider_state("kimi")
        self.assertFalse(st["failing"])
        self.assertIsNone(self.h.down(self.cfg))

    def test_a_bad_answer_is_not_a_provider_down(self):
        self.h.note_error("kimi", "m", ValueError("not json"), now=T0)
        st = self.h.provider_state("kimi")
        self.assertFalse(st["failing"])
        self.assertEqual(st["bad_answers"], 1)
        self.assertIsNone(self.h.down(self.cfg))

    def test_transient_trouble_counts_from_the_third_time(self):
        self.h.note_error("kimi", "m", _http(503), now=T0)
        self.h.note_error("kimi", "m", _http(503), now=T0 + 60)
        self.assertIsNone(self.h.down(self.cfg))
        self.assertEqual(self.h.failing(self.cfg), [])   # ni el estado lo pinta todavía
        self.h.note_error("kimi", "m", _http(503), now=T0 + 120)
        d = self.h.down(self.cfg)
        self.assertIsNotNone(d)
        self.assertEqual(d["since_t"], T0)   # desde el primero de la racha
        self.assertEqual([p for p, _ in self.h.failing(self.cfg)], ["kimi"])

    def test_a_provider_without_a_key_does_not_hide_the_outage(self):
        cfg = {"providers": {"kimi": "m", "openai": "m"}, "fallback_order": ["kimi", "openai"]}
        self.h.note_error("kimi", "m", _http(402), now=T0)
        self.assertIsNotNone(self.h.down(cfg))   # openai no tiene clave: nunca se le llamará

    def test_the_guard_waits_ten_minutes_for_transient_trouble_and_not_for_billing(self):
        from arx.modules import guard
        for i in range(3):
            self.h.note_error("kimi", "m", _http(503), now=T0 + i * 60)
        with mock.patch.object(guard.notify, "channels", lambda cfg=None: []):
            self.assertIsNone(guard._ai_health_notices(self.cfg, now=T0 + 200))
            self.assertIsNotNone(guard._ai_health_notices(self.cfg, now=T0 + 601))

    def test_a_working_fallback_means_the_ai_is_not_down(self):
        cfg = {"providers": {"kimi": "m", "openai": "m"}, "fallback_order": ["kimi", "openai"]}
        os.environ["ARX_OPENAI_API_KEY"] = "y"
        self.addCleanup(os.environ.pop, "ARX_OPENAI_API_KEY", None)
        self.h.note_error("kimi", "m", _http(402), now=T0)
        self.assertIsNone(self.h.down(cfg))          # openai nunca se probó: no se afirma nada
        self.h.note_ok("openai", "m", now=T0)
        self.assertIsNone(self.h.down(cfg))
        self.assertEqual([p for p, _ in self.h.failing(cfg)], ["kimi"])

    def test_the_doctor_fails_the_model_check_with_a_suspended_account(self):
        from arx.modules import doctor
        self.h.note_error("kimi", "kimi-k3.1-pro", _http(429, "suspended due to insufficient balance"), now=T0)
        os.environ["ARX_KIMI_API_KEY"] = "x"
        self.addCleanup(os.environ.pop, "ARX_KIMI_API_KEY", None)
        c = doctor.check_model({"cfg": self.cfg, "opts": {}})
        self.assertEqual(c["status"], "fail")
        self.assertIn("cuenta suspendida o sin saldo", c["detail"])
        self.assertIn("ningún proveedor contesta", c["detail"])
        self.assertIn("arx ai key test kimi", c["fix"])

    def test_the_doctor_is_green_again_after_a_good_answer(self):
        from arx.modules import doctor
        os.environ["ARX_KIMI_API_KEY"] = "x"
        self.addCleanup(os.environ.pop, "ARX_KIMI_API_KEY", None)
        self.h.note_error("kimi", "m", _http(429, "insufficient balance"), now=T0)
        self.h.note_ok("kimi", "m", now=T0 + 10)
        self.assertEqual(doctor.check_model({"cfg": self.cfg, "opts": {}})["status"], "ok")

    def test_ai_status_shows_the_provider_and_the_fix(self):
        from arx.ai import cli as ai_cli
        self.h.note_error("kimi", "m", _http(429, "insufficient balance"), now=T0)
        out = io.StringIO()
        with redirect_stdout(out):
            ai_cli.status(self.cfg)
        self.assertIn("proveedor      ✗ kimi: cuenta suspendida o sin saldo", out.getvalue())
        self.assertIn("arreglo: recarga la cuenta de kimi", out.getvalue())

    def test_the_guard_says_it_once_and_says_when_it_is_back(self):
        from arx.modules import guard
        sent = []
        with mock.patch.object(guard.notify, "channels", lambda cfg=None: ["telegram"]), \
                mock.patch.object(guard.notify, "send", lambda text, cfg=None, **k: sent.append(text)):
            self.assertIsNone(guard._ai_health_notices(self.cfg, now=T0))        # nunca se probó: nada que decir
            self.h.note_error("kimi", "m", _http(429, "insufficient balance"), now=T0)
            first = guard._ai_health_notices(self.cfg, now=T0 + 1)
            self.assertIn("no tiene ningún proveedor que conteste", first)
            self.assertIn("recarga la cuenta de kimi", first)
            self.assertIsNone(guard._ai_health_notices(self.cfg, now=T0 + 3600))   # una vez
            self.h.note_ok("kimi", "m", now=T0 + 7200)
            back = guard._ai_health_notices(self.cfg, now=T0 + 7201)
            self.assertIn("vuelve a tener un proveedor", back)
            self.assertIsNone(guard._ai_health_notices(self.cfg, now=T0 + 7300))
        self.assertEqual(len(sent), 2)
        kinds = [json.loads(line).get("kind") for line in
                 (config.state_dir() / "incidents.jsonl").read_text().splitlines()]
        self.assertEqual([k for k in kinds if str(k).startswith("ai_provider")], ["ai_provider_down", "ai_provider_back"])

    def test_without_channels_the_record_is_still_written(self):
        from arx.modules import guard
        self.h.note_error("kimi", "m", _http(402), now=T0)
        with mock.patch.object(guard.notify, "channels", lambda cfg=None: []), \
                mock.patch.object(guard.notify, "send", side_effect=AssertionError("sin canal no se envía")):
            self.assertIsNotNone(guard._ai_health_notices(self.cfg, now=T0 + 1))
        text = (config.state_dir() / "incidents.jsonl").read_text()
        self.assertIn("ai_provider_down", text)
        self.assertNotIn('"kind": "incident"', text)   # un aviso propio: no cuenta como ataque en las métricas públicas


if __name__ == "__main__":
    unittest.main()


class AnthropicRequestTests(unittest.TestCase):
    """0.1.1.1: lo que cambia en la petición a Anthropic para los modelos actuales (Claude Opus 5.5 y familia)."""

    def test_effort_travels_in_output_config(self):
        from arx.engine import _build
        _, _, payload = _build("anthropic", "k", "claude-opus-5-5", "sys", [{"role": "user", "content": "hi"}], 16000,
                               {}, role="triage")
        self.assertEqual(payload["output_config"], {"effort": "low"})
        _, _, payload = _build("anthropic", "k", "claude-opus-5-5", None, [{"role": "user", "content": "hi"}], 16000,
                               {}, role="critical")
        self.assertEqual(payload["output_config"], {"effort": "max"})
        self.assertNotIn("reasoning_effort", payload)

    def test_the_result_tool_is_asked_for_not_forced(self):
        from arx.engine import _build_json
        schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
        _, _, payload = _build_json("anthropic", "k", "claude-opus-5-5", None, [{"role": "user", "content": "judge"}],
                                    16000, {}, schema, "verdicts")
        self.assertEqual(payload["tool_choice"], {"type": "auto", "disable_parallel_tool_use": True})
        self.assertEqual(payload["tools"][0]["name"], "verdicts")
        self.assertIn("Use the verdicts tool to report the result.", payload["messages"][-1]["content"])

    def test_effort_only_goes_to_models_that_take_it(self):
        from arx.engine import _build, reasoning_for
        self.assertIsNone(reasoning_for("anthropic", "claude-sonnet-4-5", "critical", {}))
        self.assertIsNone(reasoning_for("anthropic", "claude-haiku-4-5", "triage", {}))
        self.assertEqual(reasoning_for("anthropic", "claude-opus-4-6", "critical", {}), "max")
        self.assertEqual(reasoning_for("anthropic", "claude-opus-4-6", "x", {"ai": {"reasoning": {"x": "xhigh"}}}), "high")
        self.assertEqual(reasoning_for("anthropic", "claude-opus-5-5", "x", {"ai": {"reasoning": {"x": "xhigh"}}}), "xhigh")
        _, _, payload = _build("anthropic", "k", "claude-sonnet-4-5", None, [{"role": "user", "content": "hi"}], 16000,
                               {}, role="critical")
        self.assertNotIn("output_config", payload)

    def test_kimi_and_openai_are_untouched(self):
        from arx.engine import _build, _build_json
        _, _, payload = _build("kimi", "k", "kimi-k3.1-pro", None, [{"role": "user", "content": "hi"}], 16000, {},
                               role="triage")
        self.assertEqual(payload["reasoning_effort"], "low")
        self.assertNotIn("output_config", payload)
        _, _, payload = _build_json("openai", "k", "gpt-5", None, [{"role": "user", "content": "hi"}], 16000, {},
                                    {"type": "object", "properties": {}}, "r")
        self.assertEqual(payload["response_format"]["type"], "json_schema")
