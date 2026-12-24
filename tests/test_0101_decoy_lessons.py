"""rc8 · lo que enseñó un servidor de pruebas el 2026-12-10 (validación antes de etiquetar):
· quien vuelve tras caducar su bloqueo se bloquea otra vez y más tiempo (antes: Tier 2 pendiente y sin bloqueo);
· una red que ataca desde varias direcciones se bloquea entera;
· el corte del C2 que puso rc6 (7 días) pasa a sin plazo al actualizar;
· una cuenta de sistema con shell y contraseña es una puerta: se cierra su contraseña;
· la fuerza bruta desde el propio servidor se atribuye al proceso, y la contraseña adivinada así es inequívoca;
· al instalar o actualizar, la historia de accesos pasa por la misma regla que en vivo (la cuenta `backup`);
· un mismo acto de auditd sobre un fichero es un aviso, no seis.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import intrusion, response, sensors  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.calls, self.scripts = [], []
        self.present = False   # ¿el elemento que se pregunta con `nft get` ya está en el kernel?

        class R:
            returncode, stderr, stdout = 0, "", ""

        class Absent(R):
            returncode = 1

        def fake_run(argv, **kw):
            self.calls.append(list(argv))
            if list(argv[:2]) == ["nft", "-f"]:
                self.scripts.append(kw.get("input") or "")
            if list(argv[:3]) == ["nft", "get", "element"] and not self.present:
                return Absent()
            return R()
        self.patch(response.subprocess, "run", fake_run)
        self.patch(response, "_is_linux_root", lambda: True)
        self.patch(response, "_nft_available", lambda: True)
        self.patch(response, "_nft_setup", lambda: True)
        self.patch(response, "_never_block_ips", lambda: set())

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def nft_adds(self):
        return [" ".join(c) for c in self.calls if c[:3] == ["nft", "add", "element"]]


def brute(ip, fails=8, user="root"):
    return {"sev": "high", "kind": "auth_bruteforce", "target": {"ip": ip, "user": user},
            "detail": f"{fails} fallos de autenticación desde {ip} (usuario más probado: {user})",
            "fp_key": f"auth_bruteforce|{fails} fallos de autenticación desde {ip} (usuario más probado: {user})"}


class RepeatOffenders(Isolated):
    def test_the_ttl_grows_with_each_block_and_has_a_ceiling(self):
        now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        ip = "176.53.159.197"
        seen = []
        for _ in range(6):
            seen.append(response.repeat_ttl(ip, now))
            response._strike(ip, now)
        self.assertEqual(seen, [60, 360, 1440, 10080, 10080, 10080])

    def test_after_thirty_days_it_starts_again(self):
        now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        response._strike("203.0.113.5", now)
        self.assertEqual(response.repeat_ttl("203.0.113.5", now + timedelta(days=31)), 60)

    def test_coming_back_after_the_block_expired_blocks_again_longer_not_pending(self):
        """Señuelo: 176.53.159.198 volvía cada 2 h y quedaba «REAPARECIÓ tras expirar el bloqueo» sin bloqueo."""
        now = datetime.now(timezone.utc)   # el plazo del bloqueo se registra con la hora de verdad
        f = brute("176.53.159.198")
        first = response.handle(f, enforce=True, cfg={}, now=now)
        self.assertTrue(first.get("revert"))
        self.assertIn("timeout 61m", self.nft_adds()[-1])   # 60 min de Arx + 1 del kernel (B104)
        # caduca: el registro del hallazgo queda marcado
        later = now + timedelta(minutes=61)
        response.expire_blocks(later)
        again = response.handle(f, enforce=True, cfg={}, now=later)
        self.assertTrue(again.get("revert"), again.get("status"))
        self.assertNotIn("pending_id", again)
        self.assertIn("timeout 361m", self.nft_adds()[-1])
        self.assertEqual(response.list_pending(), [])

    def test_the_same_ip_with_another_count_is_also_a_repeat(self):
        """La huella de la fuerza bruta cambia con el número de fallos: se cuenta por IP."""
        now = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)
        response.handle(brute("176.53.159.197", 8), enforce=True, cfg={}, now=now)
        later = now + timedelta(hours=2)
        response.expire_blocks(later)
        out = response.handle(brute("176.53.159.197", 13), enforce=True, cfg={}, now=later)
        self.assertEqual(out.get("repeat_ttl_min"), 360)
        self.assertIn("timeout 361m", self.nft_adds()[-1])

    def test_observe_only_still_waits_for_a_person(self):
        now = datetime.now(timezone.utc)
        f = brute("198.51.100.20")
        response.handle(f, enforce=True, cfg={}, now=now)
        later = now + timedelta(minutes=61)
        response.expire_blocks(later)
        out = response.handle(f, enforce=False, cfg={}, now=later)
        self.assertFalse(out.get("revert"))


class WholeNetworks(Isolated):
    def test_three_addresses_of_one_network_in_a_day_block_the_network(self):
        now = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)
        for i, ip in enumerate(("77.239.124.75", "77.239.124.77", "77.239.124.217")):
            out = response.handle(brute(ip), enforce=True, cfg={}, now=now + timedelta(minutes=i))
        self.assertIn("77.239.124.0/24", out["status"])
        net = [c for c in self.nft_adds() if "block_net4" in c]
        self.assertEqual(len(net), 1, self.nft_adds())
        self.assertIn("77.239.124.0/24 timeout 1441m", net[0])
        blk = [b for b in response._load_blocks() if (b.get("revert") or {}).get("tool") == "nft_net"]
        self.assertEqual(blk[0]["revert"], {"tool": "nft_net", "net": "77.239.124.0/24"})
        # y se levanta con su reversión validada
        self.assertEqual(response._revert_argv(blk[0]["revert"])[-1], "{ 77.239.124.0/24 }")

    def test_two_addresses_are_not_a_network(self):
        now = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)
        for ip in ("176.53.159.197", "176.53.159.198"):
            response.handle(brute(ip), enforce=True, cfg={}, now=now)
        self.assertFalse([c for c in self.nft_adds() if "block_net" in c])

    def test_never_a_network_someone_known_logged_in_from(self):
        self.patch(response, "_legit_origins", lambda: {"77.239.124.10"})   # Y2: lo legítimo de ahora
        now = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)
        for ip in ("77.239.124.75", "77.239.124.77", "77.239.124.217"):
            out = response.handle(brute(ip), enforce=True, cfg={}, now=now)
        self.assertFalse([c for c in self.nft_adds() if "block_net" in c])
        self.assertIn("no se bloquea entera", out["status"])

    def test_never_a_private_network(self):
        self.assertIsNone(response._net_key("10.0.0.15"))
        self.assertIsNone(response._net_key("192.168.1.9"))
        self.assertEqual(response._net_key("2001:db8::1"), None)   # documentación: no es pública
        self.assertEqual(response._net_key("2a01:4f8:1:2::9"), "2a01:4f8:1:2::/64")

    def test_a_revert_wider_than_a_slash_16_is_refused(self):
        self.assertIsNone(response._revert_argv({"tool": "nft_net", "net": "10.0.0.0/8"}))
        self.assertIsNone(response._revert_argv({"tool": "nft_net", "net": "1.2.3.4/24"}))   # no es un prefijo exacto


class UpgradeFromRc6(Isolated):
    def setUp(self):
        super().setUp()
        response._upgraded[0] = False
        self.addCleanup(lambda: response._upgraded.__setitem__(0, False))

    def test_the_c2_cut_for_seven_days_becomes_indefinite_waiting_for_you(self):
        now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        self.present = True
        response._save_blocks([
            {"fp": "a", "kind": "c2_contact", "detail": "C2 de la intrusión en test: 195.24.237.240:80",
             "revert": {"tool": "nft_c2", "ip": "195.24.237.240", "port": 80},
             "applied_at": "2026-12-10T00:29:27+00:00", "expires_at": "2026-12-17T00:29:27+00:00"}])
        out = response.upgrade_blocks(now)
        self.assertEqual(out["c2"], 1)
        b = response._load_blocks()[0]
        self.assertEqual((b["decision"], b["expires_at"], b["group"]), ("pending", None, "intrusion:test"))
        self.assertIsNotNone(b.get("native_until"))
        # 0.1.2, 03-H5: el elemento de 7 días (ya en el kernel) pasa al plazo largo que Arx renueva, en UNA
        # transacción (añadir, quitar, volver a poner): sin plazo para Arx, nunca sin timeout en el kernel
        self.assertEqual(self.scripts[-1], "add element inet arx c2_out4 { 195.24.237.240 . 80 }\n"
                                           "delete element inet arx c2_out4 { 195.24.237.240 . 80 }\n"
                                           f"add element inet arx c2_out4 {{ 195.24.237.240 . 80 timeout "
                                           f"{response.LONG_NATIVE_MIN}m }}\n")
        self.assertEqual(response.upgrade_blocks(now), {"c2": 0, "origins": 0, "pending": 0})   # una vez

    def test_the_origin_of_a_still_locked_account_too(self):
        now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        response._save_blocks([
            {"fp": "l", "kind": "login_users", "revert": {"tool": "usermod", "user": "test", "uid": 1013},
             "expires_at": None},
            {"fp": "o", "kind": "auth_bruteforce", "origin_of": "test", "detail": "origen",
             "revert": {"tool": "nft_ip", "ip": "77.239.124.217"}, "expires_at": "2026-12-10T13:00:00+00:00"}])
        self.assertEqual(response.upgrade_blocks(now)["origins"], 1)
        self.assertEqual(response._load_blocks()[1]["decision"], "pending")

    def test_pending_network_origins_are_retired(self):
        config.write_json(response._pending_path(), [
            {"id": "e6b35c", "kind": "auth_bruteforce", "detail": "9 fallos desde 176.53.159.198"},
            {"id": "a476da", "kind": "login_users", "detail": "nuevo en login_users: backup@77.239.124.220"}])
        out = response.upgrade_blocks(datetime(2026, 12, 10, 12, tzinfo=timezone.utc))
        self.assertEqual(out["pending"], 1)
        self.assertEqual([p["id"] for p in response.list_pending()], ["a476da"])


class SystemAccountsWithAShell(Isolated):
    def setUp(self):
        super().setUp()
        self.patch(response, "_shadow_state", lambda u: (False, ""))
        self.patch(response, "_leaves_no_admin", lambda u: False)
        self.patch(runcmd, "tool", lambda c: f"/usr/sbin/{c}")
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".ssh"))

    def pw(self, uid, shell):
        p = mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_name=u, pw_uid=uid, pw_shell=shell,
                                                                       pw_dir=self.home))
        p.start()
        self.addCleanup(p.stop)

    def usermods(self):
        return [c for c in self.calls if c and c[0] == "usermod"]

    def test_backup_with_bash_and_a_password_gets_its_password_locked_and_keeps_its_cron(self):
        self.pw(34, "/bin/bash")
        ok, msg = response._lock_account("backup", {"kind": "login_users", "detail": "x"})
        self.assertTrue(ok, msg)
        self.assertEqual(self.usermods(), [["usermod", "-L", "backup"]])
        self.assertIn("tareas programadas siguen", msg)

    def test_with_ssh_keys_the_account_is_closed_too(self):
        self.pw(34, "/bin/bash")
        with open(os.path.join(self.home, ".ssh", "authorized_keys"), "w") as f:
            f.write("ssh-ed25519 AAAA x\n")
        ok, _msg = response._lock_account("backup", {"kind": "login_users", "detail": "x"})
        self.assertTrue(ok)
        self.assertEqual(self.usermods(), [["usermod", "-L", "-e", "1", "backup"]])

    def test_without_a_login_shell_it_is_never_locked(self):
        self.pw(33, "/usr/sbin/nologin")
        ok, msg = response._lock_account("www-data", {"kind": "login_users", "detail": "x"})
        self.assertFalse(ok)
        self.assertIn("sistema", msg)
        self.assertEqual(self.usermods(), [])

    def test_intrusion_sees_it_as_a_door(self):
        self.pw(34, "/bin/bash")
        from arx.modules import doors   # rc4 (puertas): la misma verdad que la guarda, leída al revés
        self.patch(doors, "can_get_in", lambda u, origins=None: True)
        self.assertTrue(intrusion._can_log_in("backup"))
        self.patch(doors, "can_get_in", lambda u, origins=None: False)   # contraseña bloqueada y sin llaves: no es puerta
        self.assertFalse(intrusion._can_log_in("backup"))


@_fakeproc.isolated
class GuessedFromInside(Isolated):
    def test_success_after_a_burst_by_password_is_a_guessed_password(self):
        w = {"fails": 40, "users": {"backup": 5, "root": 35}}
        self.patch(sensors, "_own_addresses", lambda: {"10.0.0.15", "127.0.0.1"})
        self.patch(sensors, "local_ssh_proxies", lambda: [])
        f = sensors._ssh_guessed("backup", "10.0.0.15", w)
        self.assertEqual((f["kind"], f["sev"]), ("credential_guessed", "crit"))
        self.assertTrue(f["target"]["internal"])
        sig = {"kind": "credential_guessed", "cls": intrusion.ACCESS, "sev": 4, "internal": True}
        self.assertTrue(intrusion._unambiguous(sig))
        self.assertFalse(intrusion._unambiguous({**sig, "internal": False}))   # desde fuera: un humano que se equivoca

    def test_the_internal_burst_points_at_the_process_not_at_our_own_ip(self):
        self.patch(sensors, "self_ssh_clients", lambda: {4242: {49116}, 4243: {49128}})
        self.patch(sensors, "_listens", lambda pid: False)
        self.patch(sensors, "_known_services", lambda: set())
        self.patch(response, "_is_own_process", lambda p: False)
        self.patch(sensors.os, "readlink", lambda p: "/var/tmp/.update-logs/Update")
        self.patch(sensors, "_tool_context", lambda pid, tool, svc: {**tool, "context": "session", "user": "test",
                                                                      "who": "sesión de test"})
        out = sensors.internal_bruteforce("10.0.0.15", {"fails": 45, "conns": {"49116": "try", "49128": "pre"}},
                                          "root")
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertEqual((f["kind"], f["sev"], f["target"]["category"]), ("attack_tool", "crit", "brute"))
        self.assertEqual(f["target"]["pids"], [4242, 4243])
        self.assertEqual(f["target"]["user"], "test")
        self.assertTrue(f["target"]["unambiguous"])
        self.assertIsNone(response.protected_reason(f, {}))   # no es una IP: el proceso sí se para

    def test_without_the_process_it_is_still_critical(self):
        self.patch(sensors, "self_ssh_clients", lambda: {})
        self.patch(sensors, "local_ssh_proxies", lambda: [])
        out = sensors.internal_bruteforce("10.0.0.15", {"fails": 45}, "root")
        self.assertEqual((out[0]["kind"], out[0]["sev"]), ("auth_bruteforce", "crit"))
        self.assertTrue(out[0]["target"]["internal"])


class GuessedLive(Isolated):
    """sshd escribe cada fallo tras su retardo: en plena ráfaga, el acceso bueno sale ANTES que fallos anteriores."""
    def setUp(self):
        super().setUp()
        self.batches = []
        self.patch(sensors, "_journal_sshd_lines", lambda: self.batches.pop(0) if self.batches else [])
        self.patch(sensors, "AUTH_LOGS", ())
        self.patch(sensors, "_own_addresses", lambda: {"10.0.0.15", "127.0.0.1"})
        self.patch(sensors, "internal_bruteforce", lambda ip, e, user: [])
        self.patch(sensors, "local_ssh_proxies", lambda: [])

    def guessed(self, out):
        return [f for f in out if f["kind"] == "credential_guessed"]

    def test_failures_written_after_the_success_count(self):
        fail = "Failed password for {u} from 10.0.0.15 port {p} ssh2"
        self.batches = [[fail.format(u="root", p=4000 + i) for i in range(3)] +
                        ["Accepted password for labbk from 10.0.0.15 port 5000 ssh2"] +
                        [fail.format(u="labbk", p=4100 + i) for i in range(3)]]
        g = self.guessed(sensors.read_auth_log(now=1000.0))
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["target"]["user"], "labbk")
        self.assertTrue(g[0]["target"]["internal"])

    def test_or_in_the_next_read(self):
        fail = "Failed password for {u} from 203.0.113.7 port {p} ssh2"
        self.batches = [[fail.format(u="root", p=4000 + i) for i in range(2)] +
                        ["Accepted password for ana from 203.0.113.7 port 5000 ssh2"],
                        [fail.format(u="ana", p=4100 + i) for i in range(4)]]
        self.assertEqual(self.guessed(sensors.read_auth_log(now=1000.0)), [])
        g = self.guessed(sensors.read_auth_log(now=1004.0))
        self.assertEqual([f["target"]["user"] for f in g], ["ana"])
        self.assertNotIn("internal", g[0]["target"])
        self.assertEqual(self.guessed(sensors.read_auth_log(now=1008.0)), [])   # una vez

    def test_a_key_is_never_guessed_and_late_typos_are_not_a_guess(self):
        fail = "Failed password for {u} from 203.0.113.8 port {p} ssh2"
        self.batches = [[fail.format(u="root", p=4000 + i) for i in range(6)] +
                        ["Accepted publickey for ana from 203.0.113.8 port 5000 ssh2: ED25519 "
                         "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"],
                        ["Accepted password for bob from 203.0.113.9 port 5001 ssh2"],
                        [fail.format(u="bob", p=4200 + i).replace(".8", ".9") for i in range(6)]]
        self.assertEqual(self.guessed(sensors.read_auth_log(now=1000.0)), [])
        self.assertEqual(self.guessed(sensors.read_auth_log(now=1001.0)), [])
        self.assertEqual(self.guessed(sensors.read_auth_log(now=1100.0)), [])   # 99 s después: otra cosa


def ts(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc).timestamp()


# Lo que dejó el bot en el journal del señuelo (horas en UTC), reducido
DECOY = (
    [(ts("2026-12-08T01:05:00") + i * 20, "sshd", f"Failed password for root from 77.239.124.217 port {40000 + i} ssh2")
     for i in range(6)] +
    [(ts("2026-12-08T01:11:07"), "sshd", "Accepted password for test from 77.239.124.217 port 55042 ssh2")] +
    [(ts("2026-12-08T01:13:00") + i, "sshd", f"Failed password for root from 10.0.0.15 port {49116 + i} ssh2")
     for i in range(40)] +
    [(ts("2026-12-08T01:14:05"), "sshd", "Accepted password for backup from 10.0.0.15 port 56064 ssh2"),
     (ts("2026-12-08T13:07:04"), "sshd", "Accepted password for backup from 77.239.124.220 port 54656 ssh2"),
     (ts("2026-12-08T13:09:24"), "sudo",
      "  backup : user NOT in sudoers ; PWD=/var/tmp ; USER=root ; COMMAND=/var/tmp/KTdZQwaa"),
     (ts("2026-12-08T13:09:26"), "su", "FAILED SU (to root) backup on none"),
     (ts("2026-12-08T09:00:00"), "sshd", "Accepted publickey for administrador from 38.252.236.10 port 1 ssh2: "
                                        "ED25519 SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"),
     (ts("2026-12-08T10:00:00"), "sshd", "Accepted password for ana from 190.90.18.4 port 2 ssh2"),
     (ts("2026-12-08T10:01:00"), "sudo", "  ana : user NOT in sudoers ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/apt")]
)


class History(Isolated):
    def setUp(self):
        super().setUp()
        privs = {"test": "user", "backup": "service", "ana": "user", "administrador": "admin"}
        self.patch(intrusion, "privilege", lambda u: privs.get(u, "unknown"))
        self.patch(sensors, "_own_addresses", lambda: {"10.0.0.15", "127.0.0.1", "::1"})

    def test_the_journal_tells_the_backup_story(self):
        actors = intrusion.history_signals(DECOY, set(), {"10.0.0.15", "127.0.0.1"})
        backup = actors["backup"]
        kinds = sorted((s["kind"], s["sev"], bool(s.get("internal"))) for s in backup["signals"])
        self.assertIn(("credential_guessed", 4, True), kinds)   # adivinada desde dentro
        self.assertIn(("local_auth_failure", 4, False), kinds)  # sudo de un programa de /var/tmp
        self.assertEqual(backup["ips"], ["10.0.0.15", "77.239.124.220"])
        self.assertNotIn("administrador", actors)               # con llave no es señal
        ana = actors["ana"]
        self.assertEqual(max(s["sev"] for s in ana["signals"] if s["cls"] == intrusion.PRIVESC), 2)   # un despiste

    def test_backup_is_confirmed_ana_is_not(self):
        self.patch(intrusion, "_locked_accounts", lambda: {"test"})
        hits = intrusion.history_intrusions(events=DECOY, d={"actors": {}, "contained": []})
        self.assertIn("backup", hits)
        self.assertNotIn("ana", hits)
        self.assertNotIn("test", hits)   # ya estaba bloqueada

    def test_a_sibling_from_the_same_network_with_a_guessed_password_is_contained_too(self):
        burst = [(ts("2026-12-08T13:59:00") + i, "sshd", f"Failed password for maria from 77.239.124.99 port {i} ssh2")
                 for i in range(6)]
        events = DECOY[:7] + burst + [(ts("2026-12-08T14:00:00"), "sshd",
                                       "Accepted password for maria from 77.239.124.99 port 3 ssh2"),
                                      (ts("2026-12-08T15:00:00"), "sshd",
                                       "Accepted password for carol from 77.239.124.50 port 4 ssh2")]
        self.patch(intrusion, "_locked_accounts", lambda: {"test"})
        privs = {"test": "user", "maria": "user", "carol": "user"}
        self.patch(intrusion, "privilege", lambda u: privs.get(u, "unknown"))
        hits = intrusion.history_intrusions(events=events, d={"actors": {}, "contained": []})
        self.assertEqual(hits["maria"]["sibling_of"], "test")
        self.assertNotIn("carol", hits)   # la misma /24 con una contraseña sin ráfaga: un operador móvil, una oficina

    def test_retro_hunt_contains_once_per_version(self):
        self.patch(intrusion, "_locked_accounts", lambda: {"test"})
        done = []
        self.patch(intrusion, "contain", lambda user, actor, cfg, enforce: done.append(user) or
                   {"user": user, "summary": user, "enforce": enforce})
        self.patch(intrusion, "announce", lambda reports, cfg: None)
        reps = intrusion.retro_hunt({}, True, events=DECOY)
        self.assertEqual([r["user"] for r in reps], ["backup"])
        self.assertTrue(reps[0]["retro"])
        self.assertEqual(intrusion.retro_hunt({}, True, events=DECOY), [])   # misma versión: no otra vez
        self.assertEqual(done, ["backup"])
        st = config.read_json(intrusion._retro_path(), {})
        self.assertEqual(st["contained"], ["backup"])


class SiblingsLive(unittest.TestCase):
    def test_same_ip_or_same_public_network(self):
        with mock.patch.object(intrusion, "privilege", lambda u: "user"):
            d = {"actors": {
                "backup": {"signals": [{"cls": intrusion.ACCESS, "sev": 4, "kind": "credential_guessed", "finding": {
                    "target": {"user": "backup@77.239.124.220"}}}]},
                "carol": {"signals": [{"cls": intrusion.ACCESS, "sev": 3, "kind": "login_users", "finding": {
                    "target": {"user": "carol@77.239.124.50"}}}]},
                "same": {"signals": [{"cls": intrusion.ACCESS, "sev": 3, "kind": "login_users", "finding": {
                    "target": {"user": "same@77.239.124.217"}}}]},
                "lan": {"signals": [{"cls": intrusion.ACCESS, "sev": 3, "finding": {
                    "target": {"user": "lan@10.20.0.9"}}}]},
                "weak": {"signals": [{"cls": intrusion.ACCESS, "sev": 1, "finding": {
                    "target": {"user": "weak@77.239.124.5"}}}]}}}
            self.assertEqual(intrusion.siblings("test", {"ips": ["77.239.124.217"]}, d), ["backup", "same"])
            self.assertEqual(intrusion.siblings("test", {"ips": ["10.20.0.8"]}, d), [])   # una red privada no es «la misma»


class ReviewFixes(Isolated):
    """/code-review high de rc8."""

    def test_the_gate_stops_nobody_in_observe_only(self):
        from arx.modules import gate
        g = gate.Gate.__new__(gate.Gate)
        g.cfg, g.counts = {"observe_only": True}, __import__("collections").Counter()
        with mock.patch.object(gate, "_sigstop", side_effect=AssertionError("parado en observación")):
            self.assertFalse(g._halt(1234))
        self.assertEqual(g.counts["observed_only"], 1)
        g.cfg = {}
        with mock.patch.object(gate, "_sigstop", return_value=True) as stop:
            self.assertTrue(g._halt(1234))
            stop.assert_called_once_with(1234, None)   # 0.1.2 (03-H15): con el nacimiento, si se conoce

    def test_indefinite_c2_blocks_are_in_force_for_indicators_and_metrics(self):
        response._save_blocks([{"fp": "c", "kind": "c2_contact", "decision": "pending", "expires_at": None,
                                "revert": {"tool": "nft_c2", "ip": "195.24.237.240", "port": 80}},
                               {"fp": "l", "revert": {"tool": "usermod", "user": "x", "uid": 1001}}])
        self.assertEqual([b["fp"] for b in response.blocks_in_force()], ["c"])
        self.assertEqual(response.active_blocks(), [])   # `arx unblock` no los levanta: van por `arx blocks`

    def test_an_existing_element_is_replaced_so_its_timeout_changes(self):
        self.present = True                                       # fake: `nft get` dice que ya estaba
        r = response._nft_put("block_ipv4", "203.0.113.9", None)
        self.assertEqual(r.returncode, 0)
        verbs = [c[1] for c in self.calls]
        # 0.1.2: en una sola transacción, sin el instante en que el elemento no estaba
        self.assertEqual(verbs, ["get", "-f"])
        self.assertTrue(self.scripts[-1].endswith(
            f"add element inet arx block_ipv4 {{ 203.0.113.9 timeout {response.LONG_NATIVE_MIN}m }}\n"))

    def test_a_block_is_never_shortened(self):
        response._save_blocks([{"fp": "o", "origin_of": "test", "decision": "pending", "expires_at": None,
                                "revert": {"tool": "nft_ip", "ip": "77.239.124.217"}}])
        status, revert = response._execute_tier1(brute("77.239.124.217"), {}, ttl_min=60)
        self.assertTrue(revert and revert.get("existing"))
        self.assertIn("sin plazo", status)
        self.assertFalse(self.nft_adds())

    def test_an_expired_block_keeps_the_element_another_block_needs(self):
        now = datetime.now(timezone.utc)
        rv = {"tool": "nft_ip", "ip": "176.53.159.197"}
        response._save_blocks([
            {"fp": "a", "revert": rv, "expires_at": (now - timedelta(minutes=1)).isoformat()},
            {"fp": "b", "revert": rv, "expires_at": (now + timedelta(hours=6)).isoformat()}])
        gone = response.expire_blocks(now)
        self.assertEqual([b["fp"] for b in gone], ["a"])
        self.assertFalse([c for c in self.calls if c[:3] == ["nft", "delete", "element"]])

    def test_unlocking_keeps_an_origin_someone_made_permanent(self):
        response._save_blocks([
            {"fp": "l", "revert": {"tool": "usermod", "user": "alice", "uid": 1001, "was_locked": False,
                                   "expire": ""}, "expires_at": None},
            {"fp": "p", "origin_of": "alice", "decision": "permanent", "expires_at": None,
             "revert": {"tool": "nft_ip", "ip": "198.51.100.7"}},
            {"fp": "q", "origin_of": "alice", "decision": "pending", "expires_at": None,
             "revert": {"tool": "nft_ip", "ip": "198.51.100.8"}}])
        with mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_name=u, pw_uid=1001)):
            response.unlock_account("alice")
        self.assertEqual([b["fp"] for b in response._load_blocks()], ["p"])

    def test_a_failed_relock_keeps_the_state_unlock_restores(self):
        response._save_blocks([{"fp": "l", "revert": {"tool": "usermod", "user": "bob", "uid": 1002,
                                                      "was_locked": False, "expire": ""}, "expires_at": None}])
        self.patch(response, "_shadow_state", lambda u: (False, ""))   # alguien la abrió
        self.patch(response, "_leaves_no_admin", lambda u: False)
        self.patch(runcmd, "tool", lambda c: f"/usr/sbin/{c}")

        class Fail:
            returncode, stderr, stdout = 1, "shadow busy", ""
        self.patch(response.subprocess, "run", lambda argv, **kw: Fail())
        with mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_name=u, pw_uid=1002, pw_shell="/bin/bash",
                                                                        pw_dir="/nonexistent")):
            ok, _ = response._lock_account("bob", {"kind": "login_users", "detail": "x"})
        self.assertFalse(ok)
        self.assertEqual(response._load_blocks()[0]["fp"], "l")

    def test_a_repeat_that_cannot_be_blocked_goes_back_to_a_person(self):
        now = datetime.now(timezone.utc)
        f = brute("176.53.159.198")
        response.handle(f, enforce=True, cfg={}, now=now)
        later = now + timedelta(minutes=61)
        response.expire_blocks(later)
        self.patch(response, "_nft_setup", lambda: False)   # sin tabla de Arx
        out = response.handle(f, enforce=True, cfg={}, now=later)
        self.assertEqual(out["tier"], 2)
        self.assertTrue(out.get("pending_id"))

    def test_retro_hunt_runs_again_when_protection_is_turned_on(self):
        self.patch(intrusion, "history_intrusions", lambda events=None, days=14, d=None: {})
        self.patch(intrusion, "announce", lambda reports, cfg: None)
        intrusion.retro_hunt({}, False, events=[])
        st = config.read_json(intrusion._retro_path(), {})
        self.assertFalse(st["enforce"])
        calls = []
        self.patch(intrusion, "history_intrusions", lambda events=None, days=14, d=None: calls.append(1) or {})
        intrusion.retro_hunt({}, True, events=[])
        self.assertEqual(calls, [1])
        intrusion.retro_hunt({}, True, events=[])
        self.assertEqual(calls, [1])

    def test_the_bait_is_owned_through_its_descriptor_never_its_path(self):
        from arx.modules import ransomcanary
        with mock.patch.object(ransomcanary.os, "chown", side_effect=AssertionError("chown por ruta")):
            src = open(ransomcanary.__file__).read()
        self.assertNotIn("os.chown(path", src)
        self.assertIn("os.fchown(f.fileno()", src)


@_fakeproc.isolated
class SecurityReviewFixes(Isolated):
    """/security-review de rc8: nadie sin privilegios hace que Arx bloquee a otro."""

    def test_the_history_only_trusts_lines_from_the_real_binaries(self):
        import json as _json
        lines = [
            {"__REALTIME_TIMESTAMP": "1796700000000000", "_COMM": "sshd", "_EXE": "/tmp/sshd",
             "MESSAGE": "Accepted password for bob from 127.0.0.1 port 1 ssh2"},
            {"__REALTIME_TIMESTAMP": "1796700001000000", "_COMM": "sshd", "MESSAGE": "Failed password for x"},
            {"__REALTIME_TIMESTAMP": "1796700002000000", "_COMM": "sshd-session", "_EXE": "/usr/sbin/sshd-session",
             "MESSAGE": "Accepted password for ana from 203.0.113.4 port 2 ssh2"},
            {"__REALTIME_TIMESTAMP": "1796700003000000", "_COMM": "sudo", "_EXE": "/tmp/sudo",
             "MESSAGE": "  bob : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/tmp/x"},
            {"__REALTIME_TIMESTAMP": "1796700004000000", "_COMM": "sudo", "_EXE": "/usr/bin/sudo",
             "MESSAGE": "  ana : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/tmp/x"}]

        class R:
            returncode, stderr = 0, ""
            stdout = "\n".join(_json.dumps(x) for x in lines)
        self.patch(sensors, "sshd_exes_filter", lambda: ["/usr/sbin/sshd", "/usr/sbin/sshd-session"])
        with mock.patch("subprocess.run", lambda *a, **k: R()):
            got = intrusion._journal_history(14)
        self.assertEqual([(w, m.split()[3] if w == "sshd" else m.split()[0]) for _t, w, m in got],
                         [("sshd", "ana"), ("sudo", "ana")])

    def test_without_knowing_sshds_binary_the_ssh_history_is_not_judged(self):
        class R:
            returncode, stderr = 0, ""
            stdout = '{"__REALTIME_TIMESTAMP": "1", "_COMM": "sshd", "_EXE": "/usr/sbin/sshd", "MESSAGE": "x"}'
        self.patch(sensors, "sshd_exes_filter", lambda: None)
        with mock.patch("subprocess.run", lambda *a, **k: R()):
            self.assertEqual(intrusion._journal_history(14), [])

    def test_an_admin_is_never_contained_as_a_sibling(self):
        d = {"actors": {"carol": {"signals": [{"cls": intrusion.ACCESS, "sev": 4, "kind": "credential_guessed",
                                               "finding": {"target": {"user": "carol@77.239.124.217"}}}]}}}
        with mock.patch.object(intrusion, "privilege", lambda u: "admin"):
            self.assertEqual(intrusion.siblings("test", {"ips": ["77.239.124.217"]}, d), [])

    def test_only_the_process_holding_a_failed_connection_is_blamed(self):
        """bob tiene un túnel SSH a localhost (puerto 50000) y alice manda contraseñas falsas: bob no es culpable."""
        self.patch(sensors, "self_ssh_clients", lambda: {5000: {50000}, 6000: {41000}})
        self.patch(sensors, "_listens", lambda pid: False)
        self.patch(sensors, "_known_services", lambda: set())
        self.patch(sensors, "local_ssh_proxies", lambda: [])
        self.patch(response, "_is_own_process", lambda p: False)
        self.patch(sensors.os, "readlink", lambda p: "/usr/bin/ssh")
        seen = []
        self.patch(sensors, "_tool_context", lambda pid, tool, svc: seen.append(pid) or
                   {**tool, "context": "session", "user": {5000: "bob", 6000: "alice"}[pid], "who": "x"})
        out = sensors.internal_bruteforce("127.0.0.1", {"fails": 6, "conns": {"41000": "try"},
                                                        "accepted": ["50000"]}, "root")
        self.assertEqual([f["target"]["user"] for f in out if f["kind"] == "attack_tool"], ["alice"])
        self.assertEqual(seen, [6000])

    def test_a_proxy_in_front_of_sshd_is_never_the_culprit(self):
        self.patch(sensors, "self_ssh_clients", lambda: {700: {41000}})
        self.patch(sensors, "_listens", lambda pid: True)          # sslh: escucha y habla con sshd
        self.patch(sensors, "local_ssh_proxies", lambda: [700])
        out = sensors.internal_bruteforce("127.0.0.1", {"fails": 9, "conns": {"41000": "try"}}, "root")
        self.assertEqual(out, [])                                  # la fuerza bruta de siempre, desde fuera
        f = sensors._ssh_guessed("ana", "127.0.0.1", {"fails": 9, "users": {"ana": 9}})
        self.assertNotIn("internal", f["target"])

    def test_a_guess_from_inside_needs_failures_against_that_account(self):
        self.patch(sensors, "_own_addresses", lambda: {"127.0.0.1"})
        self.patch(sensors, "local_ssh_proxies", lambda: [])
        self.assertNotIn("internal", sensors._ssh_guessed("ana", "127.0.0.1",
                                                          {"fails": 9, "users": {"root": 9}})["target"])
        self.assertTrue(sensors._ssh_guessed("ana", "127.0.0.1",
                                             {"fails": 9, "users": {"ana": 3, "root": 6}})["target"]["internal"])

    def test_a_tampered_bait_stops_nobody(self):
        from arx.modules import gate
        st = types.SimpleNamespace(st_nlink=2, st_mode=0o100644, st_uid=1001)
        with mock.patch.object(gate.os, "fstat", lambda fd: st):
            self.assertEqual(gate._bait_tampered(3, 4242), "nlink")
            st.st_nlink, st.st_mode = 1, 0o100666
            self.assertEqual(gate._bait_tampered(3, 4242), "mode")
            st.st_mode = 0o100644
            with mock.patch.object(gate, "_fsuid", lambda pid: 1002):
                self.assertEqual(gate._bait_tampered(3, 4242), "owner")
            with mock.patch.object(gate, "_fsuid", lambda pid: 1001):
                self.assertIsNone(gate._bait_tampered(3, 4242))
            with mock.patch.object(gate, "_fsuid", lambda pid: 0):
                self.assertIsNone(gate._bait_tampered(3, 4242))
        f = gate._bait_finding({"intent": "tampered", "why": "nlink", "pid": 4242,
                                "path": "/srv/compartido/Presupuesto.xlsx", "who": {"uid": 1002}})
        self.assertEqual((f["kind"], f["sev"]), ("canary_tampered", "med"))
        self.assertEqual(response.classify(f)["tier"], 0)

    def test_a_bait_with_two_names_or_other_permissions_is_not_intact(self):
        from arx.modules import ransomcanary
        p = os.path.join(self.tmp, ".!Bait.xlsx")
        with open(p, "w") as fh:
            fh.write("x")
        os.chmod(p, 0o644)
        st = os.lstat(p)
        c = {"path": p, "ino": st.st_ino, "size": st.st_size}
        self.assertTrue(ransomcanary._intact(c))
        os.chmod(p, 0o666)
        self.assertFalse(ransomcanary._intact(c))
        os.chmod(p, 0o644)
        os.link(p, p + ".link")
        self.assertFalse(ransomcanary._intact(c))

    def test_a_scan_is_never_escalated_nor_a_whole_network(self):
        now = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)
        scan = {"sev": "high", "kind": "port_scan", "target": {"ip": "77.239.124.75"},
                "detail": "escaneo desde 77.239.124.75", "fp_key": "port_scan|77.239.124.75"}
        for ip in ("77.239.124.75", "77.239.124.76", "77.239.124.77"):
            response.handle({**scan, "target": {"ip": ip}, "fp_key": f"port_scan|{ip}"}, enforce=True, cfg={},
                            now=now)
        self.assertFalse([c for c in self.nft_adds() if "block_net" in c])
        self.assertTrue(all("timeout 61m" in c for c in self.nft_adds()))
        self.assertEqual(response.repeat_ttl("77.239.124.75", now), 60)

    def test_a_scan_from_a_known_origin_is_only_reported(self):
        self.patch(response, "_known_origins", lambda: {"190.90.18.4"})
        f = {"kind": "port_scan", "target": {"ip": "190.90.18.4"}}
        self.assertIn("falsificar", response.protected_reason(f, {}))


class OneActOneAlert(unittest.TestCase):
    def test_verbs_are_read_from_the_text(self):
        line = ("At 01:30:26 12/10/2026 administrador, acting as root, successfully changed-file-ownership-of "
                "/etc/sudoers.d/80-supervision to 0x0 using /usr/bin/install")
        self.assertEqual(sensors._AUDIT_VERB.search(line).group(1), "changed-file-ownership-of")


if __name__ == "__main__":
    unittest.main()
