"""0.1.2 · lo que enseñó el campo de rc3 (19-dic) sobre la respuesta.

· H3: una campaña de fuerza bruta repartida ya no agota el freno: el bloqueo /32 de un origen verificado (fallos de
  autenticación sobre una conexión completa) tiene su propio cupo, los escaneos (falsificables con SYN) el suyo, y el
  techo total queda para lo que actúa sobre el propio servidor. El texto dice qué cupo se agotó. Nunca se cortan la
  pasarela, la sesión de quien administra ni el origen de un acceso que la base sellada aprendió.
· H21: la fuerza bruta SSH repartida por debajo del umbral se ve (un aviso al día) y, mientras dura, se bloquean solo
  las direcciones que ya fallaron varias veces como la campaña.
· H5: «aceptar como normal» nunca se propone para lo ligado a un incidente, una cuarentena, una cuenta contenida o una
  ruta típica de malware, ni por barridos: por días distintos.
· H7: la regla de conexiones salientes nuevas exige el SYN, y la caza no cuenta la respuesta de un servicio local a
  quien lo atacaba como un C2.
· H8: la caza con IA habla el idioma de Arx y no repite una historia con los mismos hechos.
· H15: lo leve sin ninguna acción posible no va al modelo; el modelo solo puede proponer acciones que existen.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, i18n  # noqa: E402
from arx.ai import dossier as dos, hunter, operator  # noqa: E402
from arx.modules import dnswatch, netnew, proposals, response, selfnet, sensors  # noqa: E402

T0 = 1_800_000_000.0


class Isolated(unittest.TestCase):
    """Estado propio y un nftables de mentira que siempre dice que sí (lo que se ejecuta queda en `calls`)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        class Absent(R):
            returncode = 1

        def fake_run(argv, **kw):
            self.calls.append(list(argv))
            if list(argv[:3]) == ["nft", "get", "element"]:
                return Absent()
            return R()
        self.patch(response.subprocess, "run", fake_run)
        self.patch(response, "_is_linux_root", lambda: True)
        self.patch(response, "_nft_available", lambda: True)
        self.patch(response, "_nft_setup", lambda: True)
        self.patch(response, "_never_block_ips", lambda: set())
        self.patch(response, "_baseline_origins", lambda: set())
        self.patch(selfnet, "static", lambda: {})
        self.patch(selfnet, "destinations", lambda kick=True, now=None: {})

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def nft_adds(self):
        return [" ".join(c) for c in self.calls if c[:3] == ["nft", "add", "element"]]


def brute(ip, fails=9, user="root", **target):
    return {"sev": "high", "kind": "auth_bruteforce", "target": {"ip": ip, "user": user, "fails": fails, **target},
            "detail": f"{fails} fallos de autenticación desde {ip} (usuario más probado: {user})",
            "fp_key": f"auth_bruteforce|{fails} fallos de autenticación desde {ip} (usuario más probado: {user})"}


def slow(ip, fails=12):
    return {"sev": "high", "kind": "auth_bruteforce", "detail": f"fuerza bruta lenta desde {ip}",
            "fp_key": f"auth_bruteforce|lenta|{ip}",
            "target": {"ip": ip, "user": "root", "slow": True, "fails": fails, "conns": fails, "hours": 20}}


def scan(ip):
    return {"sev": "high", "kind": "port_scan", "detail": f"escaneo de puertos desde {ip}", "target": {"ip": ip},
            "fp_key": f"port_scan|{ip}"}


# ── H3 ────────────────────────────────────────────────────────────────────────
class TheBrakeAgainstADistributedCampaign(Isolated):
    def test_the_field_campaign_is_blocked_whole(self):
        """Señuelo, 19-dic 08:57-09:20: 19 acciones «net» en la hora anterior (dos de ellas escaneos) y 13 hallazgos de
        fuerza bruta (12 lentos de la red 103.x y «9 fallos desde 77.239.124.215») que se quedaron en «FRENO DE
        SEGURIDAD … → solo observo». Además, 20 terceros cuya IP alguien pone en unos SYN sueltos."""
        now = datetime.now(timezone.utc)
        for i in range(17):
            response.handle(brute(f"45.135.{i}.10"), enforce=True, cfg={}, now=now - timedelta(minutes=50))
        for i in range(2):
            response.handle(scan(f"185.242.{i}.4"), enforce=True, cfg={}, now=now - timedelta(minutes=40))
        spoofed = [response.handle(scan(f"198.18.{i}.9"), enforce=True, cfg={}, now=now - timedelta(minutes=5))
                   for i in range(20)]
        attackers = [slow(f"103.{100 + i}.74.{137 + i}") for i in range(12)] + [brute("77.239.124.215", 9)]
        outs = [response.handle(f, enforce=True, cfg={}, now=now) for f in attackers]
        self.assertEqual([bool(o.get("revert")) for o in outs], [True] * 13, [o["status"] for o in outs])
        self.assertFalse([o for o in outs if "FRENO" in o["status"]])
        for f in attackers:
            self.assertTrue([c for c in self.nft_adds() if f["target"]["ip"] in c], f["target"]["ip"])
        # los escaneos falsificados se quedan en su cupo: los dos últimos, frenados, y el texto dice cuál
        braked = [o for o in spoofed if "FRENO" in o["status"]]
        self.assertEqual(len(braked), 2)
        self.assertIn("agotado el cupo por hora de bloqueos por escaneo", braked[0]["status"])
        self.assertIn("(20 de 20)", braked[0]["status"])
        self.assertNotIn("198.18.", braked[0]["status"])   # ya no nombra la IP como si ella lo hubiera agotado
        # y nada de esto deja sin contener un proceso
        exe = {"kind": "unexpected_exec", "sev": "high", "target": {"exe": "/tmp/.x", "unit": "app.service"}}
        self.assertFalse(response.breaker_tripped(now, "high", exe))
        self.assertFalse(response.breaker_tripped(now))   # status y Telegram: el freno de lo local, sin tocar

    def test_the_verified_quota_is_large_and_named_when_used_up(self):
        now = datetime.now(timezone.utc)
        for i in range(response.VERIFIED_IP_LIMIT):
            response._note_action(now, finding=brute(f"45.{i // 250}.{i % 250}.1"))
        out = response.handle(brute("77.239.124.215"), enforce=True, cfg={}, now=now)
        self.assertFalse(out.get("revert"))
        self.assertIn("agotado el cupo por hora de bloqueos de direcciones con prueba verificada", out["status"])
        self.assertIn(f"({response.VERIFIED_IP_LIMIT} de {response.VERIFIED_IP_LIMIT})", out["status"])
        self.assertFalse(response.breaker_tripped(now, "high", scan("198.18.0.1")))
        self.assertFalse(response.breaker_tripped(now, "high", {"kind": "cryptominer", "target": {"exe": "/tmp/m"}}))

    def test_only_what_cannot_be_forged_gets_the_verified_quota(self):
        self.assertEqual(response.brake_class(brute("203.0.113.9")), "ip")
        self.assertEqual(response.brake_class({"kind": "credential_guessed", "target": {"ip": "203.0.113.9"}}), "ip")
        self.assertEqual(response.brake_class({"kind": "intel_ip", "target": {"ip": "203.0.113.9"}}), "ip")
        self.assertEqual(response.brake_class(scan("203.0.113.9")), "scan")
        self.assertEqual(response.brake_class({"kind": "intel_ip", "target": {"ip": "203.0.113.9", "syn_only": True}}),
                         "scan")
        # lo que sale de un registro que la cuenta web o el cliente pueden escribir, una red entera, el origen de una
        # intrusión (no caduca) y lo que no es un origen: el cupo de siempre
        self.assertEqual(response.brake_class(brute("203.0.113.9", web_log=True)), "net")
        self.assertEqual(response.brake_class(brute("203.0.113.9", unverified=True)), "net")
        self.assertEqual(response.brake_class({"kind": "auth_bruteforce", "target": {"net": "203.0.113.0/24"}}), "net")
        self.assertEqual(response.brake_class({**brute("203.0.113.9"), "origin_of": "test"}), "net")
        self.assertEqual(response.brake_class({"kind": "listen_ports", "target": {"port": 4444}}), "net")

    def test_legitimate_addresses_are_never_cut(self):
        """La pasarela, la sesión de quien administra, el origen de un acceso que la base sellada aprendió y el de quien
        entró con llave: ni con una ráfaga, ni lento, ni como parte de una campaña."""
        self.patch(selfnet, "static", lambda: {"10.0.0.1": "gateway"})
        self.patch(response, "_never_block_ips", lambda: {"198.51.100.200"})
        self.patch(response, "_baseline_origins", lambda: {"203.0.113.50"})
        now = datetime.now(timezone.utc)
        campaign = {**slow("203.0.113.50"), "fp_key": "auth_bruteforce|campaña|203.0.113.50"}
        campaign["target"]["campaign"] = True
        for f in (brute("10.0.0.1"), brute("198.51.100.200"), brute("203.0.113.50"), slow("203.0.113.50"), campaign,
                  brute("203.0.113.60", known=True),
                  {"kind": "credential_guessed", "sev": "crit", "detail": "adivinada",
                   "target": {"ip": "203.0.113.50", "user": "ana"}, "fp_key": "credential_guessed|ana|203.0.113.50"}):
            out = response.handle(f, enforce=True, cfg={}, now=now)
            self.assertFalse(out.get("revert"), (f, out["status"]))
            self.assertEqual(out["tier"], 0, out["status"])
        self.assertEqual(self.nft_adds(), [])
        self.assertIn("Arx avisa y no la corta por su cuenta", response.protected_reason(brute("203.0.113.50"), {}))


# ── H21 ───────────────────────────────────────────────────────────────────────
NAMES = ("admin", "test", "ubuntu", "oracle", "postgres", "user", "git", "ftpuser")


class DistributedBruteForce(Isolated):
    def setUp(self):
        super().setUp()
        self.lines, self.port = [], 40000
        for name, value in (("_journal_sshd_lines", lambda: self._take()), ("_tail_new", lambda path, key: ([], False)),
                            ("_log_vanished", lambda path: None), ("AUTH_LOGS", []),
                            ("local_auth_findings", lambda now=None: []), ("_own_addresses", lambda: set()),
                            ("_baseline_logins", lambda: set())):
            self.patch(sensors, name, value)
        self.patch(sensors, "_campaign", {"at": float("-inf"), "state": None})

    def _take(self):
        out, self.lines = self.lines, []
        return out

    def conn(self, ip, user, tries=1, invalid=True):
        """Lo que sshd escribe por una conexión que prueba `tries` contraseñas y no entra."""
        self.port += 1
        inv = "invalid user " if invalid else ""
        if invalid:
            self.lines.append(f"Invalid user {user} from {ip} port {self.port}")
        for _ in range(tries):
            self.lines.append(f"Failed password for {inv}{user} from {ip} port {self.port} ssh2")
        self.lines.append(f"Connection closed by {'invalid' if invalid else 'authenticating'} user {user} {ip} "
                          f"port {self.port} [preauth]")

    def campaign(self, n=60, first=0):
        """`n` direcciones de redes distintas, un intento cada una con los nombres de siempre (lo del señuelo: 554
        direcciones con 7 fallos como mucho)."""
        for i in range(first, first + n):
            self.conn(f"185.{10 + i // 200}.{i % 200}.{7 + i % 3}", NAMES[i % len(NAMES)])

    def read(self, now):
        return sensors.read_auth_log(now=now)

    def test_a_campaign_below_every_threshold_is_told_once_a_day(self):
        self.campaign(60)
        got = self.read(T0)
        told = [e for e in got if e["kind"] == "ssh_campaign"]
        self.assertEqual(len(told), 1, got)
        self.assertEqual(told[0]["sev"], "med")
        self.assertIn("fuerza bruta SSH repartida: 60 direcciones", told[0]["detail"])
        self.assertIn("admin", told[0]["detail"])
        self.assertIn("arx proposals", told[0]["why"])
        self.assertFalse([e for e in got if e["kind"] == "auth_bruteforce"])   # con un intento cada una, nadie
        self.campaign(30, first=60)
        self.assertFalse([e for e in self.read(T0 + 600) if e["kind"] == "ssh_campaign"])   # el mismo día: una vez
        self.campaign(60, first=200)
        again = [e for e in self.read(T0 + 86400 + 60) if e["kind"] == "ssh_campaign"]
        self.assertEqual(len(again), 1)
        self.assertNotEqual(response.fingerprint(again[0]), response.fingerprint(told[0]))
        self.assertEqual(response.classify(told[0])["tier"], 0)

    def test_an_address_that_behaves_like_the_campaign_is_blocked(self):
        self.campaign(40)
        self.read(T0)
        self.conn("77.239.124.215", "admin", tries=3)   # 3 credenciales rechazadas con un nombre de la campaña
        got = [e for e in self.read(T0 + 120) if e["kind"] == "auth_bruteforce"]
        self.assertEqual(len(got), 1, got)
        f = got[0]
        self.assertEqual(f["target"]["ip"], "77.239.124.215")
        self.assertTrue(f["target"]["campaign"] and f["target"]["slow"])
        self.assertEqual(f["fp_key"], "auth_bruteforce|campaña|77.239.124.215")
        self.assertIn("parte de una campaña repartida de 41 direcciones", f["detail"])   # ella incluida
        out = response.handle(f, enforce=True, cfg={}, now=datetime.fromtimestamp(T0 + 120, timezone.utc))
        self.assertTrue(out.get("revert"), out["status"])
        self.assertIn("timeout 361m", self.nft_adds()[-1])   # como un origen lento: 6 h
        self.assertEqual(response.brake_class(f), "ip")

    def test_whoever_mistypes_their_own_account_is_not_blocked(self):
        self.campaign(40)
        self.read(T0)
        self.conn("203.0.113.44", "ana", tries=3, invalid=False)   # su cuenta, que existe; tres veces mal
        self.assertFalse([e for e in self.read(T0 + 120) if e["kind"] == "auth_bruteforce"])

    def test_whoever_logged_in_with_a_key_is_not_blocked(self):
        self.lines.append("Accepted publickey for ana from 203.0.113.45 port 50000 ssh2: ED25519 SHA256:abc")
        self.read(T0 - 600)
        self.campaign(40)
        self.read(T0)
        self.conn("203.0.113.45", "admin", tries=3)
        self.assertFalse([e for e in self.read(T0 + 120) if e["kind"] == "auth_bruteforce"])

    def test_a_handful_of_addresses_is_not_a_campaign(self):
        self.campaign(sensors.CAMPAIGN_MIN_IPS - 1)
        self.assertFalse([e for e in self.read(T0) if e["kind"] == "ssh_campaign"])

    def test_the_keys_only_proposal_mentions_the_campaign(self):
        response._save_findings({"abc": {"kind": "ssh_campaign", "seen": 1, "first_seen": "2026-12-19T09:00:00+00:00"}})
        self.patch(proposals, "_sshd_effective", lambda: {"passwordauthentication": "yes", "permitrootlogin": "no",
                                                          "allowagentforwarding": "no"})
        self.patch(proposals, "_includes_dropins", lambda: True)
        self.patch(proposals, "_admin_with_key", lambda: "ana")
        p = next(p for p in proposals._ssh_proposals() if p["id"] == "ssh-no-password")
        self.assertIn("1 día(s) de una campaña repartida", p["why"])


# ── H5 ────────────────────────────────────────────────────────────────────────
def _entry(item, kind="executables", **extra):
    return {"kind": kind, "set": kind, "item": item, "detail": f"nuevo en {kind}: {item}", "seen": 5539, "days": 9,
            "first_seen": "2026-12-08T10:00:00+00:00", "last_seen": "2026-12-19T09:00:00+00:00", **extra}


class NeverProposeTheIntrusionAsNormal(Isolated):
    MALWARE = ("/var/tmp/.update-logs/Update", "/tmp/cache", "/var/tmp/KTdZQwaa", "/var/tmp/.y/sol",
               "/var/tmp/YUbQtulw", "/dev/shm/.x/network")

    def setUp(self):
        super().setUp()
        try:
            self.backup = pwd.getpwuid(34).pw_name
        except KeyError:
            self.backup = "34"

    def ids(self, now=None):
        return {p["id"] for p in proposals._repeat_proposals(now or datetime(2026, 12, 19, 21, tzinfo=timezone.utc))}

    def test_a_link_in_the_path_is_judged_by_its_target(self):
        """/bin → usr/bin en Ubuntu: un enlace simbólico siempre tiene modo 0777, el directorio al que apunta no."""
        self.patch(proposals, "_MALWARE_PLACES", ())   # el directorio temporal puede estar bajo /tmp: aquí no cuenta
        real = os.path.join(self.tmp, "real")
        os.makedirs(real)
        os.chmod(real, 0o755)
        os.symlink(real, os.path.join(self.tmp, "link"))
        self.assertFalse(proposals._malware_place(os.path.join(self.tmp, "link", "tool")))
        os.chmod(real, 0o777)
        self.assertTrue(proposals._malware_place(os.path.join(self.tmp, "link", "tool")))
        os.chmod(real, 0o1777)   # con el bit pegajoso (lo de /tmp), cada uno solo toca lo suyo
        self.assertFalse(proposals._malware_place(os.path.join(self.tmp, "link", "tool")))

    def test_the_decoy_list_is_retired_and_what_is_normal_stays(self):
        st = {f"m{i}": _entry(item) for i, item in enumerate(self.MALWARE)}
        st["unit"] = _entry("user@34.service", kind="services")
        st["curl"] = _entry("/usr/bin/curl", sev="low")
        st["sh"] = _entry("/bin/sh", sev="low")
        st["nginx"] = _entry("nginx.service", kind="services", sev="med")
        response._save_findings(st)
        response._save_blocks([{"fp": "lockfp", "detail": "cuenta", "expires_at": None,
                                "revert": {"tool": "usermod", "user": self.backup, "uid": 34}}])
        with open(response._incidents_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps({"kind": "incident", "finding_kind": "intrusion", "sev": "crit",
                                "detail": "intrusión confirmada en la cuenta test", "target": {"user": "test"},
                                "story": ["  10:02:11 · ejecución (20): nuevo en executables: /usr/bin/curl"]}) + "\n")
        self.assertEqual(self.ids(), {"sh", "nginx"})
        ctx = proposals._incident_context()
        why = {fp: proposals.not_normal_reason(fp, e, ctx) for fp, e in st.items()}
        for i in range(len(self.MALWARE)):
            self.assertIn("vive donde vive el malware", why[f"m{i}"])
        self.assertIn(f"es de la cuenta contenida {self.backup}", why["unit"])
        self.assertIn("intrusión o de una historia de ataque", why["curl"])

    def test_repetition_is_counted_in_days_not_sweeps(self):
        st = {"two": _entry("/bin/sh", days=2), "old": {k: v for k, v in _entry("/bin/sh").items() if k != "days"}}
        response._save_findings(st)
        self.assertEqual(self.ids(), set())
        f = {"kind": "services", "sev": "med", "detail": "nuevo en services: x.service", "set": "services",
             "item": "x.service", "fp_key": "services|nuevo en services: x.service"}
        day = datetime(2026, 12, 15, 8, tzinfo=timezone.utc)
        for d in range(3):
            for m in range(25 if d == 0 else 1):
                response.handle(f, cfg={}, now=day + timedelta(days=d, minutes=m))
        response.flush_seen()
        e = response.load_findings()[response.fingerprint(f)]
        self.assertEqual((e["days"], e["seen"], e["sev"]), (3, 27, "med"))
        self.assertEqual(self.ids(day + timedelta(days=4)), {response.fingerprint(f)})

    def test_what_arrived_high_what_arx_acted_on_or_what_is_gone_is_never_proposed(self):
        st = {"high": _entry("/bin/sh", sev="high"), "acted": _entry("/bin/sh", blocked_before=True),
              "gone": _entry("/usr/lib/arx-prueba-que-no-existe/x"), "pend": _entry("/bin/sh"),
              "q": _entry("/srv/app/bin/tool"), "grave": _entry("/bin/sh")}
        response._save_findings(st)
        response._save_pending([{"id": "p1", "fp": "pend", "kind": "executables", "detail": "x"}])
        with open(response._incidents_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps({"kind": "incident", "fp": "grave", "sev": "high", "detail": "x"}) + "\n")
        manifest = {os.path.join(self.tmp, "vault", "q1"): {"quarantined_from": "/srv/app/bin/tool", "sha256": "0"}}
        self.patch(response.vault, "_vault_manifest_path", lambda: os.path.join(self.tmp, "manifest.json"))
        config.write_json(os.path.join(self.tmp, "manifest.json"), manifest)
        self.assertEqual(self.ids(), set())
        ctx = proposals._incident_context()
        self.assertIn("está en cuarentena", proposals.not_normal_reason("q", st["q"], ctx))
        self.assertIn("ya no existe", proposals.not_normal_reason("gone", st["gone"], ctx))
        self.assertIn("espera la palabra", proposals.not_normal_reason("pend", st["pend"], ctx))
        self.assertIn("gravedad alta", proposals.not_normal_reason("grave", st["grave"], ctx))

    def test_the_mark_of_an_intrusion_stays_with_the_finding(self):
        f = {"kind": "executables", "sev": "low", "detail": "nuevo en executables: /bin/sh", "set": "executables",
             "item": "/bin/sh", "fp_key": "executables|nuevo en executables: /bin/sh"}
        day = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)
        response.handle(f, cfg={}, now=day)
        fp = response.fingerprint(f)
        self.assertEqual(response.mark_incident([fp, "no-existe"], "intrusion"), 1)
        for d in range(1, 6):
            response.handle(f, cfg={}, now=day + timedelta(days=d))   # se reescribe la entrada: la marca sigue
        e = response.load_findings()[fp]
        self.assertEqual(e["incident"], "intrusion")
        self.assertGreaterEqual(e["days"], 3)
        self.assertNotIn(fp, self.ids(day + timedelta(days=8)))


# ── H7 ────────────────────────────────────────────────────────────────────────
def _nflog_tcp(sport, dport, flags, uid=0, src="10.0.0.2", dst="103.214.74.137"):
    def attr(t, body):
        ln = 4 + len(body)
        return struct.pack("=HH", ln, t) + body + b"\0" * ((4 - ln % 4) % 4)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 64240, 0, 0)
    payload = attr(dnswatch.NFULA_PREFIX, b"arxnew:\0") + attr(netnew.NFULA_UID, struct.pack("!I", uid)) + \
        attr(dnswatch.NFULA_PAYLOAD, ip + tcp)
    return struct.pack("=IHHII", 20 + len(payload), (dnswatch.NFNL_SUBSYS_ULOG << 8) | dnswatch.NFULNL_MSG_PACKET,
                       0, 0, 0) + b"\x02\x00\x00\x08" + payload


class OnlyTheSynOfAnOutgoingConnection(unittest.TestCase):
    def test_the_rule_asks_for_the_syn_and_replaces_the_one_without_it(self):
        old = ("set seen_new4 { # handle 30\n set seen_new6 { # handle 31\n"
               'ct state new meta l4proto tcp meta skuid . ip daddr . tcp dport != @seen_new4 limit rate 20/second '
               'update @seen_new4 { meta skuid . ip daddr . tcp dport } log prefix "arxnew:" group 8 # handle 40\n'
               'ct state new meta l4proto tcp meta skuid . ip6 daddr . tcp dport != @seen_new6 limit rate 20/second '
               'update @seen_new6 { meta skuid . ip6 daddr . tcp dport } log prefix "arxnew:" group 8 # handle 41\n')
        lines = netnew.rules_text(old).splitlines()
        self.assertEqual(lines[:2], ["delete rule inet arx output handle 40", "delete rule inet arx output handle 41"])
        self.assertEqual(len([x for x in lines if x.startswith("add rule") and netnew.SYN_ONLY in x]), 2)
        self.assertFalse([x for x in lines if x.startswith("add set")])   # los conjuntos se quedan
        new = old.replace("meta l4proto tcp meta skuid", f"meta l4proto tcp {netnew.SYN_ONLY} meta skuid")
        self.assertEqual(netnew.rules_text(new), "")

    def test_the_reader_keeps_the_syn_and_drops_a_retransmission(self):
        """La retransmisión de sshd a quien Arx acababa de bloquear (desde el 22, hacia su puerto efímero) no es una
        conexión que abra este host."""
        self.assertEqual(netnew.events(_nflog_tcp(22, 48664, 0x18)), [])      # PSH+ACK
        self.assertEqual(netnew.events(_nflog_tcp(22, 21294, 0x12)), [])      # SYN+ACK
        self.assertEqual(netnew.events(_nflog_tcp(22, 21294, 0x11)), [])      # FIN+ACK
        self.assertEqual(netnew.events(_nflog_tcp(51000, 443, 0x02, uid=33, dst="198.51.100.77")),
                         [(33, "198.51.100.77", 443)])


class TheHuntDoesNotInventAC2(Isolated):
    def test_the_reply_to_an_attacker_is_not_an_outbound_destination(self):
        now = time.time()
        response._save_findings({"bf": {"kind": "auth_bruteforce", "ip": "103.214.74.137", "seen": 1,
                                        "first_seen": "2026-12-17T10:40:34+00:00"}})
        saved = dict(netnew._recent)
        self.addCleanup(lambda: (netnew._recent.clear(), netnew._recent.update(saved)))
        netnew._recent.clear()
        netnew.remember(0, "103.214.74.137", 21294, now - 60)
        netnew.remember(0, "103.214.74.137", 48664, now - 30)
        netnew.remember(0, "198.51.100.77", 443, now - 20)
        netnew.remember(0, "103.214.74.137", 4444, now - 10)   # un C2 de verdad en un puerto de servicio: se ve
        d, _owner = hunter.build(events=[], now=now)
        dests = [f["value"] for f in d.facts if f["name"].endswith("new outbound destinations (24 h)")]
        self.assertEqual(len(dests), 1)
        self.assertNotIn("103.214.74.137:21294", dests[0])
        self.assertNotIn("103.214.74.137:48664", dests[0])
        self.assertIn("198.51.100.77:443", dests[0])
        self.assertIn("103.214.74.137:4444", dests[0])


# ── H8 ────────────────────────────────────────────────────────────────────────
class _Eng:
    def __init__(self, answers):
        self.answers, self.asked = list(answers), 0

    def __call__(self, role):
        return self

    def ask_json(self, messages, system, schema, name="result", max_tokens=None):
        self.asked += 1
        return self.answers.pop(0), "fake", "json"


def _dossier(extra=False):
    d, owner = dos.Dossier(), {}
    for name, value, trust in (("account test: login_users", "Accepted password for test from 77.239.124.217",
                                "daemon"),
                               ("account test: new outbound destinations (24 h)", ["195.24.237.240:80"], "kernel"),
                               ("account test: privilege", "user", "arx")):
        owner[d.add(name, value, trust)] = "test"
    if extra:
        d.add("arx incident auth_bruteforce (high)", "9 fallos desde 77.239.124.215", dos.ATTACKER)
    return d, owner


def _hyp(summary, cited=("F1", "F2")):
    return {"hypotheses": [{"accounts": ["test"], "tactics": ["command and control"], "summary": summary,
                            "evidence_used": list(cited), "confidence": 80, "action": "watch"}]}


class TheHuntSpeaksArxsLanguageAndDoesNotRepeatItself(Isolated):
    def setUp(self):
        super().setUp()
        self.recorded = []
        self.patch(response, "record", lambda e: self.recorded.append(e))
        self.addCleanup(i18n.set_lang, None)

    def test_the_summary_is_asked_in_the_configured_language(self):
        i18n.set_lang("es")
        self.assertIn("Write each summary in Spanish", hunter.system_prompt())
        i18n.set_lang("en")
        self.assertIn("Write each summary in English", hunter.system_prompt())

    def test_the_same_story_with_the_same_facts_is_told_once(self):
        eng = _Eng([_hyp("C2 de root hacia 195.24.237.240"), _hyp("la cuenta test habla con su C2 cada 30 min"),
                    _hyp("y además la ráfaga", ("F1", "F2", "F4"))])
        with mock.patch.object(hunter, "build", lambda events=None, now=None: _dossier()):
            hunter.hunt({}, eng_factory=eng, now=T0)
        self.assertEqual(len(self.recorded), 1)
        first = self.recorded[0]
        with mock.patch.object(hunter, "build", lambda events=None, now=None: _dossier(extra=True)):
            hunter.hunt({}, eng_factory=eng, now=T0 + 6 * 3600)        # otras palabras, los mismos hechos
            self.assertEqual(len(self.recorded), 1)
            hunter.hunt({}, eng_factory=eng, now=T0 + 12 * 3600)       # el mismo expediente: ni se pregunta
            self.assertEqual(eng.asked, 2)
        with mock.patch.object(hunter, "build", lambda events=None, now=None: _dossier(extra=True)):
            config.write_json(hunter._state_path(), {**config.read_json(hunter._state_path(), {}), "digest": "x"})
            hunter.hunt({}, eng_factory=eng, now=T0 + 18 * 3600)       # un hecho nuevo citado: se cuenta
        self.assertEqual(len(self.recorded), 2)
        self.assertNotEqual(self.recorded[1]["fp"], first["fp"])
        # la huella sale de los hechos y las cuentas, no del texto
        d, _o = _dossier()
        self.assertEqual(hunter.story_key(d, ["F1", "F2"], ["test"])[0],
                         hunter.story_key(_dossier(extra=True)[0], ["F2", "F1"], ["test"])[0])


# ── H15 ───────────────────────────────────────────────────────────────────────
class MinorFindingsWithoutAnyAction(Isolated):
    def test_the_model_can_only_propose_actions_that_exist(self):
        web = operator.step_schema("web_attack")["properties"]["action"]["enum"]
        self.assertNotIn("block_origin", web)
        self.assertEqual(set(web), {"none", "keep", "escalate", "release"})
        self.assertIn("block_origin", operator.step_schema("auth_bruteforce")["properties"]["action"]["enum"])
        self.assertIn("block_origin", operator.step_schema(None)["properties"]["action"]["enum"])

    def test_web_noise_does_not_reach_the_model_and_what_is_serious_does(self):
        from arx.modules import guard
        judged, assessed = [], []
        self.patch(operator, "judge", lambda inc, base, cfg, **kw: judged.append(inc["lead"][0]["kind"]) or None)
        self.patch(guard, "_assess_with_engine", lambda batch, base, cfg: assessed.append(len(batch)) or None)
        self.patch(guard.intel, "annotate", lambda findings, wait_s=0: None)
        layer = guard.SlowLayer({"providers": {"x": "y"}}, {"meta": {}, "sets": {}})

        def pair(kind, sev, ip):
            return ({"kind": kind, "sev": sev, "detail": f"{kind} desde {ip}", "target": {"ip": ip}},
                    {"fp": f"{kind}{ip}", "tier": 0, "status": "registrado"})
        layer._ask_model([pair("web_attack", "low", "198.51.100.1"), pair("web_scan", "med", "198.51.100.2")])
        self.assertEqual((judged, assessed), ([], []))
        layer._ask_model([pair("web_attack", "low", "198.51.100.1"), pair("executables", "high", "198.51.100.3")])
        self.assertEqual(judged, ["executables"])
        self.assertTrue(operator.worth_judging([pair("web_attack", "low", "1.2.3.4"), pair("auth_bruteforce", "med",
                                                                                           "1.2.3.4")]))


if __name__ == "__main__":
    unittest.main()
