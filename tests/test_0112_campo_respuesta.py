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

import ipaddress  # noqa: E402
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

from arx import config, i18n, runcmd  # noqa: E402
from arx.ai import dossier as dos, hunter, operator  # noqa: E402
from arx.modules import dnswatch, netnew, proposals, response, selfnet, sensors  # noqa: E402

T0 = 1_800_000_000.0
_REAL_NFT_SETUP = response.nft._nft_setup
_REAL_SSHSLOW_NET = response.nft._nft_setup_sshslow_net
_REAL_SSHSLOW = response.nft._nft_setup_sshslow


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
        self.assertEqual(response.brake_class({"kind": "credential_guessed", "target": {"ip": "203.0.113.9"}}),
                         "guessed")   # M1: lo más grave, con su propio cupo
        self.assertEqual(response.brake_class(scan("203.0.113.9")), "scan")
        self.assertEqual(response.brake_class({"kind": "intel_ip", "target": {"ip": "203.0.113.9", "syn_only": True}}),
                         "scan")
        # M4: una vacuna prueba que la IP es real, no que atacara: su cupo de siempre
        self.assertEqual(response.brake_class({"kind": "intel_ip", "target": {"ip": "203.0.113.9"}}), "net")
        # lo que sale de un registro que la cuenta web o el cliente pueden escribir, de un fichero de syslog (M3), una
        # red entera, el origen de una intrusión (no caduca): el cupo de siempre
        self.assertEqual(response.brake_class(brute("203.0.113.9", web_log=True)), "net")
        self.assertEqual(response.brake_class(brute("203.0.113.9", log_file=True)), "net")
        self.assertEqual(response.brake_class(brute("203.0.113.9", unverified=True)), "net")
        self.assertEqual(response.brake_class({"kind": "auth_bruteforce", "target": {"net": "203.0.113.0/24"}}), "net")
        self.assertEqual(response.brake_class({**brute("203.0.113.9"), "origin_of": "test"}), "net")
        # M5: los puertos nuevos y la inundación, cada uno por su camino
        self.assertEqual(response.brake_class({"kind": "listen_ports", "target": {"port": 4444}}), "port")
        self.assertEqual(response.brake_class({"kind": "flood", "target": {"ip": "203.0.113.9"}}), "flood")

    def test_status_and_telegram_say_which_quota_is_used_up(self):
        """B3: un cupo de la red agotado se ve, aunque el freno de lo local siga libre."""
        from arx.modules import telegram
        now = datetime.now(timezone.utc)
        for i in range(response.CLASS_LIMIT["scan"]):
            response._note_action(now, finding=scan(f"198.18.{i}.1"))
        self.assertEqual([q["quota"] for q in response.exhausted_quotas()], ["scan"])
        self.assertFalse(response.breaker_tripped())
        self.assertIn("Cupos por hora agotados: bloqueos por escaneo", telegram._estado())

    def test_a_forged_flood_does_not_leave_a_backdoor_port_open(self):
        now = datetime.now(timezone.utc)
        for i in range(30):
            response._note_action(now, finding={"kind": "flood", "target": {"ip": f"198.18.{i}.1"}})
        self.assertIsNotNone(response.brake_state(now, "high", {"kind": "flood", "target": {"ip": "198.18.99.1"}}))
        self.assertIsNone(response.brake_state(now, "high", {"kind": "listen_ports", "target": {"port": 31337}}))

    def test_ipv6_counts_by_its_64_and_the_clearest_goes_on(self):
        now = datetime.now(timezone.utc)
        for i in range(400):   # 400 direcciones de un mismo /64: una sola en el cupo
            response._note_action(now, finding=brute(f"2a01:4f8:1:2::{i:x}"))
        self.assertIsNone(response.brake_state(now, "high", brute("77.239.124.215")))
        for i in range(response.VERIFIED_IP_LIMIT):
            response._note_action(now, finding=brute(f"45.{i // 250}.{i % 250}.1"))
        self.assertIsNotNone(response.brake_state(now, "high", brute("77.239.124.215", fails=7)))
        # M1: al llenarse, lo más claro sigue (muchos fallos, nombres inventados) hasta el doble
        self.assertIsNone(response.brake_state(now, "high", brute("77.239.124.216", fails=40)))
        self.assertIsNone(response.brake_state(now, "high", brute("77.239.124.217", fails=4,
                                                                  invalid_users=["a", "b", "c", "d"])))
        # y la contraseña adivinada no compite con la fuerza bruta
        self.assertIsNone(response.brake_state(now, "crit", {"kind": "credential_guessed",
                                                             "target": {"ip": "77.239.124.218"}}))

    def test_the_number_of_active_verified_blocks_has_a_ceiling(self):
        self.patch(response, "VERIFIED_ACTIVE_MAX", 5)
        now = datetime.now(timezone.utc)
        for i in range(5):
            response.handle(brute(f"45.9.{i}.1"), enforce=True, cfg={}, now=now + timedelta(seconds=i))
        # con el techo lleno de prueba igual, el nuevo no echa a nadie: queda frenado en el núcleo (R1)
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        out = response.handle(brute("45.9.9.1"), enforce=True, cfg={}, now=now + timedelta(seconds=9))
        self.assertEqual((out.get("revert") or {}).get("tool"), "nft_sshslow", out["status"])
        self.assertIn("en su techo", out["status"])
        self.assertEqual(len([b for b in response._load_blocks() if response._evictable(b)]), 5)
        # uno con más prueba ocupa el sitio del más débil
        response.handle(brute("45.9.0.1", fails=6), enforce=True, cfg={}, now=now)   # ya bloqueado: no cambia nada
        weak = {"kind": "auth_bruteforce", "sev": "high", "detail": "lenta", "fp_key": "auth_bruteforce|lenta|45.8.0.1",
                "target": {"ip": "45.8.0.1", "user": "root", "slow": True, "fails": 3}}
        self.assertEqual((response.handle(weak, enforce=True, cfg={}, now=now).get("revert") or {}).get("tool"),
                         "nft_sshslow")   # más débil: frenado, sin echar a nadie
        out = response.handle(brute("45.9.20.1", fails=40), enforce=True, cfg={}, now=now + timedelta(seconds=20))
        self.assertEqual((out.get("revert") or {}).get("tool"), "nft_ip", out["status"])
        self.assertEqual(len([b for b in response._load_blocks() if response._evictable(b)]), 5)
        # y los sets del kernel nacen con techo
        self.calls.clear()
        with mock.patch.object(response.nft, "_table_listing", lambda: ""):
            _REAL_NFT_SETUP()
        sets = [c for c in self.calls if c[:5] == ["nft", "add", "set", "inet", "arx"] and c[5].startswith("block_ip")]
        self.assertEqual(len(sets), 2)
        self.assertTrue(all("size" in c for c in sets))

    def test_what_was_decided_survives_any_number_of_new_origins(self):
        """N1, la prueba del revisor: el techo lleno de una inundación nunca suelta lo decidido (el operador, la IA, Tier 2,
        el origen de una intrusión) ni una contraseña adivinada, por muchos orígenes nuevos que lleguen."""
        from arx.ai import operator as op
        from arx.modules.response import accounts_lock, identity
        self.patch(response, "VERIFIED_ACTIVE_MAX", 6)
        now = datetime.now(timezone.utc)
        for i in range(6):
            response.handle(brute(f"45.10.{i}.1", fails=7), enforce=True, cfg={}, now=now)
        self.assertTrue(identity.block_source("198.51.100.1", by="ana")[0])
        self.assertTrue(op._block_ip("198.51.100.2", brute("198.51.100.2"), {})[0])
        response._execute_tier2({**brute("198.51.100.3"), "fp_key": "t2|198.51.100.3"})
        accounts_lock._block_origin("198.51.100.4", "test", {}, indefinite=True)
        response.handle({"kind": "credential_guessed", "sev": "crit", "detail": "adivinada", "fp_key": "cg|198.51.100.5",
                         "target": {"ip": "198.51.100.5", "user": "test", "volume": True, "fails": 9}},
                        enforce=True, cfg={}, now=now)
        decided = {f"198.51.100.{i}" for i in range(1, 6)}
        self.assertEqual(decided, {b["revert"]["ip"] for b in response._load_blocks()} & decided)
        # lo que se haga con el nuevo cuando no cabe (agregar, frenar) es otra prueba: aquí solo, que nada decidido se va
        self.patch(response.netmem, "_when_full", lambda f, ip, cfg, now, ttl=None: ("espera", None))
        for k in range(10_000):
            f = brute(f"{100 + k % 100}.{k // 100 % 250}.{k % 7}.9", fails=7 + k % 9)
            response.netmem._net_block(f, {}, now, response.DEFAULT_TTL_MIN)
        blocks = response._load_blocks()
        self.assertEqual(decided, {(b.get("revert") or {}).get("ip") for b in blocks} & decided)
        self.assertLessEqual(sum(1 for b in blocks if response._evictable(b)), 6)
        self.assertFalse([b for b in blocks if (b.get("revert") or {}).get("ip") in decided and "evict" in b])

    def test_with_the_ceiling_full_waiting_is_a_brake_in_the_kernel_not_nothing(self):
        """R1/R2: con el techo lleno, en IPv6 nunca se corta el /48 (lo comparten muchos clientes de un proveedor): el
        nuevo queda frenado en el núcleo; en IPv4, una red densa sin nada legítimo dentro se bloquea entera, como
        siempre, y si dentro hay algo legítimo, el nuevo queda frenado."""
        self.patch(response, "VERIFIED_ACTIVE_MAX", 3)
        self.patch(response, "_nft_setup_net", lambda: True)
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        now = datetime.now(timezone.utc)
        for i in range(3):   # tres /64 del mismo /48
            response.handle(brute(f"2a01:4f8:1:{i}::9"), enforce=True, cfg={}, now=now)
        out = response.handle(brute("2a01:4f8:1:99::9"), enforce=True, cfg={}, now=now)
        self.assertFalse([c for c in self.nft_adds() if "block_net6" in c])
        self.assertIn("se frenan en el núcleo", out["status"])
        self.assertIn("sshslow6 { 2a01:4f8:1:99::9 timeout 361m }", " ".join(self.nft_adds()))   # S5: plazo fijo
        self.assertEqual(len([b for b in response._load_blocks() if response._evictable(b)]), 3)   # ninguno suelto
        again = response.handle(brute("2a01:4f8:1:99::9", fails=10), enforce=True, cfg={}, now=now)   # igual de fuerte
        self.assertIn("ya frenada", again["status"])
        response._save_blocks([])
        for i in range(3):
            response.handle(brute(f"77.239.124.{20 + i}"), enforce=True, cfg={}, now=now)
        out = response.handle(brute("77.239.124.99"), enforce=True, cfg={}, now=now)
        self.assertIn("77.239.124.0/24", out["status"])   # su /24, densa y sin nada legítimo: bloqueada entera
        response._save_blocks([])
        self.patch(response, "_legit_origins", lambda: {"77.239.125.10"})   # Y2: lo que protege la red entera
        for i in range(3):
            response.handle(brute(f"77.239.125.{20 + i}"), enforce=True, cfg={}, now=now)
        self.calls.clear()
        out = response.handle(brute("77.239.125.99"), enforce=True, cfg={}, now=now)
        self.assertFalse([c for c in self.nft_adds() if "block_net" in c])
        self.assertIn("sshslow4 { 77.239.125.99 timeout 361m }", " ".join(self.nft_adds()))

    def test_the_ssh_brake_has_a_short_fixed_term(self):
        """S5: el freno de SSH nunca hereda la escalera de reincidencia (hasta 7 días)."""
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        now = datetime.now(timezone.utc)
        status, rv = response.netmem._when_full(brute("203.0.113.120"), "203.0.113.120", {}, now, 10080)
        self.assertEqual(rv["tool"], "nft_sshslow", status)
        self.assertIn(f"sshslow4 {{ 203.0.113.120 timeout {response.SSHSLOW_TTL_MIN + 1}m }}", " ".join(self.nft_adds()))

    def rotate(self, prefix, n=40, now=None):
        """El atacante de la prueba [r6] del revisor: cambia de dirección dentro de su red a cada intento."""
        now = now or datetime.now(timezone.utc)
        return [response.handle(brute(f"{prefix}{i:x}" if ":" in prefix else f"{prefix}{i}"), enforce=True, cfg={},
                                now=now + timedelta(seconds=i)) for i in range(1, n + 1)]

    def full(self):
        self.patch(response, "VERIFIED_ACTIVE_MAX", 2)
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        self.patch(response, "_nft_setup_sshslow_net", lambda: True)
        self.patch(response, "_nft_setup_net", lambda: True)
        now = datetime.now(timezone.utc)
        for i in range(2):
            response.handle(brute(f"45.12.{i}.1", fails=5000, invalid_users=list("abcd")), enforce=True, cfg={}, now=now)

    def setup_script(self, listing="table inet arx {\n}\n", handles=""):
        """Lo que _nft_setup_sshslow_net manda a `nft -f` con esta tabla."""
        self.calls.clear()
        self.patch(response.nft, "_nft_setup_sshslow", _REAL_SSHSLOW)   # las reglas por dirección también
        self.patch(response.nft, "_table_listing", lambda: listing)
        scripts = []

        class R:
            returncode, stderr = 0, ""

            def __init__(self, out=""):
                self.stdout = out

        def run(argv, **kw):
            if list(argv[:2]) == ["nft", "-f"]:
                scripts.append(kw.get("input") or "")
            return R(handles if list(argv[:3]) == ["nft", "-a", "list"] else "")
        self.patch(response.subprocess, "run", run)
        self.assertTrue(_REAL_SSHSLOW_NET())
        return "".join(scripts)

    def test_what_is_legitimate_inside_a_slowed_64_never_shares_its_limit(self):
        """W1/X2: el freno del /64 entero deja fuera de su límite los /64 de lo legítimo (orígenes de la base sellada con
        cuentas que aún les dan crédito, sesiones de administración, lo propio): por /64, no por dirección, porque las
        direcciones temporales de un portátil rotan dentro de él. La regla lo excluye antes del medidor."""
        self.patch(response, "_legit_origins", lambda: {"2a01:4f8:aa:2::99", "203.0.113.5"})
        text = self.setup_script()
        self.assertIn("add set inet arx sshslow_ok6n { type ipv6_addr; flags interval;", text)
        self.assertIn("add element inet arx sshslow_ok6n { 2a01:4f8:aa:2::99 }", text)   # Y1: la dirección exacta
        rule = next(x for x in text.split("\n") if "@sshslow6n" in x)
        self.assertLess(rule.index("!= @sshslow_ok6n"), rule.index("meter arx_sshw6"))
        # Y4: los tres medidores con techo y plazo
        for meter in ("arx_ssht4", "arx_ssht6", "arx_sshw6"):
            line = next(x for x in text.split("\n") if f"meter {meter} " in x)
            self.assertRegex(line, rf"meter {meter} size 65536 {{ .* timeout 10m limit rate over ")

    def test_the_brake_rule_of_before_is_replaced(self):
        """X2/Y4: las reglas de antes (la del /64 sin excepción o con el set por dirección, las de cada dirección sin
        plazo en su medidor) se quitan por su handle, y el set viejo después, en la misma transacción. Los medidores
        nuevos no se llaman como los de antes: nft no crea uno con el nombre de otro que aún está."""
        self.patch(response, "_legit_origins", lambda: set())
        old4 = ("ct state new tcp dport @sshports ip saddr @sshslow4 meter arx_sshs4 { ip saddr limit rate over "
                "2/minute } drop")
        old6 = old4.replace("ip saddr", "ip6 saddr").replace("sshslow4", "sshslow6").replace("sshs4", "sshs6")
        old64 = ("ct state new tcp dport @sshports ip6 saddr @sshslow6n ip6 saddr != @sshslow_ok6 meter arx_sshn6 { ip6 "
                 "saddr & ffff:ffff:ffff:ffff:: limit rate over 2/minute } drop")
        listing = ("table inet arx {\n\tset sshslow6n {\n\t\ttype ipv6_addr\n\t}\n\tset sshslow_ok6 {\n\t\ttype ipv6_addr\n"
                   f"\t}}\n\tchain input {{\n\t\t{old4}\n\t\t{old6}\n\t\t{old64}\n\t}}\n}}\n")
        handles = (f"table inet arx {{\n\tchain input {{ # handle 3\n\t\t{old4} # handle 15\n\t\t{old6} # handle 16\n"
                   f"\t\t{old64} # handle 17\n\t}}\n}}\n")
        lines = self.setup_script(listing, handles).split("\n")
        for h in (15, 16, 17):
            self.assertIn(f"delete rule inet arx input handle {h}", lines)
        self.assertIn("delete set inet arx sshslow_ok6", lines)
        self.assertLess(lines.index("delete rule inet arx input handle 17"), lines.index("delete set inet arx sshslow_ok6"))
        adds = [x for x in lines if x.startswith("add rule")]
        self.assertEqual(sorted(m for x in adds for m in ("arx_ssht4", "arx_ssht6", "arx_sshw6") if f"meter {m} " in x),
                         ["arx_ssht4", "arx_ssht6", "arx_sshw6"])
        self.assertTrue([x for x in adds if "!= @sshslow_ok6n" in x and "meter arx_sshw6" in x])
        self.assertFalse([x for x in adds if "arx_sshs4" in x or "arx_sshn6" in x or "arx_sshm6" in x])
        self.assertNotIn("add element inet arx sshslow_ok6n", "\n".join(lines))   # sin nada legítimo: vacío
        # ya cambiadas: solo se rehace el contenido del set
        new = "\n".join(f"\t\t{x.removeprefix('add rule inet arx input ')}" for x in adds)
        again = self.setup_script("table inet arx {\n\tset sshslow6n {\n\t}\n\tset sshslow_ok6n {\n\t}\n"
                                  f"\tchain input {{\n{new}\n\t}}\n}}\n")
        self.assertFalse([x for x in again.split("\n") if x.startswith(("add rule", "delete rule", "delete set"))])

    def test_only_legitimate_origins_and_admin_sessions_are_spared(self):
        """X2: de la base sellada, solo los orígenes con alguna cuenta que aún les da crédito (una contenida o
        bloqueada no exime a nadie); de ssh-peers, solo las sesiones de administración persistentes y recientes."""
        self.patch(response, "_baseline_pairs", lambda: {"2a01:4f8:cc:1::5": {"ana"}, "2a01:4f8:cc:2::6": {"eve"},
                                                         "2a01:4f8:cc:3::7": {"eve", "luis"}})
        self.patch(response, "_compromised_accounts", lambda: {"eve"})
        t = response._now().timestamp()
        config.write_json(config.state_dir() / "ssh-peers.json",
                          {"2a01:4f8:dd:1::1": {"seen": 3, "last": t - 60}, "2a01:4f8:dd:2::1": {"seen": 1, "last": t},
                           "2a01:4f8:dd:3::1": {"seen": 5, "last": t - 3600}})
        self.assertEqual(response._legit_origins(), {"2a01:4f8:cc:1::5", "2a01:4f8:cc:3::7", "2a01:4f8:dd:1::1"})
        self.patch(response, "_compromised_accounts", lambda: {"*"})   # sin saberlo: la base no exime a nadie
        self.assertEqual(response._legit_origins(), {"2a01:4f8:dd:1::1"})
        self.patch(response, "_baseline_pairs", lambda: {})   # base sin sellar: _baseline_pairs no da nada
        self.patch(response, "_compromised_accounts", lambda: set())
        self.assertEqual(response._legit_origins(), {"2a01:4f8:dd:1::1"})

    def test_rotating_inside_a_64_with_the_ceiling_full_blocks_the_64(self):
        """V1, prueba [r6]: techo lleno y 40 direcciones del mismo /64. Antes: 40 frenos y ninguna red. Ahora la
        reincidencia se anota también al frenar: a la tercera, su /64 entero, y lo demás ya está cubierto."""
        self.full()
        outs = self.rotate("2a01:4f8:aa:1::")
        nets = [c for c in self.nft_adds() if "block_net6" in c]
        self.assertEqual(len(nets), 1, self.nft_adds())
        self.assertIn("2a01:4f8:aa:1::/64", nets[0])
        self.assertTrue(all("ya cubierta" in o["status"] for o in outs[3:]), [o["status"] for o in outs[:5]])
        self.assertLessEqual(sum(1 for b in response._load_blocks()
                                 if (b.get("revert") or {}).get("tool") == "nft_sshslow"), 3)

    def test_rotating_inside_a_24_with_the_ceiling_full_blocks_the_24(self):
        self.full()
        outs = self.rotate("77.239.126.")
        self.assertTrue([c for c in self.nft_adds() if "block_net4" in c and "77.239.126.0/24" in c])
        self.assertTrue(all("ya cubierta" in o["status"] for o in outs[3:]))

    def test_a_64_with_someone_legitimate_inside_is_slowed_per_address_not_as_a_whole(self):
        """V1/X2: si en la red hay algo legítimo de este host, no se bloquea; y su /64 tampoco comparte un límite (las
        direcciones temporales de quien administra rotan dentro de él): cada dirección del atacante, su propio freno."""
        self.full()
        self.patch(response, "_known_origins", lambda: {"2a01:4f8:aa:2::99"})
        self.patch(response, "_legit_origins", lambda: {"2a01:4f8:aa:2::99"})
        outs = self.rotate("2a01:4f8:aa:2::", n=8)
        adds = " ".join(self.nft_adds())
        self.assertFalse([c for c in self.nft_adds() if "block_net" in c or "sshslow6n" in c], adds)
        self.assertTrue(all(f"sshslow6 {{ 2a01:4f8:aa:2::{i:x} timeout" in adds for i in range(1, 9)), adds)
        self.assertTrue(all(o["revert"]["tool"] == "nft_sshslow" for o in outs), [o["status"] for o in outs[:3]])
        with self.assertRaises(ValueError):
            response.nft._net64_of({"net": "2a01:4f8:aa::/48"})

    def legit64(self, ip="2a01:4f8:aa:2::99"):
        self.patch(response, "_known_origins", lambda: {ip})
        self.patch(response, "_legit_origins", lambda: {ip})

    def test_rotating_inside_a_legitimate_64_with_the_ceiling_full_is_capped(self):
        """Y1: en un /64 con algo legítimo dentro, frenos por dirección solo hasta NET64_ADDR_MAX; la siguiente
        dirección frena el /64 entero (menos las direcciones exactas de lo legítimo) y lo demás queda cubierto. Antes,
        cada dirección nueva traía sus intentos gratis y un solo /64 llenaba los frenos de todos."""
        self.full()
        self.legit64()
        outs = self.rotate("2a01:4f8:aa:2::", n=30)
        tools = [o["revert"]["tool"] for o in outs]
        cap = response.NET64_ADDR_MAX
        self.assertEqual(tools[:cap], ["nft_sshslow"] * cap)
        self.assertEqual(tools[cap], "nft_sshslownet", outs[cap]["status"])
        self.assertIn("las direcciones exactas", outs[cap]["status"])
        self.assertTrue(all("ya estaba frenada" in o["status"] for o in outs[cap + 1:]))   # Z1: cada nueva lo renueva
        self.assertFalse([c for c in self.nft_adds() if "block_net" in c])
        self.assertEqual(sum(1 for b in response._load_blocks()
                             if (b.get("revert") or {}).get("tool") == "nft_sshslow"), cap)

    def test_the_brake_of_a_crowded_legitimate_64_is_the_whole_64(self):
        """Y1: también al esperar con el techo lleno (_when_full), un /64 legítimo con NET64_ADDR_MAX direcciones ya
        frenadas se frena entero."""
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        self.patch(response, "_nft_setup_sshslow_net", lambda: True)
        self.legit64()
        now = datetime.now(timezone.utc)
        for i in range(1, response.NET64_ADDR_MAX + 1):
            response.register_block(brute(f"2a01:4f8:aa:2::{i:x}"), {"tool": "nft_sshslow", "ip": f"2a01:4f8:aa:2::{i:x}"},
                                    ttl_min=60, now=now)
        status, rv = response.netmem._when_full(brute("2a01:4f8:aa:2::ff"), "2a01:4f8:aa:2::ff", {}, now)
        self.assertEqual(rv["tool"], "nft_sshslownet", status)

    def test_rotating_inside_a_legitimate_64_with_room_does_not_fill_the_blocks(self):
        """Y1: con el techo libre, lo mismo con los bloqueos por dirección: pasado el tope, el freno del /64 entero."""
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        self.patch(response, "_nft_setup_sshslow_net", lambda: True)
        self.patch(response, "_nft_setup_net", lambda: True)
        self.legit64()
        outs = self.rotate("2a01:4f8:aa:2::", n=20)
        cap = response.NET64_ADDR_MAX
        self.assertEqual([o["revert"]["tool"] for o in outs[:cap]], ["nft_ip"] * cap)
        self.assertEqual(outs[cap]["revert"]["tool"], "nft_sshslownet", outs[cap]["status"])
        self.assertTrue(all("ya estaba frenada" in o["status"] for o in outs[cap + 1:]))   # Z1: cada nueva lo renueva
        self.assertEqual(sum(1 for b in response._load_blocks() if (b.get("revert") or {}).get("tool") == "nft_ip"), cap)

    def test_another_service_inside_a_legitimate_64_keeps_its_block_and_spends_quota_per_address(self):
        """Y1: el freno del /64 es de SSH; contra otro servicio (SMB) cada dirección sigue con su bloqueo, y en un /64
        que no se bloquea entero cada dirección gasta su cupo (fuera, el /64 cuenta una vez)."""
        self.patch(response, "_nft_setup_sshslow_net", lambda: True)
        self.legit64()
        cap = response.NET64_ADDR_MAX
        outs = [response.handle(brute(f"2a01:4f8:aa:2::{i:x}", service="smb"), enforce=True, cfg={},
                                now=datetime.now(timezone.utc)) for i in range(1, cap + 4)]
        self.assertTrue(all(o["revert"]["tool"] == "nft_ip" for o in outs), [o["status"] for o in outs[-2:]])
        entries = [{"cls": "ip", "origin": f"ip:2a01:4f8:aa:2::{i:x}"} for i in range(1, 6)] + \
                  [{"cls": "ip", "origin": f"ip:2a01:4f8:bb:3::{i:x}"} for i in range(1, 6)]
        self.assertEqual(response.blocking._used(entries, "ip"), 5 + 1)

    def test_only_the_exact_legitimate_addresses_skip_the_brake_of_their_64(self):
        """Y1: la excepción del freno del /64 son las direcciones exactas de lo legítimo, no su /64; con un /64 frenado,
        se pone al día en cada barrido (una sesión de administración que empieza después) y solo si cambió."""
        legit = {"2a01:4f8:aa:2::99"}
        self.patch(response, "_legit_origins", lambda: set(legit))
        self.assertEqual(response.nft._sshslow_ok6(), ["2a01:4f8:aa:2::99"])
        self.assertIsNone(response.refresh_sshslow_ok())   # sin ningún /64 frenado, nada
        response.register_block(brute("2a01:4f8:aa:2::5"), {"tool": "nft_sshslownet", "net": "2a01:4f8:aa:2::/64"},
                                ttl_min=60)
        scripts = []

        def run(argv, **kw):
            if list(argv[:2]) == ["nft", "-f"]:
                scripts.append(kw.get("input") or "")
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        self.patch(response.subprocess, "run", run)
        response.nft._OK6_APPLIED.clear()
        self.assertTrue(response.refresh_sshslow_ok())
        self.assertTrue(response.refresh_sshslow_ok())   # igual: no se reescribe
        legit.add("2a01:4f8:aa:2::77")                    # la dirección temporal de una sesión nueva
        self.assertTrue(response.refresh_sshslow_ok())
        self.assertEqual(len(scripts), 2, scripts)
        self.assertIn("add element inet arx sshslow_ok6n { 2a01:4f8:aa:2::77, 2a01:4f8:aa:2::99 }", scripts[-1])

    def test_a_network_is_protected_only_by_what_is_still_legitimate(self):
        """Y2: la red entera se protege con lo mismo que exime del freno (_legit_origins): el origen de una cuenta ya
        contenida, o de una base sin sellar, ya no la salva de bloquearse entera."""
        self.patch(response, "VERIFIED_ACTIVE_MAX", 3)
        self.patch(response, "_nft_setup_net", lambda: True)
        self.patch(response, "_known_origins", lambda: {"77.239.127.10"})
        self.patch(response, "_legit_origins", lambda: set())
        now = datetime.now(timezone.utc)
        for i in range(3):
            out = response.handle(brute(f"77.239.127.{20 + i}"), enforce=True, cfg={}, now=now)
        self.assertIn("77.239.127.0/24", out["status"])

    def legit_brake(self):
        """Un /64 legítimo (ana entra desde 2a01:4f8:aa:2::99) con ocho direcciones del atacante ya bloqueadas: la
        novena pone el freno del /64 entero. Devuelve lo que contestó."""
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        self.patch(response, "_nft_setup_sshslow_net", lambda: True)
        self.patch(response, "_nft_setup_net", lambda: True)
        self.legit64()
        self.patch(response, "_baseline_pairs", lambda: {"2a01:4f8:aa:2::99": {"ana"}})
        self.patch(response, "_compromised_accounts", lambda: set())
        self.patch(response, "_recent_admin_logins", lambda bad=None: {})
        self.t0 = datetime.now(timezone.utc)
        outs = [response.handle(brute(f"2a01:4f8:aa:2::{i:x}"), enforce=True, cfg={}, now=self.t0)
                for i in range(1, response.NET64_ADDR_MAX + 2)]
        return outs[-1]

    def net64_record(self):
        return next(b for b in response._load_blocks() if (b.get("revert") or {}).get("tool") == "nft_sshslownet")

    def test_the_brake_of_a_legitimate_64_is_short_and_says_who_and_how_to_lift_it(self):
        """Z1: el freno del /64 legítimo dura LEGIT64_TTL_MIN (no las 6 h del freno por dirección), y su aviso (alto)
        nombra la red, dice que es desde la que entra ana, que lo probable es una máquina comprometida dentro, y cómo
        levantarlo."""
        out = self.legit_brake()
        self.assertEqual(out["revert"]["tool"], "nft_sshslownet", out["status"])
        self.assertEqual(out["finding"]["sev"] if "finding" in out else "high", "high")
        for text in ("2a01:4f8:aa:2::/64", "ana", "comprometida", "«Deshacer»", "arx unblock 2a01:4f8:aa:2::/64"):
            self.assertIn(text, out["status"])
        b = self.net64_record()
        span = response._base._parse_dt(b["expires_at"]) - response._base._parse_dt(b["applied_at"])
        self.assertEqual(span, timedelta(minutes=response.LEGIT64_TTL_MIN))
        self.assertLess(response.LEGIT64_TTL_MIN, response.SSHSLOW_TTL_MIN)
        self.assertEqual(b["ips"], ["2a01:4f8:aa:2::9"])

    def test_only_a_new_address_with_failures_renews_it(self):
        """Z1: con el freno puesto, una dirección que ya tiene el suyo (aunque sus fallos sigan subiendo) no lo renueva;
        un escaneo (solo SYN) tampoco; una dirección nueva de la red con fallos verificados, sí: LEGIT64_TTL_MIN desde
        ahora."""
        self.legit_brake()
        first = self.net64_record()["expires_at"]
        later = self.t0 + timedelta(minutes=10)
        response.handle(brute("2a01:4f8:aa:2::1", fails=40), enforce=True, cfg={}, now=later)
        response.handle(brute("2a01:4f8:aa:2::9", fails=30), enforce=True, cfg={}, now=later)   # la que lo puso
        response.handle(scan("2a01:4f8:aa:2::51"), enforce=True, cfg={}, now=later)
        self.assertEqual(self.net64_record()["expires_at"], first)
        self.assertEqual(self.net64_record()["ips"], ["2a01:4f8:aa:2::9"])
        out = response.handle(brute("2a01:4f8:aa:2::52"), enforce=True, cfg={}, now=later)
        self.assertIn("ya estaba frenada", out["status"])
        b = self.net64_record()
        self.assertAlmostEqual(response._base._parse_dt(b["expires_at"]).timestamp(),
                               (later + timedelta(minutes=response.LEGIT64_TTL_MIN)).timestamp(), delta=1)
        self.assertEqual(b["ips"], ["2a01:4f8:aa:2::52", "2a01:4f8:aa:2::9"])

    def test_an_address_with_its_own_brake_does_not_renew_it(self):
        """Z1: con el techo lleno, las ocho primeras tienen su freno por dirección; sus fallos siguientes no renuevan el
        del /64."""
        self.full()
        self.legit64()
        self.patch(response, "_recent_admin_logins", lambda bad=None: {})
        outs = self.rotate("2a01:4f8:aa:2::", n=response.NET64_ADDR_MAX + 1)
        self.assertEqual(outs[-1]["revert"]["tool"], "nft_sshslownet", outs[-1]["status"])
        first = self.net64_record()["expires_at"]
        response.handle(brute("2a01:4f8:aa:2::1", fails=40), enforce=True, cfg={},
                        now=datetime.now(timezone.utc) + timedelta(minutes=10))
        self.assertEqual(self.net64_record()["expires_at"], first)
        self.assertEqual(self.net64_record()["ips"], [f"2a01:4f8:aa:2::{response.NET64_ADDR_MAX + 1:x}"])

    def test_lifting_it_by_hand_is_not_undone_by_the_failures_of_before(self):
        """Z1: «arx unblock <red>» lo levanta; lo que lo puso no lo vuelve a poner (ni la misma huella, ni más fallos de
        esa dirección). Una dirección nueva de la red con fallos verificados, sí."""
        self.legit_brake()
        response.handle(brute("2a01:4f8:aa:2::52"), enforce=True, cfg={}, now=self.t0)   # una nueva lo renovó
        ok, msg = response.unblock("2a01:4f8:aa:2::/64", now=self.t0)
        self.assertTrue(ok, msg)
        self.assertFalse([b for b in response._load_blocks() if (b.get("revert") or {}).get("tool") == "nft_sshslownet"])
        later = self.t0 + timedelta(minutes=5)
        for f in (brute(f"2a01:4f8:aa:2::{response.NET64_ADDR_MAX + 1:x}"),
                  brute(f"2a01:4f8:aa:2::{response.NET64_ADDR_MAX + 1:x}", fails=30),
                  brute("2a01:4f8:aa:2::52", fails=30)):
            out = response.handle(f, enforce=True, cfg={}, now=later)
            self.assertNotEqual((out.get("revert") or {}).get("tool"), "nft_sshslownet", out["status"])
        out = response.handle(brute("2a01:4f8:aa:2::53"), enforce=True, cfg={}, now=later)
        self.assertEqual(out["revert"]["tool"], "nft_sshslownet", out["status"])

    def test_a_brake_put_again_before_the_old_record_is_collected_is_lifted_whole(self):
        """Z1 (visto en el lab): el freno caduca en el núcleo, su registro aún no se ha recogido y otra dirección lo
        vuelve a poner. La renovación solo toca el vigente, y «arx unblock <red>» los levanta todos (son un solo
        elemento), sin pedir que se concrete."""
        self.legit_brake()
        later = self.t0 + timedelta(minutes=response.LEGIT64_TTL_MIN + 5)
        out = response.handle(brute("2a01:4f8:aa:2::54"), enforce=True, cfg={}, now=later)
        self.assertEqual(out["revert"]["tool"], "nft_sshslownet", out["status"])
        recs = [b for b in response._load_blocks() if (b.get("revert") or {}).get("tool") == "nft_sshslownet"]
        self.assertEqual(sorted(tuple(b["ips"]) for b in recs), [("2a01:4f8:aa:2::54",), ("2a01:4f8:aa:2::9",)])
        ok, msg = response.unblock("2a01:4f8:aa:2::/64", now=later)
        self.assertTrue(ok, msg)
        self.assertFalse([b for b in response._load_blocks() if (b.get("revert") or {}).get("tool") == "nft_sshslownet"])

    def test_admin_logins_of_the_last_day_are_spared_by_their_exact_address(self):
        """Z1: un acceso de administración con éxito (con llave, verificado) de las últimas 24 h exime su dirección
        exacta: la temporal de ayer del portátil entra hoy aunque su /64 esté frenado. No los de más de un día, ni los
        de una cuenta comprometida, ni los de una cuenta que no administra."""
        from arx.modules import sensors
        t = response._now().timestamp()
        slow_mem = {"2a01:4f8:aa:2::77": {"ok": t - 3600, "oku": ["ana"]},
                    "2a01:4f8:aa:2::78": {"ok": t - 2 * 86400, "oku": ["ana"]},
                    "2a01:4f8:aa:2::79": {"ok": t - 60, "oku": ["eve"]},
                    "2a01:4f8:aa:2::80": {"ok": t - 60, "oku": ["web"]},
                    "2a01:4f8:aa:2::81": {"ok": t - 60}}
        self.patch(sensors, "_win_read", lambda name, default=None: slow_mem if name == "auth_slow" else default)
        self.patch(response.accounts_lock, "_admin_accounts", lambda: {"ana", "eve"})
        self.patch(response, "_compromised_accounts", lambda: {"eve"})
        self.patch(response, "_baseline_pairs", lambda: {})
        self.assertEqual(response._legit_origins(), {"2a01:4f8:aa:2::77"})
        self.assertEqual(response.nft._sshslow_ok6(), ["2a01:4f8:aa:2::77"])
        self.assertEqual(response._legit_people(ipaddress.ip_network("2a01:4f8:aa:2::/64")), ["ana"])

    def test_the_brakes_per_address_have_their_own_ceiling(self):
        """V1: llenos los frenos por dirección, en IPv6 se frena el /64 de la nueva; en IPv4 queda vigilada."""
        self.full()
        self.patch(response, "SSHSLOW_ACTIVE_MAX", 1)
        now = datetime.now(timezone.utc)
        response.handle(brute("203.0.113.130"), enforce=True, cfg={}, now=now)
        v6 = response.handle(brute("2a01:4f8:bb:7::1"), enforce=True, cfg={}, now=now)
        self.assertEqual(v6["revert"]["tool"], "nft_sshslownet", v6["status"])
        v4 = response.handle(brute("198.51.100.131"), enforce=True, cfg={}, now=now)
        self.assertFalse(v4.get("revert"), v4["status"])
        self.assertIn("vigilada", v4["status"])

    def test_strength_cannot_be_inflated_cheaply(self):
        """R1: doblar los fallos suma uno, y los nombres inventados cuentan hasta unos pocos."""
        s = response.proof_strength
        self.assertEqual(s(brute("1.2.3.4", fails=24)) - s(brute("1.2.3.4", fails=12)), 1)
        self.assertEqual(s(brute("1.2.3.4", fails=12, invalid_users=list("abcdefgh"))),
                         s(brute("1.2.3.4", fails=12, invalid_users=list("abcd"))))
        self.assertLess(s(brute("1.2.3.4", fails=5000, invalid_users=list("abcdefgh"))), 20)


class OldBlockSetsGetACeiling(unittest.TestCase):
    """M2: los sets block_ipv4/6 de antes (sin `size`) se recrean con techo en UNA transacción, con sus elementos y sus
    reglas en el mismo sitio de cada cadena."""
    LISTING = ("table inet arx { # handle 1\n"
               "\tset block_ipv4 { # handle 5\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t}\n"
               "\tset block_ipv6 { # handle 6\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n"
               "\tchain input { # handle 2\n\t\ttype filter hook input priority filter; policy accept;\n"
               "\t\tip saddr . tcp sport @c2_out4 drop # handle 10\n"
               "\t\ttcp dport @block_tcp drop # handle 11\n"
               "\t\tip saddr @block_ipv4 drop # handle 12\n"
               "\t\tip6 saddr @block_ipv6 drop # handle 13\n"
               "\t\ttcp flags & (syn | ack) == syn add @scan4 { ip saddr . tcp dport } # handle 14\n\t}\n"
               "\tchain forward { # handle 3\n\t\ttype filter hook forward priority filter; policy accept;\n"
               "\t\tip saddr @block_ipv4 drop # handle 20\n"
               "\t\tip6 saddr @block_ipv6 drop # handle 21\n\t}\n}\n")

    def setUp(self):
        from arx.modules.response import nft
        self.nft, self.scripts = nft, []
        p = mock.patch.object(nft, "_migration", {"tried": float("-inf"), "done_at": float("-inf")})
        p.start()   # lo que la migración apunta en memoria no pasa a otras pruebas
        self.addCleanup(p.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR"):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, k)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        sets = {"block_ipv4": [{"elem": {"val": "203.0.113.7", "timeout": 3660, "expires": 1234}}, "198.51.100.9"],
                "block_ipv6": [{"elem": {"val": "2a01:4f8::1", "timeout": 600, "expires": 0}}]}

        class R:
            def __init__(self, out="", rc=0):
                self.stdout, self.stderr, self.returncode = out, "", rc

        def run(argv, **kw):
            argv = list(argv)
            if argv[:3] == ["nft", "-a", "-t"]:
                return R(self.LISTING)
            if argv[:4] == ["nft", "-j", "list", "set"]:
                return R(json.dumps({"nftables": [{"set": {"name": argv[-1], "elem": sets[argv[-1]]}}]}))
            if argv[:2] == ["nft", "-f"]:
                self.scripts.append(kw.get("input") or "")
                return R()
            return R(rc=1)
        p = mock.patch.object(nft.runcmd, "run", run)
        p.start()
        self.addCleanup(p.stop)

    def test_one_transaction_with_everything_in_its_place(self):
        self.assertTrue(self.nft.migrate_block_sets(self.LISTING))
        self.assertEqual(len(self.scripts), 1)
        lines = self.scripts[0].splitlines()
        self.assertEqual(lines[:4], ["delete rule inet arx input handle 12", "delete rule inet arx input handle 13",
                                     "delete rule inet arx forward handle 20", "delete rule inet arx forward handle 21"])
        self.assertIn("add set inet arx block_ipv4 { type ipv4_addr; flags timeout; size 65536; }", lines)
        self.assertIn("add element inet arx block_ipv4 { 203.0.113.7 timeout 1234s, 198.51.100.9 }", lines)
        self.assertFalse([x for x in lines if "2a01:4f8::1" in x])   # el que ya caducaba no vuelve
        # las reglas, en su sitio: tras la 11 en input (en orden) y arriba del todo en forward
        self.assertEqual(lines[-4:], ["add rule inet arx input position 11 ip6 saddr @block_ipv6 drop",
                                      "add rule inet arx input position 11 ip saddr @block_ipv4 drop",
                                      "insert rule inet arx forward ip6 saddr @block_ipv6 drop",
                                      "insert rule inet arx forward ip saddr @block_ipv4 drop"])
        self.assertLess(lines.index("delete set inet arx block_ipv4"),
                        lines.index("add set inet arx block_ipv4 { type ipv4_addr; flags timeout; size 65536; }"))

    def test_nothing_to_do_once_they_have_their_ceiling(self):
        done = self.LISTING.replace("flags timeout\n", "size 65536\n\t\tflags timeout\n")
        self.assertIsNone(self.nft.migrate_block_sets(done))
        self.assertEqual(self.scripts, [])

    def test_what_was_being_added_at_the_same_time_goes_in(self):
        """R4: lo que el registro ya tiene (o anotó como intención) y aún no está en el kernel entra en la transacción."""
        from arx.modules.response import blocking
        now = datetime.now(timezone.utc)
        rec = {"fp": "x", "kind": "auth_bruteforce", "revert": {"tool": "nft_ip", "ip": "203.0.113.99"},
               "expires_at": (now + timedelta(minutes=30)).isoformat()}
        with mock.patch.object(blocking, "_load_blocks", lambda: [rec]), \
                mock.patch.object(self.nft.intents, "_load_intents", lambda: []):
            self.assertTrue(self.nft.migrate_block_sets(self.LISTING))
        add = next(x for x in self.scripts[0].splitlines() if x.startswith("add element inet arx block_ipv4"))
        self.assertIn("203.0.113.99 timeout", add)

    def test_what_arrives_while_the_transaction_is_built_is_put_back_at_once(self):
        """R4: un bloqueo anotado justo después de leer el registro, y añadido al set viejo antes de que se cambiara,
        vuelve al set nuevo en el acto (sin esperar al barrido ni anunciarse como un borrado)."""
        from arx.modules.response import blocking
        now = datetime.now(timezone.utc)
        late = {"fp": "y", "kind": "auth_bruteforce", "revert": {"tool": "nft_ip", "ip": "203.0.113.77"},
                "expires_at": (now + timedelta(minutes=30)).isoformat()}
        reads = []

        def load():
            reads.append(1)
            return [late] if len(reads) > 1 else []   # la primera lectura (al preparar) aún no lo ve
        with mock.patch.object(blocking, "_load_blocks", load), \
                mock.patch.object(self.nft.intents, "_load_intents", lambda: []):
            self.assertTrue(self.nft.migrate_block_sets(self.LISTING))
        self.assertEqual(len(self.scripts), 2)
        self.assertNotIn("203.0.113.77", self.scripts[0])
        self.assertIn("add element inet arx block_ipv4 { 203.0.113.77 timeout", self.scripts[1])

    def test_more_elements_than_the_ceiling_get_a_bigger_one_and_a_rejection_is_said(self):
        """R3: un host con más elementos que el techo no se queda sin techo; y un rechazo de nft se dice."""
        self.assertGreaterEqual(self.nft._sized(70_000), 140_000)
        self.assertEqual(self.nft._sized(10), 65536)
        with mock.patch.object(self.nft.runcmd, "run", lambda argv, **kw: type("R", (), {
                "returncode": 1 if list(argv[:2]) == ["nft", "-f"] else 0, "stderr": "Error: Could not process rule",
                "stdout": self.LISTING if list(argv[:3]) == ["nft", "-a", "-t"] else
                json.dumps({"nftables": [{"set": {"name": argv[-1], "elem": []}}]})})()), \
                mock.patch.object(self.nft.config, "state_dir", lambda: __import__("pathlib").Path(self.tmp)):
            self.assertFalse(self.nft.migrate_block_sets(self.LISTING))
            self.assertIn("Could not process rule", self.nft.migration_problem()["error"])

    def test_a_stale_warning_goes_away_once_the_sets_have_their_ceiling(self):
        """S3: si los sets se arreglaron por otro camino, el aviso de un rechazo viejo no se queda para siempre."""
        with mock.patch.object(self.nft.config, "state_dir", lambda: __import__("pathlib").Path(self.tmp)):
            self.nft._migration_failed("Error: viejo")
            self.assertTrue(self.nft.migration_problem())
            done = self.LISTING.replace("flags timeout\n", "size 65536\n\t\tflags timeout\n")
            self.assertIsNone(self.nft.migrate_block_sets(done))
            self.assertIsNone(self.nft.migration_problem())

    def test_a_busy_lock_does_not_break_the_setup(self):
        """S4: el cerrojo ocupado durante la migración: el montaje sigue, y se reintenta en el siguiente."""
        def busy(*a, **k):
            raise self.nft.config.LockTimeout("ocupado")
        with mock.patch.object(self.nft, "migrate_block_sets", busy), \
                mock.patch.object(self.nft, "_table_listing", lambda: self.LISTING), \
                mock.patch.object(self.nft, "_run_nft_cmds", lambda cmds, own=False: True), \
                mock.patch.object(self.nft, "ensure_own_exemption", lambda listing: None):
            self.assertTrue(self.nft._nft_setup())
        # V3: no en la llamada siguiente (esperaría otra vez el cerrojo), sino en el barrido siguiente
        left = self.nft.MIGRATE_RETRY_S - (time.monotonic() - self.nft._migration["tried"])
        self.assertTrue(0 < left <= self.nft.MIGRATE_DEFER_S, left)

    def test_the_migration_waits_for_the_lock_only_briefly(self):
        """V3: el cerrojo de la migración se espera poco."""
        seen = []

        class Lock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with mock.patch.object(self.nft.config, "locked", lambda name="state", timeout=None: seen.append(timeout) or Lock()), \
                mock.patch.object(self.nft, "_migrate", lambda todo: True):
            self.assertTrue(self.nft.migrate_block_sets(self.LISTING))
        self.assertEqual(seen, [self.nft.MIGRATE_LOCK_S])

    def test_durations_of_the_text_listing(self):
        self.assertEqual(self.nft._seconds("1h2m3s500ms"), 3724)
        self.assertEqual(self.nft._seconds("59m58s888ms"), 3599)


def vol(ip, users=("root",), **target):
    """Lo que escribe el sensor de sshd (ráfaga): automático por volumen, con las cuentas que probó."""
    return brute(ip, user=users[0], volume=True, users=list(users), **target)


class KnownOrigins(Isolated):
    """C1 y A1: el origen de un acceso que la base sellada conoce (o que entró con llave) solo exime lo automático por
    volumen contra sus mismas cuentas; nunca lo que decide una persona, la IA, Tier 2 ni una intrusión."""
    IP = "203.0.113.50"

    def setUp(self):
        super().setUp()
        self.patch(response, "_baseline_pairs", lambda: {self.IP: {"ana"}})
        self.now = datetime.now(timezone.utc)

    def blocked(self, ip=None):
        return [c for c in self.nft_adds() if (ip or self.IP) in c]

    def test_a_burst_on_its_own_accounts_is_alert_only(self):
        out = response.handle(vol(self.IP, users=("ana",)), enforce=True, cfg={}, now=self.now)
        self.assertEqual(out["tier"], 0, out["status"])
        self.assertIn("con estas mismas cuentas", out["status"])
        self.assertEqual(self.blocked(), [])

    def test_other_or_nonexistent_accounts_from_there_get_a_short_block(self):
        for i, f in enumerate((vol(self.IP, users=("root", "ana")), vol(self.IP, users=("ana",), invalid_users=["oracle"]))):
            self.calls.clear()
            response._save_blocks([])
            out = response.handle({**f, "fp_key": f"{f['fp_key']}|{i}"}, enforce=True, cfg={}, now=self.now)
            # S1: ni un /32 ni la escalera: sus conexiones SSH nuevas, frenadas; quien administra sigue entrando
            self.assertEqual(out["revert"]["tool"], "nft_sshslow", out["status"])
            self.assertIn(f"sshslow4 {{ {self.IP} timeout 361m }}", self.blocked()[-1])
            self.assertFalse([c for c in self.blocked() if "block_ipv4" in c])
            self.assertIn(f"arx unblock {self.IP}", out["status"])
        self.assertEqual(response.repeat_ttl(self.IP, self.now), 60)

    def test_a_key_login_vouches_only_for_its_account(self):
        f = vol("203.0.113.60", users=("deploy",), known=True, key_users=["deploy"])
        self.assertEqual(response.handle(f, enforce=True, cfg={}, now=self.now)["tier"], 0)
        g = vol("203.0.113.60", users=("root",), known=True, key_users=["deploy"])
        self.assertTrue(response.handle(g, enforce=True, cfg={}, now=self.now).get("revert"))

    def test_a_contained_account_vouches_for_nothing(self):
        response._save_blocks([{"fp": "lock", "detail": "cuenta", "expires_at": None,
                                "revert": {"tool": "usermod", "user": "ana", "uid": 1001}}])
        out = response.handle(vol(self.IP, users=("ana",)), enforce=True, cfg={}, now=self.now)
        self.assertTrue(out.get("revert"), out["status"])

    def test_a_guessed_password_on_its_own_pair_waits_for_a_person(self):
        g = {"kind": "credential_guessed", "sev": "crit", "detail": "adivinada", "fp_key": "credential_guessed|ssh|ana",
             "target": {"ip": self.IP, "user": "ana", "volume": True, "users": ["ana"]}}
        out = response.handle(g, enforce=True, cfg={}, now=self.now)
        self.assertEqual(out["tier"], 2, out["status"])
        self.assertTrue(out.get("pending_id"))
        self.assertEqual(self.blocked(), [])
        other = {**g, "fp_key": "credential_guessed|ssh|bob", "target": {**g["target"], "user": "bob",
                                                                           "users": ["bob", "root"]}}
        self.assertTrue(response.handle(other, enforce=True, cfg={}, now=self.now).get("revert"))

    def test_what_a_person_the_ai_tier2_or_an_intrusion_decides_blocks_as_before(self):
        from arx.ai import operator as op
        from arx.modules.response import accounts_lock, identity
        # el origen de una intrusión confirmada (y el de la sesión cerrada de root)
        self.assertIn("bloqueada", accounts_lock._block_origin(self.IP, "ana", {}, indefinite=True))
        self.calls.clear()
        self.assertIn(self.IP, accounts_lock._block_origin(self.IP, "root", {}, locked=False))
        # `arx block` y el botón de Telegram
        ok, msg = identity.block_source(self.IP, by="ana")
        self.assertTrue(ok, msg)
        # la IA, también con tu palabra
        response._save_blocks([])
        ok, msg = op._block_ip(self.IP, vol(self.IP, users=("ana",)), {})
        self.assertTrue(ok, msg)
        self.assertIsNone(op.refusal("block_origin", vol(self.IP, users=("ana",)), {}))
        # Tier 2 autorizado sobre el mismo hallazgo automático
        response._save_blocks([])
        done = response._execute_tier2(vol(self.IP, users=("ana",)))
        self.assertNotIn("protegido", done)
        self.assertTrue(self.blocked())

    def test_the_exemption_stops_where_a_mistake_ends(self):
        """N2: muchos fallos contra su propia cuenta no son un despiste: bloqueo corto; y una contraseña adivinada tras
        muchos fallos se bloquea, no espera a una persona."""
        few = vol(self.IP, users=("ana",), fails=response.CLEAR_FAILS - 1)
        self.assertEqual(response.handle(few, enforce=True, cfg={}, now=self.now)["tier"], 0)
        many = {**vol(self.IP, users=("ana",), fails=5000), "fp_key": "many"}
        out = response.handle(many, enforce=True, cfg={}, now=self.now)
        self.assertEqual(out["revert"]["tool"], "nft_sshslow", out["status"])
        slow_many = {"kind": "auth_bruteforce", "sev": "high", "detail": "lenta", "fp_key": "lenta-many",
                     "target": {"ip": "203.0.113.51", "user": "ana", "users": ["ana"], "slow": True, "volume": True,
                                "fails": sensors.SLOW_FAILS}}
        self.patch(response, "_baseline_pairs", lambda: {self.IP: {"ana"}, "203.0.113.51": {"ana"}})
        self.assertTrue(response.handle(slow_many, enforce=True, cfg={}, now=self.now).get("revert"))
        g = {"kind": "credential_guessed", "sev": "crit", "detail": "adivinada", "fp_key": "cg-few",
             "target": {"ip": "203.0.113.52", "user": "ana", "volume": True, "users": ["ana"],
                        "fails": sensors.GUESSED_AFTER + 1}}
        self.patch(response, "_baseline_pairs", lambda: {"203.0.113.52": {"ana"}, "203.0.113.53": {"ana"}})
        self.assertEqual(response.handle(g, enforce=True, cfg={}, now=self.now)["tier"], 2)
        g2 = {**g, "fp_key": "cg-many", "target": {**g["target"], "ip": "203.0.113.53", "fails": 5000}}
        self.assertTrue(response.handle(g2, enforce=True, cfg={}, now=self.now).get("revert"))

    def test_someone_behind_the_operators_nat_does_not_lock_the_operator_out(self):
        """S1: una llave de ana desde la IP, y otra persona tras el mismo NAT prueba root. Antes: la IP entera bloqueada
        60 min en todos los puertos. Ahora: sus conexiones SSH nuevas, frenadas; nada más."""
        f = vol("203.0.113.61", users=("root",), known=True, key_users=["ana"])
        out = response.handle(f, enforce=True, cfg={}, now=self.now)
        self.assertEqual(out["revert"]["tool"], "nft_sshslow", out["status"])
        self.assertFalse([c for c in self.nft_adds() if "block_ipv4" in c and "203.0.113.61" in c])
        again = response.handle({**f, "fp_key": f"{f['fp_key']}|otra"}, enforce=True, cfg={}, now=self.now)
        self.assertIn("ya frenada", again["status"])

    def ufw(self, rules, answer="Rule inserted", incoming="deny"):
        """Un ufw de mentira: `status numbered` con estas reglas y `status verbose` con esta política de entrada; lo que
        se añade contesta `answer`."""
        self.patch(response, "_nft_available", lambda: False)
        self.patch(runcmd, "tool", lambda c: "/usr/sbin/ufw" if c == "ufw" else None)
        self.patch(response, "_ufw_active", lambda: True)
        self.patch(response, "ssh_ports", lambda: {22, 2222})
        listing = "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n"
        listing += "".join(f"[{i:2}] {to:<26} {act:<11} {frm:<26}{('# ' + c) if c else ''}\n"
                           for i, (to, act, frm, c) in enumerate(rules, 1))

        class R:
            def __init__(self, out=""):
                self.stdout, self.stderr, self.returncode = out, "", 0

        def run(argv, *, timeout, **kw):
            self.calls.append(list(argv))
            if list(argv[:3]) == ["ufw", "status", "numbered"]:
                return R(listing)
            if list(argv[:3]) == ["ufw", "app", "info"]:   # los perfiles que trae el paquete de OpenSSH, y uno propio
                ports = {"OpenSSH": "22/tcp", "MiSSH": "22,2222/tcp"}.get(argv[3])
                return R(f"Profile: {argv[3]}\nTitle: x\nDescription: x\n\nPorts:\n  {ports}\n") if ports else \
                    type("E", (), {"stdout": "", "stderr": "ERROR: Could not find a profile matching", "returncode": 1})()
            if list(argv[:3]) == ["ufw", "status", "verbose"]:
                return R(f"Status: active\nLogging: on (low)\nDefault: {incoming} (incoming), allow (outgoing), "
                         "disabled (routed)\nNew profiles: skip\n")
            if argv[:1] == ["ufw"]:
                return R(answer)
            return R()
        self.patch(runcmd, "run", run)

    def test_without_nftables_ufw_slows_ssh_instead_of_cutting(self):
        """V2/W3: sin nftables, con ufw: `limit` (no un deny), en el sitio de la primera ALLOW de SSH, por detrás de un
        deny del administrador."""
        from arx.modules.response import actuators
        self.ufw([("Anywhere", "DENY IN", "198.51.100.0/24", None), ("22/tcp", "ALLOW IN", "Anywhere", None),
                  ("2222/tcp", "ALLOW IN", "Anywhere", None)])
        f = vol("203.0.113.62", users=("root",), known=True, key_users=["ana"])
        out = response.handle(f, enforce=True, cfg={}, now=self.now)
        self.assertEqual(out["revert"]["tool"], "ufw_limit", out["status"])
        ran = [" ".join(c) for c in self.calls if c[:1] == ["ufw"] and c[1] != "status"]
        self.assertIn("ufw insert 2 limit proto tcp from 203.0.113.62 to any port 22 comment arx", ran)
        self.assertIn("ufw insert 3 limit proto tcp from 203.0.113.62 to any port 2222 comment arx", ran)
        self.assertFalse([c for c in ran if " deny " in f" {c} " or "prepend" in c])
        self.assertEqual(response._revert_argv(out["revert"])[:4], ["ufw", "delete", "limit", "proto"])
        status = ("Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
                  "22/tcp                     LIMIT       203.0.113.62               # arx\n"
                  "2222/tcp                   LIMIT       203.0.113.62               # arx\n")
        with mock.patch.object(actuators.runcmd, "run", lambda *a, **k: type("R", (), {"stdout": status})()):
            self.assertTrue(actuators._ufw_has_rule(out["revert"]))

    def test_without_an_ssh_allow_a_limit_is_not_added(self):
        """W3: sin ninguna ALLOW que deje entrar a esa dirección por SSH, un `limit` lo abriría: no se pone."""
        self.ufw([("80/tcp", "ALLOW IN", "Anywhere", None)])
        out = response.handle(vol("203.0.113.63", users=("root",), known=True, key_users=["ana"]), enforce=True,
                              cfg={}, now=self.now)
        self.assertNotEqual((out.get("revert") or {}).get("tool"), "ufw_limit", out["status"])
        self.assertFalse([c for c in self.calls if c[:2] == ["ufw", "insert"]])
        # el perfil OpenSSH abre el 22, no el 2222: un `limit` en el 2222 lo abriría
        from arx.modules.response import actuators
        rules = [{"n": 1, "to": "OpenSSH", "action": "ALLOW", "from": "Anywhere", "comment": None, "v6": False}]
        self.assertEqual(actuators.ufw_limit_position("203.0.113.63", 22, rules), 1)   # su perfil: `ufw app info`
        self.assertIsNone(actuators.ufw_limit_position("203.0.113.63", 2222, rules))

    def test_a_limit_of_the_administrator_counts_as_an_allow(self):
        """X1: un `ufw limit 22/tcp` del administrador también deja entrar: el de esta dirección va en su sitio, no se
        cae al bloqueo."""
        self.ufw([("22/tcp", "LIMIT IN", "Anywhere", None), ("2222/tcp", "LIMIT IN", "Anywhere", None)])
        out = response.handle(vol("203.0.113.66", users=("root",), known=True, key_users=["ana"]), enforce=True,
                              cfg={}, now=self.now)
        self.assertEqual(out["revert"]["tool"], "ufw_limit", out["status"])
        ran = [" ".join(c) for c in self.calls if c[:1] == ["ufw"] and c[1] != "status"]
        self.assertIn("ufw insert 1 limit proto tcp from 203.0.113.66 to any port 22 comment arx", ran)
        self.assertIn("ufw insert 2 limit proto tcp from 203.0.113.66 to any port 2222 comment arx", ran)

    def test_with_incoming_allowed_by_policy_the_limit_goes_last(self):
        """X1: con la política de entrada en allow, SSH está abierto sin ninguna ALLOW: el limit va al final, detrás de
        lo del administrador (un deny suyo sigue mandando). Con deny, sin ALLOW, no se pone."""
        self.ufw([("Anywhere", "DENY IN", "198.51.100.0/24", None)], incoming="allow")
        out = response.handle(vol("203.0.113.67", users=("root",), known=True, key_users=["ana"]), enforce=True,
                              cfg={}, now=self.now)
        self.assertEqual(out["revert"]["tool"], "ufw_limit", out["status"])
        ran = [" ".join(c) for c in self.calls if c[:1] == ["ufw"] and c[1] != "status"]
        self.assertIn("ufw limit proto tcp from 203.0.113.67 to any port 22 comment arx", ran)
        self.assertIn("ufw limit proto tcp from 203.0.113.67 to any port 2222 comment arx", ran)
        self.assertFalse([c for c in ran if "insert" in c or "prepend" in c])

    def test_ufw_always_answers_in_c(self):
        """Arx lee lo que contesta ufw («Rule inserted», «Skipping», «Anywhere», la política), y ufw trae su catálogo en
        español («Regla agregada», «Saltando…»): una regla puesta se leería como ajena y quedaría sin registro. ufw se
        lanza siempre con el idioma C y sin LANGUAGE (que Python mira antes que LC_ALL), con el idioma del servicio que
        sea."""
        with mock.patch.dict(os.environ, {"LANG": "es_ES.UTF-8", "LANGUAGE": "es:en", "LC_ALL": "es_ES.UTF-8"}):
            _exe, env = runcmd.prepare(["ufw", "status", "verbose"])
        self.assertEqual(env.get("LC_ALL"), "C")
        self.assertFalse({"LANGUAGE", "LANG", "LC_MESSAGES"} & set(env))

    def test_a_limit_of_arx_without_a_record_is_swept_like_a_deny(self):
        """Un freno de SSH con ufw que ningún registro nombra (el registro se perdió) se quita por su especificación con
        el comentario, como un deny huérfano; el que sí está registrado y el del administrador se quedan."""
        self.ufw([("22/tcp", "LIMIT IN", "203.0.113.70", "arx"), ("2222/tcp", "LIMIT IN", "203.0.113.70", "arx"),
                  ("22/tcp", "LIMIT IN", "203.0.113.71", "arx"), ("22/tcp", "LIMIT IN", "203.0.113.72", None)])
        response.register_block({"kind": "auth_bruteforce", "detail": "x", "fp_key": "x"},
                                {"tool": "ufw_limit", "ip": "203.0.113.71", "ports": [22], "comment": "arx"})
        response._sweep_ufw()
        self.assertEqual([c for c in self.calls if c[:2] == ["ufw", "delete"]],
                         [["ufw", "delete", "limit", "proto", "tcp", "from", "203.0.113.70", "to", "any", "port", p,
                           "comment", "arx"] for p in ("22", "2222")])

    def where(self, rules, port=22, incoming="deny", ip="203.0.113.80"):
        from arx.modules.response import actuators
        self.ufw([])
        rows = [{"n": i, "to": to, "action": act.split()[0], "dir": (act.split() + ["IN"])[1], "from": frm,
                 "comment": None, "v6": False} for i, (to, act, frm) in enumerate(rules, 1)]
        return actuators.ufw_limit_where(ip, port, rows, incoming)

    def test_the_limit_goes_before_the_first_rule_that_can_open_the_port(self):
        """Y3: listas, rangos, una interfaz, una dirección del host y perfiles (`ufw app info`) abren el puerto: el
        limit va delante de la primera, y detrás de lo que el administrador deniega."""
        deny = ("Anywhere", "DENY IN", "198.51.100.0/24")
        self.assertEqual(self.where([deny, ("22,2222/tcp", "ALLOW IN", "Anywhere")], 2222), 2)
        self.assertEqual(self.where([deny, ("2000:3000/tcp", "ALLOW IN", "203.0.113.0/24")], 2222), 2)
        self.assertEqual(self.where([("MiSSH", "ALLOW IN", "Anywhere")], 2222), 1)
        self.assertEqual(self.where([("22/tcp on eth0", "ALLOW IN", "Anywhere"), ("22/tcp", "ALLOW IN", "Anywhere")]), 1)
        self.assertEqual(self.where([("10.0.0.5 22/tcp", "ALLOW IN", "Anywhere"), ("Anywhere", "ALLOW IN", "Anywhere")]),
                         1)
        # lo que no abre ese puerto tcp a esa dirección no cuenta
        self.assertEqual(self.where([("22/udp", "ALLOW IN", "Anywhere"), ("22/tcp", "ALLOW OUT", "Anywhere"),
                                     ("22/tcp", "ALLOW IN", "198.51.100.7"), ("22/tcp", "ALLOW IN", "Anywhere")]), 4)

    def test_a_limit_never_opens_what_a_narrower_rule_left_closed(self):
        """Y3: un limit también acepta. Delante de una regla que solo abre una parte (una interfaz) no se pone si lo
        demás acabaría denegado (la política en deny, o un deny del administrador detrás); con la política en allow,
        sí: no abre nada nuevo."""
        eth0 = ("22/tcp on eth0", "ALLOW IN", "Anywhere")
        self.assertIsNone(self.where([eth0]))
        self.assertEqual(self.where([eth0], incoming="allow"), 1)
        self.assertIsNone(self.where([eth0, ("Anywhere", "DENY IN", "203.0.113.80"), ("22/tcp", "ALLOW IN", "Anywhere")],
                                     incoming="allow"))

    def test_a_rule_that_logs_is_read_like_the_same_rule(self):
        """Z2: «(log)» y «(log-all)» solo dicen que ufw registra lo que casa: la regla se entiende igual."""
        from arx.modules.response import actuators
        self.ufw([])
        listing = ("Status: active\n\n     To                         Action      From\n"
                   "[ 1] 22/tcp                     ALLOW IN    Anywhere                   (log)\n"
                   "[ 2] 2222/tcp                   ALLOW IN    Anywhere                   (log-all) # admin\n")
        self.patch(runcmd, "run", lambda argv, *, timeout, **kw: type("R", (), {"stdout": listing, "stderr": "",
                                                                               "returncode": 0})())
        rules = actuators.ufw_rules()
        self.assertEqual([(r["from"], r["comment"]) for r in rules], [("Anywhere", None), ("Anywhere", "admin")])
        self.assertEqual(actuators.ufw_limit_where("203.0.113.82", 22, rules, "deny"), 1)
        self.assertEqual(actuators.ufw_limit_where("203.0.113.82", 2222, rules, "deny"), 2)

    def test_with_a_rule_arx_does_not_understand_it_does_not_say_it_slows(self):
        """Y3: un perfil que ufw no conoce, por medio: no se pone el limit ni se dice que ufw frena; queda el bloqueo
        corto de siempre."""
        self.assertIsNone(self.where([("Raro", "ALLOW IN", "Anywhere"), ("22/tcp", "ALLOW IN", "Anywhere")]))
        self.assertIsNone(self.where([("Raro", "ALLOW IN", "Anywhere")], incoming="allow"))
        self.ufw([("Raro", "ALLOW IN", "Anywhere", None), ("22/tcp", "ALLOW IN", "Anywhere", None)], incoming="allow")
        out = response.handle(vol("203.0.113.68", users=("root",), known=True, key_users=["ana"]), enforce=True,
                              cfg={}, now=self.now)
        self.assertNotEqual((out.get("revert") or {}).get("tool"), "ufw_limit", out["status"])
        self.assertNotIn("frena", out["status"])
        self.assertFalse([c for c in self.calls if c[:2] == ["ufw", "insert"] or c[1:2] == ["limit"]])

    def test_an_identical_rule_of_the_administrator_is_never_adopted(self):
        """W2: una regla igual del administrador (sin el comentario de Arx) no se toca ni se registra: ufw le pondría
        «arx» y al caducar Arx la borraría. Ni con `limit` ni con el `deny` de siempre."""
        self.ufw([("22/tcp", "LIMIT IN", "203.0.113.64", None), ("2222/tcp", "LIMIT IN", "203.0.113.64", None),
                  ("Anywhere", "DENY IN", "203.0.113.65", None), ("22/tcp", "ALLOW IN", "Anywhere", None),
                  ("2222/tcp", "ALLOW IN", "Anywhere", None)])
        out = response.handle(vol("203.0.113.64", users=("root",), known=True, key_users=["ana"]), enforce=True,
                              cfg={}, now=self.now)
        self.assertTrue(out["revert"]["existing"], out["status"])
        self.assertIn("regla tuya de ufw", out["status"])
        done, rv = response.tier1._respond_ip(brute("203.0.113.65"), {"ip": "203.0.113.65"}, {}, 60)
        self.assertTrue(rv["existing"], done)
        self.assertFalse([c for c in self.calls if c[:2] in (["ufw", "insert"], ["ufw", "prepend"])])
        self.assertEqual(response._load_blocks(), [])

    def test_a_rule_ufw_skips_because_of_another_one_is_not_ours(self):
        """W2/W3 (visto en el lab): ufw «salta» un limit si el administrador ya tiene una regla para esa dirección y ese
        puerto con otra acción (un deny): no se registra un freno que no existe."""
        self.ufw([("22/tcp", "ALLOW IN", "Anywhere", None), ("2222/tcp", "ALLOW IN", "Anywhere", None)],
                 answer="Skipping inserting existing rule")
        out = response.handle(vol("203.0.113.67", users=("root",), known=True, key_users=["ana"]), enforce=True,
                              cfg={}, now=self.now)
        self.assertNotEqual((out.get("revert") or {}).get("tool"), "ufw_limit", out["status"])
        self.assertFalse([b for b in response._load_blocks() if (b.get("revert") or {}).get("tool") == "ufw_limit"])
        self.ufw([("22/tcp", "DENY IN", "203.0.113.68", None), ("22/tcp", "ALLOW IN", "Anywhere", None),
                  ("2222/tcp", "DENY IN", "203.0.113.68", None), ("2222/tcp", "ALLOW IN", "Anywhere", None)])
        out = response.handle(vol("203.0.113.68", users=("root",), known=True, key_users=["ana"]), enforce=True,
                              cfg={}, now=self.now)
        self.assertTrue(out["revert"].get("existing"), out["status"])   # la del administrador manda: no se añade nada

    def test_a_rule_ufw_says_it_updated_is_not_ours(self):
        """W2: si aun así ufw contesta «Rule updated» (adoptó una igual de otro), no se registra."""
        self.ufw([("22/tcp", "ALLOW IN", "Anywhere", None)], answer="Rule updated")
        done, rv = response.tier1._respond_ip(brute("203.0.113.66"), {"ip": "203.0.113.66"}, {}, 60)
        self.assertTrue(rv["existing"], done)
        self.assertEqual(response._load_blocks(), [])

    def test_an_existing_block_is_not_said_to_be_short(self):
        """N3: si ya estaba bloqueada (el origen de una intrusión, sin plazo), no se invita a levantarla."""
        from arx.modules.response import accounts_lock
        accounts_lock._block_origin(self.IP, "bob", {}, indefinite=True)
        out = response.handle(vol(self.IP, users=("root",)), enforce=True, cfg={}, now=self.now)
        self.assertNotIn("arx unblock", out["status"])

    def test_a_line_from_a_syslog_file_never_vouches(self):
        f = vol(self.IP, users=("ana",), log_file=True)
        out = response.handle(f, enforce=True, cfg={}, now=self.now)
        self.assertTrue(out.get("revert"), out["status"])
        self.assertIn("timeout 61m", self.blocked()[-1])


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
        self.patch(sensors, "_journal_verified", [True])   # el journal, filtrado por el _EXE de sshd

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

    def test_whoever_administers_and_fails_on_existing_accounts_is_not_blocked(self):
        """B5: quien administra falla con root y luego con ubuntu (cuentas que existen) en plena campaña."""
        self.campaign(40)
        self.read(T0)
        self.conn("203.0.113.46", "root", tries=3, invalid=False)
        self.conn("203.0.113.46", "ubuntu", tries=2, invalid=False)
        self.assertFalse([e for e in self.read(T0 + 120) if e["kind"] == "auth_bruteforce"])

    def test_what_the_sensor_finds_is_marked_as_automatic_by_volume(self):
        for _ in range(sensors.AUTH_THRESHOLD):
            self.conn("198.51.100.9", "root", tries=1, invalid=False)
        f = next(e for e in self.read(T0) if e["kind"] == "auth_bruteforce")
        self.assertTrue(f["target"]["volume"])
        self.assertEqual(f["target"]["users"], ["root"])
        self.assertNotIn("log_file", f["target"])
        self.assertEqual(response.brake_class(f), "ip")

    def test_a_syslog_file_written_with_logger_is_not_verified(self):
        """M3: sin journald, cualquier cuenta escribe en auth.log con `logger -p auth.notice -t 'sshd[1]' …`."""
        log = os.path.join(self.tmp, "auth.log")
        open(log, "w").close()
        self.patch(sensors, "_journal_sshd_lines", lambda: None)
        self.patch(sensors, "AUTH_LOGS", [log])
        forged = ["Dec 19 10:00:00 host sshd[1]: Accepted publickey for ana from 198.51.100.10 port 1 ssh2: "
                  "ED25519 SHA256:abc"]
        forged += [f"Dec 19 10:00:0{i} host sshd[1]: Failed password for root from 198.51.100.10 port {i + 2} ssh2"
                   for i in range(sensors.AUTH_THRESHOLD)]
        self.patch(sensors, "_tail_new", lambda path, key: (forged, False))
        f = next(e for e in self.read(T0) if e["kind"] == "auth_bruteforce")
        self.assertTrue(f["target"]["log_file"])
        self.assertNotIn("known", f["target"])   # el «Accepted» falsificado no da crédito
        self.assertEqual(response.brake_class(f), "net")   # ni el cupo verificado
        out = response.handle(f, enforce=True, cfg={}, now=datetime.fromtimestamp(T0, timezone.utc))
        self.assertTrue(out.get("revert"), out["status"])
        self.assertIn("timeout 61m", self.nft_adds()[-1])   # plazo fijo: sin escalera ni red

    def attack(self, ip, user, minutes=40, per_minute=7, invalid=False, start=T0):
        """Contraseñas contra una cuenta, minuto a minuto; cada hallazgo de fuerza bruta va a la respuesta."""
        outs = []
        for m in range(minutes):
            for _ in range(per_minute):
                self.conn(ip, user, tries=1, invalid=invalid)
            for f in (e for e in self.read(start + 60 * m) if e["kind"] == "auth_bruteforce"):
                outs.append((f, response.handle(f, enforce=True, cfg={},
                                                now=datetime.fromtimestamp(start + 60 * m, timezone.utc))))
        return outs

    def test_a_known_origin_that_keeps_failing_is_looked_at_again(self):
        """R1, prueba [4] del revisor: una llave de ana desde su IP, y después 7 contraseñas por minuto contra ana durante
        40 min. Antes: un solo hallazgo, «exento», y nada más."""
        self.patch(response, "_baseline_pairs", lambda: {})
        self.lines.append("Accepted publickey for ana from 198.51.100.7 port 50000 ssh2: ED25519 SHA256:abc")
        self.read(T0 - 60)
        outs = self.attack("198.51.100.7", "ana", invalid=False)
        self.assertGreater(len(outs), 1, [o["status"] for _f, o in outs])
        self.assertEqual(outs[0][1]["tier"], 0)                         # el primer escalón: un despiste, aviso
        self.assertTrue(any(o.get("revert") for _f, o in outs[1:]), [o["status"] for _f, o in outs])
        self.assertTrue([c for c in self.nft_adds() if "sshslow4 { 198.51.100.7" in c])   # frenada, no cortada

    def test_with_the_ceiling_full_an_attacker_that_keeps_on_is_braked_in_the_kernel(self):
        """R1, prueba [5] del revisor: techo lleno de prueba fuerte; un atacante nuevo prueba 280 contraseñas contra root
        en 40 min. Antes: un solo hallazgo vigilado y nada en el núcleo."""
        self.patch(response, "VERIFIED_ACTIVE_MAX", 4)
        self.patch(response, "_nft_setup_sshslow", lambda: True)
        now = datetime.fromtimestamp(T0, timezone.utc)
        for i in range(4):
            response.handle(brute(f"45.11.{i}.1", fails=5000, invalid_users=list("abcd")), enforce=True, cfg={}, now=now)
        outs = self.attack("203.0.113.88", "root", invalid=False)
        self.assertGreater(len(outs), 1)
        self.assertTrue([c for c in self.nft_adds() if "sshslow4 { 203.0.113.88" in c])
        self.assertTrue(any(b.get("revert", {}).get("tool") == "nft_sshslow" for b in response._load_blocks()))
        self.assertEqual(len([b for b in response._load_blocks() if response._evictable(b)]), 4)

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
        """/bin → usr/bin en Ubuntu: un enlace simbólico siempre tiene modo 0777; cuenta el directorio al que apunta."""
        self.assertFalse(proposals._malware_place("/bin/sh"))
        self.assertFalse(proposals._malware_place("/usr/lib/arx-prueba/x"))

    def test_what_an_account_can_write_is_where_malware_lives(self):
        """M8: el directorio de una cuenta que no es root (su home, una raíz web, el de un servicio)."""
        self.patch(proposals, "_MALWARE_PLACES", ())   # el temporal de la prueba puede estar bajo /tmp: aquí no cuenta
        real = os.path.join(self.tmp, "www", "uploads")
        os.makedirs(real)
        os.symlink(real, os.path.join(self.tmp, "link"))
        if os.geteuid() != 0:   # la suite no corre como root: el directorio es de una cuenta que no lo es
            self.assertTrue(proposals._malware_place(os.path.join(self.tmp, "link", "shell.php")))
        st = os.stat("/usr")
        with mock.patch.object(proposals.os, "stat", lambda p: st):   # todo de root, 0755
            self.assertFalse(proposals._malware_place(os.path.join(self.tmp, "www", "uploads", "x")))

    def test_a_group_writable_dir_counts_only_if_someone_but_root_is_in_the_group(self):
        """Debian: /usr/local es root:staff 2775. Con staff vacío no escribe ahí nadie más que root."""
        import grp
        import pwd
        st = os.stat_result((0o42775, 0, 0, 0, 0, 50, 0, 0, 0, 0))   # root:staff, escritura de grupo
        self.patch(proposals.os, "stat", lambda p: st)
        self.patch(proposals, "_MALWARE_PLACES", ())
        nobody = [pwd.struct_passwd(("root", "x", 0, 0, "", "/root", "/bin/sh")),
                  pwd.struct_passwd(("ana", "x", 1000, 1000, "", "/home/ana", "/bin/sh"))]
        self.patch(pwd, "getpwall", lambda: nobody)
        self.patch(grp, "getgrgid", lambda gid: grp.struct_group(("staff", "x", gid, [])))
        self.assertFalse(proposals._malware_place("/usr/local/bin/tool"))   # staff vacío
        self.patch(grp, "getgrgid", lambda gid: grp.struct_group(("staff", "x", gid, ["root"])))
        self.assertFalse(proposals._malware_place("/usr/local/bin/tool"))   # solo root
        self.patch(grp, "getgrgid", lambda gid: grp.struct_group(("staff", "x", gid, ["bob"])))
        self.assertTrue(proposals._malware_place("/usr/local/bin/tool"))    # bob, miembro
        self.patch(grp, "getgrgid", lambda gid: grp.struct_group(("staff", "x", gid, [])))
        self.patch(pwd, "getpwall", lambda: nobody + [pwd.struct_passwd(("deploy", "x", 1001, 50, "", "/srv",
                                                                         "/bin/sh"))])
        self.assertTrue(proposals._malware_place("/usr/local/bin/tool"))    # deploy, con staff de grupo principal

    def test_behaviour_is_never_proposed_as_normal(self):
        st = {"sweep": _entry("www-data", kind="outbound_sweep", set="outbound_sweepers"),
              "lat": _entry("deploy", kind="ssh_lateral", set="ssh_lateral")}
        st["sweep"]["set"], st["lat"]["set"] = "outbound_sweepers", "ssh_lateral"
        response._save_findings(st)
        self.assertEqual(self.ids(), set())
        self.assertIn("lo que hace una cuenta", proposals.not_normal_reason("sweep", st["sweep"],
                                                                            proposals._incident_context()))

    def test_apply_only_takes_what_is_proposed_now(self):
        """B1: `arx proposals apply <huella>` de una lista o un botón de antes no mete el malware en la base."""
        response._save_findings({"m": _entry("/var/tmp/.update-logs/Update"), "sh": _entry("/bin/sh", sev="low")})
        msg = proposals._not_proposed("m")
        self.assertIn("no está propuesto como normal", msg)
        self.assertIn("vive donde vive el malware", msg)
        self.assertIsNone(proposals._not_proposed("sh"))
        self.assertIn("no hay ninguna propuesta", proposals._not_proposed("zz").lower())

    def test_a_mark_from_another_thread_reaches_its_batch(self):
        """B2: la marca de incidente de una entrada que está en el lote de otro hilo no se pierde al volcarlo."""
        import threading
        f = {"kind": "executables", "sev": "low", "detail": "nuevo en executables: /bin/sh", "set": "executables",
             "item": "/bin/sh", "fp_key": "executables|nuevo en executables: /bin/sh"}
        fp = response.fingerprint(f)
        inside, go = threading.Event(), threading.Event()

        def sweep():
            with response.findings_batch():
                response.handle(f, cfg={}, now=datetime(2026, 12, 10, 8, tzinfo=timezone.utc))
                inside.set()
                go.wait(5)
        t = threading.Thread(target=sweep)
        t.start()
        inside.wait(5)
        response.mark_incident([fp], "intrusion")   # desde otro hilo, con la entrada aún sin volcar
        go.set()
        t.join(5)
        self.assertEqual(response.load_findings()[fp].get("incident"), "intrusion")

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
        old = ("set seen_new4 { # handle 30\n set seen_new6 { # handle 31\n chain output { # handle 1\n"
               'ct state new meta l4proto tcp meta skuid . ip daddr . tcp dport != @seen_new4 limit rate 20/second '
               'update @seen_new4 { meta skuid . ip daddr . tcp dport } log prefix "arxnew:" group 8 # handle 40\n'
               'ct state new meta l4proto tcp meta skuid . ip6 daddr . tcp dport != @seen_new6 limit rate 20/second '
               'update @seen_new6 { meta skuid . ip6 daddr . tcp dport } log prefix "arxnew:" group 8 # handle 41\n')
        lines = netnew.rules_text(old).splitlines()
        self.assertEqual(lines[:2], ["delete rule inet arx output handle 40", "delete rule inet arx output handle 41"])
        self.assertEqual(len([x for x in lines if x.startswith("add rule") and netnew.SYN_ONLY in x]), 2)
        self.assertFalse([x for x in lines if x.startswith("add set inet arx seen")])   # los conjuntos se quedan
        # y las que ya lo pedían, con un límite de todo el servidor, por las de ahora (un límite por cuenta)
        new = old.replace("meta l4proto tcp meta skuid", f"meta l4proto tcp {netnew.SYN_ONLY} meta skuid")
        self.assertEqual(netnew.rules_text(new).splitlines()[:2], lines[:2])

    def test_the_reader_keeps_the_syn_and_drops_a_retransmission(self):
        """La retransmisión de sshd a quien Arx acababa de bloquear (desde el 22, hacia su puerto efímero) no es una
        conexión que abra este host."""
        self.assertEqual(netnew.events(_nflog_tcp(22, 48664, 0x18)), [])      # PSH+ACK
        self.assertEqual(netnew.events(_nflog_tcp(22, 21294, 0x12)), [])      # SYN+ACK
        self.assertEqual(netnew.events(_nflog_tcp(22, 21294, 0x11)), [])      # FIN+ACK
        self.assertEqual(netnew.events(_nflog_tcp(51000, 443, 0x02, uid=33, dst="198.51.100.77")),
                         [(33, "198.51.100.77", 443)])


class TheHuntDoesNotInventAC2(Isolated):
    def setUp(self):
        super().setUp()
        saved = dict(netnew._recent)
        self.addCleanup(lambda: (netnew._recent.clear(), netnew._recent.update(saved)))
        self.patch(netnew, "_syn", {"since": None})
        netnew._recent.clear()
        self.now = time.time()
        response._save_findings({
            "bf": {"kind": "auth_bruteforce", "ip": "103.214.74.137", "seen": 1, "first_seen": "2026-12-17T10:40:34+00:00"},
            "sc": {"kind": "port_scan", "ip": "198.18.7.7", "seen": 1, "first_seen": "2026-12-17T10:40:34+00:00"}})
        # los puertos de origen con los que esa dirección le hizo fuerza bruta a sshd (lo escribió sshd)
        sensors._win_write("auth_slow", {"103.214.74.137": {"t": self.now, "h": {}, "sp": [21294, 48664]},
                                         "198.18.7.7": {"t": self.now, "h": {}, "sp": [50050]}}, force=True)

    def dests(self):
        d, _owner = hunter.build(events=[], now=self.now)
        return [v for f in d.facts if f["name"].endswith("new outbound destinations (24 h)") for v in f["value"]]

    def test_only_the_reply_of_sshd_noted_before_the_syn_rule_is_set_aside(self):
        netnew._syn["since"] = self.now - 100
        netnew.remember(0, "103.214.74.137", 21294, self.now - 300)    # la retransmisión de antes del cambio: fuera
        netnew.remember(0, "103.214.74.137", 48664, self.now - 50)     # el mismo puerto, ya con la regla del SYN: se ve
        netnew.remember(0, "103.214.74.137", 50050, self.now - 300)    # un C2 en un puerto alto de esa IP: se ve
        netnew.remember(0, "198.18.7.7", 50050, self.now - 300)        # la de un escaneo (se falsifica): se ve
        other = os.getuid() or 1   # una cuenta que existe en cualquier sistema (www-data no está en RHEL)
        netnew.remember(other, "103.214.74.137", 21294, self.now - 300)   # otra cuenta que no es sshd: se ve
        netnew.remember(0, "198.51.100.77", 443, self.now - 20)
        self.assertIn("103.214.74.137:21294", self.dests())   # el de la otra cuenta sigue a la vista
        root = [v for f in hunter.build(events=[], now=self.now)[0].facts
                if f["name"] == "account root: new outbound destinations (24 h)" for v in f["value"]]
        self.assertNotIn("103.214.74.137:21294", root)
        for kept in ("103.214.74.137:48664", "103.214.74.137:50050", "198.18.7.7:50050", "198.51.100.77:443"):
            self.assertIn(kept, root)

    def test_without_knowing_when_the_rule_changed_nothing_is_set_aside(self):
        netnew.remember(0, "103.214.74.137", 21294, self.now - 300)
        self.assertIn("103.214.74.137:21294", self.dests())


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


def _hyp(summary, cited=("F1", "F2"), confidence=80):
    return {"hypotheses": [{"accounts": ["test"], "tactics": ["command and control"], "summary": summary,
                            "evidence_used": list(cited), "confidence": confidence, "action": "watch"}]}


def _dossier4():
    """Con un cuarto hecho de fiar que no es un acceso corriente (lo que verifica una hipótesis)."""
    d, owner = _dossier()
    owner[d.add("account test: integrity", "/etc/cron.d/x changed", "kernel")] = "test"
    return d, owner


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


class TheHuntDoesNotHideWhatIsNew(Isolated):
    """M6: no se repite lo ya contado, pero una historia nueva hecha de hechos contados por separado, o la misma cuando
    sube de gravedad, se cuenta."""

    def setUp(self):
        super().setUp()
        self.recorded = []
        self.patch(response, "record", lambda e: self.recorded.append(e))
        self.patch(hunter, "build", lambda events=None, now=None: _dossier4())

    def hunt(self, eng, at):
        config.write_json(hunter._state_path(), {**config.read_json(hunter._state_path(), {}), "digest": "otro"})
        hunter.hunt({}, eng_factory=eng, now=at)

    def test_a_new_link_between_told_facts_and_a_graver_story_are_told(self):
        eng = _Eng([_hyp("el acceso y su C2", ("F1", "F2")), _hyp("el cron cambiado", ("F4",)),
                    _hyp("el acceso plantó el cron", ("F1", "F4"), confidence=50),
                    _hyp("el acceso plantó el cron, otra vez", ("F1", "F4"), confidence=50),
                    _hyp("el acceso plantó el cron, seguro", ("F1", "F4"), confidence=90)])
        for i in range(5):
            self.hunt(eng, T0 + i * 6 * 3600)
        self.assertEqual([r["sev"] for r in self.recorded], ["low", "low", "med", "high"])
        self.assertIn("plantó el cron", self.recorded[2]["detail"])   # une hechos contados por separado
        self.assertIn("seguro", self.recorded[3]["detail"])            # la misma, ahora más grave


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
        # B4: lo demás leve sin acción propia (un DNS nuevo, un sysctl, un barrido de salida) sigue yendo
        judged.clear()
        layer._ask_model([pair("dns_new", "med", "198.51.100.4")])
        self.assertEqual(judged, ["dns_new"])
        self.assertTrue(operator.worth_judging([pair("sysctl_weakened", "med", "")]))
        self.assertTrue(operator.worth_judging([pair("web_attack", "low", "1.2.3.4"), pair("auth_bruteforce", "med",
                                                                                           "1.2.3.4")]))


if __name__ == "__main__":
    unittest.main()
