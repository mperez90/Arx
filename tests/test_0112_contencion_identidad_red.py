"""0.1.2 · contención-identidad · red: 03-H2, H6, H14, 07-#1, 07-#4 y 02-H7 (la parte de respuesta).

  · H2: 12 SYN con el origen falsificado bloqueaban 60 min a quien eligiera el atacante (el DNS, Telegram, la IA, la
    red de Arx, el administrador), y en INPUT: se tiraban las RESPUESTAS. Ahora un escaneo va a su set, que solo corta
    conexiones nuevas; y lo que Arx necesita es intocable (selfnet).
  · H6: `::ffff:a.b.c.d` (sshd activado por socket, de doble pila) se normaliza en un solo punto.
  · H14 / 07-#4: las IPv6 propias y las pasarelas, intocables.
  · 07-#1: el puerto de SSH sale de la configuración efectiva (con sus Include), no de la primera línea que se lea.
  · 02-H7: una vacuna nunca contra quien entra de verdad ni contra lo que el host tiene por legítimo.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import integrity, recon, response, selfnet  # noqa: E402


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            self.patch(os.environ, k, os.path.join(self.d, sub), env=True)
        selfnet.clear_cache()
        self.addCleanup(selfnet.clear_cache)
        self.own = {"127.0.0.1", "::1", "203.0.113.10", "2001:db8:10::10"}
        self.gw = {"203.0.113.1", "fe80::1"}
        self.resolv = os.path.join(self.d, "resolv.conf")
        with open(self.resolv, "w") as f:
            f.write("# generado\nnameserver 9.9.9.9\nnameserver 2620:fe::fe\noptions edns0\n")
        self.patch(recon, "local_ips", lambda: set(self.own))
        self.patch(recon, "default_gateways", lambda: set(self.gw))
        self.patch(selfnet, "RESOLV_FILES", (self.resolv,))
        self.patch(selfnet, "_may_resolve", lambda: False)   # nada de DNS de verdad en una prueba

    def patch(self, obj, name, value, env=False):
        p = mock.patch.dict(obj, {name: value}) if env else mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)


class Canon(unittest.TestCase):
    def test_one_form_for_every_address(self):
        self.assertEqual(selfnet.canon("::ffff:203.0.113.9"), "203.0.113.9")       # 03-H6
        self.assertEqual(selfnet.canon("::FFFF:CB00:7109"), "203.0.113.9")
        self.assertEqual(selfnet.canon("2001:DB8:0:0::1"), "2001:db8::1")
        self.assertEqual(selfnet.canon("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(selfnet.canon("fe80::1%eth0"), "fe80::1")
        self.assertIsNone(selfnet.canon("mosh"))
        self.assertEqual(selfnet.family("::ffff:203.0.113.9"), 4)                   # al set …4 de nftables

    def test_procfs_gives_the_ipv4_of_a_dual_stack_socket(self):
        # sshd activado por socket (Ubuntu ≥ 22.10): escucha en [::]:22 y la sesión del admin por IPv4 sale en tcp6
        tcp6 = ("  sl  local_address                         remote_address                        st tx_queue rx_queue tr "
                "tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 "
                "00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0\n"
                "   1: 0000000000000000FFFF00000A0000CB:0016 0000000000000000FFFF0000076433C6:C350 01 00000000:00000000 "
                "02:000A7A2D 00000000     0        0 2002 2 0000000000000000 20 4 30 10 -1\n")
        (conn,) = recon._parse_procfs_conns(tcp6, "tcp6")
        self.assertEqual((conn["remote_ip"], conn["local_port"], conn["state"]), ("198.51.100.7", 22, "ESTABLISHED"))


class LocalIPv6(unittest.TestCase):
    def test_if_inet6_addresses_are_own(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        fib, v6 = os.path.join(d, "fib_trie"), os.path.join(d, "if_inet6")
        with open(fib, "w") as f:
            f.write("Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 203.0.113.10\n        /32 host LOCAL\n")
        with open(v6, "w") as f:
            f.write("20010db8000a00000000000000000010 02 40 00 80 eth0\n"
                    "fe80000000000000021122fffe334455 02 40 20 80 eth0\n"
                    "00000000000000000000000000000001 01 80 10 80 lo\n")
        got = recon.local_ips(fib, v6)
        self.assertTrue({"203.0.113.10", "2001:db8:a::10", "fe80::211:22ff:fe33:4455", "::1"} <= got)


class Untouchable(Isolated):
    def test_own_v6_gateways_and_resolvers(self):
        for ip, word in (("2001:db8:10::10", "servidor"), ("203.0.113.1", "pasarela"), ("fe80::1", "pasarela"),
                         ("9.9.9.9", "DNS"), ("2620:fe::fe", "DNS")):
            why = selfnet.untouchable(ip)
            self.assertIsNotNone(why, ip)
            self.assertIn(word, why)
        self.assertIsNone(selfnet.untouchable("198.51.100.66"))

    def test_protected_reason_spares_them_for_every_network_kind(self):
        for kind in ("port_scan", "auth_bruteforce", "intel_ip", "credential_guessed", "flood"):
            why = response.protected_reason({"kind": kind, "target": {"ip": "9.9.9.9"}}, {})
            self.assertIn("intocable", why, kind)
        self.assertIn("intocable", response.protected_reason({"kind": "port_scan",
                                                              "target": {"ip": "::ffff:203.0.113.1"}}, {}))

    def test_a_network_with_a_resolver_inside_is_not_blocked_whole(self):
        self.assertIn("Arx", response._net_protected("9.9.9.0/24", {}))


class ArxDestinations(Isolated):
    def cfg(self):
        return {"notify": {"telegram_chat_id": "1"}, "providers": {"anthropic": "x", "kimi": "y",
                                                                  "local": "z"},
                "local_url": "http://192.168.1.20:11434/v1/chat/completions",
                "witness": {"targets": [{"url": "https://witness.example.net:8443", "pin": "p"}]}}

    def test_the_names_it_needs_come_from_its_configuration(self):
        sources = os.path.join(self.d, "sources.list")
        with open(sources, "w") as f:
            f.write("deb http://deb.debian.org/debian trixie main\n# deb http://comentado.example/x y z\n")
        repo = os.path.join(self.d, "rocky.repo")
        with open(repo, "w") as f:
            f.write("[baseos]\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=x\n")
        self.patch(selfnet, "APT_SOURCES", (sources,))
        self.patch(selfnet, "YUM_REPOS", (repo,))
        from arx import runcmd
        self.patch(runcmd, "system_proxy", lambda: {})
        self.assertEqual(sorted(selfnet.system_egress_hosts()), ["deb.debian.org", "mirrors.rockylinux.org"])
        # los espejos los escribe root sin cuenta: solo los de la base sellada
        self.patch(selfnet, "sealed_egress", lambda: {"deb.debian.org"})
        hosts = selfnet.hosts(self.cfg())
        for h in ("api.telegram.org", "api.anthropic.com", "api.moonshot.ai", "192.168.1.20", "witness.example.net",
                  "telemetry.adsyslabs.com", "deb.debian.org"):
            self.assertIn(h, hosts, h)
        self.assertNotIn("mirrors.rockylinux.org", hosts)   # nuevo desde que se selló: se dice y se acepta
        self.assertNotIn("comentado.example", hosts)

    def test_resolved_kept_for_a_day_and_bounded(self):
        answers = {"api.telegram.org": ["149.154.167.220"], "api.anthropic.com": ["160.79.104.10"]}
        self.patch(selfnet, "hosts", lambda cfg=None: {h: "AI provider" if "anthropic" in h else "Telegram"
                                                        for h in answers})
        t0 = time.time()
        selfnet.refresh(wait=True, resolver=lambda h: answers.get(h, []), now=t0)
        self.assertIn("api.telegram.org", selfnet.untouchable("149.154.167.220"))
        self.assertIn("proveedor de IA", selfnet.untouchable("160.79.104.10"))
        # una hora después el CDN ya contesta otra cosa: la de antes sigue intocable hasta 24 h
        answers["api.telegram.org"] = ["149.154.167.99"]
        selfnet.refresh(wait=True, resolver=lambda h: answers.get(h, []), now=t0 + 3600)
        self.assertIsNotNone(selfnet.untouchable("149.154.167.220"))
        self.assertIsNotNone(selfnet.untouchable("149.154.167.99"))
        selfnet.refresh(wait=True, resolver=lambda h: [], now=t0 + 25 * 3600)
        self.assertIsNone(selfnet.destinations(kick=False, now=t0 + 25 * 3600).get("149.154.167.220"))
        many = {f"h{i}.example": [f"198.18.{i}.{j}" for j in range(40)] for i in range(80)}
        self.patch(selfnet, "hosts", lambda cfg=None: dict.fromkeys(many, "export"))
        selfnet.refresh(wait=True, resolver=lambda h: many.get(h, []), now=t0)
        st = config.read_json(selfnet._state_path())
        self.assertLessEqual(sum(len(v) for v in st["hosts"].values()), selfnet.MAX_ADDRS)
        self.assertTrue(all(len(v) <= selfnet.MAX_ADDRS_PER_HOST * 2 for v in st["hosts"].values()))

    def test_a_reverse_shell_to_telegram_does_not_cut_telegram(self):
        self.patch(selfnet, "hosts", lambda cfg=None: {"api.telegram.org": "Telegram"})
        selfnet.refresh(wait=True, resolver=lambda h: ["149.154.167.220"])
        f = {"kind": "reverse_shell", "sev": "crit", "target": {"ip": "149.154.167.220", "port": 443,
                                                                "exe": "/tmp/bash", "pids": [4242]}}
        self.assertIn("Telegram", response.protected_reason(f, {}))


class UntouchableAfterTheFact(Isolated):
    """Revisión S8: lo intocable solo se miraba al bloquear; y en una instalación nueva no había nada resuelto."""

    def _blocks(self):
        now = response._iso(response._now())
        return [
            {"fp": "a", "kind": "auth_bruteforce", "detail": "fuerza bruta", "revert": {"tool": "nft_ip",
                                                                                        "ip": "160.79.104.10"},
             "applied_at": now, "expires_at": "2099-01-01T00:00:00+00:00"},
            {"fp": "b", "kind": "auth_bruteforce", "detail": "otra", "revert": {"tool": "nft_ip", "ip": "45.9.148.4"},
             "applied_at": now, "expires_at": "2099-01-01T00:00:00+00:00"},
            {"fp": "c", "kind": "c2_contact", "detail": "C2", "decision": "pending", "group": "intrusion:test",
             "revert": {"tool": "nft_c2", "ip": "160.79.104.10", "port": 443}, "applied_at": now, "expires_at": None},
            {"fp": "p", "kind": "auth_bruteforce", "detail": "permanente", "decision": "permanent",
             "revert": {"tool": "nft_ip", "ip": "160.79.104.11"}, "applied_at": now, "expires_at": None}]

    def test_a_block_on_an_address_that_now_resolves_to_arx_is_lifted_with_a_notice(self):
        response._save_blocks(self._blocks())
        records = []
        self.patch(response, "record", lambda e: records.append(e))
        self.assertEqual(response.lift_untouchable(), [])                 # aún no es de Arx
        self.patch(selfnet, "hosts", lambda cfg=None: {"api.anthropic.com": "AI provider"})
        answer = ["160.79.104.10", "160.79.104.11"]
        selfnet.refresh(wait=True, resolver=lambda h: answer)
        self.assertEqual(response.lift_untouchable(), [])                 # una sola resolución no basta (S-N4)
        selfnet.refresh(wait=True, resolver=lambda h: answer)
        (lifted,) = response.lift_untouchable()
        self.assertEqual(lifted["fp"], "a")
        left = {b["fp"]: b for b in response._load_blocks()}
        self.assertEqual(sorted(left), ["b", "c", "p"])                   # el C2 y el permanente siguen
        # verificación final C: el permanente tampoco se deja en suspenso solo (quien controle la resolución de un
        # nombre configurado lo sacaría del kernel): se avisa y decide una persona, como con el C2
        self.assertFalse(any(b.get("suspended_at") for b in left.values()))
        kept = [r for r in records if r.get("kind") == "block_untouchable" and r["what"] == "kept"]
        self.assertEqual(sorted(r["detail"] for r in kept), ["C2", "permanente"])
        whats = {r["what"]: r for r in records if r.get("kind") == "block_untouchable"}
        self.assertEqual(set(whats), {"lifted", "kept"})
        self.assertTrue(all(r["sev"] == "med" for r in whats.values()))
        self.assertTrue(all(r.get("reverted") is None for r in kept))     # nada de lo avisado sale del kernel
        self.assertIn("160.79.104.10", whats["kept"]["result"] + kept[0]["result"])
        self.assertIn("api.anthropic.com", whats["kept"]["result"])
        self.assertEqual(response.lift_untouchable(), [])                 # un aviso al día, no uno por barrido
        self.assertEqual(len([r for r in records if r.get("what") == "kept"]), 2)

    def test_the_first_resolution_of_a_new_install_is_waited_for(self):
        calls = []
        self.patch(selfnet, "_may_resolve", lambda: True)
        self.patch(selfnet, "hosts", lambda cfg=None: {"api.telegram.org": "Telegram"})
        self.patch(selfnet, "_resolve", lambda h: calls.append(h) or ["149.154.167.220"])
        self.assertIn("149.154.167.220", selfnet.destinations())       # sin esperar a un hilo
        self.assertEqual(calls, ["api.telegram.org"])

    def test_a_dead_resolver_does_not_hold_the_first_decision(self):
        """Verificación O-N5: getaddrinfo no tiene plazo; la primera resolución va en un hilo y se espera solo su
        presupuesto. Un DNS colgado no retiene la decisión (ni el arranque) más que eso."""
        gate = threading.Event()

        def release():   # el hilo colgado termina antes de la prueba siguiente (si no, la siguiente lo encontraba vivo)
            gate.set()
            th = selfnet._worker.get("thread")
            if th is not None:
                th.join(5)
        self.addCleanup(release)
        self.patch(selfnet, "_may_resolve", lambda: True)
        self.patch(selfnet, "FIRST_BUDGET_S", 0.3)
        self.patch(selfnet, "hosts", lambda cfg=None: {"api.telegram.org": "Telegram"})
        self.patch(selfnet, "_resolve", lambda h: gate.wait(30) and [])
        t0 = time.monotonic()
        selfnet.destinations()
        self.assertLess(time.monotonic() - t0, 3.0)


class CloudMirrors(Isolated):
    def test_debian_cloud_mirror_files_and_amazon_linux_variables(self):
        """Revisión O10: `mirror+file://` de las imágenes cloud de Debian 12/13 y `$awsregion` de AL2023."""
        mirrors = os.path.join(self.d, "debian.list")
        with open(mirrors, "w") as f:
            f.write("# espejos\nhttps://cdn-aws.deb.debian.org/debian\n")
        src = os.path.join(self.d, "debian.sources")
        with open(src, "w") as f:
            f.write(f"Types: deb\nURIs: mirror+file://{mirrors}\nSuites: trixie\nComponents: main\n")
        varsdir = os.path.join(self.d, "vars")
        os.makedirs(varsdir)
        for k, v in (("awsregion", "eu-west-1"), ("awsdomain", "amazonaws.com")):
            with open(os.path.join(varsdir, k), "w") as f:
                f.write(v + "\n")
        repo = os.path.join(self.d, "amzn2023.repo")
        with open(repo, "w") as f:
            f.write("[amazonlinux]\nmirrorlist=https://al2023-repos-$awsregion-de612dc2.s3.dualstack.$awsregion."
                    "$awsdomain/core/mirrors/$releasever/$basearch/mirror.list\n")
        self.patch(selfnet, "APT_SOURCES", (src,))
        self.patch(selfnet, "YUM_REPOS", (repo,))
        self.patch(selfnet, "DNF_VARS", (varsdir,))
        hosts = {selfnet._host_of(u) for u in selfnet._mirror_urls()}
        self.assertIn("cdn-aws.deb.debian.org", hosts)
        self.assertIn("al2023-repos-eu-west-1-de612dc2.s3.dualstack.eu-west-1.amazonaws.com", hosts)


class ScanOnlyCutsNewConnections(Isolated):
    def setUp(self):
        super().setUp()
        self.nft, self.scripts = [], []
        self.kernel = set()

        def run(argv, **kw):
            argv = [str(a) for a in argv]
            self.nft.append(argv)
            if argv[:3] == ["nft", "get", "element"]:
                return _R(0 if f"{argv[5]} {argv[6]}" in self.kernel else 1)
            if argv[:4] == ["nft", "add", "element", "inet"]:
                self.kernel.add(f"{argv[5]} {argv[6].split(' timeout')[0].rstrip(' }')} }}")
            if argv[:4] == ["nft", "delete", "element", "inet"]:
                self.kernel.discard(f"{argv[5]} {argv[6]}")
            return _R(0)
        self.patch(response.subprocess, "run", run)
        self.patch(response, "_is_linux_root", lambda: True)
        self.patch(response, "_nft_available", lambda: True)
        self.patch(response, "_nft_setup", lambda: True)
        self.patch(response, "_table_listing", lambda: "table inet arx {\n\tchain input {\n\t}\n}\n")
        self.patch(response, "ssh_session_peers", lambda: set())

    def scan(self, ip="198.51.100.66"):
        return {"kind": "port_scan", "sev": "high", "target": {"ip": ip}, "fp_key": f"port_scan|{ip}",
                "detail": f"escaneo desde {ip}"}

    def test_a_scan_goes_to_its_own_set_never_to_the_full_block(self):
        status, revert = response._execute_tier1(self.scan(), {}, ttl_min=60)
        self.assertEqual(revert, {"tool": "nft_scan", "ip": "198.51.100.66"})
        self.assertIn("conexiones nuevas", status)
        adds = [c for c in self.nft if c[:4] == ["nft", "add", "element", "inet"]]
        self.assertEqual([c[5] for c in adds], ["scan_block4"])
        self.assertIn("timeout 61m", adds[0][6])
        self.assertFalse([c for c in self.nft if "block_ipv4" in c])

    def test_its_rules_drop_only_new_connections(self):
        response._execute_tier1(self.scan(), {}, ttl_min=60)
        rules = [" ".join(c[4:]) for c in self.nft if c[:3] == ["nft", "add", "rule"]]
        for chain in ("input", "forward"):   # 0.1.2 · lim-red (L2-9): lo nuevo hacia lo público pasa
            self.assertIn(f"arx {chain} ip saddr @scan_block4 meta l4proto tcp ct original proto-dst != @pub_ports "
                          "tcp flags & ( syn | ack ) == syn ct state new drop", rules)
            self.assertIn(f"arx {chain} ip saddr @scan_block4 meta l4proto udp ct original proto-dst != @pub_udp "
                          "ct state new drop", rules)   # revisión #11
            self.assertIn(f"arx {chain} ip saddr @scan_block4 meta l4proto != {{ tcp, udp }} ct state new drop", rules)
            self.assertIn(f"arx {chain} ip6 saddr @scan_block6 meta l4proto tcp ct original proto-dst != @pub_ports "
                          "tcp flags & ( syn | ack ) == syn ct state new drop", rules)
        self.assertFalse([r for r in rules if "@scan_block" in r and "ct state new" not in r])   # nunca un corte pleno

    def test_without_its_set_a_scan_is_not_blocked_at_all(self):
        self.patch(response, "_nft_setup_scan", lambda: False)
        status, revert = response._execute_tier1(self.scan(), {}, ttl_min=60)
        self.assertIsNone(revert)
        self.assertIn("no se bloquea", status)
        self.assertFalse([c for c in self.nft if c[:3] == ["nft", "add", "element"]])

    def test_brute_force_still_gets_the_full_block(self):
        f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": "::ffff:198.51.100.67"},
             "fp_key": "auth_bruteforce|x", "detail": "fuerza bruta"}
        status, revert = response._execute_tier1(f, {}, ttl_min=60)
        self.assertEqual(revert, {"tool": "nft_ip", "ip": "198.51.100.67"})     # 03-H6: al set de IPv4
        self.assertTrue([c for c in self.nft if c[:6] == ["nft", "add", "element", "inet", "arx", "block_ipv4"]])

    def test_undo_expire_and_restore_know_the_scan_set(self):
        now = response._now()
        response.handle(self.scan(), enforce=True, cfg={}, now=now)
        (b,) = response._load_blocks()
        self.assertEqual(b["revert"]["tool"], "nft_scan")
        self.assertEqual(response._revert_argv(b["revert"]),
                         ["nft", "delete", "element", "inet", "arx", "scan_block4", "{ 198.51.100.66 }"])
        self.assertEqual(response._NFT_ELEMENT["nft_scan"](b["revert"]), ("scan_block4", "198.51.100.66"))
        self.kernel.clear()                                              # reinicio: se repone en SU set
        found = response.restore_kernel_blocks(now)
        self.assertEqual(found["kind"], "firewall_reset")
        self.assertIn("scan_block4 { 198.51.100.66 }", self.kernel)
        ok, msg = response.unblock("198.51.100.66")
        self.assertTrue(ok, msg)
        self.assertEqual(self.nft[-1][:6], ["nft", "delete", "element", "inet", "arx", "scan_block4"])
        response.handle(self.scan("198.51.100.70"), enforce=True, cfg={}, now=now)
        expired = response.expire_blocks(now + timedelta(minutes=62))
        self.assertEqual([e["revert"]["tool"] for e in expired], ["nft_scan"])

    def test_a_spoofed_scan_from_the_resolver_blocks_nothing(self):
        out = response.handle(self.scan("9.9.9.9"), enforce=True, cfg={})
        self.assertFalse(out.get("revert"))
        self.assertFalse([c for c in self.nft if c[:3] == ["nft", "add", "element"]])


class ForgeableEvidenceStaysHome(ScanOnlyCutsNewConnections):
    """Revisión S6, S7 y D2: lo que solo tiene SYN (falsificable) no frena a quien el host conoce, no escala, y no
    sale del host (AbuseIPDB, CrowdSec, indicadores)."""

    def test_a_scan_from_a_legit_source_or_from_someone_who_talked_before_is_only_alerted(self):
        from arx.modules import vaccines
        self.patch(vaccines, "_legit_sources", lambda: (set(), [__import__("ipaddress").ip_network("192.0.2.0/24")]))
        self.assertIn("confianza", response.protected_reason(self.scan("192.0.2.10"), {}))
        # el balanceador: conexiones completas a un puerto en escucha desde hace más de diez minutos
        self.patch(recon, "collect_ports", lambda: [{"proto": "tcp", "local": "0.0.0.0:443", "process": ""}])
        self.patch(recon, "collect_connections", lambda: [{"remote_ip": "::ffff:198.51.100.80", "local_port": 443,
                                                          "state": "ESTABLISHED"}])
        response._inbound.clear()
        self.addCleanup(response._inbound.clear)
        t0 = time.monotonic()   # 0.1.2 · estado (04-M7): memoria del proceso, con el reloj monotónico
        response.note_inbound_peers(now=t0 - 900)
        # verificación S-N5/O-N3: una sola vista (un GET, esperar diez minutos y escanear) ya no exime
        self.assertIsNone(response.protected_reason(self.scan("198.51.100.80"), {}))
        response.note_inbound_peers(now=t0 - 200)                 # tráfico sostenido: otra vista, 700 s después
        self.assertIn("antes", response.protected_reason(self.scan("198.51.100.80"), {}))
        self.assertEqual(response._inbound["198.51.100.80"]["last"], t0 - 200)   # la última vista se renueva
        self.assertIsNone(response.protected_reason(self.scan("198.51.100.81"), {}))
        response._inbound["198.51.100.82"] = {"first": t0 - 30, "last": t0 - 10, "sweeps": 3}   # todo en el escaneo
        self.assertIsNone(response.protected_reason(self.scan("198.51.100.82"), {}))
        # y las redes de balanceadores que configures
        self.assertIn("load_balancers", response.protected_reason(self.scan("198.51.100.83"),
                                                                  {"load_balancers": ["198.51.100.64/26"]}))
        # se configura con una orden, como todo (arx config set load_balancers …), y añadir afloja: pide tu cuenta
        from arx.modules import config_cli
        spec = config_cli._schema()["load_balancers"]
        self.assertEqual(config_cli.parse(spec, "198.51.100.64/26, 2001:db8::/48"), ["198.51.100.64/26", "2001:db8::/48"])
        self.assertFalse(config_cli._hardens(spec, ["198.51.100.64/26"]))

    def test_a_flood_of_new_addresses_cannot_push_out_a_long_standing_peer(self):
        """Verificación final D: _inbound desalojaba por orden de llegada; con miles de direcciones IPv6 de su /64 en un
        barrido se echaba al balanceador legítimo y volvía la ventana de diez minutos. Ahora IPv6 va por /64, se
        desaloja antes lo que tiene menos barridos y lo de trato largo no se desaloja."""
        self.patch(recon, "collect_ports", lambda: [{"proto": "tcp", "local": "0.0.0.0:443", "process": ""}])
        conns = [{"remote_ip": "198.51.100.80", "local_port": 443, "state": "ESTABLISHED"},
                 {"remote_ip": "2001:db8:aa::10", "local_port": 443, "state": "ESTABLISHED"}]
        self.patch(recon, "collect_connections", lambda: list(conns))
        response._inbound.clear()
        self.addCleanup(response._inbound.clear)
        t0 = time.monotonic()   # 0.1.2 · estado (04-M7): memoria del proceso, con el reloj monotónico
        response.note_inbound_peers(now=t0 - 1800)
        response.note_inbound_peers(now=t0 - 900)
        self.assertIn("antes", response.protected_reason(self.scan("198.51.100.80"), {}))
        self.assertIn("antes", response.protected_reason(self.scan("2001:db8:aa::99"), {}))   # su /64
        # en un barrido: miles de direcciones de un /64 del atacante y miles de IPv4 sueltas
        conns[:] = [{"remote_ip": f"2001:db8:bad:1::{i:x}", "local_port": 443, "state": "ESTABLISHED"}
                    for i in range(1, 3000)] + \
                   [{"remote_ip": f"203.0.{i // 250}.{i % 250 + 1}", "local_port": 443, "state": "ESTABLISHED"}
                    for i in range(response.INBOUND_MAX + 500)]
        response.note_inbound_peers(now=t0 - 60)
        self.assertLessEqual(len(response._inbound), response.INBOUND_MAX)
        self.assertLessEqual(len([k for k in response._inbound if k.startswith("2001:db8:bad:1:")]), 1)   # un /64, uno
        self.assertIn("antes", response.protected_reason(self.scan("198.51.100.80"), {}))
        self.assertIn("antes", response.protected_reason(self.scan("2001:db8:aa::10"), {}))

    def test_a_vaccine_seen_only_by_syn_is_treated_as_a_scan_and_never_escalates(self):
        f = {"kind": "intel_ip", "sev": "high", "target": {"ip": "185.220.101.50", "syn_only": True},
             "fp_key": "intel_ip|185.220.101.50", "detail": "vacuna"}
        out = response.handle(f, enforce=True, cfg={})
        self.assertEqual(out["revert"], {"tool": "nft_scan", "ip": "185.220.101.50"})
        self.assertFalse([c for c in self.nft if "block_ipv4" in " ".join(c)])
        self.assertEqual(config.read_json(response._strikes_path(), {}), {})   # no sube la escalera

    def test_the_vaccine_says_when_it_only_saw_syn(self):
        from arx.modules import sensors, vaccines
        self.patch(vaccines, "_active", lambda: {"ips": {"185.220.101.50", "185.220.101.51"}, "nets": []})
        self.patch(vaccines, "_vaccine_for_ip", lambda ip, active: "v1" if ip in active["ips"] else None)
        self.patch(recon, "collect_connections", lambda: [{"remote_ip": "185.220.101.51", "state": "ESTABLISHED"}])
        self.patch(sensors, "_scan_from_nft", lambda: {"185.220.101.50": {22}})
        got = {f["target"]["ip"]: f["target"].get("syn_only") for f in vaccines.findings()}
        self.assertEqual(got, {"185.220.101.50": True, "185.220.101.51": None})

    def test_tarpit_slows_only_what_is_new_and_old_rules_are_replaced(self):
        listing = ("table inet arx {\n\tset tarpit4 {\n\t}\n\tchain input {\n"
                   "\t\tip saddr @tarpit4 meter arx_tpp4 size 65535 { ip saddr limit rate over 50/second } drop\n"
                   "\t}\n}\n")
        self.patch(response, "_table_listing", lambda: listing)
        handles = ("table inet arx {\n\tchain input {\n"
                   "\t\tip saddr @tarpit4 meter arx_tpp4 size 65535 { ip saddr limit rate over 50/second } drop "
                   "# handle 41\n\t\tip6 saddr @tarpit6 meter arx_tpp6 size 65535 { ip6 saddr limit rate over "
                   "50/second } drop # handle 42\n\t}\n}\n")
        real = response.subprocess.run

        def run(argv, **kw):
            if list(argv[:3]) == ["nft", "-a", "list"]:
                self.nft.append(list(argv))
                return _R(0, handles)
            return real(argv, **kw)
        self.patch(response.subprocess, "run", run)
        self.assertTrue(_SETUP())   # la de verdad (la clase la sustituye por «lista»)
        flat = [" ".join(c) for c in self.nft]
        self.assertTrue(any("ct state new ip saddr @tarpit4 meter arx_tpq4" in c for c in flat))
        self.assertTrue(any("ct state new ip6 saddr @tarpit6 meter arx_tpq6" in c for c in flat))
        self.assertIn("nft delete rule inet arx input handle 41", flat)
        self.assertIn("nft delete rule inet arx input handle 42", flat)

    def test_what_only_has_syn_never_leaves_the_host(self):
        from arx.export import sinks
        from arx.modules import forensics, intel
        queued = []
        self.patch(intel, "queue_report", lambda f: queued.append(f["kind"]) or True)
        response.handle(self.scan(), enforce=True, cfg={})
        response.handle({"kind": "auth_bruteforce", "sev": "high", "target": {"ip": "198.51.100.90"},
                         "fp_key": "auth_bruteforce|x", "detail": "8 fallos de autenticación desde 198.51.100.90"},
                        enforce=True, cfg={})
        self.assertEqual(queued, ["auth_bruteforce"])
        cs = sinks.CrowdsecSink({"name": "cs", "type": "crowdsec", "machine_id": "m"})
        self.assertIsNone(cs.alert({"kind": "port_scan", "at": "x", "target": {"ip": "185.220.101.5"}}))
        self.assertIsNone(cs.alert({"kind": "intel_ip", "at": "x", "target": {"ip": "185.220.101.5",
                                                                              "syn_only": True}}))
        self.assertIsNotNone(cs.alert({"kind": "intel_ip", "at": "x", "target": {"ip": "185.220.101.5"}}))
        self.patch(recon, "local_ips", lambda: set())
        data = forensics.indicators()
        self.assertNotIn("198.51.100.66", data["ips"])
        self.assertNotIn("port_scan", data["attack_kinds"])


_SETUP = response._nft_setup


class VaccinesNeverAgainstLegit(Isolated):
    def test_intel_ip_spares_known_origins_and_legit_sources(self):
        from arx.modules import vaccines
        self.patch(response, "_known_origins", lambda: {"198.51.100.5"})
        self.patch(vaccines, "_legit_sources", lambda: ({"198.51.100.6"}, [__import__("ipaddress").ip_network(
            "192.0.2.0/24")]))
        f = lambda ip: {"kind": "intel_ip", "target": {"ip": ip}}   # noqa: E731
        self.assertIn("conoce", response.protected_reason(f("198.51.100.5"), {}))
        self.assertIn("confianza", response.protected_reason(f("198.51.100.6"), {}))
        self.assertIn("confianza", response.protected_reason(f("192.0.2.77"), {}))
        self.assertIsNone(response.protected_reason(f("198.51.100.99"), {}))


class EffectiveSshPort(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.conf = os.path.join(self.d, "sshd_config")
        os.makedirs(os.path.join(self.d, "sshd_config.d"))
        self.effective = None
        for obj, name, value in [(integrity, "SSHD_CONFIG", self.conf), (integrity, "SSHD_DIR", self.d),
                                 (integrity, "_sshd_T", lambda: self.effective),
                                 (recon, "SSHD_CHECK_S", 0.0),
                                 (response, "_sshd_listen_ports", lambda: set()),
                                 (response, "_ssh_socket_ports", lambda: set())]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        recon.clear_sshd_cache()
        self.addCleanup(recon.clear_sshd_cache)

    def write(self, main, dropin=""):
        with open(self.conf, "w") as f:
            f.write(main.replace("@D", self.d))
        with open(os.path.join(self.d, "sshd_config.d", "50-admin.conf"), "w") as f:
            f.write(dropin)

    def test_the_port_in_sshd_config_d_is_the_ssh_port(self):
        # Ubuntu ≥ 22.04 y Debian 12/13: el Include va primero y el admin cambia el puerto en el .d
        self.write("Include @D/sshd_config.d/*.conf\nPasswordAuthentication yes\n",
                   "Port 2222\nPasswordAuthentication no\n")
        self.assertEqual(response.ssh_ports(), {2222})
        ssh = recon.collect_ssh()
        self.assertEqual(ssh["password_auth"], "no")                     # el primer valor manda (el del .d)
        self.assertEqual(ssh["permit_root_login"], "prohibit-password")  # el valor por defecto de OpenSSH
        self.assertFalse([f for f in recon.analyze_surface({"ssh": ssh}) if "PasswordAuthentication" in f["detail"]])

    def test_several_ports_and_match_blocks(self):
        self.write("Port 22\nPort 2200\nMatch User backup\n  PasswordAuthentication yes\n")
        self.assertEqual(response.ssh_ports(), {22, 2200})
        self.assertEqual(recon.collect_ssh()["password_auth"], "yes")    # el de Match no es global: el por defecto

    def test_sshd_minus_t_wins_and_is_cached_by_generation(self):
        self.write("Port 22\n")
        from arx.modules import statsig
        p = mock.patch.object(statsig, "RACY_NS", 0)   # el fichero se acaba de escribir: su firma ya vale
        p.start()
        self.addCleanup(p.stop)
        calls = []
        self.effective = "port 2022\nlistenaddress 0.0.0.0:2022\nlistenaddress [::]:2023\n" \
                         "permitrootlogin without-password\npasswordauthentication no\n"
        with mock.patch.object(integrity, "_sshd_T", lambda: calls.append(1) or self.effective):
            self.assertEqual(response.ssh_ports(), {2022, 2023})
            self.assertEqual(recon.collect_ssh()["permit_root_login"], "prohibit-password")
            response.ssh_ports()
            self.assertEqual(len(calls), 1)                              # nada cambió: no se vuelve a preguntar
            with open(self.conf, "a") as f:
                f.write("# cambio\n")
            os.utime(self.conf, ns=(time.time_ns() + 5_000_000_000,) * 2)
            response.ssh_ports()
            self.assertEqual(len(calls), 2)

    def test_the_kernel_adds_what_sshd_really_listens_on(self):
        self.write("Port 22\n")
        listening = [{"proto": "tcp", "local": "0.0.0.0:2200", "process": 'users:(("sshd",pid=700,fd=3))'},
                     {"proto": "tcp", "local": "0.0.0.0:2201", "process": 'users:(("sshd",pid=4242,fd=3))'},
                     {"proto": "tcp", "local": "0.0.0.0:80", "process": 'users:(("nginx",pid=800,fd=6))'}]
        from arx.modules import procid
        response._sshd_listen_cache.update(at=None)
        self.addCleanup(response._sshd_listen_cache.update, at=None)
        with mock.patch.object(response, "_sshd_listen_ports", _LISTEN), \
                mock.patch.object(recon, "collect_ports", lambda: listening), \
                mock.patch.object(response, "_proc_uid", lambda pid: {700: 0, 4242: 1000}.get(pid)), \
                mock.patch.object(response, "_ppid_of", lambda pid: 1), \
                mock.patch.object(procid, "same_mount_ns", lambda pid: True), \
                mock.patch.object(procid, "protected", lambda exe, pid=None, **k: "sshd" if pid in (700, 4242) else None):
            # el de root cuenta; un usuario que lanza el sshd del sistema en un puerto alto, no
            self.assertEqual(response.ssh_ports(), {22, 2200})


class SshdReadLikeSshd(EffectiveSshPort):
    """Revisión S9, O8 y D5."""

    def test_the_port_of_ssh_socket(self):
        out = "Listen=[::]:2022 (Stream)\nListen=0.0.0.0:2023 (Stream)\nListen=/run/x.sock (Stream)\n\nListen=\n"
        response._ssh_socket_cache.update(at=None)
        self.addCleanup(response._ssh_socket_cache.update, at=None)
        with mock.patch.object(response.recon, "_run", lambda argv, **k: out if argv[:2] == ["systemctl", "show"]
                               else None):
            self.assertEqual(_SOCKET(), {2022, 2023})

    def test_an_unreadable_config_is_unknown_not_the_defaults(self):
        os.makedirs(self.conf)                         # existe y no se puede leer como fichero (sin root: 0600)
        self.assertIsNone(recon.collect_ssh())
        self.assertEqual(response.ssh_ports(), {22})   # lo que queda: el kernel o el de siempre
        self.assertEqual([f for f in recon.analyze_surface({"ssh": recon.collect_ssh()}) if f.get("area") == "ssh"], [])

    def test_a_match_in_a_drop_in_ends_with_its_file(self):
        self.write("Include @D/sshd_config.d/*.conf\nPort 2222\nPermitRootLogin no\n",
                   "Match User backup\n  PasswordAuthentication no\n")
        self.assertEqual(response.ssh_ports(), {2222})
        self.assertEqual(recon.collect_ssh()["permit_root_login"], "no")
        self.write("Match User x\n  Include @D/sshd_config.d/*.conf\n", "Port 2200\n")   # incluido dentro de Match
        self.assertEqual(response.ssh_ports(), {22})

    def test_root_login_severity(self):
        def sev(**ssh):
            return [f["sev"] for f in recon.analyze_surface({"ssh": ssh}) if "PermitRootLogin" in f["detail"]]
        self.assertEqual(sev(permit_root_login="yes", password_auth="yes"), ["high"])
        self.assertEqual(sev(permit_root_login="yes", password_auth="no", kbd_interactive="yes"), ["high"])
        self.assertEqual(sev(permit_root_login="yes", password_auth="no", kbd_interactive="no"), ["med"])
        self.assertEqual(sev(permit_root_login="prohibit-password", password_auth="yes"), ["low"])


_SOCKET = response._ssh_socket_ports
_LISTEN = response._sshd_listen_ports


if __name__ == "__main__":
    unittest.main()
