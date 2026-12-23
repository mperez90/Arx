"""0.1.2 · contención-identidad · 03-H5 (y H6 en el canal de una reverse shell): lo que el atacante ESCRIBE en un
fichero ya no elige qué destinos corta Arx, y lo que se corta lleva en el kernel un plazo largo que Arx renueva.

Antes, `/tmp/u.sh` con las IP de Telegram, de la IA y del espejo de paquetes hacía que una intrusión confirmada los
cortara sin plazo: el servidor quedaba sin alertas, sin IA y sin actualizaciones hasta que alguien lo levantara, y si
Arx dejaba de correr, para siempre. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import pwd  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import intrusion, netnew, procid, recon, response, selfnet  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

ME = pwd.getpwuid(os.getuid())
C2, TELEGRAM, MIRROR = "195.24.237.240", "149.154.167.220", "151.101.1.1"


class _R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class Kernel(unittest.TestCase):
    """nftables de mentira (lo que hay en cada set, con su plazo) y las conexiones del kernel con su dueño."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.nft, self.scripts, self.kernel = [], [], {}
        self.conns, self.uids, self.records = [], {}, []
        self.units, self.born, self.parents, self.sockets = {}, {}, {}, {}
        netnew._recent.clear()
        netnew._first.clear()
        self.addCleanup(netnew._recent.clear)
        self.addCleanup(netnew._first.clear)
        selfnet.clear_cache()
        self.addCleanup(selfnet.clear_cache)

        def run(argv, **kw):
            argv = [str(a) for a in argv]
            self.nft.append(argv)
            if argv[:2] == ["nft", "-f"]:
                self.scripts.append(kw.get("input") or "")
                for line in (kw.get("input") or "").splitlines():
                    words = line.split()
                    self.apply(words[0], words[4], line[line.index("{"):])
                return _R(0)
            if argv[:3] == ["nft", "get", "element"]:
                return _R(0 if (argv[5], self.el(argv[6])) in self.kernel else 1)
            if argv[:3] in (["nft", "add", "element"], ["nft", "delete", "element"]):
                self.apply(argv[1], argv[5], argv[6])
            return _R(0)
        for obj, name, value in [
                (os.environ, "ARX_STATE_DIR", os.path.join(self.d, "state")),
                (os.environ, "ARX_CONFIG_DIR", os.path.join(self.d, "cfg"))]:
            p = mock.patch.dict(obj, {name: value})
            p.start()
            self.addCleanup(p.stop)
        for obj, name, value in [
                (response.subprocess, "run", run), (response, "_is_linux_root", lambda: True),
                (response, "_nft_available", lambda: True), (response, "_nft_setup", lambda: True),
                (response, "record", lambda e: self.records.append(e)),
                (response, "ssh_session_peers", lambda: set()),
                (recon, "local_ips", lambda: {"127.0.0.1", "::1"}), (recon, "default_gateways", lambda: set()),
                (selfnet, "RESOLV_FILES", ()), (selfnet, "_may_resolve", lambda: False),
                (recon, "connection_owners", lambda all_netns=False: [dict(c) for c in self.conns]),
                (recon, "collect_ports", lambda: []),
                (response, "_proc_uid", lambda pid: self.uids.get(pid)),
                # la unidad del sistema de cada proceso, cuándo nació, su padre y los inodos de sus sockets
                (response, "_unit_name", lambda pid: self.units.get(pid)),
                (procid, "started_at", lambda pid: self.born.get(pid)),
                (response, "_proc_stat_map", lambda: {p: (pp, 1000 + p) for p, pp in self.parents.items()}),
                (recon, "_socket_inodes", lambda pid: set(self.sockets.get(pid, ()))),
                # la cuenta de la prueba es «normal» (en macOS el uid 501 sale como de servicio)
                (intrusion, "privilege", lambda user: "user")]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def el(text):
        return text.strip("{} ").split(" timeout")[0].strip()

    def apply(self, verb, sset, text):
        element = self.el(text)
        if verb == "add" and (sset, element) not in self.kernel:     # `add` no cambia lo que ya está
            self.kernel[(sset, element)] = text
        elif verb == "delete":
            self.kernel.pop((sset, element), None)

    def conn(self, pid, uid, ip, port, state="ESTABLISHED", inode=None):
        self.uids[pid] = uid
        inode = inode or str(900000 + pid)
        self.sockets.setdefault(pid, set()).add(inode)
        self.conns.append({"remote_ip": ip, "remote_port": port, "local_port": 40000 + pid % 1000, "state": state,
                           "pid": pid, "exe": "/tmp/.x/bot", "inode": inode})


@_fakeproc.isolated
class OnlyWhatTheKernelSaw(Kernel):
    def actor(self):
        return {"signals": [{"at": response._now().isoformat()}]}

    def test_literals_in_its_files_go_to_the_report_not_to_the_firewall(self):
        now = time.time()
        netnew.remember(ME.pw_uid, C2, 80, now)                      # su cron llamó de verdad a su servidor
        extra = [(C2, 80), (TELEGRAM, 443), ("160.79.104.10", 443), (MIRROR, 80), ("10.0.0.9", 80)]
        out = intrusion._cut_c2(ME.pw_name, self.actor(), extra)
        self.assertEqual(sorted(k for k in self.kernel), [("c2_out4", f"{C2} . 80")])
        report = " ".join(out)
        self.assertIn(f"{TELEGRAM}:443", report)                      # lo que solo estaba escrito, para revisar
        self.assertIn("nunca la vio", report)
        self.assertNotIn("10.0.0.9", report)                          # lo privado ni se nombra

    def test_what_it_has_open_now_counts_as_seen(self):
        self.conn(4242, ME.pw_uid, C2, 4444)
        with mock.patch.object(intrusion, "_live_destinations", intrusion._live_destinations):
            intrusion._cut_c2(ME.pw_name, self.actor())
        self.assertIn(("c2_out4", f"{C2} . 4444"), self.kernel)

    def test_a_pair_another_account_or_root_uses_is_not_cut(self):
        netnew.remember(ME.pw_uid, MIRROR, 443, time.time())
        netnew.remember(ME.pw_uid, C2, 80, time.time())
        self.conn(1, 0, MIRROR, 443)                                   # apt, como root, ahora mismo
        intrusion._cut_c2(ME.pw_name, self.actor())
        # 0.1.2 · lim-red (L2-6): el par que usa otra cuenta (apt, como root) ya no queda abierto para el actor: se
        # corta SOLO para su cuenta (c2u_out); para todo el host, solo su C2. Root nunca se corta por cuenta.
        scoped = [("c2u_out4", f"{ME.pw_uid} . {MIRROR} . 443"), ("c2u_peer4", f"{MIRROR} . 443")] \
            if ME.pw_uid > 0 else []
        self.assertEqual(sorted(self.kernel), sorted([("c2_out4", f"{C2} . 80"), *scoped]))
        why = response.c2_keep_reason(MIRROR, 443, ME.pw_uid)
        self.assertIn("otra cuenta o un servicio", why)

    def test_a_flow_of_its_service_from_before_the_first_signal_is_respected(self):
        # la cuenta de un servicio se comparte: un destino que su historial de conexiones nuevas ya tenía ANTES de la
        # primera señal es de la aplicación, no del atacante (verificación S-S1/O-O6)
        self.units[900], self.born[900] = "php8.2-fpm.service", 1000.0
        self.conn(900, ME.pw_uid, C2, 443)
        t0 = time.time() - 10000                                       # el historial caduca: horas reales
        netnew.remember(ME.pw_uid, C2, 443, t0 + 1500)
        self.assertIsNotNone(response.c2_keep_reason(C2, 443, ME.pw_uid, since=t0 + 2000))
        self.assertIsNone(response.c2_keep_reason(C2, 443, ME.pw_uid, pids=[900], since=t0 + 2000))   # sus procesos, no

    def test_a_webshell_inside_php_fpm_is_cut_even_from_an_older_worker(self):
        """Verificación S-S1/O-O6: el nacimiento del proceso lo controla el atacante; lo que cuenta es si ese destino es
        nuevo para la cuenta desde la primera señal. La shell (5001) lanzó otro programa (5002) con el socket
        heredado; el worker de php-fpm (5003) nació ANTES del ataque y también abre el canal."""
        unit = "php8.2-fpm.service"
        for pid, parent in ((5000, 1), (5001, 5000), (5002, 5001), (5003, 5000)):
            self.parents[pid] = parent
            self.units[pid] = unit
        self.born.update({5000: 100.0, 5001: 2100.0, 5002: 2110.0, 5003: 150.0})
        self.conn(5002, 33, C2, 4444, inode="777")                     # el hijo, con el socket heredado
        self.sockets[5001] = {"777"}
        t0 = time.time() - 10000
        netnew.remember(33, C2, 4444, t0 + 2105)                       # visto por primera vez con el ataque
        self.assertIsNone(response.c2_keep_reason(C2, 4444, 33, pids=[5001], since=t0 + 2000))
        self.conn(5003, 33, C2, 4444)                                  # el worker viejo, al mismo destino nuevo
        self.assertIsNone(response.c2_keep_reason(C2, 4444, 33, pids=[5001], since=t0 + 2000))
        self.assertIsNotNone(response.c2_keep_reason(C2, 4444, 33, pids=[5001], since=t0 + 2000, proven=False))

    def test_the_reverse_shell_anchors_since_to_the_attack_not_to_its_own_birth(self):
        """Verificación S-S1: `since` era el nacimiento de la propia shell. Ahora es la primera señal del actor o la
        primera vez que la cuenta habló con ese destino."""
        t0 = time.time() - 3 * 3600
        netnew.remember(ME.pw_uid, C2, 4444, t0)
        self.assertEqual(response.attack_since(ME.pw_uid, C2, 4444), t0)
        with mock.patch.object(intrusion, "load", lambda d=None: {"actors": {ME.pw_name: {"signals": [
                {"at": "1970-01-01T01:00:00+00:00"}]}}}):
            self.assertEqual(response.attack_since(ME.pw_uid, C2, 4444), 3600.0)

    def test_the_intrusion_cuts_the_live_c2_of_a_service_account(self):
        self.units[5001] = self.units[5002] = "php8.2-fpm.service"
        self.parents.update({5001: 1, 5002: 5001})
        self.born.update({5001: time.time() - 60, 5002: time.time() - 30})
        self.conn(5002, ME.pw_uid, C2, 4444)
        actor = {"signals": [{"at": response._now().isoformat(), "cls": "exec",
                              "finding": {"kind": "reverse_shell", "target": {"pids": [5001], "ip": C2, "port": 4444}}}]}
        with mock.patch.object(intrusion, "_live_destinations", intrusion._live_destinations):
            intrusion._cut_c2(ME.pw_name, actor)
        self.assertIn(("c2_out4", f"{C2} . 4444"), self.kernel)

    def test_the_intrusion_does_not_let_the_attacker_age_its_c2(self):
        """Verificación final B: la contención de la intrusión pasaba since=_since(actor). Si la cuenta ya había hablado
        con el C2 antes de la primera señal, un flujo hermano en la misma unidad pasaba por «de la aplicación» y el C2
        probado no se cortaba. Ahora usa attack_since, como la reverse shell."""
        unit = "php8.2-fpm.service"
        for pid, parent in ((5000, 1), (5001, 5000), (5003, 5000)):
            self.parents[pid], self.units[pid] = parent, unit
        self.conn(5003, ME.pw_uid, C2, 4444)                            # un worker hermano, con el canal
        netnew.remember(ME.pw_uid, C2, 4444, time.time() - 5 * 3600)    # ya habló con él antes de la primera señal
        actor = {"signals": [{"at": response._now().isoformat(), "cls": "exec",
                              "finding": {"kind": "reverse_shell", "target": {"pids": [5001], "ip": C2, "port": 4444}}}]}
        with mock.patch.object(intrusion, "privilege", lambda u: "service"), \
                mock.patch.object(intrusion, "_live_destinations", intrusion._live_destinations):
            intrusion._cut_c2(ME.pw_name, actor)
        self.assertIn(("c2_out4", f"{C2} . 4444"), self.kernel)

    def test_one_account_cannot_push_out_the_history_of_another(self):
        """Verificación final B: _first era un FIFO global sin caducidad; una cuenta que abriera miles de destinos
        borraba el historial de las demás. Ahora va por cuenta, con tope y caducidad."""
        now = time.time()
        netnew.remember(1001, "45.9.148.25", 587, now - 3600)          # el SMTP de siempre de la aplicación
        for i in range(netnew.MAX_UIDS * 64 + 10):                     # otra cuenta inunda
            netnew.remember(1002, f"198.18.{i // 250}.{i % 250}", 443, now)
        self.assertEqual(netnew.first_seen(1001, "45.9.148.25", 587), now - 3600)
        # dentro de su propia cuenta: lo que sigue usando se queda; lo que no, se olvida antes
        netnew.remember(1002, "45.9.148.26", 443, now - 60)
        for i in range(netnew.MAX_FIRST_PER_UID - 1):
            netnew.remember(1002, f"198.19.{i // 250}.{i % 250}", 443, now)
            if i % 100 == 0:
                netnew.remember(1002, "45.9.148.26", 443, now)         # la sigue usando
        self.assertEqual(netnew.first_seen(1002, "45.9.148.26", 443), now - 60)
        # y caduca: sin usarla en FIRST_KEEP_S, ya no es «de siempre»
        self.assertIsNone(netnew.first_seen(1001, "45.9.148.25", 587, now=now + netnew.FIRST_KEEP_S))

    def test_arx_destinations_are_never_cut(self):
        with mock.patch.object(selfnet, "hosts", lambda cfg=None: {"api.telegram.org": "Telegram"}):
            selfnet.refresh(wait=True, resolver=lambda h: [TELEGRAM])
        netnew.remember(ME.pw_uid, TELEGRAM, 443, time.time())
        out = intrusion._cut_c2(ME.pw_name, self.actor())
        self.assertEqual(self.kernel, {})
        self.assertIn("api.telegram.org", " ".join(out))


@_fakeproc.isolated
class OnlyProvenC2HasNoTimeLimit(Kernel):
    """Revisión S5: «visto por el kernel» es cualquier conexión de la cuenta: sus copias, su SMTP, su LDAP. Sin plazo
    solo lo que es un C2 con pruebas; lo demás, con plazo."""

    def actor(self, signals=()):
        return {"signals": [{"at": response._now().isoformat()}, *signals]}

    def test_a_destination_it_merely_talked_to_is_cut_for_a_day(self):
        netnew.remember(ME.pw_uid, "45.9.148.25", 587, time.time())          # su SMTP
        intrusion._cut_c2(ME.pw_name, self.actor())
        (b,) = response._load_blocks()
        self.assertIsNotNone(b["expires_at"])
        self.assertNotIn("decision", b)
        self.assertIn(f"timeout {intrusion.C2_OBSERVED_TTL_MIN + 1}m", self.kernel[("c2_out4", "45.9.148.25 . 587")])

    def test_proven_c2_waits_for_a_person(self):
        netnew.remember(ME.pw_uid, C2, 80, time.time())                         # el cron del bot…
        signal = {"at": response._now().isoformat(), "finding": {"kind": "reverse_shell",
                                                                  "target": {"ip": "91.92.93.94", "port": 4444}}}
        intrusion._cut_c2(ME.pw_name, self.actor([signal]), extra=[(C2, 80)])   # …que nombra su script
        by_ip = {b["revert"]["ip"]: b for b in response._load_blocks()}
        # verificación S-S5: que lo nombre un fichero suyo no basta (el atacante controla el fichero y la conexión):
        # un día; el canal de la reverse shell, sin plazo
        self.assertEqual({ip: b.get("decision") for ip, b in by_ip.items()}, {C2: None, "91.92.93.94": "pending"})
        self.assertIsNotNone(by_ip[C2]["expires_at"])
        with mock.patch.object(intrusion, "_vaccinated", lambda ip: ip == "45.9.148.30"):
            netnew.remember(ME.pw_uid, "45.9.148.30", 8443, time.time())
            intrusion._cut_c2(ME.pw_name, self.actor())
        self.assertEqual([b.get("decision") for b in response._load_blocks() if b["revert"]["ip"] == "45.9.148.30"],
                         ["pending"])

    def test_what_it_already_used_before_the_first_signal_is_not_cut(self):
        """Verificación O-N2: sin prueba de C2, su SMTP, su pasarela de pago o su S3 (ya en su historial de netnew antes
        de la primera señal) no se cortan; en una cuenta de servicio, solo lo que tiene un proceso del propio actor."""
        old = time.time() - 6 * 3600
        netnew.remember(ME.pw_uid, "45.9.148.25", 587, old)                    # su SMTP, de siempre
        netnew.remember(ME.pw_uid, "45.9.148.25", 587, time.time())
        actor = {"signals": [{"at": response._now().isoformat()}]}
        out = intrusion._cut_c2(ME.pw_name, actor)
        self.assertEqual(self.kernel, {})
        self.assertIn("45.9.148.25:587", " ".join(out))
        netnew.remember(ME.pw_uid, "45.9.148.26", 443, time.time())            # nuevo con el ataque
        with mock.patch.object(intrusion, "privilege", lambda u: "service"):
            intrusion._cut_c2(ME.pw_name, actor)                                # nadie del actor lo tiene: no
        self.assertEqual(self.kernel, {})
        self.parents[5001] = 1
        self.conn(5001, ME.pw_uid, "45.9.148.26", 443)
        actor["signals"].append({"at": response._now().isoformat(), "finding": {"kind": "executables",
                                                                                  "target": {"pids": [5001]}}})
        with mock.patch.object(intrusion, "privilege", lambda u: "service"):
            intrusion._cut_c2(ME.pw_name, actor)                                # un proceso suyo sí: un día
        self.assertIn(("c2_out4", "45.9.148.26 . 443"), self.kernel)

    def test_the_proven_c2_goes_first_and_only_real_cut_attempts_count(self):
        """Verificación final A: los destinos de las señales iban al final y el tope (C2_MAX) contaba también lo
        privado o compartido. Con dieciséis pares cualesquiera, el pool del minero ni se procesaba."""
        now = time.time()
        for i in range(20):
            netnew.remember(ME.pw_uid, f"10.9.0.{i + 1}", 443, now)              # privadas: ni se intentan
        for i in range(20):
            netnew.remember(ME.pw_uid, f"45.9.149.{i + 1}", 443, now)            # públicas, nuevas con el ataque
        pool = {"at": response._now().isoformat(), "finding": {"kind": "cryptominer",
                                                                "target": {"ip": "91.92.93.95", "port": 3333}}}
        intrusion._cut_c2(ME.pw_name, self.actor([pool]))
        blocks = response._load_blocks()
        self.assertEqual([b.get("decision") for b in blocks if b["revert"]["ip"] == "91.92.93.95"], ["pending"])
        self.assertEqual(len(blocks), intrusion.C2_MAX)                           # el tope cuenta cortes, no pares

    def test_shared_looks_at_everything_remembered_not_only_since_the_first_signal(self):
        now = time.time()
        netnew.remember(ME.pw_uid, MIRROR, 443, now)
        netnew.remember(0, MIRROR, 443, now - 20 * 3600)                        # root lo usó hace 20 h
        self.assertIsNotNone(response.c2_keep_reason(MIRROR, 443, ME.pw_uid, since=now - 3600))


class LongNativeTimeoutRenewed(Kernel):
    def test_the_cut_has_a_long_native_timeout_and_no_time_limit_for_arx(self):
        msg = response.cut_c2(C2, 80, "test")
        self.assertIn("sin plazo", msg)
        self.assertIn(f"timeout {response.LONG_NATIVE_MIN}m", self.kernel[("c2_out4", f"{C2} . 80")])
        (b,) = response._load_blocks()
        self.assertIsNone(b["expires_at"])
        self.assertEqual(b["decision"], "pending")

    def test_renewed_in_one_transaction_once_a_day(self):
        now = response._now()
        response.cut_c2(C2, 80, "test")
        self.assertEqual(response.renew_native(now + timedelta(hours=12)), 0)   # aún fresco
        later = now + timedelta(days=1, minutes=1)
        self.assertEqual(response.renew_native(later), 1)
        self.assertEqual(self.scripts[-1], f"add element inet arx c2_out4 {{ {C2} . 80 }}\n"
                                           f"delete element inet arx c2_out4 {{ {C2} . 80 }}\n"
                                           f"add element inet arx c2_out4 {{ {C2} . 80 timeout "
                                           f"{response.LONG_NATIVE_MIN}m }}\n")
        (b,) = response._load_blocks()
        self.assertEqual(response._parse_dt(b["native_until"]),
                         later.replace(microsecond=0) + timedelta(minutes=response.LONG_NATIVE_MIN))   # al segundo

    def test_what_an_older_version_left_with_no_timeout_gets_one(self):
        response._save_blocks([{"fp": "x", "kind": "c2_contact", "decision": "kept", "expires_at": None,
                                "revert": {"tool": "nft_c2", "ip": C2, "port": 80}}])
        self.kernel[("c2_out4", f"{C2} . 80")] = f"{{ {C2} . 80 }}"
        self.assertEqual(response.renew_native(), 1)
        self.assertIn("timeout", self.kernel[("c2_out4", f"{C2} . 80")])
        self.assertIn("native_until", response._load_blocks()[0])

    def test_if_arx_was_stopped_for_a_week_it_is_put_back_without_a_false_alarm(self):
        now = response._now()
        response.cut_c2(C2, 80, "test")
        self.kernel.clear()                                           # el plazo nativo venció: es lo esperado
        self.assertIsNone(response.restore_kernel_blocks(now + timedelta(days=8)))
        self.assertIn(("c2_out4", f"{C2} . 80"), self.kernel)
        response._kernel_verified.update(gen=None, sig=None, at=0.0)
        self.kernel.clear()                                           # pero si falta con días por delante, se dice
        found = response.restore_kernel_blocks(now + timedelta(days=8, hours=1))
        self.assertEqual(found["kind"], "firewall_reset")


class RenewalAndRestoreSafety(Kernel):
    """Revisión S10, S11, O7 y O9."""

    def test_a_concurrent_lift_is_never_brought_back(self):
        """S10: restore relee el registro bajo el mismo cerrojo que «deshacer» antes de reponer (ya era así; se fija con
        una prueba): un bloqueo que alguien levanta entre la lectura y la reposición no vuelve."""
        response.cut_c2(C2, 80, "test")
        self.kernel.clear()
        real_has = response._nft_has
        calls = []

        def has(name, element):
            calls.append(1)
            if len(calls) == 1:                    # justo después de la primera mirada, otro proceso lo levanta
                response._save_blocks([])
            return real_has(name, element)
        with mock.patch.object(response, "_nft_has", has):
            self.assertIsNone(response.restore_kernel_blocks())
        self.assertEqual(self.kernel, {})

    def test_what_goes_to_nft_f_is_validated(self):
        """S11: ni un puerto ni un protocolo de texto libre en `nft -f`."""
        for bad in ({"tool": "nft", "proto": "tcp; flush ruleset", "port": 22},
                    {"tool": "nft", "proto": "tcp", "port": "22 }; flush ruleset; {"},
                    {"tool": "nft", "proto": "tcp", "port": 70000},
                    {"tool": "nft_c2", "ip": C2, "port": "80 }"},
                    {"tool": "nft_c2", "ip": f"{C2}; x", "port": 80}):
            with self.assertRaises(ValueError, msg=bad):
                response._NFT_ELEMENT[bad["tool"]](bad)
        self.assertEqual(response._NFT_ELEMENT["nft"]({"tool": "nft", "proto": "udp", "port": 53}), ("block_udp", "53"))

    def test_a_failing_renewal_backs_off_and_warns(self):
        """O7: si la renovación falla, no se reintenta en cada barrido sin pausa, y tras varios fallos se avisa."""
        response.cut_c2(C2, 80, "test")
        response._renew_fail.clear()
        self.addCleanup(response._renew_fail.clear)
        tries = []
        later = response._now() + timedelta(days=1, minutes=1)
        with mock.patch.object(response, "_nft_replace",
                               lambda *a: tries.append(1) or _R(1, err="Error: Could not process rule")), \
                mock.patch.object(response, "_nft_has", lambda n, e: True), \
                mock.patch.object(response.time, "monotonic") as mono:
            for t in (0, 1, 2, 61, 62, 200, 10_000):
                mono.return_value = 1000.0 + t
                response.renew_native(later)
        self.assertEqual(len(tries), 4)          # a los 0, 61, 200 y 10 000 s: 60, 120, 240 s… de espera, no cada barrido
        self.assertEqual(len([r for r in self.records if r.get("kind") == "renew_failed" and r["sev"] == "high"]), 1)

    def test_doctor_lists_ufw_blocks_that_would_outlive_arx(self):
        from arx.modules import doctor
        self.assertEqual(doctor.check_blocks({})["status"], "ok")
        response._save_blocks([{"fp": "o", "decision": "pending", "expires_at": None, "detail": "origen",
                                "revert": {"tool": "ufw_ip", "ip": "185.220.101.4"}}])
        c = doctor.check_blocks({})
        self.assertEqual(c["status"], "warn")
        self.assertIn("185.220.101.4", c["detail"])


@_fakeproc.isolated
class ReverseShellChannel(Kernel):
    def shell(self, ip, port=4444):
        self.conn(4242, 1000, ip, port)
        return {"kind": "reverse_shell", "sev": "crit", "fp_key": f"reverse_shell|/tmp/.x/bot|{ip}:{port}",
                "detail": "shell", "target": {"ip": ip, "port": port, "exe": "/tmp/.x/bot", "pids": [4242]}}

    def test_a_mapped_ipv4_is_cut_where_the_wire_carries_it(self):
        with mock.patch.object(response, "_signal", lambda *a, **k: True):
            status, revert = response._execute_tier1(self.shell(f"::ffff:{C2}"), {})
        self.assertEqual(revert["ip"] if revert["tool"] == "nft_c2" else None, C2)
        self.assertIn(("c2_out4", f"{C2} . 4444"), self.kernel)                   # nunca en c2_out6
        self.assertIn(f"timeout {response.LONG_NATIVE_MIN}m", self.kernel[("c2_out4", f"{C2} . 4444")])

    def test_a_channel_root_also_uses_is_not_cut(self):
        self.conn(1, 0, C2, 4444)
        with mock.patch.object(response, "_signal", lambda *a, **k: True):
            status, _ = response._execute_tier1(self.shell(C2), {})
        self.assertEqual(self.kernel, {})
        self.assertIn("no se corta", status)


if __name__ == "__main__":
    unittest.main()
