"""Arx · núcleo: respuesta: los actuadores (cortafuegos, suspensión, confinamiento, cuentas).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import pwd  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, host_network, legacy_signals, setUpModule, strict, system_binaries, tearDownModule  # noqa: E402,F401
from arx import runcmd  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


@_fakeproc.isolated
@legacy_signals
class SuspendActuatorTests(unittest.TestCase):
    """F5 — suspensión real de procesos (SIGSTOP) con reversión automática (SIGCONT)."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.kills = []
        for target, value in [("_is_linux_root", lambda: True), ("ssh_ports", lambda: {22})]:
            p = mock.patch.object(response, target, value)
            p.start()
            self.addCleanup(p.stop)
        pk = mock.patch.object(response.os, "kill",
                               lambda pid, sig: self.kills.append((pid, sig)))
        pk.start()
        self.addCleanup(pk.stop)

    def _exe(self, exe):
        return {"kind": "executables", "sev": "high",
                "detail": f"ejecutable nuevo: {exe}", "target": {"exe": exe},
                "set": "executables", "item": exe}

    def _live(self, pids):
        p = mock.patch.object(self.r, "_pids_for_exe", lambda exe, births=None: list(pids))
        p.start()
        self.addCleanup(p.stop)

    def test_refuses_bare_name(self):
        o = self.r.handle(self._exe("minerd"), enforce=True, cfg={})  # sin ruta → inseguro
        self.assertEqual(self.kills, [])
        self.assertIn("no se suspende por nombre", o["status"])

    def test_low_severity_system_binary_is_never_suspended(self):
        """B9: un binario de sistema fuera de la base (sev low) solo se observa. Suspenderlo
        congelaría TODOS sus procesos — con /usr/bin/bash, la shell del propio operador."""
        self._live((111, 222))
        f = {**self._exe("/usr/bin/bash"), "sev": "low"}
        o = self.r.handle(f, enforce=True, cfg={})
        self.assertEqual(self.kills, [])
        self.assertEqual(o["tier"], 0)
        self.assertEqual(self.r._load_blocks(), [])
        self.assertEqual(self.r.recent_actions(), [])  # tampoco gasta el freno de seguridad

    def test_refuses_protected_exe(self):
        system_binaries(self)   # 0.1.2, 03-H1: el sshd del sistema por su identidad, como en un servidor
        o = self.r.handle(self._exe("/usr/sbin/sshd"), enforce=True, cfg={})
        self.assertEqual(self.kills, [])
        self.assertEqual(o["tier"], 0)  # intocable: baja a observar antes de ejecutar

    def test_dead_process_registers_nothing(self):
        self._live(())
        o = self.r.handle(self._exe("/tmp/miner"), enforce=True, cfg={})
        self.assertEqual(self.kills, [])
        self.assertIn("ya no está vivo", o["status"])
        self.assertEqual(self.r._load_blocks(), [])

    def test_suspend_registers_sigstop_revert(self):
        import signal
        self._live((4242, 4343))
        o = self.r.handle(self._exe("/tmp/miner"), enforce=True, cfg={})
        self.assertEqual(self.kills, [(4242, signal.SIGSTOP), (4343, signal.SIGSTOP)])
        self.assertIn("SIGCONT", o["status"])
        revert = self.r._load_blocks()[0]["revert"]
        self.assertEqual(revert, {"tool": "sigstop", "exe": "/tmp/miner", "pids": [4242, 4343]})

    def test_expiry_sigcont_only_if_same_exe(self):
        import signal
        self._live((4242,))
        self.r.handle(self._exe("/tmp/miner"), enforce=True, cfg={})
        self.kills.clear()
        # el PID fue reutilizado por OTRO binario → no se toca
        pr = mock.patch.object(self.r.os, "readlink", lambda p: "/usr/bin/otro")
        pr.start()
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        with strict():
            self.r.expire_blocks(now=later)
        pr.stop()
        self.assertEqual(self.kills, [])
        # mismo binario → SIGCONT real
        self._live((5555,))
        self.r.handle(self._exe("/tmp/miner2"), enforce=True, cfg={})
        self.kills.clear()
        pr2 = mock.patch.object(self.r.os, "readlink", lambda p: "/tmp/miner2")
        pr2.start()
        self.addCleanup(pr2.stop)
        with strict():
            self.r.expire_blocks(now=later + timedelta(minutes=1))
        self.assertEqual(self.kills, [(5555, signal.SIGCONT)])

    def test_malformed_sigstop_revert_rejected(self):
        self.assertIsNone(self.r._apply_revert({"tool": "sigstop", "exe": "relativo", "pids": [5]}))
        self.assertIsNone(self.r._apply_revert({"tool": "sigstop", "exe": "/x", "pids": [1]}))
        self.assertIsNone(self.r._apply_revert({"tool": "sigstop", "exe": "/x", "pids": "9"}))
        self.assertEqual(self.kills, [])


class NftActuatorTests(unittest.TestCase):
    """F5 — nftables como ejecutor nativo cuando no hay ufw activo (timeout nativo)."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(argv)
            return R()
        for target, value in [("_is_linux_root", lambda: True),
                              ("_ufw_active", lambda: False),
                              ("ssh_ports", lambda: {22})]:
            p = mock.patch.object(response, target, value)
            p.start()
            self.addCleanup(p.stop)
        self._patch(runcmd, "tool",  # host sin ufw, con nft
                    lambda c: "/usr/sbin/nft" if c == "nft" else None)
        self._patch(response.subprocess, "run", fake_run)

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _flat(self):
        return [" ".join(c) for c in self.calls]

    def _port(self, port):
        return {"kind": "listen_ports", "sev": "high", "detail": f"nuevo puerto {port}",
                "target": {"proto": "tcp", "port": port, "exposed": "all"},
                "set": "listen_ports", "item": f"tcp {port} all"}

    def test_blocks_via_nft_when_no_ufw(self):
        o = self.r.handle(self._port(4444), enforce=True, cfg={})
        flat = self._flat()
        self.assertTrue(any("nft add table inet arx" in c for c in flat))
        self.assertTrue(any("add element inet arx block_tcp { 4444 timeout 61m }" in c
                            for c in flat))
        self.assertIn("nftables", o["status"])
        self.assertEqual(self.r._load_blocks()[0]["revert"],
                         {"tool": "nft", "port": 4444, "proto": "tcp"})

    def test_expiry_deletes_nft_element(self):
        self.r.handle(self._port(4444), enforce=True, cfg={})
        self.calls.clear()
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        self.r.expire_blocks(now=later)
        self.assertEqual(self._flat(),
                         ["nft delete element inet arx block_tcp { 4444 }"])

    def test_no_executor_is_honest(self):
        self._patch(runcmd, "tool", lambda c: None)
        o = self.r.handle(self._port(4444), enforce=True, cfg={})
        self.assertIn("no hay ejecutor", o["status"])
        self.assertEqual(self.r._load_blocks(), [])

    def test_revert_shape_nft_validated(self):
        self.assertEqual(self.r._revert_argv({"tool": "nft", "port": 53, "proto": "udp"}),
                         ["nft", "delete", "element", "inet", "arx", "block_udp", "{ 53 }"])
        self.assertIsNone(self.r._revert_argv({"tool": "nft", "port": 70000, "proto": "tcp"}))


class NftScanTrackTests(unittest.TestCase):
    """Pista de escaneo del kernel: sets inet arx scan4/6 (primario, sin carreras)."""

    NFT_OUT = """table inet arx {
\tset scan4 {
\t\ttype ipv4_addr . inet_service
\t\telements = { 172.18.0.3 . 22 timeout 10m, 172.18.0.3 . 9001,
\t\t             172.18.0.3 . 9002, 172.18.0.3 . 9003, 172.18.0.3 . 9004,
\t\t\t     172.18.0.3 . 9005, 172.18.0.3 . 9006, 172.18.0.3 . 9007,
\t\t\t     91.189.91.19 . 443 }
\t}
}
"""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import recon, sensors
        self.s = sensors
        p = mock.patch.object(recon, "local_ips", lambda: {"127.0.0.1", "::1", "172.18.0.2"})
        p.start()
        self.addCleanup(p.stop)
        # la última lectura de nft se recuerda entre llamadas (SCAN_EVERY_S): que no pase a la prueba siguiente
        sensors._scan_read.update(at=None, nft=False)
        self.addCleanup(sensors._scan_read.update, at=None, nft=False)

    def _run_canned(self, out):
        class R:
            returncode, stderr = 0, ""
            stdout = out
        return lambda *a, **k: R()

    def test_parses_kernel_track_and_fires(self):
        self._p1 = mock.patch.object(runcmd, "tool", lambda c: "/usr/sbin/nft")
        self._p1.start()
        self.addCleanup(self._p1.stop)
        self._p2 = mock.patch.object(self.s.subprocess, "run",
                                     self._run_canned(self.NFT_OUT))
        self._p2.start()
        self.addCleanup(self._p2.stop)
        hits = self.s._scan_from_nft()
        self.assertEqual(len(hits["172.18.0.3"]), 8)   # 8 puertos distintos
        self.assertEqual(hits["91.189.91.19"], {443})  # 1 puerto: no es escaneo
        ev = self.s.detect_port_scan()
        self.assertEqual([e["target"]["ip"] for e in ev], ["172.18.0.3"])

    def test_no_nft_means_fallback(self):
        p = mock.patch.object(runcmd, "tool", lambda c: None)
        p.start()
        self.addCleanup(p.stop)
        self.assertIsNone(self.s._scan_from_nft())

    def test_nft_setup_creates_track_sets_and_syn_rules(self):
        """La pista se instala con la tabla: sets scan4/6 + reglas SYN por familia."""
        _isolate(self)
        from arx.modules import response
        calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            calls.append(" ".join(argv))
            return R()
        for target, value in [("_is_linux_root", lambda: True),
                              ("_nft_available", lambda: True)]:
            p = mock.patch.object(response, target, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(response.subprocess, "run", fake_run)
        p.start()
        self.addCleanup(p.stop)
        self.assertTrue(response.ensure_nft_tracking())
        self.assertTrue(any("add set inet arx scan4" in c for c in calls))
        self.assertTrue(any("add set inet arx scan6" in c for c in calls))
        syn_rules = [c for c in calls if "add @scan" in c]
        self.assertEqual(len(syn_rules), 2)  # una para ip, otra para ip6


class BlockIpActuatorTests(unittest.TestCase):
    """F5 — bloqueo de IP (escaneo/fuerza bruta) vía nftables con timeout nativo."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(argv)
            if list(argv[:3]) == ["nft", "get", "element"]:   # 0.1.2: lo que se añade no estaba antes
                return type("Absent", (), {"returncode": 1, "stderr": "", "stdout": ""})()
            return R()
        for target, value in [("_is_linux_root", lambda: True),
                              ("_ufw_active", lambda: False),
                              ("ssh_ports", lambda: {22})]:
            p = mock.patch.object(response, target, value)
            p.start()
            self.addCleanup(p.stop)
        self._patch(runcmd, "tool",  # host sin ufw, con nft
                    lambda c: "/usr/sbin/nft" if c == "nft" else None)
        self._patch(response.subprocess, "run", fake_run)
        self._patch(response.recon, "local_ips", lambda: {"127.0.0.1", "::1", "10.0.0.9"})
        self._patch(response.recon, "collect_connections", lambda: [])

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _flat(self):
        return [" ".join(c) for c in self.calls]

    def _scan(self, ip):
        return {"kind": "port_scan", "sev": "high", "detail": f"escaneo desde {ip}",
                "target": {"ip": ip}}

    # 0.1.2, 03-H2: un escaneo (solo SYN, falsificable) va a su set, que solo corta conexiones nuevas; la fuerza bruta,
    # al bloqueo pleno de block_ipv4
    def test_blocks_ip_via_nft_with_native_timeout(self):
        o = self.r.handle(self._scan("203.0.113.7"), enforce=True, cfg={})
        self.assertTrue(any("add element inet arx scan_block4 { 203.0.113.7 timeout 61m }"
                            in c for c in self._flat()))
        self.assertFalse(any("add element inet arx block_ipv4" in c for c in self._flat()))
        self.assertIn("nftables", o["status"])
        self.assertEqual(self.r._load_blocks()[0]["revert"],
                         {"tool": "nft_scan", "ip": "203.0.113.7"})

    def test_brute_force_gets_the_full_block_with_native_timeout(self):
        f = {"kind": "auth_bruteforce", "sev": "high", "detail": "fallos desde 203.0.113.7", "target": {"ip": "203.0.113.7"}}
        self.r.handle(f, enforce=True, cfg={})
        self.assertTrue(any("add element inet arx block_ipv4 { 203.0.113.7 timeout 61m }"
                            in c for c in self._flat()))

    def test_v6_goes_to_ipv6_set(self):
        self.r.handle(self._scan("2001:db8::dead"), enforce=True, cfg={})
        self.assertTrue(any("scan_block6 { 2001:db8::dead" in c for c in self._flat()))

    def test_expiry_deletes_ip_element(self):
        self.r.handle(self._scan("203.0.113.7"), enforce=True, cfg={})
        self.calls.clear()
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        self.r.expire_blocks(now=later)
        self.assertEqual(self._flat(),
                         ["nft delete element inet arx scan_block4 { 203.0.113.7 }"])

    def test_never_blocks_own_ip(self):
        o = self.r.handle(self._scan("10.0.0.9"), enforce=True, cfg={})
        self.assertIn("protegido", o["status"])
        self.assertFalse(any("block_ipv4" in c for c in self._flat()))

    def test_never_blocks_active_operator(self):
        self._patch(self.r.recon, "connection_owners",
                    lambda: [{"remote_ip": "198.51.100.2", "local_port": 22, "state": "ESTABLISHED",
                              "exe": "/usr/sbin/sshd", "pid": 9}])
        self._patch(self.r, "_proc_title", lambda pid: "sshd: ana@pts/0")
        # 0.1.2: el sshd del sistema (03-H1) sirviendo a una cuenta que administra (03-H9)
        system_binaries(self)
        self._patch(self.r, "_proc_uid", lambda pid: 1001)
        self._patch(self.r, "_admin_accounts", lambda: {"root", "ana"})
        from arx.modules import admins
        self._patch(admins, "account_is_admin", lambda name, uid=None, block=True, sig=None: name in ("root", "ana"))
        p = mock.patch("pwd.getpwuid", lambda uid: pwd.struct_passwd(("ana", "x", 1001, 1001, "", "/home/ana",
                                                                       "/bin/bash")))
        p.start()
        self.addCleanup(p.stop)
        self.assertNotIn("198.51.100.2", self.r._never_block_ips())  # 1ª vista: efímero ≠ operador
        self.assertIn("198.51.100.2", self.r._never_block_ips())     # persistente = operador
        o = self.r.handle(self._scan("198.51.100.2"), enforce=True, cfg={})
        self.assertIn("protegido", o["status"])
        self.assertFalse(any("block_ipv4" in c for c in self._flat()))

    def test_ephemeral_ssh_conn_does_not_protect(self):
        """Anti-evasión: un atacante con un socket ESTABLISHED efímero al 22 (p. ej. a
        mitad de fuerza bruta) NO se vuelve intocable — proteger eso sería un interruptor
        de evasión."""
        self._patch(self.r.recon, "collect_connections",
                    lambda: [{"remote_ip": "203.0.113.7", "local_port": 22,
                              "state": "ESTABLISHED"}])
        o = self.r.handle(self._scan("203.0.113.7"), enforce=True, cfg={})
        self.assertIn("nftables", o["status"])
        self.assertTrue(any("scan_block4 { 203.0.113.7" in c for c in self._flat()))

    def test_revert_shapes_ip_validated(self):
        self.assertEqual(self.r._revert_argv({"tool": "nft_ip", "ip": "203.0.113.7"}),
                         ["nft", "delete", "element", "inet", "arx", "block_ipv4",
                          "{ 203.0.113.7 }"])
        self.assertEqual(self.r._revert_argv({"tool": "ufw_ip", "ip": "203.0.113.7"}),
                         ["ufw", "delete", "deny", "from", "203.0.113.7"])
        self.assertIsNone(self.r._revert_argv({"tool": "nft_ip", "ip": "no-es-ip"}))


class TarpitActuatorTests(unittest.TestCase):
    """F5 (Core) — tarpit/estrangulamiento per-IP: política ip_response='tarpit'.

    Estrangula (rate-limit nft per-IP) en vez de bloquear. Reutiliza TODA la doctrina
    de bloqueo de IP (protección del operador/propias, auto-expiración, revert validado).
    """

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(argv)
            if list(argv[:3]) == ["nft", "get", "element"]:   # 0.1.2: lo que se añade no estaba antes
                return type("Absent", (), {"returncode": 1, "stderr": "", "stdout": ""})()
            return R()
        for target, value in [("_is_linux_root", lambda: True),
                              ("_ufw_active", lambda: False),
                              ("ssh_ports", lambda: {22})]:
            self._patch(response, target, value)
        self._patch(runcmd, "tool",
                    lambda c: "/usr/sbin/nft" if c == "nft" else None)
        self._patch(response.subprocess, "run", fake_run)
        self._patch(response.recon, "local_ips", lambda: {"127.0.0.1", "::1", "10.0.0.9"})
        self._patch(response.recon, "collect_connections", lambda: [])
        self.tarpit = {"ip_response": "tarpit"}

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _flat(self):
        return [" ".join(c) for c in self.calls]

    def _scan(self, ip):
        return {"kind": "port_scan", "sev": "high", "detail": f"escaneo desde {ip}",
                "target": {"ip": ip}}

    def test_bruteforce_is_still_blocked_in_tarpit_mode(self):
        """Medido: 2 conexiones/s apenas frenan una fuerza bruta SSH. Se sigue bloqueando."""
        f = {"kind": "auth_bruteforce", "sev": "high", "detail": "fallos desde 203.0.113.7",
             "target": {"ip": "203.0.113.7"}}
        self.r.handle(f, enforce=True, cfg=self.tarpit)
        self.assertTrue(any("add element inet arx block_ipv4 { 203.0.113.7" in c for c in self._flat()))
        self.assertFalse(any("add element inet arx tarpit4" in c for c in self._flat()))

    def test_rule_that_could_not_be_created_is_not_contained(self):
        """Sin su regla, meter la IP en el set no estrangula nada: no se puede decir que sí."""
        class Bad:
            returncode, stderr, stdout = 1, "meter no soportado", ""
        good = self.r.subprocess.run

        def run(argv, **kw):
            return Bad() if "rule" in argv else good(argv, **kw)
        self._patch(self.r.subprocess, "run", run)
        o = self.r.handle(self._scan("203.0.113.7"), enforce=True, cfg=self.tarpit)
        self.assertIn("no se pudo preparar", o["status"])
        self.assertEqual(self.r._load_blocks(), [])

    def test_tarpit_mode_throttles_not_blocks(self):
        """0.1.2 · lim-red (L2-9): un escaneo solo tiene SYN (falsificables); en modo tarpit va al set de escaneo, que deja
        pasar lo nuevo hacia los puertos públicos (el tarpit también frenaba a un visitante real cuya IP se falsificó)."""
        self.r.handle(self._scan("203.0.113.7"), enforce=True, cfg=self.tarpit)
        self.assertTrue(any("add element inet arx scan_block4 { 203.0.113.7" in c for c in self._flat()))
        self.assertFalse(any("add element inet arx tarpit4" in c for c in self._flat()))
        # el set block_ipv4 lo crea _nft_setup, pero NO debe añadirse el elemento (bloqueo)
        self.assertFalse(any("add element inet arx block_ipv4" in c for c in self._flat()))
        self.assertEqual(self.r._load_blocks()[0]["revert"], {"tool": "nft_scan", "ip": "203.0.113.7"})

    def test_default_mode_still_blocks(self):
        """Regresión del lab: sin política (o 'block') se bloquea como siempre (0.1.2, 03-H2: sus conexiones nuevas)."""
        self.r.handle(self._scan("203.0.113.7"), enforce=True, cfg={})
        self.assertTrue(any("add element inet arx scan_block4 { 203.0.113.7" in c
                            for c in self._flat()))
        # el set tarpit4 lo crea _nft_setup, pero NO debe añadirse el elemento (estrangular)
        self.assertFalse(any("add element inet arx tarpit4" in c for c in self._flat()))

    def test_v6_goes_to_tarpit6(self):
        self.r.handle(self._scan("2001:db8::dead"), enforce=True, cfg=self.tarpit)   # L2-9: al set de escaneo
        self.assertTrue(any("scan_block6 { 2001:db8::dead" in c for c in self._flat()))

    def test_expiry_deletes_tarpit_element(self):
        self.r.handle(self._scan("203.0.113.7"), enforce=True, cfg=self.tarpit)
        self.calls.clear()
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        self.r.expire_blocks(now=later)
        self.assertEqual(self._flat(),
                         ["nft delete element inet arx scan_block4 { 203.0.113.7 }"])

    def test_own_ip_never_tarpitted(self):
        o = self.r.handle(self._scan("10.0.0.9"), enforce=True, cfg=self.tarpit)
        self.assertIn("protegido", o["status"])
        self.assertFalse(any("tarpit4" in c for c in self._flat()))

    def test_tarpit_without_nft_falls_back_to_block_honestly(self):
        """Sin nftables no hay estrangulamiento posible → se cae a bloqueo (ufw), no se finge."""
        self._patch(runcmd, "tool", lambda c: "/usr/sbin/ufw" if c == "ufw" else None)
        self._patch(self.r, "_ufw_active", lambda: True)
        scan = self._scan("203.0.113.7")
        scan["target"]["handshake"] = True
        o = self.r.handle(scan, enforce=True, cfg=self.tarpit)
        self.assertTrue(any("ufw prepend deny from 203.0.113.7" in c for c in self._flat()))
        self.assertIn("ufw", o["status"])

    def test_without_nft_an_address_that_completed_nothing_is_only_told(self):
        self._patch(runcmd, "tool", lambda c: "/usr/sbin/ufw" if c == "ufw" else None)
        self._patch(self.r, "_ufw_active", lambda: True)
        syn = {"kind": "intel_ip", "sev": "high", "detail": "203.0.113.8", "target": {"ip": "203.0.113.8", "syn_only": True}}
        for f in (self._scan("203.0.113.7"), syn):
            for cfg in ({}, self.tarpit):
                o = self.r.handle(f, enforce=True, cfg=cfg)
                self.assertIn(f["target"]["ip"], o["status"])
        self.assertEqual([c for c in self._flat() if "203.0.113." in c], [])
        self.assertEqual(self.r._load_blocks(), [])

    def test_nft_setup_creates_tarpit_sets_and_meter_rules(self):
        from arx.modules import response
        calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            calls.append(" ".join(argv))
            return R()
        self._patch(response, "_nft_available", lambda: True)
        self._patch(response.subprocess, "run", fake_run)
        self.assertTrue(response.ensure_nft_tracking())
        self.assertTrue(any("add set inet arx tarpit4" in c for c in calls))
        self.assertTrue(any("add set inet arx tarpit6" in c for c in calls))
        meter_rules = [c for c in calls if "meter arx_tp" in c and "@tarpit" in c]
        self.assertEqual(len(meter_rules), 4)  # conexiones-nuevas + caudal, por familia

    def test_revert_shape_tarpit_validated(self):
        self.assertEqual(self.r._revert_argv({"tool": "nft_tarpit", "ip": "203.0.113.7"}),
                         ["nft", "delete", "element", "inet", "arx", "tarpit4",
                          "{ 203.0.113.7 }"])
        self.assertEqual(self.r._revert_argv({"tool": "nft_tarpit", "ip": "2001:db8::1"}),
                         ["nft", "delete", "element", "inet", "arx", "tarpit6",
                          "{ 2001:db8::1 }"])
        self.assertIsNone(self.r._revert_argv({"tool": "nft_tarpit", "ip": "no-es-ip"}))


@_fakeproc.isolated
@legacy_signals
class RevShellActuatorTests(unittest.TestCase):
    """L6 — bloqueo del canal C2 en nftables + suspensión del proceso dueño (reversibles)."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls, self.kills = [], []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(argv)
            if list(argv[:3]) == ["nft", "get", "element"]:   # 0.1.2: lo que se añade no estaba antes
                return type("Absent", (), {"returncode": 1, "stderr": "", "stdout": ""})()
            return R()
        for target, value in [("_is_linux_root", lambda: True), ("ssh_ports", lambda: {22})]:
            self._patch(response, target, value)
        self._patch(runcmd, "tool", lambda c: f"/usr/bin/{c}")
        self._patch(response.subprocess, "run", fake_run)
        self._patch(response.recon, "local_ips", lambda: {"127.0.0.1", "::1", "10.0.0.9"})
        self._patch(response.recon, "collect_connections", lambda: [])
        self._patch(response.os, "kill", lambda pid, sig: self.kills.append((pid, sig)))
        self._patch(response.os, "readlink", lambda p: "/bin/bash")  # exe estable (anti-reuso)
        # el 4242 de estas pruebas es inventado, pero en el host que las corre puede estar vivo: su nacimiento y su cuenta
        # reales se colaban en el revert (en la CI, «births: {4242: 14952}»). Sin /proc legible para él, salvo donde una
        # prueba diga otra cosa
        from arx.modules import procsig
        self._patch(procsig, "birth_of", lambda pid: None)
        self._patch(response, "_proc_uid", lambda pid: None)
        # 0.1.2: pasarelas y resolutores son intocables; los del runner de la CI (su DNS puede ser 10.0.0.2) no cuentan
        host_network(self, own=("127.0.0.1", "::1", "10.0.0.9"))

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _flat(self):
        return [" ".join(c) for c in self.calls]

    def _rev(self, ip="10.0.0.2", port=4444, exe="/bin/bash", pids=(4242,)):
        return {"kind": "reverse_shell", "sev": "crit",
                "detail": f"shell con conexión saliente: {exe} → {ip}:{port}",
                "target": {"ip": ip, "port": port, "exe": exe, "pids": list(pids)},
                "fp_key": f"reverse_shell|{exe}|{ip}:{port}"}

    def test_blocks_channel_and_suspends_only_the_owner(self):
        import signal
        o = self.r.handle(self._rev(), enforce=True, cfg={})
        # rc7: el canal, sin plazo (espera a que alguien decida); la suspensión del dueño sí caduca. 0.1.2, 03-H5: en el
        # kernel, el plazo largo que Arx renueva
        self.assertTrue(any(f"add element inet arx c2_out4 {{ 10.0.0.2 . 4444 timeout {self.r.LONG_NATIVE_MIN}m }}" in c
                            for c in self._flat()))
        self.assertEqual(self.kills, [(4242, signal.SIGSTOP)])
        self.assertIn("canal C2 cortado", o["status"])
        self.assertIn("suspendido", o["status"])
        self.assertEqual([b["revert"] for b in self.r._load_blocks()],
                         [{"tool": "nft_c2", "ip": "10.0.0.2", "port": 4444},
                          {"tool": "sigstop", "exe": "/bin/bash", "pids": [4242], "pid_only": True}])

    def test_a_shell_that_became_another_program_is_still_suspended_by_its_birth(self):
        """B52: `exec python3 …` conservando el socket. Con su nacimiento, el dueño del canal se sigue aunque
        /proc/<pid>/exe ya no sea la shell; un PID reutilizado (otro nacimiento) no se toca."""
        import signal
        from arx.modules import procsig
        births = {4242: 777, 5151: 900}
        self._patch(procsig, "birth_of", lambda pid: births.get(pid))
        self._patch(self.r.os, "readlink", lambda p: "/usr/bin/python3.12")  # ya no es la shell
        f = self._rev(pids=(4242, 5151))
        f["target"]["births"] = {"4242": 777, "5151": 123}  # 5151 lo reutilizó otro proceso
        with strict():
            o = self.r.handle(f, enforce=True, cfg={})
            self.assertEqual(self.kills, [(4242, signal.SIGSTOP)])
            self.assertIn("suspendido", o["status"])
            sig = [b["revert"] for b in self.r._load_blocks() if b["revert"].get("tool") == "sigstop"]
            self.assertEqual(sig, [{"tool": "sigstop", "exe": "/bin/bash", "pids": [4242], "pid_only": True, "births": {"4242": 777}}])
            self.kills.clear()
            self.r._apply_revert(sig[0])
            self.assertEqual(self.kills, [(4242, signal.SIGCONT)])  # mismo nacimiento, aunque sea otro programa
            births[4242] = 778  # el pid ya es de otro proceso
            self.kills.clear()
            self.r._apply_revert(sig[0])
            self.assertEqual(self.kills, [])

    def test_the_detector_records_each_owners_birth(self):
        from arx.modules import execwatch, sensors
        owners = [{"exe": "/usr/bin/bash", "remote_ip": "203.0.113.9", "remote_port": 4444, "local_port": 51000,
                   "state": "ESTABLISHED", "pid": 4242}]
        with mock.patch.object(execwatch, "_stat", lambda pid: (1, 777)), \
                mock.patch.object(sensors.recon, "local_ips", lambda: {"10.0.0.9"}):
            ev = sensors.detect_reverse_shell(owners=owners, listen_ports=set())
        self.assertEqual(ev[0]["target"]["births"], {"4242": 777})

    def test_never_uses_ss_kill(self):
        """`ss -K` destruye el socket (irreversible, prohibido en Tier 1) y puede devolver
        rc=0 sin cortar nada si el kernel no trae INET_DIAG_DESTROY."""
        self.r.handle(self._rev(), enforce=True, cfg={})
        self.assertFalse(any(c.startswith("ss ") for c in self._flat()))

    def test_ipv6_channel_goes_to_its_set(self):
        self.r.handle(self._rev(ip="2001:db8::7"), enforce=True, cfg={})
        self.assertTrue(any("c2_out6 { 2001:db8::7 . 4444 }" in c for c in self._flat()))

    def test_without_nft_says_the_channel_stays_open(self):
        """Sin ejecutor no se finge contención: se suspende y se avisa de que sigue abierto."""
        import signal
        self._patch(runcmd, "tool", lambda c: None)
        o = self.r.handle(self._rev(), enforce=True, cfg={})
        self.assertIn("SIGUE ABIERTO", o["status"])
        self.assertEqual(self.kills, [(4242, signal.SIGSTOP)])
        self.assertEqual([b["revert"]["tool"] for b in self.r._load_blocks()], ["sigstop"])

    def test_failed_nft_element_is_not_reported_as_cut(self):
        class Bad:
            returncode, stderr, stdout = 1, "boom", ""
        real = self.r.subprocess.run

        def run(argv, **kw):
            return Bad() if "element" in argv else real(argv, **kw)
        self._patch(self.r.subprocess, "run", run)
        o = self.r.handle(self._rev(), enforce=True, cfg={})
        self.assertIn("SIGUE ABIERTO", o["status"])
        self.assertNotIn("canal C2 cortado", o["status"])

    def test_nft_setup_creates_channel_set_and_both_directions(self):
        self.r._nft_setup()
        flat = self._flat()
        for expected in ("add set inet arx c2_out4", "add set inet arx c2_out6",
                         "add chain inet arx output",
                         "add rule inet arx output ip daddr . tcp dport @c2_out4 drop",
                         "add rule inet arx input ip saddr . tcp sport @c2_out4 drop",
                         "add rule inet arx output ip6 daddr . tcp dport @c2_out6 drop",
                         "add rule inet arx input ip6 saddr . tcp sport @c2_out6 drop",
                         # 0.1.0 (W2): la reverse shell de un contenedor bridge pasa por FORWARD
                         "add rule inet arx forward ip daddr . tcp dport @c2_out4 drop",
                         "add rule inet arx forward ip saddr . tcp sport @c2_out4 drop",
                         "add rule inet arx forward ip6 daddr . tcp dport @c2_out6 drop",
                         # 0.1.0 (W2): un contenedor aislado de la red, en las dos direcciones
                         "add set inet arx ctr_iso4", "add set inet arx ctr_iso6",
                         "add rule inet arx forward ip saddr @ctr_iso4 drop",
                         "add rule inet arx forward ip daddr @ctr_iso4 drop",
                         "add rule inet arx forward ip6 daddr @ctr_iso6 drop"):
            self.assertTrue(any(expected in c for c in flat), expected)

    def test_revert_shape_channel_validated(self):
        self.assertEqual(self.r._revert_argv({"tool": "nft_c2", "ip": "10.0.0.2", "port": 4444}),
                         ["nft", "delete", "element", "inet", "arx", "c2_out4",
                          "{ 10.0.0.2 . 4444 }"])
        self.assertIsNone(self.r._revert_argv({"tool": "nft_c2", "ip": "x; rm", "port": 4444}))
        self.assertIsNone(self.r._revert_argv({"tool": "nft_c2", "ip": "10.0.0.2", "port": 70000}))

    def test_untouchable_counterpart_is_only_observed(self):
        """Si la contraparte es una IP propia del host, se observa — no se corta nada."""
        o = self.r.handle(self._rev(ip="10.0.0.9"), enforce=True, cfg={})
        self.assertEqual(o["tier"], 0)
        self.assertIn("protegido", o["status"])
        self.assertEqual(self.kills, [])
        self.assertFalse(any("c2_out" in c for c in self._flat()))

    def test_critical_owner_is_never_suspended(self):
        """Un demonio crítico (p. ej. sshd) no se suspende: se baja a observar. (0.1.0: «python3» ya no protege por su
        nombre; al propio Arx se le reconoce por pid y cgroup, en test_010_revshell.)"""
        system_binaries(self)   # 0.1.2, 03-H1: el sshd del sistema, por su identidad (un «sshd» de /tmp no lo es)
        o = self.r.handle(self._rev(exe="/usr/sbin/sshd"), enforce=True, cfg={})
        self.assertEqual(o["tier"], 0)
        self.assertEqual(self.kills, [])
        o = self.r.handle(self._rev(exe="/tmp/.x/sshd", port=4445), enforce=True, cfg={})
        self.assertNotEqual(o["tier"], 0)

    def test_reused_pid_is_not_suspended_but_channel_stays_cut(self):
        """PID reutilizado por otro binario → no se suspende; el canal sí queda cortado."""
        self._patch(self.r.os, "readlink", lambda p: "/usr/bin/otro")
        with strict():
            o = self.r.handle(self._rev(), enforce=True, cfg={})
        self.assertEqual(self.kills, [])
        self.assertIn("sin proceso vivo", o["status"])
        self.assertEqual([b["revert"]["tool"] for b in self.r._load_blocks()], ["nft_c2"])

    def test_expiry_resumes_the_owner_but_the_channel_waits_for_you(self):
        """rc7 (decisión de Mauricio): el canal de una shell inversa no se reabre solo a la hora; la suspensión, sí."""
        import signal
        self.r.handle(self._rev(), enforce=True, cfg={})
        self.kills.clear()
        self.calls.clear()
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        self.r.expire_blocks(now=later)  # mismo exe (readlink→/bin/bash) → SIGCONT real
        self.assertEqual(self.kills, [(4242, signal.SIGCONT)])
        self.assertEqual(self._flat(), [])                     # el canal sigue cortado
        (b,) = self.r._load_blocks()
        self.assertEqual((b["revert"]["tool"], b["decision"]), ("nft_c2", "pending"))

    def test_counts_as_one_action_for_the_breaker(self):
        self.r.handle(self._rev(), enforce=True, cfg={})
        self.assertEqual(len(self.r.recent_actions()), 1)

    def test_invalid_ip_does_nothing(self):
        o = self.r.handle(self._rev(ip="no-es-ip"), enforce=True, cfg={})
        self.assertIn("inválida", o["status"])
        self.assertEqual(self.kills, [])


class IdentityActuatorTests(unittest.TestCase):
    """Bloqueo de cuenta: cierra todo acceso y NO caduca. Lo levanta una persona con
    `arx unlock`, solo si sigue siendo la misma cuenta. Jamás root, sistema ni la última admin."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []
        self.closed = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(argv)
            return R()

        def fake_close(uid):
            self.closed.append(uid)
            return [{"pid": 77, "cmd": "sshd: mallory@pts/0"}], []
        self._patch(response, "_is_linux_root", lambda: True)
        self._patch(response, "_shadow_state", lambda u: (False, ""))
        self._patch(response, "_leaves_no_admin", lambda u: False)
        self._patch(response, "_close_sessions", fake_close)
        self._patch(response, "_never_block_ips", lambda: set())
        self._patch(runcmd, "tool", lambda c: f"/usr/sbin/{c}" if c != "ufw" else None)
        self._patch(response.subprocess, "run", fake_run)

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _pwuid(self, uid):
        import types
        self._patch_pwd(lambda u: types.SimpleNamespace(pw_name=u, pw_uid=uid))

    def _patch_pwd(self, fn):
        p = mock.patch("pwd.getpwnam", fn)
        p.start()
        self.addCleanup(p.stop)

    def _flat(self):
        return [" ".join(c) for c in self.calls]

    def _login(self, user):
        # 0.1.2 · lim-red (L2-11): el origen lo escribió el sshd de root en su unidad (vouched); uno que solo dice utmp ya
        # no se bloquea al autorizar (test_0112_limred_origin)
        ip = user.partition("@")[2]
        access = {"access": {"method": "password", "origin": ip, "vouched": True}} if ip else {}
        return {"kind": "login_users", "sev": "high", "set": "login_users", "item": user,
                "detail": f"nuevo en login_users: {user}", "target": {"user": user, **access}}

    def _later(self):
        return datetime.now(timezone.utc) + timedelta(days=30)

    def test_locks_account_and_keeps_previous_state(self):
        self._pwuid(1001)
        res = self.r._execute_tier2(self._login("mallory@198.51.100.9"))
        self.assertIn("bloqueada", res)
        # -L solo bloquea la contraseña: sin -e 1, una llave SSH sigue entrando (probado en real)
        self.assertTrue(any("usermod -L -e 1 mallory" in c for c in self._flat()))
        self.assertEqual(self.r._load_blocks()[0]["revert"],
                         {"tool": "usermod", "user": "mallory", "uid": 1001,
                          "was_locked": False, "expire": ""})

    def test_closes_sessions_and_origin_and_says_so(self):
        self._pwuid(1001)
        res = self.r._execute_tier2(self._login("mallory@198.51.100.9"))
        self.assertEqual(self.closed, [1001])
        self.assertIn("sshd: mallory@pts/0", res)
        self.assertIn("no se puede recuperar", res)
        self.assertTrue(any("198.51.100.9" in c and "block_ipv4" in c for c in self._flat()))
        self.assertIn("arx unlock mallory", res)

    def test_nothing_is_closed_if_the_account_cannot_be_locked(self):
        """Cortar la sesión a quien no se le puede impedir volver solo le avisa: por la vía del bloqueo de cuenta (la
        del modelo) no se cierra ni se bloquea nada."""
        self._pwuid(1001)
        self._patch(self.r, "_leaves_no_admin", lambda u: True)
        res = self.r.contain_identity(self._login("mallory@198.51.100.9"), "t")["summary"]
        self.assertIn("última cuenta de administración", res)
        self.assertEqual(self.closed, [])
        self.assertFalse(any("usermod" in c or "198.51.100.9" in c for c in self._flat()))

    def test_the_last_one_is_never_left_in_silence(self):
        """rc4 (puertas): si no se bloquea por ser la última que puede entrar, el aviso dice por qué y la orden exacta
        para bloquearla igualmente; con esa orden (y la cuenta de una persona) se bloquea."""
        self._pwuid(1001)
        self._patch(self.r, "_leaves_no_admin", lambda u: True)
        f = self._login("mallory@198.51.100.9")
        res = self.r.contain_identity(f, "t")["summary"]
        self.assertIn("sería la última cuenta de administración que puede entrar", res)
        pid = self.r.pending_id_of(self.r.fingerprint(f))
        self.assertIn(f"sudo arx authorize {pid} --accept-lockout", res)
        self.assertFalse(any("usermod" in c for c in self._flat()))
        from arx.modules.response import _base
        seen = []
        real = _base.record
        self._patch(_base, "record", lambda e, *a, **k: (seen.append(e), real(e, *a, **k))[1])
        out = self.r._execute_tier2(f, accept_lockout=True)
        self.assertTrue(any("usermod" in c for c in self._flat()), out)
        self.assertTrue(any(e.get("kind") == "lockout_accepted" for e in seen))

    def test_authorizing_the_last_admin_blocks_the_origin_and_closes_that_session_not_the_account(self):
        """B75: sí se puede impedir que vuelva desde ese origen, así que con la palabra humana se hace."""
        self._pwuid(1001)
        self._patch(self.r, "_leaves_no_admin", lambda u: True)
        self._patch(self.r.recon, "connection_owners", lambda: [])
        res = self.r._execute_tier2(self._login("mallory@198.51.100.9"))
        self.assertIn("última cuenta de administración", res)
        self.assertEqual(self.closed, [])
        self.assertFalse(any("usermod" in c for c in self._flat()))
        self.assertTrue(any("198.51.100.9" in c and "block_ipv4" in c for c in self._flat()))

    def test_lock_never_expires(self):
        self._pwuid(1001)
        self.r._execute_tier2(self._login("mallory"))
        self.assertIsNone(self.r._load_blocks()[0]["expires_at"])
        self.calls.clear()
        self.assertEqual(self.r.expire_blocks(now=self._later()), [])
        self.assertEqual(self.calls, [])
        self.assertEqual([a["user"] for a in self.r.locked_accounts()], ["mallory"])

    def test_lock_from_previous_version_with_a_date_does_not_expire_either(self):
        self.r._save_blocks([{"fp": "x", "detail": "d", "applied_at": "2026-11-01T00:00:00+00:00",
                              "expires_at": "2026-11-01T01:00:00+00:00",
                              "revert": {"tool": "usermod", "user": "dan", "uid": 1001, "expire": ""}}])
        self.assertEqual(self.r.expire_blocks(now=self._later()), [])
        self.assertEqual(self.calls, [])

    def test_unlock_restores_the_previous_state(self):
        self._pwuid(1001)
        self._patch(self.r, "_shadow_state", lambda u: (False, "21000"))
        self.r._execute_tier2(self._login("carol"))
        self.calls.clear()
        self.assertIn("restaurado", self.r.unlock_account("carol"))
        self.assertEqual(self.calls, [["usermod", "-U", "-e", "21000", "carol"]])
        self.assertEqual(self.r.locked_accounts(), [])

    def test_unlock_respects_an_account_the_admin_had_locked(self):
        self._pwuid(1001)
        self._patch(self.r, "_shadow_state", lambda u: (True, ""))
        self.r._execute_tier2(self._login("carol"))
        self.calls.clear()
        self.r.unlock_account("carol")
        self.assertEqual(self.calls, [["usermod", "-e", "", "carol"]])  # sin -U

    def test_unlock_of_an_account_not_locked_by_arx_does_nothing(self):
        self.assertIsNone(self.r.unlock_account("nadie"))
        self.assertEqual(self.calls, [])

    def test_failed_unlock_stays_locked_and_is_not_reported_as_done(self):
        class Bad:
            returncode, stderr, stdout = 1, "passwordless account", ""
        self._pwuid(1001)
        self.r._execute_tier2(self._login("dan"))
        self._patch(self.r.subprocess, "run", lambda argv, **kw: Bad())
        self.assertIn("no se pudo", self.r.unlock_account("dan"))
        self.assertEqual([a["user"] for a in self.r.locked_accounts()], ["dan"])

    def test_unlock_does_not_touch_a_recreated_account(self):
        self._pwuid(1001)
        self.r._execute_tier2(self._login("mallory"))
        self.calls.clear()
        self._patch_pwd(lambda u: __import__("types").SimpleNamespace(pw_uid=1500))  # recreada
        self.assertIn("otro uid", self.r.unlock_account("mallory"))
        self.assertFalse(any("usermod" in c for c in self._flat()))

    def test_unlock_lifts_the_block_of_its_origin_ip(self):
        self._pwuid(1001)
        self.r._execute_tier2(self._login("alice@198.51.100.9"))
        self.assertEqual(len(self.r._load_blocks()), 2)
        self.calls.clear()
        self.r.unlock_account("alice")
        self.assertTrue(any("delete element" in c and "198.51.100.9" in c for c in self._flat()))
        self.assertEqual(self.r._load_blocks(), [])

    def test_another_origin_of_a_locked_account_does_not_lock_twice(self):
        """Volver a bloquear guardaría "bloqueada" como estado previo y nunca se restauraría."""
        self._pwuid(1001)
        self.r._execute_tier2(self._login("alice@198.51.100.9"))
        self._patch(self.r, "_shadow_state", lambda u: (True, "1"))
        self.r._execute_tier2(self._login("alice@198.51.100.10"))
        locks = [b for b in self.r._load_blocks() if b["revert"]["tool"] == "usermod"]
        self.assertEqual(len(locks), 1)
        self.assertFalse(locks[0]["revert"]["was_locked"])
        again = self.r.handle(self._login("alice@198.51.100.11"), cfg={})
        self.assertIn("ya autorizado", again["status"])
        self.assertEqual(self.r.list_pending(), [])

    def test_after_unlock_it_is_not_requested_again(self):
        self._pwuid(1001)
        f = self._login("alice@198.51.100.9")
        self.r.authorize_pending(self.r.handle(f, cfg={})["pending_id"])
        self.r.unlock_account("alice")
        again = self.r.handle(f, cfg={})
        self.assertIn("desbloqueaste", again["status"])
        self.assertEqual(self.r.list_pending(), [])

    def test_unreadable_state_does_not_lock(self):
        self._pwuid(1001)
        self._patch(self.r, "_shadow_state", lambda u: None)
        self.assertIn("no se bloquea", self.r._execute_tier2(self._login("carol")))
        self.assertEqual(self.calls, [])

    def test_failed_restore_is_not_reported_as_done(self):
        class Bad:
            returncode, stderr, stdout = 1, "passwordless account", ""
        self._pwuid(1001)
        self._patch(self.r.subprocess, "run", lambda argv, **kw: Bad())
        out = self.r._apply_revert({"tool": "usermod", "user": "dan", "uid": 1001, "expire": ""})
        self.assertIn("no se pudo", out)

    def test_malformed_revert_rejected(self):
        for bad in ({"tool": "usermod", "user": "dan\n", "uid": 1},
                    {"tool": "usermod", "user": "dan", "uid": 1, "expire": "-Z"},
                    {"tool": "usermod", "user": "dan", "uid": "1"}):
            self.assertIsNone(self.r._apply_revert(bad), bad)
        self.assertEqual(self.calls, [])

    def test_authorized_action_is_not_requested_again_while_active(self):
        self._pwuid(1001)
        f = self._login("intruso@203.0.113.9")
        item = self.r.authorize_pending(self.r.handle(f, cfg={})["pending_id"])
        self.assertIn("bloqueada", item["executed"])
        again = self.r.handle(f, cfg={})
        self.assertIn("ya autorizado", again["status"])
        self.assertEqual(self.r.list_pending(), [])

    def test_never_locks_root_or_system(self):
        self._pwuid(0)
        res = self.r.contain_identity(self._login("root"), "t")["summary"]  # el bloqueo de cuenta (lo que usa el modelo)
        self.assertIn("jamás se bloquea", res)
        self.assertEqual(self.calls, [])
        self._pwuid(120)  # cuenta de servicio
        self.assertIn("sistema", self.r.contain_identity(self._login("mysql"), "t")["summary"])
        self.assertEqual(self.closed, [])

    def test_authorizing_root_or_system_never_locks_the_account(self):
        """B75: a root el Tier 2 le ofrece origen + esa sesión (lo que sí se ejecuta); la cuenta no se toca."""
        self._pwuid(0)
        res = self.r._execute_tier2(self._login("root"))
        self.assertIn("no se bloquea", res)
        self.assertEqual(self.calls, [])  # sin IP no hay origen que bloquear, y nada de usermod
        self._pwuid(120)
        self.assertIn("sistema", self.r._execute_tier2(self._login("mysql")))
        self.assertEqual(self.closed, [])  # no se cierra «todo lo de la cuenta»
        self.assertFalse(any("usermod" in c for c in self._flat()))

    def test_invalid_username_is_rejected(self):
        self._pwuid(1001)
        # un valor que empieza por '-' no casa el regex → no puede colar una opción a usermod
        self.assertIn("inválido", self.r._execute_tier2(self._login("-R")))
        self.assertEqual(self.calls, [])

    def test_out_of_bounds_account_not_locked(self):
        self._pwuid(1002)
        self.r.config.save_config({"out_of_bounds": "deploy"})  # el operador la protege
        res = self.r._execute_tier2(self._login("deploy"))
        self.assertIn("fuera-de-límites", res)
        self.assertEqual(self.calls, [])

    def test_authorize_flow_locks_account(self):
        """De punta a punta: login_users → PENDIENTE Tier 2 → authorize → todo cerrado."""
        self._pwuid(1001)
        o = self.r.handle(self._login("intruso@203.0.113.9"), enforce=True, cfg={})
        self.assertEqual(o["tier"], 2)
        item = self.r.authorize_pending(o["pending_id"])
        self.assertIn("bloqueada", item["executed"])
        self.assertTrue(any("usermod -L -e 1 intruso" in c for c in self._flat()))


class FirewallOrderTests(unittest.TestCase):
    """Con ufw activo, `deny` al final no bloquea nada (B20) y sobre un puerto con regla la
    destruye (B21). Medido contra ufw real en lab/systemd-lab.sh."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []
        self.show_added = ""
        from arx.modules import flowwatch
        self.cut = (0, 1)                    # las conexiones que se cerraron y las que siguen abiertas
        test = self

        def fake_run(argv, **kw):
            test.calls.append(" ".join(argv))

            class R:
                returncode, stderr = 0, ""
                # lo que contesta ufw de verdad al añadir (W2: solo «Rule inserted/added» es una regla de Arx)
                stdout = test.show_added if argv[:3] == ["ufw", "show", "added"] else \
                    "Rule inserted\n" if argv[:2] in (["ufw", "prepend"], ["ufw", "insert"]) else ""
            return R()
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "_ufw_active", lambda: True),
                                 (response, "ssh_ports", lambda: {22}), (response, "_never_block_ips", lambda: set()),
                                 (response, "_nft_setup", lambda: True), (response.subprocess, "run", fake_run),
                                 (flowwatch, "cut_peer", lambda *a: self.cut)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _tools(self, *present):
        p = mock.patch.object(runcmd, "tool", lambda c: f"/usr/sbin/{c}" if c in present else None)
        p.start()
        self.addCleanup(p.stop)

    def _port(self, port=4455):
        return {"kind": "listen_ports", "sev": "high", "detail": f"nuevo: tcp {port} all",
                "target": {"proto": "tcp", "port": port, "exposed": "all"}}

    def _ip(self):
        return {"kind": "auth_bruteforce", "sev": "high", "detail": "fuerza bruta", "target": {"ip": "203.0.113.7"}}

    def test_nft_is_preferred_even_with_ufw_active(self):
        self._tools("ufw", "nft")
        self.r.handle(self._ip(), enforce=True, cfg={})
        self.r.handle(self._port(), enforce=True, cfg={})
        self.assertTrue(any("block_ipv4" in c for c in self.calls))
        self.assertTrue(any("block_tcp" in c for c in self.calls))
        self.assertFalse(any(c.startswith("ufw") for c in self.calls))

    def test_only_ufw_goes_first_and_says_what_it_does_not_cut(self):
        self._tools("ufw")
        o = self.r.handle(self._ip(), enforce=True, cfg={})
        self.assertIn("ufw prepend deny from 203.0.113.7 comment arx", self.calls)   # 0.1.2 · estado: «arx» (7d)
        self.assertIn("solo para conexiones nuevas", o["status"])

    def test_only_ufw_says_how_many_open_connections_were_closed(self):
        self._tools("ufw")
        self.cut = (2, 0)
        o = self.r.handle(self._ip(), enforce=True, cfg={})
        self.assertIn("conexiones abiertas suyas cerradas: 2", o["status"])
        self.assertNotIn("solo para conexiones nuevas", o["status"])

    def test_only_ufw_never_overwrites_a_rule_of_the_admin(self):
        self._tools("ufw")
        self.show_added = "Added user rules (see 'ufw status' for running firewall):\nufw allow 4455/tcp\n"
        o = self.r.handle(self._port(4455), enforce=True, cfg={})
        self.assertFalse(any("deny" in c for c in self.calls))
        self.assertIn("ya tiene una regla", o["status"])
        self.assertEqual(self.r._load_blocks(), [])

    def test_a_similar_port_is_not_the_same_rule(self):
        self._tools("ufw")
        self.show_added = "ufw allow 44550/tcp\nufw allow 14455\n"
        self.assertFalse(self.r._ufw_has_port_rule(4455))
        self.show_added = "ufw allow 4455\n"
        self.assertTrue(self.r._ufw_has_port_rule(4455))

    def test_when_the_rules_cannot_be_read_nothing_is_risked(self):
        with mock.patch.object(self.r.subprocess, "run", side_effect=OSError):
            self.assertTrue(self.r._ufw_has_port_rule(4455))


class FirewallResetTests(unittest.TestCase):
    """Un reinicio o `systemctl restart nftables` vacían el firewall: decir "contenido" sería falso (B19)."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []
        self.table = False
        test = self

        def fake_run(argv, **kw):
            test.calls.append(" ".join(argv))

            class R:
                stdout, stderr = "", ""
                returncode = (0 if test.table else 1) if argv[:2] == ["nft", "get"] else 0
            return R()
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "_nft_setup", lambda: True),
                                 (response.subprocess, "run", fake_run),
                                 (runcmd, "tool", lambda c: f"/usr/sbin/{c}")):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _added(self):
        return [c for c in self.calls if c.startswith("nft add element")]

    def test_active_blocks_are_put_back_with_the_time_they_had_left(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.r.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": "203.0.113.7"}, ttl_min=30, now=now)
        self.r.register_block({"detail": "port"}, {"tool": "nft", "port": 4444, "proto": "tcp"}, ttl_min=30, now=now)
        self.r.register_block({"detail": "c2"}, {"tool": "nft_c2", "ip": "198.51.100.1", "port": 4444}, ttl_min=30, now=now)
        self.r.register_block({"detail": "t"}, {"tool": "nft_tarpit", "ip": "198.51.100.2"}, ttl_min=30, now=now)
        reset = self.r.restore_kernel_blocks(now=now + timedelta(minutes=10))
        self.assertEqual(len(self._added()), 4)
        # B104: el kernel va NATIVE_MARGIN_MIN por detrás de Arx, que es quien levanta el bloqueo a su hora
        self.assertTrue(any("block_ipv4 { 203.0.113.7 timeout 22m }" in c for c in self._added()))
        self.assertTrue(any("c2_out4 { 198.51.100.1 . 4444 timeout 22m }" in c for c in self._added()))
        self.assertEqual(reset["kind"], "firewall_reset")
        self.assertIn("4 de 4", reset["detail"])

    def test_nothing_is_done_while_the_blocks_are_in_the_kernel(self):
        """Re-añadir en cada barrido alargaría lo que debe expirar."""
        self.table = True
        self.r.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": "203.0.113.7"})
        self.assertIsNone(self.r.restore_kernel_blocks())
        self.assertEqual(self._added(), [])

    def test_what_already_expired_does_not_come_back(self):
        now = datetime.now(timezone.utc)
        self.r.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": "203.0.113.7"}, ttl_min=5, now=now)
        self.assertIsNone(self.r.restore_kernel_blocks(now=now + timedelta(minutes=6)))
        self.assertEqual(self._added(), [])

    def test_a_reboot_with_nothing_contained_is_not_news(self):
        self.assertIsNone(self.r.restore_kernel_blocks())

    def test_it_never_crashes_on_a_damaged_block(self):
        self.r.register_block({"detail": "ip"}, {"tool": "nft_ip", "ip": "no-es-una-ip"})
        self.assertIsNone(self.r.restore_kernel_blocks())
        self.assertEqual(self._added(), [])


class NftOwnTableTests(unittest.TestCase):
    """B22: mirando todo el firewall, la `chain input` de otra tabla parecía la suya y Arx quedaba sin
    reglas. Es lo que pasa con la configuración por defecto de nftables en Debian y Ubuntu."""

    LISTING = """table inet arx {
\tset block_tcp {
\t\ttype inet_service
\t\tflags timeout
\t}
\tchain input {
\t\ttype filter hook input priority filter; policy accept;
\t\tip saddr @block_ipv4 drop
\t}
\tchain forward {
\t\ttype filter hook forward priority filter; policy accept;
\t}
}
"""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []
        self.listing, self.rc = "", 1
        test = self

        def fake_run(argv, **kw):
            test.calls.append(" ".join(argv))

            class R:
                stderr = ""
                table = argv[:3] == ["nft", "list", "table"] or argv[:4] == ["nft", "-t", "list", "table"]
                stdout = test.listing if table else ""
                returncode = test.rc if table else 0
            return R()
        p = mock.patch.object(response.subprocess, "run", fake_run)
        p.start()
        self.addCleanup(p.stop)

    def test_only_its_own_table_is_read(self):
        self.r._nft_setup()
        self.assertEqual(self.calls[0], "nft -t list table inet arx")  # la estructura, sin los elementos
        self.assertFalse(any("list ruleset" in c for c in self.calls))

    def test_everything_is_created_when_the_table_is_missing(self):
        self.assertTrue(self.r._nft_setup())
        for chain in ("input", "forward", "output"):
            self.assertTrue(any(f"add chain inet arx {chain}" in c for c in self.calls), chain)
        self.assertTrue(any("add rule inet arx input tcp dport @block_tcp drop" in c for c in self.calls))

    def test_a_blocked_ip_is_also_stopped_on_its_way_to_a_container(self):
        """Un puerto publicado por Docker llega por FORWARD, no por INPUT."""
        self.r._nft_setup()
        self.assertTrue(any("add rule inet arx forward ip saddr @block_ipv4 drop" in c for c in self.calls))

    def test_each_chain_is_checked_by_itself(self):
        self.listing, self.rc = self.LISTING, 0
        self.r._nft_setup()
        self.assertFalse(any("add rule inet arx input ip saddr @block_ipv4" in c for c in self.calls))
        self.assertTrue(any("add rule inet arx forward ip saddr @block_ipv4" in c for c in self.calls))
        self.assertIn("@block_ipv4", self.r._nft_chain(self.LISTING, "input"))
        self.assertNotIn("@block_ipv4", self.r._nft_chain(self.LISTING, "forward"))


@_fakeproc.isolated
@legacy_signals
class ConfinementTests(unittest.TestCase):
    """Decisión E. Los comandos exactos aquí; el efecto, medido en un kernel real (lab Lima)."""

    def setUp(self):
        _isolate(self)
        from arx import i18n
        from arx.modules import provenance, response
        self.r, self.p = response, provenance
        self.calls, self.kills = [], []
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        self.cgroups = {}

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(argv)
            if argv[:2] == ["busctl", "call"]:  # systemd mueve el proceso a su scope
                pid = int(argv[13])
                self.cgroups[pid] = f"arxconfine.slice/arxconfine-{pid}.scope"
            res = R()
            if argv[:3] == ["nft", "get", "element"]:
                res.returncode = 1
            return res
        for target, value in [("_is_linux_root", lambda: True), ("_can_confine", lambda: True),
                              ("_systemd_nftset", lambda: True), ("ssh_ports", lambda: {22}),
                              ("_cgroup_of", lambda pid: self.cgroups.get(pid))]:
            self._patch(response, target, value)
        self._patch(response.subprocess, "run", fake_run)
        self._patch(response.os, "kill", lambda pid, sig: self.kills.append((pid, sig)))
        self._patch(response.time, "sleep", lambda s: None)
        # 0.1.2 · estado (revisión N2): el NFTSet= de Arx va en un drop-in propio; aquí, en un directorio de la prueba
        self.sysd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.sysd, True)
        self._patch(response, "_SYSTEMD_DIR", self.sysd)

    def _nftset_dropin(self, unit):
        return os.path.join(self.sysd, f"{unit}.d", self.r._NFTSET_DROPIN)

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def _exe(self, exe, harm=None):
        return {"kind": "executables", "sev": "med", "detail": f"new in executables: {exe}",
                "fp_key": f"executables|nuevo en executables: {exe}", "target": {"exe": exe},
                "set": "executables", "item": exe, "provenance": {"verified": False}, "harm": harm or []}

    def _live(self, pids, units=None):
        self._patch(self.r, "_pids_for_exe", lambda exe, births=None: list(pids))
        self._patch(self.p, "unit_of", lambda pid: (units or {}).get(pid))

    def test_a_service_is_confined_with_nftset_so_a_restart_does_not_free_it(self):
        self._live([300], {300: ("system.slice/app.service", "app.service")})
        o = self.r.handle(self._exe("/opt/app/server"), enforce=True, cfg={})
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2", '{ "system.slice/app.service" }'], self.calls)
        with open(self._nftset_dropin("app.service")) as f:   # 0.1.2 · estado (N2): su propio drop-in
            self.assertIn("NFTSet=cgroup:inet:arx:confined2", f.read())
        self.assertFalse([c for c in self.calls if c[:2] == ["systemctl", "set-property"]])
        self.assertEqual(self.kills, [])  # sigue funcionando
        self.assertIn("app.service", o["status"])
        self.assertIsNone(self.r._load_blocks()[0]["expires_at"])  # no caduca: decides tú

    def _update(self, unit="app.service", cgroup="system.slice/app.service", item="app=2.0"):
        return {"kind": "untrusted_update", "sev": "high", "detail": f"{unit} was updated to 2.0 and cannot be trusted",
                "fp_key": f"untrusted_update|{cgroup}|{item}", "set": "untrusted_update", "item": item,
                "target": {"unit": unit, "cgroup": cgroup}}

    def test_an_untrusted_update_confines_the_unit_and_never_a_shared_interpreter(self):
        self._live([1, 2, 3])  # todos los `sh` del host: no se tocan
        o = self.r.handle(self._update(), enforce=True, cfg={})
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2", '{ "system.slice/app.service" }'], self.calls)
        with open(self._nftset_dropin("app.service")) as f:   # 0.1.2 · estado (N2): su propio drop-in
            self.assertIn("NFTSet=cgroup:inet:arx:confined2", f.read())
        self.assertEqual(self.kills, [])
        self.assertIn("app.service", o["status"])
        blk = self.r._load_blocks()[0]
        self.assertIsNone(blk["expires_at"])
        self.assertIsNone(blk["revert"]["exe"])
        self.assertEqual(self.r._extend_containment(blk), 0)  # nada de buscar «más procesos del mismo programa»

    def test_a_unit_and_cgroup_that_do_not_match_are_refused(self):
        for unit, cgroup in (("app.service", "system.slice/other.service"), ("app.service", "/etc/../x/app.service"),
                             ("app;rm.service", "system.slice/app;rm.service")):
            self.calls.clear()
            self.assertIsNone(self.r._confine_unit(unit, cgroup, self._update(unit, cgroup))[1])
            self.assertFalse(any(c[:3] == ["nft", "add", "element"] for c in self.calls))

    def test_a_critical_service_is_never_confined_on_its_own(self):
        f = self._update("dbus.service", "system.slice/dbus.service", "dbus=1.14")
        self.assertIn("dbus.service", self.r.protected_reason(f, {}))

    def test_ssh_loses_outbound_network_but_keeps_what_it_needs_to_authenticate(self):
        """A#1: la entrada y las sesiones, intactas (las sesiones viven en session-N.scope)."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self._patch(self.r, "_SYSTEMD_DIR", d)
        self._patch(self.r, "auth_backends", lambda: [("udp", "127.0.0.53", 53), ("tcp", "10.0.0.5", 88),
                                                      ("tcp", "2001:db8::5", 389)])
        self._patch(self.r, "_ssh_templates", lambda: ["sshd"])  # también conexiones por instancia (sshd@)
        f = self._update("ssh.service", "system.slice/ssh.service", "openssh-server=1:9.6")
        self.assertIsNone(self.r.protected_reason(f, {}))
        o = self.r.handle(f, enforce=True, cfg={})
        self.assertIn("ssh.service", o["status"])
        self.assertIn(["nft", "insert", "rule", "inet", "arx", "output", "ct", "direction", "original", "socket",
                       "cgroupv2", "level", "2", ".", "meta", "l4proto", ".", "ip", "daddr", ".", "th", "dport",
                       "@confallow2v4", "accept"], self.calls)
        self.assertIn(["nft", "add", "element", "inet", "arx", "confallow2v4",
                       '{ "system.slice/ssh.service" . udp . 127.0.0.53 . 53, "system.slice/ssh.service" . tcp . 10.0.0.5 . 88 }'],
                      self.calls)
        dropin = open(os.path.join(d, "ssh.service.d", "91-arx-confallow.conf")).read()
        self.assertIn("confallow2v6", dropin)  # cada reinicio de sshd (cgroup nuevo) las vuelve a cargar
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2", '{ "system.slice/ssh.service" }'], self.calls)
        # las conexiones por instancia: su slice, y cada instancia lo recarga al arrancar
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2", '{ "system.slice/system-sshd.slice" }'],
                      self.calls)
        tmpl = open(os.path.join(d, "sshd@.service.d", "91-arx-confallow.conf")).read()
        self.assertIn("""confined2 '{ "system.slice/system-sshd.slice" }'""", tmpl)
        self.assertIn('"system.slice/system-sshd.slice" . udp . 127.0.0.53 . 53', tmpl)
        self.assertIn("sshd@", o["status"])
        self.assertIn("✓", self.r.accept(o["fp"]))
        self.assertIn(["nft", "delete", "element", "inet", "arx", "confined2", '{ "system.slice/system-sshd.slice" }'],
                      self.calls)
        self.assertFalse(os.path.exists(os.path.join(d, "sshd@.service.d", "91-arx-confallow.conf")))
        self.assertTrue(any(c[:4] == ["nft", "delete", "element", "inet"] and c[5] == "confallow2v4" for c in self.calls))
        self.assertFalse(os.path.exists(os.path.join(d, "ssh.service.d", "91-arx-confallow.conf")))

    def test_confining_again_reapplies_nothing(self):
        """B43 (F2): cada re-evaluación del mismo servicio re-aplicaba drop-in, set-property y
        daemon-reload — una sacudida tras otra para las sesiones vivas. Ya confinado ⇒ solo registrar."""
        self._patch(self.r, "_confined_already", lambda set_name, cgroup: True)
        o = self.r.handle(self._update(), enforce=True, cfg={})
        self.assertIn("already confined", o["status"])
        self.assertFalse(any(c[:3] == ["nft", "add", "element"] for c in self.calls))
        self.assertFalse(any(c[:2] == ["systemctl", "set-property"] for c in self.calls))
        self.assertEqual(len(self.r._load_blocks()), 1)  # el hallazgo también queda liberable

    def test_confining_ssh_protects_the_live_sessions_first(self):
        """B43 (F2): dos sesiones de administración expulsadas. Lo que sale del puerto de escucha de
        sshd son siempre respuestas de sesiones entrantes: una excepción explícita las mantiene aunque
        conntrack hubiera tomado la conexión a mitad de camino con la dirección al revés."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self._patch(self.r, "_SYSTEMD_DIR", d)
        self._patch(self.r, "auth_backends", lambda: [("udp", "127.0.0.53", 53)])
        self._patch(self.r, "_ssh_templates", lambda: [])
        o = self.r.handle(self._update("ssh.service", "system.slice/ssh.service", "openssh-server=1:9.6"),
                          enforce=True, cfg={})
        live = ["nft", "insert", "rule", "inet", "arx", "output", "tcp", "sport", "{ 22 }", "socket",
                "cgroupv2", "level", "2", "@confined2", "accept", "comment", "arx-ssh-live-2"]
        confine = ["nft", "add", "element", "inet", "arx", "confined2", '{ "system.slice/ssh.service" }']
        self.assertIn(live, self.calls)
        self.assertIn(confine, self.calls)
        self.assertLess(self.calls.index(live), self.calls.index(confine))  # la excepción, antes de cerrar
        self.assertIn("open SSH sessions keep working", o["status"])
        self.r.accept(o["fp"])
        self.assertIn(["nft", "-a", "list", "chain", "inet", "arx", "output"], self.calls)  # unpin

    def test_the_backends_ssh_needs_come_from_its_configuration(self):

        files = {"/etc/resolv.conf": "nameserver 127.0.0.53\nnameserver 192.0.2.1\n",
                 "/etc/krb5.conf": "[realms]\n EX.COM = {\n  kdc = kdc1.ex.com\n  kdc = 192.0.2.9:750\n }\n",
                 "/etc/sssd/sssd.conf": "ldap_uri = ldaps://ldap.ex.com, ldap://192.0.2.7\n",
                 "/etc/pam_radius_auth.conf": "# server secret\n192.0.2.20:1645 s3cr3t 3\n"}
        got = self.r.auth_backends(read=lambda p: files.get(p, ""),
                                   resolve=lambda h: {"kdc1.ex.com": ["192.0.2.8"], "ldap.ex.com": ["192.0.2.6"]}.get(h, [h]))
        for item in (("udp", "192.0.2.1", 53), ("tcp", "127.0.0.53", 53), ("udp", "192.0.2.8", 88),
                     ("tcp", "192.0.2.9", 750), ("tcp", "192.0.2.6", 636), ("tcp", "192.0.2.7", 389),
                     ("udp", "192.0.2.20", 1645)):
            self.assertIn(item, got)
        self.assertNotIn("s3cr3t", str(got))

    def test_accepting_it_trusts_that_exact_version_and_lifts_the_confinement(self):
        from arx.modules import trust
        f = self._update()
        o = self.r.handle(f, enforce=True, cfg={})
        self.r.handle({**f, "fp_key": f["fp_key"] + "|verdict"}, enforce=True, cfg={})  # preventivo + veredicto
        self.assertEqual(len(self.r._load_blocks()), 2)
        self.assertIn("✓", self.r.accept(o["fp"]))
        self.assertEqual(self.r._load_blocks(), [])
        with mock.patch.object(trust, "package_facts", lambda pkg: {"package": "app", "version": "2.0"}):
            self.assertTrue(trust.assess("app")["trusted"])
        with mock.patch.object(trust, "package_facts", lambda pkg: {"package": "app", "version": "2.1"}), \
                mock.patch.dict(trust.CHECKS, {n: (lambda f, n=n: trust._check(n, "fail", "x", True)) for n in trust.CHECKS}):
            self.assertFalse(trust.assess("app")["trusted"])  # la siguiente versión se vuelve a probar
        self.assertFalse(trust.accept("app=2.0; rm -rf /"))

    def test_uninstalling_releases_every_confinement_even_orphaned_ones(self):
        self.r.handle(self._update(), enforce=True, cfg={})
        control = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, control, True)
        os.makedirs(os.path.join(control, "lost.service.d"))
        with open(os.path.join(control, "lost.service.d", "50-NFTSet.conf"), "w") as f:
            f.write("[Service]\nNFTSet=cgroup:inet:arx:confined2\n")  # de un estado que ya no existe
        os.makedirs(os.path.join(control, "other.service.d"))
        with open(os.path.join(control, "other.service.d", "50-NFTSet.conf"), "w") as f:
            f.write("[Service]\nNFTSet=cgroup:inet:mine:allowed\n")  # del admin: no se toca
        self._patch(self.r, "_SYSTEMD_CONTROL_DIR", control)
        self.assertEqual(self.r.release_all_confinements(), 2)
        self.assertEqual(self.r._load_blocks(), [])
        # 0.1.2 · estado (revisión N2): sin `set-property … NFTSet=` (vaciaba también lo del administrador): el
        # drop-in de Arx fuera, la entrada de Arx fuera del control y lo del administrador intacto
        self.assertFalse(os.path.exists(self._nftset_dropin("app.service")))
        self.assertFalse(os.path.exists(os.path.join(control, "lost.service.d", "50-NFTSet.conf")))
        with open(os.path.join(control, "other.service.d", "50-NFTSet.conf")) as f:
            self.assertEqual(f.read(), "[Service]\nNFTSet=cgroup:inet:mine:allowed\n")
        self.assertFalse([c for c in self.calls if c[:2] == ["systemctl", "set-property"]])

    def test_a_loose_process_is_adopted_into_its_own_scope(self):
        self._live([4242])
        self.r.handle(self._exe("/home/ana/bin/tool"), enforce=True, cfg={})
        busctl = next(c for c in self.calls if c[:2] == ["busctl", "call"])
        self.assertEqual(busctl[6:], ["ssa(sv)a(sa(sv))", "arxconfine-4242.scope", "fail", "2", "PIDs", "au",
                                      "1", "4242", "Slice", "s", "arxconfine.slice", "0"])
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2",
                       '{ "arxconfine.slice/arxconfine-4242.scope" }'], self.calls)

    def test_harm_signals_still_suspend(self):
        import signal
        self._live([4242])
        self.r.handle(self._exe("/home/ana/.x/k", harm=["hidden path"]), enforce=True, cfg={})
        self.assertEqual(self.kills, [(4242, signal.SIGSTOP)])
        self.assertFalse(any(c[:2] == ["busctl", "call"] for c in self.calls))

    def test_where_confinement_is_impossible_it_suspends(self):
        import signal
        self._patch(self.r, "_can_confine", lambda: False)
        self._live([4242])
        o = self.r.handle(self._exe("/opt/x"), enforce=True, cfg={})
        self.assertEqual(self.kills, [(4242, signal.SIGSTOP)])
        self.assertIn("suspended instead", o["status"])

    def test_core_services_are_never_confined_but_the_unknown_program_does_not_go_free(self):
        import signal
        self._live([5], {5: ("system.slice/ssh.service", "ssh.service")})
        o = self.r.handle(self._exe("/opt/x"), enforce=True, cfg={})
        self.assertFalse(any(c[:3] == ["nft", "add", "element"] for c in self.calls))
        self.assertEqual(self.kills, [(5, signal.SIGSTOP)])
        self.assertIn("suspended instead", o["status"])

    def test_a_process_that_cannot_be_moved_is_suspended_not_left_free(self):
        """Medido en el kernel de GitHub: la regla se creaba, pero el proceso no se movía a su scope,
        y Arx decía «no se hizo nada». El programa seguía con red."""
        import signal
        self._live([4242, 4343])
        real = self.r._confine_pid
        self._patch(self.r, "_confine_pid", lambda pid: None if pid == 4343 else real(pid))
        o = self.r.handle(self._exe("/opt/x"), enforce=True, cfg={})
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2",
                       '{ "arxconfine.slice/arxconfine-4242.scope" }'], self.calls)
        self.assertEqual(self.kills, [(4343, signal.SIGSTOP)])
        self.assertIn("confined", o["status"])
        self.assertIn("suspended", o["status"])

    def test_it_does_not_expire_and_is_not_an_account_lock(self):
        self._live([4242])
        self.r.handle(self._exe("/opt/x"), enforce=True, cfg={})
        later = datetime.now(timezone.utc) + timedelta(days=30)
        self.assertEqual(self.r.expire_blocks(now=later), [])
        self.assertEqual(self.r.locked_accounts(), [])

    def test_accepting_gives_the_network_back(self):
        self._live([300], {300: ("system.slice/app.service", "app.service")})
        o = self.r.handle(self._exe("/opt/app/server"), enforce=True, cfg={})
        b = mock.patch("arx.modules.baseline.accept", lambda key, item: True)
        b.start()
        self.addCleanup(b.stop)
        self.calls.clear()
        self.assertIn("lifted", self.r.accept(o["fp"]))
        self.assertIn(["nft", "delete", "element", "inet", "arx", "confined2", '{ "system.slice/app.service" }'], self.calls)
        self.assertFalse(os.path.exists(self._nftset_dropin("app.service")))   # 0.1.2 · estado (N2)
        self.assertFalse([c for c in self.calls if c[:2] == ["systemctl", "set-property"]])
        self.assertEqual(self.r._load_blocks(), [])

    def test_a_new_process_of_the_same_program_is_contained_too(self):
        """Antes, un dropper que cron relanza quedaba libre: el bloqueo era de los pid de entonces."""
        import signal
        self._live([4242])
        f = self._exe("/home/ana/.x/k", harm=["hidden path"])
        self.r.handle(f, enforce=True, cfg={})
        self._live([4242, 5151])
        o = self.r.handle(f, enforce=True, cfg={})
        self.assertIn((5151, signal.SIGSTOP), self.kills)
        self.assertIn("new process", o["status"])
        self._live([7000])
        g = self._exe("/opt/y")
        self.r.handle(g, enforce=True, cfg={})
        self._live([7000, 7001])
        self.r.handle(g, enforce=True, cfg={})
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2",
                       '{ "arxconfine.slice/arxconfine-7001.scope" }'], self.calls)

    def test_a_new_process_that_cannot_be_confined_is_held_until_you_decide(self):
        import signal
        self._live([7000])
        g = self._exe("/opt/y")
        self.r.handle(g, enforce=True, cfg={})
        self._live([7000, 7002])
        self._patch(self.r, "_confine_pid", lambda pid: None)
        self.r.handle(g, enforce=True, cfg={})
        self.assertIn((7002, signal.SIGSTOP), self.kills)
        self.assertEqual(self.r._load_blocks()[0]["revert"]["stopped"], [7002])
        self.kills.clear()
        self._patch(self.r.os, "readlink", lambda p: "/opt/y")
        self.r._apply_revert(self.r._load_blocks()[0]["revert"])
        self.assertIn((7002, signal.SIGCONT), self.kills)

    # 0.1.2 · apunte: lo que se contiene de más (un proceso nuevo del mismo programa) se actúa con el cerrojo suelto. Ni
    # una persona que levanta el bloqueo entre medias, ni otro cambio en él, ni Arx cayendo a mitad dejan un proceso
    # parado o sin red sin un bloqueo que lo suelte
    def _second_run(self, meanwhile=None):
        from arx.modules.response import confinement
        self._live([7000])
        g = self._exe("/opt/y")
        self.r.handle(g, enforce=True, cfg={})
        self._live([7000, 7002])
        self._patch(self.r, "_confine_pid", lambda pid: None)
        self._patch(self.r.os, "readlink", lambda p: "/opt/y")
        real = confinement._extend_now

        def acting(*a, **k):
            part = real(*a, **k)
            if meanwhile:
                meanwhile()
            return part
        self._patch(confinement, "_extend_now", acting)
        self.r.handle(g, enforce=True, cfg={})

    def test_the_new_ones_are_let_go_if_a_person_lifts_the_block_meanwhile(self):
        import signal
        self._second_run(lambda: self.r._save_blocks([]))
        self.assertIn((7002, signal.SIGSTOP), self.kills)
        self.assertIn((7002, signal.SIGCONT), self.kills)   # su decisión manda: nada queda parado sin bloqueo
        self.assertEqual(self.r._load_blocks(), [])

    def test_what_it_adds_keeps_what_changed_in_the_block_meanwhile(self):
        def other():
            blocks = self.r._load_blocks()
            blocks[0]["revert"]["stopped"] = [7009]
            self.r._save_blocks(blocks)
        self._second_run(other)
        self.assertEqual(self.r._load_blocks()[0]["revert"]["stopped"], [7009, 7002])

    def test_while_it_acts_what_it_is_about_to_do_is_written_down(self):
        from arx.modules.response import intents
        notes = []
        self._second_run(lambda: notes.append([(i.get("kind"), (i.get("revert") or {}).get("stopped"))
                                               for i in intents._load_intents()]))
        self.assertEqual(notes, [[("containment_extended", [7002])]])   # si Arx cae aquí, reconcile_intents lo adopta
        self.assertEqual(intents._load_intents(), [])                   # apuntado en su bloqueo: la nota, fuera

    def test_arx_itself_is_never_stopped_and_what_it_stops_is_written_down(self):
        """El caso de la CI (release 4faf0432, rocky9): el proceso de la prueba ERA el 7000 inventado."""
        import signal
        self._patch(self.r.os, "getpid", lambda: 7000)
        self._live([7000])
        g = self._exe("/opt/y")
        self.r.handle(g, enforce=True, cfg={})
        self._live([7000, 7002])
        self._patch(self.r, "_confine_pid", lambda pid: None)
        self.r.handle(g, enforce=True, cfg={})
        stopped = {p for p, s in self.kills if s == signal.SIGSTOP}
        self.assertNotIn(7000, stopped)
        written = {p for b in self.r._load_blocks() for k in ("pids", "stopped") for p in b["revert"].get(k) or []}
        self.assertEqual(stopped, {7002})
        self.assertLessEqual(stopped, written)   # todo lo parado, con un bloqueo que lo suelta

    def test_without_a_note_it_does_not_stop_anyone(self):
        import signal
        from arx.modules.response import intents
        self._live([7000])
        g = self._exe("/opt/y")
        self.r.handle(g, enforce=True, cfg={})
        self._live([7000, 7002])
        self._patch(self.r, "_confine_pid", lambda pid: None)
        self._patch(intents, "_write_intent", lambda *a, **k: None)   # ni disco ni /run donde anotarlo
        self.r.handle(g, enforce=True, cfg={})
        self.assertNotIn((7002, signal.SIGSTOP), self.kills)
        self.assertNotIn("stopped", self.r._load_blocks()[0]["revert"])

    def test_after_a_reboot_or_flush_it_is_put_back(self):
        self._live([300], {300: ("system.slice/app.service", "app.service")})
        self.r.handle(self._exe("/opt/app/server"), enforce=True, cfg={})
        self.calls.clear()
        from arx.modules import selfprotect as _sp      # los cgroups de los confinados, en la copia del árbol
        self._patch(_sp, "_cg_stat", lambda p, ns=True: os.stat_result((0o40755, 1, 1, 1, 0, 0, 0, 0, 0, 0)))
        self._patch(_sp, "cg_is_unified", lambda root=None: True)
        self.assertEqual(self.r._restore_confinements(), 1)
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2", '{ "system.slice/app.service" }'], self.calls)

    def test_at_boot_it_is_back_before_the_network(self):
        """Medido en Lima: sin esto, tras reiniciar, el confinado salió una vez antes del primer barrido."""
        self._live([300], {300: ("system.slice/app.service", "app.service")})
        self.r.handle(self._exe("/opt/app/server"), enforce=True, cfg={})
        self._patch(self.r, "_nft_available", lambda: True)
        self._patch(self.r, "_nft_setup", lambda: True)
        self._patch(self.r, "_nft_setup_confine", lambda: True)
        self._patch(self.r, "restore_kernel_blocks", lambda now=None: None)
        from arx.modules import selfprotect as _sp      # los cgroups de los confinados, en la copia del árbol
        self._patch(_sp, "_cg_stat", lambda p, ns=True: os.stat_result((0o40755, 1, 1, 1, 0, 0, 0, 0, 0, 0)))
        self._patch(_sp, "cg_is_unified", lambda root=None: True)
        self.calls.clear()
        self.assertIn("confinements: 1", self.r.boot_restore())
        self.assertIn(["nft", "add", "element", "inet", "arx", "confined2", '{ "system.slice/app.service" }'], self.calls)

    def test_the_boot_unit_runs_after_the_nftables_flush_and_before_the_network(self):
        from arx.modules import service
        unit = service.unit_text("/usr/bin/arx")
        for line in ("MemoryMax=", "CPUQuota=", "TasksMax=", "OOMScoreAdjust=", "StartLimitBurst="):
            self.assertIn(line, unit)  # DoD-8: Arx nunca tumba el host
        text = service.early_unit_text("/usr/bin/arx")
        self.assertIn("TimeoutStartSec=30", text)  # antes de la red: nunca retiene el arranque
        for line in ("DefaultDependencies=no", "After=local-fs.target nftables.service",
                     "Before=network-pre.target arx.service", "ExecStart=/usr/bin/arx service restore",
                     "WantedBy=sysinit.target"):
            self.assertIn(line, text)

    def test_before_systemd_254_a_dropin_confines_it_before_the_program_starts(self):
        """Ubuntu 22.04 y Debian 12 no tienen NFTSet=: sin esto, reiniciar el servicio lo liberaba."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self._patch(self.r, "_systemd_nftset", lambda: False)
        self._patch(self.r, "_SYSTEMD_DIR", d)
        self._patch(runcmd, "tool", lambda c: "/usr/sbin/nft" if c == "nft" else None)
        self._live([300], {300: ("system.slice/app.service", "app.service")})
        o = self.r.handle(self._exe("/opt/app/server"), enforce=True, cfg={})
        dropin = os.path.join(d, "app.service.d", "90-arx-confine.conf")
        text = open(dropin).read()
        self.assertIn("""ExecStartPre=-/usr/sbin/nft add element inet arx confined2 '{ "system.slice/app.service" }'""", text)
        self.assertIn(["systemctl", "daemon-reload"], self.calls)
        b = mock.patch("arx.modules.baseline.accept", lambda key, item: True)
        b.start()
        self.addCleanup(b.stop)
        self.r.accept(o["fp"])
        self.assertFalse(os.path.exists(dropin))

    def test_nothing_unsafe_reaches_nft(self):
        self.calls.clear()
        for path in ('a"; flush ruleset; "', "../../x", "a b", "system.slice"):
            self.assertFalse(self.r._nft_cgroup("add", "confined2", path), path)
        self.assertFalse(self.r._nft_cgroup("add", "block_tcp", "system.slice/x.service"))
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
