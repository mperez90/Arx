"""0.1.2 · campo rc3 (H4, segunda parte): la fuerza bruta contra Samba cuando Samba no escribe nada.

Samba 4.2x (Debian 13) con su configuración de serie no escribe los inicios de sesión fallidos. smbwatch la ve por sus
conexiones: un medidor por IP en el núcleo (nftables) marca a quien completa muchas conexiones a los puertos de Samba
(ASSURED, una vez cada una: un SYN falsificado no llega), y conntrack dice cuáles se cerraron. Sin un inicio de sesión aceptado desde
esa IP, es fuerza bruta. Y la propuesta para que Samba diga qué cuentas se probaron.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import authsvc, response, smbwatch  # noqa: E402

ATTACKER = "198.51.100.77"
OFFICE = "203.0.113.20"
HOST = "203.0.113.5"


def flow(src=ATTACKER, sport=40000, state="TIME_WAIT", assured=True, dport=445, dst=HOST):
    return {"proto": "tcp", "src": src, "dst": dst, "sport": sport, "dport": dport, "state": state,
            "assured": assured}


class Rules(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(smbwatch, "ports", lambda: (139, 445))
        p.start()
        self.addCleanup(p.stop)

    def rules(self, mode="ih"):
        return [" ".join(c) for c in smbwatch.ensure_cmds("table inet arx {\n\tchain input {\n\t}\n\tchain output {\n"
                                                         "\t}\n}\n", mode)]

    def test_the_meter_counts_each_smb_connection_once_in_its_own_chain(self):
        """N2 y R7: el medidor cuenta conexiones completas (ct status assured) que hablan SMB (la firma «SMB» de su
        primer mensaje: un monitor que solo abre y cierra no cuenta), una vez cada una (su ct id en smbc_seen)."""
        text = self.rules()
        self.assertTrue(any("set inet arx smbc_hot4 { type ipv4_addr; size 4096; flags dynamic,timeout; timeout 2m;"
                            in t for t in text))
        self.assertTrue(any("smbc_new6 { type ipv6_addr; size 16384;" in t for t in text))
        self.assertTrue(any("smbc_seen { typeof ct id; size 65536; flags dynamic,timeout; timeout 15m;" in t
                            for t in text))
        self.assertIn("nft add rule inet arx input jump smb_in", text)
        rules = [t for t in text if t.startswith("nft add rule inet arx smb_in")]
        self.assertIn("nft add rule inet arx smb_in tcp dport != { 139, 445 } return", rules)
        self.assertIn("nft add rule inet arx smb_in ct status assured ct id @smbc_seen return", rules)
        self.assertTrue(any("ip saddr { 10.0.0.0/8, 127.0.0.0/8" in r and r.endswith("return") for r in rules))
        rule4 = next(t for t in rules if "@smbc_hot4" in t)
        for part in ("meta nfproto ipv4 ct status assured @ih,40,24 0x534d42 add @smbc_seen { ct id }",
                     "update @smbc_new4 { ip saddr limit rate over 10/minute burst 20 packets }",
                     f'comment "{smbwatch.marker("ih")}"'):
            self.assertIn(part, rule4)
        self.assertFalse(any("ct state new" in r for r in rules))   # ya no cuenta SYN
        self.assertFalse(any("drop" in r for r in text))            # el núcleo solo marca: bloquear lo decide el guardián

    def test_samba_refusals_are_counted_on_the_way_out(self):
        """R3: SMB2 admite otro SESSION_SETUP en la misma conexión: cada rechazo de Samba (STATUS_LOGON_FAILURE a un
        SESSION_SETUP), en una conexión completa, cuenta hacia la IP que lo recibe."""
        text = self.rules()
        self.assertIn("nft add rule inet arx output jump smb_out", text)
        out = [t for t in text if t.startswith("nft add rule inet arx smb_out")]
        self.assertIn("nft add rule inet arx smb_out tcp sport != { 139, 445 } return", out)
        fail4 = next(t for t in out if "@smbc_failhot4" in t)
        for part in ("ct status assured @ih,32,32 0xfe534d42 @ih,96,32 0x6d0000c0 @ih,128,16 0x0100",
                     "update @smbc_fail4 { ip daddr limit rate over 2/minute burst 10 packets }",
                     "update @smbc_failhot4 { ip daddr }"):
            self.assertIn(part, fail4)

    def test_without_the_inner_header_every_complete_connection_counts(self):
        text = self.rules("plain")
        rule4 = next(t for t in text if "@smbc_hot4" in t)
        self.assertNotIn("@ih", rule4)
        self.assertFalse(any("smb_out" in t for t in text))
        self.assertIn(smbwatch.marker("plain"), rule4)

    def test_a_kernel_without_ih_falls_back_and_tries_again_later(self):
        calls = []

        def run(cmds):
            calls.append(any("@ih" in " ".join(c) for c in cmds))
            return not calls[-1]
        smbwatch._state.update(mode=None, ih_at=-1e9)
        self.addCleanup(smbwatch._state.update, mode=None, ih_at=-1e9)
        from arx.modules import response
        with mock.patch.object(response, "_table_listing", lambda: "table inet arx {\n}\n"):
            listing = "table inet arx {\n\tchain input {\n\t}\n}\n"
            self.assertTrue(smbwatch.ensure(listing, run=run, now=1000.0))
            self.assertEqual((calls, smbwatch._state["mode"]), ([True, False], "plain"))
            calls.clear()
            self.assertTrue(smbwatch.ensure(listing, run=run, now=1100.0))
            self.assertEqual(calls, [False])                       # no se vuelve a probar a cada barrido
            calls.clear()
            self.assertTrue(smbwatch.ensure(listing, run=run, now=1000.0 + smbwatch.IH_RETRY_S + 1))
            self.assertEqual(calls, [True, False])                 # cada hora, sí

    def test_nothing_to_do_when_it_is_already_there(self):
        sets = "".join(f"\tset {n} {{\n\t}}\n" for n in ("smbc_seen", "smbc_new4", "smbc_new6", "smbc_hot4", "smbc_hot6",
                                                         "smbc_fail4", "smbc_fail6", "smbc_failhot4", "smbc_failhot6",
                                                         "smbc_guest4", "smbc_guest6", "smbc_guesthot4",
                                                         "smbc_guesthot6", "smbc_peer4", "smbc_peer6"))
        listing = ("table inet arx {\n" + sets + "\tchain input {\n\t\tjump smb_in\n\t}\n\tchain output {\n\t\tjump smb_out"
                   f'\n\t}}\n\tchain smb_in {{\n\t\tcomment "{smbwatch.marker()}"\n\t}}\n\tchain smb_out {{\n\t}}\n}}\n')
        self.assertEqual(smbwatch.ensure_cmds(listing), [])

    def test_the_sets_of_the_candidate_that_counted_syns_go_away(self):
        listing = ("table inet arx {\n\tset smb_new4 {\n\t}\n\tset smb_hot4 {\n\t}\n\tchain input {\n\t\tjump smb_in\n"
                   '\t}\n\tchain smb_in {\n\t\tcomment "arx-smb:10/minute:20:10"\n\t}\n}\n')
        text = [" ".join(c) for c in smbwatch.ensure_cmds(listing)]
        self.assertEqual(text[0], "nft flush chain inet arx smb_in")
        self.assertIn("nft delete set inet arx smb_new4", text)
        self.assertIn("nft delete set inet arx smb_hot4", text)
        self.assertLess(text.index("nft delete set inet arx smb_hot4"),
                        next(i for i, t in enumerate(text) if "add set inet arx smbc_hot4" in t))

    def test_other_samba_ports_are_measured_too(self):
        """N10: smb ports de smb.conf y lo que escucha smbd."""
        self.assertEqual(smbwatch.conf_ports("[global]\n   smb ports = 4455, 445\n[x]\n   smb ports = 1\n"),
                         [4455, 445])
        with mock.patch.object(smbwatch, "ports", lambda: (139, 445, 4455)):
            rules = self.rules()
        self.assertIn("nft add rule inet arx smb_in tcp dport != { 139, 445, 4455 } return", rules)
        self.assertIn("nft add rule inet arx smb_out tcp sport != { 139, 445, 4455 } return", rules)

    def test_hot_ips_are_read_from_the_kernel_sets(self):
        sets = {"smbc_hot4": [{"key": bytes([198, 51, 100, 77])}], "smbc_hot6": smbwatch_absent(),
                "smbc_failhot4": [{"key": bytes([198, 51, 100, 78])}]}
        self.assertEqual(smbwatch.hot(lambda name: sets.get(name, [])), [ATTACKER])
        self.assertEqual(smbwatch.failing(lambda name: sets.get(name, [])), ["198.51.100.78"])


def smbwatch_absent():
    from arx.modules import nftnl
    return getattr(nftnl, "ABSENT", None)


def reset():
    smbwatch._seen.clear()
    smbwatch._obs.clear()
    smbwatch._probe.clear()
    smbwatch._shared.clear()
    smbwatch._state.update(fill_at=-1e9, full_until=0.0, told=-1e9, ports=None, ports_at=-1e9, mode=None,
                           ih_at=-1e9, status=None, status_at=-1e9)


class Verification(unittest.TestCase):
    def setUp(self):
        reset()
        self.addCleanup(reset)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp})   # lo dicho solo por conexiones se anota (R7)
        p.start()
        self.addCleanup(p.stop)
        for obj, name, value in ((smbwatch, "served", lambda: True), (response, "_is_linux_root", lambda: True),
                                 (response, "_nft_available", lambda: True), (smbwatch, "ports", lambda: (139, 445)),
                                 (smbwatch, "fill", lambda read=None: {})):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def sweep(self, flows, hot=(ATTACKER,), accepted=(), logged=(), now=None, sessions=None):
        with mock.patch.object(smbwatch, "hot", lambda read=None: list(hot)), \
                mock.patch.object(smbwatch, "failing", lambda read=None: []):
            return smbwatch.sweep(now=now or time.time(), flows=flows, local={HOST}, accepted=accepted,
                                  logged=logged, ensure_fn=lambda: True, status_fn=lambda: dict(sessions or {}),
                                  probe_fn=lambda: {})

    def test_a_brute_force_completes_and_closes_one_connection_per_try(self):
        out = self.sweep([flow(sport=40000 + i) for i in range(25)])
        self.assertEqual([(f["kind"], f["sev"], f["target"]["ip"], f["target"]["service"], f["target"]["kernel"])
                          for f in out], [("auth_bruteforce", "high", ATTACKER, "smb", True)])
        self.assertIn("25 conexiones", out[0]["detail"])

    def test_forged_syns_never_complete_and_are_not_blocked(self):
        """Lo que solo tiene SYN (sin ASSURED: el saludo no terminó) no prueba nada: el núcleo marcó, nadie bloquea."""
        syn = [flow(sport=41000 + i, state="SYN_RECV", assured=False) for i in range(300)]
        self.assertEqual(self.sweep(syn), [])

    def test_a_client_with_several_open_connections_is_not_a_brute_force(self):
        office = [flow(src=ATTACKER, sport=42000 + i, state="ESTABLISHED") for i in range(40)]
        office += [flow(sport=43000 + i) for i in range(5)]   # unas pocas que cerró al navegar
        self.assertEqual(self.sweep(office), [])

    def test_an_ip_with_an_accepted_login_needs_ten_times_more(self):
        """R1: un inicio de sesión aceptado con cuenta hace cliente a la IP (diez veces más), no la saca."""
        self.assertEqual(self.sweep([flow(sport=40000 + i) for i in range(50)], accepted={ATTACKER}), [])
        self.assertEqual(len(self.sweep([flow(sport=41000 + i) for i in range(200)], accepted={ATTACKER})), 1)

    def test_internal_and_own_addresses_stay_out(self):
        for ip in ("10.20.1.51", "192.168.1.7", HOST):
            self.assertEqual(self.sweep([flow(src=ip, sport=40000 + i) for i in range(50)], hot=(ip,)), [])

    def test_what_authsvc_already_said_from_the_logs_is_not_said_twice(self):
        self.assertEqual(self.sweep([flow(sport=40000 + i) for i in range(50)], logged={ATTACKER}), [])

    def test_a_slower_brute_force_adds_up_across_sweeps(self):
        now = time.time()
        self.assertEqual(self.sweep([flow(sport=40000 + i) for i in range(12)], now=now), [])
        out = self.sweep([flow(sport=50000 + i) for i in range(12)], now=now + 240)
        self.assertEqual([f["target"]["fails"] for f in out], [24])
        smbwatch._seen.clear()
        self.assertEqual(self.sweep([flow(sport=40000 + i) for i in range(12)], now=now), [])
        self.assertEqual(self.sweep([flow(sport=50000 + i) for i in range(12)],
                                    now=now + smbwatch.VERIFY_WINDOW_S + 60), [])

    def test_without_samba_or_without_hot_ips_nothing_is_dumped(self):
        def boom():
            raise AssertionError("conntrack dumped")
        with mock.patch.object(smbwatch, "served", lambda: False):
            self.assertEqual(smbwatch.sweep(flows=None, ensure_fn=lambda: True), [])
        with mock.patch("arx.modules.ctdump.flows", boom):
            self.assertEqual(smbwatch.sweep(read=lambda n: [], local={HOST}, ensure_fn=lambda: True), [])


class AcceptedSessionsFromTheLogs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s")})
        p.start()
        self.addCleanup(p.stop)

    def test_a_samba_login_marks_its_ip_for_a_day(self):
        from arx.modules import recon
        log = os.path.join(self.tmp, "log.x")
        open(log, "w").close()
        src = {"smb": (log,)}
        line = ("[2026/12/17 03:59:09.503525,  3] ../../auth/auth_log.c:876(log_authentication_event_human_readable)\n"
                f"  Auth: [SMB2,(null)] user [W]\\[ana] at [Thu, 17 Dec 2026 03:59:09.5 CET] with [NTLMv2] status "
                f"[NT_STATUS_OK] workstation [PC] remote host [ipv4:{OFFICE}:1] became [S]\\[ana] [S-1-5-21-1]. "
                f"local host [ipv4:{HOST}:445]")
        with mock.patch.object(recon, "local_ips", lambda: {HOST}), \
                mock.patch.object(authsvc, "_peer_seen", lambda service, ip, port: True):   # N1: el núcleo la vio
            authsvc.scan(now=1000.0, sources=src, learning=True, known=set())
            with open(log, "a") as f:
                f.write(line + "\n")
            authsvc.scan(now=1030.0, sources=src, learning=True, known=set())
        self.assertEqual(authsvc.accepted_smb(now=1030.0 + 3600), {OFFICE})
        self.assertEqual(authsvc.accepted_smb(now=1030.0 + authsvc.SMB_OK_S + 1), set())

    def test_the_ips_authsvc_already_warned_about(self):
        config.write_json(authsvc._window_path(), {f"smb|{ATTACKER}": {"start": 100.0, "fired": True},
                                                   "smb|198.51.100.9": {"start": 100.0},
                                                   f"http|{ATTACKER}": {"start": 100.0, "fired": True}})
        self.assertEqual(authsvc.fired_ips("smb", now=200.0), {ATTACKER})
        self.assertEqual(authsvc.fired_ips("smb", now=100.0 + authsvc.WINDOW_S + 1), set())


CONF = """[global]
   workgroup = WORKGROUP
   log file = /var/log/samba/log.%m
   logging = file

[documentos]
   path = /srv/docs
"""


class Proposal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s")})
        p.start()
        self.addCleanup(p.stop)
        self.conf = os.path.join(self.tmp, "smb.conf")
        with open(self.conf, "w") as f:
            f.write(CONF)
        self.calls, self.records = [], []
        for obj, name, value in ((smbwatch, "served", lambda: True), (response, "record", self.records.append)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def run_cmd(self, argv, **kw):
        self.calls.append(argv)

        class R:
            returncode = 0
            stdout = "1\n" if "testparm" in argv[0] else ""   # testparm solo enseña el nivel global
        return R()

    def text(self):
        with open(self.conf) as f:
            return f.read()

    def test_it_is_offered_only_where_samba_does_not_write_its_logins(self):
        (p,) = smbwatch.proposals(self.conf)
        self.assertEqual(p["id"], "smb-auth-audit")
        self.assertIn("auth_audit:3", p["title"])
        for level in ("1 auth_audit:3", "1 auth_json_audit:3@/var/log/samba/log.json", "3"):
            self.assertTrue(smbwatch.audited(f"[global]\n  log level = {level}\n"), level)
        self.assertFalse(smbwatch.audited("[global]\n  log level = 1\n[x]\n  log level = 3\n"))

    def test_apply_and_revert_leave_smb_conf_as_it_was(self):
        out = smbwatch.apply(conf=self.conf, run=self.run_cmd)
        self.assertIn("hecho", out)
        new = self.text()
        self.assertIn("   log level = 1 auth_audit:3\n", new)
        self.assertLess(new.index("auth_audit"), new.index("[documentos]"))   # en [global]
        self.assertNotIn("auth_audit:3 #", new)                               # Samba no admite comentarios al final
        self.assertEqual(smbwatch.applied(self.conf), ["smb-auth-audit"])
        self.assertEqual(smbwatch.proposals(self.conf), [])
        self.assertIn(["smbcontrol", "smbd", "reload-config"], self.calls)
        self.assertIn("deshecho", smbwatch.revert(conf=self.conf, run=self.run_cmd))
        self.assertEqual(self.text(), CONF)
        self.assertEqual(smbwatch.applied(self.conf), [])

    def test_an_existing_log_level_keeps_its_value_and_gets_it_back(self):
        with open(self.conf, "w") as f:
            f.write(CONF.replace("   logging = file\n", "   logging = file\n   log level = 1 passdb:2\n"))
        before = self.text()
        smbwatch.apply(conf=self.conf, run=self.run_cmd)
        self.assertIn("   log level = 1 passdb:2 auth_audit:3\n", self.text())
        self.assertEqual(self.text().count("log level"), 1)
        smbwatch.revert(conf=self.conf, run=self.run_cmd)
        self.assertEqual(self.text(), before)

    def test_what_testparm_refuses_is_left_as_it_was(self):
        def refuse(argv, **kw):
            class R:
                returncode, stdout = 1, ""
            return R()
        out = smbwatch.apply(conf=self.conf, run=refuse)
        self.assertIn("no aplicado", out)
        self.assertEqual(self.text(), CONF)
        self.assertEqual(smbwatch.applied(self.conf), [])


if __name__ == "__main__":
    unittest.main()
