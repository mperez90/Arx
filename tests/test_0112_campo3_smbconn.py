"""0.1.2 · campo rc3 (H4, segunda parte): la fuerza bruta contra Samba cuando Samba no escribe nada.

Samba 4.2x (Debian 13) con su configuración de serie no escribe los inicios de sesión fallidos. smbwatch la ve por sus
conexiones: un medidor por IP en el núcleo (nftables) marca a quien abre muchas conexiones nuevas a 139/445, y conntrack
prueba que se completaron (ASSURED: un SYN falsificado no llega) y se cerraron. Sin un inicio de sesión aceptado desde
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
    def test_the_meter_goes_in_its_own_chain_with_bounded_sets(self):
        cmds = smbwatch.ensure_cmds("table inet arx {\n\tchain input {\n\t}\n}\n")
        text = [" ".join(c) for c in cmds]
        self.assertTrue(any("set inet arx smb_hot4 { type ipv4_addr; size 4096; flags dynamic,timeout; timeout 10m;"
                            in t for t in text))
        self.assertTrue(any("smb_new6 { type ipv6_addr; size 16384;" in t for t in text))
        self.assertIn("nft add rule inet arx input jump smb_in", text)
        rule4 = next(t for t in text if "@smb_hot4" in t)
        for part in ("tcp dport { 139, 445 } ct state new", "ip saddr != { 10.0.0.0/8, 127.0.0.0/8",
                     "limit rate over 10/minute burst 20 packets", f'comment "{smbwatch.marker()}"'):
            self.assertIn(part, rule4)
        self.assertNotIn("drop", rule4)                       # el núcleo solo marca: bloquear lo decide la prueba

    def test_nothing_to_do_when_it_is_already_there(self):
        listing = ("table inet arx {\n\tset smb_hot4 {\n\t}\n\tchain input {\n\t\tjump smb_in\n\t}\n"
                   f'\tchain smb_in {{\n\t\tcomment "{smbwatch.marker()}"\n\t}}\n}}\n')
        self.assertEqual(smbwatch.ensure_cmds(listing), [])

    def test_hot_ips_are_read_from_the_kernel_sets(self):
        sets = {"smb_hot4": [{"key": bytes([198, 51, 100, 77])}], "smb_hot6": smbwatch_absent()}
        self.assertEqual(smbwatch.hot(lambda name: sets.get(name, [])), [ATTACKER])


def smbwatch_absent():
    from arx.modules import nftnl
    return getattr(nftnl, "ABSENT", None)


class Verification(unittest.TestCase):
    def setUp(self):
        smbwatch._seen.clear()
        self.addCleanup(smbwatch._seen.clear)
        for obj, name, value in ((smbwatch, "served", lambda: True), (response, "_is_linux_root", lambda: True),
                                 (response, "_nft_available", lambda: True)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def sweep(self, flows, hot=(ATTACKER,), accepted=(), logged=(), now=None):
        with mock.patch.object(smbwatch, "hot", lambda read=None: list(hot)):
            return smbwatch.sweep(now=now or time.time(), flows=flows, local={HOST}, accepted=accepted,
                                  logged=logged, ensure_fn=lambda: True)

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

    def test_an_ip_with_an_accepted_login_stays_out(self):
        self.assertEqual(self.sweep([flow(sport=40000 + i) for i in range(50)], accepted={ATTACKER}), [])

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
        with mock.patch.object(recon, "local_ips", lambda: {HOST}):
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
