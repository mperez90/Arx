"""v0.1.0 · W4 · un corte de salida se avisa al momento.

El núcleo corta desde el primer paquete lo que un servicio vigilado no hacía, pero el aviso esperaba al barrido (hasta
30 s). Un vigía mira cada 2 s, por netlink, las claves de `denied`/`novel` y despierta al guardián si aparece algo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import nftnl, profile  # noqa: E402


class EgressWatch(unittest.TestCase):
    def setUp(self):
        self.sets = {"denied4": [], "denied6": nftnl.ABSENT, "novel4": [], "novel6": []}
        self.reads = 0

        def elements(name):
            self.reads += 1
            return self.sets[name]
        for p in (mock.patch.object(nftnl, "set_elements", elements),
                  mock.patch.object(profile.os, "geteuid", lambda: 0, create=True),
                  mock.patch.object(profile, "EGRESS_WATCH_S", 0.01),
                  mock.patch.object(profile, "EGRESS_MIN_GAP_S", 0.0),
                  mock.patch.dict(profile._egress, {"push": False})):
            p.start()
            self.addCleanup(p.stop)
        profile._egress["mode"] = "off"
        self.addCleanup(profile.egress_watch_stop)
        self.woken = []

    def wait(self, pred, timeout=2.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end and not pred():
            time.sleep(0.01)
        return pred()

    def test_a_new_cut_wakes_the_guard_once(self):
        self.assertTrue(profile.egress_watch_start(self.woken.append))
        time.sleep(0.05)
        self.assertEqual(self.woken, [])
        self.sets["denied4"] = [{"key": b"\x01\x02"}]
        self.assertTrue(self.wait(lambda: self.woken == ["egress"]))
        time.sleep(0.05)
        self.assertEqual(self.woken, ["egress"])  # lo mismo no vuelve a despertar

    def test_with_nflog_notices_it_waits_for_them_instead_of_polling(self):
        """rc7: con los avisos de corte por NFLOG, el vigía no lee los conjuntos cada 2 s (0,1 % de CPU en reposo): espera
        al aviso, y con él despierta al guardián al momento."""
        from arx.modules import netnew
        profile._egress["push"] = True
        with mock.patch.object(netnew, "pushing", lambda: True), \
                mock.patch.object(profile, "EGRESS_PUSH_IDLE_S", 30.0):
            self.assertTrue(profile.egress_watch_start(self.woken.append))
            time.sleep(0.2)   # la primera vuelta mira (2 s de espera la primera vez, aquí 0,01) y después espera al aviso
            reads = self.reads
            time.sleep(0.3)
            self.assertEqual(self.reads, reads)   # sin aviso, nada se lee
            self.sets["denied4"] = [{"key": b"\x01\x02"}]
            netnew._state["mode"] = "on"
            for cb in netnew._egress_listeners:
                cb()   # lo que hace el lector de NFLOG al ver `arxegr:`
            self.assertTrue(self.wait(lambda: self.woken == ["egress"], timeout=1.0))

    def test_the_notice_rules_go_first_and_never_break_the_structure(self):
        calls = []
        with mock.patch.object(profile, "_nft_script", lambda text: calls.append(text) or False):
            self.assertFalse(profile._egress_push_rules("", ["ct", "state", "new"]))
        self.assertEqual(len(calls), 1)   # una transacción, un proceso
        lines = calls[0].splitlines()
        self.assertEqual(len(lines), 8)   # IPv4/IPv6 × servicio cortado/observado × fuera de lo permitido/quitado de ello
        self.assertTrue(all(r.startswith("insert rule inet arx output ") and 'log prefix "arxegr:" group 8' in r
                            and "limit rate 5/second" in r for r in lines))

    # Una regla del aviso como la imprime nft: con `meta`, sin él, y con las expresiones en otro orden.
    LISTED = ('\t\tmeta oifname != "lo" ct state new ct direction original meta l4proto {{ tcp, udp }} socket cgroupv2 level 2 '
              '@{w} socket cgroupv2 level 2 . meta l4proto . {a} daddr . th dport {s} limit rate 5/second burst 10 packets '
              'log prefix "arxegr:" group 8',
              '\t\toifname != "lo" ct state new ct direction original meta l4proto {{ 6, 17 }} socket cgroupv2 level 2 @{w} '
              'socket cgroupv2 level 2 . meta l4proto . {a} daddr . th dport {s} limit rate 5/second burst 10 packets '
              'log prefix "arxegr:" group 8 # handle 41',
              '\t\tct direction original ct state new socket cgroupv2 level 2 . meta l4proto . {a} daddr . th dport {s} '
              'socket cgroupv2 level 2 @{w} meta l4proto {{ tcp, udp }} oifname != "lo" log prefix "arxegr:" group 8 snaplen 0 '
              'limit rate 5/second burst 10 packets')

    def test_a_notice_rule_that_is_there_is_not_added_again(self):
        """Se reconoce por lo que mira y por su prefijo, la imprima como la imprima cada versión de nft; si falta una, solo esa."""
        which = [(w, a, s + f) for a, f in (("ip", "4"), ("ip6", "6")) for s in ("!= @ok", "@barred") for w in ("watched2", "watched_obs")]
        for form in self.LISTED:
            listed = [form.format(w=w, a=a, s=s) for w, a, s in which]
            calls = []
            with mock.patch.object(profile, "_nft_script", lambda text, calls=calls: calls.append(text) or True):
                self.assertTrue(profile._egress_push_rules("\n".join(listed), ["ct", "state", "new"]))
                self.assertEqual(calls, [])
                for i, (w, _, s) in enumerate(which):
                    calls.clear()
                    self.assertTrue(profile._egress_push_rules("\n".join(listed[:i] + listed[i + 1:]), ["ct", "state", "new"]))
                    self.assertEqual(calls[0].count("insert rule"), 1)
                    self.assertIn(f"level 2 @{w} ", calls[0])
                    self.assertIn(f" th dport {s} ", calls[0])

    def test_without_netlink_it_does_not_start(self):
        self.sets["denied4"] = None
        self.assertFalse(profile.egress_watch_start(self.woken.append))
        self.assertEqual(profile._egress["mode"], "unavailable")

    def test_without_root_it_does_not_start(self):
        with mock.patch.object(profile.os, "geteuid", lambda: 1000, create=True):
            self.assertFalse(profile.egress_watch_start(self.woken.append))


if __name__ == "__main__":
    unittest.main()
