"""0.1.2 · rev-caza-012d: quién escribió el registro web no se hereda por número de pid (W1), lo sostenido sube a
crítico (N1) y la ventana corta del detector de túneles DNS echa lo que menos dice (D1).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from arx.modules import dnstunnel, weblog  # noqa: E402
from test_0112_limred_weblog import LOG, NGINX_CG, PHP_CG, ROOT_STAT, FakeProc, _reset  # noqa: E402


class TrustIsNotANumber(unittest.TestCase):
    def setUp(self):
        _reset()
        weblog._trusted_pids.clear()
        self.addCleanup(weblog._trusted_pids.clear)
        self.addCleanup(lambda: weblog._state.update(mode="off", marked={}, inproc=(0.0, False, []), since={},
                                                     last={}, told_sustained={}))
        weblog._state.update(since={}, last={}, told_sustained={})
        self.proc = FakeProc(self)
        self.proc.add(10, 33, "/usr/sbin/nginx", NGINX_CG)           # un worker del servidor

    def note(self, pid, t, **kw):
        return weblog.note_event(pid, LOG, t, self.proc.root, {NGINX_CG}, ROOT_STAT, **kw)

    def gone(self, pid):
        shutil.rmtree(os.path.join(self.proc.root, str(pid)))

    def test_w1_the_number_of_a_trusted_writer_seen_long_ago_is_not_trusted(self):
        t0 = time.time() - 7200
        self.assertEqual(self.note(10, t0), "trusted")
        self.gone(10)                                                  # el worker salió hace una hora
        with mock.patch.object(weblog, "_reuse_ttl", lambda: 5.0):
            self.assertEqual(self.note(10, t0 + 3600), "unknown")      # otro con su número, que escribe y sale
        self.assertTrue(weblog._foreign.get(LOG))                      # ese tramo no acusa a nadie

    def test_w1_a_worker_that_exits_in_a_reload_is_still_trusted_and_says_nothing(self):
        t0 = time.time()
        self.assertEqual(self.note(10, t0), "trusted")
        weblog.refresh_trusted(t0 + 1, self.proc.root)                 # vivo al segundo
        self.gone(10)                                                  # sale (la recarga)…
        with mock.patch.object(weblog, "_reuse_ttl", lambda: 5.0):     # pid_max de 4 millones
            self.assertEqual(self.note(10, t0 + 2), "trusted")         # …y sus últimas líneas siguen siendo de fiar
        self.assertFalse(weblog._foreign.get(LOG))
        self.assertEqual(weblog._pending, [])
        with mock.patch.object(weblog, "_reuse_ttl", lambda: 0.5):     # con 32768, ya no se sabe, pero no se acusa
            self.assertEqual(self.note(10, t0 + 2), "unknown")
        self.assertEqual(weblog._pending, [])                          # ni un aviso falso por recargar

    def test_w1_with_the_pidfd_an_exited_writer_is_not_the_one_that_has_its_number_now(self):
        t0 = time.time()
        self.assertEqual(self.note(10, t0), "trusted")
        # quien escribió ya no existe (el núcleo lo dijo con el pidfd); el que tiene ahora el número es el worker
        with mock.patch.object(weblog, "_reuse_ttl", lambda: 5.0):
            self.assertEqual(self.note(10, t0 + 1, exited=True), "unknown")

    def test_w1_the_pidfd_record_says_who_exited(self):
        ev = struct.pack("=IBBHQii", 24 + 8, 3, 0, 24, 0x2, -1, 10)
        self.assertIsNone(weblog._exited(ev, 0, 24, 24))                          # sin pidfd: no se sabe
        rec = ev + struct.pack("=BBHi", weblog.FAN_EVENT_INFO_TYPE_PIDFD, 0, 8, -1)
        self.assertTrue(weblog._exited(rec, 0, 32, 24))                           # FAN_NOPIDFD: ya salió
        if hasattr(os, "pidfd_open") and sys.platform.startswith("linux"):
            fd = os.pidfd_open(os.getpid())
            live = ev + struct.pack("=BBHi", weblog.FAN_EVENT_INFO_TYPE_PIDFD, 0, 8, fd)
            self.assertFalse(weblog._exited(live, 0, 32, 24))                     # vivo (y el pidfd se cierra)

    def test_w1_the_reuse_window_depends_on_pid_max(self):
        d = os.path.join(self.proc.root, "pidmax")
        for pid_max, want in ((4194304, 5.0), (32768, 0.5), (400000, 2.0)):
            with open(d, "w") as f:
                f.write(f"{pid_max}\n")
            self.assertEqual(weblog._reuse_ttl(d), want)

    def test_n1_writing_into_the_log_for_long_is_critical_and_says_for_how_long(self):
        self.proc.add(11, 33, "/usr/sbin/php-fpm8.2", PHP_CG)          # otro de la cuenta web
        t0 = time.time() - 4000
        for k in range(0, 33 * 60, 60):                               # escribe cada minuto, 33 min
            self.note(11, t0 + k)
        f = weblog.findings(t0 + 33 * 60)
        self.assertEqual([x["sev"] for x in f], ["high", "crit"])
        self.assertIn("lleva 30 min escribiendo en él", f[1]["detail"])
        self.assertTrue(f[1]["fp_key"].endswith("|sustained"))


class DnsWindow(unittest.TestCase):
    def setUp(self):
        saved = {k: (v.copy() if hasattr(v, "copy") else v) for k, v in dnstunnel._state.items()}
        self.addCleanup(lambda: (dnstunnel._pairs.clear(), dnstunnel._state.clear(), dnstunnel._state.update(saved)))
        dnstunnel._pairs.clear()
        dnstunnel._state.update(evicted=[], evicted_total=0)

    def test_d1_many_domains_do_not_push_the_tunnel_out_and_the_flush_is_said(self):
        now = time.time()
        tunnel = {"start": now, "n": 40, "names": {f"x{i}" for i in range(40)}, "len": 0, "ent": 0.0, "txt": 0, "nx": 0,
                  "answered": 0, "sample": [], "ex": set(), "quiet": False}
        dnstunnel._pairs[(1000, "evil.example")] = tunnel
        with mock.patch.object(dnstunnel, "query_of", lambda pkt: (1, pkt.decode(), 1)), \
                mock.patch.object(dnstunnel, "note_asked", lambda *a: None), \
                mock.patch.object(dnstunnel, "exempt", lambda n: False), \
                mock.patch.object(dnstunnel, "special", lambda n: False), \
                mock.patch.object(dnstunnel.dnswatch, "registrable", lambda n: n), \
                mock.patch.object(dnstunnel, "_long_note", lambda *a: None):
            for i in range(dnstunnel.PAIRS_MAX + dnstunnel.EVICT_TELL):
                dnstunnel.note_query(1000, f"d{i}.example".encode(), now + 1)
        self.assertIn((1000, "evil.example"), dnstunnel._pairs)                   # el túnel conserva su cuenta
        self.assertEqual(dnstunnel._state["evicted_total"], dnstunnel.EVICT_TELL + 1)
        with mock.patch.object(dnstunnel, "_judge_long", lambda *a: ([], [])):
            out, _learn = dnstunnel.judge(False, now=now + 2)
        flushed = [x for x in out if x["kind"] == "dns_window_flushed"]
        self.assertEqual(len(flushed), 1)
        self.assertIn(str(dnstunnel.EVICT_TELL + 1), flushed[0]["detail"])


if __name__ == "__main__":
    unittest.main()
