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
        self.assertTrue(weblog._unattributed.get(LOG))                 # sin atribuir: ese tramo baja de confianza
        self.assertFalse(weblog._foreign.get(LOG))                     # pero no se da por escrito por otro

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


class WhoOpenedAndLeft(unittest.TestCase):
    """W1 (lab de recargas): `nginx -s reload` y `apache2 -k graceful` son procesos de root que abren los registros y
    salen en milisegundos. Quién eran lo dice su exec, apuntado al momento por el conector de procesos."""

    def setUp(self):
        _reset()
        weblog._trusted_pids.clear()
        weblog._execs.clear()
        weblog._execs_lost[0] = 0.0
        self.addCleanup(weblog._execs.clear)
        self.addCleanup(lambda: weblog._state.update(mode="off", marked={}, inproc=(0.0, False, []), since={},
                                                     last={}, told_sustained={}, fd=-1))
        weblog._state.update(since={}, last={}, told_sustained={}, fd=7)
        self.proc = FakeProc(self)
        self.t0 = time.time()

    def exec_(self, pid, uid, exe="/usr/sbin/nginx", t=None, ruid=None):
        shutil.rmtree(os.path.join(self.proc.root, str(pid)), True)   # el mismo número, otro proceso
        self.proc.add(pid, uid, exe, "/system.slice/nginx.service")
        if ruid is not None:
            with open(os.path.join(self.proc.root, str(pid), "status"), "w") as f:
                f.write(f"Name:\tx\nUid:\t{ruid}\t{uid}\t{uid}\t{uid}\n")
        weblog.observe_exec(pid, self.t0 if t is None else t, self.proc.root)

    def leave(self, pid, t=None):
        shutil.rmtree(os.path.join(self.proc.root, str(pid)), True)
        weblog.observe_exit(pid, self.t0 + 0.05 if t is None else t)

    def note(self, pid, t=None, **kw):
        return weblog.note_event(pid, LOG, self.t0 + 0.5 if t is None else t, self.proc.root, set(), ROOT_STAT, **kw)

    def test_w1_a_root_reload_that_opens_the_log_and_exits_is_trusted_and_says_nothing(self):
        self.exec_(500, 0)
        self.leave(500)
        self.assertEqual(self.note(500, exited=True), "trusted")
        self.assertEqual(self.note(500, opened=True, exited=True), "trusted")
        self.assertFalse(weblog._foreign.get(LOG) or weblog._unattributed.get(LOG))   # el tramo sigue acusando
        self.assertEqual(weblog._pending, [])

    def test_w1_another_account_that_writes_and_exits_is_still_unknown_with_what_it_ran(self):
        self.exec_(501, 33, "/usr/bin/bash")
        self.leave(501)
        self.assertEqual(self.note(501, exited=True), "unknown")
        self.assertTrue(weblog._unattributed.get(LOG))
        self.assertEqual(weblog._pending[0].get("exe"), "/usr/bin/bash")

    def test_w1_a_setuid_program_launched_by_another_account_is_not_root(self):
        self.exec_(502, 0, "/usr/bin/sudo", ruid=33)                  # efectivo 0, real 33
        self.leave(502)
        self.assertEqual(self.note(502, exited=True), "unknown")
        self.proc.add(503, 0, "/usr/bin/sudo", "/user.slice/session-3.scope")
        with open(os.path.join(self.proc.root, "503", "status"), "w") as f:
            f.write("Name:\tx\nUid:\t33\t0\t0\t0\n")
        self.assertEqual(self.note(503), "foreign")                    # y vivo, tampoco

    def test_w1_a_number_used_twice_or_with_lost_events_or_old_says_nothing_of_who_it_was(self):
        self.exec_(504, 33, "/usr/bin/bash", t=self.t0 - 1)          # el número fue de otro antes…
        self.exec_(504, 0, t=self.t0)                                  # …y ahora de root
        self.leave(504)
        self.assertEqual(self.note(504, exited=True), "unknown")
        self.exec_(509, 0, t=self.t0 - 1)                              # y al revés: root, y después otro
        self.exec_(509, 33, "/usr/bin/bash", t=self.t0)
        self.leave(509)
        self.assertEqual(self.note(509, exited=True), "unknown")
        weblog.observe_exit(505, self.t0 - 2)                         # una salida de antes con ese número
        self.exec_(505, 0)
        self.leave(505)
        self.assertEqual(self.note(505, exited=True), "unknown")
        self.exec_(507, 0, t=self.t0 - 60)                             # de hace un minuto
        self.leave(507)
        self.assertEqual(self.note(507, exited=True), "unknown")
        weblog.execs_lost(self.t0 - 5)                                 # el conector tiró avisos hace 5 s
        self.exec_(506, 0, t=self.t0)                                  # (una salida de otro con ese número, perdida)
        self.leave(506)
        self.assertEqual(self.note(506, exited=True), "unknown")
        self.assertEqual(self.note(506, t=self.t0 + 6, exited=True), "unknown")   # aún dentro de EXEC_KEEP_S

    def test_w1_the_record_is_bounded_and_what_is_old_leaves_first(self):
        weblog.observe_exit(600, self.t0)
        weblog.observe_exit(601, self.t0 + 1)
        weblog.observe_exit(600, self.t0 + weblog.EXEC_KEEP_S + 0.5)    # 600, otra vez: pasa al final
        self.assertEqual(list(weblog._execs), [601, 600])
        weblog.observe_exit(602, self.t0 + weblog.EXEC_KEEP_S + 2)      # 601 ya es viejo
        self.assertEqual(list(weblog._execs), [600, 602])
        for i in range(12):
            weblog.observe_exit(603, self.t0 + weblog.EXEC_KEEP_S + 3)
        self.assertEqual(len(weblog._execs[603]), 8)                     # cada número, sus últimos avisos
        with mock.patch.object(weblog, "EXEC_MAX", 2):
            weblog.observe_exit(604, self.t0 + weblog.EXEC_KEEP_S + 3)
        self.assertEqual(list(weblog._execs), [603, 604])

    def test_w1_without_watched_logs_nothing_is_kept_and_the_connector_feeds_it(self):
        weblog._state["fd"] = -1
        self.exec_(508, 0)
        self.assertEqual(weblog._execs, {})
        weblog._state["fd"] = 7
        from arx.modules import execwatch
        seen = []
        with mock.patch.object(weblog, "observe_exec", lambda pid: seen.append(("exec", pid))), \
                mock.patch.object(weblog, "observe_exit", lambda pid: seen.append(("exit", pid))), \
                mock.patch.object(execwatch.procring, "observe_exec", lambda pid: None), \
                mock.patch.object(execwatch.procring, "observe_exit", lambda pid: None), \
                mock.patch.object(execwatch.kexec, "observe_exec", lambda pid: None):
            execwatch._observe(execwatch.PROC_EVENT_EXEC, 9)
            execwatch._observe(execwatch.PROC_EVENT_EXIT, 9)
        self.assertEqual(seen, [("exec", 9), ("exit", 9)])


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
