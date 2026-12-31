"""0.1.2 · lim-red, L2-3: un registro web que la cuenta web puede escribir ya no deja que un webshell bloquee a un
visitante: el núcleo (fanotify) dice qué proceso escribió cada tramo; solo root o el propio servidor web (su programa de
sistema, en el mismo cgroup que el que escucha en el puerto web) son de fiar. Lo demás: `web_log_forged` alto y ninguna
línea de ese tramo bloquea. Con código en el mismo proceso del servidor (mod_php…), el registro
se trata como escribible por la web (60 min fijos, sin reincidencia ni red)."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import intrusion, response, weblog, webrce  # noqa: E402

LOG = "/var/log/nginx/access.log"
NGINX_CG = "/system.slice/nginx.service"
ROOT_STAT = lambda path: os.stat_result((0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0))   # noqa: E731 - de root, 0755


def BY_FILE(path):
    """Como ROOT_STAT, pero con un inodo por fichero (el destino del enlace /proc/<pid>/exe)."""
    ino = sum(os.readlink(path).encode()) if os.path.islink(path) else 0
    return os.stat_result((0o100755, ino, 1, 1, 0, 0, 0, 0, 0, 0))
PHP_CG = "/system.slice/php8.2-fpm.service"


class FakeProc:
    def __init__(self, test):
        self.root = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.root, True)

    def add(self, pid, uid, exe, cgroup, maps="", ppid=1, fds=(), cmdline=None):
        d = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(d, "fd"))
        os.makedirs(os.path.join(d, "fdinfo"))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(b"\0".join(x.encode() for x in (cmdline or [exe])) + b"\0")
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {100 + pid} 0 0\n")
        for n, (target, flags) in enumerate(fds):
            os.symlink(target, os.path.join(d, "fd", str(10 + n)))
            with open(os.path.join(d, "fdinfo", str(10 + n)), "w") as f:
                f.write(f"pos:\t0\nflags:\t{flags:o}\n")
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        with open(os.path.join(d, "cgroup"), "w") as f:
            f.write(f"0::{cgroup}\n")
        with open(os.path.join(d, "maps"), "w") as f:
            f.write(maps)
        os.symlink(exe, os.path.join(d, "exe"))


def _reset():
    weblog._reads.clear()
    weblog._foreign.clear()
    weblog._unattributed.clear()
    weblog._pending.clear()
    weblog._state.update(mode="on", fd=-1, marked={LOG: 1.0}, dirs={"/var/log/nginx": {"since": 1.0}}, told={},
                         inproc=(0.0, False, []), verdicts={}, mains={})


class Writers(unittest.TestCase):
    def setUp(self):
        _reset()
        self.addCleanup(lambda: weblog._state.update(mode="off", marked={}, inproc=(0.0, False, [])))
        self.proc = FakeProc(self)
        self.proc.add(10, 33, "/usr/sbin/nginx", NGINX_CG)          # worker del servidor (www-data)
        self.proc.add(11, 33, "/usr/sbin/php-fpm8.2", PHP_CG)       # el webshell, dentro de php-fpm
        self.proc.add(12, 0, "/usr/sbin/logrotate", "/system.slice/logrotate.service")
        self.proc.add(13, 33, "/usr/sbin/nginx", PHP_CG)            # un nginx lanzado por el webshell con su config
        self.proc.add(14, 33, "/tmp/nginx", NGINX_CG)               # una copia en /tmp, aunque esté en el cgroup

    def verdict(self, pid):
        return weblog.writer(pid, self.proc.root, listeners={NGINX_CG}, exe_stat=ROOT_STAT)[0]

    def test_who_is_trusted(self):
        self.assertEqual(self.verdict(10), "trusted")
        self.assertEqual(self.verdict(12), "trusted")
        self.assertEqual(self.verdict(11), "foreign")
        self.assertEqual(self.verdict(13), "foreign")   # el programa del servidor, pero no en su cgroup
        self.assertEqual(self.verdict(14), "foreign")   # no es el programa de sistema
        self.assertEqual(self.verdict(99), "unknown")   # ya no existe

    def test_a_forged_chunk_blocks_nobody_and_raises_an_alert(self):
        t0 = time.time() - 5
        weblog.note_read(LOG, t0)
        weblog.note_event(10, LOG, t0 + 1, self.proc.root, {NGINX_CG}, ROOT_STAT)   # el servidor escribe sus líneas
        weblog.note_read(LOG, t0 + 2)
        self.assertTrue(weblog.trusted(LOG, sleep=lambda s: None))
        weblog.note_event(11, LOG, t0 + 3, self.proc.root, {NGINX_CG}, ROOT_STAT)   # el webshell añade las suyas
        weblog.note_read(LOG, t0 + 4)
        self.assertFalse(weblog.trusted(LOG, sleep=lambda s: None))
        with mock.patch.object(webrce, "kernel_saw", lambda ip, need=1: True), \
                mock.patch.object(webrce, "_internal_ip", lambda ip: False), \
                mock.patch.object(webrce, "trusted_proxy", lambda ip: False):
            self.assertEqual(webrce.block_reason("8.8.4.4", LOG, 200), "another process wrote into the log")
        (f,) = weblog.findings()
        self.assertEqual((f["kind"], f["sev"]), ("web_log_forged", "high"))
        self.assertEqual(f["target"]["exe"], "/usr/sbin/php-fpm8.2")
        self.assertEqual(intrusion.signal_of(f)[0], intrusion.EVASION)
        self.assertEqual(response.classify(f)["tier"], 0)

    def test_a_clean_chunk_of_a_watched_log_is_not_forgeable_even_if_www_data_can_write_it(self):
        t0 = time.time() - 5
        weblog.note_read(LOG, t0)
        weblog.note_event(10, LOG, t0 + 1, self.proc.root, {NGINX_CG}, ROOT_STAT)
        weblog.note_read(LOG, t0 + 2)
        with mock.patch.object(webrce, "log_writable_by_web", lambda p, uids=None: True), \
                mock.patch.object(weblog, "inprocess", lambda proc="/proc", now=None: False), \
                mock.patch.object(weblog, "drain", lambda now=None: 0):
            self.assertFalse(webrce.forgeable_log(LOG))   # lo escribió el servidor: se puede escalar como siempre

    def test_without_the_watch_the_old_rules_apply(self):
        weblog._state["marked"] = {}
        self.assertIsNone(weblog.trusted(LOG))
        with mock.patch.object(webrce, "log_writable_by_web", lambda p, uids=None: True), \
                mock.patch.object(weblog, "inprocess", lambda proc="/proc", now=None: False):
            self.assertTrue(webrce.forgeable_log(LOG))

    def test_the_web_server_by_its_master_and_cgroup_not_by_its_ports(self):
        p = FakeProc(self)
        p.add(40, 0, "/usr/sbin/nginx", "/system.slice/nginx.service")                      # el maestro
        p.add(41, 33, "/usr/sbin/nginx", "/system.slice/nginx.service", ppid=40)            # su worker
        p.add(42, 33, "/usr/sbin/php-fpm8.2", PHP_CG, ppid=1)
        p.add(43, 33, "/usr/sbin/nginx", PHP_CG, ppid=42)                                   # un nginx del webshell
        # ronda 3: hijo del maestro de root, pero con otro programa de la lista (no el mismo fichero que el maestro)
        p.add(44, 33, "/usr/sbin/lighttpd", "/system.slice/nginx.service", ppid=40)
        v = {pid: weblog.writer(pid, p.root, exe_stat=BY_FILE)[0] for pid in (41, 43, 44)}
        self.assertEqual(v, {41: "trusted", 43: "foreign", 44: "foreign"})

    def test_lighttpd_and_caddy_are_their_units_main_process(self):
        # revisión (ronda 2): lighttpd baja de root a su cuenta en el mismo proceso; Caddy corre con User=caddy
        p = FakeProc(self)
        conf = ["/usr/sbin/lighttpd", "-D", "-f", "/etc/lighttpd/lighttpd.conf"]
        p.add(60, 33, "/usr/sbin/lighttpd", "/system.slice/lighttpd.service", cmdline=conf)
        p.add(61, 33, "/usr/sbin/lighttpd", "/system.slice/lighttpd.service", ppid=60, cmdline=conf)   # max-worker
        p.add(62, 33, "/usr/bin/php-cgi", "/system.slice/lighttpd.service", ppid=60)        # su CGI: no
        # revisión (ronda 3): un CGI que hace exec de OTRO servidor de la lista, o del mismo con su configuración
        p.add(63, 33, "/usr/bin/caddy", "/system.slice/lighttpd.service", ppid=60)
        p.add(64, 33, "/usr/sbin/lighttpd", "/system.slice/lighttpd.service", ppid=60,
              cmdline=["lighttpd", "-D", "-f", "/srv/rvweb/e.conf"])
        p.add(70, 998, "/usr/bin/caddy", "/system.slice/caddy.service")
        p.add(71, 998, "/usr/bin/caddy", "/system.slice/caddy.service")                      # otro caddy, doble fork
        now = time.monotonic()
        weblog._state["mains"] = {"lighttpd.service": (now, 60, 160), "caddy.service": (now, 70, 170)}
        v = {pid: weblog.writer(pid, p.root, exe_stat=BY_FILE)[0] for pid in (60, 61, 62, 63, 64, 70, 71)}
        self.assertEqual(v, {60: "trusted", 61: "trusted", 62: "foreign", 63: "foreign", 64: "foreign",
                             70: "trusted", 71: "foreign"})
        self.assertIsNone(weblog._unit_main("/user.slice/user-1000.slice/session-3.scope"))
        self.assertEqual(weblog._unit_main("/system.slice/x.service", show=lambda u: 9, now=now + 1000), 9)

    def test_opening_for_write_or_mapping_shared_is_seen_at_open(self):
        p = FakeProc(self)
        p.add(50, 33, "/usr/sbin/php-fpm8.2", PHP_CG, fds=((LOG, os.O_RDWR),))               # para mmap
        p.add(51, 33, "/usr/bin/tail", "/user.slice/x.scope", fds=((LOG, os.O_RDONLY),))      # para leer
        p.add(52, 33, "/usr/bin/python3", PHP_CG, maps=f"7f00-7f10 rw-s 0 08:01 99 {LOG}\n")
        self.assertEqual(weblog.note_event(50, LOG, time.time(), p.root, exe_stat=ROOT_STAT, opened=True), "foreign")
        self.assertEqual(weblog.note_event(51, LOG, time.time(), p.root, exe_stat=ROOT_STAT, opened=True), "reader")
        self.assertEqual(weblog.note_event(52, LOG, time.time(), p.root, exe_stat=ROOT_STAT, opened=True), "foreign")

    def test_what_was_written_before_its_directory_was_watched_has_no_author(self):
        t0 = time.time() - 5
        weblog._state["marked"][LOG] = t0 + 2          # vigilado (tras una rotación) a mitad del tramo
        weblog.note_read(LOG, t0)
        weblog.note_read(LOG, t0 + 4)
        self.assertIsNone(weblog.trusted(LOG, sleep=lambda s: None))

    def test_code_inside_the_server_process_makes_its_log_forgeable(self):
        p = FakeProc(self)
        p.add(20, 33, "/usr/sbin/apache2", "/system.slice/apache2.service",
              maps="7f00-7f10 r-xp 0 08:01 99 /usr/lib/apache2/modules/libphp8.2.so\n")
        self.assertTrue(weblog.inprocess(p.root, now=1000.0))
        with mock.patch.object(weblog, "inprocess", lambda proc="/proc", now=None: True):
            self.assertTrue(webrce.forgeable_log(LOG))

    def test_a_containerized_server_writing_its_own_log_is_not_an_alert(self):
        self.proc.add(30, 101, "/usr/sbin/nginx", "/system.slice/docker-abc.scope")
        weblog.note_event(30, LOG, time.time(), self.proc.root, {NGINX_CG}, ROOT_STAT)
        self.assertEqual(weblog.findings(), [])



class InProcessBudget(unittest.TestCase):
    """Revisión, punto 8: con código en el proceso del servidor (mod_php), el núcleo pone un presupuesto por IP: cada
    petición del registro necesitó al menos un segmento de datos de esa IP hacia la web."""

    def setUp(self):
        _reset()
        weblog._state["inproc"] = (time.time(), True, ["libphp8.2.so"])
        self.addCleanup(_reset)
        webrce._state.pop("inproc_told", None)
        self.addCleanup(webrce._state.pop, "inproc_told", None)

    SOCKS = [{"dst": "203.0.113.50", "sport": 443, "dport": 51000, "data_segs_in": 3},
             {"dst": "203.0.113.99", "sport": 443, "dport": 52000, "data_segs_in": 40}]
    FLOWS = [{"proto": "tcp", "src": "203.0.113.50", "dport": 443, "sport": 50990, "state": "TIME_WAIT",
              "assured": True},
             {"proto": "tcp", "src": "203.0.113.50", "dport": 443, "sport": 51000, "state": "ESTABLISHED",
              "assured": True}]   # la viva no cuenta dos veces

    def test_the_budget_counts_live_segments_and_closed_connections(self):
        self.assertEqual(webrce.kernel_budget("203.0.113.50", socks=self.SOCKS, flows=self.FLOWS), 4)
        self.assertEqual(webrce.kernel_budget("198.51.100.1", socks=self.SOCKS, flows=self.FLOWS), 0)

    def test_more_requests_in_the_log_than_the_kernel_saw_block_nobody(self):
        budget = lambda ip: webrce.kernel_budget(ip, socks=self.SOCKS, flows=self.FLOWS)   # noqa: E731
        why = webrce.block_reason("203.0.113.50", LOG, saw=lambda ip: True, claimed=10, budget=budget)
        self.assertEqual(why, "more requests in the log than the kernel saw from that address")
        self.assertIsNone(webrce.block_reason("203.0.113.50", LOG, saw=lambda ip: True, claimed=2, budget=budget))

    def test_without_code_in_the_server_process_there_is_no_budget(self):
        weblog._state["inproc"] = (time.time(), False, [])
        self.assertIsNone(webrce.block_reason("203.0.113.50", LOG, saw=lambda ip: True, claimed=10,
                                              budget=lambda ip: 0))

    def test_php_fpm_is_proposed_once_a_day(self):
        (f,) = webrce.inprocess_findings(1000.0, {})
        self.assertEqual((f["kind"], f["sev"]), ("web_inprocess_code", "low"))
        self.assertIn("PHP-FPM", f["why"])
        self.assertEqual(webrce.inprocess_findings(1000.0 + 3600, {}), [])


if __name__ == "__main__":
    unittest.main()
