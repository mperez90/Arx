"""0.1.2 · lim-red, L2-3: un registro web que la cuenta web puede escribir ya no deja que un webshell bloquee a un
visitante: el núcleo (fanotify) dice qué proceso escribió cada tramo; solo root o el propio servidor web (su programa de
sistema, en el mismo cgroup que el que escucha en el puerto web) son de fiar. Lo demás: `web_log_forged` alto y ninguna
línea de ese tramo bloquea. Con código en el mismo proceso del servidor (mod_php…), imposible de separar: el registro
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
PHP_CG = "/system.slice/php8.2-fpm.service"


class FakeProc:
    def __init__(self, test):
        self.root = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.root, True)

    def add(self, pid, uid, exe, cgroup, maps="", ppid=1, fds=()):
        d = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(d, "fd"))
        os.makedirs(os.path.join(d, "fdinfo"))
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
    weblog._pending.clear()
    weblog._state.update(mode="on", fd=-1, marked={LOG: 1.0}, dirs={"/var/log/nginx": {"since": 1.0}}, told={},
                         inproc=(0.0, False, []), verdicts={})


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
        v = {pid: weblog.writer(pid, p.root, exe_stat=ROOT_STAT)[0] for pid in (41, 43)}
        self.assertEqual(v, {41: "trusted", 43: "foreign"})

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


if __name__ == "__main__":
    unittest.main()
