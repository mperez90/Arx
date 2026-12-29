"""0.0.9.1 · los dueños de un socket en escucha se refrescan al instante cuando un proceso NUEVO pasa a tenerlo.

La caché de `ss -tulpnH` (B78-b, P2) se renovaba por la firma de los sockets en escucha (un puerto nuevo, o uno que cambia de
socket, cambia el inodo) y por la muerte de un dueño que nombra. Si un segundo proceso heredaba o recibía un listener que
ya existía mientras su primer dueño seguía vivo, la lista de dueños podía tener hasta 5 minutos (nota de la 0.0.9). Ahora, por
cada barrido, se mira qué pids hay que no estaban en el anterior y, de esos pocos, si tienen un socket de los que escuchan.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    return d


class Fixture(unittest.TestCase):
    SS1 = ('tcp   LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=900,fd=6))\n'
           'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=950,fd=3))\n')
    SS2 = ('tcp   LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=900,fd=6),("nginx",pid=1200,fd=6))\n'
           'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=950,fd=3))\n')

    def setUp(self):
        _isolate(self)
        from arx.modules import recon
        self.r = recon
        self.now = [1000.0]
        self.sig = frozenset({("tcp", "00000000:0050", "7001"), ("tcp", "00000000:0016", "7002")})
        self.pids = {1, 900, 950, 2000}
        self.fds = {}            # pid → {inodos de socket}
        self.scanned = []        # a quién se le miraron los descriptores
        self.ss_runs = []
        self.ss_out = self.SS1

        def run(args, **k):
            self.ss_runs.append(list(args))
            return self.ss_out

        def socket_inodes(pid):
            self.scanned.append(pid)
            return self.fds.get(pid, set()) if pid in self.fds or pid in self.pids else None
        for obj, name, value in ((recon, "_listen_signature", lambda: self.sig), (recon, "_run", run),
                                 (recon.time, "monotonic", lambda: self.now[0]),
                                 (recon, "_pid_alive", lambda pid: pid in self.pids),
                                 (recon, "_proc_pids", lambda: set(self.pids)),
                                 (recon, "_socket_inodes", socket_inodes)):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        recon._ports_cache.clear()
        self.addCleanup(recon._ports_cache.clear)

    def ports(self):
        return self.r._collect_ports()


class NewOwnersOfAListener(Fixture):

    def test_nothing_new_nothing_asked(self):
        self.ports()
        for _ in range(5):
            self.ports()
        self.assertEqual(len(self.ss_runs), 1)

    def test_a_new_process_that_holds_a_listening_socket_refreshes_the_owners_at_once(self):
        first = self.ports()
        self.assertNotIn("pid=1200", " ".join(p["process"] for p in first))
        self.pids.add(1200)            # un worker nuevo que heredó el listener del puerto 80
        self.fds[1200] = {"7001", "9999"}
        self.ss_out = self.SS2
        again = self.ports()
        self.assertEqual(len(self.ss_runs), 2)
        self.assertIn("pid=1200", " ".join(p["process"] for p in again))

    def test_a_new_process_without_any_listening_socket_changes_nothing(self):
        self.ports()
        self.pids.add(1300)
        self.fds[1300] = {"5555"}       # sockets suyos, pero no los que escuchan
        self.ports()
        self.assertEqual(len(self.ss_runs), 1)

    def test_a_new_process_is_looked_at_once_and_not_every_sweep(self):
        self.ports()
        self.pids.add(1300)
        self.fds[1300] = set()
        for _ in range(4):
            self.ports()
        self.assertEqual(self.scanned.count(1300), 1)

    def test_after_a_refresh_the_same_process_is_not_new_again(self):
        self.ports()
        self.pids.add(1200)
        self.fds[1200] = {"7001"}
        self.ss_out = self.SS2
        self.ports()
        self.ports()
        self.ports()
        self.assertEqual(len(self.ss_runs), 2)
        self.assertEqual(self.scanned.count(1200), 1)

    def test_a_process_born_while_ss_ran_is_looked_at_in_the_next_sweep(self):
        """El conjunto de pids se toma ANTES de preguntar a `ss`, como la firma: lo que nace durante la pregunta no se pierde."""
        real_run = self.r._run

        def run_and_a_process_is_born(args, **k):
            self.pids.add(1200)
            self.fds[1200] = {"7001"}
            return real_run(args, **k)
        self.ss_out = self.SS1
        with mock.patch.object(self.r, "_run", run_and_a_process_is_born):
            self.ports()
        self.ss_out = self.SS2
        again = self.ports()
        self.assertEqual(len(self.ss_runs), 2)
        self.assertIn("pid=1200", " ".join(p["process"] for p in again))

    def test_a_process_that_died_before_it_could_be_looked_at_is_skipped(self):
        self.ports()
        self.pids.add(1300)
        self.fds.pop(1300, None)
        with mock.patch.object(self.r, "_socket_inodes", lambda pid: None):
            self.ports()
        self.assertEqual(len(self.ss_runs), 1)

    def test_a_storm_of_new_processes_asks_ss_instead_of_reading_all_their_descriptors(self):
        self.ports()
        self.scanned.clear()
        self.pids |= set(range(5000, 5000 + self.r.NEW_PIDS_SCAN_MAX + 1))
        self.ports()
        self.assertEqual(len(self.ss_runs), 2)
        self.assertEqual(self.scanned, [])

    def test_exactly_the_limit_of_new_processes_is_still_looked_at_one_by_one(self):
        self.ports()
        self.scanned.clear()
        self.pids |= set(range(5000, 5000 + self.r.NEW_PIDS_SCAN_MAX))
        self.ports()
        self.assertEqual(len(self.ss_runs), 1)
        self.assertEqual(len(self.scanned), self.r.NEW_PIDS_SCAN_MAX)

    def test_with_nothing_listening_no_new_process_can_be_an_owner(self):
        self.sig = frozenset()
        self.ports()
        self.pids |= set(range(5000, 5000 + self.r.NEW_PIDS_SCAN_MAX + 50))
        self.ports()
        self.assertEqual(len(self.ss_runs), 1)

    def test_the_old_rules_still_apply(self):
        self.ports()
        self.now[0] += self.r.PORTS_REFRESH_S + 1
        self.ports()
        self.assertEqual(len(self.ss_runs), 2)           # 5 min
        self.pids.discard(900)
        self.ports()
        self.assertEqual(len(self.ss_runs), 3)           # un dueño que nombra y ya no existe
        self.sig = frozenset({("tcp", "00000000:0051", "7003")})
        self.ports()
        self.assertEqual(len(self.ss_runs), 4)           # un puerto nuevo

    def test_a_listener_held_by_a_new_process_is_found_by_any_of_its_listening_inodes(self):
        self.ports()
        self.pids.add(1200)
        self.fds[1200] = {"7002"}                         # el 22, no el 80
        self.ports()
        self.assertEqual(len(self.ss_runs), 2)

    def test_the_process_list_is_not_read_when_nothing_is_cached(self):
        calls = []
        with mock.patch.object(self.r, "_proc_pids", lambda: calls.append(1) or set(self.pids)):
            self.ports()
        self.assertEqual(len(calls), 1)  # la de antes de preguntar a ss; no una por vuelta

    def test_the_procfs_fallback_stores_nothing(self):
        self.ss_out = ""
        with mock.patch.object(self.r, "_collect_ports_procfs", lambda: []):
            self.assertEqual(self.ports(), [])
        self.assertEqual(self.r._ports_cache, {})


class TheKernelReaders(unittest.TestCase):

    @unittest.skipUnless(sys.platform == "linux", "lee /proc")
    def test_the_process_list_has_this_process(self):
        from arx.modules import recon
        self.assertIn(os.getpid(), recon._proc_pids())

    @unittest.skipUnless(sys.platform == "linux", "lee /proc")
    def test_the_socket_inodes_of_this_process_include_a_socket_it_opens(self):
        from arx.modules import recon
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen()
        inode = str(os.fstat(s.fileno()).st_ino)
        self.assertIn(inode, recon._socket_inodes(os.getpid()))

    def test_a_process_that_does_not_exist_has_no_answer(self):
        from arx.modules import recon
        self.assertIsNone(recon._socket_inodes(2 ** 22 + 77))

    def test_the_readers_parse_the_kernel_format(self):
        from arx.modules import recon
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "4242", "fd"))
        os.symlink("socket:[12345]", os.path.join(d, "4242", "fd", "3"))
        os.symlink("/dev/null", os.path.join(d, "4242", "fd", "4"))
        os.symlink("pipe:[777]", os.path.join(d, "4242", "fd", "5"))
        os.symlink("socket:weird", os.path.join(d, "4242", "fd", "6"))
        os.makedirs(os.path.join(d, "self"))
        open(os.path.join(d, "cpuinfo"), "w").close()
        with mock.patch.object(recon, "PROC_ROOT", d):
            self.assertEqual(recon._socket_inodes(4242), {"12345"})
            self.assertEqual(recon._socket_fds(4242), {"12345": 3})
            self.assertIsNone(recon._socket_inodes(4243))
            self.assertEqual(recon._proc_pids(), {4242})


class OwnersWithoutSs(unittest.TestCase):
    """Sin `ss`, o si esta vez no contesta: los mismos puertos, con sus dueños y escritos igual."""

    ROW = "   0: {} 00000000:0000 {} 00000000:00000000 00:00000000 00000000     0        0 {} 1 0 100 0\n"

    def proc(self, pid, comm, **fds):
        os.makedirs(os.path.join(self.d, str(pid), "fd"))
        with open(os.path.join(self.d, str(pid), "comm"), "w", encoding="utf-8") as f:
            f.write(comm + "\n")
        for n, inode in fds.items():
            os.symlink(f"socket:[{inode}]", os.path.join(self.d, str(pid), "fd", n[1:]))

    def setUp(self):
        from arx.modules import recon
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        texts = {"/proc/net/tcp": "  sl  local_address\n" + self.ROW.format("0100007F:0016", "0A", 111)
                 + self.ROW.format("00000000:0050", "0A", 222) + self.ROW.format("0100007F:1F90", "01", 333),
                 "/proc/net/udp": "  sl  local_address\n" + self.ROW.format("00000000:0035", "07", 444)}
        self.recon = recon

        def read(path, *_a, **_k):
            if str(path).startswith("/proc/net/"):
                if str(path) not in texts:
                    raise FileNotFoundError(str(path))
                return texts[str(path)]
            with open(path, encoding="utf-8", newline="\n") as f:
                return f.read()
        for name, new in (("PROC_ROOT", self.d), ("textread", read), ("_run", lambda *_a, **_k: None),
                          ("_ports_cache", {})):
            p = mock.patch.object(recon, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_the_owners_come_from_the_descriptors(self):
        self.proc(812, "sshd", _3=111, _7=333)
        self.proc(900, "nginx", _6=222)
        self.proc(901, "nginx", _6=222, _9=555)
        self.assertEqual({(p["proto"], p["local"]): p["process"] for p in self.recon._collect_ports()},
                         {("tcp", "127.0.0.1:22"): 'users:(("sshd",pid=812,fd=3))',
                          ("tcp", "*:80"): 'users:(("nginx",pid=900,fd=6),("nginx",pid=901,fd=6))',
                          ("udp", "*:53"): ""})
        self.assertEqual(self.recon._ports_cache, {})

    def test_the_name_is_only_a_name(self):
        self.proc(50, 'a",pid=1,"\x01', _3=111)
        got = next(p["process"] for p in self.recon._collect_ports() if p["local"].endswith(":22"))
        self.assertEqual(got, 'users:(("a??pid?1???",pid=50,fd=3))')

    def test_with_ss_too(self):
        for users, want in (
                ('users:(("sshd",pid=812,fd=3),("systemd",pid=1,fd=50))', None),
                ('users:(("(sd-pam)",pid=812,fd=3))', None),
                ('users:(("a",pid=1,fd=3)",pid=50,fd=7),("b",pid=51,fd=8))',
                 'users:(("a??pid?1?fd?3)",pid=50,fd=7),("b",pid=51,fd=8))')):
            with self.subTest(users), mock.patch.object(
                    self.recon, "_run", lambda *_a, users=users, **_k: f"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* {users}"):
                self.recon._ports_cache.clear()
                self.assertEqual([p["process"] for p in self.recon._collect_ports()], [want or users])


@unittest.skipUnless(sys.platform == "linux" and os.path.exists("/usr/bin/ss") or os.path.exists("/usr/sbin/ss")
                     or os.path.exists("/bin/ss"), "necesita ss en Linux")
class RealInheritedListener(unittest.TestCase):
    """El caso de verdad: un hijo hereda un listener que ya existía, y el dueño original sigue vivo."""

    def test_a_child_that_inherits_the_listener_is_an_owner_right_away(self):
        from arx.modules import recon
        _isolate(self)
        recon._ports_cache.clear()
        self.addCleanup(recon._ports_cache.clear)
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]

        def owners():
            return " ".join(p["process"] for p in recon._collect_ports() or [] if p["local"].endswith(f":{port}"))
        before = owners()
        self.assertIn(f"pid={os.getpid()}", before)
        child = subprocess.Popen(["sleep", "30"], pass_fds=[s.fileno()])
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        after = owners()
        self.assertIn(f"pid={child.pid}", after)
        with mock.patch.object(recon, "_run", lambda *_a, **_k: None):
            recon._ports_cache.clear()
            without = owners()
        for pid in (os.getpid(), child.pid):
            self.assertIn(f"pid={pid},", without)


if __name__ == "__main__":
    unittest.main()
