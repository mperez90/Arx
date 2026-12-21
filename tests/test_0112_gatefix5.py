"""Revisión 0.1.2 · gatefix5: el gate escribe en /run/arx y su E/S con plazo va en un hilo.

- La unidad del gate tiene ProtectSystem=strict, que deja /run de solo lectura. Antes, ProtectKernelTunables= y
  ProtectControlGroups= lo dejaban de escritura de rebote (medido, systemd 257); al quitarlos (L1, para clavar en
  bpffs), el socket de la autoprotección (/run/arx/gate.sock) ya no se podía crear: ni `arx protect unlock|off`, ni lo
  que el guardián le cuenta al gate (quién administra, ZFS), ni el estado del núcleo en `arx protect`; y con la
  protección puesta, el guardián no se dejaba parar ni con tu cuenta. RuntimeDirectory=arx (conservado) lo devuelve.
- El gate no crea procesos (seccomp): fsworker, la E/S con plazo sobre rutas que puede influir otro, es allí un hilo
  con el mismo plazo, los mismos latidos y el montaje que no contesta fuera para Arx; ese hilo no entra en ningún FUSE
  y como mucho MAX_STUCK esperan a la vez.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-gatefix5-")
__import__("atexit").register(shutil.rmtree, _TMP, True)
# El estado y la configuración de este módulo, solo mientras corren sus pruebas (setUpModule y tearDownModule): unittest importa todos
# los módulos antes de correr ninguno, y lo puesto aquí al importar se quedaba para las pruebas de los demás
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

from arx.modules import fsworker, fusefence, gate  # noqa: E402


def _service(text: str) -> list[str]:
    return text.split("[Service]", 1)[1].split("[Install]", 1)[0].splitlines()


class TheGateUnitWritesRunArx(unittest.TestCase):
    def test_runtime_directory_is_declared_and_kept(self):
        lines = _service(gate.unit_text("/usr/bin/arx"))
        for want in ("RuntimeDirectory=arx", "RuntimeDirectoryMode=0700", "RuntimeDirectoryPreserve=yes"):
            self.assertIn(want, lines)
        self.assertIn("ProtectSystem=strict", lines)   # sigue todo lo demás de solo lectura

    def test_the_socket_lives_where_the_unit_lets_it_write(self):
        from arx.modules import selfprotect
        self.assertEqual(os.path.dirname(selfprotect.SOCK), "/run/arx")
        self.assertEqual(selfprotect.SOCK_DIR, "/run/arx")


PROBE = """
import json, os, socket, sys
out = {}
name = "/run/arx/.gatefix5-probe-%d.sock" % os.getpid()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.bind(name)
    out["bind"] = True
    os.unlink(name)
except OSError as e:
    out["bind"] = repr(e)
out["mode"] = oct(os.stat("/run/arx").st_mode & 0o777)
out["run_ro"] = bool(os.statvfs("/run").f_flag & os.ST_RDONLY)
out["etc_ro"] = bool(os.statvfs("/etc").f_flag & os.ST_RDONLY)
print(json.dumps(out))
"""


@unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0
                     and shutil.which("systemd-run") and os.path.isdir("/run/systemd/system"),
                     "root en Linux con systemd")
class TheRealUnitSandbox(unittest.TestCase):
    def test_the_gate_sandbox_can_bind_its_socket_and_keeps_the_rest_read_only(self):
        """Con las directivas de [Service] de la unidad real (como servicio transitorio): /run/arx es de escritura, el
        resto de /run y /etc no; y al acabar /run/arx sigue ahí (lo comparte el guardián)."""
        import json
        keep = ("ProtectSystem", "ReadOnlyPaths", "InaccessiblePaths", "ReadWritePaths", "ProtectHome",
                "NoNewPrivileges", "ProtectKernelModules", "ProtectKernelLogs", "ProtectClock", "ProtectHostname",
                "RuntimeDirectory", "RuntimeDirectoryMode", "RuntimeDirectoryPreserve", "RestrictAddressFamilies")
        props = []
        for line in _service(gate.unit_text("/bin/true")):
            k, _, v = line.partition("=")
            if k in keep:
                props += ["-p", f"{k}={v}"]
        os.makedirs("/var/lib/arx", exist_ok=True)
        r = subprocess.run(["systemd-run", "--wait", "--pipe", "-q", *props, sys.executable, "-I", "-c", PROBE],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertIs(got["bind"], True, got)
        self.assertEqual(got["mode"], "0o700")
        self.assertTrue(got["run_ro"] and got["etc_ro"], got)
        self.assertTrue(os.path.isdir("/run/arx"))


CHILD = """
import os, sys, threading
sys.path.insert(0, %r)
os.environ["ARX_LANG"] = "en"
os.environ["ARX_FSWORKER"] = "1"   # también fuera de Linux, por el camino del trabajador
from arx.modules import fsworker, gate
gate._forbid_processes()
assert fsworker.NO_PROCESSES
path = sys.argv[1]
st = fsworker.stat(path)
h = fsworker.file_hash(path, "md5")
print("STAT", bool(st) and st["size"] == 5)
print("HASH", (h or {}).get("hex") == "1f3870be274f6c49b3e31a0c6728957f")
print("REFUSED", sorted(gate._refused_where))
print("THREADS", sorted({t.name for t in threading.enumerate()}))
"""


class InTheGateTheWorkerIsAThread(unittest.TestCase):
    def test_no_process_is_attempted_and_the_answer_comes(self):
        """En otro intérprete (la red de seguridad cambia subprocess y os para todo el proceso)."""
        path = os.path.join(_TMP, "five")
        with open(path, "wb") as f:
            f.write(b"apple")
        r = subprocess.run([sys.executable, "-c", CHILD % SRC, path], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = dict(line.split(" ", 1) for line in r.stdout.splitlines() if " " in line)
        self.assertEqual(out.get("STAT"), "True", r.stdout)
        self.assertEqual(out.get("HASH"), "True", r.stdout)
        self.assertEqual(out.get("REFUSED"), "[]", r.stdout + r.stderr)
        self.assertNotIn("never runs processes", r.stdout)


class ThreadModeDeadlines(unittest.TestCase):
    """El modo hilo, con un `_do` de mentira: contesta, se cuelga (y dice en qué montaje) o va lento dando latidos."""

    def setUp(self):
        self.release = threading.Event()
        self.addCleanup(self.release.set)   # los hilos colgados de la prueba acaban al terminar
        self.noted, self.calls = [], []

        def fake_do(req):
            path = req["path"]
            self.calls.append(path)
            fusefence._step(-1)            # «voy a entrar en este montaje» (el de mount_of_fd de abajo)
            if "hang" in path:
                self.release.wait(30)
            elif "beat" in path:
                for _ in range(8):
                    time.sleep(0.2)
                    fsworker._beat()
            return {"ok": path}, b""

        for p in (mock.patch.object(fsworker, "NO_PROCESSES", True),
                  mock.patch.object(fsworker, "_stuck", []),
                  mock.patch.object(fsworker, "_spawn", side_effect=AssertionError("un proceso en modo hilo")),
                  mock.patch.object(fsworker, "_do", side_effect=fake_do),
                  mock.patch.object(sys, "platform", "linux"),
                  mock.patch.object(fusefence, "mount_of_fd",
                                    side_effect=lambda fd, pid=None: {"id": 777, "dev": 4242, "point": "/srv/nfs",
                                                                      "fstype": "nfs4", "source": "srv:/x"}),
                  mock.patch.object(fusefence, "mount_by_id",
                                    side_effect=lambda i: {"id": i, "dev": 4242, "point": "/srv/nfs",
                                                           "fstype": "nfs4", "opts": ""} if i == 777 else None),
                  mock.patch.object(fusefence, "risky", return_value=None),
                  mock.patch.object(fusefence, "note_hung", side_effect=lambda pt, **kw: self.noted.append((pt, kw))),
                  mock.patch.object(fsworker, "_note", side_effect=lambda at, m: self.noted.append(("note", at)))):
            p.start()
            self.addCleanup(p.stop)

    def test_an_answer(self):
        self.assertEqual(fsworker.call({"op": "stat", "path": "/a"}), ({"ok": "/a"}, b""))
        self.assertEqual(fsworker._stuck, [])

    def test_a_silent_thread_is_left_behind_and_its_mount_is_fenced(self):
        t0 = time.monotonic()
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/srv/nfs/hang"}, deadline_s=0.5))
        self.assertLess(time.monotonic() - t0, 2.5)
        self.assertEqual(self.noted[0], ("/srv/nfs", {"dev": 4242}))   # el montaje que dijo el hilo
        self.assertEqual(self.noted[1], ("note", "/srv/nfs/hang"))
        self.assertEqual(len(fsworker._stuck), 1)
        self.assertEqual(fsworker.call({"op": "stat", "path": "/b"}), ({"ok": "/b"}, b""))

    def test_slow_but_alive_is_not_hung(self):
        t0 = time.monotonic()
        meta, _ = fsworker.call({"op": "hash", "path": "/data/beat"}, deadline_s=0.5)
        self.assertEqual(meta, {"ok": "/data/beat"})
        self.assertGreater(time.monotonic() - t0, 1.2)
        self.assertEqual(self.noted, [])

    def test_with_max_stuck_threads_alive_nothing_more_is_tried(self):
        for i in range(fsworker.MAX_STUCK):
            self.assertIsNone(fsworker.call({"op": "stat", "path": f"/srv/nfs/hang{i}"}, deadline_s=0.3))
        n = len(self.calls)
        t0 = time.monotonic()
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/c"}))
        self.assertLess(time.monotonic() - t0, 0.2)
        self.assertEqual(len(self.calls), n, "ni se intentó")
        self.release.set()                               # los colgados vuelven: se puede otra vez
        for t in list(fsworker._stuck):
            t.join(5)
        self.assertEqual(fsworker.call({"op": "stat", "path": "/c"}), ({"ok": "/c"}, b""))

    def test_other_threads_do_not_wait_behind_a_silent_one(self):
        hung = threading.Thread(target=lambda: fsworker.call({"op": "stat", "path": "/srv/nfs/hang"}, deadline_s=3))
        hung.start()
        time.sleep(0.3)
        t0 = time.monotonic()
        self.assertEqual(fsworker.call({"op": "stat", "path": "/d"}), ({"ok": "/d"}, b""))
        self.assertLess(time.monotonic() - t0, 1.0)
        self.release.set()
        hung.join(5)


class TheWorkerThreadNeverEntersAFuse(unittest.TestCase):
    def test_a_root_fuse_is_trusted_by_arx_threads_but_not_by_the_worker_thread(self):
        root_fuse = {"id": 9, "dev": 77, "point": "/mnt/sshfs", "fstype": "fuse.sshfs",
                     "opts": ("rw", "user_id=0", "allow_other")}
        seen = {}

        def probe(key, no_fuse):
            if no_fuse:
                fusefence.worker_thread()
            seen[key] = fusefence.fd_risky(3)

        with mock.patch.object(fusefence, "mount_of_fd", return_value=root_fuse):
            for key, flag in (("arx", False), ("worker", True)):
                t = threading.Thread(target=probe, args=(key, flag))
                t.start()
                t.join(5)
            seen["main"] = fusefence.fd_risky(3)   # el flag es del hilo, no del proceso
        self.assertEqual(seen, {"arx": False, "worker": True, "main": False})

    def test_a_network_filesystem_is_still_read_by_the_worker_thread(self):
        nfs = {"id": 9, "dev": 77, "point": "/srv/nfs", "fstype": "nfs4", "opts": ("rw",)}
        got = []

        def probe():
            fusefence.worker_thread()
            got.append(fusefence.fd_risky(3))
        with mock.patch.object(fusefence, "mount_of_fd", return_value=nfs):
            t = threading.Thread(target=probe)
            t.start()
            t.join(5)
        self.assertEqual(got, [False])


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


if __name__ == "__main__":
    unittest.main()
