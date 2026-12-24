"""0.1.2 · revisión L4 (A1): la E/S sobre rutas que puede influir un usuario va por `fusefence.safe_open` y por un
trabajador desechable con plazo (fsworker), nunca en un hilo de Arx.

- Una prueba de código exige que los módulos que leen ficheros elegidos por otros (ai/fingerprint, ai/tools,
  provenance, sandbox, admins, execcaps) no llamen al sistema de ficheros directamente fuera de una lista cerrada de
  funciones que solo leen /proc o la configuración del sistema (cada una con su porqué).
- safe_open resuelve tramo a tramo: un enlace simbólico o un enlace mágico de /proc hacia un FUSE que no es de fiar no
  se cruza (con el montaje sustituido; el lab lo hace con un FUSE de verdad).
- El trabajador que no contesta se tira, el montaje en el que dijo que entraba (por su mnt_id) se marca,
  se dice en el acto y los demás hilos no esperan detrás.
"""
import ast
import json
import os
import shutil
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import fsworker, fusefence  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
RAW = {"open", "io.open", "os.open", "os.stat", "os.lstat", "os.listdir", "os.scandir", "os.walk", "os.access",
       "os.readlink", "os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.getsize",
       "os.path.getmtime", "os.path.realpath", "glob.glob", "shutil.copy", "shutil.copy2", "shutil.copyfile",
       "pathlib.Path", "os.getxattr", "os.listxattr", "os.path.lexists", "os.statvfs",   # ronda 2 (N8)
       "arx.modules.statsig.settling_at"}   # hace el os.stat de la ruta que recibe: cuenta como lectura directa
GUARDED = ("ai/fingerprint.py", "ai/tools.py", "modules/provenance.py", "modules/sandbox.py", "modules/admins.py",
           "modules/execcaps.py")
# (módulo, función) → por qué puede leer directamente: /proc del proceso (sin enlaces mágicos que se sigan) o ficheros
# del sistema que solo escribe root. Cualquier otra llamada directa hace fallar la prueba.
ALLOWED = {
    ("ai/tools.py", "_proc_read"): "/proc/<pid>/{stat,cgroup,cmdline}",
    ("ai/tools.py", "_exe"): "readlink de /proc/<pid>/exe (no sigue el enlace)",
    ("ai/tools.py", "process"): "stat de /proc/<pid> (procfs)",
    ("ai/tools.py", "process_tree"): "listdir de /proc",
    ("ai/tools.py", "_cgroup_of"): "/proc/<pid>/cgroup",
    ("modules/provenance.py", "_apt_generation_now"): "listas de apt y dpkg (root)",
    ("modules/provenance.py", "available"): "/var/lib/dpkg/info (root)",
    ("modules/provenance.py", "_md5sums_files"): "/var/lib/dpkg/info (root)",
    ("modules/provenance.py", "verify_package_why"): "md5sums de dpkg (root)",
    ("modules/provenance.py", "expected_digests"): "md5sums de dpkg (root); el fichero, quien pregunta (por fsworker)",
    ("modules/provenance.py", "_trusted_yes_urls"): "/etc/apt (root)",
    ("modules/provenance.py", "unit_of"): "/proc/<pid>/cgroup",
    ("modules/provenance.py", "system_root"): "/proc/1/cgroup",
    ("modules/provenance.py", "_risky_dropins"): "drop-ins de systemd (root)",
    ("modules/provenance.py", "_exe"): "readlink de /proc/<pid>/exe (no sigue el enlace)",
    ("modules/provenance.py", "_argv"): "/proc/<pid>/cmdline",
    ("modules/provenance.py", "_script"): "readlink de /proc/<pid>/cwd (no sigue el enlace); el guion va por fsworker",
    ("modules/provenance.py", "_user_of"): "stat de /proc/<pid> (procfs)",
    ("modules/provenance.py", "_ppid"): "/proc/<pid>/stat",
    ("modules/provenance.py", "_login_user"): "/proc/<pid>/loginuid",
    ("modules/provenance.py", "_seal_generation"): "stat de pkgseal.json, en el estado de Arx (root; L3-1)",
    ("modules/admins.py", "_stat_sig"): "sudoers, doas.conf, PAM (root)",
    ("modules/admins.py", "signature"): "sudoers.d (root)",
    ("modules/admins.py", "pam_wheel_groups"): "/etc/pam.d (root)",
    ("modules/admins.py", "_doas_rules"): "doas.conf (root)",
    ("modules/admins.py", "_includes"): "lo que sudoers incluye (@include, #includedir: root)",
    ("modules/admins.py", "network_sources"): "/etc/nsswitch.conf (root)",
    ("modules/execcaps.py", "_man_text"): "páginas de manual del sistema (root)",
    ("modules/execcaps.py", "systemd_version"): "bibliotecas de systemd (root)",
}


def _name(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        b = _name(n.value)
        return b and f"{b}.{n.attr}"
    return None


def raw_calls(rel: str) -> list[tuple[str, int, str]]:
    with open(os.path.join(SRC, rel), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    out, alias = [], {}
    for n in ast.walk(tree):   # `import glob as _glob`, `from os import stat`, `from os import path as p`…
        if isinstance(n, ast.Import):
            alias.update({a.asname: a.name for a in n.names if a.asname})
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            alias.update({a.asname or a.name: f"{n.module}.{a.name}" for a in n.names})

    def norm(name):
        if not name:
            return name
        head, _, rest = name.partition(".")
        head = alias.get(head, head)
        return f"{head}.{rest}" if rest else head

    def visit(node, fn):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(ch, ch.name if not fn else fn)
                continue
            if isinstance(ch, ast.Call) and norm(_name(ch.func)) in RAW:
                out.append((fn, ch.lineno, norm(_name(ch.func))))
            visit(ch, fn)
    visit(tree, "")
    return out


FOLLOW = {"open", "io.open", "os.open", "os.stat", "os.listdir", "os.scandir", "os.walk", "os.path.exists",
          "os.path.isfile", "os.path.isdir", "os.path.getsize", "os.path.getmtime", "os.access", "os.statvfs",
          "os.getxattr", "os.listxattr", "os.path.realpath", "shutil.copyfile", "shutil.copy2", "os.chdir"}


def _text(node) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp):
        return _text(node.left) + _text(node.right)
    return "{}"


class NoMagicLinkIsFollowedInArx(unittest.TestCase):
    def test_no_module_follows_another_process_root_cwd_exe_or_fd_in_its_own_threads(self):
        """Revisión L4 ronda 2 (N8): en TODO el código, seguir /proc/<pid>/root, cwd, exe o fd/N (stat, open, realpath,
        isdir…) entra en el sistema de ficheros de otro proceso (quizá su FUSE): va por fsworker o fusefence.safe_*.
        readlink y lstat no siguen el enlace y valen."""
        import re
        bad = []
        for base, _d, files in os.walk(SRC):
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(base, name)
                with open(path, encoding="utf-8") as f:
                    tree = ast.parse(f.read())
                for n in ast.walk(tree):
                    if isinstance(n, ast.Call) and _name(n.func) in FOLLOW and n.args \
                            and re.search(r"/proc/\{\}/(?:root|cwd|exe|fd/)", _text(n.args[0])):
                        bad.append(f"{os.path.relpath(path, SRC)}:{n.lineno} {_name(n.func)}")
        self.assertEqual(bad, [])


class OnlyThroughTheWorkerTests(unittest.TestCase):
    def test_no_direct_filesystem_call_outside_the_closed_list(self):
        bad = [f"{rel}:{line} {fn or '<módulo>'} → {call}" for rel in GUARDED for fn, line, call in raw_calls(rel)
               if (rel, fn) not in ALLOWED]
        self.assertEqual(bad, [], "lee directamente una ruta que puede elegir otro: usa fsworker/fusefence.safe_open")

    def test_the_closed_list_has_no_dead_entries(self):
        live = {(rel, fn) for rel in GUARDED for fn, _l, _c in raw_calls(rel)}
        self.assertEqual(sorted(set(ALLOWED) - live), [], "quita de ALLOWED lo que ya no lee directamente")

    def test_allowed_functions_only_take_proc_or_system_paths(self):
        """Las funciones de la lista no reciben rutas libres: sus llamadas directas llevan una ruta fija, de /proc o de
        una constante del módulo (nunca un parámetro que venga de fuera tal cual)."""
        for rel in ("ai/tools.py", "modules/provenance.py"):
            with open(os.path.join(SRC, rel), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and (rel, n.name) in ALLOWED):
                params = {a.arg for a in fn.args.args} - {"pid", "leaf", "limit", "pkg"}
                for call in (c for c in ast.walk(fn) if isinstance(c, ast.Call) and _name(c.func) in RAW and c.args):
                    used = {n.id for n in ast.walk(call.args[0]) if isinstance(n, ast.Name)}
                    self.assertFalse(used & params, f"{rel}:{call.lineno} {fn.name} abre un parámetro libre")

    def test_the_worker_opens_only_through_safe_open(self):
        calls = [c for _fn, _l, c in raw_calls("modules/fsworker.py") if c in ("open", "os.open", "os.stat", "os.lstat")]
        self.assertEqual(calls, [])


@unittest.skipUnless(getattr(os, "O_PATH", 0) and os.path.exists("/proc/self/fdinfo"), "Linux (O_PATH, fdinfo)")
class SafeOpenTests(unittest.TestCase):
    """El montaje «que no es de fiar» se sustituye: cualquier descriptor cuya ruta real cae bajo `fuse`."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.fuse = os.path.join(self.tmp, "fuse")
        os.makedirs(os.path.join(self.fuse, "d"))
        with open(os.path.join(self.fuse, "d", "payload"), "w") as f:
            f.write("x")
        with open(os.path.join(self.tmp, "ok"), "w") as f:
            f.write("ok")
        self.touched = []

        def risky(fd, pid=None):
            real = os.readlink(f"/proc/self/fd/{fd}")
            self.touched.append(real)
            return real == self.fuse or real.startswith(self.fuse + "/")
        p = mock.patch.object(fusefence, "fd_risky", side_effect=risky)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_plain_file_opens(self):
        fd = fusefence.safe_open(os.path.join(self.tmp, "ok"))
        self.assertIsNotNone(fd)
        self.assertEqual(os.read(fd, 9), b"ok")
        os.close(fd)

    def test_symlink_into_the_mount_is_not_crossed(self):
        lnk = os.path.join(self.tmp, "evil")
        os.symlink(os.path.join(self.fuse, "d", "payload"), lnk)
        self.assertIsNone(fusefence.safe_open(lnk))
        self.assertIsNone(fusefence.safe_stat(lnk))
        # nunca se buscó un nombre DENTRO del montaje: se paró en su raíz
        self.assertFalse(any(t.startswith(self.fuse + "/") for t in self.touched), self.touched)

    def test_relative_symlink_and_dotdot(self):
        os.symlink("../fuse/d", os.path.join(self.tmp, "sub-link"))
        os.makedirs(os.path.join(self.tmp, "a"))
        self.assertIsNone(fusefence.safe_open(os.path.join(self.tmp, "a", "..", "sub-link", "payload")))

    def test_magic_link_into_the_mount_is_not_reopened(self):
        pfd = os.open(os.path.join(self.fuse, "d", "payload"), os.O_PATH)
        try:
            self.assertIsNone(fusefence.safe_open(f"/proc/self/fd/{pfd}"))
            self.assertIsNone(fusefence.safe_open(f"/proc/{os.getpid()}/fd/{pfd}"))
        finally:
            os.close(pfd)

    def test_as_another_process_sees_it(self):
        """Desde la raíz de ese proceso, y con sus montajes: cada descriptor se mira con los suyos."""
        me, asked, real = os.getpid(), [], fusefence.fd_risky.side_effect
        fusefence.fd_risky.side_effect = lambda fd, pid=None: asked.append(pid) or real(fd, pid)
        ok = os.path.join(self.tmp, "ok")
        os.symlink(ok, os.path.join(self.tmp, "abs"))
        for path in (ok, os.path.join(self.tmp, "abs")):
            self.assertEqual(fusefence.safe_stat(path, seen_by=me).st_ino, os.stat(ok).st_ino)
        self.assertEqual(set(asked), {me})
        self.assertIsNone(fusefence.safe_stat(os.path.join(self.fuse, "d", "payload"), seen_by=me))
        self.assertIsNone(fusefence.safe_stat(ok, seen_by=1 << 22))            # no existe ese proceso

    def test_symlink_loop_and_no_follow(self):
        a, b = os.path.join(self.tmp, "la"), os.path.join(self.tmp, "lb")
        os.symlink(b, a)
        os.symlink(a, b)
        self.assertIsNone(fusefence.safe_open(a))
        os.symlink(os.path.join(self.tmp, "ok"), os.path.join(self.tmp, "lok"))
        self.assertIsNone(fusefence.safe_open(os.path.join(self.tmp, "lok"), follow=False))
        fd = fusefence.safe_open(os.path.join(self.tmp, "lok"))
        self.assertIsNotNone(fd)
        os.close(fd)

    def test_devices_are_never_opened_for_reading(self):
        self.assertIsNone(fusefence.safe_open("/dev/null"))

    def test_callers_through_the_worker_answer_unknown(self):
        from arx.modules import admins, sandbox
        lnk = os.path.join(self.tmp, "evil")
        os.symlink(os.path.join(self.fuse, "d", "payload"), lnk)
        with mock.patch.object(fsworker, "INPROC", True):
            self.assertIsNone(fsworker.stat(lnk))
            self.assertIsNone(fsworker.file_hash(lnk))
            self.assertEqual(sandbox.analyze(lnk).get("verdict"), "unknown")
            self.assertTrue(admins._others_can_write(lnk))   # no se puede probar que no: cuenta como reescribible


FAKE = textwrap.dedent("""
    import json, sys, time
    out = sys.stdout.buffer
    for line in sys.stdin.buffer:
        req = json.loads(line)
        out.write(b"A " + req["path"].encode() + b"\\n")
        local = "local" in req["path"]
        out.write(b"M " + json.dumps({"id": 778 if local else 777, "dev": 4242, "point": "/srv/rootfuse",
                                      "fstype": "ext4" if local else "fuse.x"}).encode() + b"\\n")
        out.flush()
        if "beat" in req["path"]:   # lento pero vivo: latidos durante 1,6 s y después contesta
            for _ in range(8):
                time.sleep(0.2)
                out.write(b"H \\n")
                out.flush()
        elif "hang" in req["path"]:
            time.sleep(3600)
        if req.get("hung"):
            req["path"] = req["path"] + "|hung=" + json.dumps(req["hung"])
        body = json.dumps({"meta": {"ok": req["path"]}, "len": 0}).encode()
        out.write(b"R " + len(body).to_bytes(4, "big") + body)
        out.flush()
""")


class WorkerDeadlineTests(unittest.TestCase):
    def setUp(self):
        import subprocess
        self.spawned = []

        def spawn():
            p = subprocess.Popen([sys.executable, "-c", FAKE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 bufsize=0)
            self.spawned.append(p)
            return p
        self.noted = []
        for p in (mock.patch.object(fsworker, "_spawn", side_effect=spawn),
                  mock.patch.object(fsworker, "_idle", []),
                  mock.patch.object(sys, "platform", "linux"),
                  mock.patch.object(fusefence, "mount_by_id",
                                    side_effect=lambda i: {"id": i, "dev": 4242, "point": "/srv/rootfuse",
                                                           "fstype": "fuse.x" if i == 777 else "ext4", "opts": "",
                                                           "super": "user_id=0"} if i in (777, 778) else None),
                  mock.patch.object(fusefence, "risky", side_effect=lambda p: {"point": "/hung"}
                                    if str(p).startswith("/hung/") else None),
                  mock.patch.object(fusefence, "note_hung", side_effect=lambda pt, **kw: self.noted.append((pt, kw))),
                  mock.patch.object(fsworker, "_note", side_effect=lambda at, m: self.noted.append(("note", at)))):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        for p in self.spawned:
            if p.poll() is None:
                p.kill()
            p.wait(5)
            for f in (p.stdin, p.stdout):
                try:
                    f.close()
                except (OSError, ValueError):
                    pass

    def test_an_answer_reuses_the_worker(self):
        self.assertEqual(fsworker.call({"op": "stat", "path": "/a"}), ({"ok": "/a"}, b""))
        self.assertEqual(fsworker.call({"op": "stat", "path": "/b"}), ({"ok": "/b"}, b""))
        self.assertEqual(len(self.spawned), 1)

    def test_a_silent_worker_is_discarded_and_its_mount_is_fenced_by_mnt_id(self):
        t0 = time.monotonic()
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/home/u/link-to/hang"}, deadline_s=0.5))
        self.assertLess(time.monotonic() - t0, 3)
        # el montaje es el que dijo el trabajador (por su mnt_id), no el del texto de la ruta (/home)
        self.assertEqual(self.noted[0], ("/srv/rootfuse", {"dev": 4242}))
        self.assertEqual(self.noted[1], ("note", "/home/u/link-to/hang"))
        self.spawned[0].wait(5)   # se mató
        self.assertEqual(fsworker.call({"op": "stat", "path": "/c"}), ({"ok": "/c"}, b""))
        self.assertEqual(len(self.spawned), 2)

    def test_n1_slow_but_alive_is_not_hung(self):
        """Revisión ronda 2 (N1): los latidos renuevan el plazo; solo se tira lo que deja de darlos."""
        t0 = time.monotonic()
        meta, _ = fsworker.call({"op": "hash", "path": "/data/beat"}, deadline_s=0.5)
        self.assertTrue(meta["ok"].startswith("/data/beat"))
        self.assertGreater(time.monotonic() - t0, 1.2)
        self.assertEqual(self.noted, [])

    def test_n1_a_local_filesystem_is_never_marked(self):
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/tmp/local-hang"}, deadline_s=0.5))
        self.assertEqual(self.noted, [], "un disco local (o un disperso enorme en /tmp) nunca deja /tmp fuera")

    def test_n7_nothing_is_sent_to_a_hung_mount_and_the_worker_knows_the_hung_ones(self):
        self.assertIsNone(fsworker.call({"op": "stat", "path": "/hung/x"}))
        self.assertEqual(self.spawned, [], "ni se lanzó un trabajador")
        with mock.patch.object(fusefence, "hung_list", return_value=[["/srv/nfs", 77, 10.0]]):
            meta, _ = fsworker.call({"op": "stat", "path": "/data/x"})
        self.assertIn('"/srv/nfs"', meta["ok"])

    def test_other_threads_do_not_wait_behind_a_silent_worker(self):
        hung = threading.Thread(target=lambda: fsworker.call({"op": "stat", "path": "/hang"}, deadline_s=3))
        hung.start()
        time.sleep(0.3)
        t0 = time.monotonic()
        self.assertEqual(fsworker.call({"op": "stat", "path": "/d"}), ({"ok": "/d"}, b""))
        self.assertLess(time.monotonic() - t0, 1.5)
        hung.join(5)


class WorkerProtocolTests(unittest.TestCase):
    """El trabajador de verdad (otro proceso), sobre un fichero normal."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.f = os.path.join(self.tmp, "f")
        with open(self.f, "wb") as f:
            f.write(b"\x7fELF" + b"a" * 5000 + b"END")
        env = mock.patch.dict(os.environ, {"ARX_FSWORKER": "1"})
        env.start()
        self.addCleanup(env.stop)
        idle = mock.patch.object(fsworker, "_idle", [])
        idle.start()
        self.addCleanup(idle.stop)

    def tearDown(self):
        for p in fsworker._idle:
            p.kill()
            p.wait(5)
            p.stdin.close()
            p.stdout.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_stat_hash_sample_read(self):
        import hashlib
        st = fsworker.stat(self.f)
        self.assertEqual(st["size"], 5007)
        with open(self.f, "rb") as f:
            data = f.read()
        self.assertEqual(fsworker.file_hash(self.f)["hex"], hashlib.sha256(data).hexdigest())
        self.assertTrue(fsworker.file_hash(self.f, limit=10)["too_big"])
        meta, raw = fsworker.sample(self.f, 4, 3)
        self.assertEqual(raw, b"\x7fELFEND")
        self.assertEqual(meta["sha256"], hashlib.sha256(data).hexdigest())
        meta, raw = fsworker.read(self.f, 4)
        self.assertEqual(raw, b"\x7fELF")
        self.assertIsNone(fsworker.stat(self.f + ".nope"))
        big = os.path.join(self.tmp, "sparse")   # revisión ronda 2 (N1): 200 GiB dispersos, al momento y sin huella
        with open(big, "wb") as fh:
            fh.write(b"\x7fELF" + b"\0" * 60)
            fh.truncate(200 << 30)
            fh.seek((200 << 30) - 3)
            fh.write(b"END")
        t0 = time.monotonic()
        meta, raw = fsworker.sample(big, 64, 3)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertIsNone(meta["sha256"])
        self.assertEqual(meta["size"], 200 << 30)
        self.assertTrue(raw.endswith(b"END"))
        self.assertTrue(fsworker.file_hash(big)["too_big"])
        chain = fsworker.chain(self.f)
        self.assertIn("/", [e[0] for e in chain])
        self.assertIn(os.path.realpath(self.tmp), [e[0] for e in chain])   # también la ruta real
        self.assertEqual(json.loads(json.dumps(chain))[0][1]["size"], 5007)


if __name__ == "__main__":
    unittest.main()
