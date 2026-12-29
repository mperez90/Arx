"""Lo que el núcleo apunta en cada exec (0.1.2), en un núcleo de verdad y como root: qué guion corre cada proceso
(execscript), quién abre un fichero vigilado, con su guion (readerlog), y con qué argumentos arrancó cada Python (piprun).

El verificador carga cada programa; nada simulado. Se salta sin root y fuera de Linux. Lo de los guiones pide además `bpf` en
`lsm=`.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

os.environ["ARX_LANG"] = "es"
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")]

from arx.modules import bpflsm, execscript, hookmode, piprun, readerlog  # noqa: E402

PYTHON = "/usr/bin/python3"


def _ready(lsm: bool = False) -> bool:
    if not sys.platform.startswith("linux") or os.geteuid() != 0 or not os.path.exists(bpflsm.BTF_PATH):
        return False
    return not lsm or hookmode.decides()


@unittest.skipUnless(_ready() and os.path.exists(PYTHON), "necesita root, Linux con BTF y python3 del sistema")
class TheArgumentsOfAPython(unittest.TestCase):
    def setUp(self):
        piprun.reset()
        self.addCleanup(piprun.reset)
        self.assertTrue(piprun.start(), piprun.blind())
        self.exe = os.path.realpath(PYTHON)

    def given(self, argv, **kw):
        p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
        p.wait(60)
        got = piprun._given(p.pid, self.exe)
        return got and got[1]

    def test_what_it_was_given(self):
        began = time.time()
        p = subprocess.Popen([PYTHON, "-m", "pip", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p.wait(60)
        at, args = piprun._given(p.pid, self.exe)
        self.assertEqual(args, ["-m", "pip", "--version"])
        self.assertTrue(began - 1 <= at <= time.time() + 1, at - began)
        self.assertEqual(self.given([PYTHON, "-c", "pass"], env={}), ["-c", "pass"], "sin nada detrás en la pila")
        self.assertEqual(self.given([PYTHON, "-c", "pass", "x" * 5000]), ["-c", "pass"])
        self.assertIsNone(self.given(["/bin/sh", "-c", "exit 0"]))

    def test_the_last_exec_of_a_process(self):
        self.assertEqual(self.given(["/bin/sh", "-c", f"exec {PYTHON} -m http.server --help"]), ["-m", "http.server", "--help"])

    def test_an_installer_is_noted(self):
        p = subprocess.Popen([PYTHON, "-m", "pip", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        piprun.note(p.pid, self.exe)
        p.wait(60)
        piprun.on_exec(p.pid)
        self.assertEqual([r[1] for r in piprun.runs()], [self.exe])


@unittest.skipUnless(_ready(lsm=True), "necesita root, Linux con BTF y el LSM bpf activo")
class TheScriptOfAProcess(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(dir="/var/tmp"))
        self.addCleanup(shutil.rmtree, self.root, True)
        with open(bpflsm.BTF_PATH, "rb") as f:
            off = execscript.offsets(bpflsm.BTF(f.read()))
        self.assertIsNotNone(off)
        self.scripts = execscript.Scripts(off, None)
        self.addCleanup(self.scripts.close)

    def put(self, name, text):
        path = f"{self.root}/{name}"
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.chmod(path, 0o755)
        return path

    def of(self, pid):
        try:
            raw = bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, self.scripts.map_fds["scripts"], struct.pack("<I", pid),
                               b"\0" * execscript.VALUE)
        except OSError:
            return None
        got = execscript.told(raw[8:])
        return got and (self.scripts.name(got), got["flags"])

    def running(self, argv, **kw):
        """(el suyo, el del primer hijo que tenga, el suyo cuando ya acabó)."""
        p, kids = subprocess.Popen(argv, **kw), []
        try:
            time.sleep(0.5)
            got = self.of(p.pid)
            with open(f"/proc/{p.pid}/task/{p.pid}/children", encoding="ascii", newline="\n") as f:
                kids = f.read().split()
            kid = self.of(int(kids[0])) if kids else None
        finally:
            for pid in [*map(int, kids), p.pid]:
                os.kill(pid, 15)
            p.wait(30)
        time.sleep(0.2)
        return got, kid, self.of(p.pid)

    def test_which_one_it_is(self):
        sh = self.put("uno.sh", "#!/bin/sh\nsleep 20\n:\n")
        env = self.put("dos.py", "#!/usr/bin/env python3\nimport time\ntime.sleep(20)\n")
        two = self.put("tres", f"#!{sh}\n")
        for name, argv, kw, want in (
                ("su ruta", [sh], {}, (sh, 0)), ("con env", [env], {}, (env, execscript.VIA)),
                ("con otro nombre en argv", ["otra-cosa", "-x"], {"executable": sh}, (sh, 0)),
                ("su intérprete es otro guion", [two], {}, (two, execscript.CHAIN)),
                ("a mano con su intérprete", ["/bin/sh", sh], {}, None), ("un programa", ["sleep", "20"], {}, None)):
            with self.subTest(name):
                got, kid, after = self.running(argv, **kw)
                self.assertEqual((got, after), (want, None))
                if argv[0] == sh:
                    self.assertEqual(kid, (sh, execscript.VIA), "lo que lanza")
        self.assertEqual(self.scripts.lost(), 0)

    def test_who_opens_a_file(self):
        protect = bpflsm.map_create(4, 4, 64, b"arx_t_protect")
        self.addCleanup(os.close, protect)
        log = readerlog.ReaderLog(protect, scripts=self.scripts)
        self.addCleanup(log.close)
        kept = self.put("guardado", "x\n")
        fd = os.open(kept, os.O_RDONLY)
        try:
            st = os.fstat(fd)
            log.watch({(bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino): 1})
        finally:
            os.close(fd)
        log.attach("x")
        self.addCleanup(log.watch, {})
        reads = self.put("lee.sh", f"#!/bin/sh\ncat {kept} >/dev/null\n:\n")
        p = subprocess.Popen([reads])
        p.wait(30)
        (got,) = log.take().values()
        self.assertEqual((got["comm"], self.scripts.name(got["script"]), got["script"]["flags"]), ("cat", reads, execscript.VIA))
        self.assertEqual((got["above"][0][0], self.scripts.name(got["above"][0][2])), (p.pid, reads))


if __name__ == "__main__":
    unittest.main()
