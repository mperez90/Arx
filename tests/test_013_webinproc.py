"""0.1.3 · lo que hace un servidor de aplicaciones: lo que tiene cargado, lo que lanza y a dónde se conecta."""
import os
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import egressbook, execwatch, noexec, safepath, webapps, webbook, webinproc  # noqa: E402

NOW = 1_766_600_000.0


class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "estado")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.root = os.path.join(self.tmp, "www")
        os.makedirs(self.root)
        self.addCleanup(self.clean)
        self.clean()

    def write(self, rel, data="x"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(data)
        return path

    def clean(self):
        webinproc.reset()
        webapps.reset()
        webbook.reset()


def perf(values, order="<"):
    out, at = b"", 32
    for name, v in values.items():
        word = name.encode() + b"\0"
        pad = -(20 + len(word)) % 8
        size = 20 + len(word) + pad + 8
        out += struct.pack(order + "iii4Bi", size, 20, 0, ord("J"), 0, 1, 1, size - 8) + word + b"\0" * pad + struct.pack(order + "q", v)
        at += size
    return b"\xca\xfe\xc0\xc0" + bytes([order == "<", 2, 0, 1]) + struct.pack(order + "iiqii", at, 0, 0, 32, len(values)) + out


class InProcess(Base):
    def setUp(self):
        super().setUp()
        self.proc = os.path.join(self.tmp, "proc")
        self.kids, self.known, self.fresh = [], {"/usr/bin/node"}, 0
        for p in (mock.patch.object(webapps, "PROC", self.proc),
                  mock.patch.object(execwatch, "children", lambda pid, start: list(self.kids)),
                  mock.patch.object(noexec, "_execs_of", lambda unit: self.known),
                  mock.patch.object(egressbook, "settling", lambda *a: False),
                  mock.patch.object(egressbook, "newcomers", lambda *a: self.fresh),
                  mock.patch.object(safepath, "gone_as", lambda root, path: True)):
            p.start()
            self.addCleanup(p.stop)

    def app(self, runtime="node", maps="", cmdline="node\0server.js\0", pid=50):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(os.path.join(d, "fd"), exist_ok=True)
        for name, text in (("maps", maps), ("cmdline", cmdline), ("environ", "")):
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(text)
        return {"pid": pid, "start": "77", "exe": runtime, "runtime": runtime, "unit": "/system.slice/tienda.service", "uid": 33,
                "roots": (self.root,)}

    @staticmethod
    def line(path, perms="r-xp"):
        return f"7f0000000000-7f0000001000 {perms} 00000000 08:01 123                        {path}\n"

    def test_counters_of_a_jvm(self):
        for order in "<>":
            got = webinproc.perf_counters(perf({"java.cls.loadedClasses": 1234, "otro": 5}, order))
            self.assertEqual(got, {"java.cls.loadedClasses": 1234})
        self.assertEqual(webinproc.perf_counters(b"\xca\xfe\xc0\xc0" + b"\xff" * 60), {})
        self.assertEqual(webinproc.perf_counters(b""), {})

    def test_an_ordinary_application_says_nothing(self):
        maps = self.line("/usr/bin/node") + self.line("/usr/lib/libc.so.6") + self.line("/dev/zero (deleted)", "rw-s") + \
            self.line("/usr/lib/libssl.so.3 (deleted)") + self.line("/memfd:doublemapper (deleted)")
        a = self.app(maps=maps)
        self.kids = ["/usr/bin/node"]
        for i in range(4):
            self.assertEqual(webinproc.sweep({}, NOW + 200 * i, [a]), [])

    def test_a_library_that_unpacks_itself_is_not_enough(self):
        a = self.app("java", self.line("/tmp/libnetty_tcnative123.so (deleted)"), "java\0-jar\0a.jar\0")
        self.assertEqual(webinproc.sweep({}, NOW, [a]), [])
        self.assertEqual([t[2] for t in webinproc.traces(a)], [False])

    def test_an_agent_asked_for_at_start_is_normal(self):
        maps = self.line("/opt/jdk/lib/libinstrument.so")
        a = self.app("java", maps, "java\0-javaagent:/opt/apm.jar\0-jar\0a.jar\0")
        self.assertEqual(webinproc.sweep({}, NOW, [a]), [])
        got = webinproc.sweep({}, NOW, [self.app("java", maps, "java\0-jar\0a.jar\0", 51)])
        self.assertEqual([(f["sev"], f["item"]) for f in got], [("med", "tienda.service|agent|libinstrument.so")])
        self.assertEqual(webinproc.sweep({"web_memory_code": [got[0]["item"]]}, NOW + 2 * 86400, [a]), [])

    def test_one_new_thing_alone_says_nothing_and_two_do(self):
        a = self.app()
        self.kids = ["/usr/bin/convert"]
        self.assertEqual(webinproc.sweep({}, NOW, [a]), [])
        self.fresh = 1
        self.assertEqual([f["sev"] for f in webinproc.sweep({}, NOW + 60, [a])], ["med"])
        self.assertEqual(webinproc.sweep({}, NOW + 120, [a]), [])        # una vez al día

    def test_while_it_is_learning_only_a_shell_counts(self):
        self.known = None
        a = self.app()
        self.kids = ["/usr/bin/convert"]
        self.fresh = 1
        self.assertEqual(webinproc.sweep({}, NOW, [a]), [])

    def test_state_of_a_finished_process_is_dropped(self):
        webinproc.sweep({}, NOW, [self.app()])
        webinproc.sweep({}, NOW + 1, [])
        self.assertEqual(webinproc._procs, {})


if __name__ == "__main__":
    unittest.main()
