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

from arx.modules import egressbook, execwatch, noexec, safepath, webapps, webbook, webinproc, webworkers  # noqa: E402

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

    def test_the_node_debugger_asked_for_at_start_is_normal(self):
        listening = {pid: {9229, 3000} for pid in (50, 51, 52)}
        listening[53] = {3000}
        with mock.patch.dict(webworkers._listening, {"any": listening}):
            for pid, cmdline in ((50, "node\0--inspect\0server.js\0"), (52, "node\0--inspect-port=0.0.0.0:9229\0server.js\0"),
                                 (53, "node\0server.js\0")):
                self.assertEqual(webinproc.sweep({}, NOW, [self.app(cmdline=cmdline, pid=pid)]), [], cmdline)
            got = webinproc.sweep({}, NOW, [self.app(pid=51)])
            self.assertEqual([(f["sev"], f["item"]) for f in got], [("med", "tienda.service|inspector|*")])
            self.assertIn("9229", got[0]["detail"])
            self.assertEqual(webinproc.sweep({"web_memory_code": [got[0]["item"]]}, NOW + 2 * 86400, [self.app(pid=51)]), [])
            python = {**self.app(pid=51), "runtime": "python", "start": "78"}      # el mismo puerto en otro programa
            self.assertEqual(webinproc.sweep({}, NOW, [python]), [])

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

    def test_an_agent_that_talks_to_its_server_is_not_more_than_medium(self):
        a = self.app("java", self.line("/opt/jdk/lib/libinstrument.so"), "java\0-jar\0a.jar\0")
        self.fresh = 1
        self.assertEqual([f["sev"] for f in webinproc.sweep({}, NOW, [a])], ["med"])

    def test_a_program_is_only_said_new_when_the_service_has_a_known_past(self):
        maps = self.line("/opt/jdk/lib/libinstrument.so")
        for known, words in ((None, False), ({"/usr/bin/node"}, True)):
            webinproc.reset()
            self.known, self.kids = known, ["/bin/sh"]
            got = webinproc.sweep({}, NOW, [self.app("java", maps, "java\0-jar\0a.jar\0")])
            self.assertEqual([f["sev"] for f in got], ["high"])
            self.assertIn("/bin/sh", got[0]["detail"])
            self.assertEqual("nunca" in got[0]["detail"], words)

    def test_a_shell_and_a_new_address_say_nothing_without_a_known_past(self):
        self.known, self.kids, self.fresh = None, ["/bin/sh"], 1
        self.assertEqual(webinproc.sweep({}, NOW, [self.app()]), [])

    def test_a_temporary_file_seen_for_a_day_can_be_cleaned(self):
        for wait, traces in ((86400, 0), (600, 1)):
            webinproc.reset()
            a = self.app(maps=self.line("/tmp/cache123.bin"))
            self.assertEqual(webinproc.sweep({}, NOW, [a]), [])
            there = webinproc._procs[next(iter(webinproc._procs))]["there"]
            self.app(maps=self.line("/tmp/cache123.bin (deleted)"))
            self.assertEqual(len(webinproc.traces(a, (), there, NOW + wait)), traces)

    def workers(self, call, held, tables):
        """Un maestro que escucha en el socket 10 y un trabajador con esa llamada al núcleo y esos sockets."""
        from arx.modules import proctable
        for pid, socks in ((60, {6: 10}), (61, held)):
            d = os.path.join(self.proc, str(pid))
            os.makedirs(os.path.join(d, "fd"))
            os.makedirs(os.path.join(d, "net"))
            for fd, n in socks.items():
                os.symlink(f"socket:[{n}]", os.path.join(d, "fd", str(fd)))
            for name, text in {"syscall": call, "wchan": "", **{f"net/{k}": v for k, v in tables.items()}}.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(text)
        fields = {60: ["S", "1"] + ["0"] * 17 + ["5"], 61: ["S", "60"] + ["0"] * 17 + ["6"]}
        app = {"runtime": "php", "exe": "php-fpm8.4", "pid": 60}
        with mock.patch.object(proctable, "stat_fields", fields.get), mock.patch.object(proctable, "pids", lambda: [60, 61]), \
                mock.patch.object(proctable, "exe_link", lambda pid: "/usr/sbin/php-fpm8.4"):
            return [webinproc.stuck_workers([app], NOW + i * webinproc.STUCK_S / 4) for i in range(8)][-1]

    def test_a_worker_waiting_for_a_request_is_idle_whatever_else_it_keeps_open(self):
        self.assertEqual(self.workers("202 0x6 0x0 0x0", {6: 10, 4: 77}, {}), [])

    def test_a_worker_on_a_kept_connection_is_reading(self):
        unix = "Num RefCount\n0: 1 0 0 1 1 10 /run/php.sock\n0: 1 0 0 1 3 20 /run/php.sock\n0: 1 0 0 1 3 30 /run/redis.sock\n"
        tcp = "sl\n0: 0100007F:2393 0:0 0A 0:0 0:0 0 33 0 10 1\n1: 0100007F:2393 0100007F:9999 01 0:0 0:0 0 33 0 20 1\n" \
              "2: 0100007F:9999 0100007F:18EB 01 0:0 0:0 0 33 0 30 1\n"
        for table in ({"unix": unix}, {"tcp": tcp}):
            for fd, reading in ((4, True), (5, False)):
                shutil.rmtree(self.proc, True)
                webinproc.reset()
                got = self.workers(f"63 0x{fd} 0x0 0x0", {6: 10, 4: 20, 5: 30}, table)
                self.assertEqual([(g["pid"], g["reading"]) for g in got], [(61, reading)])


if __name__ == "__main__":
    unittest.main()
