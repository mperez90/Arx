"""0.1.3: imapast, lo que se ejecutó desde el arranque según el registro de medidas del núcleo."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import io  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import tracemalloc  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx.modules import imapast  # noqa: E402


# ── un registro sintético, con el formato del núcleo ────────────────────────────────────────────────────────────────
def _field(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def template_data(path: str, content: bytes = b"", algo: str = "sha256", digest: bytes | None = None) -> bytes:
    d = digest if digest is not None else hashlib.new(algo, content).digest()
    return _field(algo.encode() + b":\0" + d) + _field(path.encode() + b"\0")


def bin_entry(path: str, content: bytes = b"", name: str = "ima-ng", pcr: int = 10, violation: bool = False,
              extra: bytes = b"") -> bytes:
    data = template_data(path, content, digest=b"\0" * 32 if violation else None) + extra
    th = b"\0" * 20 if violation else hashlib.sha1(data).digest()
    return struct.pack("<I", pcr) + th + _field(name.encode()) + _field(data)


def ascii_line(path: str, content: bytes = b"") -> str:
    data = template_data(path, content)
    return f"10 {hashlib.sha1(data).hexdigest()} ima-ng sha256:{hashlib.sha256(content).hexdigest()} {path}"


BOOT = ("boot_aggregate", b"\x00" * 32)
LOG = [BOOT, ("/usr/lib/systemd/systemd", b"systemd"), ("/usr/bin/bash", b"bash"), ("/usr/sbin/sshd", b"sshd"),
       ("/usr/local/bin/tool", b"tool"), ("/dev/shm/x", b"shm")]


def make_log(items=LOG) -> bytes:
    return b"".join(bin_entry(p, c) for p, c in items)


class TheLog(unittest.TestCase):
    def test_binary_roundtrip(self):
        es = imapast.parse_binary(make_log())
        self.assertEqual([e.path for e in es], [p for p, _ in LOG])
        self.assertEqual(es[2].algo, "sha256")
        self.assertEqual(es[2].digest, hashlib.sha256(b"bash").digest())
        self.assertEqual(imapast.template_hashes_ok(es), len(LOG))

    def test_ima_sig_and_names_with_spaces(self):
        raw = bin_entry("/opt/my app/run", b"x", name="ima-sig", extra=_field(b""))
        (e,) = imapast.parse_binary(raw)
        self.assertEqual((e.template, e.path), ("ima-sig", "/opt/my app/run"))
        self.assertEqual(imapast.template_hashes_ok([e]), 1)

    def test_the_digest_type_goes_before_the_algorithm(self):
        for name in ("ima-ngv2", "ima-sigv2"):
            d = hashlib.sha256(b"x").digest()
            data = _field(b"ima:sha256:\0" + d) + _field(b"/opt/x\0") + (_field(b"") if name == "ima-sigv2" else b"")
            raw = struct.pack("<I", 10) + hashlib.sha1(data).digest() + _field(name.encode()) + _field(data)
            (e,) = imapast.parse_binary(raw)
            self.assertEqual((e.algo, e.digest, e.path), ("sha256", d, "/opt/x"))
            (e,) = imapast.parse_ascii(f"10 {'11' * 20} {name} ima:sha256:{d.hex()} /opt/x")
            self.assertEqual((e.algo, e.digest, e.path), ("sha256", d, "/opt/x"))

    def test_it_says_whether_it_was_read_to_the_end(self):
        def read(fn, raw):
            mark: dict = {}
            return len(list(fn(io.BytesIO(raw), mark))), mark["complete"]
        self.assertEqual(read(imapast.iter_binary, make_log()), (len(LOG), True))
        for cut in (7, 60):
            self.assertEqual(read(imapast.iter_binary, make_log()[:-cut])[1], False)
        text = "\n".join(ascii_line(p, c) for p, c in LOG).encode()
        self.assertEqual(read(imapast.iter_ascii, text + b"\n"), (len(LOG), True))
        self.assertEqual(read(imapast.iter_ascii, text[:80])[1], False)

    def test_legacy_ima_template(self):
        raw = struct.pack("<I", 10) + b"\x11" * 20 + _field(b"ima") + b"\x22" * 20 + _field(b"/sbin/init")
        (e,) = imapast.parse_binary(raw + make_log(LOG[1:2]))[:1]
        self.assertEqual((e.template, e.algo, e.digest, e.path), ("ima", "sha1", b"\x22" * 20, "/sbin/init"))

    def test_a_broken_entry_stops_the_parse(self):
        raw = make_log()
        es = imapast.parse_binary(raw[:-7])
        self.assertEqual(len(es), len(LOG) - 1)

    def test_a_tampered_entry_is_seen(self):
        raw = bytearray(make_log())
        raw[-5] ^= 1   # un byte del nombre de la última
        es = imapast.parse_binary(bytes(raw))
        self.assertEqual(imapast.template_hashes_ok(es), -len(LOG))

    def test_violation(self):
        es = imapast.parse_binary(make_log(LOG[:2]) + bin_entry("/var/log/x", violation=True))
        self.assertTrue(es[-1].violation)
        self.assertNotIn("/var/log/x", imapast.index(es)["path"])

    def test_ascii(self):
        text = "\n".join(ascii_line(p, c) for p, c in LOG[1:]) + "\n10 zz broken\n"
        es = imapast.parse_ascii(text)
        self.assertEqual([e.path for e in es], [p for p, _ in LOG[1:]])
        sig = ascii_line("/usr/bin/a b", b"q").replace("ima-ng", "ima-sig") + " 030204abcd"
        self.assertEqual(imapast.parse_ascii(sig)[0].path, "/usr/bin/a b")

    def test_read_log_prefers_binary(self):
        with tempfile.TemporaryDirectory() as d:
            b, a = os.path.join(d, "bin"), os.path.join(d, "asc")
            open(b, "wb").write(make_log())
            open(a, "w").write(ascii_line("/x", b"x"))
            self.assertEqual(len(imapast.read_log(b, a)), len(LOG))
            os.unlink(b)
            self.assertEqual([e.path for e in imapast.read_log(b, a)], ["/x"])
            os.unlink(a)
            self.assertIsNone(imapast.read_log(b, a))


class ThePolicy(unittest.TestCase):
    def test_tcb_does_not_measure_tmpfs(self):
        self.assertTrue(imapast.exec_measured(imapast.TCB_RULES, imapast.FS_MAGIC["ext4"], 1000))
        self.assertFalse(imapast.exec_measured(imapast.TCB_RULES, imapast.FS_MAGIC["tmpfs"], 0))

    def test_the_proposed_policy_measures_tmpfs_and_not_pseudo(self):
        rules = imapast.parse_rules(imapast.proposed_policy())
        self.assertTrue(imapast.exec_measured(rules, imapast.FS_MAGIC["tmpfs"], 0))
        self.assertTrue(imapast.exec_measured(rules, imapast.FS_MAGIC["overlay"], 0))
        self.assertFalse(imapast.exec_measured(rules, imapast.FS_MAGIC["proc"], 0))
        self.assertTrue(any(r.get("func") == "MMAP_CHECK" for r in rules))

    def test_conditions(self):
        rules = imapast.parse_rules("measure func=BPRM_CHECK uid=0\n")
        self.assertTrue(imapast.exec_measured(rules, 0xEF53, 0))
        self.assertFalse(imapast.exec_measured(rules, 0xEF53, 1000))
        self.assertIsNone(imapast.exec_measured(imapast.parse_rules("measure func=BPRM_CHECK fsuuid=ab\n"), 1, 0))
        self.assertIsNone(imapast.exec_measured(imapast.parse_rules("dont_measure fsmagic=0x1\nmeasure\n"), None, 0))
        self.assertFalse(imapast.exec_measured(imapast.parse_rules("measure func=FILE_CHECK\n"), 0xEF53, 0))
        self.assertFalse(imapast.exec_measured(None, 0xEF53, 0))

    def test_conditions_that_are_not_checked_here(self):
        for cond in ("uid>1000", "gid=5", "uid<1000", "euid=0", "fowner=0", "obj_type=x"):
            self.assertIsNone(imapast.exec_measured(imapast.parse_rules(f"measure func=BPRM_CHECK {cond}\n"), 1, 0), cond)

    def test_rules_that_do_not_measure_programs(self):
        with tempfile.TemporaryDirectory() as d:
            pol = os.path.join(d, "pol")
            for text in ("", "measure func=KEXEC_KERNEL_CHECK\nmeasure func=MODULE_CHECK\n",
                         "appraise func=BPRM_CHECK\n", "dont_measure fsmagic=0x9fa0\n",
                         "measure func=FILE_CHECK mask=MAY_READ\n"):
                with open(pol, "w") as f:
                    f.write(text)
                self.assertEqual(imapast.rules(pol, d + "/no", d + "/no"), (None, "none"), text)

    def test_the_one_arx_gave(self):
        from arx.modules import imaplan
        with mock.patch.object(imaplan, "loaded_here", return_value=9.0):
            got, src = imapast.rules("/no", "/no", "/no")
        self.assertEqual(src, "arx")
        self.assertTrue(imapast.exec_measured(got, imapast.FS_MAGIC["tmpfs"], 0))

    def test_where_the_rules_come_from(self):
        with tempfile.TemporaryDirectory() as d:
            pol, cmd, etc = (os.path.join(d, n) for n in ("pol", "cmd", "etc"))
            open(cmd, "w").write("ro quiet ima_policy=tcb\n")
            self.assertEqual(imapast.rules(pol, cmd, etc)[1], "cmdline:tcb")
            open(cmd, "w").write("ro\n")
            open(etc, "w").write(imapast.proposed_policy())
            boot_only = imapast.parse_binary(make_log(LOG[:1]))
            self.assertEqual(imapast.rules(pol, cmd, etc, boot_only), (None, "none"))
            got, src = imapast.rules(pol, cmd, etc, imapast.parse_binary(make_log()))
            self.assertEqual(src, "file")
            self.assertTrue(imapast.exec_measured(got, imapast.FS_MAGIC["tmpfs"], 0))
            open(pol, "w").write("measure func=BPRM_CHECK\n")
            self.assertEqual(imapast.rules(pol, cmd, etc)[1], "kernel")


class FakeProc:
    """Un /proc de mentira: status con uid y ppid, y exe como enlace al fichero que «corre»."""

    def __init__(self, root: str):
        self.root, self.files = root, os.path.join(root, "files")
        os.makedirs(self.files)

    def add(self, pid: int, ppid: int, uid: int, name: str, content: bytes, deleted: bool = False) -> str:
        d = os.path.join(self.root, str(pid))
        os.makedirs(d)
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nPPid:\t{ppid}\n")
        real = os.path.join(self.files, name.strip("/").replace("/", "_"))
        with open(real, "wb") as f:
            f.write(content)
        target = real + (" (deleted)" if deleted else "")
        if deleted:
            os.rename(real, target)
        os.symlink(target, os.path.join(d, "exe"))
        return real


class Explain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proc = FakeProc(self.tmp.name)
        self.paths = {}
        # PID 1 systemd, 400 sshd, 500 bash (uid 1000), 600 root de un padre sin root
        for pid, ppid, uid, name, content in ((1, 0, 0, "/usr/lib/systemd/systemd", b"systemd"),
                                               (400, 1, 0, "/usr/sbin/sshd", b"sshd"),
                                               (500, 400, 1000, "/usr/bin/bash", b"bash"),
                                               (600, 500, 0, "/usr/local/bin/tool", b"tool"),
                                               (700, 500, 0, "/dev/shm/x", b"shm"),
                                               (800, 500, 0, "/usr/bin/other", b"never measured"),
                                               (900, 500, 0, "/usr/bin/patched", b"patched")):
            self.paths[pid] = self.proc.add(pid, ppid, uid, name, content)
        self.names = {v: k for k, v in self.paths.items()}
        self.pkg = {400: ("openssh-server", True), 500: ("bash", True), 1: ("systemd", True),
                    900: ("coreutils", False)}
        log = LOG + [("/usr/bin/patched", b"patched")]
        self.entries = imapast.parse_binary(make_log(log))
        self.idx = imapast.index(self.entries)
        self.magic = {self.paths[700]: imapast.FS_MAGIC["tmpfs"]}
        patcher = mock.patch.object(imapast, "_fstype_magic", side_effect=self._magic)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def _magic(self, fd):
        ino = os.fstat(fd).st_ino
        for real, m in self.magic.items():
            if os.stat(real).st_ino == ino:
                return m
        return imapast.FS_MAGIC["ext4"]

    def copy(self, path, digests):
        return self.pkg.get(self.names.get(path), (None, None))

    def ex(self, pid, rules=None, source="cmdline:tcb"):
        return imapast.explain(pid, self.idx, imapast.TCB_RULES if rules is None else rules, source,
                               self.tmp.name, self.copy)

    def test_packaged_chain_is_explained(self):
        got = self.ex(400)
        self.assertEqual(got["verdict"], "explained")
        self.assertEqual([f["pid"] for f in got["chain"]], [400, 1])

    def test_unpackaged_measured(self):
        got = self.ex(600)
        self.assertEqual(got["verdict"], "unpackaged")
        self.assertEqual([f["state"] for f in got["chain"]], ["unpackaged", "explained", "explained", "explained"])

    def test_unmeasured_where_the_policy_measures(self):
        got = self.ex(800)
        self.assertEqual(got["verdict"], "unmeasured")
        self.assertTrue(got["chain"][0]["policy_measures"])

    def test_tmpfs_under_tcb(self):
        self.entries = imapast.parse_binary(make_log(LOG[:5]))   # tcb no midió /dev/shm/x
        self.idx = imapast.index(self.entries)
        got = self.ex(700)
        self.assertEqual(got["verdict"], "unmeasured")
        self.assertFalse(got["chain"][0]["policy_measures"])

    def test_a_copy_of_measured_code_in_an_unmeasured_place(self):
        """tcb no mide tmpfs: una copia de algo medido (aquí, de /usr/local/bin/tool) que corre de /dev/shm no se da por
        medida: lo que corre ahí no lo midió nadie, aunque su contenido se conozca."""
        real = self.proc.add(720, 500, 0, "/dev/shm/copy", b"tool")
        self.magic[real] = imapast.FS_MAGIC["tmpfs"]
        got = self.ex(720)
        self.assertEqual(got["verdict"], "unmeasured")
        self.assertTrue(got["chain"][0]["known_content"])
        rules = imapast.parse_rules(imapast.proposed_policy())   # la propuesta sí lo mide: renombrado, cuenta
        self.assertTrue(self.ex(720, rules, "file")["chain"][0]["measured"])

    def test_package_path_with_other_content(self):
        self.assertEqual(self.ex(900)["verdict"], "not_package_copy")

    def test_pid1_before_a_policy_loaded_by_systemd(self):
        self.entries = imapast.parse_binary(make_log([LOG[0]] + LOG[2:]))   # systemd sin medir
        self.idx = imapast.index(self.entries)
        got = self.ex(400, imapast.parse_rules(imapast.proposed_policy()), "file")
        self.assertEqual(got["verdict"], "explained")
        self.assertEqual(got["chain"][-1]["state"], "before_policy")
        self.assertEqual(self.ex(400)["verdict"], "unmeasured")   # con ima_policy= en el arranque, sí cuenta

    def test_measured_by_digest_after_replacement(self):
        pid = 950
        self.proc.add(pid, 1, 0, "/usr/local/bin/gone", b"tool", deleted=True)
        got = self.ex(pid)
        self.assertTrue(got["chain"][0]["deleted"])
        self.assertTrue(got["chain"][0]["measured"])
        self.assertEqual(got["chain"][0]["measured_as"], ["/usr/local/bin/tool"])

    def test_without_a_log_only_the_package_counts(self):
        memo: dict = {}
        got = {p: imapast.explain(p, None, None, "none", self.tmp.name, self.copy, memo)["verdict"]
               for p in (400, 600, 900)}
        self.assertEqual(got, {400: "explained", 600: "unpackaged", 900: "not_package_copy"})
        self.assertEqual(len([k for k in memo if isinstance(k, tuple)]), 5)   # cada fichero, una lectura

    def test_a_database_without_answer_accuses_nobody(self):
        got = imapast.explain(600, None, None, "none", self.tmp.name, lambda p, d: (False, None))
        self.assertEqual(got["verdict"], "unproven")

    def test_updated_package_still_running_the_old_copy(self):
        real = self.proc.add(960, 1, 0, "/usr/sbin/old", b"tool", deleted=True)
        def ask(yes):
            return imapast.exe_facts(960, self.idx, imapast.TCB_RULES, self.tmp.name,
                                     lambda p, d: ("pkg", False), updated=lambda *a: yes)["state"]
        self.assertEqual((ask(True), ask(False), ask(None)), ("explained", "not_package_copy", "unproven"), real)

    def test_an_update_is_one_the_package_manager_did(self):
        from arx.modules import exeid, procid, provenance
        def ask(changed, state="intact"):
            with mock.patch.object(procid, "started_at", return_value=1000.0), \
                 mock.patch.object(procid, "_replaced_ok", return_value=True), \
                 mock.patch.object(procid, "package_state", return_value=state), \
                 mock.patch.object(provenance, "package_of", return_value="pkg"), \
                 mock.patch("arx.modules.pkgtx.open_now", return_value=False), \
                 mock.patch.object(exeid, "changed_since", side_effect=changed):
                return imapast._replaced_by_update(960, "/usr/sbin/old", self.tmp.name)
        self.assertEqual([ask([True]), ask([False]), ask([True], "modified"), ask(provenance.NoAnswer("x"))],
                         [True, False, False, None])

    def test_a_policy_that_cannot_be_read_accuses_nobody(self):
        with mock.patch.object(imapast, "exec_measured", return_value=None):
            self.assertEqual(self.ex(800)["verdict"], "unpackaged")

    def consult(self, raw, pids=(600, 800), since=None):
        """La pasada, con el registro que haya en ese momento."""
        from arx.modules import imaplan
        with mock.patch.object(imapast, "_open", lambda path: io.BytesIO(raw() if callable(raw) else raw)), \
                mock.patch.object(imaplan, "loaded_here", return_value=since):
            self.idx = imapast.consult(pids, self.tmp.name)
        return self.idx

    def files(self, items=LOG):
        """El registro con los nombres de los ficheros de este /proc."""
        names = {k: self.paths[p] for k, p in (("/usr/lib/systemd/systemd", 1), ("/usr/bin/bash", 500), ("/usr/sbin/sshd", 400),
                                               ("/usr/local/bin/tool", 600))}
        return [(names.get(p, p), c) for p, c in items]

    def test_only_what_is_looked_for_is_kept(self):
        other = [(f"/usr/lib/x{i}", b"%d" % i) for i in range(300)]
        idx = self.consult(make_log(self.files() + other))
        self.assertEqual((len(idx["digest"]), idx["complete"]), (4, True))
        self.assertEqual((self.ex(600)["verdict"], self.ex(800)["verdict"]), ("unpackaged", "unmeasured"))

    def test_a_record_cut_short_accuses_nobody(self):
        raw = make_log(self.files())
        self.consult(raw[:-9])
        self.assertEqual(self.ex(600)["chain"][0]["measured"], True)
        self.assertEqual((self.ex(800)["chain"][0]["measured"], self.ex(800)["verdict"]), (None, "unpackaged"))

    def test_an_algorithm_that_shows_up_later(self):
        d = _field(b"sha512:\0" + hashlib.sha512(b"never measured").digest()) + _field(b"/usr/bin/other\0")
        late = struct.pack("<I", 10) + hashlib.sha1(d).digest() + _field(b"ima-ng") + _field(d)
        idx = self.consult(make_log(self.files() + [(f"/usr/lib/x{i}", b"%d" % i) for i in range(100)]) + late)
        self.assertEqual(idx["algos"], ["sha256", "sha512"])
        self.assertTrue(self.ex(800)["chain"][0]["measured"])

    def test_a_program_that_was_not_looked_for(self):
        self.consult(make_log(self.files()), pids=(600,))
        self.assertIsNone(self.ex(800)["chain"][0]["measured"])

    def test_what_started_before_the_policy(self):
        tick = os.sysconf("SC_CLK_TCK")
        self.consult(make_log(self.files()), since=100.0)
        rules = imapast.parse_rules(imapast.proposed_policy())
        for start, flags, want in ((20, 0, "before_policy"), (300, 0, "unmeasured"), (300, 0x40, "before_policy")):
            with open(f"{self.tmp.name}/800/stat", "w") as f:
                f.write(f"800 (a b) S 500 1 1 0 -1 {flags} " + "0 " * 12 + f"{start * tick} 0\n")
            self.assertEqual(self.ex(800, rules, "arx")["chain"][0]["state"], want, (start, flags))

    def test_without_md5_the_rest_is_still_compared(self):
        real = hashlib.new

        def new(name, *a, **k):
            if name == "md5" and k.get("usedforsecurity", True):
                raise ValueError("disabled")
            return real(name, *a, **k)

        def gone(name, *a, **k):
            if name == "md5":
                raise ValueError("disabled")
            return real(name, *a, **k)
        for fn, there in ((new, True), (gone, False)):
            with mock.patch.object(hashlib, "new", fn):
                got, _ = imapast._hash_running(600, self.tmp.name, ["sha256"])
            self.assertEqual(("md5" in got, got["sha256"]), (there, hashlib.sha256(b"tool").hexdigest()))

    def test_a_long_record_takes_no_memory(self):
        class Long(io.RawIOBase):
            """El registro de un servidor largo, hecho según se lee."""
            def __init__(self, n):
                self.left, self.buf = iter(range(n)), b""

            def readable(self):
                return True

            def readinto(self, b):
                while not self.buf and (i := next(self.left, None)) is not None:
                    self.buf = bin_entry(f"/usr/lib/x86_64-linux-gnu/lib{i}.so", b"%d" % i)
                n = min(len(b), len(self.buf))
                b[:n], self.buf = self.buf[:n], self.buf[n:]
                return n
        from arx.modules import imaplan
        with mock.patch.object(imapast, "_open", lambda path: io.BufferedReader(Long(20000), 65536)), \
                mock.patch.object(imaplan, "loaded_here", return_value=None):
            tracemalloc.start()
            try:
                idx = imapast.consult((800,), self.tmp.name)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertTrue(idx["complete"])
        self.assertLess(peak, 3 * 1024 * 1024)

    def test_gone(self):
        self.assertEqual(self.ex(12345)["verdict"], "gone")


class TheFilesystem(unittest.TestCase):
    def test_its_type_comes_from_the_reader_that_knows_each_system(self):
        fd = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        magic = imapast._fstype_magic(fd)
        if sys.platform.startswith("linux"):
            self.assertIsInstance(magic, int)
        else:   # la estructura de fstatfs es otra, y más grande: ni se llama
            self.assertIsNone(magic)


if __name__ == "__main__":
    unittest.main()
