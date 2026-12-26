"""Basic pieces: the package scripts' build, what the baseline and the event watch cover, the names of the package managers,
the folders of Arx's drop-ins and what the test runner closes between modules."""
import ast
import glob
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from arx.modules import (events, exeid, fusefence, integrity, pkgtx, procnames, procring, provenance,  # noqa: E402
                         ransomware, safepath)


def setUpModule():
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    env = mock.patch.dict(os.environ, ARX_CONFIG_DIR=tmp.name, ARX_STATE_DIR=tmp.name)
    env.start()
    unittest.addModuleCleanup(env.stop)


class TheBuildScripts(unittest.TestCase):
    def test_no_open_heredoc_runs_anything(self):
        """In a heredoc without quotes the shell runs what goes between backticks, also in a comment."""
        for path in sorted(glob.glob(os.path.join(ROOT, "packaging", "*.sh"))):
            end = None
            with open(path, encoding="utf-8", newline="\n") as f:
                for n, line in enumerate(f, 1):
                    if end is None:
                        word = line.rpartition("<<")[2].split()[:1] if "<<" in line and "<<<" not in line else []
                        if word and word[0].isidentifier():
                            end = word[0]
                    elif line.rstrip("\n") == end:
                        end = None
                    else:
                        self.assertNotIn("`", line.replace("\\`", ""), f"{os.path.basename(path)}:{n}")


class Dnf5(unittest.TestCase):
    def test_its_actions_are_in_the_baseline_and_watched(self):
        there = {"/etc/dnf/libdnf5-plugins/*.conf": ["/etc/dnf/libdnf5-plugins/actions.conf"],
                 "/etc/dnf/libdnf5-plugins/actions.d/*": ["/etc/dnf/libdnf5-plugins/actions.d/x.actions"]}
        with mock.patch.object(integrity.glob, "glob", lambda p, **k: there.get(p, [])):
            got = integrity.groups()["dnf_plugins"]
        self.assertEqual(got, [p for v in there.values() for p in v])
        for d in ("/etc/dnf/libdnf5-plugins", "/etc/dnf/libdnf5-plugins/actions.d"):
            self.assertIn(d, events._WHOLE)


class TheManagersNames(unittest.TestCase):
    # las que ya había, cada una con su uso: la lista solo encoge
    OWN = {"procnames.py": 1, "kguard.py": 1, "selfprotect.py": 1, "kdumpid.py": 1, "kshield.py": 1, "response/policy.py": 2}

    def test_one_list(self):
        self.assertEqual(pkgtx.MANAGER_COMMS, procnames.RPM_FRONTENDS)
        self.assertEqual(set(procring._RPM_PARENT_COMMS), {*procnames.RPM_FRONTENDS, "rpm"})

    def test_no_new_lists(self):
        top, found = os.path.join(ROOT, "src", "arx", "modules"), {}
        for path in glob.glob(os.path.join(top, "**", "*.py"), recursive=True):
            with open(path, encoding="utf-8", newline="\n") as f:
                src = f.read()
            if '"dnf' not in src:
                continue
            n = sum(1 for x in ast.walk(ast.parse(src)) if isinstance(x, (ast.Tuple, ast.List, ast.Set)) and len(
                {e.value for e in x.elts if isinstance(e, ast.Constant)} & {*procnames.RPM_FRONTENDS, "rpm"}) >= 3)
            if n:
                found[os.path.relpath(path, top)] = n
        self.assertEqual(found, self.OWN)


class TheDropinFolders(unittest.TestCase):
    def test_same_mode_whoever_asks(self):
        with tempfile.TemporaryDirectory() as d:
            new, old = os.path.join(d, "arx.service.d"), os.path.join(d, "arx-gate.service.d")
            os.mkdir(old, 0o700)
            umask = os.umask(0o077)
            try:
                for p in (new, old):
                    safepath.unit_folder(p)
            finally:
                os.umask(umask)
            self.assertEqual([stat.S_IMODE(os.stat(p).st_mode) for p in (new, old)], [0o755, 0o755])
            os.symlink(new, os.path.join(d, "x.d"))
            with self.assertRaises(OSError):
                safepath.unit_folder(os.path.join(d, "x.d"))


class GitKeepsItsStore(unittest.TestCase):
    """`git gc` deletes the loose objects it has just packed; anything else that is deleted counts as always."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.git = os.path.join(d.name, "srv", "r.git")
        dirs = [os.path.join(self.git, "objects", f"{n:02x}") for n in range(4)]
        out = [os.path.join(self.git, "refs", f"{n}") for n in range(4)]
        fake = [os.path.join(d.name, "srv", "fotos", "objects", f"{n:02x}") for n in range(4)]
        for p in dirs + out + fake:
            os.makedirs(p)
        for f in ("HEAD", "config"):
            open(os.path.join(self.git, f), "w").close()
        self.w = ransomware.Watch([os.path.join(d.name, "srv")], enforce=lambda: False)
        self.dirs, self.out, self.fake = dirs, out, fake

    def deleted(self, dirs, argv=("git", "gc", "--auto"), exe="/usr/bin/git", owner=lambda p: "git", names=(None,)):
        self.w._dir_paths.clear()
        self.w._dir_paths.update({p.encode(): p for p in dirs})
        self.w._inside.clear()
        self.w._who.clear()
        self.w.deletes = ransomware.Deletes()
        hits = []
        evs = [(ransomware.FAN_DELETE, 9, dirs[i % len(dirs)].encode(), names[i % len(names)]) for i in range(120)]
        with mock.patch.object(ransomware, "parse_fid", lambda data: evs), \
                mock.patch.object(ransomware, "_read", lambda p, n=0: "\0".join(argv) + "\0"), \
                mock.patch.object(ransomware, "_loginuid", lambda pid: None), \
                mock.patch.object(exeid, "package", lambda pid, path: owner(path)), \
                mock.patch.object(self.w, "judge_deletes", lambda *a, **k: hits.append(a)):
            self.w.handle_deletes(b"", proc=lambda pid: {"pid": pid, "exe": exe} if exe else {"pid": pid})
        return len(hits)

    def test_the_store_of_a_repository(self):
        for argv in (("git", "gc", "--auto"), ("/usr/lib/git-core/git", "-C", "/etc", "prune-packed"),
                     ("git", "-c", "a.b=c", "--no-pager", "repack", "-d")):
            self.assertEqual(self.deleted(self.dirs, argv), 0, argv)
        self.assertEqual(dict(self.w.deletes.by), {})

    def test_a_process_that_is_gone_deleted_what_a_pack_still_has(self):
        run = lambda *a, **k: subprocess.run(["git", "--git-dir", self.git, *a], capture_output=True, check=True, **k)  # noqa: E731
        for f in ("HEAD", "config"):
            os.unlink(os.path.join(self.git, f))
        run("init", "-q", "--bare")
        ids = [run("hash-object", "-w", "--stdin", input=b"%d" % n).stdout.decode().strip() for n in range(30)]
        run("pack-objects", "-q", os.path.join(self.git, "objects", "pack", "pack"), input="\n".join(ids).encode())
        fds = ransomware.git_indexes(os.path.join(self.git, "objects"))
        self.addCleanup(lambda: [os.close(fd) for fd in fds])
        self.assertEqual(len(fds), 1)
        self.assertTrue(all(ransomware.in_index(fds[0], bytes.fromhex(i)) for i in ids))
        self.assertFalse(ransomware.in_index(fds[0], b"\0" * 20) or ransomware.in_index(fds[0], b"\xff" * 20))
        dirs = [os.path.join(self.git, "objects", i[:2]) for i in ids]
        names = [i[2:].encode() for i in ids]
        self.assertEqual(self.deleted(dirs, exe="", names=names), 0)
        self.assertEqual(self.deleted(dirs, exe="", names=[b"tmp_obj_Xy12"]), 0)
        self.assertEqual(self.deleted(dirs, exe="", names=names[1:] + names[:1]), 1, "lo que ningún pack tiene")
        os.unlink(glob.glob(os.path.join(self.git, "objects", "pack", "*.pack"))[0])
        self.assertEqual(self.deleted(dirs, exe="", names=names), 1, "un índice sin su pack")

    def test_everything_else_counts(self):
        def no_answer(path):
            raise provenance.NoAnswer("dpkg")
        for name, n in (("fuera de objects/", self.deleted(self.out)),
                        ("sin repositorio al lado", self.deleted(self.fake)),
                        ("otro programa", self.deleted(self.dirs, ("rm", "-rf"), "/usr/bin/rm")),
                        ("lo que alguien le pide borrar", self.deleted(self.dirs, ("git", "-C", "gc", "clean", "-fdx"))),
                        ("con opciones delante", self.deleted(self.dirs, ("git", "-c", "alias.x=clean", "clean", "gc"))),
                        ("un git sin paquete", self.deleted(self.dirs, owner=lambda p: None)),
                        ("sin respuesta del gestor", self.deleted(self.dirs, owner=no_answer)),
                        ("un proceso que ya no está", self.deleted(self.dirs, exe="", names=[b"ab" * 19]))):
            self.assertEqual(n, 1, name)


class AGitThatIsGone(GitKeepsItsStore):
    """`git prune` ends before its deletions are read: what counts is what was seen of it when it started."""
    NAMES = [b"ab" * 19]

    def setUp(self):
        super().setUp()
        self.proc = os.path.join(os.path.dirname(os.path.dirname(self.git)), "proc")
        self.bin = os.path.join(os.path.dirname(self.proc), "bin", "git")
        os.makedirs(os.path.join(self.proc, "9"))
        os.makedirs(os.path.dirname(self.bin))
        for name in ("git", "rm"):
            open(os.path.join(os.path.dirname(self.bin), name), "w").close()
        ransomware._git_runs.clear()
        self.addCleanup(ransomware._git_runs.clear)

    def starts(self, *argv, exe=None):
        link = os.path.join(self.proc, "9", "exe")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(exe or self.bin, link)
        with open(os.path.join(self.proc, "9", "cmdline"), "w", encoding="utf-8", newline="\n") as f:
            f.write("\0".join(argv) + "\0")
        ransomware.observe_exec(9, self.proc)

    def gone(self, dirs=None, owner=lambda p: "git"):
        with mock.patch.object(provenance, "package_of", owner):
            return self.deleted(dirs or self.dirs, exe="", names=self.NAMES)

    def test_prune(self):
        self.starts("git", "prune", "--expire", "now")
        self.assertEqual(self.gone(), 0)
        ransomware.observe_exit(9)
        self.assertEqual(self.gone(), 0)
        self.assertEqual(self.gone(self.out), 1, "fuera de objects/")
        self.assertEqual(self.gone(self.fake), 1, "sin repositorio al lado")

    def test_what_still_counts(self):
        def no_answer(path):
            raise provenance.NoAnswer("dpkg")
        self.assertEqual(self.gone(), 1, "nadie lo vio arrancar")
        self.starts("rm", "-rf", exe=os.path.join(os.path.dirname(self.bin), "rm"))
        self.assertEqual(self.gone(), 1, "otro programa")
        self.starts("git", "clean", "-fdx")
        self.assertEqual(self.gone(), 1, "lo que alguien le pide borrar")
        self.starts("git", "prune")
        self.assertEqual(self.gone(owner=lambda p: None), 1, "un git sin paquete")
        self.starts("git", "prune")
        self.assertEqual(self.gone(owner=no_answer), 1, "sin respuesta del gestor")
        self.starts("rm", "-rf", exe=os.path.join(os.path.dirname(self.bin), "rm"))
        self.assertEqual(self.gone(), 1, "el mismo pid, ya otra cosa")
        self.starts("git", "prune")
        ransomware.observe_exit(9)
        ransomware._git_runs[9]["ended"] -= ransomware.PROC_TTL_S + 1
        self.assertEqual(self.gone(), 1, "acabó hace rato")

    def stat(self, start):
        with open(os.path.join(self.proc, "9", "stat"), "w", encoding="utf-8", newline="\n") as f:
            f.write("9 (git) S " + "0 " * 18 + f"{start} 0 0\n")

    def test_its_end_is_known_without_the_connector(self):
        self.stat(700)
        self.starts("git", "prune")
        self.assertIsNone(ransomware.git_run(9)["ended"], "sigue vivo")
        os.unlink(os.path.join(self.proc, "9", "stat"))
        self.assertEqual(self.gone(), 0, "acaba de irse")
        ransomware._git_runs[9]["ended"] -= ransomware.PROC_TTL_S + 1
        self.assertEqual(self.gone(), 1, "se fue hace rato")
        self.stat(700)
        self.starts("git", "prune")
        self.stat(900)
        self.assertEqual(self.gone(), 1, "el mismo número, otro proceso")

    def test_it_is_bounded(self):
        for pid in range(ransomware.GIT_RUNS_MAX + 40):
            os.makedirs(os.path.join(self.proc, str(pid)), exist_ok=True)
            os.symlink(self.bin, os.path.join(self.proc, str(pid), "exe"))
            with open(os.path.join(self.proc, str(pid), "cmdline"), "w", encoding="utf-8", newline="\n") as f:
                f.write("git\0prune\0")
            ransomware.observe_exec(pid, self.proc)
        self.assertEqual(len(ransomware._git_runs), ransomware.GIT_RUNS_MAX)


class WhatArxReads(unittest.TestCase):
    """The process that reads files for the guard leaves their time of reading as it was."""

    @unittest.skipUnless(sys.platform.startswith("linux"), "O_NOATIME, on Linux")
    def test_its_descriptor_does_not_touch_the_time(self):
        import fcntl
        from arx.modules import fsworker
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"x" * 10)
            f.flush()
            seen, fstat = [], os.fstat
            with mock.patch.object(fsworker.os, "fstat",
                                   lambda fd: seen.append(fcntl.fcntl(fd, fcntl.F_GETFL)) or fstat(fd)):
                self.assertEqual(fsworker._do({"op": "hash", "path": f.name})[0]["size"], 10)
            self.assertTrue(seen[-1] & os.O_NOATIME)

    @unittest.skipUnless(sys.platform.startswith("linux"), "O_NOATIME, on Linux")
    def test_neither_do_the_others_that_read_what_is_not_of_arx(self):
        import fcntl
        from arx.modules import recovery, review, safepath, triage
        d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "informe.pdf")
        with open(path, "wb") as f:
            f.write(b"%PDF-1.7\n" + os.urandom(8192))
        flags, read = [], os.read

        def noted(fd, n):
            flags.append(fcntl.fcntl(fd, fcntl.F_GETFL))
            return read(fd, n)
        for reader in (ransomware.destroyed, ransomware.destroyed_system, ransomware.looks_encrypted,
                       review._is_private_key, triage._read):
            with self.subTest(reader=reader.__name__):
                del flags[:]
                with mock.patch.object(os, "read", noted):
                    reader(path)
                self.assertTrue(flags and all(x & os.O_NOATIME for x in flags))
        fd, _st = safepath.open_regular(path)
        self.addCleanup(os.close, fd)
        self.assertTrue(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NOATIME)
        del flags[:]
        state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state, True)
        copy = recovery._reflink_or_copy
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": state}), \
                mock.patch.object(recovery, "_reflink_or_copy", lambda src, dst: flags.append(
                    fcntl.fcntl(src, fcntl.F_GETFL)) or copy(src, dst)):
            recovery.copy_version({"root": d, "kind": "copies"}, "arx-20261224T000000", {})
        self.assertTrue(flags and all(x & os.O_NOATIME for x in flags))

    def test_where_it_cannot_be_asked_it_reads_the_same(self):
        with tempfile.TemporaryFile() as f:
            self.assertEqual(fusefence.quiet(f.fileno()), f.fileno())
            fd = os.dup(f.fileno())
        os.close(fd)
        self.assertEqual(fusefence.quiet(fd), fd)


class TheRunner(unittest.TestCase):
    def test_no_module_sets_the_folders_of_arx_when_it_is_imported(self):
        """Every module is imported before the first test runs: a folder set then would be the one of all the others."""
        def at_import(body):
            for n in body:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(n, (ast.Assign, ast.AugAssign)):
                    yield from n.targets if isinstance(n, ast.Assign) else [n.target]
                for part in ("body", "orelse", "finalbody"):
                    yield from at_import(getattr(n, part, []))
        for path in sorted(glob.glob(os.path.join(ROOT, "tests", "*.py"))):
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            names = {ast.unparse(t) for t in at_import(tree.body)}
            self.assertFalse([n for n in names if n.startswith("os.environ[") and n.endswith("_DIR']")], path)

    def test_what_arx_keeps_open_is_closed_with_its_module(self):
        code = ("import importlib.util, os, sys, tempfile\n"
                "s = importlib.util.spec_from_file_location('rt', 'scripts/run_tests.py')\n"
                "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "sys.path.insert(0, 'src')\n"
                "from arx.modules import fsworker, fusefence, gate\n"
                "with tempfile.TemporaryDirectory() as d:\n"
                "    m._count_fds('uno')\n"
                "    [gate._write_events([{'a': 1}], os.path.join(d, str(n))) for n in range(5)]\n"
                "    fsworker.call({'op': 'stat', 'path': d})\n"
                "    fusefence._changed()\n"
                "    had = len(gate._event_fds), len(fsworker._idle)\n"
                "    m._count_fds(None)\n"
                "print(had, len(gate._event_fds), len(fsworker._idle), m._FDS_WHAT if m._FDS else {})\n")
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120,
                           env={**os.environ, "ARX_FSWORKER": "1"})
        self.assertEqual(r.stdout.strip(), "(5, 1) 0 0 {}", r.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
