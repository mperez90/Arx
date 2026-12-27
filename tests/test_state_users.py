"""Quien guarda algo y no puede: lo de antes sigue valiendo, se dice, y en cuanto se puede queda hecho. Lo que Arx pone fuera de su estado
(un drop-in, unas reglas), con su huella; la copia fijada de las llaves; las declaraciones firmadas de la caché; el índice de
vulnerabilidades; lo que recibe el testigo; y el cambio de fichero del registro.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
import zipfile  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, relsig  # noqa: E402
import _cuentas_fake  # noqa: E402
from arx.modules import integrity, logchain, proposals, recovery, response, safepath, vulns, witness, witness_server  # noqa: E402

FULL = OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))


class Isolated(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.etc = os.path.join(self.dir, "etc")
        os.makedirs(self.etc)
        env = {f"ARX_{k}_DIR": os.path.join(self.dir, k.lower()) for k in ("STATE", "CONFIG", "RUN", "WITNESS")}
        for d in env.values():
            os.makedirs(d)
        self.enter(mock.patch.dict(os.environ, env), mock.patch("sys.stdout"))
        self.addCleanup(config._note_written)
        self.addCleanup(config._write_failures.clear)

    def enter(self, *patches):
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def full(self, where):
        """No cabe nada nuevo en `where`."""
        real = os.open

        def fake(path, flags, *a, **kw):
            at = path if os.path.isabs(os.fspath(path)) else os.path.join(self.folder_of(kw.get("dir_fd")), path)
            if flags & os.O_CREAT and os.path.realpath(at).startswith(os.path.realpath(where)):
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
            return real(path, flags, *a, **kw)
        return mock.patch.object(os, "open", fake)

    def folder_of(self, dir_fd):
        st = os.fstat(dir_fd) if dir_fd is not None else os.stat(".")
        for d, _dirs, _files in os.walk(self.dir):
            at = os.stat(d)
            if (at.st_dev, at.st_ino) == (st.st_dev, st.st_ino):
                return d
        return "/"


class OwnFiles(Isolated):
    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.etc, "50-arx.conf")

    def own(self):
        return integrity.own_artifacts().get(self.path)

    def test_the_file_and_its_print_go_together(self):
        integrity.place_own(self.path, "uno\n")
        first = self.own()
        self.assertEqual(Path(self.path).read_text(), "uno\n")
        with self.full(self.etc), self.assertRaises(OSError) as e:
            integrity.place_own(self.path, "dos\n")
        self.assertEqual((e.exception.errno, e.exception.filename), (errno.ENOSPC, self.path))
        self.assertEqual((Path(self.path).read_text(), self.own()), ("uno\n", first))
        integrity.place_own(self.path, "dos\n")
        self.assertNotEqual(self.own(), first)

    def test_a_new_one_that_does_not_fit_leaves_nothing(self):
        with self.full(self.etc), self.assertRaises(OSError):
            integrity.place_own(self.path, "uno\n")
        self.assertEqual((os.listdir(self.etc), self.own()), ([], None))

    def test_if_it_cannot_be_noted_it_is_not_placed(self):
        with mock.patch.object(config, "write_json", side_effect=FULL), self.assertRaises(OSError):
            integrity.place_own(self.path, "uno\n")
        self.assertEqual(os.listdir(self.etc), [])

    def test_one_that_is_in_its_place_keeps_its_print_even_if_the_disk_did_not_confirm_it(self):
        integrity.place_own(self.path, "uno\n")
        first, real = self.own(), config.sync_dirfd

        def sync(fd):
            if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) == (os.stat(self.etc).st_dev, os.stat(self.etc).st_ino):
                raise OSError(errno.EIO, "")
            return real(fd)
        with mock.patch.object(config, "sync_dirfd", sync), self.assertRaises(OSError):
            integrity.place_own(self.path, "dos\n")
        self.assertEqual(Path(self.path).read_text(), "dos\n")
        self.assertNotEqual(self.own(), first)


class Proposals(Isolated):
    def setUp(self):
        super().setUp()
        self.dropin, self.effective = os.path.join(self.etc, "00-arx.conf"), {"passwordauthentication": "no", "permitrootlogin": "without-password"}
        self.enter(mock.patch.multiple(proposals, SSHD_DROPIN=self.dropin, _includes_dropins=lambda: True, _reload_sshd=lambda: True,
                                       _admin_with_key=lambda: "ana", _sshd_effective=lambda: self.effective),
                   mock.patch.object(accounts, "authorize", lambda *a, **k: "ana"), mock.patch("builtins.print", self.say))
        self.said = []

    def say(self, *a, **k):
        self.said.append(" ".join(map(str, a)))

    def test_one_that_does_not_fit_is_not_applied_and_says_why(self):
        with self.full(self.etc):
            self.assertEqual(proposals.run("apply", "ssh-no-password"), 1)
        self.assertIn(f"no aplicada: no se pudo escribir {self.dropin} (No space left on device)", self.said[-1])
        self.assertEqual((os.listdir(self.etc), proposals._applied(), integrity.own_artifacts()), ([], [], {}))
        self.assertEqual(proposals.run("apply", "ssh-no-password"), 0)
        self.assertEqual(proposals._applied(), ["ssh-no-password"])

    def test_sshd_never_keeps_a_file_it_does_not_accept(self):
        self.assertEqual(proposals.run("apply", "ssh-no-password"), 0)
        real, seen = safepath.put, []

        def put(path, *a, **kw):
            seen.append(path)
            if len(seen) > 1:      # el nuevo cupo; el de antes, ya no
                raise OSError(errno.ENOSPC, "")
            return real(path, *a, **kw)
        self.effective = None
        with mock.patch.object(safepath, "put", put):
            self.assertEqual(proposals.run("apply", "ssh-root-key-only"), 1)
        self.assertEqual((seen, os.path.exists(self.dropin)), ([self.dropin] * 2, False))


class Keys(Isolated):
    def setUp(self):
        super().setUp()
        self.enter(mock.patch.object(config, "in_service", lambda: True), mock.patch.object(accounts, "announce_intent", lambda *a: "ok"),
                   mock.patch.object(accounts, "announce", lambda *a, **k: self.told.append(a)))
        self.told = []
        relsig._unsaid_copy.update(text=None, prev=None)
        self.addCleanup(relsig._unsaid_copy.update, text=None, prev=None)

    def test_the_pinned_copy_waits_until_it_fits(self):
        relsig._write_copy("uno\n")
        with mock.patch.object(config, "write_file", side_effect=OSError(errno.ENOSPC, "")):
            relsig._write_copy("dos\n")
            self.assertIs(relsig.retry_pending(), False)
        self.assertEqual((relsig._pinned_path().read_text(), relsig._unsaid_copy, len(self.told)), ("uno\n", {"text": "dos\n", "prev": "uno\n"}, 1))
        self.assertIs(relsig.retry_pending(), True)
        self.assertEqual((relsig._pinned_path().read_text(), len(self.told), relsig.retry_pending()), ("dos\n", 2, None))

    def test_a_cached_statement_cut_short_is_as_if_it_was_not_there(self):
        raw, sig = relsig.canonical(relsig.build("0.1.4", "abc", {}, "k")), "firma"
        d = relsig._cache_dir()
        os.makedirs(d)
        p, ps = d / "0.1.4.json", d / "0.1.4.json.sig"
        with mock.patch.object(relsig, "_verifies", lambda r, s: (r, s) == (raw, sig)):
            for body, seal in ((raw, sig.encode()), (raw[:-5], sig.encode()), (b"", sig.encode()), (raw, b""), (raw, b"fir"), (raw, b"\xff\xfe")):
                p.write_bytes(body)
                ps.write_bytes(seal)
                want = ("found", (raw, sig)) if (body, seal) == (raw, sig.encode()) else ("unknown", None)
                self.assertEqual(relsig.statement_status("0.1.4", fetch=False), want, (len(body), seal))
            os.unlink(ps)
            self.assertEqual(relsig.statement_status("0.1.4", fetch=False), ("unknown", None))
            import io
            answers = [raw, sig.encode()]
            with mock.patch("urllib.request.urlopen", lambda *a, **k: io.BytesIO(answers.pop(0))):
                self.assertEqual(relsig.statement_status("0.1.4"), ("found", (raw, sig)))
            self.assertEqual(relsig.statement_status("0.1.4", fetch=False), ("found", (raw, sig)))   # la nueva, ya entera


class Index(Isolated):
    def zip(self, n):
        path = os.path.join(self.dir, "all.zip")
        with zipfile.ZipFile(path, "w") as z:
            for i in range(n):
                z.writestr(f"DEBIAN-CVE-2026-{i}.json", json.dumps({
                    "id": f"DEBIAN-CVE-2026-{i}", "modified": "2026-01-01T00:00:00Z",
                    "affected": [{"package": {"ecosystem": "Debian:13", "name": "nginx"}, "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}]}))
        return path

    def test_the_index_is_the_new_one_or_the_one_before(self):
        db = os.path.join(self.dir, "osv.sqlite")
        self.assertEqual(vulns.build_index(self.zip(1), db, "Debian:13"), 1)
        before = Path(db).read_bytes()
        with mock.patch.object(vulns, "_ingest", side_effect=[None, FULL]), self.assertRaises(OSError):
            vulns.build_index(self.zip(3), db, "Debian:13")
        with mock.patch.object(os, "replace", side_effect=FULL), self.assertRaises(OSError):
            vulns.build_index(self.zip(3), db, "Debian:13")
        self.assertEqual(Path(db).read_bytes(), before)
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith("osv.sqlite.")], [])
        self.assertEqual(vulns.build_index(self.zip(3), db, "Debian:13"), 3)


class Versions(Isolated):
    def test_a_version_that_does_not_reach_the_disk_is_not_one(self):
        root = os.path.join(self.dir, "datos")
        os.makedirs(root)
        Path(root, "a.txt").write_text("hola")
        b = {"kind": "copies", "root": root}
        for fail in (mock.patch.object(recovery, "_to_disk", side_effect=OSError(errno.EIO, "Input/output error")),
                     mock.patch.object(recovery._IndexWriter, "close",
                                       side_effect=sqlite3.OperationalError("database or disk is full"))):
            with fail:
                name, why = recovery.take(b, time.time())
            self.assertIsNone(name)
            self.assertIn("no se pudo escribir en el disco", why)
            base = recovery._copies_root() / recovery._rootkey(root)
            self.assertEqual(os.listdir(base), [])
        name, _why = recovery.take(b, time.time())
        self.assertEqual((base / name / "data" / "a.txt").read_text(), "hola")


class Witnessed(Isolated):
    def test_the_lines_that_did_not_fit_are_sent_again_and_kept_once(self):
        w = witness_server.Witness(Path(self.dir) / "witness", notify_fn=lambda *a, **k: None, now_fn=time.time, quiet=True)
        self.broken = False

        def route(url, pin, path, obj, timeout=10):
            obj = json.loads(json.dumps(obj))
            if path == "/v1/pair":
                status, out = w.pair(obj, "192.0.2.1")
            elif self.broken:
                with mock.patch.object(config, "append_line", side_effect=FULL):
                    try:
                        status, out = w.beat(obj)
                    except OSError:
                        status, out = 500, {}
            else:
                status, out = w.beat(obj)
            return {**out, "_status": status, "ok": out.get("ok", status == 200)}
        self.enter(mock.patch.object(witness, "post", route))
        witness._guard.update(last_sweep=time.time(), sweeps=1, interval=30, enforce=True)
        response.record({"kind": "incident", "sev": "low", "detail": "uno"})
        got = witness.pair("https://192.0.2.9:8443", "00" * 32, witness_server.new_code(Path(self.dir) / "witness"), name="casa")
        witness.beat_once()
        copy = w._copy_path(got["agent"])
        before = copy.read_bytes()
        response.record({"kind": "incident", "sev": "low", "detail": "dos"})
        self.broken = True
        witness.beat_once()
        self.assertEqual(copy.read_bytes(), before)
        self.broken = False
        witness.beat_once()
        rows = [json.loads(x) for x in copy.read_bytes().splitlines()]
        seqs = [r["logchain"]["seq"] for r in rows if isinstance(r.get("logchain"), dict)]
        self.assertEqual(seqs, sorted(set(seqs)))
        self.assertEqual([r["detail"] for r in rows if r.get("detail") in ("uno", "dos")].count("dos"), 1)


class Rotation(Isolated):
    def setUp(self):
        super().setUp()
        self.enter(mock.patch.dict(logchain._rot_backoff, until=0.0, fails=0))   # la espera tras un fallo es de cada prueba

    def test_a_new_log_whose_name_is_not_safe_yet_goes_on_and_is_finished_later(self):
        log = config.state_dir() / "incidents.jsonl"
        self.enter(mock.patch.multiple(logchain, ROTATE_BYTES=1500, ROTATE_MIN_BYTES=600, ROTATE_KEEP=12))
        real, broken = config._fsync_dir, [True]

        def sync(d):
            if broken[0] and Path(d) == log.parent and logchain.rotated_files(log):
                raise OSError(errno.EIO, "")
            return real(d)
        with mock.patch.object(config, "_fsync_dir", sync):
            for i in range(14):
                response.record({"kind": "incident", "sev": "low", "detail": f"cosa {i:03d}"})
            broken[0] = False
            for i in range(14, 18):
                response.record({"kind": "incident", "sev": "low", "detail": f"cosa {i:03d}"})
        rep = logchain.verify(log, history=True)
        self.assertTrue(rep["ok"], rep["problems"])
        details = [json.loads(x).get("detail") for f in [*logchain.rotated_files(log), log] for x in Path(f).read_bytes().splitlines()]
        self.assertEqual([d for d in details if str(d).startswith("cosa ")], [f"cosa {i:03d}" for i in range(18)])

    def test_if_the_old_log_is_back_after_a_cut_it_goes_on_from_there(self):
        """El nombre nuevo no llegó al disco y el corte devuelve el registro de antes, entero: no es una manipulación."""
        log = config.state_dir() / "incidents.jsonl"
        self.enter(mock.patch.multiple(logchain, ROTATE_BYTES=1500, ROTATE_MIN_BYTES=600, ROTATE_KEEP=12))
        real = config._fsync_dir

        def sync(d):
            if Path(d) == log.parent and logchain.rotated_files(log):
                raise OSError(errno.EIO, "")
            return real(d)
        with mock.patch.object(config, "_fsync_dir", sync):
            n = 0
            while not logchain.rotated_files(log):
                response.record({"kind": "incident", "sev": "low", "detail": f"cosa {n:03d}"})
                n += 1
        os.replace(logchain.rotated_files(log)[0], log)      # el corte: el nombre vuelve a ser el del registro de antes
        for i in range(2):
            response.record({"kind": "incident", "sev": "low", "detail": f"tras el corte {i}"})
        rep = logchain.verify(log, history=True)
        self.assertTrue(rep["ok"], rep["problems"])
        details = [json.loads(x).get("detail") for p in [*logchain.rotated_files(log), log]
                   for x in p.read_bytes().splitlines()]     # la segunda puede caer ya en el fichero siguiente
        self.assertEqual([d for d in details if str(d).startswith("tras")], ["tras el corte 0", "tras el corte 1"])


class GateState(_cuentas_fake._Gate):
    def test_what_the_gate_wrote_is_not_taken_for_someone_else_s(self):
        """El estado quedó en su sitio, pero el disco no confirmó su nombre: no está guardado, y tampoco lo cambió nadie."""
        self.start()
        self.assertEqual(self.login("mperez", _cuentas_fake.KEY), "mperez")
        path = config.state_dir() / accounts.GATE_STATE
        real, broken = config._fsync_dir, [True]

        def sync(d):
            if broken[0] and Path(d) == path.parent:
                raise OSError(errno.EIO, "")
            return real(d)
        with mock.patch.object(config, "_fsync_dir", sync), mock.patch("sys.stdout"):
            self.k.auth["counters"] = {**self.k.auth["counters"], "otra": 7}
            self.assertFalse(self.k._persist_auth())
            self.assertEqual(config.read_json(path)["counters"]["otra"], 7)
            self.k.events.clear()
            self.k.watch_auth_file()
            self.assertEqual([e for e in self.k.events if e["action"] == "self_state_tampered" and what(e) == ["gate-auth.json"]], [])
            self.assertIsNotNone(self.k.auth_unsaved)
            broken[0] = False
            self.assertTrue(self.k._persist_auth())
        self.k.watch_auth_file()
        self.assertEqual([e for e in self.k.events if e["action"] == "self_state_tampered"], [])
        self.assertIsNone(self.k.auth_unsaved)


def what(event) -> list:
    return list(event.get("what") or [])


if __name__ == "__main__":
    unittest.main()
