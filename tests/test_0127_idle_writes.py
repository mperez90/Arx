"""rc12 · en reposo, Arx no escribe en el disco lo que no cambió.

fanotify en el disco raíz de f-d13 (rc11, 3 min en reposo): 0,84 cierres de escritura por segundo, el 99 % del propio
Arx, y cada uno despierta al gate (que vigila los discos de datos contra ransomware). La mitad eran ficheros de
bloqueo abiertos para escribir sin escribir nada (`.state.lock`: 81 en 3 min) y otro cuarto el cursor de auditd
reescrito con el mismo valor."""
import fcntl
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import sensors  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.object(config, "state_dir", lambda: Path(self.d))
        p.start()
        self.addCleanup(p.stop)


class LockFiles(Base):
    def test_the_lock_is_taken_without_opening_the_file_for_writing(self):
        flags = []
        real = os.open

        def spy(path, fl, *a):
            if str(path).endswith(".lock"):
                flags.append(fl)
            return real(path, fl, *a)
        with mock.patch.object(config.os, "open", spy):
            with config.locked():
                pass
        self.assertEqual(len(flags), 1)
        self.assertEqual(flags[0] & (os.O_WRONLY | os.O_RDWR), 0)

    def test_and_it_still_excludes_everyone_else(self):
        with config.locked():
            other = os.open(Path(self.d) / ".state.lock", os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(other)
        other = os.open(Path(self.d) / ".state.lock", os.O_RDONLY)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)      # suelto: ya se puede
        finally:
            os.close(other)


class AuditCursor(Base):
    def setUp(self):
        super().setUp()
        self.log = os.path.join(self.d, "audit.log")
        with open(self.log, "w") as f:
            f.write("type=DAEMON_START msg=audit(1797000000.000:1): op=start\n")
        for obj, name, value in ((sensors, "AUDIT_LOG", self.log),
                                 (sensors, "AUDIT_CONF", os.path.join(self.d, "no-auditd.conf"))):
            q = mock.patch.object(obj, name, value)
            q.start()
            self.addCleanup(q.stop)
        sensors._audit_pending.clear()
        self.addCleanup(sensors._audit_pending.clear)
        self.saves = []
        real = sensors._audit_save
        q = mock.patch.object(sensors, "_audit_save", lambda *a: self.saves.append(a) or real(*a))
        q.start()
        self.addCleanup(q.stop)

    def test_an_unchanged_cursor_is_not_written_again(self):
        sensors._audit_poll()                          # el punto de partida
        n = len(self.saves)
        for _ in range(5):
            sensors._audit_poll()
        self.assertEqual(len(self.saves), n)

    def test_new_lines_move_it(self):
        sensors._audit_poll()
        n = len(self.saves)
        with open(self.log, "a") as f:
            f.write("type=USER_LOGIN msg=audit(1797000001.000:2): pid=1 uid=0 res=success\n")
        with mock.patch.object(sensors.time, "time", lambda: 1797009999.0):
            sensors._audit_poll()
        self.assertEqual(len(self.saves), n + 1)
        self.assertEqual(self.saves[-1][2], os.path.getsize(self.log))

    def test_the_cursor_is_replaced_whole_and_synced(self):
        cur = Path(self.d) / sensors.AUDIT_TAIL_STATE
        os.mkdir(str(cur) + ".tmp")        # un resto con nombre fijo no estorba: cada escritura usa su temporal
        synced = []
        real = os.fsync
        with mock.patch.object(config.os, "fsync", lambda fd: synced.append(fd) or real(fd)):
            sensors._audit_save(1, 2, 3)
        self.assertEqual(json.loads(cur.read_text()), {"dev": 1, "ino": 2, "off": 3})
        self.assertTrue(synced)


def _isolate_env(test):
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    env = {"ARX_CONFIG_DIR": os.path.join(d, "cfg"), "ARX_STATE_DIR": os.path.join(d, "state")}
    p = mock.patch.dict(os.environ, env)
    p.start()
    test.addCleanup(p.stop)
    config._dirs.clear()
    test.addCleanup(config._dirs.clear)
    return d


def _scan(ip):
    return {"sev": "med", "kind": "port_scan", "detail": f"escaneo desde {ip}", "why": "w",
            "target": {"ip": ip}, "set": "net", "item": ip}


class FindingsParsedOnce(unittest.TestCase):
    """findings.json se releía y analizaba entero por cada hallazgo de cada barrido (en el señuelo, 283 entradas y
    111 KB tras 5 días; ~57 más al día)."""
    def setUp(self):
        _isolate_env(self)
        from arx.modules import response, statsig
        self.r = response
        self.r._pending_seen.clear()
        self.addCleanup(self.r._pending_seen.clear)
        self.r._findings_cache.update(sig=None, data=None)
        q = mock.patch.object(statsig, "_clock", lambda: 10 ** 30)   # todo asentado (sin la regla «racy»)
        q.start()
        self.addCleanup(q.stop)
        self.reads = []
        real = config.read_json
        q = mock.patch.object(self.r.config, "read_json",
                              lambda path, default=None: (self.reads.append(1) if str(path) == str(
                                  self.r._findings_path()) else None) or real(path, default))
        q.start()
        self.addCleanup(q.stop)
        self.f = {"sev": "med", "kind": "listen_ports", "detail": "puerto nuevo: tcp 127.0.0.1:631", "why": "w",
                  "target": {"port": 631, "proto": "tcp", "exposed": "local"}, "set": "listen_ports",
                  "item": "tcp:631"}
        self.fp = self.r.fingerprint(self.f)

    def handle(self):
        return self.r.handle(self.f, enforce=False, cfg={})

    def test_an_unchanged_file_is_parsed_once(self):
        self.handle()
        n = len(self.reads)
        for _ in range(5):
            self.assertFalse(self.handle()["new"])
        self.assertLessEqual(len(self.reads) - n, 1)
        self.r.flush_seen()
        self.assertEqual(json.loads(open(self.r._findings_path()).read())[self.fp]["seen"], 6)   # la cuenta, exacta

    def test_a_hit_copies_only_what_handle_changes_and_never_touches_the_cache(self):
        """Copiar cada entrada en cada acierto costaba casi lo mismo que releer el fichero (cientos de entradas en un
        servidor expuesto): ahora se copia solo la entrada que se toca, y lo guardado en la caché no cambia nunca."""
        self.handle()
        self.handle()
        cached = self.r._findings_cache["data"]
        before = json.dumps(cached, sort_keys=True)
        for _ in range(3):
            self.handle()
        self.r.settle_state(set(), {"ports"})
        self.assertEqual(json.dumps(self.r._findings_cache["data"] or cached, sort_keys=True) if
                         self.r._findings_cache["data"] is cached else before, before)
        self.assertEqual(json.dumps(cached, sort_keys=True), before)       # el objeto guardado, intacto

    def test_a_change_from_another_process_is_read(self):
        self.handle()
        self.handle()
        path = self.r._findings_path()
        data = json.loads(open(path).read())
        data[self.fp]["gone_at"] = "2026-12-01T00:00:00+00:00"         # la CLI (otro proceso) la marcó
        tmp = str(path) + ".x"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, path)
        out = self.handle()
        self.assertTrue(out["new"])                                     # vuelve: lo de disco manda
        self.assertIn("reappeared", out)


class FindingsPruned(unittest.TestCase):
    def setUp(self):
        _isolate_env(self)
        from arx.modules import response
        self.r = response
        self.r._pending_seen.clear()
        self.addCleanup(self.r._pending_seen.clear)
        self.r._findings_cache.update(sig=None, data=None)
        self.r._pruned_at[0] = -self.r.PRUNE_EVERY_S   # como al arrancar (un runner recién encendido: monotonic < 1 h)

    def entry(self, ip, last, **k):
        fp = self.r.fingerprint(_scan(ip))
        return fp, {"first_seen": last, "last_seen": last, "seen": 3, "kind": "port_scan", "ip": ip, **k}

    def test_old_internet_noise_goes_and_what_matters_stays(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        old, recent = "2026-11-01T00:00:00+00:00", "2026-12-10T00:00:00+00:00"
        rows = dict([self.entry("203.0.113.1", old), self.entry("203.0.113.2", recent),
                     self.entry("203.0.113.3", old), self.entry("203.0.113.4", old),
                     self.entry("203.0.113.5", old, human_cleared=True)])
        fps = list(rows)
        rows["exe"] = {"first_seen": old, "last_seen": old, "seen": 1, "kind": "executables", "ip": None}
        config.write_json(self.r._findings_path(), rows)
        config.write_json(self.r._blocks_path(), [{"fp": fps[2], "until": "2099-01-01T00:00:00+00:00"}])
        config.write_json(self.r._pending_path(), [{"id": fps[3][:6], "kind": "port_scan"}])
        self.r.settle_state(set(), set(), now=now)
        kept = json.loads(open(self.r._findings_path()).read())
        self.assertNotIn(fps[0], kept)                  # 41 días sin verse, sin bloqueo ni decisión: fuera
        for fp in fps[1:]:
            self.assertIn(fp, kept)                     # reciente · bloqueada · pendiente · revisada por alguien
        self.assertIn("exe", kept)                      # lo del host (sin IP) no se poda

    def test_at_most_once_an_hour(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        config.write_json(self.r._findings_path(), dict([self.entry("203.0.113.9", "2026-11-01T00:00:00+00:00")]))
        with mock.patch.object(self.r, "_mono", lambda: 5000.0):
            self.r.settle_state(set(), set(), now=now)
        config.write_json(self.r._findings_path(), dict([self.entry("203.0.113.8", "2026-11-01T00:00:00+00:00")]))
        with mock.patch.object(self.r, "_mono", lambda: 5000.0 + 60):
            self.r.settle_state(set(), set(), now=now)
        self.assertEqual(len(json.loads(open(self.r._findings_path()).read())), 1)   # aún no tocaba


if __name__ == "__main__":
    unittest.main()
