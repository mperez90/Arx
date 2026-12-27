"""Pista Q · R6 — presupuestos de recursos en CI (plan maestro §2).

Pruebas sin VM, con dobles, que FALLAN si un barrido en reposo pasa de su presupuesto. Cada umbral va por
debajo de lo medido por la pista I en Lima y se justifica aquí y en DevelopDocs/pistas/q/r6-presupuestos.md.

Lo cubierto en otro sitio (no se duplica):
  - subprocesos / scopes de dpkg por barrido → `tests/test_pkgdb.py`
    (`test_thirty_minutes_of_idle_sweeps_cost_at_most_one_inventory`: 60 barridos en reposo = 1 inventario).

Aquí:
  - B1 lecturas de fichero de integridad por barrido en reposo (la caché de bf72497): 0 relecturas;
  - B2 líneas de log / incidentes por barrido en reposo: 0 (sin desviación no se registra nada);
  - B3 memoria: las cachés (`pkgdb._owner_cache`, `guard._postponed`, `integrity._cache`) quedan acotadas.

Ejecutar:  python3 -m pytest tests/test_budgets.py -q
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, integrity, keptcontent, memint, pkgdb  # noqa: E402
import _settled  # noqa: E402

# Umbrales (todos por debajo de lo medido en Lima por I: ~100 ficheros leídos y ~1000 líneas/h → objetivo 0 en reposo)
IDLE_FILE_READS = 0      # tras calentar, un barrido sin cambios no relee NINGÚN fichero (si no, la caché no sirve)
IDLE_RECORDS = 0         # sin desviación de la base, cero incidentes (cada uno sería una línea de journal)


def _no_writers(path, since):
    return []


class IntegrityReadBudget(unittest.TestCase):
    """B1: la caché por fichero evita releer/hashear en cada barrido. En reposo, 0 lecturas completas."""

    def setUp(self):
        integrity.clear_cache()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.files = []
        for i in range(12):  # un número realista de ficheros vigilados en un grupo
            p = os.path.join(self.d, f"f{i}")
            open(p, "w").write(f"nobody ALL=(ALL) NOPASSWD: /bin/x{i}\n")
            self.files.append(p)
        self.groups = {"sudoers_d": list(self.files)}

    def _count_reads(self, fn):
        reads = []
        real = integrity.state
        with mock.patch.object(integrity, "groups", lambda: self.groups), \
             mock.patch.object(integrity, "state", lambda p, g: reads.append(p) or real(p, g)):
            fn()
        return reads

    def test_idle_sweep_rereads_no_files(self):
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        warm = self._count_reads(lambda: integrity.snapshot(cached=True, writers=_no_writers))
        self.assertEqual(len(warm), len(self.files))  # el primero sí lee todo (ancla)
        idle = self._count_reads(lambda: integrity.snapshot(cached=True, writers=_no_writers))
        self.assertLessEqual(len(idle), IDLE_FILE_READS,
                             f"un barrido en reposo releyó {len(idle)} ficheros (presupuesto {IDLE_FILE_READS})")

    def test_a_single_changed_file_costs_exactly_one_read(self):
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        self._count_reads(lambda: integrity.snapshot(cached=True, writers=_no_writers))  # calentar
        import time as _t
        _t.sleep(0.01)
        open(self.files[3], "w").write("nobody ALL=(ALL) NOPASSWD: /bin/evil\n")  # uno cambia
        idle = self._count_reads(lambda: integrity.snapshot(cached=True, writers=_no_writers))
        self.assertEqual(len(idle), 1, "solo el fichero que cambió debe releerse")


class IdleRecordsBudget(unittest.TestCase):
    """B2: sin desviación de la base, el barrido no registra ningún incidente (cada uno = una línea de journal)."""

    def test_no_drift_no_findings(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "sudoers")
        open(p, "w").write("root ALL=(ALL) ALL\n")
        with mock.patch.object(integrity, "groups", lambda: {"sudoers_d": [p]}):
            sealed, _ = integrity.snapshot()
            now, _ = integrity.snapshot()
            findings, adopt = integrity.drift(sealed, now)
        self.assertEqual(len(findings), IDLE_RECORDS,
                         f"un barrido en reposo produjo {len(findings)} hallazgos (presupuesto {IDLE_RECORDS})")

    def test_baseline_compare_is_quiet_when_nothing_moved(self):
        # instantánea mínima a mano (no `baseline.snapshot()`, que llamaría a ss/systemctl): el punto es que
        # comparar la base contra lo mismo que aprendió no produzca desviaciones.
        snap = {"at": "t", "sets": {"executables": ["/usr/bin/sshd"], "listen_ports": ["tcp 22 all"],
                                    "services": ["ssh.service"], "login_users": ["root"]}, "gauges": {}}
        base = baseline.new_baseline()
        with mock.patch.object(baseline, "integrity_fingerprint", lambda include_suid=True: {}):
            baseline.fold(base, snap, check_integrity=False)
        base["meta"]["sealed"] = True
        anomalies = baseline.compare(base, snap)  # la misma instantánea contra la base
        self.assertEqual(anomalies, [])


class CacheMemoryBudget(unittest.TestCase):
    """B3: las cachés no crecen sin límite por más que el barrido las use."""

    def test_pkgdb_owner_cache_is_bounded(self):
        pkgdb.clear()
        cap = 50  # misma lógica de expulsión LRU, con un tope pequeño para que la prueba sea rápida
        with mock.patch.object(pkgdb, "CACHE_MAX", cap), \
             mock.patch.object(pkgdb, "generation", lambda: "g1"), \
             mock.patch.object(pkgdb, "_search", lambda paths, dpkg_host: {}):
            for i in range(cap + 200):  # pedir muchas más rutas que el tope
                pkgdb.owners([f"/x/{i}"])
        self.assertLessEqual(len(pkgdb._owner_cache), cap,
                             f"_owner_cache creció a {len(pkgdb._owner_cache)} (tope {cap})")

    def test_integrity_cache_drops_unwatched_paths(self):
        integrity.clear_cache()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        a, b = os.path.join(d, "a"), os.path.join(d, "b")
        open(a, "w").write("x\n"); open(b, "w").write("y\n")
        with mock.patch.object(integrity, "groups", lambda: {"sudoers_d": [a, b]}):
            integrity.snapshot(cached=True, writers=_no_writers)
        self.assertEqual(set(integrity._cache), {a, b})
        with mock.patch.object(integrity, "groups", lambda: {"sudoers_d": [a]}):  # b deja de vigilarse
            integrity.snapshot(cached=True, writers=_no_writers)
        self.assertEqual(set(integrity._cache), {a}, "lo que ya no se vigila no debe quedar en la caché")


class MemoryOfServicesBudget(unittest.TestCase):
    """0.1.3 · memint: en reposo no abre la memoria de nadie, y lo que recuerda de los ficheros tiene tope."""

    def setUp(self):
        memint.reset()
        self.addCleanup(memint.reset)

    def test_an_idle_sweep_examines_nothing(self):
        done = []

        class Look:
            proc, diffs, libs, extra, started, whole, moved, loaded = mock.Mock(), [], [], [], 1.0, True, False, 1

            def __init__(self, pid, *_a):
                done.append(pid)

            def advance(self, _end):
                return True

            def close(self):
                pass
        with mock.patch.object(memint.platform, "machine", lambda: "x86_64"), \
                mock.patch.object(memint.os.path, "exists", lambda _p: True), \
                mock.patch.object(memint, "_listeners", lambda: set(range(100, 140))), \
                mock.patch.object(memint, "_exe", lambda pid: "/usr/sbin/nginx"), \
                mock.patch.object(memint, "_same", lambda *_a: True), \
                mock.patch.object(memint, "CPU_PER_SWEEP_S", 60.0), \
                mock.patch.object(memint.proctable, "pids", lambda: list(range(100, 140))), \
                mock.patch.object(memint.proctable, "stat_fields", lambda pid: ["0"] * 21), \
                mock.patch.object(memint, "Look", Look):
            memint.sweep({}, 0.0)
            self.assertEqual(len(done), 40)
            for i in range(1, 50):
                memint.sweep({}, 5.0 * i)
            self.assertEqual(len(done), 40, "un proceso que no ha cambiado no se vuelve a mirar hasta su repaso")
            memint.sweep({}, memint.REVIEW_S + 1)
            self.assertEqual(len(done), 80)

    def test_what_a_sweep_may_take(self):
        self.assertLess(memint.CPU_PER_SWEEP_S + memint.SLICE_MIN_S, 0.06)

    def test_what_it_remembers_is_bounded(self):
        class Elf:
            def size(self):
                return 1 << 20
        limit = memint.ELF_BYTES >> 20
        for n in range(limit * 4):
            memint._keep(("f", n), Elf())
            memint._keep(("f", n), Elf())   # el mismo otra vez no cuenta dos
        self.assertEqual((len(memint._elfs), memint._state["held"]), (limit, memint.ELF_BYTES))
        for known, cap in ((memint._verdicts, memint.VERDICT_MAX), (memint._shas, memint.SHAS_MAX)):
            for n in range(cap * 2):
                memint._remember(known, n, "ok", cap)
            self.assertEqual(len(known), cap)



class KeptContentBudget(unittest.TestCase):
    """0.1.3 · keptcontent: lo leído por barrido en reposo. Medido en Debian 13 con dockerd (1164 ficheros, 422 MB): 9 MB y
    7-11 ms de CPU por barrido de media, un 0,03 % de un núcleo; con todo en la caché, lo que mide la primera prueba."""

    MB = 1 << 20

    def setUp(self):
        keptcontent.reset()
        self.addCleanup(keptcontent.reset)

    def _files(self, n, size, turn):
        start = len(keptcontent._files)
        keptcontent._files.update({f"/f{i}": {"path": f"/f{i}", "kind": keptcontent.LIBRARY, "via": None, "pids": set(),
                                              "at": None, "born": 0.0, "size": size, "round": turn}
                                   for i in range(start, start + n)})

    def test_what_an_idle_sweep_reads(self):
        self._files(1100, self.MB // 8, keptcontent.ROUND_S)      # bibliotecas y guiones: 137 MB
        self._files(40, 7 * self.MB, keptcontent.PROGRAMS_S)      # programas de servicios: 280 MB
        read, now = [], 0.0
        while now < 7200:
            keys = keptcontent._batch(now, 30.0 if now else 0.0)
            read.append(sum(keptcontent._files[k]["size"] for k in keys))
            for k in keys:
                keptcontent._files[k]["at"] = now
            now += 30.0
        late = read[len(read) // 2:]
        self.assertLess(sum(late) / len(late), 24 * self.MB)
        self.assertLess(max(read), 40 * self.MB)

    def test_a_sweep_has_a_limit_however_many_there_are(self):
        for via, turn in ((None, keptcontent.ROUND_S), (None, keptcontent.PROGRAMS_S), ((7, "1-2"), keptcontent.ROUND_S),
                          ((7, "1-2"), keptcontent.PROGRAMS_S)):
            before = set(keptcontent._files)
            self._files(3000, self.MB, turn)
            for k in set(keptcontent._files) - before:
                keptcontent._files[k]["via"] = via
        for now in (300.0, 1300.0, 9000.0):
            read = sum(keptcontent._files[k]["size"] for k in keptcontent._batch(now, 30.0))
            self.assertLessEqual(read, keptcontent.SWEEP_BYTES + 4 * self.MB)

    def test_what_the_accounts_cost_is_their_size(self):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i in range(60):
                paths.append(os.path.join(d, f"f{i}"))
                with open(paths[-1], "w") as f:
                    f.write("x" * 1000)
            with mock.patch.object(keptcontent, "account_paths", lambda: paths), \
                    mock.patch.object(keptcontent, "from_disk", lambda fd, size: None), \
                    mock.patch.object(keptcontent.pc, "evict", lambda fd, size: False), \
                    mock.patch.object(keptcontent.statsig, "_clock", lambda: __import__("time").time_ns() + 10 ** 12):
                keptcontent.check_accounts()
                before = keptcontent._state["bytes"]
                keptcontent.check_accounts()
            self.assertEqual(keptcontent._state["bytes"] - before, 60 * 1000)

    def test_its_limits(self):
        self.assertLessEqual(keptcontent.SWEEP_BYTES, 128 * self.MB)
        self.assertLessEqual(keptcontent.ROUND_S, 300)

class FileServerBudget(unittest.TestCase):
    """Un servidor de ficheros en reposo: un smbd de 140 zonas ya mirado, un registro de incidentes grande y una raíz
    copiada que no cambió."""

    def test_a_worker_already_looked_at_costs_one_question_per_file(self):
        from arx.modules import fusefence, smbprobe
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        libs = []
        for i in range(35):
            libs.append(os.path.join(d, f"libsamba{i}.so"))
            open(libs[-1], "w").close()
        zones = [[f"{n:x}000-{n:x}fff".encode(), b"r-xp", b"0", b"fd:01", str(os.stat(p).st_ino).encode(), p.encode()]
                 for n, p in enumerate(p for p in libs for _ in range(4))]
        self.assertEqual(len(zones), 140)
        asked = []
        with mock.patch.object(fusefence, "safe_stat", lambda p: asked.append(p) or os.stat(p)), \
                mock.patch.object(fusefence, "stat_proc_exe", lambda pid: os.stat(libs[0])), \
                mock.patch.object(smbprobe, "_start", lambda pid: 1), \
                mock.patch.object(smbprobe, "_exe", lambda pid: "/usr/sbin/smbd"), \
                mock.patch.object(pkgdb, "generation", lambda: 1), \
                mock.patch.object(smbprobe.statsig, "racy", lambda key: False):
            self.assertIsNotNone(smbprobe._trust_key(7, zones))
        self.assertEqual(sorted(asked), sorted(libs))

    def test_the_incident_log_is_read_by_what_was_added(self):
        import json
        from arx.modules import logchain
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "incidents.jsonl")
        with open(path, "w", newline="\n") as f:
            for i in range(5000):
                f.write(json.dumps({"kind": "incident", "detail": "x" * 200, "logchain": {"seq": i, "prev": "-"}}) + "\n")
        log = logchain.Follower(("config_changed",))
        log.records(path)
        self.assertGreater(log.read, 1_000_000)
        was = log.read
        for _ in range(10):
            log.records(path)
        self.assertLess(log.read - was, 10 * 1024)

    def test_a_root_that_did_not_change_opens_nothing_and_writes_nothing(self):
        import pathlib
        from arx.modules import recovery
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        root, out = os.path.join(d, "datos"), pathlib.Path(d, "copias")
        for i in range(300):
            os.makedirs(os.path.join(root, f"c{i % 10}"), exist_ok=True)
            open(os.path.join(root, f"c{i % 10}", f"f{i}"), "w").close()
        b = {"root": root, "kind": "copies"}
        opened, linked, real_open, real_link = [], [], os.open, os.link
        with mock.patch.object(recovery, "_copies_root", lambda: out), mock.patch.object(recovery, "RACY_S", -1.0), \
                mock.patch.object(recovery, "_disk_budget", lambda *a: 1 << 30):
            recovery.copy_version(b, "arx-20261224T000000", {})
            with mock.patch.object(recovery.os, "open", lambda p, *a, **k: opened.append(str(p)) or real_open(p, *a, **k)), \
                    mock.patch.object(recovery.os, "link", lambda *a, **k: linked.append(a) or real_link(*a, **k)):
                self.assertTrue(recovery.still_same(b, "arx-20261224T000000", {}))
                self.assertEqual((linked, [p for p in opened if os.path.basename(p).startswith("f")]), ([], []))
                # con uno nuevo, se abre ese y los demás se enlazan sin abrirlos
                open(os.path.join(root, "c0", "nuevo"), "w").close()
                self.assertFalse(recovery.still_same(b, "arx-20261224T000000", {}))
                recovery.copy_version(b, "arx-20261224T000001", {})
                self.assertEqual(len(linked), 300)
                self.assertEqual({p for p in opened if p.startswith(root) and os.path.isfile(p)},
                                 {os.path.join(root, "c0", "nuevo")})


class WhatAnIdleServerCosts(unittest.TestCase):
    """Consumo en reposo: lo que se mira en un barrido sin cambios y las veces por segundo que despierta cada hilo."""

    SWEEPS = 20          # diez minutos

    def setUp(self):
        _settled.start(self)
        integrity.clear_cache()
        self.addCleanup(integrity.clear_cache)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_what_a_sweep_without_changes_asks_of_the_watched_files(self):
        files = [os.path.join(self.d, f"f{i}") for i in range(200)]
        for p in files:
            with open(p, "w") as f:
                f.write(p)
        with mock.patch.object(integrity, "groups", lambda: {"cron": list(files)}):
            for _ in range(2):
                integrity.snapshot()
            asked, opened, real_stat, real_open = [], [], os.lstat, os.open
            with mock.patch.object(os, "lstat", lambda p, *a, **k: asked.append(p) or real_stat(p, *a, **k)), \
                    mock.patch.object(os, "open", lambda p, *a, **k: opened.append(p) or real_open(p, *a, **k)):
                for _ in range(self.SWEEPS):
                    integrity.snapshot()
        mine = [p for p in opened if p in set(files)]
        self.assertEqual(mine, [])
        self.assertLessEqual(len([p for p in asked if p in set(files)]), 2 * len(files) * self.SWEEPS)

    def test_the_signature_of_many_places_is_one_question_for_each(self):
        from arx.modules import sweepwatch
        paths = [os.path.join(self.d, f"g{i}") for i in range(100)]
        for p in paths:
            open(p, "w").close()
        asked, real = [], os.lstat
        with mock.patch.object(os, "lstat", lambda *a, **k: asked.append(a) or real(*a, **k)):
            sweepwatch.files(*paths)
        self.assertEqual(len(asked), len(paths))

    def test_how_often_each_thread_wakes(self):
        """Los que miran cada tanto porque nadie les avisa: entre todos, como mucho estas veces por segundo."""
        from arx.modules import canaryops, gate, gatecalm, ransomware
        guard = 1000 / ransomware.POLL_MS + 1 / canaryops.BEAT_S
        kernel = 1000 / gate.POLL_MS + 1 / gate.LIMITS_EVERY_S + 1 / gate.VIGIL_EVERY_S + 1 / gate.THREADS_EVERY_S
        self.assertLessEqual(guard, 2.1)
        self.assertLessEqual(kernel, 5.5)
        self.assertGreaterEqual(gatecalm.CALM_S, 20)          # la vuelta entera del gate, sin cambios
        self.assertLessEqual(gatecalm.CALM_S, 300)


if __name__ == "__main__":
    unittest.main()
