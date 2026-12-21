"""M5.4 · costes que no dependen de la cadencia (`DevelopDocs/m5-eventos-plan.md`).

(1) Un hallazgo persistente que nadie acepta se enriquecía y pasaba por `response.handle` en cada barrido (con su `fsync` del
estado): 0,078 % de un núcleo en u24. Ahora lo ya visto e idéntico no se re-enriquece (si su procedencia está probada y nada
de lo que la prueba ha cambiado) ni se reescribe el estado por contar una vista más: el recuento y la hora se acumulan en
memoria y se vuelcan a disco cada minuto, o en cuanto algo cambia de verdad, o al salir; quien lee desde el proceso los ve al
instante.
(2) `dnswatch.sync` relistaba la tabla y recargaba todas las reglas cada vez que un servicio de vida corta entraba o salía
(0,070 %). Ahora la cadena se comprueba una vez por vida de la tabla, un servicio que entra añade SU regla, uno que sale no
recarga nada, y las reglas muertas se compactan de vez en cuando.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import json
import sys
import tempfile
import threading
import unittest
from unittest import mock
import _settled  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    return d


def _local_port(port=631):
    return {"sev": "med", "kind": "listen_ports", "detail": f"puerto nuevo: tcp 127.0.0.1:{port}", "why": "w",
            "target": {"port": port, "proto": "tcp", "exposed": "local"}, "set": "listen_ports", "item": f"tcp:{port}"}


# ── (1a) response.handle: contar una vista más no reescribe el estado ────────────────────────────────────────
class RepeatedFindingsAreCountedNotRewritten(unittest.TestCase):

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        self.r._pending_seen.clear()
        self.addCleanup(self.r._pending_seen.clear)
        self.now = [1000.0]
        self.writes = []
        real = self.r.config.write_json

        def counting(path, data, **kw):   # 0.1.2: write_json acepta soft=
            if str(path) == str(self.r._findings_path()):
                self.writes.append(json.loads(json.dumps(data)))
            return real(path, data, **kw)
        for obj, name, value in ((self.r, "_mono", lambda: self.now[0]), (self.r.config, "write_json", counting)):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.f = _local_port()
        self.fp = self.r.fingerprint(self.f)

    def handle(self, f=None, **k):
        return self.r.handle(f or self.f, enforce=False, cfg={}, **k)

    def on_disk(self):
        return json.loads(open(self.r._findings_path()).read())

    def test_the_first_sighting_is_written_at_once(self):
        out = self.handle()
        self.assertTrue(out["new"])
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.on_disk()[self.fp]["seen"], 1)

    def test_the_following_sightings_do_not_touch_the_disk(self):
        self.handle()
        for _ in range(50):
            out = self.handle()
            self.assertFalse(out["new"])
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.on_disk()[self.fp]["seen"], 1)     # el disco aún no sabe de las 50…
        self.assertEqual(self.r.load_findings()[self.fp]["seen"], 51)   # …quien lee desde aquí, sí

    def test_everything_is_counted_when_it_is_flushed(self):
        self.handle()
        for _ in range(9):
            self.handle()
        self.r.flush_seen()
        self.assertEqual(self.on_disk()[self.fp]["seen"], 10)
        self.assertEqual(self.r._pending_seen, {})
        n = len(self.writes)
        self.r.flush_seen()           # nada que volcar: nada se escribe
        self.assertEqual(len(self.writes), n)

    def test_a_minute_later_the_count_reaches_the_disk(self):
        self.handle()
        self.handle()
        self.now[0] += self.r.SEEN_FLUSH_S - 1
        self.handle()
        self.assertEqual(len(self.writes), 1)
        self.now[0] += 2
        self.handle()
        self.assertEqual(len(self.writes), 2)
        self.assertEqual(self.on_disk()[self.fp]["seen"], 4)

    def test_the_last_seen_moves_with_the_sightings(self):
        self.handle(now=__import__("datetime").datetime(2026, 11, 23, 10, 0, 0, tzinfo=__import__("datetime").timezone.utc))
        self.handle(now=__import__("datetime").datetime(2026, 11, 23, 10, 5, 0, tzinfo=__import__("datetime").timezone.utc))
        self.assertTrue(self.r.load_findings()[self.fp]["last_seen"].startswith("2026-11-23T10:05"))

    def test_a_change_of_state_is_written_at_once_with_the_exact_count(self):
        self.handle()
        for _ in range(4):
            self.handle()
        with mock.patch.object(self.r, "classify", lambda f: {"tier": 2, "action": "a", "reversible": True, "why": "w"}):
            out = self.handle()
        self.assertIn("PENDIENTE", out["status"])
        self.assertEqual(len(self.writes), 2)
        self.assertEqual(self.on_disk()[self.fp]["seen"], 6)
        self.assertEqual(self.r._pending_seen, {})

    def test_the_incident_of_a_change_is_still_recorded(self):
        self.handle()
        self.handle()
        before = open(self.r._incidents_path()).read().count("\n")
        with mock.patch.object(self.r, "classify", lambda f: {"tier": 2, "action": "a", "reversible": True, "why": "w"}):
            self.handle()
        self.assertEqual(open(self.r._incidents_path()).read().count("\n"), before + 1)

    def test_a_new_finding_flushes_what_was_pending_for_the_others(self):
        self.handle()
        for _ in range(3):
            self.handle()
        other = _local_port(8080)
        self.assertTrue(self.handle(other)["new"])
        disk = self.on_disk()
        self.assertEqual(disk[self.fp]["seen"], 4)
        self.assertEqual(disk[self.r.fingerprint(other)]["seen"], 1)

    def test_other_writers_of_the_state_do_not_count_twice_or_resurrect(self):
        self.handle()
        for _ in range(4):
            self.handle()
        st = self.r.load_findings()                  # lo que ve quien acepta: ya con lo pendiente
        self.assertEqual(st[self.fp]["seen"], 5)
        del st[self.fp]                              # se acepta: desaparece
        self.r._save_findings(st)
        self.assertEqual(self.on_disk(), {})
        self.assertEqual(self.r._pending_seen, {})
        self.assertEqual(self.r.load_findings(), {})
        self.handle()                                 # y si vuelve, es nuevo
        self.assertEqual(self.on_disk()[self.fp]["seen"], 1)

    def test_a_save_after_a_load_keeps_the_count_exactly_once(self):
        self.handle()
        for _ in range(4):
            self.handle()
        st = self.r.load_findings()
        st[self.fp]["note"] = "x"
        self.r._save_findings(st)
        self.assertEqual(self.on_disk()[self.fp]["seen"], 5)
        self.r.flush_seen()
        self.assertEqual(self.on_disk()[self.fp]["seen"], 5)

    def test_pending_of_a_finding_that_was_removed_by_someone_else_is_dropped(self):
        self.handle()
        self.handle()
        open(self.r._findings_path(), "w").write("{}")      # la CLI (otro proceso) lo aceptó
        self.r.flush_seen()
        self.assertEqual(self.on_disk(), {})
        self.assertEqual(self.r._pending_seen, {})

    def test_outcomes_of_a_repeat_are_the_same_as_before(self):
        first = self.handle()
        again = self.handle()
        for key in ("fp", "sev", "detail", "tier", "remediation", "reversible", "finding_kind", "status"):
            self.assertEqual(first[key], again[key], key)
        self.assertFalse(again["new"])

    def test_two_threads_never_lose_a_sighting(self):
        self.handle()
        errors = []

        def work():
            try:
                for _ in range(60):
                    self.handle()
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        threads = [threading.Thread(target=work) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.r.load_findings()[self.fp]["seen"], 1 + 240)
        self.r.flush_seen()
        self.assertEqual(self.on_disk()[self.fp]["seen"], 241)

    def test_a_failure_to_write_keeps_the_count_in_memory(self):
        self.handle()
        for _ in range(3):
            self.handle()
        with mock.patch.object(self.r.config, "write_json", side_effect=OSError("disco lleno")):
            with self.assertRaises(OSError):
                self.r.flush_seen()
        self.assertEqual(self.r.load_findings()[self.fp]["seen"], 4)
        self.r.flush_seen()
        self.assertEqual(self.on_disk()[self.fp]["seen"], 4)

    def test_the_flush_is_registered_for_the_exit_of_the_process(self):
        import glob
        here = self.r.__file__   # response es un paquete (05-B R4): se mira en todos sus submódulos
        files = sorted(glob.glob(os.path.join(os.path.dirname(here), "*.py"))) if here.endswith("__init__.py") \
            else [here]
        text = ""
        for path in files:
            with open(path, encoding="utf-8") as f:
                text += f.read()
        self.assertIn("atexit.register(flush_seen, timeout=EXIT_LOCK_S)", text)   # al salir, con plazo para el cerrojo


# ── (1b) guard._prepare: un hallazgo verificado e idéntico no se vuelve a enriquecer ─────────────────────────
class PreparedFindingsAreRemembered(unittest.TestCase):

    def setUp(self):
        _isolate(self)
        from arx.modules import guard, pkgdb, provenance, recon
        self.g, self.prov, self.pkgdb, self.recon = guard, provenance, pkgdb, recon
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.exe = os.path.join(tmp, "polkitd")
        open(self.exe, "w").write("binario")
        self.calls = {"static": 0, "prov": 0}
        self.verified = True
        self.gen = ["gen-1"]
        self.listen = [frozenset({("tcp", "0100007F:0277", "9001")})]

        def static(f):
            self.calls["static"] += 1
            return f

        def enrich(f):
            self.calls["prov"] += 1
            g = dict(f)
            g["provenance"] = {"verified": self.verified, "package": "polkit", "reason": "ok"}
            if not self.verified:
                g["harm"] = []
            return g
        for obj, name, value in ((guard.sandbox, "enrich_finding", static), (guard.provenance, "enrich", enrich),
                                 (provenance, "_apt_generation", lambda: self.gen[0]),
                                 (recon, "_listen_signature", lambda: self.listen[0])):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        guard._prepared.clear()
        self.addCleanup(guard._prepared.clear)

    def exe_finding(self, **k):
        return {"sev": "low", "kind": "executables", "detail": "ejecutable nuevo", "why": "w",
                "target": {"exe": self.exe}, "set": "executables", "item": self.exe, **k}

    def test_a_verified_executable_is_enriched_once(self):
        _settled.start(self)  # coste en reposo: lo que la prueba escribió lleva tiempo quieto (statsig)
        a = self.g._prepare(self.exe_finding())
        for _ in range(20):
            b = self.g._prepare(self.exe_finding())
        self.assertEqual(self.calls, {"static": 1, "prov": 1})
        self.assertEqual(a, b)
        self.assertTrue(b["provenance"]["verified"])

    def test_what_comes_back_is_a_copy_nobody_can_poison(self):
        self.g._prepare(self.exe_finding())
        got = self.g._prepare(self.exe_finding())
        got["provenance"]["verified"] = False
        got["target"]["exe"] = "/tmp/x"
        again = self.g._prepare(self.exe_finding())
        self.assertTrue(again["provenance"]["verified"])
        self.assertEqual(again["target"]["exe"], self.exe)

    def test_the_file_changing_means_enriching_again(self):
        self.g._prepare(self.exe_finding())
        with open(self.exe, "a") as f:
            f.write("más")
        self.g._prepare(self.exe_finding())
        self.assertEqual(self.calls["prov"], 2)

    def test_the_file_replaced_by_one_of_the_same_size_means_enriching_again(self):
        self.g._prepare(self.exe_finding())
        tmp = self.exe + ".new"
        open(tmp, "w").write("binario")
        os.replace(tmp, self.exe)
        self.g._prepare(self.exe_finding())
        self.assertEqual(self.calls["prov"], 2)

    def test_the_package_database_changing_means_enriching_again(self):
        self.g._prepare(self.exe_finding())
        self.gen[0] = "gen-2"
        self.g._prepare(self.exe_finding())
        self.assertEqual(self.calls["prov"], 2)

    def test_a_finding_that_is_not_proven_is_always_looked_at_again(self):
        self.verified = False
        for _ in range(4):
            self.g._prepare(self.exe_finding())
        self.assertEqual(self.calls["prov"], 4)
        self.assertEqual(self.g._prepared, {})

    def test_an_unanswered_check_is_never_remembered(self):
        def postponed(f):
            self.calls["prov"] += 1
            raise self.prov.NoAnswer("dpkg ocupado")
        with mock.patch.object(self.g.provenance, "enrich", postponed):
            for _ in range(3):
                self.assertTrue(self.g._prepare(self.exe_finding())["postponed"])
        self.assertEqual(self.calls["prov"], 3)

    def test_after_the_time_limit_it_is_enriched_again(self):
        self.g._prepare(self.exe_finding())
        for key, (at, sig, f) in list(self.g._prepared.items()):
            self.g._prepared[key] = (at - self.g.PREPARE_TTL_S - 1, sig, f)
        self.g._prepare(self.exe_finding())
        self.assertEqual(self.calls["prov"], 2)

    def test_a_different_finding_is_a_different_entry(self):
        self.g._prepare(self.exe_finding())
        self.g._prepare(self.exe_finding(sev="high"))
        self.g._prepare(self.exe_finding(detail="otra cosa"))
        self.assertEqual(self.calls["prov"], 3)
        self.assertEqual(len(self.g._prepared), 3)

    def test_the_memory_is_bounded(self):
        for i in range(self.g.PREPARE_MAX + 40):
            self.g._prepare(self.exe_finding(detail=f"d{i}"))
        self.assertLessEqual(len(self.g._prepared), self.g.PREPARE_MAX)

    def test_without_enrichment_nothing_is_remembered_or_used(self):
        self.g._prepare(self.exe_finding())
        out = self.g._prepare(self.exe_finding(), enrich=False)
        self.assertNotIn("provenance", out)
        self.assertEqual(self.calls["prov"], 1)

    def test_a_missing_file_is_never_remembered(self):
        os.unlink(self.exe)
        for _ in range(3):
            self.g._prepare(self.exe_finding())
        self.assertEqual(self.calls["prov"], 3)

    def test_a_relative_or_empty_path_is_never_remembered(self):
        for exe in ("", "polkitd", "relativo/x"):
            f = self.exe_finding()
            f["target"] = {"exe": exe}
            self.g._prepare(f)
            self.g._prepare(f)
        self.assertEqual(self.g._prepared, {})

    def test_a_listening_port_is_remembered_while_nothing_listening_changes(self):
        f = _local_port()
        a = self.g._prepare(f)
        for _ in range(5):
            self.g._prepare(f)
        self.assertEqual(self.calls["prov"], 1)
        self.listen[0] = frozenset({("tcp", "0100007F:0277", "9002")})     # otro socket: otro dueño posible
        self.g._prepare(f)
        self.assertEqual(self.calls["prov"], 2)
        self.assertTrue(a["provenance"]["verified"])

    def test_kinds_without_enrichment_cost_are_left_alone(self):
        f = {"sev": "high", "kind": "integrity", "detail": "x", "why": "w", "target": {"path": "/etc/cron.d/x"}}
        self.g._prepare(f)
        self.g._prepare(f)
        self.assertEqual(self.g._prepared, {})

    def test_the_fingerprint_does_not_depend_on_the_memory(self):
        a = self.g.response.fingerprint(self.g._prepare(self.exe_finding()))
        b = self.g.response.fingerprint(self.g._prepare(self.exe_finding()))
        self.assertEqual(a, b)


# ── (1c) la generación de apt, una vez por barrido ───────────────────────────────────────────────────────────
class AptGenerationOncePerSweep(unittest.TestCase):

    def setUp(self):
        _isolate(self)
        from arx.modules import pkgdb, provenance, sweepcache
        self.prov, self.pkgdb, self.sc = provenance, pkgdb, sweepcache
        self.n = [0]

        def generation():
            self.n[0] += 1
            return f"dpkg-{self.n[0]}"
        patch = mock.patch.object(pkgdb, "generation", generation)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(sweepcache.end_sweep)

    def test_inside_a_sweep_it_is_read_once(self):
        self.sc.begin_sweep()
        values = {self.prov._apt_generation() for _ in range(10)}
        self.assertEqual(len(values), 1)
        self.assertEqual(self.n[0], 1)

    def test_the_next_sweep_reads_it_again(self):
        self.sc.begin_sweep()
        a = self.prov._apt_generation()
        self.sc.begin_sweep()
        b = self.prov._apt_generation()
        self.assertNotEqual(a, b)

    def test_outside_a_sweep_it_is_always_read(self):
        self.sc.end_sweep()
        a, b = self.prov._apt_generation(), self.prov._apt_generation()
        self.assertNotEqual(a, b)

    def test_a_generation_that_cannot_be_read_is_not_remembered(self):
        self.sc.begin_sweep()
        with mock.patch.object(self.pkgdb, "generation", lambda: None):
            self.assertIsNone(self.prov._apt_generation())
        self.assertIsNotNone(self.prov._apt_generation())


# ── (2) dnswatch.sync ────────────────────────────────────────────────────────────────────────────────────────
class FakeNft:
    """Una tabla `inet arx` con su cadena `dnslog`: lo que contiene y cuántas veces se la ha mirado o recargado."""

    def __init__(self):
        self.chain = self.jump = False
        self.rules = []        # (ruta) de cada regla de la cadena, en orden
        self.calls = []        # (kind, detalle)
        self.reject = set()    # rutas que nft no puede cargar (un servicio que acaba de parar)

    def run(self, argv, **k):
        class R:
            returncode, stdout, stderr = 0, "", ""
        r = R()
        if argv[:5] == ["nft", "-t", "list", "table", "inet"]:
            self.calls.append(("list", None))
            r.stdout = ("table inet arx {\n" + ("\tchain dnslog {\n\t}\n" if self.chain else "")
                        + ("\tchain output {\n\t\tmeta l4proto udp th dport 53 jump dnslog\n\t}\n" if self.jump else "") + "}\n")
        elif argv[:5] == ["nft", "add", "chain", "inet", "arx"]:
            self.calls.append(("add-chain", None))
            self.chain = True
        elif argv[:4] == ["nft", "add", "rule", "inet"] and "jump" in argv:
            self.calls.append(("add-jump", None))
            self.jump = True
        elif argv[:5] == ["nft", "flush", "chain", "inet", "arx"]:
            self.calls.append(("flush", None))
            self.rules = []
        elif argv[:3] == ["nft", "-f", "-"]:
            text = k.get("input", "")
            lines = [ln for ln in text.splitlines() if ln.strip()]
            paths = [ln.split('"')[1] for ln in lines if ln.startswith("add rule")]
            flush = any(ln.startswith("flush chain") for ln in lines)
            if any(p in self.reject for p in paths):
                self.calls.append(("load-failed", {"flush": flush, "paths": paths}))
                r.returncode = 1
                return r
            if flush:
                self.rules = []
            self.rules += paths
            self.calls.append(("load", {"flush": flush, "paths": paths}))
        return r

    def kinds(self):
        return [c[0] for c in self.calls]

    def loads(self):
        return [c[1] for c in self.calls if c[0] == "load"]


class DnsWatchRulesAreIncremental(unittest.TestCase):

    def setUp(self):
        _isolate(self)
        from arx.modules import dnswatch
        self.d = dnswatch
        self.nft = FakeNft()
        self.epoch = [1]
        self.now = [5000.0]
        d = dnswatch
        d._state.update(rules=None, installed=None, epoch=None, stale=0, compacted=0.0)
        for obj, name, value in ((d.subprocess, "run", self.nft.run), (d, "_epoch", lambda: self.epoch[0]),
                                 (d, "_mono", lambda: self.now[0])):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def sync(self, services):
        """`services`: {unidad: id de cgroup}."""
        paths = sorted(f"system.slice/{u}" for u in services)
        self.d.sync(paths, tuple((f"system.slice/{u}", services[u]) for u in sorted(services)))

    def test_the_first_time_the_chain_is_listed_created_and_loaded_whole(self):
        self.sync({"a.service": "1", "b.service": "2"})
        self.assertEqual(self.nft.kinds(), ["list", "add-chain", "add-jump", "load"])
        self.assertEqual(self.nft.loads()[0]["flush"], True)
        self.assertEqual(sorted(self.nft.rules), ["system.slice/a.service", "system.slice/b.service"])

    def test_nothing_changes_nothing_runs(self):
        self.sync({"a.service": "1"})
        n = len(self.nft.calls)
        for _ in range(5):
            self.sync({"a.service": "1"})
        self.assertEqual(len(self.nft.calls), n)

    def test_a_service_that_enters_adds_only_its_own_rule_without_listing_or_flushing(self):
        self.sync({"a.service": "1"})
        self.nft.calls.clear()
        self.sync({"a.service": "1", "tick.service": "9"})
        self.assertEqual(self.nft.kinds(), ["load"])
        self.assertEqual(self.nft.loads(), [{"flush": False, "paths": ["system.slice/tick.service"]}])
        self.assertEqual(sorted(self.nft.rules), ["system.slice/a.service", "system.slice/tick.service"])

    def test_a_service_that_leaves_reloads_nothing(self):
        self.sync({"a.service": "1", "tick.service": "9"})
        self.nft.calls.clear()
        self.sync({"a.service": "1"})
        self.assertEqual(self.nft.calls, [])

    def test_a_oneshot_that_comes_and_goes_costs_one_small_load_per_run_and_never_a_relisting(self):
        self.sync({"a.service": "1"})
        self.nft.calls.clear()
        for i in range(10):
            self.sync({"a.service": "1", "tick.service": str(100 + i)})
            self.sync({"a.service": "1"})
        self.assertEqual(self.nft.kinds(), ["load"] * 10)
        self.assertTrue(all(not load["flush"] for load in self.nft.loads()))

    def test_a_service_that_restarted_with_a_new_cgroup_gets_a_new_rule(self):
        self.sync({"a.service": "1"})
        self.nft.calls.clear()
        self.sync({"a.service": "7"})
        self.assertEqual(self.nft.loads(), [{"flush": False, "paths": ["system.slice/a.service"]}])

    def test_the_dead_rules_are_compacted_when_there_are_too_many(self):
        self.sync({"a.service": "1"})
        for i in range(self.d.STALE_MAX + 2):
            self.now[0] += self.d.COMPACT_MIN_S + 1
            self.sync({"a.service": "1", "tick.service": str(100 + i)})
            self.sync({"a.service": "1"})
        flushes = [load for load in self.nft.loads() if load["flush"]]
        self.assertGreaterEqual(len(flushes), 2)               # la primera carga y al menos una compactación
        self.assertLessEqual(len(self.nft.rules), self.d.STALE_MAX + 2)
        self.assertIn("system.slice/a.service", self.nft.rules)

    def test_compaction_is_not_more_frequent_than_its_limit(self):
        self.sync({"a.service": "1"})
        for i in range(self.d.STALE_MAX * 4):
            self.sync({"a.service": "1", "tick.service": str(100 + i)})   # el reloj no avanza
            self.sync({"a.service": "1"})
        flushes = [load for load in self.nft.loads() if load["flush"]]
        self.assertEqual(len(flushes), 1)

    def test_the_table_that_disappeared_is_rebuilt_whole_and_relisted(self):
        self.sync({"a.service": "1"})
        self.nft.calls.clear()
        self.nft.chain = self.nft.jump = False
        self.nft.rules = []
        self.epoch[0] += 1
        self.sync({"a.service": "1"})              # misma firma, tabla nueva: hay que volver a cargarlo
        self.assertEqual(self.nft.kinds(), ["list", "add-chain", "add-jump", "load"])
        self.assertEqual(self.nft.rules, ["system.slice/a.service"])

    def test_the_chain_is_checked_once_per_life_of_the_table(self):
        self.sync({"a.service": "1"})
        for i in range(5):
            self.sync({"a.service": "1", "x.service": str(i)})
        self.assertEqual(self.nft.kinds().count("list"), 1)

    def test_a_rule_that_cannot_be_loaded_is_retried_and_does_not_block_the_others(self):
        self.sync({"a.service": "1"})
        self.nft.reject = {"system.slice/gone.service"}
        self.nft.calls.clear()
        self.sync({"a.service": "1", "gone.service": "5", "b.service": "6"})
        self.assertIn("system.slice/b.service", self.nft.rules)
        self.assertNotIn("system.slice/gone.service", self.nft.rules)
        self.nft.calls.clear()
        self.nft.reject = set()
        self.sync({"a.service": "1", "gone.service": "5", "b.service": "6"})   # la misma firma: se reintenta
        self.assertIn("system.slice/gone.service", self.nft.rules)

    def test_a_full_build_with_a_service_that_stopped_meanwhile_loads_the_rest(self):
        self.nft.reject = {"system.slice/gone.service"}
        self.sync({"a.service": "1", "gone.service": "5"})
        self.assertEqual(self.nft.rules, ["system.slice/a.service"])

    def test_a_failure_of_nft_does_not_stop_the_sweep(self):
        with mock.patch.object(self.d.subprocess, "run", side_effect=OSError("sin nft")):
            self.sync({"a.service": "1"})           # no lanza
        self.assertIsNone(self.d._state["rules"])

    def test_the_rules_text_for_a_full_build_is_the_same_as_before(self):
        text = self.d.rules_text(["system.slice/app.service"])
        self.assertTrue(text.startswith("flush chain inet arx dnslog"))
        self.assertIn('log prefix "arxdns:app.service" group 7', text)

    def test_the_incremental_text_has_no_flush(self):
        text = self.d.rules_text(["system.slice/app.service"], flush=False)
        self.assertNotIn("flush", text)
        self.assertIn('add rule inet arx dnslog socket cgroupv2 level 2 "system.slice/app.service"', text)


if __name__ == "__main__":
    unittest.main()
