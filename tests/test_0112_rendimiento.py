"""0.1.2 · rendimiento: la memoria y la CPU del guardián.

H1: el guardián vigila la memoria de su propio cgroup (anónima frente al tope, eventos de tope, presión), avisa cerca
del tope y se reinicia de forma ordenada antes de que el núcleo lo frene; `arx status` y `arx doctor` lo dicen leyendo
el cgroup en vivo. La atribución de la saturación de memoria cuenta lo que no se puede devolver (sin la caché).
`arx profile --memory` dice qué línea de código hizo crecer la memoria.

H2: quién administra se guarda por la firma de lo que lo decide (sin volver a `sudo -l` cada 10 min); «¿está
sincronizado el reloj?» no lanza procesos cada minuto.

Corre con:  python -m unittest discover -s tests
"""
import contextlib
import os

os.environ["ARX_LANG"] = "es"

import grp  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import obstime  # noqa: E402
from arx.modules import admins, guard, pressure, selfprofile, service, vitals  # noqa: E402

MB = 1_000_000


class StateDir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for var, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            old = os.environ.get(var)
            os.environ[var] = os.path.join(self.d, sub)
            os.makedirs(os.environ[var])
            self.addCleanup(lambda v=var, o=old: os.environ.pop(v) if o is None else os.environ.__setitem__(v, o))
        vitals.reset()
        self.addCleanup(vitals.reset)

    def cgroup(self, anon, file=0, high=402653184, max_=536870912, full60=0.0, events_high=0, name="cg"):
        cg = os.path.join(self.d, name)
        os.makedirs(cg, exist_ok=True)
        files = {"memory.current": f"{anon + file}\n", "memory.stat": f"anon {anon}\nfile {file}\nshmem 0\n",
                 "memory.high": f"{high if high else 'max'}\n", "memory.max": f"{max_ if max_ else 'max'}\n",
                 "memory.events": f"low 0\nhigh {events_high}\nmax 0\noom 0\noom_kill 0\n",
                 "memory.pressure": f"some avg10=0.00 avg60={full60:.2f} avg300=0.00 total=1\n"
                                    f"full avg10=0.00 avg60={full60:.2f} avg300=0.00 total=1\n"}
        for n, text in files.items():
            with open(os.path.join(cg, n), "w") as f:
                f.write(text)
        return cg


# ── H1 · la memoria propia ───────────────────────────────────────────────────
class OwnMemory(StateDir):
    def test_reads_its_cgroup(self):
        m = vitals.own_memory(self.cgroup(150 * MB, file=40 * MB, full60=3.5, events_high=7))
        self.assertEqual((m["anon"], m["file"], m["high"], m["max"], m["events_high"]),
                         (150 * MB, 40 * MB, 402653184, 536870912, 7))
        self.assertEqual(m["pressure"]["full"]["avg60"], 3.5)
        self.assertEqual(vitals.memory_limit(m), 402653184)                     # el menor de los dos topes
        self.assertIsNone(vitals.memory_limit(vitals.own_memory(self.cgroup(1, high=None, max_=None, name="x"))))

    def test_own_cgroup_from_proc(self):
        p = os.path.join(self.d, "cgroup")
        with open(p, "w") as f:
            f.write("0::/system.slice/arx.service\n")
        self.assertEqual(vitals.own_cgroup(p, root="/sys/fs/cgroup"), "/sys/fs/cgroup/system.slice/arx.service")
        with open(p, "w") as f:
            f.write("12:memory:/system.slice/arx.service\n")                     # cgroup v1: no se vigila
        self.assertIsNone(vitals.own_cgroup(p))

    def test_levels(self):
        cap = 400 * MB
        level = lambda anon, full=0.0: vitals.memory_level(  # noqa: E731
            {"anon": anon, "high": cap, "max": None, "pressure": {"full": {"avg60": full}}})
        self.assertEqual(level(200 * MB), ("ok", None))
        self.assertEqual(level(290 * MB), ("warn", "anon"))
        self.assertEqual(level(345 * MB), ("restart", "anon"))
        self.assertEqual(level(290 * MB, full=40.0), ("restart", "pressure"))   # ya ahogándose
        self.assertEqual(level(100 * MB, full=15.0), ("warn", "pressure"))      # presión sin memoria propia: aviso

    def test_the_field_case_is_no_longer_ok(self):
        """Por encima del tope y ahogándose: ya no dice «bien»."""
        m = vitals.own_memory(self.cgroup(380 * MB, full60=60.0, events_high=1000))
        bad, _warn = vitals.problems({"memory": m})
        self.assertTrue(bad)
        self.assertIn("380 MB de su tope de 402 MB", bad[0])
        self.assertIn("espera a la memoria el 60 % del tiempo", bad[0])
        line = vitals.summary({"memory": m, "sensors": {}})
        self.assertTrue(line.startswith("⚠"), line)
        self.assertEqual(vitals.problems({"memory": vitals.own_memory(self.cgroup(120 * MB, name="ok"))}), ([], []))

    def test_restart_rules(self):
        m = vitals.own_memory(self.cgroup(360 * MB))
        self.assertIsNone(vitals.check_memory(m, now=1000.0, uptime=60.0))      # recién arrancado: reiniciar no sirve
        act = vitals.check_memory(m, now=1000.0, uptime=3600.0)
        self.assertEqual((act["reason"], act["count"]), ("anon", 1))
        self.assertEqual(vitals.memory_restart_done(now=1000.0), 1)            # apuntado: sobrevive al reinicio
        self.assertIsNone(vitals.check_memory(m, now=1000.0 + 300, uptime=3600.0))   # muy seguido: espera
        act = vitals.check_memory(m, now=1000.0 + vitals.MEM_RESTART_GAP_S + 1, uptime=3600.0)
        self.assertEqual(act["count"], 2)
        st = vitals.memory_status()
        self.assertEqual((st["level"], st["cap"]), ("restart", 402653184))

    def test_one_warning_per_episode(self):
        warm = vitals.own_memory(self.cgroup(300 * MB))
        vitals.take_findings()
        for i in range(5):
            vitals.check_memory(warm, now=2000.0 + i * 10, uptime=3600.0)
        found = [f for f in vitals.take_findings() if f["kind"] == "own_memory"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["sev"], "med")
        cool = vitals.own_memory(self.cgroup(100 * MB, name="cool"))
        vitals.check_memory(cool, now=3000.0, uptime=3600.0)
        vitals.check_memory(cool, now=3000.0 + vitals.MEM_CLEAR_S + 1, uptime=3600.0)   # el episodio se cierra
        vitals.check_memory(warm, now=9000.0, uptime=3600.0)
        self.assertEqual(len([f for f in vitals.take_findings() if f["kind"] == "own_memory"]), 1)

    def test_reaching_the_restart_level_within_an_episode_is_told(self):
        """Revisión B2: un episodio que empezó en aviso y llega al nivel de reinicio (retenido: recién arrancado) lo dice."""
        vitals.take_findings()
        vitals.check_memory(vitals.own_memory(self.cgroup(300 * MB)), now=10.0, uptime=60.0)
        vitals.check_memory(vitals.own_memory(self.cgroup(360 * MB, name="up")), now=20.0, uptime=70.0)
        vitals.check_memory(vitals.own_memory(self.cgroup(360 * MB, name="up2")), now=30.0, uptime=80.0)
        self.assertEqual([f["sev"] for f in vitals.take_findings() if f["kind"] == "own_memory"], ["med", "high"])
        self.assertEqual(vitals.memory_status()["held"], "young")

    def test_the_restart_window_survives_a_clock_step(self):
        """Revisión B3: con la hora de pared, un salto del reloj vaciaba la ventana y anulaba el hueco."""
        vitals.memory_restart_done(now=5000.0)
        with mock.patch.object(vitals.time, "time", return_value=time.time() + 30 * 86400):
            self.assertIsNone(vitals.check_memory(vitals.own_memory(self.cgroup(360 * MB)), now=5100.0, uptime=3600.0))
        self.assertEqual(vitals.memory_status()["held"], "gap")
        with mock.patch.object(vitals, "boot_id", return_value="otro-arranque"):
            self.assertEqual(len(vitals._history(5100.0)), 0)               # de otro arranque: no cuenta

    def test_status_and_doctor_read_the_cgroup_live(self):
        """Ahogado, el guardián escribe watch.json tarde: status y doctor leen la memoria de su cgroup ahora."""
        from arx.modules import doctor
        choked = vitals.own_memory(self.cgroup(380 * MB, full60=60.0))
        watch = {"vitals": {"sensors": {}, "memory": {"anon": 100 * MB, "high": 402653184, "restarts_recent": 0}}}
        with mock.patch.object(guard, "watch_status", return_value=watch), \
                mock.patch.object(vitals, "unit_memory", return_value=dict(choked)):
            r = doctor.check_vitals({})
        self.assertEqual(r["status"], doctor.FAIL)
        self.assertIn("380 MB", r["detail"])
        self.assertIn("arx profile --memory", r["fix"])
        fine = vitals.own_memory(self.cgroup(100 * MB, name="fine"))
        with mock.patch.object(guard, "watch_status", return_value=watch), \
                mock.patch.object(vitals, "unit_memory", return_value=dict(fine)):
            self.assertEqual(doctor.check_vitals({})["status"], doctor.OK)

    def test_restarts_are_reported_afterwards(self):
        vitals.memory_restart_done()
        _bad, warn = vitals.problems({"memory": vitals.memory_status()})
        self.assertTrue(any("reinicios recientes del guardián por su memoria: 1" in w for w in warn), warn)


class GlibcAllocator(StateDir):
    """Lo que crecía era sobre todo memoria ya liberada que glibc retenía (una arena por hilo, umbral dinámico de mmap):
    dos arenas, umbrales fijos y malloc_trim cada 5 min; antes de reiniciar por memoria, primero se recorta."""

    class FakeLibc:
        def __init__(self):
            self.opts, self.trims = [], 0

        def mallopt(self, opt, val):
            self.opts.append((opt, val))
            return 1

        def malloc_trim(self, pad):
            self.trims += 1
            return 1

    def setUp(self):
        super().setUp()
        self.libc = self.FakeLibc()
        saved = dict(vitals._malloc)
        self.addCleanup(lambda: vitals._malloc.update(saved))
        vitals._malloc.update(libc=self.libc, tuned=None, at=None, trims=0, released=0, last_released=0)

    def test_two_arenas_and_fixed_thresholds(self):
        self.assertTrue(vitals.tune_malloc())
        self.assertEqual(dict(self.libc.opts), {vitals.M_ARENA_MAX: 2, vitals.M_MMAP_THRESHOLD: 128 * 1024,
                                                vitals.M_TRIM_THRESHOLD: 128 * 1024})

    def test_trim_every_five_minutes_and_what_it_gave_back(self):
        rss = iter([300 * MB, 260 * MB, 260 * MB, 255 * MB])
        with mock.patch.object(vitals, "_rss_anon", lambda: next(rss)):
            self.assertEqual(vitals.trim_malloc(now=0.0), 40 * MB)
            self.assertIsNone(vitals.trim_malloc(now=100.0))                 # aún no toca
            self.assertEqual(vitals.trim_malloc(now=vitals.MALLOC_TRIM_S + 1), 5 * MB)
        self.assertEqual(self.libc.trims, 2)
        self.assertEqual(vitals.malloc_status()["released"], 45 * MB)

    def test_just_started_it_trims_more_often(self):
        rss = iter([300 * MB, 260 * MB, 260 * MB, 250 * MB, 250 * MB, 249 * MB])
        step = vitals.MALLOC_SETTLING_TRIM_S
        with mock.patch.object(vitals, "_rss_anon", lambda: next(rss)):
            self.assertEqual(vitals.trim_malloc(now=0.0, up=10.0), 40 * MB)
            self.assertIsNone(vitals.trim_malloc(now=step - 1, up=10.0 + step - 1))
            self.assertEqual(vitals.trim_malloc(now=step, up=10.0 + step), 10 * MB)
            self.assertIsNone(vitals.trim_malloc(now=3 * step, up=vitals.MALLOC_SETTLING_S))   # ya asentado
            self.assertEqual(vitals.trim_malloc(now=step + vitals.MALLOC_TRIM_S, up=600.0), 1 * MB)
        self.assertEqual(self.libc.trims, 3)

    def test_without_glibc_nothing(self):
        vitals._malloc["libc"] = False
        self.assertFalse(vitals.tune_malloc())
        self.assertIsNone(vitals.trim_malloc(force=True))

    def test_what_loading_the_modules_left_goes_back_before_the_gate_locks_its_memory(self):
        from arx.modules import gate, selfprotect
        did = []
        with mock.patch.object(vitals.gc, "collect", lambda: did.append("collect")), \
                mock.patch.object(vitals, "trim_malloc", lambda force=False: did.append(("trim", force))), \
                mock.patch.object(gate, "secure_memory", lambda who: did.append(who)), \
                mock.patch.object(selfprotect, "prepare_gate", lambda: None), \
                mock.patch.object(gate, "_forbid_processes", lambda: None), \
                mock.patch.dict(gate._seccomp_state, {"on": True}):
            gate._barriers()
        self.assertEqual(did, ["collect", ("trim", True), "arx-gate"])

    def test_a_trim_that_is_enough_avoids_the_restart(self):
        high = self.cgroup(360 * MB, name="high")
        low = self.cgroup(200 * MB, name="low")
        m = vitals.own_memory(high)
        m["cgroup"] = low                                                     # tras recortar, se relee: 200 MB
        rss = iter([360 * MB, 200 * MB])                                       # el recorte devolvió 160 MB
        with mock.patch.object(vitals, "_rss_anon", lambda: next(rss)):
            self.assertIsNone(vitals.check_memory(m, now=1000.0, uptime=3600.0))
        self.assertEqual(self.libc.trims, 1)
        self.assertEqual(vitals.memory_status()["level"], "ok")


class ForgetWhatExpired(unittest.TestCase):
    """Tablas con plazo que solo se podaban al llegar al tope: tras una ráfaga de exec se quedaban llenas para siempre."""

    def test_exec_identities_shells_and_rejected(self):
        from arx.modules import execfanwatch as fw
        for table in (fw._identities, fw._shells, fw._rejected):
            saved = list(table.items())
            self.addCleanup(lambda t=table, s=saved: (t.clear(), t.update(s)))
            table.clear()
        for pid in range(1000):
            fw._identities[pid] = (0.0, {})
            fw._shells[pid] = (0.0, "sh", 1, 1, 0)
        fw._expire(fw._identities, fw.IDENTITY_TTL_S, now=100.0)
        fw._expire(fw._shells, fw.SHELL_TTL_S, now=100.0)
        self.assertEqual((len(fw._identities), len(fw._shells)), (0, 0))
        fw._rejected.update({1: 99.0, 2: 99.5})
        fw._expire(fw._rejected, fw.REJECTED_TTL_S, now=100.0, stamp=lambda v: v)
        self.assertEqual(list(fw._rejected), [1, 2])                            # aún valen

    def test_flow_exec_tables(self):
        from arx.modules import flowwatch
        import collections
        t = collections.OrderedDict((pid, 0.0) for pid in range(1000))
        flowwatch._seen(t, 5000, flowwatch.REEXEC_S + 1.0)
        self.assertEqual(list(t), [5000])

    def test_probe_inodes_go_after_the_grace(self):
        from arx.modules import rootcheck
        rootcheck._probe_inodes.update(range(65000))
        self.addCleanup(rootcheck._probe_inodes.clear)
        rootcheck._probe.update(active=False, until=1000.0)
        rootcheck.forget_probes(now=999.0)
        self.assertEqual(len(rootcheck._probe_inodes), 65000)                  # dentro de la gracia, siguen
        rootcheck.forget_probes(now=1001.0)
        self.assertEqual(len(rootcheck._probe_inodes), 0)


class OrderlyRestart(StateDir):
    def gate(self):
        """Un gate de mentira: guarda lo que anuncia el guardián y lo confirma una vez (como el de verdad)."""
        seen = {}

        def ask(req, timeout=3.0):
            if req.get("op") == "memory_restart":
                seen.update(invocation=req["invocation"], nonce=req["nonce"])
                return {"ok": True}
            if req.get("op") == "memory_restart_check":
                ok = bool(seen) and (seen.get("invocation"), seen.get("nonce")) == (req["invocation"], req["nonce"])
                seen.clear()
                return {"ok": True, "confirmed": ok}
            return None
        return ask

    def restart(self, ask, env=None, records=None, reading=None):
        records = [] if records is None else records
        marker = os.path.join(self.d, "run", "memory-restart")
        with mock.patch.object(guard.response, "record", records.append), \
                mock.patch.object(service, "MEMORY_RESTART", marker), \
                mock.patch.dict(os.environ, {"INVOCATION_ID": "inv-1"}), \
                mock.patch("arx.modules.selfprotect.ask_gate", ask), \
                mock.patch.object(guard.notify, "channels", return_value=[]), \
                mock.patch.object(guard, "persist_watch_status", lambda: {}):
            guard._memory_restart({}, {"reason": "anon", "reading": reading or {}}, exit_now=lambda code: None)
        return marker

    def stopped(self, ask, env, marker=None):
        records, sent = [], []
        marker = marker or os.path.join(self.d, "run", "memory-restart")
        with mock.patch.object(service, "MEMORY_RESTART", marker), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "planned")), \
                mock.patch.object(service, "_final_beat", lambda why: sent.append(("beat", why))), \
                mock.patch.object(service, "_notify_and_record", lambda *a, **k: sent.append(("notify", a[0]))), \
                mock.patch.object(service, "_restart_job", return_value=False), \
                mock.patch.object(service, "_stop_job", return_value=False), \
                mock.patch("arx.modules.witness.pause_info", return_value=None), \
                mock.patch("arx.modules.selfprotect.ask_gate", ask), \
                mock.patch("arx.modules.response.record", records.append):
            self.assertEqual(service.stopped(env=env), 0)
        return records, sent

    EXITED = {"SERVICE_RESULT": "success", "EXIT_CODE": "exited", "EXIT_STATUS": "0", "INVOCATION_ID": "inv-1"}

    def test_records_marks_notifies_saves_and_exits(self):
        records, sent, exits = [], [], []
        marker = os.path.join(self.d, "run", "memory-restart")
        reading = vitals.own_memory(self.cgroup(360 * MB, full60=12.0))
        with mock.patch.object(guard.response, "record", records.append), \
                mock.patch.object(service, "MEMORY_RESTART", marker), \
                mock.patch("arx.modules.selfprotect.ask_gate", self.gate()), \
                mock.patch.object(guard.notify, "channels", return_value=["telegram"]), \
                mock.patch.object(guard.notify, "send", lambda text, cfg, **k: sent.append(text)), \
                mock.patch.object(guard, "persist_watch_status", lambda: {}):
            guard._memory_restart({}, {"reason": "anon", "reading": reading, "count": 1}, exit_now=exits.append)
        self.assertEqual([r["kind"] for r in records], ["self_memory_restart"])
        self.assertEqual(records[0]["sev"], "high")
        self.assertEqual(records[0]["anon"], 360 * MB)
        self.assertTrue(os.path.exists(marker))
        self.assertEqual(len(sent), 1)
        self.assertIn("se reinició solo", sent[0])
        self.assertEqual(exits, [0])

    def test_the_third_recent_one_is_critical(self):
        records = []
        for _ in range(2):
            vitals.memory_restart_done()
        self.restart(self.gate(), records=records)
        self.assertEqual(records[0]["sev"], "crit")
        self.assertIn("3 reinicios recientes: su memoria sigue creciendo", records[0]["detail"])

    def test_repeated_with_a_lowered_cap_says_so(self):
        """Revisión R6a: con el tope por debajo del que instala Arx, repetirse no es que Arx crezca."""
        records = []
        for _ in range(2):
            vitals.memory_restart_done()
        self.restart(self.gate(), records=records, reading={"anon": 70 * MB, "high": 80 * MB, "max": 536870912})
        self.assertIn("3 reinicios recientes: su tope está por debajo del que pone Arx", records[0]["detail"])
        self.assertIn("lo bajaron", records[0]["detail"])

    def test_its_stop_post_is_not_a_stop(self):
        """ExecStopPost tras el reinicio por memoria: el guardián ya lo registró, avisó y se lo anunció al gate."""
        ask = self.gate()
        marker = self.restart(ask)
        records, sent = self.stopped(ask, self.EXITED)
        self.assertEqual(records, [])
        self.assertEqual(sent, [("beat", "memory")])
        self.assertFalse(os.path.exists(marker))

    def test_a_forged_mark_does_not_silence_a_stop(self):
        """Revisión A1: `touch /run/arx/memory-restart; kill -HUP <guardián>` callaba la alarma de parada."""
        ask = self.gate()
        for env, why in ((dict(self.EXITED, EXIT_CODE="killed", EXIT_STATUS="HUP"), "exit"),   # una señal, no exit(0)
                         (dict(self.EXITED, INVOCATION_ID="inv-otra"), "invocation")):         # de otra invocación
            self.restart(ask)
            records, sent = self.stopped(ask, env)
            self.assertEqual([r["kind"] for r in records], ["self_stopped"], why)
            self.assertEqual(records[0]["sev"], "crit")
            self.assertIn("marca de reinicio por memoria que no cuadra", records[0]["detail"])
            self.assertIn(("notify", "self_stopped"), sent)
        # una marca escrita por root con la invocación de verdad, pero que el guardián no anunció al gate
        marker = os.path.join(self.d, "run", "memory-restart")
        with open(marker, "w") as f:
            f.write('{"invocation": "inv-1", "nonce": "inventado", "at": %d}' % time.time())
        records, _sent = self.stopped(self.gate(), self.EXITED, marker)
        self.assertEqual([r["kind"] for r in records], ["self_stopped"])

    def test_a_manual_stop_is_not_a_memory_restart(self):
        ask = self.gate()
        marker = self.restart(ask)
        with mock.patch.object(service, "_stop_job", return_value=True), \
                mock.patch.object(service, "MEMORY_RESTART", marker), \
                mock.patch("arx.modules.selfprotect.ask_gate", ask):
            mem, why = service._memory_restart(self.EXITED)
        self.assertEqual((mem, why), (False, "stop"))

    def test_without_the_gate_confirming_it_is_a_restart_not_silence(self):
        """Revisión R1: sin el gate (parado, sin instalar, no contesta), todo lo demás cuadra: un reinicio en medio,
        nunca una parada callada."""
        self.restart(lambda req, timeout=3.0: None)
        records, sent = self.stopped(lambda req, timeout=3.0: None, self.EXITED)
        self.assertEqual([(r["kind"], r["sev"]) for r in records], [("self_restarted", "med")])
        self.assertIn("no lo pudo confirmar", records[0]["detail"])
        self.assertEqual(sent, [("beat", "memory")])

    def test_only_the_stop_post_of_that_invocation_can_check(self):
        """Revisión R2: otro proceso no puede gastar el anuncio antes que el ExecStopPost."""
        from arx import sdbus
        from arx.modules import selfprotect
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/arx.slice/arx.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"), \
                mock.patch.object(sdbus, "show_many", lambda units, props: {"arx.service": {"ControlPID": "4242"}}):
            self.assertTrue(selfprotect._stop_post_of_guard(4242))
            self.assertFalse(selfprotect._stop_post_of_guard(999))          # otro proceso del mismo cgroup
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/user.slice/user-0.slice"), \
                mock.patch.object(sdbus, "show_many", lambda units, props: {"arx.service": {"ControlPID": "4242"}}):
            self.assertFalse(selfprotect._stop_post_of_guard(4242))         # fuera de la unidad

    def test_sighup_and_sigint_are_ignored_and_told(self):
        """Revisión N2: el manejador solo apunta la señal (con el cerrojo de vitals tomado por el hilo principal no se
        bloquea); la vuelta siguiente lo dice."""
        import signal
        vitals.take_findings()
        with vitals._lock:   # el hilo principal, dentro de vitals cuando llega la señal
            guard._stray_signal(signal.SIGHUP, None)
        self.assertEqual(vitals.take_findings(), [])
        guard._drain_stray_signals()
        found = vitals.take_findings()
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in found], [("self_tamper", "high", "SIGHUP")])

    def test_the_witness_takes_it_as_a_restart(self):
        """Revisión A2: el testigo daba cada reinicio por memoria por una parada crítica."""
        from arx.modules import witness_server
        import json
        alerts = []
        w = witness_server.Witness(base=witness_server.Path(self.d) / "w", notify_fn=alerts.append, quiet=True)
        now = time.time()
        a = {"id": "agent1", "host": "h1", "alerted": {}, "last": {"state": "running", "pid": 10, "started": 1.0}}
        w._transitions(a, {"state": "stopped", "why": "memory", "pid": 10, "started": 1.0, "t": now}, now, False, 0.0)
        self.assertEqual(a["expect"]["why"], "restart")
        with open(w.base / "events.jsonl") as f:
            self.assertEqual([json.loads(line)["sev"] for line in f], ["med"])


class LoweredCap(StateDir):
    """Revisión A3: un memory.high rebajado por root se tomaba por memoria propia."""

    def setUp(self):
        super().setUp()
        self.cg = self.cgroup(70 * MB, high=80 * MB)

    def test_a_cap_lower_than_the_unit_is_tamper_and_is_put_back(self):
        from arx.modules import bpflsm
        self.assertTrue({"memory.high", "memory.max", "memory.swap.max", "pids.max"} <= set(bpflsm.CG_FILES))
        vitals.take_findings()
        unit = lambda: {"high": 402653184, "max": 536870912}  # noqa: E731
        act = vitals.check_memory(vitals.own_memory(self.cg), now=1000.0, uptime=3600.0, unit_caps=unit)
        self.assertIsNone(act)                                              # no es la memoria del guardián
        found = vitals.take_findings()
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_tamper", "crit")])
        with open(os.path.join(self.cg, "memory.high")) as f:
            self.assertEqual(f.read().strip(), "402653184")                 # repuesto el de la unidad
        vitals.check_memory(vitals.own_memory(self.cg), now=1010.0, uptime=3600.0, unit_caps=unit)
        self.assertEqual(vitals.take_findings(), [])                        # una vez por valor

    def test_a_lower_cap_set_through_systemd_is_its_own_memory(self):
        vitals.take_findings()
        act = vitals.check_memory(vitals.own_memory(self.cg), now=1000.0, uptime=3600.0,
                                  unit_caps=lambda: {"high": 80 * MB, "max": 536870912})
        self.assertEqual(act["reason"], "anon")
        found = vitals.take_findings()
        # R6a: dicho una vez (medio, sin reponer), y el aviso de memoria dice que el tope lo bajaron
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_tamper", "med"), ("own_memory", "high")])
        self.assertIn("lo bajaron", found[1]["detail"])

    def test_a_cap_that_is_not_a_whole_page_is_not_lowered(self):
        """Revisión R3: el núcleo guarda memory.high en páginas: 300000001 queda en 299999232, y eso no es rebajarlo."""
        vitals.take_findings()
        page = vitals._page()
        cg = self.cgroup(70 * MB, high=300000001 - 300000001 % page, name="pages")
        vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0,
                            unit_caps=lambda: {"high": 300000001, "max": 536870912})
        self.assertNotIn("crit", [f["sev"] for f in vitals.take_findings()])   # sí el medio de R6a (300 < 384)

    def test_pids_and_swap_limits_too(self):
        """Revisión R4: un pids.max de 1 deja al guardián sin hilos: también se compara con TasksMax."""
        vitals.take_findings()
        cg = self.cgroup(70 * MB, name="pids")
        with open(os.path.join(cg, "pids.max"), "w") as f:
            f.write("1\n")
        vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0,
                            unit_caps=lambda: {"high": 402653184, "max": 536870912, "pids_max": 256, "swap_max": None})
        found = vitals.take_findings()
        self.assertEqual([(f["kind"], f["item"]) for f in found], [("self_tamper", "pids.max")])
        with open(os.path.join(cg, "pids.max")) as f:
            self.assertEqual(f.read().strip(), "256")

    def test_the_caps_have_their_own_role(self):
        """Revisión N1: los topes de la unidad van con su propio rol (ROLE_LIMITS: Arx y, cuando puede con Arx, pid 1);
        kill y freeze siguen con el de su unidad."""
        from arx.modules import bpflsm, selfprotect
        root = os.path.join(self.d, "cgroup")
        unit = os.path.join(root, "system.slice", "arx.service")
        os.makedirs(unit)
        for name in ("cgroup.kill", "cgroup.freeze", "memory.high", "pids.max"):
            open(os.path.join(unit, name), "w").close()
        got = selfprotect._arx_cgfiles(os.path.join(root, "system.slice"))
        role = {name: got.get(os.stat(os.path.join(unit, name)).st_ino) for name in os.listdir(unit)}
        self.assertEqual((role["cgroup.kill"], role["cgroup.freeze"]), (bpflsm.ROLE_GUARD, bpflsm.ROLE_GUARD))
        self.assertEqual((role["memory.high"], role["pids.max"]), (bpflsm.ROLE_LIMITS, bpflsm.ROLE_LIMITS))

    def test_without_systemd_the_first_cap_it_saw(self):
        vitals.take_findings()
        vitals.check_memory(vitals.own_memory(self.cgroup(70 * MB, high=402653184, name="first")), now=1.0,
                            uptime=3600.0, unit_caps=lambda: None)
        vitals.check_memory(vitals.own_memory(self.cg), now=2.0, uptime=3600.0, unit_caps=lambda: None)
        self.assertIn("self_tamper", [f["kind"] for f in vitals.take_findings()])


class CapsArxInstallsAndCapsAbove(StateDir):
    """Revisión R6. (a) Un tope bajado por systemd (set-property, también con la autoprotección apagada) deja unidad y
    cgroup iguales: se compara con lo que instala Arx y se dice, sin reponer; y el aviso de memoria dice que lo bajaron.
    (c) Los topes de los cgroups de encima (system.slice) también limitan al guardián: el efectivo es el menor de la
    cadena, se comparan con su unidad y el núcleo los guarda como los del guardián."""

    UNIT = {"high": 402653184, "max": 536870912, "pids_max": 256, "swap_max": None}

    def tree(self, slice_files: dict):
        root = os.path.join(self.d, "fs")
        sl = os.path.join(root, "system.slice")
        os.makedirs(sl)
        for name, text in slice_files.items():
            with open(os.path.join(sl, name), "w") as f:
                f.write(text + "\n")
        old = vitals.CGROUP_ROOT
        vitals.CGROUP_ROOT = root
        self.addCleanup(setattr, vitals, "CGROUP_ROOT", old)
        cg = self.cgroup(70 * MB, name=os.path.join("fs", "system.slice", "arx.service"))
        return sl, cg

    def test_what_arx_installs_is_read_from_its_unit(self):
        self.assertEqual(vitals.factory_caps(), {"high": 384 << 20, "max": 512 << 20, "pids_max": 256,
                                                 "swap_max": None})

    def test_a_unit_below_what_arx_installs_is_said_once_and_left(self):
        vitals.take_findings()
        cg = self.cgroup(30 * MB, high=80 * MB, name="low")
        lowered = lambda: {**self.UNIT, "high": 80 * MB}  # noqa: E731
        vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0, unit_caps=lowered)
        found = vitals.take_findings()
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in found],
                         [("self_tamper", "med", "arx.service/memory.high")])
        self.assertIn("80 MB en vez de 402 MB", found[0]["detail"])
        with open(os.path.join(cg, "memory.high")) as f:
            self.assertEqual(f.read().strip(), str(80 * MB))                    # no se repone: es de systemd
        vitals.check_memory(vitals.own_memory(cg), now=2.0, uptime=3600.0, unit_caps=lowered)
        self.assertEqual(vitals.take_findings(), [])                            # una vez por valor

    def test_the_memory_notice_says_the_cap_was_lowered(self):
        m = vitals.own_memory(self.cgroup(70 * MB, high=80 * MB, name="n"))
        self.assertIn("lo bajaron", vitals.memory_text(m))
        self.assertNotIn("lo bajaron", vitals.memory_text(vitals.own_memory(self.cgroup(70 * MB, name="ok"))))

    def test_the_effective_cap_is_the_lowest_of_the_chain(self):
        _sl, cg = self.tree({"memory.high": str(60 * MB), "memory.max": "max", "pids.max": "max"})
        m = vitals.own_memory(cg)
        self.assertEqual(m["high"], 402653184)                                   # el suyo, sin cambiar
        self.assertEqual(vitals.memory_limit(m), 60 * MB)                        # pero lo frena el de encima

    def test_a_slice_cap_lower_than_its_unit_is_tamper_and_is_put_back(self):
        sl, cg = self.tree({"memory.high": str(60 * MB), "memory.max": "max", "pids.max": "max"})
        vitals.take_findings()
        asked = []

        def slice_caps(unit):
            asked.append(unit)
            return {"high": None, "max": None, "pids_max": None, "swap_max": None}
        act = vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0, unit_caps=lambda: self.UNIT,
                                  slice_caps=slice_caps)
        self.assertIsNone(act)                                                   # no es la memoria del guardián
        self.assertEqual(asked, ["system.slice"])
        found = vitals.take_findings()
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in found],
                         [("self_tamper", "crit", "system.slice/memory.high")])
        with open(os.path.join(sl, "memory.high")) as f:
            self.assertEqual(f.read().strip(), "max")                            # repuesto el de su unidad

    def test_a_slice_cap_set_through_systemd_is_said_as_below_what_arx_installs(self):
        _sl, cg = self.tree({"memory.high": "max", "memory.max": "max", "pids.max": "100"})
        vitals.take_findings()
        vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0, unit_caps=lambda: self.UNIT,
                            slice_caps=lambda unit: {"high": None, "max": None, "pids_max": 100, "swap_max": None})
        found = vitals.take_findings()
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in found],
                         [("self_tamper", "med", "system.slice/pids.max")])

    def test_a_slice_without_caps_asks_nobody(self):
        _sl, cg = self.tree({"memory.high": "max", "memory.max": "max", "pids.max": "max"})
        vitals.take_findings()
        asked = []
        vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0, unit_caps=lambda: self.UNIT,
                            slice_caps=lambda unit: asked.append(unit))
        self.assertEqual((asked, vitals.take_findings()), ([], []))

    def test_systemd_is_asked_on_the_interface_of_the_unit_type(self):
        """Revisión R1 de rendimiento2: los topes de un slice están en org.freedesktop.systemd1.Slice (los de un
        servicio, en …Service), nunca en …Unit. Preguntar siempre por Service dejaba sin topes a system.slice."""
        from arx import sdbus
        slice_props = {"MemoryHigh": str(60 * MB), "MemoryMax": str((1 << 64) - 1),
                       "MemorySwapMax": str((1 << 64) - 1), "TasksMax": "4915"}
        unit_props = {"MemoryHigh": "402653184", "MemoryMax": "536870912", "MemorySwapMax": str((1 << 64) - 1),
                      "TasksMax": "256"}

        def answer(path, iface):   # como systemd: lo de recursos, en la interfaz de su tipo
            kind = "Slice" if path.endswith("_2eslice") else "Service"
            if iface == "org.freedesktop.systemd1.Unit":
                return {"Id": "x", "ActiveState": "active"}
            if iface == f"org.freedesktop.systemd1.{kind}":
                return dict(slice_props if kind == "Slice" else unit_props)
            return sdbus.Refused("org.freedesktop.DBus.Error.UnknownInterface")

        def fetch(s, nxt, deadline, wants):
            got = [(answer(path, iface), names) for path, iface, names in wants]
            return [g if isinstance(g, sdbus.Refused) else {n: g[n] for n in names if n in g} for g, names in got]
        with mock.patch.object(sdbus, "_fetch", fetch), mock.patch.dict(sdbus._where, clear=True), \
                mock.patch.object(sdbus, "_session", lambda path, deadline: contextlib.nullcontext((None, lambda: 1))):
            self.assertEqual(vitals._unit_caps("system.slice"), {"high": 60 * MB, "max": None, "swap_max": None,
                                                                 "pids_max": 4915})
            self.assertEqual(vitals._unit_caps("arx.service")["high"], 402653184)
            # y de punta a punta: system.slice bajado a mano por debajo de su unidad, crítico y repuesto
            sl, cg = self.tree({"memory.high": str(30 * MB), "memory.max": "max", "pids.max": "max"})
            vitals.take_findings()
            vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0, unit_caps=lambda: self.UNIT)
        found = [(f["sev"], f["item"]) for f in vitals.take_findings()]
        self.assertIn(("crit", "system.slice/memory.high"), found)
        with open(os.path.join(sl, "memory.high")) as f:
            self.assertEqual(f.read().strip(), str(60 * MB))
        self.assertEqual(sdbus.type_iface("kubelet.service"), "org.freedesktop.systemd1.Service")
        self.assertEqual(sdbus.type_iface("user-1000.slice"), "org.freedesktop.systemd1.Slice")
        self.assertEqual(sdbus.type_iface("session-4.scope"), "org.freedesktop.systemd1.Scope")
        self.assertEqual(sdbus.type_iface("ssh.socket"), "org.freedesktop.systemd1.Socket")

    def proc(self, procs: dict, uid="0", cgroup="/system.slice/kubelet.service"):
        """Un /proc con los procesos dados: {pid: (comm, argumentos, ejecutable)}."""
        import shutil as _sh
        p = os.path.join(self.d, "proc")
        _sh.rmtree(p, True)
        for pid, (comm, args, exe) in procs.items():
            os.makedirs(os.path.join(p, pid))
            for name, text in (("comm", comm + "\n"), ("cmdline", "\0".join(args) + "\0"),
                               ("status", f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
                               ("cgroup", f"0::{cgroup}\n")):
                with open(os.path.join(p, pid, name), "w") as f:
                    f.write(text)
            os.symlink(exe, os.path.join(p, pid, "exe"))
        return p

    def test_a_process_named_kubelet_is_not_kubelet(self):
        """Revisión N1: `cp /bin/sleep /tmp/kubelet; /tmp/kubelet 1d` no cambia nada: el ejecutable no es solo de root
        (aquí, ni de root), y sin decir su driver no se supone cgroupfs."""
        fake = os.path.join(self.d, "kubelet")
        open(fake, "w").close()
        for args in ([fake, "1d"], [fake, "--cgroup-driver=cgroupfs"]):
            vitals.reset()
            self.assertIsNone(vitals.slice_writer(proc=self.proc({"4242": ("kubelet", args, fake)}), mode="auto"))
        self.assertFalse(vitals._root_only(fake))
        self.assertFalse(vitals._root_only("/tmp"))                         # un directorio que escribe cualquiera

    def test_a_real_kubelet_says_its_driver(self):
        conf = os.path.join(self.d, "config.yaml")
        exe = "/usr/bin/kubelet"
        with open(conf, "w") as f:
            f.write("kind: KubeletConfiguration\ncgroupDriver: cgroupfs\n")
        conf_systemd = os.path.join(self.d, "config-systemd.yaml")
        with open(conf_systemd, "w") as f:
            f.write("kind: KubeletConfiguration\ncgroupDriver: systemd\n")
        cases = (([exe, "--cgroup-driver=cgroupfs"], "kubelet (cgroupfs)"),
                 ([exe, "--config", conf], "kubelet (cgroupfs)"),
                 ([exe, "--config", conf_systemd], None),
                 ([exe], None),                                    # sin decirlo, no se supone
                 ([exe, "--cgroup-driver", "systemd"], None))
        from arx.modules import exeid
        with mock.patch.object(vitals, "_root_only", lambda path: True), \
                mock.patch.object(exeid, "another", lambda pid, path, proc: self.other), \
                mock.patch.object(vitals, "kubelet_package_file", lambda exe: True):
            self.other = True                                      # con esa ruta, corre otro fichero
            vitals.reset()
            self.assertIsNone(vitals.slice_writer(proc=self.proc({"4242": ("kubelet", cases[0][0], exe)}), mode="auto"))
            self.other = False
            for args, want in cases:
                vitals.reset()
                self.assertEqual(vitals.slice_writer(proc=self.proc({"4242": ("kubelet", args, exe)}), mode="auto"),
                                 want, args)
            for uid, cg in (("1000", "/system.slice/kubelet.service"), ("0", "/user.slice/session-3.scope")):
                vitals.reset()
                p = self.proc({"4242": ("kubelet", [exe, "--cgroup-driver=cgroupfs"], exe)}, uid=uid, cgroup=cg)
                self.assertIsNone(vitals.slice_writer(proc=p, mode="auto"), (uid, cg))

    def test_the_setting_decides_before_any_guess(self):
        """protect.slice_writer: «kubelet» lo fija quien tiene cuenta; «none» lo quita aunque haya un kubelet."""
        exe = "/usr/bin/kubelet"
        p = self.proc({"4242": ("kubelet", [exe, "--cgroup-driver=cgroupfs"], exe)})
        with mock.patch.object(vitals, "_root_only", lambda path: True), \
                mock.patch.object(vitals, "kubelet_package_file", lambda exe: True):
            self.assertIsNone(vitals.slice_writer(proc=p, mode="none"))
        self.assertEqual(vitals.slice_writer(proc=self.proc({}), mode="kubelet"), "kubelet (protect.slice_writer)")
        self.assertEqual(vitals.slice_mode({"protect": {"slice_writer": "kubelet"}}), "kubelet")
        with mock.patch.object(vitals, "kubelet_installed", lambda status_path=None: False):
            self.assertEqual(vitals.slice_mode({"protect": {}}), "none")         # sin paquete kubelet: nadie
        with mock.patch.object(vitals, "kubelet_installed", lambda status_path=None: True):
            self.assertEqual(vitals.slice_mode({"protect": {"slice_writer": "x"}}), "auto")
        from arx.modules import selfprotect
        old = {"protect": {"enabled": True}}
        self.assertEqual(selfprotect.config_suspicious(old, {"protect": {"enabled": True, "slice_writer": "kubelet"}}),
                         ["protect.slice_writer"])                         # aflojar pide cuenta
        self.assertEqual(selfprotect.config_suspicious(old, {"protect": {"enabled": True, "slice_writer": "none"}}),
                         [])                                                # endurecer, no

    def test_kubelet_is_known_by_its_package(self):
        """Revisión R1 de rendimiento3: el paquete kubelet, de la base de paquetes; su ejecutable, el del paquete tal como
        lo instaló (su md5 en kubelet.md5sums). Un programa renombrado (prctl) o una unidad kubelet.service hecha a mano
        con otro ejecutable no son kubelet."""
        status = os.path.join(self.d, "status")
        with open(status, "w") as f:
            f.write("Package: kubelet\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.31.0-1.1\n\n")
        self.assertTrue(vitals.kubelet_installed(status))
        with open(status, "w") as f:
            f.write("Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:9.6\n\n")
        self.assertFalse(vitals.kubelet_installed(status))
        import hashlib
        exe = os.path.join(self.d, "usr", "bin", "kubelet")
        os.makedirs(os.path.dirname(exe))
        with open(exe, "wb") as f:
            f.write(b"kubelet de verdad")
        info = os.path.join(self.d, "info")
        os.makedirs(info)
        with open(os.path.join(info, "kubelet.md5sums"), "w") as f:
            f.write(f"{hashlib.md5(b'kubelet de verdad').hexdigest()}  {exe.lstrip('/')}\n")
        from arx.modules import pkgseal
        sealed = (mock.patch.object(pkgseal, "origin", lambda pkg: "signed" if pkg == "kubelet" else None),
                  mock.patch.object(pkgseal, "manifest_ok", lambda pkg, path=None: pkg == "kubelet"))
        with sealed[0], sealed[1]:
            self.assertTrue(vitals.kubelet_package_file(exe, status_path=status, info_dir=info))
            vitals.reset()
            with open(exe, "wb") as f:
                f.write(b"otro programa con ese nombre")
            self.assertFalse(vitals.kubelet_package_file(exe, status_path=status, info_dir=info))
            vitals.reset()
            other = os.path.join(self.d, "python3")
            open(other, "w").close()
            self.assertFalse(vitals.kubelet_package_file(other, status_path=status, info_dir=info))
        with open(exe, "wb") as f:
            f.write(b"kubelet de verdad")
        # revisión R1b: la base de dpkg la puede editar root; sin el sello de pkgseal (verificado contra el índice
        # firmado), o con una lista que no es la sellada, no cuenta
        for origin, manifest in ((None, True), ("local", True), ("signed", False), ("signed", None)):
            vitals.reset()
            with mock.patch.object(pkgseal, "origin", lambda pkg, o=origin: o), \
                    mock.patch.object(pkgseal, "manifest_ok", lambda pkg, path=None, m=manifest: m):
                self.assertFalse(vitals.kubelet_package_file(exe, status_path=status, info_dir=info), (origin, manifest))

    def test_a_renamed_program_in_a_kubelet_unit_is_not_kubelet(self):
        """prctl(PR_SET_NAME, "kubelet") en `systemd-run --unit=kubelet`, con --cgroup-driver=cgroupfs: su ejecutable no
        es el del paquete kubelet, no cambia nada."""
        exe = "/usr/bin/python3"
        p = self.proc({"4242": ("kubelet", [exe, "--cgroup-driver=cgroupfs"], exe)})
        with mock.patch.object(vitals, "_root_only", lambda path: True), \
                mock.patch.object(vitals, "kubelet_package_file", lambda exe: exe == "/usr/bin/kubelet"):
            self.assertIsNone(vitals.slice_writer(proc=p, mode="auto"))

    def test_the_guard_takes_it_from_the_gate(self):
        """Revisión R2 de rendimiento3: el guardián toma quién exime los topes del estado del gate (su configuración buena
        y lo que ve), no del config.json del disco; con un gate que manda y calla, nadie."""
        from arx import accounts
        from arx.modules import selfprotect
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"ok": True, "slice_writer": "kubelet (cgroupfs)"}), \
                mock.patch.object(vitals, "slice_writer", side_effect=AssertionError("ni el disco ni /proc")):
            self.assertEqual(vitals.effective_slice_writer(now=1.0), "kubelet (cgroupfs)")
        vitals.reset()
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None), \
                mock.patch.object(accounts, "gate_was_ruling", lambda: True), \
                mock.patch.object(vitals, "slice_writer", lambda **k: "kubelet (protect.slice_writer)"):
            self.assertIsNone(vitals.effective_slice_writer(now=1.0))
        vitals.reset()
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None), \
                mock.patch.object(accounts, "gate_was_ruling", lambda: False), \
                mock.patch.object(accounts, "governed", lambda: False), \
                mock.patch.object(vitals, "slice_writer", lambda **k: "kubelet (cgroupfs)"):
            self.assertEqual(vitals.effective_slice_writer(now=1.0), "kubelet (cgroupfs)")   # sin gate: lo de aquí
        vitals.reset()
        # R2b: un servidor con cuentas (accounts.json, aunque gate-auth.json no diga «governs»): nunca el disco
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None), \
                mock.patch.object(accounts, "gate_was_ruling", lambda: False), \
                mock.patch.object(accounts, "governs_mark", lambda: False), \
                mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(vitals, "slice_writer", lambda **k: "kubelet (protect.slice_writer)"):
            self.assertIsNone(vitals.effective_slice_writer(now=1.0))

    def test_a_kubelet_that_appears_is_said_high_and_again_if_it_comes_back(self):
        _sl, cg = self.tree({"memory.high": "max", "memory.max": "max", "pids.max": "max"})
        vitals.take_findings()
        who = ["kubelet (cgroupfs)"]
        with mock.patch.object(vitals, "effective_slice_writer", lambda now=None: who[0]):
            for t, w in ((1.0, "kubelet (cgroupfs)"), (2.0, "kubelet (cgroupfs)"), (3.0, None), (4.0, "kubelet (cgroupfs)")):
                who[0] = w
                vitals.check_memory(vitals.own_memory(cg), now=t, uptime=3600.0, unit_caps=lambda: self.UNIT,
                                    slice_caps=lambda unit: None)
        said = [(f["sev"], f["item"]) for f in vitals.take_findings() if f["item"] == "system.slice"]
        self.assertEqual(said, [("high", "system.slice"), ("high", "system.slice")])   # al aparecer, y al volver

    def test_with_kubelet_only_what_it_writes_is_said_not_put_back(self):
        sl, cg = self.tree({"memory.high": str(60 * MB), "memory.max": str(500 * MB), "pids.max": "max"})
        vitals.take_findings()
        with mock.patch.object(vitals, "effective_slice_writer", lambda now=None: "kubelet (cgroupfs)"):
            vitals.check_memory(vitals.own_memory(cg), now=1.0, uptime=3600.0, unit_caps=lambda: self.UNIT,
                                slice_caps=lambda unit: {"high": None, "max": None, "pids_max": None,
                                                         "swap_max": None})
            status = vitals.memory_status()
        found = {(f["sev"], f["item"]) for f in vitals.take_findings() if f["kind"] == "self_tamper"}
        self.assertIn(("med", "system.slice/memory.max"), found)           # lo de kubelet: dicho, sin reponer
        self.assertIn(("crit", "system.slice/memory.high"), found)         # lo que kubelet no escribe: como siempre
        with open(os.path.join(sl, "memory.max")) as f:
            self.assertEqual(f.read().strip(), str(500 * MB))
        with open(os.path.join(sl, "memory.high")) as f:
            self.assertEqual(f.read().strip(), "max")
        _bad, warn = vitals.memory_problems({**status, "anon": 1 * MB, "high": 402653184, "max": 536870912})
        self.assertTrue(any("kubelet (cgroupfs)" in w and "memory.max y pids.max" in w for w in warn), warn)

    def test_with_kubelet_the_kernel_leaves_only_what_it_writes(self):
        from arx.modules import bpflsm, selfprotect
        root = os.path.join(self.d, "lsm2")
        sl = os.path.join(root, "system.slice")
        unit = os.path.join(sl, "arx.service")
        os.makedirs(unit)
        for d in (root, sl):
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        for name in ("memory.high", "memory.max", "memory.swap.max", "pids.max"):
            open(os.path.join(sl, name), "w").close()
            open(os.path.join(unit, name), "w").close()
        got = selfprotect._arx_cgfiles(sl, writer_mode="kubelet")
        ino = {n: os.stat(os.path.join(sl, n)).st_ino for n in ("memory.high", "memory.max", "memory.swap.max",
                                                                 "pids.max")}
        self.assertNotIn(ino["memory.max"], got)                            # lo que kubelet escribe, no
        self.assertNotIn(ino["pids.max"], got)
        self.assertEqual(got.get(ino["memory.high"]), bpflsm.ROLE_SLICE_LIMITS)  # lo demás, sí
        self.assertEqual(got.get(ino["memory.swap.max"]), bpflsm.ROLE_SLICE_LIMITS)
        self.assertEqual(got.get(os.stat(os.path.join(unit, "memory.max")).st_ino), bpflsm.ROLE_LIMITS)  # el suyo, sí
        none = selfprotect._arx_cgfiles(sl, writer_mode="none")
        self.assertEqual(none.get(ino["memory.max"]), bpflsm.ROLE_SLICE_LIMITS)

    def test_the_kernel_keeps_the_slice_caps_like_the_guards(self):
        from arx.modules import bpflsm, selfprotect
        root = os.path.join(self.d, "lsm")
        sl = os.path.join(root, "system.slice")
        unit = os.path.join(sl, "arx.service")
        os.makedirs(unit)
        for d in (root, sl):
            open(os.path.join(d, "cgroup.controllers"), "w").close()
        for name in ("cgroup.kill", "cgroup.freeze", "memory.high", "memory.max", "memory.swap.max", "pids.max"):
            open(os.path.join(sl, name), "w").close()
        got = selfprotect._arx_cgfiles(sl)
        role = {name: got.get(os.stat(os.path.join(sl, name)).st_ino) for name in os.listdir(sl)
                if name != "arx.service"}
        self.assertEqual({role[n] for n in ("memory.high", "memory.max", "memory.swap.max", "pids.max")},
                         {bpflsm.ROLE_SLICE_LIMITS})                             # pid 1 (y Arx)
        self.assertEqual((role["cgroup.kill"], role["cgroup.freeze"]), (bpflsm.ROLE_GUARD, bpflsm.ROLE_GUARD))


class SaturationBlamesWhatCannotBeGivenBack(unittest.TestCase):
    def test_file_cache_is_not_blamed(self):
        """La caché de ficheros de una sesión no se culpa; la memoria de quien de verdad la retiene, sí."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)

        def cg(rel, current, anon, file):
            os.makedirs(os.path.join(d, rel), exist_ok=True)
            with open(os.path.join(d, rel, "memory.current"), "w") as f:
                f.write(f"{current}\n")
            with open(os.path.join(d, rel, "memory.stat"), "w") as f:
                f.write(f"anon {anon}\nfile {file}\nshmem 0\n")
        cg("user.slice/user-1000.slice", 1200 * MB, 20 * MB, 1180 * MB)
        cg("system.slice/arx.service", 300 * MB, 290 * MB, 10 * MB)
        with mock.patch.object(pressure, "CGROUP_ROOT", d):
            top = pressure.measure(("memory",))["memory"]
        self.assertEqual(top, [("system.slice/arx.service", 290.0)])

    def test_kernel_memory_is_blamed(self):
        """Revisión A7: tuberías, sockets con el búfer lleno o slab sin recuperar también se atribuyen."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        rel = "user.slice/user-1001.slice"
        os.makedirs(os.path.join(d, rel))
        with open(os.path.join(d, rel, "memory.current"), "w") as f:
            f.write(f"{1500 * MB}\n")
        with open(os.path.join(d, rel, "memory.stat"), "w") as f:
            f.write(f"anon {20 * MB}\nfile {10 * MB}\nkernel {1400 * MB}\nsock {600 * MB}\nshmem 0\n"
                    f"slab_reclaimable {5 * MB}\nslab_unreclaimable {700 * MB}\n")
        with mock.patch.object(pressure, "CGROUP_ROOT", d):
            self.assertEqual(pressure._read_stat(rel, "memory"), 1485 * MB)


class MemoryProfile(unittest.TestCase):
    def measure(self, seconds=2, step_s=0.5, baseline_s=0.0):
        """measure_memory con un reloj propio: cada espera lo adelanta y hace crecer algo; contar los objetos de la foto
        de partida tarda `baseline_s` (un proceso con muchos objetos vivos, como la suite entera)."""
        now, hog = [0.0], []

        def grow(s):
            hog.append(bytearray(512 * 1024))   # lo que crece mientras se mide
            now[0] += s
        real_counts = selfprofile._type_counts

        def slow_counts():
            now[0] += baseline_s
            return real_counts()
        with mock.patch.object(selfprofile, "_clock", lambda: now[0]), mock.patch.object(selfprofile, "_sleep", grow), \
                mock.patch.object(selfprofile, "_type_counts", slow_counts):
            report = selfprofile.measure_memory(seconds, step_s=step_s)
        return report, hog

    def test_the_report_names_the_line_that_grew(self):
        import tracemalloc
        report, hog = self.measure()
        self.assertEqual(len(hog), 4)                            # 2 s en pasos de 0,5 s
        self.assertFalse(tracemalloc.is_tracing())              # se apaga al acabar
        self.assertIn("test_0112_rendimiento.py", report.split("Las pilas")[0])
        self.assertIn("crecimiento trazado: +", report)
        self.assertNotIn(os.path.expanduser("~"), report)        # solo rutas de módulos

    def test_a_slow_baseline_does_not_shorten_the_window(self):
        """Con muchos objetos vivos la foto de partida tarda segundos: la ventana cuenta desde que está tomada (en la
        suite entera tardaba 7 s y una medida de 2 s se quedaba sin ningún paso)."""
        report, hog = self.measure(baseline_s=7.0)
        self.assertEqual(len(hog), 4)
        self.assertIn("test_0112_rendimiento.py", report.split("Las pilas")[0])

    def test_the_request_file_is_clamped_and_not_for_the_gate(self):
        """Revisión B1: la petición es un fichero; los segundos se recortan al leerla, y el gate no traza memoria."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        started = []
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}), \
                mock.patch.object(selfprofile.threading, "Thread",
                                  lambda target, args, kwargs, **k: types.SimpleNamespace(
                                      start=lambda: started.append((args, kwargs)))):
            with open(os.path.join(d, selfprofile.REQUEST), "w") as f:
                f.write('{"seconds": 999999, "memory": true}')
            self.assertTrue(selfprofile.maybe_start())
            self.assertEqual(started[-1], ((selfprofile.MEMORY_MAX_SECONDS,), {"gate": False, "memory": True}))
            selfprofile._running.clear()
            with open(os.path.join(d, selfprofile.GATE_REQUEST), "w") as f:
                f.write('{"seconds": 60, "memory": true}')
            self.assertFalse(selfprofile.maybe_start(gate=True))
        selfprofile._running.clear()

    def test_request_asks_for_memory(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}):
            req = selfprofile.request(99999, memory=True)
            self.assertEqual((req["memory"], req["seconds"]), (True, selfprofile.MEMORY_MAX_SECONDS))
            self.assertTrue(selfprofile.pending()["memory"])


# ── H2 · quién administra, sin `sudo -l` cada 10 min ─────────────────────────
def _pw(name, uid, shell="/bin/bash"):
    return pwd.struct_passwd((name, "x", uid, uid, "", f"/home/{name}", shell))


class AdminsBySignature(unittest.TestCase):
    """Sin volver a `sudo -n -l -U` por cada cuenta cada pocos minutos, ni por las que no tienen shell."""

    USERS = {"root": (0, "/bin/bash"), "ana": (1000, "/bin/bash"), "bob": (1001, "/bin/bash"),
             "nobody": (65534, "/usr/sbin/nologin"), "svc": (1005, "/bin/false")}

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.nss = os.path.join(self.d, "nsswitch.conf")
        self.write(self.nss, "passwd: files systemd\ngroup: files systemd\nhosts: files dns\n")
        self.sudoers = os.path.join(self.d, "sudoers")
        self.write(self.sudoers, "root ALL=(ALL) ALL\n@includedir " + os.path.join(self.d, "sudoers.d") + "\n")
        os.makedirs(os.path.join(self.d, "sudoers.d"))
        self.calls = []
        self.clock = [1000.0]

        def run(argv, **kw):
            self.calls.append(argv[-1])
            return subprocess.CompletedProcess(argv, 1, f"User {argv[-1]} is not allowed to run sudo on h.\n", "")
        users = self.USERS
        patches = [(pwd, "getpwnam", lambda n: _pw(n, *users[n]) if n in users else (_ for _ in ()).throw(KeyError(n))),
                   (pwd, "getpwall", lambda: [_pw(n, *v) for n, v in users.items()]),
                   (grp, "getgrgid", lambda g: grp.struct_group((f"g{g}", "x", g, []))),
                   (grp, "getgrnam", lambda n: (_ for _ in ()).throw(KeyError(n))),
                   (admins.os, "getgrouplist", lambda name, gid: [gid]),
                   (admins.runcmd, "run", run), (admins.runcmd, "tool", lambda c: "/usr/bin/sudo"),
                   (admins, "PAM_SU", ()), (admins, "DOAS_CONF", ()), (admins, "SUDOERS", (self.sudoers,)),
                   (admins, "SUDOERS_D", (os.path.join(self.d, "sudoers.d"),)),
                   (admins, "USERDB", (os.path.join(self.d, "userdb"),)),
                   (admins, "SUDO_CONF", os.path.join(self.d, "sudo.conf")),
                   (admins, "HOSTNAME_FILES", (os.path.join(self.d, "hostname"),)), (admins, "ALTFILES", ()),
                   (admins, "HOMED", os.path.join(self.d, "io.systemd.Home")),
                   (admins, "WATCHED", (os.path.join(self.d, "group"),)), (admins, "NSSWITCH", self.nss),
                   (admins.time, "monotonic", lambda: self.clock[0])]
        for obj, name, value in patches:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        admins.invalidate()
        self.addCleanup(admins.invalidate)

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)
        # cada escritura, con su mtime: dos del mismo tamaño en el mismo tic del kernel también dan firmas distintas
        self.writes = getattr(self, "writes", 0) + 1
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000 * self.writes))

    def test_all_local_the_answer_lasts_while_nothing_changes(self):
        self.assertFalse(admins.account_is_admin("bob"))
        self.clock[0] += admins.ADMIN_LOCAL_TTL_S - 60            # casi una hora después: sin volver a preguntar
        self.assertFalse(admins.account_is_admin("bob"))
        self.assertEqual(self.calls, ["bob"])
        self.write(os.path.join(self.d, "sudoers.d", "bob"), "bob ALL=(ALL) ALL\n")
        admins.account_is_admin("bob")                            # cambió lo que lo decide: se vuelve a preguntar
        self.assertEqual(self.calls, ["bob", "bob"])

    def test_with_local_nss_it_still_expires_within_an_hour(self):
        """Revisión A4: lo que la firma no recoja (quitarle sudo a alguien) se ve como mucho en una hora."""
        admins.account_is_admin("bob")
        self.clock[0] += admins.ADMIN_LOCAL_TTL_S + 1
        admins.account_is_admin("bob")
        self.assertEqual(self.calls, ["bob", "bob"])

    def test_nested_includes_userdb_and_many_drop_ins_are_in_the_signature(self):
        """Revisión A4: un @include que hace @includedir, un registro de userdb editado en su sitio y la entrada 300 de
        sudoers.d."""
        inc, extra = os.path.join(self.d, "sudoers.local"), os.path.join(self.d, "extra.d")
        os.makedirs(extra)
        self.write(os.path.join(extra, "bob"), "bob ALL=(ALL) ALL\n")
        self.write(inc, f"@includedir {extra}\n")
        self.write(self.sudoers, f"root ALL=(ALL) ALL\n@include {inc}\n")
        before = admins.signature()
        os.unlink(os.path.join(extra, "bob"))
        self.assertNotEqual(admins.signature(), before)
        os.makedirs(os.path.join(self.d, "userdb"))
        rec = os.path.join(self.d, "userdb", "bob.user")
        self.write(rec, '{"userName":"bob","memberOf":["wheel"]}\n')
        before = admins.signature()
        self.write(rec, '{"userName":"bob","memberOf":["users"]}\n')
        self.assertNotEqual(admins.signature(), before)
        for i in range(300):
            open(os.path.join(self.d, "sudoers.d", f"a{i:03d}"), "w").close()
        before = admins.signature()
        self.write(os.path.join(self.d, "sudoers.d", "a299"), "bob ALL=(ALL) ALL\n")
        self.assertNotEqual(admins.signature(), before)
        before = admins.signature()
        self.write(os.path.join(self.d, "sudo.conf"), "Path sudoers_file /elsewhere\n")
        self.assertNotEqual(admins.signature(), before)

    def test_systemd_homed_running_is_not_local(self):
        self.assertFalse(admins.network_sources(self.nss))
        open(os.path.join(self.d, "io.systemd.Home"), "w").close()
        self.assertTrue(admins.network_sources(self.nss))

    def test_with_a_directory_the_answer_still_expires(self):
        self.write(self.nss, "passwd: files sss\ngroup: files sss\nsudoers: files sss\n")
        self.assertTrue(admins.network_sources(self.nss))
        admins.account_is_admin("bob")
        self.clock[0] += admins.ADMIN_TTL_S + 1
        admins.account_is_admin("bob")
        self.assertEqual(self.calls, ["bob", "bob"])

    def test_nsswitch_and_includes_are_part_of_the_signature(self):
        extra = os.path.join(self.d, "elsewhere", "sudoers.local")
        os.makedirs(os.path.dirname(extra))
        self.write(extra, "# nada\n")
        self.write(self.sudoers, f"root ALL=(ALL) ALL\n@include {extra}\n")
        before = admins.signature()
        self.write(extra, "bob ALL=(ALL) ALL\n")
        self.assertNotEqual(admins.signature(), before)
        before = admins.signature()
        self.write(self.nss, "passwd: files ldap\ngroup: files ldap\n")
        self.assertNotEqual(admins.signature(), before)
        self.assertFalse(admins.network_sources(os.path.join(self.d, "plain")) is False)   # ilegible: prudente

    def test_accounts_without_a_login_shell_are_not_asked(self):
        self.assertEqual(admins.admin_names(), {"root"})
        self.assertEqual(sorted(self.calls), ["ana", "bob"])       # ni nobody (65534) ni svc (/bin/false)

    def test_the_gate_lookup_reuses_the_answer(self):
        runs = []

        class R:
            returncode, stdout = 1, "User x is not allowed to run sudo"
        guard._sudo_said.clear()
        guard._sudo_runs.clear()
        self.addCleanup(guard._sudo_said.clear)
        self.addCleanup(guard._sudo_runs.clear)
        with mock.patch.object(guard.runcmd, "tool", return_value="/usr/bin/sudo"), \
                mock.patch.object(guard.runcmd, "run", side_effect=lambda *a, **k: runs.append(1) or R()):
            got = [guard._sudo_says_admin_cached("bob", now=100.0 + i * 600) for i in range(5)]
            self.assertEqual(got, [False] * 5)
            self.assertEqual(len(runs), 1)
            self.write(os.path.join(self.d, "sudoers.d", "x"), "bob ALL=(ALL) ALL\n")
            guard._sudo_says_admin_cached("bob", now=3000.0)
            self.assertEqual(len(runs), 2)                         # cambió la firma
            guard._sudo_says_admin_cached("bob", now=3000.0 + guard.GATE_ADMINS_EVERY_S + 1)
            self.assertEqual(len(runs), 3)                         # y como mucho una hora


# ── H2 · nft: sin procesos que no cambian nada ───────────────────────────────
class _R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


class NftWithoutUselessProcesses(unittest.TestCase):
    def setUp(self):
        from arx.modules import response
        self.response = response
        self.argv = []

        def run(argv, **kw):
            self.argv.append([str(a) for a in argv])
            return _R(0)
        for obj, name, value in ((response.subprocess, "run", run), (response, "_is_linux_root", lambda: True),
                                 (response, "_nft_available", lambda: True),
                                 (response, "ensure_own_exemption", lambda *a, **k: True)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_leftover_meter_sets_do_not_relist_the_chain_each_time(self):
        """Un host que viene de 0.1.1.1 guarda los sets de los meters de antes (arx_tpp4/6) sin regla que los use:
        cada montaje volvía a lanzar `nft -a list chain`. Ahora se quitan una vez y el montaje no lista nada."""
        from arx.modules.response import nft
        listing = ("table inet arx {\n\tset arx_tpp4 {\n\t\ttype ipv4_addr\n\t}\n\tset arx_tpp6 {\n\t\ttype "
                   "ipv6_addr\n\t}\n\tchain input {\n\t\tct state new ip saddr @tarpit4 add @arx_tpq4 { ip saddr limit "
                   "rate over 50/second burst 5 packets } drop\n\t}\n}\n")
        with mock.patch.object(nft, "_table_listing", lambda: listing):
            self.assertTrue(nft._nft_setup())
        flat = [" ".join(a) for a in self.argv]
        self.assertFalse([a for a in flat if a.startswith("nft -a list")], flat)
        self.assertIn("nft delete set inet arx arx_tpp4", flat)
        self.assertIn("nft delete set inet arx arx_tpp6", flat)

    def test_a_failed_cleanup_does_not_fail_the_setup(self):
        from arx.modules.response import nft
        listing = "table inet arx {\n\tset arx_tpp4 {\n\t}\n\tchain input {\n\t}\n}\n"

        def run(argv, **kw):
            self.argv.append([str(a) for a in argv])
            return _R(1 if argv[:3] == ["nft", "delete", "set"] else 0)
        with mock.patch.object(nft, "_table_listing", lambda: listing), \
                mock.patch.object(self.response.subprocess, "run", run):
            self.assertTrue(nft._nft_setup())

    def test_no_account_cuts_no_nft_each_sweep(self):
        """c2u_peer4/6 se vaciaban y rellenaban con un `nft -f` en cada barrido, también sin ningún corte por cuenta."""
        from arx.modules import nftnl
        from arx.modules.response import blocking, nft
        kernel = {"c2u_peer4": [], "c2u_peer6": []}
        listing = "table inet arx {\n\tset c2u_peer4 {\n\t}\n\tset c2u_peer6 {\n\t}\n}\n"
        with mock.patch.object(nft, "_table_listing", lambda: listing), \
                mock.patch.object(blocking, "blocks_in_force", lambda: []), \
                mock.patch.object(nftnl, "set_elements", lambda name: kernel[name]):
            self.assertTrue(nft.sync_c2u_peers())
            self.assertEqual(self.argv, [])
            kernel["c2u_peer4"] = [{"key": b"x"}]              # quedó un par de un corte ya levantado: se vacía
            self.assertTrue(nft.sync_c2u_peers())
            self.assertEqual([a[:3] for a in self.argv], [["nft", "-f", "-"]])
        with mock.patch.object(nft, "_table_listing", lambda: listing), \
                mock.patch.object(blocking, "blocks_in_force", lambda: []), \
                mock.patch.object(nftnl, "set_elements", lambda name: None):   # netlink no contesta: como antes
            self.argv.clear()
            nft.sync_c2u_peers()
            self.assertEqual(len(self.argv), 1)


class SshSocketPortsFromSystemd(unittest.TestCase):
    """`ssh_ports` se pide en cada barrido: lo que escucha ssh.socket se pregunta a systemd por D-Bus (sin procesos), y
    es lo que está en vigor (también tras editar un drop-in y recargar: revisión A5)."""

    def setUp(self):
        from arx.modules.response import policy
        self.policy = policy
        policy._ssh_socket_cache.forget()
        self.addCleanup(policy._ssh_socket_cache.forget)

    def test_listen_by_dbus_without_systemctl(self):
        from arx import sdbus
        listen = {"ssh.socket": {"Listen": [("Stream", "[::]:2222"), ("Stream", "0.0.0.0:22"), ("Datagram", "53")]}}
        with mock.patch.object(self.policy.os, "geteuid", return_value=0, create=True), \
                mock.patch.object(sdbus, "show_raw", lambda units, props, iface=None: listen), \
                mock.patch.object(self.policy.recon, "_run", side_effect=AssertionError("systemctl")):
            self.assertEqual(self.policy._ssh_socket_ports(), {22, 2222})

    def test_without_dbus_systemctl_as_before(self):
        from arx import sdbus
        with mock.patch.object(self.policy.os, "geteuid", return_value=0, create=True), \
                mock.patch.object(sdbus, "show_raw", lambda *a, **k: None), \
                mock.patch.object(self.policy.recon, "_run", lambda argv, **k: "Listen=[::]:2022 (Stream)\n"):
            self.assertEqual(self.policy._ssh_socket_ports(), {2022})


class RestartDoesNotLaunderEscalations(unittest.TestCase):
    """Revisión A6: la foto de privwatch al arrancar daba por buena cualquier escalada del hueco entre guardianes."""

    def w(self, rel, text):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def proc(self, pid, ppid, uid, birth):
        self.w(f"proc/{pid}/status", f"Name:\tsh\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        self.w(f"proc/{pid}/stat", f"{pid} (sh) S {ppid} " + " ".join(["0"] * 17) + f" {birth} 0 0\n")

    def setUp(self):
        from arx.modules import privwatch
        self.pw = privwatch
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        saved = {k: dict(getattr(privwatch, k)) for k in ("_creds", "_gcreds", "_marked")}
        state = dict(privwatch._state)

        def restore():
            for k, v in saved.items():
                getattr(privwatch, k).clear()
                getattr(privwatch, k).update(v)
            privwatch._state.clear()
            privwatch._state.update(state)
        self.addCleanup(restore)
        for k in saved:
            getattr(privwatch, k).clear()
        self.p = os.path.join(self.d, "proc")
        privwatch._state.update(proc=self.p, since=6000)

    def test_what_escalated_in_the_gap_is_judged(self):
        self.proc(100, 1, 1000, birth=500)       # la shell sin privilegios (la vio el guardián anterior)
        self.proc(150, 1, 0, birth=600)          # era uid 1000 y se hizo root en el hueco (el mismo nacimiento)
        self.proc(200, 100, 0, birth=5000)       # nació en el hueco, root, de un padre sin privilegios
        self.proc(300, 1, 0, birth=100)          # root desde antes (un servicio): nada
        prev = {"ticks": 4000, "creds": {"100": [[1000] * 4, 500], "150": [[1000] * 4, 600]},
                "marked": {"100": {"pid": 100, "birth": 500, "root": [100, 500], "uid": 1000}}}
        self.pw.snapshot(self.p)
        judged = []
        with mock.patch.object(self.pw, "_judge", lambda pid, prev, *a, **k: judged.append((pid, prev)) or None):
            self.pw.judge_gap(prev, proc=self.p)
        self.assertEqual(sorted(judged), [(150, (1000,) * 4), (200, (1000,) * 4)])
        self.assertEqual(self.pw._marked[100]["root"], (100, 500))   # la marca, otra vez en su sitio

    def test_judged_with_enforce_and_the_file_used_once(self):
        """Revisión R5: lo del hueco se juzga con `enforce` (se para como si se hubiera visto escalar), y lo que dejó el
        guardián anterior se consume al leerlo."""
        self.proc(100, 1, 1000, birth=500)
        self.proc(200, 100, 0, birth=5000)
        self.pw._remember(self.pw._creds, 100, (1000,) * 4)
        seen = []
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}), \
                mock.patch.object(self.pw, "_boot_id", return_value="b1"), \
                mock.patch.object(self.pw, "_boot_ticks", return_value=4000):
            self.assertTrue(self.pw.save_exit(self.p))
            self.pw._creds.clear()
            self.pw._state.update(since=None)
            enforce = lambda: True  # noqa: E731
            with mock.patch.object(self.pw, "_judge", lambda pid, prev, ts, enf, *a, **k: seen.append((pid, enf))), \
                    mock.patch("arx.modules.containers.describe", create=True):
                self.pw.start(self.p, enforce=enforce)
            self.assertEqual(seen, [(200, enforce)])
            self.assertIsNone(self.pw._load_exit())                  # ya consumido

    def test_saved_at_exit_and_only_for_the_same_boot(self):
        self.proc(100, 1, 1000, birth=500)
        self.pw._remember(self.pw._creds, 100, (1000,) * 4)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}), \
                mock.patch.object(self.pw, "_boot_id", return_value="b1"), \
                mock.patch.object(self.pw, "_boot_ticks", return_value=7000):
            self.assertTrue(self.pw.save_exit(self.p))
            got = self.pw._load_exit()
            self.assertEqual((got["ticks"], got["creds"]["100"]), (7000, [[1000] * 4, 500]))
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}), \
                mock.patch.object(self.pw, "_boot_id", return_value="b2"):
            self.assertIsNone(self.pw._load_exit())                  # de otro arranque del sistema: nada


# ── H2 · el reloj sin procesos cada minuto ───────────────────────────────────
class ClockWithoutProcesses(unittest.TestCase):
    def setUp(self):
        obstime.reset_cache()
        self.addCleanup(obstime.reset_cache)
        saved = dict(obstime._libc)
        self.addCleanup(lambda: obstime._libc.update(saved))

    def test_no_ldconfig_to_find_libc(self):
        obstime._libc.update(h=None, denied=False)
        with mock.patch("ctypes.util.find_library", side_effect=AssertionError("ldconfig -p")):
            obstime._adjtimex()
            obstime._adjtimex()

    def test_a_denied_adjtimex_is_not_tried_again(self):
        tries = []
        fake = types.SimpleNamespace(adjtimex=lambda buf: tries.append(1) or -1)
        obstime._libc.update(h=fake, denied=False)
        with mock.patch.object(obstime.ctypes, "get_errno", return_value=1):   # EPERM: ProtectClock
            self.assertIsNone(obstime._adjtimex())
            self.assertIsNone(obstime._adjtimex())
        self.assertEqual(tries, [1])

    def test_timedated_is_asked_hourly_while_synced_and_again_after_a_step(self):
        clock = {"mono": 100.0, "wall": 1_800_000_000.0}
        asked = []
        fake_time = types.SimpleNamespace(monotonic=lambda: clock["mono"], time=lambda: clock["wall"])
        with mock.patch.object(obstime, "_adjtimex", return_value=None), \
                mock.patch.object(obstime, "TIMESYNC_FLAG", "/nonexistent/arx-flag"), \
                mock.patch.object(obstime, "_timedatectl", lambda: asked.append(1) or True), \
                mock.patch.object(obstime, "time", fake_time):
            for _ in range(60):                       # una hora de vueltas, una por minuto
                self.assertTrue(obstime.synced())
                clock["mono"] += 59
                clock["wall"] += 59
            self.assertEqual(len(asked), 1)
            clock["wall"] += 30                       # el reloj salta: se vuelve a preguntar
            obstime.synced()
            self.assertEqual(len(asked), 2)

    def test_not_synced_is_asked_again_each_minute(self):
        clock = {"mono": 100.0, "wall": 1_800_000_000.0}
        asked = []
        fake_time = types.SimpleNamespace(monotonic=lambda: clock["mono"], time=lambda: clock["wall"])
        with mock.patch.object(obstime, "_adjtimex", return_value=None), \
                mock.patch.object(obstime, "TIMESYNC_FLAG", "/nonexistent/arx-flag"), \
                mock.patch.object(obstime, "_timedatectl", lambda: asked.append(1) or False), \
                mock.patch.object(obstime, "time", fake_time):
            for _ in range(3):
                self.assertFalse(obstime.synced())
                clock["mono"] += 61
                clock["wall"] += 61
        self.assertEqual(len(asked), 3)               # al arrancar, el paso a «sincronizado» se ve en un minuto


if __name__ == "__main__":
    unittest.main()
