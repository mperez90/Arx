"""0.1.2 · rendimiento: la memoria y la CPU del guardián (campo 0.1.2rc3, H1 y H2).

H1: el guardián vigila la memoria de su propio cgroup (anónima frente al tope, eventos de tope, presión), avisa cerca
del tope y se reinicia de forma ordenada antes de que el núcleo lo frene; `arx status` y `arx doctor` lo dicen leyendo
el cgroup en vivo. La atribución de la saturación de memoria cuenta lo que no se puede devolver (sin la caché).
`arx profile --memory` dice qué línea de código hizo crecer la memoria.

H2: quién administra se guarda por la firma de lo que lo decide (sin volver a `sudo -l` cada 10 min); «¿está
sincronizado el reloj?» no lanza procesos cada minuto.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import grp  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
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
        """Señuelo, rc3 a las 40 h: 416 MB anónimos con memory.high en 384 MiB y «full» del 85 %: decía «bien»."""
        m = vitals.own_memory(self.cgroup(416 * MB, full60=85.0, events_high=8166660))
        bad, _warn = vitals.problems({"memory": m})
        self.assertTrue(bad)
        self.assertIn("416 MB de su tope de 402 MB", bad[0])
        self.assertIn("espera a la memoria el 85 % del tiempo", bad[0])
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

    def test_status_and_doctor_read_the_cgroup_live(self):
        """Ahogado, el guardián escribe watch.json tarde: status y doctor leen la memoria de su cgroup ahora."""
        from arx.modules import doctor
        choked = vitals.own_memory(self.cgroup(416 * MB, full60=85.0))
        watch = {"vitals": {"sensors": {}, "memory": {"anon": 100 * MB, "high": 402653184, "restarts_6h": 0}}}
        with mock.patch.object(guard, "watch_status", return_value=watch), \
                mock.patch.object(vitals, "unit_memory", return_value=dict(choked)):
            r = doctor.check_vitals({})
        self.assertEqual(r["status"], doctor.FAIL)
        self.assertIn("416 MB", r["detail"])
        self.assertIn("arx profile --memory", r["fix"])
        fine = vitals.own_memory(self.cgroup(100 * MB, name="fine"))
        with mock.patch.object(guard, "watch_status", return_value=watch), \
                mock.patch.object(vitals, "unit_memory", return_value=dict(fine)):
            self.assertEqual(doctor.check_vitals({})["status"], doctor.OK)

    def test_restarts_are_reported_afterwards(self):
        vitals.memory_restart_done()
        _bad, warn = vitals.problems({"memory": vitals.memory_status()})
        self.assertTrue(any("reinicios del guardián por su memoria en las últimas 6 h: 1" in w for w in warn), warn)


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

    def test_without_glibc_nothing(self):
        vitals._malloc["libc"] = False
        self.assertFalse(vitals.tune_malloc())
        self.assertIsNone(vitals.trim_malloc(force=True))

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
    def test_records_marks_notifies_saves_and_exits(self):
        records, sent, exits = [], [], []
        marker = os.path.join(self.d, "run", "memory-restart")
        reading = vitals.own_memory(self.cgroup(360 * MB, full60=12.0))
        with mock.patch.object(guard.response, "record", records.append), \
                mock.patch.object(service, "MEMORY_RESTART", marker), \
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

    def test_the_third_in_six_hours_is_critical(self):
        records = []
        for _ in range(2):
            vitals.memory_restart_done()
        with mock.patch.object(guard.response, "record", records.append), \
                mock.patch.object(service, "MEMORY_RESTART", os.path.join(self.d, "m")), \
                mock.patch.object(guard.notify, "channels", return_value=[]), \
                mock.patch.object(guard, "persist_watch_status", lambda: {}):
            guard._memory_restart({}, {"reason": "anon", "reading": {}}, exit_now=lambda code: None)
        self.assertEqual(records[0]["sev"], "crit")
        self.assertIn("3 reinicios en 6 h", records[0]["detail"])

    def test_its_stop_post_is_not_a_stop(self):
        """ExecStopPost tras el reinicio por memoria: el guardián ya lo registró y avisó; no es «Arx se detuvo»."""
        marker = os.path.join(self.d, "memory-restart")
        records, sent = [], []
        with mock.patch.object(service, "MEMORY_RESTART", marker), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "planned")), \
                mock.patch.object(service, "_final_beat", lambda why: sent.append(("beat", why))), \
                mock.patch.object(service, "_notify_and_record", lambda *a, **k: sent.append(a)), \
                mock.patch("arx.modules.response.record", records.append):
            self.assertTrue(service.mark_memory_restart())
            self.assertEqual(service.stopped(env={"SERVICE_RESULT": "success", "EXIT_CODE": "exited",
                                                  "EXIT_STATUS": "0"}), 0)
            self.assertEqual(records, [])
            self.assertEqual(sent, [("beat", "memory")])
            self.assertFalse(os.path.exists(marker))


class SaturationBlamesWhatCannotBeGivenBack(unittest.TestCase):
    def test_file_cache_is_not_blamed(self):
        """Señuelo: «user.slice 1494 MB» era la caché de leer un informe; la memoria de Arx no salía."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)

        def cg(rel, current, anon, file):
            os.makedirs(os.path.join(d, rel), exist_ok=True)
            with open(os.path.join(d, rel, "memory.current"), "w") as f:
                f.write(f"{current}\n")
            with open(os.path.join(d, rel, "memory.stat"), "w") as f:
                f.write(f"anon {anon}\nfile {file}\nshmem 0\n")
        cg("user.slice/user-1000.slice", 1494 * MB, 20 * MB, 1474 * MB)
        cg("system.slice/arx.service", 421 * MB, 416 * MB, 5 * MB)
        with mock.patch.object(pressure, "CGROUP_ROOT", d):
            top = pressure.measure(("memory",))["memory"]
        self.assertEqual(top, [("system.slice/arx.service", 416.0)])


class MemoryProfile(unittest.TestCase):
    def test_the_report_names_the_line_that_grew(self):
        import tracemalloc
        hog = []
        real_sleep = selfprofile.time.sleep

        def grow(_s):
            hog.append(bytearray(512 * 1024))   # lo que crece mientras se mide
            real_sleep(0)
        with mock.patch.object(selfprofile.time, "sleep", grow):
            report = selfprofile.measure_memory(2, step_s=0.5)
        self.assertFalse(tracemalloc.is_tracing())              # se apaga al acabar
        self.assertIn("test_0112_rendimiento.py", report.split("Las pilas")[0])
        self.assertIn("crecimiento trazado: +", report)
        self.assertNotIn(os.path.expanduser("~"), report)        # solo rutas de módulos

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
    """Señuelo: 17 cuentas × 6 por hora = 102 `sudo -n -l -U` por hora, cada uno por PAM, también `nobody`."""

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
                   (admins.subprocess, "run", run), (admins.shutil, "which", lambda c: "/usr/bin/sudo"),
                   (admins, "PAM_SU", ()), (admins, "DOAS_CONF", ()), (admins, "SUDOERS", (self.sudoers,)),
                   (admins, "SUDOERS_D", (os.path.join(self.d, "sudoers.d"),)), (admins, "USERDB", ()),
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
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000 * (len(text) + 1)))

    def test_all_local_the_answer_lasts_while_nothing_changes(self):
        self.assertFalse(admins.account_is_admin("bob"))
        self.clock[0] += admins.ADMIN_TTL_S * 50                  # horas después: sin volver a preguntar
        self.assertFalse(admins.account_is_admin("bob"))
        self.assertEqual(self.calls, ["bob"])
        self.write(os.path.join(self.d, "sudoers.d", "bob"), "bob ALL=(ALL) ALL\n")
        admins.account_is_admin("bob")                            # cambió lo que lo decide: se vuelve a preguntar
        self.assertEqual(self.calls, ["bob", "bob"])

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
        with mock.patch.object(guard.shutil, "which", return_value="/usr/bin/sudo"), \
                mock.patch.object(guard.subprocess, "run", side_effect=lambda *a, **k: runs.append(1) or R()):
            got = [guard._sudo_says_admin("bob", now=100.0 + i * 3600) for i in range(5)]
            self.assertEqual(got, [False] * 5)
            self.assertEqual(len(runs), 1)
            self.write(os.path.join(self.d, "sudoers.d", "x"), "bob ALL=(ALL) ALL\n")
            guard._sudo_says_admin("bob", now=20000.0)
            self.assertEqual(len(runs), 2)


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


class SshSocketPortsWithoutSystemctlEachSweep(unittest.TestCase):
    """`ssh_ports` se pide en cada barrido: con 10 s de plazo eran dos `systemctl show` por minuto en reposo."""

    def test_asked_again_only_when_its_units_change_or_after_five_minutes(self):
        from arx.modules.response import policy
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        clock, calls = [1000.0], []
        out = "Listen=[::]:2022 (Stream)\n"
        saved = dict(policy._ssh_socket_cache)
        self.addCleanup(lambda: policy._ssh_socket_cache.update(saved))
        policy._ssh_socket_cache.update(at=None, sig=None)
        with mock.patch.object(policy, "SSH_SOCKET_UNIT_DIRS", (d,)), \
                mock.patch.object(policy.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(policy.recon, "_run", lambda argv, **k: calls.append(argv) or out):
            for _ in range(9):                         # 4,5 min de barridos
                self.assertEqual(policy._ssh_socket_ports(), {2022})
                clock[0] += 30
            self.assertEqual(len(calls), 1)
            os.makedirs(os.path.join(d, "ssh.socket.d"))   # un drop-in nuevo: se pregunta ya
            policy._ssh_socket_ports()
            self.assertEqual(len(calls), 2)
            clock[0] += policy.SSH_SOCKET_TTL_S + 1
            policy._ssh_socket_ports()
            self.assertEqual(len(calls), 3)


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
