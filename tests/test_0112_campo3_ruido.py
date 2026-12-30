"""0.1.2 · campo rc3: ruido, textos, el escudo credexec y las escrituras con el gate reiniciándose.

  · H19: «incidentes recientes» sin lo que Arx anota de sí mismo (unos 170 cierres de época al día), una línea por
    vacuna y día, arx-revive callado cuando no hace nada, y la fuerza bruta o el escaneo de una IP ya bloqueada en medio;
  · H20: «usuario más probado: » con un nombre vacío, y una contención que se levanta sola no dice «no caduca»;
  · H14: la cobertura del núcleo no se construye antes que el linaje (credexec necesita sus tracepoints), se rehace si
    el linaje llega después, y `arx doctor` dice lo que no cargó;
  · H17: lo que puede esperar no se pierde por un fallo de escritura de otro tipo que el disco lleno, ni un incidente.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cli, config  # noqa: E402
from arx.i18n import tr  # noqa: E402
from arx.modules import authsvc, bpflsm, logchain, recon, response, selfprotect, sensors, service, vaccines  # noqa: E402,E501


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s"),
                                         "ARX_CONFIG_DIR": os.path.join(self.tmp, "c"),
                                         "ARX_RUN_DIR": os.path.join(self.tmp, "run")})
        p.start()
        self.addCleanup(p.stop)


class RecentIncidents(_Tmp):
    def test_arxs_own_records_go_apart_and_counted(self):
        now = time.time()
        at = datetime.fromtimestamp(now - 60, timezone.utc).isoformat(timespec="seconds")
        old = datetime.fromtimestamp(now - 3 * 86400, timezone.utc).isoformat(timespec="seconds")
        path = os.path.join(self.tmp, "incidents.jsonl")
        lines = [{"at": old, "kind": "log_epoch", "detail": "época vieja"}]
        for i in range(3):
            lines.append({"at": at, "kind": "incident", "sev": "high", "detail": f"ataque {i}"})
            lines += [{"at": at, "kind": "log_epoch", "detail": "el sello público cerró una época"}] * 20
        lines.append({"at": at, "kind": "pkg_manifest_sealed", "detail": "manifiestos sellados"})
        with open(path, "w") as f:
            f.write("".join(json.dumps(x) + "\n" for x in lines) + "{roto\n")
        shown, internal = cli.recent_incidents(path, now=now)
        self.assertEqual([e["detail"] for e in shown], ["ataque 0", "ataque 1", "ataque 2"])
        self.assertEqual(internal, {"public seal of the log": 60, "package seal": 1})

    def test_only_the_end_of_a_big_log_is_read(self):
        path = os.path.join(self.tmp, "incidents.jsonl")
        with open(path, "w") as f:
            f.write(json.dumps({"kind": "incident", "detail": "el primero"}) + "\n")
            f.write(("x" * 1000 + "\n") * 600)
            f.write(json.dumps({"kind": "incident", "detail": "el último"}) + "\n")
        shown, _ = cli.recent_incidents(path)
        self.assertEqual([e["detail"] for e in shown], ["el último"])


class VaccineOncePerDay(unittest.TestCase):
    def setUp(self):
        self.rec = []
        p = mock.patch.object(response, "record", lambda e: self.rec.append(e["detail"]))
        p.start()
        self.addCleanup(p.stop)
        self.st, self.applied = {}, {"decoy.d1.20261219": {}}

    def renew(self, now, new=()):
        out = {"applied": ["decoy.d1.20261219", *new], "renewed": ["decoy.d1.20261219"]}
        self.applied.update({v: {} for v in new})
        return vaccines._tell_applied(self.st, out, now, self.applied, tr("decoy channel"))

    def test_the_same_vaccine_renewed_every_hour_is_one_line_a_day(self):
        day = datetime(2026, 12, 19, 0, 30, tzinfo=timezone.utc)
        for h in range(48):                            # cada hora, dos días
            self.assertEqual(self.renew(day + timedelta(hours=h)), [])
        self.assertEqual(len(self.rec), 2)   # la primera del 19 y la primera del 20
        self.assertIn("decoy.d1.20261219 actualizada (+1)", self.rec[0])
        self.assertIn("decoy.d1.20261219 actualizada (+24)", self.rec[1])   # las 23 del 19 que no se dijeron, y esta
        self.assertEqual(self.renew(day + timedelta(days=2), new=["decoy.d2.20261221"]), ["decoy.d2.20261221"])


class ReviveIsQuiet(unittest.TestCase):
    def test_systemd_does_not_write_three_lines_every_fifteen_minutes(self):
        text = service.revive_unit_text()
        self.assertIn("LogLevelMax=notice\n", text)
        self.assertIn("ExecCondition=", text)


class AlreadyBlocked(_Tmp):
    def setUp(self):
        super().setUp()

        class R:
            returncode, stderr, stdout = 0, "", ""
        for obj, name, value in ((response.subprocess, "run", lambda argv, **kw: R()),
                                 (response, "_is_linux_root", lambda: True), (response, "_nft_available", lambda: True),
                                 (response, "_nft_setup", lambda: True), (response, "_never_block_ips", lambda: set())):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def brute(fails):
        ip = "77.239.124.215"
        return {"sev": "high", "kind": "auth_bruteforce", "target": {"ip": ip, "user": "root", "fails": fails},
                "detail": f"{fails} fallos de autenticación desde {ip}", "fp_key": f"auth_bruteforce|{fails}|{ip}"}

    def test_the_same_attacker_still_blocked_is_medium_and_says_what_it_was(self):
        now = datetime.now(timezone.utc)
        first = response.handle(self.brute(8), enforce=True, cfg={}, now=now)
        self.assertEqual(first["sev"], "high")
        f = self.brute(13)
        again = response.handle(f, enforce=True, cfg={}, now=now + timedelta(minutes=5))
        self.assertTrue((again.get("revert") or {}).get("existing"), again.get("status"))
        self.assertEqual((again["sev"], again.get("sev_found"), f["sev"]), ("med", "high", "med"))


class Texts(unittest.TestCase):
    def test_an_empty_user_name_is_said(self):
        self.assertEqual(sensors.user_label(""), "(vacío)")
        self.assertEqual(sensors.user_label("  "), "(vacío)")
        self.assertEqual(sensors.user_label("root"), "root")
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        log = os.path.join(tmp, "ftp.log")
        open(log, "w").close()
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(tmp, "s")}), \
                mock.patch.object(recon, "local_ips", lambda: set()):
            authsvc.scan(now=1.0, sources={"ftp": (log,)}, learning=False, known=set())
            with open(log, "a") as f:
                f.write("".join(f'Mon Dec  8 10:00:00 2026 [pid 4{i}] [] FAIL LOGIN: Client "198.51.100.7"\n'
                                for i in range(6)))
            out = authsvc.scan(now=2.0, sources={"ftp": (log,)}, learning=False, known=set())
        self.assertIn("usuario más probado: (vacío)", out[0]["detail"])

    def test_a_containment_that_lifts_by_itself_does_not_say_it_never_expires(self):
        from arx.modules.response import confinement, intents
        target = {"unit": "smbd.service", "cgroup": "system.slice/smbd.service"}

        class W:
            ok, refusal = True, ""

            def commit(self, revert=None):
                pass

        class Ahead:
            def __enter__(self):
                return W()

            def __exit__(self, *a):
                return False
        with mock.patch.object(intents, "_write_ahead", lambda *a, **k: Ahead()), \
                mock.patch.object(confinement, "_already_confined", lambda pid, revert: False), \
                mock.patch.object(confinement, "_confine_pid",
                                  lambda pid: {"unit": "smbd.service", "path": target["cgroup"], "set": "confined2"}):
            held, _r, _l = confinement._confine("/usr/sbin/smbd", [10],
                                                {"kind": "untrusted_update", "target": {**target, "until_trusted": True}})
            verdict, _r, _l = confinement._confine("/usr/sbin/smbd", [10], {"kind": "untrusted_update",
                                                                             "target": target})
        self.assertNotIn("no caduca", held)
        self.assertIn("recupera la red solo", held)
        self.assertIn("no caduca, decides tú", verdict)


class _FakeCover:
    def __init__(self, maps=None, lineage=None, **k):
        self.lineage = lineage
        self.loaded = {"setuid": True, **({"credexec": True} if lineage is not None else {})}
        self.why = {} if lineage is not None else {"credexec": tr("needs the lineage tracepoints")}
        self.wants_lineage = set() if lineage is not None else {"credexec"}
        self.modes, self.closed = {}, False
        _FakeCover.built.append(self)

    def close(self):
        self.closed = True

    def set_policy(self, hooks):
        pass


class CredexecOrder(unittest.TestCase):
    """Lo que pasaba en las cuatro máquinas: el hilo arx-kcover construía la cobertura antes de que el repaso del gate
    cargara el linaje, y `credexec` («necesita los tracepoints del linaje») no se cargaba nunca."""

    def setUp(self):
        _FakeCover.built = []
        from arx.modules import bpflsm, kguard
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k.cfg, self.k.kc, self.k.kc_mode, self.k.mod_unlocked_until = {}, None, None, 0
        self.k.lock, self.k.events = mock.MagicMock(), []
        self.k.kc_sync_lock = selfprotect.threading.Lock()
        self.k.lin_lock = selfprotect.threading.Lock()
        self.k.lin, self.k.lin_why, self.k.kc_why = None, None, None
        self.k.retry = {"kcover": selfprotect.Backoff(), "lineage": selfprotect.Backoff()}
        self.k.maps, self.k.sg = object(), None
        self.lineage_ok = [True]

        def load_lineage():
            if self.lineage_ok[0]:
                self.k.lin = object()
        for obj, name, value in ((kguard, "KernelCover", _FakeCover), (kguard, "settings", lambda cfg: {
                "mode": "enforce", "strict": False}), (bpflsm, "available", lambda: (True, "bpf")),
                (selfprotect.Keeper, "_sync_lineage_locked", lambda self_: load_lineage()),
                (selfprotect.Keeper, "_shield_refresh", lambda self_: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_cover_does_not_wait_for_the_lineage_and_is_rebuilt_with_it(self):
        """B4 (revisión): los demás ganchos, ya; credexec, en cuanto el linaje está (la nueva antes de soltar la vieja)."""
        self.k._sync_kcover()
        first = self.k.kc
        self.assertNotIn("credexec", first.loaded)
        self.k._sync_lineage()
        self.k._sync_kcover()
        self.assertEqual(len(_FakeCover.built), 2)
        self.assertIn("credexec", self.k.kc.loaded)
        self.assertTrue(first.closed)

    def test_a_cover_built_without_the_lineage_is_rebuilt_when_it_arrives(self):
        self.lineage_ok[0] = False
        self.k._sync_kcover()
        first = self.k.kc
        self.assertNotIn("credexec", first.loaded)
        self.k._sync_kcover()                       # sin linaje todavía: nada que rehacer
        self.assertIs(self.k.kc, first)
        self.k.lin = object()                       # llega el linaje (un reintento del repaso)
        self.k._sync_kcover()
        self.assertIsNot(self.k.kc, first)
        self.assertTrue(first.closed)
        self.assertIn("credexec", self.k.kc.loaded)

    def test_a_cover_missing_credexec_for_another_reason_is_not_rebuilt(self):
        self.lineage_ok[0] = False
        self.k._sync_kcover()
        self.k.kc.why["credexec"] = "loaded without the login session on this kernel"
        self.k.kc.wants_lineage = set()   # lo que pone kguard cuando no fue por el linaje
        self.k.lin = object()
        self.assertFalse(self.k.kc_wants_lineage(self.k.kc))


class TheGatesOwnCanary(unittest.TestCase):
    """Con credexec cargado, el canario de credforge del gate (un hilo suyo con una identidad legítima falsa, cada
    10 min) dejaba un crítico «retiene una credencial de root que nunca obtuvo» si el gate se reiniciaba antes de que
    el guardián leyera el registro (su pid ya no era de Arx). Lo marca el gate al drenarlo, vivo."""

    def ev(self, **k):
        return {"action": "kcover", "hook": "credforge", "pid": 7353, "start": 1, "exe": "/usr/bin/python3.13",
                "comm": "python3", "uid": 0, "b": 65534, "denied": True, "class": "service", **k}

    def test_the_gates_own_record_is_not_a_finding(self):
        from arx.modules import kguard, kshield
        with mock.patch.object(kshield, "_own", lambda pid: False):
            self.assertEqual(kguard.findings([self.ev(own=True)]), [])
            self.assertEqual([f["kind"] for f in kguard.findings([self.ev()])], ["uid_elevation"])

    def test_the_guard_looking_at_the_call_sudo_is_in_is_its_own(self):
        """Para juzgar un sudo, el guardián lee en qué llamada está: solo eso, y solo si es el guardián comprobado."""
        look = {"hook": "ptrace", "denied": False, "comm2": "sudo", "a": 5605}
        guard = (5108, bpflsm.ROLE_GUARD, 25576)
        rows = [self.ev(**look, pid=5108, start=25576), self.ev(**look, pid=5108, start=99),
                self.ev(**look, pid=5108, start=None), self.ev(**look, pid=6000, start=25576),
                self.ev(pid=5108, start=25576), self.ev(pid=os.getpid())]
        mine = [True, None, None, None, None, True]
        gone = selfprotect.Keeper.__new__(selfprotect.Keeper)
        gone._remember_guard(guard)            # comprobado vivo antes; al leer su fila ya había acabado
        for k, alive, own in ((selfprotect.Keeper.__new__(selfprotect.Keeper), guard, mine),
                              (selfprotect.Keeper.__new__(selfprotect.Keeper), None, [None] * 5 + [True]),
                              (gone, None, mine), (gone, (7000, bpflsm.ROLE_GUARD, 30000), mine)):
            got = [dict(r) for r in rows]
            with self.subTest(alive=alive), mock.patch.object(selfprotect.Keeper, "_live_guard", staticmethod(lambda: alive)):
                k._say_own(got)
                self.assertEqual([e.get("own") for e in got], own)
        for pid in range(20):
            gone._remember_guard((pid, bpflsm.ROLE_GUARD, 1))
        self.assertEqual(len(gone._guards_seen), selfprotect.GUARDS_SEEN_MAX)


class DoctorSaysCredexec(unittest.TestCase):
    """H14: si credexec no carga, arx doctor lo dice con su porqué (la comprobación kshield de kshieldfix)."""

    def test_credexec_missing_is_a_warning_with_its_reason(self):
        from arx.modules import doctor
        st = {"kcover": ["setuid", "memexec"], "kcover_missing": {"credexec": tr("needs the lineage tracepoints")},
              "lineage": ["exec", "exit", "fork"]}
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None: st):
            c = doctor.check_kshield({"cfg": {}})
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("credexec", c["detail"])
        self.assertIn("linaje", c["detail"])


class WritesWhileTheGateRestarts(_Tmp):
    def setUp(self):
        super().setUp()
        config.degrade_when_unwritable(True)
        self.addCleanup(config.degrade_when_unwritable, False)
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)

    def test_a_soft_write_waits_in_memory_and_is_written_on_the_next_turn(self):
        path = config.state_dir() / "watch.json"
        real = os.replace

        def busy(a, b):
            raise OSError(errno.EBUSY, "Device or resource busy")
        with mock.patch.object(config.os, "replace", busy):
            self.assertFalse(config.write_json(path, {"at": 1}, soft=True))
        self.assertEqual(config.read_json(path, {}), {"at": 1})
        with mock.patch.object(config.os, "replace", real):
            self.assertEqual(config.flush_overlays(), 1)
        with open(path) as f:
            self.assertEqual(json.load(f), {"at": 1})

    def test_what_is_not_soft_still_raises(self):
        with mock.patch.object(config.os, "replace", lambda a, b: (_ for _ in ()).throw(OSError(errno.EBUSY, "x"))):
            with self.assertRaises(OSError):
                config.write_json(config.state_dir() / "accounts.json", {"a": 1})

    def test_an_incident_that_cannot_be_written_waits_in_the_queue(self):
        path = config.state_dir() / "incidents.jsonl"
        logchain._queue.clear()
        self.addCleanup(logchain._queue.clear)

        def fail(*a, **k):
            raise OSError(errno.EBUSY, "Device or resource busy")
        with mock.patch.object(logchain, "append", fail), mock.patch.object(logchain, "append_unsealed", fail):
            self.assertEqual(logchain.record(path, {"kind": "incident", "detail": "x"}), {"queued": True})
        self.assertEqual(len(logchain._queue), 1)


if __name__ == "__main__":
    unittest.main()
