"""tmpleak5 (rev-tmpleak5, punto 2): «si alguien borra las dos marcas con el gate parado, P5 se salta entero».

  · Con TPM: el gate sube el contador NV una vez al empezar cada episodio sin poder guardar (y otra al acabarlo): el
    estado del disco queda por detrás y el gate siguiente lo ve («rolled_back»), con marcas o sin ellas. Con su propia
    marca, creída, eso es lo esperado (el respaldo de P5, alto); sin ella, una copia de antes (crítico). Y en el camino
    de un estado que no se puede comprobar, cada llave reaprende su contador.
  · Con BPF LSM: el episodio va también al conjunto fijado de los secretos (un mapa que root no quita ni escribe con el
    gate parado), con la huella de la última marca: quitar las marcas no se salta el respaldo y una marca vieja no se
    cree.
"""
import os

os.environ["ARX_LANG"] = "es"

import collections  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import itertools  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from arx import accounts, config, totp, tpmseal  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402

from _cuentas_fake import TestKey as TestKeyHw, _Gate as _AccountsGate  # noqa: E402

SET1, SET2 = "/sys/fs/bpf/arx-sec-1", "/sys/fs/bpf/arx-sec-2"


class _Unsaved(_AccountsGate):
    def setUp(self):
        for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR"):   # _Gate las cambia: se devuelven como estaban
            self.addCleanup(lambda k=k, v=os.environ.get(k): os.environ.pop(k, None) if v is None
                            else os.environ.__setitem__(k, v))
        super().setUp()

    def full(self):
        real = config.write_json

        def write(path, data, *a, **k):
            if os.path.basename(str(path)) == accounts.GATE_STATE:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            return real(path, data, *a, **k)
        return mock.patch.object(config, "write_json", write)

    def failed_saves(self, times=1):
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            for _ in range(times):
                self.assertFalse(self.k._persist_auth())

    def save(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.k._persist_auth())

    def restart(self):
        """systemctl kill arx-gate y que vuelva: el de antes no se para en orden."""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.start()
        return out.getvalue()

    def marks(self):
        return [p for p in selfprotect._unsaved_paths() if p is not None and os.path.exists(p)]

    def run_mark(self):
        return selfprotect._unsaved_paths()[0]

    def disk(self):
        return config.state_dir() / accounts.GATE_STATE

    def with_key(self):
        hw = TestKeyHw("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line, "fido")[0])
        self.start()                                           # sin estado que comprobar («previous»): lo estricto
        self.k.files["config"] = selfprotect.read_watched("config")      # y una cuenta avala la configuración que hay
        return accounts.keys_of(self.k.accts["accounts"]["mperez"])[0]["id"]

    def tampered(self):
        return [e for e in self.k.events if e["action"] == "self_state_tampered"]


class _WithTpm(_Unsaved):
    def setUp(self):
        super().setUp()
        from _tpm2fake import patch_tpm
        from test_0112_lim_confianza_tpm import FakeTPM
        self.tpm = FakeTPM()
        counter = tpmseal.NVCounter(device="/dev/fake-tpm")
        counter._xfer = self.tpm.xfer
        p = mock.patch.dict(tpmseal._nv, {"counter": counter, "why": None})
        p.start()
        self.addCleanup(p.stop)
        patch_tpm(self)
        counter.ensure()
        self.counter = counter

    def opened(self, obj):
        return tpmseal.state_open(selfprotect.GATE_SEAL, json.loads(json.dumps(obj)))[0]


class TheTpmCounterRemembersTheEpisode(_WithTpm):
    def test_the_counter_goes_up_once_per_episode_and_once_more_when_it_ends(self):
        self.start()
        c0 = self.counter.read()
        self.assertEqual(self.k._auth_nv, c0)
        self.failed_saves(times=3)
        self.assertEqual(self.counter.read(), c0 + 1)          # una escritura de la NVRAM por episodio, no por intento
        with open(self.run_mark(), encoding="utf-8") as f:
            mark = json.load(f)["state"]
        self.assertEqual(self.opened(mark), "ok")              # la marca, con la época nueva
        self.assertEqual(self.opened(config.read_json(self.disk(), {})), "rolled_back")   # el disco, por detrás
        self.save()
        self.assertEqual(self.counter.read(), c0 + 2)
        self.assertEqual(self.opened(config.read_json(self.disk(), {})), "ok")
        self.assertEqual(self.opened(mark), "rolled_back")     # una copia de una marca de ese episodio ya no vale

    def test_the_state_taken_away_during_the_episode_does_not_skip_it(self):
        """El contador sube al empezar el episodio aunque en ese momento no esté el estado en el disco: quien lo quite un
        instante y luego reponga su copia (y quite las marcas) no consigue un «ok» por un estado atrasado."""
        self.start()
        self.save()
        copy = self.disk().read_bytes()
        c0 = self.counter.read()
        self.disk().unlink()
        self.failed_saves(times=2)
        self.assertEqual(self.counter.read(), c0 + 1)
        for p in self.marks():
            os.unlink(p)
        self.disk().write_bytes(copy)
        self.restart()
        self.assertEqual(self.k.auth_seal, "rolled_back")

    def test_a_state_missing_at_the_start_with_a_counter_does_not_skip_it(self):
        """Sin el estado al arrancar pero con el contador ya en uso («previous» o «forged»): un guardado que falla sube el
        contador igual, y una copia repuesta después sigue por detrás."""
        self.start()
        self.save()
        copy = self.disk().read_bytes()
        self.k.close()
        self.disk().unlink()
        self.restart()
        self.assertIn(self.k.auth_seal, ("previous", "forged", "gone"))
        c0 = self.counter.read()
        self.failed_saves()
        self.assertEqual(self.counter.read(), c0 + 1)
        for p in self.marks():
            os.unlink(p)
        self.disk().write_bytes(copy)
        self.restart()
        self.assertNotIn(self.k.auth_seal, selfprotect.SEALED_GOOD)

    def _start_full(self):
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.start()

    def test_a_state_read_goes_up_even_if_the_counter_reads_as_new(self):
        self.start()
        self.save()
        with mock.patch.object(tpmseal, "_nv_seen", lambda: 0):
            self.failed_saves()
        self.assertTrue(self.k._nv_episode)

    def test_with_the_counter_in_use_and_no_state_read_it_goes_up(self):
        self.start()
        self.save()
        self.k.close()
        self.disk().unlink()
        c0 = self.counter.read()
        self._start_full()                                      # sin estado y con el disco lleno desde el arranque
        self.assertTrue(self.k._nv_episode)
        self.assertGreater(self.counter.read(), c0)

    def test_a_state_read_at_the_start_goes_up_with_the_disk_full_from_the_start(self):
        """El estado leído al arrancar cuenta aunque ningún guardado de ese gate entre y el contador se lea como nuevo."""
        self.start()
        self.save()
        self.k.close()
        with mock.patch.object(tpmseal, "_nv_seen", lambda: 0):
            self._start_full()
        self.assertTrue(self.k._nv_episode)

    def test_with_the_tpm_silent_it_goes_up(self):
        self.start()
        self.save()
        self.k.close()
        self.disk().unlink()
        with mock.patch.object(tpmseal, "_nv_seen", lambda: None):
            self._start_full()
        self.assertTrue(self.k._nv_episode)

    def test_both_marks_deleted_with_the_gate_stopped_do_not_skip_it(self):
        kid = self.with_key()
        self.k.auth.setdefault("sk_counters", {})[kid] = 5
        self.save()
        self.failed_saves()
        for p in self.marks():
            os.unlink(p)                                       # root, con el gate parado
        self.restart()
        self.assertEqual(self.k.auth_seal, "rolled_back")
        self.assertEqual([e["what"] for e in self.tampered()], [["rolled_back"]])
        self.assertEqual(self.k.auth["prudent"]["why"], "rolled_back")
        self.assertIn(kid, self.k.auth["sk_relearn"])          # su contador no se toma: la llave pide el código
        self.assertNotIn(kid, self.k.auth.get("sk_counters") or {})

    def test_with_its_own_mark_the_state_behind_is_what_was_expected(self):
        kid = self.with_key()
        self.failed_saves()
        self.restart()
        self.assertEqual(self.k.auth_seal, "rolled_back")
        self.assertEqual(self.tampered(), [])                  # no es una copia de antes: lo dice su marca
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))
        self.assertEqual(self.k.auth["prudent"]["why"], "unsaved")
        self.assertIn(kid, self.k.auth["sk_relearn"])
        self.assertEqual(self.k.auth["counters"]["mperez"], int(self.now // totp.STEP_S) + 1)
        f = selfprotect.gate_health_findings(self.ask({"op": "status"}))
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("self_state_unsaved", "high")])
        self.assertEqual(self.marks(), [])
        self.restart()                                         # ya guardado con la época de ahora: nada
        self.assertEqual(self.k.auth_seal, "ok")
        self.assertEqual(self.tampered(), [])
        self.assertIsNone(getattr(self.k, "auth_closed", None))

    def test_an_orderly_stop_in_the_middle_of_it_keeps_the_mark_good(self):
        self.with_key()
        self.failed_saves()
        with self.full(), contextlib.redirect_stdout(io.StringIO()):
            self.k.close()                                     # sube el contador y no puede guardar: la marca, al día
        self.restart()
        self.assertEqual(self.tampered(), [])
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))

    def test_a_mark_of_an_episode_that_ended_does_not_explain_an_older_state(self):
        self.start()
        before = self.disk().read_bytes()
        self.failed_saves()
        with open(self.run_mark(), "rb") as f:
            mark = f.read()
        self.save()                                            # vuelve a guardar: otra época
        self.disk().write_bytes(before)                        # root, con el gate parado: el estado y la marca de antes
        with open(self.run_mark(), "wb") as f:
            f.write(mark)
        self.restart()
        self.assertEqual([e["what"] for e in self.tampered()], [["rolled_back"]])
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))

    def test_a_state_restored_from_an_older_copy_makes_each_key_relearn(self):
        kid = self.with_key()
        old = self.disk().read_bytes()
        self.k.close()
        self.disk().write_bytes(old)
        self.restart()
        self.assertEqual([e["what"] for e in self.tampered()], [["rolled_back"]])
        self.assertIn(kid, self.k.auth["sk_relearn"])

    def test_a_state_checked_later_that_turns_out_older_relearns_too(self):
        kid = self.with_key()
        raw = config.read_json(self.disk(), {})
        real = tpmseal.state_open

        def state_open(name, obj):
            return ("rolled_back", {}) if "governs" in obj else real(name, obj)
        for mark, said in ((None, 1), (self.k._auth_snapshot(), 0)):
            self.k.auth.pop("sk_relearn", None)
            self.k.events.clear()
            self.k._auth_recheck, self.k._auth_recheck_at, self.k._mark_recheck = raw, 0.0, mark
            with mock.patch.object(tpmseal, "state_open", state_open), contextlib.redirect_stdout(io.StringIO()):
                self.k._recheck_auth(now=time.time() + selfprotect.AUTH_RECHECK_S + 1)
            self.assertIn(kid, self.k.auth["sk_relearn"])
            self.assertEqual(len(self.tampered()), said)       # con su marca creída, lo esperado


class TheReferenceIsWhatAnAccountVouched(_WithTpm):
    """Con el TPM sin contestar al arrancar, lo que se tiene mientras tanto es provisional: al comprobarse el estado se
    compara el disco con lo que avaló el gate anterior, y lo provisional nunca se sella como avalado."""
    LOOSE = {"lang": "es", "protect": {"enabled": False}}

    def setUp(self):
        super().setUp()
        self.put(self.LOOSE)
        self.start()
        self.k.files["config"] = selfprotect.read_watched("config")      # como tras avalarlo una cuenta
        self.save()
        self.vouched = self.photo(self.k)
        self.assertEqual(self.vouched, self.LOOSE)

    def put(self, conf):
        config.config_path().write_text(json.dumps(conf), encoding="utf-8")

    def photo(self, k):
        return json.loads(json.dumps(k._sealed_memory()["photos"]["config"]))

    def start_late(self):
        """Arranca sin que el TPM conteste; después contesta."""
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", {})):
            self.restart()
        self.assertIn("config", self.k._strict_files)
        self.assertNotEqual(self.k.files["config"], self.vouched)        # provisional: sin lo que afloja

    def checked(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.k._recheck_auth(now=time.time() + selfprotect.AUTH_RECHECK_S + 1)
            self.k._persist_auth()

    def said(self):
        return [(e["file"], bool(e.get("while_stopped"))) for e in self.tampered()]

    def test_explained_by_its_mark_the_vouched_one_is_back(self):
        self.failed_saves()
        self.start_late()
        self.checked()
        self.assertEqual(self.k.auth_seal, "rolled_back")
        self.assertEqual(self.k._strict_files, {})
        self.assertEqual(self.photo(self.k), self.vouched)
        self.assertEqual(self.said(), [])
        self.restart()
        self.assertEqual((self.k.auth_seal, self.said()), ("ok", []))
        self.assertEqual(self.k.files["config"], self.vouched)

    def test_a_change_made_with_the_gate_stopped_is_told_when_checked(self):
        self.put({"lang": "es"})
        self.k.files["config"] = selfprotect.read_watched("config")
        self.save()
        self.failed_saves()
        self.put(self.LOOSE)
        self.start_late()
        self.checked()
        self.assertEqual(self.said(), [("config", True)])
        self.assertEqual(self.k.files["config"], {"lang": "es"})         # lo avalado sigue en vigor

    def test_and_at_the_start_with_the_tpm_answering(self):
        self.put({"lang": "es"})
        self.k.files["config"] = selfprotect.read_watched("config")
        self.save()
        self.failed_saves()
        self.put(self.LOOSE)
        self.restart()
        self.assertEqual(self.k.auth_seal, "rolled_back")
        self.assertEqual(self.said(), [("config", True)])
        self.assertEqual(self.k.files["config"], {"lang": "es"})

    def test_without_the_mark_it_stays_strict(self):
        self.failed_saves()
        for p in self.marks():
            os.unlink(p)
        self.start_late()
        strict = self.k.files["config"]
        self.checked()
        self.assertEqual(self.k.files["config"], strict)
        self.assertEqual([e["what"] for e in self.tampered() if e["file"] == "gate-auth.json"], [["rolled_back"]])

    def announce(self, conf, op):
        """Lo que anuncia una orden con el pase completo de su cuenta."""
        g = {"account": "ana", "perm": "configure", "op": op, "full": True}
        with mock.patch.object(self.k, "_grant", lambda token, pid: g):
            return self.k._wrote({"file": "config", "grant": "t", "content": conf}, 4242)

    def later(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.k.watch_files(now=time.monotonic())
            self.k.watch_files(now=time.monotonic() + selfprotect.START_GRACE_S + 1)

    def test_an_order_given_meanwhile_goes_on_top_of_what_was_vouched(self):
        self.start_late()
        new = {**self.LOOSE, "gate": {"mode": "observe"}}
        self.put(new)
        self.assertEqual(self.announce(new, "gate-observe"), {"ok": True})
        self.later()
        self.assertEqual(self.said(), [])
        self.checked()
        self.assertEqual(self.k.files["config"], new)
        self.later()
        self.assertEqual(self.said(), [])
        self.assertEqual(self.photo(self.k), new)
        self.restart()
        self.assertEqual((self.k.files["config"], self.said()), (new, []))

    def test_the_order_may_be_announced_before_its_file_is_there(self):
        self.start_late()
        new = {**self.LOOSE, "gate": {"mode": "observe"}}
        self.announce(new, "gate-observe")
        self.checked()
        self.assertEqual(self.k.files["config"], new)
        self.k.watch_files(now=time.monotonic())
        self.put(new)
        self.later()
        self.assertEqual(self.said(), [])

    def test_what_the_order_did_not_say_is_still_told(self):
        self.start_late()
        new = {**self.LOOSE, "gate": {"mode": "observe"}}
        both = {**new, "channels": {"loosen": "code"}}
        self.put(both)
        r = self.announce(both, "gate-observe")
        self.assertEqual((r["ok"], r["held"]), (False, ["channels.loosen"]))
        self.checked()
        self.assertEqual(self.k.files["config"], new)
        self.later()
        self.assertEqual([e["what"] for e in self.tampered()], [["channels.loosen"]])

    def test_what_only_hardens_meanwhile_does_not_leave_the_provisional_one(self):
        self.start_late()
        new = {**self.LOOSE, "accounts": {"require_key": True}, "protect": {"enabled": False, "tpm_strict": True}}
        self.put(new)
        strict = self.k.files["config"]
        self.k.files["config"] = {**strict, "lang": "es", "telemetry": {"consent": "no"}}       # lo tomó el vigilante
        self.checked()
        self.assertEqual(self.k.files["config"], new)
        self.assertEqual(self.said(), [])

    def test_a_lost_key_takes_the_disk_only_if_an_account_prepared_it(self):
        for prepared in (True, False):
            with self.subTest(prepared=prepared):
                self.k.files["config"] = selfprotect.read_watched("config")
                self.save()
                self.start_late()
                strict = self.k.files["config"]
                with mock.patch.object(tpmseal, "state_open", lambda name, d: ("key_lost", {})), \
                        mock.patch.object(selfprotect, "_reseal_prepared", lambda: prepared):
                    self.checked()
                self.assertEqual(self.k.files["config"], self.vouched if prepared else strict)


class FakeKernel:
    """Los conjuntos fijados y su mapa del episodio, sin el núcleo: obj_get, map_items, map_update y map_delete sobre
    un diccionario por conjunto (los descriptores son de verdad, de /dev/null, para que cerrarlos no cierre otro)."""

    def __init__(self, test):
        self.maps: dict[str, dict] = {}
        self.fd_path: dict[int, str] = {}
        self.unreadable: set = set()
        self.guards: list = []
        for name in ("obj_get", "map_items", "map_update", "map_delete"):
            p = mock.patch.object(bpflsm, name, getattr(self, name))
            p.start()
            test.addCleanup(p.stop)
        p = mock.patch.object(bpflsm, "secret_sets", lambda root=None: sorted(m for m in self.maps if "#" not in m))
        p.start()
        test.addCleanup(p.stop)
        p = mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None)
        p.start()
        test.addCleanup(p.stop)
        test.addCleanup(lambda: [g.close() for g in self.guards])

    def _fd(self, path):
        fd = os.open(os.devnull, os.O_RDONLY)
        self.fd_path[fd] = path
        return fd

    def guard(self, path):
        """El conjunto de `path` para el gate (nuevo, o el de antes por relevo)."""
        self.maps.setdefault(path, {})
        self.maps.setdefault(path + "#who", {})
        g = bpflsm.SecretGuard(path, {"episode": self._fd(path), "who": self._fd(path + "#who")}, {}, True)
        self.guards.append(g)
        return g

    def obj_get(self, path, flags=0):
        d, name = os.path.split(path)
        if d in self.unreadable:
            raise bpflsm.BpfError(errno.EPERM, "denied")
        if name != "episode" or d not in self.maps:
            raise bpflsm.BpfError(errno.ENOENT, "no such pin")
        return self._fd(d)

    def map_items(self, fd, ks, vs, limit=0):
        return dict(self.maps[self.fd_path[fd]])

    def map_update(self, fd, k, v):
        self.maps[self.fd_path[fd]][k] = v

    def map_delete(self, fd, k):
        return self.maps[self.fd_path[fd]].pop(k, None) is not None


class TheKernelRemembersTheEpisode(_Unsaved):
    def setUp(self):
        super().setUp()
        self.kern = FakeKernel(self)

    def test_the_episode_goes_into_the_pinned_set_with_the_last_marks_fingerprint(self):
        self.start()
        self.k.sec = self.kern.guard(SET1)
        self.failed_saves()
        (eid, e), = bpflsm.open_episodes().items()
        self.assertEqual(e["sha"], selfprotect._file_sha(self.run_mark()))
        self.assertAlmostEqual(e["since"], self.k.auth_unsaved["since"], places=3)
        self.k.auth["counters"]["mperez"] += 1
        self.failed_saves()                                            # la marca, al día; la huella la sigue
        self.assertEqual(bpflsm.open_episodes()[eid]["sha"], selfprotect._file_sha(self.run_mark()))
        self.save()
        self.assertEqual(bpflsm.open_episodes(), {})
        self.assertEqual(self.kern.maps[SET1], {})

    def test_both_marks_deleted_with_the_gate_stopped_do_not_skip_it(self):
        kid = self.with_key()
        self.k.sec = self.kern.guard(SET1)
        self.failed_saves()
        for p in self.marks():
            os.unlink(p)                                       # root, con el gate parado (el conjunto sigue ocupado)
        out = self.restart()
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))
        self.assertEqual(self.k.auth["prudent"]["why"], "unsaved")
        self.assertIn(kid, self.k.auth["sk_relearn"])
        self.assertEqual(self.k.auth["counters"]["mperez"], int(self.now // totp.STEP_S) + 1)
        self.assertIn("pide a cada llave de seguridad el código de la cuenta", out)
        self.assertTrue(bpflsm.open_episodes())                # hasta que este gate tenga el conjunto y haya guardado
        self.k.sec = self.kern.guard(SET1)                     # el relevo: el mismo conjunto
        self.k._sync_secrets()
        self.assertEqual(bpflsm.open_episodes(), {})
        self.restart()
        self.assertIsNone(getattr(self.k, "auth_closed", None))

    def mark_then_more(self):
        kid = self.with_key()
        self.k.sec = self.kern.guard(SET1)
        self.failed_saves()
        with open(self.run_mark(), "rb") as f:
            stale = f.read()
        self.k.auth.setdefault("sk_counters", {})[kid] = 50
        self.failed_saves()                                            # otra firma sin guardar: la marca y su huella, al día
        return kid, stale

    def test_the_last_mark_is_believed(self):
        kid, _stale = self.mark_then_more()
        out = self.restart()
        self.assertIsNone(getattr(self.k, "auth_closed", None))
        self.assertEqual(self.k.auth["sk_counters"][kid], 50)
        self.assertIn("los tomó de donde los dejó en /run", out)

    def test_a_mark_that_is_not_the_last_one_is_not_believed(self):
        kid, stale = self.mark_then_more()
        with open(self.run_mark(), "wb") as f:
            f.write(stale)                                     # root vuelve a poner la de antes (sellada y buena)
        self.restart()
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))
        self.assertNotEqual((self.k.auth.get("sk_counters") or {}).get(kid), 50)
        self.assertIn(kid, self.k.auth["sk_relearn"])

    def test_another_sets_episode_once_taken_into_account_is_marked_as_seen(self):
        self.with_key()
        self.k.sec = self.kern.guard(SET1)
        self.failed_saves()
        for p in self.marks():
            os.unlink(p)
        self.restart()                                         # sin relevo: otro conjunto, y el de antes ocupado
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))
        self.k.sec = self.kern.guard(SET2)
        self.k._sync_secrets()
        self.assertEqual(bpflsm.open_episodes(), {})
        self.assertTrue(self.kern.maps[SET1])                  # ese ya no se puede escribir: sigue ahí…
        self.assertEqual([struct.unpack("<IIQ", k)[0] for k in self.kern.maps[SET2]], [bpflsm.EPISODE_SEEN])   # …visto
        self.restart()
        self.assertIsNone(getattr(self.k, "auth_closed", None))

    def test_an_episode_before_the_set_goes_in_when_there_is_one(self):
        self.start()
        self.failed_saves()
        self.assertEqual(bpflsm.open_episodes(), {})
        self.k.sec = self.kern.guard(SET1)
        self.k._sync_secrets()
        self.assertEqual(len(bpflsm.open_episodes()), 1)
        self.save()
        self.assertEqual(bpflsm.open_episodes(), {})

    def test_a_set_that_cannot_be_read_counts_as_an_episode(self):
        self.with_key()
        self.kern.maps[SET1] = {}
        self.kern.unreadable.add(SET1)
        self.restart()
        self.assertIsNotNone(getattr(self.k, "auth_closed", None))


class TheEpisodeMap(unittest.TestCase):
    """El mapa del episodio en el conjunto: se crea y se fija con los demás, su id va en `ids` (solo el gate o el
    guardián lo escriben), ningún programa lo escribe, y un conjunto de antes (sin él) se sigue adoptando."""

    def test_it_is_made_pinned_and_guarded_like_the_rest(self):
        self.assertIn("episode", bpflsm.SEC_RDONLY_PROG)
        made, pinned, ids = [], [], []
        n = itertools.count(100)

        def fake_create(ks, vs, maxe, name, kind=bpflsm.BPF_MAP_TYPE_HASH, flags=0):
            made.append((name, flags))
            return next(n)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.object(bpflsm, "map_create", fake_create), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": fd}), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: ids.append((fd, k))), \
                mock.patch.object(bpflsm, "prog_load", lambda *a, **k: (next(n), "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: next(n)), \
                mock.patch.object(bpflsm, "obj_pin", lambda fd, p: pinned.append(os.path.basename(p))), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: collections.defaultdict(lambda: 1)), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "kernel_dev", lambda d: d), \
                mock.patch.object(bpflsm.SecretGuard, "hold_mount", lambda self: None), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")):
            g = bpflsm.SecretGuard.create((1, 2), root=tmp, name="arx-sec-77")
            other = bpflsm.SecretGuard.create((1, 2), root=tmp)
            before = sorted(os.listdir(tmp))
            with mock.patch.object(bpflsm, "discard_set") as gone:
                self.assertRaises(FileExistsError, bpflsm.SecretGuard.create, (1, 2), root=tmp, name="arx-sec-77")
            gone.assert_not_called()                 # el que ya estaba no es suyo: no lo quita
            self.assertEqual(sorted(os.listdir(tmp)), before)
        for made_one in (g, other):                  # lo único de verdad: el de su directorio (los demás, números)
            if made_one.dir_fd is not None:
                self.addCleanup(os.close, made_one.dir_fd)
        self.assertEqual(g.path, os.path.join(tmp, "arx-sec-77"))    # el nombre que el gate anotó antes de crearlo
        self.assertRegex(os.path.basename(other.path), r"\A" + bpflsm.PIN_PREFIX + r"\d+\Z")
        self.assertEqual(sorted(bpflsm.secret_sets(tmp)), sorted((g.path, other.path)))
        self.assertIn((b"arx_sec_epis", bpflsm.BPF_F_RDONLY_PROG), made)
        self.assertIn("episode", pinned)
        ep = g.fds["episode"]
        self.assertIn((g.fds["ids"], struct.pack("<I", ep)), ids)   # su id, en los que solo escriben gate y guardián

    def test_a_set_from_before_without_it_is_still_adopted(self):
        infos = {n: {"id": i, "key": ks, "value": vs, "flags": bpflsm.BPF_F_RDONLY_PROG if n in bpflsm.SEC_RDONLY_PROG
                     else 0} for i, (n, (ks, vs, _m, _k)) in enumerate(bpflsm.SEC_MAP_SPECS.items(), 1)}
        by_fd = {}

        def obj_get(path, flags=0):
            name = os.path.basename(path)
            if name == "episode":
                raise bpflsm.BpfError(errno.ENOENT, "no such pin")
            fd = os.open(os.devnull, os.O_RDONLY)
            by_fd[fd] = name
            return fd
        ids = {n: v["id"] for n, v in infos.items() if n != "episode"}
        with mock.patch.object(bpflsm, "obj_get", obj_get), \
                mock.patch.object(bpflsm, "map_info", lambda fd: infos[by_fd[fd]]), \
                mock.patch.object(bpflsm, "map_items", lambda *a, **k: {}):
            g = bpflsm.SecretGuard.adopt("/sys/fs/bpf/arx-sec-1", ids)
            self.addCleanup(g.close)
            self.assertNotIn("episode", g.fds)
            self.assertFalse(g.episode_put(bpflsm.EPISODE_OPEN, 1))
            with self.assertRaises(OSError):                   # si el guardián dijo que lo tiene, tiene que estar
                bpflsm.SecretGuard.adopt("/sys/fs/bpf/arx-sec-1", {**ids, "episode": 7})

    def test_open_episodes_counts_what_no_set_has_seen(self):
        kern = FakeKernel(self)
        a, b = kern.guard(SET1), kern.guard(SET2)
        a.episode_put(bpflsm.EPISODE_OPEN, 10, 1.5, "ab" * 32)
        a.episode_put(bpflsm.EPISODE_OPEN, 11, 2.5, None)
        b.episode_put(bpflsm.EPISODE_SEEN, 10)
        self.assertEqual(bpflsm.open_episodes(), {11: {"since": 2.5, "sha": None}})
        kern.maps["/sys/fs/bpf/arx-sec-3"] = {}
        kern.unreadable.add("/sys/fs/bpf/arx-sec-3")
        self.assertIn(0, bpflsm.open_episodes())               # uno que no se puede leer: falla cerrado


if __name__ == "__main__":
    unittest.main()
