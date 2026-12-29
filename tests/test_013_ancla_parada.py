"""0.1.3 · la parada de Arx por un apagado, anclada en el núcleo hasta reiniciar: lo legítimo no da aviso.

El gate anota la línea de esa parada y el guardián, al volver, la compara con el registro. El registro cambia de forma
legítima (gira, su retención lo purga o lo compacta), el equipo se apaga, se reinicia o se corta, Arx se actualiza o se
quita: en ninguno de esos casos hay un aviso de registro alterado."""
import builtins
import contextlib
import errno
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, sdbus  # noqa: E402
from arx.modules import bpflsm, logchain, response, selfprotect, service  # noqa: E402

SET = "/sys/fs/bpf/arx/arx-sec-100"
T0 = 1_780_000_000.0


class _Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "c"),
                                         "ARX_RUN_DIR": os.path.join(self.d, "run")})
        p.start()
        self.addCleanup(p.stop)
        for x in ("s", "c", "run"):
            os.makedirs(os.path.join(self.d, x), mode=0o700)
        self.log = response._incidents_path()
        logchain._queue.clear()
        logchain._rot_backoff.update(fails=0, until=0.0)
        config.degrade_when_unwritable(False)
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        self.addCleanup(config.forget_failures)

    def small(self, **kw):
        p = mock.patch.multiple(logchain, **{"ROTATE_BYTES": 4000, "ROTATE_MIN_BYTES": 1000, "ROTATE_KEEP": 2,
                                             "COMPACT_KEEP_BYTES": 1 << 20, **kw})
        p.start()
        self.addCleanup(p.stop)

    def stop_line(self):
        """La parada por apagado de este arranque, sellada, y su ancla."""
        for i in range(3):
            self.add(i)
        got = logchain.append(self.log, {"kind": "self_stopped", "sev": "low", "stop": "shutdown", "boot": "b1",
                                         "soft": 0, "at": "2026-05-28T20:00:00+00:00", "detail": "parada"}, now=T0 + 3)
        self.seq = got[logchain.FIELD]["seq"] if logchain.FIELD in got else got["seq"]
        head = selfprotect.incident_line(self.seq)["head"]
        return {"kind": bpflsm.ANCHOR_STOP_SHUTDOWN, "aux": 0, "id": self.seq, "at": T0 + 3, "set": SET,
                "digest": selfprotect.stop_digest(head, "b1")}

    def add(self, i):
        return logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": f"cosa {i:04d}"}, now=T0 + i)

    def back(self, anchors, soft=0, boot="b1"):
        """El guardián vuelve: lo que apunta."""
        said = []
        with contextlib.ExitStack() as st:
            for target, name, new in (
                    (bpflsm, "anchor_entries", lambda root=None: list(anchors)),
                    (bpflsm, "secret_sets", lambda root=None: [SET]),
                    (selfprotect, "_arx_sets", list), (selfprotect, "own_sets", lambda state=None: {SET}),
                    (selfprotect, "_boot_id", lambda: boot),
                    (selfprotect, "ask_gate", lambda req, timeout=3.0: {"ok": True}),
                    (sdbus, "manager_property", lambda name, path=None:
                     {"SoftRebootsCount": soft, "SystemState": "running"}.get(name)),
                    (sdbus, "show", lambda unit, props, path=None: {"ActiveState": "active"}),
                    (service, "_notify_and_record", lambda *a, **k: None),
                    (response, "record", lambda ev, **k: said.append(ev["kind"]) or {})):
                st.enter_context(mock.patch.object(target, name, new))
            service.shutdown_stop_check(at_start=True)
        return said

    def in_the_log(self, seq):
        return selfprotect.incident_line(seq, everywhere=True) is not None


class TheLogMovesOn(_Base):
    """El apagado se canceló y, antes de que el guardián mire, el registro siguió su vida."""

    def test_the_line_is_there(self):
        self.assertEqual(self.back([self.stop_line()]), ["self_stopped"])

    def test_the_line_went_to_a_set_aside_file(self):
        self.small(ROTATE_KEEP=50)
        a = self.stop_line()
        i = 10
        while not logchain.rotated_files(self.log):
            self.add(i)
            i += 1
        self.assertIsNone(selfprotect.incident_line(self.seq))
        self.assertTrue(self.in_the_log(self.seq))
        self.assertEqual(self.back([a]), ["self_stopped"])

    def test_the_line_is_further_back_than_the_tail(self):
        self.stop_line()
        for i in range(10, 30):
            self.add(i)
        self.assertIsNone(selfprotect.incident_line(self.seq, tail=300))
        self.assertEqual(selfprotect.incident_line(self.seq, tail=300, everywhere=True)["stop"], "shutdown")

    def test_the_retention_removed_its_file(self):
        self.small(COMPACT_KEEP_BYTES=0)
        a = self.stop_line()
        for i in range(10, 300):
            self.add(i)
            if i % 20 == 0 and not self.in_the_log(self.seq):
                break
        self.assertFalse(self.in_the_log(self.seq))
        self.assertTrue(logchain.removed_by_rule(self.log, self.seq))
        self.assertEqual(self.back([a]), ["self_stopped"])

    def test_the_compaction_removed_it(self):
        self.small()
        a = self.stop_line()
        for i in range(10, 300):
            self.add(i)
            if i % 20 == 0 and not self.in_the_log(self.seq):
                break
        self.assertFalse(self.in_the_log(self.seq))
        self.assertTrue(logchain.removed_by_rule(self.log, self.seq))
        self.assertEqual(self.back([a]), ["self_stopped"])

    def test_the_rule_only_answers_for_what_it_removed(self):
        self.small(COMPACT_KEEP_BYTES=0)
        self.stop_line()
        for i in range(10, 200):
            self.add(i)
        last = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "la última"}, now=T0 + 500)
        last = last[logchain.FIELD]["seq"] if logchain.FIELD in last else last["seq"]
        self.assertFalse(logchain.removed_by_rule(self.log, last))
        self.assertFalse(logchain.removed_by_rule(self.log, last + 100))


class TheMachineGoesDown(_Base):
    def test_a_shutdown_or_a_reboot(self):
        """Otro arranque: el núcleo es otro, sin anclas, y la línea del registro es de antes."""
        self.stop_line()
        self.assertEqual(self.back([], boot="b2"), [])

    def test_a_soft_reboot(self):
        """El mismo núcleo y la marca de /run siguen: la cuenta de soft-reboots dice que ocurrió."""
        a = self.stop_line()
        config.write_json(service._stop_mark(), {"boot": "b1", "soft": 0, "at": T0})
        self.assertEqual(self.back([a], soft=1), [])

    def test_a_soft_reboot_and_then_a_cancelled_shutdown(self):
        """La marca que quedó en /run es de antes del soft-reboot; el ancla, de la parada de ahora: se dice esa."""
        a = dict(self.stop_line(), aux=1)
        config.write_json(service._stop_mark(), {"boot": "b1", "soft": 0, "at": T0 - 100})
        self.assertEqual(self.back([a], soft=1), ["self_stopped"])

    def test_the_power_goes(self):
        """Sin parada anotada, sin marca y sin anclas."""
        self.add(1)
        self.assertEqual(self.back([], boot="b2"), [])

    def test_the_disk_is_full_when_it_stops(self):
        """Sin línea sellada no hay qué anclar: no se pide, y al volver solo queda la marca de /run."""
        with mock.patch.object(selfprotect, "ask_gate", side_effect=AssertionError("no se pide")):
            self.assertFalse(service._anchor_stop({}))
            self.assertFalse(service._anchor_stop({"queued": True}))
        config.write_json(service._stop_mark(), {"boot": "b1", "soft": 0, "at": T0})
        self.assertEqual(self.back([]), ["self_stopped"])


class ArxIsUpdatedOrRemoved(_Base):
    def test_a_planned_stop_is_not_anchored(self):
        """La parada de una actualización o de quitar Arx no es la de un apagado."""
        planned = os.path.join(self.d, "planned")
        open(planned, "w").close()
        with mock.patch.object(service, "PLANNED_STOP", planned), \
                mock.patch.object(service, "_final_beat", lambda why: None), \
                mock.patch.object(service, "_anchor_stop", side_effect=AssertionError("no se ancla")), \
                mock.patch.object(service.runcmd, "run", lambda argv, **kw: mock.Mock(stdout="running\n",
                                                                                      returncode=0)):
            self.assertEqual(service.stopped(env={"SERVICE_RESULT": "success", "EXIT_CODE": "exited",
                                                  "EXIT_STATUS": "0"}), 0)

    def test_from_a_version_that_does_not_anchor(self):
        """Un conjunto sin anclas (o sin su mapa): nada que comparar."""
        self.stop_line()
        self.assertEqual(self.back([], boot="b2"), [])


class ExpiredActionsAreAnotherLog(_Base):
    def test_deleting_expired_days_leaves_the_incident_log(self):
        from arx.modules import actionlog
        a = self.stop_line()
        with mock.patch.object(actionlog, "_is_root", lambda: True), \
                mock.patch.object(actionlog, "status", lambda cfg: {"days": 90, "expired": [
                    {"t0": 1.0, "t1": 2.0, "bytes": 3, "file": "dia"}]}), \
                mock.patch.object(actionlog, "remove", lambda *x, **k: None), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(actionlog.expired_cli("delete", authorize=lambda p, x: "m", cfg={}), 0)
        self.assertEqual(self.back([a]), ["self_stopped"])


class _InRun(_Base):
    def setUp(self):
        super().setUp()
        old = dict(config._places)
        self.addCleanup(lambda: (config._places.clear(), config._places.update(old)))
        p = mock.patch.object(config, "_root_id", lambda: {"dev": 1})
        p.start()
        self.addCleanup(p.stop)
        self.path = os.path.join(self.d, "run", config.PLACES_FILE)

    def publish(self):
        config.remember_places({"/var/lib/arx": {"dev": 1, "fsid": 2}}, [], [], [])
        self.assertTrue(config.publish_places(0))
        return config.places_written()

    def previous_version_writes(self):
        with open(self.path) as f:
            doc = json.load(f)
        doc.pop("inner")
        doc.pop("schema")
        with open(self.path, "w") as f:
            json.dump(doc, f)
        os.chmod(self.path, 0o600)

    def verdict(self, places, ready):
        got = [{"kind": bpflsm.ANCHOR_PLACES, "aux": 0, "id": pid << 1, "at": at, "digest": d, "set": SET}
               for pid, at, d in places]
        got += [{"kind": bpflsm.ANCHOR_GATE_READY, "aux": 0, "id": pid, "at": at, "digest": bytes(32), "set": SET}
                for pid, at in ready]
        with mock.patch.object(bpflsm, "anchor_entries", lambda root=None: got), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: [SET]), \
                mock.patch.object(selfprotect, "_arx_sets", list):
            return selfprotect.places_verdict(config.published_doc(0), 0)


class WhatTheGateLeavesInRun(_InRun):
    def test_a_gate_that_comes_back_finds_its_own(self):
        d = self.publish()
        self.assertIsNone(self.verdict([(100, 5.0, d)], [(100, 6.0)]))

    def test_the_first_update_finds_no_anchor(self):
        self.publish()
        self.previous_version_writes()
        self.assertEqual(self.verdict([], [(90, 4.0)]), "old")

    def test_back_to_the_previous_version_and_again_to_this_one(self):
        """El gate anterior reescribió /run sin anclarlo, y el núcleo dice que fue el último que llegó a READY."""
        d = self.publish()
        self.previous_version_writes()
        self.assertEqual(self.verdict([(100, 5.0, d)], [(200, 9.0)]), "old")
        f = selfprotect.findings([{"at": 1.0, "action": "self_places_record", "why": "old"}])
        self.assertEqual(f[0]["sev"], "info")

    def test_each_gate_notes_that_it_is_the_one(self):
        """El que arranca con lo mismo en /run renueva el ancla con su pid; dos huellas como mucho."""
        have, clock = {}, iter(range(1, 99))
        sec = mock.Mock()
        sec.anchors = lambda: dict(have)
        sec.anchor_put = lambda kind, aux, aid, at, d, **k: have.update({(kind, aux, aid): (at, d)}) or True
        sec.anchor_drop = lambda *k: have.pop(k, None)
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = sec
        with mock.patch.object(selfprotect, "_soft_known", lambda: 0), \
                mock.patch.object(selfprotect, "_boot_clock", lambda: float(next(clock))):
            for pid, d in ((100, b"a"), (100, b"b"), (200, b"b"), (200, b"b"), (200, b"c")):
                with mock.patch.object(selfprotect.os, "getpid", lambda pid=pid: pid):
                    k._anchor_places(d * 32)
        self.assertEqual(sorted((key[2] >> 1, v[1][:1]) for key, v in have.items()), [(200, b"b"), (200, b"c")])

    def test_written_but_not_flushed_is_written(self):
        """El fichero ya es el nuevo: el gate sabe que lo escribió, y no lo anota otra vez en cada vuelta."""
        real = config.write_file

        def not_durable(path, data, *a, **k):
            real(path, data, *a, **k)
            raise config.NotDurable(errno.EIO, "x")
        config.remember_places({"/var/lib/arx": {"dev": 1, "fsid": 2}}, [], [], [])
        config._places.pop("written", None)
        with mock.patch.object(config, "write_file", not_durable):
            self.assertTrue(config.publish_places(0))
        self.assertEqual(config.places_written(), config.places_file_digest())


class _Reads(_Base):
    """El guardián vuelve y escribe de verdad en el registro lo que apunta."""

    def once(self, anchors, soft=0, broken=(), code=errno.EIO, gate=True, listing=False):
        """(lo que apuntó, las anclas que pidió dar por vistas, si puso otra vez el temporizador)."""
        said, seen, again = [], [], []
        real_open, real_list = open, os.listdir
        self.clock = getattr(self, "clock", T0 + 100) + 60

        def record(ev, **k):
            said.append(ev["kind"])
            return logchain.append(self.log, {**ev, "at": datetime.fromtimestamp(self.clock, timezone.utc).isoformat()},
                                   now=self.clock)

        def opened(p, *a, **k):
            if not isinstance(p, int) and str(p) in {str(x) for x in broken}:
                raise OSError(code, "x")
            return real_open(p, *a, **k)

        def listed(p="."):
            if listing and str(p) == os.path.dirname(str(self.log)):
                raise OSError(code, "x")
            return real_list(p)

        with contextlib.ExitStack() as st:
            for target, name, new in (
                    (bpflsm, "anchor_entries", lambda root=None: list(anchors)),
                    (bpflsm, "secret_sets", lambda root=None: [SET]),
                    (selfprotect, "_arx_sets", list), (selfprotect, "own_sets", lambda state=None: {SET}),
                    (selfprotect, "_boot_id", lambda: "b1"),
                    (selfprotect, "ask_gate", lambda req, timeout=3.0: seen.append(req["seq"]) or
                     ({"ok": True} if gate else None)),
                    (sdbus, "manager_property", lambda name, path=None:
                     {"SoftRebootsCount": soft, "SystemState": "running"}.get(name)),
                    (sdbus, "show", lambda unit, props, path=None: {"ActiveState": "active"}),
                    (service, "_notify_and_record", lambda *a, **k: None),
                    (service, "_schedule_shutdown_check", lambda *a, **k: again.append(1) or True),
                    (response, "record", record), (builtins, "open", opened), (os, "listdir", listed)):
                st.enter_context(mock.patch.object(target, name, new))
            service.shutdown_stop_check(at_start=True)
        return said, seen, bool(again)

    def another_stop(self, at):
        got = logchain.append(self.log, {"kind": "self_stopped", "sev": "low", "stop": "shutdown", "boot": "b1", "soft": 0,
                                         "at": datetime.fromtimestamp(at, timezone.utc).isoformat(), "detail": "parada"},
                              now=at)
        seq = got[logchain.FIELD]["seq"] if logchain.FIELD in got else got["seq"]
        return {"kind": bpflsm.ANCHOR_STOP_SHUTDOWN, "aux": 0, "id": seq, "at": at, "set": SET,
                "digest": selfprotect.stop_digest(selfprotect.incident_line(seq)["head"], "b1")}


class ItIsSaidOnce(_Reads):
    def test_the_log_already_says_it(self):
        """El gate no pudo darla por vista: el guardián que vuelve otra vez lo pide de nuevo y no repite el aviso."""
        a = self.stop_line()
        self.assertEqual(self.once([a], gate=False), (["self_stopped"], [self.seq], False))
        self.assertEqual(self.once([a], gate=False), ([], [self.seq], False))
        self.assertEqual(self.once([a]), ([], [self.seq], False))

    def test_a_later_stop_is_another_one(self):
        a = self.stop_line()
        self.once([a], gate=False)
        b = self.another_stop(self.clock + 300)
        self.clock += 600
        self.assertEqual(self.once([a, b])[0], ["self_stopped"])

    def test_a_stop_for_another_reason_after_it_is_not_a_shutdown(self):
        a = self.stop_line()
        self.once([a], gate=False)
        logchain.append(self.log, {"kind": "self_stopped", "sev": "med", "detail": "ventana", "at": datetime.fromtimestamp(
            self.clock + 300, timezone.utc).isoformat()}, now=self.clock + 300)
        self.clock += 600
        self.assertEqual(self.once([a], gate=False), ([], [self.seq], False))

    def test_the_same_boot_after_a_soft_reboot_is_another_one(self):
        a = self.stop_line()
        self.once([a], gate=False)
        self.assertEqual(self.once([{**a, "aux": 1}], soft=1)[0], ["self_stopped"])


class TheLogCannotBeRead(_Reads):
    """Que ahora no se pueda leer no es que falte: no se dice nada de esa parada y se mira otra vez."""

    def set_aside(self, keep=50):
        self.small(ROTATE_KEEP=keep)
        a = self.stop_line()
        i = 10
        while len(logchain.rotated_files(self.log)) < 2:
            self.add(i)
            i += 1
        return a, logchain.rotated_files(self.log)

    def test_the_current_file(self):
        for code in (errno.EIO, errno.EMFILE, errno.EACCES):
            with self.subTest(errno.errorcode[code]):
                self.setUp()
                a = self.stop_line()
                self.assertEqual(self.once([a], broken=[self.log], code=code), ([], [], True))
                self.assertEqual(self.once([a])[0], ["self_stopped"])

    def test_it_is_in_the_journal_once(self):
        a = self.stop_line()

        def journal(**kw):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(self.once([a], broken=[self.log], **kw), ([], [], True))
            return out.getvalue().count(str(self.log))
        self.assertEqual([journal() for _ in range(3)], [1, 0, 0])
        self.assertEqual([journal(soft=1) for _ in range(2)], [1, 0])

    def test_a_set_aside_file(self):
        for code in (errno.EIO, errno.EMFILE):
            with self.subTest(errno.errorcode[code]):
                self.setUp()
                a, files = self.set_aside()
                said, seen, again = self.once([a], broken=files[:1], code=code)
                self.assertNotIn("self_tamper", said)
                self.assertEqual((seen, again), ([], True))
                said, seen, _again = self.once([a])
                self.assertNotIn("self_tamper", said)
                self.assertEqual(seen, [self.seq])

    def test_the_folder(self):
        a, _files = self.set_aside()
        said, seen, again = self.once([a], listing=True, code=errno.EMFILE)
        self.assertNotIn("self_tamper", said)
        self.assertEqual((seen, again), ([], True))

    def test_what_the_retention_said(self):
        """La quitó la retención, y el fichero que lo dice no se puede leer ahora."""
        self.small(COMPACT_KEEP_BYTES=0)
        self.stop_line()
        for i in range(10, 300):
            self.add(i)
            if i % 20 == 0 and not self.in_the_log(self.seq):
                break
        self.assertTrue(logchain.removed_by_rule(self.log, self.seq, strict=True))
        real = open

        def opened(p, *a, **k):
            if str(p) in files:
                raise OSError(errno.EIO, "x")
            return real(p, *a, **k)
        for files in ({str(p) for p in logchain.rotated_files(self.log)}, {str(self.log)},
                      {str(logchain._state_path())}):
            with self.subTest(files=sorted(map(os.path.basename, files))), mock.patch.object(builtins, "open", opened), \
                    self.assertRaises(logchain.Unread):
                logchain.removed_by_rule(self.log, self.seq, strict=True)

    def test_a_line_that_is_not_there_is_not_there(self):
        self.stop_line()
        self.assertFalse(logchain.removed_by_rule(self.log, self.seq, strict=True))
        self.assertIsNone(selfprotect.incident_line(9999, everywhere=True, strict=True))


GUARD, START = 4242, 555


class TheGuardianSaysGoodbye(_Base):
    """El guardián se va por un apagado: es él quien escribe la línea y quien pide el ancla. Quién es se resuelve como en
    el gate, con lo que dirían systemd y /proc de los dos procesos."""

    def setUp(self):
        super().setUp()
        self.did, self.puts, self.replies, self.lock = [], [], [], threading.RLock()
        self.k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        self.k.state_lock = self.lock
        self.k.sec = SimpleNamespace(anchor_put=lambda *a, **k: self.puts.append(a) or True)

    def ask(self, req, pid=GUARD):
        """El otro lado del socket del gate."""
        got = []
        self.did.append("gate")
        self.k._answer(SimpleNamespace(sendall=got.append), req, pid)
        self.replies.append(json.loads(got[0]))
        return self.replies[-1]

    def leave(self, ask=None, extra=()):
        with contextlib.ExitStack() as st:
            for target, name, new in (
                    (service, "GOODBYE", os.path.join(self.d, "run", "goodbye")),
                    (service, "PLANNED_STOP", os.path.join(self.d, "run", "planned")),
                    (service, "_tell_relay", lambda why: None), (service, "_restart_job", lambda: False),
                    (service, "_final_beat", lambda why: self.did.append("beat")),
                    (service, "_schedule_shutdown_check", lambda *a, **k: self.did.append("mark") or True),
                    (service.runcmd, "run", lambda *a, **k: SimpleNamespace(stdout="stopping\n", returncode=0)),
                    (selfprotect, "ask_gate", lambda req, timeout=3.0: (ask or self.ask)(req)),
                    (selfprotect, "_boot_id", lambda: "b1"),
                    (selfprotect, "_stat", lambda pid: {GUARD: (1, START), GUARD + 1: (GUARD, 556),
                                                        900: (1, 9)}.get(pid)),
                    (selfprotect, "_children", lambda pid: [GUARD + 1] if pid == GUARD else []),
                    (selfprotect.arxprog, "image", lambda pid: "arx" if pid == GUARD else "sh"),
                    (selfprotect, "_main_cache", {"arx.service": (GUARD, START, time.monotonic())}),
                    (selfprotect, "_images", {"arx.service": "arx"}),
                    (sdbus, "show_many", lambda *a, **k: {"arx.service": {
                        "MainPID": str(GUARD), "ControlPID": "0", "SubState": "stop-sigterm", "ExecStopPost": "x"}}),
                    (sdbus, "manager_property", lambda name, path=None: {"SoftRebootsCount": 0}.get(name)), *extra):
                st.enter_context(mock.patch.object(target, name, new))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                t = time.monotonic()
                service.goodbye("shutdown")
                self.took = time.monotonic() - t
        return out.getvalue()

    def test_its_stop_is_anchored(self):
        out = self.leave()
        self.assertEqual(self.replies, [{"ok": True}])
        (kind, aux, seq, _at, digest), = self.puts
        line = selfprotect.incident_line(seq)
        self.assertEqual((kind, aux, line["stop"]), (bpflsm.ANCHOR_STOP_SHUTDOWN, 0, "shutdown"))
        self.assertEqual(digest, selfprotect.stop_digest(line["head"], "b1"))
        self.assertNotIn("⚠", out)

    def test_another_process_is_not_the_guardian(self):
        """Ni un hijo suyo ni otro: un «no» definitivo, que se pide una vez."""
        for pid in (GUARD + 1, 900):
            with self.subTest(pid=pid):
                self.replies.clear()
                out = self.leave(lambda req, pid=pid: self.ask(req, pid))
                self.assertEqual(self.replies, [{"ok": False, "why": "peer"}])
                self.assertIn("peer", out)
        self.assertEqual(self.puts, [])

    def test_the_mark_goes_first_and_the_last_beat_goes_last(self):
        """El último latido espera a la red de cada testigo: el ancla no depende de él."""
        self.leave()
        self.assertEqual(self.did, ["mark", "gate", "beat"])

    def test_a_gate_that_does_not_answer_takes_two_seconds_at_most(self):
        free = threading.Event()
        self.addCleanup(free.set)
        out = self.leave(lambda req: free.wait(20) and None)
        self.assertLess(self.took, service.ANCHOR_STOP_S + 1.0)
        self.assertEqual(self.did, ["mark", "beat"])
        self.assertIn("⚠", out)

    def test_what_can_change_is_asked_again(self):
        answers = [{"ok": False, "why": "unread"}, {"ok": False, "why": "map: 12"}, {"ok": True}]
        self.assertNotIn("⚠", self.leave(lambda req: answers.pop(0)))
        self.assertEqual(answers, [])

    def test_a_log_that_cannot_be_read_now_is_not_a_no(self):
        real, left = open, [1]

        def opened(p, *a, **k):
            if self.did[-1:] == ["gate"] and str(p) == str(self.log) and left:
                left.pop()
                raise OSError(errno.EMFILE, "x")
            return real(p, *a, **k)
        self.leave(extra=((builtins, "open", opened),))
        self.assertEqual([r.get("why") for r in self.replies], ["unread", None])
        self.assertEqual(len(self.puts), 1)

    def test_the_gate_looks_at_it_without_holding_its_state(self):
        """Quién lo pide y el registro, sin el cerrojo del estado; el conjunto, con él."""
        def held():
            got = []
            t = threading.Thread(target=lambda: got.append(self.lock.acquire(blocking=False)) or
                                 (got[0] and self.lock.release()))
            t.start()
            t.join()
            return not got[0]
        seen = {}
        line, now = selfprotect.incident_line, selfprotect.is_service_now
        self.k.sec = SimpleNamespace(anchor_put=lambda *a, **k: seen.update(map=held()) or True)
        self.leave(extra=((selfprotect, "incident_line", lambda *a, **k: seen.update(log=held()) or line(*a, **k)),
                          (selfprotect, "is_service_now", lambda *a, **k: seen.update(who=held()) or now(*a, **k))))
        self.assertEqual(seen, {"who": False, "log": False, "map": True})


class _Set:
    """El mapa de anclas de un conjunto fijado: lo que sigue entre un gate y el siguiente."""

    def __init__(self):
        self.have = {}

    def anchors(self):
        return dict(self.have)

    def anchor_put(self, kind, aux, aid, at, digest, only=False):
        self.have[(kind, aux, aid)] = (at, digest)
        return True

    def anchor_drop(self, *key):
        self.have.pop(key, None)

    def entries(self, root=None):
        return [{"kind": k[0], "aux": k[1], "id": k[2], "at": at, "digest": d, "set": SET}
                for k, (at, d) in self.have.items()]


class SeenStopsAreFew(_Base):
    def test_only_the_last_ones_of_this_count(self):
        sec, clock = _Set(), iter(range(100, 999))
        sec.anchor_put(bpflsm.ANCHOR_STOP_SHUTDOWN, 1, 7, 1.0, bytes(32))
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec = sec
        with mock.patch.object(selfprotect.time, "time", lambda: float(next(clock))):
            for aux, seqs in ((0, range(3)), (1, range(10, 30))):
                for seq in seqs:
                    self.assertTrue(k._stop_anchor_seen({"seq": seq, "aux": aux, "digest": "00" * 32})["ok"])
        self.assertEqual(sorted(k[1:] for k in sec.have if k[0] == bpflsm.ANCHOR_STOP_SEEN),
                         [(1, n) for n in range(30 - selfprotect.STOP_SEEN_KEEP, 30)])
        self.assertIn((bpflsm.ANCHOR_STOP_SHUTDOWN, 1, 7), sec.have)


class OneGateAfterAnother(_InRun):
    """Gates que arrancan, caen a medias y vuelven, con systemd contestando o no: lo que cada uno dice de /run."""

    def setUp(self):
        super().setUp()
        self.sec, self.ticks = _Set(), iter(range(1, 9999))

    def tick(self):
        return float(next(self.ticks))

    def gate(self, pid, soft=0, version="255.4", until="ready"):
        """Arranca un gate y llega hasta `until` ("places", "anchored", "ready"): su veredicto. Con soft=None, systemd no
        contesta a la cuenta."""
        with contextlib.ExitStack() as st:
            for target, name, new in (
                    (bpflsm, "anchor_entries", self.sec.entries), (bpflsm, "secret_sets", lambda root=None: [SET]),
                    (selfprotect, "_arx_sets", list), (selfprotect, "valid_mark", lambda: False),
                    (sdbus, "manager_property", lambda name, path=None:
                     {"SoftRebootsCount": soft, "Version": version}.get(name)),
                    (sdbus, "ask", lambda questions, path=None: None),
                    (config, "place_paths", lambda: ["/var/lib/arx"]), (selfprotect, "active_mounts", lambda p: []),
                    (selfprotect, "_quiet_to_come", lambda p: []), (selfprotect, "fstab_inside", lambda p: []),
                    (config, "_fs_id", lambda p, *a, **k: {"dev": 1, "fsid": 2, "ino": 3}),
                    (selfprotect, "_boot_clock", self.tick), (selfprotect.os, "getpid", lambda: pid)):
                st.enter_context(mock.patch.object(target, name, new))
            config._places.pop("written", None)
            config._places.update(ref={})
            selfprotect.gate_places()
            why = selfprotect._places_said.get("why")
            if until == "places":
                return why
            self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
            self.k.sec = self.sec
            self.k._places_to_run()
            if until == "ready":
                self.sec.anchor_put(bpflsm.ANCHOR_GATE_READY, 0, pid, self.tick(), bytes(32))
        return why

    def older_gate(self, pid, ready):
        self.previous_version_writes()
        self.sec.anchor_put(bpflsm.ANCHOR_GATE_PID, 0, pid, self.tick(), bytes(32))
        if ready:
            self.sec.anchor_put(bpflsm.ANCHOR_GATE_READY, 0, pid, self.tick(), bytes(32))

    def test_it_comes_back(self):
        self.assertEqual([self.gate(n) for n in (100, 101, 102)], [None] * 3)

    def test_the_older_gate_fell_before_it_was_ready(self):
        for ready in (True, False):
            with self.subTest(ready=ready):
                self.gate(100)
                self.older_gate(200, ready)
                self.assertEqual(self.gate(300), "old")
                self.assertIsNone(self.gate(301))
                self.sec.have.clear()
                os.unlink(self.path)

    def test_an_older_record_that_the_kernel_does_not_place(self):
        """El de antes escribió y cayó antes de apuntarse: no se sabe quién lo escribió. No se toma y no se acusa."""
        self.gate(100)
        self.previous_version_writes()
        self.assertEqual(self.gate(300), "unsure")
        f, = selfprotect.findings([{"at": 1.0, "action": "self_places_record", "why": "unsure"}])
        self.assertEqual(f["sev"], "info")
        self.assertIsNone(self.gate(301))

    def test_it_falls_between_run_and_the_anchor(self):
        """Lo que cambia se ancla antes de escribirlo: caiga donde caiga, el siguiente reconoce lo que hay."""
        self.gate(100)
        self.older_gate(200, True)
        self.assertEqual(self.gate(300, until="places"), "old")
        self.assertEqual(self.gate(301), "old")
        self.assertIsNone(self.gate(302))

    def test_the_count_cannot_be_read_once(self):
        self.assertEqual([self.gate(100, soft=None), self.gate(101, until="places"), self.gate(102)], [None] * 3)

    def test_a_soft_reboot_and_the_count_cannot_be_read(self):
        self.assertIsNone(self.gate(100))
        os.unlink(self.path)                                  # /run es otro
        self.assertIsNone(self.gate(101, soft=None))
        self.assertTrue(self.k._places_due)                   # la vuelta siguiente lo intenta otra vez
        self.assertIsNone(self.gate(102, soft=1))
        self.assertIsNone(self.gate(103, soft=1))

    def test_a_soft_reboot_that_did_not_anchor_and_then_no_count(self):
        self.assertEqual([self.gate(100), self.gate(101, soft=1, until="places"), self.gate(102, soft=None),
                          self.gate(103, soft=1)], [None] * 4)

    def test_a_systemd_without_soft_reboots_counts_none(self):
        self.gate(100, soft=None, version="252.39-1~deb12u1")
        self.assertEqual({k[1] for k in self.sec.have if k[0] == bpflsm.ANCHOR_PLACES}, {0})
        self.assertTrue(os.path.exists(self.path))

    def test_the_anchor_of_what_is_written_stays(self):
        """Con una más nueva que no se llegó a escribir, la que se sustituye es esa."""
        self.gate(100)
        written = config.places_written()
        with mock.patch.object(selfprotect, "_soft_known", lambda: 0), \
                mock.patch.object(selfprotect, "_boot_clock", self.tick):
            for d in (b"a", b"b", b"c"):
                self.k._anchor_places(d * 32)
        self.assertEqual({d for (kind, _a, _i), (_t, d) in self.sec.have.items() if kind == bpflsm.ANCHOR_PLACES},
                         {written, b"c" * 32})


class WhileTheGateRuns(_InRun):
    def setUp(self):
        super().setUp()
        self.publish()
        self.events = []
        self.k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        self.k.sec = None
        self.k._event = lambda action, **k: self.events.append((action, k.get("why")))
        p = mock.patch.object(selfprotect, "_soft_known", lambda: 0)
        p.start()
        self.addCleanup(p.stop)

    def test_it_is_written_again_and_said_once(self):
        os.unlink(self.path)
        real, bad = config.write_file, [1, 1, 1]

        def write(*a, **k):
            if bad:
                bad.pop()
                raise OSError(errno.EROFS, "x")
            return real(*a, **k)
        with mock.patch.object(config, "write_file", write):
            for _ in range(5):
                self.k._places_still_there()
        self.assertEqual(self.events, [("self_places_record", "gone")])
        self.assertTrue(os.path.exists(self.path))
        os.unlink(self.path)                                  # y otra vez es otra vez
        self.k._places_still_there()
        self.assertEqual(len(self.events), 2)

    def test_it_cannot_be_read_now(self):
        real = os.open

        def opened(p, *a, **k):
            if str(p) == self.path:
                raise OSError(errno.EMFILE, "x")
            return real(p, *a, **k)
        with mock.patch.object(config.os, "open", opened):
            self.k._places_still_there()
        self.assertEqual(self.events, [])

    def test_what_nobody_would_read_is_not_written(self):
        with open(self.path, "rb") as f:
            before = f.read()
        config.remember_places({f"/srv/{i:05d}" + "x" * 200: {"dev": 1, "fsid": 2} for i in range(400)}, [], [], [])
        self.assertFalse(config.publish_places(0))
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)


if __name__ == "__main__":
    unittest.main()
