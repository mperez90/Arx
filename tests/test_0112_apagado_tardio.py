"""0.1.2 · apagado: un apagado cancelado después de alcanzar shutdown.target, y lo que se aparta durante el reposo.

  · el gate da por cancelado el apagado que sigue cuando durante LATE_CANCEL_S ya no queda nada que lo vaya a terminar
    (un destino de apagado con su servicio), aunque el gestor siga en «stopping»: vuelve a escribir y arranca lo que el
    apagado paró con «replace» (arx.service aplica así su Conflicts=shutdown.target y el gestor vuelve a running);
  · el guardián y el vigía arrancados a mitad de un apagado deciden «sigue» igual que el gate, y vuelven a escribir
    cuando ya no sigue;
  · lo que el gate y el guardián apartan durante el reposo del disco se escribe en orden al acabar: lo que no cabe en
    memoria espera en /run/arx, y lo que tampoco cabe ahí se cuenta en un evento propio;
  · un gate que arranca con la marca de un apagado reposa desde el arranque hasta su primera vuelta;
  · el aviso «un apagado lleva más de 5 min sin terminar» lleva la misma huella en el gate y en el guardián;
  · cada conexión nueva al socket privado de systemd comprueba también su único socket en escucha;
  · tras un apagado cancelado, el disco vuelve solo con los directorios de estado y de registro de este arranque: en su
    lugar no se escribe nada, lo apartado espera, y si no vuelven a tiempo se dice; las unidades del guardián y del
    vigía montan esos directorios antes de arrancar."""
import json
import os
import shutil
import sys
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_0112_apagado_final as t  # noqa: E402
from _cuentas_fake import _Gate as _AccountsGate  # noqa: E402

from arx import accounts, config, sdbus  # noqa: E402
from arx.modules import gate, guard, logchain, selfprotect, service  # noqa: E402

LATE = [("reboot.target", "start"), ("systemd-reboot.service", "start"), ("final.target", "start")]
UP = {"arx.service": "active", "arx-dnsearly.service": "active"}
STUCK = 100.0 + selfprotect.SHUTDOWN_STUCK_S + 1


def _lines(path):
    with open(path) as f:
        return [json.loads(x) for x in f]


class ACancelAfterShutdownTarget(t._Gate):
    """El reinicio se cancela con shutdown.target ya alcanzado: no queda ningún trabajo y el gestor dice «stopping»
    hasta que algo pare shutdown.target."""

    def test_the_gate_and_the_guard_write_again_and_arx_comes_back_with_its_dependencies(self):
        self.begin(100.0)
        self.assertTrue(config.disk_resting())
        self.follow([], "stopping", STUCK)
        for step in range(600, 24 * 3600, 600):                    # un día de vueltas
            self.follow([], "stopping", STUCK + step, units=UP)
        self.assertFalse(self.k.shutdown)
        self.assertFalse(config.disk_resting())                     # el gate vuelve a escribir
        self.assertNotIn("ignore-dependencies", self.modes)          # nada arrancó sin sus dependencias
        self.assertEqual(self.started, [])                          # ya estaban en marcha
        self.assertEqual(set(self.stopped), {"shutdown.target"})    # el gestor sale de «stopping» (y otra vez si sigue)
        path = os.path.join(self.d, "s", "gate-events.jsonl")
        for i in range(gate.REST_EVENTS_MAX + 50):
            gate._append_events([{"action": "deny", "i": i}], path)
        self.assertEqual(len(_lines(path)), gate.REST_EVENTS_MAX + 50)   # todo llega al guardián
        # el guardián arrancado entonces ve que nada va a terminar ese apagado
        with mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: []), \
                mock.patch.object(sdbus, "system_state", lambda path=None: "stopping"):
            self.assertFalse(guard.shutdown_pending())
            wait = selfprotect.ShutdownWait()
            self.assertFalse(wait.over(0.0))
            self.assertTrue(wait.over(selfprotect.PENDING_CONFIRM_S))

    def test_what_the_shutdown_stopped_comes_back_and_it_is_said(self):
        self.begin(100.0)
        self.follow([], "stopping", 110.0)
        self.follow([], "stopping", 110.0 + selfprotect.LATE_CANCEL_S - 1)
        self.assertTrue(self.k.shutdown)                            # aún dentro de su plazo
        self.assertTrue(config.disk_resting())
        self.assertEqual(self.started, [])
        self.follow([], "stopping", 110.0 + selfprotect.LATE_CANCEL_S)
        self.assertFalse(self.k.shutdown)
        self.assertFalse(config.disk_resting())
        self.assertEqual(self.started, ["arx.service", "arx-dnsearly.service"])
        self.assertEqual(self.modes, {"replace"})
        self.follow([], "running", 200.0, units=UP)
        ev = self.events("self_shutdown_cancelled")
        self.assertEqual(ev[0]["started"], ["arx.service", "arx-dnsearly.service"])
        self.assertEqual(self.events("self_shutdown_stuck"), [])

    def test_a_start_that_fails_is_tried_again_while_the_manager_still_says_stopping(self):
        self.start_ok = False
        self.begin(100.0)
        self.follow([], "stopping", 110.0)
        self.follow([], "stopping", 110.0 + selfprotect.LATE_CANCEL_S)
        self.assertEqual(len(self.started), 2)
        self.start_ok = True
        self.follow([], "stopping", self.k.returning["next"])
        self.assertGreaterEqual(len(self.started), 4)
        n = len(self.started)
        self.follow(LATE, "stopping", self.k.returning["next"] + 60)
        self.assertEqual(len(self.started), n)                      # con un apagado pendiente, nada

    def test_given_up_as_stuck_and_cancelled_afterwards_it_ends_too(self):
        self.begin(100.0)
        self.follow(t.REAL, "stopping", STUCK)
        self.assertEqual(self.modes, {"ignore-dependencies"})
        self.assertTrue(config.disk_resting())
        self.follow([], "stopping", STUCK + 1, units=UP)
        self.follow([], "stopping", STUCK + 1 + selfprotect.LATE_CANCEL_S, units=UP)
        self.assertFalse(self.k.shutdown)
        self.assertFalse(config.disk_resting())
        self.assertEqual(self.started[2:], [])                      # ya en marcha
        self.assertIn("shutdown.target", self.stopped)               # el gestor sale de «stopping»

    def test_while_something_will_still_end_it_it_goes_on(self):
        self.begin(100.0)
        for now in (150.0, 250.0, STUCK):
            self.follow(LATE, "stopping", now)
        self.assertTrue(self.k.shutdown)
        self.assertTrue(config.disk_resting())
        self.assertEqual(self.modes, {"ignore-dependencies"})       # un apagado lento: a medias, como siempre
        self.assertEqual(len(self.events("self_shutdown_stuck")), 1)

    def test_without_reading_the_jobs_it_is_not_a_cancel(self):
        self.begin(100.0)
        for now in (150.0, 250.0, 1000.0, 5000.0):
            self.follow(None, "stopping", now)
        self.assertTrue(self.k.shutdown)
        self.assertTrue(config.disk_resting())
        self.assertNotIn("replace", self.modes)                     # a medias, como siempre (sin «replace»)

    def test_while_the_jobs_cannot_be_read_it_is_halfway_and_once_read_it_ends(self):
        self.begin(100.0)
        self.follow([], "stopping", 150.0)
        self.follow(None, "stopping", STUCK)
        self.assertEqual(self.modes, {"ignore-dependencies"})       # a medias: Arx vigila mientras tanto
        self.assertTrue(config.disk_resting())
        self.follow([], "stopping", STUCK + 1, units=UP)
        self.assertFalse(self.k.shutdown)                           # nada lo termina desde hace más de su plazo
        self.assertFalse(config.disk_resting())
        self.assertIn("shutdown.target", self.stopped)

    def test_nothing_left_to_end_it_is_not_a_shutdown_stuck_halfway(self):
        self.begin(100.0)
        self.follow([], "stopping", STUCK - 10)
        self.follow([], "stopping", STUCK)
        self.follow([], "stopping", STUCK - 10 + selfprotect.LATE_CANCEL_S)
        self.assertEqual(self.events("self_shutdown_stuck"), [])
        self.assertNotIn("ignore-dependencies", self.modes)
        self.assertFalse(self.k.shutdown)


class TheGuardAndTheWatchDecideLikeTheGate(t._Clean):
    def pending(self, jobs, state="stopping", pid1=False):
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: pid1), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: jobs), \
                mock.patch.object(sdbus, "system_state", lambda path=None: state):
            return selfprotect.shutdown_pending()

    def test_what_will_end_a_shutdown(self):
        self.assertIs(self.pending(t.REAL), True)
        self.assertIs(self.pending(LATE), True)                      # shutdown.target ya alcanzado
        self.assertIs(self.pending([]), False)
        self.assertIs(self.pending([("shutdown.target", "start"), ("final.target", "start")]), False)
        self.assertIsNone(self.pending(None))
        self.assertIs(self.pending(None, pid1=True), True)

    def test_a_container_that_exits_after_final_target_is_still_shutting_down(self):
        """`systemctl exit` (exit.target y systemd-exit.service): con final.target ya alcanzado solo quedan esos dos;
        sigue siendo un apagado, no una cancelación."""
        after_final = [("exit.target", "start"), ("systemd-exit.service", "start")]
        self.assertIs(self.pending(after_final), True)
        self.assertIs(selfprotect.shutdown_in(after_final, stopping=True), True)
        self.assertIs(selfprotect.shutdown_in([("exit.target", "start")], stopping=True), False)   # sin el servicio, no

    def test_back_to_running_it_is_over_at_once_and_stopping_after_a_moment(self):
        w = selfprotect.ShutdownWait()
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: []), \
                mock.patch.object(sdbus, "system_state", lambda path=None: "running"):
            self.assertTrue(w.over(5.0))
        w = selfprotect.ShutdownWait()
        jobs = {"now": []}
        with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False), \
                mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False: jobs["now"]), \
                mock.patch.object(sdbus, "system_state", lambda path=None: "stopping"):
            self.assertFalse(w.over(10.0))
            jobs["now"] = t.REAL                                      # vuelve a haber un apagado: desde cero
            self.assertFalse(w.over(10.5))
            jobs["now"] = []
            self.assertFalse(w.over(11.0))
            self.assertFalse(w.over(11.0 + selfprotect.PENDING_CONFIRM_S / 2))
            self.assertTrue(w.over(11.0 + selfprotect.PENDING_CONFIRM_S))
            jobs["now"] = None
            self.assertFalse(selfprotect.ShutdownWait().over(20.0))   # sin leerlos, sigue

    def test_the_watch_starts_resting_with_the_same_answer(self):
        from arx.modules import dnsearly
        for jobs, want in ((t.REAL, True), (LATE, True), ([], False), (None, False)):
            with mock.patch.object(selfprotect, "pid1_shutting_down", lambda: False), \
                    mock.patch.object(sdbus, "list_jobs", lambda path=None, ids=False, j=jobs: j), \
                    mock.patch.object(sdbus, "system_state", lambda path=None: "stopping"):
                self.assertIs(dnsearly._shutdown_pending(), want, jobs)
                self.assertIs(guard.shutdown_pending(), want, jobs)


class WhatTheGateSetsAsideIsWrittenInOrder(t._Gate):
    def setUp(self):
        super().setUp()
        self.addCleanup(gate._rest_over.update, n=0)
        self.addCleanup(lambda: getattr(gate, "_backlog", {}).update(on=None))
        gate._rest_over["n"] = 0
        self.path = gate.events_path()

    def test_beyond_its_memory_it_waits_in_run_and_then_it_is_counted(self):
        self.begin(100.0)
        with mock.patch.object(gate, "REST_EVENTS_MAX", 3), mock.patch.object(config, "REST_SPOOL_MAX_BYTES", 400):
            for i in range(20):
                gate._append_events([{"action": "deny", "i": i}], self.path)
            self.assertFalse(os.path.exists(self.path))
            self.assertTrue(os.path.exists(gate._rest_spool.path()))  # en /run/arx, no en el disco
            self.follow([], "running", 101.0)
        rows = _lines(self.path)
        kept = [r["i"] for r in rows if r["action"] == "deny"]
        self.assertEqual(kept, list(range(len(kept))))               # en orden, sin huecos
        self.assertGreater(len(kept), 3)
        over = [r for r in rows if r["action"] == "self_rest_overflow"]
        self.assertEqual((over[0]["n"], over[0]["kept"]), (20 - len(kept), len(kept)))
        self.assertEqual(rows[-1]["action"], "self_rest_overflow")
        self.assertFalse(os.path.exists(gate._rest_spool.path()))
        f = selfprotect.findings(over)
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("high", "self_tamper"))
        self.assertIn(f"{len(kept)} evento(s)", f[0]["detail"])

    def test_the_files_it_saw_go_back_to_their_own_file(self):
        files = gate.files_path()
        self.begin(100.0)
        with mock.patch.object(gate, "REST_EVENTS_MAX", 1):
            gate._append_events([{"action": "deny", "i": 0}], self.path)
            gate._append_events([{"path": "/etc/shadow"}], files)
            gate._append_events([{"action": "deny", "i": 1}])
            self.follow([], "running", 101.0)
        with open(files) as f:
            self.assertEqual([json.loads(x)["path"] for x in f], ["/etc/shadow"])
        with open(self.path) as f:
            self.assertEqual([json.loads(x)["i"] for x in f], [0, 1])

    def test_if_writing_fails_when_the_disk_comes_back_it_is_kept_and_tried_again(self):
        self.begin(100.0)
        for i in range(5):
            gate._append_events([{"action": "deny", "i": i}])
        os.makedirs(self.path)                               # la escritura falla al volver (como ENOSPC o EROFS)
        self.follow([], "running", 101.0)
        self.assertFalse(config.disk_resting())
        self.assertTrue(gate._rest_spool.pending())          # lo apartado sigue en /run
        gate._append_events([{"action": "deny", "i": 5}])    # y lo que llega después, detrás
        os.rmdir(self.path)
        self.follow([], "running", 102.0)
        self.assertEqual([r["i"] for r in _lines(self.path)], list(range(6)))
        self.assertFalse(gate._rest_spool.pending())

    def test_a_batch_that_does_not_fit_leaves_no_cut_line_and_waits_whole_in_run(self):
        gate._append_events([{"action": "deny", "i": 0}])
        real = os.write
        calls = []

        def half(fd, data):
            calls.append(len(data))
            if len(calls) > 1:                               # lo de /run, como siempre
                return real(fd, data)
            real(fd, data[:len(data) // 2])                  # el disco se llena a mitad del lote
            raise OSError(28, "No space left on device")
        with mock.patch.object(gate.os, "write", half):
            gate._append_events([{"action": "deny", "i": 1}, {"action": "deny", "i": 2}])
        self.assertEqual([r["i"] for r in _lines(self.path)], [0])   # ni una línea cortada
        self.assertTrue(gate._rest_spool.pending())          # el lote, entero, en /run
        gate._append_events([{"action": "deny", "i": 3}])
        self.assertEqual([r["i"] for r in _lines(self.path)], [0, 1, 2, 3])   # una vez cada uno, en orden
        self.assertFalse(gate._rest_spool.pending())

    def test_without_the_state_directory_what_left_the_queue_waits_in_run(self):
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(self.d, "run")})   # /run, fuera del estado
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(config, "state_dir", mock.Mock(side_effect=OSError(2, "sin directorio de estado"))):
            # el directorio de estado, quitado con su carpeta: la escritura falla y lo ya sacado de la cola, a /run
            gate._append_events([{"path": "/etc/shadow"}], os.path.join(self.d, "quitado", gate.FILES_NAME))
            gate._append_events([{"action": "deny", "i": 0}])
        spooled = gate._rest_spool.peek()
        self.assertEqual([x["f"] for x in spooled], [True, False])   # cada uno, con el fichero al que iba
        gate._append_events([{"action": "deny", "i": 1}])
        self.assertEqual([r["i"] for r in _lines(self.path)], [0, 1])
        with open(gate.files_path()) as f:
            self.assertEqual([json.loads(x)["path"] for x in f], ["/etc/shadow"])

    def test_what_a_previous_gate_left_in_run_is_written_first(self):
        self.assertTrue(gate._rest_spool.add({"f": False, "e": [{"action": "deny", "i": "antes"}]}))
        self.begin(100.0)
        gate._append_events([{"action": "deny", "i": "ahora"}])
        self.follow([], "running", 101.0)
        self.assertEqual([r["i"] for r in _lines(gate.events_path())], ["antes", "ahora"])


class WhatTheGuardSetsAsideIsWrittenInOrder(t._Clean):
    def setUp(self):
        super().setUp()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                               "ARX_CONFIG_DIR": os.path.join(self.d, "c")}),
                  mock.patch.object(logchain, "QUEUE_MAX", 3)):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        self.log = os.path.join(self.d, "s", "incidents.jsonl")
        before = list(logchain._queue)
        self.addCleanup(lambda: (logchain._queue.clear(), logchain._queue.extend(before), logchain._qindex.clear()))
        logchain._queue.clear()
        logchain._qindex.clear()
        logchain._queue_dropped[0] = 0
        self.addCleanup(logchain._spooled.update, on=False, keys={}, reps={})
        logchain._spooled.update(on=False, looked=True, keys={}, reps={})

    def rows(self):
        with open(self.log) as f:
            return [r for r in (json.loads(x) for x in f) if r.get("kind") == "incident"]

    def test_nothing_is_written_while_the_disk_rests_and_nothing_is_left_out_after(self):
        config.disk_rest(True)
        for i in range(8):
            logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": f"d{i}", "fp_key": f"k{i}"})
        for _ in range(4):                                           # una apartada que se repite
            logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "d6", "fp_key": "k6"})
        self.assertEqual(logchain.flush_queued(self.log), 0)          # el barrido no escribe con el disco en reposo
        self.assertFalse(os.path.exists(self.log))
        self.assertTrue(logchain._rest_spool.pending())
        config.disk_rest(False)
        self.assertEqual(logchain.flush_queued(self.log), 8)
        rows = self.rows()
        self.assertEqual([r["detail"] for r in rows], [f"d{i}" for i in range(8)])
        self.assertTrue(all(r["late"] for r in rows))
        self.assertEqual(rows[6]["repeats"], 5)
        self.assertFalse(logchain._rest_spool.pending())
        self.assertEqual(logchain.queued()["dropped"], 0)

    def test_a_more_serious_one_with_the_same_key_gets_its_own_line(self):
        config.disk_rest(True)
        for i in range(3):
            logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": f"d{i}", "fp_key": f"k{i}"})
        logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "x", "fp_key": "kx"})
        logchain.record(self.log, {"kind": "incident", "sev": "crit", "detail": "x", "fp_key": "kx"})
        config.disk_rest(False)
        logchain.flush_queued(self.log)
        self.assertEqual([r["sev"] for r in self.rows()][-2:], ["low", "crit"])

    def test_what_could_not_be_written_waits_for_the_next_round(self):
        config.disk_rest(True)
        for i in range(6):
            logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": f"d{i}", "fp_key": f"k{i}"})
        config.disk_rest(False)
        real, calls = logchain.append, {"n": 0}

        def once_locked(path, entry, now=None):
            calls["n"] += 1
            if calls["n"] == 5:
                raise config.LockTimeout(110, "cerrojo")
            return real(path, entry, now)
        with mock.patch.object(logchain, "append", once_locked):
            self.assertEqual(logchain.flush_queued(self.log), 4)
        self.assertTrue(logchain._rest_spool.pending())
        logchain.flush_queued(self.log)
        self.assertEqual([r["detail"] for r in self.rows()], [f"d{i}" for i in range(6)])


    def test_what_goes_to_run_keeps_its_cap_and_its_order_and_what_does_not_fit_is_counted(self):
        mid = "x" * 1000
        with mock.patch.object(config, "REST_SPOOL_MAX_BYTES", 4096):
            config.disk_rest(True)
            total = 60
            for i in range(total):
                logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": f"{i:04d}{mid}",
                                           "fp_key": f"k{i}"})
                if i % 3 == 2:
                    logchain.spill_queue()                   # lo que hace el bucle del guardián en cada vuelta
            path = logchain._rest_spool.path()
            self.assertLessEqual(os.path.getsize(path) if os.path.exists(path) else 0, 4096)   # su tope
            config.disk_rest(False)
            logchain.flush_queued(self.log)
        got = [int(r["detail"][:4]) for r in self.rows()]
        self.assertEqual(got, sorted(got))                   # en el orden en que llegaron
        with open(self.log) as f:
            over = [r for r in (json.loads(x) for x in f) if r.get("kind") == "log_queue_overflow"]
        self.assertEqual(len(got) + over[0]["dropped"], total)   # lo que no cupo, contado

    def test_what_a_previous_guard_left_in_run_is_written_too(self):
        entry = {"kind": "incident", "sev": "high", "detail": "antes", "fp_key": "k-antes"}
        self.assertTrue(logchain._rest_spool.add({"id": "otro-1", "when": 1.0, "entry": entry, "rep": [2, 2.0]}))
        logchain._spooled["looked"] = False
        self.assertEqual(logchain.flush_queued(self.log), 1)
        row = self.rows()[0]
        self.assertEqual((row["detail"], row["repeats"], row["late"]), ("antes", 3, True))


    def test_without_a_date_to_come_back_the_queue_goes_to_run(self):
        config.disk_rest(True)
        for i in range(2):
            logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": f"d{i}", "fp_key": f"k{i}"})
        logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "d0", "fp_key": "k0"})
        self.assertEqual(logchain.spill_queue(), 2)
        self.assertEqual(len(logchain._queue), 0)
        logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "d0", "fp_key": "k0"})   # agrupada
        logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "d2", "fp_key": "k2"})
        self.assertEqual(len(logchain._queue), 0)                    # detrás de lo de /run
        config.disk_rest(False)
        self.assertEqual(logchain.flush_queued(self.log), 3)
        rows = self.rows()
        self.assertEqual([r["detail"] for r in rows], ["d0", "d1", "d2"])
        self.assertEqual(rows[0]["repeats"], 3)


class AGateThatStartsWithTheMark(t._Gate):
    def test_it_rests_until_its_first_round_decides(self):
        self.begin(100.0)
        config._rest["on"] = False
        k2 = selfprotect.Keeper({"protect": {"enabled": True}})
        self.assertTrue(config.disk_resting())
        gate._append_events([{"action": "deny", "i": 0}])
        self.assertFalse(os.path.exists(gate.events_path()))
        self.k = k2
        with mock.patch.object(selfprotect, "shutting_down", lambda: False):
            self.follow([], "running")
        self.assertFalse(config.disk_resting())
        self.assertEqual([r["i"] for r in _lines(gate.events_path())], [0])
        self.assertFalse(os.path.exists(self.mark))


class TheStuckNoticeIsSaidOnce(t._Gate):
    """Con el reloj monotónico de verdad: la marca nunca guarda un comienzo posterior a ahora."""

    def setUp(self):
        super().setUp()
        self.t0 = time.monotonic() - 2 * selfprotect.SHUTDOWN_STUCK_S - 100

    def test_the_gate_and_the_guard_give_it_the_same_key(self):
        from arx.modules import response
        from arx.modules.response import policy
        self.begin(self.t0)
        self.follow(t.REAL, "stopping", self.t0 + selfprotect.SHUTDOWN_STUCK_S + 1)
        gate_f = selfprotect.findings(self.events("self_shutdown_stuck"))[0]
        handled, sent = [], threading.Event()
        from arx import notify
        with mock.patch.object(response, "handle", lambda f, **kw: handled.append(f) or {}), \
                mock.patch.object(notify, "send", lambda text, cfg=None, budget_s=None: sent.set() or {}), \
                mock.patch("builtins.print"):
            guard._pending_shutdown_notice({})
            self.assertTrue(sent.wait(5))
        self.assertEqual(handled[0]["fp_key"], gate_f["fp_key"])
        self.assertEqual(policy.fingerprint(handled[0]), policy.fingerprint(gate_f))

    def test_another_shutdown_has_another_key(self):
        stuck = self.t0 + selfprotect.SHUTDOWN_STUCK_S + 1
        self.begin(self.t0)
        self.follow(t.REAL, "stopping", stuck)
        new = {u: 100 + i for i, (u, _k) in enumerate(t.REAL)}
        self.follow(t.REAL, "stopping", stuck + 5, ids=new)
        self.follow(t.REAL, "stopping", stuck + 5 + selfprotect.SHUTDOWN_STUCK_S + 1, ids=new)
        keys = [f["fp_key"] for f in selfprotect.findings(self.events("self_shutdown_stuck"))]
        self.assertEqual(len(set(keys)), 2)
        self.assertEqual(keys[1], selfprotect.stuck_key())          # la marca sigue al apagado de ahora


class _Places(t._Gate):
    """Los directorios de Arx en un sistema de ficheros propio. Aquí, desmontar es dejar en su sitio otro directorio
    vacío, en otro sistema de ficheros (el disco raíz); volver a montarlo, devolver el de antes."""

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(self.d, "run"),     # /run: fuera de lo que se monta
                                         "ARX_LOG_DIR": os.path.join(self.d, "log")})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(config.forget_places)
        self.addCleanup(gate._rest_over.update, n=0)
        self.addCleanup(lambda: getattr(gate, "_backlog", {}).update(on=None))
        self.addCleanup(config._rest.update, held=None)
        self.s = os.path.join(self.d, "s")
        self.away = False
        name = "_fs_id" if hasattr(config, "_fs_id") else "_place_id"
        real = getattr(config, name)

        def seen(path):
            got = real(path)
            if got is not None and self.away and (str(path) == self.s or str(path).startswith(self.s + os.sep)):
                got = dict(got, dev=got["dev"] + 7777, fsid=(got.get("fsid") or 0) + 7777)
            return got
        p = mock.patch.object(config, name, seen)
        p.start()
        self.addCleanup(p.stop)
        # la unidad de montaje que lo cubre: en marcha, salvo desmontado; y la marca, de un apagado visto
        self.unit = selfprotect.mount_unit_name(self.s) if hasattr(selfprotect, "mount_unit_name") else "s.mount"

        def units(names, props, path=None):
            return {u: {"ActiveState": "inactive" if self.away and u == self.unit else "active"} for u in names}
        for p in (mock.patch.object(sdbus, "show_many", units),
                  mock.patch.object(selfprotect, "shutdown_seen", lambda: True, create=True),
                  # lo que ve PID 1 (/proc/1/mountinfo): aquí, nada (los «montajes» de la prueba son de mentira)
                  mock.patch.object(selfprotect, "HOST_MOUNTINFO", os.path.join(self.d, "sin-mountinfo"),
                                    create=True)):
            p.start()
            self.addCleanup(p.stop)
        config.remember_places(None, [self.unit])
        if hasattr(config, "set_places_judge"):
            config.set_places_judge(selfprotect.judge_places)

    def unmount(self):
        os.rename(self.s, self.s + ".montado")
        os.mkdir(self.s)
        self.away = True

    def mount(self):
        os.rmdir(self.s)
        os.rename(self.s + ".montado", self.s)
        self.away = False


class ArxDirectoriesAfterACancelledShutdown(_Places):
    def test_the_gate_writes_nothing_in_its_place_and_everything_once_it_is_back(self):
        self.begin(100.0)
        gate._append_events([{"action": "deny", "i": 0}])
        self.unmount()
        self.follow([], "running", 101.0)                          # cancelado
        self.assertFalse(self.k.shutdown)
        self.assertTrue(config.disk_resting())                      # el disco sigue en reposo
        self.assertIsNotNone(config.rest_held())
        self.assertEqual(gate._rested, [])                          # lo de memoria, ya en /run
        self.assertTrue(gate._rest_spool.pending())
        gate._append_events([{"action": "deny", "i": 1}])
        for now in (102.0, 103.0, 104.0):
            self.follow([], "running", now)
        self.assertEqual(os.listdir(self.s), [])                    # nada en el directorio del disco raíz
        self.assertFalse(self.k._state_writable())                  # ni el contador de un código
        self.mount()
        self.follow([], "running", 105.0)
        self.assertFalse(config.disk_resting())
        self.assertIsNone(config.rest_held())
        self.assertEqual([r["i"] for r in _lines(gate.events_path())], [0, 1])

    def test_if_it_does_not_come_back_in_time_it_is_said(self):
        self.begin(100.0)
        self.unmount()
        with mock.patch.object(selfprotect, "REMOUNT_WAIT_S", 0.0), mock.patch("builtins.print") as said:
            self.follow([], "running", 101.0)
            self.follow([], "running", 102.0)
            self.follow([], "running", 103.0)
        self.assertEqual(len([c for c in said.call_args_list if "no es el directorio de este arranque" in
                              str(c)]), 1)                          # una vez
        self.assertEqual(os.listdir(self.s), [])
        ev = self.events("self_disk_away")
        self.assertEqual(ev[0]["paths"], [self.s])
        f = selfprotect.findings(ev)
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("high", "self_tamper"))
        self.assertIn("tardó más de 0 s en volver a montarse", f[0]["detail"])

    def test_while_the_disk_rests_the_secrets_file_is_not_looked_at_nor_written(self):
        self.begin(100.0)
        self.k.totp_inode = (1, 2)                                   # el de antes, que ya no se ve (desmontado)
        with mock.patch.object(self.k, "_write_totp", side_effect=AssertionError("no se escribe")):
            self.k._sync_totp()
        self.assertEqual(self.events("self_totp_replaced"), [])
        self.assertEqual(self.k.totp_inode, (1, 2))

    def test_a_gate_that_starts_again_in_its_place_keeps_resting(self):
        self.begin(time.monotonic() - 10)
        config.publish_places()
        config.forget_places()
        config._rest["on"] = False
        self.unmount()
        selfprotect.gate_places()                                    # con la marca: los del gate anterior
        self.assertTrue(config.disk_resting())
        self.assertEqual(config.places_away(), [self.s])
        k2 = selfprotect.Keeper({"protect": {"enabled": True}})
        self.k = k2
        with mock.patch.object(selfprotect, "shutting_down", lambda: False):
            self.follow([], "running")
        self.assertTrue(config.disk_resting())
        self.mount()
        self.follow([], "running")
        self.assertFalse(config.disk_resting())

    def test_while_it_waits_for_them_a_code_is_refused_for_that_reason(self):
        self.begin(100.0)
        self.unmount()
        self.follow([], "running", 101.0)
        self.assertEqual(self.k._rest_why(), "disk_away")
        self.assertEqual(self.k._authorize({"account": "x", "perm": "stop"}, 1)["why"], "disk_away")
        from arx import accounts
        self.assertIn("no está montado", accounts._gate_why("x", accounts.LOCAL, {"why": "disk_away"}))
        self.assertIn("apagado en curso", accounts._gate_why("x", accounts.LOCAL, {"why": "shutting_down"}))


class AGateThatStartsAgainBeforeTheDiskIsBack(_Places):
    """Cancelado después de desmontar: mientras el disco no vuelve, la marca sigue en /run, y un gate que vuelve a
    arrancar entonces reposa y usa los directorios de este arranque, no lo que haya en su sitio."""

    def test_it_keeps_resting_and_writes_nothing_in_their_place(self):
        self.begin(100.0)
        config.publish_places()                              # lo que dejó el gate al arrancar
        ref = config.published_places()
        self.unmount()
        self.follow([], "running", 101.0)                    # cancelado
        self.assertTrue(config.disk_resting())
        self.assertTrue(os.path.exists(self.mark))           # la marca sigue mientras el disco no vuelve
        config.forget_places()                               # otro proceso: el gate que rearranca
        config._rest.update(on=False, held=None)
        selfprotect.gate_places()
        self.assertTrue(config.disk_resting())
        self.assertEqual(config.places_away(), [self.s])
        self.assertFalse(selfprotect.wait_places(wait_s=0, sleep=lambda s: None))
        self.assertEqual(config.published_places(), ref)     # lo de /run no cambia
        gate._append_events([{"action": "deny", "i": 0}])
        self.assertEqual(os.listdir(self.s), [])             # nada en el directorio del disco raíz
        self.mount()
        config.forget_places()
        selfprotect.service_places()                         # el guardián que arranca cuando vuelve
        self.assertEqual(config.places_away(), [])

    def test_once_the_disk_is_back_the_mark_goes(self):
        self.begin(100.0)
        self.unmount()
        self.follow([], "running", 101.0)
        self.assertTrue(os.path.exists(self.mark))
        self.mount()
        self.follow([], "running", 102.0)
        self.assertFalse(os.path.exists(self.mark))


class ADirectoryDeletedOrReplacedInPlace(_Places):
    """Sin desmontar nada (el mismo sistema de ficheros): no es un reposo. Arx sigue escribiendo, vuelve a crear lo
    borrado y lo dice en crítico."""

    def test_a_replaced_state_directory_is_not_a_rest(self):
        config.publish_places()
        os.rename(self.s, self.s + ".viejo")                 # p. ej. restaurar una copia del directorio
        shutil.copytree(self.s + ".viejo", self.s)
        self.begin(100.0)
        self.follow([], "running", 101.0)                    # un apagado cancelado cualquiera
        for now in range(102, 102 + 3600, 600):
            self.follow([], "running", float(now), units=UP)
        self.assertFalse(config.disk_resting())              # el gate vuelve a escribir
        self.assertNotIn(self.k._authorize({"account": "mperez", "perm": "stop"}, 1)["why"],
                         ("shutting_down", "disk_away"))
        config.forget_places()
        config._rest.update(on=False, held=None)
        selfprotect.service_places()                         # y el guardián que arranca
        self.assertEqual(config.places_away(), [])
        config.disk_rest(True)
        config.disk_rest(False)
        self.assertFalse(config.disk_resting())
        f = guard._places_findings()                         # cambió antes de que arrancara el guardián
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")])
        self.assertIn("se sustituyó por otro directorio con el guardián de Arx parado", f[0]["detail"])
        self.assertEqual(guard._places_findings(), [])       # una vez
        self.swap()                                          # y ahora, con él en marcha
        f = guard._places_findings()
        self.assertEqual([x["sev"] for x in f], ["crit"])
        self.assertIn("con Arx en marcha", f[0]["detail"])
        self.assertEqual(guard._places_findings(), [])

    def swap(self):
        old = f"{self.s}.{len(os.listdir(self.d))}"
        os.rename(self.s, old)
        shutil.copytree(old, self.s)

    def gate(self):
        """Otro gate del mismo arranque: lo que deja dicho de los directorios y lo que verá el guardián que arranque."""
        config.forget_places()
        selfprotect.gate_places()
        self.k = selfprotect.Keeper({"protect": {"enabled": True}})
        ev = self.events("self_place_moved")
        config.forget_places()
        selfprotect.service_places()
        return ev

    def test_a_copy_restored_while_arx_was_stopped_is_said_once_by_the_gate(self):
        selfprotect.gate_places()
        self.assertEqual(self.gate(), [])                    # el mismo directorio: nada
        self.swap()
        ev = self.gate()
        self.assertEqual([e["paths"] for e in ev], [[self.s]])
        f, = selfprotect.findings(ev)
        self.assertEqual((f["sev"], f["kind"]), ("high", "self_tamper"))
        self.assertIn("con el gate de Arx parado", f["detail"])
        self.assertEqual(guard._places_findings(), [])       # el guardián ya encuentra el de ahora
        self.assertEqual(self.gate(), [])                    # y los que arranquen después, también
        self.assertEqual(guard._places_findings(), [])

    @mock.patch.object(selfprotect, "_soft_known", lambda: 0)
    def test_a_directory_replaced_while_the_gate_runs_is_said_once_in_critical(self):
        selfprotect.gate_places()
        self.k._places_watch()
        self.assertEqual(self.events("self_place_moved"), [])
        self.swap()
        guardian = selfprotect.place_finding(self.s)
        for _ in range(3):
            self.k._places_watch()
        f, = selfprotect.findings(self.events("self_place_moved"))
        self.assertEqual((f["sev"], f["detail"]), ("crit", guardian["detail"]))
        self.assertEqual(f["fp_key"].rsplit("|", 1)[0], guardian["fp_key"].rsplit("|", 1)[0])    # el mismo aviso
        self.assertEqual(self.gate(), [])
        self.assertEqual(guard._places_findings(), [])

    @mock.patch.object(selfprotect, "_soft_known", lambda: 0)
    def test_with_anchors_the_new_record_waits_for_its_own(self):
        selfprotect.gate_places()
        before = config.places_written()
        self.swap()
        config.forget_places()
        with mock.patch.object(selfprotect, "places_verdict", lambda *a, **k: None), \
                mock.patch.object(selfprotect, "places_anchors", lambda soft: [before]):
            selfprotect.gate_places()
        self.assertEqual((config.places_file_digest(), config.places_written()), (before, before))
        seen = []
        self.assertTrue(selfprotect.republish_places(seen.append))           # lo que hace el Keeper con su conjunto
        self.assertEqual(seen, [config.places_file_digest()])
        self.assertNotEqual(seen, [before])

    def test_a_deleted_log_directory_is_created_again_and_said(self):
        log = os.path.join(self.d, "log")
        os.makedirs(log)
        config.remember_places()
        selfprotect.gate_places()
        shutil.rmtree(log)
        config.forget_places()
        selfprotect.service_places()
        self.assertEqual(config.places_away(), [])           # no es un reposo
        config.disk_rest(True)
        config.disk_rest(False)
        self.assertFalse(config.disk_resting())
        f = guard._places_findings()
        self.assertTrue(os.path.isdir(log))                  # vuelto a crear, con sus permisos
        self.assertEqual(os.stat(log).st_mode & 0o777, 0o750)
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("crit", "self_tamper")])
        self.assertIn("se borró con Arx en marcha", f[0]["detail"])
        self.assertEqual(guard._places_findings(), [])

    def test_a_gate_whose_state_directory_is_deleted_starts_again_and_says_so(self):
        clock = [1000.0]
        real_access = os.access
        self.k._watch_own_view()
        self.assertFalse(self.k.restart_needed)
        shutil.rmtree(self.s)                                 # borrado y vuelto a crear: otro inodo…
        os.makedirs(self.s)

        host = "/proc/1/root" + os.path.abspath(self.s)

        def access(path, mode, *a, **kw):                     # …en el que el gate no puede escribir (su montaje se fue)
            if str(path) == host:                             # y el sistema sí
                return True
            return False if str(path) == self.s and mode & os.W_OK else real_access(path, mode, *a, **kw)
        with mock.patch.object(selfprotect.os, "access", access), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            self.k._watch_own_view()
            clock[0] += selfprotect.VIEW_LOST_S - 1
            self.k._watch_own_view()
            self.assertFalse(self.k.restart_needed)           # un momento no basta
            clock[0] += 2
            self.k._watch_own_view()
            self.assertTrue(self.k.restart_needed)            # el gate vuelve a arrancar (gate.py: RESTART_EXIT)
            self.assertFalse(self.k.restart_plain)            # sin motivo suyo que dar al testigo
            self.assertEqual([e["path"] for e in self.events("self_state_view")], [self.s])
        f = [x for x in selfprotect.findings(self.k.events) if "state_view" in x["fp_key"]]
        self.assertEqual([x["sev"] for x in f], ["crit"])
        self.assertIn("se borró con el gate de Arx en marcha", f[0]["detail"])

    def test_a_directory_replaced_where_it_can_still_write_is_not_a_lost_view(self):
        shutil.rmtree(self.s)
        os.makedirs(self.s)                                   # otro inodo, pero el gate escribe en él: es el suyo
        clock = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            for _ in range(4):
                self.k._watch_own_view()
                clock[0] += selfprotect.VIEW_LOST_S
        self.assertFalse(self.k.restart_needed)

    def test_another_directory_in_the_systems_view_does_not_make_it_start_again(self):
        clock = [1000.0]
        host = "/proc/1/root" + os.path.abspath(self.s)
        other = os.path.join(self.d, "otro")
        os.makedirs(other)
        real_stat = os.stat

        def stat(path, *a, **kw):
            return real_stat(other if str(path) == host else path, *a, **kw)   # PID 1 ve otro inodo (algo encima)
        with mock.patch.object(selfprotect.os, "stat", stat), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            for _ in range(4):
                self.k._watch_own_view()
                clock[0] += selfprotect.VIEW_LOST_S + 1
        self.assertFalse(self.k.restart_needed)            # se queda con lo suyo (ver AnotherFilesystemOverIt)

    def test_read_only_for_everyone_is_not_a_lost_view(self):
        clock = [1000.0]
        with mock.patch.object(selfprotect.os, "access", lambda path, mode, *a, **kw: not mode & os.W_OK), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            for _ in range(4):
                self.k._watch_own_view()
                clock[0] += selfprotect.VIEW_LOST_S
        self.assertFalse(self.k.restart_needed)            # p. ej. errors=remount-ro: no es una vista perdida


class AViewFromBeforeTheMountCameBack(_Places):
    """Un proceso que arrancó con su directorio desmontado (p. ej. devuelto tras una cancelación antes de que volviera
    el montaje) tiene un espacio de montajes que no ve el montaje cuando vuelve: el sistema (PID 1) lo ve en su sistema
    de ficheros de este arranque y él no. No es otro sistema de ficheros encima: no lo toma ni escribe en su lugar, y
    vuelve a arrancar para verlo."""

    def setUp(self):
        super().setUp()
        self.info = os.path.join(self.d, "mountinfo")
        for p in (mock.patch.object(selfprotect, "HOST_MOUNTINFO", self.info),
                  # su unidad de montaje, en marcha: para el sistema, montado
                  mock.patch.object(sdbus, "show_many", lambda names, props, path=None:
                                    {u: {"ActiveState": "active"} for u in names})):
            p.start()
            self.addCleanup(p.stop)

    def host(self, dev):
        major, minor = os.major(dev), os.minor(dev)
        with open(self.info, "w") as f:
            f.write("22 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n")
            f.write(f"40 22 {major}:{minor} / {self.s.replace(' ', chr(92) + '040')} rw - ext4 /dev/loop1 rw\n")

    def test_the_host_device_of_a_path(self):
        dev = config.places_ref()[self.s]["dev"]
        self.host(dev)
        self.assertEqual(selfprotect.host_dev(self.s), dev)
        self.assertEqual(selfprotect.host_dev(os.path.join(self.s, "x")), dev)
        self.assertEqual(selfprotect.host_dev("/otra/ruta"), os.makedev(254, 1))
        os.unlink(self.info)
        self.assertIsNone(selfprotect.host_dev(self.s))

    def test_it_is_not_taken_and_the_gate_starts_again_without_an_alert(self):
        self.host(config.places_ref()[self.s]["dev"])         # PID 1: el sistema de ficheros de este arranque
        self.away = True                                      # este proceso: otro (el disco raíz, de antes)
        self.assertEqual(config.places_away(), [self.s])      # fuera: nada se escribe en su lugar
        self.assertEqual(config.places_stale(), [self.s])
        self.assertEqual(config.take_covered(), [])           # ni otro sistema de ficheros encima
        config.disk_rest(True)
        config.disk_rest(False)
        self.assertTrue(config.disk_resting())
        self.k._rest_back()
        self.assertTrue(self.k.restart_needed)                # el gate vuelve a arrancar (gate.py: RESTART_EXIT)
        self.assertTrue(self.k.restart_plain)                 # y al testigo se le dice que es cosa suya
        self.assertEqual(self.events("self_state_view"), [])
        self.assertEqual(self.events("self_place_covered"), [])

    def test_with_another_filesystem_for_pid_1_too_it_is_covered(self):
        self.host(os.makedev(7, 77))                           # PID 1 también ve otro: alguien montó algo encima
        self.away = True

        def detach(path, want, tries=8):
            self.away = False                                  # quitado de delante en su espacio de montajes
            return True
        with mock.patch.object(selfprotect, "detach_over", detach):
            self.assertEqual(config.places_away(), [])
        self.assertEqual(config.places_stale(), [])
        self.assertEqual(config.take_covered(), [self.s])


class TheGateAsksForTheMounts(_Places):
    def setUp(self):
        super().setUp()
        # las unidades de montaje que cubrían sus directorios en este arranque (las que toma el gate al arrancar)
        config.remember_places(None, [selfprotect.mount_unit_name(self.s)])

    def test_only_the_mounts_of_this_boot_are_asked_for(self):
        """Una unidad de montaje que aparece después para esas rutas (p. ej. una que no puede montarse) no se pide."""
        seen = {selfprotect.mount_unit_name(self.s): "active", selfprotect.mount_unit_name(self.d + "/log"): "inactive"}
        with mock.patch.object(sdbus, "show", lambda unit, props, path=None:
                               {"ActiveState": seen.get(unit, "inactive"),
                                "LoadState": "loaded" if unit in seen else "not-found"}):
            self.assertEqual(selfprotect.active_mounts([self.s, self.d + "/log"]), [selfprotect.mount_unit_name(self.s)])
            asked = []
            with mock.patch.object(sdbus, "start_unit", lambda u, mode="replace", path=None: asked.append(u) or True):
                self.assertEqual(selfprotect.request_mounts(), [])  # la suya ya está en marcha; la otra no es suya
            self.assertEqual(asked, [])

    def show(self, unit, props, path=None):
        return {"LoadState": "loaded" if unit == selfprotect.mount_unit_name(self.s) else "not-found",
                "ActiveState": "inactive"}

    def test_cancelled_with_the_guard_on_and_the_mount_away_it_is_asked_for(self):
        self.begin(100.0)
        self.follow(t.REAL, "stopping", STUCK)               # atascado: el guardián arranca sin dependencias
        self.unmount()
        self.started.clear()
        with mock.patch.object(sdbus, "show", self.show):
            for step in range(1, 120, 5):
                self.follow([], "running", STUCK + step, units=UP)
        self.assertFalse(self.k.shutdown)
        self.assertTrue(config.disk_resting())
        self.assertIn(selfprotect.mount_unit_name(self.s), self.started)   # lo único que pide: su montaje
        self.assertNotIn("arx.service", self.started)

    def test_what_it_asks_for(self):
        config.disk_rest(True)
        self.unmount()
        asked = []
        with mock.patch.object(sdbus, "show", self.show), \
                mock.patch.object(sdbus, "start_unit", lambda u, mode="replace", path=None: asked.append(u) or True):
            self.assertEqual(selfprotect.request_mounts(), [selfprotect.mount_unit_name(self.s)])
        self.assertEqual(asked, [selfprotect.mount_unit_name(self.s)])

    def test_once_it_is_back_what_had_not_come_back_is_started_again(self):
        self.start_ok = False                                # arx.service no arranca mientras tanto
        self.begin(100.0)
        self.unmount()
        self.follow([], "stopping", 110.0)
        at = 110.0 + selfprotect.LATE_CANCEL_S
        for step in range(0, int(selfprotect.RETURN_MAX_S) + 60, 5):
            self.follow([], "stopping", at + step)
        self.assertIsNone(self.k.returning)
        tried = [u for u in self.started if u == "arx-dnsearly.service"]
        self.mount()
        self.start_ok = True
        for step in range(400, 800, 30):
            self.follow([], "stopping", at + step)
        self.assertFalse(config.disk_resting())
        self.assertGreater(len([u for u in self.started if u == "arx-dnsearly.service"]), len(tried))


class AnotherFilesystemOverIt(_Places):
    """Sin desmontar nada (su unidad de montaje sigue en marcha), otro sistema de ficheros encima de un directorio de
    Arx que no se esperaba: se dice en crítico, y no se toma nunca. Cada proceso se lo quita de delante en su propio
    espacio de montajes (el del sistema no se toca) y sigue con su directorio; mientras siga ahí para el sistema, el
    aviso se repite. Si no puede quitárselo, ni lee ni escribe ahí (el disco reposa). Solo se sigue un montaje
    esperado: el que /etc/fstab declaraba para esa ruta y aún no estaba al arrancar."""

    def cover(self):
        self.away = True                                   # otro sistema de ficheros en la ruta…
        self.unit_up = True

    def setUp(self):
        super().setUp()
        self.unit_up = False
        self.addCleanup(config._places.update, held=[])

        def units(names, props, path=None):                # …con su unidad de montaje aún en marcha
            return {u: {"ActiveState": "active" if self.unit_up or not self.away else "inactive"} for u in names}
        p = mock.patch.object(sdbus, "show_many", units)
        p.start()
        self.addCleanup(p.stop)

    def detach(self, ok=True):
        def detach_over(path, want, tries=8):
            if ok:
                self.away = False                          # en su espacio de montajes, otra vez el suyo
            return ok
        return mock.patch.object(selfprotect, "detach_over", detach_over)

    def host_sees(self, covered):
        ref = config.places_ref()[self.s]["dev"]
        return mock.patch.object(selfprotect, "host_dev", lambda path: (ref + 7777) if covered and
                                 str(path) == self.s else ref)

    def test_the_guard_says_so_in_crit_keeps_its_own_and_says_it_again_while_it_is_there(self):
        before = dict(config.places_ref()[self.s])
        self.cover()
        with self.detach(), self.host_sees(True):
            got = config.places_check()
            self.assertEqual((got["away"], got["covered"]), ([], [self.s]))
            self.assertEqual(config.places_ref()[self.s]["dev"], before["dev"])   # no se toma
            self.assertFalse(config.disk_resting())
            f = guard._places_findings()
            self.assertEqual([(x["sev"], x["kind"]) for x in f], [("crit", "self_tamper")])
            self.assertIn("hay algo montado sobre", f[0]["detail"])
            self.assertIn("no lo toma", f[0]["detail"])
            self.assertEqual(len(guard._places_findings()), 1)   # sigue ahí para el sistema: otra vez (cada hora)
        with self.host_sees(False):
            self.assertEqual(guard._places_findings(), [])    # se fue: nada que decir

    def test_if_it_cannot_take_it_off_it_neither_reads_nor_writes_there(self):
        open(os.path.join(self.s, "mode.json"), "w").write("{}")
        self.cover()
        with self.detach(ok=False):
            self.assertEqual(config.places_away(), [self.s])
        self.assertEqual(config.places_held(), [self.s])
        self.assertEqual(config.take_covered(), [self.s])
        self.addCleanup(config._rest_guard.update, roots=())
        config.enforce_rest([self.s])
        config.disk_rest(True)
        self.addCleanup(config.disk_rest, False)
        with self.assertRaises(OSError):
            open(os.path.join(self.s, "mode.json"))          # ni se lee…
        with self.assertRaises(OSError):
            open(os.path.join(self.s, "nuevo.json"), "w")    # …ni se escribe ahí

    def test_the_gate_says_so_keeps_its_own_and_does_not_start_again(self):
        self.cover()
        with self.detach():
            self.follow([], "running", 100.0)
        self.assertFalse(config.disk_resting())
        self.assertFalse(self.k.restart_needed)
        ev = self.events("self_place_covered")
        self.assertEqual(ev[0]["paths"], [self.s])
        f = selfprotect.findings(ev)
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("crit", "self_tamper"))

    def test_a_guard_that_starts_with_it_keeps_the_gates_directory(self):
        config.publish_places(0)
        before = dict(config.places_ref()[self.s])
        self.cover()
        config.forget_places()
        with mock.patch.object(sdbus, "manager_property", lambda name, path=None: 0):
            selfprotect.service_places()                     # el guardián que arranca toma lo que dejó el gate
        with self.detach():
            self.assertEqual(config.places_away(), [])       # ni espera ni reposa: el suyo, no lo de encima
        self.assertEqual(config.take_covered(), [self.s])
        self.assertEqual(config.places_ref()[self.s]["dev"], before["dev"])

    def test_a_gate_that_starts_again_keeps_the_directories_of_this_boot(self):
        config.publish_places(0)
        before = dict(config.places_ref()[self.s])
        self.cover()
        config.forget_places()
        with mock.patch.object(sdbus, "manager_property", lambda name, path=None: 0):
            selfprotect.gate_places()                        # sin marca de apagado: los de /run, de este arranque
        self.assertEqual(config.places_ref()[self.s]["dev"], before["dev"])

    def _arrives(self, point, source="/dev/vdb1", fstype="ext4"):
        top = {"id": 90, "parent": 1, "dev": "0:0", "root": "/", "point": point, "fstype": fstype, "source": source}
        return mock.patch.object(config, "mount_table", lambda info=None: []), \
            mock.patch.object(config, "top_mount", lambda path, table=None: top)

    def test_only_an_expected_mount_is_followed_and_only_once(self):
        point = "/var/lib/arx"
        config.remember_places(None, [self.unit], [{"point": point, "spec": "/dev/vdb1", "type": "ext4"}])
        a, b = self._arrives(point)
        with a, b:
            self.cover()
            self.assertEqual(config.places_away(), [])        # el de /etc/fstab que llegó: se sigue…
            self.assertEqual(config.take_covered(), [])       # …sin aviso
            self.assertEqual(config.places_ref()[self.s], config._fs_id(self.s))   # el suyo desde ahora
            self.assertEqual(config.places_expected(), [])
            ref = config._places["ref"][self.s]               # y lo que se monte después ahí, como cualquier otro
            ref.update(dev=ref["dev"] + 1, fsid=ref["fsid"] + 1)
            with self.detach(ok=False):
                self.assertEqual(config.places_away(), [self.s])
            self.assertEqual(config.take_covered(), [self.s])


class TakingAnotherFilesystemOffInItsOwnMountNamespace(t._Clean):
    """detach_over: lo de encima de un directorio de Arx, fuera, uno a uno desde arriba, solo en el espacio de montajes
    del propio proceso y nunca en el del sistema; y mount_point, el punto de montaje de lo que se ve en una ruta."""

    def test_the_mount_point_of_a_path_by_its_device(self):
        info = os.path.join(self.d, "mountinfo")
        dev = os.stat(self.d).st_dev
        with open(info, "w") as f:
            f.write("22 1 254:1 / / rw - ext4 /dev/vda1 rw\n")
            f.write(f"40 22 {os.major(dev)}:{os.minor(dev)} / {os.path.dirname(self.d)} rw - tmpfs t rw\n")
            f.write(f"41 22 {os.major(dev)}:{os.minor(dev)} / /otra rw - tmpfs t rw\n")
        self.assertEqual(config.mount_point(os.path.join(self.d, "x", "y"), info), os.path.dirname(self.d))
        self.assertIsNone(config.mount_point(self.d, os.path.join(self.d, "no-hay")))

    def test_only_in_its_own_namespace_from_the_top_until_it_sees_its_own(self):
        want = {"dev": 1, "fsid": 1}
        seen = [{"dev": 3, "fsid": 3}, {"dev": 2, "fsid": 2}, {"dev": 1, "fsid": 1}]
        points = ["/var/lib/arx", "/var/lib"]
        taken = []
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: True), \
                mock.patch.object(config, "_fs_id", lambda path: seen[len(taken)]), \
                mock.patch.object(config, "mount_table", lambda info=None: []), \
                mock.patch.object(config, "top_mount", lambda path, table: {"point": points[len(taken)]}), \
                mock.patch.object(selfprotect, "_umount_detach", lambda point: taken.append(point) or True):
            self.assertTrue(selfprotect.detach_over("/var/lib/arx", want))
        self.assertEqual(taken, ["/var/lib/arx", "/var/lib"])       # lo de arriba primero, y nada más
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: False), \
                mock.patch.object(selfprotect, "_umount_detach", lambda point: self.fail("el del sistema, no")):
            self.assertFalse(selfprotect.detach_over("/var/lib/arx", want))
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: True), \
                mock.patch.object(config, "_fs_id", lambda path: {"dev": 3, "fsid": 3}), \
                mock.patch.object(config, "mount_table", lambda info=None: []), \
                mock.patch.object(config, "top_mount", lambda path, table: {"point": "/"}), \
                mock.patch.object(selfprotect, "_umount_detach", lambda point: self.fail("/ nunca")):
            self.assertFalse(selfprotect.detach_over("/var/lib/arx", want))


class TheConfigurationUnderAnotherFilesystem(t._Clean):
    """Con otro sistema de ficheros encima del directorio de configuración que el proceso no pudo quitarse de delante,
    la configuración es la última que leyó de su directorio, no la de encima."""

    def test_the_last_one_read_is_kept(self):
        c = os.path.join(self.d, "c")
        os.makedirs(c)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": c})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(config._places.update, held=[])
        config.write_json(config.config_path(), {"protect": {"enabled": True}})
        self.assertEqual(config.load_config_disk(), {"protect": {"enabled": True}})
        with open(config.config_path(), "w") as f:
            f.write('{"protect": {"enabled": false}}')      # lo de encima
        config._places["held"] = [os.path.abspath(c)]
        self.assertEqual(config.load_config_disk(), {"protect": {"enabled": True}})
        config._places["held"] = []
        self.assertEqual(config.load_config_disk(), {"protect": {"enabled": False}})


class BeforeWritingItLooks(_Places):
    """Con el disco en marcha, antes de escribir en un directorio de Arx se mira si sigue siendo el de este arranque:
    lo que se escribiría encima de otro sistema de ficheros no llega ahí ni en el rato hasta la vuelta siguiente."""

    def setUp(self):
        super().setUp()
        self.addCleanup(config._rest_guard.update, roots=())
        self.addCleanup(config._cover_judged.update, at=float("-inf"), away=[])
        config.enforce_rest([self.s])

    def test_taken_off_it_writes_in_its_own(self):
        self.away, self.unit_up = True, True

        def detach(path, want, tries=8):
            self.away = False
            return True
        with mock.patch.object(sdbus, "show_many", lambda names, props, path=None:
                               {u: {"ActiveState": "active"} for u in names}), \
                mock.patch.object(selfprotect, "detach_over", detach):
            with open(os.path.join(self.s, "nuevo.json"), "w") as f:
                f.write("{}")
        self.assertEqual(config.take_covered(), [self.s])     # y lo dice

    def test_if_it_cannot_it_does_not_write_there(self):
        self.away = True
        with mock.patch.object(sdbus, "show_many", lambda names, props, path=None:
                               {u: {"ActiveState": "active"} for u in names}), \
                mock.patch.object(selfprotect, "detach_over", lambda path, want, tries=8: False):
            with self.assertRaises(OSError):
                open(os.path.join(self.s, "nuevo.json"), "w")
        self.assertFalse(os.path.exists(os.path.join(self.s, "nuevo.json")))

    def test_started_with_it_on_top_its_state_directory_is_writable_again(self):
        want = config._fs_id(self.s)
        remounted = []
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: True), \
                mock.patch.object(selfprotect.os, "access", lambda path, mode, *a, **kw: False), \
                mock.patch.object(selfprotect, "_remount_rw", lambda path: remounted.append(path) or True):
            self.assertTrue(selfprotect.detach_over(self.s, want))
        self.assertEqual(remounted, [self.s])


class TwoViewsOfTheDisk(_AccountsGate):
    """Con dos vistas del disco (otro sistema de ficheros encima en una), el gate contesta sobre lo que leyó quien
    pregunta: lo que el gate no ha visto no se da por bueno."""

    def setUp(self):
        saved = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}

        def restore():
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)      # el arnés de las cuentas los cambia sin volver atrás (los vuelve el lanzador)
        super().setUp()

    def test_the_question_carries_what_the_guard_read(self):
        mode = config.state_dir() / "mode.json"
        config.write_json(mode, {"mode": "protect"})
        self.start()                                         # la foto del gate: «protect»
        mode.write_text('{"mode": "observe"}')               # lo que lee el guardián (lo de encima)
        real = selfprotect.read_watched
        asked = []
        orig = accounts._ask_gate

        def ask(req, timeout=3.0):
            asked.append(dict(req))
            if req.get("op") == "attest":                      # el gate lee su vista: «protect»
                with mock.patch.object(selfprotect, "read_watched",
                                       lambda key: {"mode": "protect"} if key == "mode" else real(key)):
                    return orig(req, timeout=timeout)
            return orig(req, timeout=timeout)
        with mock.patch.object(accounts, "_ask_gate", ask):
            self.assertFalse(accounts.attested("mode"))
        self.assertEqual(asked[-1]["seen"], selfprotect.watched_print({"mode": "observe"}))


class WhatIsWrittenThroughADirectoryDescriptor(t._Clean):
    """La barrera del reposo también con lo que se escribe relativo a un descriptor de directorio, y en el punto común
    de escritura (safepath, la cuarentena, las copias de recuperación)."""

    def setUp(self):
        super().setUp()
        self.addCleanup(config._rest_guard.update, roots=())
        self.addCleanup(config._rest.update, on=False, held=None)
        self.root = os.path.realpath(os.path.join(self.d, "estado"))
        os.makedirs(self.root)
        config.enforce_rest([self.root])
        config.disk_rest(True)

    def test_relative_to_a_directory_descriptor_it_is_denied(self):
        dfd = os.open(self.root, os.O_RDONLY)
        self.addCleanup(os.close, dfd)
        real = os.readlink

        def readlink(path, *a, **kw):
            if str(path) == f"/proc/self/fd/{dfd}":
                return self.root                              # lo que diría /proc en Linux
            return real(path, *a, **kw)
        with mock.patch.object(config.os, "readlink", readlink):
            with self.assertRaises(OSError):
                os.mkdir("cuarentena", 0o700, dir_fd=dfd)
            with self.assertRaises(OSError):
                os.rename("a", "b", src_dir_fd=dfd, dst_dir_fd=dfd)
        self.assertEqual(os.listdir(self.root), [])

    def test_the_common_writers_look_before_opening(self):
        from arx.modules import recovery, safepath
        target = os.path.join(self.root, "f")
        with self.assertRaises(OSError):
            safepath.create(target, b"x", 0o600)
        self.assertEqual(safepath.replace_file(target, b"x", 0o600), "error")
        self.assertFalse(recovery._restore_one(os.path.join(self.d, "src"), None, target))
        self.assertEqual(os.listdir(self.root), [])
        config.disk_rest(False)
        safepath.create(target, b"x", 0o600)   # con el disco de vuelta, como siempre


class SshWhileTheDiskRests(t._Clean):
    """En reposo, el diario de sshd se sigue leyendo: el cursor de journalctl va a /run y, al volver el disco, al
    directorio de estado. Con un apagado en curso no se lee (journalctl abriría /var/log)."""

    def setUp(self):
        super().setUp()
        self.run = os.path.join(self.d, "run")
        self.state = os.path.join(self.d, "s")
        os.makedirs(self.state)
        for p in (mock.patch.dict(os.environ, {"ARX_RUN_DIR": self.run, "ARX_STATE_DIR": self.state}),):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(config._rest.update, on=False, held=None)
        from arx.modules import sensors
        self.sensors = sensors
        self.addCleanup(sensors.hold_journal, False)

    def run_journal(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(self.sensors.runcmd, "tool", lambda name: "/usr/bin/journalctl"), \
                mock.patch.object(self.sensors, "JOURNAL_SOCKET", self.d), \
                mock.patch.object(self.sensors, "_follow_drain", lambda: None), \
                mock.patch.object(self.sensors.runcmd, "run", run):
            got = self.sensors._journal_sshd_lines()
        return got, calls

    def test_the_cursor_goes_to_run_and_comes_back(self):
        with open(os.path.join(self.state, "journal-sshd.cursor"), "w") as f:
            f.write("s=antes")
        config.disk_rest(True)
        got, calls = self.run_journal()
        self.assertEqual(got, [])
        self.assertIn("--after-cursor=s=antes", calls[0])
        with open(os.path.join(self.run, "journal-sshd.cursor")) as f:
            self.assertEqual(f.read(), "s=antes")              # empieza donde iba
        with open(os.path.join(self.run, "journal-sshd.cursor"), "w") as f:
            f.write("s=durante")                               # lo que avanzó journalctl en el reposo
        config.disk_rest(False)
        got, calls = self.run_journal()
        with open(os.path.join(self.state, "journal-sshd.cursor")) as f:
            self.assertEqual(f.read(), "s=durante")            # al volver, desde ahí
        self.assertFalse(os.path.exists(os.path.join(self.run, "journal-sshd.cursor")))
        self.assertIn("--after-cursor=s=durante", calls[0])

    def test_with_a_shutdown_pending_it_is_not_read(self):
        self.sensors.hold_journal(True)
        got, calls = self.run_journal()
        self.assertIsNone(got)
        self.assertEqual(calls, [])


class TheGuardWithItsDirectoriesAway(_Places):
    def test_it_rereads_what_the_gate_publishes_and_says_it_again(self):
        from arx import notify
        from arx.modules import response
        self.unmount()
        config.disk_rest(True)
        sent, clock = [], {"t": 1000.0}
        with mock.patch.object(guard.time, "monotonic", lambda: clock["t"]), \
                mock.patch.object(config.time, "monotonic", lambda: clock["t"]), \
                mock.patch.object(selfprotect, "service_places", lambda only=None: None), \
                mock.patch.object(notify, "send", lambda text, cfg=None, budget_s=None: sent.append(text) or {}), \
                mock.patch.object(response, "handle", lambda f, **kw: {}), mock.patch("builtins.print"):
            resting, told = guard._rest_round({}, None)       # se queda en reposo: aún no hay aviso
            self.assertTrue(resting)
            for step in range(1, 8 * 12):                     # 8 h, una vuelta cada 5 min
                clock["t"] += 300
                resting, told = guard._rest_round({}, told)
            self.assertTrue(resting)
            self.assertGreaterEqual(len(sent), 7)             # repetido cada hora
            self.mount()
            clock["t"] += 300
            resting, told = guard._rest_round({}, told)
        self.assertFalse(resting)

    def test_nothing_is_written_in_their_place_by_any_path(self):
        config.enforce_rest([self.s])
        self.addCleanup(config._rest_guard.update, roots=())
        config.disk_rest(True)
        with self.assertRaises(OSError) as ctx:
            with open(os.path.join(self.s, ".reserve"), "wb") as f:
                f.write(b"x")
        self.assertEqual(ctx.exception.errno, 30)             # EROFS
        for op in (lambda: os.mkdir(os.path.join(self.s, "recovery")),
                   lambda: os.open(os.path.join(self.s, ".x.lock"), os.O_RDONLY | os.O_CREAT, 0o600)):
            with self.assertRaises(OSError):
                op()
        with config.locked("vaccines"):                       # un cerrojo, en /run mientras tanto
            pass
        self.assertTrue(config.write_json(os.path.join(self.s, "c.json"), {"n": 1}, despite_rest=True))
        with open(os.path.join(self.s, "c.json")) as f:       # leer sí
            self.assertEqual(json.load(f), {"n": 1})
        self.assertEqual(sorted(os.listdir(self.s)), [".arx-tmp", "c.json"])   # donde nació su temporal, vacío
        self.assertEqual(os.listdir(os.path.join(self.s, ".arx-tmp")), [])
        config.disk_rest(False)
        with open(os.path.join(self.s, ".reserve"), "wb") as f:   # con el disco de vuelta, como siempre
            f.write(b"x")


class WhatSystemdStartsOnItsOwn(t._Gate):
    """Lo que systemd arranca por su cuenta para Arx (su reinicio, el temporizador de rearranque, arx-down) no arrastra
    otras unidades: tras un apagado cancelado tarde con un montaje que no vuelve, local-fs.target no se arranca."""

    def test_the_units_only_go_after_what_they_need(self):
        for text in (service.revive_unit_text(), service.down_unit_text("/usr/bin/arx"),
                     service.unit_text("/usr/bin/arx"), service.revive_timer_text()):
            lines = text.splitlines()
            self.assertIn("DefaultDependencies=no", lines)
            self.assertIn("Conflicts=shutdown.target", lines)
            self.assertFalse([x for x in lines if x.startswith(("Requires=", "Wants=", "BindsTo=", "Requisite="))])
        timer = service.revive_timer_text().splitlines()
        self.assertIn("After=sysinit.target time-set.target", timer)
        self.assertIn("Before=timers.target", timer)
        self.assertIn("WantedBy=timers.target", timer)
        unit = service.unit_text("/usr/bin/arx").splitlines()
        self.assertTrue([x for x in unit if x.startswith("After=") and "network-online.target" in x])   # la red, orden

    def test_the_revive_timer_does_not_come_back_until_local_fs_can(self):
        open(os.path.join(self.d, "timer"), "w").close()
        self.local_fs = False
        with mock.patch.object(selfprotect, "REVIVE_TIMER", os.path.join(self.d, "timer")):
            self.begin(100.0)
            self.follow([], "running", 101.0)
            self.follow([], "running", 101.0 + selfprotect.MOUNT_GRACE_S)
            self.assertNotIn("arx-revive.timer", self.started)
            self.assertIn("arx.service", self.started)
            self.local_fs = True
            self.follow([], "running", self.k.returning["next"])
        self.assertIn("arx-revive.timer", self.started)

    def test_with_the_rest_back_the_timer_waits_for_local_fs_and_then_comes_back(self):
        open(os.path.join(self.d, "timer"), "w").close()
        self.local_fs = False
        up = {"arx.service": "active", "arx-dnsearly.service": "active"}
        with mock.patch.object(selfprotect, "REVIVE_TIMER", os.path.join(self.d, "timer")):
            self.begin(100.0)
            self.follow([], "running", 101.0)
            self.follow([], "running", 101.0 + selfprotect.MOUNT_GRACE_S)
            self.follow([], "running", self.k.returning["next"], units=up)
            self.assertIsNone(self.k.returning)               # lo demás ya volvió: sin esperar a RETURN_MAX_S
            self.assertEqual(self.events("self_shutdown_return_missing"), [])
            back = self.events("self_shutdown_cancelled")
            self.assertEqual(len(back), 1)
            self.assertNotIn("arx-revive.timer", back[0]["started"])
            now = 101.0 + selfprotect.RETURN_MAX_S
            for step in range(0, 120, 10):                    # mientras local-fs.target no pueda, nada
                self.follow([], "running", now + step, units=up)
            self.assertNotIn("arx-revive.timer", self.started)
            self.local_fs = True                              # p. ej. el operador montó lo que faltaba
            self.follow([], "running", now + 200, units=up)
            self.assertIn("arx-revive.timer", self.started)
            self.assertIn("replace", self.modes)
            self.assertFalse(self.k.timer_wait)
            n = self.started.count("arx-revive.timer")
            self.follow([], "running", now + 300, units=up)
            self.assertEqual(self.started.count("arx-revive.timer"), n)   # una vez


class OnlyTheLocalMountsThatWereMounted(t._Clean):
    def test_one_unmounted_by_hand_before_the_shutdown_is_not_asked_for(self):
        state = {"-.mount": "active", "var-lib-arx.mount": "inactive", "data.mount": "inactive"}
        started = []

        def show(unit, props, path=None):
            if unit == "local-fs.target":
                return {"ActiveState": "inactive", "Requires": "-.mount var-lib-arx.mount data.mount"}
            return {"ActiveState": state.get(unit, "inactive"), "LoadState": "loaded"}
        with mock.patch.object(sdbus, "show", show), \
                mock.patch.object(sdbus, "show_many", lambda units, props, path=None: {u: show(u, props) for u in units}), \
                mock.patch.object(sdbus, "start_unit", lambda unit, mode="replace", path=None:
                                  started.append((unit, mode)) or True):
            asked = selfprotect.request_local_mounts(["-.mount", "var-lib-arx.mount"])   # en marcha al empezar
        self.assertEqual(asked, ["var-lib-arx.mount"])
        self.assertEqual(started, [("var-lib-arx.mount", "ignore-requirements")])   # sin arrastrar nada

    def test_local_fs_that_cannot_be_read_is_not_ready(self):
        with mock.patch.object(sdbus, "show", lambda unit, props, path=None: None):
            self.assertFalse(selfprotect.local_fs_ready())


class TheShutdownMarkIsChecked(_Places):
    def write_mark(self, boot):
        with open(self.mark, "w") as f:
            json.dump({"mono": 1.0, "boot": boot, "mounts": []}, f)
        os.chmod(self.mark, 0o600)

    def test_a_mark_by_hand_does_not_make_the_gate_wait(self):
        self.write_mark(selfprotect._boot_id())
        self.unmount()
        config.forget_places()
        with mock.patch.object(selfprotect, "shutdown_seen", lambda: False), \
                mock.patch.object(sdbus, "manager_property", lambda name, path=None: 0):
            selfprotect.gate_places()                         # sin ningún apagado visto: no vale
        self.assertFalse(config.disk_resting())
        self.assertFalse(os.path.exists(self.mark))
        self.assertTrue(selfprotect.wait_places(wait_s=0, sleep=lambda s: None))

    def test_a_mark_of_another_boot_does_not_count(self):
        config.publish_places(0)
        self.write_mark("otro-arranque")
        config.forget_places()
        with mock.patch.object(sdbus, "manager_property", lambda name, path=None: 0):
            selfprotect.gate_places()
        self.assertFalse(config.disk_resting())
        self.assertFalse(os.path.exists(self.mark))

    def test_the_gates_own_mark_with_a_shutdown_seen_counts(self):
        config.publish_places(0)
        self.write_mark(selfprotect._boot_id())
        config.forget_places()
        with mock.patch.object(sdbus, "manager_property", lambda name, path=None: 0):
            selfprotect.gate_places()
        self.assertTrue(config.disk_resting())


class TheReplaceIsAskedAgain(t._Gate):
    def test_while_the_manager_still_says_stopping(self):
        self.begin(100.0)
        self.follow(t.REAL, "stopping", STUCK)               # atascado: el guardián arranca sin dependencias
        self.start_ok = False
        self.follow([], "stopping", STUCK + 1, units=UP)
        self.follow([], "stopping", STUCK + 1 + selfprotect.LATE_CANCEL_S, units=UP)   # parar shutdown.target falla
        tried = len(self.stopped)
        self.start_ok = True
        for step in range(5, 600, 5):
            self.follow([], "stopping", STUCK + 1 + selfprotect.LATE_CANCEL_S + step, units=UP)
        self.assertGreater(len(self.stopped), tried)
        self.assertEqual(set(self.stopped), {"shutdown.target"})
        n = len(self.stopped)
        self.follow([], "running", STUCK + 1000, units=UP)   # el gestor ya en marcha: no se pide más
        self.follow([], "running", STUCK + 2000, units=UP)
        self.assertEqual(len(self.stopped), n)


class LocalFileSystemsAreNotDraggedIn(t._Gate):
    """Tras una cancelación tardía, local-fs.target está parado. Arrancar a Arx con «replace» lo arrastraría, y si uno de
    sus montajes falla, su OnFailure= pondría el sistema en modo de emergencia: primero se piden sus montajes uno a uno;
    solo con todos en marcha, «replace»; si no, «ignore-requirements»."""

    def show(self, unit, props, path=None):
        if unit == "local-fs.target":
            return {"ActiveState": "inactive", "Requires": "-.mount var-lib-arx.mount"}
        return {"ActiveState": self.mounts.get(unit, "inactive"), "LoadState": "loaded"}

    def show_many(self, units, props, path=None):
        return {u: self.show(u, props) for u in units}

    def cancel(self, at):
        self.local_fs = None               # la función de verdad, con lo que da esta prueba
        with mock.patch.object(sdbus, "show", self.show), mock.patch.object(sdbus, "show_many", self.show_many):
            self.follow([], "running", at)

    def test_with_a_mount_that_does_not_come_back_arx_starts_without_dragging_them(self):
        self.mounts = {"-.mount": "active", "var-lib-arx.mount": "failed"}
        self.begin(100.0)
        self.k.local_mounts = ["-.mount", "var-lib-arx.mount"]   # en marcha cuando empezó el apagado
        self.cancel(101.0)
        self.assertEqual(self.started, ["var-lib-arx.mount"])         # su montaje, solo, sin local-fs.target
        self.cancel(101.0 + selfprotect.MOUNT_GRACE_S)
        self.assertIn("arx.service", self.started)
        self.assertIn("ignore-requirements", self.modes)
        self.assertNotIn("local-fs.target", self.started)

    def test_with_its_mounts_back_it_is_replace(self):
        self.mounts = {"-.mount": "active", "var-lib-arx.mount": "active"}
        self.begin(100.0)
        self.k.local_mounts = ["-.mount", "var-lib-arx.mount"]
        self.cancel(101.0)
        self.assertIn("arx.service", self.started)
        self.assertEqual(self.modes, {"replace"})


class TheDirectoriesOfThisBoot(t._Clean):
    def setUp(self):
        super().setUp()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                               "ARX_LOG_DIR": os.path.join(self.d, "log"),
                                               "ARX_RUN_DIR": os.path.join(self.d, "run"),
                                               "ARX_CONFIG_DIR": os.path.join(self.d, "c")}),
                  mock.patch.object(selfprotect, "SHUTDOWN_MARK", os.path.join(self.d, "shutdown-seen")),
                  mock.patch.object(selfprotect, "HOST_MOUNTINFO", os.path.join(self.d, "sin-mountinfo"))):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        os.makedirs(os.path.join(self.d, "log"))
        self.addCleanup(config.forget_places)
        self.addCleanup(config._rest.update, on=False, held=None)

    def test_the_state_and_log_directories_and_their_filesystem(self):
        got = config.remember_places()
        self.assertEqual(sorted(got), sorted([os.path.join(self.d, "s"), os.path.join(self.d, "log")]))
        self.assertEqual(config.places_away(), [])
        os.rename(os.path.join(self.d, "log"), os.path.join(self.d, "log.x"))
        self.assertEqual(config.places_away(), [])           # sin él, sigue en el mismo sistema de ficheros
        self.assertEqual(config.places_check()["gone"], [os.path.join(self.d, "log")])

    def test_the_same_filesystem_mounted_again_on_another_device_is_the_same(self):
        s = os.path.join(self.d, "s")
        config.remember_places({s: {"dev": 1, "ino": 2, "fsid": 99}})
        for now, away in (({"dev": 7, "ino": 2, "fsid": 99}, []), ({"dev": 7, "ino": 3, "fsid": 99}, []),
                          ({"dev": 7, "ino": 2, "fsid": 98}, [s]), ({"dev": 1, "ino": 5, "fsid": 0}, []),
                          (None, [s])):
            config._in_place.clear()                             # cada caso es otro montaje: se juzga entero
            with mock.patch.object(config, "_fs_id", lambda p, n=now: n):
                self.assertEqual(config.places_away(), away, now)
        config.remember_places({s: {"dev": 1, "ino": 2, "fsid": 0}})
        config._in_place.clear()
        with mock.patch.object(config, "_fs_id", lambda p: {"dev": 7, "ino": 2, "fsid": 0}):
            self.assertEqual(config.places_away(), [s])      # sin f_fsid, solo el mismo dispositivo

    def test_a_missing_directory_is_where_its_parent_is(self):
        missing = os.path.join(self.d, "log", "no", "esta")
        got = config._fs_id(missing)
        parent = config._fs_id(os.path.join(self.d, "log"))
        self.assertEqual((got["dev"], got["fsid"], got["ino"]), (parent["dev"], parent["fsid"], None))

    def test_the_disk_comes_back_only_with_them(self):
        config.remember_places()
        config.disk_rest(True)
        with mock.patch.object(config, "places_away", lambda: ["/x"]):
            config.disk_rest(False)
            self.assertTrue(config.disk_resting())
            self.assertIsNotNone(config.rest_held())
        config.disk_rest(False)
        self.assertFalse(config.disk_resting())
        self.assertIsNone(config.rest_held())

    def test_the_guard_and_the_watch_take_the_ones_the_gate_left(self):
        s_unit = selfprotect.mount_unit_name(os.path.join(self.d, "s"))
        with mock.patch.object(selfprotect, "active_mounts", lambda paths: [s_unit]):
            selfprotect.gate_places()                                # sin marca: los de ahora, en /run
        self.assertFalse(config.disk_resting())
        ref = config.published_places()
        self.assertEqual(sorted(ref), sorted([os.path.join(self.d, "s"), os.path.join(self.d, "log")]))
        config.forget_places()
        real = config._fs_id
        with mock.patch.object(config, "_fs_id", lambda p: (dict(real(p), dev=1, fsid=1)
                                                             if str(p).startswith(os.path.join(self.d, "s")) else
                                                             real(p))), \
                mock.patch.object(sdbus, "show_many", lambda units, props, path=None:
                                  {u: {"ActiveState": "inactive"} for u in units}):
            selfprotect.service_places()
            self.assertEqual(config.places_away(), [os.path.join(self.d, "s")])   # su montaje ya no está

    def test_what_the_gate_left_is_only_taken_from_its_owner_and_this_boot(self):
        selfprotect.gate_places()
        config.publish_places(soft=3)
        path = os.path.join(self.d, "run", config.PLACES_FILE)
        self.assertIsNotNone(config.published_places())
        with mock.patch.object(config, "_root_id", lambda: {"dev": -1, "fsid": -1}, create=True):
            self.assertIsNone(config.published_places())             # otra raíz (un soft-reboot a otra imagen)
        self.assertIsNone(config.published_places(soft=5))           # otra cuenta de soft-reboots
        os.chmod(path, 0o666)
        self.assertIsNone(config.published_places())
        os.chmod(path, 0o600)
        with open(path, "w") as f:
            json.dump({"places": {"/x": {"dev": "1", "ino": 2, "fsid": 3}}}, f)
        self.assertIsNone(config.published_places())
        with mock.patch.object(os, "geteuid", lambda: os.getuid() + 1):
            self.assertIsNone(config.published_places())

    def test_a_mark_of_another_boot_does_not_make_the_gate_wait(self):
        selfprotect.gate_places()
        with open(selfprotect.SHUTDOWN_MARK, "w") as f:
            json.dump({"mono": 1.0}, f)
        config.forget_places()
        with mock.patch.object(config, "_root_id", lambda: {"dev": -1, "fsid": -1}, create=True):
            selfprotect.gate_places()
        self.assertFalse(config.disk_resting())                      # la referencia de antes no vale: la de ahora
        self.assertEqual(config.places_away(), [])

    def test_the_guard_says_so_through_its_channels(self):
        from arx import notify
        from arx.modules import response
        s = os.path.join(self.d, "s")
        config.remember_places({s: {"dev": 1, "ino": 2, "fsid": 3}})
        handled, sent = [], threading.Event()
        with mock.patch.object(response, "handle", lambda f, **kw: handled.append(f) or {}), \
                mock.patch.object(notify, "send", lambda text, cfg=None, budget_s=None: sent.set() or {}), \
                mock.patch("builtins.print"):
            guard._disk_away_notice({})
            self.assertTrue(sent.wait(5))
        self.assertEqual((handled[0]["sev"], handled[0]["kind"]), ("high", "self_tamper"))
        self.assertIn(f"{s} no es el directorio de este arranque", handled[0]["detail"])
        self.assertIn("mount -a", handled[0]["why"])

    def test_a_gate_that_starts_without_them_reads_nothing_until_they_are_back(self):
        seq = [["/var/lib/arx"], ["/var/lib/arx"], []]
        asked = []
        with mock.patch.object(config, "places_away", lambda: seq.pop(0) if len(seq) > 1 else seq[0]), \
                mock.patch.object(selfprotect, "shutdown_pending", lambda: False), \
                mock.patch.object(selfprotect, "request_mounts", lambda: asked.append(1) or []), \
                mock.patch("builtins.print"):
            self.assertTrue(selfprotect.wait_places(wait_s=60, sleep=lambda s: None))
        self.assertEqual(asked, [1])                                  # una vez: sus montajes
        with mock.patch.object(config, "places_away", lambda: ["/var/lib/arx"]), \
                mock.patch.object(selfprotect, "shutdown_pending", lambda: True), \
                mock.patch.object(selfprotect, "request_mounts", side_effect=AssertionError("con un apagado, nada")):
            self.assertFalse(selfprotect.wait_places(wait_s=0, sleep=lambda s: None))
        with mock.patch.object(config, "places_away", lambda: []):
            self.assertTrue(selfprotect.wait_places(wait_s=0))

    def test_the_mount_units_of_a_path(self):
        self.assertEqual(selfprotect.mount_units_for("/var/lib/arx"), ["var.mount", "var-lib.mount",
                                                                       "var-lib-arx.mount"])
        self.assertEqual(selfprotect.mount_unit_name("/srv/my-data"), "srv-my\\x2ddata.mount")
        self.assertEqual(selfprotect.mount_unit_name("/"), "-.mount")

    def test_the_units_only_go_after_the_mounts(self):
        """Ni el guardián ni el gate dependen de un montaje para arrancar: van después (solo orden); si falla, arrancan
        igual y esperan a sus directorios (el gate pide los montajes). El vigía, que va antes que la red, no va después
        de ellos (con un montaje de red sería un ciclo): espera a que lleguen sin escribir nada en su lugar."""
        from arx.modules import dnsearly, service
        for text in (service.unit_text("/usr/bin/arx"), gate.unit_text("/usr/bin/arx"), dnsearly.unit_text("/usr/bin/arx")):
            lines = text.splitlines()
            self.assertFalse([x for x in lines if x.startswith(("RequiresMountsFor", "Requires=", "BindsTo="))
                              and "mount" in x])
        for text in (service.unit_text("/usr/bin/arx"), gate.unit_text("/usr/bin/arx")):
            after = [x for x in text.splitlines() if x.startswith("After=") and "var-lib-arx.mount" in x]
            self.assertTrue(after)
            self.assertIn("var-log-arx.mount", " ".join(after))
        dns = dnsearly.unit_text("/usr/bin/arx").splitlines()
        self.assertIn("Before=network-pre.target cloud-init-local.service arx.service shutdown.target", dns)
        self.assertFalse([x for x in dns if x.startswith("After=") and ".mount" in x])


class TheWatchWaitsForTheGatesDirectories(t._Clean):
    """El vigía arranca antes que la red y que el gate (que va después de los montajes de los directorios de Arx, también
    de uno de red): hasta que el gate publica los directorios de este arranque no escribe nada en su lugar; si no son
    los que ve (un montaje que llegó después de que arrancara), vuelve a arrancar para verlos."""

    def run_watch(self, published, differ, steps_max=12, away=lambda: [], stale=lambda: [], lock=lambda ho: True):
        from arx.modules import dnsearly
        clock = [100.0]
        seen = {"resting": [], "steps": 0}

        class Watch:
            sock = None
            span = None
            bound_error = "lab"
            restart = None

            def bind(self):
                pass

            def check_rule(self):
                pass

            def persist(self, force=False):
                pass

            def step(self):
                seen["resting"].append(config.disk_resting())
                seen["steps"] += 1
                clock[0] += dnsearly.PENDING_EVERY_S

            def new_code(self):
                if seen["steps"] >= steps_max:
                    return True                               # para terminar la prueba sin volver a arrancar por esto
                return False

            def _drain_answers(self):
                pass

            def close(self):
                pass

        class Policy:
            def __init__(self, *a, **kw):
                pass

            def install(self):
                pass

            def poll(self):
                pass
        self.addCleanup(config.disk_rest, False)
        self.addCleanup(config._rest.update, held=None)
        out = []
        with mock.patch.object(dnsearly.sys, "platform", "linux"), \
                mock.patch.object(dnsearly, "_preload", lambda: None), \
                mock.patch.object(dnsearly, "Watch", Watch), \
                mock.patch.object(dnsearly.Handover, "lock", lock), \
                mock.patch.object(gate, "_no_core_dumps", lambda: None), \
                mock.patch.object(gate, "_forbid_processes", lambda label=None: None), \
                mock.patch.object(gate, "_seccomp_no_processes", lambda: True), \
                mock.patch.object(gate, "_sd_notify", lambda msg: None), \
                mock.patch.object(selfprotect, "StopPolicy", Policy), \
                mock.patch.object(selfprotect, "service_places", lambda only=None: published(seen["steps"])), \
                mock.patch.object(config, "enforce_rest", lambda roots=None: None), \
                mock.patch.object(config, "places_away", away), \
                mock.patch.object(config, "places_stale", stale), \
                mock.patch.object(config, "places_differ", lambda: differ), \
                mock.patch.object(dnsearly, "_shutdown_pending", lambda: False), \
                mock.patch.object(dnsearly.signal, "signal", lambda *a: None), \
                mock.patch.object(dnsearly.time, "monotonic", lambda: clock[0]), \
                mock.patch("builtins.print", lambda *a, **kw: out.append(" ".join(str(x) for x in a))):
            got = dnsearly.run_service({})
        return got, seen, out

    def test_until_the_gate_publishes_nothing_is_written_and_a_late_mount_means_starting_again(self):
        got, seen, out = self.run_watch(lambda steps: steps >= 3, ["/var/lib/arx"])
        self.assertEqual(got, 0)                              # vuelve a arrancar (Restart=always), sin escribir antes
        self.assertTrue(seen["resting"] and all(seen["resting"]))
        self.assertTrue([x for x in out if "llegó después de que arrancara" in x])
        self.assertLess(seen["steps"], 12)

    def test_with_the_same_directories_it_writes_once_published(self):
        got, seen, out = self.run_watch(lambda steps: steps >= 3, [])
        self.assertEqual(got, 0)                              # por la prueba (código nuevo), no por los directorios
        self.assertTrue(all(seen["resting"][:3]))             # hasta que el gate los publica, en reposo
        self.assertFalse(any(seen["resting"][5:]))            # después, escribe
        self.assertFalse([x for x in out if "llegó después de que arrancara" in x])

    def test_its_lock_is_taken_once_it_may_write_and_nothing_waits_for_it(self):
        from arx.modules import dnsearly
        asked, waited = [], []

        def lock(ho):
            asked.append(config.disk_resting())
            if asked[-1]:
                ho.held, ho.why = False, "the disk is at rest"
                return False
            ho.lock_fd = os.open(os.devnull, os.O_RDONLY)
            return True
        with mock.patch.object(dnsearly.Handover, "lock_wait", lambda ho, budget=0: waited.append(1) or False), \
                mock.patch.object(dnsearly.Handover, "take", lambda ho: None):
            got, seen, out = self.run_watch(lambda steps: steps >= 3, [], lock=lock)
        self.assertEqual(got, 0)
        self.assertEqual(waited, [])
        self.assertEqual(asked, [True, False])                # al arrancar no se puede; en cuanto puede escribir, suyo
        self.assertFalse([x for x in out if "cerrojo" in x])

    def test_a_lock_someone_else_holds_is_told_once_and_tried_again(self):
        from arx.modules import dnsearly
        asked = []

        def lock(ho):
            asked.append(1)
            ho.held = True
            return False
        with mock.patch.object(dnsearly.Handover, "lock_wait", lambda ho, budget=0: False), \
                mock.patch.object(dnsearly.Handover, "take", lambda ho: None):
            got, seen, out = self.run_watch(lambda steps: True, [], lock=lock)
        self.assertEqual(got, 0)
        self.assertGreater(len(asked), 2)
        self.assertEqual(len([x for x in out if "cerrojo" in x]), 1)

    def test_started_while_its_directory_was_away_it_starts_again_when_it_is_back(self):
        n = {"stale": 0}

        def stale():
            n["stale"] += 1
            return ["/var/lib/arx"] if n["stale"] >= 2 else []   # el montaje volvió, y su vista es de antes
        got, seen, out = self.run_watch(lambda steps: True, [], away=lambda: ["/var/lib/arx"], stale=stale)
        self.assertEqual(got, 0)
        self.assertTrue(seen["resting"] and all(seen["resting"]))
        self.assertTrue([x for x in out if "llegó después de que arrancara" in x])
        self.assertLess(seen["steps"], 12)

    def test_a_directory_unmounted_while_it_runs_puts_the_disk_at_rest(self):
        n = {"away": 0}

        def away():
            n["away"] += 1
            return ["/var/lib/arx"] if n["away"] >= 2 else []
        got, seen, out = self.run_watch(lambda steps: True, [], steps_max=8, away=away)
        self.assertFalse(seen["resting"][0])
        self.assertTrue(seen["resting"][-1])

    def test_before_each_write_it_looks_at_its_directory(self):
        from arx.modules import dnsearly
        path = os.path.join(self.d, "dns_early.json")
        w = dnsearly.Watch(path=path, now=lambda: 1000.0)
        self.addCleanup(config.disk_rest, False)
        self.addCleanup(config._rest.update, held=None)
        with mock.patch.object(config, "places_differ", lambda: ["/var/lib/arx"]), \
                mock.patch.object(config, "places_away", lambda: ["/var/lib/arx"]):
            self.assertFalse(w.persist(force=True))          # desmontado (p. ej. en un apagado): nada en su lugar
        self.assertFalse(os.path.exists(path))
        self.assertTrue(config.disk_resting())
        config.disk_rest(False)
        with mock.patch.object(config, "places_differ", lambda: []):
            self.assertTrue(w.persist(force=True))
        self.assertTrue(os.path.exists(path))

    def test_without_a_gate_it_waits_a_while_and_takes_its_own(self):
        from arx.modules import dnsearly
        n = int(dnsearly.GATE_WAIT_S / dnsearly.PENDING_EVERY_S) + 6
        got, seen, out = self.run_watch(lambda steps: False, [], steps_max=n)
        self.assertTrue(all(seen["resting"][:n - 8]))
        self.assertFalse(seen["resting"][-1])


class TheStateDirectoryStillToBeMounted(t._Clean):
    """Antes de la red (arx-firewall), el montaje de red de /var/lib/arx aún no ha llegado: lo que hay en su lugar no es
    el estado de este arranque. La reposición no lo lee ni escribe en él (el guardián repone lo contenido al arrancar)."""

    def setUp(self):
        super().setUp()
        self.fstab = os.path.join(self.d, "fstab")
        self.info = os.path.join(self.d, "mountinfo")
        with open(self.fstab, "w") as f:
            f.write("# fstab\nUUID=1 / ext4 defaults 0 1\n/srv/arxlib.img /var/lib/arx ext4 loop,_netdev 0 0\n"
                    "/srv/data.img /data ext4 loop 0 0\n/srv/extra.img /var/lib/arx/x ext4 noauto 0 0\n"
                    "/swapfile none swap sw 0 0\n")
        self.mounted(["/", "/data"])
        for p in (mock.patch.object(selfprotect, "FSTAB", self.fstab),
                  mock.patch.object(selfprotect, "MOUNTINFO", self.info),
                  mock.patch.object(selfprotect, "_chase", os.path.normpath)):   # en la Mac /var es un enlace
            p.start()
            self.addCleanup(p.stop)

    def mounted(self, where):
        with open(self.info, "w") as f:
            for i, w in enumerate(where):
                f.write(f"{20 + i} 1 254:{i} / {w} rw - ext4 /dev/x rw\n")

    def test_the_mounts_still_to_come(self):
        self.assertEqual(selfprotect.mounts_to_come(["/var/lib/arx"]), ["/var/lib/arx"])
        self.assertEqual(selfprotect.mounts_to_come(["/var/log/arx"]), [])
        self.mounted(["/", "/data", "/var/lib/arx"])
        self.assertEqual(selfprotect.mounts_to_come(["/var/lib/arx"]), [])
        os.unlink(self.fstab)
        self.assertEqual(selfprotect.mounts_to_come(["/var/lib/arx"]), [])

    def test_the_restore_before_the_network_leaves_it_to_the_guard(self):
        from arx.modules import response
        from arx.modules.response import confinement
        recorded, restored = [], []
        from arx.modules import dnsearly, modguard
        with mock.patch.object(confinement._base, "_is_linux_root", lambda: True), \
                mock.patch.object(dnsearly, "ensure_rules", lambda: True), \
                mock.patch.object(modguard, "apply_signed", lambda cfg: None), \
                mock.patch.object(confinement.nft, "_nft_available", lambda: True), \
                mock.patch.object(confinement.nft, "_nft_setup", lambda: True), \
                mock.patch.object(confinement, "_nft_setup_confine", lambda: True), \
                mock.patch.object(config, "existing_state_dir", lambda: "/var/lib/arx"), \
                mock.patch.object(confinement.nft, "restore_kernel_blocks", lambda: restored.append(1) or {}), \
                mock.patch.object(confinement._base, "record", lambda e: recorded.append(e)):
            msg = response.boot_restore()
        self.assertIn("/var/lib/arx aún no está montado", msg)
        self.assertEqual((recorded, restored), ([], []))


class NothingStartsSysinitAgain(t._Clean):
    """Tras un apagado cancelado después de parar sysinit.target, arrancar cualquier servicio con las dependencias por
    defecto (también por D-Bus, como timedatectl con systemd-timedated) volvería a arrancar sysinit.target y
    local-fs.target. Lo que Arx hace en marcha no lo provoca."""

    def test_whether_sysinit_is_up(self):
        for got, want in (({"ActiveState": "active"}, True), ({"ActiveState": "inactive"}, False), ({}, None),
                          (None, None)):
            with mock.patch.object(sdbus, "show_many", lambda names, props, path=None, g=got:
                                   None if g is None else {names[0]: g}):
                self.assertIs(sdbus.sysinit_active(), want)

    def test_the_clock_check_does_not_start_timedated(self):
        from arx import obstime
        ran = []
        with mock.patch.object(sdbus, "sysinit_active", lambda path=None: False), \
                mock.patch.object(obstime.runcmd, "run", lambda argv, **kw: ran.append(argv)):
            self.assertIsNone(obstime._timedatectl())
        self.assertEqual(ran, [])

    def test_linger_goes_without_starting_logind(self):
        from arx.modules import intrusion
        d = os.path.join(self.d, "linger")
        os.makedirs(d)
        open(os.path.join(d, "intruso"), "w").close()
        ran = []
        with mock.patch.object(intrusion, "LINGER_DIR", d), \
                mock.patch.object(intrusion, "_CRON_SPOOLS", ()), mock.patch.object(intrusion, "_AT_SPOOLS", ()), \
                mock.patch.object(intrusion.pwd, "getpwnam", lambda u: mock.Mock(pw_uid=4242)), \
                mock.patch.object(sdbus, "sysinit_active", lambda path=None: False), \
                mock.patch.object(intrusion.runcmd, "run", lambda argv, **kw: ran.append(argv)):
            out = intrusion._drop_jobs("intruso")
        self.assertEqual(ran, [])
        self.assertFalse(os.path.exists(os.path.join(d, "intruso")))
        self.assertEqual(len(out), 1)

class NoMaintenanceScopeWhileTheDiskRests(t._Clean):
    """Mientras el disco reposa no se crea ningún scope de mantenimiento."""

    def test_it_waits_for_the_disk(self):
        from arx.modules import maintenance
        with mock.patch.object(maintenance.runcmd, "tool", lambda name: "/usr/bin/systemd-run"):
            config.disk_rest(True)
            with self.assertRaises(maintenance.MaintenanceUnavailable):
                maintenance._scope_launch(["dpkg-query", "-S", "/x"], "/", {})
            config.disk_rest(False)
            argv, scope = maintenance._scope_launch(["dpkg-query", "-S", "/x"], "/", {})
        self.assertIn("--scope", argv)


class EachNewConnectionChecksItsListener(t._Clean):
    check = t.WhoAnswers.check

    def test_with_the_identity_already_known(self):
        self.assertIsNone(self.check())
        self.assertIsNone(self.check())
        self.assertEqual(self.asked, [(5, 9)])                       # también en la segunda conexión
        with self.assertRaises(sdbus.Foreign):
            self.check(unique=False)                                 # la misma identidad, y otro con ese nombre
        self.assertEqual(sdbus.foreign()["why"], "listener")
        sdbus._bus["foreign"] = None
        with self.assertRaises(sdbus.Error) as ctx:
            self.check(unique=None)
        self.assertNotIsInstance(ctx.exception, sdbus.Foreign)


if __name__ == "__main__":
    unittest.main()
