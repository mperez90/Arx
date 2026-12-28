"""M5.1 · la capa lenta (el LLM) tiene su propio hilo: una consulta de 3 minutos no retrasa ningún barrido.

Antes, `SlowLayer.feed` llamaba al modelo en el hilo del barrido (tope de 180 s en `engine._http_post`): una consulta lenta
retrasaba el barrido siguiente hasta 3 minutos, y con eventos rompería el presupuesto de ≤ 5 s. Ahora el lote va a una cola
acotada que consume un hilo; los resultados (análisis y veredictos) vuelven al hilo principal por otra cola, donde se
aplican (`response` sigue en un solo hilo) y se avisa. `--once` sigue síncrono.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import re
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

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


def _pair(fp="a" * 40, sev="high", kind="listen_ports", new=True):
    return ({"sev": sev, "detail": f"detalle {fp[:4]}", "kind": kind, "fp_key": fp},
            {"new": new, "tier": 1, "status": "s", "fp": fp})


class Fixture(unittest.TestCase):
    CFG = {"llm_min_interval_s": 300}

    def setUp(self):
        _isolate(self)
        from arx.modules import guard
        self.g = guard
        self.main = threading.get_ident()
        self.release = threading.Event()   # el motor falso espera aquí (hasta 60 s: un modelo lento)
        self.asked, self.sent, self.applied, self.threads = [], [], [], []
        self.slow = False
        self.boom = False

        def assess(batch, base, cfg):
            self.asked.append([o["fp"] for _, o in batch])
            self.threads.append(threading.get_ident())
            if self.slow:
                self.release.wait(60)
            if self.boom:
                raise RuntimeError("el motor cayó")
            return f"análisis de {len(batch)}"

        def verdicts(batch, base, cfg):
            self.threads.append(threading.get_ident())
            return [{"id": o["fp"], "verdict": "legit", "confidence": 90, "reason": "x"}
                    for f, o in batch if f.get("kind") == "login_users"]

        def apply_verdicts(batch, verdicts, enforce, cfg):
            # lo entregado tras la respuesta del modelo (P0-4: ya sin veredictos de cuentas por este camino)
            self.applied.append((threading.get_ident(), [o["fp"] for _, o in batch]))
            self.verdicts_seen = getattr(self, "verdicts_seen", []) + list(verdicts)
            return [{"summary": f"informe {len(self.applied)}"}] if verdicts else []

        class Eng:
            def __init__(s, cfg):
                pass

            def providers_in_order(s):
                return ["anthropic"]
        g = guard
        from arx.ai import operator  # la mecánica de la capa lenta con el análisis de siempre: el operador, aparte
        for obj, name, value in ((operator, "judge", lambda *a, **k: None),
                                 (g, "_assess_with_engine", assess), (g, "_verdicts_with_engine", verdicts),
                                 (g.response, "apply_verdicts", apply_verdicts), (g.engine, "Engine", Eng),
                                 (g.notify, "channels", lambda cfg=None: ["telegram"]),
                                 (g.notify, "send", lambda text, cfg=None, **k: self.sent.append(text)),
                                 (g.notify, "in_quiet_hours", lambda cfg=None: False),
                                 (g.notify, "muted", lambda: False)):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.release.set)
        self.base = {"meta": {"samples": 5}, "sets": {}}

    def layer(self, cfg=None, threaded=True):
        layer = self.g.SlowLayer({**self.CFG, **(cfg or {})}, self.base, enforce=True, threaded=threaded)

        def stop():
            # El hilo del modelo termina AQUÍ, con los sustitutos de esta prueba aún puestos: si siguiera vivo, en la
            # prueba siguiente llamaría a su `_assess_with_engine` (se busca en el módulo al llamar) y le apuntaría
            # sus lotes (CI de 3.13, 47412928224: «asked» con los lotes 1 y 2 de otra prueba).
            layer._stop_worker()
            if layer._thread is not None:
                layer._thread.join(5)
        self.addCleanup(stop)
        self.addCleanup(self.release.set)   # antes que stop (LIFO): suelta al motor lento para que el hilo acabe
        return layer

    def pump(self, layer, until, timeout=5.0):
        """Los barridos siguientes: cada uno llama a `feed` sin nada nuevo hasta que se cumpla `until()`."""
        end = time.monotonic() + timeout
        out = []
        while time.monotonic() < end:
            got = layer.feed([], [])
            if got:
                out.append(got)
            if until():
                return out
            time.sleep(0.01)
        self.fail("no llegó lo esperado a tiempo")


class TheSweepIsNotDelayed(Fixture):

    def test_a_model_that_takes_a_minute_delays_the_sweep_less_than_a_second(self):
        self.slow = True
        layer = self.layer()
        f, o = _pair()
        t0 = time.monotonic()
        layer.feed([f], [o])
        for _ in range(20):          # y los barridos siguientes, mientras el modelo sigue
            layer.feed([], [])
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(self.sent, [])   # el aviso espera al análisis: lo mismo que antes, pero sin parar el barrido
        self.release.set()
        self.pump(layer, lambda: len(self.sent) == 1)
        self.assertIn("análisis de 1", self.sent[0])

    def test_the_model_runs_in_its_own_thread_and_never_in_the_sweeps(self):
        layer = self.layer()
        f, o = _pair()
        layer.feed([f], [o])
        self.pump(layer, lambda: len(self.sent) == 1)
        self.assertTrue(self.threads)
        self.assertNotIn(self.main, self.threads)
        self.assertTrue(layer._thread.daemon)

    def test_the_analysis_comes_back_through_feed_for_the_console(self):
        layer = self.layer()
        f, o = _pair()
        layer.feed([f], [o])
        got = self.pump(layer, lambda: len(self.sent) == 1)
        self.assertEqual(got, ["análisis de 1"])


class NothingIsLost(Fixture):

    def test_every_batch_comes_back_and_its_verdicts_are_applied_once_in_the_main_thread(self):
        layer = self.layer()
        fps = [f"{i:02d}" * 20 for i in range(6)]
        for fp in fps:
            f, o = _pair(fp, kind="login_users", sev="high")
            layer.feed([f], [o])        # un acceso desconocido: urgente, no espera ventana
        self.pump(layer, lambda: sorted(i for _, ids in self.applied for i in ids) == sorted(fps) and not layer.queue)
        ids = [i for _, ids in self.applied for i in ids]
        self.assertEqual(sorted(ids), sorted(fps))          # ni uno menos, ni uno de más
        self.assertEqual({tid for tid, _ in self.applied}, {self.main})
        self.assertEqual(sorted(i for ids in self.asked for i in ids), sorted(fps))

    def test_an_account_is_no_longer_judged_outside_the_operator(self):
        # P0-4 (0.1.0): el modelo ya no cierra una cuenta por el acceso solo, por un camino aparte; el aviso sale igual
        layer = self.layer()
        f, o = _pair("b" * 40, kind="login_users")
        layer.feed([f], [o])
        self.pump(layer, lambda: len(self.sent) == 1)
        self.assertEqual(getattr(self, "verdicts_seen", []), [])
        self.assertEqual(layer.reports, [])

    def test_an_engine_that_fails_still_delivers_the_alert_without_analysis(self):
        self.boom = True
        layer = self.layer()
        f, o = _pair()
        layer.feed([f], [o])
        self.pump(layer, lambda: len(self.sent) == 1)
        self.assertNotIn("análisis", self.sent[0])
        self.boom = False                 # y el hilo sigue vivo para el siguiente
        f2, o2 = _pair("c" * 40, kind="login_users")
        layer.feed([f2], [o2])
        self.pump(layer, lambda: len(self.sent) >= 2)

    def test_a_full_queue_keeps_the_overflow_for_the_next_sweep_and_loses_none(self):
        self.slow = True
        layer = self.layer()
        fps = [f"{i:02d}" * 20 for i in range(layer.MAX_PENDING + 5)]
        for n, fp in enumerate(fps):
            f, o = _pair(fp, kind="login_users")
            layer.feed([f], [o])
            if n == 0:
                # el hilo del modelo ya tiene el primero (y espera al motor lento). Si arrancaba tarde, cogía el primer lote
                # durante el último `feed` y lo que esperaba cabía de golpe en un solo lote: la cola, vacía (CI 3.14,
                # 47466070131). Nada se perdía; la prueba dependía del arranque del hilo.
                end = time.monotonic() + 5
                while not self.asked and time.monotonic() < end:
                    time.sleep(0.005)
        self.assertLessEqual(layer._jobs.qsize(), layer.MAX_PENDING)
        self.assertTrue(layer.queue)                         # lo que no cupo espera su turno, con su consulta al modelo
        self.release.set()
        self.pump(layer, lambda: sorted(i for _, ids in self.applied for i in ids) == sorted(fps) and not layer.queue)
        self.assertEqual(sorted(i for ids in self.asked for i in ids), sorted(fps))

    def test_when_even_the_waiting_list_is_full_the_oldest_alert_without_the_model(self):
        self.slow = True
        layer = self.layer()
        n = layer.MAX_PENDING + 1 + 6
        with mock.patch.object(layer, "MAX_QUEUED", 2):
            for i in range(n):
                f, o = _pair(f"{i:02d}" * 20, sev="crit")
                layer.feed([f], [o])
            self.assertLessEqual(len(layer.queue), 2)
            self.assertGreater(len(self.sent), 0)            # lo que ya no cabía salió, sin esperar al modelo
        self.release.set()
        self.pump(layer, lambda: not layer.queue and layer._jobs.qsize() == 0, timeout=8)
        alerted = " ".join(self.sent)
        for i in range(n):
            self.assertIn(f"detalle {i:02d}{i:02d}", alerted)   # todos acabaron en un aviso

    def test_what_is_waiting_for_the_window_is_not_dropped(self):
        layer = self.layer()
        f1, o1 = _pair("1" * 40)
        layer.feed([f1], [o1])
        self.pump(layer, lambda: len(self.sent) == 1)
        f2, o2 = _pair("2" * 40)
        layer.feed([f2], [o2])              # dentro de la ventana de 300 s: se acumula
        f3, o3 = _pair("3" * 40)
        layer.feed([f3], [o3])
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(len(layer.queue), 2)
        layer.last_llm = time.monotonic() - 1000   # termina la ventana
        self.pump(layer, lambda: len(self.sent) == 2)
        self.assertEqual(sorted(self.asked[1]), ["2" * 40, "3" * 40])   # un solo lote con los dos


class SameBudgetAndSameWindow(Fixture):

    def test_without_budget_there_is_no_thread_and_the_alert_is_immediate(self):
        layer = self.layer({"llm_daily_budget": 0})
        f, o = _pair()
        layer.feed([f], [o])
        self.assertEqual(self.asked, [])
        self.assertEqual(len(self.sent), 1)
        self.assertIsNone(layer._thread)

    def test_without_a_model_the_alert_is_immediate(self):
        class NoModel:
            def __init__(s, cfg):
                pass

            def providers_in_order(s):
                return []
        layer = self.layer()
        with mock.patch.object(self.g.engine, "Engine", NoModel):
            f, o = _pair()
            layer.feed([f], [o])
        self.assertEqual(len(self.sent), 1)
        self.assertIsNone(layer._thread)    # sin modelo no hay a quién esperar: ni hilo

    def test_a_second_batch_inside_the_window_waits_even_while_the_first_is_in_flight(self):
        self.slow = True
        layer = self.layer()
        f1, o1 = _pair("1" * 40)
        layer.feed([f1], [o1])
        f2, o2 = _pair("2" * 40)
        layer.feed([f2], [o2])
        end = time.monotonic() + 5
        while not self.asked and time.monotonic() < end:     # el hilo del primero, cuando le toque
            time.sleep(0.01)
        time.sleep(0.05)
        self.assertEqual(len(self.asked), 1)         # el segundo no sale mientras la ventana lo diga
        self.assertEqual([o["fp"] for _, o in layer.queue], ["2" * 40])

    def test_the_window_counts_from_when_the_model_answered(self):
        self.slow = True
        layer = self.layer()
        f1, o1 = _pair("1" * 40)
        layer.feed([f1], [o1])
        started = layer.last_llm
        time.sleep(0.05)
        self.release.set()
        self.pump(layer, lambda: len(self.sent) == 1)
        self.assertGreater(layer.last_llm, started)

    def test_an_urgent_finding_does_not_wait_for_the_window_nor_for_the_one_in_flight(self):
        self.slow = True
        layer = self.layer()
        f1, o1 = _pair("1" * 40)
        layer.feed([f1], [o1])
        f2, o2 = _pair("2" * 40, sev="crit")
        layer.feed([f2], [o2])
        self.assertEqual(layer.queue, [])                             # el urgente no se queda en la ventana
        deadline = time.monotonic() + 1.0                             # el primero puede estar camino del modelo
        while layer._jobs.qsize() + len(self.asked) < 2 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(layer._jobs.qsize() + len(self.asked), 2)   # en el hilo o en su cola, ya

    def test_the_spend_of_the_budget_is_made_by_the_model_call_as_before(self):
        spent = []
        with mock.patch.object(self.g, "_spend_budget", lambda: spent.append(1)), \
                mock.patch.object(self.g, "_assess_with_engine",
                                  lambda b, base, cfg: (self.g._spend_budget(), "a")[1]):
            layer = self.layer()
            f, o = _pair()
            layer.feed([f], [o])
            self.pump(layer, lambda: len(self.sent) == 1)
        self.assertEqual(spent, [1])

    def test_the_budget_is_checked_before_the_batch_goes_to_the_thread(self):
        layer = self.layer({"llm_daily_budget": 1})
        with mock.patch.object(self.g, "_budget_left", lambda cfg: 0):
            f, o = _pair()
            layer.feed([f], [o])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.asked, [])


class OnceStaysSynchronous(Fixture):

    def test_the_default_is_the_old_synchronous_behaviour(self):
        layer = self.g.SlowLayer(self.CFG, self.base, enforce=False)
        self.assertFalse(layer.threaded)
        f, o = _pair()
        out = layer.feed([f], [o])
        self.assertEqual(out, "análisis de 1")    # en esta misma llamada
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(set(self.threads), {self.main})
        self.assertIsNone(layer._thread)

    def test_the_once_run_builds_a_synchronous_layer(self):
        src = open(os.path.join(os.path.dirname(__file__), "..", "src", "arx", "modules", "guard.py"),
                   encoding="utf-8").read()
        self.assertIsNotNone(re.search(r"SlowLayer\(cfg, base, enforce, threaded=not once\)", src))

    def test_flush_drains_a_synchronous_layer_as_before(self):
        layer = self.g.SlowLayer(self.CFG, self.base, enforce=False)
        f, o = _pair()
        layer.feed([f], [o])
        layer.feed([f], [o])
        layer.feed([f], [o])
        layer.feed([], [], flush=True)
        self.assertEqual([len(a) for a in self.asked], [1, 2])


class TheThreadItself(Fixture):

    def test_a_dead_worker_is_started_again(self):
        layer = self.layer()
        f, o = _pair("1" * 40)
        layer.feed([f], [o])
        self.pump(layer, lambda: len(self.sent) == 1)
        old = layer._thread
        layer._stop_worker()            # lo mata (la señal de cierre)
        old.join(2)
        self.assertFalse(old.is_alive())
        layer.last_llm = time.monotonic() - 1000
        f2, o2 = _pair("2" * 40)
        layer.feed([f2], [o2])
        self.pump(layer, lambda: len(self.sent) == 2)
        self.assertIsNot(layer._thread, old)

    def test_the_quiet_hours_digest_is_still_flushed_every_sweep(self):
        layer = self.layer()
        with mock.patch.object(layer, "_flush_deferred") as flush:
            for _ in range(3):
                layer.feed([], [])
        self.assertEqual(flush.call_count, 3)

    def test_nothing_new_nothing_started(self):
        layer = self.layer()
        for _ in range(50):
            layer.feed([_pair(new=False)[0]], [_pair(new=False)[1]])
        self.assertIsNone(layer._thread)
        self.assertEqual((self.asked, self.sent), ([], []))

    def test_known_logins_never_reach_the_model(self):
        layer = self.layer()
        f, o = _pair(kind="login_known")
        layer.feed([f], [o])
        self.assertEqual((self.asked, self.sent, layer.queue), ([], [], []))


if __name__ == "__main__":
    unittest.main()
