"""0.1.2 · límites · L4-2: la reserva del tope del modelo es atómica ENTRE PROCESOS.

La de la segunda vuelta era un contador en memoria: el guardián y la CLI no se veían las consultas en vuelo (pasaba una
de más) y una consulta cuyo proceso moría antes de apuntarla no se contaba nunca. Estas pruebas usan procesos de verdad
(un hijo que reserva y se queda en el aire, o que muere a medias), no hilos ni simulaciones de la reserva.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

from arx import config, engine  # noqa: E402
from arx.ai import usage  # noqa: E402

CHILD = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
from arx.ai import usage
cfg = json.loads(sys.argv[2])
st = usage.reserve(cfg, "critical", est_tokens=int(sys.argv[3]), est_usd=None)
print(json.dumps(bool(st["allowed"])), flush=True)
cmd = sys.stdin.readline().strip()
if cmd == "die":
    os._exit(0)      # muere sin apuntar ni soltar: el núcleo suelta su flock
if cmd == "record":
    usage.record("anthropic", "m", 100, 50, role="critical")
usage.release()
print("done", flush=True)
"""


class _State(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        usage._mem.update(day=None, calls=0, tokens=0, usd=0.0, inflight=0)
        usage._local.res = None
        self.children = []
        self.addCleanup(self._reap)

    def _reap(self):
        for c in self.children:
            if c.poll() is None:
                c.kill()
            c.wait(10)
            for f in (c.stdin, c.stdout):
                if f:
                    f.close()

    def child(self, cfg: dict, est_tokens: int = 0) -> subprocess.Popen:
        """Un proceso aparte (como la CLI) que reserva y se queda en el aire hasta que se le diga qué hacer."""
        c = subprocess.Popen([sys.executable, "-c", CHILD, SRC, json.dumps(cfg), str(est_tokens)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=dict(os.environ))
        self.children.append(c)
        allowed = json.loads(c.stdout.readline())
        return c, allowed

    def tell(self, c, cmd: str):
        c.stdin.write(cmd + "\n")
        c.stdin.flush()
        c.wait(30)


class CrossProcessReservation(_State):
    CFG = {"ai": {"daily_calls": 3, "daily_tokens": 10_000_000, "daily_usd": 1000.0}}

    def test_a_query_in_flight_in_another_process_counts(self):
        for _ in range(2):
            usage.record("anthropic", "m", 10, 10, role="critical")
        c, allowed = self.child(self.CFG)
        self.assertTrue(allowed)
        st = usage.reserve(self.CFG, "critical")
        self.assertFalse(st["allowed"], "2 apuntadas + 1 en vuelo en otro proceso = el tope de 3")
        self.assertEqual(st["dim"], "calls")
        self.tell(c, "release")
        st = usage.reserve(self.CFG, "critical")
        self.assertTrue(st["allowed"], "al soltarla sin respuesta, no cuenta (una caída del proveedor no gasta)")
        usage.release()

    def test_a_process_that_dies_mid_query_is_counted_not_lost(self):
        c, allowed = self.child(self.CFG, est_tokens=5000)
        self.assertTrue(allowed)
        self.tell(c, "die")
        used = usage.used_today()
        self.assertEqual(used["calls"], 0, "aún nadie la ha contado: la cuenta la hace la siguiente reserva")
        st = usage.reserve(self.CFG, "critical")
        self.assertTrue(st["allowed"])
        usage.release()
        d = usage.day()
        self.assertEqual(d["calls"], 1, "la del proceso muerto, contada una vez")
        self.assertEqual(d["in"], 5000, "con lo más que podía costar")
        self.assertEqual(d.get("unrecorded"), 1)
        self.assertFalse(d["priced"], "sin precio estimado, el dinero de hoy es un mínimo")
        usage.reserve(self.CFG, "critical")
        usage.release()
        self.assertEqual(usage.day()["calls"], 1, "nunca dos veces")

    def test_in_flight_tokens_count_for_the_other_process(self):
        cfg = {"ai": {"daily_calls": 1000, "daily_tokens": 100_000, "daily_usd": 1000.0}}
        usage.record("anthropic", "m", 50_000, 0, role="critical")
        c, allowed = self.child(cfg, est_tokens=60_000)
        self.assertTrue(allowed)
        st = usage.reserve(cfg, "critical")
        self.assertFalse(st["allowed"], "50 000 apuntados + 60 000 en vuelo pasan de 100 000")
        self.assertEqual(st["dim"], "tokens")
        self.tell(c, "record")
        self.assertEqual(usage.day()["calls"], 2)
        self.assertEqual(config.read_json(usage._path(), {}).get("inflight"), [], "lo real sustituyó a lo reservado")

    def test_a_reservation_that_cannot_be_written_does_not_go_out(self):
        def full(*_a, **_k):
            raise OSError(errno.ENOSPC, "No space left on device")
        posted = []
        eng = engine.Engine({"providers": {"anthropic": "m"}, **self.CFG},
                            post=lambda *a, **k: posted.append(1) or {"content": [{"type": "text", "text": "x"}]})
        with mock.patch.object(config, "write_json_or_run", full):
            st = usage.reserve(self.CFG, "critical")
            self.assertFalse(st["allowed"])
            self.assertEqual(st["dim"], "unaccounted")
            self.assertIn("disco lleno", usage.hard_text(st))
            with self.assertRaises(engine.BudgetExhausted):
                eng._post_counted("anthropic", "m", "https://x", {}, {"max_tokens": 10})
        self.assertEqual(posted, [], "nada salió hacia el proveedor")
        self.assertEqual(os.listdir(os.environ["ARX_STATE_DIR"]).count("ai_budget_notice.json"), 0,
                         "lo pasajero no se registra como «tope agotado»")

    def test_record_and_reserve_from_many_threads_never_deadlock(self):
        cfg = {"ai": {"daily_calls": 100_000}}
        errors = []

        def work():
            try:
                for _ in range(20):
                    if usage.reserve(cfg, "critical")["allowed"]:
                        usage.record("anthropic", "m", 1, 1, role="critical")
                    usage.release()
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        threads = [threading.Thread(target=work) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertFalse(any(t.is_alive() for t in threads), "sin bloqueo mutuo entre el cerrojo y el de la cuenta")
        self.assertEqual(errors, [])
        self.assertEqual(usage.day()["calls"], 120)
        self.assertEqual(config.read_json(usage._path(), {}).get("inflight"), [])

    def test_the_engine_reserves_what_the_request_can_cost(self):
        seen = {}
        real = usage.reserve

        def spy(cfg, role=None, now=None, est_tokens=0, est_usd=0.0, model=None):
            seen.update(tokens=est_tokens, model=model)
            return real(cfg, role, now, est_tokens, est_usd, model)
        eng = engine.Engine({"providers": {"anthropic": "m"}, **self.CFG}, max_tokens=4000,
                            post=lambda *a, **k: {"content": [{"type": "text", "text": "x"}],
                                                  "usage": {"input_tokens": 3, "output_tokens": 2}})
        with mock.patch.object(usage, "reserve", spy):
            eng._post_counted("anthropic", "m", "https://x", {}, {"max_tokens": 4000, "messages": [{"c": "a" * 3000}]})
        self.assertGreaterEqual(seen["tokens"], 4000 + 1000)
        self.assertEqual(seen["model"], "m")
        self.assertEqual(usage.day()["in"], 3, "lo apuntado es lo real")


class SentButUnanswered(_State):
    """Revisión L4 (M6): lo que salió hacia el proveedor y no contestó pudo cobrarse: cuenta. Lo que no llegó a salir,
    no. Y (B6) las ranuras viven en el directorio de ejecución (tmpfs), no en el estado."""
    CFG = {"ai": {"daily_calls": 10, "daily_tokens": 10_000_000, "daily_usd": 1000.0}}

    def call(self, exc):
        def post(*_a, **_k):
            raise exc
        eng = engine.Engine({"providers": {"anthropic": "m"}, **self.CFG}, max_tokens=500, post=post)
        with self.assertRaises(type(exc)):
            eng._post_counted("anthropic", "m", "https://x", {}, {"max_tokens": 500, "messages": [{"c": "hola"}]})
        self.assertEqual(config.read_json(usage._path(), {}).get("inflight"), [])
        return usage.day()

    def test_what_left_and_got_no_answer_counts(self):
        import http.client
        import urllib.error
        for n, exc in enumerate((TimeoutError("timed out"), ConnectionResetError(), http.client.RemoteDisconnected(),
                                 urllib.error.HTTPError("https://x", 502, "Bad Gateway", {}, None)), 1):
            d = self.call(exc)
            self.assertEqual(d["calls"], n, exc)
            self.assertEqual(d.get("unanswered"), n)
            self.assertGreaterEqual(d["in"], 500 * n, "con lo más que podía costar")

    def test_what_never_left_does_not_count(self):
        import socket
        import urllib.error
        for exc in (urllib.error.URLError(ConnectionRefusedError()), urllib.error.URLError(socket.gaierror()),
                    urllib.error.HTTPError("https://x", 429, "Too Many Requests", {}, None),
                    urllib.error.HTTPError("https://x", 401, "Unauthorized", {}, None)):
            d = self.call(exc)
            self.assertEqual(d.get("calls", 0), 0, exc)

    def test_slots_live_in_the_runtime_directory(self):
        st = usage.reserve(self.CFG, "critical", est_tokens=10)
        self.assertTrue(st["allowed"])
        try:
            entry = config.read_json(usage._path(), {})["inflight"][0]
            self.assertEqual(entry["where"], str(config.run_dir()))
            self.assertTrue(os.path.exists(os.path.join(entry["where"], f".ai_slot.{entry['slot']}.lock")))
            self.assertFalse(any(n.startswith(".ai_slot") for n in os.listdir(os.environ["ARX_STATE_DIR"])))
        finally:
            usage.release()


if __name__ == "__main__":
    unittest.main()
