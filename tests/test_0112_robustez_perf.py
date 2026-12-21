"""0.1.2 · robustez · coste por barrido: una pasada por /proc (04-M5), ventanas de autenticación (04-B4), conexiones
establecidas sin recorrer /proc/net/tcp (04-B5), la caché del barrido (04-B10) y `arx log verify` con lo rotado (04-M9).
Las medidas con números (2.000 procesos, 8.000 conexiones) están en DevelopDocs/coord/0.1.2-notas-robustez.md.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import proctable, recon, sensors, sweepcache  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = d
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        from arx.modules import logchain
        logchain._rot_backoff.update(fails=0, until=0.0)


@unittest.skipUnless(os.path.isdir("/proc/self"), "sin /proc")
class OneProcPass(Base):
    def test_m5_one_listing_and_one_readlink_per_pid_per_sweep(self):
        """Antes cada detector recorría /proc y leía /proc/<pid>/exe por su cuenta (2.000 procesos: ~215 ms de CPU por
        barrido; ahora ~150)."""
        calls = {"listdir": 0, "readlink": 0}
        real_ld, real_rl = os.listdir, os.readlink

        def ld(p):
            if str(p) == "/proc":
                calls["listdir"] += 1
            return real_ld(p)

        def rl(p, *a, **k):
            if str(p).startswith("/proc/") and str(p).endswith("/exe"):
                calls["readlink"] += 1
            return real_rl(p, *a, **k)
        sweepcache.begin_sweep()
        try:
            with mock.patch.object(os, "listdir", ld), mock.patch.object(os, "readlink", rl):
                n = len(proctable.pids())
                for _ in range(3):
                    proctable.pids()
                    for pid in proctable.pids():
                        proctable.exe_link(pid)
                recon._proc_pids()
        finally:
            sweepcache.end_sweep()
        self.assertEqual(calls["listdir"], 1)
        self.assertLessEqual(calls["readlink"], n)

    def test_m5_outside_the_sweep_nothing_is_kept(self):
        a = proctable.stat_fields(os.getpid())
        self.assertIsNotNone(a)
        self.assertIsNone(proctable._table())


class Windows(Base):
    def tearDown(self):
        sensors.defer_window_writes(False)
        sensors._windows.clear()

    def test_b4_in_the_service_windows_go_to_disk_at_most_every_minute(self):
        """Antes, bajo fuerza bruta, cada barrido reescribía (con fsync) las ventanas de autenticación."""
        sensors.defer_window_writes(True)
        writes = []
        real = config.write_json
        with mock.patch.object(config, "write_json", lambda p, d, **k: writes.append(str(p)) or real(p, d, **k)):
            for i in range(5):
                win = sensors._win_read("auth", {})
                win[f"203.0.113.{i}"] = {"t": time.time(), "fails": i}
                sensors._win_write("auth", win)
        self.assertEqual(len(writes), 1)
        self.assertEqual(len(sensors._win_read("auth", {})), 5)            # en memoria, completo
        sensors.flush_windows()
        self.assertEqual(len(json.loads(open(sensors._window_path("auth")).read())), 5)

    def test_b4_a_change_on_disk_by_someone_else_is_read(self):
        sensors.defer_window_writes(True)
        sensors._win_write("scan", {"a": 1}, force=True)
        time.sleep(0.01)
        config.write_json(sensors._window_path("scan"), {"b": 2})
        self.assertEqual(sensors._win_read("scan", {}), {"b": 2})

    def test_b4_outside_the_service_every_write_goes_to_disk(self):
        sensors._win_write("scan", {"a": 1})
        sensors._win_write("scan", {"a": 2})
        self.assertEqual(json.loads(open(sensors._window_path("scan")).read()), {"a": 2})


class Established(Base):
    def test_b5_the_kernel_counter_is_used(self):
        snmp = os.path.join(self.d, "snmp")
        with open(snmp, "w") as f:
            f.write("Ip: Forwarding DefaultTTL\nIp: 1 64\n"
                    "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets "
                    "CurrEstab InSegs\nTcp: 1 200 120000 -1 21 20 1 9 17 250\n")
        with mock.patch.object(recon, "SNMP_FILE", snmp):
            self.assertEqual(recon._curr_estab(), 17)
        with open(snmp, "w") as f:
            f.write("Ip: x\nIp: 1\n")
        with mock.patch.object(recon, "SNMP_FILE", snmp):
            self.assertIsNone(recon._curr_estab())                       # sin el contador: la lectura de antes


class SweepCacheAge(unittest.TestCase):
    def test_b10_a_slow_sweep_does_not_read_nft_and_ss_twice(self):
        """Con MAX_AGE_S = 20, un barrido de más de 20 s releía nft y ss a la mitad."""
        self.assertGreaterEqual(sweepcache.MAX_AGE_S, 120)
        made = []
        sweepcache.begin_sweep()
        try:
            t0 = time.monotonic()
            with mock.patch.object(sweepcache.time, "monotonic", side_effect=[t0, t0 + 25, t0 + 25]):
                sweepcache.memo(("x",), lambda: made.append(1) or "v")
                sweepcache.memo(("x",), lambda: made.append(1) or "v")
        finally:
            sweepcache.end_sweep()
        self.assertEqual(made, [1])


class LogVerifyHistory(Base):
    def test_m9_arx_log_verify_walks_the_set_aside_files(self):
        from arx.modules import logchain, response, witness_cli
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        with mock.patch.multiple(logchain, ROTATE_BYTES=1500, ROTATE_MIN_BYTES=600):
            for i in range(20):
                logchain.append(response._incidents_path(), {"kind": "incident", "detail": f"x{i}"},
                                now=1_780_000_000.0 + i)
        self.assertTrue(logchain.rotated_files(response._incidents_path()))
        args = mock.Mock(log_cmd="verify", anchor=None, file=None)
        out = []
        with mock.patch("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a)))):
            self.assertEqual(witness_cli.run_log(args), 0)
        self.assertTrue(any("ficheros" in line for line in out), out)


if __name__ == "__main__":
    unittest.main()
