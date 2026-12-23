"""0.1.2 · la parada del gate con la autoprotección.

  · arx-gate.service lleva su drop-in con RefuseManualStop, como arx.service y arx-dnsearly.service;
  · el SIGTERM del gate lo decide su política (GateStopPolicy): un apagado, una transacción del paquete de Arx que el
    guardián comprobó al irse, o la ventana de una cuenta; sin la autoprotección al arrancar, se va siempre;
  · el gate dice en cada vuelta que sigue vivo: colgado, systemd puede con él (su WatchdogSec lo reinicia);
  · los topes de los cgroups que systemd vuelve a aplicar, con su propio papel (ROLE_LIMITS);
  · la actualización: el gate se para después del guardián y vuelve a arrancar con el código nuevo; needrestart no toca
    las unidades de Arx."""
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class _Env(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "c")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))
        os.makedirs(os.path.join(self.d, "c"))


class TheGatesDropIn(unittest.TestCase):
    def test_it_refuses_a_manual_stop_like_the_others(self):
        self.assertIn(selfprotect.DROPIN_GATE, selfprotect.dropins())
        self.assertIn("RefuseManualStop=yes", selfprotect.DROPIN_GATE_TEXT)
        self.assertTrue(selfprotect.DROPIN_GATE.startswith("/etc/systemd/system/arx-gate.service.d/"))

    def test_wanted_when_the_gate_is_installed(self):
        from arx.modules import dnsearly, gate
        unit = os.path.join(tempfile.mkdtemp(), "arx-gate.service")
        self.addCleanup(shutil.rmtree, os.path.dirname(unit), True)
        with mock.patch.object(dnsearly, "installed", lambda: False), mock.patch.object(gate, "UNIT_PATH", unit):
            self.assertNotIn(selfprotect.DROPIN_GATE, selfprotect._dropins_wanted())
            open(unit, "w").close()
            self.assertIn(selfprotect.DROPIN_GATE, selfprotect._dropins_wanted())

    def test_it_is_arxs_own(self):
        shown = {"DropInPaths": selfprotect.DROPIN_GATE}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: shown):
            self.assertEqual(selfprotect.unit_foreign("arx-gate.service"), ([], []))
        shown = {"DropInPaths": "/etc/systemd/system/arx-gate.service.d/99-otro.conf"}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: shown):
            self.assertEqual(selfprotect.unit_foreign("arx-gate.service")[0],
                             ["/etc/systemd/system/arx-gate.service.d/99-otro.conf"])


def _keeper(**kw):
    base = {"package_stop_until": 0.0, "unlocked_until": 0.0, "_still_stuck": lambda: False}
    base.update(kw)
    return SimpleNamespace(**base)


class TheGatesStopPolicy(_Env):
    """GateStopPolicy.decide: por qué se puede ir el gate («off», «shutdown», «package», «unlocked»)."""

    on = {"protect": {"enabled": True}}

    def decide(self, keeper, cfg=None, down=False, pkg=False):
        pol = selfprotect.GateStopPolicy(keeper, self.on if cfg is None else cfg)
        with mock.patch.object(selfprotect, "shutting_down", lambda run=None: down), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": pkg):
            return pol.decide()

    def test_without_self_protection_it_leaves(self):
        self.assertEqual(self.decide(_keeper(), cfg={}), "off")

    def test_a_shutdown(self):
        self.assertEqual(self.decide(_keeper(), down=True), "shutdown")

    def test_an_arx_package_the_guard_checked(self):
        k = _keeper(package_stop_until=time.monotonic() + 60)
        self.assertEqual(self.decide(k, pkg=True), "package")

    def test_the_window(self):
        self.assertEqual(self.decide(_keeper(unlocked_until=time.time() + 60)), "unlocked")

    def test_it_leaves_through_the_gates_orderly_stop(self):
        left = []
        pol = selfprotect.GateStopPolicy(_keeper(), {}, on_leave=left.append)
        pol.leave("off")
        pol.leave("off")
        self.assertEqual((left, pol.left), (["off"], "off"))


class TheGuardTellsTheGate(_Env):
    """El guardián que se va por una transacción del paquete de Arx se lo dice al gate (package_stop), que solo lo
    acepta del guardián."""

    def test_the_guard_says_it_when_it_leaves_for_the_package(self):
        asked = []
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
        with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: asked.append(req) or {"ok": True}), \
                mock.patch.object(selfprotect, "exit_now", lambda *a, **k: None), \
                mock.patch.object(selfprotect, "guardian_leave_secrets", lambda: None):
            pol.leave("package")
        self.assertEqual(asked, [{"op": "package_stop"}])

    def handle(self, keeper, req, peer):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall((json.dumps(req) + "\n").encode())
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: peer):
            keeper._handle(b)
        return json.loads(a.recv(4096).decode() or "{}")

    def test_the_gate_takes_it_only_from_the_guard(self):
        k = selfprotect.Keeper({"auth_word": config.hash_word("w")})
        with mock.patch.object(selfprotect, "is_service", lambda pid: pid == 500):
            self.handle(k, {"op": "package_stop"}, 777)
            self.assertEqual(k.package_stop_until, 0.0)
            self.assertTrue(self.handle(k, {"op": "package_stop"}, 500).get("ok"))
        self.assertGreater(k.package_stop_until, time.monotonic() + selfprotect.PACKAGE_STOP_S - 5)


class TheGateSaysItIsAlive(unittest.TestCase):
    def test_the_deadline_goes_to_the_kernel_state(self):
        sg = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg.state_fd, sg.unlock_until_ns, sg.pid1_ok, sg.gate_stale_ns = 7, 0, False, 0
        wrote = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: wrote.append((fd, k, v))):
            sg.gate_alive(1_000)
        self.assertEqual(wrote, [(7, struct.pack("<I", 0), struct.pack("<QQQ", 0, 0, 1_000 + bpflsm.GATE_STALE_NS))])
        self.assertEqual(bpflsm.STATE_VALUE, 24)
        self.assertLess(bpflsm.GATE_STALE_NS, 10 * 10**9)        # antes de que venza el WatchdogSec=10s del gate

    def test_the_keeper_says_it_each_round(self):
        calls = []
        k = SimpleNamespace(sg=SimpleNamespace(gate_alive=lambda: calls.append(1)))
        selfprotect.Keeper.alive(k)
        self.assertEqual(calls, [1])
        selfprotect.Keeper.alive(SimpleNamespace(sg=None))


class TheLimitsSystemdReapplies(unittest.TestCase):
    def test_they_have_their_own_role(self):
        self.assertNotIn(bpflsm.ROLE_LIMITS, (bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE, bpflsm.ROLE_WATCH, bpflsm.ROLE_CHILD))
        tail = bpflsm._self_tail(3, 4, 5, pid1_rules=True)
        self.assertIn(("jeq_imm", 4, bpflsm.ROLE_LIMITS, "allow"), tail)


class TheRefusedStopIsSaid(unittest.TestCase):
    def test_once_an_hour(self):
        at = 1_800_000_000.0
        f = selfprotect.findings([{"at": at, "action": "self_gate_stop_refused"},
                                  {"at": at + 10, "action": "self_gate_stop_refused"}])
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("high", "self_tamper")] * 2)
        self.assertEqual(len({x["fp_key"] for x in f}), 1)
        self.assertIn("gate de Arx", f[0]["detail"])


class ProtectOn(_Env):
    def run_on(self, cfg):
        config.write_json(config.config_path(), cfg)
        ran = []
        with mock.patch.object(selfprotect.runcmd, "run", lambda argv, **kw: ran.append(argv) or
                               mock.Mock(returncode=0, stdout="")), \
                mock.patch.object(selfprotect, "write_dropin", lambda: True), mock.patch("sys.stdout"):
            selfprotect.run(SimpleNamespace(protect_cmd="on", minutes=5))
        return ran

    def test_turning_it_on_restarts_them_before_the_drop_in(self):
        ran = self.run_on({})
        self.assertIn(["systemctl", "try-restart", "arx-gate.service"], ran)

    def test_already_on_nothing_is_restarted(self):
        self.assertEqual(self.run_on({"protect": {"enabled": True}}), [])


class ThePackage(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, "packaging", name), encoding="utf-8") as f:
            return f.read()

    def test_the_gate_stops_after_the_guard_and_with_its_drop_in_lifted(self):
        for name in ("build-deb.sh", "build-rpm.sh"):
            s = self.read(name)
            i_guard = s.index("guard_left=1")
            i_dropin = s.index("GD=/etc/systemd/system/arx-gate.service.d/50-arx-protect.conf")
            i_stop = s.index("systemctl stop arx-gate.service", i_dropin)
            self.assertLess(i_guard, i_dropin, name)
            self.assertLess(i_dropin, i_stop, name)
            self.assertIn("open the window first:  sudo arx protect unlock", s[i_dropin:i_stop])
            self.assertIn("arx-gate.service.d/50-arx-protect.conf", s[s.index("arx-gate.service /etc/systemd"):])

    def test_needrestart_leaves_arxs_units_alone(self):
        s = self.read("build-deb.sh")
        self.assertIn("etc/needrestart/conf.d/50-arx.conf", s)
        self.assertIn("$nrconf{override_rc}->{qr(^arx(-[a-z]+)?\\.service$)} = 0;", s)


if __name__ == "__main__":
    unittest.main()
