"""0.1.2 · pista «estado» · 03-H8: write-ahead. La intención de cada acción se escribe ANTES de tocar el kernel (nft,
SIGSTOP, systemctl, usermod…) y el registro aplicado la sustituye después; sin dónde escribir (disco lleno y /run
tampoco) solo se hace lo que el kernel deshace solo, y con plazo corto; al arrancar se reconcilia lo que quedó como
intención de un proceso que murió.

Lo único simulado es la frontera con el kernel (subprocess.run de nft/systemctl, las señales) y el disco lleno
(tests/_fulldisk.py, de robustez): el código de Arx corre tal cual.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _fulldisk import FullDisk  # noqa: E402

from arx import config  # noqa: E402
from arx.modules import response  # noqa: E402

DEAD_PID = 4_194_000 + 777   # por encima de pid_max por defecto (4194304 en 64 bits): nunca un proceso vivo


def brute(ip, fails=8):
    return {"sev": "high", "kind": "auth_bruteforce", "target": {"ip": ip, "user": "root"},
            "detail": f"{fails} fallos desde {ip}", "fp_key": f"auth_bruteforce|{fails} fallos desde {ip}"}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state"), ("ARX_RUN_DIR", "run")):
            old = os.environ.get(k)
            os.environ[k] = str(self.d / sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        os.makedirs(os.environ["ARX_STATE_DIR"])
        config._overlay.clear()
        config._unwritable_paths.clear()
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        self.addCleanup(config._overlay.clear)
        config.degrade_when_unwritable(False)
        self.addCleanup(config.degrade_when_unwritable, False)
        self.calls, self.seen, self.present = [], [], set()
        test = self

        class R:
            def __init__(self, rc=0):
                self.returncode, self.stderr, self.stdout = rc, "", ""

        def fake_run(argv, **kw):
            argv = list(argv)
            test.calls.append(argv)
            if argv[:3] == ["nft", "get", "element"]:
                return R(0 if argv[-1] in test.present else 1)
            if argv[:1] in (["nft"], ["systemctl"], ["usermod"], ["ufw"]):
                test.seen.append((" ".join(argv[:3]), test.disk_intents()))
            return R(test.rc)
        self.rc = 0
        self.patch(response.subprocess, "run", fake_run)
        self.patch(response, "_is_linux_root", lambda: True)
        self.patch(response, "_nft_available", lambda: True)
        self.patch(response, "_nft_setup", lambda: True)
        self.patch(response, "_never_block_ips", lambda: set())

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def disk_intents(self):
        """Las intenciones que hay EN DISCO (o en /run) en este instante: lo que sobreviviría a un SIGKILL."""
        try:
            with open(response._blocks_path()) as fh:
                blocks = json.load(fh)
        except (OSError, ValueError):
            blocks = []
        run = config._run_file(str(response._blocks_path()))
        if run is not None and run.exists():
            blocks += json.loads(run.read_bytes().split(b"\n", 1)[1])
        return [b["revert"] for b in blocks if b.get("intent")]

    def precreate_locks(self):
        for name in ("state", "own-writes", "logchain"):   # en un servidor ya existen antes de llenarse el disco
            with config.locked(name):
                pass


class IntentBeforeAction(Base):
    def test_an_ip_block_is_written_down_before_nft_and_replaced_after(self):
        status, revert = response._execute_tier1(brute("198.51.100.20"), {}, ttl_min=60)
        self.assertEqual(revert, {"tool": "nft_ip", "ip": "198.51.100.20"}, status)
        adds = [s for s in self.seen if s[0] == "nft add element"]
        self.assertTrue(adds)
        self.assertIn({"tool": "nft_ip", "ip": "198.51.100.20"}, adds[0][1])   # en disco antes del nft add
        blocks = response._load_blocks()
        self.assertEqual(len(blocks), 1)
        self.assertNotIn("intent", blocks[0])
        self.assertIsNotNone(blocks[0]["expires_at"])

    def test_an_indefinite_c2_cut_is_written_down_first_and_keeps_its_decision(self):
        done = response.cut_c2("185.199.100.66", 4444, "backup", ttl_min=None)
        self.assertIn("sin plazo", done)
        adds = [s for s in self.seen if s[0] == "nft add element"]
        self.assertIn({"tool": "nft_c2", "ip": "185.199.100.66", "port": 4444}, adds[0][1])
        b = response._load_blocks()[0]
        self.assertEqual((b["decision"], b["group"], b["expires_at"]), ("pending", "intrusion:backup", None))
        self.assertIn(f"timeout {response.LONG_NATIVE_MIN}m", " ".join(self.calls[-1]))

    def test_a_cpu_limit_is_written_down_before_systemctl(self):
        self.patch(response, "_UNIT_NAME_RE", response._UNIT_NAME_RE)
        from arx.modules import pressure
        self.patch(pressure, "unit_of", lambda cg: cg)
        self.patch(pressure, "throttleable", lambda cg: True)
        status, revert = response._throttle("user.slice/user-1001.slice", {"kind": "sensor_loss", "detail": "x"})
        self.assertEqual(revert["tool"], "cpuquota", status)
        sysd = [s for s in self.seen if s[0].startswith("systemctl")]
        self.assertEqual(sysd[0][1][0]["tool"], "cpuquota")
        self.assertFalse([b for b in response._load_blocks() if b.get("intent")])

    def test_a_suspension_is_written_down_before_the_signal(self):
        at_signal = []

        def sig(pid, s, **ident):
            at_signal.append(self.disk_intents())
            return True
        self.patch(response, "_signal", sig)
        self.patch(response, "_hold", lambda f, rv: "")
        self.patch(response, "_prepare_hold", lambda f: None)
        self.patch(response, "quarantine_file", lambda *a, **k: None)
        f = {"kind": "fileless_exec", "sev": "high", "detail": "memfd", "target": {"exe": "/memfd:x (deleted)",
                                                                                    "pids": [4242], "births": {"4242": 7}}}
        status, revert = response._contain_fileless(f["target"], f)
        self.assertEqual(revert["pids"], [4242], status)
        self.assertEqual(at_signal[0][0]["tool"], "sigstop")
        self.assertEqual(at_signal[0][0]["pids"], [4242])
        self.assertFalse([b for b in response._load_blocks() if b.get("intent")])

    def test_a_failed_action_leaves_neither_intent_nor_record(self):
        self.rc = 1
        status, revert = response._execute_tier1(brute("198.51.100.21"), {}, ttl_min=60)
        self.assertIsNone(revert, status)
        self.assertEqual(response._load_blocks(), [])

    def test_if_something_breaks_after_acting_the_intent_stays(self):
        """Pudo hacerse: la intención se queda para reconcile_intents (antes: ni registro ni nada)."""
        self.patch(response, "_prepare_hold", lambda f: None)
        self.patch(response, "quarantine_file", lambda *a, **k: None)
        self.patch(response, "_signal", lambda pid, s, **k: True)

        def boom(f, rv):
            raise RuntimeError("se cayó después del SIGSTOP")
        self.patch(response, "_hold", boom)
        f = {"kind": "fileless_exec", "sev": "high", "detail": "memfd",
             "target": {"exe": "/memfd:x (deleted)", "pids": [4243], "births": {"4243": 7}}}
        with self.assertRaises(RuntimeError):
            response._contain_fileless(f["target"], f)
        self.assertEqual([b["revert"]["pids"] for b in response._load_blocks() if b.get("intent")], [[4243]])


class NowhereToWrite(Base):
    """Disco lleno y /run que no admite nada: solo lo que el kernel deshace solo, con plazo corto."""

    def setUp(self):
        super().setUp()
        self.precreate_locks()
        (self.d / "run").write_text("no es un directorio")   # /run/arx no admite nada
        config.degrade_when_unwritable(True)

    def test_no_element_without_a_time_limit(self):
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            done = response.cut_c2("185.199.100.67", 4444, "backup", ttl_min=None)
            blocks = response._load_blocks()   # lo que quedó, en la capa en memoria
        add = " ".join(self.calls[-1])
        self.assertIn(f"timeout {response.DEFAULT_TTL_MIN + response.NATIVE_MARGIN_MIN}m", add)
        self.assertNotIn(f"timeout {response.LONG_NATIVE_MIN}m", add)
        self.assertIn("caduca solo", done)
        self.assertEqual(len(blocks), 1)
        self.assertIsNotNone(blocks[0]["expires_at"])
        self.assertNotIn("decision", blocks[0])

    def test_a_suspension_is_not_done_without_a_record(self):
        sent = []
        self.patch(response, "_signal", lambda pid, s, **k: sent.append(pid) or True)
        self.patch(response, "quarantine_file", lambda *a, **k: None)
        f = {"kind": "fileless_exec", "sev": "high", "detail": "memfd",
             "target": {"exe": "/memfd:x (deleted)", "pids": [4244], "births": {"4244": 7}}}
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            status, revert = response._contain_fileless(f["target"], f)
        self.assertIsNone(revert)
        self.assertEqual(sent, [])
        self.assertIn("no actúa sin registro", status)

    def test_a_ufw_rule_is_not_added_without_a_record(self):
        self.patch(response, "_nft_available", lambda: False)
        self.patch(response, "_ufw_active", lambda: True)
        self.patch(response.shutil, "which", lambda c: f"/usr/sbin/{c}")
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            status, revert = response._execute_tier1(brute("198.51.100.22"), {}, ttl_min=60)
        self.assertIsNone(revert)
        self.assertFalse([c for c in self.calls if c[:1] == ["ufw"]])

    def test_the_brake_still_counts(self):
        """Robustez dejó la capa en memoria (y su copia en /run): con el disco lleno el freno sigue contando."""
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            for _ in range(5):
                response._note_action(finding=brute("198.51.100.23"))
            self.assertEqual(len(response.recent_actions()), 5)


class OnlyRunTakesIt(Base):
    def test_with_the_disk_full_the_intent_waits_in_run_and_the_cut_keeps_no_time_limit(self):
        self.precreate_locks()
        config.degrade_when_unwritable(True)
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            done = response.cut_c2("185.199.100.68", 4444, "backup", ttl_min=None)
        self.assertIn("sin plazo", done)
        adds = [s for s in self.seen if s[0] == "nft add element"]
        self.assertIn({"tool": "nft_c2", "ip": "185.199.100.68", "port": 4444}, adds[0][1])   # en /run, antes
        self.assertIn(f"timeout {response.LONG_NATIVE_MIN}m", " ".join(self.calls[-1]))


class Reconcile(Base):
    def intent(self, revert, pid=DEAD_PID, **extra):
        now = response._now()
        return {"fp": "f" + str(len(revert)), "detail": "x", "revert": revert, "applied_at": response._iso(now),
                "expires_at": response._iso(now + timedelta(minutes=60)), "intent": os.urandom(4).hex(),
                "intent_pid": pid, **extra}

    def test_what_the_kernel_has_is_adopted_and_what_it_lacks_is_dropped(self):
        self.present = {"{ 198.51.100.30 }"}
        response._save_blocks([self.intent({"tool": "nft_ip", "ip": "198.51.100.30"}),
                               self.intent({"tool": "nft_ip", "ip": "198.51.100.31"})])
        out = response.reconcile_intents()
        self.assertEqual(sorted(e["what"] for e in out), ["adopted", "dropped"])
        blocks = response._load_blocks()
        self.assertEqual([b["revert"]["ip"] for b in blocks], ["198.51.100.30"])
        self.assertNotIn("intent", blocks[0])

    def test_an_account_lock_is_checked_in_shadow(self):
        self.patch(response, "_shadow_state", lambda u: (u == "ana", "1"))
        response._save_blocks([self.intent({"tool": "usermod", "user": "ana", "was_locked": False}),
                               self.intent({"tool": "usermod", "user": "bob", "was_locked": False})])
        response.reconcile_intents()
        self.assertEqual([b["revert"]["user"] for b in response._load_blocks()], ["ana"])

    def test_what_cannot_be_checked_is_kept_so_it_can_be_undone(self):
        response._save_blocks([self.intent({"tool": "confine", "exe": "/opt/x", "units": [], "scopes": []})])
        out = response.reconcile_intents()
        self.assertEqual([e["what"] for e in out], ["unconfirmed"])
        self.assertTrue(response._load_blocks()[0]["unconfirmed"])

    def test_the_intent_of_a_live_process_is_left_alone(self):
        response._save_blocks([self.intent({"tool": "nft_ip", "ip": "198.51.100.32"}, pid=os.getpid())])
        self.assertEqual(response.reconcile_intents(), [])
        self.assertTrue(response._load_blocks()[0].get("intent"))

    def test_an_intent_is_never_put_back_in_the_kernel_by_restore(self):
        response._save_blocks([self.intent({"tool": "nft_ip", "ip": "198.51.100.33"}, pid=os.getpid())])
        response.restore_kernel_blocks()
        self.assertFalse([c for c in self.calls if c[:3] == ["nft", "add", "element"] and "198.51.100.33" in c[-1]])


if __name__ == "__main__":
    unittest.main()
