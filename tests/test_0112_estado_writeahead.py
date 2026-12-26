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

import errno  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import textwrap  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)
sys.path.insert(0, os.path.dirname(__file__))

from _fulldisk import FullDisk  # noqa: E402

from arx import runcmd  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import nftnl, response, selfprotect  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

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
        self.addCleanup(config.forget_failures)   # lo apuntado aquí no pasa a la prueba siguiente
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
        self.patch(nftnl, "set_elements", lambda *a, **k: None)   # como root, el núcleo de la máquina contestaría

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def disk_intents(self):
        """Las intenciones que hay en este instante (ficheros sueltos en /run/arx/intents y en el disco de estado): lo
        que sobreviviría a un SIGKILL."""
        return [b["revert"] for b in response._load_intents()]

    def precreate_locks(self):
        for name in ("state", "own-writes", "logchain"):   # en un servidor ya existen antes de llenarse el disco
            with config.locked(name):
                pass


@_fakeproc.isolated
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
        self.patch(selfprotect, "_cg_text", lambda *a, **k: "max 100000\n")       # sin un límite propio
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

    def test_if_something_breaks_after_acting_it_is_checked_on_the_spot(self):
        """Revisión D: lo que lanza a mitad se comprueba en el momento. Parado de verdad: se registra; sin forma de
        saberlo: la intención se queda para reconcile_intents (sin contar como bloqueo)."""
        self.patch(response, "_prepare_hold", lambda f: None)
        self.patch(response, "quarantine_file", lambda *a, **k: None)
        self.patch(response, "_signal", lambda pid, s, **k: True)

        def boom(f, rv):
            raise RuntimeError("se cayó después del SIGSTOP")
        self.patch(response, "_hold", boom)
        self.patch(response, "_held_alive", lambda b: [(4243, True)])     # el kernel lo da por parado
        f = {"kind": "fileless_exec", "sev": "high", "detail": "memfd",
             "target": {"exe": "/memfd:x (deleted)", "pids": [4243], "births": {"4243": 7}}}
        with self.assertRaises(RuntimeError):
            response._contain_fileless(f["target"], f)
        self.assertEqual([b["revert"]["pids"] for b in response._load_blocks()], [[4243]])
        self.assertEqual(response._load_intents(), [])
        # sin poder comprobarlo (sin root): la intención se queda
        self.patch(response, "_is_linux_root", lambda: False)
        f2 = {**f, "fp_key": "otro", "target": {**f["target"], "pids": [4244], "births": {"4244": 7}}}
        with self.assertRaises(RuntimeError):
            response._contain_fileless(f2["target"], f2)
        self.assertEqual([b["revert"]["pids"] for b in response._load_intents()], [[4244]])


@_fakeproc.isolated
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
        self.patch(runcmd, "tool", lambda c: f"/usr/sbin/{c}")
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
        """Una intención como la deja `_write_intent`, de un proceso que ya murió."""
        now = response._now()
        token = os.urandom(8).hex()
        rec = {"fp": "f" + token[:4], "detail": "x", "revert": revert, "applied_at": response._iso(now),
               "expires_at": response._iso(now + timedelta(minutes=60)), "intent": token, "intent_pid": pid, **extra}
        d = response._intent_dirs(revert)[0]
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{token}.json").write_text(json.dumps(rec))
        return token

    def test_what_the_kernel_has_is_adopted_and_what_it_lacks_is_dropped(self):
        self.present = {"{ 198.51.100.30 }"}
        self.intent({"tool": "nft_ip", "ip": "198.51.100.30"})
        self.intent({"tool": "nft_ip", "ip": "198.51.100.31"})
        out = response.reconcile_intents()
        self.assertEqual(sorted(e["what"] for e in out), ["adopted", "dropped"])
        blocks = response._load_blocks()
        self.assertEqual([b["revert"]["ip"] for b in blocks], ["198.51.100.30"])
        self.assertNotIn("intent", blocks[0])
        self.assertEqual(response._load_intents(), [])

    def test_an_account_lock_is_checked_in_shadow(self):
        self.patch(response, "_shadow_state", lambda u: (u == "ana", "1"))
        self.intent({"tool": "usermod", "user": "ana", "was_locked": False})
        self.intent({"tool": "usermod", "user": "bob", "was_locked": False})
        response.reconcile_intents()
        self.assertEqual([b["revert"]["user"] for b in response._load_blocks()], ["ana"])

    def test_a_confinement_is_checked_not_adopted_blindly(self):
        """Decisión 2 de la revisión: comprobar en vez de adoptar. Un confinamiento que no llegó a hacerse (ni el
        cgroup en el set, ni su drop-in, ni NFTSet=) se retira; uno que sí, se registra con lo que de verdad está."""
        self.patch(response, "_cgroup_in_set", lambda set_name, path: path == "system.slice/a.service")
        self.patch(response, "_unit_pinned", lambda unit: False)
        self.intent({"tool": "confine", "exe": "/opt/x", "scopes": [],
                     "units": [{"unit": "a.service", "path": "system.slice/a.service", "set": "confined2"},
                               {"unit": "b.service", "path": "system.slice/b.service", "set": "confined2"}]})
        self.intent({"tool": "confine", "exe": "/opt/y", "scopes": [],
                     "units": [{"unit": "c.service", "path": "system.slice/c.service", "set": "confined2"}]})
        out = response.reconcile_intents()
        self.assertEqual(sorted(e["what"] for e in out), ["adopted", "dropped"])
        self.assertEqual([[u["unit"] for u in b["revert"]["units"]] for b in response._load_blocks()],
                         [["a.service"]])

    def test_what_a_block_already_carries_is_not_adopted_twice(self):
        """Arx cayó entre apuntar lo hecho en su bloqueo y retirar la nota: la misma contención no acaba en dos."""
        self.patch(response, "_cgroup_in_set", lambda set_name, path: True)
        self.patch(response, "_unit_pinned", lambda unit: False)
        a, b = ({"unit": f"{x}.service", "path": f"system.slice/{x}.service", "set": "confined2"} for x in "ab")
        response._save_blocks([{"fp": "f1", "detail": "x", "expires_at": None,
                                "revert": {"tool": "confine", "exe": "/opt/x", "units": [dict(a)], "scopes": []}}])
        self.intent({"tool": "confine", "exe": "/opt/x", "units": [dict(a)], "scopes": [], "stopped": []})
        self.assertEqual(response.reconcile_intents(), [])
        self.assertEqual(response._load_intents(), [])
        self.assertEqual(len(response._load_blocks()), 1)
        # y si solo una parte estaba apuntada, se adopta lo que falta, una vez aunque haya dos notas
        for _ in range(2):
            self.intent({"tool": "confine", "exe": "/opt/x", "units": [dict(a), dict(b)], "scopes": [], "stopped": []})
        self.assertEqual([e["what"] for e in response.reconcile_intents()], ["adopted"])
        self.assertEqual([[u["unit"] for u in x["revert"]["units"]] for x in response._load_blocks()],
                         [["a.service"], ["b.service"]])

    def test_a_stopped_process_a_block_already_carries_is_not_adopted_twice(self):
        self.patch(response, "_held_alive", lambda b: [(p, True) for p in b["revert"]["pids"]])
        response._save_blocks([{"fp": "f1", "detail": "x", "expires_at": None,
                                "revert": {"tool": "sigstop", "exe": "/opt/x", "pids": [4242]}}])
        self.intent({"tool": "sigstop", "exe": "/opt/x", "pids": [4242, 4243], "pid_only": True})
        self.assertEqual([e["what"] for e in response.reconcile_intents()], ["adopted"])
        self.assertEqual([b["revert"]["pids"] for b in response._load_blocks()], [[4242], [4243]])

    def test_a_frozen_container_and_a_cpu_limit_are_checked(self):
        frozen = {"system.slice/docker-abc.scope": True, "system.slice/docker-def.scope": False}
        self.patch(response, "_cgroup_frozen", lambda path: frozen.get(path, False))
        self.intent({"tool": "ctr_freeze", "cgroup": "system.slice/docker-abc.scope", "cid": "abc"})
        self.intent({"tool": "ctr_freeze", "cgroup": "system.slice/docker-def.scope", "cid": "def"})
        response.reconcile_intents()
        self.assertEqual([b["revert"]["cid"] for b in response._load_blocks()], ["abc"])

    def test_what_cannot_be_checked_is_kept_so_it_can_be_undone(self):
        self.patch(response, "_is_linux_root", lambda: False)
        self.intent({"tool": "confine", "exe": "/opt/x", "units": [], "scopes": []})
        out = response.reconcile_intents()
        self.assertEqual([e["what"] for e in out], ["unconfirmed"])
        self.assertTrue(response._load_blocks()[0]["unconfirmed"])

    def test_the_intent_of_a_live_process_is_left_alone(self):
        self.intent({"tool": "nft_ip", "ip": "198.51.100.32"}, pid=os.getpid())
        self.assertEqual(response.reconcile_intents(), [])
        self.assertEqual(len(response._load_intents()), 1)

    def test_an_intent_from_a_previous_boot_is_stale_even_if_its_pid_lives(self):
        """Tras un reinicio el pid de la intención es otro proceso: el boot_id lo dice."""
        self.intent({"tool": "nft_ip", "ip": "198.51.100.34"}, pid=os.getpid(), intent_boot="otro-arranque")
        self.assertEqual([e["what"] for e in response.reconcile_intents()], ["dropped"])

    def test_an_intent_never_counts_as_a_block(self):
        """Revisión D: una intención contaba como bloqueo vigente (hasta 1 h sin estar en el kernel)."""
        self.intent({"tool": "nft_ip", "ip": "198.51.100.33"}, pid=os.getpid())
        self.assertIsNone(response._already_blocked("198.51.100.33", 60))
        response.restore_kernel_blocks()
        self.assertFalse([c for c in self.calls if c[:3] == ["nft", "add", "element"] and "198.51.100.33" in c[-1]])


@_fakeproc.isolated
class ExceptionsMidway(Base):
    """Revisión D: si algo lanza a mitad, se comprueba en el momento si llegó a hacerse (poc_writeahead D, D')."""

    def test_nft_that_never_answers_leaves_no_phantom_block(self):
        def hung(*a, **k):
            raise subprocess.TimeoutExpired(["nft"], 15)
        self.patch(response, "_nft_put", hung)
        with self.assertRaises(subprocess.TimeoutExpired):
            response._execute_tier1(brute("203.0.113.7", 5), {}, ttl_min=60)
        self.assertEqual(response._load_intents(), [])          # comprobado: no está en el kernel
        self.assertIsNone(response._already_blocked("203.0.113.7", 60))
        self.patch(response, "_nft_put", lambda *a, **k: subprocess.CompletedProcess([], 0, "", ""))
        status, revert = response._execute_tier1(brute("203.0.113.7", 9), {}, ttl_min=360)
        self.assertFalse(revert.get("existing"), status)        # el segundo ataque se bloquea de verdad

    def test_a_suspension_that_never_happened_is_not_contained(self):
        self.patch(response, "quarantine_file", lambda *a, **k: None)
        self.patch(response, "_signal", lambda *a, **k: True)

        def denied(f):
            raise PermissionError(13, "cgroup")
        self.patch(response, "_prepare_hold", denied)
        f = {"kind": "cryptominer", "sev": "crit", "target": {"exe": "/tmp/x", "pids": [4242], "births": {"4242": 1}},
             "fp_key": "miner|/tmp/x", "detail": "minero"}
        with self.assertRaises(PermissionError):
            response._contain_fileless(f["target"], f)
        self.assertIsNone(response._active_block(response.fingerprint(f)))
        self.assertEqual(response._load_intents(), [])


class LockBusyIsNotDiskFull(Base):
    """Revisión E: un cerrojo de estado ocupado (un `arx` parado con Ctrl+Z) se tomaba por «disco y /run llenos»: no se
    suspendía ni se cerraba una cuenta y el texto mentía. Las intenciones ya no toman el cerrojo."""

    def test_intents_do_not_need_the_state_lock(self):
        code = textwrap.dedent(f"""
            import sys, time
            sys.path.insert(0, {SRC!r})
            from arx import config
            with config.locked():
                print("tengo", flush=True)
                time.sleep(30)
        """)
        holder = subprocess.Popen([sys.executable, "-c", code], env=dict(os.environ), stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (holder.kill(), holder.wait(), holder.stdout.close()))
        self.assertEqual(holder.stdout.readline().strip(), "tengo")
        os.kill(holder.pid, signal.SIGSTOP)
        with mock.patch.object(config, "LOCK_WAIT_S", 1.0):
            with response._write_ahead(brute("203.0.113.8"), {"tool": "sigstop", "exe": "/tmp/x", "pids": [4242]}) as w:
                ok = w.ok
            with response._write_ahead(brute("203.0.113.8"), {"tool": "nft_ip", "ip": "203.0.113.8"}, None,
                                       decision="pending") as w2:
                deg = (w2.degraded, w2.decision)
        os.kill(holder.pid, signal.SIGCONT)
        self.assertTrue(ok)
        self.assertEqual(deg, (False, "pending"))


class RunIsNotTheOverlay(Base):
    """Revisión F: con el disco lleno la intención competía con las cachés por los 16 MiB de /run/arx/overlay."""

    def test_a_full_overlay_does_not_stop_an_intent(self):
        self.precreate_locks()
        config.degrade_when_unwritable(True)
        with FullDisk(os.environ["ARX_STATE_DIR"], free=0):
            config.write_json(response._findings_path(), {"pad": "x" * (config.RUN_OVERLAY_MAX_BYTES - 2048)},
                              soft=True)
            tok = response._write_intent(brute("203.0.113.9"), {"tool": "sigstop", "exe": "/tmp/x", "pids": [4242]},
                                         60, None, None)
        self.assertIsNotNone(tok)

    def test_the_reserve_makes_room_when_run_is_full(self):
        if not hasattr(os, "posix_fallocate"):
            self.skipTest("posix_fallocate no existe en este sistema")
        response.ensure_reserves()
        reserve = config.run_dir() / ".reserve"
        self.assertTrue(reserve.exists())
        real_open = os.open

        def full_until_reserve_goes(path, flags, mode=0o777, *a, **k):
            if "intents" in str(path) and flags & os.O_CREAT and reserve.exists():
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_open(path, flags, mode, *a, **k)
        with mock.patch.object(os, "open", full_until_reserve_goes):
            tok = response._write_intent(brute("203.0.113.10"), {"tool": "nft_ip", "ip": "203.0.113.10"}, 60, None,
                                         None)
        self.assertIsNotNone(tok)
        self.assertFalse(reserve.exists())       # se soltó para esto
        response.ensure_reserves()
        self.assertTrue(reserve.exists())        # y se repone


class ExfilByItsComment(Base):
    """Revisión G: una intención de exfil adoptada llevaba handle None; al vencer se borraba el registro y la regla
    (1 MB/s) se quedaba en el kernel para siempre. Ahora se busca por su comentario, al reconciliar y al deshacer."""

    def test_adopted_with_its_handle_and_lifted_by_its_comment(self):
        from arx.modules import exfil
        path = "system.slice/web.service"
        tag = exfil.tag_of(path)
        listing = [f'table inet arx {{\n chain exfil {{\n  socket cgroupv2 level 2 "{path}" limit rate over 1 mbytes/second '
                   f'drop comment "{tag}" # handle 17\n }}\n}}\n']

        def run(argv, **kw):
            argv = list(argv)
            self.calls.append(argv)
            if argv[:3] == ["nft", "-a", "list"]:
                return subprocess.CompletedProcess(argv, 0, listing[0], "")
            if argv[:4] == ["nft", "delete", "rule", "inet"]:
                listing[0] = "table inet arx {\n chain exfil {\n }\n}\n"
            return subprocess.CompletedProcess(argv, 0, "", "")
        self.patch(response.subprocess, "run", run)
        self.patch(exfil.subprocess, "run", run)
        plan = {"tool": "nft_exfil", "handle": None, "tag": tag, "path": path}
        tok = response._write_intent({"kind": "exfiltration", "detail": "fuga", "fp_key": "exfil|web"}, plan,
                                     exfil.LIMIT_TTL_MIN, None, None)
        for d in response._intent_dirs(plan):
            f = d / f"{tok}.json"
            if f.exists():
                rec = json.loads(f.read_text())
                rec["intent_pid"] = DEAD_PID
                f.write_text(json.dumps(rec))
        out = response.reconcile_intents()
        self.assertEqual([e["what"] for e in out], ["adopted"])
        self.assertEqual(response._load_blocks()[0]["revert"]["handle"], 17)
        response.expire_blocks(response._now() + timedelta(minutes=exfil.LIMIT_TTL_MIN + 1))
        self.assertIn(["nft", "delete", "rule", "inet", "arx", exfil.CHAIN, "handle", "17"], self.calls)
        self.assertNotIn("# handle", listing[0])


class Orphans(Base):
    """Revisión 7d (y N2, N6, N8 de la segunda ronda): lo que Arx dejó en el sistema sin registro, al arrancar."""

    def test_orphans_are_released_and_what_a_block_names_is_kept(self):
        sysd = Path(self.d) / "systemd"
        ctl = Path(self.d) / "control"
        for unit in ("huerfano.service", "mio.service"):
            (sysd / f"{unit}.d").mkdir(parents=True)
            (sysd / f"{unit}.d" / response._CONFINE_DROPIN).write_text(
                f"[Service]\nExecStartPre=-/usr/sbin/nft add element inet arx confined2 '{{ \"system.slice/{unit}\" }}'\n")
        (sysd / "otro.service.d").mkdir(parents=True)
        (sysd / "otro.service.d" / response._NFTSET_DROPIN).write_text("[Service]\nNFTSet=cgroup:inet:arx:confined2\n")
        (ctl / "viejo.service.d").mkdir(parents=True)
        (ctl / "viejo.service.d" / "50-NFTSet.conf").write_text(
            "[Service]\nNFTSet=\nNFTSet=cgroup:inet:admin:web\nNFTSet=cgroup:inet:arx:confined2\n")
        self.patch(response, "_SYSTEMD_DIR", str(sysd))
        self.patch(response, "_SYSTEMD_CONTROL_DIR", str(ctl))
        self.patch(runcmd, "tool", lambda c: f"/usr/sbin/{c}")
        response._save_blocks([{"fp": "m", "expires_at": None, "revert": {
            "tool": "confine", "exe": None, "scopes": [],
            "units": [{"unit": "mio.service", "path": "system.slice/mio.service", "set": "confined2"}]}},
            {"fp": "u", "expires_at": None, "revert": {"tool": "ufw_ip", "ip": "203.0.113.20", "comment": "arx"}}])
        status = ("Status: active\n\n     To                         Action      From\n     --                         ------      ----\n"
                  "[ 1] Anywhere                   DENY IN     203.0.113.20               # arx\n"
                  "[ 2] Anywhere                   DENY IN     203.0.113.21               # arx\n"
                  "[ 3] 22/tcp                     ALLOW IN    Anywhere\n"
                  "[ 4] Anywhere                   DENY IN     203.0.113.22               # arx backup\n"
                  "[ 5] 9001/tcp                   DENY IN     Anywhere                   # arx\n"
                  "[ 6] 9001/tcp (v6)              DENY IN     Anywhere (v6)              # arx\n")

        def run(argv, **kw):
            argv = list(argv)
            self.calls.append(argv)
            if argv[:3] == ["ufw", "status", "numbered"]:
                return subprocess.CompletedProcess(argv, 0, status, "")
            if argv[:3] == ["nft", "-a", "list"]:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
            return subprocess.CompletedProcess(argv, 0, "Rule deleted", "")
        self.patch(response.subprocess, "run", run)
        from arx.modules import exfil, integrity
        self.patch(exfil.subprocess, "run", run)
        self.patch(integrity, "retire_own", lambda p: None)
        out = response.sweep_orphans()
        self.assertFalse((sysd / "huerfano.service.d" / response._CONFINE_DROPIN).exists())
        self.assertFalse((sysd / "otro.service.d" / response._NFTSET_DROPIN).exists())
        self.assertTrue((sysd / "mio.service.d" / response._CONFINE_DROPIN).exists())
        # N2: la lista del administrador queda; solo sale la entrada de Arx (y nunca un «NFTSet=» que la vacíe)
        self.assertEqual((ctl / "viejo.service.d" / "50-NFTSet.conf").read_text(),
                         "[Service]\nNFTSet=cgroup:inet:admin:web\n")
        self.assertFalse([c for c in self.calls if c[:2] == ["systemctl", "set-property"]])
        # N8: por especificación CON el comentario, nunca por número ni sin comentario; el «arx backup» no es de Arx
        self.assertEqual([c for c in self.calls if c[:2] == ["ufw", "delete"]],
                         [["ufw", "delete", "deny", "from", "203.0.113.21", "comment", "arx"],
                          ["ufw", "delete", "deny", "9001/tcp", "comment", "arx"]])
        self.assertEqual(sorted(o["what"] for o in out), ["dropin", "dropin", "nftset", "ufw", "ufw"])

    def test_a_block_registered_meanwhile_is_not_swept(self):
        """N8: se relee bajo el cerrojo justo antes de cada borrado."""
        self.patch(runcmd, "tool", lambda c: f"/usr/sbin/{c}")
        status = "[ 1] Anywhere                   DENY IN     203.0.113.30               # arx\n"

        def run(argv, **kw):
            argv = list(argv)
            self.calls.append(argv)
            if argv[:3] == ["ufw", "status", "numbered"]:
                # mientras se lista, otro proceso registra el bloqueo de esa IP
                response.register_block({"kind": "auth_bruteforce", "detail": "x", "fp_key": "x"},
                                        {"tool": "ufw_ip", "ip": "203.0.113.30", "comment": "arx"})
                return subprocess.CompletedProcess(argv, 0, status, "")
            return subprocess.CompletedProcess(argv, 0, "", "")
        self.patch(response.subprocess, "run", run)
        self.assertEqual(response._sweep_ufw(), [])
        self.assertFalse([c for c in self.calls if c[:2] == ["ufw", "delete"]])


class HotStops(Base):
    """Revisión (baja): los SIGSTOP en caliente (vigía de exec, gate, ransomware) llevan su intención antes de la señal;
    el barrido que lo registra, o el vigía que lo suelta, la retira; si el vigía muere antes, reconcile la encuentra."""

    def test_the_gate_writes_it_down_before_stopping_and_releasing_drops_it(self):
        from arx.modules import gate, procsig
        seen = []
        self.patch(procsig, "send", lambda pid, sig, **k: seen.append(len(response._load_intents())) or True)
        self.patch(procsig, "exe_of", lambda pid: "/tmp/.x/cifra")
        self.assertTrue(gate._sigstop(4301, birth=77))
        self.assertEqual(seen, [1])                         # en /run antes de la señal
        gate._sigcont(4301, birth=77)
        self.assertEqual(response._load_intents(), [])

    def test_the_sweep_registering_it_drops_the_hot_intent(self):
        tok = response.hot_stop_intent(4302, 78, "/tmp/.x/m", "exec")
        self.assertTrue(tok)
        response.register_block({"kind": "unexpected_exec", "detail": "x", "fp_key": "x"},
                                {"tool": "confine", "exe": "/tmp/.x/m", "pid_only": True, "units": [], "scopes": [],
                                 "stopped": [4302]}, ttl_min=None)
        self.assertEqual(response._load_intents(), [])

    def test_if_the_watcher_died_the_stopped_process_is_adopted(self):
        tok = response.hot_stop_intent(4303, 79, "/tmp/.x/m", "exec")
        for d in response._intent_dirs():
            f = d / f"{tok}.json"
            if f.exists():
                rec = json.loads(f.read_text())
                rec["intent_pid"] = DEAD_PID
                f.write_text(json.dumps(rec))
        self.patch(response, "_held_alive", lambda b: [(4303, True)])
        out = response.reconcile_intents()
        self.assertEqual([e["what"] for e in out], ["adopted"])
        self.assertEqual(response._load_blocks()[0]["revert"]["pids"], [4303])


if __name__ == "__main__":
    unittest.main()
