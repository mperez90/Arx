"""0.1.2 · los árboles de Arx: borrar en ellos (treeops) y la autorización de una vez del gate (tree_remove).

Con los programas de los árboles cargados, el núcleo niega quitar nada de los árboles de Arx y de sus unidades salvo al
gate, al guardián y a la transacción del paquete. Una orden de Arx (el CLI, como root) que borra algo suyo lo pide al
gate con su pase ANTES de tocar nada: el gate le deja en el núcleo una autorización de una vez para ese nombre, en ese directorio y para
ese proceso. Lo que no tiene copia sellada (el almacén del gate y el registro) no se quita así nunca.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import hashlib  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import arxprog, bpflsm, pause, safepath, selfprotect, treeops  # noqa: E402
from _cuentas_fake import CLI, GUARD, KEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402,F401  (pids inventados: su /proc, simulado)


class WhatTheGuardThatLeavesDoesNotWrite(_Gate):
    """El guardián que se va deja su registro en los conjuntos fijados antes de terminar: desde ese momento, lo que solo
    escriben él y el gate se lo deja al siguiente."""
    def setUp(self):
        super().setUp()
        self.addCleanup(treeops._left.__setitem__, 0, treeops._left[0])
        self.addCleanup(treeops._known.__setitem__, 0, treeops._known[0])
        self.seen = config.state_dir() / selfprotect.GATE_SEEN

    def test_before_leaving_it_writes_and_after_it_does_not_try(self):
        config.write_json(self.seen, {"started": 1})
        treeops.leaving()
        with mock.patch.object(treeops, "_shut", lambda: True), mock.patch.object(os, "replace") as put:
            with self.assertRaises(config.NotYet):
                config.write_json(self.seen, {"started": 2})
            put.assert_not_called()
        self.assertEqual(config.read_json(self.seen, None), {"started": 1})

    def test_what_an_order_may_write_it_still_writes(self):
        treeops.leaving()
        with mock.patch.object(treeops, "_shut", lambda: True):
            config.write_json(config.state_dir() / "baseline.json", {"a": 1})
            config.write_json(config.state_dir() / "baseline.json", {"a": 2})
        self.assertEqual(config.read_json(config.state_dir() / "baseline.json", None), {"a": 2})

    def test_with_nothing_guarding_the_trees_it_writes(self):
        config.write_json(self.seen, {"started": 1})
        treeops.leaving()
        with mock.patch.object(treeops, "_shut", lambda: False):
            config.write_json(self.seen, {"started": 2})
        self.assertEqual(config.read_json(self.seen, None), {"started": 2})

    def test_another_process_is_not_the_one_that_left(self):
        config.write_json(self.seen, {"started": 1})
        treeops._left[0] = os.getpid() + 1
        with mock.patch.object(treeops, "_shut", lambda: True):
            config.write_json(self.seen, {"started": 2})
        self.assertEqual(config.read_json(self.seen, None), {"started": 2})

    def test_it_no_longer_tidies_the_state(self):
        with mock.patch.object(config, "in_service", lambda: True):
            self.assertTrue(treeops.may_tidy())
            treeops.leaving()
            self.assertFalse(treeops.may_tidy())

    def test_a_write_in_progress_ends_before_it_leaves(self):
        import threading
        inside, order = threading.Event(), []
        real = os.replace

        def slow(a, b):
            inside.set()
            time.sleep(0.3)
            real(a, b)
            order.append("escrito")
        with mock.patch.object(os, "replace", slow):
            t = threading.Thread(target=config.write_json, args=(self.seen, {"started": 3}))
            t.start()
            self.assertTrue(inside.wait(5))
            treeops.leaving()
            order.append("fuera")
            t.join(5)
        self.assertEqual(order, ["escrito", "fuera"])
        self.assertTrue(config._WRITE_STRIPES[0].acquire(timeout=1))      # y no deja nada cerrado
        config._WRITE_STRIPES[0].release()


class ThePlacesOfArx(_Gate):
    def test_the_trees_their_units_and_what_has_no_sealed_copy(self):
        state, cfg = config.state_dir(), config.config_dir()
        self.assertTrue(treeops.protected(cfg / "config.json"))
        self.assertTrue(treeops.protected(state / "baseline.json"))
        self.assertTrue(treeops.protected("/usr/lib/arx/arx.pyz"))
        self.assertTrue(treeops.protected("/etc/systemd/system/arx-gate.service"))
        self.assertTrue(treeops.protected("/etc/systemd/system/arx.service.d/50-arx-protect.conf"))
        self.assertTrue(treeops.protected("/run/systemd/system/arx.service"))
        self.assertFalse(treeops.protected("/etc/systemd/system/sshd.service"))
        self.assertFalse(treeops.protected("/etc/systemd/system/sshd.service.d/arx.conf"))
        self.assertFalse(treeops.protected("/tmp/x"))
        self.assertTrue(treeops.store_class(state / "gate-auth.json"))
        self.assertTrue(treeops.store_class(state / "incidents.jsonl.3"))
        self.assertTrue(treeops.store_class(state / "x.tpmkey"))
        self.assertFalse(treeops.store_class(state / "baseline.json"))
        self.assertFalse(treeops.store_class(cfg / "gate-auth.json"))      # fuera del estado no es del gate

    def test_a_link_does_not_take_a_path_out_of_a_tree(self):
        link = Path(self.tmp) / "fuera"
        link.symlink_to(config.state_dir())
        self.assertEqual(treeops.tree_of(link / "baseline.json"), os.path.realpath(config.state_dir()))

    def test_the_temporaries_of_a_tree(self):
        d = treeops.tmp_dir(config.state_dir() / "baseline.json")
        self.assertEqual(d, Path(os.path.realpath(config.state_dir())) / treeops.TMP_NAME)
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        self.assertTrue(treeops.in_tmp(d / "x.tmp"))
        self.assertFalse(treeops.in_tmp(config.state_dir() / "x.tmp"))
        self.assertIsNone(treeops.tmp_dir("/tmp/x"))


class RemovingThroughTheGate(_Gate):
    def setUp(self):
        super().setUp()
        # el nacimiento de los pids de la prueba, el mismo al dar el pase y al comprobarlo
        real, born = selfprotect._stat, {CLI: (1, 777), GUARD: (1, 555)}
        p = mock.patch.object(selfprotect, "_stat", lambda pid: born.get(pid) or real(pid))
        p.start()
        self.addCleanup(p.stop)
        self.f = Path(os.path.realpath(config.config_dir())) / "sigma" / "regla.yml"
        self.f.parent.mkdir()
        self.f.write_text("x")
        self.allowed = []

    def gate(self):
        self.start()
        self.k._tree_allow = lambda: (lambda *a: self.allowed.append(a))
        return self.k

    def ask_remove(self, path, what="unlink", grant=None, pid=CLI):
        with mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, *a, **k: 42), \
                mock.patch.object(self, "pid", pid):
            return self.ask({"op": "tree_remove", "what": what, "path": str(path), "grant": grant})

    def test_with_an_accounts_pass_it_leaves_a_one_time_authorization(self):
        self.gate()
        self.assertTrue(self.login("mperez", KEY))
        r = self.ask_remove(self.f, grant=accounts._GATE["grant"])
        self.assertEqual(r, {"ok": True})
        (pid, born, ino, kdev, name, until), = self.allowed
        self.assertEqual((pid, born, ino, kdev, name),
                         (CLI, 777, os.stat(self.f.parent).st_ino, 42, "regla.yml"))
        self.assertGreater(until, time.monotonic_ns())
        self.assertLessEqual(until, time.monotonic_ns() + selfprotect.TREE_ALLOW_NS)
        self.assertIn("self_tree_removed", self.events())

    def test_without_a_pass_root_gets_nothing_and_it_is_said(self):
        self.gate()
        self.assertEqual(self.ask_remove(self.f)["why"], "grant")
        self.assertEqual(self.allowed, [])
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_tree_refused"])
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("high", "self_tamper")])

    def test_the_guardian_and_the_window_need_no_pass(self):
        self.gate()
        with mock.patch.object(selfprotect, "is_service", lambda p: p == GUARD):
            self.assertTrue(self.ask_remove(self.f, pid=GUARD)["ok"])
        self.k.unlocked_until = time.time() + 60
        self.assertTrue(self.ask_remove(self.f)["ok"])

    def test_never_what_has_no_sealed_copy_a_root_its_temporaries_or_the_program(self):
        self.gate()
        self.assertTrue(self.login("mperez", KEY))
        g = accounts._GATE["grant"]
        state = Path(os.path.realpath(config.state_dir()))
        for path in (state / "gate-auth.json", state / "incidents.jsonl", state, state / treeops.TMP_NAME,
                     "/usr/lib/arx/arx.pyz", "/tmp/x", "relativo", str(state) + "/../x"):
            with self.subTest(path=path):
                self.assertEqual(self.ask_remove(path, grant=g)["why"], "path")
        self.assertEqual(self.allowed, [])

    def test_a_path_through_a_link_is_not_authorized(self):
        self.gate()
        self.assertTrue(self.login("mperez", KEY))
        link = Path(self.tmp) / "atajo"
        link.symlink_to(self.f.parent)
        self.assertEqual(self.ask_remove(link / "regla.yml", grant=accounts._GATE["grant"])["why"], "path")

    def test_a_set_without_the_authorization_map_says_so(self):
        self.start()
        self.k._tree_allow = lambda: None
        self.assertTrue(self.login("mperez", KEY))
        self.assertEqual(self.ask_remove(self.f, grant=accounts._GATE["grant"])["why"], "set")


    def test_an_order_of_arx_is_told_no_without_an_alarm(self):
        self.gate()
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: None):
            self.assertEqual(self.ask_remove(self.f)["why"], "grant")
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_tree_refused"])
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("info", "self_refused")])

    def test_still_unknown_says_wait_and_leaves_no_event(self):
        self.gate()
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: arxprog.PENDING):
            self.assertEqual(self.ask_remove(self.f)["why"], "wait")
        self.assertNotIn("self_tree_refused", self.events())

    def test_ending_the_pause_asks_no_account_of_an_order_of_arx(self):
        self.gate()
        pause = Path(os.path.realpath(config.state_dir())) / "pause.json"
        pause.write_text("{}")
        self.assertEqual(self.ask_remove(pause)["why"], "grant")      # cualquier otro proceso de root
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: None):
            self.assertTrue(self.ask_remove(pause)["ok"])
            self.assertEqual(self.ask_remove(pause, what="rmdir")["why"], "grant")
        self.assertEqual([a[4] for a in self.allowed], ["pause.json"])

    def test_the_timer_of_learn_retires_itself_without_an_account(self):
        from arx.modules import baseline, service
        self.gate()
        f = Path(os.path.realpath(config.state_dir())) / baseline._auto_path().name
        f.write_text("{}")
        with mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: None):
            self.assertTrue(self.ask_remove(f)["ok"])
        for path in (service.AUTO_TIMER_PATH, service.AUTO_SERVICE_PATH):
            self.assertIn(treeops._real(path), selfprotect._no_account_paths())
        self.assertNotIn(treeops._real(service.UNIT_PATH), selfprotect._no_account_paths())

    def test_the_package_orders_only_from_a_real_package_manager(self):
        from arx.modules import upgrade_permit
        self.gate()
        for args, manager, ok in ((["service", "refresh-maintenance"], 900, True), (["migrate-state"], 900, True),
                                  (["service", "refresh-maintenance"], None, False), (["undo", "1"], 900, False)):
            with self.subTest(args=args, manager=manager), \
                    mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid: None), \
                    mock.patch.object(selfprotect, "_exe_argv", lambda pid: ("/usr/bin/python3", ["arx"])), \
                    mock.patch.object(arxprog, "arx_args", lambda argv, a=args: a), \
                    mock.patch.object(upgrade_permit, "asking_manager", lambda pid, m=manager: m):
                self.assertEqual(self.ask_remove(self.f)["ok"], ok)

    def test_a_name_the_kernel_cannot_hold_is_never_authorized(self):
        self.gate()
        self.assertTrue(self.login("mperez", KEY))
        for n, ok in ((62, True), (63, False)):
            with self.subTest(n=n):
                f = self.f.parent / ("x" * n)
                f.write_text("x")
                self.assertEqual(self.ask_remove(f, grant=accounts._GATE["grant"])["ok"], ok)


class PuttingAUnitThroughTheGate(_Gate):
    """tree_replace: la unidad de Arx que pone una orden de Arx, por ese nombre y ese contenido."""

    def setUp(self):
        super().setUp()
        real, born = selfprotect._stat, {CLI: (1, 777)}
        self.units = Path(os.path.realpath(self.tmp)) / "system"
        self.units.mkdir()
        self.dst, self.new = self.units / "arx.service", self.units / ".arx.service.1.tmp"
        self.new.write_text("[Unit]")
        self.sha = hashlib.sha256(b"[Unit]").hexdigest()
        self.allowed, self.coded = [], []
        for p in (mock.patch.object(selfprotect, "_stat", lambda pid: born.get(pid) or real(pid)),
                  mock.patch.object(treeops, "UNIT_DIRS", (str(self.units),)),
                  mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, *a, **k: 42),
                  mock.patch.object(bpflsm, "file_generation", lambda fd: 7),
                  mock.patch.object(selfprotect, "_no_writer", lambda fd: True)):
            p.start()
            self.addCleanup(p.stop)
        self.start()
        self.k._tree_allow = lambda: (lambda *a: self.allowed.append(a))
        self.sec = mock.Mock(add_code=lambda key, kind: self.coded.append((key, kind)))
        self.sec.anchors.return_value = {}

    def put(self, grant=None, **over):
        with mock.patch.object(self.k, "sec", self.sec):
            return self.ask({"op": "tree_replace", "path": str(self.dst), "tmp": str(self.new), "sha256": self.sha,
                             "grant": grant, **over})

    def test_the_drop_ins_of_protection_with_their_text_ask_no_account(self):
        d = self.units / "arx.service.d"
        d.mkdir()
        self.dst, text = d / "50-arx-protect.conf", "[Unit]\nRefuseManualStop=yes\n"
        with mock.patch.object(selfprotect, "dropins", lambda: {str(self.dst): text}):
            for body, who, ok in ((text, None, True), (text + "#", None, False), (text, "otro", False)):
                self.new.write_text(body)
                with self.subTest(body=body, who=who), \
                        mock.patch.object(selfprotect, "_is_arx_order", lambda k, pid, w=who: w):
                    got = self.put(sha256=hashlib.sha256(body.encode()).hexdigest())
                    self.assertEqual(got, {"ok": True} if ok else {"ok": False, "why": "grant"})
        self.assertEqual([a[4] for a in self.allowed], ["50-arx-protect.conf"])

    def test_with_a_pass_that_name_and_that_inode_once(self):
        self.assertTrue(self.login("mperez", KEY))
        self.assertEqual(self.put(accounts._GATE["grant"]), {"ok": True})
        (pid, born, ino, kdev, name, _until, src), = self.allowed
        self.assertEqual((pid, born, ino, kdev, name, src), (CLI, 777, os.stat(self.units).st_ino, 42, "arx.service",
                                                             os.stat(self.new).st_ino))
        self.assertEqual([k for _key, k in self.coded], [bpflsm.CODE_OWN])
        self.assertEqual(list(self.k._coming_code()), [self.coded[0][0]])   # y la lista siguiente no lo quita
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_tree_written"])
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("info", "self_authorized")])

    def test_without_a_pass_nothing(self):
        self.assertEqual(self.put()["why"], "grant")
        self.assertEqual((self.allowed, self.coded), ([], []))

    def test_only_what_the_order_said_and_only_a_closed_file_of_its_own(self):
        self.assertTrue(self.login("mperez", KEY))
        g = accounts._GATE["grant"]
        link, twice, other = self.units / ".l.tmp", self.units / ".h.tmp", Path(self.tmp) / "fuera"
        link.symlink_to(self.new)
        other.write_text("[Unit]")
        (self.units / ".b.tmp").write_text("[Unit]")
        os.link(self.units / ".b.tmp", twice)
        big = self.units / ".g.tmp"
        big.write_bytes(b"x" * (selfprotect.UNIT_MAX + 1))
        for over in ({"sha256": "0" * 64}, {"tmp": str(link)}, {"tmp": str(twice)}, {"tmp": str(other)}, {"tmp": None},
                     {"tmp": str(big), "sha256": hashlib.sha256(big.read_bytes()).hexdigest()},
                     {"path": str(self.units / "nginx.service")}, {"path": str(config.config_dir() / "config.json")}):
            with self.subTest(over=over):
                self.assertEqual(self.put(g, **over)["why"], "path")
        with mock.patch.object(selfprotect, "_no_writer", lambda fd: False):
            self.assertEqual(self.put(g)["why"], "path")
        self.assertEqual(self.allowed, [])


class _Dirs(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(self.d / "s"), "ARX_CONFIG_DIR": str(self.d / "c")})
        env.start()
        self.addCleanup(env.stop)
        (self.d / "c").mkdir()
        (self.d / "s").mkdir()
        self.f = self.d / "c" / "pause.json"
        self.f.write_text("{}")


class TheCommandSide(_Dirs):
    """treeops.remove: la autorización se pide antes de tocar nada; si el gate dice que no, no se toca."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(treeops, "_direct", lambda: False)
        p.start()
        self.addCleanup(p.stop)

    def test_direct_when_nobody_has_to_be_asked(self):
        with mock.patch.object(treeops, "_direct", lambda: True), \
                mock.patch.object(treeops, "_ask_gate", lambda *a: self.fail("no hace falta el gate")):
            self.assertTrue(treeops.remove(self.f))
            self.assertFalse(self.f.exists())
            self.assertFalse(treeops.remove(self.f))                 # ya no estaba

    def test_it_asks_before_touching(self):
        asked = []
        with mock.patch.object(treeops, "_ask_gate", lambda req: asked.append((req, self.f.exists()))):
            self.assertTrue(treeops.remove(self.f))
            self.assertFalse(treeops.remove(self.f))                 # lo que no está no se pide
        self.assertEqual(asked, [({"op": "tree_remove", "what": "unlink", "path": os.path.realpath(self.f.parent) +
                                   "/pause.json"}, True)])

    def test_refused_it_does_not_try_and_says_how_to_go_on(self):
        for why, says in (("grant", "arx protect unlock"), ("path", ""), ("wait", "")):
            with self.subTest(why=why), mock.patch.object(treeops, "_ask_gate", lambda req, w=why: w), \
                    mock.patch.object(treeops.os, "unlink", lambda *a, **k: self.fail("no se prueba")):
                with self.assertRaises(PermissionError) as e:
                    treeops.remove(self.f)
                self.assertEqual(e.exception.errno, errno.EPERM)
                self.assertIn(says, e.exception.strerror)
        self.assertTrue(self.f.exists())

    def test_the_wait_is_bounded_and_the_rest_goes_to_the_kernel(self):
        answers = [{"ok": False, "why": "wait"}, {"ok": True}]
        with mock.patch.object(selfprotect, "ask_gate", lambda req: answers.pop(0)), \
                mock.patch.object(treeops.time, "sleep", lambda s: None):
            self.assertIsNone(treeops._ask_gate({}))
        with mock.patch.object(selfprotect, "ask_gate", lambda req: {"ok": False, "why": "wait"}), \
                mock.patch.object(treeops, "WAIT_S", 0.0):
            self.assertEqual(treeops._ask_gate({}), "wait")
        for r in (None, {"ok": False, "why": "set"}, {"ok": False, "why": "op"}):
            with mock.patch.object(selfprotect, "ask_gate", lambda req, r=r: r):
                self.assertIsNone(treeops._ask_gate({}))

    def _while_it_restarts(self, answers, unit="active", closed=True):
        """_ask_gate con el gate reiniciándose: (lo que devuelve, segundos esperados, preguntas hechas). El reloj, suyo."""
        clock, asked = [1000.0], []

        def ask(req):
            asked.append(clock[0])
            return answers(len(asked))

        def sleep(s):
            clock[0] += s
        me = (os.getpid(), 77)
        with mock.patch.object(selfprotect, "ask_gate", ask), mock.patch.object(treeops.time, "sleep", sleep), \
                mock.patch.object(treeops.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 77)), \
                mock.patch.object(selfprotect, "_systemd_show", lambda u, props: {"ActiveState": unit}), \
                mock.patch.object(bpflsm, "secret_sets", lambda *a: ["/s"]), \
                mock.patch.object(bpflsm, "trees_closed_to", lambda p, who, roles: closed and who == me and set(roles) == {
                    bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE, bpflsm.ROLE_RELAY}):
            return treeops._ask_gate({}), clock[0] - 1000.0, len(asked)

    def test_who_leaves_while_it_is_being_looked_at_is_not_known_again(self):
        """Un hilo pregunta si el gate conoce a este proceso justo cuando se va: la respuesta de antes ya no vale."""
        def known(_wait):
            treeops.leaving()
            return True
        with mock.patch.object(treeops, "_known", [0]), mock.patch.object(treeops, "_left", [0]), \
                mock.patch.object(treeops.os, "geteuid", lambda: 0, create=True), mock.patch.object(treeops.os.path, "exists", lambda p: True), \
                mock.patch.object(selfprotect, "in_own_unit", lambda u: False), mock.patch.object(selfprotect, "known_to_gate", known):
            self.assertFalse(treeops._direct())
            self.assertEqual(treeops._known, [0])

    def test_what_is_set_aside_does_not_wait_for_what_is_being_removed(self):
        """RestSpool: mientras el gate contesta si el fichero se puede quitar, otro hilo sigue apartando; y lo leído no se da dos
        veces aunque no se pudiera quitar."""
        with tempfile.TemporaryDirectory() as d, mock.patch.object(config, "run_dir", lambda: Path(d)):
            sp = config.RestSpool("x.jsonl")
            sp.add(1)

            def leave(what, p):
                self.assertTrue(sp.add(2))                    # sin el cerrojo tomado
                return True
            with mock.patch.object(treeops, "_ask_first", leave):
                self.assertEqual(sp.take(), [1])
            self.assertEqual((sp.pending(), sp.peek()), (True, [2]))
            with mock.patch.object(treeops, "_ask_first", side_effect=treeops.Refused("x", "wait")):
                self.assertEqual((sp.take(), sp.take(), sp.pending()), ([2], [], False))
                sp.add(3)
                self.assertEqual((sp.pending(), sp.peek()), (True, [3]))
                self.assertTrue(sp.give_back([4]))
            self.assertEqual((sp.take(), os.listdir(d)), ([4, 3], []))
            sp.add(5)
            self.assertTrue(sp.keep([]))
            self.assertEqual(os.listdir(d), [])

    def test_a_gate_that_restarts_is_waited_for_and_asked_again(self):
        """Mientras el gate se reinicia no contesta y sus árboles siguen cerrados: lo que se intentara se negaría."""
        with mock.patch.object(treeops, "_no_back", [None]):
            # calla, luego contesta sin tener aún su conjunto, luego mira quién pregunta, y vale
            r = self._while_it_restarts(lambda n: None if n < 60 else {"ok": False, "why": "set"} if n < 70 else
                                        {"ok": False, "why": "wait"} if n < 75 else {"ok": True})
            self.assertEqual((r[0], r[2]), (None, 75))
            self.assertGreater(r[1], treeops.WAIT_S)
            self.assertEqual(self._while_it_restarts(lambda n: None if n < 9 else {"ok": False, "why": "grant"})[0], "grant")

    def test_it_is_not_waited_for_when_nobody_is_coming_or_nothing_is_closed(self):
        for kw in ({"unit": "inactive"}, {"unit": "failed"}, {"unit": ""}, {"closed": False}):
            with self.subTest(**kw), mock.patch.object(treeops, "_no_back", [None]):
                self.assertEqual(self._while_it_restarts(lambda n: None, **kw), (None, 0.0, 1))

    def test_that_wait_is_bounded_and_not_repeated_for_each_file(self):
        with mock.patch.object(treeops, "_no_back", [None]):
            why, waited, _n = self._while_it_restarts(lambda n: None)
            self.assertIsNone(why)                       # se intenta: si se niega, el error lo ve quien llamó
            self.assertLessEqual(abs(waited - treeops.BACK_S), 0.5)
            self.assertEqual(self._while_it_restarts(lambda n: None)[1:], (0.0, 1))
        self.assertLess(treeops.BACK_S, 60)

    def test_without_its_socket_it_is_direct_only_if_there_is_no_set(self):
        mock.patch.stopall()
        for sets, want in (([], True), (["/s"], False)):
            with mock.patch.object(treeops.os, "geteuid", lambda: 0), mock.patch.object(treeops, "_known", [0]), \
                    mock.patch.object(selfprotect, "SOCK", str(self.d / "no")), \
                    mock.patch.object(bpflsm, "secret_sets", lambda *a, sets=sets: sets), \
                    mock.patch.object(selfprotect, "in_own_unit", lambda u: False):
                self.assertIs(treeops._direct(), want)

    def test_outside_the_places_of_arx_nothing_is_asked(self):
        other = self.d / "otro"
        other.write_text("x")
        with mock.patch.object(treeops, "_ask_gate", lambda *a: self.fail("fuera de Arx no se pide")):
            self.assertTrue(treeops.remove(other))

    def test_a_directory_with_something_inside_asks_nothing(self):
        with mock.patch.object(treeops, "_ask_gate", lambda *a: self.fail("no se va a quitar")):
            with self.assertRaises(OSError) as e:
                treeops.rmdir(self.f.parent)
        self.assertEqual(e.exception.errno, errno.ENOTEMPTY)

    def test_a_unit_is_authorized_by_its_name_and_its_content(self):
        units = Path(os.path.realpath(self.d)) / "system"
        (units / "arx.service.d").mkdir(parents=True)
        asked = []
        with mock.patch.object(treeops, "UNIT_DIRS", (str(units),)), \
                mock.patch.object(treeops, "_ask_gate", lambda req: asked.append(req)):
            for path in (units / "arx.service", units / "arx.service.d" / "60-x.conf"):
                with self.subTest(path=path):
                    safepath.put(str(path), "[Unit]", 0o644)
                    self.assertEqual(path.read_text(), "[Unit]")
                    req = asked.pop()
                    self.assertEqual((req["op"], req["path"], req["sha256"]),
                                     ("tree_replace", str(path), hashlib.sha256(b"[Unit]").hexdigest()))
                    self.assertEqual(os.path.dirname(req["tmp"]), str(units))
            safepath.put(str(units / "nginx.service"), "[Unit]", 0o644)
            self.assertEqual(asked, [])
        with mock.patch.object(treeops, "UNIT_DIRS", (str(units),)), \
                mock.patch.object(treeops, "_ask_gate", lambda req: "grant"):
            with self.assertRaises(PermissionError):
                safepath.put(str(units / "arx.service"), "otra", 0o644)
        self.assertEqual((units / "arx.service").read_text(), "[Unit]")
        self.assertEqual(sorted(os.listdir(units)), ["arx.service", "arx.service.d", "nginx.service"])

    def test_the_pause_goes_on_if_it_could_not_be_removed(self):
        with mock.patch.object(pause, "_record", lambda *a, **k: self.fail("no ha terminado")), \
                mock.patch.object(pause, "_notify", lambda *a, **k: self.fail("no ha terminado")), \
                mock.patch.object(treeops, "_ask_gate", lambda req: "grant"):
            config.write_json(pause._path(), {"until": time.time() - 5, "at": 1, "by": "x"})
            self.assertIsNone(pause.active())
            with mock.patch.object(pause, "active", lambda now=None: {"until": 1}):
                ok, text = pause.end("x")
        self.assertFalse(ok)
        self.assertIn("pause.json", text)

    def test_learn_and_uninstall_say_what_they_could_not_remove(self):
        import contextlib
        import io
        from arx.modules import baseline, service
        out = io.StringIO()
        config.write_json(baseline._auto_path(), {"started": 1})
        with mock.patch.object(treeops, "_ask_gate", lambda req: "grant"), contextlib.redirect_stdout(out):
            self.assertEqual(baseline.auto_cancel(), 1)
            left = []
            service._taken(baseline._auto_path(), left)
        self.assertIn(baseline._auto_path().name, out.getvalue())
        self.assertIn("está parado", out.getvalue())
        self.assertEqual(len(left), 1)
        self.assertTrue(baseline._auto_path().exists())

    def test_only_the_units_that_went_are_forgotten(self):
        from arx.modules import service
        stays, goes = self.d / "arx-learn.timer", self.d / "arx-learn.service"
        stays.write_text("[Timer]")
        goes.write_text("[Service]")
        forgot, left = [], []

        def taken(path, left, rmdir=False):
            left.append(str(path)) if path == str(stays) else os.unlink(path)
        with mock.patch.object(service, "AUTO_TIMER_PATH", str(stays)), \
                mock.patch.object(service, "AUTO_SERVICE_PATH", str(goes)), \
                mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "systemctl", lambda *a, **k: None), \
                mock.patch.object(service, "_taken", taken), \
                mock.patch.object(service, "_seal_extra", lambda paths, add: forgot.append((list(paths), add))):
            service.remove_auto_timer(left)
        self.assertEqual((left, forgot), ([str(stays)], [([str(goes), str(stays)], False), ([str(stays)], True)]))

    def test_what_is_not_there_or_has_others_files_is_not_left(self):
        from arx.modules import service
        left, d = [], self.d / "x.d"
        d.mkdir()
        (d / "otro.conf").write_text("")
        service._taken(self.d / "nada", left)
        service._taken(d, left, rmdir=True)
        self.assertEqual(left, [])

    def test_the_orders_that_write_units_ask_for_an_account_first(self):
        import argparse
        from arx import cli
        from arx.modules import baseline, service
        asked = []
        no = mock.patch.object(cli, "_account_ok", lambda perm, what: asked.append((perm, what)) or False)
        with no, mock.patch.object(service, "needs_account", lambda: True), \
                mock.patch.object(service, "run", lambda *a, **k: self.fail("sin cuenta")), \
                mock.patch.object(baseline, "auto_start", lambda **k: self.fail("sin cuenta")), \
                mock.patch.object(baseline, "load", lambda: None):
            self.assertEqual(cli.cmd_learn(argparse.Namespace(auto=True, days=None, status=False)), 1)
            self.assertEqual(cli.cmd_service(argparse.Namespace(saction="refresh-maintenance")), 1)
        self.assertEqual(asked, [("configure", "learn --auto"), ("configure", "service refresh-maintenance")])

    def test_a_whole_directory_from_the_bottom_up(self):
        d = self.d / "c" / "sigma"
        (d / "a").mkdir(parents=True)
        (d / "a" / "x.yml").write_text("x")
        (d / "y.yml").write_text("y")
        (d / "enlace").symlink_to(self.d / "s")
        self.assertTrue(treeops.rmtree(d))
        self.assertFalse(d.exists())
        self.assertTrue((self.d / "s").exists())                  # un enlace se quita, no se sigue



class TheTemporariesOfAWrite(_Dirs):
    """Lo que Arx escribe en sus árboles nace en el .arx-tmp del árbol y de ahí sale por el rename: si una escritura se
    corta, lo que queda se borra ahí sin pedir nada (y a .arx-tmp no entra nada de fuera)."""

    def test_a_json_write_makes_its_temporary_in_the_trees_tmp(self):
        seen = []
        real = os.replace

        def replace(src, dst, *a, **k):
            seen.append((str(src), str(dst)))
            return real(src, dst, *a, **k)
        target = self.d / "c" / "remote.json"
        with mock.patch.object(config.os, "replace", replace):
            config.write_json(target, {"a": 1})
        (src, dst), = [x for x in seen if x[1] == str(target)]
        self.assertTrue(treeops.in_tmp(src), src)
        self.assertEqual(config.read_json(target, None), {"a": 1})
        self.assertEqual(os.listdir(Path(os.path.realpath(self.d / "c")) / treeops.TMP_NAME), [])

    def test_another_filesystem_inside_the_tree_writes_next_to_the_file(self):
        real, n = os.replace, []

        def replace(src, dst, *a, **k):
            n.append(src)
            if len(n) == 1:
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            return real(src, dst, *a, **k)
        target = self.d / "s" / "baseline.json"
        with mock.patch.object(config.os, "replace", replace):
            config.write_json(target, {"b": 2})
        self.assertEqual(config.read_json(target, None), {"b": 2})
        self.assertEqual(Path(n[1]).parent, target.parent)

    def test_orphans_of_a_dead_writer_are_cleaned_in_the_trees_tmp(self):
        d = treeops.tmp_dir(self.d / "s" / "x.json")
        orphan = d / ".x.json.999999.0123abcd.tmp"
        orphan.write_text("medio")
        with mock.patch.object(config.os, "kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError())):
            self.assertGreaterEqual(config.clean_orphan_temps(), 1)
        self.assertFalse(orphan.exists())


class ACorruptFileWhenTheKernelWillNotMoveIt(_Dirs):
    """A una orden el núcleo no le deja mover un fichero de un árbol a otro nombre (sería quitarlo de su sitio): el
    fichero dañado se aparta como copia y lo bueno de su .bak lo sustituye por el rename de siempre."""

    def test_the_copy_aside_and_the_backup_put_back(self):
        target = self.d / "c" / "remote.json"
        config.write_json(target, {"ok": 1})
        config.write_json(target, {"ok": 2})
        if not target.with_name("remote.json.bak").exists():
            target.with_name("remote.json.bak").write_text('{"ok": 1}')
        target.write_text("{roto")
        real = os.replace

        def replace(src, dst, *a, **k):
            if str(src) == str(target):
                raise PermissionError(errno.EPERM, "Operation not permitted")
            return real(src, dst, *a, **k)
        with mock.patch.object(config.os, "replace", replace), \
                mock.patch.object(config, "_managed", lambda p: True):
            got = config.read_json(target, None)
        self.assertEqual(got, {"ok": 1})
        asides = [n for n in os.listdir(target.parent) if n.startswith("remote.json.corrupt-")]
        self.assertEqual(len(asides), 1)
        self.assertEqual((target.parent / asides[0]).read_text(), "{roto")
        self.assertEqual(config.read_json(target, None), {"ok": 1})


class SafepathReplacesFromTheTreesTmp(_Dirs):
    def test_a_file_of_a_tree_comes_from_its_tmp_and_one_outside_from_its_side(self):
        from arx.modules import safepath
        seen = []
        real = os.rename

        def rename(src, dst, *a, src_dir_fd=None, dst_dir_fd=None, **k):
            seen.append(tuple((s.st_dev, s.st_ino) for s in (os.fstat(src_dir_fd), os.fstat(dst_dir_fd))))
            return real(src, dst, *a, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, **k)
        inside = self.d / "s" / "arx.service"
        outside = self.d / "fuera.conf"
        with mock.patch.object(safepath.os, "rename", rename):
            self.assertEqual(safepath.replace_file(str(inside), b"[Unit]\n", 0o644), "ok")
            self.assertEqual(safepath.replace_file(str(outside), b"x\n", 0o644), "ok")
        (src_in, dst_in), (src_out, dst_out) = seen
        self.assertNotEqual(src_in, dst_in)               # el temporal, en otro directorio: el .arx-tmp del árbol
        self.assertEqual(src_out, dst_out)                # fuera de los árboles, junto al fichero
        self.assertEqual(inside.read_text(), "[Unit]\n")
        self.assertEqual(os.listdir(treeops.tmp_dir(inside)), [])


class AsksForTheTreesWithoutTouchingThem(_Dirs):
    """Saber si una ruta es de un árbol no crea sus directorios ni depende de que estén: escribir en /run (la nota de
    que el gate pierde de vista su estado) tiene que poder hacerse justo cuando el de estado falta."""

    def test_a_missing_state_directory_does_not_stop_a_write_elsewhere(self):
        gone = self.d / "sin-montar" / "estado"
        out = self.d / "run" / "nota.json"
        out.parent.mkdir()
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(gone)}), \
                mock.patch.object(config, "state_dir", side_effect=SystemExit("no está")):
            self.assertIn(os.path.realpath(gone), treeops.trees())
            config.write_json(out, {"ok": 1})
        self.assertEqual(config.read_json(out, None), {"ok": 1})
        self.assertFalse(gone.parent.exists())

    def test_as_root_the_places_are_the_systems_even_if_they_are_not_there(self):
        env = {k: v for k, v in os.environ.items() if k not in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(config.os, "geteuid", lambda: 0), \
                mock.patch.object(config, "_dirs", {}):
            self.assertEqual([str(config.standing_config_dir()), str(config.standing_state_dir())],
                             ["/etc/arx", "/var/lib/arx"])


class TheBackupOfAFileOfATree(_Dirs):
    """El .bak de un fichero crítico es la versión anterior; un fichero que aún no existe no la tiene, y no es un fallo
    (su primera copia se hace al acabar de escribirlo)."""

    def test_the_first_write_of_a_file_says_nothing_and_leaves_its_copy(self):
        target = self.d / "c" / "config.json"
        with mock.patch.object(config, "say_unwritten") as said:
            config.write_json(target, {"ok": 1})
            before = target.read_bytes()
            self.assertEqual(target.with_name("config.json.bak").read_bytes(), before)
            config.write_json(target, {"ok": 2})
        said.assert_not_called()
        self.assertEqual(target.with_name("config.json.bak").read_bytes(), before)

    def test_a_backup_that_does_not_reach_the_disk_is_said(self):
        target = self.d / "c" / "config.json"
        config.write_json(target, {"ok": 1})
        with mock.patch.object(config, "write_file", side_effect=OSError(errno.ENOSPC, "No space left on device")), \
                mock.patch.object(config, "say_unwritten") as said:
            config._keep_backup(target)
        self.assertEqual(said.call_count, 1)


class TheGuardiansMaintenanceWork(unittest.TestCase):
    """Lo que el guardián lanza en el slice de mantenimiento (vulns, learn…, en un scope arx-maint-<guardián>-…) borra
    como el guardián: el gate lo comprueba por su scope y subiendo por sus padres hasta el proceso del guardián."""

    def check(self, cg, parents, guard=1111):
        tree = dict(parents)
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cg), \
                mock.patch.object(selfprotect, "_procs_of", lambda unit, root=None: [guard]), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (tree[pid], 5) if pid in tree else None):
            return selfprotect.maintenance_child(7777)

    def test_its_scope_and_its_lineage(self):
        cg = "/arx.slice/arx-maintenance.slice/arx-maint-1111-123456-3.scope"
        self.assertTrue(self.check(cg, {7777: 1111}))
        self.assertTrue(self.check(cg, {7777: 5555, 5555: 1111}))       # un hijo de lo que lanzó

    def test_not_another_scope_another_guardian_or_not_its_child(self):
        self.assertFalse(self.check("/user.slice/session-2.scope", {7777: 1111}))
        self.assertFalse(self.check("/arx.slice/arx-maint-2222-1-1.scope", {7777: 1111}))
        self.assertFalse(self.check("/arx.slice/arx-maint-1111-1-1.scope", {7777: 1}))

if __name__ == "__main__":
    unittest.main()
