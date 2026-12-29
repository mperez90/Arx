"""0.1.2 · la bajada con permiso para también al vigía del DNS, a la primera.

La causa (c7v-d13, lote7): el vigía corre con CAP_NET_ADMIN y nada más, y no se deja volcar, como el gate. El núcleo no
le deja leer el ejecutable de un proceso que no se deja volcar o que tiene capacidades que él no tiene: ni el del gate
ni el de otro vigía. Así, `ask_gate` no daba nunca con el gate (_main_pid lee su programa) y el vigía no podía
preguntarle por el permiso de la bajada: juzgándola él, sin leer el paquete, le parecía una retirada sin permiso, negaba
el SIGTERM (un aviso alto por cada segundo de espera) y el núcleo no dejaba matarlo. El relevo tampoco reconocía al otro
vigía, y los dos se quedaban en el cgroup, con memoria para uno.

Ahora: quien no puede leer el programa de otro (sin CAP_SYS_PTRACE) comprueba lo que sí ve (el proceso principal que
systemd tiene en el cgroup de la unidad, con la orden de la unidad, nacido con este arranque); el permiso que usó el
guardián queda atado a la transacción que lo usa; la negativa se dice una vez; y la unidad tiene memoria para dos
mientras dura el relevo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import dnsearly, selfprotect  # noqa: E402
from test_0112_bajada_vuelta import BORN, MANAGER, _RoundTrip  # noqa: E402

GATE, WATCH, OLD_WATCH = 4242, 5151, 5050
GATE_CG = "/arx.slice/arx-gate.service"
WATCH_CG = "/arx.slice/arx-dnsearly.service"
GATE_ARGV = ["/usr/bin/python3", "/usr/lib/arx/arx.pyz", "gate", "run"]
WATCH_ARGV = ["/usr/bin/python3", "/usr/lib/arx/arx.pyz", "service", "dns-watch"]


def _hidden_exe(path):
    """Lo que hace el núcleo con quien no tiene CAP_SYS_PTRACE: el ejecutable de un proceso de Arx no se lee."""
    raise PermissionError(13, "Permission denied", path)


class _Capless(unittest.TestCase):
    """El vigía del DNS en su aislamiento: sin CAP_SYS_PTRACE, y el gate (o el otro vigía) con su ejecutable escondido."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-capless-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.procs = {GATE: (GATE_ARGV, GATE_CG), WATCH: (WATCH_ARGV, WATCH_CG), OLD_WATCH: (WATCH_ARGV, WATCH_CG)}
        self.main = {"arx-gate.service": GATE, "arx-dnsearly.service": WATCH}
        real_open = open

        def fake_open(path, *a, **k):
            p = str(path)
            if p == "/proc/self/status":         # el vigía: CAP_NET_ADMIN (12) y nada más
                f = os.path.join(self.d, "self.status")
                with real_open(f, "w") as out:
                    out.write("Name:\tpython3\nCapEff:\t0000000000001000\n")
                return real_open(f, *a, **k)
            for pid, (argv, _cg) in self.procs.items():
                if p == f"/proc/{pid}/cmdline":
                    f = os.path.join(self.d, f"{pid}.cmdline")
                    with real_open(f, "wb") as out:
                        out.write(b"\0".join(x.encode() for x in argv) + b"\0")
                    return real_open(f, *a, **k)
            return real_open(path, *a, **k)
        for p in (mock.patch.object(selfprotect.os, "readlink", _hidden_exe),
                  mock.patch("builtins.open", fake_open),
                  mock.patch.object(selfprotect, "_systemd_main", lambda unit: self.main.get(unit)),
                  mock.patch.object(selfprotect, "_stat", lambda pid: (1, 5000) if pid in self.procs else None),
                  mock.patch.object(selfprotect, "_proc_cgroup",
                                    lambda pid: self.procs[pid][1] if pid in self.procs else None),
                  mock.patch.object(selfprotect, "systemd_unit_cgroup",
                                    lambda unit: {"arx-gate.service": GATE_CG,
                                                  "arx-dnsearly.service": WATCH_CG}.get(unit)),
                  mock.patch.object(selfprotect, "_unit_times", lambda unit: (40.0, 41.0, "notify")),
                  mock.patch.object(selfprotect, "_clk_tck", lambda: 100),
                  mock.patch.object(selfprotect, "_suspended", lambda: 0.0),
                  mock.patch.object(selfprotect.arxprog, "arx_args",
                                    lambda argv: list(argv[2:]) if argv and argv[1:2] == ["/usr/lib/arx/arx.pyz"]
                                    else None),
                  mock.patch.object(selfprotect.arxprog, "runs_unit",
                                    lambda argv, unit: bool(argv) and argv == {"arx-gate.service": GATE_ARGV,
                                                                               "arx-dnsearly.service": WATCH_ARGV}
                                    .get(unit))):
            p.start()
            self.addCleanup(p.stop)


class TheDNSWatchFindsTheGateWithWhatItCanSee(_Capless):
    def test_the_full_check_cannot_read_the_gate(self):
        """La causa: lo de siempre lee el programa del gate, y desde el vigía el núcleo no lo deja."""
        self.assertIsNone(selfprotect._arx_argv(GATE))
        self.assertIsNone(selfprotect._main_pid("arx-gate.service"))
        self.assertTrue(selfprotect._exe_hidden(GATE))
        self.assertTrue(selfprotect._capless())

    def test_the_main_process_systemd_has_in_the_gates_cgroup(self):
        self.assertEqual(selfprotect.capless_main_pid("arx-gate.service"), GATE)

    def test_not_another_one(self):
        for change in (lambda: self.procs.__setitem__(GATE, (GATE_ARGV, "/system.slice/foo.service")),
                       lambda: self.procs.__setitem__(GATE, (["/usr/bin/python3", "/tmp/fake.py"], GATE_CG)),
                       lambda: self.main.__setitem__("arx-gate.service", None)):
            saved_p, saved_m = dict(self.procs), dict(self.main)
            change()
            with self.subTest(change=change):
                self.assertIsNone(selfprotect.capless_main_pid("arx-gate.service"))
            self.procs, self.main = saved_p, saved_m

    def test_without_knowing_when_the_unit_started_it_is_not_it(self):
        with mock.patch.object(selfprotect, "_unit_times", lambda unit: (None, None, "")):
            self.assertIsNone(selfprotect.capless_main_pid("arx-gate.service"))

    def test_one_born_before_this_start_of_the_unit_is_not_it(self):
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 100)):          # 1 s, antes de los 40 s
            self.assertIsNone(selfprotect.capless_main_pid("arx-gate.service"))

    def test_one_whose_program_can_be_read_is_judged_by_it(self):
        with mock.patch.object(selfprotect, "_exe_hidden", lambda pid: False), \
                mock.patch.object(selfprotect, "_arx_argv", lambda pid: None):
            self.assertIsNone(selfprotect._cmdline_argv(GATE), "un falso que se deja leer no pasa por su orden")

    def test_ask_gate_reaches_it(self):
        """De punta a punta: un gate de verdad (un socket en este proceso), al que el vigía llega por lo que ve."""
        path = os.path.join(self.d, "gate.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)
        self.addCleanup(srv.close)

        def serve():
            c, _ = srv.accept()
            with c:
                c.recv(4096)
                c.sendall(b'{"ok": true, "live": true, "what": "downgrade"}\n')
        threading.Thread(target=serve, daemon=True).start()
        self.main["arx-gate.service"] = os.getpid()
        self.procs[os.getpid()] = (GATE_ARGV, GATE_CG)
        with mock.patch.object(selfprotect, "_peer_pid", lambda s: os.getpid()):   # SO_PEERCRED, solo en Linux
            got = selfprotect.ask_gate({"op": "package_permitted"}, timeout=2.0, path=path)
        self.assertEqual(got, {"ok": True, "live": True, "what": "downgrade"})

    def test_a_process_with_the_capability_does_not_take_the_short_way(self):
        path = os.path.join(self.d, "gate.sock")
        open(path, "w").close()
        with mock.patch.object(selfprotect, "_capless", lambda status="/proc/self/status": False), \
                mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None), \
                mock.patch.object(selfprotect, "capless_main_pid", lambda unit: self.fail("no la usa")):
            self.assertIsNone(selfprotect.ask_gate({"op": "status"}, path=path))


class TheDNSWatchKnowsTheOtherWatch(_Capless):
    def test_the_old_one_recognises_the_new_one_for_the_handover(self):
        self.assertTrue(dnsearly.is_dns_watch(WATCH, main=True))
        self.assertTrue(dnsearly.is_dns_watch(OLD_WATCH))
        self.assertFalse(dnsearly.is_dns_watch(OLD_WATCH, main=True), "el principal es el nuevo")

    def test_not_one_outside_its_cgroup(self):
        self.procs[WATCH] = (WATCH_ARGV, "/user.slice/x.scope")
        self.assertFalse(dnsearly.is_dns_watch(WATCH, main=True))


class ThePermitTheGuardianUsedIsTiedToItsTransaction(_RoundTrip):
    """Si quien usa primero el permiso es el guardián (al pararse), queda atado a la transacción en marcha (su gestor de
    paquetes, por pid y nacimiento): el gate se la puede confirmar después al vigía del DNS."""

    def permit(self):
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez",
                                       "until": time.time() + 600, "used_at": None, "gate": True}

    def test_used_by_the_guardian_with_the_package_manager_running(self):
        self.start()
        self.permit()
        with mock.patch.object(selfprotect, "is_service", lambda pid: True), \
                mock.patch.object(selfprotect, "package_manager",
                                  lambda proc="/proc", strict=False: MANAGER if strict else None), \
                mock.patch.object(selfprotect, "_stat", self.stat):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
            by = self.k.permits["downgrade"]["used_by"]
            self.assertEqual((by["via"], by["via_pid"], by["via_born"]), ("arx", MANAGER, BORN))
            self.assertEqual(self.ask({"op": "package_permitted"}), {"ok": True, "live": True, "what": "downgrade"})

    def test_used_by_the_guardian_first_and_asked_later_from_the_transaction(self):
        self.start()
        self.permit()
        with mock.patch.object(selfprotect, "is_service", lambda pid: True), \
                mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: None), \
                mock.patch.object(selfprotect, "_boot_ticks", lambda: BORN + 10), \
                mock.patch.object(selfprotect, "_stat", self.stat):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
        self.assertNotIn("via_pid", self.k.permits["downgrade"]["used_by"])
        self.assertEqual([e["action"] for e in self.k.events if e["action"] == "self_permit_unbound"],
                         ["self_permit_unbound"], "dicho: sin un gestor único, no se ata a nada")
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat), \
                mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: MANAGER):
            self.assertEqual(self.ask({"op": "package_permitted"}), {"ok": True, "live": False})
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
            self.assertEqual(self.ask({"op": "package_permitted"}), {"ok": True, "live": True, "what": "downgrade"})
        self.assertEqual(sum(1 for e in self.k.events if e["action"] == "self_permit_used"), 1, "avisado una vez")


class OnlyTheOneRealManagerOfRootIsBound(_RoundTrip):
    """V1/V2 (revisión): una cuenta cualquiera con `exec -a dpkg sleep infinity --remove arx` no se queda con la
    transacción; ni otro dpkg de verdad aparte, nacido después de usarse el permiso."""

    def test_by_its_real_program_and_root_and_only_if_it_is_the_only_one(self):
        from arx.modules import upgrade_permit as up
        procs = {"1200": (False, False), "4321": (True, True)}       # (de root, gestor de verdad)
        with mock.patch.object(selfprotect.os, "listdir", lambda proc: list(procs)), \
                mock.patch.object(selfprotect, "_is_arx_manager", lambda proc, p: True), \
                mock.patch.object(selfprotect, "_root_owned", lambda proc, p: procs[p][0]), \
                mock.patch.object(selfprotect, "_exe_argv", lambda pid: ("/usr/bin/dpkg", ["dpkg"])), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, BORN)), \
                mock.patch.object(up, "_manager_idents", lambda: set()), \
                mock.patch.object(up, "_real_manager", lambda proc, p, argv, idents=None: procs[p][1]):
            self.assertEqual(selfprotect.package_manager(strict=True), 4321, "no el sleep de ana")
            procs["1300"] = (True, True)
            self.assertIsNone(selfprotect.package_manager(strict=True), "dos: ninguno")

    def chain(self, arx_args):
        """apt (4000) lanza dpkg (4001); `arx_args`: cuáles llevan «arx» en su orden. Otro dpkg suelto (5000), aparte."""
        from arx.modules import upgrade_permit as up
        parents = {4000: 1, 4001: 4000, 5000: 1}
        return (mock.patch.object(selfprotect.os, "listdir", lambda proc: [str(p) for p in parents]),
                mock.patch.object(selfprotect, "_is_arx_manager", lambda proc, p: int(p) in arx_args),
                mock.patch.object(selfprotect, "_root_owned", lambda proc, p: True),
                mock.patch.object(selfprotect, "_exe_argv", lambda pid: ("/usr/bin/dpkg", ["dpkg"])),
                mock.patch.object(selfprotect, "_stat", lambda pid: (parents[pid], BORN) if pid in parents else None),
                mock.patch.object(up, "_manager_idents", lambda: set()),
                mock.patch.object(up, "_real_manager", lambda proc, p, argv, idents=None: int(p) in parents))

    def test_apt_and_its_dpkg_are_one_transaction(self):
        """V5: «apt remove arx» o «apt install ./arx_….deb» (los dos llevan arx) y «apt install arx=…» (solo dpkg):
        una sola transacción, la de apt, que vive toda ella. Dos cadenas distintas, ninguna."""
        import contextlib
        with contextlib.ExitStack() as stack:
            for p in self.chain({4000, 4001}):          # «apt remove arx», un .deb local, «apt install arx=…»
                stack.enter_context(p)
            self.assertEqual(selfprotect.package_manager(strict=True), 4000)
        self.assertTrue(selfprotect.re.search(r"(?:^|[/_\s])arx(?:[_.:=\s-]|$)", "arx=0.1.1"))
        with contextlib.ExitStack() as stack:
            for p in self.chain({4000, 4001, 5000}):
                stack.enter_context(p)
            self.assertIsNone(selfprotect.package_manager(strict=True), "otro dpkg aparte: dos cadenas")

    def test_a_daemon_that_does_not_go_away_is_not_the_outer_one(self):
        """packagekitd (sin Arx en su orden) lanza el dpkg: el de fuera es el dpkg, que acaba con la transacción."""
        import contextlib
        with contextlib.ExitStack() as stack:
            for p in self.chain({4001}):
                stack.enter_context(p)
            self.assertEqual(selfprotect._outer_manager(4001), 4001)
        with contextlib.ExitStack() as stack:
            for p in self.chain({4000, 4001}):
                stack.enter_context(p)
            self.assertEqual(selfprotect._outer_manager(4001), 4000, "apt con Arx en su orden, sí")

    def test_bound_later_from_the_script_under_dpkg_to_apt(self):
        import contextlib
        from arx.modules import upgrade_permit as up
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez", "until": time.time() + 600,
                                       "used_at": time.time(), "used_tick": BORN + 1, "gate": True,
                                       "used_by": {"via": "arx"}}
        with contextlib.ExitStack() as stack:
            for p in self.chain({4000, 4001}):
                stack.enter_context(p)
            stack.enter_context(mock.patch.object(up, "asking_manager", lambda pid: ("/usr/bin/dpkg", 4001)))
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
        self.assertEqual(self.k.permits["downgrade"]["used_by"]["via_pid"], 4000, "el de fuera: apt")

    def test_not_one_born_after_the_permit_was_used_nor_with_another_one_alive(self):
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez", "until": time.time() + 600,
                                       "used_at": time.time(), "used_tick": BORN - 1, "gate": True,
                                       "used_by": {"via": "arx"}}
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat), \
                mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: MANAGER):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
        self.assertNotIn("via_pid", self.k.permits["downgrade"]["used_by"], "nació después de usarse")
        self.k.permits["downgrade"]["used_tick"] = BORN + 1
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat), \
                mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: None):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
        self.assertNotIn("via_pid", self.k.permits["downgrade"]["used_by"], "no es el único gestor de verdad")


class WithoutAPermitItIsSaidOnce(unittest.TestCase):
    def test_the_refusal_is_recorded_once_while_systemd_waits(self):
        from arx.modules import upgrade_permit as up
        said = []
        p = selfprotect.StopPolicy({"protect": {"enabled": True}}, record=lambda e: None, unit="arx-dnsearly.service",
                                   ask=lambda req, **kw: {"ok": True, "live": False} if req.get("op") ==
                                   "package_permitted" else {"ok": True, "accounts": True, "permit": None},
                                   gate_vouches=True)
        ticks = iter(range(10_000))
        left = []
        from arx import accounts
        with mock.patch.object(accounts, "governed", lambda *a, **k: True), \
                mock.patch.object(accounts, "gate_silent", lambda *a, **k: False), \
                mock.patch.object(selfprotect, "exit_now", lambda *a, **k: left.append(a)), \
                mock.patch.object(selfprotect, "guardian_leave_secrets", lambda why: None), \
                mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: 900), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 777)), \
                mock.patch.object(selfprotect.os.path, "exists", lambda path: path == selfprotect.PLANNED_STOP), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True), \
                mock.patch.object(up, "transaction_packages", lambda strict=False: []), \
                mock.patch.object(up, "_record", lambda kind, sev, detail, **extra: said.append(kind)), \
                mock.patch.object(up, "_say", lambda *a, **k: None), \
                mock.patch.object(up, "refused_here", lambda: False), \
                mock.patch.object(selfprotect, "systemd_jobs", lambda run=None, fresh=False: [{"unit": "arx-dnsearly.service",
                                                                         "type": "stop"}]), \
                mock.patch.object(selfprotect, "stop_pending", lambda jobs, unit: True), \
                mock.patch.object(selfprotect, "shutting_down", lambda *a, **k: False), \
                mock.patch.object(selfprotect, "STOP_RECHECK_MAX_S", 0.2), \
                mock.patch.object(p, "_woken", lambda t: next(ticks) > 20):
            self.assertFalse(p.handle())
        self.assertEqual(said, ["upgrade_refused"], "una vez, no una por cada segundo de espera")
        self.assertEqual(p.refused, 1)
        self.assertEqual(left, [], "negado: no se va")

    def test_another_transaction_while_it_waits_is_said(self):
        from arx.modules import upgrade_permit as up
        said, targets = [], [[]]
        p = selfprotect.StopPolicy({"protect": {"enabled": True}}, record=lambda e: None, unit="arx-dnsearly.service",
                                   ask=lambda req, **kw: {"ok": True, "live": False} if req.get("op") ==
                                   "package_permitted" else {"ok": True, "accounts": True, "permit": None},
                                   gate_vouches=True)
        from arx import accounts
        with mock.patch.object(accounts, "governed", lambda *a, **k: True), \
                mock.patch.object(accounts, "gate_silent", lambda *a, **k: False), \
                mock.patch.object(selfprotect.os.path, "exists", lambda path: path == selfprotect.PLANNED_STOP), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True), \
                mock.patch.object(selfprotect, "package_manager", lambda proc="/proc", strict=False: 900), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 777)), \
                mock.patch.object(selfprotect, "shutting_down", lambda *a, **k: False), \
                mock.patch.object(up, "transaction_packages", lambda strict=False: targets[0]), \
                mock.patch.object(up, "_record", lambda kind, sev, detail, **extra: said.append(extra.get("what"))), \
                mock.patch.object(up, "_say", lambda *a, **k: None), \
                mock.patch.object(up, "refused_here", lambda: False), \
                mock.patch.object(up, "is_downgrade", lambda v: True):
            self.assertIsNone(p.decide())
            p._rechecking = True
            self.assertIsNone(p.decide())
            targets[0] = [("/var/cache/apt/archives/arx_0.1.0_all.deb", "0.1.0")]   # otra: una bajada a otra versión
            self.assertIsNone(p.decide())
        self.assertEqual(said, ["remove", "downgrade"], "la misma, una vez; otra distinta, también se dice")


class TheUnitHasRoomForTwo(unittest.TestCase):
    def test_during_the_handover(self):
        import re
        text = dnsearly.unit_text("/usr/bin/arx")
        mx = int(re.search(r"^MemoryMax=(\d+)M$", text, re.M).group(1))
        self.assertGreaterEqual(mx, 256)
        floor = selfprotect.LIMIT_MIN["arx-dnsearly.service"]
        self.assertGreaterEqual(floor["MemoryMax"], 2 * floor["MemoryHigh"], "ni con topes puestos por una cuenta")


if __name__ == "__main__":
    unittest.main()
