"""0.1.2 · pista «cuentas» · revisión, bloque 2 (S2) y verificación (S-N1, S-N2, S-N4, S-N6): quién es el guardián y
quién el gate.

Hasta la revisión, «Arx» era todo pid que estuviera en el cgroup de arx.service o arx-gate.service. Después, el MainPID de
systemd y su descendencia, filtrados por el cgroup. La verificación encontró:
  · N1: root manda `MAINPID=<suyo>` a systemd (con las credenciales del guardián) y pasa por Arx. systemd mueve con eso
    ExecMainStartTimestamp, así que lo que se coteja es el arranque de la UNIDAD (InactiveExitTimestampMonotonic), que no
    se mueve, que no haya un guardián más antiguo vivo, y el gate recuerda al que aceptó;
  · N2: sacar al guardián de su cgroup lo dejaba sin protección: el linaje se sigue por /proc, no por el cgroup;
  · N4: un hijo del guardián (nft con un ld.so.preload) tenía permisos de servicio y podía trazar al gate;
  · N6: el hijo de pid 1 se mete él mismo en el cgroup antes del exec: negar cgroup.procs rompía los rearranques.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, selfprotect  # noqa: E402

GUARD_ARGV = ["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "guard", "--enforce"]
GATE_ARGV = ["/usr/bin/python3.12", "/usr/bin/arx", "gate", "run"]
TCK = 100


class FakeProcs:
    """/proc y systemd de mentira: pid → (ppid, comienzo en ticks, exe, argv); MainPID y arranque de cada unidad;
    miembros del cgroup; el cgroup de cada proceso."""

    def __init__(self):
        self.procs = {1: (0, 1, "/usr/lib/systemd/systemd", ["/sbin/init"])}
        self.main = {}
        self.started = {}         # unidad → InactiveExitTimestampMonotonic en segundos
        self.members = {}
        self.cgroup = {}

    def add(self, pid, ppid, exe="/usr/bin/python3.12", argv=GUARD_ARGV, start=None):
        self.procs[pid] = (ppid, start if start is not None else pid * 10, exe, argv)

    def patches(self):
        def stat(pid):
            p = self.procs.get(pid)
            return (p[0], p[1]) if p else None

        def ident(pid):
            p = self.procs.get(pid)
            return (p[2], p[3]) if p else None

        def children(pid):
            return [c for c, p in self.procs.items() if p[0] == pid and c != pid]
        return (mock.patch.object(selfprotect, "_stat", stat), mock.patch.object(selfprotect, "_exe_argv", ident),
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: self.main.get(unit)),
                mock.patch.object(selfprotect, "_unit_started", lambda unit: self.started.get(unit)),
                mock.patch.object(selfprotect, "_children", children),
                mock.patch.object(selfprotect, "_all_pids", lambda: list(self.procs)),
                mock.patch.object(selfprotect, "_clk_tck", lambda: TCK),
                mock.patch.object(selfprotect, "_suspended", lambda: 0.0),
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: self.cgroup.get(pid)),
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit, root=None: list(self.members.get(unit, []))))


class _Base(unittest.TestCase):
    def setUp(self):
        selfprotect._main_cache.clear()
        selfprotect._forged.clear()
        self.addCleanup(selfprotect._main_cache.clear)
        self.addCleanup(selfprotect._forged.clear)
        self.f = FakeProcs()
        self.f.add(500, 1, start=5000)                        # el guardián: lo arrancó systemd a los 50 s
        self.f.add(501, 500, exe="/usr/sbin/nft", argv=["nft", "-j", "list", "ruleset"], start=900000)
        self.f.add(600, 1, argv=GATE_ARGV, start=4000)        # el gate
        self.f.main = {"arx.service": 500, "arx-gate.service": 600}
        self.f.started = {"arx.service": 50.0, "arx-gate.service": 40.0}
        self.f.members = {"arx.service": [500, 501], "arx-gate.service": [600]}
        self.f.cgroup = {500: "/system.slice/arx.service", 501: "/system.slice/arx.service",
                         600: "/system.slice/arx-gate.service"}
        for p in self.f.patches():
            p.start()
            self.addCleanup(p.stop)


class TheServiceIsItsMainPidAndItsChildren(_Base):
    def test_the_guardian_and_what_it_launched(self):
        self.assertEqual(sorted(selfprotect._procs_of("arx.service")), [500, 501])
        self.assertEqual(selfprotect._procs_of("arx-gate.service"), [600])

    def test_a_pid_root_writes_into_cgroup_procs_is_not_arx(self):
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.f.members["arx.service"].append(777)
        self.assertNotIn(777, selfprotect._procs_of("arx.service"))
        self.assertNotIn(777, selfprotect.arx_procs())

    def test_nor_a_daemonized_one_whose_parent_is_pid_1(self):
        self.f.add(778, 1, argv=GUARD_ARGV)                   # se hace hijo de init y copia hasta los argumentos
        self.f.members["arx.service"].append(778)
        self.assertNotIn(778, selfprotect._procs_of("arx.service"))

    def test_a_main_pid_that_is_not_arx_is_nobody(self):
        """Un drop-in con otro ExecStart: el MainPID es de root, no de Arx."""
        self.f.add(500, 1, exe="/usr/bin/bash", argv=["/bin/bash", "-c", "nc -l 4444"], start=5000)
        self.assertEqual(selfprotect._procs_of("arx.service"), [])

    def test_a_recycled_main_pid_is_noticed(self):
        self.assertEqual(sorted(selfprotect._procs_of("arx.service")), [500, 501])
        self.f.add(500, 1, argv=GUARD_ARGV, start=99999)    # murió y otro proceso tomó su número
        self.f.main["arx.service"] = None
        self.assertEqual(selfprotect._procs_of("arx.service"), [])

    def test_systemd_is_asked_only_when_the_main_pid_changes_or_now_and_then(self):
        calls = []
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: calls.append(unit) or self.f.main.get(unit)):
            for _ in range(5):
                selfprotect._procs_of("arx.service", now=1000.0)
            self.assertEqual(calls, ["arx.service"])
            selfprotect._procs_of("arx.service", now=1000.0 + selfprotect.MAIN_RECHECK_S + 1)
        self.assertEqual(calls, ["arx.service"] * 2)


class N1_AForgedMainPid(_Base):
    """systemd acepta `MAINPID=` de root aunque el pid no sea de la unidad, y mueve con ello ExecMainStartTimestamp
    (v249: a la hora del aviso; v257: al arranque del pid nuevo). Lo que no se mueve: cuándo arrancó la unidad."""

    def impostor(self, start=900000):
        self.f.add(900, 1, argv=GUARD_ARGV, start=start)     # un python de root con los argumentos de Arx
        self.f.members["arx.service"].append(900)
        self.f.main["arx.service"] = 900

    def test_a_fresh_gate_does_not_take_a_main_pid_born_long_after_the_unit(self):
        self.impostor()
        selfprotect._main_cache.clear()                       # el gate acaba de reiniciarse: no recuerda a nadie
        self.assertFalse(selfprotect.is_service(900))
        self.assertEqual(selfprotect._forged.get("arx.service"), 900)

    def test_nor_one_with_an_older_guardian_still_alive(self):
        """El atacante cuadra el arranque (una unidad recién arrancada), pero el guardián de verdad sigue vivo."""
        self.impostor(start=5050)
        self.f.members["arx.service"].remove(500)             # y además lo sacó de su cgroup
        selfprotect._main_cache.clear()
        self.assertFalse(selfprotect.is_service(900))
        self.assertEqual(selfprotect._forged.get("arx.service"), 900)

    def test_a_running_gate_keeps_the_guardian_it_accepted(self):
        self.assertEqual(selfprotect._main_pid("arx.service", now=0.0), 500)
        self.impostor()
        for now in (5.0, selfprotect.MAIN_RECHECK_S + 1):
            self.assertEqual(selfprotect._main_pid("arx.service", now=now), 500)
        self.assertFalse(selfprotect.is_service(900))
        self.assertTrue(selfprotect.is_service(500))
        self.assertEqual(selfprotect._forged.get("arx.service"), 900)

    def test_a_real_restart_is_taken(self):
        """El guardián murió y systemd lo rearrancó: arranque de la unidad nuevo, MainPID nuevo y ningún otro vivo."""
        self.assertTrue(selfprotect.is_service(500))
        del self.f.procs[500], self.f.procs[501]
        self.f.add(950, 1, start=70000)
        self.f.main["arx.service"] = 950
        self.f.started["arx.service"] = 699.9
        self.assertTrue(selfprotect.is_service(950))
        self.assertNotIn("arx.service", selfprotect._forged)

    def test_without_the_unit_start_time_nothing_is_refused(self):
        self.f.started["arx.service"] = None
        self.assertTrue(selfprotect.is_service(500))

    def test_the_gate_reports_it(self):
        self.impostor()
        selfprotect._main_cache.clear()
        k = selfprotect.Keeper({})
        k._identity_events(selfprotect.arx_procs())
        self.assertTrue(any(e["action"] == "self_mainpid_forged" and e["pid"] == 900 for e in k.events))
        k._identity_events(selfprotect.arx_procs())
        self.assertEqual(sum(e["action"] == "self_mainpid_forged" for e in k.events), 1)   # una vez
        f = selfprotect.findings(k.events)
        self.assertTrue(any(x["sev"] == "crit" for x in f))


class N2_TheGuardianMovedOutOfItsCgroup(_Base):
    def test_it_is_still_arx(self):
        self.f.members["arx.service"].remove(500)
        self.f.cgroup[500] = "/user.slice/x"
        self.assertIn(500, selfprotect._procs_of("arx.service"))
        self.assertIn(500, selfprotect.arx_procs())

    def test_and_the_gate_says_so(self):
        self.f.cgroup[500] = "/user.slice/x"
        k = selfprotect.Keeper({})
        k._identity_events(selfprotect.arx_procs())
        ev = [e for e in k.events if e["action"] == "self_moved_cgroup"]
        self.assertEqual([e["pid"] for e in ev], [500])
        self.assertTrue(any(x["sev"] == "crit" for x in selfprotect.findings(ev)))

    def test_another_units_process_is_not_checked(self):
        """CI: el runner de GitHub es un servicio de systemd y sus procesos heredan INVOCATION_ID. Solo es el
        guardián quien tiene el InvocationID de arx.service."""
        selfprotect._identity_seen.clear()
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"InvocationID": "otra"}), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/runner.service"):
            self.assertEqual(selfprotect.self_identity_findings({"INVOCATION_ID": "abc"}), [])

    def test_the_guardian_checks_itself_every_sweep(self):
        env = {"INVOCATION_ID": "abc"}
        selfprotect._identity_seen.clear()
        self.f.main["arx.service"] = 900
        with mock.patch.object(os, "getpid", lambda: 500), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"InvocationID": "abc"}), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/user.slice/x"):
            out = selfprotect.self_identity_findings(env)
            self.assertEqual(len(out), 2)
            self.assertTrue(all(x["sev"] == "crit" for x in out))
            self.assertEqual(selfprotect.self_identity_findings(env), [])         # una vez
        self.assertEqual(selfprotect.self_identity_findings({}), [])               # un guard a mano no es el servicio


class N4_ChildrenAreProtectedButNotTheService(_Base):
    def test_a_child_is_not_the_service(self):
        self.assertTrue(selfprotect.is_service(500))
        self.assertFalse(selfprotect.is_service(501))

    def test_children_have_their_own_role(self):
        procs = selfprotect.arx_procs()
        self.assertEqual(procs[500], bpflsm.ROLE_GUARD)
        self.assertEqual(procs[600], bpflsm.ROLE_GATE)
        self.assertEqual(procs[501], bpflsm.ROLE_CHILD)

    def test_the_kernel_lets_a_child_act_only_on_other_children(self):
        code = bpflsm.kill_program({"tgid": 1}, 3, 4, 5)
        imms = {struct.unpack_from("<i", code, i + 4)[0] for i in range(0, len(code), 8) if code[i] in (0x15, 0x55)}
        self.assertIn(bpflsm.ROLE_CHILD, imms)
        _jumps_in_range(self, code)


class N3_WhatDoesNotBelongInArxCgroupsIsKilled(_Base):
    """Verificación S-N3: root crea `arx.service/x` (o mete un pid en cgroup.procs) y desde dentro una bomba de fork
    llena TasksMax=256: el guardián ya no puede lanzar nft. El gate mata a los miembros que no son de Arx, salvo lo que
    systemd está colocando: el hijo de pid 1 que aún no hizo exec, ExecStartPre/ExecStopPost/ExecReload (ControlPID) y
    todo mientras la unidad arranca, recarga o para."""

    def setUp(self):
        super().setUp()
        self.killed, self.cgkill, self.removed = [], [], []
        self.tree = {"arx.service": {"/cg/arx.service": [500, 501]}, "arx-gate.service": {"/cg/arx-gate.service": [600]}}
        self.unit = {"arx.service": {"ActiveState": "active", "ControlPID": "0", "MainPID": "500"},
                     "arx-gate.service": {"ActiveState": "active", "ControlPID": "0", "MainPID": "600"}}
        self.age = {}
        for p in (mock.patch.object(selfprotect, "_cgroup_tree", lambda unit, root=None: dict(self.tree[unit])),
                  mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: dict(self.unit[unit])),
                  mock.patch.object(selfprotect, "_age", lambda pid: self.age.get(pid, 3600.0)),
                  mock.patch.object(selfprotect, "_kill", self.killed.append),
                  mock.patch.object(selfprotect, "_cgroup_kill", lambda d: self.cgkill.append(d) or True),
                  mock.patch.object(selfprotect.os, "rmdir", self.removed.append)):
            p.start()
            self.addCleanup(p.stop)
        self.k = selfprotect.Keeper({"protect": {"enabled": True}})

    def sweep(self):
        self.k._sweep_foreign(selfprotect.arx_procs())

    def test_a_pid_written_into_cgroup_procs(self):
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        self.sweep()
        self.assertEqual(self.killed, [777])
        ev = [e for e in self.k.events if e["action"] == "self_foreign_killed"]
        self.assertEqual(ev[0]["pids"], [777])
        self.assertTrue(selfprotect.findings(ev))

    def test_a_subcgroup_is_killed_whole_and_removed(self):
        self.f.add(778, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service/x"] = [778]
        self.sweep()
        self.assertEqual(self.cgkill, ["/cg/arx.service/x"])
        self.assertEqual(self.removed, ["/cg/arx.service/x"])

    def test_restart_after_the_guardian_died_does_not_kill_the_new_one(self):
        """Restart=always: el guardián murió y systemd lanza otro. Su hijo aún no hizo exec (no parece Arx), es hijo
        directo de pid 1 y recién nacido, y la unidad está «activating»."""
        del self.f.procs[500], self.f.procs[501]
        self.f.add(950, 1, exe="/usr/lib/systemd/systemd-executor", argv=["(python3)"], start=70000)
        self.tree["arx.service"]["/cg/arx.service"] = [950]
        self.f.main["arx.service"] = 950
        self.unit["arx.service"].update(ActiveState="activating", MainPID="950")
        self.age[950] = 0.3
        self.sweep()
        self.assertEqual(self.killed, [])
        self.unit["arx.service"]["ActiveState"] = "active"      # aunque ya diga «active», es su MainPID
        self.sweep()
        self.assertEqual(self.killed, [])

    def test_a_subcgroup_with_the_guardian_inside_is_not_killed_whole(self):
        self.f.add(779, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"] = {"/cg/arx.service": [501], "/cg/arx.service/x": [500, 779]}
        self.sweep()
        self.assertEqual(self.cgkill, [])
        self.assertEqual(self.killed, [779])

    def test_a_newborn_child_of_pid_1_is_left_alone(self):
        self.f.add(951, 1, exe="/usr/bin/bash", argv=["/bin/sh", "-c", "x"], start=80000)
        self.tree["arx.service"]["/cg/arx.service"].append(951)
        self.age[951] = 2.0
        self.sweep()
        self.assertEqual(self.killed, [])
        self.age[951] = 60.0                                     # pasada la ventana, ya no
        self.sweep()
        self.assertEqual(self.killed, [951])

    def test_exec_stop_post_and_friends_are_left_alone(self):
        self.f.add(960, 1, exe="/usr/bin/python3.12", argv=["python3", "/usr/bin/arx", "service", "stopped"])
        self.f.add(961, 960, exe="/usr/bin/systemctl", argv=["systemctl", "show"])
        self.tree["arx.service"]["/cg/arx.service"] += [960, 961]
        self.unit["arx.service"]["ControlPID"] = "960"
        self.sweep()
        self.assertEqual(self.killed, [])
        self.unit["arx.service"].update(ControlPID="0", ActiveState="deactivating")
        self.sweep()
        self.assertEqual(self.killed, [])

    def test_systemds_main_pid_is_never_killed_even_if_the_gate_does_not_take_it(self):
        self.f.started["arx.service"] = 9999.0                    # el arranque no cuadra: el gate no lo da por Arx
        selfprotect._main_cache.clear()
        self.sweep()
        self.assertEqual(self.killed, [])

    def test_nothing_with_self_protection_off(self):
        self.k = selfprotect.Keeper({"protect": {"enabled": False}})
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        self.sweep()
        self.assertEqual(self.killed, [])


def _jumps_in_range(tc, code):
    n = len(code) // 8
    for i in range(n):
        op = code[8 * i]
        if op & 0x07 == 0x05 and op not in (0x85, 0x95):
            rel = struct.unpack_from("<h", code, 8 * i + 2)[0]
            tc.assertTrue(0 <= i + 1 + rel < n)


class N6_SystemdPlacesItsOwnChild(unittest.TestCase):
    """systemd 249-257: el hijo de pid 1 escribe él mismo en cgroup.procs antes del exec (cg_attach_everywhere con pid
    0; si falla, 219/CGROUP). Negarlo a quien no es pid 1 dejaba a Arx sin volver tras un fallo."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for unit in ("arx.service", "arx-gate.service"):
            os.makedirs(os.path.join(self.root, unit))
            for name in ("cgroup.kill", "cgroup.freeze", "cgroup.procs", "cgroup.threads"):
                open(os.path.join(self.root, unit, name), "w").close()

    def test_procs_and_threads_are_not_guarded_by_the_kernel(self):
        files = selfprotect._arx_cgfiles(self.root)
        for unit in ("arx.service", "arx-gate.service"):
            for name in ("cgroup.procs", "cgroup.threads"):
                self.assertNotIn(os.stat(os.path.join(self.root, unit, name)).st_ino, files)
            for name in ("cgroup.kill", "cgroup.freeze"):
                self.assertIn(os.stat(os.path.join(self.root, unit, name)).st_ino, files)
        self.assertFalse(hasattr(bpflsm, "ROLE_PROCS"))

    def test_the_program_still_assembles(self):
        code = bpflsm.cgfile_program({"f_mode": 1, "f_inode": 2, "i_sb": 3, "i_ino": 4, "s_magic": 5}, 3, 4, 5, 6)
        _jumps_in_range(self, code)


if __name__ == "__main__":
    unittest.main()
