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
import signal  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import arxprog, bpflsm, procsig, selfprotect  # noqa: E402

GUARD_ARGV = ["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "guard", "--enforce"]
GATE_ARGV = ["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "gate", "run"]
TCK = 100


class FakeProcs:
    """/proc y systemd de mentira: pid → (ppid, comienzo en ticks, exe, argv); MainPID y arranque de cada unidad;
    miembros del cgroup; el cgroup de cada proceso."""

    def __init__(self):
        self.procs = {1: (0, 1, "/usr/lib/systemd/systemd", ["/sbin/init"])}
        self.main = {}
        self.started = {}         # unidad → InactiveExitTimestampMonotonic en segundos
        self.active = {}          # unidad → ActiveEnterTimestampMonotonic en segundos
        self.types = {"arx.service": "simple", "arx-gate.service": "notify"}
        self.anchor = {}          # unidad → ancla de antes del fork (sin ella, la regla de LAUNCH_TOL_S)
        self.members = {}
        self.cgroup = {}
        self.age, self.threads, self.comm = {}, {}, {}   # por defecto: viejo, un hilo, sin nombre
        self.why = {}             # pid → por qué no corre solo el programa de Arx (arxprog.why_not)
        self.replaced = {}        # pid → qué dice el gestor de su intérprete sustituido (arxprog.replaced_why)
        self.code = {}            # unidad → lo que en ella decide qué código corre y Arx no puso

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
                mock.patch.object(selfprotect, "_unit_times",
                                  lambda unit: (self.started.get(unit), self.active.get(unit), self.types.get(unit, ""))),
                mock.patch.object(selfprotect, "_launch_anchor", lambda unit: self.anchor.get(unit)),
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: self.why.get(pid)),
                mock.patch.object(arxprog, "replaced_why", lambda pid, defer=False: self.replaced.get(pid)),
                mock.patch.object(arxprog, "image", lambda pid: tuple(map(str, self.procs[pid][1:])) if pid in self.procs else None),
                mock.patch.object(selfprotect, "_unit_code", lambda unit: list(self.code.get(unit, []))),
                mock.patch.object(selfprotect, "_children", children),
                mock.patch.object(selfprotect, "_all_pids", lambda: list(self.procs)),
                mock.patch.object(selfprotect, "_clk_tck", lambda: TCK),
                mock.patch.object(selfprotect, "_suspended", lambda: 0.0),
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: self.cgroup.get(pid)),
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"),
                mock.patch.object(selfprotect, "_age", lambda pid: self.age.get(pid, 3600.0)),
                mock.patch.object(selfprotect, "_threads", lambda pid: self.threads.get(pid, 1)),
                mock.patch.object(selfprotect, "_comm", lambda pid: self.comm.get(pid)),
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit, root=None: list(self.members.get(unit, []))))


class _Base(unittest.TestCase):
    def setUp(self):
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)
        self.f = FakeProcs()
        self.f.add(500, 1, start=5000)                        # el guardián: lo arrancó systemd a los 50 s
        self.f.add(501, 500, exe="/usr/sbin/nft", argv=["nft", "-j", "list", "ruleset"], start=900000)
        self.f.add(600, 1, argv=GATE_ARGV, start=4000)        # el gate
        self.f.main = {"arx.service": 500, "arx-gate.service": 600}
        self.f.started = {"arx.service": 50.0, "arx-gate.service": 40.0}
        self.f.members = {"arx.service": [500, 501], "arx-gate.service": [600]}
        self.f.cgroup = {500: "/arx.slice/arx.service", 501: "/arx.slice/arx.service",
                         600: "/arx.slice/arx-gate.service"}
        for p in self.f.patches():
            p.start()
            self.addCleanup(p.stop)


class TheProgramItRuns(_Base):
    def test_python_updated_while_it_ran(self):
        """Vale el que ya estaba comprobado: está en algún conjunto del núcleo, o no hay ninguno donde mirar."""
        self.f.why[600] = arxprog.REPLACED
        for registered, sets, ok in ((True, True, True), (False, True, False), (False, False, True)):
            with mock.patch.object(selfprotect, "_registered", return_value=registered), \
                    mock.patch.object(selfprotect, "_kernel_sets", return_value=sets):
                self.assertIs(selfprotect._refusal(600, "arx-gate.service") is None, ok, (registered, sets))
        with mock.patch.object(selfprotect, "_kernel_sets", return_value=True), \
                mock.patch.object(selfprotect, "_registered", return_value=False) as known:
            self.assertEqual(selfprotect._refusal(600, "arx-gate.service"), selfprotect.REPLACED_LATE)
            for by in (arxprog.PENDING, "interpreter: /usr/bin/python3.12 was replaced, and not by its package"):
                self.f.replaced[600] = by
                self.assertEqual(selfprotect._refusal(600, "arx-gate.service"), by)
            known.return_value = True
            self.assertIsNone(selfprotect._refusal(600, "arx-gate.service"))

    def test_python_removed_while_it_ran(self):
        """Subir la distribución deja otro Python y retira el de antes: igual que uno actualizado."""
        self.f.why[600] = arxprog.REMOVED
        with mock.patch.object(selfprotect, "_kernel_sets", return_value=True), \
                mock.patch.object(selfprotect, "_registered", return_value=True) as known:
            self.assertIsNone(selfprotect._refusal(600, "arx-gate.service"))
            known.return_value = False
            self.assertEqual(selfprotect._refusal(600, "arx-gate.service"), selfprotect.REPLACED_LATE)
            self.f.replaced[600] = "interpreter: /usr/bin/python3.12 was removed, and not by its package"
            self.assertEqual(selfprotect._refusal(600, "arx-gate.service"), self.f.replaced[600])

    def test_the_main_process_that_now_runs_something_else(self):
        """El mismo proceso, otro programa: lo que se recordaba de él ya no vale."""
        self.assertEqual(selfprotect._main_pid("arx-gate.service"), 600)
        self.f.procs[600] = (1, 4000, "/usr/bin/bash", ["bash"])
        self.assertNotEqual(selfprotect._main_pid("arx-gate.service"), 600)


class APythonFromBeforeItsUpdate(_Base):
    """El vigía del DNS no está en ningún conjunto del núcleo: si su Python lo actualizó su paquete, se renueva la unidad."""
    WATCH = "arx-dnsearly.service"

    def setUp(self):
        super().setUp()
        self.f.add(700, 1, argv=["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "dnswatch"], start=6000)
        self.f.main[self.WATCH], self.f.cgroup[700] = 700, f"/arx.slice/{self.WATCH}"
        self.k, self.now, self.ended = selfprotect.Keeper({}), [1000.0], []

        def send(pid, sig, birth=None):
            self.ended.append((pid, sig, birth))
            return True
        for p in (mock.patch.object(selfprotect.time, "monotonic", lambda: self.now[0]),
                  mock.patch.object(procsig, "send", send)):
            p.start()
            self.addCleanup(p.stop)
        self.k.events.clear()

    def look(self, why=selfprotect.REPLACED_LATE, pid=700):
        with mock.patch.dict(selfprotect._refused, {self.WATCH: {pid: why}}, clear=True):
            self.k._identity_events({})
        out, self.k.events[:] = list(self.k.events), []
        return [e["action"] for e in out], out

    def test_it_is_said_once_and_its_own_renewal_is_enough(self):
        actions, events = self.look()
        self.assertEqual(actions, ["self_identity_renewed"])
        self.assertEqual([(f["sev"], f["kind"]) for f in selfprotect.findings(events)], [("info", "self_tamper")])
        self.now[0] += selfprotect.RENEW_S[self.WATCH] - 1
        self.assertEqual(self.look()[0], [])
        del self.f.procs[700]                                     # se fue; el nuevo corre el Python de ahora
        self.now[0] += 2
        self.assertEqual((self.look()[0], self.ended), ([], []))

    def test_the_gate_ends_it_once_and_then_it_is_a_warning(self):
        self.look()
        self.now[0] += selfprotect.RENEW_S[self.WATCH]
        self.assertEqual((self.look()[0], self.ended), ([], [(700, signal.SIGKILL, 6000)]))
        self.now[0] += selfprotect.RENEW_KILL_S - 1
        self.assertEqual(self.look()[0], [])
        self.now[0] += 1
        actions, events = self.look()
        self.assertEqual((actions, len(self.ended)), (["self_identity_refused"], 1))
        self.assertEqual([f["sev"] for f in selfprotect.findings(events)], ["crit"])
        self.assertEqual(self.look()[0], [])
        self.f.procs[700] = (1, 6001, *self.f.procs[700][2:])     # el aviso sale cuando ese proceso ya no está
        self.assertEqual(selfprotect.findings(events), [])

    def test_a_manager_that_never_says_is_said_once(self):
        self.assertEqual(self.look(arxprog.PENDING)[0], [])
        self.now[0] += selfprotect.UNSURE_SAY_S - 1
        self.assertEqual(self.look(arxprog.PENDING)[0], [])
        self.now[0] += 1
        actions, events = self.look(arxprog.PENDING)
        self.assertEqual(actions, ["self_identity_unsure"])
        got = selfprotect.findings(events)
        self.assertEqual([(f["sev"], f["kind"]) for f in got], [("med", "self_tamper")])
        self.assertIn("30", got[0]["detail"])
        self.assertEqual(self.look(arxprog.PENDING)[0], [])
        self.look()                                               # contestó: la espera empieza de nuevo si vuelve a callar
        self.assertEqual(self.k._unsure, {})

    def test_not_what_its_package_did_not_do_nor_another_unit_nor_another_process(self):
        self.assertEqual(self.look("interpreter: /usr/bin/python3.12 was replaced, and not by its package")[0],
                         ["self_identity_refused"])
        self.f.cgroup[700] = "/user.slice"
        self.assertEqual(self.look()[0], ["self_identity_refused"])
        self.f.cgroup[710] = f"/arx.slice/{self.WATCH}"
        self.f.add(710, 1)
        self.assertEqual(self.look(pid=710)[0], ["self_identity_refused"])
        with mock.patch.dict(selfprotect._refused, {"arx-gate.service": {600: selfprotect.REPLACED_LATE}}, clear=True):
            self.k._identity_events({})
        self.assertEqual([e["action"] for e in self.k.events], ["self_identity_refused"])

    def test_another_reason_is_said_even_if_the_process_ended(self):
        e = {"action": "self_identity_refused", "unit": self.WATCH, "pid": 700, "why": "traced by 7", "main": True, "start": 1}
        self.assertEqual([f["sev"] for f in selfprotect.findings([e])], ["crit"])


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
        """Verificación final N1: un falso con los argumentos de Arx, hijo de pid 1 y nacido después del arranque de la
        unidad, es un segundo candidato. Con dos, ninguno es el servicio y se protegen los dos."""
        self.impostor()
        selfprotect.forget_identity()                         # el gate acaba de reiniciarse: no recuerda a nadie
        self.assertFalse(selfprotect.is_service(900))
        self.assertFalse(selfprotect.is_service(500))
        self.assertEqual(selfprotect._ambiguous.get("arx.service"), [500, 900])
        procs = selfprotect.arx_procs()
        self.assertEqual((procs[500], procs[900], procs[501]), (bpflsm.ROLE_CHILD,) * 3)

    def test_nor_one_with_an_older_guardian_still_alive(self):
        """El atacante cuadra el arranque (una unidad recién arrancada), pero el guardián de verdad sigue vivo."""
        self.impostor(start=5050)
        self.f.members["arx.service"].remove(500)             # y además lo sacó de su cgroup
        selfprotect.forget_identity()
        self.assertFalse(selfprotect.is_service(900))
        self.assertEqual(selfprotect._ambiguous.get("arx.service"), [500, 900])
        self.assertIn(500, selfprotect.arx_procs())

    def test_a_sleep_named_main_pid_does_not_leave_the_unit_without_arx(self):
        """Verificación final N1 (vm_kill.py): root manda MAINPID=<un sleep> con las credenciales del guardián y
        reinicia el gate. Antes el gate nuevo no reconocía a nadie y mataba al guardián de verdad. Ahora el guardián es
        el único candidato, el sleep queda como falsificado y no se barre."""
        self.f.add(910, 1, exe="/usr/bin/sleep", argv=["sleep", "100000"], start=900000)
        self.f.main["arx.service"] = 910
        selfprotect.forget_identity()
        self.assertTrue(selfprotect.is_service(500))
        self.assertEqual(selfprotect._forged.get("arx.service"), 910)
        self.assertEqual(selfprotect.arx_procs()[500], bpflsm.ROLE_GUARD)

    def test_the_accepted_one_that_is_finishing_is_not_forged(self):
        """El guardián termina en un reinicio: ya no tiene programa y systemd lo nombra hasta que lo recoge. Es el que
        se aceptó. Otro proceso con ese pid, o ese mismo con otro programa, se dice."""
        self.assertTrue(selfprotect.is_service(500))
        start = self.f.procs[500][1]
        self.f.add(950, 1, start=start + 3)                  # el nuevo, el único que parece Arx
        self.f.main["arx.service"] = 500
        for began, link, said in ((start, FileNotFoundError(), None), (start, ["/usr/bin/sleep"], 500),
                                  (start, PermissionError(), 500), (start + 9, FileNotFoundError(), 500)):
            self.f.procs[500] = (1, began, "", [])
            seen = list(selfprotect._mains_seen["arx.service"])
            for d in (selfprotect._main_cache, selfprotect._forged, selfprotect._unresolved):
                d.clear()
            with self.subTest(began=began, link=link), mock.patch.object(selfprotect.os, "readlink", side_effect=link):
                selfprotect._main_pid("arx.service", now=5000.0)
                self.assertEqual(selfprotect._forged.get("arx.service"), said)
            selfprotect._mains_seen["arx.service"] = seen

    def test_the_one_that_ended_after_systemd_answered_is_not_forged(self):
        """systemd nombra al guardián de antes y termina antes de que el gate lo mire: ya no existe y no se dice. Uno
        que sigue vivo sin que se lea su /proc, sí."""
        start = self.f.procs.pop(500)[1]
        self.f.add(950, 1, start=start + 3)
        self.f.main["arx.service"] = 500
        for answer, said in ((ProcessLookupError(), None), (None, 500), (PermissionError(), 500)):
            for d in (selfprotect._main_cache, selfprotect._forged, selfprotect._unresolved):
                d.clear()
            with self.subTest(answer=answer), mock.patch.object(selfprotect.os, "kill", side_effect=[answer]):
                selfprotect._main_pid("arx.service", now=5000.0)
                self.assertEqual(selfprotect._forged.get("arx.service"), said)

    def test_a_fake_born_just_before_a_restart_is_not_a_candidate(self):
        """Variante (a), como la mide systemd 257 (vm_sn1.py): el guardián muere a los 690 s y la unidad sale de
        «inactive» ahí; systemd lanza el nuevo 10 s después y entra en «active» 0,2 ms más tarde. El falso nace ~1,2 s
        antes del lanzamiento y root lo nombra MainPID."""
        del self.f.procs[500], self.f.procs[501]
        self.f.started["arx.service"] = 690.0
        self.f.active["arx.service"] = 700.0002
        self.f.add(920, 1, argv=GUARD_ARGV, start=69880)      # 698,8 s: antes del lanzamiento
        self.f.add(950, 1, start=70000)                       # el de verdad (700,00 s, en ticks truncados)
        self.f.main["arx.service"] = 920
        selfprotect.forget_identity()
        self.assertTrue(selfprotect.is_service(950))
        self.assertEqual(selfprotect._forged.get("arx.service"), 920)

    def test_a_fake_born_before_a_restart_after_a_suspend(self):
        """Medido en la VM de la verificación (la máquina había estado suspendida): el comienzo en /proc cuenta la
        suspensión y el arranque de la unidad no, y el falso de antes del rearranque salía candidato."""
        del self.f.procs[500], self.f.procs[501]
        self.f.started["arx.service"] = 690.0
        self.f.active["arx.service"] = 700.0002
        self.f.add(920, 1, argv=GUARD_ARGV, start=429880)     # 698,8 s + 3600 s suspendida
        self.f.add(950, 1, start=430000)                      # 700,00 s + 3600 s
        self.f.main["arx.service"] = 920
        selfprotect.forget_identity()
        with mock.patch.object(selfprotect, "_suspended", lambda: 3600.0):
            self.assertTrue(selfprotect.is_service(950))
        self.assertEqual(selfprotect._forged.get("arx.service"), 920)

    def test_with_the_launch_time_a_later_copy_is_not_a_candidate(self):
        """Con el momento del lanzamiento (Type=simple), una copia lanzada después tampoco es candidata: el de verdad
        sigue siendo Arx y el falso queda como tal."""
        self.f.active["arx.service"] = 50.0002
        self.impostor()
        selfprotect.forget_identity()
        self.assertTrue(selfprotect.is_service(500))
        self.assertEqual(selfprotect._forged.get("arx.service"), 900)
        self.assertNotIn("arx.service", selfprotect._ambiguous)

    def test_a_gate_says_active_only_after_ready(self):
        """Type=notify: «active» llega al decir READY (segundos después de lanzarlo). Se mira entonces contra la salida
        de «inactive»."""
        self.f.active["arx-gate.service"] = 45.0
        selfprotect.forget_identity()
        self.assertEqual(selfprotect._main_pid("arx-gate.service"), 600)

    def test_a_copy_born_just_before_the_gate_said_ready_takes_nothing(self):
        """Verificación de 7db36d6: en arx-gate (Type=notify) «active» es READY, y el gate de verdad nació segundos
        antes. Una copia con los argumentos del gate nacida entre READY − 0,5 s y READY se llevaba la identidad (y el
        rol del gate en el núcleo); ahora solo crea duda."""
        self.f.active["arx-gate.service"] = 45.0
        self.f.add(950, 1, argv=GATE_ARGV, start=4480)
        selfprotect.forget_identity()
        self.assertIsNone(selfprotect._main_pid("arx-gate.service"))
        self.assertEqual(selfprotect._ambiguous.get("arx-gate.service"), [600, 950])
        procs = selfprotect.arx_procs()
        self.assertNotEqual(procs.get(950), bpflsm.ROLE_GATE)
        self.assertNotIn("arx-gate.service", selfprotect._forged)

    def test_a_copy_born_after_ready_is_not_a_candidate(self):
        """Y una copia nacida después de READY dejaba la identidad en duda (la CLI y el guardián rechazaban al gate)."""
        self.f.active["arx-gate.service"] = 45.0
        self.f.add(951, 1, argv=GATE_ARGV, start=90000)
        selfprotect.forget_identity()
        self.assertEqual(selfprotect._main_pid("arx-gate.service"), 600)
        self.assertNotIn("arx-gate.service", selfprotect._ambiguous)

    def test_a_simple_unit_with_a_later_copy_keeps_the_real_one(self):
        self.f.active["arx.service"] = 50.0
        self.f.add(952, 1, start=90000)                      # `systemd-run … arx guard` mucho después
        selfprotect.forget_identity()
        self.assertEqual(selfprotect._main_pid("arx.service"), 500)

    def test_launched_just_before_systemd_noted_the_unit_left_inactive(self):
        """CI de feat (cuatro runs) y medida en systemd 257: systemd apunta InactiveExitTimestamp después de lanzar el
        proceso, y su comienzo en /proc va en ticks truncados. El gate de verdad (40,00 s en ticks) con la unidad
        saliendo de «inactive» a 40,0122 s quedaba fuera: sin identidad, ningún cliente lo aceptaba."""
        self.f.started["arx-gate.service"] = 40.0122
        self.f.active["arx-gate.service"] = 41.0
        selfprotect.forget_identity()
        self.assertEqual(selfprotect._main_pid("arx-gate.service"), 600)
        self.f.started["arx.service"] = 50.0122
        self.f.active["arx.service"] = 50.0124
        selfprotect.forget_identity()
        self.assertEqual(selfprotect._main_pid("arx.service"), 500)

    def test_a_slow_pid_1_does_not_lose_a_simple_unit_either(self):
        """Si pid 1 tarda más de ACTIVE_SLACK_S en apuntar «active», se mira desde la salida de «inactive»."""
        self.f.started["arx.service"] = 50.01
        self.f.active["arx.service"] = 51.5
        selfprotect.forget_identity()
        self.assertEqual(selfprotect._main_pid("arx.service"), 500)

    def test_a_suspend_after_the_guardian_started_does_not_lose_it(self):
        self.f.active["arx.service"] = 50.0
        selfprotect.forget_identity()
        with mock.patch.object(selfprotect, "_suspended", lambda: 3600.0):
            self.assertTrue(selfprotect.is_service(500))

    def test_an_older_systemd_run_guard_does_not_get_the_real_one_refused(self):
        """La baja de la verificación final: un `systemd-run arx guard` de antes del arranque de la unidad (hijo de pid 1,
        con los argumentos de Arx) hacía que el gate rechazara al guardián de verdad."""
        self.f.add(400, 1, argv=GUARD_ARGV, start=1000)
        self.f.cgroup[400] = "/system.slice/run-u7.service"
        selfprotect.forget_identity()
        self.assertTrue(selfprotect.is_service(500))
        self.assertNotIn("arx.service", selfprotect._forged)
        self.assertNotIn("arx.service", selfprotect._ambiguous)

    def test_no_main_process_for_systemd_is_nobody(self):
        self.f.main["arx.service"] = None
        selfprotect.forget_identity()
        self.assertEqual(selfprotect._procs_of("arx.service"), [])
        self.assertNotIn("arx.service", selfprotect._forged)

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
        self.f.add(910, 1, exe="/usr/bin/sleep", argv=["sleep", "100000"], start=900000)
        self.f.main["arx.service"] = 910
        selfprotect.forget_identity()
        k = selfprotect.Keeper({})
        k._identity_events(selfprotect.arx_procs())
        self.assertTrue(any(e["action"] == "self_mainpid_forged" and e["pid"] == 910 for e in k.events))
        k._identity_events(selfprotect.arx_procs())
        self.assertEqual(sum(e["action"] == "self_mainpid_forged" for e in k.events), 1)   # una vez
        f = selfprotect.findings(k.events)
        self.assertTrue(any(x["sev"] == "crit" for x in f))

    def test_two_candidates_are_reported(self):
        self.impostor()
        selfprotect.forget_identity()
        k = selfprotect.Keeper({})
        k._identity_events(selfprotect.arx_procs())
        ev = [e for e in k.events if e["action"] == "self_identity_ambiguous"]
        self.assertEqual(ev[0]["pids"], [500, 900])
        self.assertTrue(any(x["sev"] == "crit" for x in selfprotect.findings(ev)))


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


class _SweepBase(_Base):
    """El barrido de lo ajeno, con los cgroups y systemd de mentira."""

    def setUp(self):
        super().setUp()
        self.killed, self.cgkill, self.removed = [], [], []
        self.tree = {"arx.service": {"/cg/arx.service": [500, 501]}, "arx-gate.service": {"/cg/arx-gate.service": [600]}}
        self.unit = {"arx.service": {"ActiveState": "active", "ControlPID": "0", "MainPID": "500"},
                     "arx-gate.service": {"ActiveState": "active", "ControlPID": "0", "MainPID": "600"}}
        self.age, self.threads, self.comm = {}, {}, {}
        for p in (mock.patch.object(selfprotect, "_cgroup_tree", lambda unit, root=None: dict(self.tree[unit])),
                  mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: dict(self.unit[unit])),
                  mock.patch.object(selfprotect, "_age", lambda pid: self.age.get(pid, 3600.0)),
                  mock.patch.object(selfprotect, "_threads", lambda pid: self.threads.get(pid, 1)),
                  mock.patch.object(selfprotect, "_comm", lambda pid: self.comm.get(pid)),
                  mock.patch.object(selfprotect, "_kill", self.killed.append),
                  mock.patch.object(selfprotect, "_cgroup_kill", lambda d: self.cgkill.append(d) or True),
                  mock.patch.object(selfprotect, "_cg_rmdir", self.removed.append)):
            p.start()
            self.addCleanup(p.stop)
        self.k = selfprotect.Keeper({"protect": {"enabled": True}})

    def sweep(self):
        self.k._sweep_foreign(selfprotect.arx_procs())


class N3_WhatDoesNotBelongInArxCgroupsIsKilled(_SweepBase):
    """Verificación S-N3: root crea `arx.service/x` (o mete un pid en cgroup.procs) y desde dentro una bomba de fork
    llena TasksMax=256: el guardián ya no puede lanzar nft. El gate mata a los miembros que no son de Arx, salvo lo que
    systemd está colocando: el hijo de pid 1 que aún no hizo exec, ExecStartPre/ExecStopPost/ExecReload (ControlPID) y
    todo mientras la unidad arranca, recarga o para."""

    def test_a_pid_written_into_cgroup_procs(self):
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        self.sweep()
        self.assertEqual(self.killed, [777])
        ev = [e for e in self.k.events if e["action"] == "self_foreign_killed"]
        self.assertEqual(ev[0]["pids"], [777])
        self.assertTrue(selfprotect.findings(ev))

    def test_it_says_what_it_was(self):
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash", "-c", "x"])
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        self.sweep()
        ev = [e for e in self.k.events if e["action"] == "self_foreign_killed"]
        self.assertEqual(ev[0]["what"], "bash -c x")
        self.assertIn("bash -c x", selfprotect.findings(ev)[0]["detail"])

    def test_one_that_ended_after_the_list_was_read_is_not_counted(self):
        """The commands Arx runs last milliseconds: the list of the cgroup may still name one that has ended."""
        self.tree["arx.service"]["/cg/arx.service"].append(777)          # no longer in /proc
        self.sweep()
        self.assertEqual(self.killed, [])
        self.assertEqual([e for e in self.k.events if e["action"].startswith("self_foreign")], [])

    def test_a_zombie_is_not_counted_and_one_with_threads_alive_is(self):
        self.f.add(4194999, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service"].append(4194999)
        fields = [b"Z", b"4242"] + [b"0"] * 15 + [b"1", b"0", b"9"]
        with mock.patch.object(selfprotect.arxprog, "stat_fields", lambda path: fields):
            self.sweep()
            self.assertEqual(self.killed, [])
            fields[17] = b"3"
            self.sweep()
        self.assertEqual(self.killed, [4194999])

    def test_a_child_born_after_the_children_were_read_is_arx(self):
        self.f.add(777, 501, exe="/usr/bin/true", argv=["true"])
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        with mock.patch.object(selfprotect, "_children", lambda pid: {500: [501]}.get(pid, [])):
            self.sweep()
        self.assertEqual(self.killed, [])
        self.assertEqual([e for e in self.k.events if e["action"].startswith("self_foreign")], [])

    def test_a_number_that_now_belongs_outside_the_cgroup_is_left_alone(self):
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.f.cgroup[777] = "/user.slice/user-0.slice/session-1.scope"
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        self.sweep()
        self.assertEqual(self.killed, [])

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

    def test_a_guardian_systemd_started_while_the_old_one_lives_waits_and_is_not_killed(self):
        """systemd gave up stopping the guardian (it refused) and started another one: the old one still does the work
        and the new one, systemd's main process now, waits (standby). It is Arx's: not killed; what is not Arx is."""
        self.sweep()                                         # el guardián aceptado: 500 (y así queda, vivo)
        self.f.add(960, 1, argv=GUARD_ARGV, start=90000)
        self.f.add(961, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service"] += [960, 961]
        self.unit["arx.service"]["MainPID"] = "960"          # systemd ya nombra al nuevo
        self.f.main["arx.service"] = 960
        self.sweep()
        self.assertNotIn(960, self.killed)
        self.assertIn(961, self.killed)

    def test_a_subcgroup_with_the_guardian_inside_is_not_killed_whole(self):
        self.f.add(779, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.f.cgroup[779] = "/arx.slice/arx.service/x"
        self.tree["arx.service"] = {"/cg/arx.service": [501], "/cg/arx.service/x": [500, 779]}
        self.sweep()
        self.assertEqual(self.cgkill, [])
        self.assertEqual(self.killed, [779])

    def test_a_newborn_child_of_pid_1_is_left_alone(self):
        """Lo que systemd está colocando: todavía es systemd-executor (o systemd con el nombre «(…)»), con un hilo."""
        self.f.add(951, 1, exe="/usr/lib/systemd/systemd-executor", argv=["(python3)"], start=80000)
        self.f.add(952, 1, exe="/usr/lib/systemd/systemd", argv=["(python3)"], start=80001)
        self.tree["arx.service"]["/cg/arx.service"] += [951, 952]
        self.age.update({951: 2.0, 952: 2.0})
        self.comm.update({951: "(python3)", 952: "(python3)"})
        self.sweep()
        self.assertEqual(self.killed, [])
        self.age[951] = 60.0                                     # pasada la ventana, ya no
        self.sweep()
        self.assertEqual(self.killed, [951])

    def test_a_young_orphan_that_already_ran_its_program_is_killed(self):
        """Verificación final N3 (vm_sn3.py): un python hijo de pid 1 que se renueva antes de 10 s pasaba por «recién
        nacido» y llenó 202 de las 256 tareas. Ya hizo exec: no es systemd colocando nada."""
        self.f.add(953, 1, exe="/usr/bin/python3.12", argv=["python3", "-c", "x"], start=80000)
        self.tree["arx.service"]["/cg/arx.service"].append(953)
        self.age[953] = 2.0
        self.sweep()
        self.assertEqual(self.killed, [953])

    def test_nor_a_systemd_looking_one_with_many_threads(self):
        self.f.add(954, 1, exe="/usr/lib/systemd/systemd-executor", argv=["(python3)"], start=80000)
        self.tree["arx.service"]["/cg/arx.service"].append(954)
        self.age[954] = 1.0
        self.threads[954] = 200
        self.sweep()
        self.assertEqual(self.killed, [954])

    def test_nor_the_systemd_binary_without_the_name_systemd_gives_it(self):
        self.f.add(955, 1, exe="/usr/lib/systemd/systemd", argv=["/usr/lib/systemd/systemd", "--user"], start=80000)
        self.tree["arx.service"]["/cg/arx.service"].append(955)
        self.age[955] = 1.0
        self.comm[955] = "systemd"
        self.sweep()
        self.assertEqual(self.killed, [955])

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
        selfprotect.forget_identity()
        self.sweep()
        self.assertEqual(self.killed, [])

    def test_nothing_with_self_protection_off(self):
        self.k = selfprotect.Keeper({"protect": {"enabled": False}})
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        self.sweep()
        self.assertEqual(self.killed, [])



class VF_N1_TheSweepNeverKillsTheGuardian(_SweepBase):
    """Verificación final N1, de punta a punta en el barrido (vm_kill.py): MAINPID=<sleep> con las credenciales del
    guardián y el gate reiniciado. Antes: arx_procs={}, el guardián no estaba en ningún «keep» y se le mataba."""

    def forge(self, fake=910):
        self.f.add(fake, 1, exe="/usr/bin/sleep", argv=["sleep", "100000"], start=900000)
        self.f.main["arx.service"] = fake
        self.unit["arx.service"]["MainPID"] = str(fake)

    def test_a_fresh_gate_with_a_forged_main_pid_never_kills_the_guardian(self):
        self.forge()
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.f.add(911, 910, exe="/usr/bin/sleep", argv=["sleep", "1"], start=900001)   # del linaje del nombrado
        self.tree["arx.service"]["/cg/arx.service"] += [777, 911]
        selfprotect.forget_identity()
        self.sweep()
        self.assertEqual(self.killed, [777])                    # ni el guardián, ni lo del nombrado por systemd
        self.assertEqual(selfprotect.arx_procs()[500], bpflsm.ROLE_GUARD)

    def test_a_running_gate_keeps_sweeping_when_systemd_names_another(self):
        """Verificación de 7db36d6: antes se apagaba el barrido mientras durase la falsificación; una bomba de fork
        colgada de otro proceso del cgroup se quedaba."""
        self.assertEqual(selfprotect._main_pid("arx.service", now=0.0), 500)
        self.forge()
        self.assertEqual(selfprotect._main_pid("arx.service", now=selfprotect.MAIN_RECHECK_S + 1), 500)
        self.f.add(777, 4242, exe="/usr/bin/bash", argv=["bash"])
        self.tree["arx.service"]["/cg/arx.service"].append(777)
        self.sweep()
        self.assertEqual(self.killed, [777])

    def test_two_candidates_kill_nobody(self):
        self.f.add(900, 1, argv=GUARD_ARGV, start=900000)
        self.tree["arx.service"]["/cg/arx.service"].append(900)
        selfprotect.forget_identity()
        self.sweep()
        self.assertEqual(self.killed, [])


class VF_N3_TheExemptionsAreBounded(_SweepBase):
    """Verificación final N3 (vm_sn3b.py): una unidad que se queda «recargando» solo exime lo suyo TRANSIENT_MAX_S."""

    def reload_forever(self, age_s):
        import time as _t
        self.f.add(970, 1, exe="/usr/bin/sleep", argv=["/bin/sleep", "infinity"], start=90000)
        self.f.add(777, 4242, exe="/usr/bin/sleep", argv=["sleep", "300"], start=90001)
        self.tree["arx.service"]["/cg/arx.service"] += [970, 777]
        self.unit["arx.service"].update(ActiveState="reloading", ControlPID="970",
                                        StateChangeTimestampMonotonic=str(int((_t.monotonic() - age_s) * 1e6)))

    def test_while_reloading_nothing_is_killed_but_it_is_said(self):
        self.reload_forever(5)
        self.sweep()
        self.assertEqual(self.killed, [])
        ev = [e for e in self.k.events if e["action"] == "self_foreign_spared"]
        self.assertEqual(sorted(ev[0]["pids"]), [777, 970])
        self.assertTrue(any(x["sev"] == "high" for x in selfprotect.findings(ev)))
        self.sweep()
        self.assertEqual(sum(e["action"] == "self_foreign_spared" for e in self.k.events), 1)   # una vez

    def test_reloading_for_too_long_no_longer_shields_anything(self):
        self.reload_forever(selfprotect.TRANSIENT_MAX_S + 5)
        self.sweep()
        self.assertEqual(sorted(self.killed), [777, 970])

    def test_arx_own_exec_stop_post_is_kept_even_when_slow(self):
        import time as _t
        self.f.add(960, 1, exe="/usr/bin/python3.12", argv=["python3", "/usr/lib/arx/arx.pyz", "service", "stopped"])
        self.tree["arx.service"]["/cg/arx.service"].append(960)
        self.unit["arx.service"].update(ActiveState="deactivating", ControlPID="960",
                                        StateChangeTimestampMonotonic=str(int((_t.monotonic() - 600) * 1e6)))
        self.sweep()
        self.assertEqual(self.killed, [])


class VF_N3_ThreadsCount(unittest.TestCase):
    """Los hilos sueltos en un subgrupo «threaded» también son de alguien: cgroup.threads cuenta."""

    def test_a_thread_whose_process_is_elsewhere_is_seen(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        unit = os.path.join(d, "arx.service")
        os.makedirs(os.path.join(unit, "t"))
        with open(os.path.join(unit, "cgroup.procs"), "w") as f:
            f.write("500\n")
        with open(os.path.join(unit, "cgroup.threads"), "w") as f:
            f.write("500\n501\n")
        with open(os.path.join(unit, "cgroup.stat"), "w") as f:
            f.write("nr_descendants 1\n")
        with open(os.path.join(unit, "t", "cgroup.procs"), "w") as f:
            f.write("")
        with open(os.path.join(unit, "t", "cgroup.threads"), "w") as f:
            f.write("8801\n")
        with mock.patch.object(selfprotect, "_task_ids", lambda pid: {500: {500, 501}, 8800: {8800, 8801}}.get(pid, set())), \
                mock.patch.object(selfprotect, "_tgid", lambda tid: {8801: 8800}.get(tid)):
            tree = selfprotect._cgroup_tree("arx.service", root=d)
        self.assertEqual(tree[unit], [500])
        self.assertEqual(tree[os.path.join(unit, "t")], [8800])


class VF_N3_ForeignLinesInArxUnits(unittest.TestCase):
    def setUp(self):
        # el Keeper de verdad, en un directorio de estado y de configuración suyos y sin llaves del estado en memoria:
        # lo que deja otra prueba (un gate-auth.json, la llave del MAC abierta) no le llega (la suite, en otro orden,
        # daba «gate-auth.json forged» aquí)
        from arx import tpmseal
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(tmp, "s"), "ARX_CONFIG_DIR": os.path.join(tmp, "c")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"])
        os.makedirs(os.environ["ARX_CONFIG_DIR"])
        keys = mock.patch.dict(tpmseal._keys, {}, clear=True)
        keys.start()
        self.addCleanup(keys.stop)
        self.show = {"arx.service": {}, "arx-gate.service": {}}
        for p in (mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: dict(self.show[unit])),
                  mock.patch.object(selfprotect, "_identity_units", lambda: selfprotect._UNITS)):   # no las del equipo
            p.start()
            self.addCleanup(p.stop)
        self.k = selfprotect.Keeper({"protect": {"enabled": True}})

    def own(self, launch):
        """Las órdenes que Arx escribe en arx.service con ese programa, como las da `systemctl show`."""
        form = "{ path=/x ; argv[]=%s ; ignore_errors=no ; start_time=[n/a] }"
        start = form % (launch + " guard")
        forms = selfprotect.own_exec_forms("arx.service", {"ExecStart": start})
        return {"ExecStart": start, **{k: form % a for k, v in forms.items() for a in v}}

    def test_arx_own_lines_say_nothing(self):
        with mock.patch.object(arxprog, "programs", lambda: {("/usr/bin/arx",)}):
            self.show["arx.service"] = {"DropInPaths": selfprotect.DROPIN, **self.own("/usr/bin/arx")}
            self.assertIn("ExecStopPost", self.show["arx.service"])          # testigo
            self.k._audit_units(now=1000.0)
        self.assertEqual(self.k.events, [])

    def test_arx_launched_as_a_module_is_also_arx(self):
        """Verificación de 7db36d6: con Arx lanzado como `python3 -m arx.cli`, sus propias órdenes salían como ajenas."""
        for launch, program in (("/usr/bin/python3 -m arx.cli", ("-m", "arx.cli")),
                                ("/usr/bin/env python3 /usr/lib/arx/arx.pyz", (arxprog.PACKAGED,))):
            self.k.events.clear()
            self.k._unit_files_at = -1e9
            with mock.patch.object(arxprog, "programs", lambda: {program}):
                self.show["arx.service"] = self.own(launch)
                self.assertIn("ExecStopPost", self.show["arx.service"], launch)          # testigo
                self.k._audit_units(now=1000.0)
            self.assertEqual(self.k.events, [], launch)

    def test_a_foreign_reload_and_drop_in_are_reported(self):
        self.show["arx.service"] = {"DropInPaths": selfprotect.DROPIN + " /etc/systemd/system/arx.service.d/rev.conf",
                                    "ExecReload": "{ path=/bin/sleep ; argv[]=/bin/sleep infinity ; ignore_errors=no }"}
        self.k._audit_units(now=1000.0)
        ev = [e for e in self.k.events if e["action"] == "self_unit_foreign"]
        self.assertEqual(ev[0]["dropins"], ["/etc/systemd/system/arx.service.d/rev.conf"])
        self.assertIn("ExecReload=/bin/sleep infinity", ev[0]["execs"][0])
        self.assertEqual(selfprotect.findings(ev)[0]["sev"], "crit")
        self.k._audit_units(now=1000.0 + selfprotect.UNIT_CHECK_S + 1)
        self.assertEqual(len([e for e in self.k.events if e["action"] == "self_unit_foreign"]), 1)   # una vez

    def test_a_drop_in_for_every_service_is_not_against_arx(self):
        """Fedora pone /usr/lib/systemd/system/service.d/10-timeout-abort.conf para todos los servicios."""
        self.show["arx.service"] = {"DropInPaths": "/usr/lib/systemd/system/service.d/10-timeout-abort.conf "
                                                   + selfprotect.DROPIN}
        self.show["arx-gate.service"] = {"DropInPaths": "/etc/systemd/system/arx-.service.d/x.conf"}
        self.k._audit_units(now=1000.0)
        ev = [e for e in self.k.events if e["action"] == "self_unit_foreign"]
        self.assertEqual([(e["unit"], e["dropins"]) for e in ev],
                         [("arx-gate.service", ["/etc/systemd/system/arx-.service.d/x.conf"])])

    def test_a_limit_changed_with_set_property_is_high(self):
        self.show["arx.service"] = {"DropInPaths": "/run/systemd/system.control/arx.service.d/50-MemoryMax.conf"}
        self.k._audit_units(now=1000.0)
        self.assertEqual(selfprotect.findings(self.k.events)[0]["sev"], "high")


class VF_N4_OnlyTheGuardianSendsTheKernelState(_Base):
    """En la fusión con cobertura-kernel: «kcover_state» aceptaba a cualquiera del linaje del guardián (sus hijos)."""

    def test_a_child_is_refused(self):
        k = selfprotect.Keeper({})
        got = []
        with mock.patch.object(k, "set_kernel_state", lambda *a, **kw: got.append(a)):
            k._dispatch("kcover_state", {"sessions": [], "marked": []}, 501)
            self.assertEqual(got, [])
            k._dispatch("kcover_state", {"sessions": [], "marked": []}, 500)
        self.assertEqual(len(got), 1)

EXECUTOR = "/usr/lib/systemd/systemd-executor"


class V0c8_OnlyDoubtFromTheLaunchMargin(_Base):
    """Verificación de 0c8abc4, punto 4 (sonda test_probe_preexec.py del revisor): entre el fork de systemd y el exec, el
    proceso principal aún es systemd-executor (no parece Arx). Una copia nacida en el margen de lanzamiento (Type=notify)
    o en la ventana de «active» (Type=simple) era entonces el ÚNICO candidato y se llevaba la identidad, y la caché."""

    def test_the_gate_before_its_exec_is_nobody_yet_and_nothing_is_cached(self):
        self.f.active["arx-gate.service"] = 30.0               # rearrancando: «active» es el de antes
        self.f.add(600, 1, exe=EXECUTOR, argv=[EXECUTOR, "--deserialize", "3"], start=4000)
        self.f.age[600] = 0.01
        self.f.add(950, 1, argv=GATE_ARGV, start=3800)          # la copia, 2 s antes del lanzamiento
        self.assertIsNone(selfprotect._main_pid("arx-gate.service"))
        self.assertNotIn("arx-gate.service", selfprotect._main_cache)
        self.assertNotIn("arx-gate.service", selfprotect._unresolved)     # sin caché: la siguiente lo vuelve a mirar
        self.f.add(600, 1, argv=GATE_ARGV, start=4000)          # el de verdad ya hizo exec: dos candidatos, la duda
        self.assertIsNone(selfprotect._main_pid("arx-gate.service"))
        self.assertEqual(selfprotect._ambiguous["arx-gate.service"], [950, 600])
        self.assertNotEqual(selfprotect.arx_procs().get(950), bpflsm.ROLE_GATE)

    def test_the_guardian_before_its_exec_neither(self):
        self.f.active["arx.service"] = 50.0
        self.f.add(500, 1, exe=EXECUTOR, argv=[EXECUTOR, "--deserialize", "3"], start=5000)
        self.f.age[500] = 0.01
        self.f.add(950, 1, start=4980)                          # la copia, 0,2 s antes
        self.assertIsNone(selfprotect._main_pid("arx.service"))
        self.assertNotEqual(selfprotect.arx_procs().get(950), bpflsm.ROLE_GUARD)

    def test_systemd_before_255_forks_itself_with_the_name_in_brackets(self):
        self.f.add(500, 1, exe="/usr/lib/systemd/systemd", argv=["/sbin/init"], start=5000)
        self.f.age[500] = 0.01
        self.f.comm[500] = "(arx)"
        self.f.add(950, 1, start=4990)
        self.assertIsNone(selfprotect._main_pid("arx.service"))
        self.assertNotIn("arx.service", selfprotect._main_cache)

    def test_an_old_executor_is_not_a_launch(self):
        """Un systemd-executor que no hace exec en 10 s no deja a la unidad sin resolver para siempre."""
        self.f.add(600, 1, exe=EXECUTOR, argv=[EXECUTOR], start=4000)
        self.f.age[600] = 30.0
        self.assertIsNone(selfprotect._main_pid("arx-gate.service"))
        self.assertIn("arx-gate.service", selfprotect._unresolved)

    def test_a_single_candidate_born_before_the_launch_is_doubt_not_identity(self):
        """El ExecStart cambiado (no es Arx) y una copia nacida justo antes del lanzamiento: un solo candidato."""
        self.f.add(600, 1, exe="/usr/bin/sleep", argv=["sleep", "infinity"], start=4000)
        self.f.add(950, 1, argv=GATE_ARGV, start=3990)          # 0,1 s antes
        self.assertIsNone(selfprotect._main_pid("arx-gate.service"))
        self.assertEqual(selfprotect._ambiguous["arx-gate.service"], [950])
        self.assertEqual(selfprotect._doubt["arx-gate.service"], "early")
        self.assertEqual(selfprotect._forged["arx-gate.service"], 600)
        self.assertEqual(selfprotect.arx_procs().get(950), bpflsm.ROLE_CHILD)
        k = selfprotect.Keeper({})
        k._identity_events({})
        f = [x for x in selfprotect.findings(k.events) if "nació antes" in x["detail"]]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "crit")

    def test_the_real_one_a_tick_early_on_proc_keeps_its_identity(self):
        """/proc trunca a ticks y systemd apunta la salida de «inactive» 0,2 ms después de lanzarlo: el de verdad
        aparece hasta un tick «antes». Eso no es nacer antes."""
        self.f.started["arx-gate.service"] = 40.0098
        self.f.add(600, 1, argv=GATE_ARGV, start=4000)          # nació a los 40,0096 s: /proc dice 40,00
        self.assertEqual(selfprotect._main_pid("arx-gate.service"), 600)
        self.assertNotIn("arx-gate.service", selfprotect._ambiguous)


class V0c8_TheGateCacheExpires(unittest.TestCase):
    """Verificación de 0c8abc4, punto 1: la caché de systemd del gate no caducaba nunca."""

    def setUp(self):
        self.addCleanup(selfprotect._unit_cache.update, {"on": False, "data": {}, "at": {}})
        self.addCleanup(selfprotect._unit_since.clear)
        p = mock.patch.object(selfprotect, "_identity_units", lambda: selfprotect._UNITS)   # no las del equipo
        p.start()
        self.addCleanup(p.stop)
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)

    def test_what_is_older_than_the_limit_is_not_known(self):
        import time
        now = time.monotonic()
        selfprotect._unit_cache.update(on=True, data={"arx.service": {"MainPID": "500"},
                                                      "arx-gate.service": {"MainPID": "600"}},
                                       at={"arx.service": now, "arx-gate.service": now - selfprotect.UNIT_STALE_S - 1})
        self.assertEqual(selfprotect._systemd_show("arx.service", ("MainPID",)), {"MainPID": "500"})
        self.assertEqual(selfprotect._systemd_show("arx-gate.service", ("MainPID",)), {})
        self.assertEqual(selfprotect.unit_cache_stale(), ["arx-gate.service"])
        self.assertIsNone(selfprotect._systemd_main("arx-gate.service"))

    def test_the_gate_says_it_once_per_episode(self):
        import time
        selfprotect._unit_cache.update(on=True, data={}, at={})
        selfprotect._unit_since.clear()
        k = selfprotect.Keeper({})
        k._identity_events({})
        self.assertEqual([e for e in k.events if e["action"] == "self_systemd_unreachable"], [])     # se acaba de preguntar
        asked = time.monotonic() - selfprotect.UNIT_SAY_S - 1
        self.assertEqual(set(selfprotect._unit_since), set(selfprotect._UNITS))
        selfprotect._unit_since.update(dict.fromkeys(selfprotect._UNITS, asked))
        k._identity_events({})
        k._identity_events({})
        ev = [e for e in k.events if e["action"] == "self_systemd_unreachable"]
        self.assertEqual(len(ev), 1)
        f = selfprotect.findings(ev)
        self.assertEqual(f[0]["sev"], "high")
        now = time.monotonic()
        selfprotect._unit_cache["at"].update({"arx.service": now, "arx-gate.service": now})
        k._identity_events({})
        selfprotect._unit_cache["at"].clear()
        k._identity_events({})
        self.assertEqual(len([e for e in k.events if e["action"] == "self_systemd_unreachable"]), 2)

    def test_one_connection_for_both_units(self):
        calls = []
        with mock.patch("arx.sdbus.show_many", lambda units, props: calls.append(units) or
                        {u: {"MainPID": "1"} for u in units}), \
                mock.patch.object(selfprotect, "_relay_present", lambda: False):
            selfprotect._refresh_units()
        self.assertEqual(calls, [("arx.service", "arx-gate.service")])
        # gatepin (revisión H1): también el relevo de una actualización mientras está (su proceso principal)
        calls.clear()
        with mock.patch("arx.sdbus.show_many", lambda units, props: calls.append(units) or
                        {u: {"MainPID": "1"} for u in units}), \
                mock.patch.object(selfprotect, "_relay_present", lambda: True):
            selfprotect._refresh_units()
        self.assertEqual(calls, [("arx.service", "arx-gate.service", "arx-gate-relay.service")])

    def test_an_unknown_unit_asks_for_fresh_news(self):
        selfprotect._unit_cache.update(on=True, data={}, at={})
        selfprotect._unit_wake.clear()
        with mock.patch.object(selfprotect, "_systemd_main", lambda unit: None):
            selfprotect._main_pid("arx.service")
        self.assertTrue(selfprotect._unit_wake.is_set())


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
