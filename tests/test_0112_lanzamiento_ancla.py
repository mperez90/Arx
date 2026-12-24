"""0.1.2 · lanzamiento: el proceso principal de una unidad de Arx se coteja con una hora de ANTES del fork.

Todas las horas que systemd da de un arranque (ExecMainStart, la salida de «inactive», la entrada en «active») son de
después del fork. En systemd 252 (núcleo 5.14) el padre mete al hijo en su cgroup tras el fork y solo después apunta
ExecMainStart: medido, 51-62 ms. Con la tolerancia fija de 50 ms, el guardián y el gate de verdad salían como «nacidos
antes del lanzamiento». El ancla es ahora la creación del cgroup de la unidad (si es de este lanzamiento) o, si no, lo
último que systemd apuntó antes de lanzarlo (la comprobación de condiciones, la entrada en «inactive», la salida de
«active»).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import arxprog, selfprotect  # noqa: E402

GUARD_ARGV = ["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "guard"]
GATE_ARGV = ["/usr/bin/python3.12", "/usr/lib/arx/arx.pyz", "gate", "run"]
OTHER_ARGV = ["/usr/bin/sleep", "infinity"]
TCK = 100
OFF = 1_700_000_000.0         # REALTIME − MONOTONIC del sistema de prueba, en segundos
UNIT = "arx.service"


class _Launch(unittest.TestCase):
    """systemd, /proc y el cgroup de mentira: las horas de systemd como las da su socket (µs, en texto)."""

    def setUp(self):
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for sub in ("state", "conf"):
            os.makedirs(os.path.join(self.d, sub))
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                           "ARX_CONFIG_DIR": os.path.join(self.d, "conf")})
        env.start()
        self.addCleanup(env.stop)
        self.procs = {1: (0, 1, "/usr/lib/systemd/systemd", ["/sbin/init"])}
        self.show: dict = {}
        self.main: dict = {}

        def stat(pid):
            p = self.procs.get(pid)
            return (p[0], p[1]) if p else None

        def ident(pid):
            p = self.procs.get(pid)
            return (p[2], p[3]) if p else None

        def show(unit, props):
            d = self.show.get(unit, {})
            return {k: d[k] for k in props if k in d}
        for p in (mock.patch.object(selfprotect, "_stat", stat),
                  mock.patch.object(selfprotect, "_exe_argv", ident),
                  mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: None),
                  mock.patch.object(arxprog, "image", lambda pid: ("0",)),
                  mock.patch.object(selfprotect, "_unit_code", lambda unit: []),
                  mock.patch.object(selfprotect, "_systemd_main", lambda unit: self.main.get(unit)),
                  mock.patch.object(selfprotect, "_systemd_show", show),
                  mock.patch.object(selfprotect, "_all_pids", lambda: list(self.procs)),
                  mock.patch.object(selfprotect, "_clk_tck", lambda: TCK),
                  mock.patch.object(selfprotect, "_suspended", lambda: 0.0),
                  mock.patch.object(selfprotect, "_age", lambda pid: 3600.0),
                  mock.patch.object(selfprotect, "_threads", lambda pid: 1),
                  mock.patch.object(selfprotect, "_comm", lambda pid: None),
                  mock.patch.object(selfprotect, "CGROUP", self.d),
                  mock.patch.object(selfprotect, "CGROUP_ROOT", os.path.join(self.d, "none"))):
            p.start()
            self.addCleanup(p.stop)

    def systemd(self, unit=UNIT, kind="simple", offsets=None, **mono):
        """Las horas de la unidad (s del reloj monotónico) con su pareja de CLOCK_REALTIME."""
        offsets = offsets or {}
        d = {"Type": kind}
        for key, v in mono.items():
            d[key + "Monotonic"] = str(int(round(v * 1e6)))
            d[key] = str(int(round((v + offsets.get(key, OFF)) * 1e6)))
        self.show[unit] = d

    def cgroup(self, at, unit=UNIT, off=OFF, mtime=None):
        """El directorio del cgroup, con su hora de acceso y de modificación (la de cambio es la de ahora)."""
        path = os.path.join(self.d, unit)
        os.makedirs(path, exist_ok=True)
        a = int(round((at + off) * 1e9))
        m = int(round(((mtime if mtime is not None else at) + off) * 1e9))
        os.utime(path, ns=(a, m))

    def proc(self, pid, born, argv=GUARD_ARGV):
        """Un hijo de pid 1 nacido a esa hora (s): /proc lo da en ticks truncados."""
        exe = argv[0]
        self.procs[pid] = (1, int(born * TCK), exe, argv)


class TheSlowLaunchOfSystemd252(_Launch):
    """Medido en Rocky 9 (systemd 252, núcleo 5.14, SELinux enforcing): condición −58,86 ms, cgroup −58,59 ms, el
    proceso entre −62,35 y −52,35 ms (ticks), ExecMainStart −0,20 ms, todo respecto de la salida de «inactive»."""

    IE = 1479.512

    def rocky(self):
        self.systemd(ConditionTimestamp=self.IE - 0.05886, InactiveEnterTimestamp=self.IE - 4318.9,
                     ActiveExitTimestamp=self.IE - 4319.0, InactiveExitTimestamp=self.IE,
                     ActiveEnterTimestamp=self.IE)
        self.cgroup(self.IE - 0.05859)

    def test_the_real_guardian_keeps_its_identity(self):
        self.rocky()
        self.proc(500, self.IE - 0.0550)           # el fork, 3,6 ms después de crear el cgroup
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)
        self.assertNotIn(UNIT, selfprotect._doubt)

    def test_with_the_old_tolerance_it_was_from_before(self):
        """La misma medida contra «50 ms antes de la salida de «inactive»»: el de verdad caía fuera."""
        self.rocky()
        self.proc(500, self.IE - 0.0550)
        self.assertTrue(selfprotect._born_early(500, (self.IE, self.IE, "simple"), None))
        self.assertFalse(selfprotect._born_early(500, (self.IE, self.IE, "simple"), selfprotect._launch_anchor(UNIT)))

    def test_the_gate_too(self):
        """El gate (Type=notify): «active» llega con READY, 3,16 s después."""
        self.systemd("arx-gate.service", "notify", ConditionTimestamp=self.IE - 0.06378,
                     InactiveExitTimestamp=self.IE, ActiveEnterTimestamp=self.IE + 3.15965)
        self.cgroup(self.IE - 0.06341, unit="arx-gate.service")
        self.proc(600, self.IE - 0.0600, GATE_ARGV)
        self.main["arx-gate.service"] = 600
        self.assertEqual(selfprotect._main_pid("arx-gate.service"), 600)

    def test_a_cgroup_bumped_after_the_launch_leaves_the_floor(self):
        """Un fichero de control nuevo (otro controlador activado en system.slice) después del lanzamiento: la hora
        del cgroup queda después del techo y no se usa; el ancla es la comprobación de condiciones."""
        self.rocky()
        self.cgroup(self.IE + 5.0)
        self.proc(500, self.IE - 0.0550)
        self.main[UNIT] = 500
        self.assertAlmostEqual(selfprotect._launch_anchor(UNIT), self.IE - 0.05886, places=5)
        self.assertEqual(selfprotect._main_pid(UNIT), 500)

    def test_a_stop_in_progress_does_not_move_the_floor(self):
        """Parando la unidad, systemd apunta la salida de «active» con el proceso aún vivo."""
        self.rocky()
        self.show[UNIT]["ActiveExitTimestampMonotonic"] = str(int((self.IE + 3600) * 1e6))
        self.show[UNIT]["ActiveExitTimestamp"] = str(int((self.IE + 3600 + OFF) * 1e6))
        self.show[UNIT]["ExecMainStartTimestampMonotonic"] = str(int((self.IE - 0.0002) * 1e6))
        self.proc(500, self.IE - 0.0550)
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)

    def test_exec_main_start_is_not_a_ceiling(self):
        """rev-lanzamiento (r8): root mueve ExecMainStart con MAINPID= (en systemd 249, a la hora del aviso). Si contara
        como techo, un cgroup con horas posteriores al lanzamiento (un fichero de control nuevo, un touch) entraría en
        el tramo y el de verdad saldría «de antes»."""
        self.rocky()
        self.show[UNIT]["ExecMainStartTimestampMonotonic"] = str(int((self.IE + 10.0) * 1e6))
        self.show[UNIT]["ExecMainStartTimestamp"] = str(int((self.IE + 10.0 + OFF) * 1e6))
        self.cgroup(self.IE + 5.0)
        self.proc(500, self.IE - 0.0550)
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)
        self.assertNotIn("ExecMainStartTimestamp", selfprotect.LAUNCH_CEIL)

    def test_a_clock_step_back_during_the_launch_never_makes_it_later(self):
        """El reloj de pared retrocede 30 ms entre la creación del cgroup y la salida de «inactive»: con el desfase de
        la salida, el cgroup parecería creado 30 ms más tarde, después del fork."""
        self.systemd(offsets={"InactiveExitTimestamp": OFF - 0.030, "ActiveEnterTimestamp": OFF - 0.030},
                     ConditionTimestamp=self.IE - 0.05886, InactiveExitTimestamp=self.IE,
                     ActiveEnterTimestamp=self.IE)
        self.cgroup(self.IE - 0.05859)
        self.proc(500, self.IE - 0.0550)
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)


class ProcessesBornBeforeTheLaunch(_Launch):
    """Un solo candidato con el programa y los argumentos de Arx, y la unidad con otro ExecStart: si nació antes del
    lanzamiento, es la duda (aviso crítico), no la identidad."""

    IE = 1479.512

    def fast(self):
        """Un lanzamiento rápido (systemd ≥ 255): condición −1,0 ms, cgroup −0,8 ms, fork −0,5 ms."""
        self.systemd(ConditionTimestamp=self.IE - 0.0010, InactiveExitTimestamp=self.IE,
                     ActiveEnterTimestamp=self.IE)
        self.cgroup(self.IE - 0.0008)
        self.proc(500, self.IE - 0.0005, OTHER_ARGV)
        self.main[UNIT] = 500

    def assertEarly(self, pid):
        self.assertIsNone(selfprotect._main_pid(UNIT))
        self.assertEqual(selfprotect._ambiguous.get(UNIT), [pid])
        self.assertEqual(selfprotect._doubt.get(UNIT), "early")
        k = selfprotect.Keeper({})
        k._identity_events({})
        f = [x for x in selfprotect.findings(k.events) if "nació antes" in x["detail"]]
        self.assertEqual([x["sev"] for x in f], ["crit"])

    def test_born_30_ms_before_the_cgroup_is_from_before(self):
        """Dentro de los 50 ms de la tolerancia de antes, que lo dejaba pasar."""
        self.fast()
        self.proc(950, self.IE - 0.030)
        self.assertEarly(950)

    def test_born_a_second_before_the_condition_check(self):
        """Sin cgroup que mirar: el suelo (la comprobación de condiciones)."""
        self.fast()
        shutil.rmtree(os.path.join(self.d, UNIT))
        self.proc(950, self.IE - 1.0)
        self.assertEarly(950)
        self.assertAlmostEqual(selfprotect._launch_anchor(UNIT), self.IE - 0.0010, places=5)

    def test_a_cgroup_time_below_the_floor_is_not_the_anchor(self):
        """El cgroup con una hora de 2 s antes de la comprobación de condiciones: no es de este lanzamiento."""
        self.fast()
        self.cgroup(self.IE - 2.0)
        self.proc(950, self.IE - 1.0)
        self.assertEarly(950)

    def test_auto_restart_with_systemd_252_and_the_cgroup_that_survives(self):
        """systemd < 254: el rearranque automático no pasa por «inactive», ni vuelve a comprobar condiciones, ni borra el
        cgroup: la salida de «inactive», la condición y el cgroup son del primer arranque. Lo que sí apunta: la salida
        de «active» cuando murió el proceso. Uno nacido mientras vivía el anterior no es de este lanzamiento."""
        self.systemd(ConditionTimestamp=99.9997, InactiveExitTimestamp=100.060, ActiveExitTimestamp=500.0,
                     ActiveEnterTimestamp=510.060)
        self.cgroup(100.0003)                       # del primer arranque
        self.proc(500, 510.0, OTHER_ARGV)          # el rearrancado (con otro ExecStart)
        self.main[UNIT] = 500
        self.proc(950, 499.0)                       # nacido antes de la muerte del anterior
        self.assertAlmostEqual(selfprotect._launch_anchor(UNIT), 510.060 - selfprotect.LAUNCH_MAX_S, places=5)
        self.assertEarly(950)

    def test_without_the_condition_check_the_launch_bounds_it(self):
        """rev-lanzamiento (L1): sin ConditionTimestamp, el suelo es la muerte del anterior, RestartSec (10 s) antes
        del fork. Lo acota la entrada en «active» de este lanzamiento (Type=simple): uno nacido 5 s antes es de antes."""
        self.systemd(InactiveExitTimestamp=100.060, ActiveExitTimestamp=500.0, ActiveEnterTimestamp=510.060)
        self.cgroup(100.0003)                       # el que sobrevive
        self.proc(500, 510.0, OTHER_ARGV)
        self.main[UNIT] = 500
        self.proc(950, 505.0)
        self.assertEarly(950)

    def test_and_the_real_one_without_it_keeps_its_identity(self):
        self.systemd(InactiveExitTimestamp=100.060, ActiveExitTimestamp=500.0, ActiveEnterTimestamp=510.060)
        self.cgroup(100.0003)
        self.proc(500, 510.0)
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)

    def test_with_the_condition_check_a_slow_pid_1_does_not_bound_it(self):
        """rev-lanzamiento2 (L1-b): con ConditionTimestamp el suelo ya está a milisegundos del fork. Si pid 1 tarda 1,5 s
        entre el fork y la salida de «inactive», el tope h − 1 s dejaría al de verdad «de antes»: no se aplica."""
        self.systemd(ConditionTimestamp=509.999, InactiveExitTimestamp=511.5, ActiveEnterTimestamp=511.5)
        self.cgroup(509.9995)
        self.proc(500, 510.0)
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)

    def gate_after_restart_252(self, real_argv):
        """systemd 252: el gate muere (salida de «active» a los 500 s), RestartSec=2 y el nuevo, a los 502; la salida de
        «inactive» es la del primer arranque y «active» (READY) aún la del anterior. Sin la comprobación de condiciones."""
        gate = "arx-gate.service"
        self.systemd(gate, "notify", InactiveExitTimestamp=100.060, ActiveExitTimestamp=500.0,
                     ActiveEnterTimestamp=103.2)
        self.show[gate]["ExecMainStartTimestampMonotonic"] = str(int(502.0002 * 1e6))
        self.cgroup(100.0003, unit=gate)
        self.proc(600, 502.0, real_argv)
        self.main[gate] = 600
        return gate

    def test_a_notify_unit_restarted_by_systemd_252_is_bounded_by_exec_main_start(self):
        """rev-lanzamiento2 (L1-c): sin ninguna hora de después del fork, ExecMainStart. Una copia nacida en la espera
        de RestartSec es de antes."""
        gate = self.gate_after_restart_252(OTHER_ARGV)
        self.proc(950, 500.5, GATE_ARGV)
        self.assertIsNone(selfprotect._main_pid(gate))
        self.assertEqual(selfprotect._doubt.get(gate), "early")

    def test_and_the_real_gate_keeps_its_identity(self):
        gate = self.gate_after_restart_252(GATE_ARGV)
        self.assertEqual(selfprotect._main_pid(gate), 600)

    def test_a_notify_unit_is_not_bounded_by_ready(self):
        """Type=notify: «active» es READY, segundos después del fork; acotar con ella dejaría al gate de verdad «de
        antes». Rearranque automático de systemd 252, sin la comprobación de condiciones."""
        gate = "arx-gate.service"
        self.systemd(gate, "notify", InactiveExitTimestamp=100.060, ActiveExitTimestamp=500.0,
                     ActiveEnterTimestamp=505.2)
        self.cgroup(100.0003, unit=gate)
        self.proc(600, 502.0, GATE_ARGV)            # READY llega 3,2 s después
        self.main[gate] = 600
        self.assertEqual(selfprotect._main_pid(gate), 600)

    def test_nor_a_simple_unit_with_exec_start_post(self):
        """Con ExecStartPost, «active» llega cuando acaba: tampoco acota."""
        self.systemd(InactiveExitTimestamp=100.060, ActiveExitTimestamp=500.0, ActiveEnterTimestamp=515.0)
        self.show[UNIT]["ExecStartPost"] = "{ path=/bin/true ; argv[]=/bin/true ; ignore_errors=no }"
        self.cgroup(100.0003)
        self.proc(500, 510.0)
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)

    def test_and_the_real_one_restarted_keeps_its_identity(self):
        self.systemd(ConditionTimestamp=99.9997, InactiveExitTimestamp=100.060, ActiveExitTimestamp=500.0,
                     ActiveEnterTimestamp=510.060)
        self.cgroup(100.0003)
        self.proc(500, 510.0)
        self.main[UNIT] = 500
        self.assertEqual(selfprotect._main_pid(UNIT), 500)

    def test_auto_restart_with_systemd_257_and_a_new_cgroup(self):
        """systemd ≥ 254: pasa por «inactive» al morir (y borra el cgroup); el nuevo se lanza RestartSec después, con
        un cgroup nuevo. Uno nacido durante la espera es de antes."""
        self.systemd(ConditionTimestamp=99.9997, InactiveEnterTimestamp=500.0, ActiveExitTimestamp=500.0,
                     InactiveExitTimestamp=500.0002, ActiveEnterTimestamp=510.0006)
        self.cgroup(510.0)
        self.proc(500, 510.0004, OTHER_ARGV)
        self.main[UNIT] = 500
        self.proc(950, 505.0)
        self.assertAlmostEqual(selfprotect._launch_anchor(UNIT), 510.0, places=5)
        self.assertEarly(950)

    def test_a_gate_that_dies_before_ready(self):
        """Type=notify, systemd ≥ 254: el gate muere arrancando (nunca llegó a «active»): solo la entrada en «inactive»
        marca su muerte. El cgroup nuevo es posterior al techo (la entrada en «active» es la del arranque anterior)."""
        gate = "arx-gate.service"
        self.systemd(gate, "notify", ConditionTimestamp=99.9997, ActiveExitTimestamp=300.0,
                     InactiveEnterTimestamp=500.0, InactiveExitTimestamp=500.0002, ActiveEnterTimestamp=100.5)
        self.cgroup(502.0, unit=gate)
        self.proc(600, 502.0004, OTHER_ARGV)
        self.main[gate] = 600
        self.proc(950, 499.0, GATE_ARGV)            # nacido mientras arrancaba el anterior
        self.assertAlmostEqual(selfprotect._launch_anchor(gate), 500.0, places=5)
        self.assertIsNone(selfprotect._main_pid(gate))
        self.assertEqual(selfprotect._doubt.get(gate), "early")


class WhatTheAnchorIsMadeOf(_Launch):

    def test_the_earliest_of_the_three_times_of_the_directory(self):
        """La de acceso no la mueve un fichero de control nuevo; la de cambio solo avanza."""
        self.cgroup(100.0, mtime=200.0)
        self.assertAlmostEqual(selfprotect._cgroup_born(UNIT), 100.0 + OFF, places=3)

    def test_without_the_cgroup_nothing(self):
        self.assertIsNone(selfprotect._cgroup_born(UNIT))

    def test_without_times_of_systemd_the_old_rule(self):
        self.assertIsNone(selfprotect._launch_anchor(UNIT))
        self.systemd(InactiveExitTimestamp=100.0, ActiveEnterTimestamp=100.0)
        self.assertIsNone(selfprotect._launch_anchor(UNIT))        # sin suelo

    def test_dates_from_systemctl_leave_the_floor(self):
        """`systemctl show` da las horas de pared como fecha: sin desfase no se convierte la del cgroup."""
        self.systemd(ConditionTimestamp=99.999, InactiveExitTimestamp=100.0, ActiveEnterTimestamp=100.0)
        for k in ("ConditionTimestamp", "InactiveExitTimestamp", "ActiveEnterTimestamp"):
            self.show[UNIT][k] = "Mon 2026-12-21 03:33:40 UTC"
        self.cgroup(99.9995)
        self.assertAlmostEqual(selfprotect._launch_anchor(UNIT), 99.999, places=5)

    def test_the_gate_keeps_them_in_its_cache(self):
        props = selfprotect._gate_props()
        for p in selfprotect.LAUNCH_PROPS + ("Type", "ExecStartPost", "ExecMainStartTimestampMonotonic"):
            self.assertIn(p, props)
        self.assertEqual(len(props), len(set(props)))


if __name__ == "__main__":
    unittest.main()
