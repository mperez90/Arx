"""0.1.2 · bajada (B1): los scripts del paquete en una bajada autorizada a una versión anterior.

El preinst de una versión anterior no sabe parar una unidad que niega la parada a mano (RefuseManualStop, el drop-in de
la autoprotección). Lo hace el prerm de la instalada («upgrade <anterior>»; en el .rpm, su %triggerprein): con el
permiso de esa versión ya comprobado, el gate se va (lo decide él) y solo entonces se quitan sus drop-ins y el del vigía
del DNS, se relee systemd y se para el vigía. Sin permiso, o si el gate no se va, nada se toca y la transacción falla
antes de desempaquetar. Cortado a mitad, lo termina el postrm de la que se va, o el postinst abort-upgrade devuelve el
gate. Y el gate solo se va con el permiso usado por ESA transacción, viva.
"""
import os

os.environ["ARX_LANG"] = "es"

import subprocess  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from test_0112_preinst import _Scripts, deb_script, read  # noqa: E402

DPKG = r"""#!/bin/sh
[ "$1" = --compare-versions ] || exit 1
exec "$REAL_PY" -c '
import re, sys
def k(v):
    m = re.match(r"(\d+(?:\.\d+)*)(?:~?(rc|a|b)(\d+))?", v)
    n = tuple(int(x) for x in m.group(1).split(".")) + (0,) * 6
    return n[:6] + (({"a": 0, "b": 1, "rc": 2}[m.group(2)], int(m.group(3))) if m.group(2) else (3, 0))
a, op, b = sys.argv[1:4]
r = {"gt": k(a) > k(b), "lt": k(a) < k(b), "ge": k(a) >= k(b), "le": k(a) <= k(b), "eq": k(a) == k(b)}[op]
sys.exit(0 if r else 1)' "$2" "$3" "$4"
"""
ARX = r"""#!/bin/sh
echo "arx $*" >> "$FAKE/calls"
case "$*" in
  "authorize-upgrade --help") cat "$FAKE/arx.help" 2>/dev/null; exit 0 ;;
  "authorize-upgrade --check stop") exit "$(cat "$FAKE/verdict.rc" 2>/dev/null || echo 0)" ;;
  "authorize-upgrade --check upgrade"*) cat "$FAKE/arx.check.out" 2>/dev/null
    exit "$(cat "$FAKE/arx.check.rc" 2>/dev/null || echo 0)" ;;
esac
exit 0
"""


def rpm_trigger() -> str:
    build = read("packaging/build-rpm.sh")
    spec = build.split('cat > "$TOP/SPECS/arx.spec" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
    env = {"PATH": "/usr/bin:/bin", "VERSION": "0.1.3", "RPMVER": "0.1.3", "RELEASE": "1", "TOP": "/x",
           "GATE_RESCUE_B64": "eA=="}
    spec = subprocess.run(["bash", "-c", "cat <<EOF\n" + spec + "\nEOF\n"], env=env, capture_output=True, text=True,
                          check=True).stdout
    from _pkg_scripts import inline
    spec = inline(spec)
    head = "\n%triggerprein -- arx\n"
    assert spec.count(head) == 1
    return "#!/bin/sh\n" + spec.split(head, 1)[1].split("\n%postun\n", 1)[0].replace("%%", "%") + "\n"


class _Down(_Scripts):
    DPKG = DPKG
    ARX = ARX
    # quien se para por un conflicto ve la parada planeada de la transacción (su StopPolicy la pide)
    SYSTEMD_RUN = _Scripts.SYSTEMD_RUN.replace(
        '    echo "conflict-stop $u" >> "$FAKE/calls" ;;',
        '    echo "conflict-stop $u" >> "$FAKE/calls"\n'
        '    [ -f "$FAKE/../run/arx/planned-stop" ] && echo "planned $u" >> "$FAKE/calls" ;;')
    SYSTEMCTL = _Scripts.SYSTEMCTL.replace(
        "  disable)\n",
        '  is-enabled) cat "$FAKE/$(unit "$last").enabled" 2>/dev/null || echo disabled ;;\n'
        "  disable)\n"
        '    for a in "$@"; do case "$a" in disable|--now) ;; *) echo disabled > "$FAKE/$(unit "$a").enabled" ;; esac; done\n')

    def setUp(self):
        super().setUp()
        os.makedirs(os.path.join(self.d, "etc/systemd/system/arx-dnsearly.service.d"))
        open(os.path.join(self.d, "etc/systemd/system/arx-dnsearly.service"), "w").close()
        self.ddropin = os.path.join(self.d, "etc/systemd/system/arx-dnsearly.service.d/50-arx-protect.conf")
        with open(self.ddropin, "w") as f:
            f.write("[Unit]\nRefuseManualStop=yes\n")
        self.put("arx-dnsearly.service.state", "active")
        self.put("arx-dnsearly.service.enabled", "enabled")

    def gone(self, path):
        return not os.path.exists(path)


class TheDebDowngrade(_Down):
    MARK = "run/arx/package-upgrade-active"
    REFUSED = "arx authorize-upgrade --mark-refused"     # el gate la anota en su conjunto, no en un fichero

    def test_with_the_permit_the_guardian_then_the_gate_leave_and_then_their_dropins_go(self):
        r, calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([self.state(u) for u in ("arx.service", "arx-gate.service", "arx-dnsearly.service")],
                         ["inactive"] * 3)
        self.assertTrue(self.gone(self.gdropin) and self.gone(self.ddropin))
        self.assertTrue(os.path.exists(self.dropin))           # el del guardián no se quita nunca
        self.assertTrue(self.exists(self.MARK))                # la versión anterior arranca su guardián (su postinst)
        self.assertFalse(self.exists("run/arx/planned-stop"))
        self.assertNotIn(self.REFUSED, calls)
        guard_at = calls.index("conflict-stop arx.service")
        dns_at = calls.index("conflict-stop arx-dnsearly.service")
        gate_at = calls.index("conflict-stop arx-gate.service")
        self.assertLess(calls.index("arx authorize-upgrade --check stop"), guard_at)
        self.assertLess(guard_at, dns_at)
        self.assertLess(dns_at, gate_at)          # el gate avala la parada del guardián y la del vigía: después
        self.assertIn("planned arx.service", calls)
        self.assertIn("planned arx-dnsearly.service", calls)   # se va por la transacción, sin negarse antes
        self.assertNotIn("planned arx-gate.service", calls)
        self.assertIn("daemon-reload", calls[gate_at:])        # el drop-in sale con el gate ya fuera

    def enabled(self, unit):
        with open(os.path.join(self.fake, unit + ".enabled")) as f:
            return f.read().strip()

    def test_the_dns_watch_is_disabled_for_the_older_version_and_marked_to_come_back(self):
        r, _calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.enabled("arx-dnsearly.service"), "disabled")   # no falla en cada arranque de la anterior
        self.assertTrue(self.exists("var/lib/arx/dnsearly-reenable"))

    def test_a_dns_watch_that_was_disabled_stays_so_and_unmarked(self):
        self.put("arx-dnsearly.service.enabled", "disabled")
        r, _calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.exists("var/lib/arx/dnsearly-reenable"))

    def test_without_the_permit_nothing_is_touched(self):
        self.put("arx.check.rc", "3")
        r, calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 1)
        self.assertEqual([self.state(u) for u in ("arx.service", "arx-gate.service")], ["active"] * 2)
        self.assertTrue(os.path.exists(self.gdropin) and os.path.exists(self.ddropin))
        self.assertNotIn("conflict-stop arx-gate.service", calls)
        self.assertNotIn("conflict-stop arx.service", calls)

    def test_a_guardian_that_would_refuse_is_not_asked_and_the_transaction_is_marked(self):
        self.put("verdict.rc", "3")
        r, calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("guardian does not stop", r.stderr)
        self.assertEqual([self.state(u) for u in ("arx.service", "arx-gate.service")], ["active"] * 2)
        self.assertNotIn("conflict-stop arx.service", calls)
        self.assertIn(self.REFUSED, calls)                     # la transacción, anotada por el gate

    def test_a_guardian_that_does_not_stop_leaves_no_mark_to_start_it(self):
        self.put("arx.service.refuse", "1")
        self.alive_in_cgroup("arx.service")
        r, calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("guardian did not stop", r.stderr)
        self.assertFalse(self.exists(self.MARK) or self.exists("run/arx/planned-stop"))
        self.assertEqual(self.state("arx-gate.service"), "active")
        self.assertIn(self.REFUSED, calls)

    def test_a_gate_that_does_not_leave_keeps_its_dropins_and_the_transaction_is_refused(self):
        self.put("arx-gate.service.refuse", "1")
        self.alive_in_cgroup("arx-gate.service")             # niega el SIGTERM y sigue en su cgroup
        r, calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("gate did not leave", r.stderr)
        self.assertTrue(os.path.exists(self.gdropin) and os.path.exists(self.ddropin))
        self.assertEqual(self.state("arx-dnsearly.service"), "active")      # se paró antes del gate, y vuelve
        self.assertTrue(self.exists(self.MARK))              # el postrm abort-upgrade devuelve el guardián
        self.assertIn(self.REFUSED, calls)                   # y el preinst de la anterior se niega (upgrade_permit)

    def test_an_upgrade_does_not_stop_anything_here(self):
        r, calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.4")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([self.state(u) for u in ("arx.service", "arx-gate.service")], ["active"] * 2)
        self.assertTrue(os.path.exists(self.gdropin))
        self.assertNotIn("arx authorize-upgrade --check upgrade --to 0.1.4", calls)

    def test_a_dns_watch_that_does_not_stop_fails_the_transaction(self):
        self.put("arx-dnsearly.service.refuse", "1")
        self.alive_in_cgroup("arx-dnsearly.service")
        r, calls = self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("DNS watch did not stop", r.stderr)
        # la unidad «failed» con su proceso vivo vuelve a estar sana: una instancia nueva toma el relevo de la vieja
        at = calls.index("reset-failed arx-dnsearly.service")
        self.assertEqual(calls[at + 1], "start arx-dnsearly.service")
        self.assertEqual(self.state("arx-dnsearly.service"), "active")
        self.assertEqual(self.state("arx-gate.service"), "active")     # el gate no se tocó
        self.assertIn(self.REFUSED, calls)

    def test_no_file_of_the_refusal_is_written(self):
        self.put("verdict.rc", "3")
        self.run_script(deb_script("prerm"), "upgrade", "0.1.1.1")
        self.assertFalse(self.exists("run/arx/downgrade-refused"))     # nada que root pueda escribir sin cuenta


class TheUnitIsGoneOnlyWithNothingLeftInItsCgroup(_Down):
    """arx_unit_gone: la unidad parada para systemd, sin proceso principal y sin nadie en su cgroup. Su cgroup, el que dice
    systemd (leído antes de pararla: parada ya no lo dice) y los sitios de una unidad de Arx: su arx.slice o
    system.slice (instalada antes de él), en cgroup v2 y en el árbol híbrido (unified y systemd)."""
    UNIT = "arx-gate.service"

    def gone(self, cg=""):
        from _pkg_scripts import inline
        r, _calls = self.run_script(inline("@ARX_PKG_STOP@\n") + f'arx_unit_gone {self.UNIT} "{cg}"; echo "rc=$?"\n')
        return r.stdout.strip().endswith("rc=0")

    def test_each_place_where_a_process_of_it_can_be_left(self):
        self.put(f"{self.UNIT}.state", "failed")               # systemd se rindió: lo da por parado
        for where in ("arx.slice", "system.slice", "unified/arx.slice", "unified/system.slice", "systemd/arx.slice",
                      "systemd/system.slice"):
            with self.subTest(where=where):
                self.alive_in_cgroup(self.UNIT, where)
                self.assertFalse(self.gone())
                os.unlink(os.path.join(self.d, "sys/fs/cgroup", where, self.UNIT, "cgroup.procs"))
        self.assertTrue(self.gone())

    def test_the_cgroup_systemd_said_before_it_stopped(self):
        self.put(f"{self.UNIT}.state", "failed")
        self.alive_in_cgroup(self.UNIT, "otro.slice")
        self.assertTrue(self.gone())                          # sin decirlo systemd, ese sitio no se conoce
        self.assertFalse(self.gone("/otro.slice/arx-gate.service"))

    def test_stopping_reads_it_first(self):
        self.put(f"{self.UNIT}.cg", "/otro.slice/arx-gate.service")
        self.put(f"{self.UNIT}.refuse", "1")
        self.alive_in_cgroup(self.UNIT, "otro.slice")
        from _pkg_scripts import inline
        r, _calls = self.run_script(inline("@ARX_PKG_STOP@\n") + f'arx_stop_unit {self.UNIT}; echo "rc=$?"\n')
        self.assertTrue(r.stdout.strip().endswith("rc=1"), r.stdout + r.stderr)


class CutHalfway(_Down):
    """El prerm cortado en cada paso: lo que queda lo terminan el postrm de la versión que se va (con «upgrade
    <anterior>», tras desempaquetar) o, si dpkg aborta, el postinst abort-upgrade de la instalada."""

    def gate_left(self):
        self.put("arx-gate.service.state", "inactive")

    def test_cut_after_the_gate_left_the_postrm_finishes(self):
        self.gate_left()
        r, calls = self.run_script(deb_script("postrm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.gone(self.gdropin) and self.gone(self.ddropin))
        self.assertEqual(self.state("arx-dnsearly.service"), "inactive")
        self.assertIn("daemon-reload", calls)

    def test_cut_after_the_dropins_went_the_postrm_stops_the_dns_watch(self):
        self.gate_left()
        os.unlink(self.gdropin)
        os.unlink(self.ddropin)
        r, _calls = self.run_script(deb_script("postrm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.state("arx-dnsearly.service"), "inactive")

    def test_the_postrm_touches_nothing_while_the_gate_lives(self):
        r, _calls = self.run_script(deb_script("postrm"), "upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.gdropin) and os.path.exists(self.ddropin))

    def test_the_postrm_of_an_upgrade_touches_nothing(self):
        self.gate_left()
        r, _calls = self.run_script(deb_script("postrm"), "upgrade", "0.1.4")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.gdropin) and os.path.exists(self.ddropin))

    def test_an_aborted_downgrade_brings_the_gate_back(self):
        self.gate_left()
        r, calls = self.run_script(deb_script("postinst"), "abort-upgrade", "0.1.1.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.state("arx-gate.service"), "active")
        self.assertIn("arx service refresh-maintenance", calls)   # repone lo que faltara de la autoprotección


class TheRpmDowngrade(_Down):
    def test_the_trigger_runs_the_same_ordered_exit(self):
        self.put("arx.check.out", "0.1.1.1-1")
        r, calls = self.run_script(rpm_trigger())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("arx authorize-upgrade --check upgrade", calls)
        self.assertEqual([self.state(u) for u in ("arx.service", "arx-gate.service")], ["inactive"] * 2)
        self.assertLess(calls.index("conflict-stop arx.service"), calls.index("conflict-stop arx-gate.service"))
        self.assertTrue(self.gone(self.gdropin) and self.gone(self.ddropin))
        self.assertTrue(self.exists("run/arx/package-upgrade-active"))   # el %post de la anterior arranca su guardián

    def test_without_the_permit_the_trigger_refuses(self):
        self.put("arx.check.rc", "3")
        r, _calls = self.run_script(rpm_trigger())
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.state("arx-gate.service"), "active")
        self.assertTrue(os.path.exists(self.gdropin))

    def rpm(self, *, cmp_new="0"):
        """rpm de mentira: instalada la 0.1.3-1; `cmp_new`, lo que da comparar la que se instala con ella."""
        p = os.path.join(self.bin, "rpm")
        with open(p, "w") as f:
            f.write('#!/bin/sh\ncase "$*" in *vercmp*"\'0.1.3-1\', \'0.1.3-1\'"*) echo 0 ;; *vercmp*) echo %s ;; '
                    '"-q "*) echo 0.1.3-1 ;; *) exit 1 ;; esac\n' % cmp_new)
        os.chmod(p, 0o755)

    def stays(self, rc):
        r, calls = self.run_script(rpm_trigger())
        self.assertEqual(r.returncode, rc, r.stderr)
        self.assertEqual([self.state(u) for u in ("arx.service", "arx-gate.service")], ["active"] * 2)
        self.assertTrue(os.path.exists(self.gdropin))
        self.assertIn("arx authorize-upgrade --check upgrade", calls)

    def test_the_same_version_again_does_not_stop_arx(self):
        self.rpm()
        self.put("arx.check.out", "0.1.3-1")
        self.stays(0)

    def test_a_newer_one_is_checked_and_its_own_scripts_do_the_rest(self):
        self.rpm(cmp_new="1")
        self.put("arx.check.out", "0.1.4-1")
        self.stays(0)
        self.put("arx.check.rc", "3")
        self.stays(1)

    def test_no_answer_about_a_newer_one(self):
        self.rpm(cmp_new="1")
        self.put("arx.check.out", "0.1.4-1")
        self.put("arx.check.rc", "124")
        self.stays(0)
        self.governed()
        self.stays(0)                      # el permiso de una cuenta es para las anteriores


class TheGateLeavesOnlyForTheTransactionThatUsedThePermit(unittest.TestCase):
    def policy(self, permits):
        from arx.modules import selfprotect
        p = selfprotect.GateStopPolicy.__new__(selfprotect.GateStopPolicy)
        p.keeper = types.SimpleNamespace(permits=permits)
        return p

    def permit(self, used=True, via_pid=4242, born=777, until=None):
        import time
        p = {"what": "downgrade", "to": "0.1.1.1", "until": until or time.time() + 600}
        if used:
            p.update(used_at=time.time(), used_by={"via": "/usr/bin/dpkg", "via_pid": via_pid, "via_born": born})
        return p

    def test_used_by_a_live_transaction(self):
        from arx.modules import selfprotect
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 777) if pid == 4242 else None):
            self.assertTrue(self.policy({"downgrade": self.permit()})._permitted_transaction())

    def test_not_used_or_expired_or_another_process(self):
        import time
        from arx.modules import selfprotect
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 777) if pid == 4242 else (1, 9)):
            self.assertFalse(self.policy({"downgrade": self.permit(used=False)})._permitted_transaction())
            self.assertFalse(self.policy({"downgrade": self.permit(until=time.time() - 1)})._permitted_transaction())
            self.assertFalse(self.policy({"downgrade": self.permit(via_pid=5555)})._permitted_transaction())
            self.assertFalse(self.policy({"downgrade": self.permit(born=None)})._permitted_transaction())
        with mock.patch.object(selfprotect, "_stat", lambda pid: None):       # la transacción ya acabó
            self.assertFalse(self.policy({"downgrade": self.permit()})._permitted_transaction())

    def test_the_used_permit_notes_its_transaction(self):
        from arx.modules import selfprotect, upgrade_permit
        k = types.SimpleNamespace(_event=lambda *a, **kw: None)
        p = {"what": "downgrade", "to": "0.1.1.1", "by": "ana"}
        reply = {}
        with mock.patch.object(upgrade_permit, "asking_manager", lambda pid: ("/usr/bin/dpkg", 4242)), \
                mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "_comm", lambda pid: "arx"), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 777)):
            self.assertTrue(selfprotect.Keeper._permit_counts(k, p, 99, reply))
        self.assertEqual((p["used_by"]["via_pid"], p["used_by"]["via_born"]), (4242, 777))


OLD = os.path.join(HERE, "data", "deb-0.1.1.1")   # los scripts del .deb de 0.1.1.1, tal cual los dejó su build-deb.sh
# el Arx instalado niega al preinst de la anterior lo que su prerm marcó (upgrade_permit.refused_here)
# el gate anota la transacción negada (--mark-refused) y el Arx instalado se la niega al preinst de la anterior
ARX_SEQ = ARX.replace('  "authorize-upgrade --check upgrade"*) cat',
                      '  "authorize-upgrade --mark-refused"*) : > "$FAKE/gate-refused"; exit 0 ;;\n'
                      '  "authorize-upgrade --check upgrade"*)\n'
                      '    [ -f "$FAKE/gate-refused" ] && exit 3\n'
                      '    cat')


class TheWholeDpkgSequence(_Down):
    """La bajada entera en el orden de dpkg (Debian Policy 6.6), con los scripts de esta versión y los de 0.1.1.1:
    prerm de la instalada «upgrade 0.1.1.1» (si falla: prerm de la nueva «failed-upgrade», que en 0.1.1.1 acepta), preinst
    de la nueva (si falla: su postrm y el postinst de la instalada, «abort-upgrade»), desempaquetar, postrm de la
    instalada y postinst de la nueva."""
    ARX = ARX_SEQ

    def old(self, name):
        with open(os.path.join(OLD, name), encoding="utf-8") as f:
            return f.read()

    def dpkg(self):
        steps = []

        def run(text, *args):
            r, _calls = self.run_script(text, *args)
            steps.append((args[0], r.returncode))
            return r.returncode
        if run(deb_script("prerm"), "upgrade", "0.1.1.1") != 0 and run(self.old("prerm"), "failed-upgrade", "0.1.3"):
            run(deb_script("postinst"), "abort-upgrade", "0.1.1.1")
            return steps
        if run(self.old("preinst"), "upgrade", "0.1.3") != 0:
            run(self.old("postrm"), "abort-upgrade", "0.1.3")
            run(deb_script("postinst"), "abort-upgrade", "0.1.1.1")
            return steps
        steps.append(("unpack", 0))
        run(deb_script("postrm"), "upgrade", "0.1.1.1")
        run(self.old("postinst"), "configure", "0.1.3")
        return steps

    def test_with_the_permit_the_older_version_comes_up_with_its_guardian(self):
        steps = self.dpkg()
        self.assertIn(("unpack", 0), steps)
        self.assertEqual(steps[-1], ("configure", 0))
        self.assertEqual(self.state("arx.service"), "active")              # su postinst, por la marca
        self.assertFalse(self.exists("run/arx/package-upgrade-active"))
        self.assertTrue(self.gone(self.gdropin) and self.gone(self.ddropin))

    def test_a_gate_that_does_not_leave_stops_the_transaction_before_unpacking(self):
        self.put("arx-gate.service.refuse", "1")
        self.alive_in_cgroup("arx-gate.service")
        steps = self.dpkg()
        self.assertEqual(steps[:3], [("upgrade", 1), ("failed-upgrade", 0), ("upgrade", 1)])
        self.assertNotIn(("unpack", 0), steps)
        self.assertEqual(self.state("arx.service"), "active")              # el postrm abort-upgrade lo devuelve
        self.assertTrue(os.path.exists(self.gdropin) and os.path.exists(self.ddropin))

    def test_without_the_permit_the_older_preinst_refuses_too(self):
        self.put("arx.check.rc", "3")
        steps = self.dpkg()
        self.assertNotIn(("unpack", 0), steps)
        self.assertEqual(self.state("arx-gate.service"), "active")
        self.assertEqual(self.state("arx.service"), "active")


class TheRpmTriggerAsksWithoutAVersion(unittest.TestCase):
    """`arx authorize-upgrade --check upgrade` sin --to (el %triggerprein no la sabe): la del paquete que tiene abierto el
    gestor de paquetes, cada una comprobada; se imprimen. Sin poder leerla, como hasta ahora."""

    def run_cli(self, found, verdicts=None):
        import argparse
        import contextlib
        import io
        from arx import cli
        from arx.modules import upgrade_permit as up
        seen = []

        def check(what, to, background=False, path=None):
            seen.append((what, to, path))
            return (verdicts or {}).get(to, (True, ""))
        out, err = io.StringIO(), io.StringIO()
        args = argparse.Namespace(check="upgrade", to=None, file=None, remove=False)
        with mock.patch.object(cli, "_is_root", lambda: True), \
                mock.patch.object(up, "transaction_packages", found if callable(found) else lambda strict=False: found), \
                mock.patch.object(up, "check", check), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.cmd_authorize_upgrade(args)
        return rc, out.getvalue(), err.getvalue(), seen

    def test_the_version_of_the_package_being_installed(self):
        rc, out, _err, seen = self.run_cli([("/var/cache/dnf/arx-0.1.1.1-1.noarch.rpm", "0.1.1.1-1")])
        self.assertEqual((rc, out.strip()), (0, "0.1.1.1-1"))
        self.assertEqual(seen, [("upgrade", "0.1.1.1-1", "/var/cache/dnf/arx-0.1.1.1-1.noarch.rpm")])

    def test_denied_is_3(self):
        rc, _out, err, _seen = self.run_cli([("/x.rpm", "0.1.1.1-1")], {"0.1.1.1-1": (False, "arx: sin permiso")})
        self.assertEqual(rc, 3)
        self.assertIn("sin permiso", err)

    def test_unreadable_falls_back_to_the_old_check(self):
        def unreadable(strict=False):
            raise ValueError("x")
        _rc, _out, _err, seen = self.run_cli(unreadable)
        self.assertEqual(seen, [("upgrade", None, None)])


if __name__ == "__main__":
    unittest.main()
