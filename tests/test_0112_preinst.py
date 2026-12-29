"""0.1.2 · preinst: an upgrade of Arx that the running Arx does not accept changes nothing.

Before stopping anything, the package scripts ask the installed Arx what its guardian will decide
(`arx authorize-upgrade --check stop`, the same decision the guardian makes); after each stop they check that the unit
really stopped (no main process, nothing in its cgroup) instead of trusting the exit code of `systemctl stop`.

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stderr, redirect_stdout  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cli, sdbus  # noqa: E402
from arx.modules import selfprotect, service  # noqa: E402
import _nohost  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


class TheStopVerdict(unittest.TestCase):
    """What the guardian would decide if the package being installed now asked it to stop."""

    def setUp(self):
        self.pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
        self.window = False
        self.seen = []
        self.refusal = None

        def without(background=False):
            self.seen.append(background)
            return self.refusal

        for p in (mock.patch.object(selfprotect.StopPolicy, "_window", lambda pol, st: self.window),
                  mock.patch.object(self.pol, "_package_without_permit", without)):
            p.start()
            self.addCleanup(p.stop)

    def test_without_self_protection_it_leaves(self):
        pol = selfprotect.StopPolicy({"protect": {"enabled": False}})
        with mock.patch.object(selfprotect, "package_transaction", lambda: self.fail("no hace falta mirar")):
            self.assertIsNone(pol.package_verdict())

    def test_an_accepted_package_leaves_and_a_refused_one_says_why(self):
        with mock.patch.object(selfprotect, "package_transaction", lambda: True):
            self.assertIsNone(self.pol.package_verdict(background=True))
            self.refusal = "arx: sin permiso:  sudo arx authorize-upgrade --to 0.1.3"
            self.assertEqual(self.pol.package_verdict(background=True), self.refusal)
        self.assertEqual(self.seen, [True, True])

    def test_the_window_lets_a_refused_package_through(self):
        self.refusal = "no"
        self.window = True
        with mock.patch.object(selfprotect, "package_transaction", lambda: True):
            self.assertIsNone(self.pol.package_verdict())

    def test_outside_a_transaction_of_the_package_it_does_not_leave(self):
        with mock.patch.object(selfprotect, "package_transaction", lambda: False):
            self.assertIn("transacción", self.pol.package_verdict())
            self.assertNotIn("nombre del fichero", self.pol.package_verdict())
            with mock.patch.dict(os.environ, {"DPKG_MAINTSCRIPT_NAME": "preinst"}):
                self.assertIn("por dentro diga que es arx", self.pol.package_verdict())   # desde un paquete
            self.window = True
            self.assertIsNone(self.pol.package_verdict())
        self.assertEqual(self.seen, [])

    def test_the_guardian_decides_the_same_way(self):
        """decide(), con la marca de la parada planeada, da lo mismo que la pregunta del preinst."""
        with mock.patch.object(selfprotect, "package_transaction", lambda: True), \
                mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: p == selfprotect.PLANNED_STOP):
            self.assertEqual(self.pol.decide(), "package")
            self.refusal = "sin permiso"
            self.assertIsNone(self.pol.decide())
            self.assertEqual(self.pol.why_refused, "sin permiso")
            self.window = True
            self.assertEqual(self.pol.decide(), "unlocked")


class TheCheckForThePackage(unittest.TestCase):
    def run_cli(self, verdict):
        err, out = io.StringIO(), io.StringIO()

        def pv(pol, background=False):
            self.assertTrue(background)
            if isinstance(verdict, Exception):
                raise verdict
            return verdict
        with mock.patch.object(cli, "_is_root", lambda: True), \
                mock.patch.object(selfprotect.StopPolicy, "package_verdict", pv), \
                redirect_stderr(err), redirect_stdout(out):
            rc = cli.main(["authorize-upgrade", "--check", "stop"])
        return rc, err.getvalue()

    def test_three_with_the_reason_when_the_guardian_would_refuse(self):
        rc, err = self.run_cli("arx: sin permiso:  sudo arx authorize-upgrade --to 0.1.3")
        self.assertEqual(rc, 3)
        self.assertIn("sudo arx authorize-upgrade --to 0.1.3", err)

    def test_zero_when_it_would_leave(self):
        self.assertEqual(self.run_cli(None), (0, ""))

    def test_one_when_it_cannot_be_told(self):
        rc, err = self.run_cli(RuntimeError("x"))
        self.assertEqual(rc, 1)
        self.assertIn("RuntimeError", err)


class AUnitThatReallyStopped(unittest.TestCase):
    def gone(self, show, members=(), procs=False):
        with mock.patch.object(sdbus, "show", lambda unit, props: show), \
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit, root=None: list(members)), \
                mock.patch.object(selfprotect, "_unit_procs", lambda unit: procs):
            return selfprotect.unit_gone("arx.service")

    def test_stopped_is_no_main_process_and_nobody_in_its_cgroup(self):
        self.assertTrue(self.gone({"ActiveState": "inactive", "MainPID": "0"}))
        self.assertTrue(self.gone({"ActiveState": "failed", "MainPID": "0"}))
        self.assertFalse(self.gone({"ActiveState": "failed", "MainPID": "0"}, members=[4242]))
        self.assertFalse(self.gone({"ActiveState": "inactive", "MainPID": "0"}, procs=True))
        self.assertFalse(self.gone({"ActiveState": "inactive", "MainPID": "4242"}))
        for st in ("active", "activating", "reloading", "deactivating"):
            self.assertFalse(self.gone({"ActiveState": st, "MainPID": "0"}), st)

    def test_both_slices_and_the_cgroups_below_count(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        root = os.path.join(d, "cg")
        unit_dirs = {"arx.slice": os.path.join(root, "arx.slice", "arx.service"),
                     "system.slice": os.path.join(root, "system.slice", "arx.service")}
        for u in unit_dirs.values():
            os.makedirs(os.path.join(u, "inner"))
            for x in (root, os.path.dirname(u), u, os.path.join(u, "inner")):
                open(os.path.join(x, "cgroup.controllers"), "w").close()
            for x, n in ((u, 1), (os.path.join(u, "inner"), 0)):
                with open(os.path.join(x, "cgroup.stat"), "w") as f:
                    f.write(f"nr_descendants {n}\nnr_dying_descendants 0\n")
                open(os.path.join(x, "cgroup.procs"), "w").close()

        def gone():
            with mock.patch.object(sdbus, "show", lambda unit, props: {"ActiveState": "inactive", "MainPID": "0"}), \
                    mock.patch.object(selfprotect, "CGROUP", os.path.join(root, "arx.slice")), \
                    mock.patch.object(selfprotect, "LEGACY_CGROUP", os.path.join(root, "system.slice")), \
                    mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: None), \
                    mock.patch.object(selfprotect, "_unit_procs", lambda unit: False):
                return selfprotect.unit_gone("arx.service")
        self.assertTrue(gone())
        for where, u in unit_dirs.items():
            with open(os.path.join(u, "inner", "cgroup.procs"), "w") as f:
                f.write("4242\n")
            self.assertFalse(gone(), where)        # parada, systemd ya no dice en cuál estuvo: se miran los dos
            open(os.path.join(u, "inner", "cgroup.procs"), "w").close()
        self.assertTrue(gone())

    def test_what_cannot_be_read_is_not_stopped(self):
        self.assertFalse(self.gone(None))
        self.assertFalse(self.gone({}))


class TheUninstall(unittest.TestCase):
    """service.uninstall does not go on while the guardian keeps running, and leaves things as they were."""

    def setUp(self):
        self.calls = []
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.planned = os.path.join(self.d, "planned-stop")
        self.dns_unit = os.path.join(self.d, "arx-dnsearly.service")
        self.alive = set()
        _nohost.own_root(self)

        def sc(*args, **kw):
            self.calls.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        for p in (mock.patch.object(service, "_systemd_available", lambda: True),
                  mock.patch.object(service, "_is_root", lambda: True),
                  mock.patch.object(service, "systemctl", sc),
                  mock.patch.object(service, "PLANNED_STOP", self.planned),
                  mock.patch.object(service, "DNSEARLY_UNIT_PATH", self.dns_unit),
                  mock.patch.object(service.config, "load_config", lambda: {"protect": {"enabled": True}}),
                  mock.patch.object(selfprotect, "window_open", lambda: True),
                  mock.patch.object(selfprotect, "remove_dropin", lambda: self.calls.append(("remove_dropin",))),
                  mock.patch.object(selfprotect, "write_dropin", lambda: self.calls.append(("write_dropin",))),
                  mock.patch.object(selfprotect, "unit_gone", lambda u: u not in self.alive),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: self.calls.append(("gate", req["op"]))),
                  mock.patch.object(selfprotect, "release_relay", lambda **kw: self.calls.append(("relay",)))):
            p.start()
            self.addCleanup(p.stop)
        with open(self.dns_unit, "w") as f:
            f.write("[Unit]\n")

    def test_a_guardian_that_keeps_running_leaves_everything_in_place(self):
        self.alive = {"arx.service"}
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(service.uninstall(), service.UNINSTALL_STILL_RUNNING)
        self.assertIn("arx.service no se paró", out.getvalue())
        self.assertIn("arx protect unlock", out.getvalue())
        self.assertFalse(os.path.exists(self.planned))
        self.assertTrue(os.path.exists(self.dns_unit))
        self.assertIn(("enable", "arx"), [c[:2] for c in self.calls])
        self.assertIn(("write_dropin",), self.calls)
        self.assertNotIn(("gate", "forget_dns_watch"), self.calls)
        self.assertFalse([c for c in self.calls if c[:3] == ("disable", "--now", "arx-gate")])

    def test_a_gate_that_keeps_running_keeps_what_it_holds(self):
        self.alive = {"arx-gate.service"}
        cleared = []
        from arx.modules import kshield
        with mock.patch.object(kshield, "PinStore", lambda create=False: mock.Mock(clear=lambda: cleared.append(1))), \
                mock.patch.object(service, "_gate_holds_removal", lambda: False), \
                mock.patch.object(service.maintenance, "stop_all", lambda: None), \
                mock.patch.object(service, "runcmd", mock.Mock(tool=lambda n: None, run=mock.Mock())), \
                redirect_stdout(io.StringIO()) as out:
            try:
                service.uninstall()
            except Exception:  # noqa: BLE001 - lo que viene después (las unidades) no es de esta prueba
                pass
        self.assertIn("arx-gate no se paró", out.getvalue())
        self.assertEqual(cleared, [])
        self.assertEqual([c for c in self.calls if c == ("relay",)], [("relay",)])   # solo el de antes de pararlo


class _Scripts(unittest.TestCase):
    """The scripts of the packages, as the builders leave them, run with a systemctl and an Arx of their own and the
    paths in a temporary directory."""

    SYSTEMCTL = r"""#!/bin/sh
echo "$*" >> "$FAKE/calls"
unit() { case "$1" in *.*) echo "$1" ;; *) echo "$1.service" ;; esac; }
state() { cat "$FAKE/$1.state" 2>/dev/null || echo inactive; }
stop1() {
  if [ -f "$FAKE/$1.refuse" ]; then echo failed > "$FAKE/$1.state"
  else echo inactive > "$FAKE/$1.state"; find "$FAKE/cg/" -path "*/$1/cgroup.procs" -exec rm -f {} + 2>/dev/null; fi
}
for last in "$@"; do :; done
case "$1" in
  show)
    u=$(unit "$last")
    case "$*" in
      *"-p ActiveState -p MainPID"*) echo "ActiveState=$(state "$u")"; echo "MainPID=$(cat "$FAKE/$u.main" 2>/dev/null || echo 0)"
        # como systemd: el cgroup se dice mientras corre; parada, nada
        case "$(state "$u")" in active|activating|deactivating|reloading) echo "ControlGroup=$(cat "$FAKE/$u.cg" 2>/dev/null)" ;; *) echo "ControlGroup=" ;; esac ;;
      *"-p ControlGroup --value"*) case "$(state "$u")" in active|activating|deactivating|reloading) cat "$FAKE/$u.cg" 2>/dev/null ;; esac ;;
      *"-p RefuseManualStop"*) [ -f "$FAKE/../etc/systemd/system/$u.d/50-arx-protect.conf" ] && echo yes || echo no ;;
      *) state "$u" ;;
    esac ;;
  stop)
    for a in "$@"; do
      [ "$a" = stop ] && continue
      u=$(unit "$a")
      # como systemd: una parada a mano de una unidad con RefuseManualStop=yes se niega
      if [ -f "$FAKE/../etc/systemd/system/$u.d/50-arx-protect.conf" ]; then echo "refused $u" >> "$FAKE/calls"; exit 1; fi
      stop1 "$u"
    done ;;
  start)
    for a in "$@"; do
      [ "$a" = start ] && continue
      u=$(unit "$a")
      cat "$FAKE/$u.start.state" 2>/dev/null > "$FAKE/$u.state" || echo active > "$FAKE/$u.state"
      [ ! -f "$FAKE/$u.start.rc" ] || exit "$(cat "$FAKE/$u.start.rc")"
    done ;;
  disable)
    case "$*" in *--now*) for a in "$@"; do case "$a" in disable|--now) ;; *) stop1 "$(unit "$a")" ;; esac; done ;; esac ;;
esac
exit 0
"""
    ARX = r"""#!/bin/sh
echo "arx $*" >> "$FAKE/calls"
case "$*" in
  "authorize-upgrade --help") cat "$FAKE/arx.help" 2>/dev/null; exit 0 ;;
  "--version") echo "Arx 0.1.3"; exit 0 ;;
  "authorize-upgrade --check stop") [ -f "$FAKE/verdict.msg" ] && cat "$FAKE/verdict.msg" >&2
    exit "$(cat "$FAKE/verdict.rc" 2>/dev/null || echo 0)" ;;
  "authorize-upgrade --check guardian"|"authorize-upgrade --check gate"|"authorize-upgrade --check gate-leaves")
    exit "$(cat "$FAKE/registered.$3.rc" 2>/dev/null || echo 0)" ;;
  "service uninstall") exit "$(cat "$FAKE/uninstall.rc" 2>/dev/null || echo 0)" ;;
  "service refresh-maintenance") [ -f "$FAKE/refresh.msg" ] && cat "$FAKE/refresh.msg" >&2
    exit "$(cat "$FAKE/refresh.rc" 2>/dev/null || echo 0)" ;;
  "authorize-upgrade --check upgrade"*) exit "$(cat "$FAKE/arx.check.rc" 2>/dev/null || echo 0)" ;;
esac
exit 0
"""
    SYSTEMD_RUN = r"""#!/bin/sh
echo "systemd-run $*" >> "$FAKE/calls"
for a in "$@"; do
  case "$a" in Conflicts=*) u=${a#Conflicts=}
    if [ -f "$FAKE/$u.refuse" ]; then echo failed > "$FAKE/$u.state"
    else echo inactive > "$FAKE/$u.state"; find "$FAKE/cg/" -path "*/$u/cgroup.procs" -exec rm -f {} + 2>/dev/null; fi
    echo "conflict-stop $u" >> "$FAKE/calls" ;;
  esac
done
exit 0
"""
    DPKG = '#!/bin/sh\n[ "$1" = --compare-versions ] && [ "$3" = gt ] && exit 0\nexit 1\n'
    PYTHON = r"""#!/bin/sh
case "$*" in
  *arx-tpm-precheck*) cat > /dev/null; cat "$FAKE/tpm" 2>/dev/null || echo none; exit 0 ;;
  *notify.send*) for a in "$@"; do last=$a; done; echo "notify $last" >> "$FAKE/calls"; exit 0 ;;
esac
exec "$REAL_PY" "$@"
"""
    HELP = "usage: arx authorize-upgrade [-h] [--to TO] [--remove] [--check {upgrade,remove,stop}]\n"
    SLEEP = '#!/bin/sh\necho "sleep $*" >> "$FAKE/calls"\n'
    PATHS = ("/run/", "/etc/", "/var/lib/", "/sys/fs/cgroup/", "/sys/fs/bpf/")

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.fake = os.path.join(self.d, "fake")
        self.bin = os.path.join(self.d, "bin")
        for sub in ("fake", "bin", "run/systemd/system", "etc/systemd/system/arx.service.d",
                    "etc/systemd/system/arx-gate.service.d", "etc/arx", "sys/fs/cgroup/system.slice"):
            os.makedirs(os.path.join(self.d, sub))
        os.symlink(os.path.join(self.d, "sys/fs/cgroup"), os.path.join(self.fake, "cg"))
        for name in ("arx.service", "arx-gate.service"):
            open(os.path.join(self.d, "etc/systemd/system", name), "w").close()
        self.dropin = os.path.join(self.d, "etc/systemd/system/arx.service.d/50-arx-protect.conf")
        self.gdropin = os.path.join(self.d, "etc/systemd/system/arx-gate.service.d/50-arx-protect.conf")
        for p in (self.dropin, self.gdropin):
            with open(p, "w") as f:
                f.write("[Unit]\nRefuseManualStop=yes\n")
        for name, text in (("systemctl", self.SYSTEMCTL), ("arx", self.ARX), ("dpkg", self.DPKG),
                           ("python3", self.PYTHON), ("systemd-run", self.SYSTEMD_RUN), ("sleep", self.SLEEP)):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.put("arx.help", self.HELP)
        self.put("arx.service.state", "active")
        self.put("arx-gate.service.state", "active")

    def put(self, name, value):
        with open(os.path.join(self.fake, name), "w") as f:
            f.write(value + ("" if value.endswith("\n") else "\n"))

    def alive_in_cgroup(self, unit, where="system.slice"):
        d = os.path.join(self.d, "sys/fs/cgroup", where, unit)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "cgroup.procs"), "w") as f:
            f.write("4242\n")

    def pinned_set(self):
        os.makedirs(os.path.join(self.d, "sys/fs/bpf/arx-sec-1"))

    def between_stops(self, calls):
        """What was done after the guardian was out and before the gate was asked to stop."""
        return [c for c in calls[calls.index("conflict-stop arx.service"):calls.index("conflict-stop arx-gate.service")]
                if c.startswith("sleep")]

    def governed(self):
        with open(os.path.join(self.d, "etc/arx/config.json"), "w") as f:
            f.write('{"accounts_since": 1}\n')

    def localize(self, text):
        text = text.replace("/usr/bin/arx", os.path.join(self.bin, "arx"))
        for prefix in self.PATHS:
            text = text.replace(prefix, self.d + prefix)
        return text

    def run_script(self, text, *args, env_extra=None, tty=None):
        path = os.path.join(self.d, "script")
        text = self.localize(text)
        if tty is not None:                       # lo que se contesta en la terminal
            ttyf = os.path.join(self.d, "tty")
            with open(ttyf, "w") as f:
                f.write(tty)
            text = text.replace("/dev/tty", ttyf)
        with open(path, "w") as f:
            f.write(text)
        calls = os.path.join(self.fake, "calls")
        if os.path.exists(calls):
            os.unlink(calls)
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "FAKE": self.fake, "REAL_PY": sys.executable,
               **({"DEBIAN_FRONTEND": "noninteractive"} if tty is None else {}), **(env_extra or {})}
        r = subprocess.run(["/bin/sh", path, *args], env=env, capture_output=True, text=True, timeout=120)
        try:
            with open(calls) as f:
                return r, f.read().split("\n")
        except FileNotFoundError:
            return r, []

    def state(self, unit):
        with open(os.path.join(self.fake, unit + ".state")) as f:
            return f.read().strip()

    def exists(self, rel):
        return os.path.exists(os.path.join(self.d, rel))


def deb_script(name):
    text = read("packaging/build-deb.sh").split(f'cat > "$PKG/DEBIAN/{name}" <<\'EOF\'\n', 1)[1].split("\nEOF\n", 1)[0]
    from _pkg_scripts import inline
    return inline(text + "\n").replace("@ARX_DEB_VERSION@", "0.1.3").replace("@ARX_PY_VERSION@", "0.1.3")


def rpm_scriptlet(name, end):
    build = read("packaging/build-rpm.sh")
    spec = build.split('cat > "$TOP/SPECS/arx.spec" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
    env = {"PATH": "/usr/bin:/bin", "VERSION": "0.1.3", "RPMVER": "0.1.3", "RELEASE": "1", "TOP": "/x",
           "GATE_RESCUE_B64": base64.encodebytes(b"raise SystemExit(1)\n").decode().rstrip()}
    spec = subprocess.run(["bash", "-c", "cat <<EOF\n" + spec + "\nEOF\n"], env=env, capture_output=True, text=True,
                          check=True).stdout
    from _pkg_scripts import inline
    spec = inline(spec)
    body = spec.split(f"\n%{name}\n", 1)[1].split(f"\n%{end}\n", 1)[0].replace("%%", "%")
    return "#!/bin/sh\n" + body + "\n"


class TheDebUpgrade(_Scripts):
    def preinst(self):
        return self.run_script(deb_script("preinst"), "upgrade", "0.1.2")

    def test_with_a_pinned_set_the_gate_has_two_rounds_before_its_stop(self):
        self.pinned_set()
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.between_stops(calls), ["sleep 5"])

    def test_without_a_pinned_set_or_with_the_gate_out_there_is_no_wait(self):
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.between_stops(calls), [])
        self.pinned_set()
        self.put("arx.service.state", "active")
        self.put("arx-gate.service.state", "inactive")
        r, calls = self.preinst()
        self.assertNotIn("sleep 5", calls)

    def test_what_arx_will_refuse_is_not_asked_and_nothing_changes(self):
        self.put("verdict.rc", "3")
        self.put("verdict.msg", "arx: sin permiso. Una cuenta lo permite:  sudo arx authorize-upgrade --to 0.1.3")
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertIn("sudo arx authorize-upgrade --to 0.1.3", r.stderr)
        self.assertIn("nothing was changed", r.stderr)
        self.assertFalse([c for c in calls if c.startswith(("stop", "daemon-reload"))], calls)
        self.assertTrue(os.path.exists(self.dropin) and os.path.exists(self.gdropin))
        self.assertFalse(self.exists("run/arx/package-upgrade-active"))
        self.assertFalse(self.exists("run/arx/package-transaction"))
        self.assertEqual(self.state("arx.service"), "active")

    def test_an_accepted_upgrade_stops_the_guardian_and_then_the_gate_without_removing_the_dropins(self):
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(calls.index("arx authorize-upgrade --check stop"), calls.index("conflict-stop arx.service"))
        self.assertLess(calls.index("conflict-stop arx.service"), calls.index("conflict-stop arx-gate.service"))
        self.assertTrue(os.path.exists(self.dropin) and os.path.exists(self.gdropin))   # nunca se quitan
        self.assertFalse([c for c in calls if c.startswith("refused")], calls)
        self.assertTrue(self.exists("run/arx/package-upgrade-active"))

    def test_without_selfprotection_it_is_a_plain_stop(self):
        os.unlink(self.dropin)
        os.unlink(self.gdropin)
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("stop arx.service", calls)
        self.assertFalse([c for c in calls if c.startswith("systemd-run")], calls)

    def test_a_guardian_left_in_its_cgroup_is_not_stopped(self):
        """systemctl stop vuelve con 0 y systemd da la unidad por parada, pero su proceso sigue en el cgroup."""
        self.put("arx.service.refuse", "")
        self.alive_in_cgroup("arx.service")
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertIn("keeps running", r.stderr)
        self.assertTrue(os.path.exists(self.dropin), "la autoprotección vuelve tal cual")
        self.assertFalse(self.exists("run/arx/package-upgrade-active"))
        self.assertNotIn("conflict-stop arx-gate.service", calls)

    def test_a_main_process_that_is_still_there_is_not_stopped(self):
        self.put("arx.service.refuse", "")
        self.put("arx.service.main", "4242")
        r, _calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertTrue(os.path.exists(self.dropin))

    def test_a_gate_that_keeps_running_stops_the_upgrade_and_the_guardian_comes_back(self):
        self.put("arx-gate.service.refuse", "")
        self.alive_in_cgroup("arx-gate.service")
        r, _calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertIn("gate did not stop", r.stderr)
        self.assertTrue(os.path.exists(self.dropin) and os.path.exists(self.gdropin))
        self.assertTrue(self.exists("run/arx/package-upgrade-active"), "el postrm (abort-upgrade) lo vuelve a arrancar")
        r, calls = self.run_script(deb_script("postrm"), "abort-upgrade", "0.1.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(calls.index("start arx-gate.service"), calls.index("start arx.service"))
        self.assertEqual(self.state("arx.service"), "active")
        self.assertFalse(self.exists("run/arx/package-upgrade-active"))

    def test_after_an_aborted_upgrade_the_dropins_are_where_they_were(self):
        r, _calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)
        r, calls = self.run_script(deb_script("postrm"), "abort-upgrade", "0.1.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.dropin) and os.path.exists(self.gdropin))
        self.assertEqual(self.state("arx.service"), "active")

    def test_an_arx_that_does_not_know_the_question_is_not_asked(self):
        self.put("arx.help", "usage: arx authorize-upgrade [--check {upgrade,remove}]\n")
        self.put("verdict.rc", "3")
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("arx authorize-upgrade --check stop", calls)

    def test_no_answer_is_refused_only_with_accounts(self):
        self.put("verdict.rc", "124")
        r, _calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_answer_with_accounts_is_refused(self):
        self.governed()
        self.put("verdict.rc", "124")
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertIn("governed by Arx accounts", r.stderr)
        self.assertNotIn("conflict-stop arx.service", calls)

    def test_no_answer_with_what_the_gate_sealed_is_refused_too(self):
        os.makedirs(os.path.join(self.d, "var/lib/arx"), exist_ok=True)
        self.put("verdict.rc", "124")
        for text, rc in (('{"governs": true}', 1), ('{"photos": {"config": {"accounts_since": 17.5}}}', 1),
                         ('{"governs": false, "photos": {"config": {"accounts_since": null}}}', 0)):
            with open(os.path.join(self.d, "var/lib/arx/gate-auth.json"), "w", newline="\n") as f:
                f.write(text)
            r, _calls = self.preinst()
            self.assertEqual(r.returncode, rc, (text, r.stderr))

    def test_every_script_asks_the_same_way(self):
        said = []
        for name in ("build-deb.sh", "build-rpm.sh", "dpkg-guard"):
            with open(os.path.join(os.path.dirname(__file__), "..", "packaging", name), encoding="utf-8", newline="\n") as f:
                lines = f.read().replace("\\\\\n", "\\\n").split("\n")
            said += ["\n".join(lines[i:i + 2]) for i, line in enumerate(lines) if line.startswith("governed()")]
        self.assertEqual(len(said), 6)
        self.assertEqual(len(set(said)), 1, set(said))

    def test_a_stop_already_under_way_has_to_end_for_real(self):
        self.put("arx.service.state", "deactivating")
        self.put("arx.service.refuse", "")
        self.alive_in_cgroup("arx.service")
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("arx authorize-upgrade --check stop", calls)


class TheTwelveWordsAreSaidBefore(_Scripts):
    """From an Arx that does not seal its gate's state with the TPM yet, on a server with Arx accounts whose TPM already
    had an NV counter: the accounts will need their 12 recovery words. Said before anything is touched."""

    def preinst(self, **kw):
        return self.run_script(deb_script("preinst"), "upgrade", "0.1.1.1", **kw)

    def test_without_a_terminal_it_does_not_upgrade_and_says_it_on_arxs_channels(self):
        self.governed()
        self.put("tpm", "counter")
        r, calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertIn("12 recovery words", r.stderr)
        self.assertIn("sudo arx account recover", r.stderr)
        self.assertIn("nothing was changed", r.stderr)
        self.assertTrue([c for c in calls if c.startswith("notify Arx:") and "12 recovery words" in c], calls)
        self.assertFalse([c for c in calls if c.startswith(("stop", "arx authorize-upgrade --check"))], calls)
        self.assertTrue(os.path.exists(self.dropin))
        self.assertFalse(self.exists("run/arx/package-transaction"))

    def test_on_a_terminal_the_owner_chooses(self):
        self.governed()
        self.put("tpm", "counter")
        r, calls = self.preinst(tty="n\n")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("conflict-stop arx.service", calls)
        with open(os.path.join(self.d, "tty")) as f:
            self.assertIn("Go on with the upgrade?", f.read())
        self.setUp()
        self.governed()
        self.put("tpm", "counter")
        r, calls = self.preinst(tty="y\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("conflict-stop arx.service", calls)

    def test_said_and_accepted_beforehand_it_goes_on_without_a_terminal(self):
        self.governed()
        self.put("tpm", "counter")
        r, calls = self.preinst(env_extra={"ARX_UPGRADE_RECOVER": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("conflict-stop arx.service", calls)

    def test_nothing_is_said_when_it_is_not_the_case(self):
        for tpm in ("none", "sealed", "unknown"):
            self.governed()
            self.put("tpm", tpm)
            r, calls = self.preinst()
            self.assertEqual(r.returncode, 0, (tpm, r.stderr))
            self.assertNotIn("12 recovery words", r.stderr)
        self.setUp()
        self.put("tpm", "counter")                           # sin cuentas no hay códigos que perder
        r, _calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_rpm_says_it_too(self):
        self.governed()
        self.put("tpm", "counter")
        r, calls = self.run_script(rpm_scriptlet("pre", "post"), "2")
        self.assertEqual(r.returncode, 1)
        self.assertIn("12 recovery words", r.stderr)
        self.assertFalse([c for c in calls if c.startswith("stop")], calls)


class WhatTheTpmShows(unittest.TestCase):
    """packaging/tpm-precheck.py: it only reads (GetCapability and NV_ReadPublic)."""

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("tpm_precheck", os.path.join(ROOT, "packaging",
                                                                                  "tpm-precheck.py"))
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        dev = os.path.join(self.d, "tpmrm0")
        open(dev, "w").close()
        self.m.DEVICES, self.m.STATE = (dev,), self.d
        self.sent = []

    def answer(self, indices):
        import struct

        def xfer(dev, cc, body):
            self.sent.append(cc)
            if cc == self.m.CC_GET_CAPABILITY:
                return 0, bytes([0]) + struct.pack(">II", self.m.TPM_CAP_HANDLES, len(indices)) + \
                    b"".join(struct.pack(">I", i) for i in indices)
            idx = struct.unpack(">I", body)[0]
            attrs = indices[idx]
            return 0, struct.pack(">HIHI", 14, idx, 0x000B, attrs) + struct.pack(">HH", 0, 8)
        self.m._xfer = xfer

    def run_main(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = self.m.main()
        return rc, out.getvalue().strip()

    def test_a_written_counter_is_seen(self):
        self.answer({0x01400001: (1 << 4) | (1 << 29)})
        self.assertEqual(self.run_main(), (0, "counter"))
        self.assertEqual(set(self.sent), {self.m.CC_GET_CAPABILITY, self.m.CC_NV_READPUBLIC})

    def test_an_ordinary_index_or_a_counter_never_written_is_not(self):
        self.answer({0x01400001: (0 << 4) | (1 << 29), 0x01400002: 1 << 4})
        self.assertEqual(self.run_main(), (0, "none"))

    def test_a_machine_that_already_sealed_is_not_a_first_time(self):
        open(os.path.join(self.d, self.m.GATE_SEAL_KEY), "w").close()
        self.answer({0x01400001: (1 << 4) | (1 << 29)})
        self.assertEqual(self.run_main(), (0, "sealed"))
        self.assertEqual(self.sent, [])

    def test_without_a_tpm_or_with_one_that_does_not_answer(self):
        self.m.DEVICES = (os.path.join(self.d, "nada"),)
        self.assertEqual(self.run_main(), (0, "none"))
        self.m.DEVICES = (os.path.join(self.d, "tpmrm0"),)

        def broken(dev, cc, body):
            raise OSError(5, "EIO")
        self.m._xfer = broken
        self.assertEqual(self.run_main(), (2, "unknown"))


class TheDebRemoval(_Scripts):
    def test_a_failed_upgrade_of_the_installed_prerm_is_not_a_way_around(self):
        """dpkg llama a «new-prerm failed-upgrade» si el prerm del instalado falló: lo que se instala es esta versión."""
        self.put("arx.check.rc", "3")
        dpkg = '#!/bin/sh\n[ "$1" = --compare-versions ] && [ "$3" = gt ] && [ "$2" = 9.9 ] && exit 0\nexit 1\n'
        with open(os.path.join(self.bin, "dpkg"), "w") as f:
            f.write(dpkg)
        r, calls = self.run_script(deb_script("prerm"), "failed-upgrade", "0.1.3")
        self.assertEqual(r.returncode, 1)
        self.assertIn("arx authorize-upgrade --check upgrade --to 0.1.3", calls)

    def test_a_guardian_that_keeps_running_is_not_removed(self):
        self.put("uninstall.rc", "4")
        r, _calls = self.run_script(deb_script("prerm"), "remove")
        self.assertEqual(r.returncode, 1)
        self.assertIn("nothing was removed", r.stderr)

    def test_the_fallback_does_not_remove_units_under_a_running_guardian(self):
        self.put("uninstall.rc", "1")
        self.put("arx.service.refuse", "")
        self.alive_in_cgroup("arx.service")
        r, calls = self.run_script(deb_script("prerm"), "remove")
        self.assertEqual(r.returncode, 1)
        self.assertIn("arx.service did not stop", r.stderr)
        self.assertTrue(self.exists("etc/systemd/system/arx.service"))
        self.assertIn("enable arx", calls)

    def test_the_fallback_removes_them_once_stopped(self):
        self.put("uninstall.rc", "1")
        left = ("etc/systemd/system/arx.slice.d/60-arx-limits.conf",
                "etc/systemd/system/arx-maintenance.slice.d/60-arx-limits.conf",
                "etc/systemd/system/arx.service.d/60-arx-proxy.conf",
                "etc/systemd/system/arx-learn.timer", "etc/systemd/system/arx-learn.service")
        for rel in left:
            os.makedirs(os.path.dirname(os.path.join(self.d, rel)), exist_ok=True)
            with open(os.path.join(self.d, rel), "w") as f:
                f.write("[Unit]\n")
        r, calls = self.run_script(deb_script("prerm"), "remove")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.exists("etc/systemd/system/arx.service"))
        for rel in left:                                   # nada que apunte después a un programa que ya no está
            self.assertFalse(self.exists(rel), rel)
        for rel in ("etc/systemd/system/arx.slice.d", "etc/systemd/system/arx-maintenance.slice.d"):
            self.assertFalse(self.exists(rel), rel)
        self.assertIn("disable --now arx-learn.timer", calls)


class TheRpmUpgrade(_Scripts):
    def pre(self):
        return self.run_script(rpm_scriptlet("pre", "post"), "2")

    def test_with_a_pinned_set_the_gate_has_two_rounds_before_its_stop(self):
        self.pinned_set()
        r, calls = self.pre()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.between_stops(calls), ["sleep 5"])

    def test_without_a_pinned_set_or_with_the_gate_out_there_is_no_wait(self):
        r, calls = self.pre()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.between_stops(calls), [])
        self.pinned_set()
        self.put("arx.service.state", "active")
        self.put("arx-gate.service.state", "inactive")
        r, calls = self.pre()
        self.assertNotIn("sleep 5", calls)

    def test_the_version_before_is_kept_even_without_run_arx(self):
        if os.path.isdir(os.path.join(self.d, "run", "arx")):
            os.rmdir(os.path.join(self.d, "run", "arx"))
        r, _calls = self.pre()
        self.assertNotIn("pkg-old-version", r.stderr)
        self.assertTrue(self.exists("run/arx/pkg-old-version"))

    def test_what_arx_will_refuse_is_not_asked_and_nothing_changes(self):
        self.put("verdict.rc", "3")
        self.put("verdict.msg", "arx: sin permiso:  sudo arx authorize-upgrade --to 0.1.3")
        r, calls = self.pre()
        self.assertEqual(r.returncode, 1)
        self.assertIn("sudo arx authorize-upgrade --to 0.1.3", r.stderr)
        self.assertFalse([c for c in calls if c.startswith("stop")], calls)
        self.assertTrue(os.path.exists(self.dropin))
        self.assertFalse(self.exists("run/arx/package-transaction"))

    def test_an_accepted_upgrade_stops_the_guardian_and_then_the_gate(self):
        r, calls = self.pre()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(calls.index("arx authorize-upgrade --check stop"), calls.index("conflict-stop arx.service"))
        self.assertLess(calls.index("conflict-stop arx.service"), calls.index("conflict-stop arx-gate.service"))

    def test_a_guardian_left_in_its_cgroup_is_not_stopped(self):
        self.put("arx.service.refuse", "")
        self.alive_in_cgroup("arx.service")
        r, calls = self.pre()
        self.assertEqual(r.returncode, 1)
        self.assertTrue(os.path.exists(self.dropin))
        self.assertNotIn("conflict-stop arx-gate.service", calls)

    def test_a_gate_that_keeps_running_starts_the_guardian_again_here(self):
        """En rpm no hay vuelta atrás que lo arranque: lo que el %pre paró, lo vuelve a arrancar él."""
        self.put("arx-gate.service.refuse", "")
        self.alive_in_cgroup("arx-gate.service")
        r, calls = self.pre()
        self.assertEqual(r.returncode, 1)
        self.assertIn("start arx.service", calls)
        self.assertEqual(self.state("arx.service"), "active")
        self.assertTrue(os.path.exists(self.dropin) and os.path.exists(self.gdropin))
        self.assertFalse(self.exists("run/arx/package-upgrade-active"))


class TheRpmRemoval(_Scripts):
    def test_a_guardian_that_keeps_running_is_not_removed(self):
        self.put("uninstall.rc", "4")
        r, _calls = self.run_script(rpm_scriptlet("preun", "postun"), "0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("nothing was removed", r.stderr)

    def test_the_fallback_does_not_remove_units_under_a_running_guardian(self):
        self.put("uninstall.rc", "1")
        self.put("arx.service.refuse", "")
        self.alive_in_cgroup("arx.service")
        r, _calls = self.run_script(rpm_scriptlet("preun", "postun"), "0")
        self.assertEqual(r.returncode, 1)
        self.assertTrue(self.exists("etc/systemd/system/arx.service"))


class TheSharedHelpers(unittest.TestCase):
    def test_they_go_into_both_packages_unchanged(self):
        helpers = read("packaging/pkg-stop.sh")
        self.assertNotIn("%", helpers)
        self.assertNotIn("`", helpers)
        self.assertEqual(deb_script("preinst").count("arx_unit_gone() {"), 1)
        self.assertEqual(rpm_scriptlet("pre", "post").count("arx_unit_gone() {"), 1)
        self.assertEqual(read("packaging/build-rpm.sh").count("@ARX_PKG_STOP@\n"), 4)   # %pre, %post, %preun y %triggerprein (B1)

    def test_no_script_trusts_the_exit_code_of_a_stop(self):
        for text in (deb_script("preinst"), deb_script("prerm"), rpm_scriptlet("pre", "post"),
                     rpm_scriptlet("preun", "postun")):
            self.assertNotIn("if ! systemctl stop", text)
            self.assertNotIn("if systemctl stop", text)


if __name__ == "__main__":
    unittest.main()


class WhatThePackageSaysAtTheEnd(_Scripts):
    """After an upgrade of a configured Arx: one line, from which version to which, and what is left to do; the guide to
    put it on guard, only when it is not configured yet (accounts, not the authorization word). The same in the .rpm."""

    def postinst(self, *args):
        return self.run_script(deb_script("postinst"), *args)

    def test_an_undone_change_does_not_say_updated(self):
        os.makedirs(os.path.join(self.d, "etc", "arx"), exist_ok=True)
        with open(os.path.join(self.d, "etc", "arx", "config.json"), "w") as f:
            f.write("{}")
        r, _calls = self.postinst("abort-upgrade", "0.1.1.1")
        self.assertNotIn("updated", r.stdout)
        self.assertIn("Arx stays at 0.1.3: the change to 0.1.1.1 was undone.", r.stdout)
        for args in (("abort-remove",), ("abort-remove", "in-favour", "otro", "1.0"),
                     ("abort-deconfigure", "in-favour", "otro", "1.0")):
            r, _calls = self.postinst(*args)
            self.assertNotIn("updated", r.stdout, args)           # solo configure dice de qué versión a cuál

    def test_an_upgrade_of_a_configured_arx_says_one_line(self):
        with open(os.path.join(self.d, "etc/arx/config.json"), "w") as f:
            f.write("{}\n")
        r, _calls = self.postinst("configure", "0.1.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Arx 0.1.2 -> 0.1.3: updated.", r.stdout)
        self.assertNotIn("To put it on guard", r.stdout)
        self.assertNotIn("pending", r.stdout)

    def test_what_is_left_to_do_is_said(self):
        with open(os.path.join(self.d, "etc/arx/config.json"), "w") as f:
            f.write("{}\n")
        os.unlink(os.path.join(self.d, "etc/systemd/system/arx.service"))
        r, _calls = self.postinst("configure", "0.1.2")
        self.assertIn("pending: the 24/7 defense is not installed:  sudo arx service install", r.stdout)

    def test_a_new_install_shows_the_guide_with_the_account(self):
        r, _calls = self.postinst("configure", "")
        self.assertIn("To put it on guard", r.stdout)
        self.assertIn("your account (passphrase and authenticator app)", r.stdout)
        self.assertNotIn("authorization word", r.stdout)

    def test_the_rpm_says_the_same(self):
        with open(os.path.join(ROOT, "packaging", "build-rpm.sh"), encoding="utf-8") as f:
            rpm = f.read()
        post = rpm.split("\n%post\n", 1)[1].split("\n%preun\n", 1)[0]
        self.assertIn('if [ "\\$1" -ge 2 ] && [ -f /etc/arx/config.json ]; then', post)
        self.assertIn("-> $VERSION: updated.", post)
        self.assertIn("pending: the 24/7 defense is not installed:  sudo arx service install", post)
        self.assertIn("your account (passphrase and authenticator app)", post)
        self.assertNotIn("authorization word", post)
        self.assertIn("/run/arx/pkg-old-version", rpm.split("\n%pre\n", 1)[1].split("\n%post\n", 1)[0])


class WhenAStepFails(_Scripts):
    """The scripts of an upgrade with each step failing in turn: at the end the self-protection drop-ins are in place,
    or the output (what apt or dnf show) says why not. Never in silence."""

    def preinst(self):
        return self.run_script(deb_script("preinst"), "upgrade", "0.1.2")

    def dropins_in_place(self):
        return os.path.exists(self.dropin) and os.path.exists(self.gdropin)

    def test_everything_goes_well(self):
        r, _calls = self.preinst()
        self.assertEqual(r.returncode, 0, r.stderr)
        r, _calls = self.run_script(deb_script("postinst"), "configure", "0.1.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.dropins_in_place())
        self.assertNotIn("failed", r.stderr)

    def test_the_unpack_fails_and_dpkg_aborts(self):
        self.assertEqual(self.preinst()[0].returncode, 0)
        r, _calls = self.run_script(deb_script("postrm"), "abort-upgrade", "0.1.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.dropins_in_place())
        self.assertEqual(self.state("arx.service"), "active")

    def test_the_stop_fails(self):
        self.put("arx.service.refuse", "")
        self.alive_in_cgroup("arx.service")
        r, _calls = self.preinst()
        self.assertEqual(r.returncode, 1)
        self.assertTrue(self.dropins_in_place())
        self.assertIn("keeps running", r.stderr)

    def test_the_disk_is_full_when_the_units_are_refreshed(self):
        self.assertEqual(self.preinst()[0].returncode, 0)
        self.put("refresh.rc", "1")
        self.put("refresh.msg", "OSError: [Errno 28] No space left on device")
        r, _calls = self.run_script(deb_script("postinst"), "configure", "0.1.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.dropins_in_place())                    # el preinst no los quitó
        self.assertIn("refreshing Arx's units after the upgrade failed", r.stderr)
        self.assertIn("No space left on device", r.stderr)          # el motivo, en la salida de apt

    def test_the_rpm_says_it_too(self):
        self.put("refresh.rc", "1")
        self.put("refresh.msg", "OSError: [Errno 28] No space left on device")
        r, _calls = self.run_script(rpm_scriptlet("post", "preun"), "2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("refreshing Arx's units after the upgrade failed", r.stderr)
        self.assertIn("No space left on device", r.stderr)          # el motivo, en la salida de dnf

    def test_no_hook_of_the_packages_throws_its_output_away(self):
        for name in ("build-deb.sh", "build-rpm.sh"):
            with open(os.path.join(ROOT, "packaging", name), encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn("refresh-maintenance >/dev/null 2>&1 || true", text, name)

