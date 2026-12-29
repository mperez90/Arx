"""0.1.2 · auditreglas: cada regla de auditd que Arx escribe en /etc/audit/rules.d carga en ESTA máquina (sus llamadas
al sistema por arquitectura, la carpeta de su ruta); lo que deja de cargar se quita antes del próximo arranque; si
auditd no arranca, se dice la causa y, si es de Arx, se repone. Y la guardiana: lo que Arx genera, válido en x86_64 y
en arm64.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import auditrules, sensors  # noqa: E402

# las llamadas que usan las reglas de Arx, por ABI, tal como las tiene el núcleo (syscall_64.tbl, syscall_32.tbl,
# asm-generic/unistd.h y la tabla de arm de 32 bits): la referencia de la guardiana
REF = {
    "x86_64": {"ptrace", "chmod", "fchmod", "fchmodat", "fchmodat2", "unshare", "clone", "openat", "open", "openat2",
               "creat", "mknod", "mknodat",
               "process_vm_readv", "process_vm_writev", "execve", "execveat"},
    "i386": {"ptrace", "chmod", "fchmod", "fchmodat", "fchmodat2", "unshare", "clone", "openat", "open", "openat2",
               "creat", "mknod", "mknodat",
             "process_vm_readv", "process_vm_writev", "execve", "execveat"},
    "aarch64": {"ptrace", "fchmod", "fchmodat", "fchmodat2", "unshare", "clone", "openat", "openat2", "mknodat",
                "process_vm_readv", "process_vm_writev", "execve", "execveat"},
    "arm": {"ptrace", "chmod", "fchmod", "fchmodat", "fchmodat2", "unshare", "clone", "openat", "open", "openat2",
               "creat", "mknod", "mknodat",
            "process_vm_readv", "process_vm_writev", "execve", "execveat"},
}


def _static(mach):
    """Sin ausyscall: la tabla genérica, en esa máquina."""
    return [mock.patch.object(auditrules, "machine", lambda: mach),
            mock.patch.object(auditrules.runcmd, "tool", lambda name: None)]


class Checked(unittest.TestCase):
    def setUp(self):
        auditrules._known.clear()
        auditrules._stamp_at.clear()
        self.addCleanup(auditrules._known.clear)
        self.addCleanup(auditrules._stamp_at.clear)

    def test_system_calls_by_architecture_without_ausyscall(self):
        p = _static("aarch64")
        for x in p:
            x.start()
            self.addCleanup(x.stop)
        rule = ["-a", "always,exit", "-F", "arch=b64", "-S", "open", "-F", "path=/etc/shadow", "-k", "arx_denied"]
        self.assertEqual(auditrules.rule_problem(rule), ("syscall", "open", "aarch64"))
        self.assertIsNone(auditrules.rule_problem([*rule[:5], "openat", *rule[6:]]))
        self.assertIsNone(auditrules.rule_problem([rule[0], rule[1], rule[2], "arch=b32", *rule[4:]]))   # arm la tiene

    def test_ausyscall_decides_per_abi_when_it_knows_the_abi(self):
        asked = []

        def run(argv, **k):
            asked.append(argv[1:3])
            known = {("aarch64", "openat"), ("aarch64", "fchmodat")}
            return SimpleNamespace(returncode=0 if tuple(argv[1:3]) in known else 1,
                                   stdout="56\n" if tuple(argv[1:3]) in known else "")
        with mock.patch.object(auditrules, "machine", lambda: "aarch64"), \
                mock.patch.object(auditrules.runcmd, "tool", lambda name: "/usr/bin/ausyscall"), \
                mock.patch.object(auditrules.runcmd, "run", run), \
                mock.patch.object(auditrules.os, "stat", lambda p: SimpleNamespace(st_mtime_ns=1, st_size=2)):
            self.assertTrue(auditrules.syscall_exists("fchmodat", "b64"))
            self.assertFalse(auditrules.syscall_exists("fchmodat2", "b64"))     # un audit que no la conoce
        self.assertIn(["aarch64", "openat"], asked)                             # por la ABI, no por b64

    def test_an_architecture_this_machine_does_not_have_and_a_missing_folder(self):
        for x in _static("riscv64"):
            x.start()
            self.addCleanup(x.stop)
        self.assertEqual(auditrules.rule_problem(["-a", "always,exit", "-F", "arch=b32", "-S", "ptrace", "-k", "k"]),
                         ("arch", "b32"))
        self.assertEqual(auditrules.rule_problem(["-w", "/no/esta/carpeta/x", "-p", "wa", "-k", "k"]),
                         ("folder", "/no/esta/carpeta/x"))
        self.assertEqual(auditrules.rule_problem(["-w", "/etc/a b", "-p", "wa", "-k", "k"]), ("text",))
        self.assertIsNone(auditrules.rule_problem(["-w", "/etc/no-existe-pero-su-carpeta-si", "-p", "wa", "-k", "k"]))
        self.assertEqual(auditrules.rule_problem(["-a", "always,exit", "-F", "arch=b64", "-S", "openat", "-F",
                                                  "path=/no/esta/carpeta/x", "-k", "k"]),
                         ("folder", "/no/esta/carpeta/x"))

    def test_what_is_known_is_asked_again_with_another_audit(self):
        state = {"mtime": 1, "known": {("aarch64", "openat")}}

        def run(argv, **k):
            hit = tuple(argv[1:3]) in state["known"]
            return SimpleNamespace(returncode=0 if hit else 1, stdout="56\n" if hit else "")
        with mock.patch.object(auditrules, "machine", lambda: "aarch64"), \
                mock.patch.object(auditrules.runcmd, "tool", lambda name: "/usr/bin/ausyscall"), \
                mock.patch.object(auditrules.runcmd, "run", run), \
                mock.patch.object(auditrules.os, "stat", lambda p: SimpleNamespace(st_mtime_ns=state["mtime"],
                                                                                    st_size=2)):
            self.assertFalse(auditrules.syscall_exists("fchmodat2", "b64", now=1.0))
            state["known"].add(("aarch64", "fchmodat2"))
            self.assertFalse(auditrules.syscall_exists("fchmodat2", "b64", now=20.0))    # lo sabido, mientras dura
            state["mtime"] = 2                                                          # un audit nuevo
            self.assertTrue(auditrules.syscall_exists("fchmodat2", "b64", now=40.0))

    def test_an_ausyscall_that_does_not_answer_is_not_a_no(self):
        """M1: openat resuelve y la llamada no contesta a tiempo: no se sabe. La tabla, y se pregunta otra vez pronto."""
        state = {"hang": True}

        def run(argv, **k):
            if argv[2] == "fchmodat2" and state["hang"]:
                raise subprocess.TimeoutExpired(argv, 5)
            if argv[2] == "fchmodat2":
                return SimpleNamespace(returncode=1, stdout="")      # ya contesta: este audit no la conoce
            return SimpleNamespace(returncode=0, stdout="56\n")
        with mock.patch.object(auditrules, "machine", lambda: "aarch64"), \
                mock.patch.object(auditrules.runcmd, "tool", lambda name: "/usr/bin/ausyscall"), \
                mock.patch.object(auditrules.runcmd, "run", run), \
                mock.patch.object(auditrules.os, "stat", lambda p: SimpleNamespace(st_mtime_ns=1, st_size=2)):
            self.assertTrue(auditrules.syscall_exists("fchmodat2", "b64", now=1.0))     # la tabla: existe
            state["hang"] = False
            self.assertTrue(auditrules.syscall_exists("fchmodat2", "b64", now=2.0))      # lo no sabido, un rato
            self.assertFalse(auditrules.syscall_exists("fchmodat2", "b64", now=1.0 + auditrules.UNSURE_TTL_S + 1))
        with mock.patch.object(auditrules, "machine", lambda: "aarch64"), \
                mock.patch.object(auditrules.runcmd, "tool", lambda name: "/usr/bin/ausyscall"), \
                mock.patch.object(auditrules.runcmd, "run", lambda argv, **k: (_ for _ in ()).throw(OSError("x"))), \
                mock.patch.object(auditrules.os, "stat", lambda p: SimpleNamespace(st_mtime_ns=3, st_size=2)):
            self.assertFalse(auditrules.syscall_exists("open", "b64", now=500.0))       # la tabla: arm64 no la tiene
            self.assertTrue(auditrules.syscall_exists("openat", "b64", now=500.0))

    def test_a_libaudit_without_the_32_bit_abi_drops_b32_rules(self):
        """B1: ausyscall conoce aarch64 y no arm: auditctl tampoco traduce arch=b32."""
        def run(argv, **k):
            ok = argv[1] == "aarch64"
            return SimpleNamespace(returncode=0 if ok else 1, stdout="56\n" if ok else "")
        with mock.patch.object(auditrules, "machine", lambda: "aarch64"), \
                mock.patch.object(auditrules.runcmd, "tool", lambda name: "/usr/bin/ausyscall"), \
                mock.patch.object(auditrules.runcmd, "run", run), \
                mock.patch.object(auditrules.os, "stat", lambda p: SimpleNamespace(st_mtime_ns=1, st_size=2)):
            self.assertEqual(auditrules.rule_problem(["-a", "always,exit", "-F", "arch=b32", "-S", "ptrace", "-k", "k"]),
                             ("arch", "b32"))
            self.assertIsNone(auditrules.rule_problem(["-a", "always,exit", "-F", "arch=b64", "-S", "ptrace", "-k",
                                                       "k"]))

    def test_the_stamp_is_taken_once_per_pass(self):
        """B3: una pasada (cientos de llamadas) mira el núcleo y el ausyscall una vez."""
        stats = []
        with mock.patch.object(auditrules, "machine", lambda: "aarch64"), \
                mock.patch.object(auditrules.runcmd, "tool", lambda name: "/usr/bin/ausyscall"), \
                mock.patch.object(auditrules.runcmd, "run", lambda argv, **k: SimpleNamespace(returncode=0,
                                                                                            stdout="56\n")), \
                mock.patch.object(auditrules.os, "stat", lambda p: stats.append(p) or SimpleNamespace(st_mtime_ns=1,
                                                                                                    st_size=2)):
            for sc in ("ptrace", "openat", "fchmodat", "unshare", "clone"):
                auditrules.syscall_exists(sc, "b64", now=1.0)
                auditrules.syscall_exists(sc, "b32", now=1.5)
        self.assertEqual(len(stats), 1)

    def test_all_and_numbers_are_not_asked_to_ausyscall(self):
        def run(argv, **k):
            ok = argv[2] in ("openat", "ptrace")
            return SimpleNamespace(returncode=0 if ok else 1, stdout="56\n" if ok else "")
        with mock.patch.object(auditrules, "machine", lambda: "aarch64"), \
                mock.patch.object(auditrules.runcmd, "tool", lambda name: "/usr/bin/ausyscall"), \
                mock.patch.object(auditrules.runcmd, "run", run), \
                mock.patch.object(auditrules.os, "stat", lambda p: SimpleNamespace(st_mtime_ns=1, st_size=2)):
            for sc in ("all", "117", "ptrace,117"):
                self.assertIsNone(auditrules.rule_problem(["-a", "always,exit", "-F", "arch=b64", "-S", sc, "-k", "k"]),
                                  sc)

    def test_a_dir_watch_needs_the_folder_itself_and_lists_numbers_and_all_are_fine(self):
        """B4, y lo que auditctl también admite en reglas ajenas: «-S a,b», números y «all»."""
        for x in _static("aarch64"):
            x.start()
            self.addCleanup(x.stop)
        self.assertEqual(auditrules.rule_problem(["-a", "always,exit", "-F", "dir=/no/esta", "-k", "k"]),
                         ("folder", "/no/esta"))
        self.assertIsNone(auditrules.rule_problem(["-a", "always,exit", "-F", "dir=/etc", "-k", "k"]))
        self.assertIsNone(auditrules.rule_problem(["-a", "always,exit", "-F", "arch=b64", "-S", "all", "-k", "k"]))
        self.assertIsNone(auditrules.rule_problem(["-a", "always,exit", "-F", "arch=b64", "-S", "56,openat", "-k",
                                                   "k"]))
        self.assertEqual(auditrules.rule_problem(["-A", "always,exit", "-F", "arch=b64", "-S", "openat,open", "-k",
                                                  "k"]), ("syscall", "open", "aarch64"))


class Written(unittest.TestCase):
    """1: lo que Arx quiere y no carga aquí no se escribe (tampoco con reglas inmutables) y se dice."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        auditrules._known.clear()
        auditrules._stamp_at.clear()
        self.addCleanup(auditrules._known.clear)
        self.addCleanup(auditrules._stamp_at.clear)
        self.file = os.path.join(self.tmp, "50-arx.rules")
        for obj, name, value in ((sensors, "AUDIT_RULES_D", self.tmp), (sensors, "ARX_AUDIT_RULES", self.file),
                                 (sensors, "_is_root", lambda: True), (auditrules, "machine", lambda: "aarch64"),
                                 (auditrules.runcmd, "tool", lambda name: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        saved = dict(sensors._audit_watch)
        self.addCleanup(lambda: (sensors._audit_watch.clear(), sensors._audit_watch.update(saved)))
        with open(self.file, "w") as f:
            f.write("-c\n")

    def rules(self):
        return [["-a", "always,exit", "-F", "arch=b64", "-S", sc, "-F", "path=/etc/shadow", "-F", "success=0", "-k",
                 sensors.DENIED_KEY] for sc in ("openat", "open")]

    def written(self):
        with open(self.file) as f:
            return [ln for ln in f.read().split("\n") if ln.startswith("-a")]

    def test_a_rule_that_does_not_load_here_is_never_written_even_with_immutable_rules(self):
        loaded = "-a always,exit -F arch=b64 -S openat -F path=/etc/shadow -F success=0 -F key=arx_denied\n"
        for immutable in (False, True):
            with mock.patch.object(sensors, "audit_immutable", lambda: immutable), \
                    mock.patch("arx.modules.integrity.register_own", lambda p, t: None):
                self.assertTrue(sensors.persist_audit_rules(current=loaded, wanted=self.rules()))
            self.assertEqual(len(self.written()), 1, immutable)
            self.assertIn("-S openat ", self.written()[0] + " ")

    def test_the_denied_rule_is_present_only_with_its_own_call(self):
        loaded = "-a always,exit -F arch=b64 -S openat -F path=/etc/shadow -F success=0 -F key=arx_denied\n"
        openat, opn = self.rules()
        self.assertTrue(sensors._rule_present(openat, loaded))
        self.assertFalse(sensors._rule_present(opn, loaded))                   # antes bastaba la ruta y la clave

    def test_what_arx_wants_and_does_not_load_is_left_out_and_said(self):
        with mock.patch("arx.modules.filewatch.sensitive_files", lambda: ["/etc/shadow"]), \
                mock.patch("arx.modules.canaryecho.key_paths", lambda: []), \
                mock.patch("arx.modules.kcover.ptrace_lsm", lambda: True), \
                mock.patch.object(sensors.glob, "glob", lambda p: []):
            rules = sensors._wanted_rules([])
        self.assertFalse(any("-S" in r and r[r.index("-S") + 1] in ("open", "chmod") and "arch=b64" in r
                             for r in rules))
        dropped = sensors.dropped_rules()
        self.assertTrue(any(" -S open " in f"{k} " for k in dropped))
        self.assertTrue(all(p[0] == "syscall" for p in dropped.values()))

    def test_doctor_says_a_file_that_would_not_load_and_what_is_left_out(self):
        from arx.modules import doctor
        with open(self.file, "w") as f:
            f.write("-c\n-a always,exit -F arch=b64 -S open -F path=/etc/shadow -F success=0 -k arx_denied\n")
        with mock.patch.object(sensors, "_wanted_rules", lambda c=None: []), \
                mock.patch.object(sensors, "dropped_rules", lambda: {}):
            c = doctor._audit_rules_unfit([])
        self.assertEqual(c["status"], doctor.FAIL)
        self.assertIn("línea 2", c["detail"])
        self.assertIn("open", c["detail"])
        with open(self.file, "w") as f:
            f.write("-c\n")
        gone = {"-w /srv/ya-no/cebo -p rwa -k arx_canary": ("folder", "/srv/ya-no/cebo")}
        arch = {"-a always,exit -F arch=b64 -S open -k arx_denied": ("syscall", "open", "aarch64")}
        with mock.patch.object(sensors, "_wanted_rules", lambda c=None: []), \
                mock.patch.object(sensors, "dropped_rules", lambda: {**gone, **arch}):
            c = doctor._audit_rules_unfit([])
            self.assertEqual(c["status"], doctor.WARN)
            self.assertIn("/srv/ya-no/cebo", c["detail"])
            self.assertIn("open", doctor._audit_arch_note())
        with mock.patch.object(sensors, "_wanted_rules", lambda c=None: []), \
                mock.patch.object(sensors, "dropped_rules", lambda: arch):
            self.assertIsNone(doctor._audit_rules_unfit([]))            # por la arquitectura: va en la línea buena
        log = os.path.join(self.tmp, "audit.log")
        with open(log, "w") as f:
            f.write("")
        loaded = "".join(f"-w /x -p wa -k {k}\n" for k in doctor.AUDIT_KEYS)
        with mock.patch.object(doctor.runcmd, "tool", lambda name: f"/sbin/{name}"), \
                mock.patch.object(doctor, "_systemd", lambda: False), \
                mock.patch.object(doctor, "_is_root", lambda: True), \
                mock.patch.object(doctor, "_run", lambda argv, *a, **k: (0, loaded)), \
                mock.patch("arx.modules.canaries._load", lambda: {"canaries": []}), \
                mock.patch.object(sensors, "_wanted_rules", lambda c=None: []), \
                mock.patch.object(sensors, "dropped_rules", lambda: arch), \
                mock.patch.object(sensors, "_audit_log_path", lambda: log), \
                mock.patch.object(doctor, "_audit_lag", lambda p: None):
            c = doctor.check_auditd({})
        self.assertEqual(c["status"], doctor.OK, c)
        self.assertIn("fuera aquí, por la arquitectura: open", c["detail"])


class AfterItWasValid(unittest.TestCase):
    """2: lo que deja de cargar (una carpeta borrada) se quita del fichero en el barrido, antes del próximo arranque."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.file = os.path.join(self.tmp, "50-arx.rules")
        self.home = os.path.join(self.tmp, "home", "ana")
        os.makedirs(os.path.join(self.home, ".ssh"))
        with open(self.file, "w") as f:
            f.write(f"-c\n-w {self.home}/.ssh -p wa -k arx_cfg\n-w /etc/passwd -p wa -k arx_ident\n")
        for obj, name, value in ((sensors, "ARX_AUDIT_RULES", self.file), (sensors, "_is_root", lambda: True),
                                 (sensors, "AUDIT_RULES_D", self.tmp)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        saved = dict(sensors._audit_watch)
        self.addCleanup(lambda: (sensors._audit_watch.clear(), sensors._audit_watch.update(saved)))
        sensors._audit_watch.pop("revalidated", None)

    def test_a_folder_that_disappears_is_taken_out_before_the_next_boot(self):
        written = []

        def persist(*a, **k):
            written.append(1)
            with open(self.file, "w") as f:
                f.write("-c\n-w /etc/passwd -p wa -k arx_ident\n")
            return True
        with mock.patch.object(sensors, "persist_audit_rules", persist):
            self.assertEqual(sensors.revalidate_persisted(100.0), [])           # todo carga: nada que hacer
            shutil.rmtree(os.path.join(self.tmp, "home"))                       # la cuenta se borró
            self.assertEqual(sensors.revalidate_persisted(130.0), [])           # antes de REVALIDATE_S, no se mira
            f = sensors.revalidate_persisted(100.0 + sensors.REVALIDATE_S + 1)
        self.assertEqual(written, [1])
        self.assertEqual((f[0]["kind"], f[0]["sev"]), ("audit_rules_unfit", "low"))
        self.assertIn("la carpeta de", f[0]["detail"])
        self.assertEqual(auditrules.file_problems(self.file), [])


class AtBoot(unittest.TestCase):
    """3 y 5: auditd no arrancó. Dos comprobaciones seguidas, sin trabajos pendientes y con el sistema arrancado; con la
    causa en las reglas de Arx (también las que dejó una versión anterior), se reescriben y se piden audit-rules y
    auditd, y el aviso sale en la comprobación siguiente, con si arrancó; si no es suya, se dice la causa exacta. Una
    vez por arranque."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.file = os.path.join(self.tmp, "50-arx.rules")
        with open(self.file, "w") as f:
            f.write("-c\n-a always,exit -F arch=b64 -S open -F path=/etc/shadow -F success=0 -k arx_denied\n")
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "state")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.tmp, "state"))
        saved = dict(sensors._audit_watch)
        self.addCleanup(lambda: (sensors._audit_watch.clear(), sensors._audit_watch.update(saved)))
        for k in ("boot_told", "fixed_file", "boot_down_n", "boot_pending", "pending_read"):
            sensors._audit_watch.pop(k, None)
        auditrules._known.clear()
        auditrules._stamp_at.clear()
        self.addCleanup(auditrules._known.clear)
        self.addCleanup(auditrules._stamp_at.clear)
        for obj, name, value in ((sensors, "ARX_AUDIT_RULES", self.file), (sensors, "_boot_id", lambda: "b1"),
                                 (auditrules, "machine", lambda: "aarch64"),
                                 (auditrules.runcmd, "tool", lambda name: None),
                                 (sensors, "_unit_journal", lambda unit, n=40: [
                                     "Syscall name unknown: open",
                                     "There was an error in line 214 of /etc/audit/audit.rules"]
                                  if unit == "audit-rules.service" else [])):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.started = []
        self.jobs, self.state = [], "degraded"

    def sd(self, enabled="enabled", active="inactive", result="success"):
        units = {"auditd.service": {"UnitFileState": enabled, "ActiveState": active, "Result": result},
                 "audit-rules.service": {"LoadState": "loaded", "ActiveState": "failed", "Result": "exit-code"}}
        return SimpleNamespace(show=lambda unit, props: units.get(unit), start_unit=lambda u: self.started.append(u)
                               or True, list_jobs=lambda: list(self.jobs), system_state=lambda: self.state)

    def boot(self, sd, running_after=True):
        """Las comprobaciones del guardián tras arrancar: dos que lo ven parado y la siguiente, que ve el resultado."""
        out = sensors.auditd_boot_findings(sd=sd) + sensors.auditd_boot_findings(sd=sd)
        with mock.patch.object(sensors, "_auditd_identity", lambda ask_kernel=True: (77, 1) if running_after else None):
            return out + sensors._boot_result()

    def fix(self, *a, **k):
        with open(self.file, "w") as f:
            f.write("-c\n-a always,exit -F arch=b64 -S openat -F path=/etc/shadow -F success=0 -k arx_denied\n")
        return True

    def test_arx_rules_were_the_cause_they_are_rewritten_and_auditd_starts(self):
        """Por una dependencia (audit-rules falló): auditd queda inactive con Result=success."""
        with mock.patch.object(sensors, "persist_audit_rules", self.fix):
            self.assertEqual(sensors.auditd_boot_findings(sd=self.sd()), [])     # una sola vez: aún no
            self.assertEqual((self.started, sensors._audit_watch.get("boot_pending")), ([], None))
            self.assertEqual(sensors.auditd_boot_findings(sd=self.sd()), [])     # la segunda: lo pide, sin esperar
            self.assertEqual(self.started, ["audit-rules.service", "auditd.service"])
            with mock.patch.object(sensors, "_auditd_identity", lambda ask_kernel=True: (77, 1)):
                f = sensors._boot_result()                                      # la siguiente: el aviso
        self.assertEqual((f[0]["kind"], f[0]["sev"], f[0]["target"]["ours"], f[0]["target"]["started"]),
                         ("audit_blind", "high", True, True))
        self.assertIn("Syscall name unknown: open", f[0]["detail"])           # la causa exacta
        self.assertIn("vuelve a estar en marcha", f[0]["detail"])
        self.assertEqual(sensors._boot_result(), [])
        self.assertEqual(sensors.auditd_boot_findings(sd=self.sd()), [])       # una vez por arranque

    def test_a_guard_restarted_before_the_next_check_still_gives_the_alert(self):
        """Remate 4: lo repuesto queda en audit-rules-fix.json: un guardián nuevo da el aviso de ese arranque."""
        with mock.patch.object(sensors, "persist_audit_rules", self.fix):
            sensors.auditd_boot_findings(sd=self.sd())
            sensors.auditd_boot_findings(sd=self.sd())
        self.assertEqual(sensors._fix_state()["pending"]["boot"], "b1")
        for k in ("boot_pending", "boot_told", "pending_read", "boot_down_n"):   # otro guardián: sin su memoria
            sensors._audit_watch.pop(k, None)
        with mock.patch.object(sensors, "_auditd_identity", lambda ask_kernel=True: (77, 1)):
            f = sensors._boot_result()
            self.assertEqual(sensors._boot_result(), [])
        self.assertEqual((f[0]["target"]["ours"], f[0]["target"]["started"]), (True, True))
        self.assertNotIn("pending", sensors._fix_state())
        self.assertEqual(sensors.auditd_boot_findings(sd=self.sd()), [])       # ese arranque ya está dicho
        sensors._fix_state_update(pending={"boot": "b0", "cause": "c", "why": "w"})   # el de otro arranque: nada
        sensors._audit_watch.pop("pending_read", None)
        self.assertEqual(sensors._boot_result(), [])

    def test_it_says_so_when_auditd_still_does_not_start(self):
        with mock.patch.object(sensors, "persist_audit_rules", self.fix):
            f = self.boot(self.sd(active="failed", result="exit-code"), running_after=False)
        self.assertEqual((f[0]["target"]["ours"], f[0]["target"]["started"]), (True, False))
        self.assertIn("sigue sin arrancar", f[0]["detail"])

    def test_an_old_file_already_rewritten_at_start_still_counts_as_the_cause(self):
        self.fix()
        sensors._audit_watch["fixed_file"] = {"boot": "b1", "n": 1, "why": "la llamada open no existe", "rule": "x"}
        f = self.boot(self.sd())
        self.assertTrue(f[0]["target"]["ours"])
        self.assertIn("auditd.service", self.started)

    def test_a_cause_that_is_not_arx_is_said_and_not_touched(self):
        """Por sí mismo (failed, exit-code), y no por las reglas de Arx: se dice ya en la segunda, sin tocar nada."""
        self.fix()
        with mock.patch("arx.modules.bootlock.CONTAINER_MARKS", ()):
            self.assertEqual(sensors.auditd_boot_findings(sd=self.sd(active="failed", result="exit-code")), [])
            f = self.boot(self.sd(active="failed", result="exit-code"))
        self.assertEqual(self.started, [])                                     # ni se reescribe ni se arranca
        self.assertEqual(len(f), 1)
        self.assertFalse(f[0]["target"]["ours"])
        self.assertIn("Syscall name unknown", f[0]["detail"])
        self.assertEqual(f[0]["sev"], "high")

    def test_in_a_container_a_cause_that_is_not_arx_is_medium(self):
        self.fix()
        mark = os.path.join(self.tmp, "container")
        with open(mark, "w") as f:
            f.write("lxc\n")
        with mock.patch("arx.modules.bootlock.CONTAINER_MARKS", (mark,)):
            f = self.boot(self.sd())
        self.assertEqual((f[0]["kind"], f[0]["sev"]), ("audit_blind", "med"))

    def test_still_queued_or_being_installed_or_the_system_still_starting_is_waited_for(self):
        """M2: inactive con un trabajo pendiente (en la cola del arranque, o apt que lo habilita antes de arrancarlo), o
        el sistema aún arrancando: no es un fallo, y no gasta el aviso de este arranque."""
        with mock.patch.object(sensors, "persist_audit_rules", self.fix):
            for jobs, state in (([("auditd.service", "start")], "degraded"), ([("audit-rules.service", "start")],
                                                                              "running"), ([], "starting")):
                self.jobs, self.state = jobs, state
                for _ in range(3):
                    self.assertEqual(sensors.auditd_boot_findings(sd=self.sd()), [], (jobs, state))
                self.assertEqual(self.started, [])
            self.assertNotEqual(sensors._audit_watch.get("boot_told"), "b1")
            self.jobs, self.state = [], "running"
            f = self.boot(self.sd())                                          # ya sin nada pendiente: dos y el aviso
        self.assertTrue(f and f[0]["target"]["started"])

    def test_auditd_not_enabled_or_running_says_nothing(self):
        for _ in range(3):
            self.assertEqual(sensors.auditd_boot_findings(sd=self.sd(enabled="disabled")), [])
            self.assertEqual(sensors.auditd_boot_findings(sd=self.sd(active="active")), [])
            self.assertEqual(sensors.auditd_boot_findings(sd=self.sd(active="activating")), [])
        self.assertEqual(self.started, [])

    def test_the_old_file_is_remembered_when_it_is_rewritten(self):
        for obj, name, value in ((sensors, "AUDIT_RULES_D", self.tmp), (sensors, "_is_root", lambda: True),
                                 (sensors, "audit_immutable", lambda: False)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        loaded = "-a always,exit -F arch=b64 -S openat -F path=/etc/shadow -F success=0 -F key=arx_denied\n"
        wanted = [["-a", "always,exit", "-F", "arch=b64", "-S", "openat", "-F", "path=/etc/shadow", "-F", "success=0",
                   "-k", "arx_denied"]]
        with mock.patch("arx.modules.integrity.register_own", lambda p, t: None):
            sensors.persist_audit_rules(current=loaded, wanted=wanted)
        self.assertEqual(sensors._audit_watch["fixed_file"]["boot"], "b1")
        self.assertEqual(auditrules.file_problems(self.file), [])
        sensors._audit_watch.pop("fixed_file")                                 # el guardián, otro proceso: del estado
        f = self.boot(self.sd())
        self.assertTrue(f[0]["target"]["ours"])
        self.assertEqual(self.started, ["audit-rules.service", "auditd.service"])

    def test_audit_off_after_a_failed_boot_is_watched_not_taken_for_a_container(self):
        """Tras el arranque fallido, `auditctl -s` dice enabled 0: eso no es un LXC sin privilegios (unreachable),
        y el guardián tiene que seguir vigilando para decirlo y reponerlo."""
        with mock.patch.object(sensors.runcmd, "tool", lambda name: f"/sbin/{name}"), \
                mock.patch.object(sensors, "_is_root", lambda: True), \
                mock.patch.object(sensors.runcmd, "run", lambda argv, **k: SimpleNamespace(
                    returncode=0, stdout="enabled 0\nfailure 1\npid 0\n")):
            st = sensors.audit_status()
        self.assertEqual(st, "off")
        self.assertTrue(sensors.audit_watch_applies(st))
        self.assertTrue(sensors.audit_watch_applies("no-daemon"))
        self.assertFalse(sensors.audit_watch_applies("unreachable"))

    def test_the_check_after_boot_does_not_wait_to_have_seen_auditd_running(self):
        w = {"ident": None, "checked": None, "down_n": 0, "down_since": None, "seen": False, "disabled": False,
             "kernel_at": None}
        with mock.patch.object(sensors, "_auditd_identity", lambda ask_kernel=True: None), \
                mock.patch.object(sensors, "auditd_boot_findings", lambda: [{"kind": "audit_blind"}]):
            self.assertEqual(sensors.audit_rules_check_inner(None, 1.0, w), [{"kind": "audit_blind"}])

    def test_the_result_is_given_by_the_next_check_of_the_guard(self):
        """B2: audit_rules_check da lo repuesto en la comprobación siguiente, también con auditd ya en marcha."""
        sensors._audit_watch["boot_pending"] = {"boot": "b1", "cause": "c", "why": "w"}
        with mock.patch.object(sensors, "_is_root", lambda: True), \
                mock.patch.object(sensors.runcmd, "tool", lambda n: f"/sbin/{n}"), \
                mock.patch.object(sensors, "auditd_space_findings", lambda: []), \
                mock.patch.object(sensors, "audit_rules_check_inner", lambda c, m, w: []), \
                mock.patch.object(sensors, "_auditd_identity", lambda ask_kernel=True: (77, 1)), \
                mock.patch.dict(sensors._audit_watch, {"disabled": False}):
            f = sensors.audit_rules_check(now=1.0)
            self.assertEqual([(x["kind"], x["target"]["started"]) for x in f], [("audit_blind", True)])
            self.assertEqual(sensors.audit_rules_check(now=2.0), [])


class OffSinceBoot(unittest.TestCase):
    """3: la primera comprobación tras arrancar, con la auditoría del núcleo apagada. La causa exacta; si es de la
    configuración, no se toca; si no hay ninguna, se enciende como con Arx en marcha."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cmdline = os.path.join(self.tmp, "cmdline")
        self.rules_d = os.path.join(self.tmp, "rules.d")
        os.makedirs(self.rules_d)
        self.write(self.cmdline, "BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro quiet\n")
        self.write(os.path.join(self.rules_d, "10-base.rules"), "-D\n-b 8192\n")
        for name, value in (("PROC_CMDLINE", self.cmdline), ("AUDIT_RULES_D", self.rules_d),
                            ("AUDIT_RULES_LOADED", os.path.join(self.tmp, "audit.rules")),
                            ("_boot_id", lambda: "b1")):
            p = mock.patch.object(sensors, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.state = {"e": "0"}
        self.calls = []

    @staticmethod
    def write(path, text):
        with open(path, "w") as f:
            f.write(text)

    def run_(self, args):
        self.calls.append(args)
        if args == ["auditctl", "-e", "1"]:
            self.state["e"] = "1"
            return "enabled 1"
        return f"enabled {self.state['e']}\npid 812"

    def test_audit_0_on_the_kernel_line_is_said_and_left_as_configured(self):
        self.write(self.cmdline, "BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro audit=0 quiet\n")
        f = sensors.audit_off_boot_findings(self.run_)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("audit_blind", "high")])
        self.assertIn("audit=0 en la línea del núcleo", f[0]["detail"])
        self.assertEqual(f[0]["fp_key"], "audit_blind|disabled|boot|b1")
        self.assertNotIn(["auditctl", "-e", "1"], self.calls)

    def test_an_e_0_in_the_rules_says_where(self):
        self.write(os.path.join(self.rules_d, "99-fin.rules"), "# fin\n-e 0\n")
        f = sensors.audit_off_boot_findings(self.run_)
        self.assertIn(f"-e 0 en {self.rules_d}/99-fin.rules, línea 2", f[0]["detail"])
        self.assertEqual(f[0]["target"]["cause"], f"-e 0 en {self.rules_d}/99-fin.rules, línea 2")
        self.assertNotIn(["auditctl", "-e", "1"], self.calls)

    def test_without_a_cause_in_the_configuration_it_is_switched_back_on(self):
        self.write(os.path.join(self.rules_d, "99-fin.rules"), "-e 2\n# -e 0\n")
        f = sensors.audit_off_boot_findings(self.run_)
        self.assertIn(["auditctl", "-e", "1"], self.calls)
        self.assertIn("vuelta a encender", f[0]["detail"])

    def test_on_says_nothing(self):
        self.state["e"] = "1"
        self.assertEqual(sensors.audit_off_boot_findings(self.run_), [])

    def test_the_first_check_asks_with_the_cause_and_the_next_ones_as_always(self):
        w = {"ident": (700, 1), "checked": None, "down_n": 0, "down_since": None, "seen": False, "disabled": False,
             "kernel_at": None}
        seen = []
        with mock.patch.object(sensors, "_auditd_identity", lambda ask_kernel=True: (700, 1)), \
                mock.patch.object(sensors, "_is_root", lambda: True), \
                mock.patch.object(sensors, "audit_off_boot_findings", lambda: seen.append("boot") or []), \
                mock.patch.object(sensors, "audit_enabled_findings", lambda: seen.append("run") or []), \
                mock.patch.object(sensors, "revalidate_persisted", lambda now=None: seen.append("again") or []), \
                mock.patch.object(sensors, "auditd_space_findings", lambda: [], create=True), \
                mock.patch.object(sensors, "_wanted_rules", lambda c=None: []), \
                mock.patch.object(sensors, "persist_audit_rules", lambda *a, **k: None), \
                mock.patch.object(sensors.recon, "_run", lambda a, timeout=None: ""):
            sensors.audit_rules_check_inner(None, 1.0, w)
            sensors.audit_rules_check_inner(None, 1.0 + sensors.AUDIT_RULES_CHECK_S, w)
        self.assertEqual(seen, ["boot", "again", "run", "again"])   # y lo persistente, en cada comprobación


class OtherRules(unittest.TestCase):
    """B5: una regla ajena que no carga también deja sin auditd al próximo arranque. No se toca; se dice antes, una vez,
    con su fichero y su línea, y solo lo cierto (una llamada que no existe, una carpeta que no está)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        auditrules._known.clear()
        auditrules._stamp_at.clear()
        self.addCleanup(auditrules._known.clear)
        self.addCleanup(auditrules._stamp_at.clear)
        self.arx = os.path.join(self.tmp, "50-arx.rules")
        self.other = os.path.join(self.tmp, "30-stig.rules")
        with open(self.other, "w") as f:
            f.write("## de otro\n-a always,exit -F arch=b64 -S open -F success=0 -k acceso\n"
                    "-w /no/esta/carpeta/x -p wa -k cambio\n-a always,exit -F arch=b64 -S all -k todo\n"
                    "-a always,exit -S 56 -k numero\n-a always,exit -F arch=b64 -S openat,fchmodat -k lista\n"
                    "-w /etc/raro\x01 -p wa -k dudosa\n-e 2\n")                 # lo que Arx no sabe leer: no se dice
        with open(self.arx, "w") as f:
            f.write("-c\n-a always,exit -F arch=b64 -S open -k arx_denied\n")   # el de Arx: otra cosa (no es ajeno)
        for obj, name, value in ((sensors, "AUDIT_RULES_D", self.tmp), (sensors, "ARX_AUDIT_RULES", self.arx),
                                 (sensors, "_is_root", lambda: True), (auditrules, "machine", lambda: "aarch64"),
                                 (auditrules.runcmd, "tool", lambda name: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        saved = dict(sensors._audit_watch)
        self.addCleanup(lambda: (sensors._audit_watch.clear(), sensors._audit_watch.update(saved)))
        for k in ("foreign_told", "revalidated", "audit_major"):
            sensors._audit_watch.pop(k, None)

    def test_only_what_surely_does_not_load_is_said_once_per_file_with_its_lines(self):
        got = sensors.foreign_rule_problems()
        self.assertEqual([(os.path.basename(p), n, pr[0]) for p, n, _r, pr in got],
                         [("30-stig.rules", 2, "syscall"), ("30-stig.rules", 3, "folder")])
        f = sensors.foreign_rules_findings()
        self.assertEqual([(x["kind"], x["sev"], x["target"]["lines"], x["target"]["n"]) for x in f],
                         [("audit_rules_unfit", "med", [2, 3], 2)])
        self.assertIn(f"{self.other}: 2 regla(s)", f[0]["detail"])
        self.assertIn("línea 2: la llamada", f[0]["detail"])
        self.assertIn("línea 3: la carpeta", f[0]["detail"])
        self.assertIn("Arx no toca las reglas ajenas", f[0]["detail"])
        self.assertEqual(sensors.foreign_rules_findings(), [])                 # una vez
        with open(self.other, "a") as fh:
            fh.write("-a always,exit -F arch=b64 -S chmod -k nueva\n")
        f2 = sensors.foreign_rules_findings()                                   # otro, solo por la nueva
        self.assertEqual([(x["target"]["lines"], x["target"]["n"]) for x in f2], [([9], 3)])
        self.assertNotEqual(f2[0]["fp_key"], f[0]["fp_key"])
        with open(self.other) as fh:
            self.assertIn("-S open ", fh.read())                               # no se toca

    def test_a_whole_file_of_another_architecture_is_one_alert(self):
        """Remate 1: un STIG de x86 en arm64 (decenas de llamadas que no existen) no inunda: uno, con las primeras."""
        with open(os.path.join(self.tmp, "40-x86.rules"), "w") as fh:
            fh.write("".join(f"-a always,exit -F arch=b64 -S {sc} -k x86\n"
                             for sc in ["open", "creat", "chmod", "chown", "rename", "unlink", "mkdir"] * 6))
        f = [x for x in sensors.foreign_rules_findings() if x["target"]["path"].endswith("40-x86.rules")]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["target"]["lines"], [1, 2, 3])
        self.assertIn("y 4 más", f[0]["detail"])                              # las 7 reglas distintas: 3 y 4 más
        self.assertEqual(f[0]["target"]["n"], 42)

    def test_with_i_before_it_is_not_a_boot_failure_and_with_c_it_is(self):
        """Remate 2: «-i» antes en el conjunto de augenrules: auditctl sale bien y auditd arranca. «-c», no."""
        with open(os.path.join(self.tmp, "10-base.rules"), "w") as fh:
            fh.write("-D\n-i\n")
        self.assertEqual(sensors.foreign_rule_problems(), [])
        self.assertEqual(len(sensors.foreign_rule_problems(include_ignored=True)), 2)
        self.assertEqual(sensors.foreign_rules_findings(), [])
        with open(os.path.join(self.tmp, "10-base.rules"), "w") as fh:
            fh.write("-D\n-c\n")
        self.assertEqual(len(sensors.foreign_rule_problems()), 2)
        with open(os.path.join(self.tmp, "99-fin.rules"), "w") as fh:
            fh.write("-i\n")                                                   # «-i» después: no salva las de antes
        self.assertEqual(len(sensors.foreign_rule_problems()), 2)

    def test_what_it_does_at_the_next_boot_depends_on_the_audit_version(self):
        """Remate 3: con audit 3, auditd arranca (solo esa regla no carga); con 4, no arranca."""
        self.assertIn("no arrancará en el próximo inicio (audit 4)", sensors.boot_effect_text(4))
        self.assertIn("auditd sí arranca (audit 3)", sensors.boot_effect_text(3))
        self.assertIn("con audit 4 o posterior", sensors.boot_effect_text(None))
        with mock.patch.object(sensors.runcmd, "tool", lambda name: "/sbin/auditctl"), \
                mock.patch.object(sensors.runcmd, "run", lambda argv, **k: SimpleNamespace(
                    returncode=0, stdout="auditctl version 3.1.2\n", stderr="")):
            self.assertEqual(sensors.audit_major(now=1.0), 3)
            f = sensors.foreign_rules_findings()
        self.assertEqual(f[0]["sev"], "low")
        self.assertIn("auditd sí arranca (audit 3)", f[0]["detail"])

    def test_it_is_said_also_while_arx_learns(self):
        from arx.modules import guard
        self.assertTrue(guard.learning_keeps(sensors.foreign_rules_findings()[0]))

    def test_the_guard_says_it_also_without_a_file_of_arx(self):
        os.unlink(self.arx)
        f = sensors.revalidate_persisted(now=1.0)
        self.assertEqual(len(f), 1)
        self.assertTrue(all(x["target"]["ours"] is False for x in f))

    def test_doctor_says_it_when_the_rest_is_fine_and_does_not_hide_a_failure(self):
        from arx.modules import doctor
        with open(self.arx, "w") as fh:
            fh.write("-c\n")
        log = os.path.join(self.tmp, "audit.log")
        with open(log, "w") as fh:
            fh.write("")

        def check(loaded):
            with mock.patch.object(doctor.runcmd, "tool", lambda name: f"/sbin/{name}"), \
                    mock.patch.object(doctor, "_systemd", lambda: False), \
                    mock.patch.object(doctor, "_is_root", lambda: True), \
                    mock.patch.object(doctor, "_run", lambda argv, *a, **k: (0, loaded)), \
                    mock.patch("arx.modules.canaries._load", lambda: {"canaries": []}), \
                    mock.patch.object(sensors, "_wanted_rules", lambda c=None: []), \
                    mock.patch.object(sensors, "dropped_rules", lambda: {}), \
                    mock.patch.object(sensors, "audit_immutable", lambda: False), \
                    mock.patch.object(sensors, "_audit_log_path", lambda: log), \
                    mock.patch.object(doctor, "_audit_lag", lambda p: None):
                return doctor.check_auditd({})
        loaded = "".join(f"-w /x -p wa -k {k}\n" for k in doctor.AUDIT_KEYS)
        with open(os.path.join(self.tmp, "10-base.rules"), "w") as fh:
            fh.write("-i\n")                                                   # con -i antes: informativo
        with open(self.arx, "w") as fh:
            fh.write("-c\n-a always,exit -F arch=b64 -S open -k arx_denied\n")
        c = check(loaded)
        self.assertEqual(c["status"], doctor.OK, c)
        self.assertIn("-i deja arrancar a auditd", c["detail"])
        self.assertIn("3 regla(s)", c["detail"])                               # las dos ajenas y la de Arx
        os.unlink(os.path.join(self.tmp, "10-base.rules"))
        with open(self.arx, "w") as fh:
            fh.write("-c\n")
        c = check(loaded)
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn(f"{self.other}, línea 2", c["detail"])
        self.assertIn("(1 más, en 1 fichero(s))", c["detail"])
        self.assertIn("augenrules --load", c["fix"])
        self.assertEqual(check("")["status"], doctor.FAIL)                    # sin las reglas de Arx: eso primero


class EveryRuleArxCanWrite(unittest.TestCase):
    """6 (guardiana): toda regla que Arx puede generar es válida en x86_64 y en arm64, sus llamadas por arquitectura."""

    def test_valid_on_x86_64_and_arm64(self):
        for mach, abis in (("x86_64", ("x86_64", "i386")), ("aarch64", ("aarch64", "arm"))):
            auditrules._known.clear()
            auditrules._stamp_at.clear()
            with mock.patch.object(auditrules, "machine", lambda m=mach: m), \
                    mock.patch.object(auditrules.runcmd, "tool", lambda name: None), \
                    mock.patch("arx.modules.filewatch.sensitive_files", lambda: ["/etc/shadow", "/etc/gshadow"]), \
                    mock.patch("arx.modules.canaryecho.key_paths", lambda: ["/etc/arx-llave"]), \
                    mock.patch("arx.modules.kcover.ptrace_lsm", lambda: False), \
                    mock.patch.object(sensors.os.path, "exists", lambda p: True), \
                    mock.patch.object(sensors.glob, "glob", lambda p: ["/home/ana/.ssh"]):
                rules = sensors._wanted_rules(["/srv/cebo"])
            keys = {r[-1] for r in rules}
            self.assertTrue({"arx_denied", "arx_privbit", "arx_ptrace", "arx_userns", "arx_procmem"} <= keys, mach)
            # B4: toda regla con una ruta (-w, path=, dir=) la mira rule_problem: sin su carpeta, no se escribe
            with mock.patch.object(auditrules, "machine", lambda m=mach: m), \
                    mock.patch.object(auditrules.runcmd, "tool", lambda name: None), \
                    mock.patch.object(auditrules.os.path, "isdir", lambda p: False):
                for r in rules:
                    fields = [v for k, v in zip(r, r[1:]) if k == "-F"]
                    if r[0] == "-w" or any(v.startswith(("path=", "dir=")) for v in fields):
                        self.assertEqual((auditrules.rule_problem(r) or ("",))[0], "folder", f"{mach}: {' '.join(r)}")
            for r in rules:
                if "-S" not in r:
                    continue
                arch = next(v[5:] for k, v in zip(r, r[1:]) if k == "-F" and v.startswith("arch="))
                abi = abis[0] if arch == "b64" else abis[1]
                for k, v in zip(r, r[1:]):
                    if k == "-S":
                        self.assertIn(v, REF[abi], f"{mach}: {' '.join(r)}")
        auditrules._known.clear()


if __name__ == "__main__":
    unittest.main()
