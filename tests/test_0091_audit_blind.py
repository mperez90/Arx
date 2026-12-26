"""0.0.9.1: Arx no se queda ciego si auditd pierde sus reglas, y nunca nombra como autor a quien no lo fue.

Piloto C (u24 y d13, 2026-12-01): un stop/start de auditd borró las reglas de Arx y pasaron 11 h sin autoría, señuelos
ni lecturas denegadas, sin un aviso. Y el apt hook nuevo salía «por /usr/bin/rm»: la limpieza de cuatro días antes.
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx import i18n  # noqa: E402
from arx.modules import sensors  # noqa: E402


class AuthorsTests(unittest.TestCase):
    PATH = "/etc/apt/apt.conf.d/99-f5-hook"

    def setUp(self):
        self.data = {}
        p = mock.patch.object(sensors, "_writers_load", lambda: self.data)
        p.start()
        self.addCleanup(p.stop)

    def _event(self, serial, at, exe, comm, nametypes):
        recs = [f'type=SYSCALL msg=audit({at}:{serial}): arch=c000003e syscall=257 success=yes exit=3 ppid=1 '
                f'pid={serial} auid=0 uid=0 ses=1 comm="{comm}" exe="{exe}" key="arx_cfg"',
                f'type=CWD msg=audit({at}:{serial}): cwd="/root"']
        recs += [f'type=PATH msg=audit({at}:{serial}): item={i} name="{self.PATH}" nametype={nt}'
                 for i, nt in enumerate(nametypes)]
        with mock.patch.object(sensors, "_boot_id", lambda: "b"):
            self.assertTrue(sensors._note_writer(recs))

    def test_a_delete_is_never_the_author_nor_anyone_before_it(self):
        self._event(1, 1000.0, "/usr/bin/bash", "bash", ["CREATE"])   # 27-nov: la campaña lo escribe
        self._event(2, 2000.0, "/usr/bin/rm", "rm", ["DELETE"])       # 27-nov: la limpieza lo borra
        self.assertEqual(self.data[self.PATH][-1]["op"], "delete")
        self.assertEqual(sensors.authors_of(self.PATH), [])  # 1-dic, sin la escritura de ese día: sin autor, no rm
        self._event(3, 3000.0, "/usr/bin/bash", "bash", ["CREATE"])   # con las reglas, la escritura nueva sí está
        self.assertEqual([w["exe"] for w in sensors.authors_of(self.PATH)], ["/usr/bin/bash"])

    def test_an_atomic_replace_by_rename_is_a_write(self):
        self._event(1, 1000.0, "/usr/bin/sed", "sed", ["DELETE", "CREATE"])  # sed -i: rename sobre el existente
        self.assertNotIn("op", self.data[self.PATH][-1])
        self.assertEqual([w["exe"] for w in sensors.authors_of(self.PATH)], ["/usr/bin/sed"])

    def test_records_from_before_this_version_are_read_too(self):
        self.data[self.PATH] = [{"at": 1.0, "exe": "/usr/bin/bash", "comm": "bash"},
                                {"at": 2.0, "exe": "/usr/bin/rm", "comm": "rm"}]  # sin `op`: 0.0.9
        self.assertEqual(sensors.authors_of(self.PATH), [])

    def test_writers_of_still_sees_every_event_for_the_cache(self):
        self._event(1, 1000.0, "/usr/bin/bash", "bash", ["CREATE"])
        self._event(2, 2000.0, "/usr/bin/rm", "rm", ["DELETE"])
        self.assertEqual(len(sensors.writers_of(self.PATH)), 2)  # integrity.cached_state invalida con un borrado


class R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout = rc, out


class AuditRulesCheckTests(unittest.TestCase):
    def setUp(self):
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        sensors._audit_watch.update(ident=None, checked=None, down_n=0, down_since=None, seen=False,
                                    disabled=False, kernel_at=None)
        self.ident = (700, 12345)
        self.missing = 0  # cuántas reglas faltan en la siguiente comprobación
        self.installs = 0
        for name, value in (("_is_root", lambda: True), ("_auditd_identity", lambda **k: self.ident),
                            ("_install_audit_rules", self._install)):
            p = mock.patch.object(sensors, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(runcmd, "tool", lambda n: f"/sbin/{n}")
        p.start()
        self.addCleanup(p.stop)

    def _install(self, canaries):
        self.installs += 1
        n, self.missing = self.missing, 0
        return n

    def test_at_start_nothing_is_reported(self):
        self.missing = 3  # lo que ensure_audit_rules no pudo poner al arrancar no es una retirada
        self.assertEqual(sensors.audit_rules_check(now=0), [])

    def test_unchanged_auditd_is_checked_only_every_five_minutes(self):
        # soak de rc4 (Rocky 9): un `auditctl -l` por minuto era la mitad de los procesos de Arx en reposo; un borrado de
        # reglas lo adelanta (test_a_flush_seen_in_the_audit_log_is_checked_at_once)
        sensors.audit_rules_check(now=0)
        self.assertEqual(sensors.audit_rules_check(now=61), [])
        self.assertEqual(self.installs, 1)  # sin auditctl entre medias: el pid y el arranque se leen de /proc
        sensors.audit_rules_check(now=301)
        self.assertEqual(self.installs, 2)

    def test_a_flush_seen_in_the_audit_log_is_checked_at_once(self):
        from arx.modules import auditwake
        sensors.audit_rules_check(now=0)
        self.missing = 14  # auditctl -D: auditd escribe un CONFIG_CHANGE por regla
        line = (b'type=CONFIG_CHANGE msg=audit(1765000000.1:9): auid=0 ses=3 subj=unconfined op=remove_rule '
                b'key="arx_canary" list=4 res=1\n')
        self.assertTrue(auditwake._RULE_GONE.search(line))
        self.assertFalse(auditwake._RULE_GONE.search(line.replace(b'key="arx_canary"', b'key="ossec"')))
        auditwake._state["rules_removed"] = True
        f = sensors.audit_rules_check(now=20)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("audit_blind", "high")])
        self.assertFalse(auditwake.take_rules_removed())

    def test_a_restart_that_dropped_the_rules_is_repaired_at_once_and_reported_medium(self):
        sensors.audit_rules_check(now=0)
        self.ident, self.missing = (901, 99999), 14  # systemctl restart auditd (o su paquete se actualizó)
        f = sensors.audit_rules_check(now=5)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("audit_blind", "med")])
        self.assertIn("14 put back", f[0]["detail"])

    def test_rules_flushed_with_auditd_running_is_high(self):
        sensors.audit_rules_check(now=0)
        self.missing = 14  # auditctl -D, sin que el registro lo diga: el sondeo lo encuentra
        f = sensors.audit_rules_check(now=301)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("audit_blind", "high")])
        self.assertIn("auditctl -D", f[0]["why"])

    def test_auditd_stopped_is_high_once_after_two_checks_and_repaired_when_it_returns(self):
        sensors.audit_rules_check(now=0)
        self.ident = None  # systemctl stop auditd: su fichero de pid desaparece
        self.assertEqual(sensors.audit_rules_check(now=30), [])  # primera pregunta al núcleo: puede ser un reinicio
        self.assertEqual(sensors.audit_rules_check(now=60), [])  # sin preguntar otra vez antes de un minuto
        f = sensors.audit_rules_check(now=90)  # segunda pregunta: sigue parado
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("audit_blind", "high")])
        self.assertEqual(sensors.audit_rules_check(now=150), [])  # una vez por caída
        self.ident, self.missing = (950, 777), 14  # vuelve, con sus reglas y sin las de Arx
        f = sensors.audit_rules_check(now=160)
        self.assertEqual([(x["kind"], x["sev"]) for x in f], [("audit_blind", "med")])
        self.assertEqual(self.missing, 0)

    def test_an_auditd_never_seen_running_is_not_a_fall(self):
        """Laboratorio de campo (LXC sin privilegios): «auditd is not running» salía como alto en cada arranque."""
        self.ident = None
        for t in (0, 60, 120, 180):
            self.assertEqual(sensors.audit_rules_check(now=t), [])

    def test_where_audit_cannot_work_nothing_is_checked(self):
        sensors._audit_watch["disabled"] = True
        self.assertEqual(sensors.audit_rules_check(now=0), [])
        self.assertEqual(self.installs, 0)

    def test_without_a_pidfile_the_kernel_is_asked_at_most_once_a_minute(self):
        asked = []

        def ident(ask_kernel=True):
            asked.append(ask_kernel)
            return None
        with mock.patch.object(sensors, "_auditd_identity", ident):
            for t in range(0, 121, 30):
                sensors.audit_rules_check(now=t)
        self.assertEqual(asked, [True, False, True, False, True])

    def test_nothing_missing_says_nothing(self):
        sensors.audit_rules_check(now=0)
        self.ident = (901, 99999)  # reiniciado, pero con las reglas (auditd las guardaba en rules.d)
        self.assertEqual(sensors.audit_rules_check(now=5), [])

    def test_canary_paths_are_only_computed_when_installing(self):
        calls = []
        sensors.audit_rules_check(lambda: calls.append(1) or [], now=0)
        sensors.audit_rules_check(lambda: calls.append(1) or [], now=10)
        self.assertEqual(len(calls), 1)


class InstallCountTests(unittest.TestCase):
    def test_a_rule_that_already_exists_does_not_count_as_missing(self):
        runs = []

        def run(argv, **kw):
            runs.append(argv)
            return R(1)  # «Rule exists»: auditctl -l tenía otro formato, pero la regla está
        with mock.patch.object(sensors.recon, "_run", lambda argv, **k: ""), \
                mock.patch.object(sensors.subprocess, "run", run), \
                mock.patch.object(sensors.os.path, "exists", lambda p: True), \
                mock.patch("arx.modules.filewatch.sensitive_files", lambda: ["/etc/shadow"]):
            self.assertEqual(sensors._install_audit_rules(["/root/canary"]), 0)
        self.assertTrue(runs)


class FirstTimeRulesTests(unittest.TestCase):
    """Medido con Atomic Red Team (Debian 13, Ubuntu 24.04): una regla que se pone por primera vez (una ruta vigilada
    que acaba de aparecer, el ~/.ssh de una cuenta nueva) se contaba como «quitada y repuesta»: un audit_blind ALTO,
    «alguien intenta cegar a Arx», en un día normal. Solo cuenta lo que Arx ya había cargado y falta."""

    def setUp(self):
        sensors._audit_watch["loaded"] = set()
        self.addCleanup(sensors._audit_watch.pop, "loaded", None)
        self.paths = {"/etc/passwd"}
        self.kernel = set()   # lo que el núcleo tiene cargado

    def install(self, homes=()):
        def run(argv, **kw):
            self.kernel.add(" ".join(argv[1:]))
            return R(0)
        with mock.patch.object(sensors.recon, "_run", lambda argv, **k: ""), \
                mock.patch.object(sensors, "_rule_present", lambda rule, current: " ".join(rule) in self.kernel), \
                mock.patch.object(sensors.subprocess, "run", run), \
                mock.patch.object(sensors.os.path, "exists", lambda p: p in self.paths or p in homes), \
                mock.patch.object(sensors.glob, "glob", lambda pat: list(homes) if pat == "/home/*/.ssh" else []), \
                mock.patch.object(sensors, "persist_audit_rules", lambda *a, **k: True), \
                mock.patch("arx.modules.filewatch.sensitive_files", lambda: []):
            return sensors._install_audit_rules([])

    def test_a_new_path_is_not_a_removal_and_a_flush_is(self):
        self.assertEqual(self.install(), 0)                         # al arrancar: todo por primera vez
        self.assertEqual(self.install(), 0)                         # nada falta
        self.assertEqual(self.install(homes=("/home/art/.ssh",)), 0)  # una cuenta nueva: su ~/.ssh, primera vez
        self.kernel.clear()                                         # auditctl -D
        self.assertGreater(self.install(homes=("/home/art/.ssh",)), 0)

    def test_the_rule_of_a_folder_that_went_and_came_back_is_not_a_removal(self):
        from arx.modules import auditrules, auditwake
        self.addCleanup(auditwake.take_folders_gone)
        loads = mock.patch.object(auditrules, "rule_problem", lambda r: None)   # aquí la carpeta no existe de verdad
        loads.start()
        self.addCleanup(loads.stop)
        home, rule = ("/home/art/.ssh",), "-w /home/art/.ssh -p wa -k arx_cfg"
        self.install(homes=home)
        self.assertIn(rule, self.kernel)
        self.kernel.discard(rule)                           # la carpeta se borra: el núcleo quita su regla
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.install(homes=home), 0)       # y vuelve
        self.kernel.discard(rule)                           # se fue y volvió entre dos comprobaciones: lo dice el núcleo
        auditwake._state["folders_gone"] = {"/home/art/.ssh"}
        self.assertNotIn("set", {type(v).__name__ for v in auditwake.status().values()})     # se publica como JSON
        self.assertEqual(self.install(homes=home), 0)
        self.kernel.discard(rule)                           # quitada con la carpeta en su sitio: cuenta
        self.assertEqual(self.install(homes=home), 1)

    def test_only_what_the_kernel_removed_by_itself_is_a_folder_that_went(self):
        from arx.modules import auditwake
        data = (b'type=CONFIG_CHANGE msg=audit(1798309149.462:41053): op=remove_rule dir="/etc/ppp" key="arx_cfg" list=4 res=1\n'
                b'type=CONFIG_CHANGE msg=audit(1798309149.463:41054): op=remove_rule dir=2F686F6D652F61206F key="arx_cfg" list=4 res=1\n'
                b'type=CONFIG_CHANGE msg=audit(1798309150.1:41055): auid=1000 ses=3 subj=unconfined op=remove_rule '
                b'dir="/etc/pam.d" key="arx_cfg" list=4 res=1\n'
                b'type=CONFIG_CHANGE msg=audit(1798309150.2:41056): op=remove_rule dir="/etc/otra" key="suya" list=4 res=1\n')
        self.assertEqual(auditwake._folders_gone(data), {"/etc/ppp", "/home/a o"})


class UnloadableRulesTests(unittest.TestCase):
    """rc3 en Rocky 9 (aarch64): `-S chmod` de 64 bits no existe ahí y el auditctl de Rocky 9 no conoce fchmodat2.
    Se reintentaban en cada comprobación (6 auditctl por minuto, 0,70 % de CPU en reposo)."""

    def setUp(self):
        sensors._audit_watch.pop("unloadable", None)
        sensors._audit_watch["loaded"] = set()
        self.addCleanup(sensors._audit_watch.pop, "unloadable", None)
        self.addCleanup(sensors._audit_watch.pop, "loaded", None)
        self.calls = []

    def install(self, now=0.0):
        def run(argv, **kw):
            self.calls.append(argv)
            unknown = "fchmodat2" in argv
            return mock.Mock(returncode=255 if unknown else 0, stderr="Syscall name unknown: fchmodat2" if unknown else "")
        persisted = {}
        with mock.patch.object(sensors.recon, "_run", lambda argv, **k: ""), \
                mock.patch.object(sensors, "_rule_present", lambda rule, cur: "fchmodat2" not in rule
                                  and len(self.calls) > 0), \
                mock.patch.object(sensors.subprocess, "run", run), \
                mock.patch.object(sensors.time, "monotonic", lambda: now), \
                mock.patch.object(sensors, "persist_audit_rules",
                                  lambda *a, **k: persisted.update(k) or True), \
                mock.patch("arx.modules.filewatch.sensitive_files", lambda: []):
            sensors._install_audit_rules([])
        return persisted

    def test_what_cannot_load_here_is_not_retried_every_check_nor_persisted(self):
        self.install(0)
        first = len(self.calls)
        self.assertTrue(any("fchmodat2" in c for c in self.calls))
        persisted = self.install(60)
        self.assertEqual(len(self.calls), first)                       # al minuto siguiente: ni un auditctl más
        self.assertFalse(any("fchmodat2" in r for r in persisted["wanted"]))
        self.install(60 + sensors.UNLOADABLE_RETRY_S)
        self.assertGreater(len(self.calls), first)                     # a la hora, otra vez


class AuditdIdentityTests(unittest.TestCase):
    def test_the_pidfile_and_proc_identify_the_daemon_without_a_process(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        pidfile = os.path.join(d, "auditd.pid")
        open(pidfile, "w").write(f"{os.getpid()}\n")
        own = open(f"/proc/{os.getpid()}/stat").read() if os.path.exists("/proc/self/stat") else None
        with mock.patch.object(sensors, "AUDITD_PIDFILE", pidfile), \
                mock.patch.object(sensors.recon, "_run", lambda argv, **k: "enabled 1\npid 0\n"):
            # este proceso no se llama auditd: no lo es, y el núcleo dice que no hay daemon
            self.assertIsNone(sensors._auditd_identity())
        if own:
            comm = own[own.find("(") + 1:own.rfind(")")]
            self.assertEqual(sensors._proc_start(os.getpid(), comm)[0], os.getpid())


if __name__ == "__main__":
    unittest.main()
