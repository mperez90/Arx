"""B4: nadie, ni root, mata, para o traza a Arx sin la palabra. Tres paredes: el drop-in de systemd
(RefuseManualStop), la política del SIGTERM del guardián (apagado, actualización de Arx o tu palabra, la MISMA que tenía
al arrancar) y, donde el LSM bpf está activo, el núcleo (task_kill y ptrace). Lo del núcleo se prueba en el lab
(Debian 13, Rocky 9); aquí, todo lo que lo rodea."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import bpflsm, gate, selfprotect, service  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)
        self.word = config.hash_word("buena")
        self.cfg = {"protect": {"enabled": True}, "auth_word": self.word}
        p = mock.patch.object(selfprotect, "SHUTDOWN_MARK", os.path.join(self.d, "shutdown-seen"))
        p.start()
        self.addCleanup(p.stop)
        # el gate que el guardián ha seguido es de todo el proceso: aquí, ninguno todavía
        p = mock.patch.dict(selfprotect._gate_seen, {"started": None, "accounts": None, "tainted": False, "down": False},
                            clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(gate._rested.clear)
        self.addCleanup(config._rest.update, on=False)   # el reposo del disco de un apagado es de todo el proceso


class Programs(unittest.TestCase):
    def test_both_programs_assemble_and_resolve_every_jump(self):
        off = {"kill": 1, "ptrace": 2, "tgid": 2348}
        for prog in (bpflsm.kill_program, bpflsm.ptrace_program):
            code = prog(off, 3, 4, 5)
            self.assertEqual(len(code) % 8, 0)
            n = len(code) // 8
            for i in range(n):
                op = code[8 * i]
                if op & 0x07 == 0x05 and op not in (0x85, 0x95):        # saltos: dentro del programa
                    rel = struct.unpack_from("<h", code, 8 * i + 2)[0]
                    self.assertTrue(0 <= i + 1 + rel < n, (prog.__name__, i, rel))
            self.assertEqual(code[-8], 0x95)                              # termina en exit

    def test_the_kill_program_lets_harmless_signals_and_systemd_sigterm_through(self):
        code = bpflsm.kill_program({"kill": 1, "ptrace": 2, "tgid": 100}, 3, 4, 5)
        imms = {struct.unpack_from("<i", code, i + 4)[0] for i in range(0, len(code), 8) if code[i] == 0x15}
        self.assertTrue({0, 17, 18, 23, 28, bpflsm.SIGTERM, bpflsm.ROLE_SLICE_LIMITS} <= imms)


class StopPolicyTests(Base):
    def test_only_a_shutdown_an_update_or_the_same_word(self):
        pol = selfprotect.StopPolicy(self.cfg)
        with mock.patch.object(selfprotect, "shutting_down", lambda: True), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"ok": True}):
            self.assertEqual(pol.decide(), "shutdown")
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "package_transaction", lambda: True), \
                mock.patch.object(selfprotect.os.path, "exists", lambda p: p == selfprotect.PLANNED_STOP):
            self.assertEqual(pol.decide(), "package")
        same = {"ok": True, "unlocked_until": time.time() + 60, "word": selfprotect.word_print(self.word)}
        other = {**same, "word": selfprotect.word_print(config.hash_word("la del intruso"))}
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "package_transaction", lambda: False):
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: same):
                self.assertEqual(pol.decide(), "unlocked")
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: other):
                self.assertIsNone(pol.decide())     # otra palabra en la configuración: no abre nada
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None):
                self.assertIsNone(pol.decide())
        self.assertEqual(selfprotect.StopPolicy({}).decide(), "off")

    def test_a_refused_sigterm_is_recorded_and_ignored(self):
        got = []
        pol = selfprotect.StopPolicy(self.cfg, record=got.append)
        with mock.patch.object(pol, "decide", lambda: None):
            pol.on_term(15, None)
        self.assertEqual([(g["kind"], g["sev"]) for g in got], [("self_tamper", "high")])
        left = []
        with mock.patch.object(pol, "decide", lambda: "shutdown"), \
                mock.patch.object(selfprotect, "guardian_leave_secrets", lambda: None), \
                mock.patch.object(selfprotect, "exit_now", lambda code=0, budget=None, first=None: left.append(code)):
            pol.on_term(15, None)                       # sale (sin un SystemExit que alguien pudiera atrapar)
        self.assertEqual((left, pol.left), ([0], "shutdown"))

    def test_who_is_updating_arx(self):
        proc = os.path.join(self.d, "proc")
        for pid, argv in ((10, ["/usr/bin/dpkg", "--unpack", "/var/cache/apt/archives/arx_0.1.0_all.deb"]),
                          (11, ["vim", "/etc/arx/config.json"])):
            os.makedirs(os.path.join(proc, str(pid)))
            with open(os.path.join(proc, str(pid), "cmdline"), "wb") as f:
                f.write(b"\0".join(a.encode() for a in argv) + b"\0")
        self.assertTrue(selfprotect.package_transaction(proc))
        shutil.rmtree(os.path.join(proc, "10"))
        self.assertFalse(selfprotect.package_transaction(proc))

    def test_dnf_upgrade_holds_the_package_open(self):
        """Revisión de código: `dnf upgrade` (todo) no lleva «arx» en sus argumentos; el .rpm de Arx está abierto en su
        proceso mientras corre el %pre."""
        proc = os.path.join(self.d, "proc")
        pkg = os.path.join(self.d, "cache", "arx-0.1.0-1.noarch.rpm")
        other = os.path.join(self.d, "cache", "bash-5.2-1.x86_64.rpm")
        os.makedirs(os.path.dirname(pkg))
        from test_0112_paquete_por_contenido import rpm_bytes
        for path, name in ((pkg, "arx"), (other, "bash")):     # Arx reconoce su paquete por lo que dice dentro
            with open(path, "wb") as f:
                f.write(rpm_bytes(name))
        selfprotect._pkg_memo.forget()
        self.addCleanup(selfprotect._pkg_memo.forget)
        for pid, argv, opened in ((20, ["/usr/bin/python3", "/usr/bin/dnf", "upgrade", "-y"], [other]),
                                  (21, ["python3", "/tmp/fake.py"], [pkg])):          # no es un gestor: no cuenta
            os.makedirs(os.path.join(proc, str(pid), "fd"))
            with open(os.path.join(proc, str(pid), "cmdline"), "wb") as f:
                f.write(b"\0".join(a.encode() for a in argv) + b"\0")
            for i, path in enumerate(opened):
                os.symlink(path, os.path.join(proc, str(pid), "fd", str(3 + i)))
        self.assertFalse(selfprotect.package_transaction(proc))
        os.symlink(pkg, os.path.join(proc, "20", "fd", "9"))
        self.assertTrue(selfprotect.package_transaction(proc))

    def test_shutdown_is_read_from_the_jobs_of_systemd(self):
        out = mock.Mock(stdout="123 reboot.target start waiting\n124 shutdown.target start waiting\n"
                        "125 systemd-reboot.service start waiting\n", returncode=0)
        self.assertTrue(selfprotect.shutting_down(lambda *a, **k: out))
        self.assertIs(selfprotect.shutting_down(
            lambda *a, **k: mock.Mock(stdout="45 apt-daily.service start\n", returncode=0)), False)
        # sin poder leerlos no es un «no»: quien decide vuelve a mirar
        self.assertIsNone(selfprotect.shutting_down(lambda *a, **k: mock.Mock(stdout="", returncode=1)))

        def gone(*a, **k):
            raise OSError("no systemctl")
        self.assertIsNone(selfprotect.shutting_down(gone))


class DropIn(Base):
    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.d, "arx.service.d", "50-arx-protect.conf")
        for name, value in (("DROPIN", self.path), ("_daemon_reload", lambda: True)):
            p = mock.patch.object(selfprotect, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_removed_without_the_word_comes_back_and_is_told(self):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"ok": True}):
            out = selfprotect.keep_dropin(self.cfg)
        self.assertTrue(os.path.exists(self.path))
        self.assertIn("RefuseManualStop=yes", open(self.path).read())
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("self_tamper", "high")])

    def test_your_window_removes_it_silently(self):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"unlocked_until": time.time() + 60}):
            self.assertEqual(selfprotect.keep_dropin(self.cfg), [])
            self.assertFalse(os.path.exists(self.path))                  # abierta: no se pone
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"last_window": time.time() - 30}):
            self.assertEqual(selfprotect.keep_dropin(self.cfg), [])
            self.assertTrue(os.path.exists(self.path))                   # se cerró: vuelve, sin aviso
        self.assertEqual(selfprotect.keep_dropin({}), [])                 # sin protección: nada


@_fakeproc.isolated
class GateSocket(Base):
    def handle(self, keeper, req, peer=4242):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall((json.dumps(req) + "\n").encode())
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: peer), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True):
            keeper._handle(b)
        return json.loads(a.recv(4096).decode())

    def test_the_word_opens_a_window_and_a_wrong_one_is_told(self):
        k = selfprotect.Keeper(self.cfg)
        self.assertFalse(self.handle(k, {"op": "unlock", "word": "mala"})["ok"])
        r = self.handle(k, {"op": "unlock", "word": "buena", "minutes": 99})
        self.assertTrue(r["ok"])
        self.assertAlmostEqual(r["until"], time.time() + 60 * selfprotect.UNLOCK_MAX_MIN, delta=5)
        st = self.handle(k, {"op": "status"})
        self.assertGreater(st["unlocked_until"], time.time())
        self.assertEqual(st["word"], selfprotect.word_print(self.word))
        evs = [e["action"] for e in k.poll()]
        self.assertEqual(evs, ["self_unlock_refused", "self_unlock"])
        f = selfprotect.findings(k.events or [{"action": "self_unlock_refused", "comm": "bash"}])
        self.assertEqual(f[0]["kind"], "self_tamper")

    def test_a_changed_word_opens_with_the_previous_one_once(self):
        """Revisión de código: tras cambiar la palabra (arx setup), `arx protect unlock` ya no abría y daba un aviso de
        manipulación. La de antes abre una vez y el gate adopta la nueva; la nueva sola avisa bajo, no alto."""
        k = selfprotect.Keeper(self.cfg)
        new = config.hash_word("nueva")
        config.save_config({**self.cfg, "auth_word": new})
        r = self.handle(k, {"op": "unlock", "word": "nueva"})
        self.assertEqual((r["ok"], r["why"]), (False, "stale_word"))
        f = selfprotect.findings(k.poll())
        self.assertEqual((f[0]["sev"], f[0]["kind"]), ("low", "self_tamper"))
        self.assertTrue(self.handle(k, {"op": "unlock", "word": "buena"})["ok"])
        st = self.handle(k, {"op": "status"})
        self.assertEqual(st["word"], selfprotect.word_print(new))            # ya tiene la nueva
        pol = selfprotect.StopPolicy(self.cfg)                                # el guardián, con la de su arranque
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st):
            self.assertEqual(pol.decide(), "unlocked")
        self.assertFalse(self.handle(k, {"op": "unlock", "word": "mala"})["ok"])
        self.assertEqual([e["action"] for e in k.poll()][-1], "self_unlock_refused")

    def _accounts(self):
        """rc14: un superadmin y un subadmin sin «maintain», creados antes de arrancar el gate."""
        from arx import accounts
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        with mock.patch.object(accounts, "_record", lambda *a, **k: None), \
                mock.patch.object(accounts, "_notify", lambda *a: None):
            ok, _, secret, _seed = accounts.init_superadmin("mperez", "M", "una frase larga de verdad")
            ok2, code = accounts.invite("mperez", "luis", "L", "subadmin", ["read"])
            accounts.enroll("luis", code, "otra frase larga distinta")
        return secret

    def _code(self, secret, offset=0):
        import base64

        from arx import totp
        return totp._code(base64.b32decode(secret), int((time.time() + offset) // totp.STEP_S))

    def test_with_accounts_only_an_account_with_maintain_opens_and_the_word_no_longer_does(self):
        secret = self._accounts()
        k = selfprotect.Keeper(self.cfg)
        self.assertFalse(self.handle(k, {"op": "unlock", "word": "buena"})["ok"], "con cuentas, la palabra no abre")
        self.assertEqual(self.handle(k, {"op": "unlock", "account": "luis", "key": "otra frase larga distinta",
                                         "code": "000000"})["why"], "account", "sin «maintain»")
        self.assertEqual(self.handle(k, {"op": "unlock", "account": "mperez", "key": "mala",
                                         "code": self._code(secret)})["why"], "denied")   # 0.1.2: no dice cuál
        # el MISMO código dos veces: calcularlo otra vez podía caer en la ventana de 30 s siguiente y dar uno nuevo,
        # válido (en la CI, KeyError 'why': el segundo abría)
        code = self._code(secret)
        r = self.handle(k, {"op": "unlock", "account": "mperez", "key": "una frase larga de verdad", "code": code})
        self.assertTrue(r["ok"])
        self.assertEqual(self.handle(k, {"op": "unlock", "account": "mperez", "key": "una frase larga de verdad",
                                         "code": code})["why"], "used", "un código, una vez")
        st = self.handle(k, {"op": "status"})
        pol = selfprotect.StopPolicy(self.cfg)
        with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st):
            self.assertEqual(pol.decide(), "unlocked")

    def test_an_account_added_behind_the_gates_back_opens_nothing(self):
        """Un root que edita accounts.json después de arrancar el gate no abre nada con eso."""
        from arx import accounts
        self._accounts()
        k = selfprotect.Keeper(self.cfg)
        d = accounts.load()
        d["accounts"]["intruso"] = {**d["accounts"]["mperez"], "name": "intruso", "pw": accounts.hash_pw("una clave larga del intruso")}
        accounts._save(d)
        sec = config.load_secrets()
        sec["accounts_totp"]["intruso"] = sec["accounts_totp"]["mperez"]
        config.save_secrets(sec)
        r = self.handle(k, {"op": "unlock", "account": "intruso", "key": "una clave larga del intruso",
                            "code": self._code(sec["accounts_totp"]["intruso"])})
        self.assertEqual((r["ok"], r["why"]), (False, "account"))

    def test_a_revoked_account_stops_opening_at_once_and_changes_are_adopted_by_who_made_them(self):
        """Revisión rc14 (pista D, B1 y B2): borrar una cuenta o cambiar su clave no llegaba al gate, y el gate no tenía
        el bloqueo de 5 fallos."""
        from arx import accounts
        secret = self._accounts()
        k = selfprotect.Keeper(self.cfg)
        creds = {"op": "unlock", "account": "mperez", "key": "una frase larga de verdad"}
        with mock.patch.object(accounts, "_record", lambda *a, **kw: None), \
                mock.patch.object(accounts, "_notify", lambda *a: None):
            accounts.passwd("mperez", "otra clave nueva y bastante larga")
        # 0.1.2 (01-H2): lo que hay en disco ni da ni quita. La clave nueva no abre hasta que quien la cambió, con la
        # de la foto, hace que el gate la adopte (con el gate en marcha, `arx account passwd` lo anuncia él solo:
        # tests/test_0112_cuentas_gate.py); desde ese momento la de antes ya no abre
        self.assertEqual(self.handle(k, {**creds, "key": "otra clave nueva y bastante larga",
                                         "code": self._code(secret, -30)})["why"], "denied", "la nueva, aún no")
        r = self.handle(k, {**creds, "op": "refresh", "code": self._code(secret)})
        self.assertTrue(r["ok"], "quien la cambió, con la de su foto, hace que la adopte")
        self.assertEqual(self.handle(k, {**creds, "code": self._code(secret, 30)})["why"], "denied",
                         "la clave de antes ya no abre: se cambió tras un robo")
        self.assertTrue(self.handle(k, {**creds, "key": "otra clave nueva y bastante larga",
                                        "code": self._code(secret, 30)})["ok"])
        for _ in range(5):
            self.handle(k, {**creds, "key": "mala", "code": "000000"})
        self.assertEqual(self.handle(k, {**creds, "key": "otra clave nueva y bastante larga",
                                         "code": "000000"})["why"], "locked", "fallos seguidos: a esperar")

    def test_a_refresh_never_adds_an_account_written_behind_the_gates_back(self):
        """Revisión de pista D (HZ#3): con una cuenta válida, el refresh adoptaba lo que root hubiera escrito en
        accounts.json, también un superadmin nuevo."""
        from arx import accounts
        secret = self._accounts()
        k = selfprotect.Keeper(self.cfg)
        d = accounts.load()
        d["accounts"]["intruso"] = {**d["accounts"]["mperez"], "name": "intruso"}
        accounts._save(d)
        sec = config.load_secrets()
        sec["accounts_totp"]["intruso"] = sec["accounts_totp"]["mperez"]
        config.save_secrets(sec)
        r = self.handle(k, {"op": "refresh", "account": "mperez", "key": "una frase larga de verdad",
                            "code": self._code(secret)})
        self.assertTrue(r["ok"])
        self.assertIn("mperez", k.accts["accounts"])
        self.assertNotIn("intruso", k.accts["accounts"])
        self.assertEqual(self.handle(k, {"op": "unlock", "account": "intruso", "key": "una frase larga de verdad",
                                         "code": self._code(secret, 30)})["why"], "account")

    def test_migrating_from_the_word_the_gate_adopts_the_accounts_only_with_its_word(self):
        """Revisión rc14: el gate arrancó con la palabra; tras crear el superadmin, `protect unlock` mandaba la cuenta
        y el gate (sin cuentas) la tomaba por una palabra vacía: nadie podía abrir la ventana hasta reiniciarlo."""
        k = selfprotect.Keeper(self.cfg)               # arranca sin cuentas, con la palabra «buena»
        secret = self._accounts()
        creds = {"op": "unlock", "account": "mperez", "key": "una frase larga de verdad"}
        self.assertFalse(self.handle(k, {**creds, "code": self._code(secret)})["ok"], "aún no las tiene")
        self.assertEqual(self.handle(k, {"op": "adopt_accounts", "word": "mala"})["why"], "word")
        self.assertTrue(self.handle(k, {"op": "adopt_accounts", "word": "buena"})["ok"])
        self.assertEqual(self.handle(k, {"op": "adopt_accounts", "word": "buena"})["why"], "has_accounts")
        self.assertTrue(self.handle(k, {**creds, "code": self._code(secret, 30)})["ok"])
        self.assertFalse(self.handle(k, {"op": "unlock", "word": "buena"})["ok"], "y la palabra ya no abre")
        self.assertIn("self_accounts", [f["kind"] for f in selfprotect.findings(k.events)])

    def test_the_configuration_alone_does_not_switch_it_off(self):
        """Revisión de código: con protect.enabled=false en config.json, el gate soltaba el núcleo a los 2 s y root
        podía matar al guardián sin la palabra. Solo con la ventana de `arx protect off` (que la pide)."""
        closed = []
        k = selfprotect.Keeper(self.cfg)
        k.sg = type("SG", (), {"close": lambda me: closed.append(1), "protect": lambda me, p: None,
                               "protect_files": lambda me, f, keep=False, core=(): None, "allow_systemd": lambda me, b: None,
                               "attempts": lambda me: []})()
        with mock.patch.object(selfprotect, "arx_procs", lambda root=None: {}), \
                mock.patch.object(selfprotect, "arx_cgfiles", lambda root=None: []):
            k.sync({"protect": {"enabled": False}, "auth_word": self.word})
            self.assertEqual(closed, [])
            self.assertIsNotNone(k.sg)
            with mock.patch.object(k, "_sync_readers", mock.Mock(side_effect=AttributeError("x"))):   # tampoco lo tumba
                k.sync({"protect": {"enabled": False}, "auth_word": self.word})
            self.assertEqual((closed, k.rl_why), ([], "AttributeError: x"))
            f = selfprotect.findings(k.poll())
            self.assertEqual((f[0]["sev"], f[0]["kind"]), ("high", "self_tamper"))
            k.unlocked_until = time.time() + 300                                # arx protect off abre antes la ventana
            k.sync({"protect": {"enabled": False}, "auth_word": self.word})
            self.assertEqual(closed, [1])
            self.assertIsNone(k.sg)

    def test_only_the_guard_can_say_shutdown(self):
        k = selfprotect.Keeper(self.cfg)
        with mock.patch.object(selfprotect, "_procs_of", lambda unit, root=None: [7] if unit == "arx.service" else []), \
                mock.patch.object(selfprotect, "shutting_down", lambda: True):
            self.handle(k, {"op": "shutdown"}, peer=99)
            self.assertFalse(k.shutdown)
            self.handle(k, {"op": "shutdown"}, peer=7)
            self.assertTrue(k.shutdown)

    def test_the_gate_checks_the_shutdown_itself(self):
        k = selfprotect.Keeper(self.cfg)
        with mock.patch.object(selfprotect, "_procs_of", lambda unit, root=None: [7] if unit == "arx.service" else []):
            for verdict in (False, None):
                with mock.patch.object(selfprotect, "shutting_down", lambda v=verdict: v):
                    self.handle(k, {"op": "shutdown"}, peer=7)     # el guardián lo dice; el gate no lo ve
                self.assertFalse(k.shutdown)

    def test_a_kernel_denial_becomes_a_critical_finding(self):
        f = selfprotect.findings([{"action": "self_denied", "sender": 900, "comm": "kill", "exe": "/usr/bin/kill",
                                   "sig": 9, "n": 2}])
        self.assertEqual((f[0]["kind"], f[0]["sev"]), ("self_tamper", "crit"))
        self.assertIn("frenó a kill (pid 900", f[0]["detail"])
        t = selfprotect.findings([{"action": "self_denied", "sender": 1, "comm": "gdb", "sig": 255, "n": 1}])
        self.assertIn("trazar a Arx", t[0]["detail"])


class Uninstall(Base):
    def test_removing_arx_also_asks_for_the_word(self):
        config.save_config(self.cfg)
        with mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(selfprotect, "window_open", lambda: False), \
                mock.patch.object(service.subprocess, "run", side_effect=AssertionError("no debe parar nada")), \
                mock.patch("sys.stdout"):
            self.assertEqual(service.uninstall(), service.UNINSTALL_PROTECTED)

    def test_arx_processes_by_their_units(self):
        root = os.path.join(self.d, "cg")
        for unit, pids in (("arx.service", "100\n101\n"), ("arx-gate.service", "200\n")):
            os.makedirs(os.path.join(root, unit))
            with open(os.path.join(root, unit, "cgroup.procs"), "w") as f:
                f.write(pids)
        # 0.1.2 (S2): estar en el cgroup no basta; son el MainPID de systemd y su descendencia (verificación N2: por
        # /proc, no por el cgroup; N4: los hijos con su propio rol)
        mains = {"arx.service": 100, "arx-gate.service": 200}
        ppid = {100: 1, 101: 100, 200: 1}
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: mains.get(unit)), \
                mock.patch.object(selfprotect, "_children", lambda pid: [c for c, p in ppid.items() if p == pid]):
            self.assertEqual(selfprotect.arx_procs(root), {100: 1, 101: bpflsm.ROLE_CHILD, 200: 2})


if __name__ == "__main__":
    unittest.main()
