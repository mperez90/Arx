"""Arx · núcleo: lectores de registros y sesiones.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _REAL_JOURNAL, _isolate, setUpModule, tearDownModule  # noqa: E402,F401
from arx import runcmd  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class AuthLogTests(unittest.TestCase):
    """Fuerza bruta SSH desde auth.log con cursor incremental + anti-forense."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import sensors
        self.s = sensors
        self.log = os.path.join(self.d, "auth.log")
        p = mock.patch.object(sensors, "AUTH_LOGS", [self.log])
        p.start()
        self.addCleanup(p.stop)

    def _fails(self, ip, n, user="root"):
        with open(self.log, "a") as f:
            for _ in range(n):
                f.write(f"Nov  3 10:00:00 h sshd[1]: Failed password for {user} from {ip} port 5 ssh2\n")

    def test_burst_from_one_ip_fires_once(self):
        open(self.log, "w").write("Nov  3 09:00:00 h sshd[1]: historia\n")
        self.assertEqual(self.s.read_auth_log(), [])  # 1ª vez: no re-emitir historia
        self._fails("203.0.113.7", 6)
        ev = self.s.read_auth_log()
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["kind"], "auth_bruteforce")
        self.assertEqual(ev[0]["target"]["ip"], "203.0.113.7")
        self.assertEqual(ev[0]["target"]["user"], "root")
        self.assertEqual(self.s.read_auth_log(), [])  # ya disparó en esta ventana

    def test_below_threshold_is_silent(self):
        open(self.log, "w").write("")
        self.s.read_auth_log()
        self._fails("203.0.113.7", 3)
        self.assertEqual(self.s.read_auth_log(), [])

    def test_truncation_flags_log_tamper(self):
        open(self.log, "w").write("x" * 500 + "\n")
        self.s.read_auth_log()
        with open(self.log, "w") as f:  # `: > auth.log` — mismo inode, tamaño menor
            f.write("")
        ev = self.s.read_auth_log()
        self.assertEqual([e["kind"] for e in ev], ["log_tamper"])

    def test_rotation_is_not_tamper(self):
        open(self.log, "w").write("x" * 500 + "\n")
        self.s.read_auth_log()
        # como logrotate: renombra y crea otro. Con unlink el kernel puede reutilizar el inode.
        os.rename(self.log, self.log + ".1")
        open(self.log, "w").write("nuevo\n")
        ev = self.s.read_auth_log()
        self.assertEqual([e for e in ev if e["kind"] == "log_tamper"], [])


class ReverseShellSensorTests(unittest.TestCase):
    """L6 — un shell/nc con socket saliente establecido = reverse shell."""

    def setUp(self):
        _isolate(self)
        from arx.modules import execwatch, recon, sensors
        self.s = sensors
        p = mock.patch.object(recon, "local_ips",
                              lambda: {"127.0.0.1", "::1", "10.0.0.9"})
        p.start()
        self.addCleanup(p.stop)
        # el dueño (4242) es inventado: su nacimiento no se lee del /proc del host, donde ese número puede estar vivo
        p = mock.patch.object(execwatch, "_stat", lambda pid: None)
        p.start()
        self.addCleanup(p.stop)

    def _conn(self, exe, ip="10.0.0.2", port=4444, state="ESTABLISHED", pid=4242,
              local_port=55000):
        return {"proto": "tcp", "local_port": local_port, "remote_ip": ip,
                "remote_port": port, "state": state, "inode": "1", "pid": pid, "exe": exe}

    def _detect(self, conns, listen=frozenset({22})):
        return self.s.detect_reverse_shell(conns, listen_ports=set(listen))

    def test_bash_with_outbound_socket_fires_crit(self):
        ev = self._detect([self._conn("/bin/bash")])
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["kind"], "reverse_shell")
        self.assertEqual(ev[0]["sev"], "crit")
        # 0.1.2 (02-H3): con la regla con la que lo vio el sensor, la prueba que el operador IA puede citar
        self.assertEqual(ev[0]["target"], {"ip": "10.0.0.2", "port": 4444,
                                           "exe": "/bin/bash", "pids": [4242], "rule": "shell"})

    def test_non_shell_with_socket_is_ignored(self):
        """Un servidor normal (nginx) con conexiones de red NO es un reverse shell."""
        self.assertEqual(self._detect([self._conn("/usr/sbin/nginx")]), [])

    def test_inbound_to_listener_is_not_a_reverse_shell(self):
        """nc ESCUCHANDO (bind shell/servicio): conexión ENTRANTE al puerto de escucha
        → no es reverse shell. Lo saliente es la firma; lo entrante lo caza L4."""
        c = self._conn("/usr/bin/nc", local_port=9001)   # 9001 = puerto en escucha
        self.assertEqual(self._detect([c], listen={22, 9001}), [])

    def test_loopback_and_own_ip_not_flagged(self):
        self.assertEqual(self._detect([self._conn("/bin/bash", ip="127.0.0.1")]), [])
        self.assertEqual(self._detect([self._conn("/bin/bash", ip="10.0.0.9")]), [])

    def test_non_established_not_flagged(self):
        self.assertEqual(self._detect([self._conn("/bin/bash", state="TIME_WAIT")]), [])

    def test_same_channel_reported_once(self):
        two = [self._conn("/bin/bash"), self._conn("/bin/bash")]
        self.assertEqual(len(self._detect(two)), 1)

    def test_fp_key_is_stable_across_pid_changes(self):
        """El pid cambia entre barridos; la huella (canal C2) no → dedup correcta."""
        a = self._detect([self._conn("/bin/bash", pid=10)])[0]
        b = self._detect([self._conn("/bin/bash", pid=20)])[0]
        self.assertEqual(a["fp_key"], b["fp_key"])


@_fakeproc.isolated
class DeniedSensitiveOpenTests(unittest.TestCase):
    """B50: fanotify no ve una apertura que el kernel deniega; una regla de syscall de auditd sí."""

    RAW = [
        'type=PROCTITLE msg=audit(1794560000.101:501): proctitle=636174002F6574632F736861646F77',
        'type=PATH msg=audit(1794560000.101:501): item=0 name="/etc/shadow" inode=1234 dev=fe:01 mode=0100640 '
        'ouid=0 ogid=42 rdev=00:00 nametype=NORMAL',
        'type=CWD msg=audit(1794560000.101:501): cwd="/var/www"',
        'type=SYSCALL msg=audit(1794560000.101:501): arch=c00000b7 syscall=56 success=no exit=-13 a0=ffffff9c '
        'items=1 ppid=900 pid=4242 auid=4294967295 uid=33 gid=33 euid=33 comm="cat" exe="/usr/bin/cat" '
        'key="arx_denied"',
        # relativo, en hexadecimal (lleva un espacio) y con el cwd del proceso
        'type=PATH msg=audit(1794560001.202:502): item=0 name=7072697661746520692E6B6579 nametype=NORMAL',
        'type=CWD msg=audit(1794560001.202:502): cwd="/etc/ssl/private"',
        'type=SYSCALL msg=audit(1794560001.202:502): arch=c00000b7 syscall=56 success=no exit=-13 pid=4300 '
        'uid=1001 comm="python3" exe="/usr/bin/python3.12" key="arx_denied"',
        # root no es la señal, y lo permitido ya lo cuenta fanotify
        'type=PATH msg=audit(1794560002.303:503): item=0 name="/etc/shadow" nametype=NORMAL',
        'type=SYSCALL msg=audit(1794560002.303:503): success=no exit=-13 pid=1 uid=0 exe="/usr/sbin/x"',
        'type=PATH msg=audit(1794560003.404:504): item=0 name="/etc/shadow" nametype=NORMAL',
        'type=SYSCALL msg=audit(1794560003.404:504): success=yes exit=3 pid=77 uid=33 exe="/usr/bin/cat"',
        # un admin que olvidó sudo desde su sesión (auid puesto): no es un servicio, no cuenta
        'type=PATH msg=audit(1794560004.505:505): item=0 name="/etc/shadow" nametype=NORMAL',
        'type=SYSCALL msg=audit(1794560004.505:505): success=no exit=-13 pid=88 auid=1000 uid=1000 '
        'exe="/usr/bin/cat"',
    ]

    def setUp(self):
        _isolate(self)
        from arx.modules import sensors
        self.s = sensors

    def test_a_denied_open_of_a_sensitive_file_is_reported_with_who_and_what(self):
        ev = self.s.read_denied_opens(self.RAW)
        self.assertEqual([e["target"]["file"] for e in ev], ["/etc/shadow", "/etc/ssl/private/private i.key"])
        first = ev[0]
        self.assertEqual((first["kind"], first["sev"]), ("sensitive_denied", "high"))
        self.assertEqual(first["target"]["exe"], "/usr/bin/cat")
        self.assertEqual(first["target"]["pid"], 4242)
        self.assertIn("/etc/shadow", first["detail"])
        self.assertEqual(first["fp_key"], "sensitive_denied|/usr/bin/cat|/etc/shadow|33")
        from arx.modules import response
        self.assertEqual(response.classify(first)["tier"], 0)  # sin proceso vivo que atribuir: se avisa

    def test_rules_cover_each_sensitive_file_only_for_failed_opens_and_are_idempotent(self):
        calls = []
        from arx.modules import auditrules
        auditrules._known.clear()
        self.addCleanup(auditrules._known.clear)
        with mock.patch.object(self.s, "_is_root", return_value=True), \
                mock.patch.object(runcmd, "tool", lambda name: "/usr/sbin/" + name), \
                mock.patch.object(auditrules, "machine", lambda: "x86_64"), \
                mock.patch.object(auditrules, "_number", lambda abi, name: None), \
                mock.patch.object(self.s.os.path, "exists", return_value=False), \
                mock.patch("arx.modules.filewatch.sensitive_files", return_value=["/etc/shadow", "/etc/sudoers"]), \
                mock.patch.object(self.s.recon, "_run",   # la de sudoers ya está, con sus tres llamadas
                                  return_value="".join(f"-a always,exit -F arch=b64 -S {sc} -F path=/etc/sudoers "
                                                       "-F success=0 -F key=arx_denied\n"
                                                       for sc in ("openat", "open", "openat2"))), \
                mock.patch.object(self.s.subprocess, "run",
                                  side_effect=lambda argv, **k: calls.append(argv) or mock.Mock(returncode=0)):
            self.assertTrue(self.s.ensure_audit_rules([]))
        ptrace = [c for c in calls if c[-1] == "arx_ptrace"]  # 0.1.0 (W3): PTRACE_ATTACH y PTRACE_SEIZE, b64 y b32
        self.assertEqual(sorted((c[c.index("-F") + 1], c[c.index("-S") + 3]) for c in ptrace),
                         sorted((f"arch={a}", f"a0={r}") for a in ("b64", "b32") for r in ("0x10", "0x4206")))
        calls = [c for c in calls if c[-1] == "arx_denied"]
        self.assertEqual([c[c.index("-S") + 1] for c in calls], ["openat", "open", "openat2"])   # x86_64: las tres
        for argv in calls:
            self.assertIn("path=/etc/shadow", argv)
            self.assertIn("success=0", argv)
            self.assertEqual(argv[-2:], ["-k", "arx_denied"])
        self.assertFalse(any("path=/etc/sudoers" in a for c in calls for a in c))  # ya estaba


class Uid0AccountTests(unittest.TestCase):
    """Una cuenta uid 0 distinta de root: alerta crítica propia, y la decisión es del humano."""

    def setUp(self):
        _isolate(self)
        from arx.modules import baseline, response, sensors
        self.b, self.r, self.s = baseline, response, sensors

    def test_alias_of_root_is_critical(self):
        ev = self.s.detect_uid0_accounts(accounts=[("root", 0), ("toor", 0), ("ana", 1000)])
        self.assertEqual([(e["kind"], e["target"]["user"]) for e in ev], [("uid0_account", "toor")])
        self.assertEqual(ev[0]["sev"], "crit")

    def test_root_alone_is_fine(self):
        self.assertEqual(self.s.detect_uid0_accounts(accounts=[("root", 0), ("ana", 1000)]), [])

    def test_accepted_alias_is_not_reported_again(self):
        self.assertEqual(self.s.detect_uid0_accounts(known={"toor": 1}, accounts=[("toor", 0)]), [])

    def test_it_is_never_learned_by_itself(self):
        self.assertNotIn("uid0_accounts", self.b.snapshot()["sets"])

    def test_it_can_be_accepted(self):
        self.b.save(self.b.new_baseline())
        self.assertTrue(self.b.accept("uid0_accounts", "toor"))
        self.assertIn("toor", self.b.load()["sets"]["uid0_accounts"])

    def test_nothing_happens_without_a_human(self):
        f = self.s.detect_uid0_accounts(accounts=[("toor", 0)])[0]
        o = self.r.handle(f, enforce=True, cfg={})
        self.assertEqual(o["tier"], 2)
        self.assertIn("PENDIENTE", o["status"])

    def test_authorized_lock_never_closes_by_uid(self):
        """Comparte uid con root: cerrar por uid mataría todo lo de root."""
        import types

        class R:
            returncode, stderr, stdout = 0, "", ""
        calls = []
        f = self.s.detect_uid0_accounts(accounts=[("toor", 0)])[0]
        with mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_uid=0)), \
             mock.patch.object(self.r, "_is_linux_root", lambda: True), \
             mock.patch.object(self.r, "_shadow_state", lambda u: (False, "")), \
             mock.patch.object(self.r, "_leaves_no_admin", lambda u: False), \
             mock.patch.object(runcmd, "tool", lambda c: f"/usr/sbin/{c}"), \
             mock.patch.object(self.r.subprocess, "run", lambda argv, **k: (calls.append(argv), R())[1]), \
             mock.patch.object(self.r, "_close_sessions") as close:
            out = self.r._execute_tier2(f)
        self.assertIn(["usermod", "-L", "-e", "1", "toor"], calls)
        close.assert_not_called()
        self.assertIn("NO se cierran", out)

    def test_root_itself_is_never_locked_even_with_the_exception(self):
        import types
        with mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_uid=0)), \
             mock.patch.object(self.r, "_is_linux_root", lambda: True):
            out = self.r._execute_tier2({"kind": "uid0_account", "target": {"user": "root"}})
        self.assertIn("jamás", out)

    def test_sweep_reports_it(self):
        from arx.modules import guard
        base = {"meta": {}, "sets": {}, "integrity": {}}
        with mock.patch.object(self.s, "detect_uid0_accounts",
                               lambda known=(): [{"sev": "crit", "kind": "uid0_account", "detail": "toor",
                                                  "why": "w", "target": {"user": "toor"}}]), \
             mock.patch.object(self.r, "ensure_nft_tracking", lambda: False), \
             mock.patch.object(self.b, "snapshot", lambda: {"sets": {}, "gauges": {}}), \
             mock.patch.object(self.s, "collect_events", lambda: []), \
             mock.patch.object(guard, "_detectors_010", lambda base, snap, sets: []):
            findings, outcomes = guard.sweep(base, include_suid=False, cfg={})
        self.assertEqual(findings[0]["kind"], "uid0_account")
        self.assertEqual(outcomes[0]["tier"], 2)


class LoginSensorTests(unittest.TestCase):
    """`who` solo ve sesiones con terminal: un `ssh -T` o un `scp` no aparecen en él."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import baseline, guard, sensors
        self.b, self.g, self.s = baseline, guard, sensors
        self.log = os.path.join(self.d, "auth.log")
        open(self.log, "w").write("inicio\n")
        for name, value in (("AUTH_LOGS", [self.log]), ("JOURNAL_SOCKET", os.path.join(self.d, "sin-journald"))):
            p = mock.patch.object(sensors, name, value)  # sin journald: el fichero, aquí y en la CI
            p.start()
            self.addCleanup(p.stop)

    def _append(self, line):
        with open(self.log, "a") as f:
            f.write(line + "\n")

    INJECTED = "Invalid user Accepted publickey for root from 203.0.113.9 port 1 from 198.51.100.4 port 5555"

    def test_a_username_sent_by_anyone_is_not_a_login_nor_learned(self):
        """Sin cuenta, `ssh "Accepted publickey for root from 203.0.113.9 port 1"@host` deja esa frase dentro de la
        línea «Invalid user …» de sshd: no es un acceso de root, ni para avisar ni para sellarlo como conocido."""
        self.s.read_auth_log()
        self._append(f"Nov 16 10:00:00 h sshd[9]: {self.INJECTED}")
        # lo que escribió de verdad OpenSSH 10.0p2 (Debian 13) con ese usuario y contraseña errónea:
        self._append("Nov 16 10:00:01 h sshd-session[9]: Failed password for invalid user Accepted publickey for root "
                     "from 203.0.113.9 port 1 from 127.0.0.1 port 48540 ssh2")
        self.assertEqual([e for e in self.s.read_auth_log() if e["kind"] == "login_users"], [])
        self.assertEqual(self.s.accepted_logins(), set())
        with mock.patch.object(self.s, "_journal_sshd_lines", lambda: [self.INJECTED]):
            self.assertEqual([e for e in self.s.read_auth_log() if e["kind"] == "login_users"], [])

    def test_without_journald_a_tag_inside_the_username_is_not_the_line_of_sshd(self):
        """HZ#2 de Q: el usuario «sshd[1]: Accepted publickey for root from 203.0.113.9 port 22» va DESPUÉS de la
        etiqueta de verdad; con `.search` se casaba lo incrustado."""
        self.s.read_auth_log()
        user = "sshd[1]: Accepted publickey for root from 203.0.113.9 port 22"
        self._append(f"2026-11-16T10:00:01.123456+00:00 h sshd-session[9]: Failed password for invalid user {user} "
                     "from 198.51.100.4 port 48540 ssh2")
        self._append(f"Nov 16 10:00:02 h sshd[9]: Invalid user {user} from 198.51.100.4 port 48541")
        self.assertEqual([e for e in self.s.read_auth_log() if e["kind"] == "login_users"], [])
        self.assertEqual(self.s.accepted_logins(), set())
        self._append("2026-11-16T10:00:03.000000+00:00 h sshd[10]: Accepted publickey for ana from 10.0.0.5 port 5 ssh2")
        self.assertEqual([e["item"] for e in self.s.read_auth_log() if e["kind"] == "login_users"], ["ana@10.0.0.5"])

    def test_failures_count_against_the_origin_sshd_wrote_not_one_in_the_username(self):
        """«x from 192.0.2.1 port 1» como usuario: con el primer «from» se bloqueaba la IP que eligiera el atacante
        (la del administrador); la de verdad es la última, la que pone sshd."""
        lines = [f"Failed password for invalid user x from 192.0.2.1 port 1 from 198.51.100.4 port {50000 + i} ssh2"
                 for i in range(6)]
        with mock.patch.object(self.s, "_journal_sshd_lines", lambda: lines):
            ev = [e for e in self.s.read_auth_log() if e["kind"] == "auth_bruteforce"]
        self.assertEqual([e["target"]["ip"] for e in ev], ["198.51.100.4"])

    def test_learning_prefers_what_sshd_itself_wrote_in_the_journal(self):
        """HZ#M4-1 de Q: con journald, un `logger -t sshd` en auth.log no se aprende; del journal, solo lo que
        escribió un binario de sshd (`_EXE`)."""
        self._append("Nov 16 10:00:00 h sshd[1]: Accepted publickey for root from 203.0.113.66 port 22 ssh2")  # logger
        sock = os.path.join(self.d, "journal.socket")
        open(sock, "w").close()
        asked = []

        def run(argv, timeout=30):
            asked.append(argv)
            return "".join(json.dumps(e) + "\n" for e in (
                {"MESSAGE": "Accepted publickey for ansible from 10.0.0.5 port 5 ssh2: ED25519 SHA256:x",
                 "_EXE": "/usr/sbin/sshd"},
                {"MESSAGE": "Accepted publickey for root from 203.0.113.67 port 5 ssh2", "_EXE": "/tmp/sshd"}))
        with mock.patch.object(self.s, "JOURNAL_SOCKET", sock), \
                mock.patch.object(runcmd, "tool", lambda n: "/usr/bin/" + n), \
                mock.patch.object(self.s, "sshd_exes_filter", lambda: ["/usr/sbin/sshd"]), \
                mock.patch.object(self.s.recon, "_run", run):
            self.assertEqual(self.s.accepted_logins(), {"ansible@10.0.0.5"})
        self.assertIn("json", asked[0])
        with mock.patch.object(self.s, "JOURNAL_SOCKET", sock), \
                mock.patch.object(runcmd, "tool", lambda n: "/usr/bin/" + n), \
                mock.patch.object(self.s.recon, "_run", lambda argv, timeout=30: None):  # journal sin respuesta
            self.assertEqual(self.s.accepted_logins(), set())  # nunca el fichero, que no dice quién escribió

    def test_accepted_login_without_terminal_is_seen(self):
        self.s.read_auth_log()
        self._append("sshd[9]: Accepted publickey for ana from 203.0.113.9 port 5 ssh2: ED25519 SHA256:x")
        ev = self.s.read_auth_log()
        self.assertEqual([e["item"] for e in ev if e["kind"] == "login_users"], ["ana@203.0.113.9"])

    def test_all_authentication_methods_count(self):
        self.s.read_auth_log()
        for m in ("password", "keyboard-interactive/pam", "gssapi-with-mic"):
            self._append(f"sshd[9]: Accepted {m} for ana from 203.0.113.9 port 5 ssh2")
        self.assertEqual(sum(e["kind"] == "login_users" for e in self.s.read_auth_log()), 3)

    def test_known_login_is_not_a_finding(self):
        base = {"sets": {"login_users": {"ana@203.0.113.9": 2}}}
        f = self.s.login_finding("ana@203.0.113.9")
        self.assertEqual(self.g._new_logins_only([f], base), [])

    def test_same_login_seen_twice_counts_once(self):
        base = {"sets": {"login_users": {}}}
        f = self.s.login_finding("ana@203.0.113.9")
        self.assertEqual(len(self.g._new_logins_only([f, dict(f)], base)), 1)

    def test_old_baseline_without_the_set_does_not_flood(self):
        self.assertEqual(self.g._new_logins_only([self.s.login_finding("ana@1.2.3.4")], {"sets": {}}), [])

    def test_history_is_learned_only_from_what_sshd_wrote(self):
        """Sin journald, auth.log no dice quién escribió cada línea (`logger -t sshd`): no se aprende de él (re-REV de
        Q). Del journal, sí (test_learning_prefers_what_sshd_itself_wrote_in_the_journal)."""
        self._append("sshd[9]: Accepted publickey for ansible from 10.0.0.5 port 5 ssh2")
        self.assertEqual(self.s.accepted_logins(), set())
        sock = os.path.join(self.d, "journal.socket")
        open(sock, "w").close()
        out = json.dumps({"MESSAGE": "Accepted publickey for ansible from 10.0.0.5 port 5 ssh2",
                          "_EXE": "/usr/sbin/sshd"}) + "\n"
        with mock.patch.object(self.b, "_login_users", lambda: ["ana"]), \
                mock.patch.object(self.s, "JOURNAL_SOCKET", sock), \
                mock.patch.object(runcmd, "tool", lambda n: "/usr/bin/" + n), \
                mock.patch.object(self.s, "sshd_exes_filter", lambda: ["/usr/sbin/sshd"]), \
                mock.patch.object(self.s.recon, "_run", lambda argv, timeout=30: out):
            self.b.run()
        self.assertEqual(set(self.b.load()["sets"]["login_users"]), {"ana", "ansible@10.0.0.5"})

    def test_real_who_output_is_read_right(self):
        """Con la salida real de `who`, no solo con el trozo ya recortado: tmux lleva otro paréntesis."""
        who = ("root     pts/1        2026-11-05 10:20 (tmux(451).%0)\n"
               "root     pts/2        2026-11-05 10:20 (tmux(451).%3)\n"
               "ana      pts/3        2026-11-05 10:21 (203.0.113.9)\n"
               "bob      tty1         2026-11-05 10:22\n"
               "eva      pts/4        2026-11-05 10:22 (mosh [4411])\n")
        with mock.patch.object(self.b.recon, "_run", lambda args, **k: who):
            self.assertEqual(self.b._login_users(), ["ana@203.0.113.9", "bob", "eva@mosh"])

    def test_new_windows_of_a_terminal_multiplexer_are_not_new_logins(self):
        for raw in ("tmux(1234).%0", "tmux(99).%7", ":pts/0:S.0"):
            self.assertIsNone(self.b._login_origin(raw))
        self.assertEqual(self.b._login_origin("mosh [4411]"), "mosh")
        self.assertEqual(self.b._login_origin(":0"), "local")
        self.assertEqual(self.b._login_origin("203.0.113.9"), "203.0.113.9")


class JournalSourceTests(unittest.TestCase):
    """journald no se puede falsificar con `logger` y existe donde no hay auth.log."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import sensors
        self.s = sensors
        self.answers = []
        self.seen = []
        test = self

        def fake_run(argv, **kw):
            test.seen.append(argv)
            return test.answers.pop(0)
        real_exists = os.path.exists
        for obj, name, value in ((sensors.subprocess, "run", fake_run),
                                 (runcmd, "tool", lambda c: f"/usr/bin/{c}"),
                                 (sensors.os.path, "exists",
                                  lambda path: path == "/run/systemd/journal/socket" or real_exists(path)),
                                 (sensors, "sshd_exes_filter",
                                  lambda: ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"])):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _r(self, stdout="", rc=0, stderr=""):
        import types
        return types.SimpleNamespace(stdout=stdout, stderr=stderr, returncode=rc)

    @staticmethod
    def _j(*msgs, exe="/usr/sbin/sshd"):
        """Entradas de `journalctl -o json`; exe=None: sin `_EXE` (el proceso murió antes de que journald mirara)."""
        return "".join(json.dumps({"MESSAGE": m, "_COMM": "sshd", **({"_EXE": exe} if exe else {})}) + "\n"
                       for m in msgs)

    def _lines(self):
        return _REAL_JOURNAL()

    def test_without_journald_it_says_so(self):
        with mock.patch.object(self.s.os.path, "exists", lambda p: False):
            self.assertIsNone(self._lines())

    def test_first_time_starts_at_the_end(self):
        self.answers = [self._r("algo\n-- cursor: s=abc\n")]
        self.assertEqual(self._lines(), [])
        self.assertEqual((self.s.config.state_dir() / "journal-sshd.cursor").read_text(), "s=abc")

    def test_then_it_reads_only_what_sshd_wrote(self):
        self.answers = [self._r("-- cursor: s=abc\n"), self._r(self._j("Failed password for x from 1.2.3.4 port 1 ssh2"))]
        self._lines()
        self.assertEqual(self._lines(), ["Failed password for x from 1.2.3.4 port 1 ssh2"])
        self.assertIn("_COMM=sshd", self.seen[-1])
        self.assertIn("_COMM=sshd-session", self.seen[-1])
        self.assertIn("_COMM=sshd-auth", self.seen[-1])  # OpenSSH 10

    def test_arx_writes_how_far_it_read(self):
        """El cursor lo escribe Arx con lo que leyó; journalctl no escribe en el estado de Arx."""
        cursor = self.s.config.state_dir() / "journal-sshd.cursor"
        fresh = self.s.config.state_dir() / "journal-sshd.fresh"
        line = json.dumps({"MESSAGE": "Failed password for x from 1.2.3.4 port 1 ssh2", "_COMM": "sshd",
                           "_EXE": "/usr/sbin/sshd", "__CURSOR": "s=abc;i=9"}) + "\n"
        self.answers = [self._r(""), self._r(line), self._r("")]
        self._lines()
        self.assertTrue(fresh.exists())
        self.assertEqual(len(self._lines()), 1)
        self.assertEqual((cursor.read_text(), fresh.exists()), ("s=abc;i=9", False))
        self.assertFalse(any("cursor" in str(a) for a in self.seen[1]), "sin cursor aún, desde el principio")
        self.assertEqual(self._lines(), [])
        self.assertIn("--after-cursor=s=abc;i=9", self.seen[2])
        self.assertEqual(cursor.read_text(), "s=abc;i=9", "sin entradas nuevas, el cursor es el de antes")
        self.assertFalse(any("--cursor-file" in str(a) for argv in self.seen for a in argv))

    def test_what_could_not_be_noted_as_read_is_read_again(self):
        line = json.dumps({"MESSAGE": "Failed password for x from 1.2.3.4 port 1 ssh2", "_COMM": "sshd",
                           "_EXE": "/usr/sbin/sshd", "__CURSOR": "s=abc;i=9"}) + "\n"
        self.answers = [self._r("-- cursor: s=abc\n"), self._r(line), self._r(line)]
        self._lines()
        with mock.patch.object(self.s, "_write_text_atomic", side_effect=PermissionError(1, "no")):
            self.assertIsNone(self._lines())
        self.assertEqual(len(self._lines()), 1)
        self.assertIn("--after-cursor=s=abc", self.seen[2])

    def test_the_first_cursor_uses_the_same_filter(self):
        """Con un cursor sin filtro, journalctl se come la primera línea que casa: el `Accepted`."""
        self.answers = [self._r("-- cursor: s=abc\n")]
        self._lines()
        self.assertIn("_COMM=sshd", self.seen[0])
        self.assertIn("_COMM=sshd-session", self.seen[0])

    def test_if_sshd_had_written_nothing_the_first_line_is_not_lost(self):
        self.answers = [self._r(""), self._r(self._j("Accepted password for ana from 1.2.3.4 port 1 ssh2"))]
        self.assertEqual(self._lines(), [])
        self.assertEqual(self._lines(), ["Accepted password for ana from 1.2.3.4 port 1 ssh2"])

    def test_each_entry_is_judged_by_the_binary_that_wrote_it(self):
        """`_COMM=sshd` se imita (prctl): un `_EXE` que no es de sshd no cuenta. Sin `_EXE` (el proceso murió antes de
        que journald lo mirara: los cierres de los escáneres, ~8 % en el piloto A) valen fallos y cierres, no un acceso
        aceptado, que siempre lo escribe una sesión viva."""
        out = (self._j("Accepted publickey for root from 203.0.113.66 port 1 ssh2", exe="/home/eve/sshd")
               + self._j("Accepted publickey for root from 203.0.113.67 port 1 ssh2", exe=None)
               + self._j("Failed password for root from 198.51.100.4 port 2 ssh2", exe=None)
               + self._j("Accepted publickey for ana from 10.0.0.5 port 3 ssh2", exe="/usr/lib/openssh/sshd-session")
               + self._j("Connection closed by 198.51.100.4 port 4", exe="/usr/sbin/sshd (deleted)"))
        self.answers = [self._r("-- cursor: s=abc\n"), self._r(out)]
        self._lines()
        with mock.patch.object(self.s, "sshd_exes_filter",
                               lambda: ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/sbin/sshd (deleted)"]):
            got = self._lines()
        # sin `_EXE`, tampoco un fallo: con ellos un usuario local elegía a qué IP bloqueaba Tier 1 (HZ#1 de Q)
        self.assertEqual(got, ["Accepted publickey for ana from 10.0.0.5 port 3 ssh2",
                               "Connection closed by 198.51.100.4 port 4"])

    def test_a_message_that_is_not_utf8_is_still_read(self):
        raw = json.dumps({"MESSAGE": list(b"Failed password for x\xff from 1.2.3.4 port 1 ssh2"), "_EXE": "/usr/sbin/sshd"})
        self.answers = [self._r("-- cursor: s=abc\n"), self._r(raw + "\n")]
        self._lines()
        self.assertEqual(len(self._lines()), 1)

    def test_having_no_entries_is_not_an_error(self):
        self.answers = [self._r("", rc=1)]  # según la versión, journalctl acaba en 1 si no hay nada
        self.assertEqual(self._lines(), [])

    def test_a_broken_cursor_falls_back_and_starts_again(self):
        self.answers = [self._r("-- cursor: s=abc\n"), self._r("", rc=1, stderr="Failed to seek to cursor")]
        self._lines()
        self.assertIsNone(self._lines())
        self.assertFalse((self.s.config.state_dir() / "journal-sshd.cursor").exists())

    def test_journal_wins_over_a_forged_file_but_the_file_is_still_watched(self):
        log = os.path.join(self.d, "auth.log")
        open(log, "w").write("x" * 500 + "\n")
        with mock.patch.object(self.s, "AUTH_LOGS", [log]), mock.patch.object(self.s.os.path, "exists", lambda p: p == log), \
             mock.patch.object(self.s, "_journal_sshd_lines", lambda: []):
            self.s.read_auth_log()
            with open(log, "a") as f:  # esto es lo que escribe un `logger` de cualquier usuario
                f.write("sshd[1]: Accepted password for ana from 198.51.100.7 port 1 ssh2\n")
            self.assertEqual(self.s.read_auth_log(), [])
            open(log, "w").write("corto\n")  # vaciar el log sigue siendo anti-forense
            self.assertEqual([e["kind"] for e in self.s.read_auth_log()], ["log_tamper"])

    def test_host_without_auth_log_still_detects_from_the_journal(self):
        lines = [f"Failed password for root from 203.0.113.9 port {i} ssh2" for i in range(6)]
        with mock.patch.object(self.s, "AUTH_LOGS", []), mock.patch.object(self.s, "_journal_sshd_lines", lambda: lines):
            ev = self.s.read_auth_log()
        self.assertEqual([e["kind"] for e in ev], ["auth_bruteforce"])


if __name__ == "__main__":
    unittest.main()
