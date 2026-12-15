"""0.1.2 · contención-identidad · sesiones: 03-H3 (utmp no es prueba de una sesión viva) y 03-H9 (operador = una cuenta
que administra).

  · H3: con utempter (sgid utmp, estándar en RHEL/Fedora) un usuario con un pty escribe en utmp `x pts/1 (IP_ADMIN)`:
    `who` lo enseña, `has_live_session` lo daba por bueno y la intrusión bloqueaba la IP del administrador sin plazo.
    Ahora solo el kernel (el sshd del sistema con una conexión ESTABLECIDA desde ese origen) o logind (la sesión, con
    el loginuid y el sessionid del kernel) prueban una sesión; `who` es una pista de novedad.
  · H9: el bot que entra como `backup` y mantiene la sesión dos barridos ya no se vuelve «operador».

Logind, el /proc y las conexiones son de mentira (sin root no se fabrican), pero se leen con el mismo código.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import pwd  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import baseline, intrusion, procid, recon, response, selfnet  # noqa: E402
from _system_fake import FakeProc  # noqa: E402

ADMIN_IP, BOT_IP, ME = "203.0.113.50", "198.51.100.9", pwd.getpwuid(os.getuid())


class Host(unittest.TestCase):
    def setUp(self):
        # la umask 0002 de Debian y Ubuntu (pam_umask): lo que modela un fichero de root lleva su modo explícito, y la
        # prueba vale con cualquier umask (con la 0022 del runner y de macOS, un fichero de sesión sin modo pasaba)
        self.addCleanup(os.umask, os.umask(0o002))
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        os.chmod(self.d, 0o755)
        self.proc = os.path.join(self.d, "proc")
        self.sessions = os.path.join(self.d, "sessions")
        sysdir = os.path.join(self.d, "usr", "sbin")
        for x in (self.proc, self.sessions, sysdir):
            os.makedirs(x)
            os.chmod(x, 0o755)
        os.chmod(os.path.join(self.d, "usr"), 0o755)
        self.sshd = os.path.join(sysdir, "sshd")
        with open(self.sshd, "wb") as f:
            f.write(b"\x7fELF sshd")
        os.chmod(self.sshd, 0o755)
        self.fake_sshd = os.path.join(self.d, "home", "sshd")
        os.makedirs(os.path.dirname(self.fake_sshd))
        with open(self.fake_sshd, "wb") as f:
            f.write(b"\x7fELF otro")
        self.conns, self.uids, self.titles = [], {}, {}
        self.fp = FakeProc(self.proc)
        self.listener = self.fp.process(700, self.sshd, uid=0, ppid=1)   # el sshd que escucha, de root
        for obj, name, value in [
                (os.environ, "ARX_STATE_DIR", os.path.join(self.d, "state")),
                (os.environ, "ARX_CONFIG_DIR", os.path.join(self.d, "cfg"))]:
            p = mock.patch.dict(obj, {name: value})
            p.start()
            self.addCleanup(p.stop)
        for obj, name, value in [
                (procid, "_own_unit", lambda pid, base: False),
                (procid, "SYSTEM_DIRS", (sysdir + "/",)),
                (procid, "UNTRUSTED_DIRS", (os.path.join(self.d, "home") + "/",)),
                (procid, "TRUSTED_UIDS", frozenset({0, os.getuid()})),
                (procid, "PROC", self.proc),
                (procid, "package_state", lambda p: "intact"),
                (response, "LOGIND_SESSIONS", self.sessions),
                (recon, "connection_owners", lambda all_netns=False: [dict(c) for c in self.conns]),
                (response, "ssh_ports", lambda: {22}),
                (response, "_proc_uid", lambda pid: self.uids.get(pid)),
                (response, "_proc_title", lambda pid: self.titles.get(pid, "")),
                (response, "_admin_accounts", lambda: {"root", ME.pw_name}),
                (selfnet, "untouchable", lambda ip: None)]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def process(self, pid, exe, uid, title="", loginuid=None, sessionid=None, ppid=None):
        # 0.1.2 (revisión S2): un proceso de sesión de un usuario es sshd por su cadena hasta el sshd de root
        self.fp.process(pid, exe, uid=uid, ppid=ppid if ppid is not None else (1 if uid == 0 else self.listener))
        for name, v in (("loginuid", loginuid), ("sessionid", sessionid)):
            if v is not None:
                with open(os.path.join(self.proc, str(pid), name), "w") as f:
                    f.write(str(v))
        self.uids[pid], self.titles[pid] = uid, title
        return pid

    def ssh_conn(self, pid, ip, port=22):
        self.conns.append({"remote_ip": ip, "local_port": port, "state": "ESTABLISHED", "pid": pid,
                           "exe": os.readlink(os.path.join(self.proc, str(pid), "exe"))})

    def logind(self, sid, uid, host, leader, audit=None, service="sshd", state="active"):
        with open(os.path.join(self.sessions, str(sid)), "w") as f:
            f.write(f"# This is private data. Do not parse.\nUID={uid}\nUSER=x\nACTIVE=1\nSTATE={state}\nREMOTE=1\n"
                    f"TYPE=tty\nCLASS=user\nSCOPE=session-{sid}.scope\nSERVICE={service}\nREMOTE_HOST={host}\n"
                    f"LEADER={leader}\n" + (f"AUDIT={audit}\n" if audit is not None else ""))
        os.chmod(os.path.join(self.sessions, str(sid)), 0o644)   # como lo deja logind (root, 0644)


class UtmpIsNotProof(Host):
    def test_a_forged_who_line_is_not_a_live_session(self):
        with mock.patch.object(baseline, "_login_users", lambda: [f"{ME.pw_name}@{ADMIN_IP}"]):
            self.assertFalse(response.has_live_session(ME.pw_name, ADMIN_IP))

    def test_the_kernel_proves_it(self):
        self.ssh_conn(self.process(4100, self.sshd, ME.pw_uid, f"sshd: {ME.pw_name}@pts/0"), BOT_IP)
        self.assertTrue(response.has_live_session(ME.pw_name, BOT_IP))
        self.assertFalse(response.has_live_session(ME.pw_name, ADMIN_IP))

    def test_a_dual_stack_session_is_compared_as_ipv4(self):
        self.ssh_conn(self.process(4100, self.sshd, ME.pw_uid, f"sshd: {ME.pw_name}@pts/0"), f"::ffff:{BOT_IP}")
        self.assertTrue(response.has_live_session(ME.pw_name, BOT_IP))

    def test_a_program_named_sshd_or_a_connection_off_the_ssh_port_is_not(self):
        self.ssh_conn(self.process(4200, self.fake_sshd, ME.pw_uid, f"sshd: {ME.pw_name}@pts/1"), ADMIN_IP)
        self.ssh_conn(self.process(4201, self.sshd, ME.pw_uid, f"sshd: {ME.pw_name}@pts/2"), ADMIN_IP, port=443)
        self.assertFalse(response.has_live_session(ME.pw_name, ADMIN_IP))

    def test_logind_proves_it_crossed_with_the_kernel(self):
        leader = self.process(4300, self.sshd, 0, f"sshd: {ME.pw_name} [priv]", loginuid=ME.pw_uid, sessionid=17)
        self.logind(17, ME.pw_uid, BOT_IP, leader, audit=17)
        self.assertTrue(response.has_live_session(ME.pw_name, BOT_IP))
        self.assertEqual(response.session_origins(ME.pw_name), {BOT_IP})
        self.assertTrue(response.has_live_session(ME.pw_name, ""))      # sin origen: cualquier sesión viva

    def test_logind_lines_that_the_kernel_does_not_back_are_ignored(self):
        other = self.process(4301, self.sshd, 0, "", loginuid=ME.pw_uid + 1, sessionid=18)
        self.logind(18, ME.pw_uid, ADMIN_IP, other, audit=18)              # el líder es de otra cuenta
        wrong = self.process(4302, self.sshd, 0, "", loginuid=ME.pw_uid, sessionid=99)
        self.logind(19, ME.pw_uid, ADMIN_IP, wrong, audit=19)             # otra sesión de auditoría
        fake = self.process(4303, self.fake_sshd, ME.pw_uid, "", loginuid=ME.pw_uid, sessionid=20)
        self.logind(20, ME.pw_uid, ADMIN_IP, fake, audit=20)              # un líder que no es el sshd del sistema
        self.logind(21, ME.pw_uid, ADMIN_IP, 99999, audit=21)             # un líder que ya no existe
        leader = self.process(4304, self.sshd, 0, "", loginuid=ME.pw_uid, sessionid=22)
        self.logind(22, ME.pw_uid, ADMIN_IP, leader, audit=22, service="login")   # no es una sesión de sshd
        self.assertFalse(response.has_live_session(ME.pw_name, ADMIN_IP))
        self.assertEqual(response.session_origins(ME.pw_name), set())

    def test_a_session_file_writable_by_others_is_not_read(self):
        leader = self.process(4305, self.sshd, 0, "", loginuid=ME.pw_uid, sessionid=23)
        self.logind(23, ME.pw_uid, ADMIN_IP, leader, audit=23)
        os.chmod(os.path.join(self.sessions, "23"), 0o666)
        self.assertEqual(response.logind_sessions(ME.pw_uid), [])


class TheIntrusionTakesTheVerifiedOrigin(Host):
    def login(self, ip, access=None):
        f = {"kind": "login_users", "sev": "high", "target": {"user": f"{ME.pw_name}@{ip}"}}
        if access:
            f["access"] = access
        return f

    def test_a_forged_utmp_origin_is_never_replaced_by_other_sessions(self):
        """Revisión O5: en una cuenta compartida (`deploy`), las demás sesiones son de otras personas: sustituir el
        origen falsificado por ellas bloqueaba sin plazo a los desarrolladores conectados."""
        self.ssh_conn(self.process(4100, self.sshd, ME.pw_uid, f"sshd: {ME.pw_name}@pts/0"), BOT_IP)
        self.assertEqual(intrusion.actor_of(self.login(ADMIN_IP)), (ME.pw_name, []))

    def test_the_origin_comes_from_the_session_of_its_own_processes(self):
        """Revisión O5: el sessionid y el loginuid del proceso del actor (los pone el kernel) llevan a SU sesión."""
        leader = self.process(4300, self.sshd, 0, f"sshd: {ME.pw_name} [priv]", loginuid=ME.pw_uid, sessionid=17)
        self.logind(17, ME.pw_uid, BOT_IP, leader, audit=17)
        other = self.process(4310, self.sshd, 0, f"sshd: {ME.pw_name} [priv]", loginuid=ME.pw_uid, sessionid=18)
        self.logind(18, ME.pw_uid, ADMIN_IP, other, audit=18)            # otra persona en la misma cuenta
        bot = self.process(5150, self.fake_sshd, ME.pw_uid, "", loginuid=ME.pw_uid, sessionid=17, ppid=4300)
        self.assertEqual(response.session_origin_of_pid(bot, ME.pw_uid), BOT_IP)
        loose = self.process(5151, self.fake_sshd, ME.pw_uid, "", loginuid=ME.pw_uid, sessionid=99, ppid=1)
        self.assertIsNone(response.session_origin_of_pid(loose, ME.pw_uid))   # sin sesión que lo avale, nada
        self.assertEqual(intrusion._session_origins_of([bot, loose], ME.pw_uid), [BOT_IP])

    def test_a_service_launched_from_someone_elses_session_does_not_take_their_ip(self):
        """Verificación S-N2/O-N7: tmux, pm2 o `sudo -u app …` desde la sesión de ana: el servicio hereda SU loginuid
        y su sessionid; si ese servicio (la cuenta app) se compromete, la IP de ana no es el origen."""
        leader = self.process(4300, self.sshd, 0, f"sshd: {ME.pw_name} [priv]", loginuid=ME.pw_uid, sessionid=17)
        self.logind(17, ME.pw_uid, ADMIN_IP, leader, audit=17)
        app = self.process(5200, self.fake_sshd, 998, "", loginuid=ME.pw_uid, sessionid=17, ppid=4300)
        self.assertIsNone(response.session_origin_of_pid(app, 998))                # el actor es app: no es su sesión
        self.assertEqual(intrusion._session_origins_of([app], 998), [])
        # verificación final F: sin saber de qué cuenta es el actor (la cuenta no se resuelve), tampoco
        self.assertIsNone(response.session_origin_of_pid(app))
        self.assertEqual(intrusion._session_origins_of([app], None), [])
        self.assertEqual(response.session_origin_of_pid(app, ME.pw_uid), ADMIN_IP)  # la de ana, para ana sí

    def test_without_any_verified_session_no_ip_at_all(self):
        self.assertEqual(intrusion.actor_of(self.login(ADMIN_IP)), (ME.pw_name, []))

    def test_what_sshd_wrote_in_its_journal_is_believed(self):
        access = {"user": ME.pw_name, "origin": BOT_IP, "port": 40022, "method": "password", "vouched": True}
        self.assertEqual(intrusion.actor_of(self.login(BOT_IP, access)), (ME.pw_name, [BOT_IP]))
        # …pero no para otra IP que la de esa línea, ni si no lo escribió el sshd de root en su unidad
        self.assertEqual(intrusion.actor_of(self.login(ADMIN_IP, access)), (ME.pw_name, []))
        self.assertEqual(intrusion.actor_of(self.login(BOT_IP, {**access, "vouched": False})), (ME.pw_name, []))

    def test_the_shape_production_generates(self):
        """Revisión S3: la rama «lo que dijo sshd» no se usaba en producción: _rate_login dejaba en target.access una
        nota sin el origen. Ahora lleva el origen y si el journal lo avala (`_UID=0` y la unidad de ssh)."""
        import json

        from arx.modules import guard, sensors
        line = f"Accepted password for {ME.pw_name} from {BOT_IP} port 40022 ssh2"
        journal = "\n".join(json.dumps(e) for e in (
            {"MESSAGE": line, "_EXE": "/usr/sbin/sshd", "_UID": "0", "_SYSTEMD_UNIT": "ssh.service"},
            {"MESSAGE": line.replace(BOT_IP, ADMIN_IP), "_EXE": "/usr/sbin/sshd", "_UID": "1000",
             "_SYSTEMD_UNIT": "user@1000.service"}))
        with mock.patch.object(sensors, "sshd_exes_filter", lambda: None):
            lines = sensors._sshd_entries(journal)
        out = []
        for msg in lines:
            acc = sensors.parse_accepted(msg)
            if sensors.vouched(msg):
                acc["vouched"] = True
            f = sensors.login_finding(f"{acc['user']}@{acc['origin']}", access=acc)
            with mock.patch.object(guard.integrity, "ssh_identities", lambda u, files: (set(), set())), \
                    mock.patch.object(guard.sensors, "login_session", lambda u, o: None):
                rated = guard._rate_login(f, [f], {"sets": {}}, {}, {})
            out.append(intrusion.actor_of(rated))
        self.assertEqual(out, [(ME.pw_name, [BOT_IP]), (ME.pw_name, [])])


class OperatorIsAnAdministrator(Host):
    def setUp(self):
        super().setUp()
        self.backup = 4500
        self.ssh_conn(self.process(4400, self.sshd, ME.pw_uid, f"sshd: {ME.pw_name}@pts/0"), ADMIN_IP)
        # el bot entró como una cuenta sin administración (uid que no es del admin ni de root)
        self.ssh_conn(self.process(self.backup, self.sshd, 34, "sshd: backup@notty"), BOT_IP)

    def test_only_admin_sessions_are_operator_sessions(self):
        from arx.modules import admins
        with mock.patch("pwd.getpwuid", lambda uid: ME if uid == ME.pw_uid else
                        pwd.struct_passwd(("backup", "x", 34, 34, "", "/var/backups", "/bin/bash"))), \
                mock.patch.object(admins, "account_is_admin",
                                  lambda name, uid=None, block=True, sig=None: name == ME.pw_name):
            self.assertEqual(response.ssh_session_peers(), {ADMIN_IP})
            for _ in range(3):
                never = response._never_block_ips()
            self.assertIn(ADMIN_IP, never)
            self.assertNotIn(BOT_IP, never)
            self.assertIsNone(response.protected_reason({"kind": "auth_bruteforce", "target": {"ip": BOT_IP}}, {}))
            self.assertNotIn(BOT_IP, response._known_origins())
            self.assertNotIn(BOT_IP, config.read_json(config.state_dir() / "ssh-peers.json", {}))

    def test_a_bastion_pays_the_verification_once_per_sweep(self):
        """Verificación O-N6: dentro de un barrido, cada sesión se verifica una vez (por pid y arranque) y la firma de
        sudoers/doas se calcula una sola vez por llamada, no una por sesión."""
        from arx.modules import admins, sweepcache
        for i in range(20):
            self.ssh_conn(self.process(5000 + i, self.sshd, ME.pw_uid, f"sshd: {ME.pw_name}@pts/{i + 1}"),
                          f"198.51.100.{i + 1}")
        verified, sigs, real_verify, real_sig = [], [], response._verified_sshd, admins.signature
        sweepcache.begin_sweep()
        self.addCleanup(sweepcache.end_sweep)
        with mock.patch("pwd.getpwuid", lambda uid: ME if uid == ME.pw_uid else
                        pwd.struct_passwd(("backup", "x", 34, 34, "", "/var/backups", "/bin/bash"))), \
                mock.patch.object(response, "_verified_sshd",
                                  lambda pid, exe: verified.append(pid) or real_verify(pid, exe)), \
                mock.patch.object(admins, "signature", lambda: sigs.append(1) or real_sig()), \
                mock.patch.object(admins, "account_is_admin",
                                  lambda name, uid=None, block=True, sig=None: sig is not None and name == ME.pw_name):
            for _ in range(5):
                peers = response.ssh_session_peers()
        self.assertEqual(len(peers), 21)                                  # las 20 del bastión y la del admin
        self.assertEqual(len(verified), len(set(verified)))               # cada sesión, una sola vez
        self.assertEqual(len(sigs), 5)                                    # una firma por llamada, no 22


class AdminSignatureIsReused(unittest.TestCase):
    def test_the_signature_given_is_not_recomputed(self):
        from arx.modules import admins
        admins.invalidate()
        self.addCleanup(admins.invalidate)
        calls = []
        with mock.patch.object(admins, "signature", lambda: calls.append(1) or ("x",)), \
                mock.patch.object(admins, "_decide", lambda name, uid: False):
            for _ in range(10):
                admins.account_is_admin("nadie", 4321, sig=("x",))
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
