"""0.1.2 · campo rc3: lo que encontró la revisión de detección (revisiones/rev-deteccion.md, sondas de poc_deteccion.py).

  · A1: Samba parte cada mensaje en trozos de 4095 bytes y no escapa los corchetes; una cuenta de 4 KB con una línea
    «Auth:» dentro, un salto de línea en la cuenta (un DEBUG de auth.c) o una estación de 5 KB ya no fabrican ni tapan
    nada, ni en el fichero ni en el journal (cada línea, una entrada: solo cuenta la que sigue a la cabecera de
    auth_log.c en su proceso, y el « +>» como entrada propia también une); y lo que dice el texto solo bloquea si el
    núcleo confirma la conexión (si no, la bloquea smbwatch);
  · A2: con dpkg «a medias» para siempre, el manifest_tamper sale a los BUSY_MAX_S;
  · A3: un Arx manipulado sin llegar a Pages no sale como «candidata» en bajo (ni en .deb ni en .rpm);
  · A4: el credential_guessed web sigue saliendo con Authorization en cada intento y en forma absoluta;
  · M1-M6 y B1-B3: la exención de loginuid solo como root, la purga de lo aprendido, los ficheros de Samba, lo que lanza
    Arx, los fallos de escritura, lo ya bloqueado que sigue llegando, el journal de Samba y la caché de relsig.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from test_0112_campo3_falsos import WebAccess, login, syscall  # noqa: E402
from test_0112_campo3_paquetes import ARX, MidTransaction, OwnPackageDeb  # noqa: E402
from test_0112_lim_confianza_manifiestos import make_deb  # noqa: E402

from arx import config, relsig  # noqa: E402
from arx.modules import (aptchain, authsvc, baseline, kcover, pkgseal, recon, response, sensors,  # noqa: E402
                         vitals)

BUF = 4096
ATTACKER, VICTIM = "198.51.100.42", "203.0.113.77"


def samba_wrap(msg):
    """lib/util/debug.c, format_debug_text: cada línea empieza con dos espacios; corta en «\\n» y al llenar 4095 bytes
    (añade « +>»)."""
    out, cur = [], ""
    for ch in msg:
        if cur == "":
            cur = "  "
        if len(cur) < BUF - 1:
            cur += ch
        if ch == "\n":
            out.append(cur.rstrip("\n"))
            cur = ""
        if len(cur) >= BUF - 1:
            out.append(cur + " +>")
            cur = ""
    return out + ([cur] if cur else [])


def human(ip, port, user, ws, status="NT_STATUS_NO_SUCH_USER"):
    ts = time.strftime("%a, %d %b %Y %H:%M:%S.503410 CET")
    return (f"Auth: [SMB2,(null)] user [WORKGROUP]\\[{user}] at [{ts}] with [NTLMv2] status [{status}] "
            f"workstation [{ws}] remote host [ipv4:{ip}:{port}] mapped to [SRV]\\[{user}]. local host "
            f"[ipv4:10.0.0.2:445] \n")


def head(src="../../auth/auth_log.c:876(log_authentication_event_human_readable)"):
    return time.strftime(f"[%Y/%m/%d %H:%M:%S.503525,  2] {src}")


def forged(port, status, tail):
    """La cuenta que manda el cliente: relleno + una línea «Auth:» falsa que el troceo deja sola en el último trozo."""
    fake = (f"Auth: [SMB2,(null)] user [x]\\[admin] at [t] with [NTLMv2] status [{status}] workstation [w] "
            f"remote host [ipv4:{VICTIM}:1] {tail}")
    for pad in range(8000):
        lines = samba_wrap(human(ATTACKER, port, "A" * pad + fake, "WS"))
        t = authsvc.smb_text(lines[-1])
        if t and t["ip"] == VICTIM:
            return [head(), *lines]
    raise AssertionError("sin alineación")


class SambaText(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp + "/s", "ARX_CONFIG_DIR": self.tmp + "/c"})
        p.start()
        self.addCleanup(p.stop)
        for obj, name, value in ((recon, "local_ips", lambda: {"127.0.0.1"}), (authsvc, "_smb_peers", lambda: set())):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.d = self.tmp + "/samba"
        os.makedirs(self.d)
        self.src = {"smb": (self.d + "/log.*",)}
        self.now = time.time()
        with open(self.d + "/log.smbd", "w") as f:
            f.write("x\n")
        authsvc.scan(now=self.now, sources=self.src, learning=False, known=set())

    def run_lines(self, name, lines):
        with open(self.d + "/" + name, "a") as f:
            f.write("\n".join(lines) + "\n")
        self.now += 30
        return [(x["kind"], x["sev"], x["target"].get("ip"), x["target"].get("user"), x["target"].get("unverified"))
                for x in authsvc.scan(now=self.now, sources=self.src, learning=False, known=set())]

    def test_s1_s2_a_4kb_account_cannot_frame_another_address(self):
        out = self.run_lines(f"log.{ATTACKER}", [x for i in range(8) for x in forged(
            40000 + i, "NT_STATUS_WRONG_PASSWORD", "mapped to [x]\\[admin")])
        self.assertNotIn(VICTIM, [o[2] for o in out])
        out = self.run_lines(f"log.{ATTACKER}", forged(40100, "NT_STATUS_OK", "became [SRV]\\[admin] [S-1-5-21-1-2-3"))
        self.assertNotIn("credential_guessed", [o[0] for o in out])

    def test_s3_a_5kb_workstation_no_longer_hides_the_real_attempts(self):
        out = self.run_lines(f"log.{ATTACKER}", [x for i in range(50) for x in [head(), *samba_wrap(
            human(ATTACKER, 41000 + i, "administrator", "W" * 5000))]])
        self.assertEqual([o[:4] for o in out], [("auth_bruteforce", "high", ATTACKER, "administrator")])

    def test_a_line_break_in_the_account_does_not_fabricate_a_line(self):
        """auth.c escribe la cuenta del cliente sin escapar (DEBUG(2)): sus líneas no vienen de la cabecera de auth_log.c,
        y lo que pongan siempre empieza por dos espacios (una cabecera falsa no llega a la columna 0)."""
        inj = []
        for i in range(10):
            msg = (f"check_ntlm_password:  Authentication for user [x\n{head()}\n"
                   f"{human(VICTIM, 1, 'admin', 'w').rstrip()}] -> [x] FAILED with error NT_STATUS_NO_SUCH_USER\n")
            inj += [head("../../source3/auth/auth.c:343(auth_check_ntlm_password)"), *samba_wrap(msg)]
        self.assertEqual(self.run_lines(f"log.{ATTACKER}", inj), [])

    def test_s4_a_client_named_like_a_rotated_file_is_still_read(self):
        out = self.run_lines("log.x.old", [x for i in range(50) for x in [head(), *samba_wrap(
            human("198.51.100.99", 42000 + i, "administrator", "WS"))]])
        self.assertEqual([o[:3] for o in out], [("auth_bruteforce", "high", "198.51.100.99")])

    def test_s6_a_quiet_client_is_not_reread_on_every_sweep(self):
        p = self.d + "/log.198.51.100.1"
        with open(p, "w") as f:
            f.write("".join(f"{head()}\n  Auth: x {i}\n" for i in range(2000)))
        old = self.now - 9 * 86400
        os.utime(p, (old, old))
        reads, orig = [], authsvc._read_from
        with mock.patch.object(authsvc, "_read_from",
                               lambda path, off, whole=False: reads.append(path) or orig(path, off, whole)):
            for k in range(4):
                authsvc.scan(now=self.now + 200 + 30 * k, sources=self.src, learning=False, known=set())
        self.assertEqual(reads.count(p), 0)

    def test_what_the_text_says_blocks_only_if_the_kernel_saw_the_connection(self):
        lines = [x for i in range(10) for x in [head(), *samba_wrap(human(ATTACKER, 43000 + i, "root", "WS"))]]
        self.assertEqual([o[4] for o in self.run_lines(f"log.{ATTACKER}", lines)], [True])
        f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": ATTACKER, "unverified": True}}
        self.assertEqual(response.policy.classify(f)["tier"], 0)   # se avisa; lo bloquea smbwatch por sus conexiones
        other = "198.51.100.43"
        with mock.patch.object(authsvc, "_smb_peers", lambda: {(other, 44005)}):
            lines = [x for i in range(10) for x in [head(), *samba_wrap(human(other, 44000 + i, "root", "WS"))]]
            self.assertEqual([o[2:] for o in self.run_lines(f"log.{other}", lines)], [(other, "root", None)])

    def test_files_that_are_not_root_s_are_not_read(self):
        """B2: solo lo que escribe la cuenta con la que corre Arx, sin escritura de otros, en un directorio igual."""
        p = self.d + "/log.203.0.113.9"
        with open(p, "w") as f:
            f.write("\n".join(x for i in range(20) for x in [head(), *samba_wrap(human("203.0.113.9", i, "a", "w"))])
                    + "\n")
        os.chmod(p, 0o666)
        self.now += 30
        self.assertEqual(authsvc.scan(now=self.now, sources=self.src, learning=False, known=set()), [])


def journal_split(lines):
    """Como llega al journal: cada línea una entrada, y el « +>» de un trozo lleno como entrada propia."""
    out = []
    for ln in lines:
        if ln.endswith(" +>"):
            out += [ln[:-3], " +>"]
        else:
            out.append(ln)
    return out


class SambaJournal(unittest.TestCase):
    def setUp(self):
        sensors.take_smb_lines()
        sensors._smb_partial.clear()
        self.addCleanup(sensors.take_smb_lines)
        self.addCleanup(sensors._smb_partial.clear)

    def feed(self, pid, entries):
        for e in entries:
            sensors._smb_journal(pid, e)

    def got(self):
        return [(g[0], g[1], g[2]) for g in (authsvc.smb_event(x) for x in sensors.take_smb_lines())]

    def test_b1_and_a1_chunks_are_joined_and_only_attempts_kept(self):
        anon = ("  Auth: [SMB2,(null)] user []\\[] at [t] with [NTLMv2] status [NT_STATUS_OK] workstation [] remote host "
                "[ipv4:198.51.100.7:1] became [NT AUTHORITY]\\[ANONYMOUS LOGON] [S-1-5-7]. local host [ipv4:10.0.0.2:445]")
        for _ in range(50):
            self.feed("10", [head(), anon])
        self.feed("11", forged(40000, "NT_STATUS_WRONG_PASSWORD", "mapped to [x]\\[admin"))
        self.feed("12", [head(), *samba_wrap(human(ATTACKER, 41000, "administrator", "W" * 5000))])
        self.assertEqual(self.got(), [("fail", ATTACKER, "administrator")])

    def test_a1_the_marker_as_its_own_entry_also_joins(self):
        """En el journal el « +>» puede llegar como entrada aparte: el primer trozo (que con una cuenta de 4 KB puede
        ser una línea «Auth:» entera) no se juzga hasta saber que no sigue."""
        prefix = "  Auth: [SMB2,(null)] user [WORKGROUP]\\["

        def account(n):
            return (f"admin] at [t] with [NTLMv2] status [NT_STATUS_OK] workstation [{'W' * n}] remote host "
                    f"[ipv4:{VICTIM}:1] became [x]\\[admin] [S-1-5-21-1]. local host [ipv4:10.0.0.2:445]")
        user = account(BUF - 1 - len(prefix) - len(account(0))) + "B" * 300
        lines = samba_wrap(human(ATTACKER, 40002, user, "WS"))
        self.assertTrue(lines[0].endswith(" +>"))
        self.assertEqual(authsvc.smb_event(lines[0][:-3])[:2], ("ok", VICTIM))   # el primer trozo, solo, parece entero
        self.feed("13", [head(), *journal_split(lines)])
        self.feed("14", [head(), *journal_split(samba_wrap(human(ATTACKER, 41001, "root", "W" * 5000)))])
        self.assertEqual(self.got(), [("fail", ATTACKER, "root")])

    def test_a1_a_full_chunk_that_does_not_go_on_is_judged_at_the_next_entry(self):
        line = "  " + human(ATTACKER, 41002, "u" * 3700, "WS").rstrip("\n")
        line = line + " " * (BUF - 1 - len(line))
        self.feed("15", [head(), line])
        with mock.patch.object(sensors.os.path, "exists", lambda p: True):   # su proceso sigue (N6: si no, se juzga)
            self.assertEqual(sensors.take_smb_lines(), [])   # aún puede seguir
        self.feed("15", ["  {\"type\": \"Authentication\"}"])
        self.assertEqual(self.got(), [("fail", ATTACKER, "u" * 64)])

    def test_a1_lines_of_other_debug_messages_never_count(self):
        """Lo que se vio en una Samba real con log level 3: un salto de línea en la cuenta sale, sangrado, en los DEBUG
        de ntlmssp_server.c y auth.c; la línea JSON sigue a la «Auth:» sin cabecera propia."""
        fake = "  " + human(VICTIM, 1, "admin", "w", status="NT_STATUS_OK").rstrip("\n")
        self.feed("16", [
            "[2026/12/19 20:00:31.429897,  3] auth/ntlmssp/ntlmssp_server.c:506(ntlmssp_server_preauth)",
            "  Got user=[zz", fake,
            "[2026/12/19 20:00:31.429971,  2] source3/auth/auth.c:353(auth_check_ntlm_password)",
            "  check_ntlm_password:  Authentication for user [zz", "  " + fake,
            "  [2026/12/18 10:00:00.000000,  2] ../../auth/auth_log.c:858(log_authentication_event_human_readable)",
            "    " + fake.strip(),
            head(), "  " + human(ATTACKER, 41003, "pepe", "W").rstrip("\n"),
            '  {"type": "Authentication", "Authentication": {"status": "NT_STATUS_NO_SUCH_USER", '
            '"remoteAddress": "ipv4:198.51.100.42:41003", "clientAccount": "pepe"}}'])
        self.assertEqual(self.got(), [("fail", ATTACKER, "pepe")])

    def test_a1_the_header_only_counts_for_its_own_process(self):
        self.feed("17", [head()])
        self.feed("18", ["  " + human(VICTIM, 1, "admin", "w").rstrip("\n")])
        self.assertEqual(self.got(), [])


class BusyForever(MidTransaction):
    def test_a2_after_busy_max_the_tamper_is_said(self):
        m = aptchain.deb_manifest(self.r._tmpdeb(self.new))
        with open(os.path.join(self.r.d, "info", "openssh-server.md5sums"), "w") as f:
            f.write("".join(f"{v}  {k}\n" for k, v in m["md5sums"].items()))
        t0 = time.time()
        with mock.patch.object(pkgseal, "_unsettled", lambda gen0, status_path: True):
            for k in range(30):
                pkgseal._mem.update(sig=None, store=None)
                pkgseal.update(record=lambda e: None, download=False, now=t0 + 60 * k)
            pkgseal._mem.update(sig=None, store=None)
            self.assertNotIn("manifest_tamper", self.r.kinds())
            pkgseal.update(record=lambda e: None, download=False, now=t0 + pkgseal.BUSY_MAX_S + 5)
        pkgseal._mem.update(sig=None, store=None)
        self.assertIn("manifest_tamper", self.r.kinds())
        self.assertTrue(pkgseal.load()["pkgs"]["openssh-server:amd64"]["bad"].get("busy"))


class OwnPackageOffline(OwnPackageDeb):
    def evil(self):
        evil = make_deb("arx", "0.1.3", "all", {**ARX, "usr/bin/arx": b"#!/bin/sh\nevil\n"})
        self.put("0.1.3", files={**ARX, "usr/bin/arx": b"#!/bin/sh\nevil\n"}, statement=False, installed=evil)

    def test_a3_a_tampered_arx_without_reaching_pages_stays_pending(self):
        self.pages = "unknown"
        self.evil()
        self.update()
        self.assertEqual(pkgseal.load()["pkgs"]["arx:all"].get("lvl"), "pending")
        self.assertNotIn("self_unsigned_build", self.r.kinds())

    def test_a3_a_version_that_had_a_statement_never_turns_unsigned(self):
        self.evil()
        s = pkgseal.read_status()["arx:all"]
        rec = {"self": {"ver": "0.1.3", "at": int(time.time()), "status": "found"}}
        self.assertEqual(pkgseal._verify_self(s, True, [0, 1 << 20], rec), (None, None))
        self.assertEqual(pkgseal._verify_self(s, True, [0, 1 << 20], {}), ("unsigned", None))


class RelsigCache(unittest.TestCase):
    """B3: a la caché solo va lo que verifica; una copia que ya no verifica se vuelve a pedir; 404 ≠ sin red."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp + "/s"})
        p.start()
        self.addCleanup(p.stop)
        st = relsig.build("0.1.4", "abc", {}, "k")
        self.raw = relsig.canonical(st)
        self.calls = []

    def urlopen(self, answers):
        import io
        import urllib.error

        def fake(req, timeout=None):
            self.calls.append(req.full_url)
            a = answers[len(self.calls) - 1]
            if isinstance(a, int):
                raise urllib.error.HTTPError(req.full_url, a, "x", {}, None)
            if isinstance(a, Exception):
                raise a
            return io.BytesIO(a)
        return mock.patch("urllib.request.urlopen", fake)

    def test_unverified_downloads_are_returned_but_not_kept(self):
        with self.urlopen([self.raw, b"bad signature"]), mock.patch.object(relsig, "load_maintainers", lambda p=None: ["k"]):
            status, pair = relsig.statement_status("0.1.4")
        self.assertEqual(status, "found")
        self.assertFalse((relsig._cache_dir() / "0.1.4.json").exists())

    def test_a_404_is_absent_and_no_network_is_unknown(self):
        """N4: un 404 solo es «absent» si el índice firmado del repositorio dice que esa versión no está publicada."""
        from arx import repoindex
        for pub, want in ((False, "absent"), (None, "unknown"), (True, "unknown")):
            self.calls.clear()
            with self.urlopen([404]), mock.patch.object(repoindex, "published", lambda v, fetch=True, p=pub: p):
                self.assertEqual(relsig.statement_status("0.1.5"), (want, None))
        self.calls.clear()
        with self.urlopen([OSError("no route")]):
            self.assertEqual(relsig.statement_status("0.1.5"), ("unknown", None))
        self.assertEqual(relsig.statement_status("0.1.5", fetch=False), ("unknown", None))


class LoginUidAsRoot(unittest.TestCase):
    def test_m1_a_web_shell_cannot_use_the_exemption(self):
        def ev(serial, exe, comm):
            return [login(serial=serial).replace(" uid=0 ", " uid=33 "),
                    syscall(exe=exe, comm=comm, serial=serial).replace(" uid=0 ", " uid=33 ")]
        got = kcover.login_records([ev(1, "/usr/bin/python3.12", "usermin"), ev(2, "/usr/sbin/sshd", "sshd"),
                                    ev(3, "/opt/app/uploads/cron", "cron")])
        self.assertEqual([f["target"]["exe"] for f in got],
                         ["/usr/bin/python3.12", "/usr/sbin/sshd", "/opt/app/uploads/cron"])


class WebRevision(WebAccess):
    def test_a4_authorization_on_every_try(self):
        self.add(*[self.line(ip="198.51.100.7", user="admin", path="/intranet/", status=401) for _ in range(8)],
                 self.line(ip="198.51.100.7", user="admin", path="/intranet/panel"))
        self.assertIn("credential_guessed", [f["kind"] for f in self.scan()])

    def test_a4_absolute_form(self):
        self.users = {"oficina"}
        r = '198.51.100.8 - jefe [17/Dec/2026:04:43:52 +0100] "GET http://srv/intranet/{} HTTP/1.1" {} 1 "-" "x"'
        self.add(*[r.format("", 401) for _ in range(8)], r.format("p", 200))
        self.assertIn("credential_guessed", [f["kind"] for f in self.scan()])

    def test_m2_an_account_of_another_file_is_learned_once(self):
        self.users = {"oficina"}
        self.add(self.line(user="-", path="/intranet/", status=401))
        self.scan()
        kinds = []
        for _ in range(3):
            self.add(self.line(ip="203.0.113.5", user="ana", path="/intranet/x"))
            kinds.append([f["kind"] for f in self.scan()])
        self.assertEqual(kinds, [["service_login_new"], [], []])


class OnlyWhatArxLaunched(unittest.TestCase):
    def test_m4_the_maintenance_slice_alone_is_not_enough(self):
        cg = {10: "0::/arx.slice/arx-maintenance.slice/arx-maint-1.scope\n", 11: "0::/system.slice/arx.service\n",
              12: "0::/system.slice/arx.service\n", 20: "0::/arx.slice/arx-maintenance.slice/run-x.scope\n",
              21: "0::/user.slice/user-0.slice/session-1.scope\n"}
        st = {10: ("S", "11"), 11: ("S", "1"), 12: ("S", "21"), 20: ("S", "21"), 22: ("S", "11")}
        cg[22] = "0::/system.slice/cron.service\n"
        from arx.modules import proctable, selfprotect
        with mock.patch.object(proctable, "cgroup_text", lambda pid: cg.get(pid)), \
                mock.patch.object(proctable, "stat_fields", lambda pid: st.get(pid)), \
                mock.patch.object(selfprotect, "is_arx", lambda pid: pid in (10, 11, 22)):
            self.assertTrue(baseline._launched_by_arx(10))    # systemd-run del guardián
            self.assertFalse(baseline._launched_by_arx(11))   # el servicio mismo es un programa de este sistema
            self.assertFalse(baseline._launched_by_arx(12))   # en el cgroup del servicio, pero no lo lanzó él
            self.assertFalse(baseline._launched_by_arx(20))   # lo que root metió en el slice con su propio systemd-run


class WriteFailures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp + "/s", "ARX_RUN_DIR": self.tmp + "/run"})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(self.tmp + "/s")
        config.degrade_when_unwritable(True)
        self.addCleanup(config.degrade_when_unwritable, False)
        config._write_failures.clear()
        self.addCleanup(config._write_failures.clear)
        vitals.take_findings()

    def test_m5_any_write_failure_reaches_vitals_until_it_is_written(self):
        path = config.state_dir() / "watch.json"
        with mock.patch.object(config.os, "replace", lambda a, b: (_ for _ in ()).throw(OSError(errno.EIO, "io"))):
            config.write_json(path, {"a": 1}, soft=True)
        self.assertIn(str(path), config.write_failures())
        vitals.check_writes()
        # N5: un fallo suelto solo queda en las constantes vitales
        self.assertEqual([f for f in vitals.take_findings() if f["kind"] == "state_write_failed"], [])
        self.assertTrue(vitals.problems({"disk": vitals.disk_status()})[0])
        with mock.patch.object(config.os, "replace", lambda a, b: (_ for _ in ()).throw(OSError(errno.EIO, "io"))):
            for _ in range(vitals.WRITE_FAIL_ALERT_N):
                config.write_json(path, {"a": 1}, soft=True)
        vitals.check_writes(now=time.time() + 60)
        self.assertEqual([f for f in vitals.take_findings() if f["kind"] == "state_write_failed"], [])
        vitals.check_writes(now=time.time() + vitals.WRITE_FAIL_ALERT_S + 1)
        got = [f for f in vitals.take_findings() if f["kind"] == "state_write_failed"]
        self.assertEqual([(f["sev"], f["target"]["errno"]) for f in got], [("high", "EIO")])
        config.flush_overlays()
        self.assertEqual(config.write_failures(), {})


class StillComingThrough(unittest.TestCase):
    def test_m6_a_block_that_does_not_cover_the_path_stays_high(self):
        from arx.modules.response import blocking, decide
        now = datetime.now(timezone.utc)
        recent = [{"applied_at": (now - timedelta(minutes=2)).isoformat(), "revert": {"tool": "nft_ip", "ip": "1.2.3.4"}}]
        old = [{"applied_at": (now - timedelta(hours=2)).isoformat(), "revert": {"tool": "nft_ip", "ip": "1.2.3.4"}}]
        with mock.patch.object(blocking, "_load_blocks", lambda: recent):
            self.assertLessEqual(decide._block_age("1.2.3.4", now), decide.BLOCK_LAG_S)
        with mock.patch.object(blocking, "_load_blocks", lambda: old):
            self.assertGreater(decide._block_age("1.2.3.4", now), decide.BLOCK_LAG_S)
        with mock.patch.object(blocking, "_load_blocks", lambda: []):
            self.assertIsNone(decide._block_age("1.2.3.4", now))


if __name__ == "__main__":
    unittest.main()
