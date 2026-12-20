"""0.1.2 · campo rc3: la segunda revisión de detección (revisiones/rev-deteccion2.md, sondas de poc_deteccion2.py).

  · N1: lo que escribe otro se corta solo en «\\n» (U+2028, U+0085, \\x1c y un «\\r» suelto se quedan en su línea), en
    todo el proyecto; y lo que se aprende o exime a una IP de smbwatch lo confirma el núcleo;
  · N2/N3/N10: el contador del 445 cuenta conexiones completas una vez, no se ciega con SYN falsificados, no bloquea a
    una oficina tras NAT, un escáner ni una red IPv6 del servidor, y mide los puertos de Samba de verdad;
  · N4: «no publicada» solo con el índice firmado del repositorio de Arx;
  · N6/N7: un trozo lleno del journal se juzga aunque su proceso no escriba más; dos smbd en el mismo fichero no se
    comen un mensaje;
  · N8/N9/N11/N12: la cabecera de una candidata rpm sellada al primer uso, textos sin huecos, la marca de tiempo de
    Samba en la propuesta y el tope de 30 min de verdad.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from email.utils import format_datetime  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_campo3_paquetes import MidTransaction  # noqa: E402
from test_0112_campo3_revision import head, human, journal_split, samba_wrap  # noqa: E402

from arx import openpgp, relsig, repoindex  # noqa: E402
from arx.modules import authsvc, pkgseal, proposals, recon, response, sensors, smbwatch  # noqa: E402
from arx.textio import textlines  # noqa: E402

ATT, VIC = "198.51.100.42", "203.0.113.77"
HOST = "203.0.113.5"
SEPARATORS = (" ", "\u0085", "\x1c")


def real(ip, port, user, ws, status="NT_STATUS_WRONG_PASSWORD"):
    ts = time.strftime("%a, %d %b %Y %H:%M:%S.503410 CET")
    return (f"  Auth: [SMB2,(null)] user [WORKGROUP]\\[{user}] at [{ts}] with [NTLMv2] status [{status}] "
            f"workstation [{ws}] remote host [ipv4:{ip}:{port}] mapped to [SRV]\\[{user}]. local host "
            f"[ipv4:10.0.0.2:445] ")


def fake(ip, status, tail, sep):
    """Lo de U1-U3: una cabecera de auth_log.c y una «Auth:» entera, metidas en la estación entre separadores."""
    return (f"{sep}{head()}{sep}  Auth: [SMB2,(null)] user [x]\\[admin] at [t] with [NTLMv2] status [{status}] "
            f"workstation [w] remote host [ipv4:{ip}:1] {tail}. local host [ipv4:10.0.0.2:445]{sep}")


class OnlyNewlinesCut(unittest.TestCase):
    def test_textlines_cuts_where_the_writer_cut(self):
        text = "a b\x1cc\rd\u0085e\x0bf\x0cg h\r\ni\n"
        self.assertEqual(textlines(text), ["a b\x1cc\rd\u0085e\x0bf\x0cg h", "i"])
        self.assertEqual(textlines(text.encode()), [ln.encode() for ln in textlines(text)])
        self.assertEqual(textlines("x\n\ny"), "x\n\ny".splitlines())
        self.assertEqual(textlines("x\ny\n", keepends=True), ["x\n", "y\n"])
        # un cgroup con «\r» en su nombre (el núcleo solo prohíbe «\n») no inventa una línea «0::/system.slice/…»
        self.assertEqual(textlines("0::/user.slice/a\r0::/system.slice/webmin.service\n"),
                         ["0::/user.slice/a\r0::/system.slice/webmin.service"])

    def test_nothing_in_arx_cuts_third_party_text_any_other_way(self):
        """Ni str.splitlines(), ni Path.read_text(), ni un open() de lectura en modo texto sin newline="\\n" (los dos
        convierten cada «\\r» suelto en «\\n» al leer) en el código de Arx."""
        bad = []
        for path in glob.glob(os.path.join(ROOT, "src", "arx", "**", "*.py"), recursive=True):
            if path.endswith(os.path.join("arx", "textio.py")):
                continue
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                if isinstance(fn, ast.Attribute) and fn.attr in ("splitlines", "read_text"):
                    bad.append(f"{path}:{node.lineno} {fn.attr}")
                opener = (isinstance(fn, ast.Name) and fn.id == "open") or \
                    (isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and
                     ((fn.value.id == "os" and fn.attr == "fdopen") or (fn.value.id == "io" and fn.attr == "open")))
                if not opener:
                    continue
                mode = node.args[1] if len(node.args) >= 2 else next(
                    (k.value for k in node.keywords if k.arg == "mode"), None)
                if any(k.arg in ("newline", None) for k in node.keywords):
                    continue
                if mode is None or (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                                    and "b" not in mode.value and not any(c in mode.value for c in "wax+")):
                    bad.append(f"{path}:{node.lineno} open")
        self.assertEqual(bad, [])


class _SambaDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp + "/s", "ARX_CONFIG_DIR": self.tmp + "/c"})
        p.start()
        self.addCleanup(p.stop)
        self.peers = {(ATT, 40000 + i) for i in range(200)}   # las conexiones del atacante son de verdad
        for obj, name, value in ((recon, "local_ips", lambda: {"127.0.0.1"}),
                                 (authsvc, "_smb_peers", lambda: self.peers),
                                 (authsvc, "tcp_peer_seen", lambda ip, port: False)):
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

    def run_lines(self, lines, name=f"log.{ATT}", raw=None):
        with open(self.d + "/" + name, "ab") as f:
            f.write(raw if raw is not None else "".join(x + "\n" for x in lines).encode("utf-8"))
        self.now += 30
        return [(x["kind"], x["sev"], x["target"].get("ip"), x["target"].get("user"),
                 bool(x["target"].get("unverified")))
                for x in authsvc.scan(now=self.now, sources=self.src, learning=False, known=set())]


class UnicodeSeparators(_SambaDir):
    def test_u1_u2_a_header_inside_the_workstation_frames_nobody(self):
        for sep in SEPARATORS:
            ws = fake(VIC, "NT_STATUS_WRONG_PASSWORD", "mapped to [x]\\[admin]", sep)
            out = self.run_lines([x for i in range(8) for x in (head(), real(ATT, 40000 + i, "jefe", ws))])
            self.assertNotIn(VIC, [o[2] for o in out], repr(sep))
            ws = fake(VIC, "NT_STATUS_OK", "became [SRV]\\[admin] [S-1-5-21-1-2-3-1000]", sep)
            out = self.run_lines([head(), real(ATT, 40010, "jefe", ws)])
            self.assertNotIn("credential_guessed", [o[0] for o in out], repr(sep))

    def test_u3_a_forged_success_for_its_own_address_exempts_nothing(self):
        ws = fake(ATT, "NT_STATUS_OK", "became [SRV]\\[admin] [S-1-5-21-1-2-3-1000]", " ")
        self.run_lines([head(), real(ATT, 40020, "jefe", ws)])
        self.assertEqual(authsvc.accepted_smb(self.now + 1), set())

    def test_u4_real_failures_with_a_separator_in_the_workstation_still_count(self):
        for k, sep in enumerate(SEPARATORS):
            port0 = 40030 + 60 * k
            out = self.run_lines([x for i in range(60) for x in (head(), real(ATT, port0 + i, "administrator",
                                                                              f"PC{sep}X"))],
                                 name=f"log.{ATT}-{k}")
            self.assertIn(("auth_bruteforce", "high", ATT, "administrator", False), out, repr(sep))
            config_win = authsvc._window_path()
            os.unlink(config_win)


class ConfirmedByTheKernel(_SambaDir):
    """N1: un acceso de Samba exime a la IP de smbwatch y enseña su sitio solo si el núcleo vio esa conexión."""

    def ok(self, ip, port, user="ana"):
        return [head(), real(ip, port, user, "PC", status="NT_STATUS_OK").replace(
            f"mapped to [SRV]\\[{user}]", f"became [SRV]\\[{user}] [S-1-5-21-1-2-3-1000]")]

    def test_a_login_the_kernel_did_not_see_teaches_nothing(self):
        out = self.run_lines(self.ok("198.51.100.60", 50000))
        self.assertEqual([(o[0], o[4]) for o in out], [("service_login_new", True)])
        self.assertEqual(authsvc.accepted_smb(self.now + 1), set())
        self.assertEqual([(o[0], o[4]) for o in self.run_lines(self.ok("198.51.100.60", 50001))],
                         [("service_login_new", True)])   # no se aprendió: se vuelve a avisar

    def test_a_login_the_kernel_saw_exempts_and_is_learned(self):
        self.peers.add(("198.51.100.61", 50002))
        self.assertEqual([o[0] for o in self.run_lines(self.ok("198.51.100.61", 50002))], ["service_login_new"])
        self.assertEqual(authsvc.accepted_smb(self.now + 1), {"198.51.100.61"})
        self.peers.add(("198.51.100.61", 50003))
        self.assertEqual(self.run_lines(self.ok("198.51.100.61", 50003)), [])

    def test_a_joined_success_counts_for_nothing(self):
        """N7: un acceso unido de trozos (un campo de 4 KB) no exime ni enseña: solo lo provoca el cliente."""
        self.peers.add(("198.51.100.62", 50004))
        lines = [head(), *samba_wrap(human("198.51.100.62", 50004, "ana", "W" * 5000, status="NT_STATUS_OK").replace(
            "mapped to [SRV]\\[ana]", "became [SRV]\\[ana] [S-1-5-21-1]"))]
        self.assertEqual(self.run_lines(lines), [])
        self.assertEqual(authsvc.accepted_smb(self.now + 1), set())


class TwoSmbdOneFile(_SambaDir):
    def test_n7_a_header_glued_after_a_chunk_is_read_and_the_chunk_joins_later(self):
        """Dos smbd del mismo cliente en el mismo log.%m: entre el trozo de 4095 bytes de uno y su « +>» cabe la
        escritura (cabecera y primera línea, de una vez) del otro. Ninguno de los dos se pierde."""
        a = samba_wrap(human(ATT, 40100, "administrator", "W" * 5000))   # trozo + « +>», resto
        self.assertTrue(a[0].endswith(" +>"))
        b = real(ATT, 40101, "root", "PC")
        raw = (head() + "\n" + a[0][:-3] + head() + "\n" + b + "\n +>\n" + "\n".join(a[1:]) + "\n").encode()
        lines = authsvc.smb_split(raw)
        msgs = [authsvc.smb_event(m) for m in authsvc.smb_messages(lines)]
        self.assertEqual(sorted((m[0], m[1], m[2], m[3]) for m in msgs),
                         [("fail", ATT, "administrator", "40100"), ("fail", ATT, "root", "40101")])

    def test_n7_a_line_of_a_message_that_is_not_its_header_is_never_a_start(self):
        lines = ["[2026/12/19 20:00:31.429971,  2] source3/auth/auth.c:353(auth_check_ntlm_password)",
                 "  check_ntlm_password:  Authentication for user [zz", real(VIC, 1, "admin", "w")]
        self.assertEqual(authsvc.smb_messages(lines), [])


class JournalFullChunk(unittest.TestCase):
    def setUp(self):
        sensors.take_smb_lines()
        sensors._smb_partial.clear()
        self.addCleanup(sensors.take_smb_lines)
        self.addCleanup(sensors._smb_partial.clear)

    def test_j1_a_4092_byte_attempt_counts_when_its_process_goes_or_after_a_moment(self):
        base = len(real(ATT, 40000, "administrator", "").encode())
        for pid in range(5):
            sensors._smb_journal(str(1000 + pid), head())
            sensors._smb_journal(str(1000 + pid), real(ATT, 40000 + pid, "administrator", "W" * (4092 - base)))
        with mock.patch.object(sensors.os.path, "exists", lambda p: True), \
                mock.patch.object(sensors.sys, "platform", "linux"):
            self.assertEqual(sensors.take_smb_lines(), [])                 # aún puede seguir
            later = time.monotonic() + sensors.SMB_MAYBE_S + 1
            with mock.patch.object(sensors.time, "monotonic", lambda: later):
                self.assertEqual(len(sensors.take_smb_lines()), 5)
        for pid in range(3):
            sensors._smb_journal(str(2000 + pid), head())
            sensors._smb_journal(str(2000 + pid), real(ATT, 41000 + pid, "administrator", "W" * (4092 - base)))
        with mock.patch.object(sensors.os.path, "exists", lambda p: False), \
                mock.patch.object(sensors.sys, "platform", "linux"):
            self.assertEqual(len(sensors.take_smb_lines()), 3)            # su proceso ya salió
        self.assertEqual(sensors._smb_partial, {})

    def test_a_chunk_that_goes_on_is_still_joined(self):
        lines = journal_split(samba_wrap(human(ATT, 40200, "root", "W" * 5000)))
        sensors._smb_journal("3000", head())
        for e in lines:
            sensors._smb_journal("3000", e)
        got = [authsvc.smb_event(x)[:3] for x in sensors.take_smb_lines()]
        self.assertEqual(got, [("fail", ATT, "root")])

    def test_separators_inside_a_journal_message_stay_inside(self):
        sensors._smb_journal("3001", head())
        sensors._smb_journal("3001", real(ATT, 40300, "root", fake(VIC, "NT_STATUS_OK", "became [S]\\[a] [S-1]",
                                                                     " ")))
        self.assertEqual([authsvc.smb_event(x) for x in sensors.take_smb_lines()], [])


def _flow(src=ATT, sport=40000, state="TIME_WAIT", dport=445, dst=HOST, assured=True):
    return {"proto": "tcp", "src": src, "dst": dst, "sport": sport, "dport": dport, "state": state,
            "assured": assured}


class CounterNotBlindNotTrigger(unittest.TestCase):
    def setUp(self):
        self.reset()
        self.addCleanup(self.reset)
        for obj, name, value in ((smbwatch, "served", lambda: True), (response, "_is_linux_root", lambda: True),
                                 (response, "_nft_available", lambda: True), (smbwatch, "ports", lambda: (139, 445))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def reset():
        smbwatch._seen.clear()
        smbwatch._obs.clear()
        smbwatch._client.clear()
        smbwatch._state.update(fill_at=-1e9, full_until=0.0, told=-1e9, ports=None, ports_at=-1e9)

    def sweep(self, flows, hot=(ATT,), now=None, local=(HOST,), metered=True, full=None):
        with mock.patch.object(smbwatch, "hot", lambda read=None: list(hot)), \
                mock.patch.object(smbwatch, "fill", lambda read=None: dict(full or {})):
            return smbwatch.sweep(now=now or time.time(), flows=flows, local=set(local), accepted=set(),
                                  logged=set(), ensure_fn=lambda: metered)

    def test_u5_n2_with_the_meter_full_the_connections_are_counted_in_conntrack(self):
        """N2: SYN falsificados no llenan nada (solo cuenta una conexión completa); si aun así un set se llena, se
        avisa y se cuenta en conntrack: el atacante de verdad sigue contando."""
        now = time.time()
        flows = [_flow(sport=41000 + i) for i in range(25)] + \
            [_flow(src=f"198.18.{i // 250}.{i % 250}", sport=1000 + i, state="SYN_RECV", assured=False)
             for i in range(3000)]
        out = self.sweep(flows, hot=(), now=now, full={"smbc_new4": (16000, 16384)})
        self.assertEqual(sorted(f["kind"] for f in out), ["auth_bruteforce", "saturation"])
        self.assertEqual([f["target"]["ip"] for f in out if f["kind"] == "auth_bruteforce"], [ATT])

    def test_without_ct_id_the_connections_are_counted_in_conntrack(self):
        out = self.sweep([_flow(sport=42000 + i) for i in range(25)], hot=(), metered=False)
        self.assertEqual([(f["kind"], f["target"]["ip"]) for f in out], [("auth_bruteforce", ATT)])

    def test_n3_an_office_behind_nat_with_30_computers(self):
        """Treinta equipos tras una IP: sus sesiones (445) siguen abiertas; al arrancar, cada uno abre y cierra
        alguna más (139 a la vez que 445). Se mira OPEN_S antes de decidir, y con sesiones largas hace falta
        EXEMPT_FACTOR veces más."""
        now = time.time()
        sessions = [_flow(sport=50000 + i, state="ESTABLISHED") for i in range(30)]
        closed = [_flow(sport=51000 + i, dport=139) for i in range(45)]
        for k in range(8):   # 4 min de barridos cada 30 s
            out = self.sweep(sessions + closed, now=now + 30 * k)
            self.assertEqual(out, [], k)
        # todos se reconectan a la vez (un corte de red): sus sesiones de antes se cierran y abren otras
        again = [_flow(sport=54000 + i, state="ESTABLISHED") for i in range(30)]
        gone = [_flow(sport=50000 + i) for i in range(30)]
        self.assertEqual(self.sweep(again + gone + closed, now=now + 300), [])

    def test_n3_a_scanner_that_leaves_its_jobs_is_never_marked(self):
        """Un escáner que deja un trabajo por minuto en la carpeta compartida no pasa del medidor (no se marca); y
        contando en conntrack, 20 trabajos en 15 min no son 20 en FAST_WINDOW_S."""
        now = time.time()
        jobs = []
        for k in range(15):
            jobs.append(_flow(src="198.51.100.200", sport=52000 + k))
            out = self.sweep(jobs, hot=(), now=now + 60 * k, metered=False)
            self.assertEqual(out, [], k)

    def test_n3_the_servers_own_ipv6_64_is_internal(self):
        own = {HOST, "2a01:4f8:c0c:1234::5"}
        lan = [_flow(src="2a01:4f8:c0c:1234::77", sport=53000 + i, dst="2a01:4f8:c0c:1234::5") for i in range(60)]
        self.assertEqual(self.sweep(lan, hot=("2a01:4f8:c0c:1234::77",), local=own), [])
        self.assertTrue(authsvc._internal("2a01:4f8:c0c:1234::77", own))   # también para lo que dicen los registros
        self.assertFalse(authsvc._internal("2a01:4f8:dead::77", own))
        far = [_flow(src="2a01:4f8:dead::77", sport=53000 + i, dst="2a01:4f8:c0c:1234::5") for i in range(60)]
        self.assertEqual([f["target"]["ip"] for f in self.sweep(far, hot=("2a01:4f8:dead::77",), local=own)],
                         ["2a01:4f8:dead::77"])

    def test_n3_a_brute_force_with_connections_in_flight_waits_one_sweep_and_is_said(self):
        now = time.time()
        out = []
        for k in range(8):
            flows = [_flow(sport=40000 + j) for j in range(10 * (k + 1))] + \
                [_flow(sport=60000 + k, state="ESTABLISHED")]   # la del intento de ese momento, distinta cada vez
            out = self.sweep(flows, now=now + 30 * k)
            if out:
                break
        self.assertEqual([f["target"]["ip"] for f in out], [ATT])
        self.assertEqual(k, 1)   # un barrido más: las conexiones de un intento no se quedan

    def test_a_long_marked_ip_without_sessions_is_said_even_reusing_its_port(self):
        """Una IP que reutiliza su puerto de origen no suma conexiones distintas en conntrack, pero el núcleo la cuenta
        por su ct id: marcada sin pausa HOT_SUSTAINED_S, se dice."""
        now = time.time()
        out = []
        for k in range(int(smbwatch.HOT_SUSTAINED_S // 30) + 2):
            out = self.sweep([_flow(sport=40000)], now=now + 30 * k)
            if out:
                break
        self.assertEqual([f["target"]["ip"] for f in out], [ATT])
        self.assertIn("minutos", out[0]["detail"])



class SambaPorts(unittest.TestCase):
    def test_n10_the_ports_samba_listens_on_and_those_of_smb_conf(self):
        smbwatch._state.update(ports=None, ports_at=-1e9)
        self.addCleanup(smbwatch._state.update, ports=None, ports_at=-1e9)
        listening = [{"proto": "tcp", "local": "0.0.0.0:4455", "process": 'users:(("smbd",pid=77,fd=30))'},
                     {"proto": "tcp", "local": "0.0.0.0:8445", "process": 'users:(("smbd",pid=88,fd=3))'},
                     {"proto": "tcp", "local": "0.0.0.0:22", "process": 'users:(("sshd",pid=9,fd=3))'}]
        with mock.patch.object(recon, "collect_ports", lambda: listening), \
                mock.patch.object(smbwatch, "_is_smbd", lambda pid: pid == 77), \
                mock.patch.object(smbwatch, "_read", lambda path: "[global]\n   smb ports = 445 1445\n"):
            self.assertEqual(smbwatch.ports(), (139, 445, 1445, 4455))   # 8445: un proceso que solo se llama smbd

    def test_n10_the_kernel_confirms_samba_on_its_other_ports(self):
        authsvc._ct_mem.update(at=-1e9, peers=None)
        self.addCleanup(authsvc._ct_mem.update, at=-1e9, peers=None)
        flows = [{"proto": "tcp", "src": ATT, "sport": 40000, "dport": 4455, "assured": True}]
        with mock.patch("arx.modules.ctdump.flows", lambda: flows), \
                mock.patch.object(smbwatch, "ports", lambda: (139, 445, 4455)):
            self.assertTrue(authsvc._peer_seen("smb", ATT, "40000"))


class ConntrackIPv6(unittest.TestCase):
    def test_proc_conntrack_ipv6_is_written_like_everywhere_else(self):
        """/proc/net/nf_conntrack da cada IPv6 entera («2a01:04f8:dead:0000:…»): sin normalizarla no casaba con nada
        (en la VM, smbwatch no veía ninguna conexión IPv6)."""
        from arx.modules import ctdump
        line = ("ipv6     10 tcp      6 109 TIME_WAIT src=2a01:04f8:dead:0000:0000:0000:0000:0077 "
                "dst=2a01:04f8:0c0c:1234:0000:0000:0000:0005 sport=33098 dport=445 "
                "src=2a01:04f8:0c0c:1234:0000:0000:0000:0005 dst=2a01:04f8:dead:0000:0000:0000:0000:0077 sport=445 "
                "dport=33098 [ASSURED] mark=0 zone=0 use=2")
        fl = ctdump.parse_proc_line(line)
        self.assertEqual((fl["src"], fl["dst"], fl["rsrc"], fl["rdst"]),
                         ("2a01:4f8:dead::77", "2a01:4f8:c0c:1234::5", "2a01:4f8:c0c:1234::5", "2a01:4f8:dead::77"))
        four = ctdump.parse_proc_line("ipv4     2 tcp      6 100 TIME_WAIT src=198.51.100.7 dst=10.0.0.2 sport=1 "
                                      "dport=445 src=10.0.0.2 dst=198.51.100.7 sport=445 dport=1 [ASSURED] mark=0 use=1")
        self.assertEqual(four["src"], "198.51.100.7")
        closed, _ = smbwatch.observe([fl], None, {"2a01:4f8:c0c:1234::5"})
        self.assertEqual(closed, {"2a01:4f8:dead::77": {(33098, 445)}})


class ProposalHooked(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s")})
        p.start()
        self.addCleanup(p.stop)
        self.conf = os.path.join(self.tmp, "smb.conf")

    def write(self, text):
        with open(self.conf, "w") as f:
            f.write(text)

    def test_n3_it_is_listed_and_applied_through_arx_proposals(self):
        self.write("[global]\n   workgroup = W\n")
        with mock.patch.object(smbwatch, "served", lambda: True), mock.patch.object(smbwatch, "SMB_CONF", self.conf), \
                mock.patch.object(smbwatch.proposals, "__defaults__", (self.conf,)):
            self.assertIn("smb-auth-audit", [p["id"] for p in proposals.all_proposals()])
        from arx import accounts
        from arx.i18n import tr
        calls = []
        with mock.patch.object(accounts, "authorize", lambda *a, **k: "admin"), \
                mock.patch.object(smbwatch, "apply", lambda pid: calls.append(("apply", pid)) or tr("done") + ": x"), \
                mock.patch.object(smbwatch, "revert", lambda pid: calls.append(("revert", pid)) or tr("undone") + ": x"):
            self.assertEqual(proposals.run("apply", "smb-auth-audit"), 0)
            self.assertEqual(proposals.run("revert", "smb-auth-audit"), 0)
        self.assertEqual(calls, [("apply", "smb-auth-audit"), ("revert", "smb-auth-audit")])

    def test_n11_without_timestamps_samba_is_asked_for_them(self):
        """Con `debug timestamp = no`, Samba no escribe ni cabecera ni sangría: no hay con qué anclar un mensaje. La
        propuesta lo pide (aunque ya escriba la auditoría) y deshacerla deja smb.conf como estaba."""
        text = "[global]\n   log level = 1 auth_audit:3\n   debug timestamp = no\n[docs]\n   path = /srv\n"
        self.write(text)
        self.assertEqual(smbwatch.needs(text), ["stamp"])
        with mock.patch.object(smbwatch, "served", lambda: True):
            (p,) = smbwatch.proposals(self.conf)
        self.assertIn("debug timestamp = yes", p["notes"][0])
        self.assertNotIn("no puede", p["why"])
        new, olds = smbwatch.edited(text)
        self.assertIn("   debug timestamp = yes\n", new)
        self.assertNotIn("debug timestamp = no", new)
        self.assertEqual(smbwatch.needs(new), [])
        self.assertEqual(smbwatch.restored(new, olds), text)
        both = "[global]\n   timestamp logs = false\n"
        new, olds = smbwatch.edited(both)
        self.assertEqual(smbwatch.needs(new), [])
        self.assertEqual(smbwatch.restored(new, olds), both)
        self.assertEqual(smbwatch.restored(smbwatch.edited("[global]\n")[0], None), "[global]\n")   # estado de antes


class SignedIndex(unittest.TestCase):
    """N4: «no publicada» por el índice firmado del repositorio de Arx (el InRelease, con Arx-Releases)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s")})
        p.start()
        self.addCleanup(p.stop)
        self.key = _pgptest.Key(b"\x21" * 32)
        self.real_certs = repoindex.certs
        p = mock.patch.object(repoindex, "certs", lambda: openpgp.read_keyring(self.key.keyring()))
        p.start()
        self.addCleanup(p.stop)
        repoindex._mem.update(at=-1e9, releases=None)
        self.addCleanup(repoindex._mem.update, at=-1e9, releases=None)
        self.now = 1_760_000_000

    def index(self, releases="0.1.2 0.1.3", date=None, until=None, origin="Arx", key=None):
        d = format_datetime(datetime.fromtimestamp(date or self.now - 3600, timezone.utc))
        u = format_datetime(datetime.fromtimestamp(until or self.now + 86400 * 30, timezone.utc))
        text = f"Origin: {origin}\nSuite: stable\nDate: {d}\nValid-Until: {u}\nSHA256:\n x 1 main/binary-all/Packages\n"
        if releases is not None:
            text += f"Arx-Releases: {releases}\n"
        return (key or self.key).clearsign(text, created=self.now - 3600)

    def test_what_the_signed_index_says(self):
        self.assertEqual(repoindex.releases(raw=self.index(), now=self.now), {"0.1.2", "0.1.3"})
        with mock.patch.object(repoindex, "_fetch", lambda: self.index()), \
                mock.patch.object(repoindex, "_trusted_now", lambda: self.now):
            repoindex._mem.update(at=-1e9, releases=None)
            self.assertIs(repoindex.published("0.1.3"), True)
            self.assertIs(repoindex.published("0.1.4rc1"), False)
            self.assertIs(repoindex.published("0.1.3~rc9".replace("~rc9", "")), True)

    def test_what_proves_nothing(self):
        rogue = _pgptest.Key(b"\x22" * 32)
        for raw in (self.index(key=rogue), self.index(origin="Otro"), self.index(until=self.now - 1),
                    self.index(releases=None), self.index()[:-40]):
            self.assertIsNone(repoindex.releases(raw=raw, now=self.now))
        with mock.patch.object(repoindex, "_fetch", lambda: None):
            self.assertIsNone(repoindex.published("0.1.4rc1"))

    def test_an_older_index_than_one_already_seen_does_not_count(self):
        self.assertIsNotNone(repoindex.releases(raw=self.index(date=self.now - 3600), now=self.now))
        self.assertIsNone(repoindex.releases(raw=self.index(date=self.now - 86400), now=self.now))

    def test_arx_carries_the_published_key_inside(self):
        with open(os.path.join(ROOT, "packaging", "arx-archive-keyring.asc"), encoding="ascii") as f:
            self.assertEqual(repoindex.ARCHIVE_KEY.strip(), f.read().strip())

    def test_a_package_keyring_with_another_primary_adds_nothing(self):
        rogue = _pgptest.Key(b"\x23" * 32)
        kr = os.path.join(self.tmp, "kr.gpg")
        with open(kr, "wb") as f:
            f.write(rogue.keyring())
        with mock.patch.object(repoindex, "PKG_KEYRING", kr):
            fprs = {c.fpr for c in self.real_certs()}
        self.assertNotIn(rogue.fpr, fprs)
        self.assertEqual(fprs, set(openpgp.keyring_fprs(openpgp.dearmor(repoindex.ARCHIVE_KEY))))

    def test_the_statement_404_is_absent_only_with_the_index(self):
        import urllib.error

        def boom(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
        with mock.patch("urllib.request.urlopen", boom), mock.patch.object(relsig, "_cache_dir",
                                                                           lambda: __import__("pathlib").Path(self.tmp)):
            for pub, want in ((False, "absent"), (None, "unknown"), (True, "unknown")):
                with mock.patch.object(repoindex, "published", lambda v, fetch=True, p=pub: p):
                    self.assertEqual(relsig.statement_status("0.1.4rc1")[0], want)


class ThirtyMinutesForReal(MidTransaction):
    def test_n12_the_cap_counts_from_the_first_time_dpkg_was_seen_busy(self):
        from arx.modules import aptchain, pkgdb
        m = aptchain.deb_manifest(self.r._tmpdeb(self.new))
        with open(os.path.join(self.r.d, "info", "openssh-server.md5sums"), "w") as f:
            f.write("".join(f"{v}  {k}\n" for k, v in m["md5sums"].items()))
        t0 = time.time()
        clock = [t0]
        with mock.patch.object(pkgseal, "_backend", lambda: "dpkg"), \
                mock.patch.object(pkgdb, "generation", lambda: "g2"), \
                mock.patch.object(pkgseal, "_last", [1.0, "g1"]), \
                mock.patch.object(pkgseal, "_busy_since", [0.0]), mock.patch.object(pkgseal, "_busy_wall", [0.0]), \
                mock.patch.object(pkgseal, "dpkg_busy", lambda: "lock"), \
                mock.patch.object(pkgseal.time, "time", lambda: clock[0]), \
                mock.patch.object(pkgseal, "_unsettled", lambda gen0, status_path: True):
            self.assertFalse(pkgseal.due(now=100.0))                          # dpkg a medias: se ve por primera vez
            self.assertFalse(pkgseal.due(now=100.0 + pkgseal.BUSY_MAX_S - 1))
            self.assertTrue(pkgseal.due(now=100.0 + pkgseal.BUSY_MAX_S))      # 30 min: la pasada
            clock[0] = t0 + pkgseal.BUSY_MAX_S
            pkgseal._mem.update(sig=None, store=None)
            pkgseal.update(record=lambda e: None, download=False, now=clock[0])
        pkgseal._mem.update(sig=None, store=None)
        self.assertIn("manifest_tamper", self.r.kinds())                      # sale ahí, no 30 min después
        self.assertTrue(pkgseal.load()["pkgs"]["openssh-server:amd64"]["bad"].get("busy"))

    def test_n12_a_deferred_package_does_not_wait_in_due_as_well(self):
        from arx.modules import pkgdb
        st = pkgseal.load()
        k = next(iter(st["pkgs"]))
        st["pkgs"][k]["deferred_since"] = time.time() - 60
        pkgseal._save(st)
        pkgseal._mem.update(sig=None, store=None)
        with mock.patch.object(pkgseal, "_backend", lambda: "dpkg"), \
                mock.patch.object(pkgdb, "generation", lambda: "g1"), \
                mock.patch.object(pkgseal, "_last", [time.monotonic(), "g1"]), \
                mock.patch.object(pkgseal, "_busy_since", [0.0]), mock.patch.object(pkgseal, "_busy_wall", [0.0]), \
                mock.patch.object(pkgseal, "dpkg_busy", lambda: "lock"):
            self.assertFalse(pkgseal.due())
            with mock.patch.object(pkgseal.time, "time", lambda: time.monotonic() * 0 + st["pkgs"][k]["deferred_since"]
                                   + pkgseal.BUSY_MAX_S + 1):
                self.assertTrue(pkgseal.due())


class TextsSayWhatArxDoes(unittest.TestCase):
    def test_n9_no_text_names_a_gap(self):
        for mod, gone in (("modules/response/decide.py", "does not cover the way"),
                          ("modules/smbwatch.py", "cannot tell which accounts"),
                          ("modules/doctor.py", "files not checked")):
            with open(os.path.join(ROOT, "src", "arx", mod), encoding="utf-8") as f:
                self.assertNotIn(gone, f.read(), mod)


if __name__ == "__main__":
    unittest.main()
