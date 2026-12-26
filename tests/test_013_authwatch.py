"""0.1.3 · B51: los rechazos de una base de datos, contados en el núcleo por su respuesta (authwatch.py)."""
import os
import struct
import sys
import tempfile
import unittest
from ipaddress import ip_address
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import authlogs, authwatch, response  # noqa: E402

IP, APP = "203.0.113.9", "198.51.100.20"
WANT = {"mysql": {3306}, "redis": {6379}, "pg": {5432}}
EMPTY = "table inet arx {\n\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n\t}\n}\n"

# Lo que contesta cada servidor, según su código fuente
MYSQL_1045 = b"\xff\x15\x04#28000Access denied for user 'app'@'203.0.113.9' (using password: YES)"
REPLIES_BAD = {
    "mysql": [struct.pack("<I", len(MYSQL_1045))[:3] + bytes([seq]) + MYSQL_1045 for seq in (2, 4)],
    "redis": [b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"],                    # acl.c
    "pg": [b"E" + struct.pack(">I", 101) + b"SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user \"app\"\0"],
}
REPLIES_IN = {
    "mysql": [b"\x07\0\0\x01\0\0\0\x02\0\0\0", b"\x01\0\0\x01\x02\x17\0\0\x02\x03def"],     # OK y principio de una tabla
    "redis": [b"$5\r\nhello\r\n", b":1\r\n", b"*2\r\n$1\r\na\r\n$1\r\nb\r\n"],
    "pg": [b"R" + struct.pack(">II", 8, 0) + b"S", b"T" + struct.pack(">I", 33) + b"\0\x01id\0", b"C\0\0\0\rSELECT 1\0"],
}
NEUTRAL = {   # ni entró ni falló una contraseña
    "mysql": [b"\x5b\0\0\0\x0a11.8.3-MariaDB\0", b"\x2c\0\0\x02\xfemysql_native_password\0",
              b"\x2f\0\0\x01\xff\x28\x04#42000You have an error", b"\x16\x03\x03\0\x7a\x02\0\0\x76"],
    "redis": [b"-NOAUTH Authentication required.\r\n", b"+OK\r\n", b"+PONG\r\n", b"-ERR unknown command\r\n"],
    "pg": [b"R" + struct.pack(">II", 23, 10) + b"SCRAM-SHA-256\0\0", b"N", b"S",
           b"E" + struct.pack(">I", 80) + b"SERROR\0VERROR\0C42P01\0Mrelation"],
}


def _bits(data: bytes, off: int, n: int) -> int | None:
    if off + n > len(data) * 8:
        return None
    return (int.from_bytes(data, "big") >> (len(data) * 8 - off - n)) & ((1 << n) - 1)


def match(rule: list[str], payload: bytes, doff: int) -> bool:
    """Una regla de `@th`, evaluada como el núcleo: campo, comparación y valor (o conjunto)."""
    data, i = b"\0" * (doff * 4) + payload, 0
    while i < len(rule):
        _th, off, n = rule[i].split(",")
        got, op, i = _bits(data, int(off), int(n)), "==", i + 1
        if rule[i] in (">", "<", "!="):
            op, i = rule[i], i + 1
        if rule[i] == "{":
            end = rule.index("}", i)
            vals, i = [int(v.strip(","), 0) for v in rule[i + 1:end]], end + 1
        elif "-" in rule[i]:
            a, b = (int(v, 0) for v in rule[i].split("-"))
            vals, i = range(a, b + 1), i + 1
        else:
            vals, i = [int(rule[i], 0)], i + 1
        if got is None or not {"==": got in vals, "!=": got not in vals, ">": got > vals[0], "<": got < vals[0]}[op]:
            return False
    return True


class Reglas(unittest.TestCase):
    def test_cada_respuesta_en_su_sitio(self):
        for svc in WANT:
            for doff in (5, 8):
                failed, worked = authwatch._failed(svc, doff), authwatch._worked(svc, doff)
                for group, bad, inside in ((REPLIES_BAD, True, False), (REPLIES_IN, False, True), (NEUTRAL, False, False)):
                    for p in group[svc]:
                        with self.subTest(svc=svc, doff=doff, p=p[:24]):
                            self.assertEqual(any(match(r, p, doff) for r in failed), bad)
                            if not bad:
                                self.assertEqual(any(match(r, p, doff) for r in worked), inside)

    def test_mysql_sin_contrasena_no_cuenta(self):
        """«(using password: NO)», con cuentas y equipos de cualquier largo, vuelve sin contar; con contraseña, cuenta."""
        rules = [c[6:] for c in authwatch._nopw_cmds()]
        self.assertEqual([r[-1] for r in rules[-2:]], ["}", "}"])
        self.assertTrue(all(r[-1] == "return" for r in rules[:-2]))

        def counted(user, host, said, ip, doff):
            text = f"Access denied for user '{user}'@'{host}' (using password: {said})".encode()
            data = b"\0" * (ip + doff * 4) + struct.pack("<I", len(text) + 9)[:3] + b"\x02\xff\x15\x04#28000" + text
            for r in rules[:-2]:
                a, b = map(int, r[2].split("-"))
                off = int(r[3].split(",")[1])
                self.assertLessEqual(off // 8, 255)
                if a <= len(data) <= b and _bits(data, off, 32) in [int(v.strip(","), 0) for v in r[5:8]]:
                    return False
            return True
        for ip, host in ((20, "1.1.1.1"), (20, "198.51.100.200"), (40, "2001:db8:1111:2222:3333:4444:5555:6666")):
            for doff in (5, 8):
                for n in range(33):
                    with self.subTest(ip=ip, doff=doff, n=n):
                        self.assertFalse(counted("u" * n, host, "NO", ip, doff))
                        self.assertTrue(counted("u" * n, host, "YES", ip, doff))
        self.assertTrue(counted("a (using password: NO)", "1.1.1.1", "YES", 20, 8))   # la cuenta no lo decide

    def test_el_rechazo_de_mysql_va_a_su_cadena(self):
        text = [" ".join(c) for c in authwatch.ensure_cmds(EMPTY, {"mysql": {3306}})]
        self.assertEqual(sum("goto svc_nopw" in t for t in text), 2)
        made = text.index("nft add chain inet arx svc_nopw")
        self.assertLess(made, next(i for i, t in enumerate(text) if "goto svc_nopw" in t))
        self.assertFalse(any("svc_nopw" in " ".join(c) for c in authwatch.ensure_cmds(EMPTY, {"redis": {6379}})))
        there = EMPTY.replace("\n}\n", "\n\tchain svc_nopw {\n\t}\n}\n")
        self.assertIn(["nft", "flush", "chain", "inet", "arx", "svc_nopw"], authwatch.ensure_cmds(there, {"mysql": {3306}}))

    def test_se_monta_una_vez_y_se_quita(self):
        cmds = authwatch.ensure_cmds(EMPTY, WANT)
        text = [" ".join(c) for c in cmds]
        self.assertTrue(any(t.endswith("output jump svc_out") for t in text))
        self.assertEqual(sum("add set" in t for t in text), 8)
        self.assertFalse(any("drop" in t or "reject" in t for t in text))   # esta cadena solo cuenta
        done = EMPTY.replace("policy accept;\n", "policy accept;\n\t\tjump svc_out\n").replace(
            "\n}\n", "\n" + "".join(f"\tset {c[5]} {{\n\t}}\n" for c in cmds if c[2] == "set")
            + f'\tchain svc_out {{\n\t\ttcp sport != 1 return comment "{authwatch.marker(WANT)}"\n\t}}\n}}\n')
        self.assertEqual(authwatch.ensure_cmds(done, WANT), [])
        again = [" ".join(c) for c in authwatch.ensure_cmds(done, {"redis": {6379}})]   # cambió lo que escucha
        self.assertEqual(again[0], "nft flush chain inet arx svc_out")
        self.assertFalse(any("3306" in t or "svc_nopw" in t for t in again))
        self.assertEqual(authwatch.ensure_cmds(done, {}), [["nft", "flush", "chain", "inet", "arx", "svc_out"]])
        self.assertEqual(authwatch.ensure_cmds(EMPTY, {}), [])


class Barrido(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name + "/st", "ARX_CONFIG_DIR": tmp.name})
        env.start()
        self.addCleanup(env.stop)

    def sweep(self, now, fails=None, worked=(), learning=False):
        """fails: {sufijo: {ip: (bytes, paquetes)}}"""
        def read(name):
            if name.startswith("svc_ok"):
                return [{"key": ip_address(i).packed} for i in worked if ip_address(i).version == int(name[-1])]
            return [{"key": ip_address(i).packed, "counter": c} for i, c in (fails or {}).get(name[4:-1], {}).items()
                    if ip_address(i).version == int(name[-1])]
        return authwatch.sweep(now=now, want=WANT, read=read, ensure_fn=lambda _w: True, own=set(), learning=learning)

    def test_una_rafaga(self):
        out = self.sweep(1000, {"my": {IP: (4000, 25)}, "rd": {"2001:db8:5::7": (4000, 22)}, "pg": {APP: (900, 9)}})
        self.assertEqual({(f["target"]["service"], f["target"]["ip"], response.classify(f)["tier"]) for f in out},
                         {("mysql", IP, 1), ("redis", "2001:db8:5::7", 1)})
        self.assertEqual(self.sweep(1030, {"my": {IP: (8000, 50)}}), [])
        self.assertEqual(len(self.sweep(1700, {"my": {IP: (8000, 50)}})), 1)

    def test_recien_instalado_avisa_sin_bloquear(self):
        """Aún no se sabe quién usa la base de datos: la aplicación de una oficina con la contraseña cambiada."""
        out = self.sweep(1000, {"my": {IP: (4000, 25)}}, learning=True)
        self.assertEqual([(f["sev"], f["target"]["client"], response.classify(f)["tier"]) for f in out], [("med", "learning", 0)])
        out = self.sweep(1700, {"my": {IP: (8000, 50)}}, learning=False)   # cuando ya se sabe, y sigue
        self.assertEqual([(f["sev"], response.classify(f)["tier"]) for f in out], [("high", 1)])

    def test_recien_instalado_lo_dice_la_base(self):
        self.assertEqual([f["target"].get("client") for f in self.sweep(1000, {"my": {IP: (4000, 25)}}, learning=None)], ["learning"])

    def test_recien_instalado_si_consta_por_otro_servicio(self):
        with mock.patch.object(authlogs, "_failed_elsewhere", lambda _now: {IP}):
            out = self.sweep(1000, {"rd": {IP: (4000, 25)}}, learning=True)
        self.assertEqual([(f["sev"], response.classify(f)["tier"]) for f in out], [("high", 1)])

    def test_varios_en_un_paquete(self):
        out = self.sweep(1000, {"rd": {IP: (52 + 64 * 40, 1)}})
        self.assertGreaterEqual(out[0]["target"]["fails"], 39)

    def test_el_equipo_que_ya_trabajaba_con_ella(self):
        """La copia de cada noche, o la aplicación, con la contraseña cambiada: se dice y no se corta."""
        self.assertEqual(self.sweep(1000, worked=(APP,)), [])
        self.assertEqual(authwatch._counts("mysql", lambda _n: None), {})
        out = self.sweep(90000, {"my": {APP: (90000, 600)}})
        self.assertEqual([(f["sev"], response.classify(f)["tier"]) for f in out], [("med", 0)])

    def test_red_interna_y_monitorizacion(self):
        self.assertEqual(self.sweep(1000, {"rd": {"10.0.0.8": (90000, 900)}}), [])
        self.assertEqual(self.sweep(1000, {}), [])   # quien abre el puerto y cuelga no recibe ningún rechazo

    def test_la_aplicacion_de_dentro_que_falla_y_entra(self):
        self.sweep(1000, {"rd": {"10.0.0.8": (4000, 30)}})
        self.assertEqual(self.sweep(1030, {"rd": {"10.0.0.8": (4000, 30)}}, worked=("10.0.0.8",)), [])

    def test_trabajar_dentro_tras_los_fallos(self):
        self.sweep(1000, {"rd": {IP: (4000, 30)}})
        out = self.sweep(1030, {"rd": {IP: (4000, 30)}}, worked=(IP,))
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("crit", "credential_guessed")])
        self.assertEqual(self.sweep(1060, {"rd": {IP: (4000, 30)}}, worked=(IP,)), [])
        self.assertEqual([f["target"].get("client") for f in self.sweep(1700, {"rd": {IP: (4000, 30)}})], [None])

    def test_lo_que_ya_dijo_su_registro_no_se_repite(self):
        with mock.patch.object(authlogs, "fired", lambda *_a: {IP}):
            self.assertEqual(self.sweep(1000, {"my": {IP: (4000, 25)}}), [])


class Propuestas(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name + "/st", "ARX_CONFIG_DIR": tmp.name})
        env.start()
        self.addCleanup(env.stop)
        self.asked, self.ok = [], True

    def run_(self, argv, **_k):
        self.asked.append(argv[-1])
        ask = argv[-1].startswith("SHOW")
        return mock.Mock(returncode=0 if self.ok else 1, stdout="off\n" if ask else "")

    def test_ida_y_vuelta(self):
        self.assertEqual([p["id"] for p in authwatch.proposals(run=self.run_, want={"pg": {5432}})], ["pg-login-log"])
        self.assertIn("hecho", authwatch.apply("pg-login-log", run=self.run_))
        self.assertEqual(authwatch.applied(), ["pg-login-log"])
        self.assertEqual(authwatch.proposals(run=self.run_, want={"pg": {5432}}), [])
        self.assertIn("deshech", authwatch.revert("pg-login-log", run=self.run_))
        self.assertEqual(authwatch.applied(), [])
        self.assertIn("ALTER SYSTEM RESET log_connections", self.asked)

    def test_si_la_base_no_deja(self):
        self.ok = False
        self.assertIn("log_connections = on", authwatch.apply("pg-login-log", run=self.run_))
        self.assertEqual(authwatch.applied(), [])

    def test_sin_nada_abierto(self):
        self.assertEqual(authwatch.proposals(run=self.run_, want={}), [])
        self.assertEqual(self.asked, [])


if __name__ == "__main__":
    unittest.main()
