"""0.1.3 · B51: accesos fallidos del correo, las bases de datos, la VPN y los formularios de la web, por sus registros.

Las líneas siguen el formato del código fuente de cada versión (citada en cada prueba); las direcciones son las de
documentación (RFC 5737 y 3849) y las cuentas, inventadas."""
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import authlogs, authwatch, response, sensors  # noqa: E402

IP, IP2, OFFICE, V6 = "203.0.113.9", "198.51.100.20", "192.0.2.10", "2001:db8:5::7"
DOVE_FAIL = ("imap-login: Disconnected: Connection closed (auth failed, {n} attempts in {n} secs): user=<{u}>, "
             "method=PLAIN, rip={ip}, lip=192.0.2.1, TLS, session=<kQ1x>")
DOVE_OK = "imap-login: Login: user=<{u}>, method=PLAIN, rip={ip}, lip=192.0.2.1, mpid=811, TLS, session=<kQ1y>"
PFX = "warning: unknown[{ip}]: SASL LOGIN authentication failed: UGFzc3dvcmQ6"
MARIA = ("2026-12-26 10:00:00 41 [Warning] Access denied for user '{u}'@'{ip}' (using password: YES)")
VPN = "{ip}:51820 TLS Auth Error: Auth Username/Password verification failed for peer"


class Lineas(unittest.TestCase):
    def test_dovecot(self):
        d = authlogs.dovecot_line
        # 2.3.16 y 2.3.21, client-common.c (client_get_extra_disconnect_reason)
        self.assertEqual(d(DOVE_FAIL.format(n=3, u="ana", ip=IP)), ("fail", IP, "ana", None, 3))
        self.assertEqual(d("pop3-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a@example.org>, "
                           f"method=PLAIN, rip={V6}, lip=2001:db8::1, session=<x>"), ("fail", V6, "a@example.org", None, 1))
        self.assertEqual(d(DOVE_OK.format(u="ana", ip=IP)), ("ok", IP, "ana", None, 1))
        # 2.4.1: el motivo lleva además su nombre corto, y el acceso bueno dice «Logged in»
        self.assertEqual(d("imap-login: Login aborted: Connection closed (auth failed, 2 attempts in 11 secs) "
                           f"(auth_failed): user=<ana>, method=PLAIN, rip={IP}, lip=192.0.2.1, TLS, session=<x>"),
                         ("fail", IP, "ana", None, 2))
        self.assertEqual(d(f"imap-login: Logged in: user=<ana>, method=PLAIN, rip={IP}, lip=192.0.2.1, session=<x>"),
                         ("ok", IP, "ana", None, 1))
        for quiet in ("(no auth attempts in 0 secs)", "(auth service reported temporary failure)",
                      "(tried to use disallowed plaintext auth)"):   # no se probó ninguna contraseña
            self.assertIsNone(d(f"imap-login: Disconnected {quiet}: user=<>, rip={IP}, lip=192.0.2.1, session=<x>"))
        self.assertIsNone(d("imap(ana)<811><kQ1y>: Disconnected: Logged out in=30 out=500"))

    def test_postfix(self):
        p = authlogs.postfix_line   # 3.5.25, 3.8.6 y 3.10.5, smtpd_sasl_glue.c
        self.assertEqual(p(PFX.format(ip=IP)), ("fail", IP, "", None, 1))
        self.assertEqual(p(f"warning: mail.example.org[{IP}]:50112: SASL PLAIN authentication failed: "
                           "(reason unavailable), sasl_username=ana"), ("fail", IP, "ana", "50112", 1))
        self.assertEqual(p(f"4X1abc2defz: client=mail.example.org[{V6}], sasl_method=PLAIN, sasl_username=ana"),
                         ("ok", V6, "ana", None, 1))
        self.assertIsNone(p(f"warning: unknown[{IP}]: SASL LOGIN authentication failed: "
                            "Connection lost to authentication server"))
        self.assertIsNone(p(f"disconnect from unknown[{IP}] ehlo=1 auth=0/1 quit=1 commands=2/3"))

    def test_exim(self):
        e = authlogs.exim_line   # 4.97 y 4.98, smtp_in.c
        self.assertEqual(e(f"2026-12-26 10:00:00 plain_login authenticator failed for (pc) [{IP}]: "
                           "535 Incorrect authentication data (set_id=ana)"), ("fail", IP, "ana", None, 1))
        self.assertEqual(e(f"2026-12-26 10:00:00 +0100 [811] login authenticator failed for host.example.org [{IP}]:4411"
                           " I=[192.0.2.1]:25: 535 Incorrect authentication data"), ("fail", IP, "", "4411", 1))
        self.assertIsNone(e(f"2026-12-26 10:00:00 login authenticator failed for (pc) [{IP}]: 435 Unable to authenticate"
                            " at present"))

    def test_mysql(self):
        m = authlogs.mysql_line   # MariaDB 10.5.27, 10.11.8 y 11.8.3; MySQL 8.0.40 (errmsg ER_ACCESS_DENIED_ERROR)
        self.assertEqual(m(MARIA.format(u="app", ip=IP)), ("fail", IP, "app", None, 1))
        self.assertEqual(m("2026-12-26T10:00:00.123456Z 12 [Note] [MY-010926] [Server] Access denied for user "
                           f"'app'@'{IP}' (using password: YES)"), ("fail", IP, "app", None, 1))
        self.assertIsNone(m(MARIA.format(u="app", ip=IP).replace("YES", "NO")))   # mysqladmin ping, sin contraseña
        self.assertIsNone(m("2026-12-26 10:00:00 0 [Note] mariadbd: ready for connections."))
        self.assertIsNone(m(f"2026-12-26 10:00:00 9 [Warning] Access denied for user 'app'@'{IP}' to database 'shop'"))

    def test_openvpn(self):
        v = authlogs.vpn_line   # 2.5.11, 2.6.9 y 2.6.14, ssl_verify.c
        self.assertEqual(v(VPN.format(ip=IP)), ("fail", IP, "", "51820", 1))
        self.assertEqual(v("2026-12-26 10:00:00 client1/" + VPN.format(ip=IP)), ("fail", IP, "", "51820", 1))
        self.assertEqual(v(f"client1/{IP}:51820 peer-id=0 TLS Auth Error: Auth Username/Password verification failed "
                           "for peer"), ("fail", IP, "", "51820", 1))
        self.assertEqual(v(f"{V6} TLS Auth Error: Auth Username/Password verification failed for peer"),
                         ("fail", V6, "", None, 1))
        self.assertEqual(v(f"{IP}:51820 TLS: Username/Password authentication succeeded for username 'ana' [CN SET]"),
                         ("ok", IP, "ana", "51820", 1))
        self.assertIsNone(v(f"{IP}:51820 TLS Error: TLS handshake failed"))   # un paquete suelto: nadie contestó

    def test_syslog(self):
        for head in ("Dec 26 10:00:00 srv ", "2026-12-26T10:00:00.123456+01:00 srv "):
            self.assertEqual(authlogs.mail_line(head + "dovecot: " + DOVE_FAIL.format(n=1, u="ana", ip=IP))[1], IP)
            self.assertEqual(authlogs.mail_line(head + "postfix/submission/smtpd[99]: " + PFX.format(ip=IP))[1], IP)
            self.assertIsNone(authlogs.mail_line(head + "otro[99]: " + PFX.format(ip=IP)))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp.name + "/st", "ARX_CONFIG_DIR": self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        self.live = {IP, IP2, OFFICE, V6}   # las que el núcleo ve conectadas
        p = mock.patch.object(authlogs, "seen", lambda _s, ip, port=None: ip in self.live)
        p.start()
        self.addCleanup(p.stop)
        authlogs.form_reset()

    def scan(self, now, services=None, learning=False, **journal):
        spec = {k: {**v, "files": (), "syslog": ()} for k, v in authlogs.SERVICES.items()}
        return authlogs.scan(now=now, services=services or spec, journal=journal, on_journal=True, own=set(),
                             learning=learning)


class Barrido(Base):
    def test_una_rafaga_de_correo_se_dice_y_la_politica_la_bloquea(self):
        out = self.scan(1000, mail=[DOVE_FAIL.format(n=1, u=f"u{i % 4}", ip=IP) for i in range(12)])
        self.assertEqual([(f["kind"], f["target"]["ip"], f["target"]["fails"]) for f in out],
                         [("auth_bruteforce", IP, 12)])
        self.assertNotIn("unverified", out[0]["target"])
        self.assertEqual(response.classify(out[0])["tier"], 1)
        self.assertEqual(self.scan(1030, mail=[DOVE_FAIL.format(n=1, u="u1", ip=IP)]), [])   # una vez por ventana

    def test_sin_conexion_vista_solo_avisa(self):
        self.live = set()
        out = self.scan(1000, mysql=[MARIA.format(u="root", ip=IP)] * 25)
        self.assertTrue(out[0]["target"]["unverified"])
        self.assertEqual(response.classify(out[0])["tier"], 0)
        self.live = {IP}   # el núcleo la ve después: ya se puede actuar
        out = self.scan(1030, mysql=[MARIA.format(u="root", ip=IP)])
        self.assertEqual(response.classify(out[0])["tier"], 1)

    def test_vpn_y_base_de_datos(self):
        out = self.scan(1000, vpn=[VPN.format(ip=IP)] * 20, mysql=[MARIA.format(u="root", ip=IP2)] * 20)
        self.assertEqual({(f["target"]["service"], f["target"]["ip"]) for f in out}, {("vpn", IP), ("mysql", IP2)})

    def test_varios_barridos_suman_y_la_ventana_se_acaba(self):
        for i in range(3):
            self.assertEqual(self.scan(1000 + 30 * i, vpn=[VPN.format(ip=IP)] * 6), [])
        self.assertEqual(self.scan(2000, vpn=[VPN.format(ip=IP)] * 6), [])
        self.assertEqual(len(self.scan(2030, vpn=[VPN.format(ip=IP)] * 14)), 1)

    def test_despacio_contra_varias_cuentas(self):
        out = []
        for i in range(30):   # 8 cada 20 min: nunca llega al tope de la ventana corta
            out += self.scan(1000 + 1200 * i, mail=[DOVE_FAIL.format(n=1, u=f"u{(i + j) % 9}", ip=IP) for j in range(8)])
        self.assertEqual([f["target"]["ip"] for f in out], [IP])
        self.assertGreaterEqual(out[0]["target"]["fails"], authlogs.SLOW_LIMIT)

    def test_entrar_tras_la_rafaga(self):
        self.scan(1000, mail=[DOVE_FAIL.format(n=1, u="ana", ip=IP)] * 12)
        out = self.scan(1030, mail=[DOVE_OK.format(u="ana", ip=IP)])
        self.assertEqual([(f["sev"], f["kind"], f["target"]["user"]) for f in out], [("crit", "credential_guessed", "ana")])

    def test_recien_instalado(self):
        """Aún no se sabe quién entra aquí: con una cuenta se dice; contra muchas cuentas se corta igual."""
        one = [DOVE_FAIL.format(n=1, u="ana", ip=IP)] * 25
        self.assertEqual([(f["sev"], f["target"]["client"], response.classify(f)["tier"])
                          for f in self.scan(1000, learning=True, mail=one + [DOVE_FAIL.format(n=1, u="luis", ip=IP)])],
                         [("med", "learning", 0)])
        self.assertEqual(self.scan(1030, learning=True, mail=one), [])
        many = [DOVE_FAIL.format(n=1, u=f"u{i % 6}", ip=IP2) for i in range(12)]
        self.assertEqual([response.classify(f)["tier"] for f in self.scan(1060, learning=True, mail=many)], [1])
        # ya se sabe, y sigue probando: ahora sí
        self.assertEqual([(f["sev"], response.classify(f)["tier"]) for f in self.scan(1090, mail=one)], [("high", 1)])

    def test_recien_instalado_lo_dice_la_base(self):
        from arx.modules import authsvc
        with mock.patch.object(authsvc, "_base_state", lambda: (True, None)):
            out = self.scan(1000, learning=None, vpn=[VPN.format(ip=IP)] * 25)
        self.assertEqual([response.classify(f)["tier"] for f in out], [0])

    def test_volver_a_sellar_no_olvida_quien_entra(self):
        from arx.modules import authsvc, baseline
        for meta, unknown in (({}, True), ({"logins_known": True}, False)):
            with self.subTest(meta), mock.patch.object(authsvc, "_base_state", lambda: (True, set())), \
                    mock.patch.object(baseline, "load", lambda m=meta: {"meta": m}):
                self.assertIs(authsvc.logins_unknown(), unknown)

    def test_mysql_con_nombres(self):
        out = self.scan(1000, mysql=[MARIA.format(u="root", ip="host.example.org")] * 20)
        self.assertNotIn("ip", out[0]["target"])
        self.assertEqual(response.classify(out[0])["tier"], 0)

    def test_de_un_fichero_y_sin_journal(self):
        log = Path(self.tmp.name) / "mail.log"
        log.write_text("Dec 26 09:59:00 srv dovecot: antes\n")
        svc = {"mail": {**authlogs.SERVICES["mail"], "files": (), "syslog": (str(log),)}}
        self.assertEqual(authlogs.scan(now=1000, services=svc, journal={}, on_journal=False, own=set()), [])
        with log.open("a") as f:
            f.writelines("Dec 26 10:00:00 srv postfix/smtpd[9]: " + PFX.format(ip=IP) + "\n" for _ in range(20))
        self.assertEqual(authlogs.scan(now=1010, services=svc, journal={}, on_journal=True, own=set()), [])
        out = authlogs.scan(now=1020, services=svc, journal={}, on_journal=False, own=set())
        self.assertEqual([f["target"]["fails"] for f in out], [20])


class SinFalsosAvisos(Base):
    def test_monitorizacion_del_puerto(self):
        ping = f"imap-login: Disconnected (no auth attempts in 0 secs): user=<>, rip={IP}, lip=192.0.2.1, session=<x>"
        smtp = [f"connect from unknown[{IP}]", f"lost connection after CONNECT from unknown[{IP}]"]
        for i in range(120):   # cada 30 s, una hora
            self.assertEqual(self.scan(1000 + 30 * i, mail=[ping, *smtp], vpn=[f"{IP}:4000 TLS Error: TLS handshake failed"],
                                       mysql=[MARIA.format(u="mon", ip=IP).replace("YES", "NO")]), [])

    def test_cliente_de_correo_con_la_clave_de_antes(self):
        self.scan(1000, mail=[DOVE_OK.format(u="ana", ip=OFFICE)])
        for i in range(60):   # una vez por minuto y dos conexiones, desde donde siempre: nada
            self.assertEqual(self.scan(1100 + 60 * i, mail=[DOVE_FAIL.format(n=1, u="ana", ip=OFFICE)] * 2), [])
        # y desde el móvil, en otra red: se dice, no se bloquea
        out = self.scan(9000, mail=[DOVE_FAIL.format(n=1, u="ana", ip=IP2)] * 25)
        self.assertEqual([(f["sev"], response.classify(f)["tier"]) for f in out], [("med", 0)])

    def test_oficina_tras_una_direccion(self):
        self.scan(1000, mail=[DOVE_OK.format(u=f"p{i}", ip=OFFICE) for i in range(30)])
        # el lunes, cuatro personas se equivocan varias veces y acaban entrando
        out = self.scan(90000, mail=[DOVE_FAIL.format(n=1, u=f"p{i % 4}", ip=OFFICE) for i in range(16)]
                        + [DOVE_OK.format(u=f"p{i}", ip=OFFICE) for i in range(4)])
        self.assertEqual(out, [])
        # un equipo de dentro que prueba cuentas: se dice sin dejar fuera a la oficina
        out = self.scan(180000, mail=[DOVE_FAIL.format(n=1, u=f"x{i}", ip=OFFICE) for i in range(30)])
        self.assertEqual([response.classify(f)["tier"] for f in out], [0])

    def test_copia_nocturna_con_la_clave_cambiada(self):
        with mock.patch.object(authwatch, "known", lambda: {OFFICE}):
            self.assertEqual(self.scan(1000, mysql=[MARIA.format(u="backup", ip=OFFICE)] * 30), [])
            out = self.scan(1030, mysql=[MARIA.format(u="backup", ip=OFFICE)] * 40)
        self.assertEqual([(f["sev"], response.classify(f)["tier"]) for f in out], [("med", 0)])

    def test_red_interna(self):
        self.assertEqual(self.scan(1000, mysql=[MARIA.format(u="app", ip="10.0.0.7")] * 90), [])

    def test_otro_entra_bien_tras_los_fallos_de_uno(self):
        self.assertEqual(self.scan(1000, mail=[DOVE_FAIL.format(n=1, u="ana", ip=IP)] * 12
                                   + [DOVE_OK.format(u="luis", ip=IP)]), [])


class Formularios(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import webrce
        for name, val in (("block_reason", None), ("forgeable_log", False)):
            p = mock.patch.object(webrce, name, lambda *a, _v=val, **k: _v)
            p.start()
            self.addCleanup(p.stop)

    def post(self, n, path="/wp-login.php", status=200, size=4210, ip=IP, now=1000, method="POST"):
        for i in range(n):
            authlogs.form_line(f'{ip} - - [26/Dec/2026:10:00:00 +0000] "{method} {path} HTTP/1.1" {status} '
                               f'{size + i % 9} "-" "Mozilla/5.0"', now, "/var/log/nginx/access.log")

    def test_la_misma_respuesta_muchas_veces(self):
        for path, status in (("/wp-login.php", 200), ("/api/auth/login?next=1", 401), ("/users/sign_in", 422),
                             ("/login", 403), ("/api/users", 401), ("/blog/wp-login.php", 200)):
            authlogs.form_reset()
            self.post(25, path, status)
            out = authlogs.forms_sweep(1030, set())
            self.assertEqual([(f["kind"], f["target"]["fails"], response.classify(f)["tier"]) for f in out],
                             [("auth_bruteforce", 25, 1)], path)
            self.assertEqual(authlogs.forms_sweep(1060, set()), [])

    def test_la_respuesta_no_dice_si_se_entro(self):
        """Un 200 o una redirección en una página cualquiera: puede ser un programa que entra a menudo. Se dice, sin
        cortar, y se dice otra vez si consta por otro lado que desde ahí se prueban contraseñas."""
        for path, status, n in (("/login", 200, 25), ("/es/iniciar-sesion/", 302, 25), ("/login", 303, 25),
                                ("/xmlrpc.php", 200, 70)):
            authlogs.form_reset()
            self.post(n, path, status)
            out = authlogs.forms_sweep(1030, set())
            self.assertEqual([(f["sev"], f["target"]["client"], response.classify(f)["tier"]) for f in out],
                             [("med", "unsure", 0)], path)
            self.assertEqual(authlogs.forms_sweep(1060, set()), [])
            self.post(25, "/api/auth", 401, 30, now=1070)
            out = authlogs.forms_sweep(1090, set())
            self.assertEqual({f["target"]["path"] for f in out if response.classify(f)["tier"] == 1},
                             {path.rstrip("/"), "/api/auth"})

    def test_lo_que_consta_en_otro_servicio(self):
        self.post(25, "/login", 200)
        self.assertEqual([response.classify(f)["tier"] for f in authlogs.forms_sweep(1030, set())], [0])
        self.scan(1040, mail=[DOVE_FAIL.format(n=1, u=f"u{i}", ip=IP) for i in range(6)])
        self.assertEqual([response.classify(f)["tier"] for f in authlogs.forms_sweep(1060, set())], [1])
        # la oficina que además se equivoca con el correo de una cuenta sigue sin cortarse
        self.post(25, "/login", 200, ip=OFFICE)
        out = self.scan(1070, mail=[DOVE_FAIL.format(n=1, u="ana", ip=OFFICE)] * 6) + authlogs.forms_sweep(1090, set())
        self.assertEqual([response.classify(f)["tier"] for f in out], [0])

    def test_wordpress_que_deja_entrar(self):
        self.post(60, status=302, size=0)   # una prueba automática del sitio, que entra bien cada vez: se dice, sin bloquear
        self.assertEqual([(f["sev"], response.classify(f)["tier"]) for f in authlogs.forms_sweep(1030, set())], [("med", 0)])
        self.post(1, size=4000, now=1040)
        self.assertEqual(authlogs.forms_sweep(1060, set()), [])

    def test_una_ruta_que_no_es_claramente_de_acceso(self):
        self.post(60, "/api/users", 422, 90)            # un alta que no pasa la validación
        self.post(1, "/api/users", 201, 40, now=1010)   # y al final sí
        self.post(60, "/account", 403, 90, IP2)         # un permiso que falta
        self.post(60, "/api/users", 400, 90, V6)
        self.assertEqual(authlogs.forms_sweep(1030, set()), [])

    def test_la_respuesta_cambia_en_una_pagina_cualquiera(self):
        self.post(25, "/login", 200)
        authlogs.forms_sweep(1030, set())
        self.post(1, "/login", 302, 0, now=1040)
        self.assertEqual([(f["sev"], f["kind"], response.classify(f)["tier"]) for f in authlogs.forms_sweep(1060, set())],
                         [("high", "credential_guessed", 0)])

    def test_la_respuesta_cambia(self):
        self.post(25)
        authlogs.forms_sweep(1030, set())
        self.post(1, status=302, size=0, now=1040)
        out = authlogs.forms_sweep(1060, set())
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("crit", "credential_guessed")])
        self.assertIn("Cambia esa contraseña", out[0]["why"])   # qué hacer, no solo qué pasó

    def test_lo_que_no_es_probar_contrasenas(self):
        # una oficina que entra por la mañana: además del formulario piden páginas
        for i in range(30):
            self.post(1, "/login", 302, 0, OFFICE)
            self.post(4, f"/panel/{i}", 200, 9000, OFFICE, method="GET")
        self.post(300, "/api/token/refresh", 200, 300, IP2)     # una aplicación que renueva su sesión
        self.post(300, "/api/session/heartbeat", 401, 20, IP2)
        self.post(40, "/xmlrpc.php", 200, 400, IP2)             # el cliente de WordPress del móvil
        self.post(300, "/checkout", 200, 500, IP2)
        self.post(15, "/login", 200, 4000, V6)                  # alguien que no se acuerda
        self.post(25, "/login", 429, 80, "198.51.100.99")       # la web ya lo frenó
        self.assertEqual(authlogs.forms_sweep(1030, set()), [])


class Confirmadas(unittest.TestCase):
    def test_udp_contestado_y_tcp_completo(self):
        """Un acceso corto a la VPN no llega a ASSURED: basta con que se le contestara. En TCP, no."""
        from arx.modules import ctdump, recon
        old = dict(authlogs._peers)
        self.addCleanup(authlogs._peers.update, old)
        base = {"dport": 1194, "sport": 5000, "assured": False, "replied": True}
        flows = [{**base, "proto": "udp", "src": IP}, {**base, "proto": "udp", "src": IP2, "replied": False},
                 {**base, "proto": "tcp", "src": OFFICE}]
        with mock.patch.object(authlogs, "listening", lambda exes, proto="tcp": {1194}), \
                mock.patch.object(recon, "collect_connections", lambda: []), \
                mock.patch.object(ctdump, "flows", lambda **k: flows):
            authlogs._peers["at"] = None
            self.assertEqual([authlogs.seen("vpn", x) for x in (IP, IP2, OFFICE)], [True, False, False])


class Journal(unittest.TestCase):
    def setUp(self):
        authlogs.take()
        self.addCleanup(authlogs.take)

    @mock.patch.object(sensors, "sshd_exes_filter", lambda: ["/usr/sbin/sshd"])   # también donde no hay sshd instalado
    def test_reparte_por_binario(self):
        exe = "/usr/lib/postfix/sbin/smtpd"
        got = sensors._sshd_entries_from([
            {"_EXE": exe, "_COMM": "smtpd", "_UID": "107", "MESSAGE": PFX.format(ip=IP)},
            {"_EXE": exe, "_COMM": "smtpd", "_UID": "107", "MESSAGE": f"connect from unknown[{IP}]"},
            {"_EXE": "/usr/bin/logger", "_COMM": "logger", "_UID": "1000", "MESSAGE": PFX.format(ip=IP)}])
        self.assertEqual(got, [])   # ninguna es del servidor de SSH
        self.assertEqual(authlogs.take(), {"mail": [PFX.format(ip=IP)]})
        self.assertEqual(authlogs.take(), {})

    def test_tope(self):
        for _ in range(authlogs.QUEUE_MAX + 10):
            authlogs.put("/usr/sbin/openvpn", VPN.format(ip=IP))
        self.assertEqual(len(authlogs.take()["vpn"]), authlogs.QUEUE_MAX)


def _vara() -> float:
    """Lo que tarda este equipo en un trabajo fijo del mismo tipo (expresiones regulares, diccionarios y JSON)."""
    rx = re.compile(r"^(\w+)-login: .*?user=<([^>]*)>.*?rip=([0-9.]+)")
    best = float("inf")
    for _ in range(3):
        t0, d = time.process_time(), {}
        for i in range(20_000):
            m = rx.search(f"imap-login: Disconnected (auth failed, 1 attempts): user=<u{i % 300}>, rip=203.0.{i % 20}.{i % 250}")
            d.setdefault(m[3], []).append([i, m[2]])
        json.loads(json.dumps(d))
        best = min(best, time.process_time() - t0)
    return best


class Coste(Base):
    def test_cincuenta_mil_lineas(self):
        """50 000 fallos en 10 min, de 5 000 direcciones: 20 barridos. En un equipo normal, menos de 5 s en total (un
        0,8 % de un núcleo); se mide contra un trabajo fijo, para que cuente el programa y no el equipo. Y el estado,
        acotado."""
        vara = _vara()
        t0 = time.process_time()
        for k in range(20):
            self.scan(1000 + 30 * k, mail=[DOVE_FAIL.format(n=1, u=f"u{i % 300}", ip=f"203.0.{i % 20}.{i % 250}")
                                           for i in range(2500)])
        spent = time.process_time() - t0
        self.assertLess(spent, 120 * vara)   # medido: de 36 a 51 veces
        self.assertLess(os.path.getsize(authlogs._state_path()), 3_000_000)

    def test_lineas_largas(self):
        t0 = time.process_time()
        for bad in ("a" * 200_000, "imap-login: " + "(auth failed, " * 15_000, "[" * 200_000, "Access denied for user '" * 9_000):
            for parse in (authlogs.mail_line, authlogs.mysql_line, authlogs.vpn_line):
                parse(bad)
                parse(bad, False)
            authlogs.form_line(f'{IP} - - [x] "POST ' + bad, 1000)
        self.assertLess(time.process_time() - t0, 1.0)


if __name__ == "__main__":
    unittest.main()
