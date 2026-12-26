"""0.1.2 · cobertura-red, 06-H2: el servicio de metadatos de la nube (169.254.169.254 y sus hermanas). Quién pide
credenciales, con qué se aprende, la propuesta de IMDSv2 y que ya no se rebaja como «red interna»."""
import os
import pwd
import socket
import struct
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, imds, intrusion, netcover, response, sensors  # noqa: E402

NOW = 1_765_400_000.0


def packet(payload: bytes, dst="169.254.169.254", dport=80, sport=40000, src="10.0.0.4") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, 0x18, 65535, 0, 0)
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip + tcp + payload


def nflog(prefix: str, uid, pkt: bytes) -> bytes:
    """Un mensaje NFLOG (NFULNL_MSG_PACKET) con prefijo, uid y carga, como lo manda el kernel."""
    def attr(t, v):
        raw = struct.pack("=HH", 4 + len(v), t) + v
        return raw + b"\0" * ((-len(raw)) % 4)
    body = struct.pack("=BBH", 2, 0, 0) + attr(10, prefix.encode() + b"\0") + attr(9, pkt)
    if uid is not None:
        body += attr(11, struct.pack("!I", uid))
    return struct.pack("=IHHII", 16 + len(body), (4 << 8) | 0, 0, 0, 0) + body


class Requests(unittest.TestCase):
    def setUp(self):
        imds._events.clear()
        imds._pending_v1.clear()
        imds._state.update(v1=None, requests=0, told={})

    def test_the_request_line_and_whether_a_session_token_was_sent_never_its_value(self):
        req = imds.request_of(packet(b"GET /latest/meta-data/iam/security-credentials/web-role HTTP/1.1\r\n"
                                     b"Host: 169.254.169.254\r\nX-aws-ec2-metadata-token: AQAEAsecretvalue==\r\n\r\n"))
        self.assertEqual((req["method"], req["cat"], req["token"]), ("GET", "cred", True))
        self.assertNotIn("secretvalue", repr(req))
        self.assertEqual(imds.classify("/computeMetadata/v1/instance/service-accounts/default/token"), "cred")
        self.assertEqual(imds.classify("/metadata/identity/oauth2/token?api-version=2018-02-01"), "cred")
        self.assertEqual(imds.classify("/latest/user-data"), "secret")
        self.assertEqual(imds.classify("/latest/api/token"), "token")
        self.assertEqual(imds.classify("/latest/meta-data/instance-id"), "meta")
        self.assertIsNone(imds.request_of(packet(b"\x16\x03\x01 not http")))

    def test_nflog_messages_reach_the_right_part_and_credentials_wake_the_sweep(self):
        data = nflog(imds.PREFIX_OUT, 33, packet(b"GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\n\r\n"))
        items = netcover.packets(data)
        self.assertEqual([(p, u) for p, u, _ in items], [(imds.PREFIX_OUT, 33)])
        self.assertTrue(netcover.dispatch(items, NOW))
        self.assertFalse(netcover.dispatch(netcover.packets(nflog(imds.PREFIX_OUT, 33, packet(
            b"GET /latest/meta-data/instance-id HTTP/1.1\r\n\r\n"))), NOW))
        self.assertEqual([e["cat"] for e in imds.drain()], ["cred", "meta"])

    def test_a_tokenless_get_answered_200_means_imdsv1_and_a_proposal(self):
        imds.note(imds.PREFIX_OUT, 0, packet(b"GET /latest/meta-data/ HTTP/1.1\r\n\r\n", sport=40123), NOW)
        resp = packet(b"HTTP/1.1 200 OK\r\nServer: EC2ws\r\n\r\n", dst="10.0.0.4", src="169.254.169.254",
                      sport=80, dport=40123)
        imds.note(imds.PREFIX_RESP, None, resp, NOW + 0.01)
        (f,) = imds.posture(containers_use_it=False, now=NOW + 1)
        self.assertEqual((f["kind"], f["target"]["hop_limit"]), ("imds_v1", 1))
        self.assertIn("--http-tokens required", f["why"])
        self.assertEqual(imds.posture(True, NOW + 1)[0]["target"]["hop_limit"], 2)

    def test_a_401_or_a_token_is_not_v1(self):
        imds.note(imds.PREFIX_OUT, 0, packet(b"GET /latest/meta-data/ HTTP/1.1\r\n\r\n", sport=40124), NOW)
        imds.note(imds.PREFIX_RESP, None, packet(b"HTTP/1.1 401 Unauthorized\r\n\r\n", dst="10.0.0.4",
                                                 src="169.254.169.254", sport=80, dport=40124), NOW)
        self.assertEqual(imds.posture(False, NOW), [])


class Judge(unittest.TestCase):
    def setUp(self):
        imds._state.update(told={})

    def _users(self):
        table = {0: ("root", "/bin/bash"), 33: ("www-data", "/usr/sbin/nologin"), 1001: ("test", "/bin/bash")}

        def fake(uid):
            name, shell = table[int(uid)]
            return pwd.struct_passwd((name, "x", int(uid), int(uid), "", "/", shell))
        return mock.patch("pwd.getpwuid", side_effect=fake)

    def ev(self, uid, path, via="host", src=None):
        return {"uid": uid, "path": path, "cat": imds.classify(path), "method": "GET", "dst": "169.254.169.254",
                "via": via, "src": src, "token": False}

    def test_who_asks_is_worded_in_the_language_in_use(self):
        from arx import i18n
        from arx.modules import beacon
        img = lambda ip: "acme/api:1"
        cron, web = "system.slice/cron.service", "system.slice/php8.2-fpm.service"
        cases = [(self.ev(0, "/"), None, None), (self.ev(33, "/"), web, None), (self.ev(1001, "/"), cron, None),
                 (self.ev(1001, "/"), "user.slice/user-1001.slice", None),
                 (self.ev(None, "/", via="container", src="172.17.0.2"), None, img),
                 (self.ev(None, "/", via="container", src="172.17.0.3"), None, None)]
        want = {"en": ["account root", "service php8.2-fpm.service", "scheduled job of test", "login session of test",
                       "container image acme/api:1", "container at 172.17.0.3"],
                "es": ["la cuenta root", "servicio php8.2-fpm.service", "la tarea programada de test",
                       "la sesión de test", "la imagen de contenedor acme/api:1", "el contenedor en 172.17.0.3"]}
        self.addCleanup(i18n.set_lang, i18n.lang())
        for code, labels in want.items():
            i18n.set_lang(code)
            with self._users():
                got = [imds.principal(ev, cg, image_of=of) for ev, cg, of in cases]
            self.assertEqual([label for _who, label in got], labels)
            self.assertEqual(got[0][0], "uid:root")   # la identidad que se aprende no cambia con el idioma
            self.assertEqual(beacon.principal(("fwd", "172.17.0.3"))[1], labels[5])

    def test_who_asks_by_cgroup(self):
        with self._users():
            self.assertEqual(imds.principal(self.ev(33, "/"), "system.slice/php8.2-fpm.service")[0],
                             "unit:php8.2-fpm.service")
            self.assertEqual(imds.principal(self.ev(1001, "/"), "user.slice/user-1001.slice")[0], "session:test")
            self.assertEqual(imds.principal(self.ev(1001, "/"), "system.slice/cron.service")[0], "cron:test")
            self.assertEqual(imds.principal(self.ev(1001, "/"), None)[0], "uid:test")
            self.assertEqual(imds.principal(self.ev(None, "/", via="container", src="172.17.0.2"), None,
                                            image_of=lambda ip: "acme/api:1")[0], "image:acme/api:1")
        self.assertTrue(imds.provider_agent("unit:amazon-ssm-agent.service"))
        self.assertTrue(imds.provider_agent("unit:cloud-init.service"))
        self.assertFalse(imds.provider_agent("unit:nginx.service"))

    def test_credentials_from_a_new_principal_are_high_and_feed_the_story(self):
        cred = "/latest/meta-data/iam/security-credentials/role"
        with self._users():
            found, learn = imds.judge([self.ev(33, cred)], known=(), learning=False,
                                      cgroups={33: "system.slice/php8.2-fpm.service"}, now=NOW)
        (f,) = found
        self.assertEqual((f["kind"], f["sev"], f["item"], f["target"]["user"]),
                         ("imds_access", "high", "unit:php8.2-fpm.service|cred", "www-data"))
        self.assertEqual(attack.technique_ids("imds_access"), ["T1552.005"])
        # desde una unidad de servicio (un SDK lo hace por diseño): fuerza 2 en la historia (O4)
        self.assertEqual(intrusion.signal_of(f), ("cred", 2))
        session = {**f, "target": {**f["target"], "principal": "session:ana", "user": "ana"}}   # una persona
        with mock.patch.object(intrusion, "privilege", lambda user: "user"):
            self.assertEqual(intrusion.signal_of(session), ("cred", 3))
        self.assertEqual(intrusion.actor_of(f)[0], "www-data")
        self.assertEqual(response.classify(f)["tier"], 0)
        # con un webshell en la misma historia: dos clases, una grave → intrusión
        web = {"cls": "exec", "sev": 3, "kind": "webshell_file"}
        self.assertTrue(intrusion.confirmed([web, {"cls": "cred", "sev": 2, "kind": "imds_access"}], "service"))
        self.assertFalse(intrusion.confirmed([{"cls": "cred", "sev": 3, "kind": "imds_access"}], "service"))
        # un plugin que se actualiza (medio) y el SDK del servicio (débil): no es una intrusión (O4)
        plugin = {"cls": "exec", "sev": 2, "kind": "web_script_modified"}
        self.assertFalse(intrusion.confirmed([plugin, {"cls": "cred", "sev": 2, "kind": "imds_access"}], "service"))

    def test_instance_data_is_medium_admins_are_medium_and_once_a_day(self):
        with self._users():
            found, _ = imds.judge([self.ev(1001, "/latest/meta-data/placement/region")], (), False, now=NOW)
            self.assertEqual(found[0]["sev"], "med")
            imds._state.update(told={})
            found, _ = imds.judge([self.ev(1001, "/latest/meta-data/iam/security-credentials/")], (), False,
                                  admins={"test"}, now=NOW)
            self.assertEqual(found[0]["sev"], "med")
            again, _ = imds.judge([self.ev(1001, "/latest/meta-data/iam/security-credentials/")], (), False,
                                  admins={"test"}, now=NOW + 60)
            self.assertEqual(again, [])

    def test_learning_known_agents_and_fresh_images_are_quiet(self):
        cred = "/latest/meta-data/iam/security-credentials/role"
        with self._users():
            found, learn = imds.judge([self.ev(0, cred)], (), True, cgroups={0: "system.slice/backup.service"},
                                      now=NOW)
            self.assertEqual((found, learn), ([], ["unit:backup.service|cred"]))
            found, _ = imds.judge([self.ev(0, cred)], {"unit:backup.service|cred"}, False,
                                  cgroups={0: "system.slice/backup.service"}, now=NOW)
            self.assertEqual(found, [])
            # lo aprendido para los datos de la instancia no autoriza pedir credenciales (S9)
            imds._state.update(told={})
            found, _ = imds.judge([self.ev(0, cred)], {"unit:backup.service|meta", "unit:backup.service"}, False,
                                  cgroups={0: "system.slice/backup.service"}, now=NOW)
            self.assertEqual(len(found), 1)
            found, _ = imds.judge([self.ev(0, cred)], (), False, cgroups={0: "system.slice/amazon-ssm-agent.service"},
                                  now=NOW)
            self.assertEqual(found, [])
            found, learn = imds.judge([self.ev(None, cred, via="container", src="172.17.0.9")], (), False,
                                      image_of=lambda ip: "acme/new:2", image_fresh=lambda who: True, now=NOW)
            self.assertEqual((found, learn), ([], ["image:acme/new:2|cred"]))
            found, _ = imds.judge([self.ev(None, cred, via="container", src="172.17.0.9")], (), False,
                                  image_of=lambda ip: "acme/new:2", image_fresh=lambda who: False, now=NOW)
            self.assertTrue(found[0]["target"]["container"])
            self.assertIsNone(intrusion.actor_of(found[0])[0])

    def test_rules(self):
        text = imds.rules_text("", 9)
        # la anotación del cgroup del flujo, en una regla aparte: sin cgroup de nivel 2 la petición se registra igual
        self.assertIn("tcp flags & psh == psh limit rate 20/second burst 40 packets update @imds_flow { meta skuid . "
                      "socket cgroupv2 level 2 . tcp sport }\n", text)
        self.assertIn('update @imds_rl { meta skuid limit rate 10/second burst 20 packets } log prefix "arximds:"', text)
        self.assertIn("update @imds_rlf4 { ip saddr limit rate", text)
        self.assertIn('log prefix "arximdf:" group 9', text)
        self.assertIn('ip saddr @imds_dst4 tcp sport 80', text)
        self.assertIn("add set inet arx imds_rl { type uid;", text)
        self.assertNotIn("cgroupv2", imds.rules_text("", 9, cgroup_key=False))
        chain = "table inet arx {\n\tchain output {\n"
        rules = ["ip daddr @imds_dst4 tcp dport 80 limit rate 20/second update @imds_flow { x }",
                 "ip6 daddr @imds_dst6 tcp dport 80 limit rate 20/second update @imds_flow { x }",
                 "ip daddr @imds_dst4 tcp dport 80 limit rate 20/second update @imds_flow3 { x }",
                 "ip6 daddr @imds_dst6 tcp dport 80 limit rate 20/second update @imds_flow3 { x }",
                 'ip daddr @imds_dst4 update @imds_rl { meta skuid limit rate 10/second } log prefix "arximds:"',
                 'ip6 daddr @imds_dst6 update @imds_rl { meta skuid limit rate 10/second } log prefix "arximds:"',
                 'ip daddr @imds_dst4 update @imds_rlf4 { ip saddr limit rate 10/second } log prefix "arximdf:"',
                 'ip6 daddr @imds_dst6 update @imds_rlf6 { ip6 saddr limit rate 10/second } log prefix "arximdf:"',
                 "ip saddr @imds_dst4 x", "ip6 saddr @imds_dst6 x"]
        present = "set imds_flow {\nset imds_flow3 {\nset imds_rl {\nset imds_rlf4 {\nset imds_rlf6 {\nset imds_dst4 {\n" \
                  "set imds_dst6 {\n" + chain + "".join(f"\t\t{r} # handle {i}\n" for i, r in enumerate(rules, 10))
        self.assertEqual(imds.rules_text(present, 9), "")
        # la versión anterior de esta ronda (cgroup y log en la misma regla): se rehace
        merged = present.replace("limit rate 20/second update @imds_flow { x }",
                                 'update @imds_rl { y } update @imds_flow { x } log prefix')
        self.assertIn("delete rule inet arx output handle 10", imds.rules_text(merged, 9))

    def test_rules_of_before_are_removed_by_their_handle(self):
        old = ("table inet arx {\n\tset imds_seen { # handle 30\n\t}\n\tchain output { # handle 2\n"
               "\t\tip daddr @imds_dst4 tcp dport 80 tcp flags & psh == psh limit rate 20/second burst 40 packets "
               "update @imds_seen { meta skuid . socket cgroupv2 level 2 } log prefix \"arximds:\" group 9 # handle 41\n"
               "\t}\n\tchain forward { # handle 3\n\t\tip daddr @imds_dst4 tcp dport 80 tcp flags & psh == psh "
               "limit rate 20/second burst 40 packets log prefix \"arximdf:\" group 9 # handle 42\n\t}\n}\n"
               "set imds_dst4 {\nset imds_dst6 {\n")
        text = imds.rules_text(old, 9)
        self.assertIn("delete rule inet arx output handle 41", text)
        self.assertIn("delete rule inet arx forward handle 42", text)
        self.assertIn("delete set inet arx imds_seen", text)
        self.assertIn("update @imds_rl { meta skuid", text)


class Round3(unittest.TestCase):
    def test_any_principal_of_a_system_account_is_a_weak_step(self):
        """Ronda 3 (O4): desde cron:www-data (WP-CLI con el SDK de S3) la fuerza seguía en 3 y, con un plugin que se
        actualiza, la intrusión salía confirmada."""
        f = {"kind": "imds_access", "sev": "high", "target": {"principal": "cron:www-data", "user": "www-data"}}
        with mock.patch.object(intrusion, "privilege", lambda user: "service"):
            self.assertEqual(intrusion.signal_of(f), ("cred", 2))
        with mock.patch.object(intrusion, "privilege", lambda user: "user"):
            self.assertEqual(intrusion.signal_of(f), ("cred", 3))

    def test_with_two_entries_for_the_same_flow_the_freshest_wins(self):
        def key(uid, cg, sport):
            return struct.pack("=I", uid) + struct.pack("=Q", cg) + struct.pack("!H", sport) + b"\0\0"
        paths = {11: "user.slice/user-1000.slice", 12: "system.slice/php-fpm.service"}
        real = netcover.cgroup_path
        netcover.cgroup_path = lambda cg, now=None: paths.get(cg)
        try:
            got = netcover._imds_cgroups([{"key": key(33, 12, 40001), "expires_ms": 119000},
                                          {"key": key(33, 11, 40001), "expires_ms": 3000}])
        finally:
            netcover.cgroup_path = real
        self.assertEqual(got[(33, 40001)], "system.slice/php-fpm.service")


class Attribution(unittest.TestCase):
    def test_with_several_cgroups_for_one_account_the_freshest_wins(self):
        def key(uid, cg):
            return struct.pack("=I", uid) + struct.pack("=Q", cg)   # 12 bytes, como en el núcleo
        paths = {11: "system.slice/cloud-init.service", 12: "user.slice/user-0.slice"}
        real = netcover.cgroup_path
        netcover.cgroup_path = lambda cg, now=None: paths.get(cg)
        try:
            got = netcover._imds_cgroups([{"key": key(0, 11), "expires_ms": 1200}, {"key": key(0, 12),
                                                                                    "expires_ms": 3599000}])
        finally:
            netcover.cgroup_path = real
        self.assertEqual(got, {0: "user.slice/user-0.slice"})

    def test_each_flow_is_attributed_to_its_own_socket_not_the_last_one_of_the_account(self):
        # S9: root en cloud-init y root en una sesión a la vez: cada petición, al cgroup de SU flujo
        def key(uid, cg, sport):
            return struct.pack("=I", uid) + struct.pack("=Q", cg) + struct.pack("!H", sport) + b"\0\0"
        paths = {11: "system.slice/cloud-init.service", 12: "user.slice/user-0.slice"}
        real = netcover.cgroup_path
        netcover.cgroup_path = lambda cg, now=None: paths.get(cg)
        try:
            got = netcover._imds_cgroups([{"key": key(0, 11, 40001), "expires_ms": 500000},
                                          {"key": key(0, 12, 40002), "expires_ms": 1000}])
        finally:
            netcover.cgroup_path = real
        self.assertEqual((got[(0, 40001)], got[(0, 40002)]),
                         ("system.slice/cloud-init.service", "user.slice/user-0.slice"))
        ev = {"uid": 0, "sport": 40002, "via": "host", "cat": "cred", "dst": "169.254.169.254", "method": "GET",
              "path": "/latest/meta-data/iam/security-credentials/r", "src": "10.0.0.4", "token": False}
        found, _ = imds.judge([ev], (), False, cgroups=got, now=NOW)
        self.assertEqual([f["item"] for f in found], ["session:root|cred"])


class Review(unittest.TestCase):
    def test_versioned_recursive_oracle_and_absolute_form_requests(self):
        self.assertEqual(imds.classify("/2021-07-15/meta-data/iam/security-credentials/role"), "cred")
        self.assertEqual(imds.classify("/2021-07-15/user-data"), "secret")
        self.assertEqual(imds.classify("/computeMetadata/v1/instance/?recursive=true"), "secret")
        self.assertEqual(imds.classify("/computeMetadata/v1/instance/service-accounts/?recursive=true"), "cred")
        self.assertEqual(imds.classify("/opc/v1/instance/metadata/user_data"), "secret")
        req = imds.request_of(packet(b"GET http://169.254.169.254/latest/meta-data/iam/security-credentials/r "
                                     b"HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertEqual((req["cat"], req["path"]), ("cred", "/latest/meta-data/iam/security-credentials/r"))

    def test_imdsv1_only_when_aws_answers(self):
        imds._state.update(v1=None)
        for server, want in ((b"", []), (b"Server: EC2ws\r\n", ["imds_v1"])):
            imds._state.update(v1=None)
            imds.note(imds.PREFIX_OUT, 0, packet(b"GET /latest/meta-data/ HTTP/1.1\r\n\r\n", sport=40200), NOW)
            imds.note(imds.PREFIX_RESP, None, packet(b"HTTP/1.1 200 OK\r\n" + server + b"\r\n", dst="10.0.0.4",
                                                     src="169.254.169.254", sport=80, dport=40200), NOW)
            self.assertEqual([f["kind"] for f in imds.posture(False, NOW + 1)], want)

    def test_arx_itself_and_its_proof_of_instance_are_never_reported(self):
        self.assertTrue(imds.provider_agent("unit:arx.service"))


class NotInternal(unittest.TestCase):
    def test_the_metadata_address_is_no_longer_internal_but_its_neighbours_are(self):
        self.assertFalse(sensors._private("169.254.169.254"))
        self.assertFalse(sensors._private("fd00:ec2::254"))
        self.assertTrue(sensors._private("169.254.10.1"))
        self.assertTrue(sensors._private("10.1.2.3"))


if __name__ == "__main__":
    unittest.main()
