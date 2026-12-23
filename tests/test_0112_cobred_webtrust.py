"""0.1.2 · cobertura-red, revisión (S3, S4, S5, S7, S14, O9): de una línea del registro web no sale un bloqueo si la
puede haber escrito la cuenta del servidor web, si el núcleo no vio a esa IP, si no es un 2xx, si es una CDN o un
proxy, o si es de enlace local (los metadatos de la nube). Y las evasiones de «webshell en uso» que se cerraron."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import authsvc, response, webrce, webroots  # noqa: E402

NOW = 1_765_400_000.0
ME = os.getuid()


def line(ip, url, status=200):
    return f'{ip} - - [13/Dec/2026:10:00:00 +0000] "GET {url} HTTP/1.1" {status} 512 "-" "curl/8"'


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = self.tmp
        os.environ["ARX_CONFIG_DIR"] = self.tmp
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.environ.pop, "ARX_STATE_DIR", None)
        self.addCleanup(os.environ.pop, "ARX_CONFIG_DIR", None)
        for x in (webrce._fresh, webrce._ips, webrce._hits, webrce._events):
            x.clear()
        webrce._state.update(told={})
        webrce._traffic.update(t0=0.0, n=0)
        self.log = os.path.join(self.tmp, "access.log")
        open(self.log, "w").close()


class BlockReason(Base):
    def test_link_local_and_metadata_are_never_blocked(self):
        # ronda 3: también los metadatos de Alibaba (100.100.100.200), de AWS por IPv6 (fd00:ec2::254) y de Oracle
        # Compute Cloud@Customer (192.0.0.192), según la documentación de cada proveedor
        for ip in ("169.254.169.254", "169.254.169.253", "169.254.1.1", "fe80::1", "100.100.100.200",
                   "fd00:ec2::254", "192.0.0.192"):
            self.assertEqual(webrce.block_reason(ip, self.log, 200, saw=lambda ip: True), "internal", ip)
            self.assertTrue(response.protected_reason({"kind": "intel_ip", "target": {"ip": ip}}, {}), ip)
        self.assertIsNone(response.protected_reason({"kind": "intel_ip", "target": {"ip": "203.0.113.9"}}, {}))

    def test_each_condition(self):
        saw = lambda ip: True  # noqa: E731
        with mock.patch.object(webrce, "log_writable_by_web", lambda path: False), \
                mock.patch.object(webrce, "trusted_proxies", lambda now=None, files=None: []):
            self.assertIsNone(webrce.block_reason("203.0.113.9", self.log, 200, saw=saw))
            self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 301, saw=saw), "not 2xx")
            self.assertEqual(webrce.block_reason("104.16.248.249", self.log, 200, saw=saw), "cdn")
            self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 200, saw=lambda ip: False),
                             "not seen by the kernel")
        import ipaddress
        with mock.patch.object(webrce, "trusted_proxies", lambda now=None, files=None:
                               [ipaddress.ip_network("203.0.113.0/24")]):
            self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 200, saw=saw), "proxy")

    def test_a_log_the_web_account_can_write_asks_more_of_the_kernel_instead_of_never_blocking(self):
        """Ronda 3 (S-N2): con nginx en Debian el log es de www-data, y la fuerza bruta HTTP (que 0.1.1 bloqueaba) y el
        webshell no se bloqueaban nunca. Ahora se exigen conexiones TCP establecidas de esa IP a la web."""
        with mock.patch.object(webroots, "_web_uids", lambda now=None: {ME}), \
                mock.patch.object(webrce, "trusted_proxies", lambda now=None, files=None: []):
            for n, want in ((1, "not seen by the kernel"), (2, None)):
                with mock.patch.object(webrce, "established", lambda ip, conntrack=None, conns=None, n=n: n):
                    self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 200), want)

    def test_a_log_the_web_account_owns_or_can_write_is_not_trusted(self):
        os.chmod(self.log, 0o640)
        self.assertTrue(webrce.log_writable_by_web(self.log, uids={ME}))           # www-data:adm 0640 en Debian
        self.assertFalse(webrce.log_writable_by_web(self.log, uids={ME + 12345}))   # root:adm 0640 (Apache)
        os.chmod(self.log, 0o646)
        self.assertTrue(webrce.log_writable_by_web(self.log, uids={ME + 12345}))
        self.assertTrue(webrce.log_writable_by_web(None))

    def test_a_spoofed_syn_is_not_a_connection(self):
        """Ronda 3 (S-N6): el set de SYN se llena con un origen falso; conntrack solo pasa de SYN_RECV con el saludo."""
        ct = os.path.join(self.tmp, "nf_conntrack")
        with open(ct, "w") as f:
            f.write("ipv4 2 tcp 6 58 SYN_RECV src=203.0.113.9 dst=10.0.0.4 sport=4444 dport=443 src=10.0.0.4 "
                    "dst=203.0.113.9 sport=443 dport=4444 mark=0 use=1\n"
                    "ipv4 2 tcp 6 431999 ESTABLISHED src=198.51.100.7 dst=10.0.0.4 sport=5555 dport=443 "
                    "src=10.0.0.4 dst=198.51.100.7 sport=443 dport=5555 [ASSURED] mark=0 use=1\n"
                    "ipv4 2 tcp 6 110 TIME_WAIT src=198.51.100.7 dst=10.0.0.4 sport=5556 dport=80 src=10.0.0.4 "
                    "dst=198.51.100.7 sport=80 dport=5556 [ASSURED] mark=0 use=1\n"
                    "ipv4 2 tcp 6 431999 ESTABLISHED src=198.51.100.8 dst=10.0.0.4 sport=5557 dport=22 "
                    "src=10.0.0.4 dst=198.51.100.8 sport=22 dport=5557 [ASSURED] mark=0 use=1\n")
        self.assertEqual(webrce.established("203.0.113.9", conntrack=ct), 0)
        self.assertEqual(webrce.established("198.51.100.7", conntrack=ct), 2)
        self.assertEqual(webrce.established("198.51.100.8", conntrack=ct), 0)   # SSH, no la web
        self.assertTrue(webrce.kernel_saw("198.51.100.7", 2, conntrack=ct))
        self.assertFalse(webrce.kernel_saw("203.0.113.9", 1, conntrack=ct))
        missing = os.path.join(self.tmp, "nope")
        self.assertEqual(webrce.established("203.0.113.9", conntrack=missing, conns=[
            {"remote_ip": "203.0.113.9", "local_port": 443, "state": "SYN_RECV"},
            {"remote_ip": "203.0.113.9", "local_port": 443, "state": "ESTABLISHED"}]), 1)

    def test_a_big_share_of_the_traffic_is_said_but_no_longer_exempts(self):
        """Ronda 3 (S-N2): 60 peticiones propias en un minuto daban share 1,0 y la IP quedaba inbloqueable para siempre."""
        for i in range(100):
            ip = "10.9.9.9" if i % 10 < 7 else f"198.51.100.{i}"
            webrce.http_line(line(ip, f"/p{i}"), NOW + i * 0.1, roots=[])
        self.assertGreaterEqual(webrce._ips["10.9.9.9"]["share"], webrce.PROXY_SHARE)
        self.assertTrue(webrce.proxy_like("10.9.9.9"))
        with mock.patch.object(webrce, "trusted_proxies", lambda now=None, files=None: []):
            self.assertIsNone(webrce.block_reason("203.0.113.50", self.log, 200, saw=lambda ip: True))
        webrce.http_line(line("10.9.9.9", "/later"), NOW + 120, roots=[])   # otro minuto: la cuota vuelve a cero
        self.assertEqual(webrce._ips["10.9.9.9"]["share"], 0.0)

    def test_configured_proxies_come_from_the_web_server(self):
        conf = os.path.join(self.tmp, "real_ip.conf")
        with open(conf, "w") as f:
            f.write("set_real_ip_from 173.245.48.0/20;\nset_real_ip_from 10.0.0.5;\n"
                    "RemoteIPTrustedProxy 192.0.2.10 192.0.2.11\n")
        nets = [str(n) for n in webrce.trusted_proxies(now=1.0, files=[conf])]
        self.assertEqual(nets, ["173.245.48.0/20", "10.0.0.5/32", "192.0.2.10/32", "192.0.2.11/32"])

    def test_a_forged_401_burst_in_a_log_the_web_server_can_write_is_only_reported(self):
        logdir = os.path.join(self.tmp, "nginx")
        os.makedirs(logdir)
        log = os.path.join(logdir, "access.log")
        open(log, "w").close()
        src = {"http": (log,)}
        authsvc.scan(now=NOW, sources=src, learning=False, known=set())   # el cursor empieza al final
        with open(log, "a") as f:
            for _ in range(25):
                f.write('203.0.113.77 - admin [13/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 401 0 "-" "x"\n')
        with mock.patch.object(webroots, "_web_uids", lambda now=None: {ME}), \
                mock.patch.object(webrce, "established", lambda ip, conntrack=None, conns=None: 0):
            found = authsvc.scan(now=NOW + 5, sources=src, learning=False, known=set())
        (f,) = [f for f in found if f["kind"] == "auth_bruteforce"]
        self.assertTrue(f["target"]["unverified"])
        self.assertEqual(response.classify(f)["tier"], 0)

    def test_a_real_http_brute_force_is_blocked_again_with_nginx_defaults(self):
        logdir = os.path.join(self.tmp, "nginx2")
        os.makedirs(logdir)
        log = os.path.join(logdir, "access.log")
        open(log, "w").close()
        src = {"http": (log,)}
        authsvc.scan(now=NOW, sources=src, learning=False, known=set())
        with open(log, "a") as f:
            for _ in range(25):
                f.write('203.0.113.78 - admin [13/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 0 "-" "x"\n')
        with mock.patch.object(webroots, "_web_uids", lambda now=None: {ME}), \
                mock.patch.object(webrce, "trusted_proxies", lambda now=None, files=None: []), \
                mock.patch.object(webrce, "established", lambda ip, conntrack=None, conns=None: 6):
            found = authsvc.scan(now=NOW + 5, sources=src, learning=False, known=set())
        (f,) = [f for f in found if f["kind"] == "auth_bruteforce"]
        self.assertFalse(f["target"].get("unverified"))


class WebLogBlocks(Base):
    """Verificación final (nuevo 3): un webshell que lee /proc/net/tcp ve quién está conectado y escribe líneas 401 con
    esa IP en un registro que puede escribir: el bloqueo es de 60 min, sin reincidencia ni red, y nunca a quien entra."""

    def test_fixed_sixty_minutes_without_recidivism_or_network_aggregation(self):
        calls = []
        f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": "198.51.100.20", "service": "http",
                                                                  "web_log": True}}
        with mock.patch.object(response, "_execute_tier1",
                               lambda finding, cfg, ttl_min=None: calls.append(ttl_min) or ("blocked", {"tool": "x"})), \
                mock.patch.object(response, "_strike", lambda ip, now: (_ for _ in ()).throw(AssertionError("strike"))):
            response._net_block(f, {}, response._now(), 10080)
        self.assertEqual(calls, [response.DEFAULT_TTL_MIN])

    def test_never_against_a_known_login_origin(self):
        f = {"kind": "auth_bruteforce", "target": {"ip": "198.51.100.21", "web_log": True}}
        with mock.patch.object(response, "_known_origins", lambda: {"198.51.100.21"}), \
                mock.patch.object(response, "_never_block_ips", lambda: set()):
            self.assertIn("cuenta web", response.protected_reason(f, {}) or "")   # ARX_LANG=es
            self.assertIsNone(response.protected_reason({**f, "target": {"ip": "198.51.100.21"}}, {}))

    def test_the_findings_say_when_the_log_is_writable_by_the_web_account(self):
        logdir = os.path.join(self.tmp, "nginx3")
        os.makedirs(logdir)
        log = os.path.join(logdir, "access.log")
        open(log, "w").close()
        src = {"http": (log,)}
        authsvc.scan(now=NOW, sources=src, learning=False, known=set())
        with open(log, "a") as fh:
            for _ in range(25):
                fh.write('203.0.113.79 - admin [13/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 0 "-" "x"\n')
        with mock.patch.object(webroots, "_web_uids", lambda now=None: {ME}), \
                mock.patch.object(webrce, "trusted_proxies", lambda now=None, files=None: []), \
                mock.patch.object(webrce, "established", lambda ip, conntrack=None, conns=None: 6):
            found = authsvc.scan(now=NOW + 5, sources=src, learning=False, known=set())
        (f,) = [f for f in found if f["kind"] == "auth_bruteforce"]
        self.assertTrue(f["target"]["web_log"])


class Evasions(Base):
    def test_encoded_and_path_info_urls_point_to_the_script(self):
        self.assertEqual(webrce.script_path("/uploads/x%2ephp"), "/uploads/x.php")
        self.assertEqual(webrce.script_path("/uploads/x.php/a/b?c=1"), "/uploads/x.php")
        self.assertEqual(webrce.script_path("/sites/all/modules/m/evil.module"), "/sites/all/modules/m/evil.module")
        self.assertIsNone(webrce.script_path("/blog/a-post"))

    def test_auto_prepend_and_php_handlers_are_webshell_signatures(self):
        for name, text in ((".user.ini", b"auto_prepend_file = /var/www/html/uploads/a.jpg\n"),
                           (".htaccess", b"AddHandler application/x-httpd-php .jpg\n"),
                           (".htaccess", b"php_value auto_prepend_file /tmp/x\n")):
            path = os.path.join(self.tmp, name)
            with open(path, "wb") as f:
                f.write(text)
            self.assertTrue(webroots.SCRIPT_EXT.search(path), name)
            self.assertTrue(webroots.signature(path), text)
        path = os.path.join(self.tmp, ".htaccess")
        with open(path, "wb") as f:
            f.write(b"RewriteEngine On\nRewriteRule . /index.php [L]\n")
        self.assertFalse(webroots.signature(path))

    def test_wordfence_ninjafirewall_cpanel_and_wordpress_are_not_webshells(self):
        """Ronda 3 (O-N1): el paso «Optimize» de Wordfence escribía un .user.ini como www-data y acababa en cuarentena
        (el WAF apagado); el manejador de cPanel MultiPHP y los enlaces permanentes de WordPress también avisaban."""
        root = "/var/www/html"
        benign = (("/var/www/html/.user.ini", b"; Wordfence WAF\nauto_prepend_file = '/var/www/html/wordfence-waf.php'\n"),
                  ("/var/www/html/.htaccess", b"<IfModule mod_php7.c>\n\tphp_value auto_prepend_file "
                                              b"'/var/www/html/wordfence-waf.php'\n</IfModule>\n"),
                  ("/var/www/html/.htaccess", b"php_value auto_prepend_file '/var/www/html/.htninja'\n"),
                  ("/var/www/html/.htaccess", b"# php -- BEGIN cPanel-generated handler, do not edit\n<IfModule "
                                              b"mime_module>\n  AddHandler application/x-httpd-ea-php81 .php .php8 "
                                              b".phtml\n</IfModule>\n"),
                  ("/var/www/html/.htaccess", b"# BEGIN WordPress\nRewriteEngine On\nRewriteRule . /index.php [L]\n"),
                  ("/var/www/html/.user.ini", b"auto_prepend_file = /var/www/html/inc/bootstrap.php\n"),
                  ("/var/www/html/.htaccess", b"<FilesMatch \"\\.php$\">\nSetHandler application/x-httpd-php\n"
                                              b"</FilesMatch>\n"))
        for path, data in benign:
            self.assertFalse(webroots.has_signature(path, data, root), data)
        bad = (("/var/www/html/.user.ini", b"auto_prepend_file = /var/www/html/wp-content/uploads/2026/x.jpg\n"),
               ("/var/www/html/.user.ini", b"auto_prepend_file = /tmp/.x\n"),
               ("/var/www/html/.user.ini", b"auto_prepend_file = /home/other/evil.php\n"),
               ("/var/www/html/.htaccess", b"AddHandler application/x-httpd-php .jpg .php\n"),
               ("/var/www/html/.htaccess", b"AddType application/x-httpd-php .txt\n"),
               ("/var/www/html/.htaccess", b"<FilesMatch \"\\.png$\">\nSetHandler application/x-httpd-php\n"
                                           b"</FilesMatch>\n"),
               ("/var/www/html/.htaccess", b"SetHandler application/x-httpd-php\n"),
               ("/var/www/html/.htaccess", b"Options +ExecCGI\nAddHandler cgi-script .jpg\n"))   # S7
        for path, data in bad:
            self.assertTrue(webroots.has_signature(path, data, root), data)
        self.assertTrue(webroots.has_signature("/var/www/html/x.php", b"<?php eval(base64_decode($_POST[x]));", root))

    def test_the_waf_by_its_exact_path_and_a_relative_prepend_through_include_path(self):
        """Verificación final (nuevo 4, poc5.py)."""
        root, p = "/var/www/html", "/var/www/html/.user.ini"
        self.assertTrue(webroots.config_signature(p, b"auto_prepend_file=/tmp/wordfence-waf.php\n", root))
        self.assertTrue(webroots.config_signature(
            p, b"auto_prepend_file=/var/www/html/wp-content/uploads/2026/wordfence-waf.php\n", root))
        self.assertTrue(webroots.config_signature(
            p, b"include_path=/var/www/html/wp-content/uploads/2026\nauto_prepend_file=x.png\n", root))
        self.assertFalse(webroots.config_signature(p, b"auto_prepend_file='/var/www/html/wordfence-waf.php'\n", root))
        self.assertFalse(webroots.config_signature(p, b"auto_prepend_file=wordfence-waf.php\n", root))
        self.assertFalse(webroots.config_signature(
            p, b"auto_prepend_file=/var/www/html/wp-content/plugins/ninjafirewall/lib/firewall.php\n", root))
        self.assertFalse(webroots.config_signature(p, b"include_path=.:/var/www/html/inc\nauto_prepend_file=boot.php\n",
                                                   root))

    def test_a_rewritten_htaccess_without_danger_is_not_even_a_medium(self):
        webrce._events.clear()
        webrce._events.append({"path": "/var/www/html/.htaccess", "root": "/var/www/html", "uid": 33, "exe": None,
                               "pid": 1, "signature": False, "at": NOW, "size": 80})
        with mock.patch("arx.config.read_json", lambda *a, **k: {"/var/www/html": {"files": {
                "/var/www/html/.htaccess": [33, 1]}}}), mock.patch.object(webrce, "mark_new", lambda *a, **k: 0):
            out = webrce.sweep(False, {}, now=NOW)
        self.assertEqual([f for f in out if f["kind"] in ("web_script_modified", "webshell_file")], [])

    def test_uploads_are_only_the_cms_upload_roots_never_plugin_code(self):
        for rel in ("/wp-content/uploads/2026/12/x.php", "/sites/default/files/x.php", "/uploads/x.php"):
            self.assertTrue(webroots.UPLOAD_DIRS.search(rel), rel)
        for rel in ("/wp-content/plugins/p/vendor/intervention/image/src/Image.php", "/core/media/x.php",
                    "/wp-content/uploads/x/plugins/y.php", "/app/images/helper.php"):
            self.assertFalse(webroots.UPLOAD_DIRS.search(rel), rel)

    def test_a_script_renamed_over_a_known_one_is_seen(self):
        root = os.path.join(self.tmp, "www")
        os.makedirs(root)
        page = os.path.join(root, "index.php")
        with open(page, "w") as f:
            f.write("<?php echo 1;")
        webroots.scan([root], uids={ME})                 # siembra
        tmp = os.path.join(root, "index.txt")
        with open(tmp, "w") as f:
            f.write("<?php eval(base64_decode($_POST['x']));")
        os.rename(tmp, page)                              # otro inodo en la misma ruta
        st = os.stat(root)
        os.utime(root, (st.st_atime, st.st_mtime + 5))
        found = webroots.scan([root], uids={ME})
        self.assertEqual([(f["kind"], f["sev"], f["target"]["path"]) for f in found],
                         [("webshell_file", "crit", page)])
        state = config.read_json(webroots._state_path(), {})
        self.assertIsInstance(state[root]["files"][page], list)

    def test_without_cfg_the_out_of_bounds_list_still_counts(self):
        config.write_json(config.config_path(), {"out_of_bounds": "203.0.113.66"})
        with mock.patch.object(response, "_quarantine_webshell", lambda t: ("moved", None)), \
                mock.patch.object(response, "_execute_tier1", side_effect=AssertionError("blocked")):
            status, _r = response._contain_webshell_invoked({"ip": "203.0.113.66", "path": "/x"}, {}, None, 60)
        self.assertEqual(status, "moved")


if __name__ == "__main__":
    unittest.main()
