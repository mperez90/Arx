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
        for ip in ("169.254.169.254", "169.254.169.253", "169.254.1.1", "fe80::1"):
            self.assertEqual(webrce.block_reason(ip, self.log, 200, saw=lambda ip: True), "internal", ip)
            self.assertTrue(response.protected_reason({"kind": "intel_ip", "target": {"ip": ip}}, {}), ip)
        self.assertIsNone(response.protected_reason({"kind": "intel_ip", "target": {"ip": "203.0.113.9"}}, {}))

    def test_each_condition(self):
        saw = lambda ip: True  # noqa: E731
        with mock.patch.object(webrce, "log_writable_by_web", lambda path: False):
            self.assertIsNone(webrce.block_reason("203.0.113.9", self.log, 200, saw=saw))
            self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 301, saw=saw), "not 2xx")
            self.assertEqual(webrce.block_reason("104.16.248.249", self.log, 200, saw=saw), "cdn")
            self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 200, share=0.5, saw=saw), "proxy")
            self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 200, saw=lambda ip: False),
                             "not seen by the kernel")
        with mock.patch.object(webroots, "_web_uids", lambda now=None: {ME}):
            self.assertEqual(webrce.block_reason("203.0.113.9", self.log, 200, saw=saw),
                             "log writable by the web server")   # el registro es de esta cuenta, y la cuenta es «web»

    def test_a_log_the_web_account_owns_or_can_write_is_not_trusted(self):
        os.chmod(self.log, 0o640)
        self.assertTrue(webrce.log_writable_by_web(self.log, uids={ME}))           # www-data:adm 0640 en Debian
        self.assertFalse(webrce.log_writable_by_web(self.log, uids={ME + 12345}))   # root:adm 0640 (Apache)
        os.chmod(self.log, 0o646)
        self.assertTrue(webrce.log_writable_by_web(self.log, uids={ME + 12345}))
        self.assertTrue(webrce.log_writable_by_web(None))

    def test_the_kernel_must_have_seen_that_address_at_the_web(self):
        self.assertTrue(webrce.kernel_saw("203.0.113.9", sets=[("203.0.113.9", 443)], conns=[]))
        self.assertFalse(webrce.kernel_saw("203.0.113.9", sets=[("203.0.113.9", 22)], conns=[]))
        self.assertTrue(webrce.kernel_saw("203.0.113.9", sets=[], conns=[{"remote_ip": "203.0.113.9",
                                                                           "local_port": 80}]))

    def test_a_proxy_that_brings_most_of_the_traffic_is_never_blocked(self):
        for i in range(100):
            ip = "10.9.9.9" if i % 10 < 7 else f"198.51.100.{i}"
            webrce.http_line(line(ip, f"/p{i}"), NOW + i * 0.1, roots=[])
        self.assertGreaterEqual(webrce._ips["10.9.9.9"]["share"], webrce.PROXY_SHARE)
        self.assertLess(webrce._ips["198.51.100.99"]["share"], webrce.PROXY_SHARE)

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
        with mock.patch.object(webroots, "_web_uids", lambda now=None: {ME}):
            found = authsvc.scan(now=NOW + 5, sources=src, learning=False, known=set())
        (f,) = [f for f in found if f["kind"] == "auth_bruteforce"]
        self.assertTrue(f["target"]["unverified"])
        self.assertEqual(response.classify(f)["tier"], 0)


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
