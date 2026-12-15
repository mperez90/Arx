"""0.1.2 · revisión L4 (pendiente del punto 9 de L4-8): la resolución de nombres nunca en un hilo de Arx.

`netguard.install()` (lo hace la CLI al arrancar) lleva `socket.getaddrinfo` al trabajador desechable con plazo: con un
resolutor que no contesta, el hilo de Arx vuelve en el plazo con un error de resolución; con uno que contesta, la conexión
va al resultado y TLS sigue usando el nombre original (SNI y certificado).
"""
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import fsworker, netguard  # noqa: E402

NAME = "arx-test.invalid"
FAKE = textwrap.dedent("""
    import json, sys, time
    port = int(sys.argv[1])
    out = sys.stdout.buffer
    for line in sys.stdin.buffer:
        req = json.loads(line)
        out.write(b"A " + str(req.get("path")).encode() + b"\\n")
        out.flush()
        if req.get("op") != "resolve" or req.get("path") != "%s":
            time.sleep(3600)   # un resolutor que no contesta
        meta = {"addrs": [[2, 1, 6, "", ["127.0.0.1", port]]]}
        body = json.dumps({"meta": meta, "len": 0}).encode()
        out.write(b"R " + len(body).to_bytes(4, "big") + body)
        out.flush()
""" % NAME)


class _Net(unittest.TestCase):
    def setUp(self):
        self.spawned = []
        self.port = 0
        netguard.install()
        self.addCleanup(netguard.uninstall)
        for p in (mock.patch.object(netguard, "DNS_DEADLINE_S", 0.5),
                  mock.patch.object(fsworker, "_idle", []),
                  mock.patch.object(fsworker, "_spawn", side_effect=self.spawn)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.reap)

    def spawn(self):
        p = subprocess.Popen([sys.executable, "-c", FAKE, str(self.port)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, bufsize=0)
        self.spawned.append(p)
        return p

    def reap(self):
        for p in self.spawned:
            if p.poll() is None:
                p.kill()
            p.wait(5)
            for f in (p.stdin, p.stdout):
                try:
                    f.close()
                except (OSError, ValueError):
                    pass

    def in_thread(self, fn, limit=10.0):
        out = {}

        def run():
            try:
                out["r"] = fn()
            except BaseException as e:  # noqa: BLE001
                out["e"] = e
        t = threading.Thread(target=run, daemon=True)
        t0 = time.monotonic()
        t.start()
        t.join(limit)
        self.assertFalse(t.is_alive(), "el hilo de Arx se quedó esperando al resolutor")
        return out, time.monotonic() - t0


class ResolverThatDoesNotAnswer(_Net):
    def test_getaddrinfo_comes_back_within_the_deadline(self):
        out, dt = self.in_thread(lambda: socket.getaddrinfo("api.arx-lab.example", 443))
        self.assertIsInstance(out.get("e"), socket.gaierror)
        self.assertEqual(out["e"].errno, socket.EAI_AGAIN)
        self.assertLess(dt, 3.0)

    def test_an_https_call_comes_back_within_the_deadline(self):
        out, dt = self.in_thread(lambda: urllib.request.urlopen("https://api.arx-lab.example/v1", timeout=60))
        self.assertIsInstance(out.get("e"), urllib.error.URLError)
        self.assertIsInstance(out["e"].reason, socket.gaierror)
        self.assertLess(dt, 3.0)

    def test_the_engine_and_the_vaccines_feed_come_back_too(self):
        from arx import engine
        from arx.modules import vaccines
        out, dt = self.in_thread(lambda: engine._http_post("https://api.arx-lab.example/v1", {}, {}, timeout=60))
        self.assertIn("e", out)
        self.assertLess(dt, 3.0)
        out, dt = self.in_thread(lambda: vaccines._fetch("https://feed.arx-lab.example/feed.json", timeout=60))
        self.assertIn("e", out)
        self.assertLess(dt, 3.0)

    def test_round3_same_names_wait_together_and_a_silent_resolver_is_remembered(self):
        """Revisión ronda 3: seis consultas iguales a la vez son UN trabajador; la siguiente, durante NEGATIVE_S, falla
        al momento; y los ficheros no se quedan sin trabajadores mientras tanto (semáforo propio)."""
        outs = []
        ts = [threading.Thread(target=lambda: outs.append(self.in_thread(
            lambda: socket.getaddrinfo("api.arx-lab.example", 443))[0])) for _ in range(6)]
        for t in ts:
            t.start()
        time.sleep(0.2)
        self.assertEqual(fsworker._dns_slots._value, fsworker.MAX_WORKERS - 1, "una sola consulta en vuelo")
        self.assertEqual(fsworker._slots._value, fsworker.MAX_WORKERS, "los ficheros, intactos")
        for t in ts:
            t.join()
        self.assertTrue(all(isinstance(o.get("e"), socket.gaierror) for o in outs))
        self.assertEqual(len(self.spawned), 1)
        out, dt = self.in_thread(lambda: socket.getaddrinfo("api.arx-lab.example", 443))
        self.assertIsInstance(out.get("e"), socket.gaierror)
        self.assertLess(dt, 0.2, "recordado: no otros 10 s")

    def test_addresses_never_go_to_the_worker(self):
        with mock.patch.object(fsworker, "call", side_effect=AssertionError("no hace falta resolutor")):
            self.assertTrue(socket.getaddrinfo("127.0.0.1", 80))
            self.assertTrue(socket.getaddrinfo("::1", 80))
            self.assertTrue(socket.getaddrinfo(None, 80, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE))


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = self.headers.get("Host", "").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_a):
        pass


class ResolverThatAnswers(_Net):
    def serve(self, tls_ctx=None):
        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        if tls_ctx is not None:
            srv.socket = tls_ctx.wrap_socket(srv.socket, server_side=True)
        self.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def test_the_connection_goes_to_what_the_worker_resolved_with_the_original_name(self):
        self.serve()
        with urllib.request.urlopen(f"http://{NAME}:{self.port}/", timeout=10) as r:
            self.assertEqual(r.read().decode(), f"{NAME}:{self.port}")
        self.assertEqual(len(self.spawned), 1)
        socket.getaddrinfo(NAME, self.port)   # recordado: sin otro viaje al trabajador
        self.assertEqual(len(self.spawned), 1)

    @unittest.skipUnless(shutil.which("openssl"), "openssl para el certificado de prueba")
    def test_tls_uses_the_original_name_for_sni_and_the_certificate(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        crt, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                            f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}", "-keyout", key, "-out", crt],
                           capture_output=True, check=False)
        if r.returncode != 0:
            self.skipTest("este openssl no admite -addext")
        seen = []
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(crt, key)
        ctx.sni_callback = lambda sock, name, c: seen.append(name)
        self.serve(ctx)
        client = ssl.create_default_context(cafile=crt)
        with urllib.request.urlopen(f"https://{NAME}:{self.port}/", timeout=10, context=client) as r:
            self.assertEqual(r.read().decode(), f"{NAME}:{self.port}")
        self.assertEqual(seen, [NAME], "SNI con el nombre, no con la IP")


class RealWorker(unittest.TestCase):
    def test_the_worker_resolves_with_the_real_getaddrinfo(self):
        netguard.install()
        self.addCleanup(netguard.uninstall)
        with mock.patch.object(fsworker, "_idle", []):
            try:
                got = socket.getaddrinfo("localhost", 80, type=socket.SOCK_STREAM)
            finally:
                for p in fsworker._idle:
                    p.kill()
                    p.wait(5)
                    p.stdin.close()
                    p.stdout.close()
        self.assertTrue(got)
        self.assertTrue(all(a[4][0] in ("127.0.0.1", "::1") for a in got), got)

    def test_the_cli_installs_it(self):
        from arx import cli
        self.addCleanup(netguard.uninstall)
        with mock.patch.object(sys, "stdout", open(os.devnull, "w")) as devnull, self.assertRaises(SystemExit):
            self.addCleanup(devnull.close)
            cli.main(["--help"])
        self.assertTrue(netguard.installed())


if __name__ == "__main__":
    unittest.main()
