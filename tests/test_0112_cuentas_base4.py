"""0.1.2 · la base de lo que una orden escribe, cuarta revisión (W1-W4 y las observaciones): lo que viaja con el aval y el
anuncio va en un cuerpo que el gate solo pide tras ver el pase; una petición dice cada cosa una vez y sus números son
cortos; los cuerpos van de uno en uno y con memoria acotada; el modo y la configuración se escriben y se anuncian con su
cerrojo, y los equipos de `arx remote` con el suyo; tras un anuncio de cuentas el vigilante vuelve a mirar el disco; y
los avisos dicen qué cambió.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import json  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, obstime  # noqa: E402
from arx.modules import remote, selfprotect, telegram  # noqa: E402
from _cuentas_fake import KEY, TestKey, _Gate  # noqa: E402

GRACE = selfprotect.WATCH_GRACE_S + 1
NEW = "una clave nueva y bien larga"
NOBODY = 7777            # un proceso cualquiera: ni tiene pase ni es el guardián


class _Raw(_Gate):
    def raw(self, first: bytes, then: bytes = b"", pid=NOBODY):
        """Manda `first` tal cual; si el gate pide el cuerpo, `then`. Devuelve (las líneas que contestó, el tamaño más
        grande que llegó a leer como petición)."""
        a, b = socket.socketpair()
        seen, real = [], selfprotect.loads_request

        def loads(text):
            seen.append(len(text))
            return real(text)
        lines = []

        def serve():
            with mock.patch.object(selfprotect, "_peer_pid", lambda c: pid), \
                    mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True):
                self.k._handle(b)
        def send():
            try:
                a.sendall(first)
            except OSError:
                pass                                     # el gate dejó de leer: lo que quedaba no entra
        t = threading.Thread(target=serve, daemon=True)
        sender = threading.Thread(target=send, daemon=True)
        with mock.patch.object(selfprotect, "loads_request", loads):
            t.start()
            a.settimeout(10)
            sender.start()
            try:
                buf = b""
                while True:
                    chunk = a.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        lines.append(json.loads(line))
                        if lines[-1] == {"send": True}:
                            a.sendall(then)
                    if lines and lines[-1] != {"send": True}:
                        break
            except OSError:
                pass
            finally:
                t.join(10)
                for end in (a, b):
                    try:
                        end.shutdown(socket.SHUT_RDWR)   # despierta al hilo que aún manda
                    except OSError:
                        pass
                sender.join(10)
                b.close()
                a.close()
        return lines, max(seen or [0])


class W1TheBodyOnlyAfterThePass(_Raw):
    def test_without_a_pass_the_body_is_never_asked_for(self):
        self.start()
        head = json.dumps({"op": "base", "file": "accounts", "body": 1 << 20}).encode() + b"\n"
        lines, biggest = self.raw(head, b"[" + b"{}," * 300000 + b"{}]")
        self.assertNotIn({"send": True}, lines)
        self.assertEqual((lines[-1].get("ok"), lines[-1].get("why")), (False, "grant"))
        self.assertLessEqual(biggest, selfprotect.REQUEST_SMALL)

    def test_one_long_line_without_a_pass_is_cut_at_the_small_size(self):
        self.start()
        big = '{"op": "base", "file": "accounts", "x": [' + ",".join(["{}"] * 340000) + "]}\n"
        _lines, biggest = self.raw(big.encode())
        self.assertLessEqual(biggest, selfprotect.REQUEST_SMALL)

    def test_with_its_pass_a_command_sends_more_than_a_mebibyte(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        with config.locked("accounts"):
            d = accounts.load()
            pristine = accounts._BASE[("accounts", id(d))][1]
        r = self.ask({"op": "base", "file": "accounts", "grant": accounts._GATE["grant"],
                      "content": {**pristine, "padding": "x" * ((1 << 20) + 200000)}})
        self.assertTrue(r.get("same"), r)

    def test_a_repeated_key_is_refused(self):
        self.start()
        lines, _ = self.raw(b'{"op": "base", "pad": "' + b"x" * 300 + b'", "op": "names"}\n')
        self.assertNotIn("names", lines[-1])
        with self.assertRaises(ValueError):
            selfprotect.loads_request('{"a": 1, "a": 2}')

    def test_only_the_vouch_and_the_announcement_bring_a_body(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        head = {"op": "names", "grant": accounts._GATE["grant"], "body": 10}
        lines, _ = self.raw(json.dumps(head).encode() + b"\n", pid=self.pid)
        self.assertNotIn({"send": True}, lines)
        self.assertEqual(lines[-1].get("why"), "body")

    def test_long_numbers_are_refused_quickly(self):
        self.start()
        lines, _ = self.raw(b'{"op": "names", "x": ' + b"9" * 5000 + b"}\n")
        self.assertNotIn("names", lines[-1])
        t = time.monotonic()
        for text in ("1" * 200000, "[" + "1" * 200000 + "]", "1." + "1" * 200000):
            with self.assertRaises(ValueError):
                selfprotect.loads_request(text)
        self.assertLess(time.monotonic() - t, 1.0)

    def test_a_body_waits_its_turn(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        self.assertTrue(self.k.bodies.acquire(timeout=1))                       # otro cuerpo, ahora mismo
        try:
            with mock.patch.object(selfprotect, "REQUEST_DEADLINE_S", 0.3):
                r = self.ask({"op": "base", "file": "accounts", "grant": accounts._GATE["grant"], "content": {}})
        finally:
            self.k.bodies.release()
        self.assertEqual(r.get("why"), "busy")

    def test_a_body_that_would_not_fit_in_its_memory_is_refused(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        with mock.patch.object(selfprotect, "BODY_MIB", 1):
            r = self.ask({"op": "base", "file": "accounts", "grant": accounts._GATE["grant"],
                          "content": {"accounts": {}, "x": [{}] * 20000}})
        self.assertEqual(r.get("why"), "big")

    def test_the_memory_of_a_body_is_kept_apart_from_the_scrypt_checks(self):
        mib = 1024 * 1024
        with mock.patch.object(selfprotect, "_own_limit", lambda name: 512 * mib if name == "memory.max" else None):
            n = selfprotect.heavy_max()
        self.assertLessEqual(selfprotect.BASE_MIB + selfprotect.BODY_MIB * selfprotect.BODIES_MAX +
                             selfprotect.WATCH_MIB + n * selfprotect.SCRYPT_MIB, 512)


class W1UnderLoad(_Gate):
    """Treinta y dos clientes sin pase, en otro proceso, contra el socket del gate: no hace leer más de lo pequeño y no
    deja sin GIL a un hilo que lo necesita (como el que contesta los permisos y late al vigía)."""

    CLIENT = r"""
import json, socket, sys, threading, time
path, secs = sys.argv[1], float(sys.argv[2])
head = json.dumps({"op": "base", "file": "accounts", "body": 1 << 20}).encode() + b"\n"
line = b'{"op": "base", "file": "accounts", "x": [' + b",".join([b"{}"] * 340000) + b"]}\n"
end = time.time() + secs
def run(i):
    while time.time() < end:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(path)
            try:
                s.sendall(head if i % 2 else line)
                while s.recv(65536):
                    pass
            except OSError:
                pass
            s.close()
        except OSError:
            time.sleep(0.01)
ts = [threading.Thread(target=run, args=(i,)) for i in range(32)]
[t.start() for t in ts]
[t.join() for t in ts]
"""

    def test_the_gate_neither_grows_nor_stalls(self):
        self.start()
        d = tempfile.mkdtemp(dir="/tmp")
        path = os.path.join(d, "g.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(64)
        self.k._server = srv
        seen, real = [], selfprotect.loads_request

        def loads(text):
            seen.append(len(text))
            return real(text)
        gaps, stop = [], threading.Event()

        def ticker():
            last = time.perf_counter()
            while not stop.is_set():
                time.sleep(0.001)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now
        with mock.patch.object(selfprotect, "loads_request", loads):
            self.assertTrue(self.k.start_accepting())
            t = threading.Thread(target=ticker, daemon=True)
            t.start()
            try:
                subprocess.run([sys.executable, "-c", self.CLIENT, path, "1.5"], check=False, timeout=60)
            finally:
                stop.set()
                t.join(5)
                srv.close()
                os.unlink(path)
                os.rmdir(d)
        self.assertTrue(seen)
        self.assertLessEqual(max(seen), selfprotect.REQUEST_SMALL)      # nada grande se leyó ni se parseó
        self.assertLess(max(gaps), 1.0)                                  # y nadie se quedó sin GIL un segundo


class W2WriteAndAnnounceUnderTheLock(_Gate):
    def _announced_holding(self, file):
        held, real = [], accounts._ask_gate

        def ask(req, timeout=20.0):
            if req.get("op") == "wrote" and req.get("file") == file:
                held.append(sorted(n for (_d, n) in config._held_locks()))
            return real(req, timeout)
        return held, mock.patch.object(accounts, "_ask_gate", ask)

    def test_the_mode(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "decide", "mode observe"), "mperez")
        held, patch = self._announced_holding("mode")
        with patch:
            telegram.set_mode("observe")
        self.assertTrue(held and all("mode" in h for h in held))
        self.assertEqual(self.k.files["mode"].get("mode"), "observe")

    def test_the_configuration(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "config set lang"), "mperez")
        held, patch = self._announced_holding("config")
        with patch:
            config.save_config({**config.load_config_disk(), "lang": "es"})
        self.assertTrue(held and all("config" in h for h in held))


class W3DevicesUnderTheirLock(_Gate):
    def test_add_and_remove_write_holding_it(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "remote add"), "mperez")
        held, real = [], config.write_json

        def write(p, data, *a, **k):
            if os.path.basename(str(p)) == "remote.json":
                held.append(sorted(n for (_d, n) in config._held_locks()))
            return real(p, data, *a, **k)
        with mock.patch.object(config, "write_json", write), mock.patch.object(remote, "_write_keys", lambda d: None):
            ok, did = remote.add_device("portátil", TestKey("uno").line, account="mperez")
            self.assertTrue(ok, did)
            self.assertTrue(remote.remove_device(did))
        self.assertEqual(len(held), 2)
        self.assertTrue(all("remote" in h for h in held))

    def test_a_device_disabled_meanwhile_stays_disabled(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "remote add"), "mperez")
        with mock.patch.object(remote, "_write_keys", lambda d: None):
            ok, did = remote.add_device("portátil", TestKey("uno").line, trusted=True, account="mperez")
        self.assertTrue(ok, did)
        real, other = remote.load, {}

        def load():
            d = real()
            if "t" not in other:                         # otro proceso de Arx (la sesión de ese equipo), justo ahora
                def wrong():                             # lo que hace la sesión de ese equipo (sin parchear nada)
                    for _ in range(remote.WRONG_WORDS_MAX):
                        remote._wrong_word(did)
                other["t"] = threading.Thread(target=wrong)
                other["t"].start()
                other["t"].join(0.3)
                other["waited"] = other["t"].is_alive()  # espera al cerrojo de la orden
            return d
        with mock.patch.object(remote, "load", load), mock.patch.object(remote, "_write_keys", lambda d: None), \
                mock.patch.object(remote, "_record", lambda *a, **k: None):
            ok, second = remote.add_device("sobremesa", TestKey("dos").line, account="mperez")
            other["t"].join(10)                          # dentro de los parches: el otro hilo los usa
        self.assertTrue(ok, second)
        self.assertTrue(other["waited"])
        devs = real()["devices"]
        self.assertTrue(devs[did].get("disabled"))
        self.assertIn(second, devs)


class W4TheWatcherLooksAgainAfterAnAnnouncement(_Gate):
    def test_both_files_gone_right_after_it_is_told(self):
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        self.assertTrue(accounts.passwd("mperez", NEW)[0])
        self.assertIsNone(self.k.watch["accounts"]["sig"])
        os.unlink(accounts._path())
        os.unlink(config.secrets_path())
        self.watch()
        self.watch(after=GRACE)
        self.assertTrue([e for e in self.tampered() if e.get("file") == "accounts"])


class TheObservations(_Gate):
    def test_a_vouch_on_remote_without_accounts_tells_nothing(self):
        self.start()
        self.k.accts = {}
        self.pid = NOBODY
        r = self.ask({"op": "base", "file": "remote", "content": {"devices": {"x": {"type": "ssh-ed25519",
                                                                                   "blob": "b", "trusted": True}}}})
        self.assertTrue(r.get("same"))
        self.assertEqual(self.tampered(), [])

    def test_the_revert_says_when_the_pass_expired(self):
        self.start()
        self.watch()
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
        self.now += 30
        creds = self.login("mperez", KEY, "configure", "protect revert", creds=True)

        def ask(prompt):
            for g in self.k.grants.values():
                g.update(exp=0, plazo=obstime.stamp(-1, persist=False))   # la persona tardó más de lo que dura el pase
            return "s"
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), mock.patch("sys.stdout", out):
            rc = selfprotect.revert_cmd(ask=ask)
        self.assertEqual(rc, 1)
        self.assertIn("caducó", out.getvalue())
        self.assertNotIn("no contestó", out.getvalue())
        self.assertEqual(accounts.load()["accounts"]["luis"]["perms"], ["read"])

    def test_what_was_written_is_kept_while_the_gate_refuses_it(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")   # sin «decide»
        p = config.state_dir() / "mode.json"
        config.write_json(p, {"mode": "observe"})
        r = accounts.announce("mode") or {}
        self.assertFalse(r.get("ok"))
        self.assertEqual(config.written_content(p), {"mode": "observe"})

    def test_the_alert_under_the_lock_names_what_changed(self):
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        real = accounts.hash_pw

        def changed(pw, n=None):
            self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
            return real(pw, n)
        with mock.patch.object(accounts, "hash_pw", changed):
            self.assertTrue(accounts.passwd("mperez", NEW)[0])
        told = [e for e in self.tampered() if e.get("under_lock")]
        self.assertEqual([e.get("what") for e in told], [["luis"]])
        self.assertIn("luis", selfprotect.findings(told)[0]["detail"])

    def test_the_alert_of_the_devices_names_them(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "remote add"), "mperez")
        with mock.patch.object(remote, "_write_keys", lambda d: None):
            ok, did = remote.add_device("portátil", TestKey("uno").line, account="mperez")
        self.assertTrue(ok, did)
        self.watch()
        path = config.config_dir() / "remote.json"
        d = json.loads(path.read_text())
        d["devices"][did]["trusted"] = True
        path.write_text(json.dumps(d))
        self.watch()
        self.watch(after=GRACE)
        told = [e for e in self.tampered() if e.get("file") == "remote"]
        self.assertEqual([e.get("what") for e in told], [[did]])


if __name__ == "__main__":
    unittest.main()
