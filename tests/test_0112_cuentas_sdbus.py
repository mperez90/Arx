"""0.1.2 · pista «cuentas» · revisión de gatefix, punto 9: el gate no lanza procesos para preguntarle a systemd.

arx.sdbus habla D-Bus por el socket privado de systemd (lo que hace `systemctl` como root), y en el gate un hilo propio
trae lo de las dos unidades a una caché que el resto lee sin esperar. Aquí, contra un systemd de mentira que habla el
mismo protocolo (autenticación EXTERNAL, GetAll con a{sv}); en cobr-d13, contra systemd 257 (120 consultas, las
mismas respuestas que `systemctl show`).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import sdbus  # noqa: E402
from arx.modules import selfprotect  # noqa: E402

UNIT_PROPS = {"ActiveState": ("s", "active"), "InactiveExitTimestampMonotonic": ("t", 381046402),
              "ActiveEnterTimestampMonotonic": ("t", 381046402), "DropInPaths": ("as", ["/etc/systemd/system/x.d/a.conf",
                                                                                      "/run/y.conf"]),
              "InvocationID": ("ay", list(bytes.fromhex("6e279787545e4fcd99e7de76c2dc0f26"))),
              "Names": ("as", ["arx.service"])}
SERVICE_PROPS = {"MainPID": ("u", 4242), "ControlPID": ("u", 0), "Type": ("s", "simple"), "NRestarts": ("u", 1),
                 "ExecStopPost": ("a(sasbttttuii)", [("/usr/bin/arx", ["/usr/bin/arx", "service", "stopped"], True,
                                                       0, 0, 0, 0, 77, 0, 0)]),
                 "ExecReload": ("a(sasbttttuii)", [])}


class FakeSystemd:
    """Un systemd de mentira en un socket: EXTERNAL, BEGIN y GetAll de dos interfaces. `drop_first` deja sin contestar
    las primeras llamadas (la carrera de BEGIN que se midió en systemd 257)."""

    def __init__(self, path, drop_first=0):
        self.path, self.drop, self.calls = path, drop_first, []
        self.first: list[bytes] = []     # lo que manda antes de contestar (señales)
        self.threads = []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(8)
        self.spawn(self.loop)

    def spawn(self, fn, *a):
        t = threading.Thread(target=fn, args=a, daemon=True)
        self.threads.append(t)
        t.start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self.spawn(self.serve, c)

    def serve(self, c):
        with c:
            buf = b""
            while b"\r\n" not in buf:
                buf += c.recv(256)
            assert buf.startswith(b"\0AUTH EXTERNAL "), buf
            c.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
            buf = b""
            while b"BEGIN\r\n" not in buf:
                buf += c.recv(256)
            rest = buf.split(b"BEGIN\r\n", 1)[1]
            while True:
                try:
                    mtype, fields, body, rest = self.next_message(c, rest)
                except (OSError, AssertionError, IndexError):
                    return
                r = sdbus._Reader(body)
                iface = r.read("s")
                name = r.read("s") if fields.get(3) == "Get" else None
                self.calls.append((fields.get(1), iface) if name is None else (fields.get(1), iface, name))
                if self.drop > 0:
                    self.drop -= 1
                    import time
                    time.sleep(1.0)              # no contesta (como systemd en la carrera de BEGIN)
                    return
                props = UNIT_PROPS if iface.endswith(".Unit") else SERVICE_PROPS
                while self.first:
                    c.sendall(self.first.pop(0))
                c.sendall(self.reply(fields, dict(props)) if name is None else self.one(fields, props.get(name)))

    @staticmethod
    def next_message(c, rest):
        def more():
            got = c.recv(4096)
            if not got:                 # el cliente cerró: sin esto, un bucle sin fin que gastaba CPU en otras pruebas
                raise OSError("closed")
            return got
        while len(rest) < 16:
            rest += more()
        import struct
        body_len, _serial, fields_len = struct.unpack_from("<III", rest, 4)
        total = 16 + fields_len + ((-(16 + fields_len)) % 8) + body_len
        while len(rest) < total:
            rest += more()
        r = sdbus._Reader(rest, 12)
        fields = dict(r.read("a(yv)"))
        r.align(8)
        body = rest[r.p:r.p + body_len]
        serial = struct.unpack_from("<I", rest, 8)[0]
        fields[-1] = serial
        return rest[1], fields, body, rest[total:]

    @staticmethod
    def message(kind, fields, sig, value):
        import struct
        body = sdbus._Writer()
        body.write(sig, value)
        h = sdbus._Writer()
        h.b += b"l" + bytes([kind, 1, 1]) + struct.pack("<II", len(body.b), 99)
        h.write("a(yv)", [*fields, (8, ("g", sig))])
        h.align(8)
        return bytes(h.b) + bytes(body.b)

    @classmethod
    def reply(cls, fields, props):
        return cls.message(2, [(5, ("u", fields[-1]))], "a{sv}", [(k, (t, v)) for k, (t, v) in props.items()])

    @classmethod
    def one(cls, fields, value):
        """Lo que contesta a un Get: el valor, o un error si no tiene esa propiedad."""
        if value is None:
            return cls.message(3, [(4, ("s", "org.freedesktop.DBus.Error.UnknownProperty")), (5, ("u", fields[-1]))],
                               "s", "Unknown property")
        return cls.message(2, [(5, ("u", fields[-1]))], "v", value)

    @classmethod
    def signal(cls, path, member, sig="b", value=True):
        return cls.message(4, [(1, ("o", path)), (2, ("s", "org.freedesktop.systemd1.Manager")), (3, ("s", member))], sig, value)

    def close(self):
        self.srv.close()
        for t in self.threads:
            t.join(3)


class _Fake(unittest.TestCase):
    drop = 0

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.path = os.path.join(d, "private")
        self.sd = FakeSystemd(self.path, self.drop)
        self.addCleanup(self.sd.close)
        for k, v in (("BEGIN_PAUSE_S", 0.0), ("TIMEOUT_S", 0.5)):
            p = mock.patch.object(sdbus, k, v)
            p.start()
            self.addCleanup(p.stop)


class WhatSystemdSays(_Fake):
    def test_like_systemctl_show(self):
        got = sdbus.show("arx.service", ("MainPID", "ActiveState", "Type", "InactiveExitTimestampMonotonic",
                                         "DropInPaths", "InvocationID", "ExecStopPost", "ExecReload", "NRestarts"),
                         path=self.path)
        self.assertEqual(got["MainPID"], "4242")
        self.assertEqual(got["ActiveState"], "active")
        self.assertEqual(got["Type"], "simple")
        self.assertEqual(got["InactiveExitTimestampMonotonic"], "381046402")
        self.assertEqual(got["DropInPaths"], "/etc/systemd/system/x.d/a.conf /run/y.conf")
        self.assertEqual(got["InvocationID"], "6e279787545e4fcd99e7de76c2dc0f26")
        self.assertEqual(got["ExecStopPost"], "{ path=/usr/bin/arx ; argv[]=/usr/bin/arx service stopped ; ignore_errors=yes ; "
                                               "pid=77 ; }")
        self.assertEqual(got["ExecReload"], "")
        self.assertEqual(self.sd.calls[0], ("/org/freedesktop/systemd1/unit/arx_2eservice",
                                            "org.freedesktop.systemd1.Unit"))

    def test_the_orders_arx_writes_are_its_own_as_systemd_gives_them(self):
        """Lo que el gate recibe por el socket de systemd y lo que da `systemctl show` se leen igual."""
        from arx.modules import selfprotect
        exe = "/usr/bin/python3 -I -S /usr/lib/arx/arx.pyz"
        for unit, words in (("arx.service", " guard --enforce"), ("arx-gate.service", " gate run"),
                            ("arx-dnsearly.service", " service dns-watch")):
            shown = {}
            for line in selfprotect.own_unit_text(unit, exe, words.endswith("--enforce")).split("\n"):
                key, sep, value = line.partition("=")
                if sep and key in ("ExecStart",) + selfprotect.UNIT_EXEC_PROPS:
                    argv = selfprotect._unit_line_words(value)
                    shown[key] = sdbus._text(key, [(argv[0], argv, value.startswith("-"), 0, 0, 0, 0, 4242, 0, 0)])
            self.assertIn("ExecStart", shown)
            self.assertEqual(selfprotect.unit_foreign(unit, shown=shown), ([], []), unit)
            shown["ExecStartPre"] = sdbus._text("ExecStartPre", [("/bin/x", ["/bin/x"], False, 0, 0, 0, 0, 0, 0, 0)])
            self.assertEqual(selfprotect.unit_foreign(unit, shown=shown), ([], ["ExecStartPre=/bin/x"]))

    def test_only_the_unit_interface_if_that_is_enough(self):
        sdbus.show("arx.service", ("ActiveState",), path=self.path)
        self.assertEqual([c[1] for c in self.sd.calls], ["org.freedesktop.systemd1.Unit"])

    def test_unit_paths_are_escaped_like_systemd(self):
        self.assertEqual(sdbus.unit_path("arx-gate.service"), "/org/freedesktop/systemd1/unit/arx_2dgate_2eservice")
        self.assertEqual(sdbus.unit_path("1x.service"), "/org/freedesktop/systemd1/unit/_31x_2eservice")

    def test_nothing_there_is_none(self):
        self.assertIsNone(sdbus.show("arx.service", ("MainPID",), path=self.path + ".nope"))


class TheBeginRace(_Fake):
    drop = 2

    def test_a_call_systemd_never_answers_is_tried_again(self):
        got = sdbus.show("arx.service", ("ActiveState",), path=self.path)
        self.assertEqual(got, {"ActiveState": "active"})
        self.assertEqual(len(self.sd.calls), 3)


def _header(mtype, serial, fields, body):
    import struct
    w = sdbus._Writer()
    w.b += b"l" + bytes([mtype, 0, 1]) + struct.pack("<II", len(body), serial)
    w.write("a(yv)", fields)
    w.align(8)
    return bytes(w.b) + body


class BadPeer:
    """Verificación de 0c8abc4: un par que se porta mal en el socket (solo root puede ponerlo ahí, o un systemd lento).
    Cada modo es una manera de colgar o confundir a quien pregunta."""

    def __init__(self, path, mode):
        self.mode, self.stop = mode, threading.Event()
        self.threads, self.conns = [], []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(4)
        self.spawn(self.loop)

    def spawn(self, fn, *a):
        t = threading.Thread(target=fn, args=a, daemon=True)
        self.threads.append(t)
        t.start()

    def loop(self):
        while not self.stop.is_set():
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self.conns.append(c)
            self.spawn(self.serve, c)

    def serve(self, c):
        import struct
        import time
        with c:
            try:
                c.recv(4096)
                if self.mode == "auth_flood":
                    while not self.stop.is_set():
                        c.sendall(b"X" * 4096)
                    return
                c.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                c.recv(4096)
                time.sleep(0.02)
                reply = [(5, ("u", 1)), (8, ("g", "a{sv}"))]
                if self.mode == "empty_struct":       # a{sv} con un valor «a()» de 8 bytes: elementos de cero bytes
                    b = bytearray(struct.pack("<I", 0) + b"\0" * 4)
                    start = len(b)
                    b += struct.pack("<I", 1) + b"X\0" + bytes([3]) + b"a()\0"
                    while len(b) % 4:
                        b += b"\0"
                    b += struct.pack("<I", 8)
                    while len(b) % 8:
                        b += b"\0"
                    b += b"\0" * 8
                    struct.pack_into("<I", b, 0, len(b) - start)
                    c.sendall(_header(2, 7, reply, bytes(b)))
                elif self.mode == "signal_flood":     # señales sin parar, nunca la respuesta
                    sig = _header(4, 9, [(1, ("o", "/x")), (2, ("s", "a.b")), (3, ("s", "C"))], b"")
                    while not self.stop.is_set():
                        c.sendall(sig)
                        time.sleep(0.005)
                elif self.mode == "slow_drip":        # la respuesta, un byte cada poco: ningún recv llega a su plazo
                    resp = _header(2, 7, reply, struct.pack("<I", 0) + b"\0" * 4)
                    for ch in resp:
                        if self.stop.is_set():
                            return
                        c.sendall(bytes([ch]))
                        time.sleep(0.1)
                elif self.mode == "too_big":          # una cabecera que anuncia 2 MiB
                    c.sendall(b"l" + bytes([2, 0, 1]) + struct.pack("<III", 2 << 20, 7, 16) + b"\0" * 64)
                elif self.mode == "deep":             # variantes dentro de variantes, más de 64
                    body = sdbus._Writer()
                    v = ("u", 1)
                    for _ in range(80):
                        v = ("v", v)
                    body.write("a{sv}", [("X", v)])
                    c.sendall(_header(2, 7, reply, bytes(body.b)))
                elif self.mode == "overrun":          # un array que dice ocupar más que el mensaje
                    c.sendall(_header(2, 7, reply, struct.pack("<I", 4096) + b"\0" * 12))
                self.stop.wait(1.0)
            except OSError:
                pass

    def close(self):
        """Sin hilos que sobrevivan a la prueba (otras cuentan los hilos del proceso: test_0112_cuentas_ver_gate)."""
        self.stop.set()
        self.srv.close()
        for c in self.conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for t in self.threads:
            t.join(3)


class AMisbehavingPeerNeverHangsTheCaller(unittest.TestCase):
    """El hilo de la caché del gate (y la CLI) preguntan con un plazo total: un par hostil o un systemd lento devuelven
    None (no se sabe) a tiempo, nunca cuelgan ni gastan sin fin."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.path = os.path.join(d, "private")
        for k, v in (("BEGIN_PAUSE_S", 0.0), ("TIMEOUT_S", 0.3), ("DEADLINE_S", 0.8)):
            p = mock.patch.object(sdbus, k, v)
            p.start()
            self.addCleanup(p.stop)

    def ask(self, mode):
        import time
        peer = BadPeer(self.path, mode)
        self.addCleanup(peer.close)
        t0 = time.monotonic()
        got = sdbus.show("arx.service", ("MainPID",), path=self.path)
        return got, time.monotonic() - t0

    def test_elements_that_take_no_room(self):
        got, took = self.ask("empty_struct")
        self.assertIsNone(got)
        self.assertLess(took, 0.5)

    def test_a_flood_of_signals(self):
        got, took = self.ask("signal_flood")
        self.assertIsNone(got)
        self.assertLess(took, 1.3)

    def test_a_byte_now_and_then(self):
        got, took = self.ask("slow_drip")
        self.assertIsNone(got)
        self.assertLess(took, 1.3)

    def test_an_endless_auth_line(self):
        got, took = self.ask("auth_flood")
        self.assertIsNone(got)
        self.assertLess(took, 0.5)

    def test_a_reply_over_one_mib(self):
        got, took = self.ask("too_big")
        self.assertIsNone(got)
        self.assertLess(took, 0.5)

    def test_nesting_past_the_d_bus_limit(self):
        got, took = self.ask("deep")
        self.assertIsNone(got)

    def test_an_array_longer_than_its_message(self):
        got, took = self.ask("overrun")
        self.assertIsNone(got)


class StrictReading(unittest.TestCase):
    def test_signatures_that_do_not_close(self):
        for sig in ("(", "a", "a{s", "{sv"):
            with self.assertRaises(sdbus.Error):
                sdbus._Reader(b"\0" * 64).read(sig)

    def test_a_dict_entry_has_two_members(self):
        with self.assertRaises(sdbus.Error):
            sdbus._Reader(b"\0" * 64).read("a{s}")

    def test_nothing_past_the_end(self):
        with self.assertRaises(sdbus.Error):
            sdbus._Reader(b"\x10\0\0\0abc").read("s")


class PidOneIsOnlyRead(unittest.TestCase):
    def test_no_descriptor_of_it_is_taken(self):
        """Comprobar que el otro extremo es de PID 1 no le coge ningún descriptor."""
        from arx.modules import peerid
        asked = []
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        with mock.patch.object(os, "pidfd_open", lambda pid, *a: r, create=True), \
                mock.patch.object(peerid, "holds", lambda s, pidfd, **kw: asked.append((s, pidfd, kw))):
            self.assertTrue(sdbus._pid1_exact("s"))
        self.assertEqual(asked, [("s", r, {"reading": True})])


class TheGateReadsItsCache(unittest.TestCase):
    def setUp(self):
        self.addCleanup(selfprotect._unit_cache.update, {"on": False, "data": {}, "at": {}})

    def test_no_process_is_launched_in_the_gate(self):
        import time
        selfprotect._unit_cache.update(on=True, data={"arx.service": {"MainPID": "4242", "ActiveState": "active"}},
                                       at={"arx.service": time.monotonic()})
        with mock.patch.object(selfprotect.subprocess, "run", side_effect=AssertionError("un proceso en el gate")):
            self.assertEqual(selfprotect._systemd_show("arx.service", ("MainPID",)), {"MainPID": "4242"})
            self.assertEqual(selfprotect._systemd_show("arx-gate.service", ("MainPID",)), {})   # aún sin dato: nada
            self.assertEqual(selfprotect._systemd_main("arx.service"), 4242)

    def test_the_cache_is_filled_by_d_bus(self):
        with mock.patch("arx.sdbus.show_many", lambda units, props: {u: {"MainPID": "7" if u == "arx.service" else "8"}
                                                                     for u in units}):
            selfprotect._refresh_units()
        self.assertEqual(selfprotect._unit_cache["data"]["arx-gate.service"]["MainPID"], "8")


if __name__ == "__main__":
    unittest.main()
