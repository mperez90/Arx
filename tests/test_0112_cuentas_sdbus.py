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
                                                       0, 0, 0, 0, 0, 0, 0)]),
                 "ExecReload": ("a(sasbttttuii)", [])}


class FakeSystemd:
    """Un systemd de mentira en un socket: EXTERNAL, BEGIN y GetAll de dos interfaces. `drop_first` deja sin contestar
    las primeras llamadas (la carrera de BEGIN que se midió en systemd 257)."""

    def __init__(self, path, drop_first=0):
        self.path, self.drop, self.calls = path, drop_first, []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(8)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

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
                iface = sdbus._Reader(body).read("s")
                self.calls.append((fields.get(1), iface))
                if self.drop > 0:
                    self.drop -= 1
                    import time
                    time.sleep(1.0)              # no contesta (como systemd en la carrera de BEGIN)
                    return
                props = UNIT_PROPS if iface.endswith(".Unit") else SERVICE_PROPS
                reply = self.reply(fields, {k: v for k, v in props.items()})
                c.sendall(reply)

    @staticmethod
    def next_message(c, rest):
        while len(rest) < 16:
            rest += c.recv(4096)
        import struct
        body_len, _serial, fields_len = struct.unpack_from("<III", rest, 4)
        total = 16 + fields_len + ((-(16 + fields_len)) % 8) + body_len
        while len(rest) < total:
            rest += c.recv(4096)
        r = sdbus._Reader(rest, 12)
        fields = dict(r.read("a(yv)"))
        r.align(8)
        body = rest[r.p:r.p + body_len]
        serial = struct.unpack_from("<I", rest, 8)[0]
        fields[-1] = serial
        return rest[1], fields, body, rest[total:]

    @staticmethod
    def reply(fields, props):
        import struct
        body = sdbus._Writer()
        body.write("a{sv}", [(k, (t, v)) for k, (t, v) in props.items()])
        h = sdbus._Writer()
        h.b += b"l" + bytes([2, 1, 1]) + struct.pack("<II", len(body.b), 99)
        h.write("a(yv)", [(5, ("u", fields[-1])), (8, ("g", "a{sv}"))])
        h.align(8)
        return bytes(h.b) + bytes(body.b)

    def close(self):
        self.srv.close()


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
        self.assertEqual(got["ExecStopPost"], "{ path=/usr/bin/arx ; argv[]=/usr/bin/arx service stopped ; }")
        self.assertEqual(got["ExecReload"], "")
        self.assertTrue(selfprotect._own_stop_post(got["ExecStopPost"]))
        self.assertEqual(self.sd.calls[0], ("/org/freedesktop/systemd1/unit/arx_2eservice",
                                            "org.freedesktop.systemd1.Unit"))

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


class TheGateReadsItsCache(unittest.TestCase):
    def setUp(self):
        self.addCleanup(selfprotect._unit_cache.update, {"on": False, "data": {}, "at": {}})

    def test_no_process_is_launched_in_the_gate(self):
        selfprotect._unit_cache.update(on=True, data={"arx.service": {"MainPID": "4242", "ActiveState": "active"}})
        with mock.patch.object(selfprotect.subprocess, "run", side_effect=AssertionError("un proceso en el gate")):
            self.assertEqual(selfprotect._systemd_show("arx.service", ("MainPID",)), {"MainPID": "4242"})
            self.assertEqual(selfprotect._systemd_show("arx-gate.service", ("MainPID",)), {})   # aún sin dato: nada
            self.assertEqual(selfprotect._systemd_main("arx.service"), 4242)

    def test_the_cache_is_filled_by_d_bus(self):
        with mock.patch("arx.sdbus.show", lambda unit, props: {"MainPID": "7" if unit == "arx.service" else "8"}):
            selfprotect._refresh_units()
        self.assertEqual(selfprotect._unit_cache["data"]["arx-gate.service"], {"MainPID": "8"})


if __name__ == "__main__":
    unittest.main()
