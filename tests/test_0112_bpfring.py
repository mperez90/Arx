"""0.1.2 · el ringbuf «urgente» de un proceso de Arx (bpfring).

  · el lector toma cada registro una vez, para en uno a medio escribir y salta los descartados;
  · el despacho va por el tipo del registro; uno sin quien lo atienda se salta;
  · lo que no cabe lo cuenta el programa, y el despacho llama a quien repasa todo al ver perdidos nuevos;
  · el hilo espera sin plazo y sale al pararlo.
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
from test_0112_setlinks import ByteVM  # noqa: E402

from arx.modules import bpflsm, bpfring  # noqa: E402


def fake_ring(size=64):
    r = bpfring.Ring.__new__(bpfring.Ring)
    r.page, r.mask, r.fd, r.lost_fd = 16, size - 1, -1, -1
    r.cons = bytearray(16)
    r.prod = bytearray(16 + 2 * size)
    r.lost_n = 0
    r.reading = threading.Lock()
    r.lost = lambda: r.lost_n
    return r


def put(r, pos, data, flags=0):
    at = r.page + (pos & r.mask)
    struct.pack_into("<II", r.prod, at, len(data) | flags, 0)
    r.prod[at + 8:at + 8 + len(data)] = data
    pos += (len(data) + 8 + 7) & ~7
    struct.pack_into("<Q", r.prod, 0, pos)
    return pos


class TheReader(unittest.TestCase):
    def test_each_record_once_stops_at_a_busy_one_and_skips_discarded(self):
        r = fake_ring()
        pos = put(r, 0, b"A" * 8)
        pos = put(r, pos, b"B" * 8, bpfring.DISCARD_BIT)
        busy = pos
        put(r, pos, b"C" * 8, bpfring.BUSY_BIT)
        self.assertEqual(r.drain(), [b"A" * 8])
        self.assertEqual(struct.unpack_from("<Q", r.cons, 0)[0], busy)
        self.assertEqual(r.drain(), [])                               # sigue a medio escribir
        struct.pack_into("<II", r.prod, r.page + (busy & r.mask), 8, 0)
        self.assertEqual(r.drain(), [b"C" * 8])
        self.assertEqual(r.drain(), [])


class TheDispatch(unittest.TestCase):
    def test_by_kind_and_the_lost_ones(self):
        r = fake_ring(128)
        d = bpfring.Dispatcher(r)
        self.addCleanup(d.stop)
        got, lost = [], []
        d.on(bpfring.KIND_CGROUP_ATTACH, got.append)
        d.on_lost(lost.append)
        pos = put(r, 0, struct.pack("<I", bpfring.KIND_CGROUP_ATTACH) + b"x" * 4)
        put(r, pos, struct.pack("<I", 99) + b"y" * 4)                 # nadie lo atiende: se salta
        d.dispatch()
        self.assertEqual(got, [struct.pack("<I", 1) + b"x" * 4])
        self.assertEqual(lost, [])
        r.lost_n = 3
        d.dispatch()
        d.dispatch()
        self.assertEqual(lost, [3])                                    # una vez por cambio
        d.on_lost(lost.append, key=1)
        d.on_lost(lost.append, key=1)                                  # el mismo otra vez: no queda dos veces
        r.lost_n = 4
        d.dispatch()
        self.assertEqual(lost, [3, 4, 4])                              # el primero (sin clave) y el de la clave 1

    def test_a_handler_that_fails_does_not_stop_it(self):
        r = fake_ring(128)
        d = bpfring.Dispatcher(r)
        self.addCleanup(d.stop)
        seen = []
        d.on(1, lambda raw: (_ for _ in ()).throw(RuntimeError("roto")))
        d.on(2, seen.append)
        pos = put(r, 0, struct.pack("<I", 1) + b"a" * 4)
        put(r, pos, struct.pack("<I", 2) + b"b" * 4)
        d.dispatch()
        self.assertEqual(len(seen), 1)

    def test_a_failure_of_the_wait_or_the_dispatch_does_not_end_it(self):
        """Un fallo de select o de dispatch se apunta (vitals.swallowed) y, a los RETRY_S, sigue esperando: el hilo del
        ringbuf no muere con él."""
        from arx.modules import vitals
        rd, wr = os.pipe()
        self.addCleanup(os.close, rd)
        self.addCleanup(os.close, wr)
        r = fake_ring()
        r.fileno = lambda: rd
        d = bpfring.Dispatcher(r)
        self.addCleanup(d.stop)
        waits = iter([OSError(5, "Input/output error"), [rd], [rd], [d.wake[0]]])
        calls, swallowed = [], []

        def select(rl, wl, xl):
            got = next(waits)
            if isinstance(got, BaseException):
                raise got
            return got, [], []

        def dispatch():
            calls.append(1)
            if len(calls) == 2:
                d.stop_ev.set()
            if len(calls) == 1:
                raise ValueError("un registro roto")
        d.dispatch = dispatch
        with mock.patch.object(bpfring.select, "select", select), mock.patch.object(bpfring, "RETRY_S", 0), \
                mock.patch.object(vitals, "swallowed", lambda where, err: swallowed.append((where, type(err).__name__))):
            t = threading.Thread(target=d.loop, daemon=True)
            t.start()
            t.join(5)
        self.assertFalse(t.is_alive(), "sale con su aviso de parar, no antes")
        self.assertEqual(len(calls), 2, "despacha otra vez tras el fallo")
        self.assertEqual(swallowed, [("bpfring.loop", "OSError"), ("bpfring.loop", "ValueError")])

    def test_the_thread_waits_without_a_timeout_and_leaves_when_stopped(self):
        rd, wr = os.pipe()
        self.addCleanup(os.close, rd)
        self.addCleanup(os.close, wr)
        r = fake_ring()
        r.fileno = lambda: rd
        d = bpfring.Dispatcher(r)
        calls = []
        d.dispatch = lambda: calls.append(os.read(rd, 1))
        self.assertTrue(d.start("arx-prueba"))
        time.sleep(0.2)
        self.assertEqual(calls, [])                                    # en reposo, nada
        os.write(wr, b"1")
        for _ in range(50):
            if calls:
                break
            time.sleep(0.01)
        self.assertEqual(calls, [b"1"])
        d.stop()
        self.assertFalse(d.thread.is_alive())
        self.assertNotIn("arx-prueba", [t.name for t in threading.enumerate()])


class VM(ByteVM):
    def __init__(self, *a, full=False, **kw):
        super().__init__(*a, **kw)
        self.full, self.out = full, []

    def helper(self, n, r):
        if n == bpfring.HELPER_RINGBUF_OUTPUT:
            if self.full:
                return (-28) & self.M64                                # -ENOSPC
            self.out.append(bytes(self.mem.get(r[2] + i, 0) for i in range(r[3])))
            return 0
        return super().helper(n, r)


class TheEmit(unittest.TestCase):
    def run_emit(self, full):
        maps, keys = {"ring": 3, "lost": 4}, {"ring": 4, "lost": 4}
        tables = {"lost": {struct.pack("<I", 0): struct.pack("<Q", 5)}}
        vm = VM(maps, tables, keys, 77, full=full)
        code = bpflsm.assemble([bpflsm.st_w(10, -16, bpfring.KIND_CGROUP_ATTACH), bpflsm.st_w(10, -12, 42),
                                bpflsm.st_w(10, -8, 0), bpflsm.st_w(10, -4, 0),
                                *bpfring.emit(3, 4, -16, 16), bpflsm.mov_imm(0, 0), bpflsm.exit_()])
        self.assertEqual(vm.run(code, 0x1000), "allow")
        return vm

    def test_to_the_ring(self):
        vm = self.run_emit(False)
        self.assertEqual(vm.out, [struct.pack("<IIII", 1, 42, 0, 0)])

    def test_when_it_is_full_it_is_counted(self):
        vm = self.run_emit(True)
        self.assertEqual(vm.out, [])
        heap_vals = [vm.get(a, 8) for a in range(0x900000, vm.heap, 64)]
        self.assertEqual(heap_vals, [6])                               # 5 de antes + 1


if __name__ == "__main__":
    unittest.main()
