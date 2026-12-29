"""rc10 · procesos que el kernel vio nacer y no ha visto morir, y que /proc no tiene (lo que esconde Singularity de
todo lo demás: /proc, cgroup.procs, la lista de hijos, kill/pidfd/getsid).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import born, rootcheck  # noqa: E402


def msg(what, a, b, c=0, d=0):
    """Un mensaje del conector: nlmsghdr (16) + cn_msg (20) + proc_event (what, cpu, ts, datos)."""
    body = struct.pack("=IIIIHH", born.CN_IDX_PROC, 1, 0, 0, 40, 0)
    body += struct.pack("=IIQ", what, 0, 123) + struct.pack("=IIII", a, b, c, d)
    return struct.pack("=IHHII", 16 + len(body), 3, 0, 0, 0) + body


class Born(unittest.TestCase):
    def setUp(self):
        born.lost(now=0)

    def test_fork_exec_exit(self):
        born.feed(msg(born.PROC_EVENT_FORK, 100, 100, 200, 200) + msg(born.PROC_EVENT_EXEC, 200, 200), now=1)
        born.feed(msg(born.PROC_EVENT_FORK, 200, 200, 201, 200), now=1)      # un hilo: no es un proceso nuevo
        self.assertTrue(born.still_alive(200))
        self.assertFalse(born.still_alive(201))
        born.feed(msg(born.PROC_EVENT_EXIT, 201, 200), now=2)                # sale un hilo: el proceso sigue
        self.assertTrue(born.still_alive(200))
        born.feed(msg(born.PROC_EVENT_EXIT, 200, 200), now=3)
        self.assertFalse(born.still_alive(200))

    def test_candidates_are_old_enough_and_absent(self):
        born.feed(msg(born.PROC_EVENT_FORK, 1, 1, 300, 300) + msg(born.PROC_EVENT_FORK, 1, 1, 301, 301), now=10)
        born.feed(msg(born.PROC_EVENT_FORK, 1, 1, 302, 302), now=14)
        got = born.candidates(now=16, exists=lambda pid: pid == 301)
        self.assertEqual(sorted(got), [300])                                 # 301 se ve; 302 es demasiado nuevo
        self.assertEqual(got[300]["parent"], 1)

    def test_lost_events_forget_everything(self):
        born.feed(msg(born.PROC_EVENT_FORK, 1, 1, 400, 400), now=1)
        born.lost(now=2)
        self.assertEqual(born.candidates(now=100, exists=lambda pid: False), {})

    def test_bounded(self):
        old = born.MAX
        born.MAX = 3
        try:
            born.feed(b"".join(msg(born.PROC_EVENT_FORK, 1, 1, p, p) for p in range(500, 510)), now=1)
            self.assertEqual(born.status()["tracked"], 3)
            self.assertTrue(born.still_alive(509))
        finally:
            born.MAX = old

    def _seen(self, d, pid, state="S"):
        os.makedirs(f"{d}/{pid}", exist_ok=True)
        with open(f"{d}/{pid}/stat", "w", encoding="ascii") as f:
            f.write(f"{pid} (sh) {state} 1 " + "0 " * 17 + "900 0 0\n")

    def test_a_process_noted_after_its_exit_is_not_taken_for_alive(self):
        """Medido con CRI-O (crictl exec): el orden que se lee de /proc llega cuando el aviso de salida ya se leyó."""
        with tempfile.TemporaryDirectory() as d:
            nobody = lambda pid: False                                       # noqa: E731
            late = time.monotonic() + 60
            born.feed(msg(born.PROC_EVENT_FORK, 1, 1, 610, 610) + msg(born.PROC_EVENT_EXIT, 610, 610))
            born.mark_box(610, "c" * 64, proc=d)                             # ya no está en /proc
            for pid, state in ((611, "S"), (612, "Z")):                      # saliendo, y sin recoger
                born.feed(msg(born.PROC_EVENT_EXIT, pid, pid) if pid == 611 else b"")
                self._seen(d, pid, state)
                born.mark_box(pid, "c" * 64, proc=d)
                self.assertEqual(born.box_of(pid), "c" * 64)                 # su linaje sí vale
            self.assertEqual(born.candidates(now=late, exists=nobody), {})
            self._seen(d, 613)
            born.mark_box(613, "c" * 64, proc=d)                             # corre: si desaparece sin avisar, se dice
            self.assertEqual(sorted(born.candidates(now=late, exists=nobody)), [613])
            born.feed(msg(born.PROC_EVENT_FORK, 1, 1, 611, 611))             # otro proceso con el mismo número
            self.assertEqual(sorted(born.candidates(now=time.monotonic() + 60, exists=nobody)), [611, 613])

    def test_garbage_does_not_break_it(self):
        born.feed(b"\x01\x00" * 7 + struct.pack("=I", 9999), now=1)
        born.feed(b"", now=1)


class Finding(unittest.TestCase):
    def setUp(self):
        born.lost(now=0)

    def test_hidden_process_is_critical(self):
        born.feed(msg(born.PROC_EVENT_FORK, 77, 77, 600, 600) + msg(born.PROC_EVENT_EXEC, 600, 600), now=0)
        got = rootcheck.check_born_hidden(exists=lambda pid: False, pause=0)
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["kind"], got[0]["sev"]), ("rootkit_process", "crit"))
        self.assertEqual(got[0]["target"]["pids"], [600])
        self.assertIn("600", got[0]["detail"])

    def test_visible_or_ended_says_nothing(self):
        born.feed(msg(born.PROC_EVENT_FORK, 77, 77, 601, 601), now=0)
        self.assertEqual(rootcheck.check_born_hidden(exists=lambda pid: True, pause=0), [])
        born.feed(msg(born.PROC_EVENT_EXIT, 601, 601), now=1)
        self.assertEqual(rootcheck.check_born_hidden(exists=lambda pid: False, pause=0), [])


if __name__ == "__main__":
    unittest.main()
