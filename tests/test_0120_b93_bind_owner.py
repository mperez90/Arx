"""B93 (señuelo, rc9): «UDP 22800 de root, abrió y cerró antes del barrido, sin dueño» → alto y el puerto bloqueado una
hora. Era el propio Arx: el bind de prueba a los 65.535 puertos de rootcheck, visto por el vigía de puertos (otro
hilo, cada 2 s) mientras el socket de prueba vivía.

Dos arreglos, de lo exacto a lo general:
  1. Cada socket de prueba apunta su inodo; el vigía no toma por oyente uno de ellos durante la pasada (y su gracia).
     Desde otro proceso (arx triage con el guardián en marcha) no se sondea UDP: lo hace el guardián. Sin marcas en
     disco que un atacante con root pudiera escribir para esconder sus oyentes.
  2. Con el LSM bpf, el gate apunta en el kernel quién hace cada bind (bindtrace): un oyente que se cerró antes de
     verle dueño lo tiene igual; si es de Arx no se avisa, si no, se avisa con su nombre, su unidad y su cuenta. Un
     puerto escondido por un rootkit sale con quién lo abrió.
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bindtrace, guard, portwatch, rootcheck, selfprotect  # noqa: E402


class ProbeWindow(unittest.TestCase):
    def setUp(self):
        saved = dict(rootcheck._probe), set(rootcheck._probe_inodes)
        self.addCleanup(lambda: (rootcheck._probe.update(saved[0]), rootcheck._probe_inodes.clear(),
                                 rootcheck._probe_inodes.update(saved[1])))
        rootcheck._probe.update(active=False, until=0.0)
        rootcheck._probe_inodes.clear()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_a_probe_socket_is_ours_only_during_the_pass_and_its_grace(self):
        rootcheck._probe_inodes.add(777)
        rootcheck._probe["active"] = True
        self.assertTrue(rootcheck.own_probe(777))
        self.assertFalse(rootcheck.own_probe(778))
        rootcheck._probe.update(active=False, until=time.time() + 5)
        self.assertTrue(rootcheck.own_probe(777))
        rootcheck._probe["until"] = time.time() - 1
        self.assertFalse(rootcheck.own_probe(777))   # pasada la gracia, ese número ya no dice nada

    def proc(self):
        proc = os.path.join(self.tmp, "proc")
        os.makedirs(os.path.join(proc, "net"), exist_ok=True)
        for n in ("tcp", "tcp6", "udp", "udp6"):
            with open(os.path.join(proc, "net", n), "w") as f:
                f.write("  sl  local_address\n")
        return proc

    def test_check_ports_opens_the_window_while_it_binds_and_closes_it_after(self):
        seen = []

        def busy(proto, port):
            seen.append(rootcheck._probe["active"])
            return False
        rootcheck.check_ports(self.proc(), busy=busy, ports=range(1, 5))
        self.assertTrue(seen and all(seen))
        self.assertFalse(rootcheck._probe["active"])
        self.assertGreater(rootcheck._probe["until"], time.time())

    def test_no_mark_on_disk_that_root_could_forge(self):
        self.assertFalse(hasattr(rootcheck, "probing"))
        self.assertFalse(hasattr(rootcheck, "PROBE_MARK"))

    def test_tcp_only_probe(self):
        probed = []
        rootcheck.check_ports(self.proc(), busy=lambda proto, p: probed.append(proto) or False, ports=range(1, 5),
                              udp=False)
        self.assertEqual(set(probed), {"tcp"})

    def test_triage_leaves_udp_to_a_running_guard(self):
        from arx.modules import triage
        calls = []
        with mock.patch.object(rootcheck, "check_hooks", lambda: []), \
                mock.patch.object(rootcheck, "check_processes", lambda: []), \
                mock.patch.object(rootcheck, "check_bpf", lambda: []), \
                mock.patch.object(rootcheck, "check_ports", lambda udp=True: calls.append(udp) or []):
            up = triage.rootkits(guard_up=True)
            down = triage.rootkits(guard_up=False)
        self.assertEqual(calls, [False, True])
        self.assertEqual([f["kind"] for f in up], ["rootkit_port_udp_guard"])
        self.assertEqual(up[0]["sev"], "info")
        self.assertEqual(down, [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "el bind de prueba, en Linux")
    def test_the_udp_probe_notes_its_own_socket(self):
        rootcheck._busy("udp", 1)   # sin root el bind falla, pero el socket ya se apuntó antes
        self.assertEqual(len(rootcheck._probe_inodes), 1)


class Watcher(unittest.TestCase):
    """El vigía: lo de la sonda propia no es un oyente; lo que se cerró sin dueño lo tiene por el registro de bind."""

    def setUp(self):
        portwatch.take()
        portwatch.set_known(["tcp 22 all"])
        self.udp = {}
        self.owner = {}
        for name, val in (("listening", lambda: {}), ("listening_udp", lambda: dict(self.udp)),
                          ("_owner", lambda inode: dict(self.owner)),
                          ("udp_item", lambda h, p: f"udp {p} all")):
            p = mock.patch.object(portwatch, name, val)
            p.start()
            self.addCleanup(p.stop)
        saved = dict(rootcheck._probe), set(rootcheck._probe_inodes)
        self.addCleanup(lambda: (rootcheck._probe.update(saved[0]), rootcheck._probe_inodes.clear(),
                                 rootcheck._probe_inodes.update(saved[1])))
        rootcheck._probe.update(active=False, until=0.0)
        rootcheck._probe_inodes.clear()
        self.bound = None
        p = mock.patch.object(portwatch, "_bind_owner", lambda proto, port: self.bound)
        p.start()
        self.addCleanup(p.stop)

    def see(self, port, inode, uid=0):
        prev = portwatch.poll(None)
        self.udp[("udp", "::", port, inode)] = uid
        portwatch.poll(prev)
        return portwatch.take()

    def test_b93_our_own_probe_socket_is_not_a_listener(self):
        rootcheck._probe_inodes.add(9001)
        rootcheck._probe["active"] = True
        self.assertEqual(self.see(22800, 9001), [])

    def test_the_same_socket_outside_the_pass_is_noted(self):
        rootcheck._probe_inodes.add(9001)
        got = self.see(22800, 9001)
        self.assertEqual([r["item"] for r in got], ["udp 22800 all"])

    def test_a_vanished_socket_bound_by_arx_is_not_noted(self):
        self.bound = {"pid": 4321, "comm": "arx", "arx": True}
        self.assertEqual(self.see(22800, 9002), [])

    def test_a_vanished_socket_gets_its_owner_from_the_kernel_bind_record(self):
        self.bound = {"pid": 5555, "comm": "knockd", "uid": 0, "ago_s": 1.2, "alive": False,
                      "session_uid": 1000, "user": "ana", "arx": False}
        got = self.see(40000, 9003)
        self.assertEqual(len(got), 1)
        r = got[0]
        self.assertEqual((r["pid"], r["exe"], r["cgroup"]), (5555, "[knockd]", "/user.slice/user-1000.slice"))
        self.assertEqual(r["bind"]["comm"], "knockd")
        f = guard._closed_listeners(got, set())[0]
        self.assertEqual(f["sev"], "high")                    # cerró sin poder comprobarse: sigue siendo alto
        self.assertEqual(f["target"]["pid"], 5555)
        self.assertIn("registro de bind del kernel", f["detail"])
        self.assertIn("[knockd]", f["detail"])

    def test_a_live_owner_in_proc_needs_no_bind_record(self):
        self.owner = {"pid": 77, "exe": "/usr/sbin/named"}
        self.bound = {"pid": 1, "comm": "x", "arx": True}      # no se pregunta: ya hay dueño
        got = self.see(5353, 9004)
        self.assertEqual(got[0]["pid"], 77)


class Gate(unittest.TestCase):
    def test_the_key_is_type_and_port_as_the_kernel_reads_it(self):
        # 22800 = 0x5910, en memoria 59 10 → u16 little-endian 0x1059; UDP = 2
        self.assertEqual(bindtrace.key("udp", 22800), struct.pack("<I", (2 << 16) | 0x1059))
        self.assertEqual(bindtrace.key("tcp", 22), struct.pack("<I", (1 << 16) | 0x1600))

    def test_decode(self):
        v = struct.pack("<QQQQQ", 9_000_000_000, (321 << 32) | 322, (0 << 32) | 0, 42, socket.AF_INET6) + \
            b"nc\0".ljust(16, b"\0")
        r = bindtrace.decode(v, 10_000_000_000)
        self.assertEqual((r["pid"], r["tid"], r["uid"], r["cg2"], r["family"], r["comm"], r["ago_s"]),
                         (321, 322, 0, 42, "ipv6", "nc", 1.0))

    def test_the_program_assembles(self):
        insns = bindtrace.program({"sock": 0, "address": 1, "type": 4}, 5)
        self.assertEqual(len(insns) % 8, 0)
        self.assertGreater(len(insns) // 8, 30)

    def test_settings(self):
        self.assertTrue(bindtrace.settings({})["enabled"])
        self.assertFalse(bindtrace.settings({"ports": {"bind_trace": "off"}})["enabled"])

    def test_describe_does_not_trust_a_reused_pid(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        os.makedirs(os.path.join(tmp, "77"))
        with open(os.path.join(tmp, "77", "comm"), "w") as f:
            f.write("bash\n")
        with mock.patch("arx.modules.modguard.unit_of", lambda cg: None), \
                mock.patch("arx.modules.modguard.session_uid", lambda cg: None):
            r = bindtrace.describe({"pid": 77, "comm": "knockd", "cg2": 0}, proc=tmp)
        self.assertFalse(r["alive"])
        self.assertNotIn("exe", r)

    def test_the_keeper_answers_who_bound_a_port(self):
        k = selfprotect.Keeper({})
        self.assertFalse(k._bind_owner("udp", 1)["ok"])        # sin el programa cargado lo dice
        fake = mock.Mock()
        fake.owner.return_value = {"pid": 4321, "uid": 0, "cg2": 0, "comm": "arx", "ago_s": 0.5}
        k.bt = fake
        with mock.patch.object(selfprotect, "arx_procs", lambda: {4321: 1}), \
                mock.patch.object(bindtrace, "describe", lambda rec: dict(rec, alive=True)):
            r = k._bind_owner("udp", 22800)
        self.assertTrue(r["ok"])
        self.assertTrue(r["owner"]["arx"])
        self.assertEqual(fake.owner.call_args.kwargs["fresh_s"], bindtrace.FRESH_S)
        fake.owner.return_value = None
        self.assertEqual(k._bind_owner("tcp", 8080, any_age=True), {"ok": True, "owner": None})
        self.assertEqual(fake.owner.call_args.kwargs["fresh_s"], float("inf"))


class HiddenPort(unittest.TestCase):
    def test_a_hidden_port_says_who_bound_it(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        proc = os.path.join(tmp, "proc")
        os.makedirs(os.path.join(proc, "net"))
        for n in ("tcp", "tcp6", "udp", "udp6"):
            with open(os.path.join(proc, "net", n), "w") as f:
                f.write("  sl  local_address\n")
        with mock.patch.object(rootcheck, "PROC", proc), \
                mock.patch.object(rootcheck, "_binder",
                                  lambda proto, p: {"pid": 666, "comm": "reptile", "uid": 0, "ago_s": 3600.0}), \
                mock.patch.object(rootcheck.time, "sleep", lambda s: None):
            out = rootcheck.check_ports(proc, busy=lambda proto, p: (proto, p) == ("tcp", 31337), ports=range(1, 40000))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["target"]["bound_by"]["comm"], "reptile")
        self.assertIn("reptile (pid 666, uid 0) hace 3600 s", out[0]["detail"])


if __name__ == "__main__":
    unittest.main()
