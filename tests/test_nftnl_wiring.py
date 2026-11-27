"""M5.5 · Arx lee los sets dinámicos (`denied`, `novel`, `seen`, `seenp`, `scan`, `watched`) por netlink y no lanza `nft`.

La paridad es lo que importa: lo que salía del texto de `nft list set` (con el cgroup como ruta si existe y como número si no)
sale igual del netlink, y si el kernel no contesta se vuelve a `nft` sin que nadie lo note.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import test_nftnl as nl  # noqa: E402

from arx.modules import nftnl  # noqa: E402


def _isolate():
    d = tempfile.mkdtemp()
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    return d


def elem(key):
    return {"key": key, "key_end": None, "timeout_ms": None, "expires_ms": 1000}


def port_key(cg, proto, port):
    return struct.pack("=Q", cg) + bytes([proto]) + b"\0\0\0" + struct.pack("!H", port) + b"\0\0"


class Wiring(unittest.TestCase):
    NAMES = {370: "system.slice/ssh.service", 805: "system.slice/nginx.service"}

    def setUp(self):
        _isolate()
        from arx.modules import profile, sensors, sweepcache
        self.p, self.s, self.sc = profile, sensors, sweepcache
        self.sets = {}             # nombre → lista de elementos, nftnl.ABSENT o None
        self.asked, self.spawned = [], []

        def set_elements(name, table="arx", family=nftnl.NFPROTO_INET):
            self.asked.append(name)
            return self.sets.get(name, nftnl.ABSENT)

        def run(argv, **k):
            self.spawned.append(list(argv))

            class R:
                returncode, stdout, stderr = 1, "", ""
            return R()
        for obj, name, value in ((nftnl, "set_elements", set_elements), (profile.subprocess, "run", run),
                                 (sensors.subprocess, "run", run), (sensors.shutil, "which", lambda c: "/usr/sbin/nft"),
                                 (profile, "_live_cgroups", lambda: dict(self.NAMES))):
            patch = mock.patch.object(obj, name, value, create=True)
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.sc.end_sweep)


class EgressSets(Wiring):

    def test_denied_seen_and_novel_come_from_the_kernel_with_the_names_nft_would_print(self):
        for name in ("denied4", "seen4", "novel4"):
            self.sets[name] = [elem(nl.egress(370, 6, "93.184.216.34", 443)), elem(nl.egress(805, 17, "8.8.8.8", 53))]
            self.assertEqual(sorted(self.p._elements(name)),
                             sorted([("system.slice/ssh.service", "tcp", "93.184.216.34", 443),
                                     ("system.slice/nginx.service", "udp", "8.8.8.8", 53)]), name)
        self.assertEqual(self.spawned, [])

    def test_a_cgroup_that_no_longer_exists_comes_out_as_a_number_like_in_nft(self):
        self.sets["denied4"] = [elem(nl.egress(9999, 6, "1.2.3.4", 22))]
        self.assertEqual(self.p._elements("denied4"), [("9999", "tcp", "1.2.3.4", 22)])

    def test_ipv6(self):
        self.sets["denied6"] = [elem(nl.egress(370, 6, "2001:db8::1", 8443, v6=True))]
        self.assertEqual(self.p._elements("denied6"), [("system.slice/ssh.service", "tcp", "2001:db8::1", 8443)])

    def test_a_set_that_does_not_exist_is_empty_as_when_nft_failed(self):
        self.assertEqual(self.p._elements("denied4"), [])
        self.assertEqual(self.spawned, [])

    def test_an_element_that_is_not_what_arx_wrote_is_left_out(self):
        self.sets["denied4"] = [elem(b"basura"), elem(nl.egress(370, 6, "1.2.3.4", 22))]
        self.assertEqual(len(self.p._elements("denied4")), 1)

    def test_when_the_kernel_does_not_answer_nft_is_used_and_the_answer_is_the_same(self):
        self.sets["denied4"] = None
        text = 'elements = { "system.slice/ssh.service" . tcp . 93.184.216.34 . 443 expires 3h }'

        def run(argv, **k):
            self.spawned.append(list(argv))

            class R:
                returncode, stdout, stderr = 0, "set denied4 {\n" + text + "\n}\n", ""
            return R()
        with mock.patch.object(self.p.subprocess, "run", run):
            self.assertEqual(self.p._elements("denied4"), [("system.slice/ssh.service", "tcp", "93.184.216.34", 443)])
        self.assertEqual(self.spawned[0][:4], ["nft", "list", "set", "inet"])

    def test_the_sets_that_stay_with_nft_are_not_asked_to_the_kernel(self):
        """ok4/6 (intervalos con claves concatenadas) siguen por `nft`."""
        self.p._elements("ok4")
        self.assertNotIn("ok4", self.asked)
        self.assertTrue(self.spawned)

    def test_the_same_set_is_read_once_per_sweep(self):
        self.sets["denied4"] = [elem(nl.egress(370, 6, "1.2.3.4", 22))]
        self.sc.begin_sweep()
        for _ in range(4):
            self.p._elements("denied4")
        self.assertEqual(self.asked.count("denied4"), 1)

    def test_what_was_read_before_a_change_of_the_kernel_is_read_again(self):
        self.sets["denied4"] = [elem(nl.egress(370, 6, "1.2.3.4", 22))]
        self.sc.begin_sweep()
        self.p._elements("denied4")
        self.p._nft("delete", "element", "inet", "arx", "denied4", "{ x }")
        self.sets["denied4"] = []
        self.assertEqual(self.p._elements("denied4"), [])

    def test_a_failed_read_is_not_remembered(self):
        self.sets["denied4"] = None
        self.sc.begin_sweep()
        self.p._elements("denied4")
        self.p._elements("denied4")
        self.assertEqual(self.asked.count("denied4"), 2)

    def test_outside_a_sweep_it_is_always_asked(self):
        self.sets["denied4"] = []
        self.p._elements("denied4")
        self.p._elements("denied4")
        self.assertEqual(self.asked.count("denied4"), 2)


class PortSets(Wiring):

    def test_seenp(self):
        self.sets["seenp4"] = [elem(port_key(370, 17, 3478)), elem(port_key(9999, 6, 443))]
        self.assertEqual(sorted(self.p._elements_ports("seenp4")),
                         [("9999", "tcp", 443), ("system.slice/ssh.service", "udp", 3478)])
        self.assertEqual(self.spawned, [])

    def test_seenp_through_nft_when_the_kernel_does_not_answer(self):
        self.sets["seenp4"] = None

        def run(argv, **k):
            class R:
                returncode, stderr = 0, ""
                stdout = '{ "system.slice/ssh.service" . udp . 3478 expires 1d }'
            return R()
        with mock.patch.object(self.p.subprocess, "run", run):
            self.assertEqual(self.p._elements_ports("seenp4"), [("system.slice/ssh.service", "udp", 3478)])


class WatchedMembers(Wiring):

    def test_the_live_cgroups_in_the_set(self):
        self.sets["watched2"] = [elem(struct.pack("=Q", 370)), elem(struct.pack("=Q", 805)), elem(struct.pack("=Q", 9999))]
        self.assertEqual(self.p._watched_members(), {"system.slice/ssh.service", "system.slice/nginx.service"})
        self.assertEqual(self.spawned, [])

    def test_an_empty_set_is_the_empty_set_and_an_absent_one_is_unknown(self):
        self.sets["watched2"] = []
        self.assertEqual(self.p._watched_members(), set())
        del self.sets["watched2"]
        self.assertIsNone(self.p._watched_members())

    def test_without_an_answer_nft_decides(self):
        self.sets["watched2"] = None

        def run(argv, **k):
            class R:
                returncode, stderr = 0, ""
                stdout = 'elements = { "system.slice/ssh.service" }'
            return R()
        with mock.patch.object(self.p.subprocess, "run", run):
            self.assertEqual(self.p._watched_members(), {"system.slice/ssh.service"})


class DeadCgroupsAreCleanedByNumber(Wiring):

    def test_only_the_ids_that_no_longer_exist_are_deleted(self):
        deleted = []
        for name in ("watched2", "watched_obs", "seen_ports"):
            self.sets[name] = [elem(struct.pack("=Q", 370)), elem(struct.pack("=Q", 4242))]
        with mock.patch.object(self.p, "_nft", lambda *a: deleted.append(a) or True):
            self.p._cleanup_dead()
        self.assertEqual(sorted(a[4] for a in deleted if a[0] == "delete" and a[4] in ("watched2", "watched_obs", "seen_ports")),
                         ["seen_ports", "watched2", "watched_obs"])
        self.assertTrue(all(a[5] == "{ 4242 }" for a in deleted if a[4] in ("watched2", "watched_obs", "seen_ports")))

    def test_nothing_is_deleted_when_every_cgroup_is_alive(self):
        deleted = []
        for name in ("watched2", "watched_obs", "seen_ports"):
            self.sets[name] = [elem(struct.pack("=Q", 370))]
        with mock.patch.object(self.p, "_nft", lambda *a: deleted.append(a) or True):
            self.p._cleanup_dead()
        self.assertEqual([a for a in deleted if a[4] in ("watched2", "watched_obs", "seen_ports")], [])


class TheScanTrail(Wiring):

    def key4(self, ip, port):
        import ipaddress
        return ipaddress.IPv4Address(ip).packed + struct.pack("!H", port) + b"\0\0"

    def key6(self, ip, port):
        import ipaddress
        return ipaddress.IPv6Address(ip).packed + struct.pack("!H", port) + b"\0\0"

    def test_the_trail_comes_from_the_kernel(self):
        self.sets["scan4"] = [elem(self.key4("203.0.113.7", 22)), elem(self.key4("203.0.113.7", 9001)),
                              elem(self.key4("198.51.100.2", 80))]
        self.sets["scan6"] = [elem(self.key6("2001:db8::7", 80))]
        self.assertEqual(self.s._scan_from_nft(), {"203.0.113.7": {22, 9001}, "198.51.100.2": {80}, "2001:db8::7": {80}})
        self.assertEqual(self.spawned, [])

    def test_no_table_yet_is_none_so_the_caller_degrades_to_procfs(self):
        self.assertIsNone(self.s._scan_from_nft())

    def test_empty_sets_are_a_trail_without_hits(self):
        self.sets["scan4"], self.sets["scan6"] = [], []
        self.assertEqual(self.s._scan_from_nft(), {})

    def test_one_of_the_two_sets_is_enough(self):
        self.sets["scan4"] = [elem(self.key4("203.0.113.7", 22))]
        self.assertEqual(self.s._scan_from_nft(), {"203.0.113.7": {22}})

    def test_when_the_kernel_does_not_answer_nft_is_used(self):
        self.sets["scan4"], self.sets["scan6"] = None, None

        def run(argv, **k):
            self.spawned.append(list(argv))

            class R:
                returncode, stderr = 0, ""
                stdout = "elements = { 172.18.0.3 . 22 timeout 10m, 172.18.0.3 . 9001 }"
            return R()
        with mock.patch.object(self.s.subprocess, "run", run):
            hits = self.s._scan_from_nft()
        self.assertEqual(hits, {"172.18.0.3": {22, 9001}})
        self.assertEqual(len(self.spawned), 2)

    def test_without_nft_installed_the_kernel_can_still_be_asked(self):
        self.sets["scan4"] = [elem(self.key4("203.0.113.7", 22))]
        with mock.patch.object(self.s.shutil, "which", lambda c: None):
            self.assertEqual(self.s._scan_from_nft(), {"203.0.113.7": {22}})


class TheLiveCgroups(unittest.TestCase):
    """`{id: ruta}` de los cgroups de nivel 2, una vez por barrido."""

    def test_the_names_come_from_the_directories_two_levels_down(self):
        from arx.modules import profile
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "system.slice", "ssh.service", "sub"))
        os.makedirs(os.path.join(root, "user.slice", "user-1000.slice"))
        open(os.path.join(root, "cgroup.controllers"), "w").close()
        open(os.path.join(root, "system.slice", "cpu.max"), "w").close()
        with mock.patch.object(profile, "CGROUP_ROOT", root):
            names = profile._live_cgroups()
        want = {os.stat(os.path.join(root, "system.slice", "ssh.service")).st_ino: "system.slice/ssh.service",
                os.stat(os.path.join(root, "user.slice", "user-1000.slice")).st_ino: "user.slice/user-1000.slice"}
        self.assertEqual(names, want)

    def test_a_missing_hierarchy_is_an_empty_map(self):
        from arx.modules import profile
        with mock.patch.object(profile, "CGROUP_ROOT", "/no/existe"):
            self.assertEqual(profile._live_cgroups(), {})

    def test_it_is_read_once_per_sweep(self):
        from arx.modules import profile, sweepcache
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "a.slice", "x.service"))
        calls = []
        real = os.scandir

        def counting(path):
            calls.append(path)
            return real(path)
        with mock.patch.object(profile, "CGROUP_ROOT", root), mock.patch.object(profile.os, "scandir", counting):
            sweepcache.begin_sweep()
            self.addCleanup(sweepcache.end_sweep)
            for _ in range(5):
                profile._live_cgroups()
        self.assertEqual(len(calls), 2)       # la raíz y un slice, una vez


if __name__ == "__main__":
    unittest.main()
