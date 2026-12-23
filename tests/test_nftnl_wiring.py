"""M5.5 · Arx lee los sets dinámicos (`denied`, `novel`, `seen`, `seenp`, `scan`, `watched`) por netlink y no lanza `nft`.

La paridad es lo que importa: lo que salía del texto de `nft list set` (con el cgroup como ruta si existe y como número si no)
sale igual del netlink, y si el kernel no contesta se vuelve a `nft` sin que nadie lo note.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import test_nftnl as nl  # noqa: E402

from arx import runcmd  # noqa: E402
from arx.modules import nftnl  # noqa: E402


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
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
        _isolate(self)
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
                                 (sensors.subprocess, "run", run), (runcmd, "tool", lambda c: "/usr/sbin/nft"),
                                 (profile, "_live_cgroups", lambda fresh=False: dict(self.NAMES))):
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


class DeadCgroupsAreCleanedByNetlink(Wiring):
    """`nft` no sabe escribir el número de un cgroup muerto («cgroupv2 path fails», tampoco en un set plano): lo muerto se
    borra por netlink con la clave en bruto que dio el volcado."""

    def setUp(self):
        super().setUp()
        self.deleted = []

        def delete(name, items, table="arx", family=nftnl.NFPROTO_INET):
            self.deleted.append((name, list(items)))
            return []
        patch = mock.patch.object(nftnl, "delete_elements", delete)
        patch.start()
        self.addCleanup(patch.stop)

    def plain(self, *ids):
        return [elem(struct.pack("=Q", i)) for i in ids]

    def ok_key(self, cg, v6=False, order=">Q"):
        import ipaddress
        addr = ipaddress.IPv6Address("2a01:4ff:ff00::").packed if v6 else ipaddress.IPv4Address("10.0.0.0").packed
        return struct.pack(order, cg) + b"\x06\0\0\0" + addr + b"\x01\xbb\0\0"

    def ok_element(self, key, end=None):
        return {"key": key, "key_end": end or key, "timeout_ms": None, "expires_ms": None}

    def test_only_the_ids_that_no_longer_exist_are_deleted(self):
        for name in ("watched2", "watched_obs", "seen_ports"):
            self.sets[name] = self.plain(370, 4242)
        self.p._cleanup_dead()
        self.assertEqual(sorted((n, k) for n, k in self.deleted if n in ("watched2", "watched_obs", "seen_ports")),
                         [("seen_ports", [struct.pack("=Q", 4242)]), ("watched2", [struct.pack("=Q", 4242)]),
                          ("watched_obs", [struct.pack("=Q", 4242)])])
        self.assertEqual([c for c in self.spawned if "delete" in c], [])        # ni un `nft`

    def test_nothing_is_deleted_when_every_cgroup_is_alive(self):
        for name in ("watched2", "watched_obs", "seen_ports"):
            self.sets[name] = self.plain(370)
        self.p._cleanup_dead()
        self.assertEqual([d for d in self.deleted if d[0] in ("watched2", "watched_obs", "seen_ports")], [])

    def test_without_a_map_of_the_live_cgroups_nothing_is_deleted_by_netlink(self):
        """cgroupfs ilegible: sin mapa todo parecería muerto, y se borraría hasta lo vivo."""
        self.sets["watched2"] = self.plain(370, 805)
        with mock.patch.object(self.p, "_live_cgroups", lambda fresh=False: {}):
            self.p._cleanup_dead()
        self.assertEqual(self.deleted, [])

    def test_a_cgroup_born_after_the_sweeps_map_was_taken_is_not_taken_for_dead(self):
        """El mapa de cgroups vivos que se memoiza al empezar el barrido no sirve para decidir quién murió: un servicio que se
        reinició después y ya se fijó en `watched2` parecería muerto, y se le quitaría el corte (hasta 5 minutos)."""
        for name in ("watched2", "watched_obs", "seen_ports"):
            self.sets[name] = self.plain(370, 4242)
        self.sets["ok4"] = [self.ok_element(self.ok_key(4242))]
        old, now = dict(self.NAMES), {**self.NAMES, 4242: "system.slice/restarted.service"}
        with mock.patch.object(self.p, "_live_cgroups", lambda fresh=False: dict(now if fresh else old)):
            self.p._cleanup_dead()
        self.assertEqual(self.deleted, [])

    def test_the_sets_are_read_before_looking_at_which_cgroups_exist(self):
        """Lo anotado después de mirar cgroupfs no está en lo leído: así nada nuevo puede parecer de un muerto."""
        order = []
        real = nftnl.set_elements
        patch = mock.patch.object(nftnl, "set_elements", lambda name, *a, **k: (order.append(("read", name)), real(name))[1])
        patch.start()
        self.addCleanup(patch.stop)

        def live(fresh=False):
            order.append(("scan", fresh))
            return dict(self.NAMES)
        self.sets.update({n: [] for n in ("ok4", "ok6", "watched2", "watched_obs", "seen_ports")})
        with mock.patch.object(self.p, "_live_cgroups", live):
            self.p._cleanup_dead()
        scans = [i for i, o in enumerate(order) if o[0] == "scan"]
        reads = [i for i, o in enumerate(order) if o[0] == "read"]
        self.assertEqual(len(scans), 1, order)
        self.assertEqual(order[scans[0]], ("scan", True))
        self.assertTrue(reads and max(reads) < scans[0], order)

    def test_the_allow_sets_go_with_the_key_and_the_end_of_the_range(self):
        for name, v6 in (("ok4", False), ("ok6", True)):
            dead, live = self.ok_key(4242, v6), self.ok_key(370, v6)
            self.sets[name] = [self.ok_element(dead, dead[:-4] + b"\xff\xff\0\0"), self.ok_element(live)]
        self.p._cleanup_dead()
        got = {n: k for n, k in self.deleted if n in ("ok4", "ok6")}
        self.assertEqual(set(got), {"ok4", "ok6"})
        for name, v6 in (("ok4", False), ("ok6", True)):
            (item,) = got[name]
            self.assertEqual(item[0], self.ok_key(4242, v6))
            self.assertEqual(len(item), 2)

    def test_a_live_allow_rule_is_not_deleted_whichever_way_its_id_is_read(self):
        """El id va en orden de red en estos sets; si en algún kernel fuera el nativo, leerlo mal NO debe parecer un muerto
        (borraría el permiso de un servicio vivo y lo cortaría)."""
        self.sets["ok4"] = [self.ok_element(self.ok_key(370, order=order)) for order in (">Q", "<Q")]
        self.p._cleanup_dead()
        self.assertEqual([d for d in self.deleted if d[0] == "ok4"], [])

    def test_an_element_of_another_shape_is_left_alone(self):
        odd = self.ok_key(4242) + b"\0\0\0\0"
        self.sets["ok4"] = [self.ok_element(odd), self.ok_element(b"x" * 8)]
        self.p._cleanup_dead()
        self.assertEqual([d for d in self.deleted if d[0] == "ok4"], [])

    def test_through_nft_a_failed_delete_is_not_repeated_for_the_rest(self):
        """Sin netlink: nft no puede con el número de un cgroup muerto; un intento por set, no un proceso por elemento."""
        for name in ("watched2", "ok4"):
            self.sets[name] = None
        listing = 'elements = { "system.slice/ssh.service", 4242, 4243, 4244 }'
        calls = []

        def run(argv, **k):
            calls.append(list(argv))

            class R:
                returncode = 1 if argv[1:3] == ["delete", "element"] else 0
                stderr = ""
                stdout = listing if argv[1:3] == ["list", "set"] else ""
            return R()
        with mock.patch.object(self.p.subprocess, "run", run):
            self.p._cleanup_dead()
        self.assertEqual(len([c for c in calls if c[1:3] == ["delete", "element"] and c[5] == "watched2"]), 1)


class WhatWasReadIsRemovedByItsRawKey(Wiring):
    """`_forget_read`: lo leído se quita con la clave en bruto de cada elemento (también el de un cgroup muerto), y solo lo leído."""

    def setUp(self):
        super().setUp()
        self.deleted = []
        self.refuse = []                  # claves que el borrado por netlink deja ahí

        def delete(name, items, table="arx", family=nftnl.NFPROTO_INET):
            self.deleted.append((name, list(items)))
            stay = [i for i in items if i in self.refuse]
            self.sets[name] = [e for e in self.sets.get(name, []) if e["key"] not in items or e["key"] in stay]
            return stay
        patch = mock.patch.object(nftnl, "delete_elements", delete)
        patch.start()
        self.addCleanup(patch.stop)
        self.nft = []

        def run(argv, **k):
            self.nft.append(list(argv))

            class R:
                returncode, stdout, stderr = 0, "", ""
            return R()
        patch = mock.patch.object(self.p.subprocess, "run", run)
        patch.start()
        self.addCleanup(patch.stop)

    def keys(self):
        return nl.egress(370, 6, "93.184.216.34", 443), nl.egress(9999, 6, "1.2.3.4", 22)

    def test_the_raw_keys_of_what_was_read_are_deleted_in_one_call_and_no_nft_runs(self):
        a, b = self.keys()
        self.sets["seen4"] = [elem(a), elem(b)]
        found = self.p._elements("seen4")
        self.p._forget_read("seen4", found)
        self.assertEqual(self.deleted, [("seen4", [a, b])])
        self.assertEqual(self.sets["seen4"], [])
        self.assertEqual([c for c in self.nft if "delete" in c], [])

    def test_what_arrived_after_the_read_is_not_removed(self):
        a, b = self.keys()
        self.sets["seen4"] = [elem(a)]
        found = self.p._elements("seen4")
        self.sets["seen4"].append(elem(b))                   # el kernel lo anota entre la lectura y el borrado
        self.p._forget_read("seen4", found)
        self.assertEqual(self.deleted, [("seen4", [a])])
        self.assertEqual([e["key"] for e in self.sets["seen4"]], [b])

    def test_what_was_removed_is_not_read_again_in_the_same_sweep(self):
        a, b = self.keys()
        self.sets["seen4"] = [elem(a), elem(b)]
        self.sc.begin_sweep()
        found = self.p._elements("seen4")
        self.assertEqual(len(found), 2)
        self.p._forget_read("seen4", found)
        self.assertEqual(self.p._elements("seen4"), [])

    def test_the_ports_go_the_same_way(self):
        a, b = port_key(370, 17, 3478), port_key(9999, 6, 443)
        self.sets["seenp4"] = [elem(a), elem(b)]
        found = self.p._elements_ports("seenp4")
        self.p._forget_read("seenp4", found, self.p._port_element_key)
        self.assertEqual(self.deleted, [("seenp4", [a, b])])

    def test_what_netlink_leaves_goes_to_nft_only_if_it_has_a_path(self):
        a, b = self.keys()                                     # a: servicio vivo (ruta); b: cgroup muerto (número)
        self.sets["seen4"] = [elem(a), elem(b)]
        self.refuse = [a, b]
        self.p._forget_read("seen4", self.p._elements("seen4"))
        deletes = [c for c in self.nft if "delete" in c]
        self.assertEqual(len(deletes), 1)
        self.assertIn("system.slice/ssh.service", " ".join(deletes[0]))
        self.assertNotIn("9999", " ".join(deletes[0]))

    def test_if_netlink_cannot_delete_nft_takes_over_with_the_paths(self):
        a, b = self.keys()
        self.sets["seen4"] = [elem(a), elem(b)]
        found = self.p._elements("seen4")
        with mock.patch.object(nftnl, "delete_elements", lambda *args, **kw: None):
            self.p._forget_read("seen4", found)
        deletes = [c for c in self.nft if "delete" in c]
        self.assertEqual(len(deletes), 1)
        self.assertNotIn("9999", " ".join(deletes[0]))        # el número de un cgroup muerto no se le pide a nft

    def test_what_was_read_by_nft_has_no_raw_key_and_goes_by_nft(self):
        self.sets["seen4"] = None
        text = 'elements = { "system.slice/ssh.service" . tcp . 93.184.216.34 . 443, 9999 . tcp . 1.2.3.4 . 22 }'
        calls = []

        def run(argv, **k):
            calls.append(list(argv))

            class R:
                returncode, stderr = 0, ""
                stdout = text if argv[1:3] == ["list", "set"] else ""
            return R()
        with mock.patch.object(self.p.subprocess, "run", run):
            found = self.p._elements("seen4")
            self.assertEqual([getattr(e, "raw", None) for e in found], [None, None])
            self.p._forget_read("seen4", found)
        deletes = [c for c in calls if c[1:3] == ["delete", "element"]]
        self.assertEqual(len(deletes), 1)
        self.assertNotIn("9999", " ".join(deletes[0]))
        self.assertEqual(self.deleted, [])

    def test_nothing_read_nothing_deleted(self):
        self.p._forget_read("seen4", [])
        self.assertEqual((self.deleted, self.nft), ([], []))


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
        with mock.patch.object(runcmd, "tool", lambda c: None):
            self.assertEqual(self.s._scan_from_nft(), {"203.0.113.7": {22}})


class TheLiveCgroups(unittest.TestCase):
    """`{id: ruta}` de los cgroups de nivel 2, una vez por barrido."""

    def test_the_names_come_from_the_directories_two_levels_down(self):
        from arx.modules import profile
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "system.slice", "ssh.service", "sub"))
        os.makedirs(os.path.join(root, "user.slice", "user-1000.slice"))
        open(os.path.join(root, "cgroup.controllers"), "w").close()
        open(os.path.join(root, "system.slice", "cpu.max"), "w").close()
        with mock.patch.object(profile, "CGROUP_ROOT", root):
            names = profile._live_cgroups()
        want = {os.stat(os.path.join(root, "system.slice", "ssh.service")).st_ino: "system.slice/ssh.service",
                os.stat(os.path.join(root, "user.slice", "user-1000.slice")).st_ino: "user.slice/user-1000.slice"}
        self.assertEqual(names, want)

    def test_fresh_looks_again_even_inside_a_sweep(self):
        """Quién ha MUERTO no se decide con un mapa tomado al empezar el barrido: `fresh` se salta la memoria."""
        from arx.modules import profile, sweepcache
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "a.slice", "x.service"))
        with mock.patch.object(profile, "CGROUP_ROOT", root):
            sweepcache.begin_sweep()
            self.addCleanup(sweepcache.end_sweep)
            before = profile._live_cgroups()
            os.makedirs(os.path.join(root, "a.slice", "late.service"))
            self.assertEqual(profile._live_cgroups(), before)                # lo memoizado, como siempre
            fresh = profile._live_cgroups(fresh=True)
        self.assertEqual(len(before), 1)
        self.assertEqual(sorted(fresh.values()), ["a.slice/late.service", "a.slice/x.service"])

    def test_a_missing_hierarchy_is_an_empty_map(self):
        from arx.modules import profile
        with mock.patch.object(profile, "CGROUP_ROOT", "/no/existe"):
            self.assertEqual(profile._live_cgroups(), {})

    def test_it_is_read_once_per_sweep(self):
        from arx.modules import profile, sweepcache
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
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
