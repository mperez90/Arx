"""0.1.3 · tracehooks: los programas BPF que deciden o cambian lo que contesta el núcleo, y de quién son.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, bpflsm, exeid, fusefence, nethooks, ownprogs, rawsock, rootcheck, selfprotect  # noqa: E402
from arx.modules import tracehooks as th  # noqa: E402

FUNCS = {11: "bpf_lsm_file_open", 12: "security_file_open", 13: "__x64_sys_openat", 14: "should_failslab", 15: "bpf_lsm_bprm_check_security",
         16: "hid_bpf_device_event", 17: "__hid_bpf_tail_call", 900: ""}


def tracing(prog, how, func, link=1):
    return struct.pack("<7I", th.LINK_TRACING, link, prog, 0, how, 1, func).ljust(256, b"\0")


def cgroup(prog, how, link=1):
    return struct.pack("<4IQI", th.LINK_CGROUP, link, prog, 0, 77, how).ljust(256, b"\0")


def btf(functions, first=1):
    """Un BTF con un entero, una estructura de dos campos y esas funciones."""
    strs, types = b"\0int\0s\0a\0b\0", struct.pack("<IIII", 1, 1 << 24, 4, 32) + struct.pack("<III", 5, 4 << 24 | 2, 8)
    types += struct.pack("<III", 7, 1, 0) + struct.pack("<III", 9, 1, 32)
    for name in functions:
        types += struct.pack("<III", len(strs), 12 << 24, 1)
        strs += name.encode() + b"\0"
    return struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(types), len(types), len(strs)) + types + strs


ARX_BPF_IDS = selfprotect.arx_bpf_ids


class Kernel(unittest.TestCase):
    def setUp(self):
        self.progs, self.held, self.pins, self.owners, self.pkg, self.infos = {}, {}, {}, {}, {}, []
        self.asked = {"held": 0}
        self.sets = {th.SET: {}}
        self.added, self.adopted = [], []

        def held(*_a, **k):
            self.assertTrue(k.get("links"))
            self.asked["held"] += 1
            return self.held
        self.patch(rootcheck, "bpf_prog_info", lambda i: self.progs.get(i))
        self.patch(rootcheck, "bpf_held", held)
        self.patch(rootcheck, "bpf_pinned", lambda *a: self.pins)
        self.patch(selfprotect, "arx_bpf_ids", lambda: {90})
        self.patch(rawsock, "_owner", lambda p, *a: self.owners.get(p))
        self.patch(rawsock, "packaged", lambda of: self.pkg.get(of["pid"], False))
        self.patch(baseline, "update_items", lambda key, add=(), remove=(): self.added.extend(add))
        self.patch(baseline, "adopt_items", lambda key, items: self.adopted.append((key, sorted(items))))
        for p in (mock.patch.dict(rootcheck._state, bpf_seen=self.progs, bpf_told=set()), mock.patch.dict(th._now, hooks=None),
                  mock.patch.dict(th._funcs, FUNCS, clear=True), mock.patch.dict(th._whose, clear=True)):
            p.start()
            self.addCleanup(p.stop)

    def patch(self, where, name, fn):
        p = mock.patch.object(where, name, fn)
        p.start()
        self.addCleanup(p.stop)

    def owner(self, pid, who, program, packaged=False, exe=None):
        kind, _, name = who.partition(":")
        self.owners[pid] = {"who": who, "label": {"unit": "servicio ", "image": "imagen ", "session": "sesión de "}.get(kind, "") + name,
                            "program": program, "pid": pid, "exe": exe or f"/usr/bin/{program}"}
        self.pkg[pid] = packaged

    def hook(self, prog, how, func, name, pids=(), kind="tracing", pin=None):
        self.progs[prog] = {"id": prog, "type": kind, "name": name, "tag": f"{prog:016x}", "hook": 0}
        self.infos.append(tracing(prog, how, func, link=prog))
        self.held[prog] = list(pids)
        if pin:
            self.pins[prog] = pin

    def look(self, learning=False, told=()):
        th.scan(self.infos, told)
        return th.findings(self.sets, learning)


class WhatIsHooked(Kernel):
    def test_the_links_and_the_programs_without_a_link_in_sight(self):
        seen = {4: {"type": "lsm", "hook": 15}, 5: {"type": "tracing", "hook": 12}, 7: {"type": "lsm"}}
        got = th.hooked([tracing(1, th.MODIFY_RETURN, 12), tracing(2, 24, 13), tracing(3, th.LSM_MAC, 11), cgroup(6, th.LSM_CGROUP),
                         cgroup(8, 0), struct.pack("<3I", 6, 1, 9).ljust(256, b"\0")], seen)
        self.assertEqual(got, {1: ("fmod_ret", 12), 3: ("lsm", 11), 6: ("lsm", 0), 4: ("lsm", 15), 7: ("lsm", 0)})

    def test_the_function_of_the_link_wins_and_the_program_fills_the_rest(self):
        """En 5.15 el programa no dice su función: la da el enlace. En el de un cgroup, al revés."""
        seen = {1: {"type": "lsm", "hook": 0}, 6: {"type": "lsm", "hook": 15}}
        self.assertEqual(th.hooked([tracing(1, th.LSM_MAC, 11), cgroup(6, th.LSM_CGROUP)], seen), {1: ("lsm", 11), 6: ("lsm", 15)})

    def test_the_names_from_the_btf(self):
        data = btf(["bpf_lsm_file_open", "security_file_open"])
        self.assertEqual(th.btf_functions(data, {3, 4, 77}), {3: "bpf_lsm_file_open", 4: "security_file_open", 77: ""})
        whole = bpflsm.BTF(data)
        self.assertEqual({i: whole.name(whole.types[i][0]) for i in (3, 4)}, {3: "bpf_lsm_file_open", 4: "security_file_open"})
        for bad in (b"", b"\0" * 64):
            with self.assertRaises(ValueError):
                th.btf_functions(bad, {1})

    def test_without_btf_the_place_is_unknown_and_it_is_asked_again(self):
        self.hook(1, th.MODIFY_RETURN, 501, "x")
        with mock.patch.object(bpflsm, "BTF_PATH", "/nonexistent/btf"):
            self.look()
        self.assertEqual(th.items(), ["fmod_ret ? · x (?)"])
        self.assertNotIn(501, th._funcs)

    def test_the_severity_by_what_it_decides(self):
        for how, place, sev in (("lsm", "file_open", "high"), ("lsm", "?", "high"), ("fmod_ret", "security_file_open", "high"),
                                ("fmod_ret", "__x64_sys_openat", "high"), ("fmod_ret", "__arm64_sys_openat", "high"),
                                ("fmod_ret", "should_failslab", "med"), ("fmod_ret", "module", "med")):
            self.assertEqual(th.severity(how, place), sev, (how, place))

    def test_the_programs_of_arx_are_left_out(self):
        self.hook(90, th.LSM_MAC, 11, "arx_open", kind="lsm")
        self.assertEqual(self.look(), [])
        self.assertEqual(th.items(), [])

    def test_the_ones_this_process_loaded(self):
        """El guardián también carga los suyos (los servicios de fuera, los avisos), haya gate que los publique o no."""
        with mock.patch.object(bpflsm, "loaded", set()), mock.patch.object(bpflsm, "_prog_load", lambda *a: (5, "")), \
                mock.patch.object(bpflsm, "obj_info", lambda fd, *a: struct.pack("<II32xQ", 24, 77, 5) + bytes(40)), \
                mock.patch.object(ownprogs, "_still", lambda prog, when: True):
            bpflsm.prog_load(b"", 0)
            self.assertEqual(bpflsm.loaded, {77})
            self.assertIn(77, ARX_BPF_IDS())
            self.patch(selfprotect, "arx_bpf_ids", ARX_BPF_IDS)
            self.hook(77, th.LSM_CGROUP, 11, "arx_cg2_watch", kind="lsm")
            self.assertEqual((self.look(), th.items()), ([], []))

    def test_the_status_lists_them(self):
        self.owner(7, "unit:falco.service", "falco", packaged=True)
        self.hook(1, th.LSM_MAC, 11, "open", [7], kind="lsm")
        self.look()
        self.assertEqual(rootcheck.status()["bpf_hooks"], ["lsm file_open · open (servicio falco.service)"])


class Sensors(Kernel):
    """Los sensores que hay en los servidores: con la base madura, sin un solo aviso si son de su paquete."""

    def test_the_ones_of_a_package_are_learned_without_a_word(self):
        for pid, unit, program, how, func, kind in ((7, "falco-modern-bpf.service", "falco", th.LSM_MAC, 11, "lsm"),
                                                    (8, "tetragon.service", "tetragon", th.MODIFY_RETURN, 12, "tracing"),
                                                    (9, "kubearmor.service", "kubearmor", th.LSM_MAC, 15, "lsm")):
            with self.subTest(unit):
                self.owner(pid, f"unit:{unit}", program, packaged=True)
                self.hook(pid, how, func, "enforce", [pid], kind=kind)
        self.assertEqual(self.look(), [])
        self.assertEqual(len(self.added), 3)

    def test_the_one_of_systemd(self):
        self.owner(1, "unit:init.scope", "systemd", packaged=True, exe="/usr/lib/systemd/systemd")
        self.hook(3, th.LSM_MAC, 11, "restrict_filesy", [1], kind="lsm")
        self.assertEqual(self.look(), [])
        self.hook(4, th.LSM_MAC, 15, "restrict_filesy", [1], kind="lsm")       # el mismo nombre en otro sitio no es ese
        got = self.look()
        self.assertEqual([(f["sev"], f["item"]) for f in got], [("high", "lsm bprm_check_security · restrict_filesy (unit:init.scope)")])

    def test_the_one_the_kernel_loads_when_it_boots(self):
        """HID-BPF, de Linux 6.3 a 6.10: lo carga el núcleo antes de que haya procesos."""
        self.hook(2, th.MODIFY_RETURN, 17, "hid_tail_call")
        self.assertEqual(self.look(), [])
        self.assertEqual(self.added, ["fmod_ret __hid_bpf_tail_call · hid_tail_call (kernel)"])
        self.assertEqual(th.items(), ["fmod_ret __hid_bpf_tail_call · hid_tail_call (el núcleo)"])

    def test_the_one_of_the_kernel_is_noted_while_learning_too(self):
        self.hook(2, th.MODIFY_RETURN, 17, "hid_tail_call")
        self.assertEqual(self.look(learning=True), [])
        self.assertEqual(self.added, ["fmod_ret __hid_bpf_tail_call · hid_tail_call (kernel)"])
        self.owner(8, "unit:other.service", "other")
        self.hook(30, th.LSM_MAC, 11, "gate", [8], kind="lsm")
        got = self.look(learning=True)
        self.assertEqual([(f["sev"], "hid_tail_call" in str(f)) for f in got], [("info", False)])

    def test_one_that_only_looks_like_it_is_said(self):
        self.owner(8, "unit:other.service", "other")
        for case in ((th.KERNEL_FIRST + 1, 17, "hid_tail_call", (), None), (3, 12, "hid_tail_call", (), None), (3, 17, "hid_tail", (), None),
                     (3, 17, "hid_tail_call", (8,), None), (3, 17, "hid_tail_call", (), "/sys/fs/bpf/x")):
            with self.subTest(case):
                prog, func, name, pids, pin = case
                self.infos.clear(), self.progs.clear(), self.held.clear(), self.pins.clear(), th._whose.clear()
                self.hook(prog, th.MODIFY_RETURN, func, name, pids, pin=pin)
                self.assertEqual(len(self.look()), 1)

    def test_what_systemd_keeps_for_a_service_is_of_the_service(self):
        self.owner(1, "unit:init.scope", "systemd", packaged=True)
        self.owner(8, "unit:sensor.service", "sensor")
        self.hook(3, th.LSM_MAC, 11, "gate", [1, 8], kind="lsm")
        self.assertEqual([f["item"] for f in self.look()], ["lsm file_open · gate (unit:sensor.service)"])

    def test_a_sensor_in_a_container(self):
        """Mientras se aprende se apunta; después se dice una vez, salvo que su imagen ya se aceptara."""
        self.owner(8, "image:quay.io/cilium/tetragon", "tetragon")
        self.hook(3, th.MODIFY_RETURN, 12, "generic_fmodret", [8])
        item = "fmod_ret security_file_open · generic_fmodret (image:quay.io/cilium/tetragon)"
        got = self.look(learning=True)
        self.assertEqual([(f["sev"], "item" in f) for f in got], [("info", False)])
        self.assertEqual(self.added, [item])
        got = self.look()
        self.assertEqual([(f["sev"], f["kind"], f["set"], f["item"]) for f in got], [("high", "bpf_hook_new", th.SET, item)])
        self.assertIn("arx accept", got[0]["why"])
        self.sets[th.SET] = {item: 1}
        self.assertEqual(self.look(), [])
        self.sets = {th.SET: {}, "unit_images": {"quay.io/cilium/tetragon sha256:" + "a" * 64: 1}}
        self.assertEqual(self.look(), [])

    def test_what_is_kept_does_not_change_with_the_language_nor_with_the_container(self):
        self.owner(8, "container:docker", "sensor")
        self.hook(3, th.MODIFY_RETURN, 12, "f", [8])
        items = set()
        for label in ("contenedor docker 0a1b2c", "container docker 9f8e7d"):
            self.owners[8]["label"] = label
            th._whose.clear()
            [f] = self.look()
            items.add(f["item"])
            self.assertIn(label, f["detail"])                          # lo que se lee sí lo dice
        self.assertEqual(items, {"fmod_ret security_file_open · f (container:docker)"})

    def test_a_program_already_accepted_to_load_code(self):
        self.owner(8, "unit:tetragon.service", "tetragon", exe="/usr/local/bin/tetragon")
        self.hook(3, th.MODIFY_RETURN, 12, "generic_fmodret", [8])
        self.sets["unit_programs"] = {"/usr/local/bin/tetragon sha256:" + "b" * 64: 1}
        with mock.patch.object(fusefence, "stat_proc_exe", lambda p: os.stat(__file__)), \
                mock.patch.object(exeid, "_sum", lambda path, st: self.sum):
            self.sum = "c" * 64
            self.assertEqual(len(self.look()), 1)
            self.sum = "b" * 64
            self.assertEqual(self.look(), [])

    def test_when_the_sensor_is_restarted(self):
        """Sus programas fijados quedan sin nadie que los tenga abiertos mientras vuelve: siguen siendo los suyos."""
        pin = "/sys/fs/bpf/tetragon/policy/fmod"
        self.owner(8, "unit:tetragon.service", "tetragon", packaged=True)
        self.hook(3, th.MODIFY_RETURN, 12, "generic_fmodret", [8], pin=pin)
        self.assertEqual(self.look(), [])
        self.sets[th.SET] = dict.fromkeys(self.added, 1)
        self.held[3] = []
        th._whose.clear()                                 # como tras arrancar el guardián
        self.assertEqual(self.look(), [])
        self.assertIn(pin, th.items()[0])


class WhatIsSaid(Kernel):
    def test_the_one_of_nobody(self):
        """También mientras se aprende: no se da por normal lo que no tiene dueño."""
        self.hook(3, th.MODIFY_RETURN, 13, "x")
        self.hook(4, th.LSM_MAC, 11, "y", kind="lsm", pin="/sys/fs/bpf/y")
        for learning in (True, False):
            got = self.look(learning)
            self.assertEqual([f["sev"] for f in got], ["high"])
            self.assertIn("ningún proceso lo tiene abierto", got[0]["detail"])
            self.assertEqual(got[0]["item"].split(th.SEP), ["fmod_ret __x64_sys_openat · x (?)", f"lsm file_open · y (/sys/fs/bpf/y#{4:016x})"])
        self.assertEqual(self.added, [])

    def test_the_one_a_person_put(self):
        self.owner(8, "session:ana", "bpftrace", packaged=False)
        self.hook(3, th.MODIFY_RETURN, 14, "f", [8])
        got = self.look(learning=True)
        self.assertEqual([(f["sev"], f["item"]) for f in got], [("med", "fmod_ret should_failslab · f (session:ana)")])
        self.assertIn("bpftool prog show id 3", got[0]["why"])

    def test_one_shared_with_someone_else_is_not_of_the_package(self):
        self.owner(7, "unit:falco.service", "falco", packaged=True)
        self.owner(8, "session:ana", "x")
        self.hook(3, th.LSM_MAC, 11, "open", [7, 8], kind="lsm")
        self.assertEqual([f["sev"] for f in self.look()], ["high"])

    def test_what_is_only_watched_is_not_said(self):
        """bpftrace y perf ponen fentry y fexit: miran, no deciden."""
        self.owner(8, "session:ana", "bpftrace")
        for prog, how in ((3, 24), (4, 25)):
            self.hook(prog, how, 13, "vfs_open", [8])
        self.assertEqual(self.look(), [])

    def test_while_the_packages_do_not_answer(self):
        self.owner(8, "unit:falco.service", "falco", packaged=None)
        self.hook(3, th.LSM_MAC, 11, "open", [8], kind="lsm")
        self.assertEqual(self.look(), [])
        self.assertEqual(self.look(), [])
        self.assertEqual([f["sev"] for f in self.look()], ["high"])
        self.pkg[8] = True
        th._whose.clear()
        self.assertEqual(self.look(), [])

    def test_until_the_gate_lists_its_programs_they_are_neither_learned_nor_told(self):
        self.hook(3, th.LSM_MAC, 11, "loose", kind="lsm")
        with mock.patch.object(rootcheck, "_gate_loading", return_value=True), mock.patch.object(rootcheck, "_settled", return_value=set()):
            self.assertEqual(self.look(), [])
            self.sets = {}
            self.assertEqual(self.look(), [])
        self.assertEqual(self.adopted, [])
        self.sets = {th.SET: {}}
        self.assertEqual([f["sev"] for f in self.look()], ["high"])

    def test_the_first_time_waits_to_know_whose_they_are(self):
        self.sets = {}
        self.owner(8, "unit:falco.service", "falco", packaged=None)
        self.hook(3, th.LSM_MAC, 11, "open", [8], kind="lsm")
        self.assertEqual(self.look(), [])
        self.assertEqual(self.adopted, [])
        self.pkg[8] = False
        self.hook(4, th.LSM_MAC, 11, "loose", kind="lsm")
        got = self.look()
        self.assertEqual([(f["sev"], len(f["target"]["hooks"])) for f in got], [("info", 1), ("high", 1)])
        self.assertEqual(self.adopted, [(th.SET, ["lsm file_open · open (unit:falco.service)"])])

    def test_the_ones_already_told(self):
        self.hook(3, th.LSM_MAC, 11, "open", kind="lsm")
        self.assertEqual(self.look(told={3}), [])
        self.assertEqual(len(th.items()), 1)

    def test_each_program_is_asked_about_once(self):
        self.owner(7, "unit:falco.service", "falco", packaged=True)
        self.hook(3, th.LSM_MAC, 11, "open", [7], kind="lsm")
        for _ in range(4):
            self.look()
        self.assertEqual(self.asked["held"], 1)
        self.infos.clear()
        del self.progs[3]
        self.look()
        self.assertEqual((th._whose, th.items()), ({}, []))


class OnePass(unittest.TestCase):
    def test_the_links_are_listed_once_for_both(self):
        asked = []
        with mock.patch.object(nethooks, "link_infos", lambda: asked.append(1) or [struct.pack("<6I", nethooks.LINK_XDP, 1, 5, 0, 2, 0).ljust(256, b"\0")]):
            self.assertEqual(nethooks.links(), [("xdp", 2, 5)])
            self.assertEqual(nethooks.links(nethooks.link_infos()), [("xdp", 2, 5)])
        self.assertEqual(len(asked), 2)


if __name__ == "__main__":
    unittest.main()
