"""rc9 · rootkits y malware con root por vista cruzada (punto 2 de Mauricio): lo que un rootkit tiene que falsear por
varios caminos a la vez, y dónde no le cuadra.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import rootcheck  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.proc = os.path.join(self.root, "proc")
        self.sys = os.path.join(self.root, "sys")
        os.makedirs(os.path.join(self.proc, "sys", "kernel"))
        os.makedirs(os.path.join(self.sys, "module"))
        saved = {k: (dict(v) if isinstance(v, dict) else v) for k, v in rootcheck._state.items()}
        self.addCleanup(lambda: rootcheck._state.update(saved))
        rootcheck._state.update(taint=None, seen_mod_taints={}, bpf_seen={})

    def write(self, rel, text):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def taint(self, value):
        self.write("proc/sys/kernel/tainted", f"{value}\n")

    def module(self, name, taint=""):
        self.write(f"sys/module/{name}/taint", taint + "\n")


class Taint(Base):
    def test_a_module_that_hides_at_once_leaves_its_mark_with_no_owner(self):
        self.taint(0)
        self.module("ext4")
        self.assertEqual(rootcheck.check_taint(self.proc, self.sys), [])
        self.taint(1 << 12 | 1 << 13)                    # O y E: Diamorphine se carga y se borra de la lista
        out = rootcheck.check_taint(self.proc, self.sys)
        self.assertEqual(sorted((f["kind"], f["sev"], f["target"]["letter"]) for f in out),
                         [("rootkit_taint", "crit", "E"), ("rootkit_taint", "crit", "O")])
        self.assertIn("módulo del núcleo escondido", out[0]["detail"])

    def test_a_visible_module_explains_its_mark(self):
        self.taint(0)
        rootcheck.check_taint(self.proc, self.sys)
        self.taint(1 << 12)
        self.module("vboxdrv", "OE")                      # visible y con su marca: es el detector de módulos el que avisa
        self.write("proc/modules", "vboxdrv 4096 0 - Live 0x0 (OE)\n")
        self.assertEqual(rootcheck.check_taint(self.proc, self.sys), [])

    def test_one_left_in_sys_module_but_gone_from_the_list_explains_nothing(self):
        self.taint(0)
        self.write("proc/modules", "ext4 4096 0 - Live 0x0\n")
        rootcheck.check_taint(self.proc, self.sys)
        self.taint(1 << 12 | 1 << 13)
        self.module("diamorphine", "OE")                  # sigue en /sys/module, fuera de /proc/modules
        self.assertEqual(sorted(f["target"]["letter"] for f in rootcheck.check_taint(self.proc, self.sys)), ["E", "O"])

    def test_what_was_already_there_at_start_is_a_suspicion_not_an_alarm(self):
        self.taint(1 << 12)
        out = rootcheck.check_taint(self.proc, self.sys)
        self.assertEqual([(f["sev"], f["target"]["letter"]) for f in out], [("med", "O")])
        self.assertEqual(rootcheck.check_taint(self.proc, self.sys), [])   # y no se repite como nuevo

    def test_marks_that_are_not_from_modules_never_count(self):
        self.taint(0)
        rootcheck.check_taint(self.proc, self.sys)
        self.taint(1 << 9 | 1 << 7)                      # W (un aviso) y D (un oops): no son de un módulo
        self.assertEqual(rootcheck.check_taint(self.proc, self.sys), [])


    def test_the_modules_are_read_only_when_a_mark_has_no_owner_yet(self):
        """rc12 (CPU en reposo): leer la marca de cada módulo en cada barrido costaba ~12 ms en Debian 13. Solo hace
        falta cuando el kernel lleva una marca de módulo que nada visto explica todavía."""
        reads = []
        real = rootcheck.module_taints
        with mock.patch.object(rootcheck, "module_taints", lambda *a: reads.append(1) or real(*a)):
            self.taint(0)
            for _ in range(3):
                self.assertEqual(rootcheck.check_taint(self.proc, self.sys), [])
            self.assertEqual(len(reads), 0)                 # sin marcas de módulo: nada que explicar
            self.taint(1 << 12)
            self.module("vboxdrv", "OE")
            self.write("proc/modules", "vboxdrv 4096 0 - Live 0x0 (OE)\n")
            self.assertEqual(rootcheck.check_taint(self.proc, self.sys), [])
            self.assertEqual(len(reads), 1)                 # la marca nueva: se busca su dueño
            for _ in range(3):
                self.assertEqual(rootcheck.check_taint(self.proc, self.sys), [])
            self.assertEqual(len(reads), 1)                 # ya explicada: no se relee
            self.taint(1 << 12 | 1 << 13 | 1 << 0)          # P además: sin dueño visto → se lee y avisa
            out = rootcheck.check_taint(self.proc, self.sys)
            self.assertEqual(len(reads), 2)
            self.assertEqual([f["target"]["letter"] for f in out], ["P"])


class Hooks(Base):
    ENABLED = (
        "__x64_sys_getdents64 (1) R I \ttramp: 0xffffffffc0a01000 (fh_ftrace_thunk+0x0/0x30 [kovid]) "
        "->fh_ftrace_thunk+0x0/0x30 [kovid]\n"
        "tcp4_seq_show (1) R I \ttramp: 0xffffffffc0a02000 (hook+0x0/0x20 [vboxguest])\n"
        "filldir64 (1) R \ttramp: 0xffffffffc0a03000 (kprobe_ftrace_handler+0x0/0x1a0) ->kprobe_ftrace_handler\n"
        "bpf_lsm_bprm_check_security (1) R I D \tdirect-->bpf_trampoline_6442+0x0\n"
        "__x64_sys_execve (1) R \ttramp: 0xffffffffc0a04000 (falco_probe+0x0/0x40 [falco])\n"
        "proc_pid_readdir (1) R I \ttramp: 0xffffffffc0a05000 (0xffffffffc0b31230) ->0xffffffffc0b31230\n")

    def test_a_hook_on_what_lists_processes_files_or_connections(self):
        self.write("proc/modules", "vboxguest 4096 0 - Live 0x0 (OE)\nfalco 4096 0 - Live 0x0 (OE)\n")
        out = rootcheck.check_hooks(self.sys, enabled=self.ENABLED, probes="", proc_root=self.proc)
        got = sorted((f["target"]["func"], f["sev"]) for f in out)
        # kovid no está en la lista: crítico; vboxguest sí (alto); el kprobe del administrador, alto; Arx y execve, no
        self.assertEqual(got, [("__x64_sys_getdents64", "crit"), ("filldir64", "high"), ("proc_pid_readdir", "crit"),
                               ("tcp4_seq_show", "high")])   # proc_pid_readdir: un dueño sin nombre (escondido)

    def test_without_a_hook_on_a_hiding_function_the_modules_are_not_read(self):
        """rc12 (CPU en reposo): check_hooks leía la marca de cada módulo en cada barrido para saber cuáles se ven; solo
        hace falta para juzgar un gancho en una función que esconde."""
        reads = []
        real = rootcheck.module_taints
        with mock.patch.object(rootcheck, "module_taints", lambda *a: reads.append(1) or real(*a)):
            self.assertEqual(rootcheck.check_hooks(self.sys, enabled="", probes="", proc_root=self.proc), [])
            harmless = "tcp_v4_connect (1) R I \ttramp: 0xffffffffc0a01000 (hook+0x0/0x20 [tracer])\n"
            self.assertEqual(rootcheck.check_hooks(self.sys, enabled=harmless, probes="", proc_root=self.proc), [])
            self.assertEqual(reads, [])
            out = rootcheck.check_hooks(self.sys, enabled=self.ENABLED, probes="", proc_root=self.proc)
            self.assertEqual(len(reads), 1)                 # con uno que esconde, sí (una vez)
            self.assertEqual(next(f["sev"] for f in out if f["target"]["module"] == "kovid"), "crit")

    def test_kprobes_on_hiding_functions(self):
        probes = ("ffffffff81234567  k  __x64_sys_kill+0x0    [FTRACE]\n"
                  "ffffffff81234999  k  tcp_v4_connect+0x0    [FTRACE]\n")
        out = rootcheck.check_hooks(self.sys, enabled="", probes=probes)
        self.assertEqual([(f["kind"], f["target"]["func"]) for f in out], [("rootkit_hook", "__x64_sys_kill")])


class Processes(Base):
    def test_running_but_missing_from_the_listing(self):
        cg = os.path.join(self.root, "cg")
        for d, pids in (("", "1\n"), ("system.slice/x.service", "120\n121\n"), ("user.slice", "4242\n")):
            os.makedirs(os.path.join(cg, d), exist_ok=True)
            with open(os.path.join(cg, d, "cgroup.procs"), "w") as f:
                f.write(pids)
        for pid in (1, 120, 121, 4242):
            self.write(f"proc/{pid}/comm", "sshd\n" if pid == 4242 else "x\n")
        listing = lambda: ["1", "120", "121", "self", "sys"]     # noqa: E731 - 4242 no sale al listar /proc
        out = rootcheck.check_processes(self.proc, cg, listing=listing, raw=lambda: ["1", "120", "121"])
        self.assertEqual([(f["target"]["pid"], f["target"]["kernel"], f["sev"]) for f in out], [(4242, True, "crit")])
        self.assertIn("dentro del núcleo", out[0]["detail"])
        out = rootcheck.check_processes(self.proc, cg, listing=listing, raw=lambda: ["1", "120", "121", "4242"])
        self.assertFalse(out[0]["target"]["kernel"])          # la llamada al sistema sí lo lista: una librería
        self.assertIn("librería", out[0]["detail"])

    def test_one_that_just_ended_or_just_started_is_not_hidden(self):
        cg = os.path.join(self.root, "cg")
        os.makedirs(cg)
        with open(os.path.join(cg, "cgroup.procs"), "w") as f:
            f.write("1\n77\n88\n")
        self.write("proc/1/comm", "init\n")
        self.write("proc/88/comm", "nuevo\n")                 # 77 ya murió (sin /proc/77)
        calls = iter([["1"], ["1", "88"]])                    # 88 nació entre las dos lecturas
        out = rootcheck.check_processes(self.proc, cg, listing=lambda: next(calls), raw=lambda: ["1", "88"])
        self.assertEqual(out, [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "getdents64 es de Linux")
    def test_the_raw_system_call_lists_like_the_library(self):
        d = os.path.join(self.root, "dir")
        os.makedirs(d)
        for n in ("a", "b", ".oculto"):
            open(os.path.join(d, n), "w").close()
        self.assertEqual(sorted(rootcheck._getdents64(d)), sorted(os.listdir(d)))


class Bpf(unittest.TestCase):
    def test_helper_calls_are_offsets_from_the_call_base(self):
        syms = {"__bpf_call_base": 0xffffffff81200000, "bpf_probe_write_user": 0xffffffff81234560,
                "bpf_send_signal": 0xffffffff81200100, "bpf_override_return": 0xffffffff81299990}
        calls = [0x34560, 0x100, 0x5, 0x34560]
        self.assertEqual(rootcheck.helper_names(calls, syms), ["bpf_probe_write_user", "bpf_send_signal"])
        self.assertEqual(rootcheck.helper_names(calls, {}), [])

    def test_a_dangerous_program_and_one_hidden_from_the_kernel_list(self):
        saved = dict(rootcheck._state)
        self.addCleanup(lambda: rootcheck._state.update(saved))
        rootcheck._state["bpf_seen"] = {}
        infos = {7: {"id": 7, "type": "kprobe", "name": "hide_pid", "uid": 0, "calls": [0x34560]},
                 8: {"id": 8, "type": "lsm", "name": "arx_exec", "uid": 0, "calls": []}}
        syms = {"__bpf_call_base": 0xffffffff81200000, "bpf_probe_write_user": 0xffffffff81234560}
        with mock.patch.object(rootcheck, "bpf_prog_ids", lambda: [7, 8]), \
                mock.patch.object(rootcheck, "bpf_prog_info", lambda i: infos[i]), \
                mock.patch.object(rootcheck, "kallsyms", lambda names: syms), \
                mock.patch.object(rootcheck, "bpf_held", lambda: {8: [111], 31: [4242], 32: [111]}), \
                mock.patch.object(rootcheck, "_read", lambda p, limit=0: "ebpfkit\n" if "4242" in p else ""):
            out = rootcheck.check_bpf(own_pids={111})
        got = sorted((f["sev"], f["kind"], str(f["target"].get("name") or f["target"].get("prog_id"))) for f in out)
        # el que escribe memoria de otros (crit) y el 31, abierto por un proceso pero no en la lista del kernel; el
        # 32, oculto pero abierto solo por el propio Arx, no
        self.assertEqual(got, [("crit", "rootkit_bpf", "31"), ("crit", "rootkit_bpf", "hide_pid")])
        with mock.patch.object(rootcheck, "bpf_prog_ids", lambda: [7, 8]), \
                mock.patch.object(rootcheck, "bpf_prog_info", lambda i: self.fail("ya visto")):
            self.assertEqual(rootcheck.check_bpf(held=False), [])

    def test_one_loaded_or_closed_while_it_looks_is_not_hidden(self):
        """systemd carga y suelta programas al arrancar un servicio: la lista del núcleo se vuelve a pedir."""
        saved = dict(rootcheck._state)
        self.addCleanup(lambda: rootcheck._state.update(saved))

        def look(lists, helds):
            rootcheck._state["bpf_seen"] = {7: {}}
            lists, helds = list(lists), list(helds)
            with mock.patch.object(rootcheck, "bpf_prog_ids", lambda: lists.pop(0)), \
                    mock.patch.object(rootcheck, "bpf_held", lambda: helds.pop(0)):
                return [f["target"]["prog_id"] for f in rootcheck.check_bpf(own_pids={111})]
        self.assertEqual(look([[7], [7, 9]], [{9: [1]}, {9: [1]}]), [], "cargado después de la primera lista")
        self.assertEqual(look([[7], [7]], [{9: [1]}, {}]), [], "ya cerrado")
        self.assertEqual(look([[7], None], [{9: [1]}, {9: [1]}]), [], "sin lista, la próxima vez")
        self.assertEqual(look([[7], [7]], [{9: [1]}, {9: [1]}]), [9])

    def test_the_maps_arx_keeps_there_are_not_asked_for(self):
        """Los programas y los enlaces, sí; de los mapas que Arx deja clavados no se pide ni el descriptor."""
        from arx.modules import execscript, kshield, unitchain, unithome
        maps = {*kshield.Lineage.MAPS, *unitchain.MAPS}
        todo = [execscript.Kept]
        while todo:
            c = todo.pop()
            maps |= set(c.MAPS)
            todo += c.__subclasses__()
        self.assertIn(unithome.Homes, execscript.Kept.__subclasses__())
        self.assertEqual({p.rpartition("/")[2] for p in kshield.pinned_maps()}, maps | {m + "-new" for m in maps})
        links = set(kshield.LINEAGE_LINKS + kshield.TRACKER_LINKS)
        asked = []
        # el valor que guarda arx-tpm-lock se abre una sola vez, y es para el gate; su guarda sí se mira
        lock = ["arx-sec-tpm-half", "arx-sec-tpm-half-count", "arx-sec-tpm-half-link"]
        tree = [("/sys/fs/bpf", ["arx"], ["other", "cgmap", *lock]), (kshield.PIN_DIR, [], sorted(maps | links))]
        with mock.patch.object(rootcheck.fswalk, "tree", lambda root, limit: iter(tree)), \
                mock.patch.object(rootcheck, "_pinned_fd", lambda path: asked.append(path) or (_ for _ in ()).throw(OSError(1, "x"))):
            rootcheck.bpf_pinned()
        self.assertEqual(set(asked), {"/sys/fs/bpf/other", "/sys/fs/bpf/cgmap", "/sys/fs/bpf/arx-sec-tpm-half-link"} | {f"{kshield.PIN_DIR}/{n}" for n in links})

    def test_what_is_pinned_is_opened_to_read_and_a_link_as_the_kernel_gives_it(self):
        flags = []

        def bpf(answers):
            def call(cmd, a):
                flags.append(struct.unpack_from("<I", a, 12)[0])
                r = answers.pop(0)
                if isinstance(r, OSError):
                    raise r
                return r
            return call
        with mock.patch.object(rootcheck, "_bpf", bpf([OSError(errno.EINVAL, "link"), 7])):
            self.assertEqual((rootcheck._pinned_fd("/x"), flags), (7, [8, 0]))
        with mock.patch.object(rootcheck, "_bpf", bpf([OSError(errno.EPERM, "no"), 7])), self.assertRaises(PermissionError):
            rootcheck._pinned_fd("/x")
        self.assertEqual(flags, [8, 0, 8])


class Ports(Base):
    def test_a_taken_port_no_socket_list_shows(self):
        self.write("proc/net/tcp", "  sl  local_address rem_address\n"
                                   "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n")
        self.write("proc/net/tcp6", "  sl  local_address\n")
        self.write("proc/net/udp", "  sl  local_address\n   0: 3500007F:0035 00000000:0000 07\n")
        self.write("proc/net/udp6", "  sl  local_address\n")
        taken = {("tcp", 22), ("tcp", 31337), ("udp", 53), ("udp", 6000)}
        out = rootcheck.check_ports(self.proc, busy=lambda proto, p: (proto, p) in taken, ports=range(1, 40000))
        self.assertEqual(sorted((f["target"]["proto"], f["target"]["port"]) for f in out),
                         [("tcp", 31337), ("udp", 6000)])
        self.assertTrue(all(f["sev"] == "crit" for f in out))

    @unittest.skipUnless(sys.platform.startswith("linux"), "el bind de prueba, en Linux")
    def test_the_probe_sees_a_listener(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen()
        self.addCleanup(s.close)
        self.assertTrue(rootcheck._busy("tcp", s.getsockname()[1]))


class Rhythm(Base):
    def test_light_every_sweep_medium_every_5_minutes_deep_at_random(self):
        calls = []
        with mock.patch.object(rootcheck, "check_taint", lambda: calls.append("taint") or []), \
                mock.patch.object(rootcheck, "check_hooks", lambda: calls.append("hooks") or []), \
                mock.patch.object(rootcheck, "check_processes", lambda: calls.append("procs") or []), \
                mock.patch.object(rootcheck, "check_bpf", lambda **k: calls.append(("bpf", k.get("held", True))) or []), \
                mock.patch.object(rootcheck, "check_ports", lambda: calls.append("ports") or []), \
                mock.patch.object(rootcheck, "_pids", lambda: []):
            rootcheck._state.update(medium_at=0.0, deep_next=0.0)
            rootcheck.sweep(now=1000.0)
            self.assertEqual(calls[:4], ["taint", "hooks", "procs", ("bpf", True)])
            calls.clear()
            rootcheck.sweep(now=1060.0)
            self.assertEqual(calls, ["taint", "hooks", ("bpf", False)])
            calls.clear()
            rootcheck.sweep(now=1061.0, force="deep")
            self.assertIn("ports", calls)
            nxt = rootcheck._state["deep_next"]
            self.assertTrue(1061.0 + rootcheck.DEEP_MIN_S <= nxt <= 1061.0 + rootcheck.DEEP_MAX_S)


if __name__ == "__main__":
    unittest.main()


class HiddenProcessContainment(unittest.TestCase):
    """rc10 (4d): el proceso escondido se congela en su scope (el congelador no pasa por el kill() enganchado)."""

    def setUp(self):
        from arx.modules import response
        self.r = response
        for name, val in (("_is_linux_root", lambda: True),):
            p = mock.patch.object(response, name, val)
            p.start()
            self.addCleanup(p.stop)

    def test_it_is_unequivocal_and_contained_by_its_birth(self):
        f = {"kind": "rootkit_process", "sev": "crit", "detail": "x",
             "target": {"pid": 4242, "start": 777, "exe": "/tmp/.x/kworkerd", "kernel": True}}
        self.assertTrue(self.r.unequivocal(f))
        seen = {}
        with mock.patch.object(self.r, "_contain_process", lambda t, fi: seen.update(t=t, f=fi) or ("ok", {"tool": "confine"})):
            status, revert = self.r._execute_tier1(f, {})
        self.assertEqual(seen["t"]["start"], 777)
        self.assertTrue(seen["f"]["harm"])
        self.assertEqual(revert["tool"], "confine")

    def test_without_its_birth_it_is_only_observed(self):
        f = {"kind": "rootkit_process", "sev": "crit", "detail": "x", "target": {"pid": 4242, "exe": ""}}
        with mock.patch.object(self.r, "_contain_process", side_effect=AssertionError("no debe contener")):
            status, revert = self.r._execute_tier1(f, {})
        self.assertIsNone(revert)


class ListenersByTwoPaths(Base):
    """rc10: sock_diag frente a /proc/net: un oyente que el núcleo reconoce por un camino y /proc esconde."""

    def test_a_listener_hidden_from_proc_is_found(self):
        self.write("proc/net/tcp", "  sl  local_address rem_address st\n"
                   "   0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 1\n")
        self.write("proc/net/tcp6", "  sl\n")
        out = rootcheck.check_listeners(self.proc, diag=lambda: {22, 31337})
        self.assertEqual([f["target"]["port"] for f in out], [31337])
        self.assertEqual(out[0]["kind"], "rootkit_port")

    def test_same_view_is_quiet_and_unreadable_is_quiet(self):
        self.write("proc/net/tcp", "  sl\n   0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 1\n")
        self.write("proc/net/tcp6", "  sl\n")
        self.assertEqual(rootcheck.check_listeners(self.proc, diag=lambda: {22}), [])
        self.assertEqual(rootcheck.check_listeners(self.proc, diag=lambda: None), [])
