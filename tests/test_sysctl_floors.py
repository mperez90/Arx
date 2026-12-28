"""0.1.2 · sysctls: los parámetros del núcleo que Arx necesita para ver, y lo que valdrán en el próximo arranque.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import inspect  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import attack, cfgsem, events, gate, gate_cli, guard, integrity, intrusion, procsys, selfprotect, sysctls, tamper  # noqa: E402

FINE = {k: str(to or least * 8) for k, (least, to, _w) in sysctls.FLOORS.items()}


class Host(unittest.TestCase):
    """Un /proc/sys y unos sysctl.d propios."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.proc, self.wrote, self.refuse = os.path.join(self.dir, "proc"), [], None
        for p in (mock.patch.dict(os.environ, {f"ARX_{x}_DIR": os.path.join(self.dir, x.lower()) for x in ("STATE", "CONFIG", "RUN")}),
                  mock.patch.dict(selfprotect._in_force_cache, {"told": False}),
                  mock.patch.object(tamper, "PROC_SYS", self.proc), mock.patch.object(procsys, "write", self.write),
                  mock.patch.object(sysctls, "CONF_DIRS", tuple(os.path.join(self.dir, d) for d in ("etc", "run", "local", "usr"))),
                  mock.patch.object(sysctls, "CONF_LAST", os.path.join(self.dir, "sysctl.conf"))):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.dir, "state"))
        self.now(FINE)

    def now(self, values=None, **over):
        for key, value in {**(values or {}), **{k.replace("__", ".").replace("_d_", "-"): v for k, v in over.items()}}.items():
            path = os.path.join(self.proc, *key.split("."))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"{value}\n")

    def write(self, key, value):
        self.wrote.append((key, value))
        if self.refuse:
            return procsys.Wrote(False, "0", self.refuse)
        self.now({key: value})
        return procsys.Wrote(True, str(value))

    def conf(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path


class Floors(Host):
    def test_with_what_any_system_brings_nothing_is_said(self):
        self.assertEqual((sysctls.keep(), sysctls.findings(), self.wrote), ([], [], []))
        for key, (least, _to, _w) in sysctls.FLOORS.items():
            self.now({key: least})
        self.assertEqual((sysctls.keep(), sysctls.findings()), ([], []))
        self.assertFalse(os.path.exists(config.state_dir() / sysctls.STATE))

    def test_what_arx_needs_is_put_back_and_told_once(self):
        self.now({"fs.fanotify.max_user_groups": 1})
        (f,) = sysctls.findings()
        self.assertEqual(self.wrote, [("fs.fanotify.max_user_groups", 128)])
        self.assertEqual((f["kind"], f["sev"], f["fp_key"]), ("sysctl_weakened", "high", "sysctl_weakened|fs.fanotify.max_user_groups=1"))
        self.assertIn("fs.fanotify.max_user_groups estaba en 1, por debajo de 32 (cuántos programas pueden enterarse de los ficheros que se abren): "
                      "vuelve a estar en 128", f["detail"])
        self.assertNotIn("set", f)                     # ya está repuesto: no hay nada que aceptar
        self.assertEqual(sysctls.findings(), [])

    def test_the_one_that_put_it_back_may_be_the_gate(self):
        for key in ("fs.inotify.max_user_instances", "fs.inotify.max_user_watches"):
            self.now({key: 2})
        with mock.patch.object(gate, "run_service", lambda: 7):
            self.assertEqual(gate_cli.run(mock.Mock(gate_cmd="run")), 7)
        self.assertEqual(sorted(self.wrote), [("fs.inotify.max_user_instances", 128), ("fs.inotify.max_user_watches", 8192)])
        self.assertEqual([f["target"]["key"] for f in sysctls.findings()], ["fs.inotify.max_user_instances", "fs.inotify.max_user_watches"])
        self.assertEqual(len(self.wrote), 2)

    def test_the_gate_starts_even_if_it_cannot_be_looked_at(self):
        with mock.patch.object(sysctls, "keep", side_effect=OSError(5, "x")), mock.patch.object(gate, "run_service", lambda: 0):
            self.assertEqual(gate_cli.run(mock.Mock(gate_cmd="run")), 0)

    def test_one_that_cannot_be_put_back_is_said_with_why(self):
        self.now({"fs.inotify.max_queued_events": 3})
        self.refuse = "readonly"
        self.assertIn("Arx no pudo reponerlo (readonly)", sysctls.findings()[0]["detail"])
        self.assertEqual(len(sysctls.findings()), 1)   # sigue así
        for _ in range(sysctls.KEEP + 3):              # y no se acumula
            sysctls.keep()
        self.assertEqual(len(sysctls._noted()), 1)

    def test_what_limits_the_whole_server_is_only_said_and_can_be_accepted(self):
        self.now({"kernel.pid_max": 400, "kernel.threads-max": 90, "fs.file-max": 100})
        got = sysctls.findings()
        self.assertEqual([(f["sev"], f["set"], f["item"]) for f in got],
                         [("med", "sysctl", "kernel.threads-max=90"), ("med", "sysctl", "kernel.pid_max=400"), ("med", "sysctl", "fs.file-max=100")])
        self.assertEqual(self.wrote, [])
        self.assertEqual([f["item"] for f in sysctls.findings({"kernel.pid_max=400": 1, "kernel.threads-max=80": 1})],
                         ["kernel.threads-max=90", "fs.file-max=100"])

    def test_a_kernel_without_them_or_with_something_else_in_them(self):
        shutil.rmtree(os.path.join(self.proc, "fs", "fanotify"))
        self.now({"kernel.pid_max": "", "fs.file-max": "x"})
        self.assertEqual((sysctls.keep(), sysctls.findings()), ([], []))

    def test_what_was_noted_is_kept_until_it_can_be_told(self):
        self.now({"fs.fanotify.max_user_groups": 1})
        sysctls.keep()
        with mock.patch.object(config, "write_json", lambda *a, **k: False):
            self.assertEqual(sysctls.findings(), [])
        self.assertEqual(len(sysctls.findings()), 1)
        config.write_json(config.state_dir() / sysctls.STATE, {"done": [3, {"key": "x", "was": 1}, {"key": "fs.file-max", "was": "1"}]})
        self.assertEqual(sysctls.findings(), [])

    def test_they_are_not_learned_and_every_sweep_looks(self):
        self.assertFalse([i for i in tamper.sysctl_items(self.proc) if i.split("=")[0] in sysctls.FLOORS])
        for sets in ({}, {"sysctl": {"kernel.pid_max=9": 1}}):
            with self.subTest(sets), mock.patch.object(sysctls, "findings", lambda known=(): [{"kind": "k", "known": sorted(known)}]), \
                    mock.patch.object(guard.baseline, "adopt_items"):
                self.assertIn({"kind": "k", "known": sorted(sets.get("sysctl", ()))}, guard._tamper(sets, {"sets": {"sysctl": []}}))

    def test_the_guard_looks_before_it_opens_its_sensors(self):
        src = inspect.getsource(guard.run)
        self.assertLess(src.index("_quietly(sysctls.keep, [])"), src.index("sensors.available()"))

    def test_what_is_put_back_is_something_procsys_can_write(self):
        for key, (least, to, _w) in sysctls.FLOORS.items():
            if to is not None:
                self.assertTrue(to > least and procsys.WRITABLE[procsys.norm(key)](str(to)), key)


class Enough(unittest.TestCase):
    def test_hiding_the_addresses_also_from_root_is_not_better(self):
        for known, now, want in ((["1"], "2", ([], [], [])), (["2"], "1", ([], [], [])), (["0"], "2", ([], ["kernel.kptr_restrict=2"], ["kernel.kptr_restrict=0"]))):
            self.assertEqual(tamper.sysctl_check([f"kernel.kptr_restrict={v}" for v in known], [f"kernel.kptr_restrict={now}"]), want)
        found, _a, _r = tamper.sysctl_check(["kernel.kptr_restrict=1"], ["kernel.kptr_restrict=0"])
        self.assertEqual(found[0]["sev"], "med")


class Reading(Host):
    def test_the_format(self):
        text = ("# kernel.pid_max=1\n; x=1\n\nkernel.pid_max = 7\n-kernel/threads-max =  8 \nnet/ipv4/conf/eth0.1/forwarding=1\n"
                "-net.ipv4.conf.all.rp_filter\nsin igual\nkernel.core_pattern=|/usr/lib/x   %P  %u\n")
        self.assertEqual(sysctls.entries(text), [("kernel.pid_max", "7"), ("kernel.threads-max", "8"), ("net.ipv4.conf.eth0.1.forwarding", "1"),
                                                 ("net.ipv4.conf.all.rp_filter", None), ("kernel.core_pattern", "|/usr/lib/x %P %u")])
        self.assertEqual(sysctls.values(text), [("kernel.core_pattern", "|/usr/lib/x %P %u"), ("kernel.pid_max", "7"), ("kernel.threads-max", "8")])

    def test_patterns(self):
        self.assertEqual(sysctls.values("fs.protected_*=0\nfs.protected_fifos=2\n-fs.protected_regular\n"),
                         [("fs.protected_fifos", "2"), ("fs.protected_hardlinks", "0"), ("fs.protected_symlinks", "0")])
        self.assertEqual(sysctls.values("kernel.*=0"), sorted((k, "0") for k in sysctls.watched() if k.count(".") == 1 and k.startswith("kernel.")))
        self.assertEqual(sysctls.values("*=0\nkernel.yama.*=0\nkernel.yama.*=1"), [("kernel.yama.ptrace_scope", "1")])
        self.conf("etc/1.conf", "kernel.yama.*=0")
        self.conf("etc/2.conf", "kernel.y*.*=2")
        last = self.conf("etc/3.conf", "kernel.yama.*=1")                                     # de todos, el último
        self.assertEqual(sysctls.at_boot(), {"kernel.yama.ptrace_scope": ("1", last)})

    def test_a_name_with_dots_goes_with_slashes(self):
        self.assertEqual([sysctls.norm(n) for n in ("net/ipv4/conf/eth0.1/x", "net.ipv4.conf.eth0/1.x", " vm ", "a/b")],
                         ["net.ipv4.conf.eth0.1.x", "net.ipv4.conf.eth0/1.x", "vm", "a.b"])

    def test_which_file_wins(self):
        self.conf("usr/50-a.conf", "kernel.pid_max=1\nkernel.dmesg_restrict=1\nfs.suid_dumpable=2")
        self.conf("etc/50-a.conf", "kernel.pid_max=2")                                      # tapa al de /usr entero
        self.conf("run/60-b.conf", "kernel.threads-max=3\nkernel.yama.*=0")
        self.conf("usr/70-c.conf", "kernel.threads-max=4\n-kernel.yama.ptrace_scope")
        self.conf("usr/80-d.txt", "kernel.threads-max=5")
        got = sysctls.at_boot()
        self.assertEqual({k: (v, os.path.relpath(p, self.dir)) for k, (v, p) in got.items()},
                         {"kernel.pid_max": ("2", "etc/50-a.conf"), "kernel.threads-max": ("4", "usr/70-c.conf")})
        last = self.conf("sysctl.conf", "kernel.pid_max=9")
        self.assertEqual(sysctls.at_boot()["kernel.pid_max"], ("9", last))

    def test_a_file_that_cannot_be_read_or_is_too_big_is_left_out(self):
        self.conf("etc/1.conf", "kernel.pid_max=1")
        os.symlink("/no/existe", os.path.join(self.dir, "etc", "2.conf"))
        with mock.patch.object(sysctls, "CONF_MAX", 3):
            self.assertEqual(sysctls.at_boot(), {})
        self.assertEqual(sysctls.at_boot()["kernel.pid_max"][0], "1")


class NextBoot(Host):
    def setUp(self):
        super().setUp()
        self.now({"kernel.yama.ptrace_scope": 1, "kernel.randomize_va_space": 2, "fs.suid_dumpable": 0, "kernel.kptr_restrict": 1,
                  "kernel.core_pattern": "core", "kernel.modprobe": "/sbin/modprobe", "kernel.ftrace_enabled": 1})

    def change(self, after, before=None, name="etc/90-x.conf"):
        if after is not None:
            self.conf(name, after)
        parse = lambda t: None if t is None else cfgsem.analyze("sysctl_conf", t)   # noqa: E731
        return cfgsem.classify("sysctl_conf", parse(before), parse(after))

    def test_only_what_is_left_weaker_than_now(self):
        for text, sev in (("kernel.yama.ptrace_scope=0", "high"), ("kernel/yama/ptrace_scope=0", "high"), ("kernel.randomize_va_space=0", "high"),
                          ("fs.suid_dumpable=1", "med"), ("kernel.kptr_restrict=0", "med"), ("fs.fanotify.max_user_groups=4", "high"),
                          ("kernel.pid_max=300", "med"), ("kernel.ftrace_enabled=0", "high"), ("kernel.core_pattern=/tmp/core", "low"),
                          ("kernel.core_pattern=|/tmp/x %p", "high"), ("kernel.modprobe=/dev/shm/x", "high"),
                          ("fs.suid_dumpable=1\nkernel.yama.ptrace_scope=0", "high"),
                          # y lo que no: igual o más fuerte, de otro, que este núcleo no tiene, o que no se entiende
                          ("kernel.yama.ptrace_scope=1", None), ("kernel.yama.ptrace_scope=2", None), ("kernel.kptr_restrict=2", None),
                          ("vm.swappiness=1\nnet.ipv4.ip_forward=1", None), ("fs.fanotify.max_user_groups=40", None), ("kernel.pid_max=4194304", None),
                          ("kernel.dmesg_restrict=0", None), ("kernel.yama.ptrace_scope=x", None), ("", None)):
            with self.subTest(text):
                got = self.change(text)
                self.assertEqual(got and got.sev, sev)

    def test_what_is_already_like_that_is_not_left_weaker(self):
        self.now({"fs.fanotify.max_user_groups": 10, "kernel.kptr_restrict": 2, "kernel.modprobe": "/tmp/x"})
        for key, value in (("fs.fanotify.max_user_groups", "20"), ("fs.fanotify.max_user_groups", "10"), ("kernel.kptr_restrict", "1"),
                           ("kernel.modprobe", "/tmp/x")):
            self.assertIsNone(sysctls.weaker(key, value), (key, value))
        self.assertEqual((sysctls.weaker("fs.fanotify.max_user_groups", "9") or "")[0:2], ("high", "10"))

    def test_the_text_says_what_and_from_what(self):
        self.assertEqual(self.change("kernel.yama.ptrace_scope = 0").summary,
                         "la próxima vez que arranque el servidor, kernel.yama.ptrace_scope valdrá 0 (ahora 1): " + sysctls.tr(tamper.SYSCTLS["kernel.yama.ptrace_scope"][2]))

    def test_what_another_file_decides_afterwards_counts(self):
        self.conf("etc/99-z.conf", "kernel.yama.ptrace_scope=1")
        self.assertIsNone(self.change("kernel.yama.ptrace_scope=0"))
        os.unlink(os.path.join(self.dir, "etc", "99-z.conf"))
        self.conf("etc/10-a.conf", "kernel.yama.ptrace_scope=0")                              # lo que quitan deja ganar a otro más débil
        os.unlink(os.path.join(self.dir, "etc", "90-x.conf"))
        self.assertEqual(self.change(None, before="kernel.yama.ptrace_scope=1").sev, "high")

    def test_a_line_taken_out_is_a_low_note_if_nobody_else_sets_it(self):
        got = self.change("# nada", before="kernel.yama.ptrace_scope=1")
        self.assertEqual((got.sev, got.summary), ("low", "ya nada pone kernel.yama.ptrace_scope=1 al arrancar el servidor"))
        self.assertIsNone(self.change("# nada", before="kernel.yama.ptrace_scope=2"))         # no era lo que valía

    def test_the_files_are_watched(self):
        with mock.patch.object(integrity.glob, "glob", lambda p: [p.replace("*", "x")] if "sysctl" in p else []), \
                mock.patch.object(sysctls, "CONF_DIRS", ("/etc/sysctl.d", "/usr/lib/sysctl.d")), mock.patch.object(sysctls, "CONF_LAST", "/etc/sysctl.conf"):
            real = os.path.realpath
            with mock.patch.object(integrity.os.path, "realpath", lambda p: p if "sysctl" in str(p) else real(p)):
                self.assertEqual(integrity.groups()["sysctl_conf"], ["/etc/sysctl.d/x.conf", "/usr/lib/sysctl.d/x.conf", "/etc/sysctl.conf"])
        self.assertIn("sysctl_conf", integrity.GROUPS_0_1_2)
        self.assertLessEqual({"/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d"}, set(events._WHOLE))
        f = {"kind": "integrity", "sev": "high", "target": {"file": "sysctl_conf", "path": "/etc/sysctl.d/x.conf"}}
        self.assertEqual((intrusion.signal_of(f), attack.technique_ids("integrity", {"file": "sysctl_conf"})), ((intrusion.EVASION, 3), ["T1685"]))


class KernelLine(Host):
    def setUp(self):
        super().setUp()
        self.now({"kernel.yama.ptrace_scope": 1, "kernel.randomize_va_space": 2})
        self.lsm = self.conf("lsm", "lockdown,capability,landlock,yama,apparmor,bpf")
        self.cmdline = self.conf("cmdline", "BOOT_IMAGE=/vmlinuz ro quiet\n")
        real = cfgsem.textread
        for p in (mock.patch.object(cfgsem, "textread", lambda p, **k: real(self.lsm if p.endswith("security/lsm") else p, **k)),
                  mock.patch.object(cfgsem, "CMDLINE", self.cmdline)):
            p.start()
            self.addCleanup(p.stop)

    def change(self, group, before, after):
        parse = lambda t: None if t is None else cfgsem.analyze(group, t)   # noqa: E731
        got = cfgsem.classify(group, parse(before), parse(after))
        return got and got.sev

    def test_what_leaves_out_what_arx_uses(self):
        base = 'GRUB_CMDLINE_LINUX="ro"'
        for extra, want in (("lsm=landlock,yama,apparmor", "crit"), ("lsm=yama,bpf", "crit"), ("lsm=landlock,yama,bpf", "high"),
                            ("lsm=landlock,lockdown,bpf_x", "crit"), ("lsm=landlock,bpf lsm=yama", "crit"),      # vale la última
                            ("lsm=yama lsm=landlock,yama,bpf", "high"), ("sysctl.kernel.yama.ptrace_scope=0", "crit"), ("sysctl/kernel/yama/ptrace_scope=0", "crit"),
                            ("sysctl.fs.fanotify.max_user_groups=1", "crit"), ("sysctl.kernel.yama.ptrace_scope=2", "high"), ("sysctl.vm.swappiness=0", "high"),
                            ("init=/bin/sh", "crit"), ("preempt=full", "high")):
            for line in (f'GRUB_CMDLINE_LINUX="ro {extra}"', f'GRUB_CMDLINE_LINUX="{extra} ro"'):
                self.assertEqual(self.change("boot", base, line), want, line)

    def test_one_that_is_not_in_this_kernel_is_not_missed(self):
        self.conf("lsm", "lockdown,capability,yama,apparmor")
        self.assertEqual(self.change("boot_menu", "linux /v ro", "linux /v ro lsm=yama,apparmor"), None)
        os.unlink(self.lsm)                                                                   # sin saberlo, cuenta
        self.assertEqual(self.change("boot_menu", "linux /v ro", "linux /v ro lsm=yama,apparmor"), "crit")

    def test_what_was_already_there_is_not_news(self):
        self.assertEqual(self.change("boot", 'GRUB_CMDLINE_LINUX="mitigations=off"', 'GRUB_CMDLINE_LINUX="mitigations=off quiet"'), "high")
        self.assertEqual(self.change("boot", 'GRUB_CMDLINE_LINUX="init=/sbin/init"', 'GRUB_CMDLINE_LINUX="init=/bin/bash"'), "crit")
        entry = "title x\noptions ro mitigations=off preempt=full"
        self.assertEqual(self.change("boot_menu", None, entry), "crit")
        self.conf("cmdline", "BOOT_IMAGE=/vmlinuz ro mitigations=off preempt=full\n")           # la entrada de un núcleo nuevo
        self.assertIsNone(self.change("boot_menu", None, entry))
        self.assertEqual(self.change("boot_menu", None, entry + " nokaslr"), "crit")
        self.assertEqual(self.change("boot", "ro quiet", "ro mitigations=off preempt=full"), "crit")     # /proc/cmdline mismo, tras reiniciar

    def test_the_way_of_sharing_the_processor_is_a_note(self):
        self.assertEqual(self.change("boot_menu", "linux /v ro", "linux /v ro preempt=full"), "med")
        self.assertIsNone(self.change("boot_menu", "linux /v ro preempt=full", "linux /v ro preempt=full quiet"))
        os.unlink(self.cmdline)
        self.assertEqual(self.change("boot_menu", "linux /v ro", "linux /v ro preempt=full"), "med")


if __name__ == "__main__":
    unittest.main()
