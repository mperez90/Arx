"""0.1.3 · los poderes en el núcleo: los programas de unitpowers y kshield, ejecutados con el intérprete de las pruebas.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import json  # noqa: E402
import random  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import admins, bpfasks, bpflsm as b, gate, kcover, kdoors, kguard, kshield, lastknown, rareasks, selfprotect, \
    unitpowers as up  # noqa: E402
from unittest import mock  # noqa: E402
import _bpfvm  # noqa: E402
from test_0112_lim_kernel import FDS, OFF  # noqa: E402

LOOP = {k: v for k, v in FDS.items() if k != "steps"}
FORMS = {"steps": FDS, "loop": LOOP}
FILE, INODE, SB, MM, EXEFILE, EXEINODE, EXESB, NAME, FILES, FDT, CLOEXEC, OPEN, ARGS = (0x30000 + 0x4000 * n for n in range(13))
FD, STEPS = 0x3000000000, {struct.pack("<I", n): bytes(8) for n in range(kshield.STEPS)}
EXE = struct.pack("<QIIQ", 900, 5, 11, 22)


def process(line: bytes, family: str, name: str = "", now: int = 10 ** 12):
    """Un proceso con esa línea de órdenes, cuyo programa es un intérprete de esa familia."""
    vm = _bpfvm.VM({
        FDS["script_buf"]: _bpfvm.HashMap(4, up.SCRATCH_LEN, {bytes(4): bytes(up.SCRATCH_LEN)}),
        FDS["script_opts"]: _bpfvm.HashMap(4, up.FAMILIES * 128, {bytes(4): up.option_table()}),
        FDS["steps"]: _bpfvm.HashMap(4, 8, dict(STEPS)),
        FDS["exempt"]: _bpfvm.HashMap(24, 8, {EXE: struct.pack("<Q", kshield.X_SCRIPT | up.family(family) << kshield.X_FAMILY_SHIFT)}),
        FDS["state"]: _bpfvm.HashMap(4, 8, {bytes(4): struct.pack("<Q", kshield.F_FILELESS | kshield.F_POWERS)}),
        FDS["exe_names"]: _bpfvm.HashMap(8, up.EXE_VALUE),
        FDS["arxid"]: _bpfvm.HashMap(16, 4), FDS["script_runs"]: _bpfvm.HashMap(8, up.RUN_VALUE),
        FDS["anon_ok"]: _bpfvm.HashMap(8, 8)}, pid=77, now=now)

    def link(at, to, n=8):
        vm.put(at, to.to_bytes(n, "little"))
    vm.link, task = link, _bpfvm.TASK
    link(task + OFF["mm"], MM)
    link(MM + OFF["exe_file"], EXEFILE)
    link(MM + OFF["arg_start"], ARGS)
    link(MM + OFF["arg_end"], ARGS + len(line))
    vm.put(ARGS, line)
    link(EXEFILE + OFF["f_inode"], EXEINODE)
    link(EXEFILE + OFF["f_path"] + OFF["path_dentry"], NAME)
    link(NAME + OFF["d_name"] + OFF["qstr_name"], NAME + 0x100)
    vm.put(NAME + 0x100, (name or family).encode() + b"\0")
    link(EXEINODE + OFF["i_ino"], 900)
    link(EXEINODE + OFF["i_sb"], EXESB)
    link(EXEINODE + OFF["ctime_sec"], 22)
    link(EXEINODE + OFF["ctime_nsec"], 11, 4)
    link(EXESB + OFF["s_dev"], 5, 4)
    link(task + OFF["task_files"], FILES)
    link(FILES + OFF["files_fdt"], FDT)
    link(FDT + OFF["fdt_max"], 1 << 17, 4)
    link(FDT + OFF["fdt_fd"], FD)
    link(FDT + OFF["fdt_cloexec"], CLOEXEC)
    link(FDT + OFF["fdt_open"], OPEN)
    return vm


def descriptor(vm, n: int, name: str, nlink: int = 0, uid: int = 0, cloexec: bool = False, mode: int = 0o100600) -> None:
    """El descriptor `n`, abierto a un fichero de ese nombre."""
    at = 0x4000000000 + 0x4000 * n
    vm.link(FD + 8 * n, at)
    vm.link(at + OFF["f_inode"], at + 0x1000)
    vm.link(at + 0x1000 + OFF["i_nlink"], nlink, 4)
    vm.link(at + 0x1000 + OFF["i_mode"], mode, 2)
    vm.link(at + 0x1000 + OFF["i_uid"], uid, 4)
    vm.link(at + 0x1000 + OFF["i_ino"], 5000 + n)
    vm.link(at + OFF["f_path"] + OFF["path_dentry"], at + 0x2000)
    vm.link(at + 0x2000 + OFF["d_name"] + OFF["qstr_name"], at + 0x3000)
    vm.put(at + 0x3000, name.encode() + b"\0")
    for bits in (OPEN, CLOEXEC) if cloexec else (OPEN,):
        have = vm.get(bits + n // 8, 1)[0]
        vm.put(bits + n // 8, bytes([have | 1 << n % 8]))


class CommandLine(unittest.TestCase):
    """La línea de órdenes, leída con la función que llama el núcleo y con el bucle: lo mismo."""
    ENDS = ("hit", "other", "inline", "fin", "cut", "cutw", "none")
    CODE = {}

    @classmethod
    def setUpClass(cls):
        for form, fds in FORMS.items():
            cls.CODE[form] = b.assemble([
                b.mov_reg(6, 1), *up._own_buffer(fds, "none"), b.ldx_dw(1, 6, 0), b.stx_dw(9, 1, up.FAM),
                b.ldx_dw(1, 6, 8), b.stx_dw(10, 1, kshield.CV), *up._command_line(OFF, fds, "t", **{k: k for k in cls.ENDS}),
                *(i for n, k in enumerate(cls.ENDS) for i in (k, b.mov_imm(0, n), b.exit_()))])

    def read(self, line, family, script=b"job", form="steps"):
        vm = process(line, family)
        vm.put(_bpfvm.CTX, struct.pack("<QQ", up.family(family) << 7, up.digest(script)))
        return self.ENDS[vm.run(self.CODE[form], limit=10 ** 6)]

    def test_what_each_line_says(self):
        for line, family, want in (
                (b"bash\0/opt/job\0a\0", "bash", "hit"), (b"bash\0/opt/x\0job\0", "bash", "other"), (b"bash\0-c\0job\0", "bash", "inline"),
                (b"bash\0", "bash", "fin"), (b"bash\0--rcfile\0/r/job\0-i\0", "bash", "hit"), (b"python3\0-I\0job\0", "python3", "hit"),
                (b"python3\0-m\0job\0", "python3", "inline"), (b"perl\0-w\0/x/job\0", "perl", "hit"),
                (b"perl\0" + b"-w\0" * 100 + b"job\0", "perl", "cut"), (b"bash\0/" + b"x" * 300 + b"\0", "bash", "cutw")):
            for form in FORMS:
                self.assertEqual(self.read(line, family, form=form), want, (line[:40], form))

    def test_awk_reads_its_program_from_its_options(self):
        """Lo que no es una opción es su programa, y luego sus datos; ni el valor de -v ni el de -F son ficheros."""
        for line, want in (
                (b"awk\0-f\0/x/job\0data\0", "hit"), (b"gawk\0-f/x/job\0", "hit"), (b"gawk\0--file=/x/job\0", "hit"),
                (b"gawk\0--file\0job\0", "hit"), (b"gawk\0-E\0job\0a\0", "hit"), (b"mawk\0-W\0exec\0job\0", "hit"),
                (b"awk\0-v\0a=/x/job\0-F\0job\0{print}\0/x/job\0", "inline"), (b"awk\0{print}\0/x/job\0", "inline"),
                (b"awk\0-f\0/x/other\0-f\0job\0", "hit"), (b"awk\0-f\0/x/other\0job\0", "inline"), (b"awk\0", "inline"),
                (b"gawk\0-e\0job\0", "inline"), (b"awk\0{" + b"x" * 300 + b"}\0", "inline"),
                (b"awk\0-f\0/" + b"x" * 300 + b"\0", "cut"), (b"awk\0-v\0a=" + b"x" * 300 + b"\0-f\0job\0", "inline")):
            for form in FORMS:
                self.assertEqual(self.read(line, "gawk", form=form), want, (line[:40], form))

    def test_both_forms_read_the_same(self):
        rnd = random.Random(13)
        words = [b"-c", b"-", b"--", b"-e", b"-r", b"-f", b"-x", b"-s", b"-lne", b"--eval", b"--rcfile", b"--require=job", b"-I", b"-o",
                 b"job", b"/a/job", b"/dev/fd/3", b"other", b"--norc", b"-m", b"", b"-W", b"-Ijob", b"--file", b"y" * 60]
        for _ in range(400):
            family = rnd.choice(("bash", "python3", "perl", "php", "node", "ruby", "lua", "php-fpm", "awk"))
            line = b"\0".join([family.encode(), *rnd.choices(words, k=rnd.randrange(7))]) + rnd.choice((b"\0", b""))
            self.assertEqual(self.read(line, family), self.read(line, family, form="loop"), (family, line))


class Handed(unittest.TestCase):
    """El guion que ya estaba abierto: por la entrada, por /dev/fd/N o, si la línea no cabe, el primero que se heredó."""
    CODE = {}

    @classmethod
    def setUpClass(cls):
        for form, fds in FORMS.items():
            cls.CODE[form] = b.assemble([
                b.mov_reg(6, 1), b.ldx_dw(7, 6, 0), b.ldx_dw(8, 7, OFF["f_inode"]), *up.stdin_script(OFF, fds, 0, "done"),
                "allow", b.mov_imm(0, 0), b.exit_(),
                "done", b.ldx_dw(0, 10, kshield._v("O_A")), b.exit_()])

    def runs(self, line, family, *fds, form):
        vm = process(line, family)
        vm.link(_bpfvm.CTX, FILE)
        vm.link(FILE + OFF["f_inode"], INODE)
        vm.link(INODE + OFF["i_nlink"], 1, 4)
        vm.link(INODE + OFF["i_mode"], 0o100644, 2)
        for args, kw in fds:
            descriptor(vm, *args, **kw)
        return vm.run(self.CODE[form], limit=10 ** 6)

    def test_which_descriptor_it_is(self):
        def fd(*a, **kw):
            return a, kw
        std, long = fd(0, "null", nlink=1, mode=0o020666), b"perl\0" + b"-w\0" * 100 + b"/dev/fd/700\0"
        cases = [(b"python3\0", "python3", [fd(0, "memfd:a")], 5000), (b"python3\0/x\0", "python3", [fd(0, "memfd:a")], 0),
                 (b"perl\0/dev/fd/9\0", "perl", [std, fd(9, "#123")], 5009),
                 (b"perl\0/dev/fd/9\0", "perl", [std, fd(9, "memfd:a", cloexec=True)], 0),
                 (long, "perl", [std, fd(3, "log", nlink=1), fd(5, "gone"), fd(700, "memfd:a")], 5700),
                 (long, "perl", [std, fd(1000, "memfd:b"), fd(700, "memfd:a", cloexec=True)], 6000),
                 (long, "perl", [std, fd(3, "log", nlink=1), fd(4, "memfd:p", mode=0o010600)], 0), (long, "perl", [std], 0),
                 (long, "bash", [std, fd(700, "memfd:a")], 0),
                 (b"gawk\0-f\0/dev/fd/9\0", "gawk", [std, fd(9, "memfd:a")], 5009),
                 (b"awk\0-f\0-\0", "mawk", [fd(0, "memfd:a")], 5000), (b"awk\0{print}\0", "mawk", [fd(0, "memfd:a")], 0),
                 (b"awk\0-f\0/x/job\0", "mawk", [fd(0, "memfd:a")], 0)]
        for line, family, fds, want in cases:
            for form in FORMS:
                self.assertEqual(self.runs(line, family, *fds, form=form), want, (line[:30], fds, form))

    def test_no_descriptor_is_too_high(self):
        long = b"perl\0" + b"-w\0" * 100 + b"/dev/fd/9\0"
        steps = dict(STEPS)
        self.addCleanup(lambda: STEPS.update(steps))
        for k in list(STEPS)[150:]:              # en un recorrido más corto, lo mismo: con más de 150 * TIMES decide el último
            del STEPS[k]
        many = [((n, "log"), {"nlink": 1}) for n in range(3, 90)]
        more = [((n, "log"), {"nlink": 1}) for n in range(3, 700)]
        for fds, want in (([((65539, "memfd:a"), {})], 70539), ([*many, ((90000, "memfd:a"), {})], 95000),
                          ([((63, "memfd:a"), {"cloexec": True}), ((64, "memfd:b"), {}), ((127, "memfd:c"), {})], 5064),
                          ([((2, "memfd:a"), {})], 0), (many, 0), (more, 5602), ([], 0)):
            self.assertEqual(self.runs(long, "perl", *fds, form="steps"), want, fds[-1:])


class Words(unittest.TestCase):
    """El guion que nombra una línea de órdenes, para quien lee el proceso entero."""

    def test_awk_and_the_x_of_perl_and_ruby(self):
        from arx.modules import execwatch
        for line, want in (("gawk -f /tmp/a.awk b", ("/tmp/a.awk", False)), ("awk {print} /tmp/b", (None, True)),
                           ("awk -v a=1 -F : -f /tmp/a", ("/tmp/a", False)), ("mawk -W exec /tmp/a", ("/tmp/a", False)),
                           ("gawk --file=/tmp/a", ("/tmp/a", False)), ("awk -f -", (None, False)), ("awk -e 1 b", (None, True)),
                           ("perl -x /tmp/a", ("/tmp/a", False)), ("perl -x/tmp /tmp/a", ("/tmp/a", False)),
                           ("ruby -x /tmp/a", ("/tmp/a", False))):
            argv = line.split(" ")
            self.assertEqual(execwatch._script_argument(argv[0], argv), want, line)

    def test_a_value_next_to_its_letter_is_not_more_letters(self):
        from arx.modules import execwatch
        script, inline = ("/tmp/a", False), (None, True)
        for line, want in (("perl -MData::Dumper /tmp/a b", script), ("perl -MO=Deparse,-e /tmp/a", script), ("perl -I /usr/lib/perl /tmp/a", script),
                           ("perl -Mstrict -e 1 /tmp/a", inline), ("perl -i.bak -pe 1 /tmp/a", inline), ("perl -i.orig /tmp/a", script),
                           ("perl -wM strict /tmp/a", script), ("perl -lane 1", inline), ("perl -F: -ane 1", inline),
                           ("ruby -ruri /tmp/a", script), ("ruby -r uri /tmp/a", script), ("ruby --encoding utf-8 /tmp/a", script),
                           ("ruby -Ke /tmp/a", script), ("ruby -W0 -ne 1", inline), ("ruby -X /srv /tmp/a", script),
                           ("python3 -Werror::Warning:mcp /tmp/a", script), ("python3 -W error /tmp/a", script), ("python3 -Xdev /tmp/a", script),
                           ("python3 -um json.tool", inline), ("python3 -Ic 1", inline), ("php -dmemory_limit=1 /tmp/a", script),
                           ("ruby -0777ne 1 /tmp/a", inline), ("ruby -00ne 1", inline), ("ruby -W0e 1", inline), ("ruby -Kue 1", inline),
                           ("ruby -Ku /tmp/a", script), ("ruby -K /tmp/a", script), ("ruby -W:no-deprecated /tmp/a", script),
                           ("ruby -F: -ane 1", inline), ("ruby -i.bake /tmp/a", script), ("ruby -W2 /tmp/a", script),
                           ("php -B 1 -R 1", inline), ("php -E 1", inline), ("php -F /tmp/a", script), ("php -nf /tmp/a", script),
                           ("php -f/tmp/a", script), ("php --file /tmp/a", script), ("php --file=/tmp/a", script), ("php --run 1", inline),
                           ("php -S localhost:80 /tmp/a", script), ("php -t /srv /tmp/a", script), ("php -b 9000 /tmp/a", script),
                           ("php --define a=1 /tmp/a", script), ("php -f", (None, False)),
                           ("lua -lrequire /tmp/a", script), ("node -r esm /tmp/a", script)):
            argv = line.split(" ")
            self.assertEqual(execwatch._script_argument(argv[0], argv), want, line)

    def test_the_letters_with_a_glued_value_are_the_same_in_the_kernel(self):
        from arx.modules import execwatch
        table = up.option_table()
        for name, letters in execwatch._GLUED.items():
            row = table[up.family(name) * 128:][:128]
            self.assertEqual({chr(c) for c in range(128) if row[c] == up.REST}, set(letters), name)
            self.assertEqual({chr(c) for c in range(128) if row[c] == up.ONE_MORE}, set(execwatch._ONE_MORE.get(name, "")), name)


LIB = 0x1000000


class Named(unittest.TestCase):
    """El programa entero, al proyectar su primera biblioteca, con un guion con nombre que ya estaba abierto."""
    CODE = {}

    @classmethod
    def setUpClass(cls):
        cls.CODE = {form: kguard.program("mmapx", OFF, fds) for form, fds in FORMS.items()}

    def maps_library(self, line, family, *fds, uid=0, unit="job.service", powers=None, form="steps", given=(),
                     policy=kshield.F_FILELESS | kshield.F_POWERS, arx=()):
        """(negado, registros): una biblioteca del sistema, en un servicio con esos descriptores."""
        vm = process(line, family)
        vm.uid, link, task = uid, vm.link, _bpfvm.TASK
        maps = vm.maps
        maps[FDS["state"]] = _bpfvm.HashMap(4, 8, {bytes(4): struct.pack("<Q", policy)})
        maps.update({FDS[n]: _bpfvm.HashMap(4, 8) for n in ("marked", "admins", "nonadmins", "slices", "unproven", "sgids")})
        maps.update({FDS["sessions"]: _bpfvm.HashMap(8, 8), FDS["seq"]: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)}),
                     FDS["log"]: _bpfvm.HashMap(8, kguard.VALUE), FDS["unit_names"]: _bpfvm.HashMap(8, up.NAME),
                     FDS["given"]: _bpfvm.HashMap(8, 8, {struct.pack("<Q", n): bytes(8) for n in given}),
                     FDS["powers"]: _bpfvm.HashMap(up.KEY, 8, {k: struct.pack("<Q", v) for k, v in (powers or {}).items()})})
        maps[FDS["arxid"]] = _bpfvm.HashMap(16, 4, {b.ident_key(*who): bytes(4) for who in arx})
        link(task + OFF["loginuid"], kguard.UNSET, 4)
        link(task + OFF["group_leader"], task)
        link(task + OFF["start_boottime"], 50 * b.NSEC_PER_TICK)
        at = LIB + 0x10000
        link(task + OFF["thread_pid"], at)
        link(at + OFF["pid_level"], 0, 4)
        link(task + OFF["task_cred"], at + 0x1000)
        link(at + 0x1000 + OFF["cred_uid"], uid, 4)
        link(at + 0x1000 + OFF["cred_euid"], uid, 4)
        link(task + OFF["cgroups"], at + 0x2000)
        link(at + 0x2000 + OFF["dfl_cgrp"], at + 0x3000)
        link(at + 0x3000 + OFF["cg_level"], 2, 4)
        link(at + 0x3000 + OFF["cg_kn"], at + 0x5000)
        link(at + 0x5000 + OFF["kn_name"], at + 0x6000)
        vm.put(at + 0x6000, unit.encode() + b"\0")
        link(LIB + OFF["f_inode"], LIB + 0x1000)
        link(LIB + 0x1000 + OFF["i_nlink"], 1, 4)
        link(LIB + 0x1000 + OFF["i_mode"], 0o100644, 2)
        for args, kw in fds:
            descriptor(vm, *args, **kw)
        arg = OFF["arg"]["mmapx"]
        link(_bpfvm.CTX + 8 * arg["file"], LIB)
        link(_bpfvm.CTX + 8 * arg["prot"], 5)
        link(_bpfvm.CTX + 8 * arg["flags"], 2)
        r = vm.run(self.CODE[form], limit=10 ** 6)
        return r != 0, [kguard.decode(k, v) for k, v in vm.items(FDS["log"]).items()]

    def test_its_input_is_a_file_that_others_can_write(self):
        def fd(*a, **kw):
            return [(a, {"nlink": 1, **kw})]
        job, null = fd(0, "job.py", uid=1000, mode=0o100644), fd(0, "null", mode=0o020666)
        for line, family, fds, uid, want in (
                (b"python3\0", "python3", job, 0, (5000, 1000, 0o644)), (b"python3\0-\0a\0", "python3", job, 0, (5000, 1000, 0o644)),
                (b"bash\0-s\0x\0", "bash", job, 1000, (5000, 1000, 0o644)),
                (b"sh\0", "sh", fd(0, "job.sh", mode=0o100666), 0, (5000, 0, 0o666)),
                (b"awk\0-f\0-\0", "mawk", job, 0, (5000, 1000, 0o644)),
                (b"perl\0/dev/fd/9\0", "perl", null + fd(9, "job.pl", uid=1000), 0, (5009, 1000, 0o600)),
                (b"sh\0", "sh", fd(0, "sh-thd.1", uid=1000, nlink=0), 0, (5000, 1000, 0o600)),          # el << de otra cuenta
                (b"sh\0", "sh", fd(0, "sh-thd.1", uid=1000, nlink=0), 1000, None),                       # y el de la suya
                (b"sh\0", "sh", fd(0, "sh-thd.1", nlink=0), 0, None),
                (b"sh\0", "sh", fd(0, "job.sh"), 0, None), (b"sh\0", "sh", null, 0, None),
                (b"sh\0", "sh", fd(0, "pipe", uid=1000, mode=0o010600), 0, None),
                (b"python3\0-c\0print\0", "python3", job, 0, None), (b"python3\0/opt/x.py\0", "python3", job, 0, None),
                (b"python3\0-m\0json.tool\0", "python3", job, 0, None), (b"awk\0{print}\0", "mawk", job, 0, None),
                (b"php-fpm\0", "php-fpm", job, 0, None), (b"node\0/opt/app.js\0", "node", job, 0, None),
                (b"node\0--require\0/opt/" + b"x" * 300 + b"\0/opt/app.js\0", "node", job, 0, None),
                (b"perl\0" + b"-w\0" * 100 + b"/opt/a.pl\0", "perl", job, 0, None)):
            for form in FORMS:
                denied, rows = self.maps_library(line, family, *fds, uid=uid, form=form)
                got = [(e["hook"], e["a"], e["owner"], e["fmode"], e["b"], e["comm2"]) for e in rows]
                name = fds[-1][0][1]
                self.assertEqual((denied, got), (False, [("scriptw", *want, 900, name)] if want else []), (line[:30], fds, form))

    def test_it_is_the_same_power_as_a_named_script(self):
        """Aprendido no se apunta; en una unidad ya observada se niega, y con ello no llega a arrancar."""
        job = ((0, "job.py"), {"nlink": 1, "uid": 1000})
        name, bit = up.raw_name("job.service"), struct.pack("<Q", up.POWERS["scriptw"][0])
        self.assertEqual(self.maps_library(b"python3\0", "python3", job, powers={name + bit + EXE: 1}), (False, []))
        denied, rows = self.maps_library(b"python3\0", "python3", job, powers={name + bit + bytes(24): 1, bytes(up.KEY): 10 ** 9})
        self.assertEqual((denied, [e["denied"] for e in rows]), (True, [True]))

    def test_the_input_that_systemd_prepared(self):
        """Solo se apunta la que consta que preparó systemd; la de cualquier otro, por mucho que se llame igual, se niega."""
        text = ((0, "memfd:data-fd"), {})
        enforce = kshield.F_FILELESS | kshield.C_SERVICE
        for form in FORMS:
            for given, uid, denied in (((5000,), 0, False), ((), 0, True), ((4999,), 0, True), ((5000,), 1000, True)):
                got, rows = self.maps_library(b"python3\0-\0", "python3", (text[0], {"uid": uid}), form=form, given=given, policy=enforce)
                self.assertEqual((got, [(e["hook"], e["b"], e["denied"]) for e in rows]), (denied, [("anonscript", 1, denied)]), (form, given, uid))
        with_names = kguard.program("mmapx", OFF, {k: v for k, v in FDS.items() if k != "given"})
        with mock.patch.dict(self.CODE, names=with_names):
            self.assertFalse(self.maps_library(b"python3\0", "python3", text, form="names", policy=enforce)[0])

    def test_the_input_of_arx_is_its_own_matter(self):
        """Por la identidad del proceso, no por su programa: otro python3, o uno con su número que nació después, se apunta."""
        job = ((0, "job.py"), {"nlink": 1, "uid": 1000})
        for form in FORMS:
            for arx, n in ((((77, 50),), 0), ((), 1), (((78, 50),), 1), (((77, 49),), 1)):
                self.assertEqual(len(self.maps_library(b"python3\0", "python3", job, form=form, arx=arx)[1]), n, (form, arx))

    def test_at_runs_the_file_of_whoever_left_it(self):
        e = {"hook": "scriptw", "owner": 1000, "fmode": 0o700, "uid": 1000}
        self.assertFalse(up.others_script(e))
        self.assertTrue(up.others_script({**e, "uid": 0}))


class Prepared(unittest.TestCase):
    """Al ejecutar un programa: ¿su entrada en memoria la preparó systemd?"""

    @classmethod
    def setUpClass(cls):
        cls.CODE = b.assemble([b.mov_reg(6, 1), *up.note_given(OFF, FDS), b.mov_imm(0, 0), b.exit_()])

    def noted(self, fd=((0, "memfd:data-fd"), {}), runs="systemd", same=True, folder=1, pid=1, level=0, parent="systemd"):
        vm = process(b"x\0", "sh", name=runs)
        link, task, par = vm.link, _bpfvm.TASK, LIB + 0x100000
        vm.maps[FDS["given"]] = _bpfvm.HashMap(8, 8)
        if fd:
            descriptor(vm, *fd[0], **fd[1])
        link(NAME + OFF["d_parent"], 0x7000)
        link(task + OFF["real_parent"], par)
        link(par + OFF["thread_pid"], par + 0x4000)
        link(par + 0x4000 + OFF["pid_level"], level, 4)
        for n in range(level + 1):
            link(par + 0x4000 + OFF["pid_numbers"] + 16 * n + OFF["upid_nr"], pid if n == level else 4321, 4)
        link(par + OFF["mm"], par + 0x5000)
        link(par + 0x5000 + OFF["exe_file"], par + 0x6000)
        link(par + 0x6000 + OFF["f_inode"], EXEINODE if same else par + 0x7000)
        link(par + 0x6000 + OFF["f_path"] + OFF["path_dentry"], par + 0x8000)
        link(par + 0x8000 + OFF["d_name"] + OFF["qstr_name"], par + 0x9000)
        link(par + 0x8000 + OFF["d_parent"], 0x7000 if folder else 0x7100)
        vm.put(par + 0x9000, parent.encode() + b"\0")
        vm.run(self.CODE, limit=5000)
        return [struct.unpack("<Q", k)[0] for k in vm.items(FDS["given"])]

    def test_only_systemd_itself(self):
        text = (0, "memfd:data-fd")
        for want, kw in (
                (True, {}), (True, {"level": 2}), (True, {"runs": "systemd-executor", "same": False}),
                (False, {"pid": 700}), (False, {"pid": 700, "level": 1}), (False, {"parent": "init"}),
                (False, {"runs": "python3", "same": False}), (False, {"runs": "systemd", "same": False}),
                (False, {"runs": "systemd-executor", "same": False, "folder": 0}),
                (False, {"runs": "systemd-executor2", "same": False}),
                (False, {"fd": None}), (False, {"fd": (text, {"uid": 1000})}), (False, {"fd": (text, {"nlink": 1})}),
                (False, {"fd": ((0, "memfd:other"), {})}), (False, {"fd": ((3, "memfd:data-fd"), {})})):
            self.assertEqual(self.noted(**kw), [5000] if want else [], kw)

    def test_a_kernel_without_what_it_reads(self):
        """Ni se apunta ni se pregunta: vale el nombre, como antes."""
        off = {**OFF, "upid_nr": None}
        self.assertEqual(up.note_given(off, FDS), [])
        self.assertLess(len(kguard.program("mmapx", off, FDS)), len(kguard.program("mmapx", OFF, FDS)))

    def test_it_is_asked_only_when_it_is_noted(self):
        """mmapx mira esos apuntes solo si memexec los hace; y al empezar se apunta lo que ya corría."""
        for noted in (True, False):
            kc = object.__new__(kguard.KernelCover)
            kc.off, kc.loaded, kc.modes, kc.why, kc.retried = {"hooks": {"memexec": 1, "mmapx": 2}}, {}, {}, {}, {}
            kc.shield, kc._link, seen = mock.Mock(), lambda hook, fd: None, []
            with mock.patch.object(kguard, "program", lambda hook, off, fds, lu=True: seen.append((hook, "given" in fds)) or b"x"), \
                    mock.patch.object(b, "prog_load", lambda *a, variant=b"", **kw: seen.append(variant) or (9, "")):
                if noted:
                    kc._load_shield("memexec", {"powers": 3, "unit_names": 4, "given": 5})
                kc._load_shield("mmapx", {"powers": 3, "unit_names": 4, "given": 5})
            self.assertEqual(seen[-1], b"" if noted else b"-names")
            self.assertEqual(seen[-2], ("mmapx", noted))
            self.assertEqual(kc.shield.seed_given.call_count, int(noted))

    def test_what_was_already_running(self):
        with tempfile.TemporaryDirectory() as d:
            proc, units = Path(d, "proc"), Path(d, "units")
            units.mkdir()
            Path(units, "text.service").write_text("[Service]\nStandardInputText=x\n")
            Path(units, "plain.service").write_text("[Service]\nExecStart=/bin/x\n")
            rows = {"10": ("/memfd:data-fd (deleted)", "text.service", 0), "11": ("/memfd:data-fd (deleted)", "plain.service", 0),
                    "12": ("/memfd:data-fd (deleted)", "gone.service", 0), "13": ("/memfd:x (deleted)", "text.service", 0),
                    "14": ("/memfd:data-fd (deleted)", None, 0), "15": ("/memfd:data-fd (deleted)", "text.service", 1000),
                    "self": ("/memfd:data-fd (deleted)", "text.service", 0)}
            for pid, (to, _unit, _uid) in rows.items():
                Path(proc, pid, "fd").mkdir(parents=True)
                os.symlink(to, Path(proc, pid, "fd", "0"))

            def stat(path):
                pid = path.split("/")[-3]
                return mock.Mock(st_uid=rows[pid][2], st_ino=int(pid))
            with mock.patch("arx.modules.fusefence.proc_stat", stat), \
                    mock.patch("arx.modules.sensors._unit_of_pid", lambda pid: rows[pid][1]):
                self.assertEqual(up.given_before((str(units),), str(proc)), {10, 12})


class Start(unittest.TestCase):
    """Lo que tarda en comprobarse va al final, y cabe en cualquier núcleo."""

    def test_the_long_programs_load_last(self):
        self.assertEqual([h for h in sorted(kguard.HOOKS, key=lambda h: kguard.LAST.index(h) if h in kguard.LAST else -1)][-3:],
                         list(kguard.LAST))

    def test_the_stack_and_the_functions(self):
        for hook in kguard.LAST:
            code = kguard.program(hook, OFF, FDS)
            starts = b.functions(code)
            self.assertGreater(len(starts), 1, hook)
            low = dict.fromkeys(starts, 0)
            for i in range(len(code) // 8):
                op, regs, off, imm = struct.unpack_from("<BBhi", code, 8 * i)
                here = max(s for s in starts if s <= i)
                if op & 7 in (2, 3) and regs & 15 == 10 or op & 7 == 1 and regs >> 4 == 10:
                    low[here] = min(low[here], off)
            for n, at in low.items():
                self.assertGreaterEqual(at, -32 if n else -480, (hook, n))      # entre las dos, 512
            self.assertEqual(len(b.functions(kguard.program(hook, OFF, LOOP))), 1, hook)


class Linked(unittest.TestCase):
    """node con un enlace por guion: abre el fichero al que lleva, que se llama de otra manera."""
    CODE, START = {}, 4242
    DENTRY, TARGET, TEXT, NAMEIDATA, JOB = (0x5000000 + 0x10000 * n for n in range(5))

    @classmethod
    def setUpClass(cls):
        for form, fds in FORMS.items():
            cls.CODE[form] = (up.link_program(OFF, fds), up.link_text_program(OFF, fds, 2), kguard.program("memopen", OFF, fds))

    def begin(self, line, family="node"):
        """Un node de root en un servicio, con esa línea."""
        vm = process(line, family)
        maps, link, task, at = vm.maps, vm.link, _bpfvm.TASK, LIB + 0x10000
        maps.update({FDS[n]: _bpfvm.HashMap(4, 8) for n in ("marked", "admins", "nonadmins", "slices", "unproven", "sgids")})
        maps.update({FDS["sessions"]: _bpfvm.HashMap(8, 8), FDS["seq"]: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)}),
                     FDS["log"]: _bpfvm.HashMap(8, kguard.VALUE), FDS["unit_names"]: _bpfvm.HashMap(8, up.NAME),
                     FDS["links"]: _bpfvm.HashMap(8, up.LINK_VALUE), FDS["shield_state"]: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)}), FDS["powers"]: _bpfvm.HashMap(up.KEY, 8)})
        for where, to, n in (
                (task + OFF["loginuid"], kguard.UNSET, 4), (task + OFF["group_leader"], task, 8), (task + OFF["thread_pid"], at, 8),
                (task + OFF["start_boottime"], self.START, 8), (task + OFF["task_nameidata"], self.NAMEIDATA, 8),
                (self.NAMEIDATA + OFF["nd_name"], self.NAMEIDATA + 0x100, 8),
                (self.NAMEIDATA + 0x100 + OFF["filename_name"], self.NAMEIDATA + 0x200, 8),
                (task + OFF["task_cred"], at + 0x1000, 8), (task + OFF["cgroups"], at + 0x2000, 8),
                (at + 0x2000 + OFF["dfl_cgrp"], at + 0x3000, 8), (at + 0x3000 + OFF["cg_level"], 2, 4),
                (at + 0x3000 + OFF["cg_kn"], at + 0x5000, 8), (at + 0x5000 + OFF["kn_name"], at + 0x6000, 8),
                (self.DENTRY + OFF["d_name"] + OFF["qstr_name"], self.DENTRY + 0x100, 8),
                (self.DENTRY + OFF["d_inode"], self.DENTRY + 0x1000, 8),
                (self.JOB + OFF["f_inode"], self.JOB + 0x1000, 8), (self.JOB + 0x1000 + OFF["i_mode"], 0o100644, 2),
                (self.JOB + OFF["f_mode"], 1, 4), (self.JOB + 0x1000 + OFF["i_uid"], 1000, 4), (self.JOB + 0x1000 + OFF["i_nlink"], 1, 4),
                (self.JOB + 0x1000 + OFF["i_ino"], 7000, 8), (self.JOB + OFF["f_path"] + OFF["path_dentry"], self.JOB + 0x2000, 8),
                (self.JOB + 0x2000 + OFF["d_name"] + OFF["qstr_name"], self.JOB + 0x3000, 8)):
            link(where, to, n)
        vm.put(at + 0x6000, b"job.service\0")
        return vm

    def reads(self, vm, name, target, form, inline=True, hooked=True):
        """Lee un enlace: su texto lo tiene el inodo, o lo pone el sistema de ficheros al contestar."""
        vm.put(self.DENTRY + 0x100, name.encode() + b"\0")
        vm.put(self.TEXT, target.encode() + b"\0")
        vm.link(self.DENTRY + 0x1000 + OFF["i_link"], self.TEXT if inline else 0)
        vm.link(_bpfvm.CTX, self.DENTRY)
        self.assertEqual(vm.run(self.CODE[form][0], limit=10 ** 6), 0)
        if hooked:
            vm.link(_bpfvm.CTX + 16, self.TEXT)
            self.assertEqual(vm.run(self.CODE[form][1], limit=10 ** 6), 0)

    def opens(self, vm, path, form):
        """Los poderes que se apuntan al abrir ese fichero, que es de otra cuenta."""
        vm.put(self.NAMEIDATA + 0x200, path.encode() + b"\0")
        vm.put(self.JOB + 0x3000, path.rsplit("/", 1)[-1].encode() + b"\0")
        vm.link(_bpfvm.CTX + 8 * OFF["arg"]["memopen"]["file"], self.JOB)
        self.assertEqual(vm.run(self.CODE[form][2], limit=10 ** 6), 0)
        return [(e["hook"], e["a"], e["owner"]) for e in (kguard.decode(k, v) for k, v in vm.items(FDS["log"]).items())]

    def test_the_file_a_link_leads_to(self):
        line, seen = b"node\0--trace-warnings\0/opt/job\0a\0", [("scriptw", 7000, 1000)]
        long = "/srv/" + "d" * 400 + "/run-job"
        for form in FORMS:
            for links, path, want in (
                    ([("job", "/srv/run-job")], "/srv/run-job", seen), ([("job", "run-job")], "/opt/run-job", seen),
                    ([("job", "next"), ("next", "last"), ("last", "/srv/run-job")], "/srv/run-job", seen),
                    ([("job", long)], long, seen), ([], "/srv/run-job", []), ([("job", "/srv/run-job")], "/srv/data", []),
                    ([("lib", "/srv/run-job")], "/srv/run-job", []), ([("job", "/srv/run-job"), ("lib", "/srv/data")], "/srv/data", [])):
                for inline in (True, False):
                    vm = self.begin(line)
                    for name, target in links:
                        self.reads(vm, name, target, form, inline)
                    self.assertEqual(self.opens(vm, path, form), want, (links, path[:20], form, inline))

    def test_what_is_not_known_is_not_told(self):
        """Un enlace del que no se vio a dónde lleva, el de un proceso anterior con ese número, otro intérprete o `-e`."""
        for form in FORMS:
            vm = self.begin(b"node\0/opt/job\0")
            self.reads(vm, "job", "/srv/run-job", form, inline=False, hooked=False)
            self.assertEqual((self.opens(vm, "/srv/run-job", form), len(vm.items(FDS["links"]))), ([], 1))
            self.reads(vm, "job", "/srv/run-job", form)
            vm.link(_bpfvm.TASK + OFF["start_boottime"], self.START + 1)
            self.assertEqual(self.opens(vm, "/srv/run-job", form), [])
            for line, family in ((b"python3\0/opt/job\0", "python3"), (b"node\0-e\0x\0job\0", "node")):
                vm = self.begin(line, family)
                self.reads(vm, "job", "/srv/run-job", form)
                self.assertEqual((self.opens(vm, "/srv/run-job", form), vm.items(FDS["links"])), ([], {}))

    def test_what_is_loaded_and_what_the_state_says(self):
        ids = {up.LINK_HOOK: 5, up.LINK_TEXT: 6}
        for off, refused, loaded, absent in (
                ({"func_ids": ids, "link_arg": 2}, (), {"script_link", "link_text"}, set()),
                ({"func_ids": ids, "link_arg": 2}, (b"",), {"script_link"}, set()),
                ({"func_ids": {up.LINK_HOOK: 5, up.LINK_TEXT: None}, "link_arg": None}, (), {"script_link"}, {"link_text"})):
            kc, ways = object.__new__(kguard.KernelCover), []

            def load(insns, tid, name, flags=0, prog_type=None, attach_type=None, lic=None, variant=b""):
                ways.append((tid, variant))
                if variant in refused:
                    raise b.BpfError("no")
                return 9, ""
            kc.off, kc.why, kc.loaded, kc._link = {**OFF, **off}, {}, {}, lambda name, fd: None
            with mock.patch.object(b, "prog_load", load):
                kc._load_links(FDS)
            self.assertEqual((set(kc.loaded), getattr(kc, "absent", set())), (loaded, absent))
            self.assertEqual(set(kc.why), {"script_link", "link_text"} - loaded)
            self.assertEqual(ways[:2] == [(5, b""), (5, b"loop")], bool(refused))


class ReadAsData(unittest.TestCase):
    """Quien lee muchos guiones de otras cuentas sin ejecutarlos: el propio Arx, una copia, un índice."""
    LINE, PATH = b"python3\0/opt/index.py\0", "/srv/data/x.py"

    @classmethod
    def setUpClass(cls):
        Linked.setUpClass()

    def begin(self):
        t = Linked()
        return t, t.begin(self.LINE, "python3")

    def file(self, vm, ino=7000, uid=1000, mode=0o644):
        at = Linked.JOB + 0x1000
        vm.link(at + OFF["i_ino"], ino)
        vm.link(at + OFF["i_uid"], uid, 4)
        vm.link(at + OFF["i_mode"], 0o100000 | mode, 2)

    def opens(self, t, vm, form, path=PATH, **kw):
        """Los inodos que se apuntan al abrirlo, y se vacía el registro como hace el gate."""
        self.file(vm, **kw)
        got = [a for _hook, a, _owner in t.opens(vm, path, form)]
        log = FDS["log"]
        vm.maps[log].items.clear()
        for at in [at for at in vm.live if at[0] == log]:
            del vm.live[at]
        return got

    def test_what_arx_reads_is_not_noted(self):
        for form in FORMS:
            t, vm = self.begin()
            birth = Linked.START // b.NSEC_PER_TICK
            for who, want in (((77, birth), []), ((78, birth), [7000]), ((77, birth + 1), [])):          # el último ya se apuntó
                vm.maps[FDS["arxid"]].items = {b.ident_key(*who): bytes(4)}
                self.assertEqual(self.opens(t, vm, form), want, (form, who))

    def test_a_process_that_reads_many_is_noted_once(self):
        for form in FORMS:
            t, vm = self.begin()
            got = [self.opens(t, vm, form, ino=7000 + n) for n in range(6)]
            self.assertEqual(got, [[7000]] + [[]] * 5, form)
            vm.now += up.RUN_AGAIN_NS - 1
            self.assertEqual(self.opens(t, vm, form, ino=7100), [])
            vm.now += 1
            self.assertEqual((self.opens(t, vm, form, ino=7101), self.opens(t, vm, form, ino=7102)), ([7101], []))

    def test_the_ones_of_two_accounts_are_two_records(self):
        """Leídos los dos antes de que el gate vacíe el registro."""
        for form in FORMS:
            t, vm = self.begin()
            for ino, uid, mode in ((1, 1000, 0o644), (2, 0, 0o664), (3, 1000, 0o644)):
                self.file(vm, ino=ino, uid=uid, mode=mode)
                t.opens(vm, self.PATH, form)
            rows = [kguard.decode(k, v) for k, v in vm.items(FDS["log"]).items()]
            self.assertEqual(sorted((e["a"], e["owner"], e["pid"], e["hook"]) for e in rows),
                             [(1, 1000, vm.pid, "scriptw"), (2, 0, vm.pid, "scriptw")], form)

    def test_what_belongs_more_to_others_is_noted_too(self):
        """De cada cuenta, lo suyo, lo que puede escribir su grupo y lo que puede escribir cualquiera: una vez, y hacia arriba."""
        for form in FORMS:
            t, vm = self.begin()
            got = [self.opens(t, vm, form, ino=n, uid=uid, mode=mode)
                   for n, uid, mode in ((1, 0, 0o664), (2, 0, 0o664), (3, 1000, 0o644), (4, 0, 0o664), (5, 0, 0o666), (6, 1000, 0o600),
                                      (7, 1001, 0o600), (8, 1000, 0o664), (9, 1000, 0o662), (10, 1000, 0o666), (11, 1001, 0o600))]
            self.assertEqual(got, [[1], [], [3], [], [5], [], [7], [8], [9], [], []], form)

    def test_another_program_is_another_one(self):
        """Otro número, otro nacimiento u otro ejecutable en el mismo proceso (execve)."""
        for form in FORMS:
            t, vm = self.begin()
            self.assertEqual((self.opens(t, vm, form), self.opens(t, vm, form)), ([7000], []))
            vm.link(_bpfvm.TASK + OFF["start_boottime"], Linked.START + 1)
            self.assertEqual((self.opens(t, vm, form), self.opens(t, vm, form)), ([7000], []))
            vm.pid += 1
            self.assertEqual((self.opens(t, vm, form), self.opens(t, vm, form)), ([7000], []))
            key = struct.pack("<QIIQ", 901, 5, 11, 22)
            vm.maps[FDS["exempt"]].items[key] = vm.maps[FDS["exempt"]].items[EXE]
            vm.link(EXEINODE + OFF["i_ino"], 901)
            self.assertEqual((self.opens(t, vm, form), self.opens(t, vm, form)), ([7000], []))

    def test_what_is_refused_is_always_noted(self):
        name, bit = up.raw_name("job.service"), struct.pack("<Q", up.POWERS["scriptw"][0])
        for form in FORMS:
            t, vm = self.begin()
            self.assertEqual(self.opens(t, vm, form), [7000])
            vm.maps[FDS["powers"]].items.update({name + bit + bytes(24): struct.pack("<Q", 1), bytes(up.KEY): struct.pack("<Q", 10 ** 9)})
            self.file(vm)
            vm.link(_bpfvm.CTX + 8 * OFF["arg"]["memopen"]["file"], Linked.JOB)
            for _ in range(2):
                self.assertNotEqual(vm.run(Linked.CODE[form][2], limit=10 ** 6), 0)
                rows = [kguard.decode(k, v) for k, v in vm.items(FDS["log"]).items()]
                self.assertEqual([e["denied"] for e in rows], [True], form)
                vm.maps[FDS["log"]].items.clear()
                vm.live = {k: v for k, v in vm.live.items() if k[0] != FDS["log"]}


LINKS = 0x90000
NOBODY = 1000


class Asks(unittest.TestCase):
    """Una familia de socket poco común y un módulo cargado a petición: quién puede, a quién se le niega y qué se apunta."""
    CODE = {}

    @classmethod
    def setUpClass(cls):
        cls.CODE = {h: kguard.program(h, OFF, FDS) for h in rareasks.HOOKS}

    def message(self, items=(), units=(), on=("netfam", "autoload"), hold=()):
        with mock.patch.object(rareasks, "session_families", return_value=set()):
            return up.entries({"v": up.VERSION, "items": list(items), "units": list(units), "on": list(on), "hold": list(hold), "keys": {}},
                              lambda *_: None)

    def ask(self, hook, *args, unit="app.service", level=0, uid=NOBODY, euid=None, cls="service", powers=None, flags=None, pid=77):
        """(negado, registro o None): quien llama está en esa unidad, con ese espacio de pids y esa cuenta."""
        flags = kshield.F_POWERS if flags is None else flags
        maps = {FDS[n]: _bpfvm.HashMap(4, 8) for n in ("marked", "admins", "nonadmins", "slices", "unproven", "sgids")}
        maps.update({FDS["sessions"]: _bpfvm.HashMap(8, 8), FDS["state"]: _bpfvm.HashMap(4, 8, {bytes(4): struct.pack("<Q", flags)}),
                     FDS["seq"]: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)}), FDS["log"]: _bpfvm.HashMap(8, kguard.VALUE),
                     FDS["powers"]: _bpfvm.HashMap(up.KEY, 8, {k: struct.pack("<Q", v) for k, v in (powers or {}).items()}),
                     FDS["unit_names"]: _bpfvm.HashMap(8, up.NAME), FDS["aliases"]: _bpfvm.HashMap(8, rareasks.ALIAS_LEN)})
        vm, task = _bpfvm.VM(maps, pid=pid, now=10 ** 12, uid=uid), _bpfvm.TASK

        def link(at, to, n=8):
            vm.put(at, to.to_bytes(n, "little"))
        link(task + OFF["loginuid"], kguard.UNSET if cls == "service" else 1000, 4)
        if cls in ("nonadmin", "admin"):
            maps[FDS[cls + "s"]].items[struct.pack("<I", 1000)] = struct.pack("<Q", vm.cgroup + 2)
        link(task + OFF["group_leader"], task)
        link(task + OFF["thread_pid"], LINKS)
        link(LINKS + OFF["pid_level"], level, 4)
        link(task + OFF["task_cred"], LINKS + 0x1000)
        link(LINKS + 0x1000 + OFF["cred_uid"], uid, 4)
        link(LINKS + 0x1000 + OFF["cred_euid"], uid if euid is None else euid, 4)
        link(task + OFF["cgroups"], LINKS + 0x2000)
        link(LINKS + 0x2000 + OFF["dfl_cgrp"], LINKS + 0x3000)
        link(LINKS + 0x3000 + OFF["cg_level"], 2 if unit else 1, 4)
        link(LINKS + 0x3000 + OFF["cg_kn"], LINKS + 0x5000)
        link(LINKS + 0x5000 + OFF["kn_name"], LINKS + 0x6000)
        vm.put(LINKS + 0x6000, unit.encode() + b"\0")
        if hook == "autoload":
            vm.put(LINKS + 0x7000, args[0].encode() + b"\0")
            args = (LINKS + 0x7000,)
        for n, a in enumerate(args):
            link(_bpfvm.CTX + 8 * n, a)
        r = vm.run(self.CODE[hook], limit=10 ** 5)
        self.assertIn(r, (0, -b.EPERM))
        rows = [kguard.decode(k, v) for k, v in vm.items(FDS["log"]).items()]
        if not rows:
            self.assertEqual(r, 0)
            return False, None
        self.assertEqual(rows[0]["denied"], r != 0)
        self.vm = vm
        shield = mock.Mock(alias_of=lambda n: maps[FDS["aliases"]].items.get(struct.pack("<Q", n), b"").split(b"\0")[0].decode(),
                           unit_name=lambda cg: maps[FDS["unit_names"]].items.get(struct.pack("<Q", cg), b"").split(b"\0")[0].decode())
        rareasks.describe(rows[0], shield)
        return r != 0, rows[0]

    def test_the_common_ones_and_the_kernel_leave_no_trace(self):
        on = self.message(units=["app.service"])
        for family in rareasks.COMMON:
            self.assertEqual(self.ask("sockfam", family, 1, 0, 0, powers=on), (False, None))
        self.assertEqual(self.ask("sockfam", 38, 5, 0, 1, powers=on), (False, None))
        for alias in ("net-pf-10", "net-pf-17", "binfmt-464c", "netdev-eth0", "crypto-sha1", "x" * 60):
            self.assertEqual(self.ask("autoload", alias, powers=on), (False, None), alias)

    def test_root_is_not_looked_at_outside_a_container(self):
        on = self.message(units=["app.service"])
        for kw in ({"uid": 0}, {"euid": 0}, {"unit": "user-1000.slice", "euid": 0, "cls": "nonadmin"}):
            self.assertEqual(self.ask("sockfam", 38, 5, 0, 0, powers=on, **kw), (False, None), kw)
        self.assertFalse(self.ask("sockfam", 30, 5, 0, 0, uid=0, level=1, unit="docker-1.scope", powers=on)[0])

    def test_a_service_has_its_own_list(self):
        on = self.message(["app.service|family:38|netfam", "app.service|alias:fs-udf|autoload"], ["app.service", "b.service"])
        self.assertEqual(self.ask("sockfam", 38, 5, 0, 0, powers=on), (False, None))
        self.assertEqual(self.ask("autoload", "fs-udf", powers=on), (False, None))
        self.assertEqual(self.ask("autoload", "net-pf-38", powers=on), (False, None))       # el módulo de su familia
        for hook, args, value in (("sockfam", (30, 5, 0, 0), "30"), ("autoload", ("fs-udg",), "fs-udg")):
            denied, ev = self.ask(hook, *args, powers=on)
            self.assertEqual((denied, ev["value"], ev["unit"], ev["class"], ev["pid"]), (True, value, "app.service", "service", 77))
        self.assertTrue(self.ask("sockfam", 38, 5, 0, 0, unit="b.service", powers=on)[0])
        self.assertTrue(self.ask("sockfam", 38, 5, 0, 0, unit="b.service", level=1, powers=on)[0])   # en un espacio de pids suyo

    def test_what_is_still_being_learned_is_noted(self):
        for on, flags in ((self.message(), None), (self.message(units=["app.service"], on=()), None),
                          (self.message(units=["app.service"]), 0),
                          (self.message(units=["app.service"], hold=["app.service|netfam|start"]), None)):
            denied, ev = self.ask("sockfam", 38, 5, 0, 0, powers=on, flags=flags)
            self.assertEqual((denied, ev["unit"], ev["value"]), (False, "app.service", "38"))

    def test_the_sessions_share_theirs(self):
        on = self.message(["user.slice|family:38|netfam"])
        kw = {"unit": "user-1000.slice", "powers": on}
        self.assertEqual(self.ask("sockfam", 38, 5, 0, 0, cls="nonadmin", **kw), (False, None))
        for level in (0, 1):
            denied, ev = self.ask("sockfam", 30, 5, 0, 0, cls="nonadmin", level=level, **kw)
            self.assertEqual((denied, ev["unit"]), (True, "user.slice"), level)
        self.assertEqual(self.ask("sockfam", 30, 5, 0, 0, cls="admin", **kw), (False, None))
        self.assertFalse(self.ask("sockfam", 30, 5, 0, 0, cls="service", **kw)[0])
        for alias in rareasks.SESSION_KNOWN:
            self.assertEqual(self.ask("autoload", alias, cls="nonadmin", **kw), (False, None), alias)
        self.assertEqual(self.ask("sockfam", 38, 5, 0, 0, unit="cron.service", powers=on), (False, None))
        self.assertTrue(self.ask("sockfam", 30, 5, 0, 0, unit="cron.service", powers=on)[0])
        self.assertEqual(self.ask("sockfam", 30, 5, 0, 0, unit="userdbd.service", powers=on)[1]["unit"], "userdbd.service")

    def test_looking_at_the_connections_and_the_wifi(self):
        """`ss` pregunta por todas las familias y protocolos que conoce, y nadie los pidió antes."""
        diag = "net-pf-16-proto-4-type-"
        for alias in (*(f"{diag}{f}" for f in (1, 2, 10, 16, 17, 30, 40, 44)), "net-pf-16-proto-16-family-nl80211",
                      *(f"{diag}{f}-{p}" for f in (2, 10) for p in (6, 17, 132, 136, 255, 262))):
            self.assertIn(alias, rareasks.SESSION_KNOWN)

    def test_a_refused_one_that_is_no_longer_known_is_told_too(self):
        """El núcleo recuerda los últimos alias: con el suyo ya fuera se dice lo mismo, sin nada que aceptar."""
        for unit in (rareasks.SESSIONS, "docker-0a.scope", "app.service"):
            for text in ("", "un alias que no es"):
                ev = {"hook": "autoload", "unit": unit, "value": text, "uid": NOBODY, "denied": True}
                f, = rareasks.findings_for(ev, {"pid": 7}, "x", "ana", "negado", "nonadmin")
                self.assertEqual((f["sev"], f["target"]["asked"], f["fp_key"][-2:], "item" in f, "set" in f), ("high", "", "|?", False, False))
                self.assertIn("ya no se sabe cuál", f["detail"])
                self.assertNotIn("arx accept", f["why"])
                f, = rareasks.findings_for({**ev, "value": "net-pf-40"}, {"pid": 7}, "x", "ana", "negado", "nonadmin")
                self.assertTrue(f["item"] and "arx accept" in f["why"])
                self.assertEqual(rareasks.findings_for({**ev, "denied": False}, {"pid": 7}, "x", "ana", "v", "nonadmin"), [])

    def test_an_adapter_that_shows_up_later(self):
        sh = kshield.ShieldMaps.__new__(kshield.ShieldMaps)
        sh.powers_fd, sh.powers_msg, sh.powers_notes, sh.powers_snaps, sh.powers_families = 9, {}, [], {}, set()
        with mock.patch.object(sh, "set_powers") as again:
            for families, want in ((set(), False), ({"31"}, True)):
                with mock.patch.object(rareasks, "session_families", return_value=families):
                    self.assertEqual((sh.powers_again(), again.called), (want, want))

    def test_the_containers_share_theirs(self):
        on = self.message(units=["app.service"])
        kw = {"unit": "docker-0a.scope", "level": 1, "powers": on}
        for alias in (*rareasks.CONTAINER_KNOWN, "nft-expr-nat", "xt_conntrack", "ip6table_nat"):
            self.assertEqual(self.ask("autoload", alias, **kw), (False, None), alias)
        for hook, args, want in (("sockfam", (30, 5, 0, 0), True), ("sockfam", (38, 5, 0, 0), False), ("autoload", ("algif-hash",), False),
                                 ("autoload", ("fs-udf",), True)):
            denied, ev = self.ask(hook, *args, **kw)
            self.assertEqual((denied, ev["unit"]), (want, "containers"), args)
            self.assertFalse(self.ask(hook, *args, uid=0, **kw)[0])

    def test_each_thing_asked_has_its_record(self):
        keys = set()
        for family in (15, 29, 30, 38, 40):
            self.ask("sockfam", family, 5, 0, 0, powers={}, pid=(1 << 22) - 1)
            key, = self.vm.maps[FDS["log"]].items
            keys.add(key)
            self.assertEqual(kguard.decode(key, bytes(kguard.VALUE))["pid"], (1 << 22) - 1)
        self.assertEqual(len(keys), 5)

    def test_the_items(self):
        for good in ("a.service|family:38|netfam", "user.slice|alias:net-pf-16-proto-4-type-1|autoload"):
            self.assertTrue(up.split_item(good), good)
        for bad in ("a.service|/usr/bin/x|netfam", "a.service|family:038|netfam", "a.service|family:|netfam", "a.service|alias:a b|autoload",
                    "a.service|family:38|autoload", "a.service|alias:x|execmem", "a.service|alias:" + "x" * 55 + "|autoload"):
            self.assertIsNone(up.split_item(bad), bad)

    def test_the_finding(self):
        def found(hook="netfam", value="38", cls="service", **kw):
            ev = {"hook": hook, "value": value, "unit": "app.service", "uid": 1000, "denied": False, **kw}
            return up.findings_for(ev, {"pid": 7}, "x", None, "v", cls)
        with mock.patch.object(kdoors, "modules_of", side_effect=lambda a: ["m"] if a != "nothing" else []), \
                mock.patch.object(up, "_known", {"app.service|family:15|netfam"}):
            f, = found()
            self.assertEqual((f["sev"], f["item"], f["set"]), ("med", "app.service|family:38|netfam", up.SET))
            self.assertEqual(found("autoload", "net-pf-38")[0]["fp_key"], f["fp_key"])
            self.assertEqual(found(denied=True, package_tx=True)[0]["sev"], "high")
            self.assertEqual(found(unit="cron.service")[0]["item"], "user.slice|family:38|netfam")
            self.assertEqual([x["sev"] for x in (*found(unit="containers"), *found(unit="containers", value="30"))], ["low", "med"])
            self.assertEqual(found(value="15"), [])
            self.assertEqual(len(found(value="15", denied=True)), 1)
            for kw in ({"package_tx": True}, {"cls": "admin"}, {"value": ""}, {"hook": "autoload", "value": "nothing"}, {"unit": ""}):
                self.assertEqual(found(**kw), [], kw)

    def test_observe_only_takes_these_two_away(self):
        msg = {"on": ["execmem", "netfam", "autoload"], "items": []}
        self.assertEqual(rareasks.allowed(msg, False)["on"], ["execmem"])
        self.assertIs(rareasks.allowed(msg, True), msg)
        self.assertEqual(rareasks.refused(["libw", "autoload"], False), ["libw"])
        for value, want in ((None, True), ("enforce", True), ("observe", False), ("other", True)):
            self.assertIs(kguard.settings({"kernel": {"autoload": value} if value else {}})["rare"], want)

    def test_loosening_it_asks_for_the_window(self):
        from arx.modules import selfprotect
        gate = mock.Mock(kc_rare=True, mod_unlocked_until=0, events=[], lock=mock.MagicMock())
        selfprotect.Keeper._sync_rare_locked(gate, False)
        self.assertEqual((gate.kc_rare, len(gate.events)), (True, 1))
        gate.mod_unlocked_until = 1e12
        selfprotect.Keeper._sync_rare_locked(gate, False)
        self.assertEqual((gate.kc_rare, gate._shield_refresh.call_count), (False, 1))


PROG, FUNC = 0x90000, 0x91000


class Loads(unittest.TestCase):
    """Un programa que un servicio o un contenedor carga en el núcleo: cuál es, si se le conoce y qué se hace."""
    CODE = {}
    KPROBE, FALCO = "2:0:r:", "26:24:r:sys_enter"

    @classmethod
    def setUpClass(cls):
        cls.CODE = {h: kguard.program(h, OFF, FDS) for h in ("bpfask", "memdev", "bpfprog")}

    def message(self, items=(), units=(), hold=(), boxes=None):
        return up.entries({"v": up.VERSION, "items": list(items), "units": list(units), "on": ["bpfload"], "hold": list(hold),
                           "keys": {}, "boxes": {str(k): v for k, v in (boxes or {}).items()}}, lambda *_: None)

    def load(self, text, *, unit="falco.service", level=2, powers=None, uid=0, cls="service", length=100, cmd=5, inner=0, pid=77):
        """(negado, registro o None) de `bpf(cmd)`, lo que pregunta el comprobador y `bpf_prog`, seguidos y en el mismo hilo."""
        raw = bpfasks.raw(text)
        kind, attach, how = struct.unpack_from("<IIQ", raw)
        maps = {FDS[n]: _bpfvm.HashMap(4, 8) for n in ("marked", "admins", "nonadmins", "slices", "unproven", "sgids")}
        maps.update({FDS["sessions"]: _bpfvm.HashMap(8, 8), FDS["seq"]: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)}),
                     FDS["state"]: _bpfvm.HashMap(4, 8, {bytes(4): struct.pack("<Q", kshield.F_POWERS)}),
                     FDS["log"]: _bpfvm.HashMap(8, kguard.VALUE), FDS["exempt"]: _bpfvm.HashMap(24, 8),
                     FDS["powers"]: _bpfvm.HashMap(up.KEY, 8, {k: struct.pack("<Q", v) for k, v in (powers or {}).items()}),
                     FDS["unit_names"]: _bpfvm.HashMap(8, up.NAME), FDS["aliases"]: _bpfvm.HashMap(8, rareasks.ALIAS_LEN),
                     FDS["tasknote"]: _bpfvm.HashMap(4, 8), FDS["arxid"]: _bpfvm.HashMap(8, 8), FDS["hashes"]: _bpfvm.HashMap(32, 8)})
        vm, task = _bpfvm.VM(maps, pid=pid, now=10 ** 12, uid=uid), _bpfvm.TASK

        def link(at, to, n=8):
            vm.put(at, to.to_bytes(n, "little"))
        link(task + OFF["loginuid"], kguard.UNSET if cls == "service" else 1000, 4)
        if cls != "service":
            maps[FDS[cls + "s"]].items[struct.pack("<I", 1000)] = struct.pack("<Q", vm.cgroup + 2)
        link(task + OFF["group_leader"], task)
        link(task + OFF["thread_pid"], LINKS)
        link(LINKS + OFF["pid_level"], inner, 4)
        link(task + OFF["task_cred"], LINKS + 0x1000)
        link(LINKS + 0x1000 + OFF["cred_uid"], uid, 4)
        link(LINKS + 0x1000 + OFF["cred_euid"], uid, 4)
        link(task + OFF["cgroups"], LINKS + 0x2000)
        link(LINKS + 0x2000 + OFF["dfl_cgrp"], LINKS + 0x3000)
        link(LINKS + 0x3000 + OFF["cg_level"], level, 4)
        link(LINKS + 0x3000 + OFF["cg_kn"], LINKS + 0x5000)
        link(LINKS + 0x5000 + OFF["kn_name"], LINKS + 0x6000)
        vm.put(LINKS + 0x6000, unit.encode() + b"\0")
        link(PROG + OFF["prog_type"], kind, 4)
        link(PROG + OFF["prog_attach"], attach, 4)
        link(PROG + OFF["prog_len"], length, 4)
        link(PROG + OFF["prog_aux"], PROG + 0x100)
        link(PROG + OFF["prog_override"] // 8, bool(how & bpfasks.CHANGES) << OFF["prog_override"] % 8, 1)
        link(PROG + 0x100 + OFF["aux_func"], FUNC if raw[16] else 0)
        vm.put(FUNC, raw[16:])

        def call(hook, arg):
            link(_bpfvm.CTX, arg)
            return vm.run(self.CODE[hook], limit=10 ** 5)
        self.assertEqual(call("bpfask", cmd), 0)
        for bit, reason in ((bpfasks.READS, "LOCKDOWN_BPF_READ_KERNEL"), (bpfasks.WRITES, "LOCKDOWN_BPF_WRITE_USER")):
            if how & bit:
                self.assertEqual(call("memdev", OFF["lockdown"][reason]), 0)
        maps[FDS["log"]].items.clear()
        r = call("bpfprog", PROG)
        self.assertIn(r, (0, -b.EPERM))
        self.assertEqual(set(vm.items(FDS["tasknote"]).values()) - {bytes(8)}, set())       # la nota, cerrada
        rows = [kguard.decode(k, v) for k, v in vm.items(FDS["log"]).items()]
        if not rows:
            self.assertEqual(r, 0)
            return False, None
        self.assertEqual(rows[0]["denied"], r != 0)
        shield = kshield.ShieldMaps.__new__(kshield.ShieldMaps)
        shield.powers_msg = {"boxes": {str(struct.unpack_from("<Q", k, 80)[0]): "image:x" for k in powers or {}
                                       if k[:7] == b"images\0" and k[72:80] != bytes(8) and not k[64]}}
        shield.load_of = lambda n: bpfasks.text_of(maps[FDS["aliases"]].items.get(struct.pack("<Q", n), b""))
        shield.unit_name = lambda cg: maps[FDS["unit_names"]].items.get(struct.pack("<Q", cg), b"").split(b"\0")[0].decode()
        shield.box_of = lambda n: f"box {n - vm.cgroup}"
        bpfasks.describe(rows[0], shield)
        return r != 0, rows[0]

    def test_a_service_has_its_own_list(self):
        on = self.message([f"falco.service|prog:{self.FALCO}|bpfload"], ["falco.service"])
        self.assertEqual(self.load(self.FALCO, powers=on), (False, None))
        for other in (self.KPROBE, "26:24:-:sys_enter", "26:24:rw:sys_enter", "26:25:r:sys_enter", "26:24:r:sys_exit", "29:27:r:bpf_lsm_x"):
            denied, ev = self.load(other, powers=on)
            self.assertEqual((denied, ev["value"], ev["unit"], ev["class"], ev["pid"]), (True, other, "falco.service", "service", 77))
        self.assertEqual(self.load(self.FALCO, unit="b.service", powers=on)[0], False)      # sin observar todavía

    def test_what_is_still_being_learned_is_noted(self):
        for on in ({}, self.message([], []), self.message([], ["falco.service"], ["falco.service|bpfload|version"])):
            denied, ev = self.load(self.KPROBE, powers=on)
            self.assertEqual((denied, ev["unit"], ev["value"]), (False, "falco.service", self.KPROBE))

    def test_what_gives_nothing_leaves_no_trace(self):
        on = self.message([], ["falco.service"])
        for text, kw in (("1:0:-:", {}), ("15:6:-:", {}), ("2:0:-:", {"length": 2}), (self.KPROBE, {"cmd": 7}), (self.KPROBE, {"cmd": 13}),
                         (self.KPROBE, {"cmd": 0}), (self.KPROBE, {"unit": "user-1000.slice", "cls": "admin"}),
                         (self.KPROBE, {"unit": "", "level": 1, "pid": 1})):
            self.assertEqual(self.load(text, powers=on, **kw), (False, None), (text, kw))
        for text, kw in (("1:0:r:", {}), ("15:6:r:", {}), ("26:24:-:f", {"length": 2}), ("2:0:-:", {"length": 3})):
            self.assertTrue(self.load(text, powers=on, **kw)[0], (text, kw))

    def test_a_container_goes_by_its_image(self):
        cg = _bpfvm.VM({}).cgroup
        for at in (2, 5, 8):
            on = self.message([f"image:a|prog:{self.FALCO}|bpfload"], ["image:a", "image:b"], boxes={cg + at: "image:a", cg + 40: "image:b"})
            kw = {"unit": "docker-0a.scope", "level": 8, "inner": 1, "powers": on}
            self.assertEqual(self.load(self.FALCO, **kw), (False, None), at)
            denied, ev = self.load(self.KPROBE, **kw)
            self.assertEqual((denied, ev["value"], ev["unit"]), (True, self.KPROBE, f"box {at}"))
        other = self.message([f"image:a|prog:{self.FALCO}|bpfload"], ["image:a", "image:b"], boxes={cg + 2: "image:b"})
        self.assertTrue(self.load(self.FALCO, **{**kw, "powers": other})[0])
        for on in (self.message([], ["image:a"], boxes={}), self.message([], ["image:a"], ["image:a|bpfload|start"], {cg + 2: "image:a"})):
            self.assertFalse(self.load(self.KPROBE, **{**kw, "powers": on})[0])

    def test_one_of_systemd_brings_the_others(self):
        on = self.message(["a.service|prog:8:0:-:|bpfload"], ["a.service"])
        for text in bpfasks.SYSTEMD:
            self.assertEqual(self.load(text, unit="a.service", powers=on), (False, None), text)

    def test_the_items(self):
        for good in ("a.service|prog:2:0:r:|bpfload", "image:x+y|prog:29:27:rw:bpf_lsm_file_open|bpfload", "image:x|prog:new|bpfload"):
            self.assertTrue(up.split_item(good), good)
        for bad in ("a.service|/usr/bin/x|bpfload", "a.service|prog:2:0:x:|bpfload", "a.service|prog:2:0:r:" + "f" * 40 + "|bpfload",
                    "a.service|prog:2:0:r:|execmem", "image:x|/usr/bin/x|execmem"):
            self.assertIsNone(up.split_item(bad), bad)
        for boxes, want in (({"5": "image:a"}, {"5": "image:a"}), ({"x": "image:a"}, None), ({"5": "a.service"}, None), ([], None)):
            self.assertEqual(bpfasks.valid_boxes(boxes), want)


class Images(unittest.TestCase):
    """De qué imagen es cada contenedor, cuánto se observa y qué se dice."""

    def setUp(self):
        self.rows = {"v": 1, "kernel": {"k": 0}, "images": {}}
        for p in (mock.patch.dict(bpfasks._seen, {"at": 1e18, "rows": self.rows, "boxes": {}}), mock.patch.object(up, "_known", set()),
                  mock.patch.object(bpfasks, "_exe_changed", return_value=0.0), mock.patch.object(bpfasks, "_matured", return_value=True),
                  mock.patch.object(bpfasks, "_who", side_effect=lambda e: e["unit"])):
            p.start()
            self.addCleanup(p.stop)

    def image(self, name, days, whole=True, ref=0.0):
        self.rows["images"][name] = {"first": bpfasks.time.time() - days * 86400, "whole": whole, "refs": {"r": ref}}

    def found(self, unit, value="2:0:r:", cls="service", **kw):
        return up.findings_for({"hook": "bpfload", "value": value, "unit": unit, "uid": 0, "denied": False, **kw}, {"pid": 7}, "x", None, "v", cls)

    def test_a_new_image_is_learned_once_accepted(self):
        self.image("image:a", 1)
        first, other = self.found("image:a"), self.found("image:a", "3:0:-:")
        self.assertEqual((first[0]["item"], first[0]["sev"]), ("image:a|prog:new|bpfload", "med"))
        self.assertEqual(first[0]["fp_key"], other[0]["fp_key"])
        self.assertIs(bpfasks.learning("image:a"), False)
        up._known.add("image:a|prog:new|bpfload")
        self.assertIs(bpfasks.learning("image:a"), True)
        self.assertEqual(self.found("image:a")[0]["item"], "image:a|prog:2:0:r:|bpfload")
        self.image("image:a", 20)
        self.assertIs(bpfasks.learning("image:a"), False)

    def test_a_new_version_has_a_day(self):
        now = bpfasks.time.time()
        self.image("image:a", 20, ref=now - 60)
        self.assertEqual(bpfasks.waits(["image:a"], ["image:a|prog:2:0:r:|bpfload"]), {("image:a", "bpfload", "version")})
        self.assertEqual(bpfasks.waits(["image:a"], []), set())                 # quien nunca cargó nada no gana ese día
        self.rows["kernel"] = {"k": now - 60}
        self.assertEqual(bpfasks.waits(["a.service"], ["a.service|prog:2:0:r:|bpfload"]), {("a.service", "bpfload", "version")})
        self.image("image:b", 20, whole=False)
        self.assertEqual(bpfasks.waits(["image:b"], []), {("image:b", "bpfload", "start")})

    def test_an_image_that_changes_every_so_often_is_told_and_not_learned(self):
        now = bpfasks.time.time()
        self.image("image:a", 20, ref=now - 60)
        refs = self.rows["images"]["image:a"]["refs"]
        up._known.add("image:a|prog:3:0:-:|bpfload")
        self.assertIs(bpfasks.learning("image:a"), True)
        refs.update({str(n): now - n * 86400 for n in range(1, bpfasks.OFTEN)})
        self.assertIs(bpfasks.learning("image:a"), False)
        self.assertEqual(bpfasks.waits(["image:a"], up._known), {("image:a", "bpfload", "version")})          # y sigue sin negarse
        self.assertEqual(self.found("image:a")[0]["item"], "image:a|prog:2:0:r:|bpfload")
        refs.update({str(n): now - 30 * 86400 for n in range(bpfasks.REFS_MAX)})
        self.assertIs(bpfasks.learning("image:a"), False)                       # no caben más: no se sabe si alguna es nueva
        self.assertEqual(bpfasks.waits(["image:a"], up._known), {("image:a", "bpfload", "version")})

    def test_the_versions_that_run_do_not_take_turns(self):
        from arx.modules import containers
        now, n = 10 ** 9, bpfasks.REFS_KEPT + 4
        boxes = [(5 + i, {"cgroup": f"/system.slice/docker-{i}.scope", "runtime": "docker", "id": str(i)}, now - 200) for i in range(n)]
        with mock.patch.object(bpfasks, "find_boxes", side_effect=lambda *a: boxes), mock.patch.object(bpfasks, "load", return_value=self.rows), \
                mock.patch.object(containers, "image_name", return_value="app"), mock.patch("arx.config.write_json") as write, \
                mock.patch.object(containers, "image_ref", side_effect=lambda box: "app:" + box["id"]):
            bpfasks.sweep(None, now, force=True)
            (row,), writes = self.rows["images"].values(), write.call_count
            for later in (30, 60, 90):
                bpfasks.sweep(None, now + later, force=True)
            self.assertEqual((len(row["refs"]), set(row["refs"].values()), write.call_count), (n, {now}, writes))
            del boxes[2:]
            bpfasks.sweep(None, now + 120, force=True)                          # las que ya no están dejan sitio
            self.assertEqual(len(row["refs"]), bpfasks.REFS_KEPT)
            self.assertLessEqual({"app:0", "app:1"}, set(row["refs"]))

    def test_the_finding(self):
        self.image("image:a", 20)
        up._known.add("a.service|prog:3:0:-:|bpfload")
        f, = self.found("a.service")
        self.assertEqual((f["sev"], f["item"], f["set"]), ("med", "a.service|prog:2:0:r:|bpfload", up.SET))
        self.assertEqual(self.found("image:a", denied=True, package_tx=True)[0]["sev"], "high")
        self.assertEqual(self.found("a.service", "3:0:-:"), [])
        self.assertEqual(self.found("a.service", package_tx=True), [])
        self.assertEqual(self.found("a.service", cls="admin"), [])
        self.assertNotIn("item", self.found("docker-0a.scope")[0])              # sin su imagen, no hay a quién aprendérselo
        self.assertEqual(len(self.found("", "", denied=True)), 1)

    def test_the_containers_that_run_are_seen(self):
        box, now = {"cgroup": "/system.slice/docker-1.scope", "runtime": "docker", "id": "1"}, 10 ** 9
        from arx.modules import containers
        with mock.patch.object(bpfasks, "find_boxes", return_value=[(5, box, now - 200)]), mock.patch.object(bpfasks, "load", return_value=self.rows), \
                mock.patch.object(containers, "image_name", return_value="docker.io/falcosecurity/falco"), \
                mock.patch.object(containers, "image_ref", return_value="falco:1"), mock.patch("arx.config.write_json") as write:
            self.assertEqual(bpfasks.sweep(None, now, force=True), {5: "image:docker.io+falcosecurity+falco"})
            row = self.rows["images"]["image:docker.io+falcosecurity+falco"]
            self.assertEqual((row["first"], row["whole"], row["refs"]), (now, False, {"falco:1": now}))      # nació antes que el programa
            bpfasks.sweep(bpfasks.time.monotonic() - 300, now, force=True)
            self.assertTrue(row["whole"])
            writes = write.call_count
            bpfasks.sweep(bpfasks.time.monotonic() - 300, now + 60, force=True)
            self.assertEqual(write.call_count, writes)


class WhoAdministers(unittest.TestCase):
    """A39: el gate de una instalación nueva sabe, sin sudo, quién seguro que no administra."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.put("sudoers", "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
        self.put("nsswitch", "passwd: files systemd\n")
        for key, value in (("SUDOERS", (self.at("sudoers"),)), ("SUDOERS_D", ()), ("SUDO_CONF", self.at("sudo.conf")),
                           ("SUDOERS_OTHER", (self.at("rs"),)), ("NSSWITCH", self.at("nsswitch")), ("HOMED", self.at("homed"))):
            p = mock.patch.object(admins, key, value)
            p.start()
            self.addCleanup(p.stop)
        admins.invalidate()
        self.addCleanup(admins.invalidate)

    def at(self, name):
        return os.path.join(self.d, name)

    def put(self, name, text):
        with open(self.at(name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    def may(self, line="", groups=("luis", "web")):
        self.put("sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL) ALL\n" + line)
        return admins.sudo_may_name("luis", 1001, {1001, 33}, set(groups))

    def test_only_a_line_that_could_name_it_counts(self):
        for line in ("", "# luis ALL=(ALL) ALL\n", "ana ALL=(luis) ALL\n", "Defaults:luis !lecture\n", "Runas_Alias R = luis\n",
                     "#1002 ALL=ALL\n", "%#44 ALL=ALL\n", "User_Alias OPS = ana, pepe\nOPS ALL=ALL\n", "luisa ALL=ALL\n"):
            self.assertFalse(self.may(line), line)
        for line in ("luis ALL=ALL\n", "LUIS ALL=ALL\n", "ana , luis ALL=ALL\n", "ana, \\\n luis ALL=ALL\n", "#1001 ALL=ALL\n", "%web ALL=ALL\n",
                     "%#33 ALL=ALL\n", "ALL ALL=(ALL) ALL\n", "ALL, !ana ALL=ALL\n", "User_Alias A = ana : B = luis\nB ALL=ALL\n",
                     "+net ALL=ALL\n", "%:dir ALL=ALL\n", '"luis" ALL=ALL\n', "%dom\\ users ALL=ALL\n"):
            self.assertTrue(self.may(line), line)

    def test_rules_kept_elsewhere_are_not_known(self):
        self.assertFalse(self.may())
        self.put("sudo.conf", "# x\nPlugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\n")
        self.assertFalse(self.may())
        for text in ("Plugin sudoers_policy sudoers.so sudoers_file=/opt/s\n", "Plugin my_policy my.so\n"):
            self.put("sudo.conf", text)
            self.assertTrue(self.may(), text)
        os.unlink(self.at("sudo.conf"))
        self.put("rs", "")
        self.assertTrue(self.may())
        os.unlink(self.at("rs"))
        self.put("nsswitch", "passwd: files\nsudoers: files sss\n")
        self.assertTrue(self.may())

    def test_the_first_start(self):
        self.put("passwd", "root:x:0:0::/root:/bin/sh\nana:x:1000:1000::/:/bin/sh\nluis:x:1001:1001::/:/bin/sh\n")
        self.put("group", "sudo:x:27:ana\nana:x:1000:\nluis:x:1001:\n")
        groups = {"ana": {1000, 27}, "luis": {1001}}
        self.put("sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL) ALL\n")
        first = lastknown.First(lastknown.Local(self.at("passwd"), self.at("group")))
        policy = gate.Policy({}, admins=None)
        policy.admins = None
        self.assertTrue(policy.administers(1001))                               # sin nadie que lo diga, no se niega
        policy.first = first
        with mock.patch.object(admins, "_groups_of", lambda name, gid: groups[name]), \
                mock.patch.object(admins, "_by_groups", lambda name, gid: 27 in groups[name]), \
                mock.patch.object(admins, "_group_names", lambda name, gid: {"sudo"} if name == "ana" else {"luis"}), \
                mock.patch.object(admins, "_by_doas", lambda name, names: None), \
                mock.patch.object(admins.subprocess, "run", side_effect=AssertionError("un proceso")), \
                mock.patch("pwd.getpwnam", lambda n: mock.Mock(pw_uid={"ana": 1000, "luis": 1001}[n], pw_gid={"ana": 1000, "luis": 1001}[n])):
            self.assertEqual([policy.administers(u) for u in (0, 1000, 1001, 4242)], [True, True, False, True])
            self.put("sudoers", "root ALL=(ALL:ALL) ALL\nluis ALL=(ALL) NOPASSWD: ALL\n# mas\n")
            self.assertTrue(policy.administers(1001))
        policy.admins = {1001}                                                  # lo del guardián manda
        self.assertEqual([policy.administers(u) for u in (1000, 1001)], [False, True])


class Changed(unittest.TestCase):
    """Un fichero exceptuado deja de estarlo en el propio gancho que lo cambia."""
    KEY = struct.pack("<QIIQ", 900, 5, 11, 22)
    OTHER = struct.pack("<QIIQ", 901, 5, 11, 22)

    def change(self, uid=0, ino=900, arg=1, fds=FDS):
        vm = _bpfvm.VM({FDS["exempt"]: _bpfvm.HashMap(24, 8, {k: struct.pack("<Q", 1) for k in (self.KEY, self.OTHER)}),
                        FDS["fcaps"]: _bpfvm.HashMap(24, 4, {self.KEY: struct.pack("<I", 1)}),
                        FDS["exe_changes"]: _bpfvm.HashMap(4, 8, {bytes(4): bytes(8)})}, uid=uid)

        def link(at, to, n=8):
            vm.put(at, to.to_bytes(n, "little"))
        link(_bpfvm.CTX + 8 * arg, FILE)
        link(FILE + OFF["d_inode"], INODE)
        link(INODE + OFF["i_ino"], ino)
        link(INODE + OFF["i_sb"], SB)
        link(INODE + OFF["ctime_sec"], 22)
        link(INODE + OFF["ctime_nsec"], 11 | 1 << 31, 4)
        link(SB + OFF["s_dev"], 5, 4)
        self.assertEqual(vm.run(kshield.exe_changed_program(OFF, fds, arg)), 0)
        return (set(vm.maps[FDS["exempt"]].items), set(vm.maps[FDS["fcaps"]].items),
                struct.unpack("<Q", vm.items(FDS["exe_changes"])[bytes(4)])[0])

    def test_root_changes_one_of_them(self):
        for arg in (0, 1):
            self.assertEqual(self.change(arg=arg), ({self.OTHER}, set(), 1))
        alone = {k: v for k, v in FDS.items() if k != "fcaps"}
        self.assertEqual(self.change(fds=alone), ({self.OTHER}, {self.KEY}, 1))

    def test_the_rest_costs_nothing(self):
        whole = ({self.KEY, self.OTHER}, {self.KEY}, 0)
        self.assertEqual(self.change(ino=77), whole)
        self.assertEqual(self.change(uid=1000), whole, "un chmod que se va a negar no quita nada")

    def test_the_gate_writes_back_what_the_kernel_took(self):
        wrote = []
        sh = kshield.ShieldMaps.__new__(kshield.ShieldMaps)
        sh.exempt, sh.exempt_fd = {}, 3
        maps = kguard.SessionMaps.__new__(kguard.SessionMaps)
        maps.fcaps, maps.fcaps_at, maps.fcaps_fd = set(), None, 4
        with mock.patch.object(b, "map_update", lambda fd, k, v: wrote.append((fd, k))), mock.patch.object(b, "map_delete"):
            for at, want in ((0, 1), (0, 0), (1, 1), (None, 0)):
                wrote.clear()
                with mock.patch.object(sh, "changes", return_value=at), \
                        mock.patch.object(sh, "_refresh", lambda *a: sh.set_exempt({self.KEY: 1})):
                    sh.refresh()
                maps.set_fcaps({self.KEY}, at)
                self.assertEqual(wrote, [(3, self.KEY), (4, self.KEY)] * want, at)
        with mock.patch.object(sh, "changes", return_value=2):
            self.assertTrue(sh.stale())
        with mock.patch.object(sh, "changes", return_value=1):
            self.assertFalse(sh.stale())

    def test_what_changes_while_it_is_looked_at(self):
        """Lo que cambia entre la comprobación y su clave no entra; y si el núcleo quitó algo mientras, se mira otra vez."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "newuidmap")
        with open(path, "wb") as f:
            f.write(b"x")
        real = os.stat(path)
        st = mock.Mock(st_mode=0o100755, st_uid=0, st_ino=real.st_ino, st_ctime_ns=5_000_000_007, st_dev=1, st_size=1, st_mtime_ns=1)
        with mock.patch.object(kguard.os, "stat", return_value=st), mock.patch.object(kguard, "fcap_setid", return_value=True):
            for sec, want in ((5, 1), (6, 0)):
                key = struct.pack("<QIIq", real.st_ino, 5, 7, sec)
                with mock.patch.object(kshield, "exe_key_of", return_value=key):
                    self.assertEqual(len(kguard.fcap_keys([path], getxattr=lambda *a: b"")), want)
        told, count = [], [3, 4, 4, 4]
        maps, shield = mock.Mock(fcaps_at=3), mock.Mock(changes=lambda: count.pop(0))
        with mock.patch.object(kguard, "fcap_keys", lambda p, seen=None: told.append(dict(seen)) or set()):
            kguard.refresh_fcaps(maps, [path], shield, {"/x": 1})
        self.assertEqual((told, [c.args[1] for c in maps.set_fcaps.call_args_list]), ([{"/x": 1}, {}], [3, 4]))


class Runtimes(unittest.TestCase):
    """Un runtime conocido por su sitio vale mientras nadie lo reescriba en ese mismo fichero."""

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.runc = os.path.join(self.dir, "runc")
        self.write(b"uno")
        self.shield = self.fresh()

    def write(self, data, path=None):
        with open(path or self.runc, "wb") as f:
            f.write(data)

    def fresh(self):
        sh = kshield.ShieldMaps.__new__(kshield.ShieldMaps)
        sh.exempt, sh.hashes, sh.learned_rt = {}, set(), {}
        sh.set_exempt = lambda keys: setattr(sh, "exempt", dict(keys))
        sh.set_hashes = lambda h: setattr(sh, "hashes", set(h))
        sh.set_swapdevs = sh.set_arxid = lambda *a: None
        return sh

    def look(self, sh=None, packaged=()):
        """(¿con su excepción?, ¿su contenido está entre los resúmenes?)"""
        sh = sh or self.shield
        with mock.patch.object(kshield, "exempt_paths", lambda *a: {self.runc: kshield.X_RUNTIME | kshield.X_BPFREAD}), \
                mock.patch.object(kshield, "_comms", dict), mock.patch.object(kshield, "inner_runtime_verdicts", lambda **k: []), \
                mock.patch.object(kshield, "swap_devices", set), mock.patch.object(kshield, "arx_ids", set), \
                mock.patch.object(kshield, "verified_files", lambda paths: frozenset(p for p in paths if p in packaged)), \
                mock.patch.object(kshield, "_trusted_chain", lambda p: True), \
                mock.patch.object(kguard, "sb_dev", lambda *a: 5), mock.patch.object(kguard, "own_mountinfo", lambda: ""):
            sh.refresh()
            bits = sh.exempt.get(kshield.exe_key_of(self.runc), 0)
            self.assertTrue(bits & kshield.X_BPFREAD, "lo demás que se le exceptúa no depende de esto")
        with open(self.runc, "rb") as f:
            return bool(bits & kshield.X_RUNTIME), hashlib.sha256(f.read()).digest() in sh.hashes

    def test_rewritten_in_place(self):
        self.assertEqual(self.look(), (True, True))
        os.chmod(self.runc, 0o755)
        self.assertEqual(self.look(), (True, True), "el mismo contenido")
        self.write(b"dos")
        self.assertEqual((self.look(), self.shield.rewritten), ((False, False), (self.runc,)))
        self.assertIsNotNone(kshield.rewritten_at(self.shield, self.runc))
        again = self.fresh()                                     # y tras reiniciar el gate, con lo que guardó
        again.first_seen = json.loads(json.dumps(selfprotect._runtimes_state(self.shield)))["seen"]
        self.assertEqual(self.look(again), (False, False))
        self.assertEqual(self.look(again, packaged=(self.runc,)), (True, True), "es el de su paquete")
        self.write(b"uno")
        self.assertEqual((self.look(), self.shield.rewritten), ((True, True), ()))

    def test_an_update_is_a_new_file(self):
        self.look()
        self.write(b"dos", self.runc + ".new")
        os.replace(self.runc + ".new", self.runc)
        self.assertEqual((self.look(), self.shield.rewritten), ((True, True), ()))
        self.assertIsNone(kshield.rewritten_at(self.shield, self.runc))

    def test_what_changes_while_it_is_read_does_not_count(self):
        real = kshield.runtime_mark
        with mock.patch.object(kshield, "runtime_mark", lambda p: (self.write(b"dos"), real(p))[1]), \
                mock.patch.object(kshield, "exe_key_of", return_value=struct.pack("<QIIq", os.stat(self.runc).st_ino, 5, 1, 1)):
            self.shield.learned_rt = {}
            self.assertEqual(self.shield.as_first_seen(((self.runc, kshield.exe_key_of(self.runc)),)), set())
        self.assertFalse(self.shield.first_seen)

    def test_a_rewritten_one_is_read_once(self):
        self.look()
        self.write(b"dos")
        with mock.patch.object(kshield.statsig, "RACY_NS", 0), mock.patch.object(kshield, "runtime_mark", side_effect=kshield.runtime_mark) as read:
            for _ in range(5):
                self.assertEqual(self.look(), (False, False))
            self.assertEqual(read.call_count, 1)
            self.assertEqual(self.look(packaged=(self.runc,)), (True, True), "su paquete se pregunta igual")
            before = os.stat(self.runc).st_ctime_ns
            while os.stat(self.runc).st_ctime_ns == before:      # con el margen a 0, dos escrituras en el mismo pulso son una
                self.write(b"tres")
            self.assertEqual((self.look(), read.call_count), ((False, False), 2))
        with mock.patch.object(kshield, "runtime_mark", side_effect=kshield.runtime_mark) as read:
            self.shield._rt_marks = {}
            self.look()
            self.look()
            self.assertEqual(read.call_count, 2, "recién escrito, su fecha aún no dice si cambió")

    def test_the_ones_that_are_not_read_keep_theirs(self):
        with mock.patch.object(kshield, "RUNTIMES_MAX", 0):
            self.assertEqual((self.look(), self.shield.unlooked, self.shield.rewritten), ((True, False), (self.runc,), ()))
        again = self.fresh()
        self.assertEqual((self.look(again), again.unlooked), ((True, True), ()))
        self.assertIn("2 runtimes", kcover.shield_report({"kcover": [], "unlooked_runtimes": 2})["missing"]["runtimes"])
        self.assertNotIn("runtimes", kcover.shield_report({"kcover": []})["missing"])

    def test_run_from_memory_after_being_rewritten(self):
        """Se niega la primera vez, se dice alto y se aprende el nuevo por su clave."""
        self.look()
        self.write(b"dos")
        self.look()
        ev = {"hook": "memexec", "cls": "service", "exe": self.runc, "pid": 7, "uid": 0, "denied": True,
              "self_clone": hashlib.sha256(b"dos").hexdigest(), "self_clone_exe": self.runc}
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        with mock.patch.object(kshield, "_trusted_chain", lambda p: True), mock.patch.object(kguard, "sb_dev", lambda *a: 5), \
                mock.patch.object(k, "_put_state") as put, mock.patch.object(k, "_shield_refresh"):
            k._learn_self_clones(mock.Mock(shield=self.shield), [ev])
        self.assertIn(self.runc, put.call_args[0][1]()["runtimes"])
        self.assertEqual((self.look(), self.shield.rewritten), ((True, True), ()))
        (f,) = kshield.findings_for(ev, {}, "runc", "root", "negado", "service")
        self.assertEqual((f["kind"], f["sev"]), ("fileless_exec", "high"))
        self.assertIn("reescribió en su sitio", f["detail"])
        rep = kcover.shield_report({"kcover": [], "rewritten_runtimes": [self.runc]})
        self.assertIn("a partir del segundo pasa", rep["missing"][f"runtime:{self.runc}"])



class Located(unittest.TestCase):
    """La ruta de un programa que ya no está: sus nombres los apunta el núcleo y el gate busca dónde caen."""

    @classmethod
    def setUpClass(cls):
        Linked.setUpClass()

    def begin(self, *names):
        """Un intérprete de un servicio que abre su guion; `names`, su ruta desde su nombre hacia arriba."""
        t = Linked()
        vm = t.begin(b"python3\0/srv/run-job\0", "python3")
        self.path(vm, *names)
        return t, vm

    def path(self, vm, *names):
        at = [NAME] + [0x5000000000 + 0x1000 * n for n in range(1, len(names))]
        for n, name in enumerate(names):
            vm.link(at[n] + OFF["d_name"] + OFF["qstr_name"], at[n] + 0x100)
            vm.put(at[n] + 0x100, name + b"\0")
            vm.link(at[n] + OFF["d_parent"], at[min(n + 1, len(at) - 1)])

    def noted(self, vm):
        return dict(vm.items(FDS["exe_names"]))

    def test_where_the_program_is_is_noted_with_what_it_does(self):
        for form in FORMS:
            t, vm = self.begin(b"python3", b"bin", b"venv", b"/")
            self.assertEqual(t.opens(vm, "/srv/run-job", form), [("scriptw", 7000, 1000)])
            (key, raw), = self.noted(vm).items()
            self.assertEqual((key, raw[:16]), (struct.pack("<Q", 900), struct.pack("<IIQ", 5, 11, 22)))
            parts = [raw[i:i + up.EXE_PART].split(b"\0")[0] for i in range(16, up.EXE_VALUE, up.EXE_PART)]
            self.assertEqual(parts, [b"python3", b"bin", b"venv", b"/"] + [b""] * (up.EXE_DEPTH - 4))
            self.path(vm, b"other", b"/")                    # el mismo fichero, sin cambiar: vale lo apuntado
            t.opens(vm, "/srv/run-job", form)
            self.assertEqual(self.noted(vm), {key: raw})
            exempt = vm.maps[FDS["exempt"]].items
            exempt[struct.pack("<QIIQ", 900, 5, 11, 23)] = exempt[EXE]
            vm.link(EXEINODE + OFF["ctime_sec"], 23)         # ha cambiado (o le han cambiado el nombre): se apunta de nuevo
            t.opens(vm, "/srv/run-job", form)
            self.assertEqual(self.noted(vm)[key][16:].split(b"\0")[0], b"other")

    def test_the_rest_goes_on_when_the_path_does_not_fit(self):
        for form in FORMS:
            t, vm = self.begin(*[b"d" * 60] * 20, b"/")
            self.assertEqual(t.opens(vm, "/srv/run-job", form), [("scriptw", 7000, 1000)])
            raw, = self.noted(vm).values()
            self.assertEqual(raw[16:], (b"d" * (up.EXE_PART - 1) + b"\0") * up.EXE_DEPTH)
            self.assertIsNone(up.exe_path(raw, 900, "1 1 0:5 / / rw - ext4 x rw\n"))
            t, vm = self.begin(b"python3", b"/")
            vm.maps[FDS["powers"]] = _bpfvm.HashMap(up.KEY, 8, {b"job.service".ljust(up.NAME, b"\0") + struct.pack("<Q", 2) + EXE: bytes(8)})
            self.assertEqual((t.opens(vm, "/srv/run-job", form), self.noted(vm)), ([], {}))      # lo aprendido no cuesta nada más

    def test_the_names_are_a_path_where_it_is_mounted(self):
        def noted(*names, dev=5):
            return struct.pack("<IIQ", dev, 0, 0) + b"".join(n[:up.EXE_PART - 1].ljust(up.EXE_PART, b"\0") for n in names).ljust(
                up.EXE_VALUE - 16, b"\0")
        with tempfile.TemporaryDirectory() as d:
            d, long = os.path.realpath(d), "n" * 70
            exe = os.path.join(d, "with space", long, "job")
            for other in (long + "2", long):
                os.makedirs(os.path.join(d, "with space", other))
                Path(d, "with space", other, "job").touch()
            ino = os.stat(exe).st_ino
            here = d.replace(" ", "\\040")
            for names, mounts, want in (
                    ((b"job", long.encode(), b"with space", b"/"), f"1 1 0:5 / {here} rw - ext4 x rw", exe),
                    ((b"job", long.encode(), b"with space", b"sub", b"/"), f"1 1 0:5 /sub {here} rw - btrfs x rw", exe),
                    ((b"job", long.encode(), b"/"), f"1 1 0:5 / {here}/with\\040space rw - ext4 x rw", exe),
                    ((b"job", long.encode(), b"with space", b"/"), f"1 1 0:6 / {here} rw - ext4 x rw", None),
                    ((b"job", long.encode(), b"with space", b"/"), f"1 1 0:5 /sub {here} rw - ext4 x rw", None),
                    ((b"job", b"with space", b"/"), f"1 1 0:5 / {here} rw - ext4 x rw", None),
                    ((b"job", b"..", b"/"), f"1 1 0:5 / {here} rw - ext4 x rw", None)):
                self.assertEqual(up.exe_path(noted(*names), ino, f"basura\n{mounts}\n"), want, (names, mounts))
            whole = noted(b"job", long.encode(), b"with space", b"/")
            self.assertIsNone(up.exe_path(whole, ino + 10 ** 6, f"1 1 0:5 / {here} rw - ext4 x rw\n"))
            self.assertIsNone(up.exe_path(None, ino, ""))

    def test_the_gate_asks_the_kernel_first(self):
        m = object.__new__(kshield.ShieldMaps)
        m.paths_keys, m.exes_fd = {}, 9
        for raw, path, want, gone in ((b"x", "/opt/venv/bin/python3", "/opt/venv/bin/python3", 0), (b"x", None, "/usr/bin/x", 1),
                                      (None, None, "/usr/bin/x", 0)):
            with mock.patch.object(b, "_elem", lambda *a, raw=raw: raw), mock.patch.object(b, "map_delete") as drop, \
                    mock.patch.object(up, "exe_path", lambda *a, path=path: path), mock.patch.object(up, "find_exe", lambda *a: "/usr/bin/x"):
                self.assertEqual((m.exe_of(900, "job.service"), drop.call_count), (want, gone))


if __name__ == "__main__":
    unittest.main()
