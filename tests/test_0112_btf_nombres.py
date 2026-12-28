"""0.1.2 · Los argumentos de los ganchos se buscan por su nombre en el BTF del núcleo que corre, también cuando ese núcleo
les pone un sufijo para el verificador (`file__nullable`); y los programas miran si es nulo el que puede serlo antes de
leer nada por él.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bindtrace, bpflsm, kbrake, kguard, kshield, modguard, tpmlock  # noqa: E402
from test_060_bpflsm import BTFBuilder  # noqa: E402
from test_0112_bpf_alcance import FULL_OFF, AnyFds, AnyOff, kguard_fdsets  # noqa: E402
from test_0112_lim_kernel import OFF  # noqa: E402

FUNCS = {"bpf_lsm_file_permission": ["file", "mask"], "bpf_lsm_file_open": ["file"],
         "bpf_lsm_inode_unlink": ["dir", "dentry"], "bpf_lsm_path_truncate": ["path"], "bpf_lsm_file_truncate": ["file"],
         "bpf_lsm_mmap_file": ["file", "reqprot", "prot", "flags"],
         "bpf_lsm_inode_rename": ["old_dir", "old_dentry", "new_dir", "new_dentry"],
         "bpf_lsm_bprm_check_security": ["bprm"], "bpf_lsm_cred_prepare": ["new", "old", "gfp"],
         "security_vm_enough_memory_mm": ["mm", "pages"],
         "bpf_lsm_file_mprotect": ["vma", "reqprot", "prot"],
         "bpf_lsm_task_fix_setuid": ["new", "old", "flags"], "bpf_lsm_task_fix_setgid": ["new", "old", "flags"],
         "bpf_lsm_task_fix_setgroups": ["new", "old"], "bpf_lsm_ptrace_access_check": ["child", "mode"],
         "bpf_lsm_file_ioctl": ["file", "cmd", "arg"], "bpf_lsm_unix_stream_connect": ["sock", "other", "newsk"],
         "bpf_lsm_userns_create": ["cred"], "bpf_lsm_locked_down": ["what"], "bpf_lsm_bprm_creds_from_file": ["bprm", "file"],
         "bpf_lsm_kernel_module_request": ["kmod_name"],
         "bpf_lsm_kernel_read_file": ["file", "id", "contents"], "bpf_lsm_kernel_load_data": ["id", "contents"],
         "bpf_lsm_bpf": ["cmd", "attr", "size"], "bpf_lsm_bpf_prog": ["prog"], "bpf_lsm_socket_post_create": ["sock", "family", "type", "protocol", "kern"],
         "bpf_lsm_socket_create": ["family", "type", "protocol", "kern"],
         "bpf_lsm_socket_bind": ["sock", "address", "addrlen"], "bpf_lsm_inode_setattr": ["idmap", "dentry", "attr"],
         "bpf_lsm_sb_mount": ["dev_name", "path", "type", "flags", "data"], "bpf_lsm_move_mount": ["from_path", "to_path"],
         "bpf_lsm_task_kill": ["p", "info", "sig", "cred"],
         # tpmlock: la guarda de una sola apertura (con bpf en lsm=, y sin él por BPF_MODIFY_RETURN)
         "bpf_lsm_bpf_map": ["map", "fmode"], "security_bpf_map": ["map", "fmode"]}
READERS = (4, 45, 112, 113, 114, 115)   # bpf_probe_read y las suyas: aceptan cualquier dirección
SUFFIXES = ("", "__nullable", "__safe_trusted_or_null", "__ign", "__safe_rcu")


class AnyField(bpflsm.BTF):
    """El BTF de la prueba, con todos los campos que se le pidan: aquí se miran los argumentos."""

    def member(self, struct_name, field):
        return 8

    def size(self, name):
        return 128


def btf(rename=lambda func, i, name: name, cls=AnyField):
    b = BTFBuilder()
    u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
    ptr = b.add("", 2, 0, u64)
    for func, params in FUNCS.items():
        names = [rename(func, i, p) for i, p in enumerate(params)]
        proto = b.add("", 13, len(names), u64, b"".join(struct.pack("<II", b.s(n), ptr) for n in names))
        b.add(func, 12, 0, proto)
    return cls(b.blob())


def looked_for(t):
    """Dónde dice cada módulo que va cada argumento."""
    own = bpflsm.self_offsets(t)
    brake, guard, mod = kbrake.offsets(t), kguard.offsets(t), modguard.offsets(t)
    return {"kbrake": {k: brake[k] for k in ("hooks", "arg", "mmap_prot", "mmap_flags", "perm_mask", "rename_new")},
            "kguard": (guard["hooks"], guard["arg"], guard.get("incomplete")), "modguard": (mod["hooks"], mod["arg"]),
            "bindtrace": bindtrace.offsets(t),
            "bpflsm": {k: v for k, v in own.items() if k.endswith("_arg") or k == "setattr_dentry"},
            "tpmlock": {f: tpmlock.map_arg(t, f) for f in (tpmlock.LSM_HOOK, tpmlock.FMOD_HOOK)}}


def read_unlooked(code: bytes, arg: int) -> list[int]:
    """Las instrucciones que leen (o suman) por el puntero del argumento `arg` del gancho en algún camino en el que aún no
    se miró si es nulo: las que el verificador rechaza si ese argumento es `__nullable`."""
    insns = [struct.unpack_from("<BBhi", code, i) for i in range(0, len(code), 8)]
    bad, seen, todo = set(), set(), [(0, frozenset({(1, "ctx")}))]
    while todo:
        at = todo.pop()
        if at in seen:
            continue
        seen.add(at)
        pc, state = at
        op, regs, off, imm = insns[pc]
        d, s, r = regs & 15, regs >> 4, dict(state)
        cls, after = op & 7, pc + 1

        def put(where, what):
            r.pop(where, None)
            if what is not None:
                r[where] = what
        if op == 0x95:
            continue
        if op == 0x18:
            put(d, None)
            after += 1
        elif cls == 1:                                       # lee memoria
            if isinstance(r.get(s), int):
                bad.add(pc)
            put(d, pc if (r.get(s), off, op) == ("ctx", 8 * arg, 0x79) else r.get(("pila", off)) if s == 10 else None)
        elif cls in (2, 3):                                  # escribe
            if isinstance(r.get(d), int):
                bad.add(pc)
            if d == 10:
                put(("pila", off), r.get(s) if op == 0x7B else None)
        elif cls in (4, 7):
            if op == 0xBF:
                put(d, r.get(s))
            else:
                if op != 0xB7 and isinstance(r.get(d), int):
                    bad.add(pc)
                put(d, None)
        elif op == 0x85:                                     # a una función que lo quiere no nulo, mirado; a leer, da igual
            if imm not in READERS and any(isinstance(r.get(reg), int) for reg in range(1, 6)):
                bad.add(pc)
            for reg in range(6):
                put(reg, None)
        elif op == 0x05:
            after += off
        else:                                                # un salto con condición: mirar si es nulo
            known = {k: v for k, v in r.items() if v != r.get(d)} if isinstance(r.get(d), int) else r
            yes, no = (r, known) if op == 0x15 and imm == 0 else (known, r) if op == 0x55 and imm == 0 else (r, r)
            todo.append((after + off, frozenset(yes.items())))
            r = no
        todo.append((after, frozenset(r.items())))
    return sorted(bad)


class TheNames(unittest.TestCase):
    def params(self, *names):
        b = BTFBuilder()
        ptr = b.add("", 2, 0, 0)
        proto = b.add("", 13, len(names), 0, b"".join(struct.pack("<II", b.s(n), ptr) for n in names))
        b.add("f", 12, 0, proto)
        return kbrake.func_params(bpflsm.BTF(b.blob()), "f")

    def test_without_what_is_for_the_verifier(self):
        for suffix in SUFFIXES:
            self.assertEqual(self.params(f"file{suffix}", "prot", f"new_dentry{suffix}"), ["file", "prot", "new_dentry"])

    def test_an_exact_one_is_that_one(self):
        self.assertEqual(self.params("file__nullable", "file", "x"), ["file__nullable", "file", "x"])
        self.assertEqual(self.params("a__ign", "a__nullable"), ["a__ign", "a__nullable"])
        self.assertEqual(self.params("__unused", "", "_x"), ["__unused", "", "_x"])
        self.assertEqual(self.params("__unused", "x"), ["__unused", "x"])

    def test_every_module_finds_the_same(self):
        plain = looked_for(btf())
        self.assertEqual((plain["kbrake"]["arg"]["mmap"], plain["kguard"][1]["mmapx"]), (0, {"file": 0, "prot": 2, "flags": 3}))
        self.assertIsNone(plain["kguard"][2])
        self.assertEqual(plain["tpmlock"], {"bpf_lsm_bpf_map": 0, "security_bpf_map": 0})
        self.assertLessEqual(set(kguard.HOOKS.values()) | set(kbrake.HOOKS.values()) | set(modguard.HOOKS.values())
                             | {bindtrace.HOOK, bpflsm.SETATTR_HOOK, *(h for h, _a in bpflsm.MOUNT_HOOKS.values())}, set(FUNCS))
        for suffix in SUFFIXES[1:]:
            self.assertEqual(looked_for(btf(lambda f, i, n: n + suffix)), plain, suffix)

    def test_another_name_is_still_another(self):
        t = btf(lambda f, i, n: "what__nullable" if (f, i) == ("bpf_lsm_mmap_file", 0) else n)
        self.assertIn("file", kguard.offsets(t)["incomplete"]["mmapx"])
        self.assertNotIn("mmap", kbrake.offsets(t)["hooks"])


class TheOneThatMayBeNull(unittest.TestCase):
    """mmap_file: sin fichero (memoria anónima), su primer argumento es nulo."""

    def test_the_check_of_this_test(self):
        b = bpflsm
        load, end = b.ldx_dw(7, 1, 0), [b.mov_imm(0, 0), b.exit_()]
        for code, bad in (([load, b.ldx_dw(2, 7, 8), *end], [1]),
                          ([load, ("jeq_imm", 7, 0, "x"), b.ldx_dw(2, 7, 8), "x", *end], []),
                          ([load, ("jne_imm", 7, 0, "x"), *end, "x", b.ldx_dw(2, 7, 8), *end], []),
                          ([load, ("jeq_imm", 7, 5, "x"), b.ldx_dw(2, 7, 8), "x", *end], [2]),
                          ([load, ("jeq_imm", 7, 0, "x"), b.ldx_dw(7, 1, 0), b.ldx_dw(2, 7, 8), "x", *end], [3]),
                          ([load, b.mov_reg(8, 7), ("jeq_imm", 8, 0, "x"), b.ldx_dw(2, 7, 8), "x", *end], []),
                          ([load, ("jeq_imm", 7, 0, "x"), *end, "x", b.ldx_dw(2, 7, 8), *end], [4]),
                          ([load, ("jne_imm", 7, 0, "x"), b.ldx_dw(2, 7, 8), "x", *end], [2]),
                          ([load, b.mov_reg(1, 7), b.call(147), *end], [2]),
                          ([load, b.mov_reg(3, 7), b.call(113), *end], []),
                          ([load, ("jeq_imm", 7, 0, "x"), b.mov_reg(1, 7), b.call(147), "x", *end], []),
                          ([load, b.add_imm(7, 8), *end], [1]),
                          ([b.ldx_dw(7, 1, 8), b.ldx_dw(2, 7, 8), *end], []),
                          ([load, b.stx_dw(10, 7, -8), b.ldx_dw(3, 10, -8), b.ldx_dw(2, 3, 8), *end], [3])):
            self.assertEqual(read_unlooked(b.assemble(code), 0), bad)

    def test_every_program_of_that_hook_looks_first(self):
        n = 0

        def check(what, code):
            nonlocal n
            n += 1
            self.assertEqual(read_unlooked(code, 0), [], what)
        for name, fds, shield, _lineage in kguard_fdsets():
            for sleepable in (True, False) if shield else ():
                check(name, kguard.program("mmapx", OFF, {**fds, "_sleepable": sleepable}, True))
        off = AnyOff(arg=AnyOff())
        check("kbrake", kbrake.program("mmap", {**off, "arg": {"mmap": 0}, "mmap_prot": 2, "mmap_flags": 3, "f_inode": 8,
                                                "i_mode": 8, "real_parent": 8, "tgid": 8, "start_boottime": 8,
                                                "group_leader": 8, "f_mode": 8, "d_inode": 8, "p_dentry": 8}, 3, 4, 5, 6))
        check("bpflsm", bpflsm.mmapwrite_program(off, 3, 4, 5, 7))
        _func, kind, arg = kshield.VALUABLE_HOOKS["vt_mmap"]
        check("árboles", kshield.valuable_program(FULL_OFF, AnyFds(), kind, arg))
        self.assertGreater(n, 8)


if __name__ == "__main__":
    unittest.main()
