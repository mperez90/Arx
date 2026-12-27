"""El filtro de llamadas del gate, arquitectura por arquitectura: sus números, contra los asm/unistd.h y linux/audit.h del
núcleo (transcritos de linux-libc-dev 6.12 y, donde esa cabecera está instalada, leídos de ella), y lo que decide cada
programa, con un intérprete de BPF clásico y los argumentos en el orden de octetos de cada una."""
import os
os.environ["ARX_LANG"] = "es"
import re
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import gate

CALLS = ("fork", "vfork", "execve", "execveat", "clone", "clone3", "ptrace", "process_vm_readv", "process_vm_writev",
         "socket", "socketcall", "seccomp")
# asm/unistd.h (64 bits) de linux-libc-dev 6.12.122-1, en el orden de CALLS; None: esa arquitectura no la tiene
HEADERS = {
    "x86_64": (57, 58, 59, 322, 56, 435, 101, 310, 311, 41, None, 317),
    "aarch64": (None, None, 221, 281, 220, 435, 117, 270, 271, 198, None, 277),
    "ppc64le": (2, 189, 11, 362, 120, 435, 26, 351, 352, 326, 102, 358),
    "s390x": (2, 190, 11, 354, 120, 435, 26, 340, 341, 359, 102, 348),
    "riscv64": (None, None, 221, 281, 220, 435, 117, 270, 271, 198, None, 277),
}
# linux/audit.h: la máquina del ELF (linux/elf-em.h), con __AUDIT_ARCH_64BIT y, en little-endian, __AUDIT_ARCH_LE
ARCH = {"x86_64": 62 | 0xC0000000, "aarch64": 183 | 0xC0000000, "ppc64le": 21 | 0xC0000000, "s390x": 22 | 0x80000000,
        "riscv64": 243 | 0xC0000000}
TRIPLET = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu", "ppc64le": "powerpc64le-linux-gnu",
           "s390x": "s390x-linux-gnu", "riscv64": "riscv64-linux-gnu"}
UNISTD = {"x86_64": "unistd_64.h", "aarch64": "unistd_64.h", "ppc64le": "unistd_64.h", "s390x": "unistd_64.h",
          "riscv64": "unistd_64.h"}
ALLOW, EPERM, ENOSYS = gate.SECCOMP_RET_ALLOW, gate.SECCOMP_RET_ERRNO | 1, gate.SECCOMP_RET_ERRNO | 38
THREAD, VFORK = 0x003D0F00, 0x00004111          # las flags de un hilo de glibc y las de posix_spawn


def run(prog: bytes, abi: str, nr: int, args=()) -> int:
    """Lo que decide el filtro, con struct seccomp_data en el orden de octetos de esa arquitectura."""
    e = ">" if abi == "s390x" else "<"
    data = struct.pack(e + "iIQ6Q", nr, ARCH[abi], 0, *(list(args) + [0] * (6 - len(args))))
    ins = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
    pc = acc = 0
    while True:
        code, jt, jf, k = ins[pc]
        if code == 0x06:
            return k
        if code == 0x20:
            acc = struct.unpack_from(e + "I", data, k)[0]
            pc += 1
        else:
            pc += 1 + (jt if {0x15: acc == k, 0x45: bool(acc & k), 0x35: acc >= k}[code] else jf)


class Tables(unittest.TestCase):
    def test_the_numbers_are_the_kernels(self):
        for abi, numbers in HEADERS.items():
            want = {n: v for n, v in zip(CALLS, numbers) if v is not None}
            arch, seccomp, calls = gate.SECCOMP_ABIS[abi]
            self.assertEqual(arch, ARCH[abi], abi)
            self.assertEqual(seccomp, want.pop("seccomp"), abi)
            socketcall = want.pop("socketcall", None)
            self.assertEqual(calls, want, abi)
            if abi in gate.SOCKETCALL:
                self.assertEqual(gate.SOCKETCALL[abi], socketcall, abi)

    def test_and_those_of_the_headers_installed_here(self):
        """Donde están (el linux-libc-dev de Debian 13 trae las de todas); donde no, vale la transcripción."""
        for abi, numbers in HEADERS.items():
            for d in (f"/usr/include/{TRIPLET[abi]}/asm", f"/usr/{TRIPLET[abi]}/include/asm"):
                try:
                    with open(os.path.join(d, UNISTD[abi]), encoding="utf-8") as f:
                        found = dict(re.findall(r"^#define __NR_(\w+) (\d+)$", f.read(), re.M))
                except OSError:
                    continue
                self.assertEqual(tuple(int(found[c]) if c in found else None for c in CALLS), numbers, (abi, d))


class Decisions(unittest.TestCase):
    def test_threads_yes_processes_no(self):
        for abi in HEADERS:
            calls = gate.SECCOMP_ABIS[abi][2]
            for netlink in (None, gate.NETLINK_SOCK_DIAG):
                prog = gate.seccomp_program(abi, netlink)
                for name in gate.DENIED_CALLS:
                    if name in calls:
                        self.assertEqual(run(prog, abi, calls[name]), EPERM, (abi, name))
                self.assertEqual(run(prog, abi, calls["clone3"]), ENOSYS, abi)

                def clone(flags, stack=0x7F0012345000, abi=abi, prog=prog, nr=calls["clone"]):
                    return run(prog, abi, nr, (stack, flags) if abi == "s390x" else (flags, stack))
                self.assertEqual(clone(THREAD), ALLOW, abi)
                self.assertEqual(clone(VFORK), EPERM, abi)
                self.assertEqual(clone(17), EPERM, abi)                                 # fork
                self.assertEqual(clone(17, stack=THREAD), EPERM, abi)                   # la pila no son las flags
                self.assertEqual(clone(17 | 0x00010000 << 32), EPERM, abi)              # ni los 32 bits altos
                self.assertEqual(run(prog, abi, 1000), ALLOW, abi)

    def test_only_the_netlink_it_says(self):
        for abi in HEADERS:
            nr = gate.SECCOMP_ABIS[abi][2]["socket"]
            prog, plain = gate.seccomp_program(abi, gate.NETLINK_SOCK_DIAG), gate.seccomp_program(abi)
            self.assertEqual(run(prog, abi, nr, (16, 2, 4)), ALLOW, abi)
            self.assertEqual(run(prog, abi, nr, (16, 2, 0)), EPERM, abi)
            self.assertEqual(run(prog, abi, nr, (1, 1, 0)), ALLOW, abi)
            self.assertEqual(run(plain, abi, nr, (16, 2, 0)), ALLOW, abi)
        old = gate.SOCKETCALL["ppc64le"]
        self.assertEqual(run(gate.seccomp_program("ppc64le", 4), "ppc64le", old, (1,)), ENOSYS)
        self.assertEqual(run(gate.seccomp_program("ppc64le"), "ppc64le", old, (1,)), ALLOW)
        self.assertEqual(run(gate.seccomp_program("s390x", 4), "s390x", 102, (1,)), ALLOW)      # por ahí va su glibc

    def test_another_architecture_is_refused(self):
        for abi in HEADERS:
            prog = gate.seccomp_program(abi)
            other = "aarch64" if abi != "aarch64" else "x86_64"
            self.assertEqual(run(prog, other, 1000), EPERM, abi)


class Interpreter(unittest.TestCase):
    def test_by_its_elf_header(self):
        with tempfile.TemporaryDirectory() as d:
            def elf(machine, big):
                p = os.path.join(d, f"py{machine}{big}")
                with open(p, "wb") as f:
                    f.write(b"\x7fELF" + bytes([2, 2 if big else 1]) + b"\0" * 10 + struct.pack((">" if big else "<") + "HH", 2, machine))
                return p
            for machine, big, kernel, want in ((21, False, "ppc64le", "ppc64le"), (21, True, "ppc64", None),
                                               (22, True, "s390x", "s390x"), (22, False, "s390x", None),
                                               (243, False, "riscv64", "riscv64"), (243, False, "x86_64", None),
                                               (62, True, "x86_64", None)):
                abi, why = gate.interpreter_abi(elf(machine, big), maxsize=2 ** 63 - 1, machine=kernel)
                self.assertEqual(abi, want, (machine, big, kernel, why))
                self.assertEqual(bool(why), want is None)


if __name__ == "__main__":
    unittest.main()
