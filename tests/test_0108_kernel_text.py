"""rc10 · el código del kernel leído de /proc/kcore: la tabla de llamadas al sistema y el principio de las funciones
con las que se esconde algo (lo que hace un rootkit de módulo que no usa ftrace).
Corre con:  python -m unittest discover -s tests
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import rootcheck  # noqa: E402

TEXT = 0xffffffff81000000          # _stext
ETEXT = 0xffffffff82000000
TABLE = 0xffffffff82200000         # sys_call_table (en rodata)
AFTER = TABLE + 8 * 16             # el símbolo siguiente: 16 entradas
FUNC = 0xffffffff81100000          # __x64_sys_getdents64
FUNC2 = 0xffffffff81100100         # filldir64
MODULE = 0xffffffffc0a00000        # la memoria de un módulo
NOP5 = b"\x0f\x1f\x44\x00\x00"
ENDBR = b"\xf3\x0f\x1e\xfa"


def _elf(segments):
    """Un ELF64 como /proc/kcore: cabecera, cabeceras de programa PT_LOAD y los datos de cada segmento."""
    ph_off, ph_size = 64, 56
    data_off = ph_off + ph_size * len(segments)
    head = bytearray(64)
    head[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", head, 32, ph_off)
    struct.pack_into("<HH", head, 54, ph_size, len(segments))
    phs, blobs, off = b"", b"", data_off
    for vaddr, blob in segments:
        phs += struct.pack("<IIQQQQQQ", 1, 4, off, vaddr, 0, len(blob), len(blob), 0x1000)
        blobs += blob
        off += len(blob)
    return bytes(head) + phs + blobs


class KernelText(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        old = os.environ.get("ARX_STATE_DIR")
        os.environ["ARX_STATE_DIR"] = str(self.d / "state")
        self.addCleanup(lambda: os.environ.__setitem__("ARX_STATE_DIR", old) if old is not None
                        else os.environ.pop("ARX_STATE_DIR", None))
        (self.d / "sys" / "kernel" / "random").mkdir(parents=True)
        (self.d / "sys" / "kernel" / "random" / "boot_id").write_text("boot-1\n")
        (self.d / "kallsyms").write_text(
            f"{TEXT:x} T _stext\n{FUNC:x} T __x64_sys_getdents64\n{FUNC2:x} T filldir64\n{ETEXT:x} T _etext\n"
            f"{TABLE:x} R sys_call_table\n{AFTER:x} R ia32_sys_call_table\n"
            f"{MODULE:x} t hide_me\t[diamorphine]\n")
        rootcheck._state["kallsyms"] = None
        rootcheck._state.pop("kcore", None)
        self.table = [TEXT + 0x1000 * i for i in range(16)]
        self.code = {FUNC: ENDBR + NOP5 + b"\x55" * 7, FUNC2: NOP5 + b"\x55" * 11}

    def kcore(self):
        segs = [(TABLE, struct.pack("<16Q", *self.table)), (FUNC, self.code[FUNC] + b"\0" * 240 + self.code[FUNC2])]
        p = self.d / "kcore"
        p.write_bytes(_elf(segs))
        return str(p)

    def run_check(self, probes="", enabled=""):
        return rootcheck.check_kernel_text(str(self.d), self.kcore(), probes=probes, machine="x86_64",
                                           enabled=enabled)

    def test_a_clean_kernel(self):
        self.assertEqual(self.run_check(), [])
        self.assertEqual(rootcheck._state["kcore"]["status"], "ok")
        self.assertEqual(rootcheck._state["kcore"]["syscalls"], 16)

    def test_replaced_system_calls(self):
        self.table[2] = MODULE + 0x40
        self.table[9] = MODULE + 0x80
        got = self.run_check()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("2, 9", got[0]["detail"])
        self.assertEqual([e["nr"] for e in got[0]["target"]["entries"]], [2, 9])

    def test_alignment_padding_is_not_a_hook(self):
        self.table[13:] = [0, 0, 0]                    # lo medido en Ubuntu 24.04, Debian 13 y Rocky 9
        self.assertEqual(self.run_check(), [])
        self.assertEqual(rootcheck._state["kcore"]["syscalls"], 13)

    def test_a_table_read_wrong_accuses_nobody(self):
        self.table = [MODULE] * 16
        self.assertEqual(self.run_check(), [])

    def test_inline_hooks(self):
        self.code[FUNC] = ENDBR + b"\xe9\x10\x20\x30\x40" + b"\x90" * 7
        self.code[FUNC2] = b"\x48\xb8" + (MODULE).to_bytes(8, "little") + b"\xff\xe0" + b"\x90" * 4
        got = {f["target"]["func"]: f["target"]["pattern"] for f in self.run_check()}
        self.assertEqual(got, {"__x64_sys_getdents64": "jmp rel32", "filldir64": "movabs+jmp"})

    def test_ftrace_call_listed_by_ftrace_is_not_a_hook(self):
        self.code[FUNC] = ENDBR + b"\xe8\x10\x20\x30\x40" + b"\x90" * 7
        listed = "__x64_sys_getdents64 (1) R I   tramp: 0xffffffffc0201000 (bpf_trampoline_6442+0x0/0x80)\n"
        self.assertEqual(self.run_check(enabled=listed), [])

    def test_an_ftrace_hook_hidden_from_ftraces_list(self):
        self.code[FUNC] = ENDBR + b"\xe8\x10\x20\x30\x40" + b"\x90" * 7
        got = self.run_check(enabled="tcp4_seq_show (1)   ->some_tracer\n")
        self.assertEqual([f["target"]["func"] for f in got], ["__x64_sys_getdents64"])
        self.assertIn("ftrace", got[0]["detail"])

    def test_without_tracefs_there_is_no_cross_check(self):
        self.code[FUNC] = ENDBR + b"\xe8\x10\x20\x30\x40" + b"\x90" * 7
        got = rootcheck.check_kernel_text(str(self.d), self.kcore(), probes="", machine="x86_64")
        self.assertEqual(got, [])     # en el Mac no hay tracefs: sin la lista no se acusa

    def test_an_optimized_kprobe_is_left_to_check_hooks(self):
        self.code[FUNC] = b"\xe9\x10\x20\x30\x40" + b"\x90" * 11
        probes = f"{FUNC:x}  k  __x64_sys_getdents64+0x0    [OPTIMIZED]\n"
        self.assertEqual(self.run_check(probes), [])

    def test_no_kcore_says_so(self):
        got = rootcheck.check_kernel_text(str(self.d), str(self.d / "nope"), probes="", machine="x86_64")
        self.assertEqual(got, [])
        self.assertEqual(rootcheck._state["kcore"]["status"], "unavailable")
        self.assertEqual(rootcheck.status()["kernel_text"], "unavailable")

    def test_kcore_taken_away_in_the_same_boot(self):
        self.assertEqual(self.run_check(), [])                                    # se pudo leer en este arranque
        got = rootcheck.check_kernel_text(str(self.d), str(self.d / "nope"), probes="", machine="x86_64")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("kcore", got[0]["detail"])
        rootcheck._state.pop("kcore", None)                                       # el guardián se reinicia:
        self.assertEqual(len(rootcheck.check_kernel_text(str(self.d), str(self.d / "nope"), probes="",
                                                         machine="x86_64")), 1)   # lo recuerda el estado
        (self.d / "sys" / "kernel" / "random" / "boot_id").write_text("boot-2\n")  # otro arranque: no es un aviso
        rootcheck._state["kallsyms"] = None
        self.assertEqual(rootcheck.check_kernel_text(str(self.d), str(self.d / "nope"), probes="", machine="x86_64"), [])

    def test_other_architectures_check_only_the_table(self):
        self.code[FUNC] = b"\xe9\x10\x20\x30\x40" + b"\x90" * 11
        self.table[3] = MODULE
        got = rootcheck.check_kernel_text(str(self.d), self.kcore(), probes="", machine="aarch64")
        self.assertEqual(len(got), 1)                                     # el salto no se mira fuera de x86-64
        self.assertIn("tabla", got[0]["detail"])

    def test_kallsyms_is_read_once_per_boot_even_with_missing_names(self):
        rootcheck.kallsyms(("_stext", "not_in_this_kernel"), str(self.d))
        (self.d / "kallsyms").write_text("")         # si se releyera, ya no habría nada
        self.assertIn("_stext", rootcheck.kallsyms(("_stext", "not_in_this_kernel"), str(self.d)))
        self.assertIn("_stext", rootcheck.kallsyms(("not_in_this_kernel",), str(self.d)))

    def test_a_name_this_kernel_does_not_have_leaves_the_others_to_ask(self):
        self.assertEqual(rootcheck.kallsyms(("not_in_this_kernel",), str(self.d)), {})
        self.assertIn("_stext", rootcheck.kallsyms(("_stext",), str(self.d)))

    def test_without_addresses_it_is_read_once(self):
        text = (self.d / "kallsyms").read_text()
        (self.d / "kallsyms").write_text("0000000000000000 T _stext\n0000000000000000 T _etext\n")
        self.assertEqual(rootcheck.kallsyms(("_stext",), str(self.d)), {})
        (self.d / "kallsyms").write_text(text)
        self.assertEqual(rootcheck.kallsyms(("_etext",), str(self.d)), {})


if __name__ == "__main__":
    unittest.main()
