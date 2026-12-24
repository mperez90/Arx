"""B108: Arx lee /proc/kcore para comprobar el texto del núcleo; su propio lockdown por clases (kshield, memdev) no se lo
niega, igual que la lectura de memoria del núcleo desde BPF. 0.1.2 (arxid): quién es Arx lo dice su identidad (tgid y
comienzo, comprobados por el gate), en un mapa."""
import os
import struct
import sys
import unittest

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.modules import bpflsm as b  # noqa: E402
from arx.modules import kshield  # noqa: E402


class _Off(dict):
    def __missing__(self, key):
        return 0


OFF = _Off(lockdown={"LOCKDOWN_KCORE": 22, "LOCKDOWN_DEV_MEM": 2, "LOCKDOWN_BPF_READ_KERNEL": 24,
                     "LOCKDOWN_BPF_WRITE_USER": 17, "LOCKDOWN_MSR": 8},
           arg={"memdev": {"what": 0}}, group_leader=16, start_boottime=24)
FDS = {"arxid": 7, "exempt": 8, "nonadmins": 9, "admins": 10, "sessions": 11, "slices": 12, "log": 13, "seq": 14,
       "state": 15, "shield_state": 16}


def _branch(out: list, label: str) -> list:
    i = out.index(label)
    j = next((k for k in range(i + 1, len(out)) if isinstance(out[k], str) and out[k].startswith("md_LOCKDOWN")),
             len(out))
    return out[i:j]


class ArxReadsItsOwnKcore(unittest.TestCase):
    ITSELF = kshield._arx_itself(OFF, FDS, kshield.PV, "allow")

    def test_arx_goes_through_before_the_policy(self):
        out = kshield.filter_memdev(OFF, FDS)
        for label in ("md_LOCKDOWN_KCORE", "md_LOCKDOWN_BPF_READ_KERNEL"):
            branch = _branch(out, label)
            self.assertEqual(branch[1:1 + len(self.ITSELF)], self.ITSELF, label)

    def test_only_what_arx_does_has_a_way_for_arx(self):
        out = kshield.filter_memdev(OFF, FDS)
        ident = b.ld_map_fd(1, FDS["arxid"])
        self.assertEqual(sum(x == ident for x in out), 2)
        self.assertNotIn(ident, _branch(out, "md_LOCKDOWN_BPF_WRITE_USER"))
        self.assertNotIn(ident, _branch(out, "md_LOCKDOWN_DEV_MEM"))

    def test_who_goes_through(self):
        from test_0112_identidad_arx import IdentVM
        code = b.assemble([b.mov_reg(6, 1), *self.ITSELF, b.mov_imm(0, 1), b.exit_(), "allow", b.mov_imm(0, 0),
                           b.exit_()])
        for pid, ticks, want in ((900, 77, 0), (900, 78, 1), (901, 77, 1)):
            vm = IdentVM({"group_leader": 16, "start": 24, "tgid": 8}, {"arxid": 7}, {"arxid": 16}, {"arxid": 4}, 0x1000)
            vm.task(0x1000, pid, ticks * b.NSEC_PER_TICK + 3)
            vm.tables["arxid"] = {b.ident_key(900, 77): struct.pack("<I", 1)}
            self.assertEqual(vm.run(code, 0), want, (pid, ticks))
            self.assertNotIn(b.HELPER_PROBE_READ_KERNEL, vm.calls)    # cargarlo no pide leer memoria del núcleo

    def test_the_program_assembles(self):
        code = b.assemble([*kshield.filter_memdev(OFF, FDS), "allow", b.mov_imm(0, 0), b.exit_()])
        self.assertEqual(len(code) % 8, 0)


if __name__ == "__main__":
    unittest.main()
