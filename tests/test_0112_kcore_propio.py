"""B108: Arx lee /proc/kcore para comprobar el texto del núcleo; su propio lockdown por clases (kshield, memdev) no se
lo niega a sus unidades, igual que la lectura de memoria del núcleo desde BPF."""
import os
import sys
import unittest

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from arx.modules import bpflsm as b  # noqa: E402
from arx.modules import kshield  # noqa: E402


class _Off(dict):
    def __missing__(self, key):
        return 0


OFF = _Off(lockdown={"LOCKDOWN_KCORE": 22, "LOCKDOWN_DEV_MEM": 2, "LOCKDOWN_BPF_READ_KERNEL": 24,
                     "LOCKDOWN_BPF_WRITE_USER": 17, "LOCKDOWN_MSR": 8},
           arg={"memdev": {"what": 0}})
FDS = {"arxcg": 7, "exempt": 8, "nonadmins": 9, "admins": 10, "sessions": 11, "slices": 12, "log": 13, "seq": 14,
       "state": 15, "shield_state": 16}


def _branch(out: list, label: str) -> list:
    i = out.index(label)
    j = next((k for k in range(i + 1, len(out)) if isinstance(out[k], str) and out[k].startswith("md_LOCKDOWN")),
             len(out))
    return out[i:j]


class ArxReadsItsOwnKcore(unittest.TestCase):
    def test_arx_units_are_let_through_before_the_kcore_policy(self):
        out = kshield.filter_memdev(OFF, FDS)
        kcore = _branch(out, "md_LOCKDOWN_KCORE")
        load = b.ld_map_fd(1, FDS["arxcg"])
        self.assertIn(load, kcore)
        self.assertIn(("jne_imm", 0, 0, "allow"), kcore)

    def test_same_as_the_bpf_kernel_read_branch(self):
        out = kshield.filter_memdev(OFF, FDS)
        load = b.ld_map_fd(1, FDS["arxcg"])
        self.assertIn(load, _branch(out, "md_LOCKDOWN_BPF_READ_KERNEL"))

    def test_the_program_assembles(self):
        code = b.assemble([*kshield.filter_memdev(OFF, FDS), "allow", b.mov_imm(0, 0), b.exit_()])
        self.assertEqual(len(code) % 8, 0)


if __name__ == "__main__":
    unittest.main()
