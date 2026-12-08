"""v0.1.0 · W6 · módulos del kernel: nuevo, fuera de árbol o sin firmar, y escondido.

Un módulo de la distribución que el núcleo carga bajo demanda es leve; uno fuera de árbol o sin firmar (taint O/E/F)
es lo que es un rootkit de kernel: crítico. Uno vivo en /sys/module que falta en /proc/modules se está escondiendo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, guard, response, sensors  # noqa: E402

MODULES = ("nf_tables 352256 1203 nft_ct,nft_chain_nat, Live 0x0000000000000000\n"
           "overlay 212992 2 - Live 0x0000000000000000\n"
           "diamorphine 16384 0 - Live 0x0000000000000000 (OE)\n")


class Modules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc, self.sys = os.path.join(self.tmp, "proc"), os.path.join(self.tmp, "sys")
        os.makedirs(self.proc)
        with open(os.path.join(self.proc, "modules"), "w") as f:
            f.write(MODULES)
        for name, state in (("nf_tables", "live"), ("overlay", "live"), ("diamorphine", "live"),
                            ("ext4", None), ("reptile", "live"), ("going_away", "going")):
            d = os.path.join(self.sys, "module", name)
            os.makedirs(d)
            if state:
                with open(os.path.join(d, "initstate"), "w") as f:
                    f.write(state + "\n")

    def test_parse(self):
        self.assertEqual(sensors.kernel_modules(self.proc), {"nf_tables": "", "overlay": "", "diamorphine": "OE"})

    def test_new_signed_is_low_and_unsigned_is_critical(self):
        out = sensors.detect_kernel_modules(known={"nf_tables"}, proc_root=self.proc, sys_root=self.sys,
                                            check_hidden=False)
        self.assertEqual({f["target"]["module"]: f["sev"] for f in out}, {"overlay": "low", "diamorphine": "crit"})
        self.assertEqual(out[0]["set"], "kernel_modules")

    def test_a_hidden_live_module_is_critical_and_builtins_are_not(self):
        out = sensors.detect_kernel_modules(known={"nf_tables", "overlay", "diamorphine"}, proc_root=self.proc,
                                            sys_root=self.sys)
        self.assertEqual([(f["kind"], f["target"]["module"]) for f in out], [("kernel_module_hidden", "reptile")])

    def test_one_that_finished_loading_in_between_is_not_hidden(self):
        reads = []
        real = sensors.kernel_modules

        def kernel_modules(proc_root="/proc"):
            reads.append(1)
            got = real(proc_root)
            if len(reads) > 1:
                got["reptile"] = ""  # en la segunda lectura ya está en la lista
            return got
        with mock.patch.object(sensors, "kernel_modules", kernel_modules):
            out = sensors.detect_kernel_modules(known={"nf_tables", "overlay", "diamorphine", "reptile"},
                                                proc_root=self.proc, sys_root=self.sys)
        self.assertEqual(out, [])

    def test_never_contained_from_user_space(self):
        for kind in ("kernel_module_new", "kernel_module_hidden"):
            self.assertEqual(response.classify({"kind": kind, "sev": "crit"})["tier"], 0)

    def test_an_old_baseline_adopts_what_is_loaded(self):
        with mock.patch.object(sensors, "kernel_modules", lambda proc_root="/proc": {"nf_tables": "", "zfs": "PO"}), \
                mock.patch.object(sensors, "detect_kernel_modules",
                                  lambda known=(), check_hidden=True: sorted(known)), \
                mock.patch.object(baseline, "adopt_items") as adopt:
            self.assertEqual(guard._kernel_modules({}), ["nf_tables", "zfs"])
        adopt.assert_called_once_with("kernel_modules", ["nf_tables", "zfs"])


if __name__ == "__main__":
    unittest.main()
