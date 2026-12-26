"""0.1.2 · los árboles de Arx: root sin cuenta no lleva al gate a una «primera vez».

El gate toma su arranque por el primero de verdad solo sin su estado (gate-auth.json) y sin rastros de haberlo tenido:
la llave de su sello (<GATE_SEAL>.tpmkey) y la anotación de ese sellado en el registro (incidents.jsonl). Con los
programas de los árboles cargados, root sin una ventana de cuenta no quita, no reemplaza, no aparta y no vacía ninguno de
los tres; el gate, sí. Aquí, en el núcleo de mentira, con los nombres que leen de verdad selfprotect y response.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, tpmseal  # noqa: E402
from arx.modules import bpflsm, response, selfprotect, treeops  # noqa: E402
from test_0112_arboles_quitar import MAPS, OFF, _run_with_and  # noqa: E402
import test_0112_arboles_mover as mover  # noqa: E402
import test_0112_arboles_vaciar as vaciar  # noqa: E402


def traces() -> list[str]:
    """Lo que decide si es la primera vez: el estado del gate y sus dos rastros."""
    return [accounts.GATE_STATE, tpmseal._key_path(selfprotect.GATE_SEAL).name, response._incidents_path().name]


class RootWithoutAnAccountCannotMakeItTheFirstTime(mover._Scene, unittest.TestCase):
    rename = mover.MovingInTheTrees.rename
    truncate = vaciar.EmptyingInTheTrees.truncate
    link = vaciar.EmptyingInTheTrees.link

    def unlink(self, vm, dentry):
        ctx = self.alloc()
        vm.put(ctx, 8, vm.get(self.parent(vm, dentry) + OFF["d_inode"], 8))
        vm.put(ctx + 8, 8, dentry)
        return _run_with_and(vm, bpflsm.tree_unlink_program(OFF, MAPS), ctx)

    def attempts(self, vm, name):
        f = self.build(vm, name, base=self.state)
        return {
            "quitar": self.unlink(vm, f),
            "reemplazar con un temporal": self.rename(vm, self.temp(vm), f),
            "reemplazar desde fuera": self.rename(vm, self.build(vm, "root/vacío", base=self.root), f),
            "apartar": self.rename(vm, f, self.new(vm, "root/" + name, base=self.root)),
            "apartar dentro": self.rename(vm, f, self.new(vm, name + ".old", base=self.state)),
            "vaciar (truncate)": self.truncate(vm, f),
            "vaciar (ftruncate, O_TRUNC)": self.truncate(vm, f, file=True),
            "enlazar fuera (y vaciarlo por ahí)": self.link(vm, f),
        }

    def test_the_names_are_of_the_class_without_a_sealed_copy(self):
        for name in traces():
            self.assertTrue(name.startswith(treeops.STORE_PREFIXES) or name.endswith(treeops.STORE_SUFFIXES), name)

    def test_root_without_a_window_is_refused_everything(self):
        for name in traces():
            vm = self.scene()
            for how, got in self.attempts(vm, name).items():
                with self.subTest(name=name, how=how):
                    self.assertEqual(got, "deny")

    def test_the_gate_may(self):
        for name in traces():
            vm = self.scene(pid=self.GATE)
            for how, got in self.attempts(vm, name).items():
                with self.subTest(name=name, how=how):
                    self.assertEqual(got, "allow")


if __name__ == "__main__":
    unittest.main()
