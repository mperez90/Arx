"""0.1.2 · lim-confianza · revisión M7: las pruebas de robustez del registro, también con la COMPACTACIÓN activa.

Las de test_0112_robustez_{logchain,revision,ronda3} se escribieron para la retención por borrado y se fijaban a
COMPACT_KEEP_BYTES=0. Lo que hace Arx por defecto es compactar (L3-7): aquí se repiten todas con un presupuesto de
compactación pequeño (se compacta y, pasado el presupuesto, se borra), salvo las que comprueban algo que solo existe
borrando (cuántos ficheros quedan, el registro de un borrado temprano, una cuenta de latidos que supone el hueco de un
borrado). Correr estas con compactación encontró dos fallos reales, ya arreglados: el testigo daba por «cambiado» lo
que la compactación había quitado legítimamente, y un fichero apartado cambiado a mano se compactaba («lavado»).
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import logchain  # noqa: E402
import importlib  # noqa: E402

# las de cada módulo y, si está (scripts/run_tests.py con las pruebas privadas), su parte <módulo>_priv
_MODULES = []
for _base in ("test_0112_robustez_logchain", "test_0112_robustez_revision", "test_0112_robustez_ronda3"):
    for _part in (_base, _base + "_priv"):
        try:
            _MODULES.append(importlib.import_module(_part))
        except ModuleNotFoundError as e:
            if _part == _base or e.name != _part:
                raise

_compacting = mock.patch.object(logchain, "COMPACT_KEEP_BYTES", 3000)


def setUpModule():
    _compacting.start()


def tearDownModule():
    _compacting.stop()


ONLY_BY_DELETION = {
    "test_r3_an_anchor_still_verifies_after_a_normal_retention": "cuenta los ficheros que deja el borrado",
    "test_r4_removing_a_young_file_is_a_medium_warning": "el aviso de borrado temprano (la compactación tiene el suyo)",
    "test_r4_the_retention_writes_its_sealed_record_before_deleting_and_never_without_it": "orden del borrado",
    "test_old_set_aside_files_are_removed_and_it_is_said": "cuenta los ficheros que deja el borrado",
    "test_n1_a_retention_gap_across_several_epochs": "supone el hueco que deja un borrado (con compactación no lo hay)",
    "test_rn1_history_changed_before_the_retention_removed_it_is_critical_at_the_witness":
        "cambia un fichero cuando quedan exactamente tres (con compactación quedan más)",
}


def _compacting_variant(cls):
    attrs = {}
    for name in dir(cls):
        if name in ONLY_BY_DELETION:
            attrs[name] = unittest.skip("solo con borrado: " + ONLY_BY_DELETION[name])(getattr(cls, name))
    return type(cls.__name__ + "Compactando", (cls,), {**attrs, "__module__": __name__,
                                                        "__qualname__": cls.__name__ + "Compactando"})


for _mod in _MODULES:
    for _name in dir(_mod):
        _cls = getattr(_mod, _name)
        if isinstance(_cls, type) and issubclass(_cls, unittest.TestCase) and _cls.__module__ == _mod.__name__ \
                and any(n.startswith("test") for n in dir(_cls)):
            globals()[_cls.__name__ + "Compactando"] = _compacting_variant(_cls)
del _mod, _name, _cls, _base, _part


if __name__ == "__main__":
    unittest.main()
