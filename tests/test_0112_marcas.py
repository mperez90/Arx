"""0.1.2 · las marcas con que los programas de Arx en el núcleo anotan lo que niegan (en `tries`, en el sitio de la
señal): cada una es distinta, la usa su programa por su nombre y tiene su propio texto en lo que dice el gate.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import re  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, coreguard, procguard, selfprotect  # noqa: E402

SRCS = [os.path.join(os.path.dirname(__file__), "..", "src", "arx", "modules", f) for f in ("bpflsm.py", "bpflsm_hist.py")]

# la que Keeper.poll cambia por otra antes de contarla (se dice como ella): test_013_dirs_con_algo lo comprueba
SAID_AS = {"TREE_DIR_MARK": "TREE_MARK"}


def _marks() -> dict:
    return {(m.__name__.rsplit(".", 1)[1] + "." if m is not bpflsm else "") + n: v for m in (bpflsm, procguard, coreguard)
            for n, v in vars(m).items() if n.endswith("_MARK") and isinstance(v, int)}


class TheMarksOfWhatTheKernelDenies(unittest.TestCase):
    def test_no_mark_repeats(self):
        marks = _marks()
        self.assertGreaterEqual(len(marks), 9)
        seen: dict[int, list] = {}
        for name, v in marks.items():
            seen.setdefault(v, []).append(name)
        self.assertEqual({v: sorted(n) for v, n in seen.items() if len(n) > 1}, {})

    def test_they_are_not_signals(self):
        """En el sitio de la señal: por encima de cualquier señal de Linux (hasta 64) y de un byte."""
        for name, v in _marks().items():
            self.assertTrue(64 < v <= 255, name)

    def test_the_programs_write_them_by_name(self):
        """El registro de la marca (r7) se carga siempre con una constante *_MARK, nunca con un número suelto."""
        with open(SRCS[0], encoding="utf-8") as f:
            args = re.findall(r"mov_imm\(7, ([^)]+)\)", f.read())
        self.assertTrue(args)
        self.assertEqual([a for a in args if a.strip() not in _marks()], [])

    def test_the_earlier_programs_write_known_marks(self):
        """Los programas de versiones anteriores que el gate reconoce en un conjunto fijado (bpflsm_hist, tal como
        eran) anotan con marcas que el gate de ahora conoce."""
        known = set(_marks().values())
        with open(SRCS[1], encoding="utf-8") as f:
            args = [a.strip() for a in re.findall(r"mov_imm\(7, ([^)]+)\)", f.read())]
        got = {int(a) if a.isdigit() else getattr(bpflsm, a) for a in args}
        self.assertLessEqual(got, known)

    def test_each_mark_has_its_own_text(self):
        texts = {}
        for name, v in _marks().items():
            if name in SAID_AS:
                continue
            got = selfprotect.findings([{"action": "self_denied", "sig": v, "comm": "x", "sender": 7, "uid": 0,
                                         "n": 1, "target": {} if "." not in name else 1}])
            self.assertTrue(got, name)
            texts[name] = (got[0]["detail"], got[0].get("why"))
            self.assertNotIn(f"señal {v}", got[0]["detail"], name)
        self.assertEqual(len(set(texts.values())), len(texts), texts)


if __name__ == "__main__":
    unittest.main()
