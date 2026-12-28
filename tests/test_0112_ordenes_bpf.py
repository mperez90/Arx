"""Los números de las órdenes de bpf(2) (enum bpf_cmd de include/uapi/linux/bpf.h) que usa Arx, leídos del código.
Corre con:  python -m unittest discover -s tests
"""
import ast
import os
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arx")
COMMANDS = {
    "MAP_CREATE": 0, "MAP_LOOKUP_ELEM": 1, "MAP_UPDATE_ELEM": 2, "MAP_DELETE_ELEM": 3, "MAP_GET_NEXT_KEY": 4, "PROG_LOAD": 5,
    "OBJ_PIN": 6, "OBJ_GET": 7, "PROG_ATTACH": 8, "PROG_DETACH": 9, "PROG_TEST_RUN": 10, "PROG_GET_NEXT_ID": 11,
    "MAP_GET_NEXT_ID": 12, "PROG_GET_FD_BY_ID": 13, "MAP_GET_FD_BY_ID": 14, "OBJ_GET_INFO_BY_FD": 15, "PROG_QUERY": 16,
    "RAW_TRACEPOINT_OPEN": 17, "BTF_LOAD": 18, "BTF_GET_FD_BY_ID": 19, "TASK_FD_QUERY": 20, "MAP_LOOKUP_AND_DELETE_ELEM": 21,
    "MAP_FREEZE": 22, "BTF_GET_NEXT_ID": 23, "MAP_LOOKUP_BATCH": 24, "MAP_LOOKUP_AND_DELETE_BATCH": 25, "MAP_UPDATE_BATCH": 26,
    "MAP_DELETE_BATCH": 27, "LINK_CREATE": 28, "LINK_UPDATE": 29, "LINK_GET_FD_BY_ID": 30, "LINK_GET_NEXT_ID": 31,
    "ENABLE_STATS": 32, "ITER_CREATE": 33, "LINK_DETACH": 34, "PROG_BIND_MAP": 35,
}


def constants(text: str) -> dict[str, object]:
    """{nombre sin BPF_: valor} de las constantes del módulo que se llaman como una orden."""
    out: dict[str, object] = {}
    for node in ast.parse(text).body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            many = isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple)
            for name, value in zip(target.elts, node.value.elts) if many else ((target, node.value),):
                short = getattr(name, "id", "").lstrip("_").removeprefix("BPF_")
                if short in COMMANDS and isinstance(value, ast.Constant):
                    out[short] = value.value
    return out


class Numbers(unittest.TestCase):
    def test_each_one_is_the_one_of_the_kernel(self):
        found = 0
        for folder, _dirs, names in os.walk(SRC):
            for name in sorted(n for n in names if n.endswith(".py")):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8", newline="\n") as f:
                    got = constants(f.read())
                found += len(got)
                with self.subTest(module=os.path.relpath(path, SRC)):
                    self.assertEqual(got, {k: COMMANDS[k] for k in got})
        self.assertGreater(found, 20)                          # si se escriben de otra forma, esta prueba deja de leerlas

    def test_how_they_are_read(self):
        self.assertEqual(constants("BPF_OBJ_GET, _X = 7, 1\n_TASK_FD_QUERY = 20\nBPF_MAP_TYPE_HASH = 1\n"),
                         {"OBJ_GET": 7, "TASK_FD_QUERY": 20})


if __name__ == "__main__":
    unittest.main()
