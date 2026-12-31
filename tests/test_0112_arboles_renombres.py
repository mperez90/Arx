"""0.1.2 · los árboles de Arx: cada sustitución por rename que escribe Arx sale de un temporal de su .arx-tmp.

Con los programas de los árboles cargados, el núcleo solo deja reemplazar un fichero de un árbol (un rename encima) a
quien no es el gate, el guardián o la transacción del paquete si lo que entra sale del .arx-tmp de ese árbol: mover lo que
está a otro nombre sería quitarlo de su sitio. Esta guardiana recorre src/arx y exige, de cada os.replace y os.rename,
que su función saque el temporal de treeops (temp_for, tmp_dir) o que esté en RENAMES con el porqué (fuera de los
árboles, del gate o del guardián, o lo que hace si el núcleo lo niega). Una llamada nueva, o una de RENAMES que ya no
existe, la hacen fallar.
Corre con:  python -m unittest discover -s tests
"""
import ast
import os
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")

# (módulo, función, llamada, origen) -> por qué su origen no es un temporal de treeops
RENAMES = {
    ("arx/modules/custodybook.py", "carry", "os.rename", "os.path.join(old, n)"):
        "traslado de pines en bpffs, de un conjunto del gate a otro: el mismo objeto con otro sitio, no el reemplazo de un fichero",
    ("arx/stateseal.py", "_keep_good", "os.replace", "tmp"): "el temporal de config._temp_path (treeops.temp_for)",
    ("arx/stateseal.py", "_put", "os.replace", "tmp"): "el temporal de config._whole_temp (treeops.temp_for)",
    ("arx/config.py", "writing", "os.replace", "tmp"): "el temporal de _temp_path (treeops.temp_for)",
    ("arx/config.py", "write_file", "os.replace", "tmp"): "el temporal de _temp_path (treeops.temp_for)",
    ("arx/config.py", "_first", "os.replace", "tmp"): "el temporal de _temp_path (treeops.temp_for), sin enlaces duros",
    ("arx/config.py", "Prepared.commit", "os.replace", "self.tmp"): "el temporal de _temp_path (treeops.temp_for)",
    ("arx/config.py", "_write_json_core", "os.replace", "tmp"): "el temporal de _temp_path (treeops.temp_for); en un "
                                                                   "montaje dentro del árbol, junto al fichero",
    ("arx/config.py", "secret_once", "os.replace", "path"): "apartar un secreto propio dañado: si el núcleo lo niega, "
                                                            "falla y se dice (solo lo crean el gate y el guardián)",
    ("arx/modules/actionlog.py", "_rotate", "os.rename", "src"): "cerrar el día es del guardián; negado, sigue el mismo",
    ("arx/modules/actionlog.py", "append", "os.rename", "live_path()"): "apartar el de otra cadena: el guardián",
    ("arx/modules/response/actuators.py", "_write_over", "os.replace", "tmp"): "los ficheros del sistema que se "
                                                                                 "devuelven",
    ("arx/modules/safepath.py", "_put", "os.rename", "tmp"): "su directorio lo da _temp_place (treeops.tmp_dir), y una unidad "
                                                             "la pone treeops.replace",
    ("arx/modules/bpflsm.py", "replace_pin", "os.replace", "tmp"): "bpffs",
    ("arx/modules/kept.py", "Shelf.sync", "os.replace", "step"): "bpffs",
    ("arx/config.py", "_recover_corrupt", "os.replace", "path"): "apartar un fichero dañado; si el núcleo lo niega, "
                                                                 "la copia apartada se escribe aparte",
    ("arx/tpmseal.py", "state_key_commit", "os.replace", "new"): "la llave del estado del gate (clase a): el gate",
    ("arx/tpmseal.py", "_into_place", "os.replace", "new"): "lo que una rotación dejó al lado: el gate, que espera a "
                                                            "constar en el conjunto (config._may_replace)",
    ("arx/export/transports.py", "JsonFile._rotate", "os.replace", "f'{self.path}.{i}'"): "lo que exporta el guardián",
    ("arx/export/transports.py", "JsonFile._rotate", "os.replace", "self.path"): "lo que exporta el guardián",
    ("arx/modules/gate.py", "_write_events", "os.replace", "path"): "el registro de eventos del gate: el gate",
    ("arx/modules/gatesign.py", "_drop_orphans", "os.rename", "d / name"): "las llaves del gate: el gate",
    ("arx/modules/gatesign.py", "_drop_orphans", "os.rename", "claim"): "las llaves del gate: el gate",
    ("arx/modules/keyfiles.py", "Apart.place", "os.rename", "self.tmp"): "las llaves de ssh de los usuarios",
    ("arx/modules/kshield.py", "PinStore.pin", "os.replace", "tmp"): "bpffs",
    ("arx/modules/logchain.py", "_rotate", "os.replace", "tmp"): "el registro (clase a): el guardián",
    ("arx/modules/logchain.py", "_compact_one", "os.replace", "tmp"): "el registro (clase a): el guardián",
    ("arx/modules/recovery.py", "copy_version", "os.rename", "tmp"): "las versiones que guarda el guardián",
    ("arx/modules/recovery.py", "_drop_copy", "os.rename", "base / name"): "la versión que se quita, a su nombre de a medias",
    ("arx/modules/recovery.py", "_restore_one", "os.rename", "tmp"): "el fichero devuelto, en los datos",
    ("arx/modules/recovery.py", "_to_evidence", "os.rename", "name"): "el fichero cifrado, en los datos",
    ("arx/modules/rpmtrust.py", "official_copy", "os.rename", "os.path.join(workdir, files[0])"): "el llavero de rpm",
    ("arx/modules/safepath.py", "replace_link", "os.rename", "tmp"): "el primitivo, para enlaces de fuera",
    ("arx/modules/safepath.py", "hide_in_place", "os.rename", "name"): "la cuarentena, en los datos",
    ("arx/modules/safepath.py", "rename_back", "os.rename", "os.path.basename(hidden)"): "la cuarentena, en los datos",
    ("arx/modules/safepath.py", "move_out", "os.rename", "dst_name"): "la cuarentena, en los datos",
    ("arx/modules/selfprotect.py", "Keeper._write_totp", "os.replace", "tmp"): "los secretos (clase a): el gate",
    ("arx/modules/selfprotect.py", "Keeper._abandon_locked", "os.rename", "p"): "los secretos (clase a): el gate",
    ("arx/modules/selfprotect.py", "Keeper._totp_key_renewed", "os.replace", "_totp_key_path()"): "la llave de los códigos "
                                                                                               "que ya no abre: el gate",
}


def sites():
    """(módulo, función, llamada, origen, línea, ¿su función saca el temporal de treeops?) de cada rename."""
    out = []
    for dp, _dn, fn in os.walk(os.path.join(SRC, "arx")):
        for f in sorted(fn):
            if not f.endswith(".py"):
                continue
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, SRC).replace(os.sep, "/")
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())

            def walk(node, stack):
                for ch in ast.iter_child_nodes(node):
                    if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        walk(ch, stack + [ch])
                        continue
                    fc = ch.func if isinstance(ch, ast.Call) else None
                    if isinstance(fc, ast.Attribute) and fc.attr in ("replace", "rename") and \
                            isinstance(fc.value, ast.Name) and fc.value.id == "os" and len(ch.args) >= 2:
                        fns = [s for s in stack if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
                        body = ast.unparse(fns[-1]) if fns else ""
                        out.append((rel, ".".join(s.name for s in stack) or "<módulo>", f"os.{fc.attr}",
                                    ast.unparse(ch.args[0]), ch.lineno,
                                    "treeops.temp_for" in body or "treeops.tmp_dir" in body))
                    walk(ch, stack)
            walk(tree, [])
    return out


class EveryReplacementOfArxComesFromItsTemporaries(unittest.TestCase):
    def test_every_rename_takes_its_temporary_from_treeops_or_is_listed(self):
        bad = [f"{m}:{line} {fn}: {k}({src}, …)" for m, fn, k, src, line, ok in sites()
               if not ok and (m, fn, k, src) not in RENAMES]
        self.assertEqual(bad, [], "el temporal, de treeops.temp_for; o en RENAMES con el porqué")

    def test_nothing_listed_is_gone_or_already_from_treeops(self):
        seen = {(m, fn, k, src) for m, fn, k, src, _line, ok in sites() if not ok}
        self.assertEqual(sorted(set(RENAMES) - seen), [])


if __name__ == "__main__":
    unittest.main()
