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
    ("arx/accounts.py", "_run_spend", "os.replace", "tmp"): "/run/arx",
    ("arx/config.py", "_recover_corrupt", "os.replace", "path"): "apartar un fichero dañado; si el núcleo lo niega, "
                                                                 "la copia apartada se escribe aparte",
    ("arx/config.py", "publish_places", "os.replace", "tmp"): "/run",
    ("arx/config.py", "RestSpool._write", "os.replace", "tmp"): "/run/arx: lo apartado durante el reposo del disco",
    ("arx/config.py", "_run_mirror", "os.replace", "tmp"): "/run/arx",
    ("arx/sdbus.py", "publish", "os.replace", "tmp"): "/run",
    ("arx/tpmseal.py", "state_key_commit", "os.replace", "new"): "la llave del estado del gate (clase a): el gate",
    ("arx/tpmseal.py", "_state_key", "os.replace", "tmp"): "la llave del estado del gate (clase a): el gate",
    ("arx/export/transports.py", "JsonFile._rotate", "os.replace", "f'{self.path}.{i}'"): "lo que exporta el guardián",
    ("arx/export/transports.py", "JsonFile._rotate", "os.replace", "self.path"): "lo que exporta el guardián",
    ("arx/modules/bpflsm.py", "SecretGuard.mend", "os.replace", "tmp"): "bpffs",
    ("arx/modules/gate.py", "_write_events", "os.replace", "path"): "el registro de eventos del gate: el gate",
    ("arx/modules/gaterelay.py", "write_state", "os.replace", "tmp"): "/run/arx",
    ("arx/modules/gatesign.py", "_drop_orphans", "os.rename", "d / name"): "las llaves del gate: el gate",
    ("arx/modules/gatesign.py", "_drop_orphans", "os.rename", "claim"): "las llaves del gate: el gate",
    ("arx/modules/hangguard.py", "_ledger", "os.replace", "tmp"): "/run/arx",
    ("arx/modules/keyfiles.py", "Apart.place", "os.rename", "self.tmp"): "las llaves de ssh de los usuarios",
    ("arx/modules/kshield.py", "PinStore.pin", "os.replace", "tmp"): "bpffs",
    ("arx/modules/landlock.py", "_write", "os.replace", "tmp"): "drop-ins de otras unidades",
    ("arx/modules/logchain.py", "_rotate", "os.replace", "tmp"): "el registro (clase a): el guardián",
    ("arx/modules/logchain.py", "_compact_one", "os.replace", "tmp"): "el registro (clase a): el guardián",
    ("arx/modules/recovery.py", "copy_version", "os.rename", "tmp"): "las versiones que guarda el guardián",
    ("arx/modules/recovery.py", "_restore_one", "os.rename", "tmp"): "el fichero devuelto, en los datos",
    ("arx/modules/recovery.py", "_to_evidence", "os.rename", "name"): "el fichero cifrado, en los datos",
    ("arx/modules/remote.py", "_write_root_file", "os.replace", "tmp"): "/etc/ssh y /etc/sudoers.d",
    ("arx/modules/rpmtrust.py", "official_copy", "os.rename", "os.path.join(workdir, files[0])"): "el llavero de rpm",
    ("arx/modules/safepath.py", "replace_file", "os.rename", "tmp"): "el primitivo: lo llaman para ficheros de fuera "
                                                                    "y para las unidades",
    ("arx/modules/safepath.py", "replace_link", "os.rename", "tmp"): "el primitivo, para enlaces de fuera",
    ("arx/modules/safepath.py", "hide_in_place", "os.rename", "name"): "la cuarentena, en los datos",
    ("arx/modules/safepath.py", "rename_back", "os.rename", "os.path.basename(hidden)"): "la cuarentena, en los datos",
    ("arx/modules/safepath.py", "move_out", "os.rename", "dst_name"): "la cuarentena, en los datos",
    ("arx/modules/selfprotect.py", "totp_data_key", "os.replace", "tmp"): "la llave de los secretos: el gate",
    ("arx/modules/selfprotect.py", "_reseal_with_old_auth", "os.replace", "tmp"): "el estado del gate: el gate",
    ("arx/modules/selfprotect.py", "Keeper._write_totp", "os.replace", "tmp"): "los secretos (clase a): el gate",
    ("arx/modules/selfprotect.py", "Keeper._abandon_locked", "os.rename", "p"): "los secretos (clase a): el gate",
    ("arx/modules/selfprotect.py", "Keeper._drop_handed_back", "os.replace", "tmp"): "los secretos (clase a): el gate",
    ("arx/modules/selfprotect.py", "_unsaved_mark", "os.replace", "tmp"): "/run/arx",
    ("arx/modules/sensors.py", "persist_audit_rules", "os.replace", "tmp"): "/etc/audit/rules.d",
    ("arx/modules/smbwatch.py", "_write", "os.replace", "tmp"): "/etc/samba",
    ("arx/modules/witness_server.py", "publish_tier", "os.replace", "tmp"): "/run/arx-console",
    ("arx/modules/witness_server.py", "sign_key", "os.replace", "tmp"): "el directorio del testigo, en otra máquina",
    ("arx/modules/response/confinement.py", "_strip_arx_nftset", "os.replace", "tmp"): "drop-ins de otras unidades",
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
