"""Guardiana: en src/arx nadie escribe un fichero por su cuenta. Lo que Arx guarda pasa por los escritores de `config`
(`write_json`, `write_file`, `writing`, `create_once`, `secret_once`, `append_line`), por `safepath.put` si el directorio puede ser
de otro, o por `textio.kernel_set` si es un fichero del núcleo. Lo demás está en APPROVED, con su porqué. Una función nueva que
escriba por su cuenta hace fallar esta prueba: o usa uno de esos, o entra en la lista con el suyo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import unittest  # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arx")

LOCK = "un cerrojo: el fichero no guarda nada"
LOG = "el registro encadenado: añade al final y se verifica al leer"
BAIT = "un cebo: O_EXCL dentro del directorio ya abierto, y se borra si queda a medias"
DEVICE = "un dispositivo, no un fichero"
TEMP = "un temporal propio de esta ejecución, que se borra al acabar"
APPROVED = {
    # los escritores
    "config:_whole_temp": "de aquí salen write_json, write_file, create_once y writing",
    "config:writing": "el temporal de _whole_temp, por trozos",
    "stateseal:_keep_good": "la copia buena: temporal y rename, sin fsync a propósito (si no casa con la huella no se usa)",
    "config:append_line": "una línea entera o ninguna",
    "modules/safepath:_put": "el escritor donde el directorio puede ser de otro",
    "modules/safepath:create": "como put, para lo que solo se crea: O_EXCL, y se borra si queda a medias",
    "textio:kernel_set": "un fichero del núcleo: una sola escritura, sin crearlo",
    # custodia
    "modules/custody:Desk._hint": "un indicador vacío en /run/arx: está o no está",
    "modules/custodyroom:copy_out": "la copia firmada, en el /run de su trabajo: O_EXCL, y se borra si no es la firmada",
    # cerrojos
    "config:locked": LOCK, "config:released": LOCK, "ai/pendings:_RunLock.__enter__": LOCK, "ai/usage:_try_slot": LOCK,
    "console/auth:Auth._locked": LOCK, "modules/doctor:_dpkg_busy": LOCK, "modules/response/decide:_reserve_fp": LOCK,
    "modules/witness_server:_flock": LOCK, "modules/dnsearly:Handover.lock": LOCK,
    "modules/dnsearly:Handover._write_holder": "quién tiene el relevo: temporal y rename, con el cerrojo cogido",
    # el registro y sus llaves
    "modules/logchain:_key_file_open": "la llave del registro, en su sitio: avanza y la anterior no debe quedar en ningún bloque",
    "modules/logchain:_key_file_new": "abre la llave que sustituye para borrarla después; la nueva la pone keyfiles.Apart",
    "modules/keyfiles:Apart.__enter__": "una llave que el núcleo guarda desde que está vacía: O_EXCL, y quien la usa la sincroniza",
    "modules/gatesign:_drop_orphans": "una llave a medias de antes: se pone a ceros y se borra",
    "modules/logchain:_append": LOG, "modules/logchain:append_unsealed": LOG, "modules/logchain:_skeleton_add": LOG,
    "modules/logchain:_rotate": "temporal, fsync, rename y fsync del directorio, con la huella por el camino",
    "modules/logchain:_compact_one": "temporal, fsync, rename y fsync del directorio, con la huella por el camino",
    "modules/gate:_event_fd": "la cola del gate: abierto una vez, añade sin esperar nunca y recorta la línea que no "
                              "cupo (_write_events)",
    "export/transports:JsonFile._open": "el fichero de exportación: añade líneas y lo gira quien lo configura",
    # 0.1.3: el registro de acciones de las cuentas, con las mismas reglas que el encadenado
    "modules/actionlog:append": LOG,
    "modules/actionlog:_write_key": "la llave del registro, en su sitio: avanza y la anterior no debe quedar en ningún bloque",
    "modules/riskbook:_new_key": "la llave del libro de pasos, en su sitio y al disco antes de sellar con ella",
    "modules/actionlog:expired_cli": "lo que se exporta, donde dice quien lo pide: O_EXCL y al disco antes de quitarlo del registro",
    "modules/response/actuators:_write_over": "dentro del directorio ya abierto, y solo si lo que hay sigue siendo lo que se vio: "
                                              "temporal, fsync y rename",
    "modules/coldcli:_as_witness": "una tubería entre el proceso y su hijo sin permisos: no hay fichero",
    # la respuesta
    "modules/response/intents:ensure_reserves": "sitio apartado: su contenido no importa",
    "modules/response/intents:_write_excl": "el fichero ES el turno: O_EXCL, fsync y fsync del directorio antes de actuar",
    "modules/response/quarantine:_keep": "la copia en cuarentena: O_EXCL, y el original no se quita hasta que está en el disco",
    "modules/response/quarantine:_ficlone_into": "un reflejo del original, dentro del directorio ya abierto",
    "modules/response/quarantine:_overmount": "el fichero vacío que tapa a otro",
    "modules/response/vault:backup_critical": "copia por trozos con tope, temporal, fsync y rename",
    # las versiones guardadas de los ficheros del usuario
    "modules/recovery:copy_version": "copia por trozos a una versión que no tiene nombre hasta estar en el disco",
    "modules/firstcopy:First._save_now": "copia por trozos con un plazo de 0,25 s, en el camino de un open: la que se queda sin ficha se quita "
                                     "en la vuelta siguiente",
    "modules/firstcopy:First._cut": "la parte que se va a recortar, en el camino de un open: como la anterior",
    "modules/recovery:_restore_one": "temporal dentro del directorio ya abierto, con dueño y permisos, y rename",
    # el resto
    "modules/selfprotect:Keeper._write_totp": "temporal, fsync y rename con la llave del gate en medio",
    "modules/selfprotect:_unsaved_mark": "la marca es que el fichero exista",
    "modules/yara:_build_root": "la raíz de yara, en un tmpfs que solo existe para esa ejecución",
    "modules/imaplan:_write": "un fichero del núcleo que solo se abre: una regla por escritura, todas en la misma apertura",
    "modules/landlock:ll_restrict": "un fichero del núcleo que solo se abre",
    "state_migrate:migrate_one": "antes de que el cargador pueda leer: temporal, fsync, rename y fsync del directorio",
    "modules/canaries:_write_local": BAIT, "modules/canaryecho:write_decoy": BAIT, "modules/ransomcanary:place": BAIT,
    "modules/repokeys:upkeep": TEMP, "modules/trust:check_install_scripts": TEMP, "modules/upgrade_permit:Snap.__init__": TEMP,
    "modules/verifydisk:_copied": TEMP, "modules/smbprobe:seccomp_test": TEMP, "modules/doors:_revoked": TEMP,
    "modules/aptchain:apt_download": TEMP, "modules/cryptprobe:_safe": TEMP,
    "modules/boxpkg:_rpm": TEMP,
    "fswalk:_Spool.__init__": "la cola de un recorrido: sin nombre desde que se abre",
    "modules/upgrade_permit:_detached": DEVICE, "tpmseal:_Tpm.__enter__": DEVICE, "tpmseal:NVCounter._raw": DEVICE,
    "modules/coldfs:attach": DEVICE,
    "modules/snapkeep:_dm": DEVICE,
}
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC")
MODULES_WITH_OPEN = ("os", "io", "gzip", "bz2", "lzma", "codecs", "tarfile", "zipfile")   # la ruta va primero y el modo, segundo
COPIES = ("copyfile", "copy2", "mkstemp", "NamedTemporaryFile")


def _mode(call, pos) -> str:
    m = call.args[pos] if len(call.args) > pos else next((k.value for k in call.keywords if k.arg == "mode"), None)
    return "r" if m is None else m.value if isinstance(m, ast.Constant) and isinstance(m.value, str) else "?"


def _writes(call, function) -> bool:
    f = call.func
    name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
    base = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else None
    if name in ("write_text", "write_bytes") or name in COPIES:
        return True
    if name == "open" and base == "os":
        # con los permisos en una variable, los que nombre la función
        where = call if any(isinstance(n, ast.Attribute) and n.attr.startswith("O_") for n in ast.walk(call)) else function
        return any(isinstance(n, ast.Attribute) and n.attr in WRITE_FLAGS for n in ast.walk(where or call))
    if name in ("open", "fdopen"):
        if isinstance(f, ast.Attribute) and base not in MODULES_WITH_OPEN:   # Path(…).open("w"), y no lo que abre una dirección
            return any(c in _mode(call, 0) for c in "wax+")
        mode = _mode(call, 1)
        return mode == "?" and base is None or any(c in mode for c in "wax+")
    return False


def writers(tree) -> set[str]:
    out = set()

    def visit(node, where, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            where = f"{where}.{node.name}" if where else node.name
            function = node if not isinstance(node, ast.ClassDef) else function
        if isinstance(node, ast.Call) and _writes(node, function):
            out.add(where)
        for child in ast.iter_child_nodes(node):
            visit(child, where, function)
    visit(tree, "", None)
    return out


def found() -> set[str]:
    out = set()
    for path in glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True):
        name = os.path.relpath(path, SRC)[:-3].replace(os.sep, "/")
        with open(path, encoding="utf-8", newline="\n") as f:
            out |= {f"{name}:{w}" for w in writers(ast.parse(f.read()))}
    return out


class WritersGuard(unittest.TestCase):
    def test_nothing_in_arx_writes_a_file_on_its_own(self):
        self.assertEqual(sorted(found() - set(APPROVED)), [],
                         "usa config.write_file / write_json / append_line, safepath.put o textio.kernel_set, o apúntala con su porqué")

    def test_the_list_only_names_what_is_there(self):
        self.assertEqual(sorted(set(APPROVED) - found()), [])

    def test_every_way_of_writing_is_seen(self):
        for code in ("open(p, 'w')", "open(p, mode='ab')", "open(p, m)", "p.open('w')", "p.write_text(t)", "p.write_bytes(t)",
                     "os.open(p, os.O_WRONLY)", "os.open(p, os.O_RDONLY | os.O_CREAT)", "os.fdopen(fd, 'wb')", "gzip.open(p, 'wt')",
                     "shutil.copyfile(a, b)", "tempfile.mkstemp()"):
            self.assertEqual(writers(ast.parse(f"def f():\n    {code}\n")), {"f"}, code)
        self.assertEqual(writers(ast.parse("def f():\n    fl = os.O_WRONLY | os.O_CREAT\n    os.open(p, fl)\n")), {"f"})
        for code in ("open(p)", "open(p, 'rb')", "os.open(p, os.O_RDONLY)", "os.fdopen(fd, 'rb')", "opener.open(req, timeout=3)",
                     "tarfile.open(fileobj=f, mode='r:gz')", "p.open()"):
            self.assertEqual(writers(ast.parse(f"def f():\n    {code}\n")), set(), code)


if __name__ == "__main__":
    unittest.main()
