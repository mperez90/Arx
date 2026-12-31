"""0.1.2 · los árboles de Arx: cada borrado de Arx pasa por treeops, o está aquí con el porqué.

Con los programas de los árboles cargados, el núcleo niega quitar nada de los árboles de Arx y de sus unidades a quien
no es el gate, el guardián o la transacción del paquete. Un borrado de Arx hecho con os.unlink, Path.unlink, os.rmdir
o shutil.rmtree en esos sitios fallaría en una orden (el CLI) sin decir por qué: tiene que ir por treeops, que pide al
gate la autorización de una vez. Esta guardiana recorre src/arx y exige, de cada llamada, que vaya por treeops o que
esté en OUTSIDE (lo que borra está fuera de los árboles y de las unidades de Arx, o lo hace solo quien el núcleo deja).
Una llamada nueva, o una de OUTSIDE que ya no existe, la hacen fallar.
Corre con:  python -m unittest discover -s tests
"""
import ast
import os
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
PRIMITIVES = {"arx/modules/treeops.py", "arx/modules/safepath.py",   # los que borran por todos
              "arx/fswalk.py"}       # rmtree con la memoria acotada: treeops.rmtree le pasa sus maneras de quitar
KINDS = {("os", "unlink"), ("os", "remove"), ("os", "rmdir"), ("os", "removedirs"), ("shutil", "rmtree"),
         ("safepath", "unlink")}

# (módulo, función, llamada, argumento) -> por qué no va por treeops
OUTSIDE = {
    ("arx/modules/contain.py", "_apply_one", "os.unlink", "p"): "las sesiones de sudo del sistema",
    ("arx/modules/service.py", "dead_package_marks", "os.unlink", "m"): "/run/arx",
    ("arx/modules/custody.py", "Desk._hint", "os.unlink", "p"): "/run/arx",
    ("arx/modules/custodyboot.py", "forget", "os.unlink", "path"): "the list for the next start, in the state directory",
    ("arx/modules/custodyroom.py", "accept", "os.unlink", "path"): "el socket de la sala, en su propio /run",
    ("arx/modules/custodyroom.py", "copy_out", "os.unlink", "dest"): "la copia firmada, en el /run de su trabajo",
    ("arx/modules/pkgopened.py", "after", "os.unlink", "p"): "/run/arx",
    ("arx/modules/response/actuators.py", "_write_over", "os.unlink", "tmp"): "los ficheros del sistema que se devuelven",
    ("arx/modules/doors.py", "_revoked", "os.unlink", "tmp"): "un temporal de tempfile, fuera de Arx",
    ("arx/modules/gate.py", "_say_window_lost", "os.unlink", "WINDOW_LOST"): "/run/arx",
    ("arx/modules/kdoors.py", "_write", "os.unlink", "DROPIN"): "/etc/modprobe.d",
    ("arx/modules/selfprotect.py", "clear_window_stop", "os.unlink", "p"): "/run/arx",
    ("arx/modules/service.py", "report_unsaid", "os.unlink", "UNSAID"): "/run/arx",
    ("arx/modules/life.py", "_drop_note", "os.unlink", "d / UNSAID"): "/run/arx",
    ("arx/modules/bpflsm.py", "replace_pin", "os.unlink", "tmp"): "bpffs",
    ("arx/modules/custodybook.py", "carry", "os.unlink", "os.path.join(old, n)"): "bpffs",
    ("arx/modules/custodybook.py", "Book._engage", "os.unlink", "os.path.join(path, PIN + hook)"): "bpffs",
    ("arx/modules/custodybook.py", "Book._unhook", "os.unlink", "os.path.join(path, PIN + hook)"): "bpffs",
    ("arx/modules/custodybook.py", "Book._drop", "os.unlink", "os.path.join(path, n)"): "bpffs",
    ("arx/modules/custodybook.py", "Book._drop_vacant", "os.unlink", "os.path.join(other, n)"): "bpffs",
    ("arx/modules/custodybook.py", "_empty_dir.enter", "os.unlink", "n"): "las temporales de una sala cerrada",
    ("arx/modules/custodybook.py", "_empty_dir", "os.rmdir", "name"): "las temporales de una sala cerrada",
    ("arx/modules/aptchain.py", "apt_download", "shutil.rmtree", "tmp"): "/var/tmp: el directorio propio de _apt",
    ("arx/config.py", "RestSpool._drop.do", "os.unlink", "p"): "/run/arx, y dentro de treeops.remove",
    ("arx/config.py", "_run_reject", "os.unlink", "f"): "/run/arx: las capas del estado durante el reposo del disco",
    ("arx/config.py", "_run_forget", "os.unlink", "f"): "/run/arx: las capas del estado durante el reposo del disco",
    ("arx/config.py", "adopt_run_overlays", "os.unlink", "f"): "/run/arx: las capas que se toman al acabar el reposo",
    ("arx/config.py", "drop_places", "os.unlink", "d / PLACES_FILE"): "/run/arx: al quitar Arx",
    ("arx/modules/ransomcanary.py", "_remove_one", "os.unlink", "name"): "los señuelos, en los datos del servidor",
    ("arx/modules/service.py", "_take_memory_mark", "os.unlink", "MEMORY_RESTART"): "/run/arx",
    ("arx/modules/service.py", "clear_upgrade_mark", "os.unlink", "UPGRADE_MARK"): "/run/arx",
    ("arx/modules/service.py", "_stopped", "os.unlink", "PLANNED_STOP"): "/run/arx",
    ("arx/modules/service.py", "_uninstall", "os.unlink", "PLANNED_STOP"): "/run/arx",
    ("arx/modules/intrusion.py", "_drop_jobs", "os.unlink", "os.path.join(LINGER_DIR, user)"): "/var/lib/systemd/linger",
    ("arx/modules/selfprotect.py", "Keeper._package_tx_dead", "os.unlink", "mark"): "/run/arx",
    ("arx/modules/selfprotect.py", "Keeper._stale_planned_stop", "os.unlink", "PLANNED_STOP"): "/run/arx",
    ("arx/modules/selfprotect.py", "Keeper._unmark", "os.unlink", "SHUTDOWN_MARK"): "/run/arx",
    ("arx/modules/selfprotect.py", "Keeper.serve", "os.unlink", "path"): "/run/arx: el socket del gate",
    ("arx/modules/selfprotect.py", "valid_mark", "os.unlink", "SHUTDOWN_MARK"): "/run/arx",
    ("arx/modules/selfprotect.py", "gate_places", "os.unlink", "SHUTDOWN_MARK"): "/run/arx",
    ("arx/modules/selfprotect.py", "_cg_rmdir", "os.rmdir", "name"): "cgroups de dentro de las unidades de Arx",
    ("arx/modules/sensors.py", "_drop_arx_from_built_rules", "os.unlink", "path"): "/etc/audit",
    ("arx/modules/sensors.py", "remove_audit_rules_file", "os.unlink", "ARX_AUDIT_RULES"): "/etc/audit/rules.d",
    ("arx/modules/sensors.py", "_cursor_dir", ".unlink", "run / 'journal-sshd.cursor'"): "/run/arx",
    ("arx/modules/sensors.py", "_cursor_dir", ".unlink", "run / 'journal-sshd.fresh'"): "/run/arx",
    ("arx/modules/repokeys.py", "clear_dnf_caches", "shutil.rmtree", "d"): "/var/cache/dnf",
    ("arx/modules/tpmlock.py", "_guard", "os.unlink", "path"): "bpffs",
    ("arx/modules/tpmlock.py", "release_sysctl", "os.unlink", "SYSCTL_PIN"): "bpffs",
    ("arx/modules/tpmlock.py", "leave", "os.unlink", "path"): "bpffs",
    ("arx/modules/tpmlock.py", "_drop", "os.unlink", "path"): "bpffs",
    ("arx/modules/repokeys.py", "upkeep", "os.unlink", "tmp"): "los llaveros de apt y dnf del sistema",
    ("arx/modules/remote.py", "_write_sudoers", "os.unlink", "tmp"): "/etc/sudoers.d",
    ("arx/modules/remote.py", "init", "os.unlink", "tmp"): "la configuración de sshd",
    ("arx/modules/remote.py", "init", "os.unlink", "SSHD_DROPIN"): "/etc/ssh/sshd_config.d",
    ("arx/modules/remote.py", "off", "os.unlink", "path"): "/etc/ssh y /etc/sudoers.d",
    ("arx/modules/coldfs.py", "Mounts.mount", "os.rmdir", "top"): "un punto de montaje vacío, fuera de Arx",
    ("arx/modules/coldfs.py", "Mounts.close", "os.rmdir", "top"): "un punto de montaje vacío, fuera de Arx",
    ("arx/modules/coldfs.py", "Mounts.close", "os.rmdir", "self.base"): "la carpeta de esos puntos, fuera de Arx",
    ("arx/modules/coldfs.py", "_sweep", "os.rmdir", "sub"): "un punto de montaje vacío que dejó una lectura cortada, fuera de Arx",
    ("arx/modules/coldfs.py", "_sweep", "os.rmdir", "path"): "la carpeta de esos puntos, ya vacía, fuera de Arx",
    ("arx/modules/coldaudit.py", "finish", ".unlink", "p"): "la carpeta del testigo, de su usuario",
    ("arx/modules/coldcloud.py", "clean", ".unlink", "_journal(base, aid)"): "la carpeta del testigo, de su usuario",
    ("arx/modules/coldcloud.py", "clean", "shutil.rmtree", "p"): "la carpeta del testigo, de su usuario",
    ("arx/modules/verifydisk.py", "_copied", "shutil.rmtree", "tmp"): "un temporal fuera de Arx",
    ("arx/modules/gaterelay.py", "Relay.close", "os.unlink", "selfprotect.RELAY_SOCK"): "/run/arx: el socket del relevo",
    ("arx/modules/review.py", "_auto_updates_off", "os.unlink", "info['apt']"): "/etc/apt/apt.conf.d",
    ("arx/modules/review.py", "_unharden_unit", "os.unlink", "path"): "drop-ins de unidades que no son de Arx",
    ("arx/modules/snapkeep.py", "Held._zfs", "os.rmdir", "point"): "un punto de montaje vacío, en /run",
    ("arx/modules/review.py", "_unharden_unit", "os.rmdir", "os.path.dirname(path)"): "drop-ins de otras unidades",
    ("arx/modules/smbprobe.py", "seccomp_test", "shutil.rmtree", "d"): "un temporal fuera de Arx",
    ("arx/modules/landlock.py", "_remove", "os.unlink", "path"): "drop-ins de unidades que no son de Arx",
    ("arx/modules/landlock.py", "_remove", "os.rmdir", "d"): "drop-ins de unidades que no son de Arx",
    ("arx/modules/landlock.py", "_memfd", "os.unlink", "MEMFD_DROPIN"): "drop-in de systemd de otra unidad",
    ("arx/modules/landlock.py", "_filter", "os.unlink", "path"): "drop-ins de unidades que no son de Arx",
    ("arx/modules/noexec.py", "_remove", "os.unlink", "path"): "drop-ins de unidades que no son de Arx",
    ("arx/modules/noexec.py", "_remove", "os.rmdir", "os.path.dirname(path)"): "drop-ins de otras unidades",
    ("arx/modules/bootlock.py", "_grubd_off", "os.unlink", "GRUB_DROPIN"): "/etc/default/grub.d",
    ("arx/modules/hardening.py", "_save_dropin", "os.unlink", "SYSCTL_DROPIN"): "/etc/sysctl.d",
    ("arx/modules/proposals.py", "_write_dropin", "os.unlink", "SSHD_DROPIN"): "/etc/ssh/sshd_config.d",
    ("arx/modules/kshield.py", "PinStore.pin", "os.unlink", "tmp"): "bpffs",
    ("arx/modules/kshield.py", "PinStore.pin", "os.unlink", "final"): "bpffs",
    ("arx/modules/kshield.py", "PinStore.drop", "os.unlink", "self.path(name)"): "bpffs",
    ("arx/modules/kshield.py", "PinStore.clear", "os.unlink", "os.path.join(self.base, name)"): "bpffs",
    ("arx/modules/kshield.py", "PinStore.clear", "os.rmdir", "self.base"): "bpffs",
    ("arx/modules/bpflsm.py", "drop_gate_pins", "os.unlink", "os.path.join(path, n)"): "bpffs",
    ("arx/modules/bpflsm.py", "discard_set", "os.unlink", "os.path.join(path, n)"): "bpffs",
    ("arx/modules/bpflsm.py", "discard_set", "os.rmdir", "path"): "bpffs",
    ("arx/modules/bpflsm.py", "drop_early_custody", "os.unlink", "os.path.join(path, n)"): "bpffs",
    ("arx/modules/bpflsm.py", "drop_early_custody", "os.rmdir", "path"): "bpffs",
    ("arx/modules/kept.py", "drop", "os.unlink", "os.path.join(path, n)"): "bpffs",
    ("arx/modules/kept.py", "let_go", "os.unlink", "name"): "bpffs",
    ("arx/modules/kept.py", "let_go", "os.rmdir", "room"): "bpffs",
    ("arx/modules/kept.py", "sweep_out", "os.unlink", "os.path.join(room, n)"): "bpffs",
    ("arx/modules/kept.py", "sweep_out", "os.rmdir", "room"): "bpffs",
    ("arx/modules/kept.py", "Shelf.sync", "os.unlink", "step"): "bpffs",
    ("arx/modules/keyfiles.py", "Apart._leave", "os.unlink", "self.tmp"): "las llaves de ssh de los usuarios",
    ("arx/modules/response/freezer.py", "_drop_cell", "os.rmdir", "f'{_cgfs()}/{cell}'"): "cgroups",
    ("arx/modules/response/confinement.py", "_remove_own_dropin", "os.unlink", "target"): "drop-ins de otras unidades",
    ("arx/modules/response/confinement.py", "_strip_arx_nftset", "os.unlink", "path"): "drop-ins de otras unidades",
    ("arx/modules/response/confinement.py", "_release_ssh_instances", "os.unlink",
     "os.path.join(_SYSTEMD_DIR, f'{t}@.service.d', _ALLOW_DROPIN)"): "drop-ins de las instancias de ssh",
    ("arx/modules/response/confinement.py", "_unpin_allow", "os.unlink",
     "os.path.join(_SYSTEMD_DIR, f'{unit}.d', _ALLOW_DROPIN)"): "drop-ins de otras unidades",
    ("arx/modules/response/confinement.py", "release_all_confinements", "os.unlink",
     "os.path.join(_SYSTEMD_DIR, d, _ALLOW_DROPIN)"): "drop-ins de otras unidades",
    ("arx/modules/response/quarantine.py", "_move_back", "os.unlink", "sname"): "el fichero devuelto, en su sitio",
    # safepath.unlink: el fichero de fuera que se aparta (la cuarentena) o el señuelo, comprobado por su inodo
    ("arx/modules/canaryecho.py", "_remove_decoy", "safepath.unlink", "c['path']"): "el señuelo, en los datos",
    ("arx/modules/response/quarantine.py", "_keep_link", "safepath.unlink", "path"): "el fichero apartado, en su sitio",
    ("arx/modules/response/quarantine.py", "_keep", "safepath.unlink", "path"): "el fichero apartado, en su sitio",
    ("arx/modules/response/quarantine.py", "_move_without_copy", "safepath.unlink", "path"): "el fichero, en su sitio",
    ("arx/modules/response/quarantine.py", "_keep_without_copy", "safepath.unlink", "path"): "el fichero, en su sitio",
    # con un descriptor del directorio: el temporal junto al fichero que se devuelve (fuera de Arx), y el almacén de la
    # cuarentena, que solo toca el guardián (para el núcleo, él puede)
    ("arx/modules/dnsearly.py", "Handover.close", "os.unlink", "self.addr"): "solo donde no hay sockets abstractos (no en Linux)",
    ("arx/modules/recovery.py", "_restore_one", "os.unlink", "tmp"): "junto al fichero que se restaura, fuera de Arx",
    ("arx/modules/response/quarantine.py", "_ficlone_into", "os.unlink", "name"): "el almacén de la cuarentena: el guardián",
}


def sites():
    """Cada borrado directo de src/arx (fuera de los primitivos): (módulo, función, llamada, argumento, línea)."""
    out = []
    for dp, _dn, fn in os.walk(os.path.join(SRC, "arx")):
        for f in sorted(fn):
            if not f.endswith(".py"):
                continue
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, SRC).replace(os.sep, "/")
            if rel in PRIMITIVES:
                continue
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            stack: list[str] = []

            class V(ast.NodeVisitor):
                def visit_FunctionDef(self, node):
                    stack.append(node.name)
                    self.generic_visit(node)
                    stack.pop()
                visit_AsyncFunctionDef = visit_FunctionDef
                visit_ClassDef = visit_FunctionDef

                def visit_Call(self, node):
                    fc, kind = node.func, None
                    if isinstance(fc, ast.Attribute):
                        if isinstance(fc.value, ast.Name) and (fc.value.id, fc.attr) in KINDS:
                            kind, arg = f"{fc.value.id}.{fc.attr}", ast.unparse(node.args[0]) if node.args else ""
                        elif fc.attr in ("unlink", "rmdir") and not node.args and \
                                not (isinstance(fc.value, ast.Name) and fc.value.id in ("os", "shutil")):
                            kind, arg = f".{fc.attr}", ast.unparse(fc.value)
                    if kind:
                        out.append((rel, ".".join(stack) or "<módulo>", kind, arg, node.lineno))
                    self.generic_visit(node)
            V().visit(tree)
    return out


class EveryRemovalOfArxGoesThroughTreeops(unittest.TestCase):
    def test_every_direct_removal_is_listed_with_its_reason(self):
        bad = [f"{m}:{line} {fn}: {k}({a})" for m, fn, k, a, line in sites() if (m, fn, k, a) not in OUTSIDE]
        self.assertEqual(bad, [], "por treeops (remove, rmdir, rmtree), o en OUTSIDE con el porqué")

    def test_nothing_listed_is_gone(self):
        seen = {(m, fn, k, a) for m, fn, k, a, _line in sites()}
        self.assertEqual(sorted(set(OUTSIDE) - seen), [])

    def test_every_reason_says_something(self):
        self.assertEqual([k for k, why in OUTSIDE.items() if len(why.strip()) < 4], [])


if __name__ == "__main__":
    unittest.main()
