"""0.1.2 · los árboles de Arx: borrar en ellos (treeops) y la autorización de una vez del gate (tree_remove).

Con los programas de los árboles cargados, el núcleo niega quitar nada de los árboles de Arx y de sus unidades salvo al
gate, al guardián y a la transacción del paquete. Una orden de Arx (el CLI, como root) que borra algo suyo lo pide al
gate con su pase: el gate le deja en el núcleo una autorización de una vez para ese nombre, en ese directorio y para
ese proceso, y la orden lo vuelve a intentar. Lo que no tiene copia sellada (el almacén del gate y el registro) no se quita así nunca.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import bpflsm, selfprotect, treeops  # noqa: E402
from _cuentas_fake import CLI, GUARD, KEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402,F401  (pids inventados: su /proc, simulado)


class ThePlacesOfArx(_Gate):
    def test_the_trees_their_units_and_what_has_no_sealed_copy(self):
        state, cfg = config.state_dir(), config.config_dir()
        self.assertTrue(treeops.protected(cfg / "config.json"))
        self.assertTrue(treeops.protected(state / "baseline.json"))
        self.assertTrue(treeops.protected("/usr/lib/arx/arx.pyz"))
        self.assertTrue(treeops.protected("/etc/systemd/system/arx-gate.service"))
        self.assertTrue(treeops.protected("/etc/systemd/system/arx.service.d/50-arx-protect.conf"))
        self.assertTrue(treeops.protected("/run/systemd/system/arx.service"))
        self.assertFalse(treeops.protected("/etc/systemd/system/sshd.service"))
        self.assertFalse(treeops.protected("/etc/systemd/system/sshd.service.d/arx.conf"))
        self.assertFalse(treeops.protected("/tmp/x"))
        self.assertTrue(treeops.store_class(state / "gate-auth.json"))
        self.assertTrue(treeops.store_class(state / "incidents.jsonl.3"))
        self.assertTrue(treeops.store_class(state / "x.tpmkey"))
        self.assertFalse(treeops.store_class(state / "baseline.json"))
        self.assertFalse(treeops.store_class(cfg / "gate-auth.json"))      # fuera del estado no es del gate

    def test_a_link_does_not_take_a_path_out_of_a_tree(self):
        link = Path(self.tmp) / "fuera"
        link.symlink_to(config.state_dir())
        self.assertEqual(treeops.tree_of(link / "baseline.json"), os.path.realpath(config.state_dir()))

    def test_the_temporaries_of_a_tree(self):
        d = treeops.tmp_dir(config.state_dir() / "baseline.json")
        self.assertEqual(d, Path(os.path.realpath(config.state_dir())) / treeops.TMP_NAME)
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        self.assertTrue(treeops.in_tmp(d / "x.tmp"))
        self.assertFalse(treeops.in_tmp(config.state_dir() / "x.tmp"))
        self.assertIsNone(treeops.tmp_dir("/tmp/x"))


class RemovingThroughTheGate(_Gate):
    def setUp(self):
        super().setUp()
        # el nacimiento de los pids de la prueba, el mismo al dar el pase y al comprobarlo
        real, born = selfprotect._stat, {CLI: (1, 777), GUARD: (1, 555)}
        p = mock.patch.object(selfprotect, "_stat", lambda pid: born.get(pid) or real(pid))
        p.start()
        self.addCleanup(p.stop)
        self.f = Path(os.path.realpath(config.config_dir())) / "sigma" / "regla.yml"
        self.f.parent.mkdir()
        self.f.write_text("x")
        self.allowed = []

    def gate(self):
        self.start()
        self.k._tree_allow = lambda: (lambda *a: self.allowed.append(a))
        return self.k

    def ask_remove(self, path, what="unlink", grant=None, pid=CLI):
        with mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, *a, **k: 42), \
                mock.patch.object(self, "pid", pid):
            return self.ask({"op": "tree_remove", "what": what, "path": str(path), "grant": grant})

    def test_with_an_accounts_pass_it_leaves_a_one_time_authorization(self):
        self.gate()
        self.assertTrue(self.login("mperez", KEY))
        r = self.ask_remove(self.f, grant=accounts._GATE["grant"])
        self.assertEqual(r, {"ok": True})
        (pid, born, ino, kdev, name, until), = self.allowed
        self.assertEqual((pid, born, ino, kdev, name),
                         (CLI, 777, os.stat(self.f.parent).st_ino, 42, "regla.yml"))
        self.assertGreater(until, time.monotonic_ns())
        self.assertLessEqual(until, time.monotonic_ns() + selfprotect.TREE_ALLOW_NS)
        self.assertIn("self_tree_removed", self.events())

    def test_without_a_pass_root_gets_nothing_and_it_is_said(self):
        self.gate()
        self.assertEqual(self.ask_remove(self.f)["why"], "grant")
        self.assertEqual(self.allowed, [])
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_tree_refused"])
        self.assertEqual([(f["sev"], f["kind"]) for f in found], [("high", "self_tamper")])

    def test_the_guardian_and_the_window_need_no_pass(self):
        self.gate()
        with mock.patch.object(selfprotect, "is_service", lambda p: p == GUARD):
            self.assertTrue(self.ask_remove(self.f, pid=GUARD)["ok"])
        self.k.unlocked_until = time.time() + 60
        self.assertTrue(self.ask_remove(self.f)["ok"])

    def test_never_what_has_no_sealed_copy_a_root_its_temporaries_or_the_program(self):
        self.gate()
        self.assertTrue(self.login("mperez", KEY))
        g = accounts._GATE["grant"]
        state = Path(os.path.realpath(config.state_dir()))
        for path in (state / "gate-auth.json", state / "incidents.jsonl", state, state / treeops.TMP_NAME,
                     "/usr/lib/arx/arx.pyz", "/tmp/x", "relativo", str(state) + "/../x"):
            with self.subTest(path=path):
                self.assertEqual(self.ask_remove(path, grant=g)["why"], "path")
        self.assertEqual(self.allowed, [])

    def test_a_path_through_a_link_is_not_authorized(self):
        self.gate()
        self.assertTrue(self.login("mperez", KEY))
        link = Path(self.tmp) / "atajo"
        link.symlink_to(self.f.parent)
        self.assertEqual(self.ask_remove(link / "regla.yml", grant=accounts._GATE["grant"])["why"], "path")

    def test_a_set_without_the_authorization_map_says_so(self):
        self.start()
        self.k._tree_allow = lambda: None
        self.assertTrue(self.login("mperez", KEY))
        self.assertEqual(self.ask_remove(self.f, grant=accounts._GATE["grant"])["why"], "set")


class _Dirs(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(self.d / "s"), "ARX_CONFIG_DIR": str(self.d / "c")})
        env.start()
        self.addCleanup(env.stop)
        (self.d / "c").mkdir()
        (self.d / "s").mkdir()
        self.f = self.d / "c" / "pause.json"
        self.f.write_text("{}")


class TheCommandSide(_Dirs):
    """treeops.remove: directo; si el núcleo lo niega en un sitio de Arx, la autorización del gate y otra vez."""

    def denied_once(self):
        real, n = os.unlink, []

        def unlink(p, *a, **k):
            n.append(p)
            if len(n) == 1:
                raise PermissionError(errno.EPERM, "Operation not permitted")
            return real(p, *a, **k)
        return unlink, n

    def test_direct_when_the_kernel_lets_it(self):
        with mock.patch.object(treeops, "_ask_gate", lambda *a: self.fail("no hace falta el gate")):
            self.assertTrue(treeops.remove(self.f))
        self.assertFalse(self.f.exists())
        self.assertFalse(treeops.remove(self.f))                 # ya no estaba

    def test_denied_it_asks_the_gate_and_tries_once_more(self):
        unlink, n = self.denied_once()
        asked = []
        with mock.patch.object(treeops.os, "unlink", unlink), \
                mock.patch.object(treeops, "_ask_gate", lambda op, p: asked.append((op, p)) or True):
            self.assertTrue(treeops.remove(self.f))
        self.assertEqual(asked, [("unlink", os.path.realpath(self.f))])
        self.assertEqual(len(n), 2)
        self.assertFalse(self.f.exists())

    def test_the_gate_saying_no_leaves_it_in_place_with_the_error_of_always(self):
        unlink, n = self.denied_once()
        with mock.patch.object(treeops.os, "unlink", unlink), mock.patch.object(treeops, "_ask_gate", lambda *a: False):
            with self.assertRaises(PermissionError) as e:
                treeops.remove(self.f)
        self.assertEqual(e.exception.errno, errno.EPERM)
        self.assertEqual(len(n), 1)
        self.assertTrue(self.f.exists())

    def test_outside_the_places_of_arx_the_error_is_the_callers(self):
        other = self.d / "otro"
        other.write_text("x")
        unlink, _n = self.denied_once()
        with mock.patch.object(treeops.os, "unlink", unlink), \
                mock.patch.object(treeops, "_ask_gate", lambda *a: self.fail("fuera de Arx no se pide")):
            with self.assertRaises(PermissionError):
                treeops.remove(other)

    def test_a_whole_directory_from_the_bottom_up(self):
        d = self.d / "c" / "sigma"
        (d / "a").mkdir(parents=True)
        (d / "a" / "x.yml").write_text("x")
        (d / "y.yml").write_text("y")
        (d / "enlace").symlink_to(self.d / "s")
        self.assertTrue(treeops.rmtree(d))
        self.assertFalse(d.exists())
        self.assertTrue((self.d / "s").exists())                  # un enlace se quita, no se sigue



class TheTemporariesOfAWrite(_Dirs):
    """Lo que Arx escribe en sus árboles nace en el .arx-tmp del árbol y de ahí sale por el rename: si una escritura se
    corta, lo que queda se borra ahí sin pedir nada (y a .arx-tmp no entra nada de fuera)."""

    def test_a_json_write_makes_its_temporary_in_the_trees_tmp(self):
        seen = []
        real = os.replace

        def replace(src, dst, *a, **k):
            seen.append((str(src), str(dst)))
            return real(src, dst, *a, **k)
        target = self.d / "c" / "remote.json"
        with mock.patch.object(config.os, "replace", replace):
            config.write_json(target, {"a": 1})
        (src, dst), = [x for x in seen if x[1] == str(target)]
        self.assertTrue(treeops.in_tmp(src), src)
        self.assertEqual(config.read_json(target, None), {"a": 1})
        self.assertEqual(os.listdir(Path(os.path.realpath(self.d / "c")) / treeops.TMP_NAME), [])

    def test_another_filesystem_inside_the_tree_writes_next_to_the_file(self):
        real, n = os.replace, []

        def replace(src, dst, *a, **k):
            n.append(src)
            if len(n) == 1:
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            return real(src, dst, *a, **k)
        target = self.d / "s" / "baseline.json"
        with mock.patch.object(config.os, "replace", replace):
            config.write_json(target, {"b": 2})
        self.assertEqual(config.read_json(target, None), {"b": 2})
        self.assertEqual(Path(n[1]).parent, target.parent)

    def test_orphans_of_a_dead_writer_are_cleaned_in_the_trees_tmp(self):
        d = treeops.tmp_dir(self.d / "s" / "x.json")
        orphan = d / ".x.json.999999.0123abcd.tmp"
        orphan.write_text("medio")
        with mock.patch.object(config.os, "kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError())):
            self.assertGreaterEqual(config.clean_orphan_temps(), 1)
        self.assertFalse(orphan.exists())


class ACorruptFileWhenTheKernelWillNotMoveIt(_Dirs):
    """A una orden el núcleo no le deja mover un fichero de un árbol a otro nombre (sería quitarlo de su sitio): el
    fichero dañado se aparta como copia y lo bueno de su .bak lo sustituye por el rename de siempre."""

    def test_the_copy_aside_and_the_backup_put_back(self):
        target = self.d / "c" / "remote.json"
        config.write_json(target, {"ok": 1})
        config.write_json(target, {"ok": 2})
        if not target.with_name("remote.json.bak").exists():
            target.with_name("remote.json.bak").write_text('{"ok": 1}')
        target.write_text("{roto")
        real = os.replace

        def replace(src, dst, *a, **k):
            if str(src) == str(target):
                raise PermissionError(errno.EPERM, "Operation not permitted")
            return real(src, dst, *a, **k)
        with mock.patch.object(config.os, "replace", replace), \
                mock.patch.object(config, "_managed", lambda p: True):
            got = config.read_json(target, None)
        self.assertEqual(got, {"ok": 1})
        asides = [n for n in os.listdir(target.parent) if n.startswith("remote.json.corrupt-")]
        self.assertEqual(len(asides), 1)
        self.assertEqual((target.parent / asides[0]).read_text(), "{roto")
        self.assertEqual(config.read_json(target, None), {"ok": 1})


class SafepathReplacesFromTheTreesTmp(_Dirs):
    def test_a_file_of_a_tree_comes_from_its_tmp_and_one_outside_from_its_side(self):
        from arx.modules import safepath
        seen = []
        real = os.rename

        def rename(src, dst, *a, src_dir_fd=None, dst_dir_fd=None, **k):
            seen.append(tuple((s.st_dev, s.st_ino) for s in (os.fstat(src_dir_fd), os.fstat(dst_dir_fd))))
            return real(src, dst, *a, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, **k)
        inside = self.d / "s" / "arx.service"
        outside = self.d / "fuera.conf"
        with mock.patch.object(safepath.os, "rename", rename):
            self.assertEqual(safepath.replace_file(str(inside), b"[Unit]\n", 0o644), "ok")
            self.assertEqual(safepath.replace_file(str(outside), b"x\n", 0o644), "ok")
        (src_in, dst_in), (src_out, dst_out) = seen
        self.assertNotEqual(src_in, dst_in)               # el temporal, en otro directorio: el .arx-tmp del árbol
        self.assertEqual(src_out, dst_out)                # fuera de los árboles, junto al fichero
        self.assertEqual(inside.read_text(), "[Unit]\n")
        self.assertEqual(os.listdir(treeops.tmp_dir(inside)), [])


class AsksForTheTreesWithoutTouchingThem(_Dirs):
    """Saber si una ruta es de un árbol no crea sus directorios ni depende de que estén: escribir en /run (la nota de
    que el gate pierde de vista su estado) tiene que poder hacerse justo cuando el de estado falta."""

    def test_a_missing_state_directory_does_not_stop_a_write_elsewhere(self):
        gone = self.d / "sin-montar" / "estado"
        out = self.d / "run" / "nota.json"
        out.parent.mkdir()
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(gone)}), \
                mock.patch.object(config, "state_dir", side_effect=SystemExit("no está")):
            self.assertIn(os.path.realpath(gone), treeops.trees())
            config.write_json(out, {"ok": 1})
        self.assertEqual(config.read_json(out, None), {"ok": 1})
        self.assertFalse(gone.parent.exists())

    def test_as_root_the_places_are_the_systems_even_if_they_are_not_there(self):
        env = {k: v for k, v in os.environ.items() if k not in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(config.os, "geteuid", lambda: 0), \
                mock.patch.object(config, "_dirs", {}):
            self.assertEqual([str(config.standing_config_dir()), str(config.standing_state_dir())],
                             ["/etc/arx", "/var/lib/arx"])


class TheBackupOfAFileOfATree(_Dirs):
    """El .bak de un fichero crítico es la versión anterior; un fichero que aún no existe no la tiene, y no es un fallo
    (su primera copia se hace al acabar de escribirlo)."""

    def test_the_first_write_of_a_file_says_nothing_and_leaves_its_copy(self):
        target = self.d / "c" / "config.json"
        with mock.patch.object(config, "say_unwritten") as said:
            config.write_json(target, {"ok": 1})
            before = target.read_bytes()
            self.assertEqual(target.with_name("config.json.bak").read_bytes(), before)
            config.write_json(target, {"ok": 2})
        said.assert_not_called()
        self.assertEqual(target.with_name("config.json.bak").read_bytes(), before)

    def test_a_backup_that_does_not_reach_the_disk_is_said(self):
        target = self.d / "c" / "config.json"
        config.write_json(target, {"ok": 1})
        with mock.patch.object(config, "write_file", side_effect=OSError(errno.ENOSPC, "No space left on device")), \
                mock.patch.object(config, "say_unwritten") as said:
            config._keep_backup(target)
        self.assertEqual(said.call_count, 1)


class TheGuardiansMaintenanceWork(unittest.TestCase):
    """Lo que el guardián lanza en el slice de mantenimiento (vulns, learn…, en un scope arx-maint-<guardián>-…) borra
    como el guardián: el gate lo comprueba por su scope y subiendo por sus padres hasta el proceso del guardián."""

    def check(self, cg, parents, guard=1111):
        tree = dict(parents)
        with mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cg), \
                mock.patch.object(selfprotect, "_procs_of", lambda unit, root=None: [guard]), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (tree[pid], 5) if pid in tree else None):
            return selfprotect.maintenance_child(7777)

    def test_its_scope_and_its_lineage(self):
        cg = "/arx.slice/arx-maintenance.slice/arx-maint-1111-123456-3.scope"
        self.assertTrue(self.check(cg, {7777: 1111}))
        self.assertTrue(self.check(cg, {7777: 5555, 5555: 1111}))       # un hijo de lo que lanzó

    def test_not_another_scope_another_guardian_or_not_its_child(self):
        self.assertFalse(self.check("/user.slice/session-2.scope", {7777: 1111}))
        self.assertFalse(self.check("/arx.slice/arx-maint-2222-1-1.scope", {7777: 1111}))
        self.assertFalse(self.check("/arx.slice/arx-maint-1111-1-1.scope", {7777: 1}))

if __name__ == "__main__":
    unittest.main()
