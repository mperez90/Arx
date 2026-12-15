"""0.1.2 · límites · L4-6: lo que no cabe en el vault se MUEVE sin copiar, en vez de neutralizarse en su sitio.

Antes, lo que ocupaba más de 64 MiB reales (o no cabía en la cuota) se quedaba donde estaba, sin permisos y de root.
Ahora, dentro del mismo sistema de ficheros, sale de su sitio con un `rename` (los mismos bloques: ni un byte más de
disco): al vault si está en el mismo montaje; con FICLONE (reflink) si es el mismo sistema de ficheros por otro
montaje; o a una carpeta de cuarentena de root en la raíz de su montaje. Solo lo que de verdad no se puede mover sin
copiar (solo lectura, un fichero montado por bind, una raíz que escribe otro) se sigue neutralizando en su sitio. Con
montajes de verdad (tmpfs, Btrfs con reflink, un bind mount) lo prueba `lab/lim-varios/vault_lab.py` como root.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import stat  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import response, safepath  # noqa: E402


class _Vault(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        p.start()
        self.addCleanup(p.stop)
        self.records = []
        for obj, name, value in ((response, "record", lambda e: self.records.append(e)),
                                 (response, "_sealed_files", lambda: None)):
            r = mock.patch.object(obj, name, value)
            r.start()
            self.addCleanup(r.stop)
        response._usage.update(t=None, n=0)
        self.addCleanup(response._usage.update, t=None, n=0)
        config.write_json(config.config_path(), {"vault": {"max_file_mb": 1}})

    def big(self, rel, mode=0o755, mb=2):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(b"\x7fELF" + os.urandom(mb << 20))   # datos de verdad: ni huecos ni compresión ayudan
        os.chmod(p, mode)
        if hasattr(os, "geteuid") and os.geteuid() == 0:   # como root: lo de una cuenta, de una cuenta
            os.chown(p, 65534, 65534)
        return p


class MovedNotNeutralized(_Vault):
    def test_what_does_not_fit_leaves_its_place_without_a_copy(self):
        p = self.big("tmp/.x/kworker")
        st = os.stat(p)
        q = response.quarantine_file(p)
        self.assertEqual(q.how, "moved")
        self.assertFalse(os.path.exists(p), "fuera de su sitio")
        moved = os.path.join(response._vault_dir(), os.path.basename(q))
        mst = os.stat(moved)
        self.assertEqual((mst.st_dev, mst.st_ino), (st.st_dev, st.st_ino), "el mismo inodo: un rename, no una copia")
        self.assertEqual(stat.S_IMODE(mst.st_mode), 0, "y sin permisos")
        self.assertEqual(response.vault_usage(fresh=True), 0, "no cuenta en la cuota: ya ocupaba eso")
        entry = response.list_quarantine()[0]
        self.assertEqual(entry["moved_to"], moved)
        self.assertTrue(any(r.get("kind") == "evidence_moved" for r in self.records))

    def test_restore_puts_it_back_as_it_was(self):
        p = self.big("tmp/.x/kworker", mode=0o750)
        q = response.quarantine_file(p)
        self.assertTrue(response.restore_quarantined(os.path.basename(q)).startswith("restaurado"))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o750)
        self.assertEqual(response.list_quarantine(), [])

    def test_restore_never_overwrites_what_is_there_now(self):
        p = self.big("tmp/.x/kworker")
        q = response.quarantine_file(p)
        with open(p, "w") as f:
            f.write("otro")
        out = response.restore_quarantined(os.path.basename(q))
        self.assertIn("ya existe", out)
        self.assertEqual(open(p).read(), "otro")

    def test_other_hard_links_lose_their_permissions_too(self):
        p = self.big("tmp/big")
        os.link(p, p + ".otro")
        q = response.quarantine_file(p)
        self.assertEqual(q.how, "moved")
        self.assertFalse(os.path.exists(p))
        self.assertEqual(stat.S_IMODE(os.stat(p + ".otro").st_mode), 0, "el modo es del inodo")
        self.assertEqual(config.read_json(response._vault_manifest_path(), {})[str(q)]["other_names"], [p + ".otro"])

    def test_forget_removes_what_was_moved(self):
        p = self.big("tmp/.x/kworker")
        q = response.quarantine_file(p)
        moved = response.list_quarantine()[0]["moved_to"]
        response.forget_quarantined(os.path.basename(q))
        self.assertFalse(os.path.exists(moved))

    def test_a_name_swapped_during_the_move_goes_back_and_nothing_else_is_taken(self):
        """Entre mirar y mover, la cuenta cambia el nombre por otro fichero: lo de otro vuelve a su sitio."""
        p = self.big("tmp/.x/kworker")
        st = os.stat(p)
        os.rename(p, p + ".real")
        with open(p, "w") as f:
            f.write("decoy")
        vdir = os.open(response._vault_dir(), os.O_RDONLY)
        try:
            self.assertEqual(safepath.move_out(p, (st.st_dev, st.st_ino), vdir, "m-x"), "fail")
        finally:
            os.close(vdir)
        self.assertEqual(open(p).read(), "decoy")
        self.assertFalse(os.path.exists(os.path.join(response._vault_dir(), "m-x")))

    def test_only_what_cannot_move_without_copying_is_neutralized_in_place(self):
        """Otro sistema de ficheros sin reflink y una raíz de montaje que escribe otro: ahí sí, en su sitio."""
        p = self.big("tmp/.x/kworker")
        with mock.patch.object(safepath, "move_out", lambda *a, **k: "xdev"), \
                mock.patch.object(response, "_ficlone_into", lambda *a, **k: False), \
                mock.patch.object(response, "_mount_point_of", lambda fd: self.d):
            os.chmod(self.d, 0o777)   # una raíz de montaje que cualquiera escribe (sin bit pegajoso): no se usa
            self.addCleanup(os.chmod, self.d, 0o700)
            q = response.quarantine_file(p)
        self.assertEqual(q.how, "neutralized")
        self.assertTrue(os.path.exists(p))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0)


class ReviewL4Vault(_Vault):
    """Revisión L4 (B1, B2 y punto 9 de L4-6)."""

    def test_b1_restore_checks_the_recorded_inode_before_moving_anything_back(self):
        """Alguien (con acceso al vault) cambia lo apartado por otro fichero: no vuelve NADA a su sitio."""
        p = self.big("tmp/.x/kworker")
        q = response.quarantine_file(p)
        moved = response.list_quarantine()[0]["moved_to"]
        os.rename(moved, moved + ".orig")
        with open(moved, "w") as f:
            f.write("otro")
        err = response.restore_quarantined(os.path.basename(q))
        self.assertTrue(err, "no se devolvió")
        self.assertFalse(os.path.exists(p), "ni lo de otro ni nada: el destino sigue libre")

    def test_b2_moves_never_overwrite_what_is_at_the_destination(self):
        d = os.open(self.d, os.O_RDONLY)
        try:
            for name, text in (("a", "uno"), ("b", "dos")):
                with open(os.path.join(self.d, name), "w") as f:
                    f.write(text)
            with self.assertRaises(FileExistsError):
                safepath.rename_noreplace(d, "a", d, "b")
            self.assertEqual(open(os.path.join(self.d, "b")).read(), "dos")
            safepath.rename_noreplace(d, "a", d, "c")
            self.assertEqual(open(os.path.join(self.d, "c")).read(), "uno")
            self.assertFalse(os.path.exists(os.path.join(self.d, "a")))
        finally:
            os.close(d)

    def test_b2_a_volatile_mount_is_not_a_quarantine_and_the_moved_count_is_capped(self):
        from arx.modules import fusefence
        p = self.big("tmp/.x/kworker")
        with mock.patch.object(safepath, "move_out", lambda *a, **k: "xdev"), \
                mock.patch.object(response, "_ficlone_into", lambda *a, **k: None), \
                mock.patch.object(fusefence, "mount_of_fd", lambda fd, pid=None: {"fstype": "tmpfs", "point": "/t"}):
            self.assertEqual(response.quarantine_file(p).how, "neutralized")
        p2 = self.big("tmp/.y/kworker")
        with mock.patch.object(response, "MOVED_MAX", 0):
            self.assertEqual(response.quarantine_file(p2).how, "neutralized")

    def test_b2_the_mount_quarantine_folder_does_not_stay_orphaned(self):
        src = os.path.join(self.d, response.QUARANTINE_DIR, "m-1")
        os.makedirs(os.path.dirname(src))
        response._drop_empty_quarantine(src)
        self.assertFalse(os.path.exists(os.path.dirname(src)))

    @unittest.skipUnless(hasattr(os, "setxattr"), "xattrs (Linux)")
    def test_b2_attributes_travel_with_a_reflink_copy_and_come_back(self):
        a, b = os.path.join(self.d, "a"), os.path.join(self.d, "b")
        for x in (a, b):
            open(x, "w").close()
        try:
            os.setxattr(a, "user.arx-test", b"valor")
        except OSError:
            self.skipTest("este sistema de ficheros no guarda user.*")
        fa, fb = os.open(a, os.O_RDONLY), os.open(b, os.O_RDONLY)
        try:
            self.assertGreaterEqual(response._copy_xattrs(fa, fb), 1)
        finally:
            os.close(fa)
            os.close(fb)
        self.assertEqual(os.getxattr(b, "user.arx-test"), b"valor")


if __name__ == "__main__":
    unittest.main()
