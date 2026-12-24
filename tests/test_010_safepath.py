"""v0.1.0 · revisión de seguridad de la fase 1: root no sigue los enlaces de un usuario al restaurar o borrar.

Restaurar desde el vault un ~/.bashrc (grupo nuevo user_shell_init) o devolver de la cuarentena un .php de la raíz web
(directorio de www-data) seguía enlaces: el usuario cambiaba el fichero o un directorio por un enlace a /etc/passwd y
root escribía o daba permisos allí. Ahora todo pasa por safepath.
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

from arx.modules import response, safepath  # noqa: E402


class SafePath(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "home")
        self.victim = os.path.join(self.tmp, "etc")
        os.makedirs(self.home)
        os.makedirs(self.victim)
        with open(os.path.join(self.victim, "passwd"), "w") as f:
            f.write("root:x:0:0\n")

    def test_writes_and_sets_mode_on_the_file_itself(self):
        p = os.path.join(self.home, ".bashrc")
        safepath.create(p, b"alias ll='ls -l'\n", 0o644)
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o644)

    def test_a_final_link_is_never_followed(self):
        p = os.path.join(self.home, ".bashrc")
        os.symlink(os.path.join(self.victim, "passwd"), p)
        with self.assertRaises(OSError):
            safepath.create(p, b"pwned::0:0\n", 0o777)
        with open(os.path.join(self.victim, "passwd")) as f:
            self.assertEqual(f.read(), "root:x:0:0\n")

    def test_a_directory_swapped_for_a_user_link_is_not_followed(self):
        if os.getuid() == 0:
            self.skipTest("como root el enlace sería de root: la prueba es de un enlace puesto por un usuario")
        os.symlink(self.victim, os.path.join(self.home, ".config"))
        with self.assertRaises(OSError):
            safepath.create(os.path.join(self.home, ".config", "passwd"), b"x", 0o777)
        self.assertFalse(safepath.unlink(os.path.join(self.home, ".config", "passwd")))
        self.assertTrue(os.path.exists(os.path.join(self.victim, "passwd")))

    def test_exclusive_never_overwrites(self):
        p = os.path.join(self.home, "x")
        safepath.create(p, b"1", 0o600)
        with self.assertRaises(OSError):
            safepath.create(p, b"2", 0o600)

    def test_relative_and_odd_paths_are_refused(self):
        for p in ("relative/x", "/a/../etc/passwd", "/", ""):
            self.assertIsNone(safepath.open_parent(p), p)

    def test_a_fifo_does_not_hang_root(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("sin mkfifo")
        p = os.path.join(self.home, "fifo")
        os.mkfifo(p)
        with self.assertRaises(OSError):
            safepath.create(p, b"x", 0o600)


class Restores(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.web = os.path.join(self.tmp, "www")
        self.victim = os.path.join(self.tmp, "etc", "shadow")
        os.makedirs(self.web)
        os.makedirs(os.path.dirname(self.victim))
        with open(self.victim, "w") as f:
            f.write("root:$6$x:0:0\n")
        os.chmod(self.victim, 0o600)

    def test_a_quarantined_file_does_not_go_back_through_a_link(self):
        p = os.path.join(self.web, "x.php")
        with open(p, "w") as f:
            f.write("<?php")
        os.chmod(p, 0o777)
        q = response.quarantine_file(p)
        os.symlink(self.victim, p)  # www-data pone un enlace donde estaba
        msg = response.restore_quarantined(os.path.basename(q))
        self.assertNotIn("restaurado", str(msg))
        self.assertEqual(stat.S_IMODE(os.stat(self.victim).st_mode), 0o600)

    def test_a_vault_restore_does_not_write_through_a_link(self):
        rc = os.path.join(self.tmp, "home", ".bashrc")
        os.makedirs(os.path.dirname(rc))
        with open(rc, "w") as f:
            f.write("root::0:0:x:/root:/bin/bash\n")  # lo que el usuario dejó antes de sellar
        response.backup_critical({"user_shell_init": [rc]})
        os.unlink(rc)
        os.symlink(self.victim, rc)
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: None), \
                mock.patch.object(response, "record", lambda e: None):
            response._restore_from_vault("user_shell_init", current_files=[rc])
        with open(self.victim) as f:
            self.assertEqual(f.read(), "root:$6$x:0:0\n")


if __name__ == "__main__":
    unittest.main()
