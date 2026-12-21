"""W9 · lo que vuelve del vault vuelve como era: contenido, modo, dueño y etiqueta SELinux, de golpe.

Antes: la versión hostil se quitaba (un instante sin /etc/shadow) y la buena se escribía como fichero nuevo de root
con la etiqueta por defecto del directorio. En Rocky, un /etc/shadow con etc_t en vez de shadow_t deja sin login a todo
el que entra con contraseña; en Debian perdía el grupo shadow; un ~/.bashrc restaurado quedaba de root.
"""
import atexit
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import stat  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import safepath, selinux  # noqa: E402

SHADOW_T = "system_u:object_r:shadow_t:s0"


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    return d


class SelinuxModule(unittest.TestCase):
    def test_labels_are_validated(self):
        self.assertTrue(selinux.valid(SHADOW_T))
        self.assertTrue(selinux.valid("unconfined_u:object_r:user_home_t:s0:c0.c1023"))
        for bad in ("", "shadow_t", "a:b", "a:b:c;rm -rf /", "a:b:c\n", "x" * 300, None, 7):
            self.assertFalse(selinux.valid(bad), bad)

    def test_mode_from_selinuxfs(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.object(selinux, "FS", d):
            self.assertEqual(selinux.mode(), "disabled")
            with open(os.path.join(d, "enforce"), "w") as f:
                f.write("1")
            self.assertEqual(selinux.mode(), "enforcing")
            with open(os.path.join(d, "enforce"), "w") as f:
                f.write("0")
            self.assertEqual(selinux.mode(), "permissive")
            self.assertTrue(selinux.enabled())

    def test_without_selinux_there_is_no_default_label(self):
        with mock.patch.object(selinux, "enabled", lambda: False):
            self.assertIsNone(selinux.default_label("/etc/shadow", stat.S_IFREG | 0o600))

    def test_a_bad_label_is_never_written(self):
        calls = []
        with mock.patch.object(selinux.os, "setxattr", lambda *a: calls.append(a), create=True):
            self.assertFalse(selinux.set_label(3, "evil\nlabel"))
            self.assertTrue(selinux.set_label(3, SHADOW_T))
        self.assertEqual(calls, [(3, "security.selinux", SHADOW_T.encode() + b"\0")])


class ReplaceFile(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.p = os.path.join(self.d, "shadow")
        with open(self.p, "w") as f:
            f.write("root:$6$evil:0:0\n")

    def test_it_replaces_the_name_in_one_step_and_leaves_no_temporary(self):
        before = os.stat(self.p).st_ino
        self.assertEqual(safepath.replace_file(self.p, b"root:$6$good:0:0\n", 0o640), "ok")
        self.assertEqual(open(self.p).read(), "root:$6$good:0:0\n")
        self.assertNotEqual(os.stat(self.p).st_ino, before)
        self.assertEqual(stat.S_IMODE(os.stat(self.p).st_mode), 0o640)
        self.assertEqual(os.listdir(self.d), ["shadow"])

    def test_an_attackers_hard_link_is_not_written_through(self):
        link = os.path.join(self.d, "keep")
        os.link(self.p, link)
        safepath.replace_file(self.p, b"good\n", 0o600)
        self.assertEqual(open(link).read(), "root:$6$evil:0:0\n")  # el inodo viejo ya no es /etc/shadow

    def test_a_link_put_in_its_place_is_replaced_not_followed(self):
        victim = os.path.join(self.d, "victim")
        with open(victim, "w") as f:
            f.write("intacto\n")
        os.unlink(self.p)
        os.symlink(victim, self.p)
        self.assertEqual(safepath.replace_file(self.p, b"good\n", 0o600), "ok")
        self.assertEqual(open(victim).read(), "intacto\n")
        self.assertFalse(os.path.islink(self.p))

    def test_a_name_that_fills_the_255_bytes_is_replaced_too(self):
        long = os.path.join(self.d, "á" * 127)  # 254 bytes en UTF-8
        with open(long, "w") as f:
            f.write("evil")
        self.assertEqual(safepath.replace_file(long, b"good", 0o600), "ok")
        self.assertEqual(open(long).read(), "good")

    def test_special_bits_never_come_back(self):
        safepath.replace_file(self.p, b"x", 0o4755)
        self.assertEqual(stat.S_IMODE(os.stat(self.p).st_mode), 0o755)

    def test_owner_and_label_go_on_the_descriptor_before_the_rename(self):
        seen = []
        real_rename = os.rename
        with mock.patch.object(safepath.os, "fchown", lambda fd, u, g: seen.append(("chown", u, g))), \
                mock.patch.object(selinux, "set_label", lambda fd, label: seen.append(("label", label)) or True), \
                mock.patch.object(safepath.os, "rename", lambda *a, **k: seen.append(("rename",)) or real_rename(*a, **k)):
            self.assertEqual(safepath.replace_file(self.p, b"x", 0o640, owner=(0, 42), label=SHADOW_T), "ok")
        self.assertEqual(seen, [("label", SHADOW_T), ("chown", 0, 42), ("rename",)])

    def test_a_label_that_cannot_be_set_is_said(self):
        with mock.patch.object(selinux, "set_label", lambda fd, label: False):
            self.assertEqual(safepath.replace_file(self.p, b"x", 0o600, label=SHADOW_T), "label")

    def test_a_directory_in_its_place_is_left_alone(self):
        os.unlink(self.p)
        os.mkdir(self.p)
        self.assertEqual(safepath.replace_file(self.p, b"x", 0o600), "error")
        self.assertTrue(os.path.isdir(self.p))
        self.assertEqual(sorted(os.listdir(self.d)), ["shadow"])


class VaultRestore(unittest.TestCase):
    def setUp(self):
        self.tmp = _isolate(self)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        from arx.modules import response
        self.r = response
        self.p = os.path.join(self.tmp, "shadow")
        with open(self.p, "w") as f:
            f.write("root:$6$good:0:0\n")
        os.chmod(self.p, 0o640)
        self.records = []
        rec = mock.patch.object(response, "record", lambda e: self.records.append(e))
        rec.start()
        self.addCleanup(rec.stop)

    def manifest(self):
        return self.r.config.read_json(self.r._vault_manifest_path(), {})

    def test_the_backup_keeps_mode_owner_and_label(self):
        with mock.patch.object(selinux, "label_of", lambda path, follow=False: SHADOW_T):
            self.r.backup_critical({"shadow": [self.p]})
        m = self.manifest()[self.p]
        st = os.stat(self.p)
        self.assertEqual((m["mode"], m["uid"], m["gid"], m["selinux"]), (0o640, st.st_uid, st.st_gid, SHADOW_T))

    def test_metadata_is_refreshed_without_rewriting_the_copy(self):
        with mock.patch.object(selinux, "label_of", lambda path, follow=False: None):  # respaldado sin etiqueta
            self.r.backup_critical({"shadow": [self.p]})
        self.assertNotIn("selinux", self.manifest()[self.p])
        with mock.patch.object(selinux, "label_of", lambda path, follow=False: SHADOW_T):
            self.assertEqual(self.r.backup_critical({"shadow": [self.p]}), 0)  # el contenido no cambió
        self.assertEqual(self.manifest()[self.p]["selinux"], SHADOW_T)

    def test_a_restore_puts_back_owner_mode_and_label_in_one_step_and_keeps_the_evidence(self):
        with mock.patch.object(selinux, "label_of", lambda path, follow=False: SHADOW_T):
            self.r.backup_critical({"shadow": [self.p]})
        with open(self.p, "w") as f:
            f.write("root:$6$evil:0:0\n")  # el atacante lo cambia en su sitio
        os.chmod(self.p, 0o666)
        calls = {}
        real = safepath.replace_file

        def replace(path, data, mode, owner=None, label=None):
            calls.update(path=path, data=data, mode=mode, owner=owner, label=label)
            return real(path, data, mode)
        with mock.patch.object(selinux, "enabled", lambda: True), \
                mock.patch.object(safepath, "replace_file", replace):
            out = self.r._restore_from_vault("shadow", only=self.p)
        st = os.stat(self.p)
        self.assertEqual(calls["owner"], (st.st_uid, st.st_gid))
        self.assertEqual((calls["mode"], calls["label"]), (0o640, SHADOW_T))
        self.assertIn("restaur", out)
        self.assertEqual(open(self.p).read(), "root:$6$good:0:0\n")
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)
        evidence = [k for k, m in self.manifest().items() if m.get("quarantined_from") == self.p]
        self.assertEqual(len(evidence), 1)
        self.assertEqual(open(evidence[0]).read(), "root:$6$evil:0:0\n")

    def test_a_path_that_is_not_safe_is_not_restored_and_the_hostile_file_stays(self):
        """Antes la versión hostil se quitaba primero: si luego no se podía escribir, el fichero desaparecía."""
        self.r.backup_critical({"shadow": [self.p]})
        with open(self.p, "w") as f:
            f.write("root:$6$evil:0:0\n")
        with mock.patch.object(safepath, "replace_file", lambda *a, **k: "unsafe"):
            self.r._restore_from_vault("shadow", only=self.p)
        self.assertEqual(open(self.p).read(), "root:$6$evil:0:0\n")
        self.assertEqual([e["kind"] for e in self.records], ["restore_refused"])

    def test_a_label_that_could_not_be_set_is_a_high_record_with_the_command(self):
        self.r.backup_critical({"shadow": [self.p]})
        with open(self.p, "w") as f:
            f.write("x\n")
        with mock.patch.object(safepath, "replace_file", lambda *a, **k: "label"):
            self.r._restore_from_vault("shadow", only=self.p)
        rec = [e for e in self.records if e["kind"] == "restore_label"]
        self.assertEqual(len(rec), 1)
        self.assertEqual(rec[0]["sev"], "high")
        self.assertIn("restorecon -v", rec[0]["result"])

    def test_a_backup_from_before_0_1_0_never_takes_the_owner_of_the_hostile_file(self):
        """Revisión de W9: el atacante cambia /etc/passwd y le hace chown a su usuario; sin dueño respaldado, la
        restauración no puede devolverlo con el dueño que él eligió."""
        m = {"mode": 0o644}
        self.assertIsNone(self.r._restore_owner("/etc/passwd", m))  # root
        with mock.patch.object(self.r.os, "lstat", side_effect=lambda p: os.stat_result(
                (0o40755, 0, 0, 0, 1000 if p == "/home/u" else 0, 1000 if p == "/home/u" else 0, 0, 0, 0, 0))):
            self.assertIsNone(self.r._restore_owner("/home/u/.bashrc", m))  # root: esas versiones seguían enlaces
            import grp
            with mock.patch.object(grp, "getgrnam", lambda name: type("G", (), {"gr_gid": 42})()):
                self.assertEqual(self.r._restore_owner("/etc/shadow", m), (0, 42))

    def test_the_backup_never_follows_a_link_someone_else_planted(self):
        """Revisión de seguridad de W9: ~/.ssh/authorized_keys → /etc/shadow metía el secreto en el vault."""
        secret = os.path.join(self.tmp, "secret")
        with open(secret, "w") as f:
            f.write("root:$6$hash\n")
        link = os.path.join(self.tmp, "authorized_keys")
        os.symlink(secret, link)
        with mock.patch.object(self.r.os, "geteuid", lambda: 4242):  # el enlace es de otro: no se sigue
            self.assertIsNone(self.r._read_for_vault(link))
            self.assertEqual(self.r.backup_critical({"keys": [link]}), 0)
        data, st, _label = self.r._read_for_vault(secret)
        self.assertEqual((data, st.st_uid), (b"root:$6$hash\n", os.getuid()))  # contenido y dueño, del mismo fd

    def test_without_a_saved_label_the_policy_default_is_used(self):
        with mock.patch.object(selinux, "enabled", lambda: True), \
                mock.patch.object(selinux, "default_label", lambda path, mode: SHADOW_T if path == "/etc/shadow" else None):
            self.assertEqual(self.r._restore_label("/etc/shadow", {"mode": 0o600}, 0o600), SHADOW_T)
            self.assertEqual(self.r._restore_label("/etc/shadow", {"selinux": "a:b:c_t:s0"}, 0o600), "a:b:c_t:s0")
        with mock.patch.object(selinux, "enabled", lambda: False):
            self.assertIsNone(self.r._restore_label("/etc/shadow", {"selinux": SHADOW_T}, 0o600))

    def test_a_quarantined_file_goes_back_with_its_owner_and_label(self):
        web = os.path.join(self.tmp, "x.php")
        with open(web, "w") as f:
            f.write("<?php")
        st = os.stat(web)   # su dueño real: en macOS un fichero nuevo hereda el grupo del directorio (/private/tmp: 0)
        owner = (st.st_uid, st.st_gid)
        with mock.patch.object(selinux, "label_of", lambda target, follow=False: "system_u:object_r:httpd_sys_rw_content_t:s0"):
            q = self.r.quarantine_file(web)
        meta = next(m for k, m in self.manifest().items() if m.get("quarantined_from") == web)
        self.assertEqual(meta["selinux"], "system_u:object_r:httpd_sys_rw_content_t:s0")
        self.assertEqual((meta["uid"], meta["gid"]), owner)
        got = {}
        real = safepath.write_file

        def write(dest, src, mode, exclusive=False, owner=None, label=None, caps=None):
            got.update(owner=owner, label=label)
            return real(dest, src, mode, exclusive=exclusive)
        with mock.patch.object(selinux, "enabled", lambda: True), mock.patch.object(safepath, "write_file", write):
            self.assertIn("restaurado", self.r.restore_quarantined(os.path.basename(q)))
        self.assertEqual(got, {"owner": owner, "label": "system_u:object_r:httpd_sys_rw_content_t:s0"})


@unittest.skipUnless(selinux.mode() == "enforcing" and os.geteuid() == 0, "SELinux enforcing y root (Rocky, Alma, Fedora)")
class RealSelinux(unittest.TestCase):
    """En un host con SELinux de verdad: la etiqueta se pone y la política da la de /etc/shadow."""

    def test_the_policy_default_for_etc_shadow(self):
        label = selinux.default_label("/etc/shadow", stat.S_IFREG | 0o000)
        self.assertTrue(label and ":shadow_t:" in label, label)

    def test_replace_file_sets_the_label_it_was_given(self):
        d = tempfile.mkdtemp(dir="/var/tmp")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "f")
        with open(p, "w") as f:
            f.write("x")
        self.assertEqual(safepath.replace_file(p, b"y", 0o600, label=SHADOW_T), "ok")
        self.assertEqual(selinux.label_of(p), SHADOW_T)


if __name__ == "__main__":
    unittest.main()
