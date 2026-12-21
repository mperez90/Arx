"""0.1.2 · límites · L4-5 (y revisión L4: licencia, M4, M5): una concesión de sudo o doas que equivale a root cuenta como
administración, decidido por lo que el HOST dice del programa (sus importaciones ELF y su página de manual), sin
ninguna lista de terceros.

El host de estas pruebas es de verdad en lo que importa: programas ELF construidos aquí con las importaciones que
tendrían (execvp, dlopen…) y páginas de manual con las frases que documentan un escape, un paginador o un editor. Se
prueba la decisión con la salida real de `sudo -l` y de doas.conf.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import admins, execcaps  # noqa: E402
from _system_fake import plain_tmpdir  # noqa: E402

HEAD = "User x may run the following commands on h:\n"


def elf(path: str, imports=()) -> str:
    """Un ELF64 mínimo cuya tabla .dynsym importa `imports` (lo que lee execcaps; nunca se ejecuta)."""
    dynstr = b"\0" + b"".join(n.encode() + b"\0" for n in imports)
    syms, off = [bytes(24)], 1
    for n in imports:
        syms.append(struct.pack("<IBBHQQ", off, 0x12, 0, 0, 0, 0))
        off += len(n) + 1
    dynsym = b"".join(syms)
    shstr = b"\0.dynstr\0.dynsym\0.shstrtab\0"
    o1, o2 = 64, 64 + len(dynstr)
    o3 = o2 + len(dynsym)
    osh = o3 + len(shstr)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, osh, 0, 64, 0, 0,
                                                                     64, 4, 3)

    def sh(name, typ, o, size, link, ent):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, o, size, link, 0, 1, ent)
    with open(path, "wb") as f:
        f.write(hdr + dynstr + dynsym + shstr + sh(0, 0, 0, 0, 0, 0) + sh(1, 3, o1, len(dynstr), 0, 0)
                + sh(9, 11, o2, len(dynsym), 1, 24) + sh(17, 3, o3, len(shstr), 0, 0))
    os.chmod(path, 0o755)
    return path


MAN = {   # frases como las de las páginas de manual de verdad
    "fakeless": ".SH COMMANDS\n.TP\n!command\nInvokes a shell to run command.\n",
    "fakevim": ".SH DESCRIPTION\nVim is a text editor that is upwards compatible to Vi.\n",
    "fakefind": ".TP\n.BI \"-exec \" command\nExecute command; true if 0 status is returned.\n",
    "faketee": ".SH DESCRIPTION\nCopy standard input to each FILE, and also to standard output.\n",
    "fakectl": ".SH ENVIRONMENT\n$SYSTEMD_PAGER\nPager to use when --no-pager is not given.\n"
               "$SYSTEMD_PAGERSECURE\nTakes a boolean argument.\n",
    "fakeid": ".SH DESCRIPTION\nPrint user and group information.\n",
    "fakekeygen": ".SH DESCRIPTION\nGenerates keys.\n.TP\n.B -D pkcs11\nDownload the public keys provided by the "
                  "PKCS#11 shared library pkcs11.\n",
    "fakemake": ".SH DESCRIPTION\nmake will look for the makefiles GNUmakefile, makefile and Makefile, in that order.\n",
}
IMPORTS = {"fakeless": ("execv",), "fakevim": ("execvp",), "fakefind": ("execvp",), "faketee": (),
           "fakectl": ("execvp",), "fakeid": (), "fakekeygen": ("dlopen",), "fakemake": ("execvp",)}


class GrantIsRoot(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        old = os.umask(0o022)   # con umask 002 (lo habitual en una cuenta normal) el grupo podría reescribirlos
        self.addCleanup(os.umask, old)
        # el «sistema» de mentira, donde nadie más que root (o quien corre la prueba) escriba por encima: con un TMPDIR
        # bajo el home y escribible por el grupo (~/tmp con umask 0002), admins tomaba por reescribible cada binario de
        # debajo y cada concesión por root, con razón (13 de 19 en una VM Debian 13)
        self.d = plain_tmpdir(self, trusted_chain=True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        self.bin = os.path.join(self.d, "bin")
        man1 = os.path.join(self.d, "man", "man1")
        os.makedirs(self.bin)
        os.makedirs(man1)
        for name, text in MAN.items():
            elf(os.path.join(self.bin, name), IMPORTS[name])
            with open(os.path.join(man1, f"{name}.1"), "w") as f:
                f.write(text)
        for obj, attr, value in ((execcaps, "MAN_DIRS", (os.path.join(self.d, "man"),)),
                                 (admins, "TRUSTED_OWNERS", frozenset({0, os.getuid()})),   # el «root» de este host
                                 (execcaps, "systemd_version", lambda: 252)):
            p = mock.patch.object(obj, attr, value)
            p.start()
            self.addCleanup(p.stop)
        execcaps._cache.clear()

    def b(self, name: str) -> str:
        return os.path.join(self.bin, name)

    def root(self, *cmds, defaults="env_reset, mail_badpass"):
        out = f"Matching Defaults entries for x on h:\n    {defaults}\n\n" + HEAD + "".join(f"    {c}\n" for c in cmds)
        return admins._sudo_root(out)

    def test_the_host_says_what_a_program_can_do(self):
        self.assertIn("interactive", execcaps.caps(self.b("fakeless")))   # «!command»: lo documenta su página
        self.assertIn("editor", execcaps.caps(self.b("fakevim")))
        self.assertIn("write", execcaps.caps(self.b("faketee")))
        self.assertIn("load", execcaps.caps(self.b("fakekeygen")))
        self.assertIn("pagersecure", execcaps.caps(self.b("fakectl")))
        self.assertEqual(execcaps.caps(self.b("fakeid")), set())

    def test_free_arguments_with_a_way_out_are_root(self):
        for n in ("fakeless", "fakevim", "fakefind", "faketee", "fakekeygen"):
            self.assertTrue(self.root(f"(root) NOPASSWD: {self.b(n)}"), n)
        self.assertFalse(self.root(f"(root) {self.b('fakeid')}"), "sin ninguna salida")

    def test_fixed_arguments_only_what_escapes_without_choosing_them(self):
        self.assertTrue(self.root(f"(root) {self.b('fakeless')} /var/log/syslog"), "!orden dentro")
        self.assertTrue(self.root(f"(root) {self.b('fakevim')} /etc/hosts"), ":w y :! dentro")
        self.assertFalse(self.root(f"(root) {self.b('fakefind')} /var/log -name old.log -delete"))
        self.assertFalse(self.root(f"(root) {self.b('faketee')} /etc/motd"))
        self.assertTrue(self.root(f"(root) {self.b('fakefind')} /var/log -name *.gz -delete"),
                        "un comodín casa con cualquier cosa, espacios incluidos")

    def test_systemd_pager_is_secure_under_sudo_since_247(self):
        """Revisión L4 (M4): bajo sudo, systemd ≥ 247 abre less con LESSSECURE=1: `systemctl status` ya no escapa."""
        self.assertFalse(self.root(f"(root) {self.b('fakectl')} status nginx"))
        self.assertFalse(self.root(f"(root) {self.b('fakectl')} restart nginx"))
        self.assertTrue(self.root(f"(root) SETENV: {self.b('fakectl')} status nginx"), "SYSTEMD_PAGERSECURE=0")
        self.assertTrue(self.root(f"(root) {self.b('fakectl')} status nginx",
                                  defaults="env_reset, env_keep+=SYSTEMD_PAGERSECURE"))
        with mock.patch.object(execcaps, "systemd_version", lambda: 219):
            self.assertTrue(self.root(f"(root) {self.b('fakectl')} status nginx"), "antes de 247, less escapa")
            self.assertFalse(self.root(f"(root) {self.b('fakectl')} restart nginx"), "restart no pagina")

    def test_what_reads_its_recipe_from_the_current_directory_is_root_even_with_fixed_arguments(self):
        """`sudo make install`: el Makefile lo elige quien ejecuta (sudo deja su directorio actual). Con el directorio
        o el fichero fijados en la regla (-C, -f), no."""
        self.assertIn("cwd", execcaps.caps(self.b("fakemake")))
        self.assertTrue(self.root(f"(root) {self.b('fakemake')} install"))
        self.assertFalse(self.root(f"(root) {self.b('fakemake')} -C /srv/app install"))

    def test_noexec_closes_exec_but_not_an_editor(self):
        self.assertFalse(self.root(f"(root) NOEXEC: {self.b('fakeless')} /var/log/syslog"))
        self.assertTrue(self.root(f"(root) NOEXEC: {self.b('fakevim')} /etc/hosts"))
        self.assertTrue(self.root(f"(root) NOEXEC: {self.b('fakeless')} /var/log/x, EXEC: {self.b('fakeless')} /y"))

    def test_dangerous_environment_makes_any_program_root(self):
        """Revisión L4 (M5): con LD_PRELOAD (o PYTHONPATH…) en env_keep, hasta `id` ejecuta lo que se le pase."""
        self.assertTrue(self.root(f"(root) {self.b('fakeid')}", defaults="env_reset, env_keep+=LD_PRELOAD"))
        self.assertTrue(self.root(f"(root) {self.b('fakeid')}", defaults='env_reset, env_keep+="LANG PYTHONPATH"'))

    def test_globs_in_the_program_path_count_what_they_can_match(self):
        self.assertTrue(self.root("(root) /usr/bin/*"))
        self.assertTrue(self.root("(root) /bin/*sh"))
        self.assertTrue(self.root(f"(root) {self.bin}/fakev*"), "casa con fakevim")
        self.assertFalse(self.root(f"(root) {self.bin}/fakei*"), "solo casa con fakeid")

    def test_sudoedit_is_root_only_on_files_that_give_root(self):
        self.assertFalse(self.root("(root) sudoedit /etc/motd"))
        self.assertTrue(self.root("(root) sudoedit /etc/sudoers.d/x"))
        self.assertTrue(self.root("(root) sudoedit"), "sin argumentos: cualquier fichero")

    def test_interpreters_with_fixed_code_are_not_root(self):
        py = elf(self.b("python3"), ("execv",))
        awk = elf(self.b("awk"), ("system",))
        self.assertFalse(self.root(f"(root) {py} -c print(1)"))
        self.assertFalse(self.root(f"(root) {awk} {{print}} /var/log/syslog"))
        self.assertFalse(self.root(f"(root) {py} /etc/hosts"), "un script de root en un sitio de root")
        self.assertTrue(self.root(f"(root) {py}"), "libre: una shell")
        self.assertTrue(self.root(f"(root) {py} tool.py"), "del directorio actual")
        self.assertTrue(self.root(f"(root) {py} -m http.server"))

    def test_what_someone_else_can_rewrite_is_root_through_any_ancestor(self):
        """Revisión L4 (M5): no solo el fichero y su directorio: cualquier directorio por encima."""
        open_dir = os.path.join(self.d, "open")
        deep = os.path.join(open_dir, "a", "b")
        os.makedirs(deep)
        prog = elf(os.path.join(deep, "tool"))
        self.assertFalse(self.root(f"(root) {prog} --run"))
        os.chmod(open_dir, 0o777)   # cualquiera puede renombrar «a» y poner otro árbol en su sitio
        self.addCleanup(os.chmod, open_dir, 0o755)
        self.assertTrue(self.root(f"(root) {prog} --run"))

    def test_runas_without_root_and_negations_do_not_count(self):
        self.assertFalse(self.root("(ALL, !root) /bin/bash"))
        self.assertFalse(self.root(f"(postgres) {self.b('fakevim')}"))
        self.assertFalse(self.root(f"(root) !{self.b('fakevim')}"))
        self.assertTrue(self.root("(root) ALL, !/usr/bin/su"))

    def test_doas_args_keepenv_and_setenv(self):
        doas = os.path.join(self.d, "doas.conf")
        with open(doas, "w") as f:
            f.write(f"permit bob cmd {self.b('fakevim')} args /etc/hosts\n"
                    f"permit carl cmd {self.b('fakectl')} args restart nginx\n"
                    f"permit dani cmd {self.b('fakeless')}\n"
                    f"permit setenv {{ LD_PRELOAD }} eva cmd {self.b('fakeid')}\n"
                    f"permit fran cmd {self.b('fakeid')}\n"
                    f"permit keepenv gil cmd {self.b('fakeid')}\n")
        rules = {ident: root for _act, ident, root in admins._doas_rules([doas])}
        self.assertEqual(rules, {"bob": True, "carl": False, "dani": True, "eva": True, "fran": False, "gil": True})

    def test_the_clean_room_data_is_used_when_the_host_says_nothing(self):
        """Sin páginas de manual y con binarios que no importan nada (una imagen mínima): manda execcaps_data, la lista
        de sala limpia (cada entrada con su cita de la documentación del propio programa)."""
        from arx.modules import execcaps_data
        bare = os.path.join(self.d, "bare")
        os.makedirs(bare)
        for name in ("find", "cat", "journalctl"):
            elf(os.path.join(bare, name))
        with mock.patch.object(execcaps, "MAN_DIRS", ()):
            execcaps._cache.clear()
            self.assertEqual(execcaps.caps(os.path.join(bare, "find")), set(execcaps_data.CAPS["find"]))
            caps, evidence = execcaps._curated("find")
            self.assertIn("find(1)", evidence)
            self.assertTrue(self.root(f"(root) {bare}/find"), "find con argumentos libres: -exec")
            self.assertFalse(self.root(f"(root) {bare}/find /var/log -name old.log -delete"))
            self.assertFalse(self.root(f"(root) {bare}/cat *"), "leer no es ejecutar")
            self.assertFalse(self.root(f"(root) {bare}/journalctl -u nginx"))
            self.assertTrue(self.root(f"(root) SETENV: {bare}/journalctl -u nginx"), "PAGER lo elige quien ejecuta")

    def test_a_full_screen_program_that_runs_others_is_interactive_without_a_man_page(self):
        tui = elf(os.path.join(self.bin, "faketui"), ("tgetent", "execv"))
        plain = elf(os.path.join(self.bin, "fakeplain"), ("tgetent",))
        with mock.patch.object(execcaps, "MAN_DIRS", ()):
            execcaps._cache.clear()
            self.assertIn("interactive", execcaps.caps(tui))
            self.assertNotIn("interactive", execcaps.caps(plain))
            self.assertTrue(self.root(f"(root) {tui} /var/log/syslog"))
            self.assertFalse(self.root(f"(root) {plain} /var/log/syslog"))

    def test_round2_n4_a_worker_that_does_not_answer_never_makes_a_grant_root(self):
        """Revisión ronda 2 (N4): no poder mirar a tiempo no es «concesión dudosa = root» (eso aflojaba 40 de 41);
        solo una ruta de riesgo cuenta. Y se vuelve a mirar pronto."""
        from arx.modules import fsworker
        with mock.patch.object(fsworker, "call", return_value=None):
            execcaps._cache.clear()
            self.assertFalse(self.root(f"(root) {self.b('fakeid')}"))
            self.assertFalse(self.root(f"(root) {self.bin}/fakei*"))
            self.assertFalse(self.root(f"(root) {self.b('fakectl')} restart nginx"))
            self.assertTrue(admins._doubt.v)

    def test_round2_n5_documented_options_decide_over_imports(self):
        """Revisión ronda 2 (N5): con página de manual, cuenta lo que documenta (ps importa execvp y no tiene salida);
        sin ella, lo que importa. Una opción cuyo valor es una orden (iptables --modprobe=command) es ejecutar."""
        man1 = os.path.join(self.d, "man", "man1")
        for name, imports, text in (("fakeps", ("execvp", "dlopen"), ".SH DESCRIPTION\nReport processes.\n"),
                                    ("fakeipt", (), ".TP\n\\fB\\-\\-modprobe=\\fP\\fIcommand\\fP\nWhen adding rules, "
                                                    "use command to load modules.\n"),
                                    ("fakejctl", ("execvp",), ".SH ENVIRONMENT\n$SYSTEMD_PAGER\nPager to use when "
                                                              "--no-pager is not given.\n$SYSTEMD_PAGERSECURE\n"),
                                    ("apt-get", ("execvp",), ".SH DESCRIPTION\nchangelog downloads a changelog and "
                                                             "shows it with the pager.\n")):
            elf(os.path.join(self.bin, name), imports)
            with open(os.path.join(man1, f"{name}.1"), "w") as f:
                f.write(text)
        nodoc = elf(os.path.join(self.bin, "fakenodoc"), ("execvp",))
        execcaps._cache.clear()
        self.assertFalse(self.root(f"(root) {self.b('fakeps')}"), "importa execvp, documenta nada")
        self.assertTrue(self.root(f"(root) {nodoc}"), "sin documentación, manda lo que importa")
        self.assertTrue(self.root(f"(root) {self.b('fakeipt')}"), "--modprobe=command")
        self.assertFalse(self.root(f"(root) {self.b('fakejctl')}"), "paginador seguro, también con argumentos libres")
        self.assertTrue(self.root(f"(root) SETENV: {self.b('fakejctl')}"))
        self.assertFalse(self.root(f"(root) {self.b('apt-get')} update"), "apt-get solo pagina en changelog")
        self.assertTrue(self.root(f"(root) {self.b('apt-get')} changelog nginx"))

    def test_round3_dpkg_conffile_prompt_is_a_shell(self):
        elf(os.path.join(self.bin, "apt-get"))
        execcaps._cache.clear()
        self.assertTrue(self.root(f"(root) {self.b('apt-get')} upgrade -y"), "dpkg: «Z: start a shell»")
        self.assertFalse(self.root(f"(root) {self.b('apt-get')} -o Dpkg::Options::=--force-confold upgrade -y"))
        self.assertFalse(self.root(f"(root) {self.b('apt-get')} update"))

    def test_no_third_party_list_ships_with_arx(self):
        """Revisión L4 (licencia): ninguna lista derivada de GTFOBins; solo, si existe, la curada en sala limpia."""
        import importlib.util
        self.assertIsNone(importlib.util.find_spec("arx.modules.gtfobins_data"))
        import re
        src = open(admins.__file__, encoding="utf-8").read()
        for name in ("CLIENTS", "EDITORS", "PAGERS", "NONINTERACTIVE", "CWD_TOOLS", "gtfobins"):
            self.assertIsNone(re.search(rf"\b{name}\b", src), name)


if __name__ == "__main__":
    unittest.main()
