"""0.1.2 · límites · L4-5: una concesión de sudo o doas que es un escape a shell (GTFOBins) cuenta como administración.

Antes solo contaban ALL y una shell: quien administraba con `sudo vim`, `sudo less` o `sudo find` no era «operador» y su
sesión no protegía su IP. Ahora se decide por lo que permite la concesión, con la lista de GTFOBins empaquetada y las
reglas de sudoers(5) para los argumentos (fijos, ninguno, comodines) y las etiquetas (NOEXEC, SETENV). La salida de
`sudo -l` es la de verdad (su formato); lo que se prueba es la decisión.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import admins, gtfobins_data  # noqa: E402

HEAD = "User x may run the following commands on h:\n"
# Los programas de las reglas, en una ruta que no existe: si existieran en la máquina que corre las pruebas, su dueño
# real contaría (un programa que su cuenta puede reescribir es root, y así debe ser) y la prueba dependería del host


def sudo_l(*cmds: str, defaults: str = "env_reset, mail_badpass") -> str:
    return (f"Matching Defaults entries for x on h:\n    {defaults}\n\n" + HEAD
            + "".join(f"    {c}\n" for c in cmds))


class GrantIsRoot(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def root(self, *cmds, **kw):
        return admins._sudo_root(sudo_l(*cmds, **kw))

    def test_the_classic_escapes_are_root(self):
        for c in ("(root) NOPASSWD: /nonexistent-arx/bin/vim", "(ALL) /nonexistent-arx/bin/less", "(root) /nonexistent-arx/bin/find",
                  "(root) /nonexistent-arx/bin/awk", "(ALL : ALL) NOPASSWD: /nonexistent-arx/bin/python3.11", "(root) /nonexistent-arx/bin/tee",
                  "(root) /nonexistent-arx/bin/apt-get", "(root) /nonexistent-arx/bin/docker", "(root) /nonexistent-arx/bin/rsync",
                  "(root) /nonexistent-arx/bin/vim.basic", "(root) /nonexistent-arx/bin/perl5.36"):
            self.assertTrue(self.root(c), c)

    def test_an_editor_or_a_pager_with_fixed_arguments_is_still_root(self):
        """El escape se teclea dentro (`:!sh`, `!sh`): fijar el fichero no lo cierra."""
        for c in ("(root) /nonexistent-arx/bin/vim /etc/hosts", "(root) NOPASSWD: /nonexistent-arx/bin/less /var/log/syslog",
                  "(root) /nonexistent-arx/bin/man ls", "(root) /nonexistent-arx/bin/nano /etc/motd", "(root) /nonexistent-arx/bin/more /var/log/x",
                  "(root) /nonexistent-arx/bin/crontab -e", "(root) /nonexistent-arx/bin/mysql", "(root) /nonexistent-arx/bin/psql -U app app",
                  "(root) /nonexistent-arx/bin/less \"\""):   # sin argumentos lee de una tubería y las órdenes de la terminal
            self.assertTrue(self.root(c), c)

    def test_fixed_arguments_that_are_not_interactive_are_not_root(self):
        for c in ("(root) /nonexistent-arx/bin/systemctl restart nginx", "(root) /nonexistent-arx/bin/find /var/log -name old.log -delete",
                  "(root) /nonexistent-arx/bin/tee /etc/motd", "(root) /nonexistent-arx/bin/rsync -a /srv/ /backup/",
                  "(root) /nonexistent-arx/bin/apt-get update", "(root) /nonexistent-arx/bin/crontab -l", "(root) /nonexistent-arx/bin/mysql -e status",
                  "(root) /nonexistent-arx/bin/psql -c select\\ 1", "(root) /nonexistent-arx/bin/man -k nginx",
                  "(root) /nonexistent-arx/bin/journalctl --no-pager -u nginx", "(root) /nonexistent-arx/bin/systemctl --no-pager status x",
                  "(root) /nonexistent-arx/bin/make -C /opt/app install", "(root) /nonexistent-arx/bin/visudo -c"):
            self.assertFalse(self.root(c), c)

    def test_wildcards_in_the_arguments_let_anything_through(self):
        """sudoers(5): un comodín casa con cualquier carácter, también con espacios: `-exec sh \\;` cabe."""
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/find /var/log -name *.gz -delete"))

    def test_systemd_tools_page_on_the_verbs_that_list(self):
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/systemctl status nginx"))
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/systemctl"))
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/systemctl edit nginx"), "abre un editor")
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/journalctl -u nginx"))
        self.assertFalse(self.root("(root) /nonexistent-arx/bin/journalctl -f -u nginx"), "seguir no pagina")
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/apt-get changelog nginx"))
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/dmesg -H"))
        self.assertFalse(self.root("(root) /nonexistent-arx/bin/dmesg -T"))
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/dmesg"), "sin argumentos en la regla: también `dmesg -H`")

    def test_tools_that_read_the_working_directory_are_root(self):
        """sudo conserva el directorio de la cuenta: sus ganchos de git, su Makefile, su package.json."""
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/git pull"))
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/make install"))
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/npm install"))
        self.assertFalse(self.root("(root) /nonexistent-arx/bin/npm --prefix /opt/app install"))

    def test_noexec_closes_what_needs_another_program_but_not_writing_files(self):
        self.assertFalse(self.root("(root) NOEXEC: /nonexistent-arx/bin/less /var/log/syslog"))
        self.assertFalse(self.root("(root) NOEXEC: /nonexistent-arx/bin/systemctl status nginx"), "el paginador es otro programa")
        self.assertTrue(self.root("(root) NOEXEC: /nonexistent-arx/bin/vim /etc/hosts"), "`:w /etc/sudoers.d/x` no ejecuta nada")
        self.assertTrue(self.root("(root) NOEXEC: /nonexistent-arx/bin/tee"), "tee escribe lo que quiera donde quiera")
        self.assertFalse(self.root("(root) /nonexistent-arx/bin/less /var/log/syslog", defaults="env_reset, noexec"))
        self.assertTrue(self.root("(root) NOEXEC: /nonexistent-arx/bin/less /var/log/x, EXEC: /nonexistent-arx/bin/more /var/log/y"),
                        "EXEC: devuelve la ejecución a los que siguen")
        self.assertFalse(self.root("(root) /nonexistent-arx/bin/less /var/log/syslog",
                                   defaults="env_reset\n\nRunas and Command-specific defaults for x:\n"
                                            "    Defaults!/nonexistent-arx/bin/less noexec"))

    def test_setenv_opens_the_environment_ways(self):
        self.assertIn("perl", gtfobins_data.SUDO_ENV)
        self.assertFalse(self.root("(root) /nonexistent-arx/bin/perl /etc/hosts"), "un script de root, sin entorno")
        self.assertTrue(self.root("(root) SETENV: /nonexistent-arx/bin/perl /etc/hosts"), "PERL5OPT y compañía")
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/perl /etc/hosts", defaults="!env_reset"))

    def test_a_program_or_script_the_account_can_rewrite_is_root(self):
        mine = os.path.join(self.d, "deploy.sh")
        with open(mine, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(mine, 0o755)
        if os.geteuid() == 0:   # como root: el script es de la cuenta
            os.chown(mine, 65534, 65534)
        self.assertTrue(self.root(f"(root) NOPASSWD: {mine}"), "lo reescribe y es root")
        self.assertTrue(self.root(f"(root) /nonexistent-arx/bin/python3 {mine}"), "su script")
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/python3 tool.py"), "un script del directorio actual")
        self.assertTrue(self.root("(root) /nonexistent-arx/bin/python3 -m http.server"), "-m busca en el directorio actual")
        self.assertFalse(self.root("(root) /nonexistent-arx/bin/python3 /etc/hosts"), "un script de root en un sitio de root")

    def test_negations_and_other_accounts_do_not_count(self):
        self.assertFalse(self.root("(postgres) /nonexistent-arx/bin/vim"))
        self.assertFalse(self.root("(root) !/nonexistent-arx/bin/vim"))
        self.assertTrue(self.root("(root) ALL, !/nonexistent-arx/bin/su"))

    def test_doas_args_fix_the_arguments(self):
        doas = os.path.join(self.d, "doas.conf")
        with open(doas, "w") as f:
            f.write("permit bob cmd /nonexistent-arx/bin/vim args /etc/hosts\n"
                    "permit carl cmd /nonexistent-arx/bin/systemctl args restart nginx\n"
                    "permit dani cmd /nonexistent-arx/bin/less\n"
                    "permit keepenv eva cmd /nonexistent-arx/bin/perl args /etc/hosts\n"
                    "permit fran cmd /nonexistent-arx/bin/perl args /etc/hosts\n"
                    "permit gil cmd /nonexistent-arx/bin/less args\n")
        rules = {ident: root for _act, ident, root in admins._doas_rules([doas])}
        # gil: `args` sin nada es «sin argumentos»; less lee entonces de una tubería y `!sh` sigue ahí
        self.assertEqual(rules, {"bob": True, "carl": False, "dani": True, "eva": True, "fran": False, "gil": True})

    def test_the_bundled_list_is_there_and_has_the_usual_suspects(self):
        for n in ("vim", "less", "find", "awk", "python", "tar", "zip", "git", "docker", "systemctl", "journalctl"):
            self.assertIn(n, gtfobins_data.SUDO_ROOT, n)
        for n in ("cat", "grep", "head", "wc"):
            self.assertNotIn(n, gtfobins_data.SUDO_ROOT, n)
        self.assertGreater(len(gtfobins_data.SUDO_ROOT), 300)


if __name__ == "__main__":
    unittest.main()
