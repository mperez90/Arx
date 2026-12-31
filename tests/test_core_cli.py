"""Arx · núcleo: la CLI: estado, colores, consola, manual e idioma.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import io  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, setUpModule, tearDownModule  # noqa: E402,F401


class StatusJsonTests(unittest.TestCase):
    def test_status_as_json(self):
        import json
        _isolate(self)
        from arx import cli
        with mock.patch("sys.stdout") as out:
            self.assertEqual(cli.main(["status", "--json"]), 0)
        data = json.loads("".join(c.args[0] for c in out.write.call_args_list))
        for key in ("version", "license", "baseline", "pending", "locked_accounts", "breaker_tripped"):
            self.assertIn(key, data)


class LanguageTests(unittest.TestCase):
    """El inglés es la salida por defecto. El resto de esta suite corre en español y fija el catálogo;
    aquí se prueba lo que no se ve desde un solo idioma."""

    SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")

    def setUp(self):
        from arx import i18n
        self.i18n = i18n
        self.addCleanup(i18n.set_lang, "es")

    def _modules(self):
        import ast
        import glob
        for path in glob.glob(os.path.join(self.SRC, "**", "*.py"), recursive=True):
            with open(path, encoding="utf-8") as f:
                yield os.path.basename(path), ast.parse(f.read())

    def _calls(self):
        import ast
        for name, tree in self._modules():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("tr", "N_"):
                    yield name, node   # N_: lo que se traduce al usarlo (05-B R6) también va al catálogo

    @staticmethod
    def _fields(text):
        import string
        return {f[1] for f in string.Formatter().parse(text) if f[1] is not None}

    def test_every_text_has_a_translation_with_the_same_placeholders(self):
        import ast

        from arx.locale_es import ES
        for name, call in self._calls():
            first = call.args[0]
            if not isinstance(first, ast.Constant):
                continue
            self.assertIn(first.value, ES, f"{name}:{call.lineno} sin traducir")
            if call.keywords:
                self.assertEqual(self._fields(first.value), self._fields(ES[first.value]), first.value)
                self.assertEqual(self._fields(first.value), {k.arg for k in call.keywords}, first.value)

    def test_a_template_with_values_is_always_a_literal(self):
        """Formatear una plantilla que venga del host dejaría leer atributos con `{x.__class__}`."""
        import ast
        for name, call in self._calls():
            if call.keywords:
                self.assertIsInstance(call.args[0], ast.Constant, f"{name}:{call.lineno}")

    def test_host_data_is_never_formatted(self):
        evil = "{v.__class__.__init__.__globals__}"
        self.i18n.set_lang("en")
        self.assertEqual(self.i18n.tr(evil), evil)
        self.assertEqual(self.i18n.tr("new in {key}: {item}", key="listen_ports", item=evil),
                         f"new in listen_ports: {evil}")

    def test_nothing_shadows_the_translator(self):
        """Una variable local llamada `tr` rompería cada mensaje de esa función en ejecución."""
        import ast
        for name, tree in self._modules():
            for node in ast.walk(tree):
                self.assertFalse(isinstance(node, ast.Name) and node.id == "tr"
                                 and not isinstance(node.ctx, ast.Load), name)
                self.assertFalse(isinstance(node, ast.arg) and node.arg == "tr", name)

    def test_a_translated_finding_has_a_fingerprint_of_its_own(self):
        """La huella salía del texto: cambiar de idioma convertiría lo conocido en hallazgos nuevos."""
        import ast
        for name, tree in self._modules():
            # lo que se pasa a record() es un evento del registro: no se reconoce después por su huella
            events = {id(a) for c in ast.walk(tree) if isinstance(c, ast.Call)
                      and getattr(c.func, "attr", getattr(c.func, "id", "")) == "record" for a in c.args}
            for node in ast.walk(tree):
                if not isinstance(node, ast.Dict) or id(node) in events:
                    continue
                keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
                if {"sev", "kind", "detail"} <= set(keys) and any(
                        isinstance(x, ast.Call) and getattr(x.func, "id", "") == "tr"
                        for x in ast.walk(keys["detail"])):
                    self.assertIn("fp_key", keys, f"{name}:{node.lineno}")

    def test_fingerprints_do_not_change_with_the_language_or_the_upgrade(self):
        import hashlib

        from arx.modules import response, sensors
        before = {}
        for lang in ("en", "es"):
            self.i18n.set_lang(lang)
            before[lang] = response.fingerprint(sensors.login_finding("bob@203.0.113.9"))
        self.assertEqual(before["en"], before["es"])
        # la misma huella que en v0.0.3: lo ya conocido sigue siéndolo tras actualizar
        old = hashlib.sha1("login_users|nuevo en login_users: bob@203.0.113.9".encode()).hexdigest()[:10]
        self.assertEqual(before["en"], old)

    def test_success_and_failure_markers_hold_in_both_languages(self):
        """Hay código que decide por el comienzo del mensaje: si se rompe, un fallo se da por bueno."""
        from arx.modules import response
        t = self.i18n.tr
        for lang in ("en", "es"):
            self.i18n.set_lang(lang)
            self.assertTrue(response.revert_failed(t("could not restore account '{user}' ({v})", user="b", v="x")))
            self.assertTrue(response.revert_failed(t("could not restore account '{user}': usermod did not respond", user="b")))
            self.assertFalse(response.revert_failed(t("{argv} (previous account state restored)", argv="usermod")))
            self.assertTrue(t("restored to {dest}", dest="/x").startswith(t("restored")))
            self.assertTrue(t("undone: {title}", title="x").startswith(t("undone")))
            self.assertTrue(t("done: {title}. Open sessions stay up. Test it from ANOTHER terminal before closing "
                              "this one. Undo with:  arx proposals revert {pid}", title="x", pid="y").startswith(t("done")))

    def _cli(self, *args, **env):
        import subprocess
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        clean = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.path.abspath(os.path.join(self.SRC, "..")),
                 "ARX_CONFIG_DIR": os.path.join(d, "c"), "ARX_STATE_DIR": os.path.join(d, "s"), **env}
        return subprocess.run([sys.executable, "-m", "arx.cli", *args], env=clean, capture_output=True, text=True)

    def test_english_by_default_with_no_locale_at_all(self):
        out = self._cli("--help").stdout
        self.assertIn("active and reactive defense", out)
        self.assertNotRegex(out, r"[áéíóúñ]")
        self.assertIn("configured", self._cli("status").stdout)

    def test_the_language_can_be_chosen(self):
        self.assertIn("defensa activa", self._cli("--help", ARX_LANG="es").stdout)
        self.assertIn("defensa activa", self._cli("--help", LANG="es_ES.UTF-8").stdout)
        self.assertIn("active and reactive", self._cli("--help", LANG="es_ES.UTF-8", ARX_LANG="en").stdout)
        self.assertIn("active and reactive", self._cli("--help", ARX_LANG="klingon").stdout)

    def test_the_service_keeps_the_language_chosen_in_setup(self):
        """systemd no hereda el locale del operador: el idioma tiene que quedar escrito."""
        _isolate(self)
        from arx import config
        from arx.modules import setup
        answers = {"Language / Idioma (en/es)": "es"}
        with mock.patch.object(setup, "_ask", lambda p, d=None, key=None: answers.get(p.strip(), d or "")), \
                mock.patch.object(setup, "_ask_secret", lambda p, key=None: "palabra"), mock.patch.object(setup, "_superadmin_step", lambda cfg: None):
            self.assertEqual(setup.run(), 0)
        self.assertEqual(config.load_config()["lang"], "es")
        self.i18n.set_lang(None)
        os.environ.pop("ARX_LANG")
        self.addCleanup(os.environ.__setitem__, "ARX_LANG", "es")
        self.assertEqual(self.i18n.lang(), "es")

    def test_setup_without_a_terminal_gives_up_instead_of_looping(self):
        """Con la entrada cerrada, la palabra llegaba vacía para siempre: `arx setup` no terminaba."""
        _isolate(self)
        from arx import config
        from arx.modules import setup
        with mock.patch.object(setup, "_ask", lambda p, d=None, key=None: d or ""), \
                mock.patch.object(setup, "_ask_secret", lambda p, key=None: ""), \
                mock.patch("sys.stdout", new=io.StringIO()):
            with self.assertRaises(SystemExit):
                setup.run()
        self.assertEqual(config.load_config(), {})

    def test_yes_is_accepted_in_both_languages(self):
        for answer in ("y", "s"):
            _isolate(self)
            from arx import config
            from arx.modules import setup

            def ask(p, d=None, key=None, a=answer):
                if "chat_id" in p:
                    return "4242"
                if "(y/n)" in p and "Control" in p or "(s/n)" in p and "Gobernar" in p:
                    return a
                return "tok:en" if "token" in p.lower() or "Token" in p else (d or "")
            with mock.patch.object(setup, "_ask", ask), mock.patch.object(setup, "_ask_secret", lambda p, key=None: "palabra"), mock.patch.object(setup, "_superadmin_step", lambda cfg: None), \
                    mock.patch.object(setup.telegram, "bot_name", lambda *a, **k: None):
                setup.run()
            self.assertTrue(config.load_config()["notify"]["telegram_interactive"], answer)


class SetupAuthenticatorKeyTests(unittest.TestCase):
    def _run(self, keep: str):
        from arx.modules import setup

        def ask(p, d=None, key=None):
            if "chat_id" in p:
                return "4242"
            if "Control Arx" in p:
                return "y"
            if "Keep the key" in p:
                return keep
            return d or ""
        out = io.StringIO()
        with mock.patch.object(setup, "_ask", ask), mock.patch.object(setup, "_ask_secret", lambda p, key=None: "palabra"), mock.patch.object(setup, "_superadmin_step", lambda cfg: None), \
                mock.patch.object(setup.telegram, "bot_name", lambda *a, **k: None), mock.patch("sys.stdout", new=out):
            setup.run()
        return out.getvalue()

    def test_a_lost_authenticator_gets_a_new_key_only_when_asked(self):
        """Si perdiste el móvil: `arx setup` daba la clave una sola vez y no había forma de pedir otra."""
        _isolate(self)
        from arx import config, i18n
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        config.save_secrets({"telegram_bot_token": "1:x"})
        self._run("y")
        first = config.load_secrets()["telegram_totp"]
        out = self._run("y")                       # Enter / «y»: la misma clave, y no se vuelve a enseñar
        self.assertEqual(config.load_secrets()["telegram_totp"], first)
        self.assertNotIn(first, out)
        out = self._run("n")                       # «n»: una nueva, que se enseña; la anterior deja de valer
        second = config.load_secrets()["telegram_totp"]
        self.assertNotEqual(second, first)
        self.assertIn(second, out)


class VaccineChannelLanguageTests(unittest.TestCase):
    def test_a_closed_channel_is_not_an_error_in_either_language(self):
        """Se decidía buscando «falta la clave» en el mensaje: en inglés salía error."""
        _isolate(self)
        from arx import i18n
        from arx.modules import vaccines
        self.addCleanup(i18n.set_lang, "es")
        for lang in ("en", "es"):
            i18n.set_lang(lang)
            with mock.patch.object(vaccines, "ASL_PUBKEY", ""), mock.patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(vaccines.run("update"), 0, lang)
            down = mock.Mock(side_effect=OSError("sin red"))
            with mock.patch.object(vaccines, "ASL_PUBKEY", "ab" * 32), mock.patch.object(vaccines, "_fetch", down), \
                    mock.patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(vaccines.run("update"), 0, lang)


class TelegramLanguageTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import config
        from arx.modules import telegram
        self.t = telegram
        self.config = config
        self.cfg = {"notify": {"telegram_chat_id": "1", "telegram_interactive": True}}

    def test_both_sets_of_commands_do_the_same(self):
        for english, spanish in (("/status", "/estado"), ("/findings", "/hallazgos"),
                                 ("/pending", "/pendientes"), ("/help", "/ayuda")):
            self.assertEqual(self.t.handle_text(english, self.cfg), self.t.handle_text(spanish, self.cfg))

    def test_usage_shows_the_command_as_you_typed_it(self):
        self.assertIn("/unlock", self.t.handle_text("/unlock", self.cfg))
        self.assertIn("/desbloquear", self.t.handle_text("/desbloquear", self.cfg))

    def test_a_mode_saved_by_an_older_version_still_holds(self):
        self.t.set_mode("proteger")
        self.assertTrue(self.t.effective_enforce(False))
        self.t.set_mode("observar")
        self.assertFalse(self.t.effective_enforce(True))
        self.t.set_mode("protect")
        self.assertTrue(self.t.effective_enforce(False))
        self.t.set_mode("observe")
        self.assertFalse(self.t.effective_enforce(True))


class OnlyItsCommandTests(unittest.TestCase):
    """Una orden carga solo el módulo que añade su comando; la ayuda y los errores siguen nombrando todos."""

    def setUp(self):
        from arx import cli, term
        self.cli = cli
        self.full = term.grammar(cli.build_parser())
        p = mock.patch.object(term, "enabled", lambda stream=None: False)
        p.start()
        self.addCleanup(p.stop)

    def test_the_table_says_what_each_module_adds(self):
        import argparse
        import importlib
        for module, names in self.cli.COMMANDS_OF.items():
            sub = argparse.ArgumentParser().add_subparsers()
            importlib.import_module(module).register(sub)
            self.assertEqual(tuple(sub.choices), names, module)

    def test_each_command_alone_is_the_same_as_with_the_others(self):
        from arx import term
        theirs = {n for names in self.cli.COMMANDS_OF.values() for n in names}
        for cmd, spec in self.full.items():
            alone = term.grammar(self.cli.build_parser(cmd))
            self.assertEqual(alone[cmd], spec, cmd)
            self.assertEqual({n for n in alone if n in theirs} - {cmd}, {"witness", "log"} - {cmd}
                             if cmd in ("witness", "log") else set(), cmd)

    def test_the_whole_one_answers_help_errors_and_what_does_not_exist(self):
        for argv, code in ((["--help"], 0), (["nope"], 2), (["status", "--nope"], 2), ([], 2)):
            with mock.patch("sys.stdout", io.StringIO()) as out, mock.patch("sys.stderr", io.StringIO()) as err, \
                    self.assertRaises(SystemExit) as end:
                self.cli._parse(argv)
            self.assertEqual(end.exception.code, code, argv)
            for name in ("gate", "console", "undo"):
                self.assertIn(name, out.getvalue() + err.getvalue(), argv)
        self.assertEqual(self.cli._parse(["gate", "status"])[1].cmd, "gate")


class OrdinaryAccountTests(unittest.TestCase):
    """Sin root y con las carpetas del sistema cerradas: se dice con qué orden sí, y no se contesta con un estado que no se
    ha leído."""

    def _run(self, argv, closed="/etc/arx"):
        from arx import cli, config
        _isolate(self)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(config, "closed_to_us", return_value=closed), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            return cli.main(argv), out.getvalue(), err.getvalue()

    def test_it_names_the_same_command_with_sudo(self):
        for argv in (["blocks"], ["status", "--json"], ["protect", "status"], ["account", "list"], ["doctor"],
                     ["authorize", "a b"]):
            with self.subTest(argv):
                rc, out, err = self._run(argv)
                import shlex
                self.assertEqual((rc, out, err), (1, "", f"Esto necesita root:  sudo arx {shlex.join(argv)}\n"))

    def test_what_does_not_read_the_state_still_runs(self):
        from arx import cli
        for argv, name in ((["sigma", "test", "r.yml", "e.json"], "cmd_sigma"), (["witness", "serve"], "cmd_witness"),
                           (["shell"], "cmd_shell"), (["service", "status"], "cmd_service")):
            with self.subTest(argv), mock.patch.object(cli, name, return_value=0) as cmd:
                self.assertEqual(self._run(argv), (0, "", ""))
                cmd.assert_called_once()
        for argv in (["sigma", "list"], ["service", "uninstall"]):
            self.assertEqual(self._run(argv)[0], 1)
        for cmd, actions in cli.ANY_ACCOUNT.items():     # lo que nombra existe
            for a in actions or ():
                with self.subTest(cmd=cmd, action=a), mock.patch("sys.stdout"), self.assertRaises(SystemExit) as r:
                    cli.build_parser().parse_args([cmd, a, "--help"])
                self.assertEqual(r.exception.code, 0)

    def test_one_of_those_that_did_need_it(self):
        from arx import cli
        with mock.patch.object(cli, "cmd_shell", side_effect=PermissionError(13, "x", "/var/lib/arx/a")):
            self.assertEqual(self._run(["shell"])[0], 1)
            with self.assertRaises(PermissionError):      # con las carpetas a la vista es otra cosa: no se tapa
                self._run(["shell"], closed=None)

    def test_which_folders_count(self):
        from arx import config
        with mock.patch.dict(os.environ), mock.patch.object(config.os.path, "isdir", return_value=True), \
                mock.patch.object(config.os, "access", return_value=False), \
                mock.patch.object(config.os, "geteuid", return_value=1000):
            os.environ.pop("ARX_CONFIG_DIR", None)
            os.environ["ARX_STATE_DIR"] = "/x"
            self.assertEqual(config.closed_to_us(), "/etc/arx")
            os.environ["ARX_CONFIG_DIR"] = "/y"
            self.assertIsNone(config.closed_to_us())
            del os.environ["ARX_STATE_DIR"]
            self.assertEqual(config.closed_to_us(), "/var/lib/arx")
            with mock.patch.object(config.os, "geteuid", return_value=0):
                self.assertIsNone(config.closed_to_us())


class TerminalColorTests(unittest.TestCase):
    """Usuarios en azul, comandos en amarillo, rutas en verde: solo hacia una terminal, nunca en los datos."""

    class _Tty(io.StringIO):
        def isatty(self):
            return True

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        from arx import cli, term
        self.term = term
        self.gram = term.grammar(cli.build_parser())
        for k in ("ARX_COLOR", "NO_COLOR"):
            self.addCleanup(os.environ.__setitem__, k, os.environ[k]) if k in os.environ else \
                self.addCleanup(os.environ.pop, k, None)
            os.environ.pop(k, None)

    def y(self, text):
        return f"\x1b[33m{text}\x1b[0m"

    def test_only_a_terminal_gets_colors_and_the_user_can_force_either_way(self):
        tty = self._Tty()
        self.assertFalse(self.term.enabled(io.StringIO()))
        with mock.patch.dict(os.environ, {"TERM": "xterm"}):
            self.assertTrue(self.term.enabled(tty))
        with mock.patch.dict(os.environ, {"TERM": "dumb"}):
            self.assertFalse(self.term.enabled(tty))
        with mock.patch.dict(os.environ, {"ARX_COLOR": "always"}):
            self.assertTrue(self.term.enabled(io.StringIO()))
        with mock.patch.dict(os.environ, {"ARX_COLOR": "never", "TERM": "xterm"}):
            self.assertFalse(self.term.enabled(tty))
        with mock.patch.dict(os.environ, {"ARX_COLOR": "always", "NO_COLOR": "1"}):
            self.assertFalse(self.term.enabled(tty))

    def test_a_command_is_painted_by_the_real_grammar_not_to_the_end_of_the_sentence(self):
        h = lambda t: self.term.highlight(t, self.gram)  # noqa: E731
        self.assertEqual(h("Accept one with:  arx accept <id>"), "Accept one with:  " + self.y("arx accept <id>"))
        self.assertEqual(h("(arx learn several times and then arx learn --seal)"),
                         f"({self.y('arx learn')} several times and then {self.y('arx learn --seal')})")
        self.assertEqual(h("retry:  arx license activate  (it asks for the key)"),
                         "retry:  " + self.y("arx license activate") + "  (it asks for the key)")
        self.assertEqual(h("Remove:  arx witness remove <url>"), "Remove:  " + self.y("arx witness remove <url>"))
        self.assertEqual(h("Your call:  arx unlock bob   ·   then:  arx accept"),
                         f"Your call:  {self.y('arx unlock bob')}   ·   then:  {self.y('arx accept')}")
        self.assertEqual(h("  arx metrics --days 7 --json"), "  " + self.y("arx metrics --days 7 --json"))
        self.assertEqual(h("  configured     no  (arx setup)"), "  configured     no  (" + self.y("arx setup") + ")")
        self.assertEqual(h("Check:  systemctl status arx"), "Check:  " + self.y("systemctl status arx"))
        self.assertEqual(h("the arx team"), "the arx team")  # «team» no es un subcomando

    def test_paths_are_green_but_fractions_urls_and_separators_are_not(self):
        g = lambda t: f"\x1b[32m{t}\x1b[0m"  # noqa: E731
        self.assertEqual(self.term.highlight("denied (/usr/bin/cat, pid 12) reading /etc/shadow.", self.gram),
                         f"denied ({g('/usr/bin/cat')}, pid 12) reading {g('/etc/shadow')}.")
        plain = "Tier 0/1 · Telegram / webhook · https://api.telegram.org/bot · MiB/s"
        self.assertEqual(self.term.highlight(plain, self.gram), plain)

    def test_users_in_unambiguous_context_and_after_as_only_if_the_account_exists(self):
        b = lambda t: f"\x1b[34m{t}\x1b[0m"  # noqa: E731
        with mock.patch.object(self.term, "_is_local_user", lambda name: name == "root"):
            self.assertEqual(self.term.highlight("account 'bob' locked", self.gram), f"account '{b('bob')}' locked")
            self.assertEqual(self.term.highlight("(most tried user: admin)", self.gram), f"(most tried user: {b('admin')})")
            self.assertEqual(self.term.highlight("started as root", self.gram), f"started as {b('root')}")
            self.assertEqual(self.term.highlight("accept it as normal", self.gram), "accept it as normal")

    def test_existing_colors_are_respected(self):
        line = "\x1b[31mcrit /etc/passwd\x1b[0m and /tmp/x"
        self.assertEqual(self.term.highlight(line, self.gram), "\x1b[31mcrit /etc/passwd\x1b[0m and \x1b[32m/tmp/x\x1b[0m")

    def test_the_painter_paints_whole_lines_and_flushes_a_prompt(self):
        raw = self._Tty()
        p = self.term.Painter(raw, self.gram)
        p.write("Run:  arx ")
        self.assertEqual(raw.getvalue(), "")
        p.write("setup\nsecond /tmp/x\npartial")
        self.assertEqual(raw.getvalue(), "Run:  " + self.y("arx setup") + "\nsecond \x1b[32m/tmp/x\x1b[0m\n")
        p.flush()
        self.assertTrue(raw.getvalue().endswith("partial"))
        self.assertTrue(p.isatty())

    def test_the_painter_keeps_input_on_readline(self):
        """input() solo usa readline si stdout tiene encoding y errors de texto: sin `errors`, la consola
        perdía Tab, el historial y mostraba los marcadores del prompt (visto en Ubuntu 24.04 y macOS)."""
        raw = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
        p = self.term.Painter(raw, self.gram)
        self.assertEqual(p.encoding, "utf-8")
        self.assertEqual(p.errors, "strict")
        self.assertIsInstance(p.errors, str)

    def test_outside_a_terminal_the_output_is_clean_and_forcing_paints_it(self):
        import subprocess
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src"),
               "ARX_CONFIG_DIR": os.path.join(d, "c"), "ARX_STATE_DIR": os.path.join(d, "s"), "ARX_LANG": "en"}
        plain = subprocess.run([sys.executable, "-m", "arx.cli", "status"], env=env, capture_output=True, text=True)
        self.assertNotIn("\x1b[", plain.stdout)
        forced = subprocess.run([sys.executable, "-m", "arx.cli", "status"], env={**env, "ARX_COLOR": "always"},
                                capture_output=True, text=True)
        self.assertIn(self.y("arx setup"), forced.stdout)
        self.assertEqual(self.term._ANSI.sub("", forced.stdout), plain.stdout)

    def test_explicit_user_marking_is_plain_when_there_is_no_terminal(self):
        self.assertEqual(self.term.user("deploy", io.StringIO()), "deploy")
        with mock.patch.dict(os.environ, {"ARX_COLOR": "always"}):
            self.assertEqual(self.term.user("deploy"), "\x1b[34mdeploy\x1b[0m")


class ArxConsoleTests(unittest.TestCase):
    """`arx shell`: un error o un --help nunca cierran la consola; los colores solo dentro de ella."""

    def setUp(self):
        _isolate(self)
        from arx import cli, shell, term
        self.shell, self.parser = shell, cli.build_parser()
        self.gram = term.grammar(self.parser)
        self.cwd = os.getcwd()
        self.addCleanup(os.chdir, self.cwd)

    def run_line(self, line):
        out = io.StringIO()
        with mock.patch("sys.stdout", new=out):
            code = self.shell.handle(line, self.parser)
        return code, out.getvalue()

    def test_exit_quit_and_blank_lines(self):
        self.assertIsNone(self.run_line("exit")[0])
        self.assertIsNone(self.run_line("quit")[0])
        self.assertEqual(self.run_line("   ")[0], 0)
        self.assertEqual(self.run_line("# comment")[0], 0)
        self.assertEqual(self.run_line("arx")[0], 0)

    def test_arx_commands_run_with_or_without_the_prefix(self):
        for line in ("status", "arx status"):
            code, out = self.run_line(line)
            self.assertEqual(code, 0)
            self.assertIn("configurado", out)

    def test_help_version_errors_and_crashes_never_close_the_console(self):
        self.assertEqual(self.run_line("status --help")[0], 0)
        code, _ = self.run_line("does-not-exist")
        self.assertEqual(code, 2)
        with mock.patch("arx.cli.cmd_status", side_effect=RuntimeError("boom")):
            code, out = self.run_line("status")
        self.assertEqual(code, 1)
        self.assertIn("el comando falló (RuntimeError: boom)", out)
        self.assertEqual(self.run_line('scan "unclosed')[0], 2)

    def test_console_builtins(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.assertEqual(self.run_line(f"cd {d}")[0], 0)
        self.assertEqual(os.path.realpath(os.getcwd()), os.path.realpath(d))
        self.assertEqual(self.run_line("cd /does/not/exist")[0], 1)
        self.assertIn(os.path.realpath(d), os.path.realpath(self.run_line("pwd")[1].strip()))
        self.assertIn("Ya estás en la consola de Arx.", self.run_line("shell")[1])
        code, out = self.run_line("help")
        self.assertEqual(code, 0)
        self.assertIn("status", out)
        self.assertNotIn("  shell ", out)

    def test_the_prompt_colors_user_blue_path_green_and_typing_yellow(self):
        self.assertTrue(self.shell.prompt(False, False).endswith(" arx› "))
        self.assertNotIn("\x1b", self.shell.prompt(False, True))
        colored = self.shell.prompt(True, True)
        self.assertTrue(colored.startswith("\001\x1b[34m\002"))
        self.assertIn("\001\x1b[32m\002", colored)
        self.assertTrue(colored.endswith("arx› \001\x1b[33m\002"))
        self.assertNotIn("\001", self.shell.prompt(True, False))

    def test_the_prompt_shows_home_as_tilde(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        os.makedirs(os.path.join(home, "sub"))
        with mock.patch.dict(os.environ, {"HOME": home}):
            os.chdir(os.path.join(home, "sub"))
            self.assertEqual(self.shell._where().replace(os.path.realpath(home), "~"), "~/sub")

    def test_tab_completes_commands_actions_flags_and_directories(self):
        c = self.shell.complete_options
        self.assertIn("status", c([], "", self.gram))
        self.assertIn("exit", c([], "", self.gram))
        self.assertEqual(c(["license"], "a", self.gram), ["activate"])
        self.assertEqual(c(["arx", "metrics"], "--", self.gram),
                         ["--days", "--from", "--html", "--json", "--public", "--title"])
        self.assertEqual(c(["telemetry"], "s", self.gram), ["send", "show", "status"])
        self.assertEqual(c(["telemetry"], "a", self.gram), ["ask"])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "dir"))
        open(os.path.join(d, "file"), "w").close()
        self.assertEqual(c(["cd"], d + "/", self.gram), [d + "/dir/"])
        self.assertEqual(sorted(c(["scan"], d + "/", self.gram)), [d + "/dir/", d + "/file"])

    @unittest.skipUnless(sys.platform.startswith("linux") or sys.platform == "darwin", "needs a pty")
    def test_in_a_real_terminal_tab_completes_and_the_prompt_hides_its_markers(self):
        """De extremo a extremo, en una pseudo-terminal: lo que el operador ve de verdad."""
        try:
            import readline
        except ImportError:
            self.skipTest("Python without readline")
        gnu = not self.shell._libedit(readline)  # libedit (macOS) no respeta los marcadores: prompt sin color
        import fcntl
        import select
        import struct
        import subprocess
        import termios
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src"),
               "TERM": "xterm", "ARX_LANG": "en", "HOME": home}
        env.pop("NO_COLOR", None)
        env.pop("ARX_COLOR", None)
        fd, slave = os.openpty()  # sin fork en Python: la suite tiene hilos vivos
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        proc = subprocess.Popen([sys.executable, "-m", "arx.cli", "shell"], stdin=slave, stdout=slave,
                                stderr=slave, env=env, start_new_session=True)
        os.close(slave)
        out = b""

        def read_until(marker, timeout=15.0):
            nonlocal out
            end = time.time() + timeout
            while marker not in out and time.time() < end:
                if select.select([fd], [], [], 0.1)[0]:
                    try:
                        out += os.read(fd, 65536)
                    except OSError:
                        break
            return marker in out
        try:
            self.assertTrue(read_until("arx› ".encode()), out)
            os.write(fd, b"lic\t")
            self.assertTrue(read_until(b"license "), out)  # completa y deja el espacio para seguir
        finally:
            # Ctrl+U borra la línea; luego exit. Si la consola no sale, se mata: un fallo nunca cuelga la suite
            try:
                os.write(fd, b"\x15exit\r")
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            read_until(b"\x00", 0.2)
            os.close(fd)
        self.assertNotIn(b"\x01", out)
        self.assertNotIn(b"\x02", out)
        if gnu:
            self.assertIn(b"\x1b[34m", out)  # el usuario, en azul

    def test_without_a_terminal_it_reads_commands_from_stdin(self):
        out = io.StringIO()
        with mock.patch("sys.stdin", new=io.StringIO("status\nlicense status\n")), mock.patch("sys.stdout", new=out):
            self.assertEqual(self.shell.run(), 0)
        self.assertIn("configurado", out.getvalue())
        self.assertNotIn("arx›", out.getvalue())


class ManualTests(unittest.TestCase):
    """El manual y `man arx` cubren cada comando; el paquete instala la página."""

    ROOT = os.path.join(os.path.dirname(__file__), "..")

    def read(self, name):
        with open(os.path.join(self.ROOT, name), encoding="utf-8") as f:
            return f.read()

    def test_every_command_is_documented_in_both_manuals_and_the_man_page(self):
        from arx import cli, term
        commands = term.grammar(cli.build_parser())
        docs = {name: self.read(name) for name in ("docs/manual.md", "docs/manual.es.md")}
        man = self.read("packaging/arx.1")
        for cmd, spec in commands.items():
            for name, text in docs.items():
                self.assertIn(f"arx {cmd}", text, (name, cmd))
            self.assertRegex(man, rf"(?m)^\.(TP\n\.)?(B|BR|BI) \"?{cmd}\b", cmd)
            for action in spec["actions"]:
                if action in ("stopped", "down", "refresh-maintenance", "restore", "ask", "revive-due", "scrub-codes",
                              "revive-dns", "revive-tx", "__room", "__job", "__ready"):
                    continue  # los ejecutan systemd, el paquete o el instalador
                for name, text in docs.items():
                    self.assertIn(action, text, (name, cmd, action))

    def test_the_package_installs_the_man_page(self):
        build = self.read("packaging/build-deb.sh")
        self.assertIn('gzip -9n -c "$ROOT/packaging/arx.1" > "$PKG/usr/share/man/man1/arx.1.gz"', build)
        self.assertTrue(self.read("packaging/arx.1").startswith(".TH ARX 1 "))

    def test_the_docs_are_published_with_the_core(self):
        ignore = self.read(".gitignore")
        for doc in ("manual.md", "manual.es.md", "telemetry.md"):
            self.assertIn(f"!docs/{doc}", ignore)


if __name__ == "__main__":
    unittest.main()
