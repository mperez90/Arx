"""0.1.2 · refactors (05-B, R6): ningún texto se traduce al importar; las tablas de nivel de módulo llevan N_ y se
traducen al usarse, con el idioma de ese momento.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import glob  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")


def _trees():
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            yield os.path.relpath(path, SRC), ast.parse(f.read())


def _import_time_calls(tree, name):
    """Llamadas a `name` que corren al importar: fuera de cuerpos de función (sí en clases y valores por defecto)."""
    out = []

    def visit(node):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                for d in list(ch.args.defaults) + [d for d in ch.args.kw_defaults if d is not None]:
                    out.extend(c for c in ast.walk(d) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == name)
                if not isinstance(ch, ast.Lambda):
                    for dec in ch.decorator_list:
                        visit(dec)
                continue
            if isinstance(ch, ast.Call) and getattr(ch.func, "id", "") == name:
                out.append(ch)
            visit(ch)
    visit(tree)
    return out


class NothingIsTranslatedAtImport(unittest.TestCase):
    def test_no_tr_runs_when_a_module_is_imported(self):
        found, modules = [], 0
        for name, tree in _trees():
            modules += 1
            found += [f"{name}:{c.lineno}" for c in _import_time_calls(tree, "tr")]
        self.assertGreater(modules, 100)
        self.assertEqual(found, [])

    def test_marks_are_literals_without_values(self):
        marks = 0
        for name, tree in _trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "N_":
                    marks += 1
                    self.assertEqual(len(node.args), 1, f"{name}:{node.lineno}")
                    self.assertIsInstance(node.args[0], ast.Constant, f"{name}:{node.lineno}")
                    self.assertFalse(node.keywords, f"{name}:{node.lineno}")
        self.assertGreater(marks, 200)

    def test_nothing_shadows_the_mark(self):
        for name, tree in _trees():
            for node in ast.walk(tree):
                self.assertFalse(isinstance(node, ast.Name) and node.id == "N_" and not isinstance(node.ctx, ast.Load),
                                 name)
                self.assertFalse(isinstance(node, ast.arg) and node.arg == "N_", name)

    def test_the_mark_returns_the_text_as_it_is(self):
        self.assertEqual(i18n.N_("log and watch"), "log and watch")


class TheLanguageIsTheOneInUse(unittest.TestCase):
    def setUp(self):
        self.addCleanup(i18n.set_lang, "es")

    def test_the_plan_follows_the_language_of_the_moment(self):
        from arx.modules import response
        f = {"kind": "listen_ports", "sev": "high", "detail": "x", "target": {"port": 8080, "exposed": "all"}}
        i18n.set_lang("en")
        en = response.classify(f)
        i18n.set_lang("es")
        es = response.classify(f)
        self.assertEqual(en["tier"], es["tier"])
        self.assertEqual(en["action"], "block the port in the firewall (temporary, auto-expires)")
        self.assertEqual(es["action"], i18n.tr("block the port in the firewall (temporary, auto-expires)"))
        self.assertNotEqual(en["action"], es["action"])
        i18n.set_lang("en")
        self.assertEqual(response.classify({"kind": "no_such_kind", "sev": "high", "detail": "x"})["action"],
                         "log and watch")

    def test_tables_of_other_modules_too(self):
        from arx.modules import proposals, telegram
        i18n.set_lang("en")
        self.assertEqual(i18n.tr(telegram.HELP), telegram.HELP)   # en inglés, el texto fuente
        title = next(iter(proposals._SSH_FIXES.values()))["title"]
        i18n.set_lang("es")
        self.assertNotEqual(i18n.tr(title), title)
        self.assertNotEqual(i18n.tr(telegram.HELP), telegram.HELP)


class SshProposalsSpeakTheLanguage(unittest.TestCase):
    """Lo que dicen aplicar y deshacer una propuesta de SSH, con su título traducido."""

    def setUp(self):
        from arx.modules import proposals, response
        self.p = proposals
        self.records = []
        self.applied = []
        fix = next(iter(proposals._SSH_FIXES.items()))
        self.pid, self.fix = fix
        for name, value in (("_admin_with_key", lambda: True), ("_includes_dropins", lambda: True),
                            ("_applied", lambda: list(self.applied)), ("_write_dropin", lambda lines: None),
                            ("_sshd_effective", lambda: {self.fix["key"]: self.fix["value"]}),
                            ("_reload_sshd", lambda: True)):
            patcher = mock.patch.object(proposals, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(response, "record", lambda e, *a, **k: self.records.append(e))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(i18n.set_lang, "es")

    def test_apply_and_revert_in_spanish(self):
        i18n.set_lang("es")
        title_es = i18n.tr(self.fix["title"])
        self.assertNotEqual(title_es, self.fix["title"])
        done = self.p.apply_ssh(self.pid)
        self.assertIn(title_es, done)
        self.assertNotIn(self.fix["title"], done)
        self.applied.append(self.pid)
        undone = self.p.revert_ssh(self.pid)
        self.assertIn(title_es, undone)
        self.assertNotIn(self.fix["title"], undone)
        self.assertEqual([r["detail"] for r in self.records], [title_es, title_es])

    def test_apply_and_revert_in_english(self):
        i18n.set_lang("en")
        self.assertIn(self.fix["title"], self.p.apply_ssh(self.pid))
        self.applied.append(self.pid)
        self.assertIn(self.fix["title"], self.p.revert_ssh(self.pid))


if __name__ == "__main__":
    unittest.main()
