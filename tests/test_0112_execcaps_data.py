"""0.1.2 · execcaps_data: el conjunto de capacidades de programas (sala limpia) tiene el formato pactado y ninguna
entrada sin cita. Cada categoría de CAPS la justifica al menos una cláusula de EVIDENCE con su fuente primaria, y
ninguna cláusula apunta una categoría que CAPS no tenga (docs/execcaps-evidence.md)."""
import importlib.util
import os
import re
import sys
import unittest

os.environ["ARX_LANG"] = "es"
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from arx.modules import execcaps_data as data  # noqa: E402

CATS = {"exec", "write", "read", "load", "env"}
CLAUSE = re.compile(r"^(?P<src>[^«»]+?): (?P<lits>«[^«»]+»(?:, «[^«»]+»)*) → (?P<cats>[a-z]+(?:, [a-z]+)*)$")
LIT = re.compile(r"«([^«»]+)»")
# fuentes primarias admitidas: página man, manual info, ayuda de vim, o la ayuda que imprime el propio programa
SOURCE = re.compile(r"^(?:[A-Za-z0-9_.+-]+\([0-9][a-z0-9]*\)|info [A-Za-z0-9_.+-]+|vim :help|"
                    r"[A-Za-z0-9_.+-]+ .*(?:--help|-h|help\b.*|\.help))$")


def clauses(evidence):
    out = []
    for part in evidence.split("; "):
        m = CLAUSE.match(part)
        if not m:
            raise AssertionError(f"cláusula mal formada: {part!r}")
        out.append((m["src"], LIT.findall(m["lits"]), m["cats"].split(", ")))
    return out


class Format(unittest.TestCase):
    def test_types_are_the_agreed_ones(self):
        self.assertIsInstance(data.CAPS, dict)
        self.assertIsInstance(data.EVIDENCE, dict)
        self.assertGreater(len(data.CAPS), 100)
        for name, cats in data.CAPS.items():
            self.assertIsInstance(name, str)
            self.assertIsInstance(cats, frozenset, name)
            self.assertTrue(all(isinstance(c, str) for c in cats), name)
        for name, cite in data.EVIDENCE.items():
            self.assertIsInstance(name, str)
            self.assertIsInstance(cite, str, name)

    def test_categories_are_valid_and_never_empty(self):
        for name, cats in data.CAPS.items():
            self.assertTrue(cats, f"{name}: sin categorías")
            self.assertLessEqual(cats, CATS, f"{name}: categoría desconocida {set(cats) - CATS}")

    def test_names_are_program_basenames(self):
        for name in data.CAPS:
            self.assertRegex(name, r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")

    def test_no_name_is_listed_twice(self):
        names = [row[0] for row in data._ROWS]
        self.assertEqual(len(names), len(set(names)), sorted(n for n in names if names.count(n) > 1))


class NoEntryWithoutEvidence(unittest.TestCase):
    def test_every_name_has_non_empty_evidence_and_nothing_else_does(self):
        self.assertEqual(set(data.CAPS), set(data.EVIDENCE))
        for name, cite in data.EVIDENCE.items():
            self.assertTrue(cite.strip(), f"{name}: cita vacía")

    def test_every_clause_names_a_primary_source_and_quotes_an_option(self):
        for name, cite in data.EVIDENCE.items():
            for src, lits, cats in clauses(cite):
                self.assertRegex(src, SOURCE, f"{name}: fuente no primaria {src!r}")
                self.assertTrue(lits and all(lit.strip() == lit and lit for lit in lits), f"{name}: {lits}")
                self.assertLessEqual(set(cats), CATS, f"{name}: {cats}")

    def test_each_category_is_justified_and_no_clause_claims_more(self):
        for name, cite in data.EVIDENCE.items():
            claimed = {c for _, _, cats in clauses(cite) for c in cats}
            self.assertEqual(claimed, set(data.CAPS[name]), f"{name}: cita {sorted(claimed)} ≠ CAPS "
                                                            f"{sorted(data.CAPS[name])}")

    def test_the_lab_verifier_reads_the_same_grammar(self):
        path = os.path.join(ROOT, "lab", "execcaps", "verify.py")
        spec = importlib.util.spec_from_file_location("execcaps_verify", path)
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        for name, cite in data.EVIDENCE.items():
            self.assertEqual([(s, lits, cats) for s, lits, cats in verify.clauses(cite)], clauses(cite), name)


class CleanRoom(unittest.TestCase):
    def test_the_data_cites_no_third_party_list(self):
        # sala limpia: las citas son páginas man y ayudas de los propios programas, nunca una lista de terceros
        with open(data.__file__, encoding="utf-8") as f:
            text = f.read().lower()
        for banned in ("gtfo", "lolbas", "github.com", "http://", "https://"):
            self.assertNotIn(banned, text)


class Anchors(unittest.TestCase):
    """Unas pocas entradas que fijan decisiones del documento de evidencia."""

    def test_shells_interpreters_and_classic_escapes_execute(self):
        for name in ("sh", "bash", "python3", "perl", "find", "vim", "less", "tar", "systemctl", "env"):
            self.assertIn("exec", data.CAPS[name], name)

    def test_plain_readers_only_read(self):
        for name in ("cat", "head", "tail", "base64", "grep"):
            self.assertEqual(data.CAPS[name], frozenset({"read"}), name)

    def test_journalctl_only_obeys_the_pager_variables(self):
        # systemd pone el paginador en modo seguro bajo sudo (SYSTEMD_PAGERSECURE): sin la variable no hay escape
        self.assertEqual(data.CAPS["journalctl"], frozenset({"env"}))

    def test_nft_iptables_and_openbsd_netcat_are_not_listed(self):
        # iptables-nft no llama a --modprobe (comprobado en la VM); nc.openbsd no tiene -e ni -c
        for name in ("iptables", "ip6tables", "nc.openbsd"):
            self.assertNotIn(name, data.CAPS)
        self.assertIn("exec", data.CAPS["iptables-legacy"])


if __name__ == "__main__":
    unittest.main()
