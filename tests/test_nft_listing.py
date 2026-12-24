"""0.1.2 · el cortafuegos del equipo se lista en un solo sitio, sin la tabla de Arx y sin lo que guardan los conjuntos."""
import ast
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import hardening, nftrules, outscan, recon, tamper  # noqa: E402

SRC = Path(__file__).resolve().parents[1] / "src" / "arx"
FILTER = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
NAT = "table ip nat {\n\tchain pre {\n\t\ttcp dport { 80, 443 } dnat to 172.17.0.2:80\n\t}\n}\n"


class Nft:
    """Un `nft` que contesta de una lista de tablas y apunta con qué se le llamó."""

    def __init__(self, tables, answers=None, fails=()):
        self.tables, self.answers, self.fails, self.calls = list(tables), answers or {}, list(fails), []

    def __call__(self, argv, **_kw):
        self.calls.append(argv)
        words = [a for a in argv[1:] if a not in ("-t", "-j")]
        script = " ".join(words)
        if self.fails and self.fails[0] in script:
            return subprocess.CompletedProcess(argv, 1, "", self.fails.pop(0))
        if script == "list tables":
            return subprocess.CompletedProcess(argv, 0, "".join(f"table {t}\n" for t in self.tables), "")
        return subprocess.CompletedProcess(argv, 0, self.answers.get(script, ""), "")


class HostListing(unittest.TestCase):
    def using(self, nft):
        for p in (mock.patch.object(runcmd, "run", nft), mock.patch.object(runcmd, "tool", lambda _n: "/usr/sbin/nft")):
            p.start()
            self.addCleanup(p.stop)
        return nft

    def test_only_the_tables_of_the_host_and_never_the_elements_of_their_sets(self):
        nft = self.using(Nft(["inet filter", "inet arx", "ip nat", "ip6 kube-proxy"],
                             {"list table inet filter; list table ip nat; list table ip6 kube-proxy": FILTER + NAT}))
        self.assertEqual(nftrules.host_listing(), FILTER + NAT)
        self.assertEqual(len(nft.calls), 2)
        self.assertTrue(all("-t" in c for c in nft.calls), nft.calls)

    def test_a_table_called_arx_that_is_not_ours_is_one_of_the_host(self):
        self.using(Nft(["inet arx", "ip arx"], {"list table ip arx": NAT}))
        self.assertEqual(nftrules.host_listing(), NAT)

    def test_with_only_the_table_of_arx_there_is_nothing_to_list(self):
        nft = self.using(Nft(["inet arx"]))
        self.assertEqual((nftrules.host_listing(), nftrules.host_listing(as_json=True)), ("", {"nftables": []}))
        self.assertEqual(len(nft.calls), 2)

    def test_json_comes_back_as_one_document(self):
        one, two = {"nftables": [{"metainfo": {}}, {"chain": {"name": "a"}}]}, {"nftables": [{"chain": {"name": "b"}}]}
        nft = self.using(Nft(["inet a", "ip b"], {"list table inet a; list table ip b": f"{json.dumps(one)}\n{json.dumps(two)}\n"}))
        self.assertEqual(nftrules.host_listing(as_json=True), {"nftables": one["nftables"] + two["nftables"]})
        self.assertIn("-j", nft.calls[-1])
        for bad in ("{", "[]", '{"otra": 1}', '{"nftables": 3}'):
            with self.subTest(bad):
                nft.answers["list table inet a; list table ip b"] = bad
                self.assertIsNone(nftrules.host_listing(as_json=True))

    def test_a_table_that_goes_away_meanwhile_is_looked_at_again(self):
        nft = self.using(Nft(["inet a"], {"list table inet a": NAT}, fails=["list table inet a"]))
        self.assertEqual(nftrules.host_listing(), NAT)
        self.assertEqual(len(nft.calls), 4)

    def test_if_they_keep_moving_or_a_name_does_not_fit_all_of_them_at_once(self):
        for nft in (Nft(["inet a"], {"list ruleset": NAT}, fails=["list table inet a"] * 2),
                    Nft(["inet a", 'ip "x y"'], {"list ruleset": NAT})):
            with self.subTest(nft.tables):
                self.using(nft)
                self.assertEqual(nftrules.host_listing(), NAT)
                self.assertTrue(all("-t" in c for c in nft.calls), nft.calls)

    def test_what_cannot_be_read_is_unknown_not_empty(self):
        self.using(Nft([], fails=["list tables"]))
        self.assertIsNone(nftrules.host_listing())
        for err in (OSError("no"), subprocess.TimeoutExpired("nft", 1)):
            with self.subTest(err), mock.patch.object(runcmd, "run", side_effect=err):
                self.assertIsNone(nftrules.host_listing(as_json=True))

    def test_who_asks_gets_the_same_answer_as_before(self):
        text = FILTER + NAT
        doc = {"nftables": [{"chain": {"family": "inet", "table": "filter", "name": "input", "hook": "input", "policy": "drop"}}]}
        script = "list table inet filter; list table ip nat"
        nft = self.using(Nft(["inet arx", "inet filter", "ip nat"], {script: text}))
        outscan._dnat_cache["at"] = None
        self.addCleanup(outscan._dnat_cache.update, at=None, ports=set())
        self.assertEqual(outscan._dnat_now(1.0), {80, 443})
        self.assertEqual(hardening._firewall()["got"], 1.0)
        with mock.patch.object(recon, "_has", lambda n: n == "nft"):
            self.assertEqual(recon.collect_firewall(), {"nftables_rules": len(text.splitlines())})
        nft.answers[script] = json.dumps(doc)
        self.assertEqual(tamper.summarize(tamper._list_ruleset())["inet filter input"]["policy"], "drop")


def _words(node) -> list[str]:
    """Las palabras fijas de una lista, una tupla o los argumentos de una llamada, con lo que haya dentro."""
    items = node.args if isinstance(node, ast.Call) else node.elts
    out = []
    for x in items:
        x = x.value if isinstance(x, ast.Starred) else x
        if isinstance(x, ast.Constant) and isinstance(x.value, str):
            out += x.value.split()
        elif isinstance(x, (ast.List, ast.Tuple)):
            out += _words(x)
    return out


def listings(tree) -> list[tuple[int, str, str]]:
    """(línea, función, qué pasa) de cada orden de `nft` que lista más de lo debido."""
    out = []

    def visit(node, where):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            where = node.name
        if isinstance(node, (ast.List, ast.Tuple, ast.Call)):
            w = _words(node)
            if "list" in w:
                rest, terse = w[w.index("list") + 1:], "-t" in w or "--terse" in w
                if rest[:1] == ["ruleset"]:
                    out.append((node.lineno, where, "ruleset"))
                elif rest[:1] and rest[0] in ("sets", "maps", "meters") and not terse:
                    out.append((node.lineno, where, "elements"))
                elif rest[:3] == ["table", "inet", "arx"] and not terse:
                    out.append((node.lineno, where, "elements"))
                elif rest[:3] == ["set", "inet", "arx"] and "-j" in w:
                    out.append((node.lineno, where, "json"))
        for child in ast.iter_child_nodes(node):
            visit(child, where)

    visit(tree, "")
    return out


class OnePlace(unittest.TestCase):
    # quien lee por JSON lo que guarda un conjunto de Arx, y por qué
    READS = {("response/nft.py", "_json_set", "json"),       # redes bloqueadas (intervalos): las pone una persona
             ("response/nft.py", "_set_elements", "json")}   # una vez, al cambiar de forma un conjunto de direcciones
    LISTS = {("nftrules.py", "host_listing", "ruleset")}     # con -t, que pone nftrules._list

    def test_nobody_else_lists_the_firewall_nor_the_contents_of_the_sets(self):
        found = set()
        for f in sorted(SRC.rglob("*.py")):
            for line, where, what in listings(ast.parse(f.read_text(encoding="utf-8"))):
                found.add((f.relative_to(SRC / "modules").as_posix() if "modules" in f.parts else f.name, where, what))
        self.assertEqual(found, self.READS | self.LISTS)

    def test_the_guard_sees_them(self):
        for code, want in (('run(["nft", "list", "ruleset"])', "ruleset"), ('run(["nft", "-t", "list", "ruleset"])', "ruleset"),
                           ('run(["nft", *js, "list ruleset"])', "ruleset"), ('_nft("list", "ruleset")', "ruleset"),
                           ('run(["nft", "list", "sets"])', "elements"), ('_nft("-a", "list", "table", "inet", "arx")', "elements"),
                           ('run(["nft", "-j", "list", "set", "inet", "arx", name])', "json")):
            with self.subTest(code):
                self.assertIn(want, {w for _l, _f, w in listings(ast.parse(code))})
        for code in ('run(["nft", "-t", "list", "sets"])', 'run(["nft", "list", "tables"])', 'x[:2] in (("list", "set"), ("list", "table"))',
                     'run(["nft", "-a", "-t", "list", "table", "inet", "arx"])', 'run(["nft", "-a", "list", "chain", "inet", "arx", "input"])'):
            with self.subTest(code):
                self.assertEqual(listings(ast.parse(code)), [])

    def test_nft_is_always_asked_without_the_elements(self):
        body = re.search(r"def _list\(.*?(?=\n\n\n)", (SRC / "modules" / "nftrules.py").read_text(encoding="utf-8"), re.S).group(0)
        self.assertIn('["nft", "-t", *args]', body)


if __name__ == "__main__":
    unittest.main()
