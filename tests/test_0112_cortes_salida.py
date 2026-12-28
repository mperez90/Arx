"""0.1.2 · lo que sale recortado (Telegram, la IA, un webhook, el correo, la exportación) se tapa ANTES de cortar.

En esas salidas, todo recorte de texto pasa por `redact.cut(texto, n)`, que tapa y después corta, para que cada llave
se tape entera aunque el corte caiga dentro de ella; esta guardiana lo comprueba por AST.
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

from _core_fixture import _isolate, setUpModule, tearDownModule  # noqa: E402,F401

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
OUT = ["notify.py", "modules/telegram.py",
       *sorted(os.path.relpath(p, SRC) for p in glob.glob(os.path.join(SRC, "ai", "*.py")) if not p.endswith("cli.py")),
       *sorted(os.path.relpath(p, SRC) for p in glob.glob(os.path.join(SRC, "export", "*.py")))]
# lo que da texto: cortarlo a mano en una salida es lo que no vale
TEXTY = {"str", "printable", "printable_lines", "md_escape", "scrub", "scrub_free", "dumps", "sub", "replace", "strip",
         "rstrip", "lstrip", "join", "format", "lower", "upper", "tr", "escape", "repr", "decode", "headline", "rsplit",
         "split"}
# los nombres de listas que esas salidas acotan (cuántos elementos, no cuánto texto)
LISTS = {"argv", "dests", "out", "rows", "hits", "past", "ev", "only", "worst", "events", "integrity_pending",
         "signals", "trusted", "changed"}


def _fname(call: ast.Call) -> str:
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""


def _base(node) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return node.slice.value
    if isinstance(node, ast.Call) and _fname(node) == "get" and node.args and isinstance(node.args[0], ast.Constant):
        return str(node.args[0].value)
    return None


def cuts_by_hand(src: str) -> list[str]:
    out = []
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice) and n.slice.lower is None \
                and n.slice.upper is not None and n.slice.step is None:
            v = n.value
            if isinstance(v, ast.JoinedStr) or (isinstance(v, ast.Call) and _fname(v) in TEXTY) or \
                    (isinstance(v, ast.Subscript) and isinstance(v.slice, (ast.Constant, ast.UnaryOp))
                     and not isinstance(_base(v), str)):
                out.append(f"{n.lineno}: {ast.unparse(n)[:80]}")
            elif _base(v) is not None and _base(v) not in LISTS:
                out.append(f"{n.lineno}: {ast.unparse(n)[:80]}")
        if isinstance(n, ast.Call) and _fname(n) in ("scrub", "scrub_free"):
            for a in n.args:
                if any(isinstance(m, ast.Subscript) and isinstance(m.slice, ast.Slice) for m in ast.walk(a)):
                    out.append(f"{n.lineno}: corta antes de tapar: {ast.unparse(n)[:80]}")
    return out


class WhatGoesOutIsCoveredBeforeItIsCut(unittest.TestCase):

    def setUp(self):
        _isolate(self)
    def test_every_cut_in_the_outputs_goes_through_redact_cut(self):
        found = {}
        for rel in OUT:
            with open(os.path.join(SRC, rel), encoding="utf-8") as f:
                bad = cuts_by_hand(f.read())
            if bad:
                found[rel] = bad
        self.assertEqual(found, {})

    def test_the_guardian_sees_each_way_of_cutting(self):
        for src in ("x = str(d)[:10]", "x = f'{a}'[:5]", "x = redact.printable(t)[:9]", "x = text[:4000]",
                    "x = e.get('detail')[:90]", "x = o['label'][:60]", "x = redact.scrub(t[:100])",
                    "x = s.rsplit(':', 1)[-1][:300]", "x = json.dumps(o)[:40]"):
            with self.subTest(src=src):
                self.assertTrue(cuts_by_hand(src))
        for src in ("x = rows[:15]", "x = redact.cut(t, 10)", "x = events[:10]", "x = t[1:]"):
            with self.subTest(src=src):
                self.assertEqual(cuts_by_hand(src), [])

    def test_cut_covers_then_cuts(self):
        from arx import redact
        key = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
        with mock.patch.object(redact, "known_secrets", lambda: []):
            self.assertNotIn(key[:20], redact.cut("clave " + key + " fin", 26))   # el corte cae dentro de la llave
            self.assertNotIn("8f2a9c1d", redact.cut("MAILGUN_KEY=8f2a9c1d7e4b6a3f fin", 20))   # cortado ya no casa
            self.assertEqual(redact.cut("hola\x1b[31m mundo", 8, show=True), redact.printable("hola\x1b[31m mundo")[:8])
            self.assertEqual(redact.cut(None, 5), "")
            self.assertEqual(redact.cut("abcdef", 3), "abc")
            self.assertNotIn("Zx81Qp0", redact.cut("token: Zx81Qp0LmA7tK2aa9", 400, free=True))
            blob = "aKz9Pq2LmN8xRt4VbW7yC1dE5fG3hJ6kQw"   # alta entropía sin nombre: solo scrub_free
            self.assertIn(blob, redact.cut("x " + blob, 400))
            self.assertNotIn(blob, redact.cut("x " + blob, 400, free=True))


class CutNeverShowsWhatTheWholeTextCovers(unittest.TestCase):
    """`cut` tapa solo hasta n + CUT_MARGIN: lo que empieza antes de n y sigue más allá (una clave privada larga, un
    bloque de YAML, un base64 de varios KiB, un JWT o una llave larga) no puede quedar a la vista; un bloque que queda
    abierto al recortar se tapa hasta el final. Comparado con scrub(texto)[:n], a los tamaños justos del margen."""

    def setUp(self):
        _isolate(self)

    def cases(self, n):
        import random
        from arx import redact
        rng = random.Random(n)
        b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        rand = lambda k, al=b64: "".join(rng.choice(al) for _ in range(k))   # noqa: E731
        m = redact.CUT_MARGIN
        for lead in (1, 50, 399):
            for tail in (-100, -1, 0, 1, 100, 3000):
                size = lead + m + tail   # lo que la cosa sigue más allá de n
                pre = "x" * max(0, n - lead)
                body = "\n".join(rand(64) for _ in range(size // 65 + 1))
                yield pre + "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----\nfin", body, False
                yield pre + "-----BEGIN OPENSSH PRIVATE KEY-----\n" + body, body, False   # sin su END
                yield pre + "password: |\n" + "\n".join("  " + rand(60) for _ in range(size // 63 + 1)), None, False
                yield pre + " " + rand(size), None, True                                  # base64 suelto (scrub_free)
                yield pre + " eyJhbGciOiJIUzI1NiJ9." + "eyJ" + rand(size, b64[:-2] + "_-") + ".sig1234567", None, False
                yield pre + " sk-ant-" + rand(size, b64[:-2] + "_-"), None, False
                yield pre + "Authorization: Bearer " + rand(size, b64[:-2]), None, False
            # lo que se decide con algo que viene después: la «@» de una URL, el «| chpasswd», la comilla de cierre
            for gap in (1, 40, 300, 900):
                pre = "x" * max(0, n - lead)
                yield pre + "https://ana:" + rand(gap, b64[:-2]) + "@h/x", None, False
                yield pre + "echo root:" + rand(min(gap, 200), b64[:-2]) + " | chpasswd", None, False
                yield pre + "echo " + rand(min(gap, 190), b64[:-2]) + " | sudo -S true", None, False
                yield pre + '"password": "' + rand(min(gap, 190), b64[:-2]) + '"', None, False

    def test_around_the_margin(self):
        from arx import redact
        with mock.patch.object(redact, "known_secrets", lambda: []):
            for n in (100, 400, 3900):
                for text, _body, free in self.cases(n):
                    whole = (redact.scrub_free(text) if free else redact.scrub(text))[:n]
                    shown = redact.cut(text, n, free=free)
                    secret = text[max(0, n - 400):]
                    windows = {secret[i:i + 12] for i in range(0, min(len(secret), 9000), 3)}
                    leaked = [w for w in windows if w not in whole and w in shown and "x" * 12 != w]
                    self.assertEqual(leaked, [], (n, text[n - 30:n + 30][:60], free))


class APieceIsPartOfTheCoveredText(unittest.TestCase):
    """`pieces`: se tapa el texto entero antes de partirlo, no se pierde nada y salen siempre los mismos trozos."""

    def setUp(self):
        _isolate(self)

    def test_the_whole_text_is_covered_before_it_is_split(self):
        from arx import redact
        key = "AKIA" + "Q7RTY2WLMN4PXZ3K"
        for before in range(60, 101):
            got = redact.pieces("a" * before + " " + key + " fin\n" + "b" * 150, 100)
            self.assertNotIn(key, "".join(got))
            self.assertNotIn(key[-10:], "".join(got))
            self.assertTrue(all(0 < len(p) <= 100 for p in got), got)

    def test_nothing_is_lost_and_it_is_always_the_same(self):
        from arx import redact
        text = "\n".join(f"línea {i} con su texto" for i in range(80))
        got = redact.pieces(text, 200)
        self.assertEqual("\n".join(got), text)
        self.assertEqual(got, redact.pieces(text, 200))
        self.assertEqual(redact.pieces("corto", 200), ["corto"])


class AKeyCutByOthersIsStillCovered(unittest.TestCase):
    """Lo que ya llegó cortado (auditd, journald, `comm`): un prefijo inconfundible al final con 6 o más detrás."""

    def setUp(self):
        _isolate(self)

    def test_the_tail_of_a_cut_key(self):
        from arx import redact
        with mock.patch.object(redact, "known_secrets", lambda: []):
            for text, piece in (("pid 4 ghp_" + "aB3dE5fG7hJ9", "aB3dE5fG7hJ9"), ("id AKIA" + "QX7Z2K9M", "QX7Z2K9M"),
                                ("xoxb-" + "123456", "123456"), ("bot 123456789:" + "AAFq3kL9zX", "AAFq3kL9zX"),
                                ("línea 1 glpat-" + "abcdefg…\nlínea 2", "abcdefg")):
                with self.subTest(text=text[:20]):
                    self.assertNotIn(piece, redact.structural(text))
                    self.assertNotIn(piece, redact.covered(text))
            for text in ("ghp_ab", "texto con ghp_" + "aB3dE5 y sigue", "AKIA es una palabra", "id x-ghp_abc",
                         "fin x-xoxb-12345"):
                with self.subTest(text=text):
                    self.assertEqual(redact.structural(text), text)


class WhatIsReadAsAnotherThingIsCovered(unittest.TestCase):
    """Ancho cero, guion blando o ancho completo dentro del nombre o del valor: se lee sin formato y en NFKC, y se
    tapa en el original por posiciones."""

    def setUp(self):
        _isolate(self)

    def test_zero_width_and_full_width(self):
        from arx import redact
        S = "hunter2Xq9"
        with mock.patch.object(redact, "known_secrets", lambda: []):
            for text in (f"pass\u200bword={S}", f"pa\u00adssword={S}", "ｐａｓｓｗｏｒｄ=" + S, f"token=\u2060{S}",
                         "ｔｏｋｅｎ: " + "".join(chr(ord(c) + 0xFEE0) for c in S)):
                with self.subTest(text=text):
                    full = redact.structural(text)
                    self.assertNotIn(S, full)
                    self.assertNotIn(S[:6], full.replace("\u200b", "").replace("\u00ad", ""))
                    self.assertIn(redact.redacted(), full)
                    self.assertNotIn(S, redact.covered(text))
            self.assertTrue(redact.structural("ｐａｓｓｗｏｒｄ=" + S).startswith("ｐａｓｓｗｏｒｄ="))   # el nombre se queda
            for text, piece in (("Author\u2060ization:\nB\u200basic\nYWJjZGVm", "YWJjZGVm"),   # el valor en otra línea
                                ("q=pa%\uff173sword%\u200b3D" + S, S), ("-----BEGIN RSA PRI\u00adVATE KEY-----\nabcd\nefgh\nijkl", "efgh")):
                with self.subTest(text=text[:20]):
                    self.assertNotIn(piece, redact.structural(text))
                    self.assertNotIn(piece, redact.covered(text))
            grows = "\ufdfa" * 6 + " ｔｏｋｅｎ=" + S   # crece 18 veces al normalizarse: esa línea, tapada entera
            for out in (redact.structural("antes\n" + grows + "\ndespués"), redact.covered("antes\n" + grows + "\ndespués")):
                self.assertNotIn(S, out)
                self.assertNotIn("\ufdfa", out)
                self.assertTrue(out.startswith("antes\n"))
            for text in ("usuario: José Pérez", "ñandú y café", "«redactado» ya"):
                with self.subTest(text=text):
                    self.assertEqual(redact.structural(text), text)


if __name__ == "__main__":
    unittest.main()
