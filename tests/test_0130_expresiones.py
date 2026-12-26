"""0.1.3 · las expresiones de redact y de ai.structured acaban a tiempo con cualquier texto.

De cada expresión se sacan textos largos con lo que casi acepta: cada repetición, muchas veces, y un final que no casa.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import re  # noqa: E402
import signal  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import redact  # noqa: E402
from arx.ai import structured  # noqa: E402
from arx.locale_es import ES  # noqa: E402

try:
    from re import _constants as K
    from re import _parser as P
except ImportError:         # Python 3.10 y anteriores
    import sre_constants as K
    import sre_parse as P

LONG = 3000                 # caracteres de cada texto
LIMIT_S = 1.0               # por texto; lo normal son milésimas
PREFER = ("a", "1", "0.:", " ", "A_-/", "\"'")


def patterns(module):
    seen: dict = {}

    def walk(x, depth=0):
        if isinstance(x, re.Pattern):
            seen.setdefault((x.pattern, x.flags), x)
        elif isinstance(x, dict) and depth < 4:
            for v in x.values():
                walk(v, depth + 1)
        elif isinstance(x, (list, tuple, set, frozenset)) and depth < 4 and len(x) < 2000:
            for v in x:
                walk(v, depth + 1)
    for v in vars(module).values():
        walk(v)
    return [p for p in seen.values() if isinstance(p.pattern, str)]


def _char(items, prefer):
    """Un carácter de esa clase, de los preferidos si alguno le vale."""
    def has(c):
        no, ok = False, False
        for op, arg in items:
            if op is K.NEGATE:
                no = True
            elif op is K.LITERAL:
                ok = ok or c == chr(arg)
            elif op is K.RANGE:
                ok = ok or arg[0] <= ord(c) <= arg[1]
            elif op is K.CATEGORY:
                name = str(arg).lower()
                yes = c.isdigit() if "digit" in name else c.isspace() if "space" in name else c.isalnum() or c == "_"
                ok = ok or yes != ("not" in name)
        return ok != no
    return next((c for c in (*prefer, *map(chr, range(32, 127)), "\n", "é") if has(c)), "é")


def text_of(tree, prefer, big, count):
    """Un texto que casa con el árbol, con la repetición número `big` hecha muchas veces."""
    groups: dict = {}

    def go(nodes, turn):
        out = []
        for op, arg in nodes:
            if op is K.LITERAL:
                out.append(chr(arg))
            elif op is K.NOT_LITERAL:
                out.append(next(c for c in (*prefer, "x", "y") if c != chr(arg)))
            elif op is K.ANY:
                out.append(prefer[0])
            elif op is K.IN:
                out.append(_char(arg, prefer))
            elif op is K.BRANCH:
                out.append(go(arg[1][turn % len(arg[1])], turn))
            elif op is K.SUBPATTERN:
                got = go(arg[3], turn)
                groups[arg[0]] = got
                out.append(got)
            elif op is K.GROUPREF:
                out.append(groups.get(arg, ""))
            elif op in REPEATS:
                low, high, body = arg
                me, count[0] = count[0], count[0] + 1
                if me == big:
                    before, size, piece = count[0], 0, []
                    for i in range(min(int(high), LONG)):
                        count[0] = before
                        piece.append(go(body, i))
                        size += len(piece[-1])
                        if size > LONG:
                            break
                    out.append("".join(piece))
                else:
                    out += [go(body, turn + i) for i in range(max(1, min(low, 40)))][:max(low, 1)]
        return "".join(out)
    return go(tree, 0)


REPEATS = {getattr(K, n) for n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(K, n)}


def texts(pat):
    tree = P.parse(pat.pattern, pat.flags & ~re.DEBUG)
    out = set()
    for prefer in PREFER:
        count = [0]
        base = text_of(tree, prefer, -1, count)
        out.add((base * (LONG // max(1, len(base)) + 1))[:LONG])
        for big in range(count[0]):
            t = text_of(tree, prefer, big, [0])[:2 * LONG]
            out |= {t + "\x01", t[:-1] + "\x01", t[:-1]}
    return out


class Slow(Exception):
    pass


@unittest.skipUnless(hasattr(signal, "setitimer"), "sin temporizador")
class EveryExpression(unittest.TestCase):
    def setUp(self):
        def late(_sig, _frame):
            raise Slow
        old = signal.signal(signal.SIGALRM, late)
        self.addCleanup(signal.signal, signal.SIGALRM, old)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)

    def slow(self, pats):
        out = []
        for pat in pats:
            for t in sorted(texts(pat), key=len):
                try:
                    signal.setitimer(signal.ITIMER_REAL, LIMIT_S)
                    pat.search(t)
                    pat.fullmatch(t)
                    signal.setitimer(signal.ITIMER_REAL, 0)
                except Slow:
                    out.append((pat.pattern[:80], t[:60]))
                    break
        return out

    def test_the_check_sees_a_slow_one(self):
        self.assertTrue(self.slow([re.compile(r"(?:[0-9.]+|[0-9]+)+x")]))

    def test_redact(self):
        pats = patterns(redact)
        self.assertGreater(len(pats), 80)
        self.assertEqual(self.slow(pats), [])

    def test_structured(self):
        made, real = [], re._compile         # y las que se hacen al usarlas

        def note(pattern, flags):
            made.append(real(pattern, flags))
            return made[-1]
        with mock.patch.object(re, "_compile", note):
            for text in sorted(ES.values())[::20]:
                structured.ours(re.sub(r"\{[^{}]*\}", "7, 8", text))
        kept = patterns(structured)
        pats = kept + [p for p in {(p.pattern, p.flags): p for p in made}.values() if p not in kept][:40]
        self.assertGreater(len(pats), 8)
        self.assertEqual(self.slow(pats), [])


if __name__ == "__main__":
    unittest.main()
