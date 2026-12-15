"""0.1.2 · canarios (revisión de la pista, H4): los topes del relevo ya no leen las filas del día en cada escritura. Con
las migraciones de verdad (tools/network-worker/migrations) y las sentencias LITERALES de counters.js y canary.js, los
pasos de la máquina virtual de SQLite (≈ filas recorridas; D1 cobra filas leídas) de un tope, de un alta y de la
búsqueda de un disparo no crecen con lo guardado en el día (antes, COUNT(*): miles de pasos por escritura)."""
import glob
import os
import re
import sqlite3
import unittest

os.environ["ARX_LANG"] = "es"
ROOT = os.path.join(os.path.dirname(__file__), "..", "tools", "network-worker")
NOW, DAY = 1_797_000_000, 86400


TAKE = ("INSERT INTO counters (k, n, exp) VALUES (?1, 1, ?3) ON CONFLICT(k) DO UPDATE SET n = n + 1 WHERE n < ?2 "
        "RETURNING n")
LOOKUP = "SELECT pubid, box FROM canary_tokens WHERE tid = ?1 AND exp_day >= ?2"
INSERT = "INSERT INTO canary_tokens (tid, pubid, box, exp_day, born_day) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING"


def _js(path: str) -> str:
    """El fuente del Worker con las cadenas concatenadas unidas (`"…" +` y salto): para buscar la sentencia literal."""
    src = open(os.path.join(ROOT, "src", path), encoding="utf-8").read()
    return re.sub(r'"\s*\+\s*\n\s*"', "", src)


def _db() -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    for f in sorted(glob.glob(os.path.join(ROOT, "migrations", "*.sql"))):
        c.executescript(open(f, encoding="utf-8").read())
    return c


def _steps(c, sql, args) -> int:
    n = [0]
    c.set_progress_handler(lambda: n.__setitem__(0, n[0] + 1) or 0, 1)
    c.execute(sql, args).fetchall()
    c.set_progress_handler(None, 0)
    return n[0]


class Cost(unittest.TestCase):
    # D1 (y node:sqlite) admiten RETURNING; el SQLite del sistema de Rocky 9 (3.34) no: ahí no se puede medir esta
    @unittest.skipUnless(sqlite3.sqlite_version_info >= (3, 35, 0), "SQLite < 3.35 sin RETURNING (el de D1 sí lo tiene)")
    def test_a_capped_counter_costs_the_same_with_100_or_50000_rows(self):
        take = TAKE
        self.assertIn(TAKE, _js("counters.js"))   # la sentencia de verdad, no una copia que pueda divergir
        costs = []
        for n in (100, 50000):
            c = _db()
            c.executemany("INSERT INTO counters VALUES (?, ?, ?)", [(f"csrc:{i:x}:{NOW // DAY}", 3, NOW + DAY)
                                                                    for i in range(n)])
            costs.append(_steps(c, take, (f"cglob:{NOW // DAY}", 5000, NOW + DAY)))
            # el tope: en él, no suma ni devuelve fila
            c.execute("INSERT INTO counters VALUES ('full', 5, ?)", (NOW + DAY,))
            self.assertEqual(c.execute(take, ("full", 5, NOW + DAY)).fetchall(), [])
            self.assertEqual(c.execute("SELECT n FROM counters WHERE k = 'full'").fetchone()[0], 5)
        self.assertLess(costs[1], costs[0] * 2 + 20, costs)

    def test_the_hit_lookup_and_a_new_registration_do_not_scan(self):
        lookup, insert = LOOKUP, INSERT
        self.assertIn(LOOKUP, _js("canary.js"))
        self.assertIn(INSERT, _js("canary.js"))
        costs = []
        for n in (100, 20000):
            c = _db()
            c.executemany("INSERT INTO canary_tokens VALUES (?, ?, 'b', ?, ?)",
                          [(f"{i:064x}", f"{i + 10**9:064x}", NOW // DAY + 400, NOW // DAY) for i in range(n)])
            costs.append(_steps(c, lookup, ("f" * 64, NOW // DAY)) +
                         _steps(c, insert, ("e" * 64, "d" * 64, "b", NOW // DAY + 400, NOW // DAY)))
        self.assertLess(costs[1], costs[0] * 2 + 20, costs)


if __name__ == "__main__":
    unittest.main()
