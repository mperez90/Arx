"""Arx · el registro público de la red, visto desde la autoridad (0.1.3 · B69).

El relevo apunta en una cadena de resúmenes cada índice que la autoridad publica (el feed, los paneles y la foto de
elegibles) y firma la cabeza. La autoridad la repasa una vez por hora: encadena lo nuevo desde donde lo dejó y comprueba
que cada entrada es algo que ella publicó. Una entrada que no salió de aquí quiere decir que alguien más publica con la
llave de la red; una cabeza que no cuadra con la suya (la de un nodo o la de la respuesta del relevo), que hay dos
historias. Lo primero y lo segundo se dicen en el registro y en `authority.py status`; no deciden nada solos.
"""
from __future__ import annotations

import base64
import hashlib
import json

from arx import relaylog

HOUR, DAY = 3600, 86400
AUDIT_EVERY_S = HOUR
PAGES_PER_AUDIT = 16
KEEP_S = 400 * DAY            # como el relevo
SAID_MAX = 512
PARTS = {"network.json": "feed", "network-panels.json": "panels", "network-pool.json": "pool"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS log_mine(doc TEXT PRIMARY KEY, name TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS log_entries(n INTEGER PRIMARY KEY, name TEXT NOT NULL, doc TEXT NOT NULL, at INTEGER NOT NULL,
  h TEXT NOT NULL, foreign_doc INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS log_heads(src TEXT PRIMARY KEY, n INTEGER NOT NULL, head TEXT NOT NULL, at INTEGER NOT NULL);
"""


class PublicLog:
    """`store`, el estado de la autoridad; `src` de una cabeza: `relay` o la llave del nodo que la trajo."""

    def __init__(self, store, net: str, worker: str, get, clock, log):
        self.store, self.net, self.worker, self.get, self.clock, self.log = store, net, worker, get, clock, log
        store.db.executescript(SCHEMA)
        with store.tx():
            if store.meta("log_since") is None:      # lo publicado antes de llevar esta cuenta no se juzga
                store.set_meta("log_since", int(clock()))

    # ── lo que sale de aquí ──────────────────────────────────────────────────
    def published(self, name: str, data: bytes) -> None:
        """Antes de subir un índice: su resumen, el mismo que apuntará el relevo."""
        part = PARTS.get(name)
        if part:
            doc = hashlib.sha256(base64.b64decode(json.loads(data)[part]["payload"])).hexdigest()
            with self.store.tx():
                self.store.db.execute("INSERT INTO log_mine(doc, name, at) VALUES(?, ?, ?) ON CONFLICT(doc) DO UPDATE SET "
                                      "at = excluded.at", (doc, name, int(self.clock())))

    def answered(self, name: str, said) -> bool:
        """Lo que el relevo dijo de un índice. False si aún no lo sostiene entero: se vuelve a subir al ciclo siguiente
        (sus datos se completan solos: una ronda de drand que no pudo bajar, un voto que está entrando)."""
        if not isinstance(said, dict):               # un relevo sin segunda firma
            return True
        self.head("relay", said.get("n"), said.get("head"))
        if said.get("ok") is not True:
            self.log(f"{name}: the relay does not back it ({str(said.get('why') or '?')[:80]}): servers that need two "
                     "signatures keep the previous one")
            return False
        if said.get("out"):
            self.log(f"{name}: the relay leaves out {said['out']} case(s) that its own data does not back")
        return not said.get("pending") and not said.get("out")

    def head(self, src: str, n, head) -> None:
        """La última cabeza que alguien dice ver. Se coteja en el repaso, cuando esa entrada ya está aquí."""
        if type(n) is int and 0 < n < 2**48 and relaylog._hex64(head):
            self.store.db.execute("INSERT INTO log_heads(src, n, head, at) VALUES(?, ?, ?, ?) ON CONFLICT(src) DO UPDATE "
                                  "SET n = excluded.n, head = excluded.head, at = excluded.at",
                                  (src, n, head, int(self.clock())))

    # ── el repaso ────────────────────────────────────────────────────────────
    def audit(self) -> None:
        now = int(self.clock())
        top = self.store.one("SELECT MAX(n) FROM log_heads WHERE src = 'relay'")[0]
        if not self.worker or top is None or 0 <= now - int(self.store.meta("log_audit") or 0) < AUDIT_EVERY_S:
            return
        for _ in range(PAGES_PER_AUDIT):
            last = self.store.one("SELECT n, h FROM log_entries ORDER BY n DESC LIMIT 1")
            n0, h0 = (last["n"], last["h"]) if last else (0, relaylog.genesis(self.net))
            if n0 >= top:
                break
            k = n0 // relaylog.PAGE + 1
            page = json.loads(self.get(f"{self.worker}/vaccines/network-log-{k}.json"))
            rows = [e for e in page["entries"] if e[0] > n0]
            heads = relaylog.walk(n0, h0, rows) if page.get("net") == self.net and page.get("page") == k else None
            if heads is None:
                raise ValueError(f"public log page {k} does not follow entry {n0}")
            if not rows:
                break
            self._store(rows, heads)
        with self.store.tx():
            self.store.set_meta("log_audit", now)
        self._say()

    def _store(self, rows: list, heads: dict) -> None:
        since = int(self.store.meta("log_since"))
        with self.store.tx():
            for n, name, doc, at in rows:
                mine = self.store.one("SELECT 1 FROM log_mine WHERE doc = ? AND name = ?", doc, name)
                self.store.db.execute("INSERT INTO log_entries(n, name, doc, at, h, foreign_doc) VALUES(?, ?, ?, ?, ?, ?)",
                                      (n, name, doc, at, heads[n], int(not mine and at >= since)))

    def _other(self) -> list:
        """Las cabezas que no cuadran con la cadena de aquí, con cuántos las traen."""
        return self.store.all("SELECT l.n AS n, l.head AS head, COUNT(*) AS seen, MAX(l.src = 'relay') AS relay "
                              "FROM log_heads l JOIN log_entries e ON e.n = l.n WHERE e.h <> l.head "
                              "GROUP BY l.n, l.head ORDER BY relay DESC, seen DESC, n LIMIT 16")

    def _say(self) -> None:
        said = self.store.meta("log_said") or []
        new = []
        for r in self.store.all("SELECT * FROM log_entries WHERE foreign_doc = 1 ORDER BY n DESC LIMIT 16"):
            if (key := f"doc:{r['n']}:{r['doc'][:16]}") not in said:
                new.append(key)
                self.log(f"ALERT public log entry {r['n']} ({r['name']}, {r['doc'][:16]}) was not published by this "
                         "authority: someone else holds the network key, or this state was restored from a copy. If it "
                         "was not restored, revoke the network key (feed.py revocations --revoke-network-key)")
        for r in self._other():
            if (key := f"head:{r['n']}:{r['head'][:16]}") not in said:
                new.append(key)
                who = "the relay" if r["relay"] else f"{r['seen']} node(s)"
                self.log(f"ALERT public log: {who} saw another history at entry {r['n']} ({r['head'][:16]})")
        if new:
            with self.store.tx():
                self.store.set_meta("log_said", [*said, *new][-SAID_MAX:])

    # ── para enseñar y para limpiar ──────────────────────────────────────────
    def status(self) -> dict:
        last = self.store.one("SELECT n, h FROM log_entries ORDER BY n DESC LIMIT 1")
        return {"entry": last["n"] if last else None, "head": last["h"] if last else None,
                "checked": self.store.meta("log_audit"),
                "not_ours": [r["n"] for r in self.store.all("SELECT n FROM log_entries WHERE foreign_doc = 1 "
                                                            "ORDER BY n DESC LIMIT 16")],
                "other_histories": [{"n": r["n"], "head": r["head"], "seen_by": "relay" if r["relay"] else r["seen"]}
                                    for r in self._other()]}

    def purge(self, db, now: int) -> None:
        db.execute("DELETE FROM log_mine WHERE at < ?", (now - KEEP_S,))
        db.execute("DELETE FROM log_heads WHERE at < ?", (now - 30 * DAY,))
        db.execute("DELETE FROM log_entries WHERE at < ? AND n < (SELECT MAX(n) FROM log_entries)", (now - KEEP_S,))

    def forget(self) -> None:
        """Tras rehacer la base del relevo (llave nueva del relevo): su registro empieza de cero, y aquí también."""
        with self.store.tx():
            for table in ("log_entries", "log_heads"):
                self.store.db.execute(f"DELETE FROM {table}")  # noqa: S608
            self.store.set_meta("log_audit", 0)
