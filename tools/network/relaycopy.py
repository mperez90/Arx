"""Arx · la copia diaria del relevo (0.1.3 · B69).

El relevo saca una vez al día lo que sabe por su cuenta (los nodos con su antigüedad, los casos que comprobó, las fotos
que se están votando, los canales de aviso cifrados, los canarios con eco y el final del registro público) en páginas que
firma con su propia llave. La autoridad las pide y las guarda en `<estado>/copies/`; no las escribe. `authority.py restore`
las lleva a una base nueva, y el relevo comprueba su firma, su fecha y su orden antes de ponerlas.

Una copia que sabe menos que lo que ya hay aquí (la de una base que acaba de empezar) no entra: las guardadas se quedan.

Un fichero por copia, con dos líneas por página: la cabecera firmada y las filas.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import urllib.error

from arx import consensus

HOUR, DAY = 3600, 86400
COPY_EVERY_S, RETRY_S = DAY, HOUR
KEPT = 7
MAX_PAGES = 4096
CTX, ORDER_CTX = "arx-relay-copy-v1", "arx-relay-restore-v1"
COPY_PATH, RESTORE_PATH = "/network/v1/copy", "/network/v1/restore"
SUFFIX = ".copy"
CURSORS = ("nodes", "reports", "votes", "samples")


class Shorter(ValueError):
    """La copia de un relevo que sabe menos que la última guardada."""


def _sha(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _header(line: bytes) -> dict:
    """La cabecera de una página, sin comprobar la firma: para saber qué llave dice que la firmó."""
    head = json.loads(base64.b64decode(json.loads(line)["payload"], validate=True))
    if not isinstance(head, dict):
        raise ValueError("copy page without a header")
    return head


class Reader:
    """Las páginas de una copia, comprobadas según llegan: la firma, las filas y que cada una sigue a la anterior."""

    def __init__(self, net: str, key: str | None = None):
        self.net, self.key, self.id, self.at, self.prev, self.k, self.last = net, key, "", 0, "", 0, False
        self.digests: list[str] = []
        self.rows: dict[str, int] = {}

    def page(self, line: bytes, rows: bytes) -> dict:
        if self.key is None:
            self.key = _header(line).get("key")
        head = consensus.unseal(json.loads(line), str(self.key))
        if not isinstance(head, dict) or head.get("ctx") != CTX or head.get("net") != self.net or self.last \
                or head.get("key") != self.key or head.get("k") != self.k or head.get("prev") != self.prev \
                or head.get("sha256") != _sha(rows) or (self.k and (head["id"], head["at"]) != (self.id, self.at)):
            raise ValueError(f"copy page {self.k} is not the one that follows")
        self.id, self.at, self.last = str(head["id"]), int(head["at"]), head.get("last") is True
        self.prev, self.k = _sha(line), self.k + 1
        self.digests.append(self.prev)
        self.rows[str(head["part"])] = self.rows.get(str(head["part"]), 0) + int(head["n"])
        return head


def read(path: str, net: str, key: str | None = None) -> tuple[Reader, list[tuple[bytes, bytes]]]:
    """Una copia guardada, entera y comprobada."""
    with open(path, "rb") as f:
        lines = f.read().split(b"\n")
    pages = list(zip(lines[0::2], lines[1::2]))
    reader = Reader(net, key)
    for line, rows in pages:
        reader.page(line, rows)
    if not reader.last:
        raise ValueError(f"{path}: incomplete copy")
    return reader, pages


def order(reader: Reader, secret: bytes, now: int, valid_s: int) -> dict:
    """La orden de la maestra: esta copia, página a página, vale para un relevo que ya firma con otra llave."""
    return consensus.seal({"ctx": ORDER_CTX, "kind": "relay-restore", "net": reader.net, "id": reader.id,
                           "key": reader.key, "at": now, "not_after": now + valid_s, "pages": reader.digests}, secret)


class Copies:
    """`post`, el de la autoridad: (dirección, cuerpo) → bytes."""

    def __init__(self, store, public_log, net: str, worker: str, post, secret: bytes | None, pub: str, clock, log):
        self.store, self.public_log, self.net, self.worker, self.post = store, public_log, net, worker, post
        self.secret, self.pub, self.clock, self.log = secret, pub, clock, log
        self.directory = os.path.join(store.directory, "copies")

    def names(self) -> list[str]:
        """Las guardadas, de la más vieja a la más nueva: el nombre empieza por su fecha."""
        try:
            return sorted(n for n in os.listdir(self.directory) if n.endswith(SUFFIX))
        except FileNotFoundError:
            return []

    def _ask(self, path: str, ctx: str, more: dict, page: bytes | None = None) -> bytes:
        request = consensus.seal({"ctx": ctx, "net": self.net, "path": path, "at": int(self.clock()), "node": self.pub,
                                  **more}, self.secret)
        request["node"] = self.pub
        body = json.dumps(request).encode("ascii")
        try:
            return self.post(self.worker + path, body if page is None else body + b"\n" + page)
        except urllib.error.HTTPError as e:
            detail = e.read(200).decode(errors="replace") if e.fp else ""
            e.close()
            raise OSError(f"the relay answered {e.code} {detail}") from None

    # ── sacarla ──────────────────────────────────────────────────────────────
    def daily(self) -> None:
        """Una al día; si no sale, otra vez a la hora. Lo que ya hay guardado no se toca."""
        now, last = int(self.clock()), self.store.meta("copy") or {}
        if not (self.worker and self.secret) or 0 <= now - last.get("at", 0) < COPY_EVERY_S \
                or 0 <= now - last.get("tried", 0) < RETRY_S:
            return
        with self.store.tx():
            self.store.set_meta("copy", {**last, "tried": now})
        try:
            self.take()
        except Shorter as e:
            if str(e) != last.get("refused"):
                self.log(f"relay copy not kept: {e}. The {len(self.names())} copies here stay. If its database is new, "
                         "stop the authority and restore the last one (tools/network/README.md)")
                with self.store.tx():
                    self.store.set_meta("copy", {**last, "tried": now, "refused": str(e)})

    def _knows_less(self, reader: Reader, top: int) -> str:
        """Qué le falta al relevo de lo que ya se sabe aquí, o "". `top`: la última entrada de su registro."""
        had = ((self.store.meta("copy") or {}).get("rows") or {}).get("nodes", 0)
        if had and not reader.rows.get("nodes"):
            return f"the relay has no nodes and the last copy has {had}"
        known = (self.store.one("SELECT MAX(n) AS n FROM log_entries") or {"n": 0})["n"] or 0
        return f"the relay's public log is behind the {known} entries known here" if top < known else ""

    def take(self) -> str:
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        part = os.path.join(self.directory, "next.part")
        reader = Reader(self.net)
        top = 0
        with open(part, "wb") as f:
            while not reader.last:
                if reader.k >= MAX_PAGES:
                    raise ValueError("copy with too many pages")
                line, _, rows = self._ask(COPY_PATH, "arx-copy-v1", {"id": reader.id, "k": reader.k}).partition(b"\n")
                if reader.page(line, rows)["part"] == "log":
                    top = max([top, *(r[0] for r in json.loads(rows))])
                f.write(line + b"\n" + rows + b"\n")
            f.flush()
            os.fsync(f.fileno())
        known = self.store.meta("log_key")
        if known and not str(reader.key).startswith(known):
            raise ValueError("copy signed with another key than the published indexes")
        if (less := self._knows_less(reader, top)):
            os.unlink(part)
            raise Shorter(less)
        name = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(reader.at))}-{reader.id[:8]}{SUFFIX}"
        os.replace(part, os.path.join(self.directory, name))
        folder = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
        with self.store.tx():
            self.store.set_meta("copy", {"at": int(self.clock()), "tried": 0, "name": name, "rows": reader.rows})
        for old in self.names()[:-KEPT]:
            os.unlink(os.path.join(self.directory, old))
        return name

    # ── ponerla ──────────────────────────────────────────────────────────────
    def _after(self, pages: list, key: str) -> dict:
        """El registro posterior a la copia, con la última cabeza que firmó el relevo: su historia sigue donde iba."""
        signed = self.store.meta("log_signed")
        rows = json.loads(pages[-1][1])
        top = rows[-1][0] if rows else 0
        head = consensus.unseal(signed, key) if isinstance(signed, dict) else None
        if not head:
            return {"entries": [], "log": None}
        entries = [[r["n"], r["name"], r["doc"], r["at"]] for r in self.store.all(
            "SELECT n, name, doc, at FROM log_entries WHERE n > ? AND n <= ? ORDER BY n", top, head["n"])]
        if head["n"] > top and [e[0] for e in entries] != list(range(top + 1, head["n"] + 1)):
            raise ValueError(f"the public log is not complete here after entry {top}: give the relay a new signing key and "
                             "restore with an order of the master key (tools/network/README.md)")
        return {"entries": entries, "log": signed}

    def restore(self, name: str = "", order: dict | None = None) -> dict:
        """Lleva una copia (la última, si no se dice cuál) a la base nueva del relevo, y prepara la autoridad para seguir."""
        name = name or (self.names() or [""])[-1]
        if not name or os.path.basename(name) != name:
            raise ValueError(f"no copy to restore in {self.directory}")
        reader, pages = read(os.path.join(self.directory, name), self.net)
        cursor = self.store.meta("cursor") or {}
        floors = {**{k: int(cursor.get(k, 0)) for k in CURSORS}, "canary_hits": int(self.store.meta("canary_cursor") or 0)}
        more = {"floors": floors, **({"order": order} if order else {})}
        same = True                              # ¿firma hoy con la llave de la copia? Lo dice con cada página
        for k, (line, rows) in enumerate(pages):
            last = k == len(pages) - 1
            tail = self._after(pages, str(reader.key)) if last and same else {"entries": []}
            said = json.loads(self._ask(RESTORE_PATH, "arx-restore-v1", {**more, **tail}, line + b"\n" + rows))
            if not isinstance(said, dict) or said.get("ok") is not True or (last and said.get("done") is not True):
                raise ValueError("the relay did not accept it")
            same = said.get("key") == str(reader.key)[:16]
            if said.get("done") is True:
                break
        if not same:
            self.public_log.forget()             # con otra llave empieza otra historia, también para los servidores
        with self.store.tx():                    # esa base no tiene lo publicado: se sube otra vez
            self.store.db.execute("DELETE FROM meta WHERE k LIKE 'relay:%'")
        return {"name": name, "at": reader.at, "rows": reader.rows, "key": reader.key}

    def status(self) -> dict:
        last = self.store.meta("copy") or {}
        return {"last": last.get("name"), "at": last.get("at"), "rows": last.get("rows"), "kept": len(self.names()),
                **({"refused": last["refused"]} if last.get("refused") else {})}
