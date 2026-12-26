"""Arx · fsseal: una llave por línea para el registro, y la regla de su retención (0.1.3)

El registro (logchain) sella cada línea con la llave de su época. Aquí cada línea lleva además un sello `fs` con una
llave que solo sirve para ella y que ya no existe cuando la línea sale:

  · Las llaves son las hojas de un árbol binario de altura DEPTH (Marson y Poettering): cada nodo da sus dos hijos con
    HMAC-SHA256. De un nodo salen todas las hojas de debajo; de una hoja no sale ninguna otra.
  · Se guarda solo la frontera: los nodos que cubren las hojas que quedan por gastar (como mucho DEPTH). Una hoja gastada
    no se puede volver a sacar de ella.
  · Quien guardó fuera una frontera anterior comprueba cualquier línea posterior sin recorrer las de en medio: no hay
    épocas ni tope de pasos.

La hoja se gasta ANTES de entregar el sello: primero va a disco el estado (la frontera ya avanzada y el lote pendiente:
sus números y sus cabezas) y después se escribe la línea. La confirmación va dentro del estado del sello siguiente. Un
corte en cualquier punto deja una línea sellada, o un lote pendiente que la línea siguiente nombra; nunca una hoja que
se pueda usar otra vez. La misma petición repetida devuelve los mismos sellos.

En el sello de la línea (junto a `seq`, `prev`, `mac`):
  fs         HMAC con la hoja de la línea, de todo menos `mac` y el propio `fs` (`mac` cubre también `fs`)
  fs_off     lo que la hoja va por delante del número de línea (hoja = seq + 1 + fs_off); falta si es 0
  fs_tree    en la primera línea de un árbol: su nombre (nada secreto)
  fs_lost    cuántas líneas selladas no llegaron al registro (un corte entre el sello y la línea)
  fs_bound   ata un tramo que un Arx anterior escribió sin `fs`: {from, to, n, prev, leaf, lost, mac}, con `mac` hecho
             con la primera hoja sin gastar. Solo se puede atar mientras las hojas de ese tramo sigan sin gastar.

Este módulo no toca ficheros: el árbol entra y sale en bytes (Tree.load, Tree.dump) y los escribe logchain, que lleva las
llaves del registro (en el gate si lo hay).
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from datetime import datetime

DEPTH = 40                       # 2^40 líneas: con mil por segundo, más de 30 años
TOP = 1 << DEPTH
LEFT, RIGHT = b"arx-fs-left", b"arx-fs-right"
FIELDS = ("fs", "fs_off", "fs_tree", "fs_lost", "fs_bound")
MAX_LOST = 512                   # un lote no pasa de esto (logchain._items): un corte no pierde más
TAMPER, RESTART, GAP, BOUND, RULE = ("log_tamper", "log_chain_restart", "log_seal_gap", "log_seal_bound",
                                     "log_keep_rule")

MAGIC = b"ARXT"
VERSION = 1
SECTOR = 512                     # lo que un disco escribe entero o no escribe
LOW = 10                         # alturas del primer sector: las que cambian con cada línea
HIGH = (DEPTH - LOW) // 2
REST = 3 * SECTOR
FILE_MIN = 4096
_HEAD = struct.Struct(">4sBB2xQ16s8sq32sI32sQqQ")
_REST = struct.Struct(">QIIQ32s32s")
_JOIN = 1


class Refused(Exception):
    """The sealer does not seal this request (why: what the caller has to say first)."""

    def __init__(self, why: str, **fields):
        super().__init__(why)
        self.why, self.fields = why, fields


def _sum(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()[:8]


def _child(node: bytes, bit: int) -> bytes:
    return hmac.digest(node, RIGHT if bit else LEFT, "sha256")


def tree_id(seed: bytes) -> str:
    """El nombre de un árbol: sale de su semilla y no dice nada de ella."""
    return hashlib.sha256(b"arx-fs-tree" + seed).hexdigest()[:16]


def _start(n: int, h: int) -> int:
    """La primera hoja del nodo de altura `h` en la frontera que empieza en `n`."""
    m = TOP - n
    return TOP - ((m >> h) << h)


def _heights(n: int, lo: int = 0, hi: int = DEPTH) -> list[int]:
    m = TOP - n
    return [h for h in range(lo, hi) if m >> h & 1]


class Frontier:
    """Los nodos que cubren las hojas [n, 2^DEPTH): uno por cada bit a 1 de lo que queda, el más bajo a la izquierda."""

    def __init__(self, n: int, nodes: dict[int, bytes]):
        if not 1 <= n < TOP or sorted(nodes) != _heights(n) or any(len(v) != 32 for v in nodes.values()):
            raise ValueError("frontier")
        self.n = n
        self.nodes = dict(nodes)

    @classmethod
    def from_seed(cls, seed: bytes) -> "Frontier":
        """Un árbol recién hecho, desde la hoja 1 (la 0 no se usa: así la raíz nunca se guarda)."""
        nodes = {}
        node = seed
        for h in range(DEPTH - 1, -1, -1):
            nodes[h] = _child(node, 1)
            node = _child(node, 0)
        return cls(1, nodes)

    @classmethod
    def gather(cls, n: int, have: list[tuple[int, int, bytes]]) -> "Frontier | None":
        """La frontera desde `n` con nodos sueltos (altura, primera hoja, nodo) de dos escrituras seguidas: cada uno que
        haga falta, tal cual o sacado de uno que lo cubre. None si falta alguno."""
        nodes = {}
        for h in _heights(n):
            s = _start(n, h)
            over = [x for x in have if x[0] >= h and x[1] <= s < x[1] + (1 << x[0])]
            if not over:
                return None
            hh, ss, node = min(over)
            nodes[h] = _down(node, hh, s - ss, h)
        return cls(n, nodes)

    def key(self, i: int) -> bytes | None:
        """La llave de la hoja `i` sin mover la frontera; None si ya se gastó o no existe."""
        if not self.n <= i < TOP:
            return None
        for h in self.nodes:                # de abajo arriba: el primero que la alcanza
            s = _start(self.n, h)
            if s <= i < s + (1 << h):
                return _down(self.nodes[h], h, i - s, 0)
        return None

    def seek(self, n: int) -> None:
        """La frontera pasa a empezar en `n`: de lo anterior no queda nada."""
        if n == self.n:
            return
        if not self.n < n < TOP:
            raise ValueError("backwards" if n < self.n else "exhausted")
        same = ((TOP - self.n) ^ (TOP - n)).bit_length()   # de esta altura para arriba no cambia ninguno
        have = [(h, _start(self.n, h), v) for h, v in self.nodes.items() if h < same]
        nodes = {}
        for h in _heights(n, 0, same):
            s = _start(n, h)
            hh, ss, node = next(x for x in have if x[1] <= s < x[1] + (1 << x[0]))
            nodes[h] = _down(node, hh, s - ss, h)
        self.nodes = {**nodes, **{h: v for h, v in self.nodes.items() if h >= same}}
        self.n = n

    def copy(self) -> "Frontier":
        return Frontier(self.n, self.nodes)

    def dumps(self) -> str:
        """Para guardarla fuera (testigo, ancla): texto hexadecimal, `n` y los nodos de abajo arriba."""
        return (self.n.to_bytes(8, "big") + b"".join(self.nodes[h] for h in sorted(self.nodes))).hex()

    @classmethod
    def loads(cls, text: str) -> "Frontier":
        raw = bytes.fromhex(text)
        n = int.from_bytes(raw[:8], "big")
        hs = _heights(n) if 1 <= n < TOP else []
        if not hs or len(raw) != 8 + 32 * len(hs):
            raise ValueError("frontier")
        return cls(n, {h: raw[8 + 32 * i:40 + 32 * i] for i, h in enumerate(hs)})


def _down(node: bytes, h: int, off: int, to: int) -> bytes:
    """Del nodo de altura `h`, el de altura `to` que empieza `off` hojas más allá."""
    for level in range(h - 1, to - 1, -1):
        node = _child(node, off >> level & 1)
    return node


# ── el árbol con su estado ───────────────────────────────────────────────────
class Tree:
    """La frontera, dónde va el registro y el último lote sellado (pendiente hasta que otro lo confirma)."""

    def __init__(self, tid: str, cid: str, front: Frontier, seq: int, head: str):
        self.tid, self.cid, self.front = tid, cid, front
        self.seq, self.head = seq, head      # lo último confirmado: la línea que iba delante del lote pendiente
        self.off = 0                         # hoja - (seq + 1)
        self.mark_at = -1                    # la línea que lleva `fs_tree`
        self.join = False                    # el lote pendiente es de antes de cambiar la llave: el siguiente se le suma
        self.count, self.last = 0, head      # el lote pendiente: cuántas y la cabeza de la última
        self.pairs: list[tuple[str, str]] = []    # (fs, cabeza) de cada una; vacío si no se pudieron leer
        self.req, self.lost, self.leaf = 0, 0, 0  # de la última petición: cuántas pidió, y lo que dijo su primera línea
        self.digest = self.bound = bytes(32)

    @classmethod
    def new(cls, seed: bytes, cid: str, seq: int, head: str) -> "Tree":
        return cls(tree_id(seed), cid, Frontier.from_seed(seed), seq, head)

    def after_rekey(self, seed: bytes) -> "Tree":
        """El árbol que sigue a este cuando cambia la llave del registro: hereda lo confirmado y lo pendiente, que aún
        no se escribió (la línea que lo dice y la siguiente salen juntas)."""
        t = Tree.new(seed, self.cid, self.seq, self.head)
        t.count, t.last, t.pairs, t.join = self.count, self.last, list(self.pairs), True
        return t

    # ── en bytes ─────────────────────────────────────────────────────────────
    def dump(self) -> bytes:
        """Tres sectores con los nodos por alturas y, detrás, el lote. Los dos de las alturas grandes salen idénticos
        mientras no cambien (una vez cada 2^LOW líneas)."""
        n = self.front.n
        head = _HEAD.pack(MAGIC, VERSION, _JOIN if self.join else 0, n, bytes.fromhex(self.cid),
                          bytes.fromhex(self.tid), self.seq, bytes.fromhex(self.head), self.count,
                          bytes.fromhex(self.last), self.off, self.mark_at, self.lost) + self._nodes(0, LOW)
        head = head.ljust(SECTOR - 8, b"\0")
        out = head + _sum(head)
        high = TOP - ((TOP - n) >> LOW << LOW)
        for lo in (LOW, LOW + HIGH):
            part = (high.to_bytes(8, "big") + self._nodes(lo, lo + HIGH)).ljust(SECTOR - 8, b"\0")
            out += part + _sum(part)
        rest = _REST.pack(n, len(self.pairs), self.req, self.leaf, self.digest, self.bound) + \
            b"".join(bytes.fromhex(a) + bytes.fromhex(b) for a, b in self.pairs)
        return (out + rest + _sum(rest)).ljust(FILE_MIN, b"\0")

    def _nodes(self, lo: int, hi: int) -> bytes:
        return b"".join(self.front.nodes.get(h) or bytes(32) for h in range(lo, hi))

    @classmethod
    def load(cls, data: bytes) -> "Tree | None":
        """None si el fichero no se puede leer como un árbol entero. Un corte a mitad de una escritura deja el primer
        sector de antes o el de después, y con los otros dos se rehace la frontera de ese momento."""
        head = data[:SECTOR]
        if len(data) < FILE_MIN or head[:4] != MAGIC or head[4] != VERSION or _sum(head[:-8]) != head[-8:]:
            return None
        _m, _v, flags, n, cid, tid, seq, hd, count, last, off, mark_at, lost = _HEAD.unpack_from(head)
        if not 1 <= n < TOP:
            return None
        low = {h: head[_HEAD.size + 32 * h:_HEAD.size + 32 * h + 32] for h in _heights(n, 0, LOW)}
        high = []                            # (desde qué hoja, sus nodos) de cada uno de los otros dos
        for i, lo in enumerate((LOW, LOW + HIGH)):
            part = data[SECTOR * (i + 1):SECTOR * (i + 2)]
            at = int.from_bytes(part[:8], "big")
            if _sum(part[:-8]) != part[-8:] or not 0 <= at <= TOP:
                continue
            high.append((at, {h: part[8 + 32 * (h - lo):40 + 32 * (h - lo)] for h in _heights(at, lo, lo + HIGH)}))
        if [at for at, _p in high] == [_start(n, LOW)] * 2:       # los tres, de la misma escritura
            front = Frontier(n, {**low, **high[0][1], **high[1][1]})
        else:
            front = Frontier.gather(n, [(h, _start(n, h), v) for h, v in low.items()] +
                                    [(h, _start(at, h), v) for at, part in high for h, v in part.items()])
        if front is None:
            return None
        t = cls(tid.hex(), cid.hex(), front, seq, hd.hex())
        t.join, t.count, t.last, t.off, t.mark_at = bool(flags & _JOIN), count, last.hex(), off, mark_at
        t.lost = lost
        rn, total, req, leaf, digest, bound = _REST.unpack_from(data, REST)
        end = REST + _REST.size + 64 * total
        if rn == n and total <= 2 * MAX_LOST and len(data) >= end + 8 and _sum(data[REST:end]) == data[end:end + 8]:
            raw = data[REST + _REST.size:end]
            t.pairs = [(raw[i:i + 32].hex(), raw[i + 32:i + 64].hex()) for i in range(0, len(raw), 64)]
            t.req, t.leaf, t.digest, t.bound = req, leaf, digest, bound
        return t

    # ── lo que se puede decir (nada secreto) ─────────────────────────────────
    def info(self) -> dict:
        return {"n": self.front.n, "tid": self.tid, "cid": self.cid, "seq": self.seq, "head": self.head,
                "count": self.count, "last": self.last, "heads": [h for _f, h in self.pairs][:MAX_LOST],
                "off": self.off, "lost": self.lost}

    def settle(self, seq: int, head: str) -> bool:
        """La parada limpia: lo pendiente ya está escrito. ¿Cambió algo?"""
        if not self.count or relation(self.info(), seq, head) != ("ok", 0):
            return False
        self.seq, self.head, self.count, self.last, self.join = seq, head, 0, head, False
        self.pairs, self.req, self.digest = [], 0, bytes(32)
        return True


def relation(info: dict, seq: int, head: str) -> tuple[str, int]:
    """Dónde está el registro (su última línea sellada) respecto a lo que el árbol selló:
      ok      es lo último sellado
      gap     faltan líneas del lote pendiente (cuántas): un corte entre el sello y la línea
      behind  faltan líneas que ya estaban confirmadas (cuántas), o la que hay es otra
      ahead   hay líneas de después sin `fs` (un Arx anterior); el número, las del lote que no llegaron"""
    base, count = info["seq"], info["count"]
    if (seq, head) == (base + count, info["last"]):
        return "ok", 0
    if (seq, head) == (base, info["head"]):
        return "gap", count + info["lost"]     # no llegó nada de aquel lote, ni su primera línea, que decía lo de antes
    if base < seq < base + count and info["heads"][seq - base - 1:seq - base] == [head]:
        return "gap", base + count - seq
    if seq > base:
        return "ahead", count
    return "behind", max(0, base + count - seq)


def digest(cid: str, ep: int, seq: int, head: str, kd2, items: list) -> bytes:
    from arx.modules import logchain
    return hashlib.sha256(logchain.canonical({"q": [cid, ep, seq, head, kd2, [[e, x] for e, x in items]]})).digest()


def line_seal(leaf: bytes, body: dict) -> str:
    """El `fs` de una línea: todo menos sus dos sellos."""
    from arx.modules import logchain
    chain = {k: v for k, v in body[logchain.FIELD].items() if k not in ("fs", "mac")}
    return hmac.new(leaf, logchain.canonical({**body, logchain.FIELD: chain}), hashlib.sha256).hexdigest()


def _bound_seal(leaf: bytes, cid: str, b: dict) -> str:
    from arx.modules import logchain
    return hmac.new(leaf, logchain.canonical({"fs_bound": {k: b[k] for k in ("from", "to", "n", "prev", "leaf", "lost")},
                                              "id": cid}), hashlib.sha256).hexdigest()


def _is_bound(b) -> bool:
    return isinstance(b, dict) and all(type(b.get(k)) is int for k in ("from", "to", "n")) and \
        isinstance(b.get("prev"), str)


def seal(tree: Tree | None, seed: bytes, cid: str, ep: int, key: bytes, st: dict, items: list) \
        -> tuple[Tree, list[dict], bool]:
    """Los sellos de estas líneas (las siguientes a `st`: seq, head, kd2) y el árbol que queda. El tercer valor dice si el
    árbol cambió: entonces hay que guardarlo ANTES de entregar los sellos. `seed`, por si hace falta un árbol nuevo.
    Refused si la primera línea no dice lo que falta."""
    seq, head = st["seq"], st["head"]
    kd2 = st.get("kd2") if isinstance(st.get("kd2"), int) else None
    dig = digest(cid, ep, seq, head, kd2, items)
    if tree is not None and tree.cid == cid and tree.digest == dig and tree.req == len(items):
        old = tree.pairs[-tree.req:]           # la misma petición: los mismos sellos, sin gastar nada
        chains, _p, _l = _bodies(tree, ep, key, st, items, [f for f, _h in old])
        return tree, chains, False
    first = items[0][0].get("kind")
    ask = (items[0][1] or {}).get("fs_bound")
    lost = 0
    if tree is None or tree.cid != cid:
        if ask is not None:
            raise Refused("fs_bound")
        tree = Tree.new(seed, cid, seq, head)
    else:
        rel, lost = relation(tree.info(), seq, head)
        if rel == "gap" and first not in (GAP, TAMPER, RESTART) or rel == "behind" and first != TAMPER or \
                rel == "ahead" and ask is None and first != TAMPER:
            raise Refused("fs_" + rel, lost=lost)
        if ask is not None:
            # atar un tramo sin `fs`: solo desde donde quedó este árbol, cuyas hojas siguientes siguen sin gastar
            at = ask.get("from", 0) - 1 if _is_bound(ask) else None
            known = {tree.seq: tree.head, **{tree.seq + 1 + i: h for i, (_f, h) in enumerate(tree.pairs)}}
            if tree.count and not tree.pairs:
                known[tree.seq + tree.count] = tree.last
            if rel != "ahead" or first != BOUND or known.get(at) != ask["prev"] or ask["to"] != seq or \
                    not 1 <= ask["n"] <= seq - at:
                raise Refused("fs_bound")
            lost = tree.seq + tree.count - at + (tree.lost if at == tree.seq and tree.count else 0)
        if not (tree.join and rel == "ok"):
            tree.seq, tree.head, tree.count, tree.pairs = seq, head, 0, []
    tree.leaf, tree.bound = 0, bytes(32)
    if ask is not None:
        tree.leaf = tree.front.n
        b = {**ask, "leaf": tree.leaf, "lost": lost}
        tree.bound = bytes.fromhex(_bound_seal(tree.front.key(tree.leaf), cid, b))
        tree.front.seek(tree.leaf + 1)
    tree.front.seek(max(tree.front.n, seq + 2 + tree.off))
    tree.off = tree.front.n - (seq + 2)
    if tree.mark_at < 0 or tree.mark_at > seq:
        tree.mark_at = seq + 1
    tree.lost = lost
    chains, pairs, end = _bodies(tree, ep, key, st, items, None)
    tree.front.seek(end)
    tree.pairs = tree.pairs + pairs
    tree.count += len(items)
    tree.last, tree.req, tree.digest, tree.join = pairs[-1][1], len(items), dig, False
    return tree, chains, True


def _bodies(tree: Tree, ep: int, key: bytes, st: dict, items: list, seals: list | None):
    """Las cadenas de estas líneas, con los sellos ya hechos (`seals`) o con las hojas de la frontera."""
    from arx.modules import logchain
    st = {k: st[k] for k in ("seq", "head", "kd2") if k in st}
    out, pairs = [], []
    leaf = st["seq"] + 2 + tree.off
    for i, (entry, extra) in enumerate(items):
        more = dict(extra or {})
        if tree.off:
            more["fs_off"] = tree.off
        if i == 0:
            if tree.mark_at == st["seq"] + 1:
                more["fs_tree"] = tree.tid
                more.setdefault("unsealed", {})    # la conserva la compactación de cualquier Arx (logchain.keeps)
            if tree.lost and "fs_bound" not in more:
                more["fs_lost"] = tree.lost
            if "fs_bound" in more:
                more["fs_bound"] = {**more["fs_bound"], "leaf": tree.leaf, "lost": tree.lost, "mac": tree.bound.hex()}
        k = (lambda body, at=leaf + i: line_seal(tree.front.key(at), body)) if seals is None else \
            (lambda body, s=seals[i]: s)
        body = logchain._seal_body(entry, st, (ep, key), more, fs=k)
        out.append(body[logchain.FIELD])
        pairs.append((body[logchain.FIELD]["fs"], st["head"]))
    return out, pairs, leaf + len(items)


# ── verificar ────────────────────────────────────────────────────────────────
class Judge:
    """Sigue los `fs` de una cadena línea a línea. Sin frontera mira que cuadren entre ellos (los números no vuelven
    atrás, un árbol solo cambia con la llave, lo que falta está dicho); con una, además, cada sello."""

    def __init__(self, front: Frontier | None = None, tid: str | None = None, state: dict | None = None):
        s = state or {}
        self.front, self.want_tid = front, tid
        self.later: dict[str, Frontier] = {}                         # la frontera de un árbol que aún no ha empezado
        self.began = bool(s.get("began"))                            # ya se comprobó una línea con esta frontera
        self.tid = s.get("tid")
        self.off = s.get("off")
        self.last = tuple(s["last"]) if s.get("last") else None      # (seq, cabeza) de la última línea con `fs`
        self.open = tuple(s["open"]) if s.get("open") else None      # (seq, prev) de la primera sin `fs` después
        self.n_open = int(s.get("n_open") or 0)
        self.loose = bool(s.get("loose"))                            # la compactación quitó líneas entre medias
        self.rekeyed = bool(s.get("rekeyed"))
        self.dead = bool(s.get("dead"))                              # ya falló: no se repite en cada línea
        self.checked = int(s.get("checked") or 0)
        self.doubt = s.get("doubt")          # sin saber aún de qué árbol son: la primera línea que no casa con la frontera
        self.first = s.get("first")          # la primera línea con sello propio
        self.notes: list[dict] = []

    def state(self) -> dict:
        return {"tid": self.tid, "off": self.off, "last": self.last, "open": self.open, "n_open": self.n_open,
                "loose": self.loose, "rekeyed": self.rekeyed, "dead": self.dead, "checked": self.checked,
                "doubt": self.doubt, "first": self.first, "began": self.began}

    def restart(self, cid: str | None = None) -> None:
        """El principio de una cadena (`cid`): nada de lo leído vale para ella, salvo la frontera si es suya."""
        mine = self.front is not None and self.cid in (None, cid)
        self.__init__(self.front if mine else None, self.want_tid if mine else None)
        self.cid = cid

    def skip(self) -> None:
        """Faltan líneas y ya está dicho (un hueco del testigo): lo que diga la siguiente se toma como es; su sello, no."""
        self.last, self.open, self.n_open, self.off, self.loose = None, None, 0, None, True

    def finish(self) -> str | None:
        """Al terminar de leer: si nunca se supo de qué árbol eran unas líneas que no casan, son de este."""
        if self.doubt is None or self.tid is not None:
            return None
        from arx.i18n import tr
        self.doubt = None
        return tr("the per-line seal does not match (the line is not the one Arx wrote)")

    def line(self, obj: dict, chain: dict, head: str, jump: bool = False) -> str | None:
        """Una línea sellada que ya encadena. Devuelve qué no cuadra, o None."""
        from arx.i18n import tr
        seq, kind = chain["seq"], obj.get("kind")
        self.loose = self.loose or jump
        fs = chain.get("fs")
        if fs is None:
            if any(k in chain for k in FIELDS):
                return tr("part of the per-line seal is missing")
            if self.tid is not None or self.last is not None:
                self.open = self.open or (seq, chain.get("prev"))
                self.n_open += 1
            self.rekeyed = self.rekeyed or kind == "log_rekey"
            return None
        bad = self._fields(seq, chain, kind)
        self.first = seq if self.first is None else self.first
        if bad is None and not self._sealed(obj, chain, seq):
            self.dead = True
            bad = tr("the per-line seal does not match (the line is not the one Arx wrote)")
        self.last, self.open, self.n_open, self.loose = (seq, head), None, 0, False
        self.off = chain.get("fs_off", 0) if type(chain.get("fs_off", 0)) is int else self.off
        self.rekeyed = kind == "log_rekey"
        return bad

    def _fields(self, seq: int, chain: dict, kind) -> str | None:
        from arx.i18n import tr
        off, lost, tid, b = chain.get("fs_off", 0), chain.get("fs_lost", 0), chain.get("fs_tree"), chain.get("fs_bound")
        if type(off) is not int or off < 0 or type(lost) is not int or lost < 0 or not isinstance(chain["fs"], str) or \
                not (tid is None or isinstance(tid, str)):
            return tr("the per-line seal is not readable")
        bad = None
        if tid is not None and tid != self.tid:
            if self.tid is not None and not self.rekeyed:
                bad = tr("the per-line keys were replaced without the line that says so")
            self.tid, self.off, self.dead, self.doubt = tid, None, False, None
            if tid in self.later:
                self.front, self.want_tid, self.began = self.later.pop(tid), tid, False
        if b is not None:
            bad = bad or self._bound(seq, b)
            lost = max(lost, b["lost"]) if isinstance(b, dict) and type(b.get("lost")) is int else lost
        elif self.open is not None and kind != TAMPER:
            bad = bad or tr("{n} line(s) without a per-line seal are not bound to the chain", n=self.n_open)
        # con líneas de menos entre medias (compactadas), también falta la que decía lo que no llegó al fichero
        if self.off is not None and off != self.off and not self.off < off <= (off if self.loose else self.off + lost):
            bad = bad or tr("the per-line keys do not follow (from {a} to {b})", a=self.off, b=off)
        if lost and kind != TAMPER:
            if lost > MAX_LOST:
                bad = bad or tr("{n} sealed line(s) are missing", n=lost)
            self.notes.append({"seq": seq, "lost": lost})
        return bad

    def _bound(self, seq: int, b) -> str | None:
        from arx.i18n import tr
        whole = _is_bound(b) and type(b.get("leaf")) is int and type(b.get("lost")) is int and isinstance(b.get("mac"), str)
        want = (self.last[0] + 1, self.last[1]) if self.last is not None else None
        if not whole or b["to"] != seq - 1 or not 0 <= b["lost"] <= MAX_LOST or \
                (not self.loose and want is not None and ((b["from"], b["prev"]) != want or b["n"] != self.n_open)) or \
                (self.off is not None and not 0 <= b["leaf"] - (b["from"] + 1 + self.off + b["lost"]) <=
                 (b["leaf"] if self.loose else 0)):
            return tr("the lines bound without a per-line seal are not the ones there are")
        self.notes.append({"seq": seq, "bound": b["n"], "from": b["from"], "to": b["to"]})
        if self._mine() and not self.dead and b["leaf"] >= self.front.n:
            key = self.front.key(b["leaf"])
            if key is None or not hmac.compare_digest(_bound_seal(key, self.cid or "", b), b["mac"]):
                self.dead = True
                return tr("the binding of the lines without a per-line seal does not match")
            self.front.seek(b["leaf"] + 1)
        return None

    cid: str | None = None       # la cadena que se está leyendo (la pone quien verifica)

    def _mine(self) -> bool:
        """¿La frontera es del árbol de estas líneas? (Tras una llave nueva puede ser de uno posterior.)"""
        return self.front is not None and (self.tid is None or self.want_tid in (None, self.tid))

    def _sealed(self, obj: dict, chain: dict, seq: int) -> bool:
        """¿Cuadra el sello? Lo anterior a la frontera no se puede comprobar con ella: cuenta como que sí."""
        if type(chain.get("fs_off", 0)) is not int:
            return True
        leaf = seq + 1 + chain.get("fs_off", 0)
        for tid, front in self.later.items() if self.loose else ():
            # la línea que empezó este otro árbol se perdió en un hueco: si el sello es suyo, es el de ahora
            key = front.key(leaf)
            if key is not None and hmac.compare_digest(line_seal(key, obj), str(chain["fs"])):
                self.front, self.want_tid, self.tid, self.dead = self.later.pop(tid), tid, tid, False
                break
        if not self._mine() or self.dead:
            return True
        if leaf < self.front.n:
            return not self.began                # ya empezada, una hoja no vuelve atrás
        key = self.front.key(leaf)
        if key is None or not hmac.compare_digest(line_seal(key, obj), str(chain["fs"])):
            if self.tid is None and not self.began:
                self.doubt = seq if self.doubt is None else self.doubt
                return True
            return False
        if self.doubt is not None:
            self.doubt = None
            return False
        if leaf + 1 < TOP:
            self.front.seek(leaf + 1)
        self.checked += 1
        self.began = True
        return True


# ── la regla de la retención ─────────────────────────────────────────────────
RULE_DEFAULT = {"files": 12, "bytes": 256 << 20, "days": 0}     # days 0: nada se borra por edad
YOUNG_S = 30 * 86400             # una rebaja de la regla no alcanza a lo que tiene menos de esto
CLOCK_SLACK_S = 600
WHYS = ("age", "count", "space", "full")


def clean_rule(r) -> dict | None:
    if not isinstance(r, dict) or any(type(r.get(k)) is not int or r[k] < 0 for k in RULE_DEFAULT) or r["files"] < 1:
        return None
    return {k: r[k] for k in RULE_DEFAULT}


def _days(r: dict) -> float:
    return r["days"] or float("inf")


def lowered(old: dict, new: dict) -> bool:
    """¿Guarda la regla nueva menos que la de antes en algo?"""
    return new["files"] < old["files"] or new["bytes"] < old["bytes"] or _days(new) < _days(old)


def widest(rules: list[dict]) -> dict:
    """Lo que más guarda de cada una."""
    days = max(_days(r) for r in rules)
    return {"files": max(r["files"] for r in rules), "bytes": max(r["bytes"] for r in rules),
            "days": 0 if days == float("inf") else int(days)}


def change_rule(held: dict | None, rule: dict, now: float) -> dict:
    """La regla en uso ({now, past: [[regla, hasta cuándo cuenta]]}) tras cambiarla por `rule`."""
    past = [p for p in (held or {}).get("past") or [] if p[1] > now]
    old = (held or {}).get("now")
    if old is not None and lowered(old, rule):
        past.append([old, now + YOUNG_S])
    return {"now": rule, "past": past[-16:]}


def due(files: list[dict], rule: dict, now: float) -> dict[str, str]:
    """Qué sobra con esta regla y por qué: {nombre: motivo}, siempre los más viejos seguidos. `files`, del más viejo al más
    nuevo: {name, bytes, at (la hora de su última línea o None)}. Una hora posterior a la de ahora no cuenta como edad."""
    out: dict[str, str] = {}
    old = files[:-rule["files"]]
    total = 0
    for f in reversed(old):
        total += int(f.get("bytes") or 0)
        if rule["bytes"] == 0:
            out[f["name"]] = "count"
        elif total > rule["bytes"]:
            out[f["name"]] = "space"
    for f in files:
        if not rule["days"] or not isinstance(f.get("at"), (int, float)) or now - f["at"] < rule["days"] * 86400:
            break
        out.setdefault(f["name"], "age")
    return {f["name"]: out[f["name"]] for f in files if f["name"] in out}


def removable(files: list[dict], held: dict, now: float, full: bool = False) -> dict[str, str]:
    """Lo que la retención puede borrar ahora: lo que sobra con la regla en uso, salvo lo reciente que solo sobra por una
    rebaja de hace menos de YOUNG_S (con el disco lleno, también, y se dice: «full»). Se para en el primero que se queda."""
    rule = held["now"]
    got = due(files, rule, now)
    wide = widest([rule, *[p[0] for p in held.get("past") or [] if p[1] > now]])
    if wide == rule:
        return got
    before = due(files, wide, now)
    out: dict[str, str] = {}
    for f in files:
        name = f["name"]
        if name not in got:
            break
        young = not isinstance(f.get("at"), (int, float)) or now - f["at"] < YOUNG_S
        if young and name not in before:
            if not full:
                break
            out[name] = "full"
        else:
            out[name] = got[name]
    return out


def when(text) -> float | None:
    """La hora de una línea (`at`, ISO) en segundos."""
    try:
        d = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return d.timestamp() if d.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


class Keeper:
    """Comprueba la retención desde las líneas selladas: qué ficheros apartó el registro (`cont`), qué regla había
    (`log_keep_rule`) y qué se borró (`log_rotated`). Lo apartado por un Arx que no apuntaba esos datos no se juzga."""

    MAX_FILES = 4096

    def __init__(self, state: dict | None = None):
        s = state or {}
        self.files: list[dict] = [dict(f) for f in s.get("files") or []]
        self.held: dict | None = s.get("held")
        self.at = s.get("at")

    def state(self) -> dict:
        return {"files": self.files, "held": self.held, "at": self.at}

    def restart(self) -> None:
        """Una cadena nueva dice su regla; los ficheros apartados siguen ahí."""
        self.held = None

    def skip(self) -> None:
        """Faltan líneas y ya está dicho: puede faltar una rotación o la regla, así que se empieza a mirar de nuevo."""
        self.files, self.held = [], None

    def line(self, obj: dict, chain: dict) -> str | None:
        from arx.i18n import tr
        kind, at = obj.get("kind"), when(obj.get("at"))
        cont, before = chain.get("cont"), self.at
        self.at = at if at is not None else self.at
        if isinstance(cont, dict) and isinstance(cont.get("file"), str):
            # sin su hora (un Arx anterior), la de la línea de antes: es la última de ese fichero
            self.files.append({"name": cont["file"], "bytes": cont.get("bytes") if type(cont.get("bytes")) is int else 0,
                               "at": cont["at"] if type(cont.get("at")) in (int, float) else before})
            del self.files[:-self.MAX_FILES]
        if kind == "log_compacted":
            for f in self.files:
                if f["name"] == obj.get("file") and type(obj.get("kept_bytes")) is int:
                    f["bytes"] = obj["kept_bytes"]
        elif kind == RULE:
            rule = clean_rule(obj.get("rule"))
            if rule is None or at is None:
                return tr("the retention rule of the log is not readable")
            if self.held is None and clean_rule(obj.get("previous")) is not None:
                self.held = {"now": clean_rule(obj["previous"]), "past": []}
            self.held = change_rule(self.held, rule, at)
        elif kind == "log_rotated" and obj.get("rule") is not None:
            return self._removed(obj, at)
        elif kind == "log_rotated":
            gone = set(x for x in obj.get("removed") or [] if isinstance(x, str))
            self.files = [f for f in self.files if f["name"] not in gone]
        return None

    def _removed(self, obj: dict, at: float | None) -> str | None:
        from arx.i18n import tr
        rule, whys = clean_rule(obj.get("rule")), obj.get("removed_why")
        names = [x for x in obj.get("removed") or [] if isinstance(x, str)]
        if rule is None or at is None or not isinstance(whys, dict) or set(whys) != set(names) or \
                not set(whys.values()) <= set(WHYS):
            return tr("the retention of the log does not say why it removed a file")
        held = self.held or {"now": rule, "past": []}
        bad = None
        if held["now"] != rule:
            bad = tr("the retention of the log used a rule that is not the sealed one")
        # la retención borra siempre desde el más viejo que queda: lo anterior al primero que nombra ya no estaba
        start = next((i for i, f in enumerate(self.files) if f["name"] in whys), 0)
        may = removable(self.files[start:], held, at + CLOCK_SLACK_S, full="full" in whys.values())
        known = [f for f in self.files if f["name"] in whys]
        for f in known:
            if bad is None and f["name"] not in may and f.get("at") is not None:
                bad = tr("the retention of the log removed {name}, which its rule keeps", name=f["name"])
        self.held = held
        self.files = [f for f in self.files if f["name"] not in whys]
        return bad
