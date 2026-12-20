"""Arx · fsseal: el sello del registro con una llave por línea que avanza y se borra (0.1.3, prototipo de 07).

Qué hace:
  · Cada línea se sella con su propia llave (HMAC-SHA256): la de la línea n es la hoja n de un árbol binario de
    hashes de altura DEPTH que sale de una semilla (un generador de llaves secuencial con búsqueda, como el de
    Marson y Poettering, ESORICS 2013, con la construcción de árbol de los PRF que se pueden perforar). Quien escribe
    guarda solo la «frontera»: las raíces de los subárboles que cubren [n, 2^DEPTH). Tras sellar la línea n, su hoja se
    borra; nada de lo que queda deriva una llave anterior. Quien sea root en el instante t no puede rehacer el sello de
    ninguna línea escrita antes de t, ni la de hace un segundo: no hay época abierta.
  · Quien tenga la semilla (o una frontera de antes: el testigo, que la recibe al emparejar, o el ancla que se guarda
    fuera) deriva la llave de cualquier línea posterior en DEPTH hashes, sin recorrer las anteriores: verificar una
    línea suelta cuesta lo mismo a los dos días que a los cien años.
  · Cada línea lleva su número y la cabeza (sha256) de la anterior, dentro de lo sellado: quitar, insertar, reordenar
    o editar una línea se ve. Lo que falta al final se ve contra lo último que sabe el testigo.
  · Los ficheros se apartan (rotación) con una línea que compromete el anterior (sus bytes, su sha256, su primer y
    último número y la hora de su última línea). La retención borra un fichero apartado solo cuando su última línea
    tiene más de RETAIN_S (o, si lo que se guarda pasa de CAP_BYTES, el más viejo, y lo dice), y deja una línea
    sellada que lo nombra. Como la hora de cada línea está sellada con una llave que ya no existe, una retención que
    la regla no justifica (un fichero borrado antes de tiempo, o sin su línea) se ve desde dentro, sin testigo.

El estado (frontera, número y cabeza) se escribe en su sitio (pwrite en 0, fsync, sin copia en escritura): el bloque
anterior queda sobrescrito.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import struct
import time

DEPTH = 40                       # 2^40 líneas: con mil por segundo, más de 30 años
FIELD = "fs"
LEFT, RIGHT = b"arx-fs-left", b"arx-fs-right"
GENESIS = b"arx-fs-genesis"
STATE_MAGIC = b"ARXF"
STATE_VERSION = 1
RETAIN_S = 90 * 86400            # un fichero apartado se guarda al menos esto desde su última línea
CAP_BYTES = 512 * 1024 * 1024    # lo que se guarda como mucho; por encima, el más viejo se va antes (y se dice)
CLOCK_SLACK_S = 600              # lo que una hora puede ir hacia atrás entre dos líneas, o por delante de ahora
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)


# ── el árbol de llaves ───────────────────────────────────────────────────────
def _child(node: bytes, bit: int) -> bytes:
    return hmac.new(bytes(node), RIGHT if bit else LEFT, hashlib.sha256).digest()


def _wipe(b) -> None:
    if isinstance(b, bytearray):
        for i in range(len(b)):
            b[i] = 0


class Frontier:
    """Las raíces de los subárboles que cubren [first, 2^DEPTH), de izquierda a derecha: como mucho DEPTH + 1 nodos
    (altura, primera hoja, nodo). Nada de lo guardado deriva una hoja anterior a `first`."""

    def __init__(self, nodes: list):
        self.nodes = [(int(h), int(s), bytearray(n)) for h, s, n in nodes]

    @classmethod
    def from_seed(cls, seed: bytes) -> "Frontier":
        if len(seed) != 32:
            raise ValueError("seed")
        return cls([(DEPTH, 0, seed)])

    @property
    def first(self) -> int:
        return self.nodes[0][1] if self.nodes else 1 << DEPTH

    def _split_first(self) -> None:
        h, s, n = self.nodes[0]
        left, right = (h - 1, s, bytearray(_child(n, 0))), (h - 1, s + (1 << (h - 1)), bytearray(_child(n, 1)))
        _wipe(n)
        self.nodes[0:1] = [left, right]

    def seek(self, i: int) -> None:
        """Avanza hasta que la primera hoja sea `i` (lo de antes se borra). Hacia atrás no se puede."""
        if i < self.first:
            raise ValueError("backwards")
        while self.nodes:
            h, s, n = self.nodes[0]
            if s + (1 << h) <= i:
                _wipe(n)
                self.nodes.pop(0)
            elif h == 0:
                return
            else:
                self._split_first()
        raise ValueError("exhausted")

    def key(self) -> bytes:
        """La llave de la hoja `first` (deja el árbol partido hasta ella)."""
        self.seek(self.first)
        return bytes(self.nodes[0][2])

    def advance(self) -> None:
        """Borra la hoja `first`: la siguiente pasa a ser la primera."""
        self.seek(self.first)
        _wipe(self.nodes[0][2])
        self.nodes.pop(0)

    def derive(self, i: int) -> bytes | None:
        """La llave de la hoja `i` sin tocar la frontera (verificar); None si `i` es anterior a ella."""
        for h, s, n in self.nodes:
            if s <= i < s + (1 << h):
                node = bytes(n)
                for level in range(h - 1, -1, -1):
                    node = _child(node, (i - s) >> level & 1)
                return node
        return None

    def copy(self) -> "Frontier":
        return Frontier([(h, s, bytes(n)) for h, s, n in self.nodes])

    def dumps(self) -> bytes:
        out = bytearray(struct.pack(">B", len(self.nodes)))
        for h, s, n in self.nodes:
            out += struct.pack(">BQ", h, s) + n
        return bytes(out)

    @classmethod
    def loads(cls, raw: bytes) -> "Frontier":
        count, nodes, off = raw[0], [], 1
        if count > DEPTH + 1 or len(raw) != 1 + count * 41:
            raise ValueError("frontier")
        last = -1
        for _ in range(count):
            h, s = struct.unpack_from(">BQ", raw, off)
            if h > DEPTH or s <= last or s % (1 << h):
                raise ValueError("frontier")
            nodes.append((h, s, raw[off + 9:off + 41]))
            last, off = s, off + 41
        return cls(nodes)

    def wipe(self) -> None:
        for _h, _s, n in self.nodes:
            _wipe(n)
        self.nodes = []


# ── las líneas ───────────────────────────────────────────────────────────────
def canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def head_of(line: dict) -> str:
    return hashlib.sha256(canonical(line)).hexdigest()


def genesis_prev(chain_id: str) -> str:
    return hashlib.sha256(GENESIS + chain_id.encode()).hexdigest()


def mac_of(key: bytes, line: dict) -> str:
    seal = dict(line.get(FIELD) or {})
    seal.pop("mac", None)
    return hmac.new(key, canonical({**line, FIELD: seal}), hashlib.sha256).hexdigest()


class Sealer:
    """Quien escribe: la frontera, el número de la siguiente línea y la cabeza de la última. `path`: el estado, que se
    reescribe en su sitio tras cada línea (antes de devolverla: si el proceso muere después, la llave ya no está)."""

    def __init__(self, chain_id: str, frontier: Frontier, seq: int, head: str, path: str | None = None):
        if frontier.first != seq:
            raise ValueError("frontier and seq disagree")
        self.chain_id, self.frontier, self.seq, self.head, self.path = chain_id, frontier, seq, head, path

    @classmethod
    def create(cls, chain_id: str | None = None, path: str | None = None, seed: bytes | None = None
               ) -> tuple["Sealer", bytes]:
        """Una cadena nueva. Devuelve también la semilla: el ancla que se da al testigo (o se guarda fuera) y que aquí
        no se guarda."""
        seed = seed or secrets.token_bytes(32)
        chain_id = chain_id or secrets.token_hex(8)
        s = cls(chain_id, Frontier.from_seed(seed), 0, genesis_prev(chain_id), path)
        s.save()
        return s, seed

    def seal(self, entry: dict, now: float | None = None) -> dict:
        line = dict(entry)
        line.pop(FIELD, None)
        line[FIELD] = {"id": self.chain_id, "seq": self.seq, "prev": self.head,
                       "t": round(time.time() if now is None else now, 3)}
        key = bytearray(self.frontier.key())
        line[FIELD]["mac"] = mac_of(bytes(key), line)
        _wipe(key)
        self.frontier.advance()
        self.seq += 1
        self.head = head_of(line)
        self.save()
        return line

    def anchor(self) -> bytes:
        """La frontera de ahora: verifica todo lo que se selle desde aquí (para un testigo que llega después)."""
        return self.frontier.dumps()

    # el estado, en su sitio
    def dumps(self) -> bytes:
        cid = self.chain_id.encode()
        return (STATE_MAGIC + struct.pack(">BQB", STATE_VERSION, self.seq, len(cid)) + cid + bytes.fromhex(self.head)
                + self.frontier.dumps())

    def save(self) -> None:
        if not self.path:
            return
        data = bytearray(self.dumps())
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            _nocow(fd)
            os.pwrite(fd, data, 0)
            os.ftruncate(fd, len(data))
            os.fsync(fd)
        finally:
            os.close(fd)
            _wipe(data)

    @classmethod
    def load(cls, path: str) -> "Sealer":
        with open(path, "rb") as f:
            raw = f.read(8192)
        if raw[:4] != STATE_MAGIC or raw[4] != STATE_VERSION:
            raise ValueError("state")
        seq, n = struct.unpack_from(">QB", raw, 5)
        off = 14
        cid = raw[off:off + n].decode()
        head = raw[off + n:off + n + 32].hex()
        return cls(cid, Frontier.loads(raw[off + n + 32:]), seq, head, path)


def _nocow(fd: int) -> None:
    try:
        from arx.modules import logchain
        logchain._nocow(fd)
    except Exception:  # noqa: BLE001 - sin el ioctl (otro sistema), como un fichero cualquiera
        pass


# ── el fichero, la rotación y la retención ───────────────────────────────────
def line_bytes(line: dict) -> bytes:
    return canonical(line) + b"\n"


def rotation_entry(name: str, data: bytes, lines: list[dict]) -> dict:
    """La línea que empieza el fichero nuevo: compromete el anterior entero (sus bytes, su sha256, su primer y último
    número y la hora de su última línea)."""
    first, last = lines[0][FIELD], lines[-1][FIELD]
    return {"kind": "fs_rotate", "file": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "first_seq": first["seq"], "last_seq": last["seq"], "first_t": first["t"], "last_t": last["t"],
            "last_head": head_of(lines[-1])}


def retention_entry(rot: dict, now: float, kept_bytes: int, cap: int = CAP_BYTES, retain: float = RETAIN_S
                    ) -> dict | None:
    """La línea que deja la retención al borrar el fichero que `rot` comprometió, o None si la regla aún no lo deja:
    su última línea tiene más de `retain`, o lo que se guarda (`kept_bytes`, él incluido) pasa de `cap`."""
    if now - float(rot["last_t"]) >= retain:
        why = "age"
    elif kept_bytes > cap:
        why = "cap"
    else:
        return None
    return {"kind": "fs_retain", "file": rot["file"], "first_seq": rot["first_seq"], "last_seq": rot["last_seq"],
            "why": why, "kept_bytes": int(kept_bytes)}


class Log:
    """Un registro en un directorio: `current.jsonl` y los apartados `seg-<primer número>.jsonl`. Cada línea, su
    forma canónica y un salto; cada escritura, con fsync del fichero y del estado (Sealer.save) antes de volver."""
    CURRENT = "current.jsonl"

    def __init__(self, directory: str, sealer: Sealer, rotate_bytes: int = 32 * 1024 * 1024,
                 retain: float = RETAIN_S, cap: int = CAP_BYTES, fsync: bool = True):
        self.dir, self.sealer, self.rotate_bytes, self.retain, self.cap = directory, sealer, rotate_bytes, retain, cap
        self.fsync = fsync
        os.makedirs(directory, exist_ok=True)

    def _path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def _write(self, line: dict) -> None:
        fd = os.open(self._path(self.CURRENT), os.O_WRONLY | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
        try:
            os.write(fd, line_bytes(line))
            if self.fsync:
                os.fsync(fd)
        finally:
            os.close(fd)

    def append(self, entry: dict, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        line = self.sealer.seal(entry, now)
        self._write(line)
        if os.path.getsize(self._path(self.CURRENT)) >= self.rotate_bytes:
            self.rotate(now)
        return line

    def segments(self) -> list[str]:
        return sorted(n for n in os.listdir(self.dir) if n.startswith("seg-") and n.endswith(".jsonl"))

    def rotate(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        cur = self._path(self.CURRENT)
        with open(cur, "rb") as f:
            data = f.read()
        lines = [json.loads(x) for x in data.splitlines() if x.strip()]
        name = f"seg-{lines[0][FIELD]['seq']:012d}.jsonl"
        os.replace(cur, self._path(name))
        self._write(self.sealer.seal(rotation_entry(name, data, lines), now))

    def _rotation_of(self, name: str) -> dict | None:
        """La línea de rotación que comprometió `name`: la primera del fichero que lo siguió."""
        names = self.segments() + [self.CURRENT]
        i = names.index(name)
        with open(self._path(names[i + 1]), "rb") as f:
            first = json.loads(f.readline())
        return first if first.get("kind") == "fs_rotate" and first.get("file") == name else None

    def kept_bytes(self) -> int:
        return sum(os.path.getsize(self._path(n)) for n in self.segments() + [self.CURRENT]
                   if os.path.exists(self._path(n)))

    def retain_once(self, now: float | None = None) -> dict | None:
        """Borra el apartado más viejo si la regla lo deja, y lo dice en una línea sellada. La línea, o None."""
        now = time.time() if now is None else now
        segs = self.segments()
        if not segs:
            return None
        rot = self._rotation_of(segs[0])
        if rot is None:
            return None
        entry = retention_entry(rot, now, self.kept_bytes(), self.cap, self.retain)
        if entry is None:
            return None
        os.unlink(self._path(segs[0]))
        line = self.sealer.seal(entry, now)
        self._write(line)
        return line

    def files(self) -> list[list[dict]]:
        out = []
        for n in self.segments() + [self.CURRENT]:
            try:
                with open(self._path(n), "rb") as f:
                    out.append([json.loads(x) for x in f.read().splitlines() if x.strip()])
            except FileNotFoundError:
                continue
        return out


# ── verificar ────────────────────────────────────────────────────────────────
def verify(files: list[list[dict]], anchor: Frontier | None = None, chain_id: str | None = None,
           witness: dict | None = None, now: float | None = None, retain: float = RETAIN_S, cap: int = CAP_BYTES
           ) -> dict:
    """Los ficheros que quedan, del más viejo al de ahora. Devuelve {"ok", "problems", "lines", "first", "last"}.
      · la cadena: números seguidos, cada `prev` la cabeza de la anterior, horas que no vuelven atrás ni van por
        delante de ahora;
      · con `anchor` (la semilla como frontera, o una frontera de después): el sello de cada línea desde ella;
      · lo que falta al principio: el fichero más viejo que queda empieza con la rotación que comprometió el anterior,
        y la retención de ese anterior está en la cadena y la regla la justifica con lo sellado (la hora de su última
        línea, de la rotación; lo que se guardaba entonces, de las rotaciones y de las líneas). Lo de antes de él se
        borró antes, y la regla es monótona: si el más nuevo de lo borrado podía irse, lo anterior también;
      · con `witness` ({"seq", "head"}: lo último que recibió): lo que falta al final o una historia distinta."""
    now = time.time() if now is None else now
    problems: list[str] = []
    lines = [ln for f in files for ln in f]
    if not lines:
        return {"ok": witness is None, "problems": ["empty"] if witness else [], "lines": 0, "first": None,
                "last": None}
    cid = chain_id or (lines[0].get(FIELD) or {}).get("id")
    prev_head, prev_t, expect = None, None, None
    rotations: dict[str, dict] = {}
    kept: dict[str, int] = {}
    current = 0
    retentions: list[tuple[dict, int]] = []
    for ln in lines:
        seal = ln.get(FIELD) or {}
        seq = seal.get("seq")
        if not isinstance(seq, int) or seal.get("id") != cid:
            problems.append(f"line without seal after {expect}")
            continue
        if expect is not None and seq != expect:
            problems.append(f"gap or reorder: expected {expect}, found {seq}")
        if prev_head is not None and seal.get("prev") != prev_head:
            problems.append(f"chain broken at {seq}")
        if expect is None and seq == 0 and seal.get("prev") != genesis_prev(cid):
            problems.append("genesis broken")
        t = float(seal.get("t") or 0)
        if prev_t is not None and t < prev_t - CLOCK_SLACK_S:
            problems.append(f"time goes back at {seq}")
        if t > now + CLOCK_SLACK_S:
            problems.append(f"time ahead of now at {seq}")
        if anchor is not None:
            key = anchor.derive(seq)
            if key is not None and not hmac.compare_digest(mac_of(key, ln), str(seal.get("mac") or "")):
                problems.append(f"seal does not verify at {seq}")
        if ln.get("kind") == "fs_rotate":
            rotations[str(ln.get("file"))] = ln
            kept[str(ln.get("file"))] = int(ln.get("bytes") or 0)
            current = 0
        elif ln.get("kind") == "fs_retain":
            retentions.append((ln, sum(kept.values()) + current))
            kept.pop(str(ln.get("file")), None)
        current += len(line_bytes(ln))
        prev_head, prev_t, expect = head_of(ln), t, seq + 1
    for ret, kept_then in retentions:
        rot = rotations.get(str(ret.get("file")))
        if rot is None:
            continue          # de un fichero anterior al más viejo que queda: lo cubre la monotonía (ver arriba)
        name, t_ret = ret.get("file"), float(ret[FIELD]["t"])
        if (ret.get("first_seq"), ret.get("last_seq")) != (rot["first_seq"], rot["last_seq"]):
            problems.append(f"retention of {name} does not match its rotation")
        elif ret.get("why") == "age" and t_ret - float(rot["last_t"]) < retain:
            problems.append(f"{name} removed before its time")
        elif ret.get("why") == "cap" and kept_then <= cap:
            problems.append(f"{name} removed for space that was not short ({kept_then} bytes kept)")
        elif ret.get("why") not in ("age", "cap"):
            problems.append(f"retention of {name} without a reason")
    first = lines[0][FIELD]["seq"] if isinstance((lines[0].get(FIELD) or {}).get("seq"), int) else 0
    if first > 0:
        rot0 = lines[0] if lines[0].get("kind") == "fs_rotate" else None
        if rot0 is None or rot0.get("last_seq") != first - 1:
            problems.append(f"lines before {first} are missing: the oldest file does not start with the rotation of "
                            "the one before")
        elif not any(r.get("file") == rot0.get("file") for r, _k in retentions):
            problems.append(f"lines {rot0.get('first_seq')}..{first - 1} are missing without their retention")
    last = lines[-1][FIELD]
    if witness:
        ws, wh = int(witness.get("seq", -1)), witness.get("head")
        if last["seq"] < ws:
            problems.append(f"truncated: the witness has up to {ws}, here up to {last['seq']}")
        else:
            at = next((ln for ln in lines if (ln.get(FIELD) or {}).get("seq") == ws), None)
            if at is not None and head_of(at) != wh:
                problems.append(f"different history at {ws} than the witness has")
    return {"ok": not problems, "problems": problems, "lines": len(lines), "first": first, "last": last["seq"]}


class Witness:
    """El tercero: recibe el ancla al emparejar y cada línea a medida que sale. Verifica cada una con la llave que
    deriva del ancla, recuerda la cabeza, la hora y el tamaño de cada una y comprueba al llegar lo que la cadena dice de
    sí misma: que una rotación comprometa el fichero que de verdad le llegó (su última línea y su hora) y que una
    retención la justifique la regla con lo que él vio. Un root que borre todo y empiece un fichero con una rotación
    inventada (para que la retención «cuadre») se ve aquí. No puede escribir en la cadena: su frontera es la del
    emparejamiento, y las hojas que da ya están usadas."""

    def __init__(self, anchor: bytes, chain_id: str, seq: int = 0, head: str | None = None,
                 retain: float = RETAIN_S, cap: int = CAP_BYTES):
        self.anchor, self.chain_id = Frontier.loads(anchor), chain_id
        self.seq, self.head = seq - 1, head or genesis_prev(chain_id)
        self.retain, self.cap = retain, cap
        self.seen: dict[int, tuple[str, float, int]] = {}     # número → (cabeza, hora, bytes)
        self.rotations: dict[str, dict] = {}
        self.kept: dict[str, int] = {}
        self.current = 0

    def receive(self, line: dict) -> str | None:
        """None si la línea sigue la cadena y su sello verifica; si no, qué pasa."""
        seal = line.get(FIELD) or {}
        if seal.get("id") != self.chain_id:
            return "another chain"
        if seal.get("seq") != self.seq + 1:
            return f"expected {self.seq + 1}, got {seal.get('seq')}"
        if seal.get("prev") != self.head:
            return "does not follow"
        key = self.anchor.derive(int(seal["seq"]))
        if key is None or not hmac.compare_digest(mac_of(key, line), str(seal.get("mac") or "")):
            return "seal does not verify"
        why = self._story(line)
        self.seq, self.head = int(seal["seq"]), head_of(line)
        size = len(line_bytes(line))
        self.seen[self.seq] = (self.head, float(seal.get("t") or 0), size)
        if line.get("kind") == "fs_rotate":
            self.current = 0
        self.current += size
        return why

    def _story(self, line: dict) -> str | None:
        """Lo que la línea dice de la cadena, contra lo que llegó: None si cuadra (o si es de antes del ancla)."""
        kind = line.get("kind")
        if kind == "fs_rotate":
            last = self.seen.get(int(line.get("last_seq", -1)))
            if last is None:
                return None
            if line.get("last_head") != last[0] or float(line.get("last_t", -1)) != last[1]:
                return f"rotation of {line.get('file')} commits a file that is not the one received"
            self.rotations[str(line.get("file"))] = line
            self.kept[str(line.get("file"))] = int(line.get("bytes") or 0)
        elif kind == "fs_retain":
            rot = self.rotations.get(str(line.get("file")))
            if rot is None:
                return None
            kept = sum(self.kept.values()) + self.current
            self.kept.pop(str(line.get("file")), None)
            t = float(line[FIELD]["t"])
            if line.get("why") == "age" and t - float(rot["last_t"]) < self.retain:
                return f"{line.get('file')} removed before its time"
            if line.get("why") == "cap" and kept <= self.cap:
                return f"{line.get('file')} removed for space that was not short"
            if line.get("why") not in ("age", "cap"):
                return f"retention of {line.get('file')} without a reason"
        return None

    def known(self) -> dict:
        return {"seq": self.seq, "head": self.head}
