"""Arx · logchain: el registro de incidentes encadenado, con una llave que avanza (W8, 0.1.0)

Cada línea de incidents.jsonl lleva "logchain": {"seq", "ep", "prev", "mac"}:
  · prev: la cabeza (sha256) de la línea anterior. Quitar, reordenar o editar una línea rompe la cadena desde ahí.
  · mac: HMAC-SHA256 con la llave de la época `ep`. La llave avanza cada hora (K[e+1] = HMAC(K[e], «evolve»)) y la
    anterior se sobrescribe en su sitio. Quien sea root en el instante t solo tiene la de ahora: no puede reescribir
    nada sellado en una época anterior sin que se note, siempre que alguien de fuera guarde una llave anterior (el
    testigo, que la recibe al emparejar, o el ancla que apuntas con `arx log anchor`).
La cadena empieza con una línea `log_chain_start` que ancla lo anterior (líneas de versiones previas, sin encadenar) con
su sha256. El estado (`logchain.json`: id, seq, cabeza, tamaño, inodo) deja notar AL ESCRIBIR que alguien tocó el
fichero entre dos escrituras (recortado, sustituido, editado al final, líneas añadidas por otro): se registra
`log_tamper` (crítico) en la propia cadena, y el testigo lo recibe en segundos.

Lo que no promete: root en este host puede borrar el fichero entero o impedir que Arx escriba. Para eso está el testigo
(witness.py): lo de antes del ataque ya salió del host. En sistemas de ficheros con copia en escritura (btrfs, ZFS)
sobrescribir la llave no garantiza que el bloque viejo desaparezca del disco.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

from arx import config
from arx.i18n import tr

FIELD = "logchain"
EPOCH_S = 3600
EVOLVE = b"arx-log-evolve"
GENESIS = b"arx-log-genesis"
KEY_MAGIC = b"ARXK"
KEY_LEN = 4 + 8 + 32                 # marca, época (8 bytes) y llave: una sola escritura de 44 bytes
MAX_KEY_STEPS = 24 * 366 * 20        # un verificador nunca deriva más de veinte años de horas
MAX_LINE = 4 * 1024 * 1024           # una línea de incidente mide como mucho 16 KiB; esto es solo un tope de lectura
MAX_FOREIGN = 8 * 1024 * 1024        # lo que se analiza de bytes añadidos por otro antes de declararlo sin más
CLOCK_BACK_S = 600
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)
written = threading.Event()          # algo grave se acaba de escribir: el latido (witness) lo envía ya


class Pulse:
    """«Se escribió una línea», para varios lectores a la vez (cada exportador espera la suya sin quitársela a otro,
    como haría un Event que uno limpia). Solo despierta a los de este proceso; los demás miran el tamaño del fichero."""

    def __init__(self):
        self._cond = threading.Condition()
        self.gen = 0

    def notify(self) -> None:
        with self._cond:
            self.gen += 1
            self._cond.notify_all()

    def wait(self, seen: int, timeout: float) -> int:
        """Espera hasta que haya algo después de `seen` (o el plazo). Devuelve la generación actual."""
        with self._cond:
            if self.gen == seen:
                self._cond.wait(timeout)
            return self.gen


appended = Pulse()                   # cualquier línea nueva: los exportadores (W11) la sacan en segundos


def _state_path() -> Path:
    return config.state_dir() / "logchain.json"


def _key_path() -> Path:
    return config.state_dir() / "logchain.key"


# ── forma canónica ───────────────────────────────────────────────────────────
def canonical(entry: dict) -> bytes:
    """Los bytes que se sellan: ASCII puro, claves ordenadas. Sobreviven a cualquier ida y vuelta por JSON."""
    return json.dumps(entry, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def normalize(entry: dict) -> dict:
    """Lo que se escribe es exactamente lo que se relee: claves de texto, listas en vez de tuplas, lo raro como texto."""
    try:
        text = json.dumps(entry, ensure_ascii=True, default=str)
    except TypeError:  # una clave que no es texto ni número (una tupla): fuera, antes que perder el incidente
        text = json.dumps(entry, ensure_ascii=True, default=str, skipkeys=True)
    return json.loads(text)


def head_of(body: dict) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()


def mac_of(key: bytes, body: dict) -> str:
    """El sello de una línea: todo menos el propio sello."""
    chain = dict(body.get(FIELD) or {})
    chain.pop("mac", None)
    return hmac.new(key, canonical({**body, FIELD: chain}), hashlib.sha256).hexdigest()


def genesis_prev(chain_id: str) -> str:
    return hashlib.sha256(GENESIS + chain_id.encode()).hexdigest()


def evolve(key: bytes, head: str) -> bytes:
    """K[e+1] = HMAC(K[e], «evolve» ‖ cabeza de la cadena en ese instante). Atada a la historia: quien llega en la época
    t solo tiene K[t], y una K[t] derivada de otra historia (líneas borradas o reetiquetadas como época t) es otra
    llave. Revisión de seguridad de la fase 3: sin la cabeza, un root posterior reetiquetaba todo como su época y
    el ancla lo daba por intacto."""
    return hmac.new(key, EVOLVE + str(head or "").encode("ascii", "replace"), hashlib.sha256).digest()


def key_at(key: bytes, ep: int, target: int, head: str) -> bytes | None:
    """La llave de la época `target` desde la de `ep` si entre ambas no se escribió nada (la misma cabeza); hacia
    atrás no se puede (esa es la gracia)."""
    if target < ep or target - ep > MAX_KEY_STEPS:
        return None
    for _ in range(target - ep):
        key = evolve(key, head)
    return key


# ── la llave: época y llave en una escritura, sobrescrita en su sitio ────────
def _read_key() -> tuple[int, bytes] | None:
    try:
        fd = os.open(_key_path(), os.O_RDONLY | NOFOLLOW | CLOEXEC)
    except OSError:
        return None
    try:
        raw = os.read(fd, KEY_LEN + 1)
    finally:
        os.close(fd)
    if len(raw) != KEY_LEN or raw[:4] != KEY_MAGIC:
        return None
    return int.from_bytes(raw[4:12], "big"), raw[12:]


def _write_key(ep: int, key: bytes) -> None:
    """En su sitio (no un fichero nuevo y un rename): en ext4/xfs el bloque de la llave anterior queda sobrescrito."""
    fd = os.open(_key_path(), os.O_RDWR | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.pwrite(fd, KEY_MAGIC + ep.to_bytes(8, "big") + key, 0)
        os.ftruncate(fd, KEY_LEN)
        os.fsync(fd)
    finally:
        os.close(fd)


def _load_state() -> dict:
    st = config.read_json(_state_path(), {})
    return st if isinstance(st, dict) and st.get("id") and isinstance(st.get("seq"), int) else {}


def _save_state(st: dict) -> None:
    config.write_json(_state_path(), st)


def _maybe_evolve(st: dict, k: tuple[int, bytes], now: float) -> tuple[int, bytes]:
    """Una época por llamada como mucho; un reloj que va hacia atrás no la retrasa ni la adelanta."""
    ep, key = k
    at = float(st.get("ep_at") or 0)
    if now - at < EPOCH_S:
        if now < at - CLOCK_BACK_S:  # el reloj volvió atrás: la época cuenta desde ahora
            st["ep_at"] = now
        return k
    key = evolve(key, st.get("head") or "")
    _write_key(ep + 1, key)
    st["ep_at"] = now
    return ep + 1, key


# ── leer el final del fichero ────────────────────────────────────────────────
def _last_line(fd: int, size: int) -> bytes | None:
    """La última línea completa (sin el salto), leída desde el final con una ventana que crece."""
    if size <= 0:
        return None
    window = 64 * 1024
    while True:
        start = max(0, size - window)
        data = os.pread(fd, size - start, start)
        body = data[:-1] if data.endswith(b"\n") else data
        cut = body.rfind(b"\n")
        if cut >= 0:
            return body[cut + 1:]
        if start == 0:
            return body
        if window >= MAX_LINE:
            return None
        window *= 4


def _needs_nl(fd: int, size: int) -> bool:
    """¿El fichero acaba a media línea? (un corte, o alguien que escribió sin salto): lo nuestro empieza en una línea nueva."""
    return size > 0 and os.pread(fd, 1, size - 1) != b"\n"


def parse(raw: bytes) -> dict | None:
    try:
        obj = json.loads(raw.decode("utf-8", "surrogateescape"))
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _line_bytes(body: dict) -> bytes:
    return (json.dumps(body, ensure_ascii=False) + "\n").encode("utf-8", "backslashreplace")


# ── sellar ───────────────────────────────────────────────────────────────────
def _seal(entry: dict, st: dict, k: tuple[int, bytes], extra: dict | None = None) -> bytes:
    """`entry` como la siguiente de la cadena: actualiza st (seq, cabeza) y devuelve la línea."""
    ep, key = k
    chain = {"seq": st["seq"] + 1, "ep": ep, "prev": st["head"], **(extra or {})}
    body = {**entry, FIELD: chain}
    chain["mac"] = mac_of(key, body)
    st["seq"], st["head"] = chain["seq"], head_of(body)
    return _line_bytes(body)


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _genesis(fd: int, size: int, prior: dict, now: float) -> tuple[list[bytes], dict, tuple[int, bytes], dict]:
    """Una cadena nueva. Su primera línea sellada lleva en su sello el id de la cadena y el sha256 de todo lo que ya
    había (líneas de versiones anteriores, con el salto que lo cierra si acababa a media línea): no se añade ninguna
    línea propia. Si había otra cadena (estado o llave perdidos o borrados), la primera línea es un aviso crítico
    de que empezó de nuevo, con dónde se quedó la anterior. Devuelve (líneas previas, estado, llave, extra del sello
    de la primera línea)."""
    h = hashlib.sha256()
    off = 0
    while off < size:
        chunk = os.pread(fd, min(1 << 20, size - off), off)
        if not chunk:
            break
        h.update(chunk)
        off += len(chunk)
    nl = _needs_nl(fd, size)
    if nl:
        h.update(b"\n")
        off += 1
    chain_id = secrets.token_hex(16)
    k = (0, secrets.token_bytes(32))
    _write_key(*k)
    st = {"v": 1, "id": chain_id, "seq": -1, "head": genesis_prev(chain_id), "ep_at": now}
    first = {"id": chain_id, "legacy_bytes": off, "legacy_sha256": h.hexdigest()}
    out = [b"\n"] if nl else []
    last = parse(_last_line(fd, size) or b"") if size else None
    previous = (last or {}).get(FIELD) if isinstance((last or {}).get(FIELD), dict) else None
    if prior.get("id") or (previous and "seq" in previous):
        restart = {"at": _now_iso(), "kind": "log_chain_restart", "sev": "crit", "fp_key": "log_chain_restart",
                   "detail": tr("the incident log chain started over: Arx's chain state or its key disappeared "
                                "(someone may be covering their tracks)"),
                   "previous": {"id": prior.get("id"), "seq": prior.get("seq"), "head": prior.get("head"),
                                "last_in_file": previous}}
        out.append(_seal(restart, st, k, first))
        first = None
    return out, st, k, first


def _tamper(what: str, st: dict, found: dict) -> dict:
    return {"at": _now_iso(), "kind": "log_tamper", "sev": "crit", "detail": what,
            "why": tr("someone touched Arx's incident log between two writes: it may be an attempt to cover tracks"),
            "expected": {"seq": st.get("seq"), "head": st.get("head"), "size": st.get("size")},
            "found": found, "fp_key": "log_tamper"}


def _foreign(fd: int, st: dict, k: tuple[int, bytes], size: int) -> tuple[list[dict], dict | None]:
    """Bytes que aparecieron tras lo último que Arx anotó. Tres casos:
      · líneas selladas que siguen la cadena con la llave de ahora: Arx las escribió y murió antes de anotar el estado
        (se adoptan);
      · líneas que Arx escribió sin sellar porque la cadena falló (FIELD = {"error": …}): se atan a la siguiente con
        su número y su sha256;
      · cualquier otra cosa: alguien escribió en el registro.
    Devuelve (manipulaciones, atadura de lo no sellado)."""
    start = int(st.get("size") or 0)
    n = size - start
    if n > MAX_FOREIGN:
        return [_tamper(tr("{n} bytes were added to the incident log by something other than Arx", n=n), st,
                        {"size": size})], None
    data = os.pread(fd, n, start)
    unsealed, raw_unsealed = 0, hashlib.sha256()
    ep, key = k
    parts = data.split(b"\n")
    if parts and parts[-1] == b"":
        parts.pop()
    for i, raw in enumerate(parts):
        partial = i == len(parts) - 1 and not data.endswith(b"\n")
        obj = None if partial else parse(raw)
        chain = (obj or {}).get(FIELD)
        if isinstance(chain, dict) and set(chain) == {"error"}:
            unsealed += 1
            raw_unsealed.update(raw + b"\n")
            continue
        if (isinstance(chain, dict) and not unsealed and chain.get("seq") == st["seq"] + 1
                and chain.get("prev") == st["head"] and chain.get("ep") == ep
                and hmac.compare_digest(str(chain.get("mac") or ""), mac_of(key, obj))):
            st["seq"], st["head"] = chain["seq"], head_of(obj)
            continue
        return [_tamper(tr("lines were added to the incident log by something other than Arx"), st,
                        {"size": size, "line": raw[:200].decode("utf-8", "replace")})], None
    if unsealed:
        return [], {"unsealed": {"n": unsealed, "sha256": raw_unsealed.hexdigest()}}
    return [], None


def append(path: Path, entry: dict | None, now: float | None = None) -> dict:
    """Escribe `entry` sellada. Si el fichero no es lo que Arx dejó, antes escribe (sellado) lo que encontró. Sin
    `entry` solo comprueba (el latido, cada minuto): lo que alguien tocó se anota aunque no haya incidentes."""
    now = time.time() if now is None else now
    if entry is not None:
        entry = normalize(entry)
        entry.pop(FIELD, None)
    with config.locked("logchain"):
        fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
        try:
            fst = os.fstat(fd)
            size = fst.st_size
            st, k = _load_state(), _read_key()
            out: list[bytes] = []
            tampers: list[dict] = []
            extra = None
            restarted = False
            if entry is None and (not st or k is None):
                return {}            # sin cadena todavía: la primera línea la empieza
            if not st or k is None:
                lines, st, k, extra = _genesis(fd, size, st, now)
                out += lines
                restarted = extra is None
            else:
                found = {"size": size, "ino": fst.st_ino}
                expected = int(st.get("size") or 0)
                if (st.get("ino"), st.get("dev")) != (fst.st_ino, fst.st_dev):
                    tampers.append(_tamper(tr("the incident log was replaced or deleted (another file at its "
                                              "path)"), st, found))
                elif size < expected:
                    tampers.append(_tamper(tr("the incident log was cut: it is {a} bytes shorter than Arx left it",
                                              a=expected - size), st, found))
                elif size > expected:
                    tampers, extra = _foreign(fd, st, k, size)
                else:
                    last = parse(_last_line(fd, size) or b"")
                    if last is None or head_of(last) != st.get("head"):
                        tampers.append(_tamper(tr("the end of the incident log was edited"), st, found))
                if _needs_nl(fd, size):
                    out.append(b"\n")
            before = (st.get("seq"), st.get("ep_at"))
            k = _maybe_evolve(st, k, now)
            for t in tampers:
                out.append(_seal(t, st, k, extra))
                extra = None
            if entry is not None:
                out.append(_seal(entry, st, k, extra))
                extra = None
            info = {"seq": st["seq"], "head": st["head"], "ep": k[0], "id": st["id"], "tamper": bool(tampers)}
            if not any(x != b"\n" for x in out):
                # solo comprobar y todo en orden. Si adoptó líneas propias (murió antes de anotarlas), se anota; si
                # hay líneas sin sellar esperando, se dejan para la próxima sellada, que las ata
                if extra is None and (size != int(st.get("size") or 0) or (st.get("seq"), st.get("ep_at")) != before):
                    st.update(size=size, ino=fst.st_ino, dev=fst.st_dev)
                    _save_state(st)
                elif extra is not None and st.get("ep_at") != before[1]:
                    # la llave avanzó: su hora se anota aunque haya líneas sin sellar esperando (si no, cada repaso
                    # la volvería a avanzar); el tamaño no se mueve, para que la próxima sellada las ate
                    saved = _load_state()
                    saved["ep_at"] = st["ep_at"]
                    _save_state(saved)
                return info
            os.write(fd, b"".join(out))
            os.fsync(fd)
            post = os.fstat(fd)
            st.update(size=post.st_size, ino=post.st_ino, dev=post.st_dev)
            _save_state(st)
            appended.notify()
            return {"seq": st["seq"], "head": st["head"], "ep": k[0], "id": st["id"],
                    "tamper": bool(tampers) or restarted}
        finally:
            os.close(fd)


def append_unsealed(path: Path, entry: dict, error: str) -> None:
    """Si la cadena falla, el incidente se escribe igual (perderlo es peor) y la siguiente línea sellada lo ata."""
    entry = normalize(entry)
    entry[FIELD] = {"error": str(error)[:200]}
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
    try:
        os.write(fd, _line_bytes(entry))
    finally:
        os.close(fd)
    appended.notify()


def tick(now: float | None = None, path: Path | None = None) -> int | None:
    """Cada minuto, desde el hilo del latido: la llave avanza aunque no haya incidentes (una llave vieja no se queda
    en disco días esperando a la siguiente línea) y se comprueba que el fichero sigue como Arx lo dejó (lo que alguien
    tocó se anota y sale al testigo enseguida). Devuelve la época."""
    if path is None:
        from arx.modules import response
        path = response._incidents_path()
    info = append(path, None, now)
    if info.get("tamper"):
        written.set()
    return info.get("ep")


def head() -> dict:
    """Dónde va la cadena: lo que el latido y el sello forense anclan."""
    st = _load_state()
    k = _read_key()
    if not st:
        return {}
    return {"id": st["id"], "seq": st["seq"], "head": st["head"], "ep": k[0] if k else None,
            "size": st.get("size")}


def anchor() -> dict:
    """La llave de ahora con su época y dónde va la cadena: con ella se verifica todo lo que se escriba desde ya. Para
    el testigo (al emparejar) o para guardarla fuera del servidor."""
    with config.locked("logchain"):
        st, k = _load_state(), _read_key()
        if not st or k is None:
            return {}
        return {"id": st["id"], "ep": k[0], "key": k[1].hex(), "seq": st["seq"], "head": st["head"]}


# ── verificar ────────────────────────────────────────────────────────────────
class Verifier:
    """Recorre líneas en orden y dice dónde se rompe la cadena. Lo usan `arx log verify` (el fichero entero) y el testigo
    (las líneas que le llegan, una a una, desde su ancla).

    `keys`: {época: llave} conocidas de la cadena `keys_for` (el ancla y, en local, la de ahora). Con la llave de la
    época e se derivan las de las siguientes; las anteriores no: esas líneas se comprueban por la cadena de cabezas,
    no por su sello. Sin `keys_for`, las llaves valen para la cadena que se esté leyendo."""

    def __init__(self, keys: dict[int, bytes] | None = None, keys_for: str | None = None,
                 chain_id: str | None = None, seq: int | None = None, head: str | None = None):
        ks = dict(keys or {})
        self.keys_for = keys_for
        # la llave conocida más antigua: desde ella se avanza por la propia cadena (cada evolución con su cabeza)
        self.kep = min(ks) if ks else None
        self.kkey = ks[self.kep] if ks else None
        self.id, self.seq, self.head, self.ep = chain_id, seq, head, None
        self.partial = chain_id is not None   # empieza a media cadena (el testigo): no ve lo de antes del ancla
        self.problems: list[dict] = []
        self.tampers: list[dict] = []
        self.lines = self.legacy = self.sealed = self.mac_ok = self.mac_unknown = self.unsealed = 0
        self._all = hashlib.sha256()      # todos los bytes leídos: lo que ancla cada principio de cadena
        self._all_bytes = 0
        self._pending = 0                 # líneas sin sellar desde la última sellada
        self._pending_hash = hashlib.sha256()

    def _problem(self, n: int, seq, what: str) -> None:
        if len(self.problems) < 200:
            self.problems.append({"line": n, "seq": seq, "what": what})

    def _key(self, ep: int) -> bytes | None:
        """La llave de la época `ep` para la línea que se está leyendo: se avanza desde la conocida con la cabeza de la
        cadena justo antes de esta línea (la que había cuando Arx la hizo avanzar)."""
        if self.keys_for is not None and self.keys_for != self.id:
            return None
        if self.kkey is None or ep < self.kep or ep - self.kep > MAX_KEY_STEPS:
            return None
        while self.kep < ep:
            self.kkey = evolve(self.kkey, self.head or "")
            self.kep += 1
        return self.kkey

    def _consume(self, raw: bytes) -> None:
        self._all.update(raw + b"\n")
        self._all_bytes += len(raw) + 1

    def feed(self, raw: bytes, n: int) -> None:
        self.lines += 1
        obj = parse(raw)
        chain = (obj or {}).get(FIELD)
        if self.id is None and not (isinstance(chain, dict) and "id" in chain):
            if isinstance(chain, dict) and set(chain) != {"error"}:
                self._problem(n, chain.get("seq"), tr("a sealed line before the start of the chain"))
            self.legacy += 1
            self._consume(raw)
            return
        if obj is None or not isinstance(chain, dict):
            self._problem(n, None, tr("a line that is not Arx's (not JSON or not sealed)"))
            self._consume(raw)
            return
        if set(chain) == {"error"}:
            self.unsealed += 1
            self._pending += 1
            self._pending_hash.update(raw + b"\n")
            self._consume(raw)
            return
        seq, ep = chain.get("seq"), chain.get("ep")
        if not isinstance(seq, int) or not isinstance(ep, int):
            self._problem(n, seq, tr("a sealed line without its number or epoch"))
            self._consume(raw)
            return
        if "id" in chain:  # el principio de una cadena (o de otra: estado o llave perdidos)
            if self.id is not None and chain["id"] != self.id:
                self._problem(n, seq, tr("the chain started over here (a new chain {id})", id=str(chain["id"])[:12]))
            legacy = chain.get("legacy_sha256")
            if not self.partial and legacy is not None and (legacy != self._all.hexdigest()
                                                            or chain.get("legacy_bytes") != self._all_bytes):
                self._problem(n, seq, tr("the lines before this chain began were edited after it started"))
            self.id, self.seq, self.head, self.ep = chain["id"], -1, genesis_prev(chain["id"]), None
            self._pending, self._pending_hash = 0, hashlib.sha256()
        if self.seq is not None and seq != self.seq + 1:
            self._problem(n, seq, tr("lines missing or reordered: expected {a}, found {b}", a=self.seq + 1, b=seq))
        if self.head is not None and chain.get("prev") != self.head:
            self._problem(n, seq, tr("the chain breaks here: this line does not follow the one before it"))
        if self.ep is not None and ep < self.ep:
            self._problem(n, seq, tr("an epoch going backwards"))
        bound = chain.get("unsealed") or {}
        if self._pending or bound:
            if bound.get("n") != self._pending or bound.get("sha256") != self._pending_hash.hexdigest():
                self._problem(n, seq, tr("{c} unsealed line(s) before this one were added, removed or changed",
                                         c=self._pending))
            self._pending, self._pending_hash = 0, hashlib.sha256()
        key = self._key(ep)
        if key is None:
            self.mac_unknown += 1
        elif hmac.compare_digest(str(chain.get("mac") or ""), mac_of(key, obj)):
            self.mac_ok += 1
        else:
            self._problem(n, seq, tr("the seal does not match: this line was forged or changed"))
        if obj.get("kind") in ("log_tamper", "log_chain_restart"):
            self.tampers.append({"line": n, "seq": seq, "at": obj.get("at"), "detail": obj.get("detail")})
        self.sealed += 1
        self.seq, self.head, self.ep = seq, head_of(obj), ep
        self._consume(raw)

    def finish(self) -> None:
        if self._pending:
            self._problem(self.lines, None, tr("{c} unsealed line(s) at the end (Arx could not seal them yet)",
                                               c=self._pending))

    def report(self) -> dict:
        return {"ok": not self.problems and not self.tampers, "lines": self.lines, "legacy": self.legacy,
                "sealed": self.sealed, "unsealed": self.unsealed, "mac_ok": self.mac_ok,
                "mac_unverifiable": self.mac_unknown, "id": self.id, "seq": self.seq, "head": self.head,
                "ep": self.ep, "problems": self.problems, "tampers": self.tampers}


def lines_of(path: Path, limit: int | None = None):
    """(número, bytes) de cada línea, sin cargar el fichero entero; con `limit`, solo las de los primeros bytes."""
    seen = 0
    with open(path, "rb") as f:
        for n, raw in enumerate(f, 1):
            if limit is not None and seen >= limit:
                return
            seen += len(raw)
            yield n, raw.rstrip(b"\n")


def verify(path: Path, anchor_key: tuple | None = None, local: bool = True) -> dict:
    """El fichero entero. Con `anchor_key` (id o None, época, llave) se comprueban los sellos desde esa época; en local,
    además, los de la época de ahora con la llave del disco. Compara el final con lo que Arx anotó (recortes,
    sustituciones)."""
    st, k, limit, ino = {}, None, None, None
    if local:  # estado, llave y tamaño a la vez: una línea escrita mientras se lee no parece un recorte
        with config.locked("logchain"):
            st, k = _load_state(), _read_key()
            try:
                pst = os.stat(path)
                limit, ino = pst.st_size, pst.st_ino
            except OSError:
                pass
    keys: dict[int, bytes] = {}
    keys_for = None
    if anchor_key:
        keys_for, ep, key = anchor_key
        keys[ep] = key
    if k and st and (keys_for in (None, st.get("id"))):
        keys_for = st.get("id")
        keys.setdefault(k[0], k[1])
    v = Verifier(keys, keys_for=keys_for)
    try:
        for n, raw in lines_of(path, limit):
            v.feed(raw, n)
    except FileNotFoundError:
        v._problem(0, None, tr("there is no incident log"))
    v.finish()
    rep = v.report()
    if st:
        if st.get("id") != rep["id"] or st.get("seq") != rep["seq"] or st.get("head") != rep["head"]:
            rep["problems"].append({"line": rep["lines"], "seq": rep["seq"],
                                    "what": tr("the log does not end where Arx left it (seq {a}): lines were "
                                               "removed or replaced at the end", a=st.get("seq"))})
        elif limit is not None and (ino != st.get("ino") or limit != st.get("size")):
            rep["problems"].append({"line": rep["lines"], "seq": rep["seq"],
                                    "what": tr("the log file is not the one Arx left (size or inode)")})
        rep["ok"] = not rep["problems"] and not rep["tampers"]
    rep["anchored"] = bool(anchor_key)
    return rep


def format_anchor(a: dict) -> str:
    return f"{a['id']}:{a['ep']}:{a['key']}"


def parse_anchor(text: str) -> tuple | None:
    """«id:época:llave» (o «época:llave») → (id o None, época, llave)."""
    parts = str(text).strip().split(":")
    try:
        if len(parts) == 3:
            chain_id, ep, key = parts
        elif len(parts) == 2:
            chain_id, (ep, key) = None, parts
        else:
            return None
        raw, ep = bytes.fromhex(key), int(ep)
    except ValueError:
        return None
    if len(raw) != 32 or ep < 0 or (chain_id is not None and not all(c in "0123456789abcdef" for c in chain_id)):
        return None
    return chain_id, ep, raw
