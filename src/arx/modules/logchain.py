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

Rotación sellada (revisión 0.1.2, 04-M9): el fichero no crece sin fin. Cuando pasa de ROTATE_BYTES, o cambia el mes y
pasa de ROTATE_MIN_BYTES, se aparta como `incidents-<fecha UTC>.jsonl` y la cadena SIGUE en un `incidents.jsonl` nuevo: su
primera línea es la siguiente de la cadena (mismo id, seq + 1, `prev` = cabeza de la última del fichero anterior) y lleva
en su sello `cont` = {id, fichero anterior, sus bytes y su sha256}. Quien solo lee el fichero de ahora empieza a media
cadena desde ahí; `arx log verify` recorre los ficheros apartados y el actual como una sola cadena y comprueba que cada
uno ancla exactamente el anterior. Para un testigo, el paso de un fichero a otro es una línea más de la cadena (uno de
una versión anterior no nota nada). Se guardan ROTATE_KEEP ficheros apartados; el más viejo se borra y queda dicho en la
cadena.

Con el disco lleno (04-A1) una línea a medias se deshace (un trozo sin salto sería un «alguien escribió aquí» falso), y
lo que no cabe espera en una cola en memoria acotada (`record`) que se vuelca en orden cuando vuelve a haber sitio.

Lo que no promete: root en este host puede borrar el fichero entero o impedir que Arx escriba. Para eso está el testigo
(witness.py): lo de antes del ataque ya salió del host. En sistemas de ficheros con copia en escritura (btrfs, ZFS)
sobrescribir la llave no garantiza que el bloque viejo desaparezca del disco.
"""
from __future__ import annotations

import base64
import collections
import errno
import hashlib
import hmac
import itertools
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import config, ed25519
from arx.i18n import tr
from arx.modules import treeops

FIELD = "logchain"
EPOCH_S = 3600
EVOLVE = b"arx-log-evolve"
GENESIS = b"arx-log-genesis"
KEY_MAGIC = b"ARXK"
KEY_LEN = 4 + 8 + 32                 # marca, época (8 bytes) y llave: una sola escritura de 44 bytes
MAX_KEY_STEPS = 4_000_000            # un verificador nunca deriva más (≈ 10 s de HMAC; con épocas de 10 s, 15 meses)
MAX_LINE = 4 * 1024 * 1024           # una línea de incidente mide como mucho 16 KiB; esto es solo un tope de lectura
MAX_FOREIGN = 8 * 1024 * 1024        # lo que se analiza de bytes añadidos por otro antes de declararlo sin más
CLOCK_BACK_S = 600
ROTATE_BYTES = 32 * 1024 * 1024      # un fichero de incidentes no pasa de esto (lectores, verificación, disco)
ROTATE_MIN_BYTES = 1024 * 1024       # el cambio de mes solo aparta un fichero que ya pesa algo
ROTATE_KEEP = 12                     # ficheros apartados que se guardan (los más nuevos)
QUEUE_MAX = 256                      # incidentes que esperan en memoria con el disco lleno
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)
written = threading.Event()          # algo grave se acaba de escribir: el latido (witness) lo envía ya
# 0.1.2 · lim-confianza (L3-2): el sello PÚBLICO. Una llave Ed25519 que avanza con las épocas activas: al cerrar una
# época con líneas nuevas, la llave de esa época firma (id, seq, cabeza, siguiente pública) y se borra en su sitio.
# Quien tenga la pública de la primera línea (genesis) verifica TODO lo cerrado, sin secreto y sin haberse emparejado
# antes; quien sea root en T no puede reescribir lo certificado antes de T (sus llaves ya no existen).
SIGN_MAGIC = b"ARXS"
SIGN_LEN = 4 + 8 + 32 + 32           # marca, época, semilla de ahora y la siguiente (ceros si no hay)
# Revisión C4: el certificado firma también `keep`, una cadena de hashes de las líneas que la compactación TIENE que
# conservar (lo grave y lo del propio Arx). Una «compactación» fabricada después con la llave de ahora que quite una de
# ellas no casa con lo firmado entonces (la llave que lo firmó ya no existe).
EPOCH_CTX = "arx-log-epoch-v2"
KEEP_CTX = b"arx-log-keep-v1"
REPAIR_CTX = "arx-log-keep-repair-v1"   # B3: lo que firma la llave de una época al nombrar lo que otro certificado dejó fuera
# Revisión, punto 7 (c): la llave del HMAC avanza en cuanto hay líneas nuevas (como mucho cada LINE_EPOCH_S) y no solo
# cada hora; lo grave (y lo que la compactación conserva) se certifica en público en HOT_EPOCH_S y sale al testigo en
# ese mismo latido; lo demás, cada CERT_EVERY_S como mucho. Root en el instante t ya no tiene la llave de lo escrito
# más de unos segundos antes.
LINE_EPOCH_S = 10
HOT_EPOCH_S = 10
CERT_EVERY_S = 600
HOT_FLOOD_S = 60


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
    """Lo que se escribe es exactamente lo que se relee: claves de texto, listas en vez de tuplas, lo raro como texto.
    Y nunca más de ENTRY_MAX_BYTES (cap_entry)."""
    try:
        text = json.dumps(entry, ensure_ascii=True, default=str)
    except TypeError:  # una clave que no es texto ni número (una tupla): fuera, antes que perder el incidente
        text = json.dumps(entry, ensure_ascii=True, default=str, skipkeys=True)
    if len(text) > ENTRY_MAX_BYTES:
        return cap_entry(json.loads(text), text)
    return json.loads(text)


# Verificación final (punto 2): ninguna línea fuerza un salto en el testigo. Las de Arx miden como mucho unos 16 KiB;
# con este tope (y el sello, ~300 bytes) cualquier línea cabe holgada en un latido (SEND_MAX_BODY = 1,5 MiB). Lo que
# pase del tope se recorta campo a campo y la línea dice cuánto medía y su sha256 (lo recortado no se puede recuperar:
# queda dicho, no escondido).
ENTRY_MAX_BYTES = 64 * 1024
FIELD_MAX_CHARS = 4096
LIST_MAX_ITEMS = 50
DICT_MAX_KEYS = 100
_KEEP_FIELDS = ("at", "kind", "sev", "detail", "fp_key", "item", "why", "target")


def _shrink(v, depth: int = 0):
    if isinstance(v, str):
        return v if len(v) <= FIELD_MAX_CHARS else v[:FIELD_MAX_CHARS] + f"…[+{len(v) - FIELD_MAX_CHARS}]"
    if depth >= 4 and isinstance(v, (list, dict)):
        return f"…[{type(v).__name__} of {len(v)}]"
    if isinstance(v, list):
        out = [_shrink(x, depth + 1) for x in v[:LIST_MAX_ITEMS]]
        return out + ([f"…[+{len(v) - LIST_MAX_ITEMS}]"] if len(v) > LIST_MAX_ITEMS else [])
    if isinstance(v, dict):
        items = list(v.items())
        out = {k: _shrink(x, depth + 1) for k, x in items[:DICT_MAX_KEYS]}
        if len(items) > DICT_MAX_KEYS:
            out["…"] = f"+{len(items) - DICT_MAX_KEYS} keys"
        return out
    return v


def cap_entry(entry: dict, text: str | None = None) -> dict:
    """La entrada recortada a ENTRY_MAX_BYTES, con `truncated` = {bytes, sha256} de la original."""
    text = text if text is not None else json.dumps(entry, ensure_ascii=True, default=str)
    info = {"bytes": len(text), "sha256": hashlib.sha256(text.encode("ascii", "backslashreplace")).hexdigest()}
    out = _shrink(entry)
    out["truncated"] = info
    if len(json.dumps(out, ensure_ascii=True)) > ENTRY_MAX_BYTES:   # muchos campos: solo lo que dice qué pasó
        out = {k: _shrink(entry[k], 3) for k in _KEEP_FIELDS if k in entry}
        out["omitted"] = sorted(str(k) for k in entry if k not in _KEEP_FIELDS)[:50]
        out["truncated"] = info
    return out


def head_of(body: dict) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()


def keep_genesis(chain_id: str) -> str:
    return hashlib.sha256(KEEP_CTX + b"|" + str(chain_id).encode("ascii", "replace")).hexdigest()


def keep_step(keep: str, head: str) -> str:
    """keep' = sha256(keep ‖ cabeza de la línea que se queda)."""
    try:
        return hashlib.sha256(bytes.fromhex(keep) + bytes.fromhex(head)).hexdigest()
    except (TypeError, ValueError):
        return hashlib.sha256((str(keep) + str(head)).encode("ascii", "replace")).hexdigest()


def keeps(obj) -> bool:
    """¿La compactación tiene que conservar esta línea (por su contenido, no por su sitio)? Lo grave, lo del propio
    registro y de Arx, lo que empieza o continúa la cadena, lo que ata líneas sin sellar y lo que no se entiende."""
    if not isinstance(obj, dict):
        return True
    chain = obj.get(FIELD)
    if not isinstance(chain, dict) or "seq" not in chain or "cont" in chain or "id" in chain or "unsealed" in chain:
        return True
    return obj.get("sev") in ("high", "crit") or obj.get("kind") in COMPACT_KEEP_KINDS


def _hot(obj: dict) -> bool:
    """Lo que se certifica en público en segundos (punto 7 c): lo grave y lo que la compactación conserva, salvo los
    propios certificados (si no, cada uno pediría el siguiente)."""
    return obj.get("kind") != "log_epoch" and (obj.get("sev") in ("high", "crit")
                                                or obj.get("kind") in COMPACT_KEEP_KINDS)


def _advance(st: dict, body: dict) -> None:
    """El estado tras una línea sellada de la cadena: seq, cabeza, la cadena `keep` (C4) y si es grave (7 c)."""
    was = st.get("seq")
    st["seq"], st["head"] = body[FIELD]["seq"], head_of(body)
    if "keep" in st and st.get("keep_seq") != was:
        st["keep_part"] = True       # entre medias escribió una versión que no lo mueve: le faltan sus líneas
    if "keep" in st and keeps(body):
        st["keep"] = keep_step(st["keep"], st["head"])
    if "keep" in st:
        st["keep_seq"] = st["seq"]   # B3: hasta aquí lo llevó un Arx que sabe de `keep` (otra versión no lo mueve)
    if _hot(body):
        st["hot_seq"] = st["seq"]
    if isinstance(body[FIELD].get("fs_tree"), str):
        st["fs_tree"] = body[FIELD]["fs_tree"]     # 0.1.3 (fsseal): esta cadena ya tiene llaves por línea, y cuáles
    if body.get("kind") == "log_rekey" and type(body.get("from_ep")) is int:
        st["rekey_line"] = [st["seq"], body["from_ep"]]     # 0.1.3: dicho que desde esa época la llave es otra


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


EVOLVE2 = b"arx-log-evolve-v2|"
KD2 = True     # las cadenas nuevas (y las de antes desde su próxima época) derivan en v2; False solo para probar las v1


def evolve2(key: bytes, ep: int) -> bytes:
    """Revisión de L3 (R3), derivación v2: K[e+1] = HMAC(K[e], «evolve-v2» ‖ e), sin la cabeza. Con la llave avanzando
    cada 10 s, atarla a la cabeza obligaba a guardar un «paso» (época, cabeza) por cada época de lo que la compactación o
    la retención quitaban, con topes: pasados, un ancla vieja daba lo de después por falsificado. Lo que aportaba la
    cabeza lo aportan ahora el sello público y la cadena `keep`. Las líneas con derivación v2 llevan `kd2` (la primera época
    derivada así) en su sello."""
    return hmac.new(key, EVOLVE2 + str(int(ep)).encode("ascii"), hashlib.sha256).digest()


def kd2_allowed() -> bool:
    """Tercera revisión de L3 (T3): ¿puede una cadena PASAR a la derivación v2? Solo si todos sus testigos la entienden:
    un testigo ≤ 0.1.1.1 deriva la llave con la cabeza y daría por falsificada cada línea v2 (crítico falso en cada una).
    El testigo lo anuncia en su respuesta (`caps`: «kd2»); sin testigos, sí. Hasta entonces, la derivación de antes
    (con sus pasos). Una vez en v2, una cadena no vuelve (no hace falta: lo nuevo lo entiende cualquier testigo ≥ 0.1.2).
    Orden de despliegue: primero los testigos, después los servidores (y lo dice `arx witness add` si es al revés)."""
    if not KD2:
        return False
    try:   # se mira solo al empezar la cadena y al avanzar de época mientras no esté en v2 (cada 10 s como mucho)
        from arx.modules import witness
        return bool(witness.kd2_ready())
    except Exception:  # noqa: BLE001 - sin poder saberlo, la de antes (la que entiende cualquier testigo)
        return False


def kd2_in_use() -> bool:
    """¿La cadena de este servidor ya deriva en v2 (o empieza a hacerlo en su época siguiente)?"""
    st = config.read_json(_state_path(), {}) or {}
    return isinstance(st.get("kd2"), int)


def step_key(key: bytes, ep: int, kd2: int | None, head: str) -> bytes:
    """La llave de la época ep + 1 desde la de `ep`: v2 desde `kd2`, la de siempre (con la cabeza) antes."""
    if kd2 is not None and ep + 1 >= kd2:
        return evolve2(key, ep)
    return evolve(key, head)


def key_at(key: bytes, ep: int, target: int, head: str, kd2: int | None = None) -> bytes | None:
    """La llave de la época `target` desde la de `ep` si entre ambas no se escribió nada (la misma cabeza; en v2 no
    importa); hacia atrás no se puede (esa es la gracia)."""
    if target < ep or target - ep > MAX_KEY_STEPS:
        return None
    for e in range(ep, target):
        key = step_key(key, e, kd2, head)
    return key


# ── la llave: época y llave en una escritura, sobrescrita en su sitio ────────
class _Remote:
    """A key that lives with the gate (gatesign): here only its epoch is known, and the gate seals with it."""
    __slots__ = ()

    def __repr__(self) -> str:
        return "<gate key>"


REMOTE = _Remote()
_tree_seen = threading.local()     # what `append` reads once while it runs in this thread with the lock of the log: the tree
#                                    of the file (not longer: its keys may be spent by then) and who holds the keys
_GATE_STATE: dict = {"at": float("-inf"), "st": None}   # what the gate said of its keys in this append (lc_state)
GATE_STATE_S = 1.0


def _held() -> bool:
    """Do the keys of the log live with the gate (and not here)? gatesign.held, asked once while `append` runs."""
    got = getattr(_tree_seen, "held", None)
    if got is None:
        from arx.modules import gatesign
        got = gatesign.held()
        if getattr(_tree_seen, "on", False):
            _tree_seen.held = got
    return got


def _gate_state(fresh: bool = False) -> dict:
    """The gate's epoch and public seal state (lc_state), asked once per append. gatesign.Unavailable if it does not
    answer: that is never «there is no key»."""
    if not fresh and _GATE_STATE["st"] is not None and time.monotonic() - _GATE_STATE["at"] < GATE_STATE_S:
        return _GATE_STATE["st"]
    from arx.modules import gatesign
    r = gatesign.ask("lc_state")
    _GATE_STATE.update(at=time.monotonic(), st=r)
    return r


def _gate_changed() -> None:
    _GATE_STATE.update(at=float("-inf"), st=None)


def _read_key() -> tuple[int, bytes] | None:
    """(epoch, key) of now, or None if there is none. With the gate holding it: (epoch, REMOTE)."""
    if _held():
        r = _gate_state(fresh=True)
        ep = r.get("ep")
        return (ep, REMOTE) if type(ep) is int else None
    return _read_key_file()


def _read_key_file() -> tuple[int, bytes] | None:
    """The key file. A key the kernel does not let this process open is not a missing key (PermissionError)."""
    try:
        fd = os.open(_key_path(), os.O_RDONLY | NOFOLLOW | CLOEXEC)
    except PermissionError:
        raise
    except OSError:
        return None
    try:
        raw = os.read(fd, KEY_LEN + 1)
    finally:
        os.close(fd)
    if len(raw) != KEY_LEN or raw[:4] != KEY_MAGIC:
        return None
    return int.from_bytes(raw[4:12], "big"), raw[12:]


# 0.1.2 (gatesign): en el gate, un fichero de llave nuevo pasa vacío al conjunto fijado antes de escribirle nada («new»,
# con el que sustituye, si lo hay), lo último escrito se guarda en memoria («written»: lo repone si desaparece con el
# gate en marcha), solo se escribe en su sitio en un fichero que el conjunto guarda («listed») y el de antes se suelta
# del conjunto al sustituirlo («released»)
_KEY_HOOKS: dict = {"new": None, "written": None, "listed": None, "set": None, "retire_later": None, "room": None}


def _ours(fd: int) -> bool:
    """¿Es un fichero normal y, con conjunto fijado, uno de los que guarda?"""
    import stat
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        return False
    return _KEY_HOOKS["listed"] is None or bool(_KEY_HOOKS["listed"](fd))


def _key_file_open(path: Path) -> int | None:
    """El fichero de la llave para escribir en su sitio (el avance normal de época): solo uno que ya está y es suyo.
    None si no está o no lo es: entonces la llave va a un fichero nuevo (_key_file_new) y nunca a uno que haya puesto
    otro (quien lo tuviera abierto leería las llaves de después)."""
    try:
        fd = os.open(path, os.O_RDWR | NOFOLLOW | CLOEXEC)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ELOOP):
            return None
        raise
    try:
        if not _ours(fd):
            os.close(fd)
            return None
    except BaseException:
        os.close(fd)
        raise
    return fd


def _key_file_new(path: Path, data: bytes) -> tuple[int, int]:
    """La llave en un fichero NUEVO (keyfiles.Apart): creado aparte con un nombre que no se adivina (O_EXCL), retenido
    en el conjunto fijado vacío, escrito y puesto en su ruta de una vez (rename). El de antes, si era suyo, se sobrescribe
    con ceros y sale del conjunto ya cerrado (keyfiles.retire); uno ajeno se aparta sin tocarlo. Para sustituir una
    llave (otra cadena, lc_rekey), crear la primera y reponer la que desapareció: nada de lo escrito aquí llega a un
    descriptor abierto antes."""
    from arx.modules import keyfiles
    d = path.parent
    sec = _KEY_HOOKS["set"]() if _KEY_HOOKS["set"] is not None else None
    old = None
    try:
        old = os.open(path, os.O_RDWR | NOFOLLOW | CLOEXEC)
    except OSError:
        old = None
    if old is not None:
        # suyo: el conjunto lo guarda; sin conjunto, un fichero normal con un solo nombre (no se sobrescribe lo que otro
        # enlazó aquí)
        try:
            if not _ours(old) or (_KEY_HOOKS["listed"] is None and os.fstat(old).st_nlink != 1):
                os.close(old)
                old = None
        except BaseException:
            os.close(old)
            raise
    try:
        with keyfiles.Apart(path, _KEY_HOOKS["new"], sec, old) as w:
            _nocow(w.fd)
            os.pwrite(w.fd, data, 0)
            os.fsync(w.fd)
            ident = w.ident                  # M1b: este, el que escribió el gate (no lo que haya después en la ruta)
            w.place()
    except BaseException:
        if old is not None:
            os.close(old)                    # el de antes sigue en su ruta y en el conjunto
        raise
    _key_file_written(path, data, ident)    # K1c: en cuanto está en su ruta, lo que el gate repondría es esto
    if old is not None:
        _retire(old, d)                      # con el nombre nuevo en disco (lo asegura antes de poner a ceros)
    else:
        try:                                 # sin fichero de antes que retirar: el nombre nuevo, en disco igual
            _dir_sync(d)
        except OSError as err:
            from arx.modules import vitals
            vitals.counted("logchain._key_file_new", err)
    return ident


def _dir_sync(d: Path) -> None:
    """El nombre nuevo, en disco. Lanza si no se pudo: tras un corte, la ruta podría volver al fichero de antes."""
    config._fsync_dir(d)


def _retire(old: int, d: Path | None = None) -> None:
    """El fichero que una llave acaba de sustituir: a ceros y fuera del conjunto, cuando el nombre nuevo ya está en disco
    (`d`, su directorio: si no se pudo asegurar, aún no: la ruta podría volver a él tras un corte), y con su descriptor
    ya cerrado (keyfiles.retire). Lo que falle no deshace la llave nueva (ya en su sitio): se cuenta y el gate lo
    reintenta en su repaso, con el mismo descriptor; sin gate, se cierra."""
    from arx.modules import keyfiles
    keyfiles.retire(old, _KEY_HOOKS["set"]() if _KEY_HOOKS["set"] is not None else None, d, _dir_sync,
                    _KEY_HOOKS["retire_later"])


def _key_file_written(path: Path, data: bytes, ident: tuple[int, int] | None = None) -> None:
    if _KEY_HOOKS["written"] is not None:
        _KEY_HOOKS["written"](path.name, data, ident)


def _put_back(path: Path, data: bytes) -> None:
    """Un fichero de llave que desapareció, otra vez con lo último que se escribió: en un fichero nuevo."""
    _key_file_new(path, data)


def _write_key(ep: int, key: bytes, fresh: bool = False) -> None:
    """El avance de época, en su sitio (no un fichero nuevo y un rename): en ext4/xfs el bloque de la llave anterior
    queda sobrescrito. `fresh` (otra cadena, una llave que sustituye a la de antes) o sin un fichero suyo en su sitio: en
    uno nuevo (_key_file_new)."""
    data = KEY_MAGIC + ep.to_bytes(8, "big") + key
    fd = None if fresh else _key_file_open(_key_path())
    if fd is None:
        _key_file_new(_key_path(), data)
        return
    try:
        os.fchmod(fd, 0o600)
        os.pwrite(fd, data, 0)
        os.ftruncate(fd, KEY_LEN)
        os.fsync(fd)
    finally:
        os.close(fd)
    _key_file_written(_key_path(), data)     # en su sitio: el fichero ya estaba (no es uno que haya hecho el gate)


# ── las llaves por línea (0.1.3 · fsseal) ────────────────────────────────────
_datasync = getattr(os, "fdatasync", os.fsync)
TREE_MAX = 256 * 1024


def _tree_path() -> Path:
    return config.state_dir() / "logchain.tree"


def _tree_room() -> bool:
    """Is there a tree, or room for its file in the gate's pinned set? A set kept from a version that had no such file
    (until the next reboot) may have none: the lines keep their epoch seal and the tree starts with the first one that
    finds room."""
    return _KEY_HOOKS["room"] is None or os.path.lexists(_tree_path()) or bool(_KEY_HOOKS["room"]())


def _tree_read():
    """(the tree or None, the bytes of its file): None if there is none or it cannot be read as a whole one. A file the
    kernel does not let this process open is not a missing one (PermissionError)."""
    from arx.modules import fsseal
    known = getattr(_tree_seen, "tree", None)
    if known is not None:
        return known
    try:
        fd = os.open(_tree_path(), os.O_RDONLY | NOFOLLOW | CLOEXEC)
    except PermissionError:
        raise
    except OSError:
        return None, b""
    try:
        raw = os.read(fd, TREE_MAX)
    finally:
        os.close(fd)
    tree = fsseal.Tree.load(raw)
    if getattr(_tree_seen, "on", False):
        _tree_seen.tree = (tree, raw)
    return tree, raw


def _tree_write(tree, was: bytes, fresh: bool = False) -> None:
    """The tree in its place, on disk before any seal made with it is handed over. `was`: what its file holds. The first
    sector (the nodes that change with every line, and where the log is) goes to disk on its own when the nodes of the
    others change too: a cut leaves a tree that can be read, the one of before or this one."""
    from arx.modules import fsseal
    _tree_seen.tree = None                  # what was read is not that file any more
    data, path = tree.dump(), _tree_path()
    fd = None if fresh or not was else _key_file_open(path)
    if fd is None:
        _key_file_new(path, data)
        return
    try:
        if os.fstat(fd).st_mode & 0o7777 != 0o600:
            os.fchmod(fd, 0o600)
        if data[fsseal.SECTOR:fsseal.REST] != was[fsseal.SECTOR:fsseal.REST]:
            os.pwrite(fd, data[:fsseal.SECTOR], 0)
            _datasync(fd)
        os.pwrite(fd, data, 0)
        if os.fstat(fd).st_size != len(data):
            os.ftruncate(fd, len(data))
        _datasync(fd)
    finally:
        os.close(fd)
    _key_file_written(path, data)


def _tree_seal(cid: str, k: tuple, st: dict, items: list) -> tuple[list[dict], dict]:
    """The seals of these lines (the next ones of `st`), each with its own key: the keys are spent on disk first. And
    where the tree is now (fsseal.Tree.info)."""
    from arx.modules import fsseal
    tree, was = _tree_read()
    _tree_seen.tree = None                  # sealing moves it: what was read is not that file any more
    old = tree.tid if tree is not None else None
    tree, chains, changed = fsseal.seal(tree, secrets.token_bytes(32), cid, k[0], k[1], st, items)
    if changed:
        _tree_write(tree, was, fresh=tree.tid != old)
    return chains, tree.info()


def _tree_info(st: dict, k: tuple) -> dict | None:
    """Where the per-line keys are: {} if there are none yet for this chain; None if who seals does not know them (the
    gate of an earlier version)."""
    if k[1] is REMOTE:
        info = _gate_state().get("fs")
        if not isinstance(info, dict):
            return None
    else:
        tree, _raw = _tree_read()
        info = tree.info() if tree is not None else {}
    return info if info.get("cid") == st.get("id") else {}


def _tree_ask(path: Path, st: dict, info: dict) -> dict | None:
    """The lines an earlier version sealed without the per-line seal after the last one that has it: {from, to, n, prev}
    (fsseal), or None if they do not follow what the tree sealed."""
    known = {info["seq"]: info["head"], **{info["seq"] + 1 + i: h for i, h in enumerate(info["heads"])}}
    known[info["seq"] + info["count"]] = info["last"]
    n = 0
    for p in [path, *reversed(rotated_files(path))]:
        at, after, first = None, 0, None
        with open(p, "rb") as f:
            for raw in f:
                obj = parse(raw)
                chain = (obj or {}).get(FIELD)
                if not isinstance(chain, dict) or type(chain.get("seq")) is not int:
                    continue
                seq = chain["seq"]
                first = seq if first is None else first
                if known.get(seq) is not None and head_of(obj) == known[seq]:
                    at, after = seq, 0
                    continue
                if at is None and "fs" not in chain and known.get(seq - 1) is not None and \
                        chain.get("prev") == known[seq - 1]:
                    at, after = seq - 1, 0
                after += 1
        n += after
        if at is not None:
            return {"from": at + 1, "to": st["seq"], "n": n, "prev": known[at]} if n else None
        if first is not None and first <= info["seq"]:
            return None
    return None


def _tree_need(path: Path, st: dict, k: tuple, entry: dict | None, tampers: list,
               pieces: list | tuple = ()) -> list[tuple[dict, dict | None]]:
    """What the log has to say before its next line because the per-line keys are not where the log is. `pieces`: what the
    cut left of a line, already set aside (_set_aside)."""
    from arx.modules import fsseal
    info = _tree_info(st, k)
    if info is None:
        return []
    if not info:
        if not st.get("fs_tree"):
            return []                    # the log of an earlier version, or a new one: its tree starts with this line
        return [(_tamper(tr("the file with the per-line keys of the incident log disappeared or was changed"), st,
                         {"tree": st["fs_tree"]}), None)]
    rel, n = fsseal.relation(info, st["seq"], st["head"])
    if rel == "gap":
        if tampers or (entry is None and config.unwritable().get("since") is not None):
            return []
        # the check of every minute writes it too: until it is said, the keys do not move and the lines that follow would
        # not be the next ones for the tree
        what = tr("{n} line(s) were sealed and did not reach the incident log (the write was cut: a power "
                  "failure, a stop or a full disk); the log goes on with the next key", n=n) if not pieces else \
            tr("{n} line(s) were sealed and did not reach the incident log whole (the write was cut: a power "
               "failure, a stop or a full disk); the piece that was left is kept in {file} and the log goes on with "
               "the next key", n=n, file=PIECES)
        return [(normalize({
            "at": _now_iso(), "kind": fsseal.GAP, "sev": "info", "fp_key": fsseal.GAP, "lines": n,
            **({"pieces": _named(pieces)} if pieces else {}), "detail": what}), None)]
    if rel == "behind":
        return [(_tamper(tr("the last {n} line(s) of the incident log are missing: Arx had sealed and written up to "
                            "line {b}, and the log and its state end at line {a}", n=n, a=st["seq"],
                            b=info["seq"] + info["count"]), st,
                         {"missing": n, "from": st["seq"] + 1, "sealed": info["seq"] + info["count"]}), None)]
    if rel == "ahead":
        if entry is None and config.unwritable().get("since") is not None:
            return []
        ask = _tree_ask(path, st, info)
        if ask is None:
            return [(_tamper(tr("the incident log has lines without a per-line seal that do not follow the last one "
                                "Arx sealed"), st, {"sealed": info["seq"] + info["count"]}), None)]
        return [(normalize({
            "at": _now_iso(), "kind": fsseal.BOUND, "sev": "info", "fp_key": fsseal.BOUND, "lines": ask["n"],
            "detail": tr("{n} line(s) of the incident log were written by an earlier version of Arx, without a "
                         "per-line seal: this line binds them to the chain", n=ask["n"])}), {"fs_bound": ask})]
    return []


# ── el sello público (L3-2) ──────────────────────────────────────────────────
def _sign_path() -> Path:
    return config.state_dir() / "logchain.sign"


def _read_sign() -> tuple[int, bytes, bytes | None] | None:
    """(época, semilla de ahora, semilla siguiente o None) o None si no hay sello público (cadena de antes de 0.1.2)."""
    try:
        fd = os.open(_sign_path(), os.O_RDONLY | NOFOLLOW | CLOEXEC)
    except PermissionError:
        raise                       # no es «no hay sello público»: el núcleo no deja abrirla aquí
    except OSError:
        return None
    try:
        raw = os.read(fd, SIGN_LEN + 1)
    finally:
        os.close(fd)
    if len(raw) != SIGN_LEN or raw[:4] != SIGN_MAGIC:
        return None
    # revisión B3: las semillas en bytearray (se ponen a cero tras usarlas); lo leído, también
    buf = bytearray(raw)
    seed, nxt = bytearray(buf[12:44]), bytearray(buf[44:76])
    _wipe(buf)
    return int.from_bytes(raw[4:12], "big"), seed, (nxt if any(nxt) else None)


def _wipe(b) -> None:
    """Pone a cero un bytearray (lo que se puede en Python: los enteros intermedios de la firma no)."""
    if isinstance(b, bytearray):
        for i in range(len(b)):
            b[i] = 0


def _nocow(fd: int) -> None:
    """Revisión B3: en btrfs (copia en escritura) sobrescribir una llave en su sitio deja el bloque viejo en el disco;
    con FS_NOCOW_FL (puesto con el fichero aún vacío) se escribe de verdad encima. En otros sistemas, nada."""
    try:
        import array
        import fcntl
        if os.fstat(fd).st_size:
            return
        flags = array.array("l", [0])
        fcntl.ioctl(fd, 0x80086601, flags, True)          # FS_IOC_GETFLAGS
        flags[0] |= 0x00800000                            # FS_NOCOW_FL
        fcntl.ioctl(fd, 0x40086602, flags, True)          # FS_IOC_SETFLAGS
    except (OSError, ImportError, ValueError, OverflowError):
        pass


def _write_sign(ep: int, seed: bytes, nxt: bytes | None = None, fresh: bool = False) -> None:
    """En su sitio, como la llave del sello: lo anterior queda sobrescrito (una sola escritura de 76 bytes). `fresh` (el
    primer sello, el de otra cadena) o sin un fichero suyo en su sitio: en uno nuevo."""
    buf = bytearray(SIGN_MAGIC + ep.to_bytes(8, "big")) + bytearray(seed) + bytearray(nxt or bytes(32))
    fd = None if fresh else _key_file_open(_sign_path())
    if fd is None:
        try:
            _key_file_new(_sign_path(), bytes(buf))
        finally:
            _wipe(buf)
        return
    try:
        os.fchmod(fd, 0o600)
        os.pwrite(fd, buf, 0)
        _key_file_written(_sign_path(), bytes(buf))
        _wipe(buf)
        os.ftruncate(fd, SIGN_LEN)
        os.fsync(fd)
    finally:
        os.close(fd)


def public_of(seed: bytes) -> str:
    return ed25519.public_key(seed).hex()


def epoch_statement(chain_id: str, seq: int, head: str, ep: int, nxt: str, keep: str) -> bytes:
    """Lo que firma la llave de una época al cerrarla: hasta qué línea (seq, cabeza), la cadena de lo que la compactación
    tiene que conservar hasta ahí (keep, C4) y cuál es la siguiente pública."""
    return json.dumps({"ctx": EPOCH_CTX, "id": chain_id, "seq": int(seq), "head": head, "ep": int(ep), "next": nxt,
                       "keep": str(keep)}, sort_keys=True, separators=(",", ":")).encode()


def repair_statement(chain_id: str, cert_seq: int, signed: str, real: str, omitted) -> bytes:
    """B3: lo que firma la llave de una época al reparar un certificado anterior: el de la línea `cert_seq` firmó `signed`
    como lo que la compactación tenía que conservar, pero dejó fuera `omitted` ([[seq, cabeza], …], líneas que siguen en
    el registro y que escribió otra versión de Arx, sin `keep`); con ellas es `real`."""
    return json.dumps({"ctx": REPAIR_CTX, "id": chain_id, "cert_seq": int(cert_seq), "signed": str(signed),
                       "real": str(real), "omitted": [[int(q), str(h)] for q, h in omitted]},
                      sort_keys=True, separators=(",", ":")).encode()


def repair_ok(pk: str, chain_id: str, repair: dict) -> bool:
    try:
        return ed25519.verify(bytes.fromhex(str(pk)), repair_statement(
            chain_id, int(repair["cert_seq"]), str(repair["signed"]), str(repair["real"]), repair["omitted"]),
            bytes.fromhex(str(repair.get("sig") or "")))
    except (ValueError, KeyError, TypeError):
        return False


def cert_ok(pk: str, chain_id: str, cert: dict) -> bool:
    """¿Ese certificado (no de inicio) lo firmó la llave pública `pk`?"""
    try:
        return ed25519.verify(bytes.fromhex(str(pk)), epoch_statement(
            chain_id, int(cert["seq"]), str(cert["head"]), int(cert["ep"]), str(cert["next"]), str(cert["keep"])),
            bytes.fromhex(str(cert.get("sig") or "")))
    except (ValueError, KeyError, TypeError):
        return False


def _announced(fd: int, size: int, want: str) -> dict | None:
    """The `log_epoch` certificate near the end of the file that announces the public key `want`, or None."""
    # el certificado va delante de la entrada que lo provocó (y de lo que se escribió con él): se busca en la cola del
    # fichero, no solo en la última línea (si no, un corte tras escribir ambos rompía la cadena pública)
    tail = os.pread(fd, min(size, 256 * 1024), max(0, size - 256 * 1024)) if size else b""
    for raw in reversed(tail.split(b"\n")):
        if b'"log_epoch"' not in raw or want.encode() not in raw:
            continue
        obj = parse(raw)
        cert = (obj or {}).get("cert") if isinstance(obj, dict) and obj.get("kind") == "log_epoch" else None
        if isinstance(cert, dict) and cert.get("next") == want:
            return cert
    return None


def _reconcile_sign(fd: int, size: int) -> None:
    """Un corte entre anunciar la llave siguiente y borrar la de antes: si la última línea anuncia la siguiente, se
    promueve; si no llegó a escribirse, se descarta (la de ahora sigue)."""
    if _held():
        sign = _gate_state().get("sign")
        if not isinstance(sign, dict) or not isinstance(sign.get("next"), str):
            return
        from arx.modules import gatesign
        cert = _announced(fd, size, sign["next"])
        if cert is not None:
            gatesign.ask("lc_promote", ep=int(cert.get("ep") or int(sign.get("ep") or 0) + 1), next=sign["next"])
        else:
            gatesign.ask("lc_discard")
        _gate_changed()
        return
    s = _read_sign()
    if s is None or s[2] is None:
        return
    ep, seed, nxt = s
    cert = _announced(fd, size, public_of(nxt))
    if cert is not None:
        _write_sign(int(cert.get("ep") or ep + 1), nxt)
        return
    _write_sign(ep, seed)


def _sign_present() -> bool:
    """Is there a public seal key (a chain of 0.1.2 or later)?"""
    if _held():
        return isinstance(_gate_state().get("sign"), dict)
    s = _read_sign()
    if s is None:
        return False
    for b in s[1:]:
        _wipe(b)
    return True


def _sign_start(ep: int) -> str:
    """A public seal starts at epoch `ep`: its first key, written in its place. Returns its public half."""
    if _held():
        from arx.modules import gatesign
        r = gatesign.ask("lc_sign_start", ep=int(ep))
        _gate_changed()
        return str(r.get("pub") or "")
    seed = secrets.token_bytes(32)
    _write_sign(ep, seed)
    return public_of(seed)


def _sign_close(chain_id: str, seq: int, head: str, new_ep: int, keep: str,
                repairs: list | None = None) -> tuple[str, str, list]:
    """The key of the active epoch signs where the chain is (epoch_statement) and the next key is kept beside it, ready
    to be announced: (signature, next public key, the repairs it signed too). B3: `repairs`, what earlier certificates
    left out (repair_statement), signed by the same key."""
    repairs = [r for r in (repairs or []) if _repair_shape(r)]
    if _held():
        from arx.modules import gatesign
        r = gatesign.ask("lc_cert", id=chain_id, seq=int(seq), head=head, ep=int(new_ep), keep=keep,
                         **({"repairs": repairs} if repairs else {}))
        _gate_changed()
        got = [x for x in (r.get("repairs") or []) if _repair_shape(x) and isinstance(x.get("sig"), str)]
        return str(r.get("sig") or ""), str(r.get("next") or ""), got
    return _sign_close_local(chain_id, seq, head, new_ep, keep, repairs)


def _repair_shape(r) -> bool:
    """B3: una reparación con la forma que firma repair_statement (lo que viene del gate o del guardián, comprobado)."""
    try:
        return isinstance(r, dict) and type(r.get("cert_seq")) is int and isinstance(r.get("signed"), str) and \
            isinstance(r.get("real"), str) and isinstance(r.get("omitted"), list) and len(r["omitted"]) <= 100000 and \
            all(isinstance(x, list) and len(x) == 2 and type(x[0]) is int and isinstance(x[1], str)
                for x in r["omitted"])
    except (TypeError, ValueError):
        return False


def _sign_close_local(chain_id: str, seq: int, head: str, new_ep: int, keep: str,
                      repairs: list | None = None) -> tuple[str, str, list]:
    s = _read_sign()
    if s is None:
        raise ValueError("no public seal key")
    _ep, seed, _nxt = s
    new_seed = bytearray(secrets.token_bytes(32))
    nxt = public_of(new_seed)
    sig = ed25519.sign(seed, epoch_statement(chain_id, seq, head, new_ep, nxt, keep)).hex()
    signed = [{**r, "sig": ed25519.sign(seed, repair_statement(chain_id, r["cert_seq"], r["signed"], r["real"],
                                                               r["omitted"])).hex()}
              for r in (repairs or []) if _repair_shape(r)]
    _write_sign(_ep, seed, new_seed)          # la siguiente, guardada antes de anunciarla (corte: _reconcile_sign)
    _wipe(seed)
    _wipe(new_seed)
    _wipe(_nxt)
    return sig, nxt, signed


def _epoch_cert(st: dict, new_ep: int, now: float | None = None) -> dict | None:
    """La línea `log_epoch` que cierra la época activa (o abre el sello público en una cadena de antes), o None si no
    toca: sin líneas desde el último certificado, o antes de HOT_EPOCH_S (si hay algo grave sin certificar) o de
    CERT_EVERY_S (si no) desde el anterior."""
    now = time.time() if now is None else now
    if not _sign_present():
        pub = _sign_start(new_ep)
        st["cert_seq"] = st["seq"] + 1
        st.setdefault("keep", keep_genesis(st["id"]))   # una cadena de antes: la de `keep` empieza aquí
        cert = {"start": True, "ep": new_ep, "seq": st["seq"], "head": st["head"], "next": pub,
                "keep": st["keep"]}
        st["cert_at"] = now
        st["cert_last"] = {"seq": cert["seq"], "head": cert["head"], "keep": cert["keep"], "ep": new_ep,
                           "hot": False}
        if st.get("pk0"):
            # la llave del sello público desapareció (alguien la borró): lo certificado antes sigue valiendo con la
            # pública de siempre; desde aquí empieza un tramo nuevo, y se dice en crítico
            cert["restart"] = True
            return {"at": _now_iso(), "kind": "log_epoch", "sev": "crit", "cert": cert, "fp_key": "log_seal_restart",
                    "detail": tr("the key of the incident log's public seal disappeared: from here on a new seal "
                                 "starts (someone may be covering their tracks)")}
        return {"at": _now_iso(), "kind": "log_epoch", "sev": "info", "cert": cert, "fp_key": "log_seal_start",
                "detail": tr("the incident log now has a public seal: whoever holds its public key can check it "
                             "without any secret")}
    if st.get("seq", -1) <= st.get("cert_seq", -1):
        return None
    hot = int(st.get("hot_seq", -1)) > int(st.get("cert_seq", -1))
    since = now - float(st.get("cert_at") or 0)
    if since < -CLOCK_BACK_S:     # el reloj volvió atrás: el plazo cuenta desde ahora (como la época del HMAC)
        st["cert_at"] = now
        return None
    # revisión de L3 (R8): en una inundación de lo grave, los certificados se espacian (10 s el primero; si el anterior
    # también fue por algo grave hace menos de 10 min, 60 s): la inundación no se convierte en otra de certificados
    hot_gap = HOT_EPOCH_S if not (st.get("cert_last") or {}).get("hot") or since > 600 else HOT_FLOOD_S
    if since < (hot_gap if hot else CERT_EVERY_S):
        return None
    st.setdefault("keep", keep_genesis(st["id"]))
    pending = [r for r in (st.get("repair_pending") or []) if isinstance(r, dict)]
    sig, nxt, repairs = _sign_close(st["id"], st["seq"], st["head"], new_ep, st["keep"], pending)
    st["cert_seq"] = st["seq"] + 1            # la propia línea del certificado cuenta como cubierta
    st["cert_at"] = now
    st["cert_last"] = {"seq": st["seq"], "head": st["head"], "keep": st["keep"], "ep": new_ep, "hot": hot}
    cert = {"ep": new_ep, "seq": st["seq"], "head": st["head"], "next": nxt, "keep": st["keep"], "sig": sig}
    if repairs:
        cert["repair"] = repairs
        st["repaired"] = sorted({*(st.get("repaired") or []), *(r["cert_seq"] for r in repairs)})[-64:]
        st.pop("repair_pending", None)
        n = sum(len(r["omitted"]) for r in repairs)
        return {"at": _now_iso(), "kind": "log_epoch", "sev": "med", "cert": cert, "fp_key": "log_epoch_repair",
                "detail": tr("the public seal of the incident log closed an epoch up to line {seq}, and it certifies "
                             "{n} line(s) that the certificate of line {at} had left out: another version of Arx (a "
                             "downgrade) wrote them without the chain of what the compaction keeps. They are still in "
                             "the log; from here on they count as certified", seq=st["seq"], n=n,
                             at=", ".join(str(r["cert_seq"]) for r in repairs))}
    return {"at": _now_iso(), "kind": "log_epoch", "sev": "info", "cert": cert,
            "fp_key": "log_epoch",
            "detail": tr("the public seal of the incident log closed an epoch: up to line {seq}", seq=st["seq"])}


# ── B3: lo que firma un certificado, rehecho desde el registro ──────────────────
# Una versión anterior de Arx (una bajada con permiso, y la vuelta) escribe líneas en la misma cadena sin mover `keep`:
# el certificado siguiente firmaba el `keep` guardado de antes y `arx log verify` lo daba por roto para siempre. Ahora
# lo que se firma se rehace desde el registro real a partir de su último certificado, plegado como lo pliega Verifier;
# y un certificado que ya quedó así (su `keep` es uno de antes, y las líneas que dejó fuera siguen en el registro) se
# nombra, firmado, en el certificado siguiente (cert.repair).
KEEP_SCAN_MAX = 32 * 1024 * 1024   # lo más que se lee hacia atrás buscando el último certificado
_repair_scanned: set = set()        # los ficheros ya repasados enteros buscando certificados que dejaron líneas fuera


def _cert_offsets(fd: int, size: int, want: int = 1) -> list[int]:
    """Dónde empiezan los `want` últimos certificados sellados del fichero, del más nuevo al más viejo."""
    out: list[int] = []
    end, tail, scanned = size, b"", 0
    while end > 0 and scanned < KEEP_SCAN_MAX and len(out) < want:
        start = max(0, end - (1 << 16))
        chunk = os.pread(fd, end - start, start) + tail
        scanned += end - start
        parts = chunk.split(b"\n")
        offs, at = [], start
        for x in parts:
            offs.append(at)
            at += len(x) + 1
        for i in range(len(parts) - 1, 0 if start > 0 else -1, -1):
            raw = parts[i]
            if b'"log_epoch"' not in raw:
                continue
            obj = parse(raw)
            ch = (obj or {}).get(FIELD) if isinstance(obj, dict) else None
            if isinstance(obj, dict) and obj.get("kind") == "log_epoch" and isinstance(obj.get("cert"), dict) \
                    and isinstance(ch, dict) and "seq" in ch:
                out.append(offs[i])
                if len(out) >= want:
                    break
        tail = parts[0] if start > 0 else b""
        end = start
    return out


def _fold(fd: int, size: int, off: int, start: dict | None = None) -> dict | None:
    """Desde la línea que empieza en `off` hasta el final: `keep` como lo lleva Verifier (un certificado pone el suyo;
    cada línea que la compactación conserva lo avanza), la última seq y cabeza, los certificados cuyo `keep` era uno
    de antes con las líneas que dejaron fuera aún en el registro (`broken`) y si la cadena casa entera (`linked`: ni
    una seq que falte ni una cabeza que no siga). `start` es lo que había antes de esa primera línea (keep, seq y
    cabeza); `begins`: la primera línea sellada lo sigue, o empieza ella la cadena."""
    keep, hist, prev_seq, prev_head, broken, linked = None, [], None, None, [], True
    begins = None
    if start is not None:
        keep, prev_seq, prev_head = start.get("keep"), start.get("seq"), start.get("head")
        hist = [(prev_seq, None, keep)]
    for _n, raw in _lines_of_fd_from(fd, off, size):
        obj = parse(raw)
        ch = obj.get(FIELD) if isinstance(obj, dict) else None
        if not isinstance(ch, dict) or not isinstance(ch.get("seq"), int):
            continue                      # sin sellar: la ata la siguiente sellada (no cuenta aquí, como en Verifier)
        seq, h = ch["seq"], head_of(obj)
        if begins is None:
            begins = isinstance(ch.get("id"), str) or (prev_seq is not None and seq == prev_seq + 1
                                                       and ch.get("prev") == prev_head)
        if prev_seq is not None and (seq != prev_seq + 1 or ch.get("prev") != prev_head):
            linked = False                # falta una línea o no sigue: se dice; `keep` sigue con las que hay
        if isinstance(ch.get("id"), str):
            keep, hist = keep_genesis(ch["id"]), []
        cert = obj.get("cert") if obj.get("kind") == "log_epoch" else None
        if isinstance(cert, dict):
            ck = cert.get("keep") if isinstance(cert.get("keep"), str) else None
            if keep is not None and ck is not None and ck != keep and not cert.get("start"):
                at = next((i for i in range(len(hist) - 1, -1, -1) if hist[i][2] == ck), None)
                if at is not None:
                    broken.append({"cert_seq": seq, "signed": ck, "real": keep,
                                   "omitted": [[q, hh] for q, hh, _k in hist[at + 1:]]})
            if ck is not None:
                keep = ck
            hist = [(seq, None, keep)]
        if keep is not None and keeps(obj):
            keep = keep_step(keep, h)
            hist.append((seq, h, keep))
        prev_seq, prev_head = seq, h
    return {"keep": keep, "seq": prev_seq, "head": prev_head, "broken": broken, "linked": linked,
            "begins": bool(begins)}


def _lines_of_fd_from(fd: int, start: int, end: int):
    """(número relativo, bytes) de cada línea desde `start` hasta `end`, con pread (sin mover el descriptor)."""
    off, n, buf = start, 0, b""
    while off < end:
        chunk = os.pread(fd, min(1 << 20, end - off), off)
        if not chunk:
            break
        off += len(chunk)
        buf += chunk
        *lines, buf = buf.split(b"\n")
        for raw in lines:
            n += 1
            yield n, raw
    if buf:
        yield n + 1, buf


def _keep_stale(st: dict) -> bool:
    """¿A `st["keep"]` le pueden faltar líneas? (no lo hay, o entre medias escribió una versión que no lo mueve)"""
    return "keep" not in st or st.get("keep_seq") != st.get("seq") or bool(st.get("keep_part"))


def _refresh_keep(fd: int, size: int, path: Path, st: dict) -> tuple[bool, dict | None]:
    """Antes de firmar una época: `st["keep"]` rehecho desde el registro, desde su último certificado. La primera vez en
    este proceso, además, el fichero entero en busca de certificados que dejaron líneas fuera (se reparan en el
    certificado siguiente). Devuelve (se puede certificar, aviso): se certifica el `keep` de las líneas que hay; si desde
    el último certificado falta una línea o una cabeza no sigue, es un aviso sellado (el fichero vivo no se compacta: ahí
    no hay huecos legítimos) y se certifica lo que Arx escribió, el `keep` que llevó línea a línea: el de la copia de un
    testigo, que las tiene todas; aquí, si lo que falta era de lo que se conserva, no casa y se dice. Sin certificado en
    el fichero (recién rotado), vale lo guardado si lo movió línea a línea un Arx que sabe de `keep`; si no, se rehace
    desde la primera línea con lo que había al empezar el fichero (`keep_start`). Si el fichero no empieza ahí (lo
    apartó otra versión), lo guardado: el certificado siguiente nombra lo que falte."""
    from arx.modules import vitals
    key = str(path)
    if key not in _repair_scanned:
        _repair_scanned.add(key)
        try:
            every = _cert_offsets(fd, size, want=1 << 30)
            whole = _fold(fd, size, every[-1]) if every else None
            done = set(st.get("repaired") or [])
            todo = [b for b in (whole or {}).get("broken") or [] if b["cert_seq"] not in done]
            if todo:
                st["repair_pending"] = todo[-8:]
        except OSError as _err:
            vitals.counted("logchain._refresh_keep", _err)
    offs: list[int] = []
    try:
        offs = _cert_offsets(fd, size)
        if not offs and not _keep_stale(st):
            return True, None
        start = st.get("keep_start")
        got = _fold(fd, size, offs[0]) if offs else _fold(fd, size, 0, start if isinstance(start, dict) else None)
    except OSError as _err:
        vitals.counted("logchain._refresh_keep", _err)
        return False, None
    if not offs and not (got and got["begins"]):
        return st.get("keep_seq") == st.get("seq"), None
    at = offs[0] if offs else 0
    if got is None or got["keep"] is None or got["seq"] != st.get("seq") or got["head"] != st.get("head"):
        return False, None                # el final no es el que dice el estado: lo dice ya la comprobación de append
    whole = not _keep_stale(st)
    st.pop("keep_part", None)
    if got["linked"] or not whole:
        st["keep"] = got["keep"]
    st["keep_seq"] = st.get("seq")
    if got["linked"] or st.get("keep_gap_told") == at:
        return True, None
    # una línea que falta de verdad sigue en rojo en la verificación (su seq o su cabeza no siguen); aquí se dice una
    # vez, sellado, y se sigue certificando lo que hay
    st["keep_gap_told"] = at
    return True, _tamper(tr("since the last public seal certificate a line of the incident log is missing or was "
                            "changed"), st, {"size": size})


def _promote_sign(entry_lines: list[dict]) -> None:
    """Tras escribir un certificado: la llave anunciada pasa a ser la de ahora y la vieja se borra en su sitio."""
    if _held():
        from arx.modules import gatesign
        for e in entry_lines:
            cert = e.get("cert") or {}
            if isinstance(cert.get("next"), str) and type(cert.get("ep")) is int:
                gatesign.ask("lc_promote", ep=cert["ep"], next=cert["next"])
        _gate_changed()
        return
    s = _read_sign()
    for e in entry_lines:
        cert = e.get("cert") or {}
        if s and s[2] is not None and cert.get("next") == public_of(s[2]):
            _write_sign(int(cert["ep"]), s[2])


def public_anchor() -> dict:
    """Lo que se puede publicar sin riesgo: el id de la cadena y la pública con la que empezó su sello público (la
    de la línea genesis, o la del primer `log_epoch` de inicio en una cadena de antes de 0.1.2)."""
    st = _load_state()
    return {k: st.get(k) for k in ("id", "pk0", "pk0_seq", "pk0_head")} if st.get("pk0") else {}


def _load_state() -> dict:
    st = config.read_json(_state_path(), {})
    return st if isinstance(st, dict) and st.get("id") and isinstance(st.get("seq"), int) else {}


def _save_state(st: dict) -> None:
    config.write_json(_state_path(), st)


def _maybe_evolve(st: dict, k: tuple[int, bytes], now: float) -> tuple[int, bytes]:
    """Una época por llamada como mucho; un reloj que va hacia atrás no la retrasa ni la adelanta. Con el disco lleno
    no avanza (04-A1): la llave se sobrescribe en su sitio y cabe, pero el estado que dice desde qué cabeza avanzó
    puede no caber, y una llave más nueva que el estado haría pasar por ajenas las líneas propias aún sin anotar."""
    ep, key = k
    at = float(st.get("ep_at") or 0)
    if config.unwritable().get("since") is not None:
        return k
    if st.get("rekey_ep") == ep and 0 <= now - at < REKEY_HOLD_S and not _rekey_delivered(ep):
        return k   # 0.1.2 (gatesign): la llave nueva no avanza hasta que la tengan los testigos (con ella verifican todo)
    fresh = int(st.get("seq", -1)) > max(int(st.get("ep_seq", st.get("seq", -1))), int(st.get("cert_seq", -1))) \
        or int(st.get("hot_seq", -1)) > int(st.get("cert_seq", -1))   # líneas nuevas, o algo grave sin certificar
    if now - at < (LINE_EPOCH_S if fresh else EPOCH_S):
        if now < at - CLOCK_BACK_S:  # el reloj volvió atrás: la época cuenta desde ahora
            st["ep_at"] = now
        return k
    if "kd2" not in st and kd2_allowed():
        st["kd2"] = ep + 1            # R3: desde esta época, la derivación v2 (sin la cabeza); T3: si sus testigos la saben
    k = _evolve_key(k, st.get("kd2"), st.get("head") or "")
    st["ep_at"] = now
    st["ep_seq"] = st.get("seq", -1)
    st["ep"] = k[0]
    return k


def _state_named() -> None:
    """The state on disk is the last one written: the lines after it carry the seal of the key of now, and with the next
    key they could not be told from someone else's."""
    config._fsync_dir(_state_path().parent)


def _evolve_key(k: tuple, kd2, head: str) -> tuple:
    """The key of the next epoch, written over this one in its place (by the gate, if it holds it)."""
    _state_named()
    ep, key = k
    if key is REMOTE:
        from arx.modules import gatesign
        r = gatesign.ask("lc_evolve", ep=int(ep), kd2=kd2 if type(kd2) is int else None, head=str(head or ""))
        _gate_changed()
        if r.get("ep") != ep + 1:
            raise gatesign.Unavailable("evolve")
        return ep + 1, REMOTE
    key = step_key(key, ep, kd2, head)
    _write_key(ep + 1, key)
    return ep + 1, key


def _once_written(do) -> bool:
    """What goes after a line that is already in the log: if it cannot be done now (the gate does not answer, the disk),
    the line is not reported as unwritten, or whoever sends it would write it again. The next write, or the check of
    every minute, does it (_reconcile_sign, _retention_due). False if it was left for them."""
    try:
        do()
        return True
    except Exception as e:  # noqa: BLE001 - solo lo que no contesta o no cabe: lo demás es un fallo y se dice
        if not isinstance(e, OSError) and not _gate_silent(e):
            raise
        _gate_changed()
        return False


def _may_move_keys() -> bool:
    """¿Puede este proceso mover las llaves del registro (avanzar la época, certificarla, empezar o sustituir la
    cadena)? Con las llaves en el gate, solo el guardián; el ExecStopPost de una parada solo sella."""
    return not _held() or config.in_service()


def _rekey_wanted() -> bool:
    """Does the gate hold a log key that was not made in it (lc_state «rekey»), and do all the witnesses know how to
    follow a replaced key (caps «rekey»)? Until they do, the key stays: a witness that cannot follow would report every
    new line as forged."""
    if (_GATE_STATE.get("st") or {}).get("rekey") is not True:
        return False
    try:
        from arx.modules import witness
        return bool(witness.rekey_ready())
    except Exception:  # noqa: BLE001 - sin poder saberlo, la de ahora sigue
        return False


REKEY_HOLD_S = 600.0   # lo que la llave nueva espera, como mucho, a que todos los testigos la tengan antes de avanzar


def _rekey_delivered(ep: int) -> bool:
    """¿Tienen ya todos los testigos la llave sustituida en la época `ep`? (lo dicen en su respuesta: rekey_ep)"""
    try:
        from arx.modules import witness
        targets = witness.settings()["targets"]
        return all(witness.tst_rekey(t["url"]) >= ep for t in targets)
    except Exception:  # noqa: BLE001 - sin poder saberlo, avanza como siempre
        return True


def _rekey_told(st: dict, k: tuple) -> bool:
    """Is the last line of the log the one that says the next epoch has another key? (then it can change)"""
    return k[1] is REMOTE and st.get("rekey_line") == [st.get("seq"), k[0] + 1]


def _rekey_line(k: tuple) -> dict:
    """The line that says it, sealed with the key it replaces. It goes on its own and to disk, with its state, before the
    key changes: a cut in between leaves the key of now, and whoever writes next completes the change."""
    return normalize({"at": _now_iso(), "kind": "log_rekey", "sev": "info", "from_ep": k[0] + 1, "fp_key": "log_rekey",
                      "detail": tr("the incident log key is replaced from epoch {ep} on by one only Arx's gate has held; "
                                   "the witnesses receive it over their pinned channel", ep=k[0] + 1)})


def _rekey_done(st: dict, k: tuple, now: float) -> None:
    """The state after the change (or after a cut between the change and its state)."""
    at = st.get("rekey_line")
    st.update(ep_at=now, ep_seq=at[0] if isinstance(at, list) else st["seq"], ep=k[0], rekey_ep=k[0])


def _rekey_unnoted(st: dict, k: tuple) -> bool:
    at = st.get("rekey_line")
    return k[1] is REMOTE and isinstance(at, list) and at[1:] == [k[0]] and st.get("rekey_ep") != k[0] and \
        (_GATE_STATE.get("st") or {}).get("rekey") is False


def _rekey(k: tuple) -> tuple:
    """The key of the next epoch is a new one the gate makes (not derived from this one)."""
    from arx.modules import gatesign
    _state_named()
    r = gatesign.ask("lc_rekey", ep=int(k[0]))
    _gate_changed()
    if r.get("ep") != k[0] + 1:
        raise gatesign.Unavailable("rekey")
    return k[0] + 1, REMOTE


def _fresh_keys() -> tuple[tuple, str]:
    """A new chain's keys: the HMAC key at epoch 0 and the first key of its public seal. ((0, key), public seal key)."""
    if _held():
        from arx.modules import gatesign
        r = gatesign.ask("lc_genesis")
        _gate_changed()
        if r.get("ep") != 0 or not isinstance(r.get("pk"), str):
            raise gatesign.Unavailable("genesis")
        return (0, REMOTE), r["pk"]
    k = (0, secrets.token_bytes(32))
    _write_key(*k, fresh=True)
    seed = secrets.token_bytes(32)          # L3-2: el sello público empieza con la cadena
    _write_sign(0, seed, fresh=True)
    return k, public_of(seed)


def next_due(now: float | None = None) -> float | None:
    """Punto 7 (c): segundos hasta que lo grave ya escrito se pueda certificar (para que el latido despierte entonces),
    o None si no hay nada grave sin certificar."""
    st = _load_state()
    if not st or int(st.get("hot_seq", -1)) <= int(st.get("cert_seq", -1)):
        return None
    now = time.time() if now is None else now
    gap = HOT_FLOOD_S if (st.get("cert_last") or {}).get("hot") and now - float(st.get("cert_at") or 0) <= 600 \
        else HOT_EPOCH_S
    at = max(float(st.get("ep_at") or 0) + LINE_EPOCH_S, float(st.get("cert_at") or 0) + gap)
    return max(0.0, at - now)


def last_cert() -> dict | None:
    """El último certificado escrito (seq, cabeza, keep, época, si fue por algo grave): el punto de control que se
    publica fuera (extanchor) coincide así con un certificado que el testigo puede cotejar."""
    c = _load_state().get("cert_last")
    return dict(c) if isinstance(c, dict) else None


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


def _write_all(fd: int, data: bytes) -> None:
    """Todo o nada: con el disco lleno `write` puede escribir solo una parte (y solo da ENOSPC si no escribió nada). Un
    trozo de línea sin su salto quedaría como «alguien escribió en el registro» (04-A1): se recorta a como estaba y se
    lanza ENOSPC."""
    pre = os.fstat(fd).st_size
    try:
        done = os.write(fd, data)
        while done < len(data):
            n = os.write(fd, data[done:])
            if n <= 0:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            done += n
        _datasync(fd)
    except OSError:
        try:
            os.ftruncate(fd, pre)
            os.fsync(fd)
        except OSError:
            pass
        raise


# ── sellar ───────────────────────────────────────────────────────────────────
def _seal(entry: dict, st: dict, k: tuple[int, bytes], extra: dict | None = None) -> bytes:
    """`entry` como la siguiente de la cadena: actualiza st (seq, cabeza) y devuelve la línea."""
    return _seal_all([(entry, extra)], st, k)[0]


def _seal_body(entry: dict, st: dict, k: tuple[int, bytes], extra: dict | None = None, fs=None) -> dict:
    """The sealed body of `entry` as the next line of the chain (st advances). `fs` seals it first with the line's own
    key (fsseal); the epoch's seal covers that one too."""
    ep, key = k
    chain = {"seq": st["seq"] + 1, "ep": ep, "prev": st["head"], **(extra or {})}
    if isinstance(st.get("kd2"), int):
        chain["kd2"] = st["kd2"]
    body = {**entry, FIELD: chain}
    if fs is not None:
        chain["fs"] = fs(body)
    chain["mac"] = mac_of(key, body)
    _advance(st, body)
    return body


def _said_kept(entry: dict, extra: dict | None) -> dict | None:
    """The extra of a line, saying on the line itself that the compaction keeps it when its kind is one an earlier
    version does not know: every version since `keep` exists keeps a line that names its unsealed ones, and an empty
    mark names none. Without it, after going down with a permit that version counted fewer lines than the certificate
    and its doctor called an intact log broken."""
    if entry.get("kind") in COMPACT_KEEP_KINDS - COMPACT_KEEP_KINDS_FIRST:
        return {"unsealed": {}, **(extra or {})}
    return extra


def _seal_all(items: list, st: dict, k: tuple) -> list[bytes]:
    """Several lines in a row ([(entry, extra)]): with the key here, one by one; with the gate's, in one request."""
    from arx.modules import gatesign
    items = [(json.loads(json.dumps(e)), json.loads(json.dumps(x)) if x else None)
             for e, x in ((e, _said_kept(e, x)) for e, x in items)]
    kd2 = st.get("kd2") if isinstance(st.get("kd2"), int) else None
    info = _tree_info(st, k)
    if k[1] is REMOTE:
        r = gatesign.ask("lc_seal", body={"ep": k[0], "seq": st["seq"], "head": st["head"], "kd2": kd2,
                                          "items": [[e, x] for e, x in items],
                                          **({"id": st["id"]} if info is not None else {})})
        chains, now = r.get("chains"), r.get("fs")
        if isinstance(_GATE_STATE["st"], dict) and isinstance(now, dict):
            _GATE_STATE["st"]["fs"] = now
    else:
        chains, _now = _tree_seal(st["id"], k, st, items)
    if not isinstance(chains, list) or len(chains) != len(items):
        raise gatesign.Unavailable("seal")
    out = []
    for (e, x), got in zip(items, chains):
        # el gate sella lo que se le mandó: la misma cadena que haría este proceso, con sus sellos
        want = {"seq": st["seq"] + 1, "ep": k[0], "prev": st["head"], **(x or {})}
        if kd2 is not None:
            want["kd2"] = kd2
        if not _same_chain(got, want, info is not None):
            raise gatesign.Unavailable("seal")
        body = {**e, FIELD: got}
        _advance(st, body)
        out.append(_line_bytes(body))
    return out


def _same_chain(got, want: dict, fs: bool) -> bool:
    """Is the seal who has the keys gave for this line and nothing else? (`fs`: with the line's own key)"""
    from arx.modules import fsseal
    if not isinstance(got, dict) or not isinstance(got.get("mac"), str) or isinstance(got.get("fs"), str) is not fs:
        return False
    rest = {n: v for n, v in got.items() if n != "mac" and n not in fsseal.FIELDS}
    if "fs_tree" in got and rest.get("unsealed") == {} and "unsealed" not in want:
        del rest["unsealed"]
    ask, bound = want.get("fs_bound"), got.get("fs_bound")
    if (ask is None) is not (bound is None) or \
            (ask is not None and (not isinstance(bound, dict) or {n: bound.get(n) for n in ask} != ask)):
        return False
    return rest == {n: v for n, v in want.items() if n != "fs_bound"}


def _mac_matches(k: tuple, obj: dict) -> bool:
    """Does this line carry the seal of the key `k`? (with the gate's key, the gate says; no answer raises)"""
    if k[1] is REMOTE:
        from arx.modules import gatesign
        r = gatesign.ask("lc_check", body={"bodies": [obj]})
        got = r.get("checks") if isinstance(r.get("checks"), list) else []
        if not got or got[0] is None:
            raise gatesign.Unavailable("check")
        return got[0] is True
    return hmac.compare_digest(str((obj.get(FIELD) or {}).get("mac") or ""), mac_of(k[1], obj))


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
    k, pk = _fresh_keys()
    st = {"v": 1, "id": chain_id, "seq": -1, "head": genesis_prev(chain_id), "ep_at": now, "cert_seq": -1,
          "pk0": pk, "pk0_seq": 0, "pk0_head": genesis_prev(chain_id), "keep": keep_genesis(chain_id),
          "ep_seq": -1, "cert_at": now, "ep": 0, **({"kd2": 1} if kd2_allowed() else {})}
    first = {"id": chain_id, "legacy_bytes": off, "legacy_sha256": h.hexdigest(), "pk": pk}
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


def _own_gone() -> str:
    return tr("lines Arx wrote unsealed (while its gate was not sealing) were changed or removed before they were bound")


# 0.1.3: el trozo de línea que deja un corte a media escritura. No puede quedarse en el registro (una línea que no se
# lee es siempre un problema para quien lo verifica) ni perderse: aparte, con su número de bytes y su sha256, que dice
# la línea sellada siguiente. Lo que trae: "ino" y "start", el sitio que ocupaba; "told", si ya se dijo.
PIECES = "logchain-pieces.json"
PIECES_MAX = 16                  # trozos de los que se guarda el número y el sha256
PIECES_WHOLE = 4                 # y de estos, los últimos, el contenido
PIECE_MAX = 64 * 1024            # lo que se guarda de cada uno, como mucho
PIECES_KEPT_S = 90 * 86400.0
_pieces_look = [True]            # ¿puede haber trozos por decir? (al empezar el proceso, y tras apartar uno)


def _pieces_path() -> Path:
    return config.state_dir() / PIECES


def _pieces() -> list[dict]:
    data = config.read_json(_pieces_path(), {})
    rows = data.get("pieces") if isinstance(data, dict) else None
    return [p for p in rows if isinstance(p, dict) and type(p.get("bytes")) is int and isinstance(p.get("sha256"), str)
            and type(p.get("start")) is int] if isinstance(rows, list) else []


def _pieces_save(rows: list[dict]) -> bool:
    rows = rows[-PIECES_MAX:]
    rows = [{k2: v for k2, v in p.items() if k2 != "data"} for p in rows[:-PIECES_WHOLE]] + rows[-PIECES_WHOLE:]
    return config.write_json(_pieces_path(), {"pieces": rows}) is not False


def _named(pieces) -> list[dict]:
    return [{"bytes": p["bytes"], "sha256": p["sha256"]} for p in pieces]


def _set_aside(fd: int, start: int) -> None:
    """El final del registro desde `start` (un trozo sin salto de línea), a su fichero y, con él en el disco, fuera del
    registro. OSError si no cabe o no se puede: el registro sigue como estaba. Con el cerrojo del registro."""
    fst = os.fstat(fd)
    raw = os.pread(fd, fst.st_size - start, start)
    sha = hashlib.sha256(raw).hexdigest()
    one = {**_aside_now(time.time()), "ino": fst.st_ino, "start": start, "bytes": len(raw), "sha256": sha,
           "data": base64.b64encode(raw[:PIECE_MAX]).decode("ascii")}
    same = ("ino", "start", "sha256")
    try:
        kept = _pieces_save([p for p in _pieces() if p.get("told") or any(p.get(x) != one[x] for x in same)] + [one])
    except OSError as e:
        config.note_unwritable(_pieces_path(), e)
        raise
    if not kept:
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
    _pieces_look[0] = True
    if os.fstat(fd).st_size != fst.st_size:
        raise OSError(errno.EBUSY, os.strerror(errno.EBUSY))     # alguien escribe a la vez, fuera del cerrojo
    os.ftruncate(fd, start)
    os.fsync(fd)


def _pieces_waiting(ino: int, upto: int) -> list[dict]:
    """Los trozos apartados que ninguna línea sellada ha dicho aún: `upto`, dónde acaba la última sellada."""
    return [p for p in _pieces() if not p.get("told") and p.get("ino") == ino and p["start"] >= upto]


def _pieces_told(said: list[dict]) -> None:
    keys = [(p.get("ino"), p["start"], p["sha256"]) for p in said]
    _pieces_save([{**p, "told": True} if (p.get("ino"), p["start"], p["sha256"]) in keys else p for p in _pieces()])


def _pieces_clean(now: float) -> None:
    """Los trozos de hace más de PIECES_KEPT_S se van (lo que se dijo de ellos sigue en el registro)."""
    if not os.path.lexists(_pieces_path()):
        return
    from arx import obstime
    with config.locked("logchain"):
        rows = _pieces()
        keep = [p for p in rows if type(p.get("at")) is int
                and obstime.elapsed_for(p.get("mark"), now - p["at"]) < PIECES_KEPT_S]
        if not keep:
            treeops.remove(_pieces_path())
        elif len(keep) != len(rows):
            _pieces_save(keep)


def _tail_start(fd: int, size: int) -> int:
    """Dónde empieza el trozo sin salto con el que acaba el fichero (`size` si no hay)."""
    at = size
    while at > 0:
        lo = max(0, at - 64 * 1024)
        cut = os.pread(fd, at - lo, lo).rfind(b"\n")
        if cut >= 0:
            return lo + cut + 1
        at = lo
        if size - at > MAX_FOREIGN:
            return size
    return 0


def _foreign(fd: int, st: dict, k: tuple[int, bytes], size: int, path=None) -> tuple[list[dict], dict | None, int]:
    """Bytes que aparecieron tras lo último que Arx anotó. Tres casos:
      · líneas selladas que siguen la cadena con la llave de ahora: Arx las escribió y murió antes de anotar el estado
        (se adoptan, también la que ata justo las sin sellar que lleva delante);
      · líneas que Arx escribió sin sellar porque la cadena falló (FIELD = {"error": …}): se atan a la siguiente con
        su número y su sha256;
      · un trozo al final, sin su salto, y las llaves por línea dicen que se gastaron las de unas líneas que no están: un
        corte a media escritura. El trozo se aparta (_set_aside) y la siguiente dice qué era;
      · cualquier otra cosa: alguien escribió en el registro.
    Devuelve (manipulaciones, atadura de lo no sellado, dónde acaba la última línea sellada)."""
    from arx.modules import fsseal
    start = upto = int(st.get("size") or 0)
    n = size - start
    if n > MAX_FOREIGN:
        return [_tamper(tr("{n} bytes were added to the incident log by something other than Arx", n=n), st,
                        {"size": size})], None, upto
    data = os.pread(fd, n, start)
    unsealed, raw_unsealed = 0, hashlib.sha256()
    ep = k[0]
    parts = data.split(b"\n")
    if parts and parts[-1] == b"":
        parts.pop()
    seen_unsealed: list[bytes] = []
    ends = 0
    for i, raw in enumerate(parts):
        ends += len(raw) + 1
        partial = i == len(parts) - 1 and not data.endswith(b"\n")
        obj = None if partial else parse(raw)
        chain = (obj or {}).get(FIELD)
        if isinstance(chain, dict) and set(chain) == {"error"}:
            unsealed += 1
            raw_unsealed.update(raw + b"\n")
            seen_unsealed.append(raw)
            continue
        tie = {"n": unsealed, "sha256": raw_unsealed.hexdigest()} if unsealed else {}
        if (isinstance(chain, dict) and (chain.get("unsealed") or {}) == tie and chain.get("seq") == st["seq"] + 1
                and chain.get("prev") == st["head"] and chain.get("ep") == ep
                and _mac_matches(k, obj)):
            _advance(st, obj)
            upto = start + ends      # con las de antes sin sellar, que esta ya ata
            unsealed, raw_unsealed = 0, hashlib.sha256()
            continue
        info = _tree_info(st, k) if partial else None
        if info and fsseal.relation(info, st["seq"], st["head"])[0] == "gap":
            try:
                _set_aside(fd, size - len(raw))
                continue
            except OSError as e:
                if e.errno in (errno.ENOSPC, errno.EDQUOT, errno.EBUSY):
                    raise                # sin sitio (o alguien escribe a la vez): nada cambió, y se repite después
                _left_to_guardian(e, path)
        return [_tamper(tr("lines were added to the incident log by something other than Arx"), st,
                        {"size": size, "line": raw[:200].decode("utf-8", "replace")})], None, upto
    own = _own_of(path) if path is not None else []
    if own and not _is_subsequence(own, seen_unsealed):
        return [_tamper(_own_gone(), st, {"size": size, "own": len(own), "found": len(seen_unsealed)})], None, upto
    if unsealed:
        return [], {"unsealed": {"n": unsealed, "sha256": raw_unsealed.hexdigest()}}, upto
    return [], None, upto


def append(path: Path, entry: dict | None, now: float | None = None, more: list | tuple = ()) -> dict:
    """Escribe `entry` sellada. Si el fichero no es lo que Arx dejó, antes escribe (sellado) lo que encontró. Sin
    `entry` solo comprueba (el latido, cada minuto): lo que alguien tocó se anota aunque no haya incidentes.
    `more`: las que van detrás, selladas y escritas de una vez, todas o ninguna; el resultado dice cuántas (`more`: 0 si
    esta llamada apartó el registro, y entonces quedan por escribir)."""
    was = getattr(_tree_seen, "on", False)
    _tree_seen.on = True
    try:
        with config.locked("logchain"):
            for left in (2, 1, 0):
                info = _append(path, entry, now, more, left)
                if not info.pop("again", False):
                    break
            return info
    finally:
        _tree_seen.on = was
        if not was:
            _tree_seen.tree = _tree_seen.held = None


def _append(path: Path, entry: dict | None, now: float | None, more: list | tuple = (), left: int = 0) -> dict:
    """One write. `left`: how many more this call can make; {"again": True} asks for one, with `entry` still unwritten (the
    line that says the key changes goes on its own, and to disk, before the change: _rekey_line)."""
    now = time.time() if now is None else now
    if entry is not None:
        entry = normalize(entry)
        entry.pop(FIELD, None)
        more = [normalize(e) for e in more]
        for e in more:
            e.pop(FIELD, None)
    with config.locked("logchain"):
        fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
        try:
            fst = os.fstat(fd)
            size = fst.st_size
            st, k = _load_state(), _read_key()
            if st and k is not None and k[1] is REMOTE:
                st["ep"] = k[0]            # 0.1.2 (gatesign): la época de ahora, para head() sin preguntar al gate
            seq_loaded = st.get("seq")
            out: list[bytes] = []
            tampers: list[dict] = []
            extra = None
            restarted = False
            certs: list[dict] = []  # L3-2: certificados de época por escribir antes que nada
            clean = False          # el fichero es exactamente lo que Arx dejó: se puede avanzar la llave y rotar
            if entry is None and (not st or k is None):
                return {}            # sin cadena todavía: la primera línea la empieza
            if st and k is not None and st.get("rotating"):
                st = _finish_rotation(st, fst, path)
            movers = _may_move_keys()
            if st and k is not None and movers:
                _reconcile_sign(fd, size)
            if (not st or k is None) and not movers:
                from arx.modules import gatesign
                raise gatesign.Unavailable("genesis")   # una cadena nueva solo la empieza el guardián (o sin gate)
            if not st or k is None:
                lines, st, k, extra = _genesis(fd, size, st, now)
                out += lines
                restarted = extra is None
                clean = True
            else:
                found = {"size": size, "ino": fst.st_ino}
                expected = upto = int(st.get("size") or 0)
                if (st.get("ino"), st.get("dev")) != (fst.st_ino, fst.st_dev):
                    tampers.append(_tamper(tr("the incident log was replaced or deleted (another file at its "
                                              "path)"), st, found))
                elif size < expected:
                    upto = 0             # un trozo que se apartó de lo que ya estaba anotado se dice con el recorte
                    tampers.append(_tamper(tr("the incident log was cut: it is {a} bytes shorter than Arx left it",
                                              a=expected - size), st, found))
                elif size > expected:
                    tampers, extra, upto = _foreign(fd, st, k, size, path)
                    size = found["size"] = os.fstat(fd).st_size      # sin el trozo que apartó, si lo había
                    if left and movers and not tampers and extra is None and _rekey_told(st, k):
                        # la que dice que la llave cambia, sin su estado (un corte): con él en el disco, cambia
                        st.update(size=size, ino=fst.st_ino, dev=fst.st_dev)
                        if _save_state_or_raise(st):
                            return {"again": True}
                else:
                    last = parse(_last_line(fd, size) or b"")
                    own = _own_of(path)
                    if own:
                        # 0.1.2 (gatesign, G4): lo que el guardián escribió sin sellar ya no está (el fichero vuelve a
                        # medir lo que dejó sellado): quitado antes de atarlo
                        tampers.append(_tamper(_own_gone(), st, {**found, "own": len(own), "found": 0}))
                    elif last is None or head_of(last) != st.get("head"):
                        tampers.append(_tamper(tr("the end of the incident log was edited"), st, found))
                    else:
                        clean = True
                if _needs_nl(fd, size):
                    out.append(b"\n")
            rot_dirty = False
            if entry is None and st.get("id"):   # el repaso de cada minuto mira también los apartados (R4)
                listed = json.dumps(st.get("rotated"), sort_keys=True)
                tampers += _check_rotated(st, path)
                rot_dirty = json.dumps(st.get("rotated"), sort_keys=True) != listed
            before = (st.get("seq"), st.get("ep_at"))
            if movers and not restarted and _rekey_unnoted(st, k):
                _rekey_done(st, k, now)      # un corte entre el cambio de la llave y su estado
            # 0.1.3 (fsseal): lo que hay que decir antes de seguir si las llaves por línea no van donde el registro
            fresh = restarted or st.get("seq") == -1
            pieces = [] if fresh or not (extra is not None or _pieces_look[0]) else _pieces_waiting(fst.st_ino, upto)
            need = [] if fresh else _tree_need(path, st, k, entry, tampers, pieces)
            if pieces and not (entry is None and config.unwritable().get("since") is not None):
                first = [e for e in [x for x, _x in need] + tampers if e.get("kind") in ("log_tamper", "log_seal_gap")]
                if not first:
                    tampers.append(_tamper(tr("the incident log ended in the middle of a line Arx had not sealed; the "
                                              "piece is kept in {file}", file=PIECES), st, {"pieces": _named(pieces)}))
                elif first[0]["kind"] == "log_tamper":
                    first[0]["found"] = {**first[0]["found"], "pieces": _named(pieces)}
            clean = clean and not need and not tampers
            announce = False
            if st.get("seq") == seq_loaded and movers and not need:
                # sin líneas selladas propias por anotar (04-A1): si se acaban de adoptar, la llave avanzaría desde una
                # cabeza que el estado del disco aún no tiene, y si el estado no cabe, la siguiente escritura las haría
                # pasar por ajenas. Las sin sellar no cuentan (no llevan sello; las ata la siguiente sellada)
                if clean and _rekey_told(st, k) and (_GATE_STATE.get("st") or {}).get("rekey") is True:
                    k = _rekey(k)            # dicho y en el disco: ahora sí
                    _rekey_done(st, k, now)
                elif clean and left and k[1] is REMOTE and _rekey_wanted():
                    # 0.1.2 (gatesign): una llave del registro que no nació en el gate (la escribió `arx setup` antes del
                    # servicio, o un Arx anterior): la línea que lo dice va sellada con ella y, desde la época siguiente,
                    # otra que solo ha tenido el gate. Los testigos la reciben por su canal fijado, en el latido
                    announce = True
                ep_before = k[0]
                k = k if announce else _maybe_evolve(st, k, now)
                if k[0] != ep_before and clean and not tampers:   # L3-2: cerrar la época activa con su certificado
                    # B3: lo que firma, rehecho desde el registro (desde su último certificado), no desde el estado: una
                    # versión anterior que escribió entre medias no movía `keep`
                    sure, broke = _refresh_keep(fd, size, path, st)
                    if broke is not None:
                        tampers.append(broke)
                    cert = _epoch_cert(st, k[0], now) if sure else None
                    if cert is not None:
                        certs.append(cert)
                        if cert["cert"].get("start") and not st.get("pk0"):
                            st.update(pk0=cert["cert"]["next"], pk0_seq=st["seq"] + 1, pk0_head=st["head"])
            st.setdefault("month", time.strftime("%Y-%m", time.gmtime(now)))
            rotate = (entry is not None and clean and not out and extra is None and not tampers and not announce
                      and _rotation_due(st, size, now))
            if rotate and "keep" in st and _keep_stale(st):
                # el fichero nuevo empieza con el `keep` de este: rehecho antes de apartarlo
                _sure, broke = _refresh_keep(fd, size, path, st)
                if broke is not None:
                    tampers.append(broke)     # se anota aquí; se aparta en la escritura siguiente
                    rotate = False
            if rotate:
                # L3-2: un cierre de época pendiente va delante de la entrada, ya en el fichero nuevo
                info = _rotate(path, fd, st, k, entry, now, pre=[normalize(c) for c in certs])
                if info is not None:
                    return info
                need = _tree_need(path, st, k, entry, tampers)    # lo sellado para el fichero nuevo no llegó a usarse
            if announce:
                entry, more = None, ()       # va detrás, en otra escritura
            room = -1
            todo = need + [(x, None) for x in [normalize(c) for c in certs] + list(tampers)
                           + ([_rekey_line(k)] if announce else [entry, *more] if entry is not None else [])]
            if todo:   # 0.1.2 (gatesign): con la llave del gate, todas en una sola petición
                if extra is not None:
                    todo[0] = (todo[0][0], {**extra, **(todo[0][1] or {})})
                # el sitio, antes de gastar sus llaves (fsseal): un disco que sigue lleno no gasta más en cada intento
                room = sum(map(len, out)) + _seal_room(todo)
                if _sealed_unwritten(st, k):
                    _probe_state(st)
                if not _reserve(fd, size, room):
                    raise OSError(errno.ENOSPC, tr("no room to note where the incident log ends"))
                out += _seal_all(todo, st, k)
                extra = None
            tampers += [e for e, _x in need if e.get("kind") == "log_tamper"]
            info = {"seq": st["seq"], "head": st["head"], "ep": k[0], "id": st["id"], "tamper": bool(tampers)}
            if extra is not None and isinstance(extra.get("unsealed"), dict):
                info["unsealed_waiting"] = extra["unsealed"].get("n")
            if not any(x != b"\n" for x in out):
                # solo comprobar y todo en orden. Si adoptó líneas propias (murió antes de anotarlas), se anota; si
                # hay líneas sin sellar esperando, se dejan para la próxima sellada, que las ata
                if extra is None and (size != int(st.get("size") or 0) or (st.get("seq"), st.get("ep_at")) != before
                                      or rot_dirty):
                    st.update(size=size, ino=fst.st_ino, dev=fst.st_dev)
                    _save_state(st)
                elif extra is not None and st.get("ep_at") != before[1]:
                    # la llave avanzó: su hora se anota aunque haya líneas sin sellar esperando (si no, cada repaso
                    # la volvería a avanzar); el tamaño no se mueve, para que la próxima sellada las ate
                    saved = _load_state()
                    saved["ep_at"] = st["ep_at"]
                    for k2 in ("ep_seq", "kd2", "ep", "rekey_ep"):
                        if k2 in st:
                            saved[k2] = st[k2]
                    _save_state(saved)
                if not pieces:
                    _pieces_look[0] = False
                return info
            # el estado nuevo, preparado ANTES de la línea (en el .arx-tmp, con fsync): si no cabe, la línea no se añade
            # (antes se añadía y se deshacía con ftruncate, que el núcleo niega a una orden sobre el registro). Un corte
            # entre la línea y su estado deja una línea final sellada que encadena con el estado de antes: la siguiente
            # escritura la adopta (_foreign), sin decir que la tocó nadie
            data = b"".join(out)
            pre = os.fstat(fd).st_size
            if pre == size and len(data) <= room:
                room = 0                 # ya reservado
            st.update(size=pre + len(data), ino=fst.st_ino, dev=fst.st_dev)
            try:
                ready = config.prepare_json(_state_path(), st)
            except OSError as e:
                if config.note_unwritable(_state_path(), e):
                    raise OSError(errno.ENOSPC, tr("no room to note where the incident log ends")) from e
                raise
            if room and not _reserve(fd, pre, len(data)):
                ready.discard()          # sin sitio para la línea entera: nada, y ningún trozo que deshacer
                raise OSError(errno.ENOSPC, tr("no room to note where the incident log ends"))
            try:
                _write_all(fd, data)
            except OSError:
                ready.discard()
                raise
            post = os.fstat(fd)
            if (post.st_size, post.st_ino, post.st_dev) != (pre + len(data), fst.st_ino, fst.st_dev):
                ready.discard()          # alguien escribió a la vez, fuera del cerrojo: el estado, el de verdad
                st.update(size=post.st_size, ino=post.st_ino, dev=post.st_dev)
                _save_state_or_raise(st)
            else:
                try:
                    # el nombre nuevo no va al disco en cada línea: tras un corte puede volver un estado de unas líneas
                    # antes, y las que faltan se adoptan (encadenan y llevan el sello de la llave de ahora). Antes de
                    # cambiar esa llave, sí (_state_named)
                    ready.commit(sync=bool(certs or tampers or restarted or announce))
                except OSError as e:     # la línea ya está y encadena: la siguiente la adopta
                    config.note_unwritable(_state_path(), e)
            config._note_written(path)   # el registro vuelve a caber (para «disco lleno», por ruta)
            _own_unsealed[:] = [x for x in _own_unsealed if x[0] != str(path)]   # G4: atadas por lo de ahora
            if certs:
                # el certificado escrito anuncia la llave siguiente: si no se promueve ahora, la próxima escritura
                _once_written(lambda: _promote_sign(certs))
                _skeleton_add([parse(x) for x in out if b'"log_epoch"' in x])
            if pieces:
                _once_written(lambda: _pieces_told(pieces))
            _pieces_look[0] = False
            appended.notify()
            return {"seq": st["seq"], "head": st["head"], "ep": k[0], "id": st["id"],
                    "tamper": bool(tampers) or restarted, "more": len(more), **({"again": True} if announce else {})}
        finally:
            os.close(fd)


def _sealed_unwritten(st: dict, k: tuple) -> bool:
    """Did the last write end after sealing and before its lines were there? (or does this process know of a full disk)"""
    from arx.modules import fsseal
    info = _tree_info(st, k)
    return bool(info) and fsseal.relation(info, st["seq"], st["head"])[0] == "gap" or \
        config.unwritable().get("since") is not None


def _probe_state(st: dict) -> None:
    """Room for the state, before spending the keys of the next lines. ENOSPC if there is none."""
    try:
        config.prepare_json(_state_path(), st).discard()
    except OSError as e:
        if config.note_unwritable(_state_path(), e):
            raise OSError(errno.ENOSPC, tr("no room to note where the incident log ends")) from e
        raise


def _seal_room(todo: list) -> int:
    """What these lines take in the log at most, with their seals."""
    return sum(len(json.dumps(e)) + (len(json.dumps(x)) if x else 0) + 1024 for e, x in todo)


FALLOC_FL_KEEP_SIZE = 1


def _reserve(fd: int, off: int, n: int) -> bool:
    """El sitio de `n` bytes desde `off`, reservado antes de escribirlos (fallocate sin cambiar el tamaño): sin él, la
    escritura no se queda a medias por un disco lleno. False si no hay sitio; True si quedó reservado o si este sistema
    de ficheros no sabe reservar (entonces, como siempre)."""
    if n <= 0 or not sys.platform.startswith("linux"):
        return True
    import ctypes
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        rc = libc.fallocate(ctypes.c_int(fd), ctypes.c_int(FALLOC_FL_KEEP_SIZE), ctypes.c_longlong(off),
                            ctypes.c_longlong(n))
    except (OSError, AttributeError):
        return True
    if rc == 0:
        return True
    return ctypes.get_errno() not in (errno.ENOSPC, errno.EDQUOT)


def _save_state_or_raise(st: dict) -> bool:
    try:
        return config.write_json(_state_path(), st) is not False
    except config.NotDurable:   # el estado que hay ya es este, y cuadra con la línea: quitarla parecería un registro recortado
        return True
    except OSError as e:
        if config.note_unwritable(_state_path(), e):
            return False
        raise


def _left_to_guardian(e: OSError, path) -> None:
    """Fuera del servicio, con los árboles de Arx guardados, quitar el trozo del final solo puede el guardián, que lo hace en
    su vuelta de cada minuto. Una orden no escribe detrás de él: lanza (como con el cerrojo ocupado) y se repite."""
    if e.errno in (errno.EPERM, errno.EACCES) and not config.in_service():
        raise config.NotYet(e.errno, tr("the incident log ends in the middle of a line, and Arx's guardian puts it in "
                                        "order within a minute: repeat the command then"), str(path or "")) from e


def _whole_tail(fd: int, path=None) -> bool:
    """¿Acaba el registro en una línea entera? Un trozo (un corte a media escritura) se aparta: la línea que se añade ahora
    no puede ir pegada a él, y la sellada siguiente dice qué era. False si no se pudo apartar."""
    if not _needs_nl(fd, os.fstat(fd).st_size):
        return True
    try:
        with config.locked("logchain"):       # con él, nadie está a media escritura
            size = os.fstat(fd).st_size
            start = _tail_start(fd, size)
            if start < size:
                _set_aside(fd, start)
            return not _needs_nl(fd, start)
    except OSError as e:                      # ni sitio ni permiso, o el cerrojo no llega: empieza en una línea nueva
        _left_to_guardian(e, path)
        return not _needs_nl(fd, os.fstat(fd).st_size)


def append_unsealed(path: Path, entry: dict, error: str) -> None:
    """Si la cadena falla, el incidente se escribe igual (perderlo es peor) y la siguiente línea sellada lo ata."""
    entry = normalize(entry)
    entry[FIELD] = {"error": str(error)[:200]}
    line = _line_bytes(entry)
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
    try:
        _write_all(fd, (b"" if _whole_tail(fd, path) else b"\n") + line)
    finally:
        os.close(fd)
    if config.in_service() and len(_own_unsealed) < OWN_UNSEALED_MAX:
        _own_unsealed.append((str(path), line.rstrip(b"\n")))   # 0.1.2 (gatesign, G4): lo que escribió sin sellar
    config._note_written(path)
    appended.notify()


# 0.1.2 (gatesign, G4): las líneas que el guardián escribió sin sellar desde la última sellada, tal cual. Al atarlas,
# lo que se lee del fichero tiene que llevarlas, en su orden (entre medias puede haber otras: las de la CLI); si no,
# alguien las cambió o las quitó antes de atarlas: log_tamper
_own_unsealed: list[tuple[str, bytes]] = []
OWN_UNSEALED_MAX = 4096


def _own_of(path) -> list[bytes]:
    return [raw for p, raw in _own_unsealed if p == str(path)]


def _is_subsequence(want: list[bytes], have: list[bytes]) -> bool:
    it = iter(have)
    return all(any(w == h for h in it) for w in want)


# ── la cola en memoria (disco lleno) ─────────────────────────────────────────
# Revisión de la pista (R2, R7, R8, R10):
#   · solo en el servicio. Una CLI o un gancho de dpkg que encolara perdería el incidente al salir: fuera del servicio
#     `record` lanza, como siempre (quien escribe a mano tiene que saber que no se anotó);
#   · lo repetido se agrupa (misma `fp_key`, o mismo kind+detail) con un contador: un bloqueo que vence en cada barrido
#     con el disco lleno era una línea más por barrido, y 300 barridos echaban de la cola el `reverse_shell` crítico;
#   · llena, sale lo menos grave y más viejo; nunca un high/crit para meter un low/info (lo nuevo y leve se descarta y
#     se cuenta);
#   · un cerrojo vencido (LockTimeout) también encola: escribir sin sellar mientras otro escribe daba `log_tamper` falsos.
_queue: collections.deque = collections.deque()   # [{"when", "entry", "n", "last", "key"}] en orden de llegada
_qindex: dict = {}                                 # clave de agrupación → elemento de la cola
_queue_dropped = [0]
_queue_lock = threading.Lock()
# 0.1.2 · apagado: con el disco en reposo y la cola llena, lo que llega después va en orden a /run/arx
# (config.RestSpool), agrupado igual (misma clave y no más grave: una repetición más) y se escribe detrás de la cola
_rest_spool = config.RestSpool("rest-incidents.jsonl")
_spooled: dict = {"on": False, "looked": False, "seq": 0, "keys": {}, "reps": {}}
_SPOOL_RUN = os.urandom(4).hex()   # las líneas de este proceso (las de un arranque anterior no llevan sus repeticiones)
SPOOL_KEYS_MAX = 4096
_arrival = itertools.count(1)       # el orden de llegada, en la cola y en /run (dos con la misma hora no se cruzan)
_SEV_ORDER = {"info": 0, "low": 1, "med": 2, "medium": 2, "high": 3, "crit": 4}


def _rank(entry: dict) -> int:
    return _SEV_ORDER.get(str(entry.get("sev") or "info"), 1)


def _qkey(entry: dict):
    return entry.get("fp_key") or (entry.get("kind"), entry.get("detail"))


def record(path: Path, entry: dict, sealed_only: bool = False) -> dict:
    """Lo que usa `response.record`: sellada; si la cadena falla, sin sellar (la siguiente la ata); en el servicio, si no
    cabe en el disco o el cerrojo no llega, a una cola en memoria de QUEUE_MAX que se vuelca en orden en cuanto se
    puede. Devuelve la información de la línea, {"queued": True} si espera, o {} si se escribió sin sellar. Con el
    disco en reposo (un apagado sin terminar), a la cola también. `sealed_only`: o se sella ahora, detrás de lo que
    espera, o no se escribe ni espera ({}, con `gate` si es el gate quien no sella): quien la dice la repite."""
    if sealed_only:
        if config.disk_resting():
            return {}
        flush_queued(path)
        if (_queue or _spooled["on"]) and config.in_service():
            return {"gate": True} if _gate_wait["since"] is not None else {}
        try:
            return append(path, entry)
        except Exception as e:  # noqa: BLE001 - se dice en el diario y la repite quien la dice
            print(tr("⚠ incident log: a line that is only written sealed waits for the next time ({e})",
                     e=f"{type(e).__name__}: {e}"), flush=True)
            return {"gate": True} if _gate_silent(e) else {}
    if config.disk_resting():
        _enqueue(entry)
        return {"queued": True}
    flush_queued(path)
    if (_queue or _spooled["on"]) and config.in_service():   # aún no cabe lo de antes: esto va detrás
        _enqueue(entry)
        if _gate_wait["since"] is not None:
            _gate_spill(path)
        return {"queued": True}
    return _record_one(path, entry)


def _why_unsealed(e: Exception) -> str:
    """Lo que dice la línea sin sellar. Que el gate solo selle lo del guardián es lo previsto, no un fallo: la línea de
    una orden de Arx la ata el guardián con la siguiente suya, y así se dice (sin el nombre de una excepción)."""
    if type(e).__name__ == "Unavailable" and getattr(e, "why", None) == "who" and not config.in_service():
        return "written by a command of Arx: the guardian seals it with its next line"
    return f"{type(e).__name__}: {e}"


def _record_one(path: Path, entry: dict) -> dict:
    service = config.in_service()
    try:
        out = append(path, entry)
        if not _queue:
            _gate_back(path)
        return out
    except config.LockTimeout:
        if service:
            _enqueue(entry)
            return {"queued": True}
        raise
    except Exception as e:  # noqa: BLE001 - la cadena puede fallar por cualquier cosa; el incidente no se pierde
        first = e
    if service and _gate_silent(first):
        # 0.1.2 (gatesign): el gate no selló (se reinicia, o no contesta): la línea espera en la cola, en orden. Lo
        # que espera más de GATE_WAIT_S, o lo que no cabe, se escribe sin sellar (la siguiente sellada lo ata)
        _gate_wait_note()
        _enqueue(entry)
        _gate_spill(path)
        return {"queued": True}
    if service and isinstance(first, OSError) and config.note_unwritable(path, first):
        _enqueue(entry)
        return {"queued": True}
    try:
        append_unsealed(path, entry, _why_unsealed(first))
        return {}
    except OSError as e:
        # H17 (campo rc3): en el servicio, un incidente que no se pudo escribir por lo que sea (el disco lleno, o el
        # gate reiniciándose) espera en la cola en orden, como con el disco lleno; no se pierde
        if service:
            config.note_unwritable(path, e)
            _enqueue(entry)
            return {"queued": True}
        raise


# 0.1.2 (gatesign): con las llaves del registro en el gate, lo que escribe el guardián mientras el gate no sella (un
# reinicio suyo, unos segundos) espera en la cola, en orden. Nada se pierde: lo que lleva esperando GATE_WAIT_S, o lo
# que no cabe en la cola, se escribe sin sellar (la siguiente línea sellada lo ata con su número y su sha256), y el
# episodio queda dicho: en el diario al empezar y, sellado, al volver (log_gate_late).
GATE_WAIT_S = 60.0
_gate_wait: dict = {"since": None, "unsealed": 0, "waited": 0}


def _gate_silent(err: BaseException) -> bool:
    try:
        from arx.modules import gatesign
    except ImportError:
        return False
    return isinstance(err, gatesign.Unavailable)


def _gate_wait_note() -> None:
    if _gate_wait["since"] is None:
        _gate_wait.update(since=time.time(), unsealed=0, waited=0)
        print(tr("⚠ incident log: the gate is not sealing it now; new lines wait (at most {s} s, then unsealed)",
                 s=int(GATE_WAIT_S)), flush=True)
    _gate_wait["waited"] += 1


def _gate_spill(path: Path, everything: bool = False) -> None:
    """Lo que espera al gate desde hace más de GATE_WAIT_S, o lo que pasa del tope de la cola, al fichero sin sellar,
    del más viejo al más nuevo (lo de detrás sigue detrás). `everything`: todo lo que espera (el guardián se va)."""
    now = time.time()
    while True:
        with _queue_lock:
            item = _queue[0] if _queue else None
            if item is None or (not everything and now - item["when"] < GATE_WAIT_S and len(_queue) <= QUEUE_MAX):
                return
            _queue.popleft()
            _qindex.pop(item["key"], None)
        line = {**item["entry"], "late": True, "late_s": int(max(0, now - item["when"]))}
        if item["n"] > 1:
            line.update(repeats=item["n"],
                        last_at=datetime.fromtimestamp(item["last"], timezone.utc).isoformat(timespec="seconds"))
        try:
            with config.locked("logchain"):
                append_unsealed(path, line, "gate: not sealing")
            _gate_wait["unsealed"] += 1
        except Exception:  # noqa: BLE001 - ni así: vuelve a la cabeza de la cola
            with _queue_lock:
                _queue.appendleft(item)
                _qindex[item["key"]] = item
            return


def leave_queue(path: Path) -> int:
    """El guardián se va (atexit): lo que espera en memoria no se pierde. Se intenta escribir una vez (sellado si el
    gate ya sella); lo que sigue esperando al gate va al fichero sin sellar, en orden y con su hora (la siguiente línea
    sellada, del guardián que venga, lo ata); con el disco en reposo, a /run/arx (spill_queue), como en cada vuelta.
    Devuelve cuántas líneas quedan aún en memoria."""
    if config.disk_resting():
        spill_queue()
        return len(_queue)
    flush_queued(path)
    if _gate_wait["since"] is not None and _queue:
        if _flush_lock.acquire(timeout=5):
            try:
                _gate_spill(path, everything=True)
            finally:
                _flush_lock.release()
    return len(_queue)


def _gate_back(path: Path) -> None:
    """El gate vuelve a sellar tras un episodio: queda dicho, sellado."""
    since = _gate_wait["since"]
    if since is None:
        return
    gone = _gate_wait.copy()
    _gate_wait.update(since=None, unsealed=0, waited=0)
    mine = _own_of(path)
    own = hashlib.sha256(b"".join(x + b"\n" for x in mine)).hexdigest() if mine else None
    try:
        append(path, {"at": _now_iso(), "kind": "log_gate_late", "sev": "med" if gone["unsealed"] else "low",
                      "fp_key": "log_gate_late", "seconds": int(max(0, time.time() - since)),
                      "waited": gone["waited"], "unsealed": gone["unsealed"],
                      **({"unsealed_own": {"n": len(mine), "sha256": own}} if own else {}),
                      "detail": tr("the gate did not seal the incident log for {s} s: {w} line(s) waited and {u} "
                                   "were written unsealed (the next sealed line binds them)",
                                   s=int(max(0, time.time() - since)), w=gone["waited"], u=gone["unsealed"])})
    except Exception:  # noqa: BLE001 - se dirá con la siguiente
        _gate_wait.update(gone)


def _enqueue(entry: dict) -> None:
    now = time.time()
    key = _qkey(entry)
    gate = _gate_wait["since"] is not None and not config.disk_resting()
    if gate:
        key = ("gate", next(_arrival))    # 0.1.2 (gatesign): esperando al gate, cada línea es suya (nada se agrupa)
    with _queue_lock:
        hit = None if gate else _qindex.get(key)
        if gate:
            item = {"when": now, "entry": dict(entry), "n": 1, "last": now, "key": key, "seq": next(_arrival)}
            _queue.append(item)           # sin tope aquí: _gate_spill escribe sin sellar lo que no cabe
            _qindex[key] = item
            return
        if hit is not None:
            hit["n"] += 1
            hit["last"] = now
            if _rank(entry) > _rank(hit["entry"]):
                hit["entry"] = dict(entry)   # la misma cosa, ahora más grave: se guarda la más grave
            return
        if config.disk_resting() and (_spooled["on"] or len(_queue) >= QUEUE_MAX) and _spool_one(entry, key, now):
            return
        if len(_queue) >= QUEUE_MAX:
            low = min(range(len(_queue)), key=lambda i: (_rank(_queue[i]["entry"]), i))
            if _rank(_queue[low]["entry"]) > _rank(entry):
                _queue_dropped[0] += 1     # lo de la cola es más grave que lo nuevo: se pierde lo nuevo (y se dice)
                return
            gone = _queue[low]
            del _queue[low]
            _qindex.pop(gone["key"], None)
            _queue_dropped[0] += gone["n"]
        item = {"when": now, "entry": dict(entry), "n": 1, "last": now, "key": key, "seq": next(_arrival)}
        _queue.append(item)
        _qindex[key] = item


def _spool_one(entry: dict, key, now: float) -> bool:
    """Con el disco en reposo y la cola llena: a /run/arx, detrás de lo que ya esté ahí. Lo que repite una clave ya
    apartada sin ser más grave suma una repetición a esa línea. False si no cabe (entonces decide la cola)."""
    sp = _spooled
    sid = sp["keys"].get(key)
    rep = sp["reps"].get(sid) if sid is not None else None
    if rep is not None and _rank(entry) <= rep[2]:
        rep[0] += 1
        rep[1] = now
        return True
    sp["seq"] += 1
    sid = f"{_SPOOL_RUN}-{sp['seq']}"
    if not _rest_spool.add({"id": sid, "when": now, "seq": next(_arrival), "run": _SPOOL_RUN, "entry": entry}):
        return False
    sp["on"] = True
    if key in sp["keys"] or len(sp["keys"]) < SPOOL_KEYS_MAX:
        sp["keys"][key] = sid
        sp["reps"][sid] = [0, now, _rank(entry)]
    return True


def spill_queue() -> int:
    """El disco sigue en reposo sin fecha de vuelta (los directorios de Arx no han vuelto a montarse): la cola pasa a
    /run/arx, si aún no hay nada ahí y cabe en su tope, con sus repeticiones, y lo que se repita después se sigue
    agrupando con ella. Devuelve cuántas líneas."""
    with _queue_lock:
        if not _queue or not config.disk_resting() or _spooled["on"]:
            return 0                    # lo que ya va a /run es más nuevo que la cola: la cola se queda donde está
        recs, keys = [], []
        for item in _queue:
            _spooled["seq"] += 1
            sid = f"{_SPOOL_RUN}-{_spooled['seq']}"
            rec = {"id": sid, "when": item["when"], "seq": item.get("seq", 0), "run": _SPOOL_RUN, "entry": item["entry"]}
            if item["n"] > 1:
                rec["rep"] = [item["n"] - 1, item["last"]]
            recs.append(rec)
            keys.append((item["key"], sid, item["last"], _rank(item["entry"])))
        if not _rest_spool.give_back(recs, cap=True):
            return 0                    # no cabe en su tope: la cola decide y cuenta lo que no cabe, como siempre
        _queue.clear()
        _qindex.clear()
        _spooled["on"] = True
        for key, sid, last, rank in keys:
            if key in _spooled["keys"] or len(_spooled["keys"]) < SPOOL_KEYS_MAX:
                _spooled["keys"].setdefault(key, sid)
                _spooled["reps"].setdefault(_spooled["keys"][key], [0, last, rank])
        return len(recs)


def _spool_waiting() -> bool:
    """¿Hay algo apartado en /run/arx? (también lo que dejó ahí un arranque anterior del guardián: se mira una vez)"""
    if not _spooled["looked"]:
        _spooled["looked"] = True
        if _rest_spool.pending():
            _spooled["on"] = True
    return _spooled["on"]


def queued() -> dict:
    with _queue_lock:
        return {"waiting": len(_queue), "dropped": _queue_dropped[0],
                "repeats": sum(i["n"] - 1 for i in _queue)}


_flush_lock = threading.Lock()


def flush_queued(path: Path) -> int:
    """Vuelca lo que esperaba en memoria (y después lo apartado en /run/arx), en orden, mientras quepa y el disco no
    repose. Devuelve cuántas líneas escribió. Un solo hilo a la vez (dos a la vez escribirían dos veces la misma
    entrada); el otro no espera: lo suyo queda en la cola y sale con este o en el barrido siguiente."""
    if config.disk_resting() or (not _queue and not _queue_dropped[0] and not _spool_waiting()):
        return 0                        # con el disco en reposo, todo espera a que vuelva (y sale en orden)
    if not _flush_lock.acquire(blocking=False):
        return 0
    try:
        n = _flush(path)
        if _gate_wait["since"] is not None:
            if _queue:
                _gate_spill(path)
            else:
                _gate_back(path)
        return n
    finally:
        _flush_lock.release()


def _flush(path: Path) -> int:
    written_n = 0
    with _queue_lock:
        dropped = _queue_dropped[0]
    if dropped:
        try:
            append(path, {"at": _now_iso(), "kind": "log_queue_overflow", "sev": "high", "dropped": dropped,
                          "fp_key": "log_queue_overflow",
                          "detail": tr("{n} incident(s) could not be kept while the disk was full: Arx kept the "
                                       "most serious {m} in memory and wrote them late", n=dropped, m=QUEUE_MAX)})
        except Exception:  # noqa: BLE001 - sin sitio o sin cerrojo todavía: en la vuelta siguiente
            return 0
        with _queue_lock:
            _queue_dropped[0] -= dropped
        written_n += 1
    serious = False
    # lo apartado en /run/arx (con el disco en reposo) y la cola, en el orden en que llegaron; el fichero de /run se
    # deja solo con lo que aún no se pudo escribir
    spool: list = []
    use_spool = _spooled["on"] and not config.disk_resting()
    if use_spool:
        with _queue_lock:
            reps = _spooled["reps"]
            _spooled.update(on=False, keys={}, reps={})
        spool = [x for x in _rest_spool.peek() if isinstance(x, dict) and isinstance(x.get("entry"), dict)]
        for x in spool:
            r = reps.get(x.get("id"))
            if r and r[0]:
                had = x.get("rep") if isinstance(x.get("rep"), list) else [0, r[1]]
                x["rep"] = [int(had[0] or 0) + r[0], r[1]]
    j = 0
    while True:
        with _queue_lock:
            item = _queue[0] if _queue else None
        x = spool[j] if j < len(spool) else None
        if item is None and x is None:
            break
        from_spool = x is not None and (item is None or _spool_seq(x) <= item.get("seq", 0))
        if from_spool:
            e, line = x["entry"], _spool_line(x)
        else:
            e, line = item["entry"], _late_line(item)
            if x is None:                      # solo queda la cola: varias a la vez, si caben en una escritura
                done = _flush_batch(path)
                written_n += len(done)
                serious = serious or any(_rank(e) >= _SEV_ORDER["high"] for e in done)
                if done:
                    continue
        if not _append_late(path, line):
            break
        if from_spool:
            j += 1
        else:
            with _queue_lock:
                if _queue and _queue[0] is item:
                    _queue.popleft()
                    _qindex.pop(item["key"], None)
        written_n += 1
        serious = serious or _rank(e) >= _SEV_ORDER["high"]
    if use_spool:
        rest = spool[j:]
        if not _rest_spool.keep(rest) or rest:
            with _queue_lock:
                _spooled["on"] = True
    if serious:
        written.set()
    return written_n


BATCH_LINES = 32                 # de la cola, en una escritura: un corte a mitad no pierde más que estas
BATCH_BYTES = 64 * 1024


def _late_line(item: dict) -> dict:
    line = {**item["entry"], "late": True, "late_s": int(max(0, time.time() - item["when"]))}
    if item["n"] > 1:
        line.update(repeats=item["n"],
                    last_at=datetime.fromtimestamp(item["last"], timezone.utc).isoformat(timespec="seconds"))
    return line


def _flush_batch(path: Path) -> list[dict]:
    """Las primeras de la cola en una sola escritura (0.1.3, fsseal: una petición de sello y un estado para todas): lo que
    se escribió, ya fuera de la cola. Vacío si hay una sola o si no se pudo: entonces, de una en una, como siempre."""
    items, lines, room = [], [], BATCH_BYTES
    with _queue_lock:
        for item in itertools.islice(_queue, BATCH_LINES):
            line = _late_line(item)
            room -= len(json.dumps(line, default=str))
            if room < 0:
                break
            items.append(item)
            lines.append(line)
    if len(items) < 2:
        return []
    try:
        got = append(path, lines[0], more=lines[1:])
    except Exception:  # noqa: BLE001 - la de una en una dice por qué y decide si esperar o escribir sin sellar
        return []
    items = items[:1 + int(got.get("more") or 0)]
    with _queue_lock:
        for item in items:
            if _qindex.get(item["key"]) is item:
                _qindex.pop(item["key"])
            if _queue and _queue[0] is item:
                _queue.popleft()
            else:                         # mientras se escribía salió alguna para hacer sitio
                for i, other in enumerate(_queue):
                    if other is item:
                        del _queue[i]
                        break
    return [x["entry"] for x in items]


def _spool_seq(x: dict) -> int:
    """El orden de llegada de una línea de /run; las de un arranque anterior del guardián, antes que todo lo de este."""
    seq = x.get("seq")
    return seq if isinstance(seq, int) and not isinstance(seq, bool) and x.get("run") == _SPOOL_RUN else -1


def _spool_when(x: dict) -> float:
    try:
        return float(x.get("when") or 0)
    except (TypeError, ValueError):
        return 0.0


def _spool_line(x: dict) -> dict:
    line = {**x["entry"], "late": True, "late_s": int(max(0, time.time() - (_spool_when(x) or time.time())))}
    rep = x.get("rep")
    if isinstance(rep, list) and len(rep) == 2 and rep[0]:
        try:
            line.update(repeats=int(rep[0]) + 1,
                        last_at=datetime.fromtimestamp(float(rep[1]), timezone.utc).isoformat(timespec="seconds"))
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    return line


def _append_late(path: Path, line: dict) -> bool:
    """Una línea que esperaba: sellada, o sin sellar si la cadena falla por algo que no es el disco (R8). False si no se
    pudo escribir (se para y se reintenta luego). Si el gate no sella, también se para: espera en la cola (_gate_spill
    escribe sin sellar lo que espera demasiado)."""
    try:
        append(path, line)
        return True
    except config.LockTimeout:
        return False
    except Exception as err:  # noqa: BLE001
        if _gate_silent(err):
            _gate_wait_note()
            return False
        if isinstance(err, OSError) and config.note_unwritable(path, err):
            return False
        return _unsealed_or_stop(path, line, err)


def _unsealed_or_stop(path: Path, line: dict, err: Exception) -> bool:
    """La cadena falla con esta entrada por algo que no es el disco: se escribe sin sellar (la siguiente sellada la ata),
    como haría `_record_one`. False si tampoco así (se para y se reintenta luego)."""
    try:
        append_unsealed(path, line, f"{type(err).__name__}: {err}")
        return True
    except OSError as e2:
        config.note_unwritable(path, e2)
        return False


# ── rotación sellada (04-M9) ─────────────────────────────────────────────────
# Revisión de la pista (R3, R4, R5, R12):
#   · el nombre de un apartado lleva un contador que solo crece (`incidents-000007-20261214.jsonl`), y el orden se saca
#     de la propia cadena (el `cont` de la primera línea de cada fichero dice cuál le precede), nunca del reloj: con la
#     hora en el nombre, un reloj que volvía atrás desordenaba los apartados y el cursor se saltaba uno;
#   · la retención escribe `log_rotated` (sellado) ANTES de borrar y, si no puede, no borra; ese registro lleva los
#     nombres borrados y los pasos de la llave que había en ellos (época → cabeza con la que avanzó), para que un ancla
#     anterior al fichero más viejo que queda siga verificando;
#   · el estado lleva la lista de apartados (nombre, inodo, tamaño): si uno desaparece o cambia sin la retención, el
#     repaso de cada minuto lo dice como `log_tamper`;
#   · borrar un apartado de menos de RETENTION_EARLY_DAYS es raro (alguien llenando el registro para empujar fuera las
#     pruebas): sale como aviso medio;
#   · una rotación que falla siempre (p. ej. `link` no permitido) espera cada vez más entre intentos.
RETENTION_EARLY_DAYS = 30
KEY_STEPS_MAX = 20000
# 0.1.2 · lim-confianza (L3-7): la retención ya no borra lo más viejo en cuanto hay ROTATE_KEEP ficheros. Primero lo
# COMPACTA: del fichero apartado se quedan lo grave (high, crit), lo que dice algo del propio registro o de Arx y la
# primera línea; lo demás se quita y queda dicho, sellado (`log_compacted`, con el sha256 del original y del resultado).
# Lo que queda sigue verificable línea a línea (cada línea lleva su `prev` y su sello; los pasos de la llave se guardan
# como en un borrado) y por el sello público. Solo cuando lo compactado pasa de COMPACT_KEEP_BYTES se borra lo más
# viejo (como antes). Así, quien genere 400 MB de incidentes leves no empuja fuera ni un incidente grave.
COMPACT_KEEP_BYTES = 256 * 1024 * 1024
# Los de la primera versión que certificó `keep`, que una versión anterior ya sabe contar: esta lista no cambia. Un tipo
# nuevo va en COMPACT_KEEP_KINDS y su línea lo dice ella misma (_said_kept)
COMPACT_KEEP_KINDS_FIRST = frozenset({"log_chain_restart", "log_tamper", "log_epoch", "log_rotated", "log_compacted",
                                      "witness_paired", "upgrade_permit", "upgrade_permit_used", "upgrade_refused",
                                      "pkg_manifest_sealed", "self_tamper", "gate_restart", "trusttime_mark"})
COMPACT_KEEP_KINDS = COMPACT_KEEP_KINDS_FIRST | {"log_rekey", "valuable_budget_sealed", "kernel_switch", "boot_sealed",
                                                 "coldref_sealed", "log_seal_gap", "log_seal_bound", "log_keep_rule"}
_rot_backoff: dict = {"until": 0.0, "fails": 0}
_early_removals: list[dict] = []   # para vitals: borrados de la retención antes de RETENTION_EARLY_DAYS


def _may_rotate() -> bool:
    """¿Puede este proceso apartar el registro (rotarlo, compactar o quitar lo que dejó una rotación cortada)? Con los
    árboles de Arx protegidos, el núcleo solo deja reemplazar el registro al guardián: una orden de root que alarga el
    registro no lo aparta (lo hará el guardián en su escritura siguiente). Quien no es root no escribe en el estado de
    verdad (en las pruebas, sí: allí no hay núcleo que lo niegue)."""
    from arx.modules import treeops
    return treeops.may_tidy()


def _rotation_due(st: dict, size: int, now: float) -> bool:
    if time.monotonic() < _rot_backoff["until"] or not _may_rotate():
        return False
    if size >= ROTATE_BYTES:
        return True
    return size >= ROTATE_MIN_BYTES and st.get("month") != time.strftime("%Y-%m", time.gmtime(now))


def _rot_number(name: str, stem: str) -> int | None:
    import re
    m = re.fullmatch(re.escape(stem) + r"-(\d{6,})-\d{8}(?:-\d+)?\.jsonl", name)
    return int(m.group(1)) if m else None


class Unread(OSError):
    """El registro no se pudo leer ahora (E/S, descriptores, permisos): no dice que algo falte."""


def not_there(e: OSError) -> bool:
    """¿Dice ese error que ahí no está el fichero (no hay nada con ese nombre, o es otra cosa)? Los demás solo dicen que
    ahora no se pudo leer."""
    return e.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EISDIR)


def _first_cont(path: Path, strict: bool = False) -> dict | None:
    try:
        with open(path, "rb") as f:
            first = f.readline(MAX_LINE).rstrip(b"\n")
    except OSError as e:
        if strict and not not_there(e):
            raise Unread(e.errno, "first line") from e
        return None
    chain = (parse(first) or {}).get(FIELD)
    cont = chain.get("cont") if isinstance(chain, dict) else None
    return cont if isinstance(cont, dict) else None


def _candidates(path: Path, strict: bool = False) -> list[Path]:
    path = Path(path)
    stem, suffix = path.stem, path.suffix
    try:
        cur = os.stat(path)
        cur_id = (cur.st_dev, cur.st_ino)
    except OSError as e:
        if strict and not not_there(e):
            raise Unread(e.errno, "stat") from e
        cur_id = None
    try:
        names = [n for n in os.listdir(path.parent)
                 if n.startswith(stem + "-") and n.endswith(suffix) and not n.startswith(".")]
    except OSError as e:
        if strict and not not_there(e):
            raise Unread(e.errno, "list") from e
        return []
    out = []
    for n in names:
        p = path.parent / n
        try:
            st = os.lstat(p)
        except OSError as e:
            if strict and not not_there(e):
                raise Unread(e.errno, "stat") from e
            continue
        if not (st.st_mode & 0o170000 == 0o100000) or (st.st_dev, st.st_ino) == cur_id:
            continue
        out.append(p)
    return out


def _mac_ok_now(obj: dict) -> bool:
    """R1: el sello de una línea de la época de la llave de ahora se comprueba (las de antes no se pueden: sus llaves ya
    no existen, y las cubre el sello público)."""
    if _held():
        from arx.modules import gatesign
        return gatesign.lc_check([obj])[0] is not False   # la época de antes, o sin respuesta: no se puede
    k = _read_key()
    chain = obj.get(FIELD) or {}
    if k is None or chain.get("ep") != k[0]:
        return True
    return hmac.compare_digest(str(chain.get("mac") or ""), mac_of(k[1], obj))


def records(path: Path, kinds: tuple, max_bytes: int = 64 * 1024 * 1024, pick=None) -> list[dict]:
    """Revisión de L3 (R1): TODAS las líneas selladas de esos tipos, en orden (apartados y actual), de las que siguen la
    cadena: cada una enlaza con la anterior (`prev`) salvo donde la compactación quitó líneas (salta el seq) y, en la
    época de la llave de ahora, con su sello comprobado. Para anclas que no pueden ser «la última línea»: quien las usa
    decide con todas (la primera fijación, cada rotación firmada, el máximo de las horas). `pick`: solo las que elija."""
    path = Path(path)
    w = _Walk(kinds, pick)
    try:
        for f in [*rotated_files(path), path]:
            try:
                for _n, raw in lines_of(f):
                    w.scanned += len(raw) + 1
                    if w.scanned > max_bytes * 4:
                        return w.out
                    w.line(raw)
            except OSError:
                continue
        return w.out
    finally:
        w.settle()


def removed_by_rule(path: Path, seq: int, strict: bool = False) -> bool:
    """¿La línea `seq` la quitó la retención o la compactación? Lo dice su registro sellado: el tramo que quitó cada una
    (`log_rotated`, `log_compacted`), siempre anterior a la línea que lo dice. Solo cuentan las líneas unidas a la cabeza
    de ahora: hacia atrás desde ella, cada `prev` es la cabeza de la anterior, salvo el hueco que otra ya contada diga.
    Con `strict`, un «no» solo lo da un registro leído entero: con algo sin leer, o que giró mientras tanto, Unread."""
    path = Path(path)
    if strict:
        try:
            with open(_state_path(), "rb") as f:
                f.read(1)
        except OSError as e:
            if not not_there(e):
                raise Unread(e.errno, "head") from e
    top = head()
    files = rotated_files(path, strict)
    got, whole = _removed_in([*files, path], top, seq)
    if not got and strict and not (whole and rotated_files(path, True) == files):
        raise Unread(errno.EAGAIN, "log")
    return got


def _removed_in(files: list[Path], top: dict, seq: int) -> tuple[bool, bool]:
    """(lo de removed_by_rule en esos ficheros, si se pudieron leer todos)."""
    whole = True
    after: list[tuple] = []                # (seq, prev, cabeza, tramo que dice haber quitado)
    for f in files:
        try:
            for _n, raw in lines_of(f):
                obj = parse(raw)
                chain = obj.get(FIELD) if isinstance(obj, dict) else None
                n = chain.get("seq") if isinstance(chain, dict) else None
                if type(n) is not int or n <= seq:
                    continue
                rng = obj.get("removed_seq") if obj.get("kind") == "log_rotated" else \
                    [obj.get("seq_from"), obj.get("seq_to")] if obj.get("kind") == "log_compacted" and \
                    obj.get("dropped") else None
                if not (isinstance(rng, list) and len(rng) == 2 and all(type(x) is int for x in rng) and rng[1] < n):
                    rng = None
                after.append((n, chain.get("prev"), head_of(obj), rng))
        except OSError as e:
            whole = whole and not_there(e)
            continue
    want, last, gone = top.get("head"), top.get("seq"), []
    for n, prev, own, rng in reversed(after):
        if type(last) is not int or n > last:
            continue                       # escrita después de leer la cabeza
        if own != want and not (n < last and any(a <= n + 1 and last <= b for a, b in gone)):
            return False, whole
        if rng is not None:
            if rng[0] <= seq <= rng[1]:
                return True, whole
            gone.append(rng)
        want, last = prev, n - 1
    return False, whole


class _Walk:
    """El paso por las líneas selladas de `records`: el enlace de cada una con la anterior y lo aceptado hasta ahora.
    `pick`: qué registros se guardan (sin él, todos los de esos tipos)."""

    def __init__(self, kinds: tuple, pick=None) -> None:
        self.kinds, self.pick = tuple(kinds), pick
        self.needles = [json.dumps(k).encode() for k in kinds]
        self.prev_seq: int | None = None
        self.prev_head: str | None = None
        self.out: list[dict] = []
        self.ask: list[dict] = []      # con la llave del gate: las de su época, comprobadas por él al final
        self.scanned = 0
        self.keys()

    def keys(self) -> None:
        """Con qué llave se comprueban las líneas que vienen ahora (la de la época de ahora)."""
        self.held = _held()
        self.k = None if self.held else _read_key()
        self.sure = True               # ¿se comprobó lo aceptado, salvo lo de épocas anteriores?
        try:
            self.gate_ep = _gate_state().get("ep") if self.held else None
        except Exception:  # noqa: BLE001 - sin respuesta del gate: como una época que ya no se puede comprobar
            self.gate_ep = None

    def line(self, raw: bytes) -> None:
        obj = parse(raw)
        chain = (obj or {}).get(FIELD) if isinstance(obj, dict) else None
        if not isinstance(chain, dict) or not isinstance(chain.get("seq"), int):
            return
        seq = chain["seq"]
        linked = self.prev_seq is None or seq != self.prev_seq + 1 or chain.get("prev") == self.prev_head
        self.prev_seq, self.prev_head = seq, head_of(obj)
        if not any(nd in raw for nd in self.needles) or obj.get("kind") not in self.kinds or "mac" not in chain:
            return
        if not linked or (self.pick is not None and not self.pick(obj)):
            return
        ep, now = chain.get("ep"), self.k[0] if self.k is not None else self.gate_ep
        if type(ep) is not int or type(now) is not int or ep > now:
            self.sure = False          # sin saber la época de ahora, o de una que aquí aún no consta
        if self.k is not None and ep == self.k[0] and not hmac.compare_digest(
                str(chain.get("mac") or ""), mac_of(self.k[1], obj)):
            return
        if self.held and type(self.gate_ep) is int and ep == self.gate_ep:
            self.ask.append(obj)
        self.out.append(obj)

    def settle(self) -> bool:
        """Lo que hay que preguntar al gate, preguntado: fuera de `out` lo que no lleva su sello. ¿Contestó a todo?"""
        if self.ask:
            from arx.modules import gatesign
            said = gatesign.lc_check(self.ask)
            bad = {id(o) for o, ok in zip(self.ask, said) if ok is False}
            self.sure = self.sure and len(said) == len(self.ask) and None not in said
            self.out[:] = [o for o in self.out if id(o) not in bad]
            self.ask = []
        return self.sure


class Follower:
    """`records(path, kinds)` para quien lo pide a menudo: lo ya leído no se vuelve a leer mientras el registro sea el
    mismo fichero, siga teniendo donde se dejó la misma última línea y sus apartados no hayan cambiado; solo lo añadido.
    Cualquier otra cosa (una rotación, una compactación, un fichero más corto o sustituido, otra custodia de la llave, un
    gate que no contestó), otra lectura entera. `pick`: qué registros interesan (solo esos se guardan)."""
    BIG = 64 * 1024 * 1024 * 4         # el mismo límite que `records`: más allá, no se guarda nada

    def __init__(self, kinds: tuple, pick=None) -> None:
        self.kinds, self.pick = tuple(kinds), pick
        self.lock = threading.Lock()
        self.walk: _Walk | None = None
        self.seen: tuple = ()          # (ruta, apartados, dispositivo e inodo del actual)
        self.last: tuple[int, int, bytes] = (0, 0, b"")      # la última línea leída: de dónde a dónde, y su resumen
        self.read = 0                  # bytes leídos del registro en total (para saber lo que cuesta)

    @staticmethod
    def _parts(path: Path) -> tuple:
        out = []
        for p in _candidates(path):
            st = os.lstat(p)
            out.append((p.name, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
        return tuple(sorted(out))

    def _same(self, f, st: os.stat_result, seen: tuple) -> bool:
        a, b, digest = self.last
        if self.walk is None or not b or seen != self.seen or st.st_size < b or self.walk.held != _held():
            return False
        f.seek(a)
        got = f.read(b - a)
        self.read += len(got)
        return hashlib.sha256(got).digest() == digest

    def records(self, path: Path) -> list[dict]:
        path = Path(path)
        with self.lock:
            try:
                with open(path, "rb") as f:
                    st = os.fstat(f.fileno())
                    seen = (str(path), self._parts(path), st.st_dev, st.st_ino)
                    if self._same(f, st, seen):
                        w, (start, end, digest) = self.walk, self.last
                        w.keys()
                    else:
                        w, (start, end, digest) = _Walk(self.kinds, self.pick), (0, 0, b"")
                        for old in rotated_files(path):
                            try:
                                for _n, raw in lines_of(old):
                                    w.scanned += len(raw) + 1
                                    self.read += len(raw) + 1
                                    w.line(raw)
                            except OSError:
                                w.sure = False
                    self.walk = None                  # hasta acabar bien, nada recordado
                    f.seek(end)
                    last = rest = b""
                    for raw in f:
                        self.read += len(raw)
                        if not raw.endswith(b"\n"):
                            rest = raw                # a medio escribir: cuenta, pero no se da por leída
                            break
                        start, end, last = end, end + len(raw), raw
                        w.scanned += len(raw)
                        w.line(raw.rstrip(b"\n"))
                        if w.scanned > self.BIG:
                            w.settle()
                            return list(w.out)
            except OSError:
                self.walk = None
                return records(path, self.kinds) if self.pick is None else \
                    [r for r in records(path, self.kinds) if self.pick(r)]
            sure = w.settle()
            out = list(w.out)
            if rest:
                t = _Walk(self.kinds, self.pick)
                t.prev_seq, t.prev_head = w.prev_seq, w.prev_head
                t.line(rest)
                t.settle()
                out += t.out
            if sure and end:
                self.walk, self.seen = w, seen
                self.last = (start, end, hashlib.sha256(last).digest() if last else digest)
            return out


def last_record(path: Path, kind: str, max_bytes: int = 64 * 1024 * 1024) -> dict | None:
    """La última línea sellada (con `mac`) de ese `kind` en el registro y sus apartados, del más nuevo al más viejo,
    leyendo hacia atrás como mucho `max_bytes`. La usan los estados que se atan al registro (pkgseal, trusttime)."""
    needle = json.dumps(kind).encode()
    for raw in _backwards(Path(path), max_bytes):
        if needle not in raw:
            continue
        obj = parse(raw)
        if obj is not None and obj.get("kind") == kind and _is_sealed(obj) and _mac_ok_now(obj):
            return obj
    return None


def _is_sealed(obj: dict | None) -> bool:
    chain = (obj or {}).get(FIELD)
    return isinstance(chain, dict) and "mac" in chain


UNSEALED_BACK_LINES = 4096
UNSEALED_BACK_BYTES = 4 * 1024 * 1024


def unsealed_since(path: Path, kind: str) -> list[dict]:
    """Las líneas de ese `kind` que Arx escribió sin sellar después de la última sellada del mismo tipo, de la más nueva
    a la más vieja: las que ya ató la sellada que las sigue (con su número y su sha256) y las del final, que atará la
    próxima. No prueban nada por sí solas: dicen que el guardián pudo escribir esa línea con el gate parado."""
    out: list[dict] = []
    run: list[bytes] = []            # la racha sin sellar que se está leyendo, de la más nueva a la más vieja
    binder: dict | None = None       # la línea sellada que la sigue (None: la racha llega al final del registro)
    seen = 0

    def bound() -> list[dict]:
        if binder is not None:
            h = hashlib.sha256()
            for raw in reversed(run):
                h.update(raw + b"\n")
            if binder[FIELD].get("unsealed") != {"n": len(run), "sha256": h.hexdigest()} or not _mac_ok_now(binder):
                return []
        return [o for o in map(parse, run) if o is not None and o.get("kind") == kind]

    for raw in _backwards(Path(path), UNSEALED_BACK_BYTES):
        if not raw:
            continue
        seen += 1
        if seen > UNSEALED_BACK_LINES:
            return out                # la racha a medias no se puede comprobar
        obj = parse(raw)
        chain = (obj or {}).get(FIELD)
        if isinstance(chain, dict) and set(chain) == {"error"}:
            run.append(raw)
            continue
        if run:
            out += bound()
            run = []
        if not _is_sealed(obj) or obj.get("kind") == kind:
            return out
        binder = obj
    return out


def _backwards(path: Path, max_bytes: int):
    """Las líneas del registro y sus apartados, de la última a la primera, leyendo como mucho `max_bytes`."""
    scanned = 0
    for f in [path, *reversed(rotated_files(path))]:
        try:
            with open(f, "rb") as fh:
                end, tail = os.fstat(fh.fileno()).st_size, b""
                while end > 0 and scanned < max_bytes:
                    start = max(0, end - (1 << 16))
                    fh.seek(start)
                    chunk = fh.read(end - start) + tail
                    scanned += end - start
                    lines = chunk.split(b"\n")
                    tail = lines[0] if start > 0 else b""
                    yield from reversed(lines[1:] if start > 0 else lines)
                    end = start
        except OSError:
            continue
        if scanned >= max_bytes:
            break


def rotated_files(path: Path, strict: bool = False) -> list[Path]:
    """Los ficheros apartados de `path`, del más viejo al más nuevo, por la cadena: desde el actual, el `cont` de la
    primera línea de cada uno dice cuál le precede. Lo que no esté en esa cadena (un resto, un fichero ajeno con el
    mismo patrón) va delante, por su contador. Sin el actual, aunque un corte haya dejado un enlace suyo con nombre de
    apartado. Con `strict`, lo que no se pueda leer es Unread, no un fichero menos."""
    path = Path(path)
    cands = {p.name: p for p in _candidates(path, strict)}
    chain: list[Path] = []
    seen: set[str] = set()
    cont = _first_cont(path, strict)
    while cont and cont.get("file") in cands and cont["file"] not in seen:
        name = cont["file"]
        seen.add(name)
        chain.insert(0, cands[name])
        cont = _first_cont(cands[name], strict)
    # R-N5: fuera de la cadena solo cuentan los nombres con contador (de Arx); un fichero ajeno con el mismo patrón
    # (una copia del administrador) no se verifica como parte del registro ni lo borra la retención: se avisa
    rest = sorted((p for n, p in cands.items() if n not in seen and _rot_number(n, path.stem) is not None),
                  key=lambda p: (_rot_number(p.name, path.stem) or 0, p.name))
    return rest + chain


def foreign_files(path: Path) -> list[str]:
    """Ficheros con el patrón de los apartados que no son de Arx (ni con contador ni en la cadena)."""
    path = Path(path)
    mine = {p.name for p in rotated_files(path)}
    return sorted(p.name for p in _candidates(path) if p.name not in mine)


def _sha_of(fd: int, size: int) -> str:
    h = hashlib.sha256()
    off = 0
    while off < size:
        chunk = os.pread(fd, min(1 << 20, size - off), off)
        if not chunk:
            break
        h.update(chunk)
        off += len(chunk)
    return h.hexdigest()


def _cleanup_rotation_leftovers(path: Path) -> None:
    """Lo que dejó una rotación cortada a medias: el temporal y un enlace del fichero actual con nombre de apartado.
    Solo quien puede apartar el registro (_may_rotate); para los demás, se queda para el guardián."""
    if not _may_rotate():
        return
    try:
        cur = os.stat(path)
    except OSError:
        return
    stem, suffix = path.stem, path.suffix
    try:
        names = os.listdir(path.parent)
    except OSError:
        return
    for n in names:
        p = path.parent / n
        if n.startswith(f".{path.name}.rot."):
            try:
                treeops.remove(p, missing_ok=False)
            except OSError:
                pass
        elif n.startswith(stem + "-") and n.endswith(suffix):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == (cur.st_dev, cur.st_ino):
                try:
                    treeops.remove(p, missing_ok=False)
                except OSError:
                    pass


def _next_rotated_name(path: Path, st: dict, now: float) -> Path:
    numbers = [n for n in (_rot_number(p.name, path.stem) for p in _candidates(path)) if n is not None]
    n = max([int(st.get("rot_n") or 0), *numbers]) + 1
    day = time.strftime("%Y%m%d", time.gmtime(now))
    name = path.with_name(f"{path.stem}-{n:06d}-{day}{path.suffix}")
    extra = 1
    while name.exists():
        name = path.with_name(f"{path.stem}-{n:06d}-{day}-{extra}{path.suffix}")
        extra += 1
    st["rot_n"] = n
    return name


def _file_ident(p: Path) -> dict | None:
    try:
        st = os.stat(p)
    except OSError:
        return None
    return {"name": p.name, "ino": st.st_ino, "size": st.st_size}


def _rotate(path: Path, fd: int, st: dict, k: tuple[int, bytes], entry: dict, now: float,
            pre: list | None = None) -> dict | None:
    """Aparta el fichero de ahora y empieza uno nuevo cuya primera línea es `entry`, la siguiente de la cadena, con
    `cont` en el sello. None si no se pudo (se sigue escribiendo en el de ahora, como si no tocara).

    Orden pensado para un corte en cualquier punto: (1) el nuevo, completo y con fsync, en un temporal; (2) un enlace
    del actual con su nombre de apartado; (3) el estado dice «rotando a este inodo» con lo que tendrá; (4) el temporal
    ocupa el sitio del actual de una vez (`rename`: el nombre nunca falta); (5) el estado definitivo. Si se corta antes
    de (4), lo que queda se limpia y no ha pasado nada; después, el estado de (3) deja terminar la rotación sin que
    parezca una sustitución del registro."""
    path = Path(path)
    _cleanup_rotation_leftovers(path)
    size = os.fstat(fd).st_size
    draft = dict(st)
    draft.pop("keep_gap_told", None)   # es un sitio del fichero que se aparta
    if "keep" in st and not _keep_stale(st):
        draft["keep_start"] = {"keep": st["keep"], "seq": st["seq"], "head": st["head"]}
    else:
        draft.pop("keep_start", None)
    rotated = _next_rotated_name(path, draft, now)
    tmp = path.with_name(f".{path.name}.rot.{os.getpid()}.{secrets.token_hex(4)}")
    cont = {"id": st["id"], "file": rotated.name, "bytes": size, "sha256": _sha_of(fd, size)}
    # 0.1.3 (fsseal): qué tramo se aparta y de cuándo es, sellado: con eso se comprueba después la retención
    first_seq, last_at = _span_of(path)
    cont.update({k2: v for k2, v in (("seq_from", first_seq), ("seq_to", st["seq"]),
                                     ("at", None if last_at is None else int(min(last_at, now))),
                                     ("head", st["head"])) if v is not None})
    draft["aside"] = {**(st.get("aside") or {}), rotated.name: _aside_now(now)}
    todo = [*(pre or []), entry]   # L3-2: los cierres de época pendientes, delante (el primero lleva `cont`)
    todo = [(todo[0], {"cont": cont}), *((e, None) for e in todo[1:])]
    linked, line = False, b""
    try:
        tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600)
        try:
            # 0.1.3 (fsseal): el sitio y el nombre del apartado, antes de gastar las llaves de estas líneas
            if not _reserve(tfd, 0, _seal_room(todo)):
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            os.link(path, rotated, follow_symlinks=False)
            linked = True
            line = b"".join(_seal_all(todo, draft, k))
            _write_all(tfd, line)
            os.fsync(tfd)      # el estado que lo nombra sí va al disco ahora: el fichero, antes
            tst = os.fstat(tfd)
        finally:
            os.close(tfd)
        config._fsync_dir(path.parent)
        pending = {**st, "rot_n": draft["rot_n"],
                   "rotating": {"ino": tst.st_ino, "dev": tst.st_dev, "size": tst.st_size,
                                "seq": draft["seq"], "head": draft["head"], "file": rotated.name,
                                **{k2: draft[k2] for k2 in ("keep", "keep_seq", "keep_start", "hot_seq", "fs_tree", "aside")
                                   if k2 in draft}}}
        if not _save_state_or_raise(pending):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        os.replace(tmp, path)
    except Exception as err:
        for leftover in ([tmp] + ([rotated] if linked else [])):
            try:
                treeops.remove(leftover, missing_ok=False)
            except OSError:
                pass
        if not isinstance(err, OSError):
            raise                          # quien sella no contestó: la línea sigue su camino de siempre
        if st.get("rotating"):
            st.pop("rotating", None)
        _save_quietly(st)
        _rot_backoff["fails"] += 1
        _rot_backoff["until"] = time.monotonic() + min(3600.0, 60.0 * 2 ** (_rot_backoff["fails"] - 1))
        return None
    _rot_backoff.update(fails=0, until=0.0)
    try:
        config._fsync_dir(path.parent)
        settled = True
    except OSError as e:      # el nuevo ya está en su sitio, pero un corte podría devolver el de antes: sigue «rotando»
        config.say_unwritten(path, e)
        settled = False
    listed = [e for e in (st.get("rotated") or []) if isinstance(e, dict)]
    ident = _file_ident(rotated)
    final = {**draft, "size": tst.st_size, "ino": tst.st_ino, "dev": tst.st_dev,
             "month": time.strftime("%Y-%m", time.gmtime(now)),
             "rotated": listed + ([ident] if ident else [])}
    final.pop("rotating", None)
    if settled:
        _save_quietly(final)   # si no cabe, el «rotando» del estado deja terminarla en la escritura siguiente
    st.clear()
    st.update(final)
    if pre:
        # la llave anunciada pasa a ser la de ahora ANTES de la retención (que escribe su propia línea: con la
        # siguiente aún pendiente, esa escritura la descartaba y la cadena pública quedaba rota)
        _once_written(lambda: _promote_sign(pre))
        _skeleton_add([x for x in (parse(ln) for ln in line.split(b"\n")) if isinstance(x, dict)
                       and x.get("kind") == "log_epoch"])
    appended.notify()
    _once_written(lambda: _trim_rotated(path, now))
    return {"seq": final["seq"], "head": final["head"], "ep": k[0], "id": final["id"], "tamper": False,
            "rotated": rotated.name}


def _save_quietly(st: dict) -> None:
    try:
        _save_state_or_raise(st)
    except OSError:
        pass


def _span_of(p: Path) -> tuple[int | None, float | None]:
    """El número de la primera línea sellada de un fichero del registro y la hora de la última."""
    from arx.modules import fsseal
    first = last = None
    try:
        for _n, raw in lines_of(p):
            c = (parse(raw) or {}).get(FIELD)
            if isinstance(c, dict) and isinstance(c.get("seq"), int):
                first = c["seq"]
                break
        for obj in _tail_objs(p):
            if isinstance(obj.get(FIELD), dict) and "seq" in obj[FIELD] and fsseal.when(obj.get("at")) is not None:
                last = fsseal.when(obj["at"])
    except OSError:
        pass
    return first, last


def _tail_objs(p: Path, most: int = 256 * 1024) -> list[dict]:
    with open(p, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        f.seek(max(0, size - most))
        lines = f.read(most).split(b"\n")
    return [o for o in (parse(x) for x in (lines[1:] if size > most else lines) if x) if isinstance(o, dict)]


def _aside_now(now: float) -> dict:
    from arx import obstime
    return {"at": int(now), "mark": obstime.mark()}


def _finish_rotation(st: dict, fst: os.stat_result, path: Path) -> dict:
    """El estado quedó en «rotando» (un corte entre el cambio de fichero y el estado definitivo): si el fichero que hay
    es el nuevo, se da por hecha; si sigue el de antes, no llegó a pasar."""
    rot = st.get("rotating") or {}
    st = dict(st)
    st.pop("rotating", None)
    if (rot.get("ino"), rot.get("dev")) == (fst.st_ino, fst.st_dev) and fst.st_size >= int(rot.get("size") or 0):
        st.update(seq=rot["seq"], head=rot["head"], size=rot["size"], ino=rot["ino"], dev=rot["dev"],
                  month=time.strftime("%Y-%m", time.gmtime()),
                  **{k2: rot[k2] for k2 in ("keep", "keep_seq", "keep_start", "hot_seq", "fs_tree", "aside")
                     if k2 in rot})
        st.pop("keep_gap_told", None)   # era un sitio del fichero que se apartó
        ident = _file_ident(Path(path).with_name(str(rot.get("file") or "")))
        if ident and not any(e.get("name") == ident["name"] for e in st.get("rotated") or [] if isinstance(e, dict)):
            st["rotated"] = [*(st.get("rotated") or []), ident]
    else:
        _cleanup_rotation_leftovers(Path(path))
    _save_quietly(st)
    return st


def _keysteps_path() -> Path:
    return config.state_dir() / "logchain-keysteps.json"


def _load_keysteps() -> tuple[list, str | None]:
    """Los pasos de llave guardados aparte y el sha256 de lo leído (None si no hay fichero)."""
    try:
        raw = _keysteps_path().read_bytes()
    except OSError:
        return [], None
    try:
        data = json.loads(raw)
    except ValueError:
        return [], hashlib.sha256(raw).hexdigest()
    steps = data.get("steps") if isinstance(data, dict) else None
    return ([s for s in steps if isinstance(s, list) and len(s) == 3] if isinstance(steps, list) else []), \
        hashlib.sha256(raw).hexdigest()


def _key_steps_of(files: list[Path], following: Path | None = None) -> list[list]:
    """Los pasos de la llave dentro de estos ficheros (del más viejo al más nuevo): [época desde, época hasta, cabeza]
    = las llaves de esas épocas avanzaron con esa cabeza (la de la última línea escrita antes), y el paso hasta la
    primera línea de `following` (el fichero que queda): sin huecos entre un borrado y el siguiente."""
    steps: list[list] = []
    prev_ep, prev_head = None, None
    for f in [*files, *([following] if following is not None else [])]:
        last_file = following is not None and f == following
        try:
            for _n, raw in lines_of(f):
                obj = parse(raw)
                chain = (obj or {}).get(FIELD)
                if not isinstance(chain, dict) or not isinstance(chain.get("ep"), int) or "seq" not in chain:
                    continue
                ep = chain["ep"]
                kd2 = chain.get("kd2") if isinstance(chain.get("kd2"), int) else None
                if prev_ep is not None and ep > prev_ep and (kd2 is None or prev_ep + 1 < kd2):
                    steps.append([prev_ep, ep, prev_head])   # R3: en v2 no hacen falta pasos
                prev_ep, prev_head = ep, head_of(obj)
                if last_file:
                    break   # del que queda, solo su primera línea: el paso desde lo borrado
        except OSError:
            continue
    return steps


RESYNC_STEPS_MAX = 4000   # ~350 KiB: siempre cabe en un latido


def _first_ep(f: Path) -> int | None:
    try:
        with open(f, "rb") as fh:
            chain = (parse(fh.readline(MAX_LINE).rstrip(b"\n")) or {}).get(FIELD)
    except OSError:
        return None
    return chain.get("ep") if isinstance(chain, dict) and isinstance(chain.get("ep"), int) else None


def resync_steps(path: Path, from_ep: int | None, upto_seq: int) -> list[list]:
    """Verificación final N1: los pasos de la llave [desde, hasta, cabeza] desde la época `from_ep` (la de la llave
    del testigo) hasta la línea `upto_seq` (la primera que recibe tras un hueco). Con ellos el testigo deriva la llave
    buena aunque no tenga las líneas cuyas cabezas la hicieron avanzar: lo borrado, de `logchain-keysteps.json`; lo
    que sigue en disco, de las propias líneas (sin leer los ficheros que acaban antes de `from_ep`)."""
    path = Path(path)
    files = [*rotated_files(path), path]
    start = 0
    if from_ep is not None:
        firsts = [_first_ep(f) for f in files]
        for i in range(len(files) - 1):
            if firsts[i + 1] is not None and firsts[i + 1] <= from_ep:
                start = i + 1
    steps: list[list] = []
    prev_ep, prev_head = None, None
    done = False
    for f in files[start:]:
        try:
            for _n, raw in lines_of(f):
                obj = parse(raw)
                chain = (obj or {}).get(FIELD)
                if not isinstance(chain, dict) or not isinstance(chain.get("ep"), int) \
                        or not isinstance(chain.get("seq"), int):
                    continue
                ep = chain["ep"]
                kd2 = chain.get("kd2") if isinstance(chain.get("kd2"), int) else None
                if prev_ep is not None and ep > prev_ep and (kd2 is None or prev_ep + 1 < kd2):
                    steps.append([prev_ep, ep, prev_head])   # R3: en v2 no hacen falta pasos
                prev_ep, prev_head = ep, head_of(obj)
                if chain["seq"] >= upto_seq:
                    done = True
                    break
        except OSError:
            continue
        if done:
            break
    removed, _sha = _load_keysteps()
    out = _merge_steps(removed, steps)
    if from_ep is not None:
        out = [st for st in out if st[1] > from_ep]
    return out[-RESYNC_STEPS_MAX:]


def _merge_steps(*lists) -> list[list]:
    out: list[list] = []
    for st in sorted((s for lst in lists for s in lst), key=lambda s: (s[0], s[1])):
        if not out or st[0] >= out[-1][1]:
            out.append(st)
    return out[-KEY_STEPS_MAX:]


def _removed_range(files: list[Path], chain_id: str | None, following: Path | None = None,
                   compacted: set | None = None) -> dict:
    """Qué líneas selladas de la cadena se van con estos ficheros: primer y último seq, cuántas, su sha256 (de los
    bytes de cada línea con su salto, en orden: lo mismo que guarda el testigo) y la cabeza de la última. Con esto el
    testigo coteja lo borrado con su copia (R-N1: en el servidor, un borrado de root y la retención no se distinguen).
    Además se comprueba que siguen encadenadas (cada `prev` es la cabeza de la anterior, también con la primera línea
    del fichero que queda): una cambiada a mano rompe la cadena aunque nadie pueda ya comprobar su sello, y la cabeza
    de la última (que el testigo coteja aunque solo tenga parte del rango) responde por todas las de antes."""
    h = hashlib.sha256()
    first = last = last_head = broken = None
    n = 0
    cur = None
    compacted = compacted or set()
    prev_compacted = False
    ranges: list[list[int]] = []
    for f in files:
        gaps_here = f.name in compacted
        first_line = True
        lo_here = None
        try:
            for _n, raw in lines_of(f):
                obj = parse(raw)
                chain = (obj or {}).get(FIELD)
                if not isinstance(chain, dict):
                    continue
                if chain.get("id"):
                    cur = chain["id"]
                elif isinstance(chain.get("cont"), dict) and chain["cont"].get("id"):
                    cur = chain["cont"]["id"]
                if not isinstance(chain.get("seq"), int) or cur != chain_id:
                    continue
                # L3-7: tras un hueco que dejó la compactación (el seq salta, solo en un fichero compactado o al
                # principio del que le sigue), la línea sigue desde su propio `prev`
                gap = last is not None and chain["seq"] > last + 1 and (gaps_here or (first_line and prev_compacted))
                first_line = False
                if last_head is not None and chain.get("prev") != last_head and broken is None and not gap:
                    broken = chain["seq"]
                h.update(raw + b"\n")
                first = chain["seq"] if first is None else first
                last, last_head = chain["seq"], head_of(obj)
                lo_here = chain["seq"] if lo_here is None else lo_here
                n += 1
        except OSError:
            continue
        if gaps_here and lo_here is not None:
            ranges.append([lo_here, last])   # tramo compactado: el testigo aplica la misma regla a su copia
        prev_compacted = gaps_here
    if following is not None and last_head is not None and broken is None:
        try:
            for _n, raw in lines_of(following):
                chain = (parse(raw) or {}).get(FIELD)
                if isinstance(chain, dict) and isinstance(chain.get("seq"), int):
                    if chain.get("seq") == last + 1 and chain.get("prev") != last_head:
                        broken = chain["seq"]
                    elif chain.get("seq") <= last:
                        broken = chain["seq"]
                    break
        except OSError:
            pass
    return {"chain": chain_id, "from": first, "to": last, "lines": n, "sha256": h.hexdigest(), "last_head": last_head,
            "broken": broken, "compacted": ranges}


def _size_of(p: Path) -> int:
    try:
        return os.stat(p).st_size
    except OSError:
        return 0


def _iso_at(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def _aged(p: Path, st: dict, now: float) -> dict:
    """Un apartado, para la regla de retención (fsseal.due): su tamaño y su hora, contada con lo que de verdad ha pasado
    desde que se apartó (obstime): un salto del reloj no lo envejece. De uno que apartó un Arx anterior, la hora de su
    última línea."""
    from arx import obstime
    known = (st.get("aside") or {}).get(p.name)
    if isinstance(known, dict) and type(known.get("at")) in (int, float):
        at = now - obstime.elapsed_for(known.get("mark"), now - known["at"])
    else:
        at = _span_of(p)[1]
        if at is None:
            try:
                at = os.stat(p).st_mtime
            except OSError:
                at = now
    return {"name": p.name, "bytes": _size_of(p), "at": at}


def keep_rule() -> dict:
    """La regla de la retención, de la configuración: cuántos ficheros apartados enteros, cuánto sitio para los
    compactados y cuántos días (0: nada se borra por edad)."""
    cfg = config.load_config() or {}
    try:
        files = max(1, int(cfg.get("log_keep_files") or ROTATE_KEEP))
    except (TypeError, ValueError):
        files = ROTATE_KEEP
    try:
        mb = cfg.get("log_keep_compact_mb")
        room = COMPACT_KEEP_BYTES if mb is None else max(0, int(mb)) * 1024 * 1024
    except (TypeError, ValueError):
        room = COMPACT_KEEP_BYTES
    try:
        days = max(0, int(cfg.get("log_keep_days") or 0))
    except (TypeError, ValueError):
        days = 0
    return {"files": files, "bytes": room, "days": days}


def _held_rule(st: dict, now: float) -> dict | None:
    """La regla en uso según el estado, con las de antes de una rebaja contadas por el tiempo que de verdad pasó."""
    from arx import obstime
    from arx.modules import fsseal
    held = st.get("keep_rule")
    if not isinstance(held, dict) or fsseal.clean_rule(held.get("now")) is None:
        return None
    since = held["since"] if type(held.get("since")) in (int, float) else now
    late = (now - since) - obstime.elapsed_for(held.get("mark"), now - since)
    past = [[p[0], p[1] + late] for p in held.get("past") or [] if isinstance(p, list) and len(p) == 2
            and fsseal.clean_rule(p[0]) and type(p[1]) in (int, float)]
    return {"now": held["now"], "past": [p for p in past if p[1] > now]}


def _settle_rule(path: Path, rule: dict, now: float) -> dict | None:
    """La regla en uso; si la configuración dice otra, el cambio queda sellado antes de aplicarse (`log_keep_rule`).
    None si no se pudo sellar. La de serie, en un registro que aún no tenía ninguna, no hace falta decirla."""
    from arx import obstime
    from arx.modules import fsseal
    st = _load_state()
    if not st:
        return None
    held = _held_rule(st, now)
    telling = bool((st.get("keep_rule") or {}).get("telling")) if isinstance(st.get("keep_rule"), dict) else False
    if held is not None and held["now"] == rule and not telling:
        return held
    serie = {"files": ROTATE_KEEP, "bytes": COMPACT_KEEP_BYTES, "days": 0}
    new = fsseal.change_rule(held, rule, now)

    def note(what: dict) -> None:
        with config.locked("logchain"):
            cur = _load_state()
            if cur:
                cur["keep_rule"] = {**what, "since": int(now), "mark": obstime.mark()}
                _save_state_or_raise(cur)
    try:
        if held is not None or telling or rule != serie:
            # «diciéndola» antes de la línea: tras un corte se vuelve a decir la que haya entonces
            note({**(held or {"now": rule, "past": []}), "telling": True})
            less = held is not None and fsseal.lowered(held["now"], rule)
            append(path, {"at": _iso_at(now), "kind": fsseal.RULE, "sev": "med" if less else "info",
                          "fp_key": fsseal.RULE, "rule": rule, "previous": held["now"] if held else None,
                          "lowered": less, "detail": _rule_text(rule, less)}, now)
        note(new)
    except Exception:  # noqa: BLE001 - sin poder sellarla no se aplica
        return None
    return new


def _rule_text(rule: dict, less: bool) -> str:
    mib = rule["bytes"] // (1024 * 1024)
    if less:
        return tr("the incident log now keeps less: {files} set-aside file(s) whole, {mb} MiB of compacted ones, "
                  "{days} day(s) (0 = no age limit). What is less than {d} days old stays under the rule before. If you "
                  "did not change it, check who edited the Arx configuration",
                  files=rule["files"], mb=mib, days=rule["days"], d=RETENTION_EARLY_DAYS)
    return tr("the incident log keeps {files} set-aside file(s) whole, {mb} MiB of compacted ones, {days} day(s) (0 = "
              "no age limit)", files=rule["files"], mb=mib, days=rule["days"])


def _retention_due(path: Path, now: float) -> bool:
    """El repaso de cada minuto: ¿cambió la regla, o hay algo que ya pasó de su edad? Sin escribir nada."""
    from arx.modules import fsseal
    st = _load_state()
    if not st:
        return False
    rule, held = keep_rule(), _held_rule(st, now)
    if held is None:
        return rule != {"files": ROTATE_KEEP, "bytes": COMPACT_KEEP_BYTES, "days": 0}
    if held["now"] != rule or st["keep_rule"].get("telling"):
        return True
    if not rule["days"]:
        return False
    files = rotated_files(path)[:1]
    return bool(files) and "age" in fsseal.removable([_aged(files[0], st, now)], held, now).values()


_trimming = [False]   # la retención escribe en el registro (y eso puede rotar): una sola a la vez, sin anidarse


def _trim_rotated(path: Path, now: float | None = None) -> list[str]:
    if _trimming[0]:
        return []   # una rotación dentro de la retención (su propia línea llenó el fichero): la de fuera sigue
    _trimming[0] = True
    try:
        return _trim_rotated_once(path, now)
    finally:
        _trimming[0] = False


def _trim_rotated_once(path: Path, now: float | None = None) -> list[str]:
    """Lo que la retención quita, por la cadena (los más viejos). Antes de borrar:
      · los pasos de la llave de lo que se va se suman a `logchain-keysteps.json` (aparte: en el registro hacían una
        línea cada vez mayor que acababa por no caber en el latido del testigo, R-N2);
      · se escribe `log_rotated` sellado con los nombres, el rango de seq borrado con su sha256 (el testigo lo coteja con
        su copia) y el sha256 del fichero de pasos; si no se puede escribir, no se borra nada;
      · el estado anota la intención (`removing`): un corte entre borrar y anotar no es un `log_tamper` falso (R-N4)."""
    from arx.modules import fsseal
    now = time.time() if now is None else now
    files = rotated_files(path)
    rule = keep_rule()
    held = _settle_rule(path, rule, now)
    if held is None:
        return []   # una regla que no se pudo sellar no se aplica: en la próxima
    full = config.unwritable()["since"] is not None
    st0 = _load_state()
    aside = {p.name: _aged(p, st0, now) for p in files}
    whys = fsseal.removable([aside[p.name] for p in files], held, now, full)
    if rule["bytes"] > 0:
        done = set((st0.get("compacted") or {}).keys())
        whole = {p.name for p in files[-fsseal.widest([rule, *[x[0] for x in held["past"]]])["files"]:]}
        for p in files[:-rule["files"]]:
            if p.name in done or whys.get(p.name) == "age":
                continue
            if p.name in whole and now - aside[p.name]["at"] < fsseal.YOUNG_S:
                continue   # solo sobra por una rebaja reciente de la regla
            if not _compact_one(path, p, files, now):
                return []   # sin poder compactar (ni sellarlo) no se borra nada: se reintenta en la próxima
            aside[p.name]["bytes"] = _size_of(p)
        whys = fsseal.removable([aside[p.name] for p in files], held, now, full)
    gone = [p for p in files if p.name in whys]
    if not gone:
        return []
    # lo reciente que se va por sitio (o por número) se dice: alguien puede estar llenando el registro
    early = [p.name for p in gone if whys[p.name] != "age"
             and now - aside[p.name]["at"] < RETENTION_EARLY_DAYS * 86400]
    names = [p.name for p in gone]
    following = files[len(gone)] if len(files) > len(gone) else Path(path)
    st0 = _load_state()
    old_steps, _sha = _load_keysteps()
    steps = _merge_steps(old_steps, _key_steps_of(gone, following))
    try:
        config.write_json(_keysteps_path(), {"chain": st0.get("id"), "steps": steps})
    except OSError:
        return []   # sin los pasos guardados no se borra: un ancla vieja dejaría de poder comprobarse
    _steps, steps_sha = _load_keysteps()
    rng = _removed_range(gone, st0.get("id"), following, set((st0.get("compacted") or {}).keys()))
    said = all(((st0.get("compacted") or {}).get(p.name) or {}).get("broken") is not None for p in gone)
    if rng["broken"] is not None and not said:   # (si ya lo selló la compactación, no se repite)
        # R-N1: lo que la retención va a borrar se cambió después de escrito. Queda sellado antes de borrarlo (la copia
        # del testigo tiene el original); la retención sigue: pararla por esto sería otra forma de llenar el disco
        try:
            append(path, _tamper(tr("a set-aside incident log file was changed before the retention removed it: the "
                                    "chain breaks at line {seq} ({files}); the witness copy keeps the original",
                                    seq=rng["broken"], files=", ".join(names)), st0,
                                 {"files": names, "seq": rng["broken"]}), now)
        except Exception:  # noqa: BLE001 - sin poder sellarlo no se borra nada
            return []
    entry = {"at": _iso_at(now), "kind": "log_rotated", "sev": "med" if early else "info", "removed": names,
             "removed_seq": [rng["from"], rng["to"]], "removed_lines": rng["lines"],
             "removed_sha256": rng["sha256"], "removed_last_head": rng["last_head"], "removed_chain": rng["chain"],
             "removed_linked": rng["broken"] is None, "removed_why": whys, "rule": rule,
             **({"removed_compacted": rng["compacted"]} if rng.get("compacted") else {}),
             "key_steps_sha256": steps_sha, "fp_key": f"log_rotated|{names[-1]}",
             "detail": (tr("the incident log retention removed {removed} although it was less than {d} days old: "
                           "someone may be filling the log to push evidence out", removed=", ".join(early),
                           d=RETENTION_EARLY_DAYS) if early else
                        tr("the incident log retention removed the oldest set-aside file(s): {removed}",
                           removed=", ".join(names)))}
    if early:
        entry["early"] = early
    try:
        append(path, entry, now)   # el mismo reloj que la rotación que la provoca (L3-2: sin cierres de época espurios)
    except Exception:  # noqa: BLE001 - sin el registro sellado no se borra nada (se reintenta en la próxima rotación)
        return []
    with config.locked("logchain"):   # la intención, antes de borrar (R-N4)
        st = _load_state()
        if st:
            # se suma a la que quedara de un corte anterior (dos cortes seguidos no convierten el primer borrado en un
            # «desapareció sin la retención»: lo vio la verificación de 0.1.2 · lim-confianza)
            st["removing"] = sorted(set(st.get("removing") or []) | set(names))
            _save_quietly(st)
    removed = []
    for p in gone:
        _skeleton_keep_file(p)   # revisión C1: sus certificados se quedan (de pk0 a lo que queda)
        try:
            treeops.remove(p, missing_ok=False)
            removed.append(p.name)
        except OSError:
            continue
    if early:
        _early_removals.append({"at": now, "files": early, "dir": str(Path(path).parent)})
        del _early_removals[:-16]
    with config.locked("logchain"):
        st = _load_state()
        if st:
            st["rotated"] = [e for e in (st.get("rotated") or []) if isinstance(e, dict)
                             and e.get("name") not in removed]
            for k0 in ("compacted", "aside"):   # L3-7
                if st.get(k0):
                    st[k0] = {k: v for k, v in st[k0].items() if k not in removed}
            st.pop("removing", None)
            _save_quietly(st)
    return removed


def _keep_line(raw: bytes, first: bool) -> bool:
    """L3-7: ¿se queda esta línea al compactar? Lo grave, lo del propio registro y de Arx, la primera (lleva `cont` o
    el principio de la cadena) y todo lo que no se entienda (no se tira lo que no se sabe juzgar)."""
    return True if first else keeps(parse(raw))


def _compact_one(path: Path, p: Path, files: list[Path], now: float) -> bool:
    """Compacta un fichero apartado (L3-7). Orden pensado para un corte: (1) los pasos de la llave de lo que se va,
    aparte; (2) `log_compacted` sellado con el sha256 del original y del resultado (sin él no se toca nada); (3) la
    intención en el estado; (4) el resultado en un temporal y `rename` encima; (5) el estado con el fichero nuevo."""
    try:
        fd = os.open(p, os.O_RDONLY | NOFOLLOW | CLOEXEC)
    except OSError:
        return True   # ya no está: la retención de borrado lo dirá
    try:
        orig = _digest_fd(fd, p.name)
        kept, dropped, first = [], 0, True
        seqs = []
        by_kind: dict = {}      # punto 7 (d): lo que se quita no desaparece del todo: cuántas de cada tipo
        for _n, raw in _lines_of_fd(fd):
            obj = parse(raw) or {}
            c = obj.get(FIELD) if isinstance(obj, dict) else None
            if isinstance(c, dict) and isinstance(c.get("seq"), int):
                seqs.append(c["seq"])
            if _keep_line(raw, first):
                kept.append(raw + b"\n")
            else:
                dropped += 1
                k = str(obj.get("fp_key") or obj.get("kind") or "?")[:80] if isinstance(obj, dict) else "?"
                if k in by_kind or len(by_kind) < 200:
                    by_kind[k] = by_kind.get(k, 0) + 1
            first = False
    finally:
        os.close(fd)
    idx = files.index(p) if p in files else -1
    following = files[idx + 1] if 0 <= idx < len(files) - 1 else Path(path)
    st0 = _load_state()
    packed = set((st0.get("compacted") or {}).keys()) | set((st0.get("compacting") or {}).keys()
                                                           if isinstance(st0.get("compacting"), dict) else ())
    rng = _removed_range([p], st0.get("id"), following, packed)
    if rng["broken"] is not None:
        # (lo vio la revisión con la compactación activa) se cambió después de escrito: la compactación lo «lavaba»
        # (lo leve se iba y lo grave cambiado quedaba sellado como conservado). Se sella el aviso y ese fichero NO se
        # compacta: se queda entero, como prueba, hasta que la retención lo borre (y el testigo lo coteje)
        try:
            append(path, _tamper(tr("a set-aside incident log file was changed after it was written: the chain breaks "
                                    "at line {seq} ({files}); it is kept whole as evidence, not compacted",
                                    seq=rng["broken"], files=p.name), st0, {"files": [p.name], "seq": rng["broken"]}),
                   now)
        except Exception:  # noqa: BLE001 - sin poder sellarlo, se reintenta en la próxima
            return False
        kept, dropped = [], 0
    data = b"".join(kept)
    meta = {"orig_bytes": orig["bytes"], "orig_sha256": orig["sha256"], "kept_bytes": len(data),
            "kept_sha256": hashlib.sha256(data).hexdigest(), "kept_lines": len(kept), "dropped": dropped}
    if seqs:   # revisión C4: qué tramo de la cadena, para que el testigo lo recalcule con su copia
        meta.update(seq_from=min(seqs), seq_to=max(seqs))
    if by_kind:
        meta["dropped_kinds"] = dict(sorted(by_kind.items(), key=lambda kv: -kv[1])[:50])
    if dropped == 0:   # nada que quitar (o cambiado: entero): se anota como compactado tal cual, sin reescribirlo
        if not kept:
            meta.update(kept_bytes=orig["bytes"], kept_sha256=orig["sha256"], kept_lines=None, intact=True,
                        broken=rng["broken"])
        with config.locked("logchain"):
            st = _load_state()
            if st:
                st.setdefault("compacted", {})[p.name] = meta
                _save_quietly(st)
        return True
    old_steps, _sha = _load_keysteps()
    try:
        config.write_json(_keysteps_path(), {"chain": st0.get("id"),
                                             "steps": _merge_steps(old_steps, _key_steps_of([p], following))})
    except OSError:
        return False
    _steps, steps_sha = _load_keysteps()
    early = now - os.stat(p).st_mtime < RETENTION_EARLY_DAYS * 86400 if p.exists() else False
    entry = {"at": _now_iso(), "kind": "log_compacted", "sev": "info", "file": p.name, **meta,
             "key_steps_sha256": steps_sha, "fp_key": f"log_compacted|{p.name}",
             "detail": tr("the incident log retention compacted {name}: it kept the serious incidents and removed "
                          "{n} minor line(s)", name=p.name, n=dropped)}
    if early:
        entry["early"] = True
    try:
        append(path, entry, now)
    except Exception:  # noqa: BLE001 - sin el registro sellado no se compacta
        return False
    with config.locked("logchain"):
        st = _load_state()
        if st:   # la intención, sumada a la que quedara de un corte anterior (como `removing`)
            pending = dict(st.get("compacting") or {}) if isinstance(st.get("compacting"), dict) else {}
            pending[p.name] = meta
            st["compacting"] = pending
            _save_quietly(st)
    tmp = p.with_name(f".{p.name}.cmp.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600)
        try:
            _write_all(tfd, data)
            os.fsync(tfd)
        finally:
            os.close(tfd)
        os.replace(tmp, p)
        config._fsync_dir(p.parent)
    except OSError:
        try:
            treeops.remove(tmp, missing_ok=False)
        except OSError:
            pass
        return False
    with config.locked("logchain"):
        st = _load_state()
        if st:
            ident = _file_ident(p)
            st["rotated"] = [ident if isinstance(e, dict) and e.get("name") == p.name and ident else e
                             for e in (st.get("rotated") or [])]
            st.setdefault("compacted", {})[p.name] = meta
            pending = {k: v for k, v in (st.get("compacting") or {}).items() if k != p.name}
            if pending:
                st["compacting"] = pending
            else:
                st.pop("compacting", None)
            _save_quietly(st)
    return True


def _check_rotated(st: dict, path: Path) -> list[dict]:
    """El repaso de cada minuto: los apartados que el estado conoce siguen ahí y como Arx los dejó. Una lista vieja
    (sin `rotated`) se rellena con lo que hay, sin avisar."""
    listed = st.get("rotated")
    if listed is None:
        st["rotated"] = [i for i in (_file_ident(p) for p in rotated_files(path)) if i]
        return []
    out, keep = [], []
    removing = set(st.get("removing") or [])
    for e in listed:
        if not isinstance(e, dict):
            continue
        now = _file_ident(Path(path).with_name(str(e.get("name"))))
        if now is None and e.get("name") in removing:
            continue   # la retención lo estaba borrando cuando se cortó (lo dice su log_rotated sellado)
        if now is None:
            out.append(_tamper(tr("a set-aside incident log file disappeared without Arx's retention: {name}",
                                  name=e.get("name")), st, {"file": e.get("name")}))
            continue
        if (now["ino"], now["size"]) != (e.get("ino"), e.get("size")):
            cmp_ = (st.get("compacting") or {}).get(e.get("name")) if isinstance(st.get("compacting"), dict) else None
            if isinstance(cmp_, dict) and now["size"] == cmp_.get("kept_bytes") \
                    and _file_sha(Path(path).with_name(str(e.get("name")))) == cmp_.get("kept_sha256"):
                # L3-7: la compactación lo dejó así y se cortó antes de anotarlo (lo dice su log_compacted sellado)
                st.setdefault("compacted", {})[e.get("name")] = cmp_
                st["compacting"] = {k: v for k, v in st["compacting"].items() if k != e.get("name")}
                if not st["compacting"]:
                    st.pop("compacting")
            else:
                out.append(_tamper(tr("a set-aside incident log file was replaced or changed: {name}",
                                      name=e.get("name")), st, {"file": e.get("name"), "size": now["size"]}))
        keep.append(now)
    st["rotated"] = keep
    if removing:   # lo ya borrado sale de la intención; lo que la retención aún no ha borrado sigue en ella
        left = [n for n in removing if _file_ident(Path(path).with_name(str(n))) is not None]
        if left:
            st["removing"] = left
        else:
            st.pop("removing", None)
    return out


def _file_sha(p: Path) -> str | None:
    try:
        fd = os.open(p, os.O_RDONLY | NOFOLLOW | CLOEXEC)
    except OSError:
        return None
    try:
        return _digest_fd(fd, p.name)["sha256"]
    finally:
        os.close(fd)


def take_early_removals() -> list[dict]:
    """Los borrados tempranos de la retención en el registro de este directorio de estado (en la suite cambia)."""
    here = str(config.state_dir())
    out, _early_removals[:] = [e for e in _early_removals if e.get("dir") == here], []
    return out


def tick(now: float | None = None, path: Path | None = None) -> int | None:
    """Cada minuto, desde el hilo del latido: la llave avanza aunque no haya incidentes (una llave vieja no se queda
    en disco días esperando a la siguiente línea) y se comprueba que el fichero sigue como Arx lo dejó (lo que alguien
    tocó se anota y sale al testigo enseguida). Devuelve la época."""
    if config.disk_resting():
        return None                     # con el disco en reposo, la llave avanza cuando vuelva
    if path is None:
        from arx.modules import response
        path = response._incidents_path()
    flush_queued(path)
    if _gate_wait["since"] is not None and _queue:
        _gate_spill(path)
    info = append(path, None, now)
    _once_written(lambda: _pieces_clean(time.time() if now is None else now))
    if info.get("tamper"):
        written.set()
    if info.get("id") and _retention_due(path, time.time() if now is None else now):
        _trim_rotated(path, now)
    if info.get("unsealed_waiting") and _held() and config.in_service() and not _queue:
        # 0.1.2 (gatesign): lo que escribieron sin sellar otras órdenes de Arx (la CLI) se ata ya, no con el incidente
        # siguiente (que puede tardar horas)
        try:
            append(path, {"at": _now_iso(), "kind": "log_unsealed_bound", "sev": "info", "fp_key": "log_unsealed_bound",
                          "n": info["unsealed_waiting"],
                          "detail": tr("the incident log seals {n} line(s) other Arx commands wrote",
                                       n=info["unsealed_waiting"])})
        except Exception:  # noqa: BLE001 - con la siguiente
            pass
    return info.get("ep")


def head() -> dict:
    """Dónde va la cadena: lo que el latido y el sello forense anclan."""
    st = _load_state()
    if not st:
        return {}
    if _held():   # 0.1.2 (gatesign): la época la anota quien la avanza; el latido no le pregunta al gate
        ep = st.get("ep") if type(st.get("ep")) is int else None
    else:
        k = _read_key_quiet()
        ep = k[0] if k else None
    return {"id": st["id"], "seq": st["seq"], "head": st["head"], "ep": ep, "size": st.get("size"),
            **({"rekey_ep": st["rekey_ep"]} if type(st.get("rekey_ep")) is int else {}),
            **({"fs_tree": st["fs_tree"]} if isinstance(st.get("fs_tree"), str) else {})}


def confirm() -> bool:
    """A clean stop: the last lines sealed are in the log, and who holds the per-line keys notes it (after this, their
    absence is lines missing and not a write that was cut). Did it note anything?"""
    from arx.modules import fsseal, gatesign
    with config.locked("logchain"):
        try:
            st, k = _load_state(), _read_key()
            info = _tree_info(st, k) if st and k else None
            if not info or not info["count"] or fsseal.relation(info, st["seq"], st["head"]) != ("ok", 0):
                return False
            if k[1] is REMOTE:
                return gatesign.ask("lc_seal", body={"ep": k[0], "seq": st["seq"], "head": st["head"], "kd2": None,
                                                     "id": st["id"], "items": []}).get("ok") is True
            return _tree_settle(st["id"], st["seq"], st["head"])
        except (gatesign.Unavailable, OSError):
            return False                 # the next line confirms it


def _tree_settle(cid: str, seq: int, head: str) -> bool:
    tree, was = _tree_read()
    _tree_seen.tree = None
    if tree is None or tree.cid != cid or not tree.settle(seq, head):
        return False
    _tree_write(tree, was)
    return True


def _read_key_quiet() -> tuple[int, bytes] | None:
    try:
        return _read_key_file()
    except PermissionError:
        return None


def anchor_local() -> dict:
    """anchor() with the key file of this process (the gate's)."""
    with config.locked("logchain"):
        st = _load_state()
        k = _read_key_quiet()
        if not st or k is None:
            return {}
        return {"id": st["id"], "ep": k[0], "key": k[1].hex(), "seq": st["seq"], "head": st["head"]}


def anchor() -> dict:
    """La llave de ahora con su época y dónde va la cadena: con ella se verifica todo lo que se escriba desde ya. Para
    el testigo (al emparejar) o para guardarla fuera del servidor."""
    with config.locked("logchain"):
        st = _load_state()
        if not st:
            return {}
        if _held():   # 0.1.2 (gatesign): la da el gate, solo al guardián o con el permiso de una cuenta
            from arx.modules import gatesign
            try:
                got = gatesign.ask("lc_anchor")
            except gatesign.Unavailable:
                return {}
            if type(got.get("ep")) is not int or not isinstance(got.get("key"), str):
                return {}
            return {"id": st["id"], "ep": got["ep"], "key": got["key"], "seq": st["seq"], "head": st["head"],
                    **_anchor_fs(got.get("fs"), st)}
        k = _read_key_quiet()
        if k is None:
            return {}
        return {"id": st["id"], "ep": k[0], "key": k[1].hex(), "seq": st["seq"], "head": st["head"],
                **_anchor_fs(_tree_anchor(), st)}


def _tree_anchor() -> dict | None:
    """0.1.3 (fsseal): what checks the per-line seals from now on."""
    tree, _raw = _tree_read()
    return {"cid": tree.cid, "tid": tree.tid, "mark": tree.mark_at, "front": tree.front.dumps()} \
        if tree is not None else None


def _anchor_fs(fs, st: dict) -> dict:
    if not isinstance(fs, dict) or fs.get("cid") != st.get("id"):
        return {}
    return {"fs": {"tid": fs.get("tid"), "front": fs.get("front"), "mark": fs.get("mark")}}


def anchor_front(fs) -> tuple | None:
    """(tree, Frontier) of the `fs` of an anchor, or None if there is none (or it cannot be read)."""
    from arx.modules import fsseal
    try:
        if not re.fullmatch(r"[0-9a-f]{16}", fs["tid"]):
            return None
        return fs["tid"], fsseal.Frontier.loads(fs["front"])
    except (TypeError, KeyError, ValueError):
        return None


# ── en el gate (0.1.2 · gatesign): lo que hace con las llaves del registro para quien se lo pide ──────────────────
_SEAL_EXTRA = frozenset({"id", "legacy_bytes", "legacy_sha256", "pk", "cont", "unsealed", "fs_bound"})
_gate_lock = threading.Lock()


def gate_state() -> dict:
    """The epoch of the HMAC key and where the public seal is (public keys only): nothing secret."""
    k = _read_key_file()
    s = _read_sign()
    sign = None
    if s is not None:
        ep, seed, nxt = s
        sign = {"ep": ep, "next": public_of(nxt) if nxt is not None else None}
        for b in (seed, nxt):
            _wipe(b)
    tree, _raw = _tree_read()
    out = {"ep": k[0] if k else None, "sign": sign}
    if tree is not None or _tree_room():
        out["fs"] = tree.info() if tree is not None else {}
    return out


def gate_check(bodies: list) -> dict:
    """For each line: True if it carries the seal of the key of now, False if it does not, None if it is of another
    epoch (or not a sealed line)."""
    k = _read_key_file()
    out: list = []
    for b in bodies:
        chain = b.get(FIELD) if isinstance(b, dict) else None
        if k is None or not isinstance(chain, dict) or chain.get("ep") != k[0] or not isinstance(chain.get("mac"), str):
            out.append(None)
            continue
        try:
            out.append(hmac.compare_digest(chain["mac"], mac_of(k[1], b)))
        except (TypeError, ValueError):
            out.append(None)
    return {"ep": k[0] if k else None, "checks": out}


def gate_anchor_key() -> dict | None:
    k = _read_key_file()
    fs = _tree_anchor()
    return {"ep": k[0], "key": k[1].hex(), **({"fs": fs} if fs else {})} if k else None


def _items(raw) -> list | None:
    """[(entry, extra)] of a seal request, or None if it is not one."""
    if not isinstance(raw, list) or not raw or len(raw) > 512:
        return None
    out = []
    for it in raw:
        if not (isinstance(it, list) and len(it) == 2 and isinstance(it[0], dict) and FIELD not in it[0]
                and (it[1] is None or (isinstance(it[1], dict) and set(it[1]) <= _SEAL_EXTRA))):
            return None
        out.append((it[0], it[1]))
    return out


def gate_op(op: str, c: dict) -> dict:
    """In the gate, for the guardian (or the ExecStopPost of its stop): seal lines, move the key to the next epoch,
    start a chain's keys, and the public seal (start it, certify an epoch, promote or drop the announced key)."""
    with _gate_lock:
        if op == "lc_seal":
            k = _read_key_file()
            if k is None:
                return {"ok": False, "why": "nokey"}
            if c.get("ep") != k[0]:
                return {"ok": False, "why": "ep", "ep": k[0]}
            done = c.get("items") == [] and c.get("id") is not None      # confirm(): nothing to seal
            items = [] if done else _items(c.get("items"))
            kd2 = c.get("kd2")
            if items is None or type(c.get("seq")) is not int or not isinstance(c.get("head"), str) or \
                    (kd2 is not None and type(kd2) is not int):
                return {"ok": False, "why": "items"}
            st = {"seq": c["seq"], "head": c["head"], **({"kd2": kd2} if kd2 is not None else {})}
            cid = c.get("id")
            if cid is None:              # who asks is an Arx from before the per-line keys: it would not know what they are
                if any("fs_bound" in (x or {}) for _e, x in items):
                    return {"ok": False, "why": "items"}
                return {"ok": True, "chains": [_seal_body(e, st, k, x)[FIELD] for e, x in items]}
            from arx.modules import fsseal
            if not (isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{32}", cid)) or c["seq"] < -1 or \
                    not re.fullmatch(r"[0-9a-f]{64}", c["head"]):
                return {"ok": False, "why": "items"}
            if done:
                return {"ok": True, "chains": [], "settled": _tree_settle(cid, c["seq"], c["head"])}
            if not _tree_room():
                return {"ok": False, "why": "fs_room"}
            try:
                chains, info = _tree_seal(cid, k, st, items)
            except fsseal.Refused as e:
                return {"ok": False, "why": e.why, **e.fields}
            return {"ok": True, "chains": chains, "fs": info}
        if op == "lc_evolve":
            k = _read_key_file()
            ep, kd2 = c.get("ep"), c.get("kd2")
            if k is None or ep != k[0] or (kd2 is not None and type(kd2) is not int):
                return {"ok": False, "why": "ep", "ep": k[0] if k else None}
            _write_key(ep + 1, step_key(k[1], ep, kd2, str(c.get("head") or "")))
            return {"ok": True, "ep": ep + 1}
        if op == "lc_rekey":
            k = _read_key_file()
            ep = c.get("ep")
            if k is None or ep != k[0]:
                return {"ok": False, "why": "ep", "ep": k[0] if k else None}
            tree, was = _tree_read()
            if tree is not None:         # 0.1.3 (fsseal): las llaves por línea, de otra semilla. Antes que la llave: un
                #                          corte entre las dos deja la de antes, que el gate sigue pidiendo sustituir
                _tree_write(tree.after_rekey(secrets.token_bytes(32)), was, fresh=True)
            _write_key(ep + 1, secrets.token_bytes(32), fresh=True)    # K1: la que sustituye, en un fichero nuevo
            return {"ok": True, "ep": ep + 1}
        if op == "lc_genesis":
            k = (0, secrets.token_bytes(32))
            _write_key(*k, fresh=True)
            seed = secrets.token_bytes(32)
            _write_sign(0, seed, fresh=True)
            return {"ok": True, "ep": 0, "pk": public_of(seed)}
        if op == "lc_sign_start":
            ep = c.get("ep")
            if type(ep) is not int:
                return {"ok": False, "why": "ep"}
            if _read_sign() is not None:
                return {"ok": False, "why": "exists"}
            seed = secrets.token_bytes(32)
            _write_sign(ep, seed, fresh=True)
            return {"ok": True, "pub": public_of(seed)}
        if op == "lc_cert":
            if not (isinstance(c.get("id"), str) and type(c.get("seq")) is int and isinstance(c.get("head"), str)
                    and type(c.get("ep")) is int and isinstance(c.get("keep"), str)):
                return {"ok": False, "why": "cert"}
            if "repairs" in c and not (isinstance(c["repairs"], list) and len(c["repairs"]) <= 8
                                       and all(_repair_shape(r) for r in c["repairs"])):
                return {"ok": False, "why": "cert"}
            try:
                sig, nxt, rep = _sign_close_local(c["id"], c["seq"], c["head"], c["ep"], c["keep"], c.get("repairs"))
            except ValueError:
                return {"ok": False, "why": "nosign"}
            return {"ok": True, "sig": sig, "next": nxt, **({"repairs": rep} if rep else {})}
        if op == "lc_promote":
            s = _read_sign()
            if s is None or s[2] is None or type(c.get("ep")) is not int or public_of(s[2]) != c.get("next"):
                return {"ok": True, "promoted": False}
            _write_sign(c["ep"], s[2])
            return {"ok": True, "promoted": True}
        if op == "lc_discard":
            s = _read_sign()
            if s is not None and s[2] is not None:
                _write_sign(s[0], s[1])
            return {"ok": True}
    return {"ok": False, "why": "op"}


# ── verificar ────────────────────────────────────────────────────────────────
class Verifier:
    """Recorre líneas en orden y dice dónde se rompe la cadena. Lo usan `arx log verify` (el fichero entero) y el testigo
    (las líneas que le llegan, una a una, desde su ancla).

    `keys`: {época: llave} conocidas de la cadena `keys_for` (el ancla y, en local, la de ahora). Con la llave de la
    época e se derivan las de las siguientes; las anteriores no: esas líneas se comprueban por la cadena de cabezas,
    no por su sello. Sin `keys_for`, las llaves valen para la cadena que se esté leyendo."""

    def __init__(self, keys: dict[int, bytes] | None = None, keys_for: str | None = None,
                 chain_id: str | None = None, seq: int | None = None, head: str | None = None,
                 fs: tuple | None = None, fs_state: dict | None = None, keep_state: dict | None = None):
        from arx.modules import fsseal
        ks = dict(keys or {})
        # 0.1.3 (fsseal): los sellos por línea (`fs`: el árbol y la frontera desde la que se pueden comprobar) y la regla
        # de la retención, que se siguen con las mismas líneas
        self.judge = fsseal.Judge(fs[1] if fs else None, fs[0] if fs else None, fs_state)
        self.judge.cid = chain_id or keys_for
        self.keeper = fsseal.Keeper(keep_state)
        self.keys_for = keys_for
        # la llave conocida más antigua: desde ella se avanza por la propia cadena (cada evolución con su cabeza)
        self.kep = min(ks) if ks else None
        self.kkey = ks[self.kep] if ks else None
        # 0.1.2 (gatesign): las llaves de después de una llave nueva (log_rekey): desde su época se sigue con ellas
        self.later = sorted((e, k) for e, k in ks.items() if e != self.kep)
        self.rekey_from: int | None = None   # una log_rekey comprobada: la llave de antes no llega más allá
        self.id, self.seq, self.head, self.ep = chain_id, seq, head, None
        self.partial = chain_id is not None   # empieza a media cadena (el testigo): no ve lo de antes del ancla
        self.problems: list[dict] = []
        self.tampers: list[dict] = []
        self.lines = self.legacy = self.sealed = self.mac_ok = self.mac_unknown = self.unsealed = 0
        self._all = hashlib.sha256()      # todos los bytes leídos: lo que ancla cada principio de cadena
        self._all_bytes = 0
        self._pending = 0                 # líneas sin sellar desde la última sellada
        self._pending_hash = hashlib.sha256()
        self.continued: dict | None = None   # el fichero empieza a media cadena (rotación, 04-M9): de dónde viene
        self.key_steps: list = []            # [desde, hasta, cabeza] de las épocas de ficheros ya borrados (R3)
        self._first_in_file = True
        self.gaps_ok = False                 # L3-7: en un fichero compactado (sellado) faltan líneas leves, dicho
        self.gap_at_start = False
        self.gaps = 0
        self.file: str | None = None         # el fichero que se está leyendo (verify_all), para los problemas
        self._prev_file: dict | None = None  # {"name", "bytes", "sha256"} del fichero anterior (verify_all)
        # el sello público (L3-2) y la cadena `keep` (revisión C4), también aquí: verify, verify_public y el testigo
        self.keep: str | None = None         # lo que la compactación debía conservar hasta aquí (None: aún no se sabe)
        self.pk: str | None = None           # la pública que tiene que firmar el certificado siguiente
        self.first_pk: str | None = None
        self.public_from = None
        self.certified_to = None
        self.cert_after = 0
        self.restarts = 0
        self.certs_ok = 0
        self.kd2: int | None = None          # R3: la primera época con derivación v2 (la dice el sello de cada línea)
        self.remote_ep: int | None = None    # 0.1.2 (gatesign): la época cuya llave tiene el gate (verify, en local)
        self.pending_ok = False              # y lo sin sellar del final espera al guardián (verify, en local)
        self.waiting = 0
        self.pending_bytes = 0               # lo que miden esas líneas sin sellar desde la última sellada
        self.remote: list = []               # sus líneas, que comprueba el gate (check_remote)
        # B3: el `keep` tras cada línea que la compactación conserva desde el último certificado ([(seq, cabeza, keep)]),
        # los certificados que firmaron uno de antes con lo que dejaron fuera aún aquí, y los que otro certificado reparó
        self._keep_hist: list = []
        self._broken: dict = {}
        self.repaired: list = []

    def _problem(self, n: int, seq, what: str) -> None:
        if len(self.problems) < 200:
            self.problems.append({"line": n, "seq": seq, "what": what, **({"file": self.file} if self.file else {})})

    def new_file(self, name: str, previous: dict | None) -> None:
        """verify_all: empieza otro fichero de la misma cadena. Lo que ancla el principio de una cadena (las líneas de
        antes de su primera línea sellada) se cuenta por fichero, como lo cuenta Arx al empezarla."""
        self.file = name
        self._prev_file = previous
        self._all = hashlib.sha256()
        self._all_bytes = 0
        self._first_in_file = True

    def _key(self, ep: int) -> bytes | None:
        """La llave de la época `ep` para la línea que se está leyendo: se avanza desde la conocida con la cabeza de la
        cadena justo antes de esta línea (la que había cuando Arx la hizo avanzar)."""
        if self.keys_for is not None and self.keys_for != self.id:
            return None
        while self.later and self.later[0][0] <= ep:
            self.kep, self.kkey = self.later.pop(0)          # una llave nueva conocida: desde su época
        if self.rekey_from is not None and ep >= self.rekey_from and (self.kep is None or self.kep < self.rekey_from):
            return None                                      # la de antes no deriva la nueva: sin comprobar
        if self.kkey is None or ep < self.kep or ep - self.kep > MAX_KEY_STEPS:
            return None
        while self.kep < ep:
            self.kkey = step_key(self.kkey, self.kep, self.kd2, self._step_head(self.kep) or self.head or "")
            self.kep += 1
        return self.kkey

    def _step_head(self, ep: int) -> str | None:
        """La cabeza con la que avanzó la llave de la época `ep` si eso pasó en un fichero que la retención ya borró
        (lo dice el `log_rotated` sellado que lo borró)."""
        for a, b, head in self.key_steps:
            if a <= ep < b:
                return head
        return None

    def _consume(self, raw: bytes) -> None:
        self._all.update(raw + b"\n")
        self._all_bytes += len(raw) + 1

    def _continuation(self, chain: dict, n: int, first: bool) -> None:
        """La primera línea de un fichero tras una rotación (04-M9): `cont` dice de qué cadena viene y qué fichero
        ancla. Leyendo solo este fichero, la cadena empieza aquí a medias (lo de antes está en el apartado); leyendo
        todos (verify_all), tiene que anclar exactamente el anterior."""
        cont = chain.get("cont")
        seq = chain.get("seq")
        if not isinstance(cont, dict):
            self._problem(n, seq, tr("a continuation mark in the middle of a file"))
            return
        if not first:
            # línea a línea (el testigo) no hay ficheros: el paso de uno a otro es una línea más, y su continuidad la
            # comprueban el número y la cabeza como en cualquier otra. Leyendo ficheros (verify), a mitad de uno no
            if self.file is not None:
                self._problem(n, seq, tr("a continuation mark in the middle of a file"))
            return
        if self.id is None:
            if isinstance(cont.get("id"), str) and isinstance(seq, int) and isinstance(chain.get("prev"), str):
                self.id, self.seq, self.head = cont["id"], seq - 1, chain["prev"]
                self.continued = {k: cont.get(k) for k in ("file", "bytes", "sha256")}
            return
        if cont.get("id") != self.id:
            self._problem(n, seq, tr("this file continues another chain ({id})", id=str(cont.get("id"))[:12]))
        prev = self._prev_file
        if prev is not None and (cont.get("file") != prev["name"] or cont.get("bytes") != prev["bytes"]
                                 or cont.get("sha256") != prev["sha256"]):
            self._problem(n, seq, tr("the set-aside file {name} is not the one this file continues (edited, "
                                     "replaced or out of order)", name=prev["name"]))

    def feed(self, raw: bytes, n: int) -> None:
        self.lines += 1
        obj = parse(raw)
        chain = (obj or {}).get(FIELD)
        first, self._first_in_file = self._first_in_file, False
        jump = False
        if isinstance(chain, dict) and "cont" in chain:
            self._continuation(chain, n, first)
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
            self.pending_bytes += len(raw) + 1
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
            self.judge.restart(chain["id"])
            self.keeper.restart()
            self._pending, self._pending_hash, self.pending_bytes = 0, hashlib.sha256(), 0
            self.keep = keep_genesis(chain["id"])
            self._keep_hist = []
            if isinstance(chain.get("pk"), str):
                if self.pk is not None and self.first_pk is not None:
                    self.restarts += 1
                self.pk = chain["pk"]
                self.first_pk = self.first_pk or chain["pk"]
                self.public_from = seq
        if (self.gaps_ok or (self.gap_at_start and first)) and self.seq is not None and seq > self.seq + 1 \
                and isinstance(chain.get("prev"), str):
            # L3-7: lo que la compactación quitó (lo dice su log_compacted sellado): se sigue desde el `prev` de esta
            # línea, que su sello y la cadena posterior atan
            jump = True
            self.gaps += seq - self.seq - 1
            self.seq, self.head = seq - 1, chain["prev"]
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
            self._pending, self._pending_hash, self.pending_bytes = 0, hashlib.sha256(), 0
        if isinstance(chain.get("kd2"), int) and (self.kd2 is None or chain["kd2"] <= self.kd2):
            self.kd2 = chain["kd2"]
        key = self._key(ep)
        if key is None and self.remote_ep is not None and ep == self.remote_ep and \
                (self.keys_for is None or self.keys_for == self.id):
            self.remote.append((n, seq, obj))
        elif key is None:
            self.mac_unknown += 1
        elif hmac.compare_digest(str(chain.get("mac") or ""), mac_of(key, obj)):
            self.mac_ok += 1
            if obj.get("kind") == "log_rekey" and type(obj.get("from_ep")) is int and obj["from_ep"] > ep:
                self.rekey_from = obj["from_ep"]             # sellada con la de antes: desde ahí, otra llave
        else:
            self._problem(n, seq, tr("the seal does not match: this line was forged or changed"))
        if obj.get("kind") in ("log_tamper", "log_chain_restart"):
            self.tampers.append({"line": n, "seq": seq, "at": obj.get("at"), "detail": obj.get("detail")})
        h = head_of(obj)
        for what in (self.judge.line(obj, chain, h, jump), self.keeper.line(obj, chain)):
            if what:
                self._problem(n, seq, what)
        cert = obj.get("cert") if obj.get("kind") == "log_epoch" else None
        if isinstance(cert, dict):
            self._cert(cert, chain, seq, n, obj)
        elif self.pk is not None:
            self.cert_after += 1
        if self.keep is not None and keeps(obj):
            self.keep = keep_step(self.keep, h)
            self._keep_hist.append((seq, h, self.keep))
        self.sealed += 1
        self.seq, self.head, self.ep = seq, h, ep
        self._consume(raw)

    def _cert(self, cert: dict, chain: dict, seq: int, n: int, obj: dict) -> None:
        """Un certificado de época: lo firma la pública anterior (sin secreto) y su `keep` es el de las líneas que hay
        (revisión C4: una compactación fabricada que quite algo grave no casa). Un tramo nuevo a media cadena es un
        aviso crítico (la llave del sello desapareció, o alguien empieza otra historia: revisión C1)."""
        ck = cert.get("keep") if isinstance(cert.get("keep"), str) else None
        nxt = cert.get("next") if isinstance(cert.get("next"), str) else None
        if cert.get("start"):
            if self.pk is not None:
                self.restarts += 1
                self.tampers.append({"line": n, "seq": seq, "at": obj.get("at"),
                                     "detail": tr("the public seal started over here: what follows is not proven by "
                                                  "the key it started with")})
            if self.first_pk is None:
                self.first_pk, self.public_from = nxt, seq
            self.pk, self.keep = nxt, ck
        elif self.pk is None:
            self.pk, self.keep, self.public_from = nxt, ck, seq     # a media cadena: desde aquí
        else:
            if cert.get("seq") != seq - 1 or cert.get("head") != chain.get("prev"):
                self._problem(n, seq, tr("a public seal certificate that does not close the line before it"))
            elif self.keep is not None and ck != self.keep:
                self._problem(n, seq, tr("a line the compaction had to keep is missing or was changed: it does not "
                                         "match what the public seal certified then"))
                at = next((i for i in range(len(self._keep_hist) - 1, -1, -1) if self._keep_hist[i][2] == ck), None)
                if at is not None and cert_ok(self.pk, self.id or "", cert):
                    # B3: firmó un `keep` de antes y lo que dejó fuera sigue aquí (una versión anterior lo escribió sin
                    # moverlo): sigue en rojo hasta que un certificado posterior, firmado, lo nombre línea a línea
                    self.problems[-1]["repairable"] = True
                    self._broken[seq] = {"line": n, "signed": ck, "real": self.keep,
                                         "omitted": [[q, hh] for q, hh, _k in self._keep_hist[at + 1:]]}
            elif not cert_ok(self.pk, self.id or "", cert):
                self._problem(n, seq, tr("a public seal certificate whose signature does not verify"))
            else:
                self.certs_ok += 1
                for r in (cert.get("repair") if isinstance(cert.get("repair"), list) else []):
                    self._repair(r, n)
            self.pk, self.keep = nxt, (ck if ck is not None else self.keep)
        self.certified_to, self.cert_after = seq, 0
        self._keep_hist = [(seq, None, self.keep)]

    def _repair(self, r, n: int) -> None:
        """B3: un certificado (ya comprobado con la pública de ahora) que nombra lo que otro anterior dejó fuera. Vale si
        dice exactamente lo que se vio aquí (lo firmado, lo real y cada línea dejada fuera, con su cabeza) y su firma es
        de esa misma llave: el problema de aquel certificado pasa a «reparado». Una línea que falta de verdad no casa
        (aquí no se vio) y sigue en rojo."""
        if not isinstance(r, dict):
            return
        b = self._broken.get(r.get("cert_seq"))
        try:
            same = b is not None and r.get("signed") == b["signed"] and r.get("real") == b["real"] and \
                [[int(q), str(h)] for q, h in r.get("omitted") or []] == b["omitted"]
        except (TypeError, ValueError):
            same = False
        if not same or not repair_ok(self.pk, self.id or "", r):
            self._problem(n, r.get("cert_seq") if isinstance(r.get("cert_seq"), int) else None,
                          tr("a public seal certificate claims to repair an earlier one but does not match what is in "
                             "the log"))
            return
        seq = r["cert_seq"]
        self.problems[:] = [p for p in self.problems if not (p.get("seq") == seq and p.get("repairable"))]
        self._broken.pop(seq, None)
        self.repaired.append({"line": b["line"], "seq": seq, "omitted": [q for q, _h in b["omitted"]], "by_line": n,
                              **({"file": self.file} if self.file else {})})

    def check_remote(self) -> None:
        """The lines of the epoch whose key the gate holds: the gate says whether each one carries its seal."""
        if not self.remote:
            return
        from arx.modules import gatesign
        todo, self.remote = self.remote, []
        for (n, seq, _obj), ok in zip(todo, gatesign.lc_check([o for _n, _s, o in todo])):
            if ok is True:
                self.mac_ok += 1
            elif ok is False:
                self._problem(n, seq, tr("the seal does not match: this line was forged or changed"))
            else:
                self.mac_unknown += 1

    def finish(self) -> None:
        doubt = self.judge.doubt
        what = self.judge.finish()
        if what:
            self._problem(self.lines, doubt, what)
        if self._pending and self.pending_ok:
            # 0.1.2 (gatesign): con las llaves en el gate, lo que escriben otras órdenes de Arx (la CLI) va sin sellar y
            # lo ata la siguiente línea del guardián (en el repaso de cada minuto): aún no es un problema
            self.waiting = self._pending
            return
        if self._pending:
            self._problem(self.lines, None, tr("{c} unsealed line(s) at the end (Arx could not seal them yet)",
                                               c=self._pending))

    def report(self) -> dict:
        return {"ok": not self.problems and not self.tampers, "lines": self.lines, "legacy": self.legacy,
                "compacted_out": self.gaps, "public": {"pk0": self.first_pk, "from_seq": self.public_from,
                                                       "certified_to": self.certified_to, "after": self.cert_after,
                                                       "restarts": self.restarts, "certs_ok": self.certs_ok},
                "sealed": self.sealed, "unsealed": self.unsealed, "mac_ok": self.mac_ok,
                "mac_unverifiable": self.mac_unknown, "waiting": self.waiting, "id": self.id, "seq": self.seq,
                "head": self.head,
                "ep": self.ep, "problems": self.problems, "tampers": self.tampers, "repaired": self.repaired,
                "per_line": {"from_seq": self.judge.first, "checked": self.judge.checked, "notes": self.judge.notes[-200:]}}


def lines_of(path: Path, limit: int | None = None):
    """(número, bytes) de cada línea, sin cargar el fichero entero; con `limit`, solo las de los primeros bytes."""
    seen = 0
    with open(path, "rb") as f:
        for n, raw in enumerate(f, 1):
            if limit is not None and seen >= limit:
                return
            seen += len(raw)
            yield n, raw.rstrip(b"\n")


def _lines_of_fd(fd: int, limit: int | None = None):
    """Como `lines_of`, desde un descriptor ya abierto (sin moverlo: pread). Lo abierto dentro del cerrojo sigue siendo
    ese fichero aunque una rotación lo aparte mientras se lee (R12)."""
    off, n, buf = 0, 0, b""
    end = os.fstat(fd).st_size if limit is None else limit
    while off < end:
        chunk = os.pread(fd, min(1 << 20, end - off), off)
        if not chunk:
            break
        off += len(chunk)
        buf += chunk
        *lines, buf = buf.split(b"\n")
        for raw in lines:
            n += 1
            yield n, raw
    if buf:
        yield n + 1, buf


def _digest_fd(fd: int, name: str) -> dict:
    size = os.fstat(fd).st_size
    return {"name": name, "bytes": size, "sha256": _sha_of(fd, size)}


def _file_digest(path: Path) -> dict | None:
    h, n = hashlib.sha256(), 0
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
                n += len(chunk)
    except OSError:
        return None
    return {"name": Path(path).name, "bytes": n, "sha256": h.hexdigest()}


def _sealed_meta(opened: list[tuple[str, int]]) -> tuple[set, str | None, int | None, int | None, dict]:
    """Lo que los `log_rotated` sellados de los ficheros que quedan dicen: qué borró la retención y el sha256 de los pasos
    de llave guardados aparte (el del último); y la época y el seq de la primera línea sellada del fichero más viejo."""
    removed: set = set()
    steps_sha = None
    first_ep = first_seq = None
    compacted: dict = {}
    for _name, fd in opened:
        for _n, raw in _lines_of_fd(fd):
            if b'"log_rotated"' not in raw and b'"log_compacted"' not in raw and first_ep is not None:
                continue
            obj = parse(raw)
            chain = (obj or {}).get(FIELD)
            if first_ep is None and isinstance(chain, dict) and isinstance(chain.get("ep"), int) \
                    and isinstance(chain.get("seq"), int):
                first_ep, first_seq = chain["ep"], chain["seq"]
            if (obj or {}).get("kind") == "log_rotated" and isinstance(chain, dict) and "mac" in chain:
                removed.update(str(x) for x in obj.get("removed") or [])
                if obj.get("key_steps_sha256"):
                    steps_sha = str(obj["key_steps_sha256"])
            if (obj or {}).get("kind") == "log_compacted" and isinstance(chain, dict) and "mac" in chain:
                compacted[str(obj.get("file"))] = {k: obj.get(k) for k in ("orig_bytes", "orig_sha256",
                                                                           "kept_bytes", "kept_sha256")}
                if obj.get("key_steps_sha256"):
                    steps_sha = str(obj["key_steps_sha256"])
    return removed, steps_sha, first_ep, first_seq, compacted


def verify(path: Path, anchor_key: tuple | None = None, local: bool = True, history: bool = False) -> dict:
    """El fichero entero. Con `anchor_key` (id o None, época, llave) se comprueban los sellos desde esa época; en local,
    además, los de la época de ahora con la llave del disco. Compara el final con lo que Arx anotó (recortes,
    sustituciones). Con `history` (04-M9), antes los ficheros apartados por la rotación, del más viejo al más nuevo,
    como una sola cadena: cada uno tiene que anclar exactamente el anterior, y el más viejo que quede tiene que
    continuar uno que la retención dijo (sellado) que borraba."""
    path = Path(path)
    st, k, limit, ino, info = {}, None, None, None, None
    opened: list[tuple[str, int]] = []

    def _open(p: Path) -> int | None:
        try:
            return os.open(p, os.O_RDONLY | NOFOLLOW | CLOEXEC)
        except OSError:
            return None
    try:
        if local:  # estado, llave, lista de ficheros y descriptores a la vez: ni una línea ni una rotación a medias
            with config.locked("logchain"):
                st = _load_state()
                try:
                    k = _read_key()
                except Exception:  # noqa: BLE001 - sin la llave de ahora (el gate no contesta): sin comprobar su época
                    k = None
                try:
                    info = _tree_info(st, k) if k and st else None     # 0.1.3 (fsseal): hasta dónde selló
                except Exception:  # noqa: BLE001 - como la llave: sin quien selle, sin esa comprobación
                    info = None
                for f in (rotated_files(path) if history else []):
                    fd = _open(f)
                    if fd is not None:
                        opened.append((f.name, fd))
                cur_fd = _open(path)
                if cur_fd is not None:
                    pst = os.fstat(cur_fd)
                    limit, ino = pst.st_size, pst.st_ino
        else:
            for f in (rotated_files(path) if history else []):
                fd = _open(f)
                if fd is not None:
                    opened.append((f.name, fd))
            cur_fd = _open(path)
        if cur_fd is not None:
            opened.append((path.name, cur_fd))
        removed, steps_sha, first_ep, first_seq, compacted = _sealed_meta(opened) if history else \
            (set(), None, None, None, {})
        steps: list = []
        if history and steps_sha:
            saved, sha_now = _load_keysteps()
            if sha_now == steps_sha:   # los pasos guardados aparte son los que dice el último log_rotated sellado
                steps = saved
        mid = _starts_mid_chain(opened)
        keys: dict[int, bytes] = {}
        keys_for = None
        anchor_note, fs = None, []
        if anchor_key:
            keys_for, ep, key, *fs = anchor_key
            covered = any(a <= ep for a, _b, _h in steps) or _v2_from(opened, ep)
            if first_ep is not None and ep < first_ep and not covered and mid:
                # El ancla es de un fichero que ya no está y no quedan los pasos de su llave: NO se puede aplicar.
                # Revisión R-N1: eso no es un «todo bien» (antes salía ✓ con salida 0): ok=False; los sellos de lo que
                # queda se comprueban con la llave local, que root tiene.
                anchor_note = tr("the anchor could not be applied: it is older than the oldest log file kept and the "
                                 "key steps in between are not on this server; only the witness can vouch for this "
                                 "history")
                keys_for, keys = None, {}
            else:
                keys[ep] = key
        remote_ep = None
        if k and st and (keys_for in (None, st.get("id"))):
            keys_for = st.get("id")
            if k[1] is REMOTE:
                remote_ep = k[0]            # 0.1.2 (gatesign): la época de ahora la comprueba el gate, al final
            else:
                keys.setdefault(k[0], k[1])
        v = Verifier(keys, keys_for=keys_for, fs=fs[0] if fs else None)
        v.remote_ep = remote_ep
        # con las llaves en el gate lo del final espera al guardián, también si el gate no contesta a esta orden ahora
        v.pending_ok = remote_ep is not None or (local and k is None and bool(st) and _held())
        v.key_steps = sorted(steps)
        prev = None
        prev_compacted = False
        for name, fd in opened:
            is_current = fd == cur_fd
            v.new_file(name, prev)
            v.gaps_ok = name in compacted   # L3-7: un fichero compactado (sellado) tiene huecos dichos
            v.gap_at_start = prev_compacted  # y el que le sigue puede empezar tras lo que se quitó al final de aquel
            prev_compacted = name in compacted
            for n, raw in _lines_of_fd(fd, limit if is_current else None):
                v.feed(raw, n)
            if not is_current:
                prev = _digest_fd(fd, name)
                c = compacted.get(name)
                if c:
                    if (prev["bytes"], prev["sha256"]) != (c.get("kept_bytes"), c.get("kept_sha256")):
                        v._problem(0, None, tr("the compacted log file {name} was changed after the compaction",
                                               name=name))
                    # el siguiente continúa el ORIGINAL (su `cont` se selló antes de compactar)
                    prev = {"name": name, "bytes": c.get("orig_bytes"), "sha256": c.get("orig_sha256")}
        if cur_fd is None:
            v._problem(0, None, tr("there is no incident log"))
        v.check_remote()
        v.finish()
    finally:
        for _name, fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
    rep = v.report()
    if history and mid and first_seq is not None and first_seq > 0:
        # R-N1: lo que no está en el servidor se dice SIEMPRE. La retención y un root que borra con la llave de ahora no
        # se distinguen aquí: solo el testigo (que recibió esas líneas) puede decir si lo borrado era lo que se envió
        rep["missing"] = {"from": 0, "to": first_seq - 1, "chain": rep.get("id"),
                          "note": tr("lines {a}-{b} of the chain are not on this server (retention, or someone): only "
                                     "the witness that received them can prove what they said", a=0, b=first_seq - 1)}
    if history and v.continued and str(v.continued.get("file")) not in removed:
        # R4: el más viejo que queda continúa uno que ninguna retención sellada borró: lo borró otro
        rep["problems"].append({"line": 1, "seq": None, "file": opened[0][0] if opened else None,
                                "what": tr("the oldest log file kept continues {name}, which Arx's retention never "
                                           "removed: something else deleted it", name=v.continued.get("file"))})
    if st:
        if st.get("id") != rep["id"] or st.get("seq") != rep["seq"] or st.get("head") != rep["head"]:
            rep["problems"].append({"line": rep["lines"], "seq": rep["seq"],
                                    "what": tr("the log does not end where Arx left it (seq {a}): lines were "
                                               "removed or replaced at the end", a=st.get("seq"))})
        elif limit is not None and (ino != st.get("ino") or limit != st.get("size") + (
                v.pending_bytes if v.waiting else 0)):
            # 0.1.2 (gatesign): lo que espera al guardián (sin sellar, tras lo que Arx anotó) es lo único de más
            rep["problems"].append({"line": rep["lines"], "seq": rep["seq"],
                                    "what": tr("the log file is not the one Arx left (size or inode)")})
        if info and rep["id"] == info["cid"] and isinstance(rep["seq"], int):
            from arx.modules import fsseal
            rel, short = fsseal.relation(info, rep["seq"], rep["head"])
            if rel == "behind":      # lo que sella por línea va por delante del registro y ya lo daba por escrito
                rep["problems"].append({"line": rep["lines"], "seq": rep["seq"],
                                        "what": tr("the last {n} line(s) Arx sealed and wrote are not in the log",
                                                   n=short)})
    rep["ok"] = not rep["problems"] and not rep["tampers"] and anchor_note is None
    rep["anchored"] = bool(anchor_key) and anchor_note is None
    if anchor_note:
        rep["anchor_note"] = anchor_note
    rep["files"] = [name for name, _fd in opened]
    if v.continued:
        rep["continued_from"] = v.continued
    return rep


def _v2_from(opened: list[tuple[str, int]], ep: int) -> bool:
    """R3: ¿la llave de la época `ep` llega a lo que queda sin pasos? Sí si la primera línea que queda ya va en v2 y su
    `kd2` es como mucho ep + 1 (desde ahí cada época sale de la anterior sin la cabeza)."""
    if not opened:
        return False
    try:
        first = os.pread(opened[0][1], MAX_LINE, 0).split(b"\n", 1)[0]
    except OSError:
        return False
    chain = (parse(first) or {}).get(FIELD)
    kd2 = chain.get("kd2") if isinstance(chain, dict) else None
    return isinstance(kd2, int) and ep + 1 >= kd2


def _starts_mid_chain(opened: list[tuple[str, int]]) -> bool:
    if not opened:
        return False
    try:
        first = os.pread(opened[0][1], MAX_LINE, 0).split(b"\n", 1)[0]
    except OSError:
        return False
    chain = (parse(first) or {}).get(FIELD)
    return isinstance(chain, dict) and isinstance(chain.get("cont"), dict)


def verify_public(path: Path, pk0: str | None = None, chain_id: str | None = None) -> dict:
    """L3-2 y revisión A6/C1/C4: el registro entero (apartados y actual) SIN ningún secreto, como una sola cadena: cada
    línea sigue a la anterior (seq y cabeza; huecos solo en un fichero que una compactación sellada dice que compactó),
    cada certificado lo firma la pública anterior y su `keep` es el de las líneas que hay. Con `pk0` (la pública que se
    publicó al empezar: ancla externa, testigo, lo que apuntaste), desde el principio; si el principio ya no está (la
    retención), con el esqueleto de certificados guardado aparte (logchain-certs.jsonl) desde pk0 hasta el primer
    fichero que queda. Un tramo nuevo a media cadena no es «ok». Devuelve {ok, from_seq, certified_to, after, broken,
    why, pk0, id, restarts, problems}."""
    path = Path(path)
    files = [*rotated_files(path), path]
    opened: list[tuple[str, int]] = []
    try:
        for f in files:
            try:
                opened.append((f.name, os.open(f, os.O_RDONLY | NOFOLLOW | CLOEXEC)))
            except OSError:
                continue
        _removed, _steps_sha, _first_ep, first_seq, compacted = _sealed_meta(opened)
        v = Verifier(None, chain_id=None)
        bridge = None
        if pk0 and opened and _starts_mid_chain(opened) and first_seq:
            # el principio lo quitó la retención: el esqueleto guardado aparte lleva de pk0 al primer fichero
            skel = [c for c in cert_skeleton(path, max_items=None) if isinstance(c.get("line"), int)
                    and c["line"] < first_seq]
            bridge = verify_skeleton(skel, pk0, chain_id or "")
            if bridge.get("ok") and bridge.get("last"):
                # la cadena `keep` de lo borrado no se puede recalcular: se retoma en el primer certificado que queda
                # (su firma, con la pública a la que lleva el esqueleto, sí se comprueba)
                v.pk, v.first_pk, v.keep = bridge["last"]["next"], pk0, None
                v.public_from = 0
        prev = None
        prev_compacted = False
        for name, fd in opened:
            v.new_file(name, prev)
            v.gaps_ok = name in compacted
            v.gap_at_start = prev_compacted
            prev_compacted = name in compacted
            for n, raw in _lines_of_fd(fd):
                v.feed(raw, n)
            prev = _digest_fd(fd, name)
            c = compacted.get(name)
            if c:
                if (prev["bytes"], prev["sha256"]) != (c.get("kept_bytes"), c.get("kept_sha256")):
                    v._problem(0, None, tr("the compacted log file {name} was changed after the compaction",
                                           name=name))
                prev = {"name": name, "bytes": c.get("orig_bytes"), "sha256": c.get("orig_sha256")}
        v.finish()
    finally:
        for _name, fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
    rep = v.report()
    pub = rep["public"]
    out = {"ok": True, "from_seq": pub["from_seq"], "certified_to": pub["certified_to"], "after": pub["after"],
           "broken": None, "why": None, "pk0": pub["pk0"], "id": rep.get("id") or chain_id,
           "restarts": pub["restarts"], "problems": rep["problems"][:20], "certs_ok": pub["certs_ok"],
           "repaired": rep.get("repaired") or []}
    if chain_id and rep.get("id") and rep["id"] != chain_id:
        out.update(ok=False, why="the log is another chain")
    elif rep["problems"]:
        out.update(ok=False, broken=rep["problems"][0].get("seq"), why=rep["problems"][0].get("what"))
    elif pub["restarts"]:
        out.update(ok=False, broken=None, why="the public seal started over in the middle of the chain")
    elif pk0 and pub["pk0"] != pk0:
        if bridge is not None and not bridge.get("ok"):
            out.update(ok=False, why=bridge.get("why") or "the saved certificates do not lead from that key")
        else:
            out.update(ok=False, broken=pub["from_seq"], why="the log does not start with that public key")
    if bridge is not None:
        out["bridged"] = {"ok": bool(bridge.get("ok")), "certs": bridge.get("count")}
    return out


_skel_cache: dict = {"key": None, "certs": ()}


def _skeleton_path() -> Path:
    return config.state_dir() / "logchain-certs.jsonl"


def _skeleton_add(lines: list[dict]) -> None:
    """Revisión C1: los certificados se guardan también aparte, para siempre (unos cientos de bytes cada uno): la
    retención borra ficheros enteros, y sin ellos nadie podría ir de pk0 a lo que queda. Se puede borrar o recortar
    (root), no falsificar (cada uno lo firma la llave anterior)."""
    rows = []
    for body in lines:
        cert = body.get("cert") if isinstance(body, dict) else None
        seq = (body.get(FIELD) or {}).get("seq") if isinstance(body, dict) else None
        if isinstance(cert, dict) and isinstance(seq, int):
            rows.append(json.dumps({**cert, "line": seq}, sort_keys=True, separators=(",", ":")) + "\n")
    if not rows:
        return
    try:
        fd = os.open(_skeleton_path(), os.O_WRONLY | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
        try:
            _write_all(fd, "".join(rows).encode("ascii"))
        finally:
            os.close(fd)
    except OSError:
        pass   # siguen en el registro; la retención los copia aquí antes de borrar un fichero


def _skeleton_keep_file(p: Path) -> None:
    """Antes de que la retención borre un fichero: sus certificados, al esqueleto (los que no estén ya)."""
    have = {c.get("line") for c in _skeleton_read()}
    rows = []
    try:
        for _n, raw in lines_of(p):
            if b'"log_epoch"' not in raw:
                continue
            body = parse(raw)
            seq = ((body or {}).get(FIELD) or {}).get("seq") if isinstance(body, dict) else None
            if isinstance(body, dict) and isinstance(body.get("cert"), dict) and seq not in have:
                rows.append(body)
    except OSError:
        return
    _skeleton_add(rows)


def _skeleton_read() -> list[dict]:
    out = []
    try:
        with open(_skeleton_path(), "rb") as fh:
            for raw in fh:
                try:
                    c = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(c, dict):
                    out.append(c)
    except OSError:
        pass
    return out


def cert_skeleton(path: Path | None = None, max_items: int | None = None) -> list[dict]:
    """L3-2: los certificados de época de toda la cadena (con el seq de su línea), del primero al último: los guardados
    aparte (de ficheros que la retención ya borró) y los de los ficheros que quedan. Es el esqueleto que se le da a un
    testigo al emparejar (por páginas: revisión C1, sin tope): con la pública inicial verifica que la historia de antes
    de conocerle es la que se firmó entonces, sin necesitar las líneas."""
    if path is None:
        from arx.modules import response
        path = response._incidents_path()
    files = [*rotated_files(path), Path(path)]
    sig = []
    for f in [_skeleton_path(), *files]:
        try:
            st_ = os.stat(f)
            sig.append((str(f), st_.st_ino, st_.st_size, st_.st_mtime_ns))
        except OSError:
            sig.append((str(f), None))
    key = tuple(sig)
    if _skel_cache.get("key") == key:      # R8: los latidos de un emparejamiento por páginas no releen todo
        out = list(_skel_cache["certs"])
        return out if max_items is None else out[:max_items]
    by_line: dict[int, dict] = {}
    for c in _skeleton_read():
        if isinstance(c.get("line"), int):
            by_line[c["line"]] = c
    for f in [*rotated_files(path), Path(path)]:
        try:
            for _n, raw in lines_of(f):
                if b'"log_epoch"' not in raw:
                    continue
                body = parse(raw)
                if isinstance(body, dict) and body.get("kind") == "log_epoch" and isinstance(body.get("cert"), dict):
                    line = (body.get(FIELD) or {}).get("seq")
                    if isinstance(line, int):
                        by_line[line] = {**body["cert"], "line": line}
        except OSError:
            continue
    out = [by_line[k] for k in sorted(by_line)]
    _skel_cache.update(key=key, certs=tuple(out))
    return out if max_items is None else out[:max_items]


def verify_skeleton(certs: list, pk0: str, chain_id: str, points: list | None = None, head_seq: int | None = None,
                    state: dict | None = None, complete: bool = True) -> dict:
    """Revisión C1: los certificados encadenados desde `pk0`, sin excepciones: el primero lo firma pk0 (o, en una cadena
    de antes de 0.1.2, es el de inicio y su pública ES pk0); un tramo nuevo después es un fallo (crítico en el
    testigo); en orden de seq. `state` continúa una página anterior (el testigo los recibe por páginas). Con `points`
    (los puntos de control del relevo: [{seq, head}]) cada uno que coincida con un certificado tiene que tener su
    cabeza, y ninguno puede ir por delante de `head_seq` (el registro no puede estar detrás de lo que ya salió).
    Devuelve {ok, why, at, certified_to, count, last, state, matched}."""
    st = dict(state or {"pk": pk0, "seq": -1, "count": 0, "last": None})
    out = {"ok": True, "why": None, "at": None, "certified_to": None, "count": st.get("count", 0),
           "last": st.get("last"), "matched": 0, "from_start": True, "restarts": 0}

    def fail(why, c=None):
        out.update(ok=False, why=why, at=(c or {}).get("line"))
        out["state"] = st
        return out
    for c in certs if isinstance(certs, list) else []:
        if not isinstance(c, dict) or not isinstance(c.get("seq"), int) or not isinstance(c.get("next"), str):
            return fail("malformed", c if isinstance(c, dict) else None)
        if c["seq"] <= st["seq"]:
            return fail("certificates out of order", c)
        if c.get("start"):
            if st["count"] == 0 and c["next"] == pk0:
                st.update(pk=pk0, seq=c["seq"], count=1, last={**c})
                continue
            out["restarts"] = 1
            return fail("the public seal started over: what follows is not proven by the key it started with", c)
        if not cert_ok(st["pk"], chain_id, c):
            return fail("epoch certificate signature does not verify", c)
        st.update(pk=c["next"], seq=c["seq"], count=st["count"] + 1, last={**c})
        out["certified_to"] = c["seq"]
    out["count"], out["last"] = st["count"], st.get("last")
    out["certified_to"] = (st.get("last") or {}).get("seq")
    by_seq = {}
    for c in certs if isinstance(certs, list) else []:
        by_seq[c.get("seq")] = c.get("head")
    lo = min((c.get("seq") for c in certs if isinstance(c, dict) and isinstance(c.get("seq"), int)), default=None)
    hi = (st.get("last") or {}).get("seq")
    for pt in points or []:
        if not isinstance(pt, dict) or not isinstance(pt.get("seq"), int):
            continue
        if head_seq is not None and pt["seq"] > head_seq:
            return fail("the log is behind a checkpoint the Arx network relay already has (rolled back)")
        if pt["seq"] in by_seq:
            if by_seq[pt["seq"]] != pt.get("head"):
                return fail("a checkpoint the Arx network relay received does not match this history")
            out["matched"] += 1
        elif lo is not None and hi is not None and lo <= pt["seq"] <= hi:
            # revisión de L3 (R7): los puntos del relevo son certificados: uno dentro del tramo sin su certificado es un
            # certificado que falta (quitado)
            return fail("a checkpoint the Arx network relay received has no certificate in this history")
        elif complete and hi is not None and pt["seq"] > hi:
            return fail("the history ends before a checkpoint the Arx network relay already has (cut at the end)")
    out["state"] = st
    return out


def format_anchor(a: dict) -> str:
    fs = anchor_front(a.get("fs"))
    more = ""
    if fs:                 # 0.1.3 (fsseal): el árbol y su frontera, para comprobar cada línea desde aquí
        more = ":" + base64.urlsafe_b64encode(bytes.fromhex(fs[0] + a["fs"]["front"])).decode("ascii").rstrip("=")
    return f"{a['id']}:{a['ep']}:{a['key']}{more}"


def parse_anchor(text: str) -> tuple | None:
    """«id:época:llave» (o «época:llave») → (id o None, época, llave); con la parte de los sellos por línea, además
    (árbol, frontera)."""
    parts = str(text).strip().split(":")
    fs = None
    try:
        if len(parts) == 4:
            raw = base64.urlsafe_b64decode(parts[3] + "=" * (-len(parts[3]) % 4)).hex()
            fs = anchor_front({"tid": raw[:16], "front": raw[16:]})
            if fs is None:
                return None
            parts.pop()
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
    return (chain_id, ep, raw, fs) if fs else (chain_id, ep, raw)
