"""Arx · stateseal: lo que decide lo que Arx hace, con la huella que el gate da por buena (base-firmada, 0.1.3).

Los ficheros del estado que deciden (statefile, decides="seal": la base aprendida, lo aprendido y aceptado, la red
aprendida, los silencios, los cebos) solo valen con la huella que el gate tiene en su manifiesto (nombre → sha256 y
versión, en su estado sellado). Root que los reescribe a mano no cambia lo que Arx hace: el guardián sigue con la última
buena, la repone y lo dice en crítico.

  · El guardián lleva el manifiesto en memoria y compara con él cada lectura (una huella de lo leído, sin preguntar a
    nadie). Lo que escribe se queda en memoria (read_json lo devuelve) y va al disco una vez por barrido y al parar: una
    petición al gate con las huellas nuevas (y lo escrito la vez anterior, que así queda confirmado) ANTES de los
    rename. Hasta la confirmación, el gate acepta la anterior y la nueva (y lo guarda): un corte en cualquier punto
    deja en el disco una de las dos, y las dos valen.
  · Una orden de la CLI anuncia antes de su rename (con el pase de su cuenta; sin pase, solo lo que no afloja, que el
    gate comprueba) y confirma después. Su anuncio dice además de qué huella partió: lo que otro cambió a mano no se
    convierte en bueno porque una orden escriba encima.
  · Si lo del disco no casa ni con la memoria del guardián ni con lo que el gate acepta, se usa la última buena (su
    copia en .good/, comprobada contra el manifiesto), se repone y se dice: qué fichero, qué conjunto y qué entradas.
  · Lo recalculable (decides="cache": veredictos guardados) va en el mismo manifiesto, sin copia buena: si no casa, se
    tira, se vuelve a calcular y se dice.
  · El gate, que lee alguno, lo compara con lo suyo (hold) y no lo escribe nunca.
  · Sin gate con cuentas (ni la marca de que gobernaba): como siempre, sin manifiesto. La primera vez que hay uno (al
    actualizar, o al crear las cuentas) se toma lo que hay y se dice.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import threading
import time
from pathlib import Path

from arx import config
from arx.i18n import tr

GOOD_DIR = ".good"           # la última buena de cada uno, para reponerla
LOCK = "stateseal"           # entre procesos: un anuncio y su rename no se cruzan con los de otro
LOCK_WAIT_S = 30.0
LATER_S = 10.0
REPLY_LIMIT = 1 << 17
SYNC_EVERY_S = 15.0          # sin manifiesto aún (el gate calla o espera al TPM): cada cuánto se vuelve a pedir
OFF_EVERY_S = 300.0          # sin gate que gobierne: cada cuánto se vuelve a mirar
UNTAKEN_ALARM_S = 900.0      # tanto tiempo sin poder escribir lo que decide, se dice
UNREAD_ALARM_S = 900.0       # y tanto tiempo sin poder leerlo del disco
JUDGE_LOCK_S = 5.0           # lo que se espera el cerrojo de los anuncios para juzgar lo que no casa
LOCK_SAY_S = 60.0            # el cerrojo que no se suelta en tanto tiempo ya no es un anuncio a medias: se dice igual
START_WAIT_S = 30.0          # lo que un hilo espera a que otro termine de comparar el disco con el manifiesto
CHANGES_MAX = 10
ENTRY_MAX = 120
READ_MAX = 64 << 20          # lo que se lee de uno de ellos, como mucho (Arx no escribe nada así: más no es suyo)

RESEAL = {"baseline.json": "sudo arx learn --seal", "learn-auto.json": "sudo arx learn --auto",
          "maturation-hwm.json": "sudo arx learn --seal"}   # con qué orden se vuelve a sellar, con cuenta

STAGED = object()            # escribir: se queda en memoria hasta el barrido
DEFAULT = object()           # leer: no hay nada bueno que leer (lo de por defecto)
_AGAIN = object()            # juzgar: el disco o la memoria cambiaron entre tanto: se mira otra vez
# leer: no es que el fichero esté mal, es que ahora no se puede (descriptores, memoria, una señal, el disco)
PASSING = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.EINTR, errno.EAGAIN, errno.EIO})


class NotSealed(PermissionError):
    """Una orden no pudo anunciar lo que iba a escribir: no se escribe."""

    def __init__(self, text: str, why: str = ""):
        super().__init__(errno.EPERM, text)
        self.text = text
        self.why = why

    def __str__(self) -> str:
        return self.text


UNREAD_KEY = "self_state_unread|state"   # un solo aviso, aunque los ficheros dejen de leerse de uno en uno


class Unreadable(OSError):
    """Ni el fichero ni su copia se dejan leer ahora: quien lo pidió no sigue como si no hubiera nada."""


_lock = threading.RLock()
_starting = threading.RLock()   # uno cada vez compara el disco con el manifiesto (_sync); se toma antes que LOCK
_st: dict = {"mode": None, "at": -1e18, "since": None, "cli": None, "grant": None, "spent": set(),
             "removing": False, "compared": False}
_mem: dict = {}       # nombre → {"sha": huella o None (no existe), "v": versión del gate}
_done: dict = {}      # nombre → huella ya en el disco, por confirmar
_unsettled: dict = {}  # nombre → huella del disco: lo anunciado antes que no llegó, y que el gate aún no podía olvidar
_staged: dict = {}    # ruta → (bytes, firma del fichero al dejarlo en memoria, desde cuándo)
_bad: dict = {}       # nombre → (huella juzgada, bytes buenos o None)
_going: dict = {}     # nombre → huella que el volcado está poniendo en el disco ahora mismo (vale junto a la de _mem)
_base: dict = {}      # ruta (lo que se pliega, MERGES) → lo que había en el disco al dejarlo en memoria
_blind: dict = {}     # nombre → desde cuándo no se deja leer
_waited: dict = {}    # nombre → (huella por juzgar, desde cuándo falta el cerrojo)
_said: list = []      # hallazgos para el barrido siguiente
_back: dict = {}      # al volver de una bajada con permiso: {"to", "by", "files"}, lo que se compara en ese arranque
_spare: list = [None]  # un descriptor guardado: con todos gastados, el que se cede para leer lo que decide
_spare_lock = threading.Lock()
_seen: dict = {}      # (una orden) ruta → huella de lo que leyó
_writing = threading.local()
_hold: list = [None]  # en el proceso del gate: Keeper.manifest_holds (nombre → huellas que valen, o None sin manifiesto)


def names() -> frozenset[str]:
    return config.SEALED_NAMES


def hold(fn) -> None:
    """El proceso del gate: de qué huellas valen se lo pregunta a sí mismo (`fn`), sin su socket. None: deja de hacerlo."""
    _hold[0] = fn


def sealed(path) -> str | None:
    """El nombre si `path` es uno de los ficheros que deciden (en el estado de Arx); None si no."""
    p = str(path)
    name = os.path.basename(p)
    if name not in config.SEALED_NAMES:
        return None
    return name if os.path.dirname(p) == str(config.state_dir()) else None


def _sha(raw: bytes | None) -> str | None:
    return None if raw is None else hashlib.sha256(raw).hexdigest()


def _read_once(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(READ_MAX + 1)
        return raw if len(raw) <= READ_MAX else b""
    finally:
        os.close(fd)


def _keep_spare() -> None:
    if _spare[0] is None:
        try:
            _spare[0] = os.open(os.devnull, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            pass


def _read_spare(path: Path) -> bytes:
    with _spare_lock:
        if _spare[0] is not None:
            os.close(_spare[0])
            _spare[0] = None
        try:
            return _read_once(path)
        finally:
            _keep_spare()


def _read(path: Path) -> bytes | None:
    """Los bytes; None si no existe; b"" si está y no es algo que Arx haya escrito (un enlace, sin permiso). Lanza
    Unreadable si lo que pasa es que ahora no se puede leer."""
    err = None
    for wait in (0.0, 0.05):
        if wait:
            time.sleep(wait)
        try:
            return _read_once(path) if err != errno.EMFILE else _read_spare(path)
        except FileNotFoundError:
            return None
        except OSError as e:
            if e.errno not in PASSING:
                return b""
            err = e.errno
    raise Unreadable(err, os.strerror(err), str(path))


def _look(name: str, path: Path) -> bytes | None:
    """_read del fichero de verdad, apuntando desde cuándo no se deja."""
    try:
        raw = _read(path)
    except Unreadable:
        with _lock:
            _blind.setdefault(name, time.monotonic())
        raise
    if name in _blind:
        with _lock:
            _blind.pop(name, None)
    return raw


def _ask(req: dict, timeout: float = 5.0) -> dict | None:
    try:
        from arx.modules import selfprotect
        return selfprotect.ask_gate(req, timeout=timeout, limit=REPLY_LIMIT)
    except Exception as e:  # noqa: BLE001 - sin gate, nada que preguntar
        from arx.modules import vitals
        vitals.swallowed("stateseal._ask", e)
        return None


def _understood(r) -> bool:
    """¿Contestó un gate que sabe de manifiestos? (uno de antes contesta a una orden que no conoce con su estado)"""
    return isinstance(r, dict) and r.get("manifest") is True


def _elsewhere(r) -> bool:
    """¿Contestó un gate que ahora no atiende esto (el relevo de una actualización)?"""
    return isinstance(r, dict) and r.get("manifest") is not True \
        and (r.get("why") in ("op", "relay") or r.get("relay") is True)


def _older(r) -> bool:
    """¿Contestó un gate de antes, que no sabe de manifiestos? Solo si dice que sí: un «no», sea por lo que sea, es un no."""
    return isinstance(r, dict) and r.get("manifest") is not True and bool(r.get("ok")) and not _elsewhere(r)


def _was_ruling() -> bool:
    try:
        from arx import accounts
        return accounts.gate_was_ruling() or accounts.governs_mark()
    except Exception:  # noqa: BLE001
        return False


def _note(e: Exception | str, where: str) -> None:
    from arx.modules import vitals
    if isinstance(e, Exception):
        vitals.swallowed(where, e)
    else:
        vitals.counted(where, e)


# ── el guardián ──────────────────────────────────────────────────────────────
def mode() -> str | None:
    """«on» (con manifiesto), «wait» (gobierna un gate, aún sin manifiesto: lo escrito espera en memoria), «off» (sin
    gate que gobierne: como siempre) o None (aún no se ha preguntado)."""
    return _st["mode"]


def _sync(force: bool = False) -> str | None:
    """El guardián pide el manifiesto (al arrancar, o mientras no lo tiene) y compara el disco con él. Un hilo cada vez:
    los demás esperan su resultado (con lo que el gate dijo antes no se juzga lo que otro ya cambió)."""
    if not config.in_service():
        return None
    if getattr(_writing, "starting", False):
        return "wait"                 # lo que se lee mientras se compara
    if not _starting.acquire(timeout=START_WAIT_S):
        return _st["mode"] or "wait"
    _writing.starting = True
    try:
        return _sync_one(force)
    finally:
        _writing.starting = False
        _starting.release()


def _sync_one(force: bool) -> str:
    now = time.monotonic()
    with _lock:
        cur = _st["mode"]
        if cur == "on" and not force:
            return cur
        every = OFF_EVERY_S if cur == "off" else SYNC_EVERY_S
        if not force and cur is not None and now - _st["at"] < every:
            return cur
        _st["at"] = now
    r = _ask({"op": "manifest"})
    if r is None:
        got = "wait" if _was_ruling() else "off"
    elif not _understood(r):
        got = "off" if _older(r) else "wait"     # el relevo de una actualización, o un no: espera, no «sin gate»
    elif r.get("state") in ("off", "wait"):
        got = r["state"]
    else:
        with _spare_lock:
            _keep_spare()
        got = "on" if _start(r) else "wait"
    if got == "off":
        _go_off()
        return got
    with _lock:
        _st["mode"] = got
        if _st["since"] is None:
            _st["since"] = now
    return got


def _go_off() -> None:
    """Ningún gate firma ya lo que decide: como siempre, y lo que esperaba en memoria, al disco."""
    with _lock:
        _st["mode"] = "off"
        _st["at"] = time.monotonic()
        for d in (_mem, _done, _unsettled, _bad, _going, _blind, _waited):
            d.clear()
    _write_plain_staged()


def _start(r: dict) -> bool:
    """Lo del disco contra el manifiesto: lo que casa, a la memoria; lo que quedó entre un anuncio y su confirmación,
    confirmado; lo que no estaba en el manifiesto (la primera vez, o un fichero nuevo de esta versión), sellado como está
    y dicho; lo demás, cambiado sin cuenta mientras Arx no miraba."""
    files = r.get("files") if isinstance(r.get("files"), dict) else {}
    pending = r.get("pending") if isinstance(r.get("pending"), dict) else {}
    seed: dict = {}
    raws: dict = {}
    settle: dict = {}
    back = r.get("returned")
    if isinstance(back, dict) and not _st["compared"]:      # solo en la primera comparación de este proceso
        _back.update(to=str(back.get("to")), by=str(back.get("by")), files=[])
    try:
        return _compare(files, pending, seed, raws, settle)
    finally:
        if _back.get("files"):
            _said.append(_returned_finding(_back["to"], _back["by"], _back["files"]))
        if _back:
            _back["files"] = None
        _st["compared"] = True


def came_back() -> bool:
    """¿Este guardián arrancó a la vuelta de una versión anterior instalada con permiso?"""
    return bool(_back)


def _compare(files: dict, pending: dict, seed: dict, raws: dict, settle: dict) -> bool:
    for name in sorted(names()):
        path = config.state_dir() / name
        e = files.get(name)
        try:
            raw = _look(name, path)
        except Unreadable:
            # no se juzga: se sigue con la copia buena; sin sellar aún, se sella cuando se deje leer (_adopt)
            if isinstance(e, dict):
                _mem[name] = {"sha": e.get("sha"), "v": int(e.get("v") or 0)}
            elif name in _mem:
                seed[name] = _mem[name]["sha"]
            continue
        d = _sha(raw)
        raws[name] = raw
        if not isinstance(e, dict):
            known = _mem.get(name)
            if known is not None and known["sha"] != d:
                # el gate ya no lo tiene, pero este guardián sí sabía lo bueno: eso es lo que se siembra
                _tampered_at_start(name, path, raw, d)
                seed[name] = known["sha"]
                continue
            seed[name] = d
            continue
        if d == e.get("sha"):
            _mem[name] = {"sha": d, "v": int(e.get("v") or 0)}
            _keep_good(name, raw)
            if pending.get(name):
                settle[name] = d            # lo anunciado no llegó al disco: ya no vale
            continue
        p = next((p for p in pending.get(name) or [] if isinstance(p, dict) and p.get("sha") == d), None)
        if p is not None:
            _mem[name] = {"sha": d, "v": int(p.get("seq") or 0)}
            _done[name] = d
            _keep_good(name, raw)
            continue
        _mem[name] = {"sha": e.get("sha"), "v": int(e.get("v") or 0)}
        with _lock:
            _staged.pop(str(path), None)    # lo que se hizo con lo de antes de comprobarlo, tampoco
        _tampered_at_start(name, path, raw, d, pending.get(name) or ())
    if settle:
        _settle(settle)
    if seed:
        got = _ask({"op": "manifest_seed", "files": seed}, timeout=10.0)
        if not _understood(got) or not got.get("ok"):
            for name in seed:
                _mem.pop(name, None)
            return False
        files = got.get("files") if isinstance(got.get("files"), dict) else {}
        for name in seed:
            e = files.get(name) or {}
            if e.get("sha") == seed[name]:
                _mem[name] = {"sha": seed[name], "v": int(e.get("v") or 0)}
                _keep_good(name, raws.get(name))
            else:   # el gate ya tenía otra (otra vuelta la sembró antes): se juzga como cualquier otra
                _mem[name] = {"sha": e.get("sha"), "v": int(e.get("v") or 0)}
                _tampered_at_start(name, config.state_dir() / name, raws.get(name), seed[name])
        if got.get("new"):
            _said.append(_signed_finding(sorted(seed), bool(got.get("lost"))))
    return True


def _tampered_at_start(name: str, path: Path, raw, d, pending=()) -> None:
    try:
        _tampered(name, path, raw, d, at_start=True, pending=pending)
    except Unreadable as e:
        _note(e, "stateseal.start_unread")      # se juzga al leerlo


def _adopt(name: str, raw: bytes | None, d: str | None) -> bool:
    """Lo que al sellar no se dejaba leer: sellado ahora, como está."""
    got = _ask({"op": "manifest_seed", "files": {name: d}})
    e = (got.get("files") or {}).get(name) if _understood(got) and got.get("ok") else None
    if not isinstance(e, dict):
        return False
    with _lock:
        _mem.setdefault(name, {"sha": e.get("sha"), "v": int(e.get("v") or 0)})
    if e.get("sha") == d:
        _keep_good(name, raw)
    return True


def _settle(names_: dict) -> None:
    """Lo anunciado que nunca llegó al disco deja de valer: lo de un guardián de antes, siempre; lo de una orden, con el
    cerrojo de los anuncios (nadie está a medias) y si el disco sigue igual. Si el gate aún no puede guardarlo, se repite
    en la vuelta siguiente (_settle_again)."""
    try:
        with config.locked(LOCK, timeout=2.0):
            same = {n: d for n, d in names_.items() if _still(n, d)}
            r = _ask({"op": "manifest_commit", "done": {}, "settle": same, "orders": True}, timeout=5.0)
    except config.LockTimeout:
        same = names_
        r = _ask({"op": "manifest_commit", "done": {}, "settle": names_}, timeout=5.0)
    if _refused(r) == "later":
        _unsettled.update(same)


def _settle_again() -> None:
    """Lo que el gate no pudo olvidar al arrancar, con el cerrojo de los anuncios ya cogido. Lo que cambió en el disco
    desde entonces no se le dice: esa huella ya no es la de ahora."""
    same = {n: d for n, d in _unsettled.items() if _still(n, d)}
    if same and _refused(_ask({"op": "manifest_commit", "done": {}, "settle": same, "orders": True},
                              timeout=5.0)) in ("later", "silent"):
        return
    _unsettled.clear()


def _still(name: str, d: str | None) -> bool:
    try:
        return _sha(_read(config.state_dir() / name)) == d
    except Unreadable:
        return False


def _signed_finding(which: list, lost: bool) -> dict:
    if lost:
        return {"sev": "high", "kind": "self_tamper", "item": "manifest",
                "detail": tr("Arx sealed what it learned as it is now ({n} files): the gate's state could not be "
                             "checked, so what was there before is not known", n=len(which)),
                "why": tr("what Arx takes as normal decides what it says nothing about; if someone changed it while the "
                          "gate's state was lost, Arx now takes that as good. Review arx status and the gate's journal"),
                "fp_key": "self_tamper|manifest|lost"}
    return {"sev": "info", "kind": "self_state_signed", "item": "manifest",
            "detail": tr("Arx sealed what it learned and accepted as it is now ({n} files): from now on a change made "
                         "without an Arx account is not used, and it is said", n=len(which)),
            "fp_key": "self_state_signed|manifest"}


def _returned_finding(to: str, by: str, which: list) -> dict:
    return {"sev": "info", "kind": "self_state_signed", "item": "returned",
            "detail": tr("Arx {to}, installed with {by}'s permit, wrote its own version of {n} files of Arx's state: "
                         "this Arx keeps the ones from before ({files})", to=to, by=by, n=len(which),
                         files=", ".join(sorted(which))),
            "fp_key": f"self_state_signed|returned|{to}"}


def read(path) -> bytes | object | None:
    """Para config.read_json de un fichero que decide. En el guardián: los bytes que valen (lo suyo en memoria, lo del
    disco si casa, si no la última buena), DEFAULT si no hay nada bueno, o None (sin manifiesto: lo de siempre). En una
    orden, None (y se apunta de qué huella parte lo que escriba después)."""
    name = sealed(path)
    if name is None:
        return None
    path = Path(path)
    if not config.in_service():
        return None if _hold[0] is None else _held(name, path)
    m = _st["mode"]
    if m is None:
        m = _sync()
    key = str(path)
    for _ in range(3):
        hit = _staged.get(key)
        if hit is None:
            break
        if hit[1] == config._file_sig(path) or name in _going:   # (o el volcado lo está poniendo ahora)
            return DEFAULT if hit[0] is None else hit[0]
        _superseded(name, path, key, hit)   # otro escribió entre medias (una orden con cuenta, o a mano)
    if m != "on":
        return None
    return _from_disk(name, path)


def _holds(name: str, d: str | None) -> bool:
    """¿Es lo bueno, o lo que el volcado está poniendo ahora?"""
    with _lock:
        e = _mem.get(name)
        return (e is not None and e["sha"] == d) or (name in _going and _going[name] == d)


def _from_disk(name: str, path: Path) -> bytes | object | None:
    """Lo del disco si vale; si no, juzgado."""
    for _ in range(4):
        try:
            raw = _look(name, path)
        except Unreadable:
            return _last_good(name)
        d = _sha(raw)
        if _holds(name, d) or (name not in _mem and _st["mode"] == "on" and _adopt(name, raw, d) and _holds(name, d)):
            return DEFAULT if raw is None else raw
        got = _judge(name, path, raw, d)
        if got is not _AGAIN:
            return got
    return _held_still(name, path)


def _held_still(name: str, path: Path) -> bytes | object | None:
    """Cambiaba en cada mirada (otro hilo o proceso de Arx no deja de escribirlo): una más con el cerrojo de los
    anuncios, que quien escribe tiene mientras renombra. Con él no hay nadie a medias y lo que se ve es firme."""
    try:
        with config.locked(LOCK, timeout=JUDGE_LOCK_S):
            try:
                raw = _look(name, path)
            except Unreadable:
                return _last_good(name)
            d = _sha(raw)
            if _holds(name, d):
                return DEFAULT if raw is None else raw
            got = _judge(name, path, raw, d)
            return _last_good(name) if got is _AGAIN else got
    except config.LockTimeout as err:
        _note(err, "stateseal._held_still")
        return _last_good(name)


def _last_good(name: str) -> bytes | object:
    """Sin poder leer el fichero: la copia buena, o que no hay nada si eso era lo bueno. Lanza Unreadable si tampoco se
    puede leer la copia (seguir de cero sería escribir encima de lo que sí está)."""
    while True:
        want = (_mem.get(name) or {"sha": ""})["sha"]
        if want is None or name in config.CACHE_NAMES:
            return DEFAULT
        good = _good(name, want)
        if good is not None:
            return good
        if (_mem.get(name) or {"sha": ""})["sha"] == want:      # si no, otro hilo guardó una nueva entre medias
            raise Unreadable(errno.EIO, os.strerror(errno.EIO), name)


def _entries(raw) -> list:
    try:
        got = json.loads(raw) if raw else []
    except (ValueError, UnicodeDecodeError):
        got = []
    return got if isinstance(got, list) else []


def _merge_list(base: bytes | None, mine: bytes | None, disk: bytes | None) -> bytes | None:
    """Una lista que dos escribieron desde `base`: lo del disco, sin lo que se quitó aquí y con lo que se añadió aquí."""
    def key(x) -> str:
        return json.dumps(x, sort_keys=True)
    was, here, there = _entries(base), _entries(mine), _entries(disk)
    was_k, here_k, there_k = ({key(x) for x in xs} for xs in (was, here, there))
    out = [x for x in there if key(x) not in was_k or key(x) in here_k]
    out += [x for x in here if key(x) not in was_k and key(x) not in there_k]
    return config.serialized(out) if out else None


# lo que se apunta en cada barrido y no se vuelve a calcular: si otro escribió a la vez, se pliega sobre lo suyo
MERGES = {"deferred-alerts.json": _merge_list}


def _superseded(name: str, path: Path, key: str, hit, why: str = "superseded") -> None:
    """Otro escribió lo que esperaba en memoria: manda lo del disco (juzgado), con lo de aquí plegado si es una lista."""
    fn, merged, sig, cur = MERGES.get(name), None, None, None
    if fn is not None:
        try:
            sig = config._file_sig(path)
            cur = _from_disk(name, path) if _st["mode"] == "on" else _read(path)
            cur = None if cur is DEFAULT else cur
            merged = fn(_base.get(key), hit[0], cur)
        except Unreadable as e:
            _note(e, "stateseal.merge_unread")
            return                    # sigue como está: se pliega cuando se deje leer
    with _lock:
        if _staged.get(key) is not hit:
            return
        if fn is None or _entries(merged) == _entries(cur):
            _staged.pop(key, None)
            _base.pop(key, None)
        else:
            _staged[key] = (merged, sig, hit[2])
            _base[key] = cur
    _note(why, "stateseal.staged_superseded")


def _held(name: str, path: Path) -> bytes | object | None:
    """En el gate: lo del disco si es de las huellas que él da por buenas; si no, la copia buena; si no, nada."""
    ok = _hold[0](name)
    if ok is None:
        return None
    try:
        raw = _read(path)
        if _sha(raw) in ok:
            return DEFAULT if raw is None else raw
    except Unreadable as e:
        _note(e, "stateseal.gate_unread")
    try:
        good = _read(_good_path(name))
    except Unreadable:
        good = None
    return good if good and _sha(good) in ok else DEFAULT


def seen(path, raw: bytes | None) -> None:
    """Una orden leyó este fichero: de esa huella parte lo que escriba (el gate solo la acepta si es la buena)."""
    if sealed(path) is not None and not config.in_service():
        _seen[str(path)] = _sha(raw)


def _judge(name: str, path: Path, raw: bytes | None, d: str | None):
    """Lo del disco no es lo de la memoria del guardián: una orden con cuenta (el gate lo sabe) o un cambio a mano.
    _AGAIN si entre tanto cambió algo (otro hilo del guardián): se vuelve a mirar."""
    bad = _bad.get(name)
    if bad is not None and bad[0] == d:
        return DEFAULT if bad[1] is None else bad[1]
    known = _mem.get(name)
    e = known or {"sha": None, "v": 0}
    r = _ask({"op": "manifest", "names": [name]})
    if _older(r) or (_understood(r) and r.get("state") == "off"):
        _go_off()
        return DEFAULT if raw is None else raw
    if not _understood(r) or r.get("state") not in ("sealed", "none", "lost"):
        # el gate no contesta: nada nuevo se da por bueno, pero tampoco se repone (pudo ser una orden que él aceptó)
        good = _good(name, e["sha"])
        return DEFAULT if good is None else good
    if r.get("state") in ("none", "lost"):
        _st["mode"] = None          # el gate ya no tiene manifiesto: se vuelve a sembrar en la vuelta siguiente
        good = _good(name, e["sha"])
        return DEFAULT if good is None else good
    pending = (r.get("pending") or {}).get(name) or ()
    v = _accepted(name, d, r, e["v"])
    if v is None:
        return _tampered(name, path, raw, d, pending=pending)
    with _lock:
        if _mem.get(name) is not known:
            return _AGAIN
        _mem[name] = {"sha": d, "v": v[0]}
        if v[1]:
            _done[name] = d
        _bad.pop(name, None)
    _keep_good(name, raw)
    return DEFAULT if raw is None else raw


def _accepted(name: str, d: str | None, r: dict, v: int) -> tuple | None:
    """(versión, ¿por confirmar?) si el gate da por buena esa huella y es posterior a la `v`; None si no."""
    g = (r.get("files") or {}).get(name) or {}
    gv = int(g.get("v") or 0)
    if d == g.get("sha") and (gv > v or (gv == v and d is not None)):
        return gv, False
    for p in (r.get("pending") or {}).get(name) or []:
        if isinstance(p, dict) and p.get("sha") == d and p.get("by") == "order" and int(p.get("seq") or 0) > v:
            return int(p["seq"]), True
    return None


def _tampered(name: str, path: Path, raw: bytes | None, d: str | None, at_start: bool = False, pending=()):
    """Cambiado sin cuenta: se sigue con la última buena, se repone y se dice (una vez por contenido). La última buena
    es la copia de .good/ si es la del manifiesto o una de las anunciadas (`pending`, la más reciente: lo último que
    escribió el guardián antes de un corte); sin ella, si lo bueno es que no exista, que no exista. Se decide con el
    cerrojo de los anuncios: con él, nadie está a medias, y lo que casa ahora no es de nadie de fuera."""
    late = _waited.get(name)
    wait = JUDGE_LOCK_S if late is None else 0.2
    try:
        with config.locked(LOCK, timeout=wait):
            _waited.pop(name, None)
            now_raw = _look(name, path)
            nd = _sha(now_raw)
            if _holds(name, nd):
                _bad.pop(name, None)
                return DEFAULT if now_raw is None else now_raw
            if nd != d and not at_start:
                return _AGAIN
            raw, d = now_raw, nd
            if at_start:      # lo que el gate dijo es de antes de leer: una orden pudo escribir en medio
                r = _ask({"op": "manifest", "names": [name]})
                if _understood(r) and r.get("state") == "sealed":
                    pending = (r.get("pending") or {}).get(name) or ()
                    v = _accepted(name, d, r, (_mem.get(name) or {"v": 0})["v"])
                    if v is not None:
                        _mem[name] = {"sha": d, "v": v[0]}
                        if v[1]:
                            _done[name] = d
                        _keep_good(name, raw)
                        return DEFAULT if raw is None else raw
            return _put_back(name, path, raw, d, at_start, pending)
    except config.LockTimeout as err:
        _note(err, "stateseal._tampered")
        t = time.monotonic()
        if late is None or late[0] != d:
            late = _waited[name] = (d, t)
        if t - late[1] < LOCK_SAY_S:
            return _last_good(name)       # alguien escribe ahora: se sigue con lo bueno y se juzga después
        _waited.pop(name, None)
        return _put_back(name, path, raw, d, at_start, pending, locked=False)


def _put_back(name: str, path: Path, raw, d, at_start: bool, pending, locked: bool = True):
    if name in config.CACHE_NAMES:
        return _dropped(name, path, raw, d, locked)
    from arx.modules import treeops
    want = (_mem.get(name) or {}).get("sha")
    cand = _read(_good_path(name))
    cs = _sha(cand) if cand else None
    hit = next((p for p in sorted((p for p in pending if isinstance(p, dict)), key=lambda p: -int(p.get("seq") or 0))
                if p.get("sha") is not None and p.get("sha") == cs), None)
    if hit is not None:
        want = cs
        _mem[name] = {"sha": cs, "v": int(hit.get("seq") or 0)}
        _done[name] = cs
    good = cand if cs is not None and cs == want else None
    restored = False
    try:
        if locked and want is None:
            treeops.remove(path)
            restored = True
        elif locked and good is not None:
            _put(path, good)
            restored = True
    except (OSError, ValueError) as err:
        _note(err, "stateseal._tampered")
    if restored:
        _bad.pop(name, None)
    else:
        _bad[name] = (d, good)
    if at_start and restored and _back.get("files") is not None:
        _back["files"].append(name)     # lo escribió la versión anterior, y ya está puesto lo de antes: se dice junto
    else:
        _said.append(_tamper_finding(name, path, good, raw, restored, want is None, at_start))
    return DEFAULT if good is None else good


def _dropped(name: str, path: Path, raw: bytes | None, d: str | None, locked: bool = True):
    """Lo recalculable que no casa: fuera (anunciado en el barrido, como cualquier escritura del guardián) y a volver a
    calcularlo. Si solo falta, no hay nada que decir."""
    from arx.modules import treeops
    try:
        if locked:
            treeops.remove(path)
            with _lock:
                _staged[str(path)] = (None, config._file_sig(path), time.monotonic())
        else:
            _bad[name] = (d, None)
    except (OSError, ValueError) as err:
        _note(err, "stateseal._dropped")
        _bad[name] = (d, None)
    if raw is not None:
        _said.append({
            "sev": "med", "kind": "self_cache_dropped", "item": name, "target": {"path": str(path)},
            "detail": tr("{file} was not what Arx had written: Arx did not use it and works it out again", file=name),
            "why": tr("Arx keeps there what it already worked out, so as not to do it twice; nothing is lost, but someone "
                      "who can change it is root on this server. If it was not you, look at who was on the server then"),
            "fp_key": f"self_cache_dropped|{name}|{(d or 'gone')[:16]}"})
    return DEFAULT


def _tamper_finding(name, path, good, raw, restored: bool, absent: bool, at_start: bool) -> dict:
    from arx.redact import printable
    what = changes(_obj(good), _obj(raw))
    by = []
    try:
        from arx.modules import sensors
        by = sensors.authors_of(str(path))[-3:]
    except Exception as e:  # noqa: BLE001 - sin autoría, el aviso sale igual
        _note(e, "stateseal.authors")
    shown = "; ".join(printable(w) for w in what[:CHANGES_MAX]) or "—"
    if restored:
        detail = tr("{file} was changed without an Arx account ({what}): Arx did not use it and already put back the "
                    "last good one", file=name, what=shown)
    elif absent:
        detail = tr("{file} appeared without an Arx account ({what}): Arx does not use it", file=name, what=shown)
    else:
        detail = tr("{file} was changed without an Arx account ({what}) and there is no good copy to put back: Arx "
                    "does not use it and starts it again from nothing", file=name, what=shown)
    if at_start:
        detail += tr(" (while Arx was not running)")
    if by:
        from arx.modules import integrity
        detail += f" — {integrity.who(by[-1])}"
    redo = RESEAL.get(name)
    return {"sev": "crit", "kind": "self_tamper", "item": name, "what": what[:CHANGES_MAX],
            **({"by": by} if by else {}), "target": {"path": str(path)},
            "detail": detail,
            "why": tr("what Arx learned and accepted decides what it says nothing about: changing it by hand is root "
                      "touching Arx's state, a sign of an intrusion") + " " +
            (tr("If the change was yours, seal it again with your Arx account:  {cmd}", cmd=redo) if redo else
             tr("If the change was yours, make it with the Arx command that does it, with your Arx account")),
            "fp_key": f"self_tamper|state|{name}|{(_sha(raw) or 'gone')[:16]}"}


def _obj(raw: bytes | None):
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"?": tr("not JSON ({n} bytes)", n=len(raw))}


def _short(x) -> str:
    s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, sort_keys=True, default=str)
    return s if len(s) <= ENTRY_MAX else s[:ENTRY_MAX - 1] + "…"


def changes(good, bad, limit: int = CHANGES_MAX) -> list[str]:
    """Lo que cambió de la buena a la del disco: en cada conjunto (una lista dentro de un mapa), las entradas añadidas
    («+conjunto: entrada») y quitadas («-…»); en lo demás, «clave: antes → ahora». Como mucho `limit`."""
    out: list[str] = []

    def walk(a, b, where: str, depth: int) -> None:
        if len(out) >= limit or a == b:
            return
        if isinstance(a, dict) and isinstance(b, dict) and depth < 4:
            for k in sorted(set(a) | set(b), key=str):
                walk(a.get(k), b.get(k), f"{where}.{k}" if where else str(k), depth + 1)
            return
        if isinstance(a, (list, type(None))) and isinstance(b, (list, type(None))) and (a or b):
            sa = {_short(x): x for x in a or []}
            sb = {_short(x): x for x in b or []}
            for k in sorted(set(sb) - set(sa)):
                out.append(f"+{where or '·'}: {k}")
            for k in sorted(set(sa) - set(sb)):
                out.append(f"-{where or '·'}: {k}")
            return
        out.append(f"{where or '·'}: {_short(a)} → {_short(b)}")

    walk(good, bad, "", 0)
    return out[:limit]


def _good_path(name: str) -> Path:
    return config.state_dir() / GOOD_DIR / name


def _good(name: str, want: str | None) -> bytes | None:
    """La copia buena, si es la del manifiesto."""
    if want is None:
        return None
    raw = _read(_good_path(name))
    return raw if raw and _sha(raw) == want else None


def _keep_good(name: str, raw: bytes | None) -> None:
    """La copia de la última buena (sin fsync: si un corte la deja a medias, no casa con el manifiesto y no se usa)."""
    if raw is None:
        return
    path = _good_path(name)
    if name in config.CACHE_NAMES:
        return
    try:
        if _read(path) == raw:
            return
    except Unreadable:
        return
    tmp = None
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        tmp = config._temp_path(path)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        os.replace(tmp, path)
        tmp = None
    except OSError as e:
        _note(e, "stateseal._keep_good")
    finally:
        if tmp is not None:
            config._drop_temp(tmp)


def _put(path: Path, raw: bytes) -> None:
    """Esos bytes, tal cual, en su sitio (entero o nada, y en el disco). No se vuelve a anunciar: ya es lo del manifiesto."""
    key = str(path)
    with config._write_lock(key):
        config._may_replace(path)
        tmp = config._whole_temp(path, raw, 0o600)
        try:
            os.replace(tmp, path)
        except OSError:
            config._drop_temp(tmp)
            raise
        config._fsync_dir(path.parent)
        config._note_written(path)
        config._last_written.pop(key, None)
        config._forget_overlay(key)


def _was(path: Path) -> bytes | None:
    try:
        return _read(path)
    except Unreadable:
        return None


def staging(path, raw: bytes | None) -> object | None:
    """Para config: ¿cómo se escribe esto? STAGED (el guardián: a memoria hasta el barrido), un anuncio de orden (con
    `with`) o None (como siempre)."""
    if getattr(_writing, "on", False):
        return None
    name = sealed(path)
    if name is None:
        return None
    if _hold[0] is not None:      # el gate no escribe lo que decide: es del guardián (sin manifiesto, como siempre)
        if _hold[0](name) is None:
            return None
        _note("gate", "stateseal.gate_write")
        return STAGED
    if config.in_service():
        m = _st["mode"]
        if m is None:
            m = _sync()
        key = str(path)
        if m == "off":
            with _lock:               # lo que aún esperaba en memoria, superado por esto
                _staged.pop(key, None)
                _base.pop(key, None)
            return None
        with _lock:
            if key not in _staged and m == "on" and name in _mem and _mem[name]["sha"] == _sha(raw):
                return STAGED        # ya es lo del disco y lo del manifiesto: nada que escribir
            if key in _staged:
                _staged[key] = (raw, _staged[key][1], _staged[key][2])   # de lo que había al dejar lo primero
            else:
                _staged[key] = (raw, config._file_sig(Path(path)), time.monotonic())
                if name in MERGES:
                    _base[key] = _was(Path(path))
        return STAGED
    return _order(Path(path), name, raw)


def waiting(path) -> bool:
    """¿Hay algo escrito que aún espera en memoria? El fichero del disco es entonces el de antes, y su firma también."""
    return str(path) in _staged


def remove(path) -> bool:
    """Para config.remove_state: True si lo quitar ya lo lleva esto (el guardián: a memoria hasta el barrido; una orden:
    anunciado); False si se quita como siempre."""
    name = sealed(path)
    if name is None:
        return False
    path = Path(path)
    order = staging(path, None)
    if order is None or order is STAGED:
        return order is STAGED
    from arx.modules import treeops
    with order:
        treeops.remove(path)
        if path.parent.is_dir():
            config._fsync_dir(path.parent)
    return True


def _current(name: str, key: str):
    """Lo que espera en memoria, si el fichero sigue como estaba al dejarlo (si no, juzgado antes y plegado o fuera)."""
    path = Path(key)
    for _ in range(3):
        hit = _staged.get(key)
        if hit is None or hit[1] == config._file_sig(path):
            return hit
        _superseded(name, path, key, hit)
    return None


def _write_plain_staged() -> int:
    """Sin gate que gobierne: lo que esperaba en memoria, al disco como siempre. Lo que falla se queda para la vuelta
    siguiente. Devuelve cuántos se escribieron."""
    n = 0
    for key in list(_staged):
        path = Path(key)
        hit = _current(path.name, key)
        if hit is None:
            continue
        _writing.on = True
        try:
            if hit[0] is None:
                config.remove_state(path)
            else:
                config.write_json(path, config._parse(hit[0]), soft=True)   # (si no cabe, espera en la capa de config)
        except (OSError, ValueError) as e:
            _note(e, "stateseal.plain")
            continue
        finally:
            _writing.on = False
        n += 1
        with _lock:
            if _staged.get(key) is hit:
                _staged.pop(key, None)
                _base.pop(key, None)
    return n


def _batch() -> dict:
    """Lo que espera en memoria y se puede anunciar: nombre → (ruta, clave, lo dejado, el dato, su huella)."""
    out: dict = {}
    for key in list(_staged):
        path = Path(key)
        n = path.name
        hit = _current(n, key)
        if hit is None:
            continue
        if n not in _mem:                 # no se dejaba leer al sellar lo demás: primero se sella lo que hay
            try:
                _from_disk(n, path)
            except Unreadable:
                pass
            if n not in _mem:
                continue
        if hit[0] is None:                # quitarlo
            out[n] = (path, key, hit, None, None)
            continue
        try:
            data = config._parse(hit[0])
        except ValueError:
            with _lock:
                _staged.pop(key, None)
                _base.pop(key, None)
            continue
        out[n] = (path, key, hit, data, _sha(config.serialized(data)))
    return out


def _confirmed(r: dict, asked: dict) -> None:
    """Lo que el gate da ya por bueno de lo que estaba por confirmar."""
    with _lock:
        for n, e in (r.get("files") or {}).items():
            if n in asked and isinstance(e, dict):
                if e.get("sha") == asked[n] and n in _mem and _mem[n]["sha"] == asked[n]:
                    _mem[n]["v"] = max(_mem[n]["v"], int(e.get("v") or 0))
                if _done.get(n) == asked[n]:
                    _done.pop(n, None)


def _put_staged(n: str, path: Path, key: str, hit, data, digest: str | None, v: int) -> bool:
    """Uno de los anunciados, al disco. Mientras se escribe, lo que se lee vale si es lo de antes o esto (_going). Si no
    queda escrito y seguro, sigue en memoria para la vuelta siguiente."""
    from arx.modules import treeops
    ok = wrote = False
    with _lock:
        _going[n] = digest
    _writing.on = True
    try:
        with config._write_lock(key):
            if digest is None:
                treeops.remove(path)
                config._last_written.pop(key, None)
                config._fsync_dir(path.parent)   # un corte no lo trae de vuelta ya confirmado
                ok = True
            else:
                ok, wrote = config._write_json_locked(path, data, soft=True)
    except OSError as e:
        _note(e, "stateseal.flush_write")
        wrote = True
    finally:
        _writing.on = False
        there = ok and (wrote or digest is None)
        if not there:     # no cupo, o no se sabe si aguantará un corte: ¿qué hay ahora en el disco?
            try:
                there = _sha(_read(path)) == digest
            except Unreadable:
                pass
            ok = ok and there
        if not ok:
            config._forget_overlay(key)          # sigue en memoria aquí, no en la capa de config (esa no se anuncia)
        with _lock:
            if there:
                _mem[n] = {"sha": digest, "v": v}
                _bad.pop(n, None)
                cur = _staged.get(key)
                if ok:
                    _done[n] = digest
                if ok and cur is not None and cur[0] == hit[0]:
                    _staged.pop(key, None)
                    _base.pop(key, None)
                elif cur is not None:            # dejaron otra cosa mientras tanto, o esto se vuelve a escribir
                    _staged[key] = (cur[0], config._file_sig(path), cur[2])
                    if n in MERGES:
                        _base[key] = hit[0]
            _going.pop(n, None)
    if ok and data is not None:
        _keep_good(n, config.serialized(data))
    if wrote and there and digest is not None:
        config._notify_written(path)
    return ok


def flush(final: bool = False) -> int:
    """El barrido del guardián (y al parar): una petición al gate con las huellas nuevas y lo que quedó por confirmar;
    con su sí, los rename. Devuelve cuántos ficheros quedaron escritos."""
    if not config.in_service() or not (_staged or _done or _unsettled):
        return 0
    m = "on" if _st["mode"] == "on" else _sync()
    if m == "off":
        return _write_plain_staged()
    if m != "on":
        return 0
    done = 0
    try:
        with config.locked(LOCK, timeout=LOCK_WAIT_S if final else 10.0):
            if _unsettled:
                _settle_again()
            batch = _batch()
            if _st["mode"] != "on":        # (al juzgar lo que había en el disco, el gate dijo otra cosa)
                return _write_plain_staged() if _st["mode"] == "off" else 0
            confirm = dict(_done)
            if not batch and not confirm:
                return 0
            req = {"op": "manifest_begin" if batch else "manifest_commit", "done": confirm}
            if batch:
                req["files"] = {n: b[4] for n, b in batch.items()}
                req["base"] = {n: (_mem.get(n) or {}).get("sha") for n in batch}
            r = _ask(req, timeout=10.0)
            if _older(r) or (_understood(r) and r.get("state") == "off"):
                n = len(_staged)
                _go_off()                  # ya no hay cuentas (o el gate es uno de antes): como siempre, y sin perder nada
                return n - len(_staged)
            if not _understood(r):
                return 0
            if r.get("why") in ("none", "wait") and (r.get("state") in ("none", "lost") or r.get("names")):
                _st["mode"] = None       # sin manifiesto en el gate (o sin alguno): se vuelve a sembrar antes de escribir
                return 0
            _confirmed(r, confirm)
            if not batch:
                return 0
            if not r.get("ok"):
                if r.get("why") == "changed":
                    for n in r.get("names") or []:
                        if n in batch:
                            path, key, hit = batch[n][:3]
                            with _lock:
                                _mem.pop(n, None)      # el gate tiene otra: se vuelve a tomar de él y se juzga el disco
                            _superseded(n, path, key, hit, "changed")
                return 0
            seq = r.get("seq") if isinstance(r.get("seq"), dict) else {}
            for n, (path, key, hit, data, digest) in batch.items():
                done += _put_staged(n, path, key, hit, data, digest, int(seq.get(n) or 0))
    except config.LockTimeout as e:
        _note(e, "stateseal.flush_lock")
    if final and _done:
        asked = dict(_done)
        r = _ask({"op": "manifest_commit", "done": asked}, timeout=5.0)
        if _understood(r):
            _confirmed(r, asked)
    return done


def now() -> None:
    """Lo que está en memoria, al disco ya, sin esperar al barrido: para lo que otra cosa que se hace a continuación da por
    escrito (un fichero de Arx recién anotado, una llave que se confirma). Fuera del guardián, nada: ya está escrito."""
    if config.in_service() and _staged:
        flush()


def findings(now: float | None = None) -> list[dict]:
    """En cada barrido: lo que se encontró cambiado, la primera firma, y lo que lleva mucho sin poder escribirse."""
    now = time.monotonic() if now is None else now
    if config.in_service() and _st["mode"] != "on":
        _sync()                       # las cuentas pudieron crearse con el guardián en marcha
    unread = []
    for n, since in sorted(_blind.items()):
        if now - since >= UNREAD_ALARM_S:
            try:
                _look(n, config.state_dir() / n)
            except Unreadable as e:
                unread.append((n, e.strerror or str(e)))
    with _lock:
        out = list(_said)
        _said.clear()
        late = sorted(Path(k).name for k, (_r, _s, since) in _staged.items() if now - since >= UNTAKEN_ALARM_S)
    if late and _st["mode"] != "off":
        out.append({"sev": "high", "kind": "self_writes_untaken", "item": "|".join(late),
                    "detail": tr("Arx's gate has not taken what the guard learned for {m} min ({files}): Arx keeps it in "
                                 "memory and asks again on every round", m=int(UNTAKEN_ALARM_S // 60),
                                 files=", ".join(late)),
                    "why": tr("the gate does not answer or does not recognize the guard; look at arx status and the "
                              "gate's journal"),
                    "fp_key": f"self_writes_untaken|state|{'|'.join(late)}"})
    if unread:
        out.append({"sev": "high", "kind": "self_state_unread", "item": "|".join(n for n, _e in unread),
                    "detail": tr("Arx has not been able to read what it learned for {m} min ({files}: {err}): it goes on "
                                 "with the last good copy", m=int(UNREAD_ALARM_S // 60),
                                 files=", ".join(n for n, _e in unread), err=unread[0][1]),
                    "why": tr("the files are there but the system does not let them be read (the disk, or no memory or "
                              "file descriptors left); check the disk and the kernel log, and restart Arx when it is solved"),
                    "fp_key": UNREAD_KEY})
    return out


# ── una orden de la CLI ──────────────────────────────────────────────────────
class _Order:
    """El anuncio de una orden alrededor de su rename: con el cerrojo de los anuncios, el gate dice sí antes (con el pase
    de su cuenta, o comprobando que no afloja) y se confirma después."""

    def __init__(self, path: Path, name: str, raw: bytes | None):
        self.path, self.name, self.raw = path, name, raw
        self.digest = _sha(raw)
        self._cm = None

    def open(self) -> bool:
        """El anuncio, con el cerrojo ya tomado. False: el gate no lo quiso y no es algo que se cambie a mano (lo que una
        orden apunta de paso): se deja sin escribir. Lanza NotSealed si sí lo es."""
        hand, signed = self.name in BY_HAND and not _st["removing"], False
        while True:
            try:
                self._cm = config.locked(LOCK, timeout=LOCK_WAIT_S)
                self._cm.__enter__()
            except config.LockTimeout:
                if hand:
                    raise
                return False
            try:
                why = self._begin()
                if why is None:
                    return True
                if why == "changed" and hand and self._by_arx():
                    why = "raced"
            except BaseException:
                self._cm.__exit__(None, None, None)
                raise
            self._cm.__exit__(None, None, None)      # (la cuenta se pide sin el cerrojo: el guardián sigue escribiendo)
            if not hand:
                return False
            if why == "grant" and not signed and _interactive() and _sign(f"change {self.name}"):
                signed = True
                continue
            raise _said_now(self._text(why), why)

    def __enter__(self):
        return self

    def __exit__(self, kind, err, tb):
        try:
            if kind is None:
                r = _ask({"op": "manifest_commit", "done": {self.name: self.digest}}, timeout=5.0)
                if not _understood(r):
                    _note("commit", "stateseal.order_commit")   # el guardián lo confirma al verlo en el disco
                _seen[str(self.path)] = self.digest
        finally:
            self._cm.__exit__(kind, err, tb)
        return False

    def _req(self, grant) -> dict:
        disk = _sha(_read(self.path))
        req = {"op": "manifest_begin", "files": {self.name: self.digest},
               "base": {self.name: _seen.get(str(self.path), disk)}}
        if grant:
            req["grant"] = grant
        else:
            if _st["removing"]:
                req["removal"] = True      # lo comprueba el gate: con su permiso de retirada en vigor
            try:
                new = None if self.raw is None else json.loads(self.raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return req
            if hardens(self.name, new):   # (lo que afloja pide cuenta: el gate no necesita verlo para decir que no)
                req["content"] = {self.name: new}
        return req

    def _begin(self) -> str | None:
        """None: adelante. Si no, por qué no. Un pase que el gate ya no reconoce (caducó) no se vuelve a presentar. Lo del
        disco tiene que ser lo que esta orden leyó: lo que el guardián escribió después aún puede estar sin confirmar, y
        el gate daría por buena también la huella de antes."""
        disk = _sha(_read(self.path))
        if _seen.get(str(self.path), disk) != disk:
            return "changed"
        while True:
            grant = _grant()
            r = _ask(self._req(grant), timeout=10.0)
            until = time.monotonic() + LATER_S
            while _refused(r) == "later" and time.monotonic() < until:   # el gate aún comprueba qué programa pregunta
                time.sleep(0.2)
                r = _ask(self._req(grant), timeout=10.0)
            why = _refused(r)
            if why != "grant" or not grant:
                return why
            _st["spent"].add(grant)

    def _by_arx(self) -> bool:
        """¿Lo que hay ahora en el disco lo escribió Arx (el guardián u otra orden)?"""
        try:
            disk = _sha(_read(self.path))
        except Unreadable:
            return False
        r = _ask({"op": "manifest", "names": [self.name]})
        if not _understood(r):
            return False
        return disk in {(r.get("files") or {}).get(self.name, {}).get("sha", "?"),
                        *(p.get("sha") for p in (r.get("pending") or {}).get(self.name) or [])}

    def _text(self, why: str) -> str:
        from arx import accounts
        if why == "silent":
            return accounts.gate_silent_text()
        if why == "raced":
            return tr("Arx itself wrote {file} while this order was working: nothing was written; run it again",
                      file=self.name)
        if why == "changed":
            return tr("{file} is not what Arx's gate holds (it was changed outside Arx): nothing was written; "
                      "Arx's guard puts back the last good one", file=self.name)
        if why in ("wait", "later"):
            return tr("Arx's gate is still checking its sealed state: nothing was written to {file}; try "
                      "again in a moment", file=self.name)
        if why == "unsaved":
            return tr("Arx's gate could not save its own state (is the disk full?): nothing was written to {file}; free "
                      "some space and try again", file=self.name)
        if why != "grant":
            return tr("Arx's gate did not take the change ({why}): nothing was written to {file}; try again in a moment",
                      why=why, file=self.name)
        return tr("changing {file} changes what Arx learned or accepted: it needs an Arx account (nothing "
                  "was written)", file=self.name)


def _refused(r) -> str | None:
    """Por qué el gate no quiso un anuncio; None si lo tomó, si es uno de antes o si ya no hay cuentas (como siempre)."""
    if r is None or _elsewhere(r):
        return "silent"
    if r.get("ok") or (_understood(r) and r.get("state") == "off"):
        return None
    return str(r.get("why") or "grant")


def _sign(action: str) -> bool:
    """La cuenta, en la terminal: su pase vale para lo que esta orden escriba después."""
    from arx import accounts
    creds = accounts.authorize_creds("decide", action)
    _st["grant"] = ((creds.gate if creds else None) or {}).get("grant")
    return bool(_st["grant"])


def ensure(name: str) -> None:
    """Antes de que una orden haga algo que después tiene que apuntar en `name` (poner un cebo): ¿podrá apuntarlo? Pide la
    cuenta si hace falta; sin ella lanza NotSealed y no se hace nada."""
    if config.in_service() or _hold[0] is not None:
        return
    m = _cli_mode()
    while m == "on" and (g := _grant()):
        r = _ask({"op": "manifest", "names": [], "grant": g})
        if not _understood(r) or r.get("granted") is not False:
            return
        _st["spent"].add(g)             # caducó mientras la orden trabajaba
    if m == "off":
        return
    o = _Order(config.state_dir() / name, name, None)
    if m == "wait":
        raise _said_now(o._text("silent"), "silent")
    if not (_interactive() and _sign(f"change {name}")):
        raise _said_now(o._text("grant"), "grant")


def again(fn, tries: int = 3):
    """Lo que devuelve `fn`, que lee, cambia y guarda: si Arx escribió ese fichero entre medias (el guardián, en su
    barrido), se repite desde la lectura, sin decir nada mientras queden vueltas."""
    for i in range(tries):
        _writing.again = i < tries - 1
        try:
            return fn()
        except NotSealed as e:
            if e.why != "raced" or i == tries - 1:
                raise
        finally:
            _writing.again = False


def _said_now(text: str, why: str) -> NotSealed:
    """Dicho ya en la terminal (quien escribe puede tragarse el OSError: lo que no se escribió no queda callado)."""
    import sys
    e = NotSealed(text, why)
    if why == "raced" and getattr(_writing, "again", False):
        return e
    try:
        print("⛔ " + text, file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass
    e.said = True
    return e


def _interactive() -> bool:
    import sys
    try:
        return bool(sys.stdin) and sys.stdin.isatty()
    except (OSError, ValueError, AttributeError):
        return False


def _grant():
    from arx import accounts
    pre = getattr(accounts, "_PRE", None) or []
    for g in (accounts._GATE.get("grant"), _st["grant"], pre[-1][1] if pre else None):
        if g and g not in _st["spent"]:
            return g
    return None


def _cli_mode() -> str:
    """En una orden: «on» (gobierna un gate con manifiesto), «off» o «wait» (gobernaba y no contesta, o contesta que no).
    Solo se recuerda «on»: esta misma orden puede crear las cuentas (arx setup)."""
    if _st["cli"] == "on":
        return "on"
    r = _ask({"op": "manifest", "names": []})
    if r is None:
        return "wait" if _was_ruling() else "off"
    if not _understood(r):
        return "off" if _older(r) else "wait"
    if r.get("state") in ("off", "none"):
        return "off"
    _st["cli"] = "on"
    return "on"


def governs() -> bool:
    """¿Lo que decide lo firma un gate (o lo firmaba y ahora calla)? Para lo que no debe escribirlo sin cuenta."""
    if config.in_service():
        return _st["mode"] in ("on", "wait")
    return _cli_mode() != "off"


# Lo que una persona cambia con una orden de Arx: sin su cuenta, se le pide o se le dice. Todo lo demás lo aprende o lo
# recuerda el guardián: una orden sin cuenta que lo tocaría de paso lo deja como está, sin decir nada.
BY_HAND = frozenset({
    "baseline.json", "decisions.json", "human_cleared.json", "learn-auto.json", "notify_mute.json", "own-artifacts.json",
    "ransom-canaries.json", "smb-monitors.json", "sshd_accepted.json", "unit-powers-accepted.json", "witness_pause.json",
    "work-windows.json",
})


# Lo que la desinstalación del servicio olvida, con el permiso de retirada que dio la cuenta: sus unidades, sus cebos y el
# aprendizaje automático.
REMOVAL = frozenset({"own-artifacts.json", "ransom-canaries.json", "learn-auto.json"})


@contextlib.contextmanager
def removing():
    """Alrededor de la desinstalación del servicio, que su cuenta ya autorizó antes: lo que olvida se anuncia con el permiso
    de retirada del gate. Si el gate no lo toma (o ya no está), se queda sin apuntar: no deja la retirada a medias."""
    before, _st["removing"] = _st["removing"], True
    try:
        yield
    finally:
        _st["removing"] = before


def leaving() -> bool:
    """¿Se está desinstalando, con un gate que gobierna? Solo se olvida lo de REMOVAL: el resto se queda como está."""
    return bool(_st["removing"]) and governs()


def _order(path: Path, name: str, raw: bytes | None):
    """Una orden: el anuncio, si gobierna un gate con manifiesto (None: como siempre; STAGED: se queda sin escribir)."""
    m = _cli_mode()
    if m == "off":
        return None
    leaving = _st["removing"] and name in REMOVAL
    if not _grant() and not leaving and (name not in BY_HAND or _sha(raw) == _sha(_read(path))):
        return STAGED
    order = _Order(path, name, raw)
    if m == "wait":
        if name not in BY_HAND or _st["removing"]:
            return STAGED
        raise _said_now(order._text("silent"), "silent")
    return order if order.open() else STAGED


# ── en el gate: lo que no afloja ─────────────────────────────────────────────
def _no_silence(new) -> bool:
    """Que no quede silencio: el fichero quitado (o vacío). Cualquier plazo, por corto que parezca, lo juzga el reloj
    de quien lo lee: no se toma como «solo endurece»."""
    return new is None or new == {}


def _retired(new) -> bool:
    """El aprendizaje automático, quitado (al sellar se retira él solo): aprender menos no afloja."""
    return new is None


HARDENS = {"notify_mute.json": _no_silence, "witness_pause.json": _no_silence, "learn-auto.json": _retired}


SILENCES = ("notify_mute.json", "witness_pause.json")


def hardens(name: str, new) -> bool:
    """¿Lo que una orden sin pase quiere dejar en ese fichero solo endurece? (lo comprueba el gate)"""
    fn = HARDENS.get(name)
    try:
        return bool(fn and fn(new))
    except Exception:  # noqa: BLE001 - lo que no se puede juzgar, afloja
        return False


def _reset_for_tests() -> None:
    with _lock:
        _st.update(mode=None, at=-1e18, since=None, cli=None, grant=None, spent=set(), removing=False,
                   compared=False)
        _hold[0] = None
        for d in (_mem, _done, _unsettled, _staged, _bad, _seen, _going, _base, _blind, _waited):
            d.clear()
        _said.clear()
        _back.clear()
    with _spare_lock:
        if _spare[0] is not None:
            os.close(_spare[0])
            _spare[0] = None
