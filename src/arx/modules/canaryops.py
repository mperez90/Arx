"""Arx · canaryops — 0.1.2 · canarios (verificación final de la pista, X1): Arx no se reconoce por su nombre.

Arx se reconoce por su proceso, no por su nombre ni por su intérprete:

  · Lo propio es solo el pid del guardián. Lo que la CLI hace con los cebos y su llave (plantar, listar, comprobar, el
    eco, rotar) lo hace el guardián: la CLI deja la petición en canary-ops.json con una llave X25519 efímera y espera el
    resultado, sellado para ella (en disco no queda nada en claro).
  · El guardián atiende cada petición en su propio hilo y late en su ventana (Y1/Y2). Mientras late, la CLI espera, por
    ocupado que esté: nunca actúa a su lado. Solo si no corre (sin ventana abierta, su proceso muerto o sin latir), la
    CLI lo hace ella y apunta su pid y una ventana corta. El guardián, al volver, descarta solo los eventos de ese pid
    dentro de esa ventana, y solo los de ANTES de su arranque (los que lee con retraso): con él en marcha, una ventana
    escrita a mano no esconde nada.
  · El guardián apunta su pid, su arranque y su latido: lo que hizo el anterior hasta que acabó también es de Arx (no
    hasta el arranque siguiente: muerto, su pid pudo quedar en manos de otro). Cuándo acabó lo deja dicho él al irse;
    si murió de golpe, lo sabe systemd; y si tampoco, su último latido.
  · Fuera de su ventana, un proceso de la CLI nunca abre la llave (`may_open`): `arx status` o `arx doctor` cuentan
    los cebos de eco sin saber dónde están.

Root vivo puede pedir lo mismo al guardián que la CLI: es la CLI de Arx, y root la puede ejecutar (diseño §14). Lo que ya
no puede es leer la llave o abrir un cebo sin que se vea.
"""
from __future__ import annotations

import atexit
import base64
import json
import os
import threading
import time
from contextlib import contextmanager

from arx import config, sealbox
from arx.i18n import tr
from arx.modules import sweepwatch, vitals

OPS_NAME = "canary-ops.json"
LOCK = "canary_ops"
OPS = ("plant", "list", "check", "count", "echo", "rotate", "own-zone", "baits")
POLL_S = 0.5           # donde no hay aviso de cambios, el guardián mira las peticiones cada medio segundo
IDLE_S = 5.0           # donde lo hay, al llegar una (cada una, en su propio hilo: Y1) y, por si acaso, cada esto
BEAT_S = 20.0          # y apunta que sigue vivo (Y2): su ventana se cierra con su último latido, no con el arranque
BEAT_STALE_S = 3 * BEAT_S   # sin latir esto, no corre: la CLI lo hace ella
LEAVE_S = 2.0          # al irse, lo que aún tarda el proceso en acabar después de apuntarlo
UNIT = "arx.service"
RESULT_S = 900.0       # plantar en muchos hogares con el eco puede tardar
WINDOW_MAX_S = 600.0   # la ventana de una CLI que se hizo cargo ella (si muere a medias, se cierra sola)
KEEP_S = 8 * 86400     # el guardián puede leer eventos atrasados de días (un apagón largo)
MAX_WINDOWS = 64
_role: dict = {"since": None, "pid": None}
_cli = {"on": False}
_local = threading.local()
_memo: dict = {"stamp": None, "windows": []}


def _path():
    return config.state_dir() / OPS_NAME


def _read() -> dict:
    beaten = config.beaten(_path())   # antes de leer: nunca de un fichero más nuevo que lo leído
    d = config.read_json(_path(), {})
    d = d if isinstance(d, dict) else {}
    if beaten is not None:   # el guardián siguió latiendo después de escribirlo (_beat_window)
        for w in d.get("windows") if isinstance(d.get("windows"), list) else ():
            if isinstance(w, dict) and w.get("guard") and w.get("to") is None:
                w["beat"] = beaten   # siempre posterior a lo escrito, también si el reloj volvió atrás
    return d


def _write(d: dict) -> None:
    config.write_json(_path(), d)   # estricta: sin apuntar la ventana, lo de la CLI avisa (a salvo)


def _stamp():
    try:
        st = os.stat(_path())
    except OSError:
        return None
    return (str(_path()), st.st_ino, st.st_size, st.st_mtime_ns)


def is_guardian() -> bool:
    return _role["since"] is not None and _role["pid"] == os.getpid()


def mark_cli() -> None:
    """La CLI (todo menos `arx guard`): fuera de su ventana no abre la llave de los cebos."""
    _cli["on"] = True


def may_open() -> bool:
    return not _cli["on"] or is_guardian() or bool(getattr(_local, "window", False))


def _windows() -> list[dict]:
    stamp = _stamp()
    if stamp != _memo["stamp"]:
        ws = _read().get("windows")
        _memo["windows"] = [w for w in ws if isinstance(w, dict) and type(w.get("pid")) is int
                            and isinstance(w.get("from"), (int, float))] if isinstance(ws, list) else []
        _memo["stamp"] = stamp
    return _memo["windows"]


def own(pid, ts) -> bool:
    """¿Es de Arx un evento de auditd (pid y hora del evento)? El pid de este proceso (el guardián), o uno apuntado en
    una ventana que cubre esa hora; en el guardián, solo para lo de antes de su arranque (lo leído con retraso)."""
    try:
        pid, ts = int(pid), float(ts)
    except (TypeError, ValueError):
        return False
    if pid == os.getpid():
        return True
    since = _role["since"] if is_guardian() else None
    if since is not None and ts >= since:
        return False
    return any(w["pid"] == pid and float(w["from"]) <= ts <= _end(w) for w in _windows())


def guard_was(pid, ts, slack: float = BEAT_S + 10.0) -> bool:
    """¿Era `pid`, a esa hora, un guardián de antes de este proceso? Su ventana acaba en su último latido, y el siguiente ya
    no llegó: vale hasta `slack` después."""
    try:
        pid, ts = int(pid), float(ts)
    except (TypeError, ValueError):
        return False
    return pid != os.getpid() and any(w.get("guard") and w["pid"] == pid and float(w["from"]) <= ts <= _end(w) + slack
                                      for w in _windows())


def _end(w: dict) -> float:
    """Hasta cuándo cubre una ventana. La de un guardián que no se cerró, hasta su último latido (Y2): pasado eso su pid
    pudo morir y quedar en manos de otro."""
    if w.get("to") is not None:
        return float(w["to"])
    if w.get("guard"):
        return float(w.get("beat") or w["from"])
    return time.time()


def _prune(ws, now: float) -> list[dict]:
    keep = [w for w in ws or [] if isinstance(w, dict) and type(w.get("pid")) is int
            and isinstance(w.get("from"), (int, float)) and now - float(w.get("to") or now) < KEEP_S]
    return keep[-MAX_WINDOWS:]


def _beat_window(pid: int, at: float) -> None:
    """Y2: el latido del guardián `pid`, en su ventana: la fecha del fichero si lo último que hay en él lo escribió este
    guardián (_read la pone en la ventana), y si no, escrito."""
    with config.locked(LOCK):
        if pid == os.getpid() and config.beat(_path(), at):
            return
        st = _read()
        for w in st.get("windows") or []:
            if isinstance(w, dict) and w.get("guard") and w.get("pid") == pid and w.get("to") is None:
                w["beat"] = at
        _write(st)


def _ended(beat: float, now: float) -> float:
    """Cuándo acabó el guardián cuyo último latido fue `beat` y que no lo dejó dicho: cuando su unidad dejó de estar en
    marcha, si fue antes del latido siguiente que no llegó. Si no se sabe, su último latido."""
    from arx import sdbus
    from arx.modules import hangguard
    try:
        got = sdbus.show(UNIT, ("ActiveExitTimestamp",)) if hangguard.in_service() else None
        at = int((got or {}).get("ActiveExitTimestamp") or 0) / 1e6
    except (OSError, ValueError):
        return beat
    return at if beat <= at <= min(now, beat + BEAT_STALE_S) else beat


def leave() -> None:
    """El guardián se va: su ventana acaba con él."""
    if not is_guardian():
        return
    with config.locked(LOCK):
        st = _read()
        mine = [w for w in st.get("windows") or [] if isinstance(w, dict) and w.get("guard") and w.get("to") is None
                and w.get("pid") == os.getpid()]
        for w in mine:
            w["to"] = time.time() + LEAVE_S
        if mine:
            _write(st)


def _leave_quietly() -> None:
    try:
        leave()
    except Exception as _err:  # noqa: BLE001 - sin poder apuntarlo, vale lo que diga systemd
        vitals.swallowed("canaryops.leave", _err)


def _add_window(pid: int, start: float, end: float | None, guard: bool = False) -> None:
    with config.locked(LOCK):
        st = _read()
        st["windows"] = _prune(st.get("windows"), time.time()) + [
            {"pid": int(pid), "from": start, "to": end, **({"guard": True} if guard else {})}]
        _write(st)


@contextmanager
def window():
    """La CLI hace ella la operación (sin guardián): su pid y una ventana corta, cerrada al acabar."""
    start, pid = time.time(), os.getpid()
    _add_window(pid, start, start + WINDOW_MAX_S)
    _local.window = True
    try:
        yield
    finally:
        _local.window = False
        with config.locked(LOCK):
            st = _read()
            for w in st.get("windows") or []:
                if isinstance(w, dict) and w.get("pid") == pid and w.get("from") == start:
                    w["to"] = time.time()
            _write(st)


def _guardian_alive() -> bool:
    """¿Corre un guardián? Apuntado, con su proceso vivo y latiendo (Y1/Y2). Si no, la CLI lo hace ella en su ventana;
    si sí, espera: nunca actúa a su lado (su lectura de la llave sería la de un lector nuevo)."""
    for w in reversed(_read().get("windows") or []):
        if isinstance(w, dict) and w.get("guard") and w.get("to") is None and type(w.get("pid")) is int:
            if time.time() - float(w.get("beat") or w.get("from") or 0) > BEAT_STALE_S:
                return False
            try:
                os.kill(w["pid"], 0)
                return True
            except PermissionError:
                return True
            except OSError:
                return False
    return False


def request(op: str, args: dict, result_s: float | None = None) -> tuple | None:
    """La CLI pide al guardián una operación. (código, líneas), o None si nadie la recogió porque el guardián dejó de
    correr (Y1: mientras late, se espera, aunque esté ocupado: cada petición va en su hilo)."""
    secret, public = sealbox.x25519_keypair()
    rid = os.urandom(8).hex()
    now = time.time()
    with config.locked(LOCK):
        st = _read()
        reqs = [r for r in st.get("requests") or [] if isinstance(r, dict) and now - float(r.get("at") or 0) < RESULT_S]
        st["requests"] = reqs[-31:] + [{"id": rid, "op": op, "args": args, "pk": public.hex(), "at": now}]
        _write(st)
    give_up = time.monotonic() + (RESULT_S if result_s is None else result_s)
    next_look = time.monotonic() + 1.0
    while True:
        time.sleep(0.05)
        st = _read()
        res = (st.get("results") or {}).get(rid) if isinstance(st.get("results"), dict) else None
        if isinstance(res, dict):
            with config.locked(LOCK):
                st = _read()
                (st.get("results") or {}).pop(rid, None)
                _write(st)
            try:
                out = json.loads(sealbox.open_from(secret, base64.b64decode(res.get("sealed") or ""),
                                                   _aad(rid)))
                return int(out["rc"]), [str(x) for x in out["lines"]]
            except (ValueError, TypeError, KeyError):
                return 1, [tr("arx: the guard's answer could not be opened")]
        req = next((r for r in st.get("requests") or [] if isinstance(r, dict) and r.get("id") == rid), None)
        gone = False
        if (req is None or not req.get("claimed")) and time.monotonic() > next_look:
            next_look = time.monotonic() + 1.0
            gone = not _guardian_alive()
        if gone:
            with config.locked(LOCK):
                st = _read()
                if isinstance(st.get("results"), dict) and rid in st["results"]:
                    continue   # acaba de llegar: se recoge arriba
                req = next((r for r in st.get("requests") or [] if isinstance(r, dict) and r.get("id") == rid), None)
                if req is None:
                    return 1, [tr("arx: the request to the guard was lost")]
                if not req.get("claimed"):
                    st["requests"] = [r for r in st["requests"] if not (isinstance(r, dict) and r.get("id") == rid)]
                    _write(st)
                    return None
        if time.monotonic() > give_up:
            with config.locked(LOCK):   # no queda una petición que el guardián haría cuando ya nadie espera
                st = _read()
                st["requests"] = [r for r in st.get("requests") or []
                                  if not (isinstance(r, dict) and r.get("id") == rid and not r.get("claimed"))]
                _write(st)
            return 1, [tr("arx: the guard took the request but did not answer in time")]


def run(op: str, args: dict, local) -> tuple:
    """Desde la CLI: al guardián si corre; si no, aquí, en una ventana propia. Fuera de la CLI (pruebas, el guardián),
    aquí mismo."""
    if _cli["on"] and not is_guardian():
        if _guardian_alive():
            r = request(op, args)
            if r is not None:
                return r
        with window():   # el guardián no corre (o dejó de correr mientras esperaba)
            return local()
    return local()


def _aad(rid: str) -> bytes:
    return ("arx-canary-op-v1|" + rid).encode()


# ── el guardián ──────────────────────────────────────────────────────────────
def serve(execute, _stop_for_tests: bool = False):
    """El guardián: apunta su pid y su arranque (y cierra la ventana del anterior) y atiende las peticiones de la CLI
    en su propio hilo. `execute(op, args) -> (código, líneas)`."""
    now = time.time()
    _role.update(since=now, pid=os.getpid())
    with config.locked(LOCK):
        st = _read()
        ws = _prune(st.get("windows"), now)
        for w in ws:
            if w.get("guard") and w.get("to") is None:
                w["to"] = _ended(float(w.get("beat") or w["from"]), now)   # Y2: hasta que acabó, no hasta ahora
        st["windows"] = (ws + [{"pid": os.getpid(), "from": now, "to": None, "guard": True, "beat": now}])[-MAX_WINDOWS:]
        _write(st)
    stop, busy = threading.Event(), threading.Lock()

    def end():
        with busy:             # the round under way finishes first: nothing is written after this returns
            stop.set()

    def loop():
        seen, beat = None, time.monotonic()
        bell = sweepwatch.Bell(lambda: [str(_path())])
        while not stop.wait(0 if bell.wait(IDLE_S) else POLL_S):
            try:
                with busy:
                    if stop.is_set():
                        break
                    bell.arm()     # antes de mirar: la petición que llegue desde ahora despierta al hilo
                    if time.monotonic() - beat >= BEAT_S:
                        beat = time.monotonic()
                        _beat_window(os.getpid(), time.time())
                    stamp = _stamp()
                    if stamp == seen:
                        continue
                    for req in _claim_all():   # cada una en su hilo: un `plant` largo no hace esperar a un `count`
                        threading.Thread(target=_serve_one, args=(execute, req), name="arx-canary-op",
                                         daemon=True).start()
                    seen = _stamp()
            except Exception:  # noqa: BLE001 - un disco lleno o un fichero roto no tumban al guardián
                pass
    threading.Thread(target=loop, name="arx-canary-ops", daemon=True).start()
    if _stop_for_tests:
        return end
    atexit.register(_leave_quietly)
    return None


def _claim_all() -> list[dict]:
    with config.locked(LOCK):
        st = _read()
        reqs = [r for r in st.get("requests") or [] if isinstance(r, dict) and not r.get("claimed")]
        if not reqs:
            return []
        for r in reqs:
            r["claimed"] = time.time()
        _write(st)
    return [dict(r) for r in reqs]


def _serve_one(execute, req: dict) -> bool:
    try:
        pk = bytes.fromhex(str(req.get("pk")))
        ok = req.get("op") in OPS and len(pk) == 32 and isinstance(req.get("args") or {}, dict)
    except ValueError:
        ok, pk = False, b""
    if ok:
        try:
            rc, lines = execute(req["op"], req.get("args") or {})
        except Exception as e:  # noqa: BLE001 - una petición rota no tumba al guardián
            rc, lines = 1, [f"arx: {type(e).__name__}"]
        blob = sealbox.seal_to(pk, json.dumps({"rc": rc, "lines": lines}).encode(), _aad(str(req["id"])))
    with config.locked(LOCK):
        st = _read()
        st["requests"] = [r for r in st.get("requests") or [] if not (isinstance(r, dict) and r.get("id") == req["id"])]
        res = {k: v for k, v in (st.get("results") or {}).items()
               if isinstance(v, dict) and time.time() - float(v.get("at") or 0) < RESULT_S} \
            if isinstance(st.get("results"), dict) else {}
        if ok:
            res[str(req["id"])] = {"sealed": base64.b64encode(blob).decode(), "at": time.time()}
        st["results"] = res
        _write(st)
    return True


def _reset_for_tests() -> None:
    _role.update(since=None, pid=None)
    _cli["on"] = False
    _local.window = False
    _memo.update(stamp=None, windows=[])
