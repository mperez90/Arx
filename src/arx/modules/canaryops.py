"""Arx · canaryops — 0.1.2 · canarios (verificación final de la pista, X1): Arx no se reconoce por su nombre.

Un proceso root puede llamarse «arx» (prctl, un enlace) y correr bajo python: reconocer así a Arx dejaba invisible a quien
leyera la llave de los cebos o los cebos mismos. Ahora:

  · Lo propio es solo el pid del guardián. Lo que la CLI hace con los cebos y su llave (plantar, listar, comprobar, el
    eco, rotar) lo hace el guardián: la CLI deja la petición en canary-ops.json con una llave X25519 efímera y espera el
    resultado, sellado para ella (en disco no queda nada en claro).
  · Si el guardián no corre (nadie la recoge en CLAIM_S), la CLI lo hace ella y apunta su pid y una ventana corta. El
    guardián, al volver, descarta solo los eventos de ese pid dentro de esa ventana, y solo los de ANTES de su arranque
    (los que lee con retraso): con él en marcha, una ventana escrita a mano no esconde nada.
  · El guardián apunta su pid y su arranque: lo que hizo el anterior (antes de un reinicio) también es de Arx.
  · Fuera de su ventana, un proceso de la CLI nunca abre la llave (`may_open`): `arx status` o `arx doctor` cuentan
    los cebos de eco sin saber dónde están.

Root vivo puede pedir lo mismo al guardián que la CLI: es la CLI de Arx, y root la puede ejecutar (diseño §14). Lo que ya
no puede es leer la llave o abrir un cebo sin que se vea.
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from contextlib import contextmanager

from arx import config, sealbox
from arx.i18n import tr

OPS_NAME = "canary-ops.json"
LOCK = "canary_ops"
OPS = ("plant", "list", "check", "count", "echo", "rotate")
CLAIM_S = 3.0          # el guardián mira cada POLL_S: una petición sin recoger en 3 s es que no corre
POLL_S = 0.5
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
    d = config.read_json(_path(), {})
    return d if isinstance(d, dict) else {}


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
    now = time.time()
    return any(w["pid"] == pid and float(w["from"]) <= ts <= float(w.get("to") or now) for w in _windows())


def _prune(ws, now: float) -> list[dict]:
    keep = [w for w in ws or [] if isinstance(w, dict) and type(w.get("pid")) is int
            and now - float(w.get("to") or now) < KEEP_S]
    return keep[-MAX_WINDOWS:]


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
    """¿Hay un guardián apuntado y vivo? Si no, ni se espera: la CLI lo hace ella en su ventana."""
    for w in reversed(_read().get("windows") or []):
        if isinstance(w, dict) and w.get("guard") and w.get("to") is None and type(w.get("pid")) is int:
            try:
                os.kill(w["pid"], 0)
                return True
            except PermissionError:
                return True
            except OSError:
                return False
    return False


def request(op: str, args: dict, claim_s: float | None = None, result_s: float = RESULT_S) -> tuple | None:
    """La CLI pide al guardián una operación. (código, líneas), o None si nadie la recogió (no corre)."""
    secret, public = sealbox.x25519_keypair()
    rid = os.urandom(8).hex()
    now = time.time()
    with config.locked(LOCK):
        st = _read()
        reqs = [r for r in st.get("requests") or [] if isinstance(r, dict) and now - float(r.get("at") or 0) < RESULT_S]
        st["requests"] = reqs[-31:] + [{"id": rid, "op": op, "args": args, "pk": public.hex(), "at": now}]
        _write(st)
    claim_by = time.monotonic() + (CLAIM_S if claim_s is None else claim_s)
    give_up = claim_by + result_s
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
        if (req is None or not req.get("claimed")) and time.monotonic() > claim_by:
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
            return 1, [tr("arx: the guard took the request but did not answer in time")]


def run(op: str, args: dict, local) -> tuple:
    """Desde la CLI: al guardián si corre; si no, aquí, en una ventana propia. Fuera de la CLI (pruebas, el guardián),
    aquí mismo."""
    if _cli["on"] and not is_guardian():
        if _guardian_alive():
            r = request(op, args)
            if r is not None:
                return r
        with window():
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
                w["to"] = now
        st["windows"] = (ws + [{"pid": os.getpid(), "from": now, "to": None, "guard": True}])[-MAX_WINDOWS:]
        _write(st)
    stop = threading.Event()

    def loop():
        seen = None
        while not stop.wait(POLL_S):
            stamp = _stamp()
            if stamp == seen:
                continue
            try:
                while _serve_one(execute):
                    pass
            except Exception:  # noqa: BLE001 - un disco lleno o un fichero roto no tumban al guardián
                pass
            seen = _stamp()
    threading.Thread(target=loop, name="arx-canary-ops", daemon=True).start()
    if _stop_for_tests:
        return stop.set
    return None


def _serve_one(execute) -> bool:
    with config.locked(LOCK):
        st = _read()
        req = next((r for r in st.get("requests") or [] if isinstance(r, dict) and not r.get("claimed")), None)
        if req is None:
            return False
        req["claimed"] = time.time()
        _write(st)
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
