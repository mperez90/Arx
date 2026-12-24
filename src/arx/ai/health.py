"""Arx · ai.health: si el proveedor del modelo contesta (B106, 0.1.1.1).

Servidor de pruebas, 12-dic: Moonshot suspendió la cuenta por falta de saldo a las 16:34 UTC. Desde entonces cada caza,
cada veredicto y cada pendiente fallaban con un 429, y `arx doctor` seguía diciendo «✓ model»: solo miraba la
configuración y el presupuesto, no lo que el proveedor contestaba. La IA del servidor llevó 36 horas parada sin que
ningún indicador lo dijera.

Aquí queda lo que de verdad pasó en la última llamada a cada proveedor: la hora, si contestó y, si no, por qué, en
clases que el código reconoce por el código HTTP y el texto del error:
  · «billing»: saldo agotado o cuenta suspendida (402; 429/400/403 con «balance», «quota», «suspended»…);
  · «key»: la clave rechazada (401, 403);
  · «rate»: límite de peticiones (429 sin señas de saldo);
  · «server»: caída del proveedor (5xx);
  · «network»: no se llegó a él (DNS, conexión, tiempo).
Una respuesta vacía, cortada o sin JSON NO es un proveedor caído: se cuenta aparte (`bad_answers`) y no cambia el estado.

Lo leen el doctor (`check_model`), `arx status`, `arx ai status` y el guardián, que avisa UNA vez cuando ningún
proveedor contesta y otra cuando vuelven (`ai_provider_down`, `ai_provider_back`). Lo escribe el motor en cada llamada
real; nunca una excepción de aquí tumba una respuesta.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
from datetime import datetime, timezone

from arx import config, redact
from arx.i18n import tr

_lock = threading.Lock()
DETAIL_MAX = 200
# Lo transitorio (límite, caída, red) solo cuenta como caído a partir de dos seguidos; el saldo y la clave, a la primera
TRANSIENT_FAILS = 3
_BILLING_RE = re.compile(r"balance|billing|quota|suspend|insufficient|credit|payment|top up|recharge|arrears|overdue",
                         re.I)
# Un 400 es casi siempre «no entiendo este parámetro» (el motor prueba entonces otro formato: no es un proveedor caído);
# solo cuenta como saldo si lo dice sin ambigüedad (Anthropic: «Your credit balance is too low»)
_BILLING_400_RE = re.compile(r"balance|insufficient funds|billing", re.I)
_FORMAT_CODES = (400, 415, 422)   # como engine._REJECTING_STATUS, menos el 404: un modelo retirado no es un formato
FORMAT_STREAK = 3   # tres rechazos seguidos sin una respuesta buena: el proveedor rechaza todo (modelo, parámetros)
# Lo que el código HTTP dice por sí solo cuando el texto no habla de saldo
_BY_CODE = {401: "key", 402: "billing", 403: "key", 429: "rate"}


def _path():
    return config.state_dir() / "ai_health.json"


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def _body(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read(65536)   # lo justo para leer el motivo; un servidor que gotea bytes no retiene al motor
    except Exception:  # noqa: BLE001 - un cuerpo que no se puede leer no cambia la clase
        return ""
    try:
        return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    except Exception:  # noqa: BLE001
        return ""


_ID_RE = re.compile(r"\b(?:org|ak|sk|key|acct|user|proj|req)[-_][A-Za-z0-9][A-Za-z0-9_-]{5,}")


def _message(body: str) -> str:
    """El mensaje del error, no el JSON entero: `{"error":{"message":…}}` (OpenAI, Moonshot, Anthropic) o `message`."""
    try:
        d = json.loads(body)
    except ValueError:
        return body
    if not isinstance(d, dict):
        return body
    err = d.get("error")
    if isinstance(err, dict) and err.get("message"):
        return str(err["message"])
    if isinstance(err, str) and err:
        return err
    return str(d.get("message") or body)


def _clean(text: str) -> str:
    """Sin secretos, sin identificadores de cuenta o de clave (el mensaje de Moonshot trae el id de la organización y el
    de la clave) y sin bytes de control: el texto lo escribe el proveedor (o quien se haga pasar por él en una red local
    con `local_url` http) y acaba en el registro, en Telegram y en la terminal."""
    text = _ID_RE.sub("[id]", redact.scrub(" ".join(str(text).split())))
    return redact.cut(text, DETAIL_MAX, show=True)


def classify(exc: BaseException) -> tuple[str, int | None, str]:
    """(clase, código HTTP o None, texto corto sin secretos) de lo que lanzó la llamada al proveedor. La clase «format»
    es una respuesta que no se entendió, no un proveedor que no contesta; «config», un `local_url` que Arx no usa."""
    if type(exc).__name__ == "LocalURLRefused":
        return "config", None, _clean(str(exc))
    if isinstance(exc, urllib.error.HTTPError):
        code = int(getattr(exc, "code", 0) or 0)
        body = _body(exc)
        text = _message(body) if body else str(exc)
        if code == 400 and _BILLING_400_RE.search(body):
            cls = "billing"
        elif code in (402, 403, 429) and _BILLING_RE.search(body):
            cls = "billing"
        elif code in _FORMAT_CODES:
            cls = "format"   # el motor lo reintenta con otro formato: no es el proveedor el que falla
        elif code in _BY_CODE:
            cls = _BY_CODE[code]
        elif 500 <= code <= 599:
            cls = "server"
        else:
            cls = "http"
        return cls, code, _clean(text)
    if isinstance(exc, urllib.error.URLError):
        return "network", None, _clean(str(getattr(exc, "reason", None) or exc))
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "network", None, _clean(f"{type(exc).__name__}: {exc}")
    if isinstance(exc, (ValueError, KeyError, IndexError, TypeError)):
        return "format", None, _clean(f"{type(exc).__name__}: {exc}")
    return "http", None, _clean(f"{type(exc).__name__}: {exc}")


def load() -> dict:
    data = config.read_json(_path(), {}) or {}
    return data if isinstance(data, dict) else {}


def _update(prov: str, change) -> None:
    with _lock:   # los hilos del guardián; y entre procesos (`arx ai key test`, el doctor --model), el cerrojo de fichero
        try:
            with config.locked("ai_health"):
                data = load()
                st = data.get(prov) if isinstance(data.get(prov), dict) else {}
                data[prov] = change(dict(st))
                config.write_json(_path(), data)
        except Exception:  # noqa: BLE001 - apuntar la salud nunca tumba una respuesta
            pass


def note_ok(prov: str, model: str | None, now: float | None = None) -> None:
    t = time.time() if now is None else now

    def change(st: dict) -> dict:
        return {**st, "last_ok": t, "model": model, "fails": 0, "last_error": None, "bad_streak": 0}
    _update(prov, change)


def note_error(prov: str, model: str | None, exc: BaseException, now: float | None = None) -> None:
    t = time.time() if now is None else now
    cls, code, text = classify(exc)

    def change(st: dict) -> dict:
        if cls == "format":
            # una respuesta que no se entendió, o un formato que el proveedor rechaza: aparte. Pero una RACHA de rechazos
            # HTTP sin una sola respuesta buena entre medias es el proveedor rechazando todo (un modelo retirado, un
            # parámetro que ya no admite), y eso sí tiene que verse (revisión de corrección)
            streak = int(st.get("bad_streak") or 0) + 1 if code else int(st.get("bad_streak") or 0)
            return {**st, "model": model, "bad_answers": int(st.get("bad_answers") or 0) + 1, "bad_streak": streak,
                    "last_bad": {"at": t, "code": code, "detail": text}}
        prev = st.get("last_error") if isinstance(st.get("last_error"), dict) else None
        since = float(prev.get("since") or t) if prev else t   # desde el primer fallo tras la última buena, sea la clase que sea
        return {**st, "model": model, "fails": int(st.get("fails") or 0) + 1,
                "last_error": {"at": t, "since": since, "class": cls, "code": code, "detail": text}}
    _update(prov, change)


def provider_state(prov: str, data: dict | None = None) -> dict | None:
    """Lo que se sabe de este proveedor, o None si nunca se le llamó: `failing` cuando su última llamada falló por algo
    que no fue el formato de la respuesta."""
    st = (data if data is not None else load()).get(prov)
    if not isinstance(st, dict):
        return None
    err = st.get("last_error") if isinstance(st.get("last_error"), dict) else None
    last_ok = st.get("last_ok")
    failing = bool(err) and (last_ok is None or float(err.get("at") or 0) > float(last_ok or 0))
    bad = st.get("last_bad") if isinstance(st.get("last_bad"), dict) else None
    streak = int(st.get("bad_streak") or 0)
    if not failing and bad and streak >= FORMAT_STREAK and (last_ok is None or float(bad.get("at") or 0) > float(last_ok or 0)):
        # el proveedor rechaza todas las peticiones: cuenta como caído, con su propia clase
        return {"failing": True, "fails": streak, "last_ok": last_ok, "model": st.get("model"), "class": "format",
                "code": bad.get("code"), "detail": bad.get("detail"), "since": bad.get("at"),
                "bad_answers": int(st.get("bad_answers") or 0)}
    return {"failing": failing, "fails": int(st.get("fails") or 0), "last_ok": last_ok, "model": st.get("model"),
            "class": err.get("class") if failing else None, "code": err.get("code") if failing else None,
            "detail": err.get("detail") if failing else None, "since": err.get("since") if failing else None,
            "bad_answers": int(st.get("bad_answers") or 0)}


def _counts(st: dict) -> bool:
    """¿Este fallo ya cuenta como proveedor caído? El saldo y la clave, a la primera; lo transitorio, repetido."""
    return st["failing"] and (st["class"] in ("billing", "key", "format", "config") or st["fails"] >= TRANSIENT_FAILS)


def failing(cfg: dict | None) -> list[tuple[str, dict]]:
    """Los proveedores configurados cuya última llamada falló, en el orden en que Arx los prueba."""
    cfg = cfg if cfg is not None else (config.load_config() or {})
    data = load()
    out = []
    for prov in (cfg.get("fallback_order") or list(cfg.get("providers") or {})):
        st = provider_state(prov, data)
        if st and _counts(st):   # lo mismo que el doctor y el guardián: un fallo transitorio suelto no se pinta
            out.append((prov, st))
    return out


def down(cfg: dict | None, now: float | None = None) -> dict | None:   # `now`: por simetría con el guardián
    """Cuando NINGÚN proveedor configurado contesta: {"since": hora, "providers": [(prov, estado)…]}. Si alguno nunca
    se ha probado, no se afirma nada (None): no se da por caído lo que no se ha visto fallar."""
    cfg = cfg if cfg is not None else (config.load_config() or {})
    provs = [p for p in (cfg.get("fallback_order") or list(cfg.get("providers") or {}))
             if p == "local" or config.get_api_key(p)]   # sin clave no se le llama nunca: no cuenta ni a favor ni en contra
    if not provs:
        return None
    data = load()
    states = []
    for prov in provs:
        st = provider_state(prov, data)
        if st is None or not _counts(st):
            return None
        states.append((prov, st))
    since = min(float(st["since"] or st.get("last_ok") or 0) for _p, st in states)
    return {"since": _iso(since), "since_t": since, "providers": states}


def class_text(cls: str | None) -> str:
    return {"billing": tr("account suspended or out of balance"), "key": tr("the key was rejected"),
            "rate": tr("rate limited by the provider"), "server": tr("the provider is failing"),
            "network": tr("could not be reached"), "http": tr("unexpected answer"),
            "format": tr("rejects every request (model name or parameters)"),
            "config": tr("its local_url is not used (plain http to another machine)")}.get(cls or "", tr("failed"))


def _cut(text: str, n: int) -> str:
    """Corta en un límite de palabra, con «…» (tercera ronda, O-E: «…use https o)»)."""
    text = redact.scrub(str(text or ""))
    if len(text) <= n:
        return text
    room = redact.cut(text, n + 1)
    head = room.rsplit(" ", 1)[0] if " " in room else redact.cut(room, n)
    return head.rstrip(" ,;:.") + "…"


def describe(prov: str, st: dict) -> str:
    """Una línea: «kimi: cuenta suspendida o sin saldo desde el 12-12 16:34 UTC (HTTP 429: …) · última buena: …»."""
    since = _iso(float(st["since"])) if st.get("since") else "?"
    code = tr(" (HTTP {code}: {msg})", code=st["code"], msg=_cut(st.get("detail"), 90)) if st.get("code") \
        else (tr(" ({msg})", msg=_cut(st.get("detail"), 90)) if st.get("detail") else "")
    good = _iso(float(st["last_ok"])) if st.get("last_ok") else tr("never")
    return tr("{prov}: {what} since {since} UTC{code} · last good answer: {good}", prov=prov,
              what=class_text(st.get("class")), since=redact.cut(since, 16).replace("T", " "), code=code,
              good=redact.cut(good, 16).replace("T", " ") if st.get("last_ok") else good)


def fix_for(prov: str, st: dict) -> str:
    cls = st.get("class")
    if cls == "billing":
        return tr("top up the {prov} account (its console), then:  arx ai key test {prov}", prov=prov)
    if cls == "key":
        return tr("the {prov} key is not accepted:  arx ai key set {prov}", prov=prov)
    if cls == "rate":
        return tr("wait, or lower ai.pending_after_h and the hunt cadence; then:  arx ai key test {prov}", prov=prov)
    if cls == "format":
        return tr("check the model name (a retired model, a parameter it no longer takes):  arx ai key set {prov} "
                  "--model <model>", prov=prov)
    if cls == "config":
        return tr("serve the local model over https or on this server; or, knowing the risk:  arx config set "
                  "ai.local_insecure_http true")
    return tr("check the network from this host and the provider status page; then:  arx ai key test {prov}",
              prov=prov)
