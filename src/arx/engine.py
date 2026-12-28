"""Arx · engine — motor de razonamiento LLM con fallback entre proveedores.

Intenta los proveedores en el orden configurado (por defecto OpenAI → Anthropic →
KIMI) hasta que uno responde. El cliente pone sus PROPIAS claves → coste de
inferencia cero para Arx.

Sin dependencias externas: habla el REST de cada proveedor con urllib (el Core no
arrastra SDKs que cambian). El transporte (`post`) es inyectable para poder testear
la lógica de fallback sin red.

Este motor es la capa LENTA: razona fuera del hot path de detección, y `guard` solo lo
despierta cuando la capa determinista encuentra algo NUEVO.

Dos formas de preguntar: `ask` (texto libre, para la persona) y `ask_json` (un objeto JSON para la máquina,
por la salida estructurada nativa de cada proveedor y, si falla, una segunda llamada que pide solo el JSON).
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from arx import __version__, config, redact
from arx.i18n import tr

# Endpoints compatibles con el esquema OpenAI (chat/completions).
OPENAI_LIKE = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "kimi": "https://api.moonshot.ai/v1/chat/completions",
}
# "local": cualquier servidor compatible con OpenAI en tu red (Ollama, LM Studio, llama.cpp). Tu telemetría
# no sale del sitio. La URL es de la configuración; por defecto, la de Ollama.
LOCAL_DEFAULT_URL = "http://127.0.0.1:11434/v1/chat/completions"
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"

# Salida estructurada (ask_json)
JSON_MIN_TOKENS = 4000       # un modelo que razona gasta tokens pensando: con un tope bajo devuelve contenido vacío
NATIVE_RETRY_S = 3600        # cuánto se deja de probar el formato nativo de un proveedor que lo rechazó
_NATIVE_REJECTED: dict[str, float] = {}  # proveedor → monotonic hasta el que no se prueba su formato nativo
_REJECTING_STATUS = (400, 404, 415, 422)  # «no entiendo este parámetro»: no es un fallo del proveedor


class ProviderError(Exception):
    """Ningún proveedor pudo atender la petición."""


class ModelDeclined(ProviderError):
    """El modelo se negó a contestar: repetir la pregunta con otro formato no lo cambia."""


class BudgetExhausted(ProviderError):
    """02-H1: el tope duro de hoy está agotado para este papel. La petición no sale (ni a este proveedor ni a otro)."""


# Revisión 0.1.2, 02-H2: la respuesta del proveedor se leía entera (`r.read()` sin cota: un proveedor comprometido, o un
# MITM sobre un `local_url` http, respondía gigas y el OOM tumbaba a `arx guard` entero, en bucle de reinicios) y
# `urlopen` seguía las redirecciones 301/302/303 conservando las cabeceras de la petición: `Authorization`/`x-api-key`
# viajaban al host de la redirección (urllib solo quita las de contenido; comprobado con un servidor de prueba). Como
# `peers._http_post`: sin redirecciones y con la lectura acotada. 8 MiB sobra: la respuesta más larga de un modelo
# (16 000 tokens de salida y su razonamiento) no llega a 1 MiB.
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """La clave va al proveedor configurado y a nadie más: una redirección es un error (HTTPError 30x), no un salto."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class _Watch:
    """El plazo TOTAL de una petición, también para conectar, el TLS y las cabeceras (tercera ronda, 02-H2: el plazo de
    cada operación del socket se reiniciaba con cada byte, y un servidor que goteaba las cabeceras retenía el hilo del
    modelo). Al vencer, cierra el socket desde otro hilo: lo que esté esperando en él falla en el acto."""

    def __init__(self, seconds: float):
        self.expired, self.sock = False, None
        self._lock = threading.Lock()
        self._timer = threading.Timer(max(0.1, seconds), self._fire)
        self._timer.daemon = True

    def start(self) -> None:
        self._timer.start()

    def cancel(self) -> None:
        self._timer.cancel()

    def _fire(self) -> None:
        with self._lock:
            self.expired = True
            sock = self.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def attach(self, sock) -> None:
        with self._lock:
            self.sock = sock
            late = self.expired
        if late:
            self._fire()


_watch = threading.local()


def _watched_create(*a, **k):
    sock = socket.create_connection(*a, **k)
    w = getattr(_watch, "current", None)
    if w is not None:
        w.attach(sock)
    return sock


class _WatchedHTTP(http.client.HTTPConnection):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _watched_create


class _WatchedHTTPS(http.client.HTTPSConnection):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _watched_create   # el socket crudo: el TLS también queda dentro del plazo


class _WatchedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_WatchedHTTP, req)


class _WatchedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        kw = {"context": self._context}
        if hasattr(self, "_check_hostname"):   # Python < 3.12
            kw["check_hostname"] = self._check_hostname
        return self.do_open(_WatchedHTTPS, req, **kw)


_OPENER = urllib.request.build_opener(_NoRedirect, _WatchedHTTPHandler, _WatchedHTTPSHandler)
# al modelo de este mismo servidor, nunca por el proxy del entorno (revisor de seguridad: `http_proxy` se llevaba
# también lo de loopback, con el expediente y la clave)
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _WatchedHTTPHandler,
                                            _WatchedHTTPSHandler)
READ_CHUNK = 64 * 1024


def _sent_unanswered(e: BaseException) -> bool:
    """Revisión L4 (M6): ¿la petición llegó entera al proveedor y no hubo respuesta útil (así que pudo cobrarla)? urllib
    envuelve en URLError lo que falla al conectar o al enviar (no llegó); lo que falla esperando o leyendo la respuesta
    (plazo vencido, conexión cortada, respuesta rota o enorme) sale tal cual: llegó. Un error HTTP es una respuesta: los
    4xx no se cobran (salvo 408), un 5xx puede haberse procesado."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code >= 500 or e.code == 408
    if isinstance(e, urllib.error.URLError):
        return False
    return not isinstance(e, (BudgetExhausted, LocalURLRefused))


def _http_post(url: str, headers: dict, payload: dict, timeout: int = 180) -> dict:
    """POST con un plazo TOTAL (reloj monotónico: un servidor que gotea un byte cada pocos segundos no retiene al hilo
    del modelo horas), lectura acotada, sin redirecciones y sin proxy hacia el propio servidor."""
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={**headers, "Content-Type": "application/json", "User-Agent": f"arx/{__version__}"},
    )
    deadline = time.monotonic() + timeout
    try:
        local = _is_local(urllib.parse.urlsplit(url).hostname)
    except ValueError:
        local = False
    opener = _LOCAL_OPENER if local else _OPENER
    chunks, size = [], 0
    watch = _Watch(timeout)
    _watch.current = watch
    watch.start()
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310 (URL fija o local_url validada; sin redirecciones)
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or watch.expired:
                    raise ProviderError(tr("the provider took longer than {s} s to answer: discarded", s=timeout))
                try:   # el plazo de cada lectura, lo que quede del total
                    r.fp.raw._sock.settimeout(max(0.5, left))
                except AttributeError:
                    pass
                # read1: lo que haya, con UNA lectura del socket (read(n) esperaría a reunir n bytes, goteo incluido)
                want = min(READ_CHUNK, MAX_RESPONSE_BYTES + 1 - size)
                chunk = r.read1(want) if hasattr(r, "read1") else r.read(want)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise ProviderError(tr("the provider's answer is larger than {n} MiB: discarded",
                                           n=MAX_RESPONSE_BYTES // (1024 * 1024)))
    except (OSError, http.client.HTTPException):
        if watch.expired:   # el socket lo cerró el plazo total: conectar, TLS, cabeceras o cuerpo
            raise ProviderError(tr("the provider took longer than {s} s to answer: discarded", s=timeout)) from None
        raise
    finally:
        watch.cancel()
        _watch.current = None
    try:
        return json.loads(b"".join(chunks).decode())
    except (ValueError, UnicodeDecodeError):
        raise ProviderError(tr("the provider's answer is not JSON")) from None


def _loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_local(host: str | None) -> bool:
    """Loopback, o una dirección de ESTE servidor (el puente de Docker 172.17.0.1, su IP de la LAN): lo que va ahí no
    sale de la máquina (revisor de operación)."""
    if _loopback(host):
        return True
    try:
        addr = str(ipaddress.ip_address(str(host).strip("[]")))
    except ValueError:
        return False
    try:
        from arx.ai import privacy
        return addr in privacy._own_ips()
    except Exception:  # noqa: BLE001
        return False


class LocalURLRefused(ProviderError):
    """02-H2: el `local_url` configurado no se usa (http en claro a otra máquina, credenciales en la URL…)."""


def local_url_problem(cfg: dict) -> str | None:
    """Por qué el `local_url` configurado no se usa (02-H2), o None. https a cualquier sitio; http solo al propio
    servidor (loopback): por http en la red, quien esté en medio lee el expediente, la clave si la hay, y escribe los
    veredictos del modelo. Un servidor de la LAN por http solo con `ai.local_insecure_http: true` (doctor lo avisa).
    Nunca credenciales en la URL (`http://user:clave@…`)."""
    url = str(cfg.get("local_url") or LOCAL_DEFAULT_URL)
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname
    except ValueError:
        return tr("local_url must be http(s)")
    if u.scheme not in ("http", "https") or not host:
        return tr("local_url must be http(s)")
    if u.username is not None or u.password is not None:
        return tr("local_url must not carry credentials")
    if u.scheme == "http" and not _is_local(host) and ((cfg.get("ai") or {}).get("local_insecure_http") is not True):
        return tr("local_url over plain http only to this server (127.0.0.1); for another machine use https or set "
                  "ai.local_insecure_http")
    return None


def local_url_insecure(cfg: dict) -> bool:
    """¿El modelo local va por http en claro a otra máquina (permitido a propósito)? Para el aviso del doctor."""
    try:
        u = urllib.parse.urlsplit(str(cfg.get("local_url") or LOCAL_DEFAULT_URL))
        return u.scheme == "http" and not _is_local(u.hostname)
    except ValueError:
        return False


def _local_url(cfg: dict) -> str:
    problem = local_url_problem(cfg)
    if problem:
        raise LocalURLRefused(problem)
    return str(cfg.get("local_url") or LOCAL_DEFAULT_URL)


def _refused(prov: str, model: str | None, e: LocalURLRefused) -> None:
    """02-H2 (revisor de operación): el rechazo del `local_url` falla cerrado pero no en silencio: va a la salud del
    proveedor (salta el aviso de «sin proveedor» del guardián, con su arreglo) y a un incidente, una vez al día."""
    from arx.ai import health
    health.note_error(prov, model, e)
    try:
        from datetime import datetime, timezone
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        path = config.state_dir() / "ai_budget_notice.json"
        with config.locked("ai_budget_notice"):
            seen = config.read_json(path, {}) or {}
            if seen.get("local_url") == today:
                return
            seen["local_url"] = today
            config.write_json(path, seen)
        from arx.modules import response
        response.record({"kind": "ai_local_url_refused", "sev": "high", "detail": str(e)})
    except Exception:  # noqa: BLE001
        pass


# Cuánto razona el modelo según lo que está en juego (0.1.0): clasificar lo leve no necesita pensar mucho; lo crítico,
# todo lo que haga falta. Kimi K3 (siempre razona: «low», «high», «max»; por defecto «max», lento y caro para
# clasificar) y la serie o de OpenAI (gpt-5: «low», «medium», «high»). `ai.reasoning.<papel>` lo cambia; «off» no lo
# envía. La serie K2 de Kimi no lo admite (y se retira a finales de 2026).
# La revisión de seguridad (C2) es puntual y se reutiliza si nada cambia: «high» (lab C2, Debian 13, 40 hechos, Kimi
# K3.1 Pro: 197 s y 0,08 USD; «low», 75 s y 0,03 USD, con un juicio menos fino). Sin él, Kimi K3 razonaría en «max».
# rc11 · «peer»: la revisión de un caso de la red de Arx (solo enumerados y números): modelo fuerte, pensar poco.
REASONING_DEFAULT = {"triage": "low", "decision": "high", "critical": "max", "second": "high", "review": "high",
                     "peer": "low"}
_KIMI_REASONING = re.compile(r"^kimi-k3")
_OPENAI_REASONING = re.compile(r"^(?:gpt-5|o\d)")
# `output_config.effort` lo admiten los Claude 4.6 en adelante (4.6: hasta «high»); en los anteriores es un 400
_ANTHROPIC_EFFORT = re.compile(r"^claude-(?:opus|sonnet|haiku|fable|mythos)-(?:[5-9]|4-[6-9])")
_ANTHROPIC_46 = re.compile(r"^claude-(?:opus|sonnet|haiku)-4-6")


def reasoning_for(prov: str, model: str, role: str | None, cfg: dict | None) -> str | None:
    wanted = (((cfg or {}).get("ai") or {}).get("reasoning") or {}).get(role or "") or REASONING_DEFAULT.get(role or "")
    if not wanted or wanted == "off":
        return None
    if prov == "kimi" and _KIMI_REASONING.match(model or ""):
        return wanted if wanted in ("low", "high", "max") else "high"
    if prov == "openai" and _OPENAI_REASONING.match(model or ""):
        return {"max": "high", "low": "low", "high": "high", "medium": "medium"}.get(wanted)
    if prov == "anthropic" and _ANTHROPIC_EFFORT.match(model or ""):
        # 0.1.1.1: `output_config.effort` (los modelos actuales piensan siempre; esto gradúa cuánto)
        if _ANTHROPIC_46.match(model or ""):
            return {"max": "max", "xhigh": "high", "high": "high", "medium": "medium", "low": "low"}.get(wanted, "high")
        return wanted if wanted in ("low", "medium", "high", "xhigh", "max") else "high"
    return None


def _build(prov: str, key: str, model: str, system: str | None,
           messages: list[dict], max_tokens: int, cfg: dict | None = None,
           role: str | None = None) -> tuple[str, dict, dict]:
    if prov == "anthropic":
        payload = {"model": model, "max_tokens": max_tokens, "messages": messages}
        if system:
            payload["system"] = system
        effort = reasoning_for(prov, model, role, cfg)
        if effort:
            payload["output_config"] = {"effort": effort}
        return ANTHROPIC_URL, {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION}, payload
    base = _local_url(cfg or {}) if prov == "local" else OPENAI_LIKE.get(prov)
    if not base:
        raise ProviderError(tr("unknown provider: {prov}", prov=prov))
    msgs = ([{"role": "system", "content": system}] if system else []) + messages
    payload = {"model": model, "messages": msgs}
    # Los modelos de razonamiento gastan tokens pensando: un tope bajo devuelve respuesta vacía.
    # OpenAI (serie gpt-5) usa max_completion_tokens; Kimi (compatible OpenAI) usa max_tokens.
    payload["max_completion_tokens" if prov == "openai" else "max_tokens"] = max_tokens
    effort = reasoning_for(prov, model, role, cfg)
    if effort:
        payload["reasoning_effort"] = effort
    return base, ({"Authorization": f"Bearer {key}"} if key else {}), payload


def _parse(prov: str, resp: dict) -> str:
    if prov == "anthropic":
        if resp.get("stop_reason") == "refusal":
            raise ProviderError(tr("the model declined the request"))
        # Los modelos actuales pueden abrir con un bloque `thinking`: tomar el primer `text`.
        text = next((b.get("text") for b in resp["content"] if b.get("type") == "text"), None)
    else:
        text = resp["choices"][0]["message"]["content"]
    if not text:
        raise ProviderError(tr("empty response"))
    return text


# ── salida estructurada ──────────────────────────────────────────────────────
_THINK_RE = re.compile(r"\A\s*<think>.*?</think>", re.S)
_FENCE_RE = re.compile(r"\A```(?:json)?[ \t]*\n(.*)\n```\Z", re.S)


def _json_object(text: str | None) -> dict:
    """El objeto JSON que es TODA la respuesta (si acaso, dentro de un único bloque de código o tras un bloque
    `<think>`). Un JSON enterrado en prosa no se extrae: el modelo lee datos que escribió un atacante."""
    if not text or not text.strip():
        raise ProviderError(tr("empty response"))
    body = _THINK_RE.sub("", text, count=1).strip()
    fenced = _FENCE_RE.match(body)
    if fenced:
        body = fenced.group(1).strip()
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):
        raise ProviderError(tr("the answer is not a JSON object")) from None
    if not isinstance(obj, dict):
        raise ProviderError(tr("the answer is not a JSON object"))
    return obj


def _schema_hint(schema: dict) -> str:
    return json.dumps(schema, ensure_ascii=False, separators=(",", ":"))


def _with_instruction(messages: list[dict], text: str) -> list[dict]:
    """La instrucción va en el último mensaje del usuario: dos seguidos no los admiten todos los proveedores."""
    out = [dict(m) for m in messages]
    for m in reversed(out):
        if m.get("role") == "user":
            m["content"] = f"{m['content']}\n\n{text}"
            return out
    return out + [{"role": "user", "content": text}]


def _build_json(prov: str, key: str, model: str, system: str | None, messages: list[dict], max_tokens: int,
                cfg: dict, schema: dict, name: str, role: str | None = None) -> tuple[str, dict, dict]:
    """La petición con el formato estructurado NATIVO de cada proveedor."""
    if prov == "anthropic":
        # Una herramienta cuyo `input` es el objeto, ya decodificado. 0.1.1.1: sin forzarla (`tool_choice: tool` devuelve
        # 400 en Claude Opus 5.5, Sonnet 5.5 y Fable 5.1+); se le pide en el mensaje, y si no la llama, `_parse_json` lo
        # dice y la segunda llamada pide solo el JSON
        url, headers, payload = _build(prov, key, model, system,
                                       _with_instruction(messages, f"Use the {name} tool to report the result."),
                                       max_tokens, cfg, role)
        payload["tools"] = [{"name": name, "description": "Report the result.", "input_schema": schema}]
        payload["tool_choice"] = {"type": "auto", "disable_parallel_tool_use": True}
        return url, headers, payload
    if prov == "openai" or (prov == "kimi" and _KIMI_REASONING.match(model or "")):
        # Kimi K3 hace salida estructurada estricta (su documentación la da por fiable; el modo JSON solo la pide)
        url, headers, payload = _build(prov, key, model, system, messages, max_tokens, cfg, role)
        payload["response_format"] = {"type": "json_schema",
                                      "json_schema": {"name": name, "strict": True, "schema": schema}}
        return url, headers, payload
    if prov == "local":  # Ollama, LM Studio, llama.cpp: el esquema, sin `strict` (no todos lo entienden)
        url, headers, payload = _build(prov, key, model, system, messages, max_tokens, cfg, role)
        payload["response_format"] = {"type": "json_schema", "json_schema": {"name": name, "schema": schema}}
        return url, headers, payload
    # Kimi (y lo compatible que no hace esquemas): modo JSON, que exige que el texto pida JSON
    hint = "Reply with a single JSON object that follows this JSON schema, and nothing else: " + _schema_hint(schema)
    url, headers, payload = _build(prov, key, model, system, _with_instruction(messages, hint), max_tokens, cfg, role)
    payload["response_format"] = {"type": "json_object"}
    return url, headers, payload


def _parse_json(prov: str, resp: dict, name: str) -> dict:
    if prov == "anthropic":
        if resp.get("stop_reason") == "refusal":
            raise ModelDeclined(tr("the model declined the request"))
        for block in resp["content"]:
            if block.get("type") == "tool_use" and block.get("name") == name:
                if not isinstance(block.get("input"), dict):
                    raise ProviderError(tr("the answer is not a JSON object"))
                return block["input"]
        raise ProviderError(tr("empty response"))
    choice = resp["choices"][0]
    message = choice["message"]
    if message.get("refusal"):
        raise ModelDeclined(tr("the model declined the request"))
    if choice.get("finish_reason") == "length":  # cortado por el tope de tokens: un JSON a medias no se decodifica
        raise ProviderError(tr("the answer was cut off"))
    return _json_object(message.get("content"))


def usage_of(prov: str, resp: dict) -> tuple[int, int]:
    """(tokens de entrada, de salida) que el propio proveedor dice haber cobrado; (0, 0) si no lo dice."""
    u = resp.get("usage") if isinstance(resp, dict) else None
    if not isinstance(u, dict):
        return 0, 0
    if prov == "anthropic":
        inp = sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        return inp, int(u.get("output_tokens") or 0)
    return int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0)


def cached_of(prov: str, resp: dict) -> int:
    """De la entrada, cuántos tokens salieron de la caché del proveedor (se cobran más baratos); 0 si no lo dice."""
    u = resp.get("usage") if isinstance(resp, dict) else None
    if not isinstance(u, dict):
        return 0
    if prov == "anthropic":
        return int(u.get("cache_read_input_tokens") or 0)
    details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
    return int(details.get("cached_tokens") or u.get("cached_tokens") or 0)


def _note_exhausted(st: dict, role: str | None) -> None:
    """El tope duro agotado se registra una vez al día y por tramo (el de todos, y el de la reserva de lo crítico): un
    incidente alto en el registro, que el guardián avisa por los canales (`guard._ai_notices`)."""
    from arx.ai import usage
    try:
        from datetime import datetime, timezone
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        mine = st.get("dim") in ("actor", "net")   # la parte de un actor, o de la red: a los demás no les quita nada
        tier = "net" if st.get("dim") == "net" else f"actor {st.get('who')}"[:96] if mine else "reserve" if role in usage.RESERVED_ROLES else "triage" if role in usage.TRIAGE_ROLES else "general"
        path = config.state_dir() / "ai_budget_notice.json"
        with config.locked("ai_budget_notice"):
            seen = config.read_json(path, {}) or {}
            if seen.get(tier) == today:
                return
            seen = {**{k: v for k, v in seen.items() if v == today or not k.startswith("actor ")}, tier: today}
            config.write_json(path, seen)
        from arx.modules import response
        # el tramo de lo leve agotado no deja sin modelo a nada grave: gravedad baja (tercera ronda, O-C)
        response.record({"kind": "ai_budget_exhausted", "sev": "low" if tier == "triage" else "med" if mine else "high",
                         "dim": st.get("dim"), "tier": tier, "detail": usage.hard_text(st)})
    except Exception:  # noqa: BLE001 - avisar nunca cambia que la petición no sale
        pass


class Engine:
    """`role` (0.1.0, E8): «triage» (barato, para clasificar) o «decision» (fuerte, para alto/crítico o duda). Cada
    proveedor puede tener un modelo por papel en `ai.models.<papel>.<proveedor>`; si no, el de `providers`.
    `on_usage(proveedor, modelo, entrada, salida, papel, de_caché)` recibe lo que cobró cada respuesta (contabilidad
    real)."""

    @property
    def cfg(self):
        """Si es una foto de lo en vigor (load_config), lo de ahora; si no, la dada."""
        held = self._cfg
        return config.load_config() if isinstance(held, dict) and held.get(config.IN_FORCE_MARK) else held

    @cfg.setter
    def cfg(self, value):
        self._cfg = value

    def __init__(self, cfg: dict | None = None, post=_http_post, max_tokens: int = 16000, role: str | None = None,
                 on_usage=None, budget_role: str | None = None, actor: str | None = None):
        self._cfg = cfg if cfg is not None else config.load_config()
        self._post = post
        self.max_tokens = max_tokens
        self.role = role
        # 02-H1: de qué tramo del tope duro gasta (por defecto, el de su papel). Un pendiente crítico usa el modelo de
        # lo crítico, pero no su reserva; la segunda opinión de un incidente crítico, sí
        self.budget_role = budget_role or role
        self.actor = actor   # quién provocó lo que se pregunta (response.actors): gasta como mucho su parte del día
        self.on_usage = on_usage
        self.last: dict = {}   # la última respuesta: proveedor, modelo, tokens

    def providers_in_order(self) -> list[str]:
        return self.cfg.get("fallback_order") or list(self.cfg.get("providers", {}))

    def model_for(self, prov: str) -> str | None:
        """El modelo de este papel; «critical» y «review» sin modelo propio usan el de «decision», y sin ninguno, el del
        proveedor."""
        models = (self.cfg.get("ai") or {}).get("models") or {}
        for role in ((self.role, "decision") if self.role in ("critical", "review", "peer") else (self.role,)):
            hit = (models.get(role or "") or {}).get(prov)
            if hit:
                return hit
        return self.cfg.get("providers", {}).get(prov)

    def _budget_check(self, model: str | None = None, payload: dict | None = None) -> None:
        """02-H1: reserva (atómicamente, entre hilos y entre procesos: L4-2) una llamada del tope duro de hoy, con lo
        más que puede costar; si no cabe, BudgetExhausted (y se dice una vez al día por tramo)."""
        from arx.ai import usage
        tokens, usd = usage.estimate(payload or {}, model or "", self.cfg, self.max_tokens)
        st = usage.reserve(self.cfg, self.budget_role, est_tokens=tokens, est_usd=usd, model=model,
                           **({"who": self.actor} if self.actor else {}))
        if not st["allowed"]:
            if st.get("dim") not in usage.TRANSIENT_DIMS:   # lo pasajero no es «tope agotado»: no se registra como tal
                _note_exhausted(st, self.budget_role)
            raise BudgetExhausted(usage.hard_text(st))

    def _post_counted(self, prov: str, model: str, url: str, headers: dict, payload: dict) -> dict:
        """La ÚNICA salida hacia un proveedor (02-H1): antes, el tope duro; después, la cuenta compartida (`ai.usage`),
        la cuente o no quien llama. `on_usage` es solo un observador más."""
        from arx.ai import health, usage   # B106: lo que el proveedor contestó de verdad, para el doctor y el estado
        self._budget_check(model, payload)
        sent = False
        try:
            try:
                resp = self._post(url, headers, payload)
            except Exception as e:
                health.note_error(prov, model, e)
                sent = _sent_unanswered(e)   # revisión L4 (M6): salió y no contestó: pudo cobrarse, se cuenta
                raise
            health.note_ok(prov, model)
            inp, out = usage_of(prov, resp)
            cached = min(cached_of(prov, resp), inp)
            self.last = {"provider": prov, "model": model, "input": inp, "output": out, "cached": cached}
            try:
                usage.record(prov, model, inp, out, self.role, cached, cfg=self.cfg)
            except Exception:  # noqa: BLE001 - la cuenta en memoria del proceso sigue valiendo para el tope
                pass
        finally:
            usage.release(sent=sent)
        if self.on_usage:
            try:
                self.on_usage(prov, model, inp, out, self.role, cached)
            except Exception:  # noqa: BLE001 - contar nunca tumba una respuesta
                pass
        return resp

    def _no_key(self, prov: str) -> str:
        from arx.modules import destkeys
        if self.model_for(prov) and destkeys.waiting(f"ai.{prov}"):
            return tr("{prov}: Arx's gate keeps its key and is not giving it to this order now", prov=prov)
        return tr("{prov}: no key or model", prov=prov)

    def ask(self, messages: list[dict], system: str | None = None) -> tuple[str, str]:
        """Devuelve (respuesta, proveedor_usado). Lanza ProviderError si todos fallan."""
        errors: list[str] = []
        for prov in self.providers_in_order():
            key = config.get_api_key(prov) or ("" if prov == "local" else None)  # un servidor local puede no pedir clave
            model = self.model_for(prov)
            if key is None or not model:
                errors.append(self._no_key(prov))
                continue
            try:
                url, headers, payload = _build(prov, key, model, system, messages, self.max_tokens, self.cfg, self.role)
                return _parse(prov, self._post_counted(prov, model, url, headers, payload)), prov
            except BudgetExhausted:
                raise   # otro proveedor no cambia el tope de hoy
            except LocalURLRefused as e:
                _refused(prov, model, e)
                errors.append(f"{prov}: {e}")
                continue
            except (urllib.error.URLError, KeyError, IndexError, ProviderError, TimeoutError, OSError) as e:
                errors.append(f"{prov}: {redact.scrub(str(e))}")  # una URL con credenciales no sale en el error
                continue
        raise ProviderError(tr("no provider responded: ") + "; ".join(errors))

    def ask_json(self, messages: list[dict], system: str | None, schema: dict, name: str = "result",
                 max_tokens: int | None = None) -> tuple[dict, str, str]:
        """Pide un objeto JSON que siga `schema`. Devuelve (objeto, proveedor, vía) con vía «native» o «fallback».

        Primero la salida estructurada nativa del proveedor (esquema JSON en OpenAI y locales, modo JSON en Kimi,
        una herramienta obligada en Anthropic). Si la rechaza o no devuelve un objeto, una segunda llamada corta que
        pide SOLO el JSON, con margen de tokens para los modelos que razonan. Si un proveedor falla, el siguiente.
        El objeto sale sin validar: quien lo usa lo valida con tolerancia cero. Lanza ProviderError si ninguno
        devuelve un objeto JSON; nunca se inventa uno."""
        tokens = max(max_tokens or self.max_tokens, JSON_MIN_TOKENS)
        errors: list[str] = []
        for prov in self.providers_in_order():
            key = config.get_api_key(prov) or ("" if prov == "local" else None)
            model = self.model_for(prov)
            if key is None or not model:
                errors.append(self._no_key(prov))
                continue
            try:
                obj, how = self._json_from(prov, key, model, system, messages, schema, name, tokens)
                return obj, prov, how
            except BudgetExhausted:
                raise
            except LocalURLRefused as e:
                _refused(prov, model, e)
                errors.append(f"{prov}: {e}")
                continue
            except (urllib.error.URLError, KeyError, IndexError, TypeError, ProviderError, TimeoutError,
                    OSError) as e:
                errors.append(f"{prov}: {redact.scrub(str(e))}")
        raise ProviderError(tr("no provider responded: ") + "; ".join(errors))

    def _json_from(self, prov: str, key: str, model: str, system: str | None, messages: list[dict], schema: dict,
                   name: str, tokens: int) -> tuple[dict, str]:
        rejected = False
        if time.monotonic() >= _NATIVE_REJECTED.get(prov, 0.0):
            try:
                url, headers, payload = _build_json(prov, key, model, system, messages, tokens, self.cfg, schema, name,
                                                    self.role)
                return _parse_json(prov, self._post_counted(prov, model, url, headers, payload), name), "native"
            except (ModelDeclined, BudgetExhausted):
                raise  # otro formato no cambia una negativa ni el tope
            except urllib.error.HTTPError as e:
                if e.code not in _REJECTING_STATUS:
                    raise  # clave, límite de uso o caída: un fallo del proveedor, no del formato
                rejected = True
            except ProviderError:  # vacío, cortado o sin JSON: la segunda llamada puede salir mejor
                pass
        plain = _with_instruction(
            messages, "Reply with ONLY a JSON object that follows this JSON schema: " + _schema_hint(schema)
            + ". No prose, no explanation, no extra text.")
        url, headers, payload = _build(prov, key, model, system, plain, tokens, self.cfg, self.role)
        obj = _json_object(_parse(prov, self._post_counted(prov, model, url, headers, payload)))
        if rejected:  # la segunda llamada sí funcionó: el formato nativo era el problema
            _NATIVE_REJECTED[prov] = time.monotonic() + NATIVE_RETRY_S
        return obj, "fallback"
