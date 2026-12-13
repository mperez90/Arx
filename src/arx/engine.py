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

import json
import re
import time
import urllib.error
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


def _http_post(url: str, headers: dict, payload: dict, timeout: int = 180) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={**headers, "Content-Type": "application/json", "User-Agent": f"arx/{__version__}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (URL fija, no input externo)
        return json.loads(r.read().decode())


def _local_url(cfg: dict) -> str:
    url = str(cfg.get("local_url") or LOCAL_DEFAULT_URL)
    if not url.startswith(("http://", "https://")):
        raise ProviderError(tr("local_url must be http(s)"))
    return url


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


class Engine:
    """`role` (0.1.0, E8): «triage» (barato, para clasificar) o «decision» (fuerte, para alto/crítico o duda). Cada
    proveedor puede tener un modelo por papel en `ai.models.<papel>.<proveedor>`; si no, el de `providers`.
    `on_usage(proveedor, modelo, entrada, salida, papel, de_caché)` recibe lo que cobró cada respuesta (contabilidad
    real)."""

    def __init__(self, cfg: dict | None = None, post=_http_post, max_tokens: int = 16000, role: str | None = None,
                 on_usage=None):
        self.cfg = cfg if cfg is not None else config.load_config()
        self._post = post
        self.max_tokens = max_tokens
        self.role = role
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

    def _post_counted(self, prov: str, model: str, url: str, headers: dict, payload: dict) -> dict:
        from arx.ai import health   # B106: lo que el proveedor contestó de verdad, para el doctor y el estado
        try:
            resp = self._post(url, headers, payload)
        except Exception as e:
            health.note_error(prov, model, e)
            raise
        health.note_ok(prov, model)
        inp, out = usage_of(prov, resp)
        cached = min(cached_of(prov, resp), inp)
        self.last = {"provider": prov, "model": model, "input": inp, "output": out, "cached": cached}
        if self.on_usage:
            try:
                self.on_usage(prov, model, inp, out, self.role, cached)
            except Exception:  # noqa: BLE001 - contar nunca tumba una respuesta
                pass
        return resp

    def ask(self, messages: list[dict], system: str | None = None) -> tuple[str, str]:
        """Devuelve (respuesta, proveedor_usado). Lanza ProviderError si todos fallan."""
        errors: list[str] = []
        for prov in self.providers_in_order():
            key = config.get_api_key(prov) or ("" if prov == "local" else None)  # un servidor local puede no pedir clave
            model = self.model_for(prov)
            if key is None or not model:
                errors.append(tr("{prov}: no key or model", prov=prov))
                continue
            try:
                url, headers, payload = _build(prov, key, model, system, messages, self.max_tokens, self.cfg, self.role)
                return _parse(prov, self._post_counted(prov, model, url, headers, payload)), prov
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
                errors.append(tr("{prov}: no key or model", prov=prov))
                continue
            try:
                obj, how = self._json_from(prov, key, model, system, messages, schema, name, tokens)
                return obj, prov, how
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
            except ModelDeclined:
                raise  # otro formato no cambia una negativa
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
