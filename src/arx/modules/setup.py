"""Arx · setup — wizard de configuración (lado usuario, consola).

Configura, en orden:
  1) proveedores LLM y orden de fallback (OpenAI → Anthropic → KIMI),
  2) palabra de autorización (se guarda solo su hash),
  3) alcance y fuera-de-límites,
  4) ventana de baseline y presupuesto del motor LLM,
  5) licencia (core/pro/business),
  6) alertas salientes (Telegram / webhook),
  7) respuesta automática (qué hacer con un escaneo; si el modelo puede bloquear cuentas),
  8) programa de mejora (informes de uso anónimos, solo con un «sí»).

Escribe config.json + secrets.json (0600) en el dir de Arx. `arx setup --show`
muestra la configuración actual con los secretos redactados.
"""
from __future__ import annotations

import copy
import os
import sys
import socket
import time

from arx import config, telemetry, totp
from arx.i18n import N_, SUPPORTED, lang, set_lang, tr
from arx.modules import telegram
from arx.modules import baseline as baseline_defaults  # un solo valor de días (W0)

# (proveedor, modelo por defecto). El orden es también el orden de fallback base.
PROVIDERS = [
    ("openai", "gpt-5.4-mini"),
    ("anthropic", "claude-sonnet-5-5"),
    ("kimi", "kimi-k3.1-pro"),
]


# Modelo por papel (0.1.0): uno rápido y económico para clasificar lo leve, el más capaz para decidir lo alto y lo
# crítico (con más razonamiento: engine.REASONING_DEFAULT). Solo donde el proveedor tiene una pareja así y tú no
# elegiste otra cosa; un modelo que no es de esa familia se queda para todo.
ROLE_MODELS = {"kimi": {"kimi-k3.1-pro": {"triage": "kimi-k3.1-pro-highspeed", "decision": "kimi-k3.1-pro",
                                          "critical": "kimi-k3.1-pro"}}}


def _positive_usd(text: str, fallback: float) -> float:
    """02-H1: el tope duro en USD que se escribió; si no es un número positivo, el que había (nunca «sin tope»)."""
    try:
        v = float(str(text).replace(",", ".").strip())
    except ValueError:
        return fallback
    return v if 0.01 <= v <= 100000 else fallback


def _role_models(prev: dict | None, providers: dict, prev_providers: dict | None = None) -> dict:
    """Lo que eligió arx setup para cada papel se rehace si cambias el modelo del proveedor (si no, kimi-k3.1-pro
    seguiría mandando aunque eligieras otro); lo que pusiste tú a mano se queda."""
    out = {role: dict(v) for role, v in (prev or {}).items() if isinstance(v, dict)}
    for prov, model in providers.items():
        old = (prev_providers or {}).get(prov)
        if old and old != model:
            for role, auto in ((ROLE_MODELS.get(prov) or {}).get(old) or {}).items():
                if (out.get(role) or {}).get(prov) == auto:
                    out[role].pop(prov)
        for role, m in ((ROLE_MODELS.get(prov) or {}).get(model) or {}).items():
            out.setdefault(role, {}).setdefault(prov, m)
    return {role: v for role, v in out.items() if v}


# M02: respuestas desde un fichero (`arx setup --answers`), para instalar sin terminal. Cada pregunta tiene un id
# estable; lo que falte toma el valor por defecto, como en el asistente.
_ANSWERS: dict | None = None
_MIGRATION_WORD: str | None = None   # rc14: la palabra ya comprobada, para que el gate adopte las cuentas
_START_OVER = False   # alta12: `--start-over` (o "start_over": true en las respuestas): empezar de nuevo, a la vista
_HAND_OVER = False   # se creó la primera cuenta: se le entrega al gate en marcha al final, con todo escrito


def _hand_over() -> None:
    """La primera cuenta, al gate en marcha: después de escribir la configuración entera, así el gate avala todo lo que
    se contestó (en cualquier orden de gate on · la cuenta · protect on). Si setup se corta antes, no se entrega nada:
    el gate la toma al arrancar, con lo que haya entonces."""
    global _HAND_OVER
    if not _HAND_OVER:
        return
    _HAND_OVER = False
    from arx.modules import selfprotect
    if (warn := selfprotect.adopt_accounts(_MIGRATION_WORD)):   # migración con el gate en marcha
        print("   " + warn)


SECRET_KEYS = ("openai_key", "anthropic_key", "kimi_key", "word", "license_key", "telegram_token", "admin_key")


def load_answers(path: str, key_stdin: bool = False, word_stdin: bool = False) -> dict:
    """Lee el JSON de respuestas. Un fichero con secretos debe ser 0600 (o de solo el dueño); un valor
    «env:NOMBRE» se toma de la variable de entorno; con key_stdin (`--key-stdin`, antes `--word-stdin`), la clave del
    superadmin («admin_key») llega por la entrada estándar."""
    import json
    import stat
    try:
        st = os.stat(path)
        with open(path, encoding="utf-8", newline="\n") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise SystemExit(tr("Cannot read the answers file {path}: {e}", path=path, e=e))
    if not isinstance(data, dict):
        raise SystemExit(tr("The answers file {path} must hold a JSON object", path=path))
    literal_secrets = [k for k in SECRET_KEYS if isinstance(data.get(k), str) and data[k]
                       and not data[k].startswith("env:")]
    if literal_secrets and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SystemExit(tr("{path} holds secrets ({keys}) and others can read it: chmod 600 it",
                            path=path, keys=", ".join(literal_secrets)))
    out = {}
    for k, v in data.items():
        if isinstance(v, str) and v.startswith("env:"):
            v = os.environ.get(v[4:], "")
        out[k] = v
    if key_stdin or word_stdin:   # rc14: la clave del superadmin (antes, la palabra; 07-#9: `--key-stdin`)
        out["admin_key"] = sys.stdin.readline().strip()
    from arx import accounts
    if accounts.load()["accounts"]:
        raise SystemExit(tr("There are Arx accounts already: change settings with  arx config  (it asks an account "
                            "for its key and code). An answers file is for a first install."))
    if out.get("start_over") is not True and (traces := accounts.governed_traces()):
        raise SystemExit(accounts.no_free_first_text(traces))   # alta12: sin nadie que teclee las 12 palabras
    if not (out.get("admin_name") and out.get("admin_key")):
        raise SystemExit(tr("The answers need the superadmin account (\"admin_name\" and \"admin_key\", which can be "
                            "\"env:NAME\")"))
    stored = (config.load_config() or {}).get("auth_word")
    if stored and not config.verify_word(str(out.get("word") or ""), stored):   # migrar: quien sabe la palabra
        raise SystemExit(tr("This server still uses the authorization word: put it in the answers (\"word\") to "
                            "create the superadmin."))
    return out


def _from_answers(key: str | None, default):
    v = _ANSWERS.get(key) if (_ANSWERS is not None and key) else None
    if v is None:
        return default or ""
    if isinstance(v, bool):
        return tr("y") if v else "n"
    return str(v)


def _peer_quota(cfg: dict) -> int:
    from arx.modules import peers
    return peers.settings(cfg)["max_reviews_day"]   # tolera un valor tocado a mano (revisión de la pista Q, HZ#6)


def _ask(prompt: str, default: str | None = None, key: str | None = None) -> str:
    if _ANSWERS is not None:
        v = _from_answers(key, default)
        print(f"{prompt}: {v}")
        return v
    d = f" [{default}]" if default else ""
    try:
        return input(f"{prompt}{d}: ").strip() or (default or "")
    except EOFError:  # entrada cerrada (respuestas por tubería que no llegan a este paso): el valor por defecto
        print()
        return default or ""


def _acc_exist() -> bool:
    from arx import accounts
    return accounts.exist()


def _ask_secret(prompt: str, key: str | None = None) -> str:
    if _ANSWERS is not None:
        v = _from_answers(key, "")
        print(f"{prompt}: {'••••' if v else ''}")
        return v
    return config.read_masked(f"{prompt}: ").strip()


def show() -> int:
    cfg = config.load_config()
    if not cfg:
        print(tr("Arx is not configured yet. Run:  arx setup"))
        return 0
    print(tr("\n▸ Arx configuration"))
    print(f"  lang           {lang()}")
    print(f"  dir            {config.config_dir()}")
    print(tr("  fallback order {v}", v=' → '.join(cfg.get('fallback_order', [])) or tr("(none)")))
    from arx.modules import destkeys
    kept = [p for p in cfg.get("providers", {}) if config.has_api_key(p) and not config.load_secrets().get(p)
            and not os.environ.get(f"ARX_{p.upper()}_API_KEY")]
    for prov, model in cfg.get("providers", {}).items():
        print(tr("  {prov:<12} model {model}  ·  key {v}",
                 prov=prov, model=model, v=tr("kept by Arx's gate") if prov in kept else config.redact(config.get_api_key(prov))))
    print(tr("  auth word      {v}",
             v=tr("configured") if cfg.get('auth_word') else tr("NOT configured")))
    print(tr("  scope          {scope}", scope=cfg.get('scope', tr("(the whole host)"))))
    print(tr("  out-of-bounds  {out_of_bounds}",
             out_of_bounds=cfg.get('out_of_bounds', tr("(none)"))))
    print(tr("  baseline       seals by itself after at least {baseline_days} day(s)",
             baseline_days=cfg.get('baseline_days', baseline_defaults.AUTO_DAYS_DEFAULT)))
    ai = cfg.get("ai") or {}
    from arx.ai import usage as ai_usage
    print(tr("  AI operator    {mode} · soft budget {soft} · hard cap {hard} USD/day",
             mode=tr("shadow mode") if ai.get("shadow", True) is not False else tr("acting within its levels"),
             soft=tr("{n} tokens/day", n=ai["soft_budget_tokens"]) if ai.get("soft_budget_tokens") else tr("none"),
             hard=ai_usage.money(ai_usage.hard_caps(cfg)["usd"])))
    n = cfg.get("notify") or {}
    tg = tr("yes") if n.get("telegram_chat_id") and destkeys.known("notify.telegram_bot_token") else "no"
    print(tr("  alerts         telegram {tg} · webhook {v} · from sev {min_sev}",
             tg=tg, v=tr("yes") if n.get('webhook_url') else 'no', min_sev=n.get('min_sev', 'high')))
    print(tr("  chat control   {v}",
             v=tr("yes, with a one-time code") if n.get('telegram_interactive') else 'no'))
    print(tr("  on a scan      {ip_response}", ip_response=cfg.get('ip_response', 'block')))
    print(tr("  account locks  {v}",
             v='no' if cfg.get('llm_identity_actions') is False else tr("yes, with --enforce (by the account's story)")))
    print(tr("  license        {license_tier}", license_tier=cfg.get('license_tier', 'core')))
    print(tr("  improvement    {v}\n", v=tr("joined") if telemetry.consent(cfg) == "yes" else tr("not joined")))
    return 0


def run(show_only: bool = False, answers: str | None = None, key_stdin: bool = False, word_stdin: bool = False,
        start_over: bool = False) -> int:
    global _ANSWERS, _START_OVER, _HAND_OVER
    if show_only:
        return show()
    _ANSWERS = load_answers(answers, key_stdin or word_stdin) if answers else None
    _START_OVER = bool(start_over or (_ANSWERS or {}).get("start_over") is True)
    try:
        return _run()
    finally:
        _ANSWERS, _START_OVER = None, False
        _HAND_OVER = False


def _reclaim(traces: list[str]) -> int:
    """alta12: este servidor ya tuvo cuentas y accounts.json no las tiene: las 12 palabras del superadmin, ahora, por el
    gate (que guarda su foto). Sin nadie que pueda comprobarlas, solo empezar de nuevo, a la vista (--start-over)."""
    from arx import accounts, accounts_cli
    print(tr("\n⚠ This server already had Arx accounts ({traces}): no first account is created anew.",
             traces=accounts.traces_text(traces)))
    if not accounts.start_installed_gate() or accounts.gate_state() != "rules":
        print(tr("   Nobody here can check the superadmin's 12 words now (no gate holds the photo of the accounts). If you "
                 "are reinstalling and nobody has them:  sudo arx setup --start-over  (critical, told on every channel; "
                 "what was before has no continuity)"))
        return 1
    print(tr("   The superadmin recovers it with its 12 recovery words; Arx's gate checks them."))
    name = _ask(tr("   Superadmin account name"), key="admin_name").strip()
    words = config.read_word(tr("   Its 12 recovery words: "))
    key = accounts_cli._new_key(name)
    if not key:
        return 1
    ok, why, secret, seed = accounts.reclaim(name, words, key)
    if not ok:
        print("   ⚠ " + why)
        return 1
    accounts_cli._finish_enrollment(name, secret, seed)
    print(tr("   ✓ {name} recovered. To change the settings, run  sudo arx setup  again (it asks for the account).",
             name=name))
    return 0


def _superadmin_step(cfg: dict):
    """rc14 · paso 2: el superadmin de Arx (obligatorio). Devuelve la palabra de antes si ya había cuentas o se migra
    (None: no se toca), o False si no se pudo crear. Con cuentas ya creadas, no se pregunta nada."""
    from arx import accounts, accounts_cli
    if accounts.exist():
        print(tr("\n2) Arx accounts: superadmin {o} (manage them with  arx account)", o=accounts.owner() or "?"))
        return None
    print(tr("\n2) Superadmin account  (required: the person responsible for Arx on this server)"))
    print(tr("   Each person who governs Arx has an account with their own security key, an authenticator code "
             "(Google or Microsoft Authenticator) and 12 recovery words. This is the first one."))
    default = os.environ.get("SUDO_USER") or ""
    default = default if accounts.name_problem(default) is None else ""
    for _ in range(5):
        name = _ask(tr("   Account name (3-32: lowercase letters, digits, . - _)"), default, key="admin_name").strip()
        problem = accounts.name_problem(name)
        if not problem:
            break
        print("   ⚠ " + problem)
    else:
        return False
    display = _ask(tr("   Your name as it should appear"), name, key="admin_display")
    if (why := gate_cannot_save()):   # alta12: sin poder guardar su estado, el siguiente arranque no sabría de la cuenta
        print("   ⛔ " + why)
        return False
    say_first_counter()
    if _ANSWERS is not None:
        key = str(_ANSWERS.get("admin_key") or "")
    else:
        key = accounts_cli._new_key(name)
    if not key:
        return False
    # decisión 17 de 0.1.2: en una instalación nueva lo crítico pide una llave (accounts.require_key); las respuestas
    # desatendidas pueden dejarlo apagado de entrada con "require_key": false
    ok, why, secret, seed = accounts.init_superadmin(name, display, key, by="setup", require_key_if_new=(
        (_ANSWERS or {}).get("require_key") is not False), start_over=_START_OVER)
    if not ok:
        print("   ⚠ " + why)
        return False
    if accounts.require_key():
        print("   " + accounts.first_key_text(name))
    global _HAND_OVER
    _HAND_OVER = True   # al gate en marcha, al final: con la configuración entera ya escrita (_hand_over)
    if _ANSWERS is None:
        accounts_cli._finish_enrollment(name, secret, seed)
    else:
        _write_enrollment(name, secret, seed)
    return None


SAVE_FIX = {
    "ENOSPC": N_("free space where Arx keeps its state (df -h /var/lib/arx) and then:  sudo systemctl restart arx-gate"),
    "EDQUOT": N_("free space where Arx keeps its state (df -h /var/lib/arx) and then:  sudo systemctl restart arx-gate"),
    "EROFS": N_("a systemd drop-in leaves /var/lib/arx read-only for arx-gate: look at  systemctl cat arx-gate , remove "
                "it, and then:  sudo systemctl daemon-reload && sudo systemctl restart arx-gate"),
}


def say_first_counter() -> None:
    """alta12: si el gate empezó aquí como una instalación nueva en un TPM que ya tenía contadores, se dice una vez."""
    from arx.modules import selfprotect
    r = selfprotect.ask_gate({"op": "first_counter"})
    if r and r.get("counter"):
        print("   ℹ " + tr("This server's TPM already remembered earlier counters (from another Arx or from another "
                         "program): Arx starts here as a new installation. If nobody uninstalled Arx from this "
                         "server, look into it."))


def gate_cannot_save() -> str | None:
    """alta12: antes de crear la primera cuenta, ¿puede el gate escribir su estado? (si no, al arrancar otra vez no sabría
    de ella). El gate instalado y parado se arranca antes. Sin gate, nada que comprobar. Devuelve por qué no, con la
    orden que lo arregla."""
    from arx import accounts
    from arx.modules import selfprotect
    if not accounts.start_installed_gate():
        return None
    r = selfprotect.ask_gate({"op": "probe_save"})
    if r is None or r.get("ok"):
        return None
    why = str(r.get("why") or "?")
    fix = SAVE_FIX.get(why)
    return tr("Arx's gate cannot write its state in /var/lib/arx ({why}): no account was created.", why=why) + " " + (
        tr(fix) if fix else tr("look at  journalctl -u arx-gate  and then:  sudo systemctl restart arx-gate"))


def _write_enrollment(name: str, secret: str, seed: list) -> None:
    """Instalación desatendida: el alta del autenticador y la semilla, en un fichero 0600 que la persona recoge y borra.
    La cuenta queda «pendiente» hasta su primer código válido."""
    import socket
    path = str((_ANSWERS or {}).get("admin_enroll_file") or (config.config_dir() / f"enroll-{name}.txt"))
    text = (tr("Arx · enrollment of the superadmin {name}. Add the key to your authenticator, keep the 12 words on "
               "paper off the server, then DELETE this file.", name=name) + "\n\n"
            + tr("Authenticator key: {k}", k=secret) + "\n" + totp.uri(secret, f"{name}@{socket.gethostname()}")
            + "\n\n" + tr("Recovery words: {w}", w=" ".join(seed)) + "\n")
    config.write_file(path, text)
    print(tr("   ✓ Superadmin {name} created. Their authenticator key and recovery words are in {path} (0600): hand it "
             "over and delete it.", name=name, path=path))


def can_block() -> bool | None:
    """¿Hay con qué cortar una dirección aquí (nftables, o ufw activo)? None: fuera de Linux no se sabe."""
    if not sys.platform.startswith("linux"):
        return None
    from arx.modules.response import nft
    return nft._nft_available() or nft._ufw_active()


def _merge_secrets(current: dict, before: dict, wizard: dict) -> dict:
    """Lo que hay ahora en disco, con lo que el asistente cambió desde `before` (y sin lo que quitó)."""
    out = dict(current or {})
    for k, v in wizard.items():
        if before.get(k) != v:
            out[k] = v
    for k in before:
        if k not in wizard:
            out.pop(k, None)
    return out


def _hibernate_step(cfg: dict) -> str | None:
    """Un portátil hiberna solo (la tapa, la batería): ¿sin pedir una ventana? Se pregunta una vez; vale cuando se activa la
    autoprotección (coreguard.wanted) y después lo cambia «arx protect hibernate». None: no se pregunta."""
    from arx.modules import coreguard
    asked = "hibernate" in (cfg.get("kernel") if isinstance(cfg.get("kernel"), dict) else {})
    if asked or not coreguard.can_hibernate() or not (coreguard.laptop() or "hibernate" in (_ANSWERS or {})):
        return None
    print(tr("\n   Hibernating writes the memory of this computer to its disk. Arx asks for a window to do it, unless you let "
             "it\n   hibernate by itself (the lid, a low battery): then encrypt its swap."))
    return "allow" if _ask(tr("   Let it hibernate by itself? (y/n)"), "n", key="hibernate").lower() in ("y", "s") else "ask"


def _ask_life(cfg: dict) -> str:
    """0.1.3: por dónde avisa el relevo si este servidor calla. "" = luego (o el relevo está apagado aquí)."""
    from arx.modules import extanchor
    if not extanchor.settings(cfg)["enabled"]:
        return ""
    print(tr("   If this server is stopped or cut off, it cannot tell you itself. The Arx network relay hears it every few "
             "minutes\n   (only hashes and a pseudonymous key: no address, name or content) and tells you if it goes silent.\n"
             "   If you say where, that address and this server's name are kept there too, encrypted, to write you the "
             "message."))
    got = extanchor.offers() or {}
    way = _ask(tr("   Where should it tell you? (an https URL: webhook, ntfy, healthchecks; or telegram; empty = later)")
               if got.get("telegram") else
               tr("   Where should it tell you? (an https URL: webhook, ntfy, healthchecks; empty = later)"),
               "", key="life_alerts").strip()
    if way and not way.startswith("https://") and not (way.lower() == "telegram" and got.get("telegram")):
        print(tr("   ⚠ It must be an https URL. Set it later with:  sudo arx witness alerts"))
        return ""
    return way


def _set_life(way: str) -> None:
    """El canal elegido, cuando el servicio ya está en marcha: lo firma la cuenta, y solo ante una persona."""
    if not way:
        return
    from arx.modules import service, witness_cli
    try:
        if _ANSWERS is None and sys.stdin is not None and sys.stdin.isatty() and service.guarding():
            print(tr("\n▸ Who tells you if this server goes silent"))
            if witness_cli.relay_alerts("telegram" if way.lower() == "telegram" else way,
                                        wait_s=witness_cli._WAIT_LIFE_S) == 0:
                return
    except Exception as e:  # noqa: BLE001 - la configuración ya está guardada
        print(tr("   ⚠ It could not be set now ({e}).", e=type(e).__name__))
    print(tr("\nTo be told if this server goes silent, with Arx running:  sudo arx witness alerts {way}", way=way))


def _run() -> int:

    cfg = config.load_config_disk()
    from arx.modules import destkeys
    store = config.load_secrets()
    start_secrets = copy.deepcopy(store)   # para saber al final qué cambió el asistente (07-#3)
    chosen = _ask("Language / Idioma (en/es)", cfg.get("lang") or lang(), key="lang").lower()
    set_lang(chosen if chosen in SUPPORTED else lang())
    print(tr("\n═ Arx · configuration ═"))
    # rc14: volver a pasar el asistente cambia claves, alcance y canales: una cuenta con «configure» (o, antes de
    # crear el superadmin, la palabra de siempre), ANTES de preguntar nada
    from arx import accounts
    global _MIGRATION_WORD
    _MIGRATION_WORD = str((_ANSWERS or {}).get("word") or "") or None
    if _ANSWERS is None:
        from arx.modules import service
        service.gate_first()   # cuentas de antes y el servicio sin instalar: sin gate no habría quien las comprobara
    if _ANSWERS is None and (accounts.exist() or cfg.get("auth_word")):
        creds = accounts.authorize_creds("configure", "setup")
        if creds is None:
            return 1
        if creds[0] == "word":
            _MIGRATION_WORD = creds[1]
    elif not accounts.exist() and not cfg.get("auth_word") and (traces := accounts.governed_traces(cfg)):
        if not _START_OVER:
            return _reclaim(traces) if _ANSWERS is None else 1
        if (why := accounts.start_over_blocker()):
            print("⛔ " + why)
            return 1
        print(tr("⚠ Starting over: what this server had before ({traces}) will have no continuity. It is recorded as "
                 "critical and told on every channel.", traces=accounts.traces_text(traces)))

    print(tr("\n1) LLM providers  (Enter on the key = skip that provider)"))
    print(tr("   Use a key only for Arx, with a monthly spending limit set at your provider: that limit is the real "
             "cap. Arx counts every token the provider charges (arx ai spend)."))
    providers: dict[str, str] = {}
    for prov, default_model in PROVIDERS:
        key = _ask_secret(tr("   API key for {prov} (empty = skip)", prov=prov), key=f"{prov}_key")
        if key:
            store[prov] = key
        if key or prov in store or destkeys.known(f"ai.{prov}", store):
            providers[prov] = _ask(tr("   Model for {prov}", prov=prov), default_model, key=f"{prov}_model")
    if not providers:
        print(tr("   No providers: Arx defends exactly the same. What would need the model to judge waits for you, and "
                 "findings come without its explanation (add one later:  sudo arx setup)."))
    order = [p for p, _ in PROVIDERS if p in providers]

    auth = _superadmin_step(cfg)
    if auth is False:
        raise SystemExit(tr("No superadmin: setup cancelled, nothing was saved."))

    print(tr("\n3) Scope"))
    scope = _ask(tr("   What Arx defends"), tr("the whole host"), key="scope")
    oob = _ask(tr("   Out of bounds: ports, paths, processes or accounts it must NEVER touch, "
                  "comma-separated (the SSH port is already protected)"), cfg.get("out_of_bounds", tr("(none)")),
               key="out_of_bounds")

    print(tr("\n4) Learning and engine"))
    days = _ask(tr("   Minimum days of learning before Arx seals the baseline by itself"),
                str(cfg.get("baseline_days", baseline_defaults.AUTO_DAYS_DEFAULT)), key="baseline_days")
    ai_prev = cfg.get("ai") or {}
    soft = _ask(tr("   Daily soft budget for the AI operator, in tokens (0 = none; above it only high and critical "
                   "incidents go to the model)"), str(ai_prev.get("soft_budget_tokens") or 0),
                key="ai_soft_budget_tokens")
    from arx.ai import usage as ai_usage
    # 02-H1: el tope duro en USD solo si se conoce el precio de los modelos; sin precio, el que manda es el de tokens
    # (revisor de operación: con OpenAI o Anthropic sin `ai.prices`, los 2 USD no frenaban nada)
    hard_caps = ai_usage.hard_caps(cfg)
    if ai_usage.priced({**cfg, "providers": providers}):   # los proveedores de este asistente, no los de antes
        hard_usd = _ask(tr("   Daily HARD cap for the AI operator, in USD (it also stops at {tok} tokens; the last {r}% "
                           "only for critical incidents; at the cap nothing more goes to the model that day and the "
                           "defense goes on)", tok=hard_caps["tokens"], r=round(hard_caps["reserve"] * 100)),
                        f"{hard_caps['usd']:g}", key="ai_daily_usd")
        hard_tokens = str(hard_caps["tokens"])
    else:
        hard_usd = f"{hard_caps['usd']:g}"
        hard_tokens = _ask(tr("   Daily HARD cap for the AI operator, in tokens (no price is known for your models, so "
                              "the cap in force is this one; the last {r}% only for critical incidents; at the cap "
                              "nothing more goes to the model that day and the defense goes on)",
                              r=round(hard_caps["reserve"] * 100)), str(hard_caps["tokens"]), key="ai_daily_tokens")
    from arx.ai import autonomy
    shadow_now = autonomy.settings(cfg)["shadow"]   # la real: la sombra pudo levantarse sola
    shadow = _ask(tr("   Shadow mode for what is ambiguous: the AI operator records what it would do until its measured "
                     "precision earns acting (what is plainly harm it decides from the start) (y/n)"),
                  "y" if shadow_now else "n", key="ai_shadow").lower()
    if shadow not in ("n", "no") and not shadow_now:
        autonomy.back_to_shadow("setup")   # lo pediste tú: vuelve, y ya no sale sola

    print(tr("\n5) License"))
    tier = _ask("   Tier (core/pro/business)", "core", key="tier").lower()
    if tier in ("pro", "business"):
        key = _ask_secret(tr("   License key (Enter to activate later)"), key="license_key")
        if key:
            import platform

            from arx import __version__
            from arx import license as lic_mod

            try:
                res = lic_mod.activate(key, socket.gethostname(), platform.platform(), __version__)
                if res.get("ok"):
                    lic_mod.validate()
                    et, _ = lic_mod.effective_tier()
                    print(tr("   ✓ License activated on this server · tier {et}", et=et))
                else:
                    store["license_key"] = key
                    print(tr("   ⚠ Could not activate now ({reason}). Saved; retry:  arx license activate  (it "
                             "asks for the key)", reason=res.get('reason')))
            except Exception as e:  # sin conexión, etc.
                store["license_key"] = key
                print(tr("   ⚠ No connection to activate ({e}). Saved; retry:  arx license activate  (it asks for "
                         "the key)", e=e))

    print(tr("\n6) Alerts  (Enter = skip)"))
    notify_cfg = dict(cfg.get("notify") or {})
    print(tr("   Telegram: in the app, talk to @BotFather, send it /newbot and follow its steps. "
             "It will give you a token.\n   Create a bot just for Arx: it is yours, and nobody but "
             "you goes through it."))
    tg_token = _ask_secret(tr("   Telegram bot token (empty = keep/skip)"), key="telegram_token")
    if tg_token and _ANSWERS is not None:  # sin terminal no se espera 90 s a un mensaje: el chat_id va en las respuestas
        store["telegram_bot_token"] = tg_token
    elif tg_token:
        store["telegram_bot_token"] = tg_token
        api = (notify_cfg.get("telegram_api") or telegram.API)   # la API de la configuración (un proxy), o la de siempre
        name = telegram.bot_name(tg_token, base=api)
        if name:
            print(tr("   ✓ Bot @{name}. Send it any message from your phone now (waiting 90 s)…",
                     name=name))
            who: dict = {}
            chat = telegram.detect_chat_id(tg_token, base=api, info=who)
            if chat:
                # T2: quién escribió, y un código a ese chat que hay que teclear aquí: el chat que se queda es el de
                # quien está en esta terminal, no el de quien escribió al bot a la vez
                print(tr("   A message came from {who}.", who=telegram.who_text(who)))
                sent = telegram.send_setup_code(tg_token, chat, base=api)
                sent_at = time.monotonic()
                typed = _ask(tr("   Type the code Arx has just sent to that chat"), "", key="telegram_code") \
                    if sent else ""
                why = telegram.setup_code_problem(sent, typed, time.monotonic() - sent_at)
                if why:
                    print(why)
                if not why:
                    notify_cfg["telegram_chat_id"] = chat
                    print(tr("   ✓ Your chat is {chat}. Only this chat can talk to Arx.", chat=chat))
                    if who.get("type") != "private" and who.get("from_id", "").isdigit() and not _acc_exist():
                        # T1: en un grupo manda una persona; por omisión, quien escribió aquí
                        cfg.setdefault("channels", {})["telegram_people"] = [who["from_id"]]
                        print(tr("   It is a group: only {who} gives orders from it (more people:  sudo arx config "
                                 "set channels.telegram_people <ids>); the alerts go to everyone in it.",
                                 who=who.get("name") or who["from_id"]))
                else:
                    print(tr("   That chat is not kept: type the chat_id by hand."))
            else:
                print(tr("   No message arrived: type the chat_id by hand."))
        else:
            print(tr("   ⚠ Could not check that token now (is it right? is there a connection?). "
                     "Saving it anyway."))
    if tg_token or destkeys.known("notify.telegram_bot_token", store):
        notify_cfg["telegram_chat_id"] = _ask(tr("   Telegram chat_id to alert"),
                                              notify_cfg.get("telegram_chat_id"), key="telegram_chat_id")
        interactive = _ask(tr("   Control Arx from that chat? (query, and authorize with a "
                              "one-time code) (y/n)"),
                           tr("y") if notify_cfg.get("telegram_interactive") else "n",
                           key="telegram_interactive").lower() in ("y", "s")
        notify_cfg["telegram_interactive"] = interactive
        from arx import accounts as _acc
        if interactive and _acc.exist():   # rc14: el chat actúa como una cuenta, con SUS códigos
            # 0.1.2 (decisión a): una cuenta propia del chat, y lo que afloja es una petición que se confirma aparte
            print(tr("   The chat acts as its own subadmin account ({a}): its codes, and only what it may. What loosens "
                     "(unlock, accept, observe, pause, mute) is a request you confirm from somewhere else (sudo arx "
                     "confirm <id>); to make the chat's code enough:  sudo arx config set channels.loosen code",
                     a=_acc.channel_account("telegram") or tr("nobody yet: arx account channel telegram <account>")))
            from arx.modules import confirm as _confirm
            _confirm.mark_told()   # ya se le dijo: el aviso de la actualización no se repite
        # si perdiste el móvil (o el autenticador), «n» aquí te da una clave nueva: la anterior deja de valer
        renew = interactive and not _acc.exist() and bool(store.get("telegram_totp")) and _ask(
            tr("   Keep the key already in your authenticator app? (n = a new one, if you lost it) (y/n)"),
            tr("y"), key="telegram_keep_key").lower() == "n"
        if interactive and not _acc.exist() and (renew or not store.get("telegram_totp")):
            store["telegram_totp"] = totp.new_secret()
            print(tr("   Add this key to your authenticator app (Google Authenticator, Aegis, "
                     "1Password…):"))
            print(f"     {store['telegram_totp']}")
            print(f"     {totp.uri(store['telegram_totp'], socket.gethostname())}")
            print(tr("   This is what Arx will ask for to act from the chat: your word never "
                     "travels through it."))
    notify_cfg["webhook_url"] = _ask(tr("   Webhook URL (Slack/Discord/n8n…)"), notify_cfg.get("webhook_url"),
                                     key="webhook_url")
    notify_cfg["min_sev"] = _ask(tr("   Alert from severity (crit/high/med)"), notify_cfg.get("min_sev", "high"),
                                 key="min_sev")

    life_to = _ask_life(cfg)

    print(tr("\n7) Automatic response  (the unequivocal is always contained; this is about what is only new)"))
    if can_block() is False:
        print(tr("   ⚠ nftables is not installed and ufw is not active: Arx sees and warns, but cannot block an address "
                 "or a port here. Install it:  sudo apt install nftables  (or dnf)"))
    ip_response = _ask(tr("   On a scan: block (cut the IP) or tarpit (throttle it: useful if the "
                          "IP may be shared)"), cfg.get("ip_response", "block"), key="ip_response").lower()
    llm_acts = True
    if providers:
        print(tr("   An account is judged by what it does after logging in. An intrusion the rules confirm is "
                 "contained\n   at once, with or without a model. The AI operator may also lock an account "
                 "whose session\n   behaves like an intruder, within its autonomy levels. Never root, system "
                 "accounts or the\n   last admin account; always with an Unlock button."))
        llm_acts = _ask(tr("   Allow it? (y/n)"), "n" if cfg.get("llm_identity_actions") is False else tr("y"),
                        key="llm_actions").lower() != "n"

    print(tr("\n8) Improvement program  (optional · nothing is sent unless you say yes)"))
    print(tr("   Arx can send an anonymous usage report every few days: version, system, how its "
             "watchers\n   are doing and how much noise it makes. Never host names, IPs, paths, "
             "users, commands or\n   secrets. See it exactly:  arx telemetry show"))
    joined = (cfg.get("telemetry") or {}).get("consent") == "yes"
    join = _ask(tr("   Join? (y/n)"), tr("y") if joined else "n", key="telemetry").lower() in ("y", "s")
    if not join:
        telemetry.forget_state()
    # rc11: la red de Arx por pares. Solo con IA (quien informa y quien juzga la usan); por defecto no
    net_prev = cfg.get("network") if isinstance(cfg.get("network"), dict) else {}
    net_join = net_prev.get("participate") is True
    if providers:
        print(tr("   Arx network (peer jury): report the attackers this server confirms and, when drawn as a juror, "
                 "judge\n   what other Arx report, with your AI and this server's own history. Nothing of this "
                 "server leaves\n   it but the attacker's address, detector codes and sandbox verdicts (and, only if you allow it, the\n   attacker's binaries, encrypted for the jurors); at most {n} reviews a day.  "
                 "See it:  arx network status", n=_peer_quota(cfg)))
        net_join = _ask(tr("   Join the Arx network? (y/n)"), tr("y") if net_join else "n",
                        key="network").lower() in ("y", "s")

    print(tr("\n9) Known vulnerabilities  (public lists: OSV for your distribution, CISA KEV, EPSS; nothing about "
             "this server is sent to them)"))
    vul_prev = cfg.get("vulns") or {}
    vul_on = _ask(tr("   Check every day what is installed here? (y/n)"),
                  tr("y") if vul_prev.get("enabled", True) else "n", key="vulns").lower() in ("y", "s")
    review_now = False
    if providers:
        # C2: con una clave, lo primero que se ofrece es la revisión. Sin terminal, solo si se pide (gasta y envía).
        # «sí» por defecto solo ante una persona en un terminal: gasta y envía (sin terminal, solo si se pide)
        interactive = _ANSWERS is None and sys.stdin is not None and sys.stdin.isatty()
        review_now = _ask(tr("   Security review of this server with your model now? It reads the vulnerabilities, "
                             "what is exposed and what leaks, and proposes fixes; it changes nothing (y/n)"),
                          tr("y") if interactive else "n", key="review_now").lower() in ("y", "s")

    hibernate = _hibernate_step(cfg)

    # rc7, minuto cero: proteger desde ya, sin días de aprendizaje sin defensa. «Sí» por defecto ante una persona, como
    # root y con systemd (sin terminal, solo si se pide: instala un servicio)
    can_start = hasattr(os, "geteuid") and os.geteuid() == 0 and os.path.isdir("/run/systemd/system")
    start_now = False
    if can_start:
        print(tr("\n10) Protection from now on  (first a check that this server is not already compromised; then Arx "
                 "guards it and learns it at the same time, and seals the baseline by itself)"))
        interactive = _ANSWERS is None and sys.stdin is not None and sys.stdin.isatty()
        start_now = _ask(tr("   Start protecting now? (y/n)"), tr("y") if interactive else "n",
                         key="start_now").lower() in ("y", "s")

    if accounts.load()["accounts"]:   # rc14 (B3): con superadmin, la palabra deja de existir y queda la marca
        cfg.pop("auth_word", None)
        auth = None
        disk = config.load_config_disk() or {}
        cfg["accounts_since"] = cfg.get("accounts_since") or disk.get("accounts_since") \
            or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if isinstance(disk.get("accounts"), dict):   # lo que el alta del superadmin dejó (accounts.require_key)
            cfg["accounts"] = {**(cfg.get("accounts") or {}), **disk["accounts"]}
    cfg.update(
        {
            "telemetry": telemetry.decide(join, cfg.get("telemetry")),
            "lang": lang(),
            "ip_response": ip_response if ip_response in ("block", "tarpit") else "block",
            "llm_identity_actions": llm_acts,
            "providers": providers,
            "fallback_order": order,
            **({"auth_word": auth} if auth else {}),
            "scope": scope,
            "out_of_bounds": oob,
            "baseline_days": int(days) if days.isdigit() and 1 <= int(days) <= 60 else baseline_defaults.AUTO_DAYS_DEFAULT,
            "llm_daily_budget": int(cfg.get("llm_daily_budget", 48)),
            "ai": {**ai_prev, "soft_budget_tokens": int(soft) if soft.isdigit() else 0,
                   "daily_usd": _positive_usd(hard_usd, ai_usage.hard_caps(cfg)["usd"]),
                   "daily_tokens": int(hard_tokens) if hard_tokens.isdigit() and int(hard_tokens) >= 10000
                   else ai_usage.hard_caps(cfg)["tokens"],
                   "shadow": shadow not in ("n", "no"),
                   "models": _role_models(ai_prev.get("models"), providers, cfg.get("providers"))},
            "notify": {k: v for k, v in notify_cfg.items() if v},
            "license_tier": tier if tier in ("core", "pro", "business") else "core",
            "vulns": {**(cfg.get("vulns") or {}), "enabled": vul_on},
            "network": {**net_prev, "participate": bool(net_join and providers)},
        }
    )
    if hibernate is not None:
        cfg["kernel"] = {**(cfg["kernel"] if isinstance(cfg.get("kernel"), dict) else {}), "hibernate": hibernate}
    config.save_config(cfg)
    # rc14 (lab de la CI): `store` se cargó al principio; el superadmin escribió su TOTP en secrets.json entre medias.
    # Sin esto, guardar `store` lo borraba y nadie podía entrar. Revisión 0.1.2, 07-#3: lo mismo con CUALQUIER secreto
    # creado durante el asistente (la llave `license_cache_hmac` que crea activar la licencia: sin ella la caché de la
    # licencia parecía manipulada y Pro/Business quedaban negados hasta la validación siguiente). Se relee lo que hay en
    # disco y se le aplica solo lo que el asistente cambió (y lo que quitó).
    config.save_secrets(_merge_secrets(config.load_secrets(), start_secrets, store))
    _hand_over()

    print(tr("\n✓ Configuration saved:"))
    print(f"    {config.config_path()}  (0600)")
    print(f"    {config.secrets_path()}  (0600)")
    if review_now:
        from arx.modules import vulns
        print(tr("\n▸ Security review of this server"))
        try:
            vulns._review_cli(cfg)
        except Exception as e:   # la configuración ya está guardada: la revisión se repite con  arx vulns review
            print(tr("   ⚠ The review could not finish ({e}). Repeat it with:  arx vulns review", e=type(e).__name__))
    elif vul_on and not vul_prev.get("enabled"):
        print(tr("\nThe first vulnerability check runs with the guard within the hour; or now:  arx vulns update"))
    # 0.1.3 (F1): la primera revisión completa, en llano, al terminar (el informe lleva dentro el triaje del minuto cero:
    # lo que encuentre nunca se aprende como normal)
    from arx.modules import report, rootpast
    try:   # 0.1.3 (A20): lo que ya corría como root, dicho antes de empezar a aprender
        rootpast.at_setup()
    except Exception as e:  # noqa: BLE001 - la repite el guardián al arrancar
        print(tr("   ⚠ What was already running could not be looked at ({e}); the guard does it when it starts",
                 e=type(e).__name__))
    if start_now:
        from arx.modules import service
        report.after_setup()
        print(tr("\n▸ Protection"))
        try:
            service.install()
            say_first_counter()
        except Exception as e:  # noqa: BLE001
            print(tr("   ⚠ The service could not be installed ({e}):  arx service install", e=type(e).__name__))
        print(tr("\nArx guards this server from now on: what is unequivocal (an intrusion, ransomware, a reverse "
                 "shell, brute force) is contained already, while it learns what is normal here. See it:  arx status\n"))
        _set_life(life_to)
        _first_key_left()
        return 0
    report.after_setup()
    print(_next_step(can_start))
    _set_life(life_to)
    _first_key_left()
    return 0


def _next_step(can_start: bool) -> str:
    """Lo que toca al acabar: si el servicio ya está de guardia, nada que lanzar encima de él; si no, instalarlo."""
    from arx.modules import service
    if service.guarding():
        return tr("\nArx already guards this server. What you changed applies when the service restarts:  {cmd}  ·  see it "
                  "with:  sudo arx status  ·  sudo arx doctor\n", cmd=service.restart_order())
    if can_start:
        return tr("\nNext step, to protect this server from now on:  sudo arx service install\n")
    return tr("\nNext step:  arx recon\n")


def _first_key_left() -> None:
    """Lo último en pantalla, si falta: la primera llave del superadmin. Lo crítico pide su firma, y sin ella lo primero
    que se quisiera cambiar no se podría."""
    from arx import accounts
    d = accounts.load()
    if d["accounts"] and accounts.require_key() and not any(accounts.keys_of(a) for a in d["accounts"].values()):
        print(tr("One thing left: {name}'s first key. The configuration, the accounts and opening self-protection ask for "
                 "its signature, so enroll it now (a FIDO2 key, or a key file with a passphrase):  sudo arx account key "
                 "add\n", name=accounts.owner() or "?"))
