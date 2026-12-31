"""Arx · `arx config` — toda la configuración por consola, con su esquema (rc13)

Hasta rc12, una docena de ajustes (flood.*, recovery.*, ransomware.kernel_brake, el tope de gasto de la IA…) solo se
cambiaban editando /etc/arx/config.json a mano, y algunos ni estaban documentados (auditoría HZ#5/HZ#6 del 12-dic). Aquí
están todos, con su tipo, sus límites, su valor por defecto y una línea de qué hacen:

    arx config                     lo que cambiaste respecto a los valores por defecto
    arx config keys                todas las claves, con su tipo, su valor por defecto y qué hacen
    arx config get <clave>         el valor en vigor (el tuyo o el de por defecto)
    arx config set <clave> <valor> cambiarlo (tu palabra, salvo lo que solo endurece)
    arx config unset <clave>       volver al valor por defecto (tu palabra, salvo que eso endurezca)

Reglas:
  · Solo claves conocidas. Lo que tiene su propio comando (proveedores y claves de IA, la palabra, las alertas, los
    niveles de la IA, la autoprotección, la red de Arx, la consola, los testigos, las exportaciones) se enseña aquí, pero
    se cambia con su comando: así no se salta ninguna de sus comprobaciones.
  · Cambiar la configuración pide tu palabra, salvo los valores que solo endurecen (p. ej. observe_only=false).
  · Cada cambio queda en el registro sellado con el valor anterior y el nuevo.
  · El servicio lee la mayoría de ajustes al arrancar: tras cambiar algo, `sudo systemctl restart arx` (con la
    autoprotección encendida, abre antes la ventana con `arx protect unlock`).
Los secretos (tokens, claves) nunca pasan por aquí.
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import sys

from arx import config
from arx.i18n import tr

_BOOL_TRUE = ("true", "on", "yes", "1", "si", "sí")
_BOOL_FALSE = ("false", "off", "no", "0")


def _d(module: str, name: str, fallback):
    """Un valor por defecto de su módulo (una sola fuente de verdad); si no se puede importar, el de respaldo."""
    try:
        mod = __import__(f"arx.modules.{module}", fromlist=[name])
        return getattr(mod, name)
    except Exception:  # noqa: BLE001
        return fallback


def _schema() -> dict[str, dict]:
    """clave → {type, default, choices|min|max, harden (valores que solo endurecen), doc}."""
    flood = _d("flood", "DEFAULTS", {})
    limits = _d("flood", "LIMITS", {})
    s: dict[str, dict] = {
        "observe_only": {"type": "bool", "default": False, "harden": [False],
                         "doc": tr("test mode: nothing automatic at all, not even what is unequivocal")},
        # 0.1.2 (01-M2): lo que afloja pedido desde Telegram o la consola, ¿se confirma por otro camino (confirm) o
        # basta el código del canal (code, lo de antes)? Volver a «code» afloja: pide una cuenta
        "accounts.require_key": {"type": "bool", "default": False, "harden": [True],
                                 "doc": tr("what is critical needs the signature of a key for every account (an account "
                                           "without a key then does nothing critical; on for a new install)")},
        "accounts.unusual_visit": {
            "type": "choice", "choices": ["book", "ask", "hold"], "default": "book", "harden": ["hold"],
            "doc": tr("an account that enters as always and does what it never did, as root or being one that "
                      "administers: keep it in its history (book), ask on the channels too (ask), or also freeze its "
                      "sessions if nobody answers in 5 minutes (hold, with --enforce)")},
        "channels.loosen": {"type": "choice", "choices": ["confirm", "code"], "default": "confirm",
                            "harden": ["confirm"],
                            "doc": tr("what loosens, asked from Telegram or the console: confirmed from somewhere else "
                                      "(confirm) or done with the channel's code alone (code)")},
        # T1: sin cuentas de Arx, quién puede dar órdenes desde el chat de Telegram si es un grupo (sus ids de
        # usuario). Añadir a alguien afloja: pide tu palabra; quitar a todos endurece. Con cuentas, cada persona con la
        # suya: arx account channel telegram <cuenta> --person <id>
        "channels.telegram_people": {"type": "ids", "default": [], "harden": [[]],
                                     "doc": tr("without Arx accounts, the Telegram user ids that may give orders when "
                                               "the alerts chat is a group (comma-separated); a private chat needs "
                                               "nothing here")},
        "autonomy.mode": {"type": "choice", "choices": ["autonomous", "assisted"], "default": "autonomous",
                          "harden": ["autonomous"],
                          "doc": tr("a confirmed intrusion: contained at once (autonomous) or after asking you (assisted)")},
        "autonomy.decide_after_s": {"type": "int", "min": 0, "max": 3600, "default": _d("intrusion", "DECIDE_AFTER_S", 60),
                                    "doc": tr("seconds Arx waits for you before deciding a held process on its own")},
        "flood.enabled": {"type": "bool", "default": True, "harden": [True],
                          "doc": tr("protection against connection floods")},
        "flood.allow": {"type": "cidrs", "default": [], "harden": [],
                        "doc": tr("networks the flood protection never limits (comma-separated CIDRs)")},
        # 0.1.2 · contención-identidad (verificación S-N5, O-N3): redes de balanceadores o proxies; un escaneo que
        # llega de ellas solo se avisa. Añadir afloja: pide tu cuenta
        "load_balancers": {"type": "cidrs", "default": [], "harden": [],
                           "doc": tr("load balancer or proxy networks: a scan from them is only reported (comma-separated CIDRs)")},
        # 0.1.2 · lim-red (L2-9): puertos públicos; lo nuevo hacia ellos pasa aunque su origen esté en el set de un
        # escaneo (solo SYN, falsificable). Añadir afloja: pide tu cuenta
        "public_ports": {"type": "ports", "default": [], "harden": [],
                         "doc": tr("public ports: a scan (forgeable SYNs) never cuts new connections to them "
                                   "(comma-separated; the ones many networks reach are found by themselves)")},
        "ransomware.kernel_brake": {"type": "choice", "choices": ["auto", "off"], "default": "auto", "harden": ["auto"],
                                    "doc": tr("the kernel brake that denies an encryptor any write (bpf-lsm)")},
        "ransomware.burst": {"type": "choice", "choices": ["auto", "off"], "default": "auto", "harden": ["auto"],
                             "doc": tr("whoever rewrites or deletes many files in a row waits until Arx has looked (bpf-lsm)")},
        "ransomware.canaries": {"type": "bool", "default": True, "harden": [True],
                                "doc": tr("bait files an encryptor finds first")},
        "ransomware.canary_max_dirs": {"type": "int", "min": 10, "max": 5000,
                                       "default": _d("ransomcanary", "MAX_DIRS", 500),
                                       "doc": tr("at most this many directories get a bait file")},
        "ransomware.roots": {"type": "paths", "default": [],
                             "doc": tr("extra data folders to watch against ransomware (comma-separated)")},
        "recovery.enabled": {"type": "bool", "default": True, "harden": [True],
                             "doc": tr("hourly versions of the data folders, to recover what ransomware encrypted")},
        "recovery.copies": {"type": "bool", "default": True, "harden": [True],
                            "doc": tr("protected copies where the filesystem has no snapshots")},
        "recovery.copies_max_gb": {"type": "float", "min": 0, "max": 100000,
                                   "default": _d("recovery", "COPIES_MAX_GB", 20),
                                   "doc": tr("disk budget for those copies, in GB (never more than 10 % of the disk)")},
        "ports.bind_trace": {"type": "choice", "choices": ["on", "off"], "default": "on", "harden": ["on"],
                             "doc": tr("see in the kernel which program opens each listening port")},
        # 0.1.2 · cobertura-kernel: aflojarlo, además, pide la ventana de una cuenta (arx protect modules unlock)
        "kernel.guard": {"type": "choice", "choices": ["enforce", "observe", "off"], "default": "enforce",
                         "harden": ["enforce"],
                         "doc": tr("the kernel refuses becoming root or taking a group with an abused capability, from "
                                   "sessions that do not administer and from services (bpf-lsm); reading the memory "
                                   "of sshd or sudo, writing a mounted disk and using another person's SSH agent are "
                                   "recorded")},
        # 0.1.2 (bloque 11): también negar memoria, discos montados y agentes a quien no administra; por defecto no
        "kernel.strict": {"type": "bool", "default": False,
                          "doc": tr("with kernel.guard enforce, also refuse reading the memory of sshd or sudo, writing "
                                    "a mounted disk and using another person's SSH agent to sessions that do not "
                                    "administer")},
        # 0.1.3 · poderes: aflojarlo pide la misma ventana que kernel.guard
        "kernel.autoload": {"type": "choice", "choices": ["enforce", "observe"], "default": "enforce", "harden": ["enforce"],
                            "doc": tr("refuse, to services and to sessions that do not administer, the socket families and "
                                      "the kernel modules loaded on demand that nothing here used in the first 14 days")},
        # 0.1.2: el proxy de las conexiones de Arx, en un drop-in suyo (service.PROXY_DROPIN); vacío, sin proxy. Cambiarlo
        # pide la cuenta, como cualquier clave que no solo endurece
        "network.proxy": {"type": "proxy", "default": "",
                          "doc": tr("the proxy of Arx's own connections (http://host:port or https://host:port, without "
                                    "user and password); empty: none")},
        "crowdsec.lapi": {"type": "str", "default": _d("crowdsec", "DEFAULT_LAPI", "http://127.0.0.1:8080"),
                          "doc": tr("address of the CrowdSec API whose decisions Arx applies")},
        "crowdsec.poll_s": {"type": "float", "min": 5, "max": 3600, "default": _d("crowdsec", "POLL_S", 10.0),
                            "doc": tr("seconds between two reads of the CrowdSec decisions")},
        "crowdsec.off": {"type": "bool", "default": False, "harden": [],
                         "doc": tr("stop applying CrowdSec decisions (the key stays saved)")},
        "ai.pending": {"type": "choice", "choices": ["auto", "shadow", "off"], "default": "auto",
                       "doc": tr("the AI decides what has waited hours for you (auto), only reports (shadow) or nothing (off)")},
        "ai.pending_after_h": {"type": "float", "min": 1, "max": 168, "default": 6,
                               "doc": tr("hours something waits for you before the AI looks at it")},
        "ai.shadow_auto": {"type": "bool", "default": True, "harden": [False],
                           "doc": tr("the AI operator may leave the shadow by itself when its measured precision earns it")},
        "ai.deliberation": {"type": "bool", "default": False, "harden": [True],
                            "doc": tr("high and critical incidents also go to a second model; if they disagree, you are asked")},
        "ai.anonymize": {"type": "bool", "default": False, "harden": [True],
                         "doc": tr("account names, host name and internal IPs go to the model as tokens")},
        "ai.soft_budget_usd": {"type": "float", "min": 0, "max": 100000, "default": None,
                               "doc": tr("daily soft cap in USD: above it, low and medium incidents do not go to the model")},
        "ai.soft_budget_tokens": {"type": "int", "min": 0, "max": 10 ** 10, "default": None,
                                  "doc": tr("the same soft cap, in tokens a day")},
        # 0.1.2 · 02-H1: el tope DURO (no se puede quitar; se sube). Lo agotado no sale al modelo; la defensa sigue
        "ai.daily_usd": {"type": "float", "min": 0.01, "max": 100000, "default": _usage_default("usd", 2.0),
                         "doc": tr("hard daily cap of the AI operator in USD (models with a known price); the last "
                                   "part is kept for critical incidents")},
        "ai.daily_tokens": {"type": "int", "min": 10000, "max": 10 ** 12, "default": _usage_default("tokens", 2000000),
                            "doc": tr("the same hard cap in tokens a day (every model, also those without a price)")},
        "ai.daily_calls": {"type": "int", "min": 10, "max": 10 ** 6, "default": _usage_default("calls", 400),
                           "doc": tr("the same hard cap in queries to the model a day")},
        "ai.critical_reserve": {"type": "float", "min": 0, "max": 0.9, "default": 0.2,
                                "doc": tr("share of each daily cap that only critical incidents can use")},
        "ai.steps_per_hour": {"type": "int", "min": 1, "max": 10000, "default": _ai_op_default("STEPS_PER_HOUR", 60),
                              "doc": tr("at most this many queries of the AI operator an hour")},
        "ai.serious_per_batch": {"type": "int", "min": 1, "max": 100, "default": 3,
                                 "doc": tr("high and critical incidents of one batch that go to the AI operator; the "
                                           "rest are alerted without it")},
        "ai.local_insecure_http": {"type": "bool", "default": False, "harden": [False],
                                   "doc": tr("allow the local model on another machine over plain http (whoever is in "
                                             "between reads and writes what the model sees and says)")},
        "ai.max_actions_per_hour": {"type": "int", "min": 0, "max": 100,
                                    "default": _ai_default("MAX_ACTIONS_PER_HOUR", 10),
                                    "doc": tr("at most this many automatic actions of the AI operator per hour")},
        "llm_daily_budget": {"type": "int", "min": 0, "max": 10000, "default": _d("guard", "LLM_DAILY_BUDGET", 48),
                             "doc": tr("at most this many incident queries to the model a day")},
        "log_keep_files": {"type": "int", "min": 1, "max": 240, "default": _d("logchain", "ROTATE_KEEP", 12),
                           "doc": tr("set-aside incident log files kept (the log rotates itself, sealed)")},
        "log_keep_days": {"type": "int", "min": 0, "max": 3650, "default": 0,
                          "doc": tr("days a set-aside incident log file is kept; 0 removes none because of its age")},
        "log_keep_compact_mb": {"type": "int", "min": 0, "max": 65536,   # 0.1.2 · lim-confianza (L3-7)
                                "default": _d("logchain", "COMPACT_KEEP_BYTES", 256 << 20) // (1 << 20),
                                "doc": tr("MiB of compacted incident log files kept (the serious incidents of old "
                                          "files); 0 removes old files whole, as before 0.1.2")},
        "protect.tpm_strict": {"type": "bool", "default": False, "harden": [True],   # tercera revisión de L3 (T1)
                               "doc": tr("the kernel denies the TPM to whatever is neither Arx nor a known TPM user "
                                         "(systemd, crypttab, tpm2-abrmd…); off, it is only warned (arx doctor lists "
                                         "the other TPM users here)")},
        "protect.slice_writer": {"type": "choice", "choices": ["auto", "kubelet", "none"], "default": "auto",
                                 "harden": ["none"],   # revisión N1 de rendimiento2
                                 "doc": tr("who writes memory.max and pids.max of system.slice outside systemd: auto (a "
                                           "real kubelet with the cgroupfs driver), kubelet (said here) or none; those "
                                           "two are then warned about instead of put back and guarded in the kernel")},
        "pkgseal.snapshot": {"type": "bool", "default": False,   # revisión de L3 (R9): opción explícita (privacidad)
                             "doc": tr("check package versions that no signed index keeps any more against the "
                                       "distribution's archives (snapshot.debian.org, Launchpad, snapshot.ubuntu.com); "
                                       "those services learn which versions this server runs")},
        "log.public_anchor": {"type": "bool", "default": True, "harden": [True],   # 0.1.2 · lim-confianza (L3-2)
                              "doc": tr("anchor the public key of the incident log's seal off this server, at the Arx "
                                        "network relay (only hashes leave; whoever takes this server later cannot "
                                        "rewrite what was certified)")},
        "llm_min_interval_s": {"type": "int", "min": 0, "max": 3600, "default": _d("guard", "LLM_MIN_INTERVAL_S", 300),
                               "doc": tr("what is new within this many seconds goes to the model in one query")},
        "llm_lock_min_confidence": {"type": "int", "min": 0, "max": 100,
                                    "default": _d("response", "LLM_LOCK_MIN_CONFIDENCE", 70),
                                    "doc": tr("confidence the model needs before Arx locks an account on its word")},
        "network.max_reviews_day": {"type": "int", "min": 0, "max": 100, "default": _d("peers", "MAX_REVIEWS_DAY", 10),
                                    "doc": tr("at most this many reviews a day for the Arx network (as a juror)")},
        "network.share_samples": {"type": "choice", "choices": list(_d("peers", "SHARE", ("off", "elf", "all"))),
                                  "default": "elf", "harden": ["off"],
                                  "doc": tr("which quarantined samples a report shares, encrypted, with its jurors")},
        "network.attest": {"type": "choice", "choices": ["auto", "off"], "default": "auto",
                           "doc": tr("send the cloud's signed proof of this instance (verified node) when there is one")},
        "remote.local_nets": {"type": "cidrs", "default": [],
                              "doc": tr("networks that count as inside the server's network for arx remote (besides its own)")},
        "remote.breakglass_delay_min": {"type": "int", "min": 5, "max": 240, "default": 15,
                                        "doc": tr("minutes a sensitive change requested from outside waits, so you can cancel it")},
        # 0.1.2 (03-H11): la evidencia no llena el disco
        # 0.1.3 (F2): the per-account action log
        "actions.enabled": {"type": "bool", "default": True, "harden": [True],
                            "doc": tr("record what each account does on the server (arx users actions)")},
        "actions.retention_days": {"type": "int", "min": 7, "max": 3650,
                                   "default": _d("actionlog", "RETENTION_DAYS", 90),
                                   "doc": tr("days the account action log keeps; Arx reminds you every 8 days and "
                                             "asks before deleting")},
        "actions.max_mb": {"type": "int", "min": 16, "max": 65536, "default": _d("actionlog", "MAX_MB", 256),
                           "doc": tr("size cap of the account action log (MiB): past it, the low-value lines go "
                                     "first, then what reached its retention")},
        # 0.1.3 (F4): reverting what an account did
        "revert.double_approval": {"type": "bool", "default": False, "harden": [True],
                                   "doc": tr("removing a package or creating an account again, when reverting what an "
                                             "account did, needs a second Arx account to approve it")},
        "vault.quota_mb": {"type": "int", "min": 64, "max": 1 << 20, "default": _d("response", "VAULT_QUOTA_MB", 2048),
                           "doc": tr("space Arx's vault may use for evidence, in MB (the backups of watched files "
                                     "do not count)")},
        "vault.max_file_mb": {"type": "int", "min": 1, "max": 1024,
                              "default": _d("response", "VAULT_FILE_MAX_MB", 64),
                              "doc": tr("largest file (by the space it really takes) Arx copies to the vault, in MB; "
                                        "above it, only its hash, and what had to be removed is neutralized in place")},
    }
    for k, (lo, hi) in limits.items():
        s[f"flood.{k}"] = {"type": "int", "min": lo, "max": hi, "default": flood.get(k),
                           "doc": tr("flood protection threshold: {k}", k=k)}
    return dict(sorted(s.items()))


def _usage_default(dim: str, fallback):
    try:
        from arx.ai import usage
        return usage.HARD_DEFAULTS[dim]
    except Exception:  # noqa: BLE001
        return fallback


def _ai_op_default(name: str, fallback):
    try:
        from arx.ai import operator
        return getattr(operator, name)
    except Exception:  # noqa: BLE001
        return fallback


def _ai_default(name: str, fallback):
    try:
        from arx.ai import autonomy
        return getattr(autonomy, name)
    except Exception:  # noqa: BLE001
        return fallback


# Lo que tiene su propio comando: aquí se enseña, pero se cambia con él
OWN_COMMAND = {
    "providers": "arx ai key set|remove <provider>",
    "auth_word": "arx setup",
    "alerts": "arx setup",
    "telegram": "arx setup",
    "ai.level": "arx ai level high=3 …",
    "ai.shadow": "arx ai shadow on|off",
    "ai.models": "arx setup (or arx ai key set <provider> --model …)",
    "protect": "arx protect on|unlock|lock",
    "network.participate": "arx network join|leave",
    "telemetry": "arx telemetry enable|disable",
    "console": "arx console …",
    "witness": "arx witness add|remove",
    "export": "arx export add|remove",
}


def _get(cfg: dict, key: str):
    o = cfg
    for part in key.split("."):
        if not isinstance(o, dict) or part not in o:
            return None, False
        o = o[part]
    return o, True


def _set(cfg: dict, key: str, value) -> None:
    *path, last = key.split(".")
    o = cfg
    for part in path:
        if not isinstance(o.get(part), dict):
            o[part] = {}
        o = o[part]
    o[last] = value


def _unset(cfg: dict, key: str) -> None:
    *path, last = key.split(".")
    o = cfg
    for part in path:
        o = o.get(part)
        if not isinstance(o, dict):
            return
    o.pop(last, None)


def parse(spec: dict, raw: str):
    """El valor escrito, con el tipo de la clave; ValueError con el motivo si no vale."""
    t, v = spec["type"], str(raw).strip()
    if t == "bool":
        if v.lower() in _BOOL_TRUE:
            return True
        if v.lower() in _BOOL_FALSE:
            return False
        raise ValueError(tr("say true or false (on/off, yes/no)"))
    if t == "choice":
        if v not in spec["choices"]:
            raise ValueError(tr("one of: {c}", c=", ".join(spec["choices"])))
        return v
    if t in ("int", "float"):
        try:
            n = int(v) if t == "int" else float(v.replace(",", "."))
        except ValueError:
            raise ValueError(tr("a number")) from None
        if ("min" in spec and n < spec["min"]) or ("max" in spec and n > spec["max"]):
            raise ValueError(tr("between {lo} and {hi}", lo=spec.get("min"), hi=spec.get("max")))
        return n
    if t == "cidrs":
        out = []
        for part in [p.strip() for p in v.split(",") if p.strip()]:
            try:
                out.append(str(ipaddress.ip_network(part, strict=False)))
            except ValueError:
                raise ValueError(tr("{p} is not a network (CIDR)", p=part)) from None
        return out
    if t == "ids":   # T1: ids de usuario de Telegram
        out = []
        for part in [p.strip() for p in v.split(",") if p.strip()]:
            if not (part.isdigit() and 0 < int(part) and len(part) <= 20):
                raise ValueError(tr("{p} is not a Telegram user id (only digits)", p=part))
            from arx.modules import telegram
            if telegram.service_id(part):
                raise ValueError(tr("{p} is a Telegram service account (an anonymous administrator, a channel or "
                                    "Telegram itself), not a person: it never gives orders to Arx", p=part))
            out.append(part)
        return sorted(set(out), key=int)
    if t == "ports":
        out = []
        for part in [p.strip() for p in v.split(",") if p.strip()]:
            if not part.isdigit() or not 0 < int(part) < 65536:
                raise ValueError(tr("{p} is not a port (1-65535)", p=part))
            out.append(int(part))
        return sorted(set(out))
    if t == "proxy":
        if v in ("", "none", "off"):
            return ""
        from arx.modules import service
        why = service.proxy_url_problem(v)
        if why is not None:
            raise ValueError(why)
        return v.rstrip("/")
    if t == "paths":
        out = [p.strip() for p in v.split(",") if p.strip()]
        bad = [p for p in out if not p.startswith("/")]
        if bad:
            raise ValueError(tr("absolute paths only: {p}", p=bad[0]))
        return out
    if len(v) > 300 or any(ord(ch) < 32 for ch in v):
        raise ValueError(tr("too long or with control characters"))
    return v


def _show(v) -> str:
    if v is None:
        return "—"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return ", ".join(str(x) for x in v) or "—"
    return str(v)


def _hardens(spec: dict, new) -> bool:
    return new in (spec.get("harden") or [])


def _word_ok(cfg: dict, key: str = "", value=None) -> bool:
    """rc14: una cuenta con «configure», su clave y su código (sin cuentas todavía, la palabra de siempre). Verificación
    S5/C7: la acción nombra la clave y el valor; el gate solo da por buena la configuración que cambia eso."""
    from arx import accounts
    return accounts.authorize("configure", f"config set {key} {_show(value)}" if key else "config") is not None


def change(key: str, raw: str | None, by: str = "cli", word_ok=None) -> tuple[bool, str]:
    """Cambia (o con `raw` None, vuelve al valor por defecto) una clave conocida. Pide la palabra si afloja. La usan la
    CLI y `arx remote`."""
    from arx.modules import response
    schema = _schema()
    if key not in schema:
        own = next((cmd for k, cmd in OWN_COMMAND.items() if key == k or key.startswith(k + ".")), None)
        return False, tr("{key} is changed with its own command: {cmd}", key=key, cmd=own) if own else \
            tr("unknown key {key}: list them with  arx config keys", key=key)
    spec = schema[key]
    try:
        new = spec["default"] if raw is None else parse(spec, raw)
    except ValueError as e:
        return False, tr("{key}: {why}", key=key, why=str(e))
    cfg = config.load_config_disk()
    old, present = _get(cfg, key)
    if present and old == new and raw is not None:
        return True, tr("{key} was already {v}", key=key, v=_show(new))
    if key == "accounts.require_key" and new is True:
        from arx import accounts
        if (names := accounts.keyless()):
            # verificación O-N2: activarlo con cuentas críticas sin llave las dejaba fuera de lo crítico
            return False, tr("accounts.require_key cannot be turned on while {names} have no key: each of them first:  "
                             "sudo arx account key add", names=", ".join(names))
    if key == "actions.max_mb" and isinstance(new, int):
        # 0.1.3 (F2 review): lowering the cap below what the log takes would take lines out at once, with no choice:
        # what goes is chosen apart (arx users expired), never by a setting
        from arx.modules import actionlog
        used = actionlog.used_bytes()
        if (new << 20) < used:
            return False, tr("actions.max_mb {n} is less than what the account action log takes now ({mb} MiB): it "
                             "would take lines out at once. First choose what goes with  arx users expired  (what "
                             "reached its retention), or set at least {least}", n=new, mb=round(used / (1 << 20), 1),
                             least=-(-used // (1 << 20)))
    if not _hardens(spec, new) and not (word_ok or (lambda: _word_ok(cfg, key, new)))():
        return False, tr("nothing was changed")
    cfg = config.load_config_disk()   # tras la palabra: otro pudo cambiarla mientras tanto
    cur = copy.deepcopy(cfg)
    if raw is None:
        _unset(cfg, key)
    else:
        _set(cfg, key, new)
    from arx import accounts
    accounts.last_announced("config", forget=True)
    try:
        config.save_config(cfg)
    except config.LockTimeout as e:
        return False, str(e)
    said = accounts.last_announced("config")
    if (said or {}).get("why") == "stale":
        # Y1: el gate no lo tomó porque el disco ya no lo tiene (otro lo volvió a cambiar justo después)
        return False, tr("config.json changed again right after it was written and {key} is no longer there: nothing "
                         "was changed. Run it again", key=key)
    ok, why = _taken(cur, cfg)
    if not ok:
        return False, why
    response.record({"kind": "config_changed", "sev": "info" if _hardens(spec, new) else "med", "key": key,
                     "old": old if present else None, "new": new if raw is not None else None, "by": str(by)[:40],
                     "detail": tr("setting {key}: {old} → {new} (by {by})", key=key,
                                  old=_show(old if present else spec["default"]), new=_show(new), by=str(by)[:40])})
    from arx.modules import service
    if key == "network.proxy" and not service.write_proxy_dropin(new or None):
        return False, tr("{key} saved, but the drop-in of the proxy in Arx's unit could not be written: run  sudo arx "
                         "service refresh-maintenance", key=key)
    return True, tr("✓ {key} = {v}. It applies when the service restarts:  {cmd}", key=key, v=_show(new),
                    cmd=service.restart_order())


def official_save(new: dict, action: str, asked: bool = False, perm: str = "configure") -> tuple[bool, str]:
    """Lo que una orden oficial escribe en config.json. Lo que solo endurece o es contabilidad, sin más; lo demás, con
    una cuenta con `perm` (sin cuentas todavía: créala primero; `asked`: la orden ya la pidió). Y donde manda el gate, lo
    tiene que tomar: si no lo toma, se deja como estaba y se dice por qué; nunca un ✓ de lo que no vale. `new` sale de
    config.load_config_disk(), y lo de antes que se vuelve a poner también: el fichero, no lo que está en vigor."""
    from arx import accounts
    from arx.modules import selfprotect
    cur = config.load_config_disk() or {}
    if not asked and selfprotect.config_suspicious(cur, new) and accounts.authorize(perm, action) is None:
        return False, tr("nothing was changed")
    accounts.last_announced("config", forget=True)
    try:
        config.save_config(new)
    except config.LockTimeout as e:
        return False, str(e)
    return _taken(cur, new)


def _taken(cur: dict, new: dict) -> tuple[bool, str]:
    """Lo que esta orden acaba de escribir (`new`, en lugar de `cur`), ¿lo tomó el gate? Si lo negó, o si manda y no
    contesta, el fichero vuelve a ser el de antes: al volver, el gate sigue con lo que tenía avalado y dejaría fuera lo
    que afloja. Lo que solo endurece lo toma al arrancar: se queda escrito y se dice."""
    from arx import accounts
    from arx.modules import selfprotect
    r = accounts.last_announced("config")
    if r is None:
        loosens = bool(selfprotect.config_suspicious(cur, new))
        if not accounts.gate_silent():
            if not (loosens and accounts.gate_was_ruling()):
                return True, ""         # sin gate con cuentas; o lo que endurece, que el gate toma en su repaso
            r = accounts.announce("config")
        if r is None and not loosens:
            print(tr("⚠ Arx's gate is not answering: the change is written, and the gate takes it when it is back. Fix:  "
                     "{cmd}", cmd=accounts.gate_fix()), file=sys.stderr)
            return True, ""
    if r is None or (not r.get("ok") and not _only_others_held(r, cur, new)):
        if r is None or r.get("why") != "stale":   # con «stale», lo que hay ya es de otro: no se pisa
            try:
                with accounts.unannounced():   # el fichero de antes, sin anunciarlo: no es un cambio de quien lo pide
                    config.save_config(cur)
            except config.LockTimeout as e:
                return False, tr("Arx's gate did not take the change, and the file could not be put back as it was ({e}): "
                                 "the gate goes on with what it had. Repeat the command", e=e)
        if r is None:
            return False, tr("Arx's gate stopped answering before taking the change: nothing was changed. Fix it and "
                             "repeat the command:  {cmd}", cmd=accounts.gate_fix())
        if r.get("custody"):           # hay ficheros en custodia: faltan las dos firmas, y ya se pidieron
            from arx.modules import custody
            return False, custody.hold_text(r["custody"])
        return False, tr("Arx's gate did not take the change ({why}): nothing was changed", why=r.get("why") or "?")
    return True, ""


def _only_others_held(reply: dict, cur: dict, new: dict) -> bool:
    """¿Tomó el gate lo de esta orden y dejó fuera solo otras claves (lo del disco que nadie avaló, que el aviso de
    accounts._tell_held ya dijo)? Entonces lo de la orden vale y el fichero se queda como está: nada se lleva por
    delante lo que había. Lo que solo endurece no necesita el pase de nadie: que no lo haya no lo deja fuera."""
    from arx.modules import selfprotect
    if reply.get("why") != "grant":
        return False
    held, mine = set(map(str, reply.get("held") or [])), set(selfprotect.config_suspicious(cur, new))
    return not mine or (bool(held) and not held & mine)


def tree_budget(path: str, raw: str, by: str = "cli", word_ok=None) -> tuple[bool, str]:
    """El presupuesto propio de un árbol valioso (kernel.valuable.trees): un número, o «auto» para que vuelva a lo
    aprendido. Subirlo (o quitarlo) pide tu cuenta; bajarlo, no."""
    from arx.modules import kshield, response
    path = path.rstrip("/") or "/"
    if not path.startswith("/"):
        return False, tr("absolute paths only: {p}", p=path)
    cfg = config.load_config_disk() or {}
    trees = list((((cfg.get("kernel") or {}).get("valuable") or {}).get("trees")) or [])
    names = [(t.get("path") if isinstance(t, dict) else t) for t in trees]
    if path not in [str(n).rstrip("/") or "/" for n in names]:
        return False, tr("{p} is not a valuable tree (kernel.valuable.trees)", p=path)
    i = [str(n).rstrip("/") or "/" for n in names].index(path)
    old = trees[i].get("budget") if isinstance(trees[i], dict) else None
    if raw == "auto":
        new = None
    else:
        try:
            new = max(10, min(kshield.VT_BUDGET_MAX, int(raw)))
        except ValueError:
            return False, tr("{v} is not a number (or auto)", v=raw)
    if new == old:
        return True, tr("{p} already has that budget", p=path)
    hardens = new is not None and old is not None and new < int(old)
    action = f"config set kernel.valuable.trees[{path}].budget"
    if not hardens and not (word_ok or (lambda: _word_ok(cfg, action[len("config set "):], new)))():
        return False, tr("nothing was changed")
    cfg = config.load_config_disk() or {}   # tras la cuenta: otro pudo cambiarla mientras tanto
    trees = list((((cfg.get("kernel") or {}).get("valuable") or {}).get("trees")) or [])
    names = [str(t.get("path") if isinstance(t, dict) else t).rstrip("/") or "/" for t in trees]
    if path not in names:
        return False, tr("{p} is not a valuable tree (kernel.valuable.trees)", p=path)
    i = names.index(path)
    entry = {"path": trees[i].get("path") if isinstance(trees[i], dict) else trees[i]}
    if new is not None:
        entry["budget"] = new
    trees[i] = entry if new is not None else entry["path"]
    cfg.setdefault("kernel", {}).setdefault("valuable", {})["trees"] = trees
    ok, why = official_save(cfg, action, asked=True)   # bajarlo no pide cuenta; lo demás ya la pidió
    if not ok:
        return False, why
    response.record({"kind": "config_changed", "sev": "info" if hardens else "med",
                     "key": f"kernel.valuable.trees[{path}].budget", "old": old, "new": new, "by": str(by)[:40],
                     "detail": tr("budget of the valuable tree {p}: {old} → {new} (by {by})", p=path,
                                  old=_show(old) if old is not None else tr("learned"),
                                  new=_show(new) if new is not None else tr("learned"), by=str(by)[:40])})
    return True, tr("✓ {p}: {v}. The service takes it within a minute", p=path,
                    v=_show(new) if new is not None else tr("back to the learned budget"))


# ── CLI ──────────────────────────────────────────────────────────────────────
def register(sub) -> None:
    p = sub.add_parser("config", help=tr("every setting from the console: show, keys, get, set, unset"))
    s = p.add_subparsers(dest="config_cmd")
    s.add_parser("show", help=tr("what you changed from the defaults (--all: every key)")).add_argument(
        "--all", action="store_true")
    s.add_parser("keys", help=tr("every key, with its type, default and what it does"))
    g = s.add_parser("get", help=tr("the value in force"))
    g.add_argument("key")
    st = s.add_parser("set", help=tr("change a setting (your word, unless it only hardens)"))
    st.add_argument("key")
    st.add_argument("value")
    un = s.add_parser("unset", help=tr("back to the default value"))
    un.add_argument("key")
    tb = s.add_parser("tree-budget", help=tr("a valuable tree's own budget, or auto for the learned one"))
    tb.add_argument("path")
    tb.add_argument("value")
    p.add_argument("--json", action="store_true", help=tr("machine-readable output"))


def run(args: argparse.Namespace) -> int:
    cmd = getattr(args, "config_cmd", None) or "show"
    schema = _schema()
    cfg = config.load_config()
    if cmd in ("show", "keys"):
        rows = []
        for key, spec in schema.items():
            v, present = _get(cfg, key)
            rows.append({"key": key, "value": v if present else spec["default"], "default": spec["default"],
                         "changed": present and v != spec["default"], "type": spec["type"], "doc": spec["doc"]})
        if getattr(args, "json", False):
            print(json.dumps(rows, ensure_ascii=False, indent=1, default=str))
            return 0
        if cmd == "keys":
            for r in rows:
                extra = schema[r["key"]].get("choices") or (
                    f"{schema[r['key']]['min']}–{schema[r['key']]['max']}" if "min" in schema[r["key"]] else "")
                print(f"  {r['key']:<30} {r['type']:<6} {tr('default')} {_show(r['default']):<12} {extra}")
                print(f"      {r['doc']}")
            print(tr("\nWith their own command:"))
            for k, c in OWN_COMMAND.items():
                print(f"  {k:<30} {c}")
            return 0
        shown = [r for r in rows if r["changed"] or getattr(args, "all", False)]
        if not shown:
            print(tr("Everything is at its default value. See every key:  arx config keys"))
        for r in shown:
            print(f"  {r['key']:<30} {_show(r['value'])}" + (f"   ({tr('default')} {_show(r['default'])})"
                                                            if r["changed"] else ""))
        return 0
    if cmd == "get":
        spec = schema.get(args.key)
        if spec is None:   # desconocida o con comando propio: change() lo explica sin pedir nada
            print(change(args.key, None)[1])
            return 1
        v, present = _get(cfg, args.key)
        print(_show(v if present else spec["default"]))
        return 0
    if cmd == "tree-budget":
        ok, msg = tree_budget(args.path, args.value)
        print(msg)
        return 0 if ok else 1
    ok, msg = change(args.key, args.value if cmd == "set" else None)
    print(msg)
    return 0 if ok else 1
