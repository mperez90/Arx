"""Arx · selfprotect: nadie, ni root, mata, para o traza a Arx sin la palabra (B4, 0.1.0)

Tres paredes, de la más barata a la del núcleo:

  · systemd: `RefuseManualStop=yes` en un drop-in de arx.service, arx-gate.service y arx-dnsearly.service:
    `systemctl stop|restart` de cualquiera de ellos se niega para todos. Solo lo quita `arx protect off` o la ventana de
    `arx protect unlock` (con tu palabra), o el paquete al actualizarse (y lo vuelve a poner).
  · El guardián, el gate y el vigía deciden su SIGTERM: solo se van si es un apagado del sistema, una actualización
    del paquete de Arx en curso (o su retirada con permiso) o una ventana abierta con tu palabra. Si no, lo anotan,
    avisan y siguen.
  · El núcleo (eBPF-LSM, donde el LSM `bpf` está activo: Debian 13 y RHEL 9 lo traen; Ubuntu lo añade al arranque):
    nadie fuera de Arx le manda una señal ni se le adjunta con ptrace. systemd conserva lo que necesita: su SIGTERM
    (cada proceso decide) y todo durante un apagado o con el guardián más de 14 min sin barrer (su vigía tiene que
    poder reiniciarlo). Un gate colgado se va él solo antes de su WatchdogSec y systemd lo vuelve a arrancar. Lo carga
    y lo mantiene arx-gate.

La palabra: `arx protect unlock|off` la manda al gate por un socket de root (/run/arx/gate.sock); el gate la verifica
con la huella que cargó al arrancar y abre la ventana en el núcleo. El guardián solo acepta una ventana abierta con la
MISMA palabra que tenía él al arrancar: quien cambie la palabra en la configuración y reinicie el gate no le abre nada.

Sin el LSM `bpf`, lo dice (`arx protect`, `arx doctor`): quedan las dos primeras paredes y el aviso de cada intento.
"""
from __future__ import annotations

import atexit
import base64
import contextlib
import copy
import errno
import hashlib
import hmac
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from arx import config, i18n, memo, runcmd
from arx.i18n import tr
from arx.modules import arxprog, statsig, unitcheck, vitals
from arx.textio import kernel_set, textlines, textread

DROPIN = "/etc/systemd/system/arx.service.d/50-arx-protect.conf"
DROPIN_TEXT = ("# Arx self-protection (B4): `systemctl stop|restart arx` is refused. To lift it:  arx protect off\n"
               "[Unit]\nRefuseManualStop=yes\n")
# 0.1.2: el vigía del DNS desde el arranque (arx-dnsearly.service) se protege igual que el guardián
DROPIN_DNS = "/etc/systemd/system/arx-dnsearly.service.d/50-arx-protect.conf"
DROPIN_DNS_TEXT = ("# Arx self-protection (B4): `systemctl stop|restart arx-dnsearly` is refused. To lift it:  arx protect "
                   "off\n[Unit]\nRefuseManualStop=yes\n")
# el gate, igual
DROPIN_GATE = "/etc/systemd/system/arx-gate.service.d/50-arx-protect.conf"
DROPIN_GATE_TEXT = ("# Arx self-protection (B4): `systemctl stop|restart arx-gate` is refused. To lift it:  arx protect "
                    "off\n[Unit]\nRefuseManualStop=yes\n")
# `arx protect limits`: los topes de una unidad de Arx que una cuenta con «configure» acepta. Los guarda el gate (en su
# estado) y van en un drop-in propio; uno con otro contenido es ajeno (keep_units lo quita)
LIMITS_UNITS = {"arx": "arx.service", "arx-gate": "arx-gate.service", "arx-dnsearly": "arx-dnsearly.service"}
LIMIT_PROPS = {"MemoryHigh": "memory.high", "MemoryMax": "memory.max", "MemorySwapMax": "memory.swap.max",
               "TasksMax": "pids.max"}
# lo menos que se acepta para cada unidad: con menos no hace su trabajo. El gate tiene que poder comprobar una
# credencial (scrypt 2^17: BASE_MIB + BODY_MIB + WATCH_MIB + SCRYPT_MIB, con margen) y atender con sus hilos fijos y
# los clientes mínimos; el guardián, su MemoryHigh de fábrica como suelo de MemoryMax; el vigía del DNS, lo que ocupa
LIMIT_MIN_DEFAULT = {"MemoryHigh": 64 << 20, "MemoryMax": 64 << 20, "MemorySwapMax": 0, "TasksMax": 32}
GATE_MEMORY_MIN = (96 + 64 + 64 + 144 + 32) << 20          # = BASE_MIB + BODY_MIB + WATCH_MIB + SCRYPT_MIB + margen
LIMIT_MIN = {
    "arx-gate.service": {"MemoryHigh": GATE_MEMORY_MIN, "MemoryMax": GATE_MEMORY_MIN, "MemorySwapMax": 0,
                         "TasksMax": 40},
    "arx.service": {"MemoryHigh": 256 << 20, "MemoryMax": 384 << 20, "MemorySwapMax": 0, "TasksMax": 128},
    "arx-dnsearly.service": {"MemoryHigh": 96 << 20, "MemoryMax": 96 << 20, "MemorySwapMax": 0, "TasksMax": 8},
}
LIMITS_USE_MARGIN = 1.25  # un tope nunca por debajo de lo que la unidad ocupa ahora, con este margen
LIMITS_WINDOW_S = 30      # lo que dura, como mucho, la ventana para que systemd aplique los topes aceptados
LIMITS_DROPIN_NAME = "60-arx-limits.conf"


def dropin_limits(unit: str) -> str:
    return f"/etc/systemd/system/{unit}.d/{LIMITS_DROPIN_NAME}"


def limit_value(prop: str, text) -> int | None | bool:
    """«384M», «1G», «200», «infinity» → bytes o tareas; None sin tope; False si no se entiende."""
    m = re.fullmatch(r"(\d{1,15})([KMGT]?)", str(text or "").strip())
    if str(text or "").strip() == "infinity":
        return None
    if not m or (prop == "TasksMax" and m.group(2)):
        return False
    return int(m.group(1)) << {"": 0, "K": 10, "M": 20, "G": 30, "T": 40}[m.group(2)]


def limits_why(props, unit: str | None = None) -> str | None:
    """Por qué no valen esos topes para esa unidad (LIMIT_MIN); None si valen."""
    if not isinstance(props, dict) or len(props) > len(LIMIT_PROPS):
        return "limits"
    mins = LIMIT_MIN.get(unit or "", LIMIT_MIN_DEFAULT)
    for k, v in props.items():
        if k not in LIMIT_PROPS:
            return f"unknown: {str(k)[:20]}"
        n = limit_value(k, v)
        if n is False:
            return f"value: {k}"
        if n is not None and n < mins[k]:
            return f"too low: {k}"
    return None


def limits_in_use_why(unit: str, props: dict, root: str | None = None) -> str | None:
    """¿Bajan de lo que la unidad ocupa ahora (memory.current, pids.current, con LIMITS_USE_MARGIN)? Por qué; None si
    no (o si no se puede leer)."""
    base = os.path.join(root or _unit_root(unit), unit)
    for prop, current in (("MemoryHigh", "memory.current"), ("MemoryMax", "memory.current"),
                          ("TasksMax", "pids.current")):
        n = limit_value(prop, props.get(prop)) if prop in props else None
        if not isinstance(n, int) or isinstance(n, bool):
            continue
        try:
            with open(os.path.join(base, current), encoding="ascii", newline="\n") as f:
                used = int(f.read().strip())
        except (OSError, ValueError):
            continue
        if n < used * LIMITS_USE_MARGIN:
            return f"below what it uses now: {prop}"
    return None


def clean_unit_limits(d) -> dict:
    """Los topes aceptados que valen (por unidad, con su mínimo): lo demás se ignora (unit_limits_dropped dice qué)."""
    return {u: {k: str(v) for k, v in p.items()} for u, p in (d or {}).items()
            if u in LIMITS_UNITS.values() and isinstance(p, dict) and p and not limits_why(p, u)}


def unit_limits_dropped(d) -> list[str]:
    """Las unidades cuyos topes guardados no valen (por debajo de su mínimo, o con otra forma)."""
    return sorted(str(u) for u in (d or {}) if str(u) not in clean_unit_limits(d))


def limits_action(unit: str, props: dict) -> str:
    """Lo que firma la cuenta: la unidad y los topes exactos (o «default»), con su huella delante (el pase guarda la
    acción recortada: la huella la fija entera)."""
    shown = " ".join(f"{k}={props[k]}" for k in sorted(props)) if props else "default"
    mark = hashlib.sha256(f"{unit} {shown}".encode()).hexdigest()[:8]
    return f"protect limits {mark} {unit} {shown}"


def limits_text(props: dict) -> str:
    return ("# Arx: limits accepted by an Arx account (arx protect limits). Changed by hand, Arx removes it.\n"
            "[Service]\n" + "".join(f"{k}={props[k]}\n" for k in sorted(props)))


def declared_limits(base: dict, props: dict | None) -> dict:
    """Los topes de una unidad (fichero del cgroup → valor, None sin tope) con los que aceptó una cuenta encima."""
    out = dict(base)
    for k, v in (props or {}).items():
        if k in LIMIT_PROPS and limit_value(k, v) is not False:
            out[LIMIT_PROPS[k]] = limit_value(k, v)
    return out


# F1-b: lo último aceptado que dijo el gate a este proceso (el guardián: en cada barrido con respuesta). Sin respuesta,
# se juzga con eso; sin nada recordado (recién arrancado), no se sabe
_accepted_seen: dict = {"limits": None}


def accepted_limits(st) -> dict | None:
    """Los topes aceptados: los que dice el gate en su estado (y se recuerdan); sin respuesta (`st` None), los últimos
    que dijo; None si en este proceso aún no dijo nada."""
    if isinstance(st, dict) and st.get("ok") is not False:
        _accepted_seen["limits"] = clean_unit_limits(st.get("unit_limits"))
        return dict(_accepted_seen["limits"])
    return None if _accepted_seen["limits"] is None else dict(_accepted_seen["limits"])


def plausible_limits(unit: str, path: str | None = None, text: str | None = None) -> dict | None:
    """Los topes del drop-in de topes de esa unidad si tiene la forma exacta que escribe Arx y valen para ella
    (limits_why: el suelo por unidad); None si no. Sin saber qué aceptó una cuenta, no se juzga hasta que conteste
    el gate. Con `text`, se juzga ese texto (el ya leído), sin volver a abrir el fichero."""
    if text is None:
        try:
            text = textread(Path(path or dropin_limits(unit)))
        except OSError:
            return None
    props = {}
    for line in textlines(text):
        k, sep, v = line.partition("=")
        if sep and k in LIMIT_PROPS:
            props[k] = v
    if not props or limits_why(props, unit) or limits_text(props) != text:
        return None
    return props


def own_limits_dropin(unit: str, accepted: dict | None, path: str | None = None) -> bool:
    """¿El drop-in de topes de esa unidad es el que aceptó una cuenta (el mismo contenido)?"""
    props = (accepted or {}).get(unit)
    if not props:
        return False
    try:
        return textread(Path(path or dropin_limits(unit))) == limits_text(props)
    except OSError:
        return False


# las unidades de Arx que el núcleo protege y su papel (el vigía del DNS, como el guardián: systemd le manda SIGTERM y
# él decide; lo demás, solo en un apagado)
PROTECTED_UNITS = (("arx.service", 1), ("arx-gate.service", 2), ("arx-dnsearly.service", 3))   # bpflsm.ROLE_*
SOCK_DIR = "/run/arx"
SOCK = "/run/arx/gate.sock"
# S1: las unidades de Arx cuelgan de su propio slice de primer nivel: lo que se haga con system.slice (set-property,
# la reserva de kubelet, congelarlo) no llega a Arx. LEGACY_CGROUP: donde corre una unidad instalada antes, hasta que
# vuelve a arrancar (systemd la pone entonces en el slice nuevo)
ARX_SLICE = vitals.ARX_SLICE
CGROUP = f"/sys/fs/cgroup/{ARX_SLICE}"
LEGACY_CGROUP = f"/sys/fs/cgroup/{vitals.LEGACY_SLICE}"
CGROUP_ROOT = "/sys/fs/cgroup"
UNLOCK_MAX_MIN = 30
# lo más que se lee de una petición al socket del gate. Antes 4 KiB: el estado del guardián (hasta 4096 pids
# escalados, 1024 sesiones y, desde gatefix, quién administra) no cabía y llegaba cortado, sin poder leerse
REQUEST_MAX = 1 << 20
REQUEST_SMALL = 16384      # lo que vale para cualquiera (revisión de gatefix, condición 1)
# V4 y W1: el aval y el anuncio llevan lo que la orden leyó o escribió (accounts.json y secrets.json enteros) en un cuerpo
# aparte. La cabecera (una línea de hasta REQUEST_SMALL) dice la operación, el pase y el tamaño; el gate comprueba el pase
# y solo entonces pide el cuerpo. Un cuerpo cada vez (BODIES_MAX), de hasta BODY_MAX bytes y BODY_MIB de memoria una vez
# leído (heavy_max la descuenta del MemoryMax de la unidad).
BODY_OPS = ("base", "wrote", "sign_beat", "sign_node", "lc_seal", "lc_check")   # 0.1.2 (gatesign): lo que firma el gate
BODY_MAX = 16 << 20
BODY_MIB = 64
BODIES_MAX = 1
NUMBER_CHARS_MAX = config.NUMBER_CHARS_MAX   # las cifras de un número (un entero enorme retiene el GIL al leerlo)
BODY_SLOT_WAIT_S = 2.0     # lo que se espera el hueco de un cuerpo antes de contestar «busy» (menos que el cliente)
# lo más que se lee de cada fichero vigilado y lo que puede ocupar en memoria una vez leído (WATCH_MIB, que heavy_max
# también descuenta): el cargador estricto de config (STRICT_CAPS), el mismo para el gate, el guardián y la CLI
WATCH_CAPS = config.STRICT_CAPS
WATCH_MIB = config.STRICT_MIB
UNKNOWN = {"unknown": True}   # la foto de un fichero que no se pudo leer al arrancar: se lee de él lo más estricto
SEALED_FILES = ("config", "mode", "pause", "remote")   # los ficheros cuya foto avalada se sella (U1/U4)
REQUEST_DEADLINE_S = 5.0     # lo que puede tardar en llegar una petición entera
STALE_GUARD_S = 14 * 60
PKG_TOOLS = ("dpkg", "rpm", "dnf", "dnf-3", "dnf5", "yum", "microdnf", "apt", "apt-get", "unattended-upgr",
             "unattended-upgrade", "packagekitd")


PACKAGE_STOP_S = 300.0     # lo que vale el aviso del guardián de que se va por el paquete de Arx (para el gate)
GRANT_TTL_S = 120          # un pase del gate: lo justo para la orden que lo pidió (revisión 0.1.2, S5)
# A qué operación se puede aplicar un pase (S5, C7): el pase lleva la acción que la persona pidió (o FIRMÓ, con una
# llave) y cada uso que la consume tiene que ser de su clase. Un pase para «config set lang» no abre la ventana ni da
# el permiso de quitar Arx. Se gasta en el primer uso de estos; lo que la orden escribe después (`wrote`) se acepta
# mientras el pase viva.
USES = {"unlock": ("protect-unlock", "protect-off"), "unlock_modules": ("protect-modules",),
        "tree_accept": ("protect-tree-accept",), "hibernate": ("protect-hibernate",),
        "permit": ("authorize-upgrade",), "diff": ("protect-adopt",), "photo": ("protect-revert",),
        "reopen": ("account-reopen",),
        "trust": ("protect-trust",), "limits": ("protect-limits",),
        "egress_accept": ("accept-egress",)}
GRANTS_MAX = 64
PERMIT_TTL_S = 15 * 60
WATCH_GRACE_S = 6.0        # lo que se espera a que quien cambió un fichero se lo anuncie al gate antes de avisar
START_GRACE_S = 90.0       # al arrancar, lo que se espera a que la orden con un pase vivo repita su anuncio (Y2)
MEMORY_RESTART_S = 300.0   # lo que vale el anuncio del guardián de que se reinicia por su memoria
# Lo que el guardián dice que VA a escribir en un fichero que solo escribe él (SERVICE_ONLY): su huella vale hasta
# EXPECT_S; si el disco pasa a tener justo eso, es suyo, llegue cuando llegue su anuncio de después (un guardián
# ocupado, o un gate que tarda en contestarle o en reconocerlo: con solo WATCH_GRACE_S salía un crítico falso).
EXPECT_S = 120.0
EXPECT_MAX = 8
# 0.1.2 · lim-confianza (L3-6): también los equipos de `arx remote` (remote.json): root añadía un equipo «de confianza»
# a mano y el canal le obedecía; ahora un cambio que no anuncie alguien con cuenta es un aviso crítico y lo sensible
# por ese canal solo vale con la lista que el gate reconoce.
WATCHED = ("accounts", "config", "mode", "pause", "remote", "pkgseal", "pkgseal-keys", "trusttime", "maintainers")
CHANGED_UNDER_LOCK_EVERY_S = 300   # K1: el aviso de un fichero cambiado bajo el cerrojo de una orden, como mucho tan a menudo
# Revisión C2 de L3: el sello de los manifiestos de paquete, la copia de las llaves fijadas y la hora de confianza solo
# los escribe el guardián (que lo anuncia); cualquier otro cambio es un aviso crítico. Nadie con cuenta los cambia.
SERVICE_ONLY = ("pkgseal", "pkgseal-keys", "trusttime", "maintainers")
GATE_SEAL = "arx-gate-auth"   # revisión de L3: el nombre del sello TPM del estado del gate
AUTH_UNSAVED = "gate-auth.unsaved"   # P5 (revisión de tmpleak): la marca de que ese estado no se pudo guardar
CLOCK_SAVE_S = 3600.0   # cada cuánto se guarda el estado del verificador aunque no cambie, si hay fallos anotados
AUTH_KEPT = ("counters", "fails", "sk_counters", "sk_relearn")   # tmpleak4: lo que lleva la marca de /run
AUTH_CLOSED_TOLD_S = 3600.0   # lo que el guardián sigue viendo de un arranque que rechazó la ventana en curso


def settings(cfg: dict | None) -> dict:
    p = (cfg or {}).get("protect") or {}
    return {"enabled": p.get("enabled") is True}


# ── los ficheros que deciden cuánto afloja Arx (revisión 0.1.2, 01-H2) ───────
# Hasta la 0.1.1 nadie miraba /etc/arx: root escribía una cuenta en accounts.json, «observe» en mode.json o una pausa
# en pause.json y Arx obedecía sin un aviso. El gate guarda lo último que alguien CON CUENTA dejó en cada uno; lo que
# cambie sin que quien lo cambió se lo anuncie con su pase es un aviso crítico, y el guardián no obedece un modo o una
# pausa que el gate no reconoce.
def _watched_path(key: str):
    if key == "config":
        return config.config_path()
    if key == "remote":
        return config.config_dir() / "remote.json"
    if key == "pkgseal-keys":
        return config.state_dir() / "pkgseal-keys.gpg"
    if key == "maintainers":   # revisión A5: las llaves del mantenedor fijadas
        return config.state_dir() / "maintainers.pinned"
    return config.state_dir() / f"{key}.json"


def _watch_sig(key: str) -> tuple:
    """Una firma barata (stat, con ctime: no se puede reponer) de lo que hay en disco: solo si cambia se vuelve a leer,
    y una vez más cuando el cambio se asienta (statsig.settling)."""
    paths = [config.config_dir() / "accounts.json", config.secrets_path()] if key == "accounts" else [_watched_path(key)]
    return tuple(statsig.settling_at(path) for path in paths)


def read_watched(key: str) -> dict | None:
    """Lo que decide de ese fichero, o None si no está: el modo, la pausa o la configuración entera. Si el cargador
    estricto no lo acepta, la marca de por qué: {"too_large": tamaño} o {"unreadable": True}. Una marca nunca es la foto
    que el gate da por buena."""
    if key in SERVICE_ONLY:   # C2: su huella (el sello y las llaves pueden ser grandes; lo que importa es si cambió)
        h, size = hashlib.sha256(), 0
        try:
            with open(_watched_path(key), "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
                    size += len(chunk)
        except OSError:
            return None
        return {"sha256": h.hexdigest()} if size else None
    try:
        return _project(key, read_capped(_watched_path(key)))
    except TooLarge as e:
        return {"too_large": e.size}
    except (ValueError, RecursionError):
        return {"unreadable": True}


def watched_print(obj) -> str:
    """La huella de lo que se leyó de un fichero vigilado (read_watched), la misma en el guardián y en el gate: con ella
    el gate contesta sobre lo que leyó quien pregunta, no sobre su propia vista del disco."""
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8", "backslashreplace")).hexdigest()


TooLarge = config.TooLarge


def read_capped(path):
    """Un fichero vigilado con el cargador estricto (config.read_strict), sin tocar el disco: TooLarge si no cabe,
    ValueError si no es JSON estricto; ausente, {}. En un directorio de Arx retenido (otro sistema de ficheros encima,
    config.held_path), como uno que no se lee: lo de encima no es suyo."""
    if config.held_path(path):
        raise ValueError("held: Arx's directory has another filesystem over it")
    return config.read_strict(path)


def read_config_capped() -> dict:
    """config.json para el gate: con el cargador estricto y sin tocar el disco; {} si no se lee (quien llama se queda
    con lo que tenía)."""
    try:
        d = read_capped(config.config_path())
    except (ValueError, RecursionError):
        return {}
    return d if isinstance(d, dict) else {}


def _unreadable(cur) -> bool:
    """¿Es la marca de un fichero que el cargador estricto no aceptó?"""
    return isinstance(cur, dict) and ("too_large" in cur or "unreadable" in cur)


def _unknown(photo) -> bool:
    return photo == UNKNOWN


def _enforced(cfg) -> dict:
    """U4: lo que el gate hace cumplir desde la configuración que da por buena."""
    cfg = cfg if isinstance(cfg, dict) else {}
    return {"require_key": ((cfg.get("accounts") or {}).get("require_key") is True),
            "tpm_strict": ((cfg.get("protect") or {}).get("tpm_strict") is True),
            "protect": ((cfg.get("protect") or {}).get("enabled") is True)}


def _sealed_print(memory) -> str | None:
    """La huella de lo sellado (para el testigo): de las fotos de las cuentas y de los ficheros vigilados."""
    if not isinstance(memory, dict) or not memory:
        return None
    body = {k: memory.get(k) for k in ("accounts_photo", "photos") if k in memory}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()[:32] if body else None


def _accounts_photo(accts: dict | None) -> dict:
    """La foto de las cuentas que se sella: sin los secretos (esos solo los guarda el gate, en su sitio)."""
    accts = accts or {}
    return {"accounts": accts.get("accounts") or {}, "doc": accts.get("doc") or {}}


STRICTEST = {"protect": {"enabled": True, "tpm_strict": True}, "accounts": {"require_key": True}}


def _strictest() -> dict:
    return json.loads(json.dumps(STRICTEST))


def without_loosening(cur) -> dict:
    """W5: de una configuración sin nada con que compararla (el estado del gate falsificado o desaparecido), lo que no
    afloja: lo más estricto en lo que hace cumplir la autoprotección y, de lo demás, solo lo que endurece o es
    contabilidad frente a los valores por defecto (lo otro vuelve a su valor por defecto)."""
    if not isinstance(cur, dict) or _unknown(cur) or _unreadable(cur):
        return _strictest()
    return with_vouched(STRICTEST, cur, config_suspicious(STRICTEST, cur))


def with_vouched(vouched: dict, cur: dict, keys) -> dict:
    """`cur` con cada clave de `keys` (las que piden cuenta y nadie avaló) como estaba en `vouched` (o sin ella si allí
    no estaba): lo demás, lo que endurece o es contabilidad, se toma. Cada clave se juzga sola: endurecer una nunca
    depende de que otra esté avalada."""
    out = json.loads(json.dumps(cur))
    where: dict = {}
    _flat(cur, paths=where)
    held = _flat(vouched, paths=where)

    def node(d, path):
        for part in path:
            d = d.get(part) if isinstance(d, dict) else None
        return d
    for key in keys:
        parts = where[key]
        if key in held:
            box = out
            for part in parts[:-1]:
                nxt = box.get(part) if isinstance(box, dict) else None
                if not isinstance(nxt, dict):
                    nxt = {}
                    box[part] = nxt
                box = nxt
            box[parts[-1]] = held[key]
            continue
        box = node(out, parts[:-1])
        if isinstance(box, dict):
            box.pop(parts[-1], None)
        for i in range(len(parts) - 1, 0, -1):   # lo que quedó vacío y en lo avalado no estaba, fuera (no un {} nuevo)
            here, up = node(out, parts[:i]), node(out, parts[:i - 1])
            if here == {} and not isinstance(node(vouched, parts[:i]), dict) and isinstance(up, dict):
                up.pop(parts[i - 1], None)
    return out


def gate_config() -> dict:
    """La configuración con la que arranca el gate y que hace cumplir (Y3, U4, W4): la que tiene avalada. config.json
    con el cargador estricto si es lo sellado, o si lo que cambió solo endurece o es contabilidad; si cambió con el gate
    parado y pide cuenta, o no se puede leer, lo sellado. Sin nada sellado, el disco (o lo más estricto si no se lee).
    W5: con el estado falsificado o desaparecido, del disco solo lo que no afloja; también mientras el TPM no deja
    comprobarlo («unavailable»: al comprobarlo, el gate vuelve a mirar el disco frente a lo sellado)."""
    verdict, body = _state_at_start()
    if verdict in STRICT_AT_START:
        try:
            return without_loosening(read_capped(config.config_path()))
        except (ValueError, RecursionError):
            return _strictest()
    reseal = verdict in SEALED_GOOD and bool(body.get("reseal")) and _reseal_valid(body.get("reseal"))
    good = (body.get("photos") or {}).get("config") if verdict in SEALED_GOOD and not reseal else None
    good = good if isinstance(good, dict) else None
    try:
        d = read_capped(config.config_path())
    except (ValueError, RecursionError):
        return good or _strictest()
    disk = d if isinstance(d, dict) else {}
    if good is None or disk == good or not config_suspicious(good, disk):
        return disk
    return good


def sealed_config() -> dict | None:
    """U1/U4: la configuración que el gate tenía avalada la vez anterior (sellada), o None."""
    sealed, reseal = _sealed_at_start()
    good = (sealed.get("photos") or {}).get("config")
    return good if isinstance(good, dict) and not reseal else None


SEALED_GOOD = ("ok", "plain", "unsealed")   # un estado del gate que se puede creer (con o sin TPM)
KEYS_LOOSE = ("lc", "witnesses", "pause")   # gatesign: lo del estado de las llaves que afloja (solo si se comprueba)
NO_REFERENCE = ("forged", "gone", "previous", "reinstalled")   # W5: sin referencia: del disco, solo lo que no afloja
STRICT_AT_START = NO_REFERENCE + ("unavailable",)   # al arrancar, del disco solo lo que no afloja
STATE_SEALED_KIND = "gate_state_sealed"      # W5: en el registro encadenado, el primer sellado del estado del gate


def _present(path) -> bool:
    try:
        os.stat(path)
        return True
    except OSError:
        return False


def _chain_says_sealed() -> bool:
    """W5: ¿anota el registro encadenado que el gate ya selló aquí su estado?"""
    from arx.modules import logchain, response
    try:
        return bool(logchain.records(response._incidents_path(), (STATE_SEALED_KIND,), 8 * 1024 * 1024))
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect._chain_says_sealed", _err)
        return False


def _state_traces() -> bool:
    """W5: ¿quedan rastros de que este gate ya tuvo su estado? Su llave (tpmseal la escribe junto al estado la primera
    vez que lo sella, con TPM o sin él), o la anotación de ese primer sellado en el registro encadenado. accounts_since,
    accounts.json o la marca de la versión también están en un primer arranque de verdad: no lo distinguen."""
    from arx import tpmseal
    return _present(tpmseal._key_path(GATE_SEAL)) or _chain_says_sealed()


def _disk_counters(names, now: float) -> dict:
    """B2: el último código gastado de cada cuenta según accounts.json (lo que apuntó una versión anterior, que no
    pasaba por el gate). Solo sube los del gate, y nunca por encima de la ventana de ahora (más alto no lo da ningún
    código: sería solo dejar la cuenta sin códigos)."""
    from arx import accounts, totp
    try:
        disk = (read_capped(accounts._path()) or {}).get("accounts") or {}
    except (OSError, ValueError, RecursionError):
        return {}
    top = int(now // totp.STEP_S) + 1
    out = {}
    for n in names:
        c = (disk.get(n) or {}).get("totp_counter") if isinstance(disk.get(n), dict) else None
        if isinstance(c, int) and not isinstance(c, bool) and 0 <= c <= top:
            out[n] = c
    return out


def _gate_was_here() -> bool:
    """alta12: ¿dejó aquí algo suyo un gate de antes? Su llave del estado, la anotación de su primer sellado en el
    registro encadenado, el fichero cifrado de los códigos y su llave (solo los escribe el gate) o un conjunto fijado.
    Lo que escriben `arx setup` y las órdenes antes del primer arranque del gate (la configuración, las cuentas, la línea
    base) no cuenta: también está en una instalación nueva. Sin poder mirarlo, sí."""
    from arx import tpmseal
    from arx.modules import uninstall
    try:
        return bool(_state_traces() or _present(tpmseal._new_key_path(GATE_SEAL)) or _present(_totp_path())
                    or _present(_totp_key_path()) or _sets_present()
                    or _present(config.state_dir() / uninstall.UNFINISHED_MARK))
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect._gate_was_here", _err)
        return True


def _missing_verdict() -> str:
    """W5: gate-auth.json no está (o está vacío). Con rastros de que este gate ya tuvo aquí su estado (su llave, o la
    anotación en el registro encadenado): desapareció con el gate parado («forged» con TPM, «gone» sin él). Sin esos
    rastros pero con el contador del TPM pasado de cero: «previous», hubo antes una instalación de Arx y desde aquí no se
    puede comprobar cómo se quitó. Si no, una primera vez («empty»); si el TPM no contesta ahora, «unavailable» (se
    vuelve a mirar el contador).
    En este mismo arranque, un conjunto fijado decide antes que el contador: el estado desapareció con el gate parado
    (al quitar Arx con permiso, el gate quita el suyo)."""
    verdict = _missing_verdict_raw()
    if verdict in ("forged", "gone") and not _governed_by_accounts():
        # alta12: «lo más estricto» es para una instalación que ya se gobernó. Sin cuentas ni marcas (un primer arranque
        # que no pudo escribir su estado, un conjunto de un gate anterior de este mismo arranque), lo que contestó root
        return "empty"
    return verdict


def _governed_by_accounts() -> bool:
    """¿Hay alguna huella de que aquí hubo cuentas? (accounts.governed_traces, solo las de cuentas; sin poder mirarlo,
    se da por que sí)"""
    from arx import accounts
    try:
        return bool(accounts.governed_traces(scope="accounts"))
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect._governed_by_accounts", _err)
        return True


def _missing_verdict_raw() -> str:
    from arx import tpmseal
    verdict = tpmseal.state_missing(GATE_SEAL)
    if verdict == "forged":
        return verdict
    if _state_traces():
        return "forged" if tpmseal.available() else "gone"
    if verdict in ("previous", "empty"):
        if _sets_present():
            return "forged" if tpmseal.available() else "gone"
    elif verdict == "unavailable":
        _at_start["sets"] = _sets_present()   # A1-c: lo de bpffs al arrancar, para cuando se pueda leer el contador
    return verdict


def _sets_present() -> bool:
    """¿Hay algún conjunto fijado en bpffs? (no pasan de un arranque a otro; sin poder mirarlo, como si lo hubiera)"""
    from arx.modules import bpflsm
    try:
        return bool(bpflsm.secret_sets())
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect._sets_present", _err)
        return True


_at_start: dict = {"sets": False}    # A1-c: si había conjuntos fijados al arrancar con el TPM callado


def _program_id() -> list | None:
    """Y3/F2: la identidad del programa de Arx instalado, por lo que es: el sha256 del .pyz y la versión (ni un `touch`
    ni copiarlo encima la cambian). None si no corre de un .pyz."""
    import arx
    from arx import relsig
    f = str(getattr(arx, "__file__", "") or "")
    i = f.find(".pyz")
    if i < 0:
        return None
    digest = relsig.file_sha256(f[:i + 4])
    return [digest, arx.__version__] if digest else None


def _reseal_valid(mark) -> bool:
    """Y3/F2: la marca de «tomar el disco al arrancar» vale si desde que se dejó cambió el programa instalado (su
    contenido o su versión), o si el gate se fue por ese permiso (B1: lo selló al irse; en la ida y vuelta el programa del
    final es el mismo, pero entre medias corrió otra versión). Si no, se compara con lo sellado, como siempre."""
    if not isinstance(mark, dict):
        return False
    if isinstance(mark.get("left"), dict):
        return True
    prog, now = mark.get("program"), _program_id()
    return isinstance(prog, list) and now is not None and list(prog) != list(now)


def _announced(w: dict) -> None:
    """Lo anunció quien lo cambió: lo que el vigilante esperaba desde el arranque ya no es «cambiado con el gate parado»."""
    w.pop("stopped", None)
    w.pop("grace", None)


def _cur_digest(cur) -> str:
    """La huella de un contenido tal como la recuerda el vigilante (una vez por contenido)."""
    return hashlib.sha256(json.dumps(cur, sort_keys=True, default=str).encode()).hexdigest()


def _open_state(d) -> tuple[str, dict]:
    """El veredicto del estado del gate (gate-auth.json leído) y lo que dice sin su sello."""
    from arx import tpmseal
    if d:
        return tpmseal.state_open(GATE_SEAL, d)
    return _missing_verdict(), {}


def _state_at_start() -> tuple[str, dict]:
    from arx import accounts
    try:
        d = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
        verdict, body = _open_state(d if isinstance(d, dict) else {})
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect._state_at_start", _err)
        return "unavailable", {}
    return verdict, body if isinstance(body, dict) else {}


def _sealed_at_start() -> tuple[dict, bool]:
    """Lo que el gate dejó sellado (de un estado que se puede comprobar: con o sin TPM, nunca uno falsificado o
    restaurado) y si dejó dicho que al arrancar se tome el disco (W2: una bajada o una retirada con permiso)."""
    verdict, body = _state_at_start()
    if verdict not in SEALED_GOOD:
        return {}, False
    return body, bool(body.get("reseal"))


DIFFER_NAME = re.compile(r"[a-z0-9._-]{1,32}")


def _names(items) -> list[str]:
    """De lo que manda una orden para un aviso (qué cuentas o equipos cambiaron), solo lo que puede ser un nombre de
    cuenta, un id de equipo o una clave del fichero; lo demás, «?». Como mucho doce."""
    out = []
    for x in items[:12] if isinstance(items, list) else []:
        name = x if isinstance(x, str) and DIFFER_NAME.fullmatch(x) else "?"
        if name not in out:
            out.append(name)
    return out


def _read_raw(key: str) -> bytes | None:
    try:
        return _watched_path(key).read_bytes()
    except OSError:
        return None


def _read_raw_sig(path) -> tuple[bytes | None, tuple | None]:
    """Los bytes de un fichero y su firma para el vigilante (como _watch_sig), del mismo descriptor (revisión C2: lo
    que se adopta y la firma que el vigilante da por conocida son el mismo fichero)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None, None
    try:
        sig = statsig.settling(os.fstat(fd))
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
        return b"".join(chunks), sig
    except OSError:
        return None, None
    finally:
        os.close(fd)


def _raw_sha(raw: bytes | None) -> str | None:
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def _project_raw(key: str, raw: bytes | None) -> dict | None:
    """read_watched de unos bytes ya leídos (los mismos cuya huella se comprueba)."""
    if key in SERVICE_ONLY:
        return {"sha256": hashlib.sha256(raw).hexdigest()} if raw else None
    try:
        d = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError):
        return None
    return _project(key, d)


def _project(key: str, d) -> dict | None:
    if not isinstance(d, dict) or not d:
        return None
    if key == "mode":
        return {"mode": d.get("mode")}
    if key == "pause":
        return {k: d.get(k) for k in ("at", "until", "by", "reason")}
    if key == "remote":   # L3-6: lo que decide la confianza de un equipo (no su última conexión)
        devs = d.get("devices") if isinstance(d.get("devices"), dict) else {}
        return {"devices": {i: {k: v.get(k) for k in REMOTE_FIELDS} for i, v in devs.items() if isinstance(v, dict)}}
    return d


# lo que decide de cada equipo de arx remote (V3): su llave (type y blob: con eso se escribe authorized_keys), su huella,
# su cuenta y su confianza
REMOTE_FIELDS = ("fp", "type", "blob", "trusted", "disabled", "breakglass", "account")


def _remote_hardens(prev: dict | None, cur: dict | None) -> bool:
    """L3-6: ¿el cambio en los equipos de `arx remote` solo endurece? Quitar un equipo, desactivarlo o quitarle la
    confianza, y apagar el rompecristales, sí; añadir uno, cambiar su llave, darle confianza o encender el
    rompecristales, no (eso lo tiene que anunciar alguien con cuenta)."""
    if cur is None:
        return True
    if _unreadable(cur):
        return False
    prev = prev or {"devices": {}}
    for i, d in (cur.get("devices") or {}).items():
        old = (prev.get("devices") or {}).get(i)
        if old is None or any(d.get(k) != old.get(k) for k in ("fp", "type", "blob", "account")):
            return False
        if (d.get("trusted") and not old.get("trusted")) or (d.get("breakglass") and not old.get("breakglass")):
            return False
        if old.get("disabled") and not d.get("disabled"):
            return False
    return True


def _remote_differ(prev: dict | None, cur: dict | None) -> list[str]:
    """Los equipos de `arx remote` que cambian entre una lista y otra (para el aviso)."""
    a, b = (prev or {}).get("devices") or {}, (cur or {}).get("devices") or {}
    return sorted(str(i) for i in set(a) | set(b) if a.get(i) != b.get(i))


def _hardens_state(key: str, cur: dict | None) -> bool:
    """¿Lo que hay ahora solo endurece? Sin fichero no hay pausa ni modo «observar»; «proteger» endurece. Borrar el sello
    de los paquetes, sus llaves o la hora de confianza NO endurece nada (C2)."""
    if key in SERVICE_ONLY or _unreadable(cur):
        return False
    if cur is None:
        return True
    return key == "mode" and cur.get("mode") in ("protect", "proteger")


DOTTED = "\u2024"   # «․»: el «.» de una clave que lo trae (y el propio «․», doble): ninguna regla la conoce


def _flat_key(k: str) -> str:
    """El nombre de una clave en la forma plana: sin «.» (va como DOTTED + «1») y sin confundirse con otra (un DOTTED
    escrito va doble). Dos claves distintas nunca dan el mismo nombre."""
    return k.replace(DOTTED, DOTTED * 2).replace(".", DOTTED + "1") if ("." in k or DOTTED in k) else k


def _flat(d, prefix: str = "", depth: int = 0, paths: dict | None = None, at: tuple = ()) -> dict:
    """{«a.b.c»: valor} de un dict anidado. Una clave escrita con un punto dentro («gate.mode» tal cual) no se confunde
    con la anidada (no la tapa ni la pisa): su nombre lleva DOTTED, que ninguna regla conoce (rev-desbloqueo, 1). Con
    `paths`, también {nombre plano: la ruta de claves de verdad}."""
    out = {}
    for k, v in (d or {}).items():
        k = str(k)
        if k == config.IN_FORCE_MARK:
            continue                     # la marca de «en vigor» no es una clave de la configuración
        key = prefix + _flat_key(k)
        if isinstance(v, dict) and depth < 3 and v and key == prefix + k:
            out.update(_flat(v, key + ".", depth + 1, paths, (*at, k)))
        else:
            out[key] = v
            if paths is not None:
                paths[key] = (*at, k)
    return out


_GUARD_RANK = {"off": 0, "observe": 1, "enforce": 2}
_GATE_RANK = {"off": 0, "observe": 1, "prevent": 2}
GATE_SINCE_SLACK_S = 3600.0   # gate.since puesto ahora (arx gate on): con la hora de quien lo escribe, como mucho esto antes


def _as_list(v) -> list | None:
    return list(v) if isinstance(v, (list, tuple)) else ([] if v is None else None)


def _since_hardens(old, new, present: bool) -> bool:
    """gate.since, desde cuándo observa el gate (arx gate prevent pide OBSERVE_DAYS desde ahí). Quitarlo o llevarlo
    hacia delante solo alarga la observación; llevarlo hacia atrás, o un valor que no se entiende, la acortaría."""
    from datetime import datetime, timezone
    if not present or new is None:
        return True

    def when(v):
        try:
            t = datetime.fromisoformat(str(v))
            return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
        except (TypeError, ValueError):
            return None
    t_new = when(new)
    if t_new is None:
        return False
    if old is not None:
        t_old = when(old)
        return t_old is not None and t_new >= t_old
    return t_new >= time.time() - GATE_SINCE_SLACK_S


def _gate_free(key: str, old, new, present: bool) -> bool:
    """Las claves de gate.* (arx gate …), una a una: lo que solo endurece no pide cuenta."""
    sub = key[len("gate."):]
    if sub == "mode":
        if not present:
            return False                  # sin modo: «off»
        return _GATE_RANK.get(str(new), -1) >= _GATE_RANK.get(str(old or "off"), 99)
    if sub == "since":
        return _since_hardens(old, new, present)
    if sub == "files":
        return present and new is not False
    if sub in ("allow",):
        # lo que se deja ejecutar: un subconjunto de lo que había endurece; añadir o ampliar, pide cuenta
        a, b = _as_list(old), _as_list(new if present else [])
        return a is not None and b is not None and all(r in a for r in b)
    if sub in ("immutable", "deny_sha256", "dirs"):
        # lo que se niega o se vigila: añadir endurece; quitar, pide cuenta
        a, b = _as_list(old), _as_list(new if present else [])
        return a is not None and b is not None and all(r in b for r in a)
    return False                          # gate.backend y lo que no se conoce: con cuenta


# las claves de config.json que una orden oficial escribe y cómo se juzga su cambio (prueba guardiana:
# tests/test_0112_config_claves.py). «rule»: _free_change las juzga una a una; «schema»: config_cli._schema();
# «account»: cambiarlas pide siempre cuenta
CONFIG_KEYS = {
    "lang": "rule", "telemetry": "rule", "license": "rule", "accounts_since": "rule", "auth_word": "rule",
    "protect.enabled": "rule", "modules.guard": "rule", "modules.signed_only": "rule", "ai.shadow": "rule",
    "ransomware.canaries": "rule", "vulns.enabled": "rule", "accounts.require_key": "rule", "ai.level": "rule",
    "gate.mode": "rule", "gate.since": "rule", "gate.files": "rule", "gate.allow": "rule", "gate.immutable": "rule",
    "gate.deny_sha256": "rule", "gate.dirs": "rule", "gate.backend": "account", "ransomware": "rule",
    "accounts": "account", "canaries": "account", "network.participate": "account", "witness.targets": "account",
    # alta12: lo que escriben arx setup y las órdenes de la IA, la exportación, la inteligencia y el testigo (todo con
    # cuenta: ninguna tiene una regla de lo que solo endurece)
    "providers": "account", "fallback_order": "account", "ai.models": "account", "ai": "account",
    "baseline_days": "account", "console": "account", "crowdsec": "account", "export": "account", "intel": "account",
    "ip_response": "account", "license_tier": "account", "llm_identity_actions": "account", "network": "account",
    "notify": "account", "out_of_bounds": "account", "scope": "account", "vulns": "account", "witness": "account",
    "kernel.valuable.trees": "rule",
}


# la orden de Arx con que se cambia bien cada clave (lo que pide cuenta, con la cuenta)
KEY_COMMANDS = (("gate.mode", "sudo arx gate on|observe|prevent|off"), ("gate.allow", "sudo arx gate allow …"),
                ("gate.immutable", "sudo arx gate immutable …"), ("gate.backend", "sudo arx gate backend …"),
                ("protect.", "sudo arx protect on|off"), ("modules.", "sudo arx protect modules …"),
                ("accounts.require_key", "sudo arx config set accounts.require_key …"))


def _recover_each(names) -> str:
    """alta12: cada cuenta que no casa con lo que guarda el gate (cambiada, p. ej., con una versión anterior), con la
    orden que la recupera."""
    good = [str(n) for n in (names or []) if DIFFER_NAME.fullmatch(str(n))]
    if not good:
        return ""
    return " " + tr("Each of those accounts gets back in with its 12 words: {cmds}",
                    cmds="  ·  ".join(f"sudo arx account recover {n}" for n in good))


def _recover_all() -> str:
    """alta12 («previous»): cada cuenta de accounts.json, con la orden que la recupera."""
    from arx import accounts
    try:
        names = sorted(accounts.load()["accounts"])
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect._recover_all", _err)
        names = []
    return _recover_each(names) if names else " " + tr("Each account, with:  sudo arx account recover <account>")


def _way_for(keys) -> str:
    """« La orden para hacerlo bien: …» de las claves cambiadas que tienen la suya."""
    ways = []
    for k in keys:
        for prefix, cmd in KEY_COMMANDS:
            if str(k) == prefix or (prefix.endswith(".") and str(k).startswith(prefix)):
                if cmd not in ways:
                    ways.append(cmd)
    return (" " + tr("The Arx command to change it (with an account for what asks for one): {cmds}",
                     cmds="  ·  ".join(ways))) if ways else ""


# alta12: lo que cambia sin cuenta, por su nombre exacto y con su motivo. Nada por prefijo: una clave nueva que empiece
# igual que una de estas no nace libre; lo que no está aquí (ni en las reglas de abajo) pide cuenta
FREE_KEYS = {
    "lang": "el idioma de los textos: no cambia qué se vigila ni quién manda",
    "telemetry.consent": "el consentimiento de la telemetría lo decide root (arx telemetry)",
    "telemetry.decided_at": "lo escribe esa misma orden: cuándo se decidió",
    "telemetry.install_id": "lo escribe esa misma orden: el identificador anónimo, solo con el consentimiento",
}
AI_LEVEL_KEYS = ("ai.level.crit", "ai.level.high", "ai.level.med", "ai.level.low")


def _trees_free(old, new) -> bool:
    """kernel.valuable.trees: sin cuenta solo se baja el presupuesto propio de un árbol que ya lo tenía. Los mismos
    árboles, en el mismo orden y sin nada más cambiado; ponerle uno, quitárselo o tocar la lista, con cuenta."""
    def one(t) -> tuple:
        if not isinstance(t, dict):
            return t, None
        n = t.get("budget")
        return {k: v for k, v in t.items() if k != "budget"}, n
    if not (isinstance(old, list) and isinstance(new, list) and len(old) == len(new)):
        return False
    for a, b in zip(old, new):
        (pa, na), (pb, nb) = one(a), one(b)
        if type(pa) is not type(pb) or pa != pb:
            return False
        if na != nb and not (type(na) is int and type(nb) is int and 0 < nb < na):
            return False
    return True


def _free_change(key: str, old, new, present: bool, schema: dict) -> bool:
    """¿Ese cambio de configuración no necesita cuenta? Lo que solo endurece y la contabilidad de Arx (FREE_KEYS), cada
    cosa por su nombre. Lo que no se conoce, no: ante la duda se avisa."""
    if key in FREE_KEYS:
        return True
    if key == "accounts_since":
        return present
    if key == "auth_word" or key.startswith("auth_word."):
        return not present                      # la palabra desaparece al crear el superadmin; cambiarla, no
    if key == "protect.enabled":
        return new is True
    if key == "modules.guard":
        return _GUARD_RANK.get(str(new), -1) >= _GUARD_RANK.get(str(old or "off"), 0)
    if key == "modules.signed_only":
        return new == "on"
    if key in ("ai.shadow", "ransomware.canaries", "vulns.enabled", "accounts.require_key"):
        return new is True
    if key in AI_LEVEL_KEYS:
        try:
            return present and int(new) <= int(old)
        except (TypeError, ValueError):
            return False
    if key.startswith("gate."):
        return _gate_free(key, old, new, present)
    if key == "kernel.valuable.trees":
        return _trees_free(old, new)
    spec = schema.get(key)
    if spec is not None:
        value = new if present else spec.get("default")
        return value in (spec.get("harden") or [])
    return False


# Lo que el gate hace cumplir desde la configuración que da por buena (verificación S5/C7)
GATE_ENFORCED = ("channels.loosen", "accounts.require_key", "protect.", "modules.")
# Las órdenes que escriben config.json entera con lo que contestó quien la lleva: su pase vale para todo
WHOLE_CONFIG_OPS = ("setup", "protect-adopt")
# Lo que el pase de cada SUBORDEN puede cambiar de config.json (de lo que pide cuenta): las claves exactas. Una entrada
# acabada en «-» vale para la suborden con su argumento («accept-<huella>», «export-add-<nombre>»); las demás, solo
# exactas: ninguna entrada «madre» («gate») cubre sus subórdenes, y una suborden sin entrada no avala nada. En una
# clave que es una lista, además, la orden anuncia qué añade y qué quita (accounts.announce) y el gate solo lo toma si
# el valor nuevo es lo avalado ± eso. `config set <clave> …` cubre esa clave sola. La guardiana de las pruebas recorre
# el parser y las acciones de pase y exige que cada suborden esté aquí o en NO_CONFIG_OPS.
_AI_KEYS = ("providers.{arg}", "fallback_order", "ai.models.*.{arg}")   # {arg}: el proveedor de la suborden
OP_KEYS = {
    "protect-off": ("protect.enabled",),
    "protect-modules-guard": ("modules.guard",), "protect-modules-signed": ("modules.signed_only",),
    "ai-key-set-": _AI_KEYS, "ai-key-remove-": _AI_KEYS,
    "ai-level": ("ai.level",), "ai-shadow-off": ("ai.shadow",),
    "console-actions": ("console.actions_from",),
    "export-add-": ("export.sinks",), "export-rm-": ("export.sinks",),
    "canaries-trust": ("canaries.trust",), "canaries-known-reader": ("canaries.known_readers",),
    "canaries-baits-remove": ("ransomware.canaries",),
    "gate-prevent": ("gate.mode",), "gate-observe": ("gate.mode",), "gate-off": ("gate.mode",),
    "gate-allow": ("gate.allow",), "gate-immutable-remove": ("gate.immutable",), "gate-backend-": ("gate.backend",),
    "intel-abuseipdb": ("intel.abuseipdb.report", "intel.abuseipdb.off"),
    "abuseipdb-report-on": ("intel.abuseipdb.report",),
    "crowdsec": ("crowdsec.lapi", "crowdsec.ca"), "crowdsec-off": ("crowdsec",),
    "network-join": ("network.participate",), "network-leave": ("network.participate",),
    "witness-add": ("witness.targets",), "witness-remove": ("witness.targets",),
    "witness-deadman": ("witness.deadman_url", "witness.deadman_fail_url"),
    "vulns-off": ("vulns.enabled",),
    "accept-": ("gate.allow",), "confirm-": ("gate.allow",), "proposals-apply": ("gate.allow",),
}
# Las subórdenes cuyo pase no avala nada de config.json (lo suyo va por otro sitio: el gate, las cuentas, el estado)
NO_CONFIG_OPS = frozenset({
    "account-", "ai-pending", "authorize", "authorize---accept-lockout", "authorize-upgrade-", "blocks",
    "close-the-7-day-learning-window-of-the-",
    "config", "fleet-enroll", "learn-as-normal", "learn-on-a-sealed-baseline", "license-", "log-anchor",
    "network-sync", "pause", "proposals-revert", "protect-adopt-accounts", "protect-limits-", "protect-modules-lock",
    "protect-modules-unlock", "protect-reseal", "protect-revert", "protect-tree-accept-", "protect-trust",
    "protect-unlock", "protect-lock", "recover", "remote", "remote-add", "restore", "service-install",
    "service-uninstall", "telemetry-", "unblock", "undo", "unlock", "vaccines-remove", "vulns-apply", "vulns-undo",
    "witness-pause", "witness-test", "yara-",
    # preinst (egress_accept): al estado sellado del gate
    "accept-egress-seen", "accept-egress-",
    # lo que solo endurece o no escribe config.json
    "ai-shadow-on", "gate-on", "gate-deny-hash", "gate-immutable", "gate-status", "gate-log", "gate-run", "gate-relay",
    "gate-backend", "network-status", "network-reviews", "network-preview", "proposals-list", "protect-on",
    "protect-status", "protect-tpm-sync", "protect-tree-accept", "protect-limits", "protect-modules",
    "protect-modules-status", "vulns-list", "vulns-on", "vulns-review", "vulns-update",
})


def _op_match(op: str, o: str) -> bool:
    return op.startswith(o) if o.endswith("-") else op == o


def op_keys(op: str) -> tuple | None:
    """Lo que cubre el pase de esa suborden (la entrada exacta, o la de su forma con argumento; la más larga que case,
    de OP_KEYS o de NO_CONFIG_OPS: «accept egress …» no es «accept <huella>»); None si no está o no escribe config. En
    una entrada con argumento, «{arg}» es el de la suborden: «ai key set kimi» cubre providers.kimi, no otro."""
    op = str(op or "")
    for o in sorted({*OP_KEYS, *NO_CONFIG_OPS}, key=len, reverse=True):
        if _op_match(op, o):
            if o not in OP_KEYS:
                return None
            arg = op[len(o):] if o.endswith("-") else ""
            keys = OP_KEYS[o]
            if any("{arg}" in k for k in keys) and not re.fullmatch(r"[a-z0-9_]+", arg):
                return ()                     # sin un argumento que sea un nombre: nada
            return tuple(k.replace("{arg}", arg) for k in keys)
    return None


def _covered(key: str, own) -> bool:
    """¿La clave plana es una de las cubiertas o cuelga de ella? «*» vale por un nivel («ai.models.*.kimi»)."""
    parts = key.split(".")
    for p in own:
        pat = p.rstrip(".").split(".")
        if p.endswith(".") and len(parts) <= len(pat):
            continue                          # «x.»: solo lo de debajo
        if len(parts) >= len(pat) and all(a == "*" or a == b for a, b in zip(pat, parts)):
            return True
    return False


def _without(items: list, drop) -> list:
    out = list(items)
    for x in drop or []:
        if x in out:
            out.remove(x)
    return out


def list_change_extra(old_v, new_v, change) -> list:
    """Lo que sobra en la lista nueva frente a lo avalado ± el cambio que anunció la orden ({"add": […],
    "remove": […], "order": la lista entera si solo cambió el orden}); vacío si casa."""
    if not isinstance(change, dict):
        return list(new_v) if isinstance(new_v, list) else [new_v]
    base = list(old_v) if isinstance(old_v, list) else []
    applied = _without(base, change.get("remove")) + [x for x in (change.get("add") or [])]
    new_l = list(new_v) if isinstance(new_v, list) else []
    if applied == new_l:
        return []
    if not _without(applied, new_l) and not _without(new_l, applied) and change.get("order") == new_l:
        return []                                    # los mismos, en el orden que dio la orden
    extra = _without(new_l, applied)
    return extra or [x for x in new_l if x not in applied] or new_l


def config_outside_op(op: str, old: dict | None, new: dict | None, change: dict | None = None) -> list[str]:
    """Las claves que cambiaron pidiendo cuenta y que el pase (su acción, `op`) no cubre: las que no son de esa
    suborden, y en las listas, lo que no es lo avalado ± el cambio que anunció."""
    return sorted(config_outside_extra(op, old, new, change))


def config_outside_extra(op: str, old: dict | None, new: dict | None, change: dict | None = None) -> dict:
    """{clave: lo que sobra (en una lista, sus elementos; si no, [])} de lo que el pase no cubre."""
    from arx import accounts
    sus = config_suspicious(old, new)
    op = str(op or "")
    if op in WHOLE_CONFIG_OPS or op.startswith(tuple(o + "-" for o in WHOLE_CONFIG_OPS)):
        return {}
    if op.startswith("config-set-"):
        def mine(k):
            return op == accounts._slug("config set " + k) or op.startswith(accounts._slug("config set " + k) + "-")
    else:
        own = op_keys(op) or ()

        def mine(k):
            return _covered(k, own)
    a, b = _flat(old), _flat(new)
    lists = (change or {}).get("lists") if isinstance(change, dict) else None
    lists = lists if isinstance(lists, dict) else {}
    out = {}
    for k in sus:
        if not mine(k):
            out[k] = []
        elif isinstance(a.get(k), list) or isinstance(b.get(k), list):
            extra = list_change_extra(a.get(k), b.get(k), lists.get(k))
            if extra:
                out[k] = extra
    return out


def config_suspicious(old: dict | None, new: dict | None) -> list[str]:
    """Las claves de config.json que cambiaron de una forma que pide cuenta (vacío: todo endurece o es contabilidad)."""
    try:
        from arx.modules import config_cli
        schema = config_cli._schema()
    except Exception:  # noqa: BLE001 - sin el esquema, nada se da por inofensivo
        schema = {}
    a, b = _flat(old), _flat(new)
    return [k for k in sorted(set(a) | set(b))
            if a.get(k) != b.get(k) and not _free_change(k, a.get(k), b.get(k), k in b, schema)]


def _accounts_body(snap: dict | None) -> str | None:
    from arx import accounts
    return accounts.body_print(snap)


def _accounts_print(snap: dict | None) -> str | None:
    from arx import accounts
    return accounts.snapshot_print(snap)


def word_print(stored: dict | None) -> str | None:
    """Una huella de la palabra guardada (su hash scrypt), para comparar sin moverla."""
    if not isinstance(stored, dict) or not stored.get("hash"):
        return None
    return hashlib.sha256(json.dumps(stored, sort_keys=True).encode()).hexdigest()[:16]


# ── quién es Arx ─────────────────────────────────────────────────────────────
def _descendants(d: str) -> int | None:
    """Cuántos cgroups cuelgan de `d` (cgroup.stat); None si no se sabe (cgroup v1, un árbol de prueba)."""
    try:
        with open(os.path.join(d, "cgroup.stat"), newline="\n") as f:
            for line in f:
                if line.startswith("nr_descendants "):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


# ── el árbol de cgroups, desde un descriptor de su raíz (0.1.2 · cgvista, rev-lanzamiento2 M1) ───────────────────
# Lo que el gate protege en el núcleo (los directorios de las unidades de Arx y sus ficheros de control), las horas del
# ancla del lanzamiento y quién hay en cada cgroup se leen desde la raíz de cgroup2 abierta una vez (arx.cgroupfs.Root:
# cgroup2 de verdad, y la raíz, no la de un espacio de nombres), con openat2 sin cruzar montajes. Un árbol que no es el
# de /sys/fs/cgroup (las pruebas) se abre donde está.
_cgroot: dict = {"root": None, "why": None}


def _cg_root():
    """La raíz de verdad (cgroup2): CGROUP_ROOT o, en un árbol híbrido, su unified/. None si no hay (y por qué, en
    _cgroot["why"])."""
    from arx import cgroupfs
    r = _cgroot["root"]
    if r is not None and r.fd >= 0:
        return r
    why = None
    for path in (CGROUP_ROOT, os.path.join(CGROUP_ROOT, "unified")):
        try:
            # H1 de rev-clase7: una copia separada del montaje (lo montado debajo en este espacio de montajes no tapa
            # nada de lo que se mira); sin poder hacerla, la ruta
            r = cgroupfs.Root(path, clone=True)
        except OSError as e:
            why = why or f"{path}: {e}"
            continue
        _cgroot.update(root=r, why=None)
        return r
    _cgroot.update(root=None, why=why)
    return None


@contextlib.contextmanager
def _cg_view(root: str):
    """(raíz, ruta relativa de `root` en ella, ¿es la de verdad?). Para /sys/fs/cgroup, la raíz abierta una vez; para un
    árbol de prueba, uno abierto en el directorio más alto que sigue siendo del árbol (tiene cgroup.controllers)."""
    from arx import cgroupfs
    ab = os.path.abspath(root)
    if ab == CGROUP_ROOT or ab.startswith(CGROUP_ROOT + "/"):
        r = _cg_root()
        if r is None:
            yield None, None, True
            return
        yield r, os.path.relpath(ab, CGROUP_ROOT).replace("unified/", "", 1) if ab != CGROUP_ROOT else "", True
        return
    top = ab
    while os.path.exists(os.path.join(os.path.dirname(top), "cgroup.controllers")) and os.path.dirname(top) != top:
        top = os.path.dirname(top)
    try:
        r = cgroupfs.Root(top, magic=None)
    except OSError:
        yield None, None, False
        return
    try:
        yield r, os.path.relpath(ab, top) if ab != top else "", False
    finally:
        r.close()


def _rel(*parts: str) -> str:
    return "/".join(p.strip("/") for p in parts if p and p.strip("/") not in ("", "."))


def _cg_descendants(r, rel: str) -> int | None:
    """Como _descendants, desde la raíz."""
    try:
        for line in textlines(r.read(_rel(rel, "cgroup.stat")).decode("ascii", "replace")):
            if line.startswith("nr_descendants "):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _cg_pids(r, rel: str, name: str) -> list[int] | None:
    try:
        return [int(x) for x in r.read(_rel(rel, name)).split() if x.isdigit()]
    except OSError:
        return None


def _cgroup_members(unit: str, root: str = CGROUP) -> list[int]:
    """Los procesos del cgroup de la unidad y de sus cgroups de dentro. rc12: el gate lo pide cada 2 s y os.walk listaba
    los ~35 ficheros de control de cada cgroup (0,7-0,9 ms); cgroup.stat dice si hay cgroups dentro, y casi nunca los
    hay. Estar aquí NO es ser Arx (revisión S2): ver `_procs_of`. cgvista: desde la raíz, sin cruzar montajes."""
    out: list[int] = []
    with _cg_view(_unit_root(unit, root)) as (r, base, _real):
        if r is None:
            return out
        stack = [_rel(base, unit)]
        while stack:
            d = stack.pop()
            out += _cg_pids(r, d, "cgroup.procs") or []
            if _cg_descendants(r, d) == 0:
                continue
            try:
                stack += [_rel(d, n) for n, isdir in r.listdir(d) if isdir]
            except OSError:
                continue
    return out


# ── quién es Arx: el proceso que systemd lanzó para la unidad, y su descendencia (revisión 0.1.2, S2; verificación
# S-N1, S-N2, S-N4; verificación final N1) ──
# La pertenencia al cgroup la escribe cualquiera con root (cgroup.procs, un subgrupo, un ExecReload), y el MainPID que
# dice systemd también: root le manda `MAINPID=<suyo>` con las credenciales del guardián y systemd lo acepta (a root le
# acepta un pid de fuera de la unidad) y mueve con ello ExecMainStartTimestamp. La verificación final (N1) lo llevó al
# extremo: con el gate recién reiniciado, «systemd dice otro» dejaba la unidad sin nadie que fuera Arx, y el barrido de lo
# ajeno mataba al guardián de verdad (systemd seguía «active» con el falso y no lo rearrancaba). La identidad es, por eso:
#   · los CANDIDATOS de la unidad: hijos de pid 1 (systemd lanza el proceso principal él mismo), nacidos en el arranque
#     de la unidad o después (InactiveExitTimestampMonotonic, sin margen hacia atrás: un falso nacido un segundo antes de
#     un rearranque ya no cuela), con la orden de la unidad, entera, y que corren el programa de Arx y solo ese
#     (arxprog.why_not: cuenta, intérprete, lo que carga y lo que ve), lanzados por una unidad que Arx reconoce como suya
#     (unitcheck). Lo que no lo cumple no es candidato: ni es Arx ni crea duda (_refused, con el porqué). El cgroup solo
#     desempata (N2: sacar al guardián del suyo no le quita la identidad);
#   · con UN candidato, ese es Arx, diga systemd lo que diga: si systemd nombra otro, ese otro se apunta como
#     falsificado (`_forged`), con su aviso crítico, y el barrido de lo ajeno se suspende (nunca se mata por una identidad
#     en disputa);
#   · con DOS o más, nadie es el servicio (`_ambiguous`): se protegen todos en el núcleo como hijos (ROLE_CHILD), no se
#     da a ninguno permiso de servicio en el socket, no se barre y se avisa en crítico;
#   · un gate que ya aceptó a uno lo conserva mientras viva (cada 10 s mira si systemd dice otro).
# Sin arranque de la unidad que comparar (systemd no lo dice), no se descarta a nadie por la hora. En systemd < 254 un
# rearranque automático no pasa por «inactive» y el arranque de la unidad es el primero: el guardián rearrancado sigue
# naciendo después, y un falso de antes del primer arranque sigue fuera; uno de después solo consigue la duda (ningún
# servicio, aviso crítico), no la identidad.
# Lo que desciende del proceso principal por ppid (nft, journalctl…) se sigue por /proc, no por el cgroup (N2). Esos hijos
# se protegen, pero NO son el servicio (N4): un nft cambiado o un ld.so.preload no da permisos de servicio en el socket
# ni deja trazar al gate (rol propio en el núcleo, ROLE_CHILD).
_main_cache: dict = {}         # unidad → (pid, comienzo en ticks, cuándo se preguntó a systemd)
_forged: dict = {}             # unidad → el pid que systemd da y no es Arx (N1)
_ambiguous: dict = {}          # unidad → los candidatos, cuando hay más de uno (verificación final N1)
_unresolved: dict = {}         # unidad → cuándo se miró sin encontrar a nadie (para no recorrer /proc en cada pregunta)
_doubt: dict = {}              # unidad → por qué hay duda: "many" (dos o más) o "early" (uno nacido antes del lanzamiento)
_refused: dict = {}            # unidad → {pid: por qué no es Arx} de los que llevan su orden y no pasan la comprobación
_images: dict = {}             # unidad → lo que corría (arxprog.image) el proceso aceptado: si cambia, se comprueba otra vez
MAIN_RECHECK_S = 10.0          # cada cuánto, con el MainPID ya aceptado, se mira si systemd dice otro
UNRESOLVED_RECHECK_S = 1.5     # sin nadie (unidad parada, o rearrancando), cada cuánto se vuelve a buscar
LINEAGE_DEPTH = 16


def _boot_clock() -> float:
    """Segundos desde el arranque, con la suspensión (CLOCK_BOOTTIME): el mismo en todos los procesos y nadie lo pone a
    mano (rev-integra2, G2). Sin él (fuera de Linux), el monotónico."""
    clk = getattr(time, "CLOCK_BOOTTIME", None)
    if clk is not None:
        with contextlib.suppress(OSError):
            return time.clock_gettime(clk)
    return time.monotonic()


def _stat(pid: int) -> tuple[int, int] | None:
    """(ppid, comienzo en ticks) de /proc/<pid>/stat, o None si ya no existe."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as f:
            raw = f.read().decode("utf-8", "replace")
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), int(rest[19])
    except (OSError, ValueError, IndexError):
        return None


def _exe_argv(pid: int) -> tuple[str, list[str]] | None:
    try:
        # readlink, no realpath: seguir /proc/<pid>/exe entra en el sistema de ficheros de otro proceso (quizá su FUSE;
        # revisión L4, N8). El enlace ya es la ruta del ejecutable
        exe = os.readlink(f"/proc/{int(pid)}/exe")
        with open(f"/proc/{int(pid)}/cmdline", "rb") as f:
            raw = f.read()
        return exe, [a.decode("utf-8", "replace") for a in raw.removesuffix(b"\0").split(b"\0")] if raw else []
    except (OSError, ValueError):
        return None


def _clk_tck() -> int:
    try:
        return int(os.sysconf("SC_CLK_TCK")) or 100
    except (OSError, ValueError, AttributeError):
        return 100


def _whose_login(pid: int) -> dict:
    """{"session": ¿nació ese proceso de un inicio de sesión? (None si ya no está), "loginuid": de qué cuenta, si lo es}."""
    try:
        with open(f"/proc/{pid}/loginuid", encoding="ascii", newline="\n") as f:
            uid = int(f.read(32))
    except (OSError, ValueError):
        return {"session": None}
    return {"session": False} if uid == 0xFFFFFFFF else {"session": True, "loginuid": uid}


def _suspended() -> float:
    """Segundos que el sistema ha pasado suspendido (CLOCK_BOOTTIME − CLOCK_MONOTONIC): el comienzo de un proceso en
    /proc cuenta la suspensión y el reloj de systemd no."""
    try:
        return max(0.0, time.clock_gettime(time.CLOCK_BOOTTIME) - time.clock_gettime(time.CLOCK_MONOTONIC))
    except (AttributeError, OSError):
        return 0.0


def _quiet_env() -> dict:
    """El entorno para preguntar a systemd: sin NOTIFY_SOCKET (verificación O-N7: `systemctl show` lo heredaba y el
    journal se llenaba de «Got notification message from PID …»)."""
    return {k: v for k, v in os.environ.items() if k not in ("NOTIFY_SOCKET", "WATCHDOG_PID", "WATCHDOG_USEC")}


# ── lo que se le pregunta a systemd, sin lanzar procesos (revisión de gatefix, punto 9) ──────────────────────────
# El gate contesta a fanotify desde su hilo principal, y ese hilo preguntaba a systemd con `systemctl show` (quién es el
# guardián, en qué estado está cada unidad): un hijo que espera a un permiso que solo puede dar quien espera al hijo.
# Ahora: (1) a systemd se le pregunta por su socket privado de D-Bus (arx.sdbus), sin procesos hijos; y (2) en el gate,
# un hilo propio (arx-gate-units) trae cada UNIT_CACHE_S lo de las dos unidades, por una sola conexión, y el resto del
# gate lo lee de esa caché, sin esperar a nadie. Fuera del gate (la CLI, el guardián) se pregunta al momento, por D-Bus
# si es root y si no con `systemctl show`. El gate nunca lanza `systemctl`: sin respuesta de systemd, no sabe (y no barre).
# Verificación de 0c8abc4: la caché caduca. Lo traído hace más de UNIT_STALE_S no se sabe (no da identidad nueva ni
# deja barrer) y el gate avisa en alto de que no puede preguntar a systemd. Cada 2 s (antes 1: medido ≈0,3 % de un
# núcleo); y cuando el gate no reconoce a quien debería (un guardián recién arrancado), pide traerlo ya (`refresh_soon`,
# como mucho cada UNIT_SOON_S).
UNIT_CACHE_S = 2.0
UNIT_STALE_S = 5.0
UNIT_SOON_S = 0.25
_UNITS = ("arx.service", "arx-gate.service")
RELAY_UNIT = "arx-gate-relay.service"        # gaterelay.UNIT (aquí sin importarlo: lo lee la caché del gate)
_dns_known: dict = {"gate": None}   # en el gate: si el vigía del DNS está instalado según su estado sellado
_unit_cache: dict = {"on": False, "data": {}, "at": {}}
_unit_wake = threading.Event()


def _relay_present() -> bool:
    """¿Hay un relevo de actualización en marcha? (su socket, o su estado sujetando o pasando el conjunto)"""
    if os.path.exists(RELAY_SOCK):
        return True
    try:
        with open("/run/arx/gate-relay.json", encoding="utf-8", newline="\n") as f:
            return json.load(f).get("phase") in ("holding", "handing")
    except (OSError, ValueError, AttributeError):
        return False


def _identity_units() -> tuple[str, ...]:
    """Las unidades de Arx cuya identidad se sigue: el guardián, el gate y, si está instalado, el vigía del DNS."""
    from arx.modules import dnsearly
    return (*_UNITS, dnsearly.UNIT) if dnsearly.installed() else _UNITS


def _gate_props() -> tuple[str, ...]:
    return ("MainPID", "ControlPID", "ActiveState", "Type", "ControlGroup", "InactiveExitTimestampMonotonic",
            "ActiveEnterTimestampMonotonic", "StateChangeTimestampMonotonic", "DropInPaths", "FragmentPath", "ExecStart",
            "InvocationID",
            "NRestarts", "ExecMainStartTimestampMonotonic") + UNIT_EXEC_PROPS + \
        tuple(p for p in LAUNCH_PROPS if p not in ("InactiveExitTimestampMonotonic", "ActiveEnterTimestampMonotonic"))


def _refresh_units() -> None:
    from arx import sdbus
    # gatepin: el relevo de una actualización (su proceso principal), solo mientras está (su socket): preguntar por una
    # unidad transitoria que ya no existe hace que systemd intente cargarla cada vez y lo diga en el diario
    units = _identity_units() + ((RELAY_UNIT,) if _relay_present() else ())
    got = sdbus.show_many(units, _gate_props())
    if got is None:
        return
    now = time.monotonic()
    for unit in units:
        if isinstance(got.get(unit), dict):
            if unit != RELAY_UNIT:
                got[unit]["_code"] = _read_unit_code(unit, got[unit])
            _unit_cache["data"][unit] = got[unit]
            _unit_cache["at"][unit] = now
    arxprog.verify_pending()                      # los intérpretes que el hilo principal dejó por comprobar


def _units_loop() -> None:
    last = time.monotonic()
    while _unit_cache["on"]:
        woke = _unit_wake.wait(UNIT_CACHE_S)
        _unit_wake.clear()
        if woke:
            time.sleep(max(0.0, UNIT_SOON_S - (time.monotonic() - last)))
        last = time.monotonic()
        try:
            _refresh_units()
        except Exception as _err:  # noqa: BLE001 - la caché se queda con lo último (y caduca); nunca tumba al gate
            vitals.swallowed("selfprotect._units_loop", _err)
            pass


def refresh_soon() -> None:
    """En el gate: trae ya lo de systemd (sin esperar al siguiente repaso del hilo)."""
    if _unit_cache["on"]:
        _unit_wake.set()


def unit_cache_stale(now: float | None = None) -> list[str]:
    """En el gate: las unidades de las que no se sabe nada desde hace más de UNIT_STALE_S."""
    if not _unit_cache["on"]:
        return []
    now = time.monotonic() if now is None else now
    return [u for u in _identity_units() if now - _unit_cache["at"].get(u, -1e18) > UNIT_STALE_S]


_memory = {"locked": None, "why": None}


def lock_memory() -> bool:
    """En el gate (verificación de 0c8abc4, punto 2): toda su memoria, ahora y lo que venga, fuera del swap
    (mlockall, MCL_ONFAULT: solo lo que se toca, no reserva de golpe las pilas). Los secretos de los códigos y la llave
    de datos viven ahí. Con LimitMEMLOCK=infinity en la unidad; si no se puede, se dice en `arx protect`."""
    import ctypes
    import errno
    import sys
    if not sys.platform.startswith("linux") or not hasattr(os, "geteuid") or os.geteuid() != 0:
        _memory.update(locked=False, why="not root on Linux")
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except OSError as e:
        _memory.update(locked=False, why=str(e)[:80])
        return False
    for flags in (1 | 2 | 4, 1 | 2):          # MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT (≥ 4.4), o sin ONFAULT
        if libc.mlockall(flags) == 0:
            _memory.update(locked=True, why=None)
            return True
        e = ctypes.get_errno()
        _memory.update(locked=False, why=os.strerror(e))
        if e != errno.EINVAL:
            break
    return False


def start_unit_cache() -> None:
    """En el gate, al arrancar: la primera lectura aquí mismo y las siguientes en su hilo."""
    if _unit_cache["on"]:
        return
    _unit_cache["on"] = True
    try:
        _refresh_units()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect.start_unit_cache", _err)
        pass
    threading.Thread(target=_units_loop, name="arx-gate-units", daemon=True).start()


def _systemd_show(unit: str, props: tuple[str, ...]) -> dict:
    if _unit_cache["on"]:                         # en el gate: de la caché, sin esperar a nadie ni lanzar nada
        d = _unit_cache["data"].get(unit)
        at = _unit_cache["at"].get(unit)
        if not isinstance(d, dict) or at is None or time.monotonic() - at > UNIT_STALE_S:
            return {}                             # caducada: no se sabe (verificación de 0c8abc4)
        return {p: d[p] for p in props if p in d}
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        from arx import sdbus
        d = sdbus.show(unit, props)
        if d is not None:
            return d
    if not _may_run_systemctl():
        return {}
    try:
        r = runcmd.run(["systemctl", "show", "-p", ",".join(props), unit], capture_output=True, text=True,
                           timeout=5, env=_quiet_env())
    except (OSError, subprocess.TimeoutExpired):
        return {}
    out = {}
    for line in textlines((r.stdout or "")):
        k, _, v = line.partition("=")
        if k in props:
            out[k] = v.strip()
    return out


def _may_run_systemctl() -> bool:
    """¿Se puede preguntar con `systemctl`? No desde un proceso de Arx que no lanza procesos (el gate, el vigía del
    DNS), ni si al otro lado del socket privado de systemd hay otro (systemctl le preguntaría a ese mismo)."""
    from arx import sdbus
    from arx.modules import pkgdb
    return not pkgdb.NO_PROCESSES and sdbus.foreign() is None


def _systemd_main(unit: str) -> int | None:
    try:
        pid = int(_systemd_show(unit, ("MainPID",)).get("MainPID") or 0)
    except ValueError:
        return None
    return pid if pid > 0 else None


def _unit_times(unit: str) -> tuple[float | None, float | None, str]:
    """(salida de «inactive», entrada en «active», Type) de la unidad, en segundos del reloj monotónico; None lo que no
    se sabe. Una sola consulta a systemd (verificación de 7db36d6)."""
    sh = _systemd_show(unit, ("InactiveExitTimestampMonotonic", "ActiveEnterTimestampMonotonic", "Type"))

    def sec(key):
        try:
            us = int(sh.get(key) or 0)
        except ValueError:
            return None
        return us / 1e6 if us > 0 else None
    return sec("InactiveExitTimestampMonotonic"), sec("ActiveEnterTimestampMonotonic"), str(sh.get("Type") or "")


def _arx_argv(pid: int) -> list[str] | None:
    """Los argumentos, si es el programa de Arx (un intérprete de Python que corre arx); None si no."""
    got = _exe_argv(pid)
    if not got:
        return None
    exe, argv = got
    if not os.path.basename(exe).startswith("python"):
        return None
    return argv if arxprog.arx_args(argv) is not None else None


def _said_channel(req: dict) -> str:
    """El canal que dijo una petición, para un aviso: solo si tiene forma de nombre; si no, «?»."""
    said = req.get("channel")
    return said if isinstance(said, str) and re.fullmatch(r"[a-z0-9:._-]{1,40}", said) else "?"


def _serves_device(pid, did: str) -> bool:
    """¿Ese proceso es la orden que atiende a ese equipo de `arx remote`? El programa de Arx con «remote serve --device
    <id>», como lo lanza la orden forzada de su llave en authorized_keys, y dentro de una sesión de la cuenta de `arx
    remote` en el sshd del sistema."""
    got = arxprog.command_of((_arx_argv(pid) if isinstance(pid, int) and pid > 0 else None) or [])
    return got is not None and got[1][:4] == ["remote", "serve", "--device", did] and _in_remote_session(pid)


SESSION_DEPTH = 12   # la orden, sudo (y su monitor, con use_pty), la shell de la cuenta y el sshd de la sesión, con margen


def _in_remote_session(pid) -> bool:
    """¿Cuelga ese proceso de una sesión SSH de la cuenta de `arx remote`? Sube por sus padres (cada uno empezó antes que lo
    que lanzó) hasta el primer sshd: tiene que correr con esa cuenta, con todo lo ejecutable de fiar y sin depurador
    (procid.user_session), y ser el del sistema, él o los sshd de root de los que cuelga sin nada en medio
    (procid.protected: el fichero que corre es el de su ruta, que solo escribe root). Sin preguntar al gestor de paquetes,
    que puede tener la base ocupada: esto lo pide el gate al autorizar. El nombre solo dice qué procesos mirar."""
    from arx.modules import procid, remote
    import pwd
    try:
        uid = pwd.getpwnam(remote.ACCOUNT).pw_uid
    except KeyError:
        return False
    session, st = False, _stat(pid)
    for _ in range(SESSION_DEPTH):
        pid = st[0] if st else 0
        up = _stat(pid) if pid > 1 else None
        if up is None or up[1] > st[1]:
            return False
        st = up
        exe = procid.running_exe(pid) or ""
        if os.path.basename(exe.removesuffix(" (deleted)")) not in procid.SSHD_FAMILY:
            if session:
                return False
            continue
        who = procid._status(pid)
        if who is None or who["uid"][:2] != ([0, 0] if session else [uid, uid]) \
                or not (session or procid.user_session(pid)):
            return False
        session = True
        if procid.protected(None, pid, verify_package=False) in procid.SSHD_FAMILY:
            return True
    return False


def _looks_like_arx(pid: int, unit: str) -> bool:
    """¿Lleva la orden de esa unidad, entera? (lo que corre de verdad: _refusal)"""
    argv = _arx_argv(pid)
    return argv is not None and arxprog.runs_unit(argv, unit)


def _registered(pid: int, unit: str) -> bool:
    """¿Está ese proceso apuntado en un conjunto fijado con el papel de esa unidad? Ahí solo escribe quien ya lo estaba: lo
    comprobó el gate de entonces, y sigue siendo el mismo proceso."""
    role = dict(PROTECTED_UNITS).get(unit)
    return role is not None and registered_as(pid, role)


UNIT_WORDS = {"arx.service": "guard", "arx-gate.service": "gate run", "arx-dnsearly.service": "service dns-watch"}


def _own_unit_texts(unit: str, paths: list[str]) -> list[str]:
    """Lo que Arx pone en esa unidad: su texto, con la orden que lleva (si es la de Arx), y sus drop-ins."""
    from arx.modules import dnsearly, gate, service
    out = {"arx.service": [DROPIN_TEXT], "arx-gate.service": [DROPIN_GATE_TEXT],
           "arx-dnsearly.service": [DROPIN_DNS_TEXT]}.get(unit, [])
    words = UNIT_WORDS.get(unit)
    for path in paths if words else ():
        m = re.search(rf"^ExecStart=(\S.*?) {words}( --enforce)?$", unitcheck.read(path) or "", re.M)
        if m and _unit_command((m.group(1) + " " + words + (m.group(2) or "")).split(), unit):
            out = out + [service.unit_text(m.group(1), bool(m.group(2))) if unit == "arx.service" else
                         gate.unit_text(m.group(1)) if unit == "arx-gate.service" else dnsearly.unit_text(m.group(1))]
    return out


def _unit_command(words: list[str], unit: str) -> bool:
    """¿Es esa, entera, la orden de la unidad? (como va en ExecStart)"""
    got = arxprog.command_of(words)
    return got is not None and got[0] in arxprog.programs() and arxprog.is_role(got[1], unit)


_unit_code_seen: dict = {}     # unidad → (firma de sus ficheros, lo que decide qué código corre y Arx no puso)


def _read_unit_code(unit: str, shown: dict) -> list[str]:
    """Lo que en la unidad (su fichero y todos sus drop-ins) decide qué código corre y Arx no puso (unitcheck). Lee los
    ficheros solo si cambiaron."""
    paths = [p for p in [shown.get("FragmentPath") or "", *(shown.get("DropInPaths") or "").split()] if p.startswith("/")]
    sig = tuple((p, statsig.settling_at(p)) for p in paths)
    hit = _unit_code_seen.get(unit)
    if hit is None or hit[0] != sig:
        hit = (sig, unitcheck.foreign(paths, _own_unit_texts(unit, paths), lambda words: _unit_command(words, unit)))
        if any(str(x).startswith(unitcheck.UNREADABLE) for x in hit[1]):
            return hit[1]                  # un fichero que no se pudo leer: se dice ahora y se vuelve a leer, no se guarda
        _unit_code_seen[unit] = hit
    return hit[1]


def _unit_code(unit: str) -> list[str]:
    """Lo mismo, preguntado ahora: en el gate, lo que leyó su hilo de las unidades."""
    if _unit_cache["on"]:
        d = _systemd_show(unit, ("_code",))
        return list(d["_code"]) if "_code" in d else [arxprog.PENDING]
    return _read_unit_code(unit, _systemd_show(unit, ("FragmentPath", "DropInPaths")))


def _refusal(pid: int, unit: str) -> str | None:
    """Por qué ese proceso, que lleva la orden de la unidad, no es Arx; None si lo es. arxprog.PENDING: aún no se sabe."""
    known = None
    why = arxprog.why_not(pid, defer=_unit_cache["on"])
    if why == arxprog.REPLACED:                # Python se actualizó con él en marcha: vale el que ya estaba comprobado
        known = _registered(pid, unit)
        if not known and _kernel_sets():
            return "interpreter: it was replaced after the process started"
    elif why is not None:
        return why
    code = _unit_code(unit)
    if not code or (_registered(pid, unit) if known is None else known):
        return None
    return arxprog.PENDING if code == [arxprog.PENDING] else "unit: " + "; ".join(code[:3])[:300]


def _kernel_sets() -> bool:
    """¿Hay algún conjunto fijado donde mirar quién estaba comprobado?"""
    from arx.modules import bpflsm
    try:
        return bool(bpflsm.secret_sets())
    except OSError:
        return False


def _all_pids() -> list[int]:
    try:
        return [int(d) for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return []


def _kernel_dev(st_dev: int) -> int:
    """El dev_t que guarda el núcleo (sb->s_dev: MAJOR << 20 | MINOR) a partir del de stat."""
    return (os.major(st_dev) << 20) | os.minor(st_dev)


def forget_identity() -> None:
    """Olvida lo que se sabe de quién es Arx (un gate que arranca de cero; las pruebas)."""
    for d in (_main_cache, _forged, _ambiguous, _unresolved, _doubt, _ident_known, _refused, _images, _unit_code_seen,
              _launched, _unit_at):
        d.clear()
    _unit_silent[0] = float("-inf")
    _dns_known["gate"] = None


ACTIVE_SLACK_S = 0.5           # entre que systemd lanza el proceso principal y apunta la unidad «active» (medido: 0,2 ms)
# systemd apunta la salida de «inactive» DESPUÉS de lanzar el proceso principal (medido en systemd 257: ExecMainStart
# 381,046202 s, InactiveExit 381,046402 s), y el comienzo de un proceso en /proc va en ticks truncados (10 ms). Sin
# margen hacia atrás, el de verdad quedaba fuera según donde cayera el tick y cuánto tardara pid 1 (más con carga):
# el gate se quedaba sin identidad y ningún cliente lo aceptaba («el gate no contesta», cuatro runs de la CI de feat).
# Lo que entra por este margen solo puede crear duda (dos candidatos), nunca llevarse la identidad.
LAUNCH_SLACK_S = 5.0
# Verificación de 0c8abc4, punto 4: lo que entra por ese margen solo crea duda, también cuando es el ÚNICO candidato
# (el de verdad aún sin exec, o un ExecStart cambiado que no es Arx). Un candidato nacido antes del lanzamiento, más
# allá de esta tolerancia, no se lleva la identidad. No es un tick: /proc trunca a ticks y systemd apunta la salida de
# «inactive» 0,2 ms DESPUÉS de lanzarlo; con un tick, el de verdad caía fuera una de cada ~50 veces (y para siempre, la
# duda no se va mientras viva). 50 ms: el de verdad solo, si pid 1 tarda más que eso entre lanzarlo y apuntarlo.
# 0.1.2, lanzamiento: ya no es la regla, solo lo que queda cuando systemd no da horas de antes del fork (ver abajo).
LAUNCH_TOL_S = 0.05

# ── el ancla de antes del fork (0.1.2, lanzamiento) ──
# Todas las horas que systemd da de un arranque son de DESPUÉS del fork: ExecMainStart, la salida de «inactive», la
# entrada en «active». En systemd 252 (Rocky 9, núcleo 5.14) el padre, tras el fork, mete al hijo en el cgroup de la
# unidad (cg_attach: escribe su pid en cgroup.procs) y solo después apunta ExecMainStart. Esa escritura toma el cerrojo
# de escritura de cgroup_threadgroup_rwsem (percpu_down_write, que espera un periodo de gracia de RCU): medido con
# ftrace en pid 1, 51-56 ms; desde /proc, el proceso nacía 52-62 ms antes de ExecMainStart, más que LAUNCH_TOL_S, y el
# guardián y el gate de verdad salían como «nacidos antes del lanzamiento» (aviso crítico).
# El ancla es, por eso, una hora de ANTES del fork:
#   · el suelo: lo último que systemd apuntó antes de este lanzamiento, en su reloj monotónico: la comprobación de
#     condiciones (ConditionTimestamp, al pedir el arranque), la entrada en «inactive» y la salida de «active» (un
#     rearranque automático sale de «active» al morir el proceso, también en systemd < 254, donde no pasa por
#     «inactive»). Solo cuenta lo que no es posterior a este lanzamiento (el techo: la salida de «inactive» o la
#     entrada en «active», la más tardía; no ExecMainStart, que root mueve con `MAINPID=`): una parada en curso
#     apunta la salida de «active» con el proceso aún vivo;
#   · la creación del cgroup de la unidad, si es de este lanzamiento: systemd lo crea antes del fork y kernfs da su hora
#     en ns (la más temprana de las tres del directorio: la de acceso no la mueve un fichero de control nuevo, y la de
#     cambio solo avanza). Esa hora es de CLOCK_REALTIME: se pasa al reloj de systemd con el desfase REALTIME −
#     MONOTONIC que el propio systemd midió en el suelo y en el techo, el mayor de los dos (un salto del reloj durante
#     el lanzamiento solo puede adelantarla, nunca retrasarla). Solo vale dentro de [suelo, techo]: un cgroup que
#     sobrevive a un rearranque (systemd < 254 no lo borra en un rearranque automático; tampoco uno con procesos que no
#     salieron) queda por debajo del suelo, y una hora movida con touch o un cgroup creado de nuevo, fuera. Y el LSM
#     del gate niega a quien no es Arx cambiar esas horas (inode_setattr: bpflsm.setattr_program).
# Nacer antes del ancla es nacer antes de que existiera este lanzamiento: «de antes». Sin suelo (systemd no lo dice),
# la regla de antes (LAUNCH_TOL_S antes de la salida de «inactive»).
# rev-lanzamiento (L1): sin la comprobación de condiciones, el suelo de último recurso puede ser la muerte del proceso
# anterior, RestartSec antes del fork. El ancla nunca queda más de LAUNCH_MAX_S antes de la primera hora de systemd de
# justo después del fork de este lanzamiento: la salida de «inactive», si no es anterior al suelo; y con Type=simple sin
# ExecStartPost, la entrada en «active» (llega al lanzarlo). No la de un Type=notify: «active» es READY, segundos después.
# rev-lanzamiento2: solo si el suelo NO es la comprobación de condiciones (L1-b: esa ya está a milisegundos del fork, y
# con pid 1 parado más de LAUNCH_MAX_S el tope dejaría al de verdad «de antes»); y si no hay ninguna de esas horas (un
# Type=notify rearrancado por systemd < 254), ExecMainStart (L1-c): se apunta al lanzarlo, y solo la mueve un MAINPID=
# del propio proceso principal (NotifyAccess=main). Como suelo de último recurso, nunca como techo (r8).
LAUNCH_FLOOR = ("ConditionTimestamp", "InactiveEnterTimestamp", "ActiveExitTimestamp")
LAUNCH_CEIL = ("InactiveExitTimestamp", "ActiveEnterTimestamp")
LAUNCH_PROPS = tuple(f"{k}{m}" for k in LAUNCH_FLOOR + LAUNCH_CEIL for m in ("", "Monotonic"))
LAUNCH_MAX_S = 1.0             # lo más que va el fork por delante de esa hora (medido: 0,2-101 ms)


def _cgroup_born(unit: str) -> float | None:
    """La hora (CLOCK_REALTIME, s) más temprana del directorio del cgroup de la unidad, o None. cgvista: desde la raíz
    de cgroup2 (la de /sys/fs/cgroup, o la de unified/ en un árbol híbrido: la misma que recorre _arx_cgfiles, así que
    su directorio está en `files` y su hora la guarda el núcleo); la jerarquía v1 de systemd, no (N2-a)."""
    with _cg_view(_unit_root(unit)) as (r, base, _real):
        if r is None:
            return None
        try:
            st = r.stat(_rel(base, unit))
        except OSError:
            return None
    return min(st.st_atime_ns, st.st_mtime_ns, st.st_ctime_ns) / 1e9


def _launch_anchor(unit: str) -> float | None:
    """La hora de antes del fork de este lanzamiento de la unidad, en segundos del reloj monotónico (ver arriba); None
    si systemd no da con qué."""
    sh = _systemd_show(unit, LAUNCH_PROPS + ("Type", "ExecStartPost", "ExecMainStartTimestampMonotonic"))

    def stamp(key):
        try:
            mono = int(sh.get(key + "Monotonic") or 0)
        except ValueError:
            return None
        if mono <= 0:
            return None
        try:
            real = int(sh.get(key) or 0)
        except ValueError:
            real = 0                               # `systemctl show` la da como fecha: sin desfase
        return mono / 1e6, ((real - mono) / 1e6 if real > 0 else None)
    ceils = [c for c in (stamp(k) for k in LAUNCH_CEIL) if c]
    if not ceils:
        return None
    ceil = max(ceils, key=lambda c: c[0])
    try:
        main = int(sh.get("ExecMainStartTimestampMonotonic") or 0) / 1e6
    except ValueError:
        main = 0.0
    # L1-c: un Type=notify rearrancado por systemd < 254 tiene las dos horas del techo del lanzamiento anterior (la
    # muerte, su salida de «active», queda después): para elegir el suelo cuenta también ExecMainStart (solo eso: el
    # techo de la hora del cgroup sigue sin ella, r8)
    floors = [(f, k) for f, k in ((stamp(k), k) for k in LAUNCH_FLOOR) if f and f[0] <= max(ceil[0], main)]
    if not floors:
        return None
    floor, floor_key = max(floors, key=lambda fk: fk[0][0])
    anchor = floor[0]
    born = _cgroup_born(unit)
    if born is not None and floor[1] is not None and ceil[1] is not None:
        at = born - max(floor[1], ceil[1])         # con el desfase mayor: la conversión nunca la retrasa
        if floor[0] <= at <= ceil[0]:
            anchor = at
    after = [s[0] for s in (stamp("InactiveExitTimestamp"),) if s and s[0] >= floor[0]]
    if str(sh.get("Type") or "") == "simple" and not str(sh.get("ExecStartPost") or "").strip():
        after += [s[0] for s in (stamp("ActiveEnterTimestamp"),) if s and s[0] >= floor[0]]
    if not after and main > 0:
        after = [main]                         # la de un lanzamiento anterior queda bajo el suelo: max() la ignora
    if after and floor_key != "ConditionTimestamp":
        anchor = max(anchor, min(after) - LAUNCH_MAX_S)
    return anchor


def _born_early(pid: int, times: tuple, anchor: float | None = None) -> bool:
    """¿Nació, seguro, antes de que systemd empezara este lanzamiento de la unidad? Contra el ancla de antes del fork
    (`_launch_anchor`); sin ella, más de LAUNCH_TOL_S antes de la salida de «inactive». Sin corregir la suspensión: el
    comienzo en /proc (CLOCK_BOOTTIME) nunca es anterior al del reloj de systemd, así que lo que ya es anterior sin
    corregir lo es seguro; una suspensión después del lanzamiento no convierte al de verdad en «de antes»."""
    st = _stat(pid)
    if not st:
        return False
    tick = 1.0 / _clk_tck()
    if anchor is not None:
        return (st[1] + 1) * tick < anchor
    began = times[0] if times else None
    if began is None:
        return False
    return (st[1] + 1) * tick < began - LAUNCH_TOL_S


def _candidates(unit: str, times: tuple | None = None) -> list[int]:
    """Los procesos que pueden ser el principal de la unidad: hijos de pid 1, nacidos con este arranque de la unidad,
    con el ejecutable y los argumentos de Arx. Del más antiguo al más nuevo.

    Verificación final N1, variante (a): un falso nacido 1,2 s antes de un rearranque pasaba. No era el margen de 2 s:
    en un rearranque automático la unidad sale de «inactive» cuando muere el proceso (InactiveExitTimestamp), y el
    nuevo se lanza RestartSec después (medido en systemd 257: 10 s). Por eso la ventana va primero contra la entrada
    en «active» (ActiveEnterTimestamp; MAINPID= no la mueve), que es el límite de arriba siempre: nadie lanzado después
    puede ser el proceso principal de este arranque. El de abajo depende del tipo de la unidad (verificación de
    7db36d6): con Type=simple, «active» llega 0,2 ms después de lanzarlo, y se mira desde ACTIVE_SLACK_S antes; con
    Type=notify (arx-gate), «active» es READY, segundos después de lanzarlo, y se mira desde la salida de «inactive»
    (con LAUNCH_SLACK_S: systemd la apunta después de lanzarlo): una copia nacida mientras el gate arranca solo crea
    duda (dos candidatos), nunca se lleva la identidad. Si así no queda nadie (una unidad aún arrancando, o una
    suspensión después del lanzamiento), desde la salida de «inactive» y sin tope: lo peor que deja es la duda, nunca
    dar por Arx a uno de antes.

    Los comienzos de /proc van en el reloj que cuenta la suspensión (CLOCK_BOOTTIME, en ticks truncados: un tick de
    tolerancia) y los de systemd en el que no (CLOCK_MONOTONIC): la primera comparación suma toda la suspensión hasta
    ahora (exacta si no hubo suspensión después del lanzamiento, el caso de un servidor). Sin datos de systemd no se
    descarta a nadie por la hora."""
    began, active, kind = times if times is not None else _unit_times(unit)
    tick = 1.0 / _clk_tck()
    lo = hi = None
    if began is not None:
        susp = _suspended()
        if active is not None and active >= began:
            hi = active + susp + tick
            lo = active - ACTIVE_SLACK_S + susp if kind == "simple" else began - LAUNCH_SLACK_S + susp
        else:
            lo = began - LAUNCH_SLACK_S + susp
    strict, lenient, refused = [], [], {}
    for pid in _all_pids():
        st = _stat(pid)
        if not st or st[0] != 1:
            continue
        at = st[1] * tick
        if began is not None and at < began - LAUNCH_SLACK_S:
            continue
        if not _looks_like_arx(pid, unit):
            continue
        why = _refusal(pid, unit)
        if why is not None:
            if why != arxprog.GONE:
                refused[pid] = why
            continue
        lenient.append((st[1], pid))
        if lo is None or (at >= lo and (hi is None or at <= hi)):
            strict.append((st[1], pid))
    _refused[unit] = refused
    return [pid for _start, pid in sorted(strict or lenient)]


def _untie(unit: str, cands: list[int], claimed: int) -> list[int]:
    """Con varios candidatos: fuera los que no están en el cgroup de la unidad, salvo el que nombra systemd y el que ya
    estaba comprobado. Si así no queda nadie, los de antes."""
    def there(p: int) -> bool:
        cg = _proc_cgroup(p)
        return cg is None or in_unit_cgroup(cg, unit, unsure=True)
    left = [p for p in cands if p == claimed or there(p) or _registered(p, unit)]
    return left or cands


def arx_identity() -> set[tuple[int, int]]:
    """{(tgid, comienzo en ticks)} de lo que es Arx (rev-deteccion10, 1): el guardián y el gate, cada uno el proceso
    principal comprobado de su unidad (_main_pid: sin dudas ni MainPID falsificado), y nunca sus hijos ni nada por su
    cgroup. El propio proceso que pregunta entra solo si es el guardián, el gate o el vigía del DNS en su servicio;
    una orden suelta de la CLI, nunca."""
    out: dict[tuple[int, int], str] = {}
    me = os.getpid()
    for unit in _identity_units():
        pid = _main_pid(unit)
        if pid is None or unit in _ambiguous or _forged.get(unit):
            continue
        if unit not in _UNITS and pid != me:   # el vigía, solo como quien pregunta
            continue
        st = _stat(pid)
        if st:
            out[(pid, st[1])] = unit
    return set(out)


_ident_known: dict = {}        # (tgid, comienzo) → (unidad, lo que corría: arxprog.image)
_ident_lock = threading.Lock()


def known_identity() -> set[tuple[int, int]]:
    """arx_identity, más lo que ya se comprobó y sigue siendo ese mismo proceso (tgid y comienzo) con ese mismo programa (un
    exec cambia dónde está todo en su memoria: arxprog.image): una duda posterior sobre su unidad (otro candidato, un
    MainPID que no cuadra) no le quita a Arx lo suyo a mitad. Nadie nuevo entra sin estar comprobado. Es lo que el gate
    pone en sus mapas."""
    fresh = arx_identity()
    with _ident_lock:
        for key, (_unit, img) in list(_ident_known.items()):
            if key not in fresh and ((_stat(key[0]) or (0, None))[1] != key[1] or arxprog.image(key[0]) != img):
                del _ident_known[key]
        for pid, start in fresh:
            unit = next((u for u, hit in list(_main_cache.items()) if hit[:2] == (pid, start)), None)
            _ident_known[(pid, start)] = (unit, arxprog.image(pid))
        return set(_ident_known)


def known_main(unit: str) -> int | None:
    """El proceso principal comprobado de la unidad, también con una duda posterior."""
    pid = _main_pid(unit)
    if pid is not None:
        return pid
    known = known_identity()
    with _ident_lock:
        return next((p for (p, t), (u, _img) in _ident_known.items() if u == unit and (p, t) in known), None)


def _main_pid(unit: str, now: float | None = None) -> int | None:
    """El proceso principal de la unidad, comprobado (ver arriba); None si no hay ninguno o si hay más de uno."""
    now = time.monotonic() if now is None else now
    hit = _main_cache.get(unit)
    if hit:
        pid, start, asked = hit
        st = _stat(pid)
        if st and st[1] == start and arxprog.image(pid) == _images.get(unit):
            if now - asked >= MAIN_RECHECK_S:
                claimed = _systemd_main(unit)
                _main_cache[unit] = (pid, start, now)
                if claimed and claimed != pid:
                    _forged[unit] = claimed        # N1: systemd dice otro mientras el aceptado vive
                else:
                    _forged.pop(unit, None)
            return pid
        _main_cache.pop(unit, None)
        _images.pop(unit, None)
    seen = _unresolved.get(unit)
    if seen is not None and 0 <= now - seen < UNRESOLVED_RECHECK_S:
        return None
    claimed = _systemd_main(unit)
    if not claimed:                                # para systemd la unidad no tiene proceso principal: no corre
        _unresolved[unit] = now
        _ambiguous.pop(unit, None)
        _doubt.pop(unit, None)
        _forged.pop(unit, None)
        refresh_soon()                             # en el gate: lo de systemd, ya (un servicio recién arrancado)
        return None
    if _systemd_newborn(claimed):
        # verificación de 0c8abc4, punto 4: systemd ya lo lanzó y aún no hizo exec (systemd-executor). Hasta entonces no
        # parece Arx, y una copia nacida en el margen era el único candidato: se llevaba la identidad (y la caché). Sin
        # resolver y sin caché: la pregunta siguiente lo ve ya con su programa (y con la copia, dos: la duda)
        return None
    times = _unit_times(unit)
    image = arxprog.image(claimed)                 # antes de mirar nada: un exec a mitad se nota en la pregunta siguiente
    cands = _candidates(unit, times)
    if len(cands) > 1:
        cands = _untie(unit, cands, claimed)
    early = len(cands) == 1 and _born_early(cands[0], times, _launch_anchor(unit))
    if len(cands) == 1 and not early:
        pid = cands[0]
        _ambiguous.pop(unit, None)
        _doubt.pop(unit, None)
        _unresolved.pop(unit, None)
        if claimed != pid:
            _forged[unit] = claimed                # systemd nombra otro: el de verdad sigue siendo este
        else:
            _forged.pop(unit, None)
        st = _stat(pid)
        if st is None:
            return None
        _images[unit] = image if pid == claimed else arxprog.image(pid)
        _main_cache[unit] = (pid, st[1], now)
        return pid
    _unresolved[unit] = now
    if cands:
        _ambiguous[unit] = cands                   # dos que pueden ser Arx, o uno de antes del lanzamiento: la duda
        _doubt[unit] = "early" if early else "many"
        forged = claimed not in cands
    else:
        _ambiguous.pop(unit, None)                 # nadie: rearrancando (aún sin exec), otro ExecStart o un falso de antes
        _doubt.pop(unit, None)
        refused = _refused.setdefault(unit, {})
        carries = _stat(claimed) is not None and _looks_like_arx(claimed, unit)
        forged = carries and claimed not in refused                              # parece Arx, pero es de antes
        if not carries and _stat(claimed) is not None and _age(claimed) >= NEWBORN_S:
            refused[claimed] = "command: " + " ".join((_exe_argv(claimed) or ("", ["?"]))[1][:8])[:200]
        refresh_soon()
    if forged:
        _forged[unit] = claimed
    else:
        _forged.pop(unit, None)
    return None


def _children(pid: int) -> list[int]:
    """Los hijos de un proceso: /proc/<pid>/task/*/children (cada hilo los suyos); sin ese fichero (CONFIG_PROC_CHILDREN
    apagado), recorriendo los ppid de /proc."""
    try:
        tids = os.listdir(f"/proc/{int(pid)}/task")
    except OSError:
        return []
    out: list[int] = []
    supported = False
    for t in tids:
        try:
            with open(f"/proc/{int(pid)}/task/{t}/children", newline="\n") as f:
                out += [int(x) for x in f.read().split() if x.isdigit()]
            supported = True
        except OSError:
            continue
    if supported:
        return out
    return [p for p in _all_pids() if (st := _stat(p)) and st[0] == pid and p != pid]


def _lineage(main: int) -> list[int]:
    seen = [main]
    frontier = [main]
    for _ in range(LINEAGE_DEPTH):
        nxt = []
        for p in frontier:
            for c in _children(p):
                if c not in seen and len(seen) < 512:
                    seen.append(c)
                    nxt.append(c)
        if not nxt:
            break
        frontier = nxt
    return seen


def _proc_cgroup(pid: int) -> str | None:
    """El cgroup (v2) de un proceso, p. ej. «/arx.slice/arx.service»; None si no se sabe."""
    try:
        with open(f"/proc/{int(pid)}/cgroup", newline="\n") as f:
            for line in f:
                if line.startswith("0::"):
                    return line[3:].strip()
    except OSError:
        return None
    return None


def _unit_cgroup(unit: str, root: str = CGROUP) -> str:
    return "/" + os.path.relpath(os.path.join(root, unit), "/sys/fs/cgroup")


UNIT_AT_S = 5.0                # lo que vale lo que dijo systemd de dónde está una unidad, si el directorio sigue siendo el mismo
UNIT_SILENT_S = 30.0           # si no contestó, lo que se tarda en volver a preguntárselo
_unit_at: dict = {}            # (unidad, cgroup por el que se preguntó) → (cuándo, el id de ese cgroup, lo que dijo systemd)
_unit_silent = [float("-inf")]
STOPPED = ("inactive", "failed")


def systemd_unit_cgroup(unit: str) -> str | None:
    """El cgroup en que systemd tiene la unidad en marcha (su ControlGroup): «» si está parada; None si systemd no contesta
    o si la está arrancando y aún no se lo ha dado."""
    if not _unit_cache["on"] and time.monotonic() - _unit_silent[0] < UNIT_SILENT_S:
        return None
    sh = _systemd_show(unit, ("ControlGroup", "ActiveState"))
    if "ActiveState" not in sh:
        _unit_silent[0] = time.monotonic()
        return None
    if sh["ActiveState"] == "activating" and not sh.get("ControlGroup"):
        return None
    return "" if sh["ActiveState"] in STOPPED else str(sh.get("ControlGroup") or "")


def _cgroup_id(cg: str) -> int | None:
    """El id de ese cgroup (el inodo de su directorio): otro con el mismo nombre, creado después, tiene otro."""
    for root in (CGROUP_ROOT, os.path.join(CGROUP_ROOT, "unified")):
        with contextlib.suppress(OSError):
            return os.stat(root + cg).st_ino
    return None


def in_unit_cgroup(cg: str | None, unit: str, unsure: bool = False) -> bool:
    """¿Es `cg` el cgroup de esa unidad de Arx? De los dos donde puede estar (el de su slice, o el de system.slice si se instaló
    antes de tenerlo y aún no ha vuelto a arrancar), el que systemd tiene ahora para ella, en marcha. Lo que dijo vale
    UNIT_AT_S, mientras el directorio sea el mismo: al volver a arrancar es otro.

    Si systemd no contesta (o no cuadra en el gate, que lo lee de su caché: puede ser de antes de que la unidad volviera a
    arrancar), sigue valiendo aquel en el que está el proceso principal que ya se comprobó. `unsure`: qué decir, cuando
    systemd no contesta, de otro que esté en su slice. True solo donde además lo prueba otra cosa: que quien pregunta es
    ese servicio, su registro en el núcleo, o lo que systemd dice de ese proceso."""
    own = _unit_cgroup(unit)
    if not cg or cg not in (own, _unit_cgroup(unit, LEGACY_CGROUP)):
        return False
    now, ino = time.monotonic(), None if _unit_cache["on"] else _cgroup_id(cg)
    hit = _unit_at.get((unit, cg))
    if hit and ino is not None and hit[1] == ino and now - hit[0] < UNIT_AT_S:
        said = hit[2]
    else:
        said = systemd_unit_cgroup(unit)
        if said is not None:
            _unit_at[(unit, cg)] = (now, ino, said)
    if cg == said:
        return True
    if said is not None and not _unit_cache["on"]:
        return False
    if unsure and said is None and cg == own:
        return True
    main = _main_cache.get(unit)
    with _ident_lock:
        known = {k for k, (u, _img) in _ident_known.items() if u == unit} | ({main[:2]} if main else set())
    return any((_stat(pid) or (0, None))[1] == start and _proc_cgroup(pid) == cg for pid, start in known)


def in_own_unit(unit: str) -> bool:
    """¿Corre este proceso en el cgroup de esa unidad de Arx?"""
    return in_unit_cgroup(_proc_cgroup(os.getpid()), unit, unsure=True)


def _unit_root(unit: str, root: str | None = None) -> str:
    """El slice en que está ahora esa unidad de Arx: el suyo o, mientras systemd la tiene ahí, system.slice."""
    root = root or CGROUP
    if root == CGROUP and systemd_unit_cgroup(unit) == _unit_cgroup(unit, LEGACY_CGROUP):
        return LEGACY_CGROUP
    return root


def _procs_of(unit: str, root: str = CGROUP, now: float | None = None) -> list[int]:
    """Los procesos que SON esa unidad de Arx: su MainPID (de systemd, comprobado) y lo que desciende de él, estén o no
    en su cgroup."""
    main = _main_pid(unit, now)
    if main is None:
        return []
    return _lineage(main)


GATE_PROBE_S = 2.0   # lo que se espera a que conteste el gate que ya tiene el socket


def registered_gate(pid) -> bool:
    """¿Está ese proceso registrado como gate en algún conjunto fijado («who» lo puede leer cualquiera)? Es lo que no
    se pone uno mismo: los argumentos y el cgroup, sí."""
    from arx.modules import bpflsm
    return registered_as(pid, bpflsm.ROLE_GATE)


def registered_as(pid, role: int) -> bool:
    """Lo mismo, con ese papel."""
    from arx.modules import bpflsm
    st = _stat(pid) if pid else None
    if not st:
        return False
    key = bpflsm.who_key(pid, role, st[1])
    try:
        sets = bpflsm.secret_sets()
    except OSError:
        return False
    for path in sets:
        try:
            fd = bpflsm.obj_get(os.path.join(path, "who"), bpflsm.BPF_F_RDONLY)
        except OSError:
            continue
        try:
            bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, fd, key, b"\0" * 4)
            return True
        except OSError:
            continue
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
    return False


def other_gate(path: str = SOCK, timeout: float = GATE_PROBE_S) -> int | None:
    """El pid de otro gate de Arx que escucha en ese socket: vivo, en el cgroup de arx-gate.service y registrado como
    gate en un conjunto fijado (registered_gate: sin conjunto no hay protección del núcleo que le impida a systemd
    pararlo, y no queda ninguno vivo al arrancar otro). Conteste o no (uno frenado tarda), se le pregunta su estado para
    que lo diga. None si no lo hay (nadie escucha, un socket plantado por otro programa, uno que no es el gate)."""
    if not os.path.exists(path):
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            peer = _peer_pid(s)
            if not peer or peer == os.getpid() or not _looks_like_arx(peer, "arx-gate.service") \
                    or not in_unit_cgroup(_proc_cgroup(peer), "arx-gate.service", unsure=True) or not registered_gate(peer):
                return None
            with contextlib.suppress(OSError, ValueError):
                exchange(s, {"op": "status", "from_gate": True})
    except (OSError, ValueError):
        return None
    return peer if _stat(peer) else None


STANDBY_EVERY_S = 1.0


def other_guard(timeout: float = GATE_PROBE_S) -> int | None:
    """El pid de otro guardián de Arx que sigue haciendo su trabajo: el que el gate tiene registrado, vivo (el mismo
    arranque), en el cgroup de arx.service, con el programa de Arx, y que no es este. None si no lo hay o no se sabe."""
    try:
        st = ask_gate({"op": "status"}, timeout=timeout)
    except Exception as _err:  # noqa: BLE001 - sin gate que conteste no se sabe: se arranca como siempre
        vitals.swallowed("selfprotect.other_guard", _err)
        return None
    g = st.get("guard") if isinstance(st, dict) else None
    if not isinstance(g, dict) or not isinstance(g.get("pid"), int) or g["pid"] == os.getpid():
        return None
    pid = g["pid"]
    now = _stat(pid)
    if not now or now[1] != g.get("start") or not _looks_like_arx(pid, "arx.service") \
            or _proc_cgroup(pid) != _unit_cgroup("arx.service"):
        return None
    return pid


def standby(other: int, what: str, notify) -> None:
    """Otro proceso de Arx de la misma unidad sigue vivo y haciendo su trabajo (uno cuya parada negó y que systemd dio
    por parado, con este arrancado en su sitio): este no le quita el sitio ni deja la unidad sin proceso principal.
    Le dice a systemd que está listo, no hace nada más y, cuando el otro se va (o deja de ser ese proceso), vuelve a
    arrancar como él mismo (exec: el mismo proceso de la unidad, sin hueco). Nunca dos haciendo el trabajo, ni ninguno.
    Antes de abrir nada: sin secretos ni barreras todavía (las barreras del gate no dejan hacer exec)."""
    print(tr("▸ {what}: another Arx {what} (pid {pid}) is still running and doing its work: this one waits for it to "
             "leave and then takes over", what=what, pid=other), flush=True)
    first = _stat(other)
    notify("READY=1")
    while True:
        time.sleep(STANDBY_EVERY_S)
        notify("WATCHDOG=1")
        now = _stat(other)
        if now is None or first is None or now[1] != first[1]:
            break
    print(tr("▸ {what}: the other Arx {what} (pid {pid}) left: this one takes over", what=what, pid=other), flush=True)
    runcmd.replace_self()


def _second_gate(pid) -> bool:
    """¿Quien pregunta es otro gate de Arx en el cgroup de su unidad (uno que systemd lanzó con este vivo)?"""
    return bool(pid) and pid != os.getpid() and _looks_like_arx(pid, "arx-gate.service") \
        and in_unit_cgroup(_proc_cgroup(pid), "arx-gate.service", unsure=True) and _peer_ok(pid, cloexec=True)


def _stop_post_of_guard(pid) -> bool:
    """¿Ese pid es lo que systemd está ejecutando ahora para arx.service (su ControlPID: el ExecStopPost de una parada),
    dentro del cgroup de la unidad? Preguntado a systemd en el momento, no a la caché."""
    if pid is None or not in_unit_cgroup(_proc_cgroup(pid), "arx.service", unsure=True):
        return False
    try:
        from arx import sdbus
        got = sdbus.show_many(("arx.service",), ("ControlPID",)) or {}
        return str((got.get("arx.service") or {}).get("ControlPID")) == str(pid) and _peer_ok(pid, unit_role=True)
    except Exception as _err:  # noqa: BLE001 - sin systemd no se puede comprobar: no
        vitals.swallowed("selfprotect._stop_post_of_guard", _err)
        return False


def is_arx(pid) -> bool:
    """¿Es de Arx? Por su identidad: el proceso principal comprobado del guardián, del gate o del vigía del DNS
    (_main_pid), o lo que desciende de uno de ellos por una cadena de padres vivos (journalctl, systemd-run --scope, un
    gestor de paquetes en mantenimiento), o lo que un guardián anterior dejó en marcha (note_launched). Nunca por el cgroup
    ni el nombre de la unidad en la que corre. Un servicio de Arx sabe siempre qué lanzó él, también con la identidad de su
    unidad en duda. Barato: sube por los padres, sin recorrer /proc."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    mains = {}
    for unit in _identity_units():
        main = _main_pid(unit)
        st = _stat(main) if main is not None else None
        if st:
            mains[main] = st[1]
        elif in_own_unit(unit) and (me := _stat(os.getpid())):
            mains[os.getpid()] = me[1]
    born = None
    for _ in range(LINEAGE_DEPTH):
        st = _stat(pid)
        if not st or (born is not None and st[1] > born):
            return False                               # ya no existe, o el número del padre es ahora de otro más nuevo
        if mains.get(pid) == st[1] or (pid, st[1]) in _launched:
            return True
        born, pid = st[1], st[0]
        if pid <= 1:
            return False
    return False


_launched: dict = {}           # (pid, comienzo) → el scope en el que lo dejó un guardián (gestores de paquetes)
LAUNCHED_MAX = 64


def note_launched(items) -> None:
    """Apunta lo que un guardián dejó en marcha en su slice de mantenimiento: [(pid, comienzo, scope)]. Sigue siendo de Arx
    aunque ese guardián ya no esté, mientras sea el mismo proceso."""
    for key in [k for k in list(_launched) if (_stat(k[0]) or (0, None))[1] != k[1]]:
        _launched.pop(key, None)
    for item in list(items or ())[:LAUNCHED_MAX]:
        try:
            pid, start, scope = int(item[0]), int(item[1]), str(item[2])[:120]
        except (TypeError, ValueError, IndexError):
            continue
        if len(_launched) < LAUNCHED_MAX and (_stat(pid) or (0, None))[1] == start:
            _launched[(pid, start)] = scope


def launched() -> list[list]:
    """Lo apuntado que sigue en marcha."""
    note_launched(())
    return [[pid, start, scope] for (pid, start), scope in list(_launched.items())]


_tell_launched = threading.Event()
_teller: list = [None]
_teller_lock = threading.Lock()


def tell_launched(pid: int, scope: str) -> None:
    """En el guardián: apunta lo que acaba de lanzar en su slice de mantenimiento, aquí y en el gate, que se lo dirá al
    guardián siguiente. El gate, desde su propio hilo: quien lanza no espera."""
    st = _stat(pid)
    if not st:
        return
    note_launched([[pid, st[1], scope]])
    _tell_launched.set()
    with _teller_lock:
        if _teller[0] is None or not _teller[0].is_alive():
            _teller[0] = threading.Thread(target=_tell_loop, name="arx-launched", daemon=True)
            _teller[0].start()


def _tell_loop() -> None:
    while True:
        _tell_launched.wait()
        _tell_launched.clear()
        try:
            ask_gate({"op": "arxid", "launched": launched()}, timeout=2.0)
        except Exception as _err:  # noqa: BLE001 - lo repite cada barrido (hand_own_links)
            vitals.swallowed("selfprotect._tell_loop", _err)


def hand_own_links(ids: list[int], state: dict) -> None:
    """En el guardián (ownmark.settle): sus enlaces de ownmark y cómo están, al gate; y lo que tiene lanzado, por si el gate
    es otro que hace un rato. Lo que dejó en marcha un guardián anterior, de vuelta."""
    r = ask_gate({"op": "arxid", "own": {"links": list(ids), **state}, "launched": launched()}, timeout=2.0)
    if isinstance(r, dict):
        note_launched(r.get("launched"))


MAYBE_S = 30.0                 # lo que se espera, desde que nació, a saber si un proceso es el servicio


def maybe_arx(pid) -> bool:
    """¿Se está comprobando aún si este proceso es un servicio de Arx? Mientras tanto no se le para, y se registra y se avisa
    como a cualquiera. La espera termina cuando la unidad tiene a su proceso principal comprobado o a los MAYBE_S de
    nacer; el que systemd nombra como proceso principal no tiene plazo. Con la unidad parada, según lo último que dijo
    systemd, no hay nada que esperar: en el gate, el guardián que arranca se anuncia antes (is_service_now). Conteste o no
    systemd, el núcleo tiene que decir que corre el programa de Arx y solo ese (arxprog)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    st = _stat(pid)
    if not st or st[0] != 1:
        return False
    for unit in _identity_units():
        if in_unit_cgroup(_proc_cgroup(pid), unit, unsure=True) and _looks_like_arx(pid, unit):
            if _main_pid(unit) is not None or (_unit_cache["data"].get(unit) or {}).get("ActiveState") in STOPPED:
                return False
            named = _systemd_main(unit) == pid
            if not named and _boot_clock() - st[1] / _clk_tck() >= MAYBE_S:
                return False
            why = arxprog.why_not(pid, defer=_unit_cache["on"])
            return why in (None, arxprog.PENDING) or named and why == arxprog.REPLACED
    return False


STOP_POST_STATES = ("stop-post", "final-sigterm", "final-sigkill", "final-watchdog")


def verified_stop_post(pid, pidfd: int | None = None, accepted: dict | None = None) -> bool:
    """0.1.2 (gatesign): ¿ese pid es el ExecStopPost de Arx de una parada de arx.service? Preguntado a systemd en el
    acto: es su ControlPID, dentro del cgroup de la unidad, que está en la fase de su ExecStopPost; la unidad no lleva
    drop-ins ni órdenes Exec* que Arx no puso (unit_foreign: su ExecStopPost es el de Arx) ni nada que decida qué código
    corre (unitcheck); y el proceso es el programa de Arx con «service stopped», comprobado como el del guardián
    (arxprog.why_not) y con su pidfd: lo leído es de ese proceso y no de otro que reutilice el pid. Lo usan el firmante del
    gate y el ancla de la parada."""
    if not isinstance(pid, int) or pid <= 1 or not in_unit_cgroup(_proc_cgroup(pid), "arx.service", unsure=True):
        return False
    try:
        from arx import sdbus
        got = (sdbus.show_many(("arx.service",), ("ControlPID", "SubState", "FragmentPath", "DropInPaths", "ExecStart")
                               + UNIT_EXEC_PROPS) or {}).get("arx.service") or {}
    except Exception as _err:  # noqa: BLE001 - sin systemd no se puede comprobar: no
        vitals.swallowed("selfprotect.verified_stop_post", _err)
        return False
    if str(got.get("ControlPID")) != str(pid) or got.get("SubState") not in STOP_POST_STATES:
        return False
    if not str(got.get("ExecStopPost") or "").strip():
        return False
    dropins, execs = unit_foreign("arx.service", accepted, shown=got)
    if dropins or execs:
        return False
    return _read_unit_code("arx.service", got) == [] and arxprog.arx_args(_arx_argv(pid)) == ["service", "stopped"] \
        and arxprog.why_not(pid) is None and _pid_still(pid, pidfd)


def _pid_still(pid: int, pidfd: int | None) -> bool:
    """¿Sigue vivo el proceso de ese pidfd (el de la conexión)? Leído /proc/<pid> antes, lo leído era suyo: mientras
    vive, nadie más tiene su pid. Sin pidfd, uno ahora (lo mismo, desde este momento)."""
    own = None
    if pidfd is None:
        if getattr(_PEER, "cur", None) is not None:
            return False                   # V1 (peerid): en una conexión, sin su pidfd no se abre otro por el número
        from arx.modules import opwrites
        own = opwrites._pidfd(pid)
        pidfd = own if isinstance(own, int) and own >= 0 else None
    if pidfd is None:
        return False
    try:
        signal.pidfd_send_signal(pidfd, 0)
        return True
    except (OSError, AttributeError):
        return False
    finally:
        if own is not None and isinstance(own, int) and own >= 0:
            with contextlib.suppress(OSError):
                os.close(own)


def is_service(pid) -> bool:
    """¿Ese pid es el guardián? Solo su proceso principal (verificación N4: sus hijos se protegen, pero no hablan por él)."""
    procs = _procs_of("arx.service") if pid is not None else []
    # el primero del linaje es el MainPID comprobado; V1 (peerid): y, si habla por una conexión del gate, es él quien
    # tiene ahora su otro extremo
    return bool(procs) and pid == procs[0] and _peer_ok(pid, unit_role=True)


FRESH_WAIT_S = 1.0    # lo que el gate espera, como mucho, a releer lo de systemd ante un guardián que aún no reconoce
FRESH_EVERY_S = 1.0   # y como mucho un refresco por esta vía cada tanto, pidan los que pidan (S1)
_fresh: dict = {"at": float("-inf"), "busy": False}
_fresh_lock = threading.Lock()


def is_service_now(pid, wait: float = FRESH_WAIT_S) -> bool:
    """is_service, y si no cuadra y quien habla puede ser el guardián recién (re)arrancado (hijo de pid 1 y en el cgroup
    de arx.service): relee lo de systemd en el acto, sin esperar al repaso siguiente ni al plazo de «sin resolver», y
    vuelve a mirar. Así el gate lo reconoce desde su primer anuncio. La comprobación es la misma de siempre.

    Revisión S1: espera, así que va FUERA del cerrojo del estado (lo necesita el repaso que contesta al núcleo y late
    para systemd): `_answer` la llama antes de tomarlo. Y como mucho un refresco cada FRESH_EVERY_S: root pone las dos
    condiciones, y con muchas peticiones seguidas solo la primera espera."""
    if is_service(pid):
        return True
    if pid is None:
        return False
    st = _stat(pid)      # lo de systemd puede ser de antes de que arrancara: aquí basta el nombre, solo decide si se relee
    if not st or st[0] != 1 or _proc_cgroup(pid) not in (_unit_cgroup("arx.service"),
                                                         _unit_cgroup("arx.service", LEGACY_CGROUP)):
        return False
    with _fresh_lock:
        if _fresh["busy"] or 0 <= time.monotonic() - _fresh["at"] < FRESH_EVERY_S:
            return is_service(pid)    # otra petición lo está releyendo, o acaba de hacerlo: lo que haya
        _fresh["busy"] = True
    try:
        _unresolved.pop("arx.service", None)
        if _unit_cache["on"]:
            before = _unit_cache["at"].get("arx.service")
            refresh_soon()
            until = time.monotonic() + wait
            while _unit_cache["at"].get("arx.service") == before and time.monotonic() < until:
                time.sleep(0.05)
            _unresolved.pop("arx.service", None)
    finally:
        with _fresh_lock:
            _fresh.update(busy=False, at=time.monotonic())   # el tope cuenta desde que acabó
    return is_service(pid)


_identity_seen: dict = {}


# gate-vuelve (3): el gate que se paró con la ventana de una cuenta vuelve cuando la ventana se cierra
WINDOW_STOP_FILE = "gate-window-stop.json"


def _window_stop_path():
    d = config.run_dir()
    return None if d is None else d / WINDOW_STOP_FILE


def mark_window_stop(account, until: float, b_until: float) -> bool:
    """El gate, al irse con la ventana: a quién era, hasta cuándo (en hora y en el reloj del arranque, que no salta) y de
    qué arranque. Lo leen el gate que vuelve, el guardián y arx-revive."""
    p = _window_stop_path()
    if p is None:
        return False
    try:
        config.write_file(p, json.dumps({"account": account, "until": float(until), "b_until": float(b_until),
                                         "boot": _boot_id()}))
        return True
    except (OSError, TypeError, ValueError) as _err:
        vitals.swallowed("selfprotect.mark_window_stop", _err)
        return False


def window_stop() -> dict | None:
    """La marca de un gate parado con la ventana, si es de este arranque (si no, se borra)."""
    p = _window_stop_path()
    if p is None:
        return None
    try:
        st = os.lstat(p)
        if st.st_mode & 0o170000 != 0o100000 or (hasattr(os, "geteuid") and st.st_uid != os.geteuid()):
            return None
        got = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(got, dict) or got.get("boot") != _boot_id() or \
            not isinstance(got.get("b_until"), (int, float)) or isinstance(got.get("b_until"), bool):
        clear_window_stop()
        return None
    return got


def window_stop_due(mark: dict | None = None) -> bool:
    """¿Se cerró ya la ventana con la que se paró el gate?"""
    from arx.modules import opwrites
    mark = window_stop() if mark is None else mark
    return bool(mark) and opwrites.boot_now() >= float(mark["b_until"])


def clear_window_stop() -> None:
    p = _window_stop_path()
    if p is not None:
        with contextlib.suppress(OSError):
            os.unlink(p)


def window_stop_event(keeper) -> dict:
    """El gate se va con la ventana de una cuenta: la marca y su evento («gate parado con la ventana de X»)."""
    from arx.modules import opwrites
    now, nb = time.time(), opwrites.boot_now()
    live = [w for w in (getattr(keeper, "windows", None) or [])
            if isinstance(w, dict) and float(w.get("b_until") or 0) > nb]
    w = live[-1] if live else None
    until = float(w["until"]) if w else float(getattr(keeper, "unlocked_until", 0.0) or now)
    b_until = float(w["b_until"]) if w and isinstance(w.get("b_until"), (int, float)) else nb + max(0.0, until - now)
    account = (w or {}).get("account")
    mark_window_stop(account, until, b_until)
    return {"at": now, "action": "self_gate_window_stop", "account": account, "until": until}


def window_return_event() -> dict | None:
    """El gate que arranca: si se paró con la ventana, la marca ya no vale, y se dice si volvió al cerrarse o antes."""
    mark = window_stop()
    if mark is None:
        return None
    due = window_stop_due(mark)
    clear_window_stop()
    with contextlib.suppress(TypeError, ValueError):
        _window_back["until"] = float(mark.get("until") or 0)   # la ventana con la que se paró: la sabe el Keeper nuevo
    return {"at": time.time(), "action": "self_gate_window_back", "account": mark.get("account"),
            "until": mark.get("until"), "closed": due}


_window_back: dict = {"until": 0.0}


def window_return(start=None) -> bool:
    """El guardián, en cada barrido: el gate parado con una ventana que ya se cerró, de vuelta. True si lo pidió."""
    from arx import sdbus
    if not window_stop_due():
        return False
    state = (_systemd_show("arx-gate.service", ("ActiveState",)) or {}).get("ActiveState")
    if state not in ("inactive", "failed"):
        return False
    return bool((start or sdbus.start_unit)("arx-gate.service"))


WATCHDOG_SIGNALS = (6, 9)     # SIGABRT, SIGKILL: el vigía de systemd (WatchdogSignal=): una carga colgada


def _killed_by_someone(sec, have: dict) -> bool:
    """¿Al gate anterior (el que apuntaba lo que cargaba: ANCHOR_GATE_PID) lo mató alguien conocido? Lo dice el núcleo
    (SecretGuard.killed_by, de ftguard). Sin registro (murió solo: un fallo del núcleo, la memoria) o con la señal del
    vigía de systemd (PID 1 con WatchdogSignal: una carga colgada), no: esa muerte cuenta."""
    from arx.modules import bpflsm
    killed_by = getattr(sec, "killed_by", None)
    pids = [aid for (kind, _a, aid) in have if kind == bpflsm.ANCHOR_GATE_PID]
    if killed_by is None or not pids:
        return False
    try:
        got = killed_by(pids[-1])
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, cuenta
        vitals.swallowed("selfprotect._killed_by_someone", _err)
        return False
    if not isinstance(got, dict):
        return False
    return not (got.get("sender") == 1 and got.get("sig") in WATCHDOG_SIGNALS)


def _sealed_programs() -> dict:
    from arx.modules import bpflsm
    try:
        return bpflsm.sealed_now()
    except Exception as _err:  # noqa: BLE001 - sin poder leerlo, nada sellado que decir
        vitals.swallowed("selfprotect._sealed_programs", _err)
        return {}


SELF_LSM_PROGRAMS = ("arx_self_kill", "arx_self_trace", "arx_self_cgf", "arx_self_own", "arx_self_tpm",
                     "arx_self_mkdir", "arx_self_mount", "arx_self_move_m", "arx_self_attr")


def self_lsm_covers() -> list[str]:
    """Lo que cubren los programas LSM de la autoprotección (lo que falta en un núcleo que no los engancha)."""
    from arx.modules import bpflsm
    return [tr(c) for c in (bpflsm.program_covers(n) for n in SELF_LSM_PROGRAMS) if c]


def self_kept_without_lsm(dropin: str = DROPIN) -> list[str]:
    """Lo de la autoprotección que no pasa por programas LSM."""
    out = [tr("systemd brings Arx's services back if they die")]
    if os.path.exists(dropin):
        out.insert(0, tr("systemctl stop of Arx's services refused (drop-in)"))
    return out


def self_identity_findings(env=None) -> list[dict]:
    """En cada barrido del guardián que corre como servicio (N1, N2): ¿systemd dice que el proceso principal de
    arx.service es él? ¿sigue en su cgroup? Si no, crítico (una vez por valor)."""
    env = os.environ if env is None else env
    inv = env.get("INVOCATION_ID")
    # solo el guardián de arx.service: cualquier proceso lanzado desde otra unidad hereda su INVOCATION_ID (el runner
    # de CI, un `arx guard` desde un timer), y movido o con el MainPID falsificado el InvocationID de la unidad no cambia
    if not inv or _systemd_show("arx.service", ("InvocationID",)).get("InvocationID") != inv:
        return []
    me = os.getpid()
    out: list[dict] = []
    main = _systemd_main("arx.service")
    if main is not None and main != me:
        if _identity_seen.get("main") != main:
            _identity_seen["main"] = main
            got = _exe_argv(main)
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("systemd says Arx's main process is {pid} ({what}), not the guardian ({me})",
                                     pid=main, what=" ".join((got or ("", ["?"]))[1][:3])[:120], me=me),
                        "why": tr("someone told systemd another main process (MAINPID=) to pass for Arx before its "
                                  "gate. The gate does not take it; find and stop that process"),
                        "target": {"pid": main},
                        "fp_key": f"self_tamper|mainpid|{main}"})
    else:
        _identity_seen.pop("main", None)
    cg, want = _proc_cgroup(me), _unit_cgroup("arx.service")
    if cg is not None and not in_unit_cgroup(cg, "arx.service", unsure=True):
        if _identity_seen.get("cgroup") != cg:
            _identity_seen["cgroup"] = cg
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("Arx's guardian was moved out of its cgroup (it is in {cg}, not {want})", cg=cg,
                                     want=want),
                        "why": tr("Arx's processes belong in its own unit. Arx still guards; put it back with a "
                                  "restart:  sudo arx protect unlock, then  sudo systemctl restart arx"),
                        "fp_key": f"self_tamper|cgroup|{cg}"})
    else:
        _identity_seen.pop("cgroup", None)
    with contextlib.suppress(Exception):
        window_return()                   # gate-vuelve (3): la ventana con la que se paró el gate se cerró
    return out


CGFILES_EVERY_S = 60.0
_cgfiles_cache: dict = {"key": None, "at": 0.0, "value": None}


def _cgfiles_key(root: str) -> tuple | None:
    """Qué cgroup es cada unidad (su inodo, que cambia si systemd la recrea); None si alguna tiene cgroups dentro o no
    se sabe: entonces se recorre siempre (uno de dentro recreado tendría ficheros nuevos con la misma cuenta)."""
    key = []
    for unit, _role in PROTECTED_UNITS:
        where = _unit_root(unit, root)
        with _cg_view(where) as (r, base, _real):
            if r is None:
                return None
            d = _rel(base, unit)
            try:
                ino = r.stat(d).st_ino
            except OSError:
                ino = None
            if ino is not None and _cg_descendants(r, d) != 0:
                return None
            key.append((unit, where, ino))
    return tuple(key)


_cgfiles_mode: list = [None]   # en el gate: protect.slice_writer de la configuración que tiene por buena (sync)


def arx_cgfiles(root: str = CGROUP, now: float | None = None, writer_mode: str | None = None) -> dict[int, int]:
    """{inodo: rol} de los ficheros de control (kill, freeze, procs, threads) de los cgroups de Arx (también los de
    dentro) y de kill/freeze de su slice, que los contiene a todos. rc12: el gate lo pide cada 2 s con la
    autoprotección puesta; los mismos cgroups (sin nada dentro) no se recorren otra vez antes de CGFILES_EVERY_S."""
    now = time.monotonic() if now is None else now
    writer_mode = _cgfiles_mode[0] if writer_mode is None else writer_mode
    key = _cgfiles_key(root)
    if key is not None:
        key = (key, bool(vitals.slice_writer(mode=writer_mode)))   # kubelet que llega o se va: se vuelve a recorrer
    c = _cgfiles_cache
    if key is not None and key == c["key"] and c["value"] is not None and 0 <= now - c["at"] < CGFILES_EVERY_S:
        return dict(c["value"])
    value = _arx_cgfiles(root, writer_mode)
    c.update(key=key, at=now, value=dict(value))
    return value


_cgfiles_view: dict = {"units": (), "verified": False, "real": False, "why": None}


def _arx_cgfiles(root: str, writer_mode: str | None = None) -> dict[int, int]:
    """cgvista: desde la raíz del árbol, sin cruzar montajes; lo que se vio queda en _cgfiles_view (qué directorios de
    unidad, y si la vista se pudo comprobar con openat2) para que el gate no quite nada con una vista cambiada."""
    from arx.modules import bpflsm
    out: dict[int, int] = {}
    seen: list[str] = []
    verified = True
    why = None
    by_root: dict[str, list] = {}
    for unit, role in PROTECTED_UNITS:      # S1: cada unidad, en el slice en que está (el suyo, o aún system.slice)
        by_root.setdefault(_unit_root(unit, root), []).append((unit, role))
    for where in sorted(by_root, key=lambda w: w != root):
        with _cg_view(where) as (r, base, real):
            if r is None:
                _cgfiles_view.update(units=(), verified=False, real=real, why=_cgroot.get("why") or "no cgroup2 root")
                return {}
            for unit, role in by_root[where]:
                for dirpath, files in r.walk(_rel(base, unit)):
                    try:   # L3-6: el directorio (crear dentro un subcgroup lo niega el núcleo, mkdir_program)
                        out[r.stat(dirpath).st_ino] = role
                    except OSError:
                        continue
                    if dirpath == _rel(base, unit):
                        seen.append(unit)
                    for name in bpflsm.CG_FILES:
                        if name in files:
                            try:   # los topes, con su propio papel: pid 1 solo cuando puede con Arx (bpflsm)
                                out[r.stat(_rel(dirpath, name)).st_ino] = \
                                    bpflsm.ROLE_LIMITS if name in bpflsm.CG_ATTR_FILES else role
                            except OSError:
                                continue
            for name in ("cgroup.kill", "cgroup.freeze"):
                try:
                    out.setdefault(r.stat(_rel(base, name)).st_ino, bpflsm.ROLE_GUARD)
                except OSError:
                    continue
            verified = verified and r.checkable()
            why = why or getattr(r, "clone_why", None)
            _cg_caps_above(r, base, out, writer_mode, own=where == CGROUP)
    _cgfiles_view.update(units=tuple(seen), verified=verified, real=real, why=why)
    return out


def _cg_caps_above(r, base: str, out: dict, writer_mode: str | None, own: bool = True) -> None:
    from arx.modules import bpflsm
    # S1: el slice de Arx es de Arx: sus topes llevan ROLE_LIMITS, como los de sus unidades (pid 1 solo con la ventana,
    # en un apagado o con el guardián colgado). Encima solo queda la raíz, sin topes.
    # revisión R6c (una unidad que aún corre en system.slice): los topes de system.slice (y de los cgroups de encima,
    # mientras sean del sistema de ficheros de cgroups) también la limitan: con su propio rol (ROLE_SLICE_LIMITS), que
    # pid 1 escribe siempre (el administrador los cambia por systemd); el guardián y el gate también; nadie más. Con
    # kubelet (driver cgroupfs) escribiendo la reserva del sistema en system.slice, memory.max y pids.max no: lo que
    # kubelet escribe es legítimo y estable, y el núcleo se lo negaría (vitals.slice_writer; se avisa sin reponer y lo
    # dice arx doctor). memory.high y memory.swap.max, siempre
    d = base
    if own and base:
        for name in bpflsm.CG_ATTR_FILES:
            try:
                out.setdefault(r.stat(_rel(d, name)).st_ino, bpflsm.ROLE_LIMITS)
            except OSError:
                continue
        d = d.rpartition("/")[0]
        if not d:
            return
    skip = {vitals._CAP_FILES[k] for k in vitals.SLICE_WRITER_KEYS} if vitals.slice_writer(mode=writer_mode) else set()
    while r.exists(_rel(d, "cgroup.controllers")):
        for name in (n for n in bpflsm.CG_ATTR_FILES if n not in skip):
            try:
                out.setdefault(r.stat(_rel(d, name)).st_ino, bpflsm.ROLE_SLICE_LIMITS)
            except OSError:
                continue
        if not d:
            break
        d = d.rpartition("/")[0]


def cg_mount_points() -> dict[int, int]:
    """cgvista (M1, pieza 3): lo de más sobre lo que no se monta: la raíz de cgroup2 y el slice de Arx (con el papel que
    pid 1 pasa siempre, ROLE_SLICE_LIMITS; no van en `files`, ver bpflsm.mount_program)."""
    from arx.modules import bpflsm
    out: dict[int, int] = {}
    with _cg_view(CGROUP) as (r, base, _real):
        if r is None:
            return out
        for rel in ("", base):
            try:
                out.setdefault(r.stat(rel).st_ino, bpflsm.ROLE_SLICE_LIMITS)
            except OSError:
                continue
    return out


def mount_namespaces(procs: dict[int, int]) -> list[int]:
    """Los espacios de montajes desde los que se mira: el de pid 1 y los de los procesos principales de Arx (el
    guardián, el gate, el vigía del DNS: sus unidades lo tienen propio y les llega lo del de pid 1 por propagación)."""
    from arx.modules import bpflsm
    out: list[int] = []
    for pid in [1, *(p for p, role in procs.items() if role in (bpflsm.ROLE_GUARD, bpflsm.ROLE_GATE,
                                                                 bpflsm.ROLE_WATCH))]:
        try:
            ino = os.stat(f"/proc/{int(pid)}/ns/mnt").st_ino
        except (OSError, ValueError):
            continue
        if ino not in out:
            out.append(ino)
    return out


CGVIEW_TELL_S = 30.0           # una vista incompleta que dura más que esto se dice (un rearranque la deja segundos)
_UP_STATES = ("active", "reloading", "deactivating")


def _cg_expected() -> list[str]:
    """Las unidades de Arx cuyo cgroup tiene que estar: en marcha según systemd (o arrancando con su proceso principal
    ya lanzado). Sin respuesta de systemd, todas las que se vieron la última vez."""
    out = []
    for unit, _role in PROTECTED_UNITS:
        sh = _systemd_show(unit, ("ActiveState", "MainPID"))
        if not sh:
            if unit in _cgfiles_view.get("units", ()):
                out.append(unit)
            continue
        state = sh.get("ActiveState")
        if state in _UP_STATES or (state == "activating" and _int(sh.get("MainPID")) > 0):
            out.append(unit)
    return out


def cgfiles_complete() -> bool:
    """cgvista (M1): ¿la última vista del árbol es fiable para QUITAR inodos de lo protegido? En el árbol de verdad, solo
    si se resolvió con openat2 (sin cruzar montajes) y están los directorios de las unidades de Arx en marcha."""
    v = _cgfiles_view
    if not v.get("real"):
        return True
    if not v.get("verified"):
        return False
    return set(_cg_expected()) <= set(v.get("units") or ())


def arx_procs(root: str = CGROUP) -> dict[int, int]:
    """{tgid: rol} de los procesos de Arx: el guardián (rol 1), el gate (rol 2) y lo que lanzan (ROLE_CHILD: protegidos
    como objetivo, sin poder actuar sobre el guardián ni el gate; verificación N4). 0.1.2: el vigía del DNS (rol 3) y lo
    que descienda de él (no lanza procesos), con su rol: protegido como objetivo y, como actor, uno de fuera."""
    from arx.modules import bpflsm
    out: dict[int, int] = {}
    for unit, role in PROTECTED_UNITS:
        child = bpflsm.ROLE_WATCH if role == bpflsm.ROLE_WATCH else bpflsm.ROLE_CHILD
        for i, p in enumerate(_procs_of(unit, root)):
            out.setdefault(p, role if i == 0 else child)
        for cand in _ambiguous.get(unit) or []:    # verificación final N1: con dudas, todos protegidos y ninguno servicio
            for p in _lineage(cand):
                out.setdefault(p, child)
    return out


# ── lo ajeno en los cgroups de Arx (verificación 0.1.2, S-N3; verificación final N3) ─────────────────────────────
# Estar en el cgroup no hace a nadie Arx, pero sí gasta su techo (TasksMax), y el guardián lo necesita para contener.
# El gate mata lo que no es de Arx, y solo deja lo que systemd está colocando. Las exenciones (verificación final N3):
#   · el hijo de pid 1 recién nacido solo si de verdad aún no hizo exec: sigue siendo el programa de systemd (systemd
#     antes de la 255, con el nombre «(…)» que le pone; systemd-executor después), con UN hilo y menos de 10 s;
#   · los hilos cuentan: también se miran los de cgroup.threads (un subgrupo «threaded» con hilos sueltos);
#   · la unidad en «activating», «reloading» o «deactivating» lo exime todo solo TRANSIENT_MAX_S. Pasado ese tiempo,
#     el ControlPID (y lo suyo) solo se deja si es Arx (el ExecStopPost de la unidad);
#   · lo ajeno que se deja por esas exenciones se avisa igual (una vez por proceso), y el gate avisa de los drop-ins y
#     las órdenes Exec* de las unidades de Arx que Arx no puso;
#   · nunca se barre sin identidad o con ella en duda (N1: varios candidatos o ninguno); con el MainPID falsificado se
#     barre dejando el linaje del de verdad y el del que nombra systemd.
# Un cgroup dentro de una unidad sin Delegate= no lo crea systemd: se mata entero (cgroup.kill) y se quita.
NEWBORN_S = 10.0
TRANSIENT_STATES = ("activating", "reloading", "deactivating")
TRANSIENT_MAX_S = 120.0
FOREIGN_PASSES = 5
UNIT_CHECK_S = 60.0
UNIT_EXEC_PROPS = ("ExecCondition", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost")


def _tgid(tid: int) -> int | None:
    try:
        with open(f"/proc/{int(tid)}/status", newline="\n") as f:
            for line in f:
                if line.startswith("Tgid:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _task_ids(pid: int) -> set[int]:
    try:
        return {int(t) for t in os.listdir(f"/proc/{int(pid)}/task") if t.isdigit()}
    except OSError:
        return set()


def _cgroup_tree(unit: str, root: str = CGROUP) -> dict[str, list[int]]:
    """{directorio: pids} del cgroup de la unidad y de los de dentro: los procesos de cgroup.procs y los de los hilos de
    cgroup.threads que no son de ninguno de ellos (verificación final N3: en un subgrupo «threaded» van hilos sueltos).
    cgvista: se lee desde la raíz, sin cruzar montajes; las claves siguen siendo rutas (las de verdad)."""
    out: dict[str, list[int]] = {}
    with _cg_view(_unit_root(unit, root)) as (r, base, _real):
        if r is None:
            return out
        stack = [_rel(base, unit)]
        while stack:
            d = stack.pop()
            pids = _cg_pids(r, d, "cgroup.procs") or []
            tids = _cg_pids(r, d, "cgroup.threads")
            if tids is None and not pids:
                try:
                    r.listdir(d)
                except OSError:
                    continue
            if tids:
                known = set(pids)
                for p in pids:
                    known |= _task_ids(p)
                for t in tids:
                    if t not in known:
                        g = _tgid(t)
                        if g is not None and g not in pids:
                            pids.append(g)
                            known |= _task_ids(g)
            out[os.path.join(r.path, d) if d else r.path] = pids
            if _cg_descendants(r, d) == 0:
                continue
            try:
                stack += [_rel(d, n) for n, isdir in r.listdir(d) if isdir]
            except OSError:
                continue
    return out


def _threads(pid: int) -> int:
    """Cuántos hilos tiene (num_threads de /proc/<pid>/stat); 0 si no se sabe."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as f:
            raw = f.read().decode("utf-8", "replace")
        return int(raw.rsplit(")", 1)[1].split()[17])
    except (OSError, ValueError, IndexError):
        return 0


def _systemd_newborn(pid: int) -> bool:
    """¿Es un hijo de pid 1 que systemd está colocando y aún no hizo exec? (ver arriba)"""
    st = _stat(pid)
    if not st or st[0] != 1 or _age(pid) >= NEWBORN_S or _threads(pid) != 1:
        return False
    got = _exe_argv(pid)
    exe = os.path.basename(got[0]) if got else ""
    if exe == "systemd-executor":
        return True
    return exe == "systemd" and (_comm(pid) or "").startswith("(")


def _own_stop_post(value: str) -> bool:
    """¿El ExecStopPost de arx.service es el que pone Arx (`… arx service stopped`, con cualquiera de las formas de
    lanzar Arx: el script, el zipapp o `python3 -m arx.cli`)?"""
    cmds = re.findall(r"argv\[\]=([^;]*)", value or "")
    got = arxprog.command_of(cmds[0].split()) if len(cmds) == 1 else None
    return got is not None and got[0] in arxprog.programs() and got[1] == ["service", "stopped"]


def unit_foreign(unit: str, accepted: dict | None = None, shown: dict | None = None) -> tuple[list[str], list[str]]:
    """(drop-ins, órdenes Exec*) de una unidad de Arx que Arx no puso (verificación final N3). `accepted`: los topes que
    aceptó una cuenta (arx protect limits): su drop-in, con ese contenido, también es de Arx. `shown`: lo que systemd
    acaba de decir de la unidad (si no, la caché del gate)."""
    sh = shown if isinstance(shown, dict) else _systemd_show(unit, ("DropInPaths", "ExecStart") + UNIT_EXEC_PROPS)
    own = {"arx.service": (DROPIN,), "arx-dnsearly.service": (DROPIN_DNS,),
           "arx-gate.service": (DROPIN_GATE,)}.get(unit, ())
    if own_limits_dropin(unit, accepted):
        own = (*own, dropin_limits(unit))
    # solo los de la unidad o de un prefijo de ella (arx.service.d, arx-.service.d): los de todo servicio (service.d,
    # p. ej. el 10-timeout-abort.conf de Fedora) no son contra Arx; si meten una orden Exec*, se ve abajo igual
    dropins = [d for d in (sh.get("DropInPaths") or "").split()
               if d and d not in own and os.path.basename(os.path.dirname(d)).startswith("arx")]
    execs = []
    for k in ("ExecStart",) + UNIT_EXEC_PROPS:
        v = (sh.get(k) or "").strip()
        if not v:
            continue
        starts = re.findall(r"argv\[\]=([^;]*)", v) if k == "ExecStart" else []
        if len(starts) == 1 and _unit_command(starts[0].split(), unit):
            continue
        if unit == "arx.service" and k == "ExecStopPost" and _own_stop_post(v):
            continue
        cmds = [c.strip() for c in re.findall(r"argv\[\]=([^;]*)", v)] or [v]
        execs.append(f"{k}={' | '.join(cmds)}"[:200])
    return dropins, execs


def _state_age(state: dict) -> float:
    """Segundos que la unidad lleva en su estado (StateChangeTimestampMonotonic); 0 si no se sabe."""
    us = _int(state.get("StateChangeTimestampMonotonic"))
    return max(0.0, time.monotonic() - us / 1e6) if us > 0 else 0.0


def _age(pid: int) -> float:
    """Segundos de vida de un proceso (los dos relojes cuentan desde el arranque, con la suspensión)."""
    st = _stat(pid)
    try:
        with open("/proc/uptime", newline="\n") as f:
            up = float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0
    return max(0.0, up - st[1] / _clk_tck()) if st else 0.0


def _kill(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _cgroup_kill(d: str) -> bool:
    """Mata de golpe todo lo de un cgroup (cgroup.kill, núcleo ≥ 5.14; una bomba de fork no se escapa)."""
    try:
        kernel_set(os.path.join(d, "cgroup.kill"), 1)
        return True
    except OSError:
        return False


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


# ── en el gate ───────────────────────────────────────────────────────────────
SCRYPT_MIB = 144      # una comprobación con scrypt 2^17 (128 MiB) y lo que la rodea
BASE_MIB = 96         # el gate sin comprobar nada


def _own_limit(name: str) -> int | None:
    """Un límite del cgroup de este proceso (pids.max, memory.max); None si no hay («max») o no se sabe."""
    cg = _proc_cgroup(os.getpid())
    if cg is None:
        return None
    try:
        with open(os.path.join("/sys/fs/cgroup", cg.lstrip("/"), name), newline="\n") as f:
            raw = f.read().strip()
    except OSError:
        return None
    return int(raw) if raw.isdigit() else None


def heavy_max() -> int:
    """Cuántas comprobaciones con scrypt a la vez caben en el MemoryMax de la unidad (verificación O-N4: tres a la vez
    llegaron a 432 MiB; con 256M solo cabe una). Entre 1 y Keeper.HEAVY_MAX."""
    limit = _own_limit("memory.max")
    if limit is None:
        return Keeper.HEAVY_MAX
    return max(1, min(Keeper.HEAVY_MAX, (limit // (1024 * 1024) - BASE_MIB - BODY_MIB - WATCH_MIB) // SCRYPT_MIB))


class _nolock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


FCAPS_STATE = "kcover-fcaps.json"
RUNTIMES_STATE = "kshield-runtimes.json"   # verificación de dd5b203: los runtimes aprendidos por self_clone
KEXEC_LEFT_S = 900.0        # pasado esto, lo que dijo el gate de un kernel que quedó cargado ya no manda descargarlo
RESUMED_S = 1.0             # lo que el servidor tiene que haber dormido para que la ventana de módulos se cierre al volver
CRASH_GONE_S = 5.0          # lo que se espera, con el kernel de volcado descargado, a que se cargue otra vez
KDUMP_RELOAD_S = 300.0      # y con su servicio arrancando (genera el initramfs) o sus paquetes comprobándose
_KDUMP_LOCK = threading.Lock()


class Backoff:
    """Reintentar una carga con espera creciente (revisión 0.1.2, S25: kguard, modguard y bindtrace se reintentaban cada
    2 s con un parseo de BTF de 0,13 s de CPU): 2 s, 4 s, 8 s… hasta una hora; un acierto lo deja a cero."""

    def __init__(self, first: float = 2.0, cap: float = 3600.0, now=time.monotonic):
        self.first, self.cap, self.now = first, cap, now
        self.delay, self.next_at, self.failures = 0.0, 0.0, 0

    def ready(self) -> bool:
        return self.now() >= self.next_at

    def failed(self) -> None:
        self.failures += 1
        self.delay = min(self.cap, max(self.first, self.delay * 2))
        self.next_at = self.now() + self.delay

    def ok(self) -> None:
        self.delay, self.next_at, self.failures = 0.0, 0.0, 0


# ── los secretos TOTP de las cuentas, solo del gate (revisión de L3, 0.1.2) ─────────────────────────────────────
# Los tiene el gate en su fichero (/var/lib/arx/gate-totp.json, 0600) y, con la autoprotección puesta, el núcleo
# (bpf-lsm) se lo guarda: un conjunto fijado en bpffs (bpflsm.SecretGuard), con relevo del guardián al gate que vuelve.
# La CLI, el guardián y los canales comprueban los códigos preguntándole al gate. Un alta o una recuperación escriben el
# secreto nuevo en secrets.json, el gate lo adopta como cualquier cambio de cuentas y, cuando dice tenerlo, el guardián
# lo quita de secrets.json. Con TPM2 (arx.tpmseal), el cuerpo va cifrado con una llave de datos sellada por el TPM.
# `arx protect` dice el estado. El detalle de diseño, en DevelopDocs/coord/0.1.2-cuentas-diseno.md.
TOTP_FILE = "gate-totp.json"


def kguard_degraded(kc) -> dict:
    """Revisión de kshieldfix (S2, T1): los ganchos que cargaron en una variante menor porque el verificador rechazó la
    completa, como los apunta KernelCover al reintentar ({gancho: motivo}). No se deduce de `why`: setgroups vigilado
    por fentry (núcleos sin task_fix_setgroups) o la excepción de runc sin resumen son lo que da ese núcleo."""
    if kc is None:
        return {}
    loaded = getattr(kc, "loaded", {}) or {}
    return {h: str(w)[:200] for h, w in sorted((getattr(kc, "retried", {}) or {}).items()) if h in loaded}


def _totp_path() -> Path:
    return config.state_dir() / TOTP_FILE


def _tpm():
    """El sellado con TPM (arx.tpmseal: systemd-creds con TPM2), si lo hay; None si no. Lanza un proceso: en el gate,
    solo al arrancar (antes de sus marcas de permiso; después no lanza nada)."""
    try:
        from arx import tpmseal   # type: ignore[attr-defined]
    except ImportError:
        return None
    try:
        return tpmseal if tpmseal.available() else None
    except Exception as _err:  # noqa: BLE001 - sin TPM usable, sin sellar
        vitals.swallowed("selfprotect._tpm", _err)
        return None


# La llave de datos del fichero de secretos, sellada con el TPM de esta máquina, en su propio fichero: no es secreta
# (solo este TPM la abre) y así un gate que espera el relevo (no puede abrir el de los secretos) la tiene igual al
# arrancar, sin lanzar nada después.
TOTP_KEY_FILE = "gate-totp.key"
TOTP_KEY_NAME = "arx-gate-totp"


def _totp_key_path() -> Path:
    return config.state_dir() / TOTP_KEY_FILE


_PREPARED: dict = {}


def prepare_gate() -> None:
    """En el gate, antes de sus barreras contra procesos (gatefix4): lo único que lanza un proceso, abrir o crear la
    llave de datos con el TPM (systemd-creds), una vez. El Keeper la toma de aquí."""
    if "totp_key" not in _PREPARED:
        _PREPARED["totp_key"] = totp_data_key(create=True)


_totp_key_unanswered: dict = {"now": False}   # la última vez que se abrió, el TPM no contestó (se pide otra vez)


def totp_data_key(create: bool = False) -> bytes | None:
    """La llave de datos (32 bytes) abierta con el TPM, o creada y sellada si no hay (con `create`). None sin TPM, o si
    el sellado no fue de verdad con TPM2 (tpmseal degrada a «plain»: entonces no se cifra y se dice). Si el TPM no
    contestó al abrirla (SealUnavailable), _totp_key_unanswered lo dice: quien la pidió la vuelve a pedir."""
    _totp_key_unanswered["now"] = False
    tpm = _tpm()
    if tpm is None:
        return None
    path = _totp_key_path()
    try:
        blob = path.read_bytes()
    except FileNotFoundError:
        blob = None
    except OSError:
        return None
    if blob is not None:
        if tpm.sealed_kind(blob) != "tpm2":   # fusión con L3: el sobre de tpmseal es v2 (Arx sella con el TPM él mismo)
            return None
        try:
            key = tpm.unseal(TOTP_KEY_NAME, blob)
        except Exception as _err:  # noqa: BLE001 - otra máquina u otro TPM: sin llave (el fichero no abre)
            unanswered = getattr(tpm, "SealUnavailable", None)
            _totp_key_unanswered["now"] = isinstance(unanswered, type) and isinstance(_err, unanswered)
            vitals.swallowed("selfprotect.totp_data_key", _err)
            return None
        return key if len(key) == 32 else None
    if not create:
        return None
    key = os.urandom(32)
    try:
        sealed = tpm.seal(TOTP_KEY_NAME, key)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect.totp_data_key", _err)
        return None
    if tpm.sealed_kind(sealed) != "tpm2":
        return None
    try:
        config.write_file(path, sealed)
    except OSError:
        return None
    return key


class TotpUnreadable(Exception):
    """El fichero de los secretos está y no se deja abrir: el núcleo lo guarda (un conjunto fijado de un gate anterior,
    verificación de 0c8abc4, punto 2). No es «no hay secretos»: nada se reescribe hasta poder leerlo."""


class TotpPlain(TotpUnreadable):
    """rev-gatepin15: un fichero en claro (v 1) donde el gate ya cifra (hay gate-totp.key): no es el que escribió."""


class TotpSealed(TotpUnreadable):
    """El fichero está cifrado con la llave que sella el TPM y no abre (sin arx.tpmseal, el TPM aún no listo, otra
    máquina, un fallo). Verificación de c0dbcc0: antes daba «vacío» y el gate lo reescribía sin nada."""


def load_totp(path: Path | None = None, strict: bool = False, key: bytes | None = None, open_key: bool = True,
              plain_ok: bool = True, meta: dict | None = None) -> dict:
    """{cuenta: secreto} del fichero del gate (vacío si no hay o no se puede leer/abrir el sello). Con `strict`, un
    fichero que está y el núcleo no deja abrir es TotpUnreadable, no un vacío. `key`: la llave de datos ya abierta (el
    gate la abre al arrancar; sin ella, se abre aquí con el TPM). Sin `plain_ok` (rev-gatepin15: el gate ya cifraba,
    gate-totp.key estaba antes de arrancar), uno en claro es TotpPlain: lo puso otro."""
    path = path or _totp_path()
    try:
        raw = json.loads(textread(path))
    except PermissionError:
        if strict:
            raise TotpUnreadable(str(path)) from None
        return {}
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    box = raw.get("secrets")
    if isinstance(meta, dict):
        meta["v"] = raw.get("v")
    if raw.get("v") != 2 and not plain_ok:
        if strict:
            raise TotpPlain(str(path))
        return {}
    if raw.get("v") == 2:                 # verificación de 0c8abc4: cifrado con la llave de datos sellada por el TPM
        key = key if key is not None or not open_key else totp_data_key()   # el gate no lanza nada: la trae abierta
        try:
            if key is None:
                raise ValueError("no key")
            from arx import sealbox
            box = json.loads(sealbox.aead_decrypt(key, base64.b64decode(str(raw.get("nonce") or "")),
                                                  base64.b64decode(str(raw.get("box") or "")), TOTP_AAD))
        except Exception:  # noqa: BLE001
            if strict:
                raise TotpSealed(str(path)) from None
            return {}
    return {str(k): v for k, v in (box or {}).items() if isinstance(v, str) and v} if isinstance(box, dict) else {}


def _sealed_why(err: BaseException, retry: bool) -> str:
    """Por qué espera el gate un fichero de secretos que no abre: «sealed» (el TPM no abre su llave: no se arregla solo),
    «kernel» (el núcleo se lo guarda para el gate anterior, o la llave de datos espera el conjunto: U2) o, N4 de
    rev-integra, «tpm» (la llave no abrió porque el TPM no contestó: se vuelve a pedir; no es cosa del conjunto)."""
    if not isinstance(err, TotpSealed):
        return "kernel"
    if not retry:
        return "sealed"
    return "tpm" if _totp_key_unanswered["now"] and not _auth_denied() else "kernel"


TOTP_AAD = b"arx-gate-totp-v2"
TOTP_PRINT_LOCKED = "locked"   # S1: la huella de una cuenta que tiene que rehacer su código (ninguna semilla la da)
# Desde esta versión los secretos TOTP viven con el gate (664c069, 0.1.2). Bajar a una anterior (también a una
# candidata de 0.1.2, que puede ser de antes) necesita tenerlos otra vez en secrets.json.
TOTP_IN_GATE_SINCE = "0.1.2"


def totp_back_for(to: str | None) -> bool:
    """¿El Arx `to` necesita los secretos TOTP en secrets.json? Solo por la versión de destino: las anteriores a
    TOTP_IN_GATE_SINCE los leen de ahí (el nombre de la versión que corre ahora no cuenta: una rama puede seguir
    llamándose como la última publicada)."""
    from arx.modules import upgrade_permit as up
    return bool(to) and up.valid_version(str(to)) and up.version_key(str(to)) < up.version_key(TOTP_IN_GATE_SINCE)


def _totp_sig(held: dict | None) -> str:
    return hashlib.sha256(json.dumps(held or {}, sort_keys=True).encode()).hexdigest()


def _totp_prints(held: dict | None) -> dict:
    """rev-gatepin14 (U1): {cuenta: huella de su semilla}: con qué atar el fichero de los secretos al estado sellado del
    gate (gate-auth.json; con TPM, atado al contador). Un fichero que no casa no es el que escribió el gate."""
    return {str(n): hashlib.sha256(b"arx-totp-print|" + str(v).encode()).hexdigest()
            for n, v in sorted((held or {}).items()) if isinstance(v, str) and v}


def _totp_ident() -> tuple[int, int] | None:
    """(dispositivo del superbloque, inodo) del fichero de secretos, o None si no está. Con O_PATH: no lo abre (ni pasa
    por file_open), y su mnt_id lleva al dispositivo que ve el núcleo (bpflsm.kernel_dev_of: btrfs, overlayfs)."""
    from arx.modules import bpflsm
    try:
        fd = os.open(_totp_path(), getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        return bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino
    except OSError:
        return None
    finally:
        os.close(fd)


def _drop_unlocked() -> None:
    """Los ficheros dejados aparte (gate-totp.json.locked-<conjunto>, y con él su llave de datos y tpm-auth.key: relevo)
    cuyo conjunto ya no existe (tras reiniciar): su inodo ya no lo guarda nadie y se puede liberar. rev-gatepin16 (V5):
    antes de borrar un tpm-auth.key de antes, lo que aún esté sellado con él (el llavero de los cebos) se vuelve a sellar
    con el de ahora."""
    from arx import tpmseal
    from arx.modules import bpflsm
    live = {os.path.basename(p) for p in bpflsm.secret_sets()}
    base = _totp_path()
    try:
        names = os.listdir(base.parent)
    except OSError:
        return
    for stem in (TOTP_FILE, TOTP_KEY_FILE, tpmseal.AUTH_FILE):
        for n in names:
            if n.startswith(f"{stem}.locked-") and n[len(f"{stem}.locked-"):] not in live:
                if stem == tpmseal.AUTH_FILE and not _reseal_with_old_auth(base.with_name(n)):
                    continue      # sin poder volver a sellarlo ahora (el TPM no contesta): otra vez, en otro arranque
                with contextlib.suppress(OSError):
                    os.unlink(base.with_name(n))


def _listing_set(path, sets) -> str | None:
    """rev-gatepin16 (V4): el nombre del conjunto (de `sets`) que lista el inodo de esa ruta, o None."""
    from arx.modules import bpflsm
    ident = _path_ident(path)
    if ident is None:
        return None
    for sp in sets:
        try:
            fd = bpflsm.obj_get(os.path.join(sp, "files"), bpflsm.BPF_F_RDONLY)
        except OSError:
            continue
        try:
            if bpflsm.file_listed(fd, ident[0], ident[1]):
                return os.path.basename(sp)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
    return None


def _reseal_with_old_auth(old_path) -> bool:
    """rev-gatepin16 (V5): lo sellado con el tpm-auth.key dejado aparte (el llavero de los cebos, que sella el gate para
    el guardián), abierto con él y sellado otra vez con el de ahora. True si ya no queda nada que dependa de él (también
    si no había nada, o si lo sellado no era con ese valor); False si el TPM no contesta y hay que volver a probar."""
    from arx import tpmseal
    from arx.modules import canaryecho
    try:
        old = Path(old_path).read_bytes()[:64]
    except OSError:
        return True
    if len(old) != 32:
        return True
    ring = canaryecho._keys_path()
    try:
        blob = ring.read_bytes()
    except OSError:
        return True
    if tpmseal.sealed_kind(blob) != "tpm2":
        return True
    try:
        data = tpmseal.unseal(canaryecho.RING, blob, auth=old)
    except tpmseal.SealUnavailable:
        return False
    except ValueError:
        return True          # no era con ese valor (o ya se volvió a sellar): nada que hacer
    try:
        new = tpmseal.seal(canaryecho.RING, data, require_tpm=True)
        config.write_file(ring, new)
    except tpmseal.SealUnavailable:
        return False
    except (OSError, ValueError) as e:
        vitals.swallowed("selfprotect._reseal_with_old_auth", e)
        return False
    return True


def _set_occupied(path: str) -> bool:
    """¿Alguien sigue registrado en ese conjunto? (su mapa `occupied`, leído: leer lo deja cualquiera)"""
    from arx.modules import bpflsm
    try:
        fd = bpflsm.obj_get(os.path.join(path, "occupied"), bpflsm.BPF_F_RDONLY)
    except OSError:
        return True                      # no se puede mirar: se trata como ocupado (falla cerrado)
    try:
        return bool(bpflsm.map_items(fd, 4, 4, 1))
    finally:
        os.close(fd)


def totp_prints(secrets: dict | None) -> dict:
    """{cuenta: huella corta del secreto}: lo que el gate dice tener, sin decirlo (para que el guardián limpie)."""
    return {str(n): hashlib.sha256(str(v).encode()).hexdigest()[:16] for n, v in (secrets or {}).items()}


def scrub_totp(held: dict | None) -> list[str]:
    """En el guardián: quita de secrets.json los secretos TOTP que el gate dice tener (la misma huella). Devuelve las
    cuentas que quitó. Lo que no coincide se deja (un alta que el gate aún no adoptó)."""
    if not isinstance(held, dict) or not held:
        return []
    sec = config.load_secrets()
    box = sec.get("accounts_totp") if isinstance(sec.get("accounts_totp"), dict) else {}
    mine = totp_prints({n: v for n, v in box.items() if isinstance(v, str)})
    gone = [n for n, h in mine.items() if held.get(n) == h]
    if not gone:
        return []
    sec["accounts_totp"] = {n: v for n, v in box.items() if n not in gone}
    if not sec["accounts_totp"]:
        sec.pop("accounts_totp", None)
    try:
        config.save_secrets(sec)
    except OSError:
        return []
    return gone


def _procguard_extra(sg, a: dict) -> dict:
    """Lo que procguard sabe de un intento suyo: si solo se apuntó (`noted`), de qué ruta de Arx era (`path`) y si lo hizo
    el programa de un paquete firmado (`packaged`) o qué unidades se lo pidieron al PID 1 (`units`)."""
    from arx.modules import heldfds, procguard, tpmusers
    guard, sig, at = getattr(sg, "procguard", None), a["sig"], int(a["target"] or 0)
    if guard is None or sig not in procguard.MARKS:
        return {}
    noted = {"noted": True} if guard.noted(sig, at, a["sender"]) else {}
    if sig != procguard.NOTIFY_MARK:
        return {**noted, **(heldfds.denied_to_init(sig, at) if a["sender"] == 1 else {})}
    if not noted:
        return {"path": guard.own_path(at)}
    exe = _exe(a["sender"])
    return {**noted, "packaged": bool(exe) and tpmusers.verdict(exe) is True}


def _sysctl_guard(keeper):
    """El programa de sysctl del gate (sysctlguard.SysctlGuard), o None fuera de él."""
    return getattr(getattr(keeper, "fg", None), "cg", None)


class Keeper:
    """Lo que hace el gate: los programas del núcleo, la lista de procesos de Arx, la ventana y el socket."""

    def __init__(self, cfg: dict | None, watch_path=None):
        self.cfg = cfg or {}
        # un gate que arranca a mitad de un apagado que seguía el anterior (su marca en /run): el disco reposa desde ya,
        # antes de escribir nada, hasta que la primera vuelta del hilo que lo sigue decide (ver _resume)
        self._resume_at = self._shutdown_mark()
        if self._resume_at is not None:
            config.disk_rest(True)
        self.word = (self.cfg.get("auth_word") or None)   # la de ESTE arranque: cambiarla después no abre nada
        from arx import accounts                          # rc14: y las cuentas de ESTE arranque, igual
        from arx.modules import ftguard
        self.totp_inode: tuple[int, int] | None = None    # revisión de L3: el fichero de los secretos TOTP
        self._totp_sig: str | None = None
        self.totp_saved: dict = {}                        # lo que ya está escrito en él (solo eso se quita del disco)
        # verificación de 0c8abc4, punto 2: los secretos, en un conjunto fijado del núcleo que sobrevive al gate. Si un
        # gate anterior lo dejó guardado, este no lo lee hasta el relevo del guardián (totp_wait): mientras, ni lo
        # reescribe ni comprueba códigos
        self.sec = None
        self.sec_state = "off"
        self._handover: dict | None = None
        self.totp_wait = False
        self.totp_wait_why: str | None = None            # "kernel" (guardado para el gate anterior) o "sealed" (TPM)
        # la llave de datos (TPM), una vez y aquí: al arrancar, antes de las marcas de permiso; después nada se lanza
        # rev-gatepin15/16: si el gate ya cifraba el fichero, uno en claro lo puso otro. Lo dice su estado sellado
        # (totp_v); de un estado de antes de apuntarlo, que hubiera llave de datos antes de este arranque
        key_existed = _totp_key_path().exists()
        self._totp_plain_ok = True
        self._totp_key = _PREPARED["totp_key"] if "totp_key" in _PREPARED else totp_data_key(create=True)
        # U2: la llave de datos no abre porque el núcleo aún no le deja leer tpm-auth.key (la guarda el conjunto que el
        # guardián le pasará): se vuelve a abrir en cuanto lo tenga (_load_held), y mientras se espera el conjunto
        # A1: o el TPM no contestó al abrirla (sin sesiones libres un momento): también se vuelve a pedir
        self._totp_key_retry = self._totp_key is None and (_auth_denied() or _totp_key_unanswered["now"])
        held: dict = {}
        meta: dict = {}
        try:
            held = load_totp(strict=True, key=self._totp_key, open_key=False, meta=meta)
        except TotpUnreadable as e:
            self.totp_wait = True
            self.totp_wait_why = _sealed_why(e, self._totp_key_retry)
            # lo dice ya: el guardián despierta con esto (gate.WAKE_ACTIONS) y le pasa el conjunto en el acto, sin
            # esperar a su barrido
            self.__dict__.setdefault("_early_events", []).append({"at": time.time(), "action": "secrets_wait",
                                                                  "why": self.totp_wait_why})
        except Exception:  # noqa: BLE001
            held = {}
        self._held_start = dict(held)
        # Y3: con el cargador estricto y sin tocar el disco. Y2: si no se acepta, el gate no arranca «sin cuentas» (eso
        # tomaría las primeras que aparezcan): las da por desconocidas, lo avisa y no adopta ningunas hasta reiniciarse
        self.accts_unknown: dict | None = None
        data = None
        try:
            data, sec = read_capped(config.config_dir() / "accounts.json"), read_capped(config.secrets_path())
            self.accts = accounts.snapshot(held=held, prefer_held=True, data=data if isinstance(data, dict) else {},
                                           secrets_data=sec if isinstance(sec, dict) else {})
        except TooLarge as e:
            self.accts, self.accts_unknown = {"accounts": {}, "secrets": {}, "doc": {}}, {"too_large": e.size}
        except (ValueError, RecursionError):
            self.accts, self.accts_unknown = {"accounts": {}, "secrets": {}, "doc": {}}, {"unreadable": True}
        except Exception:  # noqa: BLE001
            self.accts = {"accounts": {}, "secrets": {}, "doc": {}}
        if held:                                          # lo que ya está en el disco no se reescribe al arrancar
            self._totp_sig = _totp_sig(held)
            self.totp_saved = dict(held)
            self.totp_inode = _totp_ident()
        # 0.1.2 (01-H2): el gate es el único que comprueba credenciales. Su estado (contadores de códigos, fallos por
        # canal, desafíos vivos), los pases que dio y los permisos de retirada viven solo en su memoria
        self.auth: dict = accounts.new_state()
        self._file_v = meta.get("v")
        self._load_auth(data.get("accounts") if isinstance(data, dict) else None)
        said = getattr(self, "_state_totp_v", None)
        self._totp_plain_ok = not (said == 2 if said is not None else key_existed)
        if held and meta.get("v") != 2 and not self._totp_plain_ok:
            self._totp_refuse(set(held))    # rev-gatepin15: en claro donde el gate cifra: como uno que no casa
            held = {}
        if held and not self.totp_wait:
            if getattr(self, "_auth_recheck", None) is not None:
                self._totp_defer(held)      # U1: sin poder comprobar aún el estado, no se toma todavía
            elif getattr(self, "_state_unverified", False):
                self._totp_unverified(held)  # U1: con un estado que no se puede creer, no se toma
            else:
                self._totp_check(held)      # U1: el fichero, contra las huellas del estado sellado
        if held and meta.get("v") == 2 and not self.totp_wait:
            self.auth["totp_v"] = 2         # rev-gatepin16: tomado un fichero cifrado: el estado lo sabrá
        self.state_lock = threading.RLock()    # el estado del verificador (varios clientes a la vez: revisión O5)
        self.heavy = threading.BoundedSemaphore(heavy_max())
        self.bodies = threading.BoundedSemaphore(BODIES_MAX)
        self.grants: dict = {}
        self.permits: dict = {}
        self.package_stop_until = 0.0   # hasta cuándo vale lo que dijo el guardián al irse por el paquete de Arx
        self.confirms: dict = {}    # revisión S9: las peticiones de los canales, aquí y no en un fichero de root
        self.started = time.time()
        self.files: dict = {}        # lo último autenticado de cada fichero vigilado (WATCHED)
        self.expect: dict = {}   # fichero de SERVICE_ONLY → {huella: monotonic} anunciada por el guardián antes
        self._baseline_files(against_seal=True)
        self._accounts_against_seal()
        self._vouch_seeds()                  # S1: las semillas que no son del fichero del gate, con la misma regla
        self._totp_missing()
        self._seal_ready = True
        if self.accts_unknown is None and not self.accts.get("accounts") and \
                ((getattr(self, "sealed", None) or {}).get("governs") or self.cfg.get("accounts_since")):
            # U1: gobernaba con cuentas y no están: es «desconocido», no una instalación nueva (no se toman las primeras
            # que aparezcan; borrar el fichero y esperar un rearranque no abre nada)
            self.accts_unknown = {"missing": True}
        if self.accts_unknown is not None and not self.accts_unknown.pop("reported", False):
            self.__dict__.setdefault("_early_events", []).append(
                {"at": time.time(), "action": "self_state_tampered", "file": "accounts", "what": [], "at_start": True,
                 **self.accts_unknown})
        self._sealed_last = {k: (getattr(self, "sealed", None) or {}).get(k) for k in ("accounts_photo", "photos")
                             if k in (getattr(self, "sealed", None) or {})}
        if self.accts.get("accounts") and ((getattr(self, "sealed", None) or {}).get("reseal")
                                           or getattr(self, "_reseal_dropped", False)):
            self._persist_auth()         # W2: lo del disco, sellado de nuevo (y la marca, gastada; Y3: o quitada)
        elif self.accts.get("accounts"):
            self._persist_if_changed()   # U1/U4: lo de este arranque, sellado para el siguiente
        self.sg = None
        from arx.modules import gapcheck
        self.gap = gapcheck.GapCheck(self)     # lo que se hace cuando no contestaron
        self.runs = ftguard.Runs(self.gap.before, self.gap.after)   # ¿corren los programas de Arx? (check_runs)
        self.to_say: list[str] = []            # lo que se dirá cuando se haya comprobado (_announce)
        self.why: str | None = None
        self.unlocked_until = 0.0              # reloj de pared, para contestar
        # B101: las últimas ventanas abiertas por una cuenta, con la sesión (loginuid, sessionid) que las abrió y cuándo
        # estuvieron abiertas: lo que esa sesión escribe en ese tiempo es de esa cuenta (opwrites, en el gate)
        self.windows: list[dict] = []
        self.on_window = None     # el gate, al abrirse o cerrarse una ventana y antes de contestar (Tracker.sync)
        self.authored = None      # el gate: lo confirmado de un inodo (opwrites.Tracker.lookup)
        # cuándo se cerró (o se cierra) la última ventana; la de la parada de un gate anterior, si se paró con ella
        # (window_return_event), y la de su conjunto al tenerlo (_window_from_set)
        self.last_window = float(_window_back.get("until") or 0.0)
        self.shutdown = False                  # un apagado de verdad en curso (comprobado aquí)
        self.shutdown_power = False            # el guardián se va por ese apagado: systemd puede con él hasta que salga
        self.shutdown_at: float | None = None  # cuándo empezó (reloj monotónico)
        self.stuck_at: float | None = None     # la última vez que se dio por atascado
        self.bus_told: float | None = None     # el último «al otro lado del socket de systemd no está systemd» avisado
        self._auth_dirty = False               # lo del verificador que espera al disco (el reposo de un apagado)
        try:                                   # el directorio de estado de este arranque (no desmontado)
            self._state_dev = os.stat(config.existing_state_dir() or "/nonexistent").st_dev
        except OSError:
            self._state_dev = None
        self._follow_stop = threading.Event()
        self.shutdown_lock = threading.RLock()   # las transiciones del apagado (el hilo que lo sigue y el socket)
        self.shutdown_jobs: frozenset = frozenset()   # los trabajos de ese apagado (unos nuevos son otro apagado)
        self.returning: dict | None = None     # tras una cancelación: lo que vuelve, y cuándo se mira otra vez
        self.jobless_since: float | None = None   # desde cuándo no queda nada que vaya a terminar el apagado seguido
        self.away_told = False                 # ya dijo que los directorios de Arx no han vuelto a montarse
        self.mounts_next: tuple | None = None  # cuándo se vuelven a pedir sus montajes (y la espera de ahora)
        self.local_mounts: list = []           # lo que local-fs.target requería y estaba montado al empezar el apagado
        self._resumed = False
        self.places_next = 0.0                 # cuándo se mira otra vez si sus directorios siguen en su sitio
        self.view_lost_since: float | None = None   # desde cuándo no puede escribir en su directorio de estado
        self.restart_needed = False
        self.timer_wait = False                # el temporizador de rearranque espera a local-fs.target (_timer_back)
        self.settle: dict | None = None        # tras una cancelación tardía: cuándo se repite el «replace»
        self.watch_path = watch_path
        self.events: list[dict] = list(getattr(self, "_early_events", []))   # lo que vio _load_auth al arrancar
        self.lock = threading.Lock()
        if self._tidy_fails():                  # los contadores de antes, por los canales de ahora (la lista de equipos ya está)
            self._persist_auth()
        self._server: socket.socket | None = None
        self.mg = None                          # rc10: el guardián de módulos (modguard), con su propia ventana
        self.mg_why: str | None = None
        self.mod_unlocked_until = 0.0
        self.extra_fds = None                   # lo que el gate añade: los descriptores BPF del freno y del backend
        self.fg = None                          # el gate: los interruptores del núcleo, puestos (ftguard.Guard)
        self.bt = None                          # rc11: quién hizo bind a cada puerto (bindtrace, B93)
        self.bt_why: str | None = None
        self.kc = None                          # 0.1.2 · cobertura-kernel: setuid, memoria, discos, agentes (kguard)
        self.zfs_devices: list[str] | None = None   # gatefix3: los discos de ZFS, del guardián (el gate no lanza zpool)
        self.kc_why: str | None = None
        self.kc_failed = False                  # se intentó cargar y no pudo (no es «apagado» ni «sin LSM bpf»)
        self.kc_thread = None
        self.retry = {k: Backoff() for k in ("bindtrace", "modguard", "kcover", "lineage", "kdump", "readers")}
        self.rl = None                          # 0.1.2: quién abre lo que solo lee el gate (readerlog)
        self.rl_why: str | None = None
        self.kc_sync_lock = threading.Lock()
        self.lin = None                         # 0.1.2 · lim-kernel: el linaje (marcas que el núcleo hereda en fork)
        self.lin_why: str | None = None
        self.lin_lock = threading.Lock()        # H14: lo cargan el repaso y el hilo arx-kcover, el primero que llegue

    def _held(self) -> dict:
        return dict(self.accts.get("secrets") or {})

    def _secrets_expected(self) -> bool:
        """¿Debe guardar el núcleo el fichero? (autoprotección puesta y LSM bpf): entonces no se escribe sin él."""
        from arx.modules import bpflsm
        return bool(settings(self.cfg)["enabled"]) and bpflsm.available()[0]

    def _sync_totp(self) -> None:
        """Escribe el fichero de secretos si cambió lo que tiene, y le dice al núcleo cuál es (su inodo cambia en cada
        escritura). Revisión de L3; verificación de 0c8abc4: nunca mientras no puede leer el de antes, nunca sin el
        núcleo si el núcleo debe guardarlo, y el inodo se mira en cada repaso (uno cambiado o borrado se reescribe).
        Nada mientras el disco reposa (un apagado, o sus directorios aún sin volver a montarse): un fichero que ya no se ve
        porque se desmontó no es uno cambiado, y en su lugar no se escribe; se mira otra vez cuando vuelve el disco."""
        if self.totp_wait or config.disk_resting() or getattr(self, "_exiting", False):
            return
        if self._secrets_expected() and self.sec is None:
            return
        held = self._held()
        sig = _totp_sig(held)
        now = _totp_ident()
        if self.totp_inode is not None and now != self.totp_inode:
            with self.lock:   # alguien lo cambió o lo quitó: vuelve lo del gate
                self.events.append({"at": time.time(), "action": "self_totp_replaced", "gone": now is None})
            self.totp_inode = None
        if sig != self._totp_sig or self.totp_inode is None:
            if self._write_totp(held):
                self._totp_sig = sig
                self.totp_saved = held
        if self.sec is not None and self.totp_inode is not None:
            try:
                self._set_files(lambda: {self._totp_guard_key()} | self._extra_guard())
            except Exception as _err:  # noqa: BLE001 - el núcleo suma; el fichero ya es 0600
                vitals.swallowed("selfprotect.Keeper._sync_totp", _err)
                pass

    def _write_totp(self, held: dict) -> bool:
        """El fichero, sin que exista un instante legible por otros: el temporal se crea vacío, su inodo entra en el
        núcleo ANTES de escribir nada, y se renombra encima. Verificación de e8f946b: el de antes no se libera hasta que
        el núcleo deja de guardarlo (un enlace aparte; set_files con el nuevo; y entonces se borra): un inodo guardado
        que el sistema de ficheros reutiliza deja a otro fichero cualquiera sin poder abrirse."""
        if getattr(self, "_exiting", False):
            return False
        path = _totp_path()
        tmp = path.with_name(f".{TOTP_FILE}.{os.getpid()}.tmp")
        old = path.with_name(f".{TOTP_FILE}.{os.getpid()}.old")
        # U1: el estado sellado sabe de antemano lo que va a haber (lo de antes y lo nuevo, por si se corta a medias).
        # rev-gatepin15: con el estado aún sin comprobar (sus huellas no están cargadas ni se pueden guardar), todavía
        # no: el repaso siguiente lo escribe
        if getattr(self, "_auth_recheck", None) is not None:
            return False
        if getattr(self, "_totp_key", None) is not None and isinstance(getattr(self, "auth", None), dict):
            self.auth["totp_v"] = 2           # rev-gatepin16: el gate cifra; lo dice su estado, no el disco
        new_prints = {**self._prints_kept(held), **_totp_prints(held)}
        before = [p for p in (self.auth.get("totp_prints") or []) if isinstance(p, dict)][-1:] \
            if isinstance(getattr(self, "auth", None), dict) else []
        if isinstance(getattr(self, "auth", None), dict) and new_prints not in before:
            self.auth["totp_prints"] = before + [new_prints]
            if before and not self._persist_auth():
                self.auth["totp_prints"] = before
                return False
        try:
            doc = self._totp_doc(held)
            path.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                st = os.fstat(fd)
                from arx.modules import bpflsm
                ino = (bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino)   # el del superbloque (btrfs, overlayfs)
                gen = bpflsm.file_generation(fd)     # lab de gatepin: con su generación (un inodo reutilizado no es él)
                if self.sec is not None:
                    self.sec.add_file(*ino, gen)     # si esto falla, no se escribe nada (lo coge el except)
                config.write_all(fd, json.dumps(doc, sort_keys=True).encode())
                os.fsync(fd)
            finally:
                os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(old)
            kept = False
            try:
                os.link(path, old)                   # el inodo de antes sigue ocupado mientras el núcleo lo liste
                kept = True
            except FileNotFoundError:
                pass
            os.replace(tmp, path)
        except Exception:  # noqa: BLE001 - sin escribir, se intenta en el siguiente repaso
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            return False
        try:
            config._fsync_dir(path.parent)
        except OSError as e:   # ya es el nuevo, y con él se sigue: se dice que un corte podría devolver el de antes
            config.say_unwritten(path, e)
        self.totp_inode = ino
        self.totp_gen = (ino, gen)
        dropped = self.sec is None
        if self.sec is not None:
            try:
                dropped = self._set_files(lambda: {(*ino, gen)} | self._extra_guard())   # sin eso, el de antes se queda
            except Exception as _err:  # noqa: BLE001 - si el núcleo aún lo lista, el de antes se queda aparte
                vitals.swallowed("selfprotect.Keeper._write_totp", _err)
                pass
        if kept and dropped:
            with contextlib.suppress(OSError):
                os.unlink(old)
        if isinstance(getattr(self, "auth", None), dict):
            self.auth["totp_prints"] = [new_prints]
            with contextlib.suppress(Exception):
                self._persist_auth()
        # U1: el fichero que el gate acaba de escribir es suyo, y su estado lo dice ya (sellado con él): lo de un estado
        # que no se podía creer no le impide nada más (la reinstalación que trae sus secretos en secrets.json)
        self._state_unverified = False
        return True

    def _totp_doc(self, held: dict) -> dict:
        """Con TPM: el cuerpo cifrado (ChaCha20-Poly1305) con la llave de datos, que en claro solo vive en la memoria
        del gate (abierta o creada al arrancar; sellada en gate-totp.key). Sin TPM, sin cifrar (lo dice `arx protect`)."""
        key = getattr(self, "_totp_key", None)
        if key is None:
            return {"v": 1, "secrets": held}
        from arx import sealbox
        nonce = os.urandom(12)
        box = sealbox.aead_encrypt(key, nonce, json.dumps(held, sort_keys=True).encode(), TOTP_AAD)
        return {"v": 2, "key_file": TOTP_KEY_FILE, "nonce": base64.b64encode(nonce).decode(),
                "box": base64.b64encode(box).decode()}

    # ── el conjunto fijado de los secretos (verificación de 0c8abc4, punto 2) ──
    def _me(self) -> tuple[int, int]:
        st = _stat(os.getpid())
        return os.getpid(), (st[1] if st else 0)

    def _sync_secrets(self) -> None:
        """Con la autoprotección y el LSM bpf: el conjunto fijado (crearlo, adoptarlo por relevo, o esperar), quién
        está registrado (este gate y el guardián comprobado) y qué ficheros guarda."""
        from arx.modules import bpflsm
        if self.sec is None:
            self._establish_secrets()
        if self.sec is None:
            return
        me = self._me()
        want = {(me[0], bpflsm.ROLE_GATE, me[1])}
        guard = self._live_guard()
        if guard is not None:
            want.add(guard)
            self._guard_known = guard          # relevo: el guardián que este gate ya registró
        try:
            self.sec.set_who(want)
        except OSError as e:
            self.sec_state = f"error: {type(e).__name__}: {str(e)[:120]}"
        unheld = getattr(self.sec, "unheld", None)
        unheld = dict(unheld) if isinstance(unheld, dict) else {}
        old = getattr(self.sec, "schema", bpflsm.SET_SCHEMA) < bpflsm.SET_SCHEMA
        if (old or unheld) and time.monotonic() >= getattr(self, "_mend_next", 0.0) and self._registered():
            self._mend_set(unheld, upgrade=old)
        try:   # gatesign: lo que no cabe en el conjunto (ENOSPC) no pasa en silencio; se intenta en la vuelta siguiente
            if self.totp_inode is not None:
                self._sync_generation()
            else:
                self._sync_extra()
        except OSError as _err:
            if _err.errno == errno.ENOSPC:
                vitals.counted("selfprotect.Keeper._sync_set", _err)
        if self.totp_wait:
            self._load_held()
        self._kernel_record()                  # tmpleak5: un episodio de antes de tener conjunto
        if getattr(self, "_kernel_due", False):
            self._kernel_settle()

    @staticmethod
    def _live_guard() -> tuple[int, int, int] | None:
        """El guardián vivo y comprobado (el proceso principal de arx.service, sin duda sobre quién es), como se
        registra en el conjunto: (pid, ROLE_GUARD, comienzo en ticks). None si no hay ninguno así."""
        from arx.modules import bpflsm
        guard = _main_pid("arx.service")
        if guard is None or "arx.service" in _ambiguous:
            return None
        st = _stat(guard)
        return (guard, bpflsm.ROLE_GUARD, st[1]) if st else None

    def _leave_to_guard(self, sec) -> None:
        """Al irse sin quitar el conjunto: que no quede solo con titulares muertos. Un guardián NUEVO, vivo y
        comprobado (arrancó después de la última vuelta de _sync_secrets: dos reinicios seguidos, como `arx protect on`
        la primera vez), se registra; los demás registrados (el relevo de una actualización) se quedan. El que este gate
        ya conocía no se vuelve a poner: si se quitó él al irse (la ventana), seguiría registrado ya muerto."""
        from arx.modules import bpflsm
        guard = self._live_guard()
        # lab de relevo: el guardián recién arrancado puede no verse aún (la caché de systemd del gate, o «sin nadie»
        # apuntado hace un momento): con arx.service arrancando o en marcha, se pregunta otra vez, con tope
        deadline = time.monotonic() + LEAVE_GUARD_WAIT_S
        while guard is None and time.monotonic() < deadline and \
                _systemd_show("arx.service", ("ActiveState",)).get("ActiveState") in ("activating", "active", "reloading"):
            refresh_soon()
            _unresolved.pop("arx.service", None)
            time.sleep(0.25)
            guard = self._live_guard()
        if guard is None or guard == getattr(self, "_guard_known", None):
            return
        fds = getattr(sec, "fds", None)
        if isinstance(fds, dict) and fds.get("who") is not None:
            with contextlib.suppress(OSError):   # lo que hay ahora en el núcleo (otro pudo quitarse ya)
                sec.who = {struct.unpack("<IIQ", k) for k in bpflsm.map_items(fds["who"], 16, 4, bpflsm.MAX_WHO)}
        keep = {e for e in sec.who if e[1] != bpflsm.ROLE_GUARD}   # un guardián de antes, ya muerto, fuera
        sec.set_who(keep | {guard})

    def _mend_set(self, unheld: dict, upgrade: bool = False) -> None:
        """Un conjunto adoptado con enlaces fijados que no son el programa de Arx de ahora (SecretGuard.hold_links): si
        lo fijado no era de Arx, se dice (crítico); y el gate registrado pone el programa de ahora. rev-gatepin8 (G1):
        uno de esquema menor lleva los programas del gate que lo creó: los de ahora en todos (upgrade_programs) y el
        esquema sube. Si falla, otra vez con una espera que se dobla hasta MEND_WAIT_MAX_S (lab de G1: no cargar y
        soltar nueve programas en cada vuelta), y se dice una vez."""
        from arx.modules import bpflsm
        bad = sorted(n for n, why in unheld.items() if why != "old")
        if bad and getattr(self, "_mend_told", None) != bad:
            self._mend_told = bad
            self._event("self_set_pin_replaced", set=os.path.basename(str(self.sec.path or "")), pins=bad)
        try:
            if upgrade:
                with self.creating():       # trae mapas nuevos
                    self.sec.upgrade_programs()
            else:
                self.sec.mend(list(unheld))
        except (OSError, bpflsm.BpfError) as e:
            wait = min(MEND_WAIT_MAX_S, 2 * (getattr(self, "_mend_wait", None) or MEND_WAIT_S / 2))
            self._mend_wait, self._mend_next = wait, time.monotonic() + wait
            why = f"{type(e).__name__}: {str(e)[:80]}"
            self.sec_state = f"kernel ({'old programs' if upgrade else 'not mended'}: {why})"
            if not getattr(self, "_mend_said", False):
                self._mend_said = True
                print(tr("⚠ gate: the set it inherited keeps the programs of the gate that made it ({why}); it tries "
                         "again later", why=why) if upgrade else
                      tr("⚠ gate: it could not put Arx's programs back on the set that guards the secrets ({why}); it "
                         "tries again later", why=why), flush=True)
            return
        self._mend_wait = None
        if str(getattr(self, "sec_state", "")).startswith("kernel ("):
            self.sec_state = "kernel"

    def _sync_generation(self) -> None:
        """La generación del inodo de los secretos en su clave de «files», en cuanto el gate registrado puede abrir el
        fichero y el programa del conjunto la busca (esquema ≥ GEN_SCHEMA). rev-gatepin9 (n16): también cuando el
        esquema sube después de haberla leído (la primera vez, con un conjunto heredado, la clave se escribe con 0)."""
        from arx.modules import bpflsm
        known = getattr(self, "totp_gen", None)
        if known and known[0] == self.totp_inode:
            key = (*tuple(self.totp_inode), known[1])
            listed = set(getattr(self.sec, "files", None) or ())
            if not key[2] or getattr(self.sec, "schema", bpflsm.SET_SCHEMA) < bpflsm.GEN_SCHEMA or \
                    (key in listed and self._extra_guard() <= listed):
                return
        else:
            key = self._totp_guard_key()
            if not key[2]:
                return
        self._set_files(lambda: {key} | self._extra_guard())

    def _set_files(self, compute) -> bool:
        """«files» del conjunto con lo que se calcula por ruta (fuera de su cerrojo): con la generación leída ANTES de
        calcular, una lista que no vio lo que entró entretanto (una llave asentada, un fichero retenido) solo añade, y
        se calcula otra vez en el acto. True si quedó exactamente lo calculado."""
        for _ in range(4):
            gen = self.sec.generation()
            if self.sec.set_files(compute(), gen=gen) is not False:
                return True
        return False

    def _establish_secrets(self, force: bool = False) -> None:
        """`force`: un conjunto nuevo aunque otro siga ocupado (se dejan atrás los secretos que guarda: ver
        _abandon_locked)."""
        from arx.modules import bpflsm
        sets = bpflsm.secret_sets()
        if self._handover and self.sec is not None:
            self._handover = None           # revisión gatepin (H1): un conjunto que ya tiene no se sustituye nunca
        if self._handover:
            ho, self._handover = self._handover, None
            name = os.path.basename(str(ho.get("path") or ""))   # el guardián lo ve en /sys/fs/bpf; el gate, donde lo ata
            try:
                if not name.startswith(bpflsm.PIN_PREFIX) or not name[len(bpflsm.PIN_PREFIX):].isdigit():
                    raise ValueError(name)
                self.sec = bpflsm.SecretGuard.adopt(os.path.join(bpflsm.pin_root(), name), ho.get("ids") or {})
                self.sec_state = "kernel"
                if getattr(self, "_auth_recheck", None) is not None:
                    # registrado ya: lee tpm-auth.key y comprueba su estado ahora, antes de leer el fichero de los
                    # secretos (rev-gatepin15, Q2: _load_held lo aplaza mientras siga sin comprobar)
                    self._auth_recheck_at = 0.0
                    try:
                        self._recheck_auth()
                    except Exception as _err:  # noqa: BLE001 - se vuelve a intentar en la vuelta siguiente
                        vitals.swallowed("selfprotect.Keeper._establish_secrets", _err)
            except (OSError, ValueError, TypeError) as e:
                self.sec_state = f"waiting: handover refused ({type(e).__name__})"
        occupied = [p for p in sets if (self.sec is None or p != self.sec.path) and _set_occupied(p)]
        # lab de gatepin: un conjunto que dejó un Arx anterior cuyos procesos ya no están y que no guarda el fichero de
        # los secretos de ahora (purgado y reinstalado) no se espera: nadie lo va a pasar. El núcleo no deja quitarlo a
        # quien no está registrado (ni adoptarlo): se queda hasta reiniciar, y con la generación en sus claves no niega
        # nada a un fichero nuevo que reutilice aquel inodo
        # rev-gatepin8 (G3): huérfano solo si no hay fichero de secretos; con uno que ese conjunto no lista y nadie
        # vivo, se espera como antes (un fichero plantado no se lee) y se dice en crítico
        verdict = {p: _set_orphan(p) for p in occupied}
        orphans = [p for p, v in verdict.items() if v == "orphan"]
        unlisted = [p for p, v in verdict.items() if v == "unlisted"]
        names = sorted(os.path.basename(p) for p in orphans + unlisted)
        if self.sec is None and names and getattr(self, "_orphans_said", None) != names:
            self._orphans_said = names
            if orphans:
                self._event("self_set_orphan", sets=sorted(os.path.basename(p) for p in orphans))
            if unlisted:
                self._event("self_secrets_unlisted", sets=sorted(os.path.basename(p) for p in unlisted))
        # lab de gatepin (rc3 → la rama, tras quitar Arx sin salida en orden y reinstalarlo sin reiniciar): con un fichero
        # de secretos que ese conjunto no lista y nadie vivo, esperar dejaba el fichero sin guardar (y el gate ya lo leyó
        # al arrancar): se guarda en un conjunto nuevo, y el crítico de arriba lo dice igual
        occupied = [p for p in occupied if p not in orphans and p not in unlisted]
        if self.sec is None and occupied and not force:
            self.sec_state = "waiting"
            return
        if self.sec is None:
            me = self._me()
            try:
                with self.creating():
                    self.sec = bpflsm.SecretGuard.create(me)
                self.sec_state = "kernel"
            except OSError as e:
                try:                       # sin bpffs donde fijarlo: con el gate, como antes
                    with self.creating():
                        self.sec = bpflsm.SecretGuard.create(me, pin=False)
                    self.sec_state = f"unpinned ({type(e).__name__}: {str(e)[:120]})"
                except OSError as e2:
                    self.sec_state = f"error: {type(e2).__name__}: {str(e2)[:120]} ({type(e).__name__})"
                    return
            if self.totp_inode is None:
                self.totp_inode = _totp_ident()
            if self.totp_inode is not None:
                try:
                    self._set_files(lambda: {self._totp_guard_key()} | self._extra_guard())   # antes de quitar vacantes
                except Exception as _err:  # noqa: BLE001 - el conjunto nuevo sigue; lo que no guardó se dice en alto
                    vitals.counted("selfprotect.Keeper._establish_secrets", _err)
                    print(tr("⚠ gate: the new pinned set could not take the files it guards ({e}); it tries again on "
                             "the next turn", e=f"{type(_err).__name__}: {str(_err)[:120]}"), flush=True)
            self._keep_kdump(sets)
        for p in sets:
            if p != self.sec.path and not _set_occupied(p):
                # 0.1.2 (gatepin): una actualización del paquete no deja el conjunto vacante (el relevo lo sujeta y se
                # lo pasa a este gate). Vacante solo queda tras una salida con permiso, sin guardián o sin relevo: el
                # backend que quedara fijado ya no niega (quien se fue el último lo quitó o lo soltó). Se descarta
                kept = os.path.exists(os.path.join(p, "g_link"))
                with contextlib.suppress(OSError):
                    bpflsm.discard_set(p)
                    if kept:
                        print(tr("▸ gate: a set nobody was holding was discarded, with the previous gate's backend"),
                              flush=True)
        _drop_unlocked()
        self._load_held()
        self._record_set()
        self._seal_programs()
        self._window_from_set()

    def _window_to_set(self) -> None:
        """gate-vuelve: la última ventana, en el conjunto (solo la escribe el gate registrado): un gate que vuelve sabe que
        el drop-in lo quitó ella."""
        from arx.modules import bpflsm
        put = getattr(self.sec, "anchor_put", None) if getattr(self, "sec", None) is not None else None
        if put is None or not self.last_window:
            return
        with contextlib.suppress(OSError):
            put(bpflsm.ANCHOR_WINDOW, 0, 0, float(self.last_window), bytes(32), only=True)

    def _window_from_set(self) -> None:
        from arx.modules import bpflsm
        self._window_read = True
        anchors = getattr(self.sec, "anchors", None) if self.sec is not None else None
        try:
            have = anchors() if anchors is not None else {}
        except OSError:
            return
        ats = [at for (kind, _a, _i), (at, _d) in (have.items() if isinstance(have, dict) else [])
               if kind == bpflsm.ANCHOR_WINDOW]
        if ats and max(ats) > self.last_window:
            self.last_window = float(max(ats))

    WINDOW_KNOWN_S = 60.0   # un gate recién arrancado, sin su conjunto aún, tanto como esto: «aún no lo sé»

    def _window_known(self) -> bool:
        """¿Sabe ya este gate la última ventana? Sí, tras leer su conjunto; si no lo tiene, pasado WINDOW_KNOWN_S desde
        que arrancó (lo que tarda en tenerlo, o en saber que no lo va a tener)."""
        if getattr(self, "_window_read", False) or getattr(self, "sec", None) is not None:
            return True
        return time.time() - float(getattr(self, "started", 0.0) or 0.0) >= self.WINDOW_KNOWN_S

    def _seal_programs(self) -> None:  # noqa: C901 - cada caso, su regla
        """gate-vuelve (2): lo que el gate carga, apuntado en su conjunto; y lo que se estaba cargando cuando murió el gate
        anterior (un oops del núcleo en ese programa), sellado: no se vuelve a cargar hasta reiniciar el equipo o
        actualizar Arx o el núcleo, y se dice."""
        from arx.modules import bpflsm
        sec = self.sec
        if sec is None or getattr(sec, "prog_put", None) is None:
            return
        aux = bpflsm.seal_aux()
        progs = (bpflsm.ANCHOR_PROG_LOADING, bpflsm.ANCHOR_PROG_SEALED, bpflsm.ANCHOR_PROG_DIED)
        ensure = getattr(sec, "ensure_map", None)
        if ensure is not None:
            try:
                ensure("progs")          # un conjunto de antes, sin el mapa de los programas: ya lo tiene
            except OSError as _err:
                vitals.swallowed("selfprotect.Keeper._seal_programs", _err)
        try:
            have = sec.progs()
            if not isinstance(have, dict):
                return
            known = _killed_by_someone(sec, sec.anchors())
            for (kind, a, aid), (at, digest) in have.items():
                if kind in progs and a != aux:
                    sec.prog_drop(kind, a, aid)            # de otra versión de Arx o del núcleo: ya no vale
                    continue
                if kind != bpflsm.ANCHOR_PROG_LOADING:
                    continue
                sec.prog_drop(kind, a, aid)
                if known:
                    continue                                 # lo mató alguien conocido mientras cargaba: no cuenta
                if (bpflsm.ANCHOR_PROG_DIED, a, aid) in have and (bpflsm.ANCHOR_PROG_SEALED, a, aid) not in have:
                    # la segunda muerte seguida cargando el mismo: un oops repite (un kill ajeno coincide una vez)
                    sec.prog_put(bpflsm.ANCHOR_PROG_SEALED, a, aid, at, digest)
                    sec.prog_drop(bpflsm.ANCHOR_PROG_DIED, a, aid)
                    with self.lock:
                        self.events.append({"at": time.time(), "action": "self_program_sealed", "id": aid,
                                            "why": "oops"})
                elif (bpflsm.ANCHOR_PROG_SEALED, a, aid) not in have and bpflsm._prog_room(sec):
                    sec.prog_put(bpflsm.ANCHOR_PROG_DIED, a, aid, at, digest)
        except OSError as _err:
            vitals.swallowed("selfprotect.Keeper._seal_programs", _err)
        bpflsm.seal_with(sec)

    def ready_pending(self) -> bool:
        """rev-gatepin15 (Q1), para gate.run_service antes de READY: ¿espera aún su conjunto de otro de Arx vivo que
        se lo pasará (el guardián, o el relevo de una actualización), o comprobar con él su estado?"""
        if self.sec is None:
            return str(getattr(self, "sec_state", "") or "").startswith("waiting") and \
                any(_set_held_alive(p) for p in _secret_sets_quiet())
        return getattr(self, "_auth_recheck", None) is not None and bool(getattr(self, "_auth_handover", False))

    def _probe_set(self, req: dict, relay: bool = False) -> dict:
        """El conjunto que van a pasarle, antes de que lo registren (revisión gatepin, H1/H2): a este gate, sin registrar,
        el núcleo le niega escribir en su «who»; y si hay fichero de secretos, ese conjunto lo lista y abrirlo se niega.
        Un conjunto que da escritura a quien no está registrado no es de Arx (se dice)."""
        path = self._handover_path(req)
        if self.sec is not None and not (path == self.sec.path and (self.totp_wait or not self._registered())):
            if path != self.sec.path:
                self._event("self_handover_refused", path=path[:120], why="has a set")
            return {"ok": False, "why": "has a set", "contract": RELAY_CONTRACT}
        # (el mismo conjunto que ya tiene, sin poder leerlo: le quitaron el registro; se le vuelve a pasar igual)
        if req.get("contract") not in RELAY_CONTRACTS:
            return {"ok": False, "why": "contract", "contract": RELAY_CONTRACT}
        if relay:
            # revisión gatepin N5: la prueba del núcleo dice que un programa guarda el conjunto, no de quién es. Del
            # relevo, solo el que anotó el gate anterior de este arranque (nombre e ids); el primero de un arranque,
            # solo del guardián
            why = recorded_set_ok(path, self._trusted_record())
            if why:
                self._event("self_handover_refused", path=path[:120], why=why)
                return {"ok": False, "why": why, "contract": RELAY_CONTRACT}
        why = set_not_arx(path, registered=False)
        if why:
            self._event("self_set_not_arx", path=path[:120], why=why)
            return {"ok": False, "why": why, "contract": RELAY_CONTRACT}
        self._probed = {"path": path, "at": time.monotonic()}
        return {"ok": True, "contract": RELAY_CONTRACT}

    def _handover_proof(self, req: dict) -> str | None:
        """Ya registrado por quien lo pasa: lo probado hace poco (secrets_probe) y ahora el núcleo le da escribir en su
        «who» y abrir el fichero de los secretos. None si vale; si no, por qué."""
        path = self._handover_path(req)
        probed = getattr(self, "_probed", None) or {}
        if probed.get("path") != path or time.monotonic() - float(probed.get("at") or 0) > PROBE_VALID_S:
            return "not probed"
        return set_not_arx(path, registered=True)

    def _extra_guard(self) -> set:
        """Lo que el conjunto fijado guarda además del fichero de los secretos (en cada set_files): tpm-auth.key (U2).
        Otras llaves del estado que solo lee el gate se suman aquí, con la misma forma (inodo, dispositivo, generación)."""
        return self._auth_guard() | self._keys_guard()

    def witness_saw(self, seen: dict, wkey: str | None = None, pin: str | None = None) -> str | None:
        """0.1.2 (gatesign): a witness that watched the earlier Arx of this server says, signed with its own key (checked
        by the signer), that it was removed with a permit. A start that found only «previous» (an earlier installation
        it cannot check) becomes «reinstalled» (high); what it takes from the disk does not change (prudent stays).
        The verdict now."""
        verdict = getattr(self, "auth_seal", None)
        if not (isinstance(seen, dict) and seen.get("status") == "uninstalled" and seen.get("permit") is True):
            return verdict
        if verdict != "previous":
            return verdict
        self.auth_seal = "reinstalled"
        if isinstance(getattr(self, "sealed", None), dict):
            self.sealed["verdict"] = "reinstalled"
        self._event("self_state_reinstalled", file="gate-auth.json", by=str(seen.get("who") or "")[:32] or None,
                    witness=str(seen.get("witness") or "")[:64] or None, wkey=str(wkey or "")[:64] or None,
                    removed_at=seen.get("at"))
        return "reinstalled"

    def _keys_guard(self) -> set:
        """0.1.2 (gatesign): the signing keys (witness.key, node.key, logchain.key, logchain.sign) in the pinned set:
        only the registered gate (or the relay) opens them. {(device, inode, generation)} of those that exist; the
        generation is read once per inode, with the file open (the gate reads it)."""
        from arx.modules import bpflsm, gatesign
        known = self.__dict__.setdefault("_keys_gen", {})
        out = set()
        for name in gatesign.KEY_FILES:
            path = config.state_dir() / name
            try:
                st = os.stat(path, follow_symlinks=False)
            except OSError:
                known.pop(name, None)
                continue
            if st.st_mode & 0o170000 != 0o100000:   # un fichero normal, no un enlace ni otra cosa
                continue
            hit = known.get(name)
            if hit and hit[0] == (st.st_dev, st.st_ino):
                out.add(hit[1])
                continue
            try:
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            except OSError:
                continue
            try:
                fst = os.fstat(fd)
                key = (bpflsm.kernel_dev_of(fd, fst.st_dev), fst.st_ino, bpflsm.file_generation(fd))
            finally:
                os.close(fd)
            known[name] = ((fst.st_dev, fst.st_ino), key)
            out.add(key)
        return out

    def _sync_extra(self) -> None:
        """0.1.2 (gatesign): without the accounts' secrets file, the set still lists what _extra_guard says (the
        signing keys, tpm-auth.key), and follows a key file that is made anew."""
        if self.sec is None or self.totp_inode is not None or not self._registered():
            return
        want = self._extra_guard()
        files = getattr(self.sec, "files", None)
        listed = set(files) if isinstance(files, (set, frozenset, list, tuple)) else set()
        if want and want != listed:
            self._set_files(self._extra_guard)   # con la generación de antes de calcular: lo que entró no sale

    def _auth_guard(self) -> set:
        """rev-gatepin14 (U2): tpm-auth.key en el conjunto fijado (la abre solo el gate registrado o el relevo, también
        con el gate parado): {(dispositivo, inodo, generación)}, o nada si aún no existe. La generación se lee una vez
        por inodo, con el fichero abierto (lo lee el gate)."""
        from arx import tpmseal
        from arx.modules import bpflsm
        path = tpmseal.auth_path()
        try:
            st = os.stat(path, follow_symlinks=False)
        except OSError:
            return set()
        known = getattr(self, "_auth_gen", None)
        if known and known[0] == (st.st_dev, st.st_ino):
            return {known[1]}
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            return set()
        try:
            fst = os.fstat(fd)
            key = (bpflsm.kernel_dev_of(fd, fst.st_dev), fst.st_ino, bpflsm.file_generation(fd))
        finally:
            os.close(fd)
        self._auth_gen = ((fst.st_dev, fst.st_ino), key)
        return {key}

    def _totp_guard_key(self) -> tuple:
        """(dispositivo, inodo, generación) del fichero de los secretos para el conjunto. La generación se lee con el
        fichero abierto (lo abre el gate registrado, o antes de guardarlo); si aún no se pudo, 0 (vale igual, sin la
        protección frente a un inodo reutilizado hasta la vez siguiente)."""
        ino = self.totp_inode
        known = getattr(self, "totp_gen", None)
        if known and known[0] == ino:
            return (*ino, known[1])
        listed = [g for d, i, g in (getattr(self.sec, "files", None) or ()) if (d, i) == tuple(ino) and g] \
            if self.sec is not None else []
        if listed:
            return (*ino, listed[0])         # G2: lo que ya lista el conjunto (no se pone 0 encima de su generación)
        gen = 0
        fd = None
        with self.__dict__.setdefault("_files_lock", threading.Lock()):
            if not getattr(self, "_exiting", False):
                try:
                    fd = os.open(_totp_path(), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
                except OSError:
                    fd = None
        if fd is not None:
            from arx.modules import bpflsm
            try:
                st = os.fstat(fd)
                if (bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino) == tuple(ino):
                    gen = bpflsm.file_generation(fd)
                    self.totp_gen = (ino, gen)
            finally:
                os.close(fd)
        return (*ino, gen)

    def _registered(self) -> bool | None:
        """¿Sigue este gate en el «who» de su conjunto? (None sin conjunto o si no se puede leer.)"""
        from arx.modules import bpflsm
        sec = self.sec
        if sec is None or "who" not in getattr(sec, "fds", {}):
            return None
        me = self._me()
        try:
            return bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, sec.fds["who"], bpflsm.who_key(me[0], bpflsm.ROLE_GATE,
                                                                                         me[1]), b"\0" * 4) is not None
        except OSError as e:
            return False if getattr(e, "errno", None) == errno.ENOENT else None

    @staticmethod
    def _probe_ok_from(req: dict) -> set:
        return {int(x) for x in (req.get("probes") or [])[:32]
                if isinstance(x, int) and not isinstance(x, bool) and x > 0}

    def _relay_proof(self, c: socket.socket) -> None:
        """Revisión R2, en el socket del relevo (solo ahí): el reto. Un descriptor del fichero de los secretos abierto
        ahora, sin acceso (O_NO_ACCESS: ni leer ni escribir), por SCM_RIGHTS. Abrirlo solo lo deja el núcleo a quien
        está registrado en todo conjunto que lo guarda; con él no se lee nada."""
        if "relay_proof" not in (getattr(self, "ops", None) or ()):
            c.sendall(b'{"ok": false, "why": "op"}\n')
            return
        sets = getattr(self, "proof_sets", None) or []
        if not sets or not all(set_fd_guarded(p) for p in sets):
            # sin la guarda de ioctl y bloqueos, el descriptor daría algo (marcar el fichero inmutable): no se da
            c.sendall(b'{"ok": false, "why": "fd guard"}\n')
            return
        fd = None
        try:
            with self.__dict__.setdefault("_files_lock", threading.Lock()):
                if getattr(self, "_exiting", False):
                    # se va: ya no está registrado (o lo deja ahora), y abrirlo lo negaría el núcleo como ajeno
                    c.sendall(b'{"ok": false, "why": "leaving"}\n')
                    return
                fd = os.open(_totp_path(), O_NO_ACCESS | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) |
                             getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
            socket.send_fds(c, [b'{"ok": true}\n'], [fd])
        except OSError as e:
            c.sendall((json.dumps({"ok": False, "why": f"proof: {getattr(e, 'errno', '?')}"}) + "\n").encode())
        finally:
            if fd is not None:
                os.close(fd)

    def _relay_redirect(self) -> bool:
        """¿Las cuentas las atiende el relevo? (N2) Mientras el mismo relevo que lo dijo siga y este gate no tenga el
        conjunto."""
        rs = getattr(self, "relay_says", None)
        if not rs:
            return False
        if (self.sec is not None and not self.totp_wait) or rs.get("pid") != _relay_main():
            self.relay_says = None
            return False
        return True

    def _record_set(self) -> None:
        """Revisión gatepin N5: el conjunto de este gate (nombre, ids de sus mapas y arranque), en su estado
        (gate-auth.json, que solo escribe él; con TPM, sellado). Del relevo, el gate siguiente de este arranque solo
        acepta este; y los clientes solo le preguntan al relevo registrado en este."""
        if self.sec is None or not getattr(self.sec, "pinned", False):
            return
        try:
            rec = {"name": os.path.basename(self.sec.path), "ids": set_ids(self.sec.path), "boot": _boot_id()}
        except OSError:
            return
        if rec["boot"] and self.auth.get("set") != rec:
            self.auth["set"] = rec
            self._persist_auth(now=True)

    def _trusted_record(self) -> dict | None:
        """El conjunto anotado por el gate anterior de este arranque, si el estado se pudo comprobar."""
        if getattr(self, "auth_seal", None) in ("forged", "rolled_back", "key_lost", "unavailable"):
            return None
        rec = self.auth.get("set")
        return rec if isinstance(rec, dict) and rec.get("boot") and rec.get("boot") == _boot_id() else None

    def _merge_auth(self, other) -> None:
        """Revisión gatepin N6: los contadores de códigos usados y los fallos que llevó el relevo mientras atendía las
        cuentas, con los de este gate (el mayor de cada uno): un código que se gastó en el relevo no vuelve a valer
        aquí, ni se borra una espera."""
        if not isinstance(other, dict):
            return
        from arx import throttle
        known, seen = set(self.accts.get("accounts") or {}), self._seen_now()
        for k in ("counters", "sk_counters"):
            mine = self.auth.setdefault(k, {})
            for n, v in (other.get(k) or {}).items() if isinstance(other.get(k), dict) else ():
                if isinstance(v, int) and (k == "sk_counters" or n in known):
                    mine[n] = max(int(mine.get(n, v)), v)
        fails = self.auth.setdefault("fails", {})
        for n, box in (other.get("fails") or {}).items() if isinstance(other.get("fails"), dict) else ():
            if n not in known or not isinstance(box, dict):
                continue
            mine = fails.setdefault(n, {})
            for chan, e in box.items():
                if not isinstance(e, dict):
                    continue
                if not isinstance(mine.get(chan), dict):
                    mine[chan] = {}
                throttle.top(mine[chan], e, seen)
        self._tidy_fails()
        self._persist_auth(now=True)

    @staticmethod
    def _handover_path(req: dict) -> str:
        from arx.modules import bpflsm
        return os.path.join(bpflsm.pin_root(), os.path.basename(str(req.get("path") or "")))

    def _relay_gap(self, gap) -> None:
        """0.1.2 (gatepin): lo que el relevo vio mientras se sustituía el gate (lo negado ya está, una entrada por
        servicio, en el registro del gate: lo apuntó él): el resumen, al diario del gate y como evento."""
        gap = gap if isinstance(gap, dict) else {}

        def num(v):
            try:
                return max(0, int(v or 0))
            except (TypeError, ValueError):
                return 0
        n, stops = num(gap.get("n")), num(gap.get("stops"))
        units = {str(k)[:80]: num(v) for k, v in list((gap.get("units") or {}).items())[:8]} \
            if isinstance(gap.get("units"), dict) else {}
        what = ", ".join(f"{u} ({c})" for u, c in units.items()) or "—"
        if n:
            print(tr("▸ gate: while the gate was being replaced the kernel stopped {n} attempt(s): {what}", n=n,
                     what=what), flush=True)
        else:
            print(tr("▸ gate: taken over from Arx's relay; the kernel stopped nothing while the gate was being "
                     "replaced"), flush=True)
        unproven = [str(x)[:160] for x in (gap.get("unproven") or [])[:4]] if isinstance(gap.get("unproven"), list) \
            else []
        self._event("self_gate_relay", n=n, units=units, stops=stops, unproven=unproven,
                    since=gap.get("since") if isinstance(gap.get("since"), (int, float)) else None)

    def _abandon_locked(self, by: str) -> None:
        """Verificación de c0dbcc0 (media): el gate espera unos secretos que nadie le puede dar (el guardián no estaba
        para el relevo, o el TPM no abre la llave) y una cuenta acaba de rehacer su código con sus 12 palabras y su
        clave (comprobadas aquí). Salida sin reiniciar que no afloja nada: un conjunto nuevo y un fichero nuevo con lo
        que el gate tiene ahora; los secretos guardados para el gate anterior se quedan atrás (las demás cuentas rehacen
        el suyo igual, o se reinicia el servidor antes, que los conserva)."""
        lost = sorted(n for n in (self.accts.get("accounts") or {}) if not (self.accts.get("secrets") or {}).get(n))
        why = self.totp_wait_why
        # verificación de e8f946b: el conjunto que lo guarda ya no se puede actualizar y lista su inodo hasta reiniciar.
        # Si se liberara (otro fichero encima), el sistema de ficheros lo daría a otro fichero cualquiera y nadie podría
        # abrirlo: se deja aparte, con el nombre del conjunto, y se borra cuando ese conjunto ya no existe
        from arx import tpmseal
        from arx.modules import bpflsm
        stuck = [os.path.basename(p) for p in bpflsm.secret_sets() if self.sec is None or p != self.sec.path]
        path = _totp_path()
        # relevo: con U2 el conjunto atascado guarda también tpm-auth.key, y lo sellado con ella no se abre hasta
        # reiniciar: la llave de datos de ese fichero (gate-totp.key) y, si el núcleo le niega tpm-auth.key, el valor
        # mismo. Se dejan aparte como el fichero; se crean otros (en el conjunto nuevo) y el estado sellado con el de antes
        # se queda atrás como los secretos (no se comprueba: lo suyo, con prudencia, ya está en memoria)
        auth_aside = bool(stuck) and _auth_denied()
        key_aside = bool(stuck) and getattr(self, "_totp_key", None) is None   # la de ese fichero, que no abrió
        aside = [path] + ([_totp_key_path()] if key_aside else []) + ([tpmseal.auth_path()] if auth_aside else [])
        sets = [p for p in bpflsm.secret_sets() if self.sec is None or p != self.sec.path]
        for p in aside if stuck else ():
            if p.exists():
                # rev-gatepin16 (V4): con el nombre del conjunto que lista ese inodo (se borra cuando ESE ya no está); el
                # primero ajeno podía ser uno vacante que se descarta enseguida, y el inodo, aún listado, se liberaba
                owner = _listing_set(p, sets) or stuck[0]
                with contextlib.suppress(OSError):
                    os.rename(p, p.with_name(f"{p.name}.locked-{owner}"))
        if key_aside:
            self._totp_key = totp_data_key(create=True)   # y, con el valor de antes aparte, un tpm-auth.key nuevo
            self._totp_key_retry = False
        if auth_aside:
            self._auth_recheck, self._auth_handover, self.auth_seal = None, False, "key_lost"
        self.totp_wait = False
        self.totp_wait_why = None
        self._totp_sig = None
        self.totp_saved = {}
        self.totp_inode = None
        if getattr(self, "_state_unverified", False):
            # U1: lo que el gate guarda desde aquí es suyo (su estado, sellado otra vez; el fichero, el que escribe). S1:
            # las cuentas que aún tienen que rehacer su código, con una huella que ninguna semilla da: una de secrets.json
            # para ellas no se toma (solo sus 12 palabras)
            self._state_unverified = False
            self.auth["totp_prints"] = [{n: TOTP_PRINT_LOCKED for n in lost}] if lost else []
            with contextlib.suppress(Exception):
                self._persist_auth()
        if self.sec is None and self._secrets_expected():
            self._establish_secrets(force=True)
        self._event("self_totp_abandoned", account=by, lost=lost, why=why)

    def _totp_fits(self, held: dict) -> bool:
        """U1: ¿el fichero de los secretos es uno de los que escribió el gate? (las huellas del estado sellado, para las
        cuentas que siguen; sin huellas en el estado, una instalación nueva o un estado de antes: sí)."""
        sets = [p for p in (self.auth.get("totp_prints") or []) if isinstance(p, dict) and p]
        if not sets:
            return True
        # rev-gatepin15 (U1-b): cada semilla del fichero, con su huella en alguno de los juegos sellados, sin mirar
        # accounts.json (va en claro: con todo parado lo escribe otro, y una cuenta con otro nombre dejaba la
        # comparación vacía). Lo que el estado conoce y falta en el fichero (una baja) no lo bloquea; una cuenta nueva
        # la escribe el gate, con sus huellas en el estado antes que su semilla en el fichero
        mine = _totp_prints(held)
        return bool(mine) and any(all(p.get(n) == v for n, v in mine.items()) for p in sets)

    def _vouch_seeds(self) -> None:
        """S1 (rev-integra): una sola regla para todas las semillas que no trae una cuenta con autoridad (adopt). Las del
        fichero del gate ya tomado (totp_saved, comprobado contra las huellas en _totp_check) valen. Las demás (las de
        secrets.json, el otro sitio de donde salen al arrancar, al rechazar el fichero o al esperar), solo con el estado
        sellado comprobado y creíble, y si la cuenta tiene huella sellada, que case con ella; sin huella, un alta que el
        gate aún no tomó, como hasta ahora. Con el estado sin comprobar aún, se dejan para cuando se compruebe; sin
        referencia (_state_unverified), no se toman para una cuenta ya dada de alta (salida: las 12 palabras). Lo que no
        se toma se dice, una vez por semilla."""
        if getattr(self, "_state_unverified", False) and getattr(self, "_auth_recheck", None) is None:
            self._seal_locked()             # P1 (rev-integra2): el rechazo, sellado ya (también sin semillas a la vista)
        sec = dict(self.accts.get("secrets") or {})
        if not sec:
            return
        why = getattr(self, "totp_wait_why", None)
        taken = {} if getattr(self, "totp_wait", False) and why in ("replaced", "unverified", "unchecked") else \
            dict(getattr(self, "totp_saved", None) or {})
        prints = [p for p in ((getattr(self, "auth", None) or {}).get("totp_prints") or []) if isinstance(p, dict) and p]
        unchecked = getattr(self, "_auth_recheck", None) is not None
        unverified = bool(getattr(self, "_state_unverified", False))
        keep, refused = {}, []
        for n, v in sec.items():
            if taken.get(n) == v:
                keep[n] = v
                continue
            if unchecked:
                continue                     # se mira al comprobar el estado (_recheck_auth vuelve a pasar por aquí)
            known = [p[n] for p in prints if n in p]
            if unverified or (known and _totp_prints({n: v}).get(n) not in known) or \
                    (known and not self._same_on_disk(n)):
                refused.append(n)                # B2: y el que vuelve, solo para la misma cuenta (clave y semilla)
                continue
            keep[n] = v
        self.accts = {**self.accts, "secrets": keep}
        # lo que se deja sin tomar: el vigilante no lo da por un cambio (ya está dicho, o se mira al comprobar)
        prev = getattr(self, "_seeds_aside", None) or {}
        self._seeds_aside = {**{n: v for n, v in prev.items() if n not in keep},
                             **{n: v for n, v in sec.items() if n not in keep}}
        told = self.__dict__.setdefault("_seeds_told", set())
        new = sorted(n for n in refused if (n, _totp_prints({n: sec[n]}).get(n)) not in told)
        if not new:
            return
        told.update((n, _totp_prints({n: sec[n]}).get(n)) for n in new)
        ev = {"at": time.time(), "action": "self_secrets_replaced" if not unverified else "self_secrets_unverified",
              "file": "secrets.json", "accounts": new[:12],
              **({"seal": getattr(self, "_unverified_why", None) or getattr(self, "auth_seal", None)}
                 if unverified else {})}
        if hasattr(self, "events"):
            with self.lock:
                self.events.append(ev)
        else:
            self.__dict__.setdefault("_early_events", []).append(ev)

    def _same_on_disk(self, name: str) -> bool:
        """B2: ¿la cuenta de accounts.json es la que guarda el gate (su registro de la clave y el de la semilla)? Sin
        poder leerlo, no."""
        from arx import accounts
        mine = (self.accts.get("accounts") or {}).get(name) or {}
        try:
            disk = ((read_capped(accounts._path()) or {}).get("accounts") or {}).get(name) or {}
        except (OSError, ValueError, RecursionError):
            return False
        return bool(mine) and isinstance(disk, dict) and disk.get("pw") == mine.get("pw") and \
            disk.get("seed") == mine.get("seed")

    def _seal_locked(self, names=None, persist: bool = True) -> None:
        """P1 (rev-integra2): lo que no se toma por no tener referencia, sellado al decidirlo y no solo en la memoria del
        gate: a esas cuentas (por omisión, todas las dadas de alta), en el último juego de huellas, una que ninguna semilla
        da (TOTP_PRINT_LOCKED), y el estado guardado ahí mismo. El arranque siguiente, con ese estado ya «ok», no toma un
        fichero ni una semilla de secrets.json para ellas («replaced») hasta sus 12 palabras (_abandon_locked). Si no se
        puede guardar ahora (TPM ocupado, disco lleno), en el disco sigue el estado de antes, que ya no se podía creer, y
        lo de la memoria va en el guardado siguiente. Sin `persist`, solo en memoria: lo guarda quien la llama, en su
        propio guardado (W1 de rev-integra3: una sola escritura, sin un estado «ok» sin las huellas entre medias)."""
        names = set((self.accts.get("accounts") or {})) if names is None else \
            set(names) & set((self.accts.get("accounts") or {}))
        auth = getattr(self, "auth", None)
        if not names or not isinstance(auth, dict):
            return
        sets = [p for p in (auth.get("totp_prints") or []) if isinstance(p, dict)]
        last = dict(sets[-1]) if sets else {}
        if all(last.get(n) == TOTP_PRINT_LOCKED for n in names):
            return
        last.update({n: TOTP_PRINT_LOCKED for n in names})
        auth["totp_prints"] = sets[:-1][-1:] + [last] if sets else [last]
        if persist:
            with contextlib.suppress(Exception):
                self._persist_auth()

    def _prints_kept(self, held: dict) -> dict:
        """S1: al escribir el fichero, las huellas de las cuentas que siguen y no van en él (sin semilla tomada): la que
        tenían sellada, o una que ninguna semilla da si se dejó sin tomar la de secrets.json. Sin esto, al escribirlo
        sin ellas dejaban de tener huella y la semilla de secrets.json valía como la de un alta."""
        names = set((self.accts.get("accounts") or {})) - set(held or {})
        if not names:
            return {}
        sets = [p for p in ((getattr(self, "auth", None) or {}).get("totp_prints") or []) if isinstance(p, dict)]
        aside = getattr(self, "_seeds_aside", None) or {}
        out = {}
        for n in names:
            known = next((p[n] for p in reversed(sets) if n in p), None)
            if known is not None:
                out[n] = known
            elif n in aside:
                out[n] = TOTP_PRINT_LOCKED
        return out

    def _totp_missing(self) -> None:
        """S1: el estado sellado (comprobado) tiene huellas del fichero de los secretos y el fichero no está: se dice.
        Las semillas que queden en secrets.json para esas cuentas solo valen si casan con sus huellas (_vouch_seeds)."""
        prints = [p for p in (self.auth.get("totp_prints") or []) if isinstance(p, dict) and p]
        if not prints or getattr(self, "_state_unverified", False) or getattr(self, "_auth_recheck", None) is not None:
            return
        try:
            _totp_path().stat()
            return
        except FileNotFoundError:
            pass
        except OSError:
            return
        names = sorted({n for p in prints for n in p} & set(self.accts.get("accounts") or {}))
        if not names:
            return
        ev = {"at": time.time(), "action": "self_secrets_missing", "file": TOTP_FILE, "accounts": names[:12]}
        if hasattr(self, "events"):
            with self.lock:
                self.events.append(ev)
        else:
            self.__dict__.setdefault("_early_events", []).append(ev)

    def _totp_check(self, held: dict) -> bool:
        """U1: un fichero que no casa con las huellas del estado sellado no se toma (lo puso otro con todo parado: sus
        semillas decidirían los códigos de las cuentas). El gate espera (totp_wait «replaced») y se dice en crítico;
        la salida es la de siempre: cada cuenta rehace su código con sus 12 palabras. True si se toma."""
        if self._totp_fits(held):
            if not self.auth.get("totp_prints"):
                self.auth["totp_prints"] = [_totp_prints(held)]
            return True
        self._totp_refuse(set(held))
        return False

    def _totp_refuse(self, names: set | None = None, why: str = "replaced") -> None:
        """U1: el fichero no se toma: espera, crítico, y (rev-gatepin15) lo que se dio con las semillas que tenía tomadas
        (las de ese fichero o las de antes: un pase de código, la ventana y los permisos de esas cuentas) se retira.
        `why`: «replaced» (no casa con las huellas del estado sellado) o «unverified» (ese estado no se puede creer:
        falsificado, de antes o sin su llave del TPM; no hay con qué compararlo)."""
        from arx import accounts
        revoked = self._revoke_with(set(names or ()) | set(getattr(self, "totp_saved", None) or {}))
        self.totp_wait, self.totp_wait_why = True, why
        if why == "unverified":
            self._seal_locked()             # P1 (rev-integra2): que un reinicio no lo tome
        self._totp_sig, self.totp_saved = None, {}
        try:
            # los secretos, sin los de ese fichero; las cuentas, las que el gate ya tiene (comparadas con lo sellado)
            snap = accounts.snapshot(held={}, prefer_held=True)
            mine = self.accts.get("accounts") or {}
            self.accts = {**self.accts, "secrets": {n: v for n, v in (snap.get("secrets") or {}).items() if n in mine}}
        except Exception:  # noqa: BLE001
            self.accts = {**self.accts, "secrets": {}}
        self._vouch_seeds()                 # S1: las de secrets.json, con la misma regla que el fichero
        ev = {"at": time.time(), "action": "self_secrets_replaced", "file": TOTP_FILE} if why == "replaced" else \
            {"at": time.time(), "action": "self_secrets_unverified", "file": TOTP_FILE,
             "seal": getattr(self, "_unverified_why", None) or getattr(self, "auth_seal", None)}
        if names:
            ev["accounts"] = sorted(str(n) for n in names)[:12]
        if revoked:
            ev["revoked"] = revoked
        if hasattr(self, "events"):
            with self.lock:
                self.events.append(ev)
        else:
            self.__dict__.setdefault("_early_events", []).append(ev)

    def _sealed_before(self) -> bool:
        """rev-gatepin16 (U1-c): ¿esta máquina ya selló el estado del gate? (sin depender de lo que se puede borrar con
        el estado: la llave del MAC sellada, el contador del TPM ya usado o un fichero de los secretos cifrado, que solo
        escribe el gate). Sin TPM no hay con qué decirlo: no."""
        from arx import tpmseal
        try:
            if not tpmseal.available():
                return False
            if tpmseal._key_path(GATE_SEAL).exists() or getattr(self, "_file_v", None) == 2:
                return True
            cur = tpmseal._nv_seen()   # sin crear el contador
            return cur is not None and cur > 0
        except Exception as _err:  # noqa: BLE001 - sin poder mirarlo, como antes
            vitals.swallowed("selfprotect.Keeper._sealed_before", _err)
            return False

    def _totp_unverified(self, held: dict) -> None:
        """U1 (decisión de rev-gatepin15): con el estado sellado que no se puede creer, el fichero no se toma."""
        self._totp_refuse(set(held or ()), why="unverified")

    def _revoke_with(self, names: set) -> None:
        """rev-gatepin15: lo que dieron los códigos de esas cuentas mientras sus semillas estaban tomadas: sus pases de
        código, la ventana que abrieron (también la de los módulos) y sus permisos."""
        if not names:
            return {}
        out: dict = {}
        grants = getattr(self, "grants", None) or {}
        gone = [t for t, g in grants.items() if g.get("account") in names and g.get("factor") == "totp"]
        for tok in gone:
            grants.pop(tok, None)
        if gone:
            out["passes"] = len(gone)
        now = time.time()
        if float(getattr(self, "unlocked_until", 0) or 0) > now and \
                any(w.get("account") in names and w.get("until", 0) > now for w in getattr(self, "windows", None) or []):
            self._unlock_until(0.0, None, "lock")
            out["window"] = True
        if float(getattr(self, "mod_unlocked_until", 0) or 0) > now and \
                getattr(self, "_mod_unlocked_by", None) in names:
            self.mod_unlocked_until = 0.0
            out["modules_window"] = True
        permits = getattr(self, "permits", None) or {}
        taken = [w for w, p in permits.items() if isinstance(p, dict) and p.get("by") in names]
        for what in taken:
            permits.pop(what, None)
        if taken:
            out["permits"] = sorted(taken)
        return out

    def _totp_defer(self, held: dict) -> None:
        """U1: un fichero de secretos que se deja leer (ningún conjunto lo guarda) con el estado sellado aún sin
        comprobar (el TPM no contesta, o tpm-auth.key la guarda el conjunto que el guardián le pasará): no se toma
        hasta comprobarlo contra las huellas (_recheck_auth). Mientras, el gate espera los secretos (totp_wait
        «unchecked»: el guardián le pasa el conjunto)."""
        from arx import accounts
        self._held_pending = dict(held)
        self.totp_wait, self.totp_wait_why = True, "unchecked"
        self._totp_sig, self.totp_saved = None, {}
        try:
            # D1 (rev-integra): las cuentas, las que el gate ya tiene (como _totp_refuse y _totp_settle): releer el disco
            # aquí cambiaba lo estricto de la espera por lo de accounts.json; los secretos, solo de esas cuentas
            snap = accounts.snapshot(held={}, prefer_held=True)
            mine = self.accts.get("accounts") or {}
            self.accts = {**self.accts, "secrets": {n: v for n, v in (snap.get("secrets") or {}).items() if n in mine}}
        except Exception:  # noqa: BLE001
            self.accts = {**self.accts, "secrets": {}}
        self._vouch_seeds()                 # S1: sin comprobar el estado, ninguna de secrets.json todavía

    def _totp_settle(self) -> None:
        """U1: el estado ya comprobado (o que ya no se podrá comprobar): lo que se dejó sin tomar, contra sus huellas."""
        pending = self.__dict__.pop("_held_pending", None)
        if pending is None or self.totp_wait_why != "unchecked":
            return
        self.totp_wait, self.totp_wait_why = False, None
        if getattr(self, "_state_unverified", False):
            self._totp_unverified(pending)
            return
        if not self._totp_check(pending):
            return
        from arx import accounts
        try:
            # los secretos de ese fichero para las cuentas que el gate ya tiene (comparadas con lo sellado): ninguna
            # cuenta entra por aquí
            snap = accounts.snapshot(held=pending, prefer_held=True)
            mine = self.accts.get("accounts") or {}
            self.accts = {**self.accts, "secrets": {n: v for n, v in (snap.get("secrets") or {}).items() if n in mine}}
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._totp_settle", _err)
        self._totp_sig, self.totp_saved = _totp_sig(pending), dict(pending)
        self.totp_inode = _totp_ident()
        self._vouch_seeds()                 # S1: lo de secrets.json para las demás, con la misma regla

    def _load_held(self) -> None:
        """Ya con acceso: lo del fichero, por encima de lo de secrets.json (como al arrancar con `prefer_held`)."""
        if not self.totp_wait or self.totp_wait_why in ("replaced", "unchecked", "unverified") or \
                getattr(self, "_exiting", False):
            return
        if getattr(self, "_totp_key", None) is None and getattr(self, "_totp_key_retry", False):
            self._totp_key = totp_data_key(create=False)   # U2: con el conjunto ya, tpm-auth.key se deja leer
            self._totp_key_retry = self._totp_key is None and (_auth_denied() or _totp_key_unanswered["now"])
        try:
            held = load_totp(strict=True, key=getattr(self, "_totp_key", None), open_key=False,
                             plain_ok=getattr(self, "_totp_plain_ok", True))
        except TotpPlain:
            self._totp_refuse(set(getattr(self, "totp_saved", None) or {}))
            return
        except TotpUnreadable as e:
            self.totp_wait_why = _sealed_why(e, getattr(self, "_totp_key_retry", False))
            return
        except Exception:  # noqa: BLE001
            held = {}
        if held and getattr(self, "_auth_recheck", None) is not None:
            # rev-gatepin15: con el estado aún sin comprobar (el conjunto acaba de llegar y _recheck_auth no ha leído
            # todavía las huellas), tampoco ahora: se compara con ellas en cuanto se comprueba (_totp_settle)
            self._totp_defer(held)
            return
        if held and getattr(self, "_state_unverified", False):
            self._totp_unverified(held)
            return
        if held and not self._totp_check(held):
            return
        sec = self.accts.setdefault("secrets", {})
        for n in self.accts.get("accounts") or {}:
            if isinstance(held.get(n), str) and held[n]:
                sec[n] = held[n]
        self._totp_sig = _totp_sig(held) if held else None
        self.totp_saved = dict(held)
        self.totp_inode = _totp_ident()
        self.totp_wait = False
        self.totp_wait_why = None

    def _totp_handed_back(self) -> bool:
        p = self.permits.get("downgrade")
        return isinstance(p, dict) and bool(p.get("totp_back")) and float(p.get("until") or 0) > time.time()

    def _exit_reason(self) -> str | None:
        """Por qué se va el gate, si es una salida aceptada para el conjunto: quitar Arx con permiso o la protección
        apagada (se quita entero), la ventana de una cuenta o una transacción del paquete de Arx (deja su registro)."""
        now = time.time()
        if not settings(getattr(self, "cfg", None))["enabled"]:   # un gate que falló antes de tener su configuración
            return "off"
        for what in ("remove", "downgrade"):     # un Arx anterior no sabe de conjuntos fijados: se quita entero
            p = self.permits.get(what)
            if isinstance(p, dict) and float(p.get("until") or 0) > now:
                return "remove"
        if self.unlocked_until > now:
            return "window"
        try:
            if package_transaction():
                return "package"
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._exit_reason", _err)
            pass
        return None

    def last_out(self) -> bool:
        """¿Este gate es el último de Arx vivo registrado en su conjunto fijado? (sin el guardián no hay relevo en una
        actualización: el gate quita entonces su backend fijado al irse, gate.bpf_exit «alone»)."""
        from arx.modules import bpflsm
        sec = self.sec
        if sec is None or not sec.pinned:
            return False
        me = self._me()
        try:
            keys = bpflsm.map_items(sec.fds["who"], 16, 4, bpflsm.MAX_WHO)
        except (OSError, KeyError):
            return False
        for k in keys:
            tgid, role, start = struct.unpack("<IIQ", k)
            if (tgid, role) == (me[0], bpflsm.ROLE_GATE):
                continue
            st = _stat(tgid)
            if st and st[1] == start:
                return False
        return True

    def leave_secrets(self, reason: str | None = None) -> None:
        """Al irse (o al apagar la protección): según la razón, quita el conjunto, deja su registro (y vacante si no
        queda nadie) o lo deja como está (una parada sin razón: sigue guardado y ocupado). Una vez: al parar lo llama
        el `finally` del gate y, si la parada pasa de su tope, también su vigía (gate._leave_secrets_before_exit).
        Sin razón es la salida del gate: desde aquí nada suyo abre el fichero de los secretos (_exiting), que el núcleo
        ya no le dejaría abrir sin registro y lo contaría como un intento ajeno."""
        if reason is None:
            signer = getattr(self, "signer", None)
            if signer is not None and hasattr(signer, "stop"):
                # gate-vuelve: las llaves que firman, calladas antes de dejar el registro: lo que se pida desde aquí
                # espera al gate siguiente (sin registro, el núcleo le negaría a este leerlas)
                signer.stop()
            with self.__dict__.setdefault("_files_lock", threading.Lock()):
                self._exiting = True
        if self.sec is None:
            if (reason or self._exit_reason()) == "remove" and self._totp_handed_back():
                self._drop_handed_back()     # B2: también sin conjunto fijado (sin bpf-lsm)
            return
        with self.__dict__.setdefault("_leaving", threading.Lock()):
            if self.sec is None:
                return
            sec, self.sec = self.sec, None
            self._leave_held(sec, reason or self._exit_reason())

    def _leave_held(self, sec, reason: str | None) -> None:
        try:
            if reason not in ("off", "remove"):
                with contextlib.suppress(OSError):
                    self._leave_to_guard(sec)
            if reason in ("off", "remove"):
                sec.unpin()             # quitar Arx con permiso o la protección apagada: el conjunto se quita entero
            if reason == "remove" and self._totp_handed_back():
                # bajando a un Arx que los lee de secrets.json: lo devuelto, ya allí, sale del fichero. Después de quitar
                # la guarda: un inodo que se libera con el núcleo aún listándolo envenena otro fichero
                self._drop_handed_back()
            elif reason in ("window", "package"):
                me = self._me()
                from arx.modules import bpflsm
                put = getattr(sec, "anchor_put", None)
                if put is not None:
                    with contextlib.suppress(OSError):   # aún registrado: lo que este gate intente ya sin registro, suyo
                        put(bpflsm.ANCHOR_GATE_LEFT, me[0], me[1], _boot_clock(), bytes(32), only=True)
                sec.vacate((me[0], bpflsm.ROLE_GATE, me[1]))
        except OSError:
            pass
        finally:
            sec.close()
        self.sec_state = "off"

    def _drop_handed_back(self) -> list[str]:
        """B2: al irse por una bajada autorizada, del fichero de los secretos sale solo lo que se devolvió a esa versión
        y está escrito en secrets.json (el mismo secreto). Lo de las demás cuentas se queda en él, sellado como está:
        lo toma el gate al volver (y solo lo borra `arx uninstall`). Sin nada más en él, el fichero y su llave se
        quitan. Devuelve las cuentas que salieron."""
        p = (getattr(self, "permits", None) or {}).get("downgrade") or {}
        held = dict(getattr(self, "totp_saved", None) or {})
        try:
            disk = (read_capped(config.secrets_path()) or {}).get("accounts_totp") or {}
        except (OSError, ValueError, RecursionError):
            disk = {}
        gone = [n for n in (p.get("totp_names") or []) if isinstance(n, str) and held.get(n)
                and isinstance(disk, dict) and disk.get(n) == held[n]]
        if not gone:
            return []
        rest = {n: v for n, v in held.items() if n not in gone}
        if not rest:
            for path in (_totp_path(), _totp_key_path()):
                with contextlib.suppress(OSError):
                    os.unlink(path)
            return gone
        try:
            config.write_file(_totp_path(), json.dumps(self._totp_doc(rest), sort_keys=True))
        except config.NotDurable:    # ya es el nuevo, y está dicho
            pass
        except OSError as e:
            vitals.counted("selfprotect.Keeper._drop_handed_back", e)
            return []
        self.totp_saved = rest
        return gone

    def _sync_cgfiles(self, procs: dict[int, int]) -> None:
        """Lo de los cgroups de Arx en el núcleo (cgvista): con una vista que no se puede comprobar no se quita nada, y
        se dice si dura; y sobre qué y desde dónde no se monta."""
        files = arx_cgfiles(CGROUP)
        keep = not cgfiles_complete()
        self.sg.protect_files(files, keep=keep)
        self._cgview_event(keep)
        if getattr(self.sg, "mounts_guarded", None):
            self.sg.protect_mounts(cg_mount_points(), mount_namespaces(procs))

    def _cgview_event(self, keep: bool, now: float | None = None) -> None:
        """cgvista (M1): una vista del árbol de cgroups que no se puede comprobar, o sin el directorio de una unidad de
        Arx en marcha, más de CGVIEW_TELL_S seguidos: se dice una vez por episodio (lo protegido se conserva)."""
        now = time.monotonic() if now is None else now
        st = self.__dict__.setdefault("_cgview", {"since": None, "told": False})
        if not keep:
            st.update(since=None, told=False)
            return
        if st["since"] is None:
            st["since"] = now
        if st["told"] or now - st["since"] < CGVIEW_TELL_S:
            return
        st["told"] = True
        v = _cgfiles_view
        missing = sorted(set(_cg_expected()) - set(v.get("units") or ()))
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_cgroup_view", "missing": missing,
                                "verified": bool(v.get("verified")), "why": v.get("why")})

    def _identity_events(self, procs: dict[int, int]) -> None:
        """Verificación N1 y N2: un MainPID que systemd da y no es Arx, y un proceso de Arx fuera de su cgroup. Se apunta
        una vez por valor; el guardián lo convierte en un aviso crítico."""
        from arx.modules import bpflsm
        told = self.__dict__.setdefault("_told", set())
        for unit, pid in list(_forged.items()):
            key = ("forged", unit, pid)
            if key not in told:
                told.add(key)
                got = _exe_argv(pid)
                with self.lock:
                    self.events.append({"at": time.time(), "action": "self_mainpid_forged", "unit": unit, "pid": pid,
                                        "what": " ".join((got or ("", ["?"]))[1][:3])[:120]})
        for unit, cands in list(_ambiguous.items()):
            key = ("ambiguous", unit, tuple(cands))
            if key not in told:
                told.add(key)
                what = "; ".join(f"{c}: " + " ".join(((_exe_argv(c) or ("", ["?"]))[1])[:4])[:80] for c in cands[:4])
                with self.lock:
                    self.events.append({"at": time.time(), "action": "self_identity_ambiguous", "unit": unit,
                                        "pids": list(cands)[:8], "what": what, "early": _doubt.get(unit) == "early"})
        # lo que lleva la orden de una unidad de Arx y no pasa la comprobación, o el proceso principal que no la lleva
        for unit, items in list(_refused.items()):
            for pid, why in list(items.items()):
                key = ("refused", unit, pid, why)
                if why == arxprog.PENDING or key in told or _stat(pid) is None:
                    continue
                told.add(key)
                with self.lock:
                    self.events.append({"at": time.time(), "action": "self_identity_refused", "unit": unit, "pid": pid,
                                        "why": why, "main": _systemd_main(unit) == pid})
        # verificación de 0c8abc4, punto 1: sin noticias de systemd desde hace más de UNIT_STALE_S, el gate no sabe quién
        # es Arx (no da identidad nueva ni barre). Un aviso por episodio; se olvida cuando vuelve a contestar
        stale = unit_cache_stale()
        if stale and "systemd_stale" not in told:
            told.add("systemd_stale")
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_systemd_unreachable", "units": stale})
        elif not stale:
            told.discard("systemd_stale")
        for pid, role in procs.items():
            if role == bpflsm.ROLE_CHILD:
                continue
            unit = {bpflsm.ROLE_GUARD: "arx.service", bpflsm.ROLE_GATE: "arx-gate.service",
                    bpflsm.ROLE_WATCH: "arx-dnsearly.service"}.get(role)
            if unit is None:
                continue
            cg = _proc_cgroup(pid)
            key = ("moved", pid, cg)
            if cg is not None and not in_unit_cgroup(cg, unit, unsure=True) and key not in told:
                told.add(key)
                with self.lock:
                    self.events.append({"at": time.time(), "action": "self_moved_cgroup", "unit": unit, "pid": pid,
                                        "cgroup": cg})

    def _sweep_foreign(self, procs: dict[int, int]) -> None:
        """Verificación S-N3 y final N3: mata lo que no es de Arx en sus cgroups (ver arriba). Solo con la
        autoprotección puesta, y nunca con la identidad de la unidad en disputa (verificación final N1)."""
        if not settings(self.cfg)["enabled"]:
            return
        if unit_cache_stale():       # verificación de c0dbcc0 (baja): sin noticias de systemd, no se barre nada
            return
        for unit in _identity_units():
            main = _main_pid(unit)
            if main is None or unit in _ambiguous:
                continue
            # verificación de 7db36d6: con el MainPID falsificado no se apaga el barrido (una bomba de fork colgada de
            # cualquier otro proceso del cgroup seguiría ahí para siempre); se deja el linaje del de verdad y el del que
            # nombra systemd (matarlo haría que systemd diera la unidad por parada y se llevara al guardián)
            named = _forged.get(unit)
            done: list[int] = []
            spared: list[int] = []
            gone_dirs: set[str] = set()
            for _ in range(FOREIGN_PASSES):
                tree = _cgroup_tree(unit)
                if not tree:
                    break
                top = min(tree, key=len)            # el de la unidad; los demás cuelgan de él
                foreign = {d: [p for p in pids if p not in procs and p not in done] for d, pids in tree.items()
                           if d not in gone_dirs}
                if not any(foreign.values()):
                    break
                state = _systemd_show(unit, ("ActiveState", "ControlPID", "StateChangeTimestampMonotonic"))
                transient = state.get("ActiveState") in TRANSIENT_STATES
                stuck = transient and _state_age(state) > TRANSIENT_MAX_S
                keep: set[int] = set(_lineage(main))
                if named:
                    keep.update(_lineage(named))
                # el que systemd nombra AHORA (no el de la última comprobación): uno que arrancó con el de antes vivo y
                # espera a que se vaya (standby) es de Arx y no se toca; matarlo dejaría la unidad sin proceso principal
                claimed = _systemd_main(unit)
                if claimed and claimed != main and _looks_like_arx(claimed, unit):
                    keep.update(_lineage(claimed))
                ctl = _int(state.get("ControlPID"))
                if ctl > 0 and (not stuck or _arx_argv(ctl) is not None):
                    line = _lineage(ctl)
                    keep.update(line)
                    if _arx_argv(ctl) is None:
                        spared += [p for p in line if p not in spared]
                if transient and not stuck:         # systemd está moviendo la unidad: se deja, y lo ajeno se dice
                    spared += [p for pids in foreign.values() for p in pids
                               if p not in keep and p not in spared and not _systemd_newborn(p)
                               and _arx_argv(p) is None]
                    break
                acted = False
                for d, pids in foreign.items():
                    mixed = any(x in procs or x in keep for x in tree.get(d, []))
                    if d != top and not mixed:     # un cgroup que systemd no crea: entero
                        if pids and (_cgroup_kill(d) or [_kill(p) for p in pids]):
                            done += [p for p in pids if p not in done]
                            acted = True
                        gone_dirs.add(d)
                        try:
                            os.rmdir(d)
                        except OSError:
                            pass
                        continue
                    for pid in pids:
                        if pid in keep or _systemd_newborn(pid):
                            continue
                        _kill(pid)
                        if pid not in done:
                            done.append(pid)
                        acted = True
                if not acted:
                    break
            if done:
                with self.lock:
                    self.events.append({"at": time.time(), "action": "self_foreign_killed", "unit": unit,
                                        "pids": done[:20], "n": len(done)})
            self._note_spared(unit, [p for p in spared if p not in done])

    def _note_spared(self, unit: str, pids: list[int]) -> None:
        """Lo ajeno que el barrido dejó por una exención: se avisa una vez por proceso (verificación final N3)."""
        told = self.__dict__.setdefault("_spared_told", {})
        new = []
        for pid in pids:
            st = _stat(pid)
            key = (unit, pid, st[1] if st else None)
            if st and key not in told:
                told[key] = time.time()
                new.append(pid)
        if len(told) > 512:
            for k in sorted(told, key=told.get)[:len(told) - 512]:
                told.pop(k, None)
        if new:
            what = "; ".join(" ".join(((_exe_argv(p) or ("", ["?"]))[1])[:4])[:80] for p in new[:4])
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_foreign_spared", "unit": unit,
                                    "pids": new[:20], "n": len(new), "what": what})

    def _audit_units(self, now: float | None = None) -> None:
        """Cada UNIT_CHECK_S: drop-ins y órdenes Exec* de arx.service, arx-gate.service y arx-dnsearly.service que Arx
        no puso (verificación final N3). Un aviso por cada cosa distinta que aparece."""
        now = time.monotonic() if now is None else now
        if now - self.__dict__.get("_units_at", -1e9) < UNIT_CHECK_S:
            return
        self._units_at = now
        told = self.__dict__.setdefault("_units_told", {})
        for unit in _identity_units():
            dropins, execs = unit_foreign(unit, self.auth.get("unit_limits"))
            sig = (tuple(dropins), tuple(execs))
            if not dropins and not execs:
                told.pop(unit, None)
                continue
            if told.get(unit) == sig:
                continue
            told[unit] = sig
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unit_foreign", "unit": unit,
                                    "dropins": dropins[:8], "execs": execs[:6]})

    def start_follow(self) -> bool:
        """El hilo que sigue los apagados (arx-gate-shutdown): fuera del que contesta a fanotify, que no espera nunca a
        systemd."""
        t = threading.Thread(target=self._follow_loop, name="arx-gate-shutdown", daemon=True)
        try:
            t.start()
        except RuntimeError:
            return False
        return True

    def _follow_loop(self) -> None:
        while not self._follow_stop.wait(FOLLOW_S):
            try:
                self._follow_shutdown()
            except Exception as _err:  # noqa: BLE001 - seguir el apagado nunca tumba al gate
                vitals.swallowed("selfprotect.Keeper._follow_loop", _err)
            try:
                self._follow_bus()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.Keeper._follow_loop", _err)

    def _follow_bus(self) -> None:
        """Lo que el gate comprobó de quién contesta en el socket privado de systemd, para el vigía del DNS; y el aviso
        si contestó otro (una vez cada FOREIGN_TELL_S). Su conexión comprobada sigue abierta: si el fichero del socket
        ya no es el comprobado (systemd lo rehace al reejecutarse), se abre y se comprueba otra."""
        from arx import sdbus
        seen = sdbus.verified()
        if seen is not None and sdbus.path_identity() not in (None, seen):
            sdbus.forget_connection()
            sdbus.system_state()
            if sdbus.verified() == seen and sdbus.foreign(within=FOLLOW_S * 4) is None:
                sdbus._foreign("path")  # el de systemd sigue ahí, pero en su sitio hay otro fichero
        sdbus.publish()
        bad = sdbus.foreign(within=FOLLOW_S * 4)
        if bad is None:
            return
        now = time.monotonic()
        if self.bus_told is not None and now - self.bus_told < FOREIGN_TELL_S:
            return
        self.bus_told = now
        self._event("self_systemd_bus", why=bad.get("why"))

    def _follow_shutdown(self, now: float | None = None) -> None:
        """Un apagado, seguido desde el gate (que no entra en la transacción del apagado: sigue hasta el final). Si el
        guardián ya no está en marcha y es un apagado de verdad, el gate lo apunta aunque el guardián no se lo haya
        dicho, y deja de escribir en el disco (se desmonta sin esperarle). Si se cancela (ya no hay trabajos de apagado y
        el gestor vuelve a estar en marcha), vuelve a escribir y devuelve lo que el apagado paró (ver _follow_return). Si
        se cancela después de alcanzar shutdown.target, el gestor sigue en «stopping» sin nada que vaya a terminar el
        apagado: tras LATE_CANCEL_S así, es una cancelación igual (ver _jobless), y lo que vuelve arranca con «replace».
        Si lleva SHUTDOWN_STUCK_S sin terminar, con lo que lo termina aún pendiente y PID 1 todavía systemd, avisa y
        arranca el guardián y el vigía para que vigilen mientras tanto (fuera del modo de rescate), sin volver a escribir
        en el disco; después, cada STUCK_RETRY_S, lo que siga parado (un trabajo de parada que aún esperaba no dejaba
        arrancarlo)."""
        now = time.monotonic() if now is None else now
        with self.shutdown_lock:
            if self._resume_at is not None:
                self._resume(now)
                return
            if not self.shutdown and not config.disk_resting() and now >= self.places_next:
                self.places_next = now + PLACES_EVERY_S
                self._places_watch()
                self._timer_back()
            if not self.shutdown and config.rest_held() is not None:
                self._rest_back()
            if not self.shutdown and self.settle is not None:
                self._settle_again(now)
            if not self.shutdown and not config.disk_resting():
                from arx.modules import gate as _gate
                _gate.retry_backlog()   # lo que no se pudo escribir al volver el disco, otra vez
            if self.returning is not None:
                self._follow_return(now)
            if not self.shutdown:
                self._maybe_begins(now)
                return
            if pid1_shutting_down():
                return                  # el final: el bucle del gate sale
            try:
                cancelled = shutdown_cancelled()
                pending = None if cancelled else shutdown_pending()
            except Exception as _err:  # noqa: BLE001 - sin poder leerlo, el apagado sigue
                vitals.swallowed("selfprotect.Keeper._follow_shutdown", _err)
                return
            late = not cancelled and self._jobless(now, pending)
            if cancelled or late:
                self._shutdown_ends()
                self._begin_return(now, late=late)
                return
            if pending is False:
                return                  # nada lo va a terminar: lo decide _jobless, no es un apagado atascado
            ids = shutdown_job_ids()
            if self.stuck_at is not None and ids and not ids <= self.shutdown_jobs:
                # otros trabajos de apagado: es otro apagado, que se sigue desde el principio
                self.shutdown_at, self.stuck_at, self.shutdown_jobs = now, None, ids
                self._mark(now, self.local_mounts)
                self._rest(True)
                return
            if ids:
                self.shutdown_jobs |= ids
            if self.stuck_at is None:
                if now - (self.shutdown_at or now) < SHUTDOWN_STUCK_S:
                    return
                self.stuck_at = now
                self.shutdown_power = False
                self._allow_systemd()
                first = True
            elif now - self.stuck_at < STUCK_RETRY_S:
                return
            else:
                self.stuck_at = now
                first = False
            if rescue_mode():
                units, started = [], []     # en el modo de rescate no se arranca nada
            else:
                units = units_down(return_units())
                started = self._start_units(units, "ignore-dependencies")
            if first or started:
                self._event("self_shutdown_stuck", started=started, units=units, since=self.shutdown_at)

    def _places_watch(self) -> None:
        """Con el disco en marcha: los directorios de Arx siguen en su sitio. Uno desmontado (sin ningún apagado: alguien
        lo desmontó) deja el disco en reposo hasta que vuelva. Uno con otro sistema de ficheros encima que no se
        esperaba se dice (self_place_covered) y no se toma: el gate se lo quita de delante en su espacio de montajes y
        sigue con su directorio y su memoria (si no puede, el disco reposa). Un montaje esperado que llega (el de red de
        /etc/fstab) se toma, y lo que el gate deja en /run para el guardián y el vigía, también."""
        if not config.places_known():
            return
        before = (config.places_ref(), config.places_expected())
        if config.places_away():
            self._rest(True)
            self._rest(False)            # no vuelve hasta que estén: _rest_back lo vuelve a pedir y lo dice a su tiempo
        covered = config.take_covered()
        if covered:
            self._event("self_place_covered", paths=covered)
        if (config.places_ref(), config.places_expected()) != before:
            republish_places()
        self._watch_own_view()

    def _timer_back(self) -> None:
        """El temporizador de rearranque que no volvió con lo demás tras una cancelación (local-fs.target no podía
        arrancar sin fallar): en cuanto puede, con «replace», como el resto."""
        if not self.timer_wait or self.returning is not None:
            return
        if shutdown_pending() is not False or not local_fs_ready():
            return
        if unit_alive(REVIVE_TIMER_UNIT) or self._start_units([REVIVE_TIMER_UNIT], "replace"):
            self.timer_wait = False

    def _watch_own_view(self) -> None:
        """El directorio de estado del gate: si se borra con el gate en marcha (y se vuelve a crear), el montaje que le
        dio systemd (ReadWritePaths=) desaparece y en su ruta queda un directorio en el que el gate no puede escribir y
        el sistema (PID 1) sí; o el borrado, sin enlaces; o ninguno. Entonces vuelve a arrancar a los VIEW_LOST_S (como
        mucho una vez cada VIEW_RESTART_S) y lo dice. Nada más lo hace volver a arrancar: otro sistema de ficheros
        encima no (ver _places_watch), ni uno que pasa a solo lectura para todos. Sin sujetar el directorio con un
        descriptor (no dejaría desmontarlo), y sin fiarse del número de inodo (uno nuevo puede llevar el del borrado)."""
        d = config.existing_state_dir()
        lost = False
        if d is not None and config.places_known():
            try:
                st = os.stat(d)
                lost = st.st_nlink == 0 or (not os.access(d, os.W_OK) and
                                            os.access("/proc/1/root" + os.path.abspath(str(d)), os.W_OK))
            except OSError:
                lost = True               # ya no está (aún no se ha vuelto a crear)
        now = time.monotonic()
        if not lost:
            self.view_lost_since = None
            return
        if self.view_lost_since is None:
            self.view_lost_since = now
            return
        if now - self.view_lost_since < VIEW_LOST_S or self.restart_needed:
            return
        self._restart_for_view(str(d or config.place_paths()[0]))

    def _restart_turn(self, name: str, every: float) -> bool:
        """¿Puede el gate volver a arrancar por esto (`name`, un fichero en /run)? Como mucho una vez cada `every` s."""
        rd = config.run_dir()
        stamp = os.path.join(str(rd) if rd is not None else SOCK_DIR, name)
        try:
            last = os.stat(stamp).st_mtime
        except OSError:
            last = 0.0
        if time.time() - last < every:
            return False
        with contextlib.suppress(OSError):
            os.makedirs(os.path.dirname(stamp), mode=0o700, exist_ok=True)
            config.write_file(stamp, str(int(time.time())))
        return True

    def _restart_for_view(self, path: str, said: bool = True) -> None:
        """Volver a arrancar con un espacio de montajes nuevo (systemd lo hace con lo de ahora), como mucho una vez cada
        VIEW_RESTART_S. `said`: con su aviso (el directorio se borró y se volvió a crear); sin él, un montaje que volvió
        después de que arrancara, que no es nada que avisar."""
        if not self._restart_turn("gate-view-restart", VIEW_RESTART_S):
            return
        if said:
            self._event("self_state_view", path=path)
            print("  ⚠ " + tr("Arx's gate: {path} was deleted while it ran; it starts again", path=path), flush=True)
        else:
            print(tr("Arx's gate: {path} was mounted again after it started; it starts again to see it", path=path),
                  flush=True)
        self.restart_needed = True

    def _rest_back(self) -> None:
        """El apagado ya no sigue, pero los directorios de Arx no son los de este arranque (se desmontaron y aún no han
        vuelto): el disco sigue en reposo, nada se escribe en el disco raíz y lo apartado espera en memoria y en /run.
        En cuanto vuelven, se escribe todo en orden. Si pasan REMOUNT_WAIT_S, lo dice (al diario, y en un evento que se
        escribe cuando vuelven)."""
        self._rest(False)
        covered = config.take_covered()
        if covered:
            self._event("self_place_covered", paths=covered)
        stale = config.places_stale()
        if stale and not self.restart_needed:
            self._restart_for_view(stale[0], said=False)
        held = config.rest_held()
        now = time.monotonic()
        if held is None:
            self.away_told = False
            self.mounts_next = None
            self._unmark()
            # lo que el apagado paró y aún no ha vuelto (p. ej. lo que no pudo arrancar mientras faltaban), otra vez
            if self.returning is None and shutdown_pending() is False:
                from arx import sdbus
                self._begin_return(now, late=sdbus.system_state() == "stopping")
            return
        # mientras tanto, si ningún apagado sigue, se piden sus montajes (con una espera que crece)
        if self.mounts_next is None or now >= self.mounts_next[0]:
            delay = RETURN_FIRST_S if self.mounts_next is None else min(self.mounts_next[1] * 2, RETURN_STEP_MAX_S)
            self.mounts_next = (now + delay, delay)
            if shutdown_pending() is False:
                request_mounts()
        if held >= REMOUNT_WAIT_S and not self.away_told:
            self.away_told = True
            away = config.places_away()
            print("  ⚠ " + tr("Arx's gate: {paths} is not the directory of this boot (it was unmounted and has not come "
                             "back); Arx writes nothing in its place and keeps what it would write in memory and in "
                             "/run until it is mounted again", paths=", ".join(away)), flush=True)
            self._event("self_disk_away", paths=away, waited=int(held))

    def _jobless(self, now: float, pending: bool | None) -> bool:
        """¿Lleva LATE_CANCEL_S sin nada que vaya a terminar el apagado (ningún destino de apagado con su servicio por
        arrancar: `pending`, lo que da shutdown_pending(), es False), con PID 1 todavía systemd? Es un apagado cancelado
        después de alcanzar shutdown.target: el gestor sigue en «stopping», pero ya nada lo termina. Sin poder leer los
        trabajos, se vuelve a mirar en la vuelta siguiente."""
        if pending is None:
            return False
        if pending:
            self.jobless_since = None
            return False
        if self.jobless_since is None:
            self.jobless_since = now
        return now - self.jobless_since >= LATE_CANCEL_S

    def _maybe_begins(self, now: float) -> None:
        state = _systemd_show("arx.service", ("ActiveState",)).get("ActiveState")
        if state not in ("deactivating", "inactive", "failed"):
            return
        try:
            if shutting_down() is not True:
                return
        except Exception as _err:  # noqa: BLE001 - sin poder leerlo, nada que seguir
            vitals.swallowed("selfprotect.Keeper._maybe_begins", _err)
            return
        self._shutdown_begins(now)

    def _resume(self, now: float) -> None:
        """La primera vuelta tras arrancar con la marca de un gate anterior (el disco reposa desde el arranque): si el
        apagado sigue, se retoma donde lo dejó; si no (se canceló, o fue un soft-reboot, que conserva /run), la marca se
        borra sin más y el disco vuelve."""
        mono, self._resume_at = self._resume_at, None
        try:
            down = shutting_down() is True
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._resume", _err)
            down = False
        if down:
            self._resumed = True        # los montajes de la marca, no los de ahora (ya puede haber desmontado)
            self._shutdown_begins(min(mono, now))
            self._resumed = False
            return
        self._rest(False)               # lo apartado desde que arrancó, al disco (si sus directorios están)
        self._unmark()

    def _begin_return(self, now: float, at_once: bool = True, late: bool = False) -> None:
        """Tras una cancelación: lo de return_units() que no está en marcha se devuelve (ver _follow_return). Si todo
        estaba en marcha, nada que hacer ni que decir. Sin `at_once`, desde la siguiente vuelta del hilo que lo sigue.
        `late`: cancelado después de alcanzar shutdown.target (ver _settle_manager)."""
        wanted = [u for u in return_units() if not unit_alive(u)]
        if config.rest_held() is not None and shutdown_pending() is False:
            request_mounts()            # antes que las unidades (que van después de sus montajes, solo en orden)
            self.mounts_next = (now + RETURN_FIRST_S, RETURN_FIRST_S)
        if late and "arx.service" not in wanted:
            self._settle_manager()
        if late:                        # y si el gestor sigue en «stopping», otra vez más tarde (ver _settle_again)
            self.settle = {"next": now + RETURN_FIRST_S, "delay": RETURN_FIRST_S}
        if not wanted:
            self.returning = None
            return
        self.returning = {"since": now, "next": now, "delay": RETURN_FIRST_S, "wanted": wanted, "late": late}
        if at_once:
            self._follow_return(now)

    def _settle_again(self, now: float) -> None:
        """Tras una cancelación tardía: mientras el gestor siga en «stopping» sin nada pendiente que termine un apagado,
        el «replace» de arx.service se repite, con una espera que crece (RETURN_FIRST_S, el doble cada vez, hasta
        RETURN_STEP_MAX_S)."""
        from arx import sdbus
        st = self.settle
        if st is None or now < st["next"]:
            return
        if sdbus.system_state() != "stopping":
            self.settle = None
            return
        self._settle_manager()
        st["delay"] = min(st["delay"] * 2, RETURN_STEP_MAX_S)
        st["next"] = now + st["delay"]

    def _settle_manager(self) -> None:
        """Un apagado cancelado después de alcanzar shutdown.target deja al gestor en «stopping»: shutdown.target sigue
        activo y nada lo va a terminar. Se para (StopUnit con «replace», sin arrastrar nada más) y el gestor vuelve a
        running o degraded; las unidades de Arx, con Conflicts=shutdown.target por sus dependencias por defecto, ya no
        chocan con él. Solo con nada pendiente que termine un apagado (un reinicio de verdad usa replace-irreversibly:
        ningún «replace» lo cancela)."""
        from arx import sdbus
        if sdbus.system_state() == "stopping" and shutdown_pending() is False:
            sdbus.stop_unit("shutdown.target", mode="replace")

    def _follow_return(self, now: float) -> None:
        """Devolviendo: lo que aún no está en marcha se arranca, con una espera que crece (RETURN_FIRST_S, el doble cada
        vez, hasta RETURN_STEP_MAX_S) durante RETURN_MAX_S. Lo que aún salía (deactivating) se espera, y nada se arranca
        mientras haya un apagado (o no se pueda saber): Arx nunca se cruza en uno. Al final, un aviso con lo que de verdad
        volvió, y en alto con lo que falte."""
        r = self.returning
        if r is None or now < r["next"]:
            return
        pending = [u for u in r["wanted"] if not unit_alive(u)]
        held = bool(r.get("timer_held")) and pending == [REVIVE_TIMER_UNIT]
        if held:
            # todo lo demás ya está; el temporizador vuelve cuando local-fs.target pueda (ver _timer_back)
            pending = []
            self.timer_wait = True
        if not pending:
            self.returning = None
            back = [u for u in r["wanted"] if not (held and u == REVIVE_TIMER_UNIT)]
            self._event("self_shutdown_cancelled", started=back, units=back)
            return
        if now - r["since"] >= RETURN_MAX_S:
            self.returning = None
            if r.get("timer_held") and REVIVE_TIMER_UNIT in pending:
                pending = [u for u in pending if u != REVIVE_TIMER_UNIT]
                self.timer_wait = True
            self._event("self_shutdown_return_missing", started=[u for u in r["wanted"] if u not in pending
                                                                 and u != REVIVE_TIMER_UNIT], missing=pending)
            return
        ready = [u for u in pending if _unit_state(u) != "deactivating"]
        # ningún apagado en curso, comprobado (tras una cancelación tardía el gestor puede seguir en «stopping» hasta que
        # se para shutdown.target: entonces basta con que nada pendiente vaya a terminar un apagado)
        if ready and (shutdown_cancelled() or (r.get("late") and shutdown_pending() is False)):
            mode = return_mode(self.local_mounts)
            r["timer_held"] = mode != "replace" and REVIVE_TIMER_UNIT in r["wanted"]
            if mode != "replace":
                # el temporizador de rearranque, no: lo que arranca por su cuenta arrastraría local-fs.target
                ready = [u for u in ready if u != REVIVE_TIMER_UNIT]
            if ready and (mode == "replace" or now - r["since"] >= MOUNT_GRACE_S):
                self._start_units(ready, mode)
        r["next"] = now + r["delay"]
        r["delay"] = min(r["delay"] * 2, RETURN_STEP_MAX_S)

    def _shutdown_begins(self, now: float | None = None) -> None:
        """Un apagado de verdad, comprobado: el gate deja de escribir en el disco hasta que acabe."""
        with self.shutdown_lock:
            if not self.shutdown:
                self.shutdown = True
                self.shutdown_at = time.monotonic() if now is None else now
                self.stuck_at = self.jobless_since = None
                self.returning = self.settle = None
                self.shutdown_jobs = shutdown_job_ids()
                # lo que local-fs.target requiere y está montado ahora: lo único que se pedirá si se cancela
                self.local_mounts = mark_mounts() if now is not None and self._resumed else local_mounts_now()
                self._mark(self.shutdown_at, self.local_mounts)
            self._rest(True)

    @staticmethod
    def _mark(mono: float, mounts: list | None = None) -> None:
        """El apagado que sigue el gate, en /run: su comienzo, el arranque (boot_id) y los montajes que local-fs.target
        requería y estaban en marcha. Lo retoma un gate que vuelve a arrancar (si es válida: valid_mark), y el guardián
        lo usa para la huella de su aviso (ver stuck_key)."""
        try:
            os.makedirs(os.path.dirname(SHUTDOWN_MARK), mode=0o700, exist_ok=True)
            config.write_file(SHUTDOWN_MARK, json.dumps({"mono": mono, "boot": _boot_id(), "mounts": list(mounts or [])}))
        except OSError as _err:
            vitals.swallowed("selfprotect.Keeper._mark", _err)

    SHUTDOWN_AFTER_S = 120.0   # lo que PID 1 sigue haciendo con los cgroups tras un apagado que se canceló

    def _in_shutdown(self) -> bool:
        """¿Hay un apagado de verdad en curso, o acaba de cancelarse uno? (lo que PID 1 haga entonces con los cgroups de
        Arx es el apagado: parar y volver a arrancar sus unidades)."""
        last = getattr(self, "shutdown_last", None)
        return bool(self.shutdown) or (last is not None and 0 <= time.monotonic() - last < self.SHUTDOWN_AFTER_S)

    def _shutdown_ends(self) -> None:
        with self.shutdown_lock:
            if self.shutdown:
                self.shutdown_last = time.monotonic()   # gate-vuelve (5): lo que PID 1 intentó en él, no es un ataque
            self.shutdown = False
            self.shutdown_power = False
            self.shutdown_at = self.stuck_at = self.jobless_since = None
            self.shutdown_jobs = frozenset()
            self._allow_systemd()
            self._rest(False)
            self._unmark()

    def _unmark(self) -> None:
        """La marca del apagado se borra cuando el disco ya ha vuelto. Mientras los directorios de Arx no vuelvan a
        montarse, se queda: un gate que vuelve a arrancar en ese tiempo reposa desde el arranque y usa los directorios
        que dejó el anterior en /run, no lo que haya en su sitio (ver gate_places)."""
        if config.rest_held() is not None:
            return
        try:
            os.unlink(SHUTDOWN_MARK)
        except OSError:
            pass

    @staticmethod
    def _shutdown_mark() -> float | None:
        return shutdown_mark()

    def _still_stuck(self) -> bool:
        """¿Sigue el apagado que ya se dio por atascado (los mismos trabajos)? Unos trabajos nuevos son otro apagado."""
        if self.stuck_at is None or pid1_shutting_down():
            return False
        ids = shutdown_job_ids()
        return not (ids and not ids <= self.shutdown_jobs)

    def _allow_systemd(self) -> None:
        if self.sg is not None:
            try:
                self.sg.allow_systemd(self.shutdown_power or self._guard_stale())
            except OSError:
                pass

    def _rest(self, on: bool) -> None:
        """El disco, en reposo (lo que se escribiría espera en memoria) o de vuelta (se escribe lo que esperaba). Vuelve
        solo con los directorios de Arx tal como estaban en este arranque (config.places_away); si no, sigue en reposo y
        el hilo que sigue los apagados lo vuelve a pedir en cada vuelta (ver _rest_back)."""
        if on and config.disk_resting():
            config.disk_rest(True)      # otro apagado: lo que esperaba a sus directorios empieza a contar de nuevo
            return
        if config.disk_resting() == bool(on):
            return
        from arx.modules import gate as _gate
        with _gate._rested_lock:        # quitar el reposo y escribir lo apartado, sin que nada se cuele en medio
            config.disk_rest(on)
            if not on and config.disk_resting():
                _gate.spill_rested()    # sin fecha de vuelta: lo que esperaba en memoria, a /run
                return
            if not on:
                _gate.flush_rested()
        if not on and self._auth_dirty:
            self._persist_auth()

    @staticmethod
    def _start_units(units: list[str], mode: str) -> list[str]:
        """Arranca esas unidades por el socket de systemd. Tras una cancelación, «replace»; con un apagado a medias,
        «ignore-dependencies» (solo el trabajo de esa unidad, ya: lo que el apagado sigue parando no lo detiene)."""
        from arx import sdbus
        return [u for u in units if sdbus.start_unit(u, mode=mode)]

    def _remember_dns_watch(self) -> None:
        """El vigía del DNS, una vez instalado, queda en el estado sellado del gate: si luego faltan su unidad y lo que
        selló Arx, sigue en la identidad, en el barrido y en los drop-ins, y el guardián lo avisa en alto. Lo olvida
        una desinstalación de Arx: con el permiso de retirada, o sin la unidad del guardián (Arx ya no está)."""
        from arx.modules import dnsearly, service
        removing = (self.permits.get("remove") or {}).get("until", 0) > time.time()
        seen = dnsearly.present()
        had = bool(getattr(self, "dns_watch", False))
        want = bool((had or seen) and not removing and os.path.exists(service.UNIT_PATH))
        if want != had:
            self.dns_watch = want
            self._persist_auth()
        _dns_known["gate"] = self.dns_watch

    def _forget_dns_watch(self) -> dict:
        """`arx service uninstall`, ya quitado el vigía (su unidad y su sello): el gate deja de recordarlo. Con lo mismo
        que pide desinstalar: la protección apagada, la ventana de una cuenta o el permiso de retirada."""
        from arx.modules import dnsearly
        now = time.time()
        allowed = (not settings(self.cfg)["enabled"] or self.unlocked_until > now
                   or (self.permits.get("remove") or {}).get("until", 0) > now)
        if not allowed:
            return {"ok": False, "why": "protected"}
        if dnsearly.present():
            return {"ok": False, "why": "still_installed"}
        if getattr(self, "dns_watch", False):
            self.dns_watch = False
            self._persist_auth()
        _dns_known["gate"] = False
        return {"ok": True}

    SEALED_SAY_S = 3600.0   # gate-vuelve (2): lo sellado se repite cada hora, como lo demás alto

    def _sealed_say(self, now: float | None = None) -> None:
        """Mientras haya algo sellado, el aviso se repite (con qué deja de cubrir)."""
        from arx.modules import bpflsm
        now = time.monotonic() if now is None else now
        if now - getattr(self, "_sealed_said", -1e12) < self.SEALED_SAY_S:
            return
        names = sorted(str(v) for v in bpflsm.sealed_now().values())
        if not names:
            return
        self._sealed_said = now
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_programs_sealed", "names": names})

    def sync(self, cfg: dict | None = None) -> None:
        """Pone o quita los programas según la configuración; deja al día quién es Arx y el permiso de systemd."""
        from arx.modules import bpflsm
        from arx.modules.selfprofile import section
        if cfg is not None:
            self.cfg = cfg
        with contextlib.suppress(Exception):
            self._sealed_say()
        fg = getattr(self, "fg", None)
        if fg is not None:                  # antes de cargar nada en esta vuelta
            with section("keeper.switches"):
                try:
                    for e in fg.round(settings(self.cfg)["enabled"] or bool(self._arx_fds())):
                        self._event("kernel_switch", **e)
                except Exception as _err:  # noqa: BLE001 - los interruptores nunca tumban al gate
                    vitals.swallowed("selfprotect.Keeper.sync", _err)
        cg = _sysctl_guard(self)
        if cg is not None:
            with section("keeper.sysctl"):
                try:                        # con el conjunto de la vuelta anterior: el provisional sigue hasta entonces
                    cg.creating = self.creating
                    want = settings(self.cfg)["enabled"] or self.sg is not None
                    for e in cg.round(want and (cg.state != "off" or bpflsm.available()[0]),
                                      self.sec if self.sec is not None and self._registered() else None):
                        self._event("kernel_switch", **e)
                except Exception as _err:  # noqa: BLE001
                    vitals.swallowed("selfprotect.Keeper.sync", _err)
        with section("keeper.dns_watch"):
            try:
                self._remember_dns_watch()
            except Exception as _err:  # noqa: BLE001 - recordarlo nunca tumba al gate
                vitals.swallowed("selfprotect.Keeper.sync", _err)
        with section("keeper.slice_writer"):
            try:   # protect.slice_writer, de la configuración buena: lo usa el núcleo y lo lee el guardián (estado)
                _cgfiles_mode[0] = self._slice_writer_mode()
                self.slice_who = vitals.slice_writer(mode=_cgfiles_mode[0])
                # el sello con que lo miró (solo en «auto»): el guardián no se queda con lo de un sello de antes
                self.slice_seal = vitals._slice_writer.get("seal") if _cgfiles_mode[0] == "auto" else None
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.Keeper.sync", _err)
        with section("keeper.arx_procs"):
            procs = arx_procs()   # una vez por repaso: la usan el guardián de módulos y la autoprotección
        with section("keeper.identity"):
            try:
                self._identity_events(procs)
                self._sweep_foreign(procs)
                if settings(self.cfg)["enabled"]:
                    self._audit_units()
            except Exception as _err:  # noqa: BLE001 - mirar la identidad nunca tumba al gate
                vitals.swallowed("selfprotect.Keeper.sync", _err)
                pass
        with section("keeper.modules"):
            self._sync_modules(self._sync_identity())
            self._guardian_hold(None)
        with section("keeper.binds"):       # Z2: después del guardián de módulos (sus mapas nacen guardados)
            self._sync_binds()
        with section("keeper.lineage"):
            self._sync_lineage()
        with section("keeper.watch"), self.state_lock:
            try:
                self.watch_files()
                self.watch_auth_file()
                self._sync_totp()
            except Exception as _err:  # noqa: BLE001 - vigilar ficheros nunca tumba al gate
                vitals.swallowed("selfprotect.Keeper.sync", _err)
                pass
        try:
            self._recheck_auth()   # cuarta revisión de L3 (A1); fuera del cerrojo: _persist_auth lo toma
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper.sync", _err)
            pass
        with section("keeper.kcover"):
            from arx.modules import kguard
            if (kguard.settings(self.cfg)["mode"] == "off" and self.kc is None) or self._session_maps() is None:
                self._sync_kcover()   # barato: dice por qué no; con el hilo arx-kcover, lo hace él (O13)
            if getattr(self, "maps", None) is not None:
                self._start_fast()     # el hilo arx-kcover, si terminó
            if getattr(self, "kc_thread", None) is None and self.lin is not None:
                self._lineage_tick()   # sin el hilo arx-kcover (sin LSM bpf), las marcas se atienden aquí
        want = settings(self.cfg)["enabled"]
        if not want and self.sg is not None and self.unlocked_until <= time.time():
            # revisión de código: root editaba config.json y, a los 2 s, podía matar al guardián. Apagarla es
            # `arx protect off`, que abre antes la ventana con tu palabra; sin ella, la configuración no la quita
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_config_off_refused"})
            want = True
        if not want:
            if self.sg is not None:
                self.sg.close()
                self.sg = None
            self.leave_secrets("off")        # verificación de 0c8abc4: sin protección, sin el conjunto fijado
            self.why, self.why_code = tr("off (arx protect on)"), "off"
            return
        if self.sg is None:
            ok, why = bpflsm.available()
            if not ok:
                self.why, self.why_code = why, "no_lsm"
                return
            if fg is not None and not fg.ok():
                self.why, self.why_code = fg.why(), "switch"   # sin ellos no se carga nada; la vuelta siguiente, otra vez
                return
            if time.monotonic() < getattr(self, "_sg_next", 0.0):
                return                     # la espera tras no cargar (_sg_failed)
            try:
                with self.creating():
                    self.sg = bpflsm.SelfGuard()
                self.sg.gate_alive()       # desde ya: un gate que se cuelga antes de su primera vuelta, también
                self.why, self.why_code = None, None
                self._sg_wait, self._sg_next, self._sg_said = 0.0, 0.0, None
                self._announce(tr("▸ gate: self-protection in the kernel (bpf-lsm): nobody outside Arx can kill or trace "
                                  "it"))
                self.check_runs(now=True)
            except (OSError, ValueError) as e:
                self._sg_failed(e)
                return
        try:
            with section("keeper.procs"):
                self.sg.protect(procs)
            with section("keeper.cgfiles"):
                self._sync_cgfiles(procs)
                self._sync_arx_files()
                self._sync_host()
                if getattr(self.sg, "tpm_guarded", False):
                    self._sync_tpm(procs)   # revisión de L3 (R6, T1): el TPM, para Arx y sus usuarios legítimos
            with section("keeper.allow_systemd"):
                self.sg.allow_systemd(self.shutdown_power or self._guard_stale())
        except OSError as e:
            self.why, self.why_code = f"{type(e).__name__}: {str(e)[:200]}", "error"
        with section("keeper.secrets"), self.state_lock:
            try:
                self._sync_secrets()
            except Exception as e:  # noqa: BLE001 - el conjunto nunca tumba al gate
                self.sec_state = f"error: {type(e).__name__}: {str(e)[:120]}"
            try:
                self._sync_readers()
            except Exception as e:  # noqa: BLE001 - quién lo abre tampoco: se dice (kernel_reads) y lo negado sigue negado
                self.rl_why = f"{type(e).__name__}: {str(e)[:200]}"
                vitals.swallowed("keeper.readers", e)
        if self.sg is not None or getattr(self, "kc", None) is not None:
            try:
                self._sync_core()
                self._sync_held()
            except Exception as _err:  # noqa: BLE001 - lo que ya llevan los mapas sigue puesto
                vitals.swallowed("selfprotect.Keeper.sync", _err)
        if getattr(self, "signer", None) is not None:
            try:   # 0.1.2 (gatesign, G3): una llave que desapareció con el gate en marcha, repuesta desde la memoria
                self.signer.tick()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.Keeper.sync", _err)

    def _sync_readers(self) -> None:
        """Quién abre lo guardado, apuntado por el núcleo (readerlog), delante de los programas que lo niegan: con los
        ficheros de ahora, y enganchado otra vez si esos programas cambiaron. Si este núcleo no lo acepta, se dice
        (kernel_reads): lo negado sigue negado, y cada aviso va como de alguien que no se pudo reconocer."""
        from arx.modules import bpflsm, readerlog
        scripts = getattr(self.lin, "scripts", None)
        if self.rl is not None and (self.rl_of is not self.sg or getattr(self.rl, "scripts", None) is not scripts):
            with self._telling():          # nadie lo está escribiendo desde otro hilo cuando sus descriptores se cierran
                old, self.rl = self.rl, None
            old.close()
        if self.rl is None:
            if not self.retry["readers"].ready():
                return
            try:
                with self.creating():
                    self.rl = readerlog.ReaderLog(self.sg.protect_fd, scripts=scripts)
                self.rl_of, self.rl_why = self.sg, None
                self.retry["readers"].ok()
            except (OSError, ValueError) as e:
                self.retry["readers"].failed()
                self.rl_why = f"{type(e).__name__}: {str(e)[:300]}"
                print(tr("⚠ gate: the kernel does not tell who opens the files only the gate reads ({e})", e=self.rl_why),
                      flush=True)
                return
        fds = getattr(self.sec, "fds", None) or {}
        try:
            self._tell_readers()
            # los dos conjuntos que niegan, por el número que el núcleo da a cada enlace (un descriptor se reutiliza)
            self.rl.attach((id(self.sg), id(self.sec), *(readerlog.number(fd) for fd in (
                *(getattr(self.sg, "fds", None) or ()), *(fds.get(k) for k in bpflsm.SEC_LINKS)))))
            self.rl_why = None
        except OSError as e:
            self.rl_why = f"{type(e).__name__}: {str(e)[:200]}"
        if getattr(self, "rl_thread", None) is None and self.rl.ring_fd is not None:
            self.rl_thread = threading.Thread(target=self._readers_loop, name="arx-readers", daemon=True)
            self.rl_thread.start()

    def _telling(self):
        return self.__dict__.setdefault("_tell_lock", threading.RLock())

    def _tell_readers(self) -> None:
        """Los ficheros guardados ahora, y de qué clase es cada uno: los códigos de las cuentas o una llave de Arx. Uno a la
        vez: el conjunto cambia también desde el hilo que reescribe una llave, y una lista de antes no puede quitar lo que
        entró después."""
        from arx.modules import readerlog
        if self.sec is not None:
            self.sec.on_files = self._files_changed
        with self._telling():
            if self.rl is None:
                return
            codes = tuple(self.totp_inode or ())
            files = {(f[0], f[1]): readerlog.CODES if (f[0], f[1]) == codes else readerlog.OWN_KEY
                     for f in getattr(self.sec, "files", None) or ()}
            for f in getattr(self.sg, "arxfiles", None) or ():
                files.setdefault((f[0], f[1]), readerlog.OWN_KEY)
            self.rl.watch(files)
            self._name_keys()

    def _name_keys(self) -> None:
        """Qué llave de Arx es cada inodo, para decirlo en el aviso: algunas se reescriben a menudo (la del registro de
        incidentes, en cada época), y cuando se cuenta el intento su nombre ya lo tiene otro inodo."""
        from arx.modules import secretreads
        names = self.__dict__.setdefault("_key_names", {})
        for name, ino in secretreads.own_keys().items():
            names.pop(ino, None)
            names[ino] = name
        for ino in list(names)[:-KEY_NAMES]:
            del names[ino]

    def _files_changed(self) -> None:
        """El conjunto cambió de ficheros (el de los códigos se reescribe con otro inodo): se apunta ya el de ahora."""
        if getattr(self, "rl", None) is None:
            return
        try:
            self._tell_readers()
        except OSError as _err:
            vitals.swallowed("selfprotect.Keeper._files_changed", _err)

    def _readers_loop(self) -> None:
        """Quién lo intentó se mira al momento: su línea de órdenes y su entorno, mientras el proceso sigue ahí."""
        while True:
            rl = self.rl
            try:
                if rl is None:
                    time.sleep(1.0)
                elif rl.wait(1.0):
                    self._peek_readers()
            except Exception as _err:  # noqa: BLE001 - lo mira también el repaso de cada 200 ms (arx-kcover)
                if rl is self.rl:          # si no, se cerró mientras se esperaba: lo sustituyó otro
                    vitals.swallowed("selfprotect.Keeper._readers_loop", _err)
                time.sleep(0.2)

    def _sg_status(self) -> dict:
        """Para arx protect status y arx doctor: sin los programas LSM, qué sigue en vigor y qué no; si no cargó, cuándo
        se vuelve a intentar."""
        if self.sg is not None or getattr(self, "why_code", None) not in ("no_attach", "denied", "error", "sealed"):
            return {}
        from arx.modules import bpflsm
        out = {"self_missing": self_lsm_covers(),
               "self_kept": [*bpflsm.attached_besides_lsm(), *self_kept_without_lsm()]}
        nxt = getattr(self, "_sg_next", 0.0)
        if nxt != float("inf"):
            out["self_retry_s"] = round(max(0.0, nxt - time.monotonic()), 1)
        return out

    SG_RETRY_MAX_S = 60.0   # gate-vuelve: lo que no cargó se reintenta a 1, 2, 4… s, hasta esto

    def _sg_failed(self, e: BaseException, now: float | None = None) -> None:
        """La autoprotección no cargó: se dice una vez (otra solo si cambia el porqué) y se reintenta con la espera
        creciente. Un núcleo que no engancha programas LSM (ENOTSUPP) no cambia hasta otro núcleo: se mira una vez por
        arranque del gate. Lo negado antes del verificador (EACCES, EPERM sin su registro) dice qué módulos de
        seguridad hay cargados."""
        from arx.modules import bpflsm
        now = time.monotonic() if now is None else now
        kind = bpflsm.load_failure(e) if isinstance(e, OSError) else "error"
        detail = f"{type(e).__name__}: {str(e)[:300]}"
        if kind == "no_attach":
            self._sg_next = float("inf")
            self.why, self.why_code = tr("this kernel does not attach LSM programs (error {n}): {e}",
                                         n=getattr(e, "errno", "?"), e=str(e)[:160]), "no_attach"
            key = (kind,)
            kept = bpflsm.attached_besides_lsm()
            text = tr("⚠ gate: this kernel does not attach LSM programs (error {n}): the self-protection programs are "
                      "not in the kernel with this kernel (not covered: {missing}); in force: {kept}",
                      n=getattr(e, "errno", "?"), missing="; ".join(self_lsm_covers()),
                      kept="; ".join([*kept, *self_kept_without_lsm()]))
        else:
            wait = min(self.SG_RETRY_MAX_S, max(1.0, 2 * float(getattr(self, "_sg_wait", 0.0) or 0.0)))
            self._sg_wait, self._sg_next = wait, now + wait
            if kind == "denied":
                lsms = bpflsm.foreign_lsms()
                self.why = tr("the kernel refused loading it before checking it ({e}): a security module or the system's "
                              "policy decides; loaded: {lsms}", e=str(e).split(":", 1)[0][:80],
                              lsms=", ".join(lsms) or "?")
                self.why_code, key = "denied", (kind, getattr(e, "errno", None), tuple(lsms))
            else:
                self.why, self.why_code = detail, "sealed" if kind == "sealed" else "error"
                key = (kind, getattr(e, "errno", None))
            text = tr("⚠ gate: self-protection could not load ({e}); it tries again by itself, waiting longer each "
                      "time (up to {m:.0f} s)", e=self.why, m=self.SG_RETRY_MAX_S)
        if key != getattr(self, "_sg_said", None):
            self._sg_said = key
            print(text, flush=True)

    def _tpm_status(self) -> dict:
        """Para arx doctor (T1): lo del TPM visto desde el gate (que puede abrirlo sin avisarse a sí mismo)."""
        try:
            from arx import tpmseal
            st = tpmseal.status()
        except Exception:  # noqa: BLE001
            st = {}
        return {**st, "guarded": bool(self.sg is not None and getattr(self.sg, "tpm_guarded", False)),
                "strict": bool(self.sg is not None and getattr(self.sg, "tpm_strict", False)),
                "write_guarded": bool(self.sg is not None and getattr(self.sg, "exes_write_guarded", False)),
                "truncate_guarded": list(getattr(self.sg, "exes_truncate_guarded", None) or []) if self.sg is not None
                else [],
                "strict_writes": sorted((getattr(self.sg, "strict_fds", None) or {})) if self.sg is not None else [],
                "strict_stats": self.sg.strict_stats() if self.sg is not None and hasattr(self.sg, "strict_stats")
                else {},
                "exes": sorted(set((getattr(self.sg, "tpm_exes", None) or {}).values())) if self.sg is not None
                else [], "checked": getattr(self, "_tpm_checked", None)}

    def _sync_arx_files(self) -> None:
        """Cuarta revisión de L3 (M1): el valor de autorización de lo que Arx sella en el TPM, solo para el guardián y
        el gate. El dispositivo, el del superbloque (de mountinfo: en btrfs el de stat es el del subvolumen)."""
        from arx import tpmseal
        from arx.modules import tpmusers
        files = []
        try:
            path = str(tpmseal.auth_path())
            st = os.stat(path)
            dev = tpmusers.kernel_dev_of(path)
            if dev is not None:
                files.append((dev, st.st_ino))
        except OSError:
            pass
        if hasattr(self.sg, "protect_arx_files"):
            self.sg.protect_arx_files(files)

    def _slice_writer_mode(self) -> str:
        """`protect.slice_writer`, de la configuración que el gate tiene por buena (aflojarlo pide cuenta)."""
        good = self.files.get("config") if isinstance(getattr(self, "files", None), dict) else None
        return vitals.slice_mode(good or self.cfg)

    def _tpm_strict(self) -> bool:
        """`protect.tpm_strict`, de la configuración que el gate tiene por buena (endurecer; aflojarlo pide cuenta)."""
        good = self.files.get("config") if isinstance(getattr(self, "files", None), dict) else None
        if _unknown(good):
            return self._last_enforced("tpm_strict")    # U4: lo último que una cuenta dejó
        return (((good or self.cfg) or {}).get("protect") or {}).get("tpm_strict") is True

    def config_in_force(self, current: dict) -> dict:
        """W4: la configuración que hace cumplir el gate: con cuentas, la que tiene avalada (lo escrito a mano que pide
        cuenta no entra en lo que aplica); sin cuentas, la del disco, con tope. Lo que no se sabe, lo de antes."""
        if not self.accts.get("accounts"):
            return read_config_capped() or current
        good = (getattr(self, "files", None) or {}).get("config")
        return good if isinstance(good, dict) and not _unknown(good) else current

    def _last_enforced(self, key: str) -> bool:
        """U4: de una configuración que no se pudo leer, lo que el gate hacía cumplir la vez anterior (sellado, con o sin
        TPM). Sin nada sellado, lo más estricto."""
        good = ((getattr(self, "sealed", None) or {}).get("photos") or {}).get("config")
        return bool(_enforced(good).get(key)) if isinstance(good, dict) else True

    def _state_checked(self) -> bool:
        """¿Está comprobado el estado guardado del gate? Mientras no, nada de lo que se vea ahora se guarda como suyo."""
        return bool(getattr(self, "_seal_ready", False)) and getattr(self, "_auth_recheck", None) is None \
            and not getattr(self, "_state_unverified", False)

    def _core(self):
        from arx.modules import coreguard
        return self.__dict__.setdefault("_coreguard", coreguard.CoreGuard())

    def _sync_core(self) -> None:
        """La memoria del núcleo y el código que entra en él (coreguard): lo que este servidor ya usaba, de la base sellada
        con el estado del gate, y lo que llevan los mapas del conjunto fijado."""
        from arx.modules import coreguard, modguard
        core, now = self._core(), time.monotonic()
        window = max(self.unlocked_until, self.mod_unlocked_until) > time.time()
        core.disks(now, self._clear_places(), self._zfs_now())
        self._disk_week(core, now)
        if core.due(now, window):
            had = (self.auth.get("host") or {}).get("core")
            base, added = core.look(had, now, window, self._state_checked(), coreguard.wanted(self.cfg),
                                    skip={os.getpid(), _main_pid("arx.service")} - {None})
            if base is not None and base != had and not self._keep_core(base, had):
                core.at = None                    # una cuenta lo cambió mientras tanto: la vuelta siguiente
                return
            if added:
                self._event("self_host_core", added=added,
                            later=had is not None and any(k in added for k in coreguard.LISTS))
            core.prepare(getattr(self, "shield_learned", None), memory=self.memlock(),
                         code=modguard.settings(self.cfg)["guard"] == "enforce")
            self._sync_memlock()
        self._core_window()

    def _disk_week(self, core, now: float) -> None:
        """La primera semana de los discos (rawdisk): quién los abre en este servidor, a la base sellada."""
        had = (self.auth.get("host") or {}).get("core")
        base, added = core.week(had, now, self._state_checked())
        if base is None or not self._keep_core(base, had):
            return
        core.kept(base)
        if added:
            self._event("self_host_core", added=added, later=False)

    def _clear_places(self) -> tuple[str, ...]:
        """Los directorios de Arx, si lo que guardan no lo sella el TPM de esta máquina."""
        if getattr(self, "_totp_key", None) is not None or getattr(self, "_totp_key_retry", False):
            return ()
        return tuple(str(p) for p in (config.existing_state_dir(), config.existing_config_dir()) if p is not None)

    def _keep_core(self, base: dict, had: dict | None) -> bool:
        """Guarda la base de coreguard con lo de este servidor, si sigue siendo `had` lo que había."""
        with self.state_lock:
            host = self.auth.get("host") or {"ha": [], "at": 0}      # at 0: procguard aún no ha aprendido lo suyo
            if host.get("core") != had:
                return False
            self.auth["host"] = {**host, "core": base}
            self._persist_auth()
        return True

    def _core_window(self) -> None:
        """La ventana de ahora, en los programas del conjunto que miran la memoria del núcleo y el código que entra en él."""
        if getattr(self, "sec", None) is None or self._registered() is not True:
            return
        now, mono, mw = time.time(), time.monotonic_ns(), self.__dict__.get("mod_window") or {}
        self._core().open(*(mono + int((until - now) * 1e9) if until > now else 0
                            for until in (self.unlocked_until, self.mod_unlocked_until)),
                          (mw.get("loginuid"), mw.get("ses")) if mw else None)
        self._core().apply(self.sec)

    def _sync_held(self) -> None:
        """Quién tiene ya abierto algo de lo que abrir pide una ventana (heldfds), en un hilo suyo: recorre los descriptores de
        todo el servidor."""
        from arx.modules import heldfds
        held, core = self.__dict__.setdefault("_held", heldfds.Held()), self._core()
        if core.sec is None:
            return
        arx = tuple(p for p in (os.getpid(), known_main("arx.service")) if p is not None)
        if held.due(time.monotonic(), max(self.unlocked_until, self.mod_unlocked_until) > time.time(), arx):
            rules = heldfds.Rules(core, getattr(self.sg, "procguard", None))
            threading.Thread(target=vitals.keep, args=(self._look_held, held, arx, rules), name="arx-held", daemon=True).start()

    def _look_held(self, held, arx: tuple, rules) -> None:
        for item in held.look(arx, rules):
            self._event("self_held_open", held=item)

    def _hibernate(self, req: dict, pid) -> dict:
        """`arx protect hibernate allow|ask`: una cuenta con «configure» decide si este servidor hiberna sin ventana."""
        from arx import accounts
        from arx.modules import coreguard
        allow = req.get("allow") is True
        g = self._grant(req.get("grant"), pid, use="hibernate")
        if not g or not g["full"] or g["perm"] != "configure" or \
                g["op"] != accounts._slug(f"protect hibernate {'allow' if allow else 'ask'}"):
            self._event("self_auth_refused", peer=pid, comm=_comm(pid) if pid else None,
                        account=(g or {}).get("account"), channel="local", why="grant", perm="configure")
            return {"ok": False, "why": "grant"}
        had = (self.auth.get("host") or {}).get("core")
        base = coreguard.hibernation(had, allow)
        if base is None or not self._keep_core(base, had):
            return {"ok": False, "why": "wait"}
        self._core().at = None
        self._sync_core()
        self._event("self_hibernate", allow=allow, account=g["account"])
        return {"ok": True, "allow": allow}

    def _sync_host(self) -> None:
        """Lo propio de este servidor que cambia qué se niega (procguard.HostBase): sus servicios de alta disponibilidad,
        de la base sellada con el estado del gate, y los que retiran páginas de memoria con errores."""
        from arx.modules import procguard
        guard = getattr(self.sg, "procguard", None)
        if guard is None:
            return
        host = self.__dict__.setdefault("_host", procguard.HostBase())
        now, window = time.monotonic(), self.unlocked_until > time.time()
        if not host.due(now, window):
            return
        trusted, had = self._state_checked(), self.auth.get("host")
        if had is not None and not had.get("at"):
            had = None                                                    # solo lo de coreguard: lo de aquí, por aprender
        base, passing, added = host.look(had, now, window, trusted)      # sin cerrojos: pregunta a systemd y a los paquetes
        if base != had:
            with self.state_lock:
                core = (self.auth.get("host") or {}).get("core")      # lo de coreguard, como esté ahora
                self.auth["host"] = {**base, **({"core": core} if core is not None else {})}
                self._persist_auth()
        if added:
            self._event("self_host_ha", added=added, later=had is not None)
        guard.guard_kernel_files(sysrq_allowed=passing)
        guard.guard_own(procguard.own_places())
        keys, _known = procguard.memory_daemons()
        guard.allow_daemons(keys)

    def _sync_tpm(self, procs: dict) -> None:
        """T1: los dispositivos del TPM (con «estricto» o no) y los ejecutables que pasan si los lanza PID 1: cada
        TPM_EXES_EVERY_S, en cuanto una de sus rutas tiene otro inodo (una actualización de systemd) y cuando el
        guardián dice que comprobó lo nuevo (tpm_refresh). T6: al cargarlo, quién lo tenía ya abierto (un descriptor de
        antes no pasa por file_open: el LSM no lo ve)."""
        from arx.modules import tpmusers
        self.sg.protect_devices(strict=self._tpm_strict())
        now = time.time()
        changed = getattr(self, "_tpm_sig", None) != tpmusers.exe_stats()
        if not changed and now - getattr(self, "_tpm_exes_at", 0.0) < TPM_EXES_EVERY_S:
            return
        exes = self._tpm_recompute(now)
        nogen = sorted(tpmusers.no_generation()) if self._tpm_strict() else []
        if nogen != getattr(self, "_tpm_nogen_told", []):
            self._tpm_nogen_told = nogen      # rev-gatepin15: el estricto con usuarios del TPM sin generación, una vez
            if nogen:
                with self.lock:
                    self.events.append({"at": now, "action": "self_tpm_nogen", "paths": nogen[:8]})
        if getattr(self, "_tpm_held_told", False):
            return
        self._tpm_held_told = True
        held = [h for h in tpmusers.holders(skip=set(procs) | {os.getpid()}) if not tpmusers.excepted(h, exes)]
        if held:
            with self.lock:
                self.events.append({"at": now, "action": "self_tpm_held", "holders": held[:8]})

    def _tpm_recompute(self, now: float | None = None) -> dict:
        """Los ejecutables del TPM, otra vez: los que pasan, al núcleo; y lo comprobado (_tpm_checked: los inodos de
        ahora y las rutas que esperan veredicto). Espera toda ruta sin veredicto todavía (None: una versión nueva o un
        paquete recién instalado cuyo origen el guardián aún no ha dicho, o unas listas de dpkg que ahora no contestan;
        lo que no pasa, False, no espera): lo mira `arx protect tpm-sync` al terminar una transacción del gestor de
        paquetes, con su tope."""
        from arx.modules import tpmusers
        lock = self.__dict__.setdefault("_tpm_lock", threading.Lock())
        with lock:
            self._restore_origins()
            self._tpm_exes_at = time.time() if now is None else now
            report: dict = {}
            self._tpm_sig = tpmusers.exe_stats()
            exes = tpmusers.allowed_exes(report)
            kept = self._tpm_keep(exes, report, time.monotonic())
            exes = {**exes, **{k: v["name"] for k, v in kept.items()}}
            self.sg.allow_tpm_exes(exes)
            self._tpm_allowed_paths = dict(report.get("allowed") or {})
            self._tpm_checked = {"inodes": report.get("inodes") or {}, "waiting": sorted(report.get("unknown") or {})}
            if report.get("unknown") or kept:   # lo que aún no se sabe o lo de antes, otra vez en TPM_RETRY_S
                self._tpm_exes_at -= TPM_EXES_EVERY_S - TPM_RETRY_S
            return exes

    def _tpm_keep(self, exes: dict, report: dict, now: float) -> dict:
        """Lo que pasaba, ya fuera de su ruta, que PID 1 sigue usando (su binario y el systemd-executor de antes de una
        actualización, hasta que se re-ejecuta: tpmusers.pid1_held), y que sigue siendo lo que pasó: el sha256 de cuando
        pasó, leído otra vez por PID 1 en cada vuelta, y como mucho TPM_KEEP_MAX_S desde que dejó su ruta. Lo que sigue
        en su ruta y deja de pasar no se conserva nunca (es un cambio, no lo de antes de una actualización): fuera, y
        aviso si su contenido ya no es el que pasó; aviso también si lo conservado cambia o dura demasiado. {clave:
        {name, sha, path, since}} de lo conservado."""
        from arx.modules import tpmusers
        before = getattr(self, "_tpm_passed", None) or {}
        at_path = {tuple(v) for v in (report.get("inodes") or {}).values()}
        passed = {}
        for p, v in (report.get("allowed") or {}).items():
            k = tuple(v)
            if k not in passed:
                sha = (before.get(k) or {}).get("sha") or tpmusers.content_sha(p)
                passed[k] = {"name": exes.get(k), "sha": sha, "path": p}
        cand = dict(getattr(self, "_tpm_kept", None) or {})
        for k, v in before.items():
            if k in passed or k in cand:
                continue
            if k in at_path:
                # su contenido cambió en el sitio (no solo lo que se sabe de él): el sha de cuando pasó contra el de
                # ahora, también sin veredicto (unas listas de dpkg que no contestan no lo esconden)
                if tpmusers.content_sha(v.get("path") or "") != v.get("sha"):
                    self._tpm_exe_event("changed", v)
                continue
            cand[k] = {**v, "since": now}
        held = tpmusers.pid1_held() if cand else {}
        kept = {}
        for k, v in cand.items():
            if k in passed or k in at_path or k not in held:
                continue                     # otra vez en su ruta (y lo juzga allowed_exes), o PID 1 ya no lo usa
            if now - v["since"] > TPM_KEEP_MAX_S:
                self._tpm_exe_event("kept_long", v)
                continue
            if not v.get("sha") or tpmusers.content_sha(held[k]) != v["sha"]:
                self._tpm_exe_event("kept_changed", v)
                continue
            kept[k] = v
        self._tpm_passed, self._tpm_kept = passed, kept
        return kept

    def _tpm_exe_event(self, why: str, v: dict) -> None:
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_tpm_exe", "why": why, "name": v.get("name"),
                                "path": v.get("path")})

    def _tell_origins(self, tpm_origins: dict) -> bool:
        """Lo que dijo el guardián del origen de los paquetes del TPM (kcover_state o tpm_refresh). Si cambia algo, la
        lista otra vez en la vuelta siguiente y, para el arranque siguiente (un gate reiniciado a mitad de una
        transacción, antes de que el guardián vuelva a decir nada), en el estado del gate, que con TPM va sellado: vale
        para cada paquete mientras su lista de dpkg sea la misma. Devuelve si cambió."""
        from arx.modules import provenance
        before = provenance.told_record()
        provenance.tell_origins(tpm_origins)
        if provenance.told_record() == before:
            return False
        self._tpm_exes_at = 0.0
        if isinstance(getattr(self, "auth", None), dict):
            self.auth["tpm_origins"] = provenance.told_record()
            with contextlib.suppress(Exception):
                self._persist_auth()
        return True

    def _tpm_check(self) -> dict:
        """Para `arx protect tpm-sync`: la lista del TPM rehecha con lo que hay ahora (dpkg ya terminó de escribir los
        ficheros y sus resúmenes; una vuelta de antes pudo verlos a medias), como mucho cada TPM_CHECK_EVERY_S."""
        guarded = bool(self.sg is not None and getattr(self.sg, "tpm_guarded", False))
        if guarded and time.monotonic() - getattr(self, "_tpm_checked_at", -1e9) >= TPM_CHECK_EVERY_S:
            self._tpm_checked_at = time.monotonic()
            self._tpm_recompute()
        return {"guarded": guarded, "checked": getattr(self, "_tpm_checked", None) if guarded else None}

    def _restore_origins(self) -> None:
        """gatepin: antes de que el guardián diga nada en este arranque, lo que dijo al anterior (guardado en el estado
        del gate), si el estado se pudo comprobar: de cada paquete, mientras su lista de dpkg sea la misma."""
        from arx.modules import provenance
        auth = getattr(self, "auth", None)
        rec = auth.get("tpm_origins") if isinstance(auth, dict) else None
        if provenance._told.get("at") is not None or not isinstance(rec, dict) or \
                getattr(self, "auth_seal", None) in ("forged", "rolled_back", "key_lost", "unavailable"):
            return
        with contextlib.suppress(Exception):
            provenance.restore_told(rec)

    def _sync_binds(self) -> None:
        """Quién hizo bind a cada puerto (solo apunta, nunca niega): lo pregunta el guardián cuando un oyente nuevo se
        quedó sin dueño (B93). Sus descriptores los protege el guardián de módulos como los demás de Arx."""
        from arx.modules import bindtrace, bpflsm
        if not bindtrace.settings(self.cfg)["enabled"]:
            if self.bt is not None:
                self.bt.close()
                self.bt = None
            self.bt_why = tr("off in the configuration (ports.bind_trace)")
            return
        if self.bt is not None:
            return
        ok, why = bpflsm.available()
        if not ok:
            self.bt_why = why
            return
        if not self.retry["bindtrace"].ready():
            return
        try:
            with self.creating():
                self.bt = bindtrace.BindTrace()
            self.retry["bindtrace"].ok()
            self.bt_why = None
            self._announce(tr("▸ gate: port binds traced in the kernel (bpf-lsm): a listener that closes at once still "
                              "has an owner"))
        except (OSError, ValueError) as e:
            self.retry["bindtrace"].failed()
            self.bt_why = f"{type(e).__name__}: {str(e)[:300]}"
            print(tr("⚠ gate: the bind trace could not load ({e})", e=self.bt_why), flush=True)

    def _session_maps(self):
        """Los mapas de quién administra (kguard.SessionMaps), compartidos por kguard y por la carga de BPF de modguard;
        los mantiene el hilo arx-kcover. None si no hay LSM bpf."""
        if getattr(self, "maps", None) is not None:
            return self.maps
        from arx.modules import bpflsm, kguard
        ok, _why = bpflsm.available()
        if not ok:
            return None
        try:
            self.maps = kguard.SessionMaps()
            # gatefix: sin lanzar procesos (el gate no puede preguntar a sudo); lo de sudoers lo dice el guardián
            self.accounts = kguard.Accounts(local_only=True)
            self.maps_why = None
        except (OSError, ValueError) as e:
            self.maps = None
            # revisión de kshieldfix (T2): sin estos mapas no carga el escudo; el motivo, para el estado y doctor
            self.maps_why = f"{type(e).__name__}: {str(e)[:200]}"
            return None
        try:   # O7: las fcaps de la vez anterior, desde el minuto 0 (cada fichero se comprueba otra vez aquí)
            saved = config.read_json(config.state_dir() / FCAPS_STATE, None)
            self.fcap_paths = [p for p in (saved or {}).get("paths") or [] if isinstance(p, str)][:kguard.FCAPS_MAX]
            if saved is None:
                # 0.1.2 · lim-kernel (L1-7): el primer arranque (aún sin barrido del guardián) ya no deja el mapa vacío:
                # las capacidades que root dejó en los directorios del sistema antes de instalar Arx, las mismas que la
                # base aprendería. El guardián las sustituye por las comprobadas contra su paquete en cuanto barre
                from arx.modules import kcover, procid
                self.fcap_paths = [p for p in kcover._walk_caps() if procid.trusted_file(p) is not None]
            self.maps.set_fcaps(kguard.fcap_keys(self.fcap_paths))
        except (OSError, ValueError, AttributeError):
            self.fcap_paths = []
        self._start_fast()
        return self.maps

    def _sync_lineage(self) -> None:
        """0.1.2 · lim-kernel (L1-3, L1-8, L1-9): los tracepoints del linaje, con o sin LSM bpf (solo BTF y root). Se
        cargan antes que la cobertura del núcleo: credforge comparte su cuenta de credenciales.

        H14 (campo rc3): el hilo arx-kcover construía la cobertura antes de que el repaso llegara aquí, sin linaje, y
        `credexec` no cargaba nunca (en las cuatro máquinas). Ahora, en cuanto el linaje está, la cobertura se rehace
        con él (la nueva antes de soltar la vieja); el cerrojo, por si dos hilos lo cargan a la vez."""
        with self.lin_lock:
            self._sync_lineage_locked()

    def _sync_lineage_locked(self) -> None:
        if self.lin is not None or not self.retry["lineage"].ready():
            return
        if not (os.path.exists("/sys/kernel/btf/vmlinux") and hasattr(os, "geteuid") and os.geteuid() == 0):
            self.lin_why = tr("needs root and BTF")
            return
        from arx.modules import bpflsm, kshield
        try:
            # revisión de L1 (#11): clavado en bpffs, un reinicio o una actualización del gate no deja hueco
            with self.creating():
                self.lin = kshield.Lineage(store=kshield.PinStore())
            if self.lin.reused and getattr(getattr(self, "fg", None), "found_off", False):
                self.lin.continuous = False   # no se sabe si sus rastreadores lo siguieron todo: credforge empieza de nuevo
            self.retry["lineage"].ok()
            self.lin_why = "; ".join(f"{k}: {v[:120]}" for k, v in self.lin.why.items()) or None
            self._lin_at = {"prune": time.monotonic()}
            self._announce(tr("▸ gate: process lineage in the kernel: {parts}", parts=", ".join(sorted(self.lin.loaded))))
            if self.lin.reused:
                print(tr("▸ gate: the lineage continues from the previous gate (pinned in bpffs){gap}",
                         gap="" if self.lin.continuous else tr(": its tracepoints had been released, credforge "
                                                               "starts afresh")), flush=True)
            elif self.lin.seeded:
                print(tr("▸ gate: {n} process(es) already running in containers or chroots were marked from /proc",
                         n=self.lin.seeded), flush=True)
        except (OSError, ValueError, bpflsm.BpfError) as e:
            self.retry["lineage"].failed()
            self.lin_why = f"{type(e).__name__}: {str(e)[:300]}"
            print(tr("⚠ gate: the process lineage could not load ({e})", e=self.lin_why), flush=True)
            if not kshield.nested_pidns():   # lo clavado por un gate anterior no se queda huérfano
                kshield.PinStore(create=False).clear()

    def _lineage_tick(self) -> None:
        """Lo que escapó de un contenedor (al momento, con su contador) y, cada 30 s, las marcas de procesos muertos."""
        lin = self.lin
        if lin is None:
            return
        try:
            esc = lin.escapes()
            now = time.monotonic()
            at = getattr(self, "_lin_at", None) or {"prune": now}
            if now - at.get("prune", now) >= 30.0:
                at["prune"] = now
                lin.prune()
            self._lin_at = at
        except OSError:
            return
        if esc:
            with self.lock:
                self.events += [{"at": time.time(), "action": "kshield_escape", **e, "exe": _exe(e["pid"]),
                                 "comm": _comm(e["pid"])} for e in esc]

    CANARY_EVERY_S = 600

    def _shield_verify(self, kc, now: float) -> None:
        """Revisión de L1 (punto 5a): cada 30 s, los enlaces esperados vivos y con su programa; cada 10 min, un canario
        de verdad de credforge (si está armado y niega): un hijo del gate con una identidad legítima falsa abre un
        fichero y el núcleo tiene que negárselo. Va en el estado («escudo N/N verificado») y en el latido del testigo."""
        try:
            v = kc.verify()
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._shield_verify", _err)
            return
        if getattr(getattr(self, "runs", None), "ok", None) is False:   # los enlaces, vivos; los programas, sin contestar
            v = {**v, "ok": 0, "quiet": True}
        prev = getattr(self, "shield_verified", None) or {}
        canary = prev.get("canary")
        if now - prev.get("canary_at", -1e9) >= self.CANARY_EVERY_S and getattr(kc, "armed", False) and \
                "credexec" in getattr(kc, "enforcing", set()) and self.lin is not None:
            from arx.modules import kshield
            canary = kshield.canary(self.lin)
            prev["canary_at"] = now
        self.shield_verified = {**v, "canary": canary, "canary_at": prev.get("canary_at", -1e9), "at": time.time()}

    def _learn_self_clones(self, kc, events) -> None:
        """Revisión de L1 (#3): un memfd negado que era la copia sellada de sí mismo de un runtime que Arx no conocía (un
        runc con otra ruta u otro nombre): su resumen entra en `hashes` y la próxima vez pasa. Se dice."""
        shield = getattr(kc, "shield", None)
        if shield is None:
            return
        learned = False
        for ev in events:
            try:
                digest = bytes.fromhex(ev.get("self_clone") or "")
            except ValueError:
                continue
            if len(digest) == 32:
                shield.add_hash(digest)   # el hallazgo (bajo) sale del propio registro (kshield.findings_for)
                # verificación de dd5b203: y su programa, por su clave (vale sin bpf_ima_file_hash, y tras reiniciar el
                # gate: se guarda en su estado)
                if isinstance(ev.get("self_clone_exe"), str) and shield.learn_runtime(ev["self_clone_exe"]):
                    learned = True
        if learned:
            try:
                config.write_json(config.state_dir() / RUNTIMES_STATE, {"runtimes": dict(shield.learned_rt)})
            except OSError:
                pass
            self._shield_refresh()

    def _valuable_sync(self, kc) -> None:
        """Revisión de L1 (punto 5c): los árboles valiosos de la configuración (kernel.valuable), al núcleo."""
        from arx.modules import kshield
        try:
            v = kshield.valuable_settings(config.load_config())
            now = time.time()
            accept = set(self.__dict__.get("_vt_accept") or ())   # lo que una cuenta aceptó con su orden
            learner = self._vlearner()
            keys = kc.valuable_tree_keys() if hasattr(kc, "valuable_tree_keys") else {}
            budgets, actors = learner.plan(v["trees"], v.get("budgets") or {}, v["budget"], keys)
            self._vt_cfg = (list(v["trees"]), dict(v.get("budgets") or {}), int(v["budget"]), int(v["window_s"]))
            kc.set_valuable(v["trees"], v["budget"], v["window_s"], accept=accept, budgets=budgets,
                            actor_budgets=actors, names=v.get("names") or {}, roots=learner.state.get("roots") or {})
            released = kc.valuable_released() if hasattr(kc, "valuable_released") else []
            self._vt_released_last = [tree for tree, _key in released]
            for tree, key in released:
                self._event("valuable_tree_released", tree=tree, key=key,
                            account=(self.__dict__.get("_vt_accept_by") or {}).get(tree))
            self._vt_accept = set()
            told = self.__dict__.setdefault("_vt_lost_told", set())
            for tree, key in (kc.valuable_unresolved() if hasattr(kc, "valuable_unresolved") else []):
                if ("unresolved", tree, key) not in told:   # de btrfs sin su subvolumen: no se carga, se dice
                    told.add(("unresolved", tree, key))
                    self._event("valuable_tree_unresolved", tree=tree, key=key)
            blind = sorted(kc.valuable_btrfs_blind()) if hasattr(kc, "valuable_btrfs_blind") else []
            if blind and ("blind", tuple(blind)) not in told:
                told.add(("blind", tuple(blind)))
                self._event("valuable_btrfs_blind", trees=blind)
            if hasattr(kc, "valuable_set_cgdeep"):   # cuenta el servicio o el pod, no el slice que los agrupa
                kc.valuable_set_cgdeep(kshield.deep_levels())
            if hasattr(kc, "valuable_tree_keys"):
                learner.set_roots(kc.valuable_tree_keys())
            if hasattr(kc, "valuable_set_self"):   # el gate: el único que reanuda antes de tiempo lo detenido
                kc.valuable_set_self(os.getpid(), kshield.start_ticks(os.getpid()) or 0)
            self._vt_resume_load()
            self._vlearn_seal(learner, now)
            vb = getattr(kc, "valuable", None)
            for tree, key in (getattr(vb, "lost", None) or {}).items():   # la ruta ya no lleva a su carpeta: se dice
                if (tree, key) not in told:
                    told.add((tree, key))
                    with self.lock:
                        self.events.append({"at": now, "action": "valuable_tree_moved", "tree": tree,
                                            "key": key.hex() if isinstance(key, bytes) else str(key)})
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._valuable_sync", _err)
            pass

    def _vlearner(self):
        """El aprendiz de los presupuestos de los árboles valiosos, cargado una vez: lo más prudente del fichero y del
        registro encadenado (un fichero reescrito o restaurado se dice)."""
        from arx.modules import vbudget
        learner = self.__dict__.get("_vlearn")
        if learner is None:
            learner, verdict = vbudget.load(vbudget.last_logged())
            self._vlearn, self._vlearn_at, self._vlearn_sealed = learner, time.monotonic(), 0.0
            if verdict in ("forged", "rolled_back", "key_lost"):
                self._event("self_state_tampered", file=vbudget.STATE, what=[verdict], by=None)
        return learner

    def _vlearn_seal(self, learner, now: float) -> None:
        """Guarda y sella lo aprendido: ya si cambió lo que decide, y como mucho cada SEAL_EVERY_S mientras aprende."""
        from arx.modules import vbudget
        mono = time.monotonic()
        if not learner.dirty or (not learner.decisive and mono - self.__dict__.get("_vlearn_sealed", 0.0)
                                 < vbudget.SEAL_EVERY_S):
            return
        try:
            rec = vbudget.save(learner)
        except Exception as _err:  # noqa: BLE001 - sin guardar ahora, se vuelve a intentar en la siguiente
            vitals.swallowed("selfprotect.Keeper._vlearn_seal", _err)
            return
        self._vlearn_sealed = mono
        self._event("valuable_budget_sealed", **rec)

    def _valuable_learn(self, kc) -> None:
        """Cada LEARN_READ_S, si algún árbol aprende: las ventanas acabadas, al aprendiz."""
        cfg = self.__dict__.get("_vt_cfg")
        learner = self.__dict__.get("_vlearn")
        mono = time.monotonic()
        if cfg is None or learner is None or mono - self.__dict__.get("_vlearn_read", 0.0) < LEARN_READ_S:
            return
        trees, explicit, floor, window_s = cfg
        dt = mono - self.__dict__.get("_vlearn_read", mono)
        self._vlearn_read = mono
        if not any((learner.state["trees"].get(t) or {}).get("phase") == "learning"
                   for t in trees if t not in explicit):
            return
        done = kc.valuable_windows_done() if hasattr(kc, "valuable_windows_done") else {}
        evs = learner.observe(done, dt, trees, explicit, floor, int(window_s) * 1_000_000_000)
        now = time.time()
        for e in evs:
            if e.get("uid") is not None:
                e["user"] = _user(e["uid"])
            self._event(e.pop("action"), **e)
        if any(e.get("budgets") is not None for e in evs):
            self._valuable_sync(kc)   # lo fijado, al núcleo ya
        self._vlearn_seal(learner, now)

    def _vt_resume_load(self) -> None:
        """Una vez por gate: lo que dejó detenido un gate anterior de este arranque, para reanudarlo a su hora."""
        if self.__dict__.get("_vt_resume") is not None:
            return
        from arx.modules import vbudget
        d = config.read_json(config.state_dir() / STOPPED_STATE, {}) or {}
        items = d.get("items") if isinstance(d, dict) and d.get("boot") == vbudget._now_boot() else []
        self._vt_resume = {}
        for it in items or []:
            try:
                pid, birth, until = (int(x) for x in it)
            except (TypeError, ValueError):
                continue
            self._vt_resume[(pid, birth)] = until

    def _vt_resume_add(self, pid: int, birth: int, until: int) -> None:
        self._vt_resume_load()
        if self._vt_resume.get((pid, birth)) != until:
            self._vt_resume[(pid, birth)] = until
            self._vt_resume_save()

    def _vt_resume_save(self) -> None:
        from arx.modules import vbudget
        config.write_json(config.state_dir() / STOPPED_STATE,
                          {"boot": vbudget._now_boot(),
                           "items": [[p, b_, u] for (p, b_), u in sorted(self._vt_resume.items())]})

    def _vt_resume_due(self, now_ns: int | None = None) -> None:
        """SIGCONT (pidfd, con su nacimiento) a lo detenido cuya ventana acabó; lo que ya no está, se olvida."""
        from arx.modules import kshield
        self._vt_resume_load()
        now_ns = time.monotonic_ns() if now_ns is None else now_ns
        due = [(k, u) for k, u in self._vt_resume.items() if u <= now_ns]
        if not due:
            return
        for (pid, birth), _u in due:
            if kshield.resume_stopped(pid, birth):
                self._event("valuable_resumed", pid=pid)
            self._vt_resume.pop((pid, birth), None)
        self._vt_resume_save()

    def _valuable_window_closed(self, kc, closed: list[dict]) -> None:
        """Lo que tocó cada sesión con su ventana abierta, al cerrarse: un aviso informativo por árbol."""
        for w in closed:
            try:
                used = kc.valuable_window_used(w["loginuid"], w["ses"]) if hasattr(kc, "valuable_window_used") else {}
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.Keeper._valuable_window_closed", _err)
                continue
            for tree, n in sorted(used.items()):
                if n > 0:
                    self._event("valuable_window_used", tree=tree, n=int(n), account=w.get("account"),
                                loginuid=w.get("loginuid"), since=w.get("since"))

    def _valuable_tick(self, kc) -> None:
        try:
            self._valuable_learn(kc)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._valuable_tick", _err)
        try:
            got = kc.valuable_attempts()
            dirs = kc.valuable_dir_attempts() if hasattr(kc, "valuable_dir_attempts") else []
            stops = kc.valuable_stops() if hasattr(kc, "valuable_stops") else []
            self._valuable_windows(kc)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._valuable_tick", _err)
            return
        for st in stops:   # lo detenido se reanuda al acabar su ventana (lo matado o negado, no)
            if st.get("sig") == 19 and st.get("birth") and st.get("until"):
                self._vt_resume_add(int(st["pid"]), int(st["birth"]), int(st["until"]))
        try:
            self._vt_resume_due()
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._valuable_tick", _err)
        if got or dirs or stops:
            with self.lock:
                self.events += [{"at": time.time(), "action": "valuable_brake", **a, "user": _user(a["uid"])}
                                for a in got]
                self.events += [self._valuable_dir_event(a) for a in dirs]
                self.events += [{"at": time.time(), "action": "valuable_stopped", **a, "user": _user(a["uid"]),
                                 **({"started": _started(a["birth"])} if a.get("birth") else {})} for a in stops]

    def _valuable_dir_event(self, a: dict, now: float | None = None) -> dict:
        """Lo apuntado en vdir, para el aviso: la persona (la cuenta de Arx de una ventana suya, o quien entró), y si al
        negarlo tenía una ventana abierta en otra sesión («elsewhere») o ya cerrada («closed»). Pasado el tope de
        avisos por cuenta, árbol y hora, «capped»."""
        from arx.modules import kshield
        now = time.time() if now is None else now
        ev = {"at": now, "action": "valuable_dir", **a, "user": _user(a["uid"])}
        lu = a.get("loginuid")
        mine = [w for w in list(getattr(self, "windows", []) or []) if lu is not None and w.get("loginuid") == lu]
        open_ = [w for w in mine if float(w.get("until") or 0) > now]
        if open_ or mine:
            w = max(open_ or mine, key=lambda x: float(x.get("since") or 0))
            ev["person"] = w.get("account") or _user(lu)
            if a.get("refused"):
                ev["window"], ev["window_since"] = ("elsewhere" if open_ else "closed"), int(float(w.get("since") or 0))
        elif lu is not None:
            ev["person"] = _user(lu)
        if a.get("refused"):   # el tope: avisos distintos por cuenta, persona, árbol y hora
            told = self.__dict__.setdefault("_vdir_told", {})
            hour = int(now) // 3600
            for old in [x for x in told if x[3] < hour - 1]:
                told.pop(old, None)
            seen = told.setdefault((a["uid"], lu, a.get("tree"), hour), set())
            alert = (ev.get("window"), ev.get("window_since"))
            if alert not in seen and len(seen) >= kshield.VT_DIR_ALERTS_MAX:
                ev["capped"] = True
            else:
                seen.add(alert)
        return ev

    def _valuable_windows(self, kc=None) -> None:
        """Las ventanas abiertas con una cuenta (su sesión: loginuid y sesión de auditoría), al freno de los árboles
        valiosos: desde esa sesión un directorio puede salir de un árbol (cuenta uno y se avisa)."""
        kc = kc if kc is not None else getattr(self, "kc", None)
        if kc is None or not hasattr(kc, "set_valuable_windows"):
            return
        now = time.time()
        for w in list(self.windows):   # la sesión que la abrió ya acabó: lo que quede de ella no la hereda
            if float(w.get("until") or 0) > now and not _session_alive(w):
                self._window_session_ended(w, now)
        mw = self.__dict__.get("mod_window")
        if mw and self.mod_unlocked_until > now and not _session_alive(mw):   # la de módulos, igual
            self.mod_unlocked_until = now
            self.mod_window = self._mod_unlocked_by = None
            self._sync_modules()
        open_ = [w for w in list(self.windows) if w.get("loginuid") is not None and w.get("ses") is not None
                 and float(w.get("until") or 0) > now]
        kc.set_valuable_windows([(w["loginuid"], w["ses"], float(w["until"])) for w in open_])
        was = self.__dict__.get("_vt_open", {})
        cur = {(w["loginuid"], w["ses"]): w for w in open_}
        self._vt_open = cur
        closed = [w for k, w in was.items() if k not in cur]
        if closed:
            self._valuable_window_closed(kc, closed)

    def _window_session_ended(self, w: dict, now: float) -> None:
        """La sesión que abrió una ventana de cuenta acabó: la ventana acaba con ella, para el freno, para opwrites (su
        reloj desde el arranque) y, si es la abierta ahora, para todo el gate."""
        from arx.modules import opwrites
        current = abs(float(w.get("until") or 0) - float(self.unlocked_until or 0)) < 1e-6 and self.unlocked_until > now
        w["until"] = now
        if isinstance(w.get("b_until"), (int, float)):
            w["b_until"] = min(w["b_until"], opwrites.boot_now())
        if not current:
            return
        self.unlocked_until = now
        if (hook := getattr(self, "on_window", None)) is not None:
            try:
                hook()
            except Exception as _err:  # noqa: BLE001 - se cierra igual
                vitals.swallowed("selfprotect.Keeper._window_session_ended", _err)
        if getattr(self, "sg", None) is not None:
            self.sg.unlock(0)
        with self.lock:
            self.events.append({"at": now, "action": "self_lock", "peer": None, "until": now,
                                "account": w.get("account"), "why": "session"})

    def _classify_root(self, kc) -> None:
        """Revisión de L1 (punto 5b): una vez por armado sin continuidad, el root que ya corría y no se explica."""
        if getattr(self, "_root_checked", None) is kc or not getattr(kc, "armed", False):
            return
        self._root_checked = kc
        if getattr(kc, "continued", False):
            return   # la identidad legítima viene del gate anterior: no hubo TOFU
        from arx.modules import kshield
        try:   # sin journalctl aquí (el gate no lanza procesos: gatefix); el journal lo mira el guardián
            found = kshield.unexplained_root(journal=lambda pid: False)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._classify_root", _err)
            return
        if found:
            with self.lock:
                self.events += [{"at": time.time(), "action": "root_unexplained", **f} for f in found]

    def _lineage_reply(self) -> dict:
        """Para el guardián: lo marcado como de contenedor por el núcleo. «ok» solo si el linaje SIGUE contenedores de
        verdad (cargado el tracepoint del exec y con la raíz del host; no dentro de un contenedor con su espacio de
        pids): con «ok», el respaldo por el conector de procesos de lim-red (ctrescape.kernel_lineage_active) se calla."""
        lin = self.lin
        tracks = lin is not None and bool(getattr(lin, "loaded", {}).get("exec")) and \
            "containers" not in (getattr(lin, "why", None) or {})
        return {"ok": tracks, "contained": lin.contained()[:8192] if tracks else []}

    def _lin_counters(self) -> dict:
        lin = self.lin
        if lin is None:
            return {}
        try:
            return lin.counters()
        except Exception:  # noqa: BLE001
            return {}

    def _hold_op(self, req: dict) -> dict:
        """Del guardián (L1-8): marcar lo que va a retener ANTES del SIGSTOP, pedir su familia (lo que lanzó, aunque
        haya quedado huérfano) y soltar la marca."""
        lin = self.lin
        if lin is None:
            return {"ok": False, "why": self.lin_why or "no lineage"}
        try:
            if req.get("op") == "hold_mark":
                procs = [(int(p), 0) for p in list(req.get("pids") or [])[:4096] if isinstance(p, int) and p > 1]
                hid = lin.hold_mark(procs)
                if not hid:   # en un espacio de pids anidado: los pids de aquí no son los del núcleo
                    return {"ok": False, "why": lin.why.get("containers") or "nested"}
                return {"ok": True, "id": hid}
            hid = req.get("id")
            if not isinstance(hid, int):
                return {"ok": False, "why": "id"}
            if req.get("op") == "hold_family":
                return {"ok": True, "family": [[p, b_] for p, b_ in lin.hold_family(hid)][:4096]}
            lin.hold_clear(hid)
            return {"ok": True}
        except (OSError, ValueError) as e:
            return {"ok": False, "why": f"{type(e).__name__}"}

    def _start_fast(self) -> None:
        """Arranca el hilo arx-kcover, o lo vuelve a arrancar si terminó (lo llama también cada `sync`)."""
        from arx.modules import turns
        old = getattr(self, "kc_thread", None)
        if old is not None and old.is_alive():
            return
        self._kc_at = {"accounts": 0.0, "mounted": 0.0}
        t = threading.Thread(target=self._kc_loop, name="arx-kcover", daemon=True)
        try:
            t.start()
        except RuntimeError as err:   # sin sitio para un hilo: en la vuelta siguiente (mientras, sigue sin haberlo)
            vitals.swallowed("selfprotect.Keeper._start_fast", err)
            turns.failed("kcover", err)
            return
        self.kc_thread = t
        turns.essential("kcover", t)

    def _sync_kcover(self) -> None:
        """0.1.2 · cobertura-kernel (kguard): los ganchos y la política. Corre en el hilo arx-kcover cada 2 s (revisión
        0.1.2, O13: el parseo de BTF y el verificador no van en el hilo del gate que contesta a fanotify), y en el
        principal solo si no hay ese hilo (sin LSM bpf, o apagado). Quién administra y los discos montados los pone al
        día ese mismo hilo; lo que apuntan lo lee cada 200 ms (en reposo, una consulta a un array) y para al momento lo
        que toca; sus descriptores los protege el guardián de módulos."""
        with self.kc_sync_lock:
            self._sync_kcover_locked()

    def _sync_kcover_locked(self) -> None:
        from arx.modules import bpflsm, kguard
        st = kguard.settings(self.cfg)
        mode = "strict" if st["mode"] == "enforce" and st["strict"] else st["mode"]
        rank = {"off": 0, "observe": 1, "enforce": 2, "strict": 3}   # bloque 11: kernel.strict también es más duro
        prev = getattr(self, "kc_mode", None)
        if prev is not None and rank[mode] < rank[prev] and self.mod_unlocked_until <= time.time():
            # como el guardián de módulos: aflojarlo es abrir antes la ventana con una cuenta de Arx
            # (`arx protect modules unlock`); editar config.json como root no lo quita
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_kcover_config_refused", "want": mode})
            mode = prev
        self.kc_mode = mode
        if mode == "off":
            if self.kc is not None:
                kc, self.kc = self.kc, None
                kc.close()
            self.kc_why = tr("off in the configuration (kernel.guard)")
            self.kc_failed = False
            return
        if self.kc is not None and self.kc_wants_lineage(self.kc):
            # H14: se construyó sin el linaje (no había cargado aún) y ahora está: se rehace con él, la nueva antes de
            # soltar la vieja (sin hueco en lo que niega)
            old_kc = self.kc
            try:
                self.kc = kguard.KernelCover(maps=self._session_maps(), lineage=self.lin)
            except (OSError, ValueError) as e:
                self.kc = old_kc
                self.kc_lin_retry = time.monotonic()
                print(tr("⚠ gate: the kernel cover could not be rebuilt with the process lineage ({e})",
                         e=f"{type(e).__name__}: {str(e)[:200]}"), flush=True)
            else:
                old_kc.close()
                self._shield_refresh()
                self.kc_why = "; ".join(f"{k}: {v[:120]}" for k, v in self.kc.why.items()) or None
                at = getattr(self, "_kc_at", None)
                if isinstance(at, dict):
                    at["mounted"] = -1e9
                self._announce(tr("▸ gate: kernel cover (bpf-lsm): {hooks}", hooks=", ".join(sorted(self.kc.loaded))))
        if self.kc is None:
            ok, why = bpflsm.available()
            if not ok:
                self.kc_why = why
                self.kc_failed = False
                return
            maps = self._session_maps()
            if maps is None and getattr(self, "maps_why", None):
                self.kc_failed = True
                self.kc_why = tr("the session maps could not be created: {e}", e=self.maps_why)
                return
            if maps is None or not self.retry["kcover"].ready():
                return
            try:   # B4 (revisión): sin esperar al linaje (los demás ganchos, ya); si llega después, se rehace con él
                with self.creating():
                    self.kc = kguard.KernelCover(maps=maps, lineage=self.lin)
                self.kc_failed = False
                self.retry["kcover"].ok()
                self._shield_refresh()
                self.kc_why = "; ".join(f"{k}: {v[:120]}" for k, v in self.kc.why.items()) or None
                self._announce(tr("▸ gate: kernel cover (bpf-lsm): {hooks}", hooks=", ".join(sorted(self.kc.loaded))))
                nolu = sorted(h for h, m in self.kc.modes.items() if m == "nolu")
                if nolu:   # bloque 10: sin loginuid, esos ganchos solo apuntan; que se sepa
                    print(tr("⚠ gate: the kernel cover runs without the login session on this kernel ({hooks}): it "
                             "only records, it refuses nothing", hooks=", ".join(nolu)), flush=True)
            except (OSError, ValueError) as e:
                self.retry["kcover"].failed()
                self.kc_failed = True
                self.kc_why = f"{type(e).__name__}: {str(e)[:300]}"
                print(tr("⚠ gate: the kernel cover could not load ({e})", e=self.kc_why), flush=True)
                return
        try:
            self.kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS + kguard.STRICT_HOOKS if mode == "strict"
                               else kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS if mode == "enforce" else ())
        except OSError as e:
            self.kc_why = f"{type(e).__name__}: {str(e)[:200]}"
        self._sync_memlock()

    KC_LIN_RETRY_S = 300.0

    def kc_wants_lineage(self, kc) -> bool:
        """¿Hay que rehacer la cobertura con el linaje? Si se hizo sin él, el linaje ya está y el núcleo trae el gancho
        de credexec (un intento fallido se repite cada KC_LIN_RETRY_S)."""
        if self.lin is None or getattr(kc, "lineage", None) is not None or "credexec" in getattr(kc, "loaded", {}):
            return False
        if "credexec" not in (getattr(kc, "wants_lineage", None) or ()):
            return False   # no cargó por otra cosa (sin BTF de la tarea, sin sus mapas): el linaje no lo arregla
        return time.monotonic() - float(getattr(self, "kc_lin_retry", -1e9)) >= self.KC_LIN_RETRY_S

    def _shield_refresh(self) -> None:
        """0.1.2 · lim-kernel: las excepciones de kshield por ejecutable (runtimes, agentes, herramientas de disco y de
        eBPF, lo aprendido que mande el guardián), los resúmenes de los runtimes, el swap y los cgroups de Arx; y lo que
        se niega además a los servicios (--enforce con la base madura; /dev/mem sin CONFIG_STRICT_DEVMEM)."""
        kc = self.kc
        if kc is None or getattr(kc, "shield", None) is None:
            return
        from arx.modules import kshield
        if not getattr(kc.shield, "_rt_loaded", False):
            # verificación de dd5b203: los runtimes aprendidos antes de este arranque (refresh vuelve a comprobar cada
            # uno: el mismo fichero, de root, con su cadena de directorios de root)
            kc.shield._rt_loaded = True
            saved = config.read_json(config.state_dir() / RUNTIMES_STATE, None) or {}
            rt = saved.get("runtimes") if isinstance(saved, dict) else None
            if isinstance(rt, dict):
                kc.shield.learned_rt = {str(p): str(k) for p, k in list(rt.items())[:32]
                                        if isinstance(p, str) and isinstance(k, str)}
        try:
            kc.shield.refresh(getattr(self, "shield_learned", None), suid_pairs=getattr(self, "shield_pairs", None))
            kc.set_shield_flags(bool(getattr(self, "shield_strict", False)), kshield.strict_devmem() is False)
        except OSError as e:
            self.kc_why = f"{type(e).__name__}: {str(e)[:200]}"

    def set_kernel_state(self, sessions, marked, fcaps=None, admins=None, nonadmins=None, zfs=None, exempt=None,
                         strict_services=None, suid_pairs=None, tpm_origins=None, hibernated=None) -> None:
        """Del guardián (por el socket, solo arx.service): las sesiones que se hicieron root con un su/sudo/doas/pkexec
        autenticado (rutas de su cgroup de sesión), los procesos que escalaron sin razón, los programas con
        cap_setuid/cap_setgid de fichero aprendidos (bloque 7: el gate comprueba él mismo la capacidad en cada uno) y
        (gatefix) quién administra y quién no, por uid, calculado allí con `sudo -n -l -U`, que el gate no puede lanzar,
        y (gatefix3) los discos de los pools de ZFS, que allí dice `zpool`: el gate no lanza procesos. gatepin: y de los
        dueños de los ejecutables que pasan por el TPM, si la versión instalada la sirve un repositorio firmado (lo que
        diría `apt-cache policy`, provenance.tell_origins)."""
        if isinstance(tpm_origins, dict):
            self._tell_origins(tpm_origins)
        if isinstance(hibernated, bool):          # ¿ha hibernado este servidor alguna vez? (su diario: coreguard)
            self._core().told = hibernated
        if isinstance(zfs, list):
            devs = sorted({d for d in zfs[:256] if _zfs_dev_ok(d)})
            self.zfs_at = time.monotonic()   # caduca como lo de quién administra (kguard.TOLD_TTL_S sin noticias)
            if devs != self.zfs_devices:
                self.zfs_devices = devs
                at = getattr(self, "_kc_at", None)
                if isinstance(at, dict):
                    at["mounted"] = -1e9   # los discos montados, otra vez en la vuelta siguiente
        maps = self._session_maps()
        if maps is None:
            return
        if (admins is not None or nonadmins is not None) and getattr(self, "accounts", None) is not None:
            self.accounts.tell(admins if isinstance(admins, list) else [],
                               nonadmins if isinstance(nonadmins, list) else [])
        ids = set()
        for path in list(sessions or [])[:1024]:
            if isinstance(path, str) and re.fullmatch(r"user\.slice/user-\d+\.slice/[A-Za-z0-9@_.:-]+\.scope", path):
                try:
                    ids.add(os.stat(os.path.join(CGROUP_ROOT, path)).st_ino)
                except OSError:
                    continue
        try:
            maps.set_sessions(ids)
            maps.set_marked(int(p) for p in list(marked or [])[:4096] if isinstance(p, int))
            if fcaps is not None:
                from arx.modules import kguard
                paths = [p for p in list(fcaps)[:kguard.FCAPS_MAX] if isinstance(p, str)]
                maps.set_fcaps(kguard.fcap_keys(paths))
                if paths != getattr(self, "fcap_paths", None):
                    self.fcap_paths = paths
                    try:   # para el minuto 0 del próximo arranque: el gate vuelve a comprobar cada fichero al leerlo
                        config.write_json(config.state_dir() / FCAPS_STATE, {"paths": paths})
                    except OSError:
                        pass
        except OSError:
            pass
        # 0.1.2 · lim-kernel: lo aprendido (ruta → bits de kshield.X_*; el gate vuelve a comprobar cada fichero) y si
        # los servicios no aprendidos también se niegan (con --enforce y la base madura)
        changed = False
        if isinstance(exempt, dict):
            learned = {p: int(v) for p, v in list(exempt.items())[:256] if isinstance(p, str) and isinstance(v, int)}
            changed = learned != getattr(self, "shield_learned", None)
            self.shield_learned = learned
        if isinstance(strict_services, bool):
            changed = changed or strict_services != getattr(self, "shield_strict", False)
            self.shield_strict = strict_services
        if isinstance(suid_pairs, list):   # revisión de L1 (#9): pares (set-uid, biblioteca) aceptados
            pairs = [str(x) for x in suid_pairs[:256]]
            changed = changed or pairs != getattr(self, "shield_pairs", None)
            self.shield_pairs = pairs
        if changed:
            self._shield_refresh()
            self._core().at = None                # y en los programas del conjunto, en la vuelta siguiente

    def _zfs_now(self) -> list[str]:
        """Los discos de ZFS que dijo el guardián, si los dijo hace menos de kguard.TOLD_TTL_S (lo manda al menos cada
        minuto): un guardián parado no deja una lista vieja para siempre."""
        from arx.modules import kguard
        at = getattr(self, "zfs_at", None)
        if at is None or time.monotonic() - at > kguard.TOLD_TTL_S:
            return []
        return list(self.zfs_devices or [])

    def _kc_loop(self) -> None:
        """Cada 200 ms, los contadores del núcleo; si cambiaron, lo apuntado (parado si toca) como eventos del gate. Cada
        segundo, quién administra (y AL MOMENTO cada sesión nueva: inotify en user.slice y /run/systemd/users, y cada
        loginuid desconocido que sale en un registro); cada 2 s, cargar o poner al día la cobertura del núcleo (O13); los
        discos montados cada 30 s. Una vuelta que falla se cuenta y no deja sin decir lo que ya había leído (turns: la última que
        acabó bien)."""
        from arx.modules import kguard, turns
        watch = None
        while True:
            got, loads, err = [], [], None
            try:
                if watch is None:
                    watch = kguard.SliceWatch()
                fresh = watch.wait(kguard.POLL_S)   # O1: una sesión nueva, al momento (inotify), no en la vuelta siguiente
                now = time.monotonic()
                if fresh and getattr(self, "accounts", None) is not None:
                    self.accounts.seen |= fresh
                    self._kc_at["accounts"] = -1e9
                if now - self._kc_at.get("sync", -1e9) >= 2.0:
                    self._kc_at["sync"] = now
                    self._sync_kcover()
                    if self.kc is not None and self.kc.retry_pin_guard():
                        self.kc_why = "; ".join(f"{k}: {v[:120]}" for k, v in self.kc.why.items()) or None
                at, maps, kc = self._kc_at, self.maps, self.kc
                if maps is not None and now - at["accounts"] >= 1.0:
                    at["accounts"] = now
                    from arx.modules import kcover
                    sig = kcover.pkgdb_signature()
                    if getattr(self, "fcap_paths", None):
                        # O7: al terminar una transacción de dpkg/rpm, el inodo nuevo de cada fcap entra ya, no a los
                        # 60-90 s del barrido del guardián. L1-7: cada segundo (la clave lleva el ctime: un chmod o un
                        # enlace de root la cambia y, comprobada otra vez la capacidad, vuelve a valer al momento)
                        maps.set_fcaps(kguard.fcap_keys(self.fcap_paths))
                    # revisión de L1 (#3): las excepciones de kshield, al momento si cambió la base de paquetes o se
                    # actualizó un runtime conocido (antes, hasta 30 s sin poder arrancar contenedores)
                    shield = getattr(kc, "shield", None) if kc is not None else None
                    if shield is not None and (sig != at.get("pkgdb_shield") or shield.stale()):
                        at["pkgdb_shield"] = sig
                        self._shield_refresh()
                    at["pkgdb"] = sig
                    admins_, nonadmins, changed = self.accounts.refresh()
                    if changed or not getattr(self, "_accounts_set", False):
                        maps.set_accounts(admins_, nonadmins, getattr(self.accounts, "last_slices", None))
                        self._accounts_set = True
                for step in (self._lineage_tick, self._peek_readers):
                    try:
                        step()
                    except Exception as _err:  # noqa: BLE001 - lo del núcleo se lee igual
                        err = _err
                if kc is not None:
                    if now - at["mounted"] >= 30.0:
                        at["mounted"] = now
                        kc.set_mounted(kguard.mounted_devs(zfs_devices=self._zfs_now()))
                        kc.set_sensitive_gids(kguard.sensitive_gids())   # un grupo docker que aparece (punto 3)
                        self._valuable_sync(kc)
                        self._shield_refresh()
                        self._shield_verify(kc, now)
                    seq = kc.seq()
                    if seq != kc.last_seq:
                        kc.last_seq = seq
                        for ev in kc.drain():
                            try:
                                if not self._core().tells(ev):
                                    got.append(kguard.act(ev))
                            except Exception as _err:  # noqa: BLE001 - uno que no se pudo completar se dice como vino
                                vitals.swallowed("selfprotect.Keeper._kc_loop", _err)
                                got.append(ev)
                        me = os.getpid()
                        for ev in got:   # H14: lo del propio gate (el canario de credforge cada 10 min) se dice suyo
                            if ev.get("pid") == me:   # aquí, vivo: si el gate se reinicia antes de que el guardián
                                ev["own"] = True      # lo lea, su pid ya no estaría entre los de Arx
                        self._learn_self_clones(kc, got)
                    self._classify_root(kc)
                    self._valuable_tick(kc)
                mg = self.mg
                if mg is not None and mg.bpf_loads:   # H11: una carga de BPF no espera a los 2 s del repaso
                    mseq = mg.seq()
                    if mseq != mg.last_seq:
                        mg.last_seq = mseq
                        loads = mg.loads()
            except Exception as _err:  # noqa: BLE001 - este hilo nunca tumba el gate
                err = _err
            try:
                self._kc_tell(got, loads)
            except Exception as _err:  # noqa: BLE001
                err = err or _err
            if err is None:
                turns.mark("kcover")
                continue
            vitals.swallowed("selfprotect.Keeper._kc_loop", err)
            turns.failed("kcover", err)
            time.sleep(kguard.POLL_S)   # lo que falla podía ser la espera

    def _kc_tell(self, got: list[dict], loads: list[dict]) -> None:
        """Lo que apuntó el núcleo, como eventos del gate: uno que no se pueda contar no se lleva a los demás."""
        unknown = {e.get("loginuid") for e in got + loads if e.get("class") == "unknown"} - {None}
        if unknown and getattr(self, "accounts", None) is not None:
            self.accounts.seen |= unknown   # se comprueban en la vuelta siguiente: lo que venga después ya se sabe
        try:
            self._own_managers(loads)
            with self.lock:
                self._count_session_probes(loads)
        except Exception as _err:  # noqa: BLE001 - sin saber de qué gestor son, se dicen igual
            vitals.swallowed("selfprotect.Keeper._kc_tell", _err)
        rows = [{"at": time.time(), "action": "kcover", **ev} for ev in got]
        for a in loads:
            row = {"at": time.time(), "action": "kernel_code", **a}
            try:
                who = a.get("loginuid") if a.get("loginuid") is not None else a.get("uid")
                row.update(exe=_asker_exe(a), user=_user(who))
            except Exception as _err:  # noqa: BLE001 - sin saber quién, se dice igual
                vitals.swallowed("selfprotect.Keeper._kc_tell", _err)
            rows.append(row)
        if rows:
            with self.lock:
                self.events += rows

    def _peek_readers(self) -> None:
        """Lo que el núcleo apuntó y aún no se ha mirado: qué programa es, sin sacar nada del mapa. Lo ya visto se queda
        como se vio."""
        from arx.modules import secretreads
        rl = getattr(self, "rl", None)
        if rl is None:
            return
        try:
            there = rl.peek()
        except OSError:
            return
        known = self.__dict__.setdefault("_readers", {})
        for k in [k for k in there if k not in known][:READERS_MAX]:
            known.setdefault(k, (time.monotonic(), secretreads.look(there[k], getattr(rl, "scripts", None))))

    def _who_tried(self, tried: list[dict]) -> list[dict]:
        """Los intentos de abrir lo guardado, cada uno con quien lo hizo según el núcleo (readerlog). Un proceso que hizo
        exec entre dos intentos son dos programas: un evento por cada uno. Lo que el núcleo no apuntó va sin decir de
        quién es, aunque el proceso siga ahí."""
        from arx.modules import readerlog, secretreads
        now, wall = time.monotonic(), time.time()
        try:
            got = self.rl.take() if getattr(self, "rl", None) is not None else {}
        except OSError:
            got = {}
        # se apunta antes de negar: puede quedar algo cuyo intento sale en el repaso siguiente
        left = list(getattr(self, "_reads_left", None) or ()) + [(now, k, r) for k, r in got.items()]
        known = self.__dict__.setdefault("_readers", {})
        codes = tuple(getattr(self, "totp_inode", None) or ())[1:]
        names = getattr(self, "_key_names", None) or {}
        out = []
        for a in tried:
            base = {"at": wall, "action": "self_denied", "sender": a["sender"], "uid": a.get("uid"), "sig": a["sig"]}
            n = a["n"]
            for _at, k, r in left:
                if r["pid"] != a["sender"] or not r["n"] or not n:
                    continue
                part = min(n, r["n"])
                n, r["n"] = n - part, r["n"] - part
                if k not in known:
                    known[k] = (now, secretreads.look(r, getattr(self.rl, "scripts", None)))
                out.append({**base, "comm": r["comm"], "exe": None, **known[k][1], "n": part, "target": r["ino"],
                            "codes": r["class"] == readerlog.CODES, "file": names.get(r["ino"]),
                            "tried": wall - max(0.0, now - r["ktime"] / 1e9)})
            if n:
                out.append({**base, "comm": a.get("comm") or _comm(a["sender"]), "exe": _exe(a["sender"]), "n": n,
                            "target": a["target"], "codes": (a["target"],) == codes, "file": names.get(a["target"])})
        self._reads_left = [x for x in left if x[2]["n"] and now - x[0] < READS_KEEP_S]
        held = {k for _at, k, _r in self._reads_left}
        self._readers = {k: v for k, v in sorted(known.items(), key=lambda kv: -kv[1][0])[:readerlog.KEEP]
                         if k in held or now - v[0] < READS_KEEP_S}
        return out

    def _unread(self) -> dict[str, str]:
        """Lo que este núcleo no deja apuntar de quién hizo algo, con su porqué (kernel_shield_degraded y arx doctor)."""
        out = {}
        if getattr(getattr(self, "mg", None), "who_why", None):
            out["bpf_load_who"] = str(self.mg.who_why)
        if getattr(self, "rl_why", None) and self.sg is not None:
            out["secret_reader_who"] = str(self.rl_why)
        return out

    def _own_managers(self, loads: list[dict]) -> None:
        """De las preguntas que parecen del gestor de una sesión (modguard.session_manager), cuáles hizo un proceso que
        lanzó el PID 1 (el linaje: quién hizo el fork, no quién es su padre ahora) → `born`. Las demás las mira el
        guardián con systemd (modguard.unit_main)."""
        lin = getattr(self, "lin", None)
        for a in loads:
            if a.get("manager"):
                a["born"] = bool(lin is not None and lin.born_of_init(a["pid"], a.get("birth") or 0))

    def _count_session_probes(self, loads: list[dict]) -> None:
        """Las preguntas al núcleo de los gestores de sesión (modguard.session_manager): sin aviso, y contadas aquí. Las de
        uno que pregunta más de lo que toca (modguard.PROBES_MAX por hora) llevan `many`, y se dicen."""
        from arx.modules import modguard
        now, seen = time.monotonic(), self.__dict__.setdefault("_probes", {})      # (pid, nacimiento) → [desde, cuántas]
        for a in loads:
            if not a.get("manager"):
                continue
            k, n = (a.get("pid"), a.get("birth")), int(a.get("n") or 1)
            r = seen.pop(k, None)
            if r is None or not 0 <= now - r[0] < modguard.PROBES_WINDOW_S:
                r = [now, 0]
            seen[k] = r = [r[0], r[1] + n]
            if r[1] > modguard.PROBES_MAX:
                a["many"] = True
            else:
                self.session_probes = int(getattr(self, "session_probes", 0) or 0) + n
        while len(seen) > 256:
            seen.pop(next(iter(seen)))

    def _bind_owner(self, proto, port, any_age: bool = False) -> dict:
        from arx.modules import bindtrace
        if self.bt is None:
            return {"ok": False, "why": self.bt_why}
        try:
            rec = self.bt.owner(str(proto), int(port), fresh_s=float("inf") if any_age else bindtrace.FRESH_S)
        except (TypeError, ValueError):
            return {"ok": False, "why": "bad request"}
        if rec is None:
            return {"ok": True, "owner": None}
        rec = bindtrace.describe(rec)
        rec["arx"] = rec["pid"] in arx_procs()
        rec["user"] = _user(rec["session_uid"] if rec.get("session_uid") is not None else rec.get("uid"))
        return {"ok": True, "owner": rec}

    def _sync_identity(self) -> set[tuple[int, int]]:
        """Quién es Arx, ya, en lo que el gate tiene en el núcleo (kshield), y este gate siempre. Devuelve la identidad, para
        modguard."""
        from arx.modules import kshield
        ids = known_identity()
        kshield.know_arx(self._mine(ids))
        self.own_links().tidy()
        return ids

    def own_links(self):
        """Los enlaces de ownmark del guardián, sujetos también aquí (ownmark.LinkHold)."""
        from arx.modules import ownmark
        return self.__dict__.setdefault("_own_links", ownmark.LinkHold())

    def _take_own_links(self, pid: int, own: dict) -> None:
        """Los que acaba de enganchar el guardián, en lugar de los del anterior: solo enlaces que él tiene abiertos, en el
        cgroup en el que corre."""
        from arx.modules import modguard, ownmark
        self.own_sockets = {"active": own.get("active") is True, "why": str(own.get("why") or "")[:200] or None}
        ids = own.get("links")
        cg = _proc_cgroup(pid)
        if not isinstance(ids, list) or not ids or not cg:
            return
        with self.creating():
            self.own_links().take(ids, os.path.join(ownmark.CGROUP_FS, cg.lstrip("/")),
                                  {i for cls, i in modguard.objects_of(pid) if cls == modguard.OBJ_LINK})

    GUARD_HOLD_S = 10.0    # lo que el gate sujeta los ids de los mapas mientras el guardián crea los suyos, como mucho

    def _greet_guardian(self, pid, req: dict | None = None) -> dict:
        """El guardián se presenta (al arrancar y antes de lo que el núcleo solo deja hacer a Arx): comprobado aquí mismo,
        entra en los mapas del gate sin esperar al repaso. `arxid`: ya está. `creating`: va a crear objetos BPF (True: hasta
        que termine, ningún mapa se da por su id a otro, como en Keeper.creating) o ya los creó (False: sus ids, entre los
        de Arx). `own`: sus enlaces de ownmark (_take_own_links). `launched`: lo que tiene en marcha en su slice de
        mantenimiento; la respuesta trae lo que hay apuntado, también de un guardián anterior."""
        from arx.modules import kshield
        req = req or {}
        creating = req.get("creating")
        st = _stat(pid) if pid is not None else None
        if not st or not (is_service_now(pid) or (pid, st[1]) in known_identity()):
            return {"ok": False, "why": "guardian", "arxid": False}
        if isinstance(req.get("launched"), list):
            note_launched(req["launched"])
        if isinstance(req.get("own"), dict):
            self._take_own_links(pid, req["own"])
        ids = self._sync_identity()
        if creating is True:
            self._guardian_hold(True)
        elif creating is False:
            if self.mg is not None:
                self.mg.forget_extra()            # lo que tiene abierto ahora, no lo de hace unos segundos
            self._sync_modules(ids)
            self._guardian_hold(False)
        elif "own" not in req and "launched" not in req:
            self._sync_modules(ids)               # se presenta: también entre quienes piden los objetos de Arx por su id
        return {"ok": True, "arxid": (pid, st[1]) in ids and kshield.knows_arx(pid, st[1]) and self._in_set(pid, st[1]),
                "launched": launched()}

    GREET_WAIT_S = 10.0

    def _in_set(self, pid: int, start: int) -> bool:
        """¿Está ya ese guardián en el conjunto fijado, cuyos programas miran también quién lee la memoria del núcleo? Se
        registra en la vuelta siguiente; pasado GREET_WAIT_S, no se le hace esperar más."""
        from arx.modules import bpflsm
        sec = getattr(self, "sec", None)
        if sec is None or getattr(sec, "fds", {}).get("l_core") is None or (pid, bpflsm.ROLE_GUARD, start) in (sec.who or ()):
            return True
        who, since = self.__dict__.setdefault("_greeted", (None, 0.0))
        if who != (pid, start):
            self._greeted = ((pid, start), time.monotonic())
            return False
        return time.monotonic() - since > self.GREET_WAIT_S

    def _guardian_hold(self, on: bool | None) -> None:
        """Sujeta (True), suelta (False) o, en cada repaso (None), suelta si el guardián no dijo que terminó."""
        lock = self.__dict__.setdefault("_guard_hold_lock", threading.Lock())
        with lock:
            held = getattr(self, "_guard_hold", None)
            if on is True:
                if held is None:
                    held = (self.creating(), 0.0)
                    held[0].__enter__()
                self._guard_hold = (held[0], time.monotonic() + self.GUARD_HOLD_S)
            elif held is not None and (on is False or time.monotonic() >= held[1]):
                self._guard_hold = None
                held[0].__exit__(None, None, None)

    def _guardian_objects(self) -> set[tuple[int, int]]:
        """(clase, id) de los objetos BPF que tiene abiertos el guardián comprobado, leídos de su /proc."""
        from arx.modules import modguard
        pid = known_main("arx.service")
        return modguard.objects_of(pid) if pid is not None else set()

    def _sync_modules(self, ids: set[tuple[int, int]] | None = None) -> None:
        """El guardián de módulos: nadie mete código en el kernel desde una sesión sin tu palabra, y nadie fuera de Arx
        pide los programas de Arx por su id. Independiente de `protect` (es defensa, no autoprotección)."""
        from arx.modules import bpflsm, modguard
        self._window_resumed()
        self._sync_memlock()
        self._core_window()
        mode = modguard.settings(self.cfg)["guard"]
        rank = {"off": 0, "observe": 1, "enforce": 2}
        prev = getattr(self, "mg_mode", None)
        if prev is not None and rank[mode] < rank[prev] and self.mod_unlocked_until <= time.time():
            # aflojarlo es `arx protect modules guard …`, que abre antes la ventana con tu palabra; editar
            # config.json como root no lo quita
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_modules_config_refused", "want": mode})
            mode = prev
        self.mg_mode = mode
        if mode == "off":
            if self.mg is not None:
                self.mg.close()
                self.mg = None
            self.mg_why = tr("off in the configuration (modules.guard)")
            return
        if self.mg is None:
            ok, why = bpflsm.available()
            if not ok:
                self.mg_why = why
                return
            if not self.retry["modguard"].ready():
                return
            try:
                self._new_modguard(ids)
                self.retry["modguard"].ok()
                self.mg_why = None
                self._mg_told = False      # se dice cuando el núcleo ya lo tiene puesto (abajo)
            except (OSError, ValueError) as e:
                self.retry["modguard"].failed()
                self.mg_why = f"{type(e).__name__}: {str(e)[:300]}"
                print(tr("⚠ gate: the module guard could not load ({e})", e=self.mg_why), flush=True)
                return
        from arx.modules.selfprofile import section
        try:
            until, mw = self.mod_unlocked_until, self.__dict__.get("mod_window") or {}
            kexec = bool(settings(self.cfg)["enabled"] or self.sg is not None)
            with section("modules.kdump"):
                try:
                    self._sync_kdump(mode, kexec)
                except Exception as e:  # noqa: BLE001 - sin reconocerlo, kdump pide la ventana; lo demás sigue
                    self.kdump_why = f"{type(e).__name__}: {str(e)[:200]}"
                    vitals.swallowed("selfprotect.Keeper._sync_modules", e)
            with section("modules.set"):
                # 0.1.2: con la autoprotección puesta, kexec pide la ventana a todos, también a un servicio; y la
                # ventana es de la sesión que la abrió
                self.mg.set(mode == "enforce", modguard.user_slice_id(),
                            time.monotonic_ns() + int((until - time.time()) * 1e9) if until > time.time() else 0,
                            kexec=kexec, kmem=kexec, kdump=kexec and self._kdump_free(),
                            session=(mw.get("loginuid"), mw.get("ses")) if mw else None)
            with section("modules.procs"):
                self.mg.protect(self._mine(ids))
            with section("modules.fds"):
                fds = self._arx_fds()
            with section("modules.ids"):
                self.mg.protect_ids(fds, extra=self._guardian_objects)
            with section("modules.publish"):
                _publish_ids(self.mg.prog_ids)     # solo los de programas: check_bpf enumera programas
            if not getattr(self, "_mg_told", True):
                self._mg_told = True
                self._announce(_modguard_loaded_text(self.mg))
        except OSError as e:
            self.mg_why = f"{type(e).__name__}: {str(e)[:200]}"

    # ── la memoria del núcleo, con la autoprotección puesta: con la ventana de módulos, para cualquier sesión ──
    def memlock(self) -> bool:
        """¿Pide leer la memoria del núcleo (e hibernar) la ventana? Con la autoprotección puesta y kernel.guard en
        «enforce»."""
        from arx.modules import kguard
        return bool(settings(self.cfg)["enabled"] or self.sg is not None) and kguard.settings(self.cfg)["mode"] == "enforce"

    def _sync_memlock(self) -> None:
        from arx.modules import modguard
        kc = self.__dict__.get("kc")
        if kc is None or not hasattr(kc, "set_lock"):
            return
        until, mw = self.mod_unlocked_until, self.__dict__.get("mod_window") or {}
        left = until - time.time()
        try:
            kc.set_lock(self.memlock(), time.monotonic_ns() + int(left * 1e9) if left > 0 else 0,
                        (mw.get("loginuid"), mw.get("ses")) if mw else None, modguard.user_slice_id(),
                        hibernates=self._core().hibernates())
        except OSError as e:
            self.kc_why = f"{type(e).__name__}: {str(e)[:200]}"

    def _window_resumed(self) -> None:
        """El servidor durmió (suspendido o hibernado) con la ventana de módulos abierta: al volver, se cierra."""
        was, now = self.__dict__.get("susp_seen"), _suspended()
        self.susp_seen = now
        if was is None or now - was < RESUMED_S or self.mod_unlocked_until <= time.time():
            return
        self.mod_unlocked_until = time.time()
        self.mod_window = self._mod_unlocked_by = None
        self._event("self_modules_resumed", slept=round(now - was))

    # ── el kernel de volcado del kdump de la distribución (kdumpid) y lo que deja una ventana al cerrarse ──
    def kdump_turn(self) -> bool:
        """¿Queda la vez de este arranque? El kernel de volcado del kdump de la distribución pasa sin ventana una vez
        por arranque de verdad: lo dice un ancla del conjunto fijado, que dura lo que el núcleo. Sin conjunto, no."""
        from arx.modules import bpflsm, modguard
        if self.__dict__.get("kdump_spent") or self.__dict__.get("sec") is None:
            return False
        if self.sec.fds.get("anchors") is None:          # un conjunto de antes, sin anclas: que no haya ya uno cargado
            return modguard.crash_kernel()[0] is False
        try:
            return not any(k[0] == bpflsm.ANCHOR_KDUMP for k in self.sec.anchors())
        except OSError:
            return False

    def _kdump_free(self) -> bool:
        """La vez de este arranque, si queda. Con un kernel de volcado ya cargado, que nadie apuntó, esa fue: cargó antes
        de que el gate mirase."""
        from arx.modules import modguard
        turn = self.kdump_turn()
        if turn and modguard.crash_kernel()[0]:
            self.kdump_done()
            return False
        return turn

    def kdump_left(self) -> bool | None:
        """kdump_turn para quien comprueba, que puede empezar antes: None mientras no se sabe (aún sin el conjunto fijado)
        o el núcleo no lo tiene dicho."""
        if self.__dict__.get("sec") is None and not self.__dict__.get("kdump_spent"):
            return None
        turn = self.kdump_turn()
        return None if turn and not getattr(self.mg, "kdump_left", False) else turn

    def kdump_mark(self) -> bytes | bool | None:
        """Lo último que cargó el kdump de la distribución en este arranque (kdumpid.Watch); ceros si no se vio qué era,
        None si no ha cargado y False si ahora no se puede saber."""
        from arx.modules import bpflsm
        try:
            got = [v[1] for k, v in (self.sec.anchors() if self.sec is not None else {}).items()
                   if k[0] == bpflsm.ANCHOR_KDUMP]
        except OSError as e:
            vitals.swallowed("selfprotect.Keeper.kdump_mark", e)
            return False
        return got[0] if got else self.__dict__.get("kdump_last")

    def kdump_done(self, mark: bytes | None = None) -> None:
        """Ya cargó el suyo: la vez de este arranque queda gastada, y qué cargó, también para el gate siguiente. Sin `mark`
        (no se vio qué era), lo que ya esté apuntado se queda, se pueda leer ahora o no."""
        from arx.modules import bpflsm
        with _KDUMP_LOCK:
            self.kdump_spent = time.time()
            if mark is not None or not self.__dict__.get("kdump_last"):
                self.kdump_last = mark or bytes(32)
            try:
                if self.sec is not None:
                    self.sec.anchor_put(bpflsm.ANCHOR_KDUMP, 0, 0, self.kdump_spent, self.kdump_last, new=mark is None)
            except OSError as e:
                vitals.swallowed("selfprotect.Keeper.kdump_done", e)

    def kdump_restart(self, unit: str) -> bool:
        """Ya se puede comprobar lo que carga su servicio: que lo cargue. Si ya hay uno cargado, el servidor se apaga o
        alguien paró el servicio, no hace falta. False si systemd no aceptó el trabajo."""
        from arx import sdbus
        from arx.modules import modguard
        if modguard.crash_kernel()[0] is not False or shutting_down() is not False or \
                (sdbus.show(unit, ("ActiveState",)) or {}).get("ActiveState") == "inactive":
            return True
        return sdbus.restart_unit(unit)

    def kdump_unproven(self, unit: str, pid: int, pkgs: str, why: str = "unsigned") -> None:
        """No se pudo comprobar: se dice como lo que es, una carga negada y nada cargado."""
        self.crash_down = None
        self._event("kernel_code", kind="kdump", decision="denied", pid=pid, exe=None, uid=0, n=1, comm="kexec",
                    unit=unit, why_not=why, what=pkgs)

    def _keep_kdump(self, sets) -> None:
        """Un conjunto nuevo en el mismo arranque (tras una salida con permiso): lo del kdump sigue apuntado en él."""
        from arx.modules import bpflsm
        if not sets:
            return
        try:
            entries = bpflsm.anchor_entries()
            if entries is None:                          # sin saberlo, la vez del arranque se da por gastada
                self.kdump_done()
            for e in entries or []:
                if e["kind"] == bpflsm.ANCHOR_KDUMP and e["set"] != self.sec.path:
                    self.sec.anchor_put(e["kind"], e["aux"], e["id"], e["at"], e["digest"])
        except OSError as e:
            self.kdump_spent = time.time()
            vitals.swallowed("selfprotect.Keeper._keep_kdump", e)

    def kdump_window(self) -> tuple | None:
        """(cuenta, loginuid, sesión) de la ventana de módulos abierta, o None."""
        if self.mod_unlocked_until <= time.time():
            return None
        w = self.__dict__.get("mod_window") or {}
        return w.get("account"), w.get("loginuid"), w.get("ses")

    def kdump_box(self) -> dict | bool | None:
        """Lo avalado del kdump ({known, conf}) del estado sellado; {} si aún no hay nada (la primera vez), None mientras
        el estado está sin comprobar (el TPM no contesta aún), False si no se puede comprobar."""
        if getattr(self, "_auth_recheck", None) is not None:
            return None
        box = self.auth.get("kdump")
        return box if isinstance(box, dict) and box else False if getattr(self, "_state_unverified", False) else {}

    def kdump_save(self, box: dict) -> None:
        with self.state_lock:
            self.auth["kdump"] = box
        self._persist_auth()

    def _kdump_exes(self, mg, keys: set) -> None:
        if keys != getattr(mg, "exe_keys", set()):
            mg.kexec_exe(keys)
            mg.exe_keys = keys

    def kdump_grant(self, pid: int, ticks: int, until_ns: int, kernel, initrd, window: bool, exes: set) -> None:
        """`exes`: el kexec del paquete, por si el núcleo aún no lo sabe (recién arrancado, o recién actualizado)."""
        mg = self.mg
        if mg is None:
            raise OSError("no module guard")
        self._kdump_exes(mg, exes)
        mg.kdump_allow(pid, ticks, until_ns, kernel, initrd, window)

    def kdump_drop(self, pid: int, ticks: int) -> None:
        mg = self.mg
        if mg is not None:
            mg.kdump_forget(pid, ticks)

    def kdump_event(self, action: str, **extra) -> None:
        self._event(action, **extra)

    def _sync_kdump(self, mode: str, kexec: bool) -> None:
        """Quien reconoce al kdump de la distribución, mientras haga falta: con la autoprotección puesta (`kexec`) y
        memoria reservada para un kernel de volcado. Y lo que se mira de los dos kernels preparados."""
        from arx.modules import kdumpid
        kd = self.__dict__.get("kd")
        want = mode == "enforce" and kexec and self.mg.kdump_ready
        if kd is not None and (not want or kd.stop_ev.is_set()):
            kd.stop()
            self.kdump_why = kd.why
            self.kd = kd = None
        if want and kd is None and self.retry["kdump"].ready() and kdumpid.present():
            kd = kdumpid.Watch(self)
            if kd.start():
                self.kd, self.kdump_why = kd, None
                self.retry["kdump"].ok()
            else:
                self.kdump_why, kd = kd.why, None
                self.retry["kdump"].failed()
        self._kdump_exes(self.mg, set(kd.exes.values()) if kd is not None else set())
        self._crash_kernel_gone()
        self._kernel_before()
        self._window_kernel()

    def _crash_kernel_gone(self) -> None:
        """El kernel de volcado que había y ya no: lo que contó modguard, con quien lo hizo, o lo que se ve aquí (con
        kexec_file_load no pasa por ningún gancho). Reiniciar el servicio de kdump lo descarga y lo carga: se espera a ver
        cómo queda, y con lo que tarda ese servicio, o la firma de sus paquetes nuevos, si está en ello."""
        from arx.modules import modguard
        down, now = self.__dict__.get("crash_down"), time.monotonic()      # antes de mirar cómo está
        loaded = modguard.crash_kernel()[0]
        was, self.crash_was = self.__dict__.get("crash_was"), loaded
        if down is None and was and loaded is False and now - self.__dict__.get("crash_told", -1e9) > 3 * CRASH_GONE_S:
            down = self.crash_down = {"at": now, "event": {
                "at": time.time(), "action": "kernel_code", "kind": "kdump_unload", "decision": "allowed", "pid": None,
                "exe": None, "uid": None, "n": 1, "comm": "kexec", "unit": None}}
        if down is None or now - down["at"] < (1.0 if loaded else CRASH_GONE_S) or shutting_down() is not False:
            return                          # si el apagado se cancela, se dice entonces
        if not loaded and self._kdump_coming(now - down["at"], down["event"]):
            return
        self.crash_down = None
        if not loaded:
            self.crash_told = now
        extra = {"window": "open"} if self.kdump_window() else {"window": "again"} if loaded else {}
        with self.lock:
            self.events.append({**down["event"], **extra})

    def _kdump_coming(self, waited: float, event: dict) -> bool:
        """¿Lo va a cargar otra vez su servicio, que es quien lo descargó? Está arrancando, o Arx comprueba la firma de sus
        paquetes."""
        from arx import sdbus
        from arx.modules import kdumpid
        if event.get("pid") is not None and event.get("unit") not in ("", *kdumpid.UNITS):
            return False
        if waited >= KDUMP_RELOAD_S:
            return False
        kd = self.__dict__.get("kd")
        if kd is not None and kd.coming():
            return True
        got = sdbus.show_many(kdumpid.UNITS, ("ActiveState",)) or {}
        return any((v or {}).get("ActiveState") in ("activating", "deactivating", "reloading") for v in got.values())

    def _window_opened(self, req: dict, pid) -> dict:
        """Lo que se hace al abrir la ventana de módulos: de qué sesión es, qué había cargado y qué se pidió."""
        from arx.modules import kdumpid, modguard
        ident = _session_of(pid, self._peer_pidfd_of(pid) if hasattr(self, "_peer_pidfd_of") else None)
        name = self.__dict__.get("_mod_unlocked_by")
        self.mod_window = {"account": name, "loginuid": ident[0], "ses": ident[1],
                           **_session_anchor(pid, ident[1])} if ident else None
        self.kexec_before = modguard._first_line(modguard.KEXEC_LOADED) == "1"
        self.kexec_keep, self.kexec_open = bool(req.get("keep_kexec")), True
        kd = self.__dict__.get("kd")
        if kd is not None:
            kd.ask("opened")
        out = {"session": bool(ident)}
        if req.get("kdump"):
            if kd is not None:
                kd.ask("accept")
            elif kdumpid.present():                 # quien lo mira no está: se avala igual, sin hacer esperar a nadie
                threading.Thread(target=kdumpid.Watch(self).accept, name="arx-kdump-accept", daemon=True).start()
            out["kdump"] = kd is not None or kdumpid.present()
        return out

    def _kexec_context(self, a: dict, first: float | None = None) -> dict | None:
        """Lo que el gate sabe de esa carga y el núcleo no: qué comprobó kdumpid, y de quién era la ventana. None para el
        kernel de volcado descargado sin ventana: lo dice _crash_kernel_gone cuando se ve cómo queda. `first`: cuándo lo
        decidió el núcleo por primera vez, en el reloj de time.monotonic."""
        from arx.modules import kdumpid
        out: dict = {}
        if a["kind"] == "kdump_unload":
            if self.kdump_window():
                out["window"] = "open"
            elif shutting_down() is not False:
                out["shutdown"] = True
            else:
                return None
            self.crash_told, self.crash_down = time.monotonic(), None
            return out
        kd = self.__dict__.get("kd")
        if a["kind"] != "module" and kd is not None:
            known = kd.explain(int(a["pid"]))
            if a["kind"] == "kdump" and a.get("decision") == "denied" and a.get("unit") in kdumpid.UNITS and \
                    kd.early(a, known.get("why_not"), first):
                known = {"why_not": "early", "what": ""}
            out = {"kdump_unit": known["unit"], "kdump_exe": known["exe"], "kernel": known["kernel"],
                   "initrd": known["initrd"]} if "unit" in known else known
        if a.get("window") == "other" and not self.__dict__.get("mod_window"):
            out["window"] = "none"
        return out

    def _kernel_before(self) -> None:
        """Una vez, al empezar a mirar: un kernel para kexec que ya estaba cargado se dice (lo que se carga después pasa
        por el núcleo, con quien lo hizo)."""
        from arx.modules import modguard
        if self.__dict__.get("kexec_looked"):
            return
        there = modguard._first_line(modguard.KEXEC_LOADED) == "1" and not self.__dict__.get("kexec_open")
        if there and shutting_down() is not False:
            return                          # el que carga el propio apagado; si se cancela, se mira entonces
        self.kexec_looked = True
        if there:
            self._event("self_kexec_left", before=True)

    def _window_kernel(self) -> None:
        """Al cerrarse la ventana de módulos: un kernel para kexec cargado en ella no se queda preparado (lo descarga el
        guardián, que puede), salvo que se pidiera dejarlo o el servidor se esté reiniciando con él."""
        from arx.modules import modguard
        if not self.__dict__.get("kexec_open") or self.mod_unlocked_until > time.time():
            return
        left = not self.kexec_before and modguard._first_line(modguard.KEXEC_LOADED) == "1"
        if left and shutting_down() is not False:
            return                          # se está reiniciando con él; si se cancela, se mira otra vez
        self.kexec_open = False
        if (kd := self.__dict__.get("kd")) is not None:
            kd.ask("closed")
        if left:
            self._event("self_kexec_left", keep=bool(self.kexec_keep))

    @staticmethod
    def _mine(ids=None) -> set[tuple[int, int]]:
        """Quién puede pedir por su id los objetos que crea este gate: la identidad de Arx y él mismo, que los creó."""
        st = _stat(os.getpid())
        return set(known_identity() if ids is None else ids) | ({(os.getpid(), st[1])} if st else set())

    def _new_modguard(self, ids=None) -> None:
        """Revisión Z2: el guardián de módulos nace guardado. Uno provisional (sin los mapas de sesión), con la clave
        (mapa, 0) puesta, no da ningún mapa por su id a quien no es Arx mientras se crean los mapas de sesión y el de
        verdad; este apunta sus ids y los de Arx antes de que el provisional se vaya. Lo que alguien pidiera antes era del
        provisional, y muere con él."""
        from arx.modules import modguard
        arx = self._mine(ids)
        boot = None
        try:   # revisión gatepin (L7): sus «ids» y «procs» nacen llenos y congelados (ver ModGuard, provisional)
            boot = modguard.ModGuard(maps=None, provisional=arx)
        except (OSError, ValueError) as e:
            boot = None
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_modguard_provisional", "why": str(e)[:120]})
        lock = self.__dict__.setdefault("_hold_lock", threading.Lock())
        try:
            mg = modguard.ModGuard(maps=self._session_maps())
            with lock:
                self.mg = mg
                mg.protect(arx)
                mg.protect_ids(self._arx_fds(), extra=self._guardian_objects)
                if getattr(self, "_holds", 0):
                    mg.hold()                     # una creación en curso (Keeper.creating) sigue guardada
        finally:
            if boot is not None:
                if self.mg is not None:
                    boot.ids = set(self.mg.ids)
                    try:
                        got = boot.hold_attempts()
                    except OSError:
                        got = []
                    if got:
                        with self.lock:
                            self.held_attempts = getattr(self, "held_attempts", []) + got
                boot.close()

    def _arx_fds(self) -> list[int]:
        """Los descriptores de los objetos BPF de Arx en este proceso (los que el guardián de módulos no da por id)."""
        fds = (self.mg.own_fds() if self.mg is not None else []) + (list(self.sg.fds) if self.sg is not None else []) \
            + (self.bt.own_fds() if self.bt is not None else []) + \
            (self.kc.own_fds() if self.kc is not None else []) + \
            (self.lin.own_fds() if getattr(self, "lin", None) is not None else []) + \
            (self.rl.own_fds() if getattr(self, "rl", None) is not None else []) + \
            (list(self.maps.fds) if getattr(self, "maps", None) is not None else []) + \
            ([fd for fd in self.sec.fds.values() if isinstance(fd, int) and fd >= 0]
             if getattr(self, "sec", None) is not None else []) + self.own_links().fds() + \
            (cg.own_fds() if (cg := _sysctl_guard(self)) is not None else [])
        if self.extra_fds is not None:
            try:
                fds += list(self.extra_fds() or [])
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.Keeper._arx_fds", _err)
        return fds

    @contextlib.contextmanager
    def creating(self):
        """0.1.2 (gatepin, revisión Z2): mientras Arx crea objetos BPF, el guardián de módulos no da ningún mapa por su
        id a quien no es Arx (un mapa tiene id desde que existe, antes de que Arx lo apunte); al terminar, sus ids ya
        están entre los de Arx y se abre otra vez. Anidable (el hilo arx-kcover y el gate crean a la vez). Lo negado en
        ese tiempo cuenta como intento solo si pedía un mapa de Arx."""
        lock = self.__dict__.setdefault("_hold_lock", threading.Lock())
        with lock:
            self._holds = getattr(self, "_holds", 0) + 1
            if self._holds == 1 and getattr(self, "mg", None) is not None:
                with contextlib.suppress(OSError):
                    self.mg.hold()
        try:
            yield
        finally:
            with lock:
                if getattr(self, "mg", None) is not None:
                    try:
                        self.mg.protect_ids(self._arx_fds(), extra=self._guardian_objects)
                    except Exception as _err:  # noqa: BLE001
                        vitals.swallowed("selfprotect.Keeper.creating", _err)
                self._holds -= 1
                if self._holds == 0 and getattr(self, "mg", None) is not None:
                    with contextlib.suppress(OSError):
                        self.mg.release()
                    try:
                        got = self.mg.hold_attempts()
                    except Exception:  # noqa: BLE001
                        got = []
                    if got:
                        with self.lock:
                            self.held_attempts = getattr(self, "held_attempts", []) + got

    def _guard_stale(self) -> bool:
        """¿Lleva el guardián más de 14 min sin barrer? Entonces su vigía de systemd (15 min) tiene que poder con él."""
        if not self.watch_path:
            return False
        try:
            return time.time() - os.stat(self.watch_path).st_mtime > STALE_GUARD_S
        except OSError:
            return False

    def _note_package_tx(self) -> None:
        """0.1.2 (H2): la transacción del paquete que avaló este gate, en su conjunto fijado (solo lo escriben los
        registrados): el gestor de paquetes, con su comienzo. El gate siguiente lo lee (vouched_package_tx)."""
        from arx.modules import bpflsm
        sec = self.sec
        put = getattr(sec, "anchor_put", None)
        mgr = package_manager()
        st = _stat(mgr) if mgr else None
        if put is None or st is None:
            return
        try:
            put(bpflsm.ANCHOR_PKG_TX, mgr, st[1], _boot_clock(), bytes(32), only=True)
        except OSError as _err:
            vitals.counted("selfprotect.Keeper._note_package_tx", _err)

    def _downgrade_refused(self, pid) -> dict:
        """B1: el prerm de una bajada no consiguió apartar a Arx: la transacción de ese gestor (el que la lleva, con su
        comienzo) queda anotada en el conjunto, donde nadie sin el gate escribe, y el preinst de la versión anterior se
        niega (upgrade_permit.refused_here). Solo la pide un proceso de esa misma transacción."""
        from arx.modules import bpflsm, upgrade_permit
        mgr = package_manager()
        st = _stat(mgr) if mgr else None
        if st is None or not upgrade_permit._in_transaction(pid, mgr, st[1]) or self.sec is None:
            return {"ok": False, "why": "transaction"}
        put = getattr(self.sec, "anchor_put", None)
        if put is None or not put(bpflsm.ANCHOR_DOWNGRADE_REFUSED, mgr, st[1], _boot_clock(), bytes(32), only=True):
            return {"ok": False, "why": "set"}
        return {"ok": True}

    def egress_trusted(self) -> list[str]:
        """M1: los servidores de salida que declara el sistema (espejos de paquetes, su proxy) que Arx nunca corta: los
        de la siembra única y los que aceptó una cuenta, en el estado sellado del gate. Nunca de un fichero sin aval."""
        seeded = self.auth.get("egress_seeded") or {}
        # los de una siembra sin confirmar (la de un gate que arrancó sin su estado sellado) no cuentan hasta que una
        # cuenta la confirma (accept egress seen)
        hosts = [] if seeded.get("unconfirmed") else (seeded.get("hosts") or [])
        return sorted({h for h in (*hosts, *(self.auth.get("egress_hosts") or [])) if isinstance(h, str)})

    def _egress_seed(self) -> dict:
        """M1: una vez, los que declara el sistema ahora (los que había al actualizar a esta versión), leídos aquí por el
        gate. La pide el guardián; se anota en el estado sellado y se dice (el guardián, en el registro y en arx status
        hasta que una cuenta la dé por vista)."""
        from arx.modules import selfnet
        if getattr(self, "_auth_recheck", None) is not None or getattr(self, "auth_seal", None) == "unavailable":
            # el estado sellado aún sin comprobar (el TPM no contestó todavía): no se siembra nada hasta juzgarlo, que una
            # siembra de ahora no pise la ya confirmada; el guardián vuelve a pedirla en su siguiente vuelta
            return {"ok": False, "why": "wait", "egress_hosts": self.egress_trusted()}
        if not isinstance(self.auth.get("egress_seeded"), dict):
            # sin referencia (el estado del gate borrado, falsificado, de antes o de otra instalación), «lo de ahora»
            # pudo ponerlo cualquiera: se toma SIN CONFIRMAR (no es intocable) y se dice alto, hasta que una cuenta lo
            # confirme (accept egress seen) o acepte cada uno (accept egress HOST)
            unconfirmed = getattr(self, "auth_seal", None) in NO_REFERENCE
            self.auth["egress_seeded"] = {"at": time.time(), "hosts": sorted(selfnet.system_egress_hosts()),
                                          "seen": None, "unconfirmed": unconfirmed}
            self._persist_auth(now=True)
            self._event("egress_seeded", hosts=self.auth["egress_seeded"]["hosts"])
            return {"ok": True, "new": True, "egress_seeded": self.auth["egress_seeded"],
                    "egress_hosts": self.egress_trusted()}
        return {"ok": True, "new": False, "egress_seeded": self.auth["egress_seeded"],
                "egress_hosts": self.egress_trusted()}

    def _egress_accept(self, req: dict, pid) -> dict:
        """M1: un servidor de salida nuevo que declara el sistema, aceptado por una cuenta con un pase de esa orden
        exacta (accept egress HOST), o la siembra dada por vista (accept egress seen)."""
        from arx import accounts
        from arx.modules import selfnet
        host = str(req.get("host") or "")
        what = "seen" if req.get("seen") else host
        g = self._grant(req.get("grant"), pid, use="egress_accept")
        if not g or not g.get("full") or not what or g["op"] != accounts._slug(f"accept egress {what}"):
            self._event("self_auth_refused", peer=pid, comm=_comm(pid) if pid else None,
                        account=(g or {}).get("account"), channel="local", why="grant", perm="decide")
            return {"ok": False, "why": "grant"}
        if req.get("seen"):
            seeded = self.auth.get("egress_seeded")
            if not isinstance(seeded, dict):
                return {"ok": False, "why": "nothing"}
            seeded["seen"] = {"at": time.time(), "by": g["account"]}
            seeded["unconfirmed"] = False        # vista por una cuenta: la siembra vale
        else:
            if host not in selfnet.system_egress_hosts():
                return {"ok": False, "why": "not_declared"}
            self.auth["egress_hosts"] = sorted(set(self.auth.get("egress_hosts") or []) | {host})
        self._persist_auth(now=True)
        self._event("egress_accepted", account=g["account"], host=host or None, seen=bool(req.get("seen")))
        return {"ok": True, "egress_hosts": self.egress_trusted()}

    def refused_downgrade(self) -> list | None:
        """[gestor, comienzo] de la bajada negada que anotó un gate en este conjunto, o None."""
        from arx.modules import bpflsm
        try:
            anchors = self.sec.anchors() if self.sec is not None else {}
        except (OSError, AttributeError):
            return None
        for (kind, mgr, born), _v in (anchors or {}).items():
            if kind == bpflsm.ANCHOR_DOWNGRADE_REFUSED:
                return [mgr, born]
        return None

    def vouched_package_tx(self) -> bool:
        """¿Sigue en marcha la transacción del paquete de Arx que avaló un gate (el de antes, o este)? El mismo gestor,
        con el mismo comienzo, que anotó en el conjunto. Ningún fichero de /run ni ningún tiempo lo dice."""
        from arx.modules import bpflsm
        try:
            anchors = self.sec.anchors() if self.sec is not None else {}
        except (OSError, AttributeError):
            return False
        for (kind, pid, ticks), _v in (anchors or {}).items():
            if kind == bpflsm.ANCHOR_PKG_TX:
                st = _stat(pid)
                if st is not None and st[1] == ticks:
                    return True
        return False

    def _gates_that_left(self, now: float | None = None) -> dict:
        """{pid: comienzo} de los gates que dejaron su registro en este conjunto al irse (ANCHOR_GATE_LEFT: el mapa de
        las anclas solo lo escribe quien está registrado) hace menos de GATE_LEFT_S (CLOCK_BOOTTIME) y que siguen siendo
        ese mismo proceso (su comienzo). Uno que ya no vive no cuenta: ese pid pudo ser de otro después (lo suyo, como
        siempre, se dice)."""
        from arx.modules import bpflsm
        now = _boot_clock() if now is None else now
        out: dict = {}
        try:
            anchors = self.sec.anchors()
        except (OSError, AttributeError):
            return out
        if not isinstance(anchors, dict):
            return out
        for (kind, pid, ticks), (at, _digest) in anchors.items():
            if kind != bpflsm.ANCHOR_GATE_LEFT or not 0 <= now - at < GATE_LEFT_S:
                continue
            st = _stat(pid)
            if st is not None and st[1] == ticks:
                out[pid] = ticks
        return out

    def _core_told(self, a: dict, guard: int | None) -> bool:
        """¿Se dice ese intento de coreguard? Lo del propio Arx mientras se registra, no; y lo que se dejó pasar, solo si
        aún no estaba modguard para apuntarlo (el gate se reiniciaba) o, si es un programa de BPF o una sonda de un contenedor,
        cuando no es de los que ya lo hacían. Deja en `a` de qué contenedor es o, del PID 1, qué unidades lo piden."""
        from arx.modules import coreguard, heldfds
        core, at = self._core(), int(a["target"] or 0)
        if a["sender"] in (os.getpid(), guard):
            return False
        if a["sender"] == 1:
            a.update(heldfds.denied_to_init(a["sig"], at, core.nodes))
        code, told = coreguard.code_of(at), at & coreguard.WIDE
        if code == coreguard.DISK:
            return core.tells_disk(a)
        a.update(coreguard.asker(a))
        if code in coreguard.OBSERVES:
            a["box"] = coreguard.box_of(a["sender"])
            return not told or not core.usual(a["box"])
        return not told or not getattr(self, "_core_seen", False)

    def poll(self) -> list[dict]:
        """Los intentos nuevos, como eventos del gate (con el nombre de quien lo intentó, leído ahora)."""
        from arx.modules import bpflsm, coreguard, secretreads
        out, tried = [], []
        if self.sg is not None:
            try:
                got = self.sg.attempts()
            except OSError:
                got = []
            soft = not getattr(self.sg, "tpm_strict", True)
            for a in got:
                if a["sig"] in secretreads.MARKS:
                    tried.append(a)
                    continue
                out.append({"at": time.time(), "action": "self_denied", "sender": a["sender"],
                            "comm": a.get("comm") or _comm(a["sender"]), "exe": _exe(a["sender"]), "uid": a.get("uid"),
                            "sig": a["sig"], "n": a["n"], "target": a["target"],
                            **({"soft": True} if a["sig"] == bpflsm_dev_mark() and soft else {}),
                            **({"shutdown": True} if a["sender"] == 1 and a["sig"] == bpflsm.CG_MARK
                               and self._in_shutdown() else {}), **_procguard_extra(self.sg, a)})
            out += _tries_full(self.sg)
        if (cg := _sysctl_guard(self)) is not None:      # los de antes de tener conjunto
            out += [{"at": time.time(), "action": "self_denied", "sender": a["sender"],
                     "comm": a.get("comm") or _comm(a["sender"]), "exe": _exe(a["sender"]), "uid": a.get("uid"),
                     "sig": a["sig"], "n": a["n"], "target": a["target"]} for a in cg.attempts()]
        if self.sec is not None:     # los del conjunto fijado: también los de mientras el gate estaba parado
            try:
                got = self.sec.attempts()
            except OSError:
                got = []
            guard = _main_pid("arx.service") if got else None
            left = self._gates_that_left() if got else {}
            # revisión R3: las sondas del guardián antes de irse (las trae el relevo) se descuentan una vez, la primera
            # vez que se lee lo acumulado, y la lista se vacía: un pid que se vuelva a ocupar no queda sin aviso
            probes, self._probe_ok = set(getattr(self, "_probe_ok", ()) or ()), set()
            pkg_tx = None
            for a in got:
                if a["sig"] == 254 and a["sender"] == 1 and _unit_limit(a.get("target")):
                    # H2: los topes de las unidades de Arx que systemd vuelve a poner en el daemon-reload de la
                    # transacción del paquete que avaló el gate: se cuentan, sin aviso. Fuera de ella, el aviso de siempre
                    pkg_tx = self.vouched_package_tx() if pkg_tx is None else pkg_tx
                    if pkg_tx:
                        self.pkg_limits_quiet = int(getattr(self, "pkg_limits_quiet", 0) or 0) + int(a.get("n") or 1)
                        continue
                if a["sender"] in probes and a["sig"] == bpflsm.MAPW_MARK:
                    probes.discard(a["sender"])
                    a = {**a, "n": a["n"] - 1}
                    if a["n"] <= 0:
                        continue
                # lab de totp-gate: el vigía de ransomware del guardián (fanotify, FAN_CLOSE_WRITE) recibe un descriptor
                # de cada fichero escrito, también del de los secretos cuando el gate lo reescribe; el núcleo se lo niega
                # (bien: el guardián tampoco los lee) y el evento se pierde. Eso no es un ataque: sin aviso
                if a["sig"] == bpflsm.SECRET_MARK and (a["sender"] == os.getpid()
                                                       or (guard is not None and a["sender"] == guard)):
                    continue        # y el propio gate, al arrancar antes del relevo (espera; no es un intento)
                if a["sig"] in (bpflsm.SECRET_MARK, bpflsm.MAPW_MARK, bpflsm.SWITCH_MARK) and a["sender"] == os.getpid():
                    continue        # revisión gatepin: las sondas del propio gate (secrets_probe): no son intentos; ni sus
                    #                 interruptores (ftguard) antes de estar registrado
                if a["sig"] in (bpflsm.SECRET_MARK, bpflsm.ARXFILE_MARK) and a["sender"] in left:
                    # el gate anterior, aún el mismo proceso, ya sin registro al irse (lo anotó él, registrado aún): se
                    # cuenta en el estado sin avisar, hasta GATE_LEFT_QUIET por gate (rev-integra2, G1: ya no abre esos
                    # ficheros, lo esperado es cero); por encima, el aviso de siempre con su n
                    quiet = self.__dict__.setdefault("_left_quiet", {})
                    who, n = (a["sender"], left[a["sender"]]), int(a.get("n") or 1)
                    if quiet.get(who, 0) + n <= GATE_LEFT_QUIET:
                        quiet[who] = quiet.get(who, 0) + n
                        self.left_gate_tries = int(getattr(self, "left_gate_tries", 0) or 0) + n
                        continue
                if a["sig"] in secretreads.MARKS:
                    tried.append(a)
                    continue
                if a["sig"] == coreguard.CORE_MARK and not self._core_told(a, guard):
                    continue
                out.append({"at": time.time(), "action": "self_denied", "sender": a["sender"],
                            "comm": a.get("comm") or _comm(a["sender"]), "exe": _exe(a["sender"]), "uid": a.get("uid"),
                            "sig": a["sig"], "n": a["n"], "target": a["target"],
                            **({**_whose_login(a["sender"]), **coreguard.known(a)} if a["sig"] == coreguard.CORE_MARK else {})})
            self._core_seen = self.mg is not None
            out += _tries_full(self.sec)
        out += self._who_tried(tried)
        if self.mg is not None or self.kc is not None:
            try:
                got = self.mg.attempts() if self.mg is not None else []
            except OSError:
                got = []
            try:   # revisión de L1 (#11): lo clavado del linaje, igual que los objetos BPF de Arx
                got += self.kc.pin_attempts() if self.kc is not None else []
            except (OSError, AttributeError):
                pass
            with self.lock:   # Z2: un mapa de Arx pedido por su id mientras se creaba
                got, self.held_attempts = got + list(getattr(self, "held_attempts", None) or []), []
            self._own_managers(got)
            self._count_session_probes(got)
            for a in got:
                who = a.get("session_uid") if a.get("session_uid") is not None else a.get("uid")
                first = a.pop("first", None)
                known = self._kexec_context(a, first) if a.get("kind") in ("kexec", "kdump", "kdump_unload", "module") else {}
                row = {"at": time.time(), "action": "kernel_code", **a, **(known or {}), "exe": _asker_exe(a),
                       "comm": a.get("comm") or _comm(a["pid"]), "user": _user(who)}
                if known is None:
                    self.crash_down = {"at": time.monotonic(), "event": row}
                else:
                    out.append(row)
        with self.lock:
            out += self.events
            self.events = []
        runs = getattr(self, "runs", None)
        return out + [{"action": "kernel_switch", **e} for e in (runs.drain() if runs is not None else [])]

    # el socket
    def serve(self, path: str | None = None) -> bool:
        """Un socket de root en /run/arx (0700): la palabra entra por aquí, nunca por un fichero. (El relevo de una
        actualización sirve el suyo, RELAY_SOCK, con solo las órdenes de las cuentas: `ops`.)"""
        path = path or SOCK
        if path == SOCK:
            # otro gate de Arx que sigue vivo en el cgroup de su unidad y contesta en el socket (systemd lanzó este tras
            # una parada que se negó): se queda el socket, con lo que sujeta; este no lo sustituye
            self.taken_by = other_gate(path)
            if self.taken_by is not None:
                self.why = self.why or f"socket: gate {self.taken_by}"
                return False
        try:
            os.makedirs(SOCK_DIR, mode=0o700, exist_ok=True)
            os.chmod(SOCK_DIR, 0o700)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(path)
            os.chmod(path, 0o600)
            s.listen(64)   # revisión 0.1.2 (O5): con 4, la quinta orden a la vez recibía «conexión rechazada»
        except OSError as e:
            self.why = self.why or f"socket: {type(e).__name__}"
            return False
        self._server = s
        from arx.modules import peerid
        peerid.serving(s)                  # V1 (peerid): su cola de accept (holds_by_name)
        return self.start_accepting()

    CLIENTS_MAX = 32
    HEAVY_MAX = 3
    RESERVED = 2   # revisión gatepin N1/R5: huecos aparte, por identidad, para el guardián, el relevo y el propio gate

    def clients_max(self) -> int:
        """Cuántos clientes a la vez caben en las tareas que systemd deja a la unidad (verificación O-N1: con
        TasksMax=16 y 32 clientes, el hilo 13 no podía nacer y se llevaba por delante al que acepta)."""
        pids = _own_limit("pids.max")
        if pids is None:
            return self.CLIENTS_MAX
        return max(2, min(self.CLIENTS_MAX, pids - threading.active_count() - 4))

    def start_accepting(self) -> bool:
        """Arranca el hilo que acepta conexiones (o lo vuelve a arrancar si murió)."""
        from arx.modules import turns
        if self._server is None:
            return False
        if not hasattr(self, "_slots"):
            self._slots = threading.BoundedSemaphore(self.clients_max())
            self._reserve = {who: threading.BoundedSemaphore(self.RESERVED) for who in ("self", "guard", "relay")}
        t = threading.Thread(target=self._accept, name="arx-gate-protect", daemon=True)
        try:
            t.start()
        except RuntimeError as err:
            turns.failed("accept", err)
            return False
        self._accept_thread = t
        turns.essential("accept", t)
        return True

    def alive(self) -> None:
        """Cada vuelta del bucle del gate: sigue vivo (bpflsm.SelfGuard.gate_alive). Colgado, systemd puede con él."""
        if self.sg is not None:
            try:
                self.sg.gate_alive()
            except OSError as _err:
                vitals.swallowed("selfprotect.Keeper.alive", _err)

    def check_runs(self, now: bool = False) -> None:
        """El bucle del gate, como mucho una vez por segundo: comprueba que los programas de Arx corren. Lo que el gate
        anuncia del núcleo sale cuando ya contestaron."""
        if self._nobody_to_ask():
            self._say()
            return
        if self.sg is None:
            return
        was = self.runs.ok
        if self.runs.look(self.sg.check, now):
            self._say()
        elif was is not False and self.runs.ok is False:
            print(tr("⚠ gate: Arx's kernel programs did not answer when checked; it keeps asking them"), flush=True)
        if self.gap.restart() and not self.restart_needed:
            print(tr("▸ gate: its kernel programs answer again and the check is done; it starts again with new maps"),
                  flush=True)
            self.restart_needed = True

    def _nobody_to_ask(self) -> bool:
        """¿Aquí no hay quien compruebe que los programas corren? Sin autoprotección en el núcleo (y ya se sabe por qué), o
        en un espacio de pids propio (un contenedor), donde el núcleo conoce al gate por otro número."""
        if self.sg is None:
            return getattr(self, "why_code", None) is not None
        from arx.modules import kshield
        return kshield.nested_pidns()

    def _announce(self, text: str) -> None:
        """Lo que el núcleo ya hace por Arx: se dice cuando se comprobó que sus programas corren, o ya si no hay quien lo
        compruebe."""
        self.__dict__.setdefault("to_say", []).append(text)
        if self._nobody_to_ask() or (self.sg is not None and self.runs.ok):
            self._say()

    def _say(self) -> None:
        texts, self.to_say = getattr(self, "to_say", []), []
        for text in texts:
            print(text, flush=True)

    def accept_ok(self) -> bool:
        """Para el vigía de systemd: ¿sigue vivo el hilo que acepta? Si murió se vuelve a arrancar; si ni así, el gate
        deja de latir y systemd lo reinicia (vivo pero sordo, nadie podía autorizar nada)."""
        if self._server is None:
            return True
        t = getattr(self, "_accept_thread", None)
        if t is not None and t.is_alive():
            return True
        return bool(self.start_accepting())

    def _accept(self) -> None:
        """Un hilo por cliente (revisión 0.1.2, O5): antes se atendía de uno en uno, y cada comprobación con scrypt 2^17
        tarda 0,2-0,5 s; nueve órdenes a la vez dejaban sin respuesta a la consulta de estado más de 2 s y a varias
        con «conexión rechazada». scrypt va además con un semáforo de heavy_max() (128 MiB cada uno)."""
        import select as _select
        from arx.modules import peerid, turns
        server = self._server
        if server is not None:
            peerid.serving(server)
        while server is not None and server.fileno() >= 0:   # hasta que lo cierren
            c = use = None
            try:
                # V1 (peerid): lo aceptado se apunta como abierto en el mismo paso que el accept (bajo el cerrojo con que
                # holds_by_name las cuenta): con la cola vacía, toda conexión al gate está entre las apuntadas
                _select.select([server], [], [])
                with peerid.accepting():
                    server.setblocking(False)
                    try:
                        c, _ = server.accept()
                    except BlockingIOError:
                        continue
                    peerid.track(c)
                c.setblocking(True)
                use = self._slot_for(c)
                if use is not None:
                    threading.Thread(target=self._serve_one, args=(c, use), name="arx-gate-client", daemon=True).start()
                    c = use = None        # desde aquí, de su hilo
                turns.mark("accept")
            except Exception as err:  # noqa: BLE001 - quien no se pudo atender se cierra y se atiende al siguiente
                if server.fileno() < 0:
                    return
                if getattr(err, "errno", None) in (errno.ECONNABORTED, errno.EINTR, errno.EAGAIN):
                    continue              # quien llamaba ya se fue
                # verificación O-N1: sin tareas libres (RuntimeError) o sin descriptores, los habrá en un momento
                vitals.counted("selfprotect.Keeper._accept", err)
                turns.failed("accept", err)
                time.sleep(ACCEPT_AGAIN_S)
            finally:
                if c is not None:
                    with contextlib.suppress(OSError):
                        c.close()
                if use is not None:
                    use.release()

    def _slot_for(self, c: socket.socket):
        """Un hueco para ese cliente, o None. Revisión gatepin N1: con los huecos ocupados (por cualquiera con root, sin pedir
        nada), el guardián, el relevo y el propio gate siguen teniendo respuesta: por SO_PEERCRED, cada uno en los suyos (R5: los
        del guardián no se los lleva otro)."""
        if self._slots.acquire(blocking=False):
            return self._slots
        reserve = getattr(self, "_reserve", None)
        who = self._priority_peer(c) if reserve else None
        return reserve[who] if who is not None and reserve[who].acquire(blocking=False) else None

    def _priority_peer(self, c: socket.socket) -> str | None:
        """¿Quien conecta es el propio proceso («self»), el guardián comprobado («guard») o el relevo registrado en el
        conjunto de este gate («relay», relay_sender: R5)? Solo se mira con los huecos llenos."""
        pid = _peer_pid(c)
        if pid is None:
            return None
        if pid == os.getpid():
            return "self"
        # V1 (peerid): el hueco reservado, solo para quien tiene de verdad el otro extremo (el pidfd de la conexión)
        pidfd = _peer_pidfd(c, pid)
        try:
            who = None
            if pid == _main_pid("arx.service"):
                who = "guard"
            else:
                sec = getattr(self, "sec", None)
                if sec is not None and relay_sender(pid, sec.path):
                    who = "relay"
            return who if who is not None and _conn_verified(c, pidfd, pid, unit_role=who == "guard") else None
        except Exception as _err:  # noqa: BLE001 - sin saberlo, como cualquier otro cliente
            vitals.swallowed("selfprotect.Keeper._priority_peer", _err)
            return None
        finally:
            if pidfd is not None:
                with contextlib.suppress(OSError):
                    os.close(pidfd)

    def _serve_one(self, c: socket.socket, slots) -> None:
        try:
            c.settimeout(20)
            self._handle(c)
        except Exception as _err:  # noqa: BLE001 - un cliente roto no tumba al gate
            vitals.swallowed("selfprotect.Keeper._serve_one", _err)
            pass
        finally:
            c.close()
            slots.release()

    def _handle(self, c: socket.socket) -> None:
        pid = _peer_pid(c)
        # revisión global (B101-5): el proceso que conectó, fijado al aceptar (SO_PEERPIDFD o un pidfd ya): lo que se
        # lea de él después (su sesión, tras comprobar sus credenciales) es suyo o no se lee
        if getattr(self, "_tl", None) is None:
            self._tl = threading.local()
        pidfd = _peer_pidfd(c, pid)
        self._tl.peer = (pid, pidfd, c)
        _PEER.cur = self._tl.peer          # V1 (peerid): lo mismo, para las comprobaciones de papel de fuera del Keeper
        _PEER.seen = {}                    # lo comprobado en esta petición (no dura más que ella)
        try:
            self._handle_request(c, pid)
        finally:
            self._tl.peer = None
            _PEER.cur = None
            _PEER.seen = {}
            if pidfd is not None:
                try:
                    os.close(pidfd)
                except OSError:
                    pass

    def _peer_pidfd_of(self, pid):
        peer = getattr(getattr(self, "_tl", None), "peer", None)
        return peer[1] if peer and peer[0] == pid else None

    def _peer_is(self, pid) -> bool:
        """¿La conexión que se atiende es de ese proceso, y sigue siendo él? El único sitio donde se decide para los papeles
        que un proceso tiene por lo que es (la orden que atiende a un equipo: _channel). Se pregunta DESPUÉS de mirar en
        /proc quién es: con el pidfd de la conexión vivo, lo leído con ese número era suyo."""
        import signal as _signal
        peer = getattr(getattr(self, "_tl", None), "peer", None)
        if not peer or peer[0] != pid or peer[1] is None:
            return False
        try:
            _signal.pidfd_send_signal(peer[1], 0)
        except (OSError, AttributeError):
            return False
        # V1 (peerid): y que ese proceso tenga AHORA el otro extremo de esta conexión, con close-on-exec (un papel que se
        # gana por lo que se es: un descriptor heredado a través de un exec no lo da)
        return len(peer) > 2 and _conn_verified(peer[2], peer[1], pid, cloexec=True)

    def _handle_request(self, c: socket.socket, pid) -> None:
        # gatefix (revisión): sin copiar lo leído en cada trozo (bytearray) y con un plazo para TODA la petición, no
        # por trozo: un cliente que manda un byte cada 4 s no retiene el hilo del socket del gate. Revisión de gatefix
        # (1): 16 KiB para todos (una firma SSHSIG armada cabe de sobra) y REQUEST_MAX solo para el guardián verificado
        # (su estado del núcleo: escaladas, sesiones y quién administra)
        data = bytearray()
        until = time.monotonic() + REQUEST_DEADLINE_S
        limit = REQUEST_SMALL
        nl = -1
        while len(data) < limit:
            left = until - time.monotonic()
            if left <= 0:
                break
            c.settimeout(left)
            try:
                chunk = c.recv(65536 if limit > REQUEST_SMALL else 4096)
            except socket.timeout:
                break
            if not chunk:
                break
            start = len(data)
            data += chunk
            nl = data.find(b"\n", start)
            if nl >= 0:
                break
            if len(data) >= limit == REQUEST_SMALL and (is_service(pid) or self._from_relay(pid)):
                limit = REQUEST_MAX
        head, rest = (bytes(data[:nl]), bytes(data[nl + 1:])) if nl >= 0 else (bytes(data[:limit]), b"")
        try:
            req = loads_request(head.decode("utf-8", "replace") or "{}")
        except (ValueError, RecursionError):
            req = {}
        if not isinstance(req, dict):
            req = {}
        slot = False
        if "body" in req:
            why = self._body_why(req, pid)
            if why is None:
                slot = self.bodies.acquire(timeout=max(0.0, min(BODY_SLOT_WAIT_S, until - time.monotonic())))
                why = None if slot else "busy"
            if why is None:
                content, why = self._read_body(c, req["body"], rest, until)
                req["content"] = content
            req.pop("body", None)
            if why not in (None, "skip"):
                if slot:
                    self.bodies.release()
                c.sendall((json.dumps({"ok": False, "why": why}) + "\n").encode())
                return
        try:
            self._answer(c, req, pid)
        finally:
            if slot:
                self.bodies.release()

    @staticmethod
    def _from_relay(pid) -> bool:
        """¿Quien habla es el relevo de una actualización, registrado en alguno de los conjuntos que hay? Con el conjunto
        trae los contadores de las cuentas (_merge_auth), que con muchas cuentas o canales pasan de REQUEST_SMALL."""
        from arx.modules import bpflsm
        return any(relay_sender(pid, p) for p in bpflsm.secret_sets())

    def _body_why(self, req: dict, pid) -> str | None:
        """W1: ¿se lee el cuerpo de esta petición? None: sí; «skip»: no hace falta (sin pase ni guardián, lo que traiga
        no se usa: se atiende la cabecera sola); otra cosa: se rechaza."""
        n = req.get("body")
        if type(n) is not int or not 0 <= n <= BODY_MAX or req.get("op") not in BODY_OPS or "content" in req:
            return "body"
        if is_service(pid):
            return None
        signer = getattr(self, "signer", None)
        if req.get("op") in ("sign_beat", "sign_node", "lc_seal", "lc_check"):
            # 0.1.2 (gatesign): el ExecStopPost de arx.service, o la CLI con el permiso de esa firma
            return None if signer is not None and signer.body_ok(req.get("op"), req, pid) else "skip"
        with self.state_lock:
            if self._grant(req.get("grant"), pid) is not None:
                return None
            # Y5: el anuncio que repite la misma orden con el pase del gate de antes (mismo proceso)
            return None if req.get("relay") and self._relay_grant(req.get("grant"), pid) is not None else "skip"

    def _read_body(self, c: socket.socket, n: int, rest: bytes, until: float) -> tuple:
        """W1: pide el cuerpo, lo lee (n bytes, en el plazo de la petición) y lo parsea si cabe en BODY_MIB."""
        data = bytearray(rest[:n])
        try:
            c.sendall(b'{"send": true}\n')
            while len(data) < n:
                left = until - time.monotonic()
                if left <= 0:
                    return None, "body"
                c.settimeout(left)
                chunk = c.recv(min(1 << 20, n - len(data)))
                if not chunk:
                    return None, "body"
                data += chunk
        except OSError:
            return None, "body"
        raw = bytes(data)
        del data
        if not raw.isascii():
            return None, "body"   # el cliente lo manda siempre en ASCII (json.dumps escapa lo demás)
        if _body_mib(raw) > BODY_MIB:
            return None, "big"
        try:
            return loads_request(raw.decode("ascii")), None
        except (ValueError, RecursionError):
            return None, "body"

    def _answer(self, c: socket.socket, req: dict, pid) -> None:
        op = req.get("op")
        if getattr(self, "ops", None) is not None and op not in self.ops:
            c.sendall((json.dumps({"ok": False, "why": "op"}) + "\n").encode())
            return
        if op in RELAY_OPS and op not in ("status", "secrets_state") and self._relay_redirect():
            # revisión gatepin N2: el relevo no le pasó el conjunto a este gate (no lo pudo probar): las cuentas las
            # atiende el relevo, con los secretos que sujeta. El cliente va a él (ask_relaying, comprobándolo antes)
            c.sendall((json.dumps({"ok": False, "why": "relay", "relay": True}) + "\n").encode())
            return
        if op == "relay_proof":
            self._relay_proof(c)
            return
        if op == "status" and req.get("from_gate") and _second_gate(pid):
            st = _stat(pid)
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_gate_second", "pid": pid,
                                    "start": st[1] if st else None})
        if op in ("authorize", "code") and self.accts.get("accounts"):
            with self.heavy:                      # scrypt, fuera del cerrojo del estado y de pocos en pocos
                reply = self._authorize(req, pid, code_only=op == "code")
        elif op in ("ring_seal", "ring_open"):
            # rev-gatepin14 (U2): el llavero de los cebos (canaryecho) lo sella y lo abre el gate, el único que lee
            # tpm-auth.key. Solo para el guardián; fuera del cerrojo del estado (el TPM tarda)
            reply = ring_answer(req) if is_service_now(pid) else {"ok": False, "why": "guardian"}
        elif op == "shadow_marks":
            # rc4 (puertas): las marcas del campo de contraseña de cada cuenta, con la llave del estado del gate (quien
            # sea root fuera del gate no las recalcula); solo para el guardián, y nunca el hash ni un trozo suyo
            reply = shadow_marks_answer() if is_service_now(pid) else {"ok": False, "why": "guardian"}
        elif op == "arxid":
            reply = self._greet_guardian(pid, req)      # fuera del cerrojo del estado: puede esperar a systemd (S1)
        elif op in _SIGN_OPS and getattr(self, "signer", None) is not None:
            # 0.1.2 (gatesign): las llaves que firman lo que Arx dice de sí mismo; el firmante decide quién y qué (fuera
            # del cerrojo del estado: comprobar al ExecStopPost le pregunta a systemd)
            reply = self.signer.answer(op, req, pid)
        elif op == "authored" and is_service(pid):
            # B101: el guardián pregunta por un inodo (fuera del cerrojo del estado: puede esperar a que el gate lea su
            # cola hasta el cierre de ese fichero)
            lookup = getattr(self, "authored", None)
            reply = {"ok": True, "authored": lookup(req.get("dev"), req.get("ino")) if lookup else None}
        else:
            if op == "wrote":
                # un guardián recién arrancado que el gate aún no reconoce: lo de systemd se relee aquí, antes del
                # cerrojo del estado (S1), para que lo reconozca desde su primer anuncio
                is_service_now(pid)
            with self.state_lock:
                reply = self._dispatch(op, req, pid)
                if op in ("wrote", "refresh", "adopt_accounts", "trust", "distrust"):
                    self._persist_if_changed()   # V3: lo avalado cambió: sellado ya
        c.sendall((json.dumps(reply) + "\n").encode())

    def _dispatch(self, op, req: dict, pid) -> dict:
        has_accounts = bool(self.accts.get("accounts"))
        if op == "auth_begin" and has_accounts:
            from arx import accounts
            reply = accounts.begin(self.accts, self.auth, str(req.get("account") or "")[:32],
                                   str(req.get("perm") or "")[:16], str(req.get("action") or "")[:120],
                                   channel=str(req.get("channel") or accounts.LOCAL)[:40])
        elif op == "grant_check":
            reply = self._grant_check(req, pid)
        elif op == "wrote":
            reply = self._wrote(req, pid)
        elif op == "base":   # C1: la base de lo que una orden va a escribir
            reply = self._base(req, pid)
        elif op == "photo" and has_accounts:   # arx protect revert: lo que el gate reconoce, para volver a ello
            reply = self._photo(req, pid)
        elif op == "probe_save":   # alta12: arx setup, antes de crear la primera cuenta: ¿puede el gate guardar su estado?
            saved = self._persist_auth(now=True)
            reply = {"ok": bool(saved), "why": None if saved else (getattr(self, "auth_unsaved", None) or {}).get("why")}
        elif op == "first_counter":   # alta12: arx setup dice una vez que el TPM ya tenía contadores de antes
            n = self.auth.pop("first_counter", None)
            if n:
                self._persist_auth(now=True)
            reply = {"ok": True, "counter": n}
        elif op == "attest":
            reply = self._attest(str(req.get("file") or ""), req.get("seen"))
        elif op == "permit" and has_accounts:
            reply = self._permit(req, pid)
        elif op == "permit_check":
            reply = self._permit_check(str(req.get("what") or ""), req.get("to"), pid)
        elif op == "trust" and has_accounts:
            reply = self._trust(req, pid)
        elif op == "tree_accept" and has_accounts:
            reply = self._tree_accept(req, pid)
        elif op == "hibernate" and has_accounts:
            reply = self._hibernate(req, pid)
        elif op == "secrets_state":
            return {"totp_wait": self.totp_wait, "why": self.totp_wait_why, "started": self.started,
                    "accounts": _accounts_print(self.accts),
                    "set": self.sec.path if self.sec is not None else None, "registered": self._registered()}
        elif op == "secrets_probe" and (is_service(pid) or relay_sender(pid, str(req.get("path") or ""))):
            # revisión gatepin (H1/H2): antes de que lo registren, el gate comprueba con el núcleo que el conjunto es de
            # Arx: a él, sin registrar, le niega escribir en su «who», y guarda el fichero de los secretos
            with self.state_lock:
                return self._probe_set(req, relay=not is_service(pid))
        elif op == "secrets_handover" and (is_service(pid) or relay_sender(pid, str(req.get("path") or ""))):
            # verificación de 0c8abc4, punto 2: el guardián registró a este gate en el conjunto fijado de antes. 0.1.2
            # (gatepin): o el relevo de una actualización, registrado en ese conjunto, que trae lo negado en el hueco
            relay = not is_service(pid)
            with self.state_lock:
                if self.sec is not None:
                    if self.sec.path == self._handover_path(req) and not self.totp_wait:
                        return {"ok": True, "state": self.sec_state, "contract": RELAY_CONTRACT}
                    if self.sec.path == self._handover_path(req) and self._handover_proof(req) is None:
                        # el suyo, otra vez registrado (lo habían quitado de «who»): vuelve a leer los secretos
                        self._load_held()
                        self._probe_ok = set(getattr(self, "_probe_ok", ()) or ()) | self._probe_ok_from(req)
                        return {"ok": not self.totp_wait, "state": self.sec_state, "contract": RELAY_CONTRACT}
                    self._event("self_handover_refused", peer=pid, path=str(req.get("path") or "")[:120],
                                why="has a set")
                    return {"ok": False, "why": "has a set", "contract": RELAY_CONTRACT}
                why = self._handover_proof(req)
                if not why and relay:
                    why = recorded_set_ok(self._handover_path(req), self._trusted_record())   # N5, otra vez
                if why:
                    self._event("self_handover_refused", peer=pid, path=str(req.get("path") or "")[:120], why=why)
                    return {"ok": False, "why": why, "contract": RELAY_CONTRACT}
                self._handover = {"path": str(req.get("path") or ""), "ids": req.get("ids") or {}}
                try:
                    self._establish_secrets()
                except Exception as _err:  # noqa: BLE001
                    vitals.swallowed("selfprotect.Keeper._dispatch", _err)
                    pass
                if self.sec is not None and self.sec.path == self._handover_path(req):
                    # las sondas de quien lo pasa (el guardián, o el guardián a través del relevo): no son intentos
                    self._probe_ok = set(getattr(self, "_probe_ok", ()) or ()) | self._probe_ok_from(req)
                    if not relay and isinstance(req.get("tpm_origins"), dict):
                        # rev-gatepin15 (Q1): lo que dijo del origen de los paquetes del TPM, de quien lo sabe (el
                        # guardián, comprobado), no del disco: la lista del TPM sin esperar a su vuelta siguiente
                        self._tell_origins(req["tpm_origins"])
                if relay and self.sec is not None and self.sec.path == self._handover_path(req):
                    self._relay_gap(req.get("gap"))
                    self._merge_auth(req.get("auth"))    # N6
                    self.relay_says = None
                return {"ok": self.sec is not None and not self.totp_wait, "state": self.sec_state,
                        "contract": RELAY_CONTRACT}
        elif op == "relay_rejected" and relay_sender(pid, str(req.get("path") or "")) and \
                recorded_set_ok(self._handover_path(req), self._trusted_record()) is None:
            # R6: solo del relevo del conjunto anotado (la misma regla que para probar y adoptar, N5)
            # revisión gatepin N2: el relevo de una actualización no le pasa el conjunto a este gate; lo sabe y deja las
            # cuentas al relevo hasta que se lo pase o el relevo se vaya
            self.relay_says = {"pid": pid, "why": str(req.get("why") or "")[:160]}
            reply = {"ok": True}
        elif op == "distrust" and is_service(pid):
            reply = self._distrust(req)
        elif op == "reopen" and has_accounts:
            reply = self._reopen(req, pid)
        elif op == "names":
            reply = {"ok": True, "names": sorted(self.accts.get("accounts") or {})}
        elif op in ("config", "config_gen"):
            reply = self._config_reply(op, pid, has_accounts)
        elif op in ("confirm_put", "confirm_list", "confirm_take", "confirm_drop") and has_accounts:
            reply = self._confirm(op, req, pid)
        elif op == "diff" and has_accounts:
            reply = self._diff(req, pid)
        elif op == "unlock" and has_accounts:   # rc14: con cuentas, solo una cuenta abre (la palabra no)
            reply = self._unlock_account(req, pid)
        elif op == "unlock" and getattr(self, "accts_unknown", None) is not None:
            reply = {"ok": False, "why": "unknown"}   # U3: con las cuentas desconocidas, tampoco la palabra
        elif op == "unit_limits" and has_accounts:   # arx protect limits: los topes de una unidad de Arx, con una cuenta
            reply = self._unit_limits(req, pid)
        elif op == "unlock" and req.get("scope") == "modules":
            reply = self._unlock_modules(str(req.get("word") or ""), req.get("minutes"), pid, req)
        elif op == "lock" and req.get("scope") == "modules":
            self.mod_unlocked_until = 0.0
            self._sync_modules()
            reply = {"ok": True}
        elif op == "refresh" and has_accounts:   # rc14: adoptar un cambio de cuentas
            reply = self._refresh_accounts(req, pid)
        elif op == "adopt_accounts":   # rc14: migrar de la palabra a cuentas con el gate en marcha
            reply = self._adopt_accounts(str(req.get("word") or ""), pid)
        elif op == "tpm_refresh" and is_service(pid):   # gatepin: el guardián comprobó lo nuevo de un paquete del TPM
            if isinstance(req.get("tpm_origins"), dict):
                self._tell_origins(req["tpm_origins"])
            checked = None
            if self.sg is not None and getattr(self.sg, "tpm_guarded", False):
                self._tpm_recompute()
                checked = getattr(self, "_tpm_checked", None)
            reply = {"ok": True, "checked": checked}
        elif op == "tpm_check":   # gatepin: `arx protect tpm-sync`, al terminar dpkg: lo de ahora, juzgado ahora
            reply = {"ok": True, "tpm": self._tpm_check()}
        elif op == "kcover_state" and is_service(pid):   # 0.1.2: solo el guardián verificado (N4 y gatefix 2), no sus hijos
            self.set_kernel_state(req.get("sessions"), req.get("marked"), req.get("fcaps"), req.get("admins"),
                                  req.get("nonadmins"), req.get("zfs"), exempt=req.get("exempt"),
                                  strict_services=req.get("strict_services"), suid_pairs=req.get("suid_pairs"),
                                  tpm_origins=req.get("tpm_origins"), hibernated=req.get("hibernated"))
            reply = {"ok": True}
        elif op in ("hold_mark", "hold_family", "hold_clear") and is_service(pid):   # N4: el guardián, no sus hijos
            reply = self._hold_op(req)   # 0.1.2 · lim-kernel (L1-8)
        elif op == "lineage" and is_service(pid):   # 0.1.2 · lim-kernel (L1-9); N4: el guardián, no sus hijos
            reply = self._lineage_reply()
        elif op == "memory_restart" and is_service(pid):   # el guardián va a reiniciarse por su memoria (solo él)
            self.mem_restart = {"invocation": str(req.get("invocation") or "")[:64],
                                "nonce": str(req.get("nonce") or "")[:64], "at": time.monotonic()}
            reply = {"ok": True}
        elif op == "memory_restart_check":   # el ExecStopPost de esa parada: ¿la anunció el guardián?
            reply = self._memory_restart_check(req, pid)
        elif op == "bind_owner":
            reply = self._bind_owner(req.get("proto"), req.get("port"), bool(req.get("any_age")))
        elif op == "unlock":
            reply = self._unlock(str(req.get("word") or ""), req.get("minutes"), pid)
        elif op == "lock":
            reply = self._unlock_until(0.0, pid, "lock")
        elif op == "forget_dns_watch":
            reply = self._forget_dns_watch()
        elif op == "downgrade_refused":
            reply = self._downgrade_refused(pid)
        elif op == "egress_seed" and is_service(pid):
            reply = self._egress_seed()
        elif op == "egress_accept":
            reply = self._egress_accept(req, pid)
        elif op == "package_permitted":
            # B1: ¿hay una bajada o una retirada con el permiso de una cuenta, usado por un gestor de paquetes que sigue?
            # Lo pregunta el vigía del DNS al recibir el SIGTERM de esa transacción (él no puede leer el paquete)
            p = live_permitted_transaction(getattr(self, "permits", None))
            reply = {"ok": True, "live": p is not None, **({"what": p.get("what")} if p else {})}
        elif op == "package_stop" and is_service(pid):
            # el guardián se va por una transacción del paquete de Arx que él comprobó (la versión firmada, o el permiso
            # de una cuenta para bajar de versión o quitar Arx): el gate, que no lanza procesos para leerla, se va
            # después por la misma, mientras dure
            with self.state_lock:
                self.package_stop_until = time.monotonic() + PACKAGE_STOP_S
                # B1: las sondas con que el guardián probó los conjuntos al irse (sus negativas no son intentos de
                # nadie); en una actualización las trae el relevo, en una bajada o una retirada no hay relevo
                self._probe_ok = set(getattr(self, "_probe_ok", ()) or ()) | self._probe_ok_from(req)
            self._note_package_tx()
            reply = {"ok": True}
        elif op == "shutdown" and is_service(pid):
            # el apagado que dice el guardián, comprobado aquí (los trabajos de systemd, o PID 1 ya es systemd-shutdown):
            # solo con un apagado de verdad gana systemd poder sobre Arx; con uno que ya lleva SHUTDOWN_STUCK_S (esos
            # mismos trabajos), no. Si aquí ya no se ve (se canceló mientras el guardián lo decidía), el guardián sale
            # igual (systemd lo está parando) y el gate lo devuelve en cuanto ya no hay apagado (ver _follow_return)
            with self.shutdown_lock:
                stuck = self._still_stuck()
                down = None if stuck else shutting_down()
                if stuck:
                    reply = {"ok": False, "why": "stuck"}
                elif down is True:
                    self._shutdown_begins()
                    self.shutdown_power = True
                    if self.sg is not None:
                        self.sg.allow_systemd(True)
                    reply = {"ok": True}
                else:
                    if not self.shutdown and self.returning is None:
                        self._begin_return(time.monotonic(), at_once=False)
                    reply = {"ok": False, "why": "unknown" if down is None else "not_shutting_down"}
        else:
            reply = {"ok": True, "loaded": self.sg is not None, "why": self.why,
                     "why_code": getattr(self, "why_code", None), "shutdown": self.shutdown,
                     **self._sg_status(),
                     "config_unvouched": self._config_unvouched(),
                     "stuck": self._still_stuck(), "relay": self._relay_redirect(),
                     "dnsearly": bool(getattr(self, "dns_watch", False)),
                     "own_sockets": getattr(self, "own_sockets", None),
                     "unlocked_until": self.unlocked_until if self.unlocked_until > time.time() else 0,
                     "last_window": self.last_window, "word": word_print(self.word),
                     # gate-vuelve: la ventana de un gate anterior se sabe al tener su conjunto (_window_from_set)
                     "window_known": self._window_known(),
                     "unit_limits": dict(self.auth.get("unit_limits") or {}),
                     "accounts": _accounts_print(self.accts), "started": self.started,
                     "accounts_body": _accounts_body(self.accts),
                     **({"resealed": self._resealed()} if (self.sealed or {}).get("reseal") else {}),
                     "trusted": getattr(self, "trusted", None),
                     "distrusted": getattr(self, "distrust", None) is not None, "vouchers": self._vouchers(),
                     # lo escrito: lo que el guardián puede quitar (nada mientras están devueltos para una bajada)
                     "totp_held": {} if self._totp_handed_back() else totp_prints(self.totp_saved),
                     "totp_kernel": bool(self.sec is not None and self.totp_inode is not None
                                         and self.sec.lists(*self.totp_inode)),
                     "totp_wait": self.totp_wait, "totp_wait_why": self.totp_wait_why, "secrets": self.sec_state,
                     "secrets_pinned": bool(self.sec is not None and self.sec.pinned),
                     # gatesign: el conjunto de este arranque sin sitio para una llave que firma (hasta reiniciar)
                     "keys_full": getattr(getattr(self, "signer", None), "full", None),
                     "left_gate_tries": int(getattr(self, "left_gate_tries", 0) or 0),
                     # el proxy de la configuración que avala este gate (keep_units reconoce así el drop-in de Arx)
                     "proxy": ((self.cfg.get("network") or {}).get("proxy") if isinstance(self.cfg, dict) else None),
                     # M1: los servidores de salida del sistema que Arx nunca corta, y la siembra única
                     "egress_hosts": self.egress_trusted(), "egress_seeded": self.auth.get("egress_seeded"),
                     # B1: la transacción del paquete cuya bajada se negó (upgrade_permit.refused_here)
                     "downgrade_refused": self.refused_downgrade(),
                     # H2: los topes que systemd volvió a poner durante la transacción avalada del paquete (sin aviso)
                     "pkg_limits_quiet": int(getattr(self, "pkg_limits_quiet", 0) or 0),
                     # el guardián que este gate tiene registrado (otro arx.service que arranque mira si sigue vivo)
                     "guard": ({"pid": self._guard_known[0], "start": self._guard_known[2]}
                               if getattr(self, "_guard_known", None) else None),
                     "session_probes": int(getattr(self, "session_probes", 0) or 0),
                     "secrets_set": self.sec.path if self.sec is not None else None,
                     "secrets_unheld": sorted(getattr(self.sec, "unheld", None) or {})
                     if self.sec is not None and isinstance(getattr(self.sec, "unheld", None), dict) else None,
                     "totp_sealed": getattr(self, "_totp_key", None) is not None, "memory_locked": _memory["locked"],
                     "peer_why": _peer_why.get("last"), "peer_why_at": _peer_why.get("at"),
                     "peer_method": _peer_why.get("method"), "peer_refused": dict(_peer_why.get("counts") or {}),
                     "programs_sealed": sorted(str(v) for v in _sealed_programs().values()),
                     "files": _files_print(self.files), "auth": self._auth_summary(),
                     # revisión R2 de rendimiento3: quién exime memory.max y pids.max de los slices (kubelet con
                     # cgroupfs), de la configuración buena y lo que ve el gate; el guardián lo toma de aquí
                     "slice_writer": getattr(self, "slice_who", None),
                     # cgvista: la vista del árbol de cgroups (arx doctor y el lab)
                     "cgview": {"units": list(_cgfiles_view.get("units") or ()),
                                "verified": bool(_cgfiles_view.get("verified")),
                                "why": getattr(_cgroot.get("root"), "why", None) or _cgroot.get("why"),
                                "keep": (getattr(self, "_cgview", None) or {}).get("since") is not None,
                                "mounts": list(getattr(self.sg, "mounts_guarded", None) or []) if self.sg else []},
                     "slice_seal": getattr(self, "slice_seal", None),
                     "switches": self.fg.status() if getattr(self, "fg", None) is not None else None,
                     "sysctl": cg.status() if (cg := _sysctl_guard(self)) is not None else None,
                     "runs": self.runs.status() if self.sg is not None else None,
                     "procguard": {**guard.status(), "ha": (self.auth.get("host") or {}).get("ha") or []}
                     if (guard := getattr(self.sg, "procguard", None)) is not None else None,
                     "coreguard": self._core().status() if self.sg is not None else None,
                     "heldfds": held.status() if (held := self.__dict__.get("_held")) is not None else None,
                     "modguard": self.mg is not None, "modguard_why": self.mg_why,
                     "modguard_bpf_hook": bool(self.mg is not None and self.mg.bpf_hook),
                     "modguard_enforce": self.mg.enforced_in_kernel() if self.mg is not None else None,
                     "modguard_kexec": bool(self.mg is not None and self.mg.kexec_all),
                     "modguard_kdump": {"on": self.__dict__.get("kd") is not None, "spent": not self.kdump_turn(),
                                        "why": self.__dict__.get("kdump_why") or getattr(self.mg, "kdump_why", None)},
                     "memlock": {"on": self.memlock(), "bpf": bool(self.mg is not None and self.mg.kmem_all),
                                 "memory": "memdev" in (getattr(self.kc, "loaded", None) or {}) and self.memlock()},
                     "modguard_requests": bool(self.mg is not None and self.mg.requests_on),
                     "modguard_requests_why": self.mg.requests_why if self.mg is not None else self.mg_why,
                     "kernel_reads": self._unread(),
                     "bindtrace": self.bt is not None, "bindtrace_why": self.bt_why,
                     "kcover": sorted(self.kc.loaded) if self.kc is not None else None, "kcover_why": self.kc_why,
                     "kcover_failed": bool(self.kc_failed and self.kc is None),
                     "kcover_degraded": kguard_degraded(self.kc),
                     "kcover_modes": dict(self.kc.modes) if self.kc is not None else {},
                     "kcover_enforcing": sorted(getattr(self.kc, "enforcing", ()) or ()) if self.kc is not None
                     else [],
                     "lineage": sorted(self.lin.loaded) if self.lin is not None else None, "lineage_why": self.lin_why,
                     "lineage_partial": dict(self.lin.why) if self.lin is not None else {},
                     "lineage_pinned": bool(getattr(self.lin, "pinned", False)),
                     "inner_runtimes": [{k: v for k, v in r.items() if k != "key"}
                                        for r in (getattr(getattr(self.kc, "shield", None), "inner", None) or [])][:16],
                     "lineage_continued": bool(getattr(self.kc, "continued", False)) if self.kc is not None else False,
                     "lineage_counters": self._lin_counters(),
                     "kcover_missing": self.kc.missing() if self.kc is not None else {},
                     "shield_verified": getattr(self, "shield_verified", None),
                     "shield_sleepable": dict(getattr(self.kc, "sleepable", {}) or {}) if self.kc is not None else {},
                     "kcover_accounts": self._accounts_status(),
                     "mod_unlocked_until": self.mod_unlocked_until if self.mod_unlocked_until > time.time() else 0,
                     "tpm": self._tpm_status()}
            reply.update(self._health())   # tmpleak3: lo que el guardián tiene que saber aunque el disco no admita nada
        return reply

    # ── 0.1.2 (01-H2): el gate comprueba, da pases y adopta solo cambios autenticados ──
    def _event(self, action: str, **extra) -> None:
        with self.lock:
            self.events.append({"at": time.time(), "action": action, **extra})

    def _issue(self, account: str, perm: str, action: str, channel: str, info: dict, pid) -> tuple[str, float]:
        """Un pase: 256 bits al azar que solo existen aquí y en la memoria de quien lo pidió. Vale para ESE proceso
        (su pid), ese permiso, esa operación y 120 s. Es «completo» solo si llevaba la clave de la cuenta (revisión
        S10: el código de alta o la semilla cambian la entrada propia, nada más)."""
        import secrets as _secrets
        now = time.time()
        for tok in [t for t, g in self.grants.items() if g["exp"] <= now]:
            self.grants.pop(tok, None)
        while len(self.grants) >= GRANTS_MAX:
            self.grants.pop(min(self.grants, key=lambda t: self.grants[t]["exp"]))
        token = _secrets.token_urlsafe(32)
        self.grants[token] = {"account": account, "perm": perm, "op": str(info.get("action") or action)[:120],
                              "channel": channel, "factor": info.get("factor"),
                              "full": bool(info.get("pw")) and info.get("factor") in ("totp", "key"),
                              "first_key": bool(info.get("first_key")), "prints": list(info.get("prints") or [])[:8],
                              "pid": pid, "start": (_stat(pid) or (None, None))[1] if pid else None,
                              "exp": now + GRANT_TTL_S, "spent": False}
        return token, now + GRANT_TTL_S

    def _grant(self, token, pid, use: str | None = None) -> dict | None:
        """El pase vivo de ESE proceso. Con `use`: tiene que ser de esa clase de operación y no estar gastado (se gasta
        aquí)."""
        g = self.grants.get(token) if isinstance(token, str) else None
        if not g or g["exp"] <= time.time() or g["pid"] != pid or pid is None or not _same_start(g, pid):
            return None
        if use is not None:
            if g.get("spent") or not any(g["op"].startswith(p) for p in USES[use]):
                return None
            g["spent"] = True
        return g

    def _remote_channels(self, name: str, active: bool = True) -> set[str]:
        """Los canales de `arx remote` de esa cuenta: sus equipos en la lista que el gate da por buena (no la del disco).
        Con `active`, sin los desactivados."""
        devs = ((getattr(self, "files", None) or {}).get("remote") or {}).get("devices")
        return {f"remote:{i}" for i, d in (devs if isinstance(devs, dict) else {}).items()
                if isinstance(d, dict) and d.get("account") == name and not (active and d.get("disabled"))}

    def _channel(self, req: dict, pid) -> str:
        """Por qué canal viene un intento. Lo decide el gate por el proceso que pregunta, no por lo que diga: Telegram y la
        consola, solo del guardián comprobado (una persona de Telegram, además, solo si está ligada a esa cuenta); un equipo
        de `arx remote`, si está dado de alta para esa cuenta en la lista que el gate da por buena y lo pide el guardián o la
        orden que atiende a ese equipo (`arx remote serve --device`, en una sesión de la cuenta de `arx remote` del sshd del
        sistema: _serves_device). La terminal del servidor es la de cualquier otro. Lo que no cuadra va al contador de los no
        reconocidos, aparte de los demás: llenarlo no cierra ningún otro."""
        from arx import accounts
        said = accounts.channel_of(req.get("channel"))
        if said in (accounts.LOCAL, accounts.UNKNOWN):
            return said
        if said in accounts.CHANNELS:
            return said if is_service_now(pid) else accounts.UNKNOWN
        if accounts.TG_PERSON.fullmatch(said):
            # una persona de Telegram: como Telegram, solo del guardián; y solo si ese id está ligado a esa cuenta en la
            # foto del gate (lo liga un administrador con «configure»)
            bound = (((getattr(self, "accts", None) or {}).get("doc") or {}).get("channels") or {}).get(said)
            return said if bound == str(req.get("account") or "")[:32] and is_service_now(pid) else accounts.UNKNOWN
        if said not in self._remote_channels(str(req.get("account") or "")[:32]):
            return accounts.UNKNOWN
        own = _serves_device(pid, said.split(":", 1)[1]) and self._peer_is(pid)
        return said if own or is_service_now(pid) else accounts.UNKNOWN

    def _clock(self):
        """El tiempo observado del gate (obstime.Own): con él van las esperas y la ventana de fallos. Su base va en su estado
        sellado; ni la hora de pared ni obstime.json, que escribe el guardián, lo mueven."""
        from arx import obstime
        own = self.__dict__.get("_own")
        if own is None:
            own = self._own = obstime.Own()
        return own

    def _seen_now(self) -> tuple[str, float]:
        return self._clock().now()

    def _take_clock(self, d: dict, mark: dict | None) -> None:
        """La base de su reloj, de lo que guardó el gate de antes: `d`, un estado que se puede creer (o vacío: una época
        nueva, y lo que hubiera de otra espera lo máximo), y la marca creída de /run, si va por delante."""
        from arx import obstime
        self._own = obstime.Own(d.get("clock"))
        if mark is not None:
            other = obstime.Own(mark.get("clock"))
            if other.epoch == self._own.epoch and other.base > self._own.base:
                self._own = other

    def _settle_fails(self) -> None:
        """Lo anotado por el gate de antes, en el tiempo de este (throttle.rebase)."""
        from arx import throttle
        seen = self._seen_now()
        for box in (self.auth.get("fails") or {}).values():
            for e in box.values() if isinstance(box, dict) else ():
                if isinstance(e, dict):
                    throttle.rebase(e, seen)

    def _tidy_fails(self) -> bool:
        """Los fallos anotados en canales que no son de los de su cuenta (sus equipos, Telegram, la consola y las
        personas de Telegram ligadas a ella), al contador de los no reconocidos. Sin saber aún qué equipos hay (el
        estado sin comprobar), se quedan como están: se mira al comprobarlo."""
        from arx import accounts
        if _unknown((getattr(self, "files", None) or {}).get("remote")):
            return False
        doc = (getattr(self, "accts", None) or {}).get("doc") or {}
        return accounts.tidy_fails(self.auth, lambda name: self._remote_channels(name, active=False)
                                   | set(accounts.CHANNELS) | accounts.person_channels(doc, name), self._seen_now())

    def _authorize(self, req: dict, pid, code_only: bool = False) -> dict:
        from arx import accounts
        name = str(req.get("account") or "")[:32]
        perm = str(req.get("perm") or "")[:16]
        channel = self._channel(req, pid)
        # 0.1.2 · apagado: con el disco en reposo, un código solo vale si su contador queda escrito al momento (si no,
        # tras un reinicio valdría otra vez)
        resting = config.disk_resting()
        if resting and not self._state_writable():
            return {"ok": False, "why": self._rest_why(), "wait": 0}
        why, info = accounts.verify_request(self.accts, self.auth, {**req, "account": name, "perm": perm,
                                                                    "channel": channel,
                                                                    "mode": "code" if code_only else None,
                                                                    "no_pending": self._pending_over(name)},
                                            lock=self.state_lock, require_key=self._require_key(),
                                            seen=self._seen_now())
        if why in ("pending", "secret_missing"):
            # sin el secreto de esa cuenta (tomándolo, esperando su conjunto o, pasado el tope, algo se lo impide: ya
            # dicho en crítico): no es un fallo de nadie
            return {"ok": False, "why": why, "wait": 0}
        if why:
            if why not in ("used", "challenge"):
                self._event("self_auth_refused", peer=pid, comm=_comm(pid) if pid else None, account=name,
                            channel=channel, why=why, perm=perm,
                            **({"said": _said_channel(req)} if channel == accounts.UNKNOWN else {}))
            if info.get("closed_now"):
                self._event("self_channel_closed", account=name, channel=channel)
            self._persist_auth()
            return {"ok": False, "why": why, "wait": info.get("wait") or 0, "channel": channel}
        with self.state_lock:
            token, until = self._issue(name, perm, str(req.get("action") or ""), channel, info, pid)
            # una cuenta «pendiente» que acaba de dar su código bueno (la misma prueba que la activa en accounts.json):
            # activa también en lo que el gate tiene, y sellado ya con el código gastado. Así la activación no se
            # pierde si el gate se reinicia antes del anuncio, ni queda la foto en «pendiente» con el disco activo
            a = (self.accts.get("accounts") or {}).get(name)
            activated = info.get("factor") == "totp" and isinstance(a, dict) and a.get("status") == "pending"
            if activated:
                self.accts = {**self.accts, "accounts": {**self.accts["accounts"], name: {**a, "status": "active"}}}
                self._accts_vouched = True
        saved = self._persist_auth(now=resting or activated)
        if activated and not saved:
            # sin poder sellarla, la activación no se queda solo en memoria: se deshace (la cuenta sigue «pendiente»
            # en lo que el gate tiene; la activa el anuncio de quien la escribe en accounts.json, cuando se pueda)
            with self.state_lock:
                cur = (self.accts.get("accounts") or {}).get(name)
                if isinstance(cur, dict) and cur.get("status") == "active":
                    self.accts = {**self.accts, "accounts": {**self.accts["accounts"], name: {**cur, "status": "pending"}}}
            activated = False
        if activated:
            self._event("self_account_activated", peer=pid, account=name, channel=channel)
        if not saved and resting:
            with self.state_lock:
                self.grants.pop(token, None)
            return {"ok": False, "why": self._rest_why(), "wait": 0}
        self._event("self_authorized", peer=pid, account=name, channel=channel, perm=perm, factor=info.get("factor"),
                    what=str(info.get("action") or "")[:120])
        rehash = info.get("rehash")
        if rehash and self._totp_handed_back():
            # bajando a un Arx que lee la clave con el coste de scrypt de antes: no se vuelve a subir ahora
            (self.auth.get("rehash") or {}).pop(name, None)
            rehash = None
        return {"ok": True, "grant": token, "until": until, "factor": info.get("factor"),
                **({"rehash": rehash} if rehash else {})}

    def _pending_over(self, name: str) -> bool:
        """¿Lleva el gate más de PENDING_MAX_S (reloj de arranque) sin el secreto del código de esa cuenta? Entonces
        algo le impide tomarlo: se dice en crítico (una vez por cuenta) y la respuesta pasa a «secret_missing» (tampoco
        cuenta como fallo: sin el secreto, ningún código puede valer)."""
        if name not in (self.accts.get("accounts") or {}) or (self.accts.get("secrets") or {}).get(name):
            (getattr(self, "_pending_since", None) or {}).pop(name, None)
            return False
        since = self.__dict__.setdefault("_pending_since", {}).setdefault(name, _boot_clock())
        if _boot_clock() - since <= PENDING_MAX_S:
            return False
        told = self.__dict__.setdefault("_pending_told", set())
        if name not in told:
            told.add(name)
            self._event("self_secret_untaken", account=name, waited=int(_boot_clock() - since),
                        why=str(getattr(self, "totp_wait_why", None) or ""))
        return True

    def _require_key(self) -> bool:
        """accounts.require_key, de la configuración que el gate tiene por buena (no de la del disco)."""
        good = self.files.get("config")
        if _unknown(good):
            return self._last_enforced("require_key")   # U4: lo último que una cuenta dejó
        return ((good or {}).get("accounts") or {}).get("require_key") is True

    def _load_auth(self, in_file: dict | None = None) -> None:
        """Los contadores de códigos usados, las esperas y los contadores de las llaves sk- de antes de reiniciarse
        (revisión 0.1.2: un reinicio no deja reutilizar un código ni borra una espera). `in_file`: las cuentas de
        accounts.json, por los fallos que lleven si este gate no tiene estado de antes."""
        from arx import accounts, throttle, totp, tpmseal
        from arx.modules import procguard
        # lo que hay en disco es lo que este gate leyó y juzgó (state_open): mientras no pueda escribirlo (el sello no
        # se puede hacer aún: U2, o el TPM no contesta), watch_auth_file lo compara con esto, no con nada.
        # rev-gatepin15 (Q4): el contenido y su huella, de los mismos bytes (dos lecturas dejaban pasar un cambio entre
        # ellas); dañado o ausente, lo de siempre (read_json: su copia .bak)
        path = config.state_dir() / accounts.GATE_STATE
        try:
            raw_bytes = path.read_bytes()
            d = config._parse(raw_bytes)
            self._auth_sig = hashlib.sha256(raw_bytes).hexdigest()
        except (OSError, ValueError):
            d = config.read_json(path, {})
            self._auth_sig = _file_sha(str(path))
        if not isinstance(d, dict):
            d = {}
        # revisión de L3 («reiniciar el gate»): con TPM2, el estado lleva un MAC con una llave sellada al TPM (y a los
        # PCR) y el valor de un contador monotónico de su NVRAM. Un estado reescrito o restaurado de una copia anterior
        # (para volver a poner a cero las esperas) se dice en crítico; sin TPM, se dice en arx doctor
        raw = dict(d)
        missing = not d
        # este gate ya leyó un estado (o lo guardará): desde ahí, un guardado que falla siempre sube el contador
        # (tmpleak5), mire lo que mire el disco en ese momento (_auth_unsaved)
        self._state_known = not missing
        # alta12: lo que dejó aquí un gate de antes, mirado antes de que este escriba nada (_first_counter)
        self._gate_here = _gate_was_here() if missing else True
        verdict, d = _open_state(d)
        self.auth_seal = verdict
        self.dns_watch = bool(isinstance(d, dict) and d.get("dnsearly"))   # el vigía del DNS, ya instalado
        _dns_known["gate"] = self.dns_watch
        early = self.__dict__.setdefault("_early_events", [])   # aún no hay self.events (el arranque va por aquí)
        # cuarta revisión de L3 (A1): el TPM no contestó (ocupado, en autoprueba, el dispositivo no está): no es un
        # estado falsificado ni una llave perdida. Se vuelve a comprobar cada AUTH_RECHECK_S; mientras, lo remoto
        # espera (sin TPM no se sabe si el estado es el bueno) y los contadores de las llaves sk- no se toman
        # tal como se leyó: lo de self.auth cambia mientras espera, y su sello es de esto
        self._auth_recheck = copy.deepcopy(raw) if verdict == "unavailable" else None
        # U2: el núcleo no le deja leer aún tpm-auth.key: la lista un conjunto fijado que otro le pasará (un reinicio
        # del gate o una actualización). Se comprueba en cuanto lo reciba; si no llega en AUTH_HANDOVER_S, se dice
        self._auth_handover = verdict == "unavailable" and _auth_denied()
        self._auth_handover_at = time.monotonic()
        if verdict == "unavailable" and not self._auth_handover:
            early.append({"at": time.time(), "action": "self_state_unchecked", "file": "gate-auth.json"})
        if missing and verdict == "previous":
            # hubo una instalación de Arx antes (el contador del TPM) y no se puede comprobar cómo se quitó
            early.append({"at": time.time(), "action": "self_state_previous", "file": "gate-auth.json"})
        elif missing and verdict in NO_REFERENCE:
            # W5: el estado desapareció con el gate parado (con TPM, en una máquina que ya selló: «forged»)
            early.append({"at": time.time(), "action": "self_state_gone", "file": "gate-auth.json",
                          "tpm": verdict == "forged", "while_stopped": True})
        prepared = False
        if verdict == "key_lost":
            prepared = _reseal_prepared()
            early.append({"at": time.time(), "action": "self_state_key_lost", "file": "gate-auth.json",
                          "prepared": prepared})
        known = set(self.accts.get("accounts") or {})
        # tmpleak5: la marca de un gate anterior que no pudo guardar (P5), creída solo si su sello se comprueba y, con
        # el episodio anotado en el núcleo, si es la última que dejó. Con TPM, ese gate subió el contador al empezar el
        # episodio: el estado del disco va por detrás («rolled_back») y, con su marca, eso es lo esperado, no una copia
        # de antes. Sin marca creíble, sí lo es: se dice en crítico
        unsaved, mark, eps = self._unsaved_episode(known)
        explained = verdict == "rolled_back" and mark is not None
        if (verdict == "forged" and not missing) or (verdict == "rolled_back" and not explained):
            early.append({"at": time.time(), "action": "self_state_tampered", "file": "gate-auth.json",
                          "what": [verdict], "by": None})
        self._mark_recheck = unsaved.get("state") if verdict == "unavailable" and unsaved and mark is None and \
            (not eps or self._kernel_says(unsaved, eps)) else None
        unverifiable = verdict in ("forged", "gone", "previous", "reinstalled", "rolled_back", "key_lost", "unavailable")
        self._take_clock(d if not unverifiable or verdict == "unavailable" or prepared else {}, mark)
        # U1/U4: lo que el gate dejó sellado de la vez anterior. Que gobernaba con cuentas se cree aunque el estado no se
        # pueda comprobar (decirlo solo endurece); lo demás, solo de un estado bueno
        self.sealed = {"governs": bool(d.get("governs") or raw.get("governs")), "verdict": verdict, "missing": missing}
        if not unverifiable:
            for k in ("accounts_photo", "photos"):
                if isinstance(d.get(k), dict):
                    self.sealed[k] = d.get(k)
            if d.get("reseal") and _reseal_valid(d.get("reseal")):
                self.sealed["reseal"] = d.get("reseal")
            elif d.get("reseal"):
                # Y3: el permiso se consultó, pero el programa instalado es el mismo: no hubo otra versión. La marca no
                # vale (se compara con lo sellado, como siempre), se quita y se dice
                self._reseal_dropped = True
                early.append({"at": time.time(), "action": "self_reseal_unused",
                              "what": str((d.get("reseal") or {}).get("what") or "")[:16]})
            now_ = time.time()
            self.relay_grants = {h: g for h, g in (d.get("grants") or {}).items()
                                 if isinstance(g, dict) and float(g.get("exp") or 0) > now_}
        # U1 (decisión de rev-gatepin15): con el estado falsificado, de antes sin la marca que lo explica o con la llave
        # del TPM perdida sin un re-sellado preparado con cuenta, no se puede saber si el fichero de los secretos es el
        # que escribió el gate: no se toma (_totp_unverified). Una instalación nueva («empty»), la actualización desde
        # 0.1.1.1 (sin estado del gate) y lo explicado o preparado con cuenta, no
        # pista cuentas: lo demás sin referencia de lo que dejó el gate («gone», «previous», «reinstalled»), tampoco
        self._state_unverified = verdict in NO_REFERENCE or \
            (verdict == "rolled_back" and not explained) or (verdict == "key_lost" and not prepared)
        # un estado que falta en una máquina donde ya estuvo: «borrado» (aunque el TPM diga «forged»)
        self._unverified_why = "gone" if missing and verdict in ("forged", "gone") else None
        if verdict == "empty" and self._sealed_before():
            # rev-gatepin16 (U1-c): sin estado en una máquina que ya selló no es una instalación nueva: lo borraron
            self._state_unverified, self._unverified_why = True, "gone"
        self._state_totp_v = d.get("totp_v") if not unverifiable and isinstance(d, dict) else None
        if self._state_totp_v == 2:
            self.auth["totp_v"] = 2
        for k in ("counters", "fails", "sk_counters"):
            v = d.get(k)
            if isinstance(v, dict):
                if unverifiable and k == "sk_counters":
                    continue   # R6: un estado que no se puede comprobar no aporta contadores (los pone quien lo trae)
                self.auth[k] = {n: x for n, x in v.items() if k == "sk_counters" or n in known}
        if not unverifiable and isinstance(d.get("set"), dict):
            self.auth["set"] = d["set"]   # revisión gatepin N5: el conjunto del gate anterior de este arranque
        if not unverifiable and isinstance(d.get("tpm_origins"), dict):
            # gatepin: lo que dijo el guardián del origen de los paquetes (solo de un estado que se comprueba; sin él,
            # lo trae el guardián en el relevo: rev-gatepin15, Q1)
            self.auth["tpm_origins"] = d["tpm_origins"]
        if not unverifiable and isinstance(d.get("totp_prints"), list):
            # U1: las huellas del fichero de los secretos que escribió el gate (solo de un estado que se comprueba)
            self.auth["totp_prints"] = [p for p in d["totp_prints"] if isinstance(p, dict)][-2:]
        if not unverifiable and isinstance(d.get("unit_limits"), dict):
            self._take_unit_limits(d["unit_limits"])   # arx protect limits
        if not unverifiable and isinstance(d.get("kdump"), dict):
            self.auth["kdump"] = d["kdump"]             # lo avalado del kdump de la distribución (kdumpid)
        if not unverifiable and isinstance(d.get("first_counter"), int) and not isinstance(d["first_counter"], bool):
            self.auth["first_counter"] = d["first_counter"]   # alta12: lo que arx setup aún no dijo
        # 0.1.2 (gatesign): que el gate tiene las llaves que firman, y sus públicas: solo endurece (los demás procesos no
        # vuelven a leerlas), así que vale también de un estado que no se puede comprobar
        if isinstance(d.get("keys"), dict) and d["keys"].get("held") is True:
            # lo que afloja (qué llave del registro ya es suya, las llaves de los testigos, la pausa que firmó), solo de
            # un estado que se comprueba (si la comprobación llega después: _recheck_auth, _take_keys_loose)
            keep = ("held", "witness", "node", "x25519") + (() if unverifiable else KEYS_LOOSE)
            self.auth["keys"] = {k: v for k, v in d["keys"].items() if k in keep}
        if not unverifiable and (host := procguard.clean_base(d.get("host"))) is not None:
            self.auth["host"] = host
        # tmpleak4: las llaves que aún tienen que reaprender su contador (de un arranque que no pudo recuperarlo); solo
        # endurece, así que vale también de un estado que no se puede comprobar
        rl = d.get("sk_relearn")
        if isinstance(rl, dict):
            ids = {k.get("id") for a in (self.accts.get("accounts") or {}).values() for k in accounts.keys_of(a)}
            self.auth["sk_relearn"] = {str(k): v for k, v in rl.items() if k in ids}
        if verdict in ("forged", "gone", "previous", "reinstalled", "rolled_back", "key_lost"):
            # tmpleak5: sin los contadores de las llaves (R6 no los toma de un estado que no se puede comprobar), la
            # primera firma de una copia fijaría el suelo sin pedir nada: cada llave pide también el código esa vez
            self._relearn_keys()
        seen = self._seen_now()
        pr = d.get("prudent") if not unverifiable else None
        if isinstance(pr, dict) and throttle.paused(pr, seen):
            self.auth["prudent"] = {"e": pr.get("e"), "until": pr["until"], "why": str(pr.get("why") or "")[:20]}
            throttle.rebase(self.auth["prudent"], seen)
        if unverifiable and not prepared:
            # R6: valor prudente: cada canal con fallos anotados espera la espera máxima antes de volver a probar (un
            # estado de antes no le quita a nadie las esperas). Tercera revisión (T9): y TODOS los canales remotos
            # (Telegram, la consola, cada dispositivo de arx remote; también los que nunca fallaron, de los que el
            # estado traído no dice nada), salvo un re-sellado preparado con cuenta (arx protect reseal). El canal
            # local (la terminal del servidor) no espera: por ahí se entra a ver qué pasó (y arx account reopen,
            # con cuenta, lo levanta)
            if verdict != "unavailable":
                # A1 (y U2: el conjunto aún no le deja leer tpm-auth.key): sin comprobar todavía, lo del estado sigue
                # valiendo y solo espera lo remoto (prudent, que se levanta al comprobarlo). Lab de relevo: con esto
                # también para «unavailable», cada reinicio del gate dejaba 15 min sin entrar por la terminal a quien
                # tuvo algún fallo en los últimos días
                self._hold_all(seen)
            self.auth["prudent"] = throttle.pause(seen, verdict)
        if verdict == "unavailable":
            # A1: lo que diga el estado (esperas, contadores de códigos) sigue valiendo hasta comprobarlo; lo que se
            # añade es la espera de lo remoto, que se levanta si al comprobarlo resulta bueno
            for k in ("counters", "fails"):
                v = d.get(k)
                if isinstance(v, dict):
                    self.auth[k] = {n: x for n, x in v.items() if n in known}
        if missing:
            # el primer estado de este gate: los fallos de la 0.1.1.1 y los de antes de tener gate están en accounts.json
            for n, a in in_file.items() if isinstance(in_file, dict) else ():
                box = accounts.fails_in_file(a, seen) if n in known else {}
                for c, e in box.items():
                    throttle.join(self.auth.setdefault("fails", {}).setdefault(n, {}).setdefault(c, {}), e, seen)
        self._settle_fails()
        # y, con o sin TPM: tras arrancar el gate no vale ningún código de antes (si el estado se perdió o se volvió
        # atrás, un código ya usado y visto no se puede repetir; el titular espera como mucho 30 s)
        step = int(accounts._now() // totp.STEP_S) - 1    # los de la ventana en curso aún valen (≤ 30 s de espera)
        # P5 (revisión de tmpleak): si el gate anterior no pudo guardar estos contadores (su marca), tampoco los de la
        # ventana en curso: mejor pedir el código siguiente (≤ 60 s) que aceptar uno quizá gastado. Tras reiniciar el
        # sistema la marca de /run ya no está: como en la CLI (B1), ningún código de antes del arranque
        if unsaved is not None and not known:
            _unsaved_clear()          # sin cuentas no hay contadores que proteger
        elif unsaved is not None:
            self._unsaved_marked = True                     # se quita al guardar bien
            # tmpleak4 (a): la marca de /run lleva lo que no cupo, sellado como el estado; de cada contador, el mayor
            if mark is not None and not explained:
                _merge_max(self.auth, mark, known, ids=self._key_ids(), seen=seen)
                print(tr("▸ gate: the gate before could not save the counters of used codes and keys; this one took "
                         "them from where it left them in /run"), flush=True)
            else:
                # sin poder recuperarlo (un reinicio del sistema, /run sin escribir, una marca que no se puede creer, o
                # con TPM el estado del disco por detrás del contador: tmpleak5): el respaldo. Ni los códigos de la
                # ventana en curso, lo remoto espera el máximo (R6: no se olvida un fallo) y cada llave pide el código
                # la primera vez que se use (b)
                step = int(accounts._now() // totp.STEP_S) + 1   # la ventana acepta un paso de más: también ese
                self.auth_closed = {**{k: v for k, v in unsaved.items() if k not in ("state", "sha")},
                                    "at": time.time()}
                self._prudent("unsaved")
                self._relearn_keys()
                print(tr("⚠ gate: the gate before could not save the counters of used codes and keys; this one refuses "
                         "the codes of the window in progress, makes remote channels wait and asks each security key "
                         "for the account's code the first time it is used"), flush=True)
        step = max(step, accounts._boot_counter(accounts._now()))
        counters = self.auth.setdefault("counters", {})
        used = _disk_counters(known, accounts._now())   # B2: lo gastado con una versión anterior (accounts.json)
        for n in known:
            if int(counters.get(n, -1)) < max(step, used.get(n, -1)):
                counters[n] = max(step, used.get(n, -1))
        # una época nueva del contador por arranque; A1: con el estado sin comprobar, después de comprobarlo (subirlo
        # antes dejaría el estado del disco «de antes» y la comprobación lo daría por restaurado). Una primera vez, el
        # contador se crea después de escribir el estado: un corte entre ambas cosas no deja un contador sin su estado
        first = verdict == "empty" and missing and tpmseal.available() and tpmseal._nv_seen() == 0
        cur = 0 if first else tpmseal.nv_read() if verdict != "unavailable" else None
        self._auth_nv = cur + 1 if cur is not None else None
        self._auth_loaded = self._auth_digest()   # relevo: lo que el gate siguiente rehará igual de este estado
        if getattr(self, "_state_unverified", False) and getattr(self, "_auth_recheck", None) is None:
            # W1 (rev-integra3): sin referencia, «locked» ya en este primer guardado, no en uno después
            self._seal_locked(persist=False)
        if known or self._auth_nv is not None:
            saved = self._persist_auth()
            # U5 (rev-integra3): una primera vez cuyo estado no entró (disco lleno, un corte) no deja el contador
            # creado sin él: el arranque siguiente es otra primera vez, no «previous»
            if self._auth_nv is not None and (saved or not first):
                tpmseal.state_commit({"tpm": {"nv": self._auth_nv}})
        if first:
            self._first_counter(early)

    def _first_counter(self, early: list) -> None:
        """H3: el contador recién creado no empieza en 1 si en este TPM hubo antes otro contador NV (la especificación lo
        hace nacer por encima del mayor que hubo, también de uno ya quitado). Se vuelve a guardar el estado con el valor
        que tiene, para que el arranque siguiente no lo dé por restaurado.
        alta12, si nació por encima de 1: sin nada de un gate de antes (_gate_was_here), una primera vez (de otro Arx
        quitado con `arx uninstall`, que borra el contador lo último, o de otro programa); se anota en el estado y en
        el registro encadenado, y `arx setup` lo dice una vez. Con algo de un gate de antes, alguien quitó el contador y
        dejó lo demás: nunca una primera vez, sino lo más estricto."""
        from arx import tpmseal
        got = tpmseal._nv_seen()          # sin crearlo, si no llegó a crearse
        if not got or got == self._auth_nv:
            return
        self._auth_nv = got
        if got > 1 and not getattr(self, "_gate_here", True):
            self.auth["first_counter"] = int(got)
            for ev in [*self.__dict__.get("_early_events", []), *self.__dict__.get("events", [])]:
                if ev.get("action") == "self_state_sealed":
                    ev["counter"] = int(got)     # la anotación del primer sellado, aún sin recoger, lo lleva
            got = 1                       # una primera vez: lo de abajo no la hace estricta
        if got > 1:
            # D2 (rev-integra): sin referencia, como «previous» al arrancar: el fichero de los secretos tampoco se toma; P1
            # (rev-integra2): y sellado ya, no solo en memoria; W1 (rev-integra3): en este mismo guardado
            self._state_unverified, self._unverified_why = True, None
            self._seal_locked(persist=False)
        self._persist_auth()
        if got > 1:
            self.auth_seal = "previous"
            if isinstance(getattr(self, "sealed", None), dict):
                self.sealed["verdict"] = "previous"
            early.append({"at": time.time(), "action": "self_state_previous", "file": "gate-auth.json",
                          "counter": int(got), "removed": True})
            from arx import throttle
            self.auth["prudent"] = throttle.pause(self._seen_now(), "previous")
            self._relearn_keys()
            self.cfg_refresh = True

    def _take_keys_loose(self, keys) -> None:
        """0.1.2 (gatesign): de un estado comprobado después de arrancar (_recheck_auth), lo de las llaves que afloja
        (KEYS_LOOSE). Lo que el gate apuntó mientras esperaba (una llave del registro nueva, un testigo emparejado, una
        pausa firmada) manda sobre lo del estado, que es de antes."""
        if not (isinstance(keys, dict) and keys.get("held") is True):
            return
        cur = dict(self.auth["keys"]) if isinstance(self.auth.get("keys"), dict) else {}
        for name in KEYS_LOOSE:
            if name not in keys:
                continue
            if name == "witnesses" and isinstance(keys[name], dict):
                cur[name] = {**keys[name], **(cur.get(name) if isinstance(cur.get(name), dict) else {})}
            elif name not in cur:
                cur[name] = keys[name]
        self.auth["keys"] = cur

    def _recheck_auth(self, now: float | None = None) -> None:
        """A1: el estado que no se pudo comprobar al arrancar (el TPM no contestaba), otra vez, cada AUTH_RECHECK_S.
        Si resulta bueno, se levanta la espera de lo remoto, se toman sus contadores sk- y lo del disco se mira frente a
        lo sellado; si no, se dice como al arrancar (falsificado, de antes o la llave perdida), lo remoto sigue
        esperando y del disco sigue sin tomarse lo que afloja."""
        raw = getattr(self, "_auth_recheck", None)
        now = time.time() if now is None else now
        if raw is None or now - getattr(self, "_auth_recheck_at", 0.0) < AUTH_RECHECK_S:
            return
        self._auth_recheck_at = now
        from arx import throttle, tpmseal
        from arx.modules import procguard
        if raw:
            verdict, d = tpmseal.state_open(GATE_SEAL, dict(raw))
        else:
            # sin estado al arrancar y sin rastros suyos: el contador (el gate no lo sube mientras espera: su época
            # llega después de esto) y (A1-c) el traspaso, con lo que había en bpffs al arrancar (el conjunto de este
            # gate, creado mientras espera, no cuenta)
            seen = tpmseal._nv_seen()
            if seen is None:
                verdict = "unavailable"
            else:
                verdict = ("forged" if tpmseal.available() else "gone") if _at_start.get("sets") else \
                    "previous" if seen > 0 else "empty"
            d = {}
        if verdict == "unavailable":
            if getattr(self, "_auth_handover", False) and \
                    time.monotonic() - getattr(self, "_auth_handover_at", 0.0) > AUTH_HANDOVER_S:
                self._auth_handover = False
                with self.lock:
                    self.events.append({"at": now, "action": "self_state_unchecked", "file": "gate-auth.json"})
            self._still_unchecked(now)
            return
        self._auth_recheck = None
        self.auth_seal = verdict
        if isinstance(getattr(self, "sealed", None), dict):
            self.sealed["verdict"] = verdict     # lo que dice el resumen (el testigo, el estado), también si es malo
        if not raw:
            if verdict in ("previous", "forged", "gone"):
                ev = {"at": now, "action": "self_state_previous", "file": "gate-auth.json"} if verdict == "previous" \
                    else {"at": now, "action": "self_state_gone", "file": "gate-auth.json", "tpm": verdict == "forged",
                          "while_stopped": True}
                with self.lock:
                    self.events.append(ev)
                self.auth["prudent"] = throttle.pause(self._seen_now(), verdict)
                self._relearn_keys()
        if verdict not in ("forged", "rolled_back", "key_lost"):
            self._tpm_exes_at = 0.0      # la lista del TPM, con lo del estado ya comprobado, sin esperar a otra vuelta
        mark, self._mark_recheck = getattr(self, "_mark_recheck", None), None
        self._state_unverified = verdict in NO_REFERENCE or \
            (verdict == "rolled_back" and self._unsaved_trusted(mark) is None) or \
            (verdict == "key_lost" and not _reseal_prepared())
        self._unverified_why = "gone" if not raw and verdict in ("forged", "gone") else None
        if raw and verdict in ("forged", "rolled_back", "key_lost"):   # sin estado, ya dicho arriba
            ev = {"at": now, "action": "self_state_tampered", "file": "gate-auth.json", "what": [verdict],
                  "by": None} if verdict != "key_lost" else \
                {"at": now, "action": "self_state_key_lost", "file": "gate-auth.json", "prepared": _reseal_prepared()}
            if not (verdict == "rolled_back" and self._unsaved_trusted(mark) is not None):   # tmpleak5: lo esperado
                with self.lock:
                    self.events.append(ev)
            if not ev.get("prepared"):
                self.auth["prudent"] = throttle.pause(self._seen_now(), verdict)
            self._relearn_keys()          # tmpleak5: sin los contadores de las llaves de ese estado
        elif verdict not in NO_REFERENCE:
            v, mine = d.get("sk_counters"), self.auth.setdefault("sk_counters", {})
            for kid, n in v.items() if isinstance(v, dict) else ():
                if isinstance(n, int):         # el mayor: la llave pudo firmar mientras se esperaba
                    mine[kid] = max(mine.get(kid, n), n)
            if isinstance(d.get("set"), dict) and not isinstance(self.auth.get("set"), dict):
                self.auth["set"] = d["set"]   # N5: comprobado ahora
            if isinstance(d.get("tpm_origins"), dict) and not isinstance(self.auth.get("tpm_origins"), dict):
                self.auth["tpm_origins"] = d["tpm_origins"]
            if isinstance(d.get("unit_limits"), dict) and not self.auth.get("unit_limits"):
                self._take_unit_limits(d["unit_limits"])   # los topes aceptados, comprobados ahora
            if isinstance(d.get("kdump"), dict) and not self.auth.get("kdump"):
                self.auth["kdump"] = d["kdump"]             # lo avalado del kdump, comprobado ahora
            self._take_keys_loose(d.get("keys"))   # gatesign: lo de las llaves que afloja, comprobado ahora
            if not self.auth.get("host") and (host := procguard.clean_base(d.get("host"))) is not None:
                self.auth["host"] = host
            # A1: lo del disco frente a lo sellado ya comprobado (las cuentas incluidas); después, los secretos de
            # esas cuentas frente a las huellas (U1: _totp_check y, abajo, _totp_settle)
            self._after_waiting(verdict, d, now)
            if isinstance(d.get("totp_prints"), list):
                # U1, comprobado ahora: las huellas (lo que se dejó sin tomar al arrancar se compara con ellas abajo)
                self.auth["totp_prints"] = [p for p in d["totp_prints"] if isinstance(p, dict)][-2:]
                if self.totp_saved and not self.totp_wait:
                    self._totp_check(dict(self.totp_saved))
            if (self.auth.get("prudent") or {}).get("why") == "unavailable":
                self.auth.pop("prudent", None)
        # D3 (rev-integra): sin estado, lo mismo que al arrancar con el TPM contestando (¿es de verdad una primera vez?):
        # una máquina que ya selló no lo es (_sealed_before); y el contador, creado después de escribir el estado, si
        # nace por encima de 1 tampoco (_first_counter). Antes de tomar lo que se dejó sin tomar
        first = not raw and verdict == "empty" and tpmseal.available() and tpmseal._nv_seen() == 0
        if not raw and verdict == "empty" and self._sealed_before():
            self._state_unverified, self._unverified_why = True, "gone"
        if getattr(self, "_auth_nv", None) is None:
            cur = 0 if first else tpmseal.nv_read()
            if cur is not None:
                self._auth_nv = cur + 1
        if first:
            self._persist_auth()
            if getattr(self, "_auth_nv", None) is not None:
                tpmseal.state_commit({"tpm": {"nv": self._auth_nv}})
            early: list = []
            self._first_counter(early)
            if early:
                with self.lock:
                    self.events.extend(early)
        self._totp_settle()            # U1: lo que se dejó sin tomar al arrancar, ya contra las huellas
        self._tidy_fails()             # la lista de equipos ya se sabe
        self._vouch_seeds()            # S1: y las semillas de secrets.json, con el estado ya comprobado
        self._totp_missing()
        self._persist_auth()
        if getattr(self, "_auth_nv", None) is not None:
            tpmseal.state_commit({"tpm": {"nv": self._auth_nv}})

    def _still_unchecked(self, now: float) -> None:
        """A1-b: el estado sigue sin poder comprobarse. Lo remoto sigue esperando mientras dure (lo levanta una cuenta en
        la terminal, como siempre) y, pasados UNCHECKED_CRIT_S, se dice en crítico, otra vez cada UNCHECKED_EVERY_S, con
        quién tiene abierto el TPM."""
        from arx import throttle
        if (self.auth.get("prudent") or {}).get("why") in (None, "unavailable"):
            self.auth["prudent"] = throttle.pause(self._seen_now(), "unavailable")
        since = self.__dict__.setdefault("_unchecked_since", float(getattr(self, "started", None) or now))
        told = getattr(self, "_unchecked_told", None)
        if now - since < UNCHECKED_CRIT_S or (told is not None and now - told < UNCHECKED_EVERY_S):
            return
        self._unchecked_told = now
        try:
            from arx.modules import tpmusers
            held = tpmusers.holders(skip={os.getpid()})[:8]
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._still_unchecked", _err)
            held = []
        with self.lock:
            self.events.append({"at": now, "action": "self_state_still_unchecked", "file": "gate-auth.json",
                                "minutes": int((now - since) // 60),
                                "holders": [{k: h.get(k) for k in ("pid", "comm")} for h in held]})

    def _after_waiting(self, verdict: str, d: dict, now: float) -> None:
        """El estado que no se pudo comprobar al arrancar ya se comprobó y es bueno: lo que se tomó del disco sin aflojar
        se mira ahora frente a lo sellado, como en un arranque con el TPM contestando (lo que coincide o solo endurece,
        del disco; lo demás, lo sellado, y el aviso crítico de «cambiado con el gate parado»). Lo que una cuenta avaló
        mientras tanto se queda como está."""
        with self.state_lock:
            sealed = self.__dict__.setdefault("sealed", {})
            sealed["verdict"] = verdict
            for k in ("accounts_photo", "photos"):
                if isinstance(d.get(k), dict):
                    sealed[k] = d.get(k)
            if d.get("reseal") and _reseal_valid(d.get("reseal")):
                sealed["reseal"] = d.get("reseal")
            photos = {} if sealed.get("reseal") else (sealed.get("photos") or {})
            held, self._strict_files = dict(getattr(self, "_strict_files", None) or {}), {}
            out = []
            for key, strict in held.items():
                if self.files.get(key) != strict:
                    continue
                try:
                    cur = read_watched(key)
                except Exception:  # noqa: BLE001
                    cur = None
                if key in photos and cur != photos[key] and not (not _unreadable(cur)
                                                                 and self._hardens_from(key, photos[key], cur)):
                    self.files[key] = photos[key]
                    if not _unreadable(cur):
                        self.watch[key] = {"sig": None, "since": 0.0, "told": _cur_digest(cur)}
                        what = config_suspicious(photos.get(key), cur) if key == "config" else \
                            _remote_differ(photos.get(key), cur) if key == "remote" else []
                        out.append({"at": now, "action": "self_state_tampered", "file": key,
                                    "what": [str(x)[:60] for x in what[:12]], "by": None, "while_stopped": True})
                    continue
                self.files[key] = UNKNOWN if _unreadable(cur) else cur
                self.watch[key] = {"sig": None, "since": 0.0, "told": None}
            waiting, self._accts_waiting = getattr(self, "_accts_waiting", None), None
            strict_accts, self._accts_strict = getattr(self, "_accts_strict", None), None
            # D1 (rev-integra): lo que una cuenta avaló mientras tanto se marca donde se avala (_accts_vouched), no se
            # deduce de que la foto difiera (cambiar los secretos de la espera también la cambiaba)
            if waiting is not None and strict_accts is not None and not getattr(self, "_accts_vouched", False):
                self.accts, self.accts_unknown = waiting
                early, self._early_events = self.__dict__.get("_early_events"), []
                try:
                    self._accounts_against_seal()
                    out.extend(self._early_events)
                finally:
                    self._early_events = early if early is not None else []
            self.cfg_refresh = True         # la configuración que hace cumplir, al día sin esperar al repaso de 2 min
        if out:
            with self.lock:
                self.events.extend(out)

    def _auth_summary(self) -> dict:
        """Para el testigo (verificación S-N9): lo que no debe bajar entre un arranque del gate y el siguiente, sin
        nombres (un hash corto de cada cuenta y llave): la marca «governs», los contadores de códigos usados y los de
        las llaves sk-. Solo de las cuentas que tiene: una cuenta quitada con su pase deja de contar antes."""
        known = set(self.accts.get("accounts") or {})

        def h(x) -> str:
            return hashlib.sha256(str(x).encode()).hexdigest()[:8]
        sealed = getattr(self, "sealed", None) or {}
        return {"governs": bool(known),
                "counters": {h(n): int(v) for n, v in (self.auth.get("counters") or {}).items()
                             if n in known and isinstance(v, int)},
                "sk": {h(k): int(v) for k, v in (self.auth.get("sk_counters") or {}).items() if isinstance(v, int)},
                # cuentasfix4c: la huella de lo sellado (lo de ahora y lo que encontró al arrancar) y si el estado lleva
                # el sello del TPM: el testigo avisa desde fuera si cambia con el gate parado
                "sealed": _sealed_print(getattr(self, "_sealed_last", None)),
                "sealed_start": _sealed_print({k: sealed.get(k) for k in ("accounts_photo", "photos") if k in sealed}),
                "tpm": sealed.get("verdict") == "ok",
                # W5: cómo encontró su estado al arrancar (el testigo avisa si uno que tenía sellado aparece sin él)
                "state": sealed.get("verdict"), "missing": bool(sealed.get("missing"))}

    def watch_auth_file(self) -> None:
        """Verificación S-N9: gate-auth.json lo escribe solo el gate. Si cambia por otra mano (contadores a cero, la
        marca «governs» quitada para que el prerm pase), se avisa y se vuelve a escribir con lo que tiene en memoria."""
        from arx import accounts
        if not self.accts.get("accounts"):
            return
        path = config.state_dir() / accounts.GATE_STATE
        try:
            now = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            now = None
        if now != getattr(self, "_auth_sig", None):
            self._event("self_state_tampered", file="gate-auth.json", what=["gate-auth.json"], by=None)
            if not self._persist_auth():
                self._auth_sig = now      # sin poder escribirlo ahora: dicho una vez; el siguiente cambio, otra
        elif time.monotonic() - self.__dict__.setdefault("_saved_at", time.monotonic()) >= CLOCK_SAVE_S \
                and any((self.auth.get("fails") or {}).values()):
            self._saved_at = time.monotonic()
            self._persist_auth()          # con fallos anotados, el tiempo observado hasta aquí no se pierde al reiniciar
        self._watch_unsaved_mark()

    def _watch_unsaved_mark(self) -> None:
        """R2 de rev-tmpleak4: mientras dura un episodio sin guardar, la marca de /run solo la escribe el gate. Si otra
        mano la cambia o la quita (para que el gate siguiente no aplique el respaldo), se avisa y se vuelve a escribir."""
        if getattr(self, "auth_unsaved", None) is None:
            return
        run = _unsaved_paths()[0]
        if run is None or _file_sha(run) == getattr(self, "_mark_sig", None):
            return
        self._event("self_state_tampered", file="gate-auth.json", what=[AUTH_UNSAVED], by=None)
        self._write_unsaved_mark()

    def _auth_snapshot(self) -> dict:
        """tmpleak4 (a): lo que no cupo en disco (contadores de códigos, fallos, contadores de las llaves sk- y las que
        tienen que reaprenderlo), sellado como el estado (tpmseal), para la marca de /run. Sin el TPM ahora, sin sello: la
        marca es de root (0700) y al arrancar solo puede subir contadores, nunca bajarlos."""
        from arx import tpmseal
        with self.state_lock if hasattr(self, "state_lock") else _nolock():
            d = json.loads(json.dumps({**{k: self.auth.get(k) or {} for k in AUTH_KEPT}, "clock": self._clock().kept()},
                                      default=str))
        try:
            return tpmseal.state_seal(GATE_SEAL, d, nv=getattr(self, "_auth_nv", None))
        except Exception as _err:  # noqa: BLE001 - sin sello, lo de dentro igual, y que lo diga
            vitals.swallowed("selfprotect.Keeper._auth_snapshot", _err)
            return {**d, "sealed": False}   # R2 de rev-tmpleak4: el gate siguiente no la da por recuperada

    def _unsaved_trusted(self, raw) -> dict | None:
        """R2 de rev-tmpleak4: lo de una marca de /run que se pueda creer, con su sello comprobado (el del TPM, o el MAC
        con la llave del estado sin TPM); una sin sello, o que dice que no se pudo sellar, no. None si no se cree."""
        from arx import tpmseal
        if not isinstance(raw, dict) or raw.get("sealed") is False or not isinstance(raw.get("tpm"), dict):
            return None
        if not tpmseal.can_verify(GATE_SEAL):
            return None
        verdict, d = tpmseal.state_open(GATE_SEAL, dict(raw))
        if verdict not in ("ok", "plain") or not isinstance(d, dict):
            return None
        return d

    def _key_ids(self) -> set:
        from arx import accounts
        return {k.get("id") for a in (self.accts.get("accounts") or {}).values() for k in accounts.keys_of(a)}

    def _recover_unsaved(self, raw, known: set) -> bool:
        """tmpleak4 (a): lo de la marca de /run, mezclado con lo del disco: de cada contador el mayor, con tope
        (_merge_max), solo de una marca que se pueda creer (_unsaved_trusted). True si se recuperó."""
        d = self._unsaved_trusted(raw)
        if d is None:
            return False
        _merge_max(self.auth, d, known, ids=self._key_ids(), seen=self._seen_now())
        return True

    @staticmethod
    def _kernel_says(unsaved: dict, eps: dict) -> bool:
        """tmpleak5: ¿la marca es la última que anotó el gate anterior en el núcleo? (la huella de la del episodio más
        reciente; con un conjunto que no se pudo leer, no se sabe: no)."""
        if not eps or 0 in eps:
            return False
        sha = eps[max(eps)].get("sha")
        return bool(sha) and unsaved.get("sha") == sha

    def _unsaved_episode(self, known: set) -> tuple:
        """tmpleak5: (la marca del gate anterior, o la que se deduce del núcleo si alguien quitó las dos; su estado si se
        puede creer; los episodios abiertos en el núcleo). Con un episodio anotado en el conjunto fijado (BPF LSM), quitar
        las marcas con el gate parado ya no se salta P5, y una marca solo se cree si es la última que anotó."""
        unsaved = _unsaved_found()
        eps = _kernel_episodes()
        self._kernel_seen = set(eps)
        if eps and unsaved is None:
            since = [e["since"] for e in eps.values() if isinstance(e.get("since"), (int, float))]
            unsaved = {"since": min(since) if since else time.time(), "why": "kernel"}
        mark = None
        if unsaved is not None and known and (not eps or self._kernel_says(unsaved, eps)):
            mark = self._unsaved_trusted(unsaved.get("state"))
        return unsaved, mark, eps

    def _prudent(self, why: str) -> None:
        """R6, la medida de un estado que se sabe atrasado: cada canal con fallos anotados y todo lo remoto esperan lo
        máximo antes de volver a probar (la terminal del servidor no)."""
        from arx import throttle
        seen = self._seen_now()
        self._hold_all(seen)
        self.auth["prudent"] = throttle.pause(seen, why)

    def _hold_all(self, seen) -> None:
        """Cada canal con fallos anotados espera lo máximo desde ahora."""
        from arx import throttle
        for box in (self.auth.get("fails") or {}).values():
            for e in box.values() if isinstance(box, dict) else ():
                if isinstance(e, dict):
                    throttle.hold(e, seen)

    def _relearn_keys(self) -> None:
        """tmpleak4 (b): sin su último contador, una copia de la llave con uno intermedio no se distinguiría: cada llave
        de cada cuenta pide además el código la primera vez que se use (por cualquier canal: el gate no sabe de verdad
        cuál es la terminal del servidor, R1 de rev-tmpleak4), y esa firma fija el suelo nuevo."""
        from arx import accounts
        box = self.auth.setdefault("sk_relearn", {})
        now = time.time()
        for a in (self.accts.get("accounts") or {}).values():
            for k in accounts.keys_of(a):
                if k.get("id"):
                    box.setdefault(str(k["id"]), now)

    def _auth_unsaved(self, err: BaseException) -> None:
        """P5 (revisión de tmpleak): los contadores de códigos usados y los fallos no se pudieron guardar (sin sitio, solo
        lectura…), fuera del reposo de un apagado. En memoria siguen valiendo; tras un reinicio del gate, no. Se dice una
        vez por episodio (alto: al guardián por este socket, _health; con el disco sin sitio, lo que el gate escribe en
        disco no llega) y se deja la marca (_unsaved_mark): el gate que arranque con ella no acepta los códigos de la
        ventana en curso, que pudieron gastarse sin quedar apuntados."""
        import errno as _errno

        from arx import tpmseal
        if getattr(self, "auth_unsaved", None) is None:
            code = _errno.errorcode.get(getattr(err, "errno", None) or 0) or type(err).__name__
            self.auth_unsaved = {"since": time.time(), "why": code}
            print(tr("⚠ gate: the counters of used codes and the failures could not be saved ({e}); if it restarted "
                     "now it would refuse the codes of the window in progress", e=code), flush=True)
            # U5 (rev-integra3): solo de verdad una primera vez (el contador aún no existe y este gate no ha leído ni
            # guardado nunca un estado) no tiene copia que dejar atrás, y el contador no se crea sin su estado. No lo
            # decide el disco de ese momento, que otro puede quitar un instante; con el TPM sin contestar, se sube
            first_ever = not getattr(self, "_state_known", False) and tpmseal._nv_seen() == 0
            if getattr(self, "_auth_nv", None) is not None and not getattr(self, "_nv_episode", False) and \
                    not first_ever:
                # tmpleak5: con TPM, otra época del contador al empezar el episodio (una escritura de la NVRAM por
                # episodio, no por código): el estado del disco queda por detrás pase lo que pase, y el gate siguiente
                # lo ve («rolled_back») aunque alguien quite las dos marcas con este parado. La marca va con la época
                # nueva; al volver a guardar, otra (_persist_auth), y las marcas de este episodio ya no valen
                self._auth_nv += 1
                self._nv_episode = True
        if getattr(self, "_nv_episode", False):
            tpmseal.state_commit({"tpm": {"nv": self._auth_nv}})   # sin escritura si ya está (alcanza si una vez falló)
        self._write_unsaved_mark()

    def _write_unsaved_mark(self) -> None:
        """tmpleak4 (a): la marca, con lo que no cupo (en cada fallo: va siempre al día), y su huella para vigilarla."""
        info = {**self.auth_unsaved, "state": self._auth_snapshot()}
        self._unsaved_marked = _unsaved_mark(info) or getattr(self, "_unsaved_marked", False)
        run = _unsaved_paths()[0]
        self._mark_sig = _file_sha(run) if run is not None else None
        self._kernel_record()

    def _kernel_record(self) -> None:
        """tmpleak5: con el conjunto fijado (BPF LSM), el episodio también ahí: desde cuándo y la huella de la marca de
        /run (sin ella, ninguna: el gate siguiente no cree ninguna marca). Root no lo quita ni lo cambia con el gate
        parado. Sin conjunto todavía, cuando lo haya (_sync_secrets)."""
        u, sec = getattr(self, "auth_unsaved", None), getattr(self, "sec", None)
        if u is None or sec is None or not getattr(sec, "pinned", False):
            return
        from arx.modules import bpflsm
        with _kernel_lock:
            eid = self.__dict__.setdefault("_kernel_eid", time.monotonic_ns())
            want = (sec.path, eid, getattr(self, "_mark_sig", None))
            if getattr(self, "_kernel_put", None) == want:
                return
            try:
                if sec.episode_put(bpflsm.EPISODE_OPEN, eid, float(u.get("since") or 0), want[2]):
                    self._kernel_put = want
            except OSError as _err:
                vitals.swallowed("selfprotect.Keeper._kernel_record", _err)

    def _kernel_settle(self) -> None:
        """tmpleak5: guardado bien. Los episodios del núcleo se cierran: el de este gate (fuera de su conjunto) y los de
        antes que tuvo en cuenta al arrancar (de otro conjunto, que ya no puede escribir: anotados como vistos en el
        suyo). Sin conjunto todavía, cuando lo haya."""
        sec = getattr(self, "sec", None)
        if not (getattr(self, "_kernel_seen", None) or getattr(self, "_kernel_put", None)):
            return
        self._kernel_due = True
        if sec is None or not getattr(sec, "pinned", False):
            return
        from arx.modules import bpflsm
        with _kernel_lock:
            if getattr(self, "auth_unsaved", None) is not None:
                return                         # otro episodio ya empezó: se cierra cuando acabe ese
            put = getattr(self, "_kernel_put", None)
            done = (set(self._kernel_seen or ()) | ({put[1]} if put else set())) - {0}   # (0: no se pudo leer)
            try:
                mine = {eid for kind, eid in sec.episodes() if kind == bpflsm.EPISODE_OPEN} if done else set()
                for eid in done:               # solo los que este gate tuvo en cuenta o anotó
                    if eid in mine:
                        sec.episode_drop(eid)
                    else:
                        sec.episode_put(bpflsm.EPISODE_SEEN, eid)
            except OSError as _err:
                vitals.swallowed("selfprotect.Keeper._kernel_settle", _err)
                return
            self._kernel_seen = set()
            self._kernel_put = None
            self._kernel_due = False
            self.__dict__.pop("_kernel_eid", None)

    def _auth_saved(self) -> None:
        """Guardado: el episodio acaba y la marca se quita (también la que dejó un gate anterior), y en el núcleo. Con
        el estado aún sin comprobar (A1), el TPM acaba de sellar: se comprueba en la vuelta siguiente, sin esperar a
        AUTH_RECHECK_S."""
        if getattr(self, "_auth_recheck", None) is not None:
            self._auth_recheck_at = 0.0
        if getattr(self, "auth_unsaved", None) is not None:
            self.auth_unsaved = None
            print(tr("▸ gate: the counters of used codes and the failures are saved again"), flush=True)
        if getattr(self, "_unsaved_marked", False):
            self._unsaved_marked = False
            _unsaved_clear()
        self._kernel_settle()

    def _health(self) -> dict:
        """Lo que el guardián tiene que saber aunque el disco no admita nada (va por este socket, en el estado): el estado
        de las cuentas sin guardar (P5), el arranque que por eso rechazó la ventana en curso, el escritor del gate
        colgado o con descartes por cola llena (Q2, lo da el gate en writer_health) y sus hilos (turns)."""
        from arx.modules import turns
        out: dict = {"threads": turns.status()}
        if getattr(self, "auth_unsaved", None) is not None:
            out["auth_unsaved"] = dict(self.auth_unsaved)
        closed = getattr(self, "auth_closed", None)
        if closed is not None and time.time() - float(closed.get("at") or 0) < AUTH_CLOSED_TOLD_S:
            out["auth_closed"] = dict(closed)
        health = getattr(self, "writer_health", None)
        if callable(health):
            try:
                w = health()
            except Exception as _err:  # noqa: BLE001 - contestar el estado nunca falla por esto
                vitals.swallowed("selfprotect.Keeper._health", _err)
                w = None
            if w:
                out["writer"] = w
        return out

    def _persist_auth(self, now: bool = False) -> bool:
        """Lo que hay que conservar del verificador, en /var/lib/arx (el gate puede escribir ahí). También la marca de
        que este servidor se gobierna con cuentas: el prerm, otro proceso, la mira si el gate no contesta (S4). En el
        reposo del disco de un apagado espera, salvo con `now` (un código gastado): entonces se escribe ya, si el
        directorio de estado sigue siendo el de siempre. True si quedó escrito."""
        from arx import accounts
        if config.disk_resting() and not (now and self._state_writable()):
            self._auth_dirty = True       # en el reposo de un apagado: al disco cuando acabe
            return False
        if getattr(self, "_auth_recheck", None) is not None:
            return self._persist_unchecked()
        self._auth_dirty = False
        try:
            from arx import tpmseal
            # 0.1.2 (lanzamiento): todo bajo el cerrojo del estado, también escribir y apuntar su huella. Antes la
            # escritura iba fuera: el repaso del gate (watch_auth_file, con el cerrojo) podía leer el fichero ya escrito
            # por un cliente y aún con la huella de antes, y daba su propia escritura por la de otro (crítico, visto
            # reiniciando arx-gate en el lab); y dos clientes a la vez podían dejar en el disco la más vieja
            with self.state_lock if hasattr(self, "state_lock") else _nolock():
                d = self._auth_body()
                sealed = {k: d.get(k) for k in ("accounts_photo", "photos") if k in d}
                nv = getattr(self, "_auth_nv", None)
                ending = nv is not None and getattr(self, "_nv_episode", False)
                d = tpmseal.state_seal(GATE_SEAL, d, nv=nv + 1 if ending else nv)
                path = config.state_dir() / accounts.GATE_STATE
                try:
                    config.write_json(path, d, despite_rest=now)
                except config.NotDurable:   # no está guardado, pero el fichero ya es este: su huella, o el repaso lo tomaría por ajeno
                    self._auth_sig = hashlib.sha256(path.read_bytes()).hexdigest()
                    raise
                self._state_known = True
                # rev-integra3 (U5): con el estado ya escrito, la llave recién creada pasa a ser la suya
                tpmseal.state_key_commit(GATE_SEAL)
                self._auth_sig = hashlib.sha256(path.read_bytes()).hexdigest()
                self._sealed_last = sealed
                if ending:
                    # tmpleak5: el episodio acaba con otra época: una copia de una marca suya ya no vale después
                    self._auth_nv, self._nv_episode = nv + 1, False
            if ending:
                tpmseal.state_commit(d)
            self._auth_saved()
            self._saved_at = time.monotonic()
            if not getattr(self, "_chain_noted", False):
                self._chain_noted = True
                self._note_sealed()
            return True
        except (OSError, TypeError, ValueError) as e:
            self._auth_dirty = self._auth_dirty or config.disk_resting()
            from arx import tpmseal
            loaded = getattr(self, "_auth_loaded", None)
            if isinstance(e, tpmseal.SealUnavailable) and getattr(self, "_auth_handover", False) and \
                    loaded is not None and self._auth_digest() == loaded:
                # relevo: un gate que espera su conjunto (aún no le deja leer tpm-auth.key) y no ha cambiado nada desde
                # que leyó su estado no tiene nada sin guardar: el gate siguiente rehace lo mismo de ese estado (y sube
                # los contadores a su arranque). Sin marca de «sin guardar» (que haría al siguiente rechazar los
                # códigos de la ventana y hacer esperar a lo remoto); se vuelve a intentar
                self._auth_dirty = True
                return False
            if not config.disk_resting():   # en el reposo de un apagado, lo que no puede esperar ya falla cerrado
                self._auth_unsaved(e)
            return False   # en memoria sigue valiendo: guardarlo es para después de un reinicio

    def _persist_unchecked(self) -> bool:
        """L1 (rev-integra): veredicto antes que sello. Con el estado aún sin comprobar, gate-auth.json no se escribe: lo
        que se sellaría (lo del gate de antes, leído al arrancar) aún no tiene veredicto, y un corte después lo dejaba en
        el disco con el sello del gate. Si el TPM ya contesta, primero la comprobación (_recheck_auth, aquí mismo, que
        al acabar guarda con su veredicto); esperando el conjunto (U2) no hay con qué. Si sigue sin comprobar, nada se
        escribe y, si hay algo que no estaba en lo leído, la marca de siempre (P5). Al arrancar (aún sin eventos) se
        comprueba en la primera vuelta. True si quedó escrito."""
        loaded, now_ = getattr(self, "_auth_loaded", None), self._auth_digest()
        changed = loaded is None or now_ is None or now_ != loaded   # rev-gatepin16 (N2): sin huella, no es «lo mismo»
        if hasattr(self, "events") and not getattr(self, "_rechecking", False) and \
                not getattr(self, "_auth_handover", False):
            self._rechecking = True
            try:
                self._auth_recheck_at = 0.0
                self._recheck_auth()
            finally:
                self._rechecking = False
            if getattr(self, "_auth_recheck", None) is None:
                return not getattr(self, "_auth_dirty", True)
        self._auth_dirty = True
        if changed and not config.disk_resting():
            # algo que no estaba en lo leído (un código usado, un fallo) y no se puede sellar aún: la marca (P5); lo
            # mismo que leyó, nada (el gate siguiente lo rehace igual)
            from arx import tpmseal
            self._auth_unsaved(tpmseal.SealUnavailable("the sealed state is not checked yet: not sealed again"))
        return False

    def _note_sealed(self) -> None:
        """W5: que el gate ya selló aquí su estado, para el registro encadenado (lo anota el guardián, que es quien
        escribe en él, al recoger el evento). Una vez por arranque, y solo si aún no está. Sin estado y con esa
        anotación, el arranque es «gone» aunque falte también la llave."""
        if _chain_says_sealed():
            return
        ev = {"at": time.time(), "action": "self_state_sealed"}
        if (self.__dict__.get("auth") or {}).get("first_counter"):
            ev["counter"] = int(self.auth["first_counter"])   # alta12: el TPM ya tenía contadores de antes
        lock = getattr(self, "lock", None)
        if lock is not None and hasattr(self, "events"):
            with lock:
                self.events.append(ev)
        else:
            self.__dict__.setdefault("_early_events", []).append(ev)   # aún arrancando: va con lo del arranque

    def _grants_to_keep(self) -> dict:
        """Los pases vivos, por la huella de su token (nunca el token) y con el proceso que los tiene (pid y arranque):
        la orden cuyo anuncio no llegó porque el gate se reiniciaba lo repite ella misma al gate nuevo (_relay_grant)."""
        now = time.time()
        return {hashlib.sha256(t.encode()).hexdigest(): {k: g.get(k) for k in ("account", "perm", "op", "full",
                                                                                  "first_key", "exp", "pid", "start")}
                for t, g in (getattr(self, "grants", None) or {}).items() if g.get("exp", 0) > now}

    def _relay_grant(self, token, pid) -> dict | None:
        """Y5: un pase del gate de antes de reiniciarse, que vuelve a presentar el mismo proceso que lo recibió (el
        mismo pid y el mismo arranque) para el anuncio que no llegó a hacer. Nadie más, y solo mientras no caduque."""
        if not isinstance(token, str) or pid is None:
            return None
        g = (getattr(self, "relay_grants", None) or {}).get(hashlib.sha256(token.encode()).hexdigest())
        if not isinstance(g, dict) or float(g.get("exp") or 0) <= time.time():
            return None
        if g.get("pid") != pid or g.get("start") is None or (_stat(pid) or (None, None))[1] != g.get("start"):
            return None
        return {**g, "pid": pid, "spent": False, "relayed": True}

    def _relay_alive(self) -> bool:
        """Y2: ¿hay un pase vivo del gate de antes en manos de un proceso que sigue en marcha (el mismo pid y el mismo
        arranque)? Esa orden repite su anuncio en cuanto el gate conteste: el aviso al arrancar la espera."""
        now = time.time()
        for g in (getattr(self, "relay_grants", None) or {}).values():
            if isinstance(g, dict) and float(g.get("exp") or 0) > now and g.get("start") is not None \
                    and isinstance(g.get("pid"), int) and (_stat(g["pid"]) or (None, None))[1] == g["start"]:
                return True
        return False

    def _sealed_memory(self) -> dict:
        """U1/U4: lo que se sella para el arranque siguiente: la foto de las cuentas (sin sus secretos) y la de cada
        fichero vigilado que el gate tiene avalado. De lo desconocido se conserva lo sellado de antes (nunca se sella una
        marca)."""
        old = getattr(self, "sealed", None) or {}
        waiting = getattr(self, "_auth_recheck", None)
        if isinstance(waiting, dict):
            # A1: con el estado aún sin comprobar se vuelve a sellar lo que dejó el gate de antes, no lo de ahora (lo
            # tomado del disco sin aflojar es provisional hasta comprobarlo)
            return {k: waiting[k] for k in ("accounts_photo", "photos") if k in waiting}
        if not getattr(self, "_seal_ready", False):
            # al arrancar, hasta comparar el disco con lo sellado no se sella nada nuevo (lo del disco aún no está avalado)
            return {k: old[k] for k in ("accounts_photo", "photos") if k in old}
        out = {}
        if self.accts.get("accounts"):
            out["accounts_photo"] = _accounts_photo(self.accts)
        elif old.get("accounts_photo"):
            out["accounts_photo"] = old["accounts_photo"]
        files = getattr(self, "files", None) or {}
        photos = dict(old.get("photos") or {})
        for key in SEALED_FILES:
            if key in files and not _unknown(files.get(key)):
                photos[key] = files.get(key)
        out["photos"] = photos
        if getattr(self, "_reseal", None):
            out["reseal"] = self._reseal
        return out

    def _persist_if_changed(self) -> None:
        """V3: lo avalado cambió (una adopción, lo que solo endurece, lo que vuelve): se sella ya, no al guardarse el
        estado la próxima vez."""
        if not self.accts.get("accounts") and not getattr(self, "accts_unknown", None):
            return
        if self._sealed_memory() != getattr(self, "_sealed_last", None):
            self._persist_auth()

    def _auth_body(self) -> dict:
        """Lo que se guarda del verificador en gate-auth.json (sin el sello)."""
        return {"governs": bool(self.accts.get("accounts") or getattr(self, "accts_unknown", None)),
                "dnsearly": bool(getattr(self, "dns_watch", False)), **self._sealed_memory(),
                "clock": self._clock().kept(),
                **{k: self.auth.get(k) or {} for k in ("counters", "fails", "sk_counters")},
                "grants": self._grants_to_keep(),
                **({"sk_relearn": self.auth["sk_relearn"]} if self.auth.get("sk_relearn") else {}),
                **({"prudent": self.auth["prudent"]} if self.auth.get("prudent") else {}),
                **({"set": self.auth["set"]} if isinstance(self.auth.get("set"), dict) else {}),
                **({"tpm_origins": self.auth["tpm_origins"]} if isinstance(self.auth.get("tpm_origins"), dict)
                   else {}),
                **({"totp_prints": self.auth["totp_prints"]} if isinstance(self.auth.get("totp_prints"), list)
                   else {}),
                **({"totp_v": 2} if self.auth.get("totp_v") == 2 else {}),
                **({"unit_limits": self.auth["unit_limits"]} if self.auth.get("unit_limits") else {}),
                **({"kdump": self.auth["kdump"]} if self.auth.get("kdump") else {}),
                **({"first_counter": self.auth["first_counter"]} if self.auth.get("first_counter") else {}),
                # 0.1.2 (gatesign): que tiene las llaves que firman, y sus públicas
                **({"keys": self.auth["keys"]} if isinstance(self.auth.get("keys"), dict) else {}),
                **({"host": self.auth["host"]} if isinstance(self.auth.get("host"), dict) else {})}

    def _auth_digest(self) -> str | None:
        """La huella de lo que hay que conservar (sin la hora de su reloj, que cambia sola)."""
        try:
            d = self._auth_body()
            d.pop("clock", None)
            return hashlib.sha256(json.dumps(d, sort_keys=True, default=str).encode()).hexdigest()
        except (TypeError, ValueError):
            return None

    def _state_writable(self) -> bool:
        """¿El directorio de estado sigue siendo el de este arranque (no se desmontó: config.places_away, o sin ella el
        dispositivo de cuando arrancó el gate) y se puede escribir?"""
        d = config.existing_state_dir()
        try:
            same = not config.places_away() if config.places_known() else os.stat(d).st_dev == self._state_dev
            return d is not None and same and os.access(d, os.W_OK)
        except (OSError, TypeError):
            return False

    def _grant_check(self, req: dict, pid) -> dict:
        """¿Ese pase vale para ese permiso? Lo usa una sesión de `arx remote` (no lo gasta). Revisión 0.1.2:
          · la cuenta tiene que estar ACTIVA en la foto, y un pase de alta o de semilla no vale aquí (S10);
          · lo crítico, solo con un pase completo de ESE permiso (con la firma si la cuenta tiene llaves);
          · lo demás que la cuenta tenga, solo con un pase completo, salvo leer y endurecer."""
        from arx import accounts
        g = self._grant(req.get("grant"), pid)
        if not g or g["perm"] in ("self", "activate"):
            return {"ok": False, "why": "grant"}
        perm = str(req.get("perm") or g["perm"])
        a = (self.accts.get("accounts") or {}).get(g["account"])
        if not a or a.get("status") != "active" or perm not in accounts.perms_of(a):
            return {"ok": False, "why": "account"}
        if perm in accounts.CRITICAL:
            ok = g["full"] and perm == g["perm"] and (g["factor"] == "key" or not accounts.needs_key(a, perm))
        else:
            ok = perm == g["perm"] or perm in ("read", "operate") or g["full"]
        if not ok:
            return {"ok": False, "why": "account"}
        return {"ok": True, "account": g["account"], "perm": perm, "channel": g["channel"], "factor": g["factor"],
                "full": g["full"]}

    def _memory_restart_check(self, req: dict, pid=None) -> dict:
        """¿El guardián de esa invocación anunció, hace menos de MEMORY_RESTART_S, un reinicio por memoria con ese valor?
        Vale una vez. Lo que anuncia solo lo puede anunciar el guardián (is_service): una marca en /run/arx escrita por
        otro no lo confirma. Solo contesta al ExecStopPost de esa parada (el ControlPID de arx.service, en su cgroup):
        otro no puede gastar el anuncio antes que él."""
        import hmac
        if not _stop_post_of_guard(pid):
            return {"ok": False, "why": "peer"}
        m = getattr(self, "mem_restart", None) or {}
        nonce = str(req.get("nonce") or "")
        ok = bool(m.get("nonce")) and hmac.compare_digest(m["nonce"], nonce) \
            and m.get("invocation") == str(req.get("invocation") or "") \
            and 0 <= time.monotonic() - float(m.get("at") or -1e18) < MEMORY_RESTART_S
        if ok:
            self.mem_restart = None
            self.mem_confirmed_at = time.monotonic()   # gatesign (G2): el motivo del último latido de esa parada
        return {"ok": True, "confirmed": ok}

    def _expected(self, key: str, cur) -> bool:
        """¿`cur` (la huella de lo que hay en disco) es algo que el guardián anunció que iba a escribir, hace menos de
        EXPECT_S? Vale una vez."""
        now = time.monotonic()
        exp = (getattr(self, "expect", None) or {}).get(key) or {}
        for h in [h for h, t in exp.items() if not 0 <= now - t < EXPECT_S]:
            exp.pop(h, None)
        digest = cur.get("sha256") if isinstance(cur, dict) else None
        if isinstance(digest, str) and digest in exp:
            exp.pop(digest, None)
            return True
        return False

    def _service_file_adopted(self, key: str, cur) -> None:
        """gatepin: el pkgseal.json adoptado (el guardián dijo su huella al escribirlo) es con el que el gate juzga los
        paquetes desde ahora (pkgseal.vouch), y la lista del TPM se rehace en la vuelta siguiente: un veredicto que
        esperaba a ese sello."""
        if key != "pkgseal" or not isinstance(cur, dict):
            return
        from arx.modules import pkgseal
        pkgseal.vouch(cur.get("sha256"))
        self._tpm_exes_at = 0.0

    def _wrote(self, req: dict, pid) -> dict:
        """Quien cambió un fichero lo anuncia con su pase (o es el guardián). Se adopta lo que esa cuenta puede cambiar;
        lo demás se queda como estaba y se avisa."""
        from arx import accounts
        key = str(req.get("file") or "")
        if key not in WATCHED:
            return {"ok": False, "why": "file"}
        g = self._grant(req.get("grant"), pid)
        if g is None and req.get("relay"):
            g = self._relay_grant(req.get("grant"), pid)   # lo que una orden escribió y el gate de antes no llegó a tomar
        # un guardián recién arrancado ya se releyó antes del cerrojo (_answer, S1); un pase reenviado no es el suyo
        service = is_service(pid) and not (g and g.get("relayed"))
        if req.get("intent"):
            # antes de escribir un fichero de SERVICE_ONLY, el guardián (y solo él) dice la huella de lo que va a escribir
            digest = req.get("sha256")
            if not service:
                return {"ok": False, "why": "grant"}
            if key not in SERVICE_ONLY or not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
                return {"ok": False, "why": "file"}
            exp = self.__dict__.setdefault("expect", {}).setdefault(key, {})
            exp.pop(digest, None)
            exp[digest] = time.monotonic()
            while len(exp) > EXPECT_MAX:
                exp.pop(next(iter(exp)))
            return {"ok": True}
        w = self.watch.setdefault(key, {"sig": None, "since": 0.0, "told": None})
        if key == "accounts":
            if not self.accts.get("accounts"):
                try:
                    disk, mark = self._read_accounts()
                except Exception:  # noqa: BLE001
                    return {"ok": False, "why": "snapshot"}
                return self._first_accounts(disk, pid) if mark is None else {"ok": False, "why": "snapshot"}
            if not g and not service:
                return {"ok": False, "why": "grant"}
            # V4: lo que quien anuncia escribió, mandado por el socket (sin releer el disco); `arx protect adopt` manda
            # en cambio las huellas de lo que enseñó, y eso sí se lee del disco (G1)
            try:
                if isinstance(req.get("content"), dict):
                    disk, sigs = self._sent_accounts(req["content"]), None
                else:
                    disk, sigs = self._announced_accounts_sig(req.get("sha256"))
            except Exception:  # noqa: BLE001
                return {"ok": False, "why": "snapshot"}
            if disk is None:
                return {"ok": False, "why": "changed"}
            if sigs is not None and all(x is None for x in sigs):
                sigs = None    # ninguna firma leída: el vigilante vuelve a mirar el disco (None nunca es la del disco)
            if g and g.get("first_key") and not service:
                return self._first_key_only(g, disk, w, key, sigs)
            targets = req.get("targets") if isinstance(req.get("targets"), list) else []
            new, refused = accounts.adopt(self.accts, disk, g["account"] if g else None, g["perm"] if g else None,
                                          self.auth, service=service, targets=targets,
                                          full=bool(g and g["full"]))
            changed = new != self.accts
            # O13: una cuenta con secreto nuevo (recuperada) empieza de cero: ni sus códigos de antes ni su espera
            for n in [n for n in new.get("secrets") or {} if (self.accts.get("secrets") or {}).get(n) !=
                      (new.get("secrets") or {}).get(n)]:
                with self.state_lock:
                    (self.auth.get("counters") or {}).pop(n, None)
                    (self.auth.get("fails") or {}).pop(n, None)
            renewed = [n for n in new.get("secrets") or {} if (self.accts.get("secrets") or {}).get(n) !=
                       (new.get("secrets") or {}).get(n)]
            self.accts = new
            self._accts_vouched = True          # D1: avalado por una cuenta (o la palabra), no por el disco
            self._persist_auth()
            w.update(sig=sigs, since=0.0)   # C2: la firma de los bytes adoptados (lo no declarado, a volver a mirar)
            _announced(w)
            if self.totp_wait and g and g.get("factor") == "seed" and g["account"] in renewed and \
                    not getattr(self, "_exiting", False):
                self._abandon_locked(g["account"])   # rehizo su código con sus 12 palabras: salida sin reiniciar
            if refused:
                self._event("self_state_tampered", file="accounts", what=refused[:12], by=g["account"] if g else None)
            if changed:
                self._event("self_accounts_adopted", peer=pid, accounts=sorted(new.get("accounts") or {}),
                            by=g["account"] if g else "arx")
            return {"ok": True, "adopted": changed, "refused": refused}
        # revisión 0.1.2 (S1): solo un pase COMPLETO (con la clave, y la firma si la cuenta tiene llaves) de su
        # permiso. Un pase de solo código (un canal) no da por buena una pausa, un «observar» ni una configuración:
        # lo que afloja un canal lo hace el guardián tras la confirmación. G2: primero quién anuncia, después la huella
        need = {"config": ("configure", "maintain"), "mode": ("decide",), "pause": ("maintain",),
                "remote": ("configure", "accounts"), "pkgseal": (), "pkgseal-keys": (), "trusttime": (),
                "maintainers": ()}[key]
        if not (service or bool(g and g["full"] and g["perm"] in need)):
            return {"ok": False, "why": "grant"}
        # revisión global (M2): se adopta lo que quien anuncia escribió, no lo que haya en el disco al atenderlo (otro
        # pudo renombrar encima su fichero entretanto): el anuncio lleva la huella de lo escrito y tiene que coincidir
        if key in ("config", "mode", "pause", "remote") and "content" in req:
            # V4: lo escrito, mandado por el socket: se adopta eso y el vigilante compara después el disco con ello
            cur, sig = _project(key, req["content"]), None
            # Y1: un anuncio que llega tarde. Si el disco es justo lo que el gate ya tiene y lo anunciado es otra cosa,
            # otro escribió después (y ya se tomó) o lo anunciado ya no está en el disco: no se toma
            # U2: lo que solo endurece se toma siempre (descartarlo dejaría avalado lo de antes)
            disk = read_watched(key)
            if disk == self.files.get(key) and cur != disk and not self._only_hardens(key, cur):
                return {"ok": False, "why": "stale"}
        else:
            raw, sig = _read_raw_sig(_watched_path(key))
            if not isinstance(req.get("sha256"), str) or req["sha256"] != _raw_sha(raw):
                return {"ok": False, "why": "changed"}
            cur = _project_raw(key, raw)
        ok, held = True, None
        if service and key == "config":
            # K4: el guardián no gobierna la configuración: de lo que anuncia solo se adopta lo que no pide cuenta (lo que
            # endurece y la contabilidad); un cambio a mano que viaje con su escritura sigue sin adoptarse
            held = config_suspicious(self.files.get("config"), cur)
            ok = not held
        elif service and key == "remote":
            ok = cur == self.files.get("remote") or _remote_hardens(self.files.get("remote"), cur)
        extra = {}
        if not service and key == "config":
            # verificación S5/C7: el pase vale para lo que nombra su acción (la suborden y sus claves exactas; en una
            # lista, lo avalado ± lo que la orden dijo que cambia). La firma de «config set lang» no atestigua
            # channels.loosen = code
            extra = config_outside_extra(g["op"], self.files.get("config"), cur, req.get("change"))
            held = sorted(extra)
            ok = not held
        if not ok and held and key == "config" and isinstance(self.files.get(key), dict) and \
                not _unknown(self.files.get(key)):
            # cada clave sola: lo que el pase cubre y lo que endurece se toman; lo que no, se queda como estaba
            self.files[key] = with_vouched(self.files[key], cur, held)
        if ok:
            self.files[key] = cur
            w.update(sig=(sig,) if sig is not None else None, since=0.0, told=None)
            _announced(w)
            if key in SERVICE_ONLY and isinstance(cur, dict):   # la huella anunciada antes, ya usada: no vale más
                ((getattr(self, "expect", None) or {}).get(key) or {}).pop(cur.get("sha256"), None)
                self._service_file_adopted(key, cur)
        # lo que se quedó fuera (cada clave sola: lo demás se tomó), para que la orden lo diga
        return {"ok": ok, **({} if ok else {"why": "grant", **({"held": list(held)[:32]} if held else {}),
                                            **({"extra": {k: v[:8] for k, v in list(extra.items())[:16] if v}}
                                               if any(extra.values()) else {})})}

    def _only_hardens(self, key: str, cur) -> bool:
        """¿Lo anunciado solo endurece respecto de lo que el gate tiene? (el criterio de config.write_lock_or)"""
        held = self.files.get(key)
        if key == "config":
            return not _unknown(held) and not config_suspicious(held, cur)
        if key == "remote":
            return not _unknown(held) and _remote_hardens(held, cur)
        return _hardens_state(key, cur)

    def _announced_accounts(self, want) -> dict | None:
        return self._announced_accounts_sig(want)[0]

    def _announced_accounts_sig(self, want) -> tuple[dict | None, tuple]:
        """G1: la foto de las cuentas de los bytes que declara el anuncio: accounts.json y secrets.json se leen una vez y
        solo valen con la huella declarada (si no coincide, None); de un fichero que el anuncio no declara se toma lo que
        ya tiene el gate. Y la firma de cada fichero leído, del mismo descriptor (C2; None el no declarado)."""
        from arx import accounts
        want = want if isinstance(want, dict) else {}
        parsed, sigs = {}, [None, None]
        for i, (name, path) in enumerate((("accounts", config.config_dir() / "accounts.json"),
                                          ("secrets", config.secrets_path()))):
            if name not in want:
                continue
            raw, sigs[i] = _read_raw_sig(path)
            if not isinstance(want[name], str) or want[name] != _raw_sha(raw):
                return None, tuple(sigs)
            try:
                parsed[name] = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                return None, tuple(sigs)
        secrets_data = parsed.get("secrets", {})
        if "accounts" in parsed:
            return accounts.snapshot(held=self._held(), data=parsed["accounts"], secrets_data=secrets_data), tuple(sigs)
        return accounts.snapshot(held=self._held(), secrets_data=secrets_data, photos=self.accts.get("accounts") or {},
                                 doc=self.accts.get("doc") or {}), tuple(sigs)

    def _sent_accounts(self, content: dict) -> dict:
        """V4: la foto de las cuentas de lo que manda quien anuncia (o avala): accounts.json y secrets.json tal como los
        escribió (o leyó); de lo que no manda se toma lo que ya tiene el gate."""
        from arx import accounts
        secrets_data = content.get("secrets") if isinstance(content.get("secrets"), dict) else {}
        if isinstance(content.get("accounts"), dict):
            return accounts.snapshot(held=self._held(), data=dict(content["accounts"]), secrets_data=secrets_data)
        return accounts.snapshot(held=self._held(), secrets_data=secrets_data, photos=self.accts.get("accounts") or {},
                                 doc=self.accts.get("doc") or {})

    def _base(self, req: dict, pid=None) -> dict:
        """C1: antes de que una orden escriba accounts.json o remote.json, ¿los bytes que leyó (su huella) son los que el
        gate reconoce? Si no, no debe escribir encima: se avisa (crítico, una vez por contenido) y se contesta que no."""
        key = str(req.get("file") or "")
        content = req.get("content")
        if key not in ("accounts", "remote"):
            return {"ok": False, "why": "file"}
        if not self.accts.get("accounts"):
            return {"ok": True, "same": True}    # sin cuentas en la foto no hay nada que avalar
        if not self._grant(req.get("grant"), pid) and not is_service(pid):
            return {"ok": False, "why": "grant"}   # lo pregunta una orden con su pase (o el guardián)
        if req.get("changed") is True:
            self._changed_under_lock(key, req.get("differ"))   # K1: anotado; se decide con lo que la orden leyó (V4)
        if key == "accounts":
            if not isinstance(content, dict):
                return {"ok": True, "same": False, "what": ["accounts.json"]}
            disk = self._sent_accounts({"accounts": content})
            mine = self.accts
            what = sorted(n for n in set(disk["accounts"]) | set(mine.get("accounts") or {})
                          if disk["accounts"].get(n) != (mine.get("accounts") or {}).get(n)
                          and not _only_activated(disk["accounts"].get(n), (mine.get("accounts") or {}).get(n))) + \
                [k for k in sorted(set(disk.get("doc") or {}) | set(mine.get("doc") or {}))
                 if (disk.get("doc") or {}).get(k) != (mine.get("doc") or {}).get(k)]
            if what:
                self._tell_tampered("accounts", disk, what)
            return {"ok": True, "same": not what, "what": what[:12]}
        if not isinstance(content, dict):
            return {"ok": True, "same": False, "what": ["remote.json"]}
        cur = _project("remote", content)
        same = cur == self.files.get("remote") or _remote_hardens(self.files.get("remote"), cur)
        what = _remote_differ(self.files.get("remote"), cur) or ["remote.json"]
        if not same:
            self._tell_tampered("remote", cur, what)
        return {"ok": True, "same": same, "what": [] if same else what[:12]}

    def _photo(self, req: dict, pid) -> dict:
        """`arx protect revert` (con un pase «configure»): lo que el gate reconoce de cada fichero vigilado que se puede
        reponer (las cuentas sin sus secretos: de esos, solo qué cuentas tienen en secrets.json uno que el gate no tiene),
        para que la orden reescriba el disco desde ahí."""
        g = self._grant(req.get("grant"), pid)
        # alta12: también el pase de las 12 palabras del superadmin para rehacer accounts.json, y solo si el disco ya no
        # tiene ninguna cuenta (account reclaim)
        reclaim = bool(g) and g["perm"] == "self" and g.get("factor") == "seed" and g["op"].startswith("account-reclaim") \
            and ((self.accts.get("accounts") or {}).get(g["account"]) or {}).get("role") == "superadmin" \
            and not self._disk_has_accounts()
        if not g or not (reclaim or (g["full"] and g["perm"] == "configure" and g["op"].startswith(USES["photo"]))):
            return {"ok": False, "why": "grant"}
        try:
            disk_sec = (read_capped(config.secrets_path()) or {}).get("accounts_totp") or {}
        except (ValueError, RecursionError):
            disk_sec = {}   # no se acepta: el vigilante ya lo avisa; revert lo reescribe desde la foto
        held = self._held()
        differ = sorted(n for n, v in disk_sec.items() if isinstance(v, str) and v and v != held.get(n))
        return {"ok": True, "accounts": self.accts.get("accounts") or {}, "doc": self.accts.get("doc") or {},
                "secrets_differ": differ,
                "files": {k: self.files.get(k) for k in ("config", "mode", "pause", "remote")}}

    def _disk_has_accounts(self) -> bool:
        """¿Tiene accounts.json alguna cuenta? (sin poder leerlo, se da por que sí: no se rehace nada)"""
        try:
            disk, _mark = self._read_accounts()
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._disk_has_accounts", _err)
            return True
        return bool((disk or {}).get("accounts"))

    def _changed_under_lock(self, key: str, differ=None) -> None:
        """K1: los bytes que la orden leyó ya no son los del disco, y la orden tiene el cerrojo de ese fichero: ningún
        proceso de Arx lo explica. Se anota, como mucho uno cada CHANGED_UNDER_LOCK_EVERY_S (el aval se decide con lo
        que la orden leyó, V4)."""
        now = time.time()
        seen = getattr(self, "_under_lock", None)
        if seen is None:
            seen = self._under_lock = {}
        if not 0 <= now - seen.get(key, 0.0) < CHANGED_UNDER_LOCK_EVERY_S:
            seen[key] = now
            what = _names(differ) or [f"{key}.json"]
            self._event("self_state_tampered", file=key, what=what, under_lock=True)

    def _tell_tampered(self, key: str, cur, what: list) -> None:
        """El aviso crítico de un fichero cambiado sin cuenta, una vez por contenido (el mismo que el del vigilante)."""
        w = self.watch.setdefault(key, {"sig": None, "since": 0.0, "told": None})
        digest = hashlib.sha256(json.dumps(cur, sort_keys=True, default=str).encode()).hexdigest()
        if w.get("told") != digest:
            w["told"] = digest
            self._event("self_state_tampered", file=key, what=[str(x)[:60] for x in what[:12]])

    def _first_key_only(self, g: dict, disk: dict, w: dict, key: str, sigs: tuple | None) -> dict:
        """Verificación O-N2: el pase de la primera llave (con el código, por accounts.require_key) solo adopta llaves
        nuevas en la propia cuenta; cualquier otro cambio, nada."""
        name = g["account"]
        mine = (self.accts.get("accounts") or {}).get(name)
        theirs = (disk.get("accounts") or {}).get(name)
        others_same = {n: a for n, a in (disk.get("accounts") or {}).items() if n != name} == \
            {n: a for n, a in (self.accts.get("accounts") or {}).items() if n != name}
        if not mine or not theirs or not others_same or disk.get("secrets") != self.accts.get("secrets") \
                or {k: v for k, v in theirs.items() if k != "keys"} != {k: v for k, v in mine.items() if k != "keys"} \
                or not theirs.get("keys") or mine.get("keys"):
            self._event("self_state_tampered", file="accounts", what=[name], by=name)
            return {"ok": False, "why": "grant", "refused": [name]}
        new = {**self.accts, "accounts": {**self.accts["accounts"], name: {**mine, "keys": theirs["keys"]}}}
        self.accts = new
        self._accts_vouched = True          # D1: avalado por una cuenta (o la palabra), no por el disco
        self._persist_auth()
        w.update(sig=sigs, since=0.0)   # None: el vigilante vuelve a comparar el disco con lo adoptado
        _announced(w)
        self._event("self_accounts_adopted", peer=g.get("pid"), accounts=sorted(new.get("accounts") or {}), by=name)
        return {"ok": True, "adopted": True, "refused": []}

    def _diff(self, req: dict, pid) -> dict:
        """Lo que hay en disco y el gate no reconoce, para `arx protect adopt` (con un pase «configure»)."""
        from arx import accounts
        g = self._grant(req.get("grant"), pid)
        if not g or not g["full"] or g["perm"] != "configure" or not g["op"].startswith(USES["diff"]):
            return {"ok": False, "why": "grant"}
        raws = {k: _read_raw(k) for k in ("config", "mode", "pause")}
        acc_raw = {}
        for name, path in (("accounts", config.config_dir() / "accounts.json"), ("secrets", config.secrets_path())):
            try:
                acc_raw[name] = path.read_bytes()
            except OSError:
                acc_raw[name] = None
        # G1: lo que se enseña sale de esos mismos bytes, y su huella viaja con el diff para adoptar solo eso
        disk = self._announced_accounts({k: _raw_sha(r) for k, r in acc_raw.items() if r is not None}) or \
            self._read_accounts()[0] or {"accounts": {}, "secrets": {}, "doc": {}}
        mine = self.accts
        names = sorted(n for n in set(disk["accounts"]) | set(mine.get("accounts") or {})
                       if disk["accounts"].get(n) != (mine.get("accounts") or {}).get(n)
                       or disk["secrets"].get(n) != (mine.get("secrets") or {}).get(n))
        out = {"ok": True, "accounts": names,
               "doc": [k for k in accounts.DOC_FIELDS if disk["doc"].get(k) != (mine.get("doc") or {}).get(k)],
               "config": config_suspicious(self.files.get("config"), _project_raw("config", raws["config"])),
               # M2: la huella de lo que se enseña; adoptar solo vale si el fichero sigue siendo eso
               "sha256": {k: _raw_sha(r) for k, r in {**raws, **acc_raw}.items()}}
        for key in ("mode", "pause"):
            cur = _project_raw(key, raws[key])
            out[key] = cur if cur != self.files.get(key) and not _hardens_state(key, cur) else None
        return out

    def _confirm(self, op: str, req: dict, pid) -> dict:
        """Las peticiones de los canales (arx.modules.confirm). Las crea solo el guardián; se entregan una vez, a quien
        confirma desde OTRO sitio: el guardián (el otro canal, que ya comprobó el código de su cuenta) o un pase
        completo del permiso de la petición, pedido para ESA petición («confirm <id>»)."""
        import secrets as _secrets

        from arx import accounts
        from arx.modules import confirm
        now = time.time()
        for k in [k for k, e in self.confirms.items() if e["until"] <= now or e["state"] != "waiting"]:
            if self.confirms[k]["until"] <= now - 3600 or self.confirms[k]["state"] != "waiting":
                self.confirms.pop(k, None)
        if op == "confirm_list":
            return {"ok": True, "entries": [dict(e) for e in self.confirms.values()
                                            if e["state"] == "waiting" and e["until"] > now]}
        if op == "confirm_put":
            cmd = req.get("cmd")
            if not is_service(pid) or req.get("via") not in confirm.VIAS or req.get("perm") not in accounts.PERMS \
                    or not isinstance(cmd, list) or not cmd or len(cmd) > 5 or cmd[0] not in confirm.OPS \
                    or not all(isinstance(x, str) and len(x) <= 200 for x in cmd):
                return {"ok": False, "why": "refused"}
            if sum(1 for e in self.confirms.values() if e["state"] == "waiting") >= confirm.MAX_PENDING:
                return {"ok": False, "why": "full"}
            cid = _secrets.token_hex(3)
            while cid in self.confirms:
                cid = _secrets.token_hex(3)
            e = {"id": cid, "at": now, "until": now + confirm.TTL_S, "via": req["via"],
                 "account": str(req.get("account") or "")[:32] or None, "perm": req["perm"], "op": list(cmd),
                 "state": "waiting"}
            self.confirms[cid] = e
            return {"ok": True, "entry": dict(e)}
        e = self.confirms.get(str(req.get("id") or "").lower())
        if not e or e["state"] != "waiting" or e["until"] <= now:
            return {"ok": False, "why": "none"}
        if op == "confirm_drop":
            e["state"] = "cancelled"
            return {"ok": True, "entry": dict(e)}
        via = str(req.get("via") or "")
        if via == e["via"]:
            return {"ok": False, "why": "same", "via": e["via"]}
        if is_service(pid) and via in confirm.VIAS:
            ok = True
        else:
            g = self._grant(req.get("grant"), pid)
            a = (self.accts.get("accounts") or {}).get(g["account"]) if g else None
            ok = bool(g and g["full"] and g["perm"] == e["perm"] and a and a.get("status") == "active"
                      and g["op"] == accounts._slug(f"confirm {e['id']}") and via in ("local", "remote"))
        if not ok:
            return {"ok": False, "why": "grant"}
        e["state"] = "confirmed"
        self._event("self_confirmed", peer=pid, id=e["id"], via=via, asked=e["via"])
        return {"ok": True, "entry": dict(e)}

    def _first_accounts(self, disk: dict, pid) -> dict:
        """El gate arrancó sin cuentas. Si tampoco tenía palabra (una instalación nueva: aún no había nada que
        proteger), toma las primeras que aparecen; si la tenía, solo con ella (`adopt_accounts`)."""
        if getattr(self, "accts_unknown", None) is not None:
            return {"ok": False, "why": "unknown"}   # Y2: las de este arranque no se pudieron leer: ningunas nuevas
        if self.word or not disk.get("accounts"):
            return {"ok": False, "why": "word" if self.word else "no_accounts"}
        self.accts = disk
        self._accts_vouched = True          # D1: avalado por una cuenta (o la palabra), no por el disco
        self._persist_auth()
        self._baseline_files()
        self._event("self_accounts_adopted", peer=pid, accounts=sorted(disk["accounts"]))
        return {"ok": True, "adopted": True, "refused": []}

    def _baseline_files(self, against_seal: bool = False) -> None:
        """Las primeras cuentas: desde ahora se vigila lo que hay. Sin cuentas no se vigilaba nada (watch_files), y lo que
        el guardián escribió mientras tanto no se le podía anunciar a un gate sin cuentas.

        Al arrancar (`against_seal`), lo del disco se compara con lo que el gate dejó sellado: lo que cambió con el gate
        parado y pide cuenta no se toma (la foto es lo sellado, con o sin TPM) y es un aviso crítico; lo adopta una
        cuenta con su pase. Lo que solo endurece o es contabilidad, sí. Tras una bajada o una retirada con permiso (W2),
        el disco, que se sella de nuevo."""
        sealed = (getattr(self, "sealed", None) or {}) if against_seal else {}
        photos = {} if sealed.get("reseal") else (sealed.get("photos") or {})   # W2: tras bajar o quitar con permiso
        no_reference = sealed.get("verdict") in STRICT_AT_START
        waiting = sealed.get("verdict") == "unavailable"   # el TPM no deja comprobar el estado todavía
        self._strict_files = {}
        stopped = []
        for key in [k for k in WATCHED if k != "accounts"]:
            try:
                cur = read_watched(key)
            except Exception:  # noqa: BLE001
                cur = None
            if no_reference and key in SEALED_FILES:
                # W5: sin nada con que compararlo, solo lo que no afloja (la configuración, sin lo que afloja; lo demás,
                # si solo endurece: si no, nada avalado de él hasta que lo adopte una cuenta)
                if _unreadable(cur):
                    self.files[key] = UNKNOWN
                elif key == "config":
                    self.files[key] = without_loosening(cur if isinstance(cur, dict) else {})
                else:
                    self.files[key] = cur if self._hardens_from(key, None, cur) else UNKNOWN
                if waiting:
                    # lo que difiera del disco no se avisa aún: se vuelve a mirar al comprobar el estado (con START_GRACE_S
                    # de margen; si el TPM sigue sin contestar, el vigilante lo dice después)
                    self._strict_files[key] = self.files[key]
                continue
            if key in photos and cur != photos[key] and not (not _unreadable(cur)
                                                             and self._hardens_from(key, photos[key], cur)):
                self.files[key] = photos[key]      # lo avalado, con o sin TPM (cuentasfix4c)
                if not _unreadable(cur):
                    stopped.append((key, cur))
                continue
            # Y2: lo que el cargador estricto no acepta nunca es la foto: queda «desconocido» (de él se lee lo más
            # estricto) y el vigilante avisa en su primer repaso (su marca no es esa foto)
            self.files[key] = UNKNOWN if _unreadable(cur) else cur
        self.watch = {key: {"sig": None, "since": time.monotonic(), "told": None, "grace": START_GRACE_S}
                      for key in self._strict_files}
        defer = bool(stopped) and self._relay_alive()
        for key, cur in stopped:
            if defer:
                # Y2: la orden que tiene un pase vivo del gate de antes repite su anuncio en cuanto este conteste: el
                # aviso lo da el vigilante si en START_GRACE_S no llega (y también si el fichero vuelve sin anuncio)
                self.watch[key] = {"sig": None, "since": time.monotonic(), "told": None, "grace": START_GRACE_S,
                                   "stopped": True}
                continue
            # «cambiado con el gate parado», ya al arrancar (el vigilante no lo repite para este contenido)
            self.watch[key] = {"sig": None, "since": 0.0, "told": _cur_digest(cur)}
            what = config_suspicious(photos.get(key), cur) if key == "config" else \
                _remote_differ(photos.get(key), cur) if key == "remote" else []
            self.__dict__.setdefault("_early_events", []).append(
                {"at": time.time(), "action": "self_state_tampered", "file": key,
                 "what": [str(x)[:60] for x in what[:12]], "by": None, "while_stopped": True})

    def in_force_here(self, raw: dict) -> dict | None:
        """En el proceso del gate, lo que está en vigor (config.load_config): lo avalado más lo que endurece el disco.
        None si este gate ya se cerró (vale lo de por omisión)."""
        if getattr(self, "_closed_in_force", False):
            return None
        held = (getattr(self, "files", None) or {}).get("config")
        if not self.accts.get("accounts"):
            return raw
        if not isinstance(held, dict) or _unknown(held):
            return without_loosening(raw)
        return with_vouched(held, raw, config_suspicious(held, raw))

    def _config_reply(self, op: str, pid, has_accounts: bool) -> dict:
        """Lo que este gate tiene avalado de config.json y su generación (la huella), para los demás procesos de Arx:
        solo a root (el que lee config.json), entero (también los destinos de los avisos: un cambio a mano de uno se
        avisa por el de antes). Sin cuentas, nada que avalar: el disco."""
        if os.geteuid() == 0 and not _peer_is_root(pid):
            return {"ok": False, "why": "root"}
        held = (getattr(self, "files", None) or {}).get("config")
        if not has_accounts:
            return {"ok": True, "none": True}
        if not isinstance(held, dict) or _unknown(held) or "config" in (getattr(self, "_strict_files", None) or {}):
            # sin foto, o la provisional mientras el TPM no deja comprobar el estado: nada que dar por avalado aún
            return {"ok": True, "unknown": True}
        gen = _cur_digest(held)
        return {"ok": True, "gen": gen} if op == "config_gen" else {"ok": True, "gen": gen, "config": held}

    def _config_unvouched(self) -> list[str]:
        """Las claves en que config.json dice otra cosa que lo que el gate tiene avalado (lo que hace cumplir)."""
        held = (getattr(self, "files", None) or {}).get("config")
        if not self.accts.get("accounts") or not isinstance(held, dict) or _unknown(held):
            return []
        try:
            cur = read_watched("config")
        except Exception:  # noqa: BLE001
            return []
        return [] if _unreadable(cur) else config_suspicious(held, cur)[:20]

    def _hardens_from(self, key: str, held, cur) -> bool:
        """¿Pasar de `held` a `cur` solo endurece (o es contabilidad de Arx)?"""
        if key == "config":
            return not config_suspicious(held, cur)
        if key == "remote":
            return _remote_hardens(held, cur)
        return _hardens_state(key, cur)

    def _accounts_against_seal(self) -> None:
        """Al arrancar: las cuentas del disco frente a las que el gate dejó selladas. Distintas (cambiadas con el gate
        parado), o que faltan o no se leen: el gate sigue con las suyas, con o sin TPM (se puede entrar, y revert rehace
        el fichero), y avisa en crítico. Tras una bajada o una retirada con permiso (W2), el disco. Sin poder comprobar
        el estado todavía, como sin referencia; lo del disco queda aparte para mirarlo al comprobarlo."""
        sealed = getattr(self, "sealed", None) or {}
        if sealed.get("verdict") in STRICT_AT_START:
            if sealed.get("verdict") == "unavailable":
                self._accts_waiting = (json.loads(json.dumps(self.accts)),
                                       dict(self.accts_unknown) if self.accts_unknown is not None else None)
            out = self._accounts_without_reference()
            if sealed.get("verdict") == "unavailable":
                self._accts_strict = json.loads(json.dumps(self.accts))
            if out:
                self.__dict__.setdefault("_early_events", []).append(
                    {"at": time.time(), "action": "self_state_tampered", "file": "accounts", "what": out, "by": None})
            return
        photo = sealed.get("accounts_photo")
        if sealed.get("reseal") or not isinstance(photo, dict) or not photo.get("accounts"):
            return
        have = self.accts.get("accounts")
        if have and _accounts_photo(self.accts) == photo:
            return
        early = self.__dict__.setdefault("_early_events", [])
        if have and self._relay_alive():
            # Y2: hay una orden con un pase vivo del gate de antes que repetirá su anuncio: el aviso, del vigilante tras
            # START_GRACE_S si no llega (y también si el fichero vuelve sin anuncio)
            self.watch["accounts"] = {"sig": None, "since": time.monotonic(), "told": None, "grace": START_GRACE_S,
                                      "stopped": True}
        elif have:
            try:
                cur, _mark = self._read_accounts()
            except Exception:  # noqa: BLE001
                cur = None
            names = sorted(n for n in set(have) | set(photo["accounts"])
                           if have.get(n) != photo["accounts"].get(n))
            self.watch["accounts"] = {"sig": None, "since": 0.0, "told": _cur_digest(cur) if cur else None}
            early.append({"at": time.time(), "action": "self_state_tampered", "file": "accounts",
                          "what": names[:12], "by": None, "while_stopped": True})
        else:
            early.append({"at": time.time(), "action": "self_state_tampered", "file": "accounts", "what": [],
                          **(self.accts_unknown or {"missing": True})})
        held = dict(getattr(self, "_held_start", None) or {})
        try:
            disk = (read_capped(config.secrets_path()) or {}).get("accounts_totp") or {}
        except (ValueError, RecursionError):
            disk = {}
        # W1: como al arrancar (snapshot con prefer_held): el secreto que guarda el gate por delante; el del disco, solo
        # si el gate no tiene ninguno de esa cuenta (un alta que aún no tomó)
        secrets_ = {n: held.get(n) or disk.get(n) for n in photo["accounts"]}
        self.accts = {**photo, "secrets": {n: v for n, v in secrets_.items() if isinstance(v, str) and v}}
        self.accts_unknown = None

    def _accounts_without_reference(self) -> list[str]:
        """W5: sin estado con que comparar las cuentas (falsificado o desaparecido), lo que Arx dejó la última vez en su
        resumen (accounts-summary.json, en el directorio de estado): una cuenta que no está no se toma, y ninguna sube
        de papel, de permisos ni de estado. Devuelve las que no se tomaron tal cual."""
        from arx import accounts
        try:
            summary = (config.read_json(config.state_dir() / config.ACCOUNTS_SUMMARY, {}) or {}).get("accounts")
        except (OSError, SystemExit, ValueError, AttributeError):
            summary = None
        have = self.accts.get("accounts") or {}
        if not have:
            return []
        if not isinstance(summary, dict):
            # Z1: sin resumen, como sin estado: ninguna cuenta del disco se toma (desconocidas, y se dice). Aquí solo se
            # llega con el estado falsificado o desaparecido, nunca en una primera vez
            self.accts = {"accounts": {}, "secrets": {}, "doc": {}}
            self.accts_unknown = {"missing": True, "summary": False}
            return []
        rank = {r: i for i, r in enumerate(accounts.ROLES)}   # 0: el que más puede
        prints = config._account_summary({"accounts": have})
        kept, out = {}, []
        for name, a in have.items():
            s = summary.get(name)
            if not isinstance(s, dict) or not isinstance(a, dict):
                out.append(name)
                continue
            mine = prints.get(name) or {}
            # Y4: la clave, las llaves y la semilla, como las dejó Arx la última vez: si no casan, esa cuenta no se toma
            if any(f in s and s.get(f) != mine.get(f) for f in ("key", "keys", "seed")):
                out.append(name)
                continue
            b = dict(a)
            if rank.get(a.get("role"), -1) < rank.get(s.get("role"), len(rank)):
                b["role"] = s.get("role")
            perms, allowed = set(a.get("perms") or []), set(s.get("perms") or [])
            if not perms <= allowed:
                b["perms"] = sorted(perms & allowed)
            if a.get("status") == "active" and s.get("status") != "active":
                b["status"] = s.get("status")
            if b != a:
                out.append(name)
            kept[name] = b
        self.accts = {**self.accts, "accounts": kept,
                      "secrets": {n: v for n, v in (self.accts.get("secrets") or {}).items() if n in kept}}
        return sorted(out)

    def _attest(self, key: str, seen=None) -> dict:
        """¿Lo que hay en disco es lo que alguien con cuenta dejó? Lo pregunta el guardián antes de obedecer una
        pausa o el modo «observar». Con `seen` (la huella de lo que leyó quien pregunta: watched_print), solo si es
        también lo que lee el gate: con dos vistas del disco (otro sistema de ficheros encima en una de ellas), lo que
        el gate no ha visto no se da por bueno."""
        if key not in ("config", "mode", "pause", "remote"):
            return {"ok": False, "why": "file"}
        cur = read_watched(key)
        if seen is not None and str(seen) != watched_print(cur):
            return {"ok": True, "same": False, "accounts": bool(self.accts.get("accounts")), "why": "view"}
        if _unreadable(cur):
            return {"ok": True, "same": False, "accounts": bool(self.accts.get("accounts"))}
        if key == "remote":
            return {"ok": True, "same": cur == self.files.get(key) or _remote_hardens(self.files.get(key), cur),
                    "accounts": bool(self.accts.get("accounts"))}
        return {"ok": True, "same": cur == self.files.get(key) or (key != "config" and _hardens_state(key, cur)),
                "accounts": bool(self.accts.get("accounts"))}

    def _permit(self, req: dict, pid) -> dict:
        """01-H3: el permiso de quitar Arx o bajarlo de versión lo guarda el gate, 15 min, para eso y nada más. Antes
        era un fichero firmado con un HMAC cuya llave estaba en secrets.json: root lo falsificaba."""
        from arx import accounts
        g = self._grant(req.get("grant"), pid, use="permit")
        what = str(req.get("what") or "")
        if not g or not g["full"] or g["perm"] != "configure" or what not in ("remove", "downgrade"):
            return {"ok": False, "why": "grant"}
        # verificación S5/C7: la acción que se firmó dice qué se permite (quitar, o a qué versión volver)
        want = "authorize-upgrade --remove" if what == "remove" else f"authorize-upgrade --to {req.get('to') or ''}"
        if g["op"] != accounts._slug(want):
            return {"ok": False, "why": "grant"}
        until = time.time() + PERMIT_TTL_S
        self.permits[what] = {"what": what, "to": str(req.get("to") or "")[:48] or None, "by": g["account"],
                              "until": until, "used_at": None, "gate": True}
        self._event("self_permit", account=g["account"], what=what, to=self.permits[what]["to"], until=until)
        out = {"ok": True, "until": until}
        if what == "remove":   # quitarlo pasa por parar el servicio: la misma cuenta abre también la ventana
            out["window"] = self._unlock_until(until, pid, "unlock", account=g["account"]).get("until")
        if what == "downgrade" and totp_back_for(self.permits[what]["to"]):
            # y la clave de quien firmó la bajada, con el coste de scrypt que esa versión lee (2^15; desde 0.1.2 se
            # guarda con 2^17 y 0.1.1.1 no puede comprobarla: «wrong key» tras bajar, medido en cobr-d13). Llega en
            # claro por este socket, como en cada autorización; se comprueba aquí con la foto del gate, y el hash nuevo
            # se le propone a la CLI como la migración de coste de siempre (`adopt` lo acepta de esa cuenta)
            a = (self.accts.get("accounts") or {}).get(g["account"]) or {}
            pw = req.get("pw")
            if isinstance(pw, str) and pw and accounts.verify_pw(pw, a.get("pw")):
                legacy = accounts.hash_pw(pw, n=accounts.LEGACY_SCRYPT_N)
                self.auth.setdefault("rehash", {})[g["account"]] = legacy
                out["rehash"] = legacy
        if what == "downgrade" and totp_back_for(self.permits[what]["to"]) and not self.totp_wait:
            # verificación de 0c8abc4: un Arx anterior a que los secretos vivieran con el gate solo los busca en
            # secrets.json. Con el permiso de esa bajada (la cuenta lo firmó), se devuelven a la CLI que lo pidió, por
            # este socket; ella los escribe en secrets.json justo antes de la bajada. Mientras dure el permiso, el
            # gate no los anuncia como suyos (el guardián no los vuelve a quitar de allí)
            # verificación de e8f946b: solo el de quien firma (como su clave con el coste de antes). Antes iban los de
            # todas las cuentas, y una admin con «configure» se llevaba el del superadmin
            mine = self._held().get(g["account"])
            out["totp"] = {g["account"]: mine} if mine else {}
            self.permits[what]["totp_back"] = True
            self.permits[what]["totp_names"] = sorted(out["totp"])   # B2: al irse, solo eso sale de su fichero
            self._event("self_totp_handed_back", account=g["account"], to=self.permits[what]["to"],
                        n=len(out["totp"]))
        return out

    def _resealed(self) -> dict:
        """B1: este gate tomó el disco al arrancar por la marca de una bajada o retirada con permiso (Y3). Qué era y qué
        cuentas cambiaron respecto a la foto sellada de antes (las escribió la otra versión, o se hicieron mientras)."""
        mark = (self.sealed or {}).get("reseal") or {}
        before = ((self.sealed or {}).get("accounts_photo") or {}).get("accounts") or {}
        now_ = (self.accts or {}).get("accounts") or {}
        changed = sorted(n for n in set(before) | set(now_) if before.get(n) != now_.get(n))[:32]
        return {"what": mark.get("what"), "left": isinstance(mark.get("left"), dict),
                "to": (mark.get("left") or {}).get("to"), "changed": changed}

    def _permit_check(self, what: str, to, pid=None) -> dict:
        """El permiso vigente para eso, o ninguno. Contestar no lo gasta ni lo da por usado: eso lo anota el gate, con
        quién preguntó, cuando pregunta quien lo va a usar (un gestor de paquetes de verdad, el guardián o el propio
        proceso). «counted»: si con esta pregunta quedó anotado su uso (o ya lo estaba)."""
        from arx.modules import upgrade_permit as up
        p = self.permits.get(what)
        now = time.time()
        if p and p["until"] <= now:
            self.permits.pop(what, None)
            p = None
        if p and what == "downgrade" and not (to and p.get("to") and up.same_version(p["to"], str(to))):
            p = None
        out = {"ok": True, "accounts": bool(self.accts.get("accounts")), "permit": dict(p) if p else None}
        if p and not p.get("used_at") and self._permit_counts(p, pid, out["permit"]):
            p["used_at"] = now          # quien pregunta primero lo apunta y avisa: un aviso, no cuatro
            # W2: la bajada o la retirada se está haciendo con permiso; otra versión (o ninguna) puede cambiar lo
            # vigilado mientras tanto. Queda dicho, sellado: en el arranque siguiente se toma el disco y se sella de nuevo
            self._reseal = {"what": what, "at": now, "program": _program_id()}   # Y3: con el programa de ahora
            self._persist_auth()
        return out

    def _permit_counts(self, p: dict, pid, reply: dict) -> bool:
        """¿Quien pregunta por ese permiso es quien lo usa? Lo es un hijo de un gestor de paquetes de verdad, el guardián
        y este proceso: queda anotado y avisado con quién. De otro (alguien que mira a mano) se anota la primera vez que
        preguntó, y el permiso sigue sin usar."""
        from arx.modules import upgrade_permit as up
        by = {"pid": pid, "comm": _comm(pid) if pid else None}
        if pid is not None and (pid == os.getpid() or is_service(pid)):
            by["via"] = "arx"
        elif (via := up.asking_manager(pid)) is not None:
            by["via"], by["via_pid"] = via
            st = _stat(via[1]) if isinstance(via[1], int) else None
            if st:
                by["via_born"] = st[1]   # B1: la transacción que lo usó, por su gestor (pid y nacimiento)
        reply["counted"] = "via" in by
        if "via" in by:
            p["used_by"] = by
            self._event("self_permit_used", account=p.get("by"), what=p.get("what"), to=p.get("to"), peer=pid,
                        comm=by["comm"], via=by["via"], via_pid=by.get("via_pid"))
            return True
        if not p.get("asked"):
            p["asked"] = True
            self._event("self_permit_asked", account=p.get("by"), what=p.get("what"), to=p.get("to"), peer=pid,
                        comm=by["comm"])
        return False

    def _trust(self, req: dict, pid) -> dict:
        """Verificación O-N3: una cuenta con el permiso «accounts» (su clave, y su firma si tiene llave) responde de este
        gate tras un reinicio con otras cuentas; el guardián vuelve a aceptar sus ventanas y lo avisa por los canales.

        Verificación final N2: lo firmaba cualquier cuenta de ESTE gate, también una que root escribió antes de
        reiniciarlo. Ahora, si el guardián le dijo de quién se fiaba antes (`distrust`), solo vale una de esas cuentas
        demostrando una credencial de entonces (la misma clave guardada o una llave de entonces). Sin ninguna, la salida
        es reiniciar el servidor."""
        g = self._grant(req.get("grant"), pid, use="trust")
        if not g or not g["full"] or g["perm"] != "accounts":
            return {"ok": False, "why": "grant"}
        if g["account"] not in self._vouchers():     # un subadmin no gobierna las cuentas
            return {"ok": False, "why": "account"}
        d = getattr(self, "distrust", None)
        checked = False
        if d is not None:
            known = (d.get("vouchers") or {}).get(g["account"]) if isinstance(d.get("vouchers"), dict) else None
            if not (isinstance(known, list) and set(g.get("prints") or []) & set(known)):
                self._event("self_trust_refused", account=g["account"])
                return {"ok": False, "why": "unknown"}
            checked = True
        self.trusted = {"account": g["account"], "at": time.time(), "started": self.started,
                        "accounts": _accounts_print(self.accts), "prints": list(g.get("prints") or []),
                        "checked": checked}
        self.distrust = None
        self._event("self_gate_trusted", account=g["account"])
        return {"ok": True}

    def _tree_accept(self, req: dict, pid) -> dict:
        """`arx protect tree-accept <árbol>`: una cuenta con «configure» (su clave, y su firma si tiene llave) acepta la
        carpeta que la ruta de un árbol valioso da ahora; la de antes deja de protegerse (y se avisa)."""
        from arx import accounts
        from arx.modules import kshield
        asked = str(req.get("tree") or "")[:4096]
        g = self._grant(req.get("grant"), pid, use="tree_accept")
        if not g or not g["full"] or g["perm"] != "configure" or g["op"] != accounts._slug(f"protect tree-accept {asked}"):
            self._event("self_auth_refused", peer=pid, comm=_comm(pid) if pid else None,
                        account=(g or {}).get("account"), channel="local", why="grant", perm="configure")
            return {"ok": False, "why": "grant"}
        v = kshield.valuable_settings(config.load_config())   # la ruta como se escriba: la del árbol configurado
        norm = os.path.normpath(asked) if asked.startswith("/") else None
        real = next((r for r, name in (v.get("names") or {}).items() if norm in (os.path.normpath(name), r)), None)
        if norm is None or real is None or real not in v["trees"]:
            return {"ok": False, "why": "not_tree"}
        name = (v.get("names") or {}).get(real, real)
        self.__dict__.setdefault("_vt_accept", set()).add(name)
        self.__dict__.setdefault("_vt_accept_by", {})[real] = g["account"]
        self._vt_released_last = []
        if getattr(self, "kc", None) is not None:
            self._valuable_sync(self.kc)
        if real not in (self.__dict__.get("_vt_released_last") or []):
            return {"ok": False, "why": "nothing", "tree": name}
        return {"ok": True, "tree": name}

    def _vouchers(self) -> dict:
        """{cuenta: huellas de sus credenciales} de las cuentas en uso que gobiernan las cuentas (superadmin y admins:
        las que pueden responder del gate). El guardián las recuerda mientras se fía del gate (verificación final N2)."""
        from arx import accounts
        return {n: accounts.credential_prints(a) for n, a in sorted((self.accts.get("accounts") or {}).items())
                if isinstance(a, dict) and a.get("status") in ("active", "pending")
                and a.get("role") in ("superadmin", "admin")}

    def _distrust(self, req: dict) -> dict:
        """El guardián deja de fiarse de este gate (verificación final N2) y le dice qué cuentas, con qué credenciales,
        conocía del gate anterior. Vive solo en la memoria del gate (root no puede editarla ni con el guardián
        reiniciado) y el primero que lo dice manda: no se reescribe."""
        if getattr(self, "distrust", None) is None:
            v = req.get("vouchers")
            self.distrust = {"at": time.time(),
                             "vouchers": {str(k)[:32]: [str(x)[:40] for x in (p or [])][:16]
                                          for k, p in list(v.items())[:64] if isinstance(p, list)}
                             if isinstance(v, dict) else None}
        return {"ok": True, "distrust": True}

    def _reopen(self, req: dict, pid) -> dict:
        from arx import accounts
        g = self._grant(req.get("grant"), pid, use="reopen")
        name = str(req.get("account") or "")[:32]
        accts = self.accts.get("accounts") or {}
        me, target = accts.get(g["account"]) if g else None, accts.get(name)
        if not g or not g["full"] or not me or not target or not (
                g["account"] == name or accounts.can_manage({**me, "name": g["account"]}, {**target, "name": name})):
            return {"ok": False, "why": "grant"}
        box = (self.auth.get("fails") or {}).get(name) or {}
        chan = req.get("channel")
        for c in [c for c in box if chan is None or c == chan or str(c).split(":", 1)[0] == chan]:
            box.pop(c, None)
        self.auth.pop("prudent", None)   # T9: quien reabre lo hace con un pase completo (estaba ahí y se autenticó)
        self._persist_auth()             # reabierto también para el gate que venga después
        return {"ok": True}

    def watch_files(self, now: float | None = None) -> None:
        """En cada repaso (2 s): ¿cambió algo de lo vigilado sin que nadie con cuenta lo anunciara? Un `stat` por
        fichero; solo si cambió se lee. Lo que solo endurece (o es contabilidad de Arx) se da por bueno; lo demás espera
        WATCH_GRACE_S al anuncio de quien lo cambió y, si no llega, es un aviso crítico (una vez por contenido)."""
        from arx import accounts
        if getattr(self, "accts_unknown", None) is not None:
            self._accounts_back()
        if not self.accts.get("accounts"):
            return   # sin cuentas en la foto no hay «cambio autenticado» posible: lo vigila la palabra, como siempre
        # el plazo con el reloj monotónico: un salto de la hora de pared (la primera sincronización tras arrancar, una
        # VM que despierta) no convierte un cambio aún por anunciar en un aviso al momento
        now = time.monotonic() if now is None else now
        for key in WATCHED:
            sig = _watch_sig(key)
            w = self.watch.setdefault(key, {"sig": None, "since": 0.0, "told": None})
            if sig == w["sig"] and not w["since"]:
                continue
            w["sig"] = sig
            mark = None
            if key == "accounts":
                cur, mark = self._read_accounts()
            if key == "accounts" and mark is not None:
                cur, same, what = mark, False, []
            elif key == "accounts":
                same = cur == self.accts
                what = sorted(n for n in set(cur["accounts"]) | set(self.accts.get("accounts") or {})
                              if cur["accounts"].get(n) != (self.accts.get("accounts") or {}).get(n)
                              or cur["secrets"].get(n) != (self.accts.get("secrets") or {}).get(n)) + \
                    [k for k in accounts.DOC_FIELDS if cur["doc"].get(k) != (self.accts.get("doc") or {}).get(k)]
            else:
                cur = read_watched(key)
                same = cur == self.files.get(key)
                what = []
                if _unreadable(cur):
                    mark, same = cur, False
                elif not same and _unknown(self.files.get(key)) and self._as_sealed(key, cur):
                    self.files[key], same = cur, True     # U4: lo repuesto cuadra con lo sellado: sale de desconocido
                    self._event("self_state_restored", file=key)
                elif not same and key == "config":
                    what = config_suspicious(self.files.get(key), cur)
                    if not what:                      # solo endurece, o es contabilidad: se adopta sin más
                        self.files[key], same = cur, True
                    elif isinstance(self.files.get(key), dict) and not _unknown(self.files.get(key)):
                        # lo que endurece se toma aunque otra clave siga sin avalar (esa, como estaba: se avisa)
                        self.files[key] = with_vouched(self.files[key], cur, what)
                elif not same and key == "remote":
                    if _remote_hardens(self.files.get(key), cur):   # quitar o desconfiar de un equipo solo endurece
                        self.files[key], same = cur, True
                    else:
                        what = _remote_differ(self.files.get(key), cur)
                elif not same and _hardens_state(key, cur):
                    self.files[key], same = cur, True
                elif not same and key in SERVICE_ONLY and self._expected(key, cur):
                    self.files[key], same = cur, True   # lo que el guardián anunció antes de escribirlo
                    self._service_file_adopted(key, cur)
            if same:
                if w.get("stopped") and not w.get("told"):
                    # Y2: cambiado con el gate parado y devuelto sin anuncio: lo que lo leyó mientras vio otra cosa
                    self._event("self_state_tampered", file=key, what=[], while_stopped=True, undone=True)
                w.update(since=0.0, told=None)
                w.pop("grace", None)
                w.pop("stopped", None)
                continue
            if not w["since"]:
                w["since"] = now
                continue
            if now - w["since"] < w.get("grace", WATCH_GRACE_S):
                continue
            digest = _cur_digest(cur)
            if w["told"] != digest:
                w["told"] = digest
                self._event("self_state_tampered", file=key, what=[str(x)[:60] for x in what[:12]], **(mark or {}),
                            **({"while_stopped": True} if w.get("stopped") else {}))
        self._persist_if_changed()   # V3: lo que el vigilante tomó (lo que endurece, lo que vuelve), sellado ya

    def _as_sealed(self, key: str, cur) -> bool:
        """U4: ¿lo que hay ahora en disco es justo lo que el gate tenía avalado la vez anterior (lo sellado)?"""
        photos = (getattr(self, "sealed", None) or {}).get("photos") or {}
        return key in photos and photos[key] == cur      # V1: solo lo mismo que lo sellado, nunca «parecido»

    def _accounts_back(self) -> None:
        """U1: las cuentas eran desconocidas al arrancar; si ahora se leen y son las que el gate dejó selladas, vuelven."""
        want = (getattr(self, "sealed", None) or {}).get("accounts_photo")
        if not want:
            return
        try:
            cur, mark = self._read_accounts()
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.Keeper._accounts_back", _err)
            return
        if mark is None and cur and cur.get("accounts") and _accounts_photo(cur) == want:
            self.accts, self.accts_unknown = cur, None
            self.watch = {}
            self._event("self_state_restored", file="accounts")

    def _read_accounts(self) -> tuple[dict | None, dict | None]:
        """La foto de las cuentas del disco con el cargador estricto (accounts.json y secrets.json), sin tocarlo: (foto,
        None), o (None, la marca de por qué no se acepta)."""
        from arx import accounts
        try:
            data = read_capped(config.config_dir() / "accounts.json")
            sec = read_capped(config.secrets_path())
        except TooLarge as e:
            return None, {"too_large": e.size}
        except (ValueError, RecursionError):
            return None, {"unreadable": True}
        snap = accounts.snapshot(held=self._held(), data=data if isinstance(data, dict) else {},
                                 secrets_data=sec if isinstance(sec, dict) else {})
        aside = getattr(self, "_seeds_aside", None) or {}
        if aside:
            # S1: una semilla de secrets.json que el gate dejó sin tomar (_vouch_seeds) no es un cambio mientras siga
            # siendo la misma; otra distinta, sí
            snap["secrets"] = {n: v for n, v in (snap.get("secrets") or {}).items() if aside.get(n) != v}
        return snap, None

    def _accounts_status(self) -> dict | None:
        """Quién administra en los mapas del núcleo (gatefix): cuántas cuentas, y cuántas dijo el guardián."""
        acc = getattr(self, "accounts", None)
        if acc is None:
            return None
        known = dict(getattr(acc, "known", None) or {})
        return {"admins": sum(1 for v in known.values() if v), "nonadmins": sum(1 for v in known.values() if v is False),
                "unknown": sum(1 for v in known.values() if v is None),
                "from_guard": len(getattr(acc, "told", None) or {})}

    def _adopt_accounts(self, word: str, pid) -> dict:
        """rc14: el gate arrancó sin cuentas (protegía la palabra) y ya existe el superadmin. Solo la palabra de SU
        arranque hace que adopte las cuentas de ahora: quien escribe accounts.json como root no abre nada con eso.
        0.1.2: si arrancó sin palabra ni cuentas (una instalación nueva), toma las primeras que aparecen."""
        if self.accts.get("accounts"):
            return {"ok": False, "why": "has_accounts"}
        if getattr(self, "accts_unknown", None) is not None:
            return {"ok": False, "why": "unknown"}   # Y2: ni con la palabra: las de este arranque no se pudieron leer
        if not self.word:
            disk, mark = self._read_accounts()
            return self._first_accounts(disk, pid) if mark is None else {"ok": False, "why": "snapshot"}
        if not word or not config.verify_word(word, self.word or {}):
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unlock_refused", "peer": pid,
                                    "comm": _comm(pid) if pid else None})
            return {"ok": False, "why": "word"}
        snap, _mark = self._read_accounts()
        if not (snap or {}).get("accounts"):
            return {"ok": False, "why": "no_accounts"}
        self.accts = snap
        self._accts_vouched = True          # D1: avalado por una cuenta (o la palabra), no por el disco
        self._baseline_files()
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_accounts_adopted", "peer": pid,
                                "accounts": sorted(snap["accounts"])})
        return {"ok": True}

    def _inline(self, req: dict, pid, perm: str) -> tuple[str | None, str]:
        """Las credenciales escritas dentro de la propia petición (el camino de antes de los pases): se comprueban
        igual, contra la foto. Devuelve (por qué no, cuenta)."""
        from arx import accounts
        name = str(req.get("account") or "")[:32]
        resting = config.disk_resting()
        if resting and not self._state_writable():
            return self._rest_why(), name   # 0.1.2 · apagado: ver _authorize
        why, _info = accounts.verify_request(self.accts, self.auth, {**req, "account": name, "perm": perm,
                                                                     "channel": accounts.LOCAL, "mode": None},
                                             lock=self.state_lock, require_key=self._require_key(),
                                             seen=self._seen_now())
        if why:
            self._event("self_auth_refused", peer=pid, comm=_comm(pid) if pid else None, account=name,
                        channel=accounts.LOCAL, why=why, perm=perm)
        # como en _authorize: el fallo o el código gastado, guardado (un reinicio del gate no los olvida)
        if not self._persist_auth(now=resting and not why) and resting and not why:
            return self._rest_why(), name
        return why, name

    def _rest_why(self) -> str:
        """Por qué el gate no toma ahora un código: un apagado en curso, o sus directorios aún sin volver a montarse."""
        return "shutting_down" if self.shutdown or config.rest_held() is None else "disk_away"

    def _refresh_accounts(self, req: dict, pid) -> dict:
        """rc14 (B1): tras cambiar SU clave, quien lo hizo, con las credenciales de la foto de antes, hace que el gate
        adopte la de ahora. Solo lo suyo: nunca añade ni cambia otra cuenta (revisión de pista D, HZ#3). Desde la
        0.1.2 cada operación de cuentas lo anuncia con su pase (`wrote`); esto queda para quien llegue con lo escrito."""
        from arx import accounts
        why, name = self._inline(req, pid, "accounts")
        if why:
            return {"ok": False, "why": why}
        try:
            disk, mark = self._read_accounts()
        except Exception:  # noqa: BLE001
            return {"ok": False, "why": "snapshot"}
        if mark is not None:
            return {"ok": False, "why": "snapshot"}
        new, _refused = accounts.adopt(self.accts, disk, name, "accounts", self.auth, targets=[name])
        self.accts = new
        self._accts_vouched = True          # D1: avalado por una cuenta (o la palabra), no por el disco
        self._event("self_accounts_adopted", peer=pid, accounts=sorted(new.get("accounts") or {}), by=name)
        return {"ok": True}

    def _take_unit_limits(self, d: dict) -> None:
        """Los topes aceptados del estado comprobado: los que no valen (por debajo del mínimo de su unidad, escritos a
        mano) se ignoran y se dice."""
        self.auth["unit_limits"] = clean_unit_limits(d)
        dropped = unit_limits_dropped(d)
        if not dropped:
            return
        ev = {"at": time.time(), "action": "self_unit_limits_ignored", "units": dropped}
        if hasattr(self, "lock") and hasattr(self, "events"):
            with self.lock:
                self.events.append(ev)
        else:   # al arrancar aún no hay self.events (_load_auth va antes)
            self.__dict__.setdefault("_early_events", []).append(ev)

    def _unit_limits(self, req: dict, pid) -> dict:
        """`arx protect limits`: los topes de una unidad de Arx que una cuenta con «configure» acepta (o vuelve a los
        de su unidad, sin `set`). Se guardan en el estado del gate y se abre una ventana corta para que systemd los
        aplique (fuera de una ventana, pid 1 no escribe los topes de Arx)."""
        from arx import accounts
        unit = str(req.get("unit") or "")
        props = req.get("set") if isinstance(req.get("set"), dict) else {}
        if unit not in LIMITS_UNITS.values() or limits_why(props, unit):
            return {"ok": False, "why": "limits"}
        if limits_in_use_why(unit, props):
            return {"ok": False, "why": "in use"}
        g = self._grant(req.get("grant"), pid, use="limits")
        if not g or not g["full"] or g["perm"] != "configure" or g["op"] != accounts._slug(limits_action(unit, props)):
            self._event("self_auth_refused", peer=pid, comm=_comm(pid) if pid else None,
                        account=(g or {}).get("account"), channel="local", why="grant", perm="configure")
            return {"ok": False, "why": "grant"}
        with self.state_lock:
            box = dict(self.auth.get("unit_limits") or {})
            if props:
                box[unit] = {k: str(v) for k, v in props.items()}
            else:
                box.pop(unit, None)
            self.auth["unit_limits"] = box
        self._persist_auth(now=True)
        self._event("self_unit_limits", account=g["account"], unit=unit, limits=props)
        # la ventana, solo si no había otra abierta (una que ya estuviera, ni se alarga ni se acorta), y corta: la CLI
        # la cierra en cuanto systemd los aplica (opened le dice que es suya)
        if self.unlocked_until > time.time():
            return {"ok": True, "until": self.unlocked_until, "opened": False, "unit_limits": box}
        out = self._unlock_until(time.time() + LIMITS_WINDOW_S, pid, "limits", account=g["account"])
        return {**out, "opened": bool(out.get("ok", True)), "unit_limits": box}

    def _unlock_account(self, req: dict, pid) -> dict:
        """rc14: la ventana (o la de módulos) con una cuenta. 0.1.2: con el pase que el gate ya le dio («maintain» o
        «configure», con su clave; y con la firma de su llave si la cuenta tiene alguna) o con lo escrito en la propia
        petición, comprobado aquí contra la foto. Abrir ya no adopta lo que haya en disco: eso lo hace cada cambio
        autenticado, y solo lo que su cuenta puede cambiar."""
        if req.get("grant") is not None:
            g = self._grant(req.get("grant"), pid,
                            use="unlock_modules" if req.get("scope") == "modules" else "unlock")
            if not g or not g["full"] or g["perm"] not in ("maintain", "configure"):
                self._event("self_auth_refused", peer=pid, comm=_comm(pid) if pid else None,
                            account=(g or {}).get("account"), channel="local", why="grant", perm="maintain")
                return {"ok": False, "why": "grant"}
            name = g["account"]
        else:
            why, name = self._inline(req, pid, "maintain")
            if why:
                return {"ok": False, "why": why}
        if req.get("scope") == "modules":
            from arx.modules import modguard
            try:
                minutes = max(1, min(modguard.UNLOCK_MAX_MIN, int(req.get("minutes") or 10)))
            except (TypeError, ValueError):
                minutes = 10
            self.mod_unlocked_until = time.time() + 60 * minutes
            self._mod_unlocked_by = name           # rev-gatepin15: quién la abrió (_revoke_with)
            # la de módulos, por la sesión que la abrió (como las de cuenta): acaba con ella
            opened = self._window_opened(req, pid)
            self._sync_modules()
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_modules_unlock", "peer": pid,
                                    "until": self.mod_unlocked_until, "account": name, "session": opened["session"]})
            return {"ok": True, "until": self.mod_unlocked_until, **opened}
        try:
            minutes = max(1, min(UNLOCK_MAX_MIN, int(req.get("minutes") or 5)))
        except (TypeError, ValueError):
            minutes = 5
        return self._unlock_until(time.time() + 60 * minutes, pid, "unlock", account=name)

    def _unlock(self, word: str, minutes, pid) -> dict:
        if not word or not config.verify_word(word, self.word or {}):
            # la palabra de config.json, cambiada después del arranque: la de antes la abre una vez y se adopta la
            # nueva (quien cambia config.json como root no abre nada con eso). Se avisa bajo, no como un intento
            try:
                current = (config.load_config() or {}).get("auth_word")
            except Exception:  # noqa: BLE001
                current = None
            stale = bool(word and current and current != self.word and config.verify_word(word, current))
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unlock_stale" if stale else "self_unlock_refused",
                                    "peer": pid, "comm": _comm(pid) if pid else None})
            return {"ok": False, "why": "stale_word" if stale else "word"}
        try:
            minutes = max(1, min(UNLOCK_MAX_MIN, int(minutes or 5)))
        except (TypeError, ValueError):
            minutes = 5
        return self._unlock_until(time.time() + 60 * minutes, pid, "unlock")

    def _unlock_modules(self, word: str, minutes, pid, req: dict | None = None) -> dict:
        from arx.modules import modguard
        if not word or not config.verify_word(word, self.word or {}):
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unlock_refused", "peer": pid,
                                    "comm": _comm(pid) if pid else None})
            return {"ok": False, "why": "word"}
        try:
            minutes = max(1, min(modguard.UNLOCK_MAX_MIN, int(minutes or 10)))
        except (TypeError, ValueError):
            minutes = 10
        self.mod_unlocked_until = time.time() + 60 * minutes
        self._mod_unlocked_by = None             # rev-gatepin16 (N1): por palabra, de ninguna cuenta
        opened = self._window_opened(req or {}, pid)      # con la palabra, también de la sesión que la abre
        self._sync_modules()
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_modules_unlock", "peer": pid,
                                "until": self.mod_unlocked_until, "session": opened["session"]})
        return {"ok": True, "until": self.mod_unlocked_until, **opened}

    def _unlock_until(self, until: float, pid, what: str, account: str | None = None) -> dict:
        self.unlocked_until = until
        self.last_window = until or time.time()
        try:
            self._window_to_set()
        except Exception as _err:  # noqa: BLE001 - la ventana se abre igual
            vitals.swallowed("selfprotect.Keeper._unlock_until", _err)
        # B101: quién la abrió, de lo que el kernel dice del proceso que lo pidió (su loginuid y su sesión de
        # auditoría); cerrarla (o abrir otra) acaba la anterior ahora
        from arx.modules import opwrites
        now, nb = time.time(), opwrites.boot_now()
        for w in self.windows:
            w["until"] = min(w["until"], now)
            if isinstance(w.get("b_until"), (int, float)):
                w["b_until"] = min(w["b_until"], nb)
        ident = _session_of(pid, self._peer_pidfd_of(pid) if hasattr(self, "_peer_pidfd_of") else None) \
            if account and until > now else None
        if ident:
            # revisión global (B101-6): también por el reloj desde el arranque (b_*), que no salta con la hora
            self.windows = (self.windows + [{"account": account, "loginuid": ident[0], "ses": ident[1], "since": now,
                                             "until": until, "b_since": nb,
                                             "b_until": nb + max(0.0, until - now),
                                             **_session_anchor(pid, ident[1])}])[-WINDOWS_KEPT:]
        try:
            self._valuable_windows()
        except Exception as _err:  # noqa: BLE001 - la ventana se abre igual
            vitals.swallowed("selfprotect.Keeper._unlock_until", _err)
        if (hook := getattr(self, "on_window", None)) is not None:
            try:
                hook()   # el gate marca (o deja de marcar) antes de que la ventana se dé por abierta (o cerrada)
            except Exception as _err:  # noqa: BLE001 - la ventana se abre igual
                vitals.swallowed("selfprotect.Keeper._unlock_until", _err)
        until_ns = time.monotonic_ns() + int(max(0.0, until - time.time()) * 1e9) if until else 0
        if self.sg is not None:
            self.sg.unlock(until_ns)
        if (cg := _sysctl_guard(self)) is not None:
            cg.window(until_ns)
        self._core_window()
        if what == "unlock":   # también se adopta la palabra de ahora (la cambiaste con la de antes)
            try:
                self.word = (config.load_config() or {}).get("auth_word") or self.word
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.Keeper._unlock_until", _err)
                pass
        with self.lock:
            self.events.append({"at": time.time(), "action": f"self_{what}", "peer": pid, "until": until,
                                **({"account": account} if account else {})})
        return {"ok": True, "until": until, "session": bool(ident)}

    def abandon(self) -> None:
        """Lo que queda de un Keeper que no llegó a servir porque otro gate de Arx tiene el socket (serve: taken_by):
        se va sin escribir su estado ni tocar el conjunto de los secretos, que siguen siendo del otro."""
        self._follow_stop.set()
        if self._server is not None:
            with contextlib.suppress(OSError):
                self._server.close()
            self._server = None

    def close(self, clock=None, keep_self: bool = False) -> None:
        """`clock` (gate.StopClock): lo que tarda cada tramo, para el diario de la parada. `keep_self`: la
        autoprotección (sg) se queda hasta close_self (el gate que sale la cierra lo último, tras su escritor)."""
        self._closed_in_force = True   # lo que está en vigor deja de decirlo este gate (config.load_config)
        def part(name):
            return clock.part(name) if clock is not None else contextlib.nullcontext()
        _dns_known["gate"] = None
        self._follow_stop.set()
        # lab de relevo: el conjunto, lo primero (son unas escrituras en sus mapas). Lo de después (sellar el estado
        # con otra época del contador, soltar los programas) puede pasar del tope de la parada (gate._watch_stop sale
        # sin ello) y el registro de este gate se quedaba: con la ventana y el guardián ido también, nadie vivo lo
        # sujetaba y el gate siguiente lo esperaba hasta reiniciar el servidor
        with part("secrets"), contextlib.suppress(Exception):
            self.leave_secrets()             # verificación de 0c8abc4: según por qué se va (ver leave_secrets)
        if (kd := self.__dict__.pop("kd", None)) is not None:
            kd.stop()                        # nadie se queda esperando a quien ya no comprueba
        if (cg := _sysctl_guard(self)) is not None:
            with part("sysctl"), contextlib.suppress(Exception):
                cg.leave()                   # después del conjunto: lo que siga fijado en él, se queda
        with part("state"):
            self._close_epoch()
        # los programas del núcleo, a la vez: soltar cada enlace espera al núcleo (un periodo de gracia por
        # trampolín) y en serie se sumaban; la autoprotección (sg), la última
        work = []
        for name, attr in (("cover", "kc"), ("lineage", "lin"), ("maps", "maps"), ("bind", "bt"), ("modules", "mg")):
            obj = getattr(self, attr, None)
            if obj is not None:
                setattr(self, attr, None)
                work.append((name, obj.close))
        with part("programs"):
            close_together(work, clock)
        if not keep_self:
            self.close_self(clock)
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass

    def close_self(self, clock=None) -> None:
        """La autoprotección del núcleo (sg), la última: mientras el proceso del gate vive (con las semillas en
        memoria), el núcleo lo guarda (rev-integra2, G3)."""
        if self.sg is None:
            return
        sg, self.sg = self.sg, None
        with (clock.part("self") if clock is not None else contextlib.nullcontext()):
            sg.close()

    def _close_epoch(self) -> None:
        """Parada en orden: otra época del contador, así una copia del estado de esta vida ya no vale al volver. Una
        vez por parada (el traspaso de una retirada la cierra antes, para llevar el valor con que queda)."""
        if getattr(self, "_epoch_closed", False) or getattr(self, "_auth_nv", None) is None or config.disk_resting():
            return
        self._epoch_closed = True
        try:
            from arx import tpmseal
            self._auth_nv += 1
            self._persist_auth()
            tpmseal.state_commit({"tpm": {"nv": self._auth_nv}})
        except Exception as _err:  # noqa: BLE001 - pararse nunca falla por esto
            vitals.swallowed("selfprotect.Keeper._close_epoch", _err)


def close_together(work: list, clock=None, timeout: float = 10.0) -> None:
    """[(nombre, cerrar)] a la vez, cada uno en su hilo (sin hilos, uno tras otro); `clock`: lo que tardó cada uno."""
    def run(name, fn):
        t = time.monotonic()
        try:
            fn()
        except Exception as _err:  # noqa: BLE001 - cerrar uno no impide cerrar los demás
            vitals.swallowed("selfprotect.close_together.run", _err)
        if clock is not None:
            clock.parts.append((name, time.monotonic() - t))
    threads = []
    for name, fn in work:
        t = threading.Thread(target=run, args=(name, fn), name=f"arx-close-{name}", daemon=True)
        try:
            t.start()
            threads.append(t)
        except RuntimeError:
            run(name, fn)
    end = time.monotonic() + timeout
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))


def _started(birth_ns) -> float | None:
    """La hora en que empezó un proceso, de su nacimiento (ns desde el arranque, con lo suspendido)."""
    try:
        return time.time() - (time.clock_gettime(time.CLOCK_BOOTTIME) - int(birth_ns) / 1e9)
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def _user(uid) -> str | None:
    import pwd
    try:
        if uid is not None and int(uid) & 0x80000000 and int(uid) != 0xFFFFFFFF:   # (kshield.WHO_KTHREAD)
            from arx.modules import kshield
            return kshield.account_label(uid)
        return pwd.getpwuid(int(uid)).pw_name if uid is not None else None
    except (KeyError, ValueError, TypeError, OverflowError):
        return None


IDS_FILE = "arx-bpf-ids.json"


PUBLISH_EVERY_S = 60.0
_published: dict = {"ids": None, "at": 0.0}


def _zfs_dev_ok(d) -> bool:
    """Un disco de un pool de ZFS que manda el guardián: una ruta de /dev ya normalizada (sin «..», «//» ni nada que
    salga de /dev) que hoy es un dispositivo de bloques."""
    import stat as st
    if not isinstance(d, str) or not d.startswith("/dev/") or len(d) >= 256 or "\0" in d or os.path.normpath(d) != d:
        return False
    try:
        return st.S_ISBLK(os.stat(d).st_mode)
    except (OSError, ValueError):
        return False


def _publish_ids(ids, now: float | None = None) -> None:
    """Los ids de los programas y mapas de Arx, para que las comprobaciones de Arx no los pidan (lo negaría el núcleo
    a la CLI, que no es un proceso del servicio). rc12: los mismos ids no se reescriben cada 2 s (0,3 ms): al cambiar,
    al momento; si no, una vez por minuto (por si alguien borró el fichero)."""
    now = time.monotonic() if now is None else now
    ids = frozenset(int(i) for i in ids)
    if ids == _published["ids"] and 0 <= now - _published["at"] < PUBLISH_EVERY_S:
        return
    try:
        config.write_json(config.state_dir() / IDS_FILE, sorted(ids))
        _published.update(ids=ids, at=now)
    except OSError:
        pass


def arx_bpf_ids() -> set[int]:
    try:
        return {int(i) for i in config.read_json(config.state_dir() / IDS_FILE, []) or []}
    except (TypeError, ValueError):
        return set()


def _activated_by_gate(snap: dict, body: str | None, most: int = 8) -> frozenset | None:
    """¿Qué cuentas pendientes en accounts.json tiene el gate ya activas (y nada más distinto)? Las que, pasadas a
    activas, dan la huella del gate; de una en una hasta todas (pocas: como mucho `most` pendientes). None si ninguna
    combinación casa."""
    from itertools import combinations

    from arx import accounts
    accts = snap.get("accounts") or {}
    pending = sorted(n for n, a in accts.items() if isinstance(a, dict) and a.get("status") == "pending")
    if not body or not pending or len(pending) > most:
        return None
    for r in range(1, len(pending) + 1):
        for names in combinations(pending, r):
            flipped = {n: ({**a, "status": "active"} if n in names else a) for n, a in accts.items()}
            if accounts.body_print({**snap, "accounts": flipped}) == body:
                return frozenset(names)
    return None


def gate_holds_accounts(timeout: float = 5.0, sleep=time.sleep) -> bool | tuple:
    """Antes de reiniciar el gate: ¿tiene ya (sellado) lo que hay en accounts.json? Con tope. True sin cuentas, sin gate
    que conteste (nada que perder en él) o cuando coincide. («ahead», cuentas): el gate va por delante (tiene activas esas
    cuentas, cuyo código ya comprobó, y accounts.json aún las dice pendientes: la orden que las activaba no llegó a
    escribirlo): reiniciarlo no pierde nada."""
    from arx import accounts
    if not accounts.exist():
        return True
    deadline = time.monotonic() + timeout
    while True:
        st = ask_gate({"op": "status"}, timeout=2.0) or {}
        if not st or not st.get("accounts"):
            return True
        if "accounts_body" not in st:
            return True                  # un gate de antes, que no lo dice: como hasta ahora
        try:
            snap = accounts.snapshot()
            if st.get("accounts_body") == accounts.body_print(snap):
                return True
            ahead = _activated_by_gate(snap, st.get("accounts_body"))
            if ahead:
                return "ahead", ahead
        except Exception as _err:  # noqa: BLE001 - sin poder leer las cuentas: no se reinicia a ciegas
            vitals.swallowed("selfprotect.gate_holds_accounts", _err)
        if time.monotonic() >= deadline:
            return False
        sleep(0.25)


def _only_activated(read, held) -> bool:
    """¿La cuenta que leyó la orden y la que tiene el gate solo difieren en que el gate ya la activó (su código bueno,
    visto por él)? Lo leído, un paso por detrás: no es un cambio de nadie."""
    return isinstance(read, dict) and isinstance(held, dict) and read.get("status") == "pending" \
        and held.get("status") == "active" and {**read, "status": None} == {**held, "status": None}


def _peer_pid(c: socket.socket) -> int | None:
    try:
        raw = c.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), struct.calcsize("3i"))
        return struct.unpack("3i", raw)[0]
    except OSError:
        return None


WINDOWS_KEPT = 16          # B101: las ventanas de cuenta que se recuerdan, con su sesión
LEARN_READ_S = 10.0        # cada cuánto se leen las ventanas acabadas de los árboles que aprenden
STOPPED_STATE = "valuable-stopped.json"   # lo que el freno detuvo y el gate reanuda al acabar su ventana
LOGIND_SESSIONS = "/run/systemd/sessions"


ELEVATORS = ("sudo", "sudo-rs", "su", "doas", "run0", "pkexec")   # lo que abre una sesión de terminal para su orden


def _session_anchor(pid, ses) -> dict:
    """Lo que dice si la sesión de una ventana sigue: quien encabeza la sesión de terminal de quien la pidió (pid y su
    arranque), sin contar la que sudo abre para su orden: el shell de esa terminal (en tmux, el de su panel), de esa
    misma sesión de auditoría. Sin él, su sesión de logind (la que lleva AUDIT=ses). {} si no se sabe."""
    cur = pid
    for _ in range(16):
        sid = _sid(cur) if isinstance(cur, int) and cur > 1 else None
        if not sid or sid <= 1 or _audit_ses(sid) != ses:
            break
        if (_comm(sid) or "") not in ELEVATORS:
            start = _start_time(sid)
            if start is not None:
                return {"anchor": [sid, start]}
            break
        cur = _ppid(sid)
    try:
        for name in sorted(os.listdir(LOGIND_SESSIONS)):
            fields = _kv_file(os.path.join(LOGIND_SESSIONS, name))
            if fields.get("AUDIT") == str(ses):
                return {"logind": name}
    except OSError:
        pass
    return {}


def _session_alive(w: dict) -> bool:
    """¿Sigue la sesión que abrió la ventana? Con quien la encabeza, mientras ese proceso viva (aunque su sesión de
    logind se esté cerrando: tmux); sin él, mientras su sesión de logind no se cierre. Sin nada con que saberlo (una
    ventana de antes), sí."""
    a = w.get("anchor")
    if isinstance(a, list) and len(a) == 2 and isinstance(a[0], int):
        return _start_time(a[0]) == a[1]
    if w.get("logind"):
        fields = _kv_file(os.path.join(LOGIND_SESSIONS, str(w["logind"])))
        return bool(fields) and fields.get("STATE") not in ("closing",)
    return True


def _kv_file(path: str) -> dict:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return {k: v for k, _, v in (line.rstrip("\n").partition("=") for line in f) if k}
    except OSError:
        return {}


def _audit_ses(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/sessionid", encoding="ascii", newline="\n") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _stat_fields(pid: int) -> list[str] | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read().rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return None


def _ppid(pid: int) -> int | None:
    st = _stat_fields(pid)
    try:
        return int(st[1]) if st else None
    except (ValueError, IndexError):
        return None


def _sid(pid: int) -> int | None:
    st = _stat_fields(pid)
    try:
        return int(st[3]) if st else None
    except (ValueError, IndexError):
        return None


def _start_time(pid: int | None) -> int | None:
    st = _stat_fields(pid) if isinstance(pid, int) else None
    try:
        return int(st[19]) if st else None
    except (ValueError, IndexError):
        return None


def _peer_pidfd(c: socket.socket, pid) -> int | None:
    """Un pidfd del proceso al otro lado del socket: SO_PEERPIDFD (el de connect, núcleo ≥ 6.5) o, si el núcleo no lo
    da, pidfd_open del pid de SO_PEERCRED al aceptar. V1 (peerid): si lo da y falla (quien conectó ya no existe),
    ninguno: ese número es ya de otro. None si no se puede."""
    from arx.modules import peerid
    try:
        fd, _why = peerid.peer_pidfd(c, pid if isinstance(pid, int) else None)
    except Exception as _err:  # noqa: BLE001 - sin pidfd, sin papel
        vitals.swallowed("selfprotect._peer_pidfd", _err)
        return None
    return fd


_PEER = threading.local()    # V1 (peerid): la conexión que atiende este hilo del gate: (pid, pidfd, conexión)
_peer_why: dict = {}         # por qué no se pudo comprobar la última vez (arx doctor)


def _peer_ok(pid, cloexec: bool = False, unit_role: bool = False) -> bool:
    """V1 (peerid): ¿quien habla por esta conexión es de verdad el proceso `pid`? Fuera de una conexión del gate (o si
    se pregunta por otro pid), lo de siempre. En ella: el pidfd de la conexión, del proceso `pid`, y que ese proceso
    tenga AHORA el otro extremo (peerid.holds). `unit_role`: un papel que designa systemd (MainPID, ControlPID). Lo
    comprobado vale para el resto de la petición, no más."""
    cur = getattr(_PEER, "cur", None)
    if not cur or cur[0] != pid:
        return True
    seen = getattr(_PEER, "seen", None)
    key = (bool(cloexec), bool(unit_role))
    if isinstance(seen, dict) and key in seen:
        return seen[key]
    ok = _conn_verified(cur[2], cur[1], pid, cloexec=cloexec, unit_role=unit_role)
    if isinstance(seen, dict):
        seen[key] = ok
    return ok


def _conn_verified(conn, pidfd, pid, cloexec: bool = False, unit_role: bool = False) -> bool:
    """V1 (peerid): ¿el proceso `pid` es el de `pidfd` (el de la conexión) y tiene AHORA el otro extremo de `conn`?
    Sin unix_diag, por el nombre (peerid.holds_by_name); y si tampoco se puede (ptrace_scope=3), un papel que designa systemd
    (`unit_role`) vale con el pidfd vivo de connect (SO_PEERPIDFD), y se dice en arx doctor. Sin pidfd, o sin con qué
    comprobarlo, no: el motivo queda apuntado (solo lo que no se pudo comprobar; lo demás, contado aparte) y se dice
    una vez, con la salida."""
    from arx.modules import peerid
    how = "exact"
    if pidfd is None:
        why = "no pidfd"
    elif peerid.pidfd_pid(pidfd) != pid:
        why = "another process"
    else:
        try:
            why = peerid.holds(conn, pidfd, cloexec=cloexec)
        except peerid.Unverifiable as e:
            why, how = f"unverifiable: {e}", None
            if str(e) == "unix_diag":
                if peerid._kernel.get("diag_seen") and not _peer_why.get("diag_gone_said"):
                    _peer_why["diag_gone_said"] = True     # contestó en este arranque y ya no: nadie lo quita por casualidad
                    print(tr("⚠ gate: sock_diag of unix sockets answered in this boot and does not any more (someone "
                             "unloaded unix_diag): the gate checks who is at the other end of its connections in another "
                             "way; look at who did it"), flush=True)
                try:
                    why, how = peerid.holds_by_name(conn, pidfd, cloexec=cloexec), "name"
                except peerid.Unverifiable as e2:
                    why = f"unverifiable: unix_diag, and {e2}"
                    if unit_role and peerid.peerpidfd_supported() and peerid.alive(pidfd) and \
                            peerid.pidfd_pid(pidfd) == pid:
                        why, how = None, "pidfd"
        except Exception as _err:  # noqa: BLE001 - sin poder comprobarlo, no
            vitals.swallowed("selfprotect._conn_verified", _err)
            why = "error"
    if why is None:
        # comprobado: lo que antes no se pudo (un sock_diag que tardó, unix_diag que no estaba) ya no vale, y la vía es
        # la de ahora
        _peer_why.pop("last", None)
        _peer_why.pop("at", None)
        _peer_why.pop("said", None)
        _peer_why["method"] = how
        return True
    if why.startswith("unverifiable"):
        _peer_why.update(last=why, at=time.time())
        if not _peer_why.get("said"):
            _peer_why["said"] = True
            print(tr("⚠ gate: it cannot tell who holds the other end of a connection ({why}): what only Arx's guardian, "
                     "the stop of its unit or its relay may ask is refused until it can. Way out: restart the server "
                     "(see arx doctor)", why=why), flush=True)
    else:
        counts = _peer_why.setdefault("counts", {})
        counts[why] = int(counts.get(why, 0)) + 1
    return False


SO_PEERPIDFD = 77


def _session_of(pid, pidfd: int | None = None) -> tuple[int, int] | None:
    """(loginuid, sessionid) de quien pide la ventana, del kernel (opwrites.audit_ids), comprobado con un pidfd: lo
    leído es de ese proceso. Con `pidfd` (el de la conexión, tomado al aceptarla), ese; si no, uno ahora. None si no
    viene de un inicio de sesión."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    from arx.modules import opwrites
    if pidfd is not None:
        ident = opwrites.audit_ids(pid)
        try:
            import signal as _signal
            _signal.pidfd_send_signal(pidfd, 0)
        except (OSError, AttributeError):
            return None
        return ident
    if getattr(_PEER, "cur", None) is not None:
        return None                        # V1 (peerid): en una conexión, sin su pidfd no se abre otro por el número
    pidfd = opwrites._pidfd(pid)
    if pidfd is None:
        return None
    try:
        ident = opwrites.audit_ids(pid)
    finally:
        alive = opwrites._still_there(pidfd)
    return ident if alive else None


def _comm(pid) -> str | None:
    try:
        with open(f"/proc/{int(pid)}/comm", newline="\n") as f:
            return f.read().strip()[:32]
    except (OSError, TypeError, ValueError):
        return None


def _exe(pid) -> str | None:
    try:
        return os.readlink(f"/proc/{int(pid)}/exe")[:200]
    except (OSError, TypeError, ValueError):
        return None


def _asker_exe(a: dict) -> str | None:
    """El ejecutable de quien vio modguard: el que él mismo comprobó (kdoors), si lo trae, o el de ese pid ahora."""
    return a["exe"] if "exe" in a else _exe(a["pid"])


RESEAL_VALID_S = 14 * 86400


def _reseal_prepared(now: float | None = None) -> bool:
    """R6: ¿alguien con cuenta anunció un re-sellado (`arx protect reseal`, antes de actualizar el firmware o cambiar
    Secure Boot) en los últimos 14 días? Entonces una llave del TPM que ya no abre es lo esperado (alto, no crítico)."""
    try:
        from arx.modules import logchain, response
        recs = logchain.records(response._incidents_path(), ("gate_reseal_prepared",), 8 * 1024 * 1024)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect._reseal_prepared", _err)
        return False
    from datetime import datetime
    now = time.time() if now is None else now
    for r in recs:
        try:
            if 0 <= now - datetime.fromisoformat(str(r.get("at"))).timestamp() <= RESEAL_VALID_S:
                return True
        except (TypeError, ValueError):
            continue
    return False


def reseal_cmd() -> int:
    """`arx protect reseal`: avisa ANTES de actualizar el firmware o cambiar Secure Boot de que la llave del estado del
    gate (sellada al arranque medido) dejará de abrir; el próximo arranque la renueva sin aviso crítico. Con cuenta."""
    from arx import accounts
    from arx.modules import response
    who = accounts.authorize("configure", "protect reseal")
    if who is None:
        return 1
    response.record({"kind": "gate_reseal_prepared", "sev": "high", "by": who, "fp_key": "gate_reseal_prepared",
                     "detail": tr("{by} prepared a re-seal of the gate state: for 14 days, a TPM key that no longer "
                                  "opens after a firmware or Secure Boot change is expected", by=who)})
    print(tr("✓ Re-seal prepared for 14 days: update the firmware or Secure Boot and reboot; Arx renews the key."))
    return 0


# ── clientes: la CLI y el guardián ───────────────────────────────────────────
RELAY_SOCK = "/run/arx/gate-relay.sock"
# 0.1.2 (gatepin, revisión M5): sin gate que conteste, el relevo de una actualización atiende las cuentas con los secretos
# que sujeta (el mismo verificador que el gate: selfprotect.Keeper, solo estas órdenes)
_SIGN_OPS = frozenset(("sign_keys", "sign_beat", "sign_pair", "sign_node", "sign_obs", "sign_seen", "sign_unwrap",
                       "lc_state",
                       "lc_seal", "lc_check", "lc_evolve", "lc_rekey", "lc_genesis", "lc_sign_start", "lc_cert",
                       "lc_promote",
                       "lc_discard", "lc_anchor"))   # gatesign.OPS
RELAY_OPS = ("auth_begin", "authorize", "code", "unlock", "lock", "permit", "permit_check", "status", "names",
             "grant_check", "secrets_state")
RELAY_SERVED = RELAY_OPS + ("relay_proof",)   # lo que atiende el socket del relevo (relay_proof: el reto, R2)


def _relay_main() -> int | None:
    """El proceso principal del relevo según systemd, si corre el programa de Arx con «relay»."""
    pid = _systemd_main(RELAY_UNIT)
    argv = _arx_argv(pid) if pid else None
    return pid if argv and arxprog.is_relay(argv) and arxprog.why_not(pid) is None else None


def gate_absent() -> bool:
    """¿No hay proceso del gate? (revisión gatepin, N1): solo entonces se pregunta al relevo. Que el gate «no conteste»
    no basta (sus huecos los puede ocupar cualquiera con root). Revisión R1: con la identidad comprobada (_main_pid,
    por candidatos), no con el MainPID en crudo (root lo cambia): ausente solo si no hay ningún candidato a gate."""
    unit = "arx-gate.service"
    try:
        if _main_pid(unit) is not None or _ambiguous.get(unit):
            return False
        return not _candidates(unit)
    except Exception as _err:  # noqa: BLE001 - sin saberlo, hay gate (no se pregunta al relevo)
        vitals.swallowed("selfprotect.gate_absent", _err)
        return False


def gate_listening(path: str = SOCK) -> bool:
    """Revisión R4: ¿hay alguien escuchando en el socket del gate? Un socket que no existe o una conexión rechazada es
    «nadie»: el gate que arranca y aún no escucha, o que se reinicia en bucle."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            s.connect(path)
        return True
    except (FileNotFoundError, ConnectionRefusedError):
        return False
    except OSError:
        return True


def gate_record() -> dict | None:
    """El conjunto que el gate de ESTE arranque dejó anotado en su estado: {"name", "ids", "boot"}. None si no hay, es de
    otro arranque o no va dentro del estado sellado (revisión R2: con TPM, el estado lleva su sello; sin TPM vale la foto
    sellada sin más, como decidió cuentasfix4). El cliente no abre el TPM (lo que lo prueba de verdad es el reto:
    relay_holds_secrets)."""
    from arx import accounts
    d = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
    if not isinstance(d, dict):
        return None
    seal_ = d.get("tpm")
    if not isinstance(seal_, dict) or not seal_.get("mac"):
        return None                       # fuera del estado sellado (escrito a mano, o de antes de sellar)
    rec = d.get("set")
    if not isinstance(rec, dict) or not rec.get("boot") or rec.get("boot") != _boot_id():
        return None
    return rec


def recorded_set_ok(path: str, rec: dict | None) -> str | None:
    """¿`path` es el conjunto anotado? El mismo nombre y los mismos ids de sus mapas (únicos en un arranque: un conjunto
    hecho después, aunque sea con el código de Arx, tiene otros). None si lo es; si no, por qué."""
    if not rec:
        return "no record of this boot"
    if os.path.basename(path) != rec.get("name"):
        return "not the recorded set"
    try:
        ids = set_ids(path)
    except OSError:
        return "not the recorded set"
    return None if ids == rec.get("ids") else "not the recorded set"


def relay_trusted(pid, timeout: float = 3.0) -> bool:
    """N1 (revisión gatepin): antes de mandarle nada al relevo, el cliente lo comprueba como el gate (relay_sender: el
    proceso principal de su unidad según systemd, con el programa de Arx y registrado como relevo en «who») y en el
    conjunto auténtico: el que anotó el gate de este arranque, con los mismos ids (únicos en un arranque). Sin pedirle
    nada al núcleo que se niegue (eso contaría como un intento contra los secretos). R2: lo que puede escribir quien no
    es el gate (ese estado, sin TPM o sin poder comprobar su sello desde aquí) no basta: además, el reto
    (relay_holds_secrets), que solo pasa quien sujeta los secretos."""
    return pid is not None and pid == relay_checked() and relay_holds_secrets(pid, timeout)


def relay_checked() -> int | None:
    """Lo de relay_trusted que no necesita el socket del relevo (rev-gatepin9): el proceso principal de su unidad con el
    programa de Arx, registrado como relevo en el conjunto que anotó el gate de este arranque y con la guarda de ioctl y
    bloqueos. El pid del relevo si todo vale; None si no. ask_gate lo hace ANTES de conectar (systemd puede tardar, y el
    relevo atiende la petición con un plazo desde que acepta) y deja dentro solo el reto."""
    pid = _relay_main()
    if pid is None:
        return None
    from arx.modules import bpflsm
    rec = gate_record()
    path = os.path.join(bpflsm.pin_root(), str((rec or {}).get("name") or ""))
    if recorded_set_ok(path, rec) or not relay_sender(pid, path):
        return None
    if not set_fd_guarded(path):
        return None           # sin la guarda de ioctl y bloqueos en el conjunto, el reto no se pide (daría algo)
    return pid


def set_fd_guarded(path: str) -> bool:
    """¿El conjunto tiene fijada la guarda de ioctl y bloqueos (file_ioctl, file_lock) sobre sus ficheros?"""
    from arx.modules import bpflsm
    return all(os.path.exists(os.path.join(path, n)) for n in bpflsm.SEC_FD_GUARD)


O_NO_ACCESS = 3     # open(2): pide permiso de leer y de escribir y da un descriptor que no sirve para ninguna de las dos


def relay_holds_secrets(pid, timeout: float = 3.0) -> bool:
    """Revisión R2: el reto antes de mandarle nada al relevo. Le pide un descriptor del fichero de los secretos abierto
    AHORA desde el conjunto, sin acceso (O_NO_ACCESS: ni leer ni escribir, así no revela nada) y le llega por el socket
    (SCM_RIGHTS). Solo puede abrirlo quien está registrado en todo conjunto que lo guarda: el núcleo lo niega a los
    demás (y a root). Se comprueba que es ese fichero (dispositivo e inodo), regular y sin acceso."""
    import fcntl
    import stat as st_
    try:
        ref = os.stat(_totp_path())
    except OSError:
        return False
    fds: list[int] = []
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(RELAY_SOCK)
            if _peer_pid(s) != pid:
                return False
            s.sendall(b'{"op": "relay_proof"}\n')
            _msg, fds, _flags, _addr = socket.recv_fds(s, 4096, 1)
        if len(fds) != 1:
            return False
        fd = fds[0]
        info = os.fstat(fd)
        return (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE) == O_NO_ACCESS and st_.S_ISREG(info.st_mode) \
            and (info.st_dev, info.st_ino) == (ref.st_dev, ref.st_ino)
    except (OSError, ValueError, AttributeError):
        return False
    finally:
        for fd in fds:
            with contextlib.suppress(OSError):
                os.close(fd)




def _pairs_once(pairs) -> dict:
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("repeated key")   # en JSON valdría la última: una petición dice cada cosa una vez
        out[k] = v
    return out


def _number(kind):
    def parse(text: str):
        if len(text) > NUMBER_CHARS_MAX:
            raise ValueError("number")
        return kind(text)
    return parse


_INT, _FLOAT = _number(int), _number(float)


RING_NAME = "arx-canary-keys"   # lo único que el gate sella o abre para otro: el llavero de los cebos
RING_MAX = 512 * 1024


def shadow_marks_answer() -> dict:
    """En el gate (rc4, puertas): {"ok", "marks": {cuenta: marca}} del /etc/shadow de ahora, con una llave que sale de
    la del estado del gate. Sin esa llave, ok False (el guardián usa entonces la suya)."""
    from arx import tpmseal
    from arx.modules import doors
    try:
        key, _kind = tpmseal._state_key(GATE_SEAL, create=False)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect.shadow_marks_answer", _err)
        key = None
    if not key:
        return {"ok": False, "why": "key"}
    return {"ok": True, "marks": doors.compute_marks(hmac.new(key, doors.MARK_CONTEXT, hashlib.sha256).digest())}


def ring_answer(req: dict) -> dict:
    """En el gate (U2): sella («ring_seal») o abre («ring_open») el llavero de los cebos con el TPM. Solo ese nombre: un
    sobre de otra cosa (el estado del gate, los secretos de las cuentas) no abre con él."""
    from arx import tpmseal
    try:
        data = base64.b64decode(str(req.get("data") or ""), validate=True)
    except ValueError:
        return {"ok": False, "why": "data"}
    if len(data) > RING_MAX:
        return {"ok": False, "why": "big"}
    try:
        out = tpmseal.seal(RING_NAME, data) if req.get("op") == "ring_seal" else tpmseal.unseal(RING_NAME, data)
    except tpmseal.SealUnavailable:
        return {"ok": False, "why": "unavailable"}
    except ValueError:
        return {"ok": False, "why": "invalid"}
    return {"ok": True, "data": base64.b64encode(out).decode("ascii")}


def _auth_denied() -> bool:
    """¿El núcleo le niega a este proceso abrir tpm-auth.key? (la lista un conjunto fijado en el que aún no está)"""
    from arx import tpmseal
    try:
        with open(tpmseal.auth_path(), "rb"):
            return False
    except PermissionError:
        return True
    except OSError:
        return False


def loads_request(text: str):
    """Una petición al gate (W1), con las reglas del cargador estricto (config.loads_strict)."""
    return config.loads_strict(text)


_body_mib = config.mib_estimate


def _line(s: socket.socket, limit: int) -> dict:
    data = b""
    while not data.endswith(b"\n") and len(data) < limit:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    return json.loads(data.decode("utf-8", "replace"))


def exchange(s: socket.socket, req: dict, limit: int = 8192) -> dict:
    """Una petición por un socket ya abierto con el gate. Lo que lleva `content` va en un cuerpo: primero la cabecera
    (con el tamaño), y el cuerpo solo si el gate lo pide (W1)."""
    if "content" not in req:
        s.sendall((json.dumps(req) + "\n").encode())
        return _line(s, limit)
    body = json.dumps(req["content"]).encode()
    head = (json.dumps({**{k: v for k, v in req.items() if k != "content"}, "body": len(body)}) + "\n").encode()
    if len(head) > REQUEST_SMALL:
        return {"ok": False, "why": "head"}   # no cabe en lo que el gate lee de una cabecera: no se manda
    s.sendall(head)
    reply = _line(s, limit)
    if reply == {"send": True}:
        s.sendall(body)
        reply = _line(s, limit)
    return reply


BUSY_RETRY_S = (0.2, 0.5, 1.0)


def ask_gate(req: dict, timeout: float = 3.0, path: str = SOCK, limit: int = 8192) -> dict | None:
    """Pregunta al gate; None si no contesta, o si quien contesta no es el gate (un socket plantado). Con
    path=RELAY_SOCK, al relevo de una actualización, comprobado (relay_checked antes de conectar y el reto, gatepin R2,
    ya conectado) antes de mandarle nada."""
    relay = path == RELAY_SOCK
    r = None
    for wait in (0.0, *BUSY_RETRY_S):
        if wait:
            time.sleep(wait)   # el gate atiende un cuerpo cada vez: si está con otro, se vuelve a pedir
        # quién es el gate, ANTES de conectar: preguntarlo a systemd puede tardar, y el gate solo espera la petición
        # REQUEST_DEADLINE_S desde que acepta (una comprobación lenta la dejaba fuera de plazo y se perdía). Sin su
        # socket no hay a quién preguntar, y tampoco se le pregunta a systemd
        if not os.path.exists(path):
            return None
        # del relevo, lo mismo: todo lo que no necesita su socket, antes (rev-gatepin9); dentro, solo el reto
        gate = relay_checked() if relay else _main_pid("arx-gate.service")
        if gate is None:
            return None
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect(path)
                peer = _peer_pid(s)
                if peer is None or peer != gate or (relay and not relay_holds_secrets(peer, timeout)):
                    return None
                r = exchange(s, req, limit)
        except (OSError, ValueError):
            return None
        if not (isinstance(r, dict) and r.get("why") == "busy"):
            return r
    return r


KNOWN_WAIT_S = 3.0     # lo que el guardián espera, como mucho, a que el gate lo dé por comprobado


def known_to_gate(wait: float = KNOWN_WAIT_S, creating: bool | None = None) -> bool | None:
    """En el guardián: se presenta al gate y espera a que lo tenga en sus mapas, antes de lo que el núcleo solo deja hacer a
    Arx (leer /proc/kcore, cargar BPF que lee memoria del núcleo) y de lo que solo es suyo (plantar cebos). True: ya está;
    False: el gate contesta y aún no lo da por comprobado; None: no hay gate que conteste, o no es el servicio (nadie
    niega nada, o no se sabe). `creating`: ver creating_bpf."""
    if not in_own_unit("arx.service"):
        return None
    until = time.monotonic() + wait
    while True:
        r = ask_gate({"op": "arxid", **({} if creating is None else {"creating": creating})}, timeout=2.0)
        if not isinstance(r, dict) or "arxid" not in r:
            return None
        if r["arxid"] is True:
            return True
        if time.monotonic() >= until:
            return False
        time.sleep(0.25)


_creating = [0]
_creating_lock = threading.Lock()


@contextlib.contextmanager
def creating_bpf():
    """En el guardián, alrededor de crear programas y mapas BPF: el gate ya lo reconoce (cargarlos es solo de Arx) y ningún
    mapa nuevo se da por su id a otro proceso hasta que sus ids están entre los de Arx. Da lo de known_to_gate. Varios
    hilos pueden crear a la vez: suelta el último que termina."""
    with _creating_lock:
        _creating[0] += 1
    try:
        known = known_to_gate(creating=True)
    except Exception as _err:  # noqa: BLE001 - presentarse nunca impide crearlos
        vitals.swallowed("selfprotect.creating_bpf", _err)
        known = None
    try:
        yield known
    finally:
        with _creating_lock:
            _creating[0] -= 1
            if known is not None and not _creating[0]:
                try:
                    known_to_gate(0.0, creating=False)
                except Exception as _err:  # noqa: BLE001 - el gate suelta solo a los GUARD_HOLD_S
                    vitals.swallowed("selfprotect.creating_bpf", _err)


def ask_relaying(req: dict, timeout: float | None = None) -> dict | None:
    """Lo que piden las cuentas (RELAY_OPS): al gate; al relevo de una actualización solo si no hay proceso del gate
    (gate_absent), si nadie escucha en su socket (R4) o si el gate dice que lo atiende el relevo (revisión gatepin N2:
    el relevo no le pasó el conjunto). El relevo, comprobado antes de mandarle nada (relay_trusted y el reto). Un gate
    vivo que «no contesta» no manda a nadie al relevo (N1)."""
    kw = {} if timeout is None else {"timeout": timeout}
    got = ask_gate(req, **kw)
    if req.get("op") not in RELAY_OPS or not os.path.exists(RELAY_SOCK):
        return got
    if got is not None and not got.get("relay"):
        return got
    if got is None and not (gate_absent() or not gate_listening()):
        return None
    r = ask_gate(req, path=RELAY_SOCK, **kw)
    return r if r is not None else got


def adopt_accounts(word: str | None, cfg: dict | None = None) -> str | None:
    """rc14: tras crear el superadmin con la palabra, el gate en marcha las adopta con esa misma palabra. Devuelve un
    aviso si no pudo (el gate parado: las adopta al arrancar; o lo pedirá `arx protect unlock`)."""
    cfg = cfg if cfg is not None else config.load_config()
    # 0.1.2: también sin palabra (una instalación nueva: el gate arrancó sin nada que proteger y toma las primeras
    # cuentas) y aunque la autoprotección esté apagada: el gate comprueba las credenciales igual
    r = ask_gate({"op": "adopt_accounts", "word": word or ""})
    if not settings(cfg)["enabled"] or not word:
        return None
    if r is None or r.get("ok") or r.get("why") == "has_accounts":
        return None
    return tr("⚠ Self-protection did not take the accounts yet ({why}): the first  arx protect unlock  will ask for the "
              "previous authorization word once.", why=r.get("why") or "?")


def _peer_is_root(pid) -> bool:
    try:
        return isinstance(pid, int) and pid > 0 and os.stat(f"/proc/{pid}").st_uid == 0
    except OSError:
        return False


CONFIG_ASK_S = 0.2          # la pregunta al gate por lo avalado: nunca más (un gate colgado no para a nadie)
CONFIG_FIRST_S = 1.0        # la primera pregunta de un proceso
CONFIG_GEN_RECHECK_S = 2.0  # con config.json igual, cada cuánto se mira si cambió la generación (lo avalado)
_in_force_cache: dict = {"cfg": None, "gen": None, "sig": None, "checked": 0.0, "retry": 0.0, "wait": 0.0,
                         "told": False, "held_since": None}
_in_force_lock = threading.Lock()


def _config_sig():
    try:
        st = os.stat(config.config_path())
    except OSError:
        return None
    return (st.st_ino, st.st_size, st.st_mtime_ns)


def _vouched_now():
    """Lo avalado por el gate, recordado mientras no cambien config.json ni su generación; si config.json cambió, se
    pregunta antes de usarlo. Si el gate no contesta (CONFIG_ASK_S), lo último que se tuvo, y se vuelve a intentar con
    espera creciente. «none»: el gate no tiene cuentas (vale el disco); None: no se tuvo nunca."""
    c, now, sig = _in_force_cache, time.monotonic(), _config_sig()
    with _in_force_lock:
        same = c["cfg"] is not None and c["sig"] == sig
        if same and now - c["checked"] < CONFIG_GEN_RECHECK_S:
            return c["cfg"]
        if now < c["retry"]:
            return c["cfg"]
    # la primera vez de un proceso (el guardián que arranca: arx-gate.service va antes, Before=arx.service), un poco
    # más de margen; después, nunca más de CONFIG_ASK_S
    first = c["cfg"] is None and not c["wait"]
    r = ask_gate({"op": "config_gen" if same else "config"}, timeout=CONFIG_FIRST_S if first else CONFIG_ASK_S,
                 limit=1 << 22)
    if r and r.get("ok") and same and r.get("gen") == c["gen"]:
        with _in_force_lock:
            c.update(checked=now, wait=0.0)
        return c["cfg"]
    if r and r.get("ok") and same and not r.get("none") and "gen" in r:
        r = ask_gate({"op": "config"}, timeout=CONFIG_ASK_S, limit=1 << 22)
    with _in_force_lock:
        if not (r and r.get("ok")):
            c["wait"] = min(30.0, (c["wait"] * 2) or 1.0)
            c["retry"] = now + c["wait"]
            return c["cfg"]
        got = "none" if r.get("none") else r.get("config") if isinstance(r.get("config"), dict) else None
        if got is None:                      # el gate tampoco lo sabe (no pudo leerlo al arrancar)
            c["retry"] = now + 1.0
            return c["cfg"]
        c.update(cfg=got, gen=r.get("gen"), sig=sig, checked=now, retry=0.0, wait=0.0)
        return got


def client_in_force(raw: dict) -> dict:
    """La configuración en vigor en un proceso que no es el gate (guardián, relevo, vigía del DNS, órdenes): lo que el
    gate avaló más lo que endurece config.json. Sin gate instalado, o el gate sin cuentas: el disco. Si el gate no
    contesta: lo último avalado que se tuvo, más lo que endurece el disco; si no se tuvo nunca, el disco sin lo que
    afloja (without_loosening), y se dice una vez."""
    from arx.modules import gate
    if not os.path.exists(gate.UNIT_PATH):
        _in_force_cache["held_since"] = None
        return raw
    vouched = _vouched_now()
    if vouched == "none":
        _in_force_cache["held_since"] = None
        return raw
    if vouched is None:
        if _in_force_cache["held_since"] is None:
            _in_force_cache["held_since"] = time.time()
        if not _in_force_cache["told"] and os.path.exists(SOCK):   # sin socket aún (arrancando antes que el gate): calla
            _in_force_cache["told"] = True
            print(tr("⚠ Arx's gate does not answer and this process never had what it vouched: it goes on with the "
                     "configuration without what loosens"), file=sys.stderr, flush=True)
        return without_loosening(raw)
    _in_force_cache["held_since"] = None
    return with_vouched(vouched, raw, config_suspicious(vouched, raw))


def held_back() -> bool:
    """¿Va este proceso sin nada avalado (el gate aún no puede comprobar su configuración, o nunca contestó)? Entonces
    lo en vigor es el disco sin lo que afloja, y eso deja fuera los destinos de los avisos. Lo dice la última vez que
    se tomó la configuración en vigor."""
    return _in_force_cache.get("held_since") is not None


def held_notice_cfg(disk: dict) -> dict:
    """Para el aviso fijo de mientras no hay nada avalado: solo los destinos que dice config.json (el chat de Telegram
    y el webhook), nunca otra dirección de la API de Telegram (llevaría el token del bot a quien la puso)."""
    n = (disk or {}).get("notify") if isinstance((disk or {}).get("notify"), dict) else {}
    return {"notify": {k: n[k] for k in ("telegram_chat_id", "webhook_url") if isinstance(n.get(k), (str, int))
                       and n.get(k) != ""}}


def unvouched_text(st: dict | None = None) -> str | None:
    """Para `arx status` y `arx protect status`: si config.json dice otra cosa que lo que el gate tiene avalado."""
    st = st if st is not None else (ask_gate({"op": "status"}, timeout=3.0) or {})
    keys = [str(k) for k in st.get("config_unvouched") or []]
    if not keys:
        return None
    return tr("  configuration  the gate enforces what an account vouched; config.json says otherwise in {keys} (the "
              "guardian and the commands read the disk): vouch it with  sudo arx protect adopt  or put it back",
              keys=", ".join(keys[:8]) + ("…" if len(keys) > 8 else ""))


def gate_without_accounts() -> bool:
    """¿El gate en marcha protege todavía con la palabra aunque ya hay cuentas? (una migración a medias)"""
    from arx import accounts
    if not accounts.exist():
        return False
    st = ask_gate({"op": "status"})
    return bool(st) and not st.get("accounts") and bool(st.get("word"))


def window_open() -> bool:
    st = ask_relaying({"op": "status"}) or {}
    return bool(st.get("unlocked_until")) and float(st["unlocked_until"]) > time.time()


PLANNED_STOP = "/run/arx/planned-stop"


# Tras negar un SIGTERM que deja a systemd esperando a que el proceso pare, se sigue mirando si es un apagado (o si se
# abrió la ventana de una cuenta): cada STOP_RECHECK_S, mientras systemd tenga esa parada pendiente y como mucho
# STOP_RECHECK_MAX_S (más de lo que espera systemd: TimeoutStopSec=90 en las unidades de Arx).
STOP_RECHECK_S = 1.0
STOP_AGAIN_S = 1.0       # y lo que se espera antes de volver a esperar, si esperar es lo que falló
ACCEPT_AGAIN_S = 0.2     # tras una conexión que no se pudo atender (sin descriptores, sin tareas), antes de la siguiente
STOP_RECHECK_MAX_S = 120.0
# El gate sigue cada apagado en su hilo (arx-gate-shutdown), cada FOLLOW_S. Si lleva SHUTDOWN_STUCK_S sin terminar con
# PID 1 todavía systemd, el gate lo avisa y arranca a Arx para que vigile mientras tanto (un apagado de verdad puede
# tardar más, hasta que systemd lo fuerza: Arx vigila sin retener lo que se va a desmontar). Si durante LATE_CANCEL_S
# ya no queda nada que lo vaya a terminar (un destino de apagado con su servicio), se canceló: también después de
# alcanzar shutdown.target, con el gestor aún en «stopping» (en un apagado de verdad eso dura un instante, entre su
# último trabajo y el paso de PID 1 a systemd-shutdown).
FOLLOW_S = 1.0
SHUTDOWN_STUCK_S = 300.0
STUCK_RETRY_S = 30.0      # después, lo que siga parado (un trabajo de parada que aún esperaba) se vuelve a arrancar
LATE_CANCEL_S = 30.0
PLACES_EVERY_S = 5.0      # con el disco en marcha, cada cuánto se mira que los directorios de Arx siguen en su sitio
VIEW_LOST_S = 10.0        # el gate sin poder escribir en su directorio de estado, antes de volver a arrancar
VIEW_RESTART_S = 600.0    # y como mucho una vez cada tanto
# Tras un apagado, el disco vuelve cuando los directorios de Arx vuelven a estar montados; si en REMOUNT_WAIT_S no
# vuelven, se dice (el gate al diario, el guardián por los canales)
REMOUNT_WAIT_S = 120.0
# El guardián y el vigía arrancados a mitad de un apagado vuelven a escribir cuando el apagado ya no sigue: al momento
# con el gestor en running o degraded; con el gestor aún en «stopping», si se mantiene PENDING_CONFIRM_S (ShutdownWait)
PENDING_CONFIRM_S = 1.0
FOREIGN_TELL_S = 3600.0
# Tras una cancelación, lo que el apagado paró se devuelve: se mira a los RETURN_FIRST_S, y después con una espera que
# se dobla hasta RETURN_STEP_MAX_S, durante RETURN_MAX_S
RETURN_FIRST_S = 2.0
RETURN_STEP_MAX_S = 30.0
RETURN_MAX_S = 300.0
# El apagado que sigue el gate, también en /run: un gate que vuelve a arrancar a mitad de uno lo retoma (si en su
# primera vuelta el apagado sigue; si no, la marca se borra)
SHUTDOWN_MARK = "/run/arx/shutdown-seen"


# Un apagado: trabajos «start», con su nombre exacto, de uno de estos destinos y del servicio que acaba el apagado
# (systemd-reboot.service y los suyos; exit.target y systemd-exit.service, el `systemctl exit` de un contenedor, también
# una vez alcanzado final.target), con shutdown.target por arrancar o ya alcanzado (SystemState «stopping»), o PID
# 1 ya es systemd-shutdown (un apagado forzado, sin trabajos). El gate sigue cada apagado hasta el final; si lleva
# SHUTDOWN_STUCK_S sin terminar con PID 1 todavía systemd, avisa y arranca a Arx para que vigile mientras tanto
SHUTDOWN_UNITS = frozenset(f"{n}.target" for n in ("reboot", "poweroff", "halt", "kexec", "soft-reboot", "exit",
                                                    "final"))
SHUTDOWN_SERVICES = frozenset(f"systemd-{n}.service" for n in ("reboot", "poweroff", "halt", "kexec", "soft-reboot",
                                                               "exit"))
JOBS_FRESH_S = 0.5      # dos preguntas en este plazo (una vuelta de quien decide) usan la misma lectura
_jobs_seen: dict = {"at": float("-inf"), "jobs": None}


def _parse_jobs(text: str) -> list[tuple[str, str]]:
    """Las columnas de `systemctl list-jobs --no-legend` («id unidad tipo estado»): [(unidad, tipo)]."""
    out = []
    for line in textlines(text):
        f = line.split()
        if len(f) >= 3 and f[0].isdigit():
            out.append((f[1], f[2]))
    return out


def systemd_jobs(run=None) -> list[tuple[str, str]] | None:
    """Los trabajos pendientes de systemd, [(unidad, tipo)], o None si no se pudieron leer. Como root, por su socket
    privado (sin lanzar ningún proceso); si no, o si no contesta, con `systemctl` (salvo en el gate y el vigía, que no
    lanzan procesos, o si quien contestó en el socket no era systemd). Dos preguntas seguidas (en JOBS_FRESH_S) usan
    la misma lectura."""
    if run is None:
        now = time.monotonic()
        if _jobs_seen["jobs"] is not None and 0 <= now - _jobs_seen["at"] < JOBS_FRESH_S:
            return list(_jobs_seen["jobs"])
        jobs = None
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            from arx import sdbus
            jobs = sdbus.list_jobs()
        if jobs is None and _may_run_systemctl():
            jobs = _jobs_from_systemctl()
        if jobs is not None:
            _jobs_seen.update(at=time.monotonic(), jobs=list(jobs))
        return jobs
    return _jobs_from_systemctl(run)


def _jobs_from_systemctl(run=runcmd.run) -> list[tuple[str, str]] | None:
    try:
        r = run(["systemctl", "list-jobs", "--no-legend", "--no-pager"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    return _parse_jobs(r.stdout or "") if r.returncode == 0 else None


def shutdown_in(jobs: list[tuple[str, str]], stopping: bool = False) -> bool:
    """¿Esos trabajos son los de un apagado? Un start de shutdown.target (o, con `stopping`, shutdown.target ya
    alcanzado), uno de reboot, poweroff, halt, kexec, soft-reboot, exit o final.target, y uno de systemd-reboot,
    -poweroff, -halt, -kexec, -soft-reboot o -exit.service, con el nombre exacto."""
    starts = {unit for unit, kind in jobs if kind == "start"}
    return ("shutdown.target" in starts or stopping) and bool(starts & SHUTDOWN_UNITS) and \
        bool(starts & SHUTDOWN_SERVICES)


def shutdown_job_ids() -> frozenset:
    """Los ids de los trabajos «start» de apagado que hay ahora (shutdown.target, los destinos y sus servicios)."""
    from arx import sdbus
    jobs = sdbus.list_jobs(ids=True) or []
    names = SHUTDOWN_UNITS | SHUTDOWN_SERVICES | {"shutdown.target"}
    return frozenset(i for i, unit, kind in jobs if kind == "start" and unit in names)


def rescue_mode() -> bool:
    """¿El sistema está en modo de rescate o de emergencia (o el gestor dice «maintenance»)?"""
    from arx import sdbus
    if sdbus.system_state() == "maintenance":
        return True
    return any(_unit_state(t) in ("active", "activating") for t in ("rescue.target", "emergency.target"))


PID1_FINAL_COMM = b"systemd-shutdow"   # «systemd-shutdown» en los 15 caracteres de comm


def pid1_shutting_down(proc: str = "/proc") -> bool:
    """¿PID 1 es ya systemd-shutdown? (el final de un apagado, también uno forzado: no hay trabajos que leer). Su nombre
    (/proc/1/comm: se lee sin permisos y solo lo cambia el propio PID 1) o su ejecutable (/proc/1/exe, para quien puede
    leerlo): cualquiera de los dos."""
    try:
        with open(f"{proc}/1/comm", "rb") as f:
            if f.read(64).rstrip(b"\n") == PID1_FINAL_COMM:
                return True
    except OSError:
        pass
    try:
        return os.path.basename(os.readlink(f"{proc}/1/exe")).startswith("systemd-shutdown")
    except OSError:
        return False


def shutting_down(run=None) -> bool | None:
    """¿Hay un apagado o un reinicio en curso? (PID 1 ya es systemd-shutdown, o los trabajos de systemd lo dicen); None
    si los trabajos no se pudieron leer."""
    if pid1_shutting_down():
        return True
    jobs = systemd_jobs(run)
    if jobs is None:
        return None
    if shutdown_in(jobs):
        return True
    if run is None and shutdown_in(jobs, stopping=True):   # la fase tardía: shutdown.target ya alcanzado
        from arx import sdbus
        return sdbus.system_state() == "stopping"
    return False


REVIVE_TIMER = "/etc/systemd/system/arx-revive.timer"
REVIVE_TIMER_UNIT = "arx-revive.timer"


def _unit_state(unit: str) -> str | None:
    """ActiveState de una unidad, por el socket de systemd; None si no se pudo saber."""
    from arx import sdbus
    return (sdbus.show(unit, ("ActiveState",)) or {}).get("ActiveState")


def _unit_procs(unit: str) -> bool:
    """¿Queda algún proceso en el cgroup de la unidad? (uno que negó su parada sigue ahí aunque systemd la dé por caída)"""
    for root in (CGROUP, LEGACY_CGROUP, f"{CGROUP_ROOT}/systemd/{ARX_SLICE}", f"{CGROUP_ROOT}/systemd/system.slice"):
        try:
            with open(f"{root}/{unit}/cgroup.procs", encoding="ascii", newline="\n") as f:
                if f.read(64).split():
                    return True
        except OSError:
            continue
    return False


def unit_gone(unit: str) -> bool:
    """0.1.2: ¿se paró de verdad? `systemctl stop` sale con 0 también cuando un proceso negó la parada y sigue: systemd se
    rinde y da la unidad por parada. Parada es sin estado en marcha, sin proceso principal y sin nadie en su cgroup ni
    en los de dentro; lo que no se puede leer no cuenta como parado."""
    from arx import sdbus
    got = sdbus.show(unit, ("ActiveState", "MainPID"))
    if not got or got.get("ActiveState") in (None, "active", "activating", "reloading", "deactivating"):
        return False
    if str(got.get("MainPID") or "0").strip() not in ("", "0"):
        return False
    # en su slice y en system.slice, con los cgroups de dentro: parada, systemd ya no dice dónde estuvo, y una unidad
    # instalada antes de arx.slice que no volvió a arrancar sigue en system.slice
    return not any(_cgroup_members(unit, root) for root in (CGROUP, LEGACY_CGROUP)) and not _unit_procs(unit)


def units_down(units: list[str]) -> list[str]:
    """De esas unidades, las que no están en marcha (ni en systemd ni con procesos en su cgroup)."""
    return [u for u in units if _unit_state(u) not in ("active", "activating", "reloading", "deactivating")
            and not _unit_procs(u)]


def unit_alive(unit: str) -> bool:
    """¿Está en marcha? Activa (o arrancando), o con su proceso todavía en su cgroup sin estar saliendo (uno que negó
    su parada sigue ahí aunque systemd la dé por caída)."""
    state = _unit_state(unit)
    if state in ("active", "activating", "reloading"):
        return True
    return state != "deactivating" and _unit_procs(unit)


def return_units() -> list[str]:
    """Lo que un apagado para de Arx y el gate vuelve a arrancar si se cancela o si lleva SHUTDOWN_STUCK_S sin terminar:
    el guardián, el vigía del DNS (si está instalado) y el temporizador de rearranque (si está). El gate y arx-firewall
    no entran en la transacción."""
    from arx.modules import dnsearly
    out = ["arx.service"]
    if dnsearly.installed(ask=False):
        out.append("arx-dnsearly.service")
    if os.path.exists(REVIVE_TIMER):
        out.append(REVIVE_TIMER_UNIT)
    return out


def shutdown_pending() -> bool | None:
    """¿Sigue en curso un apagado? True si PID 1 ya es systemd-shutdown o si queda algo que lo vaya a terminar (el start
    de un destino de apagado y de su servicio, con shutdown.target pendiente o ya alcanzado); False si los trabajos se
    leen y no queda nada de eso (se canceló, también después de alcanzar shutdown.target: el gestor puede seguir en
    «stopping»); None si no se pudieron leer. Lo mismo deciden el gate, el guardián y el vigía."""
    if pid1_shutting_down():
        return True
    from arx import sdbus
    jobs = sdbus.list_jobs()
    if jobs is None:
        return None
    return shutdown_in(jobs, stopping=True)


class ShutdownWait:
    """Para el guardián y el vigía arrancados a mitad de un apagado (con el disco en reposo): ¿ya no sigue? Cuando
    shutdown_pending() da False y el gestor vuelve a running o degraded, al momento; con el gestor aún en «stopping» (un
    apagado cancelado después de alcanzar shutdown.target), cuando se mantiene PENDING_CONFIRM_S."""

    def __init__(self) -> None:
        self.clear_since: float | None = None

    def over(self, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        if shutdown_pending() is not False:
            self.clear_since = None
            return False
        from arx import sdbus
        if sdbus.system_state() in ("running", "degraded"):
            return True
        if self.clear_since is None:
            self.clear_since = now
        return now - self.clear_since >= PENDING_CONFIRM_S


def _mark_doc() -> dict | None:
    """Lo que dice la marca: un fichero normal del mismo dueño (root), sin escritura para nadie más, con su comienzo."""
    try:
        fd = os.open(SHUTDOWN_MARK, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if st.st_mode & 0o170000 != 0o100000 or st.st_size > 65536 or st.st_mode & 0o022 or \
                (hasattr(os, "geteuid") and st.st_uid != os.geteuid()):
            return None
        doc = json.loads(os.read(fd, 65536).decode("utf-8", "replace"))
        doc["mono"] = min(float(doc.get("mono")), time.monotonic())
        return doc
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    finally:
        os.close(fd)


def shutdown_mark() -> float | None:
    """El apagado que seguía el gate anterior en este mismo arranque (o antes de un soft-reboot): su comienzo."""
    doc = _mark_doc()
    return None if doc is None else doc["mono"]


def mark_mounts() -> list[str]:
    """Los montajes que local-fs.target requiere y estaban en marcha cuando empezó el apagado de la marca."""
    doc = _mark_doc() or {}
    return [m for m in (doc.get("mounts") or []) if isinstance(m, str) and m.endswith(".mount")]


def shutdown_seen() -> bool | None:
    """¿Ha empezado un apagado en este arranque, según el gestor? shutdown.target salió alguna vez de inactivo
    (InactiveExitTimestampMonotonic), o hay uno en curso. None si no se pudo leer."""
    from arx import sdbus
    props = sdbus.show("shutdown.target", ("InactiveExitTimestampMonotonic",))
    if props:
        try:
            if int(props.get("InactiveExitTimestampMonotonic") or 0) > 0:
                return True
        except (TypeError, ValueError):
            pass
    pending = shutdown_pending()
    if pending:
        return True
    return None if not props or pending is None else False


def valid_mark() -> bool:
    """¿La marca es del gate y de este arranque, con un apagado visto? Un fichero normal de root sin escritura para nadie
    más, del mismo arranque (boot_id) y con un apagado que el gestor ha visto (shutdown_seen). Una marca que no lo es no
    cuenta: se borra."""
    doc = _mark_doc()
    if doc is None:
        return False
    if doc.get("boot") != _boot_id() or shutdown_seen() is not True:
        with contextlib.suppress(OSError):
            os.unlink(SHUTDOWN_MARK)
        return False
    return True


def gate_places() -> None:
    """El gate, al arrancar y antes de escribir nada: si sigue un apagado que seguía el anterior, o el disco aún no ha
    vuelto (su marca, si es válida: valid_mark), el disco reposa desde ya; los directorios donde escribe Arx, los de este
    arranque: los que dejó en /run el gate anterior en ese caso (si son de este arranque: la misma raíz y la misma cuenta
    de soft-reboots), o los de ahora, que deja en /run para el guardián y el vigía."""
    from arx import sdbus
    soft = sdbus.manager_property("SoftRebootsCount")
    soft = soft if isinstance(soft, int) and not isinstance(soft, bool) else None
    mark = valid_mark()
    # los de este arranque, si ya los dejó un gate anterior (en /run, que es de este arranque): uno que vuelve a
    # arrancar no toma por suyo lo que alguien haya montado encima entre tanto
    doc = config.published_doc(soft)
    if mark and doc is None:
        mark = False                    # de otro arranque (otra raíz o un soft-reboot): no vale
        with contextlib.suppress(OSError):
            os.unlink(SHUTDOWN_MARK)
    if mark:
        config.disk_rest(True)
    if doc is not None:
        _remember_doc(doc)
    else:
        paths = config.place_paths()
        config.remember_places(None, active_mounts(paths), _quiet_to_come(paths))
    config.publish_places(soft)
    config.set_places_judge(judge_places)


def mount_unit_name(path: str) -> str:
    """El nombre de la unidad de montaje de systemd para `path` (lo que hace `systemd-escape --path --suffix=mount`)."""
    p = os.path.normpath("/" + str(path)).strip("/")
    if not p:
        return "-.mount"
    out = []
    for i, ch in enumerate(p):
        if ch == "/":
            out.append("-")
        elif (ch.isascii() and ch.isalnum()) or ch in ":_" or (ch == "." and i > 0):
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8"))
    return "".join(out) + ".mount"


def mount_units_for(path: str) -> list[str]:
    """Las unidades de montaje que pueden hacer falta para llegar a `path`: la suya y las de cada antecesor salvo /
    (como RequiresMountsFor=), de la más corta a la más larga."""
    parts = [x for x in os.path.normpath("/" + str(path)).split("/") if x]
    return [mount_unit_name("/" + "/".join(parts[:i])) for i in range(1, len(parts) + 1)]


def active_mounts(paths: list[str]) -> list[str]:
    """De las unidades de montaje que cubren esas rutas, las que están en marcha ahora (las de este arranque)."""
    from arx import sdbus
    out = []
    for place in paths:
        for unit in mount_units_for(place):
            if unit in out:
                continue
            if (sdbus.show(unit, ("ActiveState",)) or {}).get("ActiveState") == "active":
                out.append(unit)
    return out


FSTAB = "/etc/fstab"
MOUNTINFO = "/proc/self/mountinfo"


def fstab_to_come(paths: list[str]) -> list[dict]:
    """De los montajes que /etc/fstab declara para esas rutas o sus antecesores (salvo / y los noauto), los que aún no
    están montados: uno de red, que llega con la red, o uno con nofail. [{point, spec, type}]. Hasta que lleguen, lo
    que hay en su lugar no es lo de este arranque. Sin poder leerlos, ninguno."""
    def unescape(x: str) -> str:
        return _MOUNTINFO_ESC.sub(lambda m: chr(int(m.group(1), 8)), x)
    try:
        with open(MOUNTINFO, encoding="utf-8", errors="replace", newline="\n") as f:
            mounted = {unescape(line.split()[4]) for line in f if len(line.split()) > 4}
        with open(FSTAB, encoding="utf-8", errors="replace", newline="\n") as f:
            table = [line.split() for line in f if line.strip() and not line.lstrip().startswith("#")]
    except OSError:
        return []
    wanted = [os.path.normpath("/" + str(p).lstrip("/")) for p in paths]
    out: list[dict] = []
    for fields in table:
        if len(fields) < 3 or fields[2] == "swap" or "noauto" in (fields[3].split(",") if len(fields) > 3 else []):
            continue
        where = os.path.normpath(unescape(fields[1]))
        if where == "/" or where in mounted or any(e["point"] == where for e in out):
            continue
        if any(w == where or w.startswith(where.rstrip("/") + "/") for w in wanted):
            out.append({"point": where, "spec": unescape(fields[0]), "type": fields[2]})
    return out


def mounts_to_come(paths: list[str]) -> list[str]:
    """Los puntos de montaje de fstab_to_come."""
    return [e["point"] for e in fstab_to_come(paths)]


def fstab_declared(m: dict) -> bool:
    """¿Es ese montaje (de mountinfo) lo que /etc/fstab declara en su punto (fstab_matches)?"""
    entry = _fstab_entry(str(m.get("point") or ""))
    return bool(entry) and fstab_matches(entry, m)


def _fstab_entry(point: str) -> dict | None:
    """La línea de /etc/fstab de ese punto de montaje: {point, spec, type}. None si no la hay o no se puede leer."""
    try:
        with open(FSTAB, encoding="utf-8", errors="replace", newline="\n") as f:
            table = [line.split() for line in f if line.strip() and not line.lstrip().startswith("#")]
    except OSError:
        return None
    for fields in table:
        if len(fields) >= 3 and os.path.normpath(_MOUNTINFO_ESC.sub(lambda m: chr(int(m.group(1), 8)), fields[1])) \
                == os.path.normpath(point or "/"):
            return {"point": point, "spec": _MOUNTINFO_ESC.sub(lambda m: chr(int(m.group(1), 8)), fields[0]),
                    "type": fields[2]}
    return None


_BY = {"UUID": "by-uuid", "LABEL": "by-label", "PARTUUID": "by-partuuid", "PARTLABEL": "by-partlabel"}


def fstab_matches(entry: dict, mount: dict) -> bool:
    """¿Es `mount` (de mountinfo) lo que esa línea de /etc/fstab monta? El tipo (salvo «auto») y el origen: el
    dispositivo (también por UUID=, LABEL=…), el fichero de una imagen (loop) o, si no es nada de eso, el mismo texto
    (un servidor:/ruta de red). Sin poder comprobarlo, no."""
    if not entry.get("spec"):
        entry = _fstab_entry(str(entry.get("point") or "")) or {}
        if not entry.get("spec"):
            return False
    want_type = str(entry.get("type") or "auto")
    got_type = str(mount.get("fstype") or "")
    if want_type not in ("auto", got_type) and not (want_type == "nfs" and got_type.startswith("nfs")):
        return False
    spec, source = str(entry.get("spec") or ""), str(mount.get("source") or "")
    try:
        key, _, val = spec.partition("=")
        if key in _BY and val:
            return os.path.realpath(f"/dev/disk/{_BY[key]}/{val}") == os.path.realpath(source)
        if spec.startswith("/dev/"):
            return os.path.realpath(spec) == os.path.realpath(source)
        if os.path.isfile(spec):
            loop = os.path.basename(source)
            if not loop.startswith("loop"):
                return False
            with open(f"/sys/block/{loop}/loop/backing_file", encoding="utf-8", errors="replace", newline="\n") as f:
                return os.path.realpath(f.read().strip()) == os.path.realpath(spec)
        return spec == source
    except OSError:
        return False


def local_fs_ready() -> bool:
    """¿Puede arrancarse algo con «replace» sin arrastrar un local-fs.target que falle? En marcha, o con todo lo que
    requiere (sus montajes) en marcha. Sin poder saberlo, no."""
    from arx import sdbus
    props = sdbus.show("local-fs.target", ("ActiveState", "Requires"))
    if not props or not props.get("ActiveState"):
        return False
    if props.get("ActiveState") == "active":
        return True
    req = [u for u in str(props.get("Requires") or "").split() if u]
    if not req:
        return True
    got = sdbus.show_many(tuple(req), ("ActiveState",))
    return got is not None and all((got.get(u) or {}).get("ActiveState") == "active" for u in req)


def local_mounts_now() -> list[str]:
    """Los montajes que local-fs.target requiere y están en marcha ahora (al empezar un apagado: los que volverán)."""
    from arx import sdbus
    props = sdbus.show("local-fs.target", ("Requires",)) or {}
    req = [u for u in str(props.get("Requires") or "").split() if u.endswith(".mount")]
    got = (sdbus.show_many(tuple(req), ("ActiveState",)) or {}) if req else {}
    return [u for u in req if (got.get(u) or {}).get("ActiveState") == "active"]


def request_local_mounts(only: list[str] | None = None) -> list[str]:
    """Con local-fs.target parado (un apagado cancelado después de desmontar), de los montajes que requiere, los que
    estaban en marcha cuando empezó el apagado (`only`) y ya no lo están, uno a uno y sin arrastrar nada
    («ignore-requirements»: ni local-fs.target, cuyo OnFailure= pondría el sistema en modo de emergencia si uno falla,
    ni la red que quiera un montaje de red). Uno que el operador había desmontado antes, no. Devuelve los que pidió."""
    from arx import sdbus
    props = sdbus.show("local-fs.target", ("ActiveState", "Requires")) or {}
    if props.get("ActiveState") in ("active", "activating", None):
        return []
    req = [u for u in str(props.get("Requires") or "").split() if u.endswith(".mount") and u in (only or [])]
    got = (sdbus.show_many(tuple(req), ("ActiveState",)) or {}) if req else {}
    return [u for u in req if (got.get(u) or {}).get("ActiveState") not in ("active", "activating")
            and sdbus.start_unit(u, mode="ignore-requirements")]


MOUNT_GRACE_S = 10.0   # tras una cancelación, lo que se espera a los montajes antes de arrancar sin arrastrar nada


def return_mode(local_mounts: list[str] | None = None) -> str:
    """Cómo arrancar lo que vuelve tras una cancelación: «replace» si local-fs.target está en marcha o puede volver sin
    fallar; si no, «ignore-requirements»: solo lo de Arx, sin arrastrar un local-fs.target que fallaría. Antes se piden
    los montajes que local-fs.target requiere y estaban en marcha cuando empezó el apagado (`local_mounts`)."""
    request_local_mounts(local_mounts)
    return "replace" if local_fs_ready() else "ignore-requirements"


def request_mounts() -> list[str]:
    """Pide a systemd los montajes que cubrían los directorios de Arx en este arranque y ya no están en marcha: tras un
    apagado cancelado después de desmontarlos, los vuelve a montar. Solo esos: una unidad de montaje que aparezca después
    para esas rutas no se pide. Las unidades de Arx no dependen de ellos: si un montaje falla, Arx arranca igual, con el
    disco en reposo, y lo dice. Devuelve las que pidió."""
    from arx import sdbus
    asked = []
    for unit in config.places_mounts():
        props = sdbus.show(unit, ("LoadState", "ActiveState")) or {}
        if props.get("LoadState") != "loaded" or props.get("ActiveState") in ("active", "activating"):
            continue
        # sin arrastrar nada (ni local-fs.target ni la red de un montaje de red); los de antes van primero (en orden)
        if sdbus.start_unit(unit, mode="ignore-requirements"):
            asked.append(unit)
    return asked


PLACES_WAIT_S = 25.0   # dentro de TimeoutStartSec=30 de arx-gate.service


def wait_places(wait_s: float = PLACES_WAIT_S, sleep=time.sleep) -> bool:
    """Un gate que arranca con los directorios de Arx desmontados (un apagado cancelado después de desmontarlos) no lee
    ni escribe nada de ellos hasta que vuelven: ni su estado ni los secretos de las cuentas. Mientras espera, si ningún
    apagado sigue, pide sus montajes (request_mounts). True si volvieron; si no, el gate sale con error y systemd lo
    vuelve a arrancar (Restart=on-failure), que espera otra vez."""
    deadline = time.monotonic() + wait_s
    asked = False
    while config.places_away():
        if not asked and shutdown_pending() is False:
            asked = True
            print(tr("Arx's gate: waiting for {paths} to be mounted again before reading its state",
                     paths=", ".join(config.places_away())), flush=True)
            request_mounts()
        if time.monotonic() >= deadline:
            return False
        sleep(1.0)
    return True


def _remember_doc(doc: dict, only: list[str] | None = None) -> None:
    """Los directorios que dejó el gate en /run (con los que falten en ellos, como están ahora: un gate de antes de que
    se vigilara alguno). Con `only`, solo esos."""
    places = dict(doc["places"])
    for path in config.place_paths():
        if path not in places:
            places[path] = config._fs_id(path)
    if only is not None:
        places = {k: v for k, v in places.items() if k in only}
    config.remember_places(places, doc["mounts"], doc.get("expected"))


def service_places(only: list[str] | None = None) -> bool:
    """El guardián y el vigía, al arrancar: los directorios de este arranque, los que dejó el gate en /run (o, sin gate,
    o si son de otro arranque, los de ahora). Con `only`, solo esos (el vigía: el directorio de estado, lo único donde
    escribe). True si son los del gate."""
    from arx import sdbus
    soft = sdbus.manager_property("SoftRebootsCount")
    doc = config.published_doc(soft if isinstance(soft, int) and not isinstance(soft, bool) else None)
    if doc is not None:
        _remember_doc(doc, only)
    else:
        paths = [p for p in config.place_paths() if only is None or p in only]
        config.remember_places({p: config._fs_id(p) for p in paths} if only is not None else None, None,
                               _quiet_to_come(paths))
    config.set_places_judge(judge_places)
    return doc is not None


def _quiet_to_come(paths: list[str]) -> list[dict]:
    try:
        return fstab_to_come(paths)
    except Exception as _err:  # noqa: BLE001 - sin poder leer /etc/fstab, ninguno se espera
        vitals.swallowed("selfprotect.fstab_to_come", _err)
        return []


def judge_places(paths: list[str]) -> tuple[list[str], list[str], list[str]]:
    """De los directorios que ya no están en su sistema de ficheros: (fuera, con otro encima, llegados).
      · fuera: una de las unidades de montaje que lo cubrían en este arranque ya no está en marcha (o no se puede
        saber): se desmontó;
      · llegados: lo que lo cubre ahora es un montaje que /etc/fstab declaraba y aún no estaba (uno de red, uno con
        nofail): es el directorio de este arranque desde ahora;
      · si el sistema (PID 1) lo ve en su sistema de ficheros de este arranque y este proceso no, es la vista de este
        proceso la que es de antes: fuera, hasta volver a arrancar (places_stale);
      · con el directorio como era, algo montado dentro (config.inner_foreign): lo que /etc/fstab declara en ese
        punto, de este arranque; lo demás, como lo de encima;
      · cualquier otro sistema de ficheros encima no es de Arx: se dice (con otro encima) y no se toma nunca. Este
        proceso se lo quita de delante en su propio espacio de montajes (el del sistema no se toca) y sigue con su
        directorio; si no puede, fuera: nada se lee ni se escribe ahí."""
    from arx import sdbus
    recorded = config.places_mounts()
    ref = config.places_ref()
    expected = config.places_expected()
    away, covered, arrived, stale = [], [], [], []
    for path in paths:
        units = [u for u in mount_units_for(path) if u in recorded]
        got = sdbus.show_many(tuple(units), ("ActiveState",)) if units else {}
        if got is None or any((got.get(u) or {}).get("ActiveState") != "active" for u in units):
            away.append(path)
            continue
        want = ref.get(path)
        if isinstance(want, dict) and config._same_place(config._fs_id(path), want):
            # el directorio es el suyo y lo que no está como era es algo montado dentro (inner_foreign). Lo que
            # /etc/fstab declara en ese punto (su origen y su tipo) es de este arranque, como un montaje esperado en la
            # raíz; lo demás no se toma: se quita de delante como lo de encima
            for m in config.inner_foreign(path):
                if fstab_declared(m):
                    config.accept_inner(m)
            if not config.inner_foreign(path):
                continue
            covered.append(path)
            if not detach_over(path, want):
                away.append(path)
            continue
        top = config.top_mount(path, config.mount_table())
        entry = next((e for e in expected if top is not None and e.get("point") == top["point"]), None)
        if entry is not None and fstab_matches(entry, top):
            # lo que /etc/fstab declara para ese punto (su origen y su tipo), no lo primero que se monte ahí
            arrived.append(path)
            config.arrived(top["point"])
            continue
        if isinstance(want, dict) and want.get("dev") is not None and host_sees_own(path, want):
            # el sistema lo ve como era en este arranque (su sistema de ficheros y, de él, su directorio): es la vista
            # de este proceso la que es de antes (arrancó con el directorio desmontado; su espacio de montajes no ve el
            # montaje que volvió)
            away.append(path)
            stale.append(path)
            continue
        covered.append(path)
        if not (isinstance(want, dict) and detach_over(path, want)):
            away.append(path)
    if stale:
        config.mark_stale(stale)
    return away, covered, arrived


MNT_DETACH = 2


def own_mount_ns() -> bool:
    """¿Tiene este proceso su propio espacio de montajes (el de su unidad), distinto del del sistema (PID 1)? Sin poder
    saberlo, no."""
    try:
        return os.stat("/proc/self/ns/mnt").st_ino != os.stat("/proc/1/ns/mnt").st_ino
    except OSError:
        return False


def _umount_detach(point: str) -> bool:
    import ctypes
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.umount2(os.fsencode(point), MNT_DETACH) == 0
    except (OSError, AttributeError):
        return False


def detach_over(path: str, want: dict, tries: int = 8) -> bool:
    """Lo montado encima de `path` que no es su sistema de ficheros de este arranque (`want`), fuera, solo en el espacio
    de montajes de este proceso (nunca en el del sistema): uno a uno, desde arriba, hasta ver otra vez el suyo. True si
    al final `path` está en `want`. Si el proceso arrancó con lo de encima ya puesto, el montaje con el que systemd le
    dejaba escribir en su directorio de estado (ReadWritePaths=) era el de lo de encima, y lo de debajo queda de solo
    lectura: ese, otra vez de lectura y escritura, como lo dejaba systemd."""
    if not own_mount_ns():
        return False

    def mine() -> bool:
        return config._same_place(config._fs_id(path), want) and not config.inner_foreign(path)
    for _ in range(tries):
        if mine():
            break
        if config._same_place(config._fs_id(path), want):
            # el suyo, con algo montado dentro que no es de este proceso: fuera, del de arriba al de abajo
            inner = config.inner_foreign(path)
            if not inner or not all(_umount_detach(m["point"]) for m in inner):
                return False
            continue
        top = config.top_mount(path, config.mount_table())
        point = top["point"] if top is not None else None
        if point is None or point == "/" or not _umount_detach(point):
            return False
    if not mine():
        return False
    state = config.existing_state_dir()
    if state is not None and os.path.abspath(str(state)) == os.path.abspath(path) and not os.access(path, os.W_OK):
        _remount_rw(path)
    return True


# statvfs → mount(2): lo que se conserva al volver a montar de lectura y escritura (MS_REMOUNT|MS_BIND cambia los
# indicadores de ese montaje por exactamente los que se le pasan)
_KEEP_FLAGS = ((getattr(os, "ST_NOSUID", 2), 2), (getattr(os, "ST_NODEV", 4), 4), (getattr(os, "ST_NOEXEC", 8), 8),
               (getattr(os, "ST_NOATIME", 1024), 1024), (getattr(os, "ST_NODIRATIME", 2048), 2048),
               (getattr(os, "ST_RELATIME", 4096), 1 << 21))
MS_REMOUNT, MS_BIND = 32, 4096


def _remount_rw(path: str) -> bool:
    """El montaje de `path`, en el espacio de montajes de este proceso, de lectura y escritura (con sus nosuid, nodev,
    noexec y los de la hora de acceso, como estaban)."""
    import ctypes
    try:
        st = os.statvfs(path)
        flags = MS_REMOUNT | MS_BIND
        for st_flag, ms_flag in _KEEP_FLAGS:
            if st.f_flag & st_flag:
                flags |= ms_flag
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.mount(b"none", os.fsencode(path), None, ctypes.c_ulong(flags), None) == 0
    except (OSError, AttributeError):
        return False


def republish_places() -> None:
    """El gate: lo que deja en /run para el guardián y el vigía, al día (un montaje esperado que ya llegó)."""
    from arx import sdbus
    try:
        soft = sdbus.manager_property("SoftRebootsCount")
        config.publish_places(soft if isinstance(soft, int) and not isinstance(soft, bool) else None)
    except Exception as _err:  # noqa: BLE001 - lo de /run se rehace en la vuelta siguiente
        vitals.swallowed("selfprotect.republish_places", _err)


def host_sees_own(path: str, want: dict) -> bool:
    """¿Ve el sistema (PID 1) en `path` lo recordado: su sistema de ficheros y, si se sabe de los dos, el mismo
    directorio de él (place_src)? Otro directorio del mismo disco montado encima tiene el mismo dispositivo y no lo es."""
    if host_dev(path) != want.get("dev"):
        return False
    if not want.get("src"):
        return True
    src = config.place_src(path, host=True, info=HOST_MOUNTINFO)
    return src is None or src == want.get("src")


def host_covered() -> list[str]:
    """De los directorios recordados que este proceso ve en su sistema de ficheros de este arranque, los que el sistema
    (PID 1) ve con otro encima (otro sistema de ficheros, u otro directorio del mismo) o con algo montado dentro: lo de
    encima sigue ahí (este proceso se lo quitó de delante en su espacio de montajes)."""
    out = []
    for path, want in config.places_ref().items():
        if not isinstance(want, dict) or want.get("dev") is None:
            continue
        if not config._same_place(config._fs_id(path), want):
            continue
        dev = host_dev(path)
        src = config.place_src(path, host=True, info=HOST_MOUNTINFO) if want.get("src") else None
        inner = [m for m in config.inner_foreign(path, config.mount_table(HOST_MOUNTINFO), own=False)
                 if not fstab_declared(m)]
        if (dev is not None and dev != want.get("dev")) or (src is not None and src != want.get("src")) or inner:
            out.append(path)
    return out


_MOUNTINFO_ESC = re.compile(r"\\([0-7]{3})")
HOST_MOUNTINFO = config.HOST_MOUNTINFO


def host_dev(path: str) -> int | None:
    """El dispositivo del montaje que cubre `path` tal como lo ve PID 1 (/proc/1/mountinfo): el de ahora en el sistema,
    aunque el espacio de montajes de este proceso sea de antes (el montaje por el que llega PID 1, config.mount_at; si
    no se sabe, el de punto más largo). None si no se puede leer."""
    got, _real = config.mount_at(path, host=True, info=HOST_MOUNTINFO)
    if got is not None:
        return got["dev"]
    try:
        with open(HOST_MOUNTINFO, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read())
    except OSError:
        return None
    p = os.path.normpath("/" + str(path).lstrip("/"))
    best, dev = -1, None
    for line in lines:
        parts = line.split()
        if len(parts) < 5:
            continue
        mp = _MOUNTINFO_ESC.sub(lambda m: chr(int(m.group(1), 8)), parts[4])
        if not (p == mp or mp == "/" or p.startswith(mp.rstrip("/") + "/")) or len(mp) < best:
            continue
        major, _, minor = parts[2].partition(":")
        try:
            dev, best = os.makedev(int(major), int(minor)), len(mp)
        except ValueError:
            continue
    return dev


def stuck_key(mono: float | None = None) -> str:
    """La huella del aviso «un apagado lleva más de 5 min sin terminar», la misma en el gate y en el guardián que el gate
    arrancó: el comienzo de ese apagado (reloj monotónico, el mismo en todo el sistema), de la marca de /run si no se da.
    Sin ella, la hora."""
    if mono is None:
        mono = shutdown_mark()
    if mono is None:
        return f"self_tamper|shutdown_stuck|h{int(time.time()) // 3600}"
    return f"self_tamper|shutdown_stuck|{int(mono)}"


def shutdown_cancelled() -> bool:
    """¿Un apagado que estaba en curso ya no lo está? Los trabajos se leen y no hay ninguno de apagado, y el gestor
    vuelve a estar en marcha (SystemState running o degraded). Sin poder leer uno de los dos, no."""
    if pid1_shutting_down():
        return False
    from arx import sdbus
    jobs = sdbus.list_jobs()
    if jobs is None or shutdown_in(jobs):
        return False
    return sdbus.system_state() in ("running", "degraded")


def stop_pending(jobs: list[tuple[str, str]], unit: str) -> bool:
    """¿Tiene systemd un trabajo que para `unit`? (stop, restart o try-restart: lo que queda mientras espera a que pare
    tras el SIGTERM)"""
    return any(u == unit and kind in ("stop", "restart", "try-restart") for u, kind in jobs)


def own_unit(path: str = "/proc/self/cgroup") -> str | None:
    """La unidad de systemd de este proceso: el final de su cgroup (v2, o la jerarquía name=systemd de v1), o None."""
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            lines = textlines(f.read())
    except OSError:
        return None
    for prefix in ("0::", "1:name=systemd:"):
        for line in lines:
            rest = line[len(prefix):] if line.startswith(prefix) else None
            if rest is None and prefix != "0::" and ":name=systemd:" in line:
                rest = line.split(":name=systemd:", 1)[1]
            if rest:
                last = rest.strip().rstrip("/").rsplit("/", 1)[-1]
                if last.endswith(".service"):
                    return last
    return None


EXIT_BUDGET_S = 20.0    # lo más que tarda una salida aceptada (por debajo del TimeoutStopSec de 90 s del guardián)
QUIESCE_S = 2.0         # tras lo de atexit, lo que se espera a que termine lo que se estaba escribiendo
LEAVE_MIN_S = 0.5       # lo menos que tiene una salida aceptada, aunque decidir se haya comido el plazo


def _exit_deadline(code: int, budget: float, timer=None) -> str:
    """El plazo de `exit_now`: «thread» (un hilo que sale a su hora), «alarm» (sin hilo: el reloj del núcleo) o
    «none» (ni uno ni otro: SIGALRM ya tiene quien lo atienda)."""
    try:
        t = (timer or threading.Timer)(max(0.1, budget), os._exit, (code,))
        t.daemon = True
        t.start()
        return "thread"
    except (RuntimeError, OSError) as _err:
        vitals.swallowed("selfprotect._exit_deadline", _err)
    try:
        if signal.getsignal(signal.SIGALRM) in (signal.SIG_DFL, None):
            signal.setitimer(signal.ITIMER_REAL, max(0.1, budget))
            return "alarm"
    except (AttributeError, OSError, ValueError) as _err:
        vitals.swallowed("selfprotect._exit_deadline", _err)
    return "none"


def exit_now(code: int = 0, budget: float = EXIT_BUDGET_S, first=None) -> None:
    """Sale ya, desde cualquier hilo, como una salida normal: `first` (lo que el proceso hace justo antes), lo registrado
    con atexit (lo que se guarda al parar), lo que se estuviera escribiendo terminado (config.quiesce_writes) y la salida
    volcada, con el código que se pide, sea cual sea el punto por el que vaya el hilo principal. Todo, como mucho en
    `budget` segundos: lo cuenta un hilo propio; si no se puede crear (el tope de tareas de la unidad), el reloj del
    núcleo (SIGALRM con su acción de siempre, que termina el proceso)."""
    _exit_deadline(code, budget)
    if first is not None:
        try:
            first()
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.exit_now", _err)
    try:
        atexit._run_exitfuncs()
    except BaseException:  # noqa: BLE001 - lo que falle al guardar no deja el proceso sin salir
        pass
    try:
        config.quiesce_writes(QUIESCE_S)
    except BaseException:  # noqa: BLE001
        pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.exit_now", _err)
    os._exit(code)


_PKG_EXT = re.compile(r"\.(?:rpm|deb)$")
_pkg_memo = memo.Memo(ttl=3600.0, retry=1.0, retry_max=30.0, size=64)   # (disco, inodo, tamaño, fecha) → ¿es el paquete arx?


def arx_package_file(path: str) -> bool:
    """0.1.2: ¿Es ese fichero un paquete de Arx? Por lo que dice dentro (el campo Package del control de un .deb, el
    NAME de la cabecera de un .rpm), nunca por su nombre: un paquete autorizado puede llamarse como quiera (arx.deb,
    paquete.deb) y uno llamado arx_… puede no serlo. Sin lanzar nada (también en el gate): los lectores de aptchain y
    rpmdb. Lo leído se recuerda por inodo, tamaño y fecha; lo que no se entendió se vuelve a leer."""
    if not isinstance(path, str) or not path.startswith("/") or not _PKG_EXT.search(path):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    import stat as _st
    if not _st.S_ISREG(st.st_mode):
        return False
    key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)

    def read():
        try:
            if path.endswith(".deb"):
                from arx.modules import aptchain
                m = aptchain.deb_manifest(path, need_conffiles=False)
                return memo.UNKNOWN if m is None else m.get("package") == "arx"
            from arx.modules import rpmdb
            return rpmdb.rpm_file_header(path).str("NAME") == "arx"
        except Exception as _err:  # noqa: BLE001 - lo que no se entiende no es un paquete de Arx (se cuenta, y no se recuerda)
            vitals.swallowed("selfprotect.arx_package_file", _err)
            return memo.UNKNOWN
    return bool(_pkg_memo.get(key, read, False))


def _holds_arx_package(proc: str, pid: str) -> bool:
    """¿Tiene abierto un paquete de Arx (.rpm/.deb)? `dnf upgrade` instala con librpm dentro de su proceso, sin «arx» en
    sus argumentos, pero el fichero del paquete está abierto mientras corre su %pre (revisión de código: con la
    protección puesta, `dnf upgrade` no podía actualizar Arx)."""
    try:
        fds = os.listdir(f"{proc}/{pid}/fd")
    except OSError:
        return False
    for fd in fds[:4096]:
        try:
            target = os.readlink(f"{proc}/{pid}/fd/{fd}")
        except OSError:
            continue
        if target.startswith("/") and arx_package_file(target):
            return True
    return False


def package_transaction(proc: str = "/proc") -> bool:
    """¿Se está instalando, actualizando o quitando el paquete de Arx ahora? (un gestor de paquetes con «arx» en sus
    argumentos, o con un paquete de Arx abierto). Un paquete llamado arx que se instala es una actualización, y se
    juzga como tal."""
    return package_manager(proc) is not None


def package_manager(proc: str = "/proc") -> int | None:
    """El pid del gestor de paquetes que instala, actualiza o quita el paquete de Arx ahora (package_transaction), o
    None."""
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return None
    for p in pids:
        try:
            with open(f"{proc}/{p}/cmdline", "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        if not argv:
            continue
        names = {os.path.basename(a) for a in argv[:2]}
        if os.path.basename(argv[0]).startswith(("python", "platform-python")):
            # dnf y yum en las de Red Hat: `python3 -s /usr/bin/dnf …` (el programa, tras las opciones del intérprete)
            names.add(os.path.basename(next((a for a in argv[1:] if not a.startswith("-")), "")))
        if not names & set(PKG_TOOLS):
            continue
        # «arx:amd64»: apt le da a dpkg el paquete con su arquitectura (--remove, --purge)
        if any(re.search(r"(?:^|[/_\s])arx(?:[_.:\s-]|$)", a) for a in argv[1:]) or _holds_arx_package(proc, p):
            return int(p)
    return None


class StopPolicy:
    """El SIGTERM del guardián: se va solo con un apagado, una actualización de Arx o la ventana que abre el gate con tu
    palabra (el gate la comprueba con la de SU arranque y solo adopta una nueva tras abrir con la anterior). Si no, se
    anota, se avisa y se sigue. Sin la autoprotección, se va siempre.

    La señal solo despierta a un hilo propio (arx-stop), que decide y, si se va, sale con `exit_now`, sin interrumpir al
    hilo principal. Si la niega y systemd se queda esperando a que pare, ese hilo vuelve a decidir (cada STOP_RECHECK_S)
    mientras la parada esté pendiente: un apagado sale en cuanto sus trabajos se leen."""

    def __init__(self, cfg: dict | None, record=None, shutdown=None, live_settings: bool = False,
                 unit: str | None = None, on_leave=None, exit_budget: float = EXIT_BUDGET_S,
                 stop_deadline: float | None = None, ask=None, gate_vouches: bool = False):
        """`shutdown`: cómo saber si hay un apagado en curso (True, False o None si no se pudo saber; por defecto, los
        trabajos de systemd). `live_settings`: la protección puesta DESPUÉS de arrancar también cuenta (quitarla en el
        disco no la quita: solo la ventana de una cuenta). `unit`: la unidad de systemd del proceso (por defecto, la de
        su cgroup). `on_leave(why)`: lo que el proceso quiere hacer justo antes de salir. `exit_budget`: lo más que
        tarda la salida (por debajo del TimeoutStopSec de su unidad). `stop_deadline`: lo más que pasa desde el SIGTERM
        hasta que el proceso ya no está (decidir incluido): la salida se acorta a lo que quede. `ask`: a quién se pregunta
        la ventana y los permisos (por defecto, al gate y solo a él: revisión gatepin N1, el guardián se fía del gate que
        ha seguido; el relevo, a su propio verificador)."""
        self.ask = ask
        # B1: un proceso de Arx que no puede leer el paquete que se instala (el vigía del DNS: sin CAP_SYS_PTRACE no ve
        # los descriptores del gestor de paquetes) se va por la transacción que el gate da por buena (el permiso de una
        # cuenta, usado por ese gestor, que sigue en marcha), sin juzgarla él
        self.gate_vouches = gate_vouches
        self.cfg = cfg or {}
        self.shutdown = shutdown
        self.live_settings = live_settings
        self.word = word_print((self.cfg or {}).get("auth_word"))
        self.record = record
        self.unit = unit
        self.on_leave = on_leave
        self.exit_budget = exit_budget
        self.stop_deadline = stop_deadline
        self._term_at: float | None = None
        self.refused = 0
        self.why_refused: str | None = None
        self.undecided = False   # el último decide() no pudo leer los trabajos de systemd
        self.left: str | None = None
        self._thread: threading.Thread | None = None
        self._leaving = threading.Lock()
        self._pid = os.getpid()
        self._closed = False
        self._installed = False   # su manejador de SIGTERM, puesto (install)
        self._pending = False     # un SIGTERM apuntado por el manejador, por decidir (el hilo o `poll`)
        self._take = threading.Lock()          # tomar lo apuntado: una sola vez, lo decida quien lo decida (R2)
        self._wake: tuple[int, int] | None = None   # la tubería que despierta al hilo que decide (install)

    def decide(self) -> str | None:
        """Por qué puede irse («shutdown», «package», «unlocked», «off»), o None."""
        self.why_refused = None
        self.undecided = False
        enabled = settings(self.cfg)["enabled"]
        if not enabled and self.live_settings:
            try:
                enabled = settings(config.load_config())["enabled"]
            except Exception:  # noqa: BLE001
                enabled = False
        if not enabled:
            return "off"
        down = (self.shutdown or shutting_down)()
        self.undecided = down is None
        if down:
            told = ask_gate({"op": "shutdown"})
            if not (told and (told.get("why") == "stuck" or told.get("stuck"))):
                return "shutdown"
            # un apagado que el gate ya dio por atascado (y tras el que volvió a arrancar a Arx) no lo vuelve a parar
        if os.path.exists(PLANNED_STOP) and package_transaction():
            # el preinst de una actualización de Arx (deja la marca justo antes de parar). rc14: bajar de versión es
            # librarse de Arx sin pararlo a mano: solo con el permiso de una cuenta para ESA versión, también si el
            # paquete viejo no sabe nada de permisos (la versión se lee del paquete, no de su nombre)
            if self.gate_vouches and (self._ask()({"op": "package_permitted"}) or {}).get("live") is True:
                return "package"
            self.why_refused = self._package_without_permit()
            if self.why_refused is None:
                return "package"
            # sin permiso: solo la ventana de una cuenta (arx protect unlock), que ya deja parar Arx, la deja pasar
        return "unlocked" if self._window() else None

    def _window(self) -> bool:
        """¿Está abierta la ventana de una cuenta (arx protect unlock), la del gate que este proceso sigue?"""
        st = self._ask()({"op": "status"})
        if st and st.get("unlocked_until") and float(st["unlocked_until"]) > time.time():
            if st.get("accounts"):
                # revisión 0.1.2 (S3): la ventana vale si la abrió el gate que el guardián ha seguido, no si coincide
                # con lo que hay ahora en disco (root lo escribe, reinicia el gate y abre con su propia cuenta)
                return gate_trusted(st)
            # antes: `None in {None}` daba por buena cualquier ventana de un gate con cuentas
            return bool(st.get("word") and st.get("word") in {w for w in self._words() if w})
        return False

    def package_verdict(self, background: bool = False) -> str | None:
        """0.1.2: lo que decidiría el guardián si ahora le pidiera parar el paquete de Arx que se está instalando: None
        si se iría, o por qué no (con la orden que lo permite). El preinst (y el %pre de rpm) lo pregunta ANTES de
        parar nada: lo que el guardián va a negar no se le pide, y nada se toca."""
        if not settings(self.cfg)["enabled"]:
            return None
        if package_transaction():
            why = self._package_without_permit(background=background)
            if why is None:
                return None
        else:
            why = tr("no transaction of the Arx package is running")
            if os.environ.get("DPKG_MAINTSCRIPT_NAME") or os.environ.get("ARX_PKG_SCRIPT"):
                # desde el script de un paquete: sí la hay, pero Arx no vio su paquete entre lo que tiene el gestor
                why += tr(" (the package manager has no package whose contents say it is arx)")
        return None if self._window() else why

    def _ask(self):
        return self.ask or ask_gate

    def _package_without_permit(self, background: bool = False) -> str | None:
        """Por qué no se deja parar para esta transacción (una versión menor, o quitar Arx, sin permiso), o None.
        Revisión rc14 (pista D, B4): lo que no se puede leer falla CERRADO; la salida es la ventana de una cuenta (arx
        protect unlock). Revisión 0.1.2 (01-H3): una transacción de paquetes que no instala ninguna versión de Arx lo
        está QUITANDO, y eso pide el permiso «remove» (antes solo se miraba el de bajar de versión: borrando dos
        ficheros de /etc/arx, `apt remove arx` paraba al guardián sin cuenta)."""
        try:
            from arx.modules import upgrade_permit as up
            targets = up.transaction_packages(strict=True)
            if not targets:
                ok, why = up.check("remove", ask=self._ask(), background=background)
                if not ok:
                    return why
            from arx import __version__
            for path, v in targets:
                if up.is_downgrade(v) or up.same_version(v, __version__):
                    # la misma versión que la instalada, como una bajada: con el permiso de una cuenta (o la ventana)
                    ok, why = up.check("downgrade", v, ask=self._ask(), background=background)
                else:
                    # 0.1.2 · lim-confianza (L3-5): una versión mayor solo aparta al guardián si es un paquete que
                    # firmó el mantenedor (relsig); un paquete fabricado con una versión alta ya no basta. Revisión
                    # gatepin N4: `path` es la copia de una sola lectura del paquete (la misma de la que sale el
                    # resumen del programa que el relevo espera)
                    ok, why = up.check("upgrade", v, path=path, ask=self._ask(), background=background)
                if not ok:
                    return why
        except Exception as e:  # noqa: BLE001
            return tr("could not read the Arx package being installed ({name}): open the window first  arx protect "
                      "unlock", name=type(e).__name__)
        # N4: lo que se aceptó, tal cual (las copias de una sola lectura): de ahí sale el resumen que espera el relevo
        snaps = [up.snap_of(p) for p, _v in targets if p]
        _ACCEPTED.update(snaps=snaps if all(snaps) else [None], at=time.monotonic())
        return None

    def _words(self) -> set:
        """La huella de la palabra de su arranque y la de la configuración de ahora: tras cambiarla, el gate abre con
        la de antes y adopta la nueva (revisión de código: el guardián seguía negando la parada)."""
        out = {self.word}
        try:
            out.add(word_print((config.load_config() or {}).get("auth_word")))
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("selfprotect.StopPolicy._words", _err)
            pass
        return out

    def on_term(self, signum, frame) -> None:
        """El manejador de SIGTERM (en el hilo principal): solo apunta la señal y despierta al hilo que decide con un
        byte por su tubería (os.write: sin cerrojos; revisión R2, antes Event.set, que toma el suyo). Decidir lee la
        configuración, pregunta al gate y a systemd y escribe: nada de eso va dentro de un manejador. Sin ese hilo (no
        pudo arrancar, o murió) lo decide `poll`, desde el barrido o el vigía de la memoria, que también lo vuelve a
        arrancar (R7b). Sin instalar (nadie la llama como manejador: las pruebas), se decide aquí mismo."""
        if os.getpid() != self._pid:   # un hijo de un fork (una comprobación de un instante): no es quien decide
            os._exit(128 + signal.SIGTERM)
            return
        self._term_at = time.monotonic()   # el plazo de systemd cuenta desde esta señal
        if not self._installed:
            self.handle(watch=False)
            return
        self._pending = True
        self._poke()

    def _poke(self) -> None:
        """Un byte por la tubería: el hilo que decide se despierta (sin cerrojos; vale dentro de un manejador)."""
        w = self._wake
        if w is not None:
            try:
                os.write(w[1], b"\0")
            except OSError:
                pass   # llena (ya hay uno esperando) o cerrada: el hilo mira lo apuntado igual, cada segundo

    def _take_pending(self) -> bool:
        """Lo apuntado, tomado una vez: si el barrido y el vigía de la memoria (o el hilo) llegan a la vez, una
        negativa no se cuenta dos veces."""
        with self._take:
            got, self._pending = self._pending, False
        return got

    def _woken(self, timeout: float) -> bool:
        """Espera `timeout` o hasta que llegue algo: un SIGTERM nuevo o el cierre (un byte en la tubería, lo apuntado).
        True si llegó; no lo consume (lo recoge el bucle del hilo)."""
        if self._pending or self._closed:
            return True
        w = self._wake
        ready = False
        if w is None:
            time.sleep(timeout)
        else:
            try:
                ready = bool(select.select([w[0]], [], [], timeout)[0])
            except (OSError, ValueError):
                time.sleep(timeout)
        return ready or self._pending or self._closed

    def _drain(self) -> None:
        w = self._wake
        if w is None:
            return
        try:
            while os.read(w[0], 64):
                pass
        except OSError:
            pass

    def poll(self) -> None:
        """Fuera del manejador (el barrido, el vigía de la memoria): el hilo que decide, vivo otra vez si murió; y un
        SIGTERM apuntado, decidido: por el hilo (despertado por la tubería) o, si no hay hilo, aquí."""
        if not self._installed or self._closed or os.getpid() != self._pid:
            return
        t = self._thread
        if t is None or not t.is_alive():
            self._start()
            t = self._thread
        if not self._pending:
            return
        if t is not None and t.is_alive():
            self._poke()
        elif self._take_pending():
            self.handle(watch=False)

    def handle(self, watch: bool = True) -> bool:
        """Un SIGTERM: True si se va (y entonces no vuelve). Con `watch`, si lo niega y systemd se queda esperando,
        sigue mirando mientras la parada esté pendiente."""
        why = self.decide()
        if why:
            self.leave(why)
            return True
        self.refused += 1
        if watch and self.undecided:
            # los trabajos de systemd no se pudieron leer: ni se acusa ni se va; se vuelve a mirar
            return self._watch(recorded=False)
        self._refused_note()
        return self._watch(recorded=True) if watch else False

    def _refused_note(self) -> None:
        if self.record and self.why_refused:   # una bajada de versión sin permiso: ya se apuntó y se avisó
            return
        if self.record:
            try:
                self.record({"kind": "self_tamper", "sev": "high",
                             "detail": tr("someone tried to stop Arx without an Arx account (SIGTERM from systemd: "
                                          "systemctl stop or kill): Arx keeps guarding"),
                             "why": tr("stopping the guard is what an intruder does first; to stop it on purpose: "
                                       "arx protect unlock (with an account)")})
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.StopPolicy._refused_note", _err)
                pass

    def _watch(self, recorded: bool) -> bool:
        """Tras negar un SIGTERM: mientras systemd tenga pendiente la parada de esta unidad, cada STOP_RECHECK_S se
        vuelve a decidir (un apagado, o la ventana de una cuenta, lo dejan ir). Una señal sin parada pendiente (kill)
        no deja nada que esperar. Un SIGTERM nuevo corta la espera (se atiende aparte)."""
        unit = self.unit or own_unit()
        end = time.monotonic() + STOP_RECHECK_MAX_S
        while time.monotonic() < end and not self._woken(STOP_RECHECK_S):
            why = self.decide()
            if why:
                self.leave(why)
                return True
            jobs = None if self.undecided else systemd_jobs()
            if jobs is None:
                continue          # sin poder leerlos, ni se acusa ni se deja de mirar
            if not recorded:
                self._refused_note()
                recorded = True
            if unit is None or not stop_pending(jobs, unit):
                return False
        if not recorded and not self._pending:
            self._refused_note()
        return False

    def leave(self, why: str) -> None:
        """Una salida aceptada: no vuelve."""
        with self._leaving:
            self.left = why
            try:     # verificación de 0c8abc4: una salida aceptada deja su registro en el conjunto de los secretos
                guardian_leave_secrets(why)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.StopPolicy.leave", _err)
            if why == "package":
                try:    # el gate se va por la misma transacción, que él no puede leer (no lanza procesos)
                    ask_gate({"op": "package_stop", **({"probes": list(_probe_pids)} if _probe_pids else {})},
                             timeout=2.0)
                except Exception as _err:  # noqa: BLE001
                    vitals.swallowed("selfprotect.StopPolicy.leave", _err)
            hook = self.on_leave
            exit_now(0, self._leave_budget(), first=(lambda: hook(why)) if hook is not None else None)

    def _leave_budget(self) -> float:
        """Lo que tiene la salida: `exit_budget`, o lo que quede de `stop_deadline` desde el SIGTERM (al menos
        LEAVE_MIN_S)."""
        budget = self.exit_budget
        if self.stop_deadline is not None and self._term_at is not None:
            budget = min(budget, max(LEAVE_MIN_S, self._term_at + self.stop_deadline - time.monotonic()))
        return budget

    def _loop(self) -> None:
        while not self._closed:
            asked = False
            try:
                self._woken(1.0)       # la tubería lo despierta en el acto; sin ella, mira lo apuntado cada segundo
                self._drain()
                if self._closed:
                    return
                asked = self._take_pending()
                if asked:
                    self.handle()
            except Exception as _err:  # noqa: BLE001 - un fallo al decidir no se lleva el hilo: se sigue mirando
                vitals.counted("selfprotect.StopPolicy._loop", _err)
                if asked:
                    with contextlib.suppress(Exception):
                        self._watch(recorded=False)
                else:
                    time.sleep(STOP_AGAIN_S)   # lo que falla podía ser la espera

    def close(self) -> None:
        """Sin hilo que decida (las pruebas)."""
        self._closed = True
        with contextlib.suppress(ValueError):
            _POLICIES.remove(self)
        self._poke()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(2)
        self._thread = None
        w, self._wake = self._wake, None
        for fd in w or ():
            with contextlib.suppress(OSError):
                os.close(fd)

    def _start(self) -> None:
        try:
            t = threading.Thread(target=self._loop, name="arx-stop", daemon=True)
            t.start()
            self._thread = t
        except (OSError, RuntimeError):
            self._thread = None

    def install(self) -> None:
        try:
            r, w = os.pipe()
            for fd in (r, w):
                os.set_blocking(fd, False)
            self._wake = (r, w)
        except OSError:
            self._wake = None   # sin tubería, el hilo mira lo apuntado cada segundo
        self._start()
        self._installed = True
        _POLICIES.append(self)
        signal.signal(signal.SIGTERM, self.on_term)


_POLICIES: list = []   # las de este proceso con su manejador puesto (poll_stop)


def poll_stop() -> None:
    """R7b: lo que el manejador de SIGTERM apuntó sin hilo que decida, decidido aquí (fuera del manejador)."""
    for pol in list(_POLICIES):
        try:
            pol.poll()
        except Exception as _err:  # noqa: BLE001 - quien llama (el barrido) sigue
            vitals.swallowed("selfprotect.poll_stop", _err)


def live_permitted_transaction(permits) -> dict | None:
    """B1: de los permisos del gate, el de bajada o de retirada vigente y ya usado por un gestor de paquetes cuya
    transacción sigue (su proceso, por pid y nacimiento). None si no hay."""
    now = time.time()
    for what in ("downgrade", "remove"):
        p = (permits or {}).get(what)
        if not isinstance(p, dict) or float(p.get("until") or 0) <= now or not p.get("used_at"):
            continue
        by = p.get("used_by") if isinstance(p.get("used_by"), dict) else {}
        vp, born = by.get("via_pid"), by.get("via_born")
        st = _stat(vp) if isinstance(vp, int) else None
        if st and born is not None and st[1] == born:
            return p
    return None


class GateStopPolicy(StopPolicy):
    """El SIGTERM del gate, como el del guardián: se va con un apagado del sistema, con una transacción del paquete de
    Arx en curso que el guardián comprobó al irse (la versión firmada, o el permiso de una cuenta para bajar de versión
    o quitar Arx: package_stop) o con la ventana abierta (la de este gate). Lo decide con lo suyo, en el propio proceso
    (el Keeper), sin lanzar procesos. Sin la autoprotección al arrancar, se va siempre. Al irse no sale aquí: pide la
    parada ordenada del gate (`on_leave`), que suelta sus grupos en orden."""

    def __init__(self, keeper, cfg: dict | None, record=None, on_leave=None):
        super().__init__(cfg, record=record, live_settings=False, unit="arx-gate.service", on_leave=on_leave)
        self.keeper = keeper

    def decide(self) -> str | None:
        self.why_refused = None
        self.undecided = False
        if not settings(self.cfg)["enabled"]:
            return "off"
        down = (self.shutdown or shutting_down)()
        self.undecided = down is None
        if down:
            stuck = getattr(self.keeper, "_still_stuck", None)
            if not (callable(stuck) and stuck()):
                return "shutdown"
        p = self._permitted_transaction()
        if package_transaction() and \
                time.monotonic() < float(getattr(self.keeper, "package_stop_until", 0.0) or 0.0):
            # el preinst de una actualización (o el prerm de una retirada) de Arx, que el guardián comprobó al irse
            if p is not None:
                self._note_left(p)
            return "package"
        if p is not None:
            # B1: una bajada (o una retirada) con el permiso de una cuenta para ESA versión, ya usado por el gestor de
            # paquetes que sigue en marcha: el prerm de la versión instalada para al gate antes que al guardián, porque
            # el preinst de una versión anterior no sabe parar una unidad que niega la parada a mano
            self._note_left(p)
            return "permit"
        until = getattr(self.keeper, "unlocked_until", 0) or 0
        if float(until) > time.time():
            return "unlocked"
        return None

    def _permitted_transaction(self) -> dict | None:
        """El permiso de bajada o de retirada vigente, ya usado por un gestor de paquetes (el que preguntó desde su
        script), cuya transacción sigue (su proceso, por pid y nacimiento); None si no lo hay. Lo sabe el gate, sin
        lanzar nada."""
        return live_permitted_transaction(getattr(self.keeper, "permits", None))

    def _note_left(self, p: dict) -> None:
        """Lo que el gate sella al irse por ese permiso: en la marca de tomar el disco al volver (Y3), que se fue por él.
        Con la ida y vuelta (la misma versión al final) el disco se toma igual, y a la vuelta se dice qué cambió."""
        k = self.keeper
        with getattr(k, "state_lock", None) or _nolock():
            mark = getattr(k, "_reseal", None)
            if not isinstance(mark, dict) or isinstance(mark.get("left"), dict):
                return
            by = p.get("used_by") if isinstance(p.get("used_by"), dict) else {}
            # lo que el Arx instalado necesita para el preinst de la versión anterior, ya sin gate (upgrade_permit):
            # para qué, hasta cuándo, de quién y la transacción (su gestor de paquetes, por pid y nacimiento)
            mark["left"] = {"what": p.get("what"), "to": p.get("to"), "at": time.time(), "until": p.get("until"),
                            "by": p.get("by"), "via": [by.get("via_pid"), by.get("via_born")]}
            try:
                k._persist_auth(now=True)
            except Exception as _err:  # noqa: BLE001 - sin sellarlo, a la vuelta se compara con lo sellado (como antes)
                vitals.swallowed("selfprotect.GateStopPolicy._note_left", _err)

    def leave(self, why: str) -> None:
        with self._leaving:
            if self.left is not None:
                return
            self.left = why
            hook = self.on_leave
            if hook is not None:
                hook(why)

    def _refused_note(self) -> None:
        if self.record and self.why_refused:
            return
        if self.record:
            try:
                self.record({"kind": "self_tamper", "sev": "high",
                             "detail": tr("someone tried to stop Arx's gate without an Arx account (SIGTERM from "
                                          "systemd: systemctl stop, restart or kill): it keeps guarding"),
                             "why": tr("stopping the gate is what an intruder does to run what Arx would stop; to "
                                       "stop it on purpose: arx protect unlock (with an account)")})
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("selfprotect.GateStopPolicy._refused_note", _err)


# ── el drop-in de systemd ────────────────────────────────────────────────────
def dropins() -> dict[str, str]:
    """{ruta: texto} de los drop-ins de la autoprotección."""
    return {DROPIN: DROPIN_TEXT, DROPIN_DNS: DROPIN_DNS_TEXT, DROPIN_GATE: DROPIN_GATE_TEXT}


def _dropins_wanted() -> dict[str, str]:
    """Los drop-ins que tocan: el del guardián siempre; el del vigía del DNS, si Arx lo instaló (dnsearly.installed);
    el del gate, si su unidad está instalada."""
    from arx.modules import dnsearly, gate
    out = {DROPIN: DROPIN_TEXT}
    if dnsearly.installed():
        out[DROPIN_DNS] = DROPIN_DNS_TEXT
    if os.path.exists(gate.UNIT_PATH):
        out[DROPIN_GATE] = DROPIN_GATE_TEXT
    return out


def _retire_own(path: str) -> None:
    try:
        from arx.modules import integrity
        integrity.retire_own(path)
    except Exception as _err:  # noqa: BLE001 - retirarlo de la base nunca impide quitar el fichero
        vitals.swallowed("selfprotect._retire_own", _err)


def write_dropin() -> bool:
    try:
        from arx.modules import safepath
        for path, text in _dropins_wanted().items():
            os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
            if safepath.replace_file(path, text.encode(), 0o644) != "ok":
                return False
    except OSError:
        return False
    return _daemon_reload()


def remove_dropin() -> bool:
    removed, ok = False, True
    for path in dropins():
        if os.path.exists(path):
            _retire_own(path)          # Arx quita lo suyo: que la base no lo eche en falta
        try:
            os.unlink(path)
            removed = True
        except FileNotFoundError:
            continue   # no estaba
        except OSError:
            ok = False
    return (_daemon_reload() if removed else True) and ok


def _daemon_reload() -> bool:
    try:
        return runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


_DROPIN_UNITS = {DROPIN: "arx.service", DROPIN_DNS: "arx-dnsearly.service", DROPIN_GATE: "arx-gate.service"}


def stop_refused(units=None) -> tuple[bool | None, list[str]]:
    """¿Tiene systemd en vigor `RefuseManualStop=yes` en esas unidades (por omisión, las de los drop-ins que tocan)? Lo
    que dice systemd de cada una, no que exista el fichero. (True, []) si en todas; (False, las que no) si alguna dice
    que no; (None, las que no contestaron) si no se supo de alguna."""
    if units is None:
        units = [_DROPIN_UNITS[p] for p in _dropins_wanted()]
    no, unknown = [], []
    for unit in units:
        try:
            v = _systemd_show(unit, ("RefuseManualStop",)).get("RefuseManualStop")
        except Exception as _err:  # noqa: BLE001 - sin respuesta: no se sabe (nunca «se niega» sin saberlo)
            vitals.swallowed("selfprotect.stop_refused", _err)
            v = None
        if v == "no":
            no.append(unit)
        elif v != "yes":
            unknown.append(unit)
    if no:
        return False, no
    return (None, unknown) if unknown else (True, [])


def status(cfg: dict | None) -> dict:
    """Para `arx protect` y `arx doctor`. `stop_refused`: lo que systemd tiene en vigor para arx.service (True, False o
    None si no contestó); `dropin`, que su fichero esté."""
    from arx.modules import bpflsm
    st = ask_gate({"op": "status"}) or {}
    ok, why = bpflsm.available()
    return {"enabled": settings(cfg)["enabled"], "dropin": os.path.exists(DROPIN),
            "stop_refused": stop_refused(["arx.service"])[0], "kernel": bool(st.get("loaded")),
            "kernel_why": st.get("why") or (None if ok else why), "gate": bool(st),
            "unlocked_until": st.get("unlocked_until") or 0,
            # gate-vuelve: sin los programas LSM, qué sigue en vigor y qué no
            "kernel_code": st.get("why_code"), "kept": list(st.get("self_kept") or []),
            "missing": list(st.get("self_missing") or []), "retry_s": st.get("self_retry_s")}


def _stop_text(st: dict) -> str:
    """La línea de `systemctl stop` del estado: lo que systemd tiene en vigor, no que exista el drop-in."""
    refused = st.get("stop_refused")
    if refused is True:
        return tr("refused (drop-in)")
    if refused is None and st.get("dropin"):
        return tr("unknown: systemd did not answer (the drop-in is written):  systemctl show arx -p RefuseManualStop")
    if refused is False and st.get("dropin"):
        return tr("allowed: systemd does not have the drop-in in force:  systemctl cat arx")
    return tr("allowed")


def _modguard_loaded_text(mg) -> str:
    """Lo que el gate dice del guardián de módulos ya puesto: lo que el núcleo tiene en su mapa de estado (enforce u
    observe) y, solo con el gancho `bpf` enganchado, que los programas de Arx no se dan por su id."""
    enforce = mg.enforced_in_kernel()
    ids = bool(getattr(mg, "bpf_hook", False))
    if enforce and ids:
        return tr("▸ gate: module guard in the kernel (bpf-lsm): no kernel code from a session without your word, "
                  "nobody takes Arx's programs")
    if enforce:
        return tr("▸ gate: module guard in the kernel (bpf-lsm): no kernel code from a session without your word")
    if enforce is False:
        return tr("▸ gate: module guard in the kernel (bpf-lsm), in observe: kernel code from a session is recorded"
                  "{ids}", ids=tr(", nobody takes Arx's programs") if ids else "")
    return tr("▸ gate: module guard loaded (bpf-lsm); its state in the kernel could not be read")


def bpflsm_dev_mark() -> int:
    from arx.modules import bpflsm
    return bpflsm.DEV_MARK


def _tries_full(guard) -> list[dict]:
    """El evento de los intentos negados que no cupieron en el registro de ese programa desde la última lectura (n: None
    si no se sabe cuántos), una vez por lectura."""
    lost = getattr(guard, "lost", 0)
    if lost is not None and not (isinstance(lost, int) and lost > 0):
        return []
    guard.lost = 0
    return [{"at": time.time(), "action": "self_tries_full", "n": lost}]


TPM_EXES_EVERY_S = 60.0
TPM_CHECK_EVERY_S = 1.0   # tpm_check (lo pide tpm-sync al terminar dpkg): la lista, rehecha como mucho esto a menudo
TPM_RETRY_S = 5.0         # con rutas sin veredicto (unas listas de dpkg que no contestaban), la lista otra vez a esto
TPM_KEEP_MAX_S = 600.0    # lo de antes de una actualización que PID 1 sigue usando, como mucho esto (su daemon-reexec
                          # llega en segundos, en el postinst de systemd)
MEND_WAIT_S = 30.0               # pinguard: un enlace del conjunto que no se pudo reponer, otra vez pasado esto…
MEND_WAIT_MAX_S = 3600.0         # …doblándose hasta una hora
PENDING_MAX_S = 120.0      # el gate sin el secreto del código de una cuenta: «aún no lo tengo» como mucho esto
GATE_LEFT_S = 120.0        # lo que el gate anterior intente ya sin registro al irse, suyo durante esto…
GATE_LEFT_QUIET = 8        # …y hasta tantas veces por gate; por encima, el aviso de siempre
AUTH_RECHECK_S = 10.0      # A1: el estado del gate que no se pudo comprobar al arrancar, otra vez cada 10 s (con el TPM
#                            que no contesta, tpmseal no le vuelve a preguntar en BUSY_TTL_S: lo de en medio no espera)
AUTH_HANDOVER_S = 60.0     # U2: lo que se espera el conjunto que le deja leer tpm-auth.key antes de decir que no se
UNCHECKED_CRIT_S = 600.0   # A1-b: el estado sin comprobar pasado esto (el TPM sigue sin contestar) se dice en crítico
UNCHECKED_EVERY_S = 3600.0  # y otra vez cada hora mientras dure
                           # comprobó


READERS_MAX = 32               # cuántos de una vez se miran al momento (_peek_readers)
READS_KEEP_S = 60.0            # lo apuntado cuyo intento aún no ha salido, y lo que se vio de cada proceso
KEY_NAMES = 64                 # inodos de las llaves de Arx cuyo nombre se recuerda (_name_keys)


def _exe_ident(pid, exe: str | None) -> list | None:
    """[dispositivo del núcleo, inodo] del ejecutable que corre ese proceso, de /proc/<pid>/maps (sin abrir el fichero: su
    ruta puede ser de otro espacio de montajes o de un FUSE). None si no se sabe."""
    if not exe:
        return None
    try:
        with open(f"/proc/{int(pid)}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.rstrip("\n").split(None, 5)
                if len(parts) == 6 and parts[5] == exe and parts[4] != "0":
                    major, minor = (int(x, 16) for x in parts[3].split(":"))
                    return [(major << 20) | minor, int(parts[4])]
    except (OSError, ValueError, TypeError):
        pass
    return None


def _same_exe(path: str, ident) -> bool:
    """¿Lo que hay en esa ruta es el fichero de `ident` (_exe_ident)?"""
    from arx.modules import bpflsm
    try:
        fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        return isinstance(ident, (list, tuple)) and list(ident) == [bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino]
    except OSError:
        return False
    finally:
        os.close(fd)


def _unit_limit(target, root: str | None = None) -> str | None:
    """¿Ese inodo es uno de los topes del cgroup de una unidad de Arx (memory.high, memory.max, memory.swap.max,
    pids.max)? «unidad/fichero», o None."""
    from arx.modules import bpflsm
    root = root or CGROUP
    if not isinstance(target, int):
        return None
    for unit, _role in PROTECTED_UNITS:
        for name in bpflsm.CG_ATTR_FILES:
            try:
                if os.stat(os.path.join(root, unit, name)).st_ino == target:
                    return f"{unit}/{name}"
            except OSError:
                continue
    return None


def _slice_thaw(target, root: str = CGROUP) -> str | None:
    """¿Ese inodo es el cgroup.freeze de un slice de encima de Arx (arx.slice) y systemd no lo está congelando
    (FreezerState «running»)? Entonces lo que pid 1 escribía era el descongelado de cada arranque de un servicio: el
    nombre del slice. None si no (un intento de congelar sigue siendo crítico)."""
    if not isinstance(target, int):
        return None
    d = root.rstrip("/")
    while d and os.path.exists(os.path.join(d, "cgroup.controllers")):
        try:
            hit = os.stat(os.path.join(d, "cgroup.freeze")).st_ino == target
        except OSError:
            hit = False
        if hit:
            unit = os.path.basename(d)
            try:
                from arx import sdbus
                state = ((sdbus.show_many((unit,), ("FreezerState",)) or {}).get(unit) or {}).get("FreezerState")
            except Exception:  # noqa: BLE001
                state = None
            return unit if state == "running" else None
        up = os.path.dirname(d)
        if up == d:
            break
        d = up
    return None


def _kdump_event_finding(e: dict) -> dict:
    """Lo que el gate dice del kdump y de lo que quedó cargado al cerrarse la ventana de módulos. Un kernel para kexec que
    nadie pidió dejar lo descarga aquí el guardián (el gate no puede)."""
    from arx.modules import kdumpid, modguard
    at, files = int(float(e.get("at") or 0)), ", ".join(str(f) for f in e.get("files") or [])
    if e.get("action") == "self_kdump_sealed":
        how = e.get("how")
        return {"sev": "med" if how == "window" else "info", "kind": "kernel_code_load", "target": {"files": e.get("files")},
                "detail": tr("the files of the distribution's kdump changed inside the window and are accepted now: "
                             "{files}", files=files) if how == "window" else
                tr("Arx took the files of the distribution's kdump that there are now as the good ones: {files}",
                   files=files or "—"),
                "why": tr("the crash kernel loads at boot only with these files; if you did not change them, look at who "
                          "did") if how == "window" else
                tr("the crash kernel loads at boot without a window when kdump loads it with these files"),
                "fp_key": f"kernel_code_kdump|sealed|{how}|{at}"}
    if e.get("action") == "self_kdump_swapped":
        return {"sev": "crit", "kind": "kernel_code_load", "target": {"unit": e.get("unit"), "path": e.get("initrd")},
                "detail": tr("the crash kernel's files changed while {unit} was loading them: {kernel}, {initrd}",
                             unit=e.get("unit"), kernel=e.get("kernel"), initrd=e.get("initrd")),
                "why": tr("what runs if the server panics may not be what Arx checked. Load it again:  arx protect modules "
                          "unlock --minutes 10  and then systemctl restart kdump (kdump-tools on Debian and Ubuntu)"),
                "fp_key": f"kernel_code_kdump|swapped|{at}"}
    if e.get("before"):
        return {"sev": "high", "kind": "kernel_code_load", "target": {},
                "detail": tr("a kernel for kexec was already loaded when Arx's gate started: Arx did not see who loaded it"),
                "why": tr("systemctl kexec would restart the server with it; to drop it:  kexec -u"),
                "fp_key": f"kernel_code_window|before|{at}"}
    if e.get("keep"):
        return {"sev": "med", "kind": "kernel_code_load", "target": {},
                "detail": tr("the window closed and a kernel for kexec stays loaded, as you asked (--keep-kexec)"),
                "why": tr("systemctl kexec restarts the server with it; to drop it:  kexec -u"),
                "fp_key": f"kernel_code_window|kept|{at}"}
    fresh = time.time() - at < KEXEC_LEFT_S and not (ask_gate({"op": "status"}) or {}).get("mod_unlocked_until")
    gone = fresh and kdumpid.unload_kexec()
    if not gone and modguard._first_line(modguard.KEXEC_LOADED) != "1":
        gone = True
    return {"sev": "med" if gone else "high", "kind": "kernel_code_load", "target": {},
            "detail": tr("the window closed with a kernel for kexec still loaded: Arx unloaded it") if gone else
            tr("the window closed with a kernel for kexec still loaded, and Arx could not unload it"),
            "why": tr("what is loaded in a window does not outlive it. To keep it until you restart:  arx protect modules "
                      "unlock --keep-kexec") if gone else
            tr("systemctl kexec would restart the server with it; to drop it:  kexec -u"),
            "fp_key": f"kernel_code_window|left|{at}"}


def findings(events: list[dict]) -> list[dict]:
    """Los intentos que negó el núcleo y las ventanas abiertas, como hallazgos del guardián."""
    from arx import accounts
    from arx.modules import coreguard, gateexit, heldfds, procguard, secretreads
    out = []
    for e in events:
        a = e.get("action")
        if a == "self_denied" and e.get("soft"):
            # T1: el TPM abierto por alguien que no es Arx ni un usuario legítimo conocido (sin protect.tpm_strict, se
            # avisa y no se niega: negarlo rompía usos legítimos)
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("{comm} (pid {pid}, uid {uid}) opened the TPM that seals Arx's state ({n} "
                                     "time(s)); it is neither Arx nor a known TPM user", comm=e.get("comm") or "?",
                                     pid=e.get("sender"), uid=e.get("uid") if e.get("uid") is not None else "?",
                                     n=e.get("n")),
                        "why": tr("only Arx and the known TPM users of this server use it. If it is yours, nothing to "
                                  "do; protect.tpm_strict makes the kernel deny it"),
                        "target": {"pid": e.get("sender"), "exe": e.get("exe"), "comm": e.get("comm")},
                        "fp_key": f"self_tamper|tpm|{e.get('exe')}"})
            continue
        if a == "self_state_still_unchecked":
            # A1-b: el TPM sigue sin contestar y el estado del gate, sin comprobar
            who = ", ".join(f"{h.get('comm')} (pid {h.get('pid')})" for h in (e.get("holders") or [])[:8]) or "—"
            out.append({"sev": "crit", "kind": "self_tamper", "item": "gate-auth.json",
                        "detail": tr("the TPM has not answered for {m} minutes: the gate's state is still unchecked; "
                                     "self-protection takes from the disk only what does not loosen it and the remote "
                                     "channels wait. Processes with the TPM open: {who}", m=e.get("minutes"), who=who),
                        "why": tr("a TPM busy for this long is not a self-test: check the TPM device and those "
                                  "processes; an account at the server's terminal can still act"),
                        "fp_key": f"self_tamper|still_unchecked|{int(float(e.get('at') or 0)) // 3600}"})
            continue
        if a == "self_state_unchecked":
            # A1: el TPM no contestó al arrancar el gate (se vuelve a mirar); mientras, del disco solo lo que no afloja
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("the TPM did not answer when the gate started: its saved state is checked as "
                                     "soon as it does; meanwhile the remote channels wait and self-protection takes "
                                     "from the disk only what does not loosen it"),
                        "why": tr("a TPM busy or in self-test answers a little later; if it does not come back, "
                                  "check the TPM device and which processes have it open"),
                        "fp_key": f"self_tamper|tpm_unchecked|{int(float(e.get('at') or 0)) // 3600}"})
            continue
        if a == "self_tpm_exe":
            # rev-gatepin12 (G1): un usuario del TPM que pasaba y ya no es lo que pasó
            name = e.get("name") or "?"
            detail = {"changed": tr("{name} ({path}) no longer passes as a TPM user: it changed in place, it is not what "
                                    "its package installed; the kernel no longer lets it open the TPM", name=name,
                                    path=e.get("path") or "?"),
                      "kept_changed": tr("the previous {name} that PID 1 still uses after an update is no longer what "
                                         "passed (its content changed); the kernel no longer lets it open the TPM",
                                         name=name),
                      "kept_long": tr("PID 1 still uses the previous {name} {m} min after it was updated (systemd was "
                                      "not re-executed, or something left PID 1 a descriptor of the previous one); the "
                                      "kernel no longer lets that one open the TPM", name=name,
                                      m=int(TPM_KEEP_MAX_S // 60))}.get(str(e.get("why")))
            if detail:
                out.append({"sev": "high", "kind": "self_tamper", "detail": detail,
                            "why": tr("a TPM user is what its signed package installed, unchanged; if you updated "
                                      "systemd, «systemctl daemon-reexec» puts the new one in use"),
                            "target": {"exe": e.get("path"), "name": name},
                            "fp_key": f"self_tamper|tpm_exe|{e.get('why')}|{name}"})
            continue
        if a == "self_tpm_nogen":
            # rev-gatepin15 (N2-a): con el estricto, lo que no da generación (ZFS, tmpfs, overlayfs) nunca abre el TPM
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("with protect.tpm_strict, these TPM users never open the TPM: their filesystem "
                                     "does not give the inode generation (ZFS, tmpfs, overlayfs): {paths}",
                                     paths=", ".join(str(x) for x in (e.get("paths") or []))[:200]),
                        "why": tr("turn protect.tpm_strict off for them, or keep their programs on a filesystem that "
                                  "gives it (ext4, xfs, btrfs)"),
                        "fp_key": "self_tamper|tpm_nogen|" + ",".join(sorted(str(x) for x in e.get("paths") or []))})
            continue
        if a == "self_tpm_held":
            # T6: un descriptor del TPM abierto ANTES de que el LSM lo protegiera no pasa por file_open
            names = ", ".join(f"{h.get('comm')} (pid {h.get('pid')})" for h in (e.get("holders") or [])[:8])
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("when the gate started, these processes already had the TPM open: {who}",
                                     who=names),
                        "why": tr("it already had the TPM open when the gate started; if it is a TPM service of yours, "
                                  "nothing to do"),
                        "target": {"pid": ((e.get("holders") or [{}])[0]).get("pid")},
                        "fp_key": f"self_tamper|tpm_held|{names}"})
            continue
        if a == "self_denied" and e.get("sig") in secretreads.MARKS:
            # una copia de seguridad o un antivirus que recorre /var/lib tropieza con lo que solo lee el gate (los códigos
            # de las cuentas y las llaves de Arx: gatesign): qué programa es, qué fichero y cuándo se vuelve a decir, en
            # secretreads. El núcleo lo niega igual
            if f := secretreads.finding(e):
                out.append(f)
        elif a == "self_denied" and e.get("sig") == 254 and e.get("sender") == 1 and _slice_thaw(e.get("target")):
            # systemd (desde la 25x) descongela el slice de encima cada vez que arranca un servicio: escribe 0 en su
            # cgroup.freeze. El núcleo se lo niega (ese fichero lo guarda: congelar arx.slice congela a Arx) y systemd
            # lo apunta en su diario («Failed to thaw slice»), pero no es un intento de congelar: dicho una vez al día
            out.append({"sev": "info", "kind": "self_tamper",
                        "detail": tr("systemd thaws {slice} every time it starts a service; the kernel holds that write "
                                     "from pid 1 so nobody can freeze Arx through the slice ({n} time(s)). systemd logs "
                                     "«Failed to thaw slice»: it is expected", slice=_slice_thaw(e.get("target")),
                                     n=e.get("n")),
                        "fp_key": f"self_tamper|slice_thaw|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_denied" and e.get("sig") == 254 and e.get("sender") == 1 and _unit_limit(e.get("target")):
            # systemd vuelve a aplicar los topes de las unidades de Arx (daemon-reload, set-property): fuera de una
            # ventana el núcleo se lo niega y valen los que declara su unidad (un drop-in ajeno lo quita el guardián
            # y se dice en crítico, keep_units). Dicho una vez al día
            out.append({"sev": "info", "kind": "self_tamper",
                        "detail": tr("systemd tried to apply limits to {file} outside a window of an Arx account; the "
                                     "kernel held it ({n} time(s)): Arx keeps the ones its unit declares",
                                     file=_unit_limit(e.get("target")), n=e.get("n")),
                        "why": tr("to change the limits of Arx's units: arx protect limits (with an Arx account)"),
                        "fp_key": f"self_tamper|unit_limits|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_denied" and e.get("shutdown") and e.get("sender") == 1:   # gate-vuelve (5)
            out.append({"sev": "info", "kind": "self_tamper",
                        "detail": tr("during a shutdown, systemd tried {n} time(s) to freeze, kill or limit Arx through "
                                     "its cgroup; the kernel held it, and Arx stays until the end",
                                     n=e.get("n")),
                        "why": tr("it is how systemd stops the units of a shutdown; if it was cancelled, Arx came back "
                                  "with the rest"),
                        "fp_key": f"self_tamper|shutdown_pid1|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_denied" and e.get("sig") in (241, 244, 245):
            from arx.modules import sysctlguard
            out.append(sysctlguard.denied_finding(e))
        elif a == "self_denied" and e.get("sig") in procguard.MARKS:
            if not e.get("noted"):
                gateexit.note(e)
            out.append(procguard.denied_finding(e))
        elif a == "self_denied" and e.get("sig") == coreguard.CORE_MARK:
            out.append(coreguard.denied_finding(e))
        elif a == "self_host_ha":
            out.append(procguard.learned_finding(e))
        elif a == "self_host_core":
            out.append(coreguard.learned_finding(e))
        elif a == "self_held_open":
            out.append(heldfds.finding(e.get("held") or {}))
        elif a == "self_hibernate":
            out.append({"sev": "info", "kind": "self_unlocked",
                        "detail": tr("{account} let this server hibernate without a window", account=e.get("account"))
                        if e.get("allow") else
                        tr("{account} made hibernating wait for a window", account=e.get("account")),
                        "fp_key": f"self_hibernate|{int(float(e.get('at') or 0))}"})
        elif a == "self_denied":
            gateexit.note(e)
            what = tr("trace Arx") if e.get("sig") == 255 else tr("freeze, kill or limit Arx through its cgroup") \
                if e.get("sig") == 254 else tr("use the TPM that seals Arx's state") if e.get("sig") == 252 \
                else tr("remove or unmount what keeps those secrets guarded in the kernel") if e.get("sig") == 250 \
                else tr("write into the kernel maps that guard those secrets") if e.get("sig") == 249 \
                else tr("mount something over Arx's cgroup tree") if e.get("sig") == 248 \
                else tr("write over a program that may use the TPM") if e.get("sig") == 247 \
                else tr("send signal {s} to Arx", s=e.get("sig"))
            why = tr("only Arx's gate and guardian touch what guards those secrets") if e.get("sig") in (249, 250) \
                else tr("only Arx and the known TPM users of this server use it") if e.get("sig") == 252 \
                else tr("Arx reads its cgroup tree from its root; nothing legitimate is mounted over it") \
                if e.get("sig") == 248 \
                else tr("a TPM user is what its signed package installed, unchanged: the package manager replaces it, "
                        "nobody writes over it") if e.get("sig") == 247 \
                else tr("nobody legitimate kills or traces the guard without the word")
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} "
                                     "({n} time(s))", comm=e.get("comm") or "?", pid=e.get("sender"),
                                     uid=e.get("uid") if e.get("uid") is not None else "?", what=what, n=e.get("n")),
                        "why": why,
                        "target": {"pid": e.get("sender"), "exe": e.get("exe"), "comm": e.get("comm")},
                        # si el proceso ya no está no hay ruta: por su nombre y su cuenta, que dos programas distintos no
                        # sean el mismo aviso
                        "fp_key": f"self_tamper|kernel|{e.get('exe') or (e.get('comm'), e.get('uid'))}|{e.get('sig')}"})
        elif a == "self_tries_full":
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the kernel stopped {n} more attempt(s) against Arx than its record holds between two "
                                     "reads: they were denied, but who made them and what they tried was not noted", n=e.get("n"))
                        if e.get("n") else
                        tr("the kernel's record of attempts against Arx was full when it was read: some may have been "
                           "denied without being noted"),
                        "why": tr("thousands of processes trying to touch Arx at once is not normal use: look at what was "
                                  "running on the server then"),
                        "fp_key": f"self_tamper|tries_full|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_set_pin_replaced":   # pinguard: lo fijado en el conjunto de los secretos no es de Arx
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("in the set that guards the secrets of the Arx accounts' codes ({set}), what was "
                                     "pinned as {pins} was not Arx's program: someone replaced it. The gate put Arx's "
                                     "back", set=e.get("set") or "?", pins=", ".join(map(str, e.get("pins") or []))),
                        "why": tr("only Arx's gate and guardian touch what guards those secrets"),
                        "fp_key": f"self_tamper|set_pin|{e.get('set')}|{','.join(map(str, e.get('pins') or []))}"})
        elif a == "self_shutdown_cancelled":   # 0.1.2 · apagado
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("a shutdown started and was cancelled: Arx is back ({units})",
                                     units=", ".join(e.get("started") or [])),
                        "why": tr("a shutdown that is cancelled halfway is unusual: if it was not you, look at who "
                                  "started it"),
                        "fp_key": f"self_tamper|shutdown_cancelled|{int(float(e.get('at') or 0))}"})
        elif a == "self_shutdown_return_missing":   # 0.1.2 · apagado
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("a shutdown was cancelled and part of Arx is not back: {missing}",
                                     missing=", ".join(e.get("missing") or [])),
                        "why": tr("Arx tried to start it again for 5 min; to start it by hand:  sudo systemctl start "
                                  "{units}", units=" ".join(e.get("missing") or [])),
                        "fp_key": f"self_tamper|shutdown_return|{int(float(e.get('at') or 0))}"})
        elif a == "self_shutdown_stuck":   # 0.1.2 · apagado
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("a shutdown has been going on for more than 5 min without finishing; Arx is back on "
                                     "guard meanwhile") if e.get("started") else
                        tr("a shutdown has been going on for more than 5 min without finishing"),
                        "why": tr("while a shutdown is pending, the services it stopped stay stopped: if it was not "
                                  "you, look at who started it and which unit has not stopped yet"),
                        "units": list(e.get("started") or []),
                        "fp_key": stuck_key(e["since"]) if isinstance(e.get("since"), (int, float)) else
                        f"self_tamper|shutdown_stuck|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_rest_overflow":   # 0.1.2 · apagado: lo que el gate apartó durante el reposo del disco
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("during a shutdown, Arx's gate set aside {kept} event(s), written in order when "
                                     "its disk came back, and {n} more summed up in this count",
                                     kept=e.get("kept"), n=e.get("n")),
                        "why": tr("that many events while a shutdown is pending is unusual: look at what was running "
                                  "on the server then"),
                        "fp_key": f"self_tamper|rest_overflow|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_limits_restored":   # alguien bajó los topes o subió el OOM del gate: repuestos
            what = ", ".join(str(x) for x in (e.get("what") or []))[:200]
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("someone lowered the limits of Arx's gate or raised its OOM score ({what}): put "
                                     "back as its unit declares them", what=what),
                        "why": tr("starving the gate of memory or tasks makes it look hung so that systemd stops it: "
                                  "look at who changed its unit (systemctl set-property, a drop-in)"),
                        "fp_key": f"self_tamper|gate_limits|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_slice_limits_restored":   # el gate quitó los topes puestos al slice de Arx
            what = ", ".join(str(x) for x in (e.get("what") or []))[:200]
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("someone put limits on Arx's slice ({what}): taken off", what=what),
                        "why": tr("a limit on Arx's slice (systemctl set-property arx.slice) slows Arx down as much as one "
                                  "on its own unit: look at who changed it"),
                        "fp_key": f"self_tamper|slice_limits|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_unit_limits_ignored":   # topes guardados por debajo del mínimo de su unidad: no se toman
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("the gate did not take the limits kept for {units}: they are below what those "
                                     "units need; they keep the ones their unit declares",
                                     units=", ".join(str(u) for u in e.get("units") or [])),
                        "why": tr("only arx protect limits writes them, and it never accepts them that low: look at who "
                                  "wrote the gate's state"),
                        "fp_key": f"self_tamper|unit_limits_ignored|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "egress_accepted":   # M1: una cuenta aceptó un servidor de salida del sistema, o vio la siembra
            host = e.get("host")
            out.append({"sev": "med", "kind": "self_unlocked",
                        "detail": (tr("{account} accepted {host} among the destinations Arx never cuts",
                                      account=e.get("account") or "?", host=host) if host else
                                   tr("{account} looked at the package mirrors and proxies Arx took when it was updated",
                                      account=e.get("account") or "?")),
                        "why": tr("an Arx account with decide accepted it (arx accept)"),
                        "fp_key": f"self_unlocked|egress|{host}|{int(float(e.get('at') or 0))}"})
        elif a == "self_unit_limits":   # arx protect limits: una cuenta cambió los topes de una unidad de Arx
            lim = e.get("limits") if isinstance(e.get("limits"), dict) else {}
            out.append({"sev": "med", "kind": "self_unlocked",
                        "detail": tr("{account} changed the limits of {unit}: {limits}", account=e.get("account") or "?",
                                     unit=e.get("unit") or "?",
                                     limits=" ".join(f"{k}={v}" for k, v in sorted(lim.items())) or
                                     tr("as its unit declares them")),
                        "why": tr("an Arx account with configure accepted them (arx protect limits)"),
                        "fp_key": f"self_unlocked|unit_limits|{e.get('unit')}|{int(float(e.get('at') or 0))}"})
        elif a == "self_gate_second":   # systemd lanzó otro gate con este vivo: el nuevo se fue sin quitarle el socket
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("systemd started a second gate (pid {pid}) while Arx's gate keeps running: it left "
                                     "without taking its place", pid=e.get("pid")),
                        "why": tr("a stop that systemd could not finish leaves the unit failed with the gate still "
                                  "running; restarting it on purpose needs the window of an account (arx protect "
                                  "unlock)"),
                        "fp_key": f"self_tamper|gate_second|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_gate_stop_refused":   # el gate negó un SIGTERM de systemd sin permiso: se dice una vez por hora
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("someone tried to stop Arx's gate without an Arx account (SIGTERM from systemd: "
                                     "systemctl stop, restart or kill): it keeps guarding"),
                        "why": tr("stopping the gate is what an intruder does to run what Arx would stop; to stop it "
                                  "on purpose: arx protect unlock (with an account)"),
                        "fp_key": f"self_tamper|gate_stop|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_state_view":   # 0.1.2 · apagado: el directorio de estado, borrado con el gate en marcha
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("{path} was deleted while Arx's gate ran; the gate started again",
                                     path=e.get("path")),
                        "why": tr("nothing legitimate deletes Arx's directories while it runs: look at who did it"),
                        "fp_key": f"self_tamper|state_view|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_place_covered":   # 0.1.2 · apagado: algo montado sobre un directorio de Arx
            paths = ", ".join(str(x) for x in (e.get("paths") or []))
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("there is something mounted over {paths} (another filesystem, another directory "
                                     "of the same one, or something mounted inside it), where Arx keeps its state: it "
                                     "was not expected, and Arx neither takes it nor reads or writes in it; it goes on "
                                     "with its own directory", paths=paths),
                        "why": tr("nothing legitimate mounts something over Arx's directories while it runs: look "
                                  "at who mounted it and what is in it"),
                        "fp_key": f"self_tamper|place_covered|{paths}|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_disk_away":   # 0.1.2 · apagado: los directorios de Arx tardaron en volver a montarse
            paths = ", ".join(str(x) for x in (e.get("paths") or []))
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("after a cancelled shutdown, {paths} took more than {s} s to be mounted again; "
                                     "meanwhile Arx's gate wrote nothing in its place and kept what it had to write, "
                                     "now written in order", paths=paths, s=e.get("waited")),
                        "why": tr("a shutdown cancelled after unmounting leaves the empty directory of the root disk "
                                  "in place of Arx's: if it was not you, look at who started and cancelled it"),
                        "fp_key": f"self_tamper|disk_away|{paths}|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_systemd_bus":   # 0.1.2 · apagado
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("what answers on systemd's private socket (/run/systemd/private) is not systemd: "
                                     "Arx does not take its answers"),
                        "why": tr("systemd's answers decide when Arx lets itself be stopped; nobody legitimate puts "
                                  "something else in its place"),
                        "fp_key": f"self_tamper|systemd_bus|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_unlock_refused":
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("a wrong authorization word to unlock Arx's self-protection (from {comm})",
                                     comm=e.get("comm") or "?"),
                        "why": tr("someone is trying to stop Arx"), "target": {"pid": e.get("peer")},
                        "fp_key": f"self_tamper|word|{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_state_tampered":   # 0.1.2 (01-H2)
            names = {"accounts": tr("the Arx accounts (accounts.json, secrets.json)"),
                     "config": tr("Arx's configuration (config.json)"), "mode": tr("Arx's mode (mode.json)"),
                     "pause": tr("the maintenance pause (pause.json)"),
                     "remote": tr("the arx remote devices (remote.json)"),
                     "pkgseal": tr("the package manifest seal (pkgseal.json)"),
                     "pkgseal-keys": tr("the pinned repository keys (pkgseal-keys.gpg)"),
                     "trusttime": tr("the trusted time (trusttime.json)"),
                     "maintainers": tr("the pinned maintainer keys (maintainers.pinned)"),
                     "gate-auth.json": tr("the gate state (gate-auth.json)")}
            what = ", ".join(str(x) for x in e.get("what") or []) or "—"
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("{file} was changed while Arx's gate was not running and then put back as it last "
                                     "vouched for, with no Arx account behind it: what read it in the meantime saw the "
                                     "change", file=names.get(e.get("file"), "?"))
                        if e.get("undone") else
                        tr("{file} was changed while Arx's gate was not running ({what}): self-protection "
                                     "keeps what it last vouched for", file=names.get(e.get("file"), "?"), what=what)
                        if e.get("while_stopped") else
                        tr("the gate state and the accounts summary are both missing: self-protection takes none of "
                           "the accounts on disk, it has nothing to compare them with")
                        if e.get("missing") and e.get("summary") is False else
                        tr("{file} is missing although this server is governed by Arx accounts: "
                                     "self-protection takes no new accounts until it is back as it was",
                                     file=names.get(e.get("file"), "?"))
                        if e.get("missing") else
                        tr("{file} is much larger than anything Arx writes there ({size}): self-protection "
                                     "did not read it and keeps what it holds", file=names.get(e.get("file"), "?"),
                                     size=f"{_int(e.get('too_large')) / (1 << 20):.1f} MiB")
                        if e.get("too_large") else
                        tr("{file} is not written the way Arx writes it (a repeated key, an overlong number or damage): "
                           "self-protection did not take it and keeps what it holds", file=names.get(e.get("file"), "?"))
                        if e.get("unreadable") else
                        tr("{file} was rewritten while an Arx command was changing it ({what}), and no Arx "
                                     "process explains it: self-protection decided with what the command had read",
                                     file=names.get(e.get("file"), "?"), what=what)
                        if e.get("under_lock") else
                        tr("{file} changed and it was not Arx's guardian, the only one that writes it: "
                           "self-protection does not take it", file=names.get(e.get("file"), "?"))
                        if e.get("file") in SERVICE_ONLY and not e.get("by") else
                        tr("{file} changed without an Arx account behind the change ({what}): "
                           "self-protection does not take it", file=names.get(e.get("file"), "?"), what=what)
                        if not e.get("by") else
                        tr("{file}: the account {by} made a change, and with it came others that account cannot make "
                           "({what}): self-protection does not take those", file=names.get(e.get("file"), "?"),
                           by=e.get("by"), what=what),
                        "why": (tr("Put it back as it was (the copy Arx keeps next to it, or a backup of yours): "
                                   "self-protection takes it back on its own when it is exactly what it last vouched "
                                   "for") if e.get("at_start") else
                                tr("Arx's files change only through Arx. If it was you, make it yours:  sudo arx "
                                   "protect adopt  · if it was not:  sudo arx protect revert"))
                        + _way_for(e.get("what") or []) + (_recover_each(e.get("what")) if e.get("file") == "accounts"
                                                          else ""),
                        "fp_key": f"self_tamper|state|{e.get('file')}|{what}|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_state_reinstalled":   # 0.1.2 (gatesign): el testigo vio quitar el Arx anterior con permiso
            out.append({"sev": "high", "kind": "self_tamper", "item": "gate-auth.json",
                        "detail": tr("Arx was installed again on this server: the witness {w} saw the earlier Arx "
                                     "removed with the permit of {by}; self-protection still takes from the disk only "
                                     "what does not loosen it", w=e.get("witness") or "?", by=e.get("by") or "root"),
                        "why": tr("if you reinstalled it, this is expected: make the configuration yours with  sudo "
                                  "arx protect adopt"),
                        "fp_key": f"self_tamper|reinstalled|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_key_restored":   # 0.1.2 (gatesign, G3): desapareció con el gate en marcha; la repuso
            out.append({"sev": "crit", "kind": "self_tamper", "item": str(e.get("key") or "?")[:40],
                        "detail": tr("Arx's key {key} disappeared while its gate was running; the gate put it back from "
                                     "memory", key=str(e.get("key") or "?")[:40]),
                        "why": tr("nothing of Arx deletes it: someone with root may be trying to make Arx start over "
                                  "with a key they can read"),
                        "fp_key": f"self_tamper|keyback|{e.get('key')}|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_key_unrestored":   # 0.1.2 (gatesign): desapareció con el gate en marcha y no pudo reponerla
            out.append({"sev": "crit", "kind": "self_tamper", "item": str(e.get("key") or "?")[:40],
                        "detail": tr("Arx's key {key} disappeared while its gate was running, and the gate could not put "
                                     "it back ({why}): it keeps trying", key=str(e.get("key") or "?")[:40],
                                     why=str(e.get("why") or "?")[:40]),
                        "why": tr("nothing of Arx deletes it: someone with root may be trying to make Arx start over "
                                  "with a key they can read"),
                        "fp_key": f"self_tamper|keyfail|{e.get('key')}|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_key_replaced":   # 0.1.2 (gatesign): una llave que firma apareció distinta de la que tenía
            out.append({"sev": "crit", "kind": "self_tamper", "item": str(e.get("key") or "?")[:40],
                        "detail": tr("Arx's signing key {key} is not the one its gate held: it was deleted or "
                                     "replaced, and the gate {how}", key=str(e.get("key") or "?")[:40],
                                     how=tr("made a new one") if e.get("created") else tr("found another one")),
                        "why": tr("the witnesses no longer recognize this server's signature (it has to be paired "
                                  "again): someone with root may be trying to speak for Arx"),
                        "fp_key": f"self_tamper|signkey|{e.get('key')}|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_reseal_unused":   # Y3: el permiso se consultó, pero no se instaló otra versión
            out.append({"sev": "med", "kind": "self_tamper",
                        "detail": tr("the permit to go back to another version or to remove Arx was used, but the "
                                     "installed Arx is the same one: self-protection compares with what it sealed, as "
                                     "always"),
                        "fp_key": f"self_tamper|reseal|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_state_previous" and e.get("counter"):   # alta12: su contador, quitado; lo demás, aquí
            out.append({"sev": "crit", "kind": "self_tamper", "item": "gate-auth.json",
                        "detail": tr("Arx's counter in this server's TPM was removed while what its gate left here "
                                     "stayed: nobody does that in normal use (sudo arx uninstall removes the counter "
                                     "last, after everything else): self-protection takes from the disk only what does "
                                     "not loosen it"),
                        "why": tr("if it was not you, someone with root acted while the gate was stopped. If it was "
                                  "you, make the configuration yours with  sudo arx protect adopt") + _recover_all(),
                        "fp_key": f"self_tamper|previous|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_state_previous":   # sin estado; el TPM dice que hubo aquí una instalación de Arx antes
            out.append({"sev": "crit", "kind": "self_tamper", "item": "gate-auth.json",
                        "detail": tr("there was an earlier installation of Arx on this server and it cannot be checked "
                                     "whether it was removed with a permit: self-protection takes from the disk only "
                                     "what does not loosen it"),
                        "why": tr("if you removed it yourself and rebooted before installing it again, this is "
                                  "expected: make the configuration yours with  sudo arx protect adopt")
                        + _recover_all(),
                        "fp_key": f"self_tamper|previous|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_state_gone":   # W5: gate-auth.json desapareció con el gate parado
            out.append({"sev": "crit", "kind": "self_tamper", "item": "gate-auth.json",
                        "detail": tr("the gate's state disappeared while the gate was not running: self-protection "
                                     "takes from the disk only what does not loosen it, and the remote channels wait"),
                        "why": tr("nobody deletes it in normal use. If it was you, make what is on disk yours:  sudo arx "
                                  "protect adopt  · if it was not, someone with root acted while the gate was stopped"),
                        "fp_key": f"self_tamper|gone|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_state_restored":   # V1: lo que vuelve a ser justo lo que el gate avaló la última vez
            out.append({"sev": "low", "kind": "self_restored", "item": e.get("file"),
                        "detail": tr("{file} is again exactly what self-protection last vouched for",
                                     file=str(e.get("file") or "?")),
                        "fp_key": f"self_restored|{e.get('file')}|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_state_key_lost":   # revisión de L3: la llave sellada al TPM ya no abre
            # R6: crítico salvo que alguien con cuenta lo preparara (arx protect reseal) antes de cambiar el arranque
            out.append({"sev": "high" if e.get("prepared") else "crit", "kind": "self_tamper",
                        "detail": tr("the key that seals the gate state in the TPM no longer opens (another measured "
                                     "boot: a firmware or Secure Boot change, a different kernel, or the TPM was "
                                     "cleared): the gate starts a new one and accepts no code from before"),
                        "why": tr("after a firmware update this is expected; otherwise someone may have booted "
                                  "this server differently to reset Arx"),
                        "fp_key": f"self_tamper|tpmkey|{int(float(e.get('at') or 0)) // 86400}"})
        elif a == "self_auth_refused":
            if e.get("why") in ("locked", "closed"):
                continue                              # ya se avisó al empezar la espera
            if e.get("channel") == accounts.UNKNOWN:
                out.append({"sev": "high", "kind": "self_tamper",
                            "detail": tr("{comm} (pid {pid}) asked Arx's gate to check credentials of {a} as if they came "
                                         "from {said}, and the gate does not see them come from there: it counts them "
                                         "apart", comm=e.get("comm") or "?", pid=e.get("peer") or "?",
                                         a=e.get("account") or "?", said=e.get("said") or "?"),
                            "why": tr("Telegram and the console only speak through Arx's guardian, and arx remote "
                                      "through the command of an enrolled device: look at that process"),
                            "target": {"pid": e.get("peer")},
                            "fp_key": f"self_tamper|auth|{e.get('account')}|{accounts.UNKNOWN}|"
                                      f"{int(float(e.get('at') or 0)) // 600}"})
                continue
            out.append({"sev": "med", "kind": "self_tamper",
                        "detail": tr("Arx's gate refused the credentials of {a} through {c} (from {comm})",
                                     a=e.get("account") or "?", c=e.get("channel") or "?", comm=e.get("comm") or "?"),
                        "why": tr("a typo, or someone trying an Arx account"), "target": {"pid": e.get("peer")},
                        "fp_key": f"self_tamper|auth|{e.get('account')}|{e.get('channel')}|"
                                  f"{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_channel_closed":
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("account {a}: too many failed attempts in 30 days through channels Arx's gate does "
                                     "not recognise; it checks no more of them. Its other channels go on as before",
                                     a=e.get("account") or "?")
                        if e.get("channel") == accounts.UNKNOWN else
                        tr("account {a}: too many failed attempts through {c} in 30 days; that channel is "
                           "closed for it", a=e.get("account") or "?", c=e.get("channel") or "?"),
                        "why": tr("someone is guessing its codes. Reopen it on the server:  sudo arx account reopen "
                                  "{a} {c}", a=e.get("account") or "?", c=str(e.get("channel") or "").split(":")[0]),
                        "fp_key": f"self_tamper|closed|{e.get('account')}|{e.get('channel')}"})
        elif a == "self_authorized":
            out.append({"sev": "info", "kind": "self_authorized",
                        "detail": tr("Arx's gate checked {a} for «{p}» through {c} ({f}): {what}", a=e.get("account"),
                                     p=e.get("perm"), c=e.get("channel"), f=e.get("factor") or "?",
                                     what=e.get("what") or "—"),
                        "fp_key": f"self_authorized|{e.get('account')}|{int(float(e.get('at') or 0))}"})
        elif a == "self_permit":
            out.append({"sev": "high", "kind": "self_permit",
                        "detail": tr("Arx's gate holds a 15-minute permit from {a} to {what}", a=e.get("account"),
                                     what=tr("remove Arx") if e.get("what") == "remove" else
                                     tr("go back to Arx {to}", to=e.get("to") or "?")),
                        "fp_key": f"self_permit|{e.get('what')}|{int(float(e.get('at') or 0))}"})
        elif a == "self_permit_used":
            who = tr("Arx itself") if e.get("via") == "arx" else tr("{tool} (pid {pid})", tool=e.get("via") or "?",
                                                                    pid=e.get("via_pid") or "?")
            out.append({"sev": "high", "kind": "self_permit",
                        "detail": tr("the permit of {a} to {what} is being used: {who} asked for it",
                                     a=e.get("account") or "?", who=who,
                                     what=tr("remove Arx") if e.get("what") == "remove" else
                                     tr("go back to Arx {to}", to=e.get("to") or "?")),
                        "target": {"pid": e.get("peer"), "comm": e.get("comm")},
                        "fp_key": f"self_permit|used|{e.get('what')}|{int(float(e.get('at') or 0))}"})
        elif a == "self_permit_asked":
            out.append({"sev": "info", "kind": "self_permit",
                        "detail": tr("{comm} (pid {pid}) asked for the permit of {a} to {what}; it is not a package "
                                     "manager, so the permit does not count as used", comm=e.get("comm") or "?",
                                     pid=e.get("peer") or "?", a=e.get("account") or "?",
                                     what=tr("remove Arx") if e.get("what") == "remove" else
                                     tr("go back to Arx {to}", to=e.get("to") or "?")),
                        "target": {"pid": e.get("peer"), "comm": e.get("comm")},
                        "fp_key": f"self_permit|asked|{e.get('what')}|{int(float(e.get('at') or 0))}"})
        elif a == "self_unlock_stale":
            out.append({"sev": "low", "kind": "self_tamper",
                        "detail": tr("the new authorization word was used to unlock Arx's self-protection, which still "
                                     "holds the word from when it started"),
                        "why": tr("use the previous word once: Arx then takes the new one"),
                        "fp_key": f"self_tamper|stale|{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_mainpid_forged":
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("systemd names {pid} ({what}) as the main process of {unit}, and it is not Arx: the "
                                     "gate does not take it", pid=e.get("pid"), what=e.get("what") or "?",
                                     unit=e.get("unit") or "?"),
                        "why": tr("only Arx tells systemd its main process. Find and stop that process"),
                        "target": {"pid": e.get("pid")},
                        "fp_key": f"self_tamper|forged|{e.get('unit')}|{e.get('pid')}"})
        elif a == "self_cgroup_view" and str(e.get("why") or "").startswith("open_tree"):   # H1: sin su copia
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's gate cannot take its own copy of the cgroup tree ({why}): it keeps "
                                     "protecting what it protected before and takes nothing away",
                                     why=e.get("why")),
                        "why": tr("without that copy, what is mounted under /sys/fs/cgroup in its mount namespace "
                                  "would hide what is under it. Look at:  sudo arx doctor"),
                        "fp_key": f"self_tamper|cgview|open_tree|{e.get('why')}"})
        elif a == "self_cgroup_view":   # cgvista (M1)
            what = ", ".join(e.get("missing") or []) or (tr("the view cannot be checked without crossing mounts")
                                                         if not e.get("verified") else "—")
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("what Arx's gate sees under /sys/fs/cgroup is not the cgroup tree it opened "
                                     "({what}): it keeps protecting what it protected before", what=what),
                        "why": tr("something mounted over the cgroup tree, or the directory of a running Arx unit "
                                  "is not there. Look at:  findmnt -R /sys/fs/cgroup"),
                        "fp_key": f"self_tamper|cgview|{what}"})
        elif a == "self_identity_ambiguous" and e.get("early"):   # verificación de 0c8abc4, punto 4
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the only process that passes for the main process of {unit} ({what}) was born "
                                     "before systemd started the unit: it is not taken as Arx", unit=e.get("unit") or "?",
                                     what=e.get("what") or "?"),
                        "why": tr("only systemd starts Arx's program, from its own unit. Find that process and "
                                  "stop it; look at:  systemctl cat {unit}", unit=e.get("unit") or "?"),
                        "target": {"pids": e.get("pids")},
                        "fp_key": f"self_tamper|early|{e.get('unit')}|{','.join(map(str, e.get('pids') or []))}"})
        elif a == "self_gate_relay" and (e.get("n") or e.get("stops")):   # 0.1.2 (gatepin): el hueco de una actualización
            units = ", ".join(f"{u} ({c})" for u, c in (e.get("units") or {}).items()) or "—"
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("while Arx was being updated the kernel stopped {n} attempt(s) to run a file from a "
                                     "writable place ({units}) and Arx's relay refused {s} stop(s)", n=e.get("n") or 0,
                                     units=units, s=e.get("stops") or 0),
                        "why": tr("an update leaves no gap: each attempt is in the gate's log (arx gate log). If it was "
                                  "not a service of yours, look at who started it"),
                        "fp_key": f"self_tamper|relay_gap|{int(float(e.get('at') or 0))}"})
        elif a == "self_modguard_provisional":   # revisión gatepin (L7)
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's module guard could not start guarded ({why})", why=e.get("why") or "?"),
                        "why": tr("someone may have taken its maps while it was being created; it started again "
                                  "without them"),
                        "fp_key": f"self_tamper|modguard_provisional|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_set_not_arx":   # revisión gatepin (H1/H2): lo que tiene forma de conjunto y el núcleo no guarda
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's gate was offered a set the kernel does not guard ({why}): it did not take "
                                     "it", why=e.get("why") or "?"),
                        "why": tr("only Arx creates those sets; look at who made it:  ls -l /sys/fs/bpf"),
                        "fp_key": f"self_tamper|set_not_arx|{e.get('path')}"})
        elif a == "self_gate_window_stop":   # gate-vuelve (3)
            out.append({"sev": "info", "kind": "self_tamper",
                        "detail": tr("Arx's gate was stopped with the window of {account}: it comes back when the "
                                     "window closes ({t} UTC)", account=e.get("account") or "?",
                                     t=time.strftime("%H:%M", time.gmtime(float(e.get("until") or 0)))),
                        "why": tr("an account's window lets Arx be stopped for that while; to stop it for good:  "
                                  "arx protect off"),
                        "fp_key": f"self_tamper|window_stop|{int(float(e.get('at') or 0))}"})
        elif a == "self_gate_window_back":   # gate-vuelve (3)
            out.append({"sev": "info", "kind": "self_tamper",
                        "detail": tr("Arx's gate came back when the window of {account} closed",
                                     account=e.get("account") or "?") if e.get("closed") else
                        tr("Arx's gate was started again before the window of {account} closed",
                           account=e.get("account") or "?"),
                        "why": tr("a stop with an account's window lasts as long as the window"),
                        "fp_key": f"self_tamper|window_back|{int(float(e.get('at') or 0))}"})
        elif a == "self_programs_sealed":   # gate-vuelve (2): mientras dure, cada hora
            from arx.modules import bpflsm
            names = list(e.get("names") or [])
            covers = [c for c in (bpflsm.program_covers(n) for n in names) if c]
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's gate is not loading {names} in this boot: the kernel failed with them. "
                                     "Until the server restarts or Arx or the kernel is updated, Arx does not cover: "
                                     "{covers}", names=", ".join(names) or "?",
                                     covers="; ".join(tr(c) for c in covers) or tr("what those programs do")),
                        "why": tr("look at:  journalctl -k -b | grep -i bpf  and  sudo arx doctor"),
                        "fp_key": f"self_tamper|progs_sealed|{','.join(names)}|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_bpf_env_changed":   # gate-vuelve (2): no se sella; vuelve a cargar cuando esté en su sitio
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("the kernel did not accept {program} after a change since the last good start "
                                     "of Arx's gate ({changed}): it is not sealed and is loaded again when that is "
                                     "back", program=e.get("program") or "?",
                                     changed=", ".join(e.get("changed") or []) or "?"),
                        "why": tr("those settings decide what the kernel accepts from Arx; if you did not change "
                                  "them, look at who did"),
                        "fp_key": f"self_tamper|bpf_env|{','.join(e.get('changed') or [])}"})
        elif a == "self_program_sealed":   # gate-vuelve (2)
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's gate died while it was loading one of its kernel programs: it does not load "
                                     "that one again until the server restarts or Arx or the kernel is updated, and "
                                     "the protection it gives is missing until then"),
                        "why": tr("the kernel failed with that program (look at:  journalctl -k -b | grep -i bpf). "
                                  "The rest of Arx keeps working; arx protect status says which one is missing"),
                        "fp_key": f"self_tamper|prog_sealed|{e.get('id')}"})
        elif a == "self_set_orphan":   # lab14 / rev-gatepin8 (G3): lo que dejó un Arx anterior sin fichero de secretos
            out.append({"sev": "info", "kind": "self_tamper",
                        "detail": tr("a set left by a previous Arx whose processes are gone ({sets}): there is no secrets "
                                     "file it could guard; Arx guards its secrets in a new one",
                                     sets=", ".join(e.get("sets") or []) or "?"),
                        "why": tr("it happens after removing Arx while part of it could not leave in order; the kernel "
                                  "keeps that set until the server restarts, and it denies nothing to new files"),
                        "fp_key": f"self_tamper|set_orphan|{','.join(e.get('sets') or [])}"})
        elif a == "self_secrets_unlisted":   # rev-gatepin8 (G3): un fichero de secretos que ningún conjunto vivo guarda
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("Arx's gate found a secrets file that the set left by a previous gate does not "
                                     "guard, with nobody alive holding that set ({sets}): it guards it in a set of its "
                                     "own, so nobody else reads it; it takes it as the accounts' secrets only if it is "
                                     "the one its sealed state remembers, or if there is no state (a new installation)",
                                     sets=", ".join(e.get("sets") or []) or "?"),
                        "why": tr("it happens when Arx was removed without leaving in order and installed again without "
                                  "restarting the server. If the gate also says that the secrets file is not the one "
                                  "it sealed, someone replaced it: restart the server and each account makes its code "
                                  "again with its 12 words:  sudo arx account recover <name>"),
                        "fp_key": f"self_tamper|secrets_unlisted|{','.join(e.get('sets') or [])}"})
        elif a == "self_secrets_replaced" and e.get("file") == "secrets.json":   # S1 (rev-integra): la otra fuente
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("secrets.json brings code secrets for {accounts} that are not the ones Arx's gate "
                                     "sealed: the gate does not take them, and those accounts' codes do not work",
                                     accounts=", ".join(e.get("accounts") or []) or "?"),
                        "why": tr("someone put them there while Arx was not running: whoever writes them would decide "
                                  "those accounts' codes.") + _recover_each(e.get("accounts")) + " "
                               + _secrets_way_out(),
                        "fp_key": f"self_tamper|secrets_json_replaced|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_secrets_unverified" and e.get("file") == "secrets.json":   # S1: sin referencia, tampoco
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("Arx's gate does not take the code secrets that secrets.json brings for "
                                     "{accounts}: its own sealed state does not check out, so nothing tells they are "
                                     "the accounts' own", accounts=", ".join(e.get("accounts") or []) or "?"),
                        "why": tr("with its state and those secrets both put there while Arx was not running, whoever "
                                  "did it would decide the accounts' codes.") + _recover_each(e.get("accounts")) + " "
                               + _secrets_way_out(),
                        "fp_key": f"self_tamper|secrets_json_unverified|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_secrets_missing":   # S1: el fichero que el estado sellado recuerda no está
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the secrets file of the Arx accounts' codes is gone, and Arx's gate had sealed "
                                     "it: the codes of {accounts} do not work, and the gate does not take others for "
                                     "them from secrets.json", accounts=", ".join(e.get("accounts") or []) or "?"),
                        "why": tr("someone deleted it while Arx was not running.") + _recover_each(e.get("accounts"))
                               + " " + _secrets_way_out(),
                        "fp_key": f"self_tamper|secrets_missing|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_secrets_replaced":   # rev-gatepin14 (U1): el fichero no es el que el estado sellado recuerda
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the secrets file of the Arx accounts' codes is not the one Arx's gate sealed "
                                     "(its sealed state remembers others): the gate does not take it and waits"),
                        "why": tr("someone replaced it while Arx was not running: whoever writes that file would "
                                  "decide the accounts' codes.") + _revoked_text(e.get("revoked"))
                               + _recover_each(e.get("accounts")) + " " + _secrets_way_out(),
                        "fp_key": f"self_tamper|secrets_replaced|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_secret_untaken":   # el gate sigue sin el secreto del código de una cuenta pasado su tope
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("Arx's gate still does not have the code secret of {name} after {s} s ({why}): "
                                     "its codes do not work", name=e.get("account") or "?", s=e.get("waited") or "?",
                                     why=e.get("why") or "?"),
                        "why": tr("something keeps the gate from taking the secrets of the accounts' codes: look at  "
                                  "sudo arx protect status  and  journalctl -u arx-gate"),
                        "fp_key": f"self_tamper|secret_untaken|{e.get('account')}|"
                                  f"{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_secrets_unverified":   # U1 (decisión de rev-gatepin15): el estado sellado no se puede creer
            seal = str(e.get("seal") or "?")
            what = {"forged": tr("rewritten by someone else"), "rolled_back": tr("an older copy put back"),
                    "key_lost": tr("its TPM key no longer opens it"),
                    "gone": tr("gone, on a machine where it was already sealed"),
                    "previous": tr("missing, and this server's TPM already had a counter of an earlier Arx")}.get(
                        seal, seal)
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("Arx's gate does not take the secrets file of the accounts' codes: its own sealed "
                                     "state does not check out ({what}), so nothing tells that file is the one it "
                                     "wrote. Until then the accounts' codes do not work", what=what),
                        "why": tr("with its state and that file both put there while Arx was not running, whoever "
                                  "did it would decide the accounts' codes. Restarting does not change it.")
                               + _revoked_text(e.get("revoked")) + " " + _secrets_way_out(),
                        "fp_key": f"self_tamper|secrets_unverified|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_handover_refused":   # revisión gatepin (H1): un conjunto que el gate no pidió
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("someone asked Arx's gate to take another set ({why}): it kept its own",
                                     why=e.get("why") or "?"),
                        "why": tr("only Arx's guardian or its relay hand a set to the gate, and only while it waits "
                                  "for one"),
                        "target": {"pid": e.get("peer")},
                        "fp_key": f"self_tamper|handover_refused|{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_totp_abandoned":   # verificación de c0dbcc0: la salida sin reiniciar
            lost = ", ".join(e.get("lost") or []) or "—"
            out.append({"sev": "high", "kind": "self_accounts",
                        "detail": tr("the account {a} made its code again with its 12 words; Arx's gate left behind the "
                                     "code secrets it could not open and starts a new file. Accounts that must make "
                                     "theirs again: {lost}", a=e.get("account") or "?", lost=lost),
                        "why": tr("each of them:  sudo arx account recover <name>  (with its 12 words). If it was not "
                                  "{a}, someone has their words", a=e.get("account") or "?"),
                        "fp_key": f"self_accounts|totp_abandoned|{int(float(e.get('at') or 0))}"})
        elif a == "self_totp_handed_back":   # verificación de 0c8abc4: bajar a un Arx que no los guarda en el gate
            out.append({"sev": "high", "kind": "self_permit",
                        "detail": tr("Arx's gate handed the secrets of the accounts' codes ({n}) back to /etc/arx/"
                                     "secrets.json for the permit of {a} to go back to Arx {to}", n=e.get("n") or 0,
                                     a=e.get("account") or "?", to=e.get("to") or "?"),
                        "why": tr("that version reads them only from there. If nobody goes back to that version, the "
                                  "guardian takes them out again when the permit ends"),
                        "fp_key": f"self_permit|totp_back|{int(float(e.get('at') or 0))}"})
        elif a == "self_totp_replaced":   # verificación de 0c8abc4, punto 4
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the file with the secrets of the accounts' codes ({path}) was removed behind the "
                                     "gate's back: the gate wrote it again from what it holds", path=str(_totp_path()))
                        if e.get("gone") else
                        tr("the file with the secrets of the accounts' codes ({path}) was replaced behind the gate's "
                           "back: the gate wrote it again from what it holds", path=str(_totp_path())),
                        "why": tr("only the gate writes that file; backups do not carry those secrets"),
                        "fp_key": f"self_tamper|totp_replaced|{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_systemd_unreachable":   # verificación de 0c8abc4, punto 1
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's gate cannot ask systemd about {units}: until it can, it takes no new process "
                                     "as Arx and does not sweep their cgroups", units=", ".join(e.get("units") or []) or "?"),
                        "why": tr("systemd not answering on its private socket (/run/systemd/private) for seconds is a "
                                  "systemd in trouble, or someone in the way. Check:  systemctl status"),
                        "fp_key": f"self_tamper|systemd_stale|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_identity_ambiguous":   # verificación final N1
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("more than one process passes for the main process of {unit} ({what}): none of "
                                     "them is taken as Arx", unit=e.get("unit") or "?", what=e.get("what") or "?"),
                        "why": tr("only systemd starts Arx's program, once. Arx protects all of them and gives "
                                  "none the guardian's rights until only one is left; find the one that is not "
                                  "Arx's and stop it"),
                        "target": {"pids": e.get("pids")},
                        "fp_key": f"self_tamper|ambiguous|{e.get('unit')}|{','.join(map(str, e.get('pids') or []))}"})
        elif a == "self_identity_refused":
            out.append({"sev": "crit" if e.get("main") else "high", "kind": "self_tamper",
                        "detail": tr("Arx's gate does not take process {pid} as {unit}: {why}", pid=e.get("pid"),
                                     unit=e.get("unit") or "?", why=e.get("why") or "?"),
                        "why": tr("a process of Arx runs Arx's own program with the system's Python and nothing else, "
                                  "started by a unit whose settings do not change what it runs. If you changed the unit, "
                                  "keep only limits, priorities, order, restarts, isolation or a proxy; if it was not "
                                  "you, look at:  systemctl cat {unit}", unit=e.get("unit") or "?"),
                        "target": {"pid": e.get("pid")},
                        "fp_key": f"self_tamper|refused|{e.get('unit')}|{e.get('pid')}|"
                                  f"{hashlib.sha256(str(e.get('why')).encode()).hexdigest()[:12]}"})
        elif a == "self_foreign_spared":   # verificación final N3
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("{n} process(es) that are not Arx run inside the cgroup of {unit} and were left "
                                     "alone because systemd runs them for the unit ({what})", n=e.get("n") or 0,
                                     unit=e.get("unit") or "?", what=e.get("what") or "?"),
                        "why": tr("Arx's unit runs only Arx. Look at:  systemctl cat {unit}", unit=e.get("unit") or "?"),
                        "fp_key": f"self_tamper|spared|{e.get('unit')}|{','.join(map(str, e.get('pids') or []))}"})
        elif a == "self_unit_foreign":   # verificación final N3
            parts = list(e.get("dropins") or []) + list(e.get("execs") or [])
            out.append({"sev": "crit" if e.get("execs") else "high", "kind": "self_tamper",
                        "detail": tr("{unit} carries what Arx did not put there: {what}", unit=e.get("unit") or "?",
                                     what="; ".join(parts)[:400] or "?"),
                        "why": tr("a drop-in or an Exec*= line in Arx's own unit changes how systemd runs Arx, and Arx "
                                  "did not put it there. If it was not you, remove it and run  sudo systemctl "
                                  "daemon-reload"),
                        "fp_key": f"self_tamper|unit|{e.get('unit')}|"
                                  f"{hashlib.sha256(chr(10).join(parts).encode()).hexdigest()[:12]}"})
        elif a == "self_foreign_killed":
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("Arx's gate killed {n} process(es) that were not Arx inside the cgroup of {unit} "
                                     "(pids {pids})", n=e.get("n") or len(e.get("pids") or []), unit=e.get("unit") or "?",
                                     pids=", ".join(str(x) for x in (e.get("pids") or [])[:8])),
                        "why": tr("only Arx runs in Arx's cgroups: anything else there uses up the tasks and CPU it keeps "
                                  "for containing an attack"),
                        "fp_key": f"self_tamper|foreign|{e.get('unit')}|{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_moved_cgroup":
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("a process of Arx ({unit}, pid {pid}) was moved out of its cgroup, to {cg}",
                                     unit=e.get("unit") or "?", pid=e.get("pid"), cg=e.get("cgroup") or "?"),
                        "why": tr("Arx's processes belong in its own unit. Arx still protects it; a restart puts "
                                  "it back"),
                        "fp_key": f"self_tamper|moved|{e.get('pid')}|{e.get('cgroup')}"})
        elif a == "self_config_off_refused":
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's configuration says self-protection off, without the word: it stays on"),
                        "why": tr("self-protection changes only with your word; on purpose: arx protect off (with "
                                  "your word)"),
                        "fp_key": f"self_tamper|config_off|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_modules_config_refused":
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's configuration says the module guard «{m}», without the word: it stays as it "
                                     "was", m=e.get("want")),
                        "why": tr("the module guard changes only with your word; on purpose: arx protect modules "
                                  "guard … (with your word)"),
                        "fp_key": f"self_tamper|modules_config|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_kcover_config_refused":   # 0.1.2 · cobertura-kernel
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's configuration says the kernel cover «{m}», without an Arx account: it stays "
                                     "as it was", m=e.get("want")),
                        "why": tr("that setting changes only with your word; on purpose: open the window first "
                                  "(arx protect modules unlock)"),
                        "fp_key": f"self_tamper|kcover_config|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_modules_unlock":
            out.append({"sev": "info", "kind": "self_unlocked",
                        "detail": tr("kernel modules can be loaded from a session with your word until {t} UTC",
                                     t=time.strftime("%H:%M", time.gmtime(float(e.get("until") or 0)))) +
                        ("" if e.get("session") is not False else
                         tr(" (it was not opened from a session of this server: no session can load anything with it)")),
                        "fp_key": f"modules_unlocked|{int(float(e.get('at') or 0))}"})
        elif a in ("self_kdump_sealed", "self_kdump_swapped", "self_kexec_left"):
            out.append(_kdump_event_finding(e))
        elif a == "self_modules_resumed":
            out.append({"sev": "info", "kind": "self_unlocked",
                        "detail": tr("the server slept {n} s with the module window open: Arx closed it on waking",
                                     n=e.get("slept")),
                        "fp_key": f"modules_resumed|{int(float(e.get('at') or 0))}"})
        elif a == "self_accounts_adopted":   # rc14: la migración de la palabra a cuentas, o un cambio de cuentas
            names = ", ".join(e.get("accounts") or [])
            out.append({"sev": "info" if e.get("by") else "med", "kind": "self_accounts",
                        "detail": tr("Arx's self-protection took the account changes made by {by} (accounts: {names})",
                                     by=e["by"], names=names) if e.get("by") else
                        tr("Arx's self-protection now works with the Arx accounts ({names}); the authorization word "
                           "no longer opens it", names=names),
                        "fp_key": f"self_accounts|{int(float(e.get('at') or 0))}"})
        elif a == "self_unlock":
            until = time.strftime("%H:%M", time.gmtime(float(e.get("until") or 0)))
            out.append({"sev": "info", "kind": "self_unlocked",
                        "detail": tr("Arx's self-protection opened by the account {a} until {t} UTC", a=e["account"],
                                     t=until) if e.get("account") else
                        tr("Arx's self-protection opened with your word until {t} UTC", t=until),
                        "fp_key": f"self_unlocked|{int(float(e.get('at') or 0))}"})
    return out


# ── arx protect ──────────────────────────────────────────────────────────────
def register(sub) -> None:
    p = sub.add_parser("protect", help=tr("self-protection: nobody, not even root, stops, kills or traces Arx without "
                                          "the word"))
    s = p.add_subparsers(dest="protect_cmd")
    s.add_parser("status", help=tr("what protects Arx now"))
    s.add_parser("on", help=tr("turn it on (hardening: no word)"))
    s.add_parser("off", help=tr("turn it off (asks for your word)"))
    pm = s.add_parser("modules", help=tr("the module guard: only signed kernel modules, none from a session without "
                                         "your word (status, unlock, lock, signed, guard)"))
    pm.add_argument("action", nargs="?", default="status", choices=["status", "unlock", "lock", "signed", "guard"])
    pm.add_argument("value", nargs="?", help=tr("signed: auto|on|off · guard: enforce|observe|off"))
    pm.add_argument("--minutes", type=int, default=10)
    pm.add_argument("--kdump", action="store_true", help=tr("with unlock: accept the crash initramfs, the kdump "
                                                            "configuration and its packages as they are now"))
    pm.add_argument("--keep-kexec", action="store_true", help=tr("with unlock: a kernel loaded for kexec stays loaded "
                                                                 "when the window closes"))
    pu =s.add_parser("unlock", help=tr("open it for a while, to stop or restart Arx (asks for your word)"))
    pu.add_argument("--minutes", type=int, default=5)
    s.add_parser("lock", help=tr("close the window now"))
    ta = s.add_parser("tree-accept", help=tr("take the folder a valuable tree's path leads to now, and stop protecting "
                                             "the one from before (an account with configure)"))
    ta.add_argument("tree")
    ph = s.add_parser("hibernate", help=tr("whether this server hibernates without a window: allow or ask (an account with "
                                           "configure)"))
    ph.add_argument("value", choices=["allow", "ask"])
    s.add_parser("adopt", help=tr("make yours what was changed by hand in Arx's files (an account with configure)"))
    s.add_parser("revert", help=tr("put back what Arx's gate holds in the files that were changed by hand (an account "
                                   "with configure)"))
    s.add_parser("reseal", help=tr("before a firmware or Secure Boot change: the gate state's TPM key will be renewed "
                                   "on the next boot without a critical alert (an account with configure)"))
    s.add_parser("trust", help=tr("vouch for the gate after a restart with other accounts, so that Arx accepts its "
                                  "windows again (an account with the accounts permission)"))
    pl = s.add_parser("limits", help=tr("the memory and task limits of Arx's units; to change them, an account with "
                                        "configure"))
    pl.add_argument("unit", nargs="?", choices=sorted(LIMITS_UNITS), help=tr("arx, arx-gate or arx-dnsearly"))
    pl.add_argument("limits", nargs="*", metavar="PROP=VALUE",
                    help=tr("MemoryHigh, MemoryMax, MemorySwapMax or TasksMax (as in a systemd unit: 256M, infinity…)"))
    pl.add_argument("--default", action="store_true", help=tr("back to the ones its unit declares"))
    pt = s.add_parser("tpm-sync", help=tr("wait until the gate has the TPM users of now (dpkg runs it after each "
                                          "operation)"))
    pt.add_argument("--timeout", type=float, default=120.0)


def _cgroup_limits(unit: str) -> dict:
    out = {}
    for prop, name in LIMIT_PROPS.items():
        try:
            with open(os.path.join(_unit_root(unit), unit, name), encoding="ascii", newline="\n") as f:
                out[prop] = f.read().strip()
        except OSError:
            continue
    return out


LIMITS_APPLY_S = 15.0


def expected_limits(unit: str, props: dict) -> dict:
    """Los topes que tiene que acabar teniendo el cgroup de esa unidad: los de su fichero de unidad, con lo aceptado."""
    try:
        base = unit_caps(textread(Path("/etc/systemd/system") / unit))
    except OSError:
        base = {}
    return declared_limits(base, props)


def _wait_limits(unit: str, props: dict, timeout: float = LIMITS_APPLY_S) -> bool:
    """¿Los aplicó systemd al cgroup de la unidad (con la ventana abierta)? Se espera hasta `timeout`: el daemon-reload
    vuelve antes de que pid 1 escriba los ficheros."""
    want = {k: v for k, v in expected_limits(unit, props).items() if k in ("memory.high", "memory.max", "pids.max")}
    end = time.monotonic() + timeout
    while True:
        now = {}
        for name in want:
            try:
                with open(os.path.join(_unit_root(unit), unit, name), encoding="ascii", newline="\n") as f:
                    now[name] = f.read().strip()
            except OSError:
                now[name] = None
        if all(_same_limit(now[k], v) for k, v in want.items()):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.25)


def _same_limit(text, want) -> bool:
    """El valor del cgroup («max», o bytes redondeados a la página) frente al declarado (None: sin tope)."""
    if text is None:
        return True          # sin ese fichero (otro controlador): nada que esperar
    if want is None:
        return text == "max"
    return text.isdigit() and abs(int(text) - int(want)) < 65536


def limits_cmd(args) -> int:
    """`arx protect limits`: sin unidad, los topes de las unidades de Arx (los de su unidad, los que aceptó una cuenta y
    los de ahora); con unidad y PROP=VALOR (o --default), una cuenta con «configure» los acepta, el gate los guarda y
    abre una ventana corta, Arx escribe su drop-in y systemd los aplica."""
    from arx import accounts
    st = ask_relaying({"op": "status"}) or {}
    accepted = clean_unit_limits(st.get("unit_limits"))
    if not args.unit:
        print(tr("▸ Arx: limits of its units (memory and tasks)"))
        for short, unit in sorted(LIMITS_UNITS.items()):
            now = _cgroup_limits(unit)
            if not now and unit not in accepted:
                continue
            mine = accepted.get(unit)
            print(f"  {short:<14}" + (tr("accepted: {v}", v=" ".join(f"{k}={x}" for k, x in sorted(mine.items())))
                                     if mine else tr("as its unit declares them")))
            if now:
                print("                 " + tr("now: {v}", v=" ".join(f"{k}={x}" for k, x in sorted(now.items()))))
        return 0
    unit = LIMITS_UNITS[args.unit]
    props = {}
    for item in args.limits or []:
        k, sep, v = item.partition("=")
        if not sep:
            print(tr("Say each limit as PROP=VALUE (for example MemoryMax=256M)."))
            return 1
        props[k.strip()] = v.strip()
    if bool(props) == bool(args.default):
        print(tr("Say the limits to accept (PROP=VALUE …) or --default."))
        return 1
    why = limits_why(props, unit) or limits_in_use_why(unit, props)
    if why:
        mins = LIMIT_MIN.get(unit, LIMIT_MIN_DEFAULT)
        print(tr("Those limits are not valid for {unit} ({why}): memory at least {mem}M, tasks at least {tasks}, and "
                 "never below what it uses now.", unit=unit, why=why, mem=mins["MemoryMax"] >> 20,
                 tasks=mins["TasksMax"]))
        return 1
    if not accounts.governed():
        print(tr("Changing the limits of Arx's units needs Arx accounts (arx account init <name>)."))
        return 1
    creds = accounts.authorize_creds("configure", limits_action(unit, props))
    if creds is None:
        return 1
    r = ask_relaying({"op": "unit_limits", "unit": unit, "set": props, **creds.gate}, timeout=15) or {}
    if not r.get("ok"):
        print(tr("The gate did not take those limits ({why}): nothing changed.", why=r.get("why") or "?"))
        return 1
    path = dropin_limits(unit)
    try:
        try:
            if props:
                from arx.modules import safepath
                os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
                if safepath.replace_file(path, limits_text(props).encode(), 0o644) != "ok":
                    raise OSError(path)
            else:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
        except OSError as e:
            print(tr("⚠ The gate took the limits, but their drop-in could not be written ({e}).", e=e))
            return 1
        ok = _daemon_reload()        # con la ventana abierta, pid 1 los aplica al cgroup
        applied = ok and _wait_limits(unit, props)
    finally:
        if r.get("opened"):          # la ventana que abrió esta orden se cierra siempre; una que ya estaba, no
            ask_relaying({"op": "lock"})
    if ok and not applied:
        print(tr("⚠ systemd did not apply them while the window was open: they apply the next time {unit} starts.",
                 unit=unit))
    print(tr("✓ Limits of {unit}: {v}.", unit=unit,
             v=" ".join(f"{k}={x}" for k, x in sorted(props.items())) if props else tr("as its unit declares them"))
          if ok else tr("⚠ The limits were accepted, but systemd did not reload its units: systemctl daemon-reload"))
    return 0 if ok else 1


MODGUARD_APPLY_S = 30.0


def modguard_enforced(timeout: float = MODGUARD_APPLY_S, sleep=time.sleep) -> bool:
    """¿Tiene el gate el guardián de módulos en enforce en el núcleo (lo que lee de su mapa de estado)? Se le da tiempo
    a aplicar lo guardado."""
    t0 = time.monotonic()
    while True:
        if (ask_gate({"op": "status"}) or {}).get("modguard_enforce") is True:
            return True
        if time.monotonic() - t0 >= timeout:
            return False
        sleep(1.0)


def _modguard_status_text(st: dict, s: dict) -> str:
    """La línea del guardián de módulos en `arx protect modules status`: lo que el núcleo tiene, no lo configurado."""
    if not st["guard"]:
        return tr("not active: {why}", why=st["guard_why"] or tr("the gate is not running"))
    ids = tr("; Arx's programs cannot be taken") if st.get("ids_guarded") else ""
    if st.get("enforce") is True:
        return tr("enforce: no kernel code from a session without your word{ids}", ids=ids)
    if st.get("enforce") is False:
        return tr("observe: kernel code from a session is recorded{ids}", ids=ids) + \
            (tr(" (enforce configured: the gate has not applied it yet)") if s["guard"] == "enforce" else "")
    return tr("{m} configured: the gate did not say what the kernel has", m=s["guard"])


def modules_cmd(cfg: dict, args) -> int:
    from arx.modules import modguard
    act, val = args.action, (args.value or "").lower()
    if act == "status":
        st, s = modguard.status(cfg), modguard.settings(cfg)
        print(tr("▸ Arx: kernel modules"))
        signed = st["signed"]
        print(tr("  only signed    {v}", v=tr("yes: a module built outside the distribution is refused") if signed else
                 tr("not available on this kernel") if signed is None else tr("no ({m})", m=s["signed_only"])))
        if signed is False and s["signed_only"] != "off":
            for x in modguard.blockers()[:6]:
                print(tr("    would stop loading: {x}", x=x))
        print(tr("  guard          {v}", v=_modguard_status_text(st, s)))
        if st["guard"]:
            print(tr("  kexec          {v}", v=tr("with an open window for everyone, services too")
                     if st.get("kexec") else tr("with an open window from a session")))
            from arx.modules import kdumpid
            kd = st.get("kdump") or {}
            if st.get("kexec") and kdumpid.present():
                print(tr("  kdump          {v}", v=tr("needs a window: {why}", why=kd.get("why") or tr(
                    "Arx is not looking at it yet")) if not kd.get("on") else
                    tr("loaded in this boot; changing it takes a window") if kd.get("spent") else
                    tr("loads by itself when it is the distribution's")))
            lock = st.get("memlock") or {}
            if lock.get("on"):
                print(tr("  kernel memory  {v}", v=tr("reading it from a session (bpftrace, crash, /dev/mem) and hibernating "
                                                      "need a window") if lock.get("memory") and lock.get("bpf") else
                         tr("reading it from a session needs a window only in part on this kernel")))
            print(tr("  on demand      {v}", v=tr("recorded: who makes the kernel load each module")
                     if st.get("requests") else
                     tr("not recorded: {why}", why=st.get("requests_why") or tr("this kernel does not say"))))
        if st["window"]:
            print(tr("  window         open until {t} UTC", t=time.strftime("%H:%M", time.gmtime(st["window"]))))
        print(tr("  port binds     {v}", v=tr("traced: a listener that closes at once still has an owner") if st["binds"]
                 else tr("not traced: {why}", why=st["binds_why"] or tr("the gate is not running"))))
        from arx.modules import kguard   # 0.1.2 · cobertura-kernel
        kc = st.get("kcover")
        enf = st.get("kcover_enforcing") or []
        want = kguard.settings(cfg)["mode"]
        mode = want if want != "enforce" or enf else tr("enforce configured, observe in effect")
        print(tr("  kernel cover   {v}", v=tr("{m}: {hooks}", m=mode,
                                              hooks=kguard.describe(kc, st.get("kcover_modes"), enf,
                                                                    st.get("kcover_missing"),
                                                                    st.get("shield_verified")))
                 if kc else tr("not active: {why}", why=st.get("kcover_why") or tr("the gate is not running"))))
        return 0
    if act == "lock":
        r = ask_gate({"op": "lock", "scope": "modules"})
        print(tr("✓ Window closed.") if r and r.get("ok") else tr("The gate did not answer."))
        return 0 if r else 1
    if act == "signed" and val == "on" or act == "guard" and val == "enforce":
        key = "signed_only" if act == "signed" else "guard"
        cfg.setdefault("modules", {})[key] = val
        config.save_config(cfg)
        if act == "signed":
            st = modguard.apply_signed(cfg)
            print(tr("✓ Only signed kernel modules from now on (until the next boot it cannot be undone; Arx applies it "
                     "again at every boot).") if st["state"] == "on" else tr("Could not: {e}", e=st.get("why")))
            return 0 if st["state"] == "on" else 1
        # nunca un ✓ por haberlo guardado: cuando el gate lo tiene puesto en el núcleo (leído de su mapa)
        if modguard_enforced():
            print(tr("✓ Module guard: enforce."))
            return 0
        print(tr("⚠ Module guard: enforce is in the configuration, but Arx's gate has not put it in the kernel yet: "
                 "sudo arx protect modules status"))
        return 1
    if act in ("signed", "guard") and val not in (("auto", "off") if act == "signed" else ("observe", "off")):
        print(tr("Use: arx protect modules signed auto|on|off · arx protect modules guard enforce|observe|off"))
        return 2
    from arx import accounts
    creds = accounts.authorize_creds("maintain", f"protect modules {act}")
    if creds is None:
        return 1
    minutes = max(1, min(modguard.UNLOCK_MAX_MIN, getattr(args, "minutes", 10) or 10))
    req = {"op": "unlock", "scope": "modules", "minutes": minutes if act == "unlock" else 2}
    if act == "unlock":
        req.update({k: True for k in ("kdump", "keep_kexec") if getattr(args, k, False)})
    req.update(creds.gate)   # 0.1.2: el pase del gate, la palabra (sin cuentas) o lo escrito
    r = ask_gate(req)
    if r is not None and not r.get("ok"):
        print(tr("Wrong word. Nothing changed."))
        return 1
    if act == "unlock":
        if not r:
            print(tr("The gate did not open the window (is arx-gate running?)."))
            return 1
        print(tr("✓ For {m} min this session can load kernel modules (signed ones) and a kernel for kexec (systemctl "
                 "kexec) and read the kernel's memory (bpftrace, crash); no other session can. While it is open the server "
                 "can hibernate. It closes by itself; to close it now: arx protect modules lock", m=minutes))
        if r.get("session") is False:
            print(tr("⚠ This was not run from a session of this server: nothing can be loaded with this window except the "
                     "distribution's kdump. Open it from the session that loads."))
        print(tr("  A kernel loaded for kexec stays when the window closes (--keep-kexec).") if req.get("keep_kexec") else
              tr("  A kernel loaded for kexec is unloaded when the window closes (--keep-kexec leaves it)."))
        if req.get("kdump"):
            print(tr("  The kdump files there are now are accepted.") if r.get("kdump") else
                  tr("⚠ There is no kdump here to accept (no crashkernel= memory, or no kdump service)."))
        return 0
    key = "signed_only" if act == "signed" else "guard"
    cfg.setdefault("modules", {})[key] = val
    config.save_config(cfg)
    print(tr("✓ {k}: {v}.", k=key, v=val) + (tr(" «Only signed» stays on until the next boot.") if act == "signed" and
                                          modguard.sig_enforced() else ""))
    return 0


def hibernate_cmd(allow: bool) -> int:
    """`arx protect hibernate allow|ask`."""
    from arx import accounts
    creds = accounts.authorize_creds("configure", f"protect hibernate {'allow' if allow else 'ask'}")
    if creds is None:
        return 1
    r = ask_gate({"op": "hibernate", "allow": allow, **creds.gate}) or {}
    if r.get("why") == "wait":
        print(tr("The gate is still checking its saved state: nothing changed. Try again in a minute."))
        return 1
    if not r.get("ok"):
        print(tr("The gate did not take it ({why}): nothing changed.", why=r.get("why") or "?"))
        return 1
    print(tr("✓ This server hibernates without a window. Hibernating leaves its memory on the disk: encrypt the swap.") if allow
          else tr("✓ Hibernating waits for a window: sudo arx protect modules unlock --minutes 10"))
    return 0


def tree_accept_cmd(tree: str) -> int:
    """`arx protect tree-accept <árbol>`: el árbol toma la carpeta a la que lleva su ruta ahora."""
    from arx import accounts
    creds = accounts.authorize_creds("configure", f"protect tree-accept {tree}")
    if creds is None:
        return 1
    r = ask_gate({"op": "tree_accept", "tree": tree, **creds.gate}) or {}
    if r.get("why") == "not_tree":
        print(tr("{tree} is not a valuable tree of the configuration (kernel.valuable): nothing changed.", tree=tree))
        return 1
    if r.get("why") == "nothing":
        print(tr("{tree} protects only the folder its path leads to: there was nothing to accept.", tree=tree))
        return 1
    if not r.get("ok"):
        print(tr("The gate did not take it ({why}): nothing changed.", why=r.get("why") or "?"))
        return 1
    print(tr("✓ {tree} now protects the folder its path leads to; the one from before is no longer protected (it is "
             "reported).", tree=tree))
    return 0


def trust_cmd() -> int:
    """`arx protect trust` (verificación O-N3)."""
    from arx import accounts
    if not gate_tainted():
        print(tr("Arx's guardian trusts the gate: nothing to do."))
        return 0
    creds = accounts.authorize_creds("accounts", "protect trust")
    if creds is None:
        return 1
    r = ask_gate({"op": "trust", **creds.gate}) or {}
    if r.get("why") == "unknown":   # verificación final N2
        print(tr("The gate did not take it: Arx's guardian did not know that account from before the restart (or not "
                 "with that key). Only an account with «accounts» from before the restart, with its same key or "
                 "security key, can vouch for the gate. If none is left, restart the server:  sudo reboot"))
        return 1
    if not r.get("ok"):
        print(tr("The gate did not take it ({why}): nothing changed.", why=r.get("why") or "?"))
        return 1
    print(tr("✓ Done: within a sweep (30 s) the guardian trusts the gate again, and every channel is told."))
    return 0


def revert_cmd(ask=None) -> int:
    """`arx protect revert`: lo cambiado a mano en los ficheros de Arx que no es tuyo vuelve a lo que el gate reconoce
    (las cuentas, la configuración, el modo, la pausa y los equipos de arx remote). Con una cuenta «configure»; se
    enseña qué se repone y se pregunta."""
    from arx import accounts
    from arx.modules import remote
    if not accounts.gate_rules():
        print(tr("Nothing to put back: the gate is not checking the Arx accounts here."))
        return 0
    creds = accounts.authorize_creds("configure", "protect revert")
    if creds is None:
        return 1
    p = ask_gate({"op": "photo", "grant": creds.gate.get("grant")}, timeout=10.0, limit=1 << 22) or {}
    if not p.get("ok"):
        print(_gate_refusal(p))
        return 1
    plan = _revert_plan(p)
    for name in plan["unknown"]:
        print(tr("{file}: self-protection has nothing it vouches for since it started (it could not read it then). Once "
                 "it is as it should be, make it yours:  sudo arx protect adopt", file=name))
    if not plan["any"]:
        print(tr("✓ Nothing was changed by hand: what is on disk is what self-protection holds."))
        return 0
    print(tr("Put back as self-protection holds it:"))
    for line in plan["lines"]:
        print("  " + line)
    try:
        answer = (ask or input)(tr("Put these back? [y/N] ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer not in ("y", "yes", "s", "si", "sí"):
        print(tr("Nothing was put back."))
        return 1
    with config.locked("accounts"), config.locked("remote"), config.locked("config"), config.locked("mode"), \
            config.locked("pause"), accounts.unannounced():
        # V1: con los cerrojos ya tomados, otra vez la foto y el disco: si no es lo que se enseñó, no se escribe nada
        p2 = ask_gate({"op": "photo", "grant": creds.gate.get("grant")}, timeout=10.0, limit=1 << 22) or {}
        if not p2.get("ok"):
            print(_gate_refusal(p2))
            return 1
        now = _revert_plan(p2)
        if now["lines"] != plan["lines"] or any(p2.get(k) != p.get(k) for k in ("accounts", "doc", "files")):
            print(tr("What self-protection holds, or what is on disk, changed while you answered: nothing was put "
                     "back. Run it again to see it as it is now."))
            return 1
        if now["accounts"] is not None:
            try:
                config.read_strict(accounts._path())
            except (ValueError, RecursionError):
                config.keep_copy(accounts._path())        # U1: lo que no se lee, se guarda aparte antes de rehacerlo
            accounts._save(now["accounts"], vouch=False)   # lo que se escribe es la foto del gate
        if now["secrets"]:
            sec = config.load_secrets()
            sec["accounts_totp"] = {k: v for k, v in (sec.get("accounts_totp") or {}).items()
                                    if k not in now["secrets"]}
            config.save_secrets(sec)
        for key in ("config", "mode", "pause"):
            if key in now["files"]:
                value, path = now["files"][key], _watched_path(key)
                if value is None:
                    try:
                        os.unlink(path)
                    except FileNotFoundError:
                        pass
                else:
                    config.write_json(path, value)
        if "remote" in now["files"]:
            config.write_json(config.config_dir() / "remote.json", now["files"]["remote"])
            remote._write_keys(now["files"]["remote"])
        # V2: lo escrito es la foto, así que no hay nada que anunciar: se comprueba con el gate que el disco es eso
        left = _revert_left(now)
    if left == ["?"]:
        print(tr("Put back, but the pass expired before Arx's gate could confirm it: run  sudo arx protect revert  "
                 "again to check it"))
        return 1
    if left:
        print(tr("Put back, but what is on disk is not yet what self-protection holds: {what}", what=", ".join(left)))
        return 1
    print(tr("✓ Put back: what is on disk is again what self-protection holds."))
    return 0


def _gate_refusal(r: dict) -> str:
    if r.get("why") == "grant":
        return tr("Arx's gate no longer recognizes this command's pass (it expired): nothing was written. Run it again")
    return tr("The gate did not answer.")


def _revert_left(plan: dict) -> list[str]:
    """Lo que, tras reponer, el gate aún no reconoce en el disco (las cuentas, por su aval; lo demás, por attest).
    ["?"] si el pase caducó antes de poder preguntarlo."""
    from arx import accounts
    left = []
    grant = accounts._GATE.get("grant")
    if plan["accounts"] is not None:
        r = ask_gate({"op": "base", "file": "accounts", "grant": grant,
                      "content": accounts.base_view("accounts", accounts.load())}, timeout=5.0) or {}
        if r.get("why") == "grant":
            return ["?"]
        if not r.get("same"):
            left.append("accounts")
    if plan["secrets"]:
        p = ask_gate({"op": "photo", "grant": grant}, timeout=10.0, limit=1 << 22) or {}
        if p.get("why") == "grant":
            return ["?"]
        if not p.get("ok") or set(p.get("secrets_differ") or []) & set(plan["secrets"]):
            left.append("secrets")
    for key in plan["files"]:
        r = ask_gate({"op": "attest", "file": key, "seen": watched_print(read_watched(key))}, timeout=5.0) or {}
        if not r.get("same"):
            left.append(key)
    return left


def _revert_plan(p: dict) -> dict:
    """Lo que `revert` reescribe, a partir de la foto del gate y de lo que hay ahora en disco."""
    from arx import accounts
    out = {"accounts": None, "secrets": list(p.get("secrets_differ") or []), "files": {}, "lines": [], "names": [],
           "any": False, "unknown": []}
    photos, doc = p.get("accounts") or {}, p.get("doc") or {}
    d = accounts.load()
    names = []
    new = {**{k: v for k, v in d.items() if k not in accounts.DOC_FIELDS and k != "accounts"},
           **{k: v for k, v in doc.items()}, "accounts": {}}
    for n in sorted(set(d["accounts"]) | set(photos)):
        mine, photo = d["accounts"].get(n), photos.get(n)
        if photo is None:
            names.append(n)
            continue
        if mine is not None and accounts._photo_of(mine) == photo:
            new["accounts"][n] = mine
            continue
        names.append(n)
        keep = {k: v for k, v in (mine or {}).items() if k not in accounts.PHOTO_FIELDS}
        entry = {**keep, **photo}
        if photo.get("keys"):   # de cada llave, lo que la foto no decide (etiqueta, tipo, huella, fecha) se conserva
            entry["keys"] = _keys_with_labels(photo["keys"], accounts.keys_of(mine or {}))
        new["accounts"][n] = entry
    doc_changed = [k for k in accounts.DOC_FIELDS if d.get(k) != doc.get(k)]
    if names or doc_changed:
        out["accounts"] = new
        out["lines"].append(tr("accounts: {v}", v=", ".join(names + doc_changed)))
    if out["secrets"]:
        out["lines"].append(tr("authenticator secrets not taken by the gate: {v}", v=", ".join(out["secrets"])))
    out["names"] = sorted(set(names) | set(out["secrets"]))
    files = p.get("files") or {}
    for key in ("config", "mode", "pause"):
        held = files.get(key)
        if _unknown(held):
            out["unknown"].append(f"{key}.json")   # Y2: el gate no tiene nada avalado de él desde que arrancó
            continue
        cur = read_watched(key)
        if cur != held and not (key != "config" and _hardens_state(key, cur)):
            out["files"][key] = _full_value(key, held)
            out["lines"].append(tr("{file}: as self-protection holds it", file=f"{key}.json"))
    held = files.get("remote")
    cur = read_watched("remote")
    if _unknown(held):
        out["unknown"].append("remote.json")
    elif cur != held and not _remote_hardens(held, cur):
        out["files"]["remote"] = _remote_value(held)
        out["lines"].append(tr("{file}: as self-protection holds it", file="remote.json"))
    out["any"] = bool(out["accounts"] is not None or out["secrets"] or out["files"])
    return out


def _keys_with_labels(photo_keys: list, disk_keys: list) -> list:
    """Las llaves de la foto (lo que decide: id, blob, si pide PIN) con lo demás que el disco tenga de la misma llave."""
    by_id = {k.get("id"): k for k in disk_keys if isinstance(k, dict)}
    by_blob = {k.get("blob"): k for k in disk_keys if isinstance(k, dict)}
    out = []
    for k in photo_keys:
        mine = by_id.get(k.get("id")) or by_blob.get(k.get("blob")) or {}
        same_key = mine.get("blob") == k.get("blob")
        out.append({**({kk: vv for kk, vv in mine.items() if kk not in ("id", "blob", "pin")} if same_key else {}),
                    **k})
    return out


def _full_value(key: str, held):
    """El contenido a escribir para que read_watched(key) vuelva a ser `held` (None: sin fichero)."""
    if held is None:
        return None
    if key == "mode":
        return {"mode": held.get("mode")}
    if key == "pause":
        return {k: v for k, v in held.items() if v is not None}
    return held


def _remote_value(held) -> dict:
    """remote.json con los equipos que reconoce el gate; de cada uno se conserva lo que no decide (nombre, fechas)."""
    from arx.modules import remote
    cur = remote.load()
    devices = {}
    for did, dev in ((held or {}).get("devices") or {}).items():
        extra = {k: v for k, v in (cur["devices"].get(did) or {}).items() if k not in REMOTE_FIELDS}
        devices[did] = {**extra, **{k: v for k, v in dev.items() if v is not None}}
    return {**{k: v for k, v in cur.items() if k != "devices"}, "devices": devices}


def adopt_cmd(ask=None) -> int:
    """`arx protect adopt` (0.1.2, 01-H2): alguien cambió a mano un fichero de Arx y el gate lo dio por manipulado. Si
    fuiste tú, con tu cuenta lo haces tuyo: se enseña qué cambia, se pregunta, y el gate adopta lo que tu cuenta puede
    cambiar (nunca una cuenta por encima de la tuya)."""
    from arx import accounts
    if not accounts.gate_rules():
        print(tr("Nothing to adopt: the gate is not checking the Arx accounts here."))
        return 0
    creds = accounts.authorize_creds("configure", "protect adopt")
    if creds is None:
        return 1
    d = ask_gate({"op": "diff", "grant": creds.gate.get("grant")}) or {}
    if not d.get("ok"):
        print(tr("The gate did not answer."))
        return 1
    lines = []
    if d.get("accounts") or d.get("doc"):
        lines.append(tr("  accounts: {v}", v=", ".join([*d.get("accounts", []), *d.get("doc", [])])))
    if d.get("config"):
        lines.append(tr("  configuration: {v}", v=", ".join(d["config"])))
    if d.get("mode"):
        lines.append(tr("  mode: {v}", v=str(d["mode"].get("mode"))))
    if d.get("pause"):
        lines.append(tr("  a maintenance pause by {v}", v=str(d["pause"].get("by") or "?")[:40]))
    if not lines:
        print(tr("✓ Nothing was changed by hand: what is on disk is what self-protection holds."))
        return 0
    print(tr("Changed by hand, without an Arx account:"))
    print("\n".join(lines))
    try:
        answer = (ask or input)(tr("Make these changes yours? [y/N] ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer not in ("y", "yes", "s", "si", "sí"):
        print(tr("Nothing was adopted. Put the files back, or run this again."))
        return 1
    refused = []
    for key in ("config", "mode", "pause"):     # con el pase «configure» de arriba
        if d.get(key):
            r = accounts.announce(key, sha256=(d.get("sha256") or {}).get(key)) or {}
            if not r.get("ok"):
                refused.append(key)
    if d.get("accounts") or d.get("doc"):
        # revisión O2: los cambios de cuentas los adopta el gate con un pase «accounts» (quien puede gestionar esas
        # cuentas); con «configure» no se adoptaba ninguna
        print(tr("Changes to the accounts: your account again, for managing accounts."))
        if accounts.authorize_creds("accounts", "protect adopt accounts", ask=ask) is None:
            return 1
        r = accounts.announce("accounts", d.get("accounts") or [],
                              sha256={k: v for k, v in (d.get("sha256") or {}).items()
                                      if k in ("accounts", "secrets") and v}) or {}
        refused += r.get("refused") or []
    from arx.modules import response
    response.record({"kind": "self_adopted", "sev": "high", "by": creds[0],
                     "detail": tr("{by} made theirs what was changed by hand in Arx's files ({what})", by=creds[0],
                                  what="; ".join(x.strip() for x in lines)[:300])})
    if refused:
        print(tr("⚠ Not adopted (your account cannot make that change): {v}", v=", ".join(refused)))
        return 1
    print(tr("✓ Adopted: self-protection now holds what is on disk."))
    return 0


def run(args) -> int:
    cfg = config.load_config_disk()
    cmd = getattr(args, "protect_cmd", None) or "status"
    if cmd == "modules":
        return modules_cmd(cfg, args)
    if cmd == "tpm-sync":
        got = tpm_sync(max(1.0, min(float(getattr(args, "timeout", 120.0) or 120.0), 600.0)))
        if got == "timeout":
            print(tr("arx: the gate did not confirm the TPM users of now in time; it keeps checking"), file=sys.stderr)
        return 0
    if cmd == "status":
        st = status(config.load_config())   # lo en vigor (y aparte, si el fichero dice otra cosa)
        print(tr("▸ Arx: self-protection"))
        print(tr("  state          {v}", v=tr("on") if st["enabled"] else tr("off (arx protect on)")))
        print(tr("  systemctl stop {v}", v=_stop_text(st)))
        print(tr("  kernel         {v}", v=tr("bpf-lsm: nobody outside Arx can kill or trace it") if st["kernel"] else
                 tr("not active: {why}", why=st["kernel_why"] or tr("the gate is not running"))))
        if not st["kernel"] and st.get("missing"):      # gate-vuelve: lo que sigue y lo que no
            print(tr("  not covered    {what}", what="; ".join(st["missing"])))
            print(tr("  in force       {what}", what="; ".join(st.get("kept") or [])))
            if st.get("retry_s") is not None:
                print(tr("  next try       in {s:.0f} s (the gate tries again by itself)", s=float(st["retry_s"])))
            elif st.get("kernel_code") == "no_attach":
                print(tr("  next try       with another kernel (this one does not attach LSM programs)"))
        from arx.modules import coreguard, ftguard, heldfds, procguard
        gst = ask_gate({"op": "status"}) or {}
        for line in [*ftguard.status_lines(gst), *procguard.status_lines(gst), *coreguard.status_lines(gst),
                     *heldfds.status_lines(gst)]:
            print(line)
        if st["unlocked_until"]:
            print(tr("  window         open until {t} UTC", t=time.strftime("%H:%M", time.gmtime(st["unlocked_until"]))))
        from arx import accounts   # 0.1.2: quién comprueba las cuentas, y las que aún no tienen llave
        names = (ask_gate({"op": "names"}) or {}).get("names") or []
        if names:
            print(tr("  accounts       checked by the gate against what it holds ({n}): what is written by hand in "
                     "/etc/arx authorizes nothing", n=len(names)))
        elif accounts.exist():
            print(tr("  accounts       checked on this side, against the files (the gate is not running or holds none)"))
        if (line := unvouched_text(gst)):
            print(line)
        if gst.get("totp_held") or gst.get("totp_wait"):
            # verificación de 0c8abc4, puntos 2 y 4: lo que es verdad, también con la autoprotección apagada
            if not st["enabled"]:
                print(tr("  code secrets   in the gate's file (self-protection is off:  arx protect on)"))
            elif gst.get("totp_wait") and gst.get("totp_wait_why") == "tpm":
                print(tr("  code secrets   their key waits for the TPM, which did not answer (busy or still starting): the "
                         "gate asks again every few seconds (meanwhile no account code can be checked)"))
            elif gst.get("totp_wait") and gst.get("totp_wait_why") == "sealed":
                print(tr("  code secrets   the TPM does not open their key: nothing is overwritten and no account code "
                         "can be checked (restart the gate when the TPM is back, or  arx account recover <name>)"))
            elif gst.get("totp_wait") and not guard_running():
                print(tr("  code secrets   guarded in the kernel for the previous gate, and Arx's guard, the one that "
                         "hands them over, is not running:  {cmd}  (meanwhile no account code can be checked)",
                         cmd=guard_fix()))
            elif gst.get("totp_wait"):
                print(tr("  code secrets   guarded in the kernel for the previous gate; this one waits for the guardian "
                         "to hand them over (meanwhile no account code can be checked)"))
            elif gst.get("totp_kernel") and gst.get("secrets_pinned"):
                print(tr("  code secrets   only the gate opens them; the kernel keeps refusing them to everyone else, "
                         "also with the gate stopped (pinned in bpffs)"))
            elif gst.get("totp_kernel"):
                print(tr("  code secrets   only the gate opens them while it runs (mount bpffs at /sys/fs/bpf to keep them "
                         "guarded when it stops)"))
            else:
                print(tr("  code secrets   in the gate's file (the kernel guard needs the bpf LSM:  arx doctor)"))
            if st["enabled"]:
                print(tr("  on disk        encrypted with a key sealed by the TPM") if gst.get("totp_sealed") else
                      tr("  on disk        not encrypted (no TPM2 here)"))
                if gst.get("programs_sealed"):     # gate-vuelve (2): lo que no se vuelve a cargar, y lo que falta
                    print(tr("  ⚠ not loaded   {names}: the kernel failed with them in this boot; that protection is "
                             "missing until the server restarts or Arx or the kernel is updated",
                             names=", ".join(gst["programs_sealed"])))
                print(tr("  gate memory    locked (never written to swap)") if gst.get("memory_locked") else
                      tr("  gate memory    not locked"))
        from arx.redact import printable
        sec_st = str(gst.get("secrets") or "")   # gatepin: el conjunto, si no está como debe
        m = re.match(r"^kernel \((?:old programs|not mended): (.*)\)$", sec_st, re.S)
        if m:
            print(tr("  kernel guard   the set that guards the code secrets keeps programs of a previous gate ({why}); "
                     "the gate tries again by itself", why=printable(m.group(1))))
        elif sec_st.startswith(("error", "waiting: ")):
            print(tr("  kernel guard   {state}", state=printable(sec_st)))
        if (kw := accounts.key_warning()):
            print("  " + kw)
        return 0
    if cmd == "on":
        was_on = settings(cfg)["enabled"]
        cfg.setdefault("protect", {})["enabled"] = True
        config.save_config(cfg)
        if not was_on:
            # el guardián y el gate deciden su SIGTERM con la protección de su arranque: se reinician ANTES de que el
            # drop-in lo impida (ya puesta, se quedan: pararlos es lo que la protección niega)
            # el gate en marcha pone su conjunto al ver la protección puesta: con él ya fijado, que el guardián nuevo
            # quede registrado se puede comprobar (sin conjunto, _wait_guard_registered no tenía nada que esperar y el
            # gate se reiniciaba con el suyo recién hecho y el guardián nuevo sin registrar: visto en el lab de rpm)
            _wait_gate_set()
            runcmd.run(["systemctl", "try-restart", "arx.service"], capture_output=True, timeout=120)
            # relevo: el gate no se reinicia hasta tener registrado al guardián nuevo en su conjunto (si no, el conjunto
            # se quedaba con el gate y el guardián de antes, ya muertos, y el gate nuevo lo esperaba hasta reiniciar)
            _wait_guard_registered()
            runcmd.run(["systemctl", "try-restart", "arx-gate.service"], capture_output=True, timeout=120)
        ok = write_dropin()
        if not ok:
            print(tr("⚠ Self-protection on, but the systemd drop-in could not be written."))
            return 1
        refused, which = stop_refused()
        if refused is not True:
            # nunca «se niega» porque esté el fichero: lo dice systemd, unidad por unidad
            print(tr("⚠ Self-protection on, but systemd does not have `systemctl stop` refused in force for {units}: "
                     "look at  systemctl cat {unit}", units=", ".join(which), unit=which[0]) if refused is False else
                  tr("⚠ Self-protection on, but systemd did not say whether it refuses `systemctl stop` for {units}: "
                     "look at  systemctl show {unit} -p RefuseManualStop", units=", ".join(which), unit=which[0]))
            return 1
        # nunca un ✓ sin que el gate diga que la tiene puesta (en el núcleo, si el núcleo la admite) y, con cuentas,
        # con sus cuentas y los secretos de sus códigos ya tomados
        why = _protect_in_force()
        if why and not isinstance(why, InForceButNoWindowYet):
            print(why)
            return 1
        print(tr("✓ Self-protection on: systemctl stop/restart arx is refused, the guard only leaves on a shutdown, an "
                 "Arx update or your word, and where the kernel allows it nobody outside Arx can kill or trace it."))
        if why:
            print(why)
        return 0
    if cmd == "limits":
        return limits_cmd(args)
    if cmd == "reseal":
        return reseal_cmd()
    if cmd == "adopt":
        return adopt_cmd()
    if cmd == "revert":
        return revert_cmd()
    if cmd == "trust":
        return trust_cmd()
    if cmd == "tree-accept":
        return tree_accept_cmd(args.tree)
    if cmd == "hibernate":
        return hibernate_cmd(args.value == "allow")
    if cmd == "lock":
        r = ask_gate({"op": "lock"})
        print(tr("✓ Window closed.") if r and r.get("ok") else tr("The gate did not answer."))
        return 0 if r else 1
    from arx import accounts
    if gate_without_accounts():   # rc14: migración a medias: la palabra de su arranque, una vez, y adopta las cuentas
        print(tr("Self-protection started before the Arx accounts existed: it still holds the authorization word. "
                 "Type that previous word once and it takes the accounts."))
        r = ask_gate({"op": "adopt_accounts", "word": config.read_word(tr("Previous authorization word: "))})
        if not r or not r.get("ok"):
            print(tr("Wrong word. Nothing changed."))
            return 1
        print(tr("✓ Self-protection now works with the Arx accounts."))
    creds = accounts.authorize_creds("maintain" if cmd == "unlock" else "configure", f"protect {cmd}")
    if creds is None:
        return 1
    minutes = max(1, min(UNLOCK_MAX_MIN, getattr(args, "minutes", 5) or 5))
    req = {"op": "unlock", "minutes": minutes if cmd == "unlock" else 10}
    req.update(creds.gate)   # 0.1.2: el pase del gate, la palabra (sin cuentas) o lo escrito
    r = ask_relaying(req)
    if r is not None and not r.get("ok"):   # el gate decide con la palabra de su arranque
        print(tr("Arx's self-protection still holds the word from when it started: use the previous word once and it "
                 "takes the new one. Nothing changed.") if r.get("why") == "stale_word"
              else tr("Wrong word. Nothing changed."))
        return 1
    if cmd == "unlock":
        if not r or not r.get("ok"):
            print(tr("The gate did not open the window (is arx-gate running?)."))
            return 1
        remove_dropin()   # la ventana deja parar con systemctl; al cerrarla, se vuelve a poner
        if gate_tainted():   # verificación O-N3: el guardián no acepta las ventanas de este gate
            print(tainted_text())
            return 1
        print(tr("✓ Open for {m} min: you can stop or restart Arx now (systemctl stop|restart arx). It closes by "
                 "itself; to close it now:  arx protect lock", m=minutes))
        print(tr("  Restarting the gate (systemctl restart arx-gate) closes it: the gate that starts does not inherit "
                 "it."))
        if r.get("session"):
            print(tr("  The scripts you write from this session while it is open, where your services keep theirs, "
                     "count as yours: a service that runs them is not stopped."))
        return 0
    cfg.setdefault("protect", {})["enabled"] = False
    config.save_config(cfg)
    remove_dropin()
    print(tr("✓ Self-protection off. Arx can be stopped like any service; it still reports who stops it."))
    return 0


# Lo que el guardián sabe del gate (revisión 0.1.2, S3). El gate solo cambia sus cuentas con cambios autenticados…
# y, si se reinicia, arranca con lo que haya en disco. El guardián sigue su arranque (`started`) y la huella de su foto ENTERA: si vuelve con otras cuentas,
# aviso crítico, y hasta que el guardián se reinicie no se deja parar por una ventana de ese gate (`tainted`). La
# última huella queda en /var/lib/arx (para comparar al arrancar) y va en cada latido al testigo, que root no borra.
_gate_seen: dict = {"started": None, "accounts": None, "tainted": False, "down": False}
GATE_SEEN = "gate-seen.json"


def _load_seen() -> dict | None:
    d = config.read_json(config.state_dir() / GATE_SEEN, {})
    return d if isinstance(d, dict) and d.get("started") else None


def _boot_id() -> str | None:
    try:
        with open("/proc/sys/kernel/random/boot_id", newline="\n") as f:
            return f.read().strip()[:40] or None
    except OSError:
        return None


def _seen_seal(d: dict | None) -> str | None:
    if not isinstance(d, dict):
        return None
    keep = {k: d.get(k) for k in ("started", "accounts", "tainted", "boot")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True, default=str).encode()).hexdigest()[:16]


SEEN_SCAN_CHUNK = 1024 * 1024


def _lines_back(path, needle: bytes):
    """Las líneas de un fichero que contienen `needle`, de la última a la primera, leyendo hacia atrás por trozos (sin
    cargarlo entero; un registro de 32 MiB se recorre sin pasar de un trozo y una línea en memoria)."""
    try:
        with open(path, "rb") as f:
            pos = os.fstat(f.fileno()).st_size
            carry = b""
            while pos > 0:
                step = min(SEEN_SCAN_CHUNK, pos)
                pos -= step
                f.seek(pos)
                buf = f.read(step) + carry
                cut = buf.find(b"\n") if pos > 0 else -1
                carry, buf = (buf[:cut], buf[cut + 1:]) if cut >= 0 else ((buf, b"") if pos > 0 else (b"", buf))
                if needle in buf:
                    for line in reversed(buf.split(b"\n")):
                        if needle in line:
                            yield line
            if carry and needle in carry:
                yield carry
    except OSError:
        return


def _last_seen_record() -> dict | None:
    """El último «self_gate_seen» del registro encadenado: en todo el registro, del fichero actual a los apartados, del
    más nuevo al más viejo (verificación de 0c8abc4: antes, solo en sus últimos 2 MiB; con más de 2 MiB de avisos
    después, el sello «ya no estaba» y un gate-seen.json editado volvía a mandar)."""
    from arx.modules import logchain, response
    path = response._incidents_path()
    try:
        older = list(reversed(logchain.rotated_files(path)))
    except Exception:  # noqa: BLE001 - sin los apartados, al menos el actual
        older = []
    for f in [path] + older:
        for line in _lines_back(f, b'"self_gate_seen"'):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("kind") == "self_gate_seen":
                return rec
    return None


def _save_seen() -> None:
    """gate-seen.json, y su sello en el registro encadenado (verificación de 7db36d6): el guardián coteja el fichero
    al arrancar con el último sello, y el testigo tiene copia del registro."""
    d = {"started": _gate_seen.get("started"), "accounts": _gate_seen.get("accounts"),
         "tainted": bool(_gate_seen.get("tainted")), "boot": _boot_id()}
    try:
        config.write_json(config.state_dir() / GATE_SEEN, d)
    except OSError:
        pass
    try:
        from arx.modules import response
        response.record({"kind": "self_gate_seen", "sev": "info",
                         "detail": tr("what Arx's guardian knows of its gate (gate-seen.json), sealed"),
                         "seal": _seen_seal(d), "tainted": d["tainted"], "boot": d["boot"], "started": d["started"]})
    except Exception as _err:  # noqa: BLE001 - el sello suma; el estado ya está
        vitals.swallowed("selfprotect._save_seen", _err)
        pass


def gate_tainted() -> bool:
    """Para la CLI (verificación O-N3): ¿el guardián dejó de fiarse de este gate? (lo guarda en gate-seen.json)"""
    d = config.read_json(config.state_dir() / GATE_SEEN, {})
    return isinstance(d, dict) and d.get("tainted") is True


def tainted_text() -> str:
    return tr("⚠ The gate opened the window, but Arx's guardian does not trust this gate since it was restarted with "
              "other Arx accounts: Arx will not stop. If that restart was yours, vouch for the gate with an account "
              "with the «accounts» permission that existed before the restart (its same key or security key):  sudo "
              "arx protect trust. If none is left (for example, all the accounts were recreated), restart the server")


def _files_print(files: dict | None) -> str | None:
    """Una huella de lo que el gate da por bueno de config.json, mode.json y pause.json."""
    try:
        return hashlib.sha256(json.dumps(files or {}, sort_keys=True, default=str).encode()).hexdigest()[:16]
    except (TypeError, ValueError):
        return None


GATE_BEAT = ("started", "accounts", "files", "auth", "runs")


def gate_beat(ask: bool = False) -> dict:
    """Lo que va en el latido al testigo: cuándo arrancó el gate, la huella de sus cuentas, la de lo que da por bueno
    de la configuración, el modo y la pausa, el resumen de su verificador y si sus programas del núcleo corren. Verificación S-N5: al arrancar (el
    guardián aún no ha barrido) se le pregunta al gate; antes el latido «starting» iba sin nada."""
    if ask or not _gate_seen.get("started"):
        st = ask_gate({"op": "status"}) or {}
        if st.get("started"):
            return {k: st.get(k) for k in GATE_BEAT}
    return {k: _gate_seen.get(k) for k in GATE_BEAT}


# B111a: un reinicio legítimo del gate (needrestart tras actualizar Python, systemd tras un fallo) lo deja sin contestar
# unos segundos. Lo más largo es el del watchdog: congelado, WatchdogSec=10s hasta que systemd lo da por colgado, parar
# (TimeoutStopSec=15s), RestartSec=500ms y, como mucho, READY_LIMIT_S=30 hasta READY (tras un arranque bueno no espera
# nada): 56 s (needrestart, 46 s). El aviso
# de un gate parado sale cuando lleva sin contestar más que eso, con margen; mientras, el barrido se adelanta a ese
# momento.
GATE_SILENT_GRACE_S = 70.0


def _gate_silent_too_long(now: float | None = None) -> bool:
    """¿Lleva el gate sin contestar más que un reinicio? La primera vez que calla se apunta la hora y se pide un barrido
    para cuando venza el margen; contestar lo pone a cero (gate_restart_findings)."""
    now = time.monotonic() if now is None else now
    since = _gate_seen.get("silent_since")
    if since is None:
        _gate_seen["silent_since"] = since = now
    left = GATE_SILENT_GRACE_S - (now - since)
    if left <= 0:
        return True
    try:
        from arx.modules import guard
        guard._wake_in("gate_silent", left + 1.0)
    except Exception as _err:  # noqa: BLE001 - sin adelanto, lo mira el barrido de siempre
        vitals.swallowed("selfprotect._gate_silent_too_long", _err)
    return False


def gate_restart_findings(st: dict | None) -> list[dict]:
    """En cada barrido del guardián: el gate que contesta, ¿es el que seguía? Avisa (una vez) si:
      · vuelve de un reinicio con OTRAS cuentas (crítico; desde entonces no se deja parar por sus ventanas);
      · al arrancar el guardián, las cuentas no son las de la última vez (crítico) o es la primera vez que el gate
        las comprueba (alto, con la lista: lo que se escribió antes de esta versión entra así);
      · el gate deja de contestar después de haber mandado, más tiempo que un reinicio normal (alto; crítico con el
        fichero de los secretos en el disco)."""
    from arx import accounts
    if not st or not st.get("started"):
        if (_gate_seen.get("started") is not None or accounts.governs_mark()) and not _gate_seen.get("down"):
            if not _gate_silent_too_long():
                return []
            _gate_seen["down"] = True
            if _totp_ident() is not None:
                return [_secrets_down_finding()]
            return [{"sev": "high", "kind": "self_tamper",
                     "detail": tr("Arx's gate is not answering: the account checks and self-protection are down until "
                                  "it is back"),
                     "why": tr("someone may have stopped it, or it stopped answering. Fix:  {cmd}  (meanwhile, what "
                               "loosens is refused)", cmd=accounts.gate_fix()),
                     "fp_key": f"self_tamper|gate_down|{int(time.time()) // 3600}"}]
        return []
    _gate_seen.pop("silent_since", None)             # contesta: el próximo silencio cuenta desde cero
    if st.get("totp_wait"):
        # verificación de 0c8abc4, punto 2: el gate (re)arrancado no lee los secretos hasta que el guardián le pasa el
        # conjunto fijado. Mientras, su huella de cuentas no está completa: no se compara (ni se desconfía por ello)
        return secrets_handover(st)
    if st.get("accounts"):
        accounts._see_gate()
    _gate_seen["down"] = False
    _gate_seen.update(files=st.get("files"), auth=st.get("auth"), runs=st.get("runs"))
    if isinstance(st.get("totp_held"), dict) and st.get("accounts"):
        scrub_totp(st["totp_held"])                # revisión de L3: lo que ya tiene el gate sale de secrets.json
    vouchers_now = st.get("vouchers") if isinstance(st.get("vouchers"), dict) else None
    t = st.get("trusted") if isinstance(st.get("trusted"), dict) else None
    if _gate_seen.get("tainted") and t and t.get("started") == st.get("started") \
            and t.get("accounts") == st.get("accounts"):
        # verificación O-N3: alguien con el permiso «accounts» respondió de este gate. Verificación final N2: solo vale
        # una cuenta que este guardián conocía del gate de antes, con una credencial de entonces (si el guardián se
        # reinició y ya no lo sabe, lo comprobó el gate con lo que el guardián le dijo al dejar de fiarse)
        known = _gate_seen.get("vouchers")
        if isinstance(known, dict):
            vouched = bool(set(t.get("prints") or []) & set(known.get(t.get("account")) or []))
        else:
            vouched = t.get("checked") is True
        if vouched:
            _gate_seen.update(tainted=False, started=st.get("started"), accounts=st.get("accounts"),
                              vouchers=vouchers_now)
            _save_seen()
            return [{"sev": "high", "kind": "self_accounts",
                     "detail": tr("Arx's guardian trusts the gate again: {a} vouched for it after its restart with "
                                  "other accounts", a=t.get("account") or "?"),
                     "why": tr("its windows can stop Arx again. If {a} did not do it, the accounts in the gate are not "
                               "yours", a=t.get("account") or "?"),
                     "fp_key": f"self_accounts|trusted|{st.get('started')}"}]
        if _gate_seen.get("refused") != (st.get("started"), t.get("at")):
            _gate_seen["refused"] = (st.get("started"), t.get("at"))
            return [{"sev": "crit", "kind": "self_tamper",
                     "detail": tr("{a} vouched for Arx's gate after its restart with other accounts, and Arx's guardian "
                                  "did not know that account from before the restart: refused", a=t.get("account") or "?"),
                     "why": tr("only an account the guardian saw in the gate before the restart, with the same key "
                               "or security key, can vouch for it. If none is left, restart the server"),
                     "fp_key": f"self_tamper|trust_refused|{st.get('started')}|{t.get('account')}"}]
    if _gate_seen.get("tainted") and not st.get("distrusted"):
        _tell_distrust(st)                         # el gate tiene que saberlo (también si root lo reinició otra vez)
    prev_started, prev_accounts = _gate_seen.get("started"), _gate_seen.get("accounts")
    out: list[dict] = []
    if prev_started is None:      # el guardián acaba de arrancar
        saved = _load_seen()
        rec = _last_seen_record()
        boot = _boot_id()
        edited = rec is not None and rec.get("seal") != _seen_seal(
            config.read_json(config.state_dir() / GATE_SEEN, None))
        if edited:
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("gate-seen.json, what Arx's guardian knows of its gate, is not what it sealed in its "
                                     "log: someone edited or removed it"),
                        "why": tr("the guardian follows what it sealed in its log, not this file"),
                        "fp_key": f"self_tamper|gate_seen|{rec.get('seal')}"})
        sealed_tainted = rec is not None and rec.get("tainted") is True and rec.get("boot") == boot
        file_tainted = saved is not None and saved.get("tainted") and saved.get("boot") == boot
        # editar el fichero no le sirve a nadie para volver a fiarse (manda el sello); por sí solo es un aviso, no una
        # desconfianza: un sello que no llegó al registro (el disco lleno) no deja al servidor sin poder pararse
        if st.get("distrusted") or sealed_tainted or file_tainted:
            # verificación final N2 y de 7db36d6: el guardián anterior dejó de fiarse del gate. Lo guarda el gate en su
            # memoria y el guardián en su registro sellado; los dos pueden reiniciarse a la vez (el núcleo mata al
            # guardián por memoria y root reinicia el gate mientras systemd espera RestartSec, o una actualización del
            # paquete): en el mismo arranque del servidor, sigue sin fiarse, aunque el gate sea otro. La salida, sin
            # cuentas de antes que respondan, es reiniciar el servidor
            _gate_seen.update(tainted=True, started=st.get("started"), accounts=st.get("accounts"), vouchers=None)
            if not st.get("distrusted"):
                _tell_distrust(st)
            _save_seen()
            return out
        if saved is None:
            if st.get("accounts"):
                names = ", ".join((ask_gate({"op": "names"}) or {}).get("names") or []) or "?"
                out.append({"sev": "high", "kind": "self_accounts",
                            "detail": tr("Arx's gate now checks the Arx accounts itself; it took these from /etc/arx: "
                                         "{names}", names=names),
                            "why": tr("anything written by hand before this version came in with them. If one of them "
                                      "is not yours, remove it:  sudo arx account remove <name>"),
                            "fp_key": f"self_accounts|migrated|{st.get('accounts')}"})
        elif saved.get("started") != st.get("started") and saved.get("accounts") != st.get("accounts"):
            out.append(_permitted_return_finding(st) if _permitted_return(st) else _restart_finding(st))
    elif prev_started != st.get("started") and prev_accounts != st.get("accounts"):
        if _permitted_return(st):
            out.append(_permitted_return_finding(st))
        else:
            _gate_seen["tainted"] = True
            out.append(_restart_finding(st))
    elif prev_started != st.get("started") and _permitted_return(st):
        out.append(_permitted_return_finding(st))     # B1: se fue por la bajada con permiso (o volvió de abortarla)
    elif prev_started != st.get("started"):
        # verificación S-N1: con el guardián corriendo, nada explica un reinicio del gate (ni el arranque del servidor ni
        # una actualización: ahí se reinician los dos). Es el primer paso para hacerse pasar por Arx: sin gate no hay bpf
        from arx.modules import gateexit
        out.append(gateexit.finding(st["started"], prev_started) or {
                    "sev": "high", "kind": "self_tamper",
                    "detail": tr("Arx's gate was restarted while the guardian kept running (the Arx accounts are the "
                                 "same)"),
                    "why": tr("a gate that hung and systemd restarted, or someone with root restarting it: while it is "
                              "down nothing protects Arx in the kernel. If nobody did it, look at:  journalctl -u "
                              "arx-gate"),
                    "fp_key": f"self_tamper|gate_restart|{st.get('started')}"})
    if (prev_started, prev_accounts) != (st.get("started"), st.get("accounts")):
        _gate_seen.update(started=st.get("started"), accounts=st.get("accounts"))
        _save_seen()
    if not _gate_seen.get("tainted"):
        _gate_seen["vouchers"] = vouchers_now      # de quién se fía mientras se fía del gate (N2)
    else:
        _tell_distrust(st)                         # acaba de dejar de fiarse: se lo dice al gate, con los de antes
    return out


# ── el relevo del conjunto fijado de los secretos (verificación de 0c8abc4, punto 2) ───────────────────────────────
HANDOVER_GRACE_S = 60.0


def _secrets_down_finding() -> dict:
    """El gate no contesta y el fichero de los secretos está: nadie comprueba los códigos de las cuentas."""
    from arx.modules import bpflsm
    guarded = any(_set_occupied(p) for p in bpflsm.secret_sets())
    return {"sev": "crit", "kind": "self_tamper",
            "detail": tr("Arx's gate is down and the secrets of the accounts' codes ({path}) are on disk: {state}",
                         path=str(_totp_path()),
                         state=tr("the kernel still refuses them to everyone (pinned)") if guarded else
                         tr("nothing guards them in the kernel now")),
            "why": tr("only the gate holds those secrets. If nobody stopped it on purpose, start it and look at:  "
                      "journalctl -u arx-gate"),
            "fp_key": f"self_tamper|secrets_down|{int(time.time()) // 3600}"}


# Verificación de c0dbcc0: antes del relevo, el guardián comprueba que el gate no lleve código ajeno (su entorno, lo que
# tiene cargado, /etc/ld.so.preload). Las dos unidades corren con python3 -I -S y UnsetEnvironment.
INJECT_ENV = re.compile(r"^(?:LD_[A-Z_]+|PYTHON[A-Z_]+|GLIBC_TUNABLES)$")
CODE_PREFIXES = ("/usr/", "/lib/", "/lib64/", "/lib32/")


def _gate_tampered(pid: int, proc: str = "/proc", preload: str = "/etc/ld.so.preload") -> str | None:
    """Por qué el gate puede llevar código ajeno dentro (su entorno, lo que tiene cargado, ld.so.preload); None si no."""
    try:
        with open(f"{proc}/{int(pid)}/environ", "rb") as f:
            names = [e.split(b"=", 1)[0].decode("ascii", "replace") for e in f.read().split(b"\0") if e]
    except OSError:
        return "environ"
    bad = [n for n in names if INJECT_ENV.match(n)]
    if bad:
        return "environment: " + ",".join(sorted(bad)[:4])
    try:
        with open(preload, "rb") as f:
            if f.read().strip():
                return "ld.so.preload"
    except FileNotFoundError:
        pass
    except OSError:
        return "ld.so.preload"
    try:
        with open(f"{proc}/{int(pid)}/maps", newline="\n") as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) < 6 or "x" not in parts[1]:
                    continue
                path = parts[5].strip()
                if path.startswith("/") and not path.startswith(CODE_PREFIXES):
                    return "maps: " + path[:120]
    except OSError:
        return "maps"
    return None


_handover_lock = threading.Lock()


def _secret_sets_quiet() -> list:
    from arx.modules import bpflsm
    try:
        return bpflsm.secret_sets()
    except OSError:
        return []


def _who_alive(key: bytes) -> bool:
    """¿Vive el proceso de esa clave de «who» (el mismo pid y el mismo comienzo)?"""
    try:
        tgid, _role, start = struct.unpack("<IIQ", key)
    except struct.error:
        return False
    st = _stat(tgid)
    return bool(st and st[1] == start)


def _set_held_alive(path: str) -> bool:
    """¿Lo sujeta alguien vivo registrado? (leer «who» lo deja el núcleo a todos)"""
    from arx.modules import bpflsm
    try:
        fd = bpflsm.obj_get(os.path.join(path, "who"), bpflsm.BPF_F_RDONLY)
        try:
            keys = bpflsm.map_items(fd, 16, 4, bpflsm.MAX_WHO)
        finally:
            os.close(fd)
    except OSError:
        return False
    for k in keys:
        tgid, _role, start = struct.unpack("<IIQ", k)
        st = _stat(tgid)
        if st and st[1] == start:
            return True
    return False


def _revoked_text(r) -> str:
    """rev-gatepin16 (N1): lo que el gate retiró al dejar de tomar esas semillas (dicho para que se sepa que hubo uso)."""
    if not isinstance(r, dict) or not r:
        return ""
    parts = []
    if r.get("passes"):
        parts.append(tr("{n} pass(es) given with those codes", n=int(r["passes"])))
    if r.get("window") or r.get("modules_window"):
        parts.append(tr("the window they opened"))
    if r.get("permits"):
        parts.append(tr("their permits ({what})", what=", ".join(str(x) for x in r["permits"])[:80]))
    return " " + tr("It took back {what}; what was already done with them is not undone: look at the log of Arx for "
                    "it.", what="; ".join(parts))


def _secrets_way_out() -> str:
    """U1: cómo se sale cuando el gate no toma el fichero de los secretos (otro fichero, o un estado que no se puede
    creer): con las 12 palabras; y quien no las tiene, con otra cuenta que ya volvió."""
    return tr("Way out: each account makes its code again with its 12 recovery words:  sudo arx account recover <name>  "
              "(the first one gives the gate a new file; the codes of the others are left behind until each does the "
              "same). An account that does not have its 12 words: once another account is back, the superadmin (or "
              "an admin above it) removes it and invites it again:  sudo arx account remove <name>  and  sudo arx "
              "account invite <name> --role admin|subadmin ; a superadmin without them: two admins that are back ask "
              "for the role with  sudo arx account claim  (72 h, the superadmin can veto it). If no account has its "
              "12 words, there is no way in without an authenticator: that is on purpose")


def _set_orphan(path: str) -> str | None:
    """De un conjunto sin nadie vivo registrado: «orphan» si no hay fichero de secretos (lo que deja un Arx purgado y
    reinstalado); «unlisted» si hay uno y ese conjunto no lo lista (cambiado sin Arx: no se lee, se espera y se dice).
    None si alguien vivo lo sujeta o si lista el fichero de ahora (se espera el paso, como siempre)."""
    from arx.modules import bpflsm
    try:
        wfd = bpflsm.obj_get(os.path.join(path, "who"), bpflsm.BPF_F_RDONLY)
        try:
            keys = bpflsm.map_items(wfd, 16, 4, bpflsm.MAX_WHO)
        finally:
            os.close(wfd)
    except OSError:
        return None
    for k in keys:
        tgid, _role, start = struct.unpack("<IIQ", k)
        st = _stat(tgid)
        if st and st[1] == start:
            return None                  # alguien vivo lo sujeta
    ident = _totp_ident()
    if ident is None:
        return "orphan"
    try:
        ffd = bpflsm.obj_get(os.path.join(path, "files"), bpflsm.BPF_F_RDONLY)
        try:
            return None if bpflsm.file_listed(ffd, ident[0], ident[1]) else "unlisted"
        finally:
            os.close(ffd)
    except OSError:
        return None


def _try_handover(st: dict) -> str | None:
    """El relevo, si se puede: None si el gate ya tiene los secretos; si no, por qué no. Lab de gatepin (lab13/14): el
    hilo de los secretos y el barrido lo pedían a la vez, y el paso de uno (que quita al gate de «who» para probar)
    dejaba sin registrar al gate que el otro acababa de registrar: de uno en uno."""
    with _handover_lock:
        return _try_handover_locked(st)


def _handover_origins() -> dict:
    """{"tpm_origins": …} para el relevo: lo último que calculó el guardián (kcover, sin lanzar nada aquí). Sin ello (un
    guardián que acaba de arrancar), el gate rehace la lista con lo de su estado en cuanto lo comprueba."""
    from arx.modules import kcover
    got = kcover.tpm_origins_known()
    return {"tpm_origins": got} if got else {}


def _try_handover_locked(st: dict) -> str | None:
    from arx.modules import bpflsm
    if st.get("why") == "tpm" or st.get("totp_wait_why") == "tpm":
        return "tpm"                    # N4 (rev-integra): espera al TPM, no al conjunto: un relevo no lo arregla
    if st.get("why") == "sealed" or st.get("totp_wait_why") == "sealed":
        return "sealed"                 # lo que falta es la llave del TPM: un relevo no lo arregla
    gate = _main_pid("arx-gate.service")
    if gate is None or "arx-gate.service" in _ambiguous or _forged.get("arx-gate.service"):
        return "unverified"
    dropins, execs = unit_foreign("arx-gate.service")
    if dropins or execs:
        return "foreign"
    tampered = _gate_tampered(gate)
    if tampered:
        return tampered
    for path in bpflsm.secret_sets():
        if not _guard_registered(path):
            continue    # sin registrar, el núcleo le niega «who» para escribir, y lo apunta como un intento ajeno
        try:
            who = bpflsm.obj_get(os.path.join(path, "who"))   # para escribir: solo si el guardián está registrado
        except OSError:
            continue
        try:
            if probe_outsider(path):           # revisión gatepin (H1/H2): solo un conjunto que el núcleo guarda
                continue
            # sus sondas no son intentos; y (rev-gatepin15, Q1) lo que el guardián sabe del origen de los paquetes del
            # TPM: el gate lo toma de aquí, no de su estado del disco sin comprobar
            r = hand_set(path, who, gate, extra={"probes": list(_probe_pids), **_handover_origins()})
        except OSError:
            continue
        finally:
            os.close(who)
        if r.get("ok"):
            return None
    held = _relay_holding()
    if held is not None:
        return "relay: " + str(held.get("why") or "waiting")
    return "no-set"


def set_ids(path: str) -> dict:
    """Los ids de los mapas del conjunto (para leerlos basta un descriptor de lectura). tmpleak5: los opcionales
    (SEC_OPTIONAL) solo si están (un conjunto de antes no los lleva)."""
    from arx.modules import bpflsm
    ids = {}
    for name in bpflsm.SEC_MAPS + bpflsm.SEC_OPTIONAL:
        try:
            fd = bpflsm.obj_get(os.path.join(path, name), bpflsm.BPF_F_RDONLY)
        except OSError as e:
            if name in bpflsm.SEC_OPTIONAL and e.errno == errno.ENOENT:
                continue
            raise
        try:
            ids[name] = bpflsm.map_info(fd)["id"]
        finally:
            os.close(fd)
    return ids


def hand_set(path: str, who_fd: int, gate: int, ask=None, extra: dict | None = None) -> dict:
    """Pasar un conjunto al gate (el guardián tras un reinicio del gate, o el relevo tras una actualización), con su
    contrato (RELAY_CONTRACT): primero el gate lo prueba sin estar registrado (secrets_probe: el núcleo le niega
    escribir en su «who» y guarda el fichero de los secretos), después se le registra y lo adopta (secrets_handover:
    ahora el núcleo le da las dos cosas). La respuesta del gate al paso, o {"ok": False, "why": …}."""
    from arx.modules import bpflsm
    ask = ask or ask_gate
    st_g = _stat(gate)
    if not st_g:
        return {"ok": False, "why": "gate"}
    key = bpflsm.who_key(gate, bpflsm.ROLE_GATE, st_g[1])
    held = ask({"op": "secrets_state"}, timeout=5.0) or {}
    if held.get("set") == path and not held.get("totp_wait") and held.get("registered") is not False:
        return {"ok": True, "state": "held"}  # ya lo tiene y lo lee: no se le quita de «who» para probarlo otra vez
    with contextlib.suppress(OSError):
        bpflsm.map_delete(who_fd, key)       # sin registrar, para la prueba
    ids = set_ids(path)
    r = ask({"op": "secrets_probe", "path": path, "contract": RELAY_CONTRACT}, timeout=10.0)
    if not r:
        if held.get("set") == path:
            with contextlib.suppress(OSError):
                bpflsm.map_update(who_fd, key, struct.pack("<I", 1))
        return {"ok": False, "why": "no answer"}
    if not r.get("ok"):
        if held.get("set") == path:          # es el suyo: sin registrar no lo puede leer; se le deja registrado
            with contextlib.suppress(OSError):
                bpflsm.map_update(who_fd, key, struct.pack("<I", 1))
        return {"ok": False, "why": str(r.get("why") or "probe"), "contract": r.get("contract")}
    bpflsm.map_update(who_fd, key, struct.pack("<I", 1))
    got = ask({"op": "secrets_handover", "path": path, "ids": ids, "contract": RELAY_CONTRACT, **(extra or {})},
              timeout=10.0)
    if not got or (not got.get("ok") and got.get("why")):
        with contextlib.suppress(OSError):
            bpflsm.map_delete(who_fd, key)
        return got or {"ok": False, "why": "no answer"}
    return got


def secrets_handover(st: dict) -> list[dict]:
    """En el guardián: el gate espera los secretos (totp_wait). Si es el gate comprobado (único candidato, sin nada
    ajeno en su unidad), se le registra en el conjunto fijado donde está el guardián y se le dice por el socket cuál
    es (ruta e ids de sus mapas). Si no se puede (el guardián no está registrado en ninguno: los dos murieron a la
    fuerza), crítico: hasta reiniciar el servidor nadie lee los secretos."""
    now = time.monotonic()
    first = _gate_seen.setdefault("wait_since", {}).setdefault(st.get("started"), now)
    why = _try_handover(st)
    if why is None:
        _gate_seen["wait_since"].pop(st.get("started"), None)
        return []
    if now - first < HANDOVER_GRACE_S or _gate_seen.get("wait_told") == st.get("started"):
        return []
    _gate_seen["wait_told"] = st.get("started")
    if why == "tpm":
        return [{"sev": "high", "kind": "self_tamper",
                 "detail": tr("Arx's gate cannot open yet the key of the secrets of the accounts' codes: the TPM did not "
                              "answer when it asked (busy or still starting); it asks again every few seconds"),
                 "why": tr("while this lasts nobody can use an Arx account's code. If it goes on, look at who holds the "
                           "TPM:  arx doctor"),
                 "fp_key": f"self_tamper|secrets_tpm|{st.get('started')}"}]
    if why == "sealed":
        return [{"sev": "crit", "kind": "self_tamper",
                 "detail": tr("Arx's gate cannot open the secrets of the accounts' codes: the TPM does not open the key "
                              "they are encrypted with (no TPM support, the TPM not ready yet, or another machine); "
                              "nothing is overwritten"),
                 "why": tr("while this lasts nobody can use an Arx account's code. If the TPM is back, restart the "
                           "gate:  sudo systemctl restart arx-gate. If it is not coming back, each account makes its "
                           "code again with its 12 words:  sudo arx account recover <name>"),
                 "fp_key": f"self_tamper|secrets_sealed|{st.get('started')}"}]
    return [{"sev": "crit", "kind": "self_tamper",
             "detail": tr("Arx's gate cannot read the secrets of the accounts' codes: the kernel keeps them for the gate "
                          "that was running before, and the guardian could not hand them over ({why})", why=why),
             "why": tr("while this lasts nobody can use an Arx account's code. It happens when the gate came back while "
                       "the guardian was not there to vouch for it (stopped, failed or killed), or when the gate may "
                       "carry foreign code. Way out: restart the server (keeps every code), or each account makes its "
                       "code again with its 12 words:  sudo arx account recover <name>  (the codes of the others are "
                       "then left behind)"),
             "fp_key": f"self_tamper|secrets_wait|{st.get('started')}"}]


SECRETS_RELAY_S = 2.0
_relay = {"on": False}


def start_secrets_relay() -> None:
    """En el guardián: un hilo que pregunta cada SECRETS_RELAY_S si el gate espera los secretos y, si es así, hace el
    relevo ya (el barrido, cada 30 s, dejaba el gate sin poder comprobar códigos hasta medio minuto tras reiniciarse).
    Los avisos los sigue dando el barrido."""
    if _relay["on"]:
        return
    _relay["on"] = True

    def loop():
        while _relay["on"]:
            time.sleep(SECRETS_RELAY_S)
            try:
                _secrets_relay_once()
            except Exception as _err:  # noqa: BLE001 - nunca tumba al guardián
                vitals.swallowed("selfprotect.start_secrets_relay.loop", _err)
                pass
    t = threading.Thread(target=loop, name="arx-secrets-relay", daemon=True)
    _relay["thread"] = t
    t.start()


GUARD_REGISTER_WAIT_S = 20.0   # `arx protect on`: lo más que espera a que el gate registre al guardián nuevo
LEAVE_GUARD_WAIT_S = 1.0       # el gate que se va: lo más que espera a ver al guardián recién arrancado


def _guard_in_sets(pid: int, start: int) -> bool | None:
    """¿Está ese guardián en el «who» de algún conjunto fijado? (para leerlo basta un descriptor de lectura). None si
    no hay ningún conjunto: nada que esperar."""
    from arx.modules import bpflsm
    sets = bpflsm.secret_sets()
    if not sets:
        return None
    key = bpflsm.who_key(pid, bpflsm.ROLE_GUARD, start)
    for path in sets:
        try:
            fd = bpflsm.obj_get(os.path.join(path, "who"), bpflsm.BPF_F_RDONLY)
        except OSError:
            continue
        try:
            bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, fd, key, b"\0" * 4)
            return True
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
    return False


PROTECT_ON_CHECK_S = 60.0     # `arx protect on`: lo más que espera a que el gate diga que la tiene puesta


def _gate_off(st: dict) -> bool:
    """¿El gate dice que la autoprotección está apagada? Por su código, no por su texto (va traducido); el de un gate
    de antes que aún no lo da, por su texto en cualquiera de los dos idiomas."""
    if "why_code" in st:
        return st.get("why_code") == "off"
    return i18n.starts(st.get("why"), "off (arx protect on)")


def guard_running() -> bool:
    """¿Corre el guardián (arx.service, según systemd)? Él pasa al gate los secretos de los códigos tras un reinicio."""
    try:
        return _systemd_main("arx.service") is not None
    except Exception as _err:  # noqa: BLE001 - sin poder preguntarlo, como si corriera (no se acusa a nadie)
        vitals.swallowed("selfprotect.guard_running", _err)
        return True


def guard_fix() -> str:
    """La orden que pone en marcha al guardián: con su unidad instalada, arrancarla; sin ella, instalar el servicio."""
    try:
        load = _systemd_show("arx.service", ("LoadState",)).get("LoadState", "")
    except Exception as _err:  # noqa: BLE001 - un consejo nunca rompe la orden que lo da
        vitals.swallowed("selfprotect.guard_fix", _err)
        load = ""
    return "sudo systemctl start arx" if load == "loaded" else "sudo arx service install"


class InForceButNoWindowYet(str):
    """La protección ya está puesta de verdad (en el núcleo); lo que falta es poder abrir una ventana con una cuenta."""


def _protect_in_force(timeout: float = PROTECT_ON_CHECK_S, sleep=time.sleep) -> str | None:
    """`arx protect on`, al final: None cuando el gate dice que la protección está puesta de verdad (cargada en el
    núcleo, si el núcleo la admite) y, con cuentas, que ya tiene sus cuentas y los secretos de sus códigos. Si no, con
    tope, por qué, y la orden que lo arregla."""
    from arx import accounts
    from arx.modules import bpflsm
    try:
        lsm = bool(bpflsm.available()[0])
    except Exception:  # noqa: BLE001
        lsm = False
    t0 = time.monotonic()
    deadline = t0 + timeout
    st: dict = {}
    said = handed = False
    while True:
        st = ask_gate({"op": "status"}, timeout=3.0) or {}
        off = _gate_off(st)
        loaded = bool(st.get("loaded")) or (not lsm and bool(st) and not off)
        held = not st.get("totp_wait") and (not accounts.exist() or bool(st.get("accounts")))
        if st and loaded and held:
            return None
        if st and loaded and not handed and accounts.exist() and not st.get("accounts") and not st.get("word"):
            # el gate de una instalación nueva toma las primeras cuentas que aparecen (lo mismo que al final de  arx
            # setup): se le entregan ahora, sin reiniciar nada
            handed = True
            ask_gate({"op": "adopt_accounts", "word": ""})
            continue
        if time.monotonic() >= deadline:
            break
        if not said:
            said = True
            print(tr("  waiting for Arx's gate to put it in force…"), flush=True)
        sleep(1.0)
    if not st:
        return tr("⚠ Self-protection is in the configuration, but Arx's gate does not answer, so nothing says it is in "
                  "force: {fix}", fix=accounts.gate_fix())
    why = str(st.get("why") or "")
    off = _gate_off(st)
    if not st.get("loaded") and (lsm or off):
        if off and accounts.exist():
            return tr("⚠ Self-protection is in the configuration on disk, but Arx's gate keeps the one an account "
                      "vouched, where it is off: vouch it with an account:  sudo arx protect adopt")
        return tr("⚠ Self-protection is in the configuration, but Arx's gate did not put it in the kernel ({why}): "
                  "look at  sudo arx protect status  and  journalctl -u arx-gate", why=why or "?")
    if (st.get("loaded") or not lsm) and st.get("totp_wait") and not guard_running():
        # el que pasa los secretos al gate es el guardián: sin él, ninguna cuenta puede abrir una ventana; no se calla
        return InForceButNoWindowYet(tr("  window with an account: not yet: Arx's guard is not running, and it is the "
                                        "one that hands the gate the secrets of the codes:  {cmd}", cmd=guard_fix()))
    if (st.get("loaded") or not lsm) and not st.get("totp_wait") and accounts.exist() and not st.get("accounts"):
        # puesta de verdad, pero el gate aún no tiene las CUENTAS (no los secretos): sin ellas, ninguna abre una ventana
        return InForceButNoWindowYet(tr("  window with an account: not yet: Arx's gate does not have the accounts: "
                                        "finish  sudo arx setup  (it hands them over at the end) or restart the "
                                        "machine (the gate takes them when it starts)"))
    if st.get("loaded") or not lsm:
        # puesta de verdad: lo que falta es la ventana de una cuenta (el gate toma aún los secretos de sus códigos)
        return InForceButNoWindowYet(tr("  window with an account: Arx's gate is still taking the secrets of the "
                                        "accounts' codes ({state}, {s} s so far):  sudo arx protect status  says when",
                                        state=str(st.get("totp_wait_why") or "waiting"),
                                        s=int(time.monotonic() - t0)))
    return tr("⚠ Self-protection is on, but Arx's gate is still taking the accounts and the secrets of their codes "
              "({state}): run  sudo arx protect status  in a moment", state=str(st.get("totp_wait_why") or "waiting"))


def _wait_gate_set(timeout: float = GUARD_REGISTER_WAIT_S, sleep=time.sleep) -> bool:
    """`arx protect on` desde apagada: hasta que el gate en marcha tiene su conjunto fijado (lo pone al ver la
    protección puesta), con tope. True si lo tiene o si no lo va a tener (sin gate en marcha, un núcleo sin LSM bpf, o
    la protección del núcleo ya cargada con el conjunto sin fijar)."""
    from arx.modules import bpflsm
    with contextlib.suppress(Exception):
        if not bpflsm.available()[0]:
            return True
    deadline = time.monotonic() + timeout
    while True:
        if not _systemd_main("arx-gate.service"):
            return True
        r = ask_gate({"op": "status"}, timeout=2.0) or {}
        if r.get("secrets_pinned"):
            return True
        if r.get("loaded") and str(r.get("secrets") or "") not in ("", "off", "waiting"):
            return True
        if time.monotonic() >= deadline:
            return False
        sleep(0.5)


def _wait_guard_registered(timeout: float = GUARD_REGISTER_WAIT_S, sleep=time.sleep) -> bool:
    """`arx protect on`, entre reiniciar el guardián y reiniciar el gate: hasta que el gate que sigue en marcha registra
    al guardián nuevo en su conjunto (lo hace en su vuelta, cada pocos segundos), con tope. True si quedó registrado o
    si no hay nada que esperar (sin gate en marcha o sin conjunto)."""
    deadline = time.monotonic() + timeout
    while True:
        if not _systemd_main("arx-gate.service"):
            return True
        guard = _systemd_main("arx.service")
        st = _stat(guard) if guard else None
        if st:
            got = _guard_in_sets(guard, st[1])
            if got is None or got:
                return True
        if time.monotonic() >= deadline:
            return False
        sleep(0.5)


def _secrets_relay_once() -> None:
    """Una vuelta del hilo de los secretos: si el gate espera los secretos o perdió su registro en el conjunto (lab de
    gatepin), el paso ya."""
    st = ask_gate({"op": "secrets_state"}, timeout=2.0) or {}
    if (st.get("totp_wait") or st.get("registered") is False) and st.get("started"):
        _try_handover(st)          # los avisos, del barrido (secrets_handover)
    _refresh_seen(st)


def _refresh_seen(st: dict) -> None:
    """Verificación de c0dbcc0 (baja): el mismo gate (mismo arranque) cambió su huella de cuentas (una cuenta pasó de
    pendiente a activa, un alta adoptada): se apunta ya, no en el barrido siguiente. Si no, una actualización justo
    después comparaba la huella vieja con el gate nuevo y daba «volvió con otras cuentas» (crítico falso)."""
    started, accts = st.get("started"), st.get("accounts")
    if not started or not accts or st.get("totp_wait") or _gate_seen.get("tainted"):
        return
    if _gate_seen.get("started") == started and _gate_seen.get("accounts") != accts:
        _gate_seen["accounts"] = accts
        _save_seen()


_set_holds: dict = {}   # en el guardián (pinguard): {ruta del conjunto: {"dir": fd O_PATH, "links": {nombre: (fd, inodo)}}}
GUARD_SETS_MAX = 4      # conjuntos que el guardián sujeta como mucho (uno por gate; los de antes, hasta descartarlos)


def _guard_registered(path: str) -> bool:
    """¿Está este guardián registrado en el «who» de ese conjunto? (para leerlo basta un descriptor de lectura)"""
    from arx.modules import bpflsm
    st = _stat(os.getpid())
    key = bpflsm.who_key(os.getpid(), bpflsm.ROLE_GUARD, st[1] if st else 0)
    try:
        fd = bpflsm.obj_get(os.path.join(path, "who"), bpflsm.BPF_F_RDONLY)
    except OSError:
        return False
    try:
        bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, fd, key, b"\0" * 4)
        return True
    except OSError:
        return False
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def guardian_hold_sets(st: dict | None) -> None:
    """En cada barrido del guardián: sujeta el directorio de cada conjunto fijado donde está registrado (O_PATH: el
    montaje de bpffs, y con él los pins, sigue aunque lo desmonten por encima) y sus enlaces fijados (si alguien pone
    otra cosa en su sitio, el programa no se suelta): el que declara el gate (secrets_set) siempre, y los demás donde
    está registrado hasta GUARD_SETS_MAX. Un cambio en lo fijado solo se sigue cuando
    el gate dice que tiene ese conjunto con sus programas («kernel») y sin enlaces por reponer (secrets_unheld vacío);
    hasta entonces se sujeta lo de antes. Lo de un conjunto que ya no está se suelta."""
    from arx.modules import bpflsm
    sets = set(bpflsm.secret_sets())
    for path in [p for p in _set_holds if p not in sets]:
        _drop_set_hold(path)
    st = st if isinstance(st, dict) else {}
    gate_name = os.path.basename(str(st.get("secrets_set") or ""))
    follow_name = gate_name if st.get("secrets") == "kernel" and st.get("secrets_unheld") == [] else None
    # primero el del gate (aunque el guardián aún no esté registrado en él: lo registra el gate en su primera vuelta);
    # los demás, solo si está registrado, y hasta el tope
    for path in sorted(sets, key=lambda p: (os.path.basename(p) != gate_name, p)):
        mine = bool(gate_name) and os.path.basename(path) == gate_name
        if path not in _set_holds and not mine and (len(_set_holds) >= GUARD_SETS_MAX or not _guard_registered(path)):
            continue
        h = _set_holds.setdefault(path, {"dir": None, "links": {}})
        if h["dir"] is None:
            h["dir"] = bpflsm.set_dir_fd(path)
        follow = follow_name is not None and follow_name == os.path.basename(path)
        for name in bpflsm.SEC_LINKS:
            pin = os.path.join(path, name)
            try:
                ino = os.stat(pin).st_ino
            except OSError:
                continue
            held = h["links"].get(name)
            if held is not None and (held[1] == ino or not follow):
                continue          # lo mismo, o cambió sin que el gate lo haya repuesto: se sigue sujetando el de antes
            try:
                fd = bpflsm.obj_get(pin)
            except OSError:
                continue
            if held is not None:
                with contextlib.suppress(OSError):
                    os.close(held[0])
            h["links"][name] = (fd, ino)


def _drop_set_hold(path: str) -> None:
    h = _set_holds.pop(path, None) or {}
    for fd in [h.get("dir")] + [v[0] for v in (h.get("links") or {}).values()]:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


TPM_WATCH_S = 1.0           # el vigía del guardián mira las listas de dpkg de los paquetes del TPM cada esto
TPM_OWNERS_EVERY_S = 300.0  # y qué paquetes son cada esto (y en cuanto cambia un ejecutable o la base de dpkg)
TPM_SETTLE_S = 2.0          # con sus listas quietas esto, los orígenes otra vez: lo que dejó la transacción
TPM_SEAL_WAIT_S = 300.0     # el sello del refresco espera esto a la pasada de pkgseal que vaya
TPM_BUSY_MAX_S = 1800.0     # y a que dpkg termine (H6: no se sella a mitad de una transacción), como mucho esto
# fuera del TPM, los paquetes cuyo veredicto (pkgseal.origin) Arx usa en cuanto cambian: kubelet (protect.slice_writer:
# el kubelet de una versión nueva cuenta cuando pkgseal la verifica, y el vigía no la deja esperando al barrido)
WATCH_PKGS = ("kubelet",)


def pkg_watch_mode() -> str | None:
    """Con qué vigila el guardián lo que dpkg cambia: «tpm» (hay TPM: los paquetes de sus ejecutables y los de
    WATCH_PKGS), «pkgs» (sin TPM, en dpkg: los de WATCH_PKGS) o None."""
    from arx.modules import pkgdb, tpmusers
    if any(os.path.exists(d) for d in tpmusers.DEVICES):
        return "tpm"
    return "pkgs" if pkgdb.backend() == "dpkg" else None


def guardian_tpm_watch(stop=None, sleep=time.sleep, tpm: bool = True) -> None:
    """En el guardián (hilo arx-tpm-watch): en cuanto cambia la lista de dpkg de uno de los paquetes de los ejecutables
    que pasan por el TPM (una actualización) o aparece uno nuevo (los dueños se recalculan en cuanto cambia uno de esos
    ejecutables o la base de dpkg), el gate recibe lo que diría apt de ellos y rehace su lista (tpm_refresh), sin esperar
    al barrido ni a pkgseal; con las listas quietas TPM_SETTLE_S, otra vez (lo que dejó la transacción). pkgseal lo sella
    después, en su hilo, cuando dpkg termina. Lo espera `arx protect tpm-sync`, que corre al terminar cada operación de
    dpkg. Lo mismo con los de WATCH_PKGS: su versión nueva (o la primera, al instalarse), sellada en cuanto dpkg
    termina. `tpm`: sin TPM, solo eso (nada que decir al gate)."""
    from arx.modules import pkgdb, provenance, tpmusers
    last, pkgs, pkgs_at, seen, settle, sealer, gate = None, [], -1e9, None, None, None, None
    watched: dict = {}   # las marcas de WATCH_PKGS: solo se miran cuando cambia la base de dpkg, no cada segundo
    while not (stop is not None and stop.is_set()):
        try:
            now_seen = (tpmusers.exe_stats() if tpm else None, pkgdb.generation())
            if now_seen != seen or time.monotonic() - pkgs_at >= TPM_OWNERS_EVERY_S:
                owners = tpmusers.owner_pkgs() if tpm else []
                watched = {p: provenance._pkg_mark(p) for p in WATCH_PKGS if p not in owners}   # None: no instalado
                pkgs = owners + list(watched)
                pkgs_at, seen = time.monotonic(), now_seen
            marks = {p: watched[p] if p in watched else provenance._pkg_mark(p) for p in pkgs}
            now_gate = _sock_print() if tpm else None
            if tpm and now_gate != gate:   # al arrancar y con un gate nuevo (reiniciado): lo de ahora, sin esperar
                gate = now_gate if guardian_tpm_tell() is not None else None
            if last is not None and marks != last:
                if tpm:
                    guardian_tpm_tell()
                    settle = time.monotonic()
                if sealer is None or not sealer.is_alive():
                    sealer = threading.Thread(target=vitals.keep, args=(guardian_tpm_seal,), name="arx-tpm-seal", daemon=True,
                                              **({} if tpm else {"kwargs": {"tell": False}}))
                    sealer.start()
            elif settle is not None and time.monotonic() - settle >= TPM_SETTLE_S:
                settle = None
                guardian_tpm_tell()
            last = marks
        except Exception as _err:  # noqa: BLE001 - un fallo no para al vigía
            vitals.swallowed("selfprotect.guardian_tpm_watch", _err)
        sleep(TPM_WATCH_S)


def _sock_print() -> tuple | None:
    """(inodo, ctime) del socket del gate: otro, un gate nuevo."""
    try:
        st = os.stat(SOCK)
    except OSError:
        return None
    return st.st_ino, st.st_ctime_ns


def guardian_tpm_tell() -> dict | None:
    """Lo que diría apt de los paquetes de los ejecutables del TPM (si la versión instalada la sirve un repositorio
    firmado), al gate, que rehace su lista con eso (tpm_refresh). La respuesta del gate (con lo que comprobó), o None."""
    from arx.modules import tpmusers
    return ask_gate({"op": "tpm_refresh", "tpm_origins": tpmusers.origins()}, timeout=10.0)


def guardian_tpm_seal(sleep=time.sleep, tell: bool = True) -> dict | None:
    """En su hilo (arx-tpm-seal): cuando dpkg termina (como mucho TPM_BUSY_MAX_S), pkgseal sobre lo nuevo (si ya va una
    pasada, espera a que acabe y hace la suya con lo de ahora: TPM_SEAL_WAIT_S) y los orígenes otra vez al gate, que
    juzga con ese sello (`tell`; sin TPM, nada que decirle). La respuesta del gate, o None."""
    from arx.modules import pkgseal
    end = time.monotonic() + TPM_BUSY_MAX_S
    while pkgseal.dpkg_busy() and time.monotonic() < end:
        sleep(1.0)
    pkgseal.update_safely(wait=TPM_SEAL_WAIT_S)
    return guardian_tpm_tell() if tell else None


def guardian_tpm_refresh(sleep=time.sleep) -> dict | None:
    """Los dos pasos seguidos: los orígenes al gate (lo que resuelve el veredicto) y, después, el sello."""
    first = guardian_tpm_tell()
    return guardian_tpm_seal(sleep=sleep) or first


def tpm_sync(timeout: float = 120.0, sleep=time.sleep) -> str:
    """`arx protect tpm-sync` (al terminar cada operación de dpkg): espera a que el gate tenga en su lista del TPM los
    ejecutables de ahora, juzgados ahora (tpm_check: dpkg ya escribió los ficheros y sus resúmenes): los inodos que
    comprobó son los que hay y ninguna ruta espera veredicto. «ok», «none» (sin TPM o sin gate que lo guarde) o
    «timeout»."""
    from arx.modules import tpmusers
    if not any(os.path.exists(d) for d in tpmusers.DEVICES):
        return "none"
    end = time.monotonic() + timeout
    while True:
        st = ask_gate({"op": "tpm_check"}, timeout=10.0)
        if isinstance(st, dict) and not isinstance(st.get("tpm"), dict):
            st = ask_gate({"op": "status"}, timeout=5.0)   # un gate de antes de tpm_check
        tpm = (st or {}).get("tpm") or {}
        if not st or not tpm.get("guarded"):
            return "none"
        checked = tpm.get("checked") or {}
        now = {p: list(v) for p, v in tpmusers.exe_inodes().items()}
        if checked.get("inodes") == now and not checked.get("waiting"):
            return "ok"
        if time.monotonic() >= end:
            return "timeout"
        sleep(0.5)


def guardian_leave_secrets(why: str | None = None) -> None:
    """En el guardián, al irse por una salida aceptada (StopPolicy): fuera su registro de cada conjunto fijado y, si
    no queda nadie registrado, vacante (el siguiente gate crea uno nuevo).
    0.1.2 (gatepin, relevo): en una transacción del paquete («package») ningún conjunto suyo se queda vacante: antes de
    irse, el guardián deja registrado el relevo del gate (gaterelay), con su código ya en memoria, en TODOS los
    conjuntos donde está registrado y que se quedarían sin nadie (revisión H2), y solo en los que el núcleo guarda de
    verdad (probe_outsider: lo que tenga esa forma y no lo pase es un hallazgo, no un candidato). Si el relevo no se
    puede dejar, el backend fijado de esos conjuntos deja de negar antes de que el guardián se vaya y se dice por qué."""
    from arx.modules import bpflsm
    st = _stat(os.getpid())
    mine = bpflsm.who_key(os.getpid(), bpflsm.ROLE_GUARD, st[1] if st else 0)
    held: list[tuple[str, int, int]] = []
    for path in bpflsm.secret_sets():
        if not _guard_registered(path):
            continue    # donde no está registrado no tiene registro que dejar (y pedirlo para escribir se apunta)
        # los dos descriptores ANTES de borrar su registro: después ya no es nadie y el núcleo no se los da (lab de
        # totp-gate, paso 7: quedaba `who` vacío y el conjunto ocupado, y el gate nuevo esperaba para siempre)
        try:
            who = bpflsm.obj_get(os.path.join(path, "who"))
        except OSError:
            continue
        try:
            occ = bpflsm.obj_get(os.path.join(path, "occupied"))
        except OSError:
            os.close(who)
            continue
        held.append((path, who, occ))
    try:
        relay: dict[str, int] = {}
        if why == "package":
            skip = _relay_unwanted()
            for path, who, _occ in held:
                fake = probe_outsider(path)
                if fake:
                    _set_not_arx_seen(path, fake)
                    continue
                try:
                    others = [k for k in bpflsm.map_items(who, 16, 4, bpflsm.MAX_WHO) if k != mine and _who_alive(k)]
                except OSError:
                    others = []
                if others:
                    continue        # alguien más VIVO sigue registrado: no se queda vacante
                # (uno muerto no sujeta nada: un gate que salió sin dejar su registro, por el tope de la parada, dejaba
                # el conjunto sin relevo y el gate nuevo de la actualización esperando hasta reiniciar)
                if skip in ("removal", "downgrade"):
                    _release_gate_backend(path)      # con permiso: nada que sujetar para un gate que no lo tomaría
                else:
                    relay[path] = who
            if relay:
                fail = skip or _start_relay(relay)
                if fail is not None:
                    for path in relay:
                        _release_gate_backend(path)
                    _relay_failed(sorted(relay), fail)
        for path, who, occ in held:
            try:
                bpflsm.map_delete(who, mine)
                if not bpflsm.map_items(who, 16, 4, bpflsm.MAX_WHO):
                    bpflsm.map_delete(occ, struct.pack("<I", 0))
            except OSError:
                pass
    finally:
        for _path, who, occ in held:
            os.close(who)
            os.close(occ)


def _relay_unwanted() -> str | None:
    """El relevo es para una versión de Arx que lo toma (la misma o una mayor). Quitar Arx o bajar de versión (con
    permiso: el gate ya quitó lo fijado) no lo llevan; lo que no se puede leer, tampoco (y se dice)."""
    try:
        from arx.modules import upgrade_permit as up
        targets = up.transaction_packages(strict=True)
    except Exception as e:  # noqa: BLE001
        return f"transaction: {type(e).__name__}"
    if not targets:
        return "removal"
    if any(up.is_downgrade(v) for _p, v in targets):
        return "downgrade"
    return None


def _set_not_arx_seen(path: str, why: str) -> None:
    """Un directorio con forma de conjunto que el núcleo no guarda: lo dice el guardián en su barrido."""
    from arx.modules import gaterelay
    st = gaterelay.read_state(gaterelay.FAKE_STATE)
    st[os.path.basename(path)] = {"why": why, "at": time.time()}
    gaterelay.write_state(st, gaterelay.FAKE_STATE)


def _ar_member(path: str, prefix: str, limit: int = 512 * 1024 * 1024) -> tuple[str, bytes] | None:
    """(nombre, bytes) del primer miembro de un .deb (formato ar) cuyo nombre empieza por `prefix`."""
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            return None
        while True:
            hdr = f.read(60)
            if len(hdr) < 60:
                return None
            name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
            size = int(hdr[48:58].decode("ascii").strip() or "0")
            if name.startswith(prefix):
                return (name, f.read(min(size, limit))) if size <= limit else None
            f.seek(size + (size & 1), os.SEEK_CUR)


_ACCEPTED: dict = {"snaps": [], "at": float("-inf")}
ACCEPTED_FRESH_S = 600.0


def accepted_pyz_digest() -> tuple[str, str] | str:
    """Revisión gatepin (M3): (algoritmo, resumen) del arx.pyz que trae el paquete que el guardián aceptó para
    apartarse (el de esta transacción, el mismo que comprobó StopPolicy: up.check, con su firma si la hay), sacado del
    propio paquete; o por qué no se sabe. El relevo compara con él el .pyz instalado (calculado por él mismo).
    Revisión N4: de la MISMA copia (una sola lectura) cuya firma se comprobó, no de una segunda lectura por ruta; con dos
    paquetes de Arx distintos en la transacción, no se sabe cuál (sin prueba: el relevo sujeta)."""
    import hashlib
    import io
    import tarfile

    from arx.modules import service
    if time.monotonic() - _ACCEPTED["at"] > ACCEPTED_FRESH_S:
        return "the package that was accepted is not known"
    snaps = list(_ACCEPTED["snaps"])
    if not snaps or any(x is None for x in snaps):
        return "the package that was accepted is not known"
    if len({x.sha256 for x in snaps}) > 1:
        return "more than one Arx package in the transaction"
    path, kind = snaps[0].path, snaps[0].kind
    try:
        if kind == "rpm":
            from arx.modules import rpmdb
            h = rpmdb.rpm_file_header(path)
            for f in h.files():
                if f.path == service.PACKAGED_PYZ and f.digest:
                    return h.digest_algo(), f.digest
            return "the package does not carry the program"
        got = _ar_member(path, "data.tar")
        if got is None:
            return "the package has no data"
        name, raw = got
        if name.endswith(".xz"):
            import lzma
            raw = lzma.decompress(raw)
        elif name.endswith(".gz"):
            import gzip
            raw = gzip.decompress(raw)
        elif name.endswith(".zst"):
            from arx import zstd
            raw = zstd.decompress(raw)
        with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
            for m in tf:
                if m.isfile() and m.name.lstrip("./") == service.PACKAGED_PYZ.lstrip("/"):
                    fobj = tf.extractfile(m)
                    return "sha256", hashlib.sha256(fobj.read() if fobj else b"").hexdigest()
        return "the package does not carry the program"
    except Exception as e:  # noqa: BLE001
        return f"package: {type(e).__name__}: {str(e)[:80]}"


def _same_start(g: dict, pid) -> bool:
    """¿Es `pid` el mismo proceso que recibió el pase `g` (el arranque que se anotó con él)? Un número de proceso se
    reutiliza: solo el pid no basta. El arranque de ahora tiene que ser el anotado: un proceso vivo que pregunta por el
    socket tiene siempre el suyo en /proc, así que un pase anotado sin arranque no vale para ninguno (solo donde no hay
    tabla de procesos que leer, como en las pruebas fuera de Linux, los dos son desconocidos)."""
    return (_stat(pid) or (None, None))[1] == g.get("start")


def _start_relay(relay: dict) -> str | None:
    """Lanza el relevo (systemd-run: su unidad, fuera del cgroup del guardián, que systemd está parando), espera a que
    conteste READY con todo cargado, lo comprueba (el proceso principal de su unidad, el programa de Arx con «relay»,
    en su cgroup), lo registra en cada conjunto de `relay` ({ruta: descriptor de su «who»}) y espera a que diga que los
    sujeta. Le pasa el resumen del .pyz del paquete aceptado (M3). Su unidad, como la del gate, fuera de la transacción
    del apagado (M4: DefaultDependencies=no; se va solo al final, cuando PID 1 ya es systemd-shutdown). None si quedó;
    si no, por qué (y nada suyo queda registrado)."""
    import shlex

    from arx.modules import bpflsm, gate, gaterelay
    cmd = gate._main_exec()
    if not cmd:
        return "exec"
    digest = accepted_pyz_digest()
    spec = f"{digest[0]}:{digest[1]}" if isinstance(digest, tuple) else "none:" + digest.replace(" ", "_")[:120]
    with contextlib.suppress(OSError):
        os.unlink(gaterelay.STATE)
    sets = [a for p in sorted(relay) for a in ("--set", p)]
    try:
        r = runcmd.run(["systemd-run", f"--unit={gaterelay.UNIT}", "--service-type=notify", "--collect", "--quiet",
                        "-p", "NotifyAccess=main", "-p", "TimeoutStartSec=30", "-p", "OOMScoreAdjust=-1000",
                        # como el guardián: `systemctl stop` se niega y una parada no acaba en SIGKILL (decide él)
                        "-p", "RefuseManualStop=yes", "-p", "SendSIGKILL=no", "-p", "TimeoutStopSec=15",
                        # como el gate: fuera de la transacción del apagado (revisión M4)
                        "-p", "DefaultDependencies=no", "-p", "After=local-fs.target sysinit.target",
                        "-p", "CPUWeight=10000", "-p", "Nice=-10", f"--slice={ARX_SLICE}",
                        # como el gate: sin volcado de memoria y con toda su memoria fuera del swap (los secretos)
                        "-p", "LimitCORE=0", "-p", "LimitMEMLOCK=infinity",
                        "--description=Arx gate relay (package update)", "--",
                        *shlex.split(cmd), "gate", "relay", *sets, "--pyz-digest", spec,
                        *(["--probe-pids", ",".join(str(x) for x in _probe_pids)] if _probe_pids else [])],
                       capture_output=True, text=True, timeout=gaterelay.CREATE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"systemd-run: {type(e).__name__}"
    if r.returncode != 0:
        return f"systemd-run: {(r.stderr or r.stdout or '').strip()[:160]}"
    pid = _systemd_main(gaterelay.UNIT)
    st = _stat(pid) if pid else None
    argv = _arx_argv(pid) if pid else None
    if not pid or not st or not argv or not arxprog.is_relay(argv) or arxprog.why_not(pid) is not None \
            or _proc_cgroup(pid) != _unit_cgroup(gaterelay.UNIT):
        _stop_relay()
        return "unverified"
    key = bpflsm.who_key(pid, bpflsm.ROLE_RELAY, st[1])
    for who_fd in relay.values():
        bpflsm.map_update(who_fd, key, struct.pack("<I", 1))
    end = time.monotonic() + 15.0
    got: dict = {}
    while time.monotonic() < end:
        got = gaterelay.read_state()
        if got.get("pid") == pid and got.get("phase") == "holding":
            return None
        if got.get("pid") == pid and got.get("phase") == "failed":
            break
        time.sleep(0.1)
    for who_fd in relay.values():
        with contextlib.suppress(OSError):
            bpflsm.map_delete(who_fd, key)
    _stop_relay()
    return f"did not hold ({got.get('why') or 'no answer'})"


def _stop_relay() -> None:
    from arx.modules import gaterelay
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        runcmd.run(["systemctl", "kill", "-s", "KILL", gaterelay.UNIT], capture_output=True, timeout=10)


def _release_gate_backend(path: str) -> None:
    """Sin relevo: el backend fijado deja de negar ya (un latido «en el futuro»; el guardián, registrado, pide el mapa
    del latido para escribir)."""
    from arx.modules import bpflsm
    fd = bpflsm.gate_map_fd(path, b"arx_gate_hb", 0) if os.path.exists(os.path.join(path, "g_link")) else None
    if fd is None:
        return
    try:
        bpflsm.map_update(fd, struct.pack("<I", 0), struct.pack("<Q", bpflsm.BEAT_RELEASED))
    except OSError:
        pass
    finally:
        os.close(fd)


def _relay_failed(paths, why: str) -> None:
    from arx.modules import gaterelay
    paths = [paths] if isinstance(paths, str) else list(paths)
    gaterelay.write_state({"phase": "failed", "why": why, "sets": paths, "at": time.time(), "since": time.time()})
    print(tr("⚠ guardian: Arx's relay for the update could not start ({why}); the kernel lets go of the gate's "
             "protection until the new gate starts", why=why), flush=True)


def release_relay(wait: float = 10.0) -> None:
    """Al quitar Arx: el relevo que siguiera esperando se va (decide como el guardián: con el permiso de retirada, la
    ventana de una cuenta o la protección apagada), y los conjuntos que quedan vacantes se descartan."""
    from arx.modules import bpflsm, gaterelay
    held = _relay_holding()
    if held is not None:
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            runcmd.run(["systemctl", "kill", "-s", "TERM", gaterelay.UNIT], capture_output=True, timeout=10)
        end = time.monotonic() + wait
        while time.monotonic() < end and _relay_holding() is not None:
            time.sleep(0.2)
    for path in bpflsm.secret_sets():
        if not _set_occupied(path):
            with contextlib.suppress(OSError):
                bpflsm.discard_set(path)
    from arx.modules import sysctlguard
    with contextlib.suppress(OSError):
        sysctlguard.sweep()


RELAY_CONTRACT = 1              # lo que el relevo y el gate se dicen (secrets_probe y secrets_handover, con sus campos)
RELAY_CONTRACTS = (1,)          # lo que este gate entiende de un relevo (uno de otra versión lo comprueba al preguntar)
PROBE_VALID_S = 30.0            # lo probado por el gate (secrets_probe) vale para el paso que viene enseguida
_PROBE_CACHE_S = 60.0
_probe_cache = memo.Memo(ttl=_PROBE_CACHE_S, retry=2.0, retry_max=30.0, size=64)   # (conjunto, «who») → veredicto


def _set_name_ok(path: str) -> bool:
    from arx.modules import bpflsm
    name = os.path.basename(str(path or ""))
    return name.startswith(bpflsm.PIN_PREFIX) and name[len(bpflsm.PIN_PREFIX):].isdigit()


def set_not_arx(path: str, registered: bool) -> str | None:
    """Revisión gatepin (H1/H2): ¿se comporta `path` como un conjunto de Arx, comprobado por el núcleo desde este
    proceso? Sin registrar (registered=False): escribir en su «who» se niega; registrado: se da. Y si hay fichero de
    secretos, el conjunto lo lista y abrirlo se niega sin registrar y se da registrado (solo un conjunto de verdad lo
    guarda: lo que dice de sí mismo un directorio con mapas de esa forma no cuenta). None si se comporta así; si no,
    por qué."""
    from arx.modules import bpflsm
    if not _set_name_ok(path):
        return "name"
    try:
        os.close(bpflsm.obj_get(os.path.join(path, "who")))
        writable = True
    except OSError as e:
        if getattr(e, "errno", None) != errno.EPERM:
            return f"who: {getattr(e, 'errno', '?')}"
        writable = False
    if writable != registered:
        return "gives its maps to who is not registered" if writable else "does not give its maps to who is registered"
    present = _guarded_idents()
    if not present:
        return None
    try:
        ffd = bpflsm.obj_get(os.path.join(path, "files"), bpflsm.BPF_F_RDONLY)
    except OSError:
        return "files"
    try:
        guarded = [p for p, i in present if bpflsm.file_listed(ffd, i[0], i[1])]
    except OSError:
        return "files"
    finally:
        os.close(ffd)
    # rev-gatepin14 (U2): lo que guarda puede ser el fichero de los secretos o tpm-auth.key: con uno que el conjunto no
    # lista (otro, puesto con todo parado), el que sí lista prueba que es de Arx, y el relevo lo pasa (así el gate
    # comprueba su estado y dice que ese fichero no es el suyo)
    if not guarded:
        return "does not guard the secrets file"
    for p in guarded:
        try:
            os.close(os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)))
            opened = True
        except OSError as e:
            if getattr(e, "errno", None) not in (errno.EPERM, errno.EACCES):
                return f"secrets file: {getattr(e, 'errno', '?')}"
            opened = False
        if opened != registered:
            return "the secrets file opens without being registered" if opened else \
                "the secrets file does not open while registered"
    return None


def _guarded_idents() -> list[tuple[str, tuple[int, int]]]:
    """[(ruta, (dispositivo, inodo))] de lo que hay de lo que el conjunto guarda: el fichero de los secretos y
    tpm-auth.key (rev-gatepin14, U2)."""
    from arx import tpmseal
    out = []
    for p in (_totp_path(), tpmseal.auth_path()):
        ident = _path_ident(p)
        if ident is not None:
            out.append((str(p), ident))
    return out


def _path_ident(path) -> tuple[int, int] | None:
    """(dispositivo del superbloque, inodo) de una ruta, con O_PATH (sin abrirla ni pasar por file_open)."""
    from arx.modules import bpflsm
    try:
        fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        return bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino
    except OSError:
        return None
    finally:
        os.close(fd)


_probe_pids: list[int] = []
_PROBE_CHILD = (
    "import ctypes,os,struct,sys\n"
    "print(os.getpid(),flush=True)\n"
    "nr,path=int(sys.argv[1]),sys.argv[2].encode()\n"
    "libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long\n"
    "p=ctypes.create_string_buffer(path)\n"
    "a=ctypes.create_string_buffer(struct.pack('<QII',ctypes.addressof(p),0,0)+bytes(112))\n"
    "r=libc.syscall(ctypes.c_long(nr),ctypes.c_int(7),a,ctypes.c_uint(128))\n"
    "sys.exit(0 if r>=0 else min(ctypes.get_errno() or 255,255))\n")


def probe_outsider(path: str) -> str | None:
    """En el guardián (registrado, así que no puede probarlo él): un hijo suyo, que no está registrado, pide escribir en
    el «who» del conjunto. Uno de Arx se lo niega (EPERM). Y si hay fichero de secretos, el conjunto lo lista. None si
    pasa; si no, por qué. Se recuerda un minuto por conjunto (el «who» de ahora)."""
    import platform

    from arx.modules import bpflsm
    if not _set_name_ok(path):
        return "name"
    try:
        who_ino = os.stat(os.path.join(path, "who")).st_ino
    except OSError:
        return "who"

    def probe():
        sure = True
        nr = bpflsm.SYS_BPF.get(platform.machine())
        why = None
        if nr is None:
            why = "bpf"
        else:
            try:
                r = runcmd.run([sys.executable, "-I", "-S", "-c", _PROBE_CHILD, str(nr), os.path.join(path, "who")],
                               capture_output=True, timeout=10)
                rc = r.returncode
                out = r.stdout if isinstance(r.stdout, (bytes, str)) else b""
                child = (out.encode() if isinstance(out, str) else out).split()[:1]
                if child and child[0].isdigit():
                    _probe_pids[:] = (_probe_pids + [int(child[0])])[-32:]   # el relevo se los pasa al gate
            except (OSError, subprocess.TimeoutExpired):
                rc, sure = None, False
            if rc == 0:
                why = "gives its maps to who is not registered"
            elif rc != errno.EPERM:
                why = f"probe: {rc}"
        if why is None:
            idents = [i for _p, i in _guarded_idents()]
            if idents:
                try:
                    ffd = bpflsm.obj_get(os.path.join(path, "files"), bpflsm.BPF_F_RDONLY)
                    try:
                        # rev-gatepin14 (U2): el fichero de los secretos o tpm-auth.key (ver set_not_arx)
                        if not any(bpflsm.file_listed(ffd, i[0], i[1]) for i in idents):
                            why = "does not guard the secrets file"
                    finally:
                        os.close(ffd)
                except OSError:
                    why, sure = "files", False
        return why if sure else memo.Partial(why)    # sin respuesta del hijo o sin leer «files»: no se recuerda
    return _probe_cache.get((path, who_ino), probe, None)


def relay_sender(pid, path: str) -> bool:
    """¿Quien pide al gate que adopte el conjunto es el relevo? (revisión gatepin, H1): el proceso principal de su
    unidad según systemd, con el programa de Arx y «relay» en sus argumentos, y registrado como relevo en el «who» de
    ese conjunto. Estar en su cgroup no basta (cualquiera crea una unidad con ese nombre: lo que se comprueba después es
    el conjunto, con secrets_probe)."""
    from arx.modules import bpflsm
    if pid is None or not _set_name_ok(path):
        return False
    if _systemd_main(RELAY_UNIT) != pid:
        _unit_wake.set()          # en el gate, la caché de unidades lo mira ya (el relevo vuelve a preguntar enseguida)
        return False
    argv = _arx_argv(pid)
    if not argv or not arxprog.is_relay(argv):
        return False
    why = arxprog.why_not(pid, defer=_unit_cache["on"])
    if why is not None:
        refresh_soon()            # su intérprete se comprueba en el hilo de las unidades: el relevo vuelve a preguntar
        return False
    st = _stat(pid)
    if not st:
        return False
    try:
        fd = bpflsm.obj_get(os.path.join(bpflsm.pin_root(), os.path.basename(path), "who"), bpflsm.BPF_F_RDONLY)
    except OSError:
        return False
    try:
        return bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, fd, bpflsm.who_key(pid, bpflsm.ROLE_RELAY, st[1]),
                            b"\0" * 4) is not None and _peer_ok(pid)     # V1 (peerid): y es él quien habla
    except OSError:
        return False
    finally:
        os.close(fd)


def _relay_holding() -> dict | None:
    """El estado del relevo si sigue vivo sujetando un conjunto; None si no."""
    from arx.modules import gaterelay
    s = gaterelay.read_state()
    if s.get("phase") not in ("holding", "handing"):
        return None
    st = _stat(s.get("pid") or 0)
    return s if st and st[1] == s.get("start") else None


def _relay_still_registered(s: dict) -> bool:
    """¿Sigue el relevo de ese estado en «who» de su conjunto? (si el gate nuevo lo adoptó, ya no: lo quitó él)."""
    from arx.modules import bpflsm
    name = os.path.basename(str(s.get("set") or ""))
    if not name.startswith(bpflsm.PIN_PREFIX):
        return False
    try:
        fd = bpflsm.obj_get(os.path.join(bpflsm.pin_root(), name, "who"), bpflsm.BPF_F_RDONLY)
    except OSError:
        return False
    try:
        key = bpflsm.who_key(int(s.get("pid") or 0), bpflsm.ROLE_RELAY, int(s.get("start") or 0))
        return bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, fd, key, b"\0" * 4) is not None
    except (OSError, ValueError, TypeError):
        return False
    finally:
        os.close(fd)


RELAY_STALE_S = 120.0     # el relevo late cada segundo (POLL_S): sin escribir su estado en este tiempo, no late


def dead_relays() -> list[tuple[str, int]]:
    """Revisión gatepin (L6): las entradas de rol relevo cuyo proceso ya no existe, sacadas de «who» de cada conjunto
    (no del fichero de estado, que root puede borrar): [(conjunto, pid)]."""
    from arx.modules import bpflsm
    out = []
    for path in bpflsm.secret_sets():
        try:
            fd = bpflsm.obj_get(os.path.join(path, "who"), bpflsm.BPF_F_RDONLY)
        except OSError:
            continue
        try:
            keys = bpflsm.map_items(fd, 16, 4, bpflsm.MAX_WHO)
        except OSError:
            keys = {}
        finally:
            os.close(fd)
        for k in keys:
            tgid, role, start = struct.unpack("<IIQ", k)
            if role == bpflsm.ROLE_RELAY:
                st = _stat(tgid)
                if not st or st[1] != start:
                    out.append((path, tgid))
    return out


def relay_findings() -> list[dict]:
    """En cada barrido del guardián: el relevo de una actualización que no pudo quedarse (alto), que se fue sin pasar el
    conjunto (alto), al que mataron con el conjunto todavía suyo (crítico, de «who»), que no tiene la guarda del núcleo
    (alto), que no tiene con qué comprobar al gate nuevo o lleva más de RELAY_LATE_S sin uno comprobado (crítico), y
    los directorios con forma de conjunto que el núcleo no guarda (alto)."""
    from arx.modules import gaterelay
    out = []
    s = gaterelay.read_state()
    phase, since = s.get("phase"), int(float(s.get("since") or s.get("at") or 0))
    for path, pid in dead_relays():
        if phase == "stalled" and pid == s.get("pid"):
            continue   # lo dice abajo, con su motivo
        out.append({"sev": "crit", "kind": "self_tamper",
                    "detail": tr("Arx's relay ({pid}) is gone while it still held {set}: the protection of the update "
                                 "was not handed to the new gate", pid=pid, set=os.path.basename(path)),
                    "why": tr("until the server restarts, the codes of the accounts cannot be checked: restart the "
                              "server (keeps every code), or each account makes its code again with its 12 words:  "
                              "sudo arx account recover <name>"),
                    "fp_key": f"self_tamper|relay_killed|{os.path.basename(path)}|{pid}"})
    for name, info in sorted(gaterelay.read_state(gaterelay.FAKE_STATE).items()):
        out.append({"sev": "high", "kind": "self_tamper",
                    "detail": tr("{set} looks like a set of Arx's self-protection but the kernel does not guard it "
                                 "({why}): Arx does not use it", set=name, why=(info or {}).get("why") or "?"),
                    "why": tr("only Arx creates those sets; look at who made it:  ls -l /sys/fs/bpf"),
                    "fp_key": f"self_tamper|set_not_arx|{name}"})
    if phase == "failed":
        out.append({"sev": "high", "kind": "self_tamper",
                    "detail": tr("Arx was updated without its relay ({why}): during the update the kernel did not "
                                 "keep the gate's protection", why=s.get("why") or "?"),
                    "why": tr("the relay keeps Arx's protection while the package changes; look at:  journalctl -u "
                              "arx -u arx-gate-relay"),
                    "fp_key": f"self_tamper|relay_failed|{since}"})
    elif phase == "stalled":
        out.append({"sev": "crit", "kind": "self_tamper",
                    "detail": tr("Arx's relay stopped advancing during an update ({why}) and left in order: the kernel "
                                 "let go of the gate's protection; the secrets of the codes stay guarded",
                                 why=s.get("why") or "?"),
                    "why": tr("until the server restarts, the codes of the accounts cannot be checked: restart the "
                              "server (keeps every code), or each account makes its code again with its 12 words:  "
                              "sudo arx account recover <name>. Look at:  journalctl -u arx-gate-relay"),
                    "fp_key": f"self_tamper|relay_stalled|{since}"})
    elif phase == "left" and s.get("why") not in ("remove",):
        out.append({"sev": "high", "kind": "self_tamper",
                    "detail": tr("Arx's relay left during an update without handing the protection over to the new "
                                 "gate ({why})", why=s.get("why") or "?"),
                    "why": tr("the kernel let go of the gate's protection then; it is back when the gate takes its "
                              "set. Look at:  journalctl -u arx-gate-relay"),
                    "fp_key": f"self_tamper|relay_left|{since}"})
    if phase in ("holding", "handing"):
        beat = float(s.get("beat") or s.get("held") or 0)
        if beat and time.time() - beat > RELAY_STALE_S:
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's relay holds the protection of the update but has not beaten for {s} s",
                                     s=int(time.time() - beat)),
                        "why": tr("without its beat the kernel lets go of the gate's protection; look at:  journalctl "
                                  "-u arx-gate-relay"),
                        "fp_key": f"self_tamper|relay_stale|{since}"})
        if s.get("unguarded"):
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("this kernel does not take the kernel guard of Arx's relay (task_kill, ptrace)"),
                        "why": tr("Arx watches the relay from its set and says so if it is gone"),
                        "fp_key": f"self_tamper|relay_unguarded|{since}"})
        alarms = set(s.get("alarms") or [])
        if "proof" in alarms:
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("Arx's relay does not hand the protection to the gate that started after the "
                                     "update: {why}", why=s.get("why") or "?"),
                        "why": tr("the relay keeps holding it. An account can open the window or give the permit to "
                                  "remove Arx: the relay answers them (the gate it did not accept sends them there)"),
                        "fp_key": f"self_tamper|relay_proof|{since}"})
        if s.get("late"):
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the gate did not come back after Arx's update ({why}); Arx's relay keeps the "
                                     "protection in the kernel meanwhile", why=s.get("why") or tr("no gate")),
                        "why": tr("the relay hands everything over as soon as a verified gate starts. Meanwhile an "
                                  "account can open the window or give the permit to remove Arx. Look at:  journalctl "
                                  "-u arx-gate -u arx-gate-relay"),
                        "fp_key": f"self_tamper|relay_late|{since}"})
    return out


def _tell_distrust(st: dict) -> None:
    """Le dice a ESTE gate (una vez por arranque suyo, hasta que lo tome) que el guardián ya no se fía de él y de qué
    cuentas se fiaba antes (verificación final N2)."""
    if _gate_seen.get("told") == st.get("started"):
        return
    r = ask_gate({"op": "distrust", "vouchers": _gate_seen.get("vouchers")}) or {}
    if r.get("distrust"):
        _gate_seen["told"] = st.get("started")


def _permitted_return(st: dict) -> bool:
    """B1: el gate que contesta arrancó tomando el disco porque el de antes se fue por una bajada o una retirada con el
    permiso de una cuenta, usado por la transacción del gestor de paquetes (lo selló él al irse, en su estado)."""
    r = st.get("resealed")
    return isinstance(r, dict) and r.get("what") in ("downgrade", "remove") and r.get("left") is True


def _permitted_return_finding(st: dict) -> dict:
    r = st.get("resealed") or {}
    names = ", ".join(str(n) for n in (r.get("changed") or [])[:32])
    return {"sev": "info", "kind": "self_accounts",
            "detail": (tr("Arx's gate came back after another version or a removal authorized with an account's "
                          "permit, and took the Arx accounts from /etc/arx; changed: {names}", names=names) if names else
                       tr("Arx's gate came back after another version or a removal authorized with an account's "
                          "permit, and took the Arx accounts from /etc/arx; none changed")),
            "why": tr("the other version could change them. If one of them is not yours, remove it:  sudo arx account "
                      "remove <name>"),
            "fp_key": f"self_accounts|permitted_return|{st.get('started')}"}


def _restart_finding(st: dict) -> dict:
    return {"sev": "crit", "kind": "self_tamper",
            "detail": tr("Arx's gate was restarted and came back with different Arx accounts than it held (it takes "
                         "them from /etc/arx when it starts)"),
            "why": tr("the gate takes accounts only through Arx. If you restarted it after recreating the "
                      "accounts, this is that."),
            "fp_key": f"self_tamper|gate_accounts|{st.get('accounts')}"}


def gate_trusted(st: dict) -> bool:
    """¿Vale una ventana abierta por este gate? Solo si es el que el guardián ha ido siguiendo (mismo arranque), o uno
    reiniciado con las mismas cuentas. Revisión 0.1.2 (S3): antes se aceptaba la huella del disco de ahora."""
    if _gate_seen.get("tainted"):
        return False
    started, acc = _gate_seen.get("started"), _gate_seen.get("accounts")
    if started is None:
        saved = _load_seen()
        if saved is None:
            return True            # nunca lo vio: el primer barrido avisa de qué cuentas tomó
        started, acc = saved.get("started"), saved.get("accounts")
    return st.get("started") == started or st.get("accounts") == acc


def _unsaved_paths() -> tuple:
    """P5: dónde deja el gate la marca de que no pudo guardar sus contadores: (/run/arx, junto al estado). La de /run
    (tmpfs) sobrevive a un reinicio del gate, no depende del disco lleno y lleva desde cuándo y por qué; la de junto al
    estado va vacía (sin sitio para datos suele caber igual) y sobrevive también a un reinicio del sistema."""
    out = []
    for where in (config.run_dir, config.state_dir):
        try:
            d = where()
        except (OSError, SystemExit):
            d = None
        out.append(None if d is None else os.path.join(str(d), AUTH_UNSAVED))
    return tuple(out)


def _unsaved_mark(info: dict) -> bool:
    """Deja la marca donde se pueda. True si quedó alguna. La de /run, entera o nada (temporal y rename): lleva el estado
    (tmpleak4) y una a medias no se cree; si no se puede escribir, se quita la de antes, que ya no está al día."""
    run, state = _unsaved_paths()
    done = False
    if run is not None:
        try:
            os.makedirs(os.path.dirname(run), mode=0o700, exist_ok=True)
            config.write_file(run, json.dumps(info, default=str))
            done = True
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(run)
    if state is not None:
        try:
            fd = os.open(state, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                         0o600)
            os.close(fd)
            done = True
        except OSError:
            pass
    return done


SK_MARGIN = 10000          # R3 de rev-tmpleak4: lo que una llave puede haber firmado de más sin guardarse (un episodio)
STREAK_MAX = 64            # una racha de fallos más larga ya no alarga la espera (throttle.CAP_S)


def _merge_max(auth: dict, d: dict, known: set, now: float | None = None, ids: set | None = None, seen=None) -> None:
    """tmpleak4: lo de `d` en `auth`, de cada contador el mayor: el de códigos de cada cuenta, el de cada llave, y de los
    fallos de cada (cuenta, canal) la racha, la espera y cada día. Las llaves por reaprender, juntas. R3 de
    rev-tmpleak4: con tope, para que «solo sube» no deje fuera al titular: un código no pasa del paso de ahora + 1
    (la ventana no acepta más), una llave no pasa de lo que ya se sabía + SK_MARGIN, una espera no pasa de
    throttle.CAP_S desde ahora, una racha de STREAK_MAX y los días, solo hasta hoy y como mucho el tope de la ventana.
    `now`, la hora (los códigos); `seen`, el tiempo observado del gate (los fallos)."""
    from arx import accounts, throttle, totp
    now, seen = accounts._clocks(now, seen)

    def num(x, default=-1):
        try:
            return int(x)
        except (TypeError, ValueError):
            return default
    code_cap = int(now // totp.STEP_S) + 1
    counters = auth.setdefault("counters", {})
    for n, v in (d.get("counters") or {}).items():
        if n in known and num(v) > num(counters.get(n)):
            counters[n] = min(num(v), max(code_cap, num(counters.get(n))))
    sk = auth.setdefault("sk_counters", {})
    for kid, v in (d.get("sk_counters") or {}).items():
        if ids is not None and kid not in ids:
            continue
        if num(v, 0) > num(sk.get(kid), 0):
            sk[kid] = min(num(v, 0), max(num(sk.get(kid), 0), 0) + SK_MARGIN)
    fails = auth.setdefault("fails", {})
    for n, box in (d.get("fails") or {}).items():
        if n not in known or not isinstance(box, dict):
            continue
        mine = fails.setdefault(n, {})
        for channel, e in box.items():
            if not isinstance(e, dict):
                continue
            if not isinstance(mine.get(channel), dict):
                mine[channel] = {}
            throttle.top(mine[channel], e, seen, STREAK_MAX)
    rl = d.get("sk_relearn")
    if isinstance(rl, dict) and rl:
        box = auth.setdefault("sk_relearn", {})
        for kid, v in rl.items():
            if ids is None or kid in ids:
                box.setdefault(str(kid), v)


def _unsaved_found() -> dict | None:
    """La marca de un gate anterior: {"since", "why"} y, de la de /run, el estado que no cupo ("state", tmpleak4), o
    None si no hay ninguna."""
    run, state = _unsaved_paths()
    for path in (run, state):
        if path is None:
            continue
        try:
            info = {"since": os.stat(path).st_mtime, "why": "?"}
        except OSError:
            continue
        if path == run:
            try:
                with open(path, "rb") as f:
                    body = f.read()
                info["sha"] = hashlib.sha256(body).hexdigest()   # tmpleak5: la que anotó el gate en el núcleo
                d = json.loads(body.decode("utf-8"))
                if isinstance(d, dict):
                    info.update({k: d[k] for k in ("since", "why") if isinstance(d.get(k), (int, float, str))})
                    if isinstance(d.get("state"), dict):
                        info["state"] = d["state"]
            except (OSError, ValueError):
                pass
        return info
    return None


_kernel_lock = threading.Lock()   # tmpleak5: anotar y cerrar el episodio en el núcleo, de uno en uno


def _kernel_episodes() -> dict:
    """tmpleak5: los episodios sin guardar que siguen abiertos en los conjuntos fijados (bpflsm.open_episodes); {} sin
    ninguno."""
    try:
        from arx.modules import bpflsm
        return bpflsm.open_episodes()
    except Exception as _err:  # noqa: BLE001 - sin poder mirarlo, como sin conjuntos
        vitals.swallowed("selfprotect._kernel_episodes", _err)
        return {}


def _file_sha(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def _unsaved_clear() -> None:
    for path in _unsaved_paths():
        if path is not None:
            with contextlib.suppress(OSError):
                os.unlink(path)


def _at(t) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(t)))
    except (TypeError, ValueError, OverflowError):
        return "?"


def gate_health_findings(st: dict | None) -> list[dict]:
    """En cada barrido del guardián, del estado que el gate da por su socket (llega aunque el disco no admita nada):
      · P5: no pudo guardar los contadores de códigos usados y los fallos (alto, una vez por episodio), o arrancó sin
        ellos guardados y por eso rechazó la ventana en curso (alto, una vez);
      · Q2: su escritor está colgado con cosas en cola (alto, una vez por episodio), o la cola llena descartó lo más
        viejo (medio, una vez por episodio)."""
    if not isinstance(st, dict):
        return []
    out = []
    u = st.get("auth_unsaved")
    if isinstance(u, dict):
        out.append({"sev": "high", "kind": "self_state_unsaved",
                    "detail": tr("Arx's gate could not save the counters of used codes and the failed attempts ({why}) "
                                 "since {at}: they hold in its memory, but a restart of the gate would forget them",
                                 why=str(u.get("why"))[:20], at=_at(u.get("since"))),
                    "why": tr("free space where Arx keeps its state (/var/lib/arx). Meanwhile, if the gate restarts it "
                              "refuses the codes of the window in progress (the next code works)"),
                    "fp_key": f"self_state_unsaved|{int(float(u.get('since') or 0))}"})
    c = st.get("auth_closed")
    if isinstance(c, dict):
        out.append({"sev": "high", "kind": "self_state_unsaved",
                    "detail": tr("Arx's gate restarted without being able to recover the counters of used codes, of the "
                                 "security keys and the failed attempts (unsaved since {at}): it refuses the codes of the "
                                 "window in progress, remote channels wait the maximum and each security key needs the "
                                 "account's code the first time it is used", at=_at(c.get("since"))),
                    "why": tr("a restart of the gate while it could not write its state: look at the free space where "
                              "Arx keeps its state and at who restarted the gate"),
                    "fp_key": f"self_state_unsaved|restart|{int(float(c.get('at') or 0))}"})
    w = st.get("writer") if isinstance(st.get("writer"), dict) else {}
    if w.get("stuck_since") is not None:
        out.append({"sev": "high", "kind": "gate_writer_stuck", "item": "arx-gate-writer",
                    "detail": tr("the gate's writer has not finished a round since {at} with {n} waiting: what the gate "
                                 "decides and sees does not reach the disk", at=_at(w.get("stuck_since")),
                                 n=int(w.get("queued") or 0)),
                    "why": tr("a write that does not return (a disk or a mount that does not answer): the gate keeps "
                              "deciding, but its record of what it saw waits in memory and the oldest is dropped when "
                              "it fills up"),
                    "fp_key": f"gate_writer_stuck|{int(float(w.get('stuck_since') or 0))}"})
    d = w.get("dropped")
    if isinstance(d, dict) and int(d.get("n") or 0) > 0:
        out.append({"sev": "med", "kind": "gate_events_dropped", "item": "arx-gate",
                    "detail": tr("the gate's queue was full and it dropped {n} of the oldest things it had seen since "
                                 "{at} (it counts what it drops)", n=int(d.get("n") or 0), at=_at(d.get("since"))),
                    "why": tr("the gate decides faster than it can write down: a burst of activity, or a slow or full "
                              "disk"),
                    "fp_key": f"gate_events_dropped|{int(float(d.get('since') or 0))}"})
    return out + _late_findings(st.get("threads"))


def _late_findings(threads) -> list[dict]:
    """Los hilos esenciales del gate que pasaron de su tope sin una vuelta útil (turns), uno por episodio. Del escritor ya habla su
    propia salud."""
    does = {"fanotify": tr("answering what may open or run"), "kcover": tr("reading what the kernel saw and stopped"),
            "accept": tr("attending the orders and the guardian"), "watchdog": tr("letting go of an answer that got stuck")}
    out = []
    for name, row in sorted(threads.items() if isinstance(threads, dict) else ()):
        e = row.get("late") if isinstance(row, dict) else None
        if name not in does or not isinstance(e, dict):
            continue
        since, until = e.get("since"), e.get("until")
        err = str(e.get("error") or "")[:60]
        out.append({"sev": "high", "kind": "gate_thread_late", "item": name,
                    "detail": tr("Arx's gate stopped {what} from {at} to {until}", what=does[name], at=_at(since), until=_at(until))
                    if until is not None else
                    tr("Arx's gate has not been {what} since {at}", what=does[name], at=_at(since)),
                    "why": (tr("it keeps trying and fails each time ({err}). ", err=err) if err else "") +
                    tr("If it does not come back, the gate starts again by itself. A server short of memory, of open files or of "
                       "processor does this; if it was not, look at who touched the gate at that time"),
                    "fp_key": f"gate_thread_late|{name}|{int(float(since or 0))}"})
    return out


def keep_dropin(cfg_at_start: dict | None) -> list[dict]:
    """En cada barrido del guardián: con la protección puesta (según la configuración con la que ARRANCÓ: cambiarla en
    disco no la quita) y sin ventana abierta, el drop-in está; si alguien lo quitó, vuelve y se avisa. 0.1.2: y si el
    gate se reinició con otras cuentas, también se avisa."""
    try:     # con o sin autoprotección: el gate es quien comprueba las cuentas
        st = ask_gate({"op": "status"})
        extra = gate_restart_findings(st) + gate_health_findings(st)
    except Exception:  # noqa: BLE001 - mirar al gate nunca rompe el barrido
        st, extra = None, []
    try:     # 0.1.2 (gatepin): el relevo de una actualización
        extra += relay_findings()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect.keep_dropin", _err)
    try:     # pinguard: el directorio y los enlaces de cada conjunto, sujetos también por el guardián
        guardian_hold_sets(st)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect.keep_dropin", _err)
    try:     # verificación N1 y N2: ¿systemd sigue diciendo que el proceso principal es este, y sigue en su cgroup?
        extra += self_identity_findings()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect.keep_dropin", _err)
        pass
    wait = _window_unknown(st)   # una vez por barrido: si el gate vivo calla, se le espera como mucho dos
    try:     # las unidades de Arx, como Arx las declara: sin drop-ins ajenos, habilitadas y sin máscara
        extra += keep_units(cfg_at_start, st, wait=wait)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("selfprotect.keep_dropin", _err)
    from arx import accounts
    extra += accounts.untaken_findings()   # revisión S2: lo que el gate lleva rato sin tomar
    return extra + _keep_dropin(cfg_at_start, st, wait=wait)


GATE_QUIET_SWEEPS = 2    # barridos que se espera a un gate vivo que no contesta antes de seguir como sin ventana
_gate_quiet: dict = {"n": 0}


def _window_unknown(st) -> bool:
    """¿No se puede saber si hay una ventana abierta? Solo con el gate vivo y callado menos de GATE_QUIET_SWEEPS
    barridos seguidos: la ventana vive en la memoria del gate, y un gate que no corre no tiene ninguna."""
    if isinstance(st, dict):
        _gate_quiet["n"] = 0
        return False
    _gate_quiet["n"] += 1
    try:
        alive = _main_pid("arx-gate.service") is not None
    except Exception:  # noqa: BLE001
        alive = False
    return alive and _gate_quiet["n"] < GATE_QUIET_SWEEPS


# donde systemd lee los drop-ins de una unidad del sistema (los de set-property, en system.control)
UNIT_DROPIN_ROOTS = ("/etc/systemd/system.control", "/run/systemd/system.control", "/etc/systemd/system",
                     "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
                     "/lib/systemd/system")


def _dropin_dirs(unit: str) -> list[str]:
    """Los directorios .d de esa unidad y de su prefijo (arx-.service.d para arx-gate.service), en cada raíz."""
    name, _, kind = unit.rpartition(".")
    names = [f"{unit}.d"] + ([f"{name.split('-', 1)[0]}-.{kind}.d"] if "-" in name else [])
    return [os.path.join(root, n) for root in UNIT_DROPIN_ROOTS for n in names]


def foreign_dropins(unit: str, accepted: dict | None = None, proxy=None) -> list[str]:
    """Los drop-ins de una unidad de Arx que Arx no puso: los que systemd ya leyó (unit_foreign) y los que esperan en
    sus directorios a la próxima lectura. El de los topes que aceptó una cuenta, con su contenido, es de Arx; el del
    proxy, con el texto exacto que sale del proxy que avala el gate (`proxy`), también."""
    own = {"arx.service": DROPIN, "arx-dnsearly.service": DROPIN_DNS, "arx-gate.service": DROPIN_GATE}.get(unit)
    mine = dropin_limits(unit) if own_limits_dropin(unit, accepted) else None
    proxy_own = service_proxy_dropin() if unit == "arx.service" and _proxy_dropin_is(proxy) else None
    found = set(unit_foreign(unit, accepted)[0])
    for d in _dropin_dirs(unit):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        found.update(os.path.join(d, n) for n in names if n.endswith(".conf"))
    return sorted(p for p in found if p not in (own, mine, proxy_own) and p.endswith(".conf")
                  and os.path.basename(os.path.dirname(p)).startswith("arx"))


def service_proxy_dropin() -> str:
    from arx.modules import service
    return service.PROXY_DROPIN


def _proxy_dropin_is(proxy) -> bool:
    """¿El drop-in del proxy de arx.service tiene el texto exacto que sale de ese proxy (el que avala el gate)?"""
    from arx.modules import service
    want = service.proxy_dropin_text(proxy if isinstance(proxy, str) else None)
    if want is None:
        return False
    try:
        with open(service.PROXY_DROPIN, "rb") as f:
            return f.read(4096) == want.encode()
    except OSError:
        return False


def _only_proxy(path: str) -> bool:
    """¿Ese drop-in solo pone variables de proxy en el entorno? (para decir la vía de Arx al quitarlo)"""
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = [x.strip() for x in f.read(8192).split("\n")]
    except OSError:
        return False
    body = [x for x in lines if x and not x.startswith(("#", ";", "["))]
    env = [x for x in body if x.lower().startswith("environment=")]
    if not env or len(env) != len(body):
        return False
    names = [kv.split("=", 1)[0].lower() for x in env for kv in x.split("=", 1)[1].split()]
    return bool(names) and all(n.strip("\"") in ("http_proxy", "https_proxy", "no_proxy", "all_proxy") for n in names)


def _arx_unit_files() -> list[str]:
    """Las unidades de Arx instaladas que tienen que estar habilitadas: el guardián, el gate, el vigía del DNS y el
    temporizador que las vuelve a arrancar."""
    from arx.modules import dnsearly, gate, service
    return [u for u, p in (("arx.service", service.UNIT_PATH), ("arx-gate.service", gate.UNIT_PATH),
                           (dnsearly.UNIT, dnsearly.UNIT_PATH), (REVIVE_TIMER_UNIT, REVIVE_TIMER))
            if os.path.exists(p)]


def _systemctl_ok(*args: str) -> bool:
    try:
        return runcmd.run(["systemctl", *args], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _keep_unit_files() -> tuple[list[str], list[str]]:
    """(repuestas, sin reponer): una unidad de Arx enmascarada se desenmascara y una deshabilitada se habilita."""
    fixed, failed = [], []
    for unit in _arx_unit_files():
        sh = _systemd_show(unit, ("UnitFileState", "LoadState"))
        state, load = str(sh.get("UnitFileState") or ""), str(sh.get("LoadState") or "")
        masked = load == "masked" or state.startswith("masked")
        if not masked and state != "disabled":
            continue
        ok = True
        if masked:
            ok = _systemctl_ok("unmask", unit) and (state != "masked-runtime" or _systemctl_ok("unmask", "--runtime",
                                                                                             unit))
        ok = _systemctl_ok("enable", unit) and ok
        (fixed if ok else failed).append(f"{unit} ({state or load})")
    return fixed, failed


def unit_caps(text: str) -> dict:
    """Los topes que declara el texto de una unidad, como los ficheros del cgroup (None: sin tope)."""
    out = {name: None for name in LIMIT_PROPS.values()}
    for line in textlines(text):
        k, _, v = line.partition("=")
        if k.strip() in LIMIT_PROPS and limit_value(k.strip(), v) is not False:
            out[LIMIT_PROPS[k.strip()]] = limit_value(k.strip(), v)
    return out


def _slices_above(root: str = CGROUP) -> list[str]:
    """Los cgroups de encima de las unidades de Arx (arx.slice, sin la raíz)."""
    out, d = [], root.rstrip("/")
    while d and d != CGROUP_ROOT and os.path.exists(os.path.join(d, "cgroup.controllers")):
        out.append(d)
        up = os.path.dirname(d)
        if up == d:
            break
        d = up
    return out


def keep_slices(root: str = CGROUP) -> list[str]:
    """S1: el slice de Arx no tiene topes (los de cada unidad bastan): uno puesto desde fuera vuelve a «max». Los
    drop-ins que lo ponían (set-property) los quita keep_units, como los de las unidades. Lo repuesto,
    «slice/fichero=antes»."""
    from arx.modules import bpflsm
    restored = []
    for d in _slices_above(root)[:1]:   # el de Arx; encima, la raíz
        name = os.path.basename(d)
        for fname in bpflsm.CG_ATTR_FILES:
            path = os.path.join(d, fname)
            try:
                with open(path, encoding="ascii", newline="\n") as fh:
                    cur = fh.read().strip()
            except OSError:
                continue
            if cur in ("", "max"):
                continue
            try:
                kernel_set(path, "max")
                restored.append(f"{name}/{fname}={cur}")
            except OSError:
                continue
    return restored


def _in_guard_unit() -> bool:
    """¿Corre esto el guardián, en el cgroup de arx.service? (lo de keep_units es suyo: sus topes son los de su proceso)"""
    return in_own_unit("arx.service")


def keep_units(cfg_at_start: dict | None, st: dict | None = None, wait: bool | None = None) -> list[dict]:
    """Con la protección puesta y sin ventana abierta, las unidades de Arx son las que Arx declara: un drop-in que Arx no
    puso (systemctl set-property, systemctl edit, un fichero en su .d) se quita y systemd vuelve a leerlas; una unidad
    enmascarada o deshabilitada se vuelve a habilitar. Cada cosa, con un crítico. Sin respuesta del gate: con él vivo
    se le espera (`wait`, _window_unknown); si no corre o lleva callado GATE_QUIET_SWEEPS barridos, como sin ventana
    (todo esto solo endurece), y se dice que se hizo sin poder preguntarle."""
    if not settings(cfg_at_start)["enabled"] or not _in_guard_unit():
        return []
    if not isinstance(st, dict):
        st = ask_gate({"op": "status"})
        wait = _window_unknown(st) if wait is None else wait
    if not isinstance(st, dict) and wait:
        return []   # el gate vivo no contesta: puede haber una ventana abierta; el barrido siguiente
    blind = not isinstance(st, dict)
    st = st if isinstance(st, dict) else {}
    if st.get("unlocked_until") and float(st["unlocked_until"]) > time.time():
        return []   # la ventana de una cuenta: lo que se cambie ahora es a propósito
    # F1-b: a ciegas, con lo último que dijo el gate; sin nada recordado, el drop-in de topes con la forma de Arx y que
    # vale para su unidad no se juzga (ni se rebajan con él los topes del guardián): se juzga cuando el gate conteste
    accepted = accepted_limits(None if blind else st)
    unknown = accepted is None
    if unknown:
        accepted = {u: p for u in LIMITS_UNITS.values() if (p := plausible_limits(u))}
    removed, stuck, proxies = [], [], []
    proxy = None if blind else st.get("proxy")
    for unit in (*_identity_units(), ARX_SLICE):   # S1: también los del slice de Arx (set-property arx.slice…)
        for path in foreign_dropins(unit, accepted, proxy=proxy):
            if blind and unit == "arx.service" and path == service_proxy_dropin():
                continue    # a ciegas no se sabe qué proxy avala el gate: se juzga cuando conteste
            if _only_proxy(path):
                proxies.append(path)
            try:
                os.unlink(path)
                removed.append(path)
            except FileNotFoundError:
                continue
            except OSError:
                stuck.append(path)
    slice_limits = keep_slices()
    if removed:
        for d in sorted({os.path.dirname(p) for p in removed}):
            with contextlib.suppress(OSError):
                os.rmdir(d)          # solo si quedó vacío
        _daemon_reload()
    from arx.modules import gate, service
    mended = service.mended_findings()   # antes: systemd toma una unidad vacía por enmascarada, y `unmask` la borraría
    fixed, failed = _keep_unit_files()
    limits = gate.keep_own_limits(declared_limits(service.GUARD_LIMITS, accepted.get("arx.service")),
                                  service.GUARD_OOM_SCORE)
    hour = int(time.time()) // 3600
    out = [*mended]
    if limits:
        out.append({"sev": "crit", "kind": "self_tamper",
                    "detail": tr("someone lowered the limits of Arx's guard or raised its OOM score ({what}): put back "
                                 "as its unit declares them", what=", ".join(limits)[:200]),
                    "why": tr("starving the guard of memory or tasks slows it down until it looks hung: look at who "
                              "changed its unit (systemctl set-property, a drop-in)"),
                    "fp_key": f"self_tamper|guard_limits|{hour}"})
    if removed or stuck:
        out.append({"sev": "crit", "kind": "self_tamper",
                    "detail": tr("drop-ins that Arx did not put changed its units ({files}): {v}",
                                 files=", ".join(removed + stuck)[:300],
                                 v=tr("removed, and systemd read the units again") if not stuck else
                                 tr("some could not be removed")),
                    "why": tr("lowering the limits of Arx's units (systemctl set-property) or adding orders to them makes "
                              "Arx look hung or stop without an account: look at who wrote them"),
                    "fp_key": f"self_tamper|unit_dropins|{hour}"})
        if proxies:
            out[-1]["fix"] = tr("for a proxy of Arx's own connections, its own way (with your account):  arx config "
                                "set network.proxy http://host:port")
    if slice_limits:
        out.append({"sev": "crit", "kind": "self_tamper",
                    "detail": tr("someone put limits on Arx's slice ({what}): taken off", what=", ".join(slice_limits)[:300]),
                    "why": tr("a limit on Arx's slice (systemctl set-property arx.slice) slows Arx down as much as one "
                              "on its own unit: look at who changed it"),
                    "fp_key": f"self_tamper|slice_limits|{hour}"})
    if fixed or failed:
        out.append({"sev": "crit", "kind": "self_tamper",
                    "detail": tr("Arx's units were disabled or masked ({units}): {v}", units=", ".join(fixed + failed),
                                 v=tr("enabled again") if not failed else tr("some could not be enabled again")),
                    "why": tr("a disabled or masked unit does not start at the next boot: the server would come up "
                              "without Arx"),
                    "fp_key": f"self_tamper|unit_files|{hour}"})
    if blind:   # el gate no contestó: se hizo sin poder preguntarle si había una ventana
        for f in out:
            f["detail"] += tr(" (done without an answer from the gate)")
    return out


_seen_window: dict = {"at": 0.0}   # gate-vuelve: la última ventana que el guardián vio abierta (sigue tras reiniciar el gate)
_dropin_doubt: dict = {}           # el drop-in, repuesto sin saber aún si lo quitó una ventana (el gate que vuelve)


def _keep_dropin(cfg_at_start: dict | None, st: dict | None = None, wait: bool | None = None) -> list[dict]:
    if not settings(cfg_at_start)["enabled"]:
        return []
    present = all(os.path.exists(p) for p in _dropins_wanted())
    if present and not _dropin_doubt:
        return []
    if not isinstance(st, dict):
        st = ask_gate({"op": "status"})
        wait = _window_unknown(st) if wait is None else wait
    if not isinstance(st, dict) and wait:
        return []   # el gate vivo no contesta: puede haber una ventana abierta; el barrido siguiente
    st = st if isinstance(st, dict) else {}
    if st.get("unlocked_until") and float(st["unlocked_until"]) > time.time():
        _seen_window["at"] = max(_seen_window["at"], float(st["unlocked_until"]))
        _dropin_doubt.clear()
        return []   # la ventana de tu palabra: se vuelve a poner al cerrarse
    ok = write_dropin() if not present else bool(_dropin_doubt.get("ok", True))
    if st.get("window_known") is False:
        # gate-vuelve: repuesto ya; si lo quitó una ventana se sabe cuando el gate que vuelve lea su conjunto
        _dropin_doubt.setdefault("at", time.time())
        _dropin_doubt["ok"] = ok
        return []
    removed = float(_dropin_doubt.get("at") or time.time())
    _dropin_doubt.clear()
    last = max(float(st.get("last_window") or 0), _seen_window["at"])
    if last and removed - last < 3600:
        return []   # lo quitó tu ventana (arx protect unlock), que ya se cerró: vuelve sin aviso
    return [{"sev": "high", "kind": "self_tamper",
             "detail": tr("the systemd drop-in that stops `systemctl stop arx` was removed without the word: {v}",
                          v=tr("put back") if ok else tr("could not be put back")),
             "why": tr("only a window opened with your word removes it (arx protect unlock)"),
             "fp_key": f"self_tamper|dropin|{int(time.time()) // 3600}"}]
