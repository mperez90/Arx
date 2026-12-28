"""0.1.3 · lo que se le pide al núcleo y casi nadie pide: abrir un socket de una familia poco común (AF_ALG, Bluetooth, TIPC…)
y hacer que cargue solo un módulo que no estaba. Son dos poderes de unitpowers, pero no dependen del programa que lo pide sino
de lo pedido: un servicio tiene lo suyo; las sesiones de las personas, lo que haya usado cualquiera de ellas; y los
contenedores, lo que haya usado cualquiera de ellos. A root no se le mira."""
from __future__ import annotations

import os
import re
import struct

from arx.i18n import tr
from arx.modules import bpflsm as b

VALUED = {"netfam": "family:", "autoload": "alias:"}      # poder → cómo empieza lo pedido en su elemento
HOOKS_OF = {"netfam": ("sockfam",), "autoload": ("autoload",)}
HOOKS = ("sockfam", "autoload")
DAYS = 14                                                 # lo de una sesión no pasa todos los días: se aprende el doble
SESSIONS, CONTAINERS = "user.slice", "containers"         # quién, cuando no es un servicio
WHERE = {1: SESSIONS, 2: CONTAINERS}                      # `b` del registro
FOR_OTHERS = ("anacron.service", "atd.service", "cron.service", "crond.service")   # ejecutan lo de cada cuenta
COMMON = (1, 2, 10, 16, 17)                               # UNIX, INET, INET6, NETLINK, PACKET: ni se miran
ALIAS_LEN = 56
ALIASES_MAX = 512
MARK = (1 << 64) - 1                                      # en la clave, donde un ejecutable tiene su dispositivo
_ALIAS_RE = re.compile(r"[!-{}~]{1,54}")
_FAMILY_RE = re.compile(r"[1-9][0-9]?")
PRIME, SEED = 0x01000193, 0x14650FB0739D0383
ALWAYS = ("net-pf-10", "net-pf-17")                       # las familias comunes que pueden ser un módulo
ALWAYS_HEADS = (b"binf", b"netd", b"cryp")                # un formato de programa, una interfaz, un algoritmo del cifrado ya pedido
# lo que cualquier sesión corriente puede pedir aunque nadie lo haya hecho aún: ver las conexiones (ss, con las familias y los
# protocolos por los que pregunta: tcp, udp, sctp, udplite, raw y mptcp; tipc, vsock y xdp), ver la wifi y montar con FUSE
SESSION_KNOWN = ("fs-fuse", "char-major-10-229", "net-pf-16-proto-4", "net-pf-16-proto-16-family-nl80211",
                 *(f"net-pf-16-proto-4-type-{f}" for f in (*COMMON, 30, 40, 44)),
                 *(f"net-pf-16-proto-4-type-{f}-{p}" for f in (2, 10) for p in (6, 17, 132, 136, 255, 262)))
CONTAINER_KNOWN = (*SESSION_KNOWN, "fs-overlay", "ip_tables",
                   *(f"rtnl-link-{k}" for k in ("veth", "bridge", "macvlan", "ipvlan", "vxlan", "wireguard", "tun")))
CONTAINER_HEADS = (b"nft-", b"ipt_", b"ipta", b"ip6t", b"ip6_", b"ip_t", b"nf_n", b"nf_c", b"nf-n", b"nfne", b"nfnl", b"xt_")
# de lo que un contenedor nuevo puede pedir con razón: se apunta y no se niega
CONTAINER_WATCHED = {"netfam": ("29", "38", "40"),
                     "autoload": ("net-pf-29", "net-pf-38", "net-pf-40", "net-pf-2-proto-132", "net-pf-10-proto-132",
                                  *(f"net-pf-{f}-proto-132-type-{t}" for f in (2, 10) for t in (1, 5)),
                                  "algif-hash", "algif-skcipher", "algif-aead", "algif-rng")}
PID_BITS, SLOTS = 22, 1 << 10                             # la clave del registro: el pid (hasta 2^22) y, encima, qué pidió
KNOWN, WATCHED = 1, 2                                     # valores del mapa `powers`


def _up():
    from arx.modules import unitpowers
    return unitpowers


def digest(alias: str) -> int:
    """El número con que el programa del núcleo compara un alias: de 8 en 8 bytes, con ceros detrás."""
    return digest_raw(alias.encode("ascii", "replace")[:ALIAS_LEN - 1].ljust(ALIAS_LEN, b"\0"))


def digest_raw(data: bytes) -> int:
    h = SEED
    for w in struct.unpack("<7Q", data):
        h = (h ^ w) * PRIME & MARK
        h ^= h >> 32
    return h


def value(name: str, text: str) -> int | None:
    """Lo pedido, como lo lleva la clave del mapa."""
    if name == "netfam":
        return int(text) if _FAMILY_RE.fullmatch(text) else None
    return digest(text) if _ALIAS_RE.fullmatch(text) else None


def asked(what: str, name: str) -> str | None:
    """Lo pedido, de la parte central de un elemento («family:38», «alias:fs-fuse»); None si no es de ese poder."""
    head = VALUED.get(name)
    if head is None or not what.startswith(head):
        return None
    text = what[len(head):]
    return text if value(name, text) is not None else None


# ── los programas ────────────────────────────────────────────────────────────
OFFSETS = ("task_cred", "cred_uid", "cred_euid")
LEVEL, ROOT = 8, 16          # en el registro, antes de que se escriba (sus campos ktime y uid): espacio de pids y ¿es root?


def _text(at: int, text: bytes) -> list:
    return [b.st_w(10, at + i, struct.unpack_from("<I", text.ljust(12, b"\0"), i)[0]) for i in range(0, 12, 4)]


def _asked_key(k, ks) -> list:
    """[EK] = lo pedido, con su marca."""
    return [b.ldx_dw(2, 10, k.V + k.O_A), b.stx_dw(10, 2, ks.EK), b.st_dw(10, ks.EK + 8, -1), b.st_dw(10, ks.EK + 16, 0)]


def _unit_key(ks) -> list:
    return [b.st_dw(10, ks.EK + i, 0) for i in (0, 8, 16)]


def _read_alias(ks, arg: int) -> list:
    """[HB, HB+56) = el alias, con ceros detrás; r0 = lo que ocupa con su cero."""
    return [*(b.st_dw(10, ks.HB + i, 0) for i in range(0, 64, 8)),
            b.ldx_dw(3, 6, 8 * arg), b.mov_reg(1, 10), b.add_imm(1, ks.HB), b.mov_imm(2, ALIAS_LEN),
            b.call(_up().HELPER_READ_KERNEL_STR)]


def ask(off: dict, fds: dict, name: str, tag: str, done: str, arg: int | None = None) -> list:
    """Lo pedido ya está en [V+O_A]. Si quien llama lo tiene aprendido (o es root fuera de un contenedor), a «allow»; si no,
    queda en la pila lo que hay que apuntar y la política, y salta a `done`. Usa r0-r5 y r9."""
    up, ks = _up(), _up()._ks()
    from arx.modules import kguard as k
    bit, kind, _deny = up.POWERS[name]
    level, root, where = k.V + LEVEL, k.V + ROOT, k.V + k.O_B
    bits = [b.mov_imm(2, bit), b.stx_dw(10, 2, ks.SC)]
    out = [b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"),
           b.ldx_dw(1, 0, off["thread_pid"]), ("jeq_imm", 1, 0, "allow"),
           b.ldx_w(2, 1, off["pid_level"]), b.stx_dw(10, 2, level), b.st_dw(10, root, 0),
           b.ldx_dw(1, 0, off["task_cred"]), ("jeq_imm", 1, 0, "allow"),
           b.ldx_w(3, 1, off["cred_uid"]), ("jeq_imm", 3, 0, f"{tag}_root"),
           b.ldx_w(3, 1, off["cred_euid"]), ("jne_imm", 3, 0, f"{tag}_who"),
           f"{tag}_root", ("jeq_imm", 2, 0, "allow"), b.st_dw(10, root, 1),
           f"{tag}_who", *up.unit_name(off, f"{tag}_noname", tag),
           # una sesión lo es también dentro de un espacio de pids que se hizo ella
           b.ldx_w(1, 10, ks.HB), ("jne_imm", 1, struct.unpack("<I", b"user")[0], f"{tag}_named"),
           b.ldx_w(1, 10, ks.HB + 4), b.mov_reg(2, 1), b.and_imm(2, 0xFF), ("jne_imm", 2, ord("-"), f"{tag}_named"),
           b.insn(0x77, 1, 0, 0, 8), b.and_imm(1, 0xFF), ("jgt_imm", 1, ord("9"), f"{tag}_named"),
           b.insn(0x07, 1, 0, 0, -ord("0")), ("jgt_imm", 1, 9, f"{tag}_named"),
           f"{tag}_session", *(b.st_dw(10, ks.HB + i, 0) for i in range(0, 64, 8)), *_text(ks.HB, SESSIONS.encode()),
           b.st_dw(10, where, 1), *bits, ("ja", f"{tag}_look"),
           f"{tag}_noname", b.ldx_dw(1, 10, level), ("jeq_imm", 1, 0, f"{tag}_session"), ("ja", f"{tag}_box"),
           # un servicio que ya se observó es él mismo también en un espacio de pids propio; lo demás, un contenedor
           f"{tag}_named", *bits, b.st_dw(10, where, 0),
           b.ldx_dw(1, 10, level), ("jeq_imm", 1, 0, f"{tag}_look"),
           *_unit_key(ks), *up._find(fds, f"{tag}_box"), *_asked_key(k, ks), ("ja", f"{tag}_look"),
           f"{tag}_box"]
    if name == "autoload":
        out += [b.ldx_w(1, 10, k.V + k.O_COMM2),
                *(("jeq32_imm", 1, struct.unpack("<I", h)[0], "allow") for h in CONTAINER_HEADS if len(h) == 4),
                b.and_imm(1, 0xFFFFFF),
                *(("jeq_imm", 1, int.from_bytes(h, "little"), "allow") for h in CONTAINER_HEADS if len(h) == 3)]
    out += [*(b.st_dw(10, ks.HB + i, 0) for i in range(0, 64, 8)), *_text(ks.HB, CONTAINERS.encode()),
            b.st_dw(10, where, 2), *bits, *_asked_key(k, ks),
            f"{tag}_look", *up._find(fds, f"{tag}_new"), b.ldx_dw(1, 0, 0), ("jne_imm", 1, WATCHED, "allow"),
            b.st_dw(10, root, 1),
            f"{tag}_new", b.ldx_dw(1, 10, where), ("jne_imm", 1, 0, f"{tag}_kind"), *up._note_unit(fds),
            f"{tag}_kind", *ks._kind(kind),
            b.ldx_dw(1, 10, root), ("jne_imm", 1, 0, f"{tag}_note"),
            *ks._policy(fds, ks.F_POWERS, ks.C_NONADMIN, tag),
            b.ldx_dw(1, 10, ks.P), ("jeq_imm", 1, 0, f"{tag}_note"),
            *_unit_key(ks), *up._find(fds, f"{tag}_note"),
            b.mov_imm(2, ks.PX_SVC | ks.C_NONADMIN), b.ldx_dw(1, 10, where), ("jeq_imm", 1, 1, f"{tag}_put"),
            b.mov_imm(2, ks.PX_SVC | ks.C_NONADMIN | ks.C_SERVICE), ("ja", f"{tag}_put"),
            f"{tag}_note", b.mov_imm(2, ks.PX_SVC),
            f"{tag}_put", b.stx_dw(10, 2, ks.P)]
    if arg is not None:                                   # el alias entero, para decirlo y para aprenderlo
        out += [*_read_alias(ks, arg), b.ld_map_fd(1, fds["aliases"]),
                b.mov_reg(2, 10), b.add_imm(2, k.V + k.O_A), b.mov_reg(3, 10), b.add_imm(3, ks.HB), b.mov_imm(4, b.BPF_ANY),
                b.call(b.HELPER_MAP_UPDATE)]
    return out + [("ja", done)]


def ready(off: dict, fds: dict) -> bool:
    return _up().ready(off, fds) and "aliases" in fds and all(off.get(f) is not None for f in OFFSETS)


def filter_sockfam(off: dict, fds: dict, sleepable: bool = False) -> list:
    """security_socket_create: los de las familias comunes salen en la primera comparación."""
    if not ready(off, fds):
        return [("ja", "allow")]
    from arx.modules import kguard as k
    ks, arg = _up()._ks(), off["arg"]["sockfam"]
    return [b.ldx_dw(2, 6, 8 * arg["family"]), b.and_imm(2, 0xFF), *(("jeq_imm", 2, f, "allow") for f in (2, 1, 16, 10, 17)),
            b.ldx_dw(1, 6, 8 * arg["kern"]), b.and_imm(1, 1), ("jne_imm", 1, 0, "allow"),          # lo abre el propio núcleo
            b.mov_reg(9, 2), *ks._zero_out(), b.stx_dw(10, 9, k.V + k.O_A), *_asked_key(k, ks),
            *ask(off, fds, "netfam", "sf", "sf_end"), "sf_end"]


def digest_program(at: int) -> list:
    """r9 = digest_raw de los 56 bytes de [r10+at]. Usa r1 y r3."""
    out = [b.ld_imm64(9, SEED), b.mov_imm(3, PRIME)]
    for n in range(0, ALIAS_LEN, 8):
        out += [b.ldx_dw(1, 10, at + n), b.insn(0xAF, 9, 1), b.insn(0x2F, 9, 3), b.mov_reg(1, 9), b.insn(0x77, 1, 0, 0, 32),
                b.insn(0xAF, 9, 1)]
    return out


def filter_autoload(off: dict, fds: dict, sleepable: bool = False) -> list:
    """security_kernel_module_request: el alias que el núcleo le va a pedir a modprobe por lo que hizo quien llama."""
    if not ready(off, fds):
        return [("ja", "allow")]
    from arx.modules import kguard as k
    ks, arg = _up()._ks(), off["arg"]["autoload"]["kmod_name"]
    out = [*ks._zero_out(), *_read_alias(ks, arg), ("jgt_imm", 0, ALIAS_LEN - 1, "allow"),       # cortado o ilegible
           b.ldx_w(1, 10, ks.HB), ("jeq_imm", 1, 0, "allow"),
           *(("jeq_imm", 1, struct.unpack("<I", h)[0], "allow") for h in ALWAYS_HEADS),
           *(i for n in (0, 8) for i in (b.ldx_dw(1, 10, ks.HB + n), b.stx_dw(10, 1, k.V + k.O_COMM2 + n))),
           *digest_program(ks.HB)]
    for a in ALWAYS:
        out += [b.ld_imm64(1, digest(a)), ("jeq_reg", 9, 1, "allow")]
    return [*out, b.stx_dw(10, 9, k.V + k.O_A), *_asked_key(k, ks), *ask(off, fds, "autoload", "al", "al_end", arg), "al_end"]


# ── lo aprendido, para el mapa ───────────────────────────────────────────────
def session_families() -> set[str]:
    """Con un adaptador Bluetooth, lo usa el escritorio de cualquiera."""
    try:
        return {"31"} if os.listdir("/sys/class/bluetooth") else set()
    except OSError:
        return set()


def learned(parts, instances: dict[str, set]) -> list[tuple[str, str, bytes, int]]:
    """[(unidad, poder, clave del mapa, valor)] de lo aprendido y de lo que vale siempre."""
    up = _up()
    have: dict[str, dict[tuple, int]] = {SESSIONS: {("autoload", a): KNOWN for a in SESSION_KNOWN},
                                         CONTAINERS: {("autoload", a): KNOWN for a in CONTAINER_KNOWN}}
    have[CONTAINERS].update({(n, v): WATCHED for n, vs in CONTAINER_WATCHED.items() for v in vs})
    for f in session_families():
        have[SESSIONS].update({("netfam", f): KNOWN, ("autoload", "bt-proto-3"): KNOWN})
    for unit, what, name in parts:
        text = asked(what, name)
        if text is not None:
            have.setdefault(unit, {})[name, text] = KNOWN
    for got in have.values():                             # quien puede abrir una familia puede cargar su módulo
        for (name, text), v in list(got.items()):
            if name == "netfam" and v == KNOWN:
                got["autoload", f"net-pf-{text}"] = KNOWN
    for unit in FOR_OTHERS:
        have[unit] = {**have[SESSIONS], **have.get(unit, {})}
    return [(unit, name, up.raw_name(raw) + struct.pack("<QQQQ", up.POWERS[name][0], value(name, text), MARK, 0), v)
            for unit, got in sorted(have.items()) for raw in sorted({unit} | instances.get(unit, set()))
            for (name, text), v in sorted(got.items())]


def judged() -> tuple[str, ...]:
    """A quién, además de a los servicios ya observados, se le puede negar."""
    return (SESSIONS, CONTAINERS, *FOR_OTHERS)


def refused(names, refuse: bool) -> list:
    return [n for n in names if refuse or n not in VALUED]


def allowed(msg, refuse: bool):
    """El mensaje de unitpowers para el núcleo: con `kernel.autoload` en «observe», esto solo se apunta."""
    if refuse or not isinstance(msg, dict):
        return msg
    return {**msg, "on": [n for n in msg.get("on") or () if n not in VALUED]}


# ── el hallazgo ──────────────────────────────────────────────────────────────
def describe(ev: dict, shield) -> None:
    """Completa un registro con lo que solo saben los mapas: qué se pidió y quién es."""
    if ev["hook"] == "netfam":
        ev["value"] = str(ev["a"])
    else:
        ev["value"] = shield.alias_of(ev["a"])
    ev["unit"] = WHERE.get(ev["b"]) or shield.unit_name(ev["cg2"])


def findings_for(e: dict, target: dict, who: str, user, verdict: str, cls: str) -> list[dict]:
    from arx.modules import kdoors
    up = _up()
    name, unit, text = e["hook"], e.get("unit") or "", e.get("value") or ""
    denied = bool(e.get("denied"))
    named = value(name, text) is not None                 # el núcleo solo recuerda los últimos alias: uno negado se dice igual
    if e.get("package_tx") and not denied or not unit or not (named or denied) or cls not in ("service", "nonadmin"):
        return []
    family = re.fullmatch(r"net-pf-([1-9][0-9]?)", text) if name == "autoload" else None
    if family:                                            # el módulo de una familia y la familia son la misma petición
        name, text = "netfam", family[1]
    alias = text if name == "autoload" else f"net-pf-{text}"
    if name == "autoload" and named and not kdoors.modules_of(alias):
        return []                                         # no hay nada que cargar: negarlo o no es lo mismo
    if unit in FOR_OTHERS:
        unit = SESSIONS
    elif up.is_container(unit):                           # con el espacio de pids del servidor
        unit = CONTAINERS
    way = kdoors.way(alias) if named else tr("no longer known which")
    detail = {
        SESSIONS: tr("{who} asked the kernel for something no session on this server had used before ({way}): {verdict}",
                     who=who, way=way, verdict=verdict),
        CONTAINERS: tr("{who}, in a container, asked the kernel for something no container on this server had used before "
                       "({way}): {verdict}", who=who, way=way, verdict=verdict),
    }.get(unit) or tr("{who} asked the kernel for something this service had not used before ({way}): {verdict}", who=who,
                      way=way, verdict=verdict)
    watched = unit == CONTAINERS and (e.get("uid") == 0 or text in CONTAINER_WATCHED[name])
    it = up.item(unit, VALUED[name] + text, name) if named else ""         # sin saber qué, no hay qué aprender
    if not denied and it in up._known:
        return []
    return [{"kind": "unit_power", "sev": "high" if denied else "low" if watched else "med", "detail": detail,
             "why": ". ".join([tr("parts of the kernel that nothing here uses are where an intruder looks for a way to become root"),
                               *([tr("If it is yours, arx accept lets it through from then on") if unit in (SESSIONS, CONTAINERS)
                                  else tr("If it is yours, arx accept adds it to this service")] if it else [])]),
             "target": {**target, "unit": unit, "power": name, "asked": text if named else ""},
             "fp_key": f"unit_power|{name}|{up.stable(unit)}|{text if named else '?'}", **({"set": up.SET, "item": it} if it else {})}]
