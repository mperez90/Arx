"""Arx · `arx remote` — administrar Arx desde otra terminal, fuera de la red del servidor, sin abrirle una shell (rc13)

Pedido de Mauricio (12-dic): un canal muy seguro para que el administrador de Arx gestione desde fuera de la red lo que
no es destructivo, y que lo verdaderamente importante solo se pueda hacer desde un equipo conocido dentro de la red del
servidor; y, si hay una forma segura, cambios delicados desde fuera.

Cómo (sin inventar criptografía: SSH, que ya está ahí y es lo más probado):
  · Una cuenta de sistema sin contraseña ni shell útil, `arx-admin`. Cada equipo autorizado tiene su llave en su
    authorized_keys (propiedad de root: la cuenta no puede cambiarla), con `restrict` (sin reenvíos, sin agente, sin
    X11) y una orden forzada: `sudo -n /usr/bin/arx remote serve --device <id>`. Lo que pida el equipo
    (SSH_ORIGINAL_COMMAND) nunca se ejecuta en una shell: se parte en palabras y se compara con una lista cerrada.
  · Tres niveles por comando:
      lectura      estado, pendientes, informes, historia de la IA, métricas…           desde cualquier sitio
      operación    lo que endurece o vuelve a «pendiente» (mantener un bloqueo, que la IA analice ya, volver a la
                   sombra, encender la autoprotección…)                                 + tu código de 6 dígitos
      sensible     lo que afloja o cambia la configuración (desbloquear, levantar, aceptar, autorizar, `config set`…)
                   solo desde un equipo marcado como de confianza CONECTADO DESDE DENTRO de la red del servidor
                   (sus redes privadas, su VPN y `remote.local_nets`)                  + tu código + tu palabra
  · Desde fuera, lo sensible solo con «rompecristales» (`--breakglass`, apagado por defecto). Pide una llave de
    hardware FIDO2 (sk-…, con PIN: `verify-required`), tu código y tu palabra. No se ejecuta en el acto: se programa
    para dentro de `remote.breakglass_delay_min` minutos (15) y se avisa por todos los canales con un botón para
    cancelarlo. Quien robe la llave, el código y la palabra todavía tiene que esperar a que no te enteres. Solo vale
    para lo que se deshace: desbloquear, levantar, aceptar, autorizar, deshacer.
  · Nunca por aquí: gestionar los propios equipos de `arx remote`, `setup`, `shell`, `guard`, `service`, las claves de
    la IA ni nada que no esté en la lista.
  · Todo queda en el registro sellado (equipo, origen, nivel, qué y el resultado). Lo de operación y lo sensible,
    además, se avisa. 5 códigos mal y no se acepta ninguno en 15 min (el mismo bloqueo que Telegram).
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time

from arx import config, obstime, runcmd
from arx.i18n import tr
from arx.textio import textlines

ACCOUNT = "arx-admin"
# plazos de lo que lanza `arx remote`: las órdenes de cuentas como la cuenta del testigo; visudo y sshd -t como al
# actualizar la regla de sudo y al leer la configuración de sshd
ACCOUNT_TOOL_TIMEOUT_S = 60
VISUDO_TIMEOUT_S = 20
SSHD_TEST_TIMEOUT_S = 15
HOME = "/var/lib/arx-remote"
AUTH_KEYS = f"{HOME}/.ssh/authorized_keys"
SUDOERS = "/etc/sudoers.d/arx-remote"
SSHD_DROPIN = "/etc/ssh/sshd_config.d/10-arx-remote.conf"
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa")
HARDWARE_TYPES = ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
RSA_MIN_BITS = 3072
MAX_ARGS = 12
WRONG_WORDS_MAX = 3            # tres palabras mal en una hora: el equipo queda desactivado (se reactiva en el servidor)
WRONG_WORDS_WINDOW_S = 3600
MAX_ARG_LEN = 200
DELAY_DEFAULT_MIN = 15
# Lo que cuenta como red interna: RFC 1918, ULA de IPv6 y CGNAT (WireGuard/Tailscale y similares: la VPN de tu red
# cuenta). Lista explícita: `is_private` de Python también da por privados los rangos de documentación y otros reservados.
INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                         "100.64.0.0/10", "fc00::/7"))
IDENTITY_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow")


# ── equipos ──────────────────────────────────────────────────────────────────
def _registry_path():
    return config.config_dir() / "remote.json"


def _queue_path():
    return config.state_dir() / "remote-queue.json"


def load() -> dict:
    from arx import accounts
    d, raw, same = accounts.read_with_base(_registry_path())   # C1: la base que el gate avala antes de escribir
    d = d if isinstance(d, dict) else {}
    d.setdefault("devices", {})
    accounts.note_base("remote", d, raw, same)
    return d


def _save(d: dict) -> None:
    from arx import accounts
    accounts.vouch_base("remote", d)
    config.write_json(_registry_path(), d)
    try:   # 0.1.2 · lim-confianza (L3-6): el gate adopta el cambio si quien lo hace tiene un pase que lo permite
        from arx import accounts
        accounts.announce("remote")
    except Exception:  # noqa: BLE001 - sin gate con cuentas no hay a quién decírselo
        pass


def parse_key(line: str) -> dict:
    """{type, blob, comment, fp} de una llave pública OpenSSH; ValueError con el motivo si no vale."""
    parts = str(line or "").strip().split()
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise ValueError(tr("not an accepted public key (ed25519, ecdsa, a FIDO2 sk- key, or RSA of {n} bits or more)",
                            n=RSA_MIN_BITS))
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise ValueError(tr("the key is not valid base64")) from None
    # el blob empieza por su tipo (string SSH): si no cuadra, no es esa llave
    if len(blob) < 4 or blob[4:4 + int.from_bytes(blob[:4], "big")].decode("ascii", "replace") != parts[0]:
        raise ValueError(tr("the key does not match its type"))
    if parts[0] == "ssh-rsa" and _rsa_bits(blob) < RSA_MIN_BITS:
        raise ValueError(tr("RSA keys need at least {n} bits", n=RSA_MIN_BITS))
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    comment = " ".join(parts[2:])[:60]
    return {"type": parts[0], "blob": parts[1], "comment": comment, "fp": fp}


def _rsa_bits(blob: bytes) -> int:
    def take(b, i):
        n = int.from_bytes(b[i:i + 4], "big")
        return b[i + 4:i + 4 + n], i + 4 + n
    try:
        _t, i = take(blob, 0)
        _e, i = take(blob, i)
        n, _ = take(blob, i)
        return len(n.lstrip(b"\0")) * 8
    except Exception:  # noqa: BLE001
        return 0


def render_keys(d: dict, arx_path: str = "/usr/bin/arx") -> str:
    """El authorized_keys de `arx-admin`, entero, desde el registro (la única fuente de verdad)."""
    lines = ["# Arx · arx remote: generated from /etc/arx/remote.json; do not edit (arx remote add|remove)"]
    for did, dev in sorted(d["devices"].items()):
        if dev.get("disabled"):
            continue
        opts = ["restrict", "pty", f'command="sudo -n {arx_path} remote serve --device {did}"']
        if dev.get("type") in HARDWARE_TYPES:
            opts.append("verify-required" if dev.get("breakglass") else "")
        opts = [o for o in opts if o]
        lines.append(f"{','.join(opts)} {dev['type']} {dev['blob']} arx-remote:{did}")
    return "\n".join(lines) + "\n"


def add_device(name: str, key_line: str, trusted: bool = False, breakglass: bool = False,
               account: str | None = None) -> tuple[bool, str]:
    try:
        k = parse_key(key_line)
    except ValueError as e:
        return False, str(e)
    if breakglass and k["type"] not in HARDWARE_TYPES:
        return False, tr("break-glass needs a FIDO2 hardware key (ssh-keygen -t ed25519-sk -O verify-required)")
    did = hashlib.sha256(k["blob"].encode()).hexdigest()[:8]
    with config.locked("remote"):   # lee, cambia y escribe con el cerrojo de remote.json, como el resto de Arx
        d = load()
        if did in d["devices"]:
            return False, tr("that key is already enrolled as {name} ({id})", name=d["devices"][did].get("name"),
                             id=did)
        d["devices"][did] = {"name": str(name)[:40], "type": k["type"], "blob": k["blob"], "fp": k["fp"],
                             **({"account": account} if account else {}),
                             "trusted": bool(trusted), "breakglass": bool(breakglass),
                             "added_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        _save(d)
        _write_keys(d)
    _record("remote_device_added", "med", tr("arx remote: device {name} ({id}) enrolled: {lvl}", name=name, id=did,
                                               lvl=_level_text(d["devices"][did])))
    return True, did


def _within_wrong_window(t, now: float) -> bool:
    """C2-4: ¿cuenta aún esa palabra incorrecta? Por el tiempo que Arx ha visto pasar (obstime): adelantar la pared no
    vacía la cuenta. Una de antes de esto (solo la hora de pared), o de otra época: con la pared, y la pared atrás no la
    quita (cuenta)."""
    if isinstance(t, dict):
        e = obstime.elapsed(t.get("o"))
        if e is not None:
            return e < WRONG_WORDS_WINDOW_S
        t = t.get("w")
    try:
        return now - float(t) < WRONG_WORDS_WINDOW_S
    except (TypeError, ValueError):
        return False


def _wrong_word(did: str, now: float | None = None) -> bool:
    """Apunta una palabra incorrecta de ese equipo; True si con esta queda desactivado."""
    now = time.time() if now is None else now
    with config.locked("remote"):
        d = load()
        dev = d["devices"].get(did)
        if not dev:
            return False
        recent = [t for t in dev.get("wrong_words") or [] if _within_wrong_window(t, now)] + \
            [{"w": now, "o": obstime.mark()}]
        dev["wrong_words"] = recent[-10:]
        disabled = len(recent) >= WRONG_WORDS_MAX
        if disabled:
            dev["disabled"] = True
        _save(d)
    if disabled:
        _write_keys(d)
        _record("remote_device_disabled", "high", tr("arx remote: device {id} disabled after {n} wrong words", id=did,
                                                       n=WRONG_WORDS_MAX))
    return disabled


def enable_device(did: str) -> bool:
    with config.locked("remote"):
        d = load()
        dev = d["devices"].get(did)
        if not dev:
            return False
        dev.pop("disabled", None)
        dev["wrong_words"] = []
        _save(d)
    _write_keys(d)
    _record("remote_device_enabled", "med", tr("arx remote: device {id} enabled again", id=did))
    return True


def remove_device(did: str) -> bool:
    with config.locked("remote"):
        d = load()
        if d["devices"].pop(did, None) is None:
            return False
        _save(d)
        _write_keys(d)
    _record("remote_device_removed", "info", tr("arx remote: device {id} removed", id=did))
    return True


def vouched_keys() -> dict[str, str]:
    """{huella: nombre} de las llaves de los equipos dados de alta y activos (`vouched_devices`)."""
    return {fp: name for fp, (_did, name) in vouched_devices().items()}


def vouched_devices() -> dict[str, tuple[str, str]]:
    """{huella: (id, nombre)} de los equipos dados de alta y activos, si se puede probar: el authorized_keys de la cuenta
    es, byte a byte, el que sale de esa lista, y el gate reconoce la lista. Si no, ninguno."""
    from arx import accounts
    from arx.modules import selfprotect
    try:
        with open(AUTH_KEYS, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(1 << 20)
    except OSError:
        return {}
    d = config.read_json(_registry_path(), {})
    d = d if isinstance(d, dict) and isinstance(d.get("devices"), dict) else {"devices": {}}
    if text != render_keys(d, _arx_path()):
        return {}
    r = selfprotect.ask_gate({"op": "base", "file": "remote", "content": accounts.base_view("remote", d)}, timeout=2.0)
    if not (r.get("same") if r is not None else not accounts.governed()):
        return {}
    return {str(dev["fp"]): (str(did), str(dev.get("name") or did)) for did, dev in d["devices"].items()
            if isinstance(dev, dict) and dev.get("fp") and not dev.get("disabled")}


# ── desde qué redes entra cada equipo ────────────────────────────────────────
ORIGINS = "remote-origins.json"
NETS_MAX = 256                 # redes que se recuerdan por equipo; de más, se olvida la que hace más que no se usa
_arrivals: list = []           # lo que el guardián acaba de ver entrar: [(id, nombre, dirección)]


def origin_net(ip: str) -> str | None:
    """La red de esa dirección, con la que se cuenta «un sitio»: su /24, o su /48 en IPv6."""
    try:
        a = ipaddress.ip_address(str(ip).partition("%")[0])
    except ValueError:
        return None
    a = getattr(a, "ipv4_mapped", None) or a
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


def arrived(did: str, name: str, ip: str) -> None:
    """El guardián vio entrar a ese equipo dado de alta, con su llave, desde un origen que la base no conoce."""
    if len(_arrivals) < 1000 and (did, name, ip) not in _arrivals:
        _arrivals.append((did, name, ip))


def _origins(enrolled: dict) -> dict:
    """{id: {red: {at, ip, name, told}}} de los equipos que siguen dados de alta."""
    raw = config.read_json(config.state_dir() / ORIGINS, {})
    raw = raw.get("devices") if isinstance(raw, dict) else None
    return {did: {n: v for n, v in nets.items() if isinstance(v, dict)}
            for did, nets in (raw.items() if isinstance(raw, dict) else ())
            if did in enrolled and isinstance(nets, dict)}


def tell_new_networks(cfg: dict) -> str | None:
    """Un equipo que entra por primera vez desde una red se dice por los canales una vez, con la orden que lo retira. Lo
    que no se pudo entregar, o llega en horas de silencio, queda pendiente. Devuelve lo que dijo."""
    from arx import notify
    path = config.state_dir() / ORIGINS
    fresh = list(_arrivals)
    registry = config.read_json(_registry_path(), {})
    enrolled = registry.get("devices") if isinstance(registry, dict) else None
    enrolled = enrolled if isinstance(enrolled, dict) else {}
    origins = _origins(enrolled)
    channels = notify.channels(cfg)
    now = time.time()
    for did, name, ip in fresh:
        net = origin_net(ip)
        if net is None or did not in enrolled:
            continue
        nets = origins.setdefault(did, {})
        old = nets.get(net)
        # sin canales no hay a quién decírselo: el acceso está en el registro
        nets[net] = {**old, "at": now} if old else {"at": now, "ip": ip, "name": name, "told": not channels}
        for gone in sorted(nets, key=lambda n: float(nets[n].get("at") or 0))[:max(0, len(nets) - NETS_MAX)]:
            nets.pop(gone)
    if fresh:
        config.write_json(path, {"devices": origins})
        del _arrivals[:len(fresh)]
    waiting = [(did, net, v) for did, nets in sorted(origins.items()) for net, v in sorted(nets.items())
               if not v.get("told")][:8]
    if not waiting or not channels or notify.muted() or notify.in_quiet_hours(cfg):
        return None
    lines = [tr("The device {name} ({id}) of arx remote came in for the first time from the network {net} (address {ip}, "
                "{at} UTC). If you do not recognise it, remove it on the server:  sudo arx remote remove {id}",
                name=v.get("name") or did, id=did, net=net, ip=v.get("ip"),
                at=time.strftime("%Y-%m-%d %H:%M", time.gmtime(float(v.get("at") or 0)))) for did, net, v in waiting]
    text = "\n".join(lines)
    if "ok" not in notify.send(text, cfg, budget_s=20).values():
        return None                    # no salió por ninguno: otra vez en la próxima vuelta
    for _did, _net, v in waiting:
        v["told"] = True
    config.write_json(path, {"devices": origins})
    return text


def _level_text(dev: dict) -> str:
    if dev.get("breakglass"):
        return tr("read and operate from anywhere; sensitive inside the network, or from outside with break-glass")
    if dev.get("trusted"):
        return tr("read and operate from anywhere; sensitive only inside the network")
    return tr("read and operate (with your code); never sensitive")


def _write_keys(d: dict) -> None:
    from arx.modules import integrity
    if not os.path.isdir(os.path.dirname(AUTH_KEYS)):
        return   # sin `arx remote init`: el registro queda listo para cuando se inicie
    text = render_keys(d, _arx_path())
    fd = os.open(AUTH_KEYS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    integrity.register_own(AUTH_KEYS, text)
    _write_sudoers(d)   # 01-L5: la regla de sudo nombra a cada equipo; cambia con ellos


def _arx_path() -> str:
    """Lo que nombra la regla de sudo y la orden forzada de cada llave: el arx del sistema o, con una instalación con
    pip (arx en /usr/local/bin), el módulo de Arx con su intérprete (service.arx_command)."""
    p = runcmd.tool("arx")
    if p is None:
        from arx.modules import service
        return " ".join(service.arx_command())
    return os.path.realpath(p) if os.path.basename(os.path.realpath(p)) == "arx" else p


# ── dentro o fuera de la red ─────────────────────────────────────────────────
def local_nets(cfg: dict | None, run=runcmd.run) -> list:
    """Las redes que cuentan como «dentro»: las privadas (y de VPN) de las interfaces del servidor y `remote.local_nets`.
    Una IP pública del propio servidor no convierte a internet en «dentro»."""
    nets = []
    try:
        r = run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=10)
        ifaces = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        ifaces = []
    for it in ifaces:
        if it.get("ifname") == "lo":
            continue
        for a in it.get("addr_info") or []:
            try:
                net = ipaddress.ip_interface(f"{a.get('local')}/{a.get('prefixlen')}").network
            except ValueError:
                continue
            if any(net.version == v.version and net.subnet_of(v) for v in INTERNAL_NETS):
                nets.append(net)
    for raw in ((cfg or {}).get("remote") or {}).get("local_nets") or []:
        try:
            nets.append(ipaddress.ip_network(str(raw), strict=False))
        except ValueError:
            continue
    return nets


def inside(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


# ── qué es cada comando ──────────────────────────────────────────────────────
READ, OPERATE, SENSITIVE = "read", "operate", "sensitive"
BREAKGLASS_OK = ("unlock", "blocks lift", "accept", "authorize", "undo", "unblock", "ai pending undo",
                 "ai pending choose")   # «confirm» no: una petición caduca a los 10 min, antes que la espera


def classify(argv: list[str]) -> tuple[str | None, str]:
    """(nivel, nombre) del comando, o (None, motivo) si no se puede por aquí. Lista cerrada: lo que no está, no."""
    from arx.ai import pendings
    if not argv:
        return None, tr("no command")
    if len(argv) > MAX_ARGS or any(len(a) > MAX_ARG_LEN or any(ord(ch) < 32 for ch in a) for a in argv):
        return None, tr("command too long or with control characters")
    a, n, h = argv, len(argv), argv[0]
    if a in (["status"], ["doctor"], ["log", "verify"], ["network", "status"], ["vaccines"], ["proposals"],
             ["protect"], ["blocks"], ["unlock"], ["authorize"], ["accept"], ["undo"]):
        return READ, " ".join(a)
    if h == "metrics" and all(x in ("--json", "--public") or x.isdigit() or x == "--days" for x in a[1:]):
        return READ, "metrics"
    if h == "explain" and n == 2:
        return READ, "explain"
    if h == "ai":
        sub = a[1] if n > 1 else "status"
        if a[1:] in ([], ["status"], ["spend"], ["decisions"], ["learned"]) or (
                sub == "history" and (n == 2 or (n == 4 and a[2] == "-n" and a[3].isdigit()))):
            return READ, f"ai {sub}"
        if sub == "pending":
            ps = a[2] if n > 2 else "list"
            if ps == "list" and n <= 3 or ps == "show" and n <= 4:
                return READ, f"ai pending {ps}"
            if ps == "run" and n == 3:
                return OPERATE, "ai pending run"
            if ps == "undo" and n == 4:
                return (SENSITIVE if pendings.needs_code(a[3]) else OPERATE), "ai pending undo"
            if ps == "choose" and n == 5:
                return (SENSITIVE if pendings.needs_code(a[3], a[4]) else OPERATE), "ai pending choose"
        if a[1:] == ["shadow", "on"]:
            return OPERATE, "ai shadow on"
        if a[1:] == ["shadow", "off"] or (sub == "level" and n >= 3):
            return SENSITIVE, f"ai {sub}"
        return None, tr("not available remotely: do it on the server")
    if h == "blocks" and n == 3 and a[1] in ("keep", "permanent"):
        return OPERATE, f"blocks {a[1]}"
    if h == "blocks" and n == 3 and a[1] in ("lift", "share"):
        return SENSITIVE, f"blocks {a[1]}"
    if h in ("unlock", "authorize", "accept", "undo", "unblock") and n == 2:
        return SENSITIVE, h
    if h == "protect" and a[1:] in (["on"], ["lock"]):
        return OPERATE, f"protect {a[1]}"
    if h == "protect" and n >= 2 and a[1] == "unlock" and (n == 2 or (n == 4 and a[2] == "--minutes" and a[3].isdigit())):
        return SENSITIVE, "protect unlock"
    if h == "notify" and n == 1:
        return OPERATE, "notify"
    if h == "pause" and n == 1:
        return READ, "pause"
    if h == "pause" and (n == 2 or (n == 4 and a[2] == "--reason")):   # rc14: aflojar con plazo
        return SENSITIVE, "pause"
    if a == ["confirm"]:
        return READ, "confirm"
    if h == "confirm" and n == 2:   # 0.1.2 (01-M2): confirmar lo pedido desde un canal
        return SENSITIVE, "confirm"
    if a == ["resume"]:
        return OPERATE, "resume"
    if h == "config":
        sub = a[1] if n > 1 else "show"
        if sub in ("show", "keys") and n <= 3 or sub == "get" and n == 3:
            return READ, f"config {sub}"
        if sub == "set" and n == 4 or sub == "unset" and n == 3:
            return SENSITIVE, f"config {sub}"
    if h == "remote" and n == 3 and a[1] == "cancel":
        return OPERATE, "remote cancel"
    if h == "remote" and a[1:] in (["queue"], ["log"]):
        return READ, f"remote {a[1]}"
    return None, tr("not available remotely: do it on the server")


def perm_for(level: str, name: str, argv: list | None = None) -> str:
    """El permiso de cuenta que pide un comando remoto (rc14). `confirm <id>`: el de esa petición (revisión O10: una
    pausa se confirma con «maintain», no con «decide»)."""
    if name == "confirm" and level == SENSITIVE and argv and len(argv) == 2:
        from arx.modules import confirm
        entry = confirm.find(argv[1])
        from arx import accounts
        return entry["perm"] if entry and entry.get("perm") in accounts.PERMS else "decide"
    if level == READ:
        return "read"
    if level == OPERATE:
        return "operate"
    if name in ("protect unlock", "pause"):
        return "maintain"
    if name.startswith("config") or name in ("ai shadow", "ai level", "blocks share"):
        return "configure"
    return "decide"


def decide(dev: dict, level: str, name: str, is_inside: bool) -> tuple[str, str]:
    """("run"|"schedule"|"deny", motivo)."""
    if level == READ or level == OPERATE:
        return "run", ""
    if dev.get("trusted") and is_inside:
        return "run", ""
    if dev.get("breakglass") and not is_inside:
        if name in BREAKGLASS_OK:
            return "schedule", ""
        return "deny", tr("from outside, break-glass only covers what can be undone: {ops}", ops=", ".join(BREAKGLASS_OK))
    if dev.get("trusted"):
        return "deny", tr("sensitive changes need this device connected from inside the server's network")
    return "deny", tr("this device is not trusted for sensitive changes (arx remote add … --trusted)")


# ── el servicio (la orden forzada) ───────────────────────────────────────────
def _record(kind: str, sev: str, detail: str, **extra) -> None:
    from arx.modules import response
    response.record({"kind": kind, "sev": sev, "detail": detail[:400], **extra})


def _notify(text: str, cfg: dict, offers: list | None = None) -> None:
    try:
        from arx import notify
        notify.send(text, cfg, actions=offers)
    except Exception:  # noqa: BLE001 - el aviso no para la orden
        pass


def _ask(prompt: str, secret: bool, stdin=None) -> str:
    stdin = stdin or sys.stdin
    try:
        if stdin.isatty():
            return (getpass.getpass(prompt) if secret else input(prompt)).strip()
        print(prompt, end="", flush=True, file=sys.stderr)
        return (stdin.readline() or "").strip()
    except (EOFError, KeyboardInterrupt, OSError):
        return ""


def _code_ok(code: str) -> str | None:
    from arx.modules import telegram
    if not config.load_secrets().get("telegram_totp"):
        return tr("this server has no 6-digit code configured: run  arx remote init  on it")
    return telegram._check_code(code)


def _run_cli(argv: list[str], word: str | None) -> int:
    """El comando, como en la terminal del servidor; la palabra (ya comprobada) le llega por su entrada estándar."""
    import io

    from arx import cli
    old = sys.stdin
    sys.stdin = io.StringIO((word + "\n") if word else "")
    try:
        return int(cli.main(argv) or 0)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 1
    except Exception as e:  # noqa: BLE001 - un comando roto no tumba el canal
        print(tr("⚠ the command failed ({name})", name=type(e).__name__))
        return 1
    finally:
        sys.stdin = old


_CODE_FLAGS = ("--code", "-c")
_SIX = re.compile(r"\d{6}")


def _split_code(argv: list[str]) -> tuple[str | None, list[str]]:
    """`--code 123456 status` → («123456», [«status»]). Lo usa la orden forzada y la consola restringida."""
    if len(argv) >= 2 and argv[0] == "--code":
        return argv[1], argv[2:]
    return None, argv


def _shown(argv: list[str], refused: bool = False) -> str:
    """El comando tal como va al registro sellado y a los avisos, sin códigos. Revisión 0.1.2 (01-L7): el argv
    rechazado iba íntegro al registro (y de ahí al testigo); un `--code 123456` mal colocado en la consola quedaba
    escrito. Lo que sigue a `--code`/`-c` se tapa siempre; en un comando rechazado, también cualquier palabra de seis
    dígitos (un código tecleado donde no tocaba)."""
    out, hide = [], False
    for a in argv:
        if hide:
            out.append("******")
            hide = False
        elif a in _CODE_FLAGS:
            out.append(a)
            hide = True
        elif a.startswith("--code="):
            out.append("--code=******")
        elif refused and _SIX.fullmatch(a):
            out.append("******")
        else:
            out.append(shlex.quote(a))
    return " ".join(out)[:200]


def handle(argv: list[str], dev: dict, did: str, origin: str, cfg: dict, code: str | None = None,
           nets: list | None = None, stdin=None, now: float | None = None) -> int:
    """Un comando de un equipo: clasificar, decidir, pedir lo que haga falta, ejecutar o programar, registrar."""
    level, name = classify(argv)
    shown = _shown(argv, refused=level is None)
    where = inside(origin, nets if nets is not None else local_nets(cfg))
    base = {"device": did, "device_name": dev.get("name"), "origin": origin, "inside": where, "command": shown}
    if level is None:
        _record("remote_command", "info", tr("arx remote ({name}, {origin}): refused «{cmd}»: {why}",
                                             name=dev.get("name"), origin=origin, cmd=shown, why=name),
                allowed=False, **base)
        print("⛔ " + name)
        return 2
    from arx import accounts
    acct = dev.get("account") if accounts.exist() else None
    if accounts.exist():
        a = accounts.load()["accounts"].get(acct or "")
        if not a or a.get("status") not in ("active",):
            action, why = "deny", tr("this device belongs to no active account (arx remote add … --account)")
        elif perm_for(level, name, argv) not in accounts.perms_of(a):
            action, why = "deny", tr("the account {a} has no «{p}» permission", a=acct, p=perm_for(level, name, argv))
        elif level in (OPERATE, SENSITIVE) and not accounts.attested("remote"):
            # 0.1.2 · lim-confianza (L3-6): la lista de equipos (remote.json) no es la que dejó alguien con cuenta (root la
            # escribió a mano, o el gate calla): por este canal solo se lee
            action, why = "deny", tr("the list of remote devices was changed without an Arx account (or the gate is "
                                     "not answering): only reading until an account adopts it  sudo arx protect adopt")
            _record("remote_unattested", "crit", why, device=did, origin=origin)
        else:
            action, why = decide(dev, level, name, where)
    else:
        action, why = decide(dev, level, name, where)
    if action == "deny":
        _record("remote_command", "med", tr("arx remote ({name}, {origin}): refused «{cmd}»: {why}",
                                            name=dev.get("name"), origin=origin, cmd=shown, why=why),
                allowed=False, level=level, **base)
        print("⛔ " + why)
        return 2
    word = None
    grant = None
    if acct and level == SENSITIVE:
        # 0.1.2 (01-H2): la clave y el segundo factor de la cuenta se comprueban JUNTOS (los comprueba el gate si
        # manda; antes, el código y luego la clave contra accounts.json). 01-M1: los fallos cuentan por (cuenta,
        # equipo). Con una cuenta con llaves y algo crítico, el segundo factor es la firma de una de ellas
        problem, grant = accounts.session_auth(
            acct, perm_for(level, name, argv), shown, lambda: code or _ask(tr("Your 6-digit code: "), False, stdin),
            lambda: _ask(tr("Security key: "), True, stdin), lambda prompt: _ask(prompt, False, stdin),
            channel=f"remote:{did}")
        if problem:
            # revisión 0.1.2 (O1): con cuentas ya no hay «tres fallos y el equipo queda desactivado»: contaba también un
            # código ya usado, una espera o el gate caído, y obligaba a ir al servidor. Lo cubren la espera por equipo
            # y el tope de 100 fallos en 30 días de la cuenta (arx.throttle)
            _record("remote_command", "high", tr("arx remote ({name}, {origin}): failed authentication for «{cmd}»",
                                                 name=dev.get("name"), origin=origin, cmd=shown),
                    allowed=False, level=level, **base)
            _notify(tr("⚠ arx remote: failed authentication from {name} ({origin}) for «{cmd}».", name=dev.get("name"),
                       origin=origin, cmd=shown), cfg)
            print("⛔ " + problem)
            return 2
    elif level in (OPERATE, SENSITIVE):
        typed = code or _ask(tr("Your 6-digit code: "), False, stdin)
        # 01-M1: los fallos cuentan por (cuenta, equipo): una llave robada no bloquea la terminal ni a otro equipo
        problem = accounts.check_code(acct, typed, channel=f"remote:{did}", perm=perm_for(level, name, argv)) if acct \
            else _code_ok(typed)
        if problem:
            _record("remote_command", "med", tr("arx remote ({name}, {origin}): wrong code for «{cmd}»",
                                                name=dev.get("name"), origin=origin, cmd=shown),
                    allowed=False, level=level, **base)
            print("⛔ " + problem)
            return 2
    if level == SENSITIVE and not acct:
        word = _ask(tr("Authorization word: "), True, stdin)
        ok_word = bool(cfg.get("auth_word")) and config.verify_word(word, cfg.get("auth_word", {}))
        if not ok_word:
            _record("remote_command", "high", tr("arx remote ({name}, {origin}): wrong word for «{cmd}»",
                                                 name=dev.get("name"), origin=origin, cmd=shown),
                    allowed=False, level=level, **base)
            disabled = _wrong_word(did, now)
            _notify(tr("⚠ arx remote: wrong authorization word from {name} ({origin}) for «{cmd}».", name=dev.get("name"),
                       origin=origin, cmd=shown) + ("\n" + tr("The device is now disabled: re-enable it on the server "
                                                               "with  arx remote enable {id}", id=did) if disabled else ""),
                    cfg)
            print("⛔ " + tr("Wrong word. Nothing was done."))
            return 2
    if action == "schedule":
        op = schedule(argv, did, dev, origin, cfg, now)
        print(tr("⏳ Scheduled for {at} UTC (in {m} min). Every alert channel was told; cancel it with:  "
                 "arx remote cancel {id}", at=time.strftime("%H:%M", time.gmtime(op["execute_at"])),
                 m=op["delay_min"], id=op["id"]))
        return 0
    _record("remote_command", "info" if level == READ else "med",
            tr("arx remote ({name}, {origin}, {where}): «{cmd}» ({level})", name=dev.get("name"), origin=origin,
               where=tr("inside") if where else tr("outside"), cmd=shown, level=level),
            allowed=True, level=level, **base)
    if level != READ:
        _notify(tr("🔐 arx remote: {name} ran «{cmd}» from {origin} ({where}).", name=dev.get("name"), cmd=shown,
                   origin=origin, where=tr("inside the network") if where else tr("outside the network")), cfg)
    if argv[:2] == ["remote", "cancel"]:
        ok, msg = cancel(argv[2], by=f"remote:{dev.get('name')}")
        print(("✓ " if ok else "⚠ ") + msg)
        return 0 if ok else 1
    if argv[:2] in (["remote", "queue"], ["remote", "log"]):
        return print_queue() if argv[1] == "queue" else print_log()
    if acct:   # ya autenticado: los comandos no vuelven a preguntar, y solo para lo que su rol permite
        with accounts.preauthorized(acct, grant or accounts._GATE.get("grant")):
            return _run_cli(argv, None)
    return _run_cli(argv, word)


def serve(did: str, env: dict | None = None, stdin=None) -> int:
    """La orden forzada de cada llave. Sin orden: una consola restringida (con `ssh -t`)."""
    env = env if env is not None else os.environ
    cfg = config.load_config()
    dev = load()["devices"].get(did)
    origin = (env.get("SSH_CONNECTION") or env.get("SSH_CLIENT") or "?").split()[0]
    if not dev or dev.get("disabled"):
        _record("remote_command", "high", tr("arx remote: unknown or disabled device {id} from {origin}", id=did,
                                             origin=origin), allowed=False, device=did, origin=origin)
        print("⛔ " + tr("unknown device"))
        return 2
    nets = local_nets(cfg)
    raw = env.get("SSH_ORIGINAL_COMMAND") or ""
    if raw.strip():
        try:
            argv = shlex.split(raw)
        except ValueError:
            print("⛔ " + tr("could not read the command"))
            return 2
        code, argv = _split_code(argv)
        if argv and argv[0] == "arx":
            argv = argv[1:]
        return handle(argv, dev, did, origin, cfg, code, nets, stdin)
    return _console(dev, did, origin, cfg, nets, stdin)


def _console(dev: dict, did: str, origin: str, cfg: dict, nets: list, stdin=None) -> int:
    stdin = stdin or sys.stdin
    where = inside(origin, nets)
    print(tr("Arx remote · {name} · from {origin} ({where}) · {lvl}", name=dev.get("name"), origin=origin,
             where=tr("inside the network") if where else tr("outside the network"), lvl=_level_text(dev)))
    print(tr("«help» lists what you can do here · «exit» to leave"))
    while True:
        try:
            line = input("arx-remote› ") if stdin.isatty() else stdin.readline()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not line:
            return 0
        line = line.strip()
        if line in ("exit", "quit"):
            return 0
        if line in ("help", "?"):
            print(help_text())
            continue
        if not line:
            continue
        try:
            argv = shlex.split(line)
        except ValueError:
            print("⛔ " + tr("could not read the command"))
            continue
        code, argv = _split_code(argv)   # 01-L7: en la consola, `--code 123456 <comando>` vale como en una orden
        if argv and argv[0] == "arx":
            argv = argv[1:]
        handle(argv, dev, did, origin, cfg, code, nets, stdin)


def help_text() -> str:
    return tr(
        "Read (from anywhere): status · doctor · metrics · explain <id> · log verify · blocks · unlock · authorize · "
        "accept · undo · vaccines · proposals · protect · network status · config show|keys|get <key> · "
        "ai [status|history|spend|decisions|learned] · ai pending [list|show <id>] · remote queue|log\n"
        "Operate (your 6-digit code): blocks keep|permanent <ref> · ai pending run · ai pending undo|choose (when it "
        "does not loosen) · ai shadow on · protect on|lock · notify · remote cancel <id>\n"
        "Sensitive (code + word; a trusted device inside the network, or break-glass from outside): unlock <account> · "
        "blocks lift|share <ref> · accept <id> · authorize <id> · undo <id> · unblock <ip> · ai shadow off · "
        "ai level … · protect unlock · config set|unset …")


# ── rompecristales: lo sensible desde fuera, con espera y aviso ──────────────
def _load_queue() -> list:
    q = config.read_json(_queue_path(), [])
    return q if isinstance(q, list) else []


def schedule(argv: list[str], did: str, dev: dict, origin: str, cfg: dict, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    try:
        delay = max(5, min(240, int(((cfg.get("remote") or {}).get("breakglass_delay_min")) or DELAY_DEFAULT_MIN)))
    except (TypeError, ValueError):
        delay = DELAY_DEFAULT_MIN
    op = {"id": hashlib.sha256(f"{did}|{now}|{argv}".encode()).hexdigest()[:8], "device": did,
          "device_name": dev.get("name"), "account": dev.get("account"), "argv": list(argv), "origin": origin,
          "requested_at": now,
          "execute_at": now + delay * 60, "delay_min": delay, "state": "scheduled"}
    with config.locked("remote-queue"):
        q = _load_queue()
        q.append(op)
        config.write_json(_queue_path(), q[-200:])
    shown = " ".join(argv)
    _record("remote_breakglass", "high", tr("arx remote break-glass: {name} from {origin} asked «{cmd}»; it runs in {m} "
                                            "min unless cancelled (id {id})", name=dev.get("name"), origin=origin,
                                            cmd=shown, m=delay, id=op["id"]), op=op["id"], device=did, origin=origin)
    _notify(tr("🚨 Sensitive change requested from OUTSIDE the network with break-glass: «{cmd}» by {name} from {origin}. "
               "It runs at {at} UTC unless you cancel it:  arx remote cancel {id}", cmd=shown, name=dev.get("name"),
               origin=origin, at=time.strftime("%H:%M", time.gmtime(op["execute_at"])), id=op["id"]), cfg,
            [{"action": "remote_cancel", "ref": op["id"], "fp": f"remote:{op['id']}", "sev": "high",
              "kind": "remote_breakglass", "detail": shown[:200], "ttl_s": delay * 60 + 300}])
    return op


def cancel(op_id: str, by: str) -> tuple[bool, str]:
    with config.locked("remote-queue"):
        q = _load_queue()
        op = next((o for o in q if o.get("id") == op_id), None)
        if not op or op.get("state") != "scheduled":
            return False, tr("no scheduled change with id {id}", id=op_id)
        op.update(state="cancelled", cancelled_by=str(by)[:40], cancelled_at=time.time())
        config.write_json(_queue_path(), q)
    _record("remote_breakglass_cancelled", "med", tr("arx remote break-glass {id} cancelled by {by}", id=op_id,
                                                     by=str(by)[:40]), op=op_id)
    return True, tr("cancelled: «{cmd}» will not run", cmd=" ".join(op["argv"]))


def _execute(argv: list[str]) -> tuple[bool, str]:
    """Lo que el rompecristales puede ejecutar, sin la palabra (ya se comprobó al pedirlo): las funciones de siempre."""
    from arx.ai import pendings
    from arx.modules import response
    h = argv[0]
    if h == "unlock":
        msg = response.unlock_account(argv[1])
        return bool(msg) and not response.revert_failed(msg), msg or tr("the account {user} was not locked by Arx",
                                                                       user=argv[1])
    if argv[:2] == ["blocks", "lift"]:
        return response.lift_blocks(argv[2], "remote-breakglass")
    if h == "accept":
        msg = response.accept(argv[1], by="remote-breakglass")
        return bool(msg) and msg.startswith("✓"), msg or tr("no acceptable finding")
    if h == "authorize":
        item = response.authorize_pending(argv[1])
        return bool(item), str((item or {}).get("executed") or tr("no pending action with id {id}", id=argv[1]))
    if h == "undo":
        return response.undo(argv[1])
    if h == "unblock":
        return response.unblock(argv[1], by="remote-breakglass")
    if argv[:3] == ["ai", "pending", "undo"]:
        return pendings.undo(argv[3], "remote-breakglass")
    if argv[:3] == ["ai", "pending", "choose"]:
        return pendings.choose(argv[3], argv[4], "remote-breakglass")
    return False, tr("not allowed with break-glass")


def _still_allowed(o: dict) -> str | None:
    """Al vencer la espera, se vuelve a mirar (revisión rc14, pista D, B8): el equipo sigue dado de alta y activo y,
    con cuentas, su cuenta sigue activa con el permiso. Si en esos minutos borraste la cuenta o el equipo, no corre."""
    from arx import accounts
    dev = (load().get("devices") or {}).get(o.get("device") or "")
    if not dev or dev.get("disabled"):
        return tr("the device was removed or disabled meanwhile")
    if accounts.exist():
        a = accounts.load()["accounts"].get(o.get("account") or dev.get("account") or "")
        level, name = classify(list(o.get("argv") or []))
        if not a or a.get("status") != "active" or level is None or perm_for(level, name, list(o.get("argv") or [])) not in accounts.perms_of(a):
            return tr("its account no longer exists, is not active or lost the permission meanwhile")
    return None


def run_due(cfg: dict, now: float | None = None) -> list[dict]:
    """En el bucle del guardián: lo programado cuyo plazo venció, si nadie lo canceló."""
    now = time.time() if now is None else now
    with config.locked("remote-queue"):
        q = _load_queue()
        due = [o for o in q if o.get("state") == "scheduled" and float(o.get("execute_at") or 0) <= now]
        for o in due:
            o["state"] = "running"
        if due:
            config.write_json(_queue_path(), q)
    done = []
    for o in due:
        why = _still_allowed(o)
        if why:
            ok, msg = False, tr("not run: {why}", why=why)
        else:
            try:
                ok, msg = _execute(o["argv"])
            except Exception as e:  # noqa: BLE001
                ok, msg = False, type(e).__name__
        with config.locked("remote-queue"):
            q = _load_queue()
            for x in q:
                if x.get("id") == o["id"]:
                    x.update(state="done" if ok else "failed", result=str(msg)[:300], done_at=now)
            config.write_json(_queue_path(), q)
        _record("remote_breakglass_done", "high", tr("arx remote break-glass {id} ran «{cmd}»: {msg}", id=o["id"],
                                                     cmd=" ".join(o["argv"]), msg=str(msg)[:200]), op=o["id"], ok=ok)
        _notify(tr("🔐 Break-glass {id} ran «{cmd}» (asked by {name} from {origin}): {msg}", id=o["id"],
                   cmd=" ".join(o["argv"]), name=o.get("device_name"), origin=o.get("origin"), msg=str(msg)[:200]), cfg)
        done.append({**o, "ok": ok, "result": msg})
    return done


def print_queue() -> int:
    q = _load_queue()[-20:]
    if not q:
        print(tr("No break-glass changes."))
    for o in q:
        print(f"  {o['id']}  {time.strftime('%Y-%m-%d %H:%M', time.gmtime(o['requested_at']))}  {o['state']:<10} "
              f"{o.get('device_name')} ({o.get('origin')})  «{' '.join(o['argv'])}»")
    return 0


def print_log(n: int = 30) -> int:
    from arx.modules import logcursor   # 0.1.2 (04-M9): las 3000 últimas desde el final, no el fichero entero
    from arx.redact import printable
    out = []
    for e in logcursor.recent(config.state_dir() / "incidents.jsonl", n=3000):
        if str(e.get("kind", "")).startswith("remote_"):
            out.append(f"  {str(e.get('at', ''))[:19]}  {printable(e.get('detail') or e.get('kind'))}")
    print("\n".join(out[-n:]) if out else tr("Nothing from arx remote yet."))
    return 0


# ── instalar y quitar ────────────────────────────────────────────────────────
def _open_identity_findings() -> set[str]:
    from arx.modules import response
    return {str(e.get("item")) for e in response.load_findings().values()
            if isinstance(e, dict) and e.get("set") == "integrity" and e.get("item") in IDENTITY_FILES
            and not e.get("gone_at")}


_DEVICE_ID = re.compile(r"[0-9a-f]{8}")


def sudoers_text(arx_path: str, d: dict | None = None) -> str:
    """La regla de sudo de `arx-admin`: la pasarela con el id EXACTO de cada equipo dado de alta y activo. Revisión
    0.1.2 (01-L5): antes era `--device *`, y en sudoers ese comodín casa con cualquier resto de la línea: quien llegara
    a ejecutar algo como arx-admin podía hacerse pasar por cualquier equipo o añadir argumentos. Sin equipos no hay
    regla: arx-admin no puede ejecutar nada."""
    d = load() if d is None else d
    ids = sorted(did for did, dev in (d.get("devices") or {}).items()
                 if isinstance(did, str) and _DEVICE_ID.fullmatch(did) and not (dev or {}).get("disabled"))
    text = ("# Arx · arx remote: arx-admin can only run the remote gateway, once per enrolled device (its keys force "
            "this exact command); generated from /etc/arx/remote.json, do not edit\n"
            f'Defaults:{ACCOUNT} !requiretty, env_keep += "SSH_CONNECTION SSH_CLIENT SSH_ORIGINAL_COMMAND"\n')
    if ids:
        cmds = ", \\\n    ".join(f"{arx_path} remote serve --device {did}" for did in ids)
        text += f"Cmnd_Alias ARX_REMOTE = {cmds}\n{ACCOUNT} ALL=(root) NOPASSWD: ARX_REMOTE\n"
    return text


def _write_sudoers(d: dict, run=runcmd.run) -> bool:
    """Deja la regla de sudo al día con los equipos (solo si `arx remote init` ya la instaló). Lo que visudo no
    acepta no se instala: se queda la anterior."""
    if not os.path.exists(SUDOERS):
        return False
    text = sudoers_text(_arx_path(), d)
    tmp = "/etc/sudoers.d/.arx-remote-check"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o440)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        ok = runcmd.tool("visudo") is None or \
            run(["visudo", "-cf", tmp], capture_output=True, timeout=VISUDO_TIMEOUT_S).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if ok:
        _write_root_file(SUDOERS, text, 0o440)
    return ok


def sshd_text() -> str:
    return (f"# Arx · arx remote: {ACCOUNT} only with a key, and nothing but its forced command\n"
            f"Match User {ACCOUNT}\n"
            "    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    AuthenticationMethods publickey\n"
            "    AllowTcpForwarding no\n    AllowStreamLocalForwarding no\n    X11Forwarding no\n"
            "    AllowAgentForwarding no\n    PermitTunnel no\n    PermitUserRC no\n")


def _write_root_file(path: str, text: str, mode: int) -> None:
    from arx.modules import integrity
    tmp = f"{path}.arx-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    integrity.register_own(path, text)


def init(cfg: dict, run=runcmd.run) -> tuple[bool, list[str]]:
    """Crea la cuenta, su sudoers, su bloque de sshd y el código de 6 dígitos si no hay. Idempotente."""
    from arx import totp
    from arx.modules import baseline, proposals, response, service
    out: list[str] = []
    arx_path = _arx_path()
    # B1 (rev-sudopath3): la regla de sudo nombra el intérprete y el módulo de Arx; si otro puede escribirlos, sería root
    writers = service.install_writers()
    if writers:
        return False, out + [tr("others than root can write Arx's interpreter or package ({who}): nothing installed "
                                "(leave them to root only: chown root, chmod go-w)", who="; ".join(writers[:3]))]
    # 1) la cuenta: sin contraseña válida («*», ni siquiera bloqueada con «!», para que sshd acepte su llave)
    try:
        import pwd
        pwd.getpwnam(ACCOUNT)
        out.append(tr("account {a}: already there", a=ACCOUNT))
    except KeyError:
        before = _open_identity_findings()
        response.note_own_write("useradd")
        try:
            r = run(["useradd", "--system", "--home-dir", HOME, "--no-create-home", "--shell", "/bin/sh",
                     "--comment", "Arx remote admin (forced commands only)", ACCOUNT], capture_output=True, text=True,
                    timeout=ACCOUNT_TOOL_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return False, out + [tr("useradd did not answer in {s} s: {a} was not created; run arx remote init again",
                                    s=ACCOUNT_TOOL_TIMEOUT_S, a=ACCOUNT)]
        if r.returncode != 0:
            return False, out + [tr("could not create {a}: {e}", a=ACCOUNT, e=(r.stderr or "").strip()[:200])]
        response.note_own_write("usermod")
        try:
            run(["usermod", "-p", "*", ACCOUNT], capture_output=True, text=True, timeout=ACCOUNT_TOOL_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return False, out + [tr("usermod did not answer in {s} s: {a} was created but sshd may refuse its key; "
                                    "run  sudo usermod -p '*' {a}  and then arx remote init again",
                                    s=ACCOUNT_TOOL_TIMEOUT_S, a=ACCOUNT)]
        # la cuenta nueva es de Arx: a la base, salvo si esos ficheros ya tenían un cambio sin decidir (no se blanquea)
        for path in IDENTITY_FILES:
            if path not in before:
                baseline.accept("integrity", path)
        out.append(tr("account {a}: created (no password, key only)", a=ACCOUNT))
        if before:
            out.append(tr("⚠ {f} already had changes waiting for your decision: the new account will show up there too",
                          f=", ".join(sorted(before))))
    os.makedirs(os.path.dirname(AUTH_KEYS), mode=0o755, exist_ok=True)
    for p in (HOME, os.path.dirname(AUTH_KEYS)):
        os.chown(p, 0, 0)
        os.chmod(p, 0o755)
    _write_keys(load())
    # 2) sudoers: solo la pasarela, y solo para los equipos dados de alta
    text = sudoers_text(arx_path, load())
    tmp = "/etc/sudoers.d/.arx-remote-check"
    with open(tmp, "w") as f:
        f.write(text)
    try:
        ok = runcmd.tool("visudo") is None or \
            run(["visudo", "-cf", tmp], capture_output=True, timeout=VISUDO_TIMEOUT_S).returncode == 0
    except subprocess.TimeoutExpired:
        return False, out + [tr("visudo did not answer in {s} s: nothing installed", s=VISUDO_TIMEOUT_S)]
    finally:
        os.unlink(tmp)
    if not ok:
        return False, out + [tr("visudo rejected the sudoers rule: nothing installed")]
    _write_root_file(SUDOERS, text, 0o440)
    out.append(tr("sudoers: {f}", f=SUDOERS))
    # 3) sshd: solo llave, sin reenvíos (si sshd_config incluye su directorio)
    if proposals._includes_dropins():
        prev = None
        if os.path.exists(SSHD_DROPIN):
            with open(SSHD_DROPIN, newline="\n") as f:
                prev = f.read()
        _write_root_file(SSHD_DROPIN, sshd_text(), 0o644)
        hung = missing = False
        try:   # sin sshd del sistema con que probarlo, no se deja un bloque sin probar
            rejected = run(["sshd", "-t"], capture_output=True, timeout=SSHD_TEST_TIMEOUT_S).returncode != 0
        except subprocess.TimeoutExpired:
            rejected = hung = True
        except OSError:
            rejected = missing = True
        if rejected:
            if prev is None:
                os.unlink(SSHD_DROPIN)
            else:
                _write_root_file(SSHD_DROPIN, prev, 0o644)
            if hung:
                return False, out + [tr("sshd -t did not answer in {s} s: the {a} block was left out; run arx remote "
                                        "init again", s=SSHD_TEST_TIMEOUT_S, a=ACCOUNT)]
            if missing:
                out.append(tr("⚠ sshd could not be run from the system folders to check the {a} block: left out (the "
                              "key options still restrict it)", a=ACCOUNT))
            else:
                out.append(tr("⚠ sshd -t rejected the {a} block: left out (the key options still restrict it)",
                              a=ACCOUNT))
        else:
            proposals._reload_sshd()
            out.append(tr("sshd: {f}", f=SSHD_DROPIN))
    else:
        out.append(tr("⚠ sshd_config does not include sshd_config.d/: the key options (restrict, forced command) "
                      "still apply"))
    allow = _sshd_allowed(run)
    if allow:
        out.append(tr("⚠ sshd has {d}: add {a} to it or it will not be able to log in", d=allow, a=ACCOUNT))
    # 4) el código de 6 dígitos: con cuentas (rc14), el de la cuenta de cada llave; sin ellas, el del servidor
    from arx import accounts
    sec = config.load_secrets()
    if accounts.exist():
        out.append(tr("6-digit codes: each key belongs to an account and uses that account's codes "
                      "(arx remote add … --account <account>)."))
    elif not sec.get("telegram_totp"):
        import socket
        sec["telegram_totp"] = totp.new_secret()
        config.save_secrets(sec)
        out.append(tr("6-digit code: new. Add it to your authenticator (it is also the Telegram one):"))
        out.append("  " + totp.uri(sec["telegram_totp"], f"arx@{socket.gethostname()}"))
    _record("remote_init", "med", tr("arx remote: initialized ({a})", a=ACCOUNT))
    return True, out


def _sshd_allowed(run=runcmd.run) -> str | None:
    if not runcmd.tool("sshd"):
        return None
    try:
        r = run(["sshd", "-T"], capture_output=True, text=True, timeout=SSHD_TEST_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in textlines((r.stdout or "")):
        k, _, v = line.partition(" ")
        if k in ("allowusers", "allowgroups") and ACCOUNT not in v.split():
            return f"{k} {v}"
    return None


def off(run=runcmd.run) -> tuple[bool, list[str]]:
    """Quita el canal: llaves, sudoers, bloque de sshd y la cuenta. El registro de equipos se conserva. (False, …) si la
    cuenta no se pudo quitar."""
    from arx.modules import integrity, proposals, response
    out, ok = [], True
    for path in (AUTH_KEYS, SUDOERS, SSHD_DROPIN):
        if os.path.exists(path):
            integrity.retire_own(path)
            os.unlink(path)
            out.append(tr("removed {f}", f=path))
    proposals._reload_sshd()
    try:
        import pwd
        pwd.getpwnam(ACCOUNT)
        from arx.modules import baseline
        before = _open_identity_findings()
        response.note_own_write("userdel")
        try:
            run(["userdel", ACCOUNT], capture_output=True, text=True, timeout=ACCOUNT_TOOL_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            ok = False
            out.append(tr("userdel did not answer in {s} s: {a} is still there; remove it with  sudo userdel {a}",
                          s=ACCOUNT_TOOL_TIMEOUT_S, a=ACCOUNT))
        else:
            for path in IDENTITY_FILES:
                if path not in before:
                    baseline.accept("integrity", path)
            out.append(tr("account {a} removed", a=ACCOUNT))
    except KeyError:
        pass
    _record("remote_off", "info", tr("arx remote: turned off"))
    return ok, out


# ── CLI ──────────────────────────────────────────────────────────────────────
def register(sub) -> None:
    p = sub.add_parser("remote", help=tr("manage Arx from another terminal over SSH, safely: init, add, remove, status"))
    s = p.add_subparsers(dest="remote_cmd")
    s.add_parser("status", help=tr("the channel, its devices and what is scheduled"))
    s.add_parser("init", help=tr("create the arx-admin account, its sudoers rule and its sshd block (your word)"))
    a = s.add_parser("add", help=tr("enroll a device by its SSH public key (your word)"))
    a.add_argument("name")
    g = a.add_mutually_exclusive_group(required=True)
    g.add_argument("--key", help=tr("the public key line (ssh-ed25519 AAAA… comment)"))
    g.add_argument("--key-file", help=tr("a .pub file"))
    a.add_argument("--trusted", action="store_true",
                   help=tr("it may make sensitive changes, but only when connected from inside the server's network"))
    a.add_argument("--account", help=tr("the Arx account this device acts as (rc14; default: yours)"))
    a.add_argument("--breakglass", action="store_true",
                   help=tr("from outside too, delayed and announced (needs a FIDO2 sk- key with a PIN)"))
    r = s.add_parser("remove", help=tr("remove a device (no word: it only hardens)"))
    r.add_argument("device")
    en = s.add_parser("enable", help=tr("enable again a device disabled after wrong words (your word)"))
    en.add_argument("device")
    c = s.add_parser("cancel", help=tr("cancel a scheduled break-glass change"))
    c.add_argument("id")
    s.add_parser("queue", help=tr("break-glass changes: scheduled, done, cancelled"))
    s.add_parser("log", help=tr("what was done over arx remote"))
    s.add_parser("off", help=tr("remove the channel: keys, sudoers, sshd block and the account"))
    sv = s.add_parser("serve", help=argparse_suppress())
    sv.add_argument("--device", required=True)


def argparse_suppress():
    import argparse
    return argparse.SUPPRESS


def _root() -> bool:
    from arx.modules import response
    if not response._is_linux_root():
        print(tr("This needs root:  sudo arx remote …"))
        return False
    return True


def _word(cfg: dict) -> bool:
    """rc14: gestionar `arx remote` pide una cuenta con «configure», su clave y su código."""
    from arx import accounts
    return accounts.authorize("configure", "remote") is not None


def run(args) -> int:
    cmd = getattr(args, "remote_cmd", None) or "status"
    cfg = config.load_config()
    if cmd == "serve":
        return serve(args.device)
    if cmd == "queue":
        return print_queue()
    if cmd == "log":
        return print_log()
    if cmd == "status":
        import pwd
        try:
            pwd.getpwnam(ACCOUNT)
            have = True
        except KeyError:
            have = False
        print(tr("arx remote: {v}", v=tr("ready (account {a})", a=ACCOUNT) if have and os.path.exists(SUDOERS)
                 else tr("not set up: sudo arx remote init")))
        nets = local_nets(cfg)
        print(tr("  inside the network: {v}", v=", ".join(str(n) for n in nets) or tr("none detected (remote.local_nets)")))
        devs = load()["devices"]
        if not devs:
            print(tr("  devices: none (sudo arx remote add <name> --key-file ~/.ssh/id_ed25519.pub [--trusted])"))
        for did, dev in sorted(devs.items()):
            print(f"  {did}  {dev.get('name'):<16} {dev.get('type')}  {dev.get('fp')}"
                  + (f"   ⛔ {tr('disabled')}" if dev.get("disabled") else ""))
            print(f"            {_level_text(dev)}")
        sched = [o for o in _load_queue() if o.get("state") == "scheduled"]
        if sched:
            print(tr("  ⏳ {n} break-glass change(s) scheduled: arx remote queue", n=len(sched)))
        if have:
            from arx.modules import netguard
            print(tr("  connect:  ssh -t {a}@{h}   (a console)   ·   ssh {a}@{h} status   (one command)",
                     a=ACCOUNT, h=netguard.fqdn()))
        return 0
    if not _root():
        return 1
    if cmd == "init":
        if not _word(cfg):
            return 1
        ok, lines = init(cfg)
        print("\n".join(lines))
        if ok:
            print(tr("✓ Ready. Enroll a device:  sudo arx remote add laptop --key-file ~/.ssh/id_ed25519.pub --trusted"))
        return 0 if ok else 1
    if cmd == "add":
        key = args.key
        if args.key_file:
            try:
                with open(args.key_file, encoding="utf-8", newline="\n") as f:
                    key = f.readline()
            except OSError as e:
                print(tr("cannot read {f}: {e}", f=args.key_file, e=type(e).__name__))
                return 1
        from arx import accounts
        who = accounts.authorize("configure", "remote add")
        if who is None:
            return 1
        account = args.account or (who if who != "word" else None)
        if accounts.exist():
            target = accounts.load()["accounts"].get(account or "")
            actor = accounts.load()["accounts"].get(who) or {}
            if not target or (account != who and not accounts.can_manage(actor, target)):
                print("⚠ " + tr("you can only add devices to your own account or to accounts below yours"))
                return 1
        ok, res = add_device(args.name, key, args.trusted, args.breakglass, account)
        if not ok:
            print("⚠ " + res)
            return 1
        print(tr("✓ {name} enrolled as {id}: {lvl}", name=args.name, id=res, lvl=_level_text(load()["devices"][res])))
        return 0
    if cmd == "remove":
        ok = remove_device(args.device)
        print(tr("✓ removed") if ok else tr("no device {id}", id=args.device))
        return 0 if ok else 1
    if cmd == "enable":
        if not _word(cfg):
            return 1
        ok = enable_device(args.device)
        print(tr("✓ enabled") if ok else tr("no device {id}", id=args.device))
        return 0 if ok else 1
    if cmd == "cancel":
        ok, msg = cancel(args.id, by="cli")
        print(("✓ " if ok else "⚠ ") + msg)
        return 0 if ok else 1
    if cmd == "off":
        ok, lines = off()
        print("\n".join(lines) or tr("nothing to remove"))
        return 0 if ok else 1
    return 1
