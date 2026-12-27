"""Arx · response · confinement: el confinamiento por systemd y cgroups: sin red, sigue corriendo (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import ipaddress
import os
import re
import signal
import stat
import subprocess
import time

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import procid, recon, safepath, vitals
from arx.modules.response import _base, actuators, blocking, freezer, intents, nft, policy
from arx.textio import textlines


# ── confinamiento (decisión E): el programa sigue, pero no sale a la red ──────
# Se mide en el kernel por cgroup v2: un servicio con todos sus procesos, o un proceso suelto que se
# adopta en un scope propio (sus hijos lo heredan). Probado en kernel real (Lima, Ubuntu 24.04):
#  · las respuestas a quien le habla siguen saliendo (`ct direction original` solo corta lo que él
#    inicia), y el resto del host no se entera;
#  · al reiniciar un servicio, systemd crea un cgroup nuevo y una regla con la ruta deja de casar en
#    silencio. Con systemd ≥ 254, `NFTSet=` mete el cgroup nuevo en el set en cada arranque; antes,
#    cada barrido lo repone (hueco: hasta el siguiente barrido);
#  · un slice con guion se anida (`arx-x.slice` cuelga de `arx.slice`): por eso `arxconfine.slice`;
#  · tras un reinicio, el servicio confinado salió una vez a la red antes del primer barrido de Arx.
#    Por eso `NFTSet=` es persistente (no `--runtime`) y `arx-firewall.service` crea la tabla antes de
#    que haya red: systemd mete al servicio en el set desde su primer arranque.
# Sin DNS tampoco: por el resolutor local se puede sacar información.
# Un nivel por profundidad: en un contenedor que comparte el árbol del host, los servicios cuelgan más hondo
_CONFINE_SETS = {n: f"confined{n}" for n in range(2, 7)}
_CONFINE_SLICE = "arxconfine.slice"
_SYSTEMD_DIR = "/etc/systemd/system"
_CONFINE_DROPIN = "90-arx-confine.conf"
_CGROUP_PATH_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}(?:/[A-Za-z0-9@_.:\\-]{1,200}){1,5}$")
_PROTECTED_UNITS = re.compile(r"^(?:ssh|sshd|dbus|dbus-broker|arx|polkit|systemd-[\w-]+|"
                              r"getty@[\w-]*|serial-getty@[\w-]*)\.service$")


def _systemd_nftset() -> bool:
    """¿systemd ≥ 254? Desde ahí repone el cgroup de un servicio en el set al reiniciarlo."""
    out = recon._run(["systemctl", "--version"]) or ""
    m = re.match(r"systemd (\d+)", out)
    return bool(m) and int(m.group(1)) >= 254


def _pin_confinement(name: str, path: str, set_name: str) -> None:
    """Que el confinamiento de un servicio sobreviva a sus reinicios y a los de la máquina.

    systemd ≥ 254: `NFTSet=`. Antes (Ubuntu 22.04, Debian 12): un drop-in con `ExecStartPre`. systemd
    crea el cgroup antes de `ExecStartPre`, así que el set lo tiene antes de que arranque el programa
    (probado en Ubuntu 22.04 real). El `-` hace que un fallo de nft no impida arrancar el servicio."""
    from arx.modules import integrity
    d = os.path.join(_SYSTEMD_DIR, f"{name}.d")
    if _systemd_nftset():
        # revisión N2: en un drop-in PROPIO, no con `systemctl set-property … NFTSet=`: deshacer eso era
        # `set-property … NFTSet=` (vacío), que vacía la lista ENTERA, también el NFTSet= que el administrador tuviera
        # para esa unidad. El drop-in solo añade la entrada de Arx a la lista; quitarlo la quita, y nada más
        text = ("# Arx: confined without outbound network until you decide (arx accept).\n"
                f"[Service]\nNFTSet=cgroup:inet:arx:{set_name}\n")
        target = os.path.join(d, _NFTSET_DROPIN)
    else:
        text = ("# Arx: confined without outbound network until you decide (arx accept).\n"
                f"[Service]\nExecStartPre=-{runcmd.tool('nft') or '/usr/sbin/nft'} add element inet "
                f"arx {set_name} '{{ \"{_exec_escape(path)}\" }}'\n")
        target = os.path.join(d, _CONFINE_DROPIN)
    try:
        os.makedirs(d, exist_ok=True)
        # B98 (rc10, Rocky 9 con systemd 252): sin esto, el guardián avisaba en alto de su propio drop-in como «unidad
        # nueva» (persistencia) justo después de confinar
        integrity.place_own(target, text)
    except OSError as e:
        config.say_unwritten(target, e)
        return
    runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)


def _exec_escape(arg: str) -> str:
    """Un argumento tal cual dentro de una línea Exec*= de systemd (revisión 0.1.2, 03-H15). systemd des-escapa las
    secuencias C en esas líneas (systemd.syntax(7): «any backslashes should be doubled») y expande los `%`: el cgroup de
    una unidad con un guion escapado (`openvpn@mi\\x2dvpn.service`, como lo escribe `systemd-escape`) llegaba a nft como
    `mi-vpn`, otro cgroup, y el confinamiento no se reponía al reiniciar el servicio. Desde systemd 254 se usa `NFTSet=`
    (sin línea de órdenes)."""
    return arg.replace("\\", "\\\\").replace("%", "%%")


def _unpin_confinement(name: str) -> None:
    """Quita lo que Arx puso para que el confinamiento sobreviva a los reinicios: sus drop-ins y, de una versión
    anterior, su entrada de NFTSet= en el control de systemd (sin tocar las del administrador: revisión N2)."""
    if not actuators._UNIT_NAME_RE.match(name):
        return
    changed = False
    for target in (os.path.join(_SYSTEMD_DIR, f"{name}.d", _CONFINE_DROPIN),
                   os.path.join(_SYSTEMD_DIR, f"{name}.d", _NFTSET_DROPIN)):
        changed |= _remove_own_dropin(target)
    changed |= _strip_arx_nftset(name)
    if changed:
        runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)


_NFTSET_DROPIN = "90-arx-nftset.conf"
_ARX_NFTSET = re.compile(r"^NFTSet=.*\binet:arx:confined\d.*$")


def _remove_own_dropin(target: str) -> bool:
    from arx.modules import integrity
    if not os.path.exists(target):
        return False
    integrity.retire_own(target)   # fuera de la base y de las propias ANTES de quitarlo (si no, «removed»)
    try:
        os.unlink(target)
    except OSError:
        return False
    return True


def _strip_arx_nftset(name: str) -> bool:
    """Una versión anterior usaba `systemctl set-property U NFTSet=cgroup:inet:arx:…`, que systemd guarda en
    /etc/systemd/system.control/U.d/50-NFTSet.conf. Se reescribe ese fichero sin las líneas de Arx (si no queda nada,
    se quita): la lista del administrador (en su unidad o en sus drop-ins) vuelve a valer tal cual."""
    path = os.path.join(_SYSTEMD_CONTROL_DIR, f"{name}.d", "50-NFTSet.conf")
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
            lines = textlines(fh.read(65536))
    except OSError:
        return False
    if not any(_ARX_NFTSET.match(ln.strip()) for ln in lines):
        return False
    keep = [ln for ln in lines if not _ARX_NFTSET.match(ln.strip())]
    meaningful = [ln for ln in keep if ln.strip().startswith("NFTSet=") and ln.strip() != "NFTSet="]
    try:
        if not meaningful:
            os.unlink(path)
        else:
            # sin el «NFTSet=» vacío que deja set-property al principio: ese vaciaría también lo del administrador
            body = [ln for ln in keep if ln.strip() != "NFTSet="]
            safepath.put(path, "\n".join(body) + "\n", 0o644)
    except OSError:
        return False
    return True


# ── sesiones SSH ya abiertas: confinar sshd no las corta (B43) ──────────────
_SSH_LIVE_MARK = "arx-ssh-live"


def _pin_ssh_live(levels: set[int]) -> None:
    """Las sesiones SSH ya abiertas sobreviven al confinamiento de sshd. Las reglas de corte piden
    `ct direction original`, pero si conntrack tomó la conexión a mitad de camino (el módulo cargó tarde,
    con las sesiones ya en pie) la dirección la fija el primer paquete visto — si fue uno del servidor,
    sus paquetes casan con «original» y la sesión muere (2 expulsiones reales en la prueba F2). Lo que
    sale del puerto de escucha de sshd son siempre respuestas de sesiones entrantes: pasa, confinado o
    no. Nadie inicia conexiones DESDE ese puerto (lo tiene sshd en escucha), así que la excepción no abre
    salida al servicio confinado: su tráfico nuevo usa puertos efímeros y sigue cayendo."""
    try:
        listing = runcmd.run(["nft", "list", "chain", "inet", "arx", "output"],
                                 capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return
    from arx.modules import tablestate
    ports = sorted(policy.ssh_ports())
    for level in sorted(levels):
        if level not in _CONFINE_SETS or f"{_SSH_LIVE_MARK}-{level}" in listing:
            continue
        tablestate.pinned(ports)   # antes: si no, se tomaría por una regla de otro
        rule = ["nft", "insert", "rule", "inet", "arx", "output", *ssh_live_rule(level, ports)]
        r = runcmd.run([*rule, "comment", f"{_SSH_LIVE_MARK}-{level}"], capture_output=True, text=True, timeout=15)
        if r.returncode != 0:  # un nft viejo sin `comment`: la regla importa más que su etiqueta
            runcmd.run(rule, capture_output=True, text=True, timeout=15)


def ssh_live_rule(level: int, ports: list[int]) -> list[str]:
    return ["tcp", "sport", "{ " + ", ".join(map(str, ports)) + " }", "socket", "cgroupv2", "level", str(level),
            f"@{_CONFINE_SETS[level]}", "accept"]


def _unpin_ssh_live() -> None:
    """Fuera la excepción de sesiones vivas (ya no queda ssh confinado)."""
    try:
        out = runcmd.run(["nft", "-a", "list", "chain", "inet", "arx", "output"],
                             capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return
    for line in textlines(out):
        if _SSH_LIVE_MARK not in line:
            continue
        m = re.search(r"handle (\d+)", line)
        if m:
            runcmd.run(["nft", "delete", "rule", "inet", "arx", "output", "handle", m.group(1)],
                           capture_output=True, text=True, timeout=15)


# ── ssh: sin red de salida, salvo lo que necesita para autenticar (A#1) ─────────
_SSH_UNIT_RE = re.compile(r"^sshd?\.service$")
_ALLOW_DROPIN = "91-arx-confallow.conf"
_AUTH_FILES = {  # (fichero, regex de la línea, puerto por defecto, protocolos)
    "/etc/krb5.conf": (r"^\s*(?:kdc|master_kdc)\s*=\s*(\S+)", 88, ("udp", "tcp")),
    "/etc/ldap/ldap.conf": (r"^\s*URI\s+(.+)$", 389, ("tcp",)),
    "/etc/ldap.conf": (r"^\s*uri\s+(.+)$", 389, ("tcp",)),
    "/etc/nslcd.conf": (r"^\s*uri\s+(.+)$", 389, ("tcp",)),
    "/etc/sssd/sssd.conf": (r"^\s*ldap_(?:backup_)?uri\s*=\s*(.+)$", 389, ("tcp",)),
    "/etc/pam_radius_auth.conf": (r"^\s*([^#\s]+)\s+\S+", 1812, ("udp",)),
    "/etc/raddb/server": (r"^\s*([^#\s]+)\s+\S+", 1812, ("udp",)),
}


def _resolve(host: str) -> list[str]:
    import concurrent.futures
    import socket
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:  # getaddrinfo no tiene límite de tiempo: que un DNS lento no frene la contención
        infos = pool.submit(socket.getaddrinfo, host, None).result(timeout=3)
    except Exception:
        return []
    finally:
        pool.shutdown(wait=False)
    return sorted({i[4][0] for i in infos})


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(65536)
    except OSError:
        return ""


def auth_backends(read=_read_text, resolve=None) -> list[tuple[str, str, int]]:
    """(protocolo, IP, puerto) que sshd necesita para seguir autenticando: DNS y los servidores de
    Kerberos, LDAP o RADIUS de la configuración. Con sssd o nslcd los usa su propio servicio, no sshd:
    sobran, pero no cuestan nada."""
    out, resolve = set(), resolve or _resolve
    resolv = read("/etc/resolv.conf")
    for ip in re.findall(r"^\s*nameserver\s+(\S+)", resolv, re.M) + ["127.0.0.53"]:
        out |= {("udp", ip, 53), ("tcp", ip, 53)}
    for path, (pattern, default, protos) in _AUTH_FILES.items():
        for value in re.findall(pattern, read(path), re.M | re.I):
            for item in value.split():
                m = re.match(r"^(?:(ldaps?)://)?\[?([A-Za-z0-9.:_-]+?)\]?(?::(\d+))?/?$", item.strip(",;"))
                if not m:
                    continue
                port = int(m.group(3)) if m.group(3) else (636 if m.group(1) == "ldaps" else default)
                for ip in resolve(m.group(2)):
                    out |= {(p, ip, port) for p in protos}
    return sorted(x for x in out if 0 < x[2] < 65536)


_SSH_TEMPLATES = ("sshd", "ssh")
_UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/generator", "/run/systemd/generator.late", "/usr/lib/systemd/system",
              "/lib/systemd/system")


def _ssh_templates() -> list[str]:
    """Las plantillas de sshd por conexión de este host (socket con Accept=yes; el generador de ssh de systemd)."""
    from arx.modules import selfprotect
    return [t for t in _SSH_TEMPLATES if selfprotect._cg_isdir(f"{freezer.CGROUP_FS}/system.slice/system-{t}.slice")
            or any(os.path.exists(os.path.join(d, f"{t}@.service")) for d in _UNIT_DIRS)]


def _confine_ssh_instances(allow: list) -> list[dict]:
    """Las conexiones por instancia (sshd@….service) viven en su slice, fuera de ssh.service: el slice entero
    queda sin salida salvo las excepciones. Lo recarga cada instancia al arrancar (ExecStartPre), así que
    vale aunque el slice desaparezca y vuelva, en cualquier versión de systemd."""
    done = []
    nft_bin = runcmd.tool("nft") or "/usr/sbin/nft"
    for t in _ssh_templates():
        path, set_name = f"system.slice/system-{t}.slice", _CONFINE_SETS[2]
        if allow and not _ensure_allow_sets(2):
            continue
        lines = [f"ExecStartPre=-{nft_bin} add element inet arx {name} '{{ {elements} }}'"
                 for name, elements in _allow_elements(path, allow).items()]
        lines.append(f"ExecStartPre=-{nft_bin} add element inet arx {set_name} '{{ \"{path}\" }}'")
        d = os.path.join(_SYSTEMD_DIR, f"{t}@.service.d")
        try:
            os.makedirs(d, exist_ok=True)
            safepath.put(os.path.join(d, _ALLOW_DROPIN), "# Arx: connections without outbound network, except what they need "
                         "to authenticate.\n[Service]\n" + "\n".join(lines) + "\n", 0o644)
        except OSError:
            continue
        for name, elements in _allow_elements(path, allow).items():  # ya, si el slice existe
            runcmd.run(["nft", "add", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                           text=True, timeout=15)
        _nft_cgroup("add", set_name, path)
        done.append({"template": t, "path": path, "set": set_name, "allow": allow})
    if done:
        runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    return done


def _release_ssh_instances(entries) -> list[str]:
    done = []
    for e in entries if isinstance(entries, list) else []:
        t = e.get("template") if isinstance(e, dict) else None
        if t not in _SSH_TEMPLATES:
            continue
        path = f"system.slice/system-{t}.slice"
        _nft_cgroup("delete", _CONFINE_SETS[2], path)
        for name, elements in _allow_elements(path, _valid_allow(e.get("allow"))).items():
            runcmd.run(["nft", "delete", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                           text=True, timeout=15)
        try:
            os.unlink(os.path.join(_SYSTEMD_DIR, f"{t}@.service.d", _ALLOW_DROPIN))
        except OSError:
            pass
        done.append(f"{t}@")
    if done:
        runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    return done


def _valid_allow(items) -> list:
    """Solo formas conocidas, venga de donde venga el estado: nunca texto libre a nft."""
    out = []
    for item in items if isinstance(items, list) else []:
        try:
            proto, ip, port = item
            ip = str(nft._strict_ip(ip))   # 03-H13: sin zona IPv6 (va a nft y a una línea ExecStartPre), canónica
            if proto in ("tcp", "udp") and isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
                out.append((proto, ip, port))
        except (TypeError, ValueError):
            continue
    return out


def _allow_set(level: int, fam: int) -> str:
    return f"confallow{level}v{fam}"


def _ensure_allow_sets(level: int) -> bool:
    """Sets de excepciones y su regla, ANTES del corte (se inserta al principio de la cadena)."""
    try:
        listing = runcmd.run(["nft", "-t", "list", "table", "inet", "arx"], capture_output=True, text=True,
                                 timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return False
    for argv in allow_cmds(level, listing):
        try:
            if runcmd.run(argv, capture_output=True, text=True, timeout=15).returncode != 0:
                return False
        except (OSError, subprocess.TimeoutExpired):
            return False
    return True


def allow_cmds(level: int, listing: str) -> list[list[str]]:
    cmds = []
    for fam, addr in ((4, "ip"), (6, "ip6")):
        name = _allow_set(level, fam)
        if f"set {name} " not in listing:
            cmds.append(["nft", "add", "set", "inet", "arx", name, "{", "typeof", "socket", "cgroupv2", "level",
                         str(level), ".", "meta", "l4proto", ".", addr, "daddr", ".", "th", "dport;", "}"])
        if f"@{name}" not in nft._nft_chain(listing, "output"):
            cmds.append(["nft", "insert", "rule", "inet", "arx", "output", "ct", "direction", "original", "socket",
                         "cgroupv2", "level", str(level), ".", "meta", "l4proto", ".", addr, "daddr", ".", "th",
                         "dport", f"@{name}", "accept"])
    return cmds


def _allow_elements(path: str, allow: list) -> dict[str, str]:
    """{set: elementos nft} para las excepciones de un cgroup."""
    level = path.count("/") + 1
    by_set: dict[str, list[str]] = {}
    for proto, ip, port in allow:
        fam = ipaddress.ip_address(ip).version
        by_set.setdefault(_allow_set(level, fam), []).append(f'"{path}" . {proto} . {ip} . {int(port)}')
    return {name: ", ".join(items) for name, items in by_set.items()}


def _pin_allow(unit: str, path: str, allow: list) -> bool:
    """Carga las excepciones ahora y en cada arranque del servicio (su cgroup cambia al reiniciar)."""
    if not allow or not _ensure_allow_sets(path.count("/") + 1):
        return False
    nft_bin = runcmd.tool("nft") or "/usr/sbin/nft"
    lines = []
    for name, elements in _allow_elements(path, allow).items():
        runcmd.run(["nft", "add", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                       text=True, timeout=15)
        lines.append(f"ExecStartPre=-{nft_bin} add element inet arx {name} '{{ {elements} }}'")
    d = os.path.join(_SYSTEMD_DIR, f"{unit}.d")
    try:
        os.makedirs(d, exist_ok=True)
        safepath.put(os.path.join(d, _ALLOW_DROPIN), "# Arx: what this service needs to keep authenticating while confined.\n"
                     "[Service]\n" + "\n".join(lines) + "\n", 0o644)
    except OSError:
        return False
    runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    return True


def _unpin_allow(unit: str, path: str, allow: list) -> None:
    for name, elements in _allow_elements(path, allow).items():
        runcmd.run(["nft", "delete", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                       text=True, timeout=15)
    try:
        os.unlink(os.path.join(_SYSTEMD_DIR, f"{unit}.d", _ALLOW_DROPIN))
    except OSError:
        return
    runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)


_SYSTEMD_CONTROL_DIR = "/etc/systemd/system.control"  # donde `systemctl set-property` deja NFTSet=


def _pinned_units() -> list[str]:
    """Servicios atados a un set de confinamiento de Arx, se sepa o no por qué (un estado perdido)."""
    found = set()
    for base, fnames in ((_SYSTEMD_CONTROL_DIR, None), (_SYSTEMD_DIR, (_CONFINE_DROPIN, _NFTSET_DROPIN))):
        try:
            dirs = [d for d in os.listdir(base) if d.endswith(".service.d")]
        except OSError:
            continue
        for d in dirs:
            names = list(fnames) if fnames else [n for n in os.listdir(os.path.join(base, d)) if n.endswith(".conf")]
            for n in names:
                try:
                    with open(os.path.join(base, d, n), encoding="utf-8", errors="replace", newline="\n") as f:
                        text = f.read(4096)
                except OSError:
                    continue
                if re.search(r"NFTSet=cgroup:inet:arx:confined\d|inet arx confined\d", text):
                    found.add(d[:-2])
    return sorted(u for u in found if re.match(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$", u))


def release_all_confinements() -> int:
    """Al desinstalar Arx: lo que confinó vuelve a tener red (lo decide quien lo desinstala) y ningún
    servicio queda atado a un set que ya nadie gestiona, ni que una reinstalación volvería a cerrar."""
    n = 0
    with config.locked():
        keep = []
        for b in blocking._load_blocks():
            revert = b.get("revert")
            if isinstance(revert, dict) and revert.get("tool") == "confine":
                _release_confinement(revert)
                n += 1
            elif isinstance(revert, dict) and revert.get("tool") in ("sigstop", "acct_freeze", "ctr_freeze"):
                # tercera ronda (O-N3): lo retenido, igual: sin Arx nadie lo soltaría (las celdas solo se descongelan
                # escribiendo a mano en cgroup.freeze, y parar la zona lo mata). Vuelve a su cgroup y sigue
                try:
                    actuators._apply_revert(revert)
                except Exception as _err:  # noqa: BLE001 - una reversión que falla no puede dejar a medias la desinstalación
                    vitals.swallowed("response.release_all_confinements", _err)
                    pass
                n += 1
            else:
                keep.append(b)
        blocking._save_blocks(keep)
    freezer._stop_hold_area()   # y la zona, con su guardián
    for unit in _pinned_units():  # huérfanos: un estado borrado no puede dejar servicios sin red para siempre
        _unpin_confinement(unit)
        n += 1
    try:
        leftovers = [d for d in os.listdir(_SYSTEMD_DIR) if os.path.exists(os.path.join(_SYSTEMD_DIR, d, _ALLOW_DROPIN))]
    except OSError:
        leftovers = []
    for d in leftovers:
        os.unlink(os.path.join(_SYSTEMD_DIR, d, _ALLOW_DROPIN))
    if leftovers:
        try:
            runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return n


def _nft_setup_confine() -> bool:
    """Sets y reglas del confinamiento. Aparte de _nft_setup: un kernel o un nft sin `socket
    cgroupv2` no debe dejar al host sin el resto de la contención."""
    if not nft._nft_setup():
        return False
    listing = nft._table_listing()
    return listing is not None and nft._run_nft_cmds(confine_cmds(listing))


def confine_cmds(listing: str) -> list[list[str]]:
    cmds = []
    for level, name in _CONFINE_SETS.items():
        if f"set {name} " not in listing:
            cmds.append(["nft", "add", "set", "inet", "arx", name,
                         "{", "typeof", "socket", "cgroupv2", "level", f"{level};", "}"])
        if f"@{name}" not in nft._nft_chain(listing, "output"):
            cmds += [["nft", "add", "rule", "inet", "arx", "output", "meta", "oifname", "!=", "lo",
                      "ct", "direction", "original", "socket", "cgroupv2", "level", str(level),
                      f"@{name}", "drop"],
                     ["nft", "add", "rule", "inet", "arx", "output", "ct", "direction", "original",
                      "socket", "cgroupv2", "level", str(level), f"@{name}", "meta", "l4proto",
                      "{", "tcp,", "udp", "}", "th", "dport", "53", "drop"]]
    return cmds


def _can_confine() -> bool:
    from arx.modules import selfprotect
    return (_base._is_linux_root() and nft._nft_available() and bool(runcmd.tool("busctl"))
            and selfprotect.cg_is_unified(freezer.CGROUP_FS) and _nft_setup_confine())


def _cgroup_of(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8", newline="\n") as f:
            for line in f:
                if line.startswith("0::"):
                    return line.strip()[3:].strip("/")
    except OSError:
        return None
    return None


def _nft_cgroup(action: str, set_name: str, path: str) -> bool:
    if set_name not in _CONFINE_SETS.values() or not _CGROUP_PATH_RE.match(path) or ".." in path:
        return False
    try:
        return runcmd.run(["nft", action, "element", "inet", "arx", set_name, f'{{ "{path}" }}'],
                              capture_output=True, text=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _confine_pid(pid: int) -> dict | None:
    """Confina el servicio de `pid`, o a `pid` en un scope propio. Lo hecho, o None."""
    from arx.modules import provenance  # perezoso: provenance importa este módulo

    if _in_container(pid):
        return None  # W2: nunca se confina por su unidad ni se saca de su contenedor
    unit = provenance.unit_of(pid)
    if unit:
        path, name = unit
        set_name = _CONFINE_SETS.get(path.count("/") + 1)
        if not set_name or _PROTECTED_UNITS.match(name) or not provenance._UNIT_RE.match(name):
            return None
        if not _nft_cgroup("add", set_name, path):
            return None
        _pin_confinement(name, path, set_name)
        return {"unit": name, "path": path, "set": set_name}
    return _adopt_into_scope(pid)


def _in_container(pid) -> bool:
    from arx.modules import containers  # perezoso
    return isinstance(pid, int) and containers.of_process(pid) is not None


def _move_to_scope(pid: int, also: list[int] | None = None) -> dict | None:
    """Mueve el proceso (y `also`, su familia) a un scope propio, `arxconfine-<pid>.scope` bajo arxconfine.slice:
    {"scope", "path", "pid"}, o None (en un contenedor, sin systemd, o no se movió)."""
    scope = f"arxconfine-{pid}.scope"
    pids = [pid] + [p for p in also or [] if isinstance(p, int) and p > 1 and p != pid]
    if any(_in_container(p) for p in pids):
        # W2: sacar un proceso de su contenedor lo libraría de los límites de memoria y procesos del contenedor y
        # rompería el runtime. Quien llama suspende en su lugar; el contenedor entero se contiene aparte.
        return None
    try:
        r = runcmd.run(["busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                            "org.freedesktop.systemd1.Manager", "StartTransientUnit",
                            "ssa(sv)a(sa(sv))", scope, "fail", "2", "PIDs", "au", str(len(pids)), *map(str, pids),
                            "Slice", "s", _CONFINE_SLICE, "0"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    path = _confine_root() + scope
    for _ in range(20):  # systemd mueve el proceso en segundo plano
        if _cgroup_of(pid) == path:
            break
        time.sleep(0.1)
    else:
        return None
    return {"scope": scope, "path": path, "pid": pid}


def _confine_root() -> str:
    """«<raíz de cgroups del sistema>/arxconfine.slice/»: donde viven los scopes de Arx."""
    from arx.modules import provenance as prov
    root = prov.system_root()
    return f"{root}/{_CONFINE_SLICE}/" if root else f"{_CONFINE_SLICE}/"


def _adopt_into_scope(pid: int, also: list[int] | None = None) -> dict | None:
    """Mueve el proceso (y `also`, su familia) a un scope propio y lo deja sin red: solo ellos, no su servicio."""
    sc = _move_to_scope(pid, also)
    if sc is None:
        return None
    set_name = _CONFINE_SETS.get(sc["path"].count("/") + 1)
    if not set_name or not _nft_cgroup("add", set_name, sc["path"]):
        return None
    return {"scope": sc["scope"], "path": sc["path"], "set": set_name, "pid": pid}


def _already_confined(pid: int, revert: dict) -> bool:
    cg = _cgroup_of(pid) or ""
    return f"{_CONFINE_SLICE}/" in f"/{cg}" or any(
        cg == u.get("path") or cg.startswith(str(u.get("path")) + "/") for u in revert.get("units") or [])


def boot_restore() -> str:
    """Al arrancar, antes de que haya red: lo contenido vuelve al kernel (`arx service restore`)."""
    if not (_base._is_linux_root() and nft._nft_available()):
        return tr("requires Linux + root with nftables")
    if not nft._nft_setup():
        return tr("nftables present but the arx table could not be prepared")
    can_confine = _nft_setup_confine()  # el set debe existir cuando systemd arranque a los confinados
    try:   # 0.1.2: la regla del vigía del DNS (arx-dnsearly), antes de que arranque él y antes que la red
        from arx.modules import dnsearly
        dnsearly.ensure_rules()
    except Exception as _err:  # noqa: BLE001 - el arranque nunca se para por esto
        vitals.swallowed("response.boot_restore", _err)
        pass
    try:   # rc10: «solo módulos firmados» antes de que arranquen los servicios (se pierde en cada reinicio)
        from arx.modules import modguard
        modguard.apply_signed(config.load_config())
    except Exception as _err:  # noqa: BLE001 - el arranque nunca se para por esto
        vitals.swallowed("response.boot_restore", _err)
        pass
    # 0.1.2 · apagado: con el directorio de estado aún por montar (un montaje de red llega con la red; uno con nofail,
    # cuando pueda), lo que hay en su lugar no es el estado de este arranque: ni se lee ni se escribe. El guardián
    # repone lo contenido al arrancar, ya con él montado
    try:
        from arx.modules import selfprotect
        state = config.existing_state_dir()
        coming = selfprotect.mounts_to_come([str(state)]) if state is not None else []
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, como siempre
        vitals.swallowed("response.boot_restore", _err)
        coming = []
    if coming:
        return tr("{paths} is not mounted yet: the guard puts containment back in the kernel when it starts",
                  paths=", ".join(coming))
    # revisión de T4 (M1): cada paso por su cuenta; si uno falla, el otro se hace igual, se cuenta y se dice
    broken = tr("could not be checked (an error inside Arx, counted in arx doctor)")
    try:
        reset = nft.restore_kernel_blocks()
        blocks = (reset or {}).get("detail") or tr("nothing was missing")
    except Exception as _err:  # noqa: BLE001 - el arranque nunca se para por esto
        vitals.swallowed("response.boot_restore", _err)
        blocks = broken
    try:
        confined = _restore_confinements() if can_confine else 0
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.boot_restore", _err)
        confined = broken
    try:   # 0.1.2 · egreso: la cadena que corta a los servicios vigilados, antes de que arranque el primero
        from arx.modules import cutchain
        if os.path.exists(cutchain.path()):
            cutchain.lay()
    except Exception as _err:  # noqa: BLE001 - cada servicio la vuelve a poner al arrancar
        vitals.swallowed("response.boot_restore", _err)
    msg = tr("containment back in the kernel: {blocks} · confinements: {confined}", blocks=blocks, confined=confined)
    _base.record({"kind": "boot_restore", "detail": msg})
    return msg


def _confine_plan(pids: list[int]) -> dict:
    """03-H8: lo que `_confine_pid` haría con estos procesos, sin hacerlo (la intención que se anota antes): la unidad
    de cada uno o su scope propio. Un confinamiento de unidad sobrevive a los reinicios (NFTSet= o un drop-in en
    /etc/systemd): sin su registro, ese servicio se quedaría sin red para siempre sin que Arx lo supiera."""
    from arx.modules import provenance  # perezoso: provenance importa este módulo
    plan = {"tool": "confine", "exe": None, "units": [], "scopes": []}
    # revisión independiente: lo que ya confina OTRO bloqueo no entra en el plan (si se adoptara y se deshiciera, se
    # llevaría por delante el confinamiento del otro)
    taken = {str(e.get("path")) for b in blocking._load_blocks() if isinstance(b, dict) and not b.get("intent")
             and isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
             for e in (b["revert"].get("units") or []) + (b["revert"].get("scopes") or []) if isinstance(e, dict)}
    for pid in pids:
        if _in_container(pid) or _already_confined(pid, {}):
            continue
        unit = provenance.unit_of(pid)
        if unit:
            path, name = unit
            set_name = _CONFINE_SETS.get(path.count("/") + 1)
            if set_name and not _PROTECTED_UNITS.match(name) and provenance._UNIT_RE.match(name) \
                    and path not in taken and not any(u["unit"] == name for u in plan["units"]):
                plan["units"].append({"unit": name, "path": path, "set": set_name})
            continue
        path = _confine_root() + f"arxconfine-{pid}.scope"
        if (set_name := _CONFINE_SETS.get(path.count("/") + 1)):
            plan["scopes"].append({"scope": f"arxconfine-{pid}.scope", "path": path, "set": set_name, "pid": pid})
    return plan


def _confine(exe: str, pids: list[int], finding: dict) -> tuple[str, dict | None, list[int]]:
    """Confina lo que puede. Devuelve (estado, revert, pids que NO se pudieron confinar)."""
    revert = {"tool": "confine", "exe": exe, "units": [], "scopes": []}
    left = []
    with intents._write_ahead(finding, {**_confine_plan(pids), "exe": exe}, None) as w:   # 03-H8: anotado antes
        if not w.ok:
            return w.refusal, None, []
        for pid in pids:
            if _already_confined(pid, revert):
                continue
            done = _confine_pid(pid)
            if done:
                revert["units" if "unit" in done else "scopes"].append(done)
            else:
                left.append(pid)
        if not (revert["units"] or revert["scopes"]):
            return "", None, left
        w.commit(revert)
    what = [u["unit"] for u in revert["units"]] + [f"pid {s['pid']}" for s in revert["scopes"]]
    if (finding.get("target") or {}).get("until_trusted"):
        # H20 (campo rc3): una actualización que se está probando: su red vuelve sola si pasa (lo de smbd tras libtalloc2)
        return (tr("confined without outbound network: {what}. It keeps running; its network comes back by itself "
                   "when the update passes the trust checks (if it fails them, you decide)", what=", ".join(what))), \
            revert, left
    return (tr("confined without outbound network: {what}. It keeps running; it does not expire, "
               "you decide", what=", ".join(what))), revert, left


def _release_confinement(revert: dict) -> str:
    done = []
    freed_ssh = False
    for u in revert.get("units") or []:
        name = str(u.get("unit", ""))
        if not re.match(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$", name):
            continue
        _nft_cgroup("delete", str(u.get("set")), str(u.get("path", "")))
        _unpin_confinement(name)
        if isinstance(u.get("allow"), list):
            _unpin_allow(name, str(u.get("path", "")), _valid_allow(u["allow"]))
        freed_ssh = freed_ssh or bool(_SSH_UNIT_RE.match(name))
        done.append(name)
    for sc in revert.get("scopes") or []:
        _nft_cgroup("delete", str(sc.get("set")), str(sc.get("path", "")))
        done.append(f"pid {sc.get('pid')}")
    freed_ssh = freed_ssh or bool(revert.get("templates"))
    done += _release_ssh_instances(revert.get("templates"))
    if freed_ssh:  # si otro bloqueo sigue teniendo ssh confinado, el próximo barrido la repone
        _unpin_ssh_live()
    _brake_thaw(revert.get("stopped") or [], revert.get("births") if isinstance(revert.get("births"), dict) else None)   # fuera del freno del núcleo antes de reanudar nada
    for path in revert.get("frozen_cgroups") or []:  # primero descongelar el scope, luego SIGCONT
        if isinstance(path, str):
            freezer._freeze_cgroup(path, False)
    exe = revert.get("exe")
    exes = revert.get("stopped_exes") if isinstance(revert.get("stopped_exes"), dict) else {}
    for pid in revert.get("stopped") or []:
        mine = exes.get(str(pid), exe)  # cada miembro de la familia, con su propio programa
        # anti reutilización de PID: solo si sigue siendo el mismo programa, y por pidfd
        if isinstance(pid, int) and pid > 1 and isinstance(mine, str) and _base._signal(pid, signal.SIGCONT, exe=mine):
            done.append(f"pid {pid}")
    return tr("network restored to: {what}", what=", ".join(done) or "—")


def _brake_thaw(pids, births: dict | None = None) -> None:
    """Lo que Arx reanuda tampoco queda frenado en el núcleo (rc9, kbrake): lo suelta el gate en un par de segundos."""
    try:
        from arx.modules import kbrake
        kbrake.request_thaw(list(pids or []), births)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._brake_thaw", _err)
        pass


# Revisión de seguridad de la fase 1: un programa compartido (una shell, un intérprete, un demonio del sistema) nunca
# se contiene «entero». Un usuario sin privilegios lanzaba `bash -c '…' xmrig` y la contención se extendía a todas las
# bash del host (las de root también); un contenedor llamaba /usr/sbin/sshd a su binario y se paraba el sshd del host.
_SHARED_EXE_RE = re.compile(r"^(?:(?:ba|da|z|k|c|tc|fi|a|mk|yash|r)?sh|busybox|toybox|python[\d.]*|pypy[\d.]*|"
                            r"perl[\d.]*|ruby[\d.]*|php[\w.-]*|node(?:js)?|deno|bun|java|lua[\d.]*|tclsh[\d.]*|"
                            r"awk|gawk|mawk|sudo|su|env|nohup|setsid|timeout|xargs|sleep|stdbuf|nice|ionice|"
                            r"systemd[\w-]*|containerd[\w-]*|runc|crun|conmon|dockerd|docker[\w-]*|kubelet|"
                            r"sshd(?:-session|-auth)?|auditd|rsyslogd|cron|crond|dbus-[\w-]+)$")


def shared_exe(exe: str) -> bool:
    """¿Un programa que usan todos (una shell, un intérprete, un demonio del sistema)? Por su nombre Y porque lo puso root
    donde solo root escribe (procid.shared: dueño root, su ruta real, sin FUSE ni sitios de usuario; revisión 0.1.2,
    03-H1, y regresión de 03-H12 en contención-acciones): un dropper en /tmp/.x/bash, /dev/shm/sleep, /tmp/.x/node o
    ~/.cache/python3 no se comparte con nadie, así que se copia como evidencia, va a la cuarentena y la contención alcanza
    a todos sus procesos. Los nombres: la lista amplia de contención-acciones (_SHARED_EXE_RE), los demonios protegidos
    (procid.DAEMON_NAMES) y los intérpretes de Python (procid.INTERPRETER_RE). Fusión de las dos pistas."""
    return procid.shared(exe, lambda base: base in procid.DAEMON_NAMES or bool(_SHARED_EXE_RE.match(base))
                         or bool(procid.INTERPRETER_RE.match(base)))


def _extend_containment(blk: dict) -> int:
    """Un proceso nuevo del mismo programa (cron, un reinicio) no se escapa de lo ya decidido. Nunca un programa
    compartido ni nada del propio Arx: lo que se decidió fue sobre UN programa soltado, no sobre /bin/bash."""
    revert = blk.get("revert") if isinstance(blk.get("revert"), dict) else {}
    exe, tool = revert.get("exe"), revert.get("tool")
    if tool not in ("sigstop", "confine") or not isinstance(exe, str) or revert.get("pid_only") \
            or not _base._is_linux_root() or shared_exe(exe):
        return 0
    from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
    if tool == "sigstop" and exe.startswith(baseline._SYSTEM_DIRS):
        return 0   # 03-H12: los procesos nuevos de un programa del sistema no se suspenden «por ser ese programa»
    births: dict = {}
    pids = [p for p in actuators._pids_for_exe(exe, births) if p > 1 and p != os.getpid() and not actuators._spared(p)]
    if tool == "sigstop":
        cands = [p for p in pids if p not in (revert.get("pids") or [])]
        plan = {"tool": "sigstop", "exe": exe, "pids": cands, "pid_only": True,
                **({"births": actuators._births_json(births, cands)} if actuators._births_json(births, cands) else {})}
    else:
        cands = [p for p in pids if not _already_confined(p, revert) and p not in (revert.get("stopped") or [])]
        plan = {**_confine_plan(cands), "exe": exe, "stopped": cands}
    if not cands:
        return 0
    # Lo que se va a hacer, anotado antes (03-H8), como en la contención primera: si Arx cae entre parar a los nuevos y
    # apuntarlos en su bloqueo, reconcile_intents los encuentra (parados y sin registro no se queda nadie)
    note = {"kind": "containment_extended", "sev": blk.get("sev") or "high", "detail": blk.get("detail"),
            "fp_key": f"{blk.get('fp')}|extended"}
    with intents._write_ahead(note, plan, None) as w:
        if not w.ok:
            return 0
        part = _extend_now(blk, tool, exe, cands, births)
        if not part:
            return 0
        new = list(dict.fromkeys([*(part.get("pids") or []), *(part.get("stopped") or []),
                                  *(s.get("pid") for s in part.get("scopes") or [] if isinstance(s, dict))]))
        # Al bloqueo tal como está AHORA (el cerrojo estuvo suelto mientras se actuaba): lo nuevo se suma a lo suyo, sin
        # pisar lo que otro cambió entre medias. Si ya no está (una persona lo levantó), lo recién hecho se deshace: su
        # decisión manda, y nada queda parado o sin red sin un bloqueo que lo suelte
        if not _merge_into(blk.get("fp"), tool, exe, part):
            undone = actuators._apply_revert(part)
            _base.record({"kind": "containment_extension_undone", "sev": "med", "detail": blk.get("detail"),
                          "result": tr("the block was lifted while new processes of {exe} were being contained: "
                                       "undone ({done})", exe=exe, done=undone)})
            return 0
    _base.record({"kind": "containment_extended", "detail": blk.get("detail"), "result": new})
    return len(new)


def _extend_now(blk: dict, tool: str, exe: str, cands: list[int], births: dict) -> dict | None:
    """Contiene a los nuevos y devuelve SOLO lo que hizo, en la forma de su reversión (o None si nada)."""
    if tool == "sigstop":
        new = [p for p in cands if _base._signal(p, signal.SIGSTOP, **actuators._identity_of(exe, births, p))]
        if not new:
            return None
        part = {"tool": "sigstop", "exe": exe, "pids": new,
                **({"births": actuators._births_json(births, new)} if actuators._births_json(births, new) else {})}
        if blk.get("hold"):   # 03-H10: lo retenido, retenido de verdad también para los nuevos (su celda)
            cell = {**part, "frozen": [], "origins": {}}
            if freezer._freeze_held(cell):
                part = cell
        return part
    part = {"tool": "confine", "exe": exe, "units": [], "scopes": [], "stopped": []}
    for pid in cands:
        done = _confine_pid(pid)
        if done:
            part["units" if "unit" in done else "scopes"].append(done)
        elif _base._signal(pid, signal.SIGSTOP, **actuators._identity_of(exe, births, pid)):
            part["stopped"].append(pid)   # no se pudo confinar: suspendido hasta que decidas, nunca libre y con red
    return part if part["units"] or part["scopes"] or part["stopped"] else None


def _merge_into(fp, tool: str, exe: str, part: dict) -> bool:
    """Suma `part` a la reversión del bloqueo `fp` tal como está en el registro ahora. False si ya no está."""
    with config.locked():   # 03-H7: leer y escribir dentro
        blocks = blocking._load_blocks()
        for b in blocks:
            rv = b.get("revert") if isinstance(b, dict) else None
            if b.get("fp") != fp or b.get("intent") or not isinstance(rv, dict) or rv.get("tool") != tool \
                    or rv.get("exe") != exe:
                continue
            for key in ("pids", "stopped", "frozen"):
                if part.get(key):
                    rv[key] = list(dict.fromkeys([*(rv.get(key) or []), *part[key]]))
            for key in ("units", "scopes"):
                if part.get(key):
                    have = {str(e.get("path")) for e in rv.get(key) or [] if isinstance(e, dict)}
                    rv[key] = [*(rv.get(key) or []), *(e for e in part[key] if str(e.get("path")) not in have)]
            for key in ("births", "origins"):
                if part.get(key):
                    rv[key] = {**(rv.get(key) or {}), **part[key]}
            blocking._save_blocks(blocks)
            return True
    return False


def _restore_confinements(report: dict | None = None) -> int:
    """Tras un reinicio o un `flush`, los confinamientos vuelven: no caducan. En `report["failed"]` cuenta lo que no
    se pudo comprobar o reponer (entonces no se da el estado por bueno)."""
    from arx.modules import selfprotect
    restored = 0
    report = report if report is not None else {}
    report.setdefault("failed", 0)
    asked: set = set()  # varios bloqueos pueden recordar el mismo confinamiento: una pregunta a nft por cada uno
    for b in blocking._load_blocks():
        revert = b.get("revert")
        if not (isinstance(revert, dict) and revert.get("tool") == "confine") or b.get("intent"):
            continue   # 03-H8: lo que aún es una intención lo decide quien la anotó o reconcile_intents
        for entry in (revert.get("units") or []) + (revert.get("scopes") or []):
            path, set_name = str(entry.get("path", "")), str(entry.get("set", ""))
            if (path, set_name) in asked or set_name not in _CONFINE_SETS.values() \
                    or not _CGROUP_PATH_RE.match(path) or ".." in path:
                continue   # 03-H13: lo que va a nft, validado también al reponer (el registro se puede editar)
            asked.add((path, set_name))
            try:   # desde la copia del árbol: un cgroup tapado por un montaje no se queda sin su confinamiento
                if not stat.S_ISDIR(selfprotect._cg_stat(f"{freezer.CGROUP_FS}/{path}").st_mode):
                    continue
            except selfprotect.NoTree:
                report["failed"] += 1   # sin poder mirarlo no se da por parado (cg_tree_findings lo dice)
                continue
            except OSError:
                continue  # el servicio está parado o el proceso ya no existe
            try:
                there = runcmd.run(["nft", "get", "element", "inet", "arx", set_name,
                                        f'{{ "{path}" }}'], capture_output=True, timeout=15).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                report["failed"] += 1
                continue
            if not there and not _nft_cgroup("add", set_name, path):
                report["failed"] += 1
            elif not there:
                restored += 1
                if entry.get("unit"):
                    _pin_confinement(str(entry["unit"]), path, set_name)
                if entry.get("unit") and isinstance(entry.get("allow"), list):
                    _pin_allow(str(entry["unit"]), path, _valid_allow(entry["allow"]))
        for e in revert.get("templates") or []:  # las conexiones por instancia: el slice, si ya existe
            if isinstance(e, dict) and e.get("template") in _SSH_TEMPLATES and selfprotect._cg_isdir(
                    f"{freezer.CGROUP_FS}/system.slice/system-{e['template']}.slice"):
                path = f"system.slice/system-{e['template']}.slice"
                for name, elements in _allow_elements(path, _valid_allow(e.get("allow"))).items():
                    runcmd.run(["nft", "add", "element", "inet", "arx", name, f"{{ {elements} }}"],
                                   capture_output=True, text=True, timeout=15)
                if _nft_cgroup("add", _CONFINE_SETS[2], path):
                    restored += 1
    live = set()
    for b in blocking._load_blocks():  # con ssh confinado, la excepción de sesiones vivas vuelve también
        r = b.get("revert")
        if not (isinstance(r, dict) and r.get("tool") == "confine"):
            continue
        if any(_SSH_UNIT_RE.match(str(u.get("unit", ""))) for u in r.get("units") or []):
            live.add(str(next(iter(r.get("units") or []), {}).get("path", "")).count("/") + 1)
        if r.get("templates"):
            live.add(2)
    if live:
        _pin_ssh_live(live)
    return restored


def _confined_already(set_name: str, cgroup: str) -> bool:
    """¿Este cgroup ya está en el set? La re-aplicación (drop-in, set-property, daemon-reload de nuevo)
    no aporta nada y cada una fue una sacudida para las sesiones vivas (B43)."""
    try:
        return runcmd.run(["nft", "get", "element", "inet", "arx", set_name, f'{{ "{cgroup}" }}'],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _confine_unit(unit: str, cgroup: str, finding: dict) -> tuple[str, dict | None]:
    """Confina un servicio entero por su cgroup: lo que arranque dentro, también un intérprete compartido
    (sh, python), queda sin red, y solo eso. Si no está corriendo, `NFTSet=` lo confina al arrancar."""
    from arx.modules import provenance  # perezoso: provenance importa este módulo
    if not (provenance._UNIT_RE.match(unit) and _CGROUP_PATH_RE.match(cgroup)
            and cgroup.rsplit("/", 1)[-1] == unit):
        return tr("invalid service: nothing confined"), None
    set_name = _CONFINE_SETS.get(cgroup.count("/") + 1)
    if not set_name or not _can_confine():
        return tr("confinement is not possible on this host: decide yourself (arx accept, or stop {unit})",
                  unit=unit), None
    is_ssh = bool(_SSH_UNIT_RE.match(unit))
    if _confined_already(set_name, cgroup):
        # Ya confinado: solo se registra este hallazgo (para que también sea liberable); ni drop-ins,
        # ni set-property, ni daemon-reload otra vez.
        revert = {"tool": "confine", "exe": None, "units": [{"unit": unit, "path": cgroup, "set": set_name}],
                  "scopes": []}
        blocking.register_block(finding, revert, ttl_min=None)
        return tr("{unit} was already confined; nothing re-applied", unit=unit), revert
    entry = {"unit": unit, "path": cgroup, "set": set_name}
    if is_ssh:  # sin salida, pero con DNS y sus servidores de autenticación; la entrada, intacta
        entry["allow"] = [list(x) for x in auth_backends()]
    plan = {"tool": "confine", "exe": None, "units": [entry], "scopes": []}
    if is_ssh:   # lo que _confine_ssh_instances tocaría (sus drop-ins sobreviven a un reinicio)
        plan["templates"] = [{"template": t, "path": f"system.slice/system-{t}.slice", "set": _CONFINE_SETS[2],
                              "allow": entry["allow"]} for t in _ssh_templates()]
    with intents._write_ahead(finding, plan, None) as w:   # 03-H8: anotado antes de los drop-ins y del set
        if not w.ok:
            return w.refusal, None
        if is_ssh:
            if not _pin_allow(unit, cgroup, _valid_allow(entry["allow"])):
                return tr("could not prepare what {unit} needs to keep authenticating: not confined", unit=unit), None
            _pin_ssh_live({cgroup.count("/") + 1, 2})  # antes de cerrar: las sesiones abiertas no se cortan
        _nft_cgroup("add", set_name, cgroup)
        _pin_confinement(unit, cgroup, set_name)
        revert = {"tool": "confine", "exe": None, "units": [entry], "scopes": []}
        what = unit
        if is_ssh:  # y las conexiones por instancia, si las hay
            revert["templates"] = _confine_ssh_instances(_valid_allow(entry["allow"]))
            what += "".join(f", {t['template']}@" for t in revert["templates"])
        w.commit(revert)
    note = tr("; your open SSH sessions keep working") if is_ssh else ""
    return tr("confined without outbound network: {what}. It keeps running; it does not expire, "
              "you decide{note}", what=what, note=note), revert
