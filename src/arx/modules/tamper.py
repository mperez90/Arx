"""Arx · tamper: lo que un intruso apaga para que no le estorbe ni le vean (A4, 0.1.0)

Atomic Red Team (Ubuntu 24.04, Debian 13, Rocky 9) dejó sin ver tres cosas que un intruso hace casi siempre
y que no dependen de ningún servicio:

  · El cortafuegos del host: `iptables -F`, `nft flush ruleset`, una política que pasa de drop a accept, la regla que
    cerraba un puerto. Se mira la generación de nf_tables en cada barrido (una petición netlink, sin proceso); solo si
    cambió se lista el conjunto de reglas (`nft -j`) y se compara con la vez anterior, cadena base a cadena base (las
    que cuelgan de un hook: lo que de verdad filtra). Quién lo hizo lo dice el propio núcleo: cada transacción avisa
    al grupo NFNLGRP_NFTABLES con el pid y el nombre del proceso que la confirmó. La tabla de Arx no cuenta (la juzga
    response) y los que gestionan sus propias cadenas (docker, kube-proxy, fail2ban, CrowdSec…) tampoco quitan
    defensas de una cadena base.
  · Los sysctl que protegen el núcleo: ASLR (`kernel.randomize_va_space=0`), ptrace, enlaces protegidos, eBPF sin
    privilegios… y los dos que dan persistencia como root: `kernel.core_pattern` con una tubería a un programa y
    `kernel.modprobe`. Se aprenden con la base (conjunto `sysctl`, «clave=valor»); un valor más débil que todo lo
    aprendido es un aviso, uno más fuerte se adopta (endurecer después del sellado también se defiende).
  · Los registros: syslog/messages, kern.log, wtmp, btmp y lastlog borrados o vaciados sin que los rote nadie (el de
    autenticación ya lo vigila sensors). Una rotación deja su copia al lado (`.1`, `-AAAAMMDD`, `.gz`) recién hecha; un
    borrado o un `> /var/log/messages`, no.

Coste en reposo: una petición netlink, ~15 lecturas de /proc/sys y ~8 `stat` por barrido.
"""
from __future__ import annotations

import glob
import os
import re
import socket
import struct
import time

from arx import runcmd
from arx.i18n import tr
from arx.modules import boxrules
from arx.textio import textlines
from arx.statelock import serialized

# ── el cortafuegos del host ──────────────────────────────────────────────────
NFNLGRP_NFTABLES = 7
SOL_NETLINK, NETLINK_ADD_MEMBERSHIP = 270, 1
_NFT_MSG_NEWGEN = 15
_NFTA_GEN_ID, _NFTA_GEN_PROC_PID, _NFTA_GEN_PROC_NAME = 1, 2, 3
_NFNL_SUBSYS_NFTABLES = 10
LIST_TIMEOUT_S = 10
LIST_MIN_GAP_S = 30.0        # como mucho un listado por barrido…
LIST_COST_FACTOR = 20        # …y, si listar es caro (miles de reglas de Kubernetes), 20 veces lo que tardó
COMMITTERS_KEEP = 64
# quienes gestionan sus propias cadenas: si confirman la transacción, no es un intruso quitando defensas
MANAGERS = ("dockerd", "docker-proxy", "containerd", "kube-proxy", "kubelet", "calico-node", "cilium-agent",
            "flanneld", "netavark", "podman", "libvirtd", "lxd", "incusd", "fail2ban-server", "crowdsec",
            "crowdsec-firewa", "sshguard", "arx", "arx-gate")
TOOLS_ADMIN = ("firewalld", "firewall-cmd", "ufw")     # la herramienta del sistema: un admin, casi siempre
_fw: dict = {"gen": None, "snap": None, "listed_at": -1e9, "cost": 0.0, "sock": None, "sock_err": None,
             "committers": [], "lost": False, "foreign": False, "announced": None}
# Mensajes de nf_tables que no cambian nada (consultas, el propio aviso de generación, trazas). Cualquier otro tipo, aunque
# sea nuevo en un núcleo futuro, cuenta como cambio: ante la duda, se lista.
_NOOP_TYPES = frozenset({1, 4, 7, 10, 13, 15, 16, 17, 19, 21, 23, 25})
_NFPROTO_INET = 1


def _subscribe():
    if _fw["sock"] is not None or _fw["sock_err"]:
        return _fw["sock"]
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 12)   # NETLINK_NETFILTER
        s.bind((0, 0))
        s.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, NFNLGRP_NFTABLES)
        _fw["sock"] = s
    except (OSError, AttributeError, ValueError) as e:
        _fw["sock_err"] = type(e).__name__
    return _fw["sock"]


def foreign_change(data: bytes) -> bool:
    """¿Algún cambio del bloque toca algo que no sea la tabla de Arx (inet arx)? El nombre de la tabla es el atributo 1
    en todos los mensajes de cambio (tabla, cadena, regla, set, elementos, objeto, flowtable)."""
    off = 0
    while off + 16 <= len(data):
        ln, mtype = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            return True   # un bloque que no se entiende: ante la duda, cambio
        if mtype >> 8 == _NFNL_SUBSYS_NFTABLES and (mtype & 0xFF) not in _NOOP_TYPES:
            family = data[off + 16] if ln >= 20 else -1
            table = None
            a = off + 20
            while a + 4 <= off + ln:
                alen, atype = struct.unpack_from("=HH", data, a)
                if alen < 4:
                    break
                if atype & 0x3FFF == 1:
                    table = data[a + 4:a + alen].split(b"\0", 1)[0]
                    break
                a += (alen + 3) & ~3
            if not (family == _NFPROTO_INET and table == b"arx"):
                return True
        off += (ln + 3) & ~3
    return False


def parse_newgen(data: bytes) -> list[tuple[int, int, str]]:
    """(generación, pid, proceso) de cada aviso NFT_MSG_NEWGEN de un bloque leído del grupo NFNLGRP_NFTABLES."""
    out, off = [], 0
    want = (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_NEWGEN
    while off + 16 <= len(data):
        ln, mtype = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            break
        if mtype == want and ln >= 20:
            gen = pid = None
            name = ""
            a = off + 20
            while a + 4 <= off + ln:
                alen, atype = struct.unpack_from("=HH", data, a)
                if alen < 4:
                    break
                body = data[a + 4:a + alen]
                kind = atype & 0x3FFF
                if kind == _NFTA_GEN_ID and len(body) >= 4:
                    gen = struct.unpack("!I", body[:4])[0]
                elif kind == _NFTA_GEN_PROC_PID and len(body) >= 4:
                    pid = struct.unpack("!I", body[:4])[0]
                elif kind == _NFTA_GEN_PROC_NAME:
                    name = body.split(b"\0", 1)[0].decode("utf-8", "replace")[:32]
                a += (alen + 3) & ~3
            if gen is not None:
                out.append((gen, pid or 0, name))
        off += (ln + 3) & ~3
    return out


def _drain_committers() -> None:
    s = _subscribe()
    if s is None:
        return
    while True:
        try:
            data = s.recv(1 << 18)
        except BlockingIOError:
            return
        except OSError:   # ENOBUFS: el núcleo tiró avisos (una avalancha de docker); quién lo hizo ya no se sabe
            _fw["lost"] = True
            continue
        if not data:
            return
        if foreign_change(data):
            _fw["foreign"] = True
        for gen, pid, name in parse_newgen(data):
            _fw["committers"].append((gen, pid, name))
            _fw["announced"] = gen if _fw["announced"] is None else max(_fw["announced"], gen)
        del _fw["committers"][:-COMMITTERS_KEEP]


def _verdicts(expr: list) -> tuple[bool, bool]:
    """(¿termina en drop/reject?, ¿termina en accept?) de las expresiones de una regla de `nft -j`."""
    drop = accept = False
    for e in expr or ():
        if not isinstance(e, dict):
            continue
        if "drop" in e or "reject" in e:
            drop = True
        elif "accept" in e:
            accept = True
        elif isinstance(e.get("xt"), dict) and str(e["xt"].get("name", "")).upper() in ("REJECT", "DROP"):
            drop = True
    return drop, accept


def summarize(listing: dict) -> dict:
    """{«familia tabla cadena»: {policy, rules, drops}} de las cadenas base (con hook), sin la tabla de Arx."""
    chains: dict[str, dict] = {}
    for obj in (listing or {}).get("nftables") or ():
        if not isinstance(obj, dict):
            continue
        c = obj.get("chain")
        if isinstance(c, dict) and c.get("hook") and not (c.get("family") == "inet" and c.get("table") == "arx"):
            key = f"{c.get('family')} {c.get('table')} {c.get('name')}"
            chains[key] = {"policy": str(c.get("policy") or "accept"), "rules": 0, "drops": 0, "hook": c.get("hook")}
    for obj in (listing or {}).get("nftables") or ():
        r = obj.get("rule") if isinstance(obj, dict) else None
        if not isinstance(r, dict):
            continue
        key = f"{r.get('family')} {r.get('table')} {r.get('chain')}"
        if key in chains:
            chains[key]["rules"] += 1
            if _verdicts(r.get("expr"))[0]:
                chains[key]["drops"] += 1
                box = boxrules.token(r.get("expr"))
                if box:
                    chains[key].setdefault("boxes", []).append(box)
    boxrules.name_ports(chains)
    return chains


def weakenings(before: dict, after: dict) -> list[dict]:
    """Lo que dejó de defender entre dos resúmenes: política drop → accept, una cadena base vaciada, reglas de drop o
    reject quitadas, o una cadena base que ya no está y defendía."""
    out = []
    for key, b in sorted(before.items()):
        defended = b["policy"] == "drop" or b["drops"] > 0
        if not defended:
            continue
        a = after.get(key)
        if a is None:
            out.append({"chain": key, "what": "gone", "sev": "high",
                        "detail": tr("firewall chain {chain} is gone (it had {n} drop rule(s), policy {p})", chain=key,
                                     n=b["drops"], p=b["policy"])})
            continue
        if b["policy"] == "drop" and a["policy"] != "drop":
            out.append({"chain": key, "what": "policy", "sev": "high",
                        "detail": tr("firewall chain {chain} went from policy drop to {p}", chain=key, p=a["policy"])})
        if b["rules"] >= 2 and a["rules"] == 0:   # vaciar: varias de golpe (quitar la única regla es «drops»)
            out.append({"chain": key, "what": "flushed", "sev": "high",
                        "detail": tr("firewall chain {chain} was emptied ({n} rule(s) before, {d} of them drop)",
                                     chain=key, n=b["rules"], d=b["drops"])})
        elif a["drops"] < b["drops"]:
            out.append({"chain": key, "what": "drops", "sev": "med",
                        "detail": tr("{n} drop/reject rule(s) removed from firewall chain {chain}",
                                     n=b["drops"] - a["drops"], chain=key)})
    return out


def _list_ruleset() -> dict | None:
    from arx.modules import nftrules
    return nftrules.host_listing(as_json=True, timeout=LIST_TIMEOUT_S) if runcmd.tool("nft") else None


def firewall(now: float | None = None, generation=None, lister=None) -> list[dict]:
    """El cortafuegos del host que deja de defender desde el barrido anterior. `generation`/`lister` para las pruebas."""
    from arx.modules import response
    now = time.monotonic() if now is None else now
    _drain_committers()
    gen = (generation or response._ruleset_generation)()
    if gen is not None and gen == _fw["gen"] and _fw["snap"] is not None:
        return []
    # Solo cambió la tabla de Arx (sus bloqueos, su lista blanca, sus sets de conexiones): el cortafuegos del host es el
    # mismo y no se vuelve a listar (piloto C2: un listado cada pocos minutos en reposo, por cambios propios). Solo si
    # el aviso de esta generación ya llegó (va el último de cada transacción) y no se perdió ninguno.
    if (gen is not None and _fw["snap"] is not None and _fw["sock"] is not None and not _fw["foreign"]
            and not _fw["lost"] and _fw["announced"] is not None and _fw["announced"] >= gen):
        _fw["gen"] = gen
        return []
    if now - _fw["listed_at"] < max(LIST_MIN_GAP_S, LIST_COST_FACTOR * _fw["cost"]):
        return []
    t0 = time.monotonic()
    _fw["foreign"] = _fw["lost"] = False   # lo que cambie desde aquí lo ve el próximo listado
    listing = (lister or _list_ruleset)()
    _fw["cost"], _fw["listed_at"] = time.monotonic() - t0, now
    if listing is None:
        _fw["foreign"] = True
        return []
    from arx.modules import nethooks
    nethooks.note_rules(listing)
    snap, prev, prev_gen = summarize(listing), _fw["snap"], _fw["gen"]
    _fw.update(snap=snap, gen=gen)
    if prev is None:
        return []
    found = weakenings(prev, snap)
    if found:      # las reglas de un contenedor se van con él: solo cuenta lo que quitaron además
        found = weakenings(boxrules.without(prev, snap, listing), snap)
    if not found:
        return []
    who = [(p, n) for g, p, n in _fw["committers"]
           if (prev_gen is None or g > prev_gen) and (gen is None or g <= gen) and p != os.getpid()]
    by_tool = [n for _p, n in who if n not in MANAGERS]
    if who and not by_tool:
        return []     # lo hizo quien gestiona sus propias cadenas
    names = sorted(set(by_tool))
    admin_tool = bool(names) and all(n in TOOLS_ADMIN for n in names)
    pids = sorted({p for p, n in who if n in names})[:5]
    out = []
    for w in found:
        sev = "med" if admin_tool and w["sev"] == "high" else w["sev"]
        detail = w["detail"] + (tr(" — by {names} (pid {pids})", names=", ".join(names),
                                   pids=", ".join(map(str, pids))) if names else "")
        out.append({"sev": sev, "kind": "firewall_weakened", "detail": detail,
                    "why": tr("taking down the host firewall is how an intruder opens a way in or out; "
                              "an administrator does it too, rarely without saying so"),
                    "target": {"chain": w["chain"], "what": w["what"], "by": names, "pids": pids},
                    "fp_key": f"firewall_weakened|{w['chain']}|{w['what']}|{gen}"})
    return out


# ── los sysctl que protegen el núcleo ────────────────────────────────────────
# clave → (sentido, gravedad, qué protege). «ge»: más alto, más fuerte. «le»: más bajo, más fuerte. «same»: cualquier
# cambio de lo aprendido (rutas a programas que el núcleo ejecuta como root).
SYSCTLS = {
    "kernel.randomize_va_space": ("ge", "high", "address space randomization (ASLR)"),
    "kernel.yama.ptrace_scope": ("ge", "high", "who can trace (read the memory of) other processes"),
    "fs.protected_symlinks": ("ge", "high", "following other users' links in shared directories"),
    "fs.protected_hardlinks": ("ge", "high", "hard links to files you do not own"),
    "kernel.unprivileged_bpf_disabled": ("ge", "high", "eBPF for unprivileged users"),
    "kernel.kptr_restrict": ("ge", "med", "kernel addresses hidden from users"),
    "fs.protected_regular": ("ge", "med", "files in shared directories"),
    "fs.suid_dumpable": ("le", "med", "core dumps of setuid programs"),
    "kernel.dmesg_restrict": ("ge", "low", "the kernel log, only for root"),
    "kernel.perf_event_paranoid": ("ge", "low", "performance counters for users"),
    "fs.protected_fifos": ("ge", "low", "FIFOs in shared directories"),
    "kernel.core_pattern": ("same", "high", "the program the kernel runs, as root, on every crash"),
    "kernel.modprobe": ("same", "high", "the program the kernel runs, as root, to load a module"),
    # 0.1.2 · cobertura-red (revisión S10): el ayudante de uevent (/sys/kernel/uevent_helper), que un contenedor con
    # /sys escribible usa para que el núcleo ejecute su programa como root en el host
    "kernel.hotplug": ("same", "high", "the program the kernel runs, as root, on every device event"),
}
# desde aquí, más alto no protege más: 2 esconde las direcciones del núcleo también a root (y a Arx)
ENOUGH = {"kernel.kptr_restrict": 1}
PROC_SYS = "/proc/sys"
ADOPT_ON_UPGRADE = frozenset({"kernel.hotplug"})


def sysctl_items(proc_sys: str = PROC_SYS) -> list[str]:
    """«clave=valor» de los sysctl vigilados que existen en este núcleo (lo que se aprende y se compara)."""
    out = []
    for key in SYSCTLS:
        try:
            with open(os.path.join(proc_sys, *key.split(".")), encoding="utf-8", errors="replace", newline="\n") as f:
                out.append(f"{key}={f.read(4096).strip()}")
        except OSError:
            continue
    return out


def _num(v: str) -> int | None:
    try:
        return int(v.split()[0])
    except (ValueError, IndexError):
        return None


def enough(key: str, n: int) -> int:
    return min(n, ENOUGH.get(key, n))


def _known_values(known) -> dict[str, list[str]]:
    vals: dict[str, list[str]] = {}
    for item in known or ():
        key, sep, value = str(item).partition("=")
        if sep and key in SYSCTLS:
            vals.setdefault(key, []).append(value)
    return vals


def _program_risk(value: str) -> str | None:
    """La gravedad extra de un programa en core_pattern/modprobe: crit si vive donde escribe cualquiera o no es de un
    paquete; None si es de un paquete."""
    words = (value[1:] if value.startswith("|") else value or "").split()   # «|» solo, o espacios: sin programa
    prog = words[0] if words else ""
    if not prog.startswith("/"):
        return None
    if prog.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/home/", "/root/")):
        return "crit"
    try:
        from arx.modules import pkgdb
        return None if pkgdb.owner(prog) else "crit"
    except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes no se acusa de más
        return None


def sysctl_check(known, now_items: list[str] | None = None) -> tuple[list[dict], list[str], list[str]]:
    """(hallazgos, ítems que adoptar, ítems que retirar). Más débil que todo lo aprendido: aviso. Más fuerte que todo
    lo aprendido: se adopta y se retira lo más débil (si vuelve a bajar, avisa)."""
    known_vals = _known_values(known)
    out, adopt, retire = [], [], []
    for item in sysctl_items() if now_items is None else now_items:
        key, _, cur = item.partition("=")
        rule = SYSCTLS.get(key)
        vals = known_vals.get(key)
        if rule and not vals and key in ADOPT_ON_UPGRADE:
            # una clave que una base anterior no tenía (revisión S10): lo de ahora se adopta si no es un programa que
            # ningún paquete trajo; si lo es, se dice como cualquier cambio
            if _program_risk(cur) != "crit":
                adopt.append(item)
                continue
            vals = [""]
        if not rule or not vals or cur in vals:
            continue
        way, sev, what = rule
        if way == "same":
            # un programa que no es de un paquete, o que vive donde escribe cualquiera: una puerta de root (crit); el de
            # un paquete (instalar systemd-coredump o apport lo cambia): medio; core_pattern a un fichero: bajo
            pipe = key in ("kernel.modprobe", "kernel.hotplug") or cur.startswith("|")
            sev = (_program_risk(cur) or "med") if pipe else "low"
            out.append(_sysctl_finding(sev, key, cur, vals, what))
            continue
        nums = [enough(key, n) for n in map(_num, vals) if n is not None]
        c = _num(cur)
        if c is None or not nums:
            continue
        c = enough(key, c)
        weaker = c < min(nums) if way == "ge" else c > max(nums)
        stronger = c > max(nums) if way == "ge" else c < min(nums)
        if weaker:
            out.append(_sysctl_finding(sev, key, cur, vals, what))
        elif stronger:
            adopt.append(item)
            retire += [f"{key}={v}" for v in vals]
    return out, adopt, retire


def _sysctl_finding(sev: str, key: str, cur: str, vals: list[str], what: str) -> dict:
    was = " | ".join(sorted(set(vals)))[:200]
    return {"sev": sev, "kind": "sysctl_weakened", "set": "sysctl", "item": f"{key}={cur}",
            "detail": tr("{key} changed to {cur} (it was {was}): {what}", key=key, cur=cur[:200], was=was,
                         what=tr(what)),
            "why": tr("weakening the kernel's own protections prepares an exploit or a root backdoor; to put it "
                      "back:  sysctl -w {key}={was}", key=key, was=sorted(set(vals))[0][:200]),
            "target": {"item": f"{key}={cur}", "key": key}, "fp_key": f"sysctl_weakened|{key}={cur}"}


# ── los registros ────────────────────────────────────────────────────────────
KEY_LOGS = ("/var/log/syslog", "/var/log/messages", "/var/log/kern.log", "/var/log/wtmp", "/var/log/btmp",
            "/var/log/lastlog", "/var/log/audit/audit.log")
ROTATED_RECENT_S = 15 * 60
_logs: dict[str, tuple[int, int, int]] = {}


def _rotated_recently(path: str, ino: int | None, now: float) -> bool:
    """¿Hay al lado una copia rotada con ese inodo, o hecha hace poco? (logrotate: .1, -AAAAMMDD, .gz, copytruncate)"""
    for p in glob.glob(glob.escape(path) + "[.-]*")[:64]:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if (ino is not None and st.st_ino == ino) or now - st.st_ctime <= ROTATED_RECENT_S:
            return True
    return False


def logs(paths=KEY_LOGS, now: float | None = None) -> list[dict]:
    """Registros clave borrados o vaciados sin rotación. El primer barrido solo mira lo que hay."""
    now = time.time() if now is None else now
    out = []
    for path in paths:
        try:
            st = os.lstat(path)
            cur = (st.st_dev, st.st_ino, st.st_size)
        except OSError:
            cur = None
        prev = _logs.get(path)
        if cur is not None:
            _logs[path] = cur
        else:
            _logs.pop(path, None)
        if prev is None:
            continue
        if cur is None:
            if _rotated_recently(path, prev[1], now):
                continue
            out.append(_log_finding(path, "gone", tr("{path} was deleted (no rotation left a copy)", path=path)))
        elif cur[:2] == prev[:2] and cur[2] < prev[2] and not _rotated_recently(path, None, now):
            out.append(_log_finding(path, "emptied", tr("{path} was emptied ({a} → {b} bytes, no rotation)",
                                                        path=path, a=prev[2], b=cur[2])))
    return out


# ── el diario de systemd ─────────────────────────────────────────────────────
JOURNAL_ROOT = "/var/log/journal"
# el fichero principal y los directorios de drop-ins, de menos a más prioridad (/etc tapa a /run y a /usr/lib)
JOURNALD_CONF = ("/etc/systemd/journald.conf", "/usr/lib/systemd/journald.conf.d", "/run/systemd/journald.conf.d",
                 "/etc/systemd/journald.conf.d")
_journal: dict = {}
_MACHINE = re.compile(r"^[0-9a-f]{32}$")


def journal(root: str = JOURNAL_ROOT, now: float | None = None) -> list[dict]:
    """ATT&CK A5 (T1685.006): el diario persistente borrado. journald rota (el activo pasa a archivado con el MISMO
    inodo) y poda los archivados más viejos de uno en uno; borrar el activo, o todos los archivados de golpe
    (`journalctl --vacuum-time=0`, `rm`), no lo hace él. El primer barrido solo mira."""
    out = []
    try:
        dirs = sorted(os.path.join(root, d) for d in os.listdir(root) if _MACHINE.match(d))[:8]
    except OSError:
        return out
    for d in dirs:
        try:
            names = os.listdir(d)
        except OSError:
            continue
        active, archived = {}, {}
        for n in names[:5000]:
            if not n.endswith((".journal", ".journal~")):
                continue
            try:
                ino = os.lstat(os.path.join(d, n)).st_ino
            except OSError:
                continue
            (archived if "@" in n else active)[n] = ino
        prev = _journal.get(d)
        _journal[d] = {"active": active, "archived": archived}
        if prev is None:
            continue
        inodes = set(active.values()) | set(archived.values())
        gone = [n for n, ino in prev["active"].items() if n == "system.journal" and ino not in inodes]
        lost = [n for n in prev["archived"] if n not in archived]
        if gone:
            out.append(_log_finding(os.path.join(d, "system.journal"), "gone",
                                    tr("the system journal {path} was deleted (journald did not rotate it)",
                                       path=os.path.join(d, "system.journal"))))
        elif len(prev["archived"]) >= 2 and len(lost) >= max(2, 0.8 * len(prev["archived"])):
            out.append(_log_finding(d, "emptied", tr("{n} of {m} archived journal files in {path} were deleted at "
                                                     "once (journald only prunes the oldest)",
                                                     n=len(lost), m=len(prev["archived"]), path=d)))
    return out


def _journald_storage(paths=JOURNALD_CONF) -> str:
    """El Storage= que manda: journald.conf y sus drop-ins (por nombre; /etc tapa a /usr/lib con el mismo nombre)."""
    files: dict[str, str] = {}
    main = None
    for p in paths:
        if p.endswith(".conf") and not p.endswith(".d"):
            main = p
            continue
        try:
            for n in os.listdir(p):
                if n.endswith(".conf"):
                    files[n] = os.path.join(p, n)
        except OSError:
            continue
    value = "auto"
    for path in ([main] if main else []) + [files[n] for n in sorted(files)]:
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                section = ""
                for line in textlines(f.read(65536)):
                    s = line.strip()
                    if s.startswith("["):
                        section = s
                    elif section == "[Journal]" and s.split("=", 1)[0].strip() == "Storage" and "=" in s:
                        value = s.split("=", 1)[1].strip().lower() or "auto"
        except OSError:
            continue
    return value


@serialized("tamper_journald", soft=True)
def journald_storage(paths=JOURNALD_CONF) -> list[dict]:
    """journald deja de guardar en disco (Storage=none o volatile): lo de antes de un reinicio se pierde, y el intruso
    lo sabe. Lo que había al sellar (o en el primer barrido) es la referencia; endurecer no se avisa."""
    from arx import config
    now = _journald_storage(paths)
    path = config.state_dir() / "tamper-journald.json"
    st = config.read_json(path, {}) or {}
    before = st.get("storage")
    n = int(st.get("changes") or 0) + (before is not None and before != now)
    if before != now:
        config.write_json(path, {"storage": now, "changes": n}, soft=True)
    if before is None or now == before or now not in ("none", "volatile") or before in ("none", "volatile"):
        return []
    return [{"sev": "high", "kind": "log_tamper",
             "detail": tr("journald no longer keeps the logs on disk (Storage={v}, it was {b})", v=now, b=before),
             "why": tr("with the journal only in memory, a reboot erases the traces: it is how an intruder hides"),
             "target": {"path": "/etc/systemd/journald.conf", "what": "storage", "value": now},
             "fp_key": f"log_tamper|journald|{now}|{n}"}]   # cada vez que se apaga es otra vez


def _log_finding(path: str, what: str, detail: str) -> dict:
    return {"sev": "high", "kind": "log_tamper", "detail": detail,
            "why": tr("deleting or emptying the system's logs is anti-forensic: someone is wiping traces"),
            "target": {"path": path, "what": what},
            "fp_key": f"log_tamper|{path}|{what}|{time.strftime('%Y-%m-%dT%H:%M', time.gmtime())}"}


def status() -> dict:
    return {"firewall_listen": _fw["sock"] is not None, "firewall_error": _fw["sock_err"],
            "firewall_chains": len(_fw["snap"] or {}), "logs": sorted(_logs)}
