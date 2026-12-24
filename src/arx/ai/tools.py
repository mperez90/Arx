"""Arx · ai.tools: lo que el operador puede mirar para investigar un incidente (E2). Solo lectura.

Cada herramienta valida sus argumentos y devuelve HECHOS con su procedencia (ai.dossier), que entran en el
expediente y el modelo puede citar. Ninguna escribe, ejecuta ni manda señales. Lo que devuelven sale hacia el
proveedor del modelo: nunca el contenido de un fichero (solo metadatos y el veredicto del análisis estático), nunca
una ruta sensible (claves, /etc/shadow), y todo pasa por el redactor de secretos antes de salir.
"""
from __future__ import annotations

import ipaddress
import os
import pwd
import re
import stat
from arx import redact

from arx.ai import dossier as dos
from arx.textio import textlines

MAX_TREE = 8
MAX_CONNS = 20
_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.:-]{0,100}$")
_SENSITIVE = re.compile(r"(?:^/etc/(?:shadow|gshadow|sudoers)|/\.ssh/|/ssh_host_|\.(?:key|pem|p12|pfx)$|"
                        r"/(?:id_rsa|id_ed25519|id_ecdsa)|/private/|/\.gnupg/|/\.aws/|/\.kube/config|/vault/)")

TOOLS = {
    "process": "one process: program and its hash, package, user, unit or container, parent, start; args: pid",
    "process_tree": "ancestors and children of a process; args: pid",
    "connections": "network connections of a process (kernel), and, for a process that serves no requests, which established outbound ones go to a vaccine or bad-reputation IP or leave the service's learned egress profile; args: pid",
    "file": "metadata of a file: size, owner, mode, sha256, package and whether it is intact, Arx's static "
            "analysis verdict (never its content); args: path",
    "package": "trust checks of an installed package; args: package",
    "sessions": "who is logged in now (terminal sessions and live SSH connections); no args",
    "logins": "accepted logins in the last 7 days for an account or an origin; args: user or ip",
    "recent_incidents": "the last incidents Arx recorded; no args",
    "history": "what was decided before about this behavior (reversions, earlier verdicts); args: none (uses "
               "the incident's behavior fingerprint)",
    "baseline": "whether an item is in Arx's learned baseline; args: set, item",
    "blocks": "what Arx has in force against an IP or in general; args: ip (optional)",
}
TOOL_NAMES = tuple(TOOLS)
ARGS_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["pid", "path", "ip", "user", "package", "set", "item"],
    "properties": {"pid": {"type": ["integer", "null"]}, "path": {"type": ["string", "null"]},
                   "ip": {"type": ["string", "null"]}, "user": {"type": ["string", "null"]},
                   "package": {"type": ["string", "null"]}, "set": {"type": ["string", "null"]},
                   "item": {"type": ["string", "null"]}},
}


class BadArgs(ValueError):
    pass


def _pid(args: dict) -> int:
    pid = args.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise BadArgs("pid")
    return pid


def _proc_read(pid: int, leaf: str, limit: int = 65536) -> str:
    """Un fichero de /proc/<pid>: lo único que este módulo lee directamente (los ficheros de usuario van por fsworker)."""
    try:
        with open(f"/proc/{int(pid)}/{leaf}", "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _stat_fields(pid: int) -> tuple[int | None, str, int | None]:
    raw = _proc_read(pid, "stat")
    try:
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), rest[0], int(rest[19])
    except (IndexError, ValueError):
        return None, "", None


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def process(args: dict, ctx: dict) -> list[tuple]:
    from arx.ai import fingerprint
    from arx.modules import containers, exeid, provenance
    pid = _pid(args)
    exe = _exe(pid)
    if exe is None:
        return [(f"process[{pid}].alive", False, "kernel")]
    ppid, state, start = _stat_fields(pid)
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        uid = None
    box = containers.of_process(pid)
    cg = redact.cut(_proc_read(pid, "cgroup").strip().rsplit("::", 1)[-1], 300)
    clean = exe.removesuffix(" (deleted)")
    facts = [(f"process[{pid}].exe", exe, dos.ATTACKER),
             (f"process[{pid}].exe_sha256", fingerprint.content_hash(None, [pid]), "hash"),
             (f"process[{pid}].cmdline", _proc_read(pid, "cmdline", 2048).replace("\0", " ").strip(), dos.ATTACKER),
             (f"process[{pid}].user", _user(uid) if uid is not None else None, "kernel"),
             (f"process[{pid}].state", state, "kernel"), (f"process[{pid}].parent_pid", ppid, "kernel"),
             (f"process[{pid}].start_ticks", start, "kernel"),
             (f"process[{pid}].cgroup", cg, dos.target_trust("", "cgroup", cg)),
             (f"process[{pid}].container", box, "kernel" if box and not box.get("rootless") else dos.ATTACKER)]
    if not box and clean.startswith("/"):
        pkg = _quiet(lambda: exeid.package(pid, clean))
        facts.append((f"process[{pid}].package", pkg or "none", "package_db"))
        if pkg:
            facts.append((f"process[{pid}].package_intact", _quiet(lambda: provenance.intact(clean, pkg)), "package_db"))
    return facts


def process_tree(args: dict, ctx: dict) -> list[tuple]:
    pid = _pid(args)
    chain, cur = [], pid
    for _ in range(MAX_TREE):
        ppid, _s, _st = _stat_fields(cur)
        if not ppid or ppid <= 1:
            break
        chain.append(f"{ppid}:{_exe(ppid) or '?'}")
        cur = ppid
    children = []
    try:
        for name in os.listdir("/proc"):
            if name.isdigit() and _stat_fields(int(name))[0] == pid:
                children.append(f"{name}:{_exe(int(name)) or '?'}")
                if len(children) >= MAX_TREE:
                    break
    except OSError:
        pass
    return [(f"process[{pid}].ancestors", chain, dos.ATTACKER), (f"process[{pid}].children", children, dos.ATTACKER),
            (f"process[{pid}].ancestor_pids", [int(c.split(":", 1)[0]) for c in chain], "kernel")]


def connections(args: dict, ctx: dict) -> list[tuple]:
    from arx.modules import recon
    pid = _pid(args)
    rows = [c for c in _quiet(lambda: recon.connection_owners(all_netns=True), []) if c.get("pid") == pid]
    out = [f"{c.get('proto')} :{c.get('local_port')} → {c.get('remote_ip')}:{c.get('remote_port')} {c.get('state')}"
           + (" (container network)" if c.get("netns") else "") for c in rows[:MAX_CONNS]]
    return [(f"process[{pid}].connections", out or "none", "kernel"),
            (f"process[{pid}].connections_flagged", _quiet(lambda: _flagged(pid, rows), []) or "none", "arx")]


def _cgroup_of(pid: int) -> str | None:
    """El cgroup (v2) del proceso, como lo nombra el perfil de salida («system.slice/x.service»)."""
    from arx.modules import recon
    try:
        with open(f"{recon.PROC_ROOT}/{pid}/cgroup", newline="\n") as f:
            for line in f:
                if line.startswith("0::"):
                    return line[3:].strip().lstrip("/") or None
    except OSError:
        pass
    return None


def _flagged(pid: int, rows: list[dict]) -> list[str]:
    """Revisión 0.1.2, tercera ronda (02-H3): que un proceso tenga conexiones no prueba nada (cualquier demonio las
    tiene, y un atacante se las puede abrir). Prueba solo una conexión SALIENTE a una IP de vacuna, a una IP de mala
    reputación (la caché de AbuseIPDB, sin preguntar ahora), o, en un servicio ya vigilado, a un destino fuera de lo
    que aprendió su perfil de salida. Una conexión entrante a su puerto no dice nada del servicio."""
    from arx.modules import intel, profile, recon, vaccines
    active = vaccines._active()
    listen: set[int] = set()
    serves = False
    for p in recon.collect_ports():
        try:
            listen.add(int(str(p.get("local", "")).rsplit(":", 1)[-1]))
        except (ValueError, IndexError):
            continue
        serves = serves or bool(re.search(rf"\bpid={pid}\b", str(p.get("process") or "")))
    # verificación final (v3_h3): un proceso que atiende peticiones (escucha, o tiene una conexión entrante) puede abrir
    # una salida porque se lo pidió alguien de fuera (un webhook, un SSRF, la vista previa de una URL): el atacante la
    # apuntaría a una IP de mala reputación o de vacuna y sumaría una prueba. Solo cuentan las salidas de un proceso que
    # no atiende peticiones (una reverse shell, un minero, un implante); el perfil de salida corta y avisa por su cuenta
    serves = serves or any(c.get("inbound") if c.get("netns") else c.get("local_port") in listen for c in rows)
    if serves:
        return []
    own = recon.local_ips()
    cg = _cgroup_of(pid)
    svc = (profile.load().get(cg) if cg else None) or {}
    watched = svc.get("status") == "watching" and isinstance(svc.get("dest"), dict)
    out = []
    for c in rows:
        ip, port = str(c.get("remote_ip") or ""), c.get("remote_port")
        boxed = bool(c.get("netns"))
        if not ip or not isinstance(port, int) or c.get("state") != "ESTABLISHED" or \
                (c.get("inbound") if boxed else c.get("local_port") in listen):
            continue
        try:
            if ip in own or ipaddress.ip_address(ip.removeprefix("::ffff:")).is_loopback:
                continue
        except ValueError:
            continue
        rep = intel.cached(ip) or {}
        vid = vaccines._vaccine_for_ip(ip, active)
        if vid:
            why = f"vaccine {vid}"
        elif int(rep.get("score") or 0) >= intel.HIGH_SCORE or rep.get("tor"):
            why = f"reputation {int(rep.get('score') or 0)}%" + (", tor" if rep.get("tor") else "")
        elif watched and not boxed and not profile._covered(svc, "tcp", ip.removeprefix("::ffff:"), port):
            why = "outside the service's learned egress profile"
        else:
            continue
        out.append(f"{ip}:{port} ({why})")
    return out[:MAX_CONNS]


def file(args: dict, ctx: dict) -> list[tuple]:
    from arx.ai import fingerprint
    from arx.modules import provenance, sandbox
    path = args.get("path")
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path or ".." in path.split("/"):
        raise BadArgs("path")
    if os.path.normpath(path) != path:  # «/etc//shadow», «/etc/./shadow»: la misma ruta con otra forma
        raise BadArgs("path")
    # revisión L4 (A1): ni `realpath` ni `lstat` en un hilo de Arx: la ruta la elige quien escribió el incidente (un
    # enlace hacia su FUSE dejaba esperando al operador); por el trabajador desechable, sin llegar al demonio
    from arx.modules import fsworker
    real = fsworker.realpath(path)
    if _SENSITIVE.search(path) or (real and _SENSITIVE.search(real)):
        return [(f"file[{path}]", "not shown: a sensitive path never leaves the server", dos.META)]
    st = fsworker.stat(path, follow=False)
    if not st:
        return [(f"file[{path}].exists", False, "kernel")]
    from arx import statefile
    target = fsworker.stat(path) if stat.S_ISLNK(st["mode"]) else st
    if target and statefile.kernel_guarded(target["dev"], target["ino"], target["mode"], target["uid"]):
        # B111b: los secretos que el núcleo guarda para el gate; ni su huella (abrirlo sería un intento de leerlos)
        return [(f"file[{path}]", "Arx's own secrets: only Arx's gate opens them, the kernel refuses everyone else",
                 dos.META)]
    mode = st["mode"]
    facts = [(f"file[{path}].type", "link" if stat.S_ISLNK(mode) else "regular" if stat.S_ISREG(mode)
              else "other", "kernel"),
             (f"file[{path}].size", st["size"], "kernel"), (f"file[{path}].owner", _user(st["uid"]), "kernel"),
             (f"file[{path}].mode", oct(stat.S_IMODE(mode)), "kernel"),
             (f"file[{path}].mtime", int(st["mtime_ns"] // 1_000_000_000), "kernel")]
    if stat.S_ISREG(mode):
        facts.append((f"file[{path}].sha256", fingerprint.content_hash(path), "hash"))
        v = _quiet(lambda: provenance.verify_file(path), {}) or {}
        facts.append((f"file[{path}].package", v.get("package") or "none", "package_db"))
        facts.append((f"file[{path}].package_verified", bool(v.get("verified")), "repo" if v.get("verified")
                      else "package_db"))
        rep = _quiet(lambda: sandbox.analyze(path), {}) or {}
        facts.append((f"file[{path}].static_analysis", {"verdict": rep.get("verdict"), "type": rep.get("type"),
                                                         "rules": [h.get("rule") for h in rep.get("hits") or []][:10],
                                                         "entropy": rep.get("entropy")}, "arx"))
    return facts


def package(args: dict, ctx: dict) -> list[tuple]:
    from arx.modules import trust
    name = args.get("package")
    if not isinstance(name, str) or not _PKG_RE.match(name):
        raise BadArgs("package")
    rep = _quiet(lambda: trust.assess(name, deep=False), {}) or {}
    checks = {str(c.get("name") or c.get("check")): c.get("result") or c.get("ok")
              for c in rep.get("checks") or [] if isinstance(c, dict)}
    return [(f"package[{name}].trusted", rep.get("trusted"), "repo"),
            (f"package[{name}].score", rep.get("score"), "repo"),
            (f"package[{name}].checks", checks, "repo"),
            (f"package[{name}].concerns", rep.get("concerns") or "none", dos.ATTACKER)]


def sessions(args: dict, ctx: dict) -> list[tuple]:
    from arx.modules import recon
    who = _quiet(lambda: recon._run(["who"]), "") or ""
    # el campo de origen de utmp es un nombre que resuelve el DNS inverso del cliente: lo escribe quien conecta
    return [("sessions.terminal", textlines(who)[:20] or "none", dos.ATTACKER)]


def logins(args: dict, ctx: dict) -> list[tuple]:
    from arx.modules import sensors
    user, ip = args.get("user"), args.get("ip")
    if user is not None and (not isinstance(user, str) or not re.match(r"^[a-z_][a-z0-9_.-]{0,31}$", user)):
        raise BadArgs("user")
    if ip is not None:
        try:
            ip = str(ipaddress.ip_address(str(ip)))
        except ValueError:
            raise BadArgs("ip") from None
    if not user and not ip:
        raise BadArgs("user or ip")
    seen = _quiet(lambda: sensors.accepted_logins(since="-7d"), set()) or set()
    hits = sorted(s for s in seen if (not user or s.partition("@")[0] == user) and (not ip or s.endswith("@" + ip)))
    return [(f"logins[{user or ip}].accepted_7d", hits[:20] or "none", "daemon")]


def recent_incidents(args: dict, ctx: dict) -> list[tuple]:
    from arx.modules import guard
    items = _quiet(lambda: guard._recent_incidents(12), []) or []
    return [("recent_incidents", [f"{redact.cut(i.get('at', ''), 16)} {i.get('sev')} {i.get('detail')}" for i in items],
             dos.ATTACKER)]


def history(args: dict, ctx: dict) -> list[tuple]:
    from arx.ai import corpus, decisions
    bfp = ctx.get("bfp")
    if not bfp:
        return [("history", "no behavior fingerprint", dos.META)]
    rev = decisions.reverted(bfp)
    past = _quiet(lambda: corpus.verdicts_for(bfp), []) or []
    return [("history.you_reverted", {"at": rev.get("at"), "by": rev.get("by")} if rev else "never", "arx"),
            ("history.earlier_verdicts", past[:5] or "none", dos.META)]  # lo que dijo un modelo no prueba nada


def baseline(args: dict, ctx: dict) -> list[tuple]:
    from arx.modules import baseline as bl
    name, item = args.get("set"), args.get("item")
    if not isinstance(name, str) or not re.match(r"^[a-z0-9_]{1,40}$", name) or not isinstance(item, str):
        raise BadArgs("set/item")
    b = _quiet(bl.load, None) or {}
    known = (b.get("sets") or {}).get(name)
    return [(f"baseline[{name}].contains", None if known is None else item in known, "baseline")]


def blocks(args: dict, ctx: dict) -> list[tuple]:
    from arx.modules import response
    ip = args.get("ip")
    rows = _quiet(response._load_blocks, []) or []
    if ip:
        rows = [b for b in rows if str((b.get("revert") or {}).get("ip") or "") == str(ip)]
    return [("arx.blocks", [f"{b.get('detail')} (until {redact.cut(b.get('expires_at'), 16)})" for b in rows[:15]]
             or "none", dos.ATTACKER)]  # el detalle de cada bloqueo lleva nombres y rutas del hallazgo


_IMPL = {"process": process, "process_tree": process_tree, "connections": connections, "file": file,
         "package": package, "sessions": sessions, "logins": logins, "recent_incidents": recent_incidents,
         "history": history, "baseline": baseline, "blocks": blocks}


def _quiet(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - una herramienta rota no rompe la investigación
        return default


def run(name: str, args: dict | None, ctx: dict) -> list[tuple]:
    """(nombre, valor, procedencia) de una herramienta. Una desconocida o con argumentos inválidos no ejecuta nada."""
    fn = _IMPL.get(name)
    if fn is None:
        return [("tool_error", f"unknown tool: {redact.cut(name, 40)}", dos.META)]
    try:
        return fn(args if isinstance(args, dict) else {}, ctx)
    except BadArgs as e:
        return [("tool_error", f"invalid argument for {name}: {e}", dos.META)]
    except Exception as e:  # noqa: BLE001
        return [("tool_error", f"{name} failed: {type(e).__name__}", dos.META)]
