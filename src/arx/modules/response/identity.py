"""Arx · response · identity: la contención por identidad: el canal de C2, el origen, las sesiones y logind (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import ipaddress
import os
import re
import signal
import stat
import time
from datetime import datetime

from arx import config
from arx.i18n import tr
from arx.modules import procid, procsig, recon, selfnet, vitals
from arx.redact import printable
from arx.modules.response import _base, accounts_lock, actuators, confinement, ending, freezer, intents, netmem, nft, policy, tier1
from arx.textio import textlines


# el C2 de una intrusión confirmada: SIN plazo (decisión de Mauricio, 2026-12-10: a los 7 días volverían, y con algo
# peor). Queda hasta que una persona lo mantenga, lo haga permanente o lo levante; se le recuerda cada semana.
C2_TTL_MIN = None
# 0.1.2 · lim-red (L2-6): la marca de conntrack de una conexión que se corta solo para la cuenta del actor. Valor exacto
# (no por bits) y en bits que no usan kube-proxy, Cilium, Calico ni Tailscale (como selfnet.OWN_MARK): solo la llevan
# los flujos que se están cortando.
C2U_CTMARK = 0x000030A6


def c2_keep_reason(ip: str, port: int, uid: int | None = None, pids=(), since: float | None = None,
                   proven: bool = True) -> str | None:
    """Por qué NO se corta el par (dirección . puerto) aunque lo use el atacante, o None (revisión 0.1.2, 03-H5).

    · Lo intocable (selfnet: el host, sus pasarelas y resolvers, lo que el propio Arx necesita; el operador).
    · Que otra cuenta o un servicio del sistema (root incluido) tenga AHORA un flujo con ese mismo par (los sockets del
      kernel, con su dueño): cortar el par es cortarlo para todo el host. Un flujo es DEL ACTOR si lo tiene uno de sus
      procesos o de sus descendientes, o comparte el socket (el inodo) con ellos (un hijo con otro programa que heredó el
      descriptor); o si es de su misma cuenta y: fuera de una unidad del sistema (su sesión), o dentro de la misma
      unidad que sus procesos y nacido después de `since` (la primera señal). Revisión de la pista: con un webshell todo
      es www-data dentro de php-fpm.service, y tratar «la misma cuenta en una unidad» como ajena dejaba el C2 sin cortar
      nunca; un flujo de servicio de esa cuenta anterior a la primera señal sí se respeta. Root nunca es del actor salvo
      por sus procesos.
    · Que otra cuenta lo haya usado según la memoria de conexiones nuevas del kernel (netnew)."""
    return _c2_keep(ip, port, uid, pids, since, proven)[0]


def _c2_keep(ip: str, port: int, uid: int | None = None, pids=(), since: float | None = None,
             proven: bool = True) -> tuple[str | None, bool]:
    """(por qué no se corta para todo el host, ¿se puede cortar solo para la cuenta del actor?). 0.1.2 · lim-red (L2-6):
    un destino de Arx (con sus sockets marcados, cortarlo no le quita el canal) o un destino que comparten OTRAS cuentas
    (nunca la misma) se corta solo para la cuenta del actor (`c2u_out`); lo del host (sus IP, pasarelas, resolvers, el
    operador) y lo que la misma cuenta usaba antes, nunca."""
    c = selfnet.canon(ip)
    if c is None:
        return tr("not an IP address"), False
    if (why := netmem._untouchable_peer(c)):
        return why, selfnet.arx_destination(c) and (selfnet.canon(c) or c) not in policy._never_block_ips()
    mine, inodes, units = _actor_tree(pids)
    try:
        flows = recon.connection_owners()
    except Exception:  # noqa: BLE001
        flows = []
    for f in flows:
        if f.get("state") not in ("ESTABLISHED", "SYN_SENT") or f.get("remote_port") != port \
                or selfnet.canon(f.get("remote_ip")) != c:
            continue
        pid = f.get("pid")
        if (isinstance(pid, int) and pid in mine) or (f.get("inode") and str(f.get("inode")) in inodes):
            continue
        if not _actors_flow(pid, uid, units, since, c, port, proven):
            owner = accounts_lock._proc_uid(pid) if isinstance(pid, int) else None
            return tr("another account or a system service also has a connection to it now: cutting it would cut "
                      "it for them too"), owner is not None and owner != uid
    # 0.1.2 · lim-red (L2-8): lo que conntrack ve y los sockets del host no: un contenedor con su red (FORWARD) que usa
    # ese destino. Cortarlo para todo el host (c2_out también corta en FORWARD) lo cortaría a él; por cuenta, no
    # revisión #2 (regresión de W2): el flujo del PROPIO actor, si es un contenedor con su red, también va por FORWARD; no
    # es «otro» que comparta el destino (antes, la reverse shell de un contenedor bridge dejó de cortarse)
    if _forwarded_flow(c, port, exclude=_actor_sources(pids)):
        return tr("a container or a host routed through this one also has a connection to it now: cutting it would "
                  "cut it for them too"), True
    if uid is not None:
        from arx.modules import netnew
        window = time.time() - netnew.KEEP_S   # revisión S5: todo lo que se recuerda, no solo desde la primera señal
        if netnew.shared(c, port, uid, min(since, window) if since is not None else window):
            return tr("another account or a system service talked to it recently: cutting it would cut it for them "
                      "too"), True   # netnew.shared solo mira OTRAS cuentas
    return None, False


def _actor_sources(pids) -> set[str]:
    """Las IP propias de los contenedores (con su red) de los procesos del actor: su tráfico sale por FORWARD con ellas."""
    from arx.modules import containers
    out: set[str] = set()
    for p in list(pids or ())[:16]:
        if isinstance(p, int) and not isinstance(p, bool) and p > 1:
            try:
                out |= {selfnet.canon(a) or a for a in containers.addresses(p)}
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("response._actor_sources", _err)
                continue
    return out


def _forwarded_flow(ip: str, port: int, exclude=()) -> bool:
    """¿Tiene conntrack un flujo vivo hacia ese destino cuyo origen NO es este host (un contenedor con su red, una VM, un
    equipo enrutado a través de este) ni el propio actor (`exclude`: sus IP de contenedor)? Lo de este host ya lo dicen
    sus sockets."""
    exclude = {selfnet.canon(x) or x for x in exclude or ()}
    from arx.modules import ctdump
    try:
        own = {selfnet.canon(x) for x in recon.local_ips()}
    except Exception:  # noqa: BLE001
        own = set()
    for f in ctdump.flows():
        if f.get("dport") != port or selfnet.canon(f.get("dst")) != ip:
            continue
        if f.get("state") not in (None, "ESTABLISHED", "SYN_SENT", "SYN_RECV") and not f.get("assured"):
            continue
        src = selfnet.canon(f.get("src"))
        if src and src not in own and src not in exclude and not ipaddress.ip_address(src).is_loopback:
            return True
    return False


def _actor_tree(pids) -> tuple[set[int], set[str], set[str]]:
    """(procesos del actor con sus descendientes, inodos de los sockets que tienen, unidades del sistema en que
    corren)."""
    roots = {p for p in pids or () if isinstance(p, int) and not isinstance(p, bool) and p > 1}
    if not roots:
        return set(), set(), set()
    tree = _tree(roots) | roots
    inodes: set[str] = set()
    units: set[str] = set()
    for p in tree:
        inodes |= recon._socket_inodes(p) or set()
        if (u := _unit_name(p)):
            units.add(u)
    return tree, inodes, units


def _actors_flow(pid, uid: int | None, units: set[str], since: float | None, ip: str = "", port: int = 0,
                 proven: bool = True) -> bool:
    """¿Es del actor un flujo que no tienen sus procesos ni sus descendientes? Solo si es de su misma cuenta (nunca
    root): en su sesión, sí. En una unidad del sistema (una cuenta de servicio, que se comparte):
      · con un C2 probado, si ese destino es NUEVO para la cuenta desde `since` (la primera señal): el worker de php-fpm
        que nació antes del ataque y abre el canal es del atacante; lo que ya estaba en el historial de conexiones nuevas
        de esa cuenta antes de la primera señal es de la aplicación (verificación S-S1/O-O6). El nacimiento del proceso
        ya no cuenta: lo controla el atacante;
      · sin prueba de C2, nunca (verificación O-N2: compartir la unidad no basta; lo prueba descender del actor)."""
    owner = accounts_lock._proc_uid(pid) if isinstance(pid, int) else None
    if uid is None or owner is None or owner != uid or owner == 0:
        return False
    unit = _unit_name(pid)
    if unit is None:
        return True
    if not proven or (units and unit not in units):
        return False
    from arx.modules import netnew
    first = netnew.first_seen(uid, ip, port) if ip and port else None
    return first is None or (since is not None and first >= since)


def attack_since(uid: int | None, ip: str = "", port: int = 0) -> float | None:
    """El comienzo del ataque para una cuenta (verificación S-S1): su primera señal en la historia de intrusiones, o la
    primera vez que esa cuenta habló con ese destino según netnew; lo más antiguo de los dos. Nunca el nacimiento del
    proceso, que elige el atacante."""
    import pwd
    found = []
    try:
        from arx.modules import intrusion
        name = pwd.getpwuid(uid).pw_name if isinstance(uid, int) else None
        actor = (intrusion.load().get("actors") or {}).get(name) if name else None
        for sig in (actor or {}).get("signals") or []:
            try:
                found.append(datetime.fromisoformat(str(sig.get("at"))).timestamp())
            except ValueError:
                continue
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.attack_since", _err)
        pass
    try:
        from arx.modules import netnew
        if isinstance(uid, int) and ip and port and (t := netnew.first_seen(uid, ip, port)) is not None:
            found.append(t)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.attack_since", _err)
        pass
    return min(found) if found else None


def flow_of_actor(ip: str, port: int, pids) -> bool:
    """¿Tiene AHORA un proceso del actor (o un descendiente, o un socket compartido con ellos) un flujo con ese par?"""
    c = selfnet.canon(ip)
    mine, inodes, _units = _actor_tree(pids)
    if not mine:
        return False
    try:
        flows = recon.connection_owners()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.flow_of_actor", _err)
        return False
    return any(f.get("state") in ("ESTABLISHED", "SYN_SENT") and f.get("remote_port") == port
               and selfnet.canon(f.get("remote_ip")) == c
               and ((isinstance(f.get("pid"), int) and f["pid"] in mine) or str(f.get("inode") or "") in inodes)
               for f in flows)


def _unit_name(pid) -> str | None:
    try:
        from arx.modules import provenance
        u = provenance.unit_of(pid)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._unit_name", _err)
        return None
    return u[1] if u else None


def cut_c2(ip: str, port: int, user: str, ttl_min: int | None = C2_TTL_MIN, uid: int | None = None,
           since: float | None = None, pids=(), proven: bool | None = None) -> str | None:
    """Corta la salida hacia un C2 de una intrusión confirmada (dirección . puerto, en salida y reenvío), con su
    reversión registrada. Nunca una dirección no pública, una intocable (selfnet, el operador) ni un par que use otra
    cuenta o un servicio (`c2_keep_reason`: con `uid`, lo de esa cuenta es del actor). En el kernel lleva el plazo
    largo que Arx renueva (03-H5); para Arx, sin plazo hasta que decida una persona."""
    c = selfnet.canon(ip)
    if c is None:
        return None
    addr = ipaddress.ip_address(c)
    if not addr.is_global or not (isinstance(port, int) and 0 < port < 65536):
        return None
    proven = ttl_min is None if proven is None else proven
    why, scopable = _c2_keep(c, port, uid, pids, since=since, proven=proven)
    # 0.1.2 · lim-red (L2-6): compartido con otra cuenta o con Arx → solo para la cuenta del actor (nunca root: con ella
    # corren el sistema y sus servicios)
    srcs = sorted(_actor_sources(pids)) if why and scopable else []
    # un contenedor con su red: lo compartido se corta solo para SUS direcciones, en FORWARD (c2s_out); un proceso del
    # host, para su cuenta (c2u_out; nunca root)
    scoped = bool(why) and scopable and (bool(srcs) or (isinstance(uid, int) and not isinstance(uid, bool) and uid > 0))
    if why and not scoped:
        _base.record({"kind": "c2_not_cut", "sev": "info", "detail": tr("C2 of the intrusion on {user}: {ip}:{port}",
                                                                   user=user, ip=c, port=port), "why": why})
        return tr("the channel to {ip}:{port} is not cut: {why}", ip=c, port=port, why=why)
    if not (nft._nft_available() and nft._nft_setup()):
        # lo que comparte con otra cuenta, solo lo de la suya; lo de un contenedor con su red no está en esta
        return (None if srcs else nft.close_open(c, port, uid if scoped else None)) or \
            tr("the channel to {ip}:{port} is STILL OPEN (no usable nftables)", ip=ip, port=port)
    srcs = [x for x in srcs if ipaddress.ip_address(x).version == addr.version]
    if scoped and srcs:
        reverts = [{"tool": "nft_c2s", "ip": str(addr), "port": port, "src": src} for src in srcs[:8]]
    else:
        reverts = [{"tool": "nft_c2u", "ip": str(addr), "port": port, "uid": uid} if scoped else
                   {"tool": "nft_c2", "ip": str(addr), "port": port}]
    f = {"kind": "c2_contact", "sev": "crit", "target": {"ip": str(addr), "port": port, "user": user},
         "detail": tr("C2 of the intrusion on {user}: {ip}:{port}", user=user, ip=addr, port=port),
         "fp_key": f"c2_contact|{user}|{addr}|{port}"}
    note = ""
    for revert in reverts:   # cada corte con su intención anotada antes (03-H8), como el de siempre
        with intents._write_ahead(f, revert, ttl_min, decision=None if ttl_min else "pending",
                          group=f"intrusion:{user}") as w:
            r = nft._nft_put_rv(revert, w.ttl_min)
            if r.returncode != 0:
                return tr("could not cut {ip}:{port} ({e})", ip=ip, port=port, e=r.stderr.strip()[:48])
            w.commit()
        note = note or w.note
    if scoped and not srcs:   # y el par, para tirar lo que entra por esa conexión (sync_c2u_peers lo mantiene)
        nft._nft_put_rv({"tool": "nft_c2u_peer", "ip": str(addr), "port": port}, w.ttl_min)
    if scoped:
        return tr("channel to {ip}:{port} cut only for the account {user} ({why}; the rest of the host and Arx keep "
                  "it)", ip=addr, port=port, user=user, why=why) + note
    if w.degraded:
        return tr("channel to {ip}:{port} cut", ip=addr, port=port) + w.note
    if ttl_min:
        return tr("channel to {ip}:{port} cut (it spoke with it; {d} days, arx undo lifts it)", ip=addr, port=port,
                  d=max(1, ttl_min // 1440))
    return tr("channel to {ip}:{port} cut with no time limit, until you decide: keep it, make it permanent or lift "
              "it (arx blocks)", ip=addr, port=port)


def block_source(ip: str, by: str, detail: str | None = None, cfg: dict | None = None) -> tuple[bool, str]:
    """E7: «bloquear el origen», decidido por una persona (botón o terminal). Endurecer: sin código, pero con las
    mismas salvaguardas que lo automático (tu IP de gestión, las del host, la lista que nunca se bloquea) y con
    caducidad. No gasta el freno de lo automático: no lo decidió Arx."""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False, tr("{ip} is not an IP address", ip=ip)
    f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": str(addr)}, "by_operator": by,
         "fp_key": f"operator_block|{addr}", "detail": detail or tr("origin blocked by you: {ip}", ip=str(addr))}
    cfg = cfg if cfg is not None else config.load_config()
    reason = policy.protected_reason(f, cfg)
    if reason:
        return False, tr("{ip} is not blocked: {reason}", ip=str(addr), reason=reason)
    if not _base._is_linux_root():
        return False, tr("only the service (root on Linux) can block")
    status, revert = tier1._execute_tier1(f, cfg)
    _base.record({"kind": "operator_block", "sev": "info", "detail": f["detail"], "target": {"ip": str(addr)}, "by": by,
            "result": status})
    return bool(revert), status


def _identity_summary(rep: dict) -> str:
    lines = [tr("Account '{user}': ", user=rep['user']) + (tr("ALL ACCESS CLOSED") if rep["locked"] else tr("no action taken")),
             tr("  Detected: {detail}", detail=rep['detail']), tr("  Decided by: {decided_by}",
                                                 decided_by=rep['decided_by'])]
    v = rep.get("verdict")
    if v:
        lines.append(tr("  Model verdict: {verdict} ({confidence}%). {reason}",
                        verdict=tr(v['verdict']), confidence=v['confidence'], reason=v['reason']))
    lines.append(f"  {rep['lock']}")
    if rep["locked"]:
        cmds = [p["cmd"] or f"pid {p['pid']}" for p in rep["closed"]]
        lines.append(tr("  Sessions and processes closed: {n}. A closed session cannot be "
                        "recovered.", n=len(cmds)))
        lines += [f"    · {c[:70]}" for c in cmds[:8]]
        if len(cmds) > 8:
            lines.append(tr("    · and {v} more (arx forensics)", v=len(cmds) - 8))
        if rep["survivors"]:
            lines.append(tr("  ⚠ STILL ALIVE: {v}. Check them by hand.", v=rep['survivors'][:8]))
        if rep.get("origin_block"):
            lines.append(f"  {rep['origin_block']}")
        lines.append(tr("  Also rotate the API tokens and keys this account could reach, and review the server "
                        "(arx forensics)."))
        lines.append(tr("  Your call:  arx unlock {user}   ·   if it was legitimate, then:  arx "
                        "accept", user=rep['user']))
    return "\n".join(lines)


def _proc_stat_map() -> dict[int, tuple[int, int]]:
    """{pid: (pid del padre, nacimiento)} de todo lo que corre, de una sola lectura de /proc."""
    out: dict[int, tuple[int, int]] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                rest = f.read().rpartition(b")")[2].split()
            out[int(name)] = (int(rest[1]), int(rest[19]))
        except (OSError, IndexError, ValueError):
            continue
    return out


def _ppid_map() -> dict[int, int]:
    """{pid: pid del padre} de todo lo que corre."""
    return {pid: ppid for pid, (ppid, _) in _proc_stat_map().items()}


def _tree(roots: set[int], births: dict[int, int] | None = None) -> set[int]:
    """Los procesos dados y todo lo que nació de ellos (su shell, lo que lanzó esa shell…). Si se da `births`, se rellena
    con el nacimiento de cada proceso del árbol, leído en la MISMA pasada por /proc que lo enumera."""
    children: dict[int, list[int]] = {}
    table = _proc_stat_map()
    for pid, (ppid, birth) in table.items():
        children.setdefault(ppid, []).append(pid)
        if births is not None:
            births[pid] = birth
    seen, todo = set(roots), list(roots)
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in seen:
                seen.add(child)
                todo.append(child)
    return seen


def _pid_alive(pid: int) -> bool:
    return os.path.isdir(f"/proc/{pid}") and not accounts_lock._is_zombie(pid)


def _ssh_session_pids(user: str, uid: int, origin: str) -> set[int]:
    """Los procesos de sshd que sostienen una conexión ESTABLECIDA de esa cuenta desde ese origen. Nunca el que
    escucha (no es dueño de ninguna conexión establecida) ni las sesiones de otro origen u otra cuenta."""
    origin = selfnet.canon(origin) or ""
    if not origin:
        return set()
    return {c["pid"] for c in recon.connection_owners()
            if selfnet.canon(c.get("remote_ip")) == origin and c.get("state") == "ESTABLISHED"
            and (c.get("exe") or "").rsplit("/", 1)[-1] in _base._SSHD_EXES
            and isinstance(c.get("pid"), int) and _sshd_serves(c["pid"], user, uid)}


def _close_ssh_session(user: str, origin: str) -> tuple[list[dict], list[int]]:
    """Cierra UNA sesión: el sshd de esa conexión y lo que nació de él, nada más. Devuelve (cerrados, supervivientes).

    Para root no se puede cerrar «todo lo de la cuenta» (compartiría uid con el sistema entero); la sesión sí
    es separable: el ámbito que systemd le dio (`session-N.scope`), si nada de Arx corre en él, con `cgroup.kill`; y el
    árbol de ese sshd, parado entero (hasta que dos vueltas seguidas no encuentren a nadie nuevo) antes de terminarlo.
    Se repasa hasta que la sesión no esté, con plazo. Jamás el proceso 1, Arx ni su padre."""
    import pwd

    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return [], []
    spared = {1, os.getpid(), os.getppid()}
    closed: dict[int, dict] = {}
    scopes: set[str] = set()
    quiet = rounds = 0
    deadline = time.monotonic() + ending.BUDGET_S
    while quiet < ending.QUIET and rounds < ending.STUCK and time.monotonic() < deadline:
        roots = _ssh_session_pids(user, uid, origin) - spared
        roots |= {p for s in scopes for p in freezer._cgroup_procs(s) if p not in spared}   # lo que quedó en su ámbito
        if not roots:
            quiet += 1
            time.sleep(ending.PAUSE_S)
            continue
        quiet, rounds = 0, rounds + 1
        scopes |= {s for p in roots if (s := confinement._cgroup_of(p)) and freezer._SESSION_SCOPE_RE.fullmatch(s)
                   and not any(m in spared or actuators._is_own_process(m) for m in ending.members(s))}
        _end_session(roots, scopes, spared, closed, deadline)
        time.sleep(0.2)
    alive = [pid for pid in closed if _pid_alive(pid)]
    return [p for pid, p in closed.items() if pid not in alive], alive


def _end_session(roots: set[int], scopes: set[str], spared: set[int], closed: dict, deadline: float) -> None:
    """Una vuelta de `_close_ssh_session`: todo el árbol parado, su ámbito y cada proceso terminados. Rellena `closed`."""
    handles: dict[int, procsig.Proc] = {}
    seen: set[int] = set()
    calm = 0

    def note(pid: int) -> None:
        closed.setdefault(pid, {"pid": pid, "cmd": printable(policy._proc_title(pid).strip())})
    try:
        while calm < ending.QUIET and time.monotonic() < deadline:
            births: dict[int, int] = {}
            fresh = _tree(roots | seen, births) - spared - seen
            calm = 0 if fresh else calm + 1
            for pid in sorted(fresh):
                seen.add(pid)
                note(pid)
                # el nacimiento es el de la pasada que armó el árbol; sin tabla de procesos no hay identidad
                if births and pid not in births:
                    continue
                h = procsig.acquire(pid, birth=births.get(pid))
                if h is not None:
                    _base._note_fallback(h)
                    handles[pid] = h
                    h.send(signal.SIGSTOP)
        for pid in ending.kill_own(scopes, lambda p: p not in spared):
            note(pid)
        for h in handles.values():
            h.send(signal.SIGKILL)
    finally:
        for h in handles.values():
            h.close()


def _session_summary(rep: dict) -> str:
    lines = [tr("Account '{user}': not locked, only that session is closed", user=rep["user"]),
             tr("  Why not the account: it is the last administration account with access, and locking it would "
                "lock you out") if rep["reason"] == "last_admin" else
             tr("  Why not the account: root and system accounts are never locked"),
             tr("  Detected: {detail}", detail=rep["detail"]),
             tr("  Decided by: {decided_by}", decided_by=rep["decided_by"])]
    if rep["origin_block"]:
        lines.append(f"  {rep['origin_block']}")
    elif not rep["origin"]:
        lines.append(tr("  No origin blocked: this login has no usable IP"))
    if rep["closed"] or rep["survivors"]:
        cmds = [p["cmd"] or f"pid {p['pid']}" for p in rep["closed"]]
        lines.append(tr("  Sessions and processes closed: {n}. A closed session cannot be recovered.", n=len(cmds)))
        lines += [f"    · {c[:70]}" for c in cmds[:8]]
        if len(cmds) > 8:
            lines.append(tr("    · and {v} more (arx forensics)", v=len(cmds) - 8))
        if rep["survivors"]:
            lines.append(tr("  ⚠ STILL ALIVE: {v}. Check them by hand.", v=rep["survivors"][:8]))
    elif rep["origin"]:
        lines.append(tr("  No live session from {origin} was found to close", origin=rep["origin"]))
    lines.append(tr("  Then review the server (arx forensics)."))
    if rep["origin"]:
        lines.append(tr("  If it was you:  arx unblock {origin}", origin=rep["origin"]))
    return "\n".join(lines)


def contain_session(finding: dict, decided_by: str, reason: str, cfg: dict | None = None) -> dict:
    """Para root, las cuentas de sistema y la última de administración: bloquea el ORIGEN del acceso (caduca solo) y
    cierra esa sesión. La cuenta no se toca. Solo lo ejecuta una persona con su palabra (Tier 2): el modelo nunca
    llega aquí, ni con --enforce (ver `apply_verdicts`)."""
    user, _, origin = str((finding.get("target") or {}).get("user") or "").partition("@")
    # primero el origen: que no vuelva a entrar mientras se cierra (solo si está probado: L2-11)
    block = accounts_lock._block_origin(origin, user, cfg, locked=False) if not origin or policy._origin_proven(user, origin, finding) \
        else policy._unproven_text(origin)
    closed, survivors = _close_ssh_session(user, origin)
    rep = {"user": user, "origin": origin, "reason": reason, "decided_by": decided_by,
           "detail": finding.get("detail"), "origin_block": block, "closed": closed, "survivors": survivors}
    rep["summary"] = _session_summary(rep)
    _base.record({"kind": "session_closed", "sev": finding.get("sev"), "detail": finding.get("detail"),
            "result": rep["summary"], "decided_by": decided_by, "closed": closed, "survivors": survivors,
            "origin_block": block})
    return rep


def contain_identity(finding: dict, decided_by: str, verdict: dict | None = None,
                     cfg: dict | None = None, indefinite_origin: bool = False, origin_proven: bool = False,
                     accept_lockout: bool = False) -> dict:
    """Cierra todo acceso de una cuenta: contraseña, llave SSH, sesiones abiertas e IP de origen.

    Si no se puede bloquear (root, última cuenta admin…) no se cierra nada: cortarle la sesión a
    alguien a quien no se puede impedir que vuelva solo avisa. El informe es para el dueño: debe
    bastarle para decidir sin abrir otra pantalla. Si no se bloquea por ser la última que puede entrar, nunca en
    silencio (rc4, puertas): el porqué, quién queda como puerta y la orden exacta para bloquearla igualmente.
    """
    import pwd

    user, _, origin = str((finding.get("target") or {}).get("user") or "").partition("@")
    # la opción solo cuando se acepta: quien sustituye _lock_account (sus dobles de prueba) sigue igual
    locked, lock_msg = accounts_lock._lock_account(user, finding, **({"accept_lockout": True} if accept_lockout
                                                                    else {}))
    if not locked and accounts_lock.refused_last_admin(user):
        pid = _lockout_pending(finding)
        if pid:
            lock_msg += "\n  " + tr("To lock it anyway (if nobody else can get in, only your provider's console will):"
                                    "  sudo arx authorize {pid} --accept-lockout", pid=pid)
    rep = {"user": user, "origin": origin, "locked": locked, "decided_by": decided_by,
           "verdict": verdict, "detail": finding.get("detail"), "lock": lock_msg,
           "closed": [], "survivors": [], "origin_block": None}
    if locked:
        rep["closed"], rep["survivors"] = accounts_lock._close_sessions(pwd.getpwnam(user).pw_uid)
        # 0.1.2 · lim-red (L2-11): solo la intrusión confirmada pide el origen sin plazo (`indefinite_origin`), y sus IP
        # ya salen de _verified_origins; lo autorizado (una persona o el modelo) se comprueba ahora
        rep["origin_block"] = accounts_lock._block_origin(origin, user, cfg, indefinite=indefinite_origin) \
            if not origin or origin_proven or indefinite_origin or policy._origin_proven(user, origin, finding) \
            else policy._unproven_text(origin)
    rep["summary"] = _identity_summary(rep)
    _base.record({"kind": "identity_contained" if locked else "identity_refused", "sev": finding.get("sev"),
            "detail": finding.get("detail"), "result": rep["summary"], "decided_by": decided_by,
            "verdict": verdict, "closed": rep["closed"], "survivors": rep["survivors"]})
    return rep


def _lockout_pending(finding: dict) -> str | None:
    """El pendiente con el que una persona puede bloquear igualmente la cuenta (`arx authorize <id> --accept-lockout`):
    el que ya hay para ese hallazgo o uno nuevo, con el plan de siempre (bloquear el origen y cerrar esa sesión)."""
    from arx.modules import response
    try:
        f = finding if finding.get("kind") == "login_users" else {**finding, "kind": "login_users"}
        return response._add_pending(f, policy.classify(f))
    except Exception as _err:  # noqa: BLE001 - sin pendiente, el aviso sale igual, sin la orden
        vitals.swallowed("response._lockout_pending", _err)
        return None


LOGIND_SESSIONS = "/run/systemd/sessions"


def _kv_file(path: str) -> dict[str, str] | None:
    """Un fichero «CLAVE=valor» de logind, solo si lo escribió root (fichero y directorio de root, regular, sin
    enlaces). Los valores pueden ir entre comillas con escapes de shell (env_file_fputs_assignment)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in procid.TRUSTED_UIDS or st.st_mode & 0o022:
            return None
        data = os.read(fd, 65536).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)
    out: dict[str, str] = {}
    for line in textlines(data):
        key, sep, val = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z_]{1,40}", key):
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        out[key] = re.sub(r"\\(.)", r"\1", val)
    return out


def _proc_int(pid: int, name: str) -> int | None:
    try:
        with open(f"{procid.PROC}/{pid}/{name}", encoding="ascii", errors="replace", newline="\n") as f:
            return int(f.read(32).strip())
    except (OSError, ValueError):
        return None


def logind_sessions(uid: int | None = None, root: str | None = None) -> list[dict]:
    """Las sesiones de logind (revisión 0.1.2, 03-H3) que se pueden creer: el fichero lo escribe logind (root) desde
    PAM (pam_systemd, que corre en sshd o login, nunca en algo que maneje un usuario), y se cruza con el kernel: el
    proceso líder vive, su `loginuid` es el uid de la sesión y su `sessionid` de auditoría es el de la sesión (sin
    auditoría, basta el loginuid). [{"id", "uid", "service", "remote", "remote_host", "leader", "state"}]."""
    root = root or LOGIND_SESSIONS
    try:
        dst = os.stat(root)
        names = sorted(os.listdir(root))[:512] if dst.st_uid in procid.TRUSTED_UIDS and not dst.st_mode & 0o022 \
            else []
    except OSError:
        names = []
    out = []
    for name in names:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
            continue
        kv = _kv_file(os.path.join(root, name))
        if not kv or not kv.get("UID", "").isdigit() or not kv.get("LEADER", "").isdigit():
            continue
        suid, leader = int(kv["UID"]), int(kv["LEADER"])
        if uid is not None and suid != uid:
            continue
        if kv.get("STATE") not in ("active", "online") or leader <= 1:
            continue
        if _proc_int(leader, "loginuid") != suid:
            continue
        audit = kv.get("AUDIT")
        if audit and audit.isdigit() and _proc_int(leader, "sessionid") != int(audit):
            continue
        out.append({"id": name, "uid": suid, "service": kv.get("SERVICE", ""), "remote": kv.get("REMOTE") == "1",
                    "audit": int(audit) if audit and audit.isdigit() else None,
                    "remote_host": selfnet.canon(kv.get("REMOTE_HOST")) or kv.get("REMOTE_HOST", ""),
                    "leader": leader, "state": kv.get("STATE")})
    return out


def _sshd_session_from(uid: int, user: str, origin: str) -> bool:
    """El kernel: una conexión ESTABLECIDA a un puerto de SSH desde ese origen, cuyo dueño es el sshd del sistema
    (identidad verificable, 03-H1) sirviendo a esa cuenta."""
    ssh = policy.ssh_ports()
    for c in recon.connection_owners():
        pid = c.get("pid")
        if c.get("state") != "ESTABLISHED" or c.get("local_port") not in ssh or not isinstance(pid, int) \
                or selfnet.canon(c.get("remote_ip")) != origin \
                or (c.get("exe") or "").rsplit("/", 1)[-1] not in _base._SSHD_EXES:
            continue
        if _sshd_serves(pid, user, uid) and policy._verified_sshd(pid, c.get("exe")):
            return True
    return False


def _logind_session_from(uid: int, origin: str) -> bool:
    """logind: una sesión de sshd de esa cuenta cuyo origen remoto es ese, con su líder (el sshd de la sesión) vivo y
    siendo el sshd del sistema. Sin origen: cualquier sesión viva de la cuenta (la consola)."""
    for sess in logind_sessions(uid):
        if not origin:
            return True
        if sess["remote"] and sess["service"] == "sshd" and sess["remote_host"] == origin \
                and policy._verified_sshd(sess["leader"]):
            return True
    return False


def has_live_session(user: str, origin: str = "") -> bool:
    """¿Existe de verdad una sesión de esta cuenta desde ese origen?

    Cualquier usuario local puede escribir en auth.log con `logger`, así que una línea no basta
    para cerrarle el paso a nadie. Revisión 0.1.2, 03-H3: utmp (`who`) TAMPOCO es prueba: con utempter (sgid utmp,
    estándar en RHEL/Fedora, presente en Debian con libutempter0) un usuario con un pty escribe `x pts/1 (IP_DEL_ADMIN)`
    y Arx bloqueaba esa IP (incluso sin plazo, por la intrusión). Ahora solo cuentan el kernel (el sshd del sistema con
    una conexión ESTABLECIDA desde ese origen sirviendo a esa cuenta) o logind (su sesión, cruzada con el loginuid y el
    sessionid del kernel). `who` queda como pista de novedad, nunca como autoridad.
    """
    import pwd

    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return False
    if origin:
        origin = selfnet.canon(origin) or ""
        if not origin:
            return False   # «mosh», «local»… no es una IP que se pueda comprobar
        return _sshd_session_from(uid, user, origin) or _logind_session_from(uid, origin)
    return _logind_session_from(uid, "")


def session_origin_of_pid(pid, uid: int | None = None) -> str | None:
    """El origen de la sesión de ESTE proceso (revisión O5): su `sessionid` y `loginuid` del kernel llevan a la sesión
    de logind de sshd que los tiene, con su líder (el sshd de la sesión) vivo y verificado. None si no se puede ligar.

    Verificación S-N2/O-N7: solo si el `loginuid` es la cuenta del actor (`uid`). Un servicio que otra persona lanzó
    desde su sesión (tmux, pm2, `sudo -u app …`) hereda su loginuid y su sessionid: si ese servicio se compromete, su
    IP no es el origen de la intrusión. El caso de quien entra con su cuenta y hace `sudo -u <cuenta comprometida>`
    queda igual: sus procesos llevan SU loginuid, no el de la cuenta, y no se toma su IP.

    Verificación final F: sin `uid` (la cuenta del actor no se resolvió) no hay con qué comparar el loginuid: None."""
    if not isinstance(pid, int) or pid <= 1 or not isinstance(uid, int):
        return None
    sid, luid = _proc_int(pid, "sessionid"), _proc_int(pid, "loginuid")
    if sid is None or luid is None or 4294967295 in (sid, luid) or luid != uid:
        return None
    for sess in logind_sessions(luid):
        if sess.get("audit") == sid and sess["remote"] and sess["service"] == "sshd" \
                and selfnet.canon(sess["remote_host"]) and policy._verified_sshd(sess["leader"]):
            return selfnet.canon(sess["remote_host"])
    return None


def session_origins(user: str) -> set[str]:
    """Las IP desde las que la cuenta tiene AHORA una sesión que se puede creer (kernel o logind; 03-H3): lo que vale
    como origen de un acceso, nunca lo que diga utmp."""
    import pwd

    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return set()
    out = {c["remote_ip"] for c in policy._sshd_session_conns()
           if isinstance(c.get("pid"), int) and _sshd_serves(c["pid"], user, uid)}
    for sess in logind_sessions(uid):
        if sess["remote"] and sess["service"] == "sshd" and selfnet.canon(sess["remote_host"]) \
                and policy._verified_sshd(sess["leader"]):
            out.add(sess["remote_host"])
    return out


def _sshd_serves(pid: int, user: str, uid: int) -> bool:
    """El sshd de la sesión corre como la cuenta. Su monitor `[priv]`, que nace antes, corre como
    root y es lo único que hay al principio: solo root puede tener un proceso así con ese título."""
    owner = accounts_lock._proc_uid(pid)
    if owner == uid:
        return True
    if owner != 0:
        return False
    return re.match(rf"sshd(?:-session)?: {re.escape(user)} \[priv\]", policy._proc_title(pid)) is not None
