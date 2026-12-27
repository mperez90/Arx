"""Arx · response · actuators: las acciones y su reversión: suspender, apartar, contener, estrangular, deshacer (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import signal
import subprocess
import time
from types import MappingProxyType

from arx import config, runcmd, statefile
from arx.i18n import tr
from arx.modules import procsig, vitals
from arx.modules.response import _base, accounts_lock, actors, blocking, confinement, freezer, intents, netmem, nft, policy, quarantine, tier1
from arx.textio import kernel_set, textlines


def _suspend_tracer(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W3: suspende al que se enganchó. NUNCA pasa por la cuarentena: su ejecutable existe en disco (gdb, o el binario
    del atacante) y quarantine_file lo movería; aquí solo se para el proceso, con su identidad comprobada."""
    pid, exe = target.get("pid"), str(target.get("exe") or "")
    base = exe.rsplit("/", 1)[-1]
    if not isinstance(pid, int) or pid <= 1 or _spared(pid) or policy.protected_daemon(exe, pid):
        return tr("critical process ({base}): observed only", base=base or "?"), None
    birth = procsig.birth_of(pid)   # con su nacimiento: retenerlo después (03-H10) es a ESE proceso
    revert = {"tool": "sigstop", "exe": exe, "pids": [pid], "pid_only": True,
              **({"births": {str(pid): birth}} if birth is not None else {})}
    with intents._write_ahead(finding, revert) as w:   # 03-H8: anotado antes de pararlo
        if not w.ok:
            return w.refusal, None
        freezer._prepare_hold(finding)
        if not _base._signal(pid, signal.SIGSTOP, exe=exe, **({"birth": birth} if birth is not None else {})):
            return tr("could not suspend (race or permissions)"), None
        # Revisión de la fase 1: si la víctima quedó parada por el rastreo (estado «t»), suspender al rastreador la deja
        # parada toda la hora (sshd sin aceptar a nadie). Solo terminar al rastreador la suelta: el núcleo lo
        # desengancha. Antes, la copia de su programa como evidencia.
        victim = target.get("victim_pid")
        if isinstance(victim, int) and victim > 1 and _proc_state(victim) == "t":
            q = quarantine.quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False)
            if _base._signal(pid, signal.SIGKILL, exe=exe):
                evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else \
                    tr("no copy could be kept")
                return tr("the process that attached was ended so that {victim} resumes (it had it stopped)",
                          victim=str(target.get("victim_exe") or victim)) + f" · {evidence}", None
        held = freezer._hold(finding, revert)
        w.commit(revert)
    return policy._suspended_text(finding, revert, 1) + held, revert


def _keep_script(path: str, pid=None, root_hint: str | None = None) -> str:
    """Copia de evidencia (sin moverlo: lo ve quien investiga) del script que leyó un intérprete. La ruta la eligió el
    atacante: se abre UNA vez, sin seguir un enlace en el último tramo, vista desde la raíz de ese proceso (su espacio
    de montajes, si vive), y se copia de ese mismo descriptor: cambiarla por un enlace a /etc/shadow entre la
    comprobación y la copia no sirve (revisión de la fase 7). Primero sin abrir de verdad (O_PATH): abrir un dispositivo
    ya tiene efecto (el esclavo de un pty sin O_NOCTTY pasaría a ser el terminal de control de Arx).

    Revisión de la pista 0.1.2: dentro de un contenedor, un enlace ABSOLUTO del camino (`/tmp/x → /etc`) se seguía
    hasta el / del HOST (se copiaba su /etc al vault). Ahora se resuelve con openat2 y RESOLVE_IN_ROOT sobre la raíz del
    proceso (como la ve él); sin openat2, no se sigue ningún enlace."""
    from arx.modules import safepath
    root = f"/proc/{pid}/root" if isinstance(pid, int) and pid > 1 and quarantine._is_dir_safe(f"/proc/{pid}/root") else None
    if root is None and isinstance(pid, int) and root_hint != "host":
        # Tercera ronda (S-7): el proceso ya terminó y, al detectarlo, no veía el mismo sistema de ficheros que el host
        # (o no se supo): su ruta en el host puede ser otro fichero. Se dice, no se copia lo del host
        return tr("its root is unknown (the process already ended outside the host's view): no copy")
    got = safepath.open_in_root(root, path) if root else safepath.open_regular(path)
    if got is None:
        from arx.modules import fusefence
        gone = fusefence.safe_stat(f"{root}{path}" if root else path, follow=False) is None \
            and fusefence.last_why() == "missing"
        return tr("the script is already gone: no copy") if gone else tr("not a regular file: no copy")
    fd, _st = got
    try:
        q = quarantine.quarantine_file(path, fd=fd, remove=False)   # ese mismo descriptor (03-H4)
    finally:
        os.close(fd)
    return tr("copy of the script kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")


def _proc_state(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return ""


def _contain_fileless(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W3: primero la evidencia (lo que corre desde memoria solo existe en /proc/<pid>/exe), después suspender. Ningún
    fichero del sistema se borra: la ruta de un memfd no existe y la de un ejecutable borrado tampoco."""
    exe = str(target.get("exe") or "")
    pids = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and not _spared(p)]
    if not pids:
        return tr("the process is no longer alive: nothing to suspend"), None
    q = None
    for pid in pids:
        # 0.1.2 · lim-kernel (L1-1): si lo negó el núcleo antes de correr, el programa nunca llegó a /proc/<pid>/exe (ahí
        # está el intérprete que lo intentó): la evidencia es el fichero anónimo que aún tiene abierto
        payload = _memory_payload(pid) if target.get("via") == "kernel" and target.get("how") in ("memexec", "memmap") \
            else None
        if payload:
            q = quarantine.quarantine_file(f"/memfd:{target.get('memory_name') or 'payload'}", source=payload, remove=False)
            if q:
                break
        q = quarantine.quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False)
        if q:
            break
    births = dict(target.get("births") or {})
    for p in pids:   # sin el nacimiento del sensor, el de ahora: retenerlo o soltarlo después es a ESE proceso
        if str(p) not in births and (b := procsig.birth_of(p)) is not None:
            births[str(p)] = b
    evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")
    candidates = [p for p in pids if str(p) in births]
    planned = {"tool": "sigstop", "exe": exe, "pids": candidates, "pid_only": True,
               "births": {k: v for k, v in births.items() if int(k) in candidates}}
    with intents._write_ahead(finding, planned) as w:   # 03-H8: anotado antes de pararlos (los candidatos)
        if not w.ok:
            return w.refusal + f" · {evidence}", None
        freezer._prepare_hold(finding)
        stopped = [p for p in candidates if _base._signal(p, signal.SIGSTOP, birth=births[str(p)])]
        if not stopped:
            return tr("could not suspend (race or permissions)") + f" · {evidence}", None
        revert = {"tool": "sigstop", "exe": exe, "pids": stopped, "pid_only": True,
                  "births": {k: v for k, v in births.items() if int(k) in stopped}}
        held = freezer._hold(finding, revert)   # 03-H10: retenido de verdad, en el congelador del cgroup
        w.commit(revert)
    return policy._suspended_text(finding, revert, len(stopped)) + held + f" · {evidence}", revert


def _memory_payload(pid: int) -> str | None:
    """El descriptor de un fichero anónimo (memfd, o un fichero ya borrado de un tmpfs) que ese proceso tiene abierto:
    `/proc/<pid>/fd/N`, para guardarlo como evidencia (lo lee safepath por su inodo, sin seguir nada más)."""
    try:
        fds = sorted(int(n) for n in os.listdir(f"/proc/{pid}/fd") if n.isdigit())[:1024]
    except OSError:
        return None
    for n in fds:
        try:
            link = os.readlink(f"/proc/{pid}/fd/{n}")
        except OSError:
            continue
        if link.startswith("/memfd:") or (link.endswith(" (deleted)") and
                                          link.startswith(("/dev/shm/", "/tmp/", "/run/", "/var/tmp/"))):
            return f"/proc/{pid}/fd/{n}"
    return None


def _is_own_process(pid) -> bool:
    """¿Es el propio Arx, o algo que lanzó? Este proceso, o uno en sus cgroups que además sea de Arx por su identidad
    (selfprotect.is_arx: un servicio suyo comprobado o su descendiente; service.runs_unit: una de sus unidades de tarea).
    El cgroup solo ahorra trabajo: estar en él no hace a nadie Arx."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    cg = _arx_cgroup_of(pid)
    if not cg:
        return False
    from arx.modules import selfprotect, service
    return selfprotect.is_arx(pid) or service.runs_unit(pid, cg)


def _arx_cgroup_of(pid: int) -> str:
    """El cgroup de ese proceso si es uno de los de Arx (relativo a su contenedor); «» si no."""
    from arx.modules import containers
    cg, own = confinement._cgroup_of(pid) or "", containers.own_root()
    if own and cg.startswith(own + "/"):
        cg = cg[len(own) + 1:]
    return cg if _base._OWN_CGROUP_RE.match(cg) else ""


def _spared(pid) -> bool:
    """¿No se le puede parar? Lo de Arx, y un servicio suyo recién arrancado mientras se comprueba (selfprotect.maybe_arx,
    segundos). Solo para actuar: quien se está comprobando se detecta y se avisa como cualquiera."""
    if _is_own_process(pid):
        return True
    if not isinstance(pid, int) or pid <= 1 or not _arx_cgroup_of(pid):
        return False
    from arx.modules import selfprotect
    return selfprotect.maybe_arx(pid)


_LEGACY_REVERT = re.compile(r"^ufw delete deny (\d{1,5})/(tcp|udp)$")


_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.(?:scope|service|slice)$")
THROTTLE_QUOTA = "20%"   # lo que le queda al origen de una inundación: lento, pero sigue funcionando
THROTTLE_TTL_MIN = 30


def _revert_argv(revert) -> list[str] | None:
    """Comando de reversión validado. Solo formas conocidas: nunca se ejecuta texto libre."""
    if isinstance(revert, str):  # formato antiguo (texto): solo si encaja exactamente
        m = _LEGACY_REVERT.match(revert)
        return ["ufw", "delete", "deny", f"{m.group(1)}/{m.group(2)}"] if m else None
    act = of(revert)
    return act.argv(revert) if act is not None else None


def _pids_for_exe(exe: str, births: dict | None = None) -> list[int]:
    """PIDs cuyo ejecutable REAL (readlink de /proc/<pid>/exe) es `exe`.

    Jamás se empareja por nombre de proceso: dos binarios distintos pueden llamarse
    igual y el nombre lo pone el propio programa.

    Con `births`, se rellena con el nacimiento de cada uno leído EN LA MISMA pasada (antes y después de su ejecutable, y han de
    coincidir): quien señala luego a un intérprete (python, sh, nc: otro proceso igual puede heredar el número) lo hace por
    (nacimiento + ejecutable), no por el ejecutable a secas. Sin nacimiento legible, no está en la lista.
    """
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            before = procsig.birth_of(pid) if births is not None else None
            # un dropper que se borra a sí mismo sigue vivo con exe "ruta (deleted)"; uno cuyo hilo principal terminó
            # (pthread_exit) se ve por sus hilos vivos (procsig.exe_of)
            if procsig.exe_of(pid) != exe:
                continue
            if confinement._in_container(pid):
                continue  # W2: la misma ruta dentro de un contenedor es OTRO fichero; un hallazgo del host no lo toca
            if births is not None:
                if before is None or procsig.birth_of(pid) != before:
                    continue  # no se pudo leer, o el número cambió de dueño a mitad de la lectura
                births[pid] = before
            out.append(pid)
        except OSError:
            continue  # murió entre listado y lectura, o sin permiso
    return out


def _strong_harm(finding: dict) -> bool:
    strong = {tr(x) for x in policy._STRONG_HARM} | set(policy._STRONG_HARM)
    return any(str(h) in strong for h in finding.get("harm") or [])


def _packaged(exe: str, pid: int | None = None) -> bool:
    """¿Lo trae un paquete instalado? Con el pid, lo que corre ese proceso. (Ante la duda, sí: no suspender lo que podría
    ser del sistema.)"""
    try:
        from arx.modules import exeid
        return exeid.package(pid, exe) is not None
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._packaged", _err)
        return True


def _given_pids(target: dict, exe: str, births: dict) -> list[int] | None:
    """03-H12: los procesos concretos que trae el hallazgo (`pids`/`pid`, con su nacimiento si lo trae), los que
    siguen siendo ESE programa; None si el hallazgo no trae ninguno. `births` se rellena con lo que se sabe."""
    raw = [p for p in (target.get("pids") or []) if isinstance(p, int) and not isinstance(p, bool) and p > 1]
    if isinstance(target.get("pid"), int) and not isinstance(target.get("pid"), bool) and target["pid"] > 1 \
            and target["pid"] not in raw:
        raw.append(target["pid"])
    if not raw:
        return None
    known = target.get("births") if isinstance(target.get("births"), dict) else {}
    out = []
    for pid in raw:
        b = known.get(str(pid))
        if not isinstance(b, int) and pid == target.get("pid") and isinstance(target.get("start"), int):
            b = target["start"]
        if not isinstance(b, int):   # sin nacimiento: el de ahora, si sigue siendo ese programa
            b = procsig.birth_of(pid)
            if b is None or procsig.exe_of(pid) != exe:
                continue
        births[pid] = b
        out.append(pid)
    return out


def _identity_of(exe: str, births: dict, pid: int) -> dict:
    """Lo que se sabe de un proceso enumerado por ejecutable: el ejecutable y, si se leyó, su nacimiento."""
    return {"exe": exe, **({"birth": births[pid]} if births.get(pid) is not None else {})}


def _births_json(births: dict, pids) -> dict:
    return {str(pid): births[pid] for pid in pids if births.get(pid) is not None}


_GONE_RE = re.compile(r"No such file or directory|does not exist|non-existent|Could not find", re.I)


UFW_COMMENT = "arx"


def _revert_exfil(revert: dict) -> str | None:
    """Revisión G: el límite de exfiltración se quita por su comentario (validado: el de ESE servicio), no por un
    handle guardado (que falta si se adoptó tras morir Arx, y cambia si la cadena se rehace). Si la regla ya no está,
    está deshecho."""
    from arx.modules import exfil
    path = str(revert.get("path") or "")
    h = None
    if exfil._PATH_RE.match(path) and revert.get("tag") == exfil.tag_of(path):
        h = exfil.find_handle(revert["tag"])
        if h is None:
            return None   # revisión N6: no se pudo leer la cadena: sigue en vigor y se reintenta
        if h is False:
            return tr("the limit was no longer in the kernel")
    elif isinstance(revert.get("handle"), int) and revert["handle"] > 0:
        h = revert["handle"]   # una versión anterior sin comentario: el handle que guardó
    if h is None:
        return None
    argv = ["nft", "delete", "rule", "inet", "arx", exfil.CHAIN, "handle", str(int(h))]
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 and not _GONE_RE.search(r.stderr or ""):
        return None
    return " ".join(argv)


def _ufw_has_rule(rv: dict) -> bool | None:
    """¿Está la regla de ufw de esta reversión? (`ufw status`; None si no se puede preguntar)."""
    if not runcmd.tool("ufw"):
        return None
    try:
        out = runcmd.run(["ufw", "status"], capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return None
    mine = rv.get("comment") is not None   # revisión N1: un registro nuevo solo cuenta su regla, la del comentario «arx»

    def ours(ln: str) -> bool:
        return not mine or re.search(rf"#\s*{re.escape(UFW_COMMENT)}\s*$", ln) is not None
    if rv.get("tool") in ("ufw_ip", "ufw_limit"):
        try:
            ip = str(nft._strict_ip(rv.get("ip")))
        except ValueError:
            return False
        if rv.get("tool") == "ufw_limit":   # V2: «22/tcp  LIMIT  <ip>  # arx», una por puerto
            ports = _UfwLimit.ports(rv)
            return bool(ports) and all(any("LIMIT" in ln and ln.split()[0] == f"{p}/tcp" and
                                           re.search(rf"(?:^|\s){re.escape(ip)}(?:\s|$)", ln) and ours(ln)
                                           for ln in textlines(out) if ln.split()) for p in ports)
        return any("DENY" in ln and re.search(rf"(?:^|\s){re.escape(ip)}(?:\s|$)", ln) and ours(ln)
                   for ln in textlines(out))
    port, proto = rv.get("port"), rv.get("proto")
    return any("DENY" in ln and ln.split()[0] == f"{port}/{proto}" and ours(ln) for ln in textlines(out) if ln.split())


# W2/W3 (revisión de la pista de respuesta): las reglas de ufw tal como las numera (`ufw status numbered`), para no adoptar
# una regla igual del administrador (ufw le cambia el comentario a «arx», «Rule updated», y al caducar Arx la borraría)
# y para poner un `limit` (que también acepta) justo antes de la primera ALLOW de SSH, nunca por delante de un deny suyo
_UFW_NUM_RE = re.compile(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s{2,}(.+?)"
                         r"\s*(?:#\s*(.*?))?\s*$")


_UFW_LOG_RE = re.compile(r"\s*\(log(?:-all)?\)\s*$")


def ufw_rules() -> list[dict] | None:
    """[{n, to, action, from, comment, v6}] de `ufw status numbered`, o None si no se puede preguntar."""
    if not runcmd.tool("ufw"):
        return None
    try:
        out = runcmd.run(["ufw", "status", "numbered"], capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return None
    rules = []
    for line in textlines(out):
        m = _UFW_NUM_RE.match(line.strip())
        if m:
            # Z2: «(log)» / «(log-all)» (la regla registra lo que casa) no cambia lo que la regla deja pasar
            to, frm = m.group(2).strip(), _UFW_LOG_RE.sub("", m.group(5)).strip()
            rules.append({"n": int(m.group(1)), "to": to.replace(" (v6)", ""), "action": m.group(3),
                          "dir": m.group(4) or "IN", "from": frm.replace(" (v6)", ""),
                          "comment": (m.group(6) or "").strip() or None, "v6": "(v6)" in to or "(v6)" in frm})
    return rules


def ufw_foreign_same(ip: str, port: int | None = None, rules: list | None = None) -> bool:
    """¿Tiene ya el administrador una regla para esa misma dirección y destino (sin el comentario «arx»), con la acción
    que sea? Para `port` None, «from <ip>» hacia cualquier sitio (el deny de siempre); con `port`, «… port <port>/tcp»
    (el limit). ufw no pondría la de Arx (la «salta», o le cambia el comentario a la suya): se respeta la suya."""
    rules = ufw_rules() if rules is None else rules
    want_to = "Anywhere" if port is None else f"{port}/tcp"
    return any(r["to"] == want_to and r["from"] == ip and r["comment"] != UFW_COMMENT for r in rules or ())


_UFW_PORTS_RE = re.compile(r"^(\d{1,5}(?::\d{1,5})?(?:,\d{1,5}(?::\d{1,5})?)*)(?:/(tcp|udp))?$")


def _ufw_ports_hit(spec: str, port: int) -> bool | None:
    """Y3: ¿abre `spec` («22», «22/tcp», «22,2222/tcp», «2000:3000/tcp», «53/udp») el puerto tcp `port`? None si no es
    una lista de puertos."""
    m = _UFW_PORTS_RE.match(spec)
    if not m:
        return None
    if m.group(2) == "udp":
        return False
    for part in m.group(1).split(","):
        lo, _, hi = part.partition(":")
        if int(lo) <= port <= int(hi or lo):
            return True
    return False


def _ufw_app_ports(name: str, apps: dict) -> list[str] | None:
    """Y3: los puertos de un perfil de aplicación de ufw (`ufw app info`), o None si ufw no lo conoce."""
    if name not in apps:
        apps[name] = None
        try:
            r = runcmd.run(["ufw", "app", "info", name], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if r.returncode == 0:
            ports, inside = [], False
            for line in textlines(r.stdout or ""):
                if re.match(r"^Ports?:\s*$", line.strip()):
                    inside = True
                elif inside and _UFW_PORTS_RE.match(line.strip()):
                    ports.append(line.strip())
                elif inside and line.strip():
                    inside = False
            apps[name] = ports or None
    return apps[name]


def _ufw_net_covers(text: str, a) -> bool | None:
    """¿Es `text` «Anywhere», una dirección o una red que contiene a `a`? None si no es ninguna de esas."""
    if text == "Anywhere":
        return True
    try:
        return a in ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _ufw_is_net(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def _ufw_app_hit(name: str, port: int, apps: dict) -> bool | None:
    ports = _ufw_app_ports(name, apps)
    return None if ports is None else any(_ufw_ports_hit(p, port) for p in ports)


def _ufw_reach(rule: dict, a, port: int, apps: dict) -> str:
    """Y3: a qué parte de las conexiones tcp de `a` a `port` llega la regla: «none», «full» (a todas), «part» (a
    algunas: solo por una interfaz, hacia una dirección del host, desde un puerto de origen) o «unknown» (Arx no la
    entiende)."""
    to, frm, part = rule.get("to") or "", rule.get("from") or "", False
    if " on " in to:
        to, part = to.partition(" on ")[0].strip(), True
    if " on " in frm:
        frm, part = frm.partition(" on ")[0].strip(), True
    # el origen: «Anywhere» o una red, quizá con su puerto de origen
    head, _, rest = frm.partition(" ")
    covers = _ufw_net_covers(head, a)
    if covers is None:
        return "unknown"
    if not covers:
        return "none"
    if rest:
        if not _UFW_PORTS_RE.match(rest.strip()):
            return "unknown"
        part = True
    # el destino: «Anywhere», sus puertos, una dirección del host (con sus puertos o su perfil) o un perfil
    if to == "Anywhere":
        hit = True
    elif (hit := _ufw_ports_hit(to, port)) is None:
        head, _, rest = to.partition(" ")
        if _ufw_is_net(head):
            part, rest = True, rest.strip()   # solo lo que va a esa dirección del host
            hit = True if not rest else _ufw_ports_hit(rest, port)
            if hit is None:
                hit = _ufw_app_hit(rest, port, apps)
        else:
            hit = _ufw_app_hit(to, port, apps)
        if hit is None:
            return "unknown"
    if not hit:
        return "none"
    return "part" if part else "full"


def ufw_limit_where(ip: str, port: int, rules: list | None = None, incoming: str | None = None,
                    apps: dict | None = None) -> int | str | None:
    """W3/X1/Y3: dónde va el `limit` de esta dirección y puerto tcp (un `limit` también acepta: nunca debe dejar entrar
    lo que antes no entraba, ni quedar detrás de algo que acepte sin límite):
      · en el sitio de la primera regla que abre ese puerto a esa dirección (ALLOW o LIMIT, también una lista, un rango,
        una interfaz o un perfil de aplicación); lo de antes, también un deny del administrador, sigue mandando;
      · y solo si todo lo que llega ahí acabaría aceptado: una regla que la abre entera, o la política de entrada en
        allow, antes de cualquier deny o reject que la alcance;
      · sin ninguna regla que la abra, con la política en allow, «end»: al final, detrás de todo lo del administrador.
    None si no se cumple o hay una regla que Arx no entiende por medio: entonces no se pone y no se dice que frena."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    rules = ufw_rules() if rules is None else rules
    if rules is None:
        return None
    apps = {} if apps is None else apps
    allow = (ufw_default_incoming() if incoming is None else incoming) == "allow"
    mine = [r for r in rules if r.get("dir", "IN") == "IN" and r.get("v6") == (a.version == 6)]
    reach = [(r, _ufw_reach(r, a, port, apps)) for r in mine]
    start = next((i for i, (r, how) in enumerate(reach) if how != "none" and r["action"] in ("ALLOW", "LIMIT")), None)
    if start is None:
        return "end" if allow else None
    for r, how in reach[start:]:
        if how == "none":
            continue
        if how == "unknown" or r["action"] in ("DENY", "REJECT"):
            return None
        if how == "full":
            return reach[start][0]["n"]
    return reach[start][0]["n"] if allow else None


def ufw_limit_position(ip: str, port: int, rules: list | None = None) -> int | None:
    """La posición de ufw_limit_where sin mirar la política (como con la de entrada en deny)."""
    where = ufw_limit_where(ip, port, rules, incoming="deny")
    return where if isinstance(where, int) else None


def ufw_default_incoming() -> str | None:
    """X1: la política de entrada de ufw («allow», «deny», «reject»), de `ufw status verbose`; None si no se sabe."""
    if not runcmd.tool("ufw"):
        return None
    try:
        out = runcmd.run(["ufw", "status", "verbose"], capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"^Default:\s*(allow|deny|reject)\s*\(incoming\)", out, re.M | re.I)
    return m.group(1).lower() if m else None


def ufw_added(r, rv: dict) -> bool:
    """¿Lo que contestó ufw dice que la regla es de Arx? «Rule inserted/added» sí. «Rule updated» no (adoptó una igual
    de otro y le cambió el comentario). «Skipping» solo si la que ya estaba es exactamente la de Arx, con su comentario
    (ufw también «salta» una del administrador para el mismo destino con otra acción)."""
    said = (getattr(r, "stdout", "") or "") + (getattr(r, "stderr", "") or "")
    if getattr(r, "returncode", 1) != 0 or "Rule updated" in said:
        return False
    if "Rule inserted" in said or "Rule added" in said:
        return True
    return "Skipping" in said and _ufw_has_rule({**rv, "comment": UFW_COMMENT}) is True


def _apply_revert(revert) -> str | None:
    """Ejecuta una reversión y la describe. Solo formas conocidas: nunca texto libre. None si NO se pudo deshacer:
    sigue en vigor y se dice (antes se daba por levantado aunque la orden fallara, y el registro y el núcleo
    dejaban de coincidir). Lo que ya no estaba (caducó, un flush) cuenta como deshecho."""
    if isinstance(revert, str):  # formato antiguo (texto)
        return _run_revert(_revert_argv(revert))
    act = of(revert)
    return act.revert(revert) if act is not None else None


def _run_revert(argv) -> str | None:
    """La orden de una reversión: lo que ya no estaba cuenta como deshecho; si la herramienta no responde o falla, sigue
    en vigor (None)."""
    if not argv:
        return None
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None   # la herramienta no responde: sigue en vigor
    if getattr(r, "returncode", 0) != 0 and not _GONE_RE.search(getattr(r, "stderr", "") or ""):
        return None
    return " ".join(argv)


# ── Revisión 0.1.2, 05-B R1: el registro de herramientas ─────────────────────────────────────────────────────────────
# Cada herramienta de contención es una clase: cómo se escribe la orden que la deshace (argv) y cómo se deshace
# (revert). La clave `tool` es la que queda guardada en el estado (active_blocks.json, las intenciones): no se renombra
# nunca. El registro es cerrado: se construye al importar, sin forma de añadirle nada después.

class Actuator:
    """Una herramienta de contención. Lo que no implementa devuelve lo mismo que la caída al final de la cadena: None,
    o (None, rv) al comprobarla."""
    tool = ""
    persistent = False      # sobrevive a un reinicio (una cuenta, un confinamiento con sus drop-ins, una regla de ufw,
    #                         un paquete): su intención se anota también en el disco de estado, no solo en /run
    liftable = False        # se levanta sola si resulta tocar un destino de Arx (lift_untouchable)
    self_expiring = False   # un elemento de un set de nft: siempre lleva plazo y lo deshace el kernel (B104, 03-H5)
    renewable = False       # su plazo largo en el kernel se renueva y se repone si falta (no la marca de una
    #                         inundación, que gobierna el kernel)
    never_lifts = False     # un corte de C2: nunca se levanta solo (_never_lift)

    def prepare(self, rv) -> bool:
        """Lo que se calcula ANTES de escribir la intención, para que ella ya sepa deshacerlo (rev-013 cierre, K1)."""
        return True

    @property
    def setup(self):
        """La preparación de nft que necesita antes de reponerse (nft.SETUPS), o None."""
        return nft.SETUPS.get(self.tool)

    def argv(self, rv: dict) -> list[str] | None:
        """La orden que la deshace, validada (None si algo no encaja)."""
        return None

    def revert(self, rv: dict) -> str | None:
        """La deshace y la describe; None si no se pudo (sigue en vigor)."""
        return None

    def applied(self, b: dict, rv: dict, view=None) -> tuple[bool | None, dict]:
        """¿Está hecho lo que anunciaba una intención? Ver intents._intent_applied."""
        return None, rv


class _NftElement(Actuator):
    """Un elemento de un set de la tabla inet arx (nft._NFT_ELEMENT: el set y el elemento salen de nft._element_of, la
    única función que los valida)."""

    self_expiring = True

    def __init__(self, tool: str, liftable: bool = False, renewable: bool = True, never_lifts: bool = False):
        self.tool, self.liftable, self.renewable, self.never_lifts = tool, liftable, renewable, never_lifts

    def argv(self, rv):
        # 03-H13: el mismo elemento que se puso, de la misma función estricta (sin texto libre ni zona IPv6)
        try:
            name, element = nft._element_of(rv)
        except ValueError:
            return None
        return ["nft", "delete", "element", "inet", "arx", name, f"{{ {element} }}"]

    def revert(self, rv):
        return _run_revert(_revert_argv(rv))

    def applied(self, b, rv, view=None):
        try:
            name, element = nft._element_of(rv)
        except ValueError:
            return False, rv   # un elemento que no valida nunca llegó al kernel
        if not (_base._is_linux_root() and nft._nft_available()):
            return None, rv
        return (view or nft._NftView()).state(name, element), rv   # revisión N7: sin saberlo, sin confirmar

    def reapply(self, rv: dict, timeout: str):
        """Lo vuelve a poner en el kernel con ese plazo (`timeout`, de nft._native_timeout). ValueError si no valida."""
        name, element = nft._element_of(rv)
        return runcmd.run(["nft", "add", "element", "inet", "arx", name, f"{{ {element}{timeout} }}"],
                          capture_output=True, text=True, timeout=15)


class _CpuQuota(Actuator):
    tool = "cpuquota"

    def argv(self, rv):
        unit = str(rv.get("unit") or "")
        return ["systemctl", "set-property", "--runtime", unit, "CPUQuota="] if _UNIT_NAME_RE.match(unit) else None

    def revert(self, rv):
        return _run_revert(_revert_argv(rv))

    def applied(self, b, rv, view=None):
        unit = str(rv.get("unit") or "")
        if not _UNIT_NAME_RE.match(unit) or not _base._is_linux_root():
            return None, rv
        try:
            out = (runcmd.run(["systemctl", "show", "-p", "CPUQuotaPerSecUSec", "--value", unit],
                              capture_output=True, text=True, timeout=15).stdout or "").strip()
        except (OSError, subprocess.TimeoutExpired):
            return None, rv
        return (out not in ("", "infinity")), rv


class _UfwRule(Actuator):
    """Las reglas de ufw de Arx: las de un puerto (ufw) y las de una IP de origen (ufw_ip)."""
    persistent = True

    def applied(self, b, rv, view=None):
        # una intención es siempre de 0.1.2 o posterior: su regla es la del comentario «arx», nunca una igual del
        # administrador (revisión N1, vm_ufw T7: adoptarla haría que al vencer se borrara la del administrador)
        rv = {**rv, "comment": UFW_COMMENT}
        return _ufw_has_rule(rv), rv

    def revert(self, rv):
        argv = _revert_argv(rv)
        if not argv:
            return None
        # revisión 7d y N1: las reglas de Arx llevan el comentario «arx». Un registro nuevo (que lo dice) se quita SOLO
        # con el comentario: sin él, `ufw delete` quitaría también la regla igual del administrador. Uno de una versión
        # anterior (sin comentario) se quita como se puso. ufw sale con 0 y «Could not delete non-existent rule» si no
        # estaba: eso es «ya no está», no «quitada».
        if rv.get("comment") is not None:
            if rv.get("comment") != UFW_COMMENT:
                return None
            argv = argv + ["comment", UFW_COMMENT]
        try:
            r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        said = (getattr(r, "stdout", "") or "") + (getattr(r, "stderr", "") or "")
        if accounts_lock._UFW_GONE.search(said) or _GONE_RE.search(said):
            return tr("the ufw rule was no longer there")
        return " ".join(argv) if getattr(r, "returncode", 1) == 0 else None


class _Ufw(_UfwRule):
    tool = "ufw"

    def argv(self, rv):
        port, proto = rv.get("port"), rv.get("proto")
        if isinstance(port, int) and 0 < port < 65536 and proto in ("tcp", "udp"):
            return ["ufw", "delete", "deny", f"{port}/{proto}"]
        return None


class _UfwIp(_UfwRule):
    tool = "ufw_ip"
    liftable = True

    def argv(self, rv):
        try:
            ip = nft._ip_of(rv)
        except ValueError:
            return None
        return ["ufw", "delete", "deny", "from", str(ip)]


class _UfwLimit(_UfwRule):
    """V2: el freno de SSH de un origen sin nftables: `ufw limit` por dirección de origen hacia los puertos de SSH
    (ufw deja pasar unas pocas conexiones nuevas por minuto y tira las demás). No corta a quien administra."""
    tool = "ufw_limit"
    liftable = True

    @staticmethod
    def ports(rv) -> list[int]:
        ports = rv.get("ports") if isinstance(rv.get("ports"), list) else []
        return [p for p in ports[:8] if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536]

    def argv(self, rv):
        try:
            ip = nft._ip_of(rv)
        except ValueError:
            return None
        ports = self.ports(rv)
        return ["ufw", "delete", "limit", "proto", "tcp", "from", str(ip), "to", "any", "port", str(ports[0])] \
            if ports else None

    def revert(self, rv):
        out = []
        for port in self.ports(rv):   # una regla por puerto de SSH
            done = super().revert({**rv, "ports": [port]})
            if done is None:
                return None
            out.append(done)
        return " · ".join(out) if out else None


class _NftExfil(Actuator):
    tool = "nft_exfil"

    def argv(self, rv):
        h = rv.get("handle")
        return ["nft", "delete", "rule", "inet", "arx", "exfil", "handle", str(h)] \
            if isinstance(h, int) and h > 0 else None

    def revert(self, rv):
        return _revert_exfil(rv)   # por su comentario, no por el handle (revisión G)

    def applied(self, b, rv, view=None):   # revisión G: la regla, por su comentario (el handle no se sabía al anotar)
        from arx.modules import exfil
        path = str(rv.get("path") or "")
        if not exfil._PATH_RE.match(path) or rv.get("tag") != exfil.tag_of(path):
            return False, rv
        if not _base._is_linux_root():
            return None, rv
        h = exfil.find_handle(rv["tag"])   # revisión N6: no está (False) y no se sabe (None) son distintos
        if h is None:
            return None, rv
        return (True, {**rv, "handle": h}) if h is not False else (False, rv)


class _Sigstop(Actuator):
    tool = "sigstop"

    def revert(self, rv):
        pids, exe = rv.get("pids"), rv.get("exe")
        if not (isinstance(exe, str) and exe.startswith("/") and isinstance(pids, list)
                and all(isinstance(p, int) and p > 1 for p in pids)):
            return None
        births = rv.get("births") if isinstance(rv.get("births"), dict) else {}
        confinement._brake_thaw(pids, births)   # primero fuera del freno del núcleo (lo confirma el gate), después SIGCONT
        # 03-H10: fuera del congelador y de vuelta a su cgroup de origen (o terminado, si ese ya no existe)
        ended = freezer._release_cells(rv) if rv.get("frozen") else set()
        done = 0
        for pid in pids:
            if pid in ended:
                continue
            start = births.get(str(pid))
            # con nacimiento, el mismo proceso aunque haya cambiado de programa (B52); sin él (anti reutilización de
            # PID), solo si sigue siendo el mismo binario. Y por pidfd: lo que muera entre medias no recibe nada
            done += _base._signal(pid, signal.SIGCONT, **({"birth": start} if isinstance(start, int) else {"exe": exe}))
        gone = tr("{n} ended: their service or session no longer exists", n=len(ended))
        if ended and all(p in ended for p in pids):   # verificación final (N4): la causa, no «SIGCONT a 0»
            return f"{exe}: {gone}"
        return tr("SIGCONT to {done} process(es) of {exe}", done=done, exe=exe) + (f" · {gone}" if ended else "")

    def applied(self, b, rv, view=None):
        if not _base._is_linux_root():
            return None, rv
        held = [p for p, h in blocking._held_alive(b) if h]
        return (True, {**rv, "pids": held}) if held else (False, rv)


class _Confine(Actuator):
    tool = "confine"
    persistent = True

    def revert(self, rv):
        return confinement._release_confinement(rv)

    def applied(self, b, rv, view=None):
        if not _base._is_linux_root():
            return None, rv
        unknown = False
        units, scopes = [], []
        for u in rv.get("units") or []:
            if not isinstance(u, dict):
                continue
            st = intents._cgroup_in_set(str(u.get("set")), str(u.get("path") or ""))
            if st or intents._unit_pinned(str(u.get("unit"))):
                units.append(u)
            unknown |= st is None
        for sc in rv.get("scopes") or []:
            if not isinstance(sc, dict):
                continue
            st = intents._cgroup_in_set(str(sc.get("set")), str(sc.get("path") or ""))
            if st:
                scopes.append(sc)
            unknown |= st is None
        held = [p for p, h in blocking._held_alive({"revert": {"pids": rv.get("stopped") or [], "births": {}}}) if h]
        frozen = [c for c in rv.get("frozen_cgroups") or [] if isinstance(c, str) and freezer._cgroup_frozen(c)]
        if not (units or scopes or held or frozen):
            return (None if unknown else False), rv   # revisión N7: netlink falló: sin confirmar, no «no está»
        return True, {**rv, "units": units, "scopes": scopes, "stopped": held, "frozen_cgroups": frozen}


class _CtrFreeze(Actuator):
    tool = "ctr_freeze"

    def revert(self, rv):
        cg = str(rv.get("cgroup") or "")
        return (tr("container {cid} thawed", cid=str(rv.get("cid") or "?")[:12])
                if freezer._freeze_container(cg, False) else None)

    def applied(self, b, rv, view=None):
        got = freezer._cgroup_frozen(str(rv.get("cgroup") or ""))
        return got, rv


class _AcctFreeze(Actuator):
    """Las sesiones abiertas de una cuenta, congeladas (response.actors)."""
    tool = "acct_freeze"

    def _scopes(self, rv) -> list[str]:
        return [p for p in rv.get("scopes") or [] if isinstance(p, str) and os.path.isdir(f"{freezer._cgfs()}/{p}")]

    def revert(self, rv):
        uid, name = rv.get("uid"), str(rv.get("user") or rv.get("uid"))
        if not isinstance(uid, int) or isinstance(uid, bool):
            return None
        live = self._scopes(rv)
        if not live:
            return tr("the sessions of account {name} had already ended", name=name)
        done = [freezer._freeze_scope(p, uid, False) for p in live]
        return tr("account {name} released: its sessions run again", name=name) if all(done) else None

    def applied(self, b, rv, view=None):
        held = [p for p in self._scopes(rv) if freezer._cgroup_frozen(p)]
        return bool(held), {**rv, "scopes": held} if held else rv


class _PkgRollback(Actuator):
    tool = "pkg_rollback"
    persistent = True

    def revert(self, rv):   # C1: deshacer una actualización
        from arx.modules import vulns
        return vulns.rollback(rv)

    def applied(self, b, rv, view=None):
        from arx.modules import vulns
        return vulns.upgrade_applied(rv), rv


class _Usermod(Actuator):
    tool = "usermod"
    persistent = True

    def applied(self, b, rv, view=None):
        st = accounts_lock._shadow_state(str(rv.get("user") or ""))
        if st is None:
            return None, rv
        if not st[0]:
            return False, rv
        return (None if rv.get("was_locked") else True), rv   # ya estaba cerrada antes: no se sabe quién

    def revert(self, rv):
        import pwd

        user, uid = rv.get("user"), rv.get("uid")
        expire = str(rv.get("expire") or "")
        if not (isinstance(user, str) and _base._USERNAME_RE.fullmatch(user) and isinstance(uid, int)
                and (expire == "" or expire.isdigit())):
            return None
        try:
            # anti recreación de cuenta: solo se desbloquea si sigue siendo el mismo uid
            if pwd.getpwnam(user).pw_uid != uid:
                return tr("account '{user}' was recreated with another uid: not unlocked",
                          user=user)
        except KeyError:
            return tr("account '{user}' no longer exists: nothing to unlock", user=user)
        # se restaura el estado PREVIO: una cuenta que el admin ya tenía bloqueada sigue así
        argv = ["usermod", "-e", expire, user]
        if not rv.get("was_locked"):
            argv.insert(1, "-U")
        try:
            note_own_write(runcmd.tool("usermod") or "usermod")
            r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return tr("could not restore account '{user}': usermod did not respond", user=user)
        if r.returncode != 0:
            return tr("could not restore account '{user}' ({v})",
                      user=user, v=r.stderr.strip()[:60])
        if rv.get("samba") and not accounts_lock._samba_enable(user):
            return tr("account '{user}' restored, but its Samba access could not be enabled again: smbpasswd -e "
                      "{user}", user=user)
        return tr("{argv} (previous account state restored)", argv=' '.join(argv)) + \
            (tr(" · Samba access enabled again") if rv.get("samba") else "")


class _UserFreeze(Actuator):
    """0.1.3 (F3): the sessions of an account that exist NOW, frozen whole (cgroup.freeze of each session-N.scope): what
    runs there, also as root through sudo, stays as it is; another process cannot undo it with a SIGCONT. Never its
    slice nor its user manager: systemd starts processes in them and waits for them (freezer._freeze_scope); what runs
    there is held process by process (contain._outside_pids)."""
    tool = "user_freeze"

    @staticmethod
    def _scopes(rv) -> list[str] | None:
        uid, scopes = rv.get("uid"), rv.get("scopes")
        if not isinstance(uid, int) or isinstance(uid, bool) or uid < 1000 or not isinstance(scopes, list) or not scopes:
            return None
        ok = [m for sc in scopes if isinstance(sc, str) and (m := freezer._SESSION_SCOPE_RE.fullmatch(sc))]
        return list(scopes) if len(ok) == len(scopes) and all(int(m.group(1)) == uid for m in ok) else None

    @staticmethod
    def scopes_of(uid: int) -> list[str]:
        """The sessions of that uid that exist now."""
        return freezer._session_scopes(actors._slice_path(int(uid)))

    def _write(self, rv, on: bool) -> bool:
        done = [freezer._freeze_scope(p, rv["uid"], on) for p in self._scopes(rv) or []]   # one that ended meanwhile: no
        return any(done)

    def apply(self, rv) -> bool:
        return self._write(rv, True)

    def revert(self, rv):
        return tr("sessions of uid {uid} thawed", uid=rv.get("uid")) if self._write(rv, False) else None

    def applied(self, b, rv, view=None):
        scopes = self._scopes(rv)
        if not scopes:
            return None, rv
        return all(freezer._cgroup_frozen(p) for p in scopes), rv


class _Gpasswd(Actuator):
    """0.1.3 (F3): an account out of a group (gpasswd -d), put back with gpasswd -a."""
    tool = "gpasswd"
    persistent = True

    @staticmethod
    def _ok(rv) -> bool:
        import pwd
        user, group, uid = rv.get("user"), rv.get("group"), rv.get("uid")
        if not (isinstance(user, str) and _base._USERNAME_RE.fullmatch(user) and isinstance(group, str)
                and _base._USERNAME_RE.fullmatch(group) and isinstance(uid, int)):
            return False
        try:
            return pwd.getpwnam(user).pw_uid == uid   # the same account, not one recreated with the name
        except KeyError:
            return False

    def _gpasswd(self, flag: str, rv) -> bool:
        if not self._ok(rv) or not runcmd.tool("gpasswd"):
            return False
        note_own_write(runcmd.tool("gpasswd") or "gpasswd")
        try:
            r = runcmd.run(["gpasswd", flag, rv["user"], rv["group"]], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def apply(self, rv) -> bool:
        return self._gpasswd("-d", rv)

    def revert(self, rv):
        return tr("{user} back in the group {group}", user=rv.get("user"), group=rv.get("group")) \
            if self._gpasswd("-a", rv) else None

    def applied(self, b, rv, view=None):
        import grp
        try:
            return rv.get("user") not in grp.getgrnam(str(rv.get("group"))).gr_mem, rv
        except KeyError:
            return None, rv


class _Linger(Actuator):
    """0.1.3 (F3): the user services of an account no longer start on their own (loginctl disable-linger)."""
    tool = "linger"
    persistent = True

    def _loginctl(self, verb: str, rv) -> bool:
        user = rv.get("user")
        if not (isinstance(user, str) and _base._USERNAME_RE.fullmatch(user)) or not runcmd.tool("loginctl"):
            return False
        try:
            r = runcmd.run(["loginctl", verb, user], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def apply(self, rv) -> bool:
        return self._loginctl("disable-linger", rv)

    def revert(self, rv):
        return tr("linger back on for {user}", user=rv.get("user")) if self._loginctl("enable-linger", rv) else None

    def applied(self, b, rv, view=None):
        return not os.path.exists(f"/var/lib/systemd/linger/{rv.get('user')}"), rv


# los elementos de nft en el orden de nft._NFT_ELEMENT (la prueba de R1 lo comprueba)
NFT_TOOLS = ("nft", "nft_ip", "nft_c2", "nft_c2u", "nft_c2s", "nft_c2u_peer", "nft_tarpit", "nft_flood", "nft_ctr_iso",
             "nft_net", "nft_scan", "nft_sshslow", "nft_sshslownet")
_NFT_PROPS = {"nft_ip": {"liftable": True}, "nft_scan": {"liftable": True}, "nft_sshslow": {"liftable": True},
              "nft_sshslownet": {"liftable": True},
              "nft_tarpit": {"liftable": True}, "nft_net": {"liftable": True},
              "nft_c2": {"liftable": True, "never_lifts": True}, "nft_c2u": {"never_lifts": True},
              "nft_c2s": {"never_lifts": True},
              # la marca de una inundación la gobierna el kernel: cae cuando PARA y Arx no la renueva ni la repone
              "nft_flood": {"renewable": False}}
_UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|scope)$")
_TIMER_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.timer$")
_NEVER_UNITS = ("arx", "systemd-", "dbus", "ssh", "sshd", "getty@", "serial-getty@", "user@", "init.scope")


def _unit_ok(unit, rx) -> bool:
    return isinstance(unit, str) and bool(rx.fullmatch(unit)) and not unit.startswith(_NEVER_UNITS) \
        and ".." not in unit


class _UnitFreeze(Actuator):
    """0.1.3 (F3): what a unit runs, frozen whole (cgroup.freeze of system.slice/<unit>): a unit that a contained
    account launched or enabled as root. Never Arx's, systemd's, D-Bus, sshd or a user manager."""
    tool = "unit_freeze"

    @staticmethod
    def _path(rv) -> str | None:
        unit = rv.get("unit")
        if not _unit_ok(unit, _UNIT_RE):
            return None
        return f"system.slice/{unit}"

    def _write(self, rv, on: bool) -> bool:
        p = self._path(rv)
        if p is None:
            return False
        try:
            kernel_set(f"{freezer._cgfs()}/{p}/cgroup.freeze", int(on))
            return True
        except OSError:
            return False

    def apply(self, rv) -> bool:
        return self._write(rv, True)

    def revert(self, rv):
        return tr("{unit} thawed", unit=rv.get("unit")) if self._write(rv, False) else None

    def applied(self, b, rv, view=None):
        p = self._path(rv)
        return (None if p is None else freezer._cgroup_frozen(p)), rv


class _UnitStop(Actuator):
    """0.1.3 (F3): a timer a contained account created or enabled, stopped (systemctl stop); started again on undo."""
    tool = "unit_stop"

    def _systemctl(self, verb: str, rv) -> bool:
        unit = rv.get("unit")
        if not _unit_ok(unit, _TIMER_RE) or not runcmd.tool("systemctl"):
            return False
        try:
            r = runcmd.run(["systemctl", verb, unit], capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def apply(self, rv) -> bool:
        return self._systemctl("stop", rv)

    def revert(self, rv):
        return tr("{unit} started again", unit=rv.get("unit")) if self._systemctl("start", rv) else None

    def applied(self, b, rv, view=None):
        return None, rv


# ── 0.1.3 (F4): reverting what an account did ───────────────────────────────
def _read_regular(path: str) -> tuple[bytes, os.stat_result] | None:
    from arx.modules import safepath
    got = safepath.open_regular(path, strict=False)
    if got is None:
        return None
    fd, st = got
    try:
        chunks = []
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            chunks.append(b)
            if sum(map(len, chunks)) > 64 << 20:
                return None
        return b"".join(chunks), st
    except OSError:
        return None
    finally:
        os.close(fd)


SAFE_STRIP = 0o6022   # set-uid, set-gid, and write for group and others: never left on a file Arx puts back (K4)


def _write_over(path: str, data: bytes, like: os.stat_result | None, expect_sha: str | None = None,
                mode: int | None = None, owner: tuple | None = None) -> bool:
    """Write `data` at `path` in one step (a file next to it, fsync, rename over), with `mode` and `owner` if given
    (else those of what was there); never through a link (the folder is opened without following one at its end, the
    file is new)."""
    d, base = os.path.dirname(path) or "/", os.path.basename(path)
    if not base or base in (".", ".."):
        return False
    try:
        dfd = os.open(d, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return False
    from arx.modules import safepath
    tmp = f".arx-revert-{os.getpid()}-{base}"[:250]
    try:
        try:
            lst = os.stat(base, dir_fd=dfd, follow_symlinks=False)
            import stat as _stat
            if not _stat.S_ISREG(lst.st_mode):
                return False
        except FileNotFoundError:
            pass
        cur_fd = None
        if expect_sha is not None:
            # what is there now, held by its descriptor: checked right before the rename, by that same descriptor
            try:
                cur_fd = os.open(base, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                                 dir_fd=dfd)
            except OSError:
                return False
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dfd)
        try:
            safepath._write(fd, data)   # the whole of it, or it fails: a full disk writes a part without an error
            if owner is not None:
                os.fchown(fd, int(owner[0]), int(owner[1]))
            elif like is not None:
                os.fchown(fd, like.st_uid, like.st_gid)
            if mode is not None:
                os.fchmod(fd, int(mode) & 0o7777)
            elif like is not None:
                os.fchmod(fd, like.st_mode & 0o7777)
            os.fsync(fd)
        finally:
            os.close(fd)
        if cur_fd is not None:
            try:
                import stat as _st
                h = hashlib.sha256()
                os.lseek(cur_fd, 0, os.SEEK_SET)
                while True:
                    b = os.read(cur_fd, 1 << 20)
                    if not b:
                        break
                    h.update(b)
                held = os.fstat(cur_fd)
                there = os.stat(base, dir_fd=dfd, follow_symlinks=False)
                same = h.hexdigest() == expect_sha and (held.st_dev, held.st_ino) == (there.st_dev, there.st_ino) \
                    and _st.S_ISREG(there.st_mode)
            finally:
                os.close(cur_fd)
            if not same:      # someone wrote it in between: nothing is overwritten
                os.unlink(tmp, dir_fd=dfd)
                return False
        os.replace(tmp, base, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
        return True
    except OSError:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        return False
    finally:
        os.close(dfd)


class _FileRestore(Actuator):
    """A file put back as it was before an account changed it (its copy in the action log's vault, checked by its
    SHA-256); what was there now is kept in that vault too, to put it back on undo."""
    tool = "file_restore"
    persistent = True       # rev-013 cierre (K1): its intention survives a restart, with what undoes it

    def prepare(self, rv) -> bool:
        """Before the intention is written: what is there now, kept in the vault (so the intention already knows how
        to undo it), what will be left, and the owner and mode it will have (K4)."""
        from arx.modules import actionlog
        data = actionlog.blob(rv.get("blob"))
        path = str(rv.get("path") or "")
        if data is None or not path.startswith("/") or (rv.get("sha256") and
                                                         hashlib.sha256(data).hexdigest() != rv["sha256"]):
            return False
        cur = _read_regular(path)
        if cur is not None:
            rv["now_blob"] = actionlog.keep_blob(cur[0])
            if rv["now_blob"] is None:
                return False         # what is there could not be kept: it is not overwritten
            rv["now_sha256"] = hashlib.sha256(cur[0]).hexdigest()
            if rv.get("expect_now") and rv["now_sha256"] != rv["expect_now"]:
                return False         # it is not what the plan saw
            rv["now_mode"], rv["now_owner"] = cur[1].st_mode & 0o7777, [cur[1].st_uid, cur[1].st_gid]
        rv["left_sha256"] = hashlib.sha256(data).hexdigest()
        mode = rv.get("mode") if type(rv.get("mode")) is int else rv.get("now_mode")
        if type(mode) is int:
            safe = mode & ~SAFE_STRIP
            if safe != mode:
                rv["stripped"] = mode & SAFE_STRIP   # set-uid, set-gid or write for group and others: never left
            rv["left_mode"] = safe
        uid, gid = rv.get("uid"), rv.get("gid")
        rv["left_owner"] = [uid, gid] if type(uid) is int and type(gid) is int else rv.get("now_owner")
        rv["prepared"] = True
        return True

    def apply(self, rv) -> bool:
        from arx.modules import actionlog
        if not rv.get("prepared") and not self.prepare(rv):
            return False
        data = actionlog.blob(rv.get("blob"))
        path = str(rv.get("path") or "")
        if data is None:
            return False
        cur = _read_regular(path)
        if (cur is None) != (rv.get("now_sha256") is None):
            return False             # it appeared or went since it was prepared
        owner = rv.get("left_owner")
        return _write_over(path, data, cur[1] if cur else None,
                           expect_sha=rv.get("now_sha256") if cur is not None else None,
                           mode=rv.get("left_mode"), owner=tuple(owner) if owner else None)

    def revert(self, rv):
        from arx.modules import actionlog
        data = actionlog.blob(rv.get("now_blob"))
        path = str(rv.get("path") or "")
        cur = _read_regular(path)
        if data is None or cur is None:
            return None
        if rv.get("left_sha256") and hashlib.sha256(cur[0]).hexdigest() != rv["left_sha256"]:
            # someone changed it after the revert: it is said, and not overwritten
            return tr("{path} changed after the revert: Arx does not overwrite it (its version of after is in the "
                      "vault: {sha})", path=path, sha=str(rv.get("now_blob"))[:12])
        owner = rv.get("now_owner")
        return tr("{path} is again as it was after", path=path) if _write_over(
            path, data, cur[1], expect_sha=rv.get("left_sha256"), mode=rv.get("now_mode"),
            owner=tuple(owner) if owner else None) else None

    def applied(self, b, rv, view=None):
        cur = _read_regular(str(rv.get("path") or ""))
        return (cur is not None and hashlib.sha256(cur[0]).hexdigest() == rv.get("sha256")), rv


class _KeyLine(Actuator):
    """One SSH key taken out of (or put back into) an authorized_keys file, by its fingerprint; the line is kept."""
    tool = "key_line"
    persistent = True       # K1

    def prepare(self, rv) -> bool:
        """Before the intention: the lines that go (kept in the intention, to put them back if Arx dies half way)."""
        if rv.get("add"):
            return bool(rv.get("line"))
        cur = _read_regular(str(rv.get("path") or ""))
        if cur is None or not rv.get("fingerprint"):
            return False
        _body, gone = self._without(cur[0], str(rv["fingerprint"]))
        if not gone:
            return False
        rv["removed"] = gone
        return True

    @staticmethod
    def _without(data: bytes, fp: str) -> tuple[bytes, list[str]]:
        from arx.modules import cfgsem
        keep, gone = [], []
        for line in data.decode("utf-8", "replace").split("\n"):
            canon = cfgsem.authorized_keys(line).canon or ()
            if any(len(e) >= 4 and e[0] == "key" and e[2] == fp for e in canon):
                gone.append(line)
            else:
                keep.append(line)
        return "\n".join(keep).encode("utf-8"), gone

    def _do(self, rv, add: bool) -> bool:
        path, fp = str(rv.get("path") or ""), str(rv.get("fingerprint") or "")
        cur = _read_regular(path)
        if cur is None or not fp:
            return False
        if add:
            line = rv.get("line") or (rv.get("removed") or [None])[0]
            if not line:
                return False
            body = cur[0].rstrip(b"\n") + b"\n" + str(line).encode("utf-8") + b"\n"
            return _write_over(path, body, cur[1])
        body, gone = self._without(cur[0], fp)
        if not gone:
            return False
        rv["removed"] = gone
        return _write_over(path, body, cur[1])

    def apply(self, rv) -> bool:
        return self._do(rv, bool(rv.get("add")))

    def revert(self, rv):
        ok = self._do({**rv, "line": (rv.get("removed") or [rv.get("line")])[0]}, not rv.get("add"))
        return tr("the key {fp} is as it was", fp=rv.get("fingerprint")) if ok else None

    def applied(self, b, rv, view=None):
        return None, rv


_INVERSE_VERB = {"disable": "enable", "enable": "disable", "unmask": "mask", "mask": "unmask"}


class _UnitState(Actuator):
    """A unit enabled, disabled, masked or unmasked again (systemctl), and back on undo."""
    tool = "unit_state"
    persistent = True       # K1

    def _systemctl(self, verb: str, rv) -> bool:
        unit = rv.get("unit")
        if not (isinstance(unit, str) and re.fullmatch(r"[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|socket|timer|path|mount)",
                                                       unit)) or verb not in _INVERSE_VERB or unit.startswith("arx"):
            return False
        if not runcmd.tool("systemctl"):
            return False
        argv = ["systemctl", verb] + (["--now"] if rv.get("now") and verb in ("enable", "disable") else []) + [unit]
        try:
            r = runcmd.run(argv, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def apply(self, rv) -> bool:
        return self._systemctl(str(rv.get("verb")), rv)

    def revert(self, rv):
        back = _INVERSE_VERB.get(str(rv.get("verb")))
        return tr("{unit}: {verb}", unit=rv.get("unit"), verb=back) if back and self._systemctl(back, rv) else None

    def applied(self, b, rv, view=None):
        return None, rv


class _PkgRevert(Actuator):
    """A package removed, installed again or put back to a version, with the package manager; the inverse on undo."""
    tool = "pkg_revert"
    persistent = True

    @staticmethod
    def _run(argv) -> bool:
        if not argv:
            return False
        try:
            r = runcmd.run(argv, capture_output=True, text=True, timeout=900,
                           env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                "DEBIAN_FRONTEND": "noninteractive"})
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def apply(self, rv) -> bool:
        from arx.modules import revert
        return self._run(revert._pkg_argv(rv, simulate=False))

    def revert(self, rv):
        """The whole transaction back: every package it changed, at the version it had (removed if it was not)."""
        from arx.modules import revert
        whole = dict(rv.get("set") or {})
        whole.setdefault(str(rv.get("package")), rv.get("before"))
        ok = True
        for pkg, ver in sorted(whole.items()):
            back = {"op": "install_version", "package": pkg, "version": ver} if ver else \
                {"op": "remove", "package": pkg}
            if revert._pkg_version(pkg) == ver:
                continue
            ok = self._run(revert._pkg_argv(back, False)) and ok
        return tr("package {pkg} and what it took, as they were", pkg=rv.get("package")) if ok else None

    def applied(self, b, rv, view=None):
        return None, rv


class _GpasswdBack(_Gpasswd):
    """A group membership that a revert put back (or took out), undone the other way."""
    tool = "gpasswd_back"

    def apply(self, rv) -> bool:
        return (self._gpasswd("-a", rv) if rv.get("add") else self._gpasswd("-d", rv))

    def revert(self, rv):
        ok = self._gpasswd("-d", rv) if rv.get("add") else self._gpasswd("-a", rv)
        return tr("{user} as it was in {group}", user=rv.get("user"), group=rv.get("group")) if ok else None


class _AccountEntry(Actuator):
    """An account put back as it was (usermod: uid, group, home, shell), or created again locked (useradd without a
    home), and back on undo."""
    tool = "account_entry"
    persistent = True

    @staticmethod
    def _ok(rv) -> bool:
        e, n = rv.get("entry"), rv.get("account")
        return isinstance(n, str) and bool(_base._USERNAME_RE.fullmatch(n)) and n != "root" and \
            isinstance(e, list) and len(e) == 4 and all(type(x) is int for x in e[:2]) and e[0] != 0 and \
            all(isinstance(x, str) and x.startswith("/") and "\n" not in x for x in e[2:])

    @staticmethod
    def _cmd(argv) -> bool:
        try:
            note_own_write(runcmd.tool(argv[0]) or argv[0])
            r = runcmd.run(argv, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

    def apply(self, rv) -> bool:
        if not self._ok(rv):
            return False
        uid, gid, home, shell = rv["entry"]
        n = rv["account"]
        if rv.get("create"):
            return self._cmd(["useradd", "-M", "-u", str(uid), "-g", str(gid), "-d", home, "-s", shell, n]) and \
                self._cmd(["usermod", "-L", "-e", "1", n])
        return self._cmd(["usermod", "-u", str(uid), "-g", str(gid), "-d", home, "-s", shell, n])

    def revert(self, rv):
        n = rv.get("account")
        if not self._ok(rv):
            return None
        if rv.get("create"):
            return tr("account {user} removed again", user=n) if self._cmd(["userdel", n]) else None
        now = rv.get("now")
        if not (isinstance(now, list) and len(now) == 4):
            return None
        return tr("account {user} as it was after", user=n) if self._cmd(
            ["usermod", "-u", str(now[0]), "-g", str(now[1]), "-d", now[2], "-s", now[3], n]) else None

    def applied(self, b, rv, view=None):
        return None, rv


class _PortStop(Actuator):
    """What listens on a port an account opened: stopped (SIGSTOP, its program copied to the vault, then SIGTERM), the
    same process by its start time. Not started again on undo (it says so)."""
    tool = "port_stop"
    persistent = True       # K1

    def apply(self, rv) -> bool:
        pid, start = rv.get("pid"), rv.get("start")
        if type(pid) is not int or pid <= 1:
            return False
        kw = {"birth": start} if type(start) is int else {}
        if not _base._signal(pid, signal.SIGSTOP, **kw):
            return False
        try:
            exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
            quarantine.quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False)
        except Exception as _err:  # noqa: BLE001 - the copy is evidence: stopping it does not wait for it
            vitals.swallowed("response._PortStop.apply", _err)
        return bool(_base._signal(pid, signal.SIGTERM, **kw)) and bool(_base._signal(pid, signal.SIGCONT, **kw))

    def revert(self, rv):
        return tr("what listened on port {port} is not started again by Arx: start it by hand if it was yours",
                  port=rv.get("port"))

    def applied(self, b, rv, view=None):
        return None, rv


class _CtrState(Actuator):
    """A container an account started: stopped (its image and volumes kept), started again on undo."""
    tool = "ctr_state"

    def _do(self, verb: str, rv) -> bool:
        cid = str(rv.get("id") or "")
        if not re.fullmatch(r"[0-9a-f]{12,64}", cid):
            return False
        for tool in ("docker", "podman", "nerdctl"):
            if runcmd.tool(tool):
                try:
                    r = runcmd.run([tool, verb, cid], capture_output=True, text=True, timeout=60)
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if r.returncode == 0:
                    return True
        return False

    def apply(self, rv) -> bool:
        return self._do("stop", rv)

    def revert(self, rv):
        return tr("container {id} started again", id=str(rv.get("id"))[:12]) if self._do("start", rv) else None

    def applied(self, b, rv, view=None):
        return None, rv


REGISTRY = MappingProxyType({a.tool: a for a in (*(_NftElement(t, **_NFT_PROPS.get(t, {})) for t in NFT_TOOLS), _Ufw(),
                                                  _UfwIp(), _UfwLimit(), _NftExfil(), _CpuQuota(), _Sigstop(), _Confine(),
                                                  _CtrFreeze(), _AcctFreeze(), _PkgRollback(), _Usermod(), _UserFreeze(), _Gpasswd(),
                                                  _Linger(), _UnitFreeze(), _UnitStop(), _FileRestore(), _KeyLine(),
                                                  _UnitState(), _PkgRevert(), _GpasswdBack(), _AccountEntry(),
                                                  _PortStop(), _CtrState())})
_PERSISTENT_TOOLS = frozenset(t for t, a in REGISTRY.items() if a.persistent)
_LIFTABLE_TOOLS = frozenset(t for t, a in REGISTRY.items() if a.liftable)


def of(revert) -> Actuator | None:
    """La herramienta de una reversión: solo si es un registro con `tool` de texto y Arx la conoce (05-B P2)."""
    tool = intents._tool_of(revert)
    return REGISTRY.get(tool) if tool is not None else None


# Lo que Arx escribe en los ficheros de identidad al contener o al deshacer (usermod, restaurar /etc/shadow del vault)
# también lo ve auditd: salía como cuatro «auditd · identity» altos tras cada cuenta contenida (lab B2). Cada
# escritura propia se anota antes (quién: el pid de Arx que lanza la herramienta, o que escribe él mismo) y el lector de
# auditd la reconoce por su ppid/pid, su programa y su hora. Nadie fuera de Arx puede tener a Arx de padre.
OWN_WRITES = "own-identity-writes.json"
OWN_WRITES_FILE = statefile.lookup(OWN_WRITES)   # 05-B R2b: por su entrada del registro
OWN_WRITES_TTL_S = 900
OWN_WRITE_WINDOW_S = 120


def note_own_write(tool: str, self_write: bool = False, at: float | None = None) -> None:
    """Antes de que Arx escriba un fichero de identidad: `tool` lanzado por este proceso (o, con `self_write`, este
    mismo proceso escribiendo)."""
    at = time.time() if at is None else at
    path = OWN_WRITES_FILE.path()
    with config.locked("own-writes"):
        items = OWN_WRITES_FILE.read([], path=path)
        items = [e for e in items if isinstance(e, dict) and at - float(e.get("at") or 0) < OWN_WRITES_TTL_S] \
            if isinstance(items, list) else []
        items.append({("pid" if self_write else "ppid"): os.getpid(), "tool": os.path.basename(tool), "at": at})
        OWN_WRITES_FILE.write(items[-64:], soft=True, path=path)


def own_write(pid, ppid, exe, at) -> bool:
    """¿Es este evento de auditd una escritura que Arx anotó como suya?"""
    try:
        pid, ppid, at = int(pid), int(ppid), float(at)
    except (TypeError, ValueError):
        return False
    items = OWN_WRITES_FILE.read([])
    base = os.path.basename(str(exe or ""))
    for e in items if isinstance(items, list) else []:
        if not isinstance(e, dict) or e.get("tool") != base:
            continue
        try:
            t = float(e.get("at") or 0)
        except (TypeError, ValueError):
            continue
        if not t - 5 <= at <= t + OWN_WRITE_WINDOW_S:
            continue
        if ("pid" in e and e["pid"] == pid) or ("ppid" in e and e["ppid"] == ppid):
            return True
    return False


def _quarantine_webshell(target: dict) -> tuple[str, dict | None]:
    """W3: el script sale de la raíz web a la cuarentena (se recupera con `arx restore`). Solo un fichero normal con
    extensión de script, dentro de la raíz web que lo declaró y sin enlaces en medio."""
    from arx.modules import webapps, webroots
    path, root = str(target.get("path") or ""), str(target.get("root") or "")
    if not (path.startswith("/") and root.startswith("/") and path.startswith(root.rstrip("/") + "/")
            and ".." not in path.split("/") and webroots.SCRIPT_EXT.search(path)
            and os.path.realpath(path) == path and root in webroots.roots()):
        return tr("invalid path: nothing moved"), None
    if webapps.in_layer(root):
        return tr("the file is in the writable layer of a container, which may go on serving it after it is moved: recreate the "
                  "container from its image"), None
    # El servidor web puede escribir en esos directorios: entre comprobar y borrar podría cambiar uno por un enlace y
    # hacer que root borrase fuera de la raíz. 03-H4: lo que se copia es un fichero regular de dentro de la raíz (O_PATH
    # + fstat; openat2 con RESOLVE_BENEATH donde existe) y lo que sale de su sitio es ESE inodo, sin enlaces de usuario
    # por el camino. Si no cabe en el vault, se neutraliza en su sitio (el servidor web ya no lo puede leer).
    from arx.modules import safepath
    got = safepath.open_regular(path, beneath=root.rstrip("/"))
    if got is None:
        return (tr("the file is no longer there") if not os.path.lexists(path)
                else tr("invalid path: nothing moved")), None
    fd, _st = got
    try:
        q = quarantine.quarantine_file(path, fd=fd, remove=True, restorable=True, bfp=target.get("bfp"),
                                       kind=target.get("finding_kind"))
    finally:
        os.close(fd)
    if not q:
        return tr("could not move it to quarantine"), None
    if getattr(q, "how", "moved") == "copy":
        return tr("copy kept in quarantine: {q}", q=os.path.basename(q)), None
    # el freno cuenta también lo que se mueve, a cargo de quien lo escribió (el fichero ya no está para preguntárselo)
    blocking._note_action(finding={"kind": "webshell_file", "target": {**target, "uid": target.get("uid", _st.st_uid)}})
    if getattr(q, "how", "moved") in ("neutralized", "renamed"):
        return quarantine.kept_text(q, path), None
    return tr("script moved to quarantine: {q} (arx restore puts it back)", q=os.path.basename(q)), None


def _contain_webshell_invoked(target: dict, finding: dict, cfg: dict | None,
                              ttl_min: int | None) -> tuple[str, dict | None]:
    """0.1.2 · cobertura-red (revisión 0.1.2, 06-H10): el script recién escrito que alguien llama, a la cuarentena; y quien
    lo llama, bloqueado como una IP de fuerza bruta (temporal). Una IP propia o interna nunca llega aquí (webrce)."""
    status, revert = _quarantine_webshell({**target, "bfp": blocking._bfp(finding), "finding_kind": finding.get("kind")})
    ip = str(target.get("ip") or "")
    cfg = cfg if cfg is not None else config.load_config()   # sin cfg, también cuentan los out_of_bounds (S14)
    web_log = bool(target.get("web_log"))
    if ip and not policy.protected_reason({"kind": "intel_ip", "target": {"ip": ip, **({"web_log": True} if web_log else {})}},
                                   cfg):
        if web_log and ip in netmem._known_origins():
            status += " · " + tr("the caller is not blocked: someone this server knows logs in from that address, "
                                 "and the line comes from a log the web account can write")
            return status, revert
        blocked, _r = tier1._execute_tier1({**finding, "kind": "intel_ip", "target": {"ip": ip}}, cfg,
                                     _base.DEFAULT_TTL_MIN if web_log else ttl_min)
        status += " · " + blocked
    return status, revert


def _isolate_container(pid: int, finding: dict) -> list[str]:
    """W2: corta la red del contenedor de `pid` (sus IP propias, en las dos direcciones, por FORWARD): para lo que el
    kubelet mataría si se congela. Nada si comparte la red del host. Devuelve las IP aisladas."""
    from arx.modules import containers
    ips = []
    if not (_base._is_linux_root() and nft._nft_available() and nft._nft_setup()):
        return ips
    for ip in containers.addresses(pid):
        try:
            ip = str(nft._strict_ip(ip))   # 03-H13: la forma canónica (es la que se registra y se quita)
        except ValueError:
            continue
        with intents._write_ahead(finding, {"tool": "nft_ctr_iso", "ip": ip}) as w:   # 03-H8
            try:
                r = nft._nft_add({"tool": "nft_ctr_iso", "ip": ip}, nft._native_timeout(_base.DEFAULT_TTL_MIN))
            except (OSError, subprocess.TimeoutExpired):
                continue
            if r.returncode == 0:
                w.commit()
                ips.append(ip)
    return ips


def _contain_ended_drift(exe: str, box: dict, target: dict, finding: dict,
                         q: str | None = None) -> tuple[str, dict | None]:
    """Lo vio el hilo de exec y ya terminó (un dropper de un instante): no hay proceso que parar, pero su programa sigue
    en la capa escribible (evidencia, leída sin seguir enlaces) y un crítico congela igual su contenedor."""
    from arx.modules import containers
    fd = None if q else containers.open_in_layer(target.get("upper"), exe)
    if fd is not None:
        try:
            q = quarantine.quarantine_file(exe, fd=fd, remove=False)
        finally:
            os.close(fd)
    evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")
    cg = str(box.get("cgroup") or "")
    if finding.get("sev") == "crit" and box.get("runtime") in ("docker", "podman", "nerdctl") and cg \
            and _freeze_whole(finding, cg, box):
        revert = {"tool": "ctr_freeze", "cgroup": cg, "cid": str(box.get("id"))[:64]}
        return tr("container {cid} frozen whole (like docker pause): automatic thaw on expiry ({m} min)",
                  cid=str(box.get("id"))[:12], m=_base.DEFAULT_TTL_MIN) + f" · {evidence}", revert
    return tr("the process had already ended: nothing to suspend") + f" · {evidence}", None


def _freeze_whole(finding: dict, cg: str, box: dict) -> bool:
    """Congela el contenedor entero con su intención anotada antes (03-H8); True si quedó congelado y registrado."""
    revert = {"tool": "ctr_freeze", "cgroup": cg, "cid": str(box.get("id"))[:64]}
    with intents._write_ahead(finding, revert) as w:
        if not w.ok or not freezer._freeze_container(cg, True):
            return False
        w.commit()
    return True


def _contain_container_drift(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W2: primero la evidencia (copia de /proc/<pid>/exe, sin borrar nada), después parar. Crítico en Docker, Podman o
    nerdctl: el contenedor entero se congela (reversible, y un SIGCONT de dentro no lo deshace). En Kubernetes no: el
    kubelet mataría el contenedor congelado y con él la evidencia; allí se suspende el proceso."""
    if finding.get("sev") in ("info", "low"):
        return tr("logged only"), None
    exe = str(target.get("exe") or "")
    box = target.get("container") if isinstance(target.get("container"), dict) else {}
    pids = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and not _spared(p)]
    from arx.modules import containers
    if not pids:
        return _contain_ended_drift(exe, box, target, finding)
    q = next((q for p in pids if (q := quarantine.quarantine_file(exe, source=f"/proc/{p}/exe", remove=False))), None)
    evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")
    live = containers.of_process(pids[0]) or {}
    if finding.get("sev") == "crit" and box.get("runtime") in ("docker", "podman", "nerdctl") \
            and live.get("cgroup") == box.get("cgroup") and _freeze_whole(finding, str(box.get("cgroup")), box):
        revert = {"tool": "ctr_freeze", "cgroup": box["cgroup"], "cid": str(box.get("id"))[:64]}
        return tr("container {cid} frozen whole (like docker pause): automatic thaw on expiry ({m} min)",
                  cid=str(box.get("id"))[:12], m=_base.DEFAULT_TTL_MIN) + f" · {evidence}", revert
    # crítico donde no se congela (Kubernetes, CRI-O, containerd): además de parar el proceso, el contenedor sin red
    isolated = _isolate_container(pids[0], finding) if finding.get("sev") == "crit" and live else []
    net = tr("container network cut ({ips})", ips=", ".join(isolated)) if isolated else ""
    with intents._write_ahead(finding, {"tool": "sigstop", "exe": exe, "pids": pids, "pid_only": True}) as w:   # 03-H8
        stopped = [p for p in pids if _base._signal(p, signal.SIGSTOP, exe=exe)] if w.ok else []
        if not stopped and not live and box.get("cgroup"):
            # terminó entre el barrido y la respuesta (un dropper de 2 s; lab de contenedores en la CI, intermitente):
            # su contenedor sigue siendo lo que se contiene, como cuando lo ve el hilo de exec (por su ruta, que lleva
            # su id)
            return _contain_ended_drift(exe, box, target, finding, q=q)
        if not stopped:
            why = tr("could not suspend (race or permissions)") if w.ok else w.refusal
            return " · ".join(x for x in (why, net, evidence) if x), None
        revert = {"tool": "sigstop", "exe": exe, "pids": stopped, "pid_only": True}
        w.commit(revert)
    return " · ".join(x for x in (tr("process suspended ({n} pid): automatic SIGCONT on expiry ({m} min)",
                                     n=len(stopped), m=_base.DEFAULT_TTL_MIN), net, evidence) if x), revert


def _contained_pids(fp: str) -> set:
    pids = set()
    for b in blocking._load_blocks():
        revert = b.get("revert") if b.get("fp") == fp and isinstance(b.get("revert"), dict) else {}
        pids |= set(revert.get("stopped") or []) | {sc.get("pid") for sc in revert.get("scopes") or []}
    return pids


def _held(pid: int, start: int, exe: str) -> bool:
    """¿Lo tiene parado alguna contención en vigor, o lo está parando ahora otro hilo? Por su número (si ella dice otro nacimiento u otro programa, es otro proceso
    con ese número: parado no se cambia de programa) o porque está en un cgroup que esa contención congeló."""
    def program(path) -> str:
        return str(path or "").removesuffix(" (deleted)")   # su fichero se sustituyó: sigue siendo él
    cg = None
    for b in blocking._load_blocks() + intents.under_way():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        exes = rv.get("stopped_exes") if isinstance(rv.get("stopped_exes"), dict) else {}
        stopped = rv.get("stopped") or []
        if pid in {*stopped, *(rv.get("pids") or [])}:
            born = rv["births"].get(str(pid)) if isinstance(rv.get("births"), dict) else None
            was = exes.get(str(pid)) or (rv.get("exe") if rv.get("pid_only") and stopped[:1] == [pid] else None)
            if born in (None, start) and (not was or program(was) == program(exe)):
                return True
        if frozen := [p for p in rv.get("frozen_cgroups") or [] if isinstance(p, str) and p]:
            cg = confinement._cgroup_of(pid) or "" if cg is None else cg
            if any(cg == p or cg.startswith(p + "/") for p in frozen):
                return True
    return False


def _scope_in_force(path: str) -> bool:
    """¿Es de alguna contención en vigor, o que se está haciendo ahora, ese scope?"""
    return any(path == sc.get("path") or path in (rv.get("frozen_cgroups") or [])
               for b in blocking._load_blocks() + intents.under_way() if isinstance(rv := b.get("revert"), dict)
               for sc in [*(rv.get("scopes") or []), {}] if isinstance(sc, dict))


def _on_the_spot(finding: dict) -> tuple[dict, dict]:
    """(target, {pid: (nacimiento, programa)}) de lo que un vigilante paró en el acto y sigue vivo: él y lo que lanzó."""
    from arx.modules import execwatch
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    if not (t.get("stopped") or t.get("scope_frozen")) or t.get("let_go"):
        return t, {}
    family = [m for m in t.get("family") or [] if isinstance(m, dict)]
    return t, {m["pid"]: (m["start"], exe) for m in [t, *family]
               if isinstance(m.get("pid"), int) and m["pid"] > 1 and isinstance(m.get("start"), int)
               and (exe := execwatch.exe_now_if_same_birth(m["pid"], m["start"]))}


def stopped_unheld(finding: dict) -> bool:
    """¿Queda algo que un vigilante paró en el acto y que ninguna contención en vigor retiene (ni hay, pues, con qué
    soltarlo)?"""
    return any(not _held(pid, *got) for pid, got in _on_the_spot(finding)[1].items())


def let_go(finding: dict) -> bool:
    """Lo que un vigilante paró en el acto y la decisión final deja seguir: se suelta aquí (él, lo que lanzó y su scope),
    y lo que lance desde ahora no se para por venir de él. Sin esto quedaría congelado sin ninguna contención que deshacer.
    Lo que retiene otra contención en vigor se queda como está."""
    from arx.modules import privwatch
    t, alive = _on_the_spot(finding)
    free = {pid: got for pid, got in alive.items() if not _held(pid, *got)}
    if isinstance(t.get("pid"), int) and isinstance(t.get("start"), int) and (t["pid"] in free or t["pid"] not in alive):
        privwatch.forgive(t["pid"], t["start"])
    scope = t.get("scope") if isinstance(t.get("scope"), dict) else None
    if scope and (not confinement._CGROUP_PATH_RE.match(str(scope.get("path", ""))) or _scope_in_force(scope["path"])):
        scope = None
    if not free and not scope:
        return False
    confinement._release_confinement({"tool": "confine", "exe": None, "pid_only": True, "units": [],
                                      "scopes": [scope] if scope else [], "stopped": list(free),
                                      "stopped_exes": {str(pid): exe for pid, (_start, exe) in free.items()},
                                      "frozen_cgroups": [scope["path"]] if scope else []})
    intents.drop_stop_intents({pid: start for pid, (start, _exe) in free.items()})
    t["let_go"] = True
    return bool(free)


_owed: dict[tuple, dict] = {}   # (pid, nacimiento) → hallazgo: parado en el acto y sin poder apuntarlo todavía
MAX_OWED = 256


def owe(finding: dict) -> None:
    """Hay que contenerlo y no se pudo apuntar (el disco lleno): sigue parado, y se reintenta en cada vuelta."""
    t = finding["target"]
    if len(_owed) < MAX_OWED:
        _owed[t.get("pid"), t.get("start")] = finding


def contain_owed() -> list[str]:
    """Lo que quedó parado sin apuntar, apuntado en cuanto se puede, con lo que lo suelta. Lo que ya no vive, fuera."""
    done = []
    for key, finding in list(_owed.items()):
        if stopped_unheld(finding):
            status, revert = _contain_process(finding["target"], finding)
            if not revert:
                continue
            done.append(status)
            _base.record({"kind": "contained_late", "detail": f"{finding.get('detail')} · {status}", "fp": policy.fingerprint(finding)})
        del _owed[key]
    return done


def _contain_process(target: dict, finding: dict) -> tuple[str, dict | None]:
    """Un proceso concreto (pid + inicio + ejecutable): a un scope sin red y, con señales de daño, congelado.
    Nunca «todos los de ese programa»: /bin/sh es de todos."""
    from arx.modules import execwatch  # perezoso
    pid, start, exe = target.get("pid"), target.get("start"), str(target.get("exe") or "")
    if not (isinstance(pid, int) and pid > 1 and pid != os.getpid() and isinstance(start, int) and exe.startswith("/")):
        return tr("invalid process: nothing contained"), None
    transitioned = False
    if not execwatch.same_process(pid, exe, start):
        # transición exec (bash -c 'sleep 60' hace exec en el mismo pid): mismo (pid, inicio) =
        # mismo proceso con otro programa; se contiene lo que corre ahora (B52, prueba real F2)
        current = execwatch.exe_now_if_same_birth(pid, start)
        if not current:
            # terminó, pero lo que lanzó sigue parado en el acto: se contiene igual, por el primero que viva
            left = [{"pid": p, "start": b, "exe": e} for p, (b, e) in _on_the_spot({"target": target})[1].items() if p != pid]
            if left:
                return _contain_process({**target, **left[0], "family": left[1:]}, finding)
            return tr("the process is no longer alive: nothing to suspend"), None
        exe, transitioned = current, True
    if _spared(pid):  # no una subcadena: una unidad de usuario «arx.service» no es Arx
        return tr("critical process ({base})", base="arx"), None
    stopped = bool(target.get("stopped"))
    family = [m for m in target.get("family") or [] if isinstance(m, dict) and isinstance(m.get("pid"), int)
              and execwatch.same_process(m["pid"], str(m.get("exe") or ""), m.get("start"))]
    given = target.get("scope") if isinstance(target.get("scope"), dict) else None
    # 03-H8: lo que se va a hacer, anotado antes (su scope, la suspensión de él y de su familia y el congelador)
    sc_path = given.get("path") if given else confinement._confine_root() + f"arxconfine-{pid}.scope"
    plan = {"tool": "confine", "exe": exe, "pid_only": True, "units": [],
            "scopes": [{"scope": f"arxconfine-{pid}.scope", "path": sc_path,
                        "set": confinement._CONFINE_SETS.get(str(sc_path).count("/") + 1), "pid": pid}],
            "stopped": [pid] + [m["pid"] for m in family], "stopped_exes": {str(m["pid"]): m["exe"] for m in family},
            "frozen_cgroups": [sc_path]}
    with intents._write_ahead(finding, plan, None) as w:
        if not w.ok:
            return w.refusal, None
        if finding.get("harm") and not stopped:
            stopped = _base._signal(pid, signal.SIGSTOP, birth=start)  # (pid, nacimiento): el mismo proceso, aunque haya hecho exec
            family += execwatch.freeze_family(pid)  # lo que ya lanzó, también
        elif stopped:   # otra vez: si entre medias algo lo reanudó, lo que se apunta como parado lo está
            for p, birth in [(pid, start), *((m["pid"], m.get("start")) for m in family)]:
                _base._signal(p, signal.SIGSTOP, birth=birth)
        if given and confinement._CGROUP_PATH_RE.match(str(given.get("path", ""))) and confinement._cgroup_of(pid) == given.get("path"):
            scope = {k: given[k] for k in ("scope", "path", "set", "pid") if k in given}  # ya lo hizo el vigilante
            frozen = bool(target.get("scope_frozen")) or (stopped and freezer._freeze_cgroup(scope["path"], True))
        else:
            scope = confinement._adopt_into_scope(pid, [m["pid"] for m in family]) if confinement._can_confine() else None
            frozen = bool(scope and stopped and freezer._freeze_cgroup(scope["path"], True))  # ni un SIGCONT ajeno lo despierta
        if not scope and not stopped:  # lo que no se puede aislar se congela: nunca libre y con red
            if not _base._signal(pid, signal.SIGSTOP, birth=start):
                return tr("could not suspend (race or permissions)"), None
            stopped = True
        revert = {"tool": "confine", "exe": exe, "pid_only": True, "units": [], "scopes": [scope] if scope else [],
                  "stopped": ([pid] + [m["pid"] for m in family]) if stopped else [],
                  "stopped_exes": {str(m["pid"]): m["exe"] for m in family},
                  "frozen_cgroups": [scope["path"]] if frozen else []}
        w.commit(revert)
    parts = [tr("pid {pid} ({exe}) without network", pid=pid, exe=exe)] if scope else []
    if stopped:
        parts.append(tr("pid {pid} suspended", pid=pid))
    if transitioned:
        parts.append(tr("it had already re-exec'd as {exe}: the transition did not save it", exe=exe))
    return " · ".join(parts) + tr(" · it does not expire, you decide"), revert


def _throttle(cgroup: str, finding: dict) -> tuple[str, dict | None]:
    """Laboratorio de saturación: una tormenta de exec de un usuario sin privilegios hacía perder eventos a Arx. Al
    origen (todo el slice de un usuario sin privilegios, un contenedor, un ámbito transitorio; nunca un servicio del
    sistema, root ni un administrador) se le deja THROTTLE_QUOTA de CPU con systemd (--runtime: no sobrevive a un
    reinicio) durante THROTTLE_TTL_MIN; Arx vuelve a ver. Con su propio cupo por hora (OWN_BUDGET)."""
    from arx.modules import pressure
    if not cgroup:
        return tr("no source of the flood could be identified: observed only"), None
    cgroup = pressure.unit_of(cgroup)  # el slice entero de un usuario: otra sesión suya no lo esquiva
    unit = cgroup.rsplit("/", 1)[-1]
    if not pressure.throttleable(cgroup):
        if cgroup.startswith("user.slice/"):
            return tr("the flood comes from an administrator or root ({unit}): never slowed down automatically, "
                      "review it", unit=unit), None
        return tr("the flood comes from a system service ({unit}): never slowed down automatically, review it",
                  unit=unit), None
    if not _UNIT_NAME_RE.match(unit):
        return tr("the source of the flood is not a unit Arx can limit: observed only"), None
    from arx.modules import selfprotect
    try:   # desde la copia del árbol: un cpu.max tapado no hace pasar la fuente por limitada
        if not selfprotect._cg_text(f"{selfprotect.CGROUP_ROOT}/{cgroup}/cpu.max").startswith("max"):
            # ya tenía un límite propio (un contenedor con --cpus): no se pisa
            return tr("{unit} already has its own CPU limit: not touched", unit=unit), None
    except selfprotect.NoTree:
        return tr("the cgroup tree could not be opened ({why}): {unit} is not slowed down",
                  why=selfprotect.cg_tree_why() or "?", unit=unit), None
    except OSError:
        pass  # sin controlador de CPU aún en ese subárbol: systemd lo activa
    revert = {"tool": "cpuquota", "unit": unit, "cgroup": cgroup}
    with intents._write_ahead(finding, revert, THROTTLE_TTL_MIN) as w:   # 03-H8: anotado antes de limitarlo
        if not w.ok:
            return w.refusal, None
        r = runcmd.run(["systemctl", "set-property", "--runtime", unit, f"CPUQuota={THROTTLE_QUOTA}"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return tr("could not limit {unit} ({v})", unit=unit, v=r.stderr.strip()[:60]), None
        w.commit()
    return tr("{unit} limited to {q} of one core for {m} min (reversible: arx unblock)", unit=unit, q=THROTTLE_QUOTA,
              m=THROTTLE_TTL_MIN), revert


SYNCOOKIES = "/proc/sys/net/ipv4/tcp_syncookies"


def _flood_response(finding: dict, target: dict, cfg: dict | None) -> tuple[str, dict | None]:
    """B1. Una fuente que inunda: el núcleo ya la frena (se asegura y se registra, para `arx unblock`); una inundación
    HTTP con forma de tal y confirmada por el núcleo, al tarpit; SYN con las cookies apagadas, se encienden."""
    from arx.modules import flood
    what, ip = target.get("what"), str(target.get("ip") or "")
    if what in ("rate", "concurrent") and ip:
        try:
            ip = str(nft._strict_ip(ip))
        except ValueError:
            return tr("invalid IP ({ip}): not throttled", ip=ip), None
        base = "flood_r" if what == "rate" else "flood_c"
        revert = {"tool": "nft_flood", "ip": ip, "set": base}
        with intents._write_ahead(finding, revert) as w:   # 03-H8
            r = nft._nft_add(revert, f" timeout {flood.FLAG_MIN}m")
            if r.returncode != 0:
                return tr("nft failed to throttle the IP ({v})", v=r.stderr.strip()[:48]), None
            w.commit()
        return tr("IP {ip} throttled in the kernel: a few new connections per second, the rest of the server "
                  "untouched (auto-expires; arx unblock {ip} lifts it now)", ip=ip), revert
    if what == "http" and ip and target.get("shaped") and not target.get("unverified"):
        try:
            ip = str(nft._strict_ip(ip))
        except ValueError:
            return tr("invalid IP ({ip}): not throttled", ip=ip), None
        if not nft._nft_setup():
            return tr("nftables present but the arx table could not be prepared"), None
        revert = {"tool": "nft_tarpit", "ip": ip}
        with intents._write_ahead(finding, revert) as w:   # 03-H8
            r = nft._nft_add(revert, nft._native_timeout(_base.DEFAULT_TTL_MIN))
            if r.returncode != 0:
                return tr("nft failed to throttle the IP ({v})", v=r.stderr.strip()[:48]), None
            w.commit()
        return tr("IP {ip} THROTTLED in nftables (per-IP rate limit ~2 conn/s and ~50 pkt/s; auto-expires in "
                  "{DEFAULT_TTL_MIN} min)", ip=ip, DEFAULT_TTL_MIN=_base.DEFAULT_TTL_MIN), revert
    if what == "syn" and target.get("syncookies") == 0:
        # Revisión 0.1.2, 03-H15: la unidad monta /proc/sys de solo lectura (ReadOnlyPaths=, lo que haría
        # ProtectKernelTunables=) y esto fallaba siempre. Desde 0.1.2 la unidad deja escribir ESTE fichero y nada más
        # de /proc/sys (ReadWritePaths= anidado, como sig_enforce); con una unidad anterior, o si el núcleo lo niega, se
        # dice como propuesta, con la orden.
        try:
            kernel_set(SYNCOOKIES, 1)
        except OSError as e:
            return tr("could not turn SYN cookies on ({e}): do it with  sysctl -w net.ipv4.tcp_syncookies=1  (and "
                      "net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/ to keep it)", e=type(e).__name__), None
        return tr("SYN cookies turned on (net.ipv4.tcp_syncookies=1); to turn them off again:  sysctl -w "
                  "net.ipv4.tcp_syncookies=0"), None
    return tr("log and alert"), None
