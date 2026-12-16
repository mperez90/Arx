"""Arx · response — motor de respuesta por niveles.

Cada hallazgo recibe SIEMPRE atención Tier 0 (registro + evidencia + alerta). Además
se propone una remediación con su nivel:

  Tier 0  observar/registrar          — siempre, sin autorización
  Tier 1  auto, REVERSIBLE, auto-expira — se aplica si `--enforce` está activo
  Tier 2  humano + palabra             — nunca automático (irreversible/sensible)

"Voluntad de acero" = Tier 0/1 sin fatiga; lo irreversible es del humano, con UNA excepción
decidida por el dueño del producto: si el modelo confirma como amenaza una cuenta que la capa
determinista ya señaló, se bloquea y se cierran sus sesiones sin esperar (`apply_verdicts`). El
modelo lee datos que controla el atacante, así que nunca elige a quién: solo confirma, y lo
acotan salvaguardas por código. Un bloqueo de cuenta no caduca: lo levanta una persona.

Salvaguardas contra el auto-daño (una defensa que tumba su propio servidor es peor que
ninguna):
  · Memoria por hallazgo (huella estable): lo ya visto no se re-ejecuta ni se re-registra
    cada barrido; solo cuenta lo NUEVO o lo que cambia de estado.
  · Intocables: el puerto SSH, PID 1, el propio Arx y lo que el operador marcó como
    fuera-de-límites nunca reciben una acción automática — solo se observan.
  · Un bloqueo que expira y cuyo hallazgo REAPARECE no se re-bloquea en bucle: escala a
    Tier 2 (lo decide el humano).
  · Freno de seguridad: más de MAX_TIER1_PER_HOUR acciones automáticas en una hora →
    Arx deja de actuar y solo observa (algo raro pasa, o es él quien se equivoca). Los
    hallazgos críticos tienen un cupo aparte: agotar el freno a propósito no debe dejar sin
    respuesta a un reverse shell.

Nota de honestidad: la EJECUCIÓN real de acciones de sistema requiere Linux + root en el
host destino. Fuera de eso se decide y se registra el plan, nunca se finge hecho.
"""
from __future__ import annotations

import atexit
import contextlib
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from arx import config, kinds, obstime, runcmd
from arx.i18n import N_, tr
from arx.modules import admins, procid, procsig, recon, selfnet, vitals
from arx.redact import printable
from arx.modules.response import _base, accounts_lock, confinement, freezer, identity, intents, netmem, nft, quarantine, vault


def protected_daemon(exe, pid=None) -> str | None:
    """El nombre del demonio protegido si este proceso (o este ejecutable) lo es DE VERDAD; None si no (03-H1)."""
    try:
        return procid.protected(str(exe or "") or None, pid)
    except Exception as _err:  # noqa: BLE001 - sin poder comprobarlo, no se protege por un nombre
        vitals.swallowed("response.protected_daemon", _err)
        return None


def protected_target(exe: str, given: list[int] | None, pids=()) -> str | None:
    """Fusión de contención-identidad con contención-acciones: si la acción va sobre los procesos CONCRETOS del hallazgo
    (`given`, de _given_pids), cada uno se juzga por su identidad (protected_daemon), nunca el programa entero: con
    protected_program volvería S4 (un proceso de Python suelto quedaría protegido por ser un intérprete). Solo cuando no
    trae procesos y se actuaría sobre todos los de ese ejecutable (_pids_for_exe), protected_program."""
    if given is not None:
        return next((b for p in given if (b := protected_daemon(exe, p))), None)
    return protected_program(exe, pids)


def protected_program(exe, pids=()) -> str | None:
    """Lo mismo para las acciones sobre un programa ENTERO (suspender o terminar todos sus procesos): también el
    intérprete del sistema (python3, python3.12…), el de Arx y el de media distribución, y el propio ejecutable de Arx.
    Lo que se juzga es el PROGRAMA (la ruta: se actuaría sobre todos sus procesos, también los legítimos) y, además, el
    proceso que trae el hallazgo: basta con uno de los dos (revisión O4)."""
    exe = str(exe or "")
    if exe and exe in (sys.executable, _base._OWN_EXE):
        return os.path.basename(exe)
    pid = next((p for p in pids or () if isinstance(p, int) and not isinstance(p, bool) and p > 0), None)
    try:
        return (procid.protected(exe or None, None, interpreters=True) if exe else None) or \
            (procid.protected(exe or None, pid) if pid else None)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.protected_program", _err)
        return None


def protected_notices(now: float | None = None) -> list[dict]:
    """Revisión O3: un demonio protegido cuyo binario está MODIFICADO respecto a su paquete (un sshd con parches, o un
    troyano) sigue protegido dentro de su unidad (nunca dejar fuera al operador), y se avisa alto para que lo mire una
    persona. Un aviso por binario y día mientras se siga viendo."""
    now = time.time() if now is None else now
    out = []
    for key, e in list(procid.MODIFIED_SEEN.items()):
        if now - float(e.get("seen") or 0) > 24 * 3600:
            procid.MODIFIED_SEEN.pop(key, None)
            continue
        path, what = str(e.get("path") or key), e.get("what") or "modified"
        if what == "modified":
            out.append({"kind": "protected_modified", "sev": "high",
                        "detail": tr("{name} runs a binary that differs from its package ({path}): it stays protected "
                                     "so you are never locked out; check it", name=e.get("name"), path=printable(path)),
                        "why": tr("a patched build or a trojan: only a person can tell (debsums / rpm -V)"),
                        "target": {"path": path, "name": e.get("name")},
                        "fp_key": f"protected_modified|{path}|{int(now // 86400)}"})
            continue
        # revisión S-N3/O-N1: lo raro pero legítimo en un demonio de root se acepta (no deja fuera a nadie) y se cuenta
        texts = {"anon_exec": tr("{name} runs code that is not backed by a file (a JIT, an executable stack): it stays "
                                 "protected; if you do not expect it, look at it", name=e.get("name")),
                 "group_writable": tr("{name} loads a library from a directory its group can write: it stays protected; "
                                      "check that agent", name=e.get("name")),
                 "root_tracer": tr("{name} is being traced by root (strace, gdb): it stays protected", name=e.get("name"))}
        out.append({"kind": "protected_unusual", "sev": "med" if what != "root_tracer" else "low",
                    "detail": texts.get(what, str(what)),
                    "why": tr("a root process that only root can change: accepted, so you are never locked out"),
                    "target": {"path": path, "name": e.get("name"), "what": what},
                    "fp_key": f"protected_unusual|{path}|{what}|{int(now // 86400)}"})
    return out


def _suspend_tracer(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W3: suspende al que se enganchó. NUNCA pasa por la cuarentena: su ejecutable existe en disco (gdb, o el binario
    del atacante) y quarantine_file lo movería; aquí solo se para el proceso, con su identidad comprobada."""
    pid, exe = target.get("pid"), str(target.get("exe") or "")
    base = exe.rsplit("/", 1)[-1]
    if not isinstance(pid, int) or pid <= 1 or _is_own_process(pid) or protected_daemon(exe, pid):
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
    return _suspended_text(finding, revert, 1) + held, revert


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
        gone = not os.path.lexists(f"{root}{path}" if root else path)
        return tr("the script is already gone: no copy") if gone else tr("not a regular file: no copy")
    fd, _st = got
    try:
        q = quarantine.quarantine_file(path, fd=fd, remove=False)   # ese mismo descriptor (03-H4)
    finally:
        os.close(fd)
    return tr("copy of the script kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")


def _proc_state(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return ""


def _contain_fileless(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W3: primero la evidencia (lo que corre desde memoria solo existe en /proc/<pid>/exe), después suspender. Ningún
    fichero del sistema se borra: la ruta de un memfd no existe y la de un ejecutable borrado tampoco."""
    exe = str(target.get("exe") or "")
    pids = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and not _is_own_process(p)]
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
    return _suspended_text(finding, revert, len(stopped)) + held + f" · {evidence}", revert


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
    """¿Es el propio Arx (o algo que lanzó dentro de su servicio o de su slice de mantenimiento)?"""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    from arx.modules import containers
    cg, own = confinement._cgroup_of(pid) or "", containers.own_root()
    if own and cg.startswith(own + "/"):
        cg = cg[len(own) + 1:]
    return bool(_base._OWN_CGROUP_RE.match(cg))


def classify(finding: dict, tx_wait_over: bool = False) -> dict:
    kind = finding.get("kind")
    prov = finding.get("provenance")
    if finding.get("sev") == "info":  # informativo por definición (una adopción al actualizar, una imagen nueva)
        return {"tier": 0, "action": tr("log"), "reversible": True, "why": tr("informational: nothing to contain")}
    if kind in ("auth_bruteforce", "credential_guessed") and (finding.get("target") or {}).get("unverified"):
        # W7: una IP sacada de un log que el cliente puede escribir (PostgreSQL) y que el núcleo no vio hablar con
        # este servidor: bloquearla sería obedecer a quien escribió la línea
        return {"tier": 0, "action": tr("log and alert: the kernel did not confirm that address talked to this "
                                        "server, so it is not blocked"), "reversible": True,
                "why": tr("the address comes from a log line the client can influence")}
    if kind == "ransomware" and not (finding.get("target") or {}).get("stopped"):
        t = finding.get("target") or {}
        base = protected_daemon(t.get("exe"), t.get("pid"))
        if base:
            return {"tier": 0, "action": tr("log and alert: {base} is never frozen automatically (the host would be "
                                            "left deaf or unreachable)", base=base), "reversible": True,
                    "why": str(t.get("attribution") or "")}
        if t.get("attribution"):
            # fanotify da el pid de quien cerró, no de quien escribió: congelar a otro por un descriptor pasado sería
            # obedecer al atacante. Lo decide una persona.
            return {"tier": 2, "action": tr("freeze it, if you confirm: the process that closed the files may not be "
                                            "the one that wrote them"), "reversible": True,
                    "why": str(t["attribution"])}
    if kind == "container_escape" and (finding.get("target") or {}).get("drift") is False:
        # 0.1.2 · cobertura-red (revisión O2): fuera, pero con lo que traía su imagen y nada soltado (el nsenter de un
        # driver CSI o de red): congelarlo tumbaría el almacenamiento o la red del nodo. Se avisa
        return {"tier": 0, "action": tr("log and alert: it runs what came in its image and nothing was dropped, so "
                                        "the container is not frozen"), "reversible": True,
                "why": tr("storage and network drivers enter the host by design; with something dropped, it is frozen")}
    if kind == "exfiltration" and not (finding.get("target") or {}).get("exposed"):
        # W4: un servicio que no atiende la red (una copia de seguridad, un temporizador): aviso, no se le limita
        return {"tier": 0, "action": tr("log and alert (not a network-facing service)"), "reversible": True,
                "why": tr("a backup or a scheduled job can send a lot on purpose: you decide")}
    # Un puerto que Docker publica para un contenedor (atribuido por containers.of_pids): bloquearlo rompería el
    # despliegue, y por INPUT ni siquiera lo cortaría (llega por FORWARD). Se avisa con el contenedor y la imagen.
    if kind == "listen_ports" and isinstance(finding.get("container"), dict):
        return {"tier": 0, "action": tr("log and alert (container port)"), "reversible": True,
                "why": tr("published by the Docker daemon for a container: a deployment, not blocked")}
    # Procedencia probada (decisión D): paquete de un repositorio firmado, intacto y, si atiende la
    # red, arrancado por su propio unit. Se avisa y no se toca.
    if prov and prov.get("verified") and kind in ("listen_ports", "executables", "processes"):
        return {"tier": 0, "action": tr("log and alert (verified package)"), "reversible": True,
                "why": prov.get("reason", "")}
    # B97 (rc10): mientras un gestor de paquetes instala o actualiza, su base está a medio escribir y lo que acaba de
    # poner sale «sin paquete» o «sin verificar» (Rocky 9: instalar podman confinó NetworkManager-dispatcher). Se
    # vuelve a juzgar, como nuevo, en cuanto termina la transacción.
    if kind in ("executables", "processes") and prov is not None and not prov.get("verified") \
            and not finding.get("harm") and not tx_wait_over and _package_manager_running():
        return {"tier": 0, "recheck_tx": True, "reversible": True,
                "action": tr("log; judged again when the package transaction ends"),
                "why": tr("a package manager is installing or updating right now: its database is half written")}
    # Sin esa prueba y sin señales de daño (decisión E): sigue funcionando, pero sin salir a la red.
    # Así una puerta trasera no llama a casa, y tu programa no se para. Lo decide una persona.
    if kind in ("executables", "processes") and prov is not None and not finding.get("harm"):
        return {"tier": 1, "confine": True, "reversible": True,
                "action": tr("confine it: no outbound network, it keeps running (until you decide)"),
                "why": tr("unproven origin and no sign of harm: cutting its network stops a backdoor "
                          "from calling home without stopping your program")}
    # Desde fuera no se llega a un puerto solo en localhost: bloquearlo no protege nada y rompe
    # lo que lo use (una base de datos local, un panel detrás de un proxy).
    if finding.get("kind") == "listen_ports" and (finding.get("target") or {}).get("exposed") == "local":
        return {"tier": 0, "action": tr("log and watch (local-only port)"), "reversible": True,
                "why": tr("not exposed to the network: a block would contain nothing")}
    # Un binario de sistema no visto al aprender es lo normal (un admin, una actualización).
    # Suspenderlo congelaría TODOS sus procesos, incluida la shell del operador (B9).
    if kind in ("executables", "processes") and finding.get("sev") == "low" and prov is None:
        return {"tier": 0, "action": tr("log and watch (new system binary)"),
                "reversible": True, "why": tr("low-confidence signal: it does not justify "
                                              "suspending anything")}
    if kind == "attack_tool" and (finding.get("sev") in ("info", "low", "med")
                                  or (finding.get("target") or {}).get("alert_only")):
        return {"tier": 0, "action": tr("log and alert (intruder tool run by an administrator, or with uses of its "
                                        "own)"), "reversible": True,
                "why": tr("an administrator auditing their own server, or a program with legitimate uses: it is said, "
                          "not stopped")}
    if kind == "cryptominer" and (finding.get("target") or {}).get("heuristic"):
        return {"tier": 0, "action": tr("log and alert (sustained CPU only)"), "reversible": True,
                "why": tr("CPU alone does not prove mining: a heavy program of yours looks the same. If it is yours: "
                          "arx accept")}
    if kind == "webshell_file" and finding.get("sev") in ("info", "low"):
        return {"tier": 0, "action": tr("log and alert (new script from the web server)"), "reversible": True,
                "why": tr("installing a plugin from the panel looks the same: no signature and not in an upload "
                          "directory")}
    if kind == "webshell_invoked" and finding.get("sev") != "crit":   # 0.1.2 · cobertura-red (06-H10)
        return {"tier": 0, "action": tr("log and alert (a recent script of the site, without webshell signature, was "
                                        "called)"), "reversible": True,
                "why": tr("a plugin installed from the panel and then used looks the same: you decide")}
    if kind == "web_script_modified" and finding.get("sev") != "crit":   # 0.1.2 · cobertura-red (06-H10)
        return {"tier": 0, "action": tr("log and alert (a script of the site rewritten by the web server)"),
                "reversible": True, "why": tr("a plugin updated from the panel looks the same; no webshell signature")}
    if kind == "container_drift" and finding.get("sev") == "med":
        return {"tier": 0, "action": tr("log and alert (it ran from a volume)"), "reversible": True,
                "why": tr("code mounted from a volume (development, a CI runner) does this too; from /tmp or with a "
                          "miner's name it is contained. If it is yours: arx accept")}
    if kind == "container_drift" and finding.get("sev") in ("info", "low"):
        return {"tier": 0, "action": tr("log and alert (started from outside the container)"), "reversible": True,
                "why": tr("docker exec / kubectl exec from the host: an administrator, not the application")}
    unproven = ""
    if kind == "login_users":
        # root, cuentas de sistema y la última de administración no se bloquean: no se ofrece lo que no se ejecutaría
        user, _, origin = str((finding.get("target") or {}).get("user") or "").partition("@")
        # 0.1.2 · lim-red (L2-11): quien autoriza ve si el origen está probado; si no, al ejecutar no se bloqueará
        if origin and not _vouched_origin(origin, finding):
            unproven = " · " + tr("its origin {ip} comes from utmp, which any local user can write: it is blocked only "
                                  "if sshd or the kernel confirm it when this runs", ip=origin)
        reason = accounts_lock._session_only_reason(user) if user else None
        if reason:
            p = accounts_lock._session_plan(reason)
            return {**p, "why": p["why"] + unproven}
    tier, action, reversible, why = _base._PLAN.get(
        finding.get("kind", ""), (0, N_("log and watch"), True, N_("weak signal; observe first"))
    )
    return {"tier": tier, "action": tr(action), "reversible": reversible, "why": tr(why) + unproven}


def _vouched_origin(origin: str, finding: dict) -> bool:
    """¿Lo escribió el sshd de root en su unidad (el acceso `vouched` del hallazgo)? Lo que se sabe sin preguntar al
    núcleo; `_origin_proven` añade la sesión viva al ejecutar."""
    c = selfnet.canon(origin)
    for access in (finding.get("access"), (finding.get("target") or {}).get("access")):
        if c and isinstance(access, dict) and access.get("vouched") and selfnet.canon(access.get("origin")) == c:
            return True
    return False


def _origin_proven(user: str, origin: str, finding: dict) -> bool:
    """0.1.2 · lim-red (L2-11): el origen de un `login_users` solo se bloquea si está probado AL EJECUTAR (la misma regla
    que la intrusión, 03-H3: el sshd de root en su unidad o una sesión viva de esa cuenta desde esa IP según el núcleo o
    logind). El origen del aviso puede venir de utmp, que cualquiera con un pty escribe (utempter): una persona que
    autorizaba el Tier 2 bloqueaba así, sin saberlo, la IP del administrador."""
    if _vouched_origin(origin, finding):
        return True
    try:
        c = selfnet.canon(origin)
        return bool(c) and identity.has_live_session(user, c)
    except Exception as _err:  # noqa: BLE001 - sin poder comprobarlo, no se bloquea (la cuenta se contiene igual)
        vitals.swallowed("response._origin_proven", _err)
        return False


def _unproven_text(origin: str) -> str:
    return tr("its IP {origin} is not blocked: that origin is not proven (utmp can be written by any local user; "
              "neither sshd nor the kernel confirm a session from it)", origin=origin)


def fingerprint(finding: dict) -> str:
    """Huella estable de un hallazgo: misma amenaza → misma huella entre barridos."""
    basis = finding.get("fp_key") or f"{finding.get('kind', '')}|{finding.get('detail', '')}"
    return hashlib.sha1(basis.encode("utf-8", "surrogateescape")).hexdigest()[:10]


# ── memoria de hallazgos (dedup + escalada) ──────────────────────────────────
def _findings_path():
    return config.state_dir() / "findings.json"


# Contar una vista más de un hallazgo que ya se conoce no cambia nada que alguien necesite al instante: el recuento y la hora se
# acumulan aquí y se vuelcan a disco cada SEEN_FLUSH_S, o en cuanto algo cambia de verdad (un hallazgo nuevo, un estado
# distinto, otro que guarda el estado), o al salir. Antes cada barrido reescribía el estado entero, con su fsync, por cada
# hallazgo persistente que nadie acepta (M5.4). Quien lee desde este proceso (`load_findings`) ve la cuenta exacta; otro
# proceso (la CLI) la ve con hasta SEEN_FLUSH_S de retraso. Si Arx muere de golpe se pierde, como mucho, ese minuto de cuenta.
SEEN_FLUSH_S = 60.0
_pending_seen: dict[str, dict] = {}   # fp → {"n": vistas sin volcar, "last": la hora de la última}
_seen_flushed = [0.0]


def _mono() -> float:
    return time.monotonic()


def _merge_pending(st: dict) -> dict:
    """Lo pendiente sumado al estado que se acaba de leer; lo de hallazgos que ya no existen se descarta."""
    for fp, p in list(_pending_seen.items()):
        e = st.get(fp)
        if isinstance(e, dict):   # una copia: la entrada puede ser la de la caché de `_read_findings`
            st[fp] = {**e, "seen": int(e.get("seen", 0)) + p["n"], "last_seen": p["last"]}
    return st


def load_findings() -> dict:
    return _merge_pending(config.read_json(_findings_path())) if _pending_seen else config.read_json(_findings_path())


# rc12: findings.json se releía y analizaba entero por cada hallazgo de cada barrido (en el señuelo, 283 entradas y
# 111 KB tras 5 días, ~57 más al día). Lo leído se guarda con la firma del fichero (statsig, con ctime y la regla
# «racy»): mientras nadie lo cambie se devuelve una copia del diccionario de fuera; las entradas se comparten y quien
# cambia una la sustituye por una copia (`handle`, `_merge_pending`, `settle_state`): lo guardado no cambia nunca. Otro
# proceso que lo escriba (la CLI) cambia la firma y se vuelve a leer.
_findings_cache: dict = {"sig": None, "data": None}


def _read_findings() -> dict:
    from arx.modules import statsig
    path = _findings_path()
    try:
        sig = statsig.sig(os.stat(path))
    except OSError:
        sig = None
    c = _findings_cache
    # con el disco lleno (0.1.2, G2) lo nuevo está en la capa en memoria de config, no en el fichero: la firma no cambia
    if sig is not None and c.get("data") is not None and sig == c.get("sig") and not config.has_overlay(path):
        return dict(c["data"])
    data = config.read_json(path)
    c["sig"], c["data"] = sig, data
    return dict(data)


# rc12: lo de una IP de internet (escaneos, fuerza bruta) dejaba una entrada para siempre: en un servidor expuesto,
# decenas al día, y el fichero entero se lee en cada barrido. Lo que lleva FINDINGS_KEEP_DAYS sin verse, sin bloqueo
# activo, sin decisión pendiente y sin que una persona lo revisara, se olvida (net_strikes guarda lo mismo: 30 días).
# Revisión 0.1.2, 04-M3: lo del host no tenía cota (integridad, ejecutables, accesos: ~57 al día en el señuelo, ~20.000
# al año, y el fichero entero se reescribe con cada hallazgo nuevo). Ahora se olvida también lo de estado que se fue
# (`gone_at`) hace más de FINDINGS_KEEP_DAYS (si vuelve, es nuevo otra vez: lo mismo que ya pasaba con `gone_at`), y
# un tope duro, FINDINGS_MAX: pasado, se olvida lo que lleva más tiempo sin verse. Nunca lo que tiene un bloqueo, una
# decisión pendiente, la revisión de una persona o espera a que acabe una transacción de paquetes. Lo de comportamiento
# del host que sigue sin irse (un ejecutable no aceptado) se queda mientras quepa: olvidarlo lo haría «nuevo» otra vez.
FINDINGS_KEEP_DAYS = 30
FINDINGS_MAX = 5000
PRUNE_EVERY_S = 3600.0
_pruned_at = [-PRUNE_EVERY_S]


def _when(s) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(s))
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t


def _protected_findings() -> tuple[set, set]:
    blocked = {b.get("fp") for b in _load_blocks() if isinstance(b, dict)}
    pend = [p for p in _load_pending() if isinstance(p, dict)]
    pending = {p.get("id") for p in pend} | {p.get("fp") for p in pend if p.get("fp")}
    return blocked, pending


def _kept_finding(fp: str, e: dict, blocked: set, pending: set) -> bool:
    """Lo que nunca se olvida: con bloqueo, pendiente, revisado por una persona, esperando una transacción o que volvió
    tras caducar su bloqueo (`blocked_before`: si vuelve, es reincidencia y decide una persona; revisión K)."""
    return bool(e.get("human_cleared") or e.get("recheck_tx") or e.get("blocked_before") or fp in blocked
                or fp in pending or fp[:6] in pending or fp in _pending_seen)


def _cap_findings(st: dict, protected: tuple[set, set] | None = None) -> int:
    """Revisión K: el tope duro en CADA escritura (antes solo en la poda horaria: un barrido con 6.000 escaneos de
    IPv6 distintas lo pasaba). Se olvida primero el ruido de internet (lo que lleva IP), lo más antiguo antes; después
    lo del host, lo más antiguo antes; nunca lo protegido. Devuelve cuántos se olvidaron."""
    over = len(st) - FINDINGS_MAX
    if over <= 0:
        return 0
    blocked, pending = protected if protected is not None else _protected_findings()
    cand = []
    for fp, e in st.items():
        if not isinstance(e, dict):
            cand.append((0, "", fp))
            continue
        if _kept_finding(fp, e, blocked, pending):
            continue
        cand.append((0 if e.get("ip") else 1, str(e.get("last_seen") or e.get("first_seen") or ""), fp))
    cand.sort()
    for _k, _t, fp in cand[:over]:
        st.pop(fp, None)
    return min(over, len(cand))


def _prune_findings(st: dict, now: datetime) -> bool:
    cutoff = now - timedelta(days=FINDINGS_KEEP_DAYS)
    blocked, pending = _protected_findings()
    drop = []
    for fp, e in st.items():
        if not isinstance(e, dict) or _kept_finding(fp, e, blocked, pending):
            continue
        last = _when(e.get("last_seen") or e.get("first_seen"))
        gone = _when(e.get("gone_at")) if e.get("gone_at") else None
        if (e.get("ip") and last is not None and last < cutoff) or (gone is not None and gone < cutoff):
            drop.append(fp)
    for fp in drop:
        st.pop(fp, None)
    return bool(drop) | bool(_cap_findings(st, (blocked, pending)))


def _save_findings(st: dict) -> None:
    """Quien guarda lo que cargó con `load_findings` ya lleva lo pendiente dentro: no se cuenta dos veces."""
    with config.locked():   # 03-H7
        _cap_findings(st)   # revisión K: el tope, en cada escritura
        config.write_json(_findings_path(), st, soft=True)
    _pending_seen.clear()
    _seen_flushed[0] = _mono()
    if _unknown_pending["v"]:   # solo si se cargó alguno sin huella probada (sin candado de más en lo normal)
        try:
            link_unknown_pendings(st)   # revisión L4 (punto 9 de L4-4): al reaparecer el hallazgo, se enlaza
        except Exception as _err:  # noqa: BLE001 - enlazar nunca impide guardar
            vitals.swallowed("response._save_findings", _err)
            pass


# Revisión 0.1.2, 04-M3: cada hallazgo nuevo reescribía findings.json entero con fsync (con 10.000 entradas, 25 ms por
# escritura: 20 hallazgos en un barrido, ~1 s de CPU). Dentro de `findings_batch()` (el guardián lo pone alrededor de
# los hallazgos de un barrido) lo cambiado se guarda en memoria y se escribe UNA vez al cerrar, bajo el cerrojo y
# releyendo: lo que otro proceso borró mientras (arx accept, olvidar) no vuelve, y lo que marcó (levantado por una
# persona, `blocked_before`) se conserva. Si el servicio muere antes de cerrar el lote, lo de ese barrido se vuelve a
# ver como nuevo (un aviso repetido, nunca uno perdido).
_batch_tl = threading.local()


def _batch_state() -> dict:
    st = getattr(_batch_tl, "st", None)
    if st is None:
        st = _batch_tl.st = {"depth": 0, "entries": {}}
    return st


@contextlib.contextmanager
def findings_batch():
    st = _batch_state()
    st["depth"] += 1
    try:
        yield
    finally:
        st["depth"] -= 1
        if not st["depth"] and st["entries"]:
            entries, st["entries"] = st["entries"], {}
            try:
                _flush_batch(entries)
            except OSError:
                # el cerrojo ocupado demasiado tiempo (LockTimeout) o un fallo de escritura estricta: lo de este
                # barrido espera al siguiente lote en vez de tumbar el barrido (sus avisos ya salieron)
                for fp, v in entries.items():
                    st["entries"].setdefault(fp, v)


_KEEP_FLAGS = ("blocked_before", "human_cleared")


def _flush_batch(entries: dict) -> None:
    with config.locked():
        cur = _read_findings()
        for fp, (e, existed) in entries.items():
            now = cur.get(fp)
            if now is None and existed:
                continue   # otro proceso la quitó mientras (aceptada u olvidada): manda lo suyo
            e = dict(e)
            if isinstance(now, dict):
                for k in _KEEP_FLAGS:
                    if now.get(k) and not e.get(k):
                        e[k] = now[k]
            cur[fp] = e
        _merge_pending(cur)
        _save_findings(cur)


def flush_seen() -> None:
    """Vuelca a disco las vistas que esperaban (no hace nada si no hay)."""
    if not _pending_seen:
        return
    with config.locked():
        st = config.read_json(_findings_path())
        _merge_pending(st)
        config.write_json(_findings_path(), st, soft=True)
        _pending_seen.clear()
        _seen_flushed[0] = _mono()


atexit.register(flush_seen)


# ── intocables ───────────────────────────────────────────────────────────────
def ssh_ports() -> set[int]:
    """Los puertos de SSH de este host: los de la configuración EFECTIVA de sshd (`sshd -T`, con sus Include; 07-#1) y
    los que escucha de verdad un sshd del sistema que corre como root (el kernel: una unidad de socket o un `-p` en la
    línea de órdenes no salen en la configuración). La unión: proteger un puerto de más no deja a nadie fuera."""
    from arx.modules import recon

    ports = {int(p) for p in ((recon.collect_ssh() or {}).get("ports") or []) if str(p).isdigit()}
    return ports | _sshd_listen_ports() | _ssh_socket_ports() or {22}


_LISTEN_RE = re.compile(r"^Listen=(?:\S*:)?(\d{1,5}) \(Stream\)\s*$", re.M)
_ssh_socket_cache: dict = {"at": None, "v": frozenset()}


def _ssh_socket_ports() -> set[int]:
    """Revisión S9: con ssh.socket (Ubuntu ≥ 22.10) quien escucha es el PID 1 y el puerto lo dice la unidad de socket
    (`ListenStream=`), que puede no coincidir con sshd_config. Lo que systemd dice que escucha para ssh.socket o
    sshd.socket."""
    now = time.monotonic()
    at = _ssh_socket_cache["at"]
    if at is not None and 0 <= now - at < SSHD_LISTEN_TTL_S:
        return set(_ssh_socket_cache["v"])
    out = recon._run(["systemctl", "show", "-p", "Listen", "ssh.socket", "sshd.socket"]) or ""
    ports = {int(p) for p in _LISTEN_RE.findall(out) if 0 < int(p) < 65536}
    _ssh_socket_cache.update(at=now, v=frozenset(ports))
    return ports


_SSHD_LISTENER_RE = re.compile(r'\("(sshd|sshd-session)",pid=(\d+),')
SSHD_LISTEN_TTL_S = 10.0   # lo piden muchas decisiones seguidas: lo que escucha sshd no cambia de un segundo a otro
_sshd_listen_cache: dict = {"at": None, "v": frozenset()}


def _sshd_listen_ports() -> set[int]:
    """Puertos TCP en escucha de un proceso sshd que es el del sistema (identidad verificable) y corre como root: un
    usuario puede lanzar el sshd del sistema en un puerto alto, pero no como root."""
    now = time.monotonic()
    at = _sshd_listen_cache["at"]
    if at is not None and 0 <= now - at < SSHD_LISTEN_TTL_S:
        return set(_sshd_listen_cache["v"])
    out = _sshd_listen_ports_now()
    _sshd_listen_cache.update(at=now, v=frozenset(out))
    return out


def _ppid_of(pid: int) -> int | None:
    st = procid._status(pid)
    return st["ppid"] if st else None


# Verificación O-O11: en un contenedor (o con runit, s6, supervisord) el sshd principal no es hijo de pid 1 sino de su
# supervisor. Por el ejecutable que da el kernel (`exec -a` no lo cambia); supervisord es un script de Python.
SSHD_SUPERVISORS = frozenset({"s6-supervise", "s6-svscan", "runsv", "runsvdir", "runit", "supervise",
                              "supervise-daemon", "tini", "tini-static", "dumb-init", "catatonit", "docker-init"})


def _main_sshd_parent(ppid) -> bool:
    """¿El padre de un sshd de root que escucha es quien arranca servicios? pid 1, el init de un contenedor (pid 1 de
    su espacio de pids) o un supervisor conocido de root. Una sesión de sshd (el padre de un `ssh -R`) nunca lo es."""
    if ppid == 1:
        return True
    if not isinstance(ppid, int) or isinstance(ppid, bool) or ppid <= 1 or accounts_lock._proc_uid(ppid) != 0:
        return False
    if procid.namespace_init(ppid):
        return True
    base = (procid.running_exe(ppid) or "").removesuffix(" (deleted)").rsplit("/", 1)[-1]
    if base in SSHD_SUPERVISORS:
        return True
    argv = _proc_title(ppid).split()
    return base.startswith("python") and any(a.rsplit("/", 1)[-1] == "supervisord" for a in argv[:3])


def _sshd_listen_ports_now() -> set[int]:
    out: set[int] = set()
    try:
        listening = recon.collect_ports()
    except Exception:  # noqa: BLE001
        return out
    for p in listening:
        if not str(p.get("proto") or "").startswith("tcp"):
            continue
        try:
            port = int(str(p.get("local") or "").rsplit(":", 1)[1])
        except (IndexError, ValueError):
            continue
        for _name, pid in _SSHD_LISTENER_RE.findall(str(p.get("process") or "")):
            pid = int(pid)
            # revisión O11: solo el sshd PRINCIPAL (el que arrancó el init o un supervisor), no el X11 ni un `ssh -R`
            # de una sesión de root
            # verificación final E: y en el mismo espacio de montaje que el pid 1 (un root de contenedor con el sshd
            # del host montado no es el sshd principal del host)
            if accounts_lock._proc_uid(pid) == 0 and procid.same_mount_ns(pid) and _main_sshd_parent(_ppid_of(pid)) \
                    and procid.protected(None, pid, verify_package=False):
                out.add(port)
                break
    return out


def _out_of_bounds(cfg: dict) -> list[str]:
    raw = cfg.get("out_of_bounds") or ""
    if raw.strip() in ("", "(none)", "(ninguno)"):
        return []
    return [t.strip() for t in re.split(r"[,\s]+", raw) if t.strip()]


def _sshd_session_conns(ssh: set[int] | None = None) -> list[dict]:
    """Las conexiones ESTABLECIDAS a un puerto de SSH cuyo dueño es un proceso de sesión de sshd ya autenticada (un
    `nc host 22` sin autenticar no cuenta: B29) y es el sshd del sistema (03-H1: un programa llamado sshd no basta), con
    su IP ya normalizada (03-H6) y el uid al que sirve."""
    ssh = ssh_ports() if ssh is None else ssh
    out = []
    for c in recon.connection_owners():
        pid = c.get("pid")
        if c.get("state") != "ESTABLISHED" or c.get("local_port") not in ssh or not isinstance(pid, int) \
                or (c.get("exe") or "").rsplit("/", 1)[-1] not in _base._SSHD_EXES or not _is_ssh_session(pid):
            continue
        ip = selfnet.canon(c.get("remote_ip"))
        if ip and _verified_sshd_memo(pid, c.get("exe")):
            out.append({**c, "remote_ip": ip, "uid": accounts_lock._proc_uid(pid)})
    return out


def _verified_sshd_memo(pid: int, exe: str | None) -> bool:
    """`_verified_sshd` una vez por (pid, arranque) dentro de un barrido (verificación O-N6: leer los maps de cada
    sesión y de su padre en cada decisión eran cientos de ms en un bastión con 200 sesiones)."""
    from arx.modules import sweepcache
    return bool(sweepcache.memo(("verified_sshd", pid, procid.started_at(pid), exe),
                                lambda: _verified_sshd(pid, exe)))


def _verified_sshd(pid: int, exe: str | None = None) -> bool:
    """¿Es el sshd del sistema (03-H1)? `exe`: el que vio quien listó el socket, por si el proceso ya no se puede leer."""
    try:
        return procid.protected(exe, pid, verify_package=False) in ("sshd", "sshd-session")
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._verified_sshd", _err)
        return False


def ssh_session_peers() -> set[str]:
    """Las IP de las sesiones SSH autenticadas de una cuenta ADMINISTRADORA ahora mismo. Sin efectos: lo lee también el
    freno de inundaciones para no frenar nunca a quien administra.

    Revisión 0.1.2, 03-H9: antes valía cualquier sesión autenticada. El bot que entra como `backup` con una contraseña
    débil y mantiene la sesión dos barridos se volvía «operador»: su IP ya no se bloqueaba ni por fuerza bruta ni por
    escaneo y su /24 quedaba protegida. «Operador» es una sesión cuyo uid es una cuenta que administra (uid 0, grupos
    de administración o lo que conceda sudoers); las demás no protegen nada."""
    conns = _sshd_session_conns()
    if not conns:
        return set()
    import pwd
    out = set()
    sig = admins.signature()   # una sola firma por llamada (O-N6)
    for c in conns:
        uid = c.get("uid")
        try:
            name = pwd.getpwuid(uid).pw_name if isinstance(uid, int) else None
        except KeyError:
            name = None
        # revisión O2: por la cuenta de ESA sesión (también de directorio: sssd, FreeIPA, AD), sin esperar a sudo en
        # esta ruta caliente: lo que aún no se sabe se pregunta en segundo plano y cuenta en la siguiente decisión
        if uid == 0 or (name and admins.account_is_admin(name, uid, block=False, sig=sig)):
            out.add(c["remote_ip"])
    return out


def _never_block_ips() -> set[str]:
    """IPs que JAMÁS reciben un bloqueo automático (canónicas: una IPv4 mapeada sale como IPv4).

    · Las de `selfnet` (revisión 0.1.2, 03-H2/H14): las propias del host (IPv4 e IPv6), las pasarelas, los resolvers de
      DNS y los destinos que el propio Arx necesita (Telegram, la IA, los testigos, la red de Arx, los espejos de
      paquetes): un SYN falsificado o una línea en un script no pueden dejar a Arx sin alertas, sin IA ni sin
      actualizaciones.
    · Las del OPERADOR: una sesión SSH AUTENTICADA y PERSISTENTE (vista en ≥2 decisiones) de una cuenta que
      administra (03-H9). Proteger "cualquiera conectado al 22" sería un interruptor de evasión: bastaba un
      `nc host 22` sin autenticar, que sshd mantiene vivo 2 minutos, para volverse intocable
      y seguir con la fuerza bruta (B29). Solo cuenta el proceso de una sesión ya abierta.
    """
    out = selfnet.raw()
    current = ssh_session_peers()
    path = config.state_dir() / "ssh-peers.json"
    peers = config.read_json(path, {})
    now = _base._now().timestamp()
    peers = {ip: p for ip, p in peers.items() if now - p.get("last", 0) < 900}
    for ip in current:
        p = peers.setdefault(ip, {"seen": 0, "last": now})
        p["seen"] += 1
        p["last"] = now
    config.write_json(path, peers, soft=True)
    return out | {ip for ip, p in peers.items() if ip in current and p["seen"] >= 2}


PKG_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/rpm/.rpm.lock",
             "/usr/lib/sysimage/rpm/.rpm.lock")
TX_WAIT_MAX_S = 1800


def _package_manager_running(locks=PKG_LOCKS, proc_locks: str = "/proc/locks") -> bool:
    """¿Hay una transacción de paquetes de verdad ahora? La que tiene el cerrojo de dpkg o de rpm (en /proc/locks), no
    un proceso que se llame apt (revisión de rc10: `exec -a apt sleep 1d` apagaba el confinamiento) ni un PackageKit
    que espera sin hacer nada."""
    ids = set()
    for p in locks:
        try:
            st = os.stat(p)
        except OSError:
            continue
        ids.add((os.major(st.st_dev), os.minor(st.st_dev), st.st_ino))
    if not ids:
        return False
    try:
        with open(proc_locks, encoding="ascii", errors="replace") as f:
            lines = f.read(1 << 20).splitlines()
    except OSError:
        return False
    for line in lines:
        # «N: POSIX|FLOCK ADVISORY WRITE|READ <pid> <maj>:<min>:<inodo> …»: solo un cerrojo EXCLUSIVO de un gestor de
        # paquetes de verdad que corre como root (revisión de seguridad de rc10: el de rpm es 0644 y cualquier cuenta
        # podía retener uno compartido y apagar así el confinamiento)
        m = re.search(r"\b(WRITE|READ)\s+(\d+)\s+([0-9a-f]+):([0-9a-f]+):(\d+)\s", line)
        if not m or m.group(1) != "WRITE":
            continue
        if (int(m.group(3), 16), int(m.group(4), 16), int(m.group(5))) in ids and _real_pkg_manager(int(m.group(2))):
            return True
    return False


_PKG_EXES = {"dpkg", "apt", "apt-get", "aptitude", "rpm", "dnf", "dnf5", "dnf-3", "yum", "microdnf", "zypper"}
_PKG_SCRIPTS = {"unattended-upgrade", "unattended-upgrades", "dnf", "dnf-3", "yum"}


def _real_pkg_manager(pid: int, proc: str = "/proc") -> bool:
    """¿Ese proceso es un gestor de paquetes que corre como root (por su ejecutable o el script de su intérprete)?"""
    try:
        with open(f"{proc}/{pid}/status", encoding="ascii", errors="replace") as f:
            uid = next((ln.split()[1:3] for ln in f if ln.startswith("Uid:")), None)
        exe = os.path.basename(os.readlink(f"{proc}/{pid}/exe"))
        with open(f"{proc}/{pid}/cmdline", "rb") as f:
            argv = [a.decode("utf-8", "replace") for a in f.read(1024).split(b"\0") if a]
    except (OSError, StopIteration):
        return False
    if not uid or uid[0] != "0" or uid[1] != "0":
        return False
    if exe in _PKG_EXES:
        return True
    return exe.startswith("python") and any(os.path.basename(a) in _PKG_SCRIPTS for a in argv[1:3])


def _proc_title(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read(200).replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


def _is_ssh_session(pid: int) -> bool:
    """`sshd: ana@pts/0`, `sshd: ana@notty`: sshd solo se pone ese título tras autenticar. Antes
    es `sshd: [accepted]`, `sshd: unknown [net]` o `sshd: root [priv]`."""
    return _base._SSH_SESSION_RE.match(_proc_title(pid)) is not None


def _link_local(ip: str) -> bool:
    """169.254/16 y fe80::/10, y las direcciones de metadatos de otras nubes (ronda 3: 100.100.100.200 de Alibaba,
    fd00:ec2::254 de AWS por IPv6, 192.0.0.192 de Oracle Cloud@Customer): nunca se bloquean."""
    try:
        a = ipaddress.ip_address(str(ip).removeprefix("::ffff:"))
    except ValueError:
        return False
    from arx.modules import imds
    return a.is_link_local or str(a) in imds.ADDRS4 or str(a) in imds.ADDRS6


def protected_reason(finding: dict, cfg: dict | None = None) -> str | None:
    """Por qué este objetivo NO admite acción automática (None = sí la admite)."""
    cfg = cfg if cfg is not None else config.load_config()
    kind, target = finding.get("kind"), finding.get("target") or {}
    oob = _out_of_bounds(cfg)
    if kind == "listen_ports" and target.get("port"):
        port = int(target["port"])
        if port in ssh_ports():
            return tr("SSH port: blocking it would lock you out of the server")
        if str(port) in oob:
            return tr("port marked out-of-bounds")
    if kind in ("port_scan", "auth_bruteforce", "intel_ip", "credential_guessed", "flood") and target.get("ip"):
        ip = selfnet.canon(target["ip"]) or str(target["ip"])
        if (why := netmem._untouchable_reason(ip)):
            return why
        if _link_local(ip):   # 0.1.2 · cobertura-red (S4): 169.254/16 (los metadatos, su DNS y NTP en GCP) y fe80::/10
            return tr("link-local address (the cloud metadata service lives there): never blocked")
        if ip in oob or str(target["ip"]) in oob:
            return tr("IP marked out-of-bounds")
        if kind == "port_scan" and ip in netmem._known_origins():   # un SYN se falsifica: nunca a quien entra de verdad
            return tr("someone this server knows logged in from that IP, and a scan can be forged: alert only")
        if target.get("web_log") and ip in netmem._known_origins():   # cobertura-red, verificación final (nuevo 3)
            return tr("someone this server knows logged in from that IP, and the line comes from a log the web "
                      "account can write: alert only")
        if kind == "port_scan" or (kind == "intel_ip" and target.get("syn_only")):
            # revisión S6: un SYN falsificado con la IP de un proxy inverso, un balanceador, un CDN, un healthcheck o
            # un socio cortaría sus conexiones nuevas; lo legítimo de este host, y quien ya completó conexiones con
            # él ANTES de esos SYN, solo se avisa
            if netmem._legit_source(ip):
                return tr("an address this host trusts (its own networks, sessions or learned logins), and a scan "
                          "can be forged: alert only")
            if netmem._handshaked_before(ip):
                return tr("that address completed connections with this server before these SYN packets, and a "
                          "scan can be forged: alert only")
            if netmem._load_balancer(ip, cfg):
                return tr("a load balancer or proxy network you configured (load_balancers), and a scan can be "
                          "forged: alert only")
        if kind == "intel_ip":
            # 02-H7: una vacuna también puede venir de un SYN falsificado (la pista de escaneo) o equivocarse: nunca
            # contra quien entra de verdad ni contra lo que este host tiene por legítimo
            if ip in netmem._known_origins():
                return tr("someone this server knows logged in from that IP: a vaccine never blocks it")
            if netmem._legit_source(ip):
                return tr("an address this host trusts (its own networks, sessions or learned logins): a vaccine "
                          "never blocks it")
        if kind == "auth_bruteforce" and target.get("slow") and (target.get("known") or ip in netmem._baseline_origins()):
            # B105: la fuerza bruta lenta desde una dirección por la que alguien entra de verdad es, casi siempre, un
            # programa suyo con una contraseña vieja (o su equipo tomado): se avisa, no se le cierra la puerta sola.
            # Una ráfaga desde esa misma dirección sí se bloquea, como siempre
            return tr("someone this server knows logs in from that IP: a slow stream of failures there is usually a "
                      "stale password in a script, or their machine compromised; alert only, check that machine")
    if kind == "reverse_shell":
        ip = selfnet.canon(target.get("ip")) or str(target.get("ip") or "")
        if ip and (why := netmem._untouchable_peer(ip)):
            return why
        if ip in oob:
            return tr("IP marked out-of-bounds")
        exe = str(target.get("exe") or "")
        pid = next((p for p in target.get("pids") or [] if isinstance(p, int)), None)
        base = protected_daemon(exe, pid)
        if base:
            return tr("critical process ({base}): observed only", base=base)
        if any(_is_own_process(p) for p in target.get("pids") or []):
            return tr("Arx itself: observed only")
    if kind == "attack_tool":
        if target.get("alert_only"):
            return str(target.get("alert_reason") or "") or tr("alert only")
        # revisión S4: se actúa sobre SUS procesos, no sobre un programa entero: el demonio, por su identidad, y nunca un
        # intérprete por llamarse python3 (una herramienta de ataque en Python se contiene)
        pid = next((p for p in target.get("pids") or [] if isinstance(p, int)), None)
        base = protected_daemon(target.get("exe"), pid)
        if base or any(_is_own_process(p) for p in target.get("pids") or []):
            return tr("critical process ({base})", base=base or str(target.get("exe") or "").rsplit("/", 1)[-1])
    if kind == "unexpected_exec" and target.get("alert_only") and not target.get("stopped"):
        return str(target.get("alert_reason") or "") or \
            tr("sshd's configuration could not be read with certainty: alert only, nothing frozen")
    if kind in ("untrusted_update", "injected_library", "sensitive_read"):
        unit = str(target.get("unit") or "")
        if confinement._PROTECTED_UNITS.match(unit) and not confinement._SSH_UNIT_RE.match(unit):  # ssh: sin salida, con excepciones
            return tr("critical service ({unit}): it is not confined on its own", unit=unit)
        if target.get("alert_only"):
            return tr("updater, clock or container service ({unit}): alert only", unit=unit)
        if any(t and t in unit for t in oob):
            return tr("service marked out-of-bounds")
    if kind in ("executables", "processes"):
        name = str(target.get("exe") or target.get("process") or "")
        base = protected_target(name, _given_pids(target, name, {}), target.get("pids") or ()) \
            if name.startswith("/") else None
        if base:
            return tr("critical process ({base})", base=base)
        if any(t and t in name for t in oob):
            return tr("process marked out-of-bounds")
    path = str(target.get("path") or target.get("file") or "")
    if path and any(path.startswith(t) for t in oob if t.startswith("/")):
        return tr("path marked out-of-bounds")
    return None


# ── bloqueos activos con auto-expiración (Tier 1 reversible) ──────────────────
def _blocks_path():
    return config.state_dir() / "active_blocks.json"


# Revisión 0.1.2, 03-H7 / 04-M2: active_blocks.json, pending_tier2.json y findings.json (y los contadores del freno y
# de la reincidencia) se cambian SIEMPRE leyendo y escribiendo dentro del cerrojo de estado (`config.locked()`, un
# `flock` entre procesos, reentrante por hilo desde robustez). Antes `register_block`, la intención de un bloqueo de
# cuenta, `_add_pending`, el freno y lo que guardaba `intrusion.contain` leían y escribían sin él: a la vez que un
# `arx unblock` (con cerrojo, otro proceso) se perdía una de las dos escrituras (comprobado con dos procesos: de 40
# bloqueos nuevos quedaban 17 y volvían los levantados). Una cuenta quedaba cerrada por `usermod` sin registro y
# `arx unlock` decía «no había»; un C2 quedaba en el kernel sin registro. Las funciones que cambian estos ficheros
# toman el cerrojo ellas mismas; las de guardar también (por si alguien las llama sueltas), y una prueba estructural
# (tests/test_0112_estado_locks.py) exige que cada escritura relea dentro de su `with config.locked()`.
# Sin «compare-and-swap» por firma: todos los escritores de Arx (servicio, CLI, Telegram, consola) toman el mismo
# `flock`, así que no le quedaría nada que detectar; y para un escritor ajeno (alguien editando el JSON a mano) no
# hay una fusión correcta que hacer.
def _load_blocks() -> list[dict]:
    return config.read_json(_blocks_path(), [])


def _save_blocks(blocks: list[dict]) -> None:
    with config.locked():
        config.write_json(_blocks_path(), blocks, soft=True)


def _reverted_by_you(finding: dict) -> dict | None:
    """E5: ¿revertiste tú este mismo comportamiento (misma huella, gravedad no mayor)?"""
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    try:
        return decisions.still_reverted(bfp.of(finding), finding.get("sev"))
    except Exception as _err:  # noqa: BLE001 - sin memoria legible se actúa como siempre
        vitals.swallowed("response._reverted_by_you", _err)
        return None


def _learned_exception(finding: dict) -> dict | None:
    """E6: ¿dijiste tú que este mismo comportamiento es normal (misma huella, gravedad no mayor, sin caducar)?"""
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    if finding.get("kind") in decisions.NEVER_LEARN:
        return None
    try:
        return decisions.learned(bfp.of(finding), finding.get("sev"))
    except Exception as _err:  # noqa: BLE001 - sin memoria legible se actúa como siempre
        vitals.swallowed("response._learned_exception", _err)
        return None


def _bfp(finding: dict) -> str | None:
    from arx.ai import fingerprint as bfp
    try:
        return bfp.of(finding)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._bfp", _err)
        return None


def _note_reverted(blocks: list[dict], by: str) -> None:
    """E5: lo levantado por una persona queda en la memoria de decisiones, por su huella de comportamiento. Lo que
    suelta el propio operador IA no es una decisión tuya: no se anota."""
    from arx.ai import corpus, decisions
    if by == "ai":
        return
    seen = set()
    for b in blocks:
        h = b.get("bfp")
        if h and h not in seen:
            seen.add(h)
            decisions.record_reverted(h, by, detail=b.get("detail"), kind=b.get("kind"), sev=b.get("sev"))
            try:  # lo que el operador propuso o hizo contra este comportamiento era un falso positivo
                corpus.label_by_behavior(h, "fp", by=by)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("response._note_reverted", _err)
                pass


# En pruebas (8 de diciembre, ataque real): un bot entró por SSH con una contraseña débil, dejó su programa en
# /var/tmp/.update-logs y persistencia en cron. Arx lo suspendió a los 38 s; a los 60 min la suspensión caducó, Arx
# escaló a «decide tú» y, sin nadie que decidiera, el bot volvió a correr. Lo que se suspende con señales claras
# de daño no se reanuda solo: queda retenido hasta que una persona decida (`arx undo` lo suelta; `arx authorize`, lo
# termina y guarda su programa). Un proceso parado no gasta nada, y mientras exista, el `pgrep` de su persistencia lo
# da por vivo y no lanza otro.
_HOLD_KINDS = set(kinds.tagged("hold"))
_STRONG_HARM = ("static analysis flagged it", "its file was deleted while it runs",
                "started by a network service (webshell pattern)", "comes from a session the baseline does not know")
# Lo que es daño SIN mirar lo normal de este servidor (rc7, minuto cero): «una sesión que la base no conoce» depende de
# la base, y mientras se aprende diría eso de cualquier programa del administrador.
_UNIVERSAL_HARM = _STRONG_HARM[:3]
# Lo que se contiene solo aunque Arx no tenga `--enforce` (doctrina de rc7, decisión de Mauricio: «en casos de
# vulneración confirmada debe actuar sin aprobación humana»): no depende de lo aprendido y no deja dudas. Lo anómalo
# (un puerto, un ejecutable o un destino nuevos sin daño) sigue esperando a `--enforce`.
# 0.1.2 · cobertura-kernel (revisión 0.1.2, anexo 06): lo que se contiene, solo cuando es crítico (lo alto es una
# sesión de administración o algo que espera a tu palabra)
KERNEL_COVER_CONTAIN = kinds.tagged("kernel_cover")
UNEQUIVOCAL_KINDS = kinds.tagged("unequivocal")


def unequivocal(finding: dict) -> bool:
    """¿Es esto un ataque sin necesidad de saber qué es normal aquí? Entonces se contiene aunque no haya `--enforce` (y
    también mientras Arx aprende)."""
    kind, sev = finding.get("kind"), finding.get("sev")
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    if kind in UNEQUIVOCAL_KINDS:
        return True
    if kind in ("reverse_shell", "fileless_exec", "attack_tool"):
        return sev in ("high", "crit")
    if kind in KERNEL_COVER_CONTAIN:   # 0.1.2 · cobertura-kernel: crítico es sin justificación posible (escalada sin
        return sev == "crit"           # razón, la memoria de sshd, el agente de otro, un disco montado, un borrado masivo)
    if kind == "cryptominer":
        return not t.get("heuristic")   # por su nombre o su línea de órdenes; la CPU sola es una sospecha
    if kind in ("executables", "processes", "unexpected_exec"):
        universal = {tr(x) for x in _UNIVERSAL_HARM} | set(_UNIVERSAL_HARM)
        return sev in ("high", "crit") and any(h in universal for h in finding.get("harm") or [])
    return False


def _suspended_text(finding: dict, revert: dict, n: int) -> str:
    if _hold_worthy(finding, revert):   # con señales claras de daño no se reanuda solo: no prometer un SIGCONT
        return tr("process suspended ({n} pid): with clear signs of harm it stays suspended until someone decides "
                  "(arx undo releases it)", n=n)
    return tr("process suspended ({n} pid): automatic SIGCONT on expiry ({m} min)", n=n, m=_base.DEFAULT_TTL_MIN)


def _hold_worthy(finding: dict, revert: dict) -> bool:
    """¿Esta suspensión se retiene al caducar? Solo un SIGSTOP de procesos concretos, y solo con señales fuertes."""
    if not isinstance(revert, dict) or revert.get("tool") != "sigstop":
        return False
    kind = finding.get("kind")
    if kind in _HOLD_KINDS:
        return not (finding.get("target") or {}).get("heuristic") and finding.get("sev") in ("high", "crit")
    if kind in ("executables", "processes"):
        harm = [str(h) for h in finding.get("harm") or []]
        strong = {tr(x) for x in _STRONG_HARM} | set(_STRONG_HARM)
        place = {tr("runs from a temporary directory"), tr("hidden path"), "runs from a temporary directory",
                 "hidden path"}
        return any(h in strong for h in harm) and (any(h in place for h in harm) or len(harm) >= 2)
    return False


def _intend_block(finding: dict, revert: dict) -> str | None:
    """R-N6 (0.1.2): lo que sobrevive a un reinicio sin caducar solo (una cuenta bloqueada) se anota en disco ANTES de
    hacerlo, y de forma estricta: si el disco no lo admite, no se hace. Así nunca queda una cuenta cerrada sin que Arx
    sepa cómo abrirla (la capa en memoria y su copia en /run mueren con un reinicio; el bloqueo de la cuenta, no).
    Devuelve la marca de la intención, que register_block(replaces=…) sustituye por el bloqueo hecho; None si no cupo.
    Desde 03-H8 es un caso de `_write_intent` (sin plazo: la cuenta espera a una persona)."""
    return intents._write_intent(finding, revert, None, None, None)


def register_block(finding: dict, revert: dict, ttl_min: int | None = _base.DEFAULT_TTL_MIN, now=None,
                   decision: str | None = None, group: str | None = None, replaces: str | None = None) -> None:
    """`decision`="pending": un bloqueo sin plazo que espera a una persona (mantener, permanente, levantar); `group`
    junta los de una misma intrusión para decidirlos de una vez (botones del aviso). `replaces`: la intención anotada
    antes de actuar (_intend_block), que este registro sustituye."""
    now = now or _decision_now() or _base._now()
    rec = _block_record(finding, revert, ttl_min, now, decision, group)
    with config.locked():   # 03-H7: leer y escribir dentro, o un `arx unblock` a la vez se lo come
        blocks = _load_blocks()
        if replaces:
            blocks = [b for b in blocks if b.get("intent") != replaces]
        blocks.append(rec)
        _save_blocks(blocks)
    if replaces:
        intents._drop_intent(replaces)   # la intención es un fichero suelto (revisión E/F)
    if (st := intents._stopped_of(revert)):
        intents.drop_stop_intents(st)    # lo que un vigía paró en caliente ya está registrado


def _obs_for(dt) -> dict | None:
    """La marca de tiempo observado de una hora de pared `dt` (04-M7: el plazo, además, en tiempo observado)."""
    if dt is None:
        return None
    t = dt.timestamp() if isinstance(dt, datetime) else float(dt)
    try:
        return obstime.mark_at(t)
    except Exception as _err:  # noqa: BLE001 - sin tiempo observado, la pared de siempre
        vitals.swallowed("response._obs_for", _err)
        return None


def _block_record(finding: dict, revert: dict, ttl_min: int | None, now, decision: str | None,
                  group: str | None) -> dict:
    rec = _block_record_wall(finding, revert, ttl_min, now, decision, group)
    for k, mk in (("expires_at", "exp_o"), ("native_until", "nat_o")):
        if rec.get(k) and (m := _obs_for(_base._parse_dt(rec[k]))) is not None:
            rec[mk] = m
    return rec


def _block_record_wall(finding: dict, revert: dict, ttl_min: int | None, now, decision: str | None,
                       group: str | None) -> dict:
    return (
        {
            **({"decision": decision} if decision in _base.BLOCK_DECISIONS else {}),
            **({"group": str(group)[:80]} if group else {}),
            "fp": fingerprint(finding),
            **({"bfp": h} if (h := _bfp(finding)) else {}),
            **({"kind": finding["kind"]} if finding.get("kind") else {}),
            **({"sev": finding["sev"]} if finding.get("sev") else {}),
            "detail": finding.get("detail"),
            "revert": revert,
            **({"hold": True, "fp_key": finding.get("fp_key")} if _hold_worthy(finding, revert) else {}),
            **({"origin_of": finding["origin_of"]} if finding.get("origin_of") else {}),
            # la causa viaja con el bloqueo: levantarlo no depende de que su hallazgo siga en findings.json (piloto B)
            **({"cause": {"set": finding["set"], "item": str(finding["item"])}}
               if finding.get("set") and finding.get("item") is not None else {}),
            "applied_at": _base._iso(now),
            "expires_at": None if ttl_min is None else _base._iso(now + timedelta(minutes=ttl_min)),
            # 03-H5: hasta cuándo lo guarda el kernel por su cuenta (Arx lo renueva mientras siga vigente)
            **({"native_until": _base._iso(now + timedelta(minutes=_base.LONG_NATIVE_MIN))}
               if ttl_min is None and intents._tool_of(revert) in nft._NFT_ELEMENT
               and revert.get("tool") != "nft_flood" else {}),
        }
    )


_LEGACY_REVERT = re.compile(r"^ufw delete deny (\d{1,5})/(tcp|udp)$")


_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.(?:scope|service|slice)$")
THROTTLE_QUOTA = "20%"   # lo que le queda al origen de una inundación: lento, pero sigue funcionando
THROTTLE_TTL_MIN = 30


def _revert_argv(revert) -> list[str] | None:
    """Comando de reversión validado. Solo formas conocidas: nunca se ejecuta texto libre."""
    if isinstance(revert, dict) and revert.get("tool") == "cpuquota":
        unit = str(revert.get("unit") or "")
        return ["systemctl", "set-property", "--runtime", unit, "CPUQuota="] if _UNIT_NAME_RE.match(unit) else None
    if isinstance(revert, dict) and revert.get("tool") == "ufw":
        port, proto = revert.get("port"), revert.get("proto")
        if isinstance(port, int) and 0 < port < 65536 and proto in ("tcp", "udp"):
            return ["ufw", "delete", "deny", f"{port}/{proto}"]
        return None
    if intents._tool_of(revert) in nft._NFT_ELEMENT:
        # 03-H13: el mismo elemento que se puso, de la misma función estricta (sin texto libre ni zona IPv6)
        try:
            name, element = nft._element_of(revert)
        except ValueError:
            return None
        return ["nft", "delete", "element", "inet", "arx", name, f"{{ {element} }}"]
    if isinstance(revert, dict) and revert.get("tool") == "ufw_ip":
        try:
            ip = nft._ip_of(revert)
        except ValueError:
            return None
        return ["ufw", "delete", "deny", "from", str(ip)]
    if isinstance(revert, dict) and revert.get("tool") == "nft_exfil":
        h = revert.get("handle")
        return ["nft", "delete", "rule", "inet", "arx", "exfil", "handle", str(h)] \
            if isinstance(h, int) and h > 0 else None
    if isinstance(revert, str):  # formato antiguo (texto): solo si encaja exactamente
        m = _LEGACY_REVERT.match(revert)
        if m:
            return ["ufw", "delete", "deny", f"{m.group(1)}/{m.group(2)}"]
    return None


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
    strong = {tr(x) for x in _STRONG_HARM} | set(_STRONG_HARM)
    return any(str(h) in strong for h in finding.get("harm") or [])


def _packaged(exe: str) -> bool:
    """¿Lo trae un paquete instalado? (Ante la duda, sí: no suspender lo que podría ser del sistema.)"""
    try:
        from arx.modules import provenance
        return provenance.package_of(exe) is not None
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
    if not shutil.which("ufw"):
        return None
    try:
        out = runcmd.run(["ufw", "status"], capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return None
    mine = rv.get("comment") is not None   # revisión N1: un registro nuevo solo cuenta su regla, la del comentario «arx»

    def ours(ln: str) -> bool:
        return not mine or re.search(rf"#\s*{re.escape(UFW_COMMENT)}\s*$", ln) is not None
    if rv.get("tool") == "ufw_ip":
        try:
            ip = str(nft._strict_ip(rv.get("ip")))
        except ValueError:
            return False
        return any("DENY" in ln and re.search(rf"(?:^|\s){re.escape(ip)}(?:\s|$)", ln) and ours(ln)
                   for ln in out.splitlines())
    port, proto = rv.get("port"), rv.get("proto")
    return any("DENY" in ln and ln.split()[0] == f"{port}/{proto}" and ours(ln) for ln in out.splitlines() if ln.split())


def _apply_revert(revert) -> str | None:
    """Ejecuta una reversión y la describe. Solo formas conocidas: nunca texto libre. None si NO se pudo deshacer:
    sigue en vigor y se dice (antes se daba por levantado aunque la orden fallara, y el registro y el núcleo
    dejaban de coincidir). Lo que ya no estaba (caducó, un flush) cuenta como deshecho."""
    if isinstance(revert, dict) and revert.get("tool") == "nft_exfil":
        return _revert_exfil(revert)
    argv = _revert_argv(revert)
    if argv and isinstance(revert, dict) and revert.get("tool") in ("ufw", "ufw_ip"):
        # revisión 7d y N1: las reglas de Arx llevan el comentario «arx». Un registro nuevo (que lo dice) se quita SOLO
        # con el comentario: sin él, `ufw delete` quitaría también la regla igual del administrador. Uno de una versión
        # anterior (sin comentario) se quita como se puso. ufw sale con 0 y «Could not delete non-existent rule» si no
        # estaba: eso es «ya no está», no «quitada».
        if revert.get("comment") is not None:
            if revert.get("comment") != UFW_COMMENT:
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
    if argv:
        try:
            r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None   # la herramienta no responde: sigue en vigor
        if getattr(r, "returncode", 0) != 0 and not _GONE_RE.search(getattr(r, "stderr", "") or ""):
            return None
        return " ".join(argv)
    if isinstance(revert, dict) and revert.get("tool") == "sigstop":
        pids, exe = revert.get("pids"), revert.get("exe")
        if not (isinstance(exe, str) and exe.startswith("/") and isinstance(pids, list)
                and all(isinstance(p, int) and p > 1 for p in pids)):
            return None
        births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
        confinement._brake_thaw(pids)   # primero fuera del freno del núcleo (lo confirma el gate), después SIGCONT
        # 03-H10: fuera del congelador y de vuelta a su cgroup de origen (o terminado, si ese ya no existe)
        ended = freezer._release_cells(revert) if revert.get("frozen") else set()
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
    if isinstance(revert, dict) and revert.get("tool") == "confine":
        return confinement._release_confinement(revert)
    if isinstance(revert, dict) and revert.get("tool") == "ctr_freeze":
        cg = str(revert.get("cgroup") or "")
        return (tr("container {cid} thawed", cid=str(revert.get("cid") or "?")[:12])
                if freezer._freeze_container(cg, False) else None)
    if isinstance(revert, dict) and revert.get("tool") == "pkg_rollback":   # C1: deshacer una actualización
        from arx.modules import vulns
        return vulns.rollback(revert)
    if isinstance(revert, dict) and revert.get("tool") == "usermod":
        import pwd

        user, uid = revert.get("user"), revert.get("uid")
        expire = str(revert.get("expire") or "")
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
        if not revert.get("was_locked"):
            argv.insert(1, "-U")
        try:
            note_own_write(shutil.which("usermod") or "usermod")
            r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return tr("could not restore account '{user}': usermod did not respond", user=user)
        if r.returncode != 0:
            return tr("could not restore account '{user}' ({v})",
                      user=user, v=r.stderr.strip()[:60])
        if revert.get("samba") and not accounts_lock._samba_enable(user):
            return tr("account '{user}' restored, but its Samba access could not be enabled again: smbpasswd -e "
                      "{user}", user=user)
        return tr("{argv} (previous account state restored)", argv=' '.join(argv)) + \
            (tr(" · Samba access enabled again") if revert.get("samba") else "")
    return None


# Lo que Arx escribe en los ficheros de identidad al contener o al deshacer (usermod, restaurar /etc/shadow del vault)
# también lo ve auditd: salía como cuatro «auditd · identity» altos tras cada cuenta contenida (lab B2). Cada
# escritura propia se anota antes (quién: el pid de Arx que lanza la herramienta, o que escribe él mismo) y el lector de
# auditd la reconoce por su ppid/pid, su programa y su hora. Nadie fuera de Arx puede tener a Arx de padre.
OWN_WRITES = "own-identity-writes.json"
OWN_WRITES_TTL_S = 900
OWN_WRITE_WINDOW_S = 120


def note_own_write(tool: str, self_write: bool = False, at: float | None = None) -> None:
    """Antes de que Arx escriba un fichero de identidad: `tool` lanzado por este proceso (o, con `self_write`, este
    mismo proceso escribiendo)."""
    at = time.time() if at is None else at
    path = config.state_dir() / OWN_WRITES
    with config.locked("own-writes"):
        items = config.read_json(path, [])
        items = [e for e in items if isinstance(e, dict) and at - float(e.get("at") or 0) < OWN_WRITES_TTL_S] \
            if isinstance(items, list) else []
        items.append({("pid" if self_write else "ppid"): os.getpid(), "tool": os.path.basename(tool), "at": at})
        config.write_json(path, items[-64:], soft=True)


def own_write(pid, ppid, exe, at) -> bool:
    """¿Es este evento de auditd una escritura que Arx anotó como suya?"""
    try:
        pid, ppid, at = int(pid), int(ppid), float(at)
    except (TypeError, ValueError):
        return False
    items = config.read_json(config.state_dir() / OWN_WRITES, [])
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


def _is_account_lock(block: dict) -> bool:
    revert = block.get("revert")
    return isinstance(revert, dict) and revert.get("tool") == "usermod"


def _holds_until_human(block: dict) -> bool:
    """No caduca: lo levanta una persona, nunca el reloj. Un bloqueo de cuenta (`arx unlock`), un
    confinamiento (`arx accept`): este no para el programa, así que no hay prisa por soltarlo. Y lo que una
    intrusión confirmada dejó bloqueado sin plazo (su C2, su origen): a los 7 días volverían (decisión de Mauricio,
    2026-12-10), así que espera a que alguien lo mantenga, lo haga permanente o lo levante.
    Se decide por el tipo y no por la fecha: la v0.0.2 registró los de cuenta con caducidad."""
    revert = block.get("revert")
    return (_is_account_lock(block) or (isinstance(revert, dict) and revert.get("tool") == "confine")
            or block.get("decision") in _base.BLOCK_DECISIONS)


def _until(block: dict) -> str:
    if _holds_until_human(block) or (block.get("held_at") and not block.get("expires_at")):
        return tr("until you decide")
    return tr("until {v} UTC", v=str(block.get('expires_at'))[11:16])


# ── saltos del reloj de pared (revisión 0.1.2, 04-M7; revisión independiente B, A, C, R y 7c) ───────────────────
# Los plazos de Arx que deben sobrevivir a un reinicio (cuándo vence un bloqueo, cuándo renovar el plazo largo en el
# kernel, la hora del freno, de la reincidencia y lo visto de cada hallazgo) se guardan con la hora de PARED (la leen la
# CLI y las pruebas) y además con una marca de TIEMPO OBSERVADO (`arx.obstime`: CLOCK_BOOTTIME acumulado entre
# arranques; no la mueve ningún salto de la pared). En cada vuelta del guardián, `note_clock` vuelve a calcular la pared
# de cada plazo desde su marca y la reescribe si se ha ido (idempotente: da igual el tamaño del salto, si llega troceado
# o si dos procesos lo hacen a la vez). Así:
#   · NTP adelanta dos días: los bloqueos no vencen todos a la vez; atrás: no duran de más;
#   · arrancar sin RTC (la pared meses atrás) y sincronizar después: lo de antes del reinicio sigue con lo que le quedaba
#     de tiempo observado, y lo creado con el reloj mal se corrige al sincronizar (no se «desplaza todo»);
#   · tras un reinicio el plazo continúa desde lo observado antes (el tiempo apagado no cuenta: un bloqueo dura lo
#     decidido de tiempo encendido; a favor de la contención).
# Un plazo de antes de este mecanismo (sin marca) se ancla solo con el reloj sincronizado y por encima del suelo
# (obstime.trustworthy_wall). Si la pared se va más de 5 min de lo observado (acumulado en el arranque), se dice
# (`clock_jump`). Lo que vive en memoria de un proceso va por el monotónico.
REANCHOR_TOLERANCE_S = 2.0


def _implied(m, n, wall: float) -> float | None:
    """La pared que corresponde ahora a la marca `m` (n = obstime.now()), o None si no es de esta época."""
    if not isinstance(m, dict) or n is None or m.get("e") != n[0] or not isinstance(m.get("o"), (int, float)):
        return None
    return wall - (n[1] - float(m["o"]))


def _reanchor_iso(e: dict, key: str, mkey: str, n, wall: float, trust: bool) -> bool:
    """Reescribe `e[key]` (ISO) desde su marca `e[mkey]`; sin marca de esta época, la crea si la pared es de fiar."""
    cur = _base._parse_dt(e.get(key))
    if cur is None:
        return False
    implied = _implied(e.get(mkey), n, wall)
    if implied is None:
        if trust and n is not None:
            e[mkey] = {"e": n[0], "o": round(n[1] + (cur.timestamp() - wall), 3)}
            return True
        return False
    if abs(implied - cur.timestamp()) <= REANCHOR_TOLERANCE_S:
        return False
    e[key] = _base._iso(datetime.fromtimestamp(implied, timezone.utc))
    return True


_clock_noted = [None]   # monotónico de la última vez que este proceso reancló


def note_clock(wall: float | None = None) -> float | None:
    """En cada vuelta del guardián: reancla los plazos persistidos a su tiempo observado. Devuelve el desvío de la pared
    que se dijo (`clock_jump`), o None."""
    _clock_noted[0] = time.monotonic()
    w = obstime.wall_now() if wall is None else wall
    info = obstime.observe(w)
    n = obstime.now()
    if n is None:
        return None
    trust = obstime.trustworthy_wall(w)
    with config.locked():   # revisión C: dentro del cerrojo (y además es idempotente)
        blocks = _load_blocks()
        changed = False
        for b in blocks if isinstance(blocks, list) else []:
            if isinstance(b, dict):
                changed |= _reanchor_iso(b, "expires_at", "exp_o", n, w, trust)
                changed |= _reanchor_iso(b, "native_until", "nat_o", n, w, trust)
        if changed:
            _save_blocks(blocks)
        for budget in ("", *sorted(set(OWN_BUDGET.values()))):
            entries = config.read_json(_actions_path(budget), []) or []
            moved = False
            out = []
            for e in entries if isinstance(entries, list) else []:
                e = dict(e) if isinstance(e, dict) else {"at": e, "cls": "other", "origin": ""}
                moved |= _reanchor_iso(e, "at", "o", n, w, trust)
                out.append(e)
            if moved:
                config.write_json(_actions_path(budget), out, soft=True)
        st = config.read_json(netmem._strikes_path(), {}) or {}
        moved = False
        for part in ("ip", "net"):
            for v in (st.get(part) or {}).values() if isinstance(st, dict) else ():
                if not isinstance(v, dict) or not isinstance(v.get("last"), (int, float)):
                    continue
                implied = _implied(v.get("lo"), n, w)
                if implied is None:
                    if trust:
                        v["lo"] = {"e": n[0], "o": round(n[1] + (float(v["last"]) - w), 3)}
                        moved = True
                elif abs(implied - float(v["last"])) > REANCHOR_TOLERANCE_S:
                    v["last"] = implied
                    moved = True
        if moved:
            config.write_json(netmem._strikes_path(), st, soft=True)
        fst = _read_findings()
        moved = False
        for fp, e in list(fst.items()):
            if not isinstance(e, dict):
                continue
            e2 = dict(e)
            c = _reanchor_iso(e2, "last_seen", "seen_o", n, w, trust)
            c |= _reanchor_iso(e2, "gone_at", "gone_o", n, w, trust)
            if c:
                fst[fp] = e2
                moved = True
        if moved:
            _save_findings(fst)
    if info.get("drift"):
        _base.record({"kind": "clock_jump", "sev": "med", "seconds": round(info["drift"]),
                "detail": tr("the system clock jumped by {s} s (NTP or a restored virtual machine): Arx moved its "
                             "time limits by the same amount, so no block ends early or lasts longer than "
                             "decided", s=round(info["drift"]))})
    return info.get("drift")


def expire_blocks(now=None) -> list[dict]:
    """Revierte los bloqueos Tier 1 vencidos. En Linux+root ejecuta el revert real.

    Revisión 0.1.2, 03-H15: bajo el cerrojo del estado solo se decide y se guarda; las reversiones (nft, ufw, usermod,
    SIGCONT y, la de una actualización, `apt-get`/`dnf` con hasta 1800 s) van después, fuera: con el cerrojo tomado,
    `arx unblock`, Telegram y el propio barrido esperaban media hora a que terminara un paquete. Justo antes de cada una
    se vuelve a mirar si otro bloqueo vigente comparte el elemento (pudo llegar mientras)."""
    now = now or _base._now()
    held: list[dict] = []
    resumed: list[tuple[dict, list[int]]] = []
    with config.locked():
        keep, expired = [], []
        for b in _load_blocks():
            exp = _base._parse_dt(b.get("expires_at"))
            if exp and exp <= now and not _holds_until_human(b) and b.get("hold") and _still_held(b):
                b["expires_at"], b["held_at"] = None, _base._iso(now)   # retenido: ya no caduca, decide una persona
                b.pop("exp_o", None)
                keep.append(b)
                held.append(b)
                continue
            if exp and exp <= now and not _holds_until_human(b):
                expired.append(b)   # su reversión, abajo: si otro bloqueo vigente comparte el elemento, no se toca
            elif b.get("held_at") and not exp and not (alive := _held_alive(b)):
                # lo retenido ya no existe (lo terminó una decisión, la contención de una intrusión o un reinicio):
                # no queda nada que soltar; si vuelve, nace otra vez y se juzga de nuevo
                _base.record({"kind": "hold_ended", "detail": b.get("detail")})
                for cell in (b.get("revert") or {}).get("frozen") or []:
                    freezer._drop_cell(cell)   # su celda de retención, vacía ya
                expired.append(b)
            elif b.get("held_at") and not exp and not any(h for _p, h in alive):
                # alguien con la misma cuenta lo reanudó (kill -CONT) y no estaba en el congelador: se vuelve a parar
                # (y a congelar) abajo, fuera del cerrojo
                resumed.append((b, [p for p, _h in alive]))
                keep.append(b)
            else:
                keep.append(b)
        if expired or held:
            _save_blocks(keep)
        if expired:
            st = load_findings()
            for b in expired:  # si reaparece, ya no se re-bloquea: escala al humano
                if b.get("fp") in st:
                    st[b["fp"]]["blocked_before"] = True
            _save_findings(st)
    for b in expired:
        if "held_at" in b and not b.get("expires_at"):
            continue   # lo retenido que ya no existe: no hay reversión que hacer
        with config.locked():   # la misma IP con un bloqueo más largo (reincidente, intrusión), quizá recién puesto
            shared = repr(b.get("revert")) in {repr(x.get("revert")) for x in _load_blocks()}
        done = _apply_revert(b.get("revert")) if _base._is_linux_root() and not shared else None
        _base.record({"kind": "block_expired", "detail": b.get("detail"), "reverted": done,
                **({"kept_by": "a longer block of the same element"} if shared else {})})
    for b, alive in resumed:
        rv = b.get("revert") or {}
        births = rv.get("births") or {}
        n = sum(_base._signal(p, signal.SIGSTOP, **({"birth": births[str(p)]} if str(p) in births
                                              else {"exe": str(rv.get("exe") or "")}))
                for p in alive)
        froze = _freeze_again(b)
        _base.record({"kind": "hold_reapplied", "sev": "high", "detail": b.get("detail"),
                "result": tr("someone resumed a held process: suspended again ({n} pid)", n=n)
                + (tr(" · frozen in its cgroup: a kill -CONT does not resume it") if froze else "")})
    for b in held:
        if not (b.get("revert") or {}).get("frozen"):
            _freeze_again(b)   # retenido por una versión anterior (solo SIGSTOP): al congelador
        _hold_pending(b)
    return expired


def _freeze_again(block: dict) -> bool:
    """Lo retenido de `block`, al congelador; si entra, se guarda en su registro (03-H10)."""
    rv = dict(block.get("revert") or {})
    if rv.get("tool") != "sigstop" or not freezer._freeze_held(rv):
        return False
    with config.locked():
        blocks = _load_blocks()
        for x in blocks:
            if x.get("fp") == block.get("fp") and x.get("revert") == block.get("revert"):
                x["revert"] = rv
        _save_blocks(blocks)
    block["revert"] = rv
    return True


def _held_alive(block: dict) -> list[tuple[int, bool]]:
    """(pid, ¿sigue retenido?) de los procesos de esta suspensión que siguen vivos (los mismos: por su nacimiento).
    Retenido: parado por SIGSTOP o en su cgroup de Arx congelado (03-H10).

    Verificación final (N2): un zombi sin hilos vivos ya terminó. Antes contaba como vivo y no retenido: tras
    «terminar» (o el OOM) con un padre que no lo recoge, cada barrido avisaba de que «alguien lo reanudó», abría una
    celda nueva para nada y la suya, vacía, nunca se quitaba (hold_ended no llegaba)."""
    from arx.modules import execwatch
    revert = block.get("revert") or {}
    births = revert.get("births") or {}
    out = []
    for pid in revert.get("pids") or []:
        if not isinstance(pid, int) or pid <= 1:
            continue
        st = execwatch._stat(pid)
        if not st or (str(pid) in births and st[1] != births[str(pid)]) or not freezer._live_tasks(pid):
            continue
        out.append((pid, freezer._pid_held(pid, revert)))
    return out


def _still_held(block: dict) -> bool:
    """¿Sigue ahí, retenido, alguno de los procesos de esta suspensión (el mismo: por su nacimiento)?"""
    return any(held for _pid, held in _held_alive(block))


def _hold_pending(block: dict) -> None:
    """Lo retenido se dice y queda pendiente la decisión de terminarlo (con su programa como evidencia). Con sus pids y
    su nacimiento: «terminarlo» es terminar ESOS procesos, nunca todos los de ese programa (03-H12)."""
    revert = block.get("revert") or {}
    births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
    finding = {"kind": "processes", "sev": block.get("sev") or "high", "detail": block.get("detail"),
               "fp_key": block.get("fp_key") or f"held|{block.get('fp')}",
               "target": {"exe": revert.get("exe"), "pids": revert.get("pids") or [],
                          **({"births": births} if births else {})}}
    pid = _add_pending(finding, {"action": tr("it is still there and still suspended: end it and keep its "
                                              "program as evidence")})
    _base.record({"kind": "block_held", "sev": block.get("sev"), "detail": block.get("detail"), "pending_id": pid,
            "result": tr("kept suspended: it does not resume on its own. Release it with  arx undo  or end it "
                         "with  arx authorize {pid}", pid=pid)})


def _lock_of(finding: dict) -> dict | None:
    """El bloqueo vigente de la cuenta de este hallazgo, aunque venga de otro origen."""
    if finding.get("kind") != "login_users":
        return None
    user = str((finding.get("target") or {}).get("user") or "").partition("@")[0]
    return next((b for b in _load_blocks() if _is_account_lock(b) and b["revert"].get("user") == user), None)


def active_blocks(now=None) -> list[dict]:
    """Los bloqueos temporales vigentes (IP, puerto): lo que `arx unblock` puede levantar ya.
    Los que no caducan solos (cuenta, confinamiento) van por unlock/accept, no por aquí."""
    now = now or _base._now()
    return [b for b in _load_blocks() if not _holds_until_human(b)
            and not ((exp := _base._parse_dt(b.get("expires_at"))) and exp <= now)]


def blocks_in_force(now=None) -> list[dict]:
    """Todo bloqueo de red o proceso vigente: los temporales sin caducar y los que esperan o tienen una decisión (el C2
    y el origen de una intrusión, sin plazo). Sin cuentas ni confinamientos. Lo que cuentan las métricas y lo que
    reparten los indicadores; `active_blocks` es solo lo que `arx unblock` levanta."""
    now = now or _base._now()
    return [b for b in _load_blocks() if (not _holds_until_human(b) or b.get("decision") in _base.BLOCK_DECISIONS)
            and not ((exp := _base._parse_dt(b.get("expires_at"))) and exp <= now)]


def _liftable(block: dict) -> bool:
    """Lo que `unblock`/`arx undo` levanta: todo bloqueo, también los que esperan una decisión (C2 y origen de una
    intrusión). Una cuenta bloqueada (`arx unlock`) y un confinamiento (`arx accept`) tienen su propio camino."""
    return not _holds_until_human(block) or block.get("decision") in _base.BLOCK_DECISIONS


# ── decisiones sobre lo que una intrusión dejó bloqueado sin plazo (rc7) ─────────────────────────────────────────
DECISION_REMIND_S = 7 * 24 * 3600


def _permanent_path():
    return config.state_dir() / "blocks-permanent.json"


def _permanent() -> list[dict]:
    data = config.read_json(_permanent_path(), [])
    return [e for e in data if isinstance(e, dict) and isinstance(e.get("revert"), dict)] if isinstance(data, list) \
        else []


def _add_permanent(blocks: list[dict]) -> None:
    keep = _permanent()
    have = {repr(e["revert"]) for e in keep}
    for b in blocks:
        if isinstance(b.get("revert"), dict) and repr(b["revert"]) not in have:
            keep.append({k: b.get(k) for k in ("fp", "kind", "sev", "detail", "revert", "group", "decided_by",
                                               "decided_at") if b.get(k) is not None})
            have.add(repr(b["revert"]))
    config.write_json(_permanent_path(), keep)


def _drop_permanent(blocks: list[dict]) -> None:
    gone = {repr(b.get("revert")) for b in blocks}
    keep = _permanent()
    left = [e for e in keep if repr(e["revert"]) not in gone]
    if len(left) != len(keep):
        config.write_json(_permanent_path(), left)


def ensure_permanent(now=None) -> int:
    """Lo que alguien hizo permanente vuelve al registro si se perdió (estado borrado o reconstruido): el kernel lo
    repone después con todo lo demás. Devuelve cuántos se recuperaron."""
    perm = _permanent()
    if not perm:
        return 0
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        have = {repr(b.get("revert")) for b in blocks}
        back = [e for e in perm if repr(e["revert"]) not in have]
        for e in back:
            blocks.append({**{k: v for k, v in e.items() if k != "exp_o"}, "decision": "permanent",
                           "applied_at": _base._iso(now), "expires_at": None,
                           "restored_from": "permanent"})
        if back:
            _save_blocks(blocks)
    return len(back)


_upgraded = [False]
_C2_USER = re.compile(r"\b(?:on|en) ([a-z_][a-z0-9_.-]{0,31}\$?): [0-9a-fA-F.:\[\]]+:\d+$")


def upgrade_blocks(now=None) -> dict:
    """Lo que una versión anterior dejó registrado con otras reglas, a las de ahora (una vez por arranque):
    · el C2 de una intrusión confirmada que rc5/rc6 cortaron 7 días pasa a sin plazo, esperando tu decisión (en
      pruebas: el corte de su C2 caducaba el 17-dic y el bot volvería a llamar);
    · el origen de una intrusión cuya cuenta sigue bloqueada, igual;
    · los Tier 2 pendientes de orígenes de red («reapareció tras caducar el bloqueo») se retiran: ahora quien vuelve se
      bloquea solo y más tiempo, así que esperar tu palabra ya no tiene sentido.
    Devuelve {"c2": n, "origins": n, "pending": n}."""
    out = {"c2": 0, "origins": 0, "pending": 0}
    if _upgraded[0]:
        return out
    _upgraded[0] = True
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        locked = {b["revert"].get("user") for b in blocks if _is_account_lock(b)}
        changed = []
        for b in blocks:
            rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
            exp = _base._parse_dt(b.get("expires_at"))
            if b.get("decision") in _base.BLOCK_DECISIONS or not exp or exp <= now or b.get("intent"):
                continue
            if rv.get("tool") == "nft_c2" and b.get("kind") == "c2_contact":
                m = _C2_USER.search(str(b.get("detail") or ""))   # rc6 no guardaba la cuenta: va en el detalle
                user = m.group(1) if m else ""
                b["group"] = b.get("group") or (f"intrusion:{user}" if user else "intrusion")
                out["c2"] += 1
            elif rv.get("tool") in ("nft_ip", "ufw_ip") and b.get("origin_of") in locked:
                b["group"] = b.get("group") or f"intrusion:{b['origin_of']}"
                out["origins"] += 1
            else:
                continue
            b["decision"], b["expires_at"], b["made_indefinite_at"] = "pending", None, _base._iso(now)
            b.pop("exp_o", None)
            b["native_until"] = _base._iso(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
            b["nat_o"] = _obs_for(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
            changed.append(b)
        if changed:
            _save_blocks(blocks)
    # en el kernel: el elemento con plazo se cambia por uno con el plazo largo que Arx renueva (03-H5), en una sola
    # transacción (nft no cambia el plazo de uno que ya está)
    if changed and _base._is_linux_root() and nft._nft_available() and nft._nft_setup():
        for b in changed:
            try:
                name, element = nft._element_of(b["revert"])
            except (KeyError, ValueError):
                continue
            nft._nft_put(name, element, None)
    for b in changed:
        _base.record({"kind": "block_made_indefinite", "sev": "info", "detail": b.get("detail"), "group": b.get("group")})
    if _base._is_linux_root() and (nft._nft_available() or (shutil.which("ufw") and nft._ufw_active())):   # si aquí se puede bloquear
        stale = drop_pending(lambda p: p.get("kind") in _base.NET_ORIGIN_KINDS,
                             tr("network origins that come back are now blocked again on their own, for longer each "
                                "time"))
        out["pending"] = len(stale)
    return out


def _decidable_matches(ref: str, blocks: list[dict]) -> list[dict]:
    """Los bloqueos con decisión que nombra `ref`: el grupo de una intrusión (`intrusion:<cuenta>`), un prefijo de su
    huella (≥ 6), su IP o «IP:puerto»."""
    ref = str(ref or "").strip()
    if not ref:
        return []
    out = []
    for b in blocks:
        if b.get("decision") not in _base.BLOCK_DECISIONS:
            continue
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        names = {str(b.get("group") or ""), str(rv.get("ip") or "")}
        if rv.get("port") is not None:
            names.add(f"{rv.get('ip')}:{rv.get('port')}")
        if ref in names or (len(ref) >= 6 and str(b.get("fp") or "").startswith(ref)):
            out.append(b)
    return out


def pending_decisions() -> list[dict]:
    """Los bloqueos sin plazo que esperan a que alguien decida, agrupados: [{group, n, details, since}]."""
    groups: dict[str, dict] = {}
    for b in _load_blocks():
        if b.get("decision") != "pending":
            continue
        g = str(b.get("group") or str(b.get("fp") or "")[:10])
        e = groups.setdefault(g, {"group": g, "n": 0, "details": [], "since": b.get("applied_at")})
        e["n"] += 1
        if len(e["details"]) < 5:
            e["details"].append(str(b.get("detail") or ""))
        e["since"] = min(str(e["since"] or ""), str(b.get("applied_at") or "")) or e["since"]
    return sorted(groups.values(), key=lambda e: str(e["since"]))


def decide_blocks(ref: str, decision: str, by: str, now=None) -> tuple[bool, str]:
    """Mantener («kept») o hacer permanente un bloqueo sin plazo (o todos los de una intrusión). Endurece: no pide
    palabra. Levantarlo es `lift_blocks` (afloja: con palabra o código)."""
    if decision not in ("kept", "permanent", "shared"):
        return False, tr("unknown decision")
    now = now or _base._now()
    shared = decision == "shared"   # rc10: permanente y, además, avisado a la red de Arx con su informe
    if shared:
        decision = "permanent"
    with config.locked():
        blocks = _load_blocks()
        hits = _decidable_matches(ref, blocks)
        if not hits:
            return False, tr("no block waiting for a decision matches {q}", q=ref)
        for b in hits:
            b.update(decision=decision, decided_by=str(by)[:60], decided_at=_base._iso(now),
                     **({"shared": True} if shared else {}))
        _save_blocks(blocks)
        if decision == "permanent":
            _add_permanent(hits)
    n_shared = 0
    if shared:   # rc11: a la red por pares (la IA de este host lo revisa y un jurado de otros Arx lo valida)
        from arx.modules import peers
        n_shared = sum(1 for b in hits if peers.consider(b, by))
    what = tr("kept with no time limit") if decision == "kept" else (
        tr("made permanent and handed to the Arx network ({n} report(s) for the AI on this host to review)",
           n=n_shared) if shared and n_shared else
        tr("made permanent; not reported: this host is not in the Arx network or nothing here is reportable "
           "(arx network status)") if shared else tr("made permanent"))
    _base.record({"kind": "block_decision", "sev": "info", "decision": decision, "by": str(by)[:60],
            "detail": tr("{n} block(s) {what}: {d}", n=len(hits), what=what,
                         d="; ".join(str(b.get("detail") or "") for b in hits[:3]))})
    return True, tr("{n} block(s) {what}.", n=len(hits), what=what)


def lift_blocks(ref: str, by: str, now=None) -> tuple[bool, str]:
    """Levantar un bloqueo con decisión (o todos los de una intrusión). Quien llama ya comprobó la palabra o el código."""
    hits = _decidable_matches(ref, _load_blocks())
    if not hits:
        return False, tr("no block waiting for a decision matches {q}", q=ref)
    msgs, ok_all = [], True
    for fp in dict.fromkeys(str(b.get("fp") or "") for b in hits):
        ok, msg = unblock(fp, now, by=str(by)[:60] or "lift")
        ok_all &= ok
        msgs.append(msg)
    return ok_all, " · ".join(msgs)


def remind_decisions(cfg: dict | None = None, now=None) -> dict | None:
    """Una vez por semana, mientras haya bloqueos sin plazo esperando: un aviso con lo que espera y sus botones."""
    pend = pending_decisions()
    if not pend:
        return None
    now = now or _base._now()
    path = config.state_dir() / "block-decisions.json"
    st = config.read_json(path, {}) or {}
    last = _base._parse_dt(st.get("reminded_at")) if isinstance(st, dict) else None
    if last is not None and (now - last).total_seconds() < DECISION_REMIND_S:
        return None
    config.write_json(path, {"reminded_at": _base._iso(now)}, soft=True)
    n = sum(e["n"] for e in pend)
    return {"sev": "med", "kind": "block_decisions",
            "detail": tr("{n} block(s) with no time limit are waiting for your decision (keep, make permanent or "
                         "lift): arx blocks", n=n),
            "why": tr("they stay until someone decides: an attacker's server, cut for a week, would be back after it"),
            "target": {"groups": [e["group"] for e in pend[:10]]},
            "fp_key": f"block_decisions|{now:%Y-%W}"}


def unblock(query: str, now=None, by: str = "unblock", exact: bool = False) -> tuple[bool, str]:
    """Levanta YA un bloqueo temporal por IP exacta o por huella (prefijo, como accept; `exact`: la huella entera,
    como la pide el operador IA, 02-H9).
    Lo decide una persona; si reaparece, ya no se re-bloquea solo: escala al humano (como al expirar)."""
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        try:
            ip = str(ipaddress.ip_address(str(query)))
            hits = [b for b in blocks if _liftable(b)
                    and isinstance(b.get("revert"), dict) and str(b["revert"].get("ip") or "") == ip]
        except ValueError:
            hits = [b for b in blocks if _liftable(b)
                    and (str(b.get("fp") or "") == str(query) if exact
                         else str(b.get("fp") or "").startswith(str(query)))]
        if not hits:
            held = [b for b in blocks if not _liftable(b)
                    and (str(b.get("fp") or "").startswith(str(query))
                         or str((b.get("revert") or {}).get("ip") or "") == str(query))]
            if held:
                return False, tr("that one does not expire on its own: lift it with arx unlock "
                                 "(account) or arx accept (confinement)")
            return False, tr("no block in force matches {q}", q=query)
        if len({b.get("fp") for b in hits}) > 1:
            return False, tr("several blocks match {q}: be more specific", q=query)
        # B85: un hallazgo puede tener varias acciones (el canal C2 y la suspensión de una reverse shell, las dos
        # direcciones de un contenedor aislado): levantarlo es levantarlas todas, no quedarse a medias
        lifted, dones = [], []
        for b in hits:
            done = _apply_revert(b.get("revert")) if _base._is_linux_root() else None
            if _base._is_linux_root() and done is None:
                continue  # su reversión no es válida: sigue en vigor y se dice
            lifted.append(b)
            dones.append(done)
        if not lifted:
            return False, tr("the revert of that block is not valid: it stays in force")
        for b in lifted:
            blocks.remove(b)
        _save_blocks(blocks)
        _drop_permanent(lifted)
        _note_reverted(lifted, by)
        st = load_findings()
        if lifted[0].get("fp") in st:
            st[lifted[0]["fp"]]["blocked_before"] = True
            _save_findings(st)
    b = lifted[0]
    _base.record({"kind": "block_lifted", "detail": b.get("detail"), "by": "operator",
            "reverted": dones[0] if len(dones) == 1 else dones})
    if len(lifted) < len(hits):
        return True, tr("block lifted: {detail} ({n} action(s) could not be reverted and stay in force)",
                        detail=b.get("detail"), n=len(hits) - len(lifted))
    return True, tr("block lifted: {detail}", detail=b.get("detail"))


# ── deshacer (W0, 0.1.0): un solo sitio para todo lo que Arx hizo por su cuenta ─────────────────────────────────
# `arx unblock`, `arx unlock`, `arx accept` (confinamiento) y `arx restore` siguen; `arx undo` los reúne y es lo que
# usarán el botón «Revertir» del operador IA y la consola. Deshacer es aflojar: quien llama comprueba la palabra (o el
# código de un solo uso) antes. Lo deshecho queda anotado como decisión del dueño: si vuelve, se observa y se avisa.
UNDO_KINDS = ("block", "confinement", "account", "quarantine")


def undoable(now=None) -> list[dict]:
    """[{id, kind, detail, since, until, user?, ip?}] de lo vigente que Arx aplicó y se puede deshacer."""
    now = now or _base._now()
    out = []
    seen: dict[str, dict] = {}
    for b in _load_blocks():
        held = _holds_until_human(b)
        exp = _base._parse_dt(b.get("expires_at"))
        if not held and exp and exp <= now:
            continue
        revert = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        kind = "account" if _is_account_lock(b) else "confinement" if revert.get("tool") == "confine" else "block"
        item = {"id": str(b.get("fp") or "")[:10], "kind": kind, "detail": b.get("detail"),
                "since": b.get("applied_at"), "until": None if held else b.get("expires_at")}
        if kind == "block" and b.get("fp") and (prev := seen.get(str(b["fp"]))):
            prev["actions"] += 1  # B85: las acciones de un mismo hallazgo se deshacen juntas
            if revert.get("ip") and not prev.get("ip"):
                prev["ip"] = str(revert["ip"])
            continue
        if kind == "account":
            item["user"] = revert.get("user")
        if revert.get("ip"):
            item["ip"] = str(revert.get("ip"))
        if kind == "block":
            item["actions"] = 1
            if b.get("fp"):
                seen[str(b["fp"])] = item
        out.append(item)
    for q in quarantine.list_quarantine():
        if q.get("copy"):
            continue  # una copia de evidencia no quitó nada: no hay nada que deshacer
        out.append({"id": q["id"], "kind": "quarantine", "detail": q.get("origin"), "since": q.get("at"),
                    "until": None})
    return out


def release_confinement(fp_prefix: str, now=None) -> tuple[bool, str]:
    """Suelta un confinamiento sin enseñárselo a la base (eso es `arx accept`): si vuelve, se observa y se avisa."""
    now = now or _base._now()
    with config.locked():
        blocks = _load_blocks()
        hits = [b for b in blocks if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
                and str(b.get("fp") or "").startswith(fp_prefix)]
        if len(hits) != 1:
            return False, (tr("several confinements match {q}: be more specific", q=fp_prefix) if hits
                           else tr("no confinement matches {q}", q=fp_prefix))
        b = hits[0]
        done = confinement._release_confinement(b["revert"]) if _base._is_linux_root() else None
        blocks.remove(b)
        _save_blocks(blocks)
        _note_reverted([b], "release")
    if b.get("fp"):
        accounts_lock._mark_cleared(b["fp"], now)
    _base.record({"kind": "confinement_lifted", "detail": b.get("detail"), "by": "operator", "reverted": done})
    return True, tr("confinement lifted: {detail}", detail=b.get("detail"))


def undo(ref: str, now=None) -> tuple[bool, str]:
    """Deshace UNA acción por su id (prefijo de huella), id de cuarentena, IP o cuenta."""
    ref = str(ref or "").strip()
    if not ref:
        return False, tr("say what to undo:  arx undo  lists it")
    items = undoable(now)
    exact = [i for i in items if i["id"] == ref or i.get("user") == ref or i.get("ip") == ref]
    hits = exact or [i for i in items if i["kind"] != "quarantine" and i["id"].startswith(ref)]
    if not hits:
        return False, tr("nothing Arx did matches {q}", q=ref)
    if len(hits) > 1:
        return False, tr("several actions match {q}: be more specific", q=ref)
    it = hits[0]
    if it["kind"] == "quarantine":
        done = quarantine.restore_quarantined(it["id"])
        ok = bool(done) and done.startswith(tr("restored"))
        return ok, str(done)
    if it["kind"] == "account":
        done = accounts_lock.unlock_account(it["user"])
        if revert_failed(done):
            return False, tr("{done}. The account stays locked.", done=done)
        if it["id"]:
            _mark_cleared_prefix(it["id"], now)
        return True, tr("account '{user}' unlocked: {done}", user=it["user"], done=done)
    if it["kind"] == "confinement":
        return release_confinement(it["id"], now)
    # por la huella del elemento elegido, no por su IP: la misma IP puede estar bloqueada por otro hallazgo, y
    # `unblock(ip)` se negaría por ambigua (revisión de la fase 1)
    return unblock(it["id"] or it.get("ip"), now, by="undo")


def _mark_cleared_prefix(prefix: str, now=None) -> None:
    for fp in load_findings():
        if isinstance(fp, str) and fp.startswith(prefix):
            accounts_lock._mark_cleared(fp, now)
            return


def _active_block(fp: str, now=None) -> dict | None:
    now = now or _base._now()
    for b in _load_blocks():
        exp = _base._parse_dt(b.get("expires_at"))
        if b.get("fp") == fp and (_holds_until_human(b) or (exp and exp > now)):
            return b
    return None


# ── freno de seguridad ───────────────────────────────────────────────────────
# Frenar el origen de una inundación tiene su propio cupo: si gastara el freno general, un atacante lo agotaría con
# cinco acciones baratas (un oyente, un fichero) y después dejaría ciego a Arx sin que nadie lo frenase.
OWN_BUDGET = {"sensor_loss": "throttle"}
MAX_THROTTLES_PER_HOUR = 5


def _actions_path(budget: str = ""):
    return config.state_dir() / (f"tier1_actions-{budget}.json" if budget else "tier1_actions.json")


def brake_class(finding: dict | None) -> str:
    return _base.BRAKE_CLASS.get((finding or {}).get("kind"), "other")


def brake_origin(finding: dict | None) -> str:
    """Quién provoca la acción, en lo que el atacante no puede multiplicar gratis dentro de un mismo ataque: la IP
    de origen; si no hay, la unidad, el ejecutable o la cuenta; si no, la propia huella del hallazgo."""
    f = finding or {}
    t = f.get("target") or {}
    for key in ("ip", "unit", "exe", "user", "path"):
        if t.get(key):
            return f"{key}:{t[key]}"
    return f"fp:{fingerprint(f)}" if f else ""


def _action_entries(now=None, budget: str = "") -> list[dict]:
    """Acciones de la última hora como {at, cls, origin}. Una entrada antigua (solo la hora) cuenta en «other»."""
    now = now or _base._now()
    cutoff = now - timedelta(hours=1)
    out = []
    for e in config.read_json(_actions_path(budget), []) or []:
        e = e if isinstance(e, dict) else {"at": e, "cls": "other", "origin": ""}
        if (_base._parse_dt(e.get("at")) or cutoff) > cutoff:
            out.append(e)
    return out


def recent_actions(now=None, budget: str = "") -> list[str]:
    return [e.get("at") for e in _action_entries(now, budget)]


def breaker_tripped(now=None, sev: str | None = None, finding: dict | None = None) -> bool:
    """¿Se frena esta acción? Sin hallazgo, solo el techo total (lo que muestran status y Telegram)."""
    entries = _action_entries(now)
    reserve = _base.CRIT_RESERVE if sev == "crit" else 0
    if len(entries) >= _base.MAX_TIER1_PER_HOUR + reserve:
        return True
    if finding is None:
        return False
    cls, origin = brake_class(finding), brake_origin(finding)
    if sum(1 for e in entries if e.get("cls") == cls) >= _base.CLASS_LIMIT.get(cls, _base.CLASS_LIMIT["other"]) + reserve:
        return True
    # El límite por origen acota el daño de un falso positivo en algo LOCAL (una unidad, un programa, una cuenta). A la IP
    # de un atacante no se le aplica: volver a cortarla no añade riesgo, y frenarla dejaba sin contener la cuarta fase
    # de un ataque encadenado desde una sola IP (lab 6b de la 0.1.0: escaneo, fuerza bruta, shell bash, shell python).
    if not origin or origin.startswith("ip:"):
        return False
    return sum(1 for e in entries if e.get("origin") == origin) >= _base.PER_ORIGIN_LIMIT + reserve


def _note_action(now=None, budget: str = "", finding: dict | None = None) -> None:
    now = now or _base._now()
    entry = {"at": _base._iso(now), "cls": brake_class(finding) if finding else "other",
             "origin": brake_origin(finding) if finding else "", **({"o": m} if (m := _obs_for(now)) else {}),
             **({"fp": fingerprint(finding), "by": f"{os.getpid()}:{threading.get_ident()}"} if finding else {})}
    with config.locked():   # 03-H7: el origen de una intrusión (sin cerrojo) y el barrido a la vez se comían acciones
        entries = _action_entries(now, budget)
        # revisión H: la misma huella en el mismo minuto anotada por OTRO actor (otro proceso u otro hilo: el de exec y
        # el barrido) es la misma acción vista dos veces; el mismo actor repitiendo es otra acción
        if entry.get("fp") and any(e.get("fp") == entry["fp"] and str(e.get("at"))[:16] == entry["at"][:16]
                                   and e.get("by") and e.get("by") != entry["by"] for e in entries):
            return
        config.write_json(_actions_path(budget), entries + [entry], soft=True)


def undecide_blocks(ref: str) -> tuple[bool, str]:
    """Deshace «mantener» o «permanente» de un bloqueo con decisión: sigue bloqueado y vuelve a esperar una decisión.
    Lo permanente deja de serlo (sale de la lista que lo repone)."""
    with config.locked():
        blocks = _load_blocks()
        hits = [b for b in _decidable_matches(ref, blocks) if b.get("decision") in ("kept", "permanent")]
        if not hits:
            return False, tr("no decided block matches {q}", q=ref)
        if any(b.get("decision") == "permanent" for b in hits):
            _drop_permanent([b for b in hits if b.get("decision") == "permanent"])
        for b in hits:
            b["decision"] = "pending"
            for k in ("decided_by", "decided_at", "shared"):
                b.pop(k, None)
        _save_blocks(blocks)
    return True, tr("{n} block(s) still in force and waiting for your decision again", n=len(hits))


def restore_pending(item: dict) -> bool:
    """Vuelve a poner un pendiente de nivel 2 que se había cerrado (deshacer «cerrarlo»)."""
    if not isinstance(item, dict) or not item.get("id"):
        return False
    with config.locked():
        pend = _load_pending()
        if not any(p.get("id") == item["id"] for p in pend):
            pend.append(item)
            _save_pending(pend)
    return True


def revert_failed(done: str | None) -> bool:
    """¿El revert dice que no pudo? Todo mensaje de ese fallo empieza por este texto."""
    return bool(done) and done.startswith(tr("could not"))


def _execute_tier2(finding: dict) -> str:
    """Ejecuta una remediación Tier 2 ya autorizada por el humano. Nunca antes."""
    kind, target = finding.get("kind"), finding.get("target") or {}
    if not _base._is_linux_root():
        return tr("ready to run on the target (requires Linux + root)")
    if kind == "integrity" and target.get("path"):
        return vault._restore_from_vault(str(target.get("file") or ""), only=str(target["path"]))
    if kind == "integrity" and target.get("file"):
        return vault._restore_from_vault(str(target["file"]))
    if kind == "login_users" and target.get("user"):
        by = tr("you, with your authorization word")
        reason = accounts_lock._session_only_reason(str(target["user"]).partition("@")[0])
        if reason:  # root, de sistema o la última de administración: origen + esa sesión, la cuenta no se toca
            return identity.contain_session(finding, by, reason, config.load_config())["summary"]
        return identity.contain_identity(finding, by)["summary"]
    if kind in ("listen_ports", "port_scan", "auth_bruteforce", "reverse_shell", "intel_ip", "credential_guessed",
                "flood"):
        # reapareció tras expirar y decidiste tú: la misma contención, otra hora
        cfg = config.load_config()
        reason = protected_reason(finding, cfg)
        return tr("protected ({reason}): no action taken", reason=reason) if reason else _execute_tier1(finding, cfg)[0]
    if kind in ("executables", "processes"):
        return quarantine._kill_and_quarantine(finding)
    if kind == "web_script_modified" and target.get("path"):   # 0.1.2 · cobertura-red: lo autorizaste tú
        return _quarantine_webshell({**target, "bfp": _bfp(finding)})[0]
    if kind == "vuln_fixable":   # C1: actualizar el paquete vulnerable (lo autorizaste tú)
        from arx.modules import vulns
        # revisión b: la vuelta atrás, anotada antes de tocar el gestor de paquetes (write-ahead); el registro lo hace
        # el contexto cuando la actualización quedó hecha y comprobada
        status, _revert = vulns.upgrade(target, guard=lambda plan: intents._write_ahead(finding, plan, None))
        return status
    if kind == "ransomware":   # W6: la atribución era dudosa y lo confirmaste tú; un demonio crítico, nunca
        base = protected_daemon(target.get("exe"), target.get("pid"))
        if base:
            return tr("protected ({reason}): no action taken", reason=tr("critical process ({base})", base=base))
        return _contain_process(target, {**finding, "harm": True})[0]
    if kind == "suid_new" and target.get("path"):
        return quarantine._drop_suid(str(target["path"]))
    if kind == "sgid_new" and target.get("path"):
        return quarantine._drop_suid(str(target["path"]))  # quita SUID y SGID: lo mismo
    if kind == "file_caps_new" and target.get("path"):
        return quarantine._drop_caps(str(target["path"]))
    if kind == "uid0_account" and target.get("user"):
        locked, msg = accounts_lock._lock_account(str(target["user"]), finding, allow_uid0=True)
        # comparte uid con root: cerrar por uid mataría todo lo de root
        return msg + (tr(". Its open sessions are NOT closed: they share a uid with root. Find "
                         "them with `who` and close them by hand") if locked else "")
    return tr("plan logged: no Tier 2 executor yet for this type")


# ── cola de acciones Tier 2 pendientes de autorización humana ─────────────────
def _pending_path():
    return config.state_dir() / "pending_tier2.json"


_migrated: dict = {"sig": None, "data": None}   # lo migrado, por la firma del fichero de pendientes


_unknown_pending = {"v": False}   # ¿hay pendientes antiguos sin huella probada? (los enlaza `link_unknown_pendings`)


def _load_pending() -> list[dict]:
    pend = config.read_json(_pending_path(), [])
    if isinstance(pend, list) and any(isinstance(p, dict) and p.get("fp_unknown") for p in pend):
        _unknown_pending["v"] = True
    if isinstance(pend, list) and any(isinstance(p, dict) and not p.get("fp")
                                      and (not p.get("fp_unknown") or p.get("fp_checked") != FP_CHECK)
                                      for p in pend):
        # tercera ronda (C-10): cargar no escribe (lo hace sin el candado de estado); lo migrado se guarda con el
        # siguiente `_save_pending`, que va bajo el candado. Mientras el fichero no cambie, no se migra otra vez (ni se
        # relee `findings`)
        from arx.modules import statsig
        try:
            sig = statsig.sig(os.stat(_pending_path()))
        except OSError:
            sig = None
        if sig is not None and _migrated["sig"] == sig:
            return [dict(p) for p in _migrated["data"]]
        pend = _migrate_pending(pend)
        _migrated.update(sig=sig, data=[dict(p) for p in pend])
    return pend


def _migrate_pending(pend: list[dict]) -> list[dict]:
    """0.1.2 (02-H9, revisor de corrección): los pendientes de antes no llevan la huella completa. Se les pone (la
    propuesta de la IA la tenía en `ai_incident`; uno determinista, por su prefijo si solo casa con UN hallazgo) y un
    id repetido (las propuestas «a» + 5 hex podían duplicarse) se cambia por uno único. No escribe: lo devuelve
    (tercera ronda, C-10).

    0.1.2 · límites (L4-4): con un prefijo ambiguo ya no se rinde. La huella se recalcula de lo que guarda el propio
    pendiente (`_legacy_fp_by_content`) o se toma del registro de incidentes (`_legacy_fp_from_log`). Solo lo que de
    verdad no se puede probar (sin fp_key, con el detalle cambiado, el hallazgo olvidado y el registro rotado, o dos
    huellas que casan igual) queda en `fp_unknown`: nunca casa con una huella por su id y sigue ahí para ti
    (`arx authorize` con su id)."""
    keys = None
    log: list | None = None
    out, used = [], set()
    for p in pend:
        if not isinstance(p, dict):
            continue
        p = dict(p)
        if not p.get("fp"):
            if p.get("ai_action") and isinstance(p.get("ai_incident"), str) and p["ai_incident"]:
                p["fp"] = p["ai_incident"]
            else:
                # 0.1.2 · límites (L4-4): primero por su contenido, que no se adivina (la huella es el sha1 de lo que
                # el pendiente guarda y el id tiene que ser su prefijo); después, por el prefijo si es de UN hallazgo;
                # y si no, por el registro de incidentes, que llevó la huella entera desde el principio
                p["fp"] = _legacy_fp_by_content(p)
                if not p["fp"] and isinstance(p.get("id"), str) and len(p["id"]) >= 6 and not p.get("ai_action"):
                    # revisión L4 (M8): 24 bits de prefijo se fuerzan; además, el MISMO tipo y el mismo objetivo
                    # estable (ruta, IP, cuenta, unidad, puerto: nunca un pid, que se reutiliza)
                    keys = load_findings() if keys is None else keys
                    hits = [k for k, f in keys.items() if k.startswith(p["id"]) and _same_finding(p, f)]
                    p["fp"] = hits[0] if len(hits) == 1 else None
                if not p["fp"]:
                    log = _legacy_incidents() if log is None else log
                    p["fp"] = _legacy_fp_from_log(p, log)
            if p.get("fp"):
                p.pop("fp_unknown", None)
                p.pop("fp_checked", None)
            else:
                p.pop("fp", None)
                p.update(fp_unknown=True, fp_checked=FP_CHECK)   # lo que no se pudo probar no se vuelve a buscar
                _unknown_pending["v"] = True
        if str(p.get("id")) in used and p.get("fp"):
            p["id"] = pending_id_for(p["fp"], out, prefix="ai" if p.get("ai_action") else "")
        used.add(str(p.get("id")))
        out.append(p)
    return out


# 0.1.2 · límites (L4-4): la versión de la reconciliación por contenido; un `fp_unknown` de la tercera ronda (sin esta
# marca) se vuelve a intentar una vez, y lo que tampoco así se prueba ya no se busca más
FP_CHECK = "content-1"
LEGACY_LOG_MAX = 64 << 20   # lo más que se lee del registro de incidentes para reconciliar (una vez por migración)
_HEX = frozenset("0123456789abcdef")


def _legacy_prefix(p: dict) -> str | None:
    """El trozo de huella que lleva el id de un pendiente de antes de 0.1.2: `fp[:6]`, o «a» + `fp[:5]` en una propuesta
    de la IA. None si el id no tiene esa forma (un id nuevo, más largo, ya lleva su huella)."""
    pid = p.get("id")
    if not isinstance(pid, str):
        return None
    if p.get("ai_action"):
        return pid[1:] if len(pid) == 6 and pid[0] == "a" and set(pid[1:]) <= _HEX else None
    return pid if len(pid) == 6 and set(pid) <= _HEX else None


def _legacy_fp_by_content(p: dict) -> str | None:
    """La huella de un pendiente antiguo recalculada de lo que él mismo guarda: `fingerprint` es el sha1 de su `fp_key` o
    de «kind|detail», y su id es el prefijo de esa huella. Si el prefijo cuadra, es ESA (24 o 20 bits de comprobación
    sobre un contenido que escribió Arx, no una búsqueda por parecido); si no cuadra (el detalle cambió con una ráfaga,
    o el fp_key no es el de entonces), None."""
    prefix = _legacy_prefix(p)
    if prefix is None:
        return None
    basis = {"kind": p.get("kind"), "detail": p.get("detail", ""), "fp_key": p.get("fp_key")}
    cand = fingerprint(basis)
    return cand if cand.startswith(prefix) else None


def _legacy_incidents() -> list[dict]:
    """Lo que el registro de incidentes dice de cada huella con un pendiente (tier 2): huella, tipo, detalle y objetivo.
    Del fichero actual y de sus apartados, hasta LEGACY_LOG_MAX; solo se analizan las líneas que llevan una huella."""
    from arx.modules import logchain
    path = _base._incidents_path()
    try:
        files = [path, *reversed(logchain.rotated_files(path))]
    except Exception:  # noqa: BLE001 - sin apartados legibles, el actual
        files = [path]
    out, budget = [], LEGACY_LOG_MAX
    for f in files:
        try:
            with open(f, "rb") as fh:
                raw = fh.read(budget)
        except OSError:
            continue
        budget -= len(raw)
        for line in raw.splitlines():
            if b'"fp"' not in line or b'"finding_kind"' not in line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and isinstance(e.get("fp"), str):
                out.append({"fp": e["fp"], "kind": e.get("finding_kind"), "detail": e.get("detail"),
                            "target": e.get("target") if isinstance(e.get("target"), dict) else {}})
        if budget <= 0:
            break
    return out


_TARGET_KEYS = ("path", "file", "exe", "ip", "user", "unit", "port")   # revisión L4 (M8): sin pid (se reutiliza)


def _same_finding(p: dict, f) -> bool:
    """¿Es este hallazgo el de ese pendiente? El mismo tipo y el mismo objetivo estable (todas las claves que el
    pendiente tiene), o el mismo detalle exacto. Sin objetivo ni detalle, no se puede decir: no."""
    if not isinstance(f, dict):
        return False
    if (f.get("kind") if f.get("kind") is not None else f.get("set")) != p.get("kind"):
        return False
    target = p.get("target") if isinstance(p.get("target"), dict) else {}
    wanted = {k: target.get(k) for k in _TARGET_KEYS if target.get(k) not in (None, "", [])}
    if wanted:
        ft = f.get("target") if isinstance(f.get("target"), dict) else {}
        if ft and all(ft.get(k) == v for k, v in wanted.items()):
            return True
        # en findings.json el objetivo de un hallazgo es su «item» (ruta, cuenta, unidad…) o su IP
        ids = {str(f.get(k)) for k in ("item", "ip") if f.get(k) not in (None, "")}
        if ids & {str(v) for v in wanted.values()}:
            return True
    return bool(p.get("detail")) and f.get("detail") == p.get("detail")


def link_unknown_pendings(st: dict) -> int:
    """Punto 9 de la revisión (L4-4): un pendiente antiguo sin huella probada se enlaza SOLO cuando su hallazgo vuelve:
    uno (y solo uno) con el prefijo de su id, el mismo tipo y el mismo objetivo estable. Lo llama quien guarda los
    hallazgos; no hace nada si no hay pendientes así. Devuelve cuántos enlazó. Leer y escribir, bajo el candado de
    estado (reentrante: quien guarda los hallazgos suele tenerlo ya)."""
    linked = 0
    with config.locked():
        pend = config.read_json(_pending_path(), [])
        if not isinstance(pend, list) or not any(isinstance(p, dict) and p.get("fp_unknown") for p in pend):
            _unknown_pending["v"] = False
            return 0
        for p in pend:
            if not (isinstance(p, dict) and p.get("fp_unknown") and not p.get("fp")):
                continue
            prefix = _legacy_prefix(p)
            if prefix is None:
                continue
            hits = [k for k, f in st.items() if isinstance(k, str) and k.startswith(prefix) and _same_finding(p, f)]
            if len(hits) == 1:
                p["fp"] = hits[0]
                p.pop("fp_unknown", None)
                p.pop("fp_checked", None)
                linked += 1
        if linked:
            _save_pending(pend)
    if linked:
        _base.record({"kind": "pending_linked", "detail": tr("{n} pending action(s) from before 0.1.2 found their finding "
                                                      "again and were linked to it", n=linked)})
    return linked


def _legacy_fp_from_log(p: dict, log: list[dict]) -> str | None:
    """La huella de un pendiente antiguo por el registro de incidentes: la de un incidente con el prefijo de su id, el
    mismo tipo y el mismo objetivo (o el mismo detalle). Solo si es UNA: con dos que casan igual de bien no se elige."""
    prefix = _legacy_prefix(p)
    if prefix is None:
        return None
    target = p.get("target") if isinstance(p.get("target"), dict) else {}
    wanted = {k: target.get(k) for k in _TARGET_KEYS if target.get(k) not in (None, "", [])}
    found = set()
    for e in log:
        if not e["fp"].startswith(prefix) or e.get("kind") != p.get("kind"):
            continue
        same_target = bool(wanted) and all(e["target"].get(k) == v for k, v in wanted.items())
        if same_target or (e.get("detail") and e.get("detail") == p.get("detail")):
            found.add(e["fp"])
    return next(iter(found)) if len(found) == 1 else None


def _save_pending(pend: list[dict]) -> None:
    with config.locked():   # 03-H7
        config.write_json(_pending_path(), pend, soft=True)


def pending_id_for(fp: str, pend: list[dict], prefix: str = "") -> str:
    """Revisión 0.1.2, 02-H9 (CWE-694): el id corto de un pendiente, ÚNICO entre los que hay. Antes era `fp[:6]` (y el
    del operador IA, «a» + 5 hex: también hex), y dos huellas con el mismo prefijo se pisaban: un pendiente humano
    desaparecía y `arx authorize` ejecutaba otra cosa. Se alarga hasta no chocar; la huella completa va en `fp`."""
    used = {str(p.get("id")) for p in pend if isinstance(p, dict)}
    for n in range(6, len(fp) + 1):
        pid = prefix + fp[:n]
        if pid not in used:
            return pid
    return prefix + fp + "-" + str(len(pend))


def pending_is(p: dict, fp: str) -> bool:
    """¿Este pendiente es el de esa huella? Solo por igualdad con la huella completa. Los de antes de 0.1.2 la reciben
    al cargarse (`_migrate_pending`) si su prefijo es de UN hallazgo; con un prefijo ambiguo, nunca casan por su id
    (tercera ronda, C-10: `id == fp[:6]` casaba con otro hallazgo que empezara igual)."""
    if not isinstance(p, dict) or not fp:
        return False
    return bool(p.get("fp")) and p.get("fp") == fp


def pending_id_of(fp: str) -> str:
    """El id con el que se autoriza el pendiente de esa huella (02-H9: puede ser más largo que 6)."""
    return next((str(p["id"]) for p in _load_pending() if pending_is(p, fp) and not p.get("ai_action")), fp[:6])


def _add_pending(finding: dict, plan: dict) -> str:
    fp = fingerprint(finding)   # estable por amenaza → dedup natural (por la huella completa, 02-H9)
    finding = _with_seen_pids(finding)   # los pids de cuando se pidió (contención-acciones): «terminar» termina esos
    with config.locked():   # 03-H7: leer y escribir dentro (dos procesos añadiendo a la vez perdían la mitad)
        pend = _load_pending()
        mine = next((p for p in pend if pending_is(p, fp) and not p.get("ai_action")), None)
        if mine is not None:
            if finding.get("burst"):  # una ráfaga del mismo fichero: el pendiente cuenta el último estado (el mismo incidente)
                mine.update(sev=finding.get("sev"), detail=finding.get("detail", ""), target=finding.get("target"))
                mine.setdefault("fp", fp)
                _save_pending(pend)
            return mine["id"]
        pid = pending_id_for(fp, pend)
        pend.append(
            {
                "id": pid,
                "fp": fp,
                "sev": finding.get("sev"),
                "kind": finding.get("kind"),
                "detail": finding.get("detail", ""),
                "target": finding.get("target"),  # el ejecutor Tier 2 lo necesita
                "fp_key": finding.get("fp_key"),  # sin ella, lo contenido no se reconocería después
                "remediation": plan["action"],
                "at": _base._iso(_base._now()),
            }
        )
        _save_pending(pend)
    return pid


def _with_seen_pids(finding: dict) -> dict:
    """Un `executables`/`processes` que espera tu palabra lleva los procesos que había al decidir (pid + nacimiento):
    «terminarlo» termina ESOS, también los de un programa del sistema o compartido, que nunca se terminan por su nombre
    (revisión de la pista: sin esto, autorizarlo no hacía nada)."""
    t = finding.get("target")
    exe = str((t or {}).get("exe") or (t or {}).get("process") or "") if isinstance(t, dict) else ""
    if finding.get("kind") not in ("executables", "processes") or not exe.startswith("/") or t.get("pids") \
            or not _base._is_linux_root():
        return finding
    births: dict = {}
    pids = [p for p in _pids_for_exe(exe, births) if p > 1 and p != os.getpid() and not _is_own_process(p)][:64]
    if not pids:
        return finding
    return {**finding, "target": {**t, "pids": pids, "births": _births_json(births, pids)}}


def list_pending() -> list[dict]:
    return _load_pending()


_stale_at = [0.0]
STALE_EVERY_S = 600


def retire_stale_pending(now: float | None = None, exists=os.path.exists, running: set | None = None) -> list[str]:
    """Lo pendiente que ya no tiene objeto (señuelo, rc9: 10 pendientes, 6 sin nada detrás): un programa que ya no
    está ni en disco ni corriendo, o un acceso de una cuenta que Arx ya contuvo entera. Se retira y queda registrado."""
    now = time.monotonic() if now is None else now
    if 0 <= now - _stale_at[0] < STALE_EVERY_S:
        return []
    _stale_at[0] = now
    locked = {b["revert"].get("user") for b in _load_blocks() if _is_account_lock(b)}

    running = _running_exes() if running is None else running

    def program_gone(p: dict) -> bool:
        t = p.get("target") or {}
        exe = str(t.get("exe") or t.get("path") or "")
        if p.get("kind") not in ("executables", "processes") or not exe.startswith("/") or exists(exe):
            return False
        if exe.endswith(" (deleted)") or exe in running or f"{exe} (deleted)" in running:
            return False     # borrado de disco y aún corriendo: lo típico de un malware, no se retira
        return not any(isinstance(pid, int) and exists(f"/proc/{pid}") for pid in t.get("pids") or [])

    def account_contained(p: dict) -> bool:
        t = p.get("target") or {}
        user = str(t.get("user") or "").partition("@")[0]
        return p.get("kind") in ("login_users", "credential_guessed") and bool(user) and user in locked

    out = drop_pending(program_gone, tr("the program is gone: neither on disk nor running"))
    out += drop_pending(account_contained, tr("Arx already contained that account"))
    return out


def _running_exes(proc: str = "/proc") -> set[str]:
    out = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for p in pids:
        try:
            out.add(os.readlink(f"{proc}/{p}/exe"))
        except OSError:
            continue
    return out


def drop_pending(pred, reason: str) -> list[str]:
    """Retira los pendientes que ya no tienen sentido (y lo deja registrado). Devuelve sus ids."""
    with config.locked():
        pend = _load_pending()
        gone = [p for p in pend if pred(p)]
        if gone:
            _save_pending([p for p in pend if not pred(p)])
    for p in gone:
        _base.record({"kind": "tier2_superseded", "detail": p.get("detail"), "id": p.get("id"), "reason": reason})
    return [p.get("id") for p in gone]


def _arx_own_paths() -> set[str]:
    """Ficheros de Arx en el sistema (sus unidades, sus drop-ins): una restauración jamás los toca."""
    from arx.modules import integrity, service  # perezoso: ambos importan este módulo
    own = set((config.read_json(config.state_dir() / "self.json", {}) or {}).keys())
    own.update(integrity.own_artifacts())
    own.update(service._units())
    for d in service.DROPIN_DIRS:
        own.update(glob.glob(f"{d}/*"))
    return own


def authorize_pending(pid: str, fp: str | None = None) -> dict | None:
    """Quita el pendiente de la cola, lo registra como autorizado y lo EJECUTA.

    La autorización la verifica el llamador (CLI pide la palabra; Telegram pedirá TOTP).
    La ejecución es siempre reversible o restauradora, y queda auditada. Con `fp` (la IA, que decidió sobre UN hallazgo),
    solo si el pendiente con ese id es el de esa huella (02-H9, revisor de seguridad).
    """
    with config.locked():
        pend = _load_pending()
        item = next((p for p in pend if p["id"] == pid), None)
        if item is None:
            return None
        if fp and item.get("fp") != fp:   # sin huella (prefijo ambiguo), tampoco: solo tú, por su id (C-10)
            return None
        # revisión b: el pendiente se marca «ejecutándose» (quién, en qué arranque) en vez de borrarse antes: si Arx
        # muere a mitad, sigue en la lista; y si otro proceso vivo ya lo ejecuta, no se ejecuta dos veces
        ex = item.get("executing") if isinstance(item.get("executing"), dict) else None
        if ex and intents._intent_writer_alive({"intent_pid": ex.get("pid"), "intent_birth": ex.get("birth"),
                                        "intent_boot": ex.get("boot")}):
            return None
        item["executing"] = {"at": _base._iso(_base._now()), "pid": os.getpid(), "birth": intents._own_birth(),
                             "boot": obstime._readings()[2]}
        _save_pending(pend)
    try:
        return _authorized_run(pid, item)
    except BaseException:
        with config.locked():   # falló a mitad: vuelve a la cola sin la marca (se puede autorizar otra vez)
            pend = _load_pending()
            for p in pend:
                if p.get("id") == pid:
                    p.pop("executing", None)
            _save_pending(pend)
        raise


def _authorized_run(pid: str, item: dict) -> dict:
    _base.record({"kind": "tier2_authorized", "detail": item["detail"], "remediation": item["remediation"]})
    finding = {"kind": item.get("kind"), "target": item.get("target"), "fp_key": item.get("fp_key"),
               "detail": item.get("detail"), "sev": item.get("sev")}
    if item.get("ai_action"):  # lo que propuso el operador IA y autorizaste: su acción, no la del tipo
        from arx.ai import corpus, operator
        j = {"execute": True, "decided": item["ai_action"], "verdict": item.get("ai_verdict") or "threat",
             "certainty": item.get("ai_certainty"), "reason": item.get("ai_reason") or "", "bfp": item.get("bfp"),
             "model": item.get("ai_model")}
        item["executed"] = operator.execute(j, finding, {"fp": fingerprint(finding)}, config.load_config(),
                                            authorized=True)[1]
        if item.get("ai_incident"):
            corpus.label(item["ai_incident"], "tp", by="authorize")
    else:
        item["executed"] = _execute_tier2(finding)
    with config.locked():   # ejecutado: fuera de la cola
        _save_pending([p for p in _load_pending() if p.get("id") != pid])
    item.pop("executing", None)
    _base.record({"kind": "tier2_executed", "detail": item["detail"], "result": item["executed"]})
    return item


def accept(fp: str, scope: str | None = None, by: str = "human") -> str | None:
    """Incorpora a la base un cambio legítimo y levanta lo que lo contenía. Devuelve qué pasó, o
    None si no hay un hallazgo aceptable con ese id. La autorización, si hace falta, es del llamador. `by`: quién
    acepta; si es la IA («ai»), el paso sigue en la historia de ataque de su autor (revisión de pista D, HZ#15)."""
    from arx.modules import baseline, vaccines  # perezoso: ambos importan este módulo

    from arx.modules import profile

    e = load_findings().get(fp)
    if not e or not e.get("set"):
        return None
    from arx.modules import trust
    accepted = (profile.accept(e["item"]) if e["set"] == "egress_profile"
                else profile.accept_exec(e["item"], scope) if e["set"] == "unexpected_exec"
                else profile.accept_domain(e["item"]) if e["set"] == "dns_profile"
                else profile.accept_library(e["item"]) if e["set"] == "library_profile"
                else profile.accept_read(e["item"]) if e["set"] == "read_profile"
                else profile.accept_writable_script(e["item"]) if e["set"] == "writable_script"
                else trust.accept(e["item"]) if e["set"] == "untrusted_update"
                else baseline.accept(e["set"], e["item"]))
    if not accepted:
        return tr("Could not update the baseline (does it exist and contain that set?).")
    contained = _active_block(fp)
    if e["set"] == "login_users":
        accounts_lock._mark_cleared(fp)  # una persona lo decidió: si vuelve, nace decidido, y el modelo no lo contradice (como `unlock`)
    forget(fp)
    if by != "ai":   # rc14 (señuelo): lo que acepta una persona deja de contar en la historia de ataque de su autor
        try:
            from arx.modules import intrusion
            who = intrusion.forget_signal(fp)
        except Exception:  # noqa: BLE001 - la historia no impide aceptar
            who = None
        if who:   # nunca en silencio: el paso que deja de contar, y en qué cuenta (pista D, HZ#14b)
            _base.record({"kind": "story_step_accepted", "sev": "info", "fp": fp, "account": who, "by": by,
                    "detail": tr("{fp} accepted by {by}: it no longer counts in the attack story of {user}",
                                 fp=fp, by=by, user=who)})
    if e["set"] == "untrusted_update":  # el preventivo y el veredicto de esa versión: los dos se levantan
        for other, oe in list(load_findings().items()):
            if oe.get("set") == "untrusted_update" and oe.get("item") == e["item"]:
                contained = _active_block(other) or contained
                forget(other)
    _base.record({"kind": "accepted", "detail": e.get("detail")})
    out = [tr("✓ Accepted as normal: {item}", item=e['item']) + (tr("  ·  its block has been lifted") if contained else "")]
    if e.get("vaccine") and vaccines.note_false_positive(e["vaccine"]):  # a la tercera se retira sola
        out.append(tr("⚠ Vaccine {vaccine} removed: you have refuted it several times.",
                      vaccine=e['vaccine']))
    if str(e["item"]).partition("@")[0] in {a["user"] for a in accounts_lock.locked_accounts()}:
        out.append(tr("⚠ That account stays locked: accepting does not unlock it. Use:  arx unlock"))
    return "\n".join(out)


def untrusted_causes(path: str, versions: dict) -> list[dict]:
    """Lo que confina al servicio `path` por una actualización no fiable de alguno de los paquetes de `versions`
    ({paquete: versión instalada o None}), de cualquier versión: [{"fp", "package", "version", "applied_at"}].
    La causa sale del propio bloqueo; los de antes de 0.0.9.1, de su hallazgo y, si ya no está (findings.json vacío o
    perdido), de su huella, que es la de `untrusted_update|path|paquete=versión` (o `…|verdict`) con la versión
    instalada. Lo de otro paquete, otro servicio u otra causa no entra. Un fichero de cada, una vez."""
    blocks = [b for b in _load_blocks() if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
              and any(u.get("path") == path for u in b["revert"].get("units") or [])]
    findings, out = None, []
    for b in blocks:
        cause = b.get("cause")
        if not isinstance(cause, dict):
            if findings is None:
                findings = load_findings()
            cause = findings.get(b.get("fp")) or {}
        name, _, version = str(cause.get("item", "")).partition("=")
        if cause:
            if cause.get("set") == "untrusted_update" and name in versions:
                out.append({"fp": b["fp"], "package": name, "version": version, "applied_at": b.get("applied_at")})
            continue
        for pkg, ver in versions.items():
            key = f"untrusted_update|{path}|{pkg}={ver}"
            if ver is not None and b.get("fp") in (fingerprint({"fp_key": key}),
                                                   fingerprint({"fp_key": f"{key}|verdict"})):
                out.append({"fp": b["fp"], "package": pkg, "version": ver, "applied_at": b.get("applied_at")})
                break
    return out


def untrusted_confinements(path: str, pkg: str, version: str | None = None) -> list[dict]:
    """`untrusted_causes` de un solo paquete: [{"fp", "version", "applied_at"}]."""
    return [{k: c[k] for k in ("fp", "version", "applied_at")} for c in untrusted_causes(path, {pkg: version})]


def forget(fp: str) -> dict | None:
    """Olvida un hallazgo aceptado, su pendiente Tier 2 y lo que lo contenía: si dices que es
    normal, tu servicio no puede seguir caído una hora más. Devuelve la entrada; si ya no estaba pero contenía algo,
    una mínima con "orphan"; si no, None.
    Un bloqueo de cuenta no se levanta por aquí: eso es `arx unlock`, con tu palabra."""
    with config.locked():
        st = load_findings()
        entry = st.pop(fp, None)
        if entry is not None:
            _save_findings(st)
            _save_pending([p for p in _load_pending() if not pending_is(p, fp)])
        # lo que contiene se levanta aunque el hallazgo ya no esté (findings.json vacío o perdido): un bloqueo sin su
        # hallazgo no tenía otra salida y dejaba el servicio sin red para siempre (piloto B, u24, 39 h)
        blocks = _load_blocks()
        lifted = [b for b in blocks if b.get("fp") == fp and not _is_account_lock(b)]
        for b in lifted:
            if _base._is_linux_root():
                _apply_revert(b.get("revert"))
        if lifted:
            _save_blocks([b for b in blocks if b not in lifted])
    if entry is None and lifted:
        return {"fp": fp, "detail": lifted[0].get("detail"), "orphan": True}
    return entry


def _quarantine_webshell(target: dict) -> tuple[str, dict | None]:
    """W3: el script sale de la raíz web a la cuarentena (se recupera con `arx restore`). Solo un fichero normal con
    extensión de script, dentro de la raíz web que lo declaró y sin enlaces en medio."""
    from arx.modules import webroots
    path, root = str(target.get("path") or ""), str(target.get("root") or "")
    if not (path.startswith("/") and root.startswith("/") and path.startswith(root.rstrip("/") + "/")
            and ".." not in path.split("/") and webroots.SCRIPT_EXT.search(path)
            and os.path.realpath(path) == path and root in webroots.roots()):
        return tr("invalid path: nothing moved"), None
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
        q = quarantine.quarantine_file(path, fd=fd, remove=True, restorable=True, bfp=target.get("bfp"))
    finally:
        os.close(fd)
    if not q:
        return tr("could not move it to quarantine"), None
    if getattr(q, "how", "moved") == "copy":
        return tr("copy kept in quarantine: {q}", q=os.path.basename(q)), None
    _note_action(finding={"kind": "webshell_file", "target": target})  # el freno cuenta también lo que se mueve
    if getattr(q, "how", "moved") in ("neutralized", "renamed"):
        return quarantine.kept_text(q, path), None
    return tr("script moved to quarantine: {q} (arx restore puts it back)", q=os.path.basename(q)), None


def _contain_webshell_invoked(target: dict, finding: dict, cfg: dict | None,
                              ttl_min: int | None) -> tuple[str, dict | None]:
    """0.1.2 · cobertura-red (revisión 0.1.2, 06-H10): el script recién escrito que alguien llama, a la cuarentena; y quien
    lo llama, bloqueado como una IP de fuerza bruta (temporal). Una IP propia o interna nunca llega aquí (webrce)."""
    status, revert = _quarantine_webshell({**target, "bfp": _bfp(finding)})
    ip = str(target.get("ip") or "")
    cfg = cfg if cfg is not None else config.load_config()   # sin cfg, también cuentan los out_of_bounds (S14)
    web_log = bool(target.get("web_log"))
    if ip and not protected_reason({"kind": "intel_ip", "target": {"ip": ip, **({"web_log": True} if web_log else {})}},
                                   cfg):
        if web_log and ip in netmem._known_origins():
            status += " · " + tr("the caller is not blocked: someone this server knows logs in from that address, "
                                 "and the line comes from a log the web account can write")
            return status, revert
        blocked, _r = _execute_tier1({**finding, "kind": "intel_ip", "target": {"ip": ip}}, cfg,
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
    pids = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and not _is_own_process(p)]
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
    for b in _load_blocks():
        revert = b.get("revert") if b.get("fp") == fp and isinstance(b.get("revert"), dict) else {}
        pids |= set(revert.get("stopped") or []) | {sc.get("pid") for sc in revert.get("scopes") or []}
    return pids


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
            return tr("the process is no longer alive: nothing to suspend"), None
        exe, transitioned = current, True
    if _is_own_process(pid):  # no una subcadena: una unidad de usuario «arx.service» no es Arx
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
    try:
        with open(f"/sys/fs/cgroup/{cgroup}/cpu.max") as f:
            if not f.read().startswith("max"):  # ya tenía un límite propio (un contenedor con --cpus): no se pisa
                return tr("{unit} already has its own CPU limit: not touched", unit=unit), None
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
            with open(SYNCOOKIES, "w") as f:
                f.write("1\n")
        except OSError as e:
            return tr("could not turn SYN cookies on ({e}): do it with  sysctl -w net.ipv4.tcp_syncookies=1  (and "
                      "net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/ to keep it)", e=type(e).__name__), None
        return tr("SYN cookies turned on (net.ipv4.tcp_syncookies=1); to turn them off again:  sysctl -w "
                  "net.ipv4.tcp_syncookies=0"), None
    return tr("log and alert"), None


def _execute_tier1(finding: dict, cfg: dict | None = None,
                   ttl_min: int | None = _base.DEFAULT_TTL_MIN) -> tuple[str, dict | None]:
    """Ejecuta una remediación Tier 1 reversible SOLO en Linux+root.

    Devuelve (status, revert). Fuera de Linux+root NO finge: informa que queda listo para
    ejecutar en el destino. Nunca hace nada irreversible. `cfg["ip_response"]` elige la
    respuesta a escaneo/fuerza bruta: "block" (por defecto) o "tarpit" (estrangular).
    """
    if not _base._is_linux_root():
        return tr("ready to run on the target (requires Linux + root)"), None
    kind = finding.get("kind")
    target = finding.get("target") or {}
    if kind == "listen_ports" and target.get("port"):
        proto, port = target.get("proto", "tcp"), int(target["port"])
        if nft._nft_available():
            # nftables también con ufw activo: un DROP en su propia tabla manda sea cual sea el
            # orden de las reglas de ufw, no toca las del admin y expira solo aunque Arx caiga.
            if not nft._nft_setup():
                return tr("nftables present but the arx table could not be prepared"), None
            revert = {"tool": "nft", "port": port, "proto": proto}
            with intents._write_ahead(finding, revert) as w:   # 03-H8
                r = nft._nft_add(revert, nft._native_timeout(_base.DEFAULT_TTL_MIN))
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                return (tr("port {port}/{proto} blocked in nftables for {n} min (the kernel holds it a minute "
                           "longer, in case Arx is not running)", port=port, proto=proto, n=_base.DEFAULT_TTL_MIN)), revert
            return tr("nft failed to block ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw") and nft._ufw_active():
            # `ufw deny` sobre un puerto con regla la SOBRESCRIBE, y al revertir la borraría
            if nft._ufw_has_port_rule(port):
                return (tr("ufw already has a rule for port {port}: not touched (blocking would "
                           "destroy it). Install nftables to cut it without touching your rules",
                           port=port)), None
            revert = {"tool": "ufw", "port": port, "proto": proto, "comment": UFW_COMMENT}   # revisión N1
            with intents._write_ahead(finding, revert) as w:   # 03-H8: una regla de ufw sobrevive a un reinicio
                if not w.ok:
                    return w.refusal, None
                r = runcmd.run(["ufw", "prepend", "deny", f"{port}/{proto}", "comment", UFW_COMMENT],
                                   capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                return (tr("port {port}/{proto} blocked in ufw (auto-expires in {DEFAULT_TTL_MIN} "
                           "min)", port=port, proto=proto, DEFAULT_TTL_MIN=_base.DEFAULT_TTL_MIN)), revert
            return tr("could not block the port ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw"):
            # `ufw deny` "funciona" con ufw apagado pero no filtra nada → no fingir contención
            return tr("ufw is INACTIVE: a block would have no effect (enable it or decide yourself)"), None
        return tr("no ufw or nftables: no safe block executor on this host"), None
    if kind in ("untrusted_update", "injected_library", "sensitive_read"):
        return confinement._confine_unit(str(target.get("unit") or ""), str(target.get("cgroup") or ""), finding)
    if kind == "sensor_loss":
        return _throttle(str(target.get("cgroup") or ""), finding)
    if kind == "unexpected_exec":
        status, revert = _contain_process(target, finding)
        if target.get("script") and not str(target["script"]).startswith("|"):   # W12: el script es la prueba
            status += " · " + _keep_script(str(target["script"]), target.get("pid"), target.get("script_root"))
        return status, revert
    if kind == "ransomware":   # W6: congelado y sin red; el vigía ya lo congeló si podía (target.stopped)
        return _contain_process(target, {**finding, "harm": True})
    if kind in KERNEL_COVER_CONTAIN:   # 0.1.2 · cobertura-kernel: solo lo crítico; lo alto es aviso
        if finding.get("sev") != "crit":
            return tr("an administrator's session or something that needs your word: alert only"), None
        if kind == "memory_access" or (kind == "agent_hijack" and not isinstance(target.get("start"), int)):
            return _suspend_tracer(target, finding)
        if not isinstance(target.get("pid"), int):
            return tr("no process to contain: alert only"), None
        return _contain_process(target, {**finding, "harm": True})
    if kind == "exfiltration":   # W4: su salida, limitada en el kernel durante una hora
        from arx.modules import exfil
        path = str(target.get("cgroup") or "")
        plan = {"tool": "nft_exfil", "handle": None, "tag": exfil.tag_of(path), "path": path}
        with intents._write_ahead(finding, plan, exfil.LIMIT_TTL_MIN) as w:   # 03-H8: la regla no caduca sola en el kernel
            if not w.ok:
                return w.refusal, None
            status, revert = exfil.limit(path)
            if revert:
                w.commit(revert)
        return status, revert
    if kind in ("fileless_exec", "cryptominer", "attack_tool"):  # copia de /proc/<pid>/exe (sin borrar) y suspensión
        return _contain_fileless(target, finding)
    if kind == "webshell_file":
        return _quarantine_webshell({**target, "bfp": _bfp(finding)})
    if kind == "ptrace_attach":
        if finding.get("sev") in ("info", "low"):
            return tr("debugging in a login session: logged only"), None
        if target.get("service_packaged"):   # 0.1.2 (O10): EDR, KernelCare, CRIU: aviso, sin suspender
            return tr("a packaged service reading another process's memory: alert only"), None
        return _suspend_tracer(target, finding)
    if kind == "container_drift":
        return _contain_container_drift(target, finding)
    if kind == "container_escape":   # 0.1.2 · cobertura-red (06-H3): como un drift crítico: evidencia y congelar
        return _contain_container_drift(target, {**finding, "sev": "crit"})
    if kind == "webshell_invoked":   # 0.1.2 · cobertura-red (06-H10)
        return _contain_webshell_invoked(target, finding, cfg, ttl_min)
    if kind in ("executables", "processes"):
        exe = str(target.get("exe") or target.get("process") or "")
        if not exe.startswith("/"):
            # suspender por NOMBRE es inseguro (match erróneo) → se propone, no se auto-ejecuta
            return tr("no resolved executable path: nothing is suspended by name"), None
        # Revisión 0.1.2, 03-H12: antes se suspendían TODOS los procesos de ese ejecutable, sin excluir a Arx ni a un
        # programa compartido (`sshd-session` o `python3.12` no son demonios protegidos: todas las sesiones SSH, o el
        # propio Arx, parados). Ahora: los procesos concretos del hallazgo si los trae (pid + nacimiento + ejecutable);
        # «todos los de ese programa» solo para uno que no es compartido; nunca un proceso de Arx; y de un programa de
        # un directorio del sistema, nunca la suspensión de todos (como mucho, sin red: sigue funcionando).
        births: dict = {}
        given = _given_pids(target, exe, births)
        # con procesos dados, su identidad; sin ellos (todos los de ese programa), el programa entero (protected_target)
        base = protected_target(exe, given, target.get("pids") or ())
        if base:
            return tr("critical process ({base}): never suspended", base=base), None
        base = exe.rsplit("/", 1)[-1]
        if given is None and confinement.shared_exe(exe):
            return tr("{base} is a shared program (a shell, an interpreter, a system service): nothing is contained "
                      "by its name, only a concrete process", base=base), None
        pids = given if given is not None else _pids_for_exe(exe, births)
        pids = [p for p in pids if p > 1 and p != os.getpid() and not _is_own_process(p)]
        if not pids:
            return tr("the process is no longer alive: nothing to suspend"), None
        from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
        system = given is None and exe.startswith(baseline._SYSTEM_DIRS)
        fallback, confined_status, pid_only = "", "", given is not None
        if (finding.get("provenance") is not None and not finding.get("harm")) or system:
            if confinement._can_confine():
                confined_status, revert, pids = confinement._confine(exe, pids, finding)
                if not pids:
                    return confined_status, revert
            if system and not (_strong_harm(finding) and not _packaged(exe)):
                # lo que no se pudo dejar sin red sigue: suspender a todos los de /usr/bin/x, nunca
                return " · ".join(x for x in (confined_status, tr(
                    "{exe} lives in a system directory: its processes are not all suspended at once (other services "
                    "may use it); review it", exe=exe)) if x), None
            if system:
                # revisión de la pista: sin confinamiento posible, un binario de un directorio del sistema que no es de
                # ningún paquete y con señales fuertes de daño no se queda solo en aviso: se suspenden los procesos
                # vistos, uno a uno, por pid y nacimiento (no «todos los de ese programa» a partir de ahora)
                pid_only = True
                fallback = tr(" (no confinement possible: the processes seen were suspended one by one, by pid and "
                              "birth)")
            else:
                # Sin confinamiento real (sin cgroup v2 + nftables + systemd, o un proceso que no se pudo
                # mover: medido en el kernel de GitHub, dentro de un contenedor), lo seguro es suspender.
                # Nunca queda libre y con red.
                fallback = tr(" (confinement is not possible on this host: suspended instead)")
        plan = {"tool": "sigstop", "exe": exe, "pids": pids, **({"pid_only": True} if pid_only else {}),
                **({"births": _births_json(births, pids)} if _births_json(births, pids) else {})}
        with intents._write_ahead(finding, plan) as w:   # 03-H8: anotado antes de pararlos
            if not w.ok:
                return " · ".join(x for x in (confined_status, w.refusal) if x), None
            freezer._prepare_hold(finding)
            stopped_pids = [pid for pid in pids if _base._signal(pid, signal.SIGSTOP, **_identity_of(exe, births, pid))]
            if not stopped_pids:
                return tr("could not suspend (race or permissions)"), None
            # solo lo que de verdad se paró (revisión de la pista): un pid que ya era otro no se retiene ni se reanuda
            revert = {"tool": "sigstop", "exe": exe, "pids": stopped_pids,
                      **({"pid_only": True} if pid_only else {}),
                      **({"births": _births_json(births, stopped_pids)} if _births_json(births, stopped_pids) else {})}
            held = freezer._hold(finding, revert)   # 03-H10: con señales claras de daño, retenido en el congelador
            w.commit(revert)
        return ((f"{confined_status} · " if confined_status else "")
                + _suspended_text(finding, revert, len(revert["pids"])) + held + fallback), revert
    if kind == "rootkit_process" and isinstance(target.get("pid"), int):
        if not (isinstance(target.get("start"), int) and str(target.get("exe") or "").startswith("/")):
            return tr("the hidden process could not be identified safely (birth or program unreadable): observed "
                      "only"), None
        return _contain_process(target, {**finding, "harm": [tr("hidden process")]})
    if kind == "canary":
        return tr("alert level raised and context captured"), None
    if kind == "flood":
        return _flood_response(finding, target, cfg)
    if kind in ("port_scan", "auth_bruteforce", "intel_ip", "credential_guessed") and target.get("ip"):
        ip = selfnet.canon(target["ip"])   # 03-H6: una IPv4 mapeada va al set de IPv4, el que casa en el cable
        if ip is None:
            return tr("invalid IP ({ip}): not blocked", ip=printable(str(target["ip"]))), None
        fam = ipaddress.ip_address(ip).version
        # Política de respuesta (Core): "tarpit" estrangula per-IP en vez de bloquear. Solo a
        # escaneos: 2 conexiones/s apenas frenan una fuerza bruta SSH (medido: de 56 a 34
        # contraseñas en 20 s), así que esa se sigue bloqueando.
        # Necesita nftables (ufw no limita por IP de origen); sin nft, se informa y se
        # cae a bloqueo honesto en vez de fingir un estrangulamiento que no existe.
        # 0.1.2 · lim-red (L2-9): un escaneo solo tiene SYN; el tarpit también frenaba (2 conexiones/s) a un visitante
        # real cuya IP alguien falsificó. Va al set de escaneo, que deja pasar lo nuevo hacia los puertos públicos: más
        # suave que el tarpit para quien es de verdad y más duro para el escáner en lo que no es público.
        if kind == "port_scan" and (cfg or {}).get("ip_response") == "tarpit" and not netmem.syn_only(finding):
            if nft._nft_available():
                if not nft._nft_setup():
                    return tr("nftables present but the arx table could not be prepared"), None
                revert = {"tool": "nft_tarpit", "ip": ip}
                with intents._write_ahead(finding, revert) as w:   # 03-H8
                    r = nft._nft_add(revert, nft._native_timeout(_base.DEFAULT_TTL_MIN))
                    if r.returncode == 0:
                        w.commit()
                if r.returncode == 0:
                    return (tr("IP {ip} THROTTLED in nftables (per-IP rate limit ~2 conn/s and ~50 "
                               "pkt/s; auto-expires in {DEFAULT_TTL_MIN} min)",
                               ip=ip, DEFAULT_TTL_MIN=_base.DEFAULT_TTL_MIN)), revert
                return tr("nft failed to throttle the IP ({v})", v=r.stderr.strip()[:48]), None
            # sin nft no hay tarpit posible → se sigue por la rama de bloqueo (honesto)
        if netmem.syn_only(finding) and nft._nft_available():   # un escaneo, o una vacuna vista solo por SYN (S7)
            return nft._scan_block(finding, ip, fam, ttl_min or _base.DEFAULT_TTL_MIN)
        cur = nft._already_blocked(ip, ttl_min)
        if cur is not None:
            # ya bloqueada (un reincidente, el origen de una intrusión, el mismo ataque visto otra vez): nunca se acorta
            return (tr("IP {ip} was already blocked with no time limit", ip=ip) if cur == "forever" else
                    tr("IP {ip} was already blocked until {v} UTC", ip=ip, v=cur.strftime("%Y-%m-%d %H:%M"))), \
                {"tool": "nft_ip" if nft._nft_available() else "ufw_ip", "ip": ip, "existing": True}
        if nft._nft_available():
            if not nft._nft_setup():
                return tr("nftables present but the arx table could not be prepared"), None
            revert = {"tool": "nft_ip", "ip": ip}
            # el origen de una intrusión confirmada (sin plazo): hasta que alguien decida
            with intents._write_ahead(finding, revert, ttl_min or None, decision=None if ttl_min else "pending",
                              group=None if ttl_min else finding.get("group")) as w:   # 03-H8
                ttl_min = w.ttl_min
                r = nft._nft_put_rv(revert, ttl_min)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                if not ttl_min:
                    return tr("IP {ip} blocked in nftables with no time limit, until you decide: keep it, make it "
                              "permanent or lift it (arx blocks)", ip=ip), revert
                return (tr("IP {ip} blocked in nftables for {n} min (the kernel holds it a minute longer, in case "
                           "Arx is not running)", ip=ip, n=ttl_min)) + w.note, revert
            return tr("nft failed to block the IP ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw") and nft._ufw_active():
            # prepend: ufw aplica la primera regla que casa, y un `deny` añadido al final queda
            # detrás de tu `allow 22/tcp`: la IP "bloqueada" seguiría llegando al SSH.
            revert = {"tool": "ufw_ip", "ip": ip, "comment": UFW_COMMENT}   # revisión N1
            with intents._write_ahead(finding, revert, ttl_min or None, decision=None if ttl_min else "pending",
                              group=None if ttl_min else finding.get("group")) as w:   # 03-H8: ufw sobrevive a reinicios
                if not w.ok:
                    return w.refusal, None
                r = runcmd.run(["ufw", "prepend", "deny", "from", ip, "comment", UFW_COMMENT],
                                   capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                if not ttl_min:
                    return tr("IP {ip} blocked in ufw with no time limit, until you decide (arx blocks); only new "
                              "connections: those already open stay up", ip=ip), revert
                return (tr("IP {ip} blocked in ufw, for new connections only: those already open "
                           "stay up (install nftables to cut them). Auto-expires in "
                           "{DEFAULT_TTL_MIN} min", ip=ip, DEFAULT_TTL_MIN=ttl_min)), revert
            return tr("could not block the IP ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw"):
            return tr("ufw is INACTIVE: a block would have no effect (enable it or decide yourself)"), None
        return tr("no ufw or nftables: no safe block executor on this host"), None
    if kind == "reverse_shell" and target.get("ip"):
        ip = selfnet.canon(target["ip"])   # 03-H6: `::ffff:C2` de un socket AF_INET6 es IPv4 en el cable
        if ip is None:
            return tr("invalid IP ({ip}): no action taken", ip=printable(str(target["ip"]))), None
        fam = ipaddress.ip_address(ip).version
        port, exe = target.get("port"), str(target.get("exe") or "")
        actions, reverts = [], []
        own_pids = [p for p in target.get("pids") or [] if isinstance(p, int)]
        owner = next((u for p in own_pids if (u := accounts_lock._proc_uid(p)) is not None), None)
        # el comienzo del ataque (su primera señal, o la primera vez que la cuenta habló con ese destino), nunca el
        # nacimiento de la shell, que elige el atacante (verificación S-S1)
        keep = identity.c2_keep_reason(ip, port, owner, own_pids, since=identity.attack_since(owner, ip, port), proven=True) \
            if isinstance(port, int) else None
        # 1) cortar el canal: el rc de `nft add element` es fiable; el de `ss -K` no lo es
        #    (devuelve 0 sin cortar nada si el kernel no trae INET_DIAG_DESTROY).
        if keep:
            actions.append(tr("the channel to {ip}:{port} is not cut: {why}", ip=ip, port=port, why=keep))
        elif isinstance(port, int) and 0 < port < 65536 and nft._nft_available() and nft._nft_setup():
            # sin plazo para Arx, como el C2 de una intrusión: lo que vuelve a llamar a casa a la hora no ha terminado
            # (en el kernel, el plazo largo que Arx renueva: 03-H5). 03-H8: anotado antes de tocar el kernel
            c2 = {"tool": "nft_c2", "ip": ip, "port": port}
            with intents._write_ahead(finding, c2, None, decision="pending", group=f"revshell:{ip}:{port}") as w:
                r = nft._nft_put_rv(c2, w.ttl_min)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                reverts.append(c2)
                actions.append(tr("C2 channel cut in nftables ({ip}:{port}) with no time limit, until you decide "
                                  "(arx blocks)", ip=ip, port=port) if not w.degraded else
                               tr("C2 channel cut in nftables ({ip}:{port})", ip=ip, port=port) + w.note)
        if not reverts and not keep:
            actions.append(tr("the C2 channel IS STILL OPEN (no usable nftables)"))
        # 2) suspender SOLO el proceso dueño, nunca por nombre. Con su nacimiento (pid, inicio) es el mismo
        #    proceso aunque ya haya hecho exec a otro programa conservando el socket (B52); sin él (un target
        #    antiguo), solo si /proc/<pid>/exe sigue siendo el mismo binario.
        births = target.get("births") if isinstance(target.get("births"), dict) else {}
        stopped, kept = [], {}
        cands = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and p != os.getpid()]
        plan = {"tool": "sigstop", "exe": exe, "pids": cands, "pid_only": True,
                **({"births": {k: v for k, v in births.items() if k in {str(p) for p in cands}}} if births else {})}
        with intents._write_ahead(finding, plan) as w:   # 03-H8: anotado antes de pararlos
            if exe.startswith("/") and cands and not w.ok:
                actions.append(w.refusal)
            elif exe.startswith("/"):
                freezer._prepare_hold(finding)
                for pid in cands:
                    start = births.get(str(pid))
                    # con su nacimiento (pid, inicio) es el mismo proceso aunque haya hecho exec (B52); sin él, solo si
                    # /proc/<pid>/exe sigue siendo el mismo binario (y su nacimiento de ahora queda anotado: retenerlo
                    # o soltarlo después es a ESE proceso, 03-H10). Por pidfd: nada llega a quien herede el número
                    ident = {"birth": start} if isinstance(start, int) else \
                        {"exe": exe, **({"birth": b} if (b := procsig.birth_of(pid)) is not None else {})}
                    if _base._signal(pid, signal.SIGSTOP, **ident):
                        stopped.append(pid)
                        if isinstance(ident.get("birth"), int):
                            kept[str(pid)] = ident["birth"]
            if stopped:
                revert = {"tool": "sigstop", "exe": exe, "pids": stopped, "pid_only": True,
                          **({"births": kept} if kept else {})}
                # el texto de siempre de la suspensión (retenida o con su SIGCONT a la hora) y, si entró, el congelador
                actions.append(_suspended_text(finding, revert, len(stopped))
                               + freezer._hold(finding, revert))   # 03-H10: retenido, en el congelador
                w.commit(revert)
                reverts.append(revert)
            elif w.ok or not cands:
                actions.append(tr("no live process to suspend"))
        if not reverts:
            return " · ".join(actions), None
        return " · ".join(actions), reverts[0]
    return tr("proposal (no safe automatic executor for this type)"), None


# Un hallazgo de ESTADO (un fichero desviado, un SUID nuevo, una cuenta con uid 0) sale en cada barrido que lo mira
# mientras siga ahí. Cuando uno de esos barridos ya no lo ve, se anota que se fue (`gone_at`); si vuelve, es OTRA VEZ,
# aunque su huella ya se conociera. Piloto B, f5-lenta-2: la misma concesión de sudoers que se había limpiado 16 h antes
# volvió letra a letra con las mismas huellas (`integrity|ruta|sha`) y no dio ningún crit. Lo de comportamiento
# (puertos, procesos, ejecutables) va y viene por naturaleza: queda fuera, como antes.
def state_scope(f: dict) -> str | None:
    """Qué barrido ve este hallazgo de estado: "files" (integridad, en el completo), "suid" (cuando se miran los SUID),
    "uid0" (cuentas) o "ports" (puertos en escucha, en cada barrido); None si no es de estado. Vale para un hallazgo y para su entrada guardada (mismos kind e item)."""
    kind = f.get("kind")
    if kind == "integrity" and f.get("item") == "suid_set":
        return "suid"
    spec = kinds.FINDING_KINDS.get(kind) if isinstance(kind, str) else None   # el barrido de cada tipo: arx.kinds
    return spec.scope if spec else None


def settle_state(present: set, scopes: set, now=None) -> int:
    """Tras un barrido que miró `scopes`: lo de esos ámbitos que no salió en él (`present`, sus huellas) se anota como
    ido. Devuelve cuántos. Solo escribe si alguno cambia."""
    now = now or _base._now()
    with config.locked():
        st = _read_findings()
        if _pending_seen:
            _merge_pending(st)
        gone = [fp for fp, e in st.items() if isinstance(e, dict) and not e.get("gone_at") and fp not in present
                and state_scope(e) in scopes]
        for fp in gone:
            st[fp] = {**st[fp], "gone_at": _base._iso(now), **({"gone_o": m} if (m := _obs_for(now)) else {})}
        pruned = False
        if _mono() - _pruned_at[0] >= PRUNE_EVERY_S:
            _pruned_at[0] = _mono()
            pruned = _prune_findings(st, now)
        if gone or pruned:
            _save_findings(st)
    return len(gone)


# Revisión independiente (baja): la hora de la decisión viaja a las acciones (lo que ya estaba bloqueado se mide con
# ella, y el registro nace con ella), sin cambiar la firma de cada ejecutor. Por hilo.
_decision = threading.local()


def _decision_now():
    return getattr(_decision, "now", None)


# Revisión independiente (H, diseño 7a): con el cerrojo de estado suelto durante la acción (04-M2), dos `handle` del
# MISMO hallazgo a la vez (el hilo de exec y el barrido; el guardián y un `arx guard --once --enforce`) actuaban los
# dos: dos registros, dos acciones del freno (minero 1/10, fuerza bruta 2/10 en la VM). Ahora cada hallazgo reserva su
# huella mientras se decide y se actúa: un `flock` por franja (ACT_STRIPES ficheros en /run/arx/act, por el hash de la
# huella), tomado ANTES que el cerrojo de estado (orden: franja → estado, siempre igual; nadie toma una franja con el
# estado tomado). El segundo espera a que el primero termine y entonces ve «ya contenido». Si la espera vence (otro
# atascado más de ACT_WAIT_S), sigue sin reserva: nunca se queda sin contener por esperar.
ACT_STRIPES = 256
ACT_WAIT_S = 120.0
_stripe_stopped: dict[int, dict] = {}


@contextlib.contextmanager
def _reserve_fp(fp: str):
    try:
        import fcntl
    except ImportError:
        yield
        return
    base = config.run_dir() or config.state_dir()
    n = int(hashlib.sha1(str(fp).encode("utf-8", "surrogateescape")).hexdigest()[:4], 16) % ACT_STRIPES
    fd = None
    try:
        (base / "act").mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(base / "act" / f"{n:02x}.lock", os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        # revisión N9: un titular PARADO (un `arx` con Ctrl+Z que tiene la franja) haría esperar ACT_WAIT_S cada vez;
        # como en config.locked (R10), mientras siga siendo ese proceso y siga parado, la espera es casi cero
        wait = ACT_WAIT_S
        held = _stripe_stopped.get(n)
        if held:
            now_st = config._proc_state(held["pid"])
            if now_st and now_st.get("state") in ("T", "t") and now_st.get("start") == held.get("start"):
                wait = config.STOPPED_HOLDER_WAIT_S
            else:
                _stripe_stopped.pop(n, None)
        deadline = time.monotonic() + wait
        delay = 0.005
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                _stripe_stopped.pop(n, None)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    h = config._holder(fd)
                    if h and h.get("state") in ("T", "t"):
                        _stripe_stopped[n] = h
                    os.close(fd)
                    fd = None
                    break
                time.sleep(delay)
                delay = min(delay * 2, 0.05)
    except OSError:
        if fd is not None:
            os.close(fd)
        fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def handle(finding: dict, enforce: bool = False, authorized: bool = False,
           cfg: dict | None = None, now=None) -> dict:
    """Decide y registra la respuesta a un hallazgo (ver `_handle`)."""
    now = now or _base._now()
    prev = _decision_now()
    _decision.now = now
    try:
        if config.holds("state"):   # quien llama ya tiene el estado: tomar la franja después rompería el orden
            return _handle(finding, enforce, authorized, cfg, now)
        with _reserve_fp(fingerprint(finding)):
            return _handle(finding, enforce, authorized, cfg, now)
    finally:
        _decision.now = prev


def _handle(finding: dict, enforce: bool = False, authorized: bool = False,
            cfg: dict | None = None, now=None) -> dict:
    """Decide y registra la respuesta a un hallazgo. Devuelve el desenlace.

    `outcome["new"]` es True solo la primera vez que se ve esta amenaza: es la señal que
    usan las alertas y el motor LLM para no repetirse cada barrido.
    """
    now = now or _base._now()
    plan = classify(finding)
    if plan.get("recheck_tx"):   # esperar a que cierre la transacción, como mucho media hora (un cerrojo retenido)
        try:
            since = float((config.read_json(_findings_path(), {}).get(fingerprint(finding)) or {}).get("recheck_tx") or 0)
        except (TypeError, ValueError):
            since = 0.0
        if since and now.timestamp() - since > TX_WAIT_MAX_S:
            plan = classify(finding, tx_wait_over=True)
    tier = plan["tier"]
    fp = fingerprint(finding)
    burst = finding.get("burst") if isinstance(finding.get("burst"), dict) else None  # un estado más de la ráfaga de un fichero
    outcome = {
        "fp": fp,
        "sev": finding.get("sev"),
        "detail": finding.get("detail"),
        "tier": tier,
        "remediation": plan["action"],
        "reversible": plan["reversible"],
        "finding_kind": finding.get("kind"),
        # PID + nacimiento + ejecutable conservan la identidad del exec; también viajan las
        # razones de alerta sin contención. `record` aplica redacción recursiva a todo el outcome.
        "target": finding.get("target") or {},
        # el porqué viaja con el incidente: quien lee una alerta tiene que poder decidir con él
        "why": finding.get("why"),
    }
    from arx.modules.selfprofile import section
    batch = _batch_state()
    with config.locked():
        with section("handle.read_findings"):
            st = _read_findings()  # lo de disco; lo pendiente se suma al guardar (`_merge_pending`)
        if batch["depth"] and batch["entries"]:   # 04-M3: lo de este barrido que aún no está en disco
            st.update({k: dict(v[0]) for k, v in batch["entries"].items()})
        on_disk = fp in st and fp not in batch["entries"]
        entry = st.get(fp)
        if isinstance(entry, dict):
            entry = dict(entry)   # se cambia abajo: una copia (la de `_read_findings` es la de su caché)
        back = isinstance(entry, dict) and bool(entry.get("gone_at"))  # se fue y vuelve: otra vez (reinfección)
        # W12: un SUID/SGID puesto OTRA vez (otro acto de auditd sobre la misma ruta) es otra vez, aunque el barrido de
        # cada hora no haya llegado a ver que se fue entre medias
        act = (finding.get("target") or {}).get("act") if finding.get("kind") in ("suid_new", "sgid_new") else None
        again = bool(act) and isinstance(entry, dict) and not back and entry.get("act") != act
        # B97: lo que se dejó para cuando terminara una transacción de paquetes se juzga otra vez, como nuevo
        recheck = isinstance(entry, dict) and bool(entry.get("recheck_tx")) and not plan.get("recheck_tx")
        if recheck:
            entry.pop("recheck_tx", None)
        outcome["new"] = entry is None or back or again or recheck
        if back:
            outcome["reappeared"] = entry.pop("gone_at")
            entry.pop("gone_o", None)
        elif again:
            outcome["reappeared"] = entry.get("last_seen")
        entry = entry or {"first_seen": _base._iso(now), "seen": 0, "kind": finding.get("kind"),
                          "detail": finding.get("detail"), "set": finding.get("set"),
                          "item": finding.get("item"), "vaccine": finding.get("vaccine"),
                          "ip": (finding.get("target") or {}).get("ip"),
                          **({"human_cleared": True} if finding.get("kind") == "login_users" and accounts_lock._was_cleared(fp) else {})}
        entry["seen"] += 1
        entry["last_seen"] = _base._iso(now)
        if (m := _obs_for(now)) is not None:
            entry["seen_o"] = m
        if plan.get("recheck_tx") and not entry.get("recheck_tx"):
            entry["recheck_tx"] = now.timestamp()
        if act:
            entry["act"] = act
        revised = bool(burst) and not outcome["new"]
        if revised:  # el mismo incidente con el estado más reciente (lo nuevo ya lo trae `entry`)
            entry["detail"] = finding.get("detail")
            outcome["revision"] = burst.get("n")
            if burst.get("phase") in ("escalated", "closing"):
                outcome["renotify"] = burst["phase"]  # lo que el barrido siguiente avisa aunque no sea nuevo

        reason = protected_reason(finding, cfg) if tier == 1 else None
        if tier == 0:
            status = tr("observed and logged")
        elif tier == 1 and reason:
            outcome["tier"] = 0
            status = tr("protected ({reason}): observed only", reason=reason)
        elif tier == 1 and (blk := _active_block(fp, now)):
            status = tr("already contained (active block {blk})", blk=_until(blk))
            with config.released():   # 04-M2: la acción, sin retener el cerrojo (cada paso toma el suyo)
                n = confinement._extend_containment(blk) if enforce else 0
            if n:
                status += tr(" · and {n} new process(es) of the same program", n=n)
            pid = (finding.get("target") or {}).get("pid")
            if enforce and finding.get("kind") == "unexpected_exec" and \
                    pid not in _contained_pids(fp):  # otro proceso del mismo hijo: también, bajo el mismo aviso
                with config.released():
                    more, revert = _contain_process(finding.get("target") or {}, finding)
                if revert:
                    status += f" · {more}"
        elif tier in (1, 2) and (exc := _learned_exception(finding)):
            # E6: lo confirmaste tú como normal. Queda en el registro, sin acción ni aviso, hasta que caduque
            outcome["tier"] = 0
            outcome["learned"] = exc.get("expires")
            status = tr("matches what you confirmed as normal on {at} (until {until}): logged, no action. To undo it:  "
                        "arx ai learned --forget {bfp}", at=str(exc.get("at"))[:10], until=str(exc.get("expires"))[:10],
                        bfp=finding.get("bfp"))
        elif tier == 1 and (rev := _reverted_by_you(finding)):
            # E5: lo deshiciste tú. El mismo comportamiento no se vuelve a contener solo: se vigila y se avisa
            outcome["tier"] = 0
            outcome["reverted_before"] = rev.get("at")
            status = tr("you reverted this same behavior on {at}: watching it, not acting again on my own. To have "
                        "Arx act again:  arx ai decisions --forget {bfp}", at=str(rev.get("at"))[:16],
                        bfp=finding.get("bfp"))
        elif tier == 1 and enforce and finding.get("kind") in _base.NET_ORIGIN_KINDS \
                and (finding.get("target") or {}).get("ip") \
                and (entry.get("blocked_before") or netmem.repeat_ttl((finding.get("target") or {})["ip"], now) > _base.DEFAULT_TTL_MIN) \
                and not breaker_tripped(now, finding.get("sev"), finding):
            # Quien vuelve (con la misma huella tras caducar su bloqueo, o con otra: la de la fuerza bruta cambia con
            # el número de fallos) se bloquea otra vez y más tiempo, sin preguntar: es el mismo ataque (servidor
            # de pruebas, 2026-12-10). Antes quedaba como Tier 2 pendiente y sin bloqueo.
            ttl = netmem.repeat_ttl((finding.get("target") or {})["ip"], now) if finding.get("kind") in _base.ESCALATE_KINDS \
                else _base.DEFAULT_TTL_MIN
            with config.released():   # 04-M2
                status, revert = netmem._net_block(finding, cfg, now, ttl)
            if revert and revert.get("existing"):
                # 07-#7: sigue bloqueada (el mismo ataque, con otra cuenta de fallos): ni ha vuelto ni es otra acción
                outcome["revert"] = revert
            elif revert:
                entry.pop("blocked_before", None)
                outcome["revert"], outcome["repeat_ttl_min"] = revert, ttl
                _note_action(now, finding=finding)
                status = tr("came back: blocked again, for longer ({d}) · {done}", d=netmem._span_text(ttl), done=status)
            elif entry.get("blocked_before"):   # no se pudo bloquear (sin nft, ufw inactivo): decide una persona
                outcome["tier"] = 2
                pid = _add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                          action=plan['action'])})
                outcome["pending_id"] = pid
                status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                            "or accept: arx accept {fp}", pid=pid, fp=fp) + f" · {status}"
        elif tier == 1 and entry.get("blocked_before") and enforce and _hold_worthy(finding, {"tool": "sigstop"}) \
                and not breaker_tripped(now, finding.get("sev"), finding):
            # Volvió tras caducar su bloqueo y sigue con señales claras de daño (en pruebas, el bot siguió
            # así). Con la retención no hay bucle de bloquear y soltar: se suspende otra vez y queda retenido hasta que
            # decidas; la decisión de terminarlo queda pendiente. También lo que se escapó con una versión anterior.
            pid = _add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                      action=plan['action'])})
            outcome["pending_id"] = pid
            with config.released():   # 04-M2
                done, revert = _execute_tier1(finding, cfg)
            if revert:
                _note_action(now, finding=finding)
                for b in (blocks := _load_blocks()):
                    if b.get("fp") == fp and b.get("revert") == revert:   # retenido ya: no espera a otra hora
                        b["expires_at"], b["held_at"] = None, _base._iso(now)
                        b.pop("exp_o", None)
                _save_blocks(blocks)
                outcome["revert"] = revert
                status = tr("came back after its block expired, with clear signs of harm: {done} · arx authorize "
                            "{pid} ends it", done=done, pid=pid)
            else:
                outcome["tier"] = 2
                status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                            "or accept: arx accept {fp}", pid=pid, fp=fp) + f" · {done}"
        elif tier == 1 and entry.get("blocked_before"):
            outcome["tier"] = 2
            pid = _add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                      action=plan['action'])})
            outcome["pending_id"] = pid
            status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                        "or accept: arx accept {fp}", pid=pid, fp=fp)
        elif tier == 1 and not enforce:
            outcome["would_act"] = True   # W6: el informe «esto habría bloqueado hoy» lo cuenta por este campo
            status = tr("automatic proposal: enable --enforce to apply")
        elif tier == 1 and (budget := OWN_BUDGET.get(finding.get("kind"))) and \
                len(recent_actions(now, budget)) >= MAX_THROTTLES_PER_HOUR:
            status = tr("automatic slow-downs: already {n} in the last hour → observing only",
                        n=MAX_THROTTLES_PER_HOUR)
        elif tier == 1 and not OWN_BUDGET.get(finding.get("kind")) \
                and breaker_tripped(now, finding.get("sev"), finding) \
                and not (finding.get("target") or {}).get("stopped"):
            # lo que el vigilante ya congeló se registra igual: si no, quedaría congelado sin forma de soltarlo
            status = tr("SAFETY BRAKE: too many automatic actions in the last hour for {what} → observing only",
                        what=brake_origin(finding) or brake_class(finding))
        elif tier == 1:
            with config.released():   # 04-M2: nft, systemctl o usermod, sin que la CLI y Telegram esperen detrás
                if finding.get("kind") in _base.NET_ORIGIN_KINDS and (finding.get("target") or {}).get("ip"):
                    status, revert = netmem._net_block(finding, cfg, now, _base.DEFAULT_TTL_MIN)
                else:
                    status, revert = _execute_tier1(finding, cfg)
            if revert:
                outcome["revert"] = revert
                try:   # W11: a AbuseIPDB, solo si lo activaste (en otro hilo; nunca espera)
                    from arx.modules import intel
                    if not netmem.syn_only(finding):   # revisión D2: lo que solo tiene SYN es falsificable: no sale
                        intel.queue_report(finding)
                except Exception as _err:  # noqa: BLE001
                    vitals.swallowed("response._handle", _err)
                    pass
                # lo que el vigilante ya congeló no gasta el freno: en una cadena de ataque, el cupo
                # queda para lo que aún necesita decisión (B48, prueba real F2). Tampoco lo que ya estaba bloqueado
                # (07-#7): no es una acción nueva
                if not (finding.get("target") or {}).get("stopped") and not revert.get("existing"):
                    if own := OWN_BUDGET.get(finding.get("kind")):
                        _note_action(now, own, finding)
                    else:
                        _note_action(now, finding=finding)
                if finding.get("set"):  # lo primero que quiere saber quien acaba de instalar algo
                    status += tr(" · if legitimate:  arx accept {fp}", fp=fp)
        elif tier == 2 and (blk := _active_block(fp, now) or _lock_of(finding)):
            status = tr("already authorized and active {blk}", blk=_until(blk))
        elif tier == 2 and entry.get("human_cleared"):
            status = tr("you unlocked it: observed only (make it normal with: arx accept {fp})",
                        fp=fp)
        elif authorized:
            status = tr("authorized by word ✓")
        else:  # tier 2
            pid = _add_pending(finding, plan)
            outcome["pending_id"] = pid
            status = tr("PENDING (id {pid}): authorize with: arx authorize {pid}", pid=pid)
        outcome["status"] = status

        changed = entry.get("status") != status
        entry["status"] = status
        st[fp] = entry
        if outcome["new"] or changed or revised or _mono() - _seen_flushed[0] >= SEEN_FLUSH_S:
            prior = _pending_seen.pop(fp, None)  # lo que este hallazgo llevaba sin volcar, a su cuenta (con la hora de ahora)
            if prior:
                entry["seen"] += prior["n"]
            if batch["depth"]:   # 04-M3: una escritura por barrido, al cerrar el lote
                was = batch["entries"].get(fp)
                batch["entries"][fp] = (entry, was[1] if was else on_disk)
            else:
                # releyendo (04-M2): mientras se actuaba, con el cerrojo suelto, otro proceso pudo cambiar el fichero
                _flush_batch({fp: (entry, on_disk)})
        else:  # un hallazgo conocido, con el mismo estado: una vista más, sin tocar el disco
            p = _pending_seen.setdefault(fp, {"n": 0, "last": entry["last_seen"]})
            p["n"] += 1
            p["last"] = entry["last_seen"]
    if outcome["new"] or changed or revised:  # registrar solo lo nuevo o lo que cambia, no cada barrido
        from arx.modules import explain  # M1: evidencia y acciones del incidente (campos opcionales)
        inc = {"kind": "incident", **outcome}
        try:  # E6: la huella del comportamiento tal como se vio, para `arx ai learned add` (no la rehace después)
            from arx.ai import fingerprint as bfp
            beh = bfp.behavior_of(finding)
            inc["bfp"], inc["bfp_parts"] = beh["fp"], beh["parts"]
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("response._handle", _err)
            pass
        if (ev := explain.evidence_of(finding)):
            inc["evidence"] = ev
        if (acts := explain.actions_for(inc)):
            inc["actions"] = acts
        _base.record(explain.cap_incident(inc))
    return outcome
