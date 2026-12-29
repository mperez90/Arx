"""Arx · response · policy: la política: plan por hallazgo, lo protegido, lo que nunca se bloquea y lo inequívoco (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import sys
import time

from arx import config, kinds, memo
from arx.i18n import N_, tr
from arx.modules import admins, procid, recon, selfnet, vitals
from arx.redact import printable
from arx.modules.response import _base, accounts_lock, actuators, confinement, identity, intents, netmem
from arx.textio import textlines
from arx.statelock import serialized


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
    if kind == "auth_bruteforce" and (finding.get("target") or {}).get("shared"):
        # T3 (quinta revisión de detección): rechazos de un proceso smbd que atiende conexiones de varias IP
        # (multicanal): no se sabe de cuál vinieron, así que no se bloquea ninguna
        return {"tier": 0, "action": tr("log and alert: the refusals came from a Samba process that serves several "
                                        "addresses, so it is not known which one sent them; nothing is blocked"),
                "reversible": True, "why": tr("blocking one of them could leave out someone who did nothing")}
    if kind in ("auth_bruteforce", "credential_guessed") and (finding.get("target") or {}).get("client") == "unsure":
        # el formulario de una web que contesta lo mismo a quien entra y a quien no: puede ser un programa de la casa
        return {"tier": 0, "action": tr("log and alert: the answer of that page does not say whether those logins "
                                        "failed, so the address is not blocked"),
                "reversible": True, "why": tr("blocking it now would leave its legitimate users out")}
    if kind == "auth_bruteforce" and (finding.get("target") or {}).get("client") == "learning":
        return {"tier": 0, "action": tr("log and alert: Arx is still learning who logs in here, so the address is not "
                                        "blocked"),
                "reversible": True, "why": tr("blocking it now would leave its legitimate users out")}
    if kind == "auth_bruteforce" and (finding.get("target") or {}).get("client") \
            and (finding.get("target") or {}).get("service") != "smb":
        # 0.1.3 · B51: correo, bases de datos o VPN desde donde alguien de la casa ya entraba bien (la contraseña
        # cambió y un programa tiene la de antes): se dice; quien decide es una persona
        return {"tier": 0, "action": tr("log and alert: somebody normally logs in to that service from that address, so "
                                        "it is not blocked"),
                "reversible": True, "why": tr("blocking it now would leave its legitimate users out")}
    if kind == "auth_bruteforce" and (finding.get("target") or {}).get("client"):
        # S1 (cuarta revisión de detección): rechazos de Samba desde una IP de la que también entran cuentas de verdad
        # (una oficina tras NAT): se avisa siempre; el bloqueo llega por lo que suma en una hora (smbwatch)
        return {"tier": 0, "action": tr("log and alert: logins with an account are also accepted from that address; "
                                        "it is blocked if the refusals keep adding up within the hour"),
                "reversible": True, "why": tr("blocking it now would leave its legitimate users out")}
    if kind == "credential_guessed":
        rule, why = known_origin_rule(finding)
        if rule == "tier2":
            return {"tier": 2, "action": tr("block the origin, if you confirm"), "reversible": True,
                    "why": why}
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
    # Dentro de un contenedor de sistema no hay corte de red por proceso (solo suspenderlo) y sus paquetes no se pueden
    # comprobar desde aquí: sin señales de daño se avisa, con el contenedor, y sigue funcionando.
    if kind in ("executables", "processes") and isinstance(finding.get("container"), dict) and not finding.get("harm"):
        return {"tier": 0, "action": tr("log and alert (a program inside a container)"), "reversible": True,
                "why": (prov or {}).get("reason", "")}
    if kind in ("suid_new", "sgid_new") and isinstance(finding.get("container"), dict):
        return {"tier": 0, "action": tr("log and alert (a program inside a container)"), "reversible": True,
                "why": tr("it is a file of the container, with the permissions of the container's root")}
    # B97 (rc10): mientras un gestor de paquetes instala o actualiza, su base está a medio escribir y lo que acaba de
    # poner sale «sin paquete» o «sin verificar» (Rocky 9: instalar podman confinó NetworkManager-dispatcher). Se
    # vuelve a juzgar, como nuevo, en cuanto termina la transacción.
    if kind in ("executables", "processes") and prov is not None and not prov.get("verified") \
            and not finding.get("harm") and not tx_wait_over and _package_manager_running():
        return {"tier": 0, "recheck_tx": True, "reversible": True,
                "action": tr("log; judged again when the package transaction ends"),
                "why": tr("a package manager is installing or updating right now: its database is half written")}
    if kind == "executables" and not finding.get("harm") \
            and (isinstance(finding.get("engine_update"), dict) or finding.get("engine_part")):
        return {"tier": 0, "action": tr("log and alert (the engine of this node was updated)"), "reversible": True,
                "why": finding.get("why") or ""}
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
    # Un puerto que eligió el núcleo y que solo estuvo abierto un momento: el siguiente será otro número.
    if finding.get("kind") == "listen_ports" and (finding.get("target") or {}).get("fleeting"):
        return {"tier": 0, "action": tr("log and alert (a port the kernel picked, already closed)"), "reversible": True,
                "why": tr("the program will get another number next time: blocking this one would contain nothing")}
    # Uno fijo, ya cerrado, de un programa de paquete, de una sesión o aceptado: un servidor que se arranca y se para.
    if finding.get("kind") == "listen_ports" and (finding.get("target") or {}).get("brief"):
        return {"tier": 0, "action": tr("log and alert (already closed, opened by a known kind of program)"),
                "reversible": True,
                "why": tr("a server someone starts and stops looks like this: blocking the port would break it")}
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
    if kind == "webshell_file" and (finding.get("target") or {}).get("writer") == "unknown":
        return {"tier": 0, "action": tr("log and alert: it was not seen who wrote it, so it is not moved"),
                "reversible": True, "why": tr("the account of the site also uploads its pages")}
    if kind == "webshell_file" and (finding.get("target") or {}).get("writer") == "other":
        return {"tier": 0, "action": tr("log and alert: the web server did not write it, so it is not moved"),
                "reversible": True, "why": tr("a scheduled task or a deployment of that account does the same")}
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
    if kind in ("uid_elevation", "gid_elevation") and (finding.get("target") or {}).get("via") == "unseen":
        return {"tier": 0, "action": tr("log and alert (nothing is stopped)"), "reversible": True,
                "why": tr("doas, pkexec or newgrp look the same when the notice of which program was opened is missing")}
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


# ── intocables ───────────────────────────────────────────────────────────────
def ssh_ports() -> set[int]:
    """Los puertos de SSH de este host: los de la configuración EFECTIVA de sshd (`sshd -T`, con sus Include; 07-#1) y
    los que escucha de verdad un sshd del sistema que corre como root (el kernel: una unidad de socket o un `-p` en la
    línea de órdenes no salen en la configuración). La unión: proteger un puerto de más no deja a nadie fuera."""
    from arx.modules import recon, sweepcache

    def look():
        ports = {int(p) for p in ((recon.collect_ssh() or {}).get("ports") or []) if str(p).isdigit()}
        return frozenset(ports | _sshd_listen_ports() | _ssh_socket_ports() or {22})
    return set(sweepcache.memo(("ssh_ports",), look))     # una vez por barrido: lo preguntan varios


_LISTEN_RE = re.compile(r"^Listen=(?:\S*:)?(\d{1,5}) \(Stream\)\s*$", re.M)
_LISTEN_PORT_RE = re.compile(r"(?:^|:)(\d{1,5})$")
_ssh_socket_cache = memo.Memo(ttl=10.0, retry=1.0, retry_max=10.0, size=1)   # = SSHD_LISTEN_TTL_S


def _ssh_socket_ports_dbus() -> set[int] | None:
    """Lo que escucha ssh.socket o sshd.socket según systemd, por su socket privado de D-Bus (sin procesos): lo que
    está en vigor, también tras editar un drop-in y recargar. None si no se pudo preguntar (sin root, sin systemd)."""
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return None
    try:
        from arx import sdbus
        got = sdbus.show_raw(("ssh.socket", "sshd.socket"), ("Listen",), iface="org.freedesktop.systemd1.Socket")
    except Exception as _err:  # noqa: BLE001 - sin D-Bus, `systemctl show` como antes
        vitals.swallowed("response._ssh_socket_ports_dbus", _err)
        return None
    if got is None:
        return None
    ports = set()
    for props in got.values():
        for item in props.get("Listen") or []:
            if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] == "Stream":
                m = _LISTEN_PORT_RE.search(str(item[1]))
                if m and 0 < int(m.group(1)) < 65536:
                    ports.add(int(m.group(1)))
    return ports


def _ssh_socket_ports() -> set[int]:
    """Revisión S9: con ssh.socket (Ubuntu ≥ 22.10) quien escucha es el PID 1 y el puerto lo dice la unidad de socket
    (`ListenStream=`), que puede no coincidir con sshd_config. Lo que systemd dice que escucha para ssh.socket o
    sshd.socket: por D-Bus (sin procesos) y, si no se puede, con `systemctl show`."""
    def ask():
        ports = _ssh_socket_ports_dbus()
        if ports is not None:
            return frozenset(ports)
        out = recon._run(["systemctl", "show", "-p", "Listen", "ssh.socket", "sshd.socket"])
        if out is None:
            return memo.UNKNOWN          # ni D-Bus ni systemctl: nada que recordar, se vuelve a preguntar al poco
        return frozenset(int(p) for p in _LISTEN_RE.findall(out) if 0 < int(p) < 65536)
    return set(_ssh_socket_cache.get(None, ask, frozenset()))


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
    out = []
    for c in recon.connection_owners():
        pid = c.get("pid")
        if c.get("state") != "ESTABLISHED" or not isinstance(pid, int) \
                or (c.get("exe") or "").rsplit("/", 1)[-1] not in _base._SSHD_EXES:
            continue
        ssh = ssh_ports() if ssh is None else ssh     # solo si hay alguna conexión de un sshd
        if c.get("local_port") not in ssh or not _is_ssh_session(pid):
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


@serialized("ssh_peers", soft=True)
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
        ids.update((os.major(d), os.minor(d), st.st_ino) for d in config.lock_devs(st.st_dev, p))
    if not ids:
        return False
    try:
        with open(proc_locks, encoding="ascii", errors="replace", newline="\n") as f:
            lines = textlines(f.read(1 << 20))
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
        with open(f"{proc}/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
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


def _compromised_accounts() -> set[str]:
    """Las cuentas que ya no dan crédito a su origen: bloqueadas por Arx, contenidas por una intrusión o con una
    historia de ataque registrada."""
    out: set[str] = set()
    try:
        from arx.modules import intrusion
        out |= {u for u in intrusion._locked_accounts() if u}
        for user, actor in (intrusion.load().get("actors") or {}).items():
            if isinstance(actor, dict) and (actor.get("contained_at") or actor.get("story_recorded")
                                            or actor.get("history")):
                out.add(str(user))
    except Exception as _err:  # noqa: BLE001 - sin saberlo, ninguna cuenta da crédito de más: nadie queda eximido
        vitals.swallowed("response._compromised_accounts", _err)
        return {"*"}
    return out


def known_origin_rule(finding: dict, decided: bool = False) -> tuple[str | None, str | None]:
    """H3/A1 (revisión de la pista de respuesta): qué hace Arx con un hallazgo AUTOMÁTICO por volumen (lo marca el
    sensor de sshd con `volume`, desde el journal verificado) que viene de una dirección por la que alguien entra de
    verdad: el par `cuenta@IP` de la base sellada, o la cuenta que entró con llave desde ahí en las últimas 24 h.

      · ("exempt", motivo): pocos fallos, contra esas mismas cuentas y ninguna inexistente (un script con una
        contraseña vieja, alguien que se equivoca): se avisa y no se corta; con muchos (N2), el bloqueo corto;
      · ("short", None): desde ahí, cuentas ajenas o inexistentes: es otra persona detrás de la misma IP (una CGNAT,
        una VPN): bloqueo /32 corto, sin escalera ni red, con el aviso de que es un origen conocido;
      · ("tier2", motivo): una contraseña adivinada en la cuenta del par, con pocos fallos y contra ella: decide una
        persona; con muchos, se bloquea (y la historia de la cuenta decide la intrusión);
      · (None, None): lo de siempre.

    Nunca para lo que decide una persona o la IA (`decided`, `by_operator`, `ai_block|`), el origen de una intrusión
    (`origin_of`), lo que sale de un fichero de syslog o lo que no lleva la marca del sensor. El crédito de una cuenta se
    pierde si está contenida o en una historia de ataque."""
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    kind = finding.get("kind")
    if decided or kind not in ("auth_bruteforce", "credential_guessed") or not t.get("volume") or t.get("log_file") \
            or finding.get("origin_of") or finding.get("by_operator") \
            or str(finding.get("fp_key") or "").startswith("ai_block|") or not t.get("ip"):
        return None, None
    ip = selfnet.canon(t["ip"]) or str(t["ip"])
    pairs = netmem._baseline_pairs().get(ip) or set()
    keyed = set(t.get("key_users") or []) if kind == "auth_bruteforce" and t.get("known") else set()
    if not (pairs or keyed):
        return None, None
    bad = _compromised_accounts()
    if "*" in bad:
        return None, None
    pairs, keyed = pairs - bad, keyed - bad
    tried = {str(u) for u in (t.get("users") or ([t["user"]] if t.get("user") else []))}
    from arx.modules import sensors   # los umbrales del propio sensor (N2): por encima, no es un despiste
    try:
        fails = int(t.get("fails") or 0)
    except (TypeError, ValueError):
        fails = 0
    if kind == "credential_guessed":
        user = str(t.get("user") or "")
        if user in pairs and tried <= {user} and fails <= sensors.GUESSED_AFTER + 1:
            return "tier2", tr("{user} logged in from a place the sealed baseline knows for it, after failing on that "
                               "same account: it may be its owner mistyping, or its password guessed", user=user)
        return None, None
    accounts = pairs | keyed
    if not accounts:
        return "short", None   # el crédito se perdió (cuenta contenida o en una historia): bloqueo corto
    few = fails < (sensors.SLOW_FAILS if t.get("slow") else _base.CLEAR_FAILS)   # N2: quien se equivoca no hace tantos
    if tried and tried <= accounts and not t.get("invalid_users") and few:
        return "exempt", tr("someone this server knows logs in from that IP with these same accounts: usually a "
                            "stale password in a script or a mistyped one; alert, check that machine")
    return "short", None


def protected_reason(finding: dict, cfg: dict | None = None) -> str | None:
    """Por qué este objetivo NO admite acción automática (None = sí la admite). Un hallazgo con `decided` lo pidió una
    persona o la IA (Tier 2, una propuesta autorizada, la acción del operador): las salvaguardas de siempre, sin las de
    lo automático por volumen (known_origin_rule). Lo que fabrican `arx block`, un botón, la IA o una intrusión ya lleva
    su marca (`by_operator`, `ai_block|`, `origin_of`)."""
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
        # B105 y A1 (revisión de la pista de respuesta): la fuerza bruta automática desde una dirección por la que
        # alguien entra de verdad, contra sus mismas cuentas, se avisa; con otras cuentas se bloquea corto (netmem)
        rule, why = known_origin_rule(finding, bool(finding.get("decided")))
        if rule == "exempt":
            return why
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
        if any(actuators._spared(p) for p in target.get("pids") or []):
            return tr("Arx itself: observed only")
    if kind == "attack_tool":
        if target.get("alert_only"):
            return str(target.get("alert_reason") or "") or tr("alert only")
        # revisión S4: se actúa sobre SUS procesos, no sobre un programa entero: el demonio, por su identidad, y nunca un
        # intérprete por llamarse python3 (una herramienta de ataque en Python se contiene)
        pid = next((p for p in target.get("pids") or [] if isinstance(p, int)), None)
        base = protected_daemon(target.get("exe"), pid)
        if base or any(actuators._spared(p) for p in target.get("pids") or []):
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
        base = protected_target(name, actuators._given_pids(target, name, {}), target.get("pids") or ()) \
            if name.startswith("/") else None
        if base:
            return tr("critical process ({base})", base=base)
        if any(t and t in name for t in oob):
            return tr("process marked out-of-bounds")
    path = str(target.get("path") or target.get("file") or "")
    if path and any(path.startswith(t) for t in oob if t.startswith("/")):
        return tr("path marked out-of-bounds")
    return None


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
