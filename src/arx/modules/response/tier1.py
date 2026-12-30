"""Arx · response · tier1: la ejecución de lo automático (Tier 1) por tipo de hallazgo (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import ipaddress
import os
import signal
from types import MappingProxyType

from arx import kinds, runcmd
from arx.i18n import tr
from arx.modules import flowwatch, procsig, selfnet
from arx.redact import printable
from arx.modules.response import _base, accounts_lock, actuators, blocking, confinement, freezer, identity, intents, netmem, nft, policy


def _execute_tier1(finding: dict, cfg: dict | None = None,
                   ttl_min: int | None = _base.DEFAULT_TTL_MIN) -> tuple[str, dict | None]:
    """Ejecuta una remediación Tier 1 reversible SOLO en Linux+root.

    Devuelve (status, revert). Fuera de Linux+root NO finge: informa que queda listo para
    ejecutar en el destino. Nunca hace nada irreversible. `cfg["ip_response"]` elige la
    respuesta a escaneo/fuerza bruta: "block" (por defecto) o "tarpit" (estrangular).
    Cada tipo tiene su respondedor en RESPONDERS (revisión 0.1.2, 05-B R1c).
    """
    if not _base._is_linux_root():
        return tr("ready to run on the target (requires Linux + root)"), None
    responder = RESPONDERS.get(finding.get("kind"))
    if responder is None:
        return _proposal()
    return responder(finding, finding.get("target") or {}, cfg, ttl_min)


def _proposal() -> tuple[str, dict | None]:
    """Lo que no tiene un ejecutor automático seguro (o le falta lo que necesita: el puerto, la IP, el proceso)."""
    return tr("proposal (no safe automatic executor for this type)"), None


def _respond_port(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un puerto que escucha: bloqueado en nftables o en ufw."""
    if not target.get("port"):
        return _proposal()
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
    if runcmd.tool("ufw") and nft._ufw_active():
        # `ufw deny` sobre un puerto con regla la SOBRESCRIBE, y al revertir la borraría
        if nft._ufw_has_port_rule(port):
            return (tr("ufw already has a rule for port {port}: not touched (blocking would "
                       "destroy it). Install nftables to cut it without touching your rules",
                       port=port)), None
        revert = {"tool": "ufw", "port": port, "proto": proto, "comment": actuators.UFW_COMMENT}   # revisión N1
        with intents._write_ahead(finding, revert) as w:   # 03-H8: una regla de ufw sobrevive a un reinicio
            if not w.ok:
                return w.refusal, None
            r = runcmd.run(["ufw", "prepend", "deny", f"{port}/{proto}", "comment", actuators.UFW_COMMENT],
                               capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                w.commit()
        if r.returncode == 0:
            return (tr("port {port}/{proto} blocked in ufw (auto-expires in {DEFAULT_TTL_MIN} "
                       "min)", port=port, proto=proto, DEFAULT_TTL_MIN=_base.DEFAULT_TTL_MIN)), revert
        return tr("could not block the port ({v})", v=r.stderr.strip()[:48]), None
    if runcmd.tool("ufw"):
        # `ufw deny` "funciona" con ufw apagado pero no filtra nada → no fingir contención
        return tr("ufw is INACTIVE: a block would have no effect (enable it or decide yourself)"), None
    return tr("no ufw or nftables: no safe block executor on this host"), None


def _respond_confine_unit(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un servicio sin confianza: confinado sin red."""
    return confinement._confine_unit(str(target.get("unit") or ""), str(target.get("cgroup") or ""), finding)


def _respond_sensor_loss(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """El origen de una inundación de eventos: estrangulado."""
    if "cgroup" not in target:   # avisos que faltan sin que nadie inunde (cnsilence)
        return tr("no flood to slow down: alert only"), None
    return actuators._throttle(str(target.get("cgroup") or ""), finding)


def _respond_unexpected_exec(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Lo que un servicio no lanza nunca: contenido (y su script, guardado)."""
    status, revert = actuators._contain_process(target, finding)
    if target.get("script") and not str(target["script"]).startswith("|"):   # W12: el script es la prueba
        status += " · " + actuators._keep_script(str(target["script"]), target.get("pid"), target.get("script_root"))
    return status, revert


def _respond_ransomware(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """El cifrado masivo: congelado y sin red."""
    # W6: congelado y sin red; el vigía ya lo congeló si podía (target.stopped)
    return actuators._contain_process(target, {**finding, "harm": True})


def _respond_kernel_cover(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Lo crítico de la cobertura del núcleo: contenido; lo alto, aviso."""
    # 0.1.2 · cobertura-kernel: solo lo crítico; lo alto es aviso
    kind = finding.get("kind")
    if finding.get("sev") != "crit":
        return tr("an administrator's session or something that needs your word: alert only"), None
    if kind == "memory_access" or (kind == "agent_hijack" and not isinstance(target.get("start"), int)):
        return actuators._suspend_tracer(target, finding)
    if not isinstance(target.get("pid"), int):
        return tr("no process to contain: alert only"), None
    return actuators._contain_process(target, {**finding, "harm": True})


def _respond_exfiltration(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Una salida de datos: limitada en el kernel."""
    # W4: su salida, limitada en el kernel durante una hora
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


def _respond_fileless(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un programa sin fichero, un minero, una herramienta de ataque: copia y suspensión."""
    # copia de /proc/<pid>/exe (sin borrar) y suspensión
    return actuators._contain_fileless(target, finding)


def _respond_webshell_file(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un webshell: apartado."""
    return actuators._quarantine_webshell({**target, "bfp": blocking._bfp(finding), "finding_kind": finding.get("kind")})


def _respond_ptrace(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Leer la memoria de otro proceso: el que lee, suspendido."""
    if finding.get("sev") in ("info", "low"):
        return tr("debugging in a login session, or of its own child: logged only"), None
    if target.get("service_packaged"):   # 0.1.2 (O10): EDR, KernelCare, CRIU: aviso, sin suspender
        return tr("a packaged service reading another process's memory: alert only"), None
    return actuators._suspend_tracer(target, finding)


def _respond_container_drift(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un programa que no estaba en la imagen: contenido."""
    return actuators._contain_container_drift(target, finding)


def _respond_container_escape(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Una salida del contenedor: como un drift crítico."""
    # 0.1.2 · cobertura-red (06-H3): como un drift crítico: evidencia y congelar
    return actuators._contain_container_drift(target, {**finding, "sev": "crit"})


def _respond_webshell_invoked(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un webshell en uso: contenido."""
    # 0.1.2 · cobertura-red (06-H10)
    return actuators._contain_webshell_invoked(target, finding, cfg, ttl_min)


def _respond_executable(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un ejecutable o un proceso nuevo: suspendido o confinado."""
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
    given = actuators._given_pids(target, exe, births)
    # con procesos dados, su identidad; sin ellos (todos los de ese programa), el programa entero (protected_target)
    base = policy.protected_target(exe, given, target.get("pids") or ())
    if base:
        return tr("critical process ({base}): never suspended", base=base), None
    base = exe.rsplit("/", 1)[-1]
    if given is None and confinement.shared_exe(exe):
        return tr("{base} is a shared program (a shell, an interpreter, a system service): nothing is contained "
                  "by its name, only a concrete process", base=base), None
    pids = given if given is not None else actuators._pids_for_exe(exe, births)
    pids = [p for p in pids if p > 1 and p != os.getpid() and not actuators._spared(p)]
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
        loose = [p for p in pids if not actuators._packaged(exe, p)] if system else []
        if system and not (actuators._strong_harm(finding) and loose):
            # lo que no se pudo dejar sin red sigue: suspender a todos los de /usr/bin/x, nunca
            return " · ".join(x for x in (confined_status, tr(
                "{exe} lives in a system directory: its processes are not all suspended at once (other services "
                "may use it); review it", exe=exe)) if x), None
        if system:
            # revisión de la pista: sin confinamiento posible, un binario de un directorio del sistema que no es de
            # ningún paquete y con señales fuertes de daño no se queda solo en aviso: se suspenden los procesos
            # vistos, uno a uno, por pid y nacimiento (no «todos los de ese programa» a partir de ahora)
            pid_only, pids = True, loose
            fallback = tr(" (no confinement possible: the processes seen were suspended one by one, by pid and "
                          "birth)")
        else:
            # Sin confinamiento real (sin cgroup v2 + nftables + systemd, o un proceso que no se pudo
            # mover: medido en el kernel de GitHub, dentro de un contenedor), lo seguro es suspender.
            # Nunca queda libre y con red.
            fallback = tr(" (confinement is not possible on this host: suspended instead)")
    plan = {"tool": "sigstop", "exe": exe, "pids": pids, **({"pid_only": True} if pid_only else {}),
            **({"births": actuators._births_json(births, pids)} if actuators._births_json(births, pids) else {})}
    with intents._write_ahead(finding, plan) as w:   # 03-H8: anotado antes de pararlos
        if not w.ok:
            return " · ".join(x for x in (confined_status, w.refusal) if x), None
        freezer._prepare_hold(finding)
        stopped_pids = [pid for pid in pids if _base._signal(pid, signal.SIGSTOP, **actuators._identity_of(exe, births, pid))]
        if not stopped_pids:
            return tr("could not suspend (race or permissions)"), None
        # solo lo que de verdad se paró (revisión de la pista): un pid que ya era otro no se retiene ni se reanuda
        revert = {"tool": "sigstop", "exe": exe, "pids": stopped_pids,
                  **({"pid_only": True} if pid_only else {}),
                  **({"births": actuators._births_json(births, stopped_pids)} if actuators._births_json(births, stopped_pids) else {})}
        held = freezer._hold(finding, revert)   # 03-H10: con señales claras de daño, retenido en el congelador
        w.commit(revert)
    return ((f"{confined_status} · " if confined_status else "")
            + policy._suspended_text(finding, revert, len(revert["pids"])) + held + fallback), revert


def _respond_rootkit_process(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un proceso oculto: contenido."""
    if not isinstance(target.get("pid"), int):
        return _proposal()
    if not (isinstance(target.get("start"), int) and str(target.get("exe") or "").startswith("/")):
        return tr("the hidden process could not be identified safely (birth or program unreadable): observed "
                  "only"), None
    return actuators._contain_process(target, {**finding, "harm": [tr("hidden process")]})


def _respond_canary(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un canario: más atención y contexto."""
    return tr("alert level raised and context captured"), None


def _respond_flood(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Una inundación: su origen, frenado."""
    return actuators._flood_response(finding, target, cfg)


def _respond_ip(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Un escaneo, fuerza bruta o una IP de inteligencia: bloqueada o estrangulada."""
    kind = finding.get("kind")
    if not target.get("ip"):
        return _proposal()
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
    if not netmem.source_confirmed(finding):   # un escaneo, o una vacuna vista solo por SYN (S7): nunca un bloqueo pleno
        if nft._nft_available():
            return nft._scan_block(finding, ip, fam, ttl_min or _base.DEFAULT_TTL_MIN)
        return tr("IP {ip} is not blocked: it completed no connection, and anyone can send packets with another's "
                  "address: alert only", ip=ip), None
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
    if runcmd.tool("ufw") and nft._ufw_active():
        # prepend: ufw aplica la primera regla que casa, y un `deny` añadido al final queda
        # detrás de tu `allow 22/tcp`: la IP "bloqueada" seguiría llegando al SSH.
        revert = {"tool": "ufw_ip", "ip": ip, "comment": actuators.UFW_COMMENT}   # revisión N1
        with intents._write_ahead(finding, revert, ttl_min or None, decision=None if ttl_min else "pending",
                          group=None if ttl_min else finding.get("group")) as w:   # 03-H8: ufw sobrevive a reinicios
            if not w.ok:
                return w.refusal, None
            if actuators.ufw_foreign_same(ip):
                # W2: el administrador ya tiene una regla para esa dirección: no se añade ni se registra (ufw le
                # pondría el comentario de Arx, o la saltaría, y al caducar Arx borraría la suya o una que no existe).
                # Salir sin commit retira la intención.
                return (tr("IP {ip} already has a rule of yours in ufw: left as it is", ip=ip),
                        {**revert, "existing": True})
            r = runcmd.run(["ufw", "prepend", "deny", "from", ip, "comment", actuators.UFW_COMMENT],
                               capture_output=True, text=True, timeout=15)
            added = actuators.ufw_added(r, revert)
            if added:
                w.commit()
        if r.returncode == 0 and not added:   # W2: «Rule updated» o «Skipping» de una ajena: no es nuestra
            return tr("IP {ip} already has a rule of yours in ufw: left as it is", ip=ip), {**revert, "existing": True}
        if r.returncode == 0:
            if not ttl_min:
                closed, left = flowwatch.cut_peer(ip)
                if not left:
                    return tr("IP {ip} blocked in ufw with no time limit, until you decide (arx blocks); open "
                              "connections of its closed: {n}", ip=ip, n=closed), revert
                return tr("IP {ip} blocked in ufw with no time limit, until you decide (arx blocks); only new "
                          "connections: those already open stay up", ip=ip), revert
            closed, left = (0, 1) if netmem.syn_only(finding) else flowwatch.cut_peer(ip)
            if not left:   # ufw solo mira las nuevas: las que ya tenía se cierran en el núcleo, y se ha comprobado
                return (tr("IP {ip} blocked in ufw; open connections of its closed: {n}. Auto-expires in "
                           "{DEFAULT_TTL_MIN} min", ip=ip, n=closed, DEFAULT_TTL_MIN=ttl_min)), revert
            return (tr("IP {ip} blocked in ufw, for new connections only: those already open "
                       "stay up (install nftables to cut them). Auto-expires in "
                       "{DEFAULT_TTL_MIN} min", ip=ip, DEFAULT_TTL_MIN=ttl_min)), revert
        return tr("could not block the IP ({v})", v=r.stderr.strip()[:48]), None
    if runcmd.tool("ufw"):
        return tr("ufw is INACTIVE: a block would have no effect (enable it or decide yourself)"), None
    return tr("no ufw or nftables: no safe block executor on this host"), None


def _respond_reverse_shell(finding: dict, target: dict, cfg, ttl_min) -> tuple[str, dict | None]:
    """Una shell inversa: canal cortado y proceso suspendido."""
    if not target.get("ip"):
        return _proposal()
    ip = selfnet.canon(target["ip"])   # 03-H6: `::ffff:C2` de un socket AF_INET6 es IPv4 en el cable
    if ip is None:
        return tr("invalid IP ({ip}): no action taken", ip=printable(str(target["ip"]))), None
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
        actions.append(nft.close_open(ip, port) or
                       tr("the C2 channel IS STILL OPEN (no usable nftables)"))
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
            actions.append(policy._suspended_text(finding, revert, len(stopped))
                           + freezer._hold(finding, revert))   # 03-H10: retenido, en el congelador
            w.commit(revert)
            reverts.append(revert)
        elif w.ok or not cands:
            actions.append(tr("no live process to suspend"))
    if not reverts:
        return " · ".join(actions), None
    return " · ".join(actions), reverts[0]


# el respondedor de cada tipo de tier 1 (05-B R1c); una prueba exige que sean justo los tipos de tier 1 del catálogo
RESPONDERS = MappingProxyType({
    "listen_ports": _respond_port,
    "untrusted_update": _respond_confine_unit,
    "injected_library": _respond_confine_unit,
    "sensitive_read": _respond_confine_unit,
    "sensor_loss": _respond_sensor_loss,
    "unexpected_exec": _respond_unexpected_exec,
    "ransomware": _respond_ransomware,
    **dict.fromkeys(kinds.tagged("kernel_cover"), _respond_kernel_cover),   # policy.KERNEL_COVER_CONTAIN
    "exfiltration": _respond_exfiltration,
    "fileless_exec": _respond_fileless,
    "cryptominer": _respond_fileless,
    "attack_tool": _respond_fileless,
    "webshell_file": _respond_webshell_file,
    "ptrace_attach": _respond_ptrace,
    "container_drift": _respond_container_drift,
    "container_escape": _respond_container_escape,
    "webshell_invoked": _respond_webshell_invoked,
    "executables": _respond_executable,
    "processes": _respond_executable,
    "rootkit_process": _respond_rootkit_process,
    "canary": _respond_canary,
    "flood": _respond_flood,
    "port_scan": _respond_ip,
    "auth_bruteforce": _respond_ip,
    "intel_ip": _respond_ip,
    "credential_guessed": _respond_ip,
    "reverse_shell": _respond_reverse_shell,
})
