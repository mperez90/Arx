"""Arx · proposals — Arx propone, tú apruebas (promesa Core, §9 y §12.2).

Dos clases de propuesta, ninguna se aplica sola:

  · Lo que lleva días viéndose sin que nadie diga nada: probablemente es normal, y aceptarlo
    deja de hacer ruido. Solo lo que no es de severidad alta: eso no se normaliza por cansancio.
  · Cerrar lo que un ataque ha demostrado abierto (parche de postura): hoy, SSH. Es un cambio de
    configuración, así que pide tu palabra y se puede deshacer. Se comprueba con sshd que el cambio
    tiene efecto, y nunca se ofrece si te podría dejar fuera.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
from datetime import datetime, timedelta, timezone

from arx import config, i18n, runcmd
from arx.i18n import N_, tr
from arx.modules import procsig, response
from arx.redact import printable
from arx.textio import textlines

SSHD_DROPIN_DIR = "/etc/ssh/sshd_config.d"
SSHD_DROPIN = f"{SSHD_DROPIN_DIR}/00-arx-hardening.conf"
MIN_SEEN = 20        # barridos (y además MIN_DAYS días distintos: H5)
MIN_DAYS = 3
# Lo que escribe cada propuesta y cómo se comprueba con `sshd -T`
_SSH_FIXES = {
    "ssh-no-password": {"line": "PasswordAuthentication no", "key": "passwordauthentication", "value": "no",
                           "bad": ("yes",), "title": N_("stop SSH accepting passwords, keys only")},
    "ssh-root-key-only": {"line": "PermitRootLogin prohibit-password", "key": "permitrootlogin",
                                "value": "without-password", "bad": ("yes",),
                                "title": N_("root can only log in over SSH with a key")},
    # 0.1.2 · cobertura-kernel (H5, T1563.001): un agente reenviado a este servidor lo usa cualquiera que llegue a root
    # aquí; solo se propone si en días nadie reenvió el suyo (kcover.agent_forwarding_used)
    "ssh-no-agent-forwarding": {"line": "AllowAgentForwarding no", "key": "allowagentforwarding", "value": "no",
                                "bad": ("yes",), "title": N_("no SSH agent forwarding into this server")},
}


def _sshd_effective() -> dict[str, str] | None:
    """La configuración que sshd aplica de verdad, incluidos sus ficheros incluidos."""
    if not runcmd.tool("sshd"):
        return None
    try:
        r = runcmd.run(["sshd", "-T"], capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return {k.lower(): v.strip() for k, _, v in (line.partition(" ") for line in textlines(r.stdout))}


def _includes_dropins() -> bool:
    """Sin un `Include` del directorio, el fichero de Arx no tendría ningún efecto."""
    try:
        with open("/etc/ssh/sshd_config", encoding="utf-8", errors="replace", newline="\n") as f:
            return re.search(r"^\s*Include\s+/etc/ssh/sshd_config\.d/", f.read(), re.M | re.I) is not None
    except OSError:
        return False


def _admin_with_key() -> str | None:
    """Una cuenta de administración que entra con llave. Sin ella, cerrar contraseñas te deja fuera."""
    import pwd

    for name in sorted(response._admin_accounts()):
        try:
            keys = os.path.join(pwd.getpwnam(name).pw_dir, ".ssh", "authorized_keys")
            if os.path.getsize(keys) > 0 and (response._shadow_entry(name) or [""] * 8)[7] != "1":
                return name
        except (KeyError, OSError):
            continue
    return None


def _bruteforce_seen() -> int:
    return sum(e.get("kind") == "auth_bruteforce" for e in response.load_findings().values())


def _campaign_days() -> int:
    """H21: días con una campaña de fuerza bruta repartida por debajo del umbral (una entrada por día)."""
    return sum(e.get("kind") == "ssh_campaign" for e in response.load_findings().values())


def _applied() -> list[str]:
    try:
        with open(SSHD_DROPIN, encoding="utf-8", newline="\n") as f:
            text = f.read()
    except OSError:
        return []
    return [pid for pid, fix in _SSH_FIXES.items() if fix["line"] in text]


def _ssh_proposals() -> list[dict]:
    effective = _sshd_effective()
    if effective is None or not _includes_dropins():
        return []
    attacks = _bruteforce_seen()
    out = []
    for pid, fix in _SSH_FIXES.items():
        if effective.get(fix["key"]) not in fix["bad"] or pid in _applied():
            continue
        if pid == "ssh-no-agent-forwarding":
            from arx.modules import kcover
            if kcover.agent_forwarding_used():
                continue
            out.append({"id": pid, "kind": "posture", "title": tr(fix["title"]),
                        "why": tr("nobody forwarded an SSH agent here in days; a forwarded agent can be used by "
                                  "anyone who reaches root on this server to log into your other servers")})
            continue
        why = (tr("you have had {attacks} brute-force attack(s): with this they could "
                  "no longer work", attacks=attacks)
               if attacks else tr("keeps a weak or stolen password from being enough "
                                  "to get in"))
        if pid == "ssh-no-password" and (days := _campaign_days()):
            # H21: una campaña repartida no se bloquea entera (solo lo que se prueba); sin contraseñas no tiene nada que hacer
            why += tr(" · and {days} day(s) of a distributed campaign that keeps each address below the threshold: "
                      "without passwords it cannot get in, whatever its size", days=days)
        out.append({"id": pid, "kind": "posture", "title": tr(fix["title"]), "why": why,
                    "admin_with_key": _admin_with_key()})
    return out


# H5 (campo de rc3, señuelo): «aceptar como normal» se proponía para el malware de la intrusión (el binario del bot,
# re-detectado cada hora: «visto 5.539 veces»; /tmp/cache, /var/tmp/KTdZQwaa, /dev/shm/.x/network, la unidad de la
# cuenta comprometida). Bastaba un `arx proposals apply <id>` para meterlo en la base. Ahora solo se propone lo que se
# vio en MIN_DAYS días distintos (no barridos), que nunca llegó con gravedad alta, y que no está atado a nada de esto:
#   · un incidente: una intrusión o una historia de ataque (la marca de la entrada, sus huellas en el registro de
#     incidentes y en las historias abiertas), algo sobre lo que Arx actuó o espera la palabra de alguien;
#   · una cuenta contenida (bloqueada por Arx, o contenida por una intrusión);
#   · la cuarentena;
#   · una ruta típica de malware: las zonas que cualquiera escribe (/tmp, /var/tmp, /dev/shm, /run/user…), un nombre o
#     un directorio oculto, un directorio que cualquiera puede escribir; o una ruta que ya no existe.
_NEVER_NORMALIZE = ("login_users", "login_known", "uid0_account", "suid_new", "integrity", "intel_ip")
# M8 (revisión de la pista de respuesta): los conjuntos de COMPORTAMIENTO (qué cuenta hace barridos de salida, SSH hacia
# otras máquinas, túneles, balizas, DNS por túnel…): «aceptar como normal: www-data» haciendo barridos no se propone
_BEHAVIOR_SETS = ("outbound_sweepers", "ssh_out", "ssh_lateral", "ssh_tunnels", "beacons", "dns_tunnel", "doh_clients",
                  "imds_access", "container_escape", "ctr_runtime_socket", "web_script_modified", "webshell_invoked",
                  "root_unexplained", "past_root", "remote_agents", "cpu_heavy", "bulk_writers", "sensor_busy",
                  "egress_lasting", "egress_volume", "net_tunnels", "raw_sockets", "remote_access", "box_addresses", "ca_roots", "local_network", "dep_installs", "image_repos",
                  "kube_token_readers", "kube_clients", "kube_changes", "kube_posture",
                  "data_gathering",
                  "learned_odd", "gate_habit", "unit_programs", "unit_powers", "unit_scripts", "unit_images", "bpf_hooks", "kernel_watchers",
                  "web_page_modified", "web_memory_code")
_MALWARE_PLACES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/", "/run/lock/", "/var/crash/",
                   "/dev/mqueue/", "/var/lib/php/sessions/")
_USER_UNIT_RE = re.compile(r"^user(?:-runtime-dir)?@(\d+)\.service$")
INCIDENTS_TAIL = 8 << 20     # lo más reciente del registro de incidentes que se mira (solo si hay candidatas)
_SEV_RANK = {"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}


def _item_path(e: dict) -> str | None:
    item = str(e.get("item") or "")
    return item if item.startswith("/") else None


def _malware_place(path: str) -> bool:
    """¿Una ruta típica de malware? Las zonas que cualquiera escribe, un componente oculto, o un directorio que puede
    escribir alguien que no es root (M8): el de una cuenta (/home/bob/bin), una raíz web (/var/www/…/uploads de
    www-data), el de un servicio, uno con escritura para un grupo que no es root y tiene algún miembro que no es root,
    o para todos sin el bit pegajoso."""
    if path.startswith(_MALWARE_PLACES):
        return True
    parts = [p for p in path.split("/") if p]
    if any(p.startswith(".") for p in parts):
        return True
    cur = ""
    for p in parts[:-1]:
        cur += "/" + p
        try:
            st = os.stat(cur)   # el directorio de verdad: un enlace (/bin → usr/bin) siempre dice 0777
        except OSError:
            return False
        if st.st_uid != 0 or (st.st_mode & 0o020 and st.st_gid != 0 and _group_has_non_root(st.st_gid)) \
                or (st.st_mode & 0o002 and not st.st_mode & 0o1000):
            return True
    return False


def _group_has_non_root(gid: int) -> bool:
    """¿Escribe alguien que no es root por ese grupo? Sus miembros en /etc/group y las cuentas que lo tienen como grupo
    principal. En Debian, /usr/local es de root:staff con escritura de grupo; con staff vacío no la escribe nadie más
    que root, y lo de /usr/local/bin vuelve a poder proponerse."""
    import grp
    import pwd
    try:
        if any(m != "root" for m in grp.getgrgid(gid).gr_mem):
            return True
    except KeyError:
        return True   # un grupo que no existe: no se sabe quién escribe, se trata como escribible
    try:
        return any(p.pw_gid == gid and p.pw_uid != 0 for p in pwd.getpwall())
    except OSError:
        return True


def _account_of(e: dict) -> str | None:
    """La cuenta a la que pertenece el elemento: la unidad de systemd de un usuario (user@1001.service)."""
    m = _USER_UNIT_RE.match(str(e.get("item") or ""))
    if not m:
        return None
    import pwd
    try:
        return pwd.getpwuid(int(m.group(1))).pw_name
    except (KeyError, ValueError, OverflowError):
        return m.group(1)


def _incident_context() -> dict:
    """Lo que ata un hallazgo a un incidente, leído una vez: bloqueos y pendientes, cuentas contenidas, cuarentena,
    historias abiertas y lo grave del registro de incidentes reciente."""
    from arx.modules import intrusion
    ctx = {"acted": set(), "accounts": set(), "quarantined": set(), "story": set(), "grave": set(), "texts": []}
    try:
        for b in response._load_blocks():
            if b.get("fp"):
                ctx["acted"].add(str(b["fp"]))
            rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
            if response._is_account_lock(b) and rv.get("user"):
                ctx["accounts"].add(str(rv["user"]))
            if b.get("origin_of"):
                ctx["accounts"].add(str(b["origin_of"]))
        for p in response._load_pending():
            if p.get("fp"):
                ctx["acted"].add(str(p["fp"]))
    except Exception:  # noqa: BLE001 - sin saberlo, nada se propone de más: lo de abajo sigue
        pass
    try:
        ctx["quarantined"] = {str(q.get("origin")) for q in response.list_quarantine() if q.get("origin")}
    except Exception:  # noqa: BLE001
        pass
    try:
        for user, actor in (intrusion.load().get("actors") or {}).items():
            if actor.get("contained_at"):
                ctx["accounts"].add(str(user))
            for sg in (actor.get("signals") or []) + (actor.get("history") or []):
                if isinstance(sg, dict) and sg.get("fp"):
                    ctx["story"].add(str(sg["fp"]))
    except Exception:  # noqa: BLE001
        pass
    _scan_incidents(ctx)
    return ctx


def _scan_incidents(ctx: dict) -> None:
    """Del final del registro de incidentes: las huellas que llegaron con gravedad alta o crítica, y de cada intrusión o
    historia de ataque, sus cuentas, sus huellas y su texto (en él se busca la ruta de lo que se iba a proponer)."""
    import json

    path = response._incidents_path()
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - INCIDENTS_TAIL))
            data = f.read()
    except OSError:
        return
    for raw in textlines(data):
        if not (b'"crit"' in raw or b'"high"' in raw or b'"story"' in raw or b'"intrusion"' in raw):
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(e, dict) or e.get("kind") != "incident":
            continue
        if e.get("sev") in ("high", "crit") and e.get("fp"):
            ctx["grave"].add(str(e["fp"]))
        if e.get("finding_kind") in ("intrusion", "story"):
            t = e.get("target") if isinstance(e.get("target"), dict) else {}
            if t.get("user"):
                ctx["accounts"].add(str(t["user"]).partition("@")[0])
            ctx["story"].update(str(x) for x in e.get("fps") or () if x)
            ctx["texts"].append("\n".join(str(x) for x in [e.get("detail"), e.get("status"), *(e.get("story") or [])]))


def not_normal_reason(fp: str, e: dict, ctx: dict) -> str | None:
    """Por qué este hallazgo no se propone como normal (None: se puede proponer)."""
    if e.get("kind") in _NEVER_NORMALIZE:
        return tr("who logs in or what gives root is never made normal by repetition")
    if e.get("set") in _BEHAVIOR_SETS or e.get("kind") in _BEHAVIOR_SETS:
        return tr("what an account or a program does (scans, tunnels, connections) is never made normal by repetition")
    if _SEV_RANK.get(e.get("sev"), 0) >= _SEV_RANK["high"] or fp in ctx["grave"]:
        return tr("it arrived with high severity")
    if e.get("incident") or fp in ctx["story"]:
        return tr("it is part of an intrusion or an attack story")
    if e.get("blocked_before") or fp in ctx["acted"]:
        return tr("Arx acted on it or it waits for someone's word")
    who = _account_of(e)
    if who and who in ctx["accounts"]:
        return tr("it belongs to the contained account {user}", user=who)
    path = _item_path(e)
    if path:
        if path in ctx["quarantined"]:
            return tr("it is in quarantine")
        if _malware_place(path):
            return tr("it lives where malware lives (a place anyone can write, or a hidden one)")
        if not os.path.lexists(path):
            return tr("it no longer exists")
        if len(path) >= 6 and any(path in t for t in ctx["texts"]):
            return tr("it is part of an intrusion or an attack story")
    return None


def _repeat_proposals(now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=MIN_DAYS)
    cand = []
    for fp, e in response.load_findings().items():
        if not isinstance(e, dict) or not e.get("set") or e.get("gone_at") or e.get("kind") in _NEVER_NORMALIZE \
                or e.get("set") in _BEHAVIOR_SETS:
            continue  # quién entra, qué da root o qué hace una cuenta no se normaliza porque lleve días ahí
        try:
            first = datetime.fromisoformat(str(e.get("first_seen")))
        except ValueError:
            continue
        # H5: días distintos, no barridos (una entrada de antes de contarlos espera a tenerlos)
        if e.get("seen", 0) >= MIN_SEEN and int(e.get("days") or 0) >= MIN_DAYS and first <= cutoff:
            cand.append((fp, e))
    if not cand:
        return []
    ctx = _incident_context()
    out = []
    for fp, e in cand:
        if not_normal_reason(fp, e, ctx):
            continue
        out.append({"id": fp, "kind": "normalize", "title": tr("accept as normal: {v}", v=printable(e.get('item'))),
                    "why": tr("seen on {days} different days since {v}, with nobody reviewing it",
                              days=int(e.get("days") or 0), v=str(e.get('first_seen'))[:10])})
    return out


def _not_proposed(pid: str) -> str | None:
    """Por qué `arx proposals apply <pid>` no acepta esto como normal (None: está propuesto ahora)."""
    if pid in {p["id"] for p in _repeat_proposals()}:
        return None
    st = response.load_findings()
    e = st.get(pid)
    if isinstance(e, dict):
        why = not_normal_reason(pid, e, _incident_context()) if e.get("set") else None
        return tr("not applied: {pid} is not proposed as normal ({why}); if you are sure:  arx accept {pid}",
                  pid=printable(pid), why=why or tr("not seen on enough different days yet"))
    return tr("no proposal with id {pid}", pid=printable(pid))


def all_proposals(now: datetime | None = None) -> list[dict]:
    from arx.modules import hardening, noexec
    try:
        execs = noexec.proposals()   # W5: el bloqueo nativo del kernel para los servicios expuestos
    except Exception:  # una propuesta que no se puede calcular no esconde las demás
        execs = []
    try:
        kernel = hardening.sysctl_proposals()   # W6: parámetros del kernel, aplicables y reversibles
    except Exception:
        kernel = []
    try:
        from arx.modules import landlock   # 0.1.2 · cobertura-red (06-H10): confinamiento aprendido
        confine = landlock.proposals()
    except Exception:
        confine = []
    try:
        from arx.modules import bootlock   # decisión 0.1.2: el lockdown del núcleo, solo si el operador lo aprueba
        boot = bootlock.proposals()
    except Exception:
        boot = []
    try:
        from arx.modules import imaplan   # 0.1.3 (A20): que el núcleo apunte lo que se ejecuta desde el arranque
        boot = boot + imaplan.proposals()
    except Exception:
        pass
    try:
        from arx.modules import smbwatch   # campo rc3 (H4): que Samba escriba sus inicios de sesión
        from arx.modules import authwatch   # 0.1.3 · B51: que las bases de datos escriban los suyos
        smb = smbwatch.proposals() + authwatch.proposals()
    except Exception:
        smb = []
    try:
        from arx.modules import kdoors   # 0.1.2: módulos a demanda con un fallo sin arreglar en este núcleo
        doors = kdoors.proposals()
    except Exception:
        doors = []
    return _ssh_proposals() + execs + confine + doors + kernel + boot + smb + _repeat_proposals(now)


def _print_score() -> None:
    """W6: la puntuación de endurecimiento y lo que más la sube (lo que Arx no puede aplicar, con su comando)."""
    from arx.modules import hardening
    try:
        sc = hardening.score()
    except Exception:  # noqa: BLE001
        return
    if sc["score"] is None:
        return
    print(tr("\n▸ Hardening: {s}/100 ({n} checks). What raises it most:", s=sc["score"], n=sc["checked"]))
    for i in sc["todo"][:8]:
        print(tr("  +{g:<3} {title}\n        {fix}", g=i["gain"], title=i["title"],
                 fix=i["fix"] or "—"))


def _reload_sshd() -> bool:
    for argv in (["systemctl", "reload", "ssh"], ["systemctl", "reload", "sshd"]):
        if runcmd.tool(argv[0]):
            try:
                if runcmd.run(argv, capture_output=True, timeout=15).returncode == 0:
                    return True
            except (OSError, subprocess.TimeoutExpired):
                pass
    return _hup_sshd()  # sin systemd: la señal de recarga de toda la vida


SSHD_PIDFILE = "/run/sshd.pid"


def _argv0(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read(512).split(b"\0")[0].decode("utf-8", "replace")
    except OSError:
        return None


def _hup_sshd() -> bool:
    """SIGHUP al sshd que escucha, el del archivo de pid, y a nadie más: el archivo puede ser viejo, y su número, de otro
    proceso (un HUP mata por defecto). Se lee el nacimiento y el ejecutable del que lo lleva AHORA, que ha de ser el sshd
    maestro (una sesión se retitula `sshd: ana [priv]`), y la señal sale por pidfd con esa identidad (procsig)."""
    try:
        with open(SSHD_PIDFILE, encoding="ascii", newline="\n") as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        return False
    exe, birth, argv0 = procsig.exe_of(pid), procsig.birth_of(pid), _argv0(pid) or ""
    # el maestro: «/usr/sbin/sshd» o, con OpenSSH reciente, retitulado «sshd: /usr/sbin/sshd -D [listener] 0 of 10-100
    # startups» (mini-lab, 0.0.9.1: sin esto, sin systemd, ninguna propuesta de SSH llegaba a aplicarse)
    listener = os.path.basename(argv0) == "sshd" or (argv0.startswith("sshd: ") and "[listener]" in argv0)
    if pid <= 1 or not exe or birth is None or os.path.basename(exe) != "sshd" or not listener:
        return False
    return procsig.send(pid, signal.SIGHUP, birth=birth, exe=exe)


def _write_dropin(lines: list[str]) -> None:
    from arx.modules import integrity
    if not lines:
        integrity.retire_own(SSHD_DROPIN)   # antes de borrar: su desaparición no es un aviso
        try:
            os.unlink(SSHD_DROPIN)
        except OSError:
            pass
        return
    text = "# Arx: proposal approved by the operator. Undo it with: arx proposals revert <id>\n" + "\n".join(lines) + "\n"
    integrity.place_own(SSHD_DROPIN, text)  # W0: sshd_config se vigila; lo que aplica el dueño no es un ataque


def _put_back(lines: list[str]) -> None:
    """El drop-in de antes. Si ni eso cabe, fuera: con uno que sshd no acepta, no volvería a arrancar."""
    try:
        _write_dropin(lines)
    except OSError as e:
        _write_dropin([])
        config.say_unwritten(SSHD_DROPIN, e)


def apply_ssh(pid: str) -> str:
    fix = _SSH_FIXES.get(pid)
    if fix is None:
        return tr("unknown proposal {pid}", pid=printable(pid))
    if pid == "ssh-no-password" and not _admin_with_key():
        return tr("not applied: no admin account has an SSH key, and you would be locked out")
    if not _includes_dropins():
        return tr("not applied: sshd_config does not include {SSHD_DROPIN_DIR}/ and it would have "
                  "no effect", SSHD_DROPIN_DIR=SSHD_DROPIN_DIR)
    current = [_SSH_FIXES[p]["line"] for p in _applied()]
    _write_dropin(sorted({*current, fix["line"]}))
    effective = _sshd_effective()
    if effective is None or effective.get(fix["key"]) != fix["value"]:  # sshd -T falla si no es válida
        _put_back(current)
        return tr("not applied: sshd does not accept it or keeps another value. It was left as it "
                  "was")
    if not _reload_sshd():
        _put_back(current)
        return tr("could not reload sshd: it was left as it was")
    response.record({"kind": "proposal_applied", "detail": tr(fix["title"]), "result": fix["line"]})
    return (tr("done: {title}. Open sessions stay up. Test it from ANOTHER terminal before closing "
               "this one. Undo with:  arx proposals revert {pid}", title=tr(fix['title']), pid=pid))


def revert_ssh(pid: str) -> str:
    fix = _SSH_FIXES.get(pid)
    if fix is None or pid not in _applied():
        return tr("proposal {pid} is not applied", pid=printable(pid))
    _write_dropin([_SSH_FIXES[p]["line"] for p in _applied() if p != pid])
    reloaded = _reload_sshd()
    response.record({"kind": "proposal_reverted", "detail": tr(fix["title"])})
    return tr("undone: {title}", title=tr(fix['title'])) + ("" if reloaded else tr(". Note: could not reload sshd, do it "
                                                                 "by hand"))


def _smb_owns(pid: str) -> bool:
    from arx.modules import smbwatch
    return smbwatch.owns(pid)


def _db_owns(pid: str) -> bool:
    from arx.modules import authwatch
    return authwatch.owns(pid)


def run(action: str = "list", pid: str | None = None) -> int:

    if action == "list":
        from arx.modules import bootlock, hardening, imaplan, noexec
        props = all_proposals()
        from arx.modules import kdoors
        from arx.modules import landlock
        from arx.modules import authwatch, smbwatch
        applied = _applied() + noexec.applied() + landlock.applied() + hardening.sysctl_applied() + bootlock.applied() \
            + imaplan.applied() + smbwatch.applied() + kdoors.applied() + authwatch.applied()
        _print_score()
        if not props and not applied:
            print(tr("Arx has nothing to propose right now."))
            return 0
        if props:
            print(tr("\n▸ Arx proposes (none of this applies on its own):"))
        for p in props:
            print(tr("  {id}\n      {title}\n      why: {why}",
                     id=p['id'], title=p['title'], why=p['why']))
            if p.get("kind") == "posture" and p["id"] == "ssh-no-password" and not p.get("admin_with_key"):
                print(tr("      ⚠ not possible today: no admin account has an SSH key"))
            for note in p.get("notes") or ():
                print("      · " + note)
            if p.get("blocked"):
                print(tr("      ⚠ not possible today: {why}", why=p["blocked"]))
        for a in applied:
            print(tr("  applied: {a}  ·  undo with:  arx proposals revert {a}", a=a))
            if a == bootlock.PID and (st := bootlock.status()):
                print("      · " + st)
            if a == imaplan.PID and (st := imaplan.status()):
                print("      · " + st)
            if kdoors.owns(a) and (st := kdoors.status(a)):
                print("      · " + st)
        if props:
            print(tr("\nApply one with:  arx proposals apply <id>\n"))
        return 0
    from arx import accounts
    who = accounts.authorize("configure", f"proposals {action}")
    if who is None:
        return 1
    try:
        msg = _carry_out(action, pid, who)
    except OSError as e:   # sin sitio o con el disco en solo lectura: lo que había sigue entero
        msg = not_written(e, pid)
    print(msg)
    return 0 if i18n.starts(msg, "done") or i18n.starts(msg, "undone") or msg.startswith("✓") else 1


def not_written(e: OSError, pid) -> str:
    return tr("not applied: {path} could not be written ({err}). What was there stays as it was", err=e.strerror or type(e).__name__,
              path=printable(str(e.filename or pid)))


def _carry_out(action: str, pid: str | None, who: str) -> str:
    from arx.modules import hardening, noexec
    if str(pid).startswith("noexec:"):
        msg = noexec.revert(str(pid)) if action == "revert" else noexec.apply(str(pid))
    elif str(pid).startswith(("landlock:", "landlock-memfd", "memfd-filter:")):   # 0.1.2 · cobertura-red (06-H10)
        from arx.modules import landlock
        msg = landlock.revert(str(pid)) if action == "revert" else landlock.apply(str(pid))
    elif str(pid).startswith("sysctl:"):
        msg = hardening.revert_sysctl(str(pid)) if action == "revert" else hardening.apply_sysctl(str(pid))
    elif str(pid) == "boot:ima-measure":   # 0.1.3 (A20): el registro del núcleo de lo que se ejecuta
        from arx.modules import imaplan
        msg = imaplan.revert(str(pid)) if action == "revert" else imaplan.apply(str(pid))
    elif str(pid).startswith("boot:"):   # decisión 0.1.2: el lockdown del núcleo (tras reiniciar)
        from arx.modules import bootlock
        msg = bootlock.revert(str(pid)) if action == "revert" else bootlock.apply(str(pid))
    elif str(pid).startswith("modblock:"):   # 0.1.2: no cargar a demanda un módulo con un fallo sin arreglar
        from arx.modules import kdoors
        msg = kdoors.revert(str(pid)) if action == "revert" else kdoors.apply(str(pid))
    elif _smb_owns(str(pid)):   # campo rc3 (H4): la auditoría de Samba, y los monitores declarados (R7)
        from arx.modules import smbwatch
        msg = smbwatch.revert(str(pid)) if action == "revert" else smbwatch.apply(str(pid))
    elif _db_owns(str(pid)):   # 0.1.3 · B51: los fallos de acceso de las bases de datos, en su registro
        from arx.modules import authwatch
        msg = authwatch.revert(str(pid)) if action == "revert" else authwatch.apply(str(pid))
    elif action == "revert":
        msg = revert_ssh(str(pid))
    elif pid in _SSH_FIXES:
        msg = apply_ssh(str(pid))
    elif (refused := _not_proposed(str(pid))):
        msg = refused   # B1: solo lo propuesto ahora (una lista o un botón de antes no mete nada en la base)
    else:
        msg = response.accept(str(pid), by=who) or tr("no proposal with id {pid}", pid=printable(pid))
    return msg
