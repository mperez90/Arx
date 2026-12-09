"""Arx · intrusion: cuando las señales deterministas dicen «intrusión», Arx actúa en el acto (0.1.0).

Origen: señuelo HTV-FS01, 8 de diciembre. Un bot entró por SSH con una contraseña débil en la cuenta `test`, dejó su
programa en /var/tmp/.update-logs y persistencia en cron (`curl … | bash`). Arx vio cada paso a tiempo (el acceso nuevo,
el binario sospechoso a los 38 s, el crontab) pero cada uno por separado, y lo serio («bloquear la cuenta», «quitar la
persistencia») esperaba la palabra de una persona que no estaba: el bot corrió 19 h.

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

import os
import pwd
import re
import signal
import threading
import time
from datetime import datetime, timedelta, timezone

from arx import config
from arx.i18n import tr

WINDOW_S = 24 * 3600
DECIDE_AFTER_S = 60
MAX_PER_HOUR = 3
MAX_SIGNALS = 40

ACCESS, EXEC, PERSIST, PRIVESC, EVASION, IMPACT = "access", "exec", "persist", "privesc", "evasion", "impact"
_PERSIST_GROUPS = {"cron", "cron_spool", "at_jobs", "anacron", "systemd", "systemd_user", "user_shell_init",
                   "shell_init", "shell_init_rhel", "authorized_keys_users", "authorized_keys_root", "rc_local",
                   "rc_local_rhel", "motd", "udev", "kmod_conf", "ld_preload", "pam", "pam_modules"}
_PRIVESC_GROUPS = {"sudoers", "sudoers_d", "passwd"}
_EVASION_KINDS = {"log_tamper", "audit_blind", "mac_weakened", "firewall_reset", "self_tamper", "self_stopped",
                  "log_injection"}
_SEV = {"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}
_lock = threading.Lock()                 # el barrido y el vigía de exec escriben el mismo estado
_priv_cache: dict[str, tuple[float, str]] = {}
PRIV_TTL_S = 600
_unattributed: dict[str, float] = {}     # huellas sin actor: no volver a recorrer /proc por ellas en cada barrido
UNATTRIBUTED_TTL_S = 600
_CRONTAB_RE = re.compile(r"^/var/spool/cron/(?:crontabs/)?([a-z_][a-z0-9_.-]{0,31})$")
_HOME_RE = re.compile(r"^/home/([a-z_][a-z0-9_.-]{0,31})/")


def _now() -> datetime:
    return datetime.now(timezone.utc)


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
        with open(f"/proc/{int(pid)}/status", encoding="utf-8", errors="replace") as f:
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
    if kind in ("login_users", "credential_guessed", "service_login_new"):
        user, _, ip = str(t.get("user") or "").partition("@")
        ips = [ip or str(t.get("ip") or "")]
        return (user or None), [i for i in ips if i]
    if kind == "local_auth_failure":
        return (str(t.get("user") or "") or None), []
    if kind == "attack_tool" and t.get("user"):   # la cuenta con la que se entró (loginuid), o la del servicio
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
    for pid in _pids_of(t):
        owner = _owner_of_pid(pid)
        if owner:
            return owner, []
    return None, []


def privilege(user: str) -> str:
    """root · admin (sudo/wheel/admin o lo que conceda sudoers) · service (uid < 1000 o sin shell) · user. En caché
    unos minutos: preguntar a sudoers cuesta un proceso por cuenta."""
    hit = _priv_cache.get(user)
    if hit and time.monotonic() - hit[0] < PRIV_TTL_S:
        return hit[1]
    value = _privilege(user)
    _priv_cache[user] = (time.monotonic(), value)
    return value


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
        if user in response._admin_accounts():
            return "admin"
    except Exception:  # noqa: BLE001 - sin saberlo, como si lo fuera: se exige más
        return "admin"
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
    if kind in ("fileless_exec", "reverse_shell", "unexpected_exec", "webshell_file", "attack_tool"):
        return EXEC, sev
    if kind == "cryptominer":
        return (IMPACT, sev) if not t.get("heuristic") else None
    if kind in ("ransomware", "exfiltration"):
        return IMPACT, sev
    if kind == "local_auth_failure":
        # una cuenta fuera de sudoers que intenta hacerse root es escalada, no un despiste; contraseñas mal escritas, leve
        return PRIVESC, (max(sev, 3) if t.get("denied") else sev)
    if kind in ("suid_new", "sgid_new", "file_caps_new", "uid0_account", "sensitive_denied",
                "ptrace_attach", "kernel_module_new", "kernel_module_hidden"):
        return PRIVESC, sev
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
    return None


def _strong_harm(finding: dict) -> bool:
    from arx.modules import response
    strong = {tr(x) for x in response._STRONG_HARM} | set(response._STRONG_HARM)
    return any(h in strong for h in finding.get("harm") or [])


# Lo que por sí solo ya es un ataque, venga de quien venga (salvo una cuenta de administración: ahí, con otra clase)
def _unambiguous(sig: dict) -> bool:
    return (sig["kind"] in ("reverse_shell", "ransomware") and sig["sev"] >= 3) or \
        (sig["kind"] == "attack_tool" and sig["sev"] >= 3 and bool(sig.get("u"))) or \
        (sig["kind"] in ("cryptominer", "fileless_exec") and sig["sev"] >= 4) or \
        (sig["kind"] == "integrity" and sig["cls"] == PERSIST and sig["sev"] >= 4)   # descargar y ejecutar, plantado


def confirmed(signals: list[dict], priv: str) -> bool:
    """La regla: ¿esto es una intrusión? Solo con señales del propio actor, en la ventana."""
    if priv in ("root", "unknown") or not signals:
        return False
    classes = {s["cls"] for s in signals}
    serious = {s["cls"] for s in signals if s["sev"] >= 3 and s["cls"] != ACCESS}
    if priv == "admin":
        # la cuenta de quien administra: hace falta más (tres clases, con ejecución o impacto) o lo inequívoco y otra
        return (len(classes) >= 3 and bool(serious & {EXEC, IMPACT})) or \
            (any(_unambiguous(s) for s in signals) and len(classes) >= 2)
    if any(_unambiguous(s) for s in signals):
        return True
    return len(classes) >= 2 and bool(serious)


# ── estado ───────────────────────────────────────────────────────────────────
def _path():
    return config.state_dir() / "intrusions.json"


def load() -> dict:
    d = config.read_json(_path(), {}) or {}
    d.setdefault("actors", {})
    d.setdefault("contained", [])
    return d


def _prune(d: dict, now: datetime) -> None:
    cut = (now - timedelta(seconds=WINDOW_S)).isoformat()
    for user in list(d["actors"]):
        a = d["actors"][user]
        a["signals"] = [s for s in a.get("signals") or [] if s.get("at", "") >= cut][-MAX_SIGNALS:]
        if a.get("contained_at") and a["contained_at"] < cut:
            a.pop("contained_at")          # pasada la ventana, otra intrusión de la misma cuenta se vuelve a contener
        if not a["signals"] and not a.get("contained_at"):
            d["actors"].pop(user)
    hour = (now - timedelta(hours=1)).isoformat()
    d["contained"] = [c for c in d["contained"] if c >= hour]


def note(findings: list[dict], now: datetime | None = None, d: dict | None = None) -> dict:
    """Añade al estado las señales atribuibles de estos hallazgos (sin repetir la misma huella)."""
    from arx.modules import response
    now = now or _now()
    d = d if d is not None else load()
    seen = {s.get("fp"): s for a in d["actors"].values() for s in a.get("signals") or []}
    mono = time.monotonic()
    for fp_ in [k for k, t in _unattributed.items() if mono - t > UNATTRIBUTED_TTL_S]:
        _unattributed.pop(fp_, None)
    for f in findings:
        sig = signal_of(f)
        if not sig:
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
            continue
        if fp in _unattributed:
            continue
        user, ips = actor_of(f)
        if not user:
            _unattributed[fp] = mono
            continue
        a = d["actors"].setdefault(user, {"signals": [], "ips": []})
        a["signals"].append({"cls": sig[0], "sev": sig[1], "kind": f.get("kind"), "fp": fp, "at": now.isoformat(),
                             **({"u": True} if f.get("kind") == "attack_tool" and t.get("unambiguous") else {}),
                             "detail": str(f.get("detail") or "")[:240],
                             "finding": {"kind": f.get("kind"), "sev": f.get("sev"), "fp_key": f.get("fp_key"),
                                         "detail": str(f.get("detail") or "")[:400],
                                         "harm": f.get("harm"),
                                         "target": {k: v for k, v in t.items()
                                                    if k in ("exe", "pids", "pid", "path", "file", "user", "uid",
                                                             "ip", "births", "start")}}})
        seen[fp] = a["signals"][-1]
        for ip in ips:
            if ip and ip not in a["ips"]:
                a["ips"].append(ip)
    _prune(d, now)
    return d


# ── la contención ────────────────────────────────────────────────────────────
def _recorded_pids(t: dict) -> list[int]:
    """Los procesos que vio el hallazgo, nunca «todos los de ese programa»: un intérprete compartido (python3, bash)
    lo usan también los servicios legítimos."""
    pids = [p for p in (t.get("pids") or []) if isinstance(p, int) and not isinstance(p, bool) and p > 1]
    if isinstance(t.get("pid"), int) and t["pid"] > 1 and t["pid"] not in pids:
        pids.append(t["pid"])
    return pids


def _end(fi: dict) -> str | None:
    """Termina los procesos concretos de una señal (por su identidad: nacimiento o programa) y, si su programa no es del
    sistema ni compartido, lo manda a la cuarentena (`arx restore` lo devuelve). Ya se guardó la copia de evidencia."""
    from arx.modules import baseline, response
    t = fi.get("target") or {}
    exe = str(t.get("exe") or "")
    births = t.get("births") or {}
    pids = [p for p in _recorded_pids(t) if not response._is_own_process(p)]
    killed = sum(response._signal(p, signal.SIGKILL, **({"birth": births[str(p)]} if str(p) in births
                                                        else {"exe": exe}))
                 for p in pids) if exe.startswith("/") else 0
    parts = [tr("{n} process(es) of {exe} ended", n=killed, exe=exe)] if killed else []
    if exe.startswith("/") and not exe.startswith(baseline._SYSTEM_DIRS) and not response.shared_exe(exe) \
            and os.path.isfile(exe):
        q = response.quarantine_file(exe)
        if q:
            parts.append(tr("{exe} moved to quarantine (arx restore {q} puts it back)", exe=exe,
                            q=os.path.basename(q)))
    return " · ".join(parts) or None


def _evidence(signals: list[dict]) -> list[str]:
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
            q = response.quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False)
            if q:
                kept.append(os.path.basename(q))
                break
    return kept


def _can_log_in(user: str) -> bool:
    try:
        p = pwd.getpwnam(user)
    except KeyError:
        return False
    return p.pw_uid >= 1000 and not p.pw_shell.endswith(("nologin", "false"))


def contain(user: str, actor: dict, cfg: dict | None, enforce: bool) -> dict:
    """Todo lo que se hace ante una intrusión confirmada de `user`. Devuelve el informe."""
    from arx.modules import response
    priv = privilege(user)
    rep = {"user": user, "privilege": priv, "classes": sorted({s["cls"] for s in actor["signals"]}),
           "signals": [s["detail"] for s in actor["signals"]][:12], "ips": actor.get("ips") or [], "done": [],
           "enforce": enforce}
    if not enforce:
        rep["done"].append(tr("observe mode: with --enforce the account would have been locked, its processes ended "
                              "and its persistence removed"))
        rep["summary"] = _summary(rep)
        return rep
    rep["evidence"] = _evidence([s for s in actor["signals"] if s["cls"] in (EXEC, IMPACT)])
    if rep["evidence"]:
        rep["done"].append(tr("programs kept as evidence: {q}", q=", ".join(rep["evidence"])))
    # la cuenta: si puede entrar al sistema y no es la última de administración
    if _can_log_in(user) and priv != "root":
        ip = (actor.get("ips") or [""])[0]
        f = {"kind": "login_users", "sev": "crit", "detail": tr("intrusion confirmed on account {user}", user=user),
             "target": {"user": f"{user}@{ip}" if ip else user}, "fp_key": f"intrusion|{user}"}
        ident = response.contain_identity(f, tr("Arx, on its own: intrusion confirmed by deterministic signals"),
                                          cfg=cfg)
        rep["done"].append(ident.get("summary") or "")
        rep["locked"] = bool(ident.get("locked"))
        for other in (actor.get("ips") or [])[1:]:
            b = response._block_origin(other, user, cfg)
            if b:
                rep["done"].append(b)
    # sus procesos implicados: los de una cuenta de servicio (bloquearla tumbaría el servicio), y los que aún vivan de
    # una cuenta ya bloqueada (lo lanzado como root desde su sesión no lo cierra el bloqueo de la cuenta)
    for s in actor["signals"]:
        if s["cls"] in (EXEC, IMPACT):
            done = _end(s.get("finding") or {})
            if done:
                rep["done"].append(done)
    # la persistencia: lo plantado a la cuarentena, lo cambiado de vuelta desde la bóveda
    for s in actor["signals"]:
        fi = s.get("finding") or {}
        if s["cls"] in (PERSIST, PRIVESC) and fi.get("kind") == "integrity" and (fi.get("target") or {}).get("path"):
            rep["done"].append(response._execute_tier2(fi))
        elif fi.get("kind") in ("suid_new", "sgid_new", "file_caps_new") and (fi.get("target") or {}).get("path"):
            rep["done"].append(response._execute_tier2(fi))
    # lo que esperaba la palabra de alguien por este actor ya está decidido
    fps = {s["fp"][:6] for s in actor["signals"]}
    pend = [p for p in response._load_pending() if p.get("id") not in fps]
    response._save_pending(pend)
    rep["summary"] = _summary(rep)
    response.record({"kind": "incident", "finding_kind": "intrusion", "sev": "crit", "tier": 2,
                     "detail": tr("intrusion confirmed on account {user}: {classes}", user=user,
                                  classes=classes_text(rep["classes"])),
                     "status": rep["summary"], "target": {"user": user, "ips": rep["ips"]},
                     "why": tr("an account that gets in, runs hidden or obfuscated programs, plants persistence or "
                               "reaches for privileges is not a user having a bad day"),
                     "new": True, "fp": f"intrusion:{user}"})
    return rep


_CLASS_LABEL = {ACCESS: "access", EXEC: "execution", PERSIST: "persistence", PRIVESC: "privilege escalation",
                EVASION: "evasion", IMPACT: "impact"}


def classes_text(classes) -> str:
    return ", ".join(tr(_CLASS_LABEL.get(c, c)) for c in classes)


def _summary(rep: dict) -> str:
    if not rep.get("enforce"):
        return tr("Intrusion confirmed on account {user} ({classes}). Observe mode: nothing was done.",
                  user=rep["user"], classes=classes_text(rep["classes"])) + "\n" + \
            "\n".join(f"  · {x}" for x in rep["done"] if x)
    lines = [tr("Arx contained an intrusion on account {user} on its own, without waiting: the signals were "
                "unambiguous ({classes}).", user=rep["user"], classes=classes_text(rep["classes"]))]
    lines += [f"  · {x}" for x in rep["done"] if x]
    lines.append(tr("To undo: arx unlock {user} (the account) · arx restore (quarantined files) · arx undo (blocks).",
                    user=rep["user"]))
    return "\n".join(lines)


def step(findings: list[dict], cfg: dict | None, enforce: bool, now: datetime | None = None) -> list[dict]:
    """Desde el guardián, tras cada barrido: anota, confirma, contiene, y decide lo que lleva esperando de más."""
    with _lock:
        return _step(findings, cfg, enforce, now)


def note_now(findings: list[dict]) -> None:
    """Desde el vigía de exec (lo congelado en caliente no sale en el barrido): solo anota; decide el barrido."""
    with _lock:
        d = note(findings)
        config.write_json(_path(), d)


def _step(findings: list[dict], cfg: dict | None, enforce: bool, now: datetime | None = None) -> list[dict]:
    from arx.modules import response
    now = now or _now()
    s = settings(cfg)
    d = load()
    pending = [{"kind": p.get("kind"), "sev": p.get("sev"), "detail": p.get("detail"), "target": p.get("target"),
                "fp_key": p.get("fp_key")} for p in response._load_pending()]
    note(list(findings) + pending, now, d)
    reports = []
    if s["mode"] == "autonomous":
        for user, actor in list(d["actors"].items()):
            if actor.get("contained_at") or not confirmed(actor["signals"], "user"):
                continue    # la regla más permisiva primero: preguntar a sudoers solo si puede hacer falta
            priv = privilege(user)
            if not confirmed(actor["signals"], priv):
                continue
            if len(d["contained"]) >= MAX_PER_HOUR:
                response.record({"kind": "intrusion_brake", "sev": "high",
                                 "detail": tr("intrusion confirmed on {user}, but Arx already contained {n} in the last "
                                              "hour: waiting for you", user=user, n=MAX_PER_HOUR)})
                break
            rep = contain(user, actor, cfg, enforce)
            reports.append(rep)
            if enforce:
                actor["contained_at"] = now.isoformat()
                d["contained"].append(now.isoformat())
        if enforce:
            reports += decide_pending(s["decide_after_s"], now)
    config.write_json(_path(), d)
    if reports:
        try:
            from arx import notify
            if notify.channels(cfg or {}):
                for r in reports:
                    notify.send(r.get("summary") or str(r), cfg)
        except Exception:  # noqa: BLE001 - el aviso nunca tumba la defensa
            pass
    return reports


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


def decide_pending(after_s: int, now: datetime | None = None) -> list[dict]:
    from arx.modules import response
    now = now or _now()
    out = []
    for p in list(response._load_pending()):
        try:
            at = datetime.fromisoformat(str(p.get("at")))
        except (TypeError, ValueError):
            continue
        if (now - at).total_seconds() < after_s or not _decidable(p):
            continue
        item = response.authorize_pending(p["id"])
        if not item:
            continue
        summary = tr("Arx decided on its own after {s} s without an answer: {what} → {done}", s=after_s,
                     what=str(p.get("detail") or "")[:160], done=str(item.get("executed") or "")[:240])
        response.record({"kind": "decided_alone", "sev": p.get("sev"), "detail": p.get("detail"), "result": summary})
        out.append({"summary": summary, "pending": p["id"]})
    return out
