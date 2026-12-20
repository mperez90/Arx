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
import shutil
import signal
import subprocess
from datetime import datetime, timedelta, timezone

from arx import runcmd
from arx.i18n import N_, tr
from arx.modules import procsig, response
from arx.redact import printable
from arx.textio import textlines

SSHD_DROPIN_DIR = "/etc/ssh/sshd_config.d"
SSHD_DROPIN = f"{SSHD_DROPIN_DIR}/00-arx-hardening.conf"
MIN_SEEN = 20        # barridos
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
    if not shutil.which("sshd"):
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
        out.append({"id": pid, "kind": "posture", "title": tr(fix["title"]),
                    "why": (tr("you have had {attacks} brute-force attack(s): with this they could "
                               "no longer work", attacks=attacks)
                            if attacks else tr("keeps a weak or stolen password from being enough "
                                               "to get in")),
                    "admin_with_key": _admin_with_key()})
    return out


def _repeat_proposals(now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=MIN_DAYS)
    out = []
    for fp, e in response.load_findings().items():
        if not e.get("set") or e.get("kind") in ("login_users", "login_known", "uid0_account", "suid_new", "integrity",
                                              "intel_ip"):
            continue  # quién entra o qué da root no se normaliza porque lleve días ahí
        try:
            first = datetime.fromisoformat(str(e.get("first_seen")))
        except ValueError:
            continue
        if e.get("seen", 0) >= MIN_SEEN and first <= cutoff:
            out.append({"id": fp, "kind": "normalize", "title": tr("accept as normal: {v}",
                                                                    v=printable(e.get('item'))),
                        "why": tr("seen {seen} times since {v}, with nobody reviewing it",
                                  seen=e['seen'], v=str(e.get('first_seen'))[:10])})
    return out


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
        from arx.modules import smbwatch   # campo rc3 (H4): que Samba escriba sus inicios de sesión
        smb = smbwatch.proposals()
    except Exception:
        smb = []
    return _ssh_proposals() + execs + confine + kernel + boot + smb + _repeat_proposals(now)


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
        if shutil.which(argv[0]):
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
    fd = os.open(SSHD_DROPIN, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    integrity.register_own(SSHD_DROPIN, text)  # W0: sshd_config se vigila; lo que aplica el dueño no es un ataque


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
        _write_dropin(current)
        return tr("not applied: sshd does not accept it or keeps another value. It was left as it "
                  "was")
    if not _reload_sshd():
        _write_dropin(current)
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


def _smb_pids() -> tuple:
    from arx.modules import smbwatch
    return smbwatch.PIDS


def run(action: str = "list", pid: str | None = None) -> int:

    if action == "list":
        from arx.modules import bootlock, hardening, noexec
        props = all_proposals()
        from arx.modules import landlock
        from arx.modules import smbwatch
        applied = _applied() + noexec.applied() + landlock.applied() + hardening.sysctl_applied() + bootlock.applied() \
            + smbwatch.applied()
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
        if props:
            print(tr("\nApply one with:  arx proposals apply <id>\n"))
        return 0
    from arx import accounts
    who = accounts.authorize("configure", f"proposals {action}")
    if who is None:
        return 1
    from arx.modules import hardening, noexec
    if str(pid).startswith("noexec:"):
        msg = noexec.revert(str(pid)) if action == "revert" else noexec.apply(str(pid))
    elif str(pid).startswith(("landlock:", "landlock-memfd", "memfd-filter:")):   # 0.1.2 · cobertura-red (06-H10)
        from arx.modules import landlock
        msg = landlock.revert(str(pid)) if action == "revert" else landlock.apply(str(pid))
    elif str(pid).startswith("sysctl:"):
        msg = hardening.revert_sysctl(str(pid)) if action == "revert" else hardening.apply_sysctl(str(pid))
    elif str(pid).startswith("boot:"):   # decisión 0.1.2: el lockdown del núcleo (tras reiniciar)
        from arx.modules import bootlock
        msg = bootlock.revert(str(pid)) if action == "revert" else bootlock.apply(str(pid))
    elif str(pid) in _smb_pids():   # campo rc3 (H4): la auditoría de Samba
        from arx.modules import smbwatch
        msg = smbwatch.revert(str(pid)) if action == "revert" else smbwatch.apply(str(pid))
    elif action == "revert":
        msg = revert_ssh(str(pid))
    elif pid in _SSH_FIXES:
        msg = apply_ssh(str(pid))
    else:
        msg = response.accept(str(pid), by=who) or tr("no proposal with id {pid}", pid=printable(pid))
    print(msg)
    return 0 if msg.startswith((tr("done"), tr("undone"), "✓")) else 1
