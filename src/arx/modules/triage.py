"""Arx · triage — ¿ya estás infectado? (rc7, minuto cero; punto 4 de Mauricio)

Arx empieza a vigilar y a aprender en cuanto se instala. Si el servidor ya estaba comprometido, lo que el atacante dejó
podría parecer «lo normal» y aprenderse como tal. Antes de nada, un barrido de una sola vez que no depende de ninguna
línea base, con lo que un ataque deja en un servidor Linux:

  · procesos: programas que corren desde memoria, desde un ejecutable borrado o desde un sitio en el que cualquiera
    escribe (/tmp, /var/tmp, /dev/shm); mineros y herramientas de intruso por su nombre o su línea de órdenes;
  · red: shells con un canal hacia fuera; conexiones a direcciones que las vacunas de Arx señalan; oyentes de programas
    de sitios escribibles o borrados;
  · persistencia: cron, at, systemd, inicio de shell, rc.local y motd que bajan código y lo ejecutan (o abren un canal);
    unidades que ejecutan desde sitios escribibles; /etc/ld.so.preload con contenido; repositorios sin firma; un sshd
    que acepta contraseñas vacías o pregunta a un programa por las llaves;
  · cuentas: uid 0 distinto de root; cuentas con la contraseña vacía; llaves SSH añadidas en los últimos días;
  · binarios: programas del sistema (ps, ls, ss, sshd, sudo…) que ya no son los de su paquete; SUID/SGID que no son de
    ningún paquete;
  · núcleo: módulos fuera de árbol o sin firmar, escondidos, y el «taint» del núcleo.

Lo que encuentra se dice (con su evidencia), queda en el estado (`triage.json`) y nunca se aprende como normal. Lo
inequívoco lo contiene el guardián en su primer barrido, como siempre.
"""
from __future__ import annotations

import glob
import json
import os
import re
import time

from arx import config
from arx.i18n import tr
from arx.redact import printable
from arx.textio import textlines

WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/")
RECENT_KEYS_S = 14 * 86400
# Lo que un rootkit de usuario cambia primero: quien lista procesos, ficheros, sockets y sesiones, y quien da acceso
SYSTEM_BINARIES = ("/usr/bin/ps", "/bin/ps", "/usr/bin/ls", "/bin/ls", "/usr/bin/ss", "/usr/bin/netstat",
                   "/usr/bin/top", "/usr/bin/find", "/usr/bin/lsof", "/usr/sbin/sshd", "/usr/bin/sudo",
                   "/usr/bin/login", "/bin/login", "/usr/bin/su", "/bin/su", "/usr/bin/passwd", "/usr/bin/who",
                   "/usr/bin/w", "/usr/bin/last", "/usr/bin/crontab", "/usr/sbin/cron", "/usr/sbin/crond",
                   "/usr/bin/bash", "/bin/bash", "/usr/bin/systemctl")
TAINT_FLAGS = {0: "P", 1: "F", 12: "O", 13: "E"}   # propietario, cargado a la fuerza, fuera de árbol, sin firmar
SEV_RANK = {"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}
MAX_READ = 256 * 1024


def _path():
    return config.state_dir() / "triage.json"


def _read(path: str) -> str | None:
    from arx.modules import fusefence
    try:
        fd = fusefence.quiet(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not (st.st_mode & 0o170000 == 0o100000):   # solo ficheros regulares: un FIFO colgaría el triaje
            return None
        return os.read(fd, MAX_READ).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _f(check: str, sev: str, kind: str, detail: str, why: str, **target) -> dict:
    return {"check": check, "sev": sev, "kind": kind, "detail": detail, "why": why, "target": target}


# ── procesos ─────────────────────────────────────────────────────────────────
def processes(proc_root: str = "/proc") -> list[dict]:
    from arx.modules import sensors
    out = []
    for f in sensors.detect_fileless(proc_root):
        out.append({**f, "check": "processes"})
    for f in sensors.detect_miners(proc_root=proc_root):
        t = f.get("target") if isinstance(f.get("target"), dict) else {}
        if not t.get("heuristic"):   # por su nombre o su línea de órdenes; la CPU sola necesita tiempo
            out.append({**f, "check": "processes"})
    seen = set()
    try:
        pids = [n for n in os.listdir(proc_root) if n.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        try:
            exe = os.readlink(f"{proc_root}/{pid}/exe")
        except OSError:
            continue
        if exe.startswith(WRITABLE) and not exe.endswith(" (deleted)") and exe not in seen:
            seen.add(exe)
            out.append(_f("processes", "high", "executables",
                          tr("a program runs from a place anyone can write: {exe} (pid {pid})", exe=exe, pid=pid),
                          tr("droppers and bots run from /tmp, /var/tmp or /dev/shm; software you install does not"),
                          exe=exe, pid=int(pid)))
    return out


# ── red ──────────────────────────────────────────────────────────────────────
def network() -> list[dict]:
    from arx.modules import recon, sensors, vaccines
    out = [{**f, "check": "network"} for f in sensors.detect_reverse_shell()]
    try:
        out += [{**f, "check": "network"} for f in vaccines.findings(known=())]
    except Exception:  # noqa: BLE001 - sin vacunas, sin esta comprobación
        pass
    for p in recon._collect_ports() or []:
        for pid in re.findall(r"pid=(\d+)", str(p.get("process") or "")):
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            if exe.startswith(WRITABLE) or exe.endswith(" (deleted)"):
                out.append(_f("network", "crit", "listen_ports",
                              tr("{exe} listens on {local} ({proto})", exe=exe, local=p.get("local"),
                                 proto=p.get("proto")),
                              tr("a listener from a temporary place or from a deleted file is a backdoor waiting "
                                 "for its owner"), exe=exe, pid=int(pid), local=str(p.get("local"))))
    return out


# ── persistencia ─────────────────────────────────────────────────────────────
def persistence(groups: dict | None = None) -> list[dict]:
    from arx.modules import cfgsem, integrity
    out = []
    for group, paths in (groups if groups is not None else integrity.groups()).items():
        for path in paths:
            text = _read(path)
            if text is None:
                continue
            parsed = cfgsem.analyze(group, text)
            if not parsed.ok:
                continue
            items = parsed.canon or ()
            if group in cfgsem._RUNS_COMMANDS:
                hits = cfgsem.download_exec(items)
                if hits:
                    out.append(_f("persistence", "crit", "integrity",
                                  tr("{path} downloads code and runs it (or opens a channel out): {items}", path=path,
                                     items=cfgsem._short(hits)),
                                  tr("no administrator schedules that: it is what a bot leaves to come back"),
                                  path=path, file=group))
                    continue
                writable = [i for i in items if isinstance(i, tuple) and len(i) == 3
                            and str(i[1]).lower().startswith("exec")
                            and re.search(r"(?:^|[\s=@-])(?:/tmp/|/var/tmp/|/dev/shm/)", str(i[2]))]
                if writable:
                    out.append(_f("persistence", "crit", "integrity",
                                  tr("{path} runs a program from a place anyone can write: {items}", path=path,
                                     items=cfgsem._short(writable)),
                                  tr("a service that starts what anyone could have put there"), path=path, file=group))
            elif group == "ld_preload" and items:
                out.append(_f("persistence", "high", "integrity",
                              tr("/etc/ld.so.preload loads {items} into every program", items=cfgsem._short(items)),
                              tr("it is how user-space rootkits hide processes and files; it is rarely legitimate"),
                              path=path, file=group))
            elif group == "apt_sources":
                risky = [r for r in items if isinstance(r, tuple) and len(r) == 8 and cfgsem._repo_risky(r)]
                if risky:
                    out.append(_f("persistence", "high", "integrity",
                                  tr("{path}: a repository without signature check: {items}", path=path,
                                     items=cfgsem._short(risky)),
                                  tr("anything it serves is installed as if it were from your distribution"),
                                  path=path, file=group))
            elif group in ("rpm_repos",):
                risky = [r for r in items if cfgsem._dnf_repo_unsigned(r)]
                if risky:
                    out.append(_f("persistence", "high", "integrity",
                                  tr("{path}: a repository without signature check: {items}", path=path,
                                     items=", ".join(str(r[1]) for r in risky[:3])),
                                  tr("anything it serves is installed as if it were from your distribution"),
                                  path=path, file=group))
            elif group in ("sshd_config", "sshd_config_d"):
                bad = [i for i in items if isinstance(i, str) and cfgsem._sshd_risk(i) == "crit"]
                if bad:
                    out.append(_f("persistence", "high", "integrity",
                                  tr("{path}: {items}", path=path, items=", ".join(bad[:3])),
                                  tr("sshd asks a program for the keys, or accepts empty passwords: check it is yours"),
                                  path=path, file=group))
    return out


# ── cuentas ──────────────────────────────────────────────────────────────────
def accounts(now: float | None = None, shadow: str = "/etc/shadow") -> list[dict]:
    from arx.modules import sensors
    now = time.time() if now is None else now
    out = [{**f, "check": "accounts"} for f in sensors.detect_uid0_accounts()]
    text = _read(shadow) or ""
    for line in textlines(text):
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "":
            out.append(_f("accounts", "high", "login_users",
                          tr("account {user} has an empty password", user=parts[0]),
                          tr("anyone can log in as it, wherever passwords are accepted"), user=parts[0]))
    homes = ["/root"] + sorted(glob.glob("/home/*"))
    for home in homes:
        for name in ("authorized_keys", "authorized_keys2"):
            path = f"{home}/.ssh/{name}"
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if now - st.st_mtime < RECENT_KEYS_S:
                out.append(_f("accounts", "med", "integrity",
                              tr("{path} changed {d} day(s) ago ({n} key(s)): check every key is yours", path=path,
                                 d=int((now - st.st_mtime) // 86400), n=_key_count(home, name)),
                              tr("an attacker who gets in adds a key to come back without a password"),
                              path=path, file="authorized_keys"))
    return out


def _key_count(home: str, name: str) -> int:
    """Las llaves que sshd tomaría de ese fichero, leído como lo lee el inventario de cuentas (users.authorized_keys):
    entero con memoria constante, un enlace solo hasta un fichero de la cuenta dentro de su home, nunca un FIFO."""
    from arx.modules import users
    try:
        uid = os.stat(home).st_uid
    except OSError:
        return 0
    acc = {"name": os.path.basename(home), "uid": uid, "gid": -1, "home": home}
    keys = users.authorized_keys(acc, {"authorizedkeysfile": f".ssh/{name}"}, "",
                                 owner_ok=lambda st, a: st.st_uid in (a["uid"], 0),
                                 own_only=lambda st, a: st.st_uid == a["uid"])
    return len(keys)


# ── binarios ─────────────────────────────────────────────────────────────────
def binaries() -> list[dict]:
    from arx.modules import pkgdb, provenance, recon
    out = []
    pkgs = {}
    for b in SYSTEM_BINARIES:
        real = os.path.realpath(b)
        if os.path.isfile(real) and real not in pkgs:
            pkgs[real] = provenance.package_of(real)
    for pkg in sorted({p for p in pkgs.values() if p}):
        res = provenance.verify_package(pkg)
        if not res:
            continue
        changed, _missing = res
        watched = sorted(c for c in changed if c in pkgs or os.path.realpath(c) in pkgs)
        if watched:
            out.append(_f("binaries", "crit", "integrity",
                          tr("system program(s) no longer match package {pkg}: {files}", pkg=pkg,
                             files=", ".join(watched[:5])),
                          tr("a user-space rootkit replaces ps, ls, ss or sshd so they lie or let it in"),
                          package=pkg, files=watched[:20]))
    users = recon.collect_users()
    priv = sorted(set(users.get("suid_binaries") or []) | set(recon.last_sgid() or []))
    owners = pkgdb.owners(priv) if priv else {}
    own = {os.path.realpath(p) for p in _arx_paths()}
    for path in priv:
        if owners.get(path) is None and os.path.realpath(path) not in own:
            out.append(_f("binaries", "high", "suid_new",
                          tr("{path} runs with its owner's privileges (SUID/SGID) and belongs to no package",
                             path=path),
                          tr("a SUID copy of a shell is the classic way back to root"), path=path))
    return out


def _arx_paths() -> list[str]:
    try:
        from arx.modules import response
        return list(response._arx_own_paths())
    except Exception:  # noqa: BLE001
        return []


# ── núcleo ───────────────────────────────────────────────────────────────────
def kernel(proc_root: str = "/proc", sys_root: str = "/sys") -> list[dict]:
    from arx.modules import sensors
    out = [{**f, "check": "kernel"} for f in sensors.detect_kernel_modules(proc_root=proc_root, sys_root=sys_root)
           if f.get("sev") == "crit"]
    raw = (_read(f"{proc_root}/sys/kernel/tainted") or "").strip()
    try:
        mask = int(raw or "0")
    except ValueError:
        mask = 0
    flags = [letter for bit, letter in TAINT_FLAGS.items() if mask & (1 << bit)]
    if flags:
        loaded = sensors.kernel_modules(proc_root) or {}
        explained = any(set(fl) & set(flags) for fl in loaded.values())
        out.append(_f("kernel", "high" if explained else "crit", "kernel_module_new",
                      tr("the kernel is tainted ({flags}){tail}", flags="".join(flags),
                         tail="" if explained else tr(": no loaded module explains it")),
                      tr("code that is not from your distribution was loaded into the kernel; if no visible module "
                         "explains it, something is hiding there"), taint=mask))
    return out


def rootkits(guard_up=None) -> list[dict]:
    """rc9: la vista cruzada entera, ahora (ganchos, procesos escondidos, BPF, todos los puertos). Con el guardián en
    marcha, los puertos UDP no se sondean desde aquí: su vigía de puertos tomaría cada socket de prueba por un oyente
    nuevo sin dueño (B93); los sondea el guardián en su pasada profunda."""
    from arx.modules import rootcheck, selfprotect
    if guard_up is None:
        guard_up = bool(selfprotect._procs_of("arx.service"))
    # 0.1.2: con la autoprotección puesta, tracefs pide la ventana a una sesión: esos ganchos los mira el guardián
    locked = bool(((selfprotect.ask_gate({"op": "status"}) or {}).get("memlock") or {}).get("memory"))
    out = (rootcheck.check_hooks(enabled="") if locked else rootcheck.check_hooks()) + rootcheck.check_processes() + \
        rootcheck.check_bpf() + rootcheck.check_ports(udp=not guard_up)
    if locked:
        out.append(_f("rootkits", "info", "rootkit_hooks_guard",
                      tr("ftrace hooks: looked at by the running guard in every pass"),
                      tr("with self-protection on, the kernel's tracing files need a window from a session")))
    if guard_up:
        out.append(_f("rootkits", "info", "rootkit_port_udp_guard",
                      tr("UDP ports: probed by the running guard in its deep pass (every 2 to 4 hours)"),
                      tr("a probe from here would look to the guard like new listeners without an owner")))
    return [{**f, "check": "rootkits"} for f in out]


def history() -> list[dict]:
    """Las intrusiones que ya están en el registro de accesos (14 días): una contraseña adivinada, la escalada que
    siguió, y las cuentas hermanas que entraron desde el mismo origen (servidor de pruebas: `backup`). El guardián las
    contiene al arrancar; aquí se enseñan."""
    from arx.modules import intrusion
    out = []
    for user, a in intrusion.history_intrusions().items():
        steps = "; ".join(str(s.get("detail") or "") for s in a.get("signals") or [])[:600]
        sib = a.get("sibling_of")
        detail = (tr("account {user}: logged in from the origin of the intrusion on {other} ({steps})", user=user,
                     other=sib, steps=steps) if sib else
                  tr("account {user}: intrusion in its history ({steps})", user=user, steps=steps))
        out.append(_f("history", "crit", "intrusion", detail,
                      tr("its password is known to whoever got in: the guard locks it and removes what it left"),
                      user=user, ips=a.get("ips") or []))
    return out


CHECKS = (("processes", processes), ("network", network), ("persistence", persistence), ("accounts", accounts),
          ("history", history), ("binaries", binaries), ("kernel", kernel), ("rootkits", rootkits))


def run_checks() -> list[dict]:
    """Todas las comprobaciones; una que falla no tapa a las demás (se dice cuál)."""
    out = []
    for name, fn in CHECKS:
        try:
            out += fn()
        except Exception as e:  # noqa: BLE001
            out.append(_f(name, "info", "triage_error", tr("the {check} check could not run ({e})", check=name,
                                                           e=type(e).__name__), ""))
    out.sort(key=lambda f: SEV_RANK.get(str(f.get("sev")), 9))
    config.write_json(_path(), {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "findings": out[:500]})
    return out


def last() -> dict:
    return config.read_json(_path(), {}) or {}


def flagged() -> tuple[set, set]:
    """(rutas, cuentas) que el último triaje señaló: nunca se aprenden como normales."""
    paths, users = set(), set()
    for f in last().get("findings") or []:
        if SEV_RANK.get(str(f.get("sev")), 9) > 1:
            continue
        t = f.get("target") if isinstance(f.get("target"), dict) else {}
        for k in ("exe", "path"):
            if t.get(k):
                paths.add(str(t[k]).removesuffix(" (deleted)"))
        if t.get("user"):
            users.add(str(t["user"]))
    return paths, users


NAMES = {"processes": "processes", "network": "network", "persistence": "persistence", "accounts": "accounts",
         "history": "history", "binaries": "binaries", "kernel": "kernel", "rootkits": "rootkits"}


def run_cli(as_json: bool = False) -> int:
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        print(tr("arx triage needs root (it reads every process, /etc/shadow and the kernel)"))
        return 2
    if not as_json:   # con --json, la salida es solo el JSON (para quien la lea con un programa)
        print(tr("▸ Arx triage: is this server already compromised? (nothing depends on a baseline)"))
    found = run_checks()
    if as_json:
        print(json.dumps(found, ensure_ascii=False, indent=1))
        return 2 if any(SEV_RANK.get(str(f.get("sev")), 9) <= 1 for f in found) else 0
    icons = {"crit": "✖", "high": "⚠", "med": "•", "low": "·", "info": "·"}
    for name, _fn in CHECKS:
        mine = [f for f in found if f.get("check") == name]
        rows = [f for f in mine if f.get("sev") != "info"]     # una nota no es algo que revisar
        label = tr(NAMES[name])
        print(tr("  {label:<12} {v}", label=label, v=tr("nothing found ✓") if not rows else
                 tr("{n} to review", n=len(rows))))
        for f in (rows + [f for f in mine if f.get("sev") == "info"])[:20]:
            print(f"    {icons.get(str(f.get('sev')), '·')} {printable(str(f.get('detail') or ''))[:220]}")
    serious = [f for f in found if SEV_RANK.get(str(f.get("sev")), 9) <= 1]
    if serious:
        print(tr("\n⚠ {n} serious sign(s): treat the server as possibly compromised. They will never be learned as "
                 "normal; the guard contains what is unequivocal. If a kernel or system program was replaced, the "
                 "safe way out is to reinstall the server and restore your data from a backup.", n=len(serious)))
        return 2
    print(tr("\n✓ No sign of a previous compromise. Arx can learn this server as it is."))
    return 0
