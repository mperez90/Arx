"""Arx · kcover — la cobertura del núcleo, en el barrido del guardián (0.1.2 · cobertura-kernel).

Revisión 0.1.2, anexo 06 (huecos H1, H5, H7, H8, H11, idea B y la mejora de T1554). Lo que necesita tiempo real ya
ocurrió en su sitio: privwatch (cambios de credenciales y ptrace, en el hilo del conector), kguard (ganchos LSM, en el
gate), modguard (cargas de BPF), ransomware (borrados masivos y ficheros del sistema destruidos), kexec (`touch` y
`systemctl`, apuntados en el exec). Aquí, en el barrido y con coste acotado:

  · quién administra, para privwatch: cada cuenta con sesión o con un loginuid vivo, comprobada por cuenta
    (admins.account_is_admin; None es desconocido). El gate hace lo mismo por su cuenta para el núcleo, y recibe de
    aquí, por su socket, las sesiones de su/sudo autenticados, lo marcado y las fcaps aprendidas o de paquete;
  · lo que dejaron privwatch y auditd (procesos que leen la memoria de sshd/sudo sin el LSM, espacios de nombres de
    usuario creados), y la vista cruzada de privwatch para credenciales escritas en memoria (cada minuto);
  · H8: montajes sobre /proc/<pid> (T1564.013) y un `hidepid=` que aparece; `touch -r/-d/-t` desde un servicio, cron
    o una sesión que no administra; y la marca «fechas falsificadas» (statx: modificado ANTES de existir) en los
    hallazgos de fichero nuevo: una línea de texto, y sube un nivel (hasta alto) solo si se vio un touch sobre esa
    ruta;
  · H7: `systemctl stop|disable|mask|kill` de cinco o más unidades en un minuto fuera de un paquete o de una sesión de
    administración (T1489);
  · H11: cada carga de BPF que el gate anota se mira al momento (helpers de rootkit) y, cada 5 minutos, ventanas de ids
    BPF que GET_NEXT_ID no lista pero GET_FD_BY_ID abre (un bpf() enganchado para esconder); procesos que no son de un
    paquete con io_uring abierto (cada 10 minutos, con presupuesto);
  · T1554: cada hora, ~50 binarios y bibliotecas críticos (sshd, sudo, su, login, bash, ps, ls, ss, find, cron,
    systemd, PAM, libc, libssl, liblzma, libkeyutils…) contra el resumen de su paquete, sin caché;
  · lo observado para proponer (con tu palabra) `kernel.io_uring_disabled`, cerrar los espacios de nombres de usuario a
    quien no es root y `AllowAgentForwarding no`, solo si nada lo usó en 14 días (30 para cerrarlos del todo).
"""
from __future__ import annotations

import collections
import ctypes
import glob
import os
import platform
import re
import struct
import sys
import threading
import time

from arx import config
from arx.i18n import tr
from arx.modules import statsig, vitals
from arx.textio import textlines

AUDIT_PROCMEM, AUDIT_USERNS = "arx_procmem", "arx_userns"
CLONE_NEWUSER = 0x10000000
ADMINS_EVERY_S = 600
SESSIONS_EVERY_S = 60
BPF_WINDOW_EVERY_S = 300
BPF_WINDOW = 1024
URING_EVERY_S = 600
URING_BUDGET_S = 0.05
URING_RECHECK_S = 3600
USERNS_EVERY_S = 600
CRITICAL_EVERY_S = 3600
CRITICAL_PER_SWEEP = 12
STOP_WINDOW_S = 60
STOP_MIN_UNITS = 5
STOP_VERBS = ("stop", "disable", "mask", "kill")
TIMESTOMP_SLACK_S = 60
# revisión 0.1.2 (bloque 11): lo que se propone apagar del núcleo se mira antes 14 días (un cron mensual o una copia
# semanal pueden no salir en 3); quitar del todo los espacios de nombres de usuario rompe contenedores y navegadores: 30
OBSERVE_DAYS = 14
OBSERVE_DAYS_ALL_USERNS = 30
_PROC_MOUNT_RE = re.compile(r"^/proc/\d+(?:/|$)")
_CRON_RE = re.compile(r"(?:^|/)(?:cron|crond|anacron|atd)\.service(?:/|$)")
_SERVICE_RE = re.compile(r"(?:^|/)(?:system|arx)\.slice/(?:[^/]+\.slice/)?[^/]+\.service(?:/|$)")
_CRON_EXES = ("cron", "crond", "anacron", "atd")
_INTERP_RE = re.compile(r"^(?:sh|dash|bash|zsh|ksh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node)$")

# T1554: lo que un intruso troyaniza para quedarse o esconderse (sus rutas en Debian/Ubuntu y RHEL; lo que no existe
# aquí no cuenta). Ebury va en libkeyutils; la puerta trasera de xz, en liblzma.
CRITICAL_BINS = ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session",
                 "/usr/lib/openssh/sshd-auth", "/usr/libexec/openssh/sshd-auth", "/usr/bin/sudo", "/usr/bin/su",
                 "/usr/bin/login", "/usr/bin/passwd", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/ps", "/usr/bin/ls",
                 "/usr/bin/ss", "/usr/sbin/ss", "/usr/bin/netstat", "/usr/bin/find", "/usr/bin/top", "/usr/bin/lsof",
                 "/usr/sbin/lsof", "/usr/bin/crontab", "/usr/sbin/cron", "/usr/sbin/crond", "/usr/lib/systemd/systemd",
                 "/usr/bin/systemctl", "/usr/bin/journalctl", "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/curl",
                 "/usr/bin/wget", "/usr/bin/id", "/usr/bin/w", "/usr/bin/who", "/usr/bin/last", "/usr/bin/kill",
                 "/usr/bin/pgrep", "/usr/bin/mount", "/usr/bin/kmod", "/usr/sbin/ip", "/usr/bin/ip", "/usr/sbin/nft",
                 "/usr/sbin/auditctl", "/usr/sbin/rsyslogd", "/usr/bin/chage", "/usr/sbin/unix_chkpwd")
CRITICAL_LIBS = ("libc.so.6", "libpam.so.0", "security/pam_unix.so", "libssl.so.3", "libcrypto.so.3",
                 "libsystemd.so.0", "libaudit.so.1", "libselinux.so.1", "libkeyutils.so.1", "liblzma.so.5",
                 "libnss_files.so.2", "libproc2.so.0", "libprocps.so.8", "libcrypt.so.1", "libz.so.1",
                 "libgssapi_krb5.so.2", "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1")
LIB_DIRS = ("/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/lib/x86_64-linux-gnu",
            "/lib/aarch64-linux-gnu")

_state: dict = {"admins_at": None, "admins": None, "seen_admin": {}, "sessions_at": None, "bpf_due": False,
                "bpf_window_at": None, "bpf_cursor": 1, "uring_at": None, "uring_seen": {}, "userns_at": None,
                "critical_at": None, "critical_todo": [], "stops": collections.deque(maxlen=512),
                "timestomp": {}, "reported": set()}


def _path():
    return config.state_dir() / "kcover.json"


def _load() -> dict:
    d = config.read_json(_path(), {}) or {}
    return d if isinstance(d, dict) else {}


def _save(d: dict) -> None:
    try:
        config.write_json(_path(), d)
    except OSError:
        pass


def _read(path: str, limit: int = 1 << 20) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def tpm_origins_known() -> dict | None:
    """En el guardián: lo último que se calculó del origen de los paquetes del TPM (lo que se le manda al gate en
    kcover_state), para el relevo de un gate reiniciado; None si aún no se calculó."""
    got = _state.get("tpm_origins")
    return dict(got) if isinstance(got, dict) else None


def _quiet(fn, default):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - una parte rota no deja sin el resto
        return default


# ── el barrido ───────────────────────────────────────────────────────────────
def sweep(cfg: dict | None = None, sets: dict | None = None, now: float | None = None,
          connector: bool = True) -> list[dict]:
    """Desde el barrido del guardián (guard._detectors_010), después de los eventos del gate."""
    from arx.modules import privcontent, privwatch
    now = time.monotonic() if now is None else now
    sets = sets or {}
    out: list[dict] = []
    admins = _quiet(lambda: _admins(now), None)
    learned = [str(it).partition("|")[0] for it in sets.get("file_caps") or () if re.search(r"cap_set[ug]id", str(it))]
    privwatch.set_known(suid=list(sets.get("suid_binaries") or ()) + list(sets.get("sgid_binaries") or ()),
                        fcaps=sorted(set(learned) | set(_quiet(packaged_fcaps, []))))
    _quiet(lambda: privcontent.prime(privileged_paths(sets)), None)   # el contenido comprobado de cada versión nueva
    # revisión de L1 (#4, #9): las excepciones de kshield aprendidas o aceptadas (arx accept), al gate
    from arx.modules import kshield
    _state["exempt"] = kshield.learned_exemptions(sets.get("kernel_exempt") or ())
    _state["suid_pairs"] = sorted(str(x) for x in (sets.get("suid_pairs") or ()))[:256]
    _state["powers"] = _quiet(lambda: _powers(sets), None)
    _quiet(lambda: _send_state(now), None)   # después de lo aprendido: el gate pone las fcaps en el núcleo (bloque 7)
    out += _quiet(lambda: shield_health(now), [])   # revisión de L1 (#7, punto 5a)
    out += _quiet(lambda: valuable_snapshots(cfg, now), [])   # revisión de L1 (punto 5c)
    out += _quiet(login_records, [])
    out += _quiet(lambda: audit_events(admins), [])
    out += _quiet(privwatch.take, [])
    out += _quiet(privwatch.stop_marked, [])   # tercera ronda (S4): los marcados más allá del tope
    if _due("sessions_at", SESSIONS_EVERY_S, now):
        out += _quiet(lambda: privwatch.scan_sessions(admins, connector), [])
    out += _quiet(privwatch.verify_pending, [])
    out += _quiet(lambda: judge_execs(admins, now=time.time()), [])
    out += _quiet(hidden_mounts, [])
    if _state["bpf_due"]:
        _state["bpf_due"] = False
        out += _quiet(_bpf_now, [])
    if _due("bpf_window_at", BPF_WINDOW_EVERY_S, now):
        out += _quiet(bpf_hidden, [])
    if _due("uring_at", URING_EVERY_S, now):
        out += _quiet(io_uring_scan, [])
    if _due("userns_at", USERNS_EVERY_S, now):
        _quiet(userns_scan, None)
        _quiet(agent_scan, None)
    out += _quiet(lambda: critical_check(now), [])
    return out


# los que dan root en casi cualquier servidor, para comprobarlos también antes de que haya base ni recorrido del disco
PRIVILEGED = ("/usr/bin/su", "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/mount", "/usr/bin/umount",
              "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/pkexec",
              "/usr/bin/chage", "/usr/bin/crontab", "/usr/bin/fusermount3", "/usr/sbin/unix_chkpwd",
              "/usr/bin/newuidmap", "/usr/bin/newgidmap", "/usr/sbin/pam_timestamp_check")


def privileged_paths(sets: dict) -> list[str]:
    """Los set-uid, set-gid y ficheros con capacidades que se conocen aquí: los de la base, los del último recorrido del
    disco y los de siempre."""
    from arx.modules import recon
    scan = recon._suid_cache[1][1] if recon._suid_cache and recon._suid_cache[1] else []
    out = [*PRIVILEGED, *(str(p) for p in sets.get("suid_binaries") or ()),
           *(str(p) for p in sets.get("sgid_binaries") or ()), *scan, *(recon.last_sgid() or ()),
           *(str(it).partition("|")[0] for it in sets.get("file_caps") or ()), *_quiet(packaged_fcaps, [])]
    return list(dict.fromkeys(os.path.realpath(p) if p in PRIVILEGED else p for p in out))


def _due(key: str, every: float, now: float) -> bool:
    at = _state.get(key)
    if at is None or now - at >= every or now < at:
        _state[key] = now
        return True
    return False


def inspect_bpf_soon() -> None:
    """El gate anotó una carga de BPF: el siguiente barrido mira sus helpers sin esperar a los 5 minutos."""
    _state["bpf_due"] = True


def _bpf_now() -> list[dict]:
    from arx.modules import rootcheck
    return rootcheck.check_bpf(held=False)


# ── quién administra ─────────────────────────────────────────────────────────
_accounts: list = []
_accounts_lock = threading.Lock()   # el barrido y el hilo de las sesiones deciden con las mismas cuentas
SESSIONS_WAIT_S = 60.0              # sin sesiones nuevas, cada cuánto se comprueba que se sigue vigilando


def _admins(now: float, proc: str = "/proc") -> set[int] | None:
    """Revisión 0.1.2 (bloque 3): quién administra, por cuenta (admins.account_is_admin), para cada uid con sesión
    (user-<uid>.slice) y cada loginuid de los procesos vivos; se repite al cambiar passwd, group, sudoers, doas.conf o
    pam_wheel, sin caché por tiempo. A privwatch van los que administran y, aparte, los comprobados que no (lo
    desconocido no decide nada)."""
    loginuids = set()
    try:
        for pid in os.listdir(proc):
            if pid.isdigit():
                v = _read(f"{proc}/{pid}/loginuid", 32).strip()
                if v.isdigit() and int(v) != 4294967295:
                    loginuids.add(int(v))
    except OSError:
        pass
    return _decide_accounts(loginuids, now)


def _decide_accounts(extra: set[int], now: float, again: bool = False) -> set[int]:
    """Decide las cuentas de las sesiones y las de `extra`. Con `again`, las de `extra` se vuelven a mirar aunque se haya
    preguntado por ellas hace un momento (ya hay respuesta guardada)."""
    from arx.modules import kguard, privwatch
    with _accounts_lock:
        if not _accounts:
            _accounts.append(kguard.Accounts())
        acc = _accounts[0]
        if again:
            for uid in extra:
                acc.__dict__.get("asked", {}).pop(uid, None)
        admins_, nonadmins, _changed = acc.refresh(extra=extra)
        uids = set(admins_) | {0}
        privwatch.set_admins(uids, nonadmins=nonadmins)
        _state.update(admins=uids, nonadmins=set(nonadmins), admins_at=now)
    return uids


def _who_administers() -> dict:
    """Quién administra y quién no, como se le dice al gate. {} si no se ha calculado todavía: el gate no confunde «aún no se
    sabe» con «nadie»."""
    from arx.modules import kguard
    admins_ = _state.get("admins")
    if admins_ is None:
        return {}
    return {"admins": sorted(u for u in admins_ if u != 0)[:kguard.MAX_ADMINS],
            "nonadmins": sorted(_state.get("nonadmins") or ())[:kguard.MAX_ADMINS]}


def session_opened(fresh: set[int]) -> bool:
    """0.1.3: de cada cuenta que abre sesión y de la que aún no se sabe si administra, se pregunta en el acto (también a sudo,
    que el gate no lanza) y se le dice al gate, sin esperar al barrido. ¿Se le dijo algo?"""
    from arx.modules import kguard, selfprotect
    told = _state.get("admins") or set(), _state.get("nonadmins") or set()
    new = {u for u in fresh if u and not any(u in t for t in told)}
    # fuera del cerrojo: un directorio de cuentas que tarda en contestar no para el barrido
    answered = {u for u in new if kguard._account_is_admin(u, block=True) is not None}
    if not answered or _state.get("admins") is None:   # sin el primer barrido, lo manda él, entero
        return False
    _decide_accounts(answered, time.monotonic(), again=True)
    return selfprotect.ask_gate({"op": "accounts_told", **_who_administers()}, timeout=1.0) is not None


def _sessions_loop() -> None:
    from arx.modules import kguard
    watch = kguard.SliceWatch()
    try:
        while watch.fd >= 0:
            fresh = watch.wait(SESSIONS_WAIT_S)
            watch.changed()   # vuelve a poner la vigilancia que haya caído con su carpeta
            if fresh:
                session_opened(fresh)
    finally:
        watch.close()


def _sessions_forever() -> None:
    while True:
        try:
            _sessions_loop()
        except Exception as err:  # noqa: BLE001 - se cuenta, y se vuelve a vigilar
            vitals.swallowed("kcover._sessions_forever", err)
        time.sleep(SESSIONS_WAIT_S)   # sin carpetas que vigilar todavía, o tras un error


def sessions_start() -> None:
    threading.Thread(target=_sessions_forever, name="arx-sessions", daemon=True).start()


SHIELD_EVERY_S = 300


def shield_health(now: float) -> list[dict]:
    """Revisión de L1 (#7, punto 5a): cada 5 min, el estado del escudo del núcleo según el gate: lo que este núcleo
    tiene y no cargó, credforge sin armar, el linaje caído, enlaces que ya no son los suyos o un canario que no negó →
    un hallazgo medio «escudo degradado» (una vez por cambio). El resumen va en el latido del testigo."""
    if not _due("shield_at", SHIELD_EVERY_S, now):
        return []
    from arx.modules import selfprotect
    st = selfprotect.gate_status(2.0) or {}
    if not st or (st.get("kcover") is None and not st.get("kcover_failed") and not st.get("modguard_failed")):
        _state["shield"] = None          # apagado o sin LSM bpf: no aplica (lo dice `arx protect`)
        return []
    rep = shield_report(st)
    missing, bad, canary, full = rep["missing"], rep["bad"], rep["canary"], rep["full"]
    degraded = rep["degraded"]
    _state["shield"] = {"loaded": rep["loaded"], "verified": rep["verified"], "total": rep["total"],
                        "missing": sorted(missing), "canary": canary, **({"full": full} if full else {}),
                        **({"degraded": sorted(degraded)} if degraded else {})}
    sig = (tuple(sorted(missing)), tuple(bad), canary is False, tuple(sorted(full)), tuple(sorted(degraded)))
    if not missing and not bad and canary is not False and not full and not degraded:
        _state["shield_sig"] = sig
        return []
    if sig == _state.get("shield_sig"):
        return []
    _state["shield_sig"] = sig
    parts = shield_parts(rep)
    return [{"kind": "kernel_shield_degraded", "sev": "med",
             "detail": tr("the kernel shield is incomplete: {parts}", parts="; ".join(parts)),
             "why": tr("what did not load or no longer answers leaves that limit open again on this server"),
             "target": {"missing": missing, "bad": bad, "canary": canary, "full": full, "degraded": degraded},
             "fp_key": f"kernel_shield_degraded|{'|'.join(sorted(missing) + bad + sorted(degraded))}|"
                       f"{canary is False}"}]


def shield_report(st: dict) -> dict:
    """Del estado del gate: lo que este núcleo tiene y no cargó (con su porqué), enlaces que ya no son los suyos, el
    canario de credforge y las marcas que no cupieron. Lo comparten el hallazgo de cada 5 min y `arx doctor`. Si no
    cargó nada porque falló (no porque esté apagado), eso es lo que falta; lo cargado en una variante menor, aparte."""
    missing = dict(st.get("kcover_missing") or {})
    if st.get("kcover") is None and st.get("kcover_failed"):
        missing["kernel_cover"] = str(st.get("kcover_why") or "?")
    if st.get("modguard_failed"):
        missing["module_guard"] = str(st.get("modguard_why") or "?")
    if st.get("lineage") is None and st.get("lineage_why"):
        missing["lineage"] = str(st.get("lineage_why"))
    elif st.get("lineage") is not None:
        # revisión de L1 (#7, #22): un linaje cargado a medias (un tracepoint que no enganchó, sin la raíz del host,
        # dentro de un contenedor con su espacio de pids) también se dice
        for part, why in sorted((st.get("lineage_partial") or {}).items()):
            missing[f"lineage.{part}"] = str(why)
    for part, why in sorted((st.get("kernel_reads") or {}).items()):   # quién hizo una carga, quién abrió lo guardado
        missing[str(part)] = str(why)
    full = {k: int(v) for k, v in (st.get("lineage_counters") or {}).items() if isinstance(v, int) and v > 0}
    # revisión de L1 (punto 5d): un runc dentro de un contenedor que no es el de su imagen no se exime: se dice
    for r in st.get("inner_runtimes") or []:
        if isinstance(r, dict) and not r.get("verified"):
            missing[f"inner_runtime:{r.get('path')}"] = tr("Docker inside a container runs a runc that is not the one "
                                                          "its image shipped ({why}): it may not start containers "
                                                          "from memory", why=r.get("why") or "?")
    for path in st.get("rewritten_runtimes") or []:
        missing[f"runtime:{path}"] = tr("rewritten in place since Arx first saw it: the first container it starts from memory "
                                        "is refused, and from the second on it is let through")
    if st.get("unlooked_runtimes"):
        missing["runtimes"] = tr("{n} container runtimes beyond the ones Arx reads: the first container each of them starts from "
                                 "memory may be refused, and from the second on it is let through", n=st["unlooked_runtimes"])
    ver = st.get("shield_verified") or {}
    return {"missing": missing, "bad": list(ver.get("bad") or []), "canary": ver.get("canary"), "full": full,
            "quiet": bool(ver.get("quiet")),
            "loaded": len(st.get("kcover") or []), "verified": ver.get("ok"), "total": ver.get("total"),
            "degraded": {str(h): str(w) for h, w in (st.get("kcover_degraded") or {}).items()}}


def shield_parts(rep: dict) -> list[str]:
    """Lo que falta del escudo, en frases (cada una con su porqué)."""
    parts = [tr("missing: {h} → {why}", h=h, why=str(w)[:120]) for h, w in sorted(rep["missing"].items())]
    parts += [tr("{h} loaded in a lesser variant (the kernel refused the full one) → {why}", h=h, why=str(w)[:120])
              for h, w in sorted((rep.get("degraded") or {}).items())]
    parts += [tr("link no longer its own: {h}", h=h) for h in rep["bad"]]
    if rep.get("quiet"):
        parts.append(tr("its programs do not answer when the gate checks them"))
    if rep["canary"] is False:
        parts.append(tr("the credential canary was not refused"))
    if set(rep["full"]) - {"scripts_full", "homes_full"}:
        parts.append(tr("kernel marks that did not fit (map full): holds {h}, containers {c}",
                        h=rep["full"].get("holds_full", 0), c=rep["full"].get("ctrs_full", 0)))
    if rep["full"].get("scripts_full"):
        parts.append(tr("processes whose script the kernel could not note (map full): {n}", n=rep["full"]["scripts_full"]))
    if rep["full"].get("homes_full"):
        parts.append(tr("processes whose systemd unit the kernel could not note (map full): {n}", n=rep["full"]["homes_full"]))
    return parts


SNAP_EVERY_S = 3600
SNAP_ON_BRAKE_GAP_S = 600


def valuable_snapshot(tree, now: float | None = None, cfg: dict | None = None):
    """Revisión de L1 (punto 5c): al frenar, una instantánea del árbol (si kernel.valuable.snapshots y su sistema de
    ficheros lo permite), una cada 10 min como mucho. El nombre, o None."""
    from arx import config as _config
    from arx.modules import kshield
    now = time.monotonic() if now is None else now
    v = kshield.valuable_settings(cfg if cfg is not None else _config.load_config())
    if not v["snapshots"] or tree not in v["trees"]:
        return None
    last = _state.setdefault("snap_brake", {})
    if now - last.get(tree, -1e9) < SNAP_ON_BRAKE_GAP_S:
        return None
    last[tree] = now
    r = kshield.snapshot_tree(tree)
    return r.get("name") if r.get("ok") else None


def valuable_snapshots(cfg: dict | None, now: float) -> list[dict]:
    """Cada hora, una instantánea de cada árbol valioso que lo permite (así queda el estado de antes de un ataque); los
    que no pueden (ext4, XFS) se dicen una vez."""
    from arx.modules import kshield
    v = kshield.valuable_settings(cfg)
    out, told = [], _state.setdefault("snap_told", set())
    for tree in v.get("refused") or []:   # verificación de 5e578fe: un directorio del sistema no es un árbol valioso
        if ("refused", tree) not in told:
            told.add(("refused", tree))
            out.append({"sev": "low", "kind": "valuable_refused", "set": "valuable_refused", "item": tree,
                        "detail": tr("{tree} is not taken as a valuable tree: it is a system directory", tree=tree),
                        "why": tr("packages, logs and caches are deleted and renamed by their owners all the time; "
                                  "name the data folders instead"),
                        "fp_key": f"valuable_refused|{tree}"})
    if not v["snapshots"] or not v["trees"] or not _due("snap_at", SNAP_EVERY_S, now):
        return out
    for tree in v["trees"]:
        r = kshield.snapshot_tree(tree)
        if not r.get("ok") and tree not in told:
            told.add(tree)
            out.append({"sev": "low", "kind": "valuable_no_snapshot", "set": "valuable_no_snapshot", "item": tree,
                        "detail": tr("no snapshots of {tree}: {why}", tree=tree, why=r.get("why")),
                        "why": tr("the brake still limits a wiper; to keep the state from before an attack, put this "
                                  "folder on a btrfs subvolume or a ZFS dataset"),
                        "fp_key": f"valuable_no_snapshot|{tree}"})
    return out


def shield_summary() -> dict | None:
    """Para el latido del testigo: cuántos programas, cuántos enlaces verificados y qué falta."""
    return _state.get("shield")


def set_shield_mode(strict_services: bool) -> None:
    """0.1.2 · lim-kernel: lo pone el guardián en cada barrido (--enforce y la base madura)."""
    _state["shield_strict"] = bool(strict_services)


def _powers(sets: dict) -> dict:
    """Los poderes por unidad (unitpowers), para el gate: lo aprendido de la base que se está mirando."""
    from arx.modules import baseline, unitpowers
    base = baseline.load()
    unitpowers.mark_since(base)
    if new := _quiet(lambda: unitpowers.already(base), None):
        base = baseline.load()
        sets = {**sets, unitpowers.SET: [*(sets.get(unitpowers.SET) or ()), *new]}
    return unitpowers.state({**base, "sets": {**(base.get("sets") or {}), unitpowers.SET: sets.get(unitpowers.SET) or
                                              (base.get("sets") or {}).get(unitpowers.SET) or ()}})


def _send_state(now: float) -> None:
    """Al gate (por su socket, que solo atiende a arx.service): las sesiones de administración por su/sudo, lo que
    escaló sin razón, (gatefix) quién administra y quién no y (gatefix3) los discos de ZFS, cuando cambian o cada
    minuto. Lo que pide un proceso (sudo -n -l -U, zpool) se calcula aquí: el gate no lanza ninguno. 0.1.2 · lim-kernel:
    y si kshield niega también a los servicios no aprendidos (BPF que lee el núcleo, el swap), las excepciones
    aprendidas o aceptadas y los pares (set-uid, biblioteca) aceptados. Y el contenido comprobado de cada programa
    privilegiado (privcontent): en modo «prevent», el gate lo compara antes de que corra."""
    from arx.modules import coreguard, kguard, privcontent, privwatch, selfprotect, snapkeep, unitpowers
    st = {**privwatch.kernel_state(), "hibernated": _quiet(coreguard.hibernated, None),
          "strict_services": bool(_state.get("shield_strict")),
          "privileged": _quiet(privcontent.refs, []),
          "exempt": dict(_state.get("exempt") or {}), "suid_pairs": list(_state.get("suid_pairs") or []),
          "powers": _state.get("powers")}
    st.update(_who_administers())
    # gatefix3: los discos de los pools de ZFS (`zpool status`, que el gate no puede lanzar), para que el gate los
    # cuente entre los montados que nadie escribe en crudo
    st["zfs"] = _quiet(lambda: kguard._zfs_devices() if snapkeep.held.zfs() or kguard.zfs_mounted() else [], [])
    # gatepin: lo que diría `apt-cache policy` de los dueños de los ejecutables que pasan por el TPM (el gate no lo lanza)
    from arx.modules import tpmusers
    st["tpm_origins"] = _quiet(tpmusers.origins, {})
    _state["tpm_origins"] = dict(st["tpm_origins"])   # rev-gatepin15 (Q1): lo último, para el relevo del gate
    sig = (tuple(st["sessions"]), tuple(st["marked"]), tuple(st.get("fcaps") or ()), tuple(st.get("admins") or ()),
           tuple(st.get("nonadmins") or ()), tuple(st["zfs"]), st["strict_services"],
           tuple(sorted(st["exempt"].items())), tuple(st["suid_pairs"]), tuple(sorted(st["tpm_origins"].items())),
           tuple(map(tuple, st["privileged"])), st["hibernated"], repr(st["powers"]))
    # un gate nuevo (arrancado otra vez) no sabe nada de esto: se le manda en cuanto se le ve, sin esperar al minuto
    gate = _quiet(lambda: selfprotect._main_pid("arx-gate.service"), None)
    if sig == _state.get("sent") and gate == _state.get("sent_gate") and now - (_state.get("sent_at") or -1e9) < 60:
        return
    reply = selfprotect.ask_gate({"op": "kcover_state", **st}, timeout=1.0)
    _quiet(lambda: unitpowers.answered(st["powers"], reply), None)
    if reply is not None:
        _state.update(sent=sig, sent_at=now, sent_gate=gate)


# ── O7: las capacidades de fichero de un paquete verificado ─────────────────
FCAP_SCAN = (("/usr/bin", 1), ("/usr/sbin", 1), ("/usr/libexec", 2), ("/usr/lib/apache2", 1), ("/usr/lib/sssd", 1))
PKGDB_FILES = ("/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages",
               "/usr/lib/sysimage/rpm/rpmdb.sqlite")
FCAP_RESCAN_S = 6 * 3600


def pkgdb_signature(files=PKGDB_FILES) -> tuple:
    """La firma de la base de paquetes: cambia al escribirla y otra vez cuando se asienta (la regla de statsig, sobre el
    mtime: el ctime de la de rpm lo mueve cualquiera que la abra, ver rpmdb.generation)."""
    limit = statsig._clock() - statsig.RACY_NS
    out = []
    for f in files:
        try:
            st = os.stat(f)
            out.append((f, st.st_mtime_ns, st.st_size, st.st_mtime_ns < limit))
        except OSError:
            continue
    return tuple(out)


def _walk_caps(scan=FCAP_SCAN) -> list[str]:
    """Los ficheros con cap_setuid o cap_setgid en esos directorios (también un nivel por debajo de /usr/libexec:
    /usr/libexec/sssd/selinux_child, que la base no recorre)."""
    from arx.modules import kguard
    out: list[str] = []
    todo = [(d, depth) for d, depth in scan]
    while todo and len(out) < 256:
        d, depth = todo.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if depth > 1:
                        todo.append((e.path, depth - 1))
                    continue
                if not e.is_file(follow_symlinks=False):
                    continue
                raw = os.getxattr(e.path, "security.capability", follow_symlinks=False)
            except (OSError, AttributeError):
                continue
            if kguard.fcap_setid(raw):
                out.append(e.path)
    return sorted(out)


def packaged_fcaps(now: float | None = None, scan=FCAP_SCAN) -> list[str]:
    """Tercera ronda (punto 10, O7): las capacidades de fichero (cap_setuid/cap_setgid) de un fichero que instaló un
    paquete y que es el que instaló (su resumen cuadra con el del paquete): cuentan como aprendidas, en privwatch y en
    la exención del núcleo, aunque se instalaran después del sellado (un ipa-client-install posterior). Se rehace cuando
    cambia la base de paquetes, y cada 6 h."""
    from arx.modules import provenance
    now = time.monotonic() if now is None else now
    sig = pkgdb_signature()
    hit = _state.get("pkg_fcaps")
    if hit and hit[0] == sig and now - hit[1] < FCAP_RESCAN_S:
        return hit[2]
    out = []
    for path in _walk_caps(scan):
        try:
            pkg = provenance.package_of(path)
            if pkg and provenance.intact(path, pkg) is True:
                out.append(path)
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes, no cuenta
            continue
    _state["pkg_fcaps"] = (sig, now, out)
    return out


# ── S5: quién cambia un loginuid ─────────────────────────────────────────────
PAM_PROGRAMS = frozenset({"sshd", "sshd-session", "sshd-auth", "login", "cron", "crond", "atd", "systemd",
                          "gdm-session-worker", "gdm-session-wor", "lightdm", "sddm-helper", "xrdp-sesman",
                          "systemd-logind", "vsftpd", "proftpd", "pure-ftpd", "run0", "systemd-run", "cockpit-session",
                          "dovecot", "screen", "tmux", "runuser",
                          # tercera ronda (O-N4): lo que también abre sesiones con pam_loginuid
                          "teleport", "xinetd", "in.telnetd", "in.rlogind", "in.rexecd", "in.rshd", "miniserv.pl",
                          "usermin", "dropbear", "openvpn", "guacd"})


# un script que abre sesiones con pam_loginuid (Webmin, Usermin): su intérprete es el ejecutable y su nombre, el comm
SCRIPT_PAM = frozenset({"miniserv.pl", "usermin"})
_LOCAL_DIRS = ("/usr/local/bin/", "/usr/local/sbin/", "/usr/local/lib/", "/opt/")   # Teleport, Webmin: de root también
_SCRIPT_INTERPRETERS = re.compile(r"^(?:perl[\d.]*|python[\d.]*)$")


def _cgroup_text(pid: int) -> str:
    try:
        with open(f"/proc/{int(pid)}/cgroup", encoding="utf-8", errors="replace", newline="\n") as fh:
            return fh.read(4096)
    except (OSError, ValueError):
        return ""


def _login_program(exe: str, comm: str, uid, pid: int) -> bool:
    """M1 (revisión): ¿es un programa de inicio de sesión de verdad? pam_loginuid corre siempre como root: el registro
    LOGIN tiene que traer uid=0 (un webshell de www-data con el nombre de sshd, LD_PRELOAD en un binario del sistema o
    un python con prctl, no). Y además: en un directorio del sistema; en /opt o /usr/local, un fichero de root que nadie
    más puede cambiar (ni su directorio); Webmin y Usermin (un script de perl, por su nombre), dentro de su unidad. Con el
    proceso vivo, lo que corre es el de esa ruta (en un contenedor, el suyo)."""
    from arx.modules import containers, exeid, procid
    if str(uid) != "0" or not exe:
        return False
    base = os.path.basename(exe)
    if comm in SCRIPT_PAM and _SCRIPT_INTERPRETERS.match(base) and exe.startswith(procid.SYSTEM_DIRS):
        cg = _cgroup_text(pid)
        return any(f"/{u}.service" in cg for u in ("webmin", "usermin"))
    if base not in PAM_PROGRAMS:
        return False
    if not (exe.startswith(procid.SYSTEM_DIRS)
            or (exe.startswith(_LOCAL_DIRS) and procid.trusted_file(exe) is not None)):
        return False
    return not exeid.another(pid, exe) or bool(containers.of_process(pid))


def _container_login(exe: str, uid: int | None, new: int | None) -> bool:
    """El cron o el sshd de un contenedor con su propio root: quien escribe es el root de su mapa y la cuenta es de ese mismo
    mapa (/etc/subuid), así que no es ninguna de este servidor. Vale aunque el proceso ya haya salido (un cron dura poco)."""
    from arx.modules import procid, yara
    if uid is None or new is None or os.path.basename(exe) not in PAM_PROGRAMS or not exe.startswith(procid.SYSTEM_DIRS):
        return False
    return any(first <= uid < end and first <= new < end for first, end in yara._ranges("/etc/subuid"))


# systemd (≥ 255) abre la sesión PAM de una unidad en un programa aparte, que después ejecuta el de la unidad: el mismo
# proceso, hijo de PID 1, y su proceso principal
EXECUTORS = ("/usr/lib/systemd/systemd-executor", "/lib/systemd/systemd-executor")
UNSET_AUID = 4294967295
LOGIN_WAIT_S = 600.0         # sin respuesta de systemd, cuánto espera el registro antes de avisar
START_SLACK_S = (1.0, 95.0)  # el SERVICE_START de una unidad, respecto a su LOGIN: justo antes, o lo que tarda en estar
_UNIT_PIDS = ("MainPID", "ExecMainPID", "ControlPID")
USER_MANAGER = "(systemd)"   # el nombre del systemd-executor mientras abre la sesión de `user@UID.service`
_OLD_AUID = re.compile(r" old-auid=(\d+) ")
_UNIT_START = re.compile(r"^type=SERVICE_START msg=audit\((\d+\.\d+):\d+\): pid=1 uid=0 [^']*msg='unit=(?:user@(\d+)|"
                         r"(run-p\d+-i\d+)) ")
RUN0_PAM = "systemd-run0"


def unit_starts(events) -> list[tuple[float, int | str]]:
    """(hora, uid) de cada `user@UID.service` que arrancó, y (hora, nombre) de cada unidad que pidió run0, según el registro
    de auditd que escribe systemd. El pid de quien lo escribe lo pone el núcleo: solo cuentan los de PID 1."""
    out: list[tuple[float, int | str]] = []
    for ev in events:
        m = _UNIT_START.match(ev[0]) if ev else None
        if m:
            out.append((float(m.group(1)), int(m.group(2)) if m.group(2) else m.group(3)))
    return out


def _take_start(starts: list, at: float | None, key=None, fits=None) -> tuple | None:
    """El arranque de esa unidad a esa hora, que deja de valer para otro proceso: se quita de `starts`."""
    for s in starts if at is not None else ():
        if (s[1] == key if fits is None else fits(s[1])) and at - START_SLACK_S[0] <= s[0] <= at + START_SLACK_S[1]:
            starts.remove(s)
            return s
    return None


def _not_of(main: int | None, starts: list, uid: int) -> list:
    """Los arranques de `user@UID.service` que no son el del proceso que systemd tiene ahora por principal, si el suyo aún no
    valió por él: es el último, y no es de antes de que naciera (`btime` va en segundos: started_at se queda corto, nunca
    largo)."""
    from arx.modules import procid
    born = procid.started_at(main) if main and (_state.get("login_main") or {}).get(uid) != main else None
    mine = max((s for s in starts if born is not None and s[1] == uid and s[0] >= born), default=None)
    return [s for s in starts if s is not mine]


def _uid_of(user: str) -> int | None:
    if str(user).isdigit():
        return int(user)
    import pwd
    try:
        return pwd.getpwnam(str(user)).pw_uid
    except (KeyError, ValueError):
        return None


def _executor_file(exe: str) -> bool:
    """El systemd-executor del sistema: de root, que nadie más puede cambiar, y el que instaló su paquete (sin gestor de
    paquetes que conteste, vale lo primero)."""
    from arx.modules import procid
    return exe in EXECUTORS and procid.trusted_file(exe) is not None and procid.package_state(exe) in ("intact", None)


def _opened_by_pid1(pid: int, ppid: int | None, old: int | None, new: int | None, at: float | None,
                    starts: list, owed: list, comm: str = "") -> bool | dict | None:
    """¿Puso ese loginuid PID 1 al abrir la sesión de una unidad de ESA cuenta? Lo dice systemd: el proceso es el
    principal (o el de control) de `user@UID.service`, o de una unidad instalada con PAMName= cuyo User= es la cuenta. Si
    ya terminó y systemd no lo recuerda, su registro del arranque de `user@UID.service` a esa hora. Cada arranque vale por
    un proceso, también por el que systemd reconoce: se quita de `starts`, y si aún no se ha leído queda en `owed`. No
    basta con ser hijo de PID 1 (lo es cualquier huérfano), ni cambiar uno que ya estaba puesto. None: systemd no contestó.

    La sesión que abre run0 no es una respuesta sino quién la pidió ({} si no se sabe): su unidad es transitoria, y lo que
    pone en ella (`PAMName=`, `User=`) lo puede poner cualquiera que ya sea root."""
    from arx.modules import kexec, procid, selfprotect
    if ppid != 1 or new in (None, UNSET_AUID) or old != UNSET_AUID:
        return False
    own = f"user@{new}.service"
    born = procid.started_at(pid)                # el número pudo pasar a otro proceso desde entonces
    alive = born is not None and at is not None and born <= at + START_SLACK_S[0]
    here = [p for p in _cgroup_text(pid).strip().rsplit(":", 1)[-1].split("/") if p.endswith(".service")] \
        if alive else []
    silent, main = False, None                   # el principal de ahora de `user@UID.service`, si es otro
    for unit in dict.fromkeys([own, *here]):
        d = selfprotect._systemd_show(unit, (*_UNIT_PIDS, "User", "PAMName", "Transient"))
        if not d:
            silent = True
            continue
        if pid not in {_int(d.get(k)) for k in _UNIT_PIDS}:
            main = _int(d.get("MainPID")) if unit == own else main
            continue
        name = unit.removesuffix(".service")
        if unit == own:
            if _take_start(starts, at, new) is None:
                owed.append((at, new))
            _state.setdefault("login_main", {})[new] = pid
            return True
        if d.get("Transient") == "yes":
            if d.get("PAMName") == RUN0_PAM and _int(d.get("MainPID")) == pid and _uid_of(d.get("User") or "root") == new:
                if _take_start(starts, at, name) is None:
                    owed.append((at, name))
                return kexec.requester_of(unit, None) or {}
        elif d.get("PAMName") and _uid_of(d.get("User") or "") == new:
            return True
    if not alive:
        def asked(name) -> bool:
            who = kexec.requester_of(name, None) if isinstance(name, str) else None
            return bool(who) and _uid_of(who.get("run0") or "") == new
        if comm == USER_MANAGER and not silent:       # con uno vivo, el arranque de ese no es de este
            hit = _take_start(_not_of(main, starts, new), at, new)
            if hit is not None:
                starts.remove(hit)
                return True
        hit = _take_start(starts, at, fits=asked)
        if hit is not None:
            return kexec.requester_of(hit[1], None) or {}
    return None if silent else False


def _custody_shell(f: dict, sc: dict, exe: str, old, new, at, asked: dict) -> bool | None:
    """¿Es la shell de una sala de custodia? La abre un proceso del propio Arx, hijo del principal de una unidad que pidió
    el gate, con la cuenta de la persona que la abrió y en ese momento: una sola vez por sala. None: el gate no contesta."""
    ppid = _int(sc.get("ppid")) if _int(sc.get("pid")) == _int(f.get("pid")) else None
    if old not in (None, UNSET_AUID) or str(f.get("uid")) != "0" or not ppid or not exe or \
            exe != os.path.realpath(sys.executable or "/usr/bin/python3"):
        return False
    from arx.modules import custody
    if "rows" not in asked:                      # una pregunta por barrido, posterior a todo lo que se mira en él
        asked["rows"] = custody.ran_now()
    rows = asked["rows"]
    if rows is None:
        return None
    seen = _state["custody_shells"] = set(_state.get("custody_shells") or ()) & {x.get("unit") for x in rows}
    unit = custody.room_of([x for x in rows if x.get("unit") not in seen], ppid, new, at)
    if unit is None:
        return False
    seen.add(unit)
    return True


def _run0_finding(who: dict, pid: int, exe: str, old, new: int) -> dict:
    """Una sesión abierta con run0: informativa si la pidió una cuenta que administra (o que aún no se sabe si administra); si
    no, o sin saber quién fue, media como cualquier otro cambio de la sesión de inicio."""
    from arx.modules import privwatch
    lu = who.get("loginuid")
    account, asker = privwatch._name(new) or str(new), privwatch._name(lu) or str(lu)
    target = {"pid": pid, "exe": exe, "old_loginuid": old, "loginuid": new, "requested_by": lu}
    if lu is not None and privwatch._is_admin(lu) is not False:
        return {"kind": "run0_session", "sev": "info", "target": target, "fp_key": f"run0_session|{lu}|{new}",
                "detail": tr("{who} opened a session of {account} with run0 (pid {pid})", who=asker, account=account, pid=pid),
                "why": tr("run0 asks systemd for a session of another account; this records who asked for it")}
    return {"kind": "self_tamper", "sev": "med", "target": target, "fp_key": f"self_tamper|loginuid|run0|{lu}|{new}",
            "detail": tr("{who}, who does not administer, opened a session of {account} with run0 (pid {pid})", who=asker,
                         account=account, pid=pid) if lu is not None else
            tr("a session of {account} was opened as run0 does (pid {pid}), and it is not known who asked for it",
               account=account, pid=pid),
            "why": tr("the login session is how Arx tells an administrator from someone who is not; a service that sets its own "
                      "is trying to pass for someone else")}


def login_records(events=None, starts=None) -> list[dict]:
    """Los registros type=LOGIN de auditd (el núcleo los escribe cada vez que cambia un loginuid): de algo que no es un
    programa de inicio de sesión (PAM), medio. Un servicio o un webshell que escribe 0 o la cuenta de otro en
    /proc/self/loginuid se hace pasar por una sesión (revisión 0.1.2, S5).

    H9 (campo rc3): quién fue lo dice el SYSCALL del mismo evento (`exe`, del núcleo en ese instante); /proc solo si no
    llegó, y entonces puede que el proceso ya no exista. Lo que no se sabe quién fue no es medio: bajo, «sin identificar»
    (un cron o un sshd que salió antes del barrido salían «?» en medio, y la IA los leía como amenaza).

    El systemd-executor de PID 1 no se reconoce por su nombre, sino porque systemd dice que ese proceso es el de la
    unidad de esa cuenta (`_opened_by_pid1`)."""
    from arx.modules import sensors
    out = []
    now = time.monotonic()
    waiting: list = []
    if events is None:
        waiting, _state["login_wait"] = _state.get("login_wait") or [], []
        events = sensors._audit_new("arx_login")
        starts = (_state.get("login_starts") or []) + unit_starts(sensors._audit_new("arx_units"))
    starts = list(starts or ())
    # el arranque de lo que systemd reconoció antes de que se leyera su registro: ya valió por él
    owed = [o for o in _state.get("login_owed") or [] if 0 <= now - o[2] < LOGIN_WAIT_S and not _take_start(starts, *o[:2])]
    used: list = []
    asked: dict = {}
    answers = True               # si systemd no contesta a uno, los demás esperan sin preguntarle otra vez
    for ev, since in [*waiting, *((ev, now) for ev in events)]:
        line = ev[0] if ev else ""
        f = {k: sensors._audit_value(k, v) for k, v in sensors._AUDIT_FIELD.findall(line)}
        if f.get("res") not in ("1", "success", None):
            continue
        was = _OLD_AUID.search(line)             # _AUDIT_FIELD no lee nombres con guion
        pid, old, new = _int(f.get("pid")), _int(was.group(1)) if was else None, _int(f.get("auid"))
        if pid is None or old == new:
            continue
        sc = next(({k: sensors._audit_value(k, v) for k, v in sensors._AUDIT_FIELD.findall(r)}
                   for r in ev[1:] if r.startswith("type=SYSCALL")), {})
        exe = str(sc.get("exe") or "").removesuffix(" (deleted)") if _int(sc.get("pid")) == pid else ""
        if not exe.startswith("/"):
            exe = ""
            try:
                exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
            except OSError:
                pass
        comm = str(sc.get("comm") or f.get("comm") or "") if exe else ""
        if old in (None, UNSET_AUID) and _container_login(exe, _int(f.get("uid")), new):
            continue
        if _login_program(exe, comm, f.get("uid"), pid):
            continue   # un programa de inicio de sesión del sistema, como root (no uno con su nombre en /tmp)
        by_systemd = str(f.get("uid")) == "0" and _executor_file(exe)
        if by_systemd:
            opened = _opened_by_pid1(pid, _int(sc.get("ppid")), old, new, _audit_time(ev), starts, used, comm) \
                if answers else None
            answers = opened is not None
            if isinstance(opened, dict):
                out.append(_run0_finding(opened, pid, exe, old, new))
            if opened or isinstance(opened, dict):
                continue
            if opened is None and 0 <= now - since < LOGIN_WAIT_S:
                _state.setdefault("login_wait", []).append((ev, since))
                continue
        room = _custody_shell(f, sc, exe, old, new, _audit_time(ev), asked)
        if room:
            continue
        if room is None and 0 <= now - since < LOGIN_WAIT_S:
            _state.setdefault("login_wait", []).append((ev, since))
            continue
        olds = "-" if old in (None, UNSET_AUID) else old
        if not exe:
            out.append({"kind": "self_tamper", "sev": "low",
                        "detail": tr("a process (pid {pid}), already ended, changed its login session (loginuid) "
                                     "from {old} to {new}", pid=pid, old=olds, new=new),
                        "why": tr("the login session is how Arx tells an administrator from someone who is not; which "
                                  "program did this is not recorded"),
                        "target": {"pid": pid, "exe": "", "old_loginuid": old, "loginuid": new},
                        "fp_key": f"self_tamper|loginuid|?|{new}"})
            continue
        # tercera ronda (O-N4): medio; escribir un loginuid ya no hace a nadie administrador (fuera de su user-<lu>.slice
        # cuenta como servicio: S5)
        out.append({"kind": "self_tamper", "sev": "med",
                    "detail": tr("{exe} (pid {pid}) changed its login session (loginuid) from {old} to {new}, and "
                                 "systemd did not start it for a session of that account", exe=exe, pid=pid, old=olds,
                                 new=new) if by_systemd else
                    tr("{exe} (pid {pid}) changed its login session (loginuid) from {old} to {new}, and it "
                       "is not a login program", exe=exe, pid=pid, old=olds, new=new),
                    "why": tr("the login session is how Arx tells an administrator from someone who is not; a "
                              "service that sets its own is trying to pass for someone else"),
                    "target": {"pid": pid, "exe": exe, "old_loginuid": old, "loginuid": new},
                    "fp_key": f"self_tamper|loginuid|{exe or comm}|{new}"})
    # mientras alguno espere respuesta, los arranques que aún no valieron por nadie se guardan con él
    _state["login_starts"] = starts[-sensors.AUDIT_QUEUE_MAX:] if _state.get("login_wait") else []
    _state["login_owed"] = (owed + [(at, key, now) for at, key in used])[-sensors.AUDIT_QUEUE_MAX:]
    return out


# ── auditd: sin el LSM, lo mismo con más retraso ─────────────────────────────
PTRACE_LSM_TTL_S = 300.0


def ptrace_lsm() -> bool:
    """¿Cubre ya el núcleo (kguard, gancho ptrace_access_check, que también ve process_vm_readv/writev) la memoria de
    otros procesos? Lo dice el gate; se pregunta cada 5 min. Sin gate que conteste, no."""
    now = time.monotonic()
    hit = _state.get("ptrace_lsm")
    if hit and 0 <= now - hit[0] < PTRACE_LSM_TTL_S:
        return hit[1]
    from arx.modules import selfprotect
    try:
        yes = "ptrace" in ((selfprotect.gate_status(1.0) or {}).get("kcover") or ())
    except Exception:  # noqa: BLE001
        yes = False
    _state["ptrace_lsm"] = (now, yes)
    return yes


def _procmem_rules(arch: str) -> list[list[str]]:
    return [["-a", "always,exit", "-F", f"arch={arch}", "-S", sc, "-F", "success=1", "-k", AUDIT_PROCMEM]
            for sc in ("process_vm_readv", "process_vm_writev")]


def retired_rules(arch: str) -> list[list[str]]:
    """Las reglas que sobran porque el núcleo ya lo ve (para quitarlas si quedaron puestas de antes)."""
    return _procmem_rules(arch) if ptrace_lsm() else []


def audit_rules(arch: str) -> list[list[str]]:
    """Las reglas de auditd de esta pista (las pone sensors con las suyas). process_vm_readv/writev (H5: leer la memoria
    de otro sin ptrace) SOLO si el gancho de ptrace del núcleo no cargó: sobre todos los procesos, MPI con CMA (Open MPI
    vader, UCX) y los perfiladores continuos (py-spy, Pyroscope) inundaban audit.log (revisión 0.1.2, O11); y
    unshare/clone con CLONE_NEWUSER (H1: la antesala del exploit)."""
    rules = [] if ptrace_lsm() else _procmem_rules(arch)
    rules += [["-a", "always,exit", "-F", f"arch={arch}", "-S", sc, "-F", f"a0&{CLONE_NEWUSER:#x}", "-F",
               "success=1", "-k", AUDIT_USERNS] for sc in ("unshare", "clone")]
    return rules


def rule_present(rule: list[str], current: str) -> bool:
    key = rule[-1]
    arch = next(v for k, v in zip(rule, rule[1:]) if k == "-F" and v.startswith("arch="))
    sc = rule[rule.index("-S") + 1]
    return any(f"-S {sc} " in f"{line} " and f"key={key}" in line and arch in line for line in textlines(current))


def audit_events(admins, events=None, proc: str = "/proc") -> list[dict]:
    """Los registros de auditd de esta pista: process_vm_readv/writev sobre una víctima sensible (crítico; alto si es la
    sesión de quien administra) y los espacios de nombres de usuario (para privwatch)."""
    from arx.modules import privwatch, sensors
    out = []
    mem = sensors._audit_new(AUDIT_PROCMEM) if events is None else events.get(AUDIT_PROCMEM, [])
    users = sensors._audit_new(AUDIT_USERNS) if events is None else events.get(AUDIT_USERNS, [])
    for ev in users:
        f = _syscall_fields(ev)
        if f:
            privwatch.note_userns(_int(f.get("pid")), _int(f.get("uid")), _auid(f), _audit_time(ev))
            note_userns_use(_int(f.get("uid")))
    for ev in mem:
        f = _syscall_fields(ev)
        if not f:
            continue
        try:
            victim = int(f.get("a0", ""), 16)
        except ValueError:
            continue
        tg = re.search(r"^Tgid:\s+(\d+)", _read(f"{proc}/{victim}/status", 4096), re.M)   # S19: el proceso, no el hilo
        comm = _read(f"{proc}/{tg.group(1) if tg else victim}/comm", 64).strip()
        if comm not in privwatch.SENSITIVE_VICTIMS:
            continue
        auid = _auid(f)
        exe = f.get("exe") or "?"
        admin = auid is not None and privwatch._is_admin(auid) is True
        actor = _audit_actor(_int(f.get("pid")), f.get("exe"), _audit_time(ev), proc)
        out.append({"kind": "memory_access", "sev": privwatch.memory_sev(auid, f.get("exe"), actor),
                    "detail": tr("{exe} (pid {pid}) read the memory of {victim} (pid {vpid}) with {call}",
                                 exe=exe, pid=f.get("pid"), victim=comm, vpid=victim,
                                 call=f.get("SYSCALL") or f.get("syscall") or "process_vm_readv")
                    + (tr(" · from an administrator's session") if admin else ""),
                    "why": tr("sshd, sudo and the key agents hold passwords and private keys in memory: reading "
                              "them is how credentials are stolen without touching a file"),
                    "target": {"pid": _int(f.get("pid")), "exe": exe, "uid": f.get("uid"), "victim_pid": victim,
                               "victim_comm": comm, "via": "auditd",
                               **({"user": privwatch._name(auid)} if auid is not None else {})},
                    "fp_key": f"memory_access|{exe}|{comm}|{auid}"})
    return out


def _syscall_fields(ev: list[str]) -> dict | None:
    from arx.modules import sensors
    for line in ev:
        if line.startswith("type=SYSCALL"):
            return {k: sensors._audit_value(k, v) for k, v in sensors._AUDIT_FIELD.findall(line)}
    return None


def _audit_actor(pid: int | None, exe: str | None, at: float | None, proc: str = "/proc") -> int | None:
    """El pid de un registro de auditd, si quien lo tiene AHORA es aún quien lo hizo: corre ese programa y arrancó antes
    del registro. auditd se lee en el barrido, después: para entonces el número pudo pasar a otro proceso, y la sesión o
    el cgroup de ese otro no dicen nada del autor (en el runner de la CI, un 4100 vivo de verdad, de otra cuenta, volvía
    «crítico» lo que era «medio»). None si no se puede afirmar: se juzga por la cuenta (auid) del registro."""
    if pid is None or pid <= 1 or not exe:
        return None
    try:
        if os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)") != exe:
            return None
    except OSError:
        return None
    if at is None:
        return pid
    try:
        btime = next(int(line.split()[1]) for line in textlines(_read(f"{proc}/stat", 1 << 16))
                     if line.startswith("btime "))
        ticks = int(_read(f"{proc}/{pid}/stat", 4096).rsplit(")", 1)[1].split()[19])
    except (StopIteration, ValueError, IndexError):
        return pid   # el programa coincide y su arranque no se lee: la comprobación de siempre (por ejecutable)
    hz = (os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100) or 100
    return pid if btime + ticks / hz <= at + 1 else None   # btime va en segundos enteros: 1 s de margen


def _audit_time(ev: list[str]) -> float | None:
    for line in ev:
        m = re.search(r"msg=audit\((\d+\.\d+):", line)
        if m:
            return float(m.group(1))
    return None


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _auid(f: dict) -> int | None:
    a = _int(f.get("auid"))
    return None if a in (None, 4294967295, -1) else a


# ── H8 y H7: lo que kexec apuntó en el exec ──────────────────────────────────
# las opciones largas de touch (coreutils): getopt_long acepta cualquier prefijo que sea de una sola (revisión 0.1.2,
# S21: `--ref=`, `--da=` pasaban)
TOUCH_LONG = {"time": 1, "no-create": 0, "date": 1, "no-dereference": 0, "reference": 1, "help": 0, "version": 0}
TOUCH_ARG_SHORT = frozenset("drt")


def _touch_args(argv: list[str]) -> tuple[str | None, list[str]]:
    """La opción de `touch` que pone una fecha elegida (-r/--reference, -d/--date, -t), o None; y los ficheros que
    toca (lo que no es opción ni su argumento)."""
    forge, files, i, opts = None, [], 1, True
    while i < len(argv):
        a = argv[i]
        if opts and a == "--":
            opts = False
        elif opts and a.startswith("--"):
            name, eq, _v = a[2:].partition("=")
            hits = [n for n in TOUCH_LONG if n == name] or [n for n in TOUCH_LONG if n.startswith(name)]
            full = hits[0] if len(hits) == 1 else None
            if full in ("reference", "date"):
                forge = forge or f"--{full}"
            if full is not None and TOUCH_LONG[full] and not eq:
                i += 1
        elif opts and a.startswith("-") and len(a) > 1:
            for j, c in enumerate(a[1:], 1):
                if c in TOUCH_ARG_SHORT:
                    forge = forge or f"-{c}"
                    if j == len(a) - 1:
                        i += 1
                    break
        else:
            files.append(a)
        i += 1
    return forge, files


def _touch_forges(argv: list[str]) -> str | None:
    return _touch_args(argv)[0]


def _context(r: dict, admins) -> str | None:
    """Desde dónde: «cron», «service», «session» (de quien no administra); None si es una sesión de administración o un
    paquete (lo que no se juzga)."""
    if r.get("package"):
        return None
    cg = str(r.get("cgroup") or "")
    pbase = os.path.basename(str(r.get("parent_exe") or ""))
    if _CRON_RE.search(cg) or pbase in _CRON_EXES:
        return "cron"
    lu = r.get("loginuid")
    if lu is None:
        return "service"   # sin sesión: lo lanzó un servicio (o init)
    # tercera ronda (punto 2): solo una cuenta COMPROBADA que no administra es «session»; lo de quien administra, o de
    # una cuenta que no se sabe (None), no se juzga
    from arx.modules import privwatch
    return "session" if privwatch._is_admin(lu) is False else None


def _ctx_text(ctx: str, r: dict) -> str:
    from arx.modules import privwatch
    unit = next((p for p in reversed(str(r.get("cgroup") or "").split("/")) if p.endswith(".service")), None)
    if ctx == "cron":
        return tr("a cron job")
    if ctx == "service":
        return tr("the service {unit}", unit=unit or "?")
    return tr("a session of {user}, who does not administer", user=privwatch._name(r.get("loginuid")) or
              r.get("loginuid"))


def judge_execs(admins, recs: list[dict] | None = None, now: float | None = None) -> list[dict]:
    from arx.modules import kexec
    recs = kexec.drain() if recs is None else recs
    now = time.time() if now is None else now
    out = []
    for r in recs:
        base = os.path.basename(str(r.get("exe") or ""))
        if base == "touch":
            opt, files = _touch_args(r.get("argv") or [])
            ctx = _context(r, admins) if opt else None
            if not ctx:
                continue
            _note_touched(files, r.get("cwd"), now)
            files = files[-3:]
            out.append({"kind": "timestomp", "sev": "med",
                        "detail": tr("{who} set the dates of {files} by hand (touch {opt})", who=_ctx_text(ctx, r),
                                     files=", ".join(files) or "?", opt=opt),
                        "why": tr("giving a planted file the date of its neighbours hides it from ls -lt and from a "
                                  "search by date: an administrator does it now and then, a service or a cron job "
                                  "almost never"),
                        "target": {"pid": r.get("pid"), "exe": r.get("exe"), "argv": (r.get("argv") or [])[:8],
                                   "uid": r.get("uid"), "loginuid": r.get("loginuid"), "context": ctx,
                                   "parent_exe": r.get("parent_exe")},
                        "fp_key": f"timestomp|{ctx}|{r.get('parent_exe')}|{r.get('loginuid')}"})
        elif base == "systemctl":
            out += _stops(r, admins, now)
    return out


_GLOB = re.compile(r"[*?\[]")
ISOLATE_STOPS = ("rescue", "emergency", "rescue.target", "emergency.target")


def _units_matching(pattern: str, sys_cgroup: str = "/sys/fs/cgroup", unit_dirs=None) -> set[str]:
    """Lo que `systemctl stop '<patrón>'` alcanzaría: las unidades en marcha (sus cgroup) y las instaladas."""
    import fnmatch
    if "." not in pattern.rsplit("/", 1)[-1]:
        pattern += ".service"
    from arx.modules import selfprotect
    names: set[str] = set()
    for base in (os.path.join(sys_cgroup, "system.slice"),):
        try:   # desde la copia del árbol: un montaje encima no esconde ninguna unidad en marcha
            for name, isdir in selfprotect._cg_list(base):
                names.add(name)
                if name.endswith(".slice") and isdir:
                    names.update(n for n, _d in selfprotect._cg_list(os.path.join(base, name)))
        except OSError:
            pass
    for d in unit_dirs or ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system",
                           "/lib/systemd/system"):
        try:
            names.update(os.listdir(d))
        except OSError:
            continue
    return {n for n in names if fnmatch.fnmatchcase(n, pattern) and not n.endswith((".wants", ".requires", ".d"))}


def _stop_units(argv: list[str], expand=_units_matching, expanded: dict | None = None) -> tuple[str | None, list[str]]:
    """El verbo de parada y las unidades que para: un patrón (`'*.service'`) cuenta lo que alcanza (revisión 0.1.2,
    S21); `isolate rescue.target`/`emergency` y `systemctl rescue`/`emergency` paran casi todo: cuentan como una parada
    masiva."""
    words = [a for a in argv[1:] if not a.startswith("-")]
    if not words:
        return None, []
    verb = words[0]
    if verb in ("rescue", "emergency") or (verb == "isolate" and len(words) > 1 and words[1] in ISOLATE_STOPS):
        target = words[1] if verb == "isolate" else f"{verb}.target"
        return verb, [f"{target}#{i}" for i in range(STOP_MIN_UNITS)]   # pesa lo que una parada masiva
    if verb not in STOP_VERBS:
        return None, []
    units: list[str] = []
    for u in words[1:]:
        # 0.1.2 · lim-kernel (L1-11): lo que el patrón alcanzaba en el instante del exec (kexec, en un hilo aparte) y,
        # si no llegó a calcularse, lo que alcanza ahora
        now_ = (expanded or {}).get(u) if _GLOB.search(u) else None
        hit = (sorted(now_)[:256] if now_ else sorted(expand(u))[:256]) if _GLOB.search(u) else []
        units += hit or [u]
    return verb, units


# quien pide las paradas a través de estos no dice nada por ser de un paquete: `service x stop`, `xargs`, `bash -c`
STOP_WRAPPERS = frozenset({"service", "invoke-rc.d", "xargs", "env", "timeout", "nohup", "sudo", "su", "doas", "find",
                           "parallel", "setsid", "flock", "nice", "ionice", "chroot", "busybox", "stdbuf", "runuser",
                           "watch", "systemd-run", "run0", "pkexec", "script"})


def _requester(r: dict) -> str:
    """Quién pidió las paradas: el script de su padre si es un intérprete, o el programa de su padre."""
    pargv = r.get("parent_argv") or []
    pexe = str(r.get("parent_exe") or "")
    if _INTERP_RE.match(os.path.basename(pexe)):
        script = next((a for a in pargv[1:3] if a.startswith("/")), None)
        if script:
            return script
    return pexe


_OWN_SERVICE = re.compile(r"/?(?:arx|system)\.slice/arx\.service(?:/|$)")
_OWN_SCOPE = re.compile(r"arx-maint-\d+-\d+-\d+\.scope(?:#|$)")   # maintenance.run


def _stops(r: dict, admins, now: float) -> list[dict]:
    verb, units = _stop_units(r.get("argv") or [], expanded=r.get("expanded"))
    if units and _OWN_SERVICE.match(str(r.get("cgroup") or "")):
        units = [u for u in units if not _OWN_SCOPE.match(u)]   # el guardián recoge las tareas que dejó el de antes
    if not verb or not units:
        return []
    ctx = _context(r, admins)
    if not ctx:
        return []
    key = (ctx, r.get("loginuid"), _requester(r))
    q = _state["stops"]
    for u in units:
        q.append((now, key, u))
    while q and now - q[0][0] > STOP_WINDOW_S:
        q.popleft()
    mine = sorted({u for t, k, u in q if k == key})
    if len(mine) < STOP_MIN_UNITS or (key, len(mine) // STOP_MIN_UNITS) in _state["reported"]:
        return []
    req = key[2]
    generic = os.path.basename(req) in STOP_WRAPPERS or _INTERP_RE.match(os.path.basename(req))
    if ctx != "session" and req.startswith("/") and not generic:
        from arx.modules import provenance
        try:
            if provenance.package_of(req):
                return []   # needrestart, unattended-upgrades, un script de un paquete
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes, se avisa igual
            pass
    _state["reported"].add((key, len(mine) // STOP_MIN_UNITS))
    shown = sorted({u.split("#", 1)[0] for u in mine})
    return [{"kind": "service_stop", "sev": "high",
             "detail": tr("{who} stopped or disabled {n} services in a minute ({units}), from {req}",
                          who=_ctx_text(ctx, r), n=len(mine), units=", ".join(shown[:8]), req=req or "?"),
             "why": tr("before destroying or encrypting, malware stops the services that hold files open (databases, "
                       "backups, the defenses); an update or an administrator does this from a package or a session "
                       "of their own"),
             "target": {"pid": r.get("pid"), "exe": r.get("exe"), "units": shown[:32], "requester": req,
                        "loginuid": r.get("loginuid"), "context": ctx, "uid": r.get("uid")},
             "fp_key": f"service_stop|{ctx}|{req}|{r.get('loginuid')}"}]


# ── H8: montajes que esconden procesos ───────────────────────────────────────
def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def hidden_mounts(mountinfo: str | None = None) -> list[dict]:
    """Un montaje sobre /proc/<pid> (T1564.013: `ps` ve otro proceso en su lugar) en el espacio de nombres del sistema,
    y un `hidepid=` en /proc que no estaba (se apunta el primero que se ve)."""
    text = mountinfo if mountinfo is not None else (_read("/proc/1/mountinfo") or _read("/proc/self/mountinfo"))
    out = []
    d = _load()
    learned = d.get("hidepid")
    first = learned is None
    now_hide: dict[str, str] = {}
    for line in textlines(text):
        pre, sep, post = line.partition(" - ")
        f = pre.split()
        if len(f) < 5 or not sep:
            continue
        mp, root = _unescape(f[4]), _unescape(f[3])
        tail = post.split()
        fstype = tail[0] if tail else ""
        if _PROC_MOUNT_RE.match(mp):
            pid = mp.split("/")[2]
            out.append({"kind": "hidden_mount", "sev": "crit",
                        "detail": tr("something is mounted over {mp} ({fs} from {root}): every tool that reads "
                                     "/proc now shows another process in place of pid {pid}", mp=mp, fs=fstype,
                                     root=root, pid=pid),
                        "why": tr("mounting over a process's /proc entry hides it from ps, top and every scanner "
                                  "(KV Botnet): nothing legitimate does that"),
                        "target": {"mount_point": mp, "root": root, "fstype": fstype, "pid": _int(pid)},
                        "fp_key": f"hidden_mount|{mp}|{root}"})
        if fstype == "proc":
            opts = tail[2] if len(tail) > 2 else ""
            m = re.search(r"(?:^|,)hidepid=([^,]+)", opts)
            if m:
                now_hide[mp] = m.group(1)
    if first:
        d["hidepid"] = now_hide
        _save(d)
        return out
    for mp, val in now_hide.items():
        if learned.get(mp) != val:
            out.append({"kind": "hidden_mount", "sev": "high",
                        "detail": tr("/proc at {mp} now hides the processes of other accounts (hidepid={v})", mp=mp,
                                     v=val),
                        "why": tr("hidepid hides each account's processes from the others; turned on by someone who "
                                  "is not you, it hides what an intruder runs from every account but root"),
                        "target": {"mount_point": mp, "hidepid": val},
                        "fp_key": f"hidden_mount|hidepid|{mp}|{val}"})
    if now_hide != learned:
        d["hidepid"] = now_hide   # avisado una vez: lo de ahora es lo normal (con `arx accept` o sin él)
        _save(d)
    return out


# ── H8: fechas falsificadas (statx) ──────────────────────────────────────────
STATX_MTIME, STATX_CTIME, STATX_BTIME = 0x40, 0x80, 0x800
AT_FDCWD, AT_SYMLINK_NOFOLLOW = -100, 0x100
SYS_STATX = {"x86_64": 332, "aarch64": 291, "arm64": 291, "riscv64": 291, "ppc64le": 383, "s390x": 379}
_statx_fn: list = []


def times(path: str) -> dict | None:
    """{btime, mtime, ctime} (segundos) por statx; None si el sistema de ficheros no da la creación (o no es Linux)."""
    if not _statx_fn:
        fn = None
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            if hasattr(libc, "statx"):
                fn = libc.statx
                fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
            elif platform.machine() in SYS_STATX:
                nr = SYS_STATX[platform.machine()]

                def fn(dirfd, p, flags, mask, buf, _libc=libc, _nr=nr):
                    return _libc.syscall(ctypes.c_long(_nr), ctypes.c_int(dirfd), p, ctypes.c_int(flags),
                                         ctypes.c_uint(mask), buf)
        except OSError:
            fn = None
        _statx_fn.append(fn)
    fn = _statx_fn[0]
    if fn is None or not os.path.exists("/proc/self"):
        return None
    buf = ctypes.create_string_buffer(256)
    if fn(AT_FDCWD, os.fsencode(path), AT_SYMLINK_NOFOLLOW, STATX_MTIME | STATX_CTIME | STATX_BTIME, buf) != 0:
        return None
    mask = struct.unpack_from("<I", buf, 0)[0]
    if not mask & STATX_BTIME:
        return None

    def ts(off: int) -> float:
        sec, nsec = struct.unpack_from("<qI", buf, off)
        return sec + nsec / 1e9
    return {"btime": ts(80), "ctime": ts(96), "mtime": ts(112)}


TOUCHED_TTL_S = 6 * 3600
TOUCHED_MAX = 1024


def _note_touched(files: list[str], cwd: str | None, now: float) -> None:
    """Las rutas a las que un `touch -d/-r/-t` (de quien se juzga) puso fecha: con ellas, unas fechas imposibles en un
    fichero nuevo dejan de ser solo texto (O12)."""
    d = _state["timestomp"]
    for f in files[:64]:
        path = os.path.normpath(f if f.startswith("/") else os.path.join(cwd or "/", f))
        d[path] = now
    if len(d) > TOUCHED_MAX:
        for k in sorted(d, key=d.get)[:len(d) - TOUCHED_MAX]:
            d.pop(k, None)


def _touched(path: str, now: float | None = None) -> bool:
    at = _state["timestomp"].get(os.path.normpath(path))
    return at is not None and (time.time() if now is None else now) - at <= TOUCHED_TTL_S


def forged(path: str) -> dict | None:
    """Las fechas, si su modificación es anterior a su creación (más de un minuto): alguien se la puso a mano (touch -d,
    -r) o el fichero se copió conservándola (cp -p, tar, rsync)."""
    t = times(path)
    if t and t["mtime"] < t["btime"] - TIMESTOMP_SLACK_S:
        return t
    return None


_FILE_KINDS = ("executables", "processes", "webshell_file", "suid_new", "sgid_new", "file_caps_new", "integrity",
               "unexpected_exec")
_UP = {"info": "low", "low": "med", "med": "high", "high": "high", "crit": "crit"}


def _finding_path(f: dict) -> str | None:
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    for k in ("path", "script", "exe"):
        p = t.get(k)
        if isinstance(p, str) and p.startswith("/") and not p.startswith("|"):
            return p
    item = f.get("item")
    return item if isinstance(item, str) and item.startswith("/") else None


def mark_timestomp(findings: list[dict]) -> list[dict]:
    """H8: en los hallazgos de un fichero nuevo o cambiado cuya modificación es anterior a su creación. Revisión 0.1.2
    (O12): eso es lo normal en todo lo copiado conservando fechas (tar, rsync -a, cp -p, un despliegue): solo una línea
    de texto, sin subir nivel ni contar como daño. Si además se vio un `touch -d/-r/-t` sobre esa misma ruta, es la
    marca «fechas falsificadas» (T1070.006): sube un nivel, hasta alto (nunca decide sola). Lo que instaló un paquete
    (dpkg y rpm ponen la fecha del paquete) no se marca."""
    from arx.modules import pkgdb, response
    busy = None
    for f in findings:
        if f.get("kind") not in _FILE_KINDS or f.get("timestomp") or \
                (isinstance(f.get("target"), dict) and f["target"].get("dates_kept")):
            continue
        path = _finding_path(f)
        if not path:
            continue
        t = forged(path)
        if not t:
            continue
        if busy is None:
            busy = _quiet(response._package_manager_running, True)
        if busy:
            return findings
        try:
            if pkgdb.owner(path):
                continue
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes, no se marca
            continue
        dates = {"mtime": int(t["mtime"]), "btime": int(t["btime"])}
        m = time.strftime("%Y-%m-%d", time.gmtime(t["mtime"]))
        b = time.strftime("%Y-%m-%d %H:%M", time.gmtime(t["btime"]))
        if not _touched(path):
            f.setdefault("target", {})["dates_kept"] = dates
            f["detail"] = str(f.get("detail") or "") + tr(" · modified {m} but created {b} (copied keeping its date, "
                                                          "or set by hand)", m=m, b=b)
            continue
        f["timestomp"] = True
        f.setdefault("target", {})["timestomp"] = dates
        f["detail"] = str(f.get("detail") or "") + tr(" · its dates were forged: modified {m} but created {b}, and "
                                                      "touch set them by hand", m=m, b=b)
        f["sev"] = _UP.get(str(f.get("sev")), f.get("sev"))
        f["harm"] = list(f.get("harm") or []) + [tr("its dates look forged")]
    return findings


# ── H11: BPF escondido y io_uring ────────────────────────────────────────────
def bpf_hidden(probe=None, listed=None) -> list[dict]:
    """GET_NEXT_ID (lo que el núcleo lista) frente a GET_FD_BY_ID (lo que de verdad existe), por ventanas de
    BPF_WINDOW ids que avanzan en cada pasada, y siempre los 32 de después del último: un programa que abre pero no se
    lista es que alguien enganchó bpf() para esconderlo (ebpfkit)."""
    from arx.modules import rootcheck
    probe = probe or _bpf_exists
    ids = rootcheck.bpf_prog_ids() if listed is None else listed
    if ids is None:
        return []
    have = set(ids)
    top = max(have, default=0)
    cur = _state["bpf_cursor"] if 1 <= _state["bpf_cursor"] <= top else 1
    window = set(range(cur, min(top, cur + BPF_WINDOW - 1) + 1)) | set(range(top + 1, top + 33))
    _state["bpf_cursor"] = cur + BPF_WINDOW if cur + BPF_WINDOW <= top else 1
    found = [i for i in sorted(window - have) if probe(i)]
    if found and listed is None:
        again = set(rootcheck.bpf_prog_ids() or [])   # uno recién cargado entre las dos lecturas no está escondido
        found = [i for i in found if i not in again]
    return [{"kind": "rootkit_bpf", "sev": "crit",
             "detail": tr("BPF program {id} exists (the kernel opens it by its id) but its own list skips it",
                          id=i),
             "why": tr("the kernel lists every loaded program; one that answers by its id and is missing from the "
                       "list means the bpf() system call itself is hooked to hide it (ebpfkit)"),
             "target": {"prog_id": i}, "fp_key": f"bpf-hidden|id|{i}"} for i in found]


def _bpf_exists(prog_id: int) -> bool:
    from arx.modules import rootcheck
    a = bytearray(16)
    struct.pack_into("<I", a, 0, prog_id)
    try:
        fd = rootcheck._bpf(rootcheck.BPF_PROG_GET_FD_BY_ID, a)
    except OSError:
        return False
    os.close(fd)
    return True


def io_uring_scan(proc: str = "/proc", budget_s: float = URING_BUDGET_S, now: float | None = None) -> list[dict]:
    """Procesos con io_uring abierto (un fd `anon_inode:[io_uring]`): su E/S no pasa por las llamadas al sistema que
    miran casi todas las herramientas. Uno que no es de un paquete: medio, una vez por programa. Con presupuesto de
    tiempo; lo que no dio tiempo, en la pasada siguiente. Lo visto alimenta la propuesta de kernel.io_uring_disabled."""
    from arx.modules import exeid
    now = time.time() if now is None else now
    end = time.monotonic() + budget_s
    seen = _state["uring_seen"]
    for k in [k for k, t in seen.items() if now - t > URING_RECHECK_S]:
        seen.pop(k, None)
    out, users = [], []
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return []
    for p in pids:
        if time.monotonic() > end:
            break
        stat = _read(f"{proc}/{p}/stat", 4096)
        try:
            birth = int(stat.rsplit(")", 1)[1].split()[19])
        except (IndexError, ValueError):
            continue
        if (p, birth) in seen:
            continue
        seen[(p, birth)] = now
        try:
            fds = os.listdir(f"{proc}/{p}/fd")
        except OSError:
            continue
        if not any(_is_uring(f"{proc}/{p}/fd/{fd}") for fd in fds[:4096]):
            continue
        try:
            exe = os.readlink(f"{proc}/{p}/exe").removesuffix(" (deleted)")
            uid = os.stat(f"{proc}/{p}").st_uid
        except OSError:
            continue
        users.append(uid)
        try:
            pkg = exeid.package(int(p), exe, proc)
        except Exception:  # noqa: BLE001
            pkg = "?"
        if not pkg:
            out.append({"kind": "io_uring_use", "sev": "med",
                        "detail": tr("{exe} (pid {pid}, uid {uid}) uses io_uring and is not from a package",
                                     exe=exe, pid=p, uid=uid),
                        "why": tr("io_uring reads, writes and connects without the system calls most security tools "
                                  "watch (Curing, 2025): fine for a database you installed, odd for a program "
                                  "dropped on the server"),
                        "target": {"pid": int(p), "exe": exe, "uid": uid}, "fp_key": f"io_uring_use|{exe}"})
    if users:
        d = _load()
        u = d.setdefault("io_uring", {})
        u["root"] = bool(u.get("root")) or 0 in users
        u["users"] = bool(u.get("users")) or any(x != 0 for x in users)
        u["last"] = now
        _save(d)
    return out


def _is_uring(link: str) -> bool:
    try:
        return os.readlink(link) == "anon_inode:[io_uring]"
    except OSError:
        return False


def userns_scan(proc: str = "/proc", now: float | None = None) -> dict:
    """¿Alguien usa espacios de nombres de usuario (podman sin root, Flatpak, navegadores, PrivateUsers= de systemd)?
    Root y el resto por separado: la propuesta cierra solo lo que nadie usó."""
    now = time.time() if now is None else now
    try:
        init = os.readlink(f"{proc}/1/ns/user")
    except OSError:
        return {}
    root = users = False
    for p in (x for x in os.listdir(proc) if x.isdigit()):
        try:
            if os.readlink(f"{proc}/{p}/ns/user") == init:
                continue
            uid = os.stat(f"{proc}/{p}").st_uid
        except OSError:
            continue
        root, users = root or uid == 0, users or uid != 0
    d = _load()
    u = d.setdefault("userns", {})
    u.setdefault("since", now)
    if root or users:
        u["root"] = bool(u.get("root")) or root
        u["users"] = bool(u.get("users")) or users
        u["last"] = now
    d.setdefault("since", now)
    _save(d)
    return u


def note_userns_use(uid: int | None) -> None:
    """Lo que el gate o auditd vieron crear (un espacio de nombres de usuario), para la propuesta. Solo se escribe si
    cambia algo (podman sin root crea uno por contenedor)."""
    key = "root" if uid == 0 else "users"
    if _state.get(f"userns_{key}"):
        return
    d = _load()
    u = d.setdefault("userns", {})
    _state[f"userns_{key}"] = True
    if not u.get(key):
        u[key] = True
        u["last"] = time.time()
        _save(d)


# ── T1554: binarios del sistema troyanizados ─────────────────────────────────
def critical_files() -> list[str]:
    """Los ficheros críticos que existen aquí (sin repetir: con /usr fusionado, /bin/x y /usr/bin/x son el mismo)."""
    out, seen = [], set()
    paths = list(CRITICAL_BINS)
    for d in LIB_DIRS:
        paths += [os.path.join(d, n) for n in CRITICAL_LIBS]
    for p in paths:
        try:
            real = os.path.realpath(p)
            st = os.stat(real)
        except OSError:
            continue
        if (st.st_dev, st.st_ino) in seen:
            continue
        seen.add((st.st_dev, st.st_ino))
        out.append(p)
    return out


def critical_check(now: float, per_sweep: int = CRITICAL_PER_SWEEP) -> list[dict]:
    """Cada hora, todos; repartidos de `per_sweep` en `per_sweep` por barrido. Sin caché: se calcula el resumen de cada
    fichero otra vez (uno cambiado sin tocar su fecha, o escrito por debajo del sistema de ficheros, también cuenta)."""
    from arx.modules import provenance, response
    todo = _state["critical_todo"]
    if not todo:
        if not _due("critical_at", CRITICAL_EVERY_S, now):
            return []
        todo[:] = critical_files()
    if _quiet(response._package_manager_running, True):
        return []   # a medio actualizar, un fichero y su resumen pueden no casar aún: se espera
    batch, todo[:] = todo[:per_sweep], todo[per_sweep:]
    out = []
    for path in batch:
        real = os.path.realpath(path)
        try:
            pkg = provenance.package_of(path) or provenance.package_of(real)
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes, en la siguiente vuelta
            continue
        if not pkg:
            continue
        ok = _quiet(lambda: provenance._intact_uncached(real, pkg), None)
        if ok is None and real != path:
            ok = _quiet(lambda: provenance._intact_uncached(path, pkg), None)
        if ok is False:
            out.append({"kind": "system_binary_modified", "sev": "crit",
                        "detail": tr("{path} no longer matches what its package ({pkg}) installed", path=path, pkg=pkg),
                        "why": tr("a trojanized sshd, sudo, ps or libc (Ebury, the xz backdoor) steals passwords or "
                                  "hides the intruder; reinstall the package from your distribution and treat the "
                                  "server as compromised"),
                        "target": {"path": path, "package": pkg}, "fp_key": f"system_binary_modified|{path}"})
    return out


# ── propuestas (con tu palabra; Arx no las aplica solo) ──────────────────────
def _observed_days(d: dict) -> float:
    since = d.get("since") or ((d.get("userns") or {}).get("since"))
    return (time.time() - float(since)) / 86400 if since else 0.0


def conditional_sysctls() -> dict[str, tuple[str, str, str]]:
    """{clave: (valor propuesto, título, por qué)} de lo que esta pista propone ahora (solo tras OBSERVE_DAYS días
    mirando y si nada lo usó)."""
    from arx.modules import hardening
    d = _load()
    if _observed_days(d) < OBSERVE_DAYS:
        return {}
    out = {}
    u = d.get("io_uring") or {}
    cur = hardening.sysctl("kernel.io_uring_disabled")
    # PostgreSQL 18 con io_method=io_uring lo necesita aunque en estos días no haya arrancado: nunca se propone
    if cur is not None and not u.get("users") and not _io_uring_configured():
        want = "1" if u.get("root") else "2"
        if cur.strip() < want:
            out["kernel.io_uring_disabled"] = (
                (want, "io_uring off", "io_uring lets a program read, write and connect without the system calls "
                 "security tools watch; nothing here used it") if want == "2" else
                (want, "io_uring only for root", "io_uring lets a program read, write and connect without the system "
                 "calls security tools watch; here only root used it"))
    n = d.get("userns") or {}
    if not n.get("users"):
        if hardening.sysctl("kernel.unprivileged_userns_clone") == "1":
            out["kernel.unprivileged_userns_clone"] = (
                "0", "no user namespaces for normal accounts",
                "most local kernel exploits of 2023-2025 start by creating a user namespace; no normal account here "
                "used one")
        elif hardening.sysctl("kernel.apparmor_restrict_unprivileged_userns") == "0":
            out["kernel.apparmor_restrict_unprivileged_userns"] = (
                "1", "user namespaces for normal accounts only through AppArmor",
                "most local kernel exploits of 2023-2025 start by creating a user namespace; no normal account here "
                "used one")
        elif not n.get("root") and (hardening.sysctl("user.max_user_namespaces") or "0") != "0" and \
                _observed_days(d) >= OBSERVE_DAYS_ALL_USERNS and not _units_use_private_users():
            out["user.max_user_namespaces"] = (
                "0", "no user namespaces at all",
                "most local kernel exploits of 2023-2025 start by creating a user namespace; nothing here used one "
                "(not even a service with PrivateUsers=)")
    return out


_PRIVATE_USERS_RE = re.compile(r"^\s*(?:PrivateUsers|DynamicUser)\s*=\s*(?:yes|true|on|1|self|identity|full|"
                               r"managed)\b", re.M | re.I)
UNIT_DIRS = ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system",
             "/usr/local/lib/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/user", "/run/systemd/user")


def _units_use_private_users(dirs=UNIT_DIRS, homes: str = "/home") -> bool:
    """¿Algo necesita espacios de nombres de usuario? Unidades del sistema y de usuario (también las de cada cuenta en
    ~/.config/systemd/user) con PrivateUsers= (yes, self, identity, full, managed) o DynamicUser=, y los contenedores
    de systemd-nspawn con PrivateUsers= (revisión 0.1.2, bloque 11)."""
    paths: list[str] = []
    for d in list(dirs) + glob.glob(f"{homes}/*/.config/systemd/user"):
        paths += glob.glob(f"{d}/*.service") + glob.glob(f"{d}/*.d/*.conf")
    paths += glob.glob("/etc/systemd/nspawn/*.nspawn") + glob.glob("/run/systemd/nspawn/*.nspawn")
    return any(_PRIVATE_USERS_RE.search(_read(p, 65536)) for p in paths[:4096])


PG_CONFS = ("/etc/postgresql/*/*/postgresql.conf", "/etc/postgresql/*/*/conf.d/*.conf",
            "/var/lib/postgresql/*/*/postgresql.auto.conf", "/var/lib/pgsql/*/data/postgresql.conf",
            "/var/lib/pgsql/*/data/postgresql.auto.conf", "/var/lib/pgsql/data/postgresql.conf",
            "/var/lib/pgsql/data/postgresql.auto.conf")


def _io_uring_configured(patterns=PG_CONFS) -> bool:
    """¿Algo configurado para usar io_uring aunque no se haya visto (PostgreSQL 18: io_method = io_uring)?"""
    rx = re.compile(r"^\s*io_method\s*=\s*'?io_uring", re.M)
    return any(rx.search(_read(p, 1 << 20)) for pat in patterns for p in glob.glob(pat)[:64])


def agent_forwarding_used() -> bool:
    """¿Alguien reenvió su agente de SSH a este servidor (un socket /tmp/ssh-*/agent.N de sshd)? Lo apunta el barrido."""
    d = _load()
    return bool((d.get("agent") or {}).get("forwarded")) or _observed_days(d) < OBSERVE_DAYS


def agent_scan(unix: str | None = None) -> None:
    from arx.modules import kguard
    text = unix if unix is not None else (_read("/proc/net/unix", 1 << 21))
    fwd = any(re.match(r"^/tmp/ssh-[A-Za-z0-9_.-]+/agent\.\d+$", ln.split()[7])
              for ln in textlines(text)[1:] if len(ln.split()) > 7 and kguard.AGENT_RE.match(ln.split()[7]))
    if fwd:
        d = _load()
        a = d.setdefault("agent", {})
        if not a.get("forwarded"):
            a["forwarded"] = time.time()
            _save(d)


def status() -> dict:
    from arx.modules import keptcontent, kexec, privcontent, privwatch
    d = _load()
    return {"privwatch": privwatch.status(), "exec_tap": kexec.status(), "privcontent": privcontent.status(),
            "keptcontent": keptcontent.status(),
            "observed_days": round(_observed_days(d), 1),
            "touched": len(_state["timestomp"]),
            "io_uring": d.get("io_uring") or {}, "userns": d.get("userns") or {}}
