"""Arx · canaries — señuelos / honeytokens.

Planta ficheros-cebo con nombres que un atacante querría abrir (`.aws_credentials`,
`id_rsa_backup`, …). Contenido inerte pero VEROSÍMIL y sin ninguna marca que delate que
es un señuelo; cada uno lleva un token único (registrado en el estado de Arx) para poder
rastrear una fuga si alguien lo usa fuera. Nadie legítimo los toca → cualquier acceso es
señal fuerte de intruso.

Detección, de mejor a peor:
  · auditd (regla -p rwa, clave arx_canary): lectura/escritura con el PROCESO que la hizo
    — lo emite `sensors.read_auditd_events`.
  · Sondeo por `stat` (portable, sin abrir el fichero para no contaminar la señal):
    borrado, recreado (inode), modificado (tamaño/mtime) y LEÍDO (atime avanza; con
    `relatime`, la primera lectura tras plantarlo siempre actualiza atime).
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from arx import config, stateseal
from arx.i18n import tr
from arx.modules import recon, vitals

DECOY_NAMES = [".aws_credentials", "id_rsa_backup", "db_dump.sql", ".env.prod", "wallet.dat"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _path():
    return config.state_dir() / "canaries.json"


def _load() -> dict:
    """El registro de los señuelos. Los de eco van cifrados en disco (verificación de la pista, B4 y X4): todo lo suyo
    (ruta, hogar, inodo, huella, lo visto en local) se abre aquí con la llave del llavero (sellado con el TPM donde lo
    hay), así que una copia de /var/lib/arx no dice qué ficheros son cebos. Uno cuya llave ya no está queda con `path`
    vacío y `locked`: nadie lo toca. La CLI fuera de su ventana no abre nada (X1): `sealed`, también sin ruta."""
    d = config.read_json(_path())
    recs = d.get("canaries") if isinstance(d, dict) else None
    if isinstance(recs, list) and any(isinstance(c, dict) and "enc" in c for c in recs):
        from arx.modules import canaryecho, canaryops
        opener = canaryecho.open_record if canaryops.may_open() else canaryecho.sealed_record
        d["canaries"] = [opener(c) if isinstance(c, dict) and "enc" in c else c for c in recs]
    return d


def _save(d: dict) -> None:
    recs = d.get("canaries") if isinstance(d, dict) else None
    if isinstance(recs, list) and any(isinstance(c, dict) and isinstance(c.get("echo"), dict) for c in recs):
        from arx.modules import canaryecho
        d = {**d, "canaries": [canaryecho.seal_record(c) if isinstance(c, dict) and isinstance(c.get("echo"), dict)
                               else c for c in recs]}
    config.write_json(_path(), d, soft=True)


def paths() -> list[str]:
    """Las rutas de los señuelos (abiertas), para las reglas de auditd."""
    return [c["path"] for c in _load().get("canaries", []) if isinstance(c, dict) and c.get("path")]


def redact(text: str) -> str:
    """X4: en un aviso de auditd sobre un cebo de eco (su línea trae la ruta), la ruta se cambia por su id y su tipo:
    el registro de eventos no dice dónde están los cebos."""
    from arx.modules import canaryecho
    for c in _load().get("canaries", []):
        if isinstance(c, dict) and isinstance(c.get("echo"), dict) and c.get("path") and c["path"] in text:
            text = text.replace(c["path"], canaryecho.label(c["echo"]))
    return text


def private_paths() -> set[str]:
    """Las de los cebos con eco: van a las reglas cargadas en el núcleo, nunca al fichero de reglas en /etc (B4)."""
    return {c["path"] for c in _load().get("canaries", []) if isinstance(c, dict) and isinstance(c.get("echo"), dict)
            and c.get("path")}


def _decoy_content(name: str, token: str) -> str:
    """Contenido creíble según el tipo de cebo. El token es único por señuelo."""
    if name == ".aws_credentials":
        return ("[default]\n"
                f"aws_access_key_id = AKIA{token[:16].upper()}\n"
                f"aws_secret_access_key = {base64.b64encode(bytes.fromhex(token)).decode()[:40]}\n"
                "region = us-east-1\n")
    if name == "id_rsa_backup":
        body = base64.b64encode(bytes.fromhex(token) * 18).decode()
        lines = "\n".join(body[i:i + 70] for i in range(0, len(body), 70))
        return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{lines}\n-----END OPENSSH PRIVATE KEY-----\n"
    if name == "db_dump.sql":
        return ("-- MySQL dump 10.13\n"
                "CREATE TABLE `users` (`id` int, `email` varchar(255), `password_hash` varchar(255));\n"
                f"INSERT INTO `users` VALUES (1,'admin@internal','$2y$10${token[:53]}');\n")
    if name == ".env.prod":
        return (f"DATABASE_URL=postgres://app:{token[:24]}@db.internal:5432/app\n"
                f"SECRET_KEY={token}\nSTRIPE_SECRET=sk_live_{token[:24]}\n")
    return f"wallet_seed={token}\n"


def default_locations() -> list[str]:
    locs = [u["home"] for u in recon.collect_users().get("human_users", [])]
    locs.append("/root")
    return [l for l in locs if l and Path(l).is_dir()]


def _stat_record(p: Path) -> dict:
    st = p.stat()
    return {"inode": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns,
            "atime_ns": st.st_atime_ns, "ctime_ns": st.st_ctime_ns}


def _same_content(p: Path, c: dict) -> bool:
    """¿Sigue el contenido plantado? Lo lee Arx, y su lectura no puede contar como la de un intruso: con O_NOATIME
    (root puede, y el señuelo es suyo) el atime no se mueve; donde no lo hay, se absorbe el de su propia lectura."""
    noatime = getattr(os, "O_NOATIME", 0)
    fd = None
    for flags in ((os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | noatime),) + (
            ((os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK),) if noatime else ()):
        try:
            fd = os.open(p, flags)
            break
        except OSError:
            continue
    if fd is None:
        return False
    try:
        h = hashlib.sha256()
        while chunk := os.read(fd, 1 << 16):
            h.update(chunk)
        if not (flags & noatime):
            c["atime_ns"] = max(int(c.get("atime_ns") or 0), os.fstat(fd).st_atime_ns)
        return h.hexdigest() == c["sha256"]
    except OSError:
        return False
    finally:
        os.close(fd)


# 0.1.2 · canarios: canaries.json lo escriben el barrido (check), `plant` y el hilo del eco (canaryecho.sync); con un
# mismo cerrojo, una vuelta no pisa lo que añadió la otra (un cebo de eco plantado y olvidado en el registro)
LOCK = "canary_echo"


def plant(locations: list[str]) -> list[dict]:
    with config.locked(LOCK):
        planted = _plant_local(locations)
    _plan_echo(locations)
    return planted


def _plant_local(locations: list[str]) -> list[dict]:
    stateseal.ensure("canaries.json")    # sin poder apuntarlos, no se pone ninguno
    st = _load()
    planted = st.get("canaries", [])
    known = {c["path"] for c in planted}
    for i, loc in enumerate(locations):
        d = Path(loc)
        name = DECOY_NAMES[(len(planted) + i) % len(DECOY_NAMES)]
        p = d / name
        if str(p) in known:
            continue
        token = secrets.token_hex(20)
        content = _decoy_content(name, token)
        rec = _write_local(str(d), name, content)
        if rec is None:
            continue
        planted.append({"path": str(p), "token": token,
                        "sha256": hashlib.sha256(content.encode()).hexdigest(),
                        "planted_at": _now(), **rec})
        known.add(str(p))
    st["canaries"] = planted
    _save(st)
    stateseal.now()
    from arx.modules import sensors

    try:   # revisión de la pista, H18: sin poder poner la regla de auditd, los cebos quedan igual (el atime mira)
        sensors.ensure_audit_rules([c["path"] for c in planted])
    except Exception:  # noqa: BLE001
        pass
    return planted


def _write_local(home: str, name: str, content: str) -> dict | None:
    """Comprobación de ffd96fb (Y3): el señuelo local, como el de eco (canaryecho.write_decoy): el hogar abierto sin
    seguir el enlace de nadie (safepath) y el fichero creado sobre ese descriptor, sin seguir enlaces ni pisar nada. Un
    hogar que es un enlace de su dueño a /etc no deja a root escribir allí. El registro de stat, o None."""
    from arx.modules import safepath
    hfd = safepath.open_dir(os.path.abspath(home))
    if hfd is None:
        return None
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK | safepath.NOFOLLOW, 0o600,
                     dir_fd=hfd)
        try:
            with safepath.or_gone(hfd, name):
                config.write_all(fd, content.encode())
            st = os.fstat(fd)
        finally:
            os.close(fd)
    except OSError:
        return None
    finally:
        os.close(hfd)
    return {"inode": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns,
            "atime_ns": st.st_atime_ns, "ctime_ns": st.st_ctime_ns}


def _plan_echo(locations: list[str]) -> None:
    """0.1.2 · canarios (idea A): un cebo con eco externo por sitio, pendiente hasta que el Worker confirme su registro;
    lo escribe `arx canaries plant` en el acto si hay canal, o el guardián en su vuelta (canaryecho.sync). Sin canal o
    sin zona, los señuelos locales quedan plantados igual."""
    from arx.modules import canaryecho
    if not canaryecho.settings(config.load_config())["enabled"]:
        return
    try:
        canaryecho.plan(locations)
    except Exception:  # noqa: BLE001 - el eco suma; sin él, los señuelos locales quedan plantados igual
        pass


def _note_local(c: dict, what: str, at_ns: int | None = None, by: str | None = None, user: str | None = None,
                sweep: bool = False, ses: str | None = None, origin: str | None = None) -> bool:
    """Lo que se vio en local de un cebo con eco (las 5 últimas): la historia del eco lo cita, y así la detección local
    y la externa se refuerzan en vez de avisar dos veces por lo mismo."""
    if not isinstance(c.get("echo"), dict):
        return False
    local = [e for e in c.get("local") or [] if isinstance(e, dict)]
    if what == "gone" and local and local[-1].get("what") == "gone":
        return False
    at = int((at_ns / 1e9) if at_ns else datetime.now(timezone.utc).timestamp())
    same = [e for e in local if e.get("what") == what and abs(int(e.get("at") or 0) - at) <= 1]
    extra = {**({"user": user} if user else {}), **({"sweep": True} if sweep else {}), **({"ses": ses} if ses else {}),
             **({"origin": origin} if origin else {})}
    if same:   # lo mismo visto otra vez (otro barrido, o auditd y el atime de la misma lectura): se completa, no se repite
        if by and not same[-1].get("by"):
            same[-1].update({"by": by, **extra})
            return True
        return False
    c["local"] = (local + [{"what": what, "at": at, **({"by": by} if by else {}), **extra}])[-5:]
    return True


_AUDIT_TS = re.compile(r"msg=audit\(([\d.]+):")


# Revisión de la pista (H13): qué hizo cada llamada que vio auditd sobre un cebo, por su número de llamada al sistema
# (x86_64 y aarch64; ausearch no siempre está) y, en un open, por sus banderas: leer no es escribir ni tocar atributos.
_SYSCALLS = {
    "c000003e": {2: ("open", 1), 257: ("open", 2), 437: ("open", None), 85: ("write", None), 76: ("write", None),
                 77: ("write", None), 87: ("gone", None), 263: ("gone", None), 82: ("gone", None), 264: ("gone", None),
                 316: ("gone", None), 90: ("attr", None), 91: ("attr", None), 268: ("attr", None), 92: ("attr", None),
                 93: ("attr", None), 94: ("attr", None), 260: ("attr", None), 188: ("attr", None), 189: ("attr", None),
                 190: ("attr", None), 280: ("attr", None), 235: ("attr", None), 132: ("attr", None),
                 261: ("attr", None)},
    "c00000b7": {56: ("open", 2), 437: ("open", None), 45: ("write", None), 46: ("write", None), 35: ("gone", None),
                 38: ("gone", None), 276: ("gone", None), 52: ("attr", None), 53: ("attr", None), 54: ("attr", None),
                 55: ("attr", None), 5: ("attr", None), 6: ("attr", None), 7: ("attr", None), 88: ("attr", None)},
}
_OP_WHAT = {"read": "read", "write": "modified", "gone": "gone", "attr": "touched"}
# programas de respaldo: su lectura de un cebo es parte de copiar el disco, no de buscar credenciales (decisión 5)
_BACKUP_EXES = {"rsync", "borg", "restic", "tar", "duplicity", "rclone", "bacula-fd", "amandad", "rdiff-backup",
                "duplicati", "kopia", "bareos-fd", "zfs", "btrfs", "dump", "cpio", "pax", "rsnapshot"}
SWEEP_N, SWEEP_S = 3, 60   # un lector que abre ≥ 3 cebos en < 60 s está barriendo el disco (grep, respaldo)


def audit_fields(ev: list[str]) -> dict | None:
    """Lo que importa de un evento de auditd: hora, pid, cuentas, programa, nombres absolutos y qué se hizo."""
    from arx.modules import sensors
    sc, cwd, names, ts = {}, "/", [], None
    for line in ev:
        m = _AUDIT_TS.search(line)
        if m and ts is None:
            ts = float(m.group(1))
        fields = {k: sensors._audit_value(k, v) for k, v in sensors._AUDIT_FIELD.findall(line)}
        if line.startswith("type=SYSCALL"):
            sc = fields
        elif line.startswith("type=CWD"):
            cwd = fields.get("cwd") or "/"
        elif line.startswith("type=PATH") and fields.get("name") and fields.get("nametype") != "PARENT":
            n = fields["name"]
            names.append(n if n.startswith("/") else os.path.normpath(os.path.join(cwd, n)))
    if ts is None or not sc:
        return None
    op = "read"
    try:
        kind, flags_arg = _SYSCALLS.get(sc.get("arch", ""), {}).get(int(sc.get("syscall", "-1")), ("read", None))
        if kind == "open":
            flags = int(sc.get(f"a{flags_arg}", "0"), 16) if flags_arg is not None else 0
            op = "write" if flags & 3 or flags & 0o1000 else "read"   # O_WRONLY/O_RDWR o O_TRUNC
        else:
            op = kind
    except ValueError:
        op = "read"
    auid = sc.get("auid") if sc.get("auid") not in (None, "", "4294967295", "-1") else None
    ses = sc.get("ses") if sc.get("ses") not in (None, "", "4294967295", "-1") else None
    return {"ts": ts, "pid": sc.get("pid"), "ppid": sc.get("ppid"), "uid": sc.get("uid"), "auid": auid, "ses": ses, "exe": sc.get("exe"),
            "comm": sc.get("comm"), "success": sc.get("success"), "names": names, "op": op}


def _session_origin(auid, ses) -> str | None:
    """T3: el origen (IP) de la sesión SSH de auditoría `ses` de la cuenta `auid`, por logind y su sshd verificado. None
    si no se puede ligar (la sesión ya no está, no es SSH, o no es de esa cuenta)."""
    from arx.modules import response, selfnet
    try:
        uid, sid = int(auid), int(ses)
        for sess in response.logind_sessions(uid):
            if sess.get("audit") == sid and sess.get("remote") and sess.get("service") == "sshd" \
                    and selfnet.canon(sess.get("remote_host")) and response._verified_sshd(sess.get("leader")):
                return selfnet.canon(sess["remote_host"])
    except Exception:  # noqa: BLE001 - sin poder ligarla, la lectura queda como evidencia, nunca como clase grave
        return None
    return None


def own_event(a: dict) -> bool:
    """H13 y X1 (verificación final): lo que hace el propio Arx no es un acceso de nadie. Arx no se reconoce por su
    nombre (cualquier root se llama «arx» con prctl o un enlace): solo el pid del guardián, o el de una CLI que se hizo
    cargo sin él, en su ventana y para lo de antes de que el guardián arrancara (canaryops). Y el proceso que lee
    ficheros por él (fsworker): un hijo suyo con su mismo intérprete."""
    from arx.modules import canaryops
    return canaryops.own(a.get("pid"), a.get("ts")) or \
        (a.get("exe") == os.path.realpath(sys.executable or "/") and canaryops.own(a.get("ppid"), a.get("ts")))


def who_of(a: dict) -> str:
    return _account(a.get("auid") or a.get("uid")) + (f" ({a['exe']})" if a.get("exe") else "")


def note_audit(events: list[list[str]]) -> None:
    """0.1.2 · canarios: auditd (regla arx_canary) dice QUIÉN tocó un cebo con eco y QUÉ hizo (leer, escribir, borrar,
    cambiar atributos: H13): la cuenta con la que se entró (auid, sobrevive a sudo) y el programa. Va a lo visto en local
    de ese cebo y la historia del eco lo cita. Un lector que abre ≥ 3 cebos en < 60 s, o un programa de respaldo, se
    marca como barrido: no se atribuye a una cuenta (decisión 5)."""
    parsed = [a for a in (audit_fields(ev) for ev in events) if a and not own_event(a)]
    if not parsed:
        return
    with config.locked(LOCK):
        st = _load()
        by_path = {c["path"]: c for c in st.get("canaries", []) if isinstance(c, dict) and isinstance(c.get("echo"), dict)
                   and c.get("path")}
        if not by_path:
            return
        opened: dict[str, list[float]] = {}
        for a in parsed:
            if any(n in by_path for n in a["names"]):
                opened.setdefault(str(a.get("pid")), []).append(a["ts"])
        dirty = False
        for a in parsed:
            if a.get("success") == "no":
                continue
            times = sorted(opened.get(str(a.get("pid")), []))
            sweep = any(times[i + SWEEP_N - 1] - times[i] < SWEEP_S for i in range(len(times) - SWEEP_N + 1)) or \
                os.path.basename(str(a.get("exe") or "")) in _BACKUP_EXES
            # T3: la cuenta se atribuye SOLO con una sesión de entrada (auid y ses de auditd), nunca por el uid de un
            # demonio; y la sesión se liga a su origen SSH si se puede (eso hace grave la señal en intrusion.py)
            user = _account(a["auid"]) if a.get("auid") and a.get("ses") else None
            origin = _session_origin(a["auid"], a["ses"]) if user else None
            for name in a["names"]:
                c = by_path.get(name)
                if c is not None:
                    dirty = _note_local(c, _OP_WHAT[a["op"]], int(a["ts"] * 1e9), by=who_of(a), user=user,
                                        sweep=sweep, ses=a.get("ses") if user else None, origin=origin) or dirty
        if dirty:
            _save(st)


def _account(uid) -> str:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, TypeError, ValueError):
        return f"uid {uid}" if uid not in (None, "") else "?"


def _finding(sev: str, detail: str, why: str, path: str, seed: str, c: dict | None = None) -> dict:
    """`seed`: semilla histórica de la huella; no es texto y no cambia con el idioma. X4: de un cebo de eco, ni su ruta
    ni su semilla con ruta: su id (el inicio de su pubid), que `arx canaries list` relaciona con el fichero."""
    e = (c or {}).get("echo")
    if isinstance(e, dict):
        cid = str(e.get("pubid") or "")[:16]
        return {"sev": sev, "kind": "canary", "detail": detail, "why": why, "target": {"canary": cid},
                "fp_key": f"canary|{seed.replace(path, cid) if path else seed}"}
    return {"sev": sev, "kind": "canary", "detail": detail, "why": why, "target": {"path": path},
            "fp_key": f"canary|{seed}"}


def _name(c: dict) -> str:
    """Cómo se nombra un señuelo en un aviso: su ruta; un cebo de eco, su id y su tipo (X4)."""
    if isinstance(c.get("echo"), dict):
        from arx.modules import canaryecho
        return canaryecho.label(c["echo"])
    return c["path"]


def _read_finding(c: dict, cur: dict) -> dict:
    when = datetime.fromtimestamp(cur["atime_ns"] / 1e9, timezone.utc).strftime("%Y-%m-%d %H:%M")
    return _finding("high", tr("canary READ: {path} ({when} UTC)", path=_name(c), when=when),
                    tr("someone opened a honeytoken (possible credential "
                       "hunting). Note: a backup that reads the whole disk "
                       "triggers it too."),
                    c["path"], f"señuelo LEÍDO: {c['path']} ({when} UTC)", c)


def check(persist: bool = True) -> list[dict]:
    """Los hallazgos de los señuelos. `persist=False` (lo que pide la CLI): mira sin apuntar nada, para que su vistazo
    no se coma la lectura que el barrido del guardián tiene que avisar."""
    with config.locked(LOCK):
        findings = _check_local(persist)
    try:   # 0.1.2 · canarios: los ecos externos que llegaron por el canal (canaryecho.sync), con su historia
        from arx.modules import canaryecho
        findings += canaryecho.findings()
    except Exception as _err:  # noqa: BLE001 - un estado del eco ilegible no deja sin los hallazgos locales
        vitals.swallowed("canaries.check", _err)
    return findings


def _check_local(persist: bool = True) -> list[dict]:
    findings: list[dict] = []
    st = _load()
    dirty = False
    for c in st.get("canaries", []):
        if c.get("locked") or not c.get("path"):
            continue   # B4: un cebo de eco cuya llave ya no está (lo avisa canary_echo_key): no se puede mirar
        p = Path(c["path"])
        try:
            cur = _stat_record(p)
        except FileNotFoundError:
            findings.append(_finding("high", tr("canary GONE: {path}", path=_name(c)),
                                     tr("a deleted honeytoken points to tampering or an intruder's "
                                        "cleanup"),
                                     c["path"], f"señuelo DESAPARECIDO: {c['path']}", c))
            dirty = _note_local(c, "gone") or dirty
            continue
        except OSError:
            continue
        if "size" not in c:  # señuelo plantado por una versión antigua: solo hash de contenido
            try:
                if hashlib.sha256(p.read_bytes()).hexdigest() != c["sha256"]:
                    findings.append(_finding("high", tr("canary MODIFIED: {path}", path=_name(c)),
                                             tr("nobody legitimate edits a honeytoken → attacker "
                                                "access"),
                                             c["path"], f"señuelo MODIFICADO: {c['path']}", c))
            except OSError:
                pass
            continue
        read_before = int(c.get("atime_ns") or 0)  # antes de que la verificación de Arx pueda absorber su lectura
        if cur["inode"] != c["inode"]:
            findings.append(_finding("med", tr("canary RECREATED: {path}", path=_name(c)),
                                     tr("the bait file was replaced (different inode)"), c["path"],
                                     f"señuelo RECREADO: {c['path']}", c))
            dirty = _note_local(c, "modified", cur["ctime_ns"]) or dirty
        elif cur["size"] != c["size"] or cur["mtime_ns"] != c["mtime_ns"] or (
                "ctime_ns" in c and cur["ctime_ns"] != c["ctime_ns"] and not _same_content(p, c)):
            # el ctime no se devuelve: quien reescribe con el mismo tamaño y `touch -d` el mtime también se ve
            findings.append(_finding("high", tr("canary MODIFIED: {path}", path=_name(c)),
                                     tr("nobody legitimate edits a honeytoken → attacker access"), c["path"],
                                     f"señuelo MODIFICADO: {c['path']}", c))
            dirty = _note_local(c, "modified", cur["mtime_ns"]) or dirty
        elif "ctime_ns" in c and cur["ctime_ns"] != c["ctime_ns"]:
            # mismo contenido, otros metadatos: permisos o fechas tocados (un `touch -a` que borra la huella de una
            # lectura también cambia el ctime). Un respaldo que conserva las fechas hace lo mismo
            findings.append(_finding("med", tr("canary TOUCHED: {path}", path=_name(c)),
                                     tr("its permissions or times were changed (resetting the access time hides a "
                                        "read). A backup that preserves times does this too."), c["path"],
                                     f"señuelo TOCADO: {c['path']}", c))
            if cur["atime_ns"] > read_before:  # leído Y tocado (un `cat` y luego un `chmod`): la lectura cuenta
                findings.append(_read_finding(c, cur))
                _note_local(c, "read", cur["atime_ns"])
            _note_local(c, "touched", cur["ctime_ns"])
            c["ctime_ns"], c["atime_ns"] = cur["ctime_ns"], max(c["atime_ns"], cur["atime_ns"])
            dirty = True
        elif cur["atime_ns"] > c["atime_ns"]:
            findings.append(_read_finding(c, cur))
            _note_local(c, "read", cur["atime_ns"])
            c["atime_ns"] = cur["atime_ns"]  # la próxima lectura será un hallazgo distinto
            dirty = True
        if "ctime_ns" not in c and cur["inode"] == c["inode"] and _same_content(p, c):
            c["ctime_ns"] = cur["ctime_ns"]  # plantado por una versión sin ctime: se adopta, con el contenido probado
            dirty = True
    if dirty and persist:
        _save(st)
    return findings


def run(action: str, locations: list[str] | None = None, new_key: bool = False, zone: str | None = None) -> int:
    """`arx canaries …`: al guardián si corre (X1: lo que toca los cebos y su llave lo hace él); si no, aquí, en una
    ventana propia."""
    from arx.modules import canaryops
    args = {"locations": list(locations or []), "new_key": bool(new_key), "zone": zone}
    rc, lines = canaryops.run(action, args, lambda: run_op(action, args["locations"], args["new_key"], zone=zone))
    for line in lines:
        print(line)
    return rc


def fired() -> int:
    """Cuántos señuelos avisan ahora (`arx status`): lo mira el guardián (X1); sin él, la CLI en su ventana."""
    from arx.modules import canaryops
    rc, lines = canaryops.run("count", {}, lambda: run_op("count", persist=False))
    try:
        return int(lines[0]) if rc == 0 and lines else 0
    except ValueError:
        return 0


def serve_op(op: str, args: dict) -> tuple[int, list[str]]:
    """Lo que el guardián hace por la CLI (canaryops.serve)."""
    if op == "baits":
        from arx.modules import ransomcanary
        return ransomcanary.serve_op(bool(args.get("on")))
    locs = [str(x) for x in args.get("locations") or [] if isinstance(x, str)][:256]
    zone = args.get("zone") if isinstance(args.get("zone"), str) else None
    return run_op(op, locs, bool(args.get("new_key")), persist=False, zone=zone)


def run_op(action: str, locations: list[str] | None = None, new_key: bool = False,
           persist: bool = True, zone: str | None = None) -> tuple[int, list[str]]:
    from arx.modules import canaryecho
    out: list[str] = []
    if action == "own-zone":   # B67: comprobar el nombre propio (con `zone`, uno que aún no se ha guardado)
        from arx.modules import ownecho
        if zone is not None and not canaryecho.valid_zone(zone):
            return 1, [tr("Not a domain name: {v}", v=zone)]
        return ownecho.run_check(zone)
    if action == "plant":
        locs = locations or default_locations()
        if not locs:
            return 1, [tr("No valid places to plant. Use: arx canaries plant --in <DIR>")]
        plant(locs)
        echo = canaryecho.sync_now() if canaryecho.settings(config.load_config())["enabled"] else None
        planted = _load().get("canaries", [])
        out.append(tr("✓ {n} active canary(ies):", n=len(planted)))
        out += ["    " + _listed(c) for c in planted]
        waiting = len(canaryecho.load().get("pending") or [])
        if echo is not None and waiting:
            out.append(tr("  {n} bait(s) with external echo wait for the echo channel; the guard plants them when it "
                          "confirms their registration", n=waiting))
        return 0, out
    if action == "list":
        cs = _load().get("canaries", [])
        out.append(tr("▸ {n} canary(ies):", n=len(cs)))
        for c in cs:
            out.append(tr("   {path}  (planted {v})", path=_listed(c), v=str(c.get('planted_at') or '?')[:10])
                       + (tr("  · external echo") if isinstance(c.get("echo"), dict) else ""))
        return 0, out
    if action == "echo":   # 0.1.2 · canarios: una vuelta ahora (registrar, plantar lo confirmado, recoger ecos)
        r = canaryecho.sync_now()
        out += canaryecho.status_lines()
        out += ["  · " + str(why) for why in r.get("why") or []]
        return 0, out
    if action == "rotate":
        r = canaryecho.rotate(new_key=bool(new_key))
        canaryecho.sync_now()
        out.append(tr("✓ {n} echo bait(s) rotated ({k} left as they were: changed or missing)", n=r["rotated"],
                      k=r["kept"]))
        if new_key and not r.get("new_key"):   # X5: dicho, no callado (y el barrido lo avisa: canary_echo_key)
            out.append(tr("  ⚠ no new key could be sealed: the baits were rotated with the key they had"))
        return 0, out
    if action == "count":
        return 0, [str(len(check(persist)))]
    if action == "check":
        f = check(persist)
        if not f:
            return 0, _intact_lines(_load().get("canaries", []))
        return 0, [f"  [{x['sev']}] {x['detail']}" for x in f]
    return 1, out


def _intact_lines(cs: list) -> list[str]:
    """Sin hallazgos: «intactos» solo de los que se miraron aquí. Un cebo de eco sin su llave en este servidor no se
    mira; uno cuyo registro esta orden no abre (fuera de su ventana) lo mira el guardián."""
    looked = [c for c in cs if isinstance(c, dict) and c.get("path") and not c.get("locked")]
    keyless = [c for c in cs if isinstance(c, dict) and c.get("locked")]
    guard = len(cs) - len(looked) - len(keyless)
    if not cs:
        return [tr("No canaries planted: nothing to check (arx canaries plant)")]
    out = [tr("✓ All canaries intact.") if len(looked) == len(cs) else
           tr("✓ {k} of {n} canaries intact.", k=len(looked), n=len(cs)) if looked else
           tr("No canary could be checked by this command.")]
    if guard:
        out.append(tr("  {n} echo bait(s): this command does not open their records; the guard checks them in its "
                      "sweep (arx canaries echo)", n=guard))
    if keyless:
        out.append(tr("  ⚠ {n} echo bait(s) cannot be checked: their key is not on this server", n=len(keyless)))
    return out


def _listed(c: dict) -> str:
    """La línea de un señuelo en `list`: su ruta; un cebo de eco, con su id (el de sus avisos). Sin poder abrirlo (sin
    su llave), solo su id."""
    if isinstance(c.get("echo"), dict):
        from arx.modules import canaryecho
        return f"{c.get('path') or '?'}  [{canaryecho.label(c['echo'])}]"
    return c["path"]
