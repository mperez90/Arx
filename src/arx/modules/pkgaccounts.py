"""Arx · las cuentas de sistema que un paquete firmado crea al instalarse y borra al purgarse (0.1.3).

`pkgtx` prueba QUIÉN escribió /etc/passwd, group, shadow y gshadow (la herramienta de cuentas que lanzó el script de un
paquete firmado, dentro de su transacción). Aquí se prueba QUÉ quedó escrito, contra cómo estaban las cuentas antes de la
transacción: solo cuentas y grupos nuevos, de sistema, con la contraseña bloqueada y sin grupos que den poder; y sin
intérprete de entrada o, si el paquete se lo pone (postgresql), sin nada con que usarlo: ni llaves ni reglas de sudo o doas. Si algo no cuadra, nada se da por explicado y todo avisa como siempre.

La referencia avanza en los ratos sin transacción de paquetes; guarda las marcas de `doors` (nunca una contraseña ni su
resumen)."""
from __future__ import annotations

import hashlib
import os
import re
import time

from arx import config
from arx.textio import textlines

FILES = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/subuid", "/etc/subgid")
QUIET_S = 60.0        # tras la última acción de paquete, lo que tarda auditd en contarlo todo
LATE_S = 15.0         # y lo que puede tardar en contar lo último después de cerrar
KEEP_S = 3600.0       # lo que se recuerda de una cuenta explicada (su resumen sale antes)
MAX_MADE = 64
_NO_LOGIN = frozenset({"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false", "/usr/bin/false"})
_SHELLS = frozenset(d + s for d in ("/bin/", "/usr/bin/") for s in ("bash", "sh", "dash"))
_state: dict = {"data": None}


def _path():
    return config.state_dir() / "pkg-accounts.json"


def _load() -> dict:
    if _state["data"] is None:
        d = config.read_json(_path(), {})
        _state["data"] = d if isinstance(d, dict) else {}
    return _state["data"]


def _save() -> None:
    config.write_json(_path(), _load(), soft=True)


def clear() -> None:
    _state["data"] = None


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def _signature() -> list:
    out = []
    for p in FILES:
        try:
            st = os.lstat(p)
            out.append([st.st_ino, st.st_mtime_ns, st.st_size])
        except OSError:
            out.append(None)
    return out


def _records(text: str) -> dict[str, list[str]] | None:
    """{nombre: campos}; None si un nombre se repite o una línea no se entiende: entonces no se puede comparar."""
    out: dict[str, list[str]] = {}
    for line in textlines(text):
        if not line.strip():
            continue
        f = line.split(":")
        if len(f) < 3 or not f[0] or f[0] in out:
            return None
        out[f[0]] = f
    return out


def snapshot() -> dict | None:
    """Las cuentas de ahora, comparables. None si no se pueden leer enteras."""
    from arx.modules import doors
    try:
        texts = {p: _read(p) for p in FILES}
    except OSError:
        return None
    passwd, group = _records(texts["/etc/passwd"]), _records(texts["/etc/group"])
    shadow, gshadow = _records(texts["/etc/shadow"]), _records(texts["/etc/gshadow"])
    if not passwd or not group or not shadow or gshadow is None or any(len(f) != 7 for f in passwd.values()) \
            or any(len(f) != 4 for f in group.values()):
        return None
    return {"passwd": passwd, "group": group, "marks": doors.shadow_marks(),
            "locked": sorted(n for n, f in shadow.items() if f[1][:1] in ("!", "*")),
            # del grupo: bloqueado o no y, si no, solo un resumen con el que notar que cambió; y sus administradores
            "gshadow": {n: ["!" if f[1][:1] in ("!", "*") else
                            hashlib.sha256(f[1].encode("utf-8", "surrogateescape")).hexdigest(), f[2]]
                        for n, f in gshadow.items()},
            "sub": {p: textlines(texts[p]) for p in ("/etc/subuid", "/etc/subgid")}}


def _uid_min() -> int:
    m = re.search(r"^\s*UID_MIN\s+(\d+)", _read("/etc/login.defs"), re.M)
    return min(int(m.group(1)), 1000) if m else 1000


def _power_groups() -> set[str]:
    from arx.modules import admins, users
    return set(users.POWER_GROUPS) | set(admins.ADMIN_GROUPS) | set(admins.pam_wheel_groups())


def shell_of(line: str) -> str:
    """El intérprete con el que esa cuenta podría entrar; vacío si no tiene."""
    shell = line.rpartition(":")[2].strip()
    return "" if shell in _NO_LOGIN else shell


def bare(name: str, line: str) -> bool:
    """¿Sigue esa cuenta como la dejó el paquete, sin contraseña, llaves ni privilegios con que usar su intérprete?"""
    now = snapshot()
    return bool(now) and ":".join(now["passwd"].get(name, [])) == line and name in now["locked"] and \
        _bare(now["passwd"][name], now["group"], _power_groups())


def _bare(f: list[str], groups: dict[str, list[str]], power: set[str]) -> bool:
    """Una cuenta con intérprete, sin nada con que usarlo desde fuera ni con que mandar desde dentro. Lo que no se pueda
    saber entero, no vale."""
    from arx.modules import users
    try:
        acc = {"name": f[0], "uid": int(f[2]), "home": f[5]}
        mine = {n: g for n, g in groups.items() if g[2] == f[3] or f[0] in g[3].split(",")}
        if acc["uid"] == 0 or set(mine) & power:
            return False
        sshd = users.sshd_settings()
        if users._key_command(sshd):
            return False   # las llaves las da un programa: no se sabe cuáles
        for path in users.key_files(acc, sshd):
            if os.path.islink(path) or os.path.lexists(path) and os.path.getsize(path):
                return False
        scope = users.sudo_scope()
        if scope is None or scope["unknown"] or scope["everyone"]:
            return False
        return not users._named(acc, sorted(mine), {int(g[2]) for g in mine.values()}, scope) and \
            not users._doas_paths(f[0], sorted(mine), "")
    except Exception:  # noqa: BLE001 - sin poder saberlo, avisa como siempre
        return False


def delta(before: dict, now: dict, uid_min: int = 1000, power: set[str] | None = None) -> dict[str, str] | None:
    """{cuenta nueva: su línea} si entre las dos fotos SOLO hay cuentas y grupos de sistema nuevos, sin nada con
    que entrar y sin poder; None si hay cualquier otra cosa (algo quitado, algo cambiado, una cuenta con intérprete…)."""
    power = _power_groups() if power is None else power
    old, new = before["passwd"], now["passwd"]
    if any(new.get(n) != f for n, f in old.items()):
        return None
    made = {n: f for n, f in new.items() if n not in old}
    old_g, new_g = before["group"], now["group"]
    uids = {f[2] for f in old.values()}
    gids = {f[2] for f in old_g.values()}
    strong = {f[2] for n, f in new_g.items() if n in power} | {"0"}
    known = {f[2] for f in new_g.values()}
    for f in made.values():
        uid, gid, shell = f[2], f[3], f[6].strip()
        if not uid.isascii() or not uid.isdigit() or not 0 < int(uid) < uid_min or str(int(uid)) != uid or uid in uids:
            return None
        if gid not in known or gid in strong or f[0] not in now["locked"] or f[1] != "x":
            return None
        if shell not in _NO_LOGIN and not (shell in _SHELLS and _bare(f, new_g, power)):
            return None
        uids.add(uid)
    for n, f in new_g.items():
        members = {m for m in f[3].split(",") if m}
        was = old_g.get(n)
        if was is None:
            if n in power or not f[2].isascii() or not f[2].isdigit() or str(int(f[2])) != f[2] or f[2] in gids \
                    or f[2] == "0" or f[1] not in ("x", "!", "*") or members - set(made):
                return None
            gids.add(f[2])
            continue
        had = {m for m in was[3].split(",") if m}
        if f[:3] != was[:3] or had - members or members - had - set(made) or (members != had and n in power):
            return None
    if any(n not in new_g for n in old_g):
        return None
    for n, (lock, bosses) in now["gshadow"].items():
        if [lock, bosses] != before["gshadow"].get(n, ["!", ""]):
            return None
    marks, had_marks = now["marks"], before["marks"]
    if not had_marks or any(marks.get(n) != m for n, m in had_marks.items()):   # la contraseña de quien ya estaba
        return None
    if set(before["locked"]) - set(now["locked"]) or set(now["locked"]) - set(before["locked"]) - set(made):
        return None
    for p, lines in now["sub"].items():
        rest = list(lines)
        for line in before["sub"].get(p, []):
            if line not in rest:
                return None
            rest.remove(line)
        if any(line.split(":")[0] not in made for line in rest if line.strip()):
            return None
    return {n: ":".join(f) for n, f in made.items()}


def without(before: dict, now: dict, uid_min: int = 1000, power: set[str] | None = None) -> tuple[dict, dict] | None:
    """({cuenta que ya no está: su línea}, la foto de antes sin ellas). Solo cuentas y grupos de sistema, bloqueados y
    sin poder; None si falta cualquier otra cosa. Lo demás que haya cambiado lo dice `delta` contra esa foto."""
    power = _power_groups() if power is None else power
    lost = {n: f for n, f in before["passwd"].items() if n not in now["passwd"]}
    groups = {n: f for n, f in before["group"].items() if n not in now["group"]}
    if not lost and not groups:
        return {}, before
    strong = {f[2] for n, f in before["group"].items() if n in power} | {"0"}
    for n, f in lost.items():
        if not f[2].isascii() or not f[2].isdigit() or not 0 < int(f[2]) < uid_min or f[3] in strong or \
                n not in before["locked"] or n in now["marks"] or n in now["locked"] or \
                any(n in g[3].split(",") for name, g in before["group"].items() if name in power):
            return None
    for n, f in groups.items():
        if n in power or not f[2].isascii() or not f[2].isdigit() or not 0 < int(f[2]) < uid_min or \
                {m for m in f[3].split(",") if m} - set(lost) or any(u[3] == f[2] for u in now["passwd"].values()):
            return None

    def stay(names: str) -> str:
        return ",".join(m for m in names.split(",") if m not in lost)
    return {n: ":".join(f) for n, f in lost.items()}, {
        **before, "passwd": {n: f for n, f in before["passwd"].items() if n not in lost},
        "group": {n: [*f[:3], stay(f[3])] for n, f in before["group"].items() if n not in groups},
        "gshadow": {n: v for n, v in before["gshadow"].items() if n not in groups},
        "marks": {n: m for n, m in (before["marks"] or {}).items() if n not in lost},
        "locked": [n for n in before["locked"] if n not in lost],
        "sub": {p: [x for x in lines if x.split(":")[0] not in lost] for p, lines in before["sub"].items()}}


def _change() -> tuple[dict[str, str], dict[str, str]] | None:
    """(cuentas nuevas, cuentas que ya no están) si no hay nada más ni nada que no cuadre; si no, None."""
    ref = _load().get("ref")
    if not isinstance(ref, dict):
        return None
    now, uid_min, power = snapshot(), _uid_min(), _power_groups()
    left = without(ref, now, uid_min, power) if now else None
    new = delta(left[1], now, uid_min, power) if left else None
    return None if new is None else (new, left[0])


def touches(ev: list[str]) -> bool:
    """¿Este evento de auditd escribió alguno de los ficheros de cuentas?"""
    from arx.modules import pkgtx
    f = pkgtx.facts(ev)
    if not f:
        return any("/etc/" + n in line for line in ev for n in ("passwd", "group", "shadow", "gshadow"))
    return any(pkgtx._ACCOUNT_FILE.match(str(p.get("name") or "")) for p in f["paths"])


def taint() -> None:
    """Alguien más escribió las cuentas mientras tanto: lo nuevo, o lo que falte, sin explicar no será del paquete."""
    d = _load()
    ref, now = d.get("ref"), snapshot()
    if not isinstance(ref, dict) or not now:
        return
    fresh = {n for n in now["passwd"] if n not in ref["passwd"]} - set(d.get("made") or {})
    fresh |= {n for n in ref["passwd"] if n not in now["passwd"]} - set(d.get("gone") or {})
    if fresh - set(d.get("foreign") or ()):
        d["foreign"] = sorted(fresh | set(d.get("foreign") or ()))
        _save()


def open_story(who) -> bool:
    """¿Alguna de estas cuentas (uid o nombre) tiene una historia de ataque abierta? Sin saber quién fue, basta con que
    la tenga cualquiera."""
    from arx.modules import intrusion
    names = set()
    for w in who:
        name = intrusion._name_of_uid(w) if str(w).isdigit() and str(w) != "4294967295" else \
            (None if str(w) in ("4294967295", "None", "", "unset") else str(w))
        names.add(name)
    actors = intrusion.load()["actors"]
    now = time.time()

    def live(a: dict) -> bool:
        if a.get("contained_at"):
            return True
        for sg in a.get("signals") or []:
            when = intrusion._when(sg.get("at")) if isinstance(sg, dict) else None
            if when is not None and now - when.timestamp() < intrusion.WINDOW_S and sg.get("cls") != intrusion.ACCESS:
                return True
        return False
    unknown = not names or None in names
    return any(live(a) for user, a in actors.items() if isinstance(a, dict) and (unknown or user in names))


def adopt(packages: list[str], auids: list[str], quits: bool = False) -> bool:
    """¿Lo que quedó en las cuentas es solo lo que un paquete crea al instalarse o, si `quits`, borra al quitarse? Si lo
    es, se apunta de qué paquetes."""
    try:
        d = _load()
        change = _change()
        if change is None:
            return False
        new, lost = change
        made, gone = d.setdefault("made", {}), d.setdefault("gone", {})
        if gone and not quits:   # la que se quitó hace un momento y vuelve igual que en la referencia
            have = _records(_read("/etc/passwd")) or {}
            new = {**{n: m["line"] for n, m in gone.items() if ":".join(have.get(n, ())) == m["line"]}, **new}
        if lost and not quits or (set(new) | set(lost)) & set(d.get("foreign") or ()) or open_story(auids):
            return False
        if quits:   # (y la que nació y se fue antes de que la referencia llegara a tenerla)
            have = _records(_read("/etc/passwd")) or {}
            lost = {**({n: m["line"] for n, m in made.items() if n not in have} if have else {}), **lost}
        for name, line in lost.items():
            if (gone.get(name) or {}).get("line") != line:
                gone[name] = {"line": line, "at": time.time(), "packages": packages, "auids": auids}
            made.pop(name, None)   # si vuelve, nace en otra instalación
        for name, line in new.items():
            if (made.get(name) or {}).get("line") != line:
                made[name] = {"line": line, "at": time.time(), "packages": packages, "auids": auids}
            gone.pop(name, None)
        for name in sorted(made, key=lambda n: made[n]["at"])[:-MAX_MADE]:
            del made[name]
        for name in sorted(gone, key=lambda n: gone[n]["at"])[:-MAX_MADE]:
            del gone[name]
        _save()
        return True
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, se avisa como siempre
        from arx.modules import vitals
        vitals.swallowed("pkgaccounts.adopt", _err)
        return False


def made() -> dict[str, dict]:
    """Las cuentas explicadas: {nombre: {line, at, packages, auids}}."""
    return dict(_load().get("made") or {})


def gone() -> dict[str, dict]:
    """Las que borró el guion de su paquete al quitarlo, igual."""
    return dict(_load().get("gone") or {})


def waiting() -> bool:
    """¿Hay cuentas nuevas (o que ya no están), todas correctas, cuya escritura aún espera el cierre de la transacción?"""
    from arx.modules import pkgtx
    pkgtx._load_deferred()
    now = time.time()   # (auditd cuenta lo último en el barrido siguiente al cierre)
    if not pkgtx.open_now(now) and not any(touches(e["records"]) for e in pkgtx._deferred) and \
            not any(w.get("t1") is not None and 0 <= now - w["t1"] < LATE_S for ws in pkgtx.windows().values() for w in ws):
        return False
    change = _change()
    names = set(change[0]) | set(change[1]) if change else set()
    return bool(names) and not names & set(_load().get("foreign") or ())


def advance() -> None:
    """La referencia pasa a ser lo de ahora, si no hay ni acaba de haber una transacción de paquetes."""
    from arx.modules import pkgtx
    from arx.modules.response import policy
    d = _load()
    sig = _signature()
    if d.get("ref") and d.get("sig") == sig and not d.get("foreign") and not d.get("made") and \
            not d.get("gone"):
        return
    now = time.time()
    old = [n for n, m in (d.get("made") or {}).items() if not 0 <= now - m["at"] < KEEP_S]
    for n in old:
        del d["made"][n]
    for n in [n for n, m in (d.get("gone") or {}).items() if not 0 <= now - m["at"] < KEEP_S]:
        del d["gone"][n]
        old.append(n)
    if d.get("ref") and d.get("sig") == sig and not d.get("foreign"):
        if old:
            _save()
        return
    snap = snapshot()   # antes de mirar si hay transacción: una que empiece ahora no se cuela en la foto
    pkgtx._load_deferred()
    if snap is None or _signature() != sig or policy._package_manager_running() or pkgtx.open_now(now) \
            or any(touches(e["records"]) for e in pkgtx._deferred) \
            or any(0 <= now - float(w["t1"]) < QUIET_S for ws in pkgtx.windows().values() for w in ws
                   if w.get("t1") is not None):
        if old:
            _save()
        return
    lines = {n: ":".join(v) for n, v in snap["passwd"].items()}   # (una cuenta borrada, si vuelve, nace en otra instalación)
    d.update(ref=snap, sig=sig, foreign=[], made={n: m for n, m in (d.get("made") or {}).items() if lines.get(n) == m["line"]},
             gone={n: m for n, m in (d.get("gone") or {}).items() if n not in lines})
    _save()
