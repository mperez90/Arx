"""Arx · egress — quién mira cada conexión de salida (0.1.2).

Una conexión de salida la mira el perfil de red de su servicio o la miran los vigías de conexiones (`beacon`,
`flowwatch`). Los vigías solo dejan fuera lo que un perfil vigila de verdad ahora (`profile.guard_view`); lo demás —una
unidad de usuario, un servicio que aún se observa, uno que vale por puertos— se mira como la conexión de una cuenta.

Aquí está lo común a los dos:

  · `place`: de la ruta de un cgroup, a quién pertenece: una unidad del sistema (la primera de la ruta: lo de dentro de
    ella lo crea ella), una unidad de usuario (`systemctl --user`) con su cuenta, o una sesión;
  · `unresolved`: ¿se puede afirmar que nadie resolvió por DNS la dirección a la que habla un servicio? Un servidor que
    resolvió su destino al arrancar (nginx y HAProxy lo hacen una vez) sigue hablando con esa dirección días después sin
    volver a preguntar: solo se afirma si el DNS se miraba desde que arrancaron sus procesos;
  · `settling`: un servicio de paquete recién instalado tiene sus primeros SETTLE_DAYS días, como la base tiene los suyos;
  · la agrupación: lo que se avisa de un mismo servicio en una pasada es UN aviso con sus destinos.
"""
from __future__ import annotations

import os
import re
import time
from typing import NamedTuple

SETTLE_DAYS = 7
MANY_DESTS = 8            # tantos destinos con ritmo a la vez en un puerto: un proxy, un monitor o un rastreador
SEP = " + "               # varios elementos de un conjunto en un mismo aviso (baseline.accept los separa)
_USER_SLICE = re.compile(r"^user-(\d+)\.slice$")
_USER_MANAGER = re.compile(r"^user@(\d+)\.service$")
_SERVICE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$")
# las unidades de un solo uso de systemd-run llevan un número en el nombre: para lo aprendido son la misma
_ONE_OFF = re.compile(r"^run-(?:[ur][0-9a-f]+|p\d+-i\d+)\.service$")
OWN_UNITS = frozenset({"arx.service", "arx-gate.service", "arx-dnsearly.service"})


class Place(NamedTuple):
    kind: str             # «unit», «user-unit», «session» o «»
    unit: str             # «x.service»
    path: str             # la ruta del cgroup de la unidad, sin lo que cuelga de ella
    uid: int | None       # la cuenta de una unidad de usuario o de una sesión


NOWHERE = Place("", "", "", None)


def place(cgroup: str | None) -> Place:
    """A quién pertenece un cgroup, por su ruta. Lo que cuelga de `user@<uid>.service` lo crea esa cuenta, se llame como se
    llame; en el resto manda la primera unidad de la ruta (la crea systemd), no lo que ella tenga dentro."""
    parts = [p for p in str(cgroup or "").strip("/").split("/") if p]
    if not parts:
        return NOWHERE
    if parts[0] == "user.slice":
        m = _USER_SLICE.match(parts[1]) if len(parts) > 1 else None
        if not m:
            return NOWHERE
        uid = int(m.group(1))
        if len(parts) > 2 and _USER_MANAGER.match(parts[2]):
            for i, p in enumerate(parts[3:], 3):
                if _SERVICE.match(p):
                    return Place("user-unit", p, "/".join(parts[:i + 1]), uid)
        elif len(parts) > 2 and _SERVICE.match(parts[2]):
            return Place("unit", parts[2], "/".join(parts[:3]), None)   # la crea systemd (user-runtime-dir@<uid>)
        return Place("session", "", "/".join(parts[:2]), uid)
    for i, p in enumerate(parts):
        if _SERVICE.match(p):
            return Place("unit", p, "/".join(parts[:i + 1]), None)
    return NOWHERE


def stable(unit: str) -> str:
    """El nombre de una unidad para lo aprendido: las de un solo uso (`systemd-run`) cuentan como una."""
    return "run-*.service" if _ONE_OFF.match(unit) else unit


def own(path: str | None) -> bool:
    """¿Es de Arx? Sus conexiones (sus canales, el relevo) las conoce él. En su slice, o en system.slice mientras systemd tenga
    ahí la unidad (instalada antes de tener el suyo)."""
    p = place(path)
    if p.unit not in OWN_UNITS:
        return False
    from arx.modules import selfprotect
    return selfprotect.in_unit_cgroup("/" + p.path, p.unit)


# ── ¿se puede decir que nadie resolvió esa dirección? ────────────────────────
def _btime(proc: str) -> float | None:
    try:
        with open(f"{proc}/stat", encoding="ascii", newline="\n") as f:
            return next((float(ln.split()[1]) for ln in f if ln.startswith("btime ")), None)
    except (OSError, ValueError, IndexError):
        return None


def oldest_start(path: str, exe: str | None = None, proc: str = "/proc", root: str = "/sys/fs/cgroup") -> float | None:
    """La hora de arranque del proceso más antiguo de un servicio (con `exe`, de los que corren ese programa: un hijo pudo
    heredar de su padre una dirección ya resuelta). None si no se sabe."""
    btime = _btime(proc)
    if btime is None:
        return None
    try:
        from arx.modules import selfprotect
        hz = os.sysconf("SC_CLK_TCK")
        pids: list[str] = []
        with selfprotect._cg_view(f"{root}/{path}", ns=True) as (r, base, _real):   # la copia del árbol
            if r is None:
                return None
            todo = [base]
            while todo:
                top = todo.pop()
                pids += r.read(selfprotect._rel(top, "cgroup.procs"), 1 << 20).decode("ascii", "replace").split()
                if len(pids) > 4096:
                    return None
                todo += sorted((selfprotect._rel(top, n) for n, isdir in r.listdir(top) if isdir), reverse=True)
    except (OSError, ValueError):
        return None
    best = None
    for pid in pids:
        try:
            if exe is not None and os.readlink(f"{proc}/{pid}/exe") != exe:
                continue
            with open(f"{proc}/{pid}/stat", "rb") as f:
                start = btime + int(f.read(1024).rsplit(b")", 1)[1].split()[19]) / hz
        except (OSError, ValueError, IndexError):
            continue
        best = start if best is None else min(best, start)
    return best


def unresolved(dst: str, path: str, first: float, now: float, exe: str | None = None, start=None) -> bool:
    """¿Se puede afirmar que nadie resolvió por DNS la dirección a la que habla ese servicio? Solo si ninguna respuesta la
    dio y Arx miraba el DNS desde que arrancaron sus procesos (dentro de lo que se recuerda) hasta que la usó."""
    from arx.modules import beacon, dnstunnel
    if beacon._resolved(dst) is not False:
        return False
    since = (start or oldest_start)(path, exe)
    if since is None or now - since > dnstunnel.RESOLVED_TTL_S:
        return False
    return dnstunnel.watched(since, max(since, min(first, now)), now)


# ── lo que ya se sabía de un servicio ────────────────────────────────────────
def _stamp(text) -> float | None:
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(text)).timestamp()
    except (TypeError, ValueError):
        return None


def settling(subject: dict | None, now: float | None = None) -> bool:
    """¿Es un servicio de un paquete en sus primeros SETTLE_DAYS días? Lo que hace con regularidad y con nombre se
    aprende, como en la base recién sellada."""
    now = time.time() if now is None else now
    if not isinstance(subject, dict) or not subject.get("package"):
        return False
    first = _stamp(subject.get("first_seen"))
    return first is not None and 0 <= now - first < SETTLE_DAYS * 86400


def used_before(subject: dict | None, dst: str, port: int, when: float | None) -> bool:
    """¿Hablaba ya ese servicio con ese destino antes de `when` (el comienzo de la ventana de aprendizaje)? Lo dice su
    perfil, que anota la primera vez de cada red y puerto."""
    if not isinstance(subject, dict) or when is None:
        return False
    from arx.modules import profile
    for proto in ("tcp", "udp"):
        d = (subject.get("dest") or {}).get(f"{proto}|{profile._net_of(dst)}|{port}")
        first = _stamp(d.get("first")) if isinstance(d, dict) else None
        if first is not None and first < when:
            return True
    return False


# ── un aviso por servicio y pasada ───────────────────────────────────────────
def young(who: str, now: float) -> bool:
    """¿Es un actor que Arx vio por primera vez hace menos de SETTLE_DAYS días? (una imagen de contenedor nueva). Una red entera no:
    es donde se cuenta lo que no se sabe de quién es, no alguien que acaba de llegar."""
    if who.startswith("network:"):
        return False
    from arx.modules import egressbook
    first = [v["first"] for v in egressbook.part("uses").values() if v.get("who") == who]
    return not first or now - min(first) < SETTLE_DAYS * 86400


def _together(kind: str, who: str, n: int, dests: str) -> str:
    from arx.i18n import tr
    if kind == "egress_lasting":
        return tr("{who} has been talking to {n} destinations at every hour of the last day: {dests}", who=who, n=n,
                  dests=dests)
    return tr("{who} makes regular connections to {n} destinations: {dests}", who=who, n=n, dests=dests)


def grouped(found: list[dict], everyone: bool = False) -> list[dict]:
    """Los avisos medios de un mismo servicio en esta pasada, en uno: sus destinos juntos y un solo `arx accept` para todos
    (con `everyone`, los de cualquier actor). Lo alto (una dirección que nadie resolvió, una mala reputación) va siempre por
    su cuenta."""
    import hashlib
    out: list[dict] = []
    by: dict[str, list[dict]] = {}
    for f in found:
        who = str((f.get("target") or {}).get("principal") or "")
        if f.get("sev") == "med" and f.get("item") and (who.startswith("unit:") or (everyone and who)):
            by.setdefault(f"{f['kind']}|{who}", []).append(f)
        else:
            out.append(f)
    for key, fs in by.items():
        if len(fs) == 1:
            out += fs
            continue
        items = sorted({str(f["item"]) for f in fs})
        first = fs[0]
        dests = [str(f["target"].get("shown") or f["target"].get("ip") or "?") for f in fs]
        out.append({**first, "item": SEP.join(items),
                    "detail": _together(first["kind"], first["target"].get("label") or first["target"]["principal"],
                                        len(fs), ", ".join(dests[:8]) + ("…" if len(dests) > 8 else "")),
                    "target": {**{k: v for k, v in first["target"].items() if k in ("principal", "user", "uid", "label")},
                               "destinations": dests[:32], "count": len(fs)},
                    "fp_key": f"{key}|{hashlib.sha256(SEP.join(items).encode()).hexdigest()[:16]}"})
    return out


# ── de qué cuenta es un uid ──────────────────────────────────────────────────
_subids: dict = {"sig": None, "ranges": []}
SUBUID = "/etc/subuid"


def owner_uid(uid: int, path: str = SUBUID) -> int:
    """La cuenta detrás de un uid subordinado (/etc/subuid): los contenedores sin root de una cuenta usan 65.536 uid suyos.
    Lo que gastan lo gasta ella. Los demás, tal cual."""
    if uid < 65536 or uid == 0xFFFFFFFF:
        return uid
    from arx.modules import statsig
    from arx.textio import textlines
    try:
        sig = (path, statsig.sig(os.stat(path)))
    except OSError:
        return uid
    if _subids["sig"] != sig:
        import pwd
        ranges = []
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                lines = textlines(f.read(1 << 20))
        except OSError:
            return uid
        for line in lines:
            who, _, rest = line.strip().partition(":")
            first, _, count = rest.partition(":")
            if not (first.isdigit() and count.isdigit()):
                continue
            try:
                owner = int(who) if who.isdigit() else pwd.getpwnam(who).pw_uid
            except KeyError:
                continue
            ranges.append((int(first), int(first) + int(count), owner))
        _subids.update(sig=sig, ranges=ranges)
    for lo, hi, owner in _subids["ranges"]:
        if lo <= uid < hi:
            return owner
    return uid


def account(uid: int) -> str:
    """El nombre de la cuenta de un uid (la suya, si es subordinado)."""
    import pwd
    uid = owner_uid(uid)
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)
