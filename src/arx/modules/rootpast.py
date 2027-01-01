"""Arx · rootpast — lo que ya corría como root cuando llegó Arx (0.1.3, A20)

Al instalar (y una vez, al actualizar desde una versión que no lo hacía) se mira cada proceso de root del sistema con su
cadena, y cada uno queda explicado o en una lista:

  · la copia exacta de su paquete (o la de antes de una actualización del paquete), o la de un snap firmado: explicado;
  · un programa que ningún paquete trajo, cambiado respecto a su paquete, borrado mientras corre o que solo está en
    memoria: a la lista. Si el núcleo mide con IMA, también se contrasta con lo medido desde el arranque (imapast);
  · un intérprete: cuenta el programa que ejecuta, no el intérprete;
  · un root que salió de una cuenta sin sudo, su ni nada que lo anotara: a la lista.

La lista es una sola, corta, con qué es, desde cuándo, qué servicio lo lanza y qué hacer, y se acepta de una vez
(`arx accept`). Lo que nadie ha aceptado no entra en la base al sellarla (`arx learn --seal`). Lo que no se ha podido
comprobar se cuenta, sin acusar. Es una pasada: en los barridos no se repite nada.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat as stat_mod
import threading
import time

from arx import config
from arx.i18n import tr
from arx.redact import printable

PASS = 2                    # si una versión mira más cosas, sube, y la pasada se repite una vez
SET = KIND = "past_root"
SHOWN = 6                   # programas que se nombran en el aviso; la lista entera, en `arx learn --status`
ALONGSIDE_MAX = 500         # programas junto a los de un motor: k3s trae unas decenas; con más, no se da ninguno por visto
WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")

_SHELL_RE = re.compile(r"^(?:bash|sh|dash|zsh|ksh|busybox)$")
_FPM_RE = re.compile(r"^php-fpm")
# La opción que trae el código en la propia línea de órdenes, según el intérprete (también agrupada: python3 -Ic)
_INLINE = ((re.compile(r"^python"), re.compile(r"^-[A-Za-z]*[cm]$")), (_SHELL_RE, re.compile(r"^-[A-Za-z]*c$")),
           (re.compile(r"^(?:perl|ruby|lua)"), re.compile(r"^-[A-Za-z]*[eE]$")),
           (re.compile(r"^node"), re.compile(r"^(?:-e|-p|-pe|--eval(?:=.*)?|--print(?:=.*)?)$")),
           (re.compile(r"^php"), re.compile(r"^-r$")))
_TAKES_VALUE = frozenset({"-W", "-X", "--require", "--import", "-o", "+o", "-O", "+O", "--rcfile", "--init-file", "-d"})


def _path():
    return config.state_dir() / "past.json"


def load() -> dict:
    got = config.read_json(_path(), {}) or {}
    return got if isinstance(got, dict) else {}


def done(st: dict | None = None) -> bool:
    try:
        return int((load() if st is None else st).get("pass") or 0) >= PASS
    except (TypeError, ValueError):
        return False


def can_look() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0 and os.path.exists("/proc/self/exe")


# ── de dónde sale cada programa ──────────────────────────────────────────────
def snap_copy(path: str, memo: dict | None = None) -> str | None:
    """El snap firmado del que sale la ruta (`snapwrote.program`). None si no se puede probar (un snap instalado con
    --dangerous no tiene firma)."""
    from arx.modules import snapwrote
    if (at := snapwrote.place(path)) is None:
        return None
    memo = {} if memo is None else memo
    key = ("snap", path)
    if key not in memo:
        memo[key] = bool(snapwrote.program(path))
    return at.snap if memo[key] else None


def program_of(pid: int, exe: str) -> tuple[str, str | None] | None:
    """Lo que ejecuta un intérprete: ("file", ruta), ("inline", None) si el código no está en ningún fichero, ("unknown",
    None) si no se puede decir. None: no es un intérprete, o es una shell sin programa propio (una sesión, `sh -c`)."""
    from arx.modules import fsworker, provenance
    base = os.path.basename(exe)
    if not provenance._INTERPRETER_RE.match(base) or _FPM_RE.match(base):
        return None
    shell = bool(_SHELL_RE.match(base))
    args = provenance._argv(pid)[1:]
    inline = next((rx for who, rx in _INLINE if who.match(base)), None)
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if (inline and inline.match(a)) or a == "-":
            return None if shell else ("inline", None)
        if a in _TAKES_VALUE:
            skip = True
            continue
        if a.startswith(("-", "+")) or not a:
            continue
        if not a.startswith("/"):
            try:
                a = os.path.join(os.readlink(f"/proc/{pid}/cwd"), a)
            except OSError:
                return "unknown", None
        got = fsworker.stat(a)
        if got and stat_mod.S_ISREG(got["mode"]):
            return "file", os.path.normpath(a)
        return None if shell else ("unknown", None)
    if shell:
        return None
    return ("unknown", None) if base == "java" else ("inline", None)


def _unit(pid: int) -> str | None:
    from arx.modules import provenance
    try:
        got = provenance.unit_of(pid)
    except Exception:  # noqa: BLE001 - saber el servicio es una ayuda, no una condición
        return None
    return got[1] if got else None


def _packaged_unit(unit: str | None) -> bool:
    """¿La orden la escribe un paquete? Su unidad es la de un paquete, intacta, y ningún añadido cambia lo que ejecuta."""
    if not unit:
        return False
    from arx.modules import procid, provenance
    try:
        frag, drops = provenance._unit_files(unit)
        ours = bool(frag) and (procid.package_state(frag) == "intact" or
                               bool(provenance.init_script(frag) and provenance.unit_package(frag)))
        return ours and not provenance._risky_dropins(drops)
    except Exception:  # noqa: BLE001 - sin respuesta, no se da por explicado
        return False


# ── la pasada ────────────────────────────────────────────────────────────────
def _roots() -> dict[int, tuple]:
    """{pid: (uids, padre)} de lo que corre con root en el sistema: ni hilos del núcleo, ni contenedores, ni Arx."""
    from arx.modules import baseline, kshield, proctable, selfprotect
    boxed, me, out = baseline._container_pids(), os.getpid(), {}
    for pid in proctable.pids():
        if pid == me or pid in boxed:
            continue
        got = kshield._proc_ids(pid)
        if got is None or 0 not in got[0] or got[1] == 2 or got[1] == me:
            continue
        if selfprotect.is_arx(pid):
            continue
        out[pid] = got
    return out


def _ancestors(pid: int) -> set[int]:
    from arx.modules import imapast
    return set(imapast.chain(pid))


def look() -> dict:
    """Mira todo lo que corre con root. {"ima": cómo mide el núcleo, "seen", "unproven", "items": [...]}."""
    from arx.modules import imapast, pkgdb, procid
    rule_list, source = imapast.rules()
    roots, mine = _roots(), _ancestors(os.getpid())
    exes, programs = {}, {}
    for pid in roots:
        try:
            exes[pid] = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
        programs[pid] = program_of(pid, exes[pid])
    try:   # una sola pregunta al gestor de paquetes por todas las rutas (deja la caché llena)
        pkgdb.owners([p for p in exes.values() if p.startswith("/") and not p.startswith("/memfd:")]
                     + [p[1] for p in programs.values() if p and p[1]])
    except Exception:  # noqa: BLE001 - sin respuesta, cada ruta queda sin comprobar
        pass
    memo: dict = {}
    idx = imapast.consult(exes, memo=memo) if source != "none" else None

    def copy(path, digests):
        got = imapast.package_copy(path, digests)
        if got == (None, None) and (snap := snap_copy(path, memo=memo)):
            return snap, True
        return got

    found, unproven, facts = {}, 0, {}
    for pid in exes:
        if _runtime_clone(pid, exes[pid]):
            continue
        facts[pid] = imapast.explain(pid, idx, rule_list, source, copy=copy, memo=memo)
    # si un programa intacto de un paquete tampoco está medido, la política llegó con el sistema ya en marcha: que otro no
    # lo esté no dice nada de él
    late = any(ln["pid"] != 1 and ln.get("state") != "before_policy" and ln.get("measured") is False
               and ln.get("package_copy") is True and ln.get("policy_measures") for ln in (f["chain"][0] for f in facts.values() if f["chain"]))
    for pid, f in facts.items():
        if not f["chain"] or f["chain"][0]["pid"] != pid:
            continue   # terminó mientras se miraba
        me = f["chain"][0]
        state = _state(me, late)
        if state is None:
            unproven += 1
        elif state:
            _add(found, me["exe"], state, pid, me, f["chain"], exe=me["exe"])
            continue
        prog = programs.get(pid)
        if not prog or pid in mine:   # lo que lanzó esta misma instalación (sudo bash install.sh) no es de antes
            continue
        kind, path = prog
        if kind == "unknown":
            unproven += 1
        elif kind == "inline":
            unit = _unit(pid)
            if not _packaged_unit(unit):
                _add(found, _inline_name(pid, me["exe"]), "inline", pid, me, f["chain"], exe=me["exe"])
        else:
            if _package_script(pid, path):
                continue
            st = {"foreign": "unpackaged", "modified": "modified", "intact": ""}.get(procid.package_state(path))
            if st == "unpackaged":
                if snap_copy(path, memo=memo):
                    continue
                st = "writable" if path.startswith(WRITABLE) else st
            if st is None:
                unproven += 1
            elif st:
                _add(found, path, st, pid, me, f["chain"], exe=me["exe"])
    _risen(found, roots)
    return {"ima": source if idx else None, "seen": len(facts), "unproven": unproven,
            "items": sorted(found.values(), key=lambda e: (e["state"] in ("unpackaged", "inline"), e["name"]))}


def _package_script(pid: int, path: str) -> bool:
    """El guion de un paquete mientras el gestor lo ejecuta (el postinst que arrancó a Arx): está donde lo deja el gestor
    y desciende de él. No figura en la lista de ficheros de ningún paquete."""
    from arx.modules import kguard, procring
    if not (procring._SCRIPT.match(path) or procring._RPM_SCRIPT.match(path)):
        return False
    return kguard.package_transaction(pid)


def _runtime_clone(pid: int, exe: str) -> bool:
    """La copia en memoria con la que arrancan los contenedores (runc, crun): la lanza su propio programa."""
    if not exe.startswith("/memfd:"):
        return False
    from arx.modules import sensors
    return bool(sensors._RUNTIME_RE.match(sensors._proc_exe_name(sensors._proc_ppid(pid) or 0) or ""))


def _state(f: dict, late: bool) -> str | None:
    """Qué hay que decir del ejecutable de un proceso: "" (explicado), None (no se pudo comprobar) o el motivo."""
    if f.get("package_copy") is True:
        return ""   # el contenido es el de su paquete, lo midiera el núcleo o no (lo que arranca desde el initrd)
    if f["exe"].startswith("/memfd:"):
        return "memory"
    st = f.get("state")
    if st == "before_policy" or (st == "unmeasured" and late):
        st = "unpackaged" if f.get("package") is None else \
            "not_package_copy" if f.get("package") and f.get("package_copy") is False else "unproven"
    if st in ("unproven", "unreadable") or f.get("package") is False:
        return None
    if f.get("deleted") and not os.path.exists(f["exe"]):
        return "deleted"
    if st == "not_package_copy":
        return "modified"
    if st == "unmeasured":
        return "unmeasured"
    if f["exe"].startswith(WRITABLE):
        return "writable"
    return "changed" if f.get("deleted") else "unpackaged"


def _inline_name(pid: int, exe: str) -> str:
    """Un nombre estable para el código que va en la línea de órdenes, sin enseñarlo (puede llevar secretos)."""
    from arx.modules import provenance
    argv = "\0".join(provenance._argv(pid)[1:])
    return f"{exe} [{hashlib.sha256(argv.encode('utf-8', 'replace')).hexdigest()[:8]}]"


def _add(found: dict, name: str, state: str, pid: int, f: dict, chain: list[dict], exe: str) -> None:
    from arx.modules import procid
    e = found.get(name)
    if e is None:
        found[name] = e = {"name": name, "state": state, "exe": exe, "pids": [], "since": None, "unit": _unit(pid),
                           "sha256": f.get("sha256"), "package": f.get("package") or None,
                           "chain": [os.path.basename(x["exe"]) for x in chain[1:6]]}
    if len(e["pids"]) < 20:
        e["pids"].append(pid)
    at = procid.started_at(pid)
    if at is not None and (e["since"] is None or at < e["since"]):
        e["since"] = at


def _risen(found: dict, roots: dict) -> None:
    """Los root que salieron de una cuenta sin sudo, su ni rastro en el journal (kshield), si nadie los aceptó ya."""
    from arx.modules import baseline, kshield
    known = (((baseline.load() or {}).get("sets") or {}).get("root_unexplained") or {})
    for e in kshield.unexplained_root():
        pid, parent = e["pid"], os.path.basename(e.get("parent_exe") or "")
        # lo que se quedó sin padre lo recoge el systemd de la cuenta (un `sudo tmux`): de dónde salió ya no se sabe
        if pid not in roots or e["exe"] in known or parent in ("", "systemd"):
            continue
        _add(found, f"{e['exe']} (uid {e.get('parent_uid')} → root)", "risen", pid, {}, [{}, {"exe": e["parent_exe"]}],
             exe=e["exe"])


def _uid(st: os.stat_result) -> int:
    return st.st_uid


def _stamp(st: os.stat_result) -> str:
    """El fichero, sin su número de dispositivo: en btrfs y zfs cambia al reiniciar sin que nadie lo toque."""
    return f"{st.st_ino}:{st.st_size}:{st.st_mode}:{st.st_uid}:{st.st_mtime_ns}:{st.st_ctime_ns}"


def _alongside(items: list[dict], before: float | None = None) -> dict[str, str]:
    """{ruta: firma} de los programas que ya estaban junto a los de un motor de contenedores en marcha que trae su propio
    árbol (k3s, rke2): los llama cuando le hacen falta (pigz, al bajar una imagen), y la pasada solo ve lo que corre en
    ese instante. La carpeta y todo lo que hay por encima son de root y nadie más las escribe. `before`: cuándo se hizo
    una pasada anterior; lo que llegó o cambió después de ella ya se avisó por su cuenta y no se da por venido con el motor."""
    from arx.modules import kshield
    engine = kshield.engine_owned([e["exe"] for e in items if e["state"] == "unpackaged" and e["name"] == e["exe"]])
    out: dict[str, str] = {}
    for d in sorted({os.path.dirname(p) for p in engine}):
        try:
            with os.scandir(d) as it:
                for x in it:
                    if not x.is_file(follow_symlinks=False):
                        continue
                    st = x.stat(follow_symlinks=False)
                    if st.st_mode & 0o111 and _uid(st) == 0 and not st.st_mode & 0o022 and x.path not in engine \
                            and (before is None or st.st_ctime <= before):
                        out[x.path] = _stamp(st)
        except OSError:
            continue
        if len(out) > ALONGSIDE_MAX:
            return {}
    return out


def came_with_engine(paths) -> set[str]:
    """De esas rutas, las de los programas que la pasada vio junto a los de un motor y siguen siendo el mismo fichero, sin
    tocar: lo que se ponga o se cambie después no está. Van en el aviso de su motor, no en uno propio."""
    paths = list(paths)
    st, had = load() if paths else {}, {}
    for key in ("alongside", "updated"):
        had.update(st[key] if isinstance(st.get(key), dict) else {})
    out: set[str] = set()
    for p in paths:
        if p in had:
            try:
                if _stamp(os.lstat(p)) == had[p]:
                    out.add(p)
            except OSError:
                continue
    return out


def accept_with_engine(idents: dict[str, list[int]]) -> None:
    """Los programas que vinieron con la versión nueva del motor que alguien acaba de aceptar: valen mientras sean ese mismo
    fichero. Los de versiones que ya no están se olvidan."""
    from arx.modules import engineup
    new = {}
    for p, ident in idents.items():
        try:
            stamp = _stamp(os.lstat(p))
        except OSError:
            continue
        if engineup.ident_of(p) == ident:      # después de la firma: lo que cambie entre medias no vale
            new[p] = stamp
    with config.locked("rootpast"):
        st = load()
        had = st.get("updated") if isinstance(st.get("updated"), dict) else {}
        st["updated"] = {p: s for p, s in had.items() if os.path.lexists(p)} | new
        config.write_json(_path(), st)


def first_look() -> dict:
    """La pasada, una vez: guarda lo que encontró (sin volver a preguntar por lo que una persona ya aceptó) y lo devuelve."""
    from arx.modules import baseline
    got = look()
    known = ((baseline.load() or {}).get("sets") or {}).get(SET) or {}
    was = load()
    before = was.get("at") if was.get("pass") else None
    beside = _alongside(got["items"], before if isinstance(before, (int, float)) else None)
    for e in got["items"]:
        if n := sum(os.path.dirname(p) == os.path.dirname(e["exe"]) for p in beside):
            e["alongside"] = n
    with config.locked("rootpast"):
        kept = [e for e in load().get("items") or [] if e.get("accepted")]
        old = {e["name"] for e in kept}
        items = [e for e in got["items"] if e["name"] not in known and e["name"] not in old] + kept
        st = {"pass": PASS, "at": time.time(), "ima": got["ima"], "seen": got["seen"], "unproven": got["unproven"],
              "items": items, "told": {}, "alongside": beside, "updated": load().get("updated") or {}}
        config.write_json(_path(), st)
    return st


def pending(st: dict | None = None) -> list[dict]:
    """Lo que la pasada dejó sin explicar y nadie ha aceptado."""
    return [e for e in (load() if st is None else st).get("items") or [] if not e.get("accepted")]


def _gone(e: dict) -> bool:
    """Ya no corre ni queda su fichero: no hay nada que mirar ni que aceptar."""
    from arx.modules import fsworker
    if e["state"] not in ("inline", "memory", "risen") and fsworker.stat(e["name"]):
        return False
    for pid in e.get("pids") or []:
        try:
            if os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)") == e["exe"]:
                return False
        except OSError:
            continue
    return True


def standing(st: dict | None = None) -> list[dict]:
    """Lo pendiente que sigue ahí: lo que se enseña y se puede aceptar. Lo demás sigue sin entrar en la base (leave_out)."""
    return [e for e in pending(st) if not _gone(e)]


def _acceptable(items: list[dict]) -> bool:
    """Lo que solo está en memoria no se acepta: su nombre lo elige quien lo crea."""
    return any(e["state"] != "memory" for e in items)


def pending_paths(st: dict | None = None) -> set[str]:
    """Las rutas que no deben pasar por normales. No la de un programa del sistema por lo que hizo un proceso suyo: el
    ejecutable de un intérprete o de un root sin explicar es el de su paquete."""
    return {e["exe"] for e in pending(st) if e["name"] == e["exe"]}


# ── lo que se dice ───────────────────────────────────────────────────────────
def _why(e: dict) -> str:
    pkg = e.get("package") or "?"
    return {"unpackaged": lambda: tr("no package brought it"),
            "changed": lambda: tr("no package brought it, and its file was replaced after it started"),
            "writable": lambda: tr("no package brought it, and it runs from a directory anyone can write to"),
            "modified": lambda: tr("it is not the file its package installed ({pkg})", pkg=pkg)
            if e.get("package") else tr("it is not the file its package installed"),
            "deleted": lambda: tr("its file was deleted while it runs"),
            "memory": lambda: tr("it runs from memory, with no file on disk"),
            "unmeasured": lambda: tr("the kernel measures every program that starts, and this one is not in its record"),
            "inline": lambda: tr("its command line does not say which file it runs: the code is in the line itself, or "
                                 "the program rewrote its own title"),
            "risen": lambda: tr("it became root from an account without sudo or su")}.get(
                str(e.get("state")), lambda: tr("nothing explains it"))()


def line(e: dict) -> str:
    since = time.strftime("%Y-%m-%d %H:%M", time.localtime(e["since"])) if e.get("since") else "?"
    where = tr("service {unit}", unit=e["unit"]) if e.get("unit") else \
        tr("started by {parent}", parent=(e.get("chain") or ["?"])[0] or "?")
    more = tr("; other programs that came in its folder: {n}", n=e["alongside"]) if e.get("alongside") else ""
    return printable(tr("{name}: {why} (running since {since}, {where}, pid {pid})", name=e["name"], why=_why(e),
                        since=since, where=where, pid=(e.get("pids") or ["?"])[0]) + more)


def _item(items: list[dict]) -> str:
    names = [e["name"] for e in items]
    tag = hashlib.sha256("\n".join(names).encode("utf-8", "replace")).hexdigest()[:8]
    return " + ".join(names[:3]) + (f" + {len(names) - 3}" if len(names) > 3 else "") + f" #{tag}"


def finding(st: dict | None = None) -> dict | None:
    """Un solo aviso con todo lo que quedó sin explicar. Medio si solo son programas que ningún paquete trajo (el agente
    de un proveedor, un panel, un binario propio); alto si algo no cuadra con su paquete, su fichero o lo medido."""
    st = load() if st is None else st
    items = standing(st)
    if not items:
        return None
    item = _item(items)
    if item not in (st.get("told") or {}):   # aceptar este aviso acepta esto, y nada de lo que se vea después
        with config.locked("rootpast"):
            now = load()
            now.setdefault("told", {})[item] = [e["name"] for e in items]
            config.write_json(_path(), now)
    more = len(items) - SHOWN
    first = items[0]
    return {"sev": "med" if all(e["state"] in ("unpackaged", "changed", "inline") for e in items) else "high",
            "kind": KIND, "set": SET, "item": item,
            "detail": tr("{n} program(s) were already running as root when Arx arrived, and nothing explains them: "
                         "{list}", n=len(items), list="; ".join(line(e) for e in items[:SHOWN]))
            + (tr(" (and {n} more: arx learn --status)", n=more) if more > 0 else ""),
            "why": tr("Arx takes what already runs for normal, except this. What runs only from memory cannot be accepted, "
                      "because whoever creates it chooses its name: find what starts it, and stop it if you do not "
                      "know it") if not _acceptable(items) else
            tr("Arx takes what already runs for normal, except this. If you know them (your provider's agent, a "
                      "panel, your own program), accept them once and for all: arx accept. If you do not recognise one, "
                      "look at its file and at what starts it before accepting: until then it is not part of what is "
                      "normal here"),
            # sin pids: lo que ya estaba no se para solo, lo decide una persona
            "target": {"path": first["exe"], "paths": [e["exe"] for e in items[:20]]},
            "fp_key": f"{KIND}|{item}"}


def accept(item: str) -> bool:
    """Acepta lo que decía ese aviso (o un programa por su nombre), haya base o no. Lo que solo está en memoria no se
    acepta: su nombre lo elige quien lo crea."""
    with config.locked("rootpast"):
        st = load()
        names = set((st.get("told") or {}).get(item) or [item])
        got = [e for e in pending(st) if e["name"] in names and e["state"] != "memory"]
        if not got:
            return False
        for e in got:
            e["accepted"] = time.time()
        config.write_json(_path(), st)
    from arx.modules import baseline
    with config.locked("baseline"):
        b = baseline.load()
        if b:
            sets = b.setdefault("sets", {})
            for e in got:
                sets.setdefault(SET, {})[e["name"]] = 1
                if e["state"] == "risen":
                    sets.setdefault("root_unexplained", {})[e["exe"]] = 1
                elif e["name"] == e["exe"]:
                    where = "fileless" if e["state"] == "deleted" else "executables"
                    if where == "fileless" or where in sets:
                        sets.setdefault(where, {}).setdefault(e["exe"], 1)
            b["meta"]["updated"] = baseline._now()
            baseline.save(b)
    return True


# ── al sellar, al instalar y en el guardián ──────────────────────────────────
def leave_out(b: dict) -> list[dict]:
    """Antes de sellar: quita de los programas normales lo que nadie ha aceptado y devuelve lo que sigue ahí. Hace la pasada
    si aún no se hizo. Que su fichero esté borrado mientras corre sí queda apuntado: es como estaba (un agente que se
    actualiza así), y su aviso es el de aquí; de otro modo el guardián lo tomaría por recién borrado y lo pararía."""
    st = load()
    if not done(st) and can_look():
        st = first_look()
    paths = pending_paths(st)
    have = (b.get("sets") or {}).get("executables") or {}
    for p in [p for p in have if p in paths]:
        del have[p]
    return standing(st)


def say_left(left: list[dict]) -> None:
    if left:
        names = ", ".join(printable(e["name"]) for e in left[:3]) + (" …" if len(left) > 3 else "")
        fp = _register()
        if not _acceptable(left):
            print(tr("⚠ Not sealed as normal: {n} program(s) that were already running as root, only from memory ({names}). "
                     "They cannot be accepted. See them:  arx learn --status", n=len(left), names=names))
            return
        print(tr("⚠ Not sealed as normal: {n} program(s) that were already running as root and nobody has accepted "
                 "({names}). See them:  arx learn --status  ·  accept them all:  arx accept {id}",
                 n=len(left), names=names, id=fp or "<id>"))


def say_status() -> None:
    items = standing()
    if not items:
        return
    fp = _register()
    if _acceptable(items):
        print(tr("  before Arx     ⚠ {n} program(s) already running as root that nothing explains and nobody has accepted "
                 "(arx accept {id}):", n=len(items), id=fp or "<id>"))
    else:
        print(tr("  before Arx     ⚠ {n} program(s) already running as root, only from memory:", n=len(items)))
    for e in items:
        print("      · " + line(e))


def _register() -> str | None:
    """Apunta el aviso para que se pueda aceptar, y devuelve su número."""
    f = finding()
    if f is None:
        return None
    from arx.modules import response
    from arx.modules.response import policy
    try:
        response.handle(f, enforce=False)
        return policy.fingerprint(f)
    except Exception as e:  # noqa: BLE001 - la lista ya está dicha; el guardián lo repite
        from arx.modules import vitals
        vitals.swallowed("rootpast.register", e)
        return None


def at_setup() -> None:
    """En `arx setup`, antes de que empiece a aprender: la pasada y lo que encontró, en pantalla."""
    if not can_look():
        return
    print(tr("\n▸ What was already running as root"))
    st = load()
    if not done(st):
        st = first_look()
    items = standing(st)
    if not items:
        print(tr("   ✓ {n} program(s) looked at: every one is explained", n=st.get("seen") or 0))
    for e in items[:20]:
        print("   ⚠ " + line(e))
    if len(items) > 20:
        print(tr("   … and {n} more: arx learn --status", n=len(items) - 20))
    if items:
        fp = _register()
    if _acceptable(items):
        print(tr("   If you know them, accept them all at once:  arx accept {id}\n   If you do not recognise one, look "
                 "at its file and at what starts it. Until someone accepts them, Arx does not take them for normal.",
                 id=fp or "<id>"))
    if st.get("unproven"):
        print(tr("   · {n} could not be checked (the package manager keeps no digest of them, or their code is not "
                 "visible)", n=st["unproven"]))
    if not st.get("ima"):
        from arx.modules import imaplan
        if imaplan.proposals():
            print(tr("   · This kernel can keep a record of every program that starts, and today it does not:  "
                     "arx proposals"))


_found: list[dict] = []


def start() -> threading.Thread | None:
    """Al arrancar el guardián: la pasada en segundo plano, si esta máquina no la tiene (una actualización)."""
    if done() or not can_look():
        return None

    def go():
        try:
            first_look()
            if f := finding():
                _found.append(f)
        except Exception as e:  # noqa: BLE001 - se vuelve a intentar en el próximo arranque del guardián
            from arx.modules import vitals
            vitals.swallowed("rootpast.start", e)
    t = threading.Thread(target=go, name="arx-rootpast", daemon=True)
    t.start()
    return t


def findings() -> list[dict]:
    """Lo que encontró la pasada del arranque, una vez. En los demás barridos no cuesta nada."""
    return [_found.pop() for _ in range(len(_found))]
