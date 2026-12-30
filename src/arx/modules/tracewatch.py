"""Arx · tracewatch — quién mira dentro del núcleo, además de Arx (0.1.3).

tracehooks dice quién decide; aquí está lo demás que se engancha a una función: fentry y fexit, kprobes, uprobes en lo que Arx tiene
cargado, freplace (una función de otro programa BPF) y ftrace. De cada uno, la función, de quién es y si es el programa de su paquete.
Mirar es lo que hacen a diario perf, bpftrace y los agentes: se apunta por dueño, no por función, y lo que se avisa es un dueño nuevo.

Ninguna fuente lo enseña todo, y se cruzan:
  · los enlaces de bpf(2), con la función que da el núcleo desde 6.6, y los descriptores perf con programa (BPF_TASK_FD_QUERY, 4.18);
  · tracefs (kprobe_events, dynamic_events, enabled_functions) y debugfs (kprobes/list). Si no están montados, por un montaje suelto propio que nadie
    más ve; si el núcleo cierra debugfs (lockdown), una kprobe en la entrada de una función sigue saliendo en enabled_functions;
  · lo que está en una lista del núcleo y no es de ningún programa, ni de tracefs, ni del propio núcleo, es de un módulo o de perf: se
    dice si sigue ahí a la vuelta siguiente (entre dos lecturas puede haberse puesto o quitado). Por eso la lista de lo que ya había
    se hace a la segunda vuelta. Una función con varios nombres es la misma: se compara también por su dirección.
Las funciones con las que se esconde algo las mira rootcheck.check_hooks, y los parches en caliente (livepatch) son del núcleo."""
from __future__ import annotations

import bisect
import ctypes
import hashlib
import os
import re
import struct

from arx.i18n import tr
from arx.modules import tracehooks as th
from arx.modules import vitals
from arx.redact import printable
from arx.textio import textlines

SET = "kernel_watchers"
KIND = "trace_watch_new"
FENTRY, FEXIT, REPLACE = 24, 25, 0                       # attach_type de un enlace de tracing; 0: freplace
LINK_PERF, LINK_KPROBES, LINK_UPROBES = 7, 8, 12
PERF_KPROBE, PERF_KRETPROBE = 3, 4                       # bpf_link_info.perf_event.type
FD_KPROBE, FD_KRETPROBE, FD_UPROBE, FD_URETPROBE = 2, 3, 4, 5
KERNEL_BTF = 1                                           # el primero que registra el núcleo es el suyo
NAME_MAX, ADDRS_MAX, PLACES_MAX, PERF_FDS = 256, 4096, 4096, 4096
MANY = 32                                                # más funciones que estas de un mismo dueño sin nombre se apuntan juntas
FIRST = 4                                                # vueltas (`scan`) que espera, como mucho, la primera lista
AGAIN = 12                                               # cada cuántas vueltas se vuelve a preguntar por un programa sin enlace
SHOWN, NAMED = 4, 3
SECURITY = ("security_", "bpf_lsm_", "__sys_bpf", "bpf_check", *th.SYSCALL[:-1])
# los que ponen el propio núcleo, perf, los programas BPF y las kprobes (que se cuentan por otro lado)
KERNEL_CALLBACKS = re.compile(r"(?:klp_ftrace_handler|kprobe_ftrace_handler|bpf_trampoline_\w+|bpf_fentry\w*|fprobe_\w+|rethook_\w+|"
                              r"kprobe_multi_\w+|function_\w*trace\w*|ftrace_\w+|arch_ftrace_\w+|perf_ftrace_\w+|stack_trace_call|"
                              r"trace_\w+|__ftrace_\w+|call_direct_funcs|bpf_tramp_\w+|irqsoff_tracer_call|"
                              r"wakeup_tracer_call|pstore_ftrace_call)")
PROBES = "kprobes/list"

_now: dict = {"rows": None,              # [{"item", "shown", "sev", …}] de la última vuelta
              "new": False,              # ¿hay algo sin dueño que se ve por primera vez?
              "seen": set(),             # «qué función» de lo que enseñan las listas del núcleo, también lo que aún se espera
              "begin": None,             # lo que ya estaba en la primera vuelta, mientras no hay lista: programas, «qué función» e item
              "scans": 0}                # vueltas que lleva esperando la primera lista
_whose: dict[int, dict] = {}             # programa → de quién es
_sites: dict[tuple[int, int], tuple] = {}    # (enlace, programa) → (qué, dónde): el núcleo no repite sus números
_by_fd: dict[int, tuple] = {}            # lo mismo de los que solo enseña un descriptor perf
_walked: dict[int, int] = {}             # programa sin enlace → vueltas que lleva así
_loose: dict[str, int] = {}              # lo que nadie explica → vueltas seguidas que lleva
_syms: dict[int, str] = {}               # dirección → función (con KASLR no cambia hasta reiniciar)
_from: dict[str, str] = {}               # sitio dado por su posición en el núcleo, o por su dirección → función
_at: dict[str, set[int]] = {}            # función → sus direcciones, de las que ha hecho falta comparar
_mounts: dict[str, int | None] = {}


# ── tracefs y debugfs ────────────────────────────────────────────────────────
def _own(fs: str) -> int | None:
    from arx.modules import procsys
    if fs not in _mounts:
        try:
            _mounts[fs] = procsys.mount_detached("tracefs") if fs == "tracefs" else procsys.mount_detached("debugfs")
        except OSError:                                  # el núcleo no lo tiene, o no deja: no cambia hasta reiniciar
            _mounts[fs] = None
    return _mounts[fs]


def text(name: str, places, fs: str) -> str | None:
    """Ese fichero, de donde esté montado o de un montaje propio; None si el núcleo no lo da."""
    for path in (f"{p}/{name}" for p in places):
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                return f.read(4 << 20)
        except FileNotFoundError:
            continue
        except OSError:                                  # está montado y el núcleo no lo deja leer: en otro montaje, tampoco
            return None
    if (at := _own(fs)) is None:
        return None
    try:
        with open(os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=at), encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(4 << 20)
    except OSError:
        return None


PLACE = re.compile(r"_s?text\+(?:[1-9]\d{0,11}|0x[0-9a-fA-F]{1,12})|0x[0-9a-fA-F]{1,16}")


def plain(name: str) -> str:
    """El nombre de la función, sin su módulo («módulo:función») ni la posición dentro de ella."""
    return name.rpartition(":")[2].split("+", 1)[0].split("%", 1)[0]


def events(text_: str) -> list[tuple[str, str]]:
    """[(qué, función)] de un kprobe_events o un dynamic_events: «p:grupo/nombre [módulo:]función[+n] args…», «r4:…» de vuelta,
    «f:…» de entrada o de salida (función%return), que puede llevar varias. Lo que se da por su posición en el núcleo queda como está,
    para named()."""
    out = []
    for line in textlines(text_):
        part = line.split()
        if len(part) >= 2 and re.fullmatch(r"[prf]\d*(?::\S+)?", part[0]) and not part[1].startswith("/"):
            what = "fprobe" if part[0][0] == "f" else "kprobe"
            out += [(what, f if PLACE.fullmatch(f) else plain(f)) for f in part[1].split(",") if f and not f.startswith("!")]
    return out


def callbacks(text_: str) -> list[tuple[str, str]]:
    """[(función, lo que se ejecuta en ella)] de enabled_functions, de lo que no pone el propio núcleo."""
    out = []
    for line in textlines(text_):
        func = line.split(None, 1)[0] if line.strip() else ""
        for handler, module in re.findall(r"\(([A-Za-z_][\w.]*)(?:\+0x[0-9a-f]+/0x[0-9a-f]+)?(?: \[([\w-]+)\])?\)", line):
            if module or not KERNEL_CALLBACKS.fullmatch(handler):
                out.append((func, f"{handler} [{module}]" if module else handler))
    return out


# ── bpf(2) ───────────────────────────────────────────────────────────────────
def _details(link: int, fill) -> bytearray:
    """La ficha de ese enlace, con los punteros que ponga `fill` para lo que no cabe en ella."""
    from arx.modules import nethooks, rootcheck
    a = bytearray(16)
    struct.pack_into("<I", a, 0, link)
    fd = rootcheck._bpf(nethooks.BPF_LINK_GET_FD_BY_ID, a)
    try:
        info = bytearray(256)
        fill(info)
        a = bytearray(16)
        struct.pack_into("<IIQ", a, 0, fd, len(info), ctypes.addressof((ctypes.c_char * len(info)).from_buffer(info)))
        rootcheck._bpf(rootcheck.BPF_OBJ_GET_INFO_BY_FD, a)
        return info
    finally:
        os.close(fd)


def _symbols(addrs) -> list[str]:
    """Las funciones de esas direcciones; /proc/kallsyms se lee solo cuando hay una que no se conoce."""
    if new := {a for a in addrs if a} - _syms.keys():
        try:
            with open("/proc/kallsyms", encoding="ascii", errors="replace", newline="\n") as f:
                for line in f:
                    at, _, rest = line.partition(" ")
                    if (n := int(at, 16)) in new:
                        _syms.setdefault(n, rest.split()[1])
        except (OSError, ValueError, IndexError) as err:
            vitals.swallowed("tracewatch._symbols", err)
        for a in new:
            _syms.setdefault(a, "?")
        if len(_syms) > 4 * ADDRS_MAX:
            for a in _syms.keys() - set(addrs):
                del _syms[a]
    return sorted({_syms.get(a, "?") for a in addrs})


def named(places) -> dict[str, str]:
    """{sitio: función} de los que se dan contando desde el principio del núcleo («_text+n», como los pone perf) o por su dirección:
    la función que los contiene."""
    want = {p for p in places if PLACE.fullmatch(p)}
    if new := want - _from.keys():
        try:
            with open("/proc/kallsyms", encoding="ascii", errors="replace", newline="\n") as f:
                code = [(int(part[0], 16), part[2]) for part in map(str.split, f) if len(part) > 2 and part[1] in "tTwW"]
            base = {n: at for at, n in reversed(code) if n in ("_text", "_stext")}
            code = sorted((c for c in code if c[0] and c[1] not in base), key=lambda c: c[0])
            starts = [at for at, _n in code]
            for p in new:
                name, _, off = p.partition("+")
                at = int(p, 16) if p.startswith("0x") else base.get(name, 0) and base[name] + int(off, 0)
                if at and (i := bisect.bisect_right(starts, at)):
                    _from[p] = code[bisect.bisect_left(starts, starts[i - 1])][1]
        except (OSError, ValueError) as err:
            vitals.swallowed("tracewatch.named", err)
            return {p: _from.get(p) or plain(p) for p in want}
        for p in new:
            _from.setdefault(p, plain(p))
    for gone in _from.keys() - want:
        del _from[gone]
    return dict(_from)


def _same(lost: dict[str, set[int]], names: set[str]) -> set[str]:
    """Cuáles de `lost` ({función: sus direcciones, si se saben}) son otra forma de llamar a una de `names`: están en el mismo sitio."""
    asked = names | {f for f, spots in lost.items() if not spots}
    for gone in _at.keys() - asked:
        del _at[gone]
    if lost and names and (new := asked - _at.keys()):
        got = {f: {int(f, 16)} if re.fullmatch(r"0x[0-9a-f]{1,16}", f) else set() for f in new}
        try:
            with open("/proc/kallsyms", encoding="ascii", errors="replace", newline="\n") as f:
                for line in f:
                    part = line.split(None, 3)
                    if len(part) > 2 and part[2] in new:
                        got[part[2]].add(int(part[0], 16))
            _at.update(got)
        except (OSError, ValueError) as err:
            vitals.swallowed("tracewatch._same", err)
    there = set().union(*(_at.get(f, ()) for f in names)) - {0}
    return {f for f, spots in lost.items() if there & (spots or _at.get(f, set()))}


def _probe(link: int, info: bytes):
    """(qué, [funciones]) de un enlace de kprobe, ("uprobe", sitios) de uno de uprobe, () si es de otra cosa, o None si no lo dice."""
    kind = struct.unpack_from("<I", info, 0)[0]
    if kind == LINK_PERF:
        how = struct.unpack_from("<I", info, 16)[0]
        if how in (PERF_KPROBE, PERF_KRETPROBE):
            name = ctypes.create_string_buffer(NAME_MAX)
            _details(link, lambda i: struct.pack_into("<QI", i, 24, ctypes.addressof(name), NAME_MAX))
            return "kprobe", [name.value.decode("ascii", "replace") or "?"]
        if how not in (1, 2):
            return () if how else None
    elif kind == LINK_KPROBES:
        if not (count := min(struct.unpack_from("<I", info, 24)[0], ADDRS_MAX)):
            return None
        addrs = (ctypes.c_uint64 * count)()

        def fill(i):
            struct.pack_into("<QI", i, 16, ctypes.addressof(addrs), count)
        _details(link, fill)
        return "kprobe", _symbols(addrs) if any(addrs) else ["?"]
    from arx.modules import nethooks, rootcheck, uprobes
    a = bytearray(16)
    struct.pack_into("<I", a, 0, link)
    fd = rootcheck._bpf(nethooks.BPF_LINK_GET_FD_BY_ID, a)
    try:
        return "uprobe", sorted(uprobes.link_sites(fd))
    finally:
        os.close(fd)


def _perf(want: set[int], proc: str = "/proc") -> dict[int, tuple]:
    """{programa: (qué, dónde)} de los que se buscan, por los descriptores perf de cada proceso."""
    from arx.modules import uprobes
    out: dict[int, tuple] = {}
    asked = 0
    for pid in (p for p in os.listdir(proc) if p.isdigit()):
        try:
            fds = os.listdir(f"{proc}/{pid}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(f"{proc}/{pid}/fd/{fd}") != "anon_inode:[perf_event]":
                    continue
                prog, kind, name, off = uprobes.fd_query(int(pid), int(fd))
            except (OSError, ValueError):                # sin programa BPF, o ya no está
                continue
            if prog in want and kind in (FD_KPROBE, FD_KRETPROBE):
                out.setdefault(prog, ("kprobe", []))[1].append(name or "?")
            elif prog in want and kind in (FD_UPROBE, FD_URETPROBE) and (key := uprobes._key(name)):
                out.setdefault(prog, ("uprobe", []))[1].append((*key, off))
            if (asked := asked + 1) >= PERF_FDS:
                return out
    return out


# ── lo que hay ───────────────────────────────────────────────────────────────
def arx_files() -> dict[tuple[int, int], str]:
    """{(dispositivo, inodo): ruta} de lo que este proceso tiene cargado para ejecutar: el intérprete y sus bibliotecas."""
    out = {}
    try:
        with open("/proc/self/maps", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            paths = {p[5].strip() for line in f if len(p := line.split(None, 5)) == 6 and "x" in p[1] and p[5].startswith("/")}
        for path in paths:
            st = os.stat(path)
            out[st.st_dev, st.st_ino] = path
    except OSError as err:                               # una biblioteca que se acaba de actualizar: a la vuelta siguiente
        vitals.swallowed("tracewatch.arx_files", err)
    return out


def _tracing(info: bytes, seen: dict) -> tuple | None:
    how, obj, func = struct.unpack_from("<3I", info, 16)
    if how == REPLACE:
        return "freplace", [f"BPF {printable((seen.get(obj) or {}).get('name') or str(obj or '?'))}"]
    if how not in (FENTRY, FEXIT):
        return None
    what = "fentry" if how == FENTRY else "fexit"
    if not obj:                                          # antes de 5.13 el núcleo no dice en qué está puesto
        return what, ["?"]
    if obj != KERNEL_BTF:
        return what, [f"BPF {printable(seen[obj].get('name') or str(obj))}" if obj in seen else "module"]
    return what, [func]


def gather(infos, seen: dict, skip) -> dict[int, dict[str, set]]:
    """{programa: {qué: sus funciones}}. Un uprobe solo está si toca un fichero de Arx."""
    out: dict[int, dict[str, set]] = {}
    live, files, probes, untold = set(), None, set(), set()

    def add(prog, site):
        nonlocal files
        what, where = site
        if what == "uprobe":
            files = arx_files() if files is None else files
            where = [files[s[:2]] for s in where if s[:2] in files]
        if where:
            out.setdefault(prog, {}).setdefault(what, set()).update(where)

    for info in infos:
        kind, link, prog = struct.unpack_from("<3I", info, 0)
        if prog in skip:
            continue
        if kind == th.LINK_TRACING:
            if site := _tracing(info, seen):
                add(prog, site)
        elif kind in (LINK_PERF, LINK_KPROBES, LINK_UPROBES):
            live.add((link, prog))
            if (link, prog) not in _sites:
                try:
                    _sites[link, prog] = _probe(link, info)
                except OSError:                          # se fue entre medias
                    continue
            if (site := _sites[link, prog]) is None:
                untold.add(prog)
            else:
                probes.add(prog)
                if site:
                    add(prog, site)
    for gone in _sites.keys() - live:
        del _sites[gone]
    loose = {p for p, i in seen.items() if i.get("type") == "kprobe" and p not in skip and p not in probes}
    for told in (_by_fd, _walked):
        for gone in told.keys() - loose:
            del told[gone]
    for prog in loose:
        _walked[prog] = _walked.get(prog, -1) + 1
    # recorrer los descriptores de todos los procesos, solo si hay uno del que no se sabe, y no en cada vuelta: puede estar cargado y no
    # puesto. Si aparece una kprobe que nadie explica se empieza de cero (others)
    if asked := {p for p in loose if (_walked[p] < th.ASK and p not in _by_fd) or (_walked[p] and _walked[p] % AGAIN == 0)}:
        got = _perf(asked)
        for prog in asked:
            _by_fd.pop(prog, None)
        _by_fd.update(got)
    for prog in loose:                                   # sin enlace ni descriptor, está cargado y no está puesto en nada
        if prog in _by_fd or prog in untold:
            add(prog, _by_fd.get(prog) or ("probe", ["?"]))
    names = {w for hows in out.values() for h in ("fentry", "fexit") for w in hows.get(h, ()) if isinstance(w, int)}
    th._named(names)
    for hows in out.values():
        for h in ("fentry", "fexit"):
            if h in hows:
                hows[h] = {(th._funcs.get(w) or "?") if isinstance(w, int) else w for w in hows[h]}
    return out


def _probed(listed: str) -> dict[str, set[int]]:
    """{función: direcciones donde empieza} de un kprobes/list («dirección tipo función+0xn [módulo] …»)."""
    from arx.modules import rootcheck
    out: dict[str, set[int]] = {}
    for k in rootcheck.kprobes(listed):
        at, _, where = k["line"].split()[:3]
        spots = out.setdefault(k["func"], set())
        try:
            if n := int(at, 16):                         # 0: el núcleo no la enseña
                spots.add(n - int(where.partition("+")[2] or "0", 16))
        except ValueError:
            pass
    return out


def others(known: set[str]) -> list[tuple[str, set[str], str]]:
    """[(qué, funciones, de quién)] de lo que hay en las listas del núcleo y no es de los programas (`known`: sus funciones). Donde el
    núcleo no dice la función de un enlace (antes de 6.6) ni queda un descriptor perf, su kprobe sale aquí, sin dueño."""
    from arx.modules import rootcheck, uprobes
    files = None
    asked = [e for name in ("kprobe_events", "dynamic_events") for e in events(text(name, rootcheck.TRACING, "tracefs") or "")]
    where = named(f for _what, f in asked)
    typed = dict.fromkeys((what, where.get(f, f)) for what, f in asked)
    out = [(what, f, "tracefs") for what, f in typed if f not in known]
    for path, _off in uprobes.parse_events(text("uprobe_events", rootcheck.TRACING, "tracefs") or ""):
        files = arx_files() if files is None else files
        if uprobes._key(path) in files:
            out.append(("uprobe", path, "tracefs"))
    enabled = text("enabled_functions", rootcheck.TRACING, "tracefs") or ""
    listed = text(PROBES, [rootcheck.KPROBES.removesuffix("/" + PROBES)], "debugfs")
    if listed:
        probed = _probed(listed)
    else:                                                # sin debugfs, las que van por ftrace
        probed = {line.split(None, 1)[0]: set() for line in textlines(enabled) if "kprobe_ftrace_handler" in line}
    names = known | {f for what, f in typed if what == "kprobe"}
    lost = {f: spots for f, spots in probed.items() if f not in names}
    found: dict[str, tuple[str, set[str], str]] = {f"kprobe {f}": ("kprobe", {f}, "") for f in lost.keys() - _same(lost, names)}
    for f, who in callbacks(enabled):                    # por quién las pone, no por función: un módulo puede poner miles
        found.setdefault(f"ftrace {_group([f])} {who}", ("ftrace", set(), who))[1].add(f)
    for gone in _loose.keys() - found.keys():
        del _loose[gone]
    for k in sorted(found)[:PLACES_MAX]:
        _loose[k] = _loose.get(k, 0) + 1
    _now["seen"] = {f"{what} {f}" for what, f, _by in out} | {f"{what} {f}" for what, places, _by in found.values() for f in places}
    new = {k for k, n in _loose.items() if n == 1}
    _now["new"] = bool(new)
    if any(k.startswith("kprobe ") for k in new):        # puede ser de un programa que ya se conocía y ahora está en otra función
        _by_fd.clear()
        _walked.clear()
    out += [(what, f, by) for k, (what, places, by) in sorted(found.items()) if _loose.get(k, 0) >= 2 for f in sorted(places)]
    rows: dict[tuple[str, str], list[str]] = {}
    for what, f, by in dict.fromkeys(out):
        rows.setdefault((what, by), []).append(f)
    return [(what, set(places), by) for (what, by), fs in rows.items() for places in _together(what, fs)]


def _together(what: str, places: list[str]) -> list[list[str]]:
    """Las de un mismo dueño sin nombre: una a una si son pocas; si no, y las de ftrace siempre, las de seguridad y las demás."""
    if what == "uprobe" or what != "ftrace" and len(places) <= MANY:
        return [[f] for f in places]
    near = [f for f in places if inside(f)]
    return [part for part in (near, [f for f in places if not inside(f)]) if part]


def _group(near) -> str:
    return "security" if inside(near[0]) else "functions"


def inside(place: str) -> bool:
    """¿Es una función del camino de seguridad, la entrada de una llamada al sistema o de bpf(2)?"""
    return place.startswith(SECURITY)


def _severity(what: str, places, who: str) -> str:
    """Una persona que mira con su sesión hace lo que perf y bpftrace hacen; un dueño que no se sabe, no."""
    near = what in ("uprobe", "freplace") or any(inside(p) for p in places)
    if who.startswith(("session:", "user:")):
        return "low" if near else "info"
    return "med" if near else "low"


def _row(what: str, places: set, of: dict, prog: int, told: bool, wait: bool) -> dict:
    near = sorted(places, key=lambda p: (not inside(p), p))
    group = what if what in ("uprobe", "freplace") else _group(near)
    names = ", ".join(printable(p) for p in near[:NAMED]) + (f" +{len(near) - NAMED}" if len(near) > NAMED else "")
    item = group if of["ofs"] else f"{what} {group if what == 'ftrace' or len(near) > 1 else printable(near[0])}"
    return {"item": f"{item} ({of['of']})", "what": what, "shown": f"{what} {names} ({of['label']})",
            "sev": _severity(what, places, of["of"]), "prog": prog, "told": told, "wait": wait,
            **{k: of[k] for k in ("who", "sure", "learn", "ofs")}}


def scan(infos, told=()) -> None:
    from arx.modules import rootcheck, selfprotect
    seen, mine = rootcheck._state["bpf_seen"], selfprotect.arx_bpf_ids()
    found = gather(infos, seen, mine)
    ours, late = rootcheck.of_arx({p for p in found if p not in _whose and p not in told})
    for p in ours | late:
        found.pop(p, None)
    for gone in _whose.keys() - found.keys():
        del _whose[gone]
    asking = [p for p in found if p not in _whose or _whose[p]["sure"] is None and _whose[p]["asked"] < th.ASK]
    held = rootcheck.bpf_held(links=True) if asking else {}
    pins = rootcheck.bpf_pinned() if asking else {}
    rows, spots, known = [], [], set()
    for prog, hows in sorted(found.items()):
        info = seen.get(prog) or rootcheck.bpf_prog_info(prog) or {}
        if prog in asking:
            asked = _whose[prog]["asked"] if prog in _whose else 0
            name = printable(info.get("name") or "?")
            _whose[prog] = {**th._judge(prog, name, "", "", held.get(prog) or [], pins.get(prog), str(info.get("tag") or "?")), "asked": asked + 1}
        of = _whose[prog]
        for what, places in sorted(hows.items()):
            if what == "kprobe":
                known |= {plain(p) for p in places}
            spots.append(places)
            rows.append(_row(what, places, of, prog, prog in told, of["sure"] is None and of["asked"] < th.ASK))
    for what, places, by in others(known):
        if what != "uprobe":                                               # las demás ya las dice check_hooks
            places = {p for p in places if not rootcheck.HIDING_FUNCS.search(p)}
        if not places:
            continue
        spots.append(places)
        rows.append(_row(what, places, {"of": by or "?", "label": by or "?", "who": "", "sure": False, "learn": True, "ofs": []}, 0, False, False))
    if _now["begin"] is None:
        _now["begin"], _now["scans"] = found.keys() | _now["seen"] | {r["item"] for r in rows}, 0
    _now["scans"] += 1
    for r, places in zip(rows, spots, strict=True):
        r["old"] = r["prog"] in _now["begin"] or r["item"] in _now["begin"] or any(f"{r['what']} {p}" in _now["begin"] for p in places)
    _now["rows"] = rows


def items() -> list[str]:
    """Para el estado: todos los que no son de Arx."""
    return sorted({r["shown"] for r in _now["rows"] or ()})


# ── lo que se dice ───────────────────────────────────────────────────────────
def _finding(sev: str, rows: list[dict]) -> dict:
    names, same = sorted({r["shown"] for r in rows}), sorted({r["item"] for r in rows})
    said = "; ".join(names[:SHOWN]) + (tr(" and {n} more", n=len(names) - SHOWN) if len(names) > SHOWN else "")
    who = ", ".join(dict.fromkeys(r["who"] for r in rows if r["who"]))
    progs = sorted({r["prog"] for r in rows if r["prog"]})[:32]
    return {"sev": sev, "kind": KIND, "target": {"watchers": names[:32], **({"prog_id": progs} if progs else {}), **({"by": who} if who else {})},
            "fp_key": f"{KIND}|" + hashlib.sha256("\n".join(same).encode("utf-8", "surrogateescape")).hexdigest()[:12],
            "detail": tr("something new watches functions of the kernel or of Arx: {items}", items=said) +
            (tr(" (loaded by {who})", who=who) if who else tr("; no process shows it as its own"))}


def findings(sets: dict, learning: bool = False) -> list[dict]:
    """Un dueño nuevo. Lo de un paquete, lo aceptado y lo que hay mientras se aprende se apunta sin avisar. En la primera lista entra
    lo que ya estaba en la primera vuelta; lo que ha llegado mientras se hacía, se dice."""
    from arx.modules import baseline
    if _now["rows"] is None:
        return []
    known, first = sets.get(SET), sets.get(SET) is None
    if not first:
        _now["begin"] = None
    elif _now["begin"] is None:                          # la lista se ha borrado después de la última vuelta
        return []
    elif _now["scans"] <= FIRST and (_now["new"] or any(r["wait"] for r in _now["rows"])):
        return []                                        # todavía no está todo: la lista de lo que ya había se hace entera
    fresh = [r for r in _now["rows"] if r["item"] not in (known or ()) and not r["told"] and not r["wait"]]
    ours = [r for r in fresh if r["sure"] or r["learn"] and (learning or first and r["old"]) or r["ofs"] and all(th._accepted(of, sets) for of in r["ofs"])]
    take = dict.fromkeys(r["item"] for r in ours)
    if first:
        baseline.adopt_items(SET, take)
    elif take:
        baseline.update_items(SET, take)
    out = []
    new = [r for r in fresh if r not in ours]
    for sev in ("med", "low", "info"):
        if say := [r for r in new if r["sev"] == sev]:
            out.append({**_finding(sev, say), "set": SET, "item": th.SEP.join(sorted({r["item"] for r in say})),
                        "why": tr("a probe reads what passes through the function it is on: arguments, names, contents. perf, bpftrace, SystemTap and "
                                  "monitoring agents set them every day: if it is yours, arx accept. If it is not, look at who set it with  bpftool "
                                  "link show  and  cat /sys/kernel/tracing/kprobe_events")})
    return out
