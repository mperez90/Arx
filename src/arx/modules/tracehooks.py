"""Arx · tracehooks — quién decide dentro del núcleo, además de Arx (0.1.3).

Un programa BPF de tipo LSM decide si una operación se permite, y uno fmod_ret cambia lo que contesta una función del núcleo. Lo hacen
a propósito los sensores (Falco, Tetragon, KubeArmor, Cilium) y systemd; de cada uno se sabe la función donde está, quién lo tiene y si
ese es el programa de su paquete. Lo que hay al empezar se apunta en la base, y lo nuevo avisa: alto si está en una decisión de
seguridad o en una llamada al sistema, medio en lo demás.

  · los enlaces, en la misma pasada que nethooks (cada 5 minutos), y los programas que ya miró rootcheck.check_bpf: un LSM cuenta aunque
    nadie enseñe su enlace;
  · la función, por su número en el BTF del núcleo, que se recorre solo cuando aparece uno que no se conocía;
  · de quién es, una vez por programa: el núcleo no repite sus números.

Los de tracing que solo miran (fentry, fexit) no entran: los helpers con los que se cambia algo desde ellos los dice rootcheck."""
from __future__ import annotations

import hashlib
import struct

from arx.i18n import tr
from arx.modules import vitals
from arx.redact import printable

SET = "bpf_hooks"
SEP = " + "
SHOWN = 4
LINK_TRACING, LINK_CGROUP = 2, 3
MODIFY_RETURN, LSM_MAC, LSM_CGROUP = 26, 27, 43
FMOD_RET, LSM = "fmod_ret", "lsm"
ASK = 3                                  # las vueltas que se espera a saber de quién es antes de decirlo sin saberlo
FUNCS_MAX = 4096
SYSCALL = ("__x64_sys_", "__ia32_sys_", "__ia32_compat_sys_", "__x32_compat_sys_", "__arm64_sys_", "__arm64_compat_sys_",
           "__riscv_sys_", "__s390x_sys_", "__se_sys_", "__do_sys_", "sys_")
# lo que systemd deja puesto y no tiene abierto otro proceso que él: RestrictFileSystems= (los nombres se cortan a 15 letras)
SYSTEMD = {("restrict_filesystems"[:15], at) for at in ("file_open", "?")}
# lo que carga el propio núcleo al arrancar, antes de que haya procesos: el reparto de HID-BPF (Linux 6.3 a 6.10). Los números de
# los programas no se repiten, y los primeros solo los tiene lo de entonces
KERNEL, KERNEL_FIRST = {("hid_tail_call", FMOD_RET, "__hid_bpf_tail_call")}, 8
OWNED = ("unit:", "image:", "pod:", "container:")     # lo que no lanzó una persona

_now: dict = {"hooks": None}             # [{"item", "sev", "sure", "who", "learn", "prog"}] de la última vuelta
_late: set = set()                       # programas que quedaron sin mirar en ella: el gate no había apuntado aún los suyos
_funcs: dict[int, str] = {}              # número del BTF → función; «» es de un módulo
_whose: dict[int, dict] = {}             # programa → de quién es, mientras exista


# ── lo que hay ───────────────────────────────────────────────────────────────
def hooked(infos, seen: dict) -> dict[int, tuple[str, int]]:
    """{programa: (qué hace, número de la función)} de los enlaces y de los programas LSM que ya se conocen."""
    out: dict[int, tuple[str, int]] = {}
    for info in infos:
        kind, _id, prog = struct.unpack_from("<3I", info, 0)
        if kind == LINK_TRACING:
            how, _obj, func = struct.unpack_from("<3I", info, 16)
            if how in (MODIFY_RETURN, LSM_MAC):
                out[prog] = (FMOD_RET if how == MODIFY_RETURN else LSM, func)
        elif kind == LINK_CGROUP and struct.unpack_from("<I", info, 24)[0] == LSM_CGROUP:
            out.setdefault(prog, (LSM, 0))
    for prog, info in seen.items():
        if info.get("type") == LSM or prog in out:
            how, func = out.get(prog, (LSM, 0))
            out[prog] = (how, func or info.get("hook") or 0)
    return out


def btf_functions(data: bytes, ids) -> dict[int, str]:
    """Los nombres de esos números del BTF del núcleo, sin guardar los demás tipos. «» si el número es de un módulo."""
    from arx.modules.bpflsm import BTF
    if len(data) < 24:
        raise ValueError("not BTF")
    magic, _ver, _flags, hdr, type_off, type_len, str_off, _str_len = struct.unpack_from("<HBBIIIII", data, 0)
    if magic != 0xEB9F:
        raise ValueError("not BTF")
    want, out = set(ids), {}
    pos, end, strs, number = hdr + type_off, hdr + type_off + type_len, hdr + str_off, 0
    while pos < end and len(out) < len(want):
        number += 1
        name, info = struct.unpack_from("<II", data, pos)
        extra = BTF._EXTRA.get((info >> 24) & 0x1F)
        if extra is None:
            raise ValueError("unknown BTF kind")
        if number in want:
            out[number] = data[strs + name:data.index(b"\0", strs + name)].decode("ascii", "replace")
        pos += 12 + extra(info & 0xFFFF)
    return {**dict.fromkeys(want, ""), **out}


def _named(ids) -> None:
    from arx.modules import bpflsm
    if not (new := {i for i in ids if i} - _funcs.keys()):
        return
    try:
        with open(bpflsm.BTF_PATH, "rb") as f:
            got = btf_functions(f.read(), new)
    except (OSError, ValueError, struct.error) as err:   # se vuelve a mirar a la siguiente
        vitals.swallowed("tracehooks._named", err)
        return
    if len(_funcs) + len(got) > FUNCS_MAX:
        _funcs.clear()
    _funcs.update(got)


def _place(func: int) -> str:
    if not func or func not in _funcs:
        return "?"
    return _funcs[func].removeprefix("bpf_lsm_") or "module"


def severity(how: str, place: str) -> str:
    return "high" if how == LSM or place.startswith(("security_", *SYSCALL)) else "med"


# ── de quién es ──────────────────────────────────────────────────────────────
def _accepted(of: dict, sets: dict) -> bool:
    """¿Es un programa o una imagen que ya se aceptó para cargar código en el núcleo?"""
    from arx.modules import exeid, fusefence, knownunits
    if of["who"].startswith("image:"):
        return of["who"][6:] in knownunits._pairs(sets.get("unit_images"), " ")
    if not of["who"].startswith("unit:") or (st := fusefence.stat_proc_exe(of["pid"])) is None:
        return False
    one = knownunits.Piece((of["exe"],), lambda: (exeid._sum(f"/proc/{of['pid']}/exe", st) or "", ""), why="unpackaged")
    return knownunits.origin({"": one}, knownunits._pairs(sets.get("unit_programs"), " sha256:"), {})[""][0] is True


def _judge(prog: int, name: str, how: str, place: str, pids: list[int], pin: str | None, tag: str) -> dict:
    """De quién es ese programa: `of`, lo que se apunta (no cambia con el idioma ni al recrear un contenedor); `label` y `who`, lo
    que se lee. `sure`: todos los que lo tienen son el programa de su paquete; None si ahora no se sabe."""
    from arx.modules import rawsock
    if not pids and not pin and prog <= KERNEL_FIRST and (name, how, place) in KERNEL:
        return {"who": tr("the kernel"), "of": "kernel", "label": tr("the kernel"), "sure": True, "learn": True, "ofs": [], "alone": ""}
    ofs = [of for p in pids[:8] if (of := rawsock._owner(p))]
    alone = f"{printable(pin)}#{tag}" if pin else ""
    if others := [of for of in ofs if of["pid"] != 1]:      # el primero del sistema guarda descriptores de sus servicios
        ofs = others
    elif ofs and (name[:15], place) not in SYSTEMD:
        return {"who": ofs[0]["label"], "of": ofs[0]["who"], "label": ofs[0]["label"], "sure": False, "learn": True, "ofs": [], "alone": alone}
    if not ofs:
        return {"who": "", "of": alone or "?", "label": alone or "?", "sure": False, "learn": False, "ofs": [], "alone": alone}
    each = [rawsock.packaged(of) for of in ofs]
    return {"who": ", ".join(dict.fromkeys(f"{of['label']} ({printable(of['program'])})" for of in ofs)),
            "of": ", ".join(sorted({of["who"] for of in ofs})), "label": ", ".join(sorted({of["label"] for of in ofs})),
            "alone": alone, "ofs": ofs,
            "sure": False if False in each else None if None in each else True,
            "learn": all(of["who"].startswith(OWNED) for of in ofs)}


def scan(infos, told=()) -> None:
    """Los programas que deciden ahora en el núcleo. `infos`: los enlaces (nethooks.link_infos); `told`: de los que ya avisó check_bpf."""
    from arx.modules import rootcheck, selfprotect
    seen, mine = rootcheck._state["bpf_seen"], selfprotect.arx_bpf_ids()
    found = {p: at for p, at in hooked(infos, seen).items() if p and p not in mine}
    ours, late = rootcheck.of_arx({p for p in found if p not in _whose and p not in told})
    for p in ours | late:
        del found[p]
    _late.clear()
    _late.update(late)
    for gone in _whose.keys() - found.keys():
        del _whose[gone]
    _named(func for _how, func in found.values())
    asking = [p for p in found if p not in _whose or _whose[p]["sure"] is None and _whose[p]["asked"] < ASK]
    held = rootcheck.bpf_held(links=True) if asking else {}
    pins = rootcheck.bpf_pinned() if asking else {}
    now = []
    for prog, (how, func) in sorted(found.items()):
        info, place = seen.get(prog) or rootcheck.bpf_prog_info(prog) or {}, _place(func)
        name = printable(info.get("name") or "?")
        if prog in asking:
            asked = _whose[prog]["asked"] if prog in _whose else 0
            _whose[prog] = {**_judge(prog, name, how, place, held.get(prog) or [], pins.get(prog), str(info.get("tag") or "?")), "asked": asked + 1}
        of = _whose[prog]
        what = f"{how} {place} · {name}"
        now.append({"item": f"{what} ({of['of']})", "shown": f"{what} ({of['label']})", "kept": f"{what} ({of['alone']})" if of["alone"] and of["ofs"] else "", "sev": severity(how, place),
                    "prog": prog, "told": prog in told, "native": of["of"] == "kernel", **{k: of[k] for k in ("who", "sure", "learn", "ofs")},
                    "wait": of["sure"] is None and of["asked"] < ASK})
    _now["hooks"] = now


def items() -> list[str]:
    """Para el estado: todos los que no son de Arx."""
    return sorted({h["shown"] for h in _now["hooks"] or ()})


# ── lo que se dice ───────────────────────────────────────────────────────────
def _finding(sev: str, hooks: list[dict]) -> dict:
    names, same = sorted({h["shown"] for h in hooks}), sorted({h["item"] for h in hooks})
    said = "; ".join(names[:SHOWN]) + (tr(" and {n} more", n=len(names) - SHOWN) if len(names) > SHOWN else "")
    who = ", ".join(dict.fromkeys(h["who"] for h in hooks if h["who"]))
    return {"sev": sev, "kind": "bpf_hook_new", "target": {"hooks": names[:32], "prog_id": sorted(h["prog"] for h in hooks)[:32], **({"by": who} if who else {})},
            "fp_key": "bpf_hook_new|" + hashlib.sha256("\n".join(same).encode("utf-8", "surrogateescape")).hexdigest()[:12],
            "detail": tr("a BPF program decides or changes what the kernel answers: {items}", items=said) +
            (tr(" (loaded by {who})", who=who) if who else tr("; no process has it open"))}


def findings(sets: dict, learning: bool = False) -> list[dict]:
    """Lo nuevo. Mientras se aprende, lo de un servicio o un contenedor se apunta; lo que no es de nadie, o lo puso una persona, se dice."""
    from arx.modules import baseline
    if _now["hooks"] is None:
        return []
    known, first = sets.get(SET), sets.get(SET) is None
    if first and (_late or any(h["wait"] for h in _now["hooks"])):     # lo que ya estaba se apunta de una vez, sabiendo de quién es
        return []
    fresh = [h for h in _now["hooks"] if h["item"] not in (known or ()) and not h["told"] and not h["wait"]]
    ours = [h for h in fresh if h["sure"] or (h["learn"] and (learning or first)) or h["ofs"] and all(_accepted(of, sets) for of in h["ofs"])]
    take = [i for h in ours for i in (h["item"], h["kept"]) if i]
    if first:
        baseline.adopt_items(SET, dict.fromkeys(take))
    elif take:
        baseline.update_items(SET, dict.fromkeys(take))
    out = []
    if (say := [h for h in ours if not h["native"]]) and (first or learning):      # lo que trae el núcleo se apunta y no se cuenta
        out.append({**_finding("info", say), "why": tr("it was already there: Arx takes it as normal")})
    if new := [h for h in fresh if h not in ours]:
        out.append({**_finding("high" if any(h["sev"] == "high" for h in new) else "med", new), "set": SET, "item": SEP.join(sorted({h["item"] for h in new})),
                    "why": tr("it can allow, refuse or change operations of the whole server, Arx's included. A sensor of the system or of the "
                              "containers does it by design: if it is yours, arx accept. If it is not, look at it with  bpftool prog show id "
                              "{id}  and at who started the program that loaded it", id=min(h["prog"] for h in new))})
    return out
