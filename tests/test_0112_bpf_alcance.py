"""0.1.2 · cada programa BPF que ensambla Arx pasa el análisis de flujo del verificador: ninguna instrucción
inalcanzable, ningún salto fuera del programa ni al medio de una instrucción doble, y nada que caiga por el final.

El verificador rechaza el programa ENTERO por una sola instrucción inalcanzable («unreachable insn N»): así quedaron
sin cargar memexec y mmapx en los núcleos donde su variante dormible no carga (sin bpf_ima_file_hash, 5.11-5.17), porque
la excepción de runc por inodo dejaba un bloque al que nada saltaba. Esta prueba recorre el grafo de saltos de lo
ensamblado (como check_cfg del núcleo) para cada programa de kguard, kshield, bpflsm, kbrake, modguard y bindtrace,
en todas sus variantes (dormible o no, con y sin los mapas y desplazamientos opcionales, sin BTF de la tarea).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import (bindtrace, bpfgrant, bpflsm, bpflsm_hist, coreguard, cryptprobe, custodybook, dnsasked,  # noqa: E402
                         doctor, execscript, hookmode, kbrake, keepguard, kguard, kshield, landtrace, modguard, origin, ownmark, piprun, procguard, readerlog, resumeguard,
                         rushguard, sealedcopy, selfprotect, smbprobe, sysctlguard, tpmlock, unitchain, unithome, unitpowers,
                         webopen)
from test_0112_lim_kernel import OFF  # noqa: E402


def cfg_problems(code: bytes) -> list[str]:
    """Lo que check_cfg del núcleo rechazaría: instrucciones inalcanzables desde la 0, saltos fuera del programa o al
    segundo hueco de un ld_imm64, y un camino que sigue más allá de la última instrucción."""
    if len(code) % 8:
        return ["longitud no múltiplo de 8"]
    n = len(code) // 8
    succ: dict[int, list[int]] = {}
    i = 0
    while i < n:
        op = code[8 * i]
        off = struct.unpack_from("<h", code, 8 * i + 2)[0]
        imm = struct.unpack_from("<i", code, 8 * i + 4)[0]
        cls = op & 0x07
        if op == 0x18:                                   # ld_imm64: dos huecos
            succ[i] = [i + 2] + ([i + 1 + imm] if code[8 * i + 1] >> 4 == 4 else [])     # la función que se pasa a otra
            i += 2
            continue
        if cls in (0x05, 0x06):                          # JMP, JMP32
            if op == 0x95:                               # exit
                succ[i] = []
            elif op == 0x85:                             # call (bpf a bpf si src = 1)
                succ[i] = [i + 1] + ([i + 1 + imm] if code[8 * i + 1] >> 4 == 1 else [])
            elif op == 0x05:                             # ja
                succ[i] = [i + 1 + off]
            elif op == 0x06:                             # gotol (ja de 32 bits)
                succ[i] = [i + 1 + imm]
            else:
                succ[i] = [i + 1, i + 1 + off]
        else:
            succ[i] = [i + 1]
        i += 1
    out = []
    for at, targets in succ.items():
        for t in targets:
            if t == n:
                out.append(f"insn {at}: sigue más allá del final")
            elif t not in succ:
                out.append(f"insn {at}: salta a {t}, fuera del programa o dentro de un ld_imm64")
    # las llamadas de vuelta (ld_imm64 con BPF_PSEUDO_FUNC, la de bpf_for_each_map_elem): el núcleo las recorre como
    # subprogramas, desde su primera instrucción
    seen, todo = set(), [0] + [i + 1 + struct.unpack_from("<i", code, 8 * i + 4)[0] for i in succ
                               if code[8 * i] == 0x18 and code[8 * i + 1] >> 4 == 4]
    while todo:
        x = todo.pop()
        if x in seen or x not in succ:
            continue
        seen.add(x)
        todo.extend(succ[x])
    out += [f"insn {x} inalcanzable" for x in sorted(set(succ) - seen)]
    return out


class AnyOff(dict):
    """Desplazamientos de mentira: cualquiera que se pida existe (así se ensamblan TODAS las ramas opcionales)."""

    def __missing__(self, key):
        return 8

    def get(self, key, default=None):
        return self[key]


class AnyFds(dict):
    """Mapas de mentira: cualquiera que se pida existe."""

    def __missing__(self, key):
        return 7

    def __contains__(self, key):
        return True

    def get(self, key, default=None):
        return self[key]


FULL_OFF = AnyOff(OFF)


def _keys(fn) -> tuple:
    """Los nombres de mapa de un fds_dict (o del dict literal que arma un __init__), leídos de su código: si producción
    añade un mapa, esta prueba lo recorre sin que nadie se acuerde de añadirlo aquí."""
    import inspect
    import re
    return tuple(dict.fromkeys(re.findall(r'"([a-z_]+)":\s*self\.', inspect.getsource(fn))))


# Lo que pasa producción (revisión rev-kshield-gatepin, S1): kguard.KernelCover arma sus mapas propios, los de la sesión
# (SessionMaps), los del escudo (ShieldMaps, todos o ninguno), del linaje solo credexp y shield_state, y «pending» cuando
# carga el rastreador de commit_creds (solo con linaje); «fcaps» falta cuando el verificador rechaza la exención
OWN = _keys(kguard.KernelCover.__init__)
SESSION = _keys(kguard.SessionMaps.fds_dict)
SHIELD = _keys(kshield.ShieldMaps.fds_dict)
LINEAGE = _keys(kshield.Lineage.fds_dict)
COPIES = _keys(sealedcopy.Answers.fds_dict)
UNITS = {"homes": 63, "units": 64}                        # unithome.Homes.lsm_fds: van juntos, o ninguno


def _fds(names, base=3) -> dict:
    return {k: base + i for i, k in enumerate(names)}


def kguard_fdsets():
    """Cada combinación que KernelCover puede pasar: escudo (sí/no) × linaje (sí/no) × pending (solo con linaje) ×
    fcaps (sí/no) × los de las copias selladas (solo con escudo) × las unidades (solo con linaje)."""
    import itertools
    for shield, lineage, pending, fcaps, copies, units in itertools.product((True, False), repeat=6):
        if (pending or units) and not lineage or copies and not shield:
            continue
        d = _fds(OWN + tuple(k for k in SESSION if k != "fcaps"))
        if fcaps:
            d["fcaps"] = 90
        if shield:
            d.update(_fds(SHIELD, 40))
        if copies:
            d.update(_fds(COPIES, 70))
        if lineage:
            d.update(credexp=60, shield_state=61)
        if pending:
            d["pending"] = 62
        if units:
            d.update(UNITS)
        name = f"escudo={shield} linaje={lineage} pending={pending} fcaps={fcaps} copias={copies} unidades={units}"
        yield name, d, shield, lineage


# lockdown_reason como los dan los núcleos con el gancho (5.11-5.13 aún sin los dos de BPF)
LOCKDOWNS = {"completo": OFF["lockdown"],
             "5.11-5.13": {k: v for k, v in OFF["lockdown"].items() if "BPF" not in k}}


def sweep(check=None, extra: dict | None = None) -> tuple[list, list]:
    """_sweep con los programas de cada modo (hookmode): los del gancho LSM y los de la función que lo llama. Los que son
    iguales en los dos se analizan una vez."""
    check, known = check or cfg_problems, {}

    def once(code):
        if code not in known:
            known[code] = check(code)
        return known[code]

    bad, errs = [], []
    for how in (hookmode.LSM, hookmode.FMODRET):
        with mock.patch.object(hookmode, "mode", lambda: how):
            for all_, some in zip((bad, errs), _sweep(once, extra)):
                all_ += [(what if how == hookmode.LSM else f"{what} ({how})", said) for what, said in some]
    return bad, errs


def _sweep(check, extra: dict | None = None) -> tuple[list, list]:
    """Todos los programas en todas sus variantes de producción. ([(qué, problemas)], [(qué, excepción)]). `check`: el
    análisis de cada programa (el de flujo, si no se da); `extra`: desplazamientos que se imponen a todos (un centinela)."""
    extra = extra or {}
    O = {**OFF, **extra}
    FO = AnyOff(O)
    bad, errs = [], []

    def run(what, build):
        try:
            code = build()
        except Exception as e:  # noqa: BLE001 - se cuenta como fallo, nunca se traga
            errs.append((what, f"{type(e).__name__}: {e}"))
            return
        p = check(code)
        if p:
            bad.append((what, p[:3]))

    # kguard (con los filtros del escudo dentro), todas las combinaciones
    for hook in kguard.HOOKS:
        for name, fds, shield, lineage in kguard_fdsets():
            if hook in kguard.SHIELD_HOOKS and not shield:
                continue                                  # sin sus mapas, el escudo no se carga
            if hook == "credexec" and not lineage:
                continue                                  # «needs the lineage tracepoints»
            for sleepable in ((True, False) if hook in kshield.SLEEPABLE else (False,)):
                for task_btf in ((True,) if hook in kguard.SHIELD_HOOKS else (True, False)):
                    for lname, lk in (LOCKDOWNS.items() if hook == "memdev" else (("", O["lockdown"]),)):
                        off = {**O, "lockdown": lk}
                        run(f"kguard {hook} [{name}] dormible={sleepable} btf={task_btf} {lname}",
                            lambda h=hook, o=off, f=fds, s=sleepable, t=task_btf:
                            kguard.program(h, o, {**f, "_sleepable": s}, t))
        if hook == "setgroups":
            for name, fds, *_ in kguard_fdsets():
                run(f"kguard setgroups fentry [{name}]",
                    lambda f=fds: kguard.program("setgroups", O, {**f, "_fentry": True}, True))
    # cada desplazamiento opcional ausente, uno a uno, con todos los mapas
    full = next(d for _n, d, s, lin in kguard_fdsets() if s and lin and "pending" in d and "fcaps" in d)
    for key in [k for k in O if k not in ("hooks", "arg", "lockdown")]:
        off = {**O, key: None}
        for hook in kguard.HOOKS:
            if hook in kshield.FILTERS and key in kshield.needs(hook):
                continue                                  # sin él, ese programa no se ensambla ni se intenta
            for sleepable in ((True, False) if hook in kshield.SLEEPABLE else (False,)):
                what = f"kguard {hook} sin {key} dormible={sleepable}"
                try:
                    code = kguard.program(hook, off, {**full, "_sleepable": sleepable}, True)
                except (TypeError, struct.error) as e:
                    # un desplazamiento obligatorio de un gancho que no es del escudo: kguard.offsets ni lo engancha
                    # (los del escudo dicen los suyos en kshield.needs: ahí, cualquier fallo cuenta)
                    if hook in kshield.FILTERS:
                        errs.append((what, f"{type(e).__name__}: {e}"))
                    continue
                p = check(code)
                if p:
                    bad.append((what, p[:3]))
    # el linaje con SUS mapas de producción (Lineage.fds_dict: lineage_cnt y pending siempre)
    lin = _fds(LINEAGE, 60)
    for name in ("fork_program", "exit_program", "exec_program"):
        for label, fds in (("producción", lin), ("sin lineage_cnt", {k: v for k, v in lin.items() if k != "lineage_cnt"}),
                           ("sin pending", {k: v for k, v in lin.items() if k != "pending"})):
            for off_label, off in (("off", O), ("todo", FO)):
                run(f"{name} [{label}] {off_label}", lambda n=name, f=fds, o=off: getattr(kshield, n)(o, f))
    # los rastreadores con los mapas de kguard de cada combinación que los carga
    for name, fds, shield, lineage in kguard_fdsets():
        if lineage:
            for build in ("track_exec_program", "track_setuid_program"):
                for off_label, off in (("off", O), ("con bprm_executable", {**O, "bprm_executable": 48}),
                                       ("todo", FO)):
                    run(f"{build} [{name}] {off_label}", lambda b_=build, f=fds, o=off: getattr(kshield, b_)(o, f))
        if shield:
            run(f"agent_mark [{name}]", lambda f=fds: kshield.agent_mark_program(O, f))
            run(f"agent_free [{name}]", lambda f=fds: kshield.agent_free_program(f))
            for off_label, off in (("off", O), ("todo", FO)):
                run(f"exe_changed [{name}] {off_label}", lambda f=fds, o=off: kshield.exe_changed_program(o, f, 1))
                if unitpowers.links_ready(off, fds):
                    run(f"script_link [{name}] {off_label}", lambda f=fds, o=off: unitpowers.link_program(o, f))
                    run(f"link_text [{name}] {off_label}", lambda f=fds, o=off: unitpowers.link_text_program(o, f, 2))
    run("track_commit", lambda: kshield.track_commit_program({"credexp": 9, "pending": 10}))
    for vname, (_func, kind, arg) in kshield.VALUABLE_HOOKS.items():
        for fds in ({"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxid": 7, "exempt": 8, "vcreated": 9, "vwritten": 10, "vdir": 11, "vwin": 12, "vout": 13, "vcquota": 14, "vsb": 15, "vanc": 16, "vstop": 17, "vtbudget": 18, "vabudget": 19, "vtotal": 20, "vwinused": 21},
                    {"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxid": 7, "vcreated": 9, "vwritten": 10, "vdir": 11, "vwin": 12, "vout": 13, "vcquota": 14, "vsb": 15, "vanc": 16, "vstop": 17, "vtbudget": 18, "vabudget": 19, "vtotal": 20, "vwinused": 21}):
            run(f"{vname} exempt={'exempt' in fds}", lambda f=fds, k=kind, a=arg: kshield.valuable_program(FO, f, k, a))
    for dirs in ((0,), (0, 2), None):
        run(f"pin_guard {dirs}", lambda d=dirs: kshield.pin_guard_program(FO, AnyFds(_fds(LINEAGE)), d))
    # bpflsm
    off, m = AnyOff({"reasons": {name: i for i, name in enumerate(coreguard.REASONS, 1)}, "kexec_regs": None,
                      "swap_calls": coreguard.SWAP_CALLS["x86_64"],
                      "btrfs": {"btrfs_vfs_inode": 376, "btrfs_root": 0, "btrfs_anon_dev": 864}, **extra}), AnyFds()
    run("gate tmpfs", lambda: bpflsm.program(off, 3, 4, 5))
    run("gate tmpfs, por cuenta", lambda: bpflsm.program(off, 3, 4, 5, 6, by_fd=7))
    btrfs = {"btrfs_vfs_inode": 64, "btrfs_root": 8, "btrfs_anon_dev": 16}
    known = {k: 8 for k in ("file", "f_inode", "i_sb", "i_ino", "i_uid", "s_magic", "s_dev")}
    known["walk"] = {"f_path": 16, "path_dentry": 8, "d_parent": 24, "d_inode": 48}
    for loop in (bpflsm.ZONE_LOOP_DEPTH, 0):
        for bt in (None, btrfs):
            for by in (None, 7):
                run(f"gate, por carpeta loop={loop} btrfs={bt is not None} por cuenta={by is not None}",
                    lambda lo=loop, b_=bt, y=by: bpflsm.program({**known, "btrfs": b_}, 3, 4, 5, 6, 8, 10, loop=lo, by_fd=y))
    for build in (bpflsm.cgfile_program, bpflsm.mkdir_program, bpflsm.setattr_program):
        run(build.__name__, lambda b_=build: b_(off, 3, 4, 5, 6))
    for arg in (0, 1):
        run(f"mount_program arg={arg}", lambda a=arg: bpflsm.mount_program(off, 3, 4, 5, 6, 7, 8, a))
    for dev, ring in ((None, None), (27, None), (27, (5, 6))):   # rev-cgvista3 (3b): el remontaje de cgroup2
        run(f"remount_program dev={dev} ring={bool(ring)}",
            lambda d=dev, r=ring: bpflsm.remount_program(off, 3, 4, 5, 0, d, r))
    for ring in (None, (5, 6)):   # cgvista4: un montaje nuevo de cgroup2 (tras get_tree y por mount(2)) y el aviso
        run(f"cg2opts_program ring={bool(ring)}", lambda r=ring: bpflsm.cg2opts_program(off, 3, 4, 5, 0, 27, r))
    run("newcg2_program", lambda: bpflsm.newcg2_program(off, 3, 4, 5, 2, 3))
    for hook in (bpflsm.CG2_HOOK_MOUNT, bpflsm.CG2_HOOK_REMOUNT):
        run(f"cg2watch_program hook={hook}", lambda h=hook: bpflsm.cg2watch_program(off, 0, 27, (5, 6), h))
    run("arxfile", lambda: bpflsm.arxfile_program(off, 3, 4, 5))
    for exes in (None, 7):
        run(f"devfile exes={exes}", lambda e=exes: bpflsm.devfile_program(off, 3, 4, 5, 6, e))
    run("exewrite", lambda: bpflsm.exewrite_program(off, 3, 4, 5, 7))
    for _hook, build, _name in bpflsm.STRICT_WRITE_PROGRAMS:
        run(build.__name__, lambda b_=build: b_(off, 3, 4, 5, 7))
    for _hook, by_path, _name in bpflsm.TRUNCATE_PROGRAMS:
        run(f"truncate by_path={by_path}", lambda b_=by_path: bpflsm.truncate_program(off, 3, 4, 5, 7, b_))
    for build in (bpflsm.kill_program, bpflsm.ptrace_program):
        run(build.__name__, lambda b_=build: b_(off, 3, 4, 5))
    for arg in (0, 1):   # tpmlock: la guarda de una sola apertura (gancho LSM o BPF_MODIFY_RETURN, el mismo programa)
        run(f"tpmlock.once_program map_arg={arg}", lambda a=arg: tpmlock.once_program(9, off["map_id"], 3, a))
    for _hook, _link, build, _name in bpflsm.SEC_PROGRAMS:
        run(build.__name__, lambda b_=build: b_(off, m))
        if _hook in bpflsm.KEEP_HOOKS and _hook != keepguard.LAZY:
            run(f"{build.__name__} sin btrfs", lambda b_=build: b_(AnyOff({**off, "btrfs": None}), m))
    before = {k: 7 for k in ("who", "files", "pins", "ids", "occupied", "tries", "episode", "knobs", "judged", "lead", "gone",
                             *bpflsm.TREE_MAPS)}      # los mapas del esquema anterior
    for link, build in [(link, build) for hook, link, build, _name in bpflsm.SEC_PROGRAMS
                        if hook not in bpflsm.KEEP_HOOKS] + [        # (los de keepguard, solo con su mapa)
            (link, old) for link in bpflsm_hist.OLD_BUILDS for old in bpflsm.old_builds(link) if not extra]:
        fds = {**before, "keep": 7} if link.startswith("l_keep_") else before
        run(f"{build.__name__} en un conjunto de antes", lambda b_=build, m_=fds: b_(off, m_))
    for lost in ((), ("loginuid",), ("mm",), ("loginuid", "mm"), ("sessionid",), ("s_magic",), ("swap_calls",)):
        for size in (4, 8):
            core = AnyOff({**off, **dict.fromkeys(lost), "kexec_regs": {
                "nr": 64, "nr_size": size, "load_nr": 246, "load_flags": 80, "load_segs": 96, "file_nr": 320, "file_flags": 88}})
            for hook, _link, build, _name in bpflsm.SEC_PROGRAMS:
                if hook in coreguard.HOOKS:
                    run(f"{build.__name__} sin {lost}", lambda b_=build, o=core: b_(o, m))
    for hook in (*custodybook.HOOKS, custodybook.ENTER_HOOK, *custodybook.DISK_HOOKS):
        for in_mode in (True, False):
            run(f"custodybook {hook} event_in_mode={in_mode}", lambda h=hook, e=in_mode: custodybook.program(
                h, AnyOff({**extra, "event_in_mode": e}), AnyFds()))
    # kbrake (cada gancho tiene que ensamblarse: un fallo cuenta), modguard, bindtrace
    koff = AnyOff({"hooks": AnyOff(), "arg": AnyOff(), **extra})
    for hook in kbrake.HOOKS:
        run(f"kbrake {hook}", lambda h=hook: kbrake.program(h, koff, 3, 4, 5, 6))
    for hook in (*rushguard.HOOKS, *(() if hookmode.sleepable() else ("swap",))):
        for cedes in (True, False):
            for bt in (None, AnyOff()):
                for call in (None, (112, 0, 104), (120, 80, None)):        # los registros de la llamada: sin ellos, arm64 y x86
                    run(f"rushguard {hook} cede={cedes} btrfs={bt is not None} registros={call}",
                        lambda h=hook, c=cedes, b_=bt, r=call: rushguard.program(
                            "rename" if h == "swap" else h, AnyOff({**extra, "btrfs": b_, "regs": r}), AnyFds(), c, swap=h == "swap"))
    # los registros de la llamada (kexec_load y kexec_file_load), por arquitectura, o sin poder leerlos; con y sin loginuid
    regs = [None] + [{"nr": 64, "nr_size": size, "load_nr": load, "load_flags": 80, "load_segs": 96, "file_nr": file,
                      "file_flags": 88} for size, load, file in ((8, 246, 320), (4, 104, 294))]
    for lu, kexec in ((lu, k) for lu in (8, None) for k in regs):
        moff = {"arg": AnyOff(), "loginuid": lu, "kexec": kexec}
        for hook, unit in (("read", None), ("load", None), ("read", AnyOff()), ("load", AnyOff())):
            run(f"modguard {hook} loginuid={lu} kexec={kexec} unidad={unit is not None}",
                lambda h=hook, o={**moff, "unit": unit}: modguard.load_program(h, o, 3, 4))
            for parent in (None, 8):
                run(f"modguard {hook} loginuid={lu} kexec={kexec} unidad={unit is not None} con unidades padre={parent}",
                    lambda h=hook, o={**moff, "unit": unit, "group_leader": 8, "start": 16, "real_parent": parent,
                                      "task_flags": 24}: modguard.load_program(h, o, 3, 4, homes=UNITS))
        run(f"modguard request loginuid={lu}", lambda o=moff: modguard.request_program(o, 3, 4))
        run(f"modguard request con puertas loginuid={lu}",
            lambda o={**moff, "arg": AnyOff(), "ident": AnyOff()}: modguard.request_program(o, 3, 4, 5, 6))
    run("modguard bpf", lambda: modguard.bpf_program(koff, 3, 4, 5))
    for unit in (None, AnyOff()):
        run(f"modguard kexec_mem unidad={unit is not None}",
            lambda u=unit: modguard.kexec_mem_program(AnyOff({"arg": AnyOff(), "ident": AnyOff(), "unit": u}), 3, 4, 5))
    who = AnyOff({"ctime_nsec_w": 4, **extra})
    for name, fields in (("sin quién", None), ("con quién", who), ("ctime en 8", AnyOff({"ctime_nsec_w": 8, **extra}))):
        known = AnyOff({**koff, "who": fields})
        run(f"modguard bpf con cargas, {name}",
            lambda o=known: modguard.bpf_program(o, 3, 4, 5, 6, AnyFds(), 7, 8))
        full = AnyOff({**koff, "ident": AnyOff(), "who": fields})
        for homes in (None, UNITS):
            for task_btf in (True, False):
                run(f"modguard bpf entero, {name} btf={task_btf} unidades={homes is not None}",
                    lambda o=full, t=task_btf, h=homes: modguard.bpf_program(
                        o, 3, 4, 5, 6, AnyFds(), 7, 8, 9, 10, 11, t, 12, h))
            for asks, asked in ((False, None), (True, 9), (True, None)):       # bpfgrant: el gancho de la carga concedida
                g = {"arg": 1, "asks": asks, "asked_fd": asked}
                how = f"asks={asks} asked={asked} unidades={homes is not None}, {name}"
                run(f"bpfgrant {how}", lambda g_=g, o=full, h=homes: bpfgrant.program(o, g_, 6, AnyFds(), 7, 8, 10, h, 4))
                for hold in (None, 9):
                    run(f"modguard bpf con bpfgrant hold={hold} {how}",
                        lambda g_=g, o=full, h=homes, x=hold: modguard.bpf_program(
                            o, 3, 4, 5, 6, AnyFds(), 7, 8, x, 10, 11, True, 12, h, g_))
    run("bindtrace", lambda: bindtrace.program(koff, 3))
    # origin: con todo, y sin cada desplazamiento del que puede prescindir
    for gone in ((), ("auid", "ses"), ("bprm_file",)):
        ooff = AnyOff({**extra, **dict.fromkeys(gone)})
        run(f"origin exec sin={gone}", lambda o=ooff: origin.exec_program(o, 3, 4, 5))
        run(f"origin fork sin={gone}", lambda o=ooff: origin.fork_program(o, 3))
        for nsec in (("nsec",), ("shifted", "shift")):                    # con el reloj de las fechas, de una forma y de la otra
            tk = dict.fromkeys(("seq", "sec", "to_mono", *nsec), 0xFFFF800011110040)
            run(f"origin exec {nsec} sin={gone}", lambda o=ooff, k=tk: origin.exec_program(o, 3, 4, 5, k))
            run(f"origin fork {nsec} sin={gone}", lambda o=ooff, k=tk: origin.fork_program(o, 3, k))
    run("origin listen", lambda: origin.listen_program(koff, 3, 4))
    run("origin files", lambda: origin.files_program(koff, 3))
    for regs_at in ((0, 8), (112, 104)):
        run(f"origin closed regs={regs_at}", lambda r=regs_at: origin.closed_program(koff, 3, 4026531840, r))
    # 0.1.2 · bpf_nulos: lo que el barrido aún no veía. La subida por las zonas del gate, cada variante
    for bt in (None, AnyOff(extra)):
        zoff = AnyOff({**extra, "walk": AnyOff(extra), "btrfs": bt})
        for loop in (bpflsm.ZONE_LOOP_DEPTH, 0):
            for zdeep, hb in ((None, None), (10, 11), (10, None)):
                run(f"gate zonas loop={loop} btrfs={bt is not None} zdeep={zdeep} hb={hb}",
                    lambda o=zoff, lp=loop, d=zdeep, h=hb: bpflsm.program(o, 3, 4, 5, h, 8, d, lp))
    # el resto del freno de los árboles valiosos: los ganchos de traza, la variante sin el kfunc, los guardas
    for kind in ("mkdir", "mkwrite", "mprotect"):
        run(f"valuable {kind}", lambda k=kind: kshield.valuable_program(FO, AnyFds(), k, 0))
        run(f"valuable {kind} sin kf_rdonly_cast",
            lambda k=kind: kshield.valuable_program(AnyOff({**O, "kf_rdonly_cast": None}), AnyFds(), k, 0))
    for vname, (_func, kind, arg) in kshield.VALUABLE_HOOKS.items():
        run(f"{vname} con todos los mapas", lambda k=kind, a=arg: kshield.valuable_program(FO, AnyFds(), k, a))
    for kind in ("kill", "ptrace"):
        run(f"valuable_guard {kind}", lambda k=kind: kshield.valuable_guard_program(FO, AnyFds(), k))
    # los demás módulos que ensamblan programas
    aoff = AnyOff(extra)
    for build in (execscript.check_program, execscript.exec_program, execscript.fork_program,
                  execscript.free_program):
        run(f"execscript {build.__name__}", lambda b_=build: b_(aoff, AnyFds()))
    # lo que ha ejecutado cada unidad (unitchain): con sus mapas, y como en un núcleo que no lo lleva
    follow = AnyOff({**extra, "ctime_nsec_w": 8, "hooks": {h: AnyOff() for h in unitchain.LSM.values()}, "reads": [17, 18],
                     **dict.fromkeys(("filename", "interp", "buf", "file", "arg_start", "arg_end", "env_start", "env_end",
                                      "f_mode", "f_path", "path_dentry", "d_inode", "d_name", "qstr_name", "mm", "exe_file",
                                      "f_inode", "i_ino", "i_gen", "i_sb", "s_dev", "ctime_sec", "ctime_nsec"), 8)})
    whole, plain = AnyFds(), {"homes": 3, "units": 4, "execs": 5, "state": 6}
    for build in (unithome.fork_program, unithome.exec_program, unithome.free_program):
        for lu in (8, None):
            for how, fds in (("con la cadena", whole), ("sin la cadena", plain)):
                run(f"unithome {build.__name__} loginuid={lu} {how}",
                    lambda b_=build, x=lu, f=fds: b_(AnyOff({**follow, "loginuid": x, "chain": follow}), f))
    for width in (4, 8):
        o = AnyOff({**follow, "ctime_nsec_w": width})
        for build in (unitchain.first_program, unitchain.open_program, unitchain.attr_program, unitchain.trace_program,
                      unitchain.moved_program):
            run(f"unitchain {build.__name__} ctime={width}", lambda b_=build, o_=o: b_(o_, whole))
        for path in (True, False):
            run(f"unitchain map_program ctime={width} path={path}", lambda o_=o, p=path: unitchain.map_program(o_, whole, p))
        for hook in ("bpf", "locked_down"):
            run(f"unitchain held_program {hook} ctime={width}", lambda o_=o, h=hook: unitchain.held_program(o_, whole, h))
    run("ownmark", lambda: ownmark.program(7, 3, 4))
    run("piprun", lambda: piprun.program(aoff, 3))
    for ring in (None, 6):
        for scripts in (None, 7):
            run(f"readerlog ring={ring} scripts={scripts}",
                lambda r=ring, sc=scripts: readerlog.program(aoff, 3, 4, 5, r, sc))
    for ident in (None, 4):
        for over in (None, (5, 6)):
            for task_btf in (True, False):
                run(f"smbprobe ptrace ident={ident} over={over} btf={task_btf}",
                    lambda i=ident, ov=over, t=task_btf: smbprobe.ptrace_program(aoff, 3, i, ov, t))
    run("smbprobe task_free", lambda: smbprobe.task_free_program(aoff, 3))
    run("cryptprobe ret", lambda: cryptprobe.program(3, 4, 80, aoff, list(range(1, 2 + cryptprobe.WORDS))))
    for eoff, exes, mains, tainted, over in ((None, None, None, None, None), (aoff, 4, 5, 6, (7, 8))):
        run(f"smbprobe entry off={eoff is not None}",
            lambda o=eoff, e=exes, mn=mains, t=tainted, ov=over: smbprobe.entry_program(
                3, 16, off=o, exes_fd=e, mains_fd=mn, tainted_fd=t, over_fds=ov))
        run(f"smbprobe ret off={eoff is not None}",
            lambda o=eoff, e=exes, mn=mains, t=tainted, ov=over: smbprobe.program(
                3, 16, 4, 5, off=o, exes_fd=e, mains_fd=mn, tainted_fd=t, over_fds=ov))
    # procguard: por arquitectura, con el dueño de las señales dentro de `file` o aparte, y con y sin los opcionales
    for machine, syscall in (("x86_64", 120), ("aarch64", 288)):
        for owner_file in (None, 8):
            for lost in ((), ("f_path",), ("exe_file",), ("f_path", "exe_file")):
                poff = AnyOff({"machine": machine, "syscall": syscall, "owner_file": owner_file, **extra,
                               **dict.fromkeys(lost)})
                for what, build in (
                        ("fowner", lambda o: procguard.fowner_program(o, 3)), ("sigio", lambda o: procguard.sigio_program(o, 3, 4, 5)),
                        *((w, lambda o, w=w: procguard.limit_program(o, 3, 4, 5, w)) for w in procguard.LIMITS),
                        ("files", lambda o: procguard.files_program(o, 3, 4, 5, 6, 7)),
                        ("files sin demonios", lambda o: procguard.files_program(o, 3, 4, 5, 6)),
                        ("perf", lambda o: procguard.perf_program(o, 3, 4)),
                        ("notify", lambda o: procguard.notify_program(o, 3, 4, 5))):
                    run(f"procguard {what} {machine} {owner_file} sin {lost}", lambda b_=build, o=poff: b_(o))
    run("sysctlguard", lambda: sysctlguard.program(aoff, AnyFds()))
    run("sysctlguard reference", sysctlguard.reference)
    run("hookmode probe", lambda: hookmode.probe_program(3))
    for kind in resumeguard.HOOKS:
        run(f"resumeguard {kind}", lambda k=kind: resumeguard.deny_program(k, aoff, 3))
    run("resumeguard told", lambda: resumeguard.told_program(aoff, 3, 4, 5))
    for hook, (_op, what) in landtrace.HOOKS.items():
        for group, caller in ((None, False), (b"nginx.service", False), (None, True)):
            run(f"landtrace {hook} {group} {caller}", lambda h=hook, w=what, g=group, c=caller: landtrace.program(
                h, [p for p, _how in w] or ["x"], aoff, {"ctl": 3, "seen": 4, "records": 5, "answers": 6}, group=g,
                caller=c))
        run(f"landtrace answer {hook}", lambda h=hook: landtrace.answer_program(h, 6, 80))
    run("webopen", lambda: webopen.program(aoff, 3, 4))
    dfds = {"ring": 3, "lost": 4, "rate": 5, "scratch": 6, "paths": 7}
    run("dnsasked", lambda: dnsasked.asked_program(aoff, dfds))
    run("dnsasked boxed", lambda: dnsasked.boxed_program(dfds))
    return bad, errs


class Analyzer(unittest.TestCase):
    """El propio análisis: lo que el verificador rechaza, aquí también."""

    def test_finds_unreachable_code(self):
        code = bpflsm.assemble([bpflsm.mov_imm(0, 0), bpflsm.exit_(), bpflsm.mov_imm(0, 1), bpflsm.exit_()])
        self.assertEqual(cfg_problems(code), ["insn 2 inalcanzable", "insn 3 inalcanzable"])

    def test_finds_a_fall_off_the_end(self):
        self.assertIn("insn 0: sigue más allá del final", cfg_problems(bpflsm.mov_imm(0, 0)))

    def test_finds_a_jump_into_a_double_instruction(self):
        code = bpflsm.insn(0x05, 0, 0, 1) + bpflsm.ld_map_fd(1, 3) + bpflsm.exit_()
        self.assertTrue(any("dentro de un ld_imm64" in p for p in cfg_problems(code)))

    def test_a_callback_is_reachable_through_its_pseudo_func(self):
        cb = bpflsm.insn(0x18, 2, 4, 0, 3) + bpflsm.insn(0, 0, 0, 0, 0)    # r2 = la llamada de vuelta (pc + 1 + 3)
        code = bpflsm.assemble([cb, bpflsm.mov_imm(0, 0), bpflsm.exit_(), bpflsm.mov_imm(0, 0), bpflsm.exit_()])
        self.assertEqual(cfg_problems(code), [])
        plain = bpflsm.insn(0x18, 2, 0, 0, 3) + bpflsm.insn(0, 0, 0, 0, 0)  # un ld_imm64 cualquiera: no lleva a nada
        code = bpflsm.assemble([plain, bpflsm.mov_imm(0, 0), bpflsm.exit_(), bpflsm.mov_imm(0, 0), bpflsm.exit_()])
        self.assertEqual(cfg_problems(code), ["insn 4 inalcanzable", "insn 5 inalcanzable"])

    def test_clean_program(self):
        code = bpflsm.assemble([("jeq_imm", 1, 0, "a"), bpflsm.mov_imm(0, 1), "a", bpflsm.exit_()])
        self.assertEqual(cfg_problems(code), [])


class EveryProgram(unittest.TestCase):
    def test_production_map_names_are_read(self):
        """Los juegos de mapas salen del código de producción, con lo que la revisión echó en falta."""
        self.assertIn("pending", LINEAGE)
        self.assertIn("lineage_cnt", LINEAGE)
        self.assertIn("fcaps", SESSION)
        self.assertTrue({"state", "log", "sgids"} <= set(OWN), OWN)
        self.assertTrue({"exempt", "hashes", "anon_ok"} <= set(SHIELD), SHIELD)

    def test_every_variant_of_every_program_is_clean(self):
        bad, errs = sweep()
        self.assertEqual(errs, [])
        self.assertEqual(bad, [])

    def test_runtime_exception_without_hash_has_no_dead_block(self):
        """El caso que se escapó: sin dormir (o sin `hashes`), con y sin quien compare las copias selladas."""
        self.assertEqual(len(COPIES), 3)
        for _n, fds, shield, _lin in kguard_fdsets():
            for hook in kshield.SLEEPABLE if shield else ():
                for f in ({**fds, "_sleepable": False}, {k: v for k, v in fds.items() if k != "hashes"}):
                    self.assertEqual(cfg_problems(kguard.program(hook, OFF, f)), [], hook)


class TheMarks(unittest.TestCase):
    def test_each_mark_says_one_thing(self):
        """Lo negado llega al guardián con un número (`sig`) por cada cosa: dos con el mismo dirían la una por la otra."""
        marks = {name: value for name, value in vars(bpflsm).items() if name.endswith("_MARK") and isinstance(value, int)}
        self.assertGreater(len(marks), 12)
        self.assertEqual(sorted(marks.values()), sorted(set(marks.values())), marks)
        self.assertFalse([n for n, v in marks.items() if not 65 <= v <= 255], "por encima de las señales de verdad")


class SweepCatchesWhatTheReviewMeasured(unittest.TestCase):
    """La revisión metió un bloque muerto en tres variantes de producción y la prueba anterior pasaba. Esta no."""

    def found(self, needle: str) -> list:
        bad, _errs = sweep()
        return [w for w, _p in bad if needle in w]

    def test_dead_block_in_the_lineage_with_lineage_cnt(self):
        real = kshield._count_failed

        def dead(fds, slot, done):
            out = real(fds, slot, done)
            return out + [("ja", done), bpflsm.mov_imm(0, 7)] if out else out
        with mock.patch.object(kshield, "_count_failed", dead):
            self.assertTrue(self.found("[producción]"))

    def test_dead_block_in_exit_program_with_pending(self):
        real = kshield.exit_program

        def dead(off, fds):
            code = real(off, fds)
            return code + bpflsm.mov_imm(0, 7) if "pending" in fds else code
        with mock.patch.object(kshield, "exit_program", dead):
            self.assertTrue(self.found("exit_program [producción]"))

    def test_dead_block_in_setuid_with_pending(self):
        real = kshield.setuid_track

        def dead(off, fds):
            out = real(off, fds)
            return out + [("ja", "dead_x"), bpflsm.mov_imm(0, 7), "dead_x"] if "pending" in fds else out
        with mock.patch.object(kshield, "setuid_track", dead):
            self.assertTrue(self.found("kguard setuid [escudo=True linaje=True pending=True"))


class NotSilent(unittest.TestCase):
    """Un programa del escudo que no carga se dice en `arx doctor` (y ya en `arx protect modules status`, en el hallazgo
    kernel_shield_degraded cada 5 min y en el latido del testigo), con el motivo que dio el núcleo."""

    def setUp(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d})   # su propio estado y configuración
        env.start()
        self.addCleanup(env.stop)

    def doc(self, st):
        from arx import i18n
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        with mock.patch.object(selfprotect, "ask_gate", return_value=st):
            return doctor.check_kshield({})

    def test_a_program_the_verifier_refused_is_a_warning_with_its_reason(self):
        st = {"kcover": ["setuid", "memopen"], "kcover_missing": {"memexec": "[Errno 22] Invalid argument: unreachable "
                                                                             "insn 66"},
              "lineage": ["fork"], "shield_verified": {"ok": 14, "total": 14, "bad": [], "canary": True}}
        c = self.doc(st)
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("memexec", c["detail"])
        self.assertIn("unreachable insn 66", c["detail"])
        self.assertIn("arx protect modules status", c["fix"])

    def test_a_link_that_is_no_longer_its_own_too(self):
        st = {"kcover": ["setuid"], "kcover_missing": {}, "lineage": ["fork"],
              "shield_verified": {"ok": 13, "total": 14, "bad": ["mmapx"], "canary": True}}
        c = self.doc(st)
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("mmapx", c["detail"])

    def test_complete_shield_is_ok(self):
        st = {"kcover": ["setuid", "memexec", "mmapx"], "kcover_missing": {}, "lineage": ["fork"],
              "shield_verified": {"ok": 16, "total": 16, "bad": [], "canary": True}}
        c = self.doc(st)
        self.assertEqual(c["status"], doctor.OK)
        self.assertIn("16/16", c["detail"])

    def test_gate_silent_or_shield_off_is_not_a_false_alarm(self):
        self.assertEqual(self.doc(None)["status"], doctor.OK)
        c = self.doc({"kcover": None, "kcover_why": "the bpf LSM is not active", "kcover_failed": False})
        self.assertEqual(c["status"], doctor.OK)
        self.assertIn("bpf LSM", c["detail"])

    def test_nothing_of_the_shield_loaded_because_it_failed_is_a_warning(self):
        """Revisión S2.1: KernelCover entero falló (kcover None con su motivo): no es «apagado»."""
        why = "BpfError: [Errno 0] no kernel-cover program could load: memexec: unreachable insn 66"
        c = self.doc({"kcover": None, "kcover_why": why, "kcover_failed": True})
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("unreachable insn 66", c["detail"])

    def test_a_module_guard_that_failed_is_a_warning_with_the_rest_loaded_or_not(self):
        why = "PermissionError: [Errno 1] Operation not permitted"
        whole = {"kcover": ["setuid"], "kcover_missing": {}, "lineage": ["fork"],
                 "shield_verified": {"ok": 1, "total": 1, "bad": [], "canary": True}}
        for st in (whole, {"kcover": None, "kcover_failed": False}):
            with self.subTest(st=st):
                c = self.doc({**st, "modguard_failed": True, "modguard_why": why})
                self.assertEqual(c["status"], doctor.WARN)
                self.assertIn("module_guard", c["detail"])
                self.assertIn(why, c["detail"])

    def test_a_hook_loaded_in_a_lesser_variant_is_a_warning(self):
        """Revisión S2.2: cargado solo apuntando («nolu») porque el verificador rechazó la variante completa."""
        st = {"kcover": ["setuid", "memexec"], "kcover_missing": {}, "lineage": ["fork"],
              "kcover_degraded": {"setuid": "loaded without the login session (only records): Permission denied"},
              "shield_verified": {"ok": 3, "total": 3, "bad": [], "canary": True}}
        c = self.doc(st)
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("setuid", c["detail"])
        self.assertIn("only records", c["detail"])

    def test_the_five_minute_finding_says_it_too(self):
        from arx.modules import kcover
        for st, needle in (({"kcover": None, "kcover_why": "no kernel-cover program could load", "kcover_failed": True},
                            "kernel_cover"),
                           ({"kcover": ["setuid"], "kcover_missing": {}, "lineage": ["fork"],
                             "kcover_degraded": {"setuid": "only records"},
                             "shield_verified": {"ok": 1, "total": 1, "bad": [], "canary": True}}, "setuid")):
            kcover._state.pop("shield_at", None)
            kcover._state.pop("shield_sig", None)
            with mock.patch.object(selfprotect, "ask_gate", return_value=st):
                f = kcover.shield_health(1e9)
            self.assertEqual([x["kind"] for x in f], ["kernel_shield_degraded"], st)
            self.assertIn(needle, f[0]["detail"] + str(f[0]["target"]))
        kcover._state.pop("shield_at", None)
        with mock.patch.object(selfprotect, "ask_gate", return_value={"kcover": None, "kcover_why": "off"}):
            self.assertEqual(kcover.shield_health(2e9), [])          # apagado: no aplica, ningún hallazgo

    def test_which_lesser_variants_count(self):
        """T1: lo degradado es lo que KernelCover apuntó al reintentar tras un rechazo, no lo que tiene nota en `why`:
        setgroups vigilado por fentry (núcleos sin task_fix_setgroups: Rocky 9, Ubuntu 22.04) no es un rechazo."""
        kc = mock.Mock(loaded={"setuid": True, "ptrace": True, "memexec": True, "setgroups": True},
                       modes={"setuid": "full", "ptrace": "nolu", "memexec": "full", "setgroups": "full"},
                       why={"setuid": "loaded without the exemption for learned file capabilities",
                            "ptrace": "loaded without the login session (only records): EACCES",
                            "memexec": "a note of its own",
                            "setgroups": "watched at commit_creds (fentry): this kernel has no task_fix_setgroups"},
                       retried={"setuid": "loaded without the exemption for learned file capabilities",
                                "ptrace": "loaded without the login session (only records): EACCES",
                                "blk": "not loaded"},
                       valuable=None)
        self.assertEqual(sorted(selfprotect.kguard_degraded(kc)), ["ptrace", "setuid"])   # blk no cargó: va en missing
        self.assertEqual(selfprotect.kguard_degraded(None), {})

    def test_session_maps_that_cannot_be_created_are_a_failure(self):
        """T2: sin los mapas de sesión no carga el escudo: kc_failed con su motivo, y doctor avisa."""
        from arx.modules import bpflsm as b
        from arx.modules import kguard
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.cfg, k.kc, k.kc_why, k.kc_failed, k.lin = {}, None, None, False, None
        k.kc_sync_lock = __import__("threading").Lock()
        k.mod_unlocked_until, k.retry = 0, {"kcover": mock.Mock(ready=lambda: True)}
        with mock.patch.object(b, "available", return_value=(True, "bpf")), \
                mock.patch.object(kguard, "SessionMaps", side_effect=OSError(1, "Operation not permitted")), \
                mock.patch.object(kguard, "settings", return_value={"mode": "enforce", "strict": False}):
            k._sync_kcover()
        self.assertTrue(k.kc_failed)
        self.assertIn("Operation not permitted", k.kc_why)
        c = self.doc({"kcover": None, "kcover_why": k.kc_why, "kcover_failed": k.kc_failed})
        self.assertEqual(c["status"], doctor.WARN)


class IncompleteHooks(unittest.TestCase):
    """Observación de la revisión: «la función no existe en este núcleo» (normal) frente a «existe pero no encuentro su
    parámetro o campo» (se avisa: cuenta como lo que no cargó)."""

    def test_offsets_tell_absent_from_incomplete(self):
        import struct as st
        sys.path.insert(0, os.path.dirname(__file__))
        from test_060_bpflsm import BTFBuilder
        bb = BTFBuilder()
        u64 = bb.add("unsigned long", 1, 0, 8, st.pack("<I", 64))
        ptr = bb.add("", 2, 0, u64)
        # task_fix_setuid con un parámetro renombrado; ptrace_access_check no está
        proto = bb.add("", 13, 2, u64, st.pack("<II", bb.s("newcred"), ptr) + st.pack("<II", bb.s("old"), ptr))
        bb.add("bpf_lsm_task_fix_setuid", 12, 0, proto)
        off = kguard.offsets(bpflsm.BTF(bb.blob()))
        self.assertIn("setuid", off.get("incomplete", {}))
        self.assertIn("new", off["incomplete"]["setuid"])
        self.assertNotIn("ptrace", off.get("incomplete", {}))
        self.assertNotIn("setuid", off["hooks"])

if __name__ == "__main__":
    unittest.main()


class RenamePrograms(unittest.TestCase):
    """inode_rename(old_dir, old_dentry, new_dir, new_dentry): el programa de los árboles valiosos y el filtro de rename
    del freno leen el dentry de origen y el de destino; los demás ganchos, su único dentry."""
    KOFF = {"hooks": {k: 100 + i for i, k in enumerate(kbrake.HOOKS)}, "f_mode": 20, "perm_mask": 1, "mmap_prot": 2,
            "mmap_flags": 3, "arg": {"permission": 0, "open": 0, "ftruncate": 0, "mmap": 0, "unlink": 1, "rename": 1,
                                     "truncate": 0},
            "f_inode": 32, "i_mode": 0, "d_inode": 48, "p_dentry": 8, "real_parent": 1400, "tgid": 1300,
            "start_boottime": 1600, "group_leader": 1700}

    @staticmethod
    def ctx_reads(code: bytes, upto: int | None = None) -> list[int]:
        """Los desplazamientos que se leen de ctx (r6, su copia) antes de la instrucción `upto`."""
        n = len(code) // 8 if upto is None else upto
        return sorted({struct.unpack_from("<h", code, 8 * i + 2)[0] for i in range(n)
                       if code[8 * i] == 0x79 and code[8 * i + 1] >> 4 == 6 and code[8 * i + 1] & 0xF != 6})

    def test_the_valuable_tree_programs(self):
        fds = {"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxid": 7, "vcreated": 9, "vwritten": 10, "vdir": 11, "vwin": 12, "vout": 13, "vcquota": 14, "vsb": 15, "vanc": 16, "vstop": 17, "vtbudget": 18, "vabudget": 19, "vtotal": 20, "vwinused": 21}
        for name, want in (("vt_rename", [8, 24]), ("vt_unlink", [8])):
            _f, kind, arg = kshield.VALUABLE_HOOKS[name]
            code = kshield.valuable_program(FULL_OFF, fds, kind, arg)
            self.assertEqual(cfg_problems(code), [], name)
            self.assertEqual(self.ctx_reads(code), want, name)

    def test_the_valuable_tree_variants_have_clean_jumps(self):
        fds = {"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxid": 7, "vcreated": 9, "vwritten": 10,
               "vdir": 11, "vwin": 12, "vout": 13, "vcquota": 14, "vsb": 15, "vanc": 16, "vstop": 17, "vtbudget": 18, "vabudget": 19, "vtotal": 20, "vwinused": 21}
        off = {**OFF, "i_generation": 72, "mkdir_dentry": 2, "mkdir_nargs": 4}
        for ret_ptr in (False, True):
            self.assertEqual(cfg_problems(kshield.valuable_program({**off, "mkdir_ret_ptr": ret_ptr}, fds, "mkdir", 0)),
                             [], ret_ptr)
        mm = {**off, "vma_flags": 32, "vma_file": 136, "vmf_vma": 0}
        for kind in ("mkwrite", "mprotect"):
            for extra in ({}, {"d_flags": 4, "dcache_disconnected": 0x20},
                          {"bf_user_path": 72, "backing_file_tid": 4040, "kf_rdonly_cast": 5050, "f_mode": 20,
                           "path_mnt": 0, "vfs_sb": 8, "d_sb": 56}):
                self.assertEqual(cfg_problems(kshield.valuable_program({**mm, **extra}, fds, kind, 0)), [],
                                 (kind, extra))
        for extra in ({}, {"loginuid": 2000, "task_sessionid": 2004}):   # sin y con la sesión de la tarea
            self.assertEqual(cfg_problems(kshield.valuable_program({**off, **extra}, fds, "rename", 1)), [], extra)

    def test_the_brake_rename_filter(self):
        for extra, want in (({"rename_new": 3}, [8, 24]), ({}, [8, 24])):
            code = kbrake.program("rename", {**self.KOFF, **extra}, 3, 4, 5, 6)
            self.assertEqual(cfg_problems(code), [], extra)
            first_call = next(i for i in range(len(code) // 8) if code[8 * i] == 0x85)
            self.assertEqual(self.ctx_reads(code, first_call), want, extra)   # antes de mirar ningún mapa
        code = kbrake.program("unlink", self.KOFF, 3, 4, 5, 6)
        self.assertEqual(self.ctx_reads(code, next(i for i in range(len(code) // 8) if code[8 * i] == 0x85)), [8])

    def test_the_brake_takes_both_dentries_from_btf(self):
        params = {"bpf_lsm_file_permission": ["file", "mask"], "bpf_lsm_file_open": ["file"],
                  "bpf_lsm_inode_unlink": ["dir", "dentry"], "bpf_lsm_path_truncate": ["path"],
                  "bpf_lsm_file_truncate": ["file"], "bpf_lsm_mmap_file": ["file", "reqprot", "prot", "flags"],
                  "bpf_lsm_inode_rename": ["old_dir", "old_dentry", "new_dir", "new_dentry"]}

        class FakeBTF:
            KIND_FUNC = 12

            def member(self, struct_name, member):
                return 8

            def find(self, kind, name):
                return 100
        with mock.patch.object(kbrake, "func_params", lambda btf, func: params[func]):
            off = kbrake.offsets(FakeBTF())
        self.assertEqual((off["arg"]["rename"], off["rename_new"], off.get("assumed")), (1, 3, None))
        params["bpf_lsm_inode_rename"] = ["old_dir", "old_dentry", "a", "b"]
        with mock.patch.object(kbrake, "func_params", lambda btf, func: params[func]):
            off = kbrake.offsets(FakeBTF())
        self.assertEqual((off["rename_new"], off["assumed"], off.get("incomplete")), (3, ["inode_rename.new_dentry"], None))

    def test_a_hook_that_does_not_name_what_the_brake_reads_is_said(self):
        params = {f: ["file", "mask"] for f in ("bpf_lsm_file_permission", "bpf_lsm_file_open", "bpf_lsm_file_truncate")}
        params.update(bpf_lsm_inode_unlink=["dir", "dentry"], bpf_lsm_mmap_file=["file", "reqprot", "prot", "x"],
                      bpf_lsm_inode_rename=["old_dir", "old_dentry", "new_dir", "new_dentry"], bpf_lsm_path_truncate=["p"])
        there = set(params)

        class FakeBTF:
            KIND_FUNC = 12

            def member(self, struct_name, member):
                return 8

            def find(self, kind, name):
                return 100 if name in there else None
        with mock.patch.object(kbrake, "func_params", lambda btf, func: params[func] if func in there else None):
            off = kbrake.offsets(FakeBTF())
            self.assertEqual(off["incomplete"], {"mmap": "flags", "truncate": "path"})
            self.assertEqual(set(off["hooks"]), set(kbrake.HOOKS) - {"mmap", "truncate"})
            there -= {"bpf_lsm_mmap_file", "bpf_lsm_path_truncate"}        # el núcleo no los trae: no falta nada
            self.assertNotIn("incomplete", kbrake.offsets(FakeBTF()))
            there -= {"bpf_lsm_file_open"}                                 # y uno obligatorio: no hay freno
            self.assertIsNone(kbrake.offsets(FakeBTF()))

    def test_doctor_says_the_hook_the_brake_goes_without(self):
        state = {"brake": {"incomplete": {"mmap": "file"}}}
        for gate_says in ({}, {"kcover": None, "kcover_why": "apagado"}):
            with mock.patch.object(selfprotect, "ask_gate", return_value=gate_says), \
                    mock.patch.object(doctor.config, "read_json", return_value=state):
                got = doctor.check_kshield({})
            self.assertEqual(got["status"], doctor.WARN, gate_says)
            self.assertIn("gancho mmap", got["detail"])
            self.assertIn("(file)", got["detail"])
            self.assertIn("doctor --json", got["fix"])
        with mock.patch.object(selfprotect, "ask_gate", return_value={}), \
                mock.patch.object(doctor.config, "read_json", return_value={"brake": {"incomplete": {}}}):
            self.assertEqual(doctor.check_kshield({})["status"], doctor.OK)

    def test_the_gate_tells_the_doctor(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arx", "modules", "gate.py"),
                  encoding="utf-8", newline="\n") as f:
            text = f.read()
        self.assertIn('"incomplete": dict(', text)

    def test_doctor_says_what_the_brake_takes_from_its_usual_place(self):
        with mock.patch.object(selfprotect, "ask_gate", return_value={}), \
                mock.patch.object(doctor.config, "read_json",
                                  return_value={"brake": {"assumed": ["inode_rename.new_dentry"]}}):
            got = doctor.check_kshield({})
        self.assertIn("inode_rename.new_dentry", got["detail"])
