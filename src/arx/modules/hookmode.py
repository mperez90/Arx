"""Dónde pone Arx los programas que deciden en el núcleo. Hay dos sitios con la misma llamada: el gancho LSM
(`bpf_lsm_X`, si `bpf` está en la lista lsm= activa) y la función del núcleo que llama a todos los módulos de seguridad
para ese gancho (`security_X`, por fmod_ret), que cada núcleo tiene esté o no `bpf` en la lista. En los dos, un 0 deja
seguir y un errno negativo niega.

El modo se decide aquí y en ningún otro sitio, una vez por proceso (`mode`):
  «lsm»      bpf está en la lista activa;
  «fmodret»  no está, y un programa de prueba que devuelve 0 cargó, se enganchó y se ejecutó;
  «none»     ni uno ni otro, con la razón que dio el núcleo (`why`).

Los programas se escriben una vez, para el gancho LSM; lo que cambia de un modo a otro está en este fichero:
  · el nombre de la función (ALIAS), que BTF.find resuelve al pedirle `bpf_lsm_X`. Los argumentos salen del BTF de esa
    función (kbrake.func_params), así que un argumento que falta (mmap_file no tiene `reqprot`) ya cae en su sitio;
  · el tipo de programa y de enlace (`shape`): fmod_ret, y fentry donde la función no devuelve nada;
  · `prot` de mmap_file: la función recibe el que pidió el proceso y el gancho el que quedará (`map_exec`);
  · el intercambio de nombres (RENAME_EXCHANGE): al gancho lo llaman dos veces, la segunda con los dos lados cambiados, y
    a la función una, con las `flags` (`exchange`);
  · lo que solo un programa LSM puede hacer, dormir y guardar algo en el inodo (`sleepable`, `inode_storage`)."""

from __future__ import annotations

import errno
import os
import platform
import re
import struct
import threading
import time

from arx.i18n import tr

LSM, FMODRET, NONE = "lsm", "fmodret", "none"
PREFIX, TARGET = "bpf_lsm_", "security_"
# los ganchos cuya función no se llama security_<gancho>; las demás sí (security.c de 5.15 a 7.0). A cada gancho lo llama
# una sola función: no hay camino que llegue a él sin pasar por ella
ALIAS = {"bprm_check_security": "security_bprm_check", "cred_prepare": "security_prepare_creds",
         "userns_create": "security_create_user_ns", "sk_free_security": "security_sk_free",
         "bpf_prog_alloc_security": "security_bpf_prog_alloc"}
ENV = "ARX_BPF_MODE"               # solo para pruebas: «fmodret» o «none», y nunca con un gate gobernando
PROBE_FUNC = "security_task_kill"  # la que un proceso provoca sobre sí mismo sin efecto: kill(él, 0)
REFUSED = (errno.EPERM, errno.EACCES)      # no dejaron probar: la guarda de un gate en marcha, por ejemplo
PROBE_KEEP_S = 60.0                # soltar un enlace tarda 130 ms y retrasa lo que se carga detrás: se suelta con todo puesto
PROT_READ, PROT_EXEC = 0x1, 0x4
READ_IMPLIES_EXEC = 0x0400000      # personality(2)
MNT_NOEXEC, SB_I_NOEXEC = 0x04, 0x02
RENAME_EXCHANGE = 2
RENAME_FLAGS_ARG = 4               # security_inode_rename(old_dir, old_dentry, new_dir, new_dentry, flags)

_lock = threading.Lock()
_decided: dict = {}                # reader: la función que leyó la lista; mode, why; until: hasta cuándo vale (None, siempre)
RETRY_S = 5.0                      # lo que se recuerda que no dejaron probar, sin que eso diga nada del núcleo
_voids: set[int] = set()           # ids en el BTF de las funciones de TARGET que no devuelven nada
_early: set[int] = set()           # los que se dieron sin tener todavía dónde decidir: son de bpf_lsm_X


def target(func: str) -> str:
    """`bpf_lsm_X` → la función del núcleo que llama a ese gancho."""
    hook = func[len(PREFIX):] if func.startswith(PREFIX) else func
    return ALIAS.get(hook, TARGET + hook)


# ── el modo ──────────────────────────────────────────────────────────────────
def mode() -> str:
    return _decide()[0]


def why() -> str:
    """En «none», por qué; en los demás, vacío."""
    return _decide()[1]


def known() -> str | None:
    """El modo ya decidido en este proceso, sin decidirlo ahora."""
    return _decided.get("mode") if _decided.get("until") is None else None


def unasked() -> bool:
    """¿Falta por saber solo porque quien pregunta no es root? El gate, que lo es, sí lo sabe."""
    return mode() == NONE and hasattr(os, "geteuid") and os.geteuid() != 0


def decides() -> bool:
    """¿Puede un programa de Arx decidir en los ganchos de este núcleo?"""
    return mode() != NONE


def sleepable() -> bool:
    """¿Admiten los ganchos un programa que duerme? Solo como LSM."""
    return mode() != FMODRET


def inode_storage() -> bool:
    """¿Puede guardar un programa algo en el inodo (y perderse con él)? Solo como LSM."""
    return mode() != FMODRET


def text(got: str | None = None) -> str:
    """Dónde deciden los programas de Arx, para `arx protect` y `arx doctor`."""
    got = got or mode()
    if got == LSM:
        return tr("in the kernel's LSM hooks")
    if got == FMODRET:
        return tr("in the kernel's function that calls each LSM hook (bpf is not in lsm=): they protect the same")
    return tr("nowhere: {why}", why=why() or "?")


PREEMPT = "/sys/kernel/debug/sched/preempt"
CMDLINE = "/proc/cmdline"


def preempts() -> bool:
    """¿Se puede cambiar de tarea en mitad del núcleo (preempt=full o lazy, o un núcleo PREEMPT o RT)? Con eso y desde
    6.2, los ganchos LSM son el mejor sitio para los programas."""
    try:
        with open(PREEMPT, newline="\n") as f:
            return re.search(r"\((?:full|lazy)\)", f.read(200)) is not None
    except OSError:
        pass                    # sin debugfs: lo que se pidió al arrancar, o lo que dice el núcleo de sí mismo
    try:
        with open(CMDLINE, newline="\n") as f:
            said = [w[8:] for w in f.read().split() if w.startswith("preempt=")]
    except OSError:
        said = []
    if said:
        return said[-1] in ("full", "lazy")
    words = platform.version().split()
    return "PREEMPT" in words or "PREEMPT_RT" in words


def _decide() -> tuple[str, str]:
    from arx.modules import bpflsm as b
    with _lock:
        got = _remembered(b)
    if got is not None:
        return got
    how, reason, final = _look(b)              # sin el cerrojo: probar puede esperar al gate
    with _lock:
        got = _remembered(b)
        if got is not None and (got[0] != NONE or how == NONE):
            return got                         # otro hilo acabó antes
        if final:
            _decided.update(reader=b.lsm_list, mode=how, why=reason, until=None if final is True else time.monotonic() + final)
    return how, reason


def _remembered(b) -> tuple[str, str] | None:
    if not _decided or _decided["reader"] is not b.lsm_list:
        return None
    until = _decided.get("until")
    return (_decided["mode"], _decided["why"]) if until is None or time.monotonic() < until else None


def _look(b) -> tuple[str, str, bool | float]:
    """(modo, por qué no, ¿vale para todo el proceso?, o los segundos que vale). Lo que depende de quién pregunta o de que
    falte algo de paso (sin root, sin memoria) se vuelve a mirar."""
    lsms, forced = b.lsm_list(), _forced()
    if forced == NONE:
        return NONE, f"{ENV}={NONE}", False
    if "bpf" in lsms and not forced:
        return LSM, "", True
    if not os.path.exists(b.BTF_PATH):
        return NONE, tr("this kernel has no BTF ({p})", p=b.BTF_PATH), True
    if platform.machine() not in b.SYS_BPF:
        return NONE, tr("unsupported architecture: {a}", a=platform.machine()), True
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return NONE, tr("needs root"), False
    if _set_pinned(b):                         # la protección ya puesta en este arranque: solo pudo ser así, y no deja
        return FMODRET, "", True               # cargar a quien no es del gate
    unread = tr("cannot read which security modules are active ({p})", p=b.LSM_LIST)     # sin securityfs: se prueba igual
    try:
        ran = _probe(b)
    except (OSError, ValueError) as e:
        no = getattr(e, "errno", None)
        final = False if no in b.SHAPE_TRANSIENT else RETRY_S if no in REFUSED or not lsms else True
        return NONE, unread if not lsms else tr(
            "the bpf LSM is not active, and this kernel does not take the programs any other way: {e}", e=str(e)[:200]), final
    if ran:
        return FMODRET, "", True
    return (NONE, tr("the bpf LSM is not active, and a program attached to {f} loads but does not run", f=PROBE_FUNC), True) \
        if lsms else (NONE, unread, RETRY_S)


def _forced() -> str | None:
    """El modo que pide una prueba por el entorno. El proceso gate no lo mira, ni nadie con un gate en marcha."""
    want = os.environ.get(ENV)
    if want not in (FMODRET, NONE):
        return None
    from arx.modules import pkgdb, selfprotect
    try:
        return None if pkgdb.NO_PROCESSES or selfprotect.gate_ids() else want
    except Exception:  # noqa: BLE001 - sin saber si hay gate, no se le hace caso
        return None


def _set_pinned(b) -> bool:
    try:
        return b.pin_root_ok() is True and bool(b.secret_sets())
    except OSError:
        return False


def probe_program(hits_fd: int) -> bytes:
    """El programa de prueba: cuenta que se ha ejecutado y devuelve 0."""
    from arx.modules import bpflsm as b
    return b.assemble([
        b.st_w(10, -4, 0), b.ld_map_fd(1, hits_fd), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "out"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        "out", b.mov_imm(0, 0), b.exit_()])


def _probe(b) -> bool:
    """Carga, engancha y provoca un programa que cuenta y devuelve 0. ¿Contó? OSError o ValueError: por qué no."""
    from arx.modules import ownprogs, selfprotect
    with open(b.BTF_PATH, "rb") as f:
        tid = func_id(f.read(), PROBE_FUNC)
    if tid is None:
        raise ValueError(tr("this kernel has no {h} hook", h=PROBE_FUNC))
    fds: list[int] = []
    try:
        with selfprotect.creating_bpf():
            hits = b.map_create(4, 8, 1, b"arx_probe", b.BPF_MAP_TYPE_ARRAY)
            fds.append(hits)
            with ownprogs.loading() as seen:
                fds.append(b._prog_load(probe_program(hits), tid, b"arx_probe", 0, b.BPF_PROG_TYPE_TRACING, b.BPF_MODIFY_RETURN)[0])
                seen(fds[-1])
            fds.append(b._sys(b.BPF_RAW_TRACEPOINT_OPEN, b._attr([(0, "Q", 0), (8, "I", fds[-1])])))
        for _ in range(3):
            os.kill(os.getpid(), 0)
        got = b._elem(b.BPF_MAP_LOOKUP_ELEM, hits, struct.pack("<I", 0), bytes(8))
        return struct.unpack("<Q", got)[0] > 0
    finally:
        b._loaded.pop(fds[1] if len(fds) > 1 else -1, None)
        if len(fds) > 2:
            later = threading.Timer(PROBE_KEEP_S, _close, (fds,))
            later.daemon = True
            later.start()
        else:
            _close(fds)


def _close(fds: list[int]) -> None:
    for fd in reversed(fds):
        os.close(fd)


# lo que ocupa cada clase de tipo del BTF después de sus 12 bytes: (fijo, por cada elemento). btf.h
_TAIL = {1: (4, 0), 3: (12, 0), 4: (0, 12), 5: (0, 12), 6: (0, 8), 13: (0, 8), 14: (4, 0), 15: (0, 12), 17: (4, 0),
         19: (0, 12), **{k: (0, 0) for k in (2, 7, 8, 9, 10, 11, 12, 16, 18)}}


def func_id(data: bytes, name: str) -> int | None:
    """El id de una función en el BTF, sin leer los nombres de los demás tipos (BTF.find los lee todos: tres veces más)."""
    from arx.modules import bpflsm as b
    if len(data) < 24:
        raise ValueError("not BTF")
    magic, _v, _f, hdr, toff, tlen, soff, slen = struct.unpack_from("<HBBIIIII", data, 0)
    if magic != 0xEB9F:
        raise ValueError("not BTF")
    at = data.find(b"\0" + name.encode("ascii") + b"\0", hdr + soff, hdr + soff + slen)
    if at < 0:
        return None
    want, pos, end, tid = at + 1 - hdr - soff, hdr + toff, hdr + toff + tlen, 0
    read = struct.Struct("<II").unpack_from
    while pos < end:
        tid += 1
        noff, info = read(data, pos)
        kind = (info >> 24) & 0x1F
        if noff == want and kind == b.BTF.KIND_FUNC:
            return tid
        if kind not in _TAIL:
            raise ValueError(f"unknown BTF kind {kind}")
        fixed, each = _TAIL[kind]
        pos += 12 + fixed + each * (info & 0xFFFF)
    return None


# ── la traducción ────────────────────────────────────────────────────────────
def resolve(btf, func: str) -> int | None:
    """El id de la función donde va un programa pedido para `bpf_lsm_X` en este modo."""
    how = mode()
    if how != FMODRET:
        tid = btf.lookup(btf.KIND_FUNC, func)
        if how == NONE and tid is not None:
            _early.add(tid)
        return tid
    tid = btf.lookup(btf.KIND_FUNC, target(func))
    if tid is not None and returns_void(btf, tid):
        _voids.add(tid)
    return tid


def returns_void(btf, tid: int) -> bool:
    proto = btf.types[tid][3]
    return btf.types[proto][1] == 13 and btf.types[proto][3] == 0      # FUNC_PROTO sin tipo de vuelta


def shape(tid: int, prog_type: int | None, attach_type: int | None, variant: bytes) -> tuple:
    """Cómo se carga un programa: (tipo, enganche, variante del sello). Uno que ya dice su tipo (un fentry, un
    tracepoint) va como lo pide."""
    from arx.modules import bpflsm as b
    if prog_type is not None or attach_type is not None or mode() != FMODRET:
        return prog_type, attach_type, variant
    if tid in _early:                          # se pidió antes de saberlo: no es de esta forma, ni dice nada del núcleo
        raise b.BpfError(errno.EAGAIN, tr("this program asked for its hook before Arx knew where its programs decide"))
    return (b.BPF_PROG_TYPE_TRACING, b.BPF_TRACE_FENTRY if tid in _voids else b.BPF_MODIFY_RETURN,
            variant + b"+" + FMODRET.encode("ascii"))


def hook_shape(tid: int) -> tuple[int, int]:
    """(tipo de programa, tipo de enlace) de lo que decide en el gancho `tid` en este modo."""
    from arx.modules import bpflsm as b
    ptype, atype, _v = shape(tid, None, None, b"")
    return (b.BPF_PROG_TYPE_LSM, b.BPF_LSM_MAC) if ptype is None else (ptype, atype)


def map_offsets(btf) -> dict:
    """Lo que pide `map_exec` del BTF."""
    m = btf.member
    return {"personality": m("task_struct", "personality"), "hm_mnt": _sum(m("file", "f_path"), m("path", "mnt")),
            "hm_mnt_flags": m("vfsmount", "mnt_flags"), "hm_mnt_sb": m("vfsmount", "mnt_sb"),
            "hm_iflags": m("super_block", "s_iflags")}


def _sum(a: int | None, c: int | None) -> int | None:
    return None if a is None or c is None else a + c


def map_exec(off: dict, ctx: int, prot: int, file: int, no: str, tag: str = "hx") -> list:
    """En mmap_file: sigue si la proyección será ejecutable; si no, a `no`. `prot` y `file`, dónde van en el contexto (en
    bytes), que está en el registro `ctx` y no puede ser de r0 a r5 en «fmodret». Gasta r0-r5 (en «lsm», r2).
    El gancho recibe el `prot` que quedará. La función, el pedido: a un proceso con READ_IMPLIES_EXEC el núcleo le añade
    PROT_EXEC a lo que pide leer, salvo un fichero de un montaje noexec (mmap_prot, en security.c)."""
    from arx.modules import bpflsm as b
    plain = [b.ldx_dw(2, ctx, prot), b.and_imm(2, PROT_EXEC)]
    if mode() != FMODRET or any(off.get(k) is None for k in ("personality", "hm_mnt", "hm_mnt_flags", "hm_mnt_sb",
                                                              "hm_iflags")):
        return [*plain, ("jeq_imm", 2, 0, no)]
    yes = f"{tag}_yes"
    return [*plain, ("jne_imm", 2, 0, yes),
            b.ldx_dw(2, ctx, prot), b.and_imm(2, PROT_READ), ("jeq_imm", 2, 0, no),
            b.call(b.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no),
            b.ldx_w(2, 0, off["personality"]), b.and_imm(2, READ_IMPLIES_EXEC), ("jeq_imm", 2, 0, no),
            b.ldx_dw(1, ctx, file), ("jeq_imm", 1, 0, yes),
            b.ldx_dw(1, 1, off["hm_mnt"]), ("jeq_imm", 1, 0, yes),
            b.ldx_w(2, 1, off["hm_mnt_flags"]), b.and_imm(2, MNT_NOEXEC), ("jne_imm", 2, 0, no),
            b.ldx_dw(1, 1, off["hm_mnt_sb"]), ("jeq_imm", 1, 0, yes),
            b.ldx_dw(2, 1, off["hm_iflags"]), b.and_imm(2, SB_I_NOEXEC), ("jne_imm", 2, 0, no),
            yes]


def map_args() -> tuple[int, int]:
    """Dónde van en mmap_file la protección y los `flags` de la proyección: (fichero, pedido, prot, flags) en el gancho,
    (fichero, prot, flags) en la función."""
    return (1, 2) if mode() == FMODRET else (2, 3)


def exchange(ctx: int, reg: int, no: str) -> list | None:
    """Para mirar en inode_rename el otro sentido de un intercambio: sigue si lo es; si no, a `no`. None en «lsm», donde
    el núcleo llama al gancho una segunda vez con los dos lados cambiados."""
    from arx.modules import bpflsm as b
    if mode() != FMODRET:
        return None
    return [b.ldx_dw(reg, ctx, 8 * RENAME_FLAGS_ARG), b.and_imm(reg, RENAME_EXCHANGE), ("jeq_imm", reg, 0, no)]
