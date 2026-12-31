"""Arx · rootcheck — malware con root y rootkits del kernel, por vista cruzada (rc9, punto 2 de Mauricio).

Un rootkit tiene que mentir de forma coherente por muchos caminos a la vez. Arx pregunta lo mismo por canales que
recorren caminos distintos del kernel y busca dónde no coinciden:

  · procesos: /proc por getdents (libc y syscall crudo) · cgroup.procs de todos los cgroups (read(), otro iterador
    del kernel) · stat directo de /proc/<pid>;
  · el núcleo: la marca de taint global frente a la de cada módulo visible (un rootkit que se esconde deja la marca
    O/E sin nadie que la explique) · ganchos de ftrace y kprobes en las funciones con las que se esconde algo
    (getdents, filldir, *_seq_show, kill, la lectura de /proc);
  · BPF: cada programa cargado, con sus instrucciones (helpers que solo usa un rootkit: escribir memoria de otro
    proceso, cambiar lo que devuelve una función, mandar señales) · los programas que tienen abiertos los procesos
    frente a los que el kernel enumera (ebpfkit engancha bpf() para esconder los suyos);
  · puertos: intentar abrir cada puerto TCP y UDP; si está ocupado y nadie lo lista en /proc/net, hay un socket
    escondido (el método de unhide-tcp).

Ritmos: lo ligero en cada barrido (taint, ftrace, kprobes, recuento BPF), lo medio cada 5 minutos (procesos, getdents
crudo, BPF a fondo), lo profundo a intervalos al azar entre 2 y 4 horas (todos los puertos: ~2 s de CPU), para que un
rootkit no pueda prever cuándo esconderse. Todo de solo lectura; nunca carga nada en el kernel.
"""
from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import platform
import random
import re
import socket
import struct
import sys
import time

from arx import fswalk
from arx.i18n import tr
from arx.modules import vitals
from arx.redact import printable
from arx.textio import textlines
from arx.statelock import serialized

PROC = "/proc"
SYS = "/sys"
CGROUP_ROOT = "/sys/fs/cgroup"
TRACING = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")
KPROBES = "/sys/kernel/debug/kprobes/list"
MEDIUM_EVERY_S = 300
DEEP_MIN_S, DEEP_MAX_S = 7200, 14400   # todos los puertos cuestan 2-4 s de CPU: cada 2-4 h al azar, por trozos (≈ 0,03 %)

# Las letras de taint por bit (Documentation/admin-guide/tainted-kernels.rst) y las que pone cargar un módulo.
TAINT_LETTERS = "PFSRMBUDAWCIOELKXTNJ"
MODULE_TAINTS = {"P": 0, "C": 10, "O": 12, "E": 13}

# Funciones con las que se esconde algo: un gancho en ellas es lo que hace un rootkit (Diamorphine, Reptile, KoviD,
# Singularity). Las herramientas legítimas (perf, bpftrace, Falco, Tetragon) miran execve, connect o commit_creds, no
# estas.
HIDING_FUNCS = re.compile(
    r"(?:^|_)(?:sys_getdents(?:64)?|getdents(?:64)?|filldir(?:64)?|compat_filldir|proc_pid_readdir|proc_root_readdir|"
    r"proc_pid_lookup|proc_tgid_base_readdir|tcp[46]_seq_show|udp[46]?_seq_show|raw[46]?_seq_show|packet_rcv|tpacket_rcv|"
    r"inet_diag_dump_icsk|tcp_diag_dump|sys_kill|kill_pid_info|do_send_sig_info|sys_bpf|bpf_prog_get_next_id|"
    r"sys_init_module|sys_finit_module|sys_delete_module|audit_log_start|vfs_statx|sys_newfstatat|sys_statx)$")

# Helpers de BPF que solo usa un rootkit o algo muy raro: escribir memoria de otro proceso, cambiar lo que devuelve una
# función del kernel, mandar señales desde el kernel. (El kernel avisa al cargar uno con bpf_probe_write_user.)
DANGEROUS_HELPERS = ("bpf_probe_write_user", "bpf_override_return", "bpf_send_signal", "bpf_send_signal_thread")
BPF_PROG_GET_NEXT_ID, BPF_PROG_GET_FD_BY_ID, BPF_OBJ_GET_INFO_BY_FD = 11, 13, 15
BPF_OBJ_GET, BPF_F_RDONLY = 7, 1 << 3
BPF_PROG_TYPES = {1: "socket_filter", 2: "kprobe", 3: "sched_cls", 4: "sched_act", 5: "tracepoint", 6: "xdp",
                  7: "perf_event", 8: "cgroup_skb", 9: "cgroup_sock", 14: "sk_skb", 17: "raw_tracepoint", 26: "tracing",
                  27: "struct_ops", 28: "ext", 29: "lsm", 30: "sk_lookup", 31: "syscall"}
SYS_GETDENTS64 = {"x86_64": 217, "aarch64": 61, "arm64": 61, "riscv64": 61, "ppc64le": 202, "s390x": 322}
SYS_BPF = {"x86_64": 321, "aarch64": 280, "arm64": 280, "riscv64": 280, "ppc64le": 361, "s390x": 351}

_state: dict = {"taint": None, "seen_mod_taints": {}, "medium_at": 0.0, "deep_at": 0.0, "deep_next": 0.0,
                "kallsyms": None, "bpf_seen": {}, "bpf_told": set(), "runs": {"light": 0, "medium": 0, "deep": 0}}


def _read(path: str, limit: int = 1 << 20) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(limit)
    except OSError:
        return ""


def _finding(kind: str, sev: str, detail: str, why: str, key: str, target: dict) -> dict:
    return {"kind": kind, "sev": sev, "detail": detail, "why": why, "harm": sev == "crit",
            "set": "rootcheck", "item": key, "fp_key": f"{kind}|{key}", "target": target}


# ── taint ────────────────────────────────────────────────────────────────────
def taint(proc_root: str = PROC) -> int | None:
    t = _read(f"{proc_root}/sys/kernel/tainted").strip()
    return int(t) if t.isdigit() else None


def module_taints(sys_root: str = SYS) -> dict[str, str]:
    """{módulo visible: sus letras de taint} (solo los cargables tienen /sys/module/<m>/taint)."""
    out = {}
    try:
        names = os.listdir(f"{sys_root}/module")
    except OSError:
        return out
    for n in names:
        t = _read(f"{sys_root}/module/{n}/taint", 64).strip()
        if t:
            out[n] = t
    return out


def letters(value: int) -> str:
    return "".join(ch for i, ch in enumerate(TAINT_LETTERS) if value >> i & 1)


def check_taint(proc_root: str = PROC, sys_root: str = SYS, first_run: bool | None = None) -> list[dict]:
    """La marca de un módulo (O fuera de árbol, E sin firmar, P propietario, C staging) que aparece en el taint global
    sin que ningún módulo visible (ahora o en lo visto antes) la tenga: código en el kernel que no está en la lista de
    módulos. Lo que ya estaba al arrancar Arx sin explicación es una sospecha (un módulo legítimo que se descargó);
    lo que aparece mientras Arx mira, crítico."""
    now = taint(proc_root)
    if now is None:
        return []
    # solo explica una marca un módulo de la lista canónica (/proc/modules): uno que sigue en /sys/module pero se
    # borró de la lista (Diamorphine) es justo lo escondido, no una explicación
    seen = _state["seen_mod_taints"]
    marks = {ch for ch, bit in MODULE_TAINTS.items() if now >> bit & 1}
    if marks - {ch for t in seen.values() for ch in t}:
        # rc12: la marca de cada módulo (~12 ms por barrido en Debian 13) solo se lee cuando el kernel lleva una que
        # nada visto explica todavía; si todas tienen dueño conocido, leerlas no cambia nada
        listed = set(_modules_listed(proc_root))
        seen.update({n: t for n, t in module_taints(sys_root).items() if n in listed})
    prev = _state["taint"]
    _state["taint"] = now
    first = prev is None if first_run is None else first_run
    explained = {ch for t in seen.values() for ch in t}
    out = []
    for ch, bit in MODULE_TAINTS.items():
        if not now >> bit & 1 or ch in explained:
            continue
        if first:
            out.append(_finding(
                "rootkit_taint", "med",
                tr("the kernel carries the mark of a module ({ch}) that no loaded module accounts for (since boot)",
                   ch=ch),
                tr("a module that was loaded and then unloaded leaves this mark too; a kernel rootkit that hid itself "
                   "from the module list leaves exactly this. Check with: arx triage"),
                f"taint-boot|{ch}", {"taint": now, "letters": letters(now), "letter": ch}))
        elif not prev >> bit & 1:
            out.append(_finding(
                "rootkit_taint", "crit",
                tr("code was just loaded into the kernel ({ch}: {what}) and no module in the list accounts for it: a "
                   "hidden kernel module", ch=ch, what=tr(_TAINT_WHAT.get(ch, ch))),
                tr("loading a module marks the kernel; a module that removes itself from the list at once (what "
                   "kernel rootkits like Diamorphine do) leaves the mark with no visible owner"),
                f"taint-new|{ch}", {"taint": now, "letters": letters(now), "letter": ch}))
    return out


_TAINT_WHAT = {"O": "out of tree", "E": "unsigned", "P": "proprietary", "C": "staging"}


# ── ftrace y kprobes ─────────────────────────────────────────────────────────
def _tracing_file(name: str, roots=TRACING) -> str:
    for r in roots:
        t = _read(f"{r}/{name}", 4 << 20)
        if t:
            return t
    return ""


def ftrace_hooks(text: str | None = None) -> list[dict]:
    """Funciones con ganchos de ftrace activos (enabled_functions): {func, module, owner, line}."""
    text = _tracing_file("enabled_functions") if text is None else text
    out = []
    for line in textlines(text):
        parts = line.split()
        if not parts:
            continue
        func = parts[0]
        mod = re.search(r"\[([\w-]+)\]", line)
        owner = re.search(r"(?:tramp:\s*0x[0-9a-f]+\s*\(|->|direct-->)\s*([\w.]+)", line)
        out.append({"func": func, "module": mod.group(1) if mod else None,
                    "owner": owner.group(1) if owner else None, "line": line.strip()[:240]})
    return out


def kprobes(text: str | None = None) -> list[dict]:
    """kprobes registrados: {func, type, line}."""
    text = _read(KPROBES) if text is None else text
    out = []
    for line in textlines(text):
        parts = line.split()
        if len(parts) >= 3:
            out.append({"func": parts[2].split("+", 1)[0], "type": parts[1], "line": line.strip()[:240]})
    return out


def check_hooks(sys_root: str = SYS, enabled: str | None = None, probes: str | None = None,
                proc_root: str = PROC) -> list[dict]:
    visible: set | None = None   # rc12: los módulos que se ven, solo si hay un gancho que juzgar (~10 ms por barrido)
    out = []
    for h in ftrace_hooks(enabled):
        if not HIDING_FUNCS.search(h["func"]):
            continue
        if visible is None:
            visible = set(module_taints(sys_root)) | set(_modules_listed(proc_root))
        # un módulo que no está en la lista, o un dueño que el kernel no sabe nombrar (una dirección sin símbolo: el
        # código de un módulo que se borró de la lista): crítico. Sin módulo y con nombre: perf, bpftrace o un kprobe
        # del administrador
        anonymous = bool(h["owner"]) and re.fullmatch(r"0x[0-9a-f]+", h["owner"]) is not None
        hidden_owner = (bool(h["module"]) and h["module"] not in visible) or anonymous
        sev = "crit" if hidden_owner else "high"
        out.append(_finding(
            "rootkit_hook", sev,
            tr("{func}, a function used to list processes, files or connections, is hooked through ftrace{by}",
               func=h["func"], by=tr(" by module {m}", m=h["module"]) if h["module"] else ""),
            tr("hooking the functions that list what runs or listens is how kernel rootkits hide (KoviD, "
               "Singularity, Reptile); legitimate tools hook execve or connect, not these"),
            f"ftrace|{h['func']}|{h['module'] or '-'}", {"func": h["func"], "module": h["module"], "line": h["line"]}))
    for k in kprobes(probes):
        if HIDING_FUNCS.search(k["func"]):
            out.append(_finding(
                "rootkit_hook", "high",
                tr("a kprobe sits on {func}, a function used to list processes, files or connections", func=k["func"]),
                tr("a probe there can change what the system shows; Arx does not use kprobes"),
                f"kprobe|{k['func']}", {"func": k["func"], "line": k["line"]}))
    return out


def _modules_listed(proc_root: str = PROC) -> list[str]:
    return [line.split()[0] for line in textlines(_read(f"{proc_root}/modules")) if line.strip()]


# ── procesos ─────────────────────────────────────────────────────────────────
def _getdents64(path: str) -> list[str] | None:
    """Los nombres de un directorio por la llamada al sistema, sin libc (un LD_PRELOAD que esconde no la toca)."""
    nr = SYS_GETDENTS64.get(platform.machine())
    if nr is None or not sys.platform.startswith("linux"):
        return None
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return None
    names: list[str] = []
    buf = ctypes.create_string_buffer(1 << 16)
    try:
        while True:
            n = libc.syscall(ctypes.c_long(nr), ctypes.c_int(fd), buf, ctypes.c_uint(len(buf)))
            if n < 0:
                return None
            if n == 0:
                return names
            raw = buf.raw[:n]
            pos = 0
            while pos + 19 <= n:
                reclen = struct.unpack_from("<H", raw, pos + 16)[0]
                if reclen == 0:
                    break
                name = raw[pos + 19:pos + reclen].split(b"\0", 1)[0].decode("utf-8", "replace")
                if name not in (".", ".."):
                    names.append(name)
                pos += reclen
    finally:
        os.close(fd)


def cgroup_pids(root: str = CGROUP_ROOT, limit: int = 20000) -> set[int]:
    """Los pids de todos los cgroups (cgroup.procs, leído con read(): otro iterador del kernel que getdents de
    /proc). Desde la copia del árbol (selfprotect._cg_view): un cgroup.procs tapado por un montaje no esconde a nadie.
    None sin raíz (cg_tree_why dice por qué)."""
    from arx.modules import selfprotect
    out: set[int] = set()
    with selfprotect._cg_view(root, ns=True) as (r, base, _real):   # en un contenedor, la raíz de su espacio
        if r is None:
            return None
        stack = [base]
        seen = 0
        while stack and seen < limit:
            d = stack.pop()
            seen += 1
            try:
                text = r.read(selfprotect._rel(d, "cgroup.procs"), 4 << 20).decode("ascii", "replace")
            except OSError:
                text = ""
            out.update(int(x) for x in text.split() if x.isdigit())
            try:
                stack += [selfprotect._rel(d, n) for n, isdir in r.listdir(d) if isdir]
            except OSError:
                continue
    return out


def check_processes(proc_root: str = PROC, cg_root: str = CGROUP_ROOT, listing=None, raw=None) -> list[dict]:
    """Un proceso que existe (está en su cgroup y /proc/<pid> responde) pero no sale al listar /proc: escondido.
    Se lista dos veces para no confundirlo con uno que acaba de nacer."""
    def listed():
        names = os.listdir(proc_root) if listing is None else listing()
        return {int(n) for n in names if n.isdigit()}
    try:
        before = listed()
    except OSError:
        return []
    in_cg = cgroup_pids(cg_root)
    if in_cg is None:
        from arx.modules import selfprotect
        return [_finding("rootkit_cgroups_unseen", "med",
                         tr("the cgroup tree could not be opened ({why}): processes are not compared with their "
                            "cgroups", why=selfprotect.cg_tree_why() or "?"),
                         tr("hidden processes are found by comparing /proc with the cgroups, read from a checked copy "
                            "of the tree, never by its path"), "cgroups", {})]
    if not in_cg:
        return []
    out = []
    rawset = None
    if raw is not None or proc_root == PROC:
        r = raw() if raw is not None else _getdents64(proc_root)
        rawset = {int(n) for n in r if n.isdigit()} if r is not None else None
    cands = sorted(p for p in in_cg - before if os.path.exists(f"{proc_root}/{p}"))
    if cands:
        after = listed()
        cands = [p for p in cands if p not in after and os.path.exists(f"{proc_root}/{p}")]
    for pid in cands:
        comm = _read(f"{proc_root}/{pid}/comm", 64).strip() or "?"
        exe = ""
        try:
            exe = os.readlink(f"{proc_root}/{pid}/exe")
        except OSError:
            pass
        kernel = rawset is not None and pid not in rawset   # también escondido al getdents crudo: en el kernel
        try:   # su nacimiento: la contención señala a ESE proceso (pidfd), nunca a otro que herede el número
            with open(f"{proc_root}/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
                start = int(f.read().rsplit(")", 1)[1].split()[19])
        except (OSError, ValueError, IndexError):
            start = None
        out.append(_finding(
            "rootkit_process", "crit",
            tr("process {pid} ({comm}) is running but hidden from the process list{where}", pid=pid, comm=comm,
               where=(tr(" (hidden inside the kernel)") if kernel
                      else tr(" (hidden by a library loaded into programs)"))),
            tr("it is in its control group and answers by number, but listing /proc does not show it: something is "
               "lying to every tool (ps, top) about what runs"),
            f"proc|{exe or comm}", {"pid": pid, "comm": comm, "exe": exe.removesuffix(" (deleted)"), "kernel": kernel,
                                    **({"start": start} if start is not None else {})}))
    return out


# ── BPF ──────────────────────────────────────────────────────────────────────
_libc = None


def _bpf(cmd: int, attr: bytearray) -> int:
    global _libc
    nr = SYS_BPF.get(platform.machine())
    if nr is None or not sys.platform.startswith("linux"):   # en otro sistema ese número es otra llamada
        raise OSError(errno.ENOSYS, "bpf")
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    buf = (ctypes.c_char * len(attr)).from_buffer(attr)
    r = _libc.syscall(ctypes.c_long(nr), ctypes.c_int(cmd), buf, ctypes.c_uint(len(attr)))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return int(r)


def bpf_prog_ids(limit: int = 4096) -> list[int] | None:
    ids, cur = [], 0
    for _ in range(limit):
        a = bytearray(16)
        struct.pack_into("<I", a, 0, cur)
        try:
            _bpf(BPF_PROG_GET_NEXT_ID, a)
        except OSError as e:
            if e.errno == errno.ENOENT:
                return ids
            return None if not ids else ids
        cur = struct.unpack_from("<I", a, 4)[0]
        ids.append(cur)
    return ids


def bpf_prog_info(prog_id: int) -> dict | None:
    """Tipo, nombre, uid que lo cargó, los helpers a los que llama y los valores fijos con los que compara (de sus instrucciones traducidas)."""
    from arx.modules import rawsock
    a = bytearray(16)
    struct.pack_into("<I", a, 0, prog_id)
    try:
        fd = _bpf(BPF_PROG_GET_FD_BY_ID, a)
    except OSError:
        return None
    try:
        info = bytearray(256)
        a = bytearray(16)
        struct.pack_into("<IIQ", a, 0, fd, len(info), ctypes.addressof((ctypes.c_char * len(info)).from_buffer(info)))
        _bpf(BPF_OBJ_GET_INFO_BY_FD, a)
        ptype, _id = struct.unpack_from("<II", info, 0)
        xlen = struct.unpack_from("<I", info, 20)[0]
        uid = struct.unpack_from("<I", info, 48)[0]
        name = bytes(info[64:80]).split(b"\0", 1)[0].decode("ascii", "replace")
        calls: list[int] = []
        wants: set[int] = set()
        if xlen:
            insns = bytearray(xlen)
            info2 = bytearray(256)
            struct.pack_into("<I", info2, 20, xlen)
            struct.pack_into("<Q", info2, 32, ctypes.addressof((ctypes.c_char * xlen).from_buffer(insns)))
            a = bytearray(16)
            struct.pack_into("<IIQ", a, 0, fd, len(info2),
                             ctypes.addressof((ctypes.c_char * len(info2)).from_buffer(info2)))
            try:
                _bpf(BPF_OBJ_GET_INFO_BY_FD, a)
                for i in range(0, xlen - 7, 8):
                    code, regs = insns[i], insns[i + 1]
                    if code == 0x85 and regs >> 4 == 0:       # BPF_JMP|BPF_CALL a un helper (src_reg 0)
                        calls.append(struct.unpack_from("<i", insns, i + 4)[0])
                    elif code in (0x15, 0x55, 0x16, 0x56):    # ¿igual, o distinto, a este valor?
                        wants.add(struct.unpack_from("<I", insns, i + 4)[0])
            except OSError:
                pass
        return {"id": prog_id, "type": BPF_PROG_TYPES.get(ptype, str(ptype)), "name": name, "uid": uid,
                "calls": calls, "wants": rawsock.odd_values(wants), "tag": bytes(info[8:16]).hex(),
                "hook": struct.unpack_from("<I", info, 224)[0]}   # la función donde está (0 si no es de una, o el núcleo no lo dice)
    finally:
        os.close(fd)


def kallsyms(names, proc_root: str = PROC) -> dict[str, int]:
    """Direcciones de unos símbolos (una vez por arranque: con KASLR no cambian hasta reiniciar)."""
    cache = _state["kallsyms"]
    boot = _read(f"{proc_root}/sys/kernel/random/boot_id", 64).strip()
    if cache and cache.get("boot") == boot and (cache.get("failed") or set(names) <= cache.get("asked", set())):
        return cache["syms"]
    # lo que ya se preguntó se vuelve a buscar con lo nuevo: dos llamantes con nombres distintos (o un símbolo que este
    # kernel no tiene) no releen 10 MB en cada barrido
    want = set(names) | (cache.get("asked", set()) if cache and cache.get("boot") == boot else set())
    syms, told = {}, False
    try:
        with open(f"{proc_root}/kallsyms", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                told = told or bool(parts and parts[0].strip("0"))
                if len(parts) >= 3 and parts[2] in want and parts[2] not in syms:
                    syms[parts[2]] = int(parts[0], 16)
    except OSError:
        syms = {}
    if syms and all(v == 0 for v in syms.values()):
        syms = {}   # kptr_restrict: sin direcciones no se puede casar nada
    # una vez por arranque, también si no se pudo (no releer 10 MB en cada barrido). Que este kernel no tenga ninguno de
    # los pedidos no es no poder: quien pregunte por otros los busca
    _state["kallsyms"] = {"boot": boot, "syms": syms, "failed": not told, "asked": want}
    return syms


def helper_names(calls: list[int], syms: dict[str, int]) -> list[str]:
    """Las llamadas a helpers en las instrucciones traducidas son desplazamientos desde __bpf_call_base."""
    base = syms.get("__bpf_call_base")
    if not base:
        return []
    by_addr = {v: k for k, v in syms.items() if k != "__bpf_call_base"}
    return sorted({by_addr[base + c] for c in calls if base + c in by_addr})


def _pinned_fd(path: str) -> int:
    """Un descriptor de lo fijado en `path`: para leer, y si es un enlace (EINVAL), como el núcleo lo da."""
    raw = ctypes.create_string_buffer(os.fsencode(path))
    for flags in (BPF_F_RDONLY, 0):
        a = bytearray(16)
        struct.pack_into("<QII", a, 0, ctypes.addressof(raw), 0, flags)
        try:
            return _bpf(BPF_OBJ_GET, a)
        except OSError as e:
            if e.errno != errno.EINVAL or not flags:
                raise
    raise OSError(errno.EINVAL, path)


def bpf_pinned(root: str = "/sys/fs/bpf", limit: int = 512) -> dict[int, str]:
    """{id de programa BPF: dónde está fijado, él o su enlace}. Aquí no hace falta ningún mapa: los que Arx deja clavados
    ni se piden (el núcleo se los niega a quien no es su gate o su guardián, y lo cuenta; el de arx-tpm-lock se abre una
    sola vez, y es para el gate), y los demás, solo para leer."""
    from arx.modules import bpflsm, kshield, tpmlock
    out: dict[int, str] = {}
    seen, maps = 0, set()
    if root == os.path.dirname(kshield.PIN_DIR):
        maps = kshield.pinned_maps() | {tpmlock.PIN, tpmlock.COUNT_PIN}
    for base, _dirs, names in fswalk.tree(root, limit):
        for name in sorted(names):
            seen += 1
            if seen > limit:
                return out
            path = os.path.join(base, name)
            if path in maps or base == bpflsm.EARLY_CUSTODY and name.startswith(bpflsm.CUSTODY_MAPS):
                continue
            try:
                fd = _pinned_fd(path)
            except OSError:
                continue
            try:
                if m := re.search(r"^prog_id:\s*(\d+)", _read(f"{PROC}/self/fdinfo/{fd}", 4096), re.M):
                    out.setdefault(int(m.group(1)), path)
            finally:
                os.close(fd)
    return out


def bpf_held(proc_root: str = PROC, links: bool = False) -> dict[int, list[int]]:
    """{id de programa BPF: pids que lo tienen abierto} desde /proc/*/fd y fdinfo. Con `links`, también quien tiene su enlace."""
    kinds = ("anon_inode:bpf-prog", "anon_inode:bpf_link", "anon_inode:bpf-link") if links else ("anon_inode:bpf-prog",)
    out: dict[int, list[int]] = {}
    try:
        pids = [p for p in os.listdir(proc_root) if p.isdigit()]
    except OSError:
        return out
    for p in pids:
        try:
            fds = os.listdir(f"{proc_root}/{p}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(f"{proc_root}/{p}/fd/{fd}") not in kinds:
                    continue
            except OSError:
                continue
            m = re.search(r"^prog_id:\s*(\d+)", _read(f"{proc_root}/{p}/fdinfo/{fd}", 4096), re.M)
            if m:
                out.setdefault(int(m.group(1)), []).append(int(p))
    return out


def _gate_loading() -> bool:
    try:
        from arx.modules import selfprotect
        return selfprotect.gate_loading()
    except Exception as err:  # noqa: BLE001
        vitals.swallowed("rootcheck._gate_loading", err)
        return False


def _settled(unknown: set[int]) -> set[int]:
    """Los que resultan ser de Arx al volver a leer su lista (ownprogs.settled)."""
    if not unknown:
        return set()
    try:
        from arx.modules import ownprogs
        return ownprogs.settled(unknown)
    except Exception as err:  # noqa: BLE001 - sin la lista, se avisa de todos
        vitals.swallowed("rootcheck._settled", err)
        return set()


def of_arx(unknown: set[int]) -> tuple[set[int], set[int]]:
    """De esos programas que no están en la lista de Arx: los que resultan ser suyos al volver a leerla (el gate los
    publica según los carga), y los que aún no se pueden juzgar porque el gate no los apuntó todos."""
    if not unknown:
        return set(), set()
    loading = _gate_loading()
    ours = _settled(unknown)
    return ours, unknown - ours if loading or _gate_loading() else set()


def check_bpf(own_pids: set[int] | None = None, held: bool = True) -> list[dict]:
    """Cada programa BPF nuevo, a fondo (sus helpers); con `held`, además los que tienen abiertos los procesos frente
    a los que enumera el kernel (cada 5 minutos: recorre los descriptores de todos)."""
    ids = bpf_prog_ids()
    if ids is None:
        return []
    out = []
    seen = _state["bpf_seen"]
    current = set(ids)
    try:   # los de Arx: el núcleo niega pedirlos a quien no es el servicio (modguard) y no hay nada que mirar
        from arx.modules import selfprotect
        mine = selfprotect.arx_bpf_ids()
    except Exception:  # noqa: BLE001
        mine = set()
    new = [i for i in ids if i not in seen and i not in mine]
    syms = kallsyms(("__bpf_call_base", *DANGEROUS_HELPERS)) if new else {}
    found = {}
    if new and not syms:
        _state["bpf_blind"] = True   # sin /proc/kallsyms no se pueden nombrar los helpers (status lo dice)
    for i in new:
        info = bpf_prog_info(i)
        if info is None:
            continue
        seen[i] = info
        if bad := helper_names(info["calls"], syms) if syms else []:
            found[i] = (info, bad)
    ours, late = of_arx(set(found))
    for i in late:                               # se juzga en la pasada siguiente
        seen.pop(i, None)
    for i, (info, bad) in found.items():
        if i not in ours and i not in late:
            _state["bpf_told"].add(i)
            out.append(_finding(
                "rootkit_bpf", "crit" if "bpf_probe_write_user" in bad or "bpf_override_return" in bad else "high",
                tr("a BPF program ({type} «{name}») calls {helpers}", type=info["type"], name=info["name"] or "?",
                   helpers=", ".join(bad)),
                tr("writing into another process's memory, changing what a kernel function returns or sending "
                   "signals from inside the kernel is what eBPF rootkits do (TripleCross, ebpfkit, bad-bpf)"),
                f"bpf|{info['type']}|{info['name']}|{','.join(bad)}", {**info, "helpers": bad}))
    for gone in [k for k in seen if k not in current]:
        seen.pop(gone, None)
    _state["bpf_told"] &= current
    if held:
        own = own_pids if own_pids is not None else {os.getpid()}
        missing = {prog: pids for prog, pids in bpf_held().items() if prog not in current and not set(pids) <= own}
        if missing:   # cargado después de la lista (systemd, al arrancar un servicio): se vuelve a pedir, y a mirar
            again, still = bpf_prog_ids(), bpf_held()
            missing = {} if again is None else {prog: still[prog] for prog in missing if prog in still and
                                                prog not in again and not set(still[prog]) <= own}
        for prog, pids in sorted(missing.items()):
            comm = _read(f"{PROC}/{pids[0]}/comm", 64).strip() or "?"
            out.append(_finding(
                "rootkit_bpf", "crit",
                tr("BPF program {id}, held by {comm} (pid {pid}), is hidden from the kernel's own list", id=prog,
                   comm=comm, pid=pids[0]),
                tr("a program a process has open always shows when the kernel lists them; one that does not means "
                   "the bpf() system call itself is hooked (ebpfkit)"),
                f"bpf-hidden|{comm}", {"prog_id": prog, "pids": pids, "comm": comm}))
    return out


# ── puertos ──────────────────────────────────────────────────────────────────
def _listed_ports(proc_root: str = PROC) -> dict[str, set[int]] | None:
    """Puertos locales de todos los sockets que /proc/net lista (cualquier estado): {tcp, udp}. None si no se puede
    leer la lista (sin ella, todo puerto ocupado parecería escondido)."""
    out = {"tcp": set(), "udp": set()}
    for proto, files in (("tcp", ("tcp", "tcp6")), ("udp", ("udp", "udp6"))):
        texts = [_read(f"{proc_root}/net/{f}", 64 << 20) for f in files]
        if not texts[0]:
            return None
        for text in texts:
            for line in textlines(text)[1:]:
                parts = line.split()
                if len(parts) > 2 and ":" in parts[1]:
                    try:
                        out[proto].add(int(parts[1].rsplit(":", 1)[1], 16))
                    except ValueError:
                        continue
    return out


# B93 (señuelo, rc9): un bind de prueba UDP es, para el vigía de puertos (otro hilo, cada 2 s), un «oyente nuevo de
# root que cerró antes de verle dueño»: alto, y el puerto bloqueado 60 min. Medido en Debian 13: 46 de esos por pasada
# profunda con el vigía sin pausas; con el vigía real, ~10 % de las pasadas daban un aviso. Cada socket de prueba
# apunta aquí su inodo y el vigía, en el mismo proceso, lo reconoce durante la pasada y su gracia. Desde otro proceso
# (arx triage con el guardián en marcha) no se sondea UDP: lo hace el guardián. Una marca en disco que dijera «otro
# Arx está sondeando» la podría escribir un atacante con root para esconder sus oyentes efímeros: no la hay.
_probe_inodes: set[int] = set()
_probe: dict = {"active": False, "until": 0.0}
PROBE_GRACE_S = 10.0


def own_probe(inode: int, now: float | None = None) -> bool:
    """¿Es ese socket uno de prueba de este proceso, durante la pasada o su gracia? (los inodos no se reutilizan pronto,
    pero fuera de la ventana no se cree a nadie)"""
    now = time.time() if now is None else now
    return inode in _probe_inodes and (_probe["active"] or now < _probe["until"])


def forget_probes(now: float | None = None) -> None:
    """pasada la gracia, los inodos de prueba no sirven a nadie (own_probe ya no los cree). Eran
    unos 65.500 enteros, ~4 MB, que se quedaban hasta la pasada profunda siguiente."""
    now = time.time() if now is None else now
    if _probe_inodes and not _probe["active"] and now >= _probe["until"]:
        _probe_inodes.clear()


def _busy(proto: str, port: int) -> bool:
    """¿Ocupado? Un bind de prueba en todas las direcciones (v6 con v4), con SO_REUSEADDR: lo que esté en TIME_WAIT
    no cuenta; un oyente o un socket conectado con ese puerto local, sí."""
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    try:
        s = socket.socket(socket.AF_INET6, kind)
    except OSError:
        s = socket.socket(socket.AF_INET, kind)
    if proto == "udp":
        try:
            _probe_inodes.add(os.fstat(s.fileno()).st_ino)   # el vigía de puertos no lo toma por un oyente (B93)
        except OSError:
            pass
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if s.family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind(("::", port))
        else:
            s.bind(("0.0.0.0", port))
        return False
    except OSError as e:
        return e.errno == errno.EADDRINUSE
    finally:
        s.close()


def check_ports(proc_root: str = PROC, busy=_busy, ports=range(1, 65536), udp: bool = True) -> list[dict]:
    """Un puerto ocupado que /proc/net no lista: un socket escondido (una puerta trasera que escucha, o la conexión
    con su servidor de control). Lo que sale se vuelve a mirar al segundo: no es uno que acaba de abrirse.
    `udp=False`: solo TCP (un bind sin listen no lo ve el vigía de puertos; uno UDP sí: B93)."""
    listed = _listed_ports(proc_root)
    if listed is None:
        return []
    _probe_inodes.clear()
    with _probing():
        cands = _unlisted(((proto, p) for proto in (("tcp", "udp") if udp else ("tcp",)) for p in ports), listed, busy)
        if not cands:
            return []
        time.sleep(PORT_AGAIN_S if proc_root == PROC else 0)
        listed = _listed_ports(proc_root)
        return [] if listed is None else [_hidden_port(*c, proc_root) for c in _unlisted(cands, listed, busy)]


@contextlib.contextmanager
def _probing():
    _probe["active"] = True
    try:
        yield
    finally:
        _probe.update(active=False, until=time.time() + PROBE_GRACE_S)


def _unlisted(ports, listed: dict, busy) -> list[tuple[str, int]]:
    return [(proto, p) for proto, p in ports if p not in listed[proto] and busy(proto, p)]


def _hidden_port(proto: str, p: int, proc_root: str = PROC) -> dict:
    f = _finding(
        "rootkit_port", "crit",
        tr("{proto} port {port} is in use but no program shows it: a hidden socket", proto=proto.upper(), port=p),
        tr("the port is taken (Arx could not open it) and the kernel's socket list does not include it: a "
           "rootkit hides a backdoor or its connection to its controller like this"),
        f"port|{proto}|{p}", {"proto": proto, "port": p})
    bound = _binder(proto, p) if proc_root == PROC else None
    if bound:
        # quién hizo el bind, apuntado en el kernel cuando ocurrió: el rootkit esconde el socket, no ese registro
        f["target"]["bound_by"] = bound
        f["detail"] += " · " + tr("bound by {comm} (pid {pid}, uid {uid}) {ago} s ago", comm=bound.get("comm"),
                                  pid=bound.get("pid"), uid=bound.get("uid"), ago=int(bound.get("ago_s") or 0))
    return f


# El guardián no prueba todos los puertos de una vez (son segundos sin mirar nada más): en cada barrido, un trozo, durante
# PORTS_SLICE_S. Los trozos van al azar, y lo dudoso se vuelve a mirar en el barrido siguiente en vez de esperar aquí.
PORT_AGAIN_S = 1.0
PORTS_SLICE_S = 0.1
PORT_BLOCK = 256


def start_ports() -> None:
    """Empieza una pasada por todos los puertos, si la anterior ya terminó."""
    if not _state.get("ports_left"):
        left = [(proto, first) for proto in ("tcp", "udp") for first in range(0, 65536, PORT_BLOCK)]
        random.shuffle(left)
        _state["ports_left"] = left


def ports_slice(proc_root: str = PROC, busy=_busy, clock=time.monotonic) -> list[dict]:
    """El trozo de este barrido: confirma lo dudoso del anterior y prueba más puertos."""
    left, doubt = _state.get("ports_left") or [], _state.get("ports_doubt") or []
    if not (left or doubt) or doubt and clock() - _state["ports_at"] < PORT_AGAIN_S:
        return []
    listed = _listed_ports(proc_root)
    if listed is None:
        return []
    until, cands = clock() + PORTS_SLICE_S, []
    with _probing():
        hidden = _unlisted(doubt, listed, busy)
        while left:
            proto, first = left.pop()
            cands += _unlisted([(proto, p) for p in range(max(first, 1), first + PORT_BLOCK)], listed, busy)
            if clock() >= until:
                break
    _state.update(ports_doubt=cands, ports_at=clock())
    return [_hidden_port(*c, proc_root) for c in hidden]


def _binder(proto: str, port: int) -> dict | None:
    """Quién hizo el último bind a ese puerto según el gate (bindtrace), sea cuando sea; None si no lo sabe."""
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "bind_owner", "proto": proto, "port": int(port), "any_age": True},
                                 timeout=1.0) or {}
    except Exception:  # noqa: BLE001
        r = {}
    owner = r.get("owner") if r.get("ok") else None
    if owner is None and proto == "tcp":     # sin gate, o sin LSM bpf: quién lo puso a la escucha (origin)
        from arx.modules import bindtrace, portwatch
        owner = portwatch._opened(bindtrace.LISTENS.on_port(port))
    if not isinstance(owner, dict) or owner.get("arx"):
        return None
    return {k: owner.get(k) for k in ("pid", "comm", "uid", "ago_s", "exe", "unit", "user", "alive") if k in owner}


# ── puertos por otro camino del núcleo (rc10): sock_diag por netlink frente a /proc/net ─────────────────────────────
# /proc/net/tcp lo genera tcp4_seq_show, lo que engancha un rootkit para esconder un puerto; sock_diag (lo que usa
# `ss`) recorre las mismas tablas por inet_diag, otro camino. Un oyente que sock_diag ve y /proc/net no, está escondido.
# Barato (una consulta por familia): va en el ritmo medio; el bind a los 65.535 puertos sigue en el profundo.
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST, NLM_F_DUMP = 0x1, 0x300
NLMSG_DONE, NLMSG_ERROR = 3, 2
TCP_LISTEN = 10


def _diag_listeners(family: int) -> set[int] | None:
    """Los puertos TCP en escucha de una familia según sock_diag; None si no se puede preguntar."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        sk = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG)
    except (OSError, AttributeError):
        return None
    try:
        sk.settimeout(2.0)
        # inet_diag_req_v2: family, protocol, ext, pad, states, inet_diag_sockid (48 bytes, ceros: todos)
        req = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, 1 << TCP_LISTEN) + b"\0" * 48
        hdr = struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1, 0)
        sk.sendto(hdr + req, (0, 0))
        ports: set[int] = set()
        while True:
            data = sk.recv(1 << 16)
            off = 0
            while off + 16 <= len(data):
                ln, typ, _flags, _seq, _pid = struct.unpack_from("=IHHII", data, off)
                if ln < 16:
                    return ports
                if typ == NLMSG_DONE:
                    return ports
                if typ == NLMSG_ERROR:
                    return None
                body = off + 16
                if typ == SOCK_DIAG_BY_FAMILY and body + 8 <= len(data):
                    # inet_diag_msg: family, state, timer, retrans, then sockid: sport (big endian), dport, ...
                    state = data[body + 1]
                    sport = struct.unpack_from(">H", data, body + 4)[0]
                    if state == TCP_LISTEN:
                        ports.add(sport)
                off += (ln + 3) & ~3
    except OSError:
        return None
    finally:
        sk.close()


def _proc_listeners(proc_root: str = PROC) -> set[int] | None:
    out: set[int] = set()
    texts = [_read(f"{proc_root}/net/{f}", 64 << 20) for f in ("tcp", "tcp6")]
    if not texts[0]:
        return None
    for text in texts:
        for line in textlines(text)[1:]:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "0A" and ":" in parts[1]:
                try:
                    out.add(int(parts[1].rsplit(":", 1)[1], 16))
                except ValueError:
                    continue
    return out


def check_listeners(proc_root: str = PROC, diag=None) -> list[dict]:
    """Un puerto en escucha que sock_diag ve y /proc/net no lista. Lo que sale se vuelve a mirar: no uno recién abierto."""
    diag = diag or (lambda: _union(_diag_listeners(socket.AF_INET), _diag_listeners(socket.AF_INET6)))
    seen, listed = diag(), _proc_listeners(proc_root)
    if seen is None or listed is None:
        return []
    cands = seen - listed
    if not cands:
        return []
    time.sleep(0.5 if proc_root == PROC else 0)
    seen2, listed2 = diag(), _proc_listeners(proc_root)
    if seen2 is None or listed2 is None:
        return []
    return [_finding(
        "rootkit_port", "crit",
        tr("TCP port {port} is listening (the kernel's socket diagnostics say so) but /proc/net hides it", port=p),
        tr("two paths of the kernel disagree about who listens: something rewrites what /proc shows (a rootkit hiding "
           "its backdoor)"),
        f"port|tcp|{p}", {"proto": "tcp", "port": p, "via": "sock_diag"}) for p in sorted(cands & (seen2 - listed2))]


def _union(a: set | None, b: set | None) -> set | None:
    if a is None and b is None:
        return None
    return (a or set()) | (b or set())


# ── el código del kernel, leído de /proc/kcore (rc10) ────────────────────────
# Un rootkit de módulo que no usa ftrace reescribe la tabla de llamadas al sistema (Diamorphine en kernels < 6.9) o el
# principio de una función (un salto a su código: khook, Reptile). Ninguna de las dos cosas se ve en una lista: hay que
# leer el código. /proc/kcore es la memoria del kernel con su mapa (un ELF); /proc/kallsyms da dónde está cada cosa.
# En x86 desde 6.9 la tabla ya no se usa para despachar (un switch), pero un rootkit viejo la seguiría tocando.
KCORE = "/proc/kcore"
PT_LOAD = 1
TEXT_FUNCS = ("__x64_sys_getdents64", "__x64_sys_getdents", "__x64_sys_kill", "__x64_sys_bpf", "__x64_sys_openat",
              "__x64_sys_init_module", "__x64_sys_finit_module", "__x64_sys_delete_module", "__x64_sys_newfstatat",
              "__x64_sys_statx", "filldir64", "filldir", "proc_pid_readdir", "proc_pid_lookup", "proc_root_readdir",
              "tcp4_seq_show", "tcp6_seq_show", "udp4_seq_show", "udp6_seq_show", "packet_rcv", "tpacket_rcv",
              "inet_diag_dump_icsk", "kill_pid_info", "audit_log_start", "vfs_statx", "do_sys_openat2")
ENDBR64 = b"\xf3\x0f\x1e\xfa"


def kcore_segments(fd: int) -> list[tuple[int, int, int]] | None:
    """(dirección virtual, desplazamiento en el fichero, tamaño) de cada PT_LOAD del ELF de /proc/kcore."""
    try:
        head = os.pread(fd, 64, 0)
    except OSError:
        return None
    if len(head) < 64 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", head, 32)
    phentsize, phnum = struct.unpack_from("<HH", head, 54)
    if phentsize < 56 or not 0 < phnum < 4096:
        return None
    try:
        table = os.pread(fd, phentsize * phnum, phoff)
    except OSError:
        return None
    out = []
    for i in range(phnum):
        if len(table) < (i + 1) * phentsize:
            break
        ptype, _flags, off, vaddr, _paddr, filesz = struct.unpack_from("<IIQQQQ", table, i * phentsize)
        if ptype == PT_LOAD and filesz:
            out.append((vaddr, off, filesz))
    return out


def kcore_read(fd: int, segs: list[tuple[int, int, int]], addr: int, n: int) -> bytes | None:
    for vaddr, off, size in segs:
        if vaddr <= addr and addr + n <= vaddr + size:
            try:
                data = os.pread(fd, n, off + addr - vaddr)
            except OSError:
                return None
            return data if len(data) == n else None
    return None


def inline_hook(code: bytes) -> str | None:
    """Qué salto hay al principio de una función x86-64 (después de endbr64), o None. La llamada de ftrace (e8) y el
    nop de 5 bytes son lo normal; lo de ftrace se mira en enabled_functions."""
    c = code[4:] if code[:4] == ENDBR64 else code
    if c[:1] == b"\xe9":
        return "jmp rel32"
    if c[:2] == b"\xff\x25":
        return "jmp [rip]"
    if c[:1] == b"\x68" and c[5:6] == b"\xc3":
        return "push+ret"
    if c[:2] in (b"\x48\xb8", b"\x48\xb9", b"\x49\xbb", b"\x49\xba") and c[10:12] in (b"\xff\xe0", b"\xff\xe1") \
            or c[:2] in (b"\x49\xbb", b"\x49\xba") and c[10:13] in (b"\x41\xff\xe3", b"\x41\xff\xe2"):
        return "movabs+jmp"
    return None


def _table_size(table: int, proc_root: str = PROC) -> int | None:
    """Bytes de sys_call_table: hasta el símbolo siguiente del núcleo (una vez por arranque)."""
    cache = _state.setdefault("kcore", {})
    boot = _read(f"{proc_root}/sys/kernel/random/boot_id", 64).strip()
    if cache.get("boot") == boot and "table_size" in cache:
        return cache["table_size"]
    nxt = None
    try:
        with open(f"{proc_root}/kallsyms", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3 or len(parts) > 3:      # los de módulos llevan [módulo]: fuera
                    continue
                try:
                    a = int(parts[0], 16)
                except ValueError:
                    continue
                if table < a and (nxt is None or a < nxt):
                    nxt = a
    except OSError:
        nxt = None
    size = (nxt - table) if nxt and 8 <= nxt - table <= 8 * 2048 else None
    cache.update(boot=boot, table_size=size)
    return size


def ftrace_call(code: bytes) -> bool:
    """¿Empieza (tras endbr64) con la llamada que pone ftrace cuando la función está enganchada?"""
    c = code[4:] if code[:4] == ENDBR64 else code
    return c[:1] == b"\xe8"


@serialized("rootcheck", soft=True)
def _kcore_mark(boot: str | None = None) -> str | None:
    """El arranque en que /proc/kcore se pudo leer, guardado en el estado de Arx (o leído de él)."""
    try:
        from arx import config
        path = config.state_dir() / "rootcheck.json"
        if boot is None:
            return (config.read_json(path, {}) or {}).get("kcore_ok_boot")
        config.write_json(path, {**(config.read_json(path, {}) or {}), "kcore_ok_boot": boot}, soft=True)
    except Exception:  # noqa: BLE001 — el estado nunca tumba una comprobación
        return None
    return boot


KCORE_WAITS = 3            # veces seguidas que se espera a que el gate reconozca al guardián antes de darlo por tapado
KCORE_WAIT_S = 60.0


def _known_to_gate() -> bool | None:
    try:
        from arx.modules import selfprotect
        return selfprotect.known_to_gate()
    except Exception as _err:  # noqa: BLE001 — sin saberlo, se intenta leer igual
        vitals.swallowed("rootcheck._known_to_gate", _err)
        return None


def _kcore_gone(st: dict, boot: str, why: str) -> list[dict]:
    """La memoria del kernel no se puede leer. Si en este mismo arranque se pudo, algo la está tapando (Singularity
    bloquea /proc/kcore para que no lo lean AVML ni nadie): eso solo ya es un aviso."""
    st["status"] = "unavailable"
    if not boot or (st.get("ok_boot") or _kcore_mark()) != boot:
        return []
    return [_finding(
        "rootkit_hook", "crit",
        tr("the kernel's memory (/proc/kcore) could be read earlier in this boot and now it cannot ({why}): something "
           "is blocking it", why=printable(why)[:80]),
        tr("nothing legitimate takes /proc/kcore away from root without a reboot; rootkits do it so memory forensics "
           "and checks like this one go blind"),
        f"kcore_blocked|{boot}", {"why": printable(why)[:200]})]


def check_kernel_text(proc_root: str = PROC, kcore: str = KCORE, probes: str | None = None,
                      machine: str | None = None, enabled: str | None = None) -> list[dict]:
    """La tabla de llamadas al sistema y el principio de las funciones con las que se esconde algo, leídos del kernel."""
    syms = kallsyms(("sys_call_table", "_stext", "_etext", *TEXT_FUNCS), proc_root)
    lo, hi = syms.get("_stext"), syms.get("_etext")
    st = _state.setdefault("kcore", {})
    if not lo or not hi:
        st["status"] = "no-kallsyms"
        return []
    boot = _read(f"{proc_root}/sys/kernel/random/boot_id", 64).strip()
    known = _known_to_gate() if kcore == KCORE else None
    try:
        fd = os.open(kcore, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        if known is False and e.errno in (errno.EPERM, errno.EACCES) and st.get("waits", 0) < KCORE_WAITS:
            # el gate contesta y aún no da a este guardián por comprobado (recién arrancado): su propio núcleo se lo niega.
            # No es que alguien la tape: se vuelve a mirar en un minuto, y si sigue así, se dice como siempre
            st["waits"] = st.get("waits", 0) + 1
            st["status"] = "waiting"
            return []
        return _kcore_gone(st, boot, str(e))   # sin CAP_SYS_RAWIO, o lockdown=confidentiality… o alguien lo tapa
    st["waits"] = 0
    out = []
    try:
        segs = kcore_segments(fd)
        if not segs:
            return _kcore_gone(st, boot, "no segments")
        st["status"] = "ok"
        if st.get("ok_boot") != boot:
            st["ok_boot"] = boot
            _kcore_mark(boot)            # un reinicio del guardián tras el rootkit no lo olvida
        table = syms.get("sys_call_table")
        size = _table_size(table, proc_root) if table else None
        raw = kcore_read(fd, segs, table, size) if table and size else None
        if raw:
            entries = list(struct.unpack(f"<{len(raw) // 8}Q", raw[:len(raw) // 8 * 8]))
            while entries and not entries[-1]:
                entries.pop()                       # el relleno de alineación hasta el símbolo siguiente
            # un cero nunca es un gancho (esa llamada tumbaría el sistema): solo lo que apunta a otro sitio
            bad = [(i, e) for i, e in enumerate(entries) if e and not lo <= e < hi]
            st["syscalls"] = len(entries)
            if bad and len(bad) < len(entries):      # todas fuera = no es la tabla (mal leída): no se acusa
                nums = ", ".join(str(i) for i, _ in bad[:12]) + ("…" if len(bad) > 12 else "")
                out.append(_finding(
                    "rootkit_hook", "crit",
                    tr("the system call table has {n} entries that point outside the kernel's code (numbers {nums}):"
                       " something replaced them", n=len(bad), nums=nums),
                    tr("replacing system calls with its own code is how kernel module rootkits hide files, processes "
                       "and themselves (Diamorphine, Reptile); nothing legitimate does it"),
                    "syscall_table|" + ",".join(str(i) for i, _ in bad[:32]),
                    {"entries": [{"nr": i, "to": hex(e)} for i, e in bad[:32]]}))
        if (machine or platform.machine()) == "x86_64":
            probed = {k["func"] for k in kprobes(probes)}
            # lo que ftrace dice que tiene enganchado; None si tracefs no se puede leer (entonces no se cruza)
            listing = _tracing_file("enabled_functions") if enabled is None else enabled
            traceable = enabled is not None or bool(_tracing_file("available_filter_functions")[:1])
            listed = {h["func"].split(".", 1)[0] for h in ftrace_hooks(listing)} if traceable else None
            for func in TEXT_FUNCS:
                addr = syms.get(func)
                if not addr or func in probed:      # una kprobe optimizada también es un salto: ya la avisa check_hooks
                    continue
                code = kcore_read(fd, segs, addr, 16)
                what = inline_hook(code) if code else None
                if code and not what and listed is not None and ftrace_call(code) and func not in listed:
                    # el código dice «enganchada por ftrace» y ftrace no la lista: alguien escondió su gancho de la
                    # lista (se vuelve a mirar: uno que se acaba de poner o quitar no cuenta)
                    again = _tracing_file("enabled_functions") if enabled is None else enabled
                    code2 = kcore_read(fd, segs, addr, 16)
                    if code2 and ftrace_call(code2) and func not in {h["func"].split(".", 1)[0]
                                                                     for h in ftrace_hooks(again)}:
                        out.append(_finding(
                            "rootkit_hook", "crit",
                            tr("{func} is hooked through ftrace in the kernel's code, but ftrace's own list does not "
                               "show it: someone hid the hook", func=func),
                            tr("a rootkit that hooks through ftrace and also hides from ftrace's list (Singularity "
                               "and others on kernels 6.x); the list and the code always agree otherwise"),
                            f"ftrace_hidden|{func}", {"func": func, "bytes": code2.hex()}))
                        continue
                if what:
                    out.append(_finding(
                        "rootkit_hook", "crit",
                        tr("{func} starts with a jump ({what}): code that runs before the kernel's own, on a function "
                           "used to list processes, files or connections", func=func, what=what),
                        tr("an inline hook is how rootkits that avoid ftrace intercept the kernel (khook, Reptile); "
                           "the kernel itself only puts a no-op or the ftrace call there"),
                        f"inline|{func}", {"func": func, "pattern": what, "bytes": code.hex()}))
    finally:
        os.close(fd)
    return out


# ── procesos que el kernel vio nacer y no ha visto morir, y que /proc no tiene (rc10) ─────────────────────────
def check_born_hidden(exists=None, pause: float = 1.0) -> list[dict]:
    """Singularity esconde un proceso de /proc, de cgroup.procs, de la lista de hijos del padre y de kill/pidfd/getsid;
    no del aviso de nacimiento y de salida del conector de procesos. Dos miradas: una salida que aún está en la cola
    no cuenta."""
    from arx.modules import born
    first = born.candidates(exists=exists)
    if not first:
        return []
    time.sleep(pause)
    again = born.candidates(exists=exists)
    hidden = sorted(pid for pid in first if pid in again)
    if not hidden:
        return []
    shown = ", ".join(str(p) for p in hidden[:12]) + ("…" if len(hidden) > 12 else "")
    return [_finding(
        "rootkit_process", "crit",
        tr("{n} process(es) the kernel saw start and never saw end are not in /proc (pids {pids}): hidden from inside "
           "the kernel", n=len(hidden), pids=shown),
        tr("the kernel announces every process that starts and ends; one that started, did not end and that no list, "
           "signal or lookup admits exists is hidden by a rootkit (Singularity and others on kernels 6.x)"),
        "born_hidden|" + ",".join(str(p) for p in hidden[:32]),
        {"pids": hidden[:64], "parents": {str(p): again[p].get("parent") for p in hidden[:64]}})]


# ── ficheros escondidos: el directorio leído del disco frente a lo que lista el sistema (rc10) ─────────────────
# Un rootkit de kernel que engancha getdents/filldir hace mentir a ls, a la libc y a la llamada cruda: todas pasan por
# el mismo kernel. Los bloques del directorio en el dispositivo no mienten (ext4raw). Solo ext2/3/4 locales.
FILE_DIRS = ("/etc", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/systemd/system", "/etc/ld.so.conf.d",
             "/etc/profile.d", "/etc/sudoers.d", "/etc/modules-load.d", "/etc/modprobe.d", "/etc/udev/rules.d",
             "/etc/pam.d", "/etc/ssh", "/root", "/root/.ssh", "/var/spool/cron", "/var/spool/cron/crontabs", "/tmp",
             "/var/tmp", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/systemd/system",
             "/boot")
MAX_HOMES = 50


def _file_dirs() -> list[str]:
    dirs = list(FILE_DIRS) + [f"/lib/modules/{platform.release()}"]
    try:
        homes = sorted(e.path for e in os.scandir("/home") if e.is_dir(follow_symlinks=False))[:MAX_HOMES]
    except OSError:
        homes = []
    for h in homes:
        dirs += [h, f"{h}/.ssh", f"{h}/.config/systemd/user"]
    seen, out = set(), []
    for d in dirs:
        real = os.path.realpath(d)
        if real not in seen and os.path.isdir(real) and not os.path.islink(d):
            seen.add(real)
            out.append(d)
    return out


def _hidden_in(d: str, raw_fn, list_fn) -> set[str] | None:
    try:
        listed = set(list_fn(d))
    except OSError:
        return None
    raw = raw_fn(d)
    return None if raw is None else raw - listed


def check_files(dirs=None, raw_fn=None, list_fn=os.listdir, pause: float = 0.5) -> list[dict]:
    """Nombres que están en los bloques del directorio y que el sistema no lista. Dos vueltas: lo que se crea o se
    borra entre una lectura y la otra no cuenta."""
    from arx.modules import ext4raw
    raw_fn = raw_fn or ext4raw.raw_listdir
    dirs = _file_dirs() if dirs is None else dirs
    first, readable = {}, 0
    for d in dirs:
        got = _hidden_in(d, raw_fn, list_fn)
        if got is None:
            continue
        readable += 1
        if got:
            first[d] = got
    _state.setdefault("files", {})["dirs"] = readable
    if not first:
        return []
    time.sleep(pause)
    out = []
    for d, names in sorted(first.items()):
        again = _hidden_in(d, raw_fn, list_fn)
        hidden = sorted(names & (again or set()))
        if not hidden:
            continue
        shown = ", ".join(printable(n)[:60] for n in hidden[:8]) + ("…" if len(hidden) > 8 else "")
        out.append(_finding(
            "rootkit_file", "crit",
            tr("{n} file(s) in {d} are on the disk but the system does not list them: {names}", n=len(hidden), d=d,
               names=shown),
            tr("only something inside the kernel hides a file from every program at once (a rootkit hooking the "
               "directory listing); Arx read the folder's blocks straight from the disk"),
            f"hidden_file|{d}|" + "|".join(hidden[:16]), {"dir": d, "names": hidden[:64]}))
    return out


# ── ritmos ───────────────────────────────────────────────────────────────────
def sweep(now: float | None = None, force: str | None = None) -> list[dict]:
    """Lo que toca en este barrido. `force`: light/medium/deep (arx triage y las pruebas)."""
    from arx.modules.selfprofile import section
    forget_probes()
    now = time.monotonic() if now is None else now
    with section("rootcheck.taint"):
        out = check_taint()
    with section("rootcheck.hooks"):
        out += check_hooks()
    _state["runs"]["light"] += 1
    medium = force in ("medium", "deep") or now - _state["medium_at"] >= MEDIUM_EVERY_S
    if medium:
        _state["medium_at"] = now
        _state["runs"]["medium"] += 1
        from arx.modules import response
        own = {p for p in _pids() if response._is_own_process(p)}
        with section("rootcheck.medium"):
            out += check_processes() + check_bpf(own_pids=own) + check_listeners() + check_born_hidden()
        from arx.modules import nethooks, tracehooks, tracewatch
        with section("rootcheck.net_hooks"):
            links = nethooks.link_infos()
            nethooks.scan(_state["bpf_told"], links)
        with section("rootcheck.trace_hooks"):
            tracehooks.scan(links, _state["bpf_told"])
        with section("rootcheck.trace_watch"):
            tracewatch.scan(links, _state["bpf_told"])
    else:
        with section("rootcheck.bpf"):
            out += check_bpf(held=False)
    with section("rootcheck.ports"):
        out += ports_slice()
    if not _state["deep_next"]:
        _state["deep_next"] = now + random.uniform(DEEP_MIN_S / 3, DEEP_MAX_S / 3)   # el primero, antes
    if force == "deep" or now >= _state["deep_next"]:
        _state["deep_at"] = now
        _state["deep_next"] = now + random.uniform(DEEP_MIN_S, DEEP_MAX_S)
        _state["runs"]["deep"] += 1
        if force == "deep":
            out += check_ports()
        else:
            start_ports()
        out += check_kernel_text() + check_files()
    elif _state.get("kcore_again") is not None and now >= _state["kcore_again"]:
        out += check_kernel_text()               # solo esto: el gate aún no reconocía al guardián la vez anterior
    else:
        return out
    waiting = (_state.get("kcore") or {}).get("status") == "waiting"
    _state["kcore_again"] = now + KCORE_WAIT_S if waiting else None
    return out


def _pids() -> list[int]:
    try:
        return [int(p) for p in os.listdir(PROC) if p.isdigit()]
    except OSError:
        return []


def status() -> dict:
    from arx.modules import tracehooks, tracewatch
    return {"runs": dict(_state["runs"]), "taint": _state["taint"], "bpf_programs": len(_state["bpf_seen"]),
            "bpf_hooks": tracehooks.items(), "kernel_watchers": tracewatch.items(),
            "bpf_helpers_visible": not _state.get("bpf_blind"),
            "kernel_text": (_state.get("kcore") or {}).get("status"),
            "raw_dirs": (_state.get("files") or {}).get("dirs")}
