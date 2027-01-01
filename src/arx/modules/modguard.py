"""Arx · modguard: nadie mete código en el kernel sin que Arx lo sepa, y sin tu palabra desde una sesión (rc10)

Un rootkit de kernel entra como módulo (Diamorphine, Reptile, Singularity) o cambiando el kernel entero (kexec).
`kernel.modules_disabled=1` lo cierra todo, pero también los módulos que Docker, iptables o un disco nuevo piden solos
(br_netfilter, overlay, nf_*, xt_*). Arx lo cierra en tres capas que no chocan con eso:

  1. **Solo módulos firmados** (`sig_enforce`): todos los núcleos de distribución verifican la firma de cada módulo
     contra sus llaves, pero sin exigirla (uno sin firma carga y deja la marca E). El parámetro se puede activar en
     caliente, solo hacia «sí» hasta reiniciar. Los módulos de la distribución están firmados (los de Docker también):
     siguen cargando. Uno compilado en casa (todos los rootkits) se rechaza. Arx lo activa solo si nada de lo que hay
     cargado o instalado para este kernel necesita módulos sin firma o firmados por otra llave (DKMS, NVIDIA, ZFS…);
     si no, lo dice y no lo activa (`modules.signed_only: on` lo fuerza, `off` lo deja). Se repite en cada arranque.
  2. **El LSM bpf** (Debian 13 y Rocky 9 de serie; Ubuntu con `lsm=…,bpf`): dos programas en `kernel_read_file`
     (Ubuntu y Debian cargan el módulo desde el fichero) y `kernel_load_data` (Rocky lo carga desde memoria) apuntan
     cada carga de un módulo o de un kernel para kexec: quién (proceso, cuenta, sesión) y qué se decidió. Desde una
     SESIÓN interactiva (user.slice: una shell, sudo dentro de ella) se niega salvo que abras una ventana con tu palabra
     (`arx protect modules unlock 10m`); un servicio (dockerd), las cargas que pide el propio kernel y el arranque, no.
     La ventana es de la sesión que la abrió: lo que carga otra se niega igual (0.1.2). Con la autoprotección puesta,
     un kernel para kexec la pide a todos, también a un servicio: lo único que pasa sin ella, una vez por arranque, es
     el kernel de volcado que carga el kdump de la distribución, comprobado por su identidad (kdumpid).
     Un tercer programa, en `kernel_module_request`, solo apunta: qué módulo se pidió al abrir una familia de red o un
     protocolo, y quién lo pidió (kdoors lo convierte en aviso si aquí no se había cargado nunca).
  3. **Los programas de Arx no se sueltan:** un tercero en el gancho `bpf` niega a todo lo que no es Arx pedir un
     descriptor de sus programas, mapas o enlaces por su id (lo que haría falta para soltarlos o vaciar sus mapas).

Medido antes de escribirlo: Ubuntu 24.04 (6.8, kmod 31) y Debian 13 (6.12, kmod 34) cargan con
finit_module(MODULE_INIT_COMPRESSED_FILE); Rocky 9 (5.14, kmod 28) descomprime en espacio de usuario e init_module.
Los tres: CONFIG_MODULE_SIG=y, sig_enforce=N y escribible, ningún módulo cargado sin firma válida.
"""
from __future__ import annotations

import contextlib
import glob
import lzma
import os
import re
import struct
import subprocess
import threading
import time

from arx import config, fswalk, runcmd
from arx.i18n import tr
from arx.textio import kernel_set
from arx.modules import bpflsm as b
from arx.modules import kept, vitals

SIG_PARAM = "/sys/module/module/parameters/sig_enforce"
SIG_MAGIC = b"~Module signature appended~\n"
THIRD_PARTY_DIRS = ("updates", "extra", "misc", "dkms", "weak-updates")
READING_MODULE, READING_KEXEC_IMAGE, READING_KEXEC_INITRAMFS = 2, 3, 4
READING_MODULE_COMPRESSED = 7   # Linux 7: un .ko.xz o .ko.zst que descomprime el propio núcleo se lee con su clase
KIND_MODULE, KIND_KEXEC, KIND_KDUMP = 1, 2, 3   # el 3, un kernel de volcado (se carga con KEXEC_ON_CRASH)
KIND_UNLOAD, KIND_KEXEC_MEM = 4, 5              # descargar el de volcado; tocar la memoria del kexec que lo carga
KIND_NAME = {KIND_MODULE: "module", KIND_KEXEC: "kexec", KIND_KDUMP: "kdump", KIND_UNLOAD: "kdump_unload",
             KIND_KEXEC_MEM: "kexec_mem"}
HOOKS = {"read": "bpf_lsm_kernel_read_file", "load": "bpf_lsm_kernel_load_data", "bpf": "bpf_lsm_bpf",
         "request": "bpf_lsm_kernel_module_request", "ptrace": "bpf_lsm_ptrace_access_check"}
HOOK_ARGS = {"read": ("id", "file"), "load": ("id",), "bpf": ("cmd", "attr"), "request": ("kmod_name",),
             "ptrace": ("mode", "child")}
PTRACE_MODE_ATTACH = 2
BPF_PROG_GET_FD_BY_ID, BPF_MAP_GET_FD_BY_ID, BPF_LINK_GET_FD_BY_ID = 13, 14, 30
OBJ_PROG, OBJ_MAP, OBJ_LINK = 1, 2, 3
ID_OF_SET = 2           # en «ids»: lo del conjunto fijado, que el gate siguiente pide por su id antes de estar registrado
BPF_NEXT_ID = ((11, OBJ_PROG), (12, OBJ_MAP), (31, OBJ_LINK))        # pedir el siguiente: así se recorren
ENOENT = 2
BPF_MAP_TYPE_LRU_HASH = 9
HELPER_CURRENT_TASK_BTF = 158
HELPER_PROBE_READ_KERNEL_STR = 115
DECIDED = {0: "allowed", 1: "denied", 2: "observed", 3: "window", 4: "verified", 5: "denied"}     # 5: NOT_KNOWN
NOT_KNOWN = 5           # lo arrancó systemd desde una unidad que Arx no conoce (unithome, knownunits)
MAX_LOG = 1024
MAX_IDS = 4096          # 0.1.3: el gate y el guardián tienen unos 650 objetos (programas, mapas y enlaces)
IDS_KEPT_FREE = 16      # huecos que no se usan: el de hold() y los que cambian mientras se pone al día
MAX_WINDOWS, MAX_KDUMP, MAX_TOOLS = 16, 8, 32
WINDOW_SLACK_NS = 500_000_000
UNIT_NAME = 128
# n, kind|via<<8, decision, uid_gid, cgroup de 2º nivel (user-UID.slice), comm[16], nivel de su cgroup, nombre[128] y
# cuándo fue la primera (bpf_ktime_get_ns)
LOG_WHEN = 64 + UNIT_NAME
LOG_VALUE = LOG_WHEN + 8
STATE_VALUE = 40        # ventana (hasta), enforce, cgroup de user.slice, banderas, ¿puede aún el kdump del arranque?
UNLOCK_MAX_MIN = 60
# 0.1.2: el kexec que kdumpid comprobó: hasta cuándo, ¿con la ventana abierta?, y los inodos y dispositivos del kernel y
# del initramfs que comprobó. Su clave, la identidad del proceso (bpflsm.ident_key)
KDUMP_VALUE = 40
KEXEC_SYS = ("/sys/kernel/kexec_crash_loaded", "/sys/kernel/kexec_crash_size")
KEXEC_LOADED = "/sys/kernel/kexec_loaded"
HELPER_TASK_PT_REGS = 175
# la llamada con que se carga: su número y dónde están sus banderas, por arquitectura (kexec_load, con su número de
# segmentos: 0 es descargar; y kexec_file_load)
KEXEC_CALLS = {"x86_64": ("orig_ax", 246, "r10", "si", 320, "r8"), "aarch64": ("syscallno", 104, 3, 1, 294, 4)}
KEXEC_ON_CRASH, KEXEC_FILE_ON_CRASH = 1, 2


# ── la política ───────────────────────────────────────────────────────────────
def settings(cfg: dict | None) -> dict:
    m = (cfg or {}).get("modules") or {}
    signed = m.get("signed_only", "auto")
    guard = m.get("guard", "enforce")
    return {"signed_only": signed if signed in ("auto", "on", "off") else "auto",
            "guard": guard if guard in ("enforce", "observe", "off") else "enforce"}


def sig_enforced(path: str = SIG_PARAM) -> bool | None:
    try:
        with open(path, newline="\n") as f:
            return f.read().strip() in ("Y", "1")
    except OSError:
        return None


def _signed(path: str) -> bool | None:
    """¿Lleva firma este fichero de módulo? (.ko, .ko.xz; .ko.zst con el programa zstd; .ko.gz). None: no se sabe."""
    try:
        if path.endswith(".ko"):
            with open(path, "rb") as f:
                f.seek(-len(SIG_MAGIC), os.SEEK_END)
                return f.read() == SIG_MAGIC
        if path.endswith(".ko.xz"):
            with lzma.open(path) as f:
                data = f.read()
            return data.endswith(SIG_MAGIC)
        if path.endswith(".ko.gz"):
            import gzip
            with gzip.open(path) as f:
                return f.read().endswith(SIG_MAGIC)
        if path.endswith(".ko.zst") and runcmd.tool("zstd"):
            r = runcmd.run(["zstd", "-dcq", path], capture_output=True, timeout=30)
            return r.returncode == 0 and r.stdout.endswith(SIG_MAGIC)
    except (OSError, lzma.LZMAError, ValueError, subprocess.TimeoutExpired):
        return None
    return None


def _signer(path: str) -> str | None:
    if not runcmd.tool("modinfo"):
        return None
    try:
        r = runcmd.run(["modinfo", "-F", "signer", path], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (r.stdout or "").strip() or None if r.returncode == 0 else None


def blockers(release: str | None = None, root: str = "/") -> list[str]:
    """Lo que dejaría de cargar con «solo firmados»: módulos cargados sin firma válida (marca E) y módulos de terceros
    para este kernel sin firma o firmados por otra llave que la de la distribución. Vacío: se puede activar."""
    out = []
    for t in glob.glob(os.path.join(root, "sys/module/*/taint")):
        try:
            with open(t, newline="\n") as f:
                if "E" in f.read():
                    out.append(tr("loaded without a valid signature: {m}", m=t.split("/")[-2]))
        except OSError:
            continue
    release = release or os.uname().release
    base = os.path.join(root, "lib/modules", release)
    distro = None
    for probe in sorted(glob.glob(os.path.join(base, "kernel/drivers/net/dummy.ko*")))[:1] + \
            sorted(glob.glob(os.path.join(base, "kernel/fs/*/*.ko*")))[:1]:
        distro = _signer(probe)
        if distro:
            break
    third = []
    for d in THIRD_PARTY_DIRS:
        for dirpath, _dirs, names in fswalk.tree(os.path.join(base, d)):
            third += [os.path.join(dirpath, n) for n in names if re.search(r"\.ko(\.(xz|zst|gz))?$", n)]
    for p in sorted(third)[:200]:
        signed = _signed(p)
        if signed is False:
            out.append(tr("unsigned module for this kernel: {p}", p=p))
        elif signed is None:
            out.append(tr("module whose signature could not be checked: {p}", p=p))
        elif distro and _signer(p) not in (distro, None):
            out.append(tr("module signed by another key ({s}): {p}", s=_signer(p), p=p))
    if os.path.isdir(os.path.join(root, "var/lib/dkms")) and any(
            os.path.isdir(x) for x in glob.glob(os.path.join(root, "var/lib/dkms/*/*", release))):
        out.append(tr("DKMS builds modules for this kernel (/var/lib/dkms)"))
    return out


def apply_signed(cfg: dict | None, path: str = SIG_PARAM, check=blockers) -> dict:
    """Activa «solo firmados» si toca. {state: on|off|unavailable, why, changed}."""
    mode = settings(cfg)["signed_only"]
    cur = sig_enforced(path)
    if cur is None:
        return {"state": "unavailable", "why": tr("this kernel cannot check module signatures"), "changed": False}
    if cur:
        return {"state": "on", "why": None, "changed": False}
    if mode == "off":
        return {"state": "off", "why": tr("off in the configuration (modules.signed_only)"), "changed": False}
    if mode == "auto":
        found = check()
        if found:
            return {"state": "off", "why": "; ".join(found[:3]) + ("…" if len(found) > 3 else ""), "changed": False,
                    "blockers": found}
    try:
        kernel_set(path, 1)
    except OSError as e:
        return {"state": "off", "why": f"{type(e).__name__}: {e}", "changed": False}
    return {"state": "on" if sig_enforced(path) else "off", "why": None, "changed": True}


# ── los programas del núcleo ──────────────────────────────────────────────────
def offsets(btf: b.BTF) -> dict | None:
    from arx.modules import kbrake
    out = {"hooks": {}, "arg": {}, "loginuid": btf.member("task_struct", "loginuid"),
           "sessionid": btf.member("task_struct", "sessionid"),
           "group_leader": btf.member("task_struct", "group_leader"),      # quién es Arx: bpflsm.current_ident
           "real_parent": btf.member("task_struct", "real_parent"), "task_flags": btf.member("task_struct", "flags"),
           "start": btf.member("task_struct", "start_boottime") or btf.member("task_struct", "real_start_time")}
    if out["group_leader"] is None or out["start"] is None:
        return None
    for hook, func in HOOKS.items():
        tid = btf.find(btf.KIND_FUNC, func)
        params = kbrake.func_params(btf, func) or []
        want = HOOK_ARGS[hook]
        if tid is None or not set(want) <= set(params):
            continue
        out["hooks"][hook] = tid
        out["arg"][hook] = params.index(want[0])
        for extra in want[1:]:
            out["arg"][extra] = params.index(extra)
    out["kexec"] = kexec_regs(btf)
    out["ident"] = kdump_offsets(btf)
    unit = {"cgroups": btf.member("task_struct", "cgroups"), "dfl_cgrp": btf.member("css_set", "dfl_cgrp"),
            "kn": btf.member("cgroup", "kn"), "level": btf.member("cgroup", "level"),
            "name": btf.member("kernfs_node", "name")}
    out["unit"] = None if None in unit.values() else unit
    out["who"] = _who_fields(btf)
    return out if {"read", "load"} <= set(out["hooks"]) else None


def kdump_offsets(btf: b.BTF) -> dict | None:
    """Lo que hace falta para reconocer en el núcleo al kexec que kdumpid comprobó: quién es, qué ejecutable corre y qué
    fichero lee. None si falta algo (entonces kdump, como todos, con la ventana)."""
    out = {"group_leader": btf.member("task_struct", "group_leader"), "mm": btf.member("task_struct", "mm"),
           "start": btf.member("task_struct", "start_boottime") or btf.member("task_struct", "real_start_time"),
           "exe_file": btf.member("mm_struct", "exe_file"), "f_inode": btf.member("file", "f_inode"),
           "i_ino": btf.member("inode", "i_ino"), "i_sb": btf.member("inode", "i_sb"),
           "s_dev": btf.member("super_block", "s_dev")}
    return None if None in out.values() else {**out, "i_generation": btf.member("inode", "i_generation")}


def kexec_regs(btf: b.BTF, machine: str | None = None) -> dict | None:
    """Dónde están, en los registros con que un proceso entró en el núcleo, el número de la llamada y las banderas de
    kexec_load y kexec_file_load (y los segmentos de la primera). None si no se sabe (otra arquitectura, o un núcleo sin
    bpf_task_pt_regs)."""
    calls = KEXEC_CALLS.get(machine or os.uname().machine)
    if calls is None or btf.find(btf.KIND_FUNC, "bpf_task_pt_regs") is None:
        return None
    nr_field, load_nr, load_reg, seg_reg, file_nr, file_reg = calls

    def at(reg):
        if isinstance(reg, str):
            return btf.member("pt_regs", reg)
        base = btf.member("pt_regs", "regs")
        return None if base is None else base + 8 * reg
    out = {"nr": btf.member("pt_regs", nr_field), "nr_size": 4 if nr_field == "syscallno" else 8,
           "load_nr": load_nr, "load_flags": at(load_reg), "load_segs": at(seg_reg), "file_nr": file_nr,
           "file_flags": at(file_reg)}
    return None if None in out.values() else out


def _kexec_kind(off: dict) -> list:
    """Qué carga: r9 = KIND_KDUMP si las banderas de la propia llamada dicen que es el kernel de volcado. Descargar uno
    (kexec_load sin segmentos) no mete código en el kernel y pasa; el de volcado, con la autoprotección puesta, se
    apunta (KIND_UNLOAD). Con kexec_file_load no pasa por aquí: lo ve el gate en /sys/kernel/kexec_crash_loaded."""
    k = off.get("kexec")
    if k is None:
        return []
    return [b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "ktyped"),
            b.mov_reg(1, 0), b.call(HELPER_TASK_PT_REGS), ("jeq_imm", 0, 0, "ktyped"),
            (b.ldx_w if k["nr_size"] == 4 else b.ldx_dw)(2, 0, k["nr"]),
            ("jeq_imm", 2, k["file_nr"], "kfile"), ("jne_imm", 2, k["load_nr"], "ktyped"),
            b.ldx_dw(2, 0, k["load_segs"]),
            b.ldx_dw(3, 0, k["load_flags"]), b.and_imm(3, KEXEC_ON_CRASH),
            ("jne_imm", 2, 0, "ksegs"),
            ("jeq_imm", 3, 0, "allow"),
            b.ldx_dw(2, 7, 24), b.and_imm(2, BPF_F_KEXEC), ("jeq_imm", 2, 0, "allow"),
            b.mov_imm(9, KIND_UNLOAD), ("ja", "record"),
            "ksegs",
            ("jeq_imm", 3, 0, "ktyped"),
            b.mov_imm(9, KIND_KDUMP), ("ja", "ktyped"),
            "kfile",
            b.ldx_dw(3, 0, k["file_flags"]), b.and_imm(3, KEXEC_FILE_ON_CRASH), ("jeq_imm", 3, 0, "ktyped"),
            b.mov_imm(9, KIND_KDUMP),
            "ktyped"]


def without(off: dict, *parts: str) -> bytes:
    """La variante de un programa (bpflsm.prog_load) por lo que no lleva de `parts`."""
    return b"".join(b"-" + part.encode() for part in parts if not off.get(part))


def _own_window(off: dict, win_fd: int | None, at: int, state_reg: int, yes: str, no: str) -> list:
    """A `yes` si hay una ventana de tu palabra abierta y quien corre es de la sesión que la abrió (su loginuid y su
    sesión de auditoría, que pone el kernel al entrar: en `win`, hasta cuándo); si no, a `no`. Usa r0-r5 y [r10+at, +8).
    Donde el kernel no tiene sesiones de auditoría, la ventana abierta vale para todas."""
    if win_fd is None or off.get("loginuid") is None or off.get("sessionid") is None:
        return [b.call(b.HELPER_KTIME), b.ldx_dw(3, state_reg, 0), ("jgt_reg", 3, 0, yes), ("ja", no)]
    return [b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no),
            b.ldx_w(1, 0, off["loginuid"]), b.stx_w(10, 1, at),
            b.ldx_w(1, 0, off["sessionid"]), b.stx_w(10, 1, at + 4),
            b.ld_map_fd(1, win_fd), b.mov_reg(2, 10), b.add_imm(2, at), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, no),
            b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, at),
            b.call(b.HELPER_KTIME), b.ldx_dw(3, 10, at), ("jgt_reg", 3, 0, yes), ("ja", no)]


# la pila de load_program, por debajo de lo que se apunta: lo de bpflsm._exe_in en [-104, -88), quién corre, el contexto
# y la clave de su ventana
AT_IDENT, AT_CTX, AT_WIN = -128, -136, -144
AT_LOG = AT_WIN - LOG_VALUE
AT_HOME = AT_WIN - 16           # lo de unithome.placed, antes de apuntar nada


def _kdump_checked(hook: str, off: dict, kdump_fd: int, exes_fd: int) -> list:
    """El kexec del kdump de la distribución que kdumpid comprobó (`kdump`: su tgid y su comienzo), mientras le dure, si
    sigue corriendo el kexec del paquete (`exes`), le toca (la vez del arranque, [r7+32], o con la ventana abierta) y,
    cuando el kernel lee los ficheros él mismo, son los comprobados. A «record» con r6 = 4, o a «kdeny». Con kexec_load
    vale una vez; con kexec_file_load, hasta que acabe (kexec -a prueba esa y después la otra)."""
    i = off["ident"]
    same = [] if hook != "read" else [
        b.ldx_dw(1, 10, AT_CTX), b.ldx_dw(5, 1, 8 * off["arg"]["read"]), b.ldx_dw(1, 1, 8 * off["arg"]["file"]),
        ("jeq_imm", 1, 0, "kdeny"),
        b.ldx_dw(1, 1, i["f_inode"]), ("jeq_imm", 1, 0, "kdeny"),
        b.ldx_dw(2, 1, i["i_ino"]), b.ldx_dw(3, 1, i["i_sb"]), ("jeq_imm", 3, 0, "kdeny"),
        b.ldx_w(3, 3, i["s_dev"]),
        ("jeq_imm", 5, READING_KEXEC_INITRAMFS, "kinitrd"),
        b.ldx_dw(4, 6, 16), ("jne_reg", 2, 4, "kdeny"), b.ldx_w(4, 6, 32), ("jne_reg", 3, 4, "kdeny"), ("ja", "kgood"),
        "kinitrd",
        b.ldx_dw(4, 6, 24), ("jne_reg", 2, 4, "kdeny"), b.ldx_w(4, 6, 36), ("jne_reg", 3, 4, "kdeny"),
        "kgood"]
    once = [] if hook == "read" else [
        b.ld_map_fd(1, kdump_fd), b.mov_reg(2, 10), b.add_imm(2, AT_IDENT), b.call(b.HELPER_MAP_DELETE)]
    return [*([("jne_imm", 9, KIND_KDUMP, "kdeny")] if off.get("kexec") is not None else []),
            *b.current_ident(i, AT_IDENT, task_btf=True),
            b.ld_map_fd(1, kdump_fd), b.mov_reg(2, 10), b.add_imm(2, AT_IDENT), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "kdeny"),
            b.mov_reg(6, 0),
            b.call(b.HELPER_KTIME), b.ldx_dw(3, 6, 0), ("jgt_reg", 3, 0, "klive"), ("ja", "kdeny"),
            "klive",
            b.ldx_dw(2, 6, 8), ("jne_imm", 2, 0, "kturn"),
            b.ldx_dw(2, 7, 32), ("jeq_imm", 2, 0, "kdeny"),
            "kturn",
            b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "kdeny"),
            *b._exe_in(i, 0, exes_fd, "kdeny"),
            *same, *once,
            b.mov_imm(6, 4), ("ja", "record")]


def _kexec_branch(hook: str, off: dict, win_fd: int | None, kdump_fd: int | None, exes_fd: int | None) -> list:
    """0.1.2: un kernel para kexec con la autoprotección puesta (BPF_F_KEXEC en el estado). Lo mismo para todos (una
    sesión, un servicio, una unidad de systemd-run, un contenedor): negado salvo a la sesión que abrió la ventana de una
    cuenta. Pasa sin ella el kernel de volcado del kdump de la distribución, por su identidad (_kdump_checked). Sigue en
    «record» con r6 = la decisión."""
    checked = kdump_fd is not None and exes_fd is not None and off.get("ident") is not None
    return ["kexec",
            *_own_window(off, win_fd, AT_WIN, 7, "kwin", "kother"),
            "kwin", b.mov_imm(6, 3), ("ja", "record"),
            "kother",
            *(_kdump_checked(hook, off, kdump_fd, exes_fd) if checked else []),
            "kdeny", b.mov_imm(6, 1), ("ja", "record")]


def _record(log_fd: int, off: dict) -> list:
    """Apunta en `log` (por tgid) lo que se decidió: r6 la decisión, r8 cómo, r9 qué. Con el nombre de su cgroup, que es
    el de su unidad: una que carga y acaba ya no tendrá ninguno cuando el gate lo lea. Usa la pila en [AT_LOG, -4)."""
    u, at = off.get("unit"), AT_LOG
    return [
        "record",
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, at + LOG_WHEN),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -8),
        b.ld_map_fd(1, log_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        b.mov_imm(1, 1),
        ("jeq_imm", 0, 0, "fresh"),
        b.ldx_dw(1, 0, LOG_WHEN), b.stx_dw(10, 1, at + LOG_WHEN),
        b.ldx_dw(1, 0, 0), b.add_imm(1, 1),
        "fresh",
        b.stx_dw(10, 1, at),
        b.mov_reg(2, 8), kbrake_lsh(2, 8), b.mov_reg(3, 9), add_reg(2, 3), b.stx_dw(10, 2, at + 8),
        b.stx_dw(10, 6, at + 16),
        b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, at + 24),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, at + 32),   # la sesión, o la unidad
        b.mov_reg(1, 10), b.add_imm(1, at + 40), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        *[b.st_dw(10, at + i, 0) for i in range(56, LOG_WHEN, 8)],
        *([] if u is None else [
            b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "unnamed"),
            b.ldx_dw(1, 0, u["cgroups"]), ("jeq_imm", 1, 0, "unnamed"),
            b.ldx_dw(1, 1, u["dfl_cgrp"]), ("jeq_imm", 1, 0, "unnamed"),
            b.ldx_w(2, 1, u["level"]), b.stx_dw(10, 2, at + 56),
            b.ldx_dw(1, 1, u["kn"]), ("jeq_imm", 1, 0, "unnamed"),
            b.ldx_dw(3, 1, u["name"]),
            b.mov_reg(1, 10), b.add_imm(1, at + 64), b.mov_imm(2, UNIT_NAME), b.call(HELPER_PROBE_READ_KERNEL_STR),
            "unnamed"]),
        b.ld_map_fd(1, log_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.mov_reg(3, 10), b.add_imm(3, at), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]


def kexec_mem_program(off: dict, state_fd: int, exes_fd: int, log_fd: int) -> bytes:
    """Con la autoprotección puesta y sin ventana, nadie se engancha al kexec del paquete ni toca su memoria mientras
    corre (kexec_load le pasa al kernel lo que tiene en ella). Leer su estado (ps) no es eso."""
    i = off["ident"]
    return b.assemble([
        b.ldx_dw(2, 1, 8 * off["arg"]["ptrace"]), b.and_imm(2, PTRACE_MODE_ATTACH), ("jeq_imm", 2, 0, "allow"),
        b.ldx_dw(7, 1, 8 * off["arg"]["child"]),
        *b._exe_in(i, 7, exes_fd, "allow"),
        b.st_w(10, -4, 0),
        b.ld_map_fd(1, state_fd), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.mov_reg(7, 0),
        b.ldx_dw(2, 7, 24), b.and_imm(2, BPF_F_KEXEC), ("jeq_imm", 2, 0, "allow"),
        b.call(b.HELPER_KTIME), b.ldx_dw(3, 7, 0), ("jgt_reg", 3, 0, "allow"),
        b.mov_imm(6, 1), b.mov_imm(8, 0), b.mov_imm(9, KIND_KEXEC_MEM),
        *_record(log_fd, off),
        *kept.refuse([b.mov_imm(0, -b.EPERM)], kept.MODULE),
        "allow",
        b.mov_imm(0, 0),
        b.exit_()])


def _who_fields(btf: b.BTF) -> dict | None:
    """Los campos con los que el propio núcleo dice qué proceso hizo una carga (`_who_loads`); None si falta alguno."""
    from arx.modules import kshield
    m = btf.member
    out = {"mm": m("task_struct", "mm"), "exe_file": m("mm_struct", "exe_file"), "f_inode": m("file", "f_inode"),
           "i_ino": m("inode", "i_ino"), "i_sb": m("inode", "i_sb"), "s_dev": m("super_block", "s_dev"),
           "task_cred": m("task_struct", "cred"), "cap_effective": m("cred", "cap_effective"),
           "real_parent": m("task_struct", "real_parent"), "tgid": m("task_struct", "tgid"),
           "group_leader": m("task_struct", "group_leader"), "start_boottime": m("task_struct", "start_boottime"),
           "attr_size": btf.size("bpf_attr"),
           **kshield._ctime(btf)}
    return None if any(v is None for v in out.values()) else out


def load_program(hook: str, off: dict, state_fd: int, log_fd: int, win_fd: int | None = None,
                 kdump_fd: int | None = None, exes_fd: int | None = None, homes: dict | None = None) -> bytes:
    """r6 = decisión, r7 = estado, r8 = cómo (1 fichero, 2 memoria), r9 = qué (1 módulo, 2 kexec, 3 kexec de volcado).
    De una sesión es quien está en user.slice o quien nació de un inicio de sesión (loginuid puesto: lo hereda todo lo
    que sale de él aunque se mueva de cgroup, cron y at incluidos); un servicio que arranca systemd y lo que pide el
    propio kernel no lo tienen. Con `homes` (unithome) y BPF_F_UNITS, un servicio es lo que viene de una unidad que Arx
    conoce: lo demás que arranque systemd sigue la regla de una sesión, sin ventana que lo cubra. Se anota todo salvo lo
    que pide el kernel (sin cgroup de servicio ni sesión). La ventana de tu palabra, solo para la sesión que la abrió
    (`win`). Un kernel para kexec, con BPF_F_KEXEC en el estado, va por su rama (_kexec_branch)."""
    arg = 8 * off["arg"][hook]
    via = 1 if hook == "read" else 2
    lu = off.get("loginuid")

    def by_login(otherwise: str) -> list:
        """Nació de un inicio de sesión (loginuid puesto) → «session»; si no, a `otherwise`."""
        if lu is None:
            return [("ja", otherwise)]
        return [b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, otherwise),
                # «sin sesión» es 0xFFFFFFFF; un salto con inmediato compara 64 bits con signo: (x+1) mod 2^32 == 0
                b.ldx_w(2, 0, lu), b.add_imm(2, 1), kbrake_lsh(2, 32), b.rsh_imm(2, 32), ("jne_imm", 2, 0, "session"),
                ("ja", otherwise)]

    def by_unit(tag: str, other: str, kernel: str | None = None) -> list:
        """Un servicio de una unidad conocida → «record»; lo que lanzó el kernel, a `kernel`; si no, a `other`."""
        if not homes:
            return [("ja", kernel or "record")]
        from arx.modules import unithome
        return [b.ldx_dw(2, 7, 24), b.and_imm(2, BPF_F_UNITS), ("jeq_imm", 2, 0, kernel or "record"),
                *unithome.placed(off, homes, AT_HOME, "record", other, tag, kernel, "start")]
    head = [b.ldx_dw(2, 1, arg),
            b.mov_imm(9, KIND_MODULE), ("jeq_imm", 2, READING_MODULE, "kind"),
            ("jeq_imm", 2, READING_MODULE_COMPRESSED, "kind"),
            b.mov_imm(9, KIND_KEXEC), ("jeq_imm", 2, READING_KEXEC_IMAGE, "kind"),
            ("jeq_imm", 2, READING_KEXEC_INITRAMFS, "kind"),
            ("ja", "allow"),
            "kind",
            b.stx_dw(10, 1, AT_CTX),
            b.mov_imm(8, via),
            b.st_w(10, -4, 0),
            b.ld_map_fd(1, state_fd), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "allow"),
            b.mov_reg(7, 0),
            b.mov_imm(6, 0),
            ("jeq_imm", 9, KIND_MODULE, "who"),
            *_kexec_kind(off),
            b.ldx_dw(2, 7, 24), b.and_imm(2, BPF_F_KEXEC), ("jne_imm", 2, 0, "kexec"),
            "who",
            b.mov_imm(1, 1), b.call(b.HELPER_ANCESTOR_CGROUP),     # el cgroup de primer nivel
            ("jeq_imm", 0, 0, "rootcg"),
            b.ldx_dw(3, 7, 16),
            ("jeq_reg", 0, 3, "session"),                        # user.slice
            *by_login("svc"),
            "svc", *by_unit("us", "stray"),                      # un servicio: se permite, y se anota
            # en el cgroup raíz: lo que pide el kernel (sin loginuid); una shell movida ahí desde una sesión, no
            # (revisión de seguridad de rc10: `echo $$ > /sys/fs/cgroup/cgroup.procs` lo esquivaba sin dejar rastro)
            "rootcg",
            *by_login("root"),
            "root", *by_unit("ur", "orphan", "allow"),
            *(["orphan", *_by_kernel(off, "allow"), "stray", b.mov_imm(6, NOT_KNOWN), ("ja", "record")] if homes else []),
            "session",
            b.mov_imm(6, 2),
            b.ldx_dw(2, 7, 8),
            ("jeq_imm", 2, 0, "record"),                         # solo observar
            *_own_window(off, win_fd, AT_WIN, 7, "mwin", "mdeny"),
            "mwin", b.mov_imm(6, 3), ("ja", "record"),           # dentro de la ventana de tu palabra
            "mdeny", b.mov_imm(6, 1), ("ja", "record"),          # negado
            *_kexec_branch(hook, off, win_fd, kdump_fd, exes_fd),
            *_record(log_fd, off),
            *([("jeq_imm", 6, NOT_KNOWN, "no")] if homes else []),
            ("jne_imm", 6, 1, "allow"),
            "no",
            *kept.refuse([b.mov_imm(0, -b.EPERM)], kept.MODULE, *((kept.LISTED, [(6, 1)]) if homes else ())),
            "allow",
            b.mov_imm(0, 0),
            b.exit_()]
    return b.assemble(head)


def _by_kernel(off: dict, yes: str) -> list:
    """A `yes` si el padre de quien llama es un hilo del núcleo (modprobe, lanzado por él). Usa r0-r2."""
    if off.get("real_parent") is None or off.get("task_flags") is None:
        return [("ja", yes)]
    from arx.modules import kshield
    return [b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, yes), b.ldx_dw(1, 0, off["real_parent"]),
            ("jeq_imm", 1, 0, yes), b.ldx_w(1, 1, off["task_flags"]), b.and_imm(1, kshield.PF_KTHREAD),
            ("jne_imm", 1, 0, yes)]


# 0.1.2 · cobertura-kernel (H11, revisión 0.1.2, anexo 06): el mismo gancho `bpf` apunta cada BPF_PROG_LOAD (quién,
# desde qué sesión, qué tipo y cuántas instrucciones) y niega la carga desde la sesión de quien no administra (loginuid
# fuera de los administradores, sin la ventana de tu palabra): un rootkit eBPF entra así, por un root conseguido en
# una sesión que no administra. Los servicios (systemd, Docker, Falco, Cilium) y las sesiones de administración
# (bpftrace) se apuntan sin negar; lo que el programa hace (sus helpers) lo mira el guardián en cuanto lo ve
# (rootcheck.check_bpf: necesita /proc/kallsyms con direcciones, que el gate no tiene).
BPF_PROG_LOAD = 5
# n, ktime, uid_gid, loginuid, cgroup de 2º nivel, tipo|instrucciones<<32, decisión, comm[16]; y quién fue, visto por el
# núcleo en ese instante (_who_loads): la clave de su ejecutable (24), sus capacidades efectivas, su padre, su cgroup y
# cuándo nació (su líder, en ns desde el arranque). Después: si hubo varias cargas del mismo proceso y no todas iguales, por
# qué clases de programa preguntó (un bit cada una) y si lo apuntado es una pregunta (_question)
LOADS_VALUE = 152
L_EXE, L_CAPS, L_PPID, L_CG, L_BIRTH, L_MIXED, L_KINDS, L_FORM = 72, 96, 104, 112, 120, 128, 136, 144
LOAD_DECIDED = {0: "allowed", 1: "denied", 2: "observed", 3: "window", 4: "admin", 5: "unknown", 6: "locked",
                7: "window", 8: "locked"}
# del estado: las cargas de BPF se niegan; kexec, con ventana para todos; lo que lee la memoria del núcleo, para toda
# sesión; y las unidades conocidas ya están dichas: lo que arranque systemd desde otra, como una sesión
BPF_F_ENFORCE, BPF_F_KEXEC, BPF_F_KMEM, BPF_F_UNITS = 2, 4, 8, 16
# los tipos de programa que siguen punteros del núcleo sin pedir ningún ayudante: kprobe, tracepoint, perf_event,
# raw_tracepoint (y el que escribe), tracing, struct_ops, ext (hereda lo de aquel al que se engancha), lsm y syscall. Los
# de red y los de cgroup, no: si piden bpf_probe_read_kernel lo ve kshield
KMEM_TYPES = (2, 5, 7, 17, 24, 26, 27, 28, 29, 31)
NET_TYPES = (3, 4, 6, 8, 13, 14, 16)      # sched_cls, sched_act, xdp, cgroup_skb, sock_ops, sk_skb y sk_msg
LV = -296                # el valor del registro de una carga, en la pila: [LV, LV+152) (debajo de lo de kguard.classify)
# Lo que hace falta para cargar un programa que haga algo (cap_sys_admin, cap_bpf, cap_perfmon) o para engancharlo a la red
# (cap_net_admin). Sin ninguna, el núcleo solo contesta si esa clase de programa existe
BPF_CAPS = 1 << 12 | 1 << 21 | 1 << 38 | 1 << 39
SESSION_MANAGERS = ("/usr/lib/systemd/systemd", "/lib/systemd/systemd")
HELPER_PROBE_READ_USER, HELPER_PROBE_READ_KERNEL = 112, 113
PROBE_INSNS = (2, 4)     # lo que mide la pregunta «¿hay programas de esta clase?»: devolver un número y poco más
# Las clases por las que se ha visto preguntar a `systemd --user`: cgroup_skb y cgroup_sock_addr (la red de una unidad) y
# socket_filter (lo que libbpf mira antes de nada). La clase no decide si es una pregunta (_question): una que no está aquí
# se dice una vez, sin alarma
PROBE_TYPES = (1, 8, 18)
PROBES_MAX, PROBES_WINDOW_S = 32, 3600.0      # las preguntas de un mismo gestor que se cuentan sin más: 4 cada arranque
# union bpf_attr, en BPF_PROG_LOAD: las instrucciones, la interfaz de red, y lo que va detrás del tipo de enganche (BTF, a
# qué se engancha, los mapas, el token y lo que añada un núcleo más nuevo)
ATTR_INSNS, ATTR_IFINDEX, ATTR_REST = 8, 64, 72


def _who_loads(off: dict) -> list:
    """[LV+72, LV+128) = quién hace la carga: la clave de su ejecutable, sus capacidades efectivas, su padre, cuándo nació
    y su cgroup. El cgroup se escribe el último: a cero, lo demás no se pudo leer entero y no vale. Usa r0-r2."""
    f = off.get("who")
    if not f:
        return []
    from arx.modules import kshield
    return [*kshield.exe_key(f, LV + L_EXE, "who"),                  # r0 = la tarea
            b.ldx_dw(1, 0, f["task_cred"]), ("jeq_imm", 1, 0, "who"),
            b.ldx_dw(1, 1, f["cap_effective"]), b.stx_dw(10, 1, LV + L_CAPS),
            b.ldx_dw(1, 0, f["real_parent"]), ("jeq_imm", 1, 0, "who"),
            b.ldx_w(1, 1, f["tgid"]), b.stx_dw(10, 1, LV + L_PPID),
            b.ldx_dw(1, 0, f["group_leader"]), ("jeq_imm", 1, 0, "who"),
            b.ldx_dw(1, 1, f["start_boottime"]), b.stx_dw(10, 1, LV + L_BIRTH),
            b.call(b.HELPER_CGROUP_ID), b.stx_dw(10, 0, LV + L_CG),
            "who"]


def _question(off: dict, arg: int | None) -> list:
    """[LV+L_FORM] = 1 si la carga tiene la forma de la pregunta «¿hay programas de esta clase?», y [LV+L_KINDS] = la clase,
    como un bit: de 2 a 4 instrucciones, ninguna de las que nombran un mapa, y nada más en la petición (ni BTF, ni a qué
    engancharse, ni mapas, ni una interfaz). Si no, los dos a cero. r6 = ctx, y `arg`, el parámetro del gancho que lleva la
    petición (None: no la recibe); usa r0-r5, r8, r9 y la pila [-64, -24)."""
    f = off.get("who")
    if not f or arg is None:
        return []

    def attr(at: int, size: int) -> list:                            # [-64] = eso de la petición, ya copiada en el núcleo
        return [b.st_dw(10, -64, 0), b.mov_reg(1, 10), b.add_imm(1, -64), b.mov_imm(2, size),
                b.ldx_dw(3, 6, 8 * arg), b.add_imm(3, at), b.call(HELPER_PROBE_READ_KERNEL),
                ("jne_imm", 0, 0, "lform")]
    out = [b.ldx_w(9, 10, LV + 44), ("jgt_imm", 9, PROBE_INSNS[1], "lform"),
           *[("jeq_imm", 9, i, "lform") for i in range(PROBE_INSNS[0])],
           *attr(ATTR_IFINDEX, 4), b.ldx_dw(8, 10, -64)]
    for at in range(ATTR_REST, f["attr_size"], 8):
        out += [*attr(at, 8), b.ldx_dw(1, 10, -64), b.or_reg(8, 1)]
    return [*out, ("jne_imm", 8, 0, "lform"),
            *attr(ATTR_INSNS, 8), b.ldx_dw(3, 10, -64),
            *[b.st_dw(10, -56 + 8 * i, 0) for i in range(PROBE_INSNS[1])],
            b.mov_reg(1, 10), b.add_imm(1, -56), b.mov_reg(2, 9), b.lsh_imm(2, 3), b.call(HELPER_PROBE_READ_USER),
            ("jne_imm", 0, 0, "lform"),
            *[x for i in range(PROBE_INSNS[1])
              for x in (b.ldx_w(1, 10, -56 + 8 * i), b.and_imm(1, 0xFF), ("jeq_imm", 1, 0x18, "lform"))],
            b.ldx_w(1, 10, LV + 40), ("jgt_imm", 1, 63, "lform"),
            b.mov_imm(2, 1), b.lsh_reg(2, 1), b.stx_dw(10, 2, LV + L_KINDS),
            b.st_dw(10, LV + L_FORM, 1),
            "lform"]


def session_manager(uid, loginuid, caps: int, ppid: int, cg: int, exe_key: bytes) -> str | None:
    """La ruta de systemd si quien hizo la carga parece el gestor de la sesión de esa cuenta (`systemd --user`), por lo que
    apuntó el núcleo al hacerla: el propio programa de systemd (el mismo fichero: inodo, dispositivo y ctime), con el
    PID 1 por padre, en su sitio (user@<uid>.service, él mismo o su init.scope), con la cuenta y la sesión de esa unidad
    y sin capacidades para cargar nada. Al arrancar pregunta al núcleo qué clases de programa hay (_question).
    Quién lo lanzó lo dicen el linaje o systemd (Keeper._own_managers, unit_main), no esto. None si no lo parece."""
    from arx.modules import kshield, procid
    if ppid != 1 or uid is None or uid != loginuid or caps & BPF_CAPS:
        return None
    unit = f"user.slice/user-{uid}.slice/user@{uid}.service"
    if cg not in (b.cgroup_id(f"{unit}/init.scope"), b.cgroup_id(unit)):   # 0 (no se pudo leer) no es ninguno
        return None
    for path in SESSION_MANAGERS:
        if procid.trusted_file(path) is not None and kshield.exe_key_of(path) == exe_key:
            return path
    return None


def _load_branch(off: dict, state_fd: int, maps: dict | None, loads_fd: int, seq_fd: int,
                 what: list | None = None, arg: int | None = None, win_fd: int | None = None, homes: dict | None = None,
                 procs_fd: int | None = None) -> list:
    """La rama de BPF_PROG_LOAD (r6 = ctx). Termina en «allow» o niega. `what`: lo que deja en r4 el tipo y las
    instrucciones, y `arg`, el parámetro con la petición entera (_question); de serie, el `attr` del gancho `bpf` (bpfgrant
    pone lo suyo). `win_fd`: de qué sesión es la ventana (_own_window). La clave del registro es (proceso, decisión): una
    carga posterior del mismo proceso con otra decisión no borra la primera."""
    lu = off.get("loginuid")
    if what is None:
        arg = off["arg"]["attr"]
        what = [b.ldx_dw(3, 6, 8 * off["arg"]["attr"]), ("jeq_imm", 3, 0, "allow"),
                b.ldx_w(4, 3, 0), b.ldx_w(5, 3, 4), kbrake_lsh(5, 32), add_reg(4, 5)]     # tipo | instrucciones << 32
    out = ["load", *[b.st_dw(10, LV + i, 0) for i in range(0, LOADS_VALUE, 8)], b.st_dw(10, -16, 0),
           b.st_dw(10, -8, 0),
           *what,
           b.stx_dw(10, 4, LV + 40),
           b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -8),
           b.call(b.HELPER_KTIME), b.stx_dw(10, 0, LV + 8),
           b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, LV + 16)]
    if lu is None:
        out += [b.mov_imm(1, -1), b.rsh_imm(1, 32), b.stx_dw(10, 1, LV + 24)]
    else:
        out += [b.call(HELPER_CURRENT_TASK_BTF), b.mov_imm(1, -1), b.rsh_imm(1, 32), ("jeq_imm", 0, 0, "lu"),
                b.ldx_w(1, 0, lu), "lu", b.stx_dw(10, 1, LV + 24)]
    out += [b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, LV + 32),
            b.mov_reg(1, 10), b.add_imm(1, LV + 56), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
            *_who_loads(off),
            *_question(off, arg),
            b.mov_imm(7, 0)]
    if lu is not None and maps is not None:
        # revisión 0.1.2 (bloque 3): la misma clase que kguard. Se niega solo a quien se COMPROBÓ que no administra (o a
        # un proceso que escaló sin razón), con la política en «enforce» y fuera de la ventana de una cuenta
        from arx.modules import kguard
        out += kguard.classify(maps, LV + 24) + _kmem_branch(off, state_fd, win_fd, homes, procs_fd, arg is None) + [
            b.mov_imm(7, 0), ("jeq_imm", 9, kguard.CLS_SERVICE, "lrec"),
            b.mov_imm(7, 4), ("jeq_imm", 9, kguard.CLS_ADMIN, "lrec"),
            b.mov_imm(7, 5), ("jeq_imm", 9, kguard.CLS_UNKNOWN, "lrec"),
            b.mov_imm(7, 2),                                         # quien no administra
            b.st_w(10, -16, 0),
            b.ld_map_fd(1, state_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "lrec"),
            b.mov_reg(8, 0),
            b.ldx_dw(2, 8, 24), b.and_imm(2, BPF_F_ENFORCE), ("jeq_imm", 2, 0, "lrec"),
            *_own_window(off, win_fd, LV - 8, 8, "lwin", "ldeny"),
            "lwin", b.mov_imm(7, 3), ("ja", "lrec"),                 # dentro de la ventana de tu palabra
            "ldeny", b.mov_imm(7, 1)]                                # negado
    # una entrada por proceso y decisión: la primera carga la crea; las demás suman y, si alguna es distinta (otra clase de programa,
    # otro tamaño, otro ejecutable tras un exec…), queda dicho y se ve la última que no sea una pregunta. Dos preguntas son
    # lo mismo aunque sean por dos clases: se apuntan las dos
    def differ(*at) -> list:
        return [x for i in at for x in (b.ldx_dw(1, 0, i), b.ldx_dw(2, 10, LV + i), ("jne_reg", 1, 2, "lmixed"))]
    same = [b.ldx_dw(1, 0, L_FORM), ("jeq_imm", 1, 0, "lother"), b.ldx_dw(1, 10, LV + L_FORM), ("jeq_imm", 1, 0, "lother"),
            b.ldx_dw(1, 0, L_KINDS), b.ldx_dw(2, 10, LV + L_KINDS), b.or_reg(1, 2), b.stx_dw(0, 1, L_KINDS), ("ja", "lwho"),
            "lother", *differ(40, L_FORM),
            "lwho", *differ(48, *range(L_EXE, L_MIXED, 8))]
    look = [b.ld_map_fd(1, loads_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP)]
    out += ["lrec",
            b.stx_dw(10, 7, LV + 48), b.stx_w(10, 7, -4), b.st_dw(10, LV, 1),
            *look, ("jne_imm", 0, 0, "lmore"),
            b.ld_map_fd(1, loads_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.mov_reg(3, 10), b.add_imm(3, LV), b.mov_imm(4, 1), b.call(b.HELPER_MAP_UPDATE),   # BPF_NOEXIST
            ("jeq_imm", 0, 0, "ltell"),
            *look, ("jeq_imm", 0, 0, "ltell"),                       # otro hilo la creó a la vez
            "lmore", b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
            *same, ("ja", "ltell"),
            "lmixed", b.st_dw(0, L_MIXED, 1),
            b.ldx_dw(1, 10, LV + L_FORM), ("jeq_imm", 1, 0, "llast"), b.ldx_dw(1, 0, L_FORM), ("jeq_imm", 1, 0, "ltell"),
            "llast",
            *[x for i in (*range(8, L_MIXED, 8), L_KINDS, L_FORM) for x in (b.ldx_dw(1, 10, LV + i), b.stx_dw(0, 1, i))],
            "ltell",
            b.st_w(10, -16, 0),
            b.ld_map_fd(1, seq_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "lseq"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
            "lseq",
            ("jeq_imm", 7, 6, "deny"),
            ("jeq_imm", 7, 8, "deny"),
            ("jne_imm", 7, 1, "allow"),
            ("ja", "deny")]
    return out


def _kmem_branch(off: dict, state_fd: int, win_fd: int | None, homes: dict | None = None,
                 procs_fd: int | None = None, blind: bool = False) -> list:
    """0.1.2: con la autoprotección puesta (BPF_F_KMEM), un programa que puede leer la memoria del núcleo (KMEM_TYPES)
    pide la ventana a cualquier sesión, administre o no. Sesión es también lo que nació de un inicio de sesión o corre en
    user.slice aunque su clase sea la de un servicio. Con BPF_F_UNITS, se le niega a lo que arrancó systemd desde una unidad
    que Arx no conoce, y a lo que viene de un programa sin comprobar (unitchain); lo que aún no se sabe espera al gate. Uno de
    red (NET_TYPES) no se niega aquí, pero espera también: si lee la memoria del núcleo, el verificador lo pregunta a media
    carga y entonces ya tiene que saberse. `blind`: el tipo puede faltar (0, bpfgrant) y cuenta como de los que leen. r9 = la
    clase; deja la decisión en r7 y va a «lrec», o sigue."""
    from arx.modules import kguard, unitchain, unithome
    chain = bool(homes) and "uprogs" in homes
    service = [("ja", "kmno")] if not homes else [
        b.ldx_dw(2, 8, 24), b.and_imm(2, BPF_F_UNITS), ("jeq_imm", 2, 0, "kmno"),
        *(_is_arx(off, procs_fd, "kmno", True) if procs_fd is not None else []),
        *unithome.placed(off, homes, LV - 32, "kmno", "kmstray", "ul", start="start", chain=chain, wait="kmwait" if chain else None),
        *(["kmwait", *kept.refuse(unitchain.wait_exit()[:-1], kept.BPF, kept.WAITS, tag="kw")] if chain else []),
        "kmstray", ("jeq_imm", 7, 1, "kmno"), b.mov_imm(7, 8), ("ja", "lrec")]
    return [b.st_w(10, -16, 0),
            b.ld_map_fd(1, state_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "kmno"),
            b.mov_reg(8, 0),
            b.ldx_dw(2, 8, 24), b.and_imm(2, BPF_F_KMEM), ("jeq_imm", 2, 0, "kmno"),
            b.ldx_dw(1, 10, LV + 40), kbrake_lsh(1, 32), b.rsh_imm(1, 32),
            b.mov_imm(7, 0), *[("jeq_imm", 1, t, "kmtype") for t in (*KMEM_TYPES, *([0] if blind else []))],
            *([*[("jeq_imm", 1, t, "kmnet") for t in NET_TYPES], ("ja", "kmno"), "kmnet", b.mov_imm(7, 1)] if chain else
              [("ja", "kmno")]),
            "kmtype",
            ("jne_imm", 9, kguard.CLS_SERVICE, "kmsess"),
            b.ldx_dw(2, 10, LV + 24), b.mov_imm(3, -1), b.rsh_imm(3, 32), ("jne_reg", 2, 3, "kmsess"),
            b.mov_imm(1, 1), b.call(b.HELPER_ANCESTOR_CGROUP), b.ldx_dw(1, 8, 16), ("jeq_reg", 0, 1, "kmsess"),
            *service,
            "kmsess", ("jeq_imm", 7, 1, "kmno"),
            *_own_window(off, win_fd, LV - 8, 8, "kmwin", "kmdeny"),
            "kmwin", b.mov_imm(7, 7), ("ja", "lrec"),
            "kmdeny", b.mov_imm(7, 6), ("jne_imm", 9, kguard.CLS_NONADMIN, "lrec"), b.mov_imm(7, 1), ("ja", "lrec"),
            "kmno"]


def _walk_branch(off: dict, walk_fd: int) -> list:
    """Pedir el id siguiente a uno: se apunta desde cuál y de qué clase, y se deja (`_listing`)."""
    return ["walk",
            *[x for cmd, cls in BPF_NEXT_ID for x in (b.mov_imm(4, cls), ("jeq_imm", 2, cmd, "walked"))],
            "walked",
            b.ldx_dw(3, 6, 8 * off["arg"]["attr"]), ("jeq_imm", 3, 0, "allow"),
            b.ldx_w(3, 3, 0), b.stx_w(10, 3, -24), b.stx_w(10, 4, -20),         # attr->start_id
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -8),
            b.ld_map_fd(1, walk_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.mov_reg(3, 10), b.add_imm(3, -24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            ("ja", "allow")]


def _listing(walk_fd: int | None, tag: str, off: dict | None = None, tools_fd: int | None = None) -> list:
    """r7 = 1 << 32 si este id lo pide una herramienta que recorre la lista (bpftool o perf, las de su paquete, por el
    fichero que corren: en `tools`; y acaba de pedir el siguiente a uno menor, de la misma clase), o 1 si no. Cada
    «siguiente» vale para un id. r9 = el id; [r10-16], la clase; [r10-8], el proceso."""
    ident = (off or {}).get("ident")
    if walk_fd is None or tools_fd is None or ident is None:
        return [b.mov_imm(7, 1)]
    return [b.mov_imm(7, 1),
            b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, tag + "one"),
            *b._exe_in(ident, 0, tools_fd, tag + "one"),
            b.ld_map_fd(1, walk_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, tag + "one"),
            b.ldx_w(1, 0, 4), b.ldx_w(2, 10, -16), ("jne_reg", 1, 2, tag + "one"),
            b.st_w(0, 4, 0),
            b.ldx_w(1, 0, 0), ("jgt_reg", 9, 1, tag + "next"), ("ja", tag + "one"),
            tag + "next", kbrake_lsh(7, 32),
            tag + "one"]


ARX_AT = -48             # la clave de quien corre (bpflsm.current_ident), en la pila de bpf_program: [-48, -32)


def _is_arx(off: dict, procs_fd: int, yes: str, task_btf: bool) -> list:
    """¿Lo pide Arx (el guardián o el gate comprobados, por su identidad)? Deja además su tgid en [r10-8]."""
    return [*b.current_ident(off, ARX_AT, task_btf), b.ldx_w(1, 10, ARX_AT), b.stx_w(10, 1, -8),
            *b.is_ident(procs_fd, ARX_AT, yes)]


def _hold_branch(off: dict, ids_fd: int, procs_fd: int, hold_fd: int, task_btf: bool,
                 walk_fd: int | None = None, tools_fd: int | None = None) -> list:
    """0.1.2 (gatepin, revisión Z2): mientras Arx crea sus objetos BPF, la clave (clase, 0) en `ids` cubre a todos los
    de esa clase: pedir uno por su id, solo Arx (un mapa recién creado tiene id antes de que Arx lo apunte). Lo negado
    así se apunta en `hold` con el id pedido y si fue suelto (1) o recorriendo la lista (2): Arx lo dice solo si el id
    era suyo (hold_attempts). Se niega con EPERM: puede ser el mapa de otro, y ese sí existe. [r10-16] es la clase;
    [r10-12], el id pedido."""
    return [
        b.st_w(10, -12, 0),
        b.ld_map_fd(1, ids_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_is_arx(off, procs_fd, "allow", task_btf),
        *_listing(walk_fd, "hold", off, tools_fd if task_btf else None),
        b.mov_reg(1, 7), b.rsh_imm(1, 32), b.add_imm(1, 1), b.stx_w(10, 1, -20), b.stx_w(10, 9, -24),
        b.ld_map_fd(1, hold_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.mov_reg(3, 10), b.add_imm(3, -24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        ("ja", "hdeny" if kept.fds() else "deny"),
    ]


def _denials(loads: bool, holds: bool) -> list:
    """Las salidas de bpf_program que niegan una carga y un objeto que Arx está creando: la segunda, solo con gate."""
    no = [b.mov_imm(0, -b.EPERM)]
    if not kept.fds():
        return ["deny", *no, b.exit_()] if loads or holds else []
    return [*(["deny", *refuse_load()] if loads else []), *(["hdeny", *kept.only_alive(no)] if holds else [])]


def refuse_load() -> list:
    """Negar una carga BPF (r7, lo que decidió _load_branch: 8 es por la unidad, que está en una lista)."""
    return kept.refuse([b.mov_imm(0, -b.EPERM)], kept.BPF, kept.LISTED, [(7, 1), (7, 6)])


def bpf_program(off: dict, ids_fd: int, procs_fd: int, denied_fd: int, state_fd: int | None = None,
                maps: dict | None = None, loads_fd: int | None = None, seq_fd: int | None = None,
                hold_fd: int | None = None, win_fd: int | None = None, walk_fd: int | None = None,
                task_btf: bool = True, tools_fd: int | None = None, homes: dict | None = None,
                grant: dict | None = None) -> bytes:
    """Pedir por su id un descriptor de un programa, mapa o enlace de Arx: solo Arx. A los demás se les contesta que no
    existe (ENOENT): quien recorre la lista (bpftool, perf) pasa al siguiente y ve los suyos; con EPERM paraba en el
    primero de Arx. Con los mapas de cargas (0.1.2), también cada BPF_PROG_LOAD (`_load_branch`). Con `hold_fd`, también
    lo que Arx está creando (_hold_branch). Con `walk_fd`, lo negado se cuenta aparte si es de una lista (_listing).
    `task_btf`: con bpf_get_current_task_btf (5.11+); sin él, la identidad se lee con probe_read_kernel. `grant`: las cargas
    las decide el gancho de bpfgrant; aquí, como mucho, se apunta qué se pide."""
    from arx.modules import bpfgrant
    if grant is not None:
        loads = bpfgrant.ask_branch(off, grant)
    else:
        loads = _load_branch(off, state_fd, maps, loads_fd, seq_fd, win_fd=win_fd, homes=homes, procs_fd=procs_fd) \
            if None not in (state_fd, maps, loads_fd, seq_fd) else []
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(2, 6, 8 * off["arg"]["bpf"]),
        *([("jeq_imm", 2, BPF_PROG_LOAD, "load")] if loads else []),
        ("jeq_imm", 2, BPF_PROG_GET_FD_BY_ID, "byid"),
        ("jeq_imm", 2, BPF_MAP_GET_FD_BY_ID, "byid"),
        ("jeq_imm", 2, BPF_LINK_GET_FD_BY_ID, "byid"),
        *([("jeq_imm", 2, cmd, "walk") for cmd, _cls in BPF_NEXT_ID] if walk_fd is not None else []),
        ("ja", "allow"),
        *(_walk_branch(off, walk_fd) if walk_fd is not None else []),
        "byid",
        # la clave es (clase, id): programas, mapas y enlaces se numeran cada uno por su cuenta
        b.mov_imm(4, OBJ_PROG), ("jeq_imm", 2, BPF_PROG_GET_FD_BY_ID, "typed"),
        b.mov_imm(4, OBJ_MAP), ("jeq_imm", 2, BPF_MAP_GET_FD_BY_ID, "typed"),
        b.mov_imm(4, OBJ_LINK),
        "typed",
        b.stx_w(10, 4, -16),
        b.ldx_dw(3, 6, 8 * off["arg"]["attr"]),
        ("jeq_imm", 3, 0, "allow"),
        b.ldx_w(3, 3, 0),                                        # attr->prog_id / map_id / link_id
        b.stx_w(10, 3, -12), b.mov_reg(9, 3),
        b.ld_map_fd(1, ids_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
        *([("jne_imm", 0, 0, "arxobj"), *_hold_branch(off, ids_fd, procs_fd, hold_fd, task_btf, walk_fd, tools_fd),
           "arxobj"]
          if hold_fd is not None else [("jeq_imm", 0, 0, "allow")]),
        *_is_arx(off, procs_fd, "allow", task_btf),
        *_listing(walk_fd, "obj", off, tools_fd if task_btf else None),
        b.ld_map_fd(1, denied_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "first"),
        b.atomic_add_dw(0, 7, 0),
        ("ja", "gone"),
        "first",
        b.stx_dw(10, 7, -24),
        b.ld_map_fd(1, denied_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.mov_reg(3, 10), b.add_imm(3, -24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "gone",
        *kept.refuse([b.mov_imm(0, -ENOENT)], kept.ASKED, tag="ki", quiet=lambda out: [
            b.ld_map_fd(1, ids_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, out), b.ldx_w(1, 0, 0), ("jeq_imm", 1, ID_OF_SET, out)]),
        *loads,
        *_denials(loads and grant is None, hold_fd is not None),
        "allow",
        b.mov_imm(0, 0),
        b.exit_()])


# 0.1.2 (kdoors): un programa pide una familia de red, un protocolo o un algoritmo que no está, y el núcleo busca su
# módulo por el alias (net-pf-21, algif-…). El que lo carga es modprobe, lanzado por el núcleo: aquí se apunta quién lo
# pidió. Nunca niega. No se apuntan los formatos de ejecutable (binfmt-*: cada fichero sin cabecera conocida que alguien
# intenta ejecutar) ni, de root, los nombres de interfaz (netdev-*: cada consulta a una que no existe).
REQ_KEY, REQ_NAME = 32, 56      # clave: tgid y el principio del alias; el alias entero (MODULE_NAME_LEN)
REQ_EXE = 40 + 16 + REQ_NAME    # n, ktime, uid_gid, loginuid, cgroup de 2º nivel, comm[16], alias[56]
REQ_VALUE = REQ_EXE + 16        # y el fichero de su ejecutable: inodo, dispositivo y generación
MAX_REQ = 512
REQ_NAMES = 64                  # los alias que tienen su propio sitio
REQ_AGAIN_S, REQ_BATCH, MAX_ASKED = 3600.0, 32, 4096
MODPROBE_D = "/etc/modprobe.d"
# los alias que no escribe quien pregunta: una familia de red, uno de sus protocolos o una clase de AF_ALG
PROTO_ALIAS = re.compile(r"net-pf-\d+(-proto-\d+(-type-\d+)?)?$|algif-(aead|hash|rng|skcipher)$|can-proto-\d+$|"
                         r"xfrm-type-\d+-\d+$")
_BINF, _NETD = struct.unpack("<II", b"binfnetd")


def request_program(off: dict, reqs_fd: int, seq_fd: int, names_fd: int | None = None,
                    doors_fd: int | None = None) -> bytes:
    """Apunta en `reqs` cada petición de módulo (kernel_module_request) y suma uno al contador que mira el gate. Los
    alias de `names` (los de kdoors) van a `doors`, un mapa para ellos solos: por muchos otros que se pidan a la vez, su
    entrada no se pierde. De quien pide se apunta el fichero de su ejecutable, no solo el nombre que se da."""
    lu, rv, rk = off.get("loginuid"), -(REQ_VALUE + REQ_KEY), -REQ_KEY      # el valor, debajo de la clave
    name, exe, at = rv + 56, rv + REQ_EXE, off.get("ident")

    def note(fd: int, tag: str) -> list:
        return [b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, rk), b.call(b.HELPER_MAP_LOOKUP),
                b.mov_imm(1, 1), ("jeq_imm", 0, 0, "fresh" + tag),
                b.ldx_dw(1, 0, 0), b.add_imm(1, 1),
                "fresh" + tag,
                b.stx_dw(10, 1, rv),
                b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, rk),
                b.mov_reg(3, 10), b.add_imm(3, rv), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]
    return b.assemble([
        b.ldx_dw(6, 1, 8 * off["arg"]["request"]),                # kmod_name (memoria del núcleo)
        ("jeq_imm", 6, 0, "allow"),
        *[b.st_dw(10, i, 0) for i in range(rv, 0, 8)],
        b.mov_reg(1, 10), b.add_imm(1, name), b.mov_imm(2, REQ_NAME), b.mov_reg(3, 6),
        b.call(HELPER_PROBE_READ_KERNEL_STR),
        b.ldx_w(7, 10, name), ("jeq_imm", 7, _BINF, "allow"),
        b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, rv + 16),
        ("jne_imm", 7, _NETD, "note"),
        b.mov_reg(1, 0), kbrake_lsh(1, 32), b.rsh_imm(1, 32), ("jeq_imm", 1, 0, "allow"),
        "note",
        b.mov_imm(1, -1), b.rsh_imm(1, 32), b.stx_dw(10, 1, rv + 24),
        *([] if lu is None else [b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "lu"),
                                 b.ldx_w(1, 0, lu), b.stx_dw(10, 1, rv + 24), "lu"]),
        *([] if at is None else [
            b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "exe"),
            b.ldx_dw(1, 0, at["mm"]), ("jeq_imm", 1, 0, "exe"),
            b.ldx_dw(1, 1, at["exe_file"]), ("jeq_imm", 1, 0, "exe"),
            b.ldx_dw(1, 1, at["f_inode"]), ("jeq_imm", 1, 0, "exe"),
            b.ldx_dw(2, 1, at["i_sb"]), ("jeq_imm", 2, 0, "exe"),
            b.ldx_w(2, 2, at["s_dev"]), b.stx_w(10, 2, exe + 8),
            b.ldx_dw(2, 1, at["i_ino"]), b.stx_dw(10, 2, exe),
            *([] if at.get("i_generation") is None else [b.ldx_w(2, 1, at["i_generation"]), b.stx_w(10, 2, exe + 12)]),
            "exe"]),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, rv + 8),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, rv + 32),
        b.mov_reg(1, 10), b.add_imm(1, rv + 40), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, rk),
        *[x for i in range(0, REQ_KEY - 4, 4) for x in (b.ldx_w(1, 10, name + i), b.stx_w(10, 1, rk + 4 + i))],
        *([] if names_fd is None or doors_fd is None else [
            b.ld_map_fd(1, names_fd), b.mov_reg(2, 10), b.add_imm(2, rk + 4), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "other"), *note(doors_fd, "door"), ("ja", "count"), "other"]),
        *note(reqs_fd, ""),
        "count",
        b.st_w(10, rk, 0),
        b.ld_map_fd(1, seq_fd), b.mov_reg(2, 10), b.add_imm(2, rk), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        "allow",
        b.mov_imm(0, 0),
        b.exit_()])


def kbrake_lsh(dst: int, imm: int) -> bytes:
    return b.insn(0x67, dst, 0, 0, imm)


def add_reg(dst: int, src: int) -> bytes:
    return b.insn(0x0F, dst, src)


IDS_REFRESH_S = 60.0
EXTRA_REFRESH_S = 10.0
STATE_EVERY_S = 30.0


def _with_progs(fds) -> frozenset:
    """(clase, id) de esos descriptores y, de cada enlace, también los de su programa."""
    out = {i for i in (obj_id(fd) for fd in fds) if i}
    for fd in fds:
        try:
            got = obj_id(fd)
            if got and got[0] == OBJ_LINK:
                out.add((OBJ_PROG, struct.unpack_from("<I", b.obj_info(fd, 32), 8)[0]))
        except OSError:
            continue
    return frozenset(out)


def obj_id(fd: int, proc: str = "/proc/self") -> tuple[int, int] | None:
    """(clase, id) de un programa, mapa o enlace BPF por su descriptor, de su fdinfo (prog_id / map_id / link_id)."""
    try:
        with open(f"{proc}/fdinfo/{fd}", encoding="ascii", errors="replace", newline="\n") as f:
            text = f.read(4096)
    except OSError:
        return None
    for cls, key in ((OBJ_LINK, "link_id"), (OBJ_PROG, "prog_id"), (OBJ_MAP, "map_id")):
        m = re.search(rf"^{key}:\s*(\d+)", text, re.M)
        if m and int(m.group(1)):
            return cls, int(m.group(1))
    return None


def objects_of(pid: int, proc: str = "/proc") -> set[tuple[int, int]]:
    """Los (clase, id) de los programas, mapas y enlaces BPF que ese proceso tiene abiertos."""
    out = set()
    try:
        names = os.listdir(f"{proc}/{pid}/fd")
    except OSError:
        return out
    for n in names:
        try:
            if "bpf" not in os.readlink(f"{proc}/{pid}/fd/{n}"):
                continue
        except OSError:
            continue
        got = obj_id(int(n), f"{proc}/{pid}")
        if got:
            out.add(got)
    return out


class ModGuard:
    """En arx-gate: los programas y sus mapas. Construirlo puede lanzar BpfError (sin LSM bpf, sin BTF)."""

    def __init__(self, btf_path: str = b.BTF_PATH, maps=None, provisional=None, homes: dict | None = None):
        """`homes`: los mapas de unithome (de qué unidad viene cada proceso y cuáles conoce Arx).
        `provisional` (revisión gatepin, L7): los procesos de Arx de ahora, {(tgid, comienzo en ticks)}. El guardián de módulos provisional nace
        con «ids» (la clave (mapa, 0): no da ningún mapa por id a quien no es Arx) y «procs» ya llenos, solo de lectura
        para los programas, congelados (BPF_MAP_FREEZE: ni con un descriptor anterior se cambian por llamada) y releídos:
        si tienen algo que Arx no puso, no vale (BpfError). Después no se cambian: se cierra cuando ya está el de
        verdad."""
        btf = b.kernel_btf(btf_path)
        self.off = offsets(btf)
        if self.off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks the hooks or the fields the module guard needs"))
        self.homes = homes
        self.maps = maps            # 0.1.2: los mapas de sesión de kguard (quién administra), compartidos
        self.fds: list[int] = []
        self.links: list[int] = []
        self.named: dict[str, int] = {}          # los enlaces que siguen puestos sin el gate (kept), por su gancho
        self.frozen = provisional is not None
        try:
            if self.frozen:
                ro = b.BPF_F_RDONLY_PROG
                self.ids_fd = self._map(8, 4, MAX_IDS, b"arx_mod_ids", flags=ro)
                self.procs_fd = self._map(16, 4, b.IDENT_MAX, b"arx_mod_procs", flags=ro)
                mine = {(int(p), int(t)) for p, t in list(provisional)[:b.IDENT_MAX]}
                want_procs = {b.ident_key(p, t) for p, t in mine}
                want_ids = {struct.pack("<II", OBJ_MAP, 0)}
                for k in want_procs:
                    b.map_update(self.procs_fd, k, struct.pack("<I", 1))
                for k in want_ids:
                    b.map_update(self.ids_fd, k, struct.pack("<I", 1))
                b.map_freeze(self.ids_fd)
                b.map_freeze(self.procs_fd)
                if set(b.map_items(self.ids_fd, 8, 4, MAX_IDS)) != want_ids or \
                        set(b.map_items(self.procs_fd, 16, 4, b.IDENT_MAX)) != want_procs:
                    raise b.BpfError(0, "provisional module guard changed before it was frozen")
                self.procs, self.ids = mine, {(OBJ_MAP, 0)}
            self.state_fd = self._map(4, STATE_VALUE, 1, b"arx_mod_state", b.BPF_MAP_TYPE_ARRAY)
            # LRU: nunca se llena (señal perdida); además se vacía al leerlo
            self.log_fd = self._map(4, LOG_VALUE, MAX_LOG, b"arx_mod_log", BPF_MAP_TYPE_LRU_HASH)
            if not self.frozen:
                self.ids_fd = self._map(8, 4, MAX_IDS, b"arx_mod_ids")
                self.procs_fd = self._map(16, 4, b.IDENT_MAX, b"arx_mod_procs")
            self.denied_fd = self._map(4, 8, MAX_LOG, b"arx_mod_denied")
            # 0.1.2 (H11): las cargas de programas BPF, quién administra y un contador que el gate mira a menudo
            self.loads_fd = self._map(8, LOADS_VALUE, MAX_LOG, b"arx_mod_loads", BPF_MAP_TYPE_LRU_HASH)
            self.seq_fd = self._map(4, 8, 1, b"arx_mod_seq", b.BPF_MAP_TYPE_ARRAY)
            # 0.1.2 (Z2): lo negado mientras Arx creaba sus objetos (tgid → id pedido, veces)
            self.hold_fd = self._map(4, 8, MAX_LOG, b"arx_mod_hold", BPF_MAP_TYPE_LRU_HASH)
            # tgid → el último id desde el que pidió el siguiente, y de qué clase (_listing)
            self.walk_fd = self._map(4, 8, MAX_LOG, b"arx_mod_walk", BPF_MAP_TYPE_LRU_HASH)
            # y qué ficheros son las herramientas que la recorren, las de su paquete (known_tools)
            self.tools_fd = self._map(16, 4, MAX_TOOLS, b"arx_mod_tools", flags=b.BPF_F_RDONLY_PROG)
            # 0.1.2: de qué sesión es la ventana abierta; el kexec del kdump que kdumpid comprobó, y qué ejecutable es
            self.win_fd = self._map(8, 8, MAX_WINDOWS, b"arx_mod_win")
            self.kdump_fd = self._map(16, KDUMP_VALUE, MAX_KDUMP, b"arx_mod_kdump")
            self.kexe_fd = self._map(16, 4, MAX_KDUMP, b"arx_mod_kexe")
            self.kdump_why: str | None = None if self.off.get("ident") else tr("this kernel's BTF lacks what it needs")
            for name, fd in zip(("read", "load"), self._load_programs()):
                self.fds.append(fd)
                self.links.append(b.attach(fd))
                self.named[name] = self.links[-1]
            self.bpf_hook = "bpf" in self.off["hooks"]
            self.bpf_loads = False
            # por qué no se apunta quién hace cada carga (vacío: se apunta); lo dicen el estado del gate y arx doctor
            self.who_why = None if self.off.get("who") else tr("this kernel's BTF lacks the fields that tell who did it")
            self.grant = self._grant(btf) if self.bpf_hook and self.maps is not None else None
            if self.bpf_hook:
                try:
                    if self.maps is None:
                        raise b.BpfError(0, "sin mapas de sesión")
                    args = (self.ids_fd, self.procs_fd, self.denied_fd, self.state_fd, self.maps.fds_dict(),
                            self.loads_fd, self.seq_fd, self.hold_fd, self.win_fd, self.walk_fd, True, self.tools_fd,
                            self.homes)
                    if self.grant is not None:         # quién hace la carga lo apunta el otro gancho
                        fd = self._load_asks(args)
                    else:
                        fd = self._load_who(lambda: bpf_program(self.off, *args), self.off["hooks"]["bpf"], b"arx_mod_bpf")
                    self.bpf_loads = True
                except b.BpfError as e:   # sin lo de las cargas: lo de siempre
                    if self.grant is not None and self.grant["asks"]:   # el otro gancho no sabrá qué se pidió
                        self.who_why = str(e)[:200]
                    try:
                        fd, _log = b.prog_load(bpf_program(self.off, self.ids_fd, self.procs_fd, self.denied_fd,
                                                           hold_fd=self.hold_fd, walk_fd=self.walk_fd,
                                                           tools_fd=self.tools_fd),
                                               self.off["hooks"]["bpf"], b"arx_mod_bpf", variant=b"noloads")
                    except b.BpfError:   # y un núcleo sin bpf_get_current_task_btf (< 5.11)
                        fd, _log = b.prog_load(bpf_program(self.off, self.ids_fd, self.procs_fd, self.denied_fd,
                                                           hold_fd=self.hold_fd, walk_fd=self.walk_fd,
                                                           task_btf=False),
                                               self.off["hooks"]["bpf"], b"arx_mod_bpf", variant=b"nolu")
                self.fds.append(fd)
                self.links.append(b.attach(fd))
                self.named["bpf"] = self.links[-1]
                self.bpf_loads = self.bpf_loads or self.grant is not None
            if self.kdump_ready and "ptrace" in self.off["hooks"] and not self.frozen:
                try:
                    fd, _log = b.prog_load(kexec_mem_program(self.off, self.state_fd, self.kexe_fd, self.log_fd),
                                           self.off["hooks"]["ptrace"], b"arx_mod_kexmem")
                    self.fds.append(fd)
                    self.links.append(b.attach(fd))
                    self.named["kexmem"] = self.links[-1]
                except (b.BpfError, OSError) as e:   # sin él, lo que kexec tiene en memoria no se puede dar por bueno
                    self.kdump_why = f"{type(e).__name__}: {str(e)[:200]}"
            elif self.kdump_ready and not self.frozen:
                self.kdump_why = tr("this kernel has no {h} hook", h="ptrace_access_check")
            self.requests_why: str | None = None
            self.requests_on = False
            if "request" in self.off["hooks"] and not self.frozen:
                try:   # 0.1.2 (kdoors): quién pide cada módulo; solo apunta, y sin ello lo demás sigue
                    from arx.modules import kdoors
                    self.reqs_fd = self._map(REQ_KEY, REQ_VALUE, MAX_REQ, b"arx_mod_reqs", BPF_MAP_TYPE_LRU_HASH)
                    self.doors_fd = self._map(REQ_KEY, REQ_VALUE, MAX_REQ, b"arx_mod_doors", BPF_MAP_TYPE_LRU_HASH)
                    names = self._map(REQ_KEY - 4, 4, REQ_NAMES, b"arx_mod_dnames", flags=b.BPF_F_RDONLY_PROG)
                    for alias in sorted(kdoors.door_aliases())[:REQ_NAMES]:
                        b.map_update(names, alias.encode().ljust(REQ_KEY - 4, b"\0"), struct.pack("<I", 1))
                    fd = self._load_requests(names)
                    self.fds.append(fd)
                    self.links.append(b.attach(fd))
                    self.requests_on = True
                except (b.BpfError, OSError) as e:
                    self.requests_why = f"{type(e).__name__}: {str(e)[:200]}"
        except BaseException:
            self.close()
            raise
        self.fds += self.links
        self.asked: dict[tuple, float] = {}
        self.asked_under: int | None = None
        self.seen: dict[int, int] = {}
        self.seen_denied: dict[int, int] = {}
        self.enforce, self.user_cg, self.unlock_until_ns = False, 0, 0
        if not self.frozen:
            self.procs: set[tuple[int, int]] = set()
            self.ids: set = set()
        self.bpf_flags = 0
        self.last_seq = 0
        self.windows: dict[bytes, int] = {}

    def _load_requests(self, names: int) -> int:
        """El programa de las peticiones: con el ejecutable y la sesión de quien pide o, en un núcleo que no los deja leer
        desde ahí, sin ellos."""
        tries = [self.off, {**self.off, "ident": None}, {**self.off, "ident": None, "loginuid": None}]
        for i, off in enumerate(tries):
            try:
                return b.prog_load(request_program(off, self.reqs_fd, self.seq_fd, names, self.doors_fd),
                                   self.off["hooks"]["request"], b"arx_mod_request",
                                   variant=without(off, "ident", "loginuid"))[0]
            except b.BpfError:
                if i == len(tries) - 1:
                    raise
        raise AssertionError

    def _load_programs(self) -> list[int]:
        """Los programas de leer y de cargar código. Un núcleo que no deja leer los registros de la llamada desde ahí se
        queda sin distinguir kdump; uno que no deja comprobar a su kexec, con la ventana para él, como para todos; y uno
        que no deja leer el nombre del cgroup, sin el nombre de las unidades que ya acabaron."""
        regs, ident, unit = self.off.get("kexec"), self.off.get("ident"), self.off.get("unit")
        tries = [(regs, ident)] + ([(None, ident)] if regs else []) + ([(regs, None)] if ident else []) + \
            ([(None, None)] if regs and ident else [])
        tries = [(*t, u) for u in ((unit, None) if unit else (None,)) for t in tries]
        for i, (kexec, who, name) in enumerate(tries):
            self.off["kexec"], self.off["ident"], self.off["unit"] = kexec, who, name
            fds: list[int] = []
            try:
                for hook in ("read", "load"):
                    fd, _log = b.prog_load(load_program(hook, self.off, self.state_fd, self.log_fd, self.win_fd,
                                                        self.kdump_fd, self.kexe_fd, self.homes),
                                           self.off["hooks"][hook], f"arx_mod_{hook}".encode(),
                                           variant=without(self.off, "kexec", "ident", "unit"))
                    fds.append(fd)
                break
            except b.BpfError as e:
                b.close_fds(fds)
                if ident and who is not None:
                    self.kdump_why = f"{type(e).__name__}: {str(e)[:200]}"
                if i == len(tries) - 1:
                    raise
        if who is not None:
            self.kdump_why = None
        return fds

    @property
    def kdump_ready(self) -> bool:
        """¿Puede el núcleo reconocer al kexec del kdump de la distribución? (si no, kdump pide la ventana)"""
        return self.off.get("ident") is not None and self.kdump_why is None

    def kexec_exe(self, keys) -> None:
        """El kexec del paquete (bpflsm.file_key de su inodo), ya comprobado: solo él puede ser el del kdump, y nadie
        toca su memoria sin ventana."""
        self._files(self.kexe_fd, keys, MAX_KDUMP)

    def known_tools(self, keys) -> None:
        """bpftool y perf, los ficheros de su paquete (bpflsm.file_key): al recorrer los programas, los mapas y los enlaces
        del núcleo se topan con los de Arx."""
        self._files(self.tools_fd, keys, MAX_TOOLS)

    @staticmethod
    def _files(fd: int, keys, most: int) -> None:
        want, have = set(list(keys)[:most]), set(b.map_items(fd, 16, 4, most))
        for k in have - want:
            b.map_delete(fd, k)
        for k in want - have:
            b.map_update(fd, k, struct.pack("<I", 1))

    def kdump_allow(self, tgid: int, ticks: int, until_ns: int, kernel: tuple[int, int], initrd: tuple[int, int],
                    window: bool = False) -> None:
        """Ese proceso (tgid y comienzo) puede cargar el kernel de volcado hasta `until_ns` (reloj monótono), con ese
        kernel y ese initramfs ((inodo, dispositivo del kernel)); con `window`, aunque ya no sea la vez del arranque."""
        b.map_update(self.kdump_fd, b.ident_key(tgid, ticks),
                     struct.pack("<QQQQII", int(until_ns), int(bool(window)), kernel[0], initrd[0], kernel[1], initrd[1]))

    def kdump_forget(self, tgid: int, ticks: int) -> None:
        b.map_delete(self.kdump_fd, b.ident_key(tgid, ticks))

    def _load_who(self, build, btf_id: int, name: bytes) -> int:
        """Carga un programa que apunta quién hace cada carga; si este núcleo no deja leerlo, sin ello, y queda dicho por qué."""
        try:
            return b.prog_load(build(), btf_id, name)[0]
        except b.BpfError as e:
            if not self.off.get("who"):
                raise
            self.off = {**self.off, "who": None}
            self.who_why = str(e)[:200]
            return b.prog_load(build(), btf_id, name, variant=b"nowho")[0]

    def _load_asks(self, args: tuple) -> int:
        """El programa de `bpf` cuando decide el otro gancho: apunta qué pide cada hilo. Si este núcleo no deja ver si era una
        pregunta, el tipo y el tamaño siguen, y queda dicho por qué lo otro no."""
        hook, name = self.off["hooks"]["bpf"], b"arx_mod_bpf"
        try:
            return b.prog_load(bpf_program(self.off, *args, grant=self.grant), hook, name)[0]
        except b.BpfError as e:
            if not self.grant["asks"] or not self.off.get("who"):
                raise
            fd = b.prog_load(bpf_program({**self.off, "who": None}, *args, grant=self.grant), hook, name,
                             variant=b"nowho")[0]
            self.who_why = str(e)[:200]
            return fd

    def _grant(self, btf: b.BTF) -> dict | None:
        """0.1.2: el gancho al que el núcleo llega con una carga ya concedida (bpfgrant), cargado y enganchado ANTES que
        `bpf`, para que no haya un momento sin nadie que decida. None: no lo hay o no se pudo; decide `bpf`."""
        from arx.modules import bpfgrant
        g = bpfgrant.offsets(btf)
        if g is None:
            return None
        asked = fd = None
        before = self.off, self.who_why
        try:
            if g["asks"]:
                asked = g["asked_fd"] = b.map_create(bpfgrant.ASKED_KEY, bpfgrant.ASKED_VALUE, bpfgrant.MAX_ASKED,
                                                     b"arx_mod_asked", BPF_MAP_TYPE_LRU_HASH)
            fd = self._load_who(lambda: bpfgrant.program(self.off, g, self.state_fd, self.maps.fds_dict(), self.loads_fd,
                                                         self.seq_fd, self.win_fd, self.homes, self.procs_fd),
                                g["btf_id"], b"arx_mod_grant")
            link = b.attach(fd)
        except b.BpfError:
            self.off, self.who_why = before
            for x in (fd, asked):
                if x is not None:
                    os.close(x)
            return None
        self.fds += [x for x in (asked, fd) if x is not None]
        self.links.append(link)
        self.named["grant"] = link
        return g

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH, flags: int = 0) -> int:
        fd = b.map_create(k, v, n, name, kind, flags=flags)
        self.fds.append(fd)
        return fd

    def own_fds(self) -> list[int]:
        return list(self.fds)

    def set(self, enforce: bool, user_cg: int | None, unlock_until_ns: int | None = None,
            now: float | None = None, kexec: bool = False, kdump: bool = False, session=None, kmem: bool = False,
            units: bool = False) -> None:
        """`kmem`: cargar un programa que puede leer la memoria del núcleo pide la ventana a toda sesión. `units`: las
        unidades conocidas ya están dichas, y lo que systemd arranque desde otra no cuenta como un servicio. `kexec`: un
        kernel para kexec pide la ventana a todos (con la autoprotección puesta y `enforce`). `kdump`:
        ¿puede aún el kdump comprobado cargar el suyo sin ventana? (una vez por arranque). `session`: (loginuid, sesión
        de auditoría) de quien abrió la ventana; sin ella, ninguna sesión carga nada con esa ventana."""
        self.enforce, self.user_cg = bool(enforce), int(user_cg or 0)
        if unlock_until_ns is not None:
            self.unlock_until_ns = max(0, int(unlock_until_ns))
        # sin user.slice conocido (0) nada casa con una sesión
        self.bpf_flags = (BPF_F_ENFORCE | (BPF_F_KEXEC if kexec else 0) | (BPF_F_KMEM if kmem else 0)
                          | (BPF_F_UNITS if units and self.homes else 0)) if self.enforce else 0
        value = struct.pack("<QQQQQ", self.unlock_until_ns, int(self.enforce), self.user_cg or 0xFFFFFFFFFFFFFFFF,
                            self.bpf_flags, int(bool(kdump)))
        now = time.monotonic() if now is None else now
        self._set_window(session if self.unlock_until_ns else None)
        # rc12: el mismo estado no se reescribe en el núcleo cada 2 s; al cambiar, al momento; si no, cada STATE_EVERY_S
        if value == getattr(self, "_state_value", None) and 0 <= now - getattr(self, "_state_at", 0.0) < STATE_EVERY_S:
            return
        b.map_update(self.state_fd, struct.pack("<I", 0), value)
        self._state_value, self._state_at, self.kdump_left = value, now, bool(kdump)     # lo que ya sabe el núcleo

    def _set_window(self, session) -> None:
        """La sesión de la ventana abierta, en el núcleo. Quien no entró por ninguna (sin loginuid) no es una sesión. El
        gate da el plazo de nuevo en cada repaso: solo se escribe si cambia más de WINDOW_SLACK_NS."""
        want = {}
        if session and None not in session and 0xFFFFFFFF not in (session[0], session[1]):
            want[struct.pack("<II", int(session[0]), int(session[1]))] = self.unlock_until_ns
        for k in [k for k in self.windows if k not in want]:
            b.map_delete(self.win_fd, k)
            del self.windows[k]
        for k, v in want.items():
            if k not in self.windows or abs(self.windows[k] - v) > WINDOW_SLACK_NS:
                b.map_update(self.win_fd, k, struct.pack("<Q", v))
                self.windows[k] = v

    def enforced_in_kernel(self) -> bool | None:
        """Lo que el núcleo tiene en el mapa de estado, leído de él: ¿niega lo que llega de una sesión sin tu palabra?
        None si no se pudo leer."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.state_fd, struct.pack("<I", 0), b"\0" * STATE_VALUE)
        except (b.BpfError, OSError):
            return None
        if not raw or len(raw) < STATE_VALUE:
            return None
        _until, enforce, _cg, flags, _kdump = struct.unpack("<QQQQQ", raw[:STATE_VALUE])
        return bool(enforce) and bool(flags & BPF_F_ENFORCE)

    def seq(self) -> int:
        try:
            count = self.__dict__.get("_seq")
            if count is None or count.fd != self.seq_fd:
                count = self._seq = b.Counter(self.seq_fd)
            return count.read()
        except (b.BpfError, OSError):
            return self.last_seq

    def loads(self) -> list[dict]:
        """0.1.2 (H11): las cargas de programas BPF apuntadas desde la última vez (y fuera del mapa)."""
        out = []
        for k in b.map_items(self.loads_fd, 8, LOADS_VALUE, limit=MAX_LOG):
            try:
                v = b.map_take(self.loads_fd, k, LOADS_VALUE)
            except OSError:
                continue
            n, kt, ug, lu, cg, ti, dec = struct.unpack_from("<QQQQQQQ", v)
            caps, ppid, own_cg, birth, mixed, kinds, form = struct.unpack_from("<QQQQQQQ", v, L_CAPS)
            # solo preguntas, y negadas: lo que se dejó pasar (el guardián observando, una ventana) no lo es nunca
            manager = session_manager(int(ug & 0xFFFFFFFF), int(lu), caps, ppid, own_cg, v[L_EXE:L_EXE + 24]) \
                if form == 1 and not mixed and LOAD_DECIDED.get(int(dec)) == "denied" else None
            out.append({"pid": struct.unpack_from("<I", k)[0], "n": int(n), "kind": "bpf_load",
                        **({"manager": manager, "birth": birth, "kinds": [t for t in range(64) if kinds >> t & 1]}
                           if manager else {}),
                        "class": {1: "nonadmin", 2: "nonadmin", 3: "nonadmin", 4: "admin", 5: "unknown",
                                  6: "session", 7: "session", 8: "unit"}.get(
                            int(dec), "service"),
                        "decision": LOAD_DECIDED.get(int(dec), "?"), "uid": int(ug & 0xFFFFFFFF),
                        **({"cg": cg, "unit": unit_of(cg) or ""} if dec == 8 else {}),
                        "loginuid": None if lu == 0xFFFFFFFF else int(lu), "prog_type": int(ti & 0xFFFFFFFF),
                        "insns": int(ti >> 32), "comm": v[56:72].split(b"\0", 1)[0].decode("utf-8", "replace")})
        return out + self.requests()

    def requests(self, now: float | None = None) -> list[dict]:
        """0.1.2 (kdoors): quién pidió qué módulo desde la última vez. La misma cuenta con el mismo alias, una vez cada
        REQ_AGAIN_S (un servicio que pregunta en bucle por algo que no hay); y de cada cuenta, REQ_BATCH alias de cada
        vez: los demás van juntos, contados (los alias de cifrado los escribe quien pregunta). Los de root se cuentan por
        cgroup: los hilos del núcleo también son uid 0, y su ráfaga no le quita el sitio a la de un servicio. Los de las
        kdoors, siempre con su nombre."""
        if not self.requests_on:
            return []
        from arx.modules import kdoors
        doors = kdoors.door_aliases()
        now = time.monotonic() if now is None else now
        try:   # con otras reglas en modprobe.d, la misma petición acaba de otra manera: se vuelve a contar
            under = os.stat(MODPROBE_D).st_mtime_ns
        except OSError:
            under = None
        if under != self.asked_under:
            self.asked, self.asked_under = {}, under
        rows, extra = [], {}
        for fd in (self.doors_fd, self.reqs_fd):
            for k, v in b.map_items(fd, REQ_KEY, REQ_VALUE, limit=MAX_REQ).items():
                b.map_delete(fd, k)
                n, _kt, ug, lu, cg = struct.unpack_from("<QQQQQ", v)
                alias = v[56:56 + REQ_NAME].split(b"\0", 1)[0].decode("ascii", "replace")
                rows.append((0 if alias in doors else 1 if PROTO_ALIAS.match(alias) else 2, alias,
                             struct.unpack_from("<I", k)[0], int(n), int(ug & 0xFFFFFFFF),
                             None if lu == 0xFFFFFFFF else int(lu), cg,
                             v[40:56].split(b"\0", 1)[0].decode("utf-8", "replace"),
                             struct.unpack_from("<QI", v, REQ_EXE)))
        self.asked = {k: at for k, at in self.asked.items() if 0 <= now - at < REQ_AGAIN_S}
        out, count = [], {}
        # las puertas y los protocolos, primero
        for first, alias, pid, n, uid, lu, cg, comm, exe in sorted(rows, key=lambda r: r[:3]):
            if (uid, alias) in self.asked:
                continue
            by = (uid, cg if uid == 0 else None)
            if first:
                count[by] = count.get(by, 0) + 1
            if count.get(by, 0) > REQ_BATCH:
                x = extra.setdefault(by, {"pid": pid, "n": 0, "loginuid": lu, "comm": comm, "cg": cg, "exe": exe})
                x["n"] += 1
                continue
            if not first or len(self.asked) < MAX_ASKED:
                self.asked[(uid, alias)] = now
            out.append({"pid": pid, "n": n, "kind": "module_request", "decision": "observed", "alias": alias,
                        "uid": uid, "loginuid": lu, "session_uid": session_uid(cg), "unit": unit_of(cg), "comm": comm,
                        "exe": running_exe(pid, *exe)})
        for (uid, _cg), x in extra.items():
            out.append({"pid": x["pid"], "n": x["n"], "kind": "module_request", "decision": "observed", "alias": None,
                        "uid": uid, "loginuid": x["loginuid"], "session_uid": session_uid(x["cg"]),
                        "unit": unit_of(x["cg"]), "comm": x["comm"], "exe": running_exe(x["pid"], *x["exe"])})
        return out

    def protect(self, procs) -> None:
        """Quién puede pedir por su id los objetos de Arx: {(tgid, comienzo en ticks)} (selfprotect.arx_identity)."""
        self.procs = b.sync_ident(self.procs_fd, procs, self.procs)

    _ids_lock = threading.RLock()     # protect_ids, de uno en uno (class-level: a guard made without __init__ has it too)
    tell = None      # a quién se dicen los ids de los programas que se van a guardar (selfprotect._publish_ids)

    def protect_ids(self, fds, now: float | None = None, extra=None, shared=()) -> None:
        """Los ids de los objetos BPF de Arx, en el mapa que niega pedirlos a cualquier otro. rc12: leer el fdinfo de
        cada descriptor costaba 1,8 ms cada 2 s (31 descriptores). El id de un objeto no cambia mientras su descriptor
        sigue abierto: se relee si cambian los descriptores, si este proceso creó otro objeto BPF (un número
        reutilizado) o cada IDS_REFRESH_S. `extra`: función que da los (clase, id) de los objetos del guardián; se mira
        cada EXTRA_REFRESH_S o si cambia quién es Arx. `shared`: descriptores que el gate siguiente pide por su id antes de
        estar registrado (ID_OF_SET). `fds` y `shared` pueden ser funciones: se llaman ya con el turno cogido, `shared` la
        última, para que lo último que se escribe salga de la lista más nueva. Lo piden varios hilos (el repaso y cada
        creación); lo que se compara es el valor escrito de cada id, no la lista de la vez anterior."""
        with self._ids_lock:
            self._protect_ids_locked(fds() if callable(fds) else fds, now, extra,
                                     shared() if callable(shared) else shared)

    def _protect_ids_locked(self, fds, now: float | None, extra, shared) -> None:
        now = time.monotonic() if now is None else now
        who = frozenset(getattr(self, "procs", ()) or ())
        if extra is not None and (who != getattr(self, "_extra_who", None) or
                                  not 0 <= now - getattr(self, "_extra_at", -1e9) < EXTRA_REFRESH_S):
            self._extra, self._extra_who, self._extra_at = frozenset(extra()), who, now
        more = getattr(self, "_extra", frozenset())
        key = (tuple(sorted(fds)), b.created[0], more, tuple(sorted(shared)))
        if key == getattr(self, "_ids_key", None) and 0 <= now - getattr(self, "_ids_at", 0.0) < IDS_REFRESH_S:
            return
        own = {i for i in (obj_id(fd) for fd in fds) if i}
        every = [*own, *(more - own)]
        want = set(every[:MAX_IDS - IDS_KEPT_FREE])       # si no cupieran todos, primero los del gate
        self.ids_left_out = len(every) - len(want)        # se dice en el estado: nunca en silencio
        for cls, i in self.ids - want:
            b.map_delete(self.ids_fd, struct.pack("<II", cls, i))
            self.ids = self.ids - {(cls, i)}
        if self.tell is not None:
            self.tell({i for cls, i in want if cls == OBJ_PROG})     # antes de guardarlos: quien la lee no los pide
        of_set = _with_progs(shared)
        put = {k: v for k, v in getattr(self, "_ids_put", {}).items() if k in self.ids}
        self._ids_put = put
        for k in want:
            value = ID_OF_SET if k in of_set else 1
            if k in self.ids and put.get(k) == value:
                continue
            b.map_update(self.ids_fd, struct.pack("<II", *k), struct.pack("<I", value))
            put[k] = value
            self.ids = self.ids | {k}     # uno a uno: si falla a medias, lo ya puesto se sabe y se puede quitar
        self.ids = want
        self._ids_key, self._ids_at = key, now

    def forget_extra(self) -> None:
        """Los objetos del guardián se vuelven a mirar en el próximo protect_ids."""
        self._extra_at = -1e9

    def hold(self) -> None:
        """Z2: desde aquí, ningún mapa se da por su id a quien no es Arx (hasta release). El provisional ya nace así."""
        if not self.frozen:
            b.map_update(self.ids_fd, struct.pack("<II", OBJ_MAP, 0), struct.pack("<I", 1))

    def release(self) -> None:
        if not self.frozen:
            b.map_delete(self.ids_fd, struct.pack("<II", OBJ_MAP, 0))

    def hold_attempts(self) -> list[dict]:
        """Lo negado durante hold que pedía un mapa de Arx (sus ids ya están en `ids`), como intento; lo demás (un mapa
        de otro pedido justo entonces) se olvida. Cada entrada se lee una vez."""
        out = []
        mine = {i for cls, i in self.ids if cls == OBJ_MAP}
        for k, v in b.map_items(self.hold_fd, 4, 8, limit=MAX_LOG).items():
            b.map_delete(self.hold_fd, k)
            mid, n = struct.unpack("<II", v[:8])
            if mid in mine:
                out.append({"pid": struct.unpack("<I", k)[0], "n": 1, "kind": "arx_bpf",
                            "decision": "listed" if n == 2 else "denied", "uid": None, "comm": None})
        return out

    @property
    def kexec_all(self) -> bool:
        """¿Pide un kernel para kexec la ventana a todos? (lo que hay ahora en el estado que lee el núcleo)"""
        return bool(self.bpf_flags & BPF_F_KEXEC)

    @property
    def kmem_all(self) -> bool:
        """¿Pide la ventana a toda sesión un programa BPF que puede leer la memoria del núcleo?"""
        return bool(self.bpf_flags & BPF_F_KMEM) and bool(self.bpf_loads)

    @property
    def prog_ids(self) -> set[int]:
        return {i for cls, i in self.ids if cls == OBJ_PROG}

    def attempts(self) -> list[dict]:
        out = [] if self.bpf_loads else self.requests()     # con las cargas de BPF, van con ellas (loads)
        for k, v in b.map_items(self.log_fd, 4, LOG_VALUE, limit=MAX_LOG).items():
            b.map_delete(self.log_fd, k)          # leído: fuera (un mapa lleno perdería las siguientes)
            tgid = struct.unpack("<I", k)[0]
            n, kv, decision, ugid, slice_id = struct.unpack_from("<QQQQQ", v)
            d = DECIDED.get(int(decision), "?")
            unit, short = _from_unit(slice_id, v) if d == "allowed" or (kv & 0xFF) != KIND_MODULE or \
                decision == NOT_KNOWN else (None, False)
            out.append({"pid": tgid, "n": int(n), "kind": KIND_NAME.get(int(kv & 0xFF), "module"),
                        "via": "memory" if (kv >> 8) == 2 else "file", "decision": d,
                        "uid": int(ugid & 0xFFFFFFFF), "session_uid": session_uid(slice_id),
                        "unit": unit, **({"short": True} if short else {}),
                        **({"typed": self.off.get("kexec") is not None,
                            "first": struct.unpack_from("<Q", v, LOG_WHEN)[0] / 1e9} if (kv & 0xFF) != KIND_MODULE else {}),
                        # negado con una ventana abierta: quien cargaba no era de su sesión
                        **({"class": "unit", "cg": slice_id} if decision == NOT_KNOWN else {}),
                        **({"window": "other"} if d == "denied" and self.unlock_until_ns > time.monotonic_ns() else {}),
                        "comm": v[40:56].split(b"\0", 1)[0].decode("utf-8", "replace")})
        for tgid, new in b.drain_counts(self.denied_fd, self.seen_denied, MAX_LOG).items():
            for decision, n in (("denied", new & 0xFFFFFFFF), ("listed", new >> 32)):       # _listing
                if n:
                    out.append({"pid": tgid, "n": n, "kind": "arx_bpf", "decision": decision, "uid": None, "comm": None})
        if self.bpf_loads:
            out += self.loads()
        return out

    def close(self) -> None:
        b.close_fds(self.fds, links=getattr(self, "links", []))
        self.fds, self.links = [], []


def crash_kernel(paths=KEXEC_SYS) -> tuple[bool | None, bool]:
    """(¿hay un kernel de volcado cargado?, ¿hay memoria reservada para él (crashkernel=)?); lo primero, None si no se
    sabe."""
    loaded, size = (_first_line(p) for p in paths)
    return None if loaded not in ("0", "1") else loaded == "1", size not in (None, "", "0")


def _first_line(path: str) -> str | None:
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            return f.read(64).strip()
    except OSError:
        return None


def user_slice_id() -> int | None:
    return b.cgroup_id("user.slice")


OWN_NAME_SLICES = ("system.slice", "arx.slice")      # las unidades de estas se dicen por su nombre a secas


_unit_at: dict[tuple[str, int], tuple[str, str]] = {}     # {(árbol, id): (slice, unidad)}: dónde estaba la última vez
UNITS_KEPT = 512


def _unit_name(top: str, name: str) -> str | None:
    return None if top == "user.slice" and re.fullmatch(r"user-\d+\.slice", name) else \
        name if top in OWN_NAME_SLICES else f"{top}/{name}"


def unit_of(cg_id: int, root: str = b.CGROUP_ROOT) -> str | None:
    """La unidad de un cgroup de segundo nivel, en cualquier slice: su nombre (en system.slice y en arx.slice),
    «slice/unidad» (en otro) o None si es la sesión de alguien (user-UID.slice) o no hay ninguno. «» si ya no existe (una
    unidad efímera). Desde la copia del árbol (selfprotect._cg_entries). La que ya se encontró se comprueba en su sitio
    (el id de un cgroup es el inodo de su carpeta) y solo si ya no es ella se busca otra vez."""
    from arx.modules import selfprotect
    if not cg_id:
        return None
    if at := _unit_at.get((root, cg_id)):
        with contextlib.suppress(OSError):
            if selfprotect._cg_stat(os.path.join(root, *at)).st_ino == cg_id:
                return _unit_name(*at)
        _unit_at.pop((root, cg_id), None)
    try:
        tops = sorted((n for n, isdir, _ino in selfprotect._cg_entries(root) if isdir),
                      key=lambda n: (n not in OWN_NAME_SLICES, n))
    except OSError:
        return None
    for top in tops:
        try:
            for name, isdir, ino in selfprotect._cg_entries(os.path.join(root, top)):
                if isdir and ino == cg_id:
                    if len(_unit_at) >= UNITS_KEPT:
                        _unit_at.clear()
                    _unit_at[root, cg_id] = top, name
                    return _unit_name(top, name)
        except OSError:
            continue
    return ""


UNIT_FILE = re.compile(r"[\w:.@\\-]+\.(?:service|scope|socket|mount|swap)", re.A)
TRANSIENT_DIR = "/run/systemd/transient"
UNIT_ROOTS = ("/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
              "/run/systemd/system", "/run/systemd/generator.early", "/run/systemd/generator",
              "/run/systemd/generator.late")


def _from_unit(cg_id: int, v: bytes) -> tuple[str | None, bool]:
    """(la unidad desde la que se cargó, ¿es efímera?). La que ya acabó no tiene cgroup: vale el nombre que apuntó el
    núcleo al cargar (el de una unidad de una slice, o de una plantilla en la suya); si no lo hay, «»."""
    unit = unit_of(cg_id)
    ended = unit == ""
    if ended:
        level = struct.unpack_from("<Q", v, 56)[0]
        name = v[64:64 + UNIT_NAME].split(b"\0", 1)[0].decode("utf-8", "replace")
        unit = name if level in (2, 3) and (UNIT_FILE.fullmatch(name) or len(name) == UNIT_NAME - 1) else ""
    return unit, unit is not None and short_lived(unit, ended)


def short_lived(unit: str, ended: bool, transient: str = TRANSIENT_DIR, roots=UNIT_ROOTS) -> bool:
    """¿Se creó esa unidad para un rato (systemd-run) o está instalada en este servidor? De la que sigue lo dice systemd
    (guarda aparte los servicios sin fichero; los scope, como el de cada contenedor, no lo tienen nunca); de la que
    acabó, que su fichero, o el de su plantilla, esté."""
    name = unit.rsplit("/", 1)[-1]
    if not name or name.startswith("run-") or \
            (name.endswith(".service") and os.path.lexists(os.path.join(transient, name))):
        return True
    if not ended:
        return False
    stem, at, rest = name.partition("@")
    kind = name.rsplit(".", 1)[-1] if UNIT_FILE.fullmatch(name) else "service"     # cortado, sin su final: un servicio
    files = [name] + ([f"{stem}@.{kind}"] if at and rest else [])
    return not any(os.path.lexists(os.path.join(r, f)) for r in roots for f in files)


def running_exe(pid: int, ino: int, kdev: int, proc: str = "/proc") -> str | None:
    """El ejecutable de ese pid, si es el fichero que apuntó el núcleo (inodo y dispositivo). None si el pid ya es de
    otro, ejecuta otra cosa o acabó: entonces no se nombra a nadie."""
    from arx.modules import fusefence
    if not ino:
        return None
    try:
        fd = os.open(f"{proc}/{int(pid)}/exe", getattr(os, "O_PATH", 0) | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if fusefence.fd_risky(fd, pid):      # un FUSE de alguien: preguntarle por su fichero es esperarlo
            return None
        st = os.fstat(fd)
        if st.st_ino != ino or b.kernel_dev_of(fd, st.st_dev) != kdev:
            return None
        return os.readlink(f"{proc}/self/fd/{fd}")[:200]      # por el mismo descriptor: el pid ya no cuenta
    except OSError:
        return None
    finally:
        os.close(fd)


def session_uid(slice_id: int, root: str = b.CGROUP_ROOT) -> int | None:
    """De quién es la sesión: el uid de su user-UID.slice (por el id del cgroup, su inodo)."""
    from arx.modules import selfprotect
    if not slice_id:
        return None
    try:
        for name, _isdir, ino in selfprotect._cg_entries(os.path.join(root, "user.slice")):
            m = re.fullmatch(r"user-(\d+)\.slice", name)
            if m and ino == slice_id:
                return int(m.group(1))
    except OSError:
        return None
    return None


# ── lo que ve el guardián ─────────────────────────────────────────────────────
def findings(events: list[dict]) -> list[dict]:
    out = []
    for e in events:
        if e.get("action") != "kernel_code":
            continue
        who = tr("{comm} (pid {pid}, uid {uid})", comm=e.get("comm") or e.get("exe") or "?", pid=e.get("pid"),
                 uid=e.get("uid") if e.get("uid") is not None else "?")
        if e.get("kind") == "bpf_load":
            asked = _asked(e, who)
            f = _bpf_load_finding(e, who) if asked is None else None
            out += asked or ([f] if f else [])
            continue
        if e.get("kind") == "module_request":   # 0.1.2: quién hizo cargar qué al pedirlo
            from arx.modules import kdoors
            out += kdoors.findings([e])
            continue
        d = e.get("decision")
        if e.get("kind") in ("kexec", "kdump") and d == "denied":
            out.append(_kexec_finding(e, who))
            continue
        if e.get("kind") in ("kdump_unload", "kexec_mem") or d == "verified":
            f = _kdump_finding(e, who)
            if f:
                out.append(f)
            continue
        what =tr("a crash kernel (kdump)") if e.get("kind") == "kdump" else \
            tr("a kernel for kexec") if e.get("kind") == "kexec" else tr("a kernel module")
        if e.get("kind") == "arx_pin":   # 0.1.2 · lim-kernel (revisión de L1, #11)
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the kernel stopped {who} when it tried to remove Arx's pinned process lineage or "
                                     "take one of its maps ({n} time(s))", who=who, n=e.get("n")),
                        "why": tr("Arx keeps its pinned lineage across its own restarts; nothing legitimate "
                                  "removes it"),
                        "target": {"pid": e.get("pid"), "exe": e.get("exe")},
                        "fp_key": f"self_tamper|pin|{e.get('exe')}"})
            continue
        if e.get("kind") == "arx_bpf" and d == "listed":
            out.append({"sev": "info", "kind": "self_tamper",
                        "detail": tr("{who} listed this server's BPF programs, maps or links; the list leaves out Arx's "
                                     "({n} time(s))", who=who, n=e.get("n")),
                        "why": tr("bpftool and perf go through the whole list; only Arx gets a descriptor of its own programs"),
                        "target": {"pid": e.get("pid"), "exe": e.get("exe")},
                        "fp_key": f"self_tamper|bpf_list|{e.get('exe')}|{int(float(e.get('at') or 0)) // 86400}"})
            continue
        if e.get("kind") == "arx_bpf":
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the kernel stopped {who} when it asked for one of Arx's own BPF programs or maps "
                                     "by its id ({n} time(s))", who=who, n=e.get("n")),
                        "why": tr("nothing outside Arx takes a descriptor of Arx's own programs"),
                        "target": {"pid": e.get("pid"), "exe": e.get("exe")},
                        "fp_key": f"self_tamper|bpf|{e.get('exe')}"})
            continue
        if e.get("would") or d == "denied" and e.get("class") == "unit":
            from arx.modules import knownunits
            out.append(knownunits.finding(e, "kernel_code_denied", who, tr("loading a kernel module"),
                                          {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"), "uid": e.get("uid")}))
            if d == "denied":
                continue
        if d == "denied":
            out.append({"sev": "crit", "kind": "kernel_code_denied",
                        "detail": tr("the kernel refused {who} loading {what} from an interactive session without "
                                     "your word", who=who, what=what),
                        "why": tr("loading code into the kernel from a shell is how kernel rootkits are installed; "
                                  "for a legitimate driver: arx protect modules unlock 10m") + _not_its_window(e),
                        "target": {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"),
                                   "uid": e.get("uid"), "user": e.get("user")},
                        "fp_key": f"kernel_code_denied|{e.get('exe')}|{e.get('uid')}"})
        elif d == "observed":
            out.append({"sev": "high", "kind": "kernel_code_load",
                        "detail": tr("{who} loaded {what} from an interactive session (the module guard only "
                                     "watches here)", who=who, what=what),
                        "why": tr("loading code into the kernel from a shell is how kernel rootkits are installed"),
                        "target": {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"),
                                   "uid": e.get("uid"), "user": e.get("user")},
                        "fp_key": f"kernel_code_load|{e.get('exe')}|{e.get('uid')}"})
        elif d == "allowed" and e.get("kind") in ("kexec", "kdump"):   # sin la autoprotección: se dice igual
            unit = _place(e)
            boot = _was_kdump(e) and e.get("unit") in ("", "kdump.service", "kdump-tools.service")
            out.append({"sev": "info" if boot else "high", "kind": "kernel_code_load",
                        "detail": tr("{who} loaded {what} from {unit}", who=who, what=what, unit=unit),
                        "why": tr("kexec swaps the running kernel for another one without going through the firmware; "
                                  "with self-protection on it needs a window:  arx protect on"),
                        "target": {"pid": e.get("pid"), "comm": e.get("comm"), "unit": e.get("unit")},
                        "fp_key": f"kernel_code_unit|{e.get('kind')}|{e.get('comm')}|{e.get('unit')}"})
        elif d == "allowed" and e.get("short"):     # una unidad que nadie instaló (systemd-run): aviso propio
            unit = e.get("unit") or tr("a service that has already ended")
            out.append({"sev": "high", "kind": "kernel_code_load",
                        "detail": tr("{who} loaded {what} from {unit} (a short-lived unit)", who=who, what=what,
                                     unit=unit),
                        "why": tr("the distribution's services, Docker and udev load modules from units installed on "
                                  "this server; one made for the occasion (systemd-run) is unusual"),
                        "target": {"pid": e.get("pid"), "comm": e.get("comm"), "unit": e.get("unit")},
                        "fp_key": f"kernel_code_unit|{e.get('comm')}|{e.get('unit')}"})
        elif d == "window":
            out.append({"sev": "info", "kind": "kernel_code_load",
                        "detail": tr("{who} loaded {what} inside the window you opened with your word", who=who,
                                     what=what),
                        "fp_key": f"kernel_code_window|{e.get('pid')}|{int(float(e.get('at') or 0))}"})
    return out


def _was_kdump(e: dict) -> bool:
    """¿Era el kernel de volcado? Lo dice la llamada; donde no se pudo leer, que no haya otro cargado para reiniciar."""
    return e.get("kind") == "kdump" or (e.get("kind") == "kexec" and e.get("typed") is False
                                        and _first_line(KEXEC_LOADED) == "0")


def _place(e: dict) -> str:
    """Desde dónde: la sesión de alguien, o la unidad."""
    if e.get("session_uid") is not None:
        return tr("a session of {user}", user=e.get("user") or e["session_uid"])
    return e.get("unit") or (tr("a service that has already ended") if e.get("unit") == "" else tr("outside any service"))


def _not_its_window(e: dict) -> str:
    """Negado con una ventana abierta: por qué esa no le servía."""
    if e.get("window") == "none":
        return tr(". The window that was open was not opened from a session of this server, so it lets no session load "
                  "anything: open it from the session that loads")
    if e.get("window") == "other":
        return tr(". There was an open window, but it belongs to another session: only the one that opened it can load")
    return ""


def kdump_why(code: str | None, what: str = "") -> str | None:
    """Por qué no se dio por bueno el kdump de la distribución (los códigos de kdumpid)."""
    texts = {
        "turn": tr("the crash kernel of this boot had already been loaded; changing it takes a window"),
        "pending": tr("it runs packages that have just changed; Arx checks them against the distribution's signature and "
                      "then restarts its service"),
        "unsigned": tr("these packages are neither the ones the distribution signed nor accepted: {what}", what=what),
        "early": tr("Arx was still starting; it restarts its service as soon as it can check what it loads"),
        "old": tr("the crash initramfs {what} was made with packages that were updated before Arx could check them",
                  what=what),
        "restart": tr("Arx could not have its service restarted"),
        "late": tr("Arx could not finish checking it in time"),
        "gone": tr("it ended before Arx finished checking it"),
        "traced": tr("another process was attached to it"),
        "maps": tr("it had code in memory that is not from an intact package: {what}", what=what),
        "script": tr("this file is not as its package installed it: {what}", what=what),
        "env": tr("its environment sets {what}", what=what),
        "unit": tr("the kdump service did not launch it ({what})", what=what),
        "unitfile": tr("the kdump unit does not say that: {what}", what=what),
        "option": tr("Arx does not know this part of its command: {what}", what=what),
        "cmdline": tr("the crash kernel's command line adds {what}, which neither this boot nor its accepted "
                      "configuration has", what=what),
        "kernel": tr("{what} is neither the running kernel nor the one kdump's configuration names", what=what),
        "kernel_changed": tr("{what} is not as its package installed it", what=what),
        "initrd": tr("the crash initramfs {what} is not one the distribution's tool made in Arx's sight", what=what),
        "conf": tr("{what} changed outside a window", what=what),
        "writing": tr("something had {what} open for writing", what=what),
        "state": tr("Arx could not check its own sealed state")}
    return texts.get(code or "")


def _kdump_finding(e: dict, who: str) -> dict | None:
    """0.1.2: el kernel de volcado que se cargó por su identidad, el que se descargó, y quien quiso entrar en el kexec."""
    target = {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"), "uid": e.get("uid"),
              "unit": e.get("unit") if e.get("session_uid") is None else None}
    if e.get("decision") == "verified":
        unit = e.get("kdump_unit") or e.get("unit") or "kdump"
        exe = e.get("kdump_exe") or e.get("exe") or "kexec"
        return {"sev": "info", "kind": "kernel_code_load", "target": {**target, "unit": unit, "exe": exe},
                "detail": tr("{unit} loaded the crash kernel with {exe}: {kernel} and {initrd}, both checked", unit=unit,
                             exe=exe, kernel=e.get("kernel") or "?", initrd=e.get("initrd") or "?"),
                "fp_key": f"kernel_code_kdump|{int(float(e.get('at') or 0))}"}
    if e.get("kind") == "kexec_mem":
        return {"sev": "crit", "kind": "kernel_code_denied", "target": target,
                "detail": tr("the kernel stopped {who} attaching to the kexec program from {place} ({n} time(s))", who=who,
                             place=_place(e), n=e.get("n") or 1),
                "why": tr("what kexec has in memory is what it loads as the next kernel; with an open window it can be "
                          "debugged:  arx protect modules unlock --minutes 10"),
                "fp_key": f"kernel_code_denied|kexec_mem|{e.get('exe') or e.get('comm')}"}
    if e.get("shutdown"):
        return None
    if e.get("window") == "again":
        return {"sev": "info", "kind": "kernel_code_load", "target": target,
                "detail": tr("the crash kernel (kdump) was unloaded and its service loaded it again"),
                "fp_key": f"kernel_code_unload|again|{int(float(e.get('at') or 0)) // 3600}"}
    return {"sev": "info" if e.get("window") == "open" else "high", "kind": "kernel_code_load", "target": target,
            "detail": tr("{who} unloaded the crash kernel (kdump) from {place}: if the server panics it will not save a "
                         "dump", who=who, place=_place(e)) if e.get("pid") else
            tr("the crash kernel (kdump) was unloaded: if the server panics it will not save a dump"),
            "why": tr("the crash kernel is what runs if the server panics. To have it again:  arx protect modules unlock "
                      "--minutes 10  and then systemctl restart kdump (kdump-tools on Debian and Ubuntu)"),
            "fp_key": f"kernel_code_unload|{'window' if e.get('window') == 'open' else 'none'}|"
                      f"{e.get('exe') or e.get('comm')}|{target['unit'] or e.get('session_uid')}|"
                      f"{int(float(e.get('at') or 0)) // 3600}"}


def _kexec_finding(e: dict, who: str) -> dict:
    """0.1.2: un kernel para kexec sin ventana, de quien sea (una sesión o un servicio): qué se paró y cómo se hace."""
    session = e.get("session_uid") is not None
    place = _place(e)
    target = {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"), "uid": e.get("uid"),
              "unit": None if session else e.get("unit"), **({"user": e.get("user")} if session else {})}
    key = f"{e.get('exe') or e.get('comm')}|{e.get('uid') if session else e.get('unit')}"
    why_not = kdump_why(e.get("why_not"), str(e.get("what") or ""))
    if e.get("kind") == "kdump":
        # quien reinicia kdump descarga primero el que había (eso no pasa por ningún gancho): se dice cómo quedó
        now = tr("the one that was loaded is still there") if _first_line(KEXEC_SYS[0]) == "1" else \
            tr("there is none loaded now: if the server panics it will not save a dump")
        changed = e.get("why_not") in ("initrd", "kernel_changed")
        accept = tr(". If that change is yours, add --kdump to accept the files there are now") \
            if e.get("why_not") in ("initrd", "conf", "state", "unsigned", "old") else ""
        return {"sev": "crit" if changed else "info" if e.get("why_not") in ("pending", "early") else "high",
                "kind": "kernel_code_denied", "target": target,
                "detail": tr("the kernel refused {who} loading a crash kernel (kdump) from {place}: {why}; {now}", who=who,
                             place=place, why=why_not, now=now) if why_not else
                tr("the kernel refused {who} loading a crash kernel (kdump) from {place} with a window that is not "
                   "its own; {now}", who=who, place=place, now=now) if e.get("window") in ("other", "none") else
                tr("the kernel refused {who} loading a crash kernel (kdump) from {place} without an open "
                   "window; {now}", who=who, place=place, now=now),
                "why": tr("the crash kernel is what runs if the server panics. If it was you, or an update that "
                          "restarted kdump:  arx protect modules unlock --minutes 10  and then systemctl restart kdump "
                          "(kdump-tools on Debian and Ubuntu)") + accept + _not_its_window(e),
                "fp_key": f"kernel_code_denied|kdump|{key}|{e.get('why_not') or e.get('window') or 'no window'}|"
                          f"{e.get('what') or ''}"}                    # otro motivo u otro fichero, otro aviso
    return {"sev": "crit", "kind": "kernel_code_denied", "target": target,
            "detail": tr("the kernel refused {who} loading a kernel for kexec from {place} with a window that is not its "
                         "own", who=who, place=place) if e.get("window") in ("other", "none") else
            tr("the kernel refused {who} loading a kernel for kexec from {place} without an open window",
               who=who, place=place),
            "why": tr("kexec swaps the running kernel for another one without going through the firmware. If you "
                      "want to restart that way:  arx protect modules unlock --minutes 10  and then systemctl kexec; "
                      "a normal reboot needs nothing") + _not_its_window(e),
            "fp_key": f"kernel_code_denied|kexec|{key}|{e.get('window') or 'no window'}"}


def manager_intact(path: str) -> bool:
    """¿Ese programa de systemd es el que instaló su paquete? Cambiado, o de ningún paquete: no. Si el gestor de paquetes
    no contesta (una actualización en marcha), basta con lo que ya comprobó el gate: un fichero de root en su sitio."""
    from arx.modules import procid
    return procid.package_state(path) not in ("modified", "foreign")


def unit_main(e: dict) -> bool:
    """¿Es ese proceso (el que nació cuando dijo el núcleo, no otro con su pid) el principal de user@<uid>.service, según
    systemd?"""
    from arx.modules import selfprotect
    pid, uid, birth = e.get("pid"), e.get("uid"), e.get("birth")
    if not all(isinstance(x, int) for x in (pid, uid, birth)) or pid <= 1:
        return False
    st = selfprotect._stat(pid)
    return st is not None and abs(st[1] - birth // (10**9 // os.sysconf("SC_CLK_TCK"))) <= 1 \
        and selfprotect._systemd_main(f"user@{uid}.service") == pid


def _asked(e: dict, who: str) -> list[dict] | None:
    """Lo que el gestor de la sesión de una cuenta pregunta al arrancar (_question), negado: el gate lo cuenta
    (session_probes) y aquí solo se dice una clase nueva, una vez con cada versión de systemd. None si no es eso, o si
    pregunta demasiado (PROBES_MAX)."""
    if not e.get("manager") or e.get("decision") != "denied" or e.get("many") or not (e.get("born") or unit_main(e)) \
            or not manager_intact(str(e["manager"])):
        return None
    new = [t for t in e.get("kinds") or [] if t not in PROBE_TYPES]
    if not new:
        return []
    from arx.modules import pkgdb, provenance, rootcheck
    try:
        version = pkgdb.version_of(provenance.package_of(str(e["manager"])) or "") or "?"
    except Exception as _err:  # noqa: BLE001 - el gestor de paquetes no contesta: se dice sin la versión
        vitals.swallowed("modguard._asked", _err)
        version = "?"
    user = e.get("user") or e.get("loginuid")
    return [{"sev": "info", "kind": "bpf_load",
             "target": {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"), "uid": e.get("uid"),
                        "user": e.get("user"), "loginuid": e.get("loginuid"), "prog_type": name, "insns": e.get("insns")},
             "detail": tr("{who}, the session manager of {user}, asked the kernel about a class of BPF program it had not "
                          "been seen asking about ({type}); it was refused and nothing was loaded", who=who, user=user,
                          type=name),
             "why": tr("systemd asks which classes exist when a session starts, with a program that does nothing. A new "
                       "version of systemd may ask about more (this one: {version})", version=version),
             "fp_key": f"bpf_load|asked|{name}|{version}"}
            for name in (rootcheck.BPF_PROG_TYPES.get(t, str(t)) for t in new)]


def _bpf_load_finding(e: dict, who: str) -> dict | None:
    """0.1.2 (H11): una carga de programa BPF. Lo que hace el programa (sus helpers) lo mira el guardián al momento
    (`kcover.inspect_bpf_soon`); aquí, solo desde dónde se cargó."""
    try:
        from arx.modules import kcover
        kcover.inspect_bpf_soon()
    except Exception:  # noqa: BLE001
        pass
    from arx.modules import rootcheck
    d = e.get("decision")
    kind = rootcheck.BPF_PROG_TYPES.get(int(e.get("prog_type") or 0), str(e.get("prog_type")))
    user = e.get("user") or e.get("loginuid")
    target = {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"), "uid": e.get("uid"),
              "user": e.get("user"), "loginuid": e.get("loginuid"), "prog_type": kind, "insns": e.get("insns"),
              "session": e.get("class") or ("nonadmin" if d in ("denied", "observed") else None)}
    if d == "denied":
        return {"sev": "crit", "kind": "bpf_load", "target": target,
                "detail": tr("the kernel refused {who} loading a BPF program ({type}, {n} instructions) from a session "
                             "of {user}, who does not administer", who=who, type=kind, n=e.get("insns"), user=user),
                "why": tr("an eBPF program runs inside the kernel: from a session of an account that does not "
                          "administer it is a rootkit being installed with a root that was not given"),
                "fp_key": f"bpf_load|denied|{e.get('exe') or e.get('comm')}|{user}"}
    if e.get("would") or d == "locked" and e.get("class") == "unit":
        from arx.modules import knownunits
        return knownunits.finding(e, "bpf_load", who, tr("loading a BPF program that can read the kernel's memory ({type})",
                                                         type=kind), target)
    if d == "locked":   # 0.1.2: con la autoprotección puesta, lo que lee la memoria del núcleo pide la ventana
        lists = kind == "tracing" and os.path.basename(str(e.get("exe") or "")) == "bpftool"
        return {"sev": "info" if lists else "med", "kind": "bpf_load", "target": target,
                "detail": tr("{who} asked to load a BPF program that can read the kernel's memory ({type}) from a session of "
                             "{user}: with self-protection on that needs a window, and there was none", who=who, type=kind,
                             user=user),
                "why": tr("bpftool loads it to name the process that holds each program; what it lists does not depend on it") if lists else
                kmem_why(),
                "fp_key": f"bpf_load|locked|{e.get('exe') or e.get('comm')}|{user}"}
    if d == "observed":
        return {"sev": "high", "kind": "bpf_load", "target": target,
                "detail": tr("{who} loaded a BPF program ({type}, {n} instructions) from a session of {user}, who does "
                             "not administer (the module guard only watches here)", who=who, type=kind,
                             n=e.get("insns"), user=user),
                "why": tr("an eBPF program runs inside the kernel: from a session of an account that does not "
                          "administer it is a rootkit being installed with a root that was not given"),
                "fp_key": f"bpf_load|observed|{e.get('exe') or e.get('comm')}|{user}"}
    if d == "unknown":   # una sesión que no se pudo comprobar: solo se apunta (revisión 0.1.2, bloque 3)
        return {"sev": "low", "kind": "bpf_load", "target": {**target, "session": "unknown"},
                "detail": tr("{who} loaded a BPF program ({type}, {n} instructions) from a session Arx could not "
                             "classify yet", who=who, type=kind, n=e.get("insns")),
                "fp_key": f"bpf_load|unknown|{e.get('exe') or e.get('comm')}|{user}"}
    if d == "window":
        return {"sev": "info", "kind": "bpf_load", "target": target,
                "detail": tr("{who} loaded a BPF program inside the window you opened with your word", who=who),
                "fp_key": f"bpf_load|window|{e.get('pid')}|{int(float(e.get('at') or 0))}"}
    return None   # un servicio o una sesión de administración: lo que hace el programa lo mira el guardián


def kmem_why() -> str:
    """Por qué leer la memoria del núcleo pide la ventana, y la orden para abrirla."""
    return tr("the kernel's memory holds the secrets of everything that runs, Arx's included, so with self-protection on no "
              "session reads it without your word. If it was you, open the window from that session and repeat it:  sudo arx "
              "protect modules unlock --minutes 10")


KERNEL_REJECTED = re.compile(r"Loading of (?:unsigned module|module with unavailable key) is rejected")


def signed_findings(cfg: dict | None, state: dict) -> list[dict]:
    """El estado de «solo firmados», cuando cambia o no se puede (una vez al día)."""
    day = time.strftime("%Y-%m-%d", time.gmtime())
    if state.get("changed"):
        return [{"sev": "info", "kind": "modules_signed",
                 "detail": tr("only signed kernel modules load from now on (the distribution's: Docker, iptables and "
                              "disks keep working); a module built at home, every rootkit, is refused"),
                 "fp_key": f"modules_signed|on|{day}"}]
    if state.get("state") == "off" and settings(cfg)["signed_only"] == "auto" and state.get("blockers"):
        return [{"sev": "low", "kind": "modules_signed",
                 "detail": tr("Arx did not switch on «only signed kernel modules»: {why}", why=state.get("why")),
                 "why": tr("those would stop loading; sign them with your key (MOK) and Arx switches it on, or set "
                           "modules.signed_only: on"),
                 "fp_key": f"modules_signed|blocked|{day}"}]
    return []


def kernel_rejections(lines) -> list[dict]:
    """Las líneas del kernel que dicen que rechazó un módulo (sin firma o con una llave que no conoce)."""
    out = []
    for line in lines:
        if KERNEL_REJECTED.search(line):
            out.append({"sev": "crit", "kind": "kernel_code_denied",
                        "detail": tr("the kernel refused a kernel module without a valid signature: {line}",
                                     line=line.strip()[:160]),
                        "why": tr("every kernel rootkit is a module built outside the distribution; the module "
                                  "guard's record says who tried"),
                        "fp_key": f"kernel_code_denied|kmsg|{int(time.time()) // 600}"})
    return out


class KmsgTail:
    """Lo nuevo del registro del kernel (/dev/kmsg, con su propio cursor: no le quita nada a nadie)."""

    def __init__(self, path: str = "/dev/kmsg"):
        self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
        os.lseek(self.fd, 0, os.SEEK_END)

    def read(self, limit: int = 2000) -> list[str]:
        import errno
        out = []
        while len(out) < limit:
            try:
                rec = os.read(self.fd, 8192)
            except BlockingIOError:
                break
            except OSError as e:
                if e.errno == errno.EPIPE:      # el anillo dio la vuelta: se sigue por lo que queda
                    continue
                break
            if not rec:
                break
            out.append(rec.decode("utf-8", "replace").partition(";")[2].strip())
        return out


_tick: dict = {"at": None, "state": None, "kmsg": None}
SIGNED_EVERY_S = 3600


def sweep(cfg: dict | None, now: float | None = None) -> list[dict]:
    """En cada barrido del guardián: «solo firmados» (cada hora, o en cuanto se ve apagado si debía estar puesto) y los
    rechazos que anotó el kernel."""
    now = time.monotonic() if now is None else now
    out = []
    st = _tick["state"] or {}
    due = _tick["at"] is None or now - _tick["at"] >= SIGNED_EVERY_S or (st.get("state") == "on" and
                                                                         not sig_enforced())
    if due:
        _tick["at"] = now
        st = apply_signed(cfg)
        _tick["state"] = st
        out += signed_findings(cfg, st)
    if _tick["kmsg"] is None:
        try:
            _tick["kmsg"] = KmsgTail()
        except OSError:
            _tick["kmsg"] = False
    if _tick["kmsg"]:
        out += kernel_rejections(_tick["kmsg"].read())
    from arx.modules import kdoors
    return out + kdoors.sweep()


def status(cfg: dict | None) -> dict:
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    return {"signed": sig_enforced(), "settings": settings(cfg), "guard": st.get("modguard"),
            "guard_why": st.get("modguard_why"), "window": st.get("mod_unlocked_until") or 0,
            "enforce": st.get("modguard_enforce"), "ids_guarded": st.get("modguard_bpf_hook"),
            "kexec": st.get("modguard_kexec"), "kdump": st.get("modguard_kdump"), "requests": st.get("modguard_requests"),
            "requests_why": st.get("modguard_requests_why"), "memlock": st.get("memlock"),
            "binds": st.get("bindtrace"), "binds_why": st.get("bindtrace_why"),
            "dns": st.get("dnsasked"), "dns_why": st.get("dnsasked_why"),
            "dns_over": st.get("dnsasked_over"),
            "kcover": st.get("kcover"), "kcover_why": st.get("kcover_why"),
            "kept": st.get("kept"), "kcover_modes": st.get("kcover_modes") or {}, "kcover_enforcing": st.get("kcover_enforcing") or []}


def state_path():
    return config.state_dir() / "modguard.json"
