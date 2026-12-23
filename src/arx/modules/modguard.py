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
     Con la autoprotección puesta, un kernel para kexec pide esa ventana a todos, también a un servicio (0.1.2): lo
     único que pasa sin ella es el kernel de volcado (kdump) que carga un servicio al arrancar, si aún no hay ninguno.
     Un tercer programa, en `kernel_module_request`, solo apunta: qué módulo se pidió al abrir una familia de red o un
     protocolo, y quién lo pidió (kdoors lo convierte en aviso si aquí no se había cargado nunca).
  3. **Los programas de Arx no se sueltan:** un tercero en el gancho `bpf` niega a todo lo que no es Arx pedir un
     descriptor de sus programas, mapas o enlaces por su id (lo que haría falta para soltarlos o vaciar sus mapas).

Medido antes de escribirlo: Ubuntu 24.04 (6.8, kmod 31) y Debian 13 (6.12, kmod 34) cargan con
finit_module(MODULE_INIT_COMPRESSED_FILE); Rocky 9 (5.14, kmod 28) descomprime en espacio de usuario e init_module.
Los tres: CONFIG_MODULE_SIG=y, sig_enforce=N y escribible, ningún módulo cargado sin firma válida.
"""
from __future__ import annotations

import glob
import lzma
import os
import re
import struct
import subprocess
import time

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import bpflsm as b

SIG_PARAM = "/sys/module/module/parameters/sig_enforce"
SIG_MAGIC = b"~Module signature appended~\n"
THIRD_PARTY_DIRS = ("updates", "extra", "misc", "dkms", "weak-updates")
READING_MODULE, READING_KEXEC_IMAGE, READING_KEXEC_INITRAMFS = 2, 3, 4
READING_MODULE_COMPRESSED = 7   # Linux 7: un .ko.xz o .ko.zst que descomprime el propio núcleo se lee con su clase
KIND_MODULE, KIND_KEXEC, KIND_KDUMP = 1, 2, 3   # el 3, un kernel de volcado (se carga con KEXEC_ON_CRASH)
KIND_NAME = {KIND_MODULE: "module", KIND_KEXEC: "kexec", KIND_KDUMP: "kdump"}
HOOKS = {"read": "bpf_lsm_kernel_read_file", "load": "bpf_lsm_kernel_load_data", "bpf": "bpf_lsm_bpf",
         "request": "bpf_lsm_kernel_module_request"}
BPF_PROG_GET_FD_BY_ID, BPF_MAP_GET_FD_BY_ID, BPF_LINK_GET_FD_BY_ID = 13, 14, 30
OBJ_PROG, OBJ_MAP, OBJ_LINK = 1, 2, 3
BPF_MAP_TYPE_LRU_HASH = 9
HELPER_CURRENT_TASK_BTF = 158
HELPER_PROBE_READ_KERNEL_STR = 115
DECIDED = {0: "allowed", 1: "denied", 2: "observed", 3: "window"}
MAX_LOG = 1024
MAX_IDS = 512
LOG_VALUE = 56          # n, kind|via<<8, decision, uid_gid, cgroup de 2º nivel (user-UID.slice), comm[16]
STATE_VALUE = 40        # ventana (hasta), enforce, cgroup de user.slice, banderas, kdump del arranque (hasta)
UNLOCK_MAX_MIN = 60
# 0.1.2: kdump carga su kernel al arrancar, y rehacer su initramfs la primera vez lleva minutos
KDUMP_BOOT_S = 900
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
        for dirpath, _dirs, names in os.walk(os.path.join(base, d)):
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
        with open(path, "w") as f:
            f.write("1")
    except OSError as e:
        return {"state": "off", "why": f"{type(e).__name__}: {e}", "changed": False}
    return {"state": "on" if sig_enforced(path) else "off", "why": None, "changed": True}


# ── los programas del núcleo ──────────────────────────────────────────────────
def offsets(btf: b.BTF) -> dict | None:
    from arx.modules import kbrake
    out = {"hooks": {}, "arg": {}, "loginuid": btf.member("task_struct", "loginuid")}
    for hook, func in HOOKS.items():
        tid = btf.find(btf.KIND_FUNC, func)
        params = kbrake.func_params(btf, func) or []
        want = {"read": "id", "load": "id", "bpf": "cmd", "request": "kmod_name"}[hook]
        if tid is None or want not in params or (hook == "bpf" and "attr" not in params):
            continue
        out["hooks"][hook] = tid
        out["arg"][hook] = params.index(want)
        if hook == "bpf":
            out["arg"]["attr"] = params.index("attr")
    out["kexec"] = kexec_regs(btf)
    return out if {"read", "load"} <= set(out["hooks"]) else None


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
    (kexec_load sin segmentos) no mete código en el kernel: «allow», como con kexec_file_load, que no pasa por aquí."""
    k = off.get("kexec")
    if k is None:
        return []
    return [b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "ktyped"),
            b.mov_reg(1, 0), b.call(HELPER_TASK_PT_REGS), ("jeq_imm", 0, 0, "ktyped"),
            (b.ldx_w if k["nr_size"] == 4 else b.ldx_dw)(2, 0, k["nr"]),
            ("jeq_imm", 2, k["file_nr"], "kfile"), ("jne_imm", 2, k["load_nr"], "ktyped"),
            b.ldx_dw(3, 0, k["load_segs"]), ("jeq_imm", 3, 0, "allow"),
            b.ldx_dw(3, 0, k["load_flags"]), b.and_imm(3, KEXEC_ON_CRASH), ("jeq_imm", 3, 0, "ktyped"),
            b.mov_imm(9, KIND_KDUMP), ("ja", "ktyped"),
            "kfile",
            b.ldx_dw(3, 0, k["file_flags"]), b.and_imm(3, KEXEC_FILE_ON_CRASH), ("jeq_imm", 3, 0, "ktyped"),
            b.mov_imm(9, KIND_KDUMP),
            "ktyped"]


def _kexec_branch(off: dict, lu: int | None) -> list:
    """0.1.2: un kernel para kexec con la autoprotección puesta (BPF_F_KEXEC en el estado). Lo mismo para todos (una
    sesión, un servicio, una unidad de systemd-run, un contenedor): negado sin la ventana de una cuenta. Pasa sin ella el
    kernel de volcado que un servicio carga al arrancar mientras no haya otro ([r7+32]: hasta cuándo; 0, ya no). Donde
    no se puede leer cuál es (_kexec_kind), vale lo del estado. Sigue en «record» con r6 = la decisión."""
    k = off.get("kexec")
    boot = [] if lu is None else [                                # el de volcado, al arrancar y de un servicio
        *([("jne_imm", 9, KIND_KDUMP, "kdeny")] if k is not None else []),
        b.call(b.HELPER_KTIME), b.ldx_dw(3, 7, 32), ("jgt_reg", 3, 0, "kboot"), ("ja", "kdeny"),
        "kboot",
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "kdeny"),
        b.ldx_w(2, 0, lu), b.add_imm(2, 1), kbrake_lsh(2, 32), b.rsh_imm(2, 32), ("jne_imm", 2, 0, "kdeny"),
        b.mov_imm(1, 1), b.call(b.HELPER_ANCESTOR_CGROUP), b.ldx_dw(3, 7, 16), ("jeq_reg", 0, 3, "kdeny"),
        b.mov_imm(6, 0), ("ja", "record")]
    return ["kexec",
            b.call(b.HELPER_KTIME), b.ldx_dw(3, 7, 0),
            b.mov_imm(6, 3), ("jgt_reg", 3, 0, "record"),        # dentro de la ventana de tu palabra
            *boot,
            "kdeny", b.mov_imm(6, 1), ("ja", "record")]


def load_program(hook: str, off: dict, state_fd: int, log_fd: int) -> bytes:
    """r6 = decisión, r7 = estado, r8 = cómo (1 fichero, 2 memoria), r9 = qué (1 módulo, 2 kexec, 3 kexec de volcado).
    De una sesión es quien está en user.slice o quien nació de un inicio de sesión (loginuid puesto: lo hereda todo lo
    que sale de él aunque se mueva de cgroup, cron y at incluidos); un servicio que arranca systemd y lo que pide el
    propio kernel no lo tienen. Se anota todo salvo lo que pide el kernel (sin cgroup de servicio ni sesión). Un kernel
    para kexec, con BPF_F_KEXEC en el estado, va por su rama (_kexec_branch)."""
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
    head = [b.ldx_dw(2, 1, arg),
            b.mov_imm(9, KIND_MODULE), ("jeq_imm", 2, READING_MODULE, "kind"),
            ("jeq_imm", 2, READING_MODULE_COMPRESSED, "kind"),
            b.mov_imm(9, KIND_KEXEC), ("jeq_imm", 2, READING_KEXEC_IMAGE, "kind"),
            ("jeq_imm", 2, READING_KEXEC_INITRAMFS, "kind"),
            ("ja", "allow"),
            "kind",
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
            *by_login("record"),                                 # un servicio: se permite, y se anota
            # en el cgroup raíz: lo que pide el kernel (sin loginuid); una shell movida ahí desde una sesión, no
            # (revisión de seguridad de rc10: `echo $$ > /sys/fs/cgroup/cgroup.procs` lo esquivaba sin dejar rastro)
            "rootcg",
            *by_login("allow"),
            "session",
            b.mov_imm(6, 2),
            b.ldx_dw(2, 7, 8),
            ("jeq_imm", 2, 0, "record"),                         # solo observar
            b.call(b.HELPER_KTIME), b.ldx_dw(3, 7, 0),
            b.mov_imm(6, 3),
            ("jgt_reg", 3, 0, "record"),                         # dentro de la ventana de tu palabra
            b.mov_imm(6, 1),                                     # negado
            ("ja", "record"),
            *_kexec_branch(off, lu),
            "record",
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -8),
            b.ld_map_fd(1, log_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
            b.mov_imm(1, 1),
            ("jeq_imm", 0, 0, "fresh"),
            b.ldx_dw(1, 0, 0), b.add_imm(1, 1),
            "fresh",
            b.stx_dw(10, 1, -72),
            b.mov_reg(2, 8), kbrake_lsh(2, 8), b.mov_reg(3, 9), add_reg(2, 3), b.stx_dw(10, 2, -64),
            b.stx_dw(10, 6, -56),
            b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, -48),
            b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, -40),   # la sesión, o la unidad
            b.mov_reg(1, 10), b.add_imm(1, -32), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
            b.ld_map_fd(1, log_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.mov_reg(3, 10), b.add_imm(3, -72), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            ("jne_imm", 6, 1, "allow"),
            b.mov_imm(0, -b.EPERM),
            b.exit_(),
            "allow",
            b.mov_imm(0, 0),
            b.exit_()]
    return b.assemble(head)


# 0.1.2 · cobertura-kernel (H11, revisión 0.1.2, anexo 06): el mismo gancho `bpf` apunta cada BPF_PROG_LOAD (quién,
# desde qué sesión, qué tipo y cuántas instrucciones) y niega la carga desde la sesión de quien no administra (loginuid
# fuera de los administradores, sin la ventana de tu palabra): un rootkit eBPF entra así, por un root conseguido en
# una sesión que no administra. Los servicios (systemd, Docker, Falco, Cilium) y las sesiones de administración
# (bpftrace) se apuntan sin negar; lo que el programa hace (sus helpers) lo mira el guardián en cuanto lo ve
# (rootcheck.check_bpf: necesita /proc/kallsyms con direcciones, que el gate no tiene).
BPF_PROG_LOAD = 5
LOADS_VALUE = 72         # n, ktime, uid_gid, loginuid, cgroup de 2º nivel, tipo|instrucciones<<32, decisión, comm[16]
LOAD_DECIDED = {0: "allowed", 1: "denied", 2: "observed", 3: "window", 4: "admin", 5: "unknown"}
BPF_F_ENFORCE, BPF_F_KEXEC = 2, 4      # del estado: las cargas de BPF se niegan; kexec, con ventana para todos
LV = -216                # el valor del registro de una carga, en la pila: [LV, LV+72) (debajo de lo de kguard.classify)


def _load_branch(off: dict, state_fd: int, maps: dict | None, loads_fd: int, seq_fd: int) -> list:
    """La rama de BPF_PROG_LOAD (r6 = ctx). Termina en «allow» o niega."""
    lu = off.get("loginuid")
    out = ["load", *[b.st_dw(10, LV + i, 0) for i in range(0, LOADS_VALUE, 8)], b.st_dw(10, -16, 0),
           b.st_dw(10, -8, 0),
           b.ldx_dw(3, 6, 8 * off["arg"]["attr"]), ("jeq_imm", 3, 0, "allow"),
           b.ldx_w(4, 3, 0), b.ldx_w(5, 3, 4), kbrake_lsh(5, 32), add_reg(4, 5),     # tipo | instrucciones << 32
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
            b.mov_imm(7, 0)]
    if lu is not None and maps is not None:
        # revisión 0.1.2 (bloque 3): la misma clase que kguard. Se niega solo a quien se COMPROBÓ que no administra (o a
        # un proceso que escaló sin razón), con la política en «enforce» y fuera de la ventana de una cuenta
        from arx.modules import kguard
        out += kguard.classify(maps, LV + 24) + [
            b.mov_imm(7, 0), ("jeq_imm", 9, kguard.CLS_SERVICE, "lrec"),
            b.mov_imm(7, 4), ("jeq_imm", 9, kguard.CLS_ADMIN, "lrec"),
            b.mov_imm(7, 5), ("jeq_imm", 9, kguard.CLS_UNKNOWN, "lrec"),
            b.mov_imm(7, 2),                                         # quien no administra
            b.st_w(10, -16, 0),
            b.ld_map_fd(1, state_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "lrec"),
            b.mov_reg(8, 0),
            b.ldx_dw(2, 8, 24), b.and_imm(2, BPF_F_ENFORCE), ("jeq_imm", 2, 0, "lrec"),
            b.call(b.HELPER_KTIME), b.ldx_dw(3, 8, 0),
            b.mov_imm(7, 3), ("jgt_reg", 3, 0, "lrec"),              # dentro de la ventana de tu palabra
            b.mov_imm(7, 1)]                                         # negado
    out += ["lrec",
            b.stx_dw(10, 7, LV + 48),
            b.ld_map_fd(1, loads_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
            b.mov_imm(1, 1), ("jeq_imm", 0, 0, "lfresh"),
            b.ldx_dw(1, 0, 0), b.add_imm(1, 1),
            "lfresh",
            b.stx_dw(10, 1, LV),
            b.ld_map_fd(1, loads_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.mov_reg(3, 10), b.add_imm(3, LV), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            b.st_w(10, -16, 0),
            b.ld_map_fd(1, seq_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "lseq"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
            "lseq",
            ("jne_imm", 7, 1, "allow"),
            ("ja", "deny")]
    return out


def _hold_branch(ids_fd: int, procs_fd: int, hold_fd: int) -> list:
    """0.1.2 (gatepin, revisión Z2): mientras Arx crea sus objetos BPF, la clave (clase, 0) en `ids` cubre a todos los
    de esa clase: pedir uno por su id, solo Arx (un mapa recién creado tiene id antes de que Arx lo apunte). Lo negado
    así se apunta en `hold` con el id pedido: Arx lo da por intento solo si el id era suyo (hold_attempts). [r10-16] es
    la clase; [r10-12], el id pedido."""
    return [
        b.ldx_w(9, 10, -12),
        b.st_w(10, -12, 0),
        b.ld_map_fd(1, ids_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -8),
        b.ld_map_fd(1, procs_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "allow"),                              # Arx
        b.stx_w(10, 9, -24), b.st_w(10, -20, 1),
        b.ld_map_fd(1, hold_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.mov_reg(3, 10), b.add_imm(3, -24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        ("ja", "deny"),
    ]


def bpf_program(off: dict, ids_fd: int, procs_fd: int, denied_fd: int, state_fd: int | None = None,
                maps: dict | None = None, loads_fd: int | None = None, seq_fd: int | None = None,
                hold_fd: int | None = None) -> bytes:
    """Pedir por su id un descriptor de un programa, mapa o enlace de Arx: solo Arx. Con los mapas de cargas (0.1.2),
    también cada BPF_PROG_LOAD (`_load_branch`). Con `hold_fd`, también lo que Arx está creando (_hold_branch)."""
    loads = None not in (state_fd, maps, loads_fd, seq_fd)
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(2, 6, 8 * off["arg"]["bpf"]),
        *([("jeq_imm", 2, BPF_PROG_LOAD, "load")] if loads else []),
        ("jeq_imm", 2, BPF_PROG_GET_FD_BY_ID, "byid"),
        ("jeq_imm", 2, BPF_MAP_GET_FD_BY_ID, "byid"),
        ("jeq_imm", 2, BPF_LINK_GET_FD_BY_ID, "byid"),
        ("ja", "allow"),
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
        b.stx_w(10, 3, -12),
        b.ld_map_fd(1, ids_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
        *([("jne_imm", 0, 0, "arxobj"), *_hold_branch(ids_fd, procs_fd, hold_fd), "arxobj"] if hold_fd is not None
          else [("jeq_imm", 0, 0, "allow")]),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -8),
        b.ld_map_fd(1, procs_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "allow"),                              # Arx
        b.ld_map_fd(1, denied_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "first"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        ("ja", "deny"),
        "first",
        b.st_dw(10, -24, 1),
        b.ld_map_fd(1, denied_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.mov_reg(3, 10), b.add_imm(3, -24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        *([("ja", "deny"), *_load_branch(off, state_fd, maps, loads_fd, seq_fd)] if loads else []),
        "deny",
        b.mov_imm(0, -b.EPERM),
        b.exit_(),
        "allow",
        b.mov_imm(0, 0),
        b.exit_()])


# 0.1.2 (kdoors): un programa pide una familia de red, un protocolo o un algoritmo que no está, y el núcleo busca su
# módulo por el alias (net-pf-21, algif-…). El que lo carga es modprobe, lanzado por el núcleo: aquí se apunta quién lo
# pidió. Nunca niega. No se apuntan los formatos de ejecutable (binfmt-*: cada fichero sin cabecera conocida que alguien
# intenta ejecutar) ni, de root, los nombres de interfaz (netdev-*: cada consulta a una que no existe).
REQ_KEY, REQ_NAME = 32, 56      # clave: tgid y el principio del alias; el alias entero (MODULE_NAME_LEN)
REQ_VALUE = 40 + 16 + REQ_NAME  # n, ktime, uid_gid, loginuid, cgroup de 2º nivel, comm[16], alias[56]
MAX_REQ = 512
REQ_AGAIN_S, REQ_BATCH, MAX_ASKED = 3600.0, 32, 4096
MODPROBE_D = "/etc/modprobe.d"
# los alias que no escribe quien pregunta: una familia de red, uno de sus protocolos o una clase de AF_ALG
PROTO_ALIAS = re.compile(r"net-pf-\d+(-proto-\d+(-type-\d+)?)?$|algif-(aead|hash|rng|skcipher)$|can-proto-\d+$|"
                         r"xfrm-type-\d+-\d+$")
_BINF, _NETD = struct.unpack("<II", b"binfnetd")


def request_program(off: dict, reqs_fd: int, seq_fd: int) -> bytes:
    """Apunta en `reqs` cada petición de módulo (kernel_module_request) y suma uno al contador que mira el gate."""
    lu, rv, rk = off.get("loginuid"), -(REQ_VALUE + REQ_KEY), -REQ_KEY      # el valor, debajo de la clave
    name = rv + 56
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
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, rv + 8),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, rv + 32),
        b.mov_reg(1, 10), b.add_imm(1, rv + 40), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, rk),
        *[x for i in range(0, REQ_KEY - 4, 4) for x in (b.ldx_w(1, 10, name + i), b.stx_w(10, 1, rk + 4 + i))],
        b.ld_map_fd(1, reqs_fd), b.mov_reg(2, 10), b.add_imm(2, rk), b.call(b.HELPER_MAP_LOOKUP),
        b.mov_imm(1, 1), ("jeq_imm", 0, 0, "fresh"),
        b.ldx_dw(1, 0, 0), b.add_imm(1, 1),
        "fresh",
        b.stx_dw(10, 1, rv),
        b.ld_map_fd(1, reqs_fd), b.mov_reg(2, 10), b.add_imm(2, rk),
        b.mov_reg(3, 10), b.add_imm(3, rv), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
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
STATE_EVERY_S = 30.0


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


class ModGuard:
    """En arx-gate: los programas y sus mapas. Construirlo puede lanzar BpfError (sin LSM bpf, sin BTF)."""

    def __init__(self, btf_path: str = b.BTF_PATH, maps=None, provisional=None):
        """`provisional` (revisión gatepin, L7): los procesos de Arx de ahora. El guardián de módulos provisional nace
        con «ids» (la clave (mapa, 0): no da ningún mapa por id a quien no es Arx) y «procs» ya llenos, solo de lectura
        para los programas, congelados (BPF_MAP_FREEZE: ni con un descriptor anterior se cambian por llamada) y releídos:
        si tienen algo que Arx no puso, no vale (BpfError). Después no se cambian: se cierra cuando ya está el de
        verdad."""
        with open(btf_path, "rb") as f:
            self.off = offsets(b.BTF(f.read()))
        if self.off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks the hooks the module guard needs"))
        self.maps = maps            # 0.1.2: los mapas de sesión de kguard (quién administra), compartidos
        self.fds: list[int] = []
        self.links: list[int] = []
        self.frozen = provisional is not None
        try:
            if self.frozen:
                ro = b.BPF_F_RDONLY_PROG
                self.ids_fd = self._map(8, 4, MAX_IDS, b"arx_mod_ids", flags=ro)
                self.procs_fd = self._map(4, 4, MAX_IDS, b"arx_mod_procs", flags=ro)
                want_procs = {struct.pack("<I", int(p)) for p in list(provisional)[:MAX_IDS]}
                want_ids = {struct.pack("<II", OBJ_MAP, 0)}
                for k in want_procs:
                    b.map_update(self.procs_fd, k, struct.pack("<I", 1))
                for k in want_ids:
                    b.map_update(self.ids_fd, k, struct.pack("<I", 1))
                b.map_freeze(self.ids_fd)
                b.map_freeze(self.procs_fd)
                if set(b.map_items(self.ids_fd, 8, 4, MAX_IDS)) != want_ids or \
                        set(b.map_items(self.procs_fd, 4, 4, MAX_IDS)) != want_procs:
                    raise b.BpfError(0, "provisional module guard changed before it was frozen")
                self.procs, self.ids = {int(p) for p in list(provisional)[:MAX_IDS]}, {(OBJ_MAP, 0)}
            self.state_fd = self._map(4, STATE_VALUE, 1, b"arx_mod_state", b.BPF_MAP_TYPE_ARRAY)
            # LRU: nunca se llena (señal perdida); además se vacía al leerlo
            self.log_fd = self._map(4, LOG_VALUE, MAX_LOG, b"arx_mod_log", BPF_MAP_TYPE_LRU_HASH)
            if not self.frozen:
                self.ids_fd = self._map(8, 4, MAX_IDS, b"arx_mod_ids")
                self.procs_fd = self._map(4, 4, MAX_IDS, b"arx_mod_procs")
            self.denied_fd = self._map(4, 8, MAX_LOG, b"arx_mod_denied")
            # 0.1.2 (H11): las cargas de programas BPF, quién administra y un contador que el gate mira a menudo
            self.loads_fd = self._map(4, LOADS_VALUE, MAX_LOG, b"arx_mod_loads", BPF_MAP_TYPE_LRU_HASH)
            self.seq_fd = self._map(4, 8, 1, b"arx_mod_seq", b.BPF_MAP_TYPE_ARRAY)
            # 0.1.2 (Z2): lo negado mientras Arx creaba sus objetos (tgid → id pedido, veces)
            self.hold_fd = self._map(4, 8, MAX_LOG, b"arx_mod_hold", BPF_MAP_TYPE_LRU_HASH)
            for hook in ("read", "load"):
                try:
                    fd, _log = b.prog_load(load_program(hook, self.off, self.state_fd, self.log_fd),
                                           self.off["hooks"][hook], f"arx_mod_{hook}".encode())
                except b.BpfError:   # un núcleo que no deja leer los registros desde aquí: sin distinguir kdump
                    if self.off.get("kexec") is None:
                        raise
                    self.off["kexec"] = None
                    fd, _log = b.prog_load(load_program(hook, self.off, self.state_fd, self.log_fd),
                                           self.off["hooks"][hook], f"arx_mod_{hook}".encode())
                self.fds.append(fd)
                self.links.append(b.attach(fd))
            self.bpf_hook = "bpf" in self.off["hooks"]
            self.bpf_loads = False
            if self.bpf_hook:
                try:
                    if self.maps is None:
                        raise b.BpfError(0, "sin mapas de sesión")
                    fd, _log = b.prog_load(bpf_program(self.off, self.ids_fd, self.procs_fd, self.denied_fd,
                                                       self.state_fd, self.maps.fds_dict(), self.loads_fd,
                                                       self.seq_fd, self.hold_fd),
                                           self.off["hooks"]["bpf"], b"arx_mod_bpf")
                    self.bpf_loads = True
                except b.BpfError:   # sin lo de las cargas (un núcleo sin bpf_get_current_task_btf): lo de siempre
                    fd, _log = b.prog_load(bpf_program(self.off, self.ids_fd, self.procs_fd, self.denied_fd,
                                                       hold_fd=self.hold_fd),
                                           self.off["hooks"]["bpf"], b"arx_mod_bpf")
                self.fds.append(fd)
                self.links.append(b.attach(fd))
            self.requests_why: str | None = None
            self.requests_on = False
            if "request" in self.off["hooks"] and not self.frozen:
                try:   # 0.1.2 (kdoors): quién pide cada módulo; solo apunta, y sin ello lo demás sigue
                    self.reqs_fd = self._map(REQ_KEY, REQ_VALUE, MAX_REQ, b"arx_mod_reqs", BPF_MAP_TYPE_LRU_HASH)
                    fd, _log = b.prog_load(request_program(self.off, self.reqs_fd, self.seq_fd),
                                           self.off["hooks"]["request"], b"arx_mod_request")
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
            self.procs: set[int] = set()
            self.ids: set = set()
        self.bpf_flags = 0
        self.last_seq = 0

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH, flags: int = 0) -> int:
        fd = b.map_create(k, v, n, name, kind, flags=flags)
        self.fds.append(fd)
        return fd

    def own_fds(self) -> list[int]:
        return list(self.fds)

    def set(self, enforce: bool, user_cg: int | None, unlock_until_ns: int | None = None,
            now: float | None = None, kexec: bool = False, kdump_until_ns: int = 0) -> None:
        """`kexec`: un kernel para kexec pide la ventana a todos (con la autoprotección puesta y `enforce`).
        `kdump_until_ns`: hasta cuándo (reloj monótono) pasa el de volcado que carga un servicio (kdump_until)."""
        self.enforce, self.user_cg = bool(enforce), int(user_cg or 0)
        if unlock_until_ns is not None:
            self.unlock_until_ns = max(0, int(unlock_until_ns))
        # sin user.slice conocido (0) nada casa con una sesión
        self.bpf_flags = (BPF_F_ENFORCE | (BPF_F_KEXEC if kexec else 0)) if self.enforce else 0
        value = struct.pack("<QQQQQ", self.unlock_until_ns, int(self.enforce), self.user_cg or 0xFFFFFFFFFFFFFFFF,
                            self.bpf_flags, max(0, int(kdump_until_ns)))
        now = time.monotonic() if now is None else now
        # rc12: el mismo estado no se reescribe en el núcleo cada 2 s; al cambiar, al momento; si no, cada STATE_EVERY_S
        if value == getattr(self, "_state_value", None) and 0 <= now - getattr(self, "_state_at", 0.0) < STATE_EVERY_S:
            return
        b.map_update(self.state_fd, struct.pack("<I", 0), value)
        self._state_value, self._state_at = value, now

    def seq(self) -> int:
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.seq_fd, struct.pack("<I", 0), b"\0" * 8)
        except (b.BpfError, OSError):
            return self.last_seq
        return struct.unpack("<Q", raw[:8])[0] if raw else self.last_seq

    def loads(self) -> list[dict]:
        """0.1.2 (H11): las cargas de programas BPF apuntadas desde la última vez (y fuera del mapa)."""
        out = []
        for k, v in b.map_items(self.loads_fd, 4, LOADS_VALUE, limit=MAX_LOG).items():
            b.map_delete(self.loads_fd, k)
            n, kt, ug, lu, cg, ti, dec = struct.unpack_from("<QQQQQQQ", v)
            out.append({"pid": struct.unpack("<I", k)[0], "n": int(n), "kind": "bpf_load",
                        "class": {1: "nonadmin", 2: "nonadmin", 3: "nonadmin", 4: "admin", 5: "unknown"}.get(
                            int(dec), "service"),
                        "decision": LOAD_DECIDED.get(int(dec), "?"), "uid": int(ug & 0xFFFFFFFF),
                        "loginuid": None if lu == 0xFFFFFFFF else int(lu), "prog_type": int(ti & 0xFFFFFFFF),
                        "insns": int(ti >> 32), "comm": v[56:72].split(b"\0", 1)[0].decode("utf-8", "replace")})
        return out + self.requests()

    def requests(self, now: float | None = None) -> list[dict]:
        """0.1.2 (kdoors): quién pidió qué módulo desde la última vez. La misma cuenta con el mismo alias, una vez cada
        REQ_AGAIN_S (un servicio que pregunta en bucle por algo que no hay); y de una cuenta, REQ_BATCH alias de cada
        vez: los demás van juntos, contados (los alias de cifrado los escribe quien pregunta)."""
        if not self.requests_on:
            return []
        now = time.monotonic() if now is None else now
        try:   # con otras reglas en modprobe.d, la misma petición acaba de otra manera: se vuelve a contar
            under = os.stat(MODPROBE_D).st_mtime_ns
        except OSError:
            under = None
        if under != self.asked_under:
            self.asked, self.asked_under = {}, under
        rows, extra = [], {}
        for k, v in b.map_items(self.reqs_fd, REQ_KEY, REQ_VALUE, limit=MAX_REQ).items():
            b.map_delete(self.reqs_fd, k)
            n, _kt, ug, lu, cg = struct.unpack_from("<QQQQQ", v)
            alias = v[56:56 + REQ_NAME].split(b"\0", 1)[0].decode("ascii", "replace")
            rows.append((not PROTO_ALIAS.match(alias), alias, struct.unpack_from("<I", k)[0], int(n),
                         int(ug & 0xFFFFFFFF), None if lu == 0xFFFFFFFF else int(lu), cg,
                         v[40:56].split(b"\0", 1)[0].decode("utf-8", "replace")))
        self.asked = {k: at for k, at in self.asked.items() if 0 <= now - at < REQ_AGAIN_S}
        out, count = [], {}
        for _late, alias, pid, n, uid, lu, cg, comm in sorted(rows, key=lambda r: r[:3]):   # los protocolos, primero
            if (uid, alias) in self.asked:
                continue
            count[uid] = count.get(uid, 0) + 1
            if count[uid] > REQ_BATCH:
                x = extra.setdefault(uid, {"pid": pid, "n": 0, "loginuid": lu, "comm": comm, "cg": cg})
                x["n"] += 1
                continue
            if len(self.asked) < MAX_ASKED:
                self.asked[(uid, alias)] = now
            out.append({"pid": pid, "n": n, "kind": "module_request", "decision": "observed", "alias": alias,
                        "uid": uid, "loginuid": lu, "session_uid": session_uid(cg), "unit": unit_of(cg), "comm": comm})
        for uid, x in extra.items():
            out.append({"pid": x["pid"], "n": x["n"], "kind": "module_request", "decision": "observed", "alias": None,
                        "uid": uid, "loginuid": x["loginuid"], "session_uid": session_uid(x["cg"]),
                        "unit": unit_of(x["cg"]), "comm": x["comm"]})
        return out

    def protect(self, procs) -> None:
        want = set(list(procs)[:MAX_IDS])
        for p in self.procs - want:
            b.map_delete(self.procs_fd, struct.pack("<I", p))
        for p in want - self.procs:
            b.map_update(self.procs_fd, struct.pack("<I", p), struct.pack("<I", 1))
        self.procs = want

    def protect_ids(self, fds, now: float | None = None) -> None:
        """Los ids de los objetos BPF de Arx, en el mapa que niega pedirlos a cualquier otro. rc12: leer el fdinfo de
        cada descriptor costaba 1,8 ms cada 2 s (31 descriptores). El id de un objeto no cambia mientras su descriptor
        sigue abierto: se relee si cambian los descriptores, si este proceso creó otro objeto BPF (un número
        reutilizado) o cada IDS_REFRESH_S."""
        now = time.monotonic() if now is None else now
        key = (tuple(sorted(fds)), b.created[0])
        if key == getattr(self, "_ids_key", None) and 0 <= now - getattr(self, "_ids_at", 0.0) < IDS_REFRESH_S:
            return
        want = {i for i in (obj_id(fd) for fd in fds) if i}
        want = set(list(want)[:MAX_IDS])
        for cls, i in self.ids - want:
            b.map_delete(self.ids_fd, struct.pack("<II", cls, i))
        for cls, i in want - self.ids:
            b.map_update(self.ids_fd, struct.pack("<II", cls, i), struct.pack("<I", 1))
        self.ids = want
        self._ids_key, self._ids_at = key, now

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
                out.append({"pid": struct.unpack("<I", k)[0], "n": int(n) or 1, "kind": "arx_bpf",
                            "decision": "denied", "uid": None, "comm": None})
        return out

    @property
    def kexec_all(self) -> bool:
        """¿Pide un kernel para kexec la ventana a todos? (lo que hay ahora en el estado que lee el núcleo)"""
        return bool(self.bpf_flags & BPF_F_KEXEC)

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
            out.append({"pid": tgid, "n": int(n), "kind": KIND_NAME.get(int(kv & 0xFF), "module"),
                        "via": "memory" if (kv >> 8) == 2 else "file", "decision": d,
                        "uid": int(ugid & 0xFFFFFFFF), "session_uid": session_uid(slice_id),
                        "unit": unit_of(slice_id) if d == "allowed" or (kv & 0xFF) != KIND_MODULE else None,
                        **({"typed": self.off.get("kexec") is not None} if (kv & 0xFF) != KIND_MODULE else {}),
                        "comm": v[40:56].split(b"\0", 1)[0].decode("utf-8", "replace")})
        for k, v in b.map_items(self.denied_fd, 4, 8, limit=MAX_LOG).items():
            tgid, n = struct.unpack("<I", k)[0], struct.unpack("<Q", v)[0]
            new = n - self.seen_denied.get(tgid, 0)
            if new > 0:
                self.seen_denied[tgid] = n
                out.append({"pid": tgid, "n": new, "kind": "arx_bpf", "decision": "denied", "uid": None, "comm": None})
        if self.bpf_loads:
            out += self.loads()
        return out

    def close(self) -> None:
        for fd in reversed(self.fds + [x for x in getattr(self, "links", []) if x not in self.fds]):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds, self.links = [], []


def kdump_until(monotonic: float, paths=KEXEC_SYS, soft_reboot=None) -> int | None:
    """Hasta cuándo (reloj monótono, en ns) puede un servicio cargar el kernel de volcado sin ventana: los primeros
    KDUMP_BOOT_S del arranque, si hay memoria reservada para él (crashkernel=) y aún no hay ninguno cargado. 0: ya no.
    Un soft-reboot vuelve a arrancar los servicios con el mismo núcleo: cuenta desde que empezó; None si systemd no
    dice si lo hubo."""
    loaded, size = (_first_line(p) for p in paths)
    if loaded != "0" or size in (None, "", "0"):
        return 0
    start = 0.0 if monotonic < KDUMP_BOOT_S else (soft_reboot or _soft_reboot_start)()
    if start is None:
        return None
    return int((start + KDUMP_BOOT_S) * 1e9) if monotonic < start + KDUMP_BOOT_S else 0


def _soft_reboot_start() -> float | None:
    """Cuándo empezó el último soft-reboot (reloj monótono, en segundos), según systemd; 0 si no hubo; None si no se
    sabe (no contesta, o es anterior a tenerlos)."""
    from arx import sdbus
    n = sdbus.manager_property("SoftRebootsCount")
    at = sdbus.manager_property("ShutdownStartTimestampMonotonic") if n else 0
    return at / 1e6 if n is not None and isinstance(at, int) else None


def _first_line(path: str) -> str | None:
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            return f.read(64).strip()
    except OSError:
        return None


def user_slice_id() -> int | None:
    return b.cgroup_id("user.slice")


def unit_of(cg_id: int, root: str = b.CGROUP_ROOT) -> str | None:
    """La unidad (system.slice/<unidad>) de un cgroup de segundo nivel; «» si ya no existe (una unidad efímera)."""
    if not cg_id:
        return None
    try:
        for e in os.scandir(os.path.join(root, "system.slice")):
            if e.inode() == cg_id:
                return e.name
    except OSError:
        return None
    return ""


def session_uid(slice_id: int, root: str = b.CGROUP_ROOT) -> int | None:
    """De quién es la sesión: el uid de su user-UID.slice (por el id del cgroup, su inodo)."""
    if not slice_id:
        return None
    try:
        for e in os.scandir(os.path.join(root, "user.slice")):
            m = re.fullmatch(r"user-(\d+)\.slice", e.name)
            if m and e.inode() == slice_id:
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
            f = _bpf_load_finding(e, who)
            if f:
                out.append(f)
            continue
        if e.get("kind") == "module_request":   # 0.1.2: quién hizo cargar qué al pedirlo
            from arx.modules import kdoors
            out += kdoors.findings([e])
            continue
        d = e.get("decision")
        if e.get("kind") in ("kexec", "kdump") and d == "denied":
            out.append(_kexec_finding(e, who))
            continue
        if d == "allowed" and e.get("unit") == "" and _was_kdump(e):
            continue   # el servicio de kdump al arrancar: su cgroup desaparece en cuanto acaba (oneshot)
        what = tr("a crash kernel (kdump)") if e.get("kind") == "kdump" else \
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
        if e.get("kind") == "arx_bpf":
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the kernel stopped {who} when it asked for one of Arx's own BPF programs or maps "
                                     "by its id ({n} time(s))", who=who, n=e.get("n")),
                        "why": tr("nothing outside Arx takes a descriptor of Arx's own programs"),
                        "target": {"pid": e.get("pid"), "exe": e.get("exe")},
                        "fp_key": f"self_tamper|bpf|{e.get('exe')}"})
            continue
        if d == "denied":
            out.append({"sev": "crit", "kind": "kernel_code_denied",
                        "detail": tr("the kernel refused {who} loading {what} from an interactive session without "
                                     "your word", who=who, what=what),
                        "why": tr("loading code into the kernel from a shell is how kernel rootkits are installed; "
                                  "for a legitimate driver: arx protect modules unlock 10m"),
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
        elif d == "allowed" and e.get("kind") == "kexec" and e.get("typed"):   # 0.1.2: no es kdump
            unit = e.get("unit") or tr("a unit that no longer exists")
            out.append({"sev": "high", "kind": "kernel_code_load",
                        "detail": tr("{who} loaded {what} from {unit}", who=who, what=what, unit=unit),
                        "why": tr("kexec swaps the running kernel for another one without going through the firmware; "
                                  "with self-protection on it needs a window:  arx protect on"),
                        "target": {"pid": e.get("pid"), "comm": e.get("comm"), "unit": e.get("unit")},
                        "fp_key": f"kernel_code_unit|kexec|{e.get('comm')}|{e.get('unit')}"})
        elif d == "allowed" and e.get("unit") is not None and (e.get("unit") == "" or
                                                              str(e.get("unit")).startswith("run-")):
            # un servicio que ya no existe o una unidad de systemd-run: aviso propio
            unit = e.get("unit") or tr("a unit that no longer exists")
            out.append({"sev": "high", "kind": "kernel_code_load",
                        "detail": tr("{who} loaded {what} from {unit} (a short-lived unit)", who=who, what=what,
                                     unit=unit),
                        "why": tr("Docker, udev and the kernel load modules from units that stay; a transient one "
                                  "(systemd-run) is unusual"),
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


def _kexec_finding(e: dict, who: str) -> dict:
    """0.1.2: un kernel para kexec sin ventana, de quien sea (una sesión o un servicio): qué se paró y cómo se hace."""
    session = e.get("session_uid") is not None
    place = tr("a session of {user}", user=e.get("user") or e["session_uid"]) if session else \
        e.get("unit") or tr("a unit that no longer exists")
    target = {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"), "uid": e.get("uid"),
              "unit": None if session else e.get("unit"), **({"user": e.get("user")} if session else {})}
    key = f"{e.get('exe') or e.get('comm')}|{e.get('uid') if session else e.get('unit')}"
    if e.get("kind") == "kdump":
        # quien reinicia kdump descarga primero el que había (eso no pasa por ningún gancho): se dice cómo quedó
        now = tr("the one that was loaded is still there") if _first_line(KEXEC_SYS[0]) == "1" else \
            tr("there is none loaded now: if the server panics it will not save a dump")
        return {"sev": "high", "kind": "kernel_code_denied", "target": target,
                "detail": tr("the kernel refused {who} loading a crash kernel (kdump) from {place} without an open "
                             "window; {now}", who=who, place=place, now=now),
                "why": tr("the crash kernel is what runs if the server panics. If it was you, or an update that "
                          "restarted kdump:  arx protect modules unlock --minutes 10  and then systemctl restart kdump "
                          "(kdump-tools on Debian and Ubuntu)"),
                "fp_key": f"kernel_code_denied|kdump|{key}"}
    return {"sev": "crit", "kind": "kernel_code_denied", "target": target,
            "detail": tr("the kernel refused {who} loading a kernel for kexec from {place} without an open window",
                         who=who, place=place),
            "why": tr("kexec swaps the running kernel for another one without going through the firmware. If you "
                      "want to restart that way:  arx protect modules unlock --minutes 10  and then systemctl kexec; "
                      "a normal reboot needs nothing"),
            "fp_key": f"kernel_code_denied|kexec|{key}"}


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
            "kexec": st.get("modguard_kexec"), "requests": st.get("modguard_requests"),
            "requests_why": st.get("modguard_requests_why"),
            "binds": st.get("bindtrace"), "binds_why": st.get("bindtrace_why"),
            "kcover": st.get("kcover"), "kcover_why": st.get("kcover_why"),
            "kcover_modes": st.get("kcover_modes") or {}, "kcover_enforcing": st.get("kcover_enforcing") or []}


def state_path():
    return config.state_dir() / "modguard.json"
