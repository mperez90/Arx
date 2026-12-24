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

from arx import config, fswalk, runcmd
from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import vitals

SIG_PARAM = "/sys/module/module/parameters/sig_enforce"
SIG_MAGIC = b"~Module signature appended~\n"
THIRD_PARTY_DIRS = ("updates", "extra", "misc", "dkms", "weak-updates")
READING_MODULE, READING_KEXEC_IMAGE, READING_KEXEC_INITRAMFS = 2, 3, 4
KIND = {READING_MODULE: 1, READING_KEXEC_IMAGE: 2, READING_KEXEC_INITRAMFS: 2}   # 1 módulo, 2 kexec
HOOKS = {"read": "bpf_lsm_kernel_read_file", "load": "bpf_lsm_kernel_load_data", "bpf": "bpf_lsm_bpf"}
BPF_PROG_GET_FD_BY_ID, BPF_MAP_GET_FD_BY_ID, BPF_LINK_GET_FD_BY_ID = 13, 14, 30
OBJ_PROG, OBJ_MAP, OBJ_LINK = 1, 2, 3
BPF_MAP_TYPE_LRU_HASH = 9
HELPER_CURRENT_TASK_BTF = 158
DECIDED = {0: "allowed", 1: "denied", 2: "observed", 3: "window"}
MAX_LOG = 1024
MAX_IDS = 512
LOG_VALUE = 56          # n, kind|via<<8, decision, uid_gid, cgroup de 2º nivel (user-UID.slice), comm[16]
UNLOCK_MAX_MIN = 60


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
        with open(path, "w") as f:
            f.write("1")
    except OSError as e:
        return {"state": "off", "why": f"{type(e).__name__}: {e}", "changed": False}
    return {"state": "on" if sig_enforced(path) else "off", "why": None, "changed": True}


# ── los programas del núcleo ──────────────────────────────────────────────────
def offsets(btf: b.BTF) -> dict | None:
    from arx.modules import kbrake
    out = {"hooks": {}, "arg": {}, "loginuid": btf.member("task_struct", "loginuid"),
           "group_leader": btf.member("task_struct", "group_leader"),      # quién es Arx: bpflsm.current_ident
           "start": btf.member("task_struct", "start_boottime") or btf.member("task_struct", "real_start_time")}
    if out["group_leader"] is None or out["start"] is None:
        return None
    for hook, func in HOOKS.items():
        tid = btf.find(btf.KIND_FUNC, func)
        params = kbrake.func_params(btf, func) or []
        want = {"read": "id", "load": "id", "bpf": "cmd"}[hook]
        if tid is None or want not in params or (hook == "bpf" and "attr" not in params):
            continue
        out["hooks"][hook] = tid
        out["arg"][hook] = params.index(want)
        if hook == "bpf":
            out["arg"]["attr"] = params.index("attr")
    out["who"] = _who_fields(btf)
    return out if {"read", "load"} <= set(out["hooks"]) else None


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


def load_program(hook: str, off: dict, state_fd: int, log_fd: int) -> bytes:
    """r6 = decisión, r7 = estado, r8 = cómo (1 fichero, 2 memoria), r9 = qué (1 módulo, 2 kexec).
    De una sesión es quien está en user.slice o quien nació de un inicio de sesión (loginuid puesto: lo hereda todo lo
    que sale de él aunque se mueva de cgroup, cron y at incluidos); un servicio que arranca systemd y lo que pide el
    propio kernel no lo tienen. Se anota todo salvo lo que pide el kernel (sin cgroup de servicio ni sesión)."""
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
            b.mov_imm(9, 1), ("jeq_imm", 2, READING_MODULE, "kind"),
            b.mov_imm(9, 2), ("jeq_imm", 2, READING_KEXEC_IMAGE, "kind"), ("jeq_imm", 2, READING_KEXEC_INITRAMFS, "kind"),
            ("ja", "allow"),
            "kind",
            b.mov_imm(8, via),
            b.st_w(10, -4, 0),
            b.ld_map_fd(1, state_fd), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "allow"),
            b.mov_reg(7, 0),
            b.mov_imm(6, 0),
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
# n, ktime, uid_gid, loginuid, cgroup de 2º nivel, tipo|instrucciones<<32, decisión, comm[16]; y quién fue, visto por el
# núcleo en ese instante (_who_loads): la clave de su ejecutable (24), sus capacidades efectivas, su padre, su cgroup y
# cuándo nació (su líder, en ns desde el arranque). Después: si hubo varias cargas del mismo proceso y no todas iguales, por
# qué clases de programa preguntó (un bit cada una) y si lo apuntado es una pregunta (_question)
LOADS_VALUE = 152
L_EXE, L_CAPS, L_PPID, L_CG, L_BIRTH, L_MIXED, L_KINDS, L_FORM = 72, 96, 104, 112, 120, 128, 136, 144
LOAD_DECIDED = {0: "allowed", 1: "denied", 2: "observed", 3: "window", 4: "admin", 5: "unknown"}
BPF_F_ENFORCE = 2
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
                 what: list | None = None, arg: int | None = None) -> list:
    """La rama de BPF_PROG_LOAD (r6 = ctx). Termina en «allow» o niega. `what`: lo que deja en r4 el tipo y las
    instrucciones, y `arg`, el parámetro con la petición entera (_question); de serie, el `attr` del gancho `bpf` (bpfgrant
    pone lo suyo). La clave del registro es (proceso, decisión): una carga posterior del mismo proceso con otra decisión no
    borra la primera."""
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
            ("jne_imm", 7, 1, "allow"),
            ("ja", "deny")]
    return out


ARX_AT = -48             # la clave de quien corre (bpflsm.current_ident), en la pila de bpf_program: [-48, -32)


def _is_arx(off: dict, procs_fd: int, yes: str, task_btf: bool) -> list:
    """¿Lo pide Arx (el guardián o el gate comprobados, por su identidad)? Deja además su tgid en [r10-8]."""
    return [*b.current_ident(off, ARX_AT, task_btf), b.ldx_w(1, 10, ARX_AT), b.stx_w(10, 1, -8),
            *b.is_ident(procs_fd, ARX_AT, yes)]


def _hold_branch(off: dict, ids_fd: int, procs_fd: int, hold_fd: int, task_btf: bool) -> list:
    """0.1.2 (gatepin, revisión Z2): mientras Arx crea sus objetos BPF, la clave (clase, 0) en `ids` cubre a todos los
    de esa clase: pedir uno por su id, solo Arx (un mapa recién creado tiene id antes de que Arx lo apunte). Lo negado
    así se apunta en `hold` con el id pedido: Arx lo da por intento solo si el id era suyo (hold_attempts). [r10-16] es
    la clase; [r10-12], el id pedido."""
    return [
        b.ldx_w(9, 10, -12),
        b.st_w(10, -12, 0),
        b.ld_map_fd(1, ids_fd), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_is_arx(off, procs_fd, "allow", task_btf),
        b.stx_w(10, 9, -24), b.st_w(10, -20, 1),
        b.ld_map_fd(1, hold_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.mov_reg(3, 10), b.add_imm(3, -24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        ("ja", "deny"),
    ]


def bpf_program(off: dict, ids_fd: int, procs_fd: int, denied_fd: int, state_fd: int | None = None,
                maps: dict | None = None, loads_fd: int | None = None, seq_fd: int | None = None,
                hold_fd: int | None = None, task_btf: bool = True, grant: dict | None = None) -> bytes:
    """Pedir por su id un descriptor de un programa, mapa o enlace de Arx: solo Arx. Con los mapas de cargas (0.1.2),
    también cada BPF_PROG_LOAD (`_load_branch`). Con `hold_fd`, también lo que Arx está creando (_hold_branch).
    `task_btf`: con bpf_get_current_task_btf (5.11+); sin él, la identidad se lee con probe_read_kernel. `grant`: las cargas
    las decide el gancho de bpfgrant; aquí, como mucho, se apunta qué se pide."""
    from arx.modules import bpfgrant
    if grant is not None:
        loads = bpfgrant.ask_branch(off, grant)
    else:
        loads = _load_branch(off, state_fd, maps, loads_fd, seq_fd) if None not in (state_fd, maps, loads_fd, seq_fd) \
            else []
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
        *([("jne_imm", 0, 0, "arxobj"), *_hold_branch(off, ids_fd, procs_fd, hold_fd, task_btf), "arxobj"] if hold_fd is not None
          else [("jeq_imm", 0, 0, "allow")]),
        *_is_arx(off, procs_fd, "allow", task_btf),
        b.ld_map_fd(1, denied_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "first"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        ("ja", "deny"),
        "first",
        b.st_dw(10, -24, 1),
        b.ld_map_fd(1, denied_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.mov_reg(3, 10), b.add_imm(3, -24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        *([("ja", "deny"), *loads] if loads else []),
        "deny",
        b.mov_imm(0, -b.EPERM),
        b.exit_(),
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

    def __init__(self, btf_path: str = b.BTF_PATH, maps=None, provisional=None):
        """`provisional` (revisión gatepin, L7): los procesos de Arx de ahora, {(tgid, comienzo en ticks)}. El guardián de módulos provisional nace
        con «ids» (la clave (mapa, 0): no da ningún mapa por id a quien no es Arx) y «procs» ya llenos, solo de lectura
        para los programas, congelados (BPF_MAP_FREEZE: ni con un descriptor anterior se cambian por llamada) y releídos:
        si tienen algo que Arx no puso, no vale (BpfError). Después no se cambian: se cierra cuando ya está el de
        verdad."""
        with open(btf_path, "rb") as f:
            btf = b.BTF(f.read())
        self.off = offsets(btf)
        if self.off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks the hooks or the fields the module guard needs"))
        self.maps = maps            # 0.1.2: los mapas de sesión de kguard (quién administra), compartidos
        self.fds: list[int] = []
        self.links: list[int] = []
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
            self.state_fd = self._map(4, 32, 1, b"arx_mod_state", b.BPF_MAP_TYPE_ARRAY)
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
            for hook in ("read", "load"):
                fd, _log = b.prog_load(load_program(hook, self.off, self.state_fd, self.log_fd),
                                       self.off["hooks"][hook], f"arx_mod_{hook}".encode())
                self.fds.append(fd)
                self.links.append(b.attach(fd))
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
                            self.loads_fd, self.seq_fd, self.hold_fd)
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
                                                           hold_fd=self.hold_fd),
                                               self.off["hooks"]["bpf"], b"arx_mod_bpf")
                    except b.BpfError:   # y un núcleo sin bpf_get_current_task_btf (< 5.11)
                        fd, _log = b.prog_load(bpf_program(self.off, self.ids_fd, self.procs_fd, self.denied_fd,
                                                           hold_fd=self.hold_fd, task_btf=False),
                                               self.off["hooks"]["bpf"], b"arx_mod_bpf")
                self.fds.append(fd)
                self.links.append(b.attach(fd))
                self.bpf_loads = self.bpf_loads or self.grant is not None
        except BaseException:
            self.close()
            raise
        self.fds += self.links
        self.seen: dict[int, int] = {}
        self.seen_denied: dict[int, int] = {}
        self.enforce, self.user_cg, self.unlock_until_ns = False, 0, 0
        if not self.frozen:
            self.procs: set[tuple[int, int]] = set()
            self.ids: set = set()
        self.bpf_flags = 0
        self.last_seq = 0

    def _load_who(self, build, btf_id: int, name: bytes) -> int:
        """Carga un programa que apunta quién hace cada carga; si este núcleo no deja leerlo, sin ello, y queda dicho por qué."""
        try:
            return b.prog_load(build(), btf_id, name)[0]
        except b.BpfError as e:
            if not self.off.get("who"):
                raise
            self.off = {**self.off, "who": None}
            self.who_why = str(e)[:200]
            return b.prog_load(build(), btf_id, name)[0]

    def _load_asks(self, args: tuple) -> int:
        """El programa de `bpf` cuando decide el otro gancho: apunta qué pide cada hilo. Si este núcleo no deja ver si era una
        pregunta, el tipo y el tamaño siguen, y queda dicho por qué lo otro no."""
        hook, name = self.off["hooks"]["bpf"], b"arx_mod_bpf"
        try:
            return b.prog_load(bpf_program(self.off, *args, grant=self.grant), hook, name)[0]
        except b.BpfError as e:
            if not self.grant["asks"] or not self.off.get("who"):
                raise
            fd = b.prog_load(bpf_program({**self.off, "who": None}, *args, grant=self.grant), hook, name)[0]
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
                                                         self.seq_fd), g["btf_id"], b"arx_mod_grant")
            link = b.attach(fd)
        except b.BpfError:
            self.off, self.who_why = before
            for x in (fd, asked):
                if x is not None:
                    os.close(x)
            return None
        self.fds += [x for x in (asked, fd) if x is not None]
        self.links.append(link)
        return g

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH, flags: int = 0) -> int:
        fd = b.map_create(k, v, n, name, kind, flags=flags)
        self.fds.append(fd)
        return fd

    def own_fds(self) -> list[int]:
        return list(self.fds)

    def set(self, enforce: bool, user_cg: int | None, unlock_until_ns: int | None = None,
            now: float | None = None) -> None:
        self.enforce, self.user_cg = bool(enforce), int(user_cg or 0)
        if unlock_until_ns is not None:
            self.unlock_until_ns = max(0, int(unlock_until_ns))
        # sin user.slice conocido (0) nada casa con una sesión
        self.bpf_flags = BPF_F_ENFORCE if self.enforce else 0
        value = struct.pack("<QQQQ", self.unlock_until_ns, int(self.enforce), self.user_cg or 0xFFFFFFFFFFFFFFFF,
                            self.bpf_flags)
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
                        "class": {1: "nonadmin", 2: "nonadmin", 3: "nonadmin", 4: "admin", 5: "unknown"}.get(
                            int(dec), "service"),
                        "decision": LOAD_DECIDED.get(int(dec), "?"), "uid": int(ug & 0xFFFFFFFF),
                        "loginuid": None if lu == 0xFFFFFFFF else int(lu), "prog_type": int(ti & 0xFFFFFFFF),
                        "insns": int(ti >> 32), "comm": v[56:72].split(b"\0", 1)[0].decode("utf-8", "replace")})
        return out

    def protect(self, procs) -> None:
        """Quién puede pedir por su id los objetos de Arx: {(tgid, comienzo en ticks)} (selfprotect.arx_identity)."""
        self.procs = b.sync_ident(self.procs_fd, procs, self.procs)

    def protect_ids(self, fds, now: float | None = None, extra=None) -> None:
        """Los ids de los objetos BPF de Arx, en el mapa que niega pedirlos a cualquier otro. rc12: leer el fdinfo de
        cada descriptor costaba 1,8 ms cada 2 s (31 descriptores). El id de un objeto no cambia mientras su descriptor
        sigue abierto: se relee si cambian los descriptores, si este proceso creó otro objeto BPF (un número
        reutilizado) o cada IDS_REFRESH_S. `extra`: función que da los (clase, id) de los objetos del guardián; se mira
        cada EXTRA_REFRESH_S o si cambia quién es Arx."""
        now = time.monotonic() if now is None else now
        who = frozenset(getattr(self, "procs", ()) or ())
        if extra is not None and (who != getattr(self, "_extra_who", None) or
                                  not 0 <= now - getattr(self, "_extra_at", -1e9) < EXTRA_REFRESH_S):
            self._extra, self._extra_who, self._extra_at = frozenset(extra()), who, now
        more = getattr(self, "_extra", frozenset())
        key = (tuple(sorted(fds)), b.created[0], more)
        if key == getattr(self, "_ids_key", None) and 0 <= now - getattr(self, "_ids_at", 0.0) < IDS_REFRESH_S:
            return
        own = {i for i in (obj_id(fd) for fd in fds) if i}
        want = set([*own, *(more - own)][:MAX_IDS])       # si no cupieran todos, primero los del gate
        for cls, i in self.ids - want:
            b.map_delete(self.ids_fd, struct.pack("<II", cls, i))
        for cls, i in want - self.ids:
            b.map_update(self.ids_fd, struct.pack("<II", cls, i), struct.pack("<I", 1))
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
                out.append({"pid": struct.unpack("<I", k)[0], "n": int(n) or 1, "kind": "arx_bpf",
                            "decision": "denied", "uid": None, "comm": None})
        return out

    @property
    def prog_ids(self) -> set[int]:
        return {i for cls, i in self.ids if cls == OBJ_PROG}

    def attempts(self) -> list[dict]:
        out = []
        for k, v in b.map_items(self.log_fd, 4, LOG_VALUE, limit=MAX_LOG).items():
            b.map_delete(self.log_fd, k)          # leído: fuera (un mapa lleno perdería las siguientes)
            tgid = struct.unpack("<I", k)[0]
            n, kv, decision, ugid, slice_id = struct.unpack_from("<QQQQQ", v)
            d = DECIDED.get(int(decision), "?")
            out.append({"pid": tgid, "n": int(n), "kind": "kexec" if (kv & 0xFF) == 2 else "module",
                        "via": "memory" if (kv >> 8) == 2 else "file", "decision": d,
                        "uid": int(ugid & 0xFFFFFFFF), "session_uid": session_uid(slice_id),
                        "unit": unit_of(slice_id) if d == "allowed" else None,
                        "comm": v[40:56].split(b"\0", 1)[0].decode("utf-8", "replace")})
        for tgid, new in b.drain_counts(self.denied_fd, self.seen_denied, MAX_LOG).items():
            out.append({"pid": tgid, "n": new, "kind": "arx_bpf", "decision": "denied", "uid": None, "comm": None})
        if self.bpf_loads:
            out += self.loads()
        return out

    def close(self) -> None:
        b.close_fds(self.fds, links=getattr(self, "links", []))
        self.fds, self.links = [], []


def user_slice_id() -> int | None:
    return b.cgroup_id("user.slice")


def unit_of(cg_id: int, root: str = b.CGROUP_ROOT) -> str | None:
    """La unidad (system.slice/<unidad>, o arx.slice/<unidad> las de Arx) de un cgroup de segundo nivel; «» si ya no
    existe (una unidad efímera)."""
    if not cg_id:
        return None
    seen = False
    for slice_ in ("system.slice", "arx.slice"):
        try:
            for e in os.scandir(os.path.join(root, slice_)):
                if e.inode() == cg_id:
                    return e.name
            seen = True
        except OSError:
            continue
    return "" if seen else None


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
            asked = _asked(e, who)
            f = _bpf_load_finding(e, who) if asked is None else None
            out += asked or ([f] if f else [])
            continue
        what = tr("a kernel for kexec") if e.get("kind") == "kexec" else tr("a kernel module")
        d = e.get("decision")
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
    return out


def status(cfg: dict | None) -> dict:
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    return {"signed": sig_enforced(), "settings": settings(cfg), "guard": st.get("modguard"),
            "guard_why": st.get("modguard_why"), "window": st.get("mod_unlocked_until") or 0,
            "binds": st.get("bindtrace"), "binds_why": st.get("bindtrace_why"),
            "kcover": st.get("kcover"), "kcover_why": st.get("kcover_why"),
            "kcover_modes": st.get("kcover_modes") or {}, "kcover_enforcing": st.get("kcover_enforcing") or []}


def state_path():
    return config.state_dir() / "modguard.json"
