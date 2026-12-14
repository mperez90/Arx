"""Arx · kguard — lo que el núcleo decide antes de que pase (0.1.2 · cobertura-kernel: H1, H5, H7 e idea B).

Revisión 0.1.2, anexo 06. Cinco programas eBPF en ganchos LSM, ensamblados aquí como los de bpflsm/kbrake/modguard
(sin libbpf ni clang; desplazamientos del BTF de ESTE núcleo; el verificador del núcleo comprueba cada carga), que
carga y mantiene arx-gate. Todos apuntan en un mismo mapa (LRU por clase y proceso, con un contador que el gate mira
cada 200 ms: en reposo, una consulta a un array) y niegan solo lo inequívoco:

  1. `task_fix_setuid` (H1): un proceso SIN ningún uid 0 (real, efectivo ni guardado) que pide pasar a uid 0 con
     setuid()/setresuid(): solo puede con CAP_SETUID, es decir, una capacidad mal dada (un intérprete con
     cap_setuid+ep: GTFOBins) o robada. Se niega a los servicios y a las sesiones de quien no administra.
     Lo que no pasa por aquí (el commit_creds de un exploit de kernel, un exec set-uid) lo ve privwatch por el conector.
  2. `ptrace_access_check` con PTRACE_MODE_ATTACH (H5): un mismo gancho para PTRACE_ATTACH/SEIZE, abrir
     /proc/<pid>/mem y process_vm_readv/writev, solo sobre víctimas que guardan contraseñas o llaves (por su comm:
     sshd, sudo, ssh-agent, gpg-agent, logind, polkitd…). Se niega a las sesiones de quien no administra; un servicio
     se apunta (y el gate lo para); una sesión de administración se apunta (un depurador).
  3. `file_open` con FMODE_WRITE sobre un dispositivo de bloques MONTADO (H7, T1561): `dd`/`shred`/`cat > /dev/sda`
     de un borrador. El mapa de dispositivos montados (las particiones, su disco entero, lo que hay debajo de LVM/RAID
     y el swap) lo llena el gate. Se niega a las sesiones de quien no administra antes del primer byte; la de
     administración, aviso; un servicio, aviso (o parada si no es una herramienta de discos del sistema).
  4. `unix_stream_connect` a un agente de SSH de OTRA persona (H5, T1563.001): conectarse al socket del agente de un
     usuario (/tmp/ssh-*/agent.*, el que reenvía sshd) es usar sus llaves. Se permite al propio usuario (su loginuid,
     también a través de sudo); se niega a las sesiones de quien no administra; lo demás se apunta.
  5. `userns_create` (6.1+, H1): solo se apunta. Un espacio de nombres de usuario seguido de root en 30 s es la
     antesala de casi todos los exploits locales recientes (privwatch lo cruza).

«Quien administra» son los uid que el guardián escribe en kguard-admins.json (las cuentas de sudo/wheel/admin o con
algo en sudoers, y root); mientras no se sepa, nada se niega. Una sesión es quien tiene loginuid (lo pone PAM al
entrar y lo heredan sudo, cron y lo que se lance; no se puede cambiar sin CAP_AUDIT_CONTROL). Sin el LSM `bpf` (Ubuntu
sin `lsm=…,bpf`) o sin BTF no carga: queda el conector (privwatch) y auditd. Sin bpf_get_current_task_btf (núcleos
< 5.11) se carga sin loginuid y solo apunta.
"""
from __future__ import annotations

import os
import re
import signal
import struct
import time

from arx import config
from arx.i18n import tr
from arx.modules import bpflsm as b

HOOKS = {"setuid": "bpf_lsm_task_fix_setuid", "ptrace": "bpf_lsm_ptrace_access_check", "blk": "bpf_lsm_file_open",
         "agent": "bpf_lsm_unix_stream_connect", "userns": "bpf_lsm_userns_create",
         # revisión de seguridad 0.1.2 (S18): con CAP_SETGID, setgid() o setgroups() a disk/docker/shadow sin aviso
         "setgid": "bpf_lsm_task_fix_setgid", "setgroups": "bpf_lsm_task_fix_setgroups"}
KIND = {"setuid": 1, "ptrace": 2, "blk": 3, "agent": 4, "userns": 5, "setgid": 6, "setgroups": 7}
KIND_NAME = {v: k for k, v in KIND.items()}
# Qué se niega en cada gancho (con la política en «enforce» y sabiendo quién administra): sesiones de quien no
# administra siempre; servicios (sin loginuid) solo en setuid (un servicio no tiene por qué pasar a root con setuid)
DENY_SERVICES = {"setuid": True, "ptrace": False, "blk": False, "agent": False, "userns": False, "setgid": True,
                 "setgroups": True}
DENY_SESSIONS = {"setuid": True, "ptrace": True, "blk": True, "agent": True, "userns": False, "setgid": True,
                 "setgroups": True}
F_ADMINS_KNOWN = 1
F_ENFORCE = {"setuid": 2, "ptrace": 4, "blk": 8, "agent": 16, "userns": 0, "setgid": 2, "setgroups": 2}
PTRACE_MODE_ATTACH = 0x02
FMODE_WRITE = 0x2
S_IFMT, S_IFBLK = 0o170000, 0o060000
HELPER_CURRENT_TASK_BTF = 158
HELPER_PROBE_READ_KERNEL = 113
UNSET = 0xFFFFFFFF
MAX_LOG = 2048
MAX_ADMINS = 4096
MAX_MOUNTED = 1024
MAX_AGENTS = 1024
VALUE = 96      # n, ktime, uid_gid, loginuid, cgroup de 2º nivel, a, b, decisión, comm[16], comm2[16]
POLL_S = 0.2
# las víctimas de H5 (su comm del núcleo: 15 caracteres)
VICTIMS = ("sshd", "sshd-session", "sshd-auth", "sudo", "su", "ssh-agent", "gpg-agent", "systemd-logind", "polkitd",
           "login", "passwd", "unix_chkpwd", "sssd", "sssd_be", "gnome-keyring-d", "keepassxc", "krb5kdc")
# los sockets de un agente de SSH: el de ssh-agent y el que reenvía sshd (/tmp/ssh-XXXX/agent.<pid>), el de systemd,
# el de gpg-agent, el del llavero de GNOME y el de OpenSSH ≥ 10.1 (~/.ssh/agent/s.*)
AGENT_RE = re.compile(r"^(?:/tmp/ssh-[A-Za-z0-9_.-]+/agent\.\d+|/run/user/\d+/(?:ssh-agent\.socket|gnupg/S\.gpg-agent"
                      r"\.ssh|keyring/ssh|openssh_agent)|/home/[^/]+/\.ssh/agent/s\.[A-Za-z0-9_.-]+"
                      r"|/root/\.ssh/agent/s\.[A-Za-z0-9_.-]+)$")
# H7: quien escribe un disco montado desde un servicio y es una herramienta de discos del sistema (crecer una
# partición en el arranque, LVM, RAID): aviso, sin parar
DISK_TOOLS = frozenset({"sfdisk", "sgdisk", "parted", "partprobe", "growpart", "lvm", "pvresize", "lvextend",
                        "vgchange", "mdadm", "multipathd", "dmsetup", "cryptsetup", "e2fsck", "resize2fs",
                        "tune2fs", "xfs_growfs", "xfs_admin", "btrfs", "udisksd", "systemd-udevd", "udevadm",
                        "mkswap", "swapon", "fsck", "blkdeactivate", "kpartx", "drbdsetup", "zpool"})


def settings(cfg: dict | None) -> dict:
    """`kernel.guard`: «enforce» (por defecto: niega lo inequívoco), «observe» (solo apunta) u «off»."""
    k = (cfg or {}).get("kernel") if isinstance((cfg or {}).get("kernel"), dict) else {}
    mode = str(k.get("guard", "enforce")).lower()
    return {"mode": mode if mode in ("enforce", "observe", "off") else "enforce"}


# ── BTF ──────────────────────────────────────────────────────────────────────
def offsets(btf: b.BTF) -> dict:
    """Lo que cada programa necesita de ESTE núcleo. `hooks` solo trae los que se pueden cargar."""
    from arx.modules import kbrake
    m = btf.member
    out: dict = {"hooks": {}, "arg": {},
                 "loginuid": m("task_struct", "loginuid"), "tgid": m("task_struct", "tgid"),
                 "comm": m("task_struct", "comm"),
                 "cred_uid": m("cred", "uid"), "cred_euid": m("cred", "euid"), "cred_suid": m("cred", "suid"),
                 "cred_fsuid": m("cred", "fsuid"), "cred_gid": m("cred", "gid"), "cred_egid": m("cred", "egid"),
                 "cred_sgid": m("cred", "sgid"), "cred_fsgid": m("cred", "fsgid"),
                 "f_mode": m("file", "f_mode"), "f_inode": m("file", "f_inode"), "i_mode": m("inode", "i_mode"),
                 "i_rdev": m("inode", "i_rdev"), "i_ino": m("inode", "i_ino"), "d_inode": m("dentry", "d_inode"),
                 "unix_path": m("unix_sock", "path"), "path_dentry": m("path", "dentry")}
    uids = ("cred_uid", "cred_euid", "cred_suid", "cred_fsuid")
    need = {"setuid": (("new", "old"), uids),
            "setgid": (("new", "old"), uids + ("cred_gid", "cred_egid", "cred_sgid", "cred_fsgid")),
            "setgroups": (("new", "old"), uids),
            "ptrace": (("child", "mode"), ("tgid", "comm")),
            "blk": (("file",), ("f_mode", "f_inode", "i_mode", "i_rdev")),
            "agent": (("other",), ("unix_path", "path_dentry", "d_inode", "i_ino")),
            "userns": ((), ())}
    for hook, func in HOOKS.items():
        tid = btf.find(btf.KIND_FUNC, func)
        params = kbrake.func_params(btf, func) or []
        names, fields = need[hook]
        if tid is None or not all(n in params for n in names) or any(out[f] is None for f in fields):
            continue
        out["hooks"][hook] = tid
        out["arg"][hook] = {n: params.index(n) for n in names}
    return out


# ── el ensamblador de cada programa ──────────────────────────────────────────
V = -112                  # el valor del registro, en la pila: [V, V+96)
O_N, O_KT, O_UG, O_LU, O_CG, O_A, O_B, O_DEC, O_COMM, O_COMM2 = 0, 8, 16, 24, 32, 40, 48, 56, 64, 80
KEY = -8
SCRATCH = -120


def _lsh(dst: int, imm: int) -> bytes:
    return b.insn(0x67, dst, 0, 0, imm)


def _or_reg(dst: int, src: int) -> bytes:
    return b.insn(0x4F, dst, src)


def _ldx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x69, dst, src, off)


def _probe(dst_off: int, size: int, src_reg: int) -> list:
    """bpf_probe_read_kernel(fp+dst_off, size, src_reg)."""
    return [b.mov_reg(3, src_reg), b.mov_reg(1, 10), b.add_imm(1, dst_off), b.mov_imm(2, size),
            b.call(HELPER_PROBE_READ_KERNEL)]


def _zero() -> list:
    return [b.st_dw(10, V + i, 0) for i in range(0, VALUE, 8)] + [b.st_dw(10, KEY, 0), b.st_dw(10, SCRATCH, 0)]


def _filter(hook: str, off: dict, fds: dict) -> list:
    """Lo propio de cada gancho: decide si interesa (si no, a «allow») y deja `a`, `b` y comm2 en la pila.
    r6 = ctx al entrar."""
    arg = off["arg"][hook]
    if hook in ("setuid", "setgid", "setgroups"):
        # Revisión de seguridad 0.1.2 (S1): candidato si NINGUNO de los cuatro uid de antes (real, efectivo, guardado,
        # de ficheros) era 0 (si no, vuelve a un 0 que ya tenía); en setuid, además, si alguno de los cuatro nuevos lo
        # es (setresuid(-1,-1,0) y setfsuid(0) también). setgid: si gana un gid que no tenía en ninguno de los cuatro;
        # setgroups: siempre (sin ser root solo se puede con CAP_SETGID).
        uids = ("cred_uid", "cred_euid", "cred_suid", "cred_fsuid")
        out = [b.ldx_dw(7, 6, 8 * arg["new"]), b.ldx_dw(8, 6, 8 * arg["old"])]
        for f in uids:
            out += [b.ldx_w(2, 8, off[f]), ("jeq_imm", 2, 0, "allow")]
        out += [b.ldx_w(2, 8, off["cred_uid"]), b.stx_dw(10, 2, V + O_A)]   # a = el uid de antes
        if hook == "setuid":
            for f in uids:
                out += [b.ldx_w(2, 7, off[f]), ("jeq_imm", 2, 0, "cand")]
            out += [("ja", "allow"), "cand", b.mov_imm(2, 0), b.stx_dw(10, 2, V + O_B)]
        elif hook == "setgid":
            gids = ("cred_gid", "cred_egid", "cred_sgid", "cred_fsgid")
            for i, f in enumerate(gids):
                out += [b.ldx_w(2, 7, off[f])]
                for g in gids:
                    out += [b.ldx_w(3, 8, off[g]), ("jeq_reg", 2, 3, f"had{i}")]
                out += [b.stx_dw(10, 2, V + O_B), ("ja", "cand"), f"had{i}"]
            out += [("ja", "allow"), "cand"]                                 # b = el gid nuevo
        return out
    if hook == "ptrace":
        return [
            b.ldx_dw(2, 6, 8 * arg["mode"]), b.and_imm(2, PTRACE_MODE_ATTACH), ("jeq_imm", 2, 0, "allow"),
            b.ldx_dw(7, 6, 8 * arg["child"]), ("jeq_imm", 7, 0, "allow"),
            b.ldx_w(8, 7, off["tgid"]), b.stx_dw(10, 8, V + O_A),           # a = la víctima
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32),
            ("jeq_reg", 0, 8, "allow"),                                     # a sí mismo
            ("jeq_imm", 0, 1, "allow"),                                     # systemd
            b.mov_reg(3, 7), b.add_imm(3, off["comm"]),
            b.mov_reg(1, 10), b.add_imm(1, V + O_COMM2), b.mov_imm(2, 16), b.call(HELPER_PROBE_READ_KERNEL),
            ("jne_imm", 0, 0, "allow"),
            b.ld_map_fd(1, fds["victims"]), b.mov_reg(2, 10), b.add_imm(2, V + O_COMM2),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
        ]
    if hook == "blk":
        return [
            b.ldx_dw(7, 6, 8 * arg["file"]), ("jeq_imm", 7, 0, "allow"),
            b.ldx_w(2, 7, off["f_mode"]), b.and_imm(2, FMODE_WRITE), ("jeq_imm", 2, 0, "allow"),
            b.ldx_dw(7, 7, off["f_inode"]), ("jeq_imm", 7, 0, "allow"),
            _ldx_h(2, 7, off["i_mode"]), b.and_imm(2, S_IFMT), ("jne_imm", 2, S_IFBLK, "allow"),
            b.ldx_w(2, 7, off["i_rdev"]), b.stx_dw(10, 2, V + O_A),        # a = el dispositivo (dev_t del núcleo)
            b.stx_w(10, 2, SCRATCH),
            b.ld_map_fd(1, fds["mounted"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
        ]
    if hook == "agent":
        # unix_sock(other)->path.dentry->d_inode->i_ino: `other` es un struct sock*, y path vive después de él (en
        # unix_sock): fuera del tipo, por eso con bpf_probe_read_kernel y no con una carga directa
        return [
            b.ldx_dw(7, 6, 8 * arg["other"]), ("jeq_imm", 7, 0, "allow"),
            b.add_imm(7, off["unix_path"] + off["path_dentry"]),
            *_probe(V + O_B, 8, 7), ("jne_imm", 0, 0, "allow"),
            b.ldx_dw(7, 10, V + O_B), ("jeq_imm", 7, 0, "allow"), b.add_imm(7, off["d_inode"]),
            *_probe(V + O_B, 8, 7), ("jne_imm", 0, 0, "allow"),
            b.ldx_dw(7, 10, V + O_B), ("jeq_imm", 7, 0, "allow"), b.add_imm(7, off["i_ino"]),
            *_probe(V + O_B, 8, 7), ("jne_imm", 0, 0, "allow"),            # b = el inodo del socket del agente
            b.ld_map_fd(1, fds["agents"]), b.mov_reg(2, 10), b.add_imm(2, V + O_B),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
            b.ldx_w(8, 0, 0), b.stx_dw(10, 8, V + O_A),                     # a = el dueño del agente
        ]
    if hook == "userns":
        return [b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, V + O_A)]
    raise ValueError(hook)


def program(hook: str, off: dict, fds: dict, task_btf: bool = True) -> bytes:
    """El programa de un gancho. Común a todos: quién (tgid, cuenta, loginuid, unidad o sesión, nombre), la decisión
    (por la política del mapa `state` y los administradores del mapa `admins`), el registro en `log` y el contador."""
    kind = KIND[hook]
    lu = off.get("loginuid") if task_btf else None
    bit = F_ENFORCE[hook]
    out = [b.mov_reg(6, 1), *_zero(), *_filter(hook, off, fds)]
    if hook == "agent":
        # el propio dueño usa su agente: por su loginuid (también a través de sudo) o por su cuenta (sus servicios de
        # usuario no tienen loginuid); nada que apuntar
        out += _loginuid(lu) + [b.ldx_dw(2, 10, V + O_LU), b.ldx_dw(3, 10, V + O_A), ("jeq_reg", 2, 3, "allow"),
                                b.call(b.HELPER_UID_GID), _lsh(0, 32), b.rsh_imm(0, 32),
                                b.ldx_dw(3, 10, V + O_A), ("jeq_reg", 0, 3, "allow")]
    else:
        out += _loginuid(lu)
    out += [
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.mov_reg(8, 0),
        b.mov_imm(1, kind), _lsh(1, 32), _or_reg(1, 8), b.stx_dw(10, 1, KEY),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, V + O_KT),
        b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, V + O_UG),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, V + O_CG),
        b.mov_reg(1, 10), b.add_imm(1, V + O_COMM), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.mov_imm(7, 0),                                                   # r7 = la decisión (0 dejar, 1 negar)
    ]
    if bit and lu is not None and (DENY_SESSIONS[hook] or DENY_SERVICES[hook]):
        out += [
            b.st_w(10, SCRATCH, 0),
            b.ld_map_fd(1, fds["state"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "record"),
            b.ldx_dw(2, 0, 0),
            b.mov_reg(3, 2), b.and_imm(3, F_ADMINS_KNOWN), ("jeq_imm", 3, 0, "record"),   # sin saberlo, nada se niega
            b.and_imm(2, bit), ("jeq_imm", 2, 0, "record"),
            b.ldx_dw(2, 10, V + O_LU),
            b.mov_imm(3, -1), b.rsh_imm(3, 32),                           # UNSET (un inmediato iría con signo)
            ("jeq_reg", 2, 3, "service"),
            b.stx_w(10, 2, SCRATCH),
            b.ld_map_fd(1, fds["admins"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
            b.call(b.HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "record"),     # una sesión de administración: se apunta
        ]
        out += [b.mov_imm(7, 1), ("ja", "record")] if DENY_SESSIONS[hook] else [("ja", "record")]
        out += ["service"] + ([b.mov_imm(7, 1)] if DENY_SERVICES[hook] else [])
    out += [
        "record",
        b.stx_dw(10, 7, V + O_DEC),
        b.ld_map_fd(1, fds["log"]), b.mov_reg(2, 10), b.add_imm(2, KEY), b.call(b.HELPER_MAP_LOOKUP),
        b.mov_imm(1, 1),
        ("jeq_imm", 0, 0, "fresh"),
        b.ldx_dw(1, 0, O_N), b.add_imm(1, 1),
        "fresh",
        b.stx_dw(10, 1, V + O_N),
        b.ld_map_fd(1, fds["log"]), b.mov_reg(2, 10), b.add_imm(2, KEY),
        b.mov_reg(3, 10), b.add_imm(3, V), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        b.st_w(10, SCRATCH, 0),
        b.ld_map_fd(1, fds["seq"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "done"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        "done",
        ("jeq_imm", 7, 0, "allow"),
        b.mov_imm(0, -b.EPERM),
        b.exit_(),
        "allow",
        b.mov_imm(0, 0),
        b.exit_(),
    ]
    return b.assemble(out)


def _loginuid(lu: int | None) -> list:
    """[V+O_LU] = loginuid de quien llama (u32; UNSET si no hay sesión o no se puede leer)."""
    if lu is None:
        return [b.mov_imm(1, -1), b.rsh_imm(1, 32), b.stx_dw(10, 1, V + O_LU)]
    return [b.call(HELPER_CURRENT_TASK_BTF), b.mov_imm(1, -1), b.rsh_imm(1, 32), ("jeq_imm", 0, 0, "lu"),
            b.ldx_w(1, 0, lu), "lu", b.stx_dw(10, 1, V + O_LU)]


def decode(key: bytes, value: bytes) -> dict:
    k = struct.unpack("<Q", key)[0]
    n, kt, ug, lu, cg, a, bb, dec = struct.unpack_from("<QQQQQQQQ", value)
    return {"hook": KIND_NAME.get(k >> 32, "?"), "pid": int(k & 0xFFFFFFFF), "n": int(n), "ktime": int(kt),
            "uid": int(ug & 0xFFFFFFFF), "gid": int(ug >> 32), "loginuid": None if lu in (UNSET, 0xFFFFFFFFFFFFFFFF)
            else int(lu), "cg2": int(cg), "a": int(a), "b": int(bb), "denied": bool(dec),
            "comm": value[O_COMM:O_COMM + 16].split(b"\0", 1)[0].decode("utf-8", "replace"),
            "comm2": value[O_COMM2:O_COMM2 + 16].split(b"\0", 1)[0].decode("utf-8", "replace")}


# ── el gestor (en arx-gate) ──────────────────────────────────────────────────
class KernelCover:
    """Los programas y sus mapas. Construirlo puede lanzar BpfError (sin LSM bpf, sin BTF). Lo que un núcleo no tiene
    (userns_create antes de 6.1) se queda fuera, y `loaded`/`why` lo dicen."""

    def __init__(self, btf_path: str = b.BTF_PATH, hooks=None):
        with open(btf_path, "rb") as f:
            self.off = offsets(b.BTF(f.read()))
        self.fds: list[int] = []
        self.loaded: dict[str, bool] = {}
        self.why: dict[str, str] = {}
        self.task_btf = self.off.get("loginuid") is not None
        try:
            self.state_fd = self._map(4, 8, 1, b"arx_kc_state", b.BPF_MAP_TYPE_ARRAY)
            self.seq_fd = self._map(4, 8, 1, b"arx_kc_seq", b.BPF_MAP_TYPE_ARRAY)
            self.admins_fd = self._map(4, 4, MAX_ADMINS, b"arx_kc_admins")
            self.victims_fd = self._map(16, 4, 64, b"arx_kc_victims")
            self.mounted_fd = self._map(4, 4, MAX_MOUNTED, b"arx_kc_mounted")
            self.agents_fd = self._map(8, 4, MAX_AGENTS, b"arx_kc_agents")
            self.log_fd = self._map(8, VALUE, MAX_LOG, b"arx_kc_log", 9)   # LRU: nunca se llena (se vacía al leer)
            fds = {"state": self.state_fd, "seq": self.seq_fd, "admins": self.admins_fd, "victims": self.victims_fd,
                   "mounted": self.mounted_fd, "agents": self.agents_fd, "log": self.log_fd}
            for hook in HOOKS:
                if hooks is not None and hook not in hooks:
                    continue
                if hook not in self.off["hooks"]:
                    self.why[hook] = tr("this kernel has no {h} hook", h=HOOKS[hook].removeprefix("bpf_lsm_"))
                    continue
                try:
                    try:
                        fd, _log = b.prog_load(program(hook, self.off, fds, self.task_btf), self.off["hooks"][hook],
                                               f"arx_kc_{hook}"[:15].encode())
                    except b.BpfError:
                        if not self.task_btf:
                            raise
                        # sin bpf_get_current_task_btf (< 5.11): sin loginuid, solo apunta
                        fd, _log = b.prog_load(program(hook, self.off, fds, False), self.off["hooks"][hook],
                                               f"arx_kc_{hook}"[:15].encode())
                    self.fds.append(fd)
                    self.fds.append(b.attach(fd))
                    self.loaded[hook] = True
                except b.BpfError as e:
                    self.why[hook] = str(e)[:300]
            if not self.loaded:
                raise b.BpfError(0, tr("no kernel-cover program could load: {why}",
                                       why="; ".join(f"{k}: {v[:80]}" for k, v in self.why.items()) or "?"))
            for name in VICTIMS:
                b.map_update(self.victims_fd, name.encode()[:15].ljust(16, b"\0"), struct.pack("<I", 1))
        except BaseException:
            self.close()
            raise
        self.flags = None
        self.admins: set[int] = set()
        self.mounted: set[int] = set()
        self.agents: dict[int, int] = {}
        self.last_seq = 0

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH) -> int:
        fd = b.map_create(k, v, n, name, kind)
        self.fds.append(fd)
        return fd

    def own_fds(self) -> list[int]:
        return list(self.fds)

    def set_policy(self, mode: str, admins) -> None:
        """La política (enforce/observe) y quién administra (None: no se sabe, nada se niega)."""
        flags = 0
        if admins is not None:
            want = {int(u) for u in list(admins)[:MAX_ADMINS]}
            for u in self.admins - want:
                b.map_delete(self.admins_fd, struct.pack("<I", u))
            for u in want - self.admins:
                b.map_update(self.admins_fd, struct.pack("<I", u), struct.pack("<I", 1))
            self.admins = want
            flags |= F_ADMINS_KNOWN
        if mode == "enforce":
            for bit in F_ENFORCE.values():
                flags |= bit
        if flags != self.flags:
            b.map_update(self.state_fd, struct.pack("<I", 0), struct.pack("<Q", flags))
            self.flags = flags

    def set_mounted(self, devs) -> None:
        want = {int(d) for d in list(devs)[:MAX_MOUNTED]}
        for d in self.mounted - want:
            b.map_delete(self.mounted_fd, struct.pack("<I", d))
        for d in want - self.mounted:
            b.map_update(self.mounted_fd, struct.pack("<I", d), struct.pack("<I", 1))
        self.mounted = want

    def set_agents(self, agents: dict[int, int]) -> None:
        want = dict(list(agents.items())[:MAX_AGENTS])
        for ino in [i for i in self.agents if i not in want]:
            b.map_delete(self.agents_fd, struct.pack("<Q", ino))
        for ino, uid in want.items():
            if self.agents.get(ino) != uid:
                b.map_update(self.agents_fd, struct.pack("<Q", ino), struct.pack("<I", uid))
        self.agents = want

    def seq(self) -> int:
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.seq_fd, struct.pack("<I", 0), b"\0" * 8)
        except (b.BpfError, OSError):
            return self.last_seq
        return struct.unpack("<Q", raw[:8])[0] if raw else self.last_seq

    def drain(self) -> list[dict]:
        """Lo apuntado desde la última vez (y fuera del mapa: uno lleno perdería lo siguiente)."""
        out = []
        for k, v in b.map_items(self.log_fd, 8, VALUE, limit=MAX_LOG).items():
            b.map_delete(self.log_fd, k)
            out.append(decode(k, v))
        return out

    def close(self) -> None:
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


# ── lo que el gate le pone al núcleo ─────────────────────────────────────────
def admins_path():
    return config.state_dir() / "kguard-admins.json"


def write_admins(uids) -> bool:
    """Lo escribe el guardián (kcover), solo si cambió."""
    new = sorted({int(u) for u in uids} | {0})
    if read_admins() == set(new):
        return False
    config.write_json(admins_path(), {"uids": new, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    return True


def read_admins(path=None) -> set[int] | None:
    try:
        uids = (config.read_json(path or admins_path(), {}) or {}).get("uids")
        return {int(u) for u in uids} if isinstance(uids, list) else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def kernel_dev(major: int, minor: int) -> int:
    return (int(major) << 20) | int(minor)


def mounted_devs(mountinfo: str | None = None, sys_root: str = "/sys", swaps: str | None = None) -> set[int]:
    """Los dispositivos de bloques en uso (dev_t del núcleo): lo montado, su disco entero si es una partición, lo que hay
    debajo de un LVM, un RAID o un cifrado (slaves) y el swap. Escribir en cualquiera de ellos destruye lo montado."""
    if mountinfo is None:
        mountinfo = _read("/proc/1/mountinfo", 1 << 20) or _read("/proc/self/mountinfo", 1 << 20)
    todo: list[tuple[int, int]] = []
    for line in mountinfo.splitlines():
        f = line.split()
        if len(f) > 3 and ":" in f[2]:
            try:
                ma, mi = (int(x) for x in f[2].split(":", 1))
            except ValueError:
                continue
            if ma:
                todo.append((ma, mi))
    if swaps is None:
        swaps = _read("/proc/swaps", 65536)
    for line in swaps.splitlines()[1:]:
        dev = line.split()[0] if line.split() else ""
        if dev.startswith("/dev/"):
            try:
                rdev = os.stat(dev).st_rdev
                todo.append((os.major(rdev), os.minor(rdev)))
            except OSError:
                continue
    out: set[int] = set()
    seen: set[tuple[int, int]] = set()
    while todo and len(out) < MAX_MOUNTED:
        ma, mi = todo.pop()
        if (ma, mi) in seen:
            continue
        seen.add((ma, mi))
        out.add(kernel_dev(ma, mi))
        base = f"{sys_root}/dev/block/{ma}:{mi}"
        if os.path.exists(f"{base}/partition"):
            parent = _read(f"{base}/../dev").strip()
            if ":" in parent:
                todo.append(tuple(int(x) for x in parent.split(":", 1)))
        try:
            for s in os.listdir(f"{base}/slaves"):
                dev = _read(f"{base}/slaves/{s}/dev").strip()
                if ":" in dev:
                    todo.append(tuple(int(x) for x in dev.split(":", 1)))
        except OSError:
            pass
    return out


def agent_sockets(unix: str | None = None, root: str = "/proc/1/root") -> dict[int, int]:
    """{inodo del socket del agente: su dueño} de lo que hay ligado ahora (/proc/net/unix). El inodo es el del fichero
    del socket, el que el programa lee de unix_sock->path."""
    if unix is None:
        unix = _read("/proc/1/net/unix", 1 << 21) or _read("/proc/net/unix", 1 << 21)
    out: dict[int, int] = {}
    for line in unix.splitlines()[1:]:
        f = line.split()
        if len(f) < 8:
            continue
        path = f[7]
        if not AGENT_RE.match(path):
            continue
        try:
            st = os.stat(f"{root}{path}" if root else path)
        except OSError:
            continue
        out[st.st_ino] = st.st_uid
        if len(out) >= MAX_AGENTS:
            break
    return out


def _read(path: str, limit: int = 65536) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


# ── la respuesta en el gate (lo que no espera al barrido) ────────────────────
def _exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")[:300]
    except OSError:
        return None


def _comm(pid: int) -> str:
    return _read(f"/proc/{pid}/comm", 64).strip()


def _birth(pid: int) -> int | None:
    try:
        return int(_read(f"/proc/{pid}/stat").rsplit(")", 1)[1].split()[19])
    except (IndexError, ValueError):
        return None


def should_stop(ev: dict, admins) -> bool:
    """¿Lo para el gate al momento? Lo negado (lo intentó: no hay a quién perjudicar parándolo), un disco montado que un
    servicio abre para escribir y no es una herramienta de discos del sistema, y lo que un servicio hace con el agente de
    otro. Nunca una sesión de administración, systemd ni un ptrace concedido (parar a quien se enganchó puede dejar
    parada a la víctima: eso lo decide response, que lo termina si hace falta)."""
    hook = ev.get("hook")
    lu = ev.get("loginuid")
    admin = lu is not None and admins is not None and lu in admins
    if admin or ev.get("pid") in (0, 1, os.getpid()) or hook == "userns":
        return False
    if ev.get("denied"):
        return True
    if hook == "blk" and lu is None:
        exe = ev.get("exe") or ""
        return not (os.path.basename(exe) in DISK_TOOLS and exe.startswith(("/usr/", "/sbin/", "/bin/")))
    return hook == "agent" and lu is None


def act(ev: dict, admins) -> dict:
    """Completa lo apuntado con lo que se lee ahora (programa, nacimiento) y lo para si toca, por pidfd y con su
    nacimiento y su nombre comprobados (el número no se reutiliza en 200 ms, pero no se da por hecho)."""
    from arx.modules import procsig
    pid = ev["pid"]
    lu = ev.get("loginuid")
    ev = {**ev, "exe": _exe(pid), "start": _birth(pid),
          "admin": lu is not None and admins is not None and lu in admins}
    if ev["exe"] and _comm(pid)[:15] != (ev.get("comm") or "")[:15]:
        ev["exe"], ev["start"] = None, None   # ya es otro proceso (o hizo exec): no se le toca
    if ev["start"] is not None and should_stop(ev, admins) and not _arx(pid):
        ev["stopped"] = procsig.send(pid, signal.SIGSTOP, birth=ev["start"])
    return ev


def _arx(pid: int) -> bool:
    try:
        from arx.modules import selfprotect
        return pid in selfprotect.arx_procs()
    except Exception:  # noqa: BLE001
        return False


# ── lo que ve el guardián ─────────────────────────────────────────────────────
def _who(e: dict) -> str:
    from arx.modules import selfprotect
    user = selfprotect._user(e.get("loginuid")) if e.get("loginuid") is not None else None
    return tr("{comm} (pid {pid}, uid {uid}{session})", comm=e.get("exe") or e.get("comm") or "?", pid=e.get("pid"),
              uid=e.get("uid"), session=tr(", session of {u}", u=user or e.get("loginuid"))
              if e.get("loginuid") is not None else "")


def findings(events: list[dict]) -> list[dict]:
    """De los eventos del gate (acción «kcover») a hallazgos. Lo de userns no avisa: se cruza en privwatch."""
    from arx.modules import privwatch, selfprotect
    out = []
    for e in events:
        if e.get("action") != "kcover":
            continue
        hook, who = e.get("hook"), _who(e)
        lu = e.get("loginuid")
        user = selfprotect._user(lu) if lu is not None else selfprotect._user(e.get("uid"))
        target = {"pid": e.get("pid"), "start": e.get("start"), "exe": e.get("exe"), "comm": e.get("comm"),
                  **({"births": {str(e.get("pid")): e["start"]}} if isinstance(e.get("start"), int) else {}),
                  "uid": e.get("uid"), "loginuid": lu, "user": user, "stopped": bool(e.get("stopped")),
                  "denied": bool(e.get("denied")), "via": "kernel", "n": e.get("n")}
        verdict = tr("the kernel refused it") if e.get("denied") else tr("the kernel let it through (recorded)")
        if hook == "userns":
            privwatch.note_userns(e.get("pid"), e.get("uid"), lu, e.get("at"))
            from arx.modules import kcover
            kcover.note_userns_use(e.get("uid"))
            continue
        if hook == "setuid":
            out.append({"kind": "uid_elevation", "sev": "high" if _admin_event(e) else "crit",
                        "detail": tr("{who} asked to become root with setuid() without being root in any of its ids: "
                                     "{verdict}", who=who, verdict=verdict),
                        "why": tr("only a process with CAP_SETUID can do that: a capability given to the wrong "
                                  "program (an interpreter with cap_setuid) or stolen; nothing legitimate on a "
                                  "server needs it"),
                        "harm": [tr("it tried to become root with an abused capability")],
                        "target": {**target, "old_uid": e.get("a")},
                        "fp_key": f"uid_elevation|setuid|{e.get('exe')}|{user}"})
        elif hook in ("setgid", "setgroups"):
            gid = e.get("b")
            out.append({"kind": "gid_elevation", "sev": "high" if _admin_event(e) else "crit",
                        "detail": (tr("{who} asked for group {gid} with setgid() without being root: {verdict}",
                                      who=who, gid=gid, verdict=verdict) if hook == "setgid" else
                                   tr("{who} changed its supplementary groups with setgroups() without being root: "
                                      "{verdict}", who=who, verdict=verdict)),
                        "why": tr("without root only CAP_SETGID allows that: a capability given to the wrong program "
                                  "or stolen, and groups such as disk, docker or shadow are as good as root"),
                        "harm": [tr("it tried to take a group with an abused capability")],
                        "target": {**target, **({"gid": gid} if hook == "setgid" else {})},
                        "fp_key": f"gid_elevation|{hook}|{e.get('exe')}|{user}"})
        elif hook == "ptrace":
            victim = e.get("comm2") or "?"
            out.append({"kind": "memory_access", "sev": "high" if _admin_event(e) else "crit",
                        "detail": tr("{who} opened the memory of {victim} (pid {vpid}) to read or change it "
                                     "(ptrace, /proc/<pid>/mem or process_vm_readv): {verdict}", who=who,
                                     victim=victim, vpid=e.get("a"), verdict=verdict),
                        "why": tr("sshd, sudo and the key agents hold passwords and private keys in memory: reading "
                                  "them is how credentials are stolen without touching a file"),
                        "target": {**target, "victim_pid": e.get("a"), "victim_comm": victim},
                        "fp_key": f"memory_access|{e.get('exe')}|{victim}|{user}"})
        elif hook == "blk":
            dev = int(e.get("a") or 0)
            tool = os.path.basename(e.get("exe") or "") in DISK_TOOLS and lu is None and not e.get("stopped")
            sev = "low" if tool else ("high" if _admin_event(e) else "crit")
            out.append({"kind": "disk_wipe", "sev": sev,
                        "detail": tr("{who} opened a mounted disk ({major}:{minor}) for writing: {verdict}", who=who,
                                     major=dev >> 20, minor=dev & 0xFFFFF, verdict=verdict),
                        "why": tr("writing straight to a disk that is mounted (dd, shred, cat > /dev/sda) destroys the "
                                  "filesystem under the running system: it is what wipers do"),
                        "target": {**target, "device": f"{dev >> 20}:{dev & 0xFFFFF}"},
                        "fp_key": f"disk_wipe|{e.get('exe')}|{dev}|{user}"})
        elif hook == "agent":
            owner = selfprotect._user(e.get("a")) or e.get("a")
            out.append({"kind": "agent_hijack", "sev": "high" if _admin_event(e) else "crit",
                        "detail": tr("{who} connected to the SSH agent of {owner}: {verdict}", who=who, owner=owner,
                                     verdict=verdict),
                        "why": tr("an agent's socket signs with its owner's keys: whoever reaches it logs into "
                                  "every server that trusts those keys (SSH hijacking)"),
                        "target": {**target, "owner": owner, "socket_ino": e.get("b")},
                        "fp_key": f"agent_hijack|{e.get('exe')}|{owner}|{user}"})
    return out


def _admin_event(e: dict) -> bool:
    return bool(e.get("admin"))


def status() -> dict:
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}) or {}
    return {"loaded": st.get("kcover"), "why": st.get("kcover_why")}
